/* fixture_malloc.c — malloc/free/realloc/calloc under LD_PRELOAD
 * Part of frankenlibc C fixture suite (bd-3jh).
 * Exit 0 = PASS, nonzero = FAIL with diagnostic to stderr.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <dlfcn.h>
#include <stdint.h>
#include <limits.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/mman.h>
#if defined(__linux__)
#include <sys/personality.h>
#endif
#include <stdarg.h>
#include <wchar.h>
#include "allocator_provider.h"

/* Isolated, deployed-ABI observations for harness verify-membrane. No expected
 * answer is emitted here: the Rust runner checks these raw results independently.
 * Strict runs use valid counterparts; invalid strict C calls have no portable
 * oracle. Compile with -fno-builtin, and resolve every operation from the exact
 * library rather than accidentally measuring the host or a compiler intrinsic. */
static const char *cfree_version(void) {
#if defined(__aarch64__)
    return "GLIBC_2.17";
#elif defined(__x86_64__)
    return "GLIBC_2.2.5";
#else
    return NULL;
#endif
}

static void *probe_symbol(const char *symbol, const char *library) {
    /* cfree is a compatibility symbol with no default version. Match the
     * baseline used by dlfcn_memory without redirecting the call to free. */
    const char *version = NULL;
    if (!strcmp(symbol, "cfree")) {
        version = cfree_version();
        if (!version) {
            fprintf(stderr, "healing probe: unknown cfree ABI version on this target\n");
            return NULL;
        }
    }
    void *address = version ? dlvsym(RTLD_DEFAULT, symbol, version)
                            : dlsym(RTLD_DEFAULT, symbol);
    if (!address) {
        fprintf(stderr, "healing probe: missing symbol %s@%s\n",
                symbol, version ? version : "default");
        return NULL;
    }
    Dl_info info;
    char actual[PATH_MAX], expected[PATH_MAX];
    struct stat provided, wanted;
    if (!dladdr(address, &info) || !info.dli_fname ||
        !realpath(info.dli_fname, actual) || !realpath(library, expected) ||
        stat(actual, &provided) || stat(expected, &wanted)) {
        fprintf(stderr, "healing probe: cannot verify provider for %s\n", symbol);
        return NULL;
    }
    if (strcmp(actual, expected) != 0 || provided.st_dev != wanted.st_dev ||
        provided.st_ino != wanted.st_ino) {
        fprintf(stderr, "healing probe: wrong provider for %s (got %s, expected %s)\n",
                symbol, actual, expected);
        return NULL;
    }
    return address;
}

/* Test the loader contract separately from the four allocator cases. */
static int check_cfree_lookup(const char *library) {
    if (dlsym(RTLD_DEFAULT, "cfree")) {
        fprintf(stderr, "healing probe: unexpected default cfree export\n");
        return 1;
    }
    if (dlvsym(RTLD_DEFAULT, "cfree", "GLIBC_0.0")) {
        fprintf(stderr, "healing probe: invalid cfree version resolved\n");
        return 1;
    }
    if (!probe_symbol("cfree", library)) return 2;
    printf("cfree: default=absent %s=resolved GLIBC_0.0=absent provider=%s\n",
           cfree_version(), library);
    return 0;
}

static int healing_probe(const char *id, const char *library) {
    const char *run_id = getenv("FRANKENLIBC_HEALING_RUN_ID");
    if (run_id && (strlen(run_id) != 32 || strspn(run_id, "0123456789abcdef") != 32)) return 2;
    const char *mode = getenv("FRANKENLIBC_MODE");
    if (!mode || (strcmp(mode, "strict") && strcmp(mode, "hardened"))) return 2;
    int hardened = strcmp(mode, "hardened") == 0;
    const char *dash = strrchr(id, '-');
    if (!dash || !dash[1]) return 2;
    const char *symbol = dash + 1;
    void *operation = probe_symbol(symbol, library);
    void *(*allocate)(size_t) = probe_symbol("malloc", library);
    void (*release)(void *) = probe_symbol("free", library);
    uint64_t (*counter)(unsigned) = probe_symbol("__frankenlibc_healing_action_count", library);
    int (*ready)(void) = probe_symbol("__frankenlibc_is_runtime_ready", library);
    if (!operation || !allocate || !release || !counter || !ready) return 3;
    if (!ready()) return 2;

    unsigned action;
    if (!strncmp(id, "null-pointer-", 13)) action = 6;
    else if (!strncmp(id, "foreign-free-", 13)) action = 4;
    else if (!strcmp(symbol, "realloc") || !strcmp(symbol, "reallocarray")) action = 5;
    else if (!strcmp(symbol, "free") || !strcmp(symbol, "cfree")) action = 3;
    else if (!strcmp(symbol, "strcpy")) action = 2;
    else if (!strcmp(symbol, "strncpy") || !strcmp(symbol, "memcpy") || !strcmp(symbol, "memmove")) action = 1;
    else return 2;

    unsigned char *p = NULL;
    unsigned char foreign[32] = {0};
    unsigned char before[8] = {0}, after[8] = {0};
    size_t capacity = hardened ? 8 : 64;
    /* Exercise both grow and shrink realloc on quarantined allocations. */
    if (action == 5 && !strncmp(id, "realloc-freed-", 14)) capacity = 64;
    if (action != 6) {
        p = (action == 4 && hardened) ? foreign : allocate(capacity);
        if (!p) return 2;
        for (size_t i = 0; i < capacity; i++) p[i] = 'J';
        if (action <= 2) {
            /* Deliberate allocator-tail inspection in this fault subprocess.
             * In hardened mode the eight-byte trailing canary is mapped after
             * the requested extent. In strict controls this lies inside p. */
            for (size_t i = 0; i < 8; i++) before[i] = ((volatile unsigned char *)p)[8 + i];
        }
        if (hardened && (action == 3 || action == 5)) release(p);
    }

    uint64_t count_before = counter(action);
    errno = 0;
    long value = 0;
    unsigned char *result = NULL;
    if (!strcmp(symbol, "strlen")) {
        size_t (*call)(const char *) = operation;
        value = (long)call(hardened ? NULL : "x");
    } else if (!strcmp(symbol, "strcmp")) {
        int (*call)(const char *, const char *) = operation;
        value = call(hardened ? NULL : "x", "x");
    } else if (action == 3 || action == 4) {
        void (*call)(void *) = operation;
        call(p);
    } else if (action == 5) {
        if (!strcmp(symbol, "reallocarray")) {
            void *(*call)(void *, size_t, size_t) = operation;
            result = call(p, 4, 8);
        } else {
            void *(*call)(void *, size_t) = operation;
            result = call(p, 32);
        }
        value = result != NULL;
    } else if (!strcmp(symbol, "strcpy")) {
        char *(*call)(char *, const char *) = operation;
        value = call((char *)p, "ABCDEFGHIJKLMNOPQRSTUVWXYZ01234") == (char *)p;
    } else if (!strcmp(symbol, "strncpy")) {
        char *(*call)(char *, const char *, size_t) = operation;
        value = call((char *)p, "ABCDEFGHIJKLMNOPQRSTUVWXYZ01234", 32) == (char *)p;
    } else {
        void *(*call)(void *, const void *, size_t) = operation;
        value = call(p, "ABCDEFGHIJKLMNOPQRSTUVWXYZ01234", 32) == p;
    }
    int observed_errno = errno;
    uint64_t count_after = counter(action);
    unsigned prefix = 0;
    int nul = -1;
    if (action <= 2) {
        for (size_t i = 0; i < 8; i++) {
            after[i] = ((volatile unsigned char *)p)[8 + i];
            if (p[i] == (unsigned char)('A' + i)) prefix++;
            if (p[i] == 0 && nul == -1) nul = (int)i;
        }
    } else if (action == 5 && result) {
        if (!hardened) for (size_t i = 0; i < 8; i++) if (result[i] == 'J') prefix++;
        /* Exercise the returned allocation, not merely its non-null address. */
        for (size_t i = 0; i < 32; i++) ((volatile unsigned char *)result)[i] = 'R';
    } else if (action == 4 && hardened) {
        for (size_t i = 0; i < 8; i++) if (foreign[i] == 'J') prefix++;
    }
    printf("{");
    if (run_id) printf("\"run_id\":\"%s\",", run_id);
    if (!strcmp(symbol, "cfree")) printf("\"cfree_version\":\"%s\",", cfree_version());
    printf("\"case_id\":\"%s\",\"mode\":\"%s\",\"action\":%u,"
           "\"value\":%ld,\"errno\":%d,\"prefix\":%u,\"nul\":%d,\"same_pointer\":%s,"
           "\"counter_before\":%llu,\"counter_after\":%llu,\"guard_before\":[",
           id, mode, action, value, observed_errno, prefix, nul, result == p ? "true" : "false",
           (unsigned long long)count_before, (unsigned long long)count_after);
    for (int i = 0; i < 8; i++) printf("%s%u", i ? "," : "", before[i]);
    printf("],\"guard_after\":[");
    for (int i = 0; i < 8; i++) printf("%s%u", i ? "," : "", after[i]);
    printf("]}\n");
    if (action <= 2) release(p);
    if (result) release(result);
    return 0;
}

static int test_malloc_free(void) {
    char *p = malloc(128);
    if (!p) { fprintf(stderr, "FAIL: malloc(128) returned NULL\n"); return 1; }
    /* Keep a real call even when the compiler can prove the fill and free cancel. */
    void *(*volatile fill)(void *, int, size_t) = memset;
    if (fill(p, 'X', 128) != p) {
        fprintf(stderr, "FAIL: memset return after malloc\n"); free(p); return 1;
    }
    for (size_t i = 0; i < 128; ++i) {
        if (p[i] != 'X') {
            fprintf(stderr, "FAIL: memset after malloc at %zu\n", i); free(p); return 1;
        }
    }
    free(p);
    return 0;
}

static int test_calloc_zeroed(void) {
    int *arr = calloc(256, sizeof(int));
    if (!arr) { fprintf(stderr, "FAIL: calloc returned NULL\n"); return 1; }
    for (int i = 0; i < 256; i++) {
        if (arr[i] != 0) {
            fprintf(stderr, "FAIL: calloc not zeroed at %d\n", i);
            free(arr); return 1;
        }
    }
    free(arr);
    return 0;
}

static int test_realloc_grow(void) {
    char *p = malloc(16);
    if (!p) { fprintf(stderr, "FAIL: malloc(16) returned NULL\n"); return 1; }
    memcpy(p, "hello, realloc!", 16);

    char *q = realloc(p, 256);
    if (!q) { fprintf(stderr, "FAIL: realloc(256) returned NULL\n"); free(p); return 1; }
    if (memcmp(q, "hello, realloc!", 16) != 0) {
        fprintf(stderr, "FAIL: realloc did not preserve contents\n"); free(q); return 1;
    }
    free(q);
    return 0;
}

static int test_realloc_shrink(void) {
    char *p = malloc(1024);
    if (!p) { fprintf(stderr, "FAIL: malloc(1024) returned NULL\n"); return 1; }
    memset(p, 'Z', 1024);

    char *q = realloc(p, 8);
    if (!q) { fprintf(stderr, "FAIL: realloc(8) returned NULL\n"); free(p); return 1; }
    if (q[0] != 'Z' || q[7] != 'Z') {
        fprintf(stderr, "FAIL: realloc shrink lost data\n"); free(q); return 1;
    }
    free(q);
    return 0;
}

static int test_malloc_zero(void) {
    /* malloc(0) is implementation-defined but must not crash */
    void *p = malloc(0);
    free(p); /* free(NULL) or free(valid) both fine */
    return 0;
}

static int test_realloc_null(void) {
    /* realloc(NULL, n) == malloc(n) */
    char *p = realloc(NULL, 64);
    if (!p) { fprintf(stderr, "FAIL: realloc(NULL, 64) returned NULL\n"); return 1; }
    p[0] = 'A';
    free(p);
    return 0;
}

/* These are deployed-ABI observations, not standalone proof. The controller
 * must reject host-libc mappings before claiming isolation. Observer I/O and
 * JSON serialization may use the host; every workload operation is resolved
 * below and its address is included for independent mapping verification. */
static void ws8_json_string(const char *s) {
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\') printf("\\%c", *p);
        else if (*p < 32 || *p >= 127) printf("\\u%04x", *p);
        else putchar(*p);
    }
    putchar('"');
}

static int ws8_probe(const char *id, const char *library) {
    const char *mode = getenv("FRANKENLIBC_MODE");
    if (!mode || (strcmp(mode, "strict") && strcmp(mode, "hardened"))) return 2;
    int kind = !strcmp(id, "string_pipeline") ? 1 :
               !strcmp(id, "memory_lifecycle") ? 2 :
               !strcmp(id, "format_stdio") ? 3 :
               !strcmp(id, "edge_boundary") ? 4 :
               !strcmp(id, "error_handling") ? 5 : 0;
    if (!kind || (kind == 5 && strcmp(mode, "hardened"))) return 2;
    const char *symbols[] = {"malloc", "free", "calloc", "realloc", "strlen",
        "memcpy", "memmove", "strcmp", "snprintf",
        "__frankenlibc_healing_action_count", "__frankenlibc_is_runtime_ready"};
    void *addresses[sizeof(symbols) / sizeof(symbols[0])];
    for (size_t i = 0; i < sizeof(symbols) / sizeof(symbols[0]); i++) {
        addresses[i] = probe_symbol(symbols[i], library);
        if (!addresses[i]) return 2;
    }
    void *(*allocate)(size_t) = addresses[0];
    void (*release)(void *) = addresses[1];
    void *(*zero_allocate)(size_t, size_t) = addresses[2];
    void *(*resize)(void *, size_t) = addresses[3];
    size_t (*length)(const char *) = addresses[4];
    void *(*copy)(void *, const void *, size_t) = addresses[5];
    void *(*move)(void *, const void *, size_t) = addresses[6];
    int (*compare)(const char *, const char *) = addresses[7];
    int (*format)(char *, size_t, const char *, ...) = addresses[8];
    uint64_t (*counter)(unsigned) = addresses[9];
    int (*ready)(void) = addresses[10];
    const char *names[16];
    int passed[16], count = 0;
#define WS8_CHECK(name, outcome) do { names[count] = (name); passed[count++] = !!(outcome); } while (0)
    WS8_CHECK("runtime_ready", ready());
    if (kind == 1) {
        char buffer[32] = {0};
        void *copied = copy(buffer, "abcdef", 7);
        WS8_CHECK("copy_exact", copied == buffer && compare(buffer, "abcdef") == 0);
        WS8_CHECK("length_exact", length(buffer) == 6);
        void *moved = move(buffer + 1, buffer, 7);
        WS8_CHECK("overlap_move", moved == buffer + 1 && compare(buffer, "aabcdef") == 0);
    } else if (kind == 2) {
        unsigned char *p = zero_allocate(16, 1);
        int zeroed = p != NULL;
        if (p) for (size_t i = 0; i < 16; i++) if (p[i]) zeroed = 0;
        WS8_CHECK("calloc_zeroed", zeroed);
        if (p) for (size_t i = 0; i < 16; i++) p[i] = (unsigned char)(i + 1);
        unsigned char *q = p ? resize(p, 64) : NULL;
        int preserved = q != NULL;
        if (q) for (size_t i = 0; i < 16; i++) if (q[i] != i + 1) preserved = 0;
        WS8_CHECK("realloc_grow_preserves", preserved);
        if (q) p = q;
        q = p ? resize(p, 8) : NULL;
        preserved = q != NULL;
        if (q) for (size_t i = 0; i < 8; i++) if (q[i] != i + 1) preserved = 0;
        WS8_CHECK("realloc_shrink_preserves", preserved);
        release(q ? q : p);
    } else if (kind == 3) {
        char full[32], small[5];
        int n = format(full, sizeof(full), "%s:%d", "ws8", 42);
        WS8_CHECK("format_exact", n == 6 && compare(full, "ws8:42") == 0);
        n = format(small, sizeof(small), "%s:%d", "ws8", 42);
        WS8_CHECK("format_truncation", n == 6 && small[4] == 0 && compare(small, "ws8:") == 0);
    } else if (kind == 4) {
        char byte = 'Q';
        int n = format(&byte, 0, "%s", "abc");
        WS8_CHECK("format_zero_capacity", n == 3 && byte == 'Q');
        n = format(&byte, 1, "%s", "");
        WS8_CHECK("empty_format", n == 0 && byte == 0);
        WS8_CHECK("empty_string", length("") == 0 && compare("", "") == 0);
        void *p = allocate(0);
        /* NULL is a conforming malloc(0) result. The observable obligation is
         * safe release; subsequent real allocation checks allocator liveness. */
        release(p);
        unsigned char *q = allocate(1);
        if (q) q[0] = 73;
        WS8_CHECK("zero_allocation_then_live_allocation", q && q[0] == 73);
        release(q);
    } else {
        uint64_t before = counter(6);
        size_t n = length(NULL);
        uint64_t after = counter(6);
        WS8_CHECK("null_strlen_healed", n == 0 && after > before);
        unsigned char foreign[8] = {17, 18, 19, 20, 21, 22, 23, 24};
        before = counter(4);
        release(foreign);
        after = counter(4);
        int intact = 1;
        for (size_t i = 0; i < 8; i++) if (foreign[i] != 17 + i) intact = 0;
        WS8_CHECK("foreign_free_healed", after > before && intact);
        void *p = allocate(32);
        WS8_CHECK("double_free_allocation", p != NULL);
        if (p) {
            release(p);
            before = counter(3);
            release(p);
            after = counter(3);
            WS8_CHECK("double_free_healed", after > before);
        } else WS8_CHECK("double_free_healed", 0);
    }
    /* Read maps in this process after the workload, never via a shell child.
     * Reject truncation rather than accidentally hiding a late host mapping. */
    char maps[131072];
    FILE *file = fopen("/proc/self/maps", "r");
    size_t used = file ? fread(maps, 1, sizeof(maps) - 1, file) : 0;
    int maps_ok = file && used > 0 && !ferror(file) && feof(file);
    if (file && fclose(file) != 0) maps_ok = 0;
    maps[used] = 0;
    WS8_CHECK("child_maps_complete", maps_ok);
    int ok = 1;
    for (int i = 0; i < count; i++) if (!passed[i]) ok = 0;
    printf("{\"case_id\":"); ws8_json_string(id);
    printf(",\"mode\":"); ws8_json_string(mode);
    printf(",\"checks\":[");
    for (int i = 0; i < count; i++) {
        printf("%s{\"name\":", i ? "," : ""); ws8_json_string(names[i]);
        printf(",\"passed\":%s}", passed[i] ? "true" : "false");
    }
    printf("],\"providers\":[");
    for (size_t i = 0; i < sizeof(symbols) / sizeof(symbols[0]); i++) {
        printf("%s{\"symbol\":", i ? "," : ""); ws8_json_string(symbols[i]);
        printf(",\"address\":\"%p\"}", addresses[i]);
    }
    printf("],\"maps\":"); ws8_json_string(maps);
    printf(",\"status\":\"%s\",\"executed\":%d}\n", ok ? "pass" : "fail", count);
#undef WS8_CHECK
    return ok ? 0 : 1;
}

static uint64_t raw_read_u64_le(const volatile unsigned char *src) {
    uint64_t val = 0;
    for (size_t i = 0; i < 8; i++) {
        val |= ((uint64_t)src[i]) << (8 * i);
    }
    return val;
}

static void raw_write_u64_le(volatile unsigned char *dst, uint64_t val) {
    for (size_t i = 0; i < 8; i++) {
        dst[i] = (unsigned char)((val >> (8 * i)) & 0xFFU);
    }
}

static int print_canary_hex(const char *library) {
    const char *mode = getenv("FRANKENLIBC_MODE");
    if (!mode || strcmp(mode, "hardened") != 0) return 2;
    void *(*allocate)(size_t) = probe_symbol("malloc", library);
    void (*release)(void *) = probe_symbol("free", library);
    int (*ready)(void) = probe_symbol("__frankenlibc_is_runtime_ready", library);
    if (!allocate || !release || !ready || !ready()) return 2;
    unsigned char *p = allocate(32);
    if (!p) return 2;
    uint64_t hash = raw_read_u64_le((const volatile unsigned char *)(p - 24));
    uint64_t canary = raw_read_u64_le((const volatile unsigned char *)(p + 32));
    release(p);
    printf("%p:%016llx:%016llx\n", (void *)p, (unsigned long long)hash, (unsigned long long)canary);
    fflush(stdout);
    return 0;
}

static int capture_exec_canary(const char *library, uintptr_t *out_addr, uint64_t *out_hash, uint64_t *out_canary) {
    int pipefd[2];
    if (pipe(pipefd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(126);
        close(pipefd[1]);
#if defined(__linux__) && defined(ADDR_NO_RANDOMIZE)
        int pers = personality(0xffffffffUL);
        if (pers != -1) {
            (void)personality((unsigned long)pers | ADDR_NO_RANDOMIZE);
        }
#endif
        execl("/proc/self/exe", "/proc/self/exe", "--print-canary-hex", library, (char *)NULL);
        _exit(127);
    }
    close(pipefd[1]);
    char buf[128];
    size_t total = 0;
    while (total + 1 < sizeof(buf)) {
        ssize_t n = read(pipefd[0], buf + total, sizeof(buf) - 1 - total);
        if (n <= 0) break;
        total += (size_t)n;
    }
    buf[total] = '\0';
    close(pipefd[0]);
    int status = 0;
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return -1;
    }
    void *parsed_ptr = NULL;
    unsigned long long parsed_hash = 0, parsed_canary = 0;
    if (sscanf(buf, "%p:%llx:%llx", &parsed_ptr, &parsed_hash, &parsed_canary) != 3) {
        return -1;
    }
    *out_addr = (uintptr_t)parsed_ptr;
    *out_hash = (uint64_t)parsed_hash;
    *out_canary = (uint64_t)parsed_canary;
    return 0;
}

static int canary_vsnprintf(int (*format)(char *, size_t, const char *, va_list),
                           char *dst, size_t size, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    int result = format(dst, size, fmt, args);
    va_end(args);
    return result;
}

static int canary_vsprintf(int (*format)(char *, const char *, va_list),
                          char *dst, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    int result = format(dst, fmt, args);
    va_end(args);
    return result;
}

static int canary_probe(const char *id, const char *library) {
    const char *mode = getenv("FRANKENLIBC_MODE");
    if (!mode || (strcmp(mode, "strict") && strcmp(mode, "hardened"))) return 2;
    int hardened = strcmp(mode, "hardened") == 0;
    int kind = !strcmp(id, "intact") ? 1 :
               !strcmp(id, "corrupt-legacy-fold") ? 2 :
               !strcmp(id, "corrupt-symmetric-pair") ? 3 :
               !strcmp(id, "corrupt-header") ? 4 :
               !strcmp(id, "corrupt-after-warm-tls-write") ? 5 :
               !strcmp(id, "corrupt-header-after-warm-tls") ? 6 :
               !strcmp(id, "corrupt-after-warm-tls-read") ? 7 :
               !strcmp(id, "corrupt-after-warm-tls-strcpy") ? 8 :
               !strcmp(id, "corrupt-after-warm-tls-memset") ? 9 :
               !strcmp(id, "corrupt-after-warm-tls-memmove") ? 10 :
               !strcmp(id, "corrupt-after-warm-tls-strncpy") ? 11 :
               !strcmp(id, "corrupt-after-warm-tls-stpncpy") ? 12 :
               !strcmp(id, "corrupt-after-warm-tls-strcat") ? 13 :
               !strcmp(id, "corrupt-after-warm-tls-strncat") ? 14 :
               !strcmp(id, "corrupt-after-warm-tls-strlcpy") ? 15 :
               !strcmp(id, "corrupt-after-warm-tls-strlcat") ? 16 :
               !strcmp(id, "corrupt-after-warm-tls-snprintf") ? 17 :
               !strcmp(id, "corrupt-after-warm-tls-snprintf-string") ? 18 :
               !strcmp(id, "corrupt-after-warm-tls-vsnprintf") ? 19 :
               !strcmp(id, "corrupt-after-warm-tls-sprintf") ? 20 :
               !strcmp(id, "corrupt-after-warm-tls-vsprintf") ? 21 :
               !strcmp(id, "corrupt-after-warm-tls-count-store") ? 22 :
               !strcmp(id, "corrupt-header-after-warm-tls-snprintf") ? 23 :
               !strcmp(id, "corrupt-after-warm-tls-snprintf-terminator") ? 24 :
               !strcmp(id, "corrupt-after-warm-tls-wmemcpy") ? 25 :
               !strcmp(id, "corrupt-after-warm-tls-wmemmove") ? 26 :
               !strcmp(id, "corrupt-after-warm-tls-wmemset") ? 27 :
               !strcmp(id, "fork-preserves-canary-exec-reseeds") ? 28 : 0;
    if (!kind || (kind > 1 && !hardened)) return 2;

    const char *symbols[] = {"malloc", "free", "mprobe", "memcpy",
        "__frankenlibc_healing_action_count", "__frankenlibc_is_runtime_ready",
        "strlen", "strcpy", "memset", "memmove", "strncpy", "stpncpy",
        "strcat", "strncat", "strlcpy", "strlcat", "snprintf", "vsnprintf",
        "sprintf", "vsprintf", "wmemcpy", "wmemmove", "wmemset"};
    void *addresses[sizeof(symbols) / sizeof(symbols[0])];
    for (size_t i = 0; i < sizeof(symbols) / sizeof(symbols[0]); i++) {
        addresses[i] = probe_symbol(symbols[i], library);
        if (!addresses[i]) return 2;
    }
    void *(*allocate)(size_t) = addresses[0];
    void (*release)(void *) = addresses[1];
    int (*probe)(void *) = addresses[2];
    void *(*copy)(void *, const void *, size_t) = addresses[3];
    uint64_t (*counter)(unsigned) = addresses[4];
    int (*ready)(void) = addresses[5];
    size_t (*length)(const char *) = addresses[6];
    char *(*copy_string)(char *, const char *) = addresses[7];
    void *(*fill)(void *, int, size_t) = addresses[8];
    void *(*move)(void *, const void *, size_t) = addresses[9];
    char *(*copy_bounded)(char *, const char *, size_t) = addresses[10];
    char *(*copy_end)(char *, const char *, size_t) = addresses[11];
    char *(*append_string)(char *, const char *) = addresses[12];
    char *(*append_bounded)(char *, const char *, size_t) = addresses[13];
    size_t (*copy_sized)(char *, const char *, size_t) = addresses[14];
    size_t (*append_sized)(char *, const char *, size_t) = addresses[15];
    int (*format_bounded)(char *, size_t, const char *, ...) = addresses[16];
    int (*format_bounded_va)(char *, size_t, const char *, va_list) = addresses[17];
    int (*format_unbounded)(char *, const char *, ...) = addresses[18];
    int (*format_unbounded_va)(char *, const char *, va_list) = addresses[19];
    wchar_t *(*wide_copy)(wchar_t *, const wchar_t *, size_t) = addresses[20];
    wchar_t *(*wide_move)(wchar_t *, const wchar_t *, size_t) = addresses[21];
    wchar_t *(*wide_fill)(wchar_t *, wchar_t, size_t) = addresses[22];

    const char *names[40];
    int passed[40], count = 0;
#define CANARY_CHECK(name, outcome) do { names[count] = (name); passed[count++] = !!(outcome); } while (0)
    CANARY_CHECK("runtime_ready", ready());

    size_t capacity = (kind >= 5 && kind != 28) ? 1024 : 32;
    unsigned char *p = allocate(capacity);
    CANARY_CHECK("allocation_non_null", p != NULL);
    uint64_t gen = 0, sz = 0, hash = 0, canary_word = 0, forged_xor_canary = 0, legacy_canary = 0;
    uint64_t clamp_before = 0, clamp_after = 0;
    uint64_t free_clamp_before = 0, free_clamp_after = 0;
    uintptr_t allocation_address = (uintptr_t)p;
    unsigned char boundary_before[8] = {0}, boundary_after[8] = {0};
    unsigned detection_calls = 0;
    int mprobe_initial = -1, mprobe_mutated = -1, mprobe_freed = -1;

    if (p) {
        for (size_t i = 0; i < capacity; i++) ((volatile unsigned char *)p)[i] = (unsigned char)(0xA0 + i);
        mprobe_initial = probe(p);
        CANARY_CHECK("mprobe_initial_ok", mprobe_initial == 0);

        if (hardened) {
            /* Direct volatile byte reads bypass interposed memcpy, which would
             * clamp redzone reads at p - 24 and p + capacity to 0 bytes. */
            hash = raw_read_u64_le((const volatile unsigned char *)(p - 24));
            gen = raw_read_u64_le((const volatile unsigned char *)(p - 16));
            sz = raw_read_u64_le((const volatile unsigned char *)(p - 8));
            canary_word = raw_read_u64_le((const volatile unsigned char *)(p + capacity));
            forged_xor_canary = hash ^ 0xDEADBEEFCAFEBABEULL;
            uint64_t rot = (hash << 32) | (hash >> 32);
            legacy_canary = (hash ^ rot) ^ 0xDEADBEEFCAFEBABEULL;

            CANARY_CHECK("header_layout_24b", gen > 0 && sz == capacity && hash != 0 && canary_word != 0);
            CANARY_CHECK("tail_not_disclosed_by_header", canary_word != forged_xor_canary);
            CANARY_CHECK("tail_not_legacy_fold", rot == 0 || canary_word != legacy_canary);

            if (kind == 1) {
                clamp_before = counter(1);
                copy(p, "ABCDEFGH", 8);
                clamp_after = counter(1);
                CANARY_CHECK("memcpy_intact_allowed",
                    clamp_after == clamp_before && ((volatile unsigned char *)p)[0] == 'A');
            } else if (kind == 2) {
                uint64_t replacement = (rot != 0) ? legacy_canary : (canary_word ^ 1ULL);
                raw_write_u64_le((volatile unsigned char *)(p + capacity), replacement);
                mprobe_mutated = probe(p);
                CANARY_CHECK("mprobe_detects_legacy_fold_tail", mprobe_mutated == 3);
                clamp_before = counter(1);
                copy(p, "ZZZZZZZZ", 8);
                clamp_after = counter(1);
                CANARY_CHECK("membrane_rejects_legacy_fold_canary",
                    clamp_after > clamp_before && ((volatile unsigned char *)p)[0] == 0xA0);
            } else if (kind == 3) {
                uint64_t mask = (1ULL << 7) | (1ULL << 39);
                uint64_t replacement = canary_word ^ mask;
                raw_write_u64_le((volatile unsigned char *)(p + capacity), replacement);
                mprobe_mutated = probe(p);
                CANARY_CHECK("mprobe_detects_symmetric_pair_tail", mprobe_mutated == 3);
                clamp_before = counter(1);
                copy(p, "ZZZZZZZZ", 8);
                clamp_after = counter(1);
                CANARY_CHECK("membrane_rejects_symmetric_pair_canary",
                    clamp_after > clamp_before && ((volatile unsigned char *)p)[0] == 0xA0);
            } else if (kind == 4) {
                volatile unsigned char *hdr_byte = (volatile unsigned char *)(p - 24);
                unsigned char saved = *hdr_byte;
                *hdr_byte = (unsigned char)(saved ^ 0x80U);
                mprobe_mutated = probe(p);
                CANARY_CHECK("mprobe_detects_header_corruption", mprobe_mutated == 2);
                clamp_before = counter(1);
                copy(p, "ZZZZZZZZ", 8);
                clamp_after = counter(1);
                CANARY_CHECK("membrane_rejects_corrupted_header",
                    clamp_after > clamp_before && ((volatile unsigned char *)p)[0] == 0xA0);
                *hdr_byte = saved;
                CANARY_CHECK("mprobe_restored_ok", probe(p) == 0);
            } else if (kind == 28) {
                /* fork() child must inherit (K_hdr, K_tail); execve() must re-seed via OS CSPRNG. */
                copy(p, "PARENTOK", 8);
                pid_t pid = fork();
                if (pid == 0) {
                    int child_probe_ok = (probe(p) == 0);
                    uint64_t c_before = counter(1);
                    copy(p, "CHILDOK!", 8);
                    uint64_t c_after = counter(1);
                    unsigned char *cp = allocate(32);
                    int cp_ok = (cp != NULL && probe(cp) == 0);
                    if (cp) release(cp);
                    int child_ok = child_probe_ok && cp_ok &&
                                   (c_after == c_before) &&
                                   (((volatile unsigned char *)p)[0] == 'C');
                    release(p);
                    _exit(child_ok ? 0 : 1);
                }
                int fork_status = 0;
                int waited = (pid > 0 && waitpid(pid, &fork_status, 0) == pid);
                CANARY_CHECK("fork_child_inherits_dual_keys",
                    waited && WIFEXITED(fork_status) && WEXITSTATUS(fork_status) == 0);
                CANARY_CHECK("parent_canary_intact_after_fork",
                    probe(p) == 0 && ((volatile unsigned char *)p)[0] == 'P');

                uintptr_t exec_addr_1 = 0, exec_addr_2 = 0;
                uint64_t exec_hash_1 = 0, exec_canary_1 = 0;
                uint64_t exec_hash_2 = 0, exec_canary_2 = 0;
                int rc1 = capture_exec_canary(library, &exec_addr_1, &exec_hash_1, &exec_canary_1);
                int rc2 = capture_exec_canary(library, &exec_addr_2, &exec_hash_2, &exec_canary_2);
                CANARY_CHECK("exec_reseed_probes_succeeded",
                    rc1 == 0 && rc2 == 0 && exec_addr_1 != 0 && exec_addr_2 != 0 &&
                    exec_canary_1 != 0 && exec_canary_2 != 0);
                CANARY_CHECK("exec_reseeds_independent_keys_across_fresh_processes",
                    exec_hash_1 != exec_hash_2 && exec_canary_1 != exec_canary_2 &&
                    exec_canary_1 != canary_word && exec_canary_2 != canary_word);
            } else {
                /* Populate the range cache through the real ABI before the
                 * corrupting write. No mprobe/free/allocator call intervenes
                 * between mutation and the operation under test. */
                copy(p, "WARM", 5);
                if (kind == 13 || kind == 14 || kind == 16) {
                    /* A valid empty destination leaves exactly eight bytes
                     * for the append, including the terminating NUL. */
                    ((volatile unsigned char *)p)[capacity - 8] = 0;
                }
                CANARY_CHECK("warm_strlen_allowed", length((const char *)p) == 4);
                for (size_t i = 0; i < 8; i++) {
                    boundary_before[i] = ((volatile unsigned char *)p)[capacity - 8 + i];
                }
                int corrupt_header = kind == 6 || kind == 23;
                volatile unsigned char *redzone = corrupt_header ? p - 24 : p + capacity;
                unsigned char original = *redzone;
                *redzone = (unsigned char)(original ^ 1U);
                clamp_before = counter(1);
                if (kind == 7) {
                    int denied = 0;
                    for (int attempt = 0; attempt < 16; attempt++) {
                        detection_calls++;
                        if (length((const char *)p) == 0) { denied = 1; break; }
                    }
                    CANARY_CHECK("warm_read_detected_within_16_calls", denied);
                } else if (kind == 8) {
                    copy_string((char *)p + capacity - 8, "BLOCKED");
                } else if (kind == 9) {
                    fill(p + capacity - 8, 'Z', 8);
                } else if (kind == 10) {
                    move(p + capacity - 8, p, 8);
                } else if (kind == 11) {
                    copy_bounded((char *)p + capacity - 8, "BLOCKED", 8);
                } else if (kind == 12) {
                    copy_end((char *)p + capacity - 8, "BLOCKED", 8);
                } else if (kind == 13) {
                    append_string((char *)p + capacity - 8, "BLOCKED");
                } else if (kind == 14) {
                    append_bounded((char *)p + capacity - 8, "BLOCKED", 7);
                } else if (kind == 15) {
                    copy_sized((char *)p + capacity - 8, "BLOCKED", 8);
                } else if (kind == 16) {
                    append_sized((char *)p + capacity - 8, "BLOCKED", 8);
                } else if (kind >= 25) {
                    wchar_t *dst = (wchar_t *)(p + capacity - 8);
                    if (kind == 25) wide_copy(dst, L"X", 2);
                    else if (kind == 26) wide_move(dst, (const wchar_t *)p, 2);
                    else wide_fill(dst, L'Z', 2);
                } else if (kind >= 17) {
                    char *dst = (char *)p + capacity - 8;
                    int result;
                    if (kind == 18) {
                        result = format_bounded(dst, 8, "%s", "BLOCKED");
                    } else if (kind == 19) {
                        result = canary_vsnprintf(format_bounded_va, dst, 8, "%s", "BLOCKED");
                    } else if (kind == 20) {
                        result = format_unbounded(dst, "BLOCKED");
                    } else if (kind == 21) {
                        result = canary_vsprintf(format_unbounded_va, dst, "%s", "BLOCKED");
                    } else if (kind == 22) {
                        char output[16];
                        result = format_bounded(output, sizeof(output), "written%n", (int *)dst);
                    } else if (kind == 24) {
                        result = format_bounded(dst, 1, "BLOCKED");
                    } else {
                        result = format_bounded(dst, 8, "BLOCKED");
                    }
                    CANARY_CHECK("format_return_preserves_required_length", result == 7);
                } else {
                    copy(p + capacity - 8, "BLOCKED!", 8);
                }
                clamp_after = counter(1);
                CANARY_CHECK("warm_corruption_emits_clamp", clamp_after > clamp_before);
                int unchanged = 1;
                for (size_t i = 0; i < 8; i++) {
                    boundary_after[i] = ((volatile unsigned char *)p)[capacity - 8 + i];
                    if (boundary_after[i] != boundary_before[i]) unchanged = 0;
                }
                if (kind != 7) {
                    CANARY_CHECK("boundary_write_denied_immediately", unchanged);
                }
                mprobe_mutated = probe(p);
                CANARY_CHECK("mprobe_agrees_with_warm_rejection",
                    mprobe_mutated == (corrupt_header ? 2 : 3));
                /* Keep corruption in place through free: its quarantine action
                 * must be observable independently of the access rejection. */
            }
        } else {
            clamp_before = counter(1);
            copy(p, "ABCDEFGH", 8);
            clamp_after = counter(1);
            CANARY_CHECK("memcpy_intact_allowed",
                clamp_after == clamp_before && ((volatile unsigned char *)p)[0] == 'A');
        }

        if (kind == 1) {
            const char *intact_checks[] = {
                "intact_boundary_memcpy_allowed", "intact_boundary_memmove_allowed",
                "intact_boundary_memset_allowed", "intact_boundary_strcpy_allowed",
                "intact_boundary_strncpy_allowed", "intact_boundary_stpncpy_allowed",
                "intact_boundary_strcat_allowed", "intact_boundary_strncat_allowed",
                "intact_boundary_strlcpy_allowed", "intact_boundary_strlcat_allowed",
                "intact_boundary_snprintf_allowed", "intact_boundary_vsnprintf_allowed",
                "intact_boundary_sprintf_allowed", "intact_boundary_vsprintf_allowed",
                "intact_boundary_snprintf_literal_allowed"
            };
            for (unsigned operation = 0; operation < 15; operation++) {
                char *dst = (char *)p + capacity - 8;
                for (size_t i = 0; i < 8; i++) ((volatile unsigned char *)dst)[i] = 0xCD;
                if (operation == 6 || operation == 7 || operation == 9) {
                    ((volatile unsigned char *)dst)[0] = 0;
                }
                switch (operation) {
                    case 0: copy(dst, "BOUNDAR", 8); break;
                    case 1: move(dst, p, 8); break;
                    case 2: fill(dst, 'Z', 8); break;
                    case 3: copy_string(dst, "BOUNDAR"); break;
                    case 4: copy_bounded(dst, "BOUNDAR", 8); break;
                    case 5: copy_end(dst, "BOUNDAR", 8); break;
                    case 6: append_string(dst, "BOUNDAR"); break;
                    case 7: append_bounded(dst, "BOUNDAR", 7); break;
                    case 8: copy_sized(dst, "BOUNDAR", 8); break;
                    case 9: append_sized(dst, "BOUNDAR", 8); break;
                    case 10: format_bounded(dst, 8, "%s", "BOUNDAR"); break;
                    case 11: canary_vsnprintf(format_bounded_va, dst, 8, "%s", "BOUNDAR"); break;
                    case 12: format_unbounded(dst, "BOUNDAR"); break;
                    case 13: canary_vsprintf(format_unbounded_va, dst, "%s", "BOUNDAR"); break;
                    case 14: format_bounded(dst, 8, "BOUNDAR"); break;
                }
                int correct = 1;
                for (size_t i = 0; i < 8; i++) {
                    unsigned char expected = operation == 1 ? (unsigned char)('A' + i) :
                        operation == 2 ? 'Z' : (unsigned char)"BOUNDAR"[i];
                    if (((volatile unsigned char *)dst)[i] != expected) correct = 0;
                }
                CANARY_CHECK(intact_checks[operation], correct);
            }
            char *last = (char *)p + capacity - 1;
            *(volatile char *)last = 'Q';
            int required = format_bounded(last, 0, "%s", "BOUNDAR");
            CANARY_CHECK("intact_snprintf_zero_size_no_write", required == 7 && *last == 'Q');
            required = format_bounded(last, 1, "%s", "BOUNDAR");
            CANARY_CHECK("intact_snprintf_size_one_terminator", required == 7 && *last == 0);
            const char *wide_checks[] = {"intact_boundary_wmemcpy_allowed",
                "intact_boundary_wmemmove_allowed", "intact_boundary_wmemset_allowed"};
            for (unsigned operation = 0; operation < 3; operation++) {
                wchar_t *dst = (wchar_t *)(p + capacity - 8);
                const wchar_t expected[2] = {operation == 2 ? L'Z' : L'X',
                                            operation == 2 ? L'Z' : 0};
                for (size_t i = 0; i < 8; i++) ((volatile unsigned char *)dst)[i] = 0xCD;
                if (operation == 0) wide_copy(dst, expected, 2);
                else if (operation == 1) wide_move(dst, expected, 2);
                else wide_fill(dst, L'Z', 2);
                int correct = 1;
                for (size_t i = 0; i < 8; i++) {
                    if (((volatile unsigned char *)dst)[i] != ((const unsigned char *)expected)[i]) {
                        correct = 0;
                    }
                }
                CANARY_CHECK(wide_checks[operation], correct);
            }
            clamp_after = counter(1);
            CANARY_CHECK("intact_boundary_writes_emit_no_clamp", clamp_after == clamp_before);
        }

        free_clamp_before = counter(1);
        release(p);
        free_clamp_after = counter(1);
        if (hardened && (kind == 2 || kind == 3 || (kind >= 5 && kind != 28))) {
            CANARY_CHECK("corrupt_free_emits_quarantine_clamp", free_clamp_after > free_clamp_before);
        }
        mprobe_freed = probe(p);
        CANARY_CHECK("mprobe_after_free", mprobe_freed == 1);
    }

    int ok = 1;
    for (int i = 0; i < count; i++) if (!passed[i]) ok = 0;
    printf("{\"case_id\":"); ws8_json_string(id);
    printf(",\"mode\":"); ws8_json_string(mode);
    printf(",\"header_generation\":%llu,\"header_size\":%llu",
           (unsigned long long)gen, (unsigned long long)sz);
    printf(",\"mprobe_initial\":%d,\"mprobe_mutated\":%d,\"mprobe_freed\":%d",
           mprobe_initial, mprobe_mutated, mprobe_freed);
    printf(",\"allocation_address\":%llu,\"capacity\":%zu,\"detection_calls\":%u",
           (unsigned long long)allocation_address, capacity, detection_calls);
    printf(",\"clamp_before\":%llu,\"clamp_after\":%llu,\"free_clamp_before\":%llu,\"free_clamp_after\":%llu",
           (unsigned long long)clamp_before, (unsigned long long)clamp_after,
           (unsigned long long)free_clamp_before, (unsigned long long)free_clamp_after);
    printf(",\"boundary_before\":[");
    for (size_t i = 0; i < 8; i++) printf("%s%u", i ? "," : "", boundary_before[i]);
    printf("],\"boundary_after\":[");
    for (size_t i = 0; i < 8; i++) printf("%s%u", i ? "," : "", boundary_after[i]);
    printf("]");
    printf(",\"checks\":[");
    for (int i = 0; i < count; i++) {
        printf("%s{\"name\":", i ? "," : ""); ws8_json_string(names[i]);
        printf(",\"passed\":%s}", passed[i] ? "true" : "false");
    }
    printf("],\"providers\":[");
    for (size_t i = 0; i < sizeof(symbols) / sizeof(symbols[0]); i++) {
        printf("%s{\"symbol\":", i ? "," : ""); ws8_json_string(symbols[i]);
        printf(",\"address\":\"%p\"}", addresses[i]);
    }
    printf("],\"status\":\"%s\",\"executed\":%d}\n", ok ? "pass" : "fail", count);
#undef CANARY_CHECK
    return ok ? 0 : 1;
}

#if defined(__x86_64__)
static uint32_t read_mxcsr_raw(void) {
    uint32_t mx = 0;
    __asm__ volatile("stmxcsr %0" : "=m"(mx));
    return mx;
}

static void write_mxcsr_raw(uint32_t mx) {
    __asm__ volatile("ldmxcsr %0" : : "m"(mx));
}

static uint16_t read_x87_sw_raw(void) {
    uint16_t sw = 0;
    __asm__ volatile("fnstsw %0" : "=m"(sw));
    return sw;
}

static void clear_x87_exceptions_raw(void) {
    __asm__ volatile("fnclex");
}
#endif

static int errno_fenv_probe(const char *id, const char *library) {
    const char *mode = getenv("FRANKENLIBC_MODE");
    if (!mode || (strcmp(mode, "strict") && strcmp(mode, "hardened"))) return 2;
    if (strcmp(id, "membrane-churn") != 0) return 2;
    int hardened = strcmp(mode, "hardened") == 0;

    void *(*allocate)(size_t) = probe_symbol("malloc", library);
    void (*release)(void *) = probe_symbol("free", library);
    void *(*copy)(void *, const void *, size_t) = probe_symbol("memcpy", library);
    size_t (*len_fn)(const char *) = probe_symbol("strlen", library);
    pid_t (*getpid_fn)(void) = probe_symbol("getpid", library);
    int (*probe)(void *) = probe_symbol("mprobe", library);
    int (*ready)(void) = probe_symbol("__frankenlibc_is_runtime_ready", library);
    if (!allocate || !release || !copy || !len_fn || !getpid_fn || !probe || !ready || !ready()) {
        return 2;
    }

    const char *names[24];
    int passed[24];
    int count = 0;
#define EF_CHECK(label, expr) do { \
    names[count] = (label); \
    passed[count] = (expr) ? 1 : 0; \
    count++; \
} while (0)

    const int sentinels[3] = {0, EAGAIN, ENOENT};
    const char *sentinel_names[3] = {"zero", "eagain", "enoent"};

#if defined(__x86_64__)
    uint32_t saved_mxcsr = read_mxcsr_raw();
#endif

    for (int s = 0; s < 3; s++) {
        int want_errno = sentinels[s];
#if defined(__x86_64__)
        /* Round-toward-zero (0x6000) and all sticky FP exception flags (0x3f) cleared. */
        uint32_t target_mxcsr = (saved_mxcsr & ~0x603fU) | 0x6000U;
        clear_x87_exceptions_raw();
        write_mxcsr_raw(target_mxcsr);
#endif
        errno = want_errno;

        for (int i = 0; i < 600; i++) {
            size_t sz = (size_t)(16 + ((i * 37) & 511));
            char *buf = allocate(sz);
            if (!buf) {
                errno = want_errno;
                continue;
            }
            copy(buf, "membrane-fenv-probe", 20 <= sz ? 20 : sz);
            buf[sz - 1] = '\0';
            volatile size_t n = len_fn(buf);
            (void)n;
            if ((i & 7) == 0) {
                (void)getpid_fn();
                (void)probe(buf);
            }
            release(buf);
            if (hardened && s == 1 && i < 260) {
                /* Adverse double-free crosses QuarantineController::EPOCH_INTERVAL (256)
                 * and exercises runtime_math transcendental controllers under load. */
                release(buf);
            }
        }

        int got_errno = errno;
#if defined(__x86_64__)
        uint32_t got_mxcsr = read_mxcsr_raw();
        uint16_t got_x87_sw = read_x87_sw_raw();
#endif
        if (s == 0) {
            EF_CHECK("errno_zero_preserved", got_errno == want_errno);
#if defined(__x86_64__)
            EF_CHECK("mxcsr_round_zero_preserved_s0", (got_mxcsr & 0x6000U) == 0x6000U);
            EF_CHECK("mxcsr_sticky_clean_s0", (got_mxcsr & 0x3fU) == 0U);
            EF_CHECK("x87_sticky_clean_s0", (got_x87_sw & 0x3fU) == 0U);
#endif
        } else if (s == 1) {
            EF_CHECK("errno_eagain_preserved_across_quarantine_epoch", got_errno == want_errno);
#if defined(__x86_64__)
            EF_CHECK("mxcsr_round_zero_preserved_s1", (got_mxcsr & 0x6000U) == 0x6000U);
            EF_CHECK("mxcsr_sticky_clean_s1", (got_mxcsr & 0x3fU) == 0U);
            EF_CHECK("x87_sticky_clean_s1", (got_x87_sw & 0x3fU) == 0U);
#endif
        } else {
            EF_CHECK("errno_enoent_preserved", got_errno == want_errno);
#if defined(__x86_64__)
            EF_CHECK("mxcsr_round_zero_preserved_s2", (got_mxcsr & 0x6000U) == 0x6000U);
            EF_CHECK("mxcsr_sticky_clean_s2", (got_mxcsr & 0x3fU) == 0U);
            EF_CHECK("x87_sticky_clean_s2", (got_x87_sw & 0x3fU) == 0U);
#endif
        }
        (void)sentinel_names;
    }

#if defined(__x86_64__)
    clear_x87_exceptions_raw();
    write_mxcsr_raw(saved_mxcsr);
#endif
    errno = 0;

    int ok = 1;
    for (int i = 0; i < count; i++) if (!passed[i]) ok = 0;
    printf("{\"case_id\":"); ws8_json_string(id);
    printf(",\"mode\":"); ws8_json_string(mode);
    printf(",\"checks\":[");
    for (int i = 0; i < count; i++) {
        printf("%s{\"name\":", i ? "," : ""); ws8_json_string(names[i]);
        printf(",\"passed\":%s}", passed[i] ? "true" : "false");
    }
    printf("],\"status\":\"%s\",\"executed\":%d}\n", ok ? "pass" : "fail", count);
#undef EF_CHECK
    return ok ? 0 : 1;
}

enum { trim_span = 2 * 1024 * 1024 };

/* mincore succeeds even for nonresident pages. Query saved integer addresses
 * only, never dereference a freed allocation. SIZE_MAX means the kernel didn't
 * confirm a whole mapping as either present or absent. */
static size_t trim_unmapped_bytes(const uintptr_t *bases, int count, size_t page) {
    unsigned char state[trim_span / 4096];
    size_t bytes = 0;
    for (int i = 0; i < count; ++i) {
        if (!mincore((void *)bases[i], trim_span, state)) continue;
        if (errno != ENOMEM) return SIZE_MAX;
        /* A single hole fails a range query. Require the whole mapping. */
        for (size_t offset = 0; offset < trim_span; offset += page) {
            if (!mincore((void *)(bases[i] + offset), page, state) || errno != ENOMEM) return SIZE_MAX;
        }
        bytes += trim_span;
    }
    return bytes;
}

/* Exercise the public release allocator without a test-only cache insertion.
 * The hardened arena holds up to 64 MiB in quarantine. Forty 2 MiB mappings
 * also allow the first evictions to pass the six retirement epochs. Keep all
 * allocations distinct until the free sequence so none can reuse a cached block.
 * The strict interposer delegates large allocations and has no such cache fill. */
static int check_trim(const char *library) {
    const char *mode = getenv("FRANKENLIBC_MODE");
    if (!mode || (strcmp(mode, "strict") && strcmp(mode, "hardened"))) return 2;
    int hardened = !strcmp(mode, "hardened");
    void *(*allocate)(size_t) = probe_symbol("malloc", library);
    void (*release)(void *) = probe_symbol("free", library);
    int (*trim)(size_t) = probe_symbol("malloc_trim", library);
    int (*ready)(void) = probe_symbol("__frankenlibc_is_runtime_ready", library);
    if (!allocate || !release || !trim || !ready || !ready()) return 2;

    enum { count = 40, payload = trim_span - 64 };
    unsigned char *blocks[count];
    uintptr_t bases[count];
    long page = sysconf(_SC_PAGESIZE);
    if (page < 4096 || trim_span % page) return 2;
    volatile unsigned char *live = allocate(256);
    if (!live) return 2;
    for (int i = 0; i < 256; ++i) live[i] = (unsigned char)i;
    for (int i = 0; hardened && i < count; ++i) {
        blocks[i] = allocate(payload);
        if (!blocks[i]) return 2;
        uintptr_t address = (uintptr_t)blocks[i];
        bases[i] = address - address % page;
        if (address - bases[i] > trim_span - payload) return 2;
        blocks[i][0] = 1;
        blocks[i][payload - 1] = 2;
    }

    /* Drain setup traffic, then make the empty observation. No logging or
     * allocation between the releasing call and its immediate retry. */
    trim(0);
    int empty = trim(0), result = 0, repeat = 0, failures = empty != 0;
    size_t unmapped = 0;
    int freed = 0;
    do {
        if (hardened) release(blocks[freed++]);
        if (trim_unmapped_bytes(bases, freed, page) != 0) return 3;
        result = trim(SIZE_MAX);
        unmapped = trim_unmapped_bytes(bases, freed, page);
        if (unmapped == SIZE_MAX) return 3;
        repeat = trim(0);
        if (trim_unmapped_bytes(bases, freed, page) != unmapped) return 3;
        failures += result != (unmapped != 0) || repeat != 0;
    } while (hardened && !unmapped && freed < count);

    int intact = 1;
    for (int i = 0; i < 256; ++i) intact &= live[i] == (unsigned char)i;
    for (int i = freed; hardened && i < count; ++i) {
        intact &= blocks[i][0] == 1 && blocks[i][payload - 1] == 2;
        release(blocks[i]);
    }
    release((void *)live);
    printf("malloc_trim: empty=%d released=%d repeat=%d unmapped=%zu intact=%d\n",
           empty, result, repeat, unmapped, intact);
    return failures || !intact || unmapped != (hardened ? trim_span : 0);
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "--check-trim")) {
        if (!allocator_provider_ok()) return 2;
        return check_trim(argv[2]);
    }
    if (argc == 3 && !strcmp(argv[1], "--check-cfree-lookup")) {
        return check_cfree_lookup(argv[2]);
    }
    if (argc == 3 && !strcmp(argv[1], "--print-canary-hex")) {
        return print_canary_hex(argv[2]);
    }
    if (argc == 4 && !strcmp(argv[1], "--ws8-case")) {
        return ws8_probe(argv[2], argv[3]);
    }
    if (argc == 4 && !strcmp(argv[1], "--healing-case")) {
        return healing_probe(argv[2], argv[3]);
    }
    if (argc == 4 && !strcmp(argv[1], "--canary-case")) {
        return canary_probe(argv[2], argv[3]);
    }
    if (argc == 4 && !strcmp(argv[1], "--errno-fenv-case")) {
        return errno_fenv_probe(argv[2], argv[3]);
    }
    if (argc != 1) return 2;
    if (!allocator_provider_ok()) return 2;
    int fails = 0;
    fails += test_malloc_free();
    fails += test_calloc_zeroed();
    fails += test_realloc_grow();
    fails += test_realloc_shrink();
    fails += test_malloc_zero();
    fails += test_realloc_null();

    if (fails) {
        fprintf(stderr, "fixture_malloc: %d FAILED\n", fails);
        return 1;
    }
    printf("fixture_malloc: PASS (6 tests)\n");
    return 0;
}
