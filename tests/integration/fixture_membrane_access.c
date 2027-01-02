#define _GNU_SOURCE
#include <argz.h>
#include <dlfcn.h>
#include <errno.h>
#include <gnu/libc-version.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>

/* Each invocation is a fresh LD_PRELOAD process. No access to a test hook is
 * required, and provider rejection happens before any fault injection. Build
 * with -fno-builtin: the operations must enter the exported libc functions.
 * Invalid accesses deliberately exercise the hardened contract, not ISO C. */
enum { CAPACITY = 64, COPY_SIZE = 8, HEADER_SIZE = 24 };

static void *(*allocate_bytes)(size_t);
static void (*release_bytes)(void *);
static void *(*copy_bytes)(void *, const void *, size_t);
static void *(*move_bytes)(void *, const void *, size_t);
static void *(*fill_bytes)(void *, int, size_t);
static int (*compare_bytes)(const void *, const void *, size_t);
static size_t (*string_length)(const char *);
static size_t (*bounded_length)(const char *, size_t);

static int same_file(const char *left, const char *right) {
    struct stat a, b;
    return left && right && stat(left, &a) == 0 && stat(right, &b) == 0 &&
           a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

static void *required_symbol(const char *name, const char *library) {
    void *address = dlsym(RTLD_DEFAULT, name);
    Dl_info info;
    if (!address || !dladdr(address, &info) || !same_file(library, info.dli_fname)) {
        fprintf(stderr, "provider rejection: %s is not from %s\n", name, library);
        exit(2);
    }
    return address;
}

static void store_pattern(volatile unsigned char *p, size_t n, unsigned char byte) {
    for (size_t i = 0; i < n; ++i) p[i] = byte;
}

static int matches(const volatile unsigned char *p, size_t n, unsigned char byte) {
    for (size_t i = 0; i < n; ++i) if (p[i] != byte) return 0;
    return 1;
}

static void bind_symbols(const char *library) {
    allocate_bytes = required_symbol("malloc", library);
    release_bytes = required_symbol("free", library);
    copy_bytes = required_symbol("memcpy", library);
    move_bytes = required_symbol("memmove", library);
    fill_bytes = required_symbol("memset", library);
    compare_bytes = required_symbol("memcmp", library);
    string_length = required_symbol("strlen", library);
    bounded_length = required_symbol("strnlen", library);
}

static void print_json_string(const char *text) {
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        if (*p == '"' || *p == '\\') putchar('\\');
        if (*p < 0x20) printf("\\u%04x", (unsigned)*p);
        else putchar(*p);
    }
    putchar('"');
}

static int report_benchmark(const char *library, int host, const char *operation,
                            unsigned long n, unsigned long iterations, int64_t elapsed,
                            uint64_t checksum, const int *values, size_t count) {
    if (elapsed <= 0) return 1;
    printf("{\"operation\":\"%s\",\"length\":%lu,\"iterations\":%lu,"
           "\"elapsed_ns\":%lld,\"checksum\":%llu,\"provider\":",
           operation, n, iterations, (long long)elapsed, (unsigned long long)checksum);
    print_json_string(library);
    if (values) {
        printf(",\"values\":[");
        for (size_t i = 0; i < count; ++i) printf("%s%d", i ? "," : "", values[i]);
        putchar(']');
    }
    /* Bind claim samples to their launch and CPU outside the timed interval.
     * The runtime's own exit summary supplies the mode for the same PID. */
    const char *trial = getenv("FLC_STEADY_TRIAL");
    if (trial) {
        int math = 0;
        if (!host) {
            int (*enabled)(void) = required_symbol("__frankenlibc_is_runtime_math_enabled", library);
            math = enabled();
        }
        printf(",\"pid\":%ld,\"cpu\":%d,\"math\":%d,\"trial\":", (long)getpid(), sched_getcpu(), math);
        print_json_string(trial);
    }
    printf(",\"glibc_version\":\"%s\"}\n", gnu_get_libc_version());
    return 0;
}

/* Preserve the entire C-locale result vector for independent replay. Only
 * the exported operation and its checksum belong inside the timed loop. */
static int benchmark_scalar(const char *library, int host, const char *operation,
                            unsigned long iterations) {
    static const char *const byte_ops[] = {
        "isalnum", "isalpha", "isdigit", "islower", "isprint", "ispunct",
        "isspace", "isupper", "isxdigit", "tolower", "toupper"
    };
    int (*byte_fn)(int) = NULL;
    for (size_t j = 0; j < sizeof byte_ops / sizeof *byte_ops; ++j)
        if (!strcmp(operation, byte_ops[j])) byte_fn = required_symbol(operation, library);
    wint_t (*widen)(int) = NULL;
    int (*narrow)(wint_t) = NULL;
    const unsigned short **(*classes)(void) = NULL;
    const int32_t **(*mapping)(void) = NULL;
    int *(*slot)(void) = NULL;
    const void *address = NULL;
    int values[384];
    size_t count = 257;
    if (byte_fn) {
        for (int c = -1; c <= 255; ++c) values[c + 1] = byte_fn(c);
    } else if (!strcmp(operation, "btowc")) {
        widen = required_symbol(operation, library);
        for (int c = -1; c <= 255; ++c) {
            wint_t value = widen(c);
            values[c + 1] = value == WEOF ? -1 : (int)value;
        }
    } else if (!strcmp(operation, "wctob")) {
        narrow = required_symbol(operation, library);
        values[0] = narrow(WEOF);
        for (int c = 0; c <= 255; ++c) values[c + 1] = narrow((wint_t)c);
    } else if (!strcmp(operation, "__ctype_b_loc")) {
        classes = required_symbol(operation, library);
        const unsigned short **p = classes();
        if (!p || !*p) return 1;
        address = p;
        count = 384;
        for (int c = -128; c <= 255; ++c) values[c + 128] = (*p)[c];
    } else if (!strcmp(operation, "__ctype_tolower_loc") || !strcmp(operation, "__ctype_toupper_loc")) {
        mapping = required_symbol(operation, library);
        const int32_t **p = mapping();
        if (!p || !*p) return 1;
        address = p;
        count = 384;
        for (int c = -128; c <= 255; ++c) values[c + 128] = (*p)[c];
    } else if (!strcmp(operation, "__errno_location") || !strcmp(operation, "__h_errno_location")) {
        int *(*err)(void) = required_symbol("__errno_location", library);
        int *(*herr)(void) = required_symbol("__h_errno_location", library);
        slot = !strcmp(operation, "__errno_location") ? err : herr;
        int *a = err(), *b = herr();
        if (!a || !b || a == b) return 1;
        int old_a = *a, old_b = *b;
        *a = 117;
        *b = 239;
        if (err() != a || herr() != b) return 1;
        values[0] = *a;
        values[1] = *b;
        *a = old_a;
        *b = old_b;
        count = 2;
        address = slot == err ? a : b;
    } else return 2;

    uint64_t checksum = 0;
    struct timespec start, finish;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) return 2;
    if (byte_fn) {
        for (unsigned long i = 0; i < iterations; ++i) checksum += (uint32_t)byte_fn(i & 255);
    } else if (widen) {
        for (unsigned long i = 0; i < iterations; ++i) checksum += (uint32_t)widen(i & 255);
    } else if (narrow) {
        for (unsigned long i = 0; i < iterations; ++i) checksum += (uint32_t)narrow(i & 255);
    } else if (classes) {
        for (unsigned long i = 0; i < iterations; ++i) checksum += classes() == address;
    } else if (mapping) {
        for (unsigned long i = 0; i < iterations; ++i) checksum += mapping() == address;
    } else {
        for (unsigned long i = 0; i < iterations; ++i) checksum += slot() == address;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &finish)) return 2;
    int64_t elapsed = (int64_t)(finish.tv_sec - start.tv_sec) * 1000000000 +
                      finish.tv_nsec - start.tv_nsec;
    return report_benchmark(library, host, operation, 0, iterations, elapsed, checksum, values, count);
}

static int position(const char *base, const void *result) {
    if (!result) return -1;
    uintptr_t offset = (uintptr_t)result - (uintptr_t)base;
    return offset < CAPACITY ? (int)offset : -2;
}

static int order(int result) {
    return (result > 0) - (result < 0);
}

/* Preserve both return values and both full buffers. Replay verifies them
 * independently, including tails, rather than trusting a producer verdict. */
static int benchmark_bytes(const char *library, int host, const char *operation,
                           unsigned long n, unsigned long iterations, char *src, char *dst) {
    const char *suffix = strchr(operation, '-');
    if (!suffix || (strcmp(suffix, "-stack") && strcmp(suffix, "-heap"))) return 2;
    for (size_t j = 0; j < CAPACITY; ++j) src[j] = j & 1 ? 'd' : 'a';
    if (n) src[n - 1] = 'B';
    src[n] = 0;
    if (!strncmp(operation, "argz_", 5) && n > 1) src[n / 2] = 0;

    char initial[CAPACITY];
    store_pattern((unsigned char *)initial, CAPACITY, 'g');
    int fold = !strncmp(operation, "strcasecmp-", 11) || !strncmp(operation, "strncasecmp-", 12);
    if (fold || !strncmp(operation, "strncmp-", 8) || !strncmp(operation, "strcoll-", 8) ||
        !strncmp(operation, "bcmp-", 5)) {
        for (size_t j = 0; j < n; ++j) initial[j] = fold ? (j & 1 ? 'D' : 'A') : src[j];
        if (n) initial[n - 1] = fold ? 'c' : 'C';
        initial[n] = 0;
    }
    const char *needle = n < 2 ? "B" : (n & 1 ? "dB" : "aB");
    const size_t needle_size = n < 2 ? 1 : 2;
    int values[2 + 2 * CAPACITY];
    uint64_t checksum = 0;
    struct timespec start, finish;
    /* Select once, before timing. Use the actual header prototype and a
     * volatile function pointer so the optimizer cannot hoist pure calls.
     * Warm both variants, then restore the destination before measuring. */
#define BATCH(symbol, expression)                                                         \
    if (!strcmp(operation, #symbol "-stack") || !strcmp(operation, #symbol "-heap")) {    \
        __typeof__(&symbol) volatile fn = required_symbol(#symbol, library);              \
        for (unsigned long i = 0; i < 2; ++i) {                                         \
            for (size_t j = 0; j < CAPACITY; ++j) dst[j] = initial[j];                  \
            values[i] = (expression);                                                    \
        }                                                                                \
        for (size_t j = 0; j < CAPACITY; ++j) dst[j] = initial[j];                      \
        if (clock_gettime(CLOCK_MONOTONIC, &start)) return 2;                            \
        for (unsigned long i = 0; i < iterations; ++i)                                  \
            checksum += (expression) == values[i & 1];                                  \
        if (clock_gettime(CLOCK_MONOTONIC, &finish)) return 2;                           \
    } else

    BATCH(memchr, position(src, fn(src, i & 1 ? 'Z' : 'B', n)))
    BATCH(memrchr, position(src, fn(src, i & 1 ? 'Z' : 'a', n)))
    BATCH(memmem, position(src, fn(src, n, i & 1 ? "ZZ" : needle, needle_size)))
    BATCH(strchr, position(src, fn(src, i & 1 ? 'Z' : 'B')))
    BATCH(index, position(src, fn(src, i & 1 ? 'Z' : 'B')))
    BATCH(strchrnul, position(src, fn(src, i & 1 ? 'Z' : 'B')))
    BATCH(strrchr, position(src, fn(src, i & 1 ? 'Z' : 'a')))
    BATCH(rindex, position(src, fn(src, i & 1 ? 'Z' : 'a')))
    BATCH(strpbrk, position(src, fn(src, i & 1 ? "YZ" : "BZ")))
    BATCH(strstr, position(src, fn(src, i & 1 ? "ZZ" : needle)))
    BATCH(strcasestr, position(src, fn(src, i & 1 ? "z" : "b")))
    BATCH(strspn, (int)fn(src, i & 1 ? "adB" : "ad"))
    BATCH(strcspn, (int)fn(src, i & 1 ? "Z" : "B"))
    BATCH(argz_count, (int)fn(src, n + 1))
    BATCH(argz_next, position(src, fn(src, n + 1, i & 1 ? src : NULL)))
    BATCH(bcmp, fn(src, i & 1 ? src : dst, n) != 0)
    BATCH(strncmp, order(i & 1 ? fn(dst, src, n) : fn(src, dst, n)))
    BATCH(strcasecmp, order(i & 1 ? fn(dst, src) : fn(src, dst)))
    BATCH(strncasecmp, order(i & 1 ? fn(dst, src, n) : fn(src, dst, n)))
    BATCH(strcoll, order(i & 1 ? fn(dst, src) : fn(src, dst)))
    BATCH(mempcpy, position(dst, fn(dst, src, n)))
    BATCH(memccpy, position(dst, fn(dst, src, 'B', n)))
    BATCH(strcpy, position(dst, fn(dst, src)))
    BATCH(stpcpy, position(dst, fn(dst, src)))
    BATCH(strncpy, position(dst, fn(dst, src, n)))
    BATCH(stpncpy, position(dst, fn(dst, src, n)))
    BATCH(strcat, (dst[0] = 0, position(dst, fn(dst, src))))
    BATCH(strncat, (dst[0] = 0, position(dst, fn(dst, src, n))))
    BATCH(strxfrm, (int)fn(dst, src, CAPACITY))
    BATCH(bcopy, (fn(src, dst, n), dst[0]))
    BATCH(bzero, (fn(dst, n), dst[0]))
    BATCH(explicit_bzero, (fn(dst, n), dst[0]))
    BATCH(swab, (fn(src, dst, (ssize_t)n), dst[0]))
    return 2;
    for (size_t j = 0; j < CAPACITY; ++j) {
        values[2 + j] = (unsigned char)src[j];
        values[2 + CAPACITY + j] = (unsigned char)dst[j];
    }
    int64_t elapsed = (int64_t)(finish.tv_sec - start.tv_sec) * 1000000000 +
                      finish.tv_nsec - start.tv_nsec;
    return report_benchmark(library, host, operation, n, iterations, elapsed, checksum,
                            values, sizeof values / sizeof *values);
}

static int wide_position(const wchar_t *base, const wchar_t *result) {
    if (!result) return -1;
    uintptr_t bytes = (uintptr_t)result - (uintptr_t)base;
    if (bytes >= CAPACITY * sizeof *base || bytes % sizeof *base) return -2;
    return (int)(bytes / sizeof *base);
}

/* Preserve whole wchar_t values. A byte count in place of an element
 * count, or a store that only changes the low byte, must be observable. */
static int benchmark_wide(const char *library, int host, const char *operation,
                          unsigned long n, unsigned long iterations, wchar_t *src, wchar_t *dst) {
    wchar_t initial[CAPACITY];
    int width = !strncmp(operation, "wcswidth-", 9);
    int move = !strncmp(operation, "wmemmove-", 9);
    for (size_t j = 0; j < CAPACITY; ++j) {
        src[j] = width ? L'a' : (j & 1 ? 0x1f642 : 0x03a9);
        initial[j] = move ? (j & 1 ? 0x03a9 : 0x1f642) : 0x25a1;
    }
    if (n) src[n - 1] = width ? L'B' : 0x4e2d;
    src[n] = 0;
    if (!strncmp(operation, "wcscmp-", 7) || !strncmp(operation, "wcsncmp-", 8) ||
        !strncmp(operation, "wmemcmp-", 8)) {
        for (size_t j = 0; j < n; ++j) initial[j] = src[j];
        if (n) initial[n - 1] = 0x4e2e;
        initial[n] = 0;
    }
    const wchar_t *needle = n < 2 ? L"\u4e2d" : src + n - 2;
    const size_t clipped = n ? n - 1 : 0;
    int values[2 + 2 * CAPACITY];
    uint64_t checksum = 0;
    struct timespec start, finish;
    BATCH(wcslen, (int)fn(src))
    BATCH(wcsnlen, (int)fn(src, i & 1 ? clipped : CAPACITY))
    BATCH(wcswidth, fn(src, i & 1 ? clipped : CAPACITY))
    BATCH(wcschr, wide_position(src, fn(src, i & 1 ? L'Z' : 0x4e2d)))
    BATCH(wcsrchr, wide_position(src, fn(src, i & 1 ? L'Z' : 0x03a9)))
    BATCH(wcsstr, wide_position(src, fn(src, i & 1 ? L"ZZ" : needle)))
    BATCH(wmemchr, wide_position(src, fn(src, i & 1 ? L'Z' : 0x4e2d, n)))
    BATCH(wcscmp, order(i & 1 ? fn(dst, src) : fn(src, dst)))
    BATCH(wcsncmp, order(fn(src, dst, i & 1 ? clipped : n)))
    BATCH(wmemcmp, order(i & 1 ? fn(dst, src, n) : fn(src, dst, n)))
    BATCH(wcscpy, wide_position(dst, fn(dst, src)))
    BATCH(wcsncpy, wide_position(dst, fn(dst, src, n + 2 <= CAPACITY ? n + 2 : n)))
    BATCH(wcscat, (dst[0] = 0, wide_position(dst, fn(dst, src))))
    BATCH(wmemcpy, wide_position(dst, fn(dst, src, n)))
    BATCH(wmemset, wide_position(dst, fn(dst, 0x1f642, n)))
    /* Shift right, then back left, so every pair still has distinct data. */
    BATCH(wmemmove, wide_position(dst, i & 1 ? fn(dst, dst + 1, n) : fn(dst + 1, dst, n)))
    return 2;
#undef BATCH
    for (size_t j = 0; j < CAPACITY; ++j) {
        values[2 + j] = src[j];
        values[2 + CAPACITY + j] = dst[j];
    }
    int64_t elapsed = (int64_t)(finish.tv_sec - start.tv_sec) * 1000000000 +
                      finish.tv_nsec - start.tv_nsec;
    return report_benchmark(library, host, operation, n, iterations, elapsed, checksum,
                            values, sizeof values / sizeof *values);
}

/* Valid warmed calls only. Fault probes below remain fresh/cold processes.
 * Every length is reported separately; a mixed-length average cannot hide a
 * short-call budget miss. Both heap allocation and operations use one provider. */
static int benchmark(const char *library, const char *operation,
                     const char *length_arg, const char *iterations_arg) {
    char *end;
    errno = 0;
    unsigned long n = strtoul(length_arg, &end, 10);
    if (errno || end == length_arg || *end || n >= CAPACITY || *length_arg == '-') return 2;
    errno = 0;
    unsigned long iterations = strtoul(iterations_arg, &end, 10);
    if (errno || end == iterations_arg || *end || !iterations || iterations > 100000000 ||
        *iterations_arg == '-') return 2;
    int length = strcmp(operation, "strlen-stack") == 0 || strcmp(operation, "strlen-heap") == 0;
    int compare = strcmp(operation, "memcmp-stack") == 0 || strcmp(operation, "memcmp-heap") == 0;
    int strings = strcmp(operation, "strcmp-stack") == 0 || strcmp(operation, "strcmp-heap") == 0;
    int copy = strcmp(operation, "memcpy-stack") == 0 || strcmp(operation, "memcpy-heap") == 0;
    int bounded = strcmp(operation, "strnlen-stack") == 0 || strcmp(operation, "strnlen-heap") == 0;
    int move = strcmp(operation, "memmove-stack") == 0 || strcmp(operation, "memmove-heap") == 0;
    int fill = strcmp(operation, "memset-stack") == 0 || strcmp(operation, "memset-heap") == 0;
    int heap = strstr(operation, "-heap") != NULL;
    int host = strcmp(library, "host") == 0;
    Dl_info info;
    if (host) {
        if (!dladdr(dlsym(RTLD_DEFAULT, "malloc"), &info) ||
            !strstr(info.dli_fname, "libc.so.6")) {
            fprintf(stderr, "provider rejection: host malloc is not GNU libc\n");
            return 2;
        }
        library = info.dli_fname;
    }
    if (!strchr(operation, '-'))
        return n ? 2 : benchmark_scalar(library, host, operation, iterations);
    bind_symbols(library);
    if (!strncmp(operation, "wcs", 3) || !strncmp(operation, "wmem", 4)) {
        wchar_t stack_src[CAPACITY], stack_dst[CAPACITY];
        wchar_t *src = heap ? allocate_bytes(sizeof stack_src) : stack_src;
        wchar_t *dst = heap ? allocate_bytes(sizeof stack_dst) : stack_dst;
        if (!src || !dst) { perror("wide benchmark malloc"); return 2; }
        int rc = benchmark_wide(library, host, operation, n, iterations, src, dst);
        if (heap) { release_bytes(src); release_bytes(dst); }
        return rc;
    }
    int (*compare_strings)(const char *, const char *) = NULL;
    if (strings) compare_strings = required_symbol("strcmp", library);
    unsigned char stack_left[CAPACITY], stack_right[CAPACITY];
    unsigned char *left = heap ? allocate_bytes(CAPACITY) : stack_left;
    unsigned char *right = heap ? allocate_bytes(CAPACITY) : stack_right;
    if (!left || !right) { perror("benchmark malloc"); return 2; }
    if (!(length || compare || strings || copy || bounded || move || fill)) {
        int rc = benchmark_bytes(library, host, operation, n, iterations, (char *)left, (char *)right);
        if (heap) { release_bytes(left); release_bytes(right); }
        return rc;
    }
    store_pattern(left, CAPACITY, 0x35);
    store_pattern(right, CAPACITY, 0x35);
    left[n] = right[n] = 0;
    if ((compare || strings) && n) right[n - 1] = 0x36;
    /* Resolve dispatch and warm validation before the timed interval. */
    if (length) (void)string_length((const char *)left);
    else if (bounded) {
        /* Require the bound to stop the scan even without a terminator. */
        left[n] = 0x35;
        (void)bounded_length((const char *)left, n);
    }
    else if (strings) (void)compare_strings((const char *)left, (const char *)right);
    else if (copy || move || fill) {
        if (fill) (void)fill_bytes(right, 0x35, n);
        else if (move) (void)move_bytes(right, left, n);
        else (void)copy_bytes(right, left, n);
        store_pattern(right, CAPACITY, 0x67);
    } else (void)compare_bytes(left, right, n);
    struct timespec start, finish;
    if (clock_gettime(CLOCK_MONOTONIC, &start)) { perror("clock_gettime"); return 2; }
    uint64_t checksum = 0;
    unsigned long mismatches = 0;
    if (length) {
        for (unsigned long i = 0; i < iterations; ++i)
            checksum += string_length((const char *)left);
    } else if (bounded) {
        for (unsigned long i = 0; i < iterations; ++i)
            checksum += bounded_length((const char *)left, n);
    } else if (fill) {
        for (unsigned long i = 0; i < iterations; ++i)
            checksum += fill_bytes(right, 0x35, n) == right;
    } else if (move) {
        for (unsigned long i = 0; i < iterations; ++i)
            checksum += move_bytes(right, left, n) == right;
    } else if (copy) {
        for (unsigned long i = 0; i < iterations; ++i)
            checksum += copy_bytes(right, left, n) == right;
    } else if (strings) {
        const char *a = (const char *)left, *b = (const char *)right;
        for (unsigned long i = 0; i < iterations; ++i) {
            int result = (i & 1) ? compare_strings(b, a) : compare_strings(a, b);
            checksum += n ? ((i & 1) ? result > 0 : result < 0) : result == 0;
        }
    } else {
        for (unsigned long i = 0; i < iterations; ++i) {
            int result = (i & 1) ? compare_bytes(right, left, n) : compare_bytes(left, right, n);
            checksum += result > 0;
            mismatches += n ? ((i & 1) ? result <= 0 : result >= 0) : result != 0;
        }
    }
    if (clock_gettime(CLOCK_MONOTONIC, &finish)) { perror("clock_gettime"); return 2; }
    int64_t elapsed = (int64_t)(finish.tv_sec - start.tv_sec) * 1000000000 +
                      finish.tv_nsec - start.tv_nsec;
    uint64_t expected = compare ? (n ? iterations / 2 : 0) : iterations;
    if (length || bounded) expected = (uint64_t)n * iterations;
    int bytes_ok = !(copy || move || fill) ||
                   (matches(right, n, 0x35) && matches(right + n, CAPACITY - n, 0x67) &&
                    matches(left, n, 0x35) && left[n] == 0);
    if (heap) { release_bytes(left); release_bytes(right); }
    if (checksum != expected || mismatches || !bytes_ok || elapsed <= 0) {
        fprintf(stderr, "benchmark result mismatch or nonpositive clock interval\n");
        return 1;
    }
    return report_benchmark(library, host, operation, n, iterations, elapsed, checksum, NULL, 0);
}

int main(int argc, char **argv) {
    if (argc == 6 && strcmp(argv[2], "benchmark") == 0)
        return benchmark(argv[1], argv[3], argv[4], argv[5]);
    if (argc != 4) {
        fprintf(stderr, "usage: %s LIBRARY OPERATION valid|header|canary|end|quarantine\n", argv[0]);
        fprintf(stderr, "       %s LIBRARY|host benchmark OPERATION LENGTH ITERATIONS\n", argv[0]);
        return 2;
    }
    const char *library = argv[1], *operation = argv[2], *fault = argv[3];
    int valid = strcmp(fault, "valid") == 0;
    int header = strcmp(fault, "header") == 0;
    int canary = strcmp(fault, "canary") == 0;
    int end = strcmp(fault, "end") == 0;
    int quarantine = strcmp(fault, "quarantine") == 0;
    int copying = strcmp(operation, "memcpy-dst") == 0 || strcmp(operation, "memcpy-src") == 0;
    int moving = strcmp(operation, "memmove-dst") == 0 || strcmp(operation, "memmove-src") == 0;
    int filling = strcmp(operation, "memset") == 0;
    int comparing = strcmp(operation, "memcmp-lhs") == 0 || strcmp(operation, "memcmp-rhs") == 0;
    int compare_rhs = strcmp(operation, "memcmp-rhs") == 0;
    int length = strcmp(operation, "strlen") == 0;
    int bounded = strcmp(operation, "strnlen") == 0;
    int source = strcmp(operation, "memcpy-src") == 0 || strcmp(operation, "memmove-src") == 0;
    if (!(valid || header || canary || end || quarantine) ||
        !(copying || moving || filling || comparing || length || bounded) ||
        (quarantine && !(source || comparing || length || bounded)) ||
        (end && !(copying || moving || filling || comparing))) {
        fprintf(stderr, "unsupported probe combination\n");
        return 2;
    }
    const char *mode = getenv("FRANKENLIBC_MODE");
    if (!valid && (!mode || strcmp(mode, "hardened") != 0)) {
        fprintf(stderr, "fault injection requires explicit hardened mode\n");
        return 2;
    }
    bind_symbols(library);

    unsigned char *p = allocate_bytes(CAPACITY);
    if (!p) { perror("malloc"); return 2; }
    store_pattern(p, CAPACITY, 0x35);
    p[CAPACITY - 1] = 0;
    unsigned char input[COPY_SIZE], output[COPY_SIZE];
    store_pattern(input, COPY_SIZE, 0xC7);
    store_pattern(output, COPY_SIZE, 0x6B);

    /* Do not warm the allocation's validation cache before corrupting it. */
    volatile unsigned char *metadata = NULL;
    unsigned char saved = 0, tail[COPY_SIZE];
    if (header || canary) {
        metadata = header ? p - HEADER_SIZE : p + CAPACITY;
        saved = *metadata;
        *metadata = (unsigned char)(saved ^ 1);
    }
    if (end) for (size_t i = 0; i < COPY_SIZE; ++i) tail[i] = ((volatile unsigned char *)p)[CAPACITY + i];
    unsigned char *access = end ? p + CAPACITY : p;
    if (quarantine) release_bytes(p);

    int ok = 1;
    if (length || bounded) {
        size_t actual = length ? string_length((const char *)access) : bounded_length((const char *)access, 32);
        size_t expected = valid ? (length ? CAPACITY - 1 : 32) : 0;
        ok = actual == expected;
    } else if (comparing) {
        const void *left = compare_rhs ? input : access;
        const void *right = compare_rhs ? access : input;
        int result = compare_bytes(left, right, COPY_SIZE);
        /* Valid operands differ in the first byte (0x35 versus 0xC7).
         * A denied/clamped-to-zero operand must instead yield the safe default,
         * in either position, without reading corrupt or quarantined storage. */
        ok = valid ? (compare_rhs ? result > 0 : result < 0) : result == 0;
    } else {
        void *destination = source ? output : access;
        const void *origin = source ? access : input;
        void *result = filling ? fill_bytes(destination, 0xC7, COPY_SIZE) :
                       copying ? copy_bytes(destination, origin, COPY_SIZE) :
                                 move_bytes(destination, origin, COPY_SIZE);
        ok = result == destination;
        if (source) ok = ok && matches(output, COPY_SIZE, valid ? 0x35 : 0x6B);
        else if (!end) ok = ok && matches(p, COPY_SIZE, valid ? 0xC7 : 0x35);
    }
    if (end) {
        for (size_t i = 0; i < COPY_SIZE; ++i) {
            ok = ok && ((volatile unsigned char *)p)[CAPACITY + i] == tail[i];
            ((volatile unsigned char *)p)[CAPACITY + i] = tail[i];
        }
    }
    if (metadata) *metadata = saved;
    if (!quarantine) release_bytes(p);
    printf("operation=%s fault=%s result=%s\n", operation, fault, ok ? "pass" : "FAIL");
    return ok ? 0 : 1;
}
