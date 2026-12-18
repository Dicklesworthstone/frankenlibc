/* fixture_stdio_printf.c — stdio phase-2 printf-family operations under LD_PRELOAD
 * Part of frankenlibc C fixture suite.
 * Exit 0 = PASS, nonzero = FAIL with diagnostic to stderr.
 */
#define _GNU_SOURCE 1
#include <dlfcn.h>
#include <errno.h>
#include <fenv.h>
#include <fcntl.h>
#include <float.h>
#include <limits.h>
#include <locale.h>
#include <stdint.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <printf.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wchar.h>

/* Retain scratch files when the caller forbids deletion. This changes only
 * cleanup: every persisted-output and return-value assertion still runs. */
static void cleanup_temp_path(const char *path) {
    const char *preserve = getenv("FRANKENLIBC_TEST_PRESERVE_FILES");
    if (preserve == NULL || strcmp(preserve, "1") != 0) unlink(path);
}

static int make_temp_path(char path[static 72]) {
    static const char pattern[] = "/tmp/frankenlibc_fixture_stdio_printf_XXXXXX";
    _Static_assert(sizeof pattern <= 72, "fixture path exceeds caller buffer");
    memcpy(path, pattern, sizeof pattern);
    int fd = mkstemp(path);
    if (fd < 0) {
        fprintf(stderr, "FAIL: mkstemp: %s\n", strerror(errno));
        return 1;
    }
    close(fd);
    return 0;
}

static int read_file_exact(const char *path, char *buf, size_t cap) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        fprintf(stderr, "FAIL: fopen read '%s': %s\n", path, strerror(errno));
        return -1;
    }
    size_t n = fread(buf, 1, cap - 1, fp);
    if (ferror(fp)) {
        fprintf(stderr, "FAIL: fread '%s': %s\n", path, strerror(errno));
        fclose(fp);
        return -1;
    }
    buf[n] = '\0';
    fclose(fp);
    return (int)n;
}

/* The system headers may turn a normal call into __*_chk. Keep that run,
 * then repeat each contract through its actual public ABI relocation. The
 * volatile pointer prevents the compiler from folding that call back into
 * a builtin. Only the single-threaded default entrypoint sets the pointers. */
#define PRINTF_CONTRACTS(X) \
    X(snprintf) X(sprintf) X(fprintf) X(printf) X(dprintf) X(asprintf) \
    X(vsnprintf) X(vsprintf) X(vdprintf) X(vasprintf)
#define DECLARE_BINDING(name) static __typeof__(&name) volatile direct_##name;
PRINTF_CONTRACTS(DECLARE_BINDING)
#undef DECLARE_BINDING
#define CONTRACT_CALL(name, ...) \
    (direct_##name ? direct_##name(__VA_ARGS__) : name(__VA_ARGS__))

static int call_vsnprintf(char *buf, size_t size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int rc = CONTRACT_CALL(vsnprintf, buf, size, fmt, ap);
    va_end(ap);
    return rc;
}

static int call_vsprintf(char *buf, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int rc = CONTRACT_CALL(vsprintf, buf, fmt, ap);
    va_end(ap);
    return rc;
}

static int call_vdprintf(int fd, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int rc = CONTRACT_CALL(vdprintf, fd, fmt, ap);
    va_end(ap);
    return rc;
}

static int call_vasprintf(char **out, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int rc = CONTRACT_CALL(vasprintf, out, fmt, ap);
    va_end(ap);
    return rc;
}

static int call_vfprintf(FILE *fp, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int rc = vfprintf(fp, fmt, ap);
    va_end(ap);
    return rc;
}

static int call_vswprintf(wchar_t *buf, size_t size, const wchar_t *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int rc = vswprintf(buf, size, fmt, ap);
    va_end(ap);
    return rc;
}

/* The public ABI is independent of the Rust fixture adapter, which uses
 * snprintf for both families. Both formats are read-only and emit at most
 * five bytes before the terminator. */
static int check_printf_count_writes(int bounded) {
    static const char *const formats[] = {"%n", "hello%n"};
    for (int i = 0; i < 2; ++i) {
        int counts[3] = {INT_MIN, -1, INT_MAX};
        char out[8];
        memset(out, 0x5a, sizeof(out));
        errno = 0;
        int rc = bounded
            ? direct_snprintf(out + 1, 6, formats[i], &counts[1])
            : direct_sprintf(out + 1, formats[i], &counts[1]);
        int saved_errno = errno;
        int want = i ? 5 : 0;
        if (rc != want || saved_errno != 0 || counts[1] != want ||
            counts[0] != INT_MIN || counts[2] != INT_MAX ||
            out[0] != 0x5a || out[7] != 0x5a ||
            memcmp(out + 1, i ? "hello" : "", (size_t)want + 1) != 0) {
            fprintf(stderr, "FAIL: %s case=%d rc=%d errno=%d count=%d guards=%d,%d\n",
                    bounded ? "snprintf" : "sprintf", i, rc, saved_errno,
                    counts[1], counts[0], counts[2]);
            return 1;
        }
    }
    return 0;
}

static int test_snprintf_contracts(void) {
    char buf[5] = {0};
    int rc = CONTRACT_CALL(snprintf, buf, sizeof(buf), "abcdef");
    if (rc != 6) {
        fprintf(stderr, "FAIL: snprintf length expected 6 got %d\n", rc);
        return 1;
    }
    if (strcmp(buf, "abcd") != 0) {
        fprintf(stderr, "FAIL: snprintf truncation mismatch got '%s'\n", buf);
        return 1;
    }

    rc = CONTRACT_CALL(snprintf, NULL, 0, "xyz=%d", 9);
    if (rc != 5) {
        fprintf(stderr, "FAIL: snprintf(NULL,0,...) expected 5 got %d\n", rc);
        return 1;
    }
    return direct_snprintf ? check_printf_count_writes(1) : 0;
}

static int test_sprintf_contracts(void) {
    char buf[64] = {0};
    int rc = CONTRACT_CALL(sprintf, buf, "x=%d %s", 17, "ok");
    if (rc != 7) {
        fprintf(stderr, "FAIL: sprintf length expected 7 got %d\n", rc);
        return 1;
    }
    if (strcmp(buf, "x=17 ok") != 0) {
        fprintf(stderr, "FAIL: sprintf output mismatch got '%s'\n", buf);
        return 1;
    }
    return direct_sprintf ? check_printf_count_writes(0) : 0;
}

static int test_vsnprintf_contracts(void) {
    char buf[6] = {0};
    int rc = call_vsnprintf(buf, sizeof(buf), "v-%d-%s", 12, "xy");
    if (rc != 7) {
        fprintf(stderr, "FAIL: vsnprintf length expected 7 got %d\n", rc);
        return 1;
    }
    if (strcmp(buf, "v-12-") != 0) {
        fprintf(stderr, "FAIL: vsnprintf truncation mismatch got '%s'\n", buf);
        return 1;
    }

    rc = call_vsnprintf(NULL, 0, "x=%d", 7);
    if (rc != 3) {
        fprintf(stderr, "FAIL: vsnprintf(NULL,0,...) expected 3 got %d\n", rc);
        return 1;
    }
    return 0;
}

static int test_vsprintf_contracts(void) {
    char buf[64] = {0};
    int rc = call_vsprintf(buf, "vsprintf:%u:%c", 5u, 'Q');
    if (rc != 12) {
        fprintf(stderr, "FAIL: vsprintf length expected 12 got %d\n", rc);
        return 1;
    }
    if (strcmp(buf, "vsprintf:5:Q") != 0) {
        fprintf(stderr, "FAIL: vsprintf output mismatch got '%s'\n", buf);
        return 1;
    }
    return 0;
}

static int test_fprintf_contracts(void) {
    char path[72];
    if (make_temp_path(path) != 0) {
        return 1;
    }

    FILE *fp = fopen(path, "w+");
    if (fp == NULL) {
        fprintf(stderr, "FAIL: fopen w+ for fprintf: %s\n", strerror(errno));
        cleanup_temp_path(path);
        return 1;
    }

    int rc = CONTRACT_CALL(fprintf, fp, "v=%u:%c", 42u, 'Z');
    if (rc != 6) {
        fprintf(stderr, "FAIL: fprintf length expected 6 got %d\n", rc);
        fclose(fp);
        cleanup_temp_path(path);
        return 1;
    }

    if (fflush(fp) != 0 || fclose(fp) != 0) {
        fprintf(stderr, "FAIL: fflush/fclose after fprintf failed\n");
        cleanup_temp_path(path);
        return 1;
    }

    char out[32] = {0};
    if (read_file_exact(path, out, sizeof(out)) < 0) {
        cleanup_temp_path(path);
        return 1;
    }
    if (strcmp(out, "v=42:Z") != 0) {
        fprintf(stderr, "FAIL: fprintf persisted output mismatch got '%s'\n", out);
        cleanup_temp_path(path);
        return 1;
    }

    cleanup_temp_path(path);
    return 0;
}

static int test_printf_redirect_contracts(void) {
    char path[72];
    if (make_temp_path(path) != 0) {
        return 1;
    }

    int out_fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (out_fd < 0) {
        fprintf(stderr, "FAIL: open redirect path: %s\n", strerror(errno));
        cleanup_temp_path(path);
        return 1;
    }

    int saved_stdout = dup(STDOUT_FILENO);
    if (saved_stdout < 0) {
        fprintf(stderr, "FAIL: dup stdout: %s\n", strerror(errno));
        close(out_fd);
        cleanup_temp_path(path);
        return 1;
    }

    if (dup2(out_fd, STDOUT_FILENO) < 0) {
        fprintf(stderr, "FAIL: dup2 redirect stdout: %s\n", strerror(errno));
        close(saved_stdout);
        close(out_fd);
        cleanup_temp_path(path);
        return 1;
    }
    close(out_fd);

    int rc = CONTRACT_CALL(printf, "p=%d", 91);
    if (rc != 4) {
        fprintf(stderr, "FAIL: printf length expected 4 got %d\n", rc);
        dup2(saved_stdout, STDOUT_FILENO);
        close(saved_stdout);
        cleanup_temp_path(path);
        return 1;
    }
    fflush(stdout);

    if (dup2(saved_stdout, STDOUT_FILENO) < 0) {
        fprintf(stderr, "FAIL: dup2 restore stdout: %s\n", strerror(errno));
        close(saved_stdout);
        cleanup_temp_path(path);
        return 1;
    }
    close(saved_stdout);

    char out[32] = {0};
    if (read_file_exact(path, out, sizeof(out)) < 0) {
        cleanup_temp_path(path);
        return 1;
    }
    if (strcmp(out, "p=91") != 0) {
        fprintf(stderr, "FAIL: printf redirected output mismatch got '%s'\n", out);
        cleanup_temp_path(path);
        return 1;
    }

    cleanup_temp_path(path);
    return 0;
}

static int test_dprintf_contracts(void) {
    char path[72];
    if (make_temp_path(path) != 0) {
        return 1;
    }

    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (fd < 0) {
        fprintf(stderr, "FAIL: open for dprintf: %s\n", strerror(errno));
        cleanup_temp_path(path);
        return 1;
    }

    int rc = CONTRACT_CALL(dprintf, fd, "dprintf-%u", 77u);
    if (rc != 10) {
        fprintf(stderr, "FAIL: dprintf length expected 10 got %d\n", rc);
        close(fd);
        cleanup_temp_path(path);
        return 1;
    }
    close(fd);

    char out[32] = {0};
    if (read_file_exact(path, out, sizeof(out)) < 0) {
        cleanup_temp_path(path);
        return 1;
    }
    if (strcmp(out, "dprintf-77") != 0) {
        fprintf(stderr, "FAIL: dprintf output mismatch got '%s'\n", out);
        cleanup_temp_path(path);
        return 1;
    }

    cleanup_temp_path(path);
    return 0;
}

static int test_vdprintf_contracts(void) {
    char path[72];
    if (make_temp_path(path) != 0) {
        return 1;
    }

    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (fd < 0) {
        fprintf(stderr, "FAIL: open for vdprintf: %s\n", strerror(errno));
        cleanup_temp_path(path);
        return 1;
    }

    int rc = call_vdprintf(fd, "vdp-%u", 66u);
    if (rc != 6) {
        fprintf(stderr, "FAIL: vdprintf length expected 6 got %d\n", rc);
        close(fd);
        cleanup_temp_path(path);
        return 1;
    }
    close(fd);

    char out[32] = {0};
    if (read_file_exact(path, out, sizeof(out)) < 0) {
        cleanup_temp_path(path);
        return 1;
    }
    if (strcmp(out, "vdp-66") != 0) {
        fprintf(stderr, "FAIL: vdprintf output mismatch got '%s'\n", out);
        cleanup_temp_path(path);
        return 1;
    }

    cleanup_temp_path(path);
    return 0;
}

static int test_asprintf_contracts(void) {
    char *out = NULL;
    int rc = CONTRACT_CALL(asprintf, &out, "asprintf-%d:%s", 55, "ok");
    if (rc != 14) {
        fprintf(stderr, "FAIL: asprintf length expected 14 got %d\n", rc);
        free(out);
        return 1;
    }
    if (out == NULL) {
        fprintf(stderr, "FAIL: asprintf returned NULL output pointer\n");
        return 1;
    }
    if (strcmp(out, "asprintf-55:ok") != 0) {
        fprintf(stderr, "FAIL: asprintf output mismatch got '%s'\n", out);
        free(out);
        return 1;
    }
    free(out);
    return 0;
}

static int test_vasprintf_contracts(void) {
    char *out = NULL;
    int rc = call_vasprintf(&out, "vasprintf-%u:%s", 66u, "ok");
    if (rc != 15) {
        fprintf(stderr, "FAIL: vasprintf length expected 15 got %d\n", rc);
        free(out);
        return 1;
    }
    if (out == NULL) {
        fprintf(stderr, "FAIL: vasprintf returned NULL output pointer\n");
        return 1;
    }
    if (strcmp(out, "vasprintf-66:ok") != 0) {
        fprintf(stderr, "FAIL: vasprintf output mismatch got '%s'\n", out);
        free(out);
        return 1;
    }
    free(out);
    return 0;
}

/* Direct calls exercise the GNU callbacks independently of registration.  The
 * same executable runs against glibc and each candidate; output includes return
 * values, write bounds, and bytes so a plausible-looking string cannot pass. */
static int check_gnu_provider(const char *name) {
    const char *expected = getenv("FRANKENLIBC_TEST_LIBRARY");
    if (!expected) return 0;
    Dl_info info;
    struct stat actual, wanted;
    void *symbol = dlsym(RTLD_DEFAULT, name);
    if (!symbol || !dladdr(symbol, &info) || stat(info.dli_fname, &actual) ||
        stat(expected, &wanted) || actual.st_dev != wanted.st_dev ||
        actual.st_ino != wanted.st_ino) {
        fprintf(stderr, "FAIL: wrong provider for %s\n", name);
        return 1;
    }
    return 0;
}

/* Observe the argument actually passed by the case dispatcher. Zero-size
 * calls have identical return values and writes for both pointer classes. */
static __attribute__((noinline)) int route_decimal(char *dst, size_t cap,
                                                  const char *fmt, int *is_null) {
    *is_null = dst == NULL;
    if (!dst && cap) return -1;
    return direct_snprintf(dst, cap, fmt, 12345);
}

/* These are deliberately closed, typed calls. Never forward a fixture's
 * format or arguments to sprintf. The longest output is 20 bytes (a unit
 * digit, decimal point and 18 fractional digits) plus its terminator. */
static int printf_routes(void) {
    const char *version;
#if defined(__x86_64__)
    version = "GLIBC_2.2.5";
#elif defined(__aarch64__)
    version = "GLIBC_2.17";
#else
    fputs("unsupported printf route target\n", stderr);
    return 77;
#endif
    if (!setlocale(LC_ALL, "C") || LDBL_MANT_DIG < 61) return 77;
    direct_sprintf = &sprintf;
    direct_snprintf = &snprintf;
    const int candidate = getenv("FRANKENLIBC_TEST_LIBRARY") != NULL;
    enum { LITERAL, ESCAPED, DOUBLE, EXTENDED, INTERIOR, COUNT, NULL_ZERO,
           LIVE_ZERO, EXACT, TRUNCATED };
    static const struct {
        const char *fmt, *types, *expected;
        size_t length;
    } cases[] = {
        [LITERAL] = {"HELLO", "none", "HELLO", 5},
        [ESCAPED] = {"L%%L", "none", "L%L", 3},
        [DOUBLE] = {"%.2f", "double", "1.25", 4},
        [EXTENDED] = {"%.18Lf", "long-double", "1.000000000000000001", 20},
        [INTERIOR] = {"A%cB", "int", "A\0B", 3},
        [COUNT] = {"HELLO%n", "int*", "HELLO", 5},
        [NULL_ZERO] = {"%d", "int", "12345", 5},
        [LIVE_ZERO] = {"%d", "int", "12345", 5},
        [EXACT] = {"%d", "int", "12345", 5},
        [TRUNCATED] = {"%d", "int", "12345", 5},
    };
    int failures = 0;
    for (int bounded = 0; bounded <= 1; ++bounded) {
        const char *name = bounded ? "snprintf" : "sprintf";
        void *entry = bounded ? (void *)direct_snprintf : (void *)direct_sprintf;
        if (check_gnu_provider(name) || dlsym(RTLD_DEFAULT, name) != entry ||
            (!candidate && dlvsym(RTLD_DEFAULT, name, version) != entry)) {
            fprintf(stderr, "FAIL: wrong provider or version for %s\n", name);
            return 2;
        }
        for (int i = LITERAL; i <= (bounded ? TRUNCATED : COUNT); ++i) {
            char out[66], expected[sizeof out];
            memset(out, 0x5a, sizeof out);
            memset(expected, 0x5a, sizeof expected);
            char *dst = i == NULL_ZERO ? NULL : out + 1;
            size_t cap = (i == NULL_ZERO || i == LIVE_ZERO) ? 0 :
                         i == EXACT ? 6 : i == TRUNCATED ? 3 : sizeof out - 2;
            const char *fmt = cases[i].fmt;
            size_t length = cases[i].length;
            if (length > sizeof out - 3) return 2;
            if (cap) {
                size_t n = length < cap ? length : cap - 1;
                memcpy(expected + 1, cases[i].expected, n);
                expected[1 + n] = '\0';
            }
            int counts[] = {INT_MIN, -1, INT_MAX};
            int is_null = dst == NULL;
            int rc;
            errno = 0;
#define TYPED_CALL(value) (bounded ? direct_snprintf(dst, cap, fmt, (value)) \
                                   : direct_sprintf(dst, fmt, (value)))
            switch (i) {
                case LITERAL: case ESCAPED:
                    rc = bounded ? direct_snprintf(dst, cap, fmt) : direct_sprintf(dst, fmt);
                    break;
                case DOUBLE: rc = TYPED_CALL(1.25); break;
                /* This low bit would be lost if the argument passed through double. */
                case EXTENDED: rc = TYPED_CALL(0x1.000000000000001p+0L); break;
                case INTERIOR: rc = TYPED_CALL(0); break;
                case COUNT: rc = TYPED_CALL(&counts[1]); break;
                default: rc = route_decimal(dst, cap, fmt, &is_null); break;
            }
#undef TYPED_CALL
            int saved_errno = errno;
            size_t offset = 0;
            while (offset < sizeof out && out[offset] == expected[offset]) ++offset;
            /* Keep all bytes including the leading guard and untouched suffix. */
            printf("%s\t%d\t%s\t%s\t%zu\t%s\t%d\t%d\t%d\t", name, i, fmt,
                   cases[i].types, cap, is_null ? "null" : "live", rc, saved_errno, counts[1]);
            for (size_t j = 0; j < sizeof out; ++j) printf("%02x", (unsigned)(unsigned char)out[j]);
            putchar('\n');
            if (is_null != (i == NULL_ZERO) || offset != sizeof out || rc != (int)length || saved_errno ||
                counts[0] != INT_MIN || counts[2] != INT_MAX ||
                counts[1] != (i == COUNT ? 5 : -1)) {
                fprintf(stderr, "FAIL: %s case=%d type=%s first_storage_difference=%zd "
                        "rc=%d errno=%d count=%d\n", name, i, cases[i].types,
                        offset == sizeof out ? (ssize_t)-1 : (ssize_t)offset,
                        rc, saved_errno, counts[1]);
                ++failures;
            }
        }
    }
    return failures != 0;
}

static int gnu_types(void) {
    if (check_gnu_provider("parse_printf_format") ||
        check_gnu_provider("printf_size_info")) return 1;
    static const char *formats[] = {
        "%d %i %u %o %x %X %b %B", "%hhd %hd %ld %lld %jd %zd %td %qd %Ld",
        "%c %lc %C %s %ls %S %p", "%f %lf %Lf %a %La",
        "%n %hhn %hn %ln %lln %zn %Ln", "%*.*f", "%3$*2$.*1$f",
        "%2$s %1$d %2$s", "%5$d", "%% %m %Q", "%*Q %.*m %d",
        "%Iu %'d", "%w8d %w16d %w32d %w64d %wf16d", "end%", "%0$d",
        "%2$*4$d %1$s", "%2$d %2$f", "%*2$d %d",
        "%5$Q %3$m %2$%", "%4$*2$Q %1$s", "%2147483648$d",
        "%hhf %hf %llf %qf"
    };
    for (size_t f = 0; f < sizeof(formats) / sizeof(formats[0]); ++f) {
        for (size_t cap = 0; cap <= 12; ++cap) {
            int types[14];
            for (size_t k = 0; k < 14; ++k) types[k] = -77;
            size_t count = parse_printf_format(formats[f], cap, types);
            printf("types:%zu:%zu:%zu", f, cap, count);
            for (size_t k = 0; k < 14; ++k) printf(":%d", types[k]);
            putchar('\n');
        }
    }
    struct printf_info info = {0};
    for (unsigned flags = 0; flags < 4; ++flags) {
        info.is_long_double = flags & 1;
        info.is_binary128 = (flags >> 1) & 1;
        for (size_t cap = 0; cap < 3; ++cap) {
            int types[3] = {-77, -77, -77};
            int rc = printf_size_info(&info, cap, types);
            printf("info:%u:%zu:%d:%d:%d:%d\n", flags, cap, rc,
                   types[0], types[1], types[2]);
        }
    }
    return 0;
}

static int gnu_sizes(void) {
    if (check_gnu_provider("printf_size")) return 1;
    static const long double values[] = {
        0.0L, -0.0L, 1.0L, 999.9995L, 1000.0L, 1023.9995L, 1024.0L,
        1048576.0L, -1048576.0L, 1e30L, INFINITY, -INFINITY, NAN,
        3.141592653589793238512809L, 1e400L
    };
    for (unsigned kind = 0; kind < 3; ++kind) {
        for (size_t v = 0; v < sizeof(values) / sizeof(values[0]); ++v) {
            for (unsigned style = 0; style < 26; ++style) {
                if (style >= 24 && v != 6) continue;
                struct printf_info info = {0};
                info.prec = style >= 24 ? 65535 + (int)(style - 24) :
                            style < 8 ? -1 : style >= 16 ? 25 : (int)(style % 4);
                info.width = style % 4 ? 16 : 0;
                info.spec = style & 1 ? L'S' : L's';
                info.pad = style & 2 ? L'0' : L' ';
                info.left = (style >> 2) & 1;
                info.showsign = (style >> 3) & 1;
                info.space = style == 3;
                info.alt = style == 4;
                info.group = style == 5;
                info.is_long_double = kind == 1;
                info.is_binary128 = kind == 2;
                double d = (double)values[v];
                long double ld = values[v];
                _Float128 q = (_Float128)values[v];
                if (v == 13) q = 3.141592653589793238462643383279502884197F128;
                const void *arg = kind == 0 ? (void *)&d :
                                  kind == 1 ? (void *)&ld : (void *)&q;
                for (unsigned wide = 0; wide < 2; ++wide) {
                    char *bytes = NULL;
                    wchar_t *chars = NULL;
                    size_t count = 0;
                    FILE *fp = wide ? open_wmemstream(&chars, &count) :
                                      open_memstream(&bytes, &count);
                    if (!fp) return 1;
                    info.wide = wide;
                    errno = 0;
                    int rc = printf_size(fp, &info, &arg);
                    int err = errno;
                    if (fclose(fp)) return 1;
                    printf("size:%u:%zu:%u:%u:%d:%d:%zu:", kind, v, style,
                           wide, rc, err, count);
                    for (size_t k = 0; k < count; ++k)
                        printf("%02x", wide ? (unsigned)chars[k] :
                               (unsigned)(unsigned char)bytes[k]);
                    putchar('\n');
                    free(bytes);
                    free(chars);
                }
            }
        }
    }
    return 0;
}

static int gnu_size_errors(void) {
    if (check_gnu_provider("printf_size")) return 1;
    for (unsigned wide = 0; wide < 2; ++wide) {
        for (unsigned broken = 0; broken < 2; ++broken) {
            FILE *fp = fopen("/dev/full", "w");
            if (!fp || setvbuf(fp, NULL, _IONBF, 0)) return 1;
            if (wide && fwide(fp, 1) <= 0) return 1;
            if (broken && close(fileno(fp))) return 1;
            struct printf_info info = { .prec = 3, .spec = L's', .pad = L' ' };
            info.wide = wide;
            double d = 1024.0;
            const void *arg = &d;
            errno = 0;
            int rc = printf_size(fp, &info, &arg);
            int err = errno;
            printf("error:%u:%u:%d:%d:%d\n", wide, broken, rc, err, !!ferror(fp));
            fclose(fp);
        }
    }
    return 0;
}

/* These use exactly representable inputs so the rounding mode controls the
 * conversion rather than the construction of the test value. */
static int gnu_extended_rounding(void) {
    if (check_gnu_provider("printf_size") || check_gnu_provider("strfromf128") ||
        check_gnu_provider("snprintf") || check_gnu_provider("swprintf") ||
        check_gnu_provider("fegetround") || check_gnu_provider("fesetround") ||
        check_gnu_provider("fegetenv") || check_gnu_provider("fesetenv")) return 1;
    static const int modes[] = { FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO };
    static const long double values[] = {
        0.0L, -0.0L, 0.125L, -0.125L, 0.5L, -0.5L, 1.25L, -1.25L,
        1.75L, -1.75L, 9.5L, -9.5L, 15.5L, -15.5L, 0x1p-20L,
        -0x1p-20L, 0x1.fffffffffffffffep+3L, 0x1p+80L,
        1024.0L, 1234567.0L, INFINITY, -INFINITY, NAN,
        LDBL_MIN, LDBL_TRUE_MIN, -LDBL_TRUE_MIN,
        0x1.fffffffffffffffep-1L, 0x1.0000000000000002p+0L,
        0x1.fffffffffffffffep+80L, 0x1.f4p+80L
    };
    static const char convs[] = "feg aFEGA";
    static const int precisions[] = {0, 1, 2, 6, 25};
    int saved = fegetround();
    for (unsigned m = 0; m < sizeof(modes) / sizeof(modes[0]); ++m) {
        if (fesetround(modes[m]) || fegetround() != modes[m]) return 1;
        for (unsigned v = 0; v < sizeof(values) / sizeof(values[0]); ++v) {
            for (unsigned c = 0; c < sizeof(convs) - 1; ++c) {
                if (convs[c] == ' ') continue;
                for (unsigned p = 0; p < sizeof(precisions) / sizeof(precisions[0]); ++p) {
                    for (unsigned kind = 0; kind < 3; ++kind) {
                        char fmt[32], buf[256] = {0};
                        snprintf(fmt, sizeof(fmt), kind == 1 ? "%%.%d%c" : "%%.%dL%c", precisions[p], convs[c]);
                        _Float128 q = (_Float128)values[v];
                        if (v == 24) q = 0x1p-16494F128;
                        if (v == 25) q = -0x1p-16494F128;
                        if (v == 26) q = 0x1.ffffffffffffffffffffffffffffp-1F128;
                        if (v == 27) q = 0x1.0000000000000000000000000001p+0F128;
                        if (v == 28) q = 0x1.ffffffffffffffffffffffffffffp+80F128;
                        if (v == 29) q = 0x1.f400000000000000000000000001p+80F128;
                        errno = 0;
                        int rc;
                        if (kind == 2) {
                            wchar_t wfmt[32], wide[256];
                            for (size_t k = 0; k <= strlen(fmt); ++k) wfmt[k] = (unsigned char)fmt[k];
                            rc = swprintf(wide, sizeof(wide) / sizeof(wide[0]), wfmt, values[v]);
                            if (rc < 0 || rc >= (int)sizeof(buf)) return 1;
                            for (int k = 0; k <= rc; ++k) buf[k] = (char)wide[k];
                        } else {
                            rc = kind ? strfromf128(buf, sizeof(buf), fmt, q) :
                                        snprintf(buf, sizeof(buf), fmt, values[v]);
                        }
                        int err = errno;
                        printf("round:%u:%u:%u:%u:%u:%d:%d:", m, v, c, p, kind, rc, err);
                        for (unsigned k = 0; k < strlen(buf); ++k) printf("%02x", (unsigned char)buf[k]);
                        putchar('\n');
                    }
                }
            }
            for (unsigned kind = 0; kind < 3; ++kind) {
                for (unsigned upper = 0; upper < 2; ++upper) {
                  for (unsigned wide = 0; wide < 2; ++wide) {
                    struct printf_info info = { .prec = 1, .spec = upper ? L'S' : L's', .pad = L' ' };
                    info.is_long_double = kind == 1;
                    info.is_binary128 = kind == 2;
                    double d = (double)values[v];
                    long double ld = values[v];
                    _Float128 q = (_Float128)values[v];
                    if (v == 24) q = 0x1p-16494F128;
                    if (v == 25) q = -0x1p-16494F128;
                    if (v == 28) q = 0x1.ffffffffffffffffffffffffffffp+80F128;
                    if (v == 29) q = 0x1.f400000000000000000000000001p+80F128;
                    const void *arg = kind == 0 ? (void *)&d : kind == 1 ? (void *)&ld : (void *)&q;
                    char *buf = NULL;
                    wchar_t *chars = NULL;
                    size_t len = 0;
                    FILE *fp = wide ? open_wmemstream(&chars, &len) : open_memstream(&buf, &len);
                    if (!fp) return 1;
                    info.wide = wide;
                    errno = 0;
                    int rc = printf_size(fp, &info, &arg), err = errno;
                    if (fclose(fp)) return 1;
                    printf("round-size:%u:%u:%u:%u:%u:%d:%d:", m, v, kind, upper, wide, rc, err);
                    for (size_t k = 0; k < len; ++k) printf("%02x", wide ? (unsigned)chars[k] : (unsigned char)buf[k]);
                    putchar('\n');
                    free(buf);
                    free(chars);
                  }
                }
            }
        }
    }
    return fesetround(saved) != 0;
}

static int gnu_double_rounding(void) {
    static const char *providers[] = {
        "snprintf", "vsnprintf", "sprintf", "vsprintf", "asprintf", "vasprintf",
        "fprintf", "vfprintf", "swprintf", "vswprintf",
        "fegetround", "fesetround", "fegetenv", "fesetenv"
    };
    for (unsigned i = 0; i < sizeof(providers) / sizeof(providers[0]); ++i)
        if (check_gnu_provider(providers[i])) return 1;
    static const int modes[] = { FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO };
    static const double values[] = {
        0.0, -0.0, 0.125, -0.125, 0.5, -0.5, 1.25, -1.25, 9.5, -9.5,
        0.1, -0.1, DBL_TRUE_MIN, -DBL_TRUE_MIN, DBL_MIN, -DBL_MIN,
        DBL_MAX, -DBL_MAX, 0x1.fffffffffffffp-1, 0x1.fffffffffffffp+3,
        INFINITY, -INFINITY, NAN, -NAN
    };
    static const char convs[] = "feg aFEGA";
    static const int precisions[] = {0, 1, 2, 6};
    static const int boundaries[] = {17, 25, 99, 100, 1101};
    int saved = fegetround();
    for (unsigned m = 0; m < sizeof(modes) / sizeof(modes[0]); ++m) {
        if (fesetround(modes[m]) || fegetround() != modes[m]) return 1;
        for (unsigned v = 0; v < sizeof(values) / sizeof(values[0]); ++v) {
            double value = values[v];
            for (unsigned c = 0; c < sizeof(convs) - 1; ++c) {
                if (convs[c] == ' ') continue;
                for (unsigned p = 0; p < sizeof(precisions) / sizeof(precisions[0]); ++p) {
                    int precision = precisions[p];
                    for (unsigned style = 0; style < 9; ++style) {
                        if (style >= 3 && convs[c] != 'f' && convs[c] != 'F') continue;
                        char fmt[48];
                        if (style == 2) snprintf(fmt, sizeof(fmt), "[%%2$0*1$.*3$%c]", convs[c]);
                        else if (style >= 3) {
                            static const char *flags[] = {"+020", "-020", " 20", "3", "+400", "#010"};
                            snprintf(fmt, sizeof(fmt), "[%%%s.%d%c]", flags[style - 3], precision, convs[c]);
                        }
                        else snprintf(fmt, sizeof(fmt), style ? "%%+#18.%d%c" : "%%.%d%c", precision, convs[c]);
                        for (unsigned kind = 0; kind < 10; ++kind) {
                            char buf[512] = {0}, *allocated = NULL;
                            wchar_t wfmt[48], wide[512];
                            for (size_t k = 0; k <= strlen(fmt); ++k) wfmt[k] = (unsigned char)fmt[k];
                            size_t len = 0;
                            FILE *fp = NULL;
                            if (kind == 6 || kind == 7) {
                                fp = open_memstream(&allocated, &len);
                                if (!fp) return 1;
                            }
                            errno = 0;
                            int rc;
#define DOUBLE_CALL(fn, form, ...) (style == 2 ? fn(__VA_ARGS__, form, 18, value, precision) : fn(__VA_ARGS__, form, value))
                            switch (kind) {
                            case 0: rc = DOUBLE_CALL(snprintf, fmt, buf, sizeof(buf)); break;
                            case 1: rc = DOUBLE_CALL(call_vsnprintf, fmt, buf, 8); break;
                            case 2: rc = DOUBLE_CALL(sprintf, fmt, buf); break;
                            case 3: rc = DOUBLE_CALL(call_vsprintf, fmt, buf); break;
                            case 4: rc = DOUBLE_CALL(asprintf, fmt, &allocated); break;
                            case 5: rc = DOUBLE_CALL(call_vasprintf, fmt, &allocated); break;
                            case 6: rc = DOUBLE_CALL(fprintf, fmt, fp); break;
                            case 7: rc = DOUBLE_CALL(call_vfprintf, fmt, fp); break;
                            case 8: rc = DOUBLE_CALL(swprintf, wfmt, wide, sizeof(wide) / sizeof(wide[0])); break;
                            default: rc = DOUBLE_CALL(call_vswprintf, wfmt, wide, sizeof(wide) / sizeof(wide[0])); break;
                            }
#undef DOUBLE_CALL
                            int err = errno;
                            if (fp && fclose(fp)) return 1;
                            if (rc < 0) return 1;
                            if (kind >= 8) {
                                if (rc >= (int)sizeof(buf)) return 1;
                                for (int k = 0; k <= rc; ++k) buf[k] = (char)wide[k];
                            }
                            const char *text = allocated ? allocated : buf;
                            printf("double:%u:%u:%u:%u:%u:%u:%d:%d:", m, v, c, p, style, kind, rc, err);
                            for (size_t k = 0; k < strlen(text); ++k) printf("%02x", (unsigned char)text[k]);
                            putchar('\n');
                            free(allocated);
                        }
                    }
                }
            }
        }
        static const double edge_values[] = {0.1, -0.1, DBL_TRUE_MIN, -DBL_MAX};
        for (unsigned v = 0; v < sizeof(edge_values) / sizeof(edge_values[0]); ++v) {
            for (unsigned c = 0; c < sizeof(convs) - 1; ++c) {
                if (convs[c] == ' ') continue;
                for (unsigned p = 0; p < sizeof(boundaries) / sizeof(boundaries[0]); ++p) {
                    char fmt[32], *buf = NULL;
                    snprintf(fmt, sizeof(fmt), "%%#.%d%c", boundaries[p], convs[c]);
                    errno = 0;
                    int rc = asprintf(&buf, fmt, edge_values[v]), err = errno;
                    if (rc < 0 || !buf) return 1;
                    printf("double-edge:%u:%u:%u:%u:%d:%d:", m, v, c, p, rc, err);
                    for (size_t k = 0; k < strlen(buf); ++k) printf("%02x", (unsigned char)buf[k]);
                    putchar('\n');
                    free(buf);
                }
            }
        }
    }
    return fesetround(saved) != 0;
}

struct rounding_thread_case {
    int mode;
    atomic_int *ready;
    unsigned failures;
    int ordinary;
};

static void *rounding_thread(void *opaque) {
    struct rounding_thread_case *test = opaque;
    if (fesetround(test->mode)) test->failures++;
    fenv_t selected;
    if (fegetenv(&selected) || fesetround(FE_TONEAREST) || fesetenv(&selected) ||
        fegetround() != test->mode) test->failures++;
    atomic_fetch_add(test->ready, 1);
    while (atomic_load(test->ready) != 4) sched_yield();
    const char *positive = test->mode == FE_UPWARD ? "0.13" : "0.12";
    const char *negative = test->mode == FE_DOWNWARD ? "-0.13" : "-0.12";
    for (unsigned i = 0; i < 100; ++i) {
        for (unsigned sign = 0; sign < 2; ++sign) {
            const char *expected = sign ? negative : positive;
            long double value = sign ? -0.125L : 0.125L;
            char buf[32] = {0};
            wchar_t wide[32];
            int rc = test->ordinary ? snprintf(buf, sizeof(buf), "%.2f", (double)value) :
                                     snprintf(buf, sizeof(buf), "%.*Lf", 2, value);
            test->failures += rc != (int)strlen(expected) || strcmp(buf, expected) != 0;
            rc = test->ordinary ? call_vsnprintf(buf, sizeof(buf), "%.*f", 2, (double)value) :
                                  strfromf128(buf, sizeof(buf), "%.2f", (_Float128)value);
            test->failures += rc != (int)strlen(expected) || strcmp(buf, expected) != 0;
            rc = test->ordinary ? swprintf(wide, sizeof(wide) / sizeof(wide[0]), L"%.2f", (double)value) :
                                 swprintf(wide, sizeof(wide) / sizeof(wide[0]), L"%.*Lf", 2, value);
            test->failures += rc != (int)strlen(expected);
            if (rc == (int)strlen(expected))
                for (int k = 0; k <= rc; ++k) test->failures += wide[k] != (unsigned char)expected[k];
        }
    }
    return NULL;
}

static int gnu_rounding_threads(int ordinary) {
    atomic_int ready = 0;
    struct rounding_thread_case cases[4] = {
        {FE_TONEAREST, &ready, 0, ordinary}, {FE_DOWNWARD, &ready, 0, ordinary},
        {FE_UPWARD, &ready, 0, ordinary}, {FE_TOWARDZERO, &ready, 0, ordinary}
    };
    pthread_t threads[4];
    for (unsigned i = 0; i < 4; ++i)
        if (pthread_create(&threads[i], NULL, rounding_thread, &cases[i])) return 1;
    for (unsigned i = 0; i < 4; ++i) {
        if (pthread_join(threads[i], NULL)) return 1;
        printf("round-thread:%u:%u\n", i, cases[i].failures);
    }
    return 0;
}

static int unknown_vsnprintf(char *buf, size_t cap, const char *fmt, ...) {
    int (*render)(char *, size_t, const char *, va_list) = dlsym(RTLD_DEFAULT, "vsnprintf");
    va_list ap;
    va_start(ap, fmt);
    int rc = render(buf, cap, fmt, ap);
    va_end(ap);
    return rc;
}

static int unknown_vswprintf(wchar_t *buf, size_t cap, const wchar_t *fmt, ...) {
    int (*render)(wchar_t *, size_t, const wchar_t *, va_list) = dlsym(RTLD_DEFAULT, "vswprintf");
    va_list ap;
    va_start(ap, fmt);
    int rc = render(buf, cap, fmt, ap);
    va_end(ap);
    return rc;
}

static int gnu_unknown_conversions(void) {
    const char *providers[] = {"snprintf", "vsnprintf", "swprintf", "vswprintf"};
    for (unsigned i = 0; i < sizeof(providers) / sizeof(providers[0]); ++i)
        if (check_gnu_provider(providers[i])) return 1;
    /* Bind ordinary symbols explicitly: fortified header wrappers deliberately
     * reject %n in a generated writable format and test a different contract. */
    int (*narrow)(char *, size_t, const char *, ...) = dlsym(RTLD_DEFAULT, "snprintf");
    int (*wide_render)(wchar_t *, size_t, const wchar_t *, ...) = dlsym(RTLD_DEFAULT, "swprintf");
    if (!narrow || !wide_render) return 1;
    static const struct { const char *directive; unsigned args; } cases[] = {
        {"%Q", 0}, {"%#Q", 0}, {"%+ Q", 0}, {"%-05Q", 0},
        {"%'# +0-12.003Q", 0}, {"%0Q", 0}, {"%.0Q", 0}, {"%9.2Q", 0},
        {"%hhQ", 0}, {"%lQ", 0}, {"%llQ", 0}, {"%LQ", 0},
        {"%jQ", 0}, {"%zQ", 0}, {"%tQ", 0}, {"%qQ", 0},
        {"%*Q", 1}, {"%0*Q", 1}, {"%.*Q", 2}, {"%*.*Q", 3},
        {"%#0+*.*Q", 3}, {"%3$*1$.*2$Q", 4},
        {"%*Q%*R%*V%*K%*Y", 5}, {"%I*Q", 1}, {"%#I0*.*Q", 3}
    };
    static const size_t caps[] = {0, 1, 2, 5, 8, 64};
    static const int widths[] = {7, -7, 0, INT_MAX, INT_MIN};
    static const int precisions[] = {3, -3, 0, INT_MAX, INT_MIN};
    for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); ++c) {
        for (unsigned sign = 0; sign < sizeof(widths) / sizeof(widths[0]); ++sign) {
            const int width = widths[sign], precision = precisions[sign];
            for (unsigned variant = 0; variant < 4; ++variant) {
                for (size_t k = 0; k < sizeof(caps) / sizeof(caps[0]); ++k) {
                    const int wide = variant >= 2;
                    char fmt[160];
                    const char *suffix = cases[c].args == 4 ? ":%3$d:%4$s:%5$.1f" : ":%d:%s:%.1f";
                    /* Wide truncation can stop before a final %n. Test its
                     * count with a full buffer, and bounds without a side
                     * effect for the deliberately truncated wide calls. */
                    const char *count_fmt = wide && caps[k] < 64 ? "" :
                        (cases[c].args == 4 ? "%6$n" : "%n");
                    snprintf(fmt, sizeof(fmt), "%s%s%s", cases[c].directive, suffix, count_fmt);
                    wchar_t wfmt[160];
                    for (size_t i = 0; i <= strlen(fmt); ++i) wfmt[i] = (unsigned char)fmt[i];
                    char bytes[64];
                    wchar_t words[64];
                    memset(bytes, 0x5a, sizeof(bytes));
                    for (unsigned i = 0; i < 64; ++i) words[i] = 0x5a;
                    int count = -77, rc = -99;
                    errno = 0;
#define UNKNOWN_CALL(function, destination, format) do { \
    switch (cases[c].args) { \
    case 0: rc = function(destination, caps[k], format, 701, "tail", 1.5, &count); break; \
    case 1: rc = function(destination, caps[k], format, width, 701, "tail", 1.5, &count); break; \
    case 2: rc = function(destination, caps[k], format, precision, 701, "tail", 1.5, &count); break; \
    case 3: case 4: rc = function(destination, caps[k], format, width, precision, 701, "tail", 1.5, &count); break; \
    case 5: rc = function(destination, caps[k], format, 1, -2, 3, -4, 5, 701, "tail", 1.5, &count); break; \
    } \
} while (0)
                    if (variant == 0) UNKNOWN_CALL(narrow, bytes, fmt);
                    else if (variant == 1) UNKNOWN_CALL(unknown_vsnprintf, bytes, fmt);
                    else if (variant == 2) UNKNOWN_CALL(wide_render, words, wfmt);
                    else UNKNOWN_CALL(unknown_vswprintf, words, wfmt);
#undef UNKNOWN_CALL
                    int error = errno;
                    printf("unknown:%zu:%u:%u:%zu:%d:%d:%d:", c, sign, variant, caps[k], rc, count, error);
                    for (unsigned i = 0; i < 64; ++i) {
                        if (wide) printf("%08x", (unsigned)words[i]);
                        else printf("%02x", (unsigned char)bytes[i]);
                    }
                    putchar('\n');
                }
            }
        }
    }
    return 0;
}

/* Registration is exercised in fresh processes so GNU's global registry cannot
 * contaminate unrelated oracles. Callbacks deliberately call printf again: a
 * lock held over either callback would deadlock rather than merely misformat. */
#define REG_CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "registration failure at line %i: %s\n", __LINE__, #expr); \
    _Exit(91); \
} } while (0)

struct reg_pair { int number; double real; };
static int reg_pair_type;
static int reg_info_width, reg_info_precision;

static int reg_noargs(const struct printf_info *info, size_t n, int *types, int *sizes) {
    (void)info; (void)n; (void)types; (void)sizes;
    return 0;
}

static int reg_letter(FILE *stream, const struct printf_info *info, const void *const *args) {
    (void)args;
    return info->wide ? (fputwc(L'K', stream) == WEOF ? -1 : 1)
                      : (fputc('K', stream) == EOF ? -1 : 1);
}

static int reg_reenter(FILE *stream, const struct printf_info *info, const void *const *args) {
    (void)args;
    REG_CHECK(register_printf_specifier('K', reg_letter, reg_noargs) == 0);
    const char *fmt = "R%K";
    const wchar_t *wfmt = L"R%K";
    return info->wide ? fwprintf(stream, wfmt, 0) : fprintf(stream, fmt, 0);
}

static int reg_two_info(const struct printf_info *info, size_t n, int *types, int *sizes) {
    reg_info_width = info->width;
    reg_info_precision = info->prec;
    if (n > 0) { types[0] = PA_INT; if (sizes) sizes[0] = sizeof(int); }
    if (n > 1) { types[1] = PA_STRING; if (sizes) sizes[1] = sizeof(char *); }
    return 2;
}

static int reg_two(FILE *stream, const struct printf_info *info, const void *const *args) {
    int number = *(const int *)args[0];
    const char *text = *(const char *const *)args[1];
    unsigned flags = info->alt | (info->space << 1) | (info->left << 2) |
        (info->showsign << 3) | (info->group << 4) | (info->is_char << 5) |
        (info->is_short << 6) | (info->is_long << 7) |
        (info->is_long_double << 8) | (info->i18n << 9);
    return info->wide
        ? fwprintf(stream, L"Q{%i,%hs,%i,%i,%u,%u,%i}", number, text,
                   info->width, info->prec, (unsigned)info->user, flags, (int)info->pad)
        : fprintf(stream, "Q{%i,%s,%i,%i,%u,%u,%i}", number, text,
                  info->width, info->prec, (unsigned)info->user, flags, (int)info->pad);
}

static int reg_legacy_info(const struct printf_info *info, size_t n, int *types) {
    (void)info;
    if (n) types[0] = PA_INT;
    return 1;
}

static int reg_legacy(FILE *stream, const struct printf_info *info, const void *const *args) {
    return info->wide ? fwprintf(stream, L"Y{%i}", *(const int *)args[0])
                      : fprintf(stream, "Y{%i}", *(const int *)args[0]);
}

static void reg_pair_read(void *memory, va_list *ap) {
    *(struct reg_pair *)memory = va_arg(*ap, struct reg_pair);
}

static int reg_pair_info(const struct printf_info *info, size_t n, int *types, int *sizes) {
    (void)info;
    if (n) { types[0] = reg_pair_type; if (sizes) sizes[0] = sizeof(struct reg_pair); }
    return 1;
}

static int reg_pair_print(FILE *stream, const struct printf_info *info, const void *const *args) {
    const struct reg_pair *value = *(const struct reg_pair *const *)args[0];
    return info->wide ? fwprintf(stream, L"T{%i,%.2f}", value->number, value->real)
                      : fprintf(stream, "T{%i,%.2f}", value->number, value->real);
}

static int reg_float_info(const struct printf_info *info, size_t n, int *types, int *sizes) {
    (void)info;
    if (n) { types[0] = PA_FLOAT; if (sizes) sizes[0] = sizeof(double); }
    return 1;
}

static int reg_float_print(FILE *stream, const struct printf_info *info, const void *const *args) {
    double value = *(const double *)args[0];
    return info->wide ? fwprintf(stream, L"U{%.3f}", value)
                      : fprintf(stream, "U{%.3f}", value);
}

static int reg_d_info(const struct printf_info *info, size_t n, int *types, int *sizes) {
    if (info->is_long || info->is_long_double) return -1;
    if (n) { types[0] = PA_INT; if (sizes) sizes[0] = sizeof(int); }
    return 1;
}

static int reg_d_print(FILE *stream, const struct printf_info *info, const void *const *args) {
    if (info->is_long || info->is_long_double) return -2;
    int value = *(const int *)args[0];
    if (value == 42) return -2;
    return info->wide ? fwprintf(stream, L"D{%i}", value)
                      : fprintf(stream, "D{%i}", value);
}

static int reg_errno_print(FILE *stream, const struct printf_info *info, const void *const *args) {
    int rc = reg_letter(stream, info, args);
    errno = EINVAL;
    return rc;
}

static int reg_error(FILE *stream, const struct printf_info *info, const void *const *args) {
    (void)stream; (void)info; (void)args;
    errno = EIO;
    return -1;
}

static void reg_row(const char *label, int rc, int count, const char *buffer, size_t n) {
    static const char digits[] = "0123456789abcdef";
    char hex[2049];
    REG_CHECK(n <= 1024);
    for (size_t i = 0; i < n; ++i) {
        hex[2 * i] = digits[(unsigned char)buffer[i] >> 4];
        hex[2 * i + 1] = digits[(unsigned char)buffer[i] & 15];
    }
    hex[2 * n] = 0;
    printf("reg:%s:%i:%i:%s\n", label, rc, count, hex);
}

static void reg_wrow(const char *label, int rc, int count, const wchar_t *buffer) {
    char bytes[1024];
    size_t n = wcslen(buffer);
    REG_CHECK(n < sizeof bytes);
    for (size_t i = 0; i < n; ++i) {
        REG_CHECK(buffer[i] >= 0 && buffer[i] < 128);
        bytes[i] = (char)buffer[i];
    }
    reg_row(label, rc, count, bytes, n);
}

static void reg_setup(void) {
    static const char *providers[] = {
        "register_printf_specifier", "register_printf_function", "register_printf_type",
        "register_printf_modifier", "parse_printf_format", "printf", "vprintf", "fprintf",
        "vfprintf", "snprintf", "vsnprintf", "sprintf", "vsprintf", "asprintf", "vasprintf",
        "dprintf", "vdprintf", "swprintf", "vswprintf", "fwprintf", "vfwprintf", "wprintf", "vwprintf"
    };
    for (size_t i = 0; i < sizeof providers / sizeof providers[0]; ++i)
        REG_CHECK(check_gnu_provider(providers[i]) == 0);
    reg_pair_type = register_printf_type(reg_pair_read);
    REG_CHECK(reg_pair_type >= PA_LAST);
    REG_CHECK(register_printf_specifier('Q', reg_two, reg_two_info) == 0);
    int (*legacy)(int, printf_function *, printf_arginfo_function *) =
        (int (*)(int, printf_function *, printf_arginfo_function *))dlsym(RTLD_DEFAULT, "register_printf_function");
    REG_CHECK(legacy && legacy('Y', reg_legacy, reg_legacy_info) == 0);
    REG_CHECK(register_printf_specifier('T', reg_pair_print, reg_pair_info) == 0);
    REG_CHECK(register_printf_specifier('U', reg_float_print, reg_float_info) == 0);
    REG_CHECK(register_printf_specifier('R', reg_reenter, reg_noargs) == 0);
    REG_CHECK(register_printf_specifier(0xe9, reg_letter, reg_noargs) == 0);
}

static int reg_vprintf(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); int rc = vprintf(fmt, ap); va_end(ap); return rc;
}
static int reg_vfwprintf(FILE *stream, const wchar_t *fmt, ...) {
    va_list ap; va_start(ap, fmt); int rc = vfwprintf(stream, fmt, ap); va_end(ap); return rc;
}
static int reg_vwprintf(const wchar_t *fmt, ...) {
    va_list ap; va_start(ap, fmt); int rc = vwprintf(fmt, ap); va_end(ap); return rc;
}

static int gnu_registration(void) {
    alarm(20);
    setvbuf(stdout, NULL, _IONBF, 0);
    reg_setup();
    int first = register_printf_modifier(L"zz");
    int second = register_printf_modifier(L"xy");
    int replacement = register_printf_modifier(L"xy");
    REG_CHECK(first > 0 && second > 0 && replacement > 0 && second != replacement);
    printf("reg:ids:%i:%i:%i:%i\n", reg_pair_type, first, second, replacement);
    const char *formats[] = {
        "%Q %Y %T %R %U", "%3$*1$.*2$Q %5$Y", "%zzQ %xyQ %llQ",
        "%ls %lc %S %C %Ld %qd %llf", "%Q %d %Q"
    };
    for (size_t f = 0; f < sizeof formats / sizeof formats[0]; ++f) {
        for (size_t cap = 0; cap < 9; ++cap) {
            int types[10]; for (size_t k = 0; k < 10; ++k) types[k] = -77;
            size_t n = parse_printf_format(formats[f], cap, types);
            printf("reg:types:%zu:%zu:%zu", f, cap, n);
            for (size_t k = 0; k < 10; ++k) printf(":%i", types[k]);
            putchar('\n');
        }
    }
    int dynamic_types[4];
    parse_printf_format("%*.*Q", 4, dynamic_types);
    printf("reg:dynamic-arginfo:%i:%i\n", reg_info_width, reg_info_precision);
    struct reg_pair pair = { 23, 3.25 };
    char buffer[1024]; int count, rc;
    const char *fmt = "begin:%Q|%Y|%T|%R|%U%n:end";
#define REG_ARGS 7, "text", 11, pair, 1.25, &count
#define REG_BUFFER(label, expression) do { \
    memset(buffer, 0xa5, sizeof buffer); count = -1; rc = (expression); \
    reg_row(label, rc, count, buffer, strlen(buffer)); \
    REG_CHECK(rc >= 0 && count > 0); \
} while (0)
    REG_BUFFER("snprintf", snprintf(buffer, sizeof buffer, fmt, REG_ARGS));
    REG_BUFFER("vsnprintf", call_vsnprintf(buffer, sizeof buffer, fmt, REG_ARGS));
    REG_BUFFER("sprintf", sprintf(buffer, fmt, REG_ARGS));
    REG_BUFFER("vsprintf", call_vsprintf(buffer, fmt, REG_ARGS));
    for (int variant = 0; variant < 2; ++variant) {
        char *allocated = NULL; count = -1;
        rc = variant ? call_vasprintf(&allocated, fmt, REG_ARGS) : asprintf(&allocated, fmt, REG_ARGS);
        REG_CHECK(rc >= 0 && allocated && (size_t)rc == strlen(allocated));
        reg_row(variant ? "vasprintf" : "asprintf", rc, count, allocated, strlen(allocated));
        free(allocated);
    }
    for (int variant = 0; variant < 2; ++variant) {
        char *allocated = NULL; size_t len = 0; count = -1;
        FILE *stream = open_memstream(&allocated, &len); REG_CHECK(stream);
        rc = variant ? call_vfprintf(stream, fmt, REG_ARGS) : fprintf(stream, fmt, REG_ARGS);
        REG_CHECK(fclose(stream) == 0 && rc >= 0 && len == (size_t)rc);
        reg_row(variant ? "vfprintf" : "fprintf", rc, count, allocated, len);
        free(allocated);
    }
    for (int variant = 0; variant < 2; ++variant) {
        int descriptors[2]; REG_CHECK(pipe(descriptors) == 0); count = -1;
        rc = variant ? call_vdprintf(descriptors[1], fmt, REG_ARGS) : dprintf(descriptors[1], fmt, REG_ARGS);
        REG_CHECK(close(descriptors[1]) == 0 && rc >= 0);
        ssize_t n = read(descriptors[0], buffer, sizeof buffer); close(descriptors[0]);
        REG_CHECK(n == rc); reg_row(variant ? "vdprintf" : "dprintf", rc, count, buffer, (size_t)n);
    }
    const char *stdout_fmt = "reg:stdout:%Q|%Y|%T|%R|%U%n\n";
    count = -1; rc = printf(stdout_fmt, REG_ARGS); printf("reg:printf-result:%i:%i\n", rc, count);
    count = -1; rc = reg_vprintf(stdout_fmt, REG_ARGS); printf("reg:vprintf-result:%i:%i\n", rc, count);
    const size_t caps[] = { 0, 1, 2, 8, 32, 64 };
    for (size_t i = 0; i < sizeof caps / sizeof caps[0]; ++i) {
        memset(buffer, 0xa5, sizeof buffer); count = -1;
        rc = snprintf(buffer, caps[i], fmt, REG_ARGS);
        REG_CHECK(rc >= 0 && count > 0);
        for (size_t k = caps[i]; k < sizeof buffer; ++k) REG_CHECK((unsigned char)buffer[k] == 0xa5);
        char label[32]; snprintf(label, sizeof label, "cap-%zu", caps[i]);
        reg_row(label, rc, count, buffer, 72);
    }
    count = -1; rc = snprintf(NULL, 0, fmt, REG_ARGS);
    printf("reg:null-query:%i:%i\n", rc, count);
    const char *positional = "%3$*1$.*2$Q|%5$Y|%6$n";
    REG_BUFFER("positional", snprintf(buffer, sizeof buffer, positional, -12, 4, 31, "slot", 17, &count));
    printf("reg:dynamic-runtime:%i:%i\n", reg_info_width, reg_info_precision);
    const char *modifiers = "%# +0'I12.3zzQ|%xyQ|%llQ%n";
    REG_BUFFER("modifiers", snprintf(buffer, sizeof buffer, modifiers, 1, "a", 2, "b", 3, "c", &count));
    const char *ordinary = "%u|%lu|%llu|%hhd|%hd|%ld|%lld|%s|%ls|%lc|%S|%C|%p|%a|%La|%llf%n";
    REG_BUFFER("ordinary", snprintf(buffer, sizeof buffer, ordinary, UINT_MAX, ULONG_MAX, ULLONG_MAX,
        -7, -301, -123456789L, -4294967297LL, "abc", L"wide", (wint_t)L'J', L"alias", (wint_t)L'Z',
        (void *)(uintptr_t)0x1234, 0.125, 1.25L, 3.5L, &count));
    const char *lengths = "%Ld|%qd|%Ld%n";
    REG_BUFFER("lengths", snprintf(buffer, sizeof buffer, lengths, -1, 4294967297LL, 4294967297LL, &count));
    const char *unknown = "%#-+ 08.3W|%*W|%.*W%n";
    REG_BUFFER("unknown", snprintf(buffer, sizeof buffer, unknown, 12, 4, &count));
    REG_CHECK(register_printf_specifier('V', reg_errno_print, reg_noargs) == 0);
    const char *errfmt = "%m|%V|%m"; errno = ENOENT;
    rc = snprintf(buffer, sizeof buffer, errfmt, 0); int error = errno;
    reg_row("errno-snapshot", rc, error, buffer, strlen(buffer));
    REG_CHECK(register_printf_specifier('d', reg_d_print, reg_d_info) == 0);
    const char *override = "%d%n";
    REG_BUFFER("override", snprintf(buffer, sizeof buffer, override, 9, &count));
    REG_BUFFER("renderer-fallback", snprintf(buffer, sizeof buffer, override, 42, &count));
    REG_BUFFER("arginfo-fallback-long", snprintf(buffer, sizeof buffer, "%ld%n", -123L, &count));
    REG_BUFFER("arginfo-fallback-long-long", snprintf(buffer, sizeof buffer, "%lld%n", -456LL, &count));
    REG_CHECK(register_printf_specifier('d', NULL, NULL) == 0);
    REG_BUFFER("unregister-builtin", snprintf(buffer, sizeof buffer, "%d%n", 19, &count));
    REG_CHECK(register_printf_specifier('Q', reg_legacy, reg_two_info) == 0);
    const char *replaced = "%Q%n";
    REG_BUFFER("replacement", snprintf(buffer, sizeof buffer, replaced, 71, "unused", &count));
    REG_CHECK(register_printf_specifier('Q', NULL, NULL) == 0);
    const char *unregistered = "[%Q]%n";
    REG_BUFFER("unregister-custom", snprintf(buffer, sizeof buffer, unregistered, &count));
    REG_CHECK(register_printf_specifier('V', reg_error, reg_noargs) == 0);
    memset(buffer, 0xa5, sizeof buffer); errno = 0;
    const char *failed = "before%Vafter";
    rc = snprintf(buffer, sizeof buffer, failed, 0); error = errno;
    reg_row("callback-error", rc, error, buffer, 24);
    REG_CHECK(rc == -1 && error == EIO);
    for (int variant = 0; variant < 2; ++variant) {
        errno = 0;
        int result = register_printf_modifier(variant ? L"\u0100" : L"");
        printf("reg:bad-modifier:%i:%i:%i\n", variant, result, errno);
    }
    puts("reg:complete:narrow");
    alarm(0);
    return 0;
#undef REG_ARGS
#undef REG_BUFFER
}

/* GNU 2.39 writes 17 characters and stores 17 through %n but returns 14 for
 * this compound case, although each fallback alone returns its byte length.
 * Retain the actual return value as an executable diagnostic. The acceptance
 * matrix above checks the isolated callback/fallback contracts exactly. */

/* Type queries must remain bounded by the caller's output capacity, even if
 * a conversion declares many arguments. Record callback capacities as well as
 * the returned types: an unconditional second full-size query is observable
 * to plugins, and can turn a count-only query into a multi-gigabyte allocation.
 * The live GNU run is the oracle for callback ordering and available capacity.
 */
static size_t reg_query_capacities[16];
static unsigned reg_query_calls;
static int reg_query_count = 4;

static int reg_query_info(const struct printf_info *info, size_t n, int *types, int *sizes) {
    (void)info; (void)sizes;
    static const int kinds[] = { PA_INT, PA_STRING, PA_DOUBLE, PA_POINTER };
    REG_CHECK(reg_query_calls < sizeof reg_query_capacities / sizeof reg_query_capacities[0]);
    reg_query_capacities[reg_query_calls++] = n;
    size_t count = (size_t)reg_query_count;
    for (size_t i = 0; i < n && i < count; ++i) types[i] = kinds[i % 4];
    return reg_query_count;
}

static int reg_query_legacy_info(const struct printf_info *info, size_t n, int *types) {
    return reg_query_info(info, n, types, NULL);
}

static int gnu_registration_query_bounds(void) {
    alarm(20);
    REG_CHECK(check_gnu_provider("parse_printf_format") == 0);
    REG_CHECK(check_gnu_provider("register_printf_specifier") == 0);
    REG_CHECK(check_gnu_provider("register_printf_function") == 0);
    int (*legacy)(int, printf_function *, printf_arginfo_function *) =
        (int (*)(int, printf_function *, printf_arginfo_function *))dlsym(RTLD_DEFAULT, "register_printf_function");
    REG_CHECK(legacy != NULL);
    static const char *formats[] = {
        "%Q", "%d%Q%s", "%3$*1$.*2$Q%6$p",
        "%7$Q%1$d%2$d%3$d%4$d%5$d%6$d%10$p", "%Q:%Q"
    };
    static const size_t counts[] = { 4, 6, 6, 10, 8 };
    for (int old_style = 0; old_style < 2; ++old_style) {
        REG_CHECK(old_style ? legacy('Q', reg_letter, reg_query_legacy_info) == 0
                            : register_printf_specifier('Q', reg_letter, reg_query_info) == 0);
        for (size_t f = 0; f < sizeof formats / sizeof formats[0]; ++f) {
            for (size_t cap = 0; cap <= 10; ++cap) {
                int types[12];
                for (size_t i = 0; i < 12; ++i) types[i] = -77;
                reg_query_calls = 0;
                errno = EACCES;
                size_t count = parse_printf_format(formats[f], cap, types);
                REG_CHECK(count == counts[f] && errno == EACCES);
                for (size_t i = cap; i < 12; ++i) REG_CHECK(types[i] == -77);
                printf("reg:query:%i:%zu:%zu:%zu:%u", old_style, f, cap, count, reg_query_calls);
                for (unsigned i = 0; i < reg_query_calls; ++i) printf(":%zu", reg_query_capacities[i]);
                for (size_t i = 0; i < 12; ++i) printf(":%i", types[i]);
                putchar('\n');
            }
        }
    }
    /* Make a count-proportional allocation fail deterministically instead of
     * provoking the OOM killer. The ceiling leaves room for the loaded library
     * and its ordinary caches; a successful query needs only four type slots.
     */
    struct rlimit limit;
    REG_CHECK(getrlimit(RLIMIT_AS, &limit) == 0);
    rlim_t ceiling = (rlim_t)1024 * 1024 * 1024;
    if (limit.rlim_cur == RLIM_INFINITY || limit.rlim_cur > ceiling) {
        limit.rlim_cur = ceiling;
        REG_CHECK(setrlimit(RLIMIT_AS, &limit) == 0);
    }
    reg_query_count = INT_MAX;
    for (int old_style = 0; old_style < 2; ++old_style) {
        REG_CHECK(old_style ? legacy('Q', reg_letter, reg_query_legacy_info) == 0
                            : register_printf_specifier('Q', reg_letter, reg_query_info) == 0);
        for (size_t cap = 0; cap <= 4; ++cap) {
            int types[6] = { -77, -77, -77, -77, -77, -77 };
            reg_query_calls = 0;
            errno = EACCES;
            size_t count = parse_printf_format("%Q", cap, cap ? types : NULL);
            REG_CHECK(count == INT_MAX && errno == EACCES);
            for (size_t i = cap; i < 6; ++i) REG_CHECK(types[i] == -77);
            printf("reg:query-huge:%i:%zu:%zu:%u", old_style, cap, count, reg_query_calls);
            for (unsigned i = 0; i < reg_query_calls; ++i) printf(":%zu", reg_query_capacities[i]);
            for (size_t i = 0; i < 6; ++i) printf(":%i", types[i]);
            putchar('\n');
        }
    }
    puts("reg:complete:query-bounds");
    return 0;
}

static unsigned reg_narrow_calls;
static int reg_narrow_recursive_width;

static int reg_narrow_print(FILE *stream, const struct printf_info *info,
                            const void *const *args) {
    (void)info; (void)args;
    ++reg_narrow_calls;
    if (reg_narrow_recursive_width) {
        const char *fmt = "%0*d";
        return fprintf(stream, fmt, reg_narrow_recursive_width, 7);
    }
    return fwrite("K", 1, 1, stream) == 1 ? 1 : -1;
}

/* A registered renderer receives a real FILE, but snprintf must still retain
 * only its caller's prefix. Exercise native fields, recursive callback output,
 * count stores after truncation, and a result too large for int separately. */
static int gnu_registration_narrow_bounds(void) {
    static const size_t capacities[] = { 0, 1, 2, 8, 64, 256, 65536 };
    alarm(60);
    REG_CHECK(check_gnu_provider("snprintf") == 0);
    REG_CHECK(check_gnu_provider("vsnprintf") == 0);
    REG_CHECK(check_gnu_provider("fprintf") == 0);
    REG_CHECK(check_gnu_provider("fwrite") == 0);
    REG_CHECK(check_gnu_provider("register_printf_specifier") == 0);
    REG_CHECK(register_printf_specifier('K', reg_narrow_print, reg_noargs) == 0);
    for (int test = 0; test < 7; ++test) {
        for (int variant = 0; variant < 2; ++variant) {
            for (size_t index = 0; index <= sizeof capacities / sizeof capacities[0]; ++index) {
                int null_buffer = index == sizeof capacities / sizeof capacities[0];
                size_t capacity = null_buffer ? 0 : capacities[index];
                char buffer[65536];
                memset(buffer, 0xa5, sizeof buffer);
                int count = -777;
                reg_narrow_calls = 0;
                reg_narrow_recursive_width = test == 6 ? 10000 : 0;
                errno = EDOM;
                int rc;
#define REG_BOUNDED_CALL(fmt, ...) (variant \
    ? call_vsnprintf(null_buffer ? NULL : buffer, capacity, fmt, __VA_ARGS__) \
    : snprintf(null_buffer ? NULL : buffer, capacity, fmt, __VA_ARGS__))
                if (test == 0) {
                    const char *fmt = "%K|%+020.8d|%#020.12x|%020p%n";
                    rc = REG_BOUNDED_CALL(fmt, -17, 0x123u, (void *)(uintptr_t)0x456, &count);
                } else if (test == 1) {
                    const char *fmt = "%K|%050.20f|%-60.20e|%#.25g%n";
                    rc = REG_BOUNDED_CALL(fmt, -1.25, 0.125, 1.5, &count);
                } else if (test == 2) {
                    const char *fmt = "%K|%.1400f|%.1400e|%#.1400g|%.1400a%n";
                    rc = REG_BOUNDED_CALL(fmt, 1.25, 0.125, 1.5, 0.25, &count);
                } else if (test == 3) {
                    const char *fmt = "%K|%.20000Lf|%#.20000Lg|%.20000La%n";
                    rc = REG_BOUNDED_CALL(fmt, 1.25L, 0.125L, 1.5L, &count);
                } else if (test == 4) {
                    const char *fmt = "%K|%-20.6s|%20.3ls|%8lc|%.0s%n";
                    rc = REG_BOUNDED_CALL(fmt, "abcdefgh", L"wide", (wint_t)L'Q', "unused", &count);
                } else if (test == 5) {
                    const char *fmt = "%K|%020.1400f|%020.1400g|%020p|%20.3s|%20m%n";
                    rc = REG_BOUNDED_CALL(fmt, INFINITY, NAN, (void *)NULL, (char *)NULL, &count);
                } else {
                    const char *fmt = "a%Kb%n";
                    rc = REG_BOUNDED_CALL(fmt, &count);
                }
                int error = errno;
                REG_CHECK(rc > 0 && count == rc && reg_narrow_calls == 1 && error == EDOM);
                for (size_t i = capacity; i < sizeof buffer; ++i)
                    REG_CHECK((unsigned char)buffer[i] == 0xa5);
                if (capacity) REG_CHECK(buffer[(size_t)rc < capacity ? (size_t)rc : capacity - 1] == 0);
                printf("reg:narrow-bounds:%i:%i:%zu:%i:%i:%i:%i:%u:",
                       test, variant, capacity, null_buffer, rc, error, count, reg_narrow_calls);
                for (size_t i = 0; i < 256; ++i) printf("%02x", (unsigned char)buffer[i]);
                /* A full-size destination also checks the exponent and tail
                 * beyond the retained prefix of the truncated variants. */
                uint64_t hash = UINT64_C(14695981039346656037);
                for (size_t i = 0; i < sizeof buffer; ++i)
                    hash = (hash ^ (unsigned char)buffer[i]) * UINT64_C(1099511628211);
                printf(":%016llx\n", (unsigned long long)hash);
#undef REG_BOUNDED_CALL
            }
        }
    }
    /* The old extension path attempted to allocate the entire 2 GiB result
     * even for NULL,0. Keep plenty of room for the DSO and normal state while
     * making that failure deterministic instead of invoking the OOM killer. */
    struct rlimit limit;
    REG_CHECK(getrlimit(RLIMIT_AS, &limit) == 0);
    rlim_t ceiling = (rlim_t)1024 * 1024 * 1024;
    if (limit.rlim_cur == RLIM_INFINITY || limit.rlim_cur > ceiling) {
        limit.rlim_cur = ceiling;
        REG_CHECK(setrlimit(RLIMIT_AS, &limit) == 0);
    }
    for (int test = 0; test < 4; ++test) {
        for (int variant = 0; variant < 2; ++variant) {
            char buffer[8];
            memset(buffer, 0xa5, sizeof buffer);
            int count = -777, unreachable = -777;
            reg_narrow_calls = 0;
            reg_narrow_recursive_width = test == 2 ? INT_MAX - 8 : 0;
            errno = EDOM;
            int rc;
            const char *fmt = test == 0 ? "%*d%K%n" : test == 1 ? "%.*d%K%n" :
                              test == 2 ? "%K%n" : "%*d%K%n!";
            if (test == 2) {
                rc = variant ? call_vsnprintf(NULL, 0, fmt, &count)
                             : snprintf(buffer, sizeof buffer, fmt, &count);
            } else {
                int width = test == 3 ? INT_MAX - 1 : INT_MAX - 8;
                rc = variant ? call_vsnprintf(NULL, 0, fmt, width, 7, &count, &unreachable)
                             : snprintf(buffer, sizeof buffer, fmt, width, 7, &count, &unreachable);
            }
            int error = errno;
            int expected = test == 2 ? INT_MAX - 8 : INT_MAX - 7;
            if (test == 3) {
                REG_CHECK(rc == -1 && error == EOVERFLOW && count == INT_MAX && unreachable == -777);
            } else {
                REG_CHECK(rc == expected && count == expected && error == EDOM);
            }
            REG_CHECK(reg_narrow_calls == 1);
            for (size_t i = 0; i < sizeof buffer; ++i)
                REG_CHECK((unsigned char)buffer[i] == (variant ? 0xa5 : i == 7 ? 0 :
                          (test == 1 || test == 2) ? '0' : ' '));
            printf("reg:narrow-huge:%i:%i:%i:%i:%i:%i:%u\n",
                   test, variant, rc, error, count, unreachable, reg_narrow_calls);
        }
    }
    puts("reg:complete:narrow-bounds");
    alarm(0);
    return 0;
}

static int gnu_registration_combined_fallback(void) {
    alarm(20);
    reg_setup();
    REG_CHECK(register_printf_specifier('d', reg_d_print, reg_d_info) == 0);
    const char *fmt = "%d|%d|%ld|%lld%n";
    char buffer[128]; int count = -1;
    int rc = snprintf(buffer, sizeof buffer, fmt, 9, 42, -123L, -456LL, &count);
    REG_CHECK(rc >= 0 && count == 17 && strcmp(buffer, "D{9}|42|-123|-456") == 0);
    reg_row("combined-fallback", rc, count, buffer, strlen(buffer));
    alarm(0);
    return 0;
}

static volatile unsigned reg_boundary_calls;
static volatile unsigned reg_boundary_writer;

static int reg_boundary_print(FILE *stream, const struct printf_info *info,
                              const void *const *args) {
    ++reg_boundary_calls;
    if (reg_boundary_writer == 1)
        return fputws(L"0123456789abcdefghij", stream) == EOF ? -1 : 20;
    if (reg_boundary_writer == 2)
        return fwprintf(stream, L"0123456789abcdefghij");
    if (reg_boundary_writer == 3)
        return fputwc(L'\u03a9', stream) == WEOF ? -1 : 1;
    return reg_letter(stream, info, args);
}

static int gnu_registration_wide_bounds(void) {
    static const size_t capacities[] = { 0, 1, 2, 3, 4, 5, 6, 16, 64 };
    alarm(20);
    reg_setup();
    REG_CHECK(check_gnu_provider("fputwc") == 0 && check_gnu_provider("fputws") == 0);
    REG_CHECK(register_printf_specifier('K', reg_boundary_print, reg_noargs) == 0);
    const wchar_t *fmt = L"ab%Kcd%n";
    for (unsigned writer = 0; writer < 4; ++writer) {
        reg_boundary_writer = writer;
        int expected = writer == 1 || writer == 2 ? 24 : 5;
        for (int variant = 0; variant < 2; ++variant) {
            for (size_t index = 0; index <= sizeof capacities / sizeof capacities[0]; ++index) {
                int null_buffer = index == sizeof capacities / sizeof capacities[0];
                size_t capacity = null_buffer ? 0 : capacities[index];
                wchar_t buffer[64];
                for (size_t i = 0; i < 64; ++i) buffer[i] = 0x5a5a;
                int count = -777;
                reg_boundary_calls = 0;
                errno = EDOM;
                int rc = variant
                    ? call_vswprintf(null_buffer ? NULL : buffer, capacity, fmt, &count)
                    : swprintf(null_buffer ? NULL : buffer, capacity, fmt, &count);
                int error = errno;
                if (capacity > (size_t)expected)
                    REG_CHECK(rc == expected && count == expected && reg_boundary_calls == 1);
                printf("reg:wide-bounds:%u:%i:%zu:%i:%i:%i:%i:%u:",
                       writer, variant, capacity, null_buffer, rc, error, count, reg_boundary_calls);
                for (size_t i = 0; i < 64; ++i) printf("%08x", (unsigned)buffer[i]);
                putchar('\n');
            }
        }
    }
    puts("reg:complete:wide-bounds");
    alarm(0);
    return 0;
}

/* Ordinary formatting must stop before an unreachable %n even when no GNU
 * conversion has ever been registered in this process. Keep each count slot's
 * unused bytes and the whole destination visible to catch oversized stores. */
static int gnu_wide_bounds(void) {
    static const size_t capacities[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 16, 64 };
    static const wchar_t *formats[] = {
        L"%nabcdef%n", L"ab%hhncd%hhnEF%hhn", L"ab%hncd%hnEF%hn",
        L"ab%ncd%nEF%n", L"ab%lncd%lnEF%ln", L"ab%llncd%llnEF%lln",
        L"ab%jncd%jnEF%jn", L"ab%zncd%znEF%zn", L"ab%tncd%tnEF%tn",
        L"\u03a9\u03b2%n\U00010400cd%n", L"ab%2$n%1$*3$d%4$n",
        L"ab%n%s%nZ", L"ab%n%ls%nZ", L"ab%n%.1f%nZ",
        L"ab%n%lc%nZ", L"ab%n%m%nZ", L"%3$*1$.*2$f%4$n"
    };
    union Count {
        signed char hh; short h; int i; long l; long long ll;
        intmax_t j; ssize_t z; ptrdiff_t t;
    };
    alarm(20);
    REG_CHECK(check_gnu_provider("swprintf") == 0 && check_gnu_provider("vswprintf") == 0);
    for (unsigned test = 0; test < sizeof formats / sizeof formats[0]; ++test) {
        for (int variant = 0; variant < 2; ++variant) {
            for (size_t index = 0; index <= sizeof capacities / sizeof capacities[0]; ++index) {
                int null_buffer = index == sizeof capacities / sizeof capacities[0];
                size_t capacity = null_buffer ? 0 : capacities[index];
                wchar_t buffer[64];
                for (size_t i = 0; i < 64; ++i) buffer[i] = 0x5a5a;
                struct { unsigned char before[8]; union Count values[3]; unsigned char after[8]; } counts;
                memset(&counts, 0xa5, sizeof counts);
                for (unsigned i = 0; i < 3; ++i) {
                    switch (test) {
                    case 1: counts.values[i].hh = -77; break;
                    case 2: counts.values[i].h = -77; break;
                    case 4: counts.values[i].l = -77; break;
                    case 5: counts.values[i].ll = -77; break;
                    case 6: counts.values[i].j = -77; break;
                    case 7: counts.values[i].z = -77; break;
                    case 8: counts.values[i].t = -77; break;
                    default: counts.values[i].i = -77;
                    }
                }
                wchar_t *destination = null_buffer ? NULL : buffer;
                const wchar_t *format = formats[test];
                int rc = -99;
                errno = EDOM;
#define WIDE_BOUND_CALL(...) do { \
    rc = variant ? call_vswprintf(destination, capacity, format, __VA_ARGS__) \
                 : swprintf(destination, capacity, format, __VA_ARGS__); \
} while (0)
#define WIDE_COUNT_ARGS(field) &counts.values[0].field, &counts.values[1].field, &counts.values[2].field
                switch (test) {
                case 1: WIDE_BOUND_CALL(WIDE_COUNT_ARGS(hh)); break;
                case 2: WIDE_BOUND_CALL(WIDE_COUNT_ARGS(h)); break;
                case 4: WIDE_BOUND_CALL(WIDE_COUNT_ARGS(l)); break;
                case 5: WIDE_BOUND_CALL(WIDE_COUNT_ARGS(ll)); break;
                case 6: WIDE_BOUND_CALL(WIDE_COUNT_ARGS(j)); break;
                case 7: WIDE_BOUND_CALL(WIDE_COUNT_ARGS(z)); break;
                case 8: WIDE_BOUND_CALL(WIDE_COUNT_ARGS(t)); break;
                case 10: WIDE_BOUND_CALL(42, &counts.values[0].i, 4, &counts.values[1].i); break;
                case 11: WIDE_BOUND_CALL(&counts.values[0].i, "tail", &counts.values[1].i); break;
                case 12: WIDE_BOUND_CALL(&counts.values[0].i, L"\u03a9\U00010400", &counts.values[1].i); break;
                case 13: WIDE_BOUND_CALL(&counts.values[0].i, 1.5, &counts.values[1].i); break;
                case 14: WIDE_BOUND_CALL(&counts.values[0].i, (wint_t)L'\u03a9', &counts.values[1].i); break;
                case 16: WIDE_BOUND_CALL(7, 2, 1.25, &counts.values[0].i); break;
                default: WIDE_BOUND_CALL(WIDE_COUNT_ARGS(i));
                }
#undef WIDE_COUNT_ARGS
#undef WIDE_BOUND_CALL
                int error = errno;
                if (test == 0 && capacity == 64)
                    REG_CHECK(rc == 6 && counts.values[0].i == 0 && counts.values[1].i == 6);
                printf("wide:bounds:%u:%i:%zu:%i:%i:%i:", test, variant, capacity, null_buffer, rc, error);
                const unsigned char *bytes = (const unsigned char *)&counts;
                for (size_t i = 0; i < sizeof counts; ++i) printf("%02x", bytes[i]);
                putchar(':');
                for (size_t i = 0; i < 64; ++i) printf("%08x", (unsigned)buffer[i]);
                putchar('\n');
            }
        }
    }
    puts("wide:complete:bounds");
    alarm(0);
    return 0;
}

/* Each valid precision-limited input ends at a protected page. A separate
 * child per cell records a read fault without losing the remaining cases. */
static int gnu_precision_span_cell(unsigned registered, unsigned locale,
                                   unsigned kind, unsigned test, unsigned api) {
    struct rlimit core_limit = { 0, 0 };
    REG_CHECK(setrlimit(RLIMIT_CORE, &core_limit) == 0);
    alarm(5);
    long page_size = sysconf(_SC_PAGESIZE);
    REG_CHECK(page_size > 0);
    unsigned char *mapping = mmap(NULL, (size_t)page_size * 2,
                                  PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REG_CHECK(mapping != MAP_FAILED);
    unsigned char *end = mapping + page_size;
    REG_CHECK(mprotect(end, (size_t)page_size, PROT_NONE) == 0);
    size_t length = test == 0 ? 0 : test == 1 ? 1 : test == 7 ? 4 : 3;
    const void *input;
    if (kind) {
        wchar_t *wide = (wchar_t *)end - length;
        if (length) {
            wide[0] = test == 1 ? (locale ? L'\u00e9' : L'A') : L'a';
            for (size_t i = 1; i < length; ++i) wide[i] = i == 3 ? 0 : L'a' + (wchar_t)i;
        }
        input = wide;
    } else {
        if (test == 1 && locale) length = 2;
        unsigned char *bytes = end - length;
        if (length) {
            if (test == 1 && locale) { bytes[0] = 0xc3; bytes[1] = 0xa9; }
            else {
                bytes[0] = test == 1 ? 'A' : 'a';
                for (size_t i = 1; i < length; ++i) bytes[i] = i == 3 ? 0 : (unsigned char)('a' + i);
            }
        }
        input = bytes;
    }
    static const char *formats[2][8] = {
        { "[%.0s]", "[%.1s]", "[%.3s]", "[%8.3s]", "[%-8.3s]",
          "[%.*s]%n", "[%2$.*1$s]%3$n", "[%.*s]%n" },
        { "[%.0ls]", "[%.1ls]", "[%.3ls]", "[%8.3ls]", "[%-8.3ls]",
          "[%.*ls]%n", "[%2$.*1$ls]%3$n", "[%.*ls]%n" }
    };
    static const wchar_t *wide_formats[2][8] = {
        { L"[%.0s]", L"[%.1s]", L"[%.3s]", L"[%8.3s]", L"[%-8.3s]",
          L"[%.*s]%n", L"[%2$.*1$s]%3$n", L"[%.*s]%n" },
        { L"[%.0ls]", L"[%.1ls]", L"[%.3ls]", L"[%8.3ls]", L"[%-8.3ls]",
          L"[%.*ls]%n", L"[%2$.*1$ls]%3$n", L"[%.*ls]%n" }
    };
    struct {
        unsigned char before[8];
        union { char bytes[64]; wchar_t wide[64]; } text;
        unsigned char after[8];
    } output;
    memset(&output, 0x5a, sizeof output);
    struct { int before, value, after; } count = { 0x12345678, -77, 0x23456789 };
    int precision = test == 7 ? -1 : 3;
    int rc;
    errno = EDOM;
#define PRECISION_SPAN_CALL(...) do { \
    if (api == 0) rc = snprintf(output.text.bytes, 64, formats[kind][test], __VA_ARGS__); \
    else if (api == 1) rc = call_vsnprintf(output.text.bytes, 64, formats[kind][test], __VA_ARGS__); \
    else if (api == 2) rc = swprintf(output.text.wide, 64, wide_formats[kind][test], __VA_ARGS__); \
    else rc = call_vswprintf(output.text.wide, 64, wide_formats[kind][test], __VA_ARGS__); \
} while (0)
    if (kind) {
        const wchar_t *wide_input = input;
        if (test >= 5) PRECISION_SPAN_CALL(precision, wide_input, &count.value);
        else PRECISION_SPAN_CALL(wide_input);
    } else {
        const char *narrow_input = input;
        if (test >= 5) PRECISION_SPAN_CALL(precision, narrow_input, &count.value);
        else PRECISION_SPAN_CALL(narrow_input);
    }
#undef PRECISION_SPAN_CALL
    int error = errno;
    REG_CHECK(munmap(mapping, (size_t)page_size * 2) == 0);
    printf("precision:span:%u:%u:%u:%u:%u:result:%d:%d:%08x:%d:%08x:",
           registered, locale, kind, test, api, rc, error,
           (unsigned)count.before, count.value, (unsigned)count.after);
    const unsigned char *raw = (const unsigned char *)&output;
    for (size_t i = 0; i < sizeof output; ++i) printf("%02x", raw[i]);
    putchar('\n');
    REG_CHECK(fflush(stdout) == 0);
    return 0;
}

static int gnu_precision_spans(void) {
    static const char *providers[] = {
        "snprintf", "vsnprintf", "swprintf", "vswprintf", "setlocale", "register_printf_specifier"
    };
    for (size_t i = 0; i < sizeof providers / sizeof providers[0]; ++i)
        REG_CHECK(check_gnu_provider(providers[i]) == 0);
    alarm(45);
    unsigned failures = 0;
    for (unsigned registered = 0; registered < 2; ++registered) {
        if (registered) REG_CHECK(register_printf_specifier('Q', NULL, NULL) == 0);
        for (unsigned locale = 0; locale < 2; ++locale) {
            REG_CHECK(setlocale(LC_ALL, locale ? "C.UTF-8" : "C") != NULL);
            for (unsigned kind = 0; kind < 2; ++kind)
                for (unsigned test = 0; test < 8; ++test)
                    for (unsigned api = 0; api < 4; ++api) {
                        REG_CHECK(fflush(stdout) == 0);
                        pid_t child = fork();
                        REG_CHECK(child >= 0);
                        if (child == 0) _exit(gnu_precision_span_cell(registered, locale, kind, test, api));
                        int status;
                        pid_t waited;
                        do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
                        REG_CHECK(waited == child);
                        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                            printf("precision:span:%u:%u:%u:%u:%u:failure:%d:%d\n",
                                   registered, locale, kind, test, api,
                                   WIFSIGNALED(status) ? WTERMSIG(status) : 0,
                                   WIFEXITED(status) ? WEXITSTATUS(status) : -1);
                            ++failures;
                        }
                    }
        }
    }
    puts("precision:complete:spans");
    alarm(0);
    return failures ? 1 : 0;
}

/* Wide text is not multibyte input. Exercise both paths before and after GNU
 * registration, with actual locale selection and independently owned FILEs. */
static int gnu_wide_locale(void) {
    static const char *locales[] = { "C", "C.UTF-8" };
    static const wchar_t *formats[] = {
        L"\u03a9\U00010400", L"%ls", L"[%8.2ls]", L"%lc:%C",
        L"\u03a9=%d:%.1f", L"%ls:%s", L"%s", L"%s", L"[%s]",
        L"%.1s", L"[%5.1s]", L"%.0s", L"%.1s", L"%.2s",
        L"%ls:%s%n", L"%ls:%s%n", L"%ls:%.1f", L"%%:%s", L"%s",
        L"%ls", L"%lc", L"%s", L"%6.3s", L"%6.4s", L"%ls"
    };
    static const char *providers[] = {
        "swprintf", "vswprintf", "fwprintf", "vfwprintf", "open_wmemstream",
        "fclose", "free", "setlocale", "register_printf_specifier"
    };
    alarm(30);
    for (size_t i = 0; i < sizeof providers / sizeof providers[0]; ++i)
        REG_CHECK(check_gnu_provider(providers[i]) == 0);
    for (unsigned registered = 0; registered < 2; ++registered) {
        if (registered) REG_CHECK(register_printf_specifier('Q', NULL, NULL) == 0);
        for (unsigned locale = 0; locale < 2; ++locale) {
            REG_CHECK(setlocale(LC_ALL, locales[locale]) != NULL);
            for (unsigned test = 0; test < sizeof formats / sizeof formats[0]; ++test) {
                for (unsigned api = 0; api < 4; ++api) {
                    struct { unsigned char before[8]; wchar_t text[64]; unsigned char after[8]; } output;
                    memset(&output, 0xa5, sizeof output);
                    for (unsigned i = 0; i < 64; ++i) output.text[i] = 0x5a5a;
                    struct { int before, value, after; } count = { 0x12345678, -77, 0x23456789 };
                    wchar_t *allocated = NULL;
                    size_t size = SIZE_MAX;
                    FILE *stream = NULL;
                    if (api >= 2) {
                        size = 0;
                        stream = open_wmemstream(&allocated, &size);
                        REG_CHECK(stream != NULL);
                    }
                    const wchar_t *format = formats[test];
                    int rc = -99;
                    errno = EDOM;
#define WIDE_LOCALE_CALL(...) do { \
    if (api == 0) rc = swprintf(output.text, 64, format, __VA_ARGS__); \
    else if (api == 1) rc = call_vswprintf(output.text, 64, format, __VA_ARGS__); \
    else if (api == 2) rc = fwprintf(stream, format, __VA_ARGS__); \
    else rc = reg_vfwprintf(stream, format, __VA_ARGS__); \
} while (0)
                    switch (test) {
                    case 1: WIDE_LOCALE_CALL(L"caf\u00e9\U00010400"); break;
                    case 2: WIDE_LOCALE_CALL(L"\u03a9\U00010400x"); break;
                    case 3: WIDE_LOCALE_CALL((wint_t)L'\u03a9', (wint_t)0x10400); break;
                    case 4: WIDE_LOCALE_CALL(42, 1.5); break;
                    case 5: WIDE_LOCALE_CALL(L"\u03a9", "tail"); break;
                    case 6: case 22: case 23: WIDE_LOCALE_CALL("caf\xc3\xa9"); break;
                    case 7: case 8: case 9: case 10: WIDE_LOCALE_CALL("a\x80" "b"); break;
                    case 11: WIDE_LOCALE_CALL("\x80"); break;
                    case 12: case 13: WIDE_LOCALE_CALL("\xc3\xa9\x80"); break;
                    case 14: WIDE_LOCALE_CALL(L"\u03a9", "\xc3\xa9", &count.value); break;
                    case 15: WIDE_LOCALE_CALL(L"\u03a9", "tail", &count.value); break;
                    case 16: WIDE_LOCALE_CALL(L"\u03a9", 1.5); break;
                    case 17: WIDE_LOCALE_CALL("ASCII"); break;
                    case 18: WIDE_LOCALE_CALL("\xc3"); break;
                    case 19: WIDE_LOCALE_CALL(L""); break;
                    case 20: WIDE_LOCALE_CALL((wint_t)0); break;
                    case 21: WIDE_LOCALE_CALL((const char *)NULL); break;
                    case 24: WIDE_LOCALE_CALL((const wchar_t *)NULL); break;
                    default: WIDE_LOCALE_CALL(0);
                    }
#undef WIDE_LOCALE_CALL
                    int error = errno;
                    if (api >= 2) {
                        REG_CHECK(fclose(stream) == 0 && allocated != NULL && size < 64);
                        memcpy(output.text, allocated, (size + 1) * sizeof(wchar_t));
                        free(allocated);
                    }
                    if (test == 17) REG_CHECK(rc == 7);
                    if (test == 15 && registered) REG_CHECK(rc == 6 && count.value == 6);
                    printf("wide:locale:%u:%u:%u:%u:%d:%d:%zu:%08x:%d:%08x:",
                           registered, locale, test, api, rc, error, size,
                           (unsigned)count.before, count.value, (unsigned)count.after);
                    for (size_t i = 0; i < sizeof output.before; ++i) printf("%02x", output.before[i]);
                    putchar(':');
                    for (unsigned i = 0; i < 64; ++i) printf("%08x", (unsigned)output.text[i]);
                    putchar(':');
                    for (size_t i = 0; i < sizeof output.after; ++i) printf("%02x", output.after[i]);
                    putchar('\n');
                }
            }
        }
    }
    puts("wide:complete:locale");
    alarm(0);
    return 0;
}

static int gnu_registration_wide(void) {
    alarm(20);
    reg_setup();
    struct reg_pair pair = { 23, 3.25 };
    const wchar_t *fmt = L"begin:%Q|%Y|%T|%R|%U|%\u00e9%n:end";
    wchar_t buffer[512]; int count, rc;
#define REG_WARGS 7, "text", 11, pair, 1.25, &count
    for (int variant = 0; variant < 2; ++variant) {
        count = -1;
        rc = variant ? call_vswprintf(buffer, 512, fmt, REG_WARGS) : swprintf(buffer, 512, fmt, REG_WARGS);
        REG_CHECK(rc >= 0 && (size_t)rc == wcslen(buffer));
        reg_wrow(variant ? "vswprintf" : "swprintf", rc, count, buffer);
    }
    for (int variant = 0; variant < 2; ++variant) {
        wchar_t *allocated = NULL; size_t len = 0; count = -1;
        FILE *stream = open_wmemstream(&allocated, &len); REG_CHECK(stream);
        rc = variant ? reg_vfwprintf(stream, fmt, REG_WARGS) : fwprintf(stream, fmt, REG_WARGS);
        REG_CHECK(fclose(stream) == 0 && rc >= 0 && len == (size_t)rc);
        reg_wrow(variant ? "vfwprintf" : "fwprintf", rc, count, allocated); free(allocated);
    }
    /* stdout is byte-oriented above; separate real wide streams bind both
     * stdout entry points without changing the orientation of an existing FILE. */
    fflush(stdout);
    FILE *saved = stdout;
    for (int variant = 0; variant < 2; ++variant) {
        wchar_t *allocated = NULL; size_t len = 0; count = -1;
        FILE *stream = open_wmemstream(&allocated, &len); REG_CHECK(stream);
        stdout = stream;
        rc = variant ? reg_vwprintf(fmt, REG_WARGS) : wprintf(fmt, REG_WARGS);
        stdout = saved;
        REG_CHECK(fclose(stream) == 0 && rc >= 0 && len == (size_t)rc);
        reg_wrow(variant ? "vwprintf" : "wprintf", rc, count, allocated); free(allocated);
    }
    puts("reg:complete:wide");
    alarm(0);
    return 0;
#undef REG_WARGS
}

/* More than 32 arguments must keep their values and ABI classes across every
 * frontend. The late long double also checks stack alignment after GP and FP
 * register exhaustion; the late %n must still be reached after truncation. */
static int many_printf_arguments(void) {
    static const char *providers[] = {
        "snprintf", "vsnprintf", "sprintf", "vsprintf", "asprintf", "vasprintf",
        "fprintf", "vfprintf", "printf", "vprintf", "dprintf", "vdprintf",
        "swprintf", "vswprintf", "fwprintf", "vfwprintf", "wprintf", "vwprintf"
    };
    for (size_t i = 0; i < sizeof providers / sizeof providers[0]; ++i)
        if (check_gnu_provider(providers[i])) return 1;
#define MANY_TEN "%02d:%02d:%02d:%02d:%02d:%02d:%02d:%02d:%02d:%02d:"
#define MANY_WTEN L"%02d:%02d:%02d:%02d:%02d:%02d:%02d:%02d:%02d:%02d:"
#define MANY_ARGS \
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, \
    11, 12, 13, 14, 15, 16, 17, 18, 19, 20, \
    21, 22, 23, 24, 25, 26, 27, 28, 29, 30, \
    -7, 2, 3.25, "tail", -4294967297L, 1.125L, &count
    const char *format = MANY_TEN MANY_TEN MANY_TEN "%*.*f|%s|%ld|%.3Lf%n";
    /* No %n in the wide case: count stores use an incremental sink, whereas
     * this case must also reach the ordinary wide argument extraction path. */
    const wchar_t *wide_format = MANY_WTEN MANY_WTEN MANY_WTEN L"%*.*f|%s|%ld|%.3Lf";
    const char *expected =
        "01:02:03:04:05:06:07:08:09:10:11:12:13:14:15:16:17:18:19:20:"
        "21:22:23:24:25:26:27:28:29:30:3.25   |tail|-4294967297|1.125";
    const size_t expected_length = strlen(expected);
    for (unsigned api = 0; api < 12; ++api) {
        char buffer[512] = {0}, *allocated = NULL;
        size_t size = 0;
        int count = -1, rc = -1;
        FILE *stream = NULL;
        if (api >= 6 && api < 10) {
            stream = open_memstream(&allocated, &size);
            REG_CHECK(stream != NULL);
        }
        switch (api) {
        case 0: rc = snprintf(buffer, sizeof buffer, format, MANY_ARGS); break;
        case 1: rc = call_vsnprintf(buffer, sizeof buffer, format, MANY_ARGS); break;
        case 2: rc = sprintf(buffer, format, MANY_ARGS); break;
        case 3: rc = call_vsprintf(buffer, format, MANY_ARGS); break;
        case 4: rc = asprintf(&allocated, format, MANY_ARGS); break;
        case 5: rc = call_vasprintf(&allocated, format, MANY_ARGS); break;
        case 6: rc = fprintf(stream, format, MANY_ARGS); break;
        case 7: rc = call_vfprintf(stream, format, MANY_ARGS); break;
        case 8: case 9: {
            REG_CHECK(fflush(stdout) == 0);
            FILE *saved = stdout;
            stdout = stream;
            rc = api == 8 ? printf(format, MANY_ARGS) : reg_vprintf(format, MANY_ARGS);
            stdout = saved;
            break;
        }
        case 10: case 11: {
            int descriptors[2];
            REG_CHECK(pipe(descriptors) == 0);
            rc = api == 10 ? dprintf(descriptors[1], format, MANY_ARGS)
                           : call_vdprintf(descriptors[1], format, MANY_ARGS);
            REG_CHECK(close(descriptors[1]) == 0);
            ssize_t received = read(descriptors[0], buffer, sizeof buffer - 1);
            REG_CHECK(close(descriptors[0]) == 0 && received == (ssize_t)expected_length);
            buffer[received] = 0;
            break;
        }
        }
        if (stream != NULL) REG_CHECK(fclose(stream) == 0 && size == expected_length);
        const char *output = allocated ? allocated : buffer;
        REG_CHECK(rc == (int)expected_length && count == rc && strcmp(output, expected) == 0);
        free(allocated);
    }
    for (unsigned api = 0; api < 6; ++api) {
        wchar_t buffer[512] = {0}, *allocated = NULL;
        size_t size = 0;
        int count = -1, rc = -1;
        FILE *stream = NULL;
        if (api >= 2) {
            stream = open_wmemstream(&allocated, &size);
            REG_CHECK(stream != NULL);
        }
        switch (api) {
        case 0: rc = swprintf(buffer, 512, wide_format, MANY_ARGS); break;
        case 1: rc = call_vswprintf(buffer, 512, wide_format, MANY_ARGS); break;
        case 2: rc = fwprintf(stream, wide_format, MANY_ARGS); break;
        case 3: rc = reg_vfwprintf(stream, wide_format, MANY_ARGS); break;
        case 4: case 5: {
            REG_CHECK(fflush(stdout) == 0);
            FILE *saved = stdout;
            stdout = stream;
            rc = api == 4 ? wprintf(wide_format, MANY_ARGS) : reg_vwprintf(wide_format, MANY_ARGS);
            stdout = saved;
            break;
        }
        }
        if (stream != NULL) REG_CHECK(fclose(stream) == 0 && size == expected_length);
        const wchar_t *output = allocated ? allocated : buffer;
        REG_CHECK(rc == (int)expected_length && wcslen(output) == expected_length);
        for (size_t i = 0; i <= expected_length; ++i)
            REG_CHECK(output[i] == (unsigned char)expected[i]);
        free(allocated);
    }
    for (size_t capacity = 0; capacity <= 1; ++capacity) {
        char buffer[8];
        memset(buffer, 0xa5, sizeof buffer);
        int count = -1;
        int rc = snprintf(buffer, capacity, format, MANY_ARGS);
        REG_CHECK(rc == (int)expected_length && count == rc);
        if (capacity) REG_CHECK(buffer[0] == 0);
        for (size_t i = capacity; i < sizeof buffer; ++i)
            REG_CHECK((unsigned char)buffer[i] == 0xa5);
    }
#undef MANY_ARGS
#undef MANY_WTEN
#undef MANY_TEN
    return 0;
}

static volatile int reg_limit_arginfo_calls;
static volatile int reg_limit_custom_type;

static int reg_limit_multi_info(const struct printf_info *info, size_t n, int *types, int *sizes) {
    (void)info;
    ++reg_limit_arginfo_calls;
    /* Note: GNU parse_printf_format passes &spec.size (a single int) as sizes,
     * so portable callbacks only touch sizes[0]. */
    if (n > 0 && sizes) sizes[0] = sizeof(int);
    for (size_t i = 0; i < n && i < 3; ++i) types[i] = PA_INT;
    return 3;
}

static int reg_limit_mod_print(FILE *stream, const struct printf_info *info,
                               const void *const *args) {
    int val = *(const int *)args[0];
    unsigned flags = (unsigned)info->is_char | ((unsigned)info->is_short << 1) |
                     ((unsigned)info->is_long << 2) | ((unsigned)info->is_long_double << 3);
    return fprintf(stream, "M{%d,%u,%x}", val, (unsigned)info->user, flags);
}

static void reg_limit_u64_read(void *memory, va_list *ap) {
    *(uint64_t *)memory = va_arg(*ap, uint64_t);
}

static int reg_limit_type_info(const struct printf_info *info, size_t n, int *types, int *sizes) {
    (void)info;
    if (n > 0) {
        types[0] = reg_limit_custom_type;
        if (sizes) sizes[0] = (int)sizeof(uint64_t);
    }
    return 1;
}

static int reg_limit_type_print(FILE *stream, const struct printf_info *info,
                                const void *const *args) {
    (void)info;
    if (reg_limit_custom_type & PA_FLAG_PTR) {
        const uint64_t *ptr = *(const uint64_t *const *)args[0];
        return fprintf(stream, "P{%016llx}", (unsigned long long)*ptr);
    }
    const uint64_t *value = *(const uint64_t *const *)args[0];
    return fprintf(stream, "C{%016llx}", (unsigned long long)*value);
}

static int gnu_registration_limits(void) {
    alarm(20);
    setvbuf(stdout, NULL, _IONBF, 0);
    static const char *providers[] = {
        "register_printf_specifier", "register_printf_modifier",
        "register_printf_type", "parse_printf_format", "snprintf"
    };
    for (size_t i = 0; i < sizeof providers / sizeof providers[0]; ++i)
        REG_CHECK(check_gnu_provider(providers[i]) == 0);

    errno = 0;
    int r_neg = register_printf_specifier(-1, reg_limit_mod_print, reg_limit_multi_info);
    printf("reg:limit:spec-neg:%d:%d\n", r_neg, errno);
    REG_CHECK(r_neg == -1 && errno == EINVAL);

    errno = 0;
    int r_hi = register_printf_specifier(256, reg_limit_mod_print, reg_limit_multi_info);
    printf("reg:limit:spec-hi:%d:%d\n", r_hi, errno);
    REG_CHECK(r_hi == -1 && errno == EINVAL);

    /* Multi-argument arginfo negotiation side-effects across capacity bounds */
    REG_CHECK(register_printf_specifier('N', reg_limit_mod_print, reg_limit_multi_info) == 0);
    int ptypes[8];
    const char *fmt_n = "%N";
    const char *fmt_pos_n = "%2$N";

    reg_limit_arginfo_calls = 0;
    size_t pn0 = parse_printf_format(fmt_n, 0, NULL);
    printf("reg:limit:parse0:%zu:%d\n", pn0, (int)reg_limit_arginfo_calls);
    REG_CHECK(pn0 == 3 && reg_limit_arginfo_calls == 1);

    for (size_t i = 0; i < 8; ++i) ptypes[i] = -77;
    reg_limit_arginfo_calls = 0;
    size_t pn_pos = parse_printf_format(fmt_pos_n, 1, ptypes);
    printf("reg:limit:parse-pos1:%zu:%d:%d\n", pn_pos, (int)reg_limit_arginfo_calls, ptypes[0]);
    REG_CHECK(pn_pos == 2 && reg_limit_arginfo_calls == 1 && ptypes[0] == -77);

    for (size_t i = 0; i < 8; ++i) ptypes[i] = -77;
    reg_limit_arginfo_calls = 0;
    size_t pn_pos_mix = parse_printf_format("%2$N|%1$d", 4, ptypes);
    printf("reg:limit:parse-pos4:%zu:%d:%d:%d:%d:%d:%d\n",
           pn_pos_mix, (int)reg_limit_arginfo_calls,
           ptypes[0], ptypes[1], ptypes[2], ptypes[3], ptypes[4]);
    REG_CHECK(pn_pos_mix == 2 && reg_limit_arginfo_calls == 2 && ptypes[4] == -77);

    for (size_t i = 0; i < 8; ++i) ptypes[i] = -77;
    reg_limit_arginfo_calls = 0;
    size_t pn2 = parse_printf_format(fmt_n, 2, ptypes);
    printf("reg:limit:parse2:%zu:%d:%d:%d:%d\n",
           pn2, (int)reg_limit_arginfo_calls, ptypes[0], ptypes[1], ptypes[2]);
    REG_CHECK(pn2 == 3 && reg_limit_arginfo_calls == 2);

    for (size_t i = 0; i < 8; ++i) ptypes[i] = -77;
    reg_limit_arginfo_calls = 0;
    size_t pn8 = parse_printf_format(fmt_n, 8, ptypes);
    printf("reg:limit:parse8:%zu:%d:%d:%d:%d:%d\n",
           pn8, (int)reg_limit_arginfo_calls, ptypes[0], ptypes[1], ptypes[2], ptypes[3]);
    REG_CHECK(pn8 == 3 && reg_limit_arginfo_calls == 2);

    /* Modifier longest-match, non-chaining, and 16-slot exhaustion */
    int m1 = register_printf_modifier(L"z");
    int m2 = register_printf_modifier(L"zz");
    int m3 = register_printf_modifier(L"xy");
    REG_CHECK(m1 == 1 && m2 == 2 && m3 == 4);
    int (*legacy_reg)(int, printf_function *, printf_arginfo_function *) =
        (int (*)(int, printf_function *, printf_arginfo_function *))dlsym(
            RTLD_DEFAULT, "register_printf_function");
    REG_CHECK(legacy_reg && legacy_reg('M', reg_limit_mod_print, reg_legacy_info) == 0);
    char buffer[256];
    const char *fmt_mod = "%zM|%zzM|%zxyM|%zzlM";
    int rc = snprintf(buffer, sizeof buffer, fmt_mod, 10, 20, 30, 40);
    reg_row("mod-combo", rc, 0, buffer, strlen(buffer));

    int mod_count = 3;
    while (mod_count < 32) {
        errno = 0;
        int m = register_printf_modifier(L"q");
        if (m < 0) {
            printf("reg:limit:modifiers:%d:%d:%d\n", mod_count, m, errno);
            REG_CHECK(mod_count == 16 && m == -1 && errno == ENOSPC);
            break;
        }
        ++mod_count;
    }

    /* Custom type 248-slot table (PA_LAST=8..255) exhaustion and formatting */
    int type_first = -1, type_last = -1, type_count = 0;
    while (type_count < 300) {
        errno = 0;
        int t = register_printf_type(reg_limit_u64_read);
        if (t < 0) {
            printf("reg:limit:types:%d:%d:%d:%d:%d\n",
                   type_count, type_first, type_last, t, errno);
            REG_CHECK(type_count == 248 && type_first == PA_LAST &&
                      type_last == 255 && t == -1 && errno == ENOSPC);
            break;
        }
        if (type_count == 0) type_first = t;
        type_last = t;
        ++type_count;
    }

    REG_CHECK(register_printf_specifier('C', reg_limit_type_print, reg_limit_type_info) == 0);
    const char *fmt_c = "%C";
    uint64_t payload = 0x0123456789abcdefULL;

    reg_limit_custom_type = type_last;
    rc = snprintf(buffer, sizeof buffer, fmt_c, payload);
    reg_row("type-255", rc, type_last, buffer, strlen(buffer));

    reg_limit_custom_type = type_first | PA_FLAG_PTR;
    rc = snprintf(buffer, sizeof buffer, fmt_c, &payload);
    reg_row("type-ptr-flag", rc, reg_limit_custom_type, buffer, strlen(buffer));

    puts("reg:complete:limits");
    alarm(0);
    return 0;
}

static atomic_int reg_conc_stop;

static int reg_w_v1(FILE *stream, const struct printf_info *info, const void *const *args) {
    int v = *(const int *)args[0];
    return info->wide ? fwprintf(stream, L"W1{%d}", v) : fprintf(stream, "W1{%d}", v);
}

static int reg_w_v2(FILE *stream, const struct printf_info *info, const void *const *args) {
    int v = *(const int *)args[0];
    return info->wide ? fwprintf(stream, L"W2{%d}", v) : fprintf(stream, "W2{%d}", v);
}

static int reg_w_info(const struct printf_info *info, size_t n, int *types, int *sizes) {
    (void)info;
    if (n > 0) {
        types[0] = PA_INT;
        if (sizes) sizes[0] = sizeof(int);
    }
    return 1;
}

static void *reg_conc_formatter_worker(void *arg) {
    unsigned id = (unsigned)(uintptr_t)arg;
    struct reg_pair pair = { (int)(100 + id), 2.5 };
    const char *nfmt = "%Q|%Y|%T|%U|%W%n";
    const wchar_t *wfmt = L"%Q|%Y|%T|%U|%W%n";
    for (unsigned iter = 0; iter < 200; ++iter) {
        char nbuf[256];
        int ncount = -1;
        int nrc = snprintf(nbuf, sizeof nbuf, nfmt,
                           (int)iter, "ok", 9, pair, 1.25, 77, &ncount);
        if (nrc <= 0 || ncount != nrc || (size_t)nrc != strlen(nbuf)) return (void *)1;
        if (strstr(nbuf, "|W1{77}") == NULL && strstr(nbuf, "|W2{77}") == NULL) return (void *)2;

        wchar_t wbuf[256];
        int wcount = -1;
        int wrc = swprintf(wbuf, 256, wfmt,
                           (int)iter, "ok", 9, pair, 1.25, 88, &wcount);
        if (wrc <= 0 || wcount != wrc || (size_t)wrc != wcslen(wbuf)) return (void *)3;
        if (wcsstr(wbuf, L"|W1{88}") == NULL && wcsstr(wbuf, L"|W2{88}") == NULL) return (void *)4;

        int ptypes[8] = { -1, -1, -1, -1, -1, -1, -1, -1 };
        size_t pn = parse_printf_format(nfmt, 8, ptypes);
        if (pn != 7 || ptypes[0] != PA_INT || ptypes[1] != PA_STRING || ptypes[3] != reg_pair_type)
            return (void *)5;
    }
    return NULL;
}

static void *reg_conc_mutator_worker(void *arg) {
    (void)arg;
    unsigned step = 0;
    while (!atomic_load_explicit(&reg_conc_stop, memory_order_relaxed)) {
        printf_function *fn = (step & 1U) ? reg_w_v2 : reg_w_v1;
        if (register_printf_specifier('W', fn, reg_w_info) != 0) return (void *)6;
        /* Also exercise concurrent registration/unregistration on a disjoint slot */
        if ((step & 3U) == 0) {
            if (register_printf_specifier('J', reg_letter, reg_noargs) != 0) return (void *)7;
        } else if ((step & 3U) == 2) {
            if (register_printf_specifier('J', NULL, NULL) != 0) return (void *)8;
        }
        ++step;
        if ((step & 15U) == 0) sched_yield();
    }
    return NULL;
}

static int gnu_registration_concurrent(void) {
    alarm(30);
    setvbuf(stdout, NULL, _IONBF, 0);
    reg_setup();
    REG_CHECK(register_printf_specifier('W', reg_w_v1, reg_w_info) == 0);
    atomic_store(&reg_conc_stop, 0);

    pthread_t formatters[4];
    pthread_t mutators[2];
    for (unsigned i = 0; i < 2; ++i)
        REG_CHECK(pthread_create(&mutators[i], NULL, reg_conc_mutator_worker, NULL) == 0);
    for (unsigned i = 0; i < 4; ++i)
        REG_CHECK(pthread_create(&formatters[i], NULL, reg_conc_formatter_worker,
                                 (void *)(uintptr_t)i) == 0);

    for (unsigned i = 0; i < 4; ++i) {
        void *res = NULL;
        REG_CHECK(pthread_join(formatters[i], &res) == 0 && res == NULL);
        printf("reg:concurrent:formatter:%u:ok\n", i);
    }
    atomic_store(&reg_conc_stop, 1);
    for (unsigned i = 0; i < 2; ++i) {
        void *res = NULL;
        REG_CHECK(pthread_join(mutators[i], &res) == 0 && res == NULL);
        printf("reg:concurrent:mutator:%u:ok\n", i);
    }

    /* Post-stress sanity check: replace W with v2 and verify deterministic output */
    REG_CHECK(register_printf_specifier('W', reg_w_v2, reg_w_info) == 0);
    REG_CHECK(register_printf_specifier('J', NULL, NULL) == 0);
    char final_buf[64];
    const char *final_fmt = "%W|[%J]";
    int rc = snprintf(final_buf, sizeof final_buf, final_fmt, 99);
    reg_row("concurrent-final", rc, 0, final_buf, strlen(final_buf));
    puts("reg:complete:concurrent");
    alarm(0);
    return 0;
}

static int printf_contracts(void) {
    int fails = 0;
    fails += test_snprintf_contracts();
    fails += test_sprintf_contracts();
    fails += test_vsnprintf_contracts();
    fails += test_vsprintf_contracts();
    fails += test_fprintf_contracts();
    fails += test_printf_redirect_contracts();
    fails += test_dprintf_contracts();
    fails += test_vdprintf_contracts();
    fails += test_asprintf_contracts();
    fails += test_vasprintf_contracts();
    return fails;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--printf-routes") == 0) return printf_routes();
    if (argc == 2 && strcmp(argv[1], "--many-printf-args") == 0) {
        int rc = many_printf_arguments();
        if (!rc) puts("many-printf-args: PASS (18 frontends)");
        return rc;
    }
    if (argc == 2 && strcmp(argv[1], "--gnu-precision-spans") == 0) return gnu_precision_spans();
    if (argc == 2 && strcmp(argv[1], "--gnu-wide-locale") == 0) return gnu_wide_locale();
    if (argc == 2 && strcmp(argv[1], "--gnu-wide-bounds") == 0) return gnu_wide_bounds();
    if (argc == 2 && strcmp(argv[1], "--gnu-register") == 0) return gnu_registration();
    if (argc == 2 && strcmp(argv[1], "--gnu-register-query-bounds") == 0) return gnu_registration_query_bounds();
    if (argc == 2 && strcmp(argv[1], "--gnu-register-narrow-bounds") == 0) return gnu_registration_narrow_bounds();
    if (argc == 2 && strcmp(argv[1], "--gnu-register-wide") == 0) return gnu_registration_wide();
    if (argc == 2 && strcmp(argv[1], "--gnu-register-wide-bounds") == 0) return gnu_registration_wide_bounds();
    if (argc == 2 && strcmp(argv[1], "--gnu-register-limits") == 0) return gnu_registration_limits();
    if (argc == 2 && strcmp(argv[1], "--gnu-register-concurrent") == 0) return gnu_registration_concurrent();
    if (argc == 2 && strcmp(argv[1], "--gnu-register-combined-fallback") == 0) return gnu_registration_combined_fallback();
    if (argc == 2 && strcmp(argv[1], "--gnu-types") == 0) return gnu_types();
    if (argc == 2 && strcmp(argv[1], "--gnu-size") == 0) return gnu_sizes();
    if (argc == 2 && strcmp(argv[1], "--gnu-errors") == 0) return gnu_size_errors();
    if (argc == 2 && strcmp(argv[1], "--gnu-unknown") == 0) return gnu_unknown_conversions();
    if (argc == 2 && strcmp(argv[1], "--gnu-unknown-registered") == 0) {
        if (check_gnu_provider("register_printf_specifier")) return 1;
        /* Allocating GNU's registration tables changes its formatting route,
         * even though this conversion remains unregistered. Exercise both. */
        if (register_printf_specifier('Q', NULL, NULL) != 0) return 1;
        return gnu_unknown_conversions();
    }
    if (argc == 2 && strcmp(argv[1], "--gnu-rounding") == 0) {
        int rc = gnu_extended_rounding();
        return rc ? rc : gnu_rounding_threads(0);
    }
    if (argc == 2 && strcmp(argv[1], "--gnu-double-rounding") == 0) {
        int rc = gnu_double_rounding();
        return rc ? rc : gnu_rounding_threads(1);
    }
#define CHECK_BINDING(name) \
    if (check_gnu_provider(#name)) return 2; \
    if (dlsym(RTLD_DEFAULT, #name) != (void *)&name) { \
        fprintf(stderr, "FAIL: unexpected relocation for %s\n", #name); \
        return 2; \
    }
    PRINTF_CONTRACTS(CHECK_BINDING)
#undef CHECK_BINDING
    int fails = printf_contracts();
    fails += many_printf_arguments();
#define USE_BINDING(name) direct_##name = &name;
    PRINTF_CONTRACTS(USE_BINDING)
#undef USE_BINDING
    fails += printf_contracts();

    if (fails) {
        fprintf(stderr, "fixture_stdio_printf: %d FAILED\n", fails);
        return 1;
    }
    printf("fixture_stdio_printf: PASS (11 tests)\n");
    return 0;
}
