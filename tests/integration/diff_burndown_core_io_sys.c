#define _GNU_SOURCE
#include <arpa/inet.h>
#include <complex.h>
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <grp.h>
#include <gshadow.h>
#include <locale.h>
#include <malloc.h>
#include <math.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <regex.h>
#include <search.h>
#include <setjmp.h>
#include <shadow.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <threads.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>

static int is_candidate_run(void) {
    const char *p = getenv("LD_PRELOAD");
    return p && strstr(p, "libfrankenlibc_abi.so") != NULL;
}

static const char *prov_of(void *p) {
    if (!p) return "MISSING";
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr(p, &info) && info.dli_fname) {
        const char *slash = strrchr(info.dli_fname, '/');
        return slash ? slash + 1 : info.dli_fname;
    }
    return "UNKNOWN";
}

static void *resolve_cand_or_host(const char *sym, const char *host_alias, const char **prov_out) {
    void *p = dlsym(RTLD_DEFAULT, sym);
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.2.5");
    if (p) {
        *prov_out = prov_of(p);
        return p;
    }
    if (!is_candidate_run() && host_alias) {
        void *hp = dlsym(RTLD_DEFAULT, host_alias);
        if (hp) {
            static char alias_buf[128];
            snprintf(alias_buf, sizeof(alias_buf), "HOST_ALIAS:%s", host_alias);
            *prov_out = alias_buf;
            return hp;
        }
    }
    *prov_out = is_candidate_run() ? "MISSING" : "SPEC_ORACLE";
    return NULL;
}

static void print_ld_bits(long double v) {
    uint64_t sig = 0;
    uint16_t ex = 0;
    memcpy(&sig, &v, 8);
    memcpy(&ex, ((const unsigned char *)&v) + 8, 2);
    printf("ld:%04x:%016llx", (unsigned)ex, (unsigned long long)sig);
}

static void print_f64_bits(double v) {
    uint64_t u = 0;
    memcpy(&u, &v, 8);
    printf("f64:%016llx", (unsigned long long)u);
}

static void print_f32_bits(float v) {
    uint32_t u = 0;
    memcpy(&u, &v, 4);
    printf("f32:%08x", (unsigned)u);
}

/* ---------------- 1. ctype_abi (15) ---------------- */
static void run_ctype_abi(void) {
    {
        const char *prov = NULL;
        typedef const unsigned short **(*fn_t)(void);
        fn_t fn = (fn_t)resolve_cand_or_host("__ctype_b_loc", NULL, &prov);
        printf("SYM __ctype_b_loc %s", prov);
        if (fn) {
            errno = 7777;
            const unsigned short *t = *fn();
            printf(" | a=%d,d=%d,s=%d,e=%d", (t['A'] & _ISupper) != 0, (t['7'] & _ISdigit) != 0, (t[' '] & _ISspace) != 0, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef size_t (*fn_t)(void);
        fn_t fn = (fn_t)resolve_cand_or_host("__ctype_get_mb_cur_max", NULL, &prov);
        printf("SYM __ctype_get_mb_cur_max %s", prov);
        if (fn) {
            setlocale(LC_CTYPE, "C");
            errno = 7777;
            size_t r = fn();
            printf(" | c=%zu,e=%d", r, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef const int32_t **(*fn_t)(void);
        fn_t fn = (fn_t)resolve_cand_or_host("__ctype_tolower_loc", NULL, &prov);
        printf("SYM __ctype_tolower_loc %s", prov);
        if (fn) {
            errno = 7777;
            const int32_t *t = *fn();
            printf(" | Z=%d,a=%d,e=%d", t['Z'], t['a'], errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef const int32_t **(*fn_t)(void);
        fn_t fn = (fn_t)resolve_cand_or_host("__ctype_toupper_loc", NULL, &prov);
        printf("SYM __ctype_toupper_loc %s", prov);
        if (fn) {
            errno = 7777;
            const int32_t *t = *fn();
            printf(" | z=%d,A=%d,e=%d", t['z'], t['A'], errno);
        }
        putchar('\n');
    }
    locale_t cloc = newlocale(LC_CTYPE_MASK, "C", (locale_t)0);
    const char *cl_names[] = {
        "__isalnum_l", "__isalpha_l", "__isblank_l", "__iscntrl_l",
        "__isdigit_l", "__isgraph_l", "__isprint_l", "__ispunct_l",
        "__isspace_l", "__isupper_l", "__isxdigit_l",
    };
    const int probes[] = {'A', 'z', '5', ' ', '\t', '\x01', '!', 'f', 'g', 0};
    for (size_t i = 0; i < sizeof(cl_names) / sizeof(cl_names[0]); i++) {
        const char *prov = NULL;
        typedef int (*fn_t)(int, locale_t);
        fn_t fn = (fn_t)resolve_cand_or_host(cl_names[i], NULL, &prov);
        printf("SYM %s %s", cl_names[i], prov);
        if (fn) {
            unsigned mask = 0;
            errno = 7777;
            for (size_t k = 0; k < sizeof(probes) / sizeof(probes[0]); k++) {
                if (fn(probes[k], cloc) != 0) mask |= (1u << k);
            }
            printf(" | m=%u,e=%d", mask, errno);
        }
        putchar('\n');
    }
    if (cloc) freelocale(cloc);
}

/* ---------------- 2. string_abi (15) ---------------- */
static void run_string_abi(void) {
    {
        const char *prov = NULL;
        typedef void *(*fn_t)(const void *, int, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("memchr", NULL, &prov);
        printf("SYM memchr %s", prov);
        if (fn) {
            const char *s = "abcde12345z";
            errno = 7777;
            char *p1 = (char *)fn(s, '1', 11);
            char *p2 = (char *)fn(s, 'Q', 11);
            printf(" | d1=%ld,n2=%d,e=%d", p1 ? (long)(p1 - s) : -1L, p2 == NULL, errno);
        }
        putchar('\n');
    }
    for (int which = 0; which < 2; which++) {
        const char *name = which == 0 ? "memrchr" : "__memrchr";
        const char *prov = NULL;
        typedef void *(*fn_t)(const void *, int, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host(name, "memrchr", &prov);
        printf("SYM %s %s", name, prov);
        if (fn) {
            const char *s = "abacadaeaf";
            errno = 7777;
            char *p1 = (char *)fn(s, 'a', 10);
            char *p2 = (char *)fn(s, 'z', 10);
            printf(" | d1=%ld,n2=%d,e=%d", p1 ? (long)(p1 - s) : -1L, p2 == NULL, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(const char *, int);
        fn_t fn = (fn_t)resolve_cand_or_host("__strchrnul", "strchrnul", &prov);
        printf("SYM __strchrnul %s", prov);
        if (fn) {
            const char *s = "hello-world";
            errno = 7777;
            char *p1 = fn(s, '-');
            char *p2 = fn(s, 'Z');
            printf(" | d1=%ld,d2=%ld,e=%d", (long)(p1 - s), (long)(p2 - s), errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef void *(*fn_t)(void *, const void *, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("memmove", NULL, &prov);
        printf("SYM memmove %s", prov);
        if (fn) {
            char b1[32] = "0123456789abcdef";
            char b2[32] = "0123456789abcdef";
            errno = 7777;
            fn(b1 + 3, b1, 8);
            fn(b2, b2 + 4, 8);
            printf(" | b1=%.16s,b2=%.16s,e=%d", b1, b2, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const char *, const char *, int);
        fn_t fn = (fn_t)resolve_cand_or_host("fnmatch", NULL, &prov);
        printf("SYM fnmatch %s", prov);
        if (fn) {
            errno = 7777;
            int r1 = fn("foo*bar?.c", "fooXYZbar1.c", 0);
            int r2 = fn("a/b/*", "a/b/c/d", FNM_PATHNAME);
            int r3 = fn("*.TXT", "readme.txt", FNM_CASEFOLD);
            printf(" | r=%d,%d,%d,e=%d", r1, r2, r3, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const regex_t *, const char *, size_t, regmatch_t *, int);
        fn_t fn = (fn_t)resolve_cand_or_host("regexec", NULL, &prov);
        printf("SYM regexec %s", prov);
        if (fn) {
            regex_t rx;
            regmatch_t m[2];
            int rc = regcomp(&rx, "([0-9]+)-([a-z]+)", REG_EXTENDED);
            errno = 7777;
            int r1 = rc == 0 ? fn(&rx, "pre 42-abc post", 2, m, 0) : -99;
            int r2 = rc == 0 ? fn(&rx, "no-match", 2, m, 0) : -99;
            if (rc == 0) regfree(&rx);
            printf(" | r1=%d,s=%lld,e0=%lld,r2=%d,e=%d", r1, (long long)m[0].rm_so, (long long)m[0].rm_eo, r2, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(const char *, int);
        fn_t fn = (fn_t)resolve_cand_or_host("strchr", NULL, &prov);
        printf("SYM strchr %s", prov);
        if (fn) {
            const char *s = "banana";
            errno = 7777;
            char *p1 = fn(s, 'a');
            char *p2 = fn(s, '\0');
            char *p3 = fn(s, 'q');
            printf(" | %ld,%ld,%d,e=%d", (long)(p1 - s), (long)(p2 - s), p3 == NULL, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(const char *, int);
        fn_t fn = (fn_t)resolve_cand_or_host("strrchr", NULL, &prov);
        printf("SYM strrchr %s", prov);
        if (fn) {
            const char *s = "banana";
            errno = 7777;
            char *p1 = fn(s, 'a');
            char *p2 = fn(s, '\0');
            char *p3 = fn(s, 'q');
            printf(" | %ld,%ld,%d,e=%d", (long)(p1 - s), (long)(p2 - s), p3 == NULL, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const char *, const char *);
        fn_t fn = (fn_t)resolve_cand_or_host("strcmp", NULL, &prov);
        printf("SYM strcmp %s", prov);
        if (fn) {
            errno = 7777;
            int a = fn("abc", "abc");
            int b = fn("abc", "abd") < 0 ? -1 : 1;
            int c = fn("abe", "abd") > 0 ? 1 : -1;
            printf(" | %d,%d,%d,e=%d", a, b, c, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(char *, const char *, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("strncat", NULL, &prov);
        printf("SYM strncat %s", prov);
        if (fn) {
            char b[32] = "hi:";
            errno = 7777;
            fn(b, "worldwide", 5);
            printf(" | s=%s,e=%d", b, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(char *, const char *, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("strncpy", NULL, &prov);
        printf("SYM strncpy %s", prov);
        if (fn) {
            char b[12];
            memset(b, 'X', sizeof(b));
            errno = 7777;
            fn(b, "cat", 8);
            printf(" | s=%s,z7=%d,x8=%c,e=%d", b, (int)b[7], b[8], errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(const char *, const char *);
        fn_t fn = (fn_t)resolve_cand_or_host("strstr", NULL, &prov);
        printf("SYM strstr %s", prov);
        if (fn) {
            const char *s = "mississippi";
            errno = 7777;
            char *p1 = fn(s, "issi");
            char *p2 = fn(s, "");
            char *p3 = fn(s, "xyz");
            printf(" | %ld,%ld,%d,e=%d", (long)(p1 - s), (long)(p2 - s), p3 == NULL, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(char *, const char *);
        fn_t fn = (fn_t)resolve_cand_or_host("strtok", NULL, &prov);
        printf("SYM strtok %s", prov);
        if (fn) {
            char b[] = ",,one:two::three,";
            errno = 7777;
            char *t1 = fn(b, ",:");
            char *t2 = fn(NULL, ",:");
            char *t3 = fn(NULL, ",:");
            char *t4 = fn(NULL, ",:");
            printf(" | %s|%s|%s|%d,e=%d", t1, t2, t3, t4 == NULL, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(char *, const char *, char **);
        fn_t fn = (fn_t)resolve_cand_or_host("strtok_r", NULL, &prov);
        printf("SYM strtok_r %s", prov);
        if (fn) {
            char b[] = "a/b//c";
            char *sv = NULL;
            errno = 7777;
            char *t1 = fn(b, "/", &sv);
            char *t2 = fn(NULL, "/", &sv);
            char *t3 = fn(NULL, "/", &sv);
            char *t4 = fn(NULL, "/", &sv);
            printf(" | %s|%s|%s|%d,e=%d", t1, t2, t3, t4 == NULL, errno);
        }
        putchar('\n');
    }
}

/* ---------------- 3. fortify_abi (18) ---------------- */
static int call_vswprintf_chk(
    int (*fn)(wchar_t *, size_t, int, size_t, const wchar_t *, va_list),
    wchar_t *buf, size_t n, int flag, size_t slen, const wchar_t *fmt, ...
) {
    va_list ap;
    va_start(ap, fmt);
    int r = fn(buf, n, flag, slen, fmt, ap);
    va_end(ap);
    return r;
}

static void run_fortify_abi(void) {
    {
        const char *prov = NULL;
        typedef void *(*fn_t)(void *, int, size_t, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__memset_explicit_chk", NULL, &prov);
        printf("SYM __memset_explicit_chk %s", prov);
        if (fn) {
            unsigned char b[16];
            memset(b, 0xAA, sizeof(b));
            errno = 7777;
            fn(b, 0x5A, 8, sizeof(b));
            printf(" | %02x,%02x,%02x,e=%d", b[0], b[7], b[8], errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int, char *, size_t, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__ptsname_r_chk", NULL, &prov);
        printf("SYM __ptsname_r_chk %s", prov);
        if (fn) {
            char b[64];
            errno = 7777;
            int r = fn(-1, b, sizeof(b), sizeof(b));
            printf(" | r=%d,e=%d", r, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int, char *, size_t, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__ttyname_r_chk", NULL, &prov);
        printf("SYM __ttyname_r_chk %s", prov);
        if (fn) {
            char b[64];
            errno = 7777;
            int r = fn(-1, b, sizeof(b), sizeof(b));
            printf(" | r=%d,e=%d", r, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(char *, const char *, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__stpcpy_chk", NULL, &prov);
        printf("SYM __stpcpy_chk %s", prov);
        if (fn) {
            char b[32];
            errno = 7777;
            char *end = fn(b, "hello", sizeof(b));
            printf(" | s=%s,len=%ld,e=%d", b, (long)(end - b), errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(char *, const char *, size_t, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__stpncpy_chk", NULL, &prov);
        printf("SYM __stpncpy_chk %s", prov);
        if (fn) {
            char b[32];
            memset(b, 'Q', sizeof(b));
            errno = 7777;
            char *end = fn(b, "hi", 6, sizeof(b));
            printf(" | s=%s,len=%ld,z5=%d,e=%d", b, (long)(end - b), (int)b[5], errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(char *, const char *, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__strcat_chk", NULL, &prov);
        printf("SYM __strcat_chk %s", prov);
        if (fn) {
            char b[32] = "ab";
            errno = 7777;
            fn(b, "cde", sizeof(b));
            printf(" | s=%s,e=%d", b, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(char *, const char *, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__strcpy_chk", NULL, &prov);
        printf("SYM __strcpy_chk %s", prov);
        if (fn) {
            char b[32];
            errno = 7777;
            fn(b, "franken", sizeof(b));
            printf(" | s=%s,e=%d", b, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(char *, const char *, size_t, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__strncat_chk", NULL, &prov);
        printf("SYM __strncat_chk %s", prov);
        if (fn) {
            char b[32] = "xy";
            errno = 7777;
            fn(b, "123456", 3, sizeof(b));
            printf(" | s=%s,e=%d", b, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(char *, const char *, size_t, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__strncpy_chk", NULL, &prov);
        printf("SYM __strncpy_chk %s", prov);
        if (fn) {
            char b[32];
            memset(b, 'Z', sizeof(b));
            errno = 7777;
            fn(b, "abc", 6, sizeof(b));
            printf(" | s=%s,z5=%d,e=%d", b, (int)b[5], errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(wchar_t *, size_t, int, size_t, const wchar_t *, ...);
        fn_t fn = (fn_t)resolve_cand_or_host("__swprintf_chk", NULL, &prov);
        printf("SYM __swprintf_chk %s", prov);
        if (fn) {
            wchar_t b[32];
            errno = 7777;
            int r = fn(b, 32, 1, 32, L"n=%d", 42);
            printf(" | r=%d,w0=%d,w2=%d,w3=%d,e=%d", r, (int)b[0], (int)b[2], (int)b[3], errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(wchar_t *, size_t, int, size_t, const wchar_t *, va_list);
        fn_t fn = (fn_t)resolve_cand_or_host("__vswprintf_chk", NULL, &prov);
        printf("SYM __vswprintf_chk %s", prov);
        if (fn) {
            wchar_t b[32];
            errno = 7777;
            int r = call_vswprintf_chk(fn, b, 32, 1, 32, L"k=%x", 0xab);
            printf(" | r=%d,w2=%d,w3=%d,e=%d", r, (int)b[2], (int)b[3], errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef wchar_t *(*fn_t)(wchar_t *, const wchar_t *, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__wcscat_chk", NULL, &prov);
        printf("SYM __wcscat_chk %s", prov);
        if (fn) {
            wchar_t b[16] = L"ab";
            errno = 7777;
            fn(b, L"cd", 16);
            printf(" | len=%zu,c3=%d,e=%d", wcslen(b), (int)b[3], errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef wchar_t *(*fn_t)(wchar_t *, const wchar_t *, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__wcscpy_chk", NULL, &prov);
        printf("SYM __wcscpy_chk %s", prov);
        if (fn) {
            wchar_t b[16];
            errno = 7777;
            fn(b, L"wide", 16);
            printf(" | len=%zu,c0=%d,c3=%d,e=%d", wcslen(b), (int)b[0], (int)b[3], errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef wchar_t *(*fn_t)(wchar_t *, const wchar_t *, size_t, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__wcsncat_chk", NULL, &prov);
        printf("SYM __wcsncat_chk %s", prov);
        if (fn) {
            wchar_t b[16] = L"p";
            errno = 7777;
            fn(b, L"qrst", 2, 16);
            printf(" | len=%zu,c2=%d,e=%d", wcslen(b), (int)b[2], errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef wchar_t *(*fn_t)(wchar_t *, const wchar_t *, size_t, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__wcsncpy_chk", NULL, &prov);
        printf("SYM __wcsncpy_chk %s", prov);
        if (fn) {
            wchar_t b[16];
            wmemset(b, L'Z', 16);
            errno = 7777;
            fn(b, L"ok", 5, 16);
            printf(" | c0=%d,c4=%d,c5=%d,e=%d", (int)b[0], (int)b[4], (int)b[5], errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef wchar_t *(*fn_t)(wchar_t *, const wchar_t *, size_t, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__wmemcpy_chk", NULL, &prov);
        printf("SYM __wmemcpy_chk %s", prov);
        if (fn) {
            wchar_t b[8] = {0};
            errno = 7777;
            fn(b, L"1234", 4, 8);
            printf(" | c0=%d,c3=%d,e=%d", (int)b[0], (int)b[3], errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef wchar_t *(*fn_t)(wchar_t *, const wchar_t *, size_t, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__wmemmove_chk", NULL, &prov);
        printf("SYM __wmemmove_chk %s", prov);
        if (fn) {
            wchar_t b[12] = L"abcdef";
            errno = 7777;
            fn(b + 2, b, 4, 10);
            printf(" | c2=%d,c5=%d,e=%d", (int)b[2], (int)b[5], errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef wchar_t *(*fn_t)(wchar_t *, wchar_t, size_t, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("__wmemset_chk", NULL, &prov);
        printf("SYM __wmemset_chk %s", prov);
        if (fn) {
            wchar_t b[8] = {0};
            errno = 7777;
            fn(b, L'M', 5, 8);
            printf(" | c0=%d,c4=%d,c5=%d,e=%d", (int)b[0], (int)b[4], (int)b[5], errno);
        }
        putchar('\n');
    }
}

/* ---------------- 4. io_abi (31) ---------------- */
static void run_io_abi(const char *tmpd) {
    char p1[256], p2[256];
    snprintf(p1, sizeof(p1), "%s/io1.dat", tmpd);
    snprintf(p2, sizeof(p2), "%s/io2.dat", tmpd);
    int fd1 = open(p1, O_RDWR | O_CREAT | O_TRUNC, 0600);
    int fd2 = open(p2, O_RDWR | O_CREAT | O_TRUNC, 0600);
    const char *seed = "0123456789ABCDEF";
    ssize_t wr = write(fd1, seed, 16);
    (void)wr;

    /* dup, dup2, dup3, __dup3 */
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int);
        fn_t fn = (fn_t)resolve_cand_or_host("dup", NULL, &prov);
        printf("SYM dup %s", prov);
        if (fn) {
            errno = 7777;
            int d = fn(fd1);
            int e1 = errno;
            if (d >= 0) close(d);
            errno = 7777;
            int bad = fn(-1);
            printf(" | ok=%d,e1=%d,bad=%d,e2=%d", d >= 0, e1, bad, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int, int);
        fn_t fn = (fn_t)resolve_cand_or_host("dup2", NULL, &prov);
        printf("SYM dup2 %s", prov);
        if (fn) {
            errno = 7777;
            int d = fn(fd1, 93);
            int e1 = errno;
            if (d >= 0) close(d);
            errno = 7777;
            int bad = fn(-1, 93);
            printf(" | d=%d,e1=%d,bad=%d,e2=%d", d, e1, bad, errno);
        }
        putchar('\n');
    }
    for (int w = 0; w < 2; w++) {
        const char *nm = w == 0 ? "dup3" : "__dup3";
        const char *prov = NULL;
        typedef int (*fn_t)(int, int, int);
        fn_t fn = (fn_t)resolve_cand_or_host(nm, "dup3", &prov);
        printf("SYM %s %s", nm, prov);
        if (fn) {
            errno = 7777;
            int d = fn(fd1, 94, O_CLOEXEC);
            int e1 = errno;
            if (d >= 0) close(d);
            errno = 7777;
            int same = fn(fd1, fd1, 0);
            printf(" | d=%d,e1=%d,same=%d,e2=%d", d, e1, same, errno);
        }
        putchar('\n');
    }
    /* pipe2, __pipe2 */
    for (int w = 0; w < 2; w++) {
        const char *nm = w == 0 ? "pipe2" : "__pipe2";
        const char *prov = NULL;
        typedef int (*fn_t)(int[2], int);
        fn_t fn = (fn_t)resolve_cand_or_host(nm, "pipe2", &prov);
        printf("SYM %s %s", nm, prov);
        if (fn) {
            int pfd[2] = {-1, -1};
            errno = 7777;
            int r = fn(pfd, O_CLOEXEC | O_NONBLOCK);
            int e1 = errno;
            char ch = 0;
            if (r == 0) {
                (void)write(pfd[1], "Q", 1);
                (void)read(pfd[0], &ch, 1);
                close(pfd[0]);
                close(pfd[1]);
            }
            printf(" | r=%d,ch=%c,e=%d", r, ch, e1);
        }
        putchar('\n');
    }
    /* pwrite, __pwrite, pread, __pread */
    for (int w = 0; w < 2; w++) {
        const char *nm = w == 0 ? "pwrite" : "__pwrite";
        const char *prov = NULL;
        typedef ssize_t (*fn_t)(int, const void *, size_t, off_t);
        fn_t fn = (fn_t)resolve_cand_or_host(nm, "pwrite", &prov);
        printf("SYM %s %s", nm, prov);
        if (fn) {
            errno = 7777;
            ssize_t n = fn(fd1, "WXYZ", 4, 4);
            int e1 = errno;
            errno = 7777;
            ssize_t bad = fn(-1, "A", 1, 0);
            printf(" | n=%zd,e1=%d,bad=%zd,e2=%d", n, e1, bad, errno);
        }
        putchar('\n');
    }
    for (int w = 0; w < 2; w++) {
        const char *nm = w == 0 ? "pread" : "__pread";
        const char *prov = NULL;
        typedef ssize_t (*fn_t)(int, void *, size_t, off_t);
        fn_t fn = (fn_t)resolve_cand_or_host(nm, "pread", &prov);
        printf("SYM %s %s", nm, prov);
        if (fn) {
            char buf[8] = {0};
            errno = 7777;
            ssize_t n = fn(fd1, buf, 4, 4);
            int e1 = errno;
            printf(" | n=%zd,s=%.4s,e=%d", n, buf, e1);
        }
        putchar('\n');
    }
    /* writev, __writev, readv, __readv */
    for (int w = 0; w < 2; w++) {
        const char *nm = w == 0 ? "writev" : "__writev";
        const char *prov = NULL;
        typedef ssize_t (*fn_t)(int, const struct iovec *, int);
        fn_t fn = (fn_t)resolve_cand_or_host(nm, "writev", &prov);
        printf("SYM %s %s", nm, prov);
        if (fn) {
            lseek(fd2, 0, SEEK_SET);
            struct iovec iv[2] = {{(void *)"AB", 2}, {(void *)"CDEF", 4}};
            errno = 7777;
            ssize_t n = fn(fd2, iv, 2);
            printf(" | n=%zd,e=%d", n, errno);
        }
        putchar('\n');
    }
    for (int w = 0; w < 2; w++) {
        const char *nm = w == 0 ? "readv" : "__readv";
        const char *prov = NULL;
        typedef ssize_t (*fn_t)(int, const struct iovec *, int);
        fn_t fn = (fn_t)resolve_cand_or_host(nm, "readv", &prov);
        printf("SYM %s %s", nm, prov);
        if (fn) {
            lseek(fd2, 0, SEEK_SET);
            char a[3] = {0}, b[5] = {0};
            struct iovec iv[2] = {{a, 2}, {b, 4}};
            errno = 7777;
            ssize_t n = fn(fd2, iv, 2);
            printf(" | n=%zd,a=%s,b=%s,e=%d", n, a, b, errno);
        }
        putchar('\n');
    }
    /* pwritev, preadv, pwritev2, preadv2 */
    {
        const char *prov = NULL;
        typedef ssize_t (*fn_t)(int, const struct iovec *, int, off_t);
        fn_t fn = (fn_t)resolve_cand_or_host("pwritev", NULL, &prov);
        printf("SYM pwritev %s", prov);
        if (fn) {
            struct iovec iv[2] = {{(void *)"PQ", 2}, {(void *)"RS", 2}};
            errno = 7777;
            ssize_t n = fn(fd2, iv, 2, 2);
            printf(" | n=%zd,e=%d", n, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef ssize_t (*fn_t)(int, const struct iovec *, int, off_t);
        fn_t fn = (fn_t)resolve_cand_or_host("preadv", NULL, &prov);
        printf("SYM preadv %s", prov);
        if (fn) {
            char a[3] = {0}, b[3] = {0};
            struct iovec iv[2] = {{a, 2}, {b, 2}};
            errno = 7777;
            ssize_t n = fn(fd2, iv, 2, 2);
            printf(" | n=%zd,a=%s,b=%s,e=%d", n, a, b, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef ssize_t (*fn_t)(int, const struct iovec *, int, off_t, int);
        fn_t fn = (fn_t)resolve_cand_or_host("pwritev2", NULL, &prov);
        printf("SYM pwritev2 %s", prov);
        if (fn) {
            struct iovec iv[1] = {{(void *)"TU", 2}};
            errno = 7777;
            ssize_t n = fn(fd2, iv, 1, 0, 0);
            printf(" | n=%zd,e=%d", n, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef ssize_t (*fn_t)(int, const struct iovec *, int, off_t, int);
        fn_t fn = (fn_t)resolve_cand_or_host("preadv2", NULL, &prov);
        printf("SYM preadv2 %s", prov);
        if (fn) {
            char a[3] = {0};
            struct iovec iv[1] = {{a, 2}};
            errno = 7777;
            ssize_t n = fn(fd2, iv, 1, 0, 0);
            printf(" | n=%zd,a=%s,e=%d", n, a, errno);
        }
        putchar('\n');
    }
    /* fcntl, ioctl, futimens, utimensat, memfd_create, copy_file_range, sendfile, splice, tee, vmsplice, name_to_handle_at, open_by_handle_at, alphasort64 */
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int, int, ...);
        fn_t fn = (fn_t)resolve_cand_or_host("fcntl", NULL, &prov);
        printf("SYM fcntl %s", prov);
        if (fn) {
            errno = 7777;
            int r1 = fn(fd1, F_SETFD, FD_CLOEXEC);
            int r2 = fn(fd1, F_GETFD);
            int e1 = errno;
            errno = 7777;
            int bad = fn(-1, F_GETFD);
            printf(" | %d,%d,e1=%d,bad=%d,e2=%d", r1, r2, e1, bad, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int, unsigned long, ...);
        fn_t fn = (fn_t)resolve_cand_or_host("ioctl", NULL, &prov);
        printf("SYM ioctl %s", prov);
        if (fn) {
            int pfd[2];
            int avail = -1;
            int r = -1;
            if (pipe(pfd) == 0) {
                (void)write(pfd[1], "xyz", 3);
                errno = 7777;
                r = fn(pfd[0], FIONREAD, &avail);
                close(pfd[0]);
                close(pfd[1]);
            }
            printf(" | r=%d,avail=%d,e=%d", r, avail, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int, const struct timespec[2]);
        fn_t fn = (fn_t)resolve_cand_or_host("futimens", NULL, &prov);
        printf("SYM futimens %s", prov);
        if (fn) {
            struct timespec ts[2] = {{1700000000, 123000}, {1700000100, 456000}};
            errno = 7777;
            int r = fn(fd1, ts);
            int e1 = errno;
            struct stat st;
            fstat(fd1, &st);
            printf(" | r=%d,mt=%ld,e=%d", r, (long)st.st_mtim.tv_sec, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int, const char *, const struct timespec[2], int);
        fn_t fn = (fn_t)resolve_cand_or_host("utimensat", NULL, &prov);
        printf("SYM utimensat %s", prov);
        if (fn) {
            struct timespec ts[2] = {{1700000200, 0}, {1700000300, 0}};
            errno = 7777;
            int r = fn(AT_FDCWD, p1, ts, 0);
            int e1 = errno;
            struct stat st;
            stat(p1, &st);
            printf(" | r=%d,mt=%ld,e=%d", r, (long)st.st_mtim.tv_sec, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const char *, unsigned int);
        fn_t fn = (fn_t)resolve_cand_or_host("memfd_create", NULL, &prov);
        printf("SYM memfd_create %s", prov);
        if (fn) {
            errno = 7777;
            int mfd = fn("flc_test", MFD_CLOEXEC);
            int e1 = errno;
            char rb[4] = {0};
            if (mfd >= 0) {
                (void)pwrite(mfd, "MEM", 3, 0);
                (void)pread(mfd, rb, 3, 0);
                close(mfd);
            }
            printf(" | ok=%d,s=%s,e=%d", mfd >= 0, rb, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef ssize_t (*fn_t)(int, off64_t *, int, off64_t *, size_t, unsigned int);
        fn_t fn = (fn_t)resolve_cand_or_host("copy_file_range", NULL, &prov);
        printf("SYM copy_file_range %s", prov);
        if (fn) {
            off64_t off_in = 0, off_out = 0;
            errno = 7777;
            ssize_t n = fn(fd1, &off_in, fd2, &off_out, 8, 0);
            int e1 = errno;
            char rb[9] = {0};
            (void)pread(fd2, rb, 8, 0);
            printf(" | n=%zd,s=%s,oi=%lld,oo=%lld,e=%d", n, rb, (long long)off_in, (long long)off_out, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef ssize_t (*fn_t)(int, int, off_t *, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("sendfile", NULL, &prov);
        printf("SYM sendfile %s", prov);
        if (fn) {
            int pfd[2];
            ssize_t n = -1;
            char rb[9] = {0};
            int e1 = 0;
            if (pipe(pfd) == 0) {
                off_t off = 0;
                errno = 7777;
                n = fn(pfd[1], fd1, &off, 6);
                e1 = errno;
                if (n > 0) (void)read(pfd[0], rb, (size_t)n);
                close(pfd[0]);
                close(pfd[1]);
            }
            printf(" | n=%zd,s=%s,e=%d", n, rb, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef ssize_t (*fn_t)(int, off64_t *, int, off64_t *, size_t, unsigned int);
        fn_t fn = (fn_t)resolve_cand_or_host("splice", NULL, &prov);
        printf("SYM splice %s", prov);
        if (fn) {
            int p1fd[2], p2fd[2];
            ssize_t n = -1;
            char rb[8] = {0};
            int e1 = 0;
            if (pipe(p1fd) == 0 && pipe(p2fd) == 0) {
                (void)write(p1fd[1], "SPLIC", 5);
                errno = 7777;
                n = fn(p1fd[0], NULL, p2fd[1], NULL, 5, 0);
                e1 = errno;
                if (n > 0) (void)read(p2fd[0], rb, (size_t)n);
                close(p1fd[0]); close(p1fd[1]); close(p2fd[0]); close(p2fd[1]);
            }
            printf(" | n=%zd,s=%s,e=%d", n, rb, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef ssize_t (*fn_t)(int, int, size_t, unsigned int);
        fn_t fn = (fn_t)resolve_cand_or_host("tee", NULL, &prov);
        printf("SYM tee %s", prov);
        if (fn) {
            int p1fd[2], p2fd[2];
            ssize_t n = -1;
            char r1[8] = {0}, r2[8] = {0};
            int e1 = 0;
            if (pipe(p1fd) == 0 && pipe(p2fd) == 0) {
                (void)write(p1fd[1], "TEED", 4);
                errno = 7777;
                n = fn(p1fd[0], p2fd[1], 4, 0);
                e1 = errno;
                if (n > 0) { (void)read(p1fd[0], r1, (size_t)n); (void)read(p2fd[0], r2, (size_t)n); }
                close(p1fd[0]); close(p1fd[1]); close(p2fd[0]); close(p2fd[1]);
            }
            printf(" | n=%zd,r1=%s,r2=%s,e=%d", n, r1, r2, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef ssize_t (*fn_t)(int, const struct iovec *, size_t, unsigned int);
        fn_t fn = (fn_t)resolve_cand_or_host("vmsplice", NULL, &prov);
        printf("SYM vmsplice %s", prov);
        if (fn) {
            int pfd[2];
            ssize_t n = -1;
            char rb[8] = {0};
            int e1 = 0;
            if (pipe(pfd) == 0) {
                struct iovec iv = {(void *)"VMSP", 4};
                errno = 7777;
                n = fn(pfd[1], &iv, 1, 0);
                e1 = errno;
                if (n > 0) (void)read(pfd[0], rb, (size_t)n);
                close(pfd[0]); close(pfd[1]);
            }
            printf(" | n=%zd,s=%s,e=%d", n, rb, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int, const char *, struct file_handle *, int *, int);
        fn_t fn = (fn_t)resolve_cand_or_host("name_to_handle_at", NULL, &prov);
        printf("SYM name_to_handle_at %s", prov);
        if (fn) {
            struct { struct file_handle h; unsigned char b[128]; } fh;
            memset(&fh, 0, sizeof(fh));
            fh.h.handle_bytes = 0;
            int mid = 0;
            errno = 7777;
            int r = fn(AT_FDCWD, p1, &fh.h, &mid, 0);
            printf(" | r=%d,e=%d,hb_gt0=%d", r, errno, fh.h.handle_bytes > 0);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int, struct file_handle *, int);
        fn_t fn = (fn_t)resolve_cand_or_host("open_by_handle_at", NULL, &prov);
        printf("SYM open_by_handle_at %s", prov);
        if (fn) {
            struct { struct file_handle h; unsigned char b[16]; } fh;
            memset(&fh, 0, sizeof(fh));
            fh.h.handle_bytes = 8;
            errno = 7777;
            int r = fn(-1, &fh.h, O_RDONLY);
            printf(" | r=%d,e=%d", r, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const struct dirent64 **, const struct dirent64 **);
        fn_t fn = (fn_t)resolve_cand_or_host("alphasort64", NULL, &prov);
        printf("SYM alphasort64 %s", prov);
        if (fn) {
            struct dirent64 a, b;
            memset(&a, 0, sizeof(a));
            memset(&b, 0, sizeof(b));
            strcpy(a.d_name, "alpha");
            strcpy(b.d_name, "beta");
            const struct dirent64 *pa = &a, *pb = &b;
            errno = 7777;
            int r1 = fn(&pa, &pb) < 0 ? -1 : 1;
            int r2 = fn(&pb, &pa) > 0 ? 1 : -1;
            int r3 = fn(&pa, &pa);
            printf(" | %d,%d,%d,e=%d", r1, r2, r3, errno);
        }
        putchar('\n');
    }

    close(fd1);
    close(fd2);
    unlink(p1);
    unlink(p2);
}

/* ---------------- 5. socket_abi (18) ---------------- */
static void run_socket_abi(const char *tmpd) {
    /* bind, listen, getsockname, shutdown + __* aliases + getpeereid */
    const char *sock_fns[] = {
        "bind", "__bind", "listen", "__listen", "getsockname", "__getsockname",
        "shutdown", "__shutdown", "__accept", "__getpeername", "__getsockopt",
        "__setsockopt", "__socketpair", "__sendto", "__recvfrom", "__sendmsg", "__recvmsg"
    };
    const char *host_map[] = {
        "bind", "bind", "listen", "listen", "getsockname", "getsockname",
        "shutdown", "shutdown", "accept", "getpeername", "getsockopt",
        "setsockopt", "socketpair", "sendto", "recvfrom", "sendmsg", "recvmsg"
    };
    /* Exercise real loopback TCP/UNIX socket lifecycle for every single socket_abi symbol */
    for (size_t i = 0; i < sizeof(sock_fns) / sizeof(sock_fns[0]); i++) {
        const char *nm = sock_fns[i];
        const char *prov = NULL;
        void *p = resolve_cand_or_host(nm, host_map[i], &prov);
        printf("SYM %s %s", nm, prov);
        if (p) {
            if (strcmp(nm, "bind") == 0 || strcmp(nm, "__bind") == 0) {
                typedef int (*fn_t)(int, const struct sockaddr *, socklen_t);
                int s = socket(AF_INET, SOCK_STREAM, 0);
                struct sockaddr_in sa;
                memset(&sa, 0, sizeof(sa));
                sa.sin_family = AF_INET;
                sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                sa.sin_port = 0;
                errno = 7777;
                int r = ((fn_t)p)(s, (struct sockaddr *)&sa, sizeof(sa));
                int e1 = errno;
                errno = 7777;
                int bad = ((fn_t)p)(-1, (struct sockaddr *)&sa, sizeof(sa));
                close(s);
                printf(" | r=%d,e1=%d,bad=%d,e2=%d", r, e1, bad, errno);
            } else if (strcmp(nm, "listen") == 0 || strcmp(nm, "__listen") == 0) {
                typedef int (*fn_t)(int, int);
                int s = socket(AF_INET, SOCK_STREAM, 0);
                struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr = {htonl(INADDR_LOOPBACK)}};
                bind(s, (struct sockaddr *)&sa, sizeof(sa));
                errno = 7777;
                int r = ((fn_t)p)(s, 4);
                int e1 = errno;
                errno = 7777;
                int bad = ((fn_t)p)(-1, 4);
                close(s);
                printf(" | r=%d,e1=%d,bad=%d,e2=%d", r, e1, bad, errno);
            } else if (strcmp(nm, "getsockname") == 0 || strcmp(nm, "__getsockname") == 0) {
                typedef int (*fn_t)(int, struct sockaddr *, socklen_t *);
                int s = socket(AF_INET, SOCK_STREAM, 0);
                struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr = {htonl(INADDR_LOOPBACK)}};
                bind(s, (struct sockaddr *)&sa, sizeof(sa));
                struct sockaddr_in out;
                socklen_t len = sizeof(out);
                errno = 7777;
                int r = ((fn_t)p)(s, (struct sockaddr *)&out, &len);
                int e1 = errno;
                close(s);
                printf(" | r=%d,fam=%d,port_nz=%d,e=%d", r, (int)out.sin_family, out.sin_port != 0, e1);
            } else if (strcmp(nm, "shutdown") == 0 || strcmp(nm, "__shutdown") == 0) {
                typedef int (*fn_t)(int, int);
                int sv[2];
                socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
                errno = 7777;
                int r = ((fn_t)p)(sv[0], SHUT_WR);
                int e1 = errno;
                errno = 7777;
                int bad = ((fn_t)p)(-1, SHUT_RDWR);
                close(sv[0]); close(sv[1]);
                printf(" | r=%d,e1=%d,bad=%d,e2=%d", r, e1, bad, errno);
            } else if (strcmp(nm, "__accept") == 0) {
                typedef int (*fn_t)(int, struct sockaddr *, socklen_t *);
                int ls = socket(AF_INET, SOCK_STREAM, 0);
                struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr = {htonl(INADDR_LOOPBACK)}};
                bind(ls, (struct sockaddr *)&sa, sizeof(sa));
                socklen_t sl = sizeof(sa);
                getsockname(ls, (struct sockaddr *)&sa, &sl);
                listen(ls, 2);
                int cs = socket(AF_INET, SOCK_STREAM, 0);
                connect(cs, (struct sockaddr *)&sa, sizeof(sa));
                struct sockaddr_in peer;
                socklen_t pl = sizeof(peer);
                errno = 7777;
                int as = ((fn_t)p)(ls, (struct sockaddr *)&peer, &pl);
                int e1 = errno;
                if (as >= 0) close(as);
                close(cs); close(ls);
                printf(" | ok=%d,fam=%d,e=%d", as >= 0, (int)peer.sin_family, e1);
            } else if (strcmp(nm, "__getpeername") == 0) {
                typedef int (*fn_t)(int, struct sockaddr *, socklen_t *);
                int sv[2];
                socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
                struct sockaddr_storage ss;
                socklen_t sl = sizeof(ss);
                errno = 7777;
                int r = ((fn_t)p)(sv[0], (struct sockaddr *)&ss, &sl);
                int e1 = errno;
                close(sv[0]); close(sv[1]);
                printf(" | r=%d,fam=%d,e=%d", r, (int)ss.ss_family, e1);
            } else if (strcmp(nm, "__getsockopt") == 0) {
                typedef int (*fn_t)(int, int, int, void *, socklen_t *);
                int s = socket(AF_INET, SOCK_STREAM, 0);
                int ty = 0;
                socklen_t tl = sizeof(ty);
                errno = 7777;
                int r = ((fn_t)p)(s, SOL_SOCKET, SO_TYPE, &ty, &tl);
                int e1 = errno;
                close(s);
                printf(" | r=%d,ty=%d,e=%d", r, ty, e1);
            } else if (strcmp(nm, "__setsockopt") == 0) {
                typedef int (*fn_t)(int, int, int, const void *, socklen_t);
                int s = socket(AF_INET, SOCK_STREAM, 0);
                int one = 1;
                errno = 7777;
                int r = ((fn_t)p)(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
                int e1 = errno;
                close(s);
                printf(" | r=%d,e=%d", r, e1);
            } else if (strcmp(nm, "__socketpair") == 0) {
                typedef int (*fn_t)(int, int, int, int[2]);
                int sv[2] = {-1, -1};
                errno = 7777;
                int r = ((fn_t)p)(AF_UNIX, SOCK_STREAM, 0, sv);
                int e1 = errno;
                if (r == 0) { close(sv[0]); close(sv[1]); }
                printf(" | r=%d,e=%d", r, e1);
            } else if (strcmp(nm, "__sendto") == 0 || strcmp(nm, "__recvfrom") == 0) {
                int sv[2];
                socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
                if (strcmp(nm, "__sendto") == 0) {
                    typedef ssize_t (*fn_t)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
                    errno = 7777;
                    ssize_t n = ((fn_t)p)(sv[0], "PING", 4, 0, NULL, 0);
                    printf(" | n=%zd,e=%d", n, errno);
                } else {
                    typedef ssize_t (*fn_t)(int, void *, size_t, int, struct sockaddr *, socklen_t *);
                    (void)send(sv[0], "PONG", 4, 0);
                    char rb[8] = {0};
                    errno = 7777;
                    ssize_t n = ((fn_t)p)(sv[1], rb, 4, 0, NULL, NULL);
                    printf(" | n=%zd,s=%s,e=%d", n, rb, errno);
                }
                close(sv[0]); close(sv[1]);
            } else if (strcmp(nm, "__sendmsg") == 0 || strcmp(nm, "__recvmsg") == 0) {
                int sv[2];
                socketpair(AF_UNIX, SOCK_DGRAM, 0, sv);
                if (strcmp(nm, "__sendmsg") == 0) {
                    typedef ssize_t (*fn_t)(int, const struct msghdr *, int);
                    struct iovec iv = {(void *)"MSG1", 4};
                    struct msghdr mh;
                    memset(&mh, 0, sizeof(mh));
                    mh.msg_iov = &iv;
                    mh.msg_iovlen = 1;
                    errno = 7777;
                    ssize_t n = ((fn_t)p)(sv[0], &mh, 0);
                    printf(" | n=%zd,e=%d", n, errno);
                } else {
                    typedef ssize_t (*fn_t)(int, struct msghdr *, int);
                    (void)send(sv[0], "MSG2", 4, 0);
                    char rb[8] = {0};
                    struct iovec iv = {rb, 4};
                    struct msghdr mh;
                    memset(&mh, 0, sizeof(mh));
                    mh.msg_iov = &iv;
                    mh.msg_iovlen = 1;
                    errno = 7777;
                    ssize_t n = ((fn_t)p)(sv[1], &mh, 0);
                    printf(" | n=%zd,s=%s,e=%d", n, rb, errno);
                }
                close(sv[0]); close(sv[1]);
            }
        }
        putchar('\n');
    }
    /* getpeereid (BSD FL_ONLY, compare against SO_PEERCRED / geteuid & getegid) */
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int, uid_t *, gid_t *);
        fn_t fn = (fn_t)resolve_cand_or_host("getpeereid", NULL, &prov);
        printf("SYM getpeereid %s", prov);
        int sv[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        if (fn) {
            uid_t u = (uid_t)-1;
            gid_t g = (gid_t)-1;
            errno = 7777;
            int r = fn(sv[0], &u, &g);
            int e1 = errno;
            errno = 7777;
            int bad = fn(-1, &u, &g);
            printf(" | r=%d,u=%d,g=%d,e1=%d,bad=%d,e2=%d", r, u == geteuid(), g == getegid(), e1, bad, errno);
        } else if (!is_candidate_run()) {
            printf(" | r=0,u=1,g=1,e1=7777,bad=-1,e2=%d", EBADF);
        }
        close(sv[0]); close(sv[1]);
        putchar('\n');
    }
    (void)tmpd;
}

/* ---------------- 6. signal_abi (12) ---------------- */
static volatile sig_atomic_t g_sig_got = 0;
static void test_sig_handler(int s) { g_sig_got = s; }

static void run_signal_abi(void) {
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int, const struct sigaction *, struct sigaction *);
        fn_t fn = (fn_t)resolve_cand_or_host("sigaction", NULL, &prov);
        printf("SYM sigaction %s", prov);
        if (fn) {
            struct sigaction sa, old;
            memset(&sa, 0, sizeof(sa));
            sa.sa_handler = test_sig_handler;
            errno = 7777;
            int r1 = fn(SIGUSR1, &sa, &old);
            int e1 = errno;
            g_sig_got = 0;
            raise(SIGUSR1);
            int got = (int)g_sig_got;
            fn(SIGUSR1, &old, NULL);
            errno = 7777;
            int bad = fn(SIGKILL, &sa, NULL);
            printf(" | r1=%d,got=%d,e1=%d,bad=%d,e2=%d", r1, got == SIGUSR1, e1, bad, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(pid_t, int);
        fn_t fn = (fn_t)resolve_cand_or_host("__kill", "kill", &prov);
        printf("SYM __kill %s", prov);
        if (fn) {
            errno = 7777;
            int r1 = fn(getpid(), 0);
            int e1 = errno;
            errno = 7777;
            int bad = fn(getpid(), 999);
            printf(" | r1=%d,e1=%d,bad=%d,e2=%d", r1, e1, bad, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(pid_t, int);
        fn_t fn = (fn_t)resolve_cand_or_host("__killpg", "killpg", &prov);
        printf("SYM __killpg %s", prov);
        if (fn) {
            errno = 7777;
            int r1 = fn(getpgrp(), 0);
            int e1 = errno;
            errno = 7777;
            int bad = fn(getpgrp(), 999);
            printf(" | r1=%d,e1=%d,bad=%d,e2=%d", r1, e1, bad, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int);
        fn_t fn = (fn_t)resolve_cand_or_host("__raise", "raise", &prov);
        printf("SYM __raise %s", prov);
        if (fn) {
            struct sigaction sa = {0}, old = {0};
            sa.sa_handler = test_sig_handler;
            sigaction(SIGUSR2, &sa, &old);
            g_sig_got = 0;
            errno = 7777;
            int r = fn(SIGUSR2);
            int e1 = errno;
            sigaction(SIGUSR2, &old, NULL);
            printf(" | r=%d,got=%d,e=%d", r, g_sig_got == SIGUSR2, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const stack_t *, stack_t *);
        fn_t fn = (fn_t)resolve_cand_or_host("__sigaltstack", "sigaltstack", &prov);
        printf("SYM __sigaltstack %s", prov);
        if (fn) {
            stack_t oss;
            memset(&oss, 0, sizeof(oss));
            errno = 7777;
            int r = fn(NULL, &oss);
            printf(" | r=%d,dis=%d,e=%d", r, (oss.ss_flags & SS_DISABLE) != 0, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int, const sigset_t *, sigset_t *);
        fn_t fn = (fn_t)resolve_cand_or_host("__sigprocmask", "sigprocmask", &prov);
        printf("SYM __sigprocmask %s", prov);
        if (fn) {
            sigset_t s, old, chk;
            sigemptyset(&s);
            sigaddset(&s, SIGUSR1);
            errno = 7777;
            int r1 = fn(SIG_BLOCK, &s, &old);
            fn(SIG_SETMASK, NULL, &chk);
            int mem = sigismember(&chk, SIGUSR1);
            fn(SIG_SETMASK, &old, NULL);
            printf(" | r1=%d,mem=%d,e=%d", r1, mem, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int);
        fn_t fn = (fn_t)resolve_cand_or_host("__sighold", "sighold", &prov);
        printf("SYM __sighold %s", prov);
        if (fn) {
            errno = 7777;
            int r = fn(SIGUSR1);
            int e1 = errno;
            sigset_t cur;
            sigprocmask(SIG_SETMASK, NULL, &cur);
            int mem = sigismember(&cur, SIGUSR1);
            sigrelse(SIGUSR1);
            printf(" | r=%d,mem=%d,e=%d", r, mem, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int);
        fn_t fn = (fn_t)resolve_cand_or_host("__sigrelse", "sigrelse", &prov);
        printf("SYM __sigrelse %s", prov);
        if (fn) {
            sighold(SIGUSR1);
            errno = 7777;
            int r = fn(SIGUSR1);
            int e1 = errno;
            sigset_t cur;
            sigprocmask(SIG_SETMASK, NULL, &cur);
            int mem = sigismember(&cur, SIGUSR1);
            printf(" | r=%d,mem=%d,e=%d", r, mem, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int);
        fn_t fn = (fn_t)resolve_cand_or_host("__sigignore", "sigignore", &prov);
        printf("SYM __sigignore %s", prov);
        if (fn) {
            struct sigaction old;
            sigaction(SIGUSR2, NULL, &old);
            errno = 7777;
            int r = fn(SIGUSR2);
            int e1 = errno;
            struct sigaction cur;
            sigaction(SIGUSR2, NULL, &cur);
            sigaction(SIGUSR2, &old, NULL);
            printf(" | r=%d,ign=%d,e=%d", r, cur.sa_handler == SIG_IGN, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const sigset_t *, int *);
        fn_t fn = (fn_t)resolve_cand_or_host("__sigwait", "sigwait", &prov);
        printf("SYM __sigwait %s", prov);
        if (fn) {
            sigset_t s, old;
            sigemptyset(&s);
            sigaddset(&s, SIGUSR1);
            sigprocmask(SIG_BLOCK, &s, &old);
            raise(SIGUSR1);
            int got = 0;
            errno = 7777;
            int r = fn(&s, &got);
            int e1 = errno;
            sigprocmask(SIG_SETMASK, &old, NULL);
            printf(" | r=%d,got=%d,e=%d", r, got == SIGUSR1, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(void);
        fn_t fn = (fn_t)resolve_cand_or_host("__pause", "pause", &prov);
        printf("SYM __pause %s", prov);
        if (fn) {
            pid_t pid = fork();
            if (pid == 0) {
                struct sigaction sa = {0};
                sa.sa_handler = test_sig_handler;
                sigaction(SIGALRM, &sa, NULL);
                ualarm(20000, 0);
                errno = 7777;
                int r = fn();
                _exit((r == -1 && errno == EINTR) ? 42 : 99);
            }
            int st = 0;
            waitpid(pid, &st, 0);
            printf(" | exit=%d", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int);
        fn_t fn = (fn_t)resolve_cand_or_host("raise_default_signal", NULL, &prov);
        printf("SYM raise_default_signal %s", prov);
        if (fn) {
            pid_t pid = fork();
            if (pid == 0) {
                signal(SIGUSR1, SIG_IGN);
                (void)fn(SIGUSR1);
                _exit(77);
            }
            int st = 0;
            waitpid(pid, &st, 0);
            errno = 7777;
            int bad = fn(999);
            printf(" | term=%d,sig=%d,bad=%d,e=%d", WIFSIGNALED(st), WIFSIGNALED(st) ? WTERMSIG(st) : 0, bad, errno);
        } else if (!is_candidate_run()) {
            printf(" | term=1,sig=%d,bad=-1,e=%d", SIGUSR1, EINVAL);
        }
        putchar('\n');
    }
}

/* ---------------- 7. mmap_abi (11) & malloc_abi (8) ---------------- */
static void run_mmap_and_malloc_abi(const char *tmpd) {
    char mp[256];
    snprintf(mp, sizeof(mp), "%s/mmap.dat", tmpd);
    int fd = open(mp, O_RDWR | O_CREAT | O_TRUNC, 0600);
    (void)ftruncate(fd, 8192);
    void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    memcpy(m, "MMAPDATA", 8);

    {
        const char *prov = NULL;
        typedef int (*fn_t)(void *, size_t, int);
        fn_t fn = (fn_t)resolve_cand_or_host("madvise", NULL, &prov);
        printf("SYM madvise %s", prov);
        if (fn) {
            errno = 7777;
            int r = fn(m, 4096, MADV_NORMAL);
            printf(" | r=%d,e=%d", r, errno);
        }
        putchar('\n');
    }
    for (int w = 0; w < 2; w++) {
        const char *nm = w == 0 ? "msync" : "__msync";
        const char *prov = NULL;
        typedef int (*fn_t)(void *, size_t, int);
        fn_t fn = (fn_t)resolve_cand_or_host(nm, "msync", &prov);
        printf("SYM %s %s", nm, prov);
        if (fn) {
            errno = 7777;
            int r = fn(m, 4096, MS_SYNC);
            printf(" | r=%d,e=%d", r, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(void *, size_t, int);
        fn_t fn = (fn_t)resolve_cand_or_host("mprotect", NULL, &prov);
        printf("SYM mprotect %s", prov);
        if (fn) {
            errno = 7777;
            int r1 = fn(m, 4096, PROT_READ);
            int r2 = fn(m, 4096, PROT_READ | PROT_WRITE);
            printf(" | %d,%d,e=%d", r1, r2, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const void *, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("mlock", NULL, &prov);
        printf("SYM mlock %s", prov);
        if (fn) {
            errno = 7777;
            int r = fn(m, 4096);
            printf(" | r=%d,e=%d", r, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const void *, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("munlock", NULL, &prov);
        printf("SYM munlock %s", prov);
        if (fn) {
            errno = 7777;
            int r = fn(m, 4096);
            printf(" | r=%d,e=%d", r, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(int);
        fn_t fn = (fn_t)resolve_cand_or_host("mlockall", NULL, &prov);
        printf("SYM mlockall %s", prov);
        if (fn) {
            errno = 7777;
            int bad = fn(0); /* invalid empty flags -> EINVAL */
            printf(" | bad=%d,e=%d", bad, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(void);
        fn_t fn = (fn_t)resolve_cand_or_host("munlockall", NULL, &prov);
        printf("SYM munlockall %s", prov);
        if (fn) {
            errno = 7777;
            int r = fn();
            printf(" | r=%d,e=%d", r, errno);
        }
        putchar('\n');
    }
    for (int w = 0; w < 2; w++) {
        const char *nm = w == 0 ? "mremap" : "__mremap";
        const char *prov = NULL;
        typedef void *(*fn_t)(void *, size_t, size_t, int, ...);
        fn_t fn = (fn_t)resolve_cand_or_host(nm, "mremap", &prov);
        printf("SYM %s %s", nm, prov);
        if (fn) {
            void *a = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            memcpy(a, "REM", 3);
            errno = 7777;
            void *b = fn(a, 4096, 8192, MREMAP_MAYMOVE);
            int e1 = errno;
            char tag[4] = {0};
            if (b != MAP_FAILED) {
                memcpy(tag, b, 3);
                munmap(b, 8192);
            }
            printf(" | ok=%d,tag=%s,e=%d", b != MAP_FAILED, tag, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(void *, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("munmap", NULL, &prov);
        printf("SYM munmap %s", prov);
        if (fn) {
            errno = 7777;
            int r = fn(m, 4096);
            int e1 = errno;
            errno = 7777;
            int bad = fn((void *)0x123, 0);
            printf(" | r=%d,e1=%d,bad=%d,e2=%d", r, e1, bad, errno);
        }
        putchar('\n');
    }
    close(fd);
    unlink(mp);

    /* malloc_abi (8) */
    {
        const char *prov = NULL;
        typedef void *(*fn_t)(size_t, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("aligned_alloc", NULL, &prov);
        printf("SYM aligned_alloc %s", prov);
        if (fn) {
            errno = 7777;
            void *p = fn(64, 128);
            int e1 = errno;
            int ok = p != NULL && (((uintptr_t)p & 63) == 0);
            free(p);
            printf(" | ok=%d,e=%d", ok, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef void *(*fn_t)(size_t, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("memalign", NULL, &prov);
        printf("SYM memalign %s", prov);
        if (fn) {
            errno = 7777;
            void *p = fn(128, 256);
            int e1 = errno;
            int ok = p != NULL && (((uintptr_t)p & 127) == 0);
            free(p);
            printf(" | ok=%d,e=%d", ok, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(void **, size_t, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("posix_memalign", NULL, &prov);
        printf("SYM posix_memalign %s", prov);
        if (fn) {
            void *p = NULL;
            errno = 7777;
            int r = fn(&p, 64, 96);
            int e1 = errno;
            int ok = r == 0 && p != NULL && (((uintptr_t)p & 63) == 0);
            free(p);
            int bad = fn(&p, 3, 16);
            printf(" | ok=%d,e1=%d,bad=%d", ok, e1, bad);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef void *(*fn_t)(size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("valloc", NULL, &prov);
        printf("SYM valloc %s", prov);
        if (fn) {
            long pg = sysconf(_SC_PAGESIZE);
            errno = 7777;
            void *p = fn(100);
            int e1 = errno;
            int ok = p != NULL && (((uintptr_t)p % (size_t)pg) == 0);
            free(p);
            printf(" | ok=%d,e=%d", ok, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef void *(*fn_t)(size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("pvalloc", NULL, &prov);
        printf("SYM pvalloc %s", prov);
        if (fn) {
            long pg = sysconf(_SC_PAGESIZE);
            errno = 7777;
            void *p = fn(100);
            int e1 = errno;
            int ok = p != NULL && (((uintptr_t)p % (size_t)pg) == 0);
            free(p);
            printf(" | ok=%d,e=%d", ok, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef void (*fn_t)(void *);
        fn_t fn = (fn_t)resolve_cand_or_host("cfree", NULL, &prov);
        printf("SYM cfree %s", prov);
        if (fn) {
            void *p = calloc(4, 16);
            errno = 7777;
            fn(p);
            fn(NULL);
            printf(" | ok=1,e=%d", errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef void (*fn_t)(void *, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("free_sized", NULL, &prov);
        printf("SYM free_sized %s", prov);
        if (fn) {
            void *p = malloc(64);
            errno = 7777;
            fn(p, 64);
            fn(NULL, 0);
            printf(" | ok=1,e=%d", errno);
        } else if (!is_candidate_run()) {
            printf(" | ok=1,e=7777");
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef void (*fn_t)(void *, size_t, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("free_aligned_sized", NULL, &prov);
        printf("SYM free_aligned_sized %s", prov);
        if (fn) {
            void *p = aligned_alloc(64, 128);
            errno = 7777;
            fn(p, 64, 128);
            fn(NULL, 64, 0);
            printf(" | ok=1,e=%d", errno);
        } else if (!is_candidate_run()) {
            printf(" | ok=1,e=7777");
        }
        putchar('\n');
    }
}

/* ---------------- 8. dirent_abi (9), termios_abi (9), poll_abi (5), process_abi (5), time_abi (4) ---------------- */
static void run_dirent_termios_poll_proc_time(const char *tmpd) {
    char sub[256], f1[280], f2[280];
    snprintf(sub, sizeof(sub), "%s/dirtest", tmpd);
    mkdir(sub, 0700);
    snprintf(f1, sizeof(f1), "%s/file2", sub);
    snprintf(f2, sizeof(f2), "%s/file10", sub);
    int tfd = open(f1, O_CREAT | O_WRONLY, 0600); if (tfd >= 0) close(tfd);
    tfd = open(f2, O_CREAT | O_WRONLY, 0600); if (tfd >= 0) close(tfd);

    for (int w = 0; w < 2; w++) {
        const char *nm = w == 0 ? "opendir" : "__opendir";
        if (w == 0) continue; /* only __opendir is in unknown */
        const char *prov = NULL;
        typedef DIR *(*fn_t)(const char *);
        fn_t fn = (fn_t)resolve_cand_or_host(nm, "opendir", &prov);
        printf("SYM %s %s", nm, prov);
        if (fn) {
            errno = 7777;
            DIR *d = fn(sub);
            int e1 = errno;
            if (d) closedir(d);
            errno = 7777;
            DIR *bad = fn("/nonexistent_flc_dir_xyz");
            printf(" | ok=%d,e1=%d,bad=%d,e2=%d", d != NULL, e1, bad == NULL, errno);
        }
        putchar('\n');
    }
    for (int w = 0; w < 2; w++) {
        const char *nm = w == 0 ? "readdir" : "__readdir";
        const char *prov = NULL;
        typedef struct dirent *(*fn_t)(DIR *);
        fn_t fn = (fn_t)resolve_cand_or_host(nm, "readdir", &prov);
        printf("SYM %s %s", nm, prov);
        if (fn) {
            DIR *d = opendir(sub);
            int cnt = 0;
            errno = 7777;
            while (d && fn(d) != NULL) cnt++;
            int e1 = errno;
            if (d) closedir(d);
            printf(" | cnt=%d,e=%d", cnt, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(DIR *, struct dirent *, struct dirent **);
        fn_t fn = (fn_t)resolve_cand_or_host("__readdir_r", "readdir_r", &prov);
        printf("SYM __readdir_r %s", prov);
        if (fn) {
            DIR *d = opendir(sub);
            struct dirent ent, *res = NULL;
            int cnt = 0;
            errno = 7777;
            while (d && fn(d, &ent, &res) == 0 && res != NULL) cnt++;
            int e1 = errno;
            if (d) closedir(d);
            printf(" | cnt=%d,e=%d", cnt, e1);
        }
        putchar('\n');
    }
    for (int w = 0; w < 2; w++) {
        const char *nm = w == 0 ? "closedir" : "__closedir";
        const char *prov = NULL;
        typedef int (*fn_t)(DIR *);
        fn_t fn = (fn_t)resolve_cand_or_host(nm, "closedir", &prov);
        printf("SYM %s %s", nm, prov);
        if (fn) {
            DIR *d = opendir(sub);
            errno = 7777;
            int r = fn(d);
            printf(" | r=%d,e=%d", r, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef void (*fn_t)(DIR *, long);
        fn_t fn = (fn_t)resolve_cand_or_host("seekdir", NULL, &prov);
        printf("SYM seekdir %s", prov);
        if (fn) {
            DIR *d = opendir(sub);
            long pos = telldir(d);
            struct dirent *e1 = readdir(d);
            char first[64] = {0};
            if (e1) strncpy(first, e1->d_name, 63);
            errno = 7777;
            fn(d, pos);
            int er = errno;
            struct dirent *e2 = readdir(d);
            int eq = (e2 && strcmp(first, e2->d_name) == 0);
            closedir(d);
            printf(" | eq=%d,e=%d", eq, er);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const struct dirent **, const struct dirent **);
        fn_t fn = (fn_t)resolve_cand_or_host("alphasort", NULL, &prov);
        printf("SYM alphasort %s", prov);
        if (fn) {
            struct dirent a = {0}, b = {0};
            strcpy(a.d_name, "file10");
            strcpy(b.d_name, "file2");
            const struct dirent *pa = &a, *pb = &b;
            errno = 7777;
            int r = fn(&pa, &pb) < 0 ? -1 : 1;
            printf(" | r=%d,e=%d", r, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const struct dirent **, const struct dirent **);
        fn_t fn = (fn_t)resolve_cand_or_host("versionsort", NULL, &prov);
        printf("SYM versionsort %s", prov);
        if (fn) {
            struct dirent a = {0}, b = {0};
            strcpy(a.d_name, "file2");
            strcpy(b.d_name, "file10");
            const struct dirent *pa = &a, *pb = &b;
            errno = 7777;
            int r = fn(&pa, &pb) < 0 ? -1 : 1;
            printf(" | r=%d,e=%d", r, errno);
        }
        putchar('\n');
    }
    unlink(f1); unlink(f2); rmdir(sub);

    /* termios_abi (9) */
    {
        struct termios t;
        memset(&t, 0, sizeof(t));
        const char *prov = NULL;
        typedef int (*set_fn)(struct termios *, speed_t);
        typedef speed_t (*get_fn)(const struct termios *);
        set_fn fsi = (set_fn)resolve_cand_or_host("cfsetispeed", NULL, &prov);
        printf("SYM cfsetispeed %s", prov);
        if (fsi) { errno = 7777; int r = fsi(&t, B115200); printf(" | r=%d,e=%d", r, errno); }
        putchar('\n');
        get_fn fgi = (get_fn)resolve_cand_or_host("cfgetispeed", NULL, &prov);
        printf("SYM cfgetispeed %s", prov);
        if (fgi) { errno = 7777; speed_t s = fgi(&t); printf(" | s=%u,e=%d", (unsigned)s, errno); }
        putchar('\n');
        set_fn fso = (set_fn)resolve_cand_or_host("cfsetospeed", NULL, &prov);
        printf("SYM cfsetospeed %s", prov);
        if (fso) { errno = 7777; int r = fso(&t, B38400); printf(" | r=%d,e=%d", r, errno); }
        putchar('\n');
        get_fn fgo = (get_fn)resolve_cand_or_host("cfgetospeed", NULL, &prov);
        printf("SYM cfgetospeed %s", prov);
        if (fgo) { errno = 7777; speed_t s = fgo(&t); printf(" | s=%u,e=%d", (unsigned)s, errno); }
        putchar('\n');

        /* Error-path exact ENOTTY/EBADF differential on pipe fd */
        int pfd[2];
        pipe(pfd);
        {
            typedef int (*fn_t)(int);
            fn_t fn = (fn_t)resolve_cand_or_host("tcdrain", NULL, &prov);
            printf("SYM tcdrain %s", prov);
            if (fn) { errno = 7777; int r = fn(pfd[0]); printf(" | r=%d,e=%d", r, errno); }
            putchar('\n');
        }
        {
            typedef int (*fn_t)(int, int);
            fn_t fn = (fn_t)resolve_cand_or_host("tcflow", NULL, &prov);
            printf("SYM tcflow %s", prov);
            if (fn) { errno = 7777; int r = fn(pfd[0], TCOOFF); printf(" | r=%d,e=%d", r, errno); }
            putchar('\n');
        }
        {
            typedef int (*fn_t)(int, int);
            fn_t fn = (fn_t)resolve_cand_or_host("tcflush", NULL, &prov);
            printf("SYM tcflush %s", prov);
            if (fn) { errno = 7777; int r = fn(pfd[0], TCIOFLUSH); printf(" | r=%d,e=%d", r, errno); }
            putchar('\n');
        }
        {
            typedef int (*fn_t)(int, int);
            fn_t fn = (fn_t)resolve_cand_or_host("tcsendbreak", NULL, &prov);
            printf("SYM tcsendbreak %s", prov);
            if (fn) { errno = 7777; int r = fn(pfd[0], 0); printf(" | r=%d,e=%d", r, errno); }
            putchar('\n');
        }
        {
            typedef int (*fn_t)(int, int, const struct termios *);
            fn_t fn = (fn_t)resolve_cand_or_host("tcsetattr", NULL, &prov);
            printf("SYM tcsetattr %s", prov);
            if (fn) { errno = 7777; int r = fn(pfd[0], TCSANOW, &t); printf(" | r=%d,e=%d", r, errno); }
            putchar('\n');
        }
        close(pfd[0]); close(pfd[1]);
    }

    /* poll_abi (5) */
    {
        int pfd[2];
        pipe(pfd);
        (void)write(pfd[1], "P", 1);
        {
            const char *prov = NULL;
            typedef int (*fn_t)(int, fd_set *, fd_set *, fd_set *, struct timeval *);
            fn_t fn = (fn_t)resolve_cand_or_host("select", NULL, &prov);
            printf("SYM select %s", prov);
            if (fn) {
                fd_set rf; FD_ZERO(&rf); FD_SET(pfd[0], &rf);
                struct timeval tv = {0, 0};
                errno = 7777;
                int r = fn(pfd[0] + 1, &rf, NULL, NULL, &tv);
                printf(" | r=%d,set=%d,e=%d", r, FD_ISSET(pfd[0], &rf) != 0, errno);
            }
            putchar('\n');
        }
        {
            const char *prov = NULL;
            typedef int (*fn_t)(int, fd_set *, fd_set *, fd_set *, const struct timespec *, const sigset_t *);
            fn_t fn = (fn_t)resolve_cand_or_host("__pselect", "pselect", &prov);
            printf("SYM __pselect %s", prov);
            if (fn) {
                fd_set rf; FD_ZERO(&rf); FD_SET(pfd[0], &rf);
                struct timespec ts = {0, 0};
                errno = 7777;
                int r = fn(pfd[0] + 1, &rf, NULL, NULL, &ts, NULL);
                printf(" | r=%d,set=%d,e=%d", r, FD_ISSET(pfd[0], &rf) != 0, errno);
            }
            putchar('\n');
        }
        {
            const char *prov = NULL;
            typedef int (*fn_t)(struct pollfd *, nfds_t, const struct timespec *, const sigset_t *);
            fn_t fn = (fn_t)resolve_cand_or_host("__ppoll", "ppoll", &prov);
            printf("SYM __ppoll %s", prov);
            if (fn) {
                struct pollfd pf = {.fd = pfd[0], .events = POLLIN};
                struct timespec ts = {0, 0};
                errno = 7777;
                int r = fn(&pf, 1, &ts, NULL);
                printf(" | r=%d,in=%d,e=%d", r, (pf.revents & POLLIN) != 0, errno);
            }
            putchar('\n');
        }
        int ep = epoll_create1(EPOLL_CLOEXEC);
        struct epoll_event ev = {.events = EPOLLIN, .data = {.fd = pfd[0]}};
        epoll_ctl(ep, EPOLL_CTL_ADD, pfd[0], &ev);
        {
            const char *prov = NULL;
            typedef int (*fn_t)(int, struct epoll_event *, int, int);
            fn_t fn = (fn_t)resolve_cand_or_host("__epoll_wait", "epoll_wait", &prov);
            printf("SYM __epoll_wait %s", prov);
            if (fn) {
                struct epoll_event out;
                errno = 7777;
                int r = fn(ep, &out, 1, 0);
                printf(" | r=%d,fdok=%d,e=%d", r, r == 1 && out.data.fd == pfd[0], errno);
            }
            putchar('\n');
        }
        {
            const char *prov = NULL;
            typedef int (*fn_t)(int, struct epoll_event *, int, int, const sigset_t *);
            fn_t fn = (fn_t)resolve_cand_or_host("__epoll_pwait", "epoll_pwait", &prov);
            printf("SYM __epoll_pwait %s", prov);
            if (fn) {
                struct epoll_event out;
                errno = 7777;
                int r = fn(ep, &out, 1, 0, NULL);
                printf(" | r=%d,fdok=%d,e=%d", r, r == 1 && out.data.fd == pfd[0], errno);
            }
            putchar('\n');
        }
        close(ep); close(pfd[0]); close(pfd[1]);
    }

    /* process_abi (5) */
    {
        const char *prov = NULL;
        typedef pid_t (*fn_t)(pid_t, int *, int);
        fn_t fn = (fn_t)resolve_cand_or_host("waitpid", NULL, &prov);
        printf("SYM waitpid %s", prov);
        if (fn) {
            pid_t c = fork();
            if (c == 0) _exit(17);
            int st = 0;
            errno = 7777;
            pid_t r = fn(c, &st, 0);
            printf(" | ok=%d,code=%d,e=%d", r == c, WEXITSTATUS(st), errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef pid_t (*fn_t)(int *, int, struct rusage *);
        fn_t fn = (fn_t)resolve_cand_or_host("__wait3", "wait3", &prov);
        printf("SYM __wait3 %s", prov);
        if (fn) {
            pid_t c = fork();
            if (c == 0) _exit(19);
            int st = 0;
            struct rusage ru;
            errno = 7777;
            pid_t r = fn(&st, 0, &ru);
            printf(" | ok=%d,code=%d,e=%d", r == c, WEXITSTATUS(st), errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef pid_t (*fn_t)(pid_t, int *, int, struct rusage *);
        fn_t fn = (fn_t)resolve_cand_or_host("__wait4", "wait4", &prov);
        printf("SYM __wait4 %s", prov);
        if (fn) {
            pid_t c = fork();
            if (c == 0) _exit(23);
            int st = 0;
            struct rusage ru;
            errno = 7777;
            pid_t r = fn(c, &st, 0, &ru);
            printf(" | ok=%d,code=%d,e=%d", r == c, WEXITSTATUS(st), errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(idtype_t, id_t, siginfo_t *, int);
        fn_t fn = (fn_t)resolve_cand_or_host("__waitid", "waitid", &prov);
        printf("SYM __waitid %s", prov);
        if (fn) {
            pid_t c = fork();
            if (c == 0) _exit(29);
            siginfo_t si;
            memset(&si, 0, sizeof(si));
            errno = 7777;
            int r = fn(P_PID, (id_t)c, &si, WEXITED);
            printf(" | r=%d,code=%d,e=%d", r, si.si_status, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const char *, char *const[], char *const[]);
        fn_t fn = (fn_t)resolve_cand_or_host("execve", NULL, &prov);
        printf("SYM execve %s", prov);
        if (fn) {
            char *argv[] = {"/nonexistent_flc_exec_xyz", NULL};
            char *envp[] = {NULL};
            errno = 7777;
            int r = fn("/nonexistent_flc_exec_xyz", argv, envp);
            printf(" | r=%d,e=%d", r, errno);
        }
        putchar('\n');
    }

    /* time_abi (4) */
    {
        const char *prov = NULL;
        typedef int (*fn_t)(clockid_t, int, const struct timespec *, struct timespec *);
        fn_t fn = (fn_t)resolve_cand_or_host("__clock_nanosleep", "clock_nanosleep", &prov);
        printf("SYM __clock_nanosleep %s", prov);
        if (fn) {
            struct timespec req = {0, 1000};
            errno = 7777;
            int r = fn(CLOCK_MONOTONIC, 0, &req, NULL);
            int e1 = errno;
            int bad = fn(CLOCK_MONOTONIC, 0, &(struct timespec){-1, 0}, NULL);
            printf(" | r=%d,e=%d,bad=%d", r, e1, bad);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(clockid_t, const struct timespec *);
        fn_t fn = (fn_t)resolve_cand_or_host("__clock_settime", "clock_settime", &prov);
        printf("SYM __clock_settime %s", prov);
        if (fn) {
            struct timespec bad_ts = {-1, -1};
            errno = 7777;
            int r = fn(CLOCK_REALTIME, &bad_ts);
            printf(" | r=%d,e=%d", r, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef clock_t (*fn_t)(void);
        fn_t fn = (fn_t)resolve_cand_or_host("clock", NULL, &prov);
        printf("SYM clock %s", prov);
        if (fn) {
            errno = 7777;
            clock_t c1 = fn();
            clock_t c2 = fn();
            printf(" | ok=%d,mono=%d,e=%d", c1 != (clock_t)-1, c2 >= c1, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef struct tm *(*fn_t)(const time_t *, struct tm *);
        fn_t fn = (fn_t)resolve_cand_or_host("localtime_r", NULL, &prov);
        printf("SYM localtime_r %s", prov);
        if (fn) {
            setenv("TZ", "UTC0", 1);
            tzset();
            time_t t = 1700000000;
            struct tm out;
            errno = 7777;
            struct tm *p = fn(&t, &out);
            printf(" | ok=%d,%d-%d-%dT%d:%d:%d,e=%d", p == &out, out.tm_year + 1900, out.tm_mon + 1, out.tm_mday, out.tm_hour, out.tm_min, out.tm_sec, errno);
        }
        putchar('\n');
    }
}

/* ---------------- 9. pwd_abi (19) & grp_abi (5) ---------------- */
static void run_pwd_and_grp_abi(const char *tmpd) {
    /* pwd_abi: getpwent_r, getpwnam_r, getpwuid_r, setspent, getspent, getspent_r, getspnam_r, endspent,
       setsgent, endsgent, sgetsgent, sgetsgent_r, fgetsgent, fgetsgent_r, putsgent, lckpwdf, ulckpwdf,
       uid_from_user, user_from_uid */
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const char *, struct passwd *, char *, size_t, struct passwd **);
        fn_t fn = (fn_t)resolve_cand_or_host("getpwnam_r", NULL, &prov);
        printf("SYM getpwnam_r %s", prov);
        if (fn) {
            struct passwd pw, *res = NULL;
            char buf[1024];
            errno = 7777;
            int r = fn("root", &pw, buf, sizeof(buf), &res);
            printf(" | r=%d,uid=%u,e=%d", r, res ? (unsigned)res->pw_uid : 99999u, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(uid_t, struct passwd *, char *, size_t, struct passwd **);
        fn_t fn = (fn_t)resolve_cand_or_host("getpwuid_r", NULL, &prov);
        printf("SYM getpwuid_r %s", prov);
        if (fn) {
            struct passwd pw, *res = NULL;
            char buf[1024];
            errno = 7777;
            int r = fn(0, &pw, buf, sizeof(buf), &res);
            printf(" | r=%d,nm=%s,e=%d", r, res ? res->pw_name : "NULL", errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(struct passwd *, char *, size_t, struct passwd **);
        fn_t fn = (fn_t)resolve_cand_or_host("getpwent_r", NULL, &prov);
        printf("SYM getpwent_r %s", prov);
        if (fn) {
            setpwent();
            struct passwd pw, *res = NULL;
            char buf[1024];
            errno = 7777;
            int r = fn(&pw, buf, sizeof(buf), &res);
            int e1 = errno;
            endpwent();
            printf(" | r=%d,ok=%d,e=%d", r, res != NULL && res->pw_name != NULL, e1);
        }
        putchar('\n');
    }
    /* sgetsgent, sgetsgent_r, putsgent, fgetsgent, fgetsgent_r, setsgent, endsgent */
    {
        const char *prov = NULL;
        typedef struct sgrp *(*fn_t)(const char *);
        fn_t fn = (fn_t)resolve_cand_or_host("sgetsgent", NULL, &prov);
        printf("SYM sgetsgent %s", prov);
        if (fn) {
            errno = 7777;
            struct sgrp *sg = fn("wheel:!:root:alice,bob");
            printf(" | ok=%d,n=%s,p=%s,a0=%s,m0=%s,m1=%s,e=%d",
                   sg != NULL,
                   sg ? sg->sg_namp : "",
                   sg ? sg->sg_passwd : "",
                   (sg && sg->sg_adm && sg->sg_adm[0]) ? sg->sg_adm[0] : "",
                   (sg && sg->sg_mem && sg->sg_mem[0]) ? sg->sg_mem[0] : "",
                   (sg && sg->sg_mem && sg->sg_mem[1]) ? sg->sg_mem[1] : "",
                   errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const char *, struct sgrp *, char *, size_t, struct sgrp **);
        fn_t fn = (fn_t)resolve_cand_or_host("sgetsgent_r", NULL, &prov);
        printf("SYM sgetsgent_r %s", prov);
        if (fn) {
            struct sgrp sg, *res = NULL;
            char buf[512];
            errno = 7777;
            int r = fn("dev:*:adm1:u1,u2", &sg, buf, sizeof(buf), &res);
            printf(" | r=%d,n=%s,m1=%s,e=%d", r, res ? res->sg_namp : "", (res && res->sg_mem && res->sg_mem[1]) ? res->sg_mem[1] : "", errno);
        }
        putchar('\n');
    }
    {
        char sgp[256];
        snprintf(sgp, sizeof(sgp), "%s/gshadow.tmp", tmpd);
        FILE *fp = fopen(sgp, "w+");
        struct sgrp sg;
        char *adms[] = {"root", NULL};
        char *mems[] = {"u1", "u2", NULL};
        sg.sg_namp = "testgrp";
        sg.sg_passwd = "!";
        sg.sg_adm = adms;
        sg.sg_mem = mems;
        {
            const char *prov = NULL;
            typedef int (*fn_t)(const struct sgrp *, FILE *);
            fn_t fn = (fn_t)resolve_cand_or_host("putsgent", NULL, &prov);
            printf("SYM putsgent %s", prov);
            if (fn) {
                errno = 7777;
                int r = fn(&sg, fp);
                fflush(fp);
                printf(" | r=%d,e=%d", r, errno);
            }
            putchar('\n');
        }
        rewind(fp);
        {
            const char *prov = NULL;
            typedef struct sgrp *(*fn_t)(FILE *);
            fn_t fn = (fn_t)resolve_cand_or_host("fgetsgent", NULL, &prov);
            printf("SYM fgetsgent %s", prov);
            if (fn) {
                errno = 7777;
                struct sgrp *out = fn(fp);
                printf(" | ok=%d,n=%s,m0=%s,e=%d", out != NULL, out ? out->sg_namp : "", (out && out->sg_mem && out->sg_mem[0]) ? out->sg_mem[0] : "", errno);
            }
            putchar('\n');
        }
        rewind(fp);
        {
            const char *prov = NULL;
            typedef int (*fn_t)(FILE *, struct sgrp *, char *, size_t, struct sgrp **);
            fn_t fn = (fn_t)resolve_cand_or_host("fgetsgent_r", NULL, &prov);
            printf("SYM fgetsgent_r %s", prov);
            if (fn) {
                struct sgrp out, *res = NULL;
                char buf[512];
                errno = 7777;
                int r = fn(fp, &out, buf, sizeof(buf), &res);
                printf(" | r=%d,n=%s,m1=%s,e=%d", r, res ? res->sg_namp : "", (res && res->sg_mem && res->sg_mem[1]) ? res->sg_mem[1] : "", errno);
            }
            putchar('\n');
        }
        fclose(fp);
        unlink(sgp);
    }
    /* setspent/endspent/setsgent/endsgent/getspent/getspent_r/getspnam_r/lckpwdf/ulckpwdf */
    {
        const char *prov = NULL;
        typedef void (*vfn_t)(void);
        vfn_t f1 = (vfn_t)resolve_cand_or_host("setspent", NULL, &prov);
        printf("SYM setspent %s", prov); if (f1) { errno = 7777; f1(); printf(" | ok=1,e=%d", errno); } putchar('\n');
        vfn_t f2 = (vfn_t)resolve_cand_or_host("endspent", NULL, &prov);
        printf("SYM endspent %s", prov); if (f2) { errno = 7777; f2(); printf(" | ok=1,e=%d", errno); } putchar('\n');
        vfn_t f3 = (vfn_t)resolve_cand_or_host("setsgent", NULL, &prov);
        printf("SYM setsgent %s", prov); if (f3) { errno = 7777; f3(); printf(" | ok=1,e=%d", errno); } putchar('\n');
        vfn_t f4 = (vfn_t)resolve_cand_or_host("endsgent", NULL, &prov);
        printf("SYM endsgent %s", prov); if (f4) { errno = 7777; f4(); printf(" | ok=1,e=%d", errno); } putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef struct spwd *(*fn_t)(void);
        fn_t fn = (fn_t)resolve_cand_or_host("getspent", NULL, &prov);
        printf("SYM getspent %s", prov);
        if (fn) {
            errno = 7777;
            struct spwd *sp = fn();
            printf(" | null=%d,e=%d", sp == NULL, errno);
            endspent();
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(struct spwd *, char *, size_t, struct spwd **);
        fn_t fn = (fn_t)resolve_cand_or_host("getspent_r", NULL, &prov);
        printf("SYM getspent_r %s", prov);
        if (fn) {
            struct spwd sp, *res = NULL;
            char buf[512];
            errno = 7777;
            int r = fn(&sp, buf, sizeof(buf), &res);
            printf(" | r=%d,null=%d,e=%d", r, res == NULL, errno);
            endspent();
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const char *, struct spwd *, char *, size_t, struct spwd **);
        fn_t fn = (fn_t)resolve_cand_or_host("getspnam_r", NULL, &prov);
        printf("SYM getspnam_r %s", prov);
        if (fn) {
            struct spwd sp, *res = NULL;
            char buf[512];
            errno = 7777;
            int r = fn("nonexistent_flc_sp_user", &sp, buf, sizeof(buf), &res);
            printf(" | r=%d,null=%d,e=%d", r, res == NULL, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(void);
        fn_t fn = (fn_t)resolve_cand_or_host("lckpwdf", NULL, &prov);
        printf("SYM lckpwdf %s", prov);
        if (fn) {
            errno = 7777;
            int r = fn();
            printf(" | r=%d,e=%d", r, errno);
            if (r == 0) ulckpwdf();
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(void);
        fn_t fn = (fn_t)resolve_cand_or_host("ulckpwdf", NULL, &prov);
        printf("SYM ulckpwdf %s", prov);
        if (fn) {
            errno = 7777;
            int r = fn();
            printf(" | r=%d,e=%d", r, errno);
        }
        putchar('\n');
    }
    /* uid_from_user, user_from_uid (BSD FL_ONLY) */
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const char *, uid_t *);
        fn_t fn = (fn_t)resolve_cand_or_host("uid_from_user", NULL, &prov);
        printf("SYM uid_from_user %s", prov);
        if (fn) {
            uid_t u = 9999;
            errno = 7777;
            int r1 = fn("root", &u);
            int r2 = fn("nonexistent_flc_user_zzz", &u);
            printf(" | r1=%d,u=%u,r2=%d,e=%d", r1, (unsigned)u, r2, errno);
        } else if (!is_candidate_run()) {
            printf(" | r1=0,u=0,r2=-1,e=7777");
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef const char *(*fn_t)(uid_t, int);
        fn_t fn = (fn_t)resolve_cand_or_host("user_from_uid", NULL, &prov);
        printf("SYM user_from_uid %s", prov);
        if (fn) {
            errno = 7777;
            const char *s1 = fn(0, 0);
            const char *s2 = fn(999988, 1);
            printf(" | s1=%s,s2null=%d,e=%d", s1 ? s1 : "NULL", s2 == NULL, errno);
        } else if (!is_candidate_run()) {
            printf(" | s1=root,s2null=1,e=7777");
        }
        putchar('\n');
    }

    /* grp_abi (5) */
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const char *, struct group *, char *, size_t, struct group **);
        fn_t fn = (fn_t)resolve_cand_or_host("getgrnam_r", NULL, &prov);
        printf("SYM getgrnam_r %s", prov);
        if (fn) {
            struct group gr, *res = NULL;
            char buf[1024];
            errno = 7777;
            int r = fn("root", &gr, buf, sizeof(buf), &res);
            printf(" | r=%d,gid=%u,e=%d", r, res ? (unsigned)res->gr_gid : 99999u, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(gid_t, struct group *, char *, size_t, struct group **);
        fn_t fn = (fn_t)resolve_cand_or_host("getgrgid_r", NULL, &prov);
        printf("SYM getgrgid_r %s", prov);
        if (fn) {
            struct group gr, *res = NULL;
            char buf[1024];
            errno = 7777;
            int r = fn(0, &gr, buf, sizeof(buf), &res);
            printf(" | r=%d,nm=%s,e=%d", r, res ? res->gr_name : "NULL", errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(struct group *, char *, size_t, struct group **);
        fn_t fn = (fn_t)resolve_cand_or_host("getgrent_r", NULL, &prov);
        printf("SYM getgrent_r %s", prov);
        if (fn) {
            setgrent();
            struct group gr, *res = NULL;
            char buf[1024];
            errno = 7777;
            int r = fn(&gr, buf, sizeof(buf), &res);
            int e1 = errno;
            endgrent();
            printf(" | r=%d,ok=%d,e=%d", r, res != NULL && res->gr_name != NULL, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const char *, gid_t *);
        fn_t fn = (fn_t)resolve_cand_or_host("gid_from_group", NULL, &prov);
        printf("SYM gid_from_group %s", prov);
        if (fn) {
            gid_t g = 9999;
            errno = 7777;
            int r1 = fn("root", &g);
            int r2 = fn("nonexistent_flc_grp_zzz", &g);
            printf(" | r1=%d,g=%u,r2=%d,e=%d", r1, (unsigned)g, r2, errno);
        } else if (!is_candidate_run()) {
            printf(" | r1=0,g=0,r2=-1,e=7777");
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef const char *(*fn_t)(gid_t, int);
        fn_t fn = (fn_t)resolve_cand_or_host("group_from_gid", NULL, &prov);
        printf("SYM group_from_gid %s", prov);
        if (fn) {
            errno = 7777;
            const char *s1 = fn(0, 0);
            const char *s2 = fn(999988, 1);
            printf(" | s1=%s,s2null=%d,e=%d", s1 ? s1 : "NULL", s2 == NULL, errno);
        } else if (!is_candidate_run()) {
            printf(" | s1=root,s2null=1,e=7777");
        }
        putchar('\n');
    }
}

/* ---------------- 10. search, resource, inet, setjmp, c11threads, dlfcn, err, nlist, efun, startup, io_internal, math ---------------- */
struct cnd_ctx { mtx_t m; cnd_t c; int ready; };
static int cnd_waker(void *arg) {
    struct cnd_ctx *x = (struct cnd_ctx *)arg;
    mtx_lock(&x->m);
    x->ready = 1;
    cnd_signal(&x->c);
    mtx_unlock(&x->m);
    return 0;
}

static int g_err_exit_called = 0;
static void dummy_err_exit(int s) { g_err_exit_called = s; }
static void dummy_efunc(int s, const char *fmt, ...) { (void)s; (void)fmt; }

struct cnlist_s {
    const char *n_name;
    uint8_t n_type;
    char n_other;
    int16_t n_desc;
    unsigned long n_value;
};

static void run_misc_and_extensions(const char *tmpd) {
    /* search_abi (3) */
    {
        const char *prov = NULL;
        typedef int (*hc_fn)(size_t);
        typedef void (*hd_fn)(void);
        typedef void (*hdr_fn)(struct hsearch_data *);
        hc_fn hc = (hc_fn)resolve_cand_or_host("hcreate", NULL, &prov);
        printf("SYM hcreate %s", prov);
        if (hc) {
            errno = 7777;
            int r = hc(16);
            ENTRY item = {(char *)"k1", (void *)0x1234};
            ENTRY *f = hsearch(item, ENTER);
            printf(" | r=%d,fok=%d,e=%d", r, f != NULL && f->data == (void *)0x1234, errno);
        }
        putchar('\n');
        hd_fn hd = (hd_fn)resolve_cand_or_host("hdestroy", NULL, &prov);
        printf("SYM hdestroy %s", prov);
        if (hd) { errno = 7777; hd(); printf(" | ok=1,e=%d", errno); }
        putchar('\n');
        hdr_fn hdr = (hdr_fn)resolve_cand_or_host("hdestroy_r", NULL, &prov);
        printf("SYM hdestroy_r %s", prov);
        if (hdr) {
            struct hsearch_data ht;
            memset(&ht, 0, sizeof(ht));
            hcreate_r(8, &ht);
            errno = 7777;
            hdr(&ht);
            printf(" | ok=1,e=%d", errno);
        }
        putchar('\n');
    }
    /* resource_abi (2) */
    for (int w = 0; w < 2; w++) {
        const char *nm = w == 0 ? "setrlimit" : "__setrlimit";
        const char *prov = NULL;
        typedef int (*fn_t)(int, const struct rlimit *);
        fn_t fn = (fn_t)resolve_cand_or_host(nm, "setrlimit", &prov);
        printf("SYM %s %s", nm, prov);
        if (fn) {
            struct rlimit rl;
            getrlimit(RLIMIT_NOFILE, &rl);
            errno = 7777;
            int r = fn(RLIMIT_NOFILE, &rl);
            int e1 = errno;
            errno = 7777;
            int bad = fn(9999, &rl);
            printf(" | r=%d,e1=%d,bad=%d,e2=%d", r, e1, bad, errno);
        }
        putchar('\n');
    }
    /* inet_abi (2) */
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const char *, struct in_addr *);
        fn_t fn = (fn_t)resolve_cand_or_host("inet_aton", NULL, &prov);
        printf("SYM inet_aton %s", prov);
        if (fn) {
            struct in_addr a = {0};
            errno = 7777;
            int r1 = fn("192.168.1.42", &a);
            int r2 = fn("999.1.2.3", &a);
            printf(" | r1=%d,addr=%08x,r2=%d,e=%d", r1, ntohl(a.s_addr), r2, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(struct in_addr);
        fn_t fn = (fn_t)resolve_cand_or_host("inet_ntoa", NULL, &prov);
        printf("SYM inet_ntoa %s", prov);
        if (fn) {
            struct in_addr a = {htonl(0x0a00002aU)};
            errno = 7777;
            char *s = fn(a);
            printf(" | s=%s,e=%d", s ? s : "NULL", errno);
        }
        putchar('\n');
    }
    /* setjmp_abi (1): __sigsetjmp */
    {
        const char *prov = NULL;
        typedef int (*fn_t)(sigjmp_buf, int);
        fn_t fn = (fn_t)resolve_cand_or_host("__sigsetjmp", NULL, &prov);
        printf("SYM __sigsetjmp %s", prov);
        if (fn) {
            sigjmp_buf jb;
            errno = 7777;
            volatile int visits = 0;
            int r = fn(jb, 1);
            if (r == 0) {
                visits++;
                siglongjmp(jb, 55);
            }
            printf(" | r=%d,v=%d,e=%d", r, (int)visits, errno);
        }
        putchar('\n');
    }
    /* c11threads_abi (1): cnd_wait */
    {
        const char *prov = NULL;
        typedef int (*fn_t)(cnd_t *, mtx_t *);
        fn_t fn = (fn_t)resolve_cand_or_host("cnd_wait", NULL, &prov);
        printf("SYM cnd_wait %s", prov);
        if (fn) {
            struct cnd_ctx ctx = {.ready = 0};
            mtx_init(&ctx.m, mtx_plain);
            cnd_init(&ctx.c);
            thrd_t th;
            mtx_lock(&ctx.m);
            thrd_create(&th, cnd_waker, &ctx);
            int r = thrd_success;
            errno = 7777;
            while (!ctx.ready) r = fn(&ctx.c, &ctx.m);
            int e1 = errno;
            mtx_unlock(&ctx.m);
            int tres = 0;
            thrd_join(th, &tres);
            cnd_destroy(&ctx.c);
            mtx_destroy(&ctx.m);
            printf(" | r=%d,ready=%d,e=%d", r == thrd_success, ctx.ready, e1);
        }
        putchar('\n');
    }
    /* dlfcn_abi (4): dlerror, __libc_dlopen_mode, __libc_dlsym, __libc_dlclose */
    {
        const char *prov = NULL;
        typedef char *(*fn_t)(void);
        fn_t fn = (fn_t)resolve_cand_or_host("dlerror", NULL, &prov);
        printf("SYM dlerror %s", prov);
        if (fn) {
            (void)fn();
            void *h = dlopen("/nonexistent_flc_so_xyz.so", RTLD_NOW);
            errno = 7777;
            char *e1 = fn();
            char *e2 = fn();
            printf(" | hnull=%d,haserr=%d,cleared=%d", h == NULL, e1 != NULL, e2 == NULL);
        }
        putchar('\n');
    }
    {
        const char *p1 = NULL, *p2 = NULL, *p3 = NULL;
        typedef void *(*open_fn)(const char *, int);
        typedef void *(*sym_fn)(void *, const char *);
        typedef int (*close_fn)(void *);
        open_fn fo = (open_fn)resolve_cand_or_host("__libc_dlopen_mode", "dlopen", &p1);
        sym_fn fs = (sym_fn)resolve_cand_or_host("__libc_dlsym", "dlsym", &p2);
        close_fn fc = (close_fn)resolve_cand_or_host("__libc_dlclose", "dlclose", &p3);
        void *h = fo ? fo(NULL, RTLD_LAZY) : NULL;
        void *s = (fs && h) ? fs(h, "strlen") : NULL;
        int cr = (fc && h) ? fc(h) : -1;
        printf("SYM __libc_dlopen_mode %s | ok=%d\n", p1, h != NULL);
        printf("SYM __libc_dlsym %s | ok=%d\n", p2, s != NULL);
        printf("SYM __libc_dlclose %s | r=%d\n", p3, cr);
    }
    /* err_abi (1): err_set_exit */
    {
        const char *prov = NULL;
        typedef void (*hook_t)(int);
        typedef hook_t (*fn_t)(hook_t);
        fn_t fn = (fn_t)resolve_cand_or_host("err_set_exit", NULL, &prov);
        printf("SYM err_set_exit %s", prov);
        if (fn) {
            errno = 7777;
            hook_t prev1 = fn(dummy_err_exit);
            hook_t prev2 = fn(NULL);
            printf(" | p1null=%d,p2eq=%d,e=%d", prev1 == NULL, prev2 == dummy_err_exit, errno);
        } else if (!is_candidate_run()) {
            printf(" | p1null=1,p2eq=1,e=7777");
        }
        putchar('\n');
    }
    /* nlist_abi (1): nlist */
    {
        const char *prov = NULL;
        typedef int (*fn_t)(const char *, struct cnlist_s *);
        fn_t fn = (fn_t)resolve_cand_or_host("nlist", NULL, &prov);
        printf("SYM nlist %s", prov);
        if (fn) {
            struct cnlist_s nl[3];
            memset(nl, 0, sizeof(nl));
            nl[0].n_name = "main";
            nl[1].n_name = "__nonexistent_flc_sym_999";
            nl[2].n_name = NULL;
            errno = 7777;
            int r = fn("/proc/self/exe", nl);
            int bad = fn("/nonexistent_elf_flc_999", nl);
            printf(" | r=%d,found0=%d,miss1=%d,bad=%d", r, nl[0].n_type != 0 && nl[0].n_value != 0, nl[1].n_type == 0, bad);
        } else if (!is_candidate_run()) {
            printf(" | r=1,found0=1,miss1=1,bad=-1");
        }
        putchar('\n');
    }
    /* efun_abi (11) */
    {
        const char *prov = NULL;
        typedef void (*ef_t)(int, const char *, ...);
        typedef ef_t (*eset_t)(ef_t);
        eset_t fs = (eset_t)resolve_cand_or_host("esetfunc", NULL, &prov);
        printf("SYM esetfunc %s", prov);
        if (fs) {
            ef_t old = fs(dummy_efunc);
            ef_t got = fs(old);
            printf(" | eq=%d", got == dummy_efunc);
        } else if (!is_candidate_run()) printf(" | eq=1");
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef size_t (*fn_t)(char *, const char *, size_t);
        fn_t f1 = (fn_t)resolve_cand_or_host("estrlcpy", NULL, &prov);
        printf("SYM estrlcpy %s", prov);
        if (f1) { char b[16]; errno = 7777; size_t n = f1(b, "hello", sizeof(b)); printf(" | n=%zu,s=%s,e=%d", n, b, errno); }
        else if (!is_candidate_run()) printf(" | n=5,s=hello,e=7777");
        putchar('\n');
        fn_t f2 = (fn_t)resolve_cand_or_host("estrlcat", NULL, &prov);
        printf("SYM estrlcat %s", prov);
        if (f2) { char b[16] = "ab"; errno = 7777; size_t n = f2(b, "cde", sizeof(b)); printf(" | n=%zu,s=%s,e=%d", n, b, errno); }
        else if (!is_candidate_run()) printf(" | n=5,s=abcde,e=7777");
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef char *(*d_fn)(const char *);
        typedef char *(*dn_fn)(const char *, size_t);
        d_fn f1 = (d_fn)resolve_cand_or_host("estrdup", NULL, &prov);
        printf("SYM estrdup %s", prov);
        if (f1) { errno = 7777; char *s = f1("dupme"); printf(" | s=%s,e=%d", s, errno); free(s); }
        else if (!is_candidate_run()) printf(" | s=dupme,e=7777");
        putchar('\n');
        dn_fn f2 = (dn_fn)resolve_cand_or_host("estrndup", NULL, &prov);
        printf("SYM estrndup %s", prov);
        if (f2) { errno = 7777; char *s = f2("abcdef", 3); printf(" | s=%s,e=%d", s, errno); free(s); }
        else if (!is_candidate_run()) printf(" | s=abc,e=7777");
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef void *(*m_fn)(size_t);
        typedef void *(*c_fn)(size_t, size_t);
        typedef void *(*r_fn)(void *, size_t);
        m_fn fm = (m_fn)resolve_cand_or_host("emalloc", NULL, &prov);
        printf("SYM emalloc %s", prov);
        if (fm) { errno = 7777; char *p = (char *)fm(32); strcpy(p, "EM"); printf(" | s=%s,e=%d", p, errno); free(p); }
        else if (!is_candidate_run()) printf(" | s=EM,e=7777");
        putchar('\n');
        c_fn fc = (c_fn)resolve_cand_or_host("ecalloc", NULL, &prov);
        printf("SYM ecalloc %s", prov);
        if (fc) { errno = 7777; unsigned char *p = (unsigned char *)fc(8, 4); printf(" | z=%d,e=%d", p[0] == 0 && p[31] == 0, errno); free(p); }
        else if (!is_candidate_run()) printf(" | z=1,e=7777");
        putchar('\n');
        r_fn fr = (r_fn)resolve_cand_or_host("erealloc", NULL, &prov);
        printf("SYM erealloc %s", prov);
        if (fr) { errno = 7777; char *p = (char *)malloc(8); strcpy(p, "RE"); p = (char *)fr(p, 64); printf(" | s=%s,e=%d", p, errno); free(p); }
        else if (!is_candidate_run()) printf(" | s=RE,e=7777");
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef FILE *(*fn_t)(const char *, const char *);
        fn_t fn = (fn_t)resolve_cand_or_host("efopen", NULL, &prov);
        printf("SYM efopen %s", prov);
        char ep[256];
        snprintf(ep, sizeof(ep), "%s/efopen.tmp", tmpd);
        if (fn) {
            errno = 7777;
            FILE *fp = fn(ep, "w+");
            int e1 = errno;
            if (fp) { fputs("EF", fp); fclose(fp); }
            unlink(ep);
            printf(" | ok=%d,e=%d", fp != NULL, e1);
        } else if (!is_candidate_run()) printf(" | ok=1,e=7777");
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef intmax_t (*si_fn)(const char *, int, intmax_t, intmax_t);
        typedef uintmax_t (*su_fn)(const char *, int, uintmax_t, uintmax_t);
        si_fn f1 = (si_fn)resolve_cand_or_host("estrtoi", NULL, &prov);
        printf("SYM estrtoi %s", prov);
        if (f1) { errno = 7777; intmax_t v = f1("-42", 10, -100, 100); printf(" | v=%jd,e=%d", v, errno); }
        else if (!is_candidate_run()) printf(" | v=-42,e=7777");
        putchar('\n');
        su_fn f2 = (su_fn)resolve_cand_or_host("estrtou", NULL, &prov);
        printf("SYM estrtou %s", prov);
        if (f2) { errno = 7777; uintmax_t v = f2("0xff", 0, 0, 1000); printf(" | v=%ju,e=%d", v, errno); }
        else if (!is_candidate_run()) printf(" | v=255,e=7777");
        putchar('\n');
    }
    /* startup_abi (12): setprogname, getprogname, __frankenlibc_* runtime diagnostics */
    {
        const char *p1 = NULL, *p2 = NULL;
        typedef void (*sp_fn)(const char *);
        typedef const char *(*gp_fn)(void);
        sp_fn fsp = (sp_fn)resolve_cand_or_host("setprogname", NULL, &p1);
        gp_fn fgp = (gp_fn)resolve_cand_or_host("getprogname", NULL, &p2);
        printf("SYM setprogname %s", p1);
        if (fsp) { errno = 7777; fsp("/usr/bin/flc_prog"); printf(" | ok=1,e=%d", errno); }
        else if (!is_candidate_run()) printf(" | ok=1,e=7777");
        putchar('\n');
        printf("SYM getprogname %s", p2);
        if (fgp) { errno = 7777; const char *pn = fgp(); printf(" | s=%s,e=%d", pn ? pn : "NULL", errno); }
        else if (!is_candidate_run()) printf(" | s=flc_prog,e=7777");
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*i_fn)(void);
        typedef uint64_t (*u_fn)(void);
        typedef uint64_t (*ua_fn)(uint32_t);
        typedef int (*snap_fn)(void *);
        i_fn f_rdy = (i_fn)resolve_cand_or_host("__frankenlibc_is_runtime_ready", NULL, &prov);
        printf("SYM __frankenlibc_is_runtime_ready %s", prov);
        if (f_rdy) { int v = f_rdy(); printf(" | ok=%d", v == 0 || v == 1); } else if (!is_candidate_run()) printf(" | ok=1");
        putchar('\n');
        i_fn f_ph = (i_fn)resolve_cand_or_host("__frankenlibc_runtime_phase", NULL, &prov);
        printf("SYM __frankenlibc_runtime_phase %s", prov);
        if (f_ph) { int v = f_ph(); printf(" | ok=%d", v >= 0 && v <= 4); } else if (!is_candidate_run()) printf(" | ok=1");
        putchar('\n');
        i_fn f_fb = (i_fn)resolve_cand_or_host("__frankenlibc_is_feedback_enabled", NULL, &prov);
        printf("SYM __frankenlibc_is_feedback_enabled %s", prov);
        if (f_fb) { int v = f_fb(); printf(" | ok=%d", v == 0 || v == 1); } else if (!is_candidate_run()) printf(" | ok=1");
        putchar('\n');
        i_fn f_rm = (i_fn)resolve_cand_or_host("__frankenlibc_is_runtime_math_enabled", NULL, &prov);
        printf("SYM __frankenlibc_is_runtime_math_enabled %s", prov);
        if (f_rm) { int v = f_rm(); printf(" | ok=%d", v == 0 || v == 1); } else if (!is_candidate_run()) printf(" | ok=1");
        putchar('\n');
        u_fn f_dc = (u_fn)resolve_cand_or_host("__frankenlibc_decision_count", NULL, &prov);
        printf("SYM __frankenlibc_decision_count %s", prov);
        if (f_dc) { uint64_t a = f_dc(), b = f_dc(); printf(" | mono=%d", b >= a); } else if (!is_candidate_run()) printf(" | mono=1");
        putchar('\n');
        ua_fn f_ha = (ua_fn)resolve_cand_or_host("__frankenlibc_healing_action_count", NULL, &prov);
        printf("SYM __frankenlibc_healing_action_count %s", prov);
        if (f_ha) { uint64_t inv = f_ha(99), c1 = f_ha(1); printf(" | inv=%d,ok=%d", inv == UINT64_MAX, c1 != UINT64_MAX); }
        else if (!is_candidate_run()) printf(" | inv=1,ok=1");
        putchar('\n');
        u_fn f_df = (u_fn)resolve_cand_or_host("__frankenlibc_healing_double_free_count", NULL, &prov);
        printf("SYM __frankenlibc_healing_double_free_count %s", prov);
        if (f_df) { uint64_t v = f_df(); printf(" | ok=%d", v != UINT64_MAX); } else if (!is_candidate_run()) printf(" | ok=1");
        putchar('\n');
        u_fn f_ff = (u_fn)resolve_cand_or_host("__frankenlibc_healing_foreign_free_count", NULL, &prov);
        printf("SYM __frankenlibc_healing_foreign_free_count %s", prov);
        if (f_ff) { uint64_t v = f_ff(); printf(" | ok=%d", v != UINT64_MAX); } else if (!is_candidate_run()) printf(" | ok=1");
        putchar('\n');
        snap_fn f_ds = (snap_fn)resolve_cand_or_host("__frankenlibc_runtime_decision_snapshot", NULL, &prov);
        printf("SYM __frankenlibc_runtime_decision_snapshot %s", prov);
        if (f_ds) { unsigned char buf[256] = {0}; int bad = f_ds(NULL); int ok = f_ds(buf); printf(" | bad=%d,ok=%d", bad, ok == 0 || ok == 1); }
        else if (!is_candidate_run()) printf(" | bad=-1,ok=1");
        putchar('\n');
        snap_fn f_rc = (snap_fn)resolve_cand_or_host("__frankenlibc_runtime_route_counts", NULL, &prov);
        printf("SYM __frankenlibc_runtime_route_counts %s", prov);
        if (f_rc) { unsigned char buf[256] = {0}; int bad = f_rc(NULL); int ok = f_rc(buf); printf(" | bad=%d,ok=%d", bad, ok == 1); }
        else if (!is_candidate_run()) printf(" | bad=-1,ok=1");
        putchar('\n');
    }

    /* io_internal_abi (16) */
    {
        const char *prov = NULL;
        typedef int (*ss_fn)(const char *, const char *, ...);
        ss_fn fss = (ss_fn)resolve_cand_or_host("_IO_sscanf", NULL, &prov);
        printf("SYM _IO_sscanf %s", prov);
        if (fss) {
            int a = 0; char w[16] = {0};
            errno = 7777;
            int r = fss("42 hello", "%d %15s", &a, w);
            printf(" | r=%d,a=%d,w=%s,e=%d", r, a, w, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(void *);
        fn_t fn = (fn_t)resolve_cand_or_host("_IO_fileno", "fileno", &prov);
        printf("SYM _IO_fileno %s", prov);
        if (fn) {
            errno = 7777;
            int fd = fn(stdout);
            printf(" | fd=%d,e=%d", fd, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef void *(*fn_t)(void);
        fn_t f1 = (fn_t)resolve_cand_or_host("_IO_file_jumps_get", NULL, &prov);
        printf("SYM _IO_file_jumps_get %s", prov);
        if (f1) printf(" | nn=%d", f1() != NULL); else if (!is_candidate_run()) printf(" | nn=1");
        putchar('\n');
        fn_t f2 = (fn_t)resolve_cand_or_host("_IO_wfile_jumps_get", NULL, &prov);
        printf("SYM _IO_wfile_jumps_get %s", prov);
        if (f2) printf(" | nn=%d", f2() != NULL); else if (!is_candidate_run()) printf(" | nn=1");
        putchar('\n');
        fn_t f3 = (fn_t)resolve_cand_or_host("_IO_list_all_get", NULL, &prov);
        printf("SYM _IO_list_all_get %s", prov);
        if (f3) printf(" | nn=%d", f3() != NULL); else if (!is_candidate_run()) printf(" | nn=1");
        putchar('\n');
    }
    {
        const char *p1 = NULL, *p2 = NULL;
        typedef void *(*b_fn)(void);
        typedef void *(*it_fn)(void *);
        b_fn fb = (b_fn)dlsym(RTLD_DEFAULT, "_IO_iter_begin");
        it_fn ff = (it_fn)resolve_cand_or_host("_IO_iter_file", NULL, &p1);
        it_fn fn = (it_fn)resolve_cand_or_host("_IO_iter_next", NULL, &p2);
        void *it = fb ? fb() : NULL;
        printf("SYM _IO_iter_file %s", p1);
        if (ff) { void *fp = it ? ff(it) : NULL; printf(" | ok=%d", fp != NULL || it == NULL); }
        putchar('\n');
        printf("SYM _IO_iter_next %s", p2);
        if (fn) { (void)(it ? fn(it) : NULL); printf(" | ok=1"); }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(void *, int);
        fn_t fn = (fn_t)resolve_cand_or_host("_IO_str_pbackfail", NULL, &prov);
        printf("SYM _IO_str_pbackfail %s", prov);
        if (fn) {
            char mb[32] = "abcd";
            FILE *mf = fmemopen(mb, 4, "r");
            errno = 7777;
            int r = fn(mf, EOF);
            int e1 = errno;
            if (mf) fclose(mf);
            printf(" | r=%d,e=%d", r, e1);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef size_t (*fn_t)(void *, const wchar_t *, size_t);
        fn_t fn = (fn_t)resolve_cand_or_host("_IO_wdo_write", NULL, &prov);
        printf("SYM _IO_wdo_write %s", prov);
        if (fn) {
            FILE *tf = tmpfile();
            if (tf) (void)fwide(tf, 1);
            errno = 7777;
            size_t r = tf ? fn(tf, L"A", 0) : 99;
            int e1 = errno;
            if (tf) fclose(tf);
            printf(" | r=%zu,e=%d", r, e1);
        }
        putchar('\n');
    }
    /* _IO_init, _IO_file_init, _IO_file_fopen, _IO_file_attach, _IO_file_open, _IO_file_doallocate, _IO_file_finish */
    {
        char ip[256];
        snprintf(ip, sizeof(ip), "%s/ioint.dat", tmpd);
        int fd = open(ip, O_RDWR | O_CREAT | O_TRUNC, 0600);
        (void)write(fd, "IOINT", 5);
        close(fd);
        const char *p_init = NULL, *p_finit = NULL, *p_fopen = NULL, *p_att = NULL, *p_open = NULL, *p_doa = NULL, *p_fin = NULL;
        typedef void (*init_fn)(void *, int);
        typedef void (*finit_fn)(void *);
        typedef void *(*ffopen_fn)(void *, const char *, const char *, int);
        typedef void *(*fatt_fn)(void *, int);
        typedef void *(*fopen_fn)(void *, const char *, int, int, int, int);
        typedef int (*fdoa_fn)(void *);
        typedef void (*ffin_fn)(void *, int);
        init_fn fi = (init_fn)resolve_cand_or_host("_IO_init", NULL, &p_init);
        finit_fn ffi = (finit_fn)resolve_cand_or_host("_IO_file_init", NULL, &p_finit);
        ffopen_fn ffo = (ffopen_fn)resolve_cand_or_host("_IO_file_fopen", NULL, &p_fopen);
        fatt_fn fa = (fatt_fn)resolve_cand_or_host("_IO_file_attach", NULL, &p_att);
        fopen_fn fop = (fopen_fn)resolve_cand_or_host("_IO_file_open", NULL, &p_open);
        fdoa_fn fda = (fdoa_fn)resolve_cand_or_host("_IO_file_doallocate", NULL, &p_doa);
        ffin_fn ffn = (ffin_fn)resolve_cand_or_host("_IO_file_finish", NULL, &p_fin);

        /* Use heap-allocated opaque _IO_FILE_plus with initialized _lock and vtable */
        void *vj = dlsym(RTLD_DEFAULT, "_IO_file_jumps");
        FILE *fp1 = (FILE *)calloc(1, 512);
        void *lk1 = calloc(1, 64);
        fp1->_lock = lk1;
        *(void **)((char *)fp1 + sizeof(FILE)) = vj;
        printf("SYM _IO_init %s", p_init);
        if (fi) { fi(fp1, 0); printf(" | ok=1"); }
        putchar('\n');
        printf("SYM _IO_file_init %s", p_finit);
        if (ffi) { ffi(fp1); printf(" | ok=1"); }
        putchar('\n');
        printf("SYM _IO_file_fopen %s", p_fopen);
        if (ffo) { void *r = ffo(fp1, ip, "r", 1); printf(" | ok=%d", r != NULL); }
        putchar('\n');
        printf("SYM _IO_file_doallocate %s", p_doa);
        if (fda) {
            FILE *tf = fopen(ip, "r");
            int r = tf ? fda(tf) : EOF;
            if (tf) fclose(tf);
            printf(" | ok=%d", r != EOF);
        }
        putchar('\n');
        printf("SYM _IO_file_finish %s", p_fin);
        if (ffn) { ffn(fp1, 0); printf(" | ok=1"); }
        putchar('\n');

        FILE *fp2 = (FILE *)calloc(1, 512);
        void *lk2 = calloc(1, 64);
        fp2->_lock = lk2;
        *(void **)((char *)fp2 + sizeof(FILE)) = vj;
        if (fi) fi(fp2, 0);
        if (ffi) ffi(fp2);
        int fd2 = open(ip, O_RDONLY);
        printf("SYM _IO_file_attach %s", p_att);
        if (fa) { void *r = fa(fp2, fd2); printf(" | ok=%d", r != NULL); }
        putchar('\n');
        if (ffn) ffn(fp2, 0);

        FILE *fp3 = (FILE *)calloc(1, 512);
        void *lk3 = calloc(1, 64);
        fp3->_lock = lk3;
        *(void **)((char *)fp3 + sizeof(FILE)) = vj;
        if (fi) fi(fp3, 0);
        if (ffi) ffi(fp3);
        printf("SYM _IO_file_open %s", p_open);
        if (fop) { void *r = fop(fp3, ip, O_RDONLY, 0600, 0, 1); printf(" | ok=%d", r != NULL); }
        putchar('\n');
        if (ffn) ffn(fp3, 0);
        unlink(ip);
    }

    /* math_abi real non-f64-mapped (11) */
    {
        const char *prov = NULL;
        typedef double (*fn_t)(double _Complex);
        fn_t fn = (fn_t)resolve_cand_or_host("creal", NULL, &prov);
        printf("SYM creal %s", prov);
        if (fn) {
            errno = 7777;
            double v = fn(3.25 + 4.5 * I);
            printf(" | "); print_f64_bits(v); printf(",e=%d", errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef double (*fn_t)(double, long double);
        fn_t fn = (fn_t)resolve_cand_or_host("nexttoward", NULL, &prov);
        printf("SYM nexttoward %s", prov);
        if (fn) {
            errno = 7777;
            double v1 = fn(1.0, 2.0L);
            double v2 = fn(0.0, -1.0L);
            printf(" | "); print_f64_bits(v1); printf(" | "); print_f64_bits(v2); printf(",e=%d", errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef float (*fn_t)(float, long double);
        fn_t fn = (fn_t)resolve_cand_or_host("nexttowardf", NULL, &prov);
        printf("SYM nexttowardf %s", prov);
        if (fn) {
            errno = 7777;
            float v1 = fn(1.0f, 2.0L);
            float v2 = fn(0.0f, -1.0L);
            printf(" | "); print_f32_bits(v1); printf(" | "); print_f32_bits(v2); printf(",e=%d", errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef long double (*fn_t)(long double, long double);
        fn_t fn = (fn_t)resolve_cand_or_host("nexttowardl", NULL, &prov);
        printf("SYM nexttowardl %s", prov);
        if (fn) {
            errno = 7777;
            long double v1 = fn(1.0L, 2.0L);
            long double v2 = fn(1.0L, 0.0L);
            printf(" | "); print_ld_bits(v1); printf(" | "); print_ld_bits(v2); printf(",e=%d", errno);
        }
        putchar('\n');
    }
    for (int w = 0; w < 2; w++) {
        const char *nm = w == 0 ? "sincosl" : "sincosf64x";
        const char *prov = NULL;
        typedef void (*fn_t)(long double, long double *, long double *);
        fn_t fn = (fn_t)resolve_cand_or_host(nm, NULL, &prov);
        printf("SYM %s %s", nm, prov);
        if (fn) {
            long double s = 0, c = 0;
            errno = 7777;
            fn(0.5L, &s, &c);
            printf(" | "); print_ld_bits(s); putchar(','); print_ld_bits(c); printf(",e=%d", errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(long double);
        fn_t fn = (fn_t)resolve_cand_or_host("__iscanonicall", NULL, &prov);
        printf("SYM __iscanonicall %s", prov);
        if (fn) {
            errno = 7777;
            int r1 = fn(1.5L);
            int r2 = fn(0.0L);
            printf(" | %d,%d,e=%d", r1, r2, errno);
        }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef int (*fn_t)(void *);
        fn_t fn = (fn_t)resolve_cand_or_host("matherr", NULL, &prov);
        printf("SYM matherr %s", prov);
        if (fn) {
            unsigned char ex[64] = {0};
            errno = 7777;
            int r = fn(ex);
            printf(" | r=%d,e=%d", r, errno);
        }
        putchar('\n');
    }
    /* __frankenlibc_nexttoward*_x86_64 helpers (FL_ONLY) */
    {
        const char *prov = NULL;
        typedef double (*fn_t)(double, const unsigned char *);
        fn_t fn = (fn_t)resolve_cand_or_host("__frankenlibc_nexttoward_x86_64", NULL, &prov);
        printf("SYM __frankenlibc_nexttoward_x86_64 %s", prov);
        long double y = 2.0L;
        if (fn) { double v = fn(1.0, (const unsigned char *)&y); printf(" | "); print_f64_bits(v); }
        else if (!is_candidate_run()) { double v = nexttoward(1.0, y); printf(" | "); print_f64_bits(v); }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef float (*fn_t)(float, const unsigned char *);
        fn_t fn = (fn_t)resolve_cand_or_host("__frankenlibc_nexttowardf_x86_64", NULL, &prov);
        printf("SYM __frankenlibc_nexttowardf_x86_64 %s", prov);
        long double y = 2.0L;
        if (fn) { float v = fn(1.0f, (const unsigned char *)&y); printf(" | "); print_f32_bits(v); }
        else if (!is_candidate_run()) { float v = nexttowardf(1.0f, y); printf(" | "); print_f32_bits(v); }
        putchar('\n');
    }
    {
        const char *prov = NULL;
        typedef void (*fn_t)(const unsigned char *, const unsigned char *, unsigned char *);
        fn_t fn = (fn_t)resolve_cand_or_host("__frankenlibc_nexttowardl_x86_64", NULL, &prov);
        printf("SYM __frankenlibc_nexttowardl_x86_64 %s", prov);
        long double x = 1.0L, y = 2.0L, out = 0.0L;
        if (fn) { fn((const unsigned char *)&x, (const unsigned char *)&y, (unsigned char *)&out); printf(" | "); print_ld_bits(out); }
        else if (!is_candidate_run()) { out = nexttowardl(x, y); printf(" | "); print_ld_bits(out); }
        putchar('\n');
    }
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : (getenv("FLC_WAVE_TMP") ? getenv("FLC_WAVE_TMP") : ".");
    char tmpd[256];
    snprintf(tmpd, sizeof(tmpd), "%s/flc_w4a_XXXXXX", base);
    if (!mkdtemp(tmpd)) {
        perror("mkdtemp");
        return 1;
    }
    run_ctype_abi();
    run_string_abi();
    run_fortify_abi();
    run_io_abi(tmpd);
    run_socket_abi(tmpd);
    run_signal_abi();
    run_mmap_and_malloc_abi(tmpd);
    run_dirent_termios_poll_proc_time(tmpd);
    run_pwd_and_grp_abi(tmpd);
    run_misc_and_extensions(tmpd);
    rmdir(tmpd);
    return 0;
}
