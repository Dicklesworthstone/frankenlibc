#define _GNU_SOURCE
#include <arpa/nameser.h>
#include <complex.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <fenv.h>
#include <locale.h>
#include <math.h>
#include <pthread.h>
#include <resolv.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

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

static void *resolve_sym(const char *name, const char *compat_ver) {
    void *p = dlsym(RTLD_DEFAULT, name);
    if (!p && compat_ver) {
        p = dlvsym(RTLD_DEFAULT, name, compat_ver);
    }
    return p;
}

struct cond_wait_ctx {
    pthread_mutex_t mtx;
    pthread_cond_t cnd;
    int ready;
};

static void *cond_signaler_thread(void *arg) {
    struct cond_wait_ctx *ctx = (struct cond_wait_ctx *)arg;
    pthread_mutex_lock(&ctx->mtx);
    ctx->ready = 1;
    pthread_cond_signal(&ctx->cnd);
    pthread_mutex_unlock(&ctx->mtx);
    return NULL;
}

static void print_ld(long double v) {
    uint64_t sig = 0;
    uint16_t ex = 0;
    memcpy(&sig, &v, 8);
    memcpy(&ex, ((const unsigned char *)&v) + 8, 2);
    printf("ld:%04x:%016llx", (unsigned)ex, (unsigned long long)sig);
}

static void print_f64x(_Float64x v) {
    long double ld = (long double)v;
    print_ld(ld);
}

static void print_f128(_Float128 v) {
    unsigned __int128 u = 0;
    memcpy(&u, &v, 16);
    printf("f128:%016llx%016llx",
           (unsigned long long)(u >> 64),
           (unsigned long long)u);
}

static void print_f64(double v) {
    uint64_t u = 0;
    memcpy(&u, &v, 8);
    printf("f64:%016llx", (unsigned long long)u);
}

static void print_f32(float v) {
    uint32_t u = 0;
    memcpy(&u, &v, 4);
    printf("f32:%08x", (unsigned)u);
}

static void print_cld(long double _Complex z) {
    print_ld(creall(z));
    putchar(',');
    print_ld(cimagl(z));
}

typedef long double (*ld_u_fn)(long double);
typedef long double (*ld_b_fn)(long double, long double);
typedef long double (*ld_i_fn)(long double, int);
typedef long double (*ld_l_fn)(long double, long);
typedef long double (*ld_i64_fn)(long double, long long);
typedef long double (*ld_in_fn)(int, long double);
typedef long double (*ld_remquo_fn)(long double, long double, int *);
typedef long double (*ld_lgamma_r_fn)(long double, int *);
typedef float (*f32_ld_fn)(long double);
typedef double (*f64_ld_fn)(long double);
typedef _Float64x (*f64x_f128_u_fn)(_Float128);
typedef _Float64x (*f64x_f128_b_fn)(_Float128, _Float128);
typedef _Float64x (*f64x_f128_t_fn)(_Float128, _Float128, _Float128);
typedef _Float128 (*f128_u_fn)(_Float128);
typedef _Float128 (*f128_b_fn)(_Float128, _Float128);
typedef _Float128 (*f128_in_fn)(int, _Float128);
typedef _Float128 (*f128_lgamma_r_fn)(_Float128, int *);
typedef double (*f64_lgamma_r_fn)(double, int *);
typedef float (*f32_lgamma_r_fn)(float, int *);
typedef long double (*cabs_ld_fn)(long double _Complex);
typedef long double _Complex (*cu_ld_fn)(long double _Complex);
typedef long double _Complex (*cb_ld_fn)(long double _Complex, long double _Complex);

static void test_ld_u(const char *name, const char *ver, const long double *xs, int n) {
    void *p = resolve_sym(name, ver);
    printf("SYM %s %s", name, prov_of(p));
    if (p) {
        ld_u_fn fn = (ld_u_fn)p;
        for (int i = 0; i < n; i++) {
            printf(" |");
            print_ld(fn(xs[i]));
        }
    }
    putchar('\n');
}

static void test_ld_b(const char *name, const char *ver, const long double xs[][2], int n) {
    void *p = resolve_sym(name, ver);
    printf("SYM %s %s", name, prov_of(p));
    if (p) {
        ld_b_fn fn = (ld_b_fn)p;
        for (int i = 0; i < n; i++) {
            printf(" |");
            print_ld(fn(xs[i][0], xs[i][1]));
        }
    }
    putchar('\n');
}

static void test_ld_i(const char *name) {
    void *p = resolve_sym(name, NULL);
    printf("SYM %s %s", name, prov_of(p));
    if (p) {
        ld_i_fn fn = (ld_i_fn)p;
        const long double xs[3] = {1.5L, -2.25L, 0.375L};
        const int ns[3] = {3, -4, 7};
        for (int i = 0; i < 3; i++) {
            printf(" |");
            print_ld(fn(xs[i], ns[i]));
        }
    }
    putchar('\n');
}

static void test_ld_l(const char *name) {
    void *p = resolve_sym(name, NULL);
    printf("SYM %s %s", name, prov_of(p));
    if (p) {
        ld_l_fn fn = (ld_l_fn)p;
        const long double xs[3] = {1.5L, -2.25L, 0.375L};
        const long ns[3] = {3L, -4L, 7L};
        for (int i = 0; i < 3; i++) {
            printf(" |");
            print_ld(fn(xs[i], ns[i]));
        }
    }
    putchar('\n');
}

static void test_ld_i64(const char *name, const long double *xs, const long long *ns, int n) {
    void *p = resolve_sym(name, NULL);
    printf("SYM %s %s", name, prov_of(p));
    if (p) {
        ld_i64_fn fn = (ld_i64_fn)p;
        for (int i = 0; i < n; i++) {
            printf(" |");
            print_ld(fn(xs[i], ns[i]));
        }
    }
    putchar('\n');
}

static void test_ld_in(const char *name, const char *ver, int is_y) {
    void *p = resolve_sym(name, ver);
    printf("SYM %s %s", name, prov_of(p));
    if (p) {
        ld_in_fn fn = (ld_in_fn)p;
        const int ns[4] = {0, 2, 5, -3};
        const long double xs[4] = {1.5L, 2.5L, 60.0L, is_y ? 3.25L : -2.0L};
        for (int i = 0; i < 4; i++) {
            printf(" |");
            print_ld(fn(ns[i], xs[i]));
        }
    }
    putchar('\n');
}

static void test_ld_remquo(const char *name) {
    void *p = resolve_sym(name, NULL);
    printf("SYM %s %s", name, prov_of(p));
    if (p) {
        ld_remquo_fn fn = (ld_remquo_fn)p;
        const long double xs[3][2] = {{5.75L, 2.25L}, {-7.5L, 2.5L}, {11.25L, 3.0L}};
        for (int i = 0; i < 3; i++) {
            int q = 0;
            long double r = fn(xs[i][0], xs[i][1], &q);
            int qsign = (q < 0) ? -1 : ((q > 0) ? 1 : 0);
            int qmag = (q < 0) ? (-q & 7) : (q & 7);
            printf(" |");
            print_ld(r);
            printf(",%d,%d", qsign, qmag);
        }
    }
    putchar('\n');
}

static void test_ld_lgamma_r(const char *name, const char *ver) {
    void *p = resolve_sym(name, ver);
    printf("SYM %s %s", name, prov_of(p));
    if (p) {
        ld_lgamma_r_fn fn = (ld_lgamma_r_fn)p;
        const long double xs[6] = {0.5L, 5.25L, -0.5L, -1.5L, -1.0L, -1e-20L};
        for (int i = 0; i < 6; i++) {
            int sg = 77;
            long double r = fn(xs[i], &sg);
            printf(" |");
            print_ld(r);
            printf(",%d", sg);
        }
    }
    putchar('\n');
}

static void test_f128_u(const char *name, const char *ver, const _Float128 *xs, int n) {
    void *p = resolve_sym(name, ver);
    printf("SYM %s %s", name, prov_of(p));
    if (p) {
        f128_u_fn fn = (f128_u_fn)p;
        for (int i = 0; i < n; i++) {
            printf(" |");
            print_f128(fn(xs[i]));
        }
    }
    putchar('\n');
}

static void test_f128_b(const char *name, const char *ver, const _Float128 xs[][2], int n) {
    void *p = resolve_sym(name, ver);
    printf("SYM %s %s", name, prov_of(p));
    if (p) {
        f128_b_fn fn = (f128_b_fn)p;
        for (int i = 0; i < n; i++) {
            printf(" |");
            print_f128(fn(xs[i][0], xs[i][1]));
        }
    }
    putchar('\n');
}

static void test_f128_in(const char *name, const char *ver, int is_y) {
    void *p = resolve_sym(name, ver);
    printf("SYM %s %s", name, prov_of(p));
    if (p) {
        f128_in_fn fn = (f128_in_fn)p;
        const int ns[6] = {0, 2, 5, -3, 3, 250000000};
        const _Float128 xs[6] = {
            1.5Q,
            2.5Q,
            60.0Q,
            is_y ? 3.25Q : -2.0Q,
            is_y ? 8.0Q : -(__builtin_inff128()),
            is_y ? 100000.0Q : 100000.0Q
        };
        for (int i = 0; i < 6; i++) {
            printf(" |");
            print_f128(fn(ns[i], xs[i]));
        }
    }
    putchar('\n');
}

static void test_f128_lgamma_r(const char *name, const char *ver) {
    void *p = resolve_sym(name, ver);
    printf("SYM %s %s", name, prov_of(p));
    if (p) {
        f128_lgamma_r_fn fn = (f128_lgamma_r_fn)p;
        const _Float128 xs[6] = {0.5Q, 5.25Q, -0.5Q, -1.5Q, -1.0Q, -1e-35Q};
        for (int i = 0; i < 6; i++) {
            int sg = 77;
            _Float128 r = fn(xs[i], &sg);
            printf(" |");
            print_f128(r);
            printf(",%d", sg);
        }
    }
    putchar('\n');
}

static void test_cld_u(const char *name) {
    void *p = resolve_sym(name, NULL);
    printf("SYM %s %s", name, prov_of(p));
    if (p) {
        cu_ld_fn fn = (cu_ld_fn)p;
        const long double _Complex zs[3] = {
            0.5L + 0.25Li,
            -0.75L + 1.25Li,
            1.5L - 0.5Li
        };
        for (int i = 0; i < 3; i++) {
            printf(" |");
            print_cld(fn(zs[i]));
        }
    }
    putchar('\n');
}

static void test_cld_abs(const char *name) {
    void *p = resolve_sym(name, NULL);
    printf("SYM %s %s", name, prov_of(p));
    if (p) {
        cabs_ld_fn fn = (cabs_ld_fn)p;
        const long double _Complex zs[3] = {
            3.0L + 4.0Li,
            -0.75L + 1.25Li,
            1.5L - 0.5Li
        };
        for (int i = 0; i < 3; i++) {
            printf(" |");
            print_ld(fn(zs[i]));
        }
    }
    putchar('\n');
}

static void test_cld_pow(const char *name) {
    void *p = resolve_sym(name, NULL);
    printf("SYM %s %s", name, prov_of(p));
    if (p) {
        cb_ld_fn fn = (cb_ld_fn)p;
        const long double _Complex a[3] = {1.5L + 0.5Li, 2.0L - 1.0Li, 0.75L + 1.25Li};
        const long double _Complex b[3] = {0.5L + 0.25Li, 1.5L - 0.5Li, -0.5L + 0.75Li};
        for (int i = 0; i < 3; i++) {
            printf(" |");
            print_cld(fn(a[i], b[i]));
        }
    }
    putchar('\n');
}

/* Helper wrappers calling resolved symbols directly (immune to _FORTIFY_SOURCE) */
typedef int (*snprintf_fn)(char *, size_t, const char *, ...);
typedef int (*vsnprintf_fn)(char *, size_t, const char *, va_list);
typedef int (*sprintf_fn)(char *, const char *, ...);
typedef int (*vsprintf_fn)(char *, const char *, va_list);
typedef int (*asprintf_fn)(char **, const char *, ...);
typedef int (*vasprintf_fn)(char **, const char *, va_list);
typedef int (*dprintf_fn)(int, const char *, ...);
typedef int (*vdprintf_fn)(int, const char *, va_list);

static int call_vsnprintf(vsnprintf_fn fn, char *buf, size_t n, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = fn(buf, n, fmt, ap);
    va_end(ap);
    return r;
}
static int call_vsprintf(vsprintf_fn fn, char *buf, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = fn(buf, fmt, ap);
    va_end(ap);
    return r;
}
static int call_vasprintf(vasprintf_fn fn, char **out, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = fn(out, fmt, ap);
    va_end(ap);
    return r;
}
static int call_vdprintf(vdprintf_fn fn, int fd, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = fn(fd, fmt, ap);
    va_end(ap);
    return r;
}

static void test_stdio_formatters(void) {
    char buf[128], trunc_buf[8];
    void *p_sn = dlsym(RTLD_DEFAULT, "snprintf");
    void *p_vsn = dlsym(RTLD_DEFAULT, "vsnprintf");
    void *p_sp = dlsym(RTLD_DEFAULT, "sprintf");
    void *p_vsp = dlsym(RTLD_DEFAULT, "vsprintf");
    void *p_asp = dlsym(RTLD_DEFAULT, "asprintf");
    void *p_vasp = dlsym(RTLD_DEFAULT, "vasprintf");
    void *p_dp = dlsym(RTLD_DEFAULT, "dprintf");
    void *p_vdp = dlsym(RTLD_DEFAULT, "vdprintf");

    snprintf_fn fn_sn = (snprintf_fn)p_sn;
    vsnprintf_fn fn_vsn = (vsnprintf_fn)p_vsn;
    sprintf_fn fn_sp = (sprintf_fn)p_sp;
    vsprintf_fn fn_vsp = (vsprintf_fn)p_vsp;
    asprintf_fn fn_asp = (asprintf_fn)p_asp;
    vasprintf_fn fn_vasp = (vasprintf_fn)p_vasp;
    dprintf_fn fn_dp = (dprintf_fn)p_dp;
    vdprintf_fn fn_vdp = (vdprintf_fn)p_vdp;

    if (!p_sn) {
        printf("SYM snprintf MISSING\n");
    } else {
        int r1 = fn_sn(buf, sizeof(buf), "a=%+06d b=%#x c=%.3f s=%s %%", -42, 0x2a, 3.125, "ok");
        int r2 = fn_sn(trunc_buf, sizeof(trunc_buf), "%s", "abcdefghij");
        printf("SYM snprintf %s |%d:%s|%d:%s\n", prov_of(p_sn), r1, buf, r2, trunc_buf);
    }

    if (!p_vsn) {
        printf("SYM vsnprintf MISSING\n");
    } else {
        int r1 = call_vsnprintf(fn_vsn, buf, sizeof(buf), "v=%lld u=%u x=%04x", -123456789012LL, 99U, 0xabU);
        int r2 = call_vsnprintf(fn_vsn, trunc_buf, sizeof(trunc_buf), "%s", "0123456789");
        printf("SYM vsnprintf %s |%d:%s|%d:%s\n", prov_of(p_vsn), r1, buf, r2, trunc_buf);
    }

    if (!p_sp) {
        printf("SYM sprintf MISSING\n");
    } else {
        int r1 = fn_sp(buf, "sp:%d:%.2f:%s", 7, -1.25, "hi");
        printf("SYM sprintf %s |%d:%s\n", prov_of(p_sp), r1, buf);
    }

    if (!p_vsp) {
        printf("SYM vsprintf MISSING\n");
    } else {
        int r1 = call_vsprintf(fn_vsp, buf, "vsp:%#o:%s", 0755U, "end");
        printf("SYM vsprintf %s |%d:%s\n", prov_of(p_vsp), r1, buf);
    }

    if (!p_asp) {
        printf("SYM asprintf MISSING\n");
    } else {
        char *ap = NULL;
        int r1 = fn_asp(&ap, "asp:%d:%s:%.2f", 123, "heap", 2.5);
        printf("SYM asprintf %s |%d:%s\n", prov_of(p_asp), r1, ap ? ap : "NULL");
        free(ap);
    }

    if (!p_vasp) {
        printf("SYM vasprintf MISSING\n");
    } else {
        char *vap = NULL;
        int r1 = call_vasprintf(fn_vasp, &vap, "vasp:%u:%s", 456U, "vheap");
        printf("SYM vasprintf %s |%d:%s\n", prov_of(p_vasp), r1, vap ? vap : "NULL");
        free(vap);
    }

    if (!p_dp) {
        printf("SYM dprintf MISSING\n");
    } else {
        int fds[2];
        if (pipe(fds) == 0) {
            int r1 = fn_dp(fds[1], "dp:%d:%s", 88, "pipe");
            close(fds[1]);
            memset(buf, 0, sizeof(buf));
            ssize_t n = read(fds[0], buf, sizeof(buf) - 1);
            close(fds[0]);
            printf("SYM dprintf %s |%d:%zd:%s\n", prov_of(p_dp), r1, n, buf);
        }
    }
    if (!p_vdp) {
        printf("SYM vdprintf MISSING\n");
    } else {
        int fds[2];
        if (pipe(fds) == 0) {
            int r1 = call_vdprintf(fn_vdp, fds[1], "vdp:%#x:%s", 0xbeefU, "vpipe");
            close(fds[1]);
            memset(buf, 0, sizeof(buf));
            ssize_t n = read(fds[0], buf, sizeof(buf) - 1);
            close(fds[0]);
            printf("SYM vdprintf %s |%d:%zd:%s\n", prov_of(p_vdp), r1, n, buf);
        }
    }
}

int main(void) {
    const long double dom_unit[3] = {-0.75L, 0.25L, 0.75L};
    const long double dom_ge1[3] = {1.25L, 2.5L, 10.0L};
    const long double dom_pos[3] = {0.25L, 1.5L, 4.25L};
    const long double dom_pos_bessel[4] = {0.5L, 1.0L, 5.5L, 50.0L};
    const long double dom_gt_m1[3] = {-0.5L, 0.25L, 3.5L};
    const long double dom_gen[3] = {-1.75L, 0.375L, 2.25L};
    const long double dom_bin_gen[3][2] = {{5.75L, 2.25L}, {-7.5L, 2.5L}, {1.25L, 0.5L}};
    const long double dom_bin_pow[3][2] = {{2.5L, 1.5L}, {1.25L, -2.5L}, {3.0L, 0.5L}};
    const long double dom_scalb[3][2] = {{1.5L, 3.0L}, {-2.25L, -4.0L}, {0.75L, 10.0L}};
    const long double dom_pown_x[3] = {1.5L, -2.25L, 0.75L};
    const long long dom_pown_n[3] = {3, -2, 5};
    const long double dom_rootn_x[3] = {8.0L, 16.0L, 27.0L};
    const long long dom_rootn_n[3] = {3, 4, 3};
    const long double dom_comp_x[3] = {0.05L, -0.25L, 0.5L};
    const long long dom_comp_n[3] = {10, 4, 3};

    /* 1. Unary long double / _Float64x */
    const char *u_unit[] = {"acosl", "acosf64x", "acospil", "acospif64x", "asinl", "asinf64x", "asinpil", "asinpif64x", "atanhl", "atanhf64x", NULL};
    for (int i = 0; u_unit[i]; i++) test_ld_u(u_unit[i], NULL, dom_unit, 3);

    const char *u_ge1[] = {"acoshl", "acoshf64x", NULL};
    for (int i = 0; u_ge1[i]; i++) test_ld_u(u_ge1[i], NULL, dom_ge1, 3);

    const char *u_pos[] = {
        "gammal", "lgammal", "lgammaf64x", "logl", "logf64x", "log2l", "log2f64x",
        "log10l", "log10f64x", "logbl", "logbf64x", "rsqrtl", "rsqrtf64x",
        "sqrtl", "sqrtf64x", "tgammal", "tgammaf64x", NULL
    };
    for (int i = 0; u_pos[i]; i++) test_ld_u(u_pos[i], NULL, dom_pos, 3);

    const char *u_bessel[] = {"y0l", "y0f64x", "y1l", "y1f64x", "j0l", "j0f64x", "j1l", "j1f64x", NULL};
    for (int i = 0; u_bessel[i]; i++) test_ld_u(u_bessel[i], NULL, dom_pos_bessel, 4);

    const char *u_gt_m1[] = {"log1pl", "log1pf64x", "logp1l", "logp1f64x", "log2p1l", "log2p1f64x", "log10p1l", "log10p1f64x", NULL};
    for (int i = 0; u_gt_m1[i]; i++) test_ld_u(u_gt_m1[i], NULL, dom_gt_m1, 3);

    const char *u_gen[] = {
        "coshl", "coshf64x", "expl", "expf64x", "exp2l", "exp2f64x", "exp2m1l", "exp2m1f64x",
        "exp10l", "exp10f64x", "exp10m1l", "exp10m1f64x", "expm1l", "expm1f64x",
        "sinhl", "sinhf64x", NULL
    };
    for (int i = 0; u_gen[i]; i++) test_ld_u(u_gen[i], NULL, dom_gen, 3);
    test_ld_u("pow10l", "GLIBC_2.2.5", dom_gen, 3);

    /* 2. Binary long double / _Float64x */
    const char *b_gen[] = {"dreml", "fmodl", "fmodf64x", "hypotl", "hypotf64x", "remainderl", "remainderf64x", NULL};
    for (int i = 0; b_gen[i]; i++) test_ld_b(b_gen[i], NULL, dom_bin_gen, 3);

    const char *b_pow[] = {"powl", "powf64x", "powrl", "powrf64x", NULL};
    for (int i = 0; b_pow[i]; i++) test_ld_b(b_pow[i], NULL, dom_bin_pow, 3);

    test_ld_b("scalbl", NULL, dom_scalb, 3);

    /* 3. Int/long/ptr long double / _Float64x */
    test_ld_i("ldexpf64x");
    test_ld_i("scalbnf64x");
    test_ld_l("scalblnl");
    test_ld_l("scalblnf64x");
    test_ld_i64("pownl", dom_pown_x, dom_pown_n, 3);
    test_ld_i64("pownf64x", dom_pown_x, dom_pown_n, 3);
    test_ld_i64("rootnl", dom_rootn_x, dom_rootn_n, 3);
    test_ld_i64("rootnf64x", dom_rootn_x, dom_rootn_n, 3);
    test_ld_i64("compoundnl", dom_comp_x, dom_comp_n, 3);
    test_ld_i64("compoundnf64x", dom_comp_x, dom_comp_n, 3);
    test_ld_remquo("remquol");
    test_ld_remquo("remquof64x");
    test_ld_lgamma_r("lgammal_r", NULL);
    test_ld_lgamma_r("lgammaf64x_r", NULL);
    test_ld_in("ynl", NULL, 1);
    test_ld_in("ynf64x", NULL, 1);
    test_ld_in("jnl", NULL, 0);
    test_ld_in("jnf64x", NULL, 0);

    /* 4. Narrowing sqrt & f64x*f128 */
    const char *n_f32[] = {"fsqrtl", "f32sqrtf64x", NULL};
    for (int i = 0; n_f32[i]; i++) {
        void *p = resolve_sym(n_f32[i], NULL);
        printf("SYM %s %s", n_f32[i], prov_of(p));
        if (p) {
            f32_ld_fn fn = (f32_ld_fn)p;
            for (int k = 0; k < 3; k++) { printf(" |"); print_f32(fn(dom_pos[k])); }
        }
        putchar('\n');
    }
    const char *n_f64[] = {"dsqrtl", "f32xsqrtf64x", "f64sqrtf64x", NULL};
    for (int i = 0; n_f64[i]; i++) {
        void *p = resolve_sym(n_f64[i], NULL);
        printf("SYM %s %s", n_f64[i], prov_of(p));
        if (p) {
            f64_ld_fn fn = (f64_ld_fn)p;
            for (int k = 0; k < 3; k++) { printf(" |"); print_f64(fn(dom_pos[k])); }
        }
        putchar('\n');
    }
    {
        const _Float128 qx[4] = {2.0Q, 0.25Q, 17.5Q, 1.0Q + 0x1p-63Q + 0x1p-112Q};
        void *p = resolve_sym("f64xsqrtf128", NULL);
        printf("SYM f64xsqrtf128 %s", prov_of(p));
        if (p) {
            f64x_f128_u_fn fn = (f64x_f128_u_fn)p;
            for (int k = 0; k < 4; k++) { printf(" |"); print_f64x(fn(qx[k])); }
        }
        putchar('\n');
        const char *f64x_b[] = {"f64xaddf128", "f64xsubf128", "f64xmulf128", "f64xdivf128", NULL};
        const _Float128 qb[4][2] = {
            {1.0Q, 0x1p-64Q + 0x1p-112Q},
            {3.25Q, 1.125Q},
            {-7.5Q, 2.25Q},
            {1.0Q + 0x1p-64Q, 0x1p-112Q}
        };
        for (int i = 0; f64x_b[i]; i++) {
            void *bp = resolve_sym(f64x_b[i], NULL);
            printf("SYM %s %s", f64x_b[i], prov_of(bp));
            if (bp) {
                f64x_f128_b_fn fn = (f64x_f128_b_fn)bp;
                for (int k = 0; k < 4; k++) { printf(" |"); print_f64x(fn(qb[k][0], qb[k][1])); }
            }
            putchar('\n');
        }
        void *fp = resolve_sym("f64xfmaf128", NULL);
        printf("SYM f64xfmaf128 %s", prov_of(fp));
        if (fp) {
            f64x_f128_t_fn fn = (f64x_f128_t_fn)fp;
            printf(" |"); print_f64x(fn(1.5Q, 2.25Q, -0.125Q));
            printf(" |"); print_f64x(fn(1.0Q + 1e-20Q, 1.0Q - 1e-20Q, -1.0Q));
            printf(" |"); print_f64x(fn(-3.5Q, 4.25Q, 1.75Q));
            printf(" |"); print_f64x(fn(0x1p16383Q, 2.0Q - 0x1p-65Q, -0x1p16383Q));
        }
        putchar('\n');
    }

    /* 5. Complex long double / _Float64x */
    test_cld_abs("cabsl");
    test_cld_abs("cabsf64x");
    const char *c_u[] = {
        "cacosl", "cacosf64x", "cacoshl", "cacoshf64x",
        "casinl", "casinf64x", "casinhl", "casinhf64x",
        "catanl", "catanf64x", "catanhl", "catanhf64x",
        "ccosl", "ccosf64x", "ccoshl", "ccoshf64x",
        "cexpl", "cexpf64x", "clogl", "clogf64x", "clog10l", "clog10f64x",
        "csinl", "csinf64x", "csinhl", "csinhf64x",
        "csqrtl", "csqrtf64x", "ctanl", "ctanf64x", "ctanhl", "ctanhf64x", NULL
    };
    for (int i = 0; c_u[i]; i++) test_cld_u(c_u[i]);
    test_cld_pow("cpowl");
    test_cld_pow("cpowf64x");

    /* 6. f128 Bessel + tgammaf128 + compat __*_finite (f64, f32, ld, f128) */
    const _Float128 q_bessel[5] = {0.5Q, 1.0Q, 5.5Q, 50.0Q, -(__builtin_inff128())};
    const _Float128 q_bessel_y[4] = {0.5Q, 1.0Q, 5.5Q, 50.0Q};
    const _Float128 q_unit[3] = {-0.75Q, 0.25Q, 0.75Q};
    const _Float128 q_ge1[3] = {1.25Q, 2.5Q, 10.0Q};
    const _Float128 q_pos[3] = {0.25Q, 1.5Q, 4.25Q};
    const _Float128 q_tgamma[4] = {0.25Q, 1.5Q, 4.25Q, -1756.5Q};
    const _Float128 q_gen[3] = {-1.75Q, 0.375Q, 2.25Q};
    const _Float128 q_bin[3][2] = {{5.75Q, 2.25Q}, {-7.5Q, 2.5Q}, {1.25Q, 0.5Q}};
    const _Float128 q_pow[3][2] = {{2.5Q, 1.5Q}, {1.25Q, -2.5Q}, {3.0Q, 0.5Q}};
    test_f128_u("tgammaf128", NULL, q_tgamma, 4);
    test_f128_u("j0f128", NULL, q_bessel, 5);
    test_f128_u("j1f128", NULL, q_bessel, 5);
    test_f128_u("y0f128", NULL, q_bessel_y, 4);
    test_f128_u("y1f128", NULL, q_bessel_y, 4);
    test_f128_in("jnf128", NULL, 0);
    test_f128_in("ynf128", NULL, 1);

    /* Compat __*l_finite (GLIBC_2.15) */
    test_ld_u("__acosl_finite", "GLIBC_2.15", dom_unit, 3);
    test_ld_u("__acoshl_finite", "GLIBC_2.15", dom_ge1, 3);
    test_ld_u("__asinl_finite", "GLIBC_2.15", dom_unit, 3);
    test_ld_u("__atanhl_finite", "GLIBC_2.15", dom_unit, 3);
    test_ld_u("__coshl_finite", "GLIBC_2.15", dom_gen, 3);
    test_ld_u("__expl_finite", "GLIBC_2.15", dom_gen, 3);
    test_ld_u("__exp2l_finite", "GLIBC_2.15", dom_gen, 3);
    test_ld_u("__exp10l_finite", "GLIBC_2.15", dom_gen, 3);
    test_ld_u("__logl_finite", "GLIBC_2.15", dom_pos, 3);
    test_ld_u("__log2l_finite", "GLIBC_2.15", dom_pos, 3);
    test_ld_u("__log10l_finite", "GLIBC_2.15", dom_pos, 3);
    test_ld_u("__sinhl_finite", "GLIBC_2.15", dom_gen, 3);
    test_ld_u("__sqrtl_finite", "GLIBC_2.15", dom_pos, 3);
    test_ld_u("__j0l_finite", "GLIBC_2.15", dom_pos_bessel, 4);
    test_ld_u("__j1l_finite", "GLIBC_2.15", dom_pos_bessel, 4);
    test_ld_u("__y0l_finite", "GLIBC_2.15", dom_pos_bessel, 4);
    test_ld_u("__y1l_finite", "GLIBC_2.15", dom_pos_bessel, 4);
    test_ld_b("__atan2l_finite", "GLIBC_2.15", dom_bin_gen, 3);
    test_ld_b("__fmodl_finite", "GLIBC_2.15", dom_bin_gen, 3);
    test_ld_b("__hypotl_finite", "GLIBC_2.15", dom_bin_gen, 3);
    test_ld_b("__powl_finite", "GLIBC_2.15", dom_bin_pow, 3);
    test_ld_b("__remainderl_finite", "GLIBC_2.15", dom_bin_gen, 3);
    test_ld_b("__scalbl_finite", "GLIBC_2.15", dom_scalb, 3);
    test_ld_in("__jnl_finite", "GLIBC_2.15", 0);
    test_ld_in("__ynl_finite", "GLIBC_2.15", 1);
    test_ld_lgamma_r("__lgammal_r_finite", "GLIBC_2.15");
    test_ld_lgamma_r("__gammal_r_finite", "GLIBC_2.15");

    /* Compat __*f128_finite (GLIBC_2.26) */
    test_f128_u("__acosf128_finite", "GLIBC_2.26", q_unit, 3);
    test_f128_u("__acoshf128_finite", "GLIBC_2.26", q_ge1, 3);
    test_f128_u("__asinf128_finite", "GLIBC_2.26", q_unit, 3);
    test_f128_u("__atanhf128_finite", "GLIBC_2.26", q_unit, 3);
    test_f128_u("__coshf128_finite", "GLIBC_2.26", q_gen, 3);
    test_f128_u("__expf128_finite", "GLIBC_2.26", q_gen, 3);
    test_f128_u("__exp2f128_finite", "GLIBC_2.26", q_gen, 3);
    test_f128_u("__exp10f128_finite", "GLIBC_2.26", q_gen, 3);
    test_f128_u("__logf128_finite", "GLIBC_2.26", q_pos, 3);
    test_f128_u("__log2f128_finite", "GLIBC_2.26", q_pos, 3);
    test_f128_u("__log10f128_finite", "GLIBC_2.26", q_pos, 3);
    test_f128_u("__sinhf128_finite", "GLIBC_2.26", q_gen, 3);
    test_f128_u("__sqrtf128_finite", "GLIBC_2.26", q_pos, 3);
    test_f128_u("__j0f128_finite", "GLIBC_2.26", q_bessel, 5);
    test_f128_u("__j1f128_finite", "GLIBC_2.26", q_bessel, 5);
    test_f128_u("__y0f128_finite", "GLIBC_2.26", q_bessel_y, 4);
    test_f128_u("__y1f128_finite", "GLIBC_2.26", q_bessel_y, 4);
    test_f128_b("__atan2f128_finite", "GLIBC_2.26", q_bin, 3);
    test_f128_b("__fmodf128_finite", "GLIBC_2.26", q_bin, 3);
    test_f128_b("__hypotf128_finite", "GLIBC_2.26", q_bin, 3);
    test_f128_b("__powf128_finite", "GLIBC_2.26", q_pow, 3);
    test_f128_b("__remainderf128_finite", "GLIBC_2.26", q_bin, 3);
    test_f128_in("__jnf128_finite", "GLIBC_2.26", 0);
    test_f128_in("__ynf128_finite", "GLIBC_2.26", 1);
    test_f128_lgamma_r("__lgammaf128_r_finite", "GLIBC_2.26");
    test_f128_lgamma_r("__gammaf128_r_finite", "GLIBC_2.26");

    /* Compat __gamma_r_finite / __gammaf_r_finite */
    {
        void *p = resolve_sym("__gamma_r_finite", "GLIBC_2.15");
        printf("SYM __gamma_r_finite %s", prov_of(p));
        if (p) {
            f64_lgamma_r_fn fn = (f64_lgamma_r_fn)p;
            const double xs[4] = {0.5, 5.25, -0.5, -1.5};
            for (int i = 0; i < 4; i++) {
                int sg = 77;
                double r = fn(xs[i], &sg);
                printf(" |"); print_f64(r); printf(",%d", sg);
            }
        }
        putchar('\n');
    }
    {
        void *p = resolve_sym("__gammaf_r_finite", "GLIBC_2.15");
        printf("SYM __gammaf_r_finite %s", prov_of(p));
        if (p) {
            f32_lgamma_r_fn fn = (f32_lgamma_r_fn)p;
            const float xs[4] = {0.5f, 5.25f, -0.5f, -1.5f};
            for (int i = 0; i < 4; i++) {
                int sg = 77;
                float r = fn(xs[i], &sg);
                printf(" |"); print_f32(r); printf(",%d", sg);
            }
        }
        putchar('\n');
    }

    /* 7. Pure-native non-FILE* stdio formatters */
    test_stdio_formatters();

    /* 8. __strto*_nan exact payload + endptr (GLIBC_PRIVATE) */
    {
        typedef double (*strtod_nan_fn)(const char *, char **, char);
        typedef float (*strtof_nan_fn)(const char *, char **, char);
        typedef long double (*strtold_nan_fn)(const char *, char **, char);
        typedef _Float128 (*strtof128_nan_fn)(const char *, char **, char);
        const char *ncases[6] = {"", "0x1234)x", "42)", "077)", "abc)", "0x1ffffffffffffffff)"};
        void *pd = resolve_sym("__strtod_nan", "GLIBC_PRIVATE");
        printf("SYM __strtod_nan %s", prov_of(pd));
        if (pd) {
            strtod_nan_fn fn = (strtod_nan_fn)pd;
            for (int i = 0; i < 6; i++) {
                char *ep = NULL;
                double v = fn(ncases[i], &ep, ')');
                uint64_t b = 0; memcpy(&b, &v, 8);
                printf(" |hex:%016llx,%td", (unsigned long long)b, ep ? (ep - ncases[i]) : -99);
            }
        }
        putchar('\n');
        void *pf = resolve_sym("__strtof_nan", "GLIBC_PRIVATE");
        printf("SYM __strtof_nan %s", prov_of(pf));
        if (pf) {
            strtof_nan_fn fn = (strtof_nan_fn)pf;
            for (int i = 0; i < 6; i++) {
                char *ep = NULL;
                float v = fn(ncases[i], &ep, ')');
                uint32_t b = 0; memcpy(&b, &v, 4);
                printf(" |hex:%08x,%td", b, ep ? (ep - ncases[i]) : -99);
            }
        }
        putchar('\n');
        void *pld = resolve_sym("__strtold_nan", "GLIBC_PRIVATE");
        printf("SYM __strtold_nan %s", prov_of(pld));
        if (pld) {
            strtold_nan_fn fn = (strtold_nan_fn)pld;
            for (int i = 0; i < 6; i++) {
                char *ep = NULL;
                long double v = fn(ncases[i], &ep, ')');
                uint64_t lo = 0; uint16_t hi = 0;
                memcpy(&lo, &v, 8); memcpy(&hi, ((const unsigned char *)&v) + 8, 2);
                printf(" |hex:%04x:%016llx,%td", (unsigned)hi, (unsigned long long)lo, ep ? (ep - ncases[i]) : -99);
            }
        }
        putchar('\n');
        void *pq = resolve_sym("__strtof128_nan", "GLIBC_PRIVATE");
        printf("SYM __strtof128_nan %s", prov_of(pq));
        if (pq) {
            strtof128_nan_fn fn = (strtof128_nan_fn)pq;
            for (int i = 0; i < 6; i++) {
                char *ep = NULL;
                _Float128 v = fn(ncases[i], &ep, ')');
                unsigned __int128 b = 0; memcpy(&b, &v, 16);
                printf(" |hex:%016llx%016llx,%td",
                       (unsigned long long)(b >> 64), (unsigned long long)b,
                       ep ? (ep - ncases[i]) : -99);
            }
        }
        putchar('\n');
    }

    /* 9. Pure-native WrapsHostLibc burn-down (strtof64x*, pthread_cond_*wait, ns_sprintrr*, syscalls) */
    {
        typedef _Float64x (*strtof64x_fn)(const char *, char **);
        typedef _Float64x (*strtof64x_l_fn)(const char *, char **, locale_t);
        const char *scases[4] = {"3.1415926535897932384626", "-0x1.8p+4z", "inf", "0.0"};
        void *p = resolve_sym("strtof64x", NULL);
        printf("SYM strtof64x %s", prov_of(p));
        if (p) {
            strtof64x_fn fn = (strtof64x_fn)p;
            for (int i = 0; i < 4; i++) {
                char *ep = NULL;
                _Float64x v = fn(scases[i], &ep);
                printf(" |"); print_f64x(v); printf(",%td", ep ? (ep - scases[i]) : -99);
            }
        }
        putchar('\n');
        void *pl = resolve_sym("strtof64x_l", NULL);
        printf("SYM strtof64x_l %s", prov_of(pl));
        if (pl) {
            strtof64x_l_fn fn = (strtof64x_l_fn)pl;
            locale_t cloc = newlocale(LC_ALL_MASK, "C", (locale_t)0);
            for (int i = 0; i < 4; i++) {
                char *ep = NULL;
                _Float64x v = fn(scases[i], &ep, cloc);
                printf(" |"); print_f64x(v); printf(",%td", ep ? (ep - scases[i]) : -99);
            }
            if (cloc) freelocale(cloc);
        }
        putchar('\n');
    }
    {
        typedef int (*cond_wait_fn)(pthread_cond_t *, pthread_mutex_t *);
        typedef int (*cond_timedwait_fn)(pthread_cond_t *, pthread_mutex_t *, const struct timespec *);
        typedef int (*cond_clockwait_fn)(pthread_cond_t *, pthread_mutex_t *, clockid_t, const struct timespec *);
        struct cond_arg {
            pthread_mutex_t mtx;
            pthread_cond_t cnd;
            int ready;
        };
        struct cond_arg arg = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0 };
        void *pw = resolve_sym("pthread_cond_wait", NULL);
        void *ptw = resolve_sym("pthread_cond_timedwait", NULL);
        void *pcw = resolve_sym("pthread_cond_clockwait", NULL);
        /* Test timedwait & clockwait immediate ETIMEDOUT + EINVAL on bad nsec */
        printf("SYM pthread_cond_timedwait %s", prov_of(ptw));
        if (ptw) {
            cond_timedwait_fn fn = (cond_timedwait_fn)ptw;
            struct timespec past = { 1, 0 };
            struct timespec bad = { 1, 1000000000L };
            pthread_mutex_lock(&arg.mtx);
            int r1 = fn(&arg.cnd, &arg.mtx, &past);
            int r2 = fn(&arg.cnd, &arg.mtx, &bad);
            pthread_mutex_unlock(&arg.mtx);
            printf(" |%d |%d", r1, r2);
        }
        putchar('\n');
        printf("SYM pthread_cond_clockwait %s", prov_of(pcw));
        if (pcw) {
            cond_clockwait_fn fn = (cond_clockwait_fn)pcw;
            struct timespec past = { 1, 0 };
            struct timespec bad = { 1, -5 };
            pthread_mutex_lock(&arg.mtx);
            int r1 = fn(&arg.cnd, &arg.mtx, CLOCK_MONOTONIC, &past);
            int r2 = fn(&arg.cnd, &arg.mtx, CLOCK_REALTIME, &bad);
            pthread_mutex_unlock(&arg.mtx);
            printf(" |%d |%d", r1, r2);
        }
        putchar('\n');
        /* Test pthread_cond_wait with a real signaling thread */
        printf("SYM pthread_cond_wait %s", prov_of(pw));
        if (pw) {
            cond_wait_fn fn = (cond_wait_fn)pw;
            struct cond_wait_ctx ctx = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0 };
            pthread_t th;
            pthread_mutex_lock(&ctx.mtx);
            int cr = pthread_create(&th, NULL, cond_signaler_thread, &ctx);
            int wr = 0;
            while (cr == 0 && !ctx.ready) {
                wr = fn(&ctx.cnd, &ctx.mtx);
                if (wr != 0) break;
            }
            int saw = ctx.ready;
            pthread_mutex_unlock(&ctx.mtx);
            if (cr == 0) pthread_join(th, NULL);
            pthread_cond_destroy(&ctx.cnd);
            pthread_mutex_destroy(&ctx.mtx);
            printf(" |%d,%d,%d", cr, wr, saw);
        }
        putchar('\n');
        pthread_cond_destroy(&arg.cnd);
        pthread_mutex_destroy(&arg.mtx);
    }
    /* Pure-native DNS RR formatting (ns_sprintrr / ns_sprintrrf) */
    {
        typedef int (*ns_sprintrrf_fn)(const unsigned char *, size_t, const char *,
                                       ns_class, ns_type, unsigned long,
                                       const unsigned char *, size_t,
                                       const char *, const char *, char *, size_t);
        typedef int (*ns_sprintrr_fn)(const ns_msg *, const ns_rr *,
                                      const char *, const char *, char *, size_t);
        const unsigned char rdata[4] = {192, 0, 2, 1};
        void *pf = resolve_sym("ns_sprintrrf", NULL);
        printf("SYM ns_sprintrrf %s", prov_of(pf));
        if (pf) {
            ns_sprintrrf_fn fn = (ns_sprintrrf_fn)pf;
            char out[256];
            memset(out, 0, sizeof(out));
            int n = fn(NULL, 0, "example.com", ns_c_in, ns_t_a, 60, rdata, 4, NULL, NULL, out, sizeof(out));
            printf(" |%d:%s", n, n > 0 ? out : "ERR");
        }
        putchar('\n');
        void *ps = resolve_sym("ns_sprintrr", NULL);
        printf("SYM ns_sprintrr %s", prov_of(ps));
        if (ps) {
            ns_sprintrr_fn fn = (ns_sprintrr_fn)ps;
            /* Minimal valid 1-answer DNS packet for example.com A 192.0.2.1 */
            const unsigned char pkt[] = {
                0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                7, 'e','x','a','m','p','l','e', 3, 'c','o','m', 0,
                0x00, 0x01, 0x00, 0x01,
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c,
                0x00, 0x04, 192, 0, 2, 1
            };
            ns_msg handle;
            ns_rr rr;
            char out[256];
            memset(out, 0, sizeof(out));
            if (ns_initparse(pkt, sizeof(pkt), &handle) == 0 &&
                ns_parserr(&handle, ns_s_an, 0, &rr) == 0) {
                int n = fn(&handle, &rr, NULL, NULL, out, sizeof(out));
                printf(" |%d:%s", n, n > 0 ? out : "ERR");
            } else {
                printf(" |PARSE_ERR");
            }
        }
        putchar('\n');
    }
    /* Safe non-root Linux syscall / ENOSYS surfaces in glibc_internal_abi */
    {
        typedef int (*chflags_fn)(const char *, unsigned long);
        typedef int (*fchflags_fn)(int, unsigned long);
        typedef int (*gtty_fn)(int, void *);
        typedef int (*stty_fn)(int, const void *);
        typedef int (*revoke_fn)(const char *);
        typedef int (*setlogin_fn)(const char *);
        typedef int (*sprofil_fn)(void *, int, struct timeval *, unsigned int);
        typedef int (*lchmod_fn)(const char *, mode_t);
        typedef int (*ioperm_fn)(unsigned long, unsigned long, int);
        typedef int (*iopl_fn)(int);
        typedef int (*klogctl_fn)(int, char *, int);
        typedef int (*modify_ldt_fn)(int, void *, unsigned long);
        typedef int (*settimeofday_fn)(const struct timeval *, const struct timezone *);
        typedef int (*init_module_fn)(void *, unsigned long, const char *);
        typedef int (*delete_module_fn)(const char *, unsigned int);
        typedef int (*vhangup_fn)(void);
        void *p;
        p = resolve_sym("chflags", NULL);
        printf("SYM chflags %s", prov_of(p));
        if (p) { errno = 0; int r = ((chflags_fn)p)("/nonexistent_fl_chflags", 0); printf(" |%d,%d", r, errno); }
        putchar('\n');
        p = resolve_sym("fchflags", NULL);
        printf("SYM fchflags %s", prov_of(p));
        if (p) { errno = 0; int r = ((fchflags_fn)p)(-1, 0); printf(" |%d,%d", r, errno); }
        putchar('\n');
        p = resolve_sym("gtty", NULL);
        printf("SYM gtty %s", prov_of(p));
        if (p) { errno = 0; char buf[64]; int r = ((gtty_fn)p)(-1, buf); printf(" |%d,%d", r, errno); }
        putchar('\n');
        p = resolve_sym("stty", NULL);
        printf("SYM stty %s", prov_of(p));
        if (p) { errno = 0; char buf[64] = {0}; int r = ((stty_fn)p)(-1, buf); printf(" |%d,%d", r, errno); }
        putchar('\n');
        p = resolve_sym("revoke", NULL);
        printf("SYM revoke %s", prov_of(p));
        if (p) { errno = 0; int r = ((revoke_fn)p)("/nonexistent_fl_revoke"); printf(" |%d,%d", r, errno); }
        putchar('\n');
        p = resolve_sym("setlogin", NULL);
        printf("SYM setlogin %s", prov_of(p));
        if (p) { errno = 0; int r = ((setlogin_fn)p)("fltest"); printf(" |%d,%d", r, errno); }
        putchar('\n');
        p = resolve_sym("sprofil", NULL);
        printf("SYM sprofil %s", prov_of(p));
        if (p) { errno = 0; int r = ((sprofil_fn)p)(NULL, 0, NULL, 0); printf(" |%d,%d", r, errno); }
        putchar('\n');
        p = resolve_sym("lchmod", NULL);
        printf("SYM lchmod %s", prov_of(p));
        if (p) { errno = 0; int r = ((lchmod_fn)p)("/nonexistent_fl_lchmod", 0644); printf(" |%d,%d", r, errno); }
        putchar('\n');
        int non_root = (geteuid() != 0);
        p = resolve_sym("ioperm", NULL);
        printf("SYM ioperm %s", prov_of(p));
        if (p && non_root) { errno = 0; int r = ((ioperm_fn)p)(0x378, 1, 1); printf(" |%d,%d", r, errno); }
        putchar('\n');
        p = resolve_sym("iopl", NULL);
        printf("SYM iopl %s", prov_of(p));
        if (p && non_root) { errno = 0; int r = ((iopl_fn)p)(3); printf(" |%d,%d", r, errno); }
        putchar('\n');
        p = resolve_sym("klogctl", NULL);
        printf("SYM klogctl %s", prov_of(p));
        if (p && non_root) { errno = 0; int r = ((klogctl_fn)p)(10, NULL, 0); printf(" |%d,%d", r, errno); }
        putchar('\n');
        p = resolve_sym("modify_ldt", NULL);
        printf("SYM modify_ldt %s", prov_of(p));
        if (p) { errno = 0; int r = ((modify_ldt_fn)p)(-1, NULL, 0); printf(" |%d,%d", r, errno); }
        putchar('\n');
        p = resolve_sym("settimeofday", NULL);
        printf("SYM settimeofday %s", prov_of(p));
        if (p) {
            /* tv_usec >= 1_000_000 is unconditionally EINVAL even if run as root. */
            struct timeval tv = { 0, 2000000 };
            errno = 0;
            int r = ((settimeofday_fn)p)(&tv, NULL);
            printf(" |%d,%d", r, errno);
        }
        putchar('\n');
        p = resolve_sym("init_module", NULL);
        printf("SYM init_module %s", prov_of(p));
        if (p && non_root) { errno = 0; int r = ((init_module_fn)p)(NULL, 0, ""); printf(" |%d,%d", r, errno); }
        putchar('\n');
        p = resolve_sym("delete_module", NULL);
        printf("SYM delete_module %s", prov_of(p));
        if (p && non_root) { errno = 0; int r = ((delete_module_fn)p)("nonexistent_fl_mod_xyz", 0); printf(" |%d,%d", r, errno); }
        putchar('\n');
        p = resolve_sym("vhangup", NULL);
        printf("SYM vhangup %s", prov_of(p));
        if (p && non_root) { errno = 0; int r = ((vhangup_fn)p)(); printf(" |%d,%d", r, errno); }
        putchar('\n');
    }
    return 0;
}
