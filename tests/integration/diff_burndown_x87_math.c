#define _GNU_SOURCE
#include <complex.h>
#include <dlfcn.h>
#include <errno.h>
#include <fenv.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static void *resolve_sym(const char *sym, const char *host_alias, const char **prov_out) {
    void *p = dlsym(RTLD_DEFAULT, sym);
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.2.5");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.27");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.35");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.39");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.40");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.41");
    if (!p) p = dlvsym(RTLD_DEFAULT, sym, "GLIBC_2.42");
    if (p) {
        *prov_out = prov_of(p);
        return p;
    }
    if (!is_candidate_run() && host_alias) {
        void *hp = dlsym(RTLD_DEFAULT, host_alias);
        if (hp) {
            static char ab[128];
            snprintf(ab, sizeof(ab), "HOST_ALIAS:%s", host_alias);
            *prov_out = ab;
            return hp;
        }
    }
    *prov_out = "MISSING";
    return NULL;
}

static void print_ld(long double v) {
    uint64_t sig = 0;
    uint16_t ex = 0;
    memcpy(&sig, &v, 8);
    memcpy(&ex, ((const unsigned char *)&v) + 8, 2);
    printf("ld:%04x:%016llx", (unsigned)ex, (unsigned long long)sig);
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
typedef long double (*ld_t_fn)(long double, long double, long double);
typedef long double (*ld_ip_fn)(long double, int *);
typedef long double (*ld_ldp_fn)(long double, long double *);
typedef int (*ld_to_i_fn)(long double);
typedef long (*ld_to_l_fn)(long double);
typedef long long (*ld_to_ll_fn)(long double);
typedef int (*ld2_to_i_fn)(long double, long double);
typedef float (*ld2_to_f32_fn)(long double, long double);
typedef double (*ld2_to_f64_fn)(long double, long double);
typedef float (*ld3_to_f32_fn)(long double, long double, long double);
typedef double (*ld3_to_f64_fn)(long double, long double, long double);
typedef intmax_t (*fromfp_fn)(long double, int, unsigned int);
typedef uintmax_t (*ufromfp_fn)(long double, int, unsigned int);
typedef long double (*nanl_fn)(const char *);
typedef long double (*getpl_fn)(const long double *);
typedef int (*setpl_fn)(long double *, long double);
typedef int (*tot_fn)(const long double *, const long double *);
typedef int (*canon_fn)(long double *, const long double *);
typedef long double (*cld_to_ld_fn)(long double _Complex);
typedef long double _Complex (*cld_u_fn)(long double _Complex);

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *prov = NULL;

    /* 1. Unary long double / _Float64x -> long double */
    {
        static const struct { const char *name; const char *alias; long double x0; long double x1; long double x2; } U[] = {
            {"asinhl", NULL, 0.0L, 0.5L, -1.75L},
            {"asinhf64x", "asinhl", 0.0L, 0.5L, -1.75L},
            {"atanl", NULL, 0.0L, 0.5L, -1.5L},
            {"atanf64x", "atanl", 0.0L, 0.5L, -1.5L},
            {"atanpil", NULL, 0.0L, 1.0L, -1.0L},
            {"atanpif64x", "atanpil", 0.0L, 1.0L, -1.0L},
            {"cbrtl", NULL, 0.0L, 8.0L, -27.0L},
            {"cbrtf64x", "cbrtl", 0.0L, 8.0L, -27.0L},
            {"ceill", NULL, -1.25L, 0.0L, 2.75L},
            {"ceilf64x", "ceill", -1.25L, 0.0L, 2.75L},
            {"cosl", NULL, 0.0L, 0.5L, -1.25L},
            {"cosf64x", "cosl", 0.0L, 0.5L, -1.25L},
            {"cospil", NULL, 0.0L, 0.5L, 1.0L},
            {"cospif64x", "cospil", 0.0L, 0.5L, 1.0L},
            {"erfl", NULL, 0.0L, 0.5L, -1.25L},
            {"erff64x", "erfl", 0.0L, 0.5L, -1.25L},
            {"erfcl", NULL, 0.0L, 0.5L, 1.5L},
            {"erfcf64x", "erfcl", 0.0L, 0.5L, 1.5L},
            {"fabsl", NULL, -3.5L, -0.0L, 4.25L},
            {"fabsf64x", "fabsl", -3.5L, -0.0L, 4.25L},
            {"floorl", NULL, -1.25L, 0.0L, 2.75L},
            {"floorf64x", "floorl", -1.25L, 0.0L, 2.75L},
            {"nearbyintl", NULL, -2.5L, 1.5L, 2.25L},
            {"nearbyintf64x", "nearbyintl", -2.5L, 1.5L, 2.25L},
            {"rintl", NULL, -2.5L, 1.5L, 2.25L},
            {"rintf64x", "rintl", -2.5L, 1.5L, 2.25L},
            {"roundl", NULL, -2.5L, 1.5L, 2.25L},
            {"roundf64x", "roundl", -2.5L, 1.5L, 2.25L},
            {"roundevenl", NULL, -2.5L, 1.5L, 2.5L},
            {"roundevenf64x", "roundevenl", -2.5L, 1.5L, 2.5L},
            {"sinl", NULL, 0.0L, 0.5L, -1.25L},
            {"sinf64x", "sinl", 0.0L, 0.5L, -1.25L},
            {"sinpil", NULL, 0.0L, 0.5L, 1.0L},
            {"sinpif64x", "sinpil", 0.0L, 0.5L, 1.0L},
            {"tanl", NULL, 0.0L, 0.5L, -0.75L},
            {"tanf64x", "tanl", 0.0L, 0.5L, -0.75L},
            {"tanhl", NULL, 0.0L, 0.5L, -1.25L},
            {"tanhf64x", "tanhl", 0.0L, 0.5L, -1.25L},
            {"tanpil", NULL, 0.0L, 0.25L, -0.25L},
            {"tanpif64x", "tanpil", 0.0L, 0.25L, -0.25L},
            {"truncl", NULL, -1.75L, 0.0L, 2.75L},
            {"truncf64x", "truncl", -1.75L, 0.0L, 2.75L},
            {"nextupl", NULL, 0.0L, 1.0L, -1.0L},
            {"nextupf64x", "nextupl", 0.0L, 1.0L, -1.0L},
            {"nextdownl", NULL, 0.0L, 1.0L, -1.0L},
            {"nextdownf64x", "nextdownl", 0.0L, 1.0L, -1.0L},
            {"significandl", NULL, 1.0L, 3.0L, -12.5L},
        };
        for (size_t i = 0; i < sizeof(U) / sizeof(U[0]); i++) {
            ld_u_fn fn = (ld_u_fn)resolve_sym(U[i].name, U[i].alias, &prov);
            printf("SYM %s %s", U[i].name, prov);
            if (fn) {
                printf(" |"); print_ld(fn(U[i].x0));
                printf(" |"); print_ld(fn(U[i].x1));
                printf(" |"); print_ld(fn(U[i].x2));
            }
            putchar('\n');
        }
    }

    /* 2. Binary long double / _Float64x -> long double */
    {
        static const struct { const char *name; const char *alias; long double a0, b0, a1, b1; } B[] = {
            {"atan2l", NULL, 1.0L, 1.0L, -1.5L, 2.0L},
            {"atan2f64x", "atan2l", 1.0L, 1.0L, -1.5L, 2.0L},
            {"atan2pil", NULL, 1.0L, 1.0L, 0.0L, -1.0L},
            {"atan2pif64x", "atan2pil", 1.0L, 1.0L, 0.0L, -1.0L},
            {"copysignl", NULL, 3.5L, -1.0L, -2.25L, 1.0L},
            {"copysignf64x", "copysignl", 3.5L, -1.0L, -2.25L, 1.0L},
            {"fdiml", NULL, 5.5L, 2.0L, 1.0L, 4.0L},
            {"fdimf64x", "fdiml", 5.5L, 2.0L, 1.0L, 4.0L},
            {"fmaxl", NULL, -1.5L, 2.5L, 3.0L, -4.0L},
            {"fmaxf64x", "fmaxl", -1.5L, 2.5L, 3.0L, -4.0L},
            {"fminl", NULL, -1.5L, 2.5L, 3.0L, -4.0L},
            {"fminf64x", "fminl", -1.5L, 2.5L, 3.0L, -4.0L},
            {"fmaximuml", NULL, -0.0L, 0.0L, -1.5L, 2.5L},
            {"fmaximumf64x", "fmaximuml", -0.0L, 0.0L, -1.5L, 2.5L},
            {"fmaximum_numl", NULL, -0.0L, 0.0L, -1.5L, 2.5L},
            {"fmaximum_numf64x", "fmaximum_numl", -0.0L, 0.0L, -1.5L, 2.5L},
            {"fmaximum_magl", NULL, -5.0L, 2.0L, 1.5L, -1.0L},
            {"fmaximum_magf64x", "fmaximum_magl", -5.0L, 2.0L, 1.5L, -1.0L},
            {"fmaximum_mag_numl", NULL, -5.0L, 2.0L, 1.5L, -1.0L},
            {"fmaximum_mag_numf64x", "fmaximum_mag_numl", -5.0L, 2.0L, 1.5L, -1.0L},
            {"fminimuml", NULL, -0.0L, 0.0L, -1.5L, 2.5L},
            {"fminimumf64x", "fminimuml", -0.0L, 0.0L, -1.5L, 2.5L},
            {"fminimum_numl", NULL, -0.0L, 0.0L, -1.5L, 2.5L},
            {"fminimum_numf64x", "fminimum_numl", -0.0L, 0.0L, -1.5L, 2.5L},
            {"fminimum_magl", NULL, -5.0L, 2.0L, 1.5L, -1.0L},
            {"fminimum_magf64x", "fminimum_magl", -5.0L, 2.0L, 1.5L, -1.0L},
            {"fminimum_mag_numl", NULL, -5.0L, 2.0L, 1.5L, -1.0L},
            {"fminimum_mag_numf64x", "fminimum_mag_numl", -5.0L, 2.0L, 1.5L, -1.0L},
            {"fmaxmagl", NULL, -5.0L, 2.0L, 1.5L, -1.0L},
            {"fmaxmagf64x", "fmaxmagl", -5.0L, 2.0L, 1.5L, -1.0L},
            {"fminmagl", NULL, -5.0L, 2.0L, 1.5L, -1.0L},
            {"fminmagf64x", "fminmagl", -5.0L, 2.0L, 1.5L, -1.0L},
            {"nextafterl", NULL, 1.0L, 2.0L, 1.0L, 0.0L},
            {"nextafterf64x", "nextafterl", 1.0L, 2.0L, 1.0L, 0.0L},
        };
        for (size_t i = 0; i < sizeof(B) / sizeof(B[0]); i++) {
            ld_b_fn fn = (ld_b_fn)resolve_sym(B[i].name, B[i].alias, &prov);
            printf("SYM %s %s", B[i].name, prov);
            if (fn) {
                printf(" |"); print_ld(fn(B[i].a0, B[i].b0));
                printf(" |"); print_ld(fn(B[i].a1, B[i].b1));
            }
            putchar('\n');
        }
    }

    /* 3. Ternary fmal / fmaf64x */
    {
        const char *T[2][2] = {{"fmal", NULL}, {"fmaf64x", "fmal"}};
        for (int i = 0; i < 2; i++) {
            ld_t_fn fn = (ld_t_fn)resolve_sym(T[i][0], T[i][1], &prov);
            printf("SYM %s %s", T[i][0], prov);
            if (fn) {
                printf(" |"); print_ld(fn(1.5L, 2.25L, -0.5L));
                printf(" |"); print_ld(fn(-3.0L, 4.5L, 1.25L));
            }
            putchar('\n');
        }
    }

    /* 4. frexpl/frexpf64x, modfl/modff64x */
    {
        const char *FR[2][2] = {{"frexpl", NULL}, {"frexpf64x", "frexpl"}};
        for (int i = 0; i < 2; i++) {
            ld_ip_fn fn = (ld_ip_fn)resolve_sym(FR[i][0], FR[i][1], &prov);
            printf("SYM %s %s", FR[i][0], prov);
            if (fn) {
                int e1 = 0, e2 = 0;
                long double m1 = fn(12.0L, &e1), m2 = fn(-0.375L, &e2);
                printf(" |"); print_ld(m1); printf(",e=%d", e1);
                printf(" |"); print_ld(m2); printf(",e=%d", e2);
            }
            putchar('\n');
        }
        const char *MD[2][2] = {{"modfl", NULL}, {"modff64x", "modfl"}};
        for (int i = 0; i < 2; i++) {
            ld_ldp_fn fn = (ld_ldp_fn)resolve_sym(MD[i][0], MD[i][1], &prov);
            printf("SYM %s %s", MD[i][0], prov);
            if (fn) {
                long double ip1 = 0.0L, ip2 = 0.0L;
                long double f1 = fn(3.75L, &ip1), f2 = fn(-2.25L, &ip2);
                printf(" |"); print_ld(f1); putchar(','); print_ld(ip1);
                printf(" |"); print_ld(f2); putchar(','); print_ld(ip2);
            }
            putchar('\n');
        }
    }

    /* 5. long double -> int / long / long long + classification */
    {
        const char *TI[2][2] = {{"ilogbl", NULL}, {"ilogbf64x", "ilogbl"}};
        for (int i = 0; i < 2; i++) {
            ld_to_i_fn fn = (ld_to_i_fn)resolve_sym(TI[i][0], TI[i][1], &prov);
            printf("SYM %s %s", TI[i][0], prov);
            if (fn) printf(" |%d |%d", fn(8.0L), fn(0.25L));
            putchar('\n');
        }
        const char *TL[6][2] = {
            {"llogbl", NULL}, {"llogbf64x", "llogbl"},
            {"lrintl", NULL}, {"lrintf64x", "lrintl"},
            {"lroundl", NULL}, {"lroundf64x", "lroundl"},
        };
        for (int i = 0; i < 6; i++) {
            ld_to_l_fn fn = (ld_to_l_fn)resolve_sym(TL[i][0], TL[i][1], &prov);
            printf("SYM %s %s", TL[i][0], prov);
            if (fn) printf(" |%ld |%ld", fn(8.0L), fn(-3.25L));
            putchar('\n');
        }
        const char *TLL[4][2] = {
            {"llrintl", NULL}, {"llrintf64x", "llrintl"},
            {"llroundl", NULL}, {"llroundf64x", "llroundl"},
        };
        for (int i = 0; i < 4; i++) {
            ld_to_ll_fn fn = (ld_to_ll_fn)resolve_sym(TLL[i][0], TLL[i][1], &prov);
            printf("SYM %s %s", TLL[i][0], prov);
            if (fn) printf(" |%lld |%lld", fn(8.0L), fn(-3.25L));
            putchar('\n');
        }
        ld_to_i_fn f_fpc = (ld_to_i_fn)resolve_sym("__fpclassifyl", NULL, &prov);
        printf("SYM __fpclassifyl %s", prov);
        if (f_fpc) printf(" |%d,%d,%d", f_fpc(0.0L), f_fpc(1.5L), f_fpc(INFINITY));
        putchar('\n');
        ld_to_i_fn f_isig = (ld_to_i_fn)resolve_sym("__issignalingl", NULL, &prov);
        printf("SYM __issignalingl %s", prov);
        if (f_isig) printf(" |%d,%d", f_isig(1.5L), f_isig(NAN));
        putchar('\n');
        ld2_to_i_fn f_ieq = (ld2_to_i_fn)resolve_sym("__iseqsigl", NULL, &prov);
        printf("SYM __iseqsigl %s", prov);
        if (f_ieq) printf(" |%d,%d", f_ieq(2.5L, 2.5L), f_ieq(2.5L, 3.0L));
        putchar('\n');
    }

    /* 6. Narrowing C23 arithmetic: (long double, long double) -> float/double, ternary -> float/double */
    {
        const char *NF2[8][2] = {
            {"faddl", NULL}, {"f32addf64x", "faddl"},
            {"fsubl", NULL}, {"f32subf64x", "fsubl"},
            {"fmull", NULL}, {"f32mulf64x", "fmull"},
            {"fdivl", NULL}, {"f32divf64x", "fdivl"},
        };
        for (int i = 0; i < 8; i++) {
            ld2_to_f32_fn fn = (ld2_to_f32_fn)resolve_sym(NF2[i][0], NF2[i][1], &prov);
            printf("SYM %s %s", NF2[i][0], prov);
            if (fn) {
                printf(" |"); print_f32(fn(3.5L, 1.25L));
                printf(" |"); print_f32(fn(-7.0L, 2.0L));
            }
            putchar('\n');
        }
        const char *ND2[12][2] = {
            {"daddl", NULL}, {"f64addf64x", "daddl"}, {"f32xaddf64x", "daddl"},
            {"dsubl", NULL}, {"f64subf64x", "dsubl"}, {"f32xsubf64x", "dsubl"},
            {"dmull", NULL}, {"f64mulf64x", "dmull"}, {"f32xmulf64x", "dmull"},
            {"ddivl", NULL}, {"f64divf64x", "ddivl"}, {"f32xdivf64x", "ddivl"},
        };
        for (int i = 0; i < 12; i++) {
            ld2_to_f64_fn fn = (ld2_to_f64_fn)resolve_sym(ND2[i][0], ND2[i][1], &prov);
            printf("SYM %s %s", ND2[i][0], prov);
            if (fn) {
                printf(" |"); print_f64(fn(3.5L, 1.25L));
                printf(" |"); print_f64(fn(-7.0L, 2.0L));
            }
            putchar('\n');
        }
        const char *NF3[2][2] = {{"ffmal", NULL}, {"f32fmaf64x", "ffmal"}};
        for (int i = 0; i < 2; i++) {
            ld3_to_f32_fn fn = (ld3_to_f32_fn)resolve_sym(NF3[i][0], NF3[i][1], &prov);
            printf("SYM %s %s", NF3[i][0], prov);
            if (fn) { printf(" |"); print_f32(fn(1.5L, 2.25L, 0.5L)); }
            putchar('\n');
        }
        const char *ND3[3][2] = {{"dfmal", NULL}, {"f64fmaf64x", "dfmal"}, {"f32xfmaf64x", "dfmal"}};
        for (int i = 0; i < 3; i++) {
            ld3_to_f64_fn fn = (ld3_to_f64_fn)resolve_sym(ND3[i][0], ND3[i][1], &prov);
            printf("SYM %s %s", ND3[i][0], prov);
            if (fn) { printf(" |"); print_f64(fn(1.5L, 2.25L, 0.5L)); }
            putchar('\n');
        }
    }

    /* 7. C23 fromfp* / ufromfp* */
    {
        const char *FP[4][2] = {
            {"fromfpl", NULL}, {"fromfpf64x", "fromfpl"},
            {"fromfpxl", NULL}, {"fromfpxf64x", "fromfpxl"},
        };
        for (int i = 0; i < 4; i++) {
            fromfp_fn fn = (fromfp_fn)resolve_sym(FP[i][0], FP[i][1], &prov);
            printf("SYM %s %s", FP[i][0], prov);
            if (fn) printf(" |%lld |%lld", (long long)fn(42.0L, FP_INT_TOWARDZERO, 16), (long long)fn(-17.0L, FP_INT_TOWARDZERO, 16));
            putchar('\n');
        }
        const char *UFP[4][2] = {
            {"ufromfpl", NULL}, {"ufromfpf64x", "ufromfpl"},
            {"ufromfpxl", NULL}, {"ufromfpxf64x", "ufromfpxl"},
        };
        for (int i = 0; i < 4; i++) {
            ufromfp_fn fn = (ufromfp_fn)resolve_sym(UFP[i][0], UFP[i][1], &prov);
            printf("SYM %s %s", UFP[i][0], prov);
            if (fn) printf(" |%llu |%llu", (unsigned long long)fn(42.0L, FP_INT_TOWARDZERO, 16), (unsigned long long)fn(0.0L, FP_INT_TOWARDZERO, 16));
            putchar('\n');
        }
    }

    /* 8. nanl, getpayload, setpayload*, totalorder*, canonicalize* */
    {
        const char *NN[2][2] = {{"nanl", NULL}, {"nanf64x", "nanl"}};
        for (int i = 0; i < 2; i++) {
            nanl_fn fn = (nanl_fn)resolve_sym(NN[i][0], NN[i][1], &prov);
            printf("SYM %s %s", NN[i][0], prov);
            if (fn) { long double r = fn("123"); printf(" |isnan=%d", isnan(r) != 0); }
            putchar('\n');
        }
        const char *SP[4][2] = {
            {"setpayloadl", NULL}, {"setpayloadf64x", "setpayloadl"},
            {"setpayloadsigl", NULL}, {"setpayloadsigf64x", "setpayloadsigl"},
        };
        long double qnan_v = 0.0L;
        for (int i = 0; i < 4; i++) {
            setpl_fn fn = (setpl_fn)resolve_sym(SP[i][0], SP[i][1], &prov);
            printf("SYM %s %s", SP[i][0], prov);
            if (fn) {
                long double out = 0.0L;
                int r1 = fn(&out, 42.0L);
                int r2 = fn(&out, -1.0L);
                if (i == 0) { long double t = 0.0L; fn(&t, 42.0L); qnan_v = t; }
                printf(" |r1=%d,r2=%d", r1, r2);
            }
            putchar('\n');
        }
        const char *GP[2][2] = {{"getpayloadl", NULL}, {"getpayloadf64x", "getpayloadl"}};
        for (int i = 0; i < 2; i++) {
            getpl_fn fn = (getpl_fn)resolve_sym(GP[i][0], GP[i][1], &prov);
            printf("SYM %s %s", GP[i][0], prov);
            if (fn) {
                long double normal = 1.5L;
                printf(" |"); print_ld(fn(&qnan_v));
                printf(" |"); print_ld(fn(&normal));
            }
            putchar('\n');
        }
        const char *TO[4][2] = {
            {"totalorderl", NULL}, {"totalorderf64x", "totalorderl"},
            {"totalordermagl", NULL}, {"totalordermagf64x", "totalordermagl"},
        };
        for (int i = 0; i < 4; i++) {
            tot_fn fn = (tot_fn)resolve_sym(TO[i][0], TO[i][1], &prov);
            printf("SYM %s %s", TO[i][0], prov);
            if (fn) {
                long double a = -1.5L, b = 2.0L, nz = -0.0L, pz = 0.0L;
                printf(" |%d,%d,%d", fn(&a, &b), fn(&b, &a), fn(&nz, &pz));
            }
            putchar('\n');
        }
        const char *CN[2][2] = {{"canonicalizel", NULL}, {"canonicalizef64x", "canonicalizel"}};
        for (int i = 0; i < 2; i++) {
            canon_fn fn = (canon_fn)resolve_sym(CN[i][0], CN[i][1], &prov);
            printf("SYM %s %s", CN[i][0], prov);
            if (fn) {
                long double x = 2.5L, cx = 0.0L;
                int r = fn(&cx, &x);
                printf(" |r=%d,", r); print_ld(cx);
            }
            putchar('\n');
        }
    }

    /* 9. Complex long double / _Float64x */
    {
        long double _Complex z1 = 3.0L + 4.0Li;
        long double _Complex z2 = -1.5L + 2.25Li;
        const char *CR[6][2] = {
            {"cargl", NULL}, {"cargf64x", "cargl"},
            {"creall", NULL}, {"crealf64x", "creall"},
            {"cimagl", NULL}, {"cimagf64x", "cimagl"},
        };
        for (int i = 0; i < 6; i++) {
            cld_to_ld_fn fn = (cld_to_ld_fn)resolve_sym(CR[i][0], CR[i][1], &prov);
            printf("SYM %s %s", CR[i][0], prov);
            if (fn) {
                printf(" |"); print_ld(fn(z1));
                printf(" |"); print_ld(fn(z2));
            }
            putchar('\n');
        }
        const char *CU[5][2] = {
            {"conjl", NULL}, {"conjf64x", "conjl"},
            {"cprojl", NULL}, {"cprojf64x", "cprojl"},
            {"__clog10l", "clog10l"},
        };
        for (int i = 0; i < 5; i++) {
            cld_u_fn fn = (cld_u_fn)resolve_sym(CU[i][0], CU[i][1], &prov);
            printf("SYM %s %s", CU[i][0], prov);
            if (fn) {
                printf(" |"); print_cld(fn(z1));
                printf(" |"); print_cld(fn(z2));
            }
            putchar('\n');
        }
    }

    return 0;
}
