/* fixture_math.c — math conformance smoke fixture (bd-15n.2)
 * Exit 0 = PASS, nonzero = FAIL with diagnostics.
 */
#define _GNU_SOURCE 1
#include <dlfcn.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* With constant arguments the optimizer used to reduce this entire
 * executable to puts("...PASS..."). Check and call the same relocations. */
static double (*volatile direct_sin)(double) = sin;
static double (*volatile direct_cos)(double) = cos;
static double (*volatile direct_exp)(double) = exp;
static double (*volatile direct_log)(double) = log;
static double (*volatile direct_floor)(double) = floor;
static double (*volatile direct_ceil)(double) = ceil;
static double (*volatile direct_fmod)(double, double) = fmod;

static int check_provider(const struct stat *wanted, const char *name, void *address) {
    Dl_info info;
    struct stat actual;
    if (!dladdr(address, &info) || !info.dli_fname ||
        stat(info.dli_fname, &actual) || actual.st_dev != wanted->st_dev ||
        actual.st_ino != wanted->st_ino) {
        fprintf(stderr, "FAIL: wrong provider for %s\n", name);
        return 1;
    }
    return 0;
}

#ifdef TEST_AARCH64_MATH_EXPORTS
/* These are also weak hidden compiler_builtins functions. Exercise the
 * actual relocations, including the binary128 ABI, with exact inputs.
 * Comparing bytes avoids importing a compiler's own TFmode comparisons. */
static int check_arm_math(const struct stat *wanted) {
    _Static_assert(__LDBL_MANT_DIG__ == 113 && sizeof(long double) == 16, "binary128");
    int calls = 0;
#define CALL(name, suffix, type, params, args, expected) do { \
    extern type arm_##name##suffix params __asm__(#name #suffix); \
    type (*volatile fn) params = arm_##name##suffix; \
    if (check_provider(wanted, #name #suffix, (void *)fn)) return 1; \
    type got = fn args, want = (expected); \
    if (memcmp(&got, &want, sizeof got)) { \
        fprintf(stderr, "FAIL: %s%s\n", #name, #suffix); \
        return 1; \
    } \
    if (printf("provider %s %p\n", #name #suffix, (void *)fn) < 0) return 1; \
    ++calls; \
} while (0)
#define CHECK_TYPE(s, t) \
    CALL(ceil, s, t, (t), (1.25), 2); \
    CALL(floor, s, t, (t), (-1.25), -2); \
    CALL(fabs, s, t, (t), (-4), 4); \
    CALL(round, s, t, (t), (2.5), 3); \
    CALL(roundeven, s, t, (t), (2.5), 2); \
    CALL(rint, s, t, (t), (2.5), 2); \
    CALL(sqrt, s, t, (t), (81), 9); \
    CALL(trunc, s, t, (t), (-1.25), -1); \
    CALL(copysign, s, t, (t, t), (4, -1), -4); \
    CALL(fdim, s, t, (t, t), (5, 3), 2); \
    CALL(fmin, s, t, (t, t), (2, 3), 2); \
    CALL(fmax, s, t, (t, t), (2, 3), 3); \
    CALL(fminimum, s, t, (t, t), (2, 3), 2); \
    CALL(fmaximum, s, t, (t, t), (2, 3), 3); \
    CALL(fminimum_num, s, t, (t, t), (2, 3), 2); \
    CALL(fmaximum_num, s, t, (t, t), (2, 3), 3); \
    CALL(fmod, s, t, (t, t), (11, 3), 2); \
    CALL(fma, s, t, (t, t, t), (3, 4, 5), 17)
    CHECK_TYPE(, double);
    CHECK_TYPE(f, float);
    CHECK_TYPE(f128, long double);
    CALL(cbrt, , double, (double), (8), 2);
    CALL(cbrt, f, float, (float), (8), 2);
#undef CHECK_TYPE
#undef CALL
    printf("AArch64 math bindings checked: %d\n", calls);
    if (calls != 56) return 1;
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps) return 1;
    char line[4096];
    while (fgets(line, sizeof line, maps))
        if (fputs(line, stdout) == EOF) return 1;
    int failed = ferror(maps);
    return fclose(maps) != 0 || failed;
}
#endif

static int check_providers(void) {
    const char *path = getenv("FRANKENLIBC_TEST_LIBRARY");
#ifdef TEST_AARCH64_MATH_EXPORTS
    if (!path) return 1;
#else
    if (!path) return 0;
#endif
    struct stat wanted;
    if (stat(path, &wanted)) return 1;
    const struct { const char *name; void *address; } bindings[] = {
        {"sin", (void *)direct_sin}, {"cos", (void *)direct_cos},
        {"exp", (void *)direct_exp}, {"log", (void *)direct_log},
        {"floor", (void *)direct_floor}, {"ceil", (void *)direct_ceil},
        {"fmod", (void *)direct_fmod}
    };
    for (size_t i = 0; i < sizeof bindings / sizeof bindings[0]; ++i) {
        if (check_provider(&wanted, bindings[i].name, bindings[i].address)) return 1;
    }
#ifdef TEST_AARCH64_MATH_EXPORTS
    return check_arm_math(&wanted);
#else
    return 0;
#endif
}

static int approx(double a, double b, double tol) {
    return fabs(a - b) <= tol;
}

static int test_trig(void) {
    if (!approx(direct_sin(0.0), 0.0, 1e-12) ||
        !approx(direct_sin(1.0), 0.8414709848078965, 1e-12)) {
        fprintf(stderr, "FAIL: sin\n");
        return 1;
    }
    if (!approx(direct_cos(0.0), 1.0, 1e-12) ||
        !approx(direct_cos(1.0), 0.5403023058681398, 1e-12)) {
        fprintf(stderr, "FAIL: cos\n");
        return 1;
    }
    return 0;
}

static int test_exp_log(void) {
    double e = direct_exp(1.0);
    if (!approx(e, 2.718281828459045, 1e-12) || !approx(direct_log(e), 1.0, 1e-12)) {
        fprintf(stderr, "FAIL: log(exp(1))\n");
        return 1;
    }
    return 0;
}

static int test_rounding(void) {
    if (!approx(direct_floor(2.75), 2.0, 1e-12)) {
        fprintf(stderr, "FAIL: floor(2.75)\n");
        return 1;
    }
    if (!approx(direct_ceil(2.25), 3.0, 1e-12)) {
        fprintf(stderr, "FAIL: ceil(2.25)\n");
        return 1;
    }
    if (!approx(direct_fmod(7.0, 2.0), 1.0, 1e-12)) {
        fprintf(stderr, "FAIL: fmod(7,2)\n");
        return 1;
    }
    return 0;
}

int main(void) {
    if (check_providers()) return 2;
    int fails = 0;
    fails += test_trig();
    fails += test_exp_log();
    fails += test_rounding();

    if (fails) {
        fprintf(stderr, "fixture_math: %d FAILED\n", fails);
        return 1;
    }
    printf("fixture_math: PASS (3 tests)\n");
    return 0;
}
