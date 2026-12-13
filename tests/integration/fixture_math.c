/* fixture_math.c — math conformance smoke fixture (bd-15n.2)
 * Exit 0 = PASS, nonzero = FAIL with diagnostics.
 */
#define _GNU_SOURCE 1
#include <dlfcn.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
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

static int check_providers(void) {
    const char *path = getenv("FRANKENLIBC_TEST_LIBRARY");
    if (!path) return 0;
    struct stat wanted;
    if (stat(path, &wanted)) return 1;
    const struct { const char *name; void *address; } bindings[] = {
        {"sin", (void *)direct_sin}, {"cos", (void *)direct_cos},
        {"exp", (void *)direct_exp}, {"log", (void *)direct_log},
        {"floor", (void *)direct_floor}, {"ceil", (void *)direct_ceil},
        {"fmod", (void *)direct_fmod}
    };
    for (size_t i = 0; i < sizeof bindings / sizeof bindings[0]; ++i) {
        Dl_info info;
        struct stat actual;
        if (!dladdr(bindings[i].address, &info) || !info.dli_fname ||
            stat(info.dli_fname, &actual) || actual.st_dev != wanted.st_dev ||
            actual.st_ino != wanted.st_ino) {
            fprintf(stderr, "FAIL: wrong provider for %s\n", bindings[i].name);
            return 1;
        }
    }
    return 0;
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
