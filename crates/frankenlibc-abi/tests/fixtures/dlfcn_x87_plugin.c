#define _GNU_SOURCE
#include <complex.h>
#include <dlfcn.h>
#include <math.h>

int extended_precision(void) {
    volatile long double input = 1.0L + 0x1p-60L;
    long double whole;
    int exponent;
    long double complex z = CMPLXL(input, -0x1p-61L);
    long double complex reflected = conjl(z);
    if (fabsl(-input) != input || modfl(input, &whole) != 0x1p-60L || whole != 1)
        return __LINE__;
    long double mantissa = frexpl(input, &exponent);
    if (exponent != 1 || ldexpl(mantissa, exponent) != input)
        return __LINE__;
    if (nextafterl(1.0L, 2.0L) != 1.0L + 0x1p-63L || llroundl(-1.5L) != -2)
        return __LINE__;
    if (creall(reflected) != input || cimagl(reflected) != 0x1p-61L)
        return __LINE__;
    if (fabsf64x(-(_Float64x)input) != input || cabsf64x(CMPLXL(-input, 0)) != input)
        return __LINE__;

    // A direct relocation and both dynamic lookup paths must bind the same ABI.
    struct binding { const char *name, *version; void *address; };
    const struct binding bindings[] = {
        {"modfl", "GLIBC_2.2.5", (void *)modfl},
        {"conjl", "GLIBC_2.2.5", (void *)conjl},
        {"nextupl", "GLIBC_2.24", (void *)nextupl},
        {"roundevenl", "GLIBC_2.25", (void *)roundevenl},
        {"fabsf64x", "GLIBC_2.27", (void *)fabsf64x},
    };
    for (unsigned i = 0; i < sizeof(bindings) / sizeof(bindings[0]); ++i) {
        const struct binding *b = &bindings[i];
        if (dlsym(RTLD_DEFAULT, b->name) != b->address ||
            dlvsym(RTLD_DEFAULT, b->name, b->version) != b->address)
            return __LINE__;
        if (dlvsym(RTLD_DEFAULT, b->name, "GLIBC_999.0") != 0 || dlerror() == 0)
            return __LINE__;
    }
    return 0;
}
