/* Use the same versioned imports as the installed compiler runtimes. */
#include <stdint.h>
#include <stdio.h>

typedef unsigned __int128 u128;
#ifdef __aarch64__
/* libubsan.so.1 imports both GCC_3.0 conversions. Print the actual object
   representation and FPSR so no other TFmode helper can mask an error. */
_Static_assert(__LDBL_MANT_DIG__ == 113 && sizeof(long double) == 16, "binary128");
extern long double widen_single(float);
extern long double widen_double(double);
__asm__(".symver widen_single,__extendsftf2@GCC_3.0\n"
        ".symver widen_double,__extenddftf2@GCC_3.0");

static void reset_flags(unsigned index) {
    /* Alternate clear flags with a preexisting divide-by-zero flag. */
    unsigned long flags = (index & 1u) << 1;
    __asm__ volatile ("msr fpsr, %0" :: "r"(flags) : "memory");
}

static void report(const char *source, unsigned index, long double value) {
    unsigned long flags;
    __asm__ volatile ("mrs %0, fpsr" : "=r"(flags));
    union { long double f; u128 bits; } out = { .f = value };
    printf("%s %u %016llx%016llx %lx\n", source, index,
           (unsigned long long)(out.bits >> 64), (unsigned long long)out.bits, flags);
}

int main(void) {
    static const uint32_t single[] = {
        0, 0x80000000, 1, 0x807fffff, 0x00800000, 0xbfc00000, 0x7f7fffff,
        0x7f800000, 0xff800000, 0x7fc00123, 0xffc00345, 0x7f800001, 0xff800123
    };
    static const uint64_t twice[] = {
        0, 0x8000000000000000, 1, 0x800fffffffffffff, 0x0010000000000000,
        0xbff8000000000000, 0x7fefffffffffffff, 0x7ff0000000000000,
        0xfff0000000000000, 0x7ff8000000000123, 0xfff8000000000345,
        0x7ff0000000000001, 0xfff0000000000123
    };
    for (unsigned i = 0; i < sizeof single / sizeof *single; ++i) {
        union { uint32_t bits; float f; } in = { .bits = single[i] };
        reset_flags(i);
        report("f32", i, widen_single(in.f));
    }
    for (unsigned i = 0; i < sizeof twice / sizeof *twice; ++i) {
        union { uint64_t bits; double f; } in = { .bits = twice[i] };
        reset_flags(i);
        report("f64", i, widen_double(in.f));
    }
    return 0;
}
#else
/* The x86-64 arithmetic expressions exercise compiler-generated calls.
   Explicit references also pin both generations of comparison bindings. */
typedef _Float128 quad;

extern double finite_log(double);
extern double finite_pow(double, double);
extern quad finite_sqrt(quad);
extern long old_lt(quad, quad), old_gt(quad, quad), old_ne(quad, quad);
extern long __letf2(quad, quad), __getf2(quad, quad), __eqtf2(quad, quad);
extern long __lttf2(quad, quad), __gttf2(quad, quad), __netf2(quad, quad);
extern long __unordtf2(quad, quad);
extern u128 __umodti3(u128, u128), __udivti3(u128, u128);
extern u128 __udivmodti4(u128, u128, u128 *);
__asm__(".symver finite_log,__log_finite@GLIBC_2.15\n"
        ".symver finite_pow,__pow_finite@GLIBC_2.15\n"
        ".symver finite_sqrt,__sqrtf128_finite@GLIBC_2.26\n"
        ".symver old_lt,__lttf2@GCC_3.0\n"
        ".symver old_gt,__gttf2@GCC_3.0\n"
        ".symver old_ne,__netf2@GCC_3.0");

int main(int argc, char **argv) {
    volatile quad one = 1.0F128, two = 2.0F128, nan = __builtin_nanf128("");
    if (finite_log(1.0) != 0.0 || finite_pow(3.0, 3.0) != 27.0 ||
        finite_sqrt(25.0F128) != 5.0F128) return 11;
    if (!(one < two) || one > two || one >= two || !(one <= two) ||
        one == two || !(one != two) || nan < one || nan >= one) return 12;
    if (__letf2(one, two) != -1 || __getf2(one, two) != -1 ||
        __letf2(nan, one) != 2 || __getf2(nan, one) != -2 ||
        __lttf2(one, two) != -1 || __gttf2(nan, one) != -2 ||
        __netf2(0, -0.0F128) || !__eqtf2(nan, nan) ||
        __unordtf2(one, two) || !__unordtf2(one, nan)) return 13;
    if (old_lt(one, two) != -1 || old_gt(two, one) != 1 ||
        old_ne(0, -0.0F128) != 0 || !old_ne(nan, nan)) return 14;

    volatile uint64_t n = UINT64_C(0xff0123456789abcd);
    volatile quad a = n, b = 13, c = 7;
    if (a != 0xff0123456789abcdp0F128 || (uint64_t)(a + 0.75F128) != n ||
        a - 0xff0123456789abccp0F128 != one || b * c != 91.0F128 ||
        one / b != 0.076923076923076923076923076923076923076923F128 ||
        one + 0x1p-113F128 != one || 0x1p-16382F128 / two != 0x1p-16383F128)
        return 18;
    const u128 hi = (u128)n << 64 | 123;
    const u128 den = (u128)13 << 64 | n;
    u128 rem = 0;
    u128 q = __udivmodti4(hi, den, &rem);
    if (q != UINT64_C(0x12383be99a9ba798) ||
        rem != ((u128)1 << 64 | UINT64_C(0xc844a9f6601043c3)) ||
        __umodti3(hi, den) != rem || __udivti3(hi, den) != q) return 19;

    if (argc == 2) {
        FILE *in = fopen("/proc/self/maps", "r"), *out = fopen(argv[1], "w");
        if (!in || !out) return 15;
        char buf[4096];
        size_t nread;
        while ((nread = fread(buf, 1, sizeof buf, in)) != 0)
            if (fwrite(buf, 1, nread, out) != nread) return 16;
        if (ferror(in) || fclose(in) || fclose(out)) return 17;
    }
    puts("finite=0,27,5 binary128=ordered,unordered,signed-zero,arithmetic uint128=divmod");
    return 0;
}
#endif
