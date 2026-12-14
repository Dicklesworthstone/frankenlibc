/* One x86-64 consumer for the host, standalone installation and unwind DSO.
   The arithmetic expressions exercise compiler-generated calls. Explicit
   references also pin the two generations of comparison helper bindings. */
#include <stdint.h>
#include <stdio.h>

typedef unsigned __int128 u128;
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
