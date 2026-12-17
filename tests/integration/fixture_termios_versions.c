/* Exercise real versioned relocations. The meaning of speed_t changed in
 * glibc 2.42, so the two ABIs cannot share a function address. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <termios.h>

#if defined(__aarch64__)
#define BASE "GLIBC_2.17"
#elif defined(__x86_64__)
#define BASE "GLIBC_2.2.5"
#else
#error "unknown termios baseline"
#endif

#define BOTH(name) \
    extern __typeof__(name) legacy_##name, numeric_##name; \
    __asm__(".symver legacy_" #name "," #name "@" BASE "\n" \
            ".symver numeric_" #name "," #name "@GLIBC_2.42")
BOTH(cfgetispeed);
BOTH(cfgetospeed);
BOTH(cfsetispeed);
BOTH(cfsetospeed);
BOTH(cfsetspeed);

/* A versioned relocation and a runtime lookup must designate the same
 * function, even when ThinLTO can import a private copy of its body. */
#define CHECK_ADDRESS(name, failure) do { \
    if (dlvsym(RTLD_DEFAULT, #name, BASE) != (void *)legacy_##name || \
        dlvsym(RTLD_DEFAULT, #name, "GLIBC_2.42") != (void *)numeric_##name || \
        dlsym(RTLD_DEFAULT, #name) != (void *)numeric_##name || \
        legacy_##name == numeric_##name) return (failure); \
} while (0)

int main(void) {
    CHECK_ADDRESS(cfgetispeed, 8);
    CHECK_ADDRESS(cfgetospeed, 9);
    CHECK_ADDRESS(cfsetispeed, 10);
    CHECK_ADDRESS(cfsetospeed, 11);
    CHECK_ADDRESS(cfsetspeed, 12);
    /* Literal codes keep the old ABI independent of the installed B* macros. */
    struct termios t = {.c_cflag = CS8 | CREAD};
    if (legacy_cfsetispeed(&t, 13) || legacy_cfsetospeed(&t, 0x1002)) return 1;
    if (legacy_cfgetispeed(&t) != 13 || legacy_cfgetospeed(&t) != 0x1002 ||
        numeric_cfgetispeed(&t) != 9600 || numeric_cfgetospeed(&t) != 115200) return 2;
    errno = 0;
    if (legacy_cfsetspeed(&t, 9600) != -1 || errno != EINVAL ||
        legacy_cfgetispeed(&t) != 13 || legacy_cfgetospeed(&t) != 0x1002) return 3;
    if (numeric_cfsetispeed(&t, 115200) || numeric_cfsetospeed(&t, 9600) ||
        legacy_cfgetispeed(&t) != 0x1002 || legacy_cfgetospeed(&t) != 13) return 4;
    if (legacy_cfsetspeed(&t, 15) ||
        numeric_cfgetispeed(&t) != 38400 || numeric_cfgetospeed(&t) != 38400) return 5;
    if (numeric_cfsetspeed(&t, 9600) ||
        legacy_cfgetispeed(&t) != 13 || legacy_cfgetospeed(&t) != 13 ||
        t.c_cflag != (CS8 | CREAD | 13u | (13u << 16))) return 6;
    if (legacy_cfsetspeed(&t, 0) || numeric_cfgetispeed(&t) || numeric_cfgetospeed(&t) ||
        t.c_cflag != (CS8 | CREAD)) return 7;
    puts("termios " BASE " and GLIBC_2.42 passed");
    return 0;
}
