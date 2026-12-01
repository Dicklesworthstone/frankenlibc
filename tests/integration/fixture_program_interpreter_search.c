/*
 * Freestanding dependency-search fixture for ld-frankenlibc.
 *
 * Compile the same source as a leaf DSO, a forwarding DSO, or a program.
 * Every observable result comes from the selected DSO's function body;
 * neither the program nor the libraries require libc or a system CRT.
 */
#ifndef FIXTURE_ROLE
#define FIXTURE_ROLE 0
#endif
#ifndef FIXTURE_SYMBOL
#define FIXTURE_SYMBOL search_probe
#endif
#ifndef FIXTURE_VALUE
#define FIXTURE_VALUE 41
#endif

#if FIXTURE_ROLE == 1

#ifdef FIXTURE_ALIGNMENT
int fixture_aligned_data __attribute__((aligned(FIXTURE_ALIGNMENT))) = 23;
static int alignment_constructor_seen;

static int alignment_is_valid(void) {
    unsigned long address = (unsigned long)&fixture_aligned_data;
    /* Force a runtime address check; the declaration alone proves alignment
     * to the optimizer even when an ELF loader maps the object incorrectly. */
    __asm__ volatile("" : "+r"(address));
    return address % FIXTURE_ALIGNMENT == 0;
}

__attribute__((constructor)) static void check_alignment_constructor(void) {
    alignment_constructor_seen = alignment_is_valid() && fixture_aligned_data == 23;
    fixture_aligned_data = 29;
}

int FIXTURE_SYMBOL(void) {
    return alignment_is_valid() && alignment_constructor_seen && fixture_aligned_data == 29
               ? FIXTURE_VALUE
               : 73;
}
#else
int FIXTURE_SYMBOL(void) { return FIXTURE_VALUE; }
#endif

#elif FIXTURE_ROLE == 2

#ifndef FIXTURE_DEPENDENCY
#define FIXTURE_DEPENDENCY search_leaf
#endif
extern int FIXTURE_DEPENDENCY(void);
int FIXTURE_SYMBOL(void) { return FIXTURE_DEPENDENCY(); }

#else

extern int FIXTURE_SYMBOL(void);
#ifdef FIXTURE_SECOND
extern int FIXTURE_SECOND(void);
#endif

__attribute__((used, noreturn, visibility("hidden")))
void fixture_search_entry(void) {
    long result = FIXTURE_SYMBOL();
#ifdef FIXTURE_SECOND
    result += FIXTURE_SECOND();
#endif
#if defined(__x86_64__)
    __asm__ volatile("syscall"
                     :
                     : "a"(231L), "D"(result)
                     : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long x0 __asm__("x0") = result;
    register long x8 __asm__("x8") = 94;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
#else
#error "The program-interpreter fixture requires x86-64 or AArch64 Linux"
#endif
    __builtin_unreachable();
}

#if defined(__x86_64__)
__asm__(".global _start\n"
        ".type _start,@function\n"
        "_start:\n"
        "xor %ebp,%ebp\n"
        "and $-16,%rsp\n"
        "call fixture_search_entry\n"
        "ud2\n");
#elif defined(__aarch64__)
__asm__(".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        "mov x29,xzr\n"
        "bl fixture_search_entry\n"
        "brk #0\n");
#endif

#endif
