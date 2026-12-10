/* Libc-free search probe: each provider returns a distinct exit status. */
#ifdef PROVIDER
int choice(void) { return PROVIDER; }
#else
extern int choice(void);

__attribute__((used, noinline, noreturn)) static void run_probe(void) {
    unsigned long status = (unsigned long)choice();
#if defined(__x86_64__)
    __asm__ volatile("syscall" : : "a"(231UL), "D"(status) : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register unsigned long x0 __asm__("x0") = status;
    register unsigned long x8 __asm__("x8") = 94;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
#else
#error unsupported loader architecture
#endif
    __builtin_unreachable();
}

__attribute__((naked, noreturn)) void _start(void) {
#if defined(__x86_64__)
    __asm__ volatile("xor %ebp,%ebp\n\tand $-16,%rsp\n\tcall run_probe\n\tud2");
#elif defined(__aarch64__)
    __asm__ volatile("bti c\n\tbl run_probe\n\tbrk #0");
#endif
}
#endif
