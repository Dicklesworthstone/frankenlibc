/* Built as a freestanding executable and its DT_NEEDED objects. */
extern void record(char);
typedef void (*initializer)(int, char **, char **);

static int valid_args(int argc, char **argv, char **envp) {
    return argc == 2 && argv && argv[1] && argv[1][0] == 'x' &&
           argv[2] == 0 && envp && envp[0] && envp[0][0] == 'M';
}

#if defined(BASE)
void base(void) {}
void legacy_init(int argc, char **argv, char **envp) {
    record(valid_args(argc, argv, envp) ? 'B' : '!');
}
static void init(int argc, char **argv, char **envp) {
    record(valid_args(argc, argv, envp) ? 'C' : '!');
}
__attribute__((section(".init_array"), used)) static initializer const base_init = init;
#elif defined(PARENT)
extern void base(void);
void parent(void) { base(); }
__attribute__((constructor)) static void parent_init(void) { record('D'); }
#else
extern void parent(void);
static unsigned int count;
static char events[64];
void record(char value) {
    if (count < sizeof(events))
        events[count++] = value;
}

static void preinit(int argc, char **argv, char **envp) {
    record(valid_args(argc, argv, envp) ? 'P' : '!');
}
__attribute__((section(".preinit_array"), used)) static initializer const early = preinit;
/* The executable CRT owns this constructor. Our raw entry intentionally never calls it. */
__attribute__((constructor)) static void executable_init(void) { record('!'); }

void at_entry(void) {
    parent();
    record('M');
#if defined(__x86_64__)
    __asm__ volatile("syscall" : : "a"(1L), "D"(1L), "S"(events), "d"((long)count)
                     : "rcx", "r11", "memory");
    __asm__ volatile("syscall" : : "a"(60L), "D"(0L) : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long x8 __asm__("x8") = 64;
    register long x0 __asm__("x0") = 1;
    register const char *x1 __asm__("x1") = events;
    register long x2 __asm__("x2") = count;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    x8 = 93;
    x0 = 0;
    __asm__ volatile("svc #0" : : "r"(x0), "r"(x8) : "memory");
#else
#error Unsupported architecture
#endif
    __builtin_unreachable();
}

#if defined(__x86_64__)
__asm__(".text\n.global _start\n_start:\n xor %ebp,%ebp\n call at_entry\n ud2");
#elif defined(__aarch64__)
__asm__(".text\n.global _start\n_start:\n bl at_entry\n brk #0");
#endif
#endif
