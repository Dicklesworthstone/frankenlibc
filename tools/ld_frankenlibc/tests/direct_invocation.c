/* A libc-free executable and provider for direct ld.so invocation. No host CRT,
 * libc, allocation, or getauxval implementation can conceal a broken entry
 * stack, TLS image, relocation, or initializer argument vector. */
#include <elf.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/syscall.h>

static long raw_syscall3(long number, long a, long b, long c) {
#if defined(__x86_64__)
    __asm__ volatile("syscall" : "+a"(number) : "D"(a), "S"(b), "d"(c)
                     : "rcx", "r11", "memory");
    return number;
#elif defined(__aarch64__)
    register long x0 __asm__("x0") = a, x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c, x8 __asm__("x8") = number;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
#else
#error "The freestanding loader supports x86_64 and aarch64."
#endif
}

static void write_text(int fd, const char *text) {
    size_t length = 0;
    while (text[length]) ++length;
    while (length) {
        long count = raw_syscall3(SYS_write, fd, (long)text, (long)length);
        if (count <= 0) return;
        text += count;
        length -= (size_t)count;
    }
}

#if defined(PROVIDER)

#ifndef PROVIDER_VALUE
#define PROVIDER_VALUE 42
#endif

static __thread int provider_initialized = 37;
static __thread int provider_zero;
extern void fixture_provider_hook(int, char **, char **, int *, int *);

static int answer(void) { return PROVIDER_VALUE; }

static int (*select_answer(void))(void) {
    /* --list must not invoke IFUNC resolvers or any initializers. */
    write_text(1, "direct-invocation:IFUNC\n");
    return answer;
}

int provider_answer(void) __attribute__((ifunc("select_answer")));

__attribute__((constructor))
static void provider_initialize(int argc, char **argv, char **envp) {
    fixture_provider_hook(argc, argv, envp, &provider_initialized, &provider_zero);
}

int provider_tls_values(void) {
    return provider_initialized == 38 && provider_zero == 7;
}

#else

extern int provider_answer(void);
extern int provider_tls_values(void);
extern const Elf64_Ehdr __ehdr_start;
extern void _start(void);
extern void (*__init_array_start[])(int, char **, char **);
extern void (*__init_array_end[])(int, char **, char **);

static __thread int main_initialized = 21;
static __thread int main_zero;
static volatile unsigned char zero_fill[16385];
static int initialized_data = 59;
static int *volatile relocated_pointer = &initialized_data;
static int stage, main_initializers;
static char **initial_argv, **initial_envp;

__attribute__((noreturn))
static void finish(int status) {
    raw_syscall3(SYS_exit_group, status, 0, 0);
    __builtin_unreachable();
}

static void require(int condition, const char *message, int status) {
    if (!condition) {
        write_text(2, "direct-invocation:FAIL: ");
        write_text(2, message);
        write_text(2, "\n");
        finish(status);
    }
}

static int equal(const char *a, const char *b) {
    if (!a || !b) return a == b;
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

static const char *environment(char **envp, const char *key) {
    for (; *envp; ++envp) {
        size_t i = 0;
        while (key[i] && key[i] == (*envp)[i]) ++i;
        if (!key[i] && (*envp)[i] == '=') return *envp + i + 1;
    }
    return 0;
}

static int number(const char *value) {
    int result = 0;
    require(value != 0 && *value != 0, "missing numeric environment value", 10);
    while (*value) {
        require(*value >= '0' && *value <= '9' && result <= 10000,
                "invalid numeric environment value", 11);
        result = result * 10 + *value++ - '0';
    }
    return result;
}

static void verify_arguments(int argc, char **argv, char **envp) {
    int expected = number(environment(envp, "DIRECT_ARGC"));
    require(argc == expected && argv[argc] == 0, "argc or argv terminator", 12);
    require(equal(argv[0], environment(envp, "DIRECT_ARGV0")), "argv[0] spelling", 13);
    if (argc > 1) {
        require(argc >= 5 && equal(argv[1], "alpha beta") && equal(argv[2], "") &&
                equal(argv[3], "--version") && equal(argv[4], "--library-path"),
                "program arguments were consumed or reordered", 14);
        for (int i = 5; i < argc; ++i)
            require(equal(argv[i], "padding-value"), "long argument vector", 15);
    }
    require(equal(environment(envp, "DIRECT_MARKER"), "spaces = and $ORIGIN survive"),
            "environment value", 16);
    require(equal(environment(envp, "DIRECT_EMPTY"), ""), "empty environment value", 17);
    require(equal(environment(envp, "LD_LIBRARY_PATH"), environment(envp, "DIRECT_ENV_PATH")),
            "--library-path changed the inherited environment", 18);
    require(equal(environment(envp, "DIRECT_LAST"), "tail"), "environment terminator", 19);
}

static void preinitialize(int argc, char **argv, char **envp) {
    verify_arguments(argc, argv, envp);
    require(stage == 0 && main_initializers == 0, "main preinit ordering", 20);
    require(main_initialized == 21 && main_zero == 0, "main initial TLS image", 21);
    require(relocated_pointer == &initialized_data && *relocated_pointer == 59,
            "main data relocation", 22);
    for (size_t i = 0; i < sizeof zero_fill; ++i)
        require(zero_fill[i] == 0, "main BSS zero fill", 23);
    zero_fill[0] = 17;
    zero_fill[sizeof zero_fill - 1] = 29;
    main_initialized = 22;
    main_zero = 6;
    initial_argv = argv;
    initial_envp = envp;
    stage = 1;
    write_text(1, "direct-invocation:PREINIT\n");
}

__attribute__((section(".preinit_array"), used))
static void (*const preinit_slot)(int, char **, char **) = preinitialize;

void fixture_provider_hook(int argc, char **argv, char **envp, int *initialized, int *zero) {
    verify_arguments(argc, argv, envp);
    require(stage == 1 && main_initializers == 0, "dependency constructor ordering", 24);
    require(argv == initial_argv && envp == initial_envp, "initializer vector identity", 25);
    require(main_initialized == 22 && main_zero == 6, "main TLS persistence", 26);
    require(*initialized == 37 && *zero == 0, "provider initial TLS image", 27);
    *initialized = 38;
    *zero = 7;
    stage = 2;
    write_text(1, "direct-invocation:DSO-INIT\n");
}

__attribute__((constructor))
static void main_initialize(int argc, char **argv, char **envp) {
    verify_arguments(argc, argv, envp);
    require(stage == 2 && main_initializers++ == 0, "main constructor ran in the loader", 28);
    require(main_initialized == 22 && main_zero == 6 && provider_tls_values(),
            "TLS before main constructor", 29);
    stage = 3;
    write_text(1, "direct-invocation:MAIN-INIT\n");
}

static uintptr_t auxiliary(const Elf64_auxv_t *auxv, uintptr_t tag) {
    for (size_t i = 0; i < 128 && auxv[i].a_type != AT_NULL; ++i)
        if (auxv[i].a_type == tag) return auxv[i].a_un.a_val;
    require(0, "missing auxiliary vector tag", 44);
    return 0;
}

__attribute__((noreturn, used, visibility("hidden")))
void direct_run(uintptr_t *sp) {
    require(((uintptr_t)sp & 15) == 0, "initial stack alignment", 30);
    int argc = (int)*sp;
    char **argv = (char **)(sp + 1), **envp = argv + argc + 1;
    verify_arguments(argc, argv, envp);
    require(argv == initial_argv && envp == initial_envp, "entry vector identity", 31);
    char **end = envp;
    while (*end) ++end;
    const Elf64_auxv_t *auxv = (const void *)(end + 1);
    const Elf64_Ehdr *header = &__ehdr_start;
    const Elf64_Phdr *phdr = (const void *)auxiliary(auxv, AT_PHDR);
    uintptr_t entry = auxiliary(auxv, AT_ENTRY);
    uintptr_t bias = (uintptr_t)_start - header->e_entry;
    require((uintptr_t)phdr == (uintptr_t)header + header->e_phoff &&
            auxiliary(auxv, AT_PHENT) == sizeof(*phdr) &&
            auxiliary(auxv, AT_PHNUM) == header->e_phnum,
            "target program headers in auxv", 32);
    require(entry == (uintptr_t)_start, "target entry in auxv", 33);
    require(equal((const char *)auxiliary(auxv, AT_EXECFN), argv[0]),
            "target execution filename in auxv", 34);
    /* GNU's directly executed loader keeps AT_BASE zero. Its own mapping is
     * still needed internally, but must not be confused with the main image. */
    require(auxiliary(auxv, AT_BASE) == 0, "direct execution AT_BASE", 35);
    require(header->e_type == ET_EXEC ? bias == 0 : header->e_type == ET_DYN && bias != 0,
            "executable load bias", 36);
    int executable_entry = 0, tls_segment = 0;
    for (size_t i = 0; i < header->e_phnum; ++i) {
        const Elf64_Phdr *ph = &phdr[i];
        if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X) &&
                entry >= bias + ph->p_vaddr && entry - bias - ph->p_vaddr < ph->p_memsz)
            executable_entry = 1;
        if (ph->p_type == PT_TLS && ph->p_memsz >= 2 * sizeof(int)) tls_segment = 1;
    }
    require(executable_entry && tls_segment, "executable/TLS program headers", 37);
    uintptr_t random = auxiliary(auxv, AT_RANDOM), page = auxiliary(auxv, AT_PAGESZ);
    require(random != 0 && page >= 4096 && (page & (page - 1)) == 0,
            "preserved random pointer and page size", 38);
    volatile const unsigned char *random_bytes = (const void *)random;
    unsigned random_bits = 0;
    for (size_t i = 0; i < 16; ++i) random_bits |= random_bytes[i];
    require(random_bits != 0, "preserved AT_RANDOM storage", 39);
    require(stage == 2 && main_initializers == 0, "entry preceded by only loader initializers", 40);
    require(zero_fill[0] == 17 && zero_fill[sizeof zero_fill - 1] == 29,
            "main BSS writes survived startup", 41);
    /* Ordinary executable constructors belong to the CRT, reproduced here
     * explicitly instead of accidentally linking the system crt1.o. */
    for (size_t i = 0; __init_array_start + i < __init_array_end; ++i)
        __init_array_start[i](argc, argv, envp);
    require(stage == 3 && main_initializers == 1, "main constructor count", 42);
    require(provider_answer() == number(environment(envp, "DIRECT_ANSWER")),
            "selected dependency or IFUNC result", 43);
    write_text(1, "direct-invocation:PASS\n");
    finish(0);
}

#if defined(__x86_64__)
__asm__(".text\n.globl _start\n.type _start,@function\n_start:\n"
        "mov %rsp,%rdi\nand $-16,%rsp\ncall direct_run\nud2\n"
        ".size _start,.-_start\n.section .note.GNU-stack,\"\",@progbits\n.text\n");
#elif defined(__aarch64__)
__asm__(".text\n.globl _start\n.type _start,%function\n_start:\n"
        "mov x0,sp\nbl direct_run\nbrk #0\n"
        ".size _start,.-_start\n.section .note.GNU-stack,\"\",%progbits\n.text\n");
#endif

#endif
