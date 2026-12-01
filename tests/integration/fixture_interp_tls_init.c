/* One freestanding PIE and one DSO. Each TLS image contains both a local
   pointer (RELATIVE) and a pointer supplied by the other image (symbolic). */
#if defined(TLS_PROVIDER)
extern int main_value;
// The imported executable symbol requires GD even when module-local variables
// in this DSO use the traditional local-dynamic dialect.
#if defined(TLS_TRADITIONAL)
extern __thread volatile int exec_tls[4] __attribute__((tls_model("global-dynamic")));
#else
extern __thread volatile int exec_tls[4];
#endif
int library_value = 30;
static int local_value = 14;
static __thread int *volatile local_pointer = &local_value;
static __thread int *volatile external_pointer = &main_value;
static _Alignas(256) __thread volatile unsigned char zero_block[257];
static __thread volatile int written_by_init;
static int constructor_result;

static int selected_function(void) { return 77; }
static __typeof__(selected_function) *select_function(void) { return selected_function; }
static int indirect_function(void) __attribute__((ifunc("select_function")));
static __thread int (*volatile indirect_pointer)(void) = indirect_function;

static int check_image(void) {
    if (local_pointer != &local_value) return 31;
    if (external_pointer != &main_value) return 32;
    if ((unsigned long)zero_block % 256 || zero_block[256] != 0) return 33;
    if (!indirect_pointer || indirect_pointer() != 77) return 34;
    return 0;
}

__attribute__((constructor)) static void init(void) {
    constructor_result = check_image();
    written_by_init = 91;
    if (exec_tls[2] != 73) constructor_result = 36;
    exec_tls[2] = 88;
}

int check_library(void) {
    if (constructor_result) return constructor_result;
    if (written_by_init != 91) return 35;
    return check_image();
}
#else
extern int library_value;
extern int check_library(void);
int main_value = 28;
__thread volatile int exec_tls[4] = {0, 0, 73, 0};
static int local_value = 42;
static __thread int *volatile local_pointer = &local_value;
static __thread int *volatile external_pointer = &library_value;
static _Alignas(128) __thread volatile unsigned char zero_block[129];

#if defined(TLS_TRADITIONAL)
#include <elf.h>
extern void *__tls_get_addr(const unsigned long *index);

/* The resolver must belong to PT_INTERP at the kernel's AT_BASE. A second
   mapping through DT_NEEDED may return correct TLS while duplicating ld.so. */
static int resolver_in_interpreter(const unsigned long *stack) {
    unsigned long argc = *stack++;
    stack += argc + 1;
    while (*stack++) {}
    const Elf64_auxv_t *aux = (const Elf64_auxv_t *)stack;
    while (aux->a_type && aux->a_type != AT_BASE) ++aux;
    if (!aux->a_type) return 0;
    unsigned long base = aux->a_un.a_val;
    const Elf64_Ehdr *elf = (const Elf64_Ehdr *)base;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(base + elf->e_phoff);
    unsigned long address = (unsigned long)&__tls_get_addr;
    for (unsigned int i = 0; i < elf->e_phnum; ++i) {
        if (ph[i].p_type == PT_LOAD && (ph[i].p_flags & PF_X)
            && address - base - ph[i].p_vaddr < ph[i].p_memsz) return 1;
    }
    return 0;
}
#endif

__attribute__((used)) static int check_main(const unsigned long *stack) {
#if defined(TLS_TRADITIONAL)
    if (!resolver_in_interpreter(stack)) return 44;
#else
    (void)stack;
#endif
    if (exec_tls[2] != 88) return 45;
    int result = check_library();
    if (result) return result;
    if (local_pointer != &local_value) return 41;
    if (external_pointer != &library_value) return 42;
    if ((unsigned long)zero_block % 128 || zero_block[128] != 0) return 43;
    return 0;
}

/* Start on the kernel-aligned stack, then return the probe's status directly
   to Linux. The program has no startup object or C runtime dependencies. */
#if defined(__x86_64__)
__asm__(".text\n.global _start\n_start:\nmov %rsp,%rdi\ncall check_main\n"
        "mov %eax,%edi\nmov $60,%eax\nsyscall\n");
#elif defined(__aarch64__)
__asm__(".text\n.global _start\n_start:\nmov x0,sp\nbl check_main\nmov x8,#93\nsvc #0\n");
#endif
#endif
