/* One freestanding PIE and one DSO. Each TLS image contains both a local
   pointer (RELATIVE) and a pointer supplied by the other image (symbolic). */
#if defined(TLS_PROVIDER)
extern int main_value;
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
static int local_value = 42;
static __thread int *volatile local_pointer = &local_value;
static __thread int *volatile external_pointer = &library_value;
static _Alignas(128) __thread volatile unsigned char zero_block[129];

__attribute__((used)) static int check_main(void) {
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
__asm__(".text\n.global _start\n_start:\ncall check_main\n"
        "mov %eax,%edi\nmov $60,%eax\nsyscall\n");
#elif defined(__aarch64__)
__asm__(".text\n.global _start\n_start:\nbl check_main\nmov x8,#93\nsvc #0\n");
#endif
#endif
