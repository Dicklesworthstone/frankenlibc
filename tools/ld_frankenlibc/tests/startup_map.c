/* The ELF note and the resolver it names are independent of the system libc.
 * Exercise the link_map prefix, PHDRs and current-thread TLS through that ABI. */
#include <link.h>
#include <linux/sched.h>
#include <signal.h>
#include <stdint.h>
#include <sys/syscall.h>

struct object {
    struct link_map map;
    const ElfW(Phdr) *phdr;
    size_t phnum, tls_modid;
    intptr_t tls_offset;
};

extern const struct object *snapshot(void);
extern int *provider_tls(void);
extern int constructor_result(void);
extern int bare_value(void);
static __thread int main_tls = 21;
static const struct object *original, *main_object, *provider_object;
static int owned, early = 99;

static int ends(const char *s, const char *suffix) {
    const char *end = s, *tail = suffix;
    while (*end) ++end;
    while (*tail) ++tail;
    while (tail != suffix)
        if (end == s || *--end != *--tail) return 0;
    return 1;
}

static int tls_matches(int a, int b) {
    char *tp = __builtin_thread_pointer();
    return main_object && provider_object && main_object->tls_modid == 1 &&
        provider_object->tls_modid == 2 &&
        tp + main_object->tls_offset == (char *)&main_tls &&
        tp + provider_object->tls_offset == (char *)provider_tls() &&
        main_tls == a && *provider_tls() == b;
}

/* Called from preinit, the provider's ELF constructor, and the executable. */
int verify_map(void) {
    const struct object *head = snapshot();
    if (!owned) return head ? 61 : 0;
    if (!head || (original && original != head)) return 62;
    original = head;
    const struct r_debug *debug = 0;
    for (ElfW(Dyn) *d = _DYNAMIC; d->d_tag; ++d)
        if (d->d_tag == DT_DEBUG) debug = (const void *)d->d_un.d_ptr;
    if (!debug || debug->r_map != &head->map || debug->r_state != RT_CONSISTENT) return 63;

    unsigned count = 0, found = 0;
    const struct link_map *prev = 0;
    for (const struct object *o = head; o; o = (const void *)o->map.l_next) {
        if (++count > 6 || o->map.l_prev != prev || !o->map.l_name ||
            !o->phdr || !o->phnum || o->phnum > 128) return 64;
        int dynamic_ok = 0, phdr_in_image = 0;
        for (size_t i = 0; i < o->phnum; ++i) {
            const ElfW(Phdr) *ph = &o->phdr[i];
            uintptr_t addr = o->map.l_addr + ph->p_vaddr;
            if (ph->p_type == PT_DYNAMIC && (uintptr_t)o->map.l_ld == addr) dynamic_ok = 1;
            if (ph->p_type == PT_LOAD && (uintptr_t)o->phdr >= addr &&
                (uintptr_t)o->phdr - addr < ph->p_memsz) phdr_in_image = 1;
        }
        if (!dynamic_ok) return 65;
        if (o == head) {
            if (o->map.l_ld != _DYNAMIC || *o->map.l_name) return 66;
            main_object = o;
            found |= 1;
        } else if (ends(o->map.l_name, "/libnote.so")) {
            provider_object = o;
            found |= 2;
        } else if (ends(o->map.l_name, "/libbare.so")) {
            if (phdr_in_image || o->tls_modid) return 67;
            found |= 4;
        } else if (o->tls_modid) return 68;
        prev = &o->map;
    }
    if (found != 7 || bare_value() != 31) return 69;
    return tls_matches(21, 37) ? 0 : 70;
}

static void preinit(int argc, char **argv, char **envp) {
    (void)envp;
    if (argc != 2) return;
    owned = argv[1][0] == 'o';
    early = verify_map();
}
__attribute__((section(".preinit_array"), used))
static void (*const first)(int, char **, char **) = preinit;

static long syscall5(long nr, long a, long b, long c, long d, long e) {
#if defined(__x86_64__)
    register long r10 __asm__("r10") = d, r8 __asm__("r8") = e;
    __asm__ volatile("syscall" : "+a"(nr) : "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return nr;
#elif defined(__aarch64__)
    register long x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d, x4 __asm__("x4") = e, x8 __asm__("x8") = nr;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8) : "memory");
    return x0;
#endif
}

/* Create a child with its own TP and address space. It inherits the startup
 * records and eager bindings, but must see different C thread-local values. */
static int check_second_tp(void) {
    static _Alignas(64) unsigned char storage[8192];
    unsigned char *tp = storage + 4096;
    intptr_t a = main_object->tls_offset, b = provider_object->tls_offset;
    if (a < -4096 || a > 4092 || b < -4096 || b > 4092) return 71;
    *(void **)tp = tp;
    *(int *)(tp + a) = 53;
    *(int *)(tp + b) = 67;
#if defined(__x86_64__)
    long pid = syscall5(SYS_clone, CLONE_SETTLS | SIGCHLD, 0, 0, 0, (long)tp);
#else
    long pid = syscall5(SYS_clone, CLONE_SETTLS | SIGCHLD, 0, 0, (long)tp, 0);
#endif
    if (pid < 0) return 72;
    if (!pid) {
        int ok = snapshot() == original && tls_matches(53, 67);
        syscall5(SYS_exit, ok ? 0 : 73, 0, 0, 0, 0);
        __builtin_unreachable();
    }
    int status = -1;
    if (syscall5(SYS_wait4, pid, (long)&status, 0, 0, 0) != pid || status) return 74;
    return tls_matches(21, 37) ? 0 : 75;
}

int run(void) {
    /* Reuse the bootstrap stack: a pointer into temporary ELF header storage
     * might otherwise appear to work for the library with unmapped headers. */
    volatile unsigned char scratch[65536];
    for (size_t i = 0; i < sizeof(scratch); ++i) scratch[i] = 0xa5;
    if (early) return early;
    if (constructor_result()) return constructor_result();
    int rc = verify_map();
    if (rc || !owned) return rc;
    return check_second_tp();
}
