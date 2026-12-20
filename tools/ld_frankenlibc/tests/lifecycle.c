/* Built as a freestanding executable and its DT_NEEDED objects. */
#if defined(GRAPH_COUNT)
#if defined(GRAPH_RUNTIME)
#define _GNU_SOURCE
#include <dlfcn.h>
#include <string.h>
#include <unistd.h>
#endif
#include <link.h>
#include <stdint.h>

#define JOIN_INNER(a, b) a##b
#define JOIN(a, b) JOIN_INNER(a, b)

#if defined(GRAPH_INDEX)
extern void graph_record(unsigned int, int);
#define GRAPH_HAS_TLS (GRAPH_INDEX % 128 == 0 || GRAPH_INDEX + 1 == GRAPH_COUNT)
#if GRAPH_HAS_TLS
static __thread unsigned int module_tls = GRAPH_INDEX + 17;
#endif

__attribute__((constructor)) static void graph_init(void) {
#if GRAPH_HAS_TLS
    if (module_tls != GRAPH_INDEX + 17) graph_record(GRAPH_INDEX, -1);
    ++module_tls;
#endif
    graph_record(GRAPH_INDEX, 1);
}

__attribute__((destructor)) static void graph_fini(void) {
#if GRAPH_HAS_TLS
    if (module_tls != GRAPH_INDEX + 18) graph_record(GRAPH_INDEX, -1);
#endif
    graph_record(GRAPH_INDEX, 2);
}

#if GRAPH_INDEX + 1 < GRAPH_COUNT
extern unsigned int JOIN(graph_value_, GRAPH_NEXT)(void);
#endif

unsigned int JOIN(graph_value_, GRAPH_INDEX)(void) {
#if GRAPH_HAS_TLS
    if (module_tls != GRAPH_INDEX + 18) return 0x80000000u;
#endif
    return GRAPH_INDEX + 1u
#if GRAPH_INDEX + 1 < GRAPH_COUNT
        + JOIN(graph_value_, GRAPH_NEXT)()
#endif
        ;
}
#else
extern unsigned int graph_value_0(void);
static unsigned int initialized, finalized;
static int early, entered, status;
static struct link_map *first_map;
static volatile unsigned char seen[GRAPH_COUNT];

void graph_record(unsigned int index, int phase) {
    if (!early || index >= GRAPH_COUNT) {
        status = 41;
    } else if (phase == 1) {
        if (entered || initialized >= GRAPH_COUNT ||
            index != GRAPH_COUNT - 1u - initialized) status = 42;
        ++initialized;
    } else if (phase == 2) {
        if (!entered || finalized >= GRAPH_COUNT || index != finalized) status = 43;
        ++finalized;
    } else {
        status = 44;
    }
}

static int graph_map(void) {
    struct r_debug *debug = 0;
    for (ElfW(Dyn) *entry = _DYNAMIC; entry->d_tag; ++entry)
        if (entry->d_tag == DT_DEBUG) debug = (void *)entry->d_un.d_ptr;
    if (!debug || debug->r_state != RT_CONSISTENT || !debug->r_map ||
        (first_map && first_map != debug->r_map)) return 45;
    first_map = debug->r_map;
    for (unsigned int i = 0; i < GRAPH_COUNT; ++i) seen[i] = 0;
    unsigned int count = 0, modules = 0;
    struct link_map *previous = 0;
    for (struct link_map *map = debug->r_map; map; map = map->l_next) {
#if defined(GRAPH_RUNTIME)
        const unsigned int extra = 4; /* executable, vDSO, interpreter and libc */
#else
        const unsigned int extra = 3;
#endif
        if (++count > GRAPH_COUNT + extra || map->l_prev != previous ||
            !map->l_name || !map->l_ld) return 46;
        previous = map;
        const char *name = map->l_name;
        for (const char *p = name; *p; ++p) if (*p == '/') name = p + 1;
        const char *prefix = "libcapacity-";
        while (*prefix && *prefix == *name) { ++prefix; ++name; }
        if (*prefix) continue;
        unsigned int index = 0, digits = 0;
        while (*name >= '0' && *name <= '9') {
            if (index >= GRAPH_COUNT) return 47;
            index = index * 10 + (unsigned int)(*name++ - '0');
            ++digits;
        }
        if (!digits || name[0] != '.' || name[1] != 's' || name[2] != 'o' ||
            name[3] || index >= GRAPH_COUNT || seen[index]) return 48;
        seen[index] = 1;
        ++modules;
    }
    return modules == GRAPH_COUNT ? 0 : 49;
}

static void graph_preinit(int argc, char **argv, char **envp) {
    if (argc != 2 || !argv || !argv[1] || argv[1][0] != 'x' ||
        !envp || initialized) status = 50;
    int result = graph_map();
    if (result) status = result;
    early = 1;
}
__attribute__((section(".preinit_array"), used))
static void (*const graph_early)(int, char **, char **) = graph_preinit;

#if defined(GRAPH_RUNTIME)
/* Compare the runtime's entire public traversal with the loader's map,
 * then reopen the last DSO through the ABI. A prefix cannot pass. */
#define STRING_INNER(x) #x
#define STRING(x) STRING_INNER(x)
static struct link_map *expected;
static unsigned int map_size, found_tail;

static int visit(struct dl_phdr_info *info, size_t size, void *data) {
    (void)data;
    if (!expected || size < sizeof(*info) || info->dlpi_addr != expected->l_addr ||
        info->dlpi_adds != map_size || !info->dlpi_phdr || !info->dlpi_phnum) return 53;
    if (strstr(info->dlpi_name, "libcapacity-" STRING(GRAPH_LAST) ".so")) {
        if (!info->dlpi_tls_modid) return 54;
        ++found_tail;
    }
    expected = expected->l_next;
    return 0;
}

int main(void) {
    entered = 1;
    if (status) return status;
    if (!early || initialized != GRAPH_COUNT || finalized ||
        graph_value_0() != GRAPH_COUNT * (GRAPH_COUNT + 1u) / 2u) return 55;
    for (struct link_map *p = first_map; p; p = p->l_next) ++map_size;
    expected = first_map;
    int result = dl_iterate_phdr(visit, 0);
    if (result) return result;
    if (expected || found_tail != 1) return 56;
    void *tail = dlopen("libcapacity-" STRING(GRAPH_LAST) ".so", RTLD_NOW | RTLD_NOLOAD);
    if (!tail) return 57;
    unsigned int (*fn)(void) = dlsym(tail, "graph_value_" STRING(GRAPH_LAST));
    if (!fn || fn() != GRAPH_COUNT || dlclose(tail)) return 58;
    if (status) return status;
    static const char message[] = "capacity-abi:PASS\n";
    return write(1, message, sizeof(message) - 1) == sizeof(message) - 1 ? 0 : 59;
}
#else
void at_entry(void (*rtld_fini)(void)) {
    if (!early || initialized != GRAPH_COUNT || finalized || !rtld_fini ||
        graph_value_0() != GRAPH_COUNT * (GRAPH_COUNT + 1u) / 2u) status = 51;
    entered = 1;
    int result = graph_map();
    if (result) status = result;
    if (rtld_fini) {
        rtld_fini();
        rtld_fini();
    }
    if (finalized != GRAPH_COUNT) status = 52;
    result = graph_map();
    if (result) status = result;
    static const char message[] = "capacity:PASS\n";
#if defined(__x86_64__)
    if (!status)
        __asm__ volatile("syscall" : : "a"(1L), "D"(1L), "S"(message),
                         "d"((long)(sizeof(message) - 1)) : "rcx", "r11", "memory");
    __asm__ volatile("syscall" : : "a"(60L), "D"((long)status) : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long x8 __asm__("x8") = 64;
    register long x0 __asm__("x0") = 1;
    register const char *x1 __asm__("x1") = message;
    register long x2 __asm__("x2") = sizeof(message) - 1;
    if (!status)
        __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    x8 = 93;
    x0 = status;
    __asm__ volatile("svc #0" : : "r"(x0), "r"(x8) : "memory");
#else
#error Unsupported architecture
#endif
    __builtin_unreachable();
}

#if defined(__x86_64__)
__asm__(".text\n.global _start\n_start:\n xor %ebp,%ebp\n mov %rdx,%rdi\n call at_entry\n ud2");
#elif defined(__aarch64__)
__asm__(".text\n.global _start\n_start:\n bl at_entry\n brk #0");
#endif
#endif
#endif
#else
extern void record(char);
typedef void (*initializer)(int, char **, char **);

static int valid_args(int argc, char **argv, char **envp) {
    return argc == 2 && argv && argv[1] && argv[1][0] == 'x' &&
           argv[2] == 0 && envp && envp[0] && envp[0][0] == 'M';
}

#if defined(BASE)
void base(void) {}
void legacy_fini(void) { record('f'); }
__attribute__((destructor(101))) static void base_fini1(void) { record('b'); }
__attribute__((destructor(102))) static void base_fini2(void) { record('c'); }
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
__attribute__((destructor)) static void parent_fini(void) { record('d'); }
__attribute__((constructor)) static void parent_init(void) { record('D'); }
#else
extern void parent(void);
static unsigned int count;
static char events[64];
static int should_finalize;
__attribute__((destructor)) static void executable_fini(void) { record('m'); }
void record(char value) {
    if (count < sizeof(events))
        events[count++] = value;
}

static void preinit(int argc, char **argv, char **envp) {
    should_finalize = valid_args(argc, argv, envp) && argv[1][1] == 'f' ?
                      (argv[1][2] == '2' ? 2 : 1) : 0;
    record(valid_args(argc, argv, envp) ? 'P' : '!');
}
__attribute__((section(".preinit_array"), used)) static initializer const early = preinit;
/* The executable CRT owns this constructor. Our raw entry intentionally never calls it. */
__attribute__((constructor)) static void executable_init(void) { record('!'); }

void at_entry(void (*rtld_fini)(void)) {
    parent();
    record('M');
    while (should_finalize > 0 && rtld_fini) {
        --should_finalize;
        rtld_fini();
    }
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
__asm__(".text\n.global _start\n_start:\n xor %ebp,%ebp\n mov %rdx,%rdi\n call at_entry\n ud2");
#elif defined(__aarch64__)
__asm__(".text\n.global _start\n_start:\n bl at_entry\n brk #0");
#endif
#endif
#endif
