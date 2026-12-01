/* Check the SVR4 rendezvous from executable preinit, and again after the
 * interpreter has transferred control. This program has no host libc. */
#include <link.h>
#include <stdint.h>

extern ElfW(Dyn) *middle_dynamic(void), *leaf_dynamic(void);
extern int initialized(void);
static struct r_debug *before;
static int status = 99;

static int ends(const char *s, const char *suffix) {
    const char *end = s, *tail = suffix;
    while (*end) ++end;
    while (*tail) ++tail;
    while (tail != suffix) {
        if (end == s || *--end != *--tail) return 0;
    }
    return 1;
}

static int inspect(char **envp) {
    while (*envp++) {}
    ElfW(auxv_t) *aux = (void *)envp;
    uintptr_t at_base = 0, vdso = 0;
    ElfW(Phdr) *main_ph = 0;
    size_t main_n = 0;
    for (; aux->a_type; ++aux) {
        uintptr_t v = aux->a_un.a_val;
        switch (aux->a_type) {
        case AT_BASE: at_base = v; break;
        case AT_SYSINFO_EHDR: vdso = v; break;
        case AT_PHDR: main_ph = (void *)v; break;
        case AT_PHNUM: main_n = v; break;
        }
    }
    struct r_debug *d = 0;
    for (ElfW(Dyn) *tag = _DYNAMIC; tag->d_tag; ++tag)
        if (tag->d_tag == DT_DEBUG) d = (void *)tag->d_un.d_ptr;
    if (!d) return 41;
    if (d->r_version < 1 || d->r_state != RT_CONSISTENT || d->r_ldbase != at_base ||
        (before && before != d)) return 42;
    before = d;

    unsigned count = 0, found = 0;
    struct link_map *last = 0;
    for (struct link_map *m = d->r_map; m; last = m, m = m->l_next) {
        if (++count > 6 || m->l_prev != last || !m->l_name || !m->l_ld) return 43;
        const ElfW(Phdr) *ph = main_ph;
        size_t n = main_n;
        if (!last) {
            if (*m->l_name || m->l_ld != _DYNAMIC) return 44;
        } else {
            const ElfW(Ehdr) *eh = (void *)m->l_addr;
            if (!eh || eh->e_ident[0] != ELFMAG0) return 45;
            ph = (void *)(m->l_addr + eh->e_phoff);
            n = eh->e_phnum;
        }
        int dynamic_ok = 0, executable_hook = 0;
        for (size_t i = 0; i < n; ++i) {
            uintptr_t addr = m->l_addr + ph[i].p_vaddr;
            if (ph[i].p_type == PT_DYNAMIC && (uintptr_t)m->l_ld == addr) dynamic_ok = 1;
            if (ph[i].p_type == PT_LOAD && (ph[i].p_flags & PF_X) &&
                d->r_brk >= addr && d->r_brk - addr < ph[i].p_memsz) executable_hook = 1;
        }
        if (!dynamic_ok) return 46;
        if (!last) continue;
        unsigned bit;
        if (m->l_addr == at_base) {
            if (!executable_hook || !*m->l_name) return 47;
            bit = 1;
        } else if (m->l_addr == vdso) {
            bit = 2;
        } else if (m->l_ld == middle_dynamic() && ends(m->l_name, "/libmiddle.so")) {
            bit = 4;
        } else if (m->l_ld == leaf_dynamic() && ends(m->l_name, "/libleaf.so")) {
            bit = 8;
        } else return 48;
        if (found & bit) return 49;
        found |= bit;
    }
    return found == (13u | (vdso ? 2u : 0u)) ? 0 : 50;
}

static void preinit(int argc, char **argv, char **envp) {
    (void)argc; (void)argv;
    status = inspect(envp);
    if (!status && initialized()) status = 51;
}
__attribute__((section(".preinit_array"), used))
static void (*const early)(int, char **, char **) = preinit;

int run(uintptr_t *sp) {
    char **envp = (char **)(sp + sp[0] + 2);
    if (status) return status;
    if (!initialized()) return 52;
    return inspect(envp);
}
