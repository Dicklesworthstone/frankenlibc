#!/usr/bin/env bash
# A single public __tls_get_addr must serve the startup DTV and an explicitly
# queried native dlopen module, including when libc exports the resolver itself.
set -euo pipefail
interp=$(realpath "${1:?usage: ld_startup_and_dlopen_tls.sh /path/to/interpreter /path/to/libc.so}")
runtime=$(realpath "${2:?missing libc shared object}")
cc=${CC:-cc}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cat > provider.c <<'C'
static __thread int local = 713;
__thread int shared = 715;
int *local_pointer(void) { return &local; }
int *global_pointer(void) { return &shared; }
C
cat > dynamic.c <<'C'
extern __thread int shared;
__thread int value = 919;
int *late_pointer(void) { return &value; }
int *late_shared_pointer(void) { return &shared; }
C
cat > main.c <<'C'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stddef.h>
#include <string.h>
extern int *ld_pointer(void), *local_pointer(void), *global_pointer(void);
extern void *__tls_get_addr(const size_t pair[2]);
static int preinit;
static void check_early(void) {
    int *a = local_pointer(), *b = global_pointer();
    int *c = ld_pointer();
    if (a && b && c && *a == 713 && *c == 713 && *b == 715) preinit = 1;
}
__attribute__((section(".preinit_array"), used)) static void (*early)(void) = check_early;
struct phdr_probe {
    size_t modid;
    void *tls_data;
    int found;
};
static int phdr_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    struct phdr_probe *probe = (struct phdr_probe *)data;
    if (info->dlpi_name && strstr(info->dlpi_name, "libstarttls.so")) {
        probe->modid = info->dlpi_tls_modid;
        probe->tls_data = info->dlpi_tls_data;
        probe->found = 1;
        return 1;
    }
    return 0;
}
int main(int argc, char **argv) {
    if (argc != 2 || !preinit) return 1;
    /* Verify startup-map v1 integration: dl_iterate_phdr, _dl_find_object,
       dlinfo(RTLD_DI_TLS_MODID/DATA), RTLD_NOLOAD link_map identity, and
       dlsym(RTLD_DEFAULT) for startup DSO STT_TLS symbols. */
    struct phdr_probe probe = {0, 0, 0};
    dl_iterate_phdr(phdr_cb, &probe);
    if (!probe.found || probe.modid == 0 || !probe.tls_data) return 10;
    struct dl_find_object fo;
    if (_dl_find_object((const void *)global_pointer, &fo) != 0 || !fo.dlfo_link_map) return 11;
    size_t start_modid = 0;
    void *start_tls = 0;
    if (dlinfo(fo.dlfo_link_map, RTLD_DI_TLS_MODID, &start_modid) != 0 ||
        dlinfo(fo.dlfo_link_map, RTLD_DI_TLS_DATA, &start_tls) != 0) return 12;
    if (start_modid != probe.modid || start_tls != probe.tls_data) return 13;
    void *noload = dlopen("libstarttls.so", RTLD_LAZY | RTLD_NOLOAD);
    if (!noload || noload != fo.dlfo_link_map) return 14;
    void *sym_shared = dlsym(RTLD_DEFAULT, "shared");
    if (sym_shared != (void *)global_pointer()) return 15;
    void *sym_handle = dlsym(noload, "shared");
    if (sym_handle != (void *)global_pointer()) return 16;

    void *module = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!module) return 2;
    int *(*late_pointer)(void) = (int *(*)(void))dlsym(module, "late_pointer");
    int *(*late_shared_pointer)(void) = (int *(*)(void))dlsym(module, "late_shared_pointer");
    if (!late_pointer || !late_shared_pointer) return 3;
    int *late = late_pointer();
    if (late_shared_pointer() != global_pointer()) return 17;
    size_t pair[2] = {0};
    void *base = 0;
    if (!late || *late != 919 || dlinfo(module, RTLD_DI_TLS_MODID, pair) ||
        dlinfo(module, RTLD_DI_TLS_DATA, &base) || !base) return 4;
    pair[1] = (size_t)((char *)late - (char *)base);
    if (__tls_get_addr(pair) != late) return 5;
    *late = 103;
    if (*local_pointer() != 713 || *global_pointer() != 715 || *late_pointer() != 103) return 6;
    return dlclose(module) ? 7 : 0;
}
C
case $(uname -m) in
    x86_64) traditional=-mtls-dialect=gnu ;;
    aarch64) traditional=-mtls-dialect=trad ;;
    *) exit 2 ;;
esac
soname=$(readelf -dW "$runtime" | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')
if [[ -n $soname ]]; then ln -s "$runtime" "$soname"; fi
flags=(-ffreestanding -nostdlib -O2 -fPIC "$traditional" -ftls-model=global-dynamic)
# On GNU the provider is ld.so. The standalone replacement itself also exports
# this symbol. Keep libc first so ELF lookup exercises its public function.
"$cc" "${flags[@]}" -shared -Wl,-soname,libstarttls.so provider.c "$runtime" "$interp" -o libstarttls.so
"$cc" "${flags[@]}" -shared -ftls-model=local-dynamic -Wl,-soname,liblocaltls.so \
    -Dlocal_pointer=ld_pointer -Dglobal_pointer=ld_global_pointer provider.c "$runtime" "$interp" -o liblocaltls.so
"$cc" "${flags[@]}" -shared -Wl,-soname,liblatetls.so dynamic.c -o liblatetls.so
"$cc" -nostdlib -fPIE -pie -Wl,-rpath,"$work" -Wl,--dynamic-linker,"$interp" \
    "$("$cc" -print-file-name=Scrt1.o)" main.c -Wl,--no-as-needed "$runtime" \
    -L. -lstarttls -llocaltls "$interp" -o probe
env -u LD_PRELOAD -u LD_LIBRARY_PATH ./probe "$work/liblatetls.so"
echo "PASS preinit GD/LD and dlopen TLS through $interp"
