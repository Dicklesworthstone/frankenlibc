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
__thread int value = 919;
int *late_pointer(void) { return &value; }
C
cat > main.c <<'C'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <stddef.h>
extern int *ld_pointer(void), *local_pointer(void), *global_pointer(void);
extern void *__tls_get_addr(const size_t pair[2]);
static int preinit;
static void check_early(void) {
    int *a = local_pointer(), *b = global_pointer();
    int *c = ld_pointer();
    if (a && b && c && *a == 713 && *c == 713 && *b == 715) preinit = 1;
}
__attribute__((section(".preinit_array"), used)) static void (*early)(void) = check_early;
int main(int argc, char **argv) {
    if (argc != 2 || !preinit) return 1;
    void *module = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!module) return 2;
    int *(*late_pointer)(void) = (int *(*)(void))dlsym(module, "late_pointer");
    if (!late_pointer) return 3;
    int *late = late_pointer();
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
