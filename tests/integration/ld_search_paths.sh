#!/usr/bin/env bash
# Run from outside the bundle so cwd cannot accidentally satisfy $ORIGIN.
set -euo pipefail
interp=$(realpath "${1:?usage: ld_search_paths.sh /path/to/interpreter}")
cc=${CC:-cc}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir -p bundle/lib/sub bundle/alt bundle/a bundle/b elsewhere
cat > start.S <<'ASM'
.globl _start
_start:
#if defined(__x86_64__)
    call probe
    mov %eax,%edi
    mov $60,%eax
    syscall
#elif defined(__aarch64__)
    bl probe
    mov x8, #93
    svc #0
#else
#error unsupported loader architecture
#endif
.section .note.GNU-stack,"",%progbits
ASM
cflags=(-O2 -fPIC -nostdlib -ffreestanding -fno-stack-protector)
dso() { "$cc" "${cflags[@]}" -shared "$@"; }
app() {
    "$cc" "${cflags[@]}" -pie -Wl,--dynamic-linker,"$interp",--export-dynamic,--allow-shlib-undefined \
        start.S main.c "$@" -o bundle/program
}
expect() {
    local want=$1 got=0
    shift
    (cd elsewhere; env -u LD_LIBRARY_PATH "$@" ../bundle/program) || got=$?
    if [[ $got != "$want" ]]; then echo "$case_name: expected $want, got $got" >&2; exit 1; fi
}
echo 'int leaf(void){return VALUE;}' > leaf.c
echo 'extern int leaf(void); int branch(void){return leaf();}' > branch.c
echo 'extern int branch(void); int probe(void){return branch();}' > main.c
dso -Wl,-soname,libleaf.so -DVALUE=17 leaf.c -o bundle/lib/sub/libleaf.so
dso -Wl,-soname,libleaf.so -DVALUE=31 leaf.c -o bundle/alt/libleaf.so
branch() {
    dso -Wl,-soname,libbranch.so branch.c -Lbundle/lib/sub -lleaf "$@" -o bundle/lib/libbranch.so
}
for origin in '$ORIGIN' '${ORIGIN}'; do
    case_name="nested RUNPATH $origin"
    branch -Wl,-rpath,"$origin/sub"
    app -Lbundle/lib -lbranch -Wl,-rpath,'$ORIGIN/lib'
    expect 17
    expect 31 'LD_LIBRARY_PATH=$ORIGIN/alt'
done
branch
case_name="inherited RPATH beats environment"
app -Lbundle/lib -lbranch -Wl,--disable-new-dtags,-rpath,'$ORIGIN/lib:$ORIGIN/lib/sub'
expect 17 'LD_LIBRARY_PATH=$ORIGIN/alt'
case_name="main RUNPATH is direct only"
app -Lbundle/lib -lbranch -Wl,-rpath,'$ORIGIN/lib:$ORIGIN/lib/sub'
expect 127
expect 31 'LD_LIBRARY_PATH=$ORIGIN/alt'
case_name="requester's RUNPATH suppresses ancestor RPATH"
branch -Wl,-rpath,'$ORIGIN/absent'
app -Lbundle/lib -lbranch -Wl,--disable-new-dtags,-rpath,'$ORIGIN/lib:$ORIGIN/lib/sub'
expect 127
case_name="exact pathname dependencies with same basename"
echo 'int a(void){return 9;}' > a.c
echo 'int b(void){return 4;}' > b.c
dso -Wl,-soname,'$ORIGIN/a/libsame.so' a.c -o bundle/a/libsame.so
dso -Wl,-soname,'${ORIGIN}/b/libsame.so' b.c -o bundle/b/libsame.so
echo 'extern int a(void),b(void); int probe(void){return a()+b();}' > main.c
app bundle/a/libsame.so bundle/b/libsame.so
expect 13
case_name="missing pathname must not fall back to basename"
mv bundle/b/libsame.so bundle/alt/libsame.so
expect 127 'LD_LIBRARY_PATH=$ORIGIN/alt'
case_name="two names for the same file run its initializer once"
echo 'extern void record(void); __attribute__((constructor)) static void init(void){record();}' > a.c
dso a.c -o bundle/a/libonce.so
cp bundle/a/libonce.so bundle/b/libalias.so
echo 'static int n; void record(void){++n;} int probe(void){return n;}' > main.c
app -Wl,--no-as-needed "$work/bundle/a/libonce.so" "$work/bundle/b/libalias.so"
rm bundle/b/libalias.so
ln bundle/a/libonce.so bundle/b/libalias.so
expect 1
