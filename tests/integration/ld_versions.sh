#!/usr/bin/env bash
# Compare named ELF function, data, and TLS versions using the native GNU
# interpreter and a caller-supplied ld-frankenlibc. Each ELF is freestanding.
set -euo pipefail
candidate=$(realpath "${1:?usage: ld_versions.sh /path/to/ld-frankenlibc.so}")
host=$(readelf -lW /bin/sh | sed -n 's/.*Requesting program interpreter: \(.*\)]/\1/p')
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cc=${CC:-cc}
cflags=(-std=gnu11 -O2 -Wall -Wextra -Werror -fPIC -nostdlib)

cat > provider.c <<'C'
int old_call(void) { return 17; }
int new_call(void) { return 23; }
int old_data = 31, new_data = 41;
__thread int old_tls = 47, new_tls = 53;
int optional_impl(void) { return 61; }

#if defined(WRONG_CALL)
__asm__(".symver old_call,answer@THREE");
#else
__asm__(".symver old_call,answer@ONE");
#endif
__asm__(".symver new_call,answer@@TWO");
__asm__(".symver old_data,payload@ONE");
__asm__(".symver new_data,payload@@TWO");
__asm__(".symver old_tls,thread_value@ONE");
__asm__(".symver new_tls,thread_value@@TWO");
#if defined(WRONG_OPTIONAL)
__asm__(".symver optional_impl,optional@@THREE");
#else
__asm__(".symver optional_impl,optional@@ONE");
#endif
C
cat > versions.map <<'MAP'
ONE { global: answer; payload; thread_value; optional; };
TWO { global: answer; payload; thread_value; } ONE;
THREE { global: answer; optional; local: *; } TWO;
MAP

cat > consumer.c <<'C'
extern int answer(void), old_answer(void);
extern int optional_one(void) __attribute__((weak));
extern int payload, payload_one;
extern __thread int thread_value, thread_one;
__asm__(".symver old_answer,answer@ONE");
__asm__(".symver payload_one,payload@ONE");
__asm__(".symver thread_one,thread_value@ONE");
__asm__(".symver optional_one,optional@ONE");
__attribute__((used)) static int check(void) {
    if (answer() != 23 || old_answer() != 17) return 21;
    if (payload != 41 || payload_one != 31) return 22;
    if (thread_value != 53 || thread_one != 47) return 23;
    payload_one = 32;
    thread_one = 48;
    if (payload != 41 || thread_value != 53) return 24;
#ifdef ABSENT_OPTIONAL
    if (optional_one) return 25;
#else
    if (!optional_one || optional_one() != 61) return 26;
#endif
    return 0;
}
#if defined(__x86_64__)
__asm__(".text\n.global _start\n_start:\ncall check\nmov %eax,%edi\nmov $60,%eax\nsyscall");
#elif defined(__aarch64__)
__asm__(".text\n.global _start\n_start:\nbl check\nmov x8,#93\nsvc #0");
#else
#error unsupported ELF64 target
#endif
C

for hash in gnu sysv; do
    linkflags=(-Wl,--hash-style="$hash")
    for variant in good wrong_call wrong_optional; do
        macro=()
        case $variant in
            wrong_call) macro=(-DWRONG_CALL) ;;
            wrong_optional) macro=(-DWRONG_OPTIONAL) ;;
        esac
        mkdir -p "$variant"
        "$cc" "${cflags[@]}" "${linkflags[@]}" -shared "${macro[@]}" provider.c \
            -Wl,-soname,libversions.so,--version-script,versions.map -o "$variant/libversions.so"
    done
    # Same SONAME and symbols, but the linked provider no longer advertises ONE.
    # Diagnose the missing version even before ordinary symbol relocation.
    mkdir -p missing_node
    sed 's/ONE/LEGACY/g' provider.c > missing_node/provider.c
    sed 's/ONE/LEGACY/g' versions.map > missing_node/versions.map
    "$cc" "${cflags[@]}" "${linkflags[@]}" -shared missing_node/provider.c \
        -Wl,-soname,libversions.so,--version-script,missing_node/versions.map -o missing_node/libversions.so
    for interp in "$host" "$candidate"; do
        for variant in good wrong_call wrong_optional missing_node; do
            macro=()
            if [[ $variant == wrong_optional ]]; then macro=(-DABSENT_OPTIONAL); fi
            "$cc" "${cflags[@]}" "${linkflags[@]}" -pie -ftls-model=initial-exec \
                "${macro[@]}" consumer.c -Lgood -lversions \
                -Wl,-z,now,--dynamic-linker,"$interp" -o consumer
            status=0
            env -u LD_PRELOAD LD_LIBRARY_PATH="$PWD/$variant" ./consumer 2>diagnostic || status=$?
            if [[ $variant == wrong_call ]]; then expected=127; else expected=0; fi
            if [[ $variant == missing_node ]]; then
                if [[ $status == 0 ]] || ! grep -q 'ONE' diagnostic; then
                    cat diagnostic >&2
                    echo "FAIL $hash $variant $interp: missing version diagnostic" >&2
                    exit 1
                fi
            elif [[ $status != "$expected" ]]; then
                cat diagnostic >&2
                echo "FAIL $hash $variant $interp: exit $status, expected $expected" >&2
                exit 1
            fi
            echo "PASS $hash $variant $interp"
        done
    done
done

# When lld is available, verify packed VERDEF/VERNEED auxiliary pools
# (VERNEEDNUM == 2 where vn_aux > vn_next, as emitted by lld/gold/mold).
if command -v ld.lld >/dev/null 2>&1; then
    cat > provider2.c <<'C'
int second_call(void) { return 73; }
__asm__(".symver second_call,second_answer@@SECOND_V1");
C
    cat > versions2.map <<'MAP'
SECOND_V1 { global: second_answer; local: *; };
MAP
    cat > consumer_lld.c <<'C'
extern int answer(void), old_answer(void), second_answer(void);
__asm__(".symver old_answer,answer@ONE");
__attribute__((used)) static int check_lld(void) {
    if (answer() != 23 || old_answer() != 17 || second_answer() != 73) return 41;
    return 0;
}
#if defined(__x86_64__)
__asm__(".text\n.global _start\n_start:\ncall check_lld\nmov %eax,%edi\nmov $60,%eax\nsyscall");
#elif defined(__aarch64__)
__asm__(".text\n.global _start\n_start:\nbl check_lld\nmov x8,#93\nsvc #0");
#endif
C
    mkdir -p lld_good
    "$cc" -fuse-ld=lld "${cflags[@]}" -shared provider.c \
        -Wl,-soname,libversions.so,--version-script,versions.map -o lld_good/libversions.so
    "$cc" -fuse-ld=lld "${cflags[@]}" -shared provider2.c \
        -Wl,-soname,libversions2.so,--version-script,versions2.map -o lld_good/libversions2.so
    for interp in "$host" "$candidate"; do
        "$cc" -fuse-ld=lld "${cflags[@]}" -pie consumer_lld.c -Llld_good -lversions -lversions2 \
            -Wl,-z,now,--dynamic-linker,"$interp" -o consumer_lld
        status=0
        env -u LD_PRELOAD LD_LIBRARY_PATH="$PWD/lld_good" ./consumer_lld 2>diagnostic || status=$?
        if [[ $status != 0 ]]; then
            cat diagnostic >&2
            echo "FAIL lld packed-verneed $interp: exit $status" >&2
            exit 1
        fi
        echo "PASS lld packed-verneed $interp"
    done
fi
