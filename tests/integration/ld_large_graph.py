"""Kernel-launch an executable with 40 direct DT_NEEDED entries and initial TLS DSOs."""
import os
from pathlib import Path
import re
import resource
import shlex
import subprocess
import sys
import tempfile


MODULES = 40


def main():
    candidate = Path(sys.argv[1]).resolve(strict=True)
    headers = subprocess.check_output(["readelf", "-lW", sys.executable], text=True)
    oracle = re.search(r"Requesting program interpreter: ([^\]]+)", headers).group(1)
    cc = shlex.split(os.environ.get("CC", "cc"))
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "provider.c").write_text("""
extern void record(int id, int initial);
static __thread volatile int state = MODULE + 101;
__attribute__((constructor)) static void initialize(void) {
    record(MODULE, state);
    state += 1000;
}
#if MODULE == LAST
int late_value(void) { return state; }
#endif
""")
        (root / "main.c").write_text("""
extern int late_value(void);
unsigned char trace[MODULES];
static unsigned char seen[MODULES];
static int count, broken;
void record(int id, int initial) {
    if (id < 0 || id >= MODULES || count == MODULES) {
        broken = 1;
        return;
    }
    if (seen[id]++ != 0 || initial != id + 101)
        broken = 1;
    trace[count++] = (unsigned char)id;
}
int check(void) {
    return broken || count != MODULES || late_value() != LAST + 1101;
}
""")
        (root / "start.S").write_text("""
.equ module_count, MODULES
.globl _start
_start:
#if defined(__x86_64__)
    call check
    test %eax, %eax
    jne 1f
    mov $1, %eax
    mov $1, %edi
    lea trace(%rip), %rsi
    mov $module_count, %edx
    syscall
    cmp $module_count, %eax
    setne %al
    movzbl %al, %eax
1:  mov %eax, %edi
    mov $60, %eax
    syscall
#elif defined(__aarch64__)
    bl check
    cbnz w0, 1f
    mov x0, #1
    adrp x1, trace
    add x1, x1, :lo12:trace
    mov x2, #module_count
    mov x8, #64
    svc #0
    cmp x0, #module_count
    cset w0, ne
1:  mov x8, #93
    svc #0
#endif
.section .note.GNU-stack,"",%progbits
""")

        def build(*args):
            subprocess.run([*cc, "-nostdlib", f"-DLAST={MODULES - 1}",
                            f"-DMODULES={MODULES}", *args], cwd=root, check=True)

        def small_stack():
            _, hard = resource.getrlimit(resource.RLIMIT_STACK)
            limit = 256 * 1024 if hard == resource.RLIM_INFINITY else min(256 * 1024, hard)
            resource.setrlimit(resource.RLIMIT_STACK, (limit, hard))

        libraries = []
        for i in range(MODULES):
            name = f"libmany{i:02}.so"
            build("-fPIC", "-ftls-model=initial-exec", "-shared", f"-DMODULE={i}",
                  "provider.c", f"-Wl,-soname,{name}", "-o", name)
            libraries.append(f"-l:{name}")

        traces = []
        for loader in (oracle, candidate):
            build("-fPIE", "-pie", "-rdynamic", "main.c", "start.S", "-L.",
                  "-Wl,--no-as-needed", *libraries, "-Wl,-rpath,$ORIGIN",
                  f"-Wl,--dynamic-linker,{loader}", "-o", "program")
            dynamic = subprocess.check_output(["readelf", "-dW", "program"], cwd=root, text=True)
            assert dynamic.count("(NEEDED)") == MODULES
            traces.append(subprocess.check_output([str(root / "program")], cwd=root,
                                                  timeout=10, preexec_fn=small_stack))
        assert sorted(traces[0]) == list(range(MODULES))
        assert traces[0] == traces[1], (list(traces[0]), list(traces[1]))
        print(f"PASS {MODULES} direct DSOs, initial TLS, constructor order and late symbol")


if __name__ == "__main__":
    main()
