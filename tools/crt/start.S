/* Linux ELF64 process entry for a dynamically linked C executable.
 * The interpreter restores the kernel stack and supplies its finalizer.
 * Modern __libc_start_main finds the executable's init array via auxv.
 */
.text
.globl _start
.type _start,%function
.p2align 4
_start:
.cfi_startproc
#if defined(__x86_64__) && !defined(__ILP32__)
    .cfi_undefined rip
    endbr64
    xor %ebp, %ebp
    mov %rdx, %r9                 /* rtld_fini */
    mov (%rsp), %rsi              /* argc */
    lea 8(%rsp), %rdx             /* argv */
    and $-16, %rsp
    pushq $0                      /* padding; align before call */
    push %rsp                     /* GNU stack_end points to the padding */
    xor %ecx, %ecx                /* legacy init */
    xor %r8d, %r8d                /* legacy fini */
    mov main@GOTPCREL(%rip), %rdi
    call *__libc_start_main@GOTPCREL(%rip)
    ud2
#elif defined(__aarch64__) && !defined(__ILP32__)
    .cfi_undefined x30
    hint #38                      /* BTI jc */
    mov x29, xzr
    mov x30, xzr
    mov x5, x0                    /* rtld_fini */
    mov x6, sp                    /* initial stack boundary */
    ldr x1, [sp]                  /* argc */
    add x2, sp, #8                /* argv */
    mov x3, xzr                   /* legacy init */
    mov x4, xzr                   /* legacy fini */
    adrp x0, :got:main
    ldr x0, [x0, :got_lo12:main]
    bl __libc_start_main
    brk #0
#else
#error "FrankenLibC CRT requires Linux x86-64 or AArch64 LP64"
#endif
.cfi_endproc
.size _start, .-_start
.section .note.GNU-stack,"",%progbits
