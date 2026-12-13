/* Native AArch64 GNU2 TLS descriptor bridge. Spec-derived, not a C ABI entry.
 * X0 -> (entry, argument); return X0 = TLS address - tpidr_el0.
 * Preserve every other GPR (X1..X30), NZCV flags, FPSR/FPCR, and all 32 SIMD/FP
 * registers (Q0..Q31) so ordinary C/Rust dynamic TLS materialization may run
 * transparently on a thread's first access to a dlopen'd DSO.
 *
 * Opens with `hint #34` (`bti c`) for ARMv8.5-BTI indirect-call compatibility.
 */
.text
.p2align 4
.globl frankenlibc_native_tlsdesc
.hidden frankenlibc_native_tlsdesc
.type frankenlibc_native_tlsdesc, %function
frankenlibc_native_tlsdesc:
    .cfi_startproc
    hint #34
    sub sp, sp, #704
    .cfi_def_cfa_offset 704
    stp x29, x30, [sp, #0]
    .cfi_offset x29, -704
    .cfi_offset x30, -696
    mov x29, sp
    .cfi_def_cfa_register x29
    stp x1, x2, [sp, #16]
    stp x3, x4, [sp, #32]
    stp x5, x6, [sp, #48]
    stp x7, x8, [sp, #64]
    stp x9, x10, [sp, #80]
    stp x11, x12, [sp, #96]
    stp x13, x14, [sp, #112]
    stp x15, x16, [sp, #128]
    stp x17, x18, [sp, #144]
    mrs x1, nzcv
    mrs x2, fpsr
    stp x1, x2, [sp, #160]
    mrs x3, fpcr
    str x3, [sp, #176]
    stp q0, q1, [sp, #192]
    stp q2, q3, [sp, #224]
    stp q4, q5, [sp, #256]
    stp q6, q7, [sp, #288]
    stp q8, q9, [sp, #320]
    stp q10, q11, [sp, #352]
    stp q12, q13, [sp, #384]
    stp q14, q15, [sp, #416]
    stp q16, q17, [sp, #448]
    stp q18, q19, [sp, #480]
    stp q20, q21, [sp, #512]
    stp q22, q23, [sp, #544]
    stp q24, q25, [sp, #576]
    stp q26, q27, [sp, #608]
    stp q28, q29, [sp, #640]
    stp q30, q31, [sp, #672]

    ldr x0, [x0, #8]
    bl {resolver}
    mrs x1, tpidr_el0
    sub x0, x0, x1

    ldp q0, q1, [sp, #192]
    ldp q2, q3, [sp, #224]
    ldp q4, q5, [sp, #256]
    ldp q6, q7, [sp, #288]
    ldp q8, q9, [sp, #320]
    ldp q10, q11, [sp, #352]
    ldp q12, q13, [sp, #384]
    ldp q14, q15, [sp, #416]
    ldp q16, q17, [sp, #448]
    ldp q18, q19, [sp, #480]
    ldp q20, q21, [sp, #512]
    ldp q22, q23, [sp, #544]
    ldp q24, q25, [sp, #576]
    ldp q26, q27, [sp, #608]
    ldp q28, q29, [sp, #640]
    ldp q30, q31, [sp, #672]
    ldr x3, [sp, #176]
    msr fpcr, x3
    ldp x1, x2, [sp, #160]
    msr fpsr, x2
    msr nzcv, x1
    ldp x1, x2, [sp, #16]
    ldp x3, x4, [sp, #32]
    ldp x5, x6, [sp, #48]
    ldp x7, x8, [sp, #64]
    ldp x9, x10, [sp, #80]
    ldp x11, x12, [sp, #96]
    ldp x13, x14, [sp, #112]
    ldp x15, x16, [sp, #128]
    ldp x17, x18, [sp, #144]
    ldp x29, x30, [sp, #0]
    add sp, sp, #704
    .cfi_def_cfa sp, 0
    .cfi_restore x29
    .cfi_restore x30
    ret
    .cfi_endproc
.size frankenlibc_native_tlsdesc, . - frankenlibc_native_tlsdesc

.p2align 4
.globl frankenlibc_native_tlsdesc_static
.hidden frankenlibc_native_tlsdesc_static
.type frankenlibc_native_tlsdesc_static, %function
frankenlibc_native_tlsdesc_static:
    .cfi_startproc
    hint #34
    ldr x0, [x0, #8]
    ret
    .cfi_endproc
.size frankenlibc_native_tlsdesc_static, . - frankenlibc_native_tlsdesc_static
