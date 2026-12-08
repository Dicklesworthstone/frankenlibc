/* The DSO and PIE have a local pointer table in read-only data. The executable
   segment also embeds a symbol address on an intentionally unaligned boundary. */
#if defined(__x86_64__)
# define loadaddr(label, reg) lea label(%rip), reg
#endif
#ifdef PROVIDER
# define local_slots provider_slots
# define text_slot provider_text
# define local_value provider_value
#else
# define local_slots main_slots
# define text_slot main_text
# define local_value main_value
#endif

.data
local_value: .quad 39
#ifndef PROVIDER
.global shared_value
shared_value: .quad 42
#endif

.section .rodata
.balign 8
local_slots:
.rept 9
.quad local_value
.endr

.text
.balign 8
.byte 0
text_slot: .quad shared_value
.balign 4
#ifdef PROVIDER
.global provider
provider:
#if defined(__x86_64__)
    loadaddr(local_slots, %rax)
    loadaddr(text_slot, %rdx)
    ret
#elif defined(__aarch64__)
    adr x0, local_slots
    adr x1, text_slot
    ret
#endif
#else
.global _start
_start:
#if defined(__x86_64__)
    call provider@PLT
    push %rdx
    push %rax
    loadaddr(text_slot, %rdx)
    push %rdx
    loadaddr(local_slots, %rax)
    push %rax
    /* Send the addresses of both objects' tables to the parent. */
    mov $1, %eax
    mov $1, %edi
    mov %rsp, %rsi
    mov $32, %edx
    syscall
    /* Wait for the parent to inspect the actual kernel page permissions. */
    xor %eax, %eax
    xor %edi, %edi
    mov $1, %edx
    sub $8, %rsp
    mov %rsp, %rsi
    syscall
    mov $60, %eax
    xor %edi, %edi
    syscall
#elif defined(__aarch64__)
    bl provider
    stp x0, x1, [sp, #-16]!
    adr x0, local_slots
    adr x1, text_slot
    stp x0, x1, [sp, #-16]!
    mov x8, #64
    mov x0, #1
    mov x1, sp
    mov x2, #32
    svc 0
    mov x8, #63
    mov x0, #0
    mov x2, #1
    svc 0
    mov x8, #93
    mov x0, #0
    svc 0
#endif
#endif
.section .note.GNU-stack,""
