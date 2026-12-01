//! Publish the initial static TLS layout to the standalone libc. The consumer
//! finds this vendor note in the kernel's AT_BASE image. The note and its table
//! have no dynamic symbol, so application symbol interposition cannot select a
//! different provider. Each image address refers to its original, relocated
//! PT_TLS template, never to a particular thread's mutable TLS block.

use super::{LoadedObj, MAX_OBJECTS};
use core::mem::{MaybeUninit, size_of};
use core::sync::atomic::{AtomicUsize, Ordering};

#[repr(C)]
struct Module {
    modid: usize,
    image: usize,
    filesz: usize,
    memsz: usize,
    align: usize,
    first_byte_offset: usize,
}

#[repr(C)]
struct Table {
    count: AtomicUsize,
    modules: [MaybeUninit<Module>; MAX_OBJECTS],
}

// usize::MAX distinguishes pre-publication from a completed empty table.
static mut TABLE: Table = Table {
    count: AtomicUsize::new(usize::MAX),
    modules: [const { MaybeUninit::uninit() }; MAX_OBJECTS],
};

// ELF64 note: owner "FrankenLibC", type 1. The 16-byte descriptor contains
// the ABI version, record size, and a signed displacement from the address of
// the displacement itself. Linkers resolve the displacement without a dynamic
// relocation; it works at any interpreter load bias. SHF_GNU_RETAIN keeps the
// allocated note when linking the interpreter with --gc-sections.
core::arch::global_asm!(
    ".pushsection .note.frankenlibc.tls,\"aR\",%note",
    ".balign 4",
    ".long 12, 16, 1",
    ".asciz \"FrankenLibC\"",
    ".balign 4",
    ".long 1, {entry_size}",
    ".quad {table} - .",
    ".popsection",
    entry_size = const size_of::<Module>(),
    table = sym TABLE,
);

/// Called once by the initial thread, after all relocations and before preinit.
pub(super) unsafe fn publish(objects: &[LoadedObj]) {
    let table = &raw mut TABLE;
    let modules = (&raw mut (*table).modules).cast::<Module>();
    let mut count = 0;
    for obj in objects {
        if obj.tls_modid == 0 {
            continue;
        }
        // setup_initial_tls assigned consecutive IDs in object load order.
        modules.add(obj.tls_modid - 1).write(Module {
            modid: obj.tls_modid,
            image: if obj.tls_filesz == 0 {
                0
            } else {
                obj.tls_vaddr
            },
            filesz: obj.tls_filesz,
            memsz: obj.tls_memsz,
            align: obj.tls_align,
            first_byte_offset: obj.tls_p_vaddr % obj.tls_align,
        });
        count += 1;
    }
    (*table).count.store(count, Ordering::Release);
}
