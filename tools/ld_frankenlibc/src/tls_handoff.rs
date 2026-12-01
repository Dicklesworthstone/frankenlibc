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

/// Install the TLS resolver (type 2) and startup object getter (type 3). Only a recognized
/// descriptor inside this very object can name one of its own writable slots.
pub(super) unsafe fn install_resolver(base: usize, headers: &[super::Elf64Phdr]) {
    const PT_NOTE: u32 = 4;
    let contains = |offset: usize, len: usize, writable: bool| {
        headers.iter().any(|ph| {
            let (flag, size) = if writable {
                (super::PF_W, ph.p_memsz)
            } else {
                (super::PF_R, ph.p_filesz)
            };
            ph.p_type == super::PT_LOAD
                && ph.p_flags & flag != 0
                && offset
                    .checked_sub(ph.p_vaddr as usize)
                    .and_then(|delta| delta.checked_add(len))
                    .is_some_and(|end| end <= size as usize)
        })
    };
    for ph in headers.iter().filter(|ph| ph.p_type == PT_NOTE) {
        let (offset, len) = (ph.p_vaddr as usize, ph.p_filesz as usize);
        if !contains(offset, len, false) || len > isize::MAX as usize {
            continue;
        }
        let mut notes =
            unsafe { core::slice::from_raw_parts(base.wrapping_add(offset) as *const u8, len) };
        while let Some((header, fields)) = notes.split_at_checked(12) {
            let word = |at: usize| u32::from_ne_bytes(header[at..at + 4].try_into().unwrap());
            let namesz = word(0) as usize;
            let descsz = word(4) as usize;
            let Some((name, rest)) = fields.split_at_checked(namesz.next_multiple_of(4)) else {
                break;
            };
            let Some((desc, rest)) = rest.split_at_checked(descsz.next_multiple_of(4)) else {
                break;
            };
            notes = rest;
            if namesz != 12 || &name[..namesz] != b"FrankenLibC\0" || descsz != 16 {
                continue;
            }
            if u32::from_ne_bytes(desc[0..4].try_into().unwrap()) != 1
                || u32::from_ne_bytes(desc[4..8].try_into().unwrap()) as usize != size_of::<usize>()
            {
                continue;
            }
            let function = match word(8) {
                2 => super::__tls_get_addr as *const () as usize,
                3 => super::debug_map::startup_map_v1 as *const () as usize,
                _ => continue,
            };
            let displacement = isize::from_ne_bytes(desc[8..16].try_into().unwrap());
            let from = desc[8..].as_ptr() as usize;
            let Some(slot) = from.checked_add_signed(displacement) else {
                continue;
            };
            if !slot.is_multiple_of(core::mem::align_of::<AtomicUsize>())
                || !contains(slot.wrapping_sub(base), size_of::<usize>(), true)
            {
                continue;
            }
            let cell = unsafe { &*(slot as *const AtomicUsize) };
            // A valid v1 cell starts at zero and carries no dynamic relocations.
            let _ = cell.compare_exchange(
                0,
                function,
                Ordering::Release,
                Ordering::Relaxed,
            );
        }
    }
}
