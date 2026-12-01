//! Read the startup TLS table from the ELF interpreter selected by the kernel.
//! Only the privately named PT_NOTE describes this ABI; other loaders use the
//! existing standalone discovery path.
use core::{mem::size_of, ptr, slice};
use frankenlibc_core::pthread::thread::StaticTlsModule;
use libc::{EINVAL, Elf64_Ehdr, Elf64_Phdr};

const OWNER: &[u8] = b"FrankenLibC\0";
const NOTE_TYPE: u32 = 1;
const RECORD_WORDS: usize = 6;

fn word(bytes: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        bytes.get(pos..pos.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn align4(value: usize) -> Option<usize> {
    value.checked_add(3).map(|v| v & !3)
}

fn readable(base: usize, phdrs: &[Elf64_Phdr], address: usize, size: usize) -> bool {
    let Some(end) = address.checked_add(size) else {
        return false;
    };
    phdrs.iter().any(|p| {
        p.p_type == libc::PT_LOAD
            && p.p_flags & libc::PF_R != 0
            && base.checked_add(p.p_vaddr as usize).is_some_and(|start| {
                start <= address
                    && start
                        .checked_add(p.p_memsz as usize)
                        .is_some_and(|limit| end <= limit)
            })
    })
}

// A foreign PT_NOTE may use its own alignment convention. Ignore an
// unrecognized segment if its records cannot be consumed as ELF32 notes.
fn table_address(bytes: &[u8]) -> Result<Option<usize>, i32> {
    let mut pos = 0;
    while bytes.len() - pos >= 12 {
        let namesz = word(bytes, pos).ok_or(EINVAL)? as usize;
        let descsz = word(bytes, pos + 4).ok_or(EINVAL)? as usize;
        let kind = word(bytes, pos + 8).ok_or(EINVAL)?;
        let name = pos + 12;
        let Some(name_end) = name.checked_add(namesz) else {
            break;
        };
        let Some(desc) = align4(name_end) else { break };
        if kind == NOTE_TYPE && bytes.get(name..name_end) == Some(OWNER) {
            if descsz != 16
                || word(bytes, desc) != Some(1)
                || word(bytes, desc + 4) != Some((RECORD_WORDS * size_of::<usize>()) as u32)
            {
                return Err(EINVAL);
            }
            let relative = bytes.get(desc + 8..desc + 16).ok_or(EINVAL)?;
            let displacement = isize::from_ne_bytes(relative.try_into().map_err(|_| EINVAL)?);
            return (relative.as_ptr() as usize)
                .checked_add_signed(displacement)
                .map(Some)
                .ok_or(EINVAL);
        }
        let Some(next) = desc.checked_add(descsz).and_then(align4) else {
            break;
        };
        if next > bytes.len() {
            break;
        }
        pos = next;
    }
    Ok(None)
}

/// Return the modules in the exact order installed into the initial DTV.
///
/// # Safety
/// A nonzero base must be the kernel's AT_BASE for the live interpreter.
/// The interpreter owns its ELF headers, PT_LOAD mappings and, when it
/// advertises the private ABI, its process-lifetime relocated TLS templates.
pub(super) unsafe fn modules(
    base: usize,
    out: &mut [StaticTlsModule],
) -> Result<Option<usize>, i32> {
    if base == 0 {
        return Ok(None);
    }
    let header = unsafe { ptr::read_unaligned(base as *const Elf64_Ehdr) };
    let stride = size_of::<Elf64_Phdr>();
    let offset = header.e_phoff as usize;
    let count = usize::from(header.e_phnum);
    // Bootstrap PHDR access within the interpreter's mapped first page.
    // An unrelated ELF layout (including static executables) has no handoff.
    if header.e_ident[..7] != *b"\x7fELF\x02\x01\x01"
        || header.e_type != libc::ET_DYN
        || usize::from(header.e_phentsize) != stride
        || count == 0
        || !offset.is_multiple_of(core::mem::align_of::<Elf64_Phdr>())
        || offset
            .checked_add(count * stride)
            .is_none_or(|end| end > 4096)
    {
        return Ok(None);
    }
    let phdrs = unsafe { slice::from_raw_parts((base + offset) as *const Elf64_Phdr, count) };
    for note in phdrs.iter().filter(|p| p.p_type == libc::PT_NOTE) {
        let Some(address) = base.checked_add(note.p_vaddr as usize) else {
            continue;
        };
        let len = note.p_filesz as usize;
        if !readable(base, phdrs, address, len) || len > isize::MAX as usize {
            continue;
        }
        let bytes = unsafe { slice::from_raw_parts(address as *const u8, len) };
        let Some(table) = table_address(bytes)? else {
            continue;
        };
        if !table.is_multiple_of(size_of::<usize>())
            || !readable(base, phdrs, table, size_of::<usize>())
        {
            return Err(EINVAL);
        }
        let table = table as *const usize;
        // The loader publishes the complete immutable table before running
        // constructors. It may still be building it during early relocation.
        let n = unsafe { &*table.cast::<core::sync::atomic::AtomicUsize>() }
            .load(core::sync::atomic::Ordering::Acquire);
        if n == usize::MAX {
            return Err(libc::EAGAIN);
        }
        let dest = out.get_mut(..n).ok_or(EINVAL)?;
        let len = (1 + n * RECORD_WORDS) * size_of::<usize>();
        if !readable(base, phdrs, table as usize, len) {
            return Err(EINVAL);
        }
        for (i, entry) in dest.iter_mut().enumerate() {
            let [modid, image, filesz, memsz, align, residue] = unsafe {
                table
                    .add(1 + i * RECORD_WORDS)
                    .cast::<[usize; RECORD_WORDS]>()
                    .read()
            };
            if modid != i + 1
                || filesz > memsz
                || memsz == 0
                || !align.is_power_of_two()
                || residue >= align
                || (filesz != 0 && (image == 0 || image.checked_add(filesz).is_none()))
            {
                return Err(EINVAL);
            }
            *entry = StaticTlsModule {
                modid,
                image: image as *const u8,
                filesz,
                memsz,
                align,
                first_byte_offset: residue,
            };
        }
        return Ok(Some(n));
    }
    Ok(None)
}
