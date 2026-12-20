//! Read the startup TLS table from the ELF interpreter selected by the kernel
//! or the owned startup-map handoff after direct interpreter invocation.
//! Only the privately named PT_NOTE describes this ABI; other loaders use the
//! existing standalone discovery path.
use core::{mem::size_of, ptr, slice};
use frankenlibc_core::pthread::thread::StaticTlsModule;
use libc::{EINVAL, Elf64_Ehdr, Elf64_Phdr};

use crate::startup_tls_resolver::{StartupMapObject, startup_map_provider};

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
/// A zero base uses only the trusted loader-installed startup-map getter.
/// The interpreter owns its ELF headers, PT_LOAD mappings and, when it
/// advertises the private ABI, its process-lifetime relocated TLS templates.
pub(super) unsafe fn modules(
    base: usize,
    out: &mut [StaticTlsModule],
) -> Result<Option<usize>, i32> {
    if base == 0 {
        // Direct invocation preserves GNU's AT_BASE=0 contract. The loader
        // still installs its noninterposed startup-map getter before any
        // relocation callbacks, so discover that getter's exact provider.
        // SAFETY: only the owned interpreter can install the getter.
        let Some((provider, head)) = (unsafe { startup_map_provider() }) else {
            return Ok(None);
        };
        // SAFETY: the installed getter owns immutable, process-lifetime
        // records and program headers once it publishes a non-null head.
        return unsafe { provider_modules(provider, head, out) };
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
    // SAFETY: the kernel-selected interpreter owns the checked header table.
    unsafe { modules_from_headers(base, phdrs, out) }
}

/// Follow only the owned map and select the image containing its registered
/// getter. A same-named note in an executable or another DSO cannot substitute
/// its table for the interpreter's. No ELF header is guessed from a load bias:
/// valid startup objects may have holes or omit mapped file headers entirely.
unsafe fn provider_modules(
    provider: usize,
    head: *const StartupMapObject,
    out: &mut [StaticTlsModule],
) -> Result<Option<usize>, i32> {
    // SAFETY: the owned getter publishes immutable, process-lifetime nodes.
    let head = unsafe { head.as_ref() }.ok_or(libc::EAGAIN)?;
    // SAFETY: the same lifetime guarantee applies to each successor.
    for object in unsafe { head.iter() } {
        if object.phdr.is_null()
            || !object.phdr.is_aligned()
            || object.phnum == 0
            || object.phnum > 4096
        {
            return Err(EINVAL);
        }
        // SAFETY: the owned record retains its complete, aligned PHDR table.
        let phdrs = unsafe { slice::from_raw_parts(object.phdr, object.phnum) };
        let contains_getter = phdrs.iter().any(|ph| {
            ph.p_type == libc::PT_LOAD
                && ph.p_flags & libc::PF_X != 0
                && object
                    .addr
                    .checked_add(ph.p_vaddr as usize)
                    .is_some_and(|start| {
                        provider >= start
                            && start
                                .checked_add(ph.p_memsz as usize)
                                .is_some_and(|end| provider < end)
                    })
        });
        if contains_getter {
            // A recognized owned provider must supply its TLS handoff; do not
            // silently fall back to a guessed module order on malformed data.
            return unsafe { modules_from_headers(object.addr, phdrs, out) }?
                .map(Some)
                .ok_or(EINVAL);
        }
    }
    // The getter was absent or the chain was malformed.
    Err(EINVAL)
}

unsafe fn modules_from_headers(
    base: usize,
    phdrs: &[Elf64_Phdr],
    out: &mut [StaticTlsModule],
) -> Result<Option<usize>, i32> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C)]
    struct Image {
        headers: [Elf64_Phdr; 2],
        note: [u8; 40],
        table: [usize; 1 + 2 * RECORD_WORDS],
        template: [u8; 8],
        code: [u8; 1],
    }

    fn image() -> Box<Image> {
        // SAFETY: Image consists solely of integer fields and byte arrays.
        let mut image: Box<Image> = Box::new(unsafe { core::mem::zeroed() });
        let base = ptr::from_ref(&*image) as usize;
        image.headers[0].p_type = libc::PT_LOAD;
        image.headers[0].p_flags = libc::PF_R | libc::PF_X;
        image.headers[0].p_memsz = size_of::<Image>() as u64;
        image.headers[0].p_filesz = size_of::<Image>() as u64;
        image.headers[1].p_type = libc::PT_NOTE;
        image.headers[1].p_vaddr = (image.note.as_ptr() as usize - base) as u64;
        image.headers[1].p_filesz = image.note.len() as u64;
        image.note[..4].copy_from_slice(&(OWNER.len() as u32).to_ne_bytes());
        image.note[4..8].copy_from_slice(&16u32.to_ne_bytes());
        image.note[8..12].copy_from_slice(&NOTE_TYPE.to_ne_bytes());
        image.note[12..24].copy_from_slice(OWNER);
        image.note[24..28].copy_from_slice(&1u32.to_ne_bytes());
        image.note[28..32]
            .copy_from_slice(&((RECORD_WORDS * size_of::<usize>()) as u32).to_ne_bytes());
        let displacement = (image.table.as_ptr() as usize)
            .wrapping_sub(image.note[32..].as_ptr() as usize) as isize;
        image.note[32..40].copy_from_slice(&displacement.to_ne_bytes());
        image.template = [1, 2, 3, 4, 5, 6, 7, 8];
        let first = image.template.as_ptr() as usize;
        let second = image.template[4..].as_ptr() as usize;
        image.table[0] = 2;
        image.table[1..7].copy_from_slice(&[1, first, 4, 8, 8, 0]);
        image.table[7..13].copy_from_slice(&[2, second, 4, 16, 16, 8]);
        image
    }

    fn object(image: &Image) -> StartupMapObject {
        StartupMapObject {
            addr: ptr::from_ref(image) as usize,
            name: c"test-object".as_ptr(),
            ld: ptr::null(),
            next: ptr::null(),
            prev: ptr::null(),
            phdr: image.headers.as_ptr(),
            phnum: image.headers.len(),
            tls_modid: 0,
            tls_offset: 0,
        }
    }

    fn empty_module() -> StaticTlsModule {
        StaticTlsModule {
            modid: 0,
            image: ptr::null(),
            filesz: 0,
            memsz: 0,
            align: 1,
            first_byte_offset: 0,
        }
    }

    #[test]
    fn foreign_interpreter_has_no_owned_handoff() {
        assert!(StartupMapObject::published().is_none());
        // SAFETY: libtest has no handoff notes. The readers must leave the
        // host's TLS and auxiliary vector alone when their slots are empty.
        unsafe {
            assert_eq!(modules(0, &mut []), Ok(None));
            assert!(crate::startup_tls_resolver::resolve(&[1, 0]).is_null());
            assert!(crate::startup_tls_resolver::startup_auxv().is_none());
        }
    }

    #[test]
    fn direct_invocation_selects_registered_getter_provider() {
        let actual = image();
        let mut foreign = image();
        // A fake note in the main executable must not override the owned
        // interpreter. It would fail the module-ID contract if inspected.
        foreign.table[1] = 99;
        let mut actual_record = object(&actual);
        let mut first = object(&foreign);
        actual_record.prev = ptr::from_ref(&first);
        first.next = ptr::from_ref(&actual_record);
        let mut modules = [empty_module(); 2];
        // SAFETY: both records, PHDRs, notes and templates remain live.
        let result = unsafe {
            provider_modules(
                actual.code.as_ptr() as usize,
                ptr::from_ref(&first),
                &mut modules,
            )
        };
        assert_eq!(result, Ok(Some(2)));
        assert_eq!(modules[0].modid, 1);
        assert_eq!(modules[0].image, actual.template.as_ptr());
        assert_eq!(
            (modules[0].filesz, modules[0].memsz, modules[0].align),
            (4, 8, 8)
        );
        assert_eq!(modules[1].modid, 2);
        assert_eq!(modules[1].image, actual.template[4..].as_ptr());
        assert_eq!(
            (
                modules[1].memsz,
                modules[1].align,
                modules[1].first_byte_offset
            ),
            (16, 16, 8)
        );
    }

    #[test]
    fn direct_invocation_does_not_fall_back_before_publication() {
        let mut modules = [empty_module(); 2];
        // SAFETY: a null head represents an installed but unpublished getter.
        assert_eq!(
            unsafe { provider_modules(1, ptr::null(), &mut modules) },
            Err(libc::EAGAIN)
        );
        let mut image = image();
        image.table[0] = usize::MAX;
        let record = object(&image);
        // SAFETY: the table contains the loader's unpublished sentinel.
        assert_eq!(
            unsafe {
                provider_modules(
                    image.code.as_ptr() as usize,
                    ptr::from_ref(&record),
                    &mut modules,
                )
            },
            Err(libc::EAGAIN)
        );
    }

    #[test]
    fn direct_invocation_rejects_inconsistent_tables_and_small_outputs() {
        let mut image = image();
        let record = object(&image);
        let provider = image.code.as_ptr() as usize;
        let mut modules = [empty_module(); 2];
        // SAFETY: the live image describes two entries; the output holds one.
        assert_eq!(
            unsafe { provider_modules(provider, ptr::from_ref(&record), &mut modules[..1]) },
            Err(EINVAL)
        );
        image.table[7] = 1;
        // SAFETY: the input is live but its duplicate module ID is invalid.
        assert_eq!(
            unsafe { provider_modules(provider, ptr::from_ref(&record), &mut modules) },
            Err(EINVAL)
        );
        image.table[7] = 2;
        image.note[8..12].copy_from_slice(&2u32.to_ne_bytes());
        // SAFETY: the live provider advertises no recognized TLS table.
        assert_eq!(
            unsafe { provider_modules(provider, ptr::from_ref(&record), &mut modules) },
            Err(EINVAL)
        );
    }

    #[test]
    fn direct_invocation_finds_provider_beyond_old_map_limits() {
        let foreign = image();
        let actual = image();
        let mut records: Vec<_> = (0..4096).map(|_| object(&foreign)).collect();
        records.push(object(&actual));
        let base = records.as_mut_ptr();
        for i in 1..records.len() {
            records[i - 1].next = base.wrapping_add(i);
            records[i].prev = base.wrapping_add(i - 1);
        }
        let provider = actual.code.as_ptr() as usize;
        let mut modules = [empty_module(); 2];
        // SAFETY: all records, headers and templates are live, and the vector
        // has its final size before any link is installed.
        let found = unsafe { provider_modules(provider, base, &mut modules) };
        assert_eq!(found, Ok(Some(2)));
        assert_eq!(modules[1].image, actual.template[4..].as_ptr());

        // A cycle starting partway down the chain must not repeat any node.
        records[519].next = base.wrapping_add(513);
        // SAFETY: the back edge still points into the live, fixed vector.
        let objects = unsafe { records[0].iter() };
        assert_eq!(objects.take(521).count(), 520);
        records[519].next = base.wrapping_add(520);
        records[520].prev = ptr::null();
        // SAFETY: the bad backlink is only compared, never dereferenced.
        let broken = unsafe { provider_modules(provider, base, &mut modules) };
        assert_eq!(broken, Err(EINVAL));
    }

    #[test]
    fn direct_invocation_rejects_unknown_provider_and_cyclic_map() {
        let image = image();
        let mut record = object(&image);
        let mut modules = [empty_module(); 2];
        // SAFETY: this finite map contains no image owning the supplied PC.
        assert_eq!(
            unsafe { provider_modules(usize::MAX, ptr::from_ref(&record), &mut modules) },
            Err(EINVAL)
        );
        record.next = ptr::from_ref(&record);
        // SAFETY: the cycle contains a live record; traversal must be bounded.
        assert_eq!(
            unsafe { provider_modules(usize::MAX, ptr::from_ref(&record), &mut modules) },
            Err(EINVAL)
        );
        record.phdr = ptr::null();
        // SAFETY: malformed record fields are rejected before dereferencing.
        assert_eq!(
            unsafe {
                provider_modules(
                    image.code.as_ptr() as usize,
                    ptr::from_ref(&record),
                    &mut modules,
                )
            },
            Err(EINVAL)
        );
    }

    #[test]
    fn direct_invocation_accepts_completed_empty_tls_table() {
        let mut image = image();
        image.table[0] = 0;
        let record = object(&image);
        // SAFETY: the immutable table has been published with no TLS modules.
        assert_eq!(
            unsafe {
                provider_modules(
                    image.code.as_ptr() as usize,
                    ptr::from_ref(&record),
                    &mut [],
                )
            },
            Ok(Some(0))
        );
    }
}
