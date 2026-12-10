//! Unwind metadata lifetime for manually mapped native ELF objects.
//!
//! The process unwinder cannot discover these objects through the host link
//! map. Register their relocated, readable `.eh_frame` streams with the same
//! unwind runtime already linked by Rust. PT_GNU_EH_FRAME is authoritative;
//! section headers need not be present. This does not load a host DSO or add
//! a native symbol-provider fallback.
//!
//! Format: LSB "Exception Frames" / "Exception Handling Frame Header":
//! https://refspecs.linuxfoundation.org/LSB_5.0.0/LSB-Core-generic/LSB-Core-generic/ehframechpt.html
//! Ordinary streams require a bounded zero terminator. A narrow fallback
//! normalizes simple streams bounded by a following GNU property note and a
//! verified header table; unsupported metadata is rejected before publication.
//! This is not a general C++ unwind loader.

use std::ffi::c_void;

use frankenlibc_core::elf::{LoadedObject, ProgramType};

use super::{Mapping, map_layout::IMAGE_PAGE_SIZE, raw_syscall};

#[cfg(any(feature = "standalone", feature = "owned-unwind-stub"))]
use crate::owned_unwind_abi::{
    deregister_owned_frame as __deregister_frame, register_owned_frame as __register_frame,
};

#[cfg(not(any(feature = "standalone", feature = "owned-unwind-stub")))]
#[repr(C)]
struct DwarfEhBases {
    tbase: *const c_void,
    dbase: *const c_void,
    func: *const c_void,
}

#[cfg(not(any(feature = "standalone", feature = "owned-unwind-stub")))]
unsafe extern "C" {
    fn __register_frame(frame: *mut c_void);
    fn __deregister_frame(frame: *mut c_void);
}

#[cfg(not(any(feature = "standalone", feature = "owned-unwind-stub")))]
unsafe extern "C" {
    fn _Unwind_Find_FDE(pc: *const c_void, bases: *mut DwarfEhBases) -> *const c_void;
}

#[derive(Debug, Default)]
pub(super) struct Frames {
    start: usize,
    // Normalized records remain live until Drop has deregistered their address.
    _synthetic: Option<Mapping>,
}

impl Frames {
    /// Call after final relocation/protection and before public exposure.
    /// The owning DSO drops this guard before unmapping its image, including
    /// failed publication and dependency-group rollback.
    pub(super) fn register(object: &LoadedObject, mapping: &Mapping) -> Option<Self> {
        let mut headers = object
            .program_headers
            .iter()
            .filter(|header| header.p_type == ProgramType::GnuEhFrame);
        let Some(header) = headers.next() else {
            return Some(Self::default());
        };
        if headers.next().is_some() {
            return None;
        }
        let header_offset = mapping.offset(object, header.p_vaddr)?;
        let header_len = usize::try_from(header.p_memsz).ok()?;
        let header_end = header_offset.checked_add(header_len)?;
        if header_len < 4 || header_end > readable_end(object, mapping, header_offset)? {
            return None;
        }
        let header_address = mapping.base.checked_add(header_offset)?;
        // SAFETY: this exact header range is inside readable owned pages.
        // Never construct a slice across inaccessible PT_LOAD holes.
        let header = unsafe { std::slice::from_raw_parts(header_address as *const u8, header_len) };
        if header[0] != 1 {
            return None;
        }
        let mut cursor = 4;
        let start = pointer(header, &mut cursor, header[1], header_address)?;
        let count = if header[2] == 0xff {
            None
        } else {
            // The FDE count is a scalar, never a relative/indirect pointer.
            if header[2] & 0xf0 != 0 {
                return None;
            }
            Some(pointer(header, &mut cursor, header[2], 0)?)
        };
        let offset = start.checked_sub(mapping.base)?;
        let limit = readable_end(object, mapping, offset)?;
        // SAFETY: the checked stream range is inside one readable page span.
        let stream = unsafe { std::slice::from_raw_parts(start as *const u8, limit - offset) };
        let boundary = property_boundary(object, mapping, start, stream.len());
        let plan = validate_stream(stream, count, start, boundary)?;
        let indexed = validate_header_table(header, cursor, count, header_address, &plan)?;
        if plan.fdes.is_empty() {
            return Some(Self::default());
        }
        // Only a verified index and an independently declared note can bound
        // a stream without its own terminator. Ordinary terminated streams
        // retain their existing CFI contract; copying needs a narrower one.
        if !plan.terminated_in_place && (!indexed || !plan.copy_safe) {
            return None;
        }
        let (registered_start, synthetic) = if plan.terminated_in_place {
            (start, None)
        } else {
            // No-CRT (`-nostdlib`) ELF objects omit `crtendS.o`'s trailing
            // 0u32 sentinel and rely on `PT_GNU_EH_FRAME`'s `fde_count`. When
            // another read-only section (e.g. `.note.gnu.property` under CET)
            // immediately follows an 8-byte-aligned `.eh_frame`, `libgcc`'s
            // `__register_frame` cannot be pointed at `start` in-place because
            // it walks records until `*(u32 *)p == 0`. Synthesize a read-only
            // zero-terminated copy with PC-relative pointers rebased to `start`.
            let copy = synthesize_terminated_stream(stream, &plan, start, mapping)?;
            (copy.base, Some(copy))
        };
        // SAFETY: the registered stream has a verified zero terminator, valid
        // CIE targets, and bounded CIE/FDE address and augmentation fields.
        // Relocations have installed code/personality addresses. As with
        // executing the DSO itself, the compiler's CFI instructions are trusted
        // code. The guard owns its registration until the mapping is retired.
        // Normalized records remain live until Drop has deregistered their address.
        unsafe { __register_frame(registered_start as *mut c_void) };
        // Eagerly sort the newly registered FDE table on the hosted `dlopen()`
        // thread while it owns its own `%fs` allocator tcache. Otherwise,
        // `libgcc_s::_Unwind_Find_FDE` lazily calls `init_object` ->
        // `malloc@plt`/`free@plt` on the first forced unwind through this DSO;
        // if that unwind runs on a native clone sharing the creator's `%fs`,
        // host glibc `tcache` mutations race with the creator and abort.
        #[cfg(not(any(feature = "standalone", feature = "owned-unwind-stub")))]
        if frankenlibc_core::pthread::thread::current_thread_handle().is_none()
            && !crate::malloc_abi::raw_shared_tls_clone_active()
        {
            let probe_pc = object
                .program_headers
                .iter()
                .find(|ph| ph.is_load() && ph.p_flags.is_executable() && ph.p_memsz != 0)
                .and_then(|ph| object.base.checked_add(ph.p_vaddr))
                .and_then(|address| usize::try_from(address).ok())
                .unwrap_or(mapping.base);
            let mut bases = DwarfEhBases {
                tbase: std::ptr::null(),
                dbase: std::ptr::null(),
                func: std::ptr::null(),
            };
            // SAFETY: `_Unwind_Find_FDE` is read-only on `probe_pc` and writes
            // only into our stack `DwarfEhBases`; `__register_frame` succeeded.
            let _ = unsafe { _Unwind_Find_FDE(probe_pc as *const c_void, &mut bases) };
        }
        Some(Self {
            start: registered_start,
            _synthetic: synthetic,
        })
    }
}

impl Drop for Frames {
    fn drop(&mut self) {
        if self.start != 0 {
            // SAFETY: registered once above. `Drop::drop` runs before `_synthetic`
            // is dropped, and `NativeDso` field order keeps the DSO mapping alive
            // until deregistration completes.
            unsafe { __deregister_frame(self.start as *mut c_void) };
        }
    }
}

/// The loader maps zero-filled page padding, including the common no-crt
/// `.eh_frame` terminator immediately after the last file-backed byte. Do not
/// scan across a PT_LOAD hole or into a segment without read permission.
fn readable_end(object: &LoadedObject, mapping: &Mapping, offset: usize) -> Option<usize> {
    let mut end = None;
    let mut next_boundary = mapping.len;
    let mask = IMAGE_PAGE_SIZE - 1;
    for header in &object.program_headers {
        if !header.is_load() || header.p_memsz == 0 {
            continue;
        }
        let first = mapping.offset(object, header.p_vaddr)? & !mask;
        let last = mapping.offset(object, header.p_vaddr.checked_add(header.p_memsz)?)?;
        let last = last.checked_add(mask)? & !mask;
        for boundary in [first, last] {
            if boundary > offset {
                next_boundary = next_boundary.min(boundary);
            }
        }
        if first <= offset && offset < last {
            // Matching protect_object's segment order also handles an
            // overlapping page whose final segment removes read permission.
            end = header
                .p_flags
                .is_readable()
                .then_some(last.min(mapping.len));
        }
    }
    end.map(|end| end.min(next_boundary))
}

/// Only an independently declared, file-backed GNU property note can bound
/// the unterminated-copy path. A generic PT_NOTE or arbitrary readable tail
/// is not evidence that the last counted FDE was the end of the stream.
/// This fallback accepts aligned ELF64 notes with equal file/memory spans.
fn property_boundary(
    object: &LoadedObject,
    mapping: &Mapping,
    start: usize,
    stream_len: usize,
) -> Option<usize> {
    object
        .program_headers
        .iter()
        .filter(|header| header.p_type == ProgramType::GnuProperty)
        .filter_map(|header| {
            if header.p_filesz != header.p_memsz || header.p_filesz < 16 {
                return None;
            }
            let offset = mapping.offset(object, header.p_vaddr)?;
            let address = mapping.base.checked_add(offset)?;
            let boundary = address.checked_sub(start)?;
            if boundary > stream_len || !address.is_multiple_of(8) {
                return None;
            }
            let length = usize::try_from(header.p_filesz).ok()?;
            let end = offset.checked_add(length)?;
            if end > readable_end(object, mapping, offset)? {
                return None;
            }
            // Padding and BSS are not an independently stored note. The
            // note's file and virtual ranges must describe the same load bytes.
            let backed = object.program_headers.iter().any(|load| {
                if !load.is_load() {
                    return false;
                }
                let Some(delta) = header.p_vaddr.checked_sub(load.p_vaddr) else {
                    return false;
                };
                delta
                    .checked_add(header.p_filesz)
                    .is_some_and(|end| end <= load.p_filesz)
                    && load.p_offset.checked_add(delta) == Some(header.p_offset)
            });
            if !backed {
                return None;
            }
            // SAFETY: the complete note is in file-backed, readable owned
            // pages, checked independently of the EH header's claimed count.
            let note = unsafe { std::slice::from_raw_parts(address as *const u8, length) };
            valid_property_note(note)?;
            Some(boundary)
        })
        .min()
}

/// ELF64 NT_GNU_PROPERTY_TYPE_0 contains a GNU owner and an aligned sequence
/// of (property type, data size, data) records in increasing type order.
/// Unknown property types do not affect framing; truncation or duplicates do.
fn valid_property_note(note: &[u8]) -> Option<()> {
    let namesz = u32::from_le_bytes(note.get(..4)?.try_into().ok()?);
    let descsz = u32::from_le_bytes(note.get(4..8)?.try_into().ok()?) as usize;
    let kind = u32::from_le_bytes(note.get(8..12)?.try_into().ok()?);
    if namesz != 4 || kind != 5 || note.get(12..16)? != b"GNU\0" {
        return None;
    }
    let end = 16usize.checked_add(descsz)?;
    if end != note.len() || !descsz.is_multiple_of(8) {
        return None;
    }
    let mut cursor = 16usize;
    let mut previous = None;
    while cursor < end {
        let size_at = cursor.checked_add(4)?;
        let data_at = cursor.checked_add(8)?;
        let kind = u32::from_le_bytes(note.get(cursor..size_at)?.try_into().ok()?);
        if previous.is_some_and(|previous| previous >= kind) {
            return None;
        }
        previous = Some(kind);
        let size = u32::from_le_bytes(note.get(size_at..data_at)?.try_into().ok()?) as usize;
        let data_end = data_at.checked_add(size)?;
        // Both payload and its ELF64 alignment padding belong to descsz.
        cursor = data_end.checked_add(7)? & !7;
        if cursor > end {
            return None;
        }
    }
    Some(())
}

/// Match the public header index against independently parsed frame records.
/// The table can be omitted by either encoding byte. That remains valid for
/// an in-place terminated stream, but cannot authorize synthesizing a copy.
fn validate_header_table(
    header: &[u8],
    mut cursor: usize,
    count: Option<usize>,
    address: usize,
    plan: &StreamPlan,
) -> Option<bool> {
    let encoding = *header.get(3)?;
    let Some(count) = count.filter(|_| encoding != 0xff) else {
        return Some(false);
    };
    if !matches!(encoding & 0xf0, 0x00 | 0x10 | 0x30)
        || !matches!(encoding & 0x0f, 0x00..=0x04 | 0x09..=0x0c)
        || count != plan.fdes.len()
        || count > header.len().checked_sub(cursor)? / 2
    {
        return None;
    }
    let mut seen = Vec::new();
    seen.try_reserve_exact(count).ok()?;
    seen.resize(count, false);
    let mut previous = None;
    for _ in 0..count {
        // datarel is based at the EH header, while pcrel uses each field.
        let initial_location = pointer(header, &mut cursor, encoding, address)?;
        let fde_address = pointer(header, &mut cursor, encoding, address)?;
        if previous.is_some_and(|previous| previous >= initial_location) {
            return None;
        }
        previous = Some(initial_location);
        // Frames are recorded in stream/address order, independently of the
        // header's PC order. A CIE or an interior address cannot match.
        let index = plan
            .fdes
            .binary_search_by_key(&fde_address, |fde| fde.address)
            .ok()?;
        if seen[index] || plan.fdes[index].initial_location != initial_location {
            return None;
        }
        seen[index] = true;
    }
    // Every advertised pair is bounded by the header slice. Exact count and
    // distinct matched records guarantee that no actual frame is omitted.
    Some(true)
}

/// Validate a DWARF expression block as strictly relocation-free and copy-safe.
///
/// GNU `ld` emits a `DW_CFA_def_cfa_expression` in the `.plt` FDE on x86-64
/// using only `DW_OP_breg*`, `DW_OP_lit*`, and integer arithmetic/comparison
/// ops (`and`, `ge`, `shl`, `plus`). Such expressions depend only on live
/// unwind-time registers, never on the `.eh_frame` stream's own address.
/// Reject empty, truncated, address-bearing (`DW_OP_addr`), memory-deref, and
/// unrecognized opcodes.
fn copy_safe_dwarf_expr(expr: &[u8]) -> Option<()> {
    if expr.is_empty() {
        return None;
    }
    let mut cursor = 0usize;
    while cursor < expr.len() {
        let op = *expr.get(cursor)?;
        cursor = cursor.checked_add(1)?;
        match op {
            0x08 | 0x09 | 0x15 => cursor = cursor.checked_add(1)?, // const1u/s, pick
            0x0a | 0x0b => cursor = cursor.checked_add(2)?,        // const2u/s
            0x0c | 0x0d => cursor = cursor.checked_add(4)?,        // const4u/s
            0x0e | 0x0f => cursor = cursor.checked_add(8)?,        // const8u/s
            0x10 | 0x23 => {
                leb(expr, &mut cursor, false)?; // constu, plus_uconst
            }
            0x11 | 0x70..=0x8f => {
                leb(expr, &mut cursor, true)?; // consts, breg0..=breg31
            }
            0x92 => {
                leb(expr, &mut cursor, false)?; // bregx reg
                leb(expr, &mut cursor, true)?; // bregx offset
            }
            // Stack manipulation, arithmetic, comparisons, and lit0..=lit31
            // (excluding 0x18 DW_OP_xderef, which dereferences memory).
            0x12..=0x14 | 0x16..=0x17 | 0x19..=0x22 | 0x24..=0x27 | 0x29..=0x2e | 0x30..=0x4f => {}
            _ => return None,
        }
        if cursor > expr.len() {
            return None;
        }
    }
    (cursor == expr.len()).then_some(())
}

/// Copy only CFI whose operands carry no unhandled locations or expressions.
/// Parse operands rather than searching for opcode-valued bytes: e.g. a
/// register number or offset of 1/15/16/22 is ordinary relocation-safe data.
fn copy_safe_cfi(bytes: &[u8]) -> Option<()> {
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        let opcode = *bytes.get(cursor)?;
        cursor = cursor.checked_add(1)?;
        match opcode & 0xc0 {
            0x40 | 0xc0 => continue, // primary advance_loc / restore
            0x80 => {
                leb(bytes, &mut cursor, false)?; // primary offset
                continue;
            }
            _ => {}
        }
        match opcode {
            0x00 | 0x0a | 0x0b => {} // nop / remember_state / restore_state
            0x02 => cursor = cursor.checked_add(1)?,
            0x03 => cursor = cursor.checked_add(2)?,
            0x04 => cursor = cursor.checked_add(4)?,
            0x05 | 0x09 | 0x0c | 0x14 | 0x2f => {
                leb(bytes, &mut cursor, false)?;
                leb(bytes, &mut cursor, false)?;
            }
            0x06 | 0x07 | 0x08 | 0x0d | 0x0e | 0x2e => {
                leb(bytes, &mut cursor, false)?;
            }
            0x0f => {
                // DW_CFA_def_cfa_expression
                let len = usize::try_from(leb(bytes, &mut cursor, false)?).ok()?;
                let end = cursor.checked_add(len)?;
                copy_safe_dwarf_expr(bytes.get(cursor..end)?)?;
                cursor = end;
            }
            0x10 | 0x16 => {
                // DW_CFA_expression / DW_CFA_val_expression
                leb(bytes, &mut cursor, false)?;
                let len = usize::try_from(leb(bytes, &mut cursor, false)?).ok()?;
                let end = cursor.checked_add(len)?;
                copy_safe_dwarf_expr(bytes.get(cursor..end)?)?;
                cursor = end;
            }
            0x11 | 0x12 | 0x15 => {
                leb(bytes, &mut cursor, false)?;
                leb(bytes, &mut cursor, true)?;
            }
            0x13 => {
                leb(bytes, &mut cursor, true)?;
            }
            // set_loc and other unsupported forms require a different
            // relocation proof and are not copied.
            _ => return None,
        }
    }
    (cursor == bytes.len()).then_some(())
}

fn pointer(bytes: &[u8], cursor: &mut usize, encoding: u8, base: usize) -> Option<usize> {
    let at = *cursor;
    let raw = encoded(bytes, cursor, encoding)?;
    let relative_base = match encoding & 0xf0 {
        0x00 => 0,
        0x10 => base.checked_add(at)?,
        0x30 => base,
        // Indirect, text/function-relative and aligned encodings do not have
        // an unambiguous bounded target in this ELF header contract.
        _ => return None,
    };
    usize::try_from(relative_base as i128 + raw).ok()
}

fn encoded(bytes: &[u8], cursor: &mut usize, encoding: u8) -> Option<i128> {
    let at = *cursor;
    let (size, signed) = match encoding & 0x0f {
        0x00 => (std::mem::size_of::<usize>(), false),
        0x01 => return leb(bytes, cursor, false),
        0x02 => (2, false),
        0x03 => (4, false),
        0x04 => (8, false),
        0x09 => return leb(bytes, cursor, true),
        0x0a => (2, true),
        0x0b => (4, true),
        0x0c => (8, true),
        _ => return None,
    };
    let end = at.checked_add(size)?;
    let value = bytes.get(at..end)?;
    let negative = signed && value.last()? & 0x80 != 0;
    let mut padded = [if negative { 0xff } else { 0 }; 8];
    padded[..size].copy_from_slice(value);
    let raw = u64::from_le_bytes(padded);
    *cursor = end;
    Some(if negative {
        raw as i64 as i128
    } else {
        raw as i128
    })
}

fn leb(bytes: &[u8], cursor: &mut usize, signed: bool) -> Option<i128> {
    let mut value = 0i128;
    for shift in (0..70).step_by(7) {
        let byte = *bytes.get(*cursor)?;
        *cursor = cursor.checked_add(1)?;
        value |= i128::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            if signed && byte & 0x40 != 0 {
                value |= !0i128 << (shift + 7);
            }
            return if signed {
                i64::try_from(value).ok().map(i128::from)
            } else {
                u64::try_from(value).ok().map(i128::from)
            };
        }
    }
    None
}

struct Cie {
    offset: usize,
    fde_encoding: u8,
    lsda_encoding: u8,
    augmentation: bool,
    instructions: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PcrelFixup {
    pos: usize,
    encoding: u8,
    raw: i128,
}

#[derive(Debug)]
struct FdeEntry {
    address: usize,
    initial_location: usize,
}

#[derive(Debug)]
struct StreamPlan {
    byte_len: usize,
    terminated_in_place: bool,
    pcrel_fixups: Vec<PcrelFixup>,
    fdes: Vec<FdeEntry>,
    copy_safe: bool,
}

fn frame_encoding(encoding: u8) -> bool {
    // __register_frame supplies no external text/data bases. Absolute and
    // PC-relative pointers (including indirect personality/LSDA pointers)
    // are self-contained after the object's relocations have been applied.
    // PC-relative pointers must use fixed-width encodings so synthesized
    // streams can rebase them in place without shifting variable-width fields.
    match encoding & 0x70 {
        0x00 => matches!(encoding & 0x0f, 0x00..=0x04 | 0x09..=0x0c),
        0x10 => matches!(encoding & 0x0f, 0x00 | 0x02..=0x04 | 0x0a..=0x0c),
        _ => false,
    }
}

fn cie_record(
    record: &[u8],
    offset: usize,
    id_at: usize,
    mut fixups: Option<&mut Vec<PcrelFixup>>,
) -> Option<Cie> {
    let version = *record.get(4)?;
    if !matches!(version, 1 | 3 | 4) {
        return None;
    }
    let end = 5usize.checked_add(record.get(5..)?.iter().position(|byte| *byte == 0)?)?;
    let augmentation = record.get(5..end)?;
    let mut cursor = end.checked_add(1)?;
    if version == 4 {
        // ELF64 address size; segmented addressing is unsupported here.
        if *record.get(cursor)? != 8 || *record.get(cursor.checked_add(1)?)? != 0 {
            return None;
        }
        cursor = cursor.checked_add(2)?;
    }
    if leb(record, &mut cursor, false)? == 0 {
        return None;
    }
    leb(record, &mut cursor, true)?;
    if version == 1 {
        record.get(cursor)?;
        cursor = cursor.checked_add(1)?;
    } else {
        leb(record, &mut cursor, false)?;
    }
    let mut cie = Cie {
        offset,
        fde_encoding: 0,
        lsda_encoding: 0xff,
        augmentation: !augmentation.is_empty(),
        instructions: cursor,
    };
    if augmentation.is_empty() {
        return Some(cie);
    }
    if augmentation.first() != Some(&b'z') {
        return None;
    }
    let length = usize::try_from(leb(record, &mut cursor, false)?).ok()?;
    let aug_start = cursor;
    let data = record.get(aug_start..aug_start.checked_add(length)?)?;
    cie.instructions = aug_start.checked_add(length)?;
    let mut data_cursor = 0usize;
    let mut seen = 0u8;
    for (index, byte) in augmentation[1..].iter().enumerate() {
        let bit = match byte {
            b'L' => 1,
            b'R' => 2,
            b'P' => 4,
            b'S' => 8,
            _ => return None,
        };
        if seen & bit != 0 || (*byte == b'S' && index + 2 != augmentation.len()) {
            // Registration runtimes may stop at the first R, or stop their
            // encoding scan at S. Reject ambiguous orders instead of parsing
            // a different pointer width from the active unwinder.
            return None;
        }
        seen |= bit;
        match byte {
            b'L' | b'R' | b'P' => {
                let encoding = *data.get(data_cursor)?;
                data_cursor = data_cursor.checked_add(1)?;
                if *byte == b'L' && encoding == 0xff {
                    cie.lsda_encoding = 0xff;
                    continue;
                }
                if !frame_encoding(encoding) {
                    return None;
                }
                match byte {
                    b'L' => cie.lsda_encoding = encoding,
                    // Indirect FDE code pointers would require a separate
                    // validated dereference before giving them to libgcc.
                    b'R' if encoding & 0x80 == 0 => cie.fde_encoding = encoding,
                    b'P' => {
                        let ptr_pos = id_at.checked_add(aug_start)?.checked_add(data_cursor)?;
                        let raw = encoded(data, &mut data_cursor, encoding)?;
                        if let Some(fixups) = fixups.as_deref_mut()
                            && encoding & 0x70 == 0x10
                            && raw != 0
                        {
                            fixups.try_reserve(1).ok()?;
                            fixups.push(PcrelFixup {
                                pos: ptr_pos,
                                encoding,
                                raw,
                            });
                        }
                    }
                    _ => return None,
                }
            }
            b'S' => {}
            _ => return None,
        }
    }
    Some(cie)
}

fn fde_record(
    record: &[u8],
    id_at: usize,
    cie: &Cie,
    start: usize,
    mut fixups: Option<&mut Vec<PcrelFixup>>,
) -> Option<(usize, usize, Option<usize>)> {
    let mut cursor = 4;
    let init_pos = id_at.checked_add(cursor)?;
    let init_raw = encoded(record, &mut cursor, cie.fde_encoding)?;
    let base = match cie.fde_encoding & 0x70 {
        0x00 => 0,
        0x10 => start.checked_add(init_pos)?,
        _ => return None,
    };
    // Encoded zero is a null/dead entry, not the address of a pcrel field.
    let initial_location = if init_raw == 0 {
        0
    } else {
        usize::try_from(base as i128 + init_raw).ok()?
    };
    if let Some(fixups) = fixups.as_deref_mut()
        && cie.fde_encoding & 0x70 == 0x10
        && init_raw != 0
    {
        fixups.try_reserve(1).ok()?;
        fixups.push(PcrelFixup {
            pos: init_pos,
            encoding: cie.fde_encoding,
            raw: init_raw,
        });
    }
    if encoded(record, &mut cursor, cie.fde_encoding & 0x0f)? < 0 {
        return None;
    }
    let mut lsda_addr = None;
    if cie.augmentation {
        let length = usize::try_from(leb(record, &mut cursor, false)?).ok()?;
        let aug_start = cursor;
        let data = record.get(aug_start..aug_start.checked_add(length)?)?;
        cursor = aug_start.checked_add(length)?;
        if cie.lsda_encoding != 0xff {
            let mut data_cursor = 0;
            let lsda_pos = id_at.checked_add(aug_start)?;
            let lsda_raw = encoded(data, &mut data_cursor, cie.lsda_encoding)?;
            if let Some(fixups) = fixups
                && cie.lsda_encoding & 0x70 == 0x10
                && lsda_raw != 0
            {
                fixups.try_reserve(1).ok()?;
                fixups.push(PcrelFixup {
                    pos: lsda_pos,
                    encoding: cie.lsda_encoding,
                    raw: lsda_raw,
                });
            }
            if (cie.lsda_encoding & 0x80) == 0 && lsda_raw != 0 {
                let lsda_base = match cie.lsda_encoding & 0x70 {
                    0x00 => Some(0usize),
                    0x10 => start.checked_add(lsda_pos),
                    _ => None,
                };
                if let Some(lsda_base) = lsda_base {
                    lsda_addr = usize::try_from(lsda_base as i128 + lsda_raw).ok();
                }
            }
        }
    }
    Some((initial_location, cursor, lsda_addr))
}

/// Secondary pass run ONLY for rare unterminated `.eh_frame` streams (e.g.
/// `-nostdlib` plugins or GCC DSOs like `libcc1.so.0` where `.gcc_except_table`
/// or `.note.gnu.property` follows `.eh_frame` with no `0u32` terminator).
/// Ordinarily terminated streams skip this completely (saving CFI decoding and
/// `PcrelFixup` allocations across 100K+ FDEs in large DSOs like `libLLVM`).
fn collect_copy_plan(prefix: &[u8], start: usize) -> Option<(bool, Vec<PcrelFixup>)> {
    let mut at = 0usize;
    let mut cies = Vec::new();
    let mut pcrel_fixups = Vec::new();
    while at < prefix.len() {
        let length = u32::from_le_bytes(prefix.get(at..at.checked_add(4)?)?.try_into().ok()?);
        if length < 4 || length == u32::MAX {
            return None;
        }
        let id_at = at.checked_add(4)?;
        let end = id_at.checked_add(length as usize)?;
        let record = prefix.get(id_at..end)?;
        let cie = u32::from_le_bytes(record.get(..4)?.try_into().ok()?) as usize;
        if cie == 0 {
            let cie = cie_record(record, at, id_at, Some(&mut pcrel_fixups))?;
            if copy_safe_cfi(record.get(cie.instructions..)?).is_none() {
                return Some((false, Vec::new()));
            }
            cies.try_reserve(1).ok()?;
            cies.push(cie);
        } else {
            let target = id_at.checked_sub(cie)?;
            let cie = &cies[cies.binary_search_by_key(&target, |cie| cie.offset).ok()?];
            let (initial_location, instructions, _) =
                fde_record(record, id_at, cie, start, Some(&mut pcrel_fixups))?;
            // The narrow copy path does not normalize null/dead FDEs.
            if initial_location == 0 || copy_safe_cfi(record.get(instructions..)?).is_none() {
                return Some((false, Vec::new()));
            }
        }
        at = end;
    }
    Some((true, pcrel_fixups))
}

fn validate_stream(
    bytes: &[u8],
    expected: Option<usize>,
    start: usize,
    boundary: Option<usize>,
) -> Option<StreamPlan> {
    // A property note provides an independent upper bound, never permission
    // to stop early at an untrusted header count or to consume note bytes.
    let bytes = bytes.get(..boundary.unwrap_or(bytes.len()))?;
    let mut at = 0usize;
    let mut fdes = Vec::new();
    if let Some(count) = expected {
        let _ = fdes.try_reserve(count.min(262_144));
    }
    let mut cies = Vec::new();
    // Minimum forward LSDA offset referenced by parsed FDEs (marks the exact
    // start of `.gcc_except_table` when an unterminated `.eh_frame` sits
    // immediately before `.gcc_except_table` inside a `PT_GNU_PROPERTY`-bounded
    // read-only span, e.g. GCC's `libcc1.so.0`).
    let mut min_lsda_offset: Option<usize> = None;
    loop {
        if boundary == Some(at) || (boundary.is_some() && min_lsda_offset == Some(at)) {
            if expected != Some(fdes.len()) {
                return None;
            }
            let (copy_safe, pcrel_fixups) = collect_copy_plan(&bytes[..at], start)?;
            return Some(StreamPlan {
                byte_len: at,
                terminated_in_place: false,
                pcrel_fixups,
                fdes,
                copy_safe,
            });
        }
        let length = u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?);
        if length == 0 {
            if !expected.is_none_or(|count| count == fdes.len()) {
                return None;
            }
            return Some(StreamPlan {
                byte_len: at,
                terminated_in_place: true,
                pcrel_fixups: Vec::new(),
                fdes,
                copy_safe: true,
            });
        }
        // The process registration ABI consumes ordinary 32-bit EH records.
        // Refuse extended/truncated records before handing it any pointers.
        if length < 4 || length == u32::MAX {
            return None;
        }
        let id_at = at.checked_add(4)?;
        let end = id_at.checked_add(length as usize)?;
        let record = bytes.get(id_at..end)?;
        let cie = u32::from_le_bytes(record.get(..4)?.try_into().ok()?) as usize;
        if cie == 0 {
            let cie = cie_record(record, at, id_at, None)?;
            cies.try_reserve(1).ok()?;
            cies.push(cie);
        } else {
            let target = id_at.checked_sub(cie)?;
            let cie = &cies[cies.binary_search_by_key(&target, |cie| cie.offset).ok()?];
            let (initial_location, _instructions, lsda_addr) =
                fde_record(record, id_at, cie, start, None)?;
            if let Some(off) = lsda_addr.and_then(|addr| addr.checked_sub(start))
                && off >= end
                && off < bytes.len()
            {
                min_lsda_offset = Some(min_lsda_offset.map_or(off, |cur| cur.min(off)));
            }
            fdes.try_reserve(1).ok()?;
            fdes.push(FdeEntry {
                address: start.checked_add(at)?,
                initial_location,
            });
            if expected.is_some_and(|count| fdes.len() > count) {
                return None;
            }
        }
        at = end;
    }
}

fn synthesize_terminated_stream(
    stream: &[u8],
    plan: &StreamPlan,
    original_start: usize,
    image_mapping: &Mapping,
) -> Option<Mapping> {
    let prefix = stream.get(..plan.byte_len)?;
    let needed = plan.byte_len.checked_add(4)?;
    let mask = IMAGE_PAGE_SIZE - 1;
    let map_len = needed.checked_add(mask)? & !mask;
    let image_end = image_mapping.base.saturating_add(image_mapping.len);
    let near_strides = [
        0usize,
        16 * 1024,
        64 * 1024,
        256 * 1024,
        1024 * 1024,
        4 * 1024 * 1024,
        16 * 1024 * 1024,
        64 * 1024 * 1024,
        256 * 1024 * 1024,
    ];
    let mut candidates = [(0usize, false); 19];
    let mut candidate_count = 0usize;
    for stride in near_strides {
        if let Some(below) = image_mapping
            .base
            .checked_sub(map_len.saturating_add(stride))
            && below >= IMAGE_PAGE_SIZE
        {
            candidates[candidate_count] = (below & !mask, true);
            candidate_count += 1;
        }
        if let Some(above) = image_end.checked_add(stride)
            && above >= IMAGE_PAGE_SIZE
        {
            candidates[candidate_count] = ((above + mask) & !mask, true);
            candidate_count += 1;
        }
    }
    candidates[candidate_count] = (0, false);
    candidate_count += 1;

    for &(hint, fixed_noreplace) in &candidates[..candidate_count] {
        let mut flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        if fixed_noreplace {
            flags |= libc::MAP_FIXED_NOREPLACE;
        }
        let Ok(ptr) = (unsafe {
            raw_syscall::sys_mmap(
                hint as *mut u8,
                map_len,
                libc::PROT_READ | libc::PROT_WRITE,
                flags,
                -1,
                0,
            )
        }) else {
            continue;
        };
        let copy = Mapping {
            base: ptr as usize,
            len: map_len,
        };
        // SAFETY: `copy` exclusively owns `map_len >= plan.byte_len + 4` RW
        // zero-filled anonymous bytes until `sys_mprotect` below.
        let dst = unsafe { std::slice::from_raw_parts_mut(copy.base as *mut u8, needed) };
        dst[..plan.byte_len].copy_from_slice(prefix);
        dst[plan.byte_len..needed].fill(0);
        if plan.pcrel_fixups.iter().all(|fixup| {
            rebase_pcrel_fixup(&mut dst[..plan.byte_len], fixup, original_start, copy.base)
                .is_some()
        }) && unsafe {
            raw_syscall::sys_mprotect(copy.base as *mut u8, copy.len, libc::PROT_READ)
        }
        .is_ok()
        {
            return Some(copy);
        }
    }
    None
}

fn rebase_pcrel_fixup(
    buf: &mut [u8],
    fixup: &PcrelFixup,
    original_start: usize,
    copy_base: usize,
) -> Option<()> {
    if fixup.encoding & 0x70 != 0x10 || fixup.raw == 0 {
        return Some(());
    }
    let orig_field = original_start.checked_add(fixup.pos)?;
    let copy_field = copy_base.checked_add(fixup.pos)?;
    let delta = (orig_field as i128).checked_sub(copy_field as i128)?;
    let rebased = fixup.raw.checked_add(delta)?;
    if rebased == 0 {
        return None;
    }
    match fixup.encoding & 0x0f {
        0x00 => {
            let width = std::mem::size_of::<usize>();
            let target = (orig_field as i128).checked_add(fixup.raw)?;
            let target_addr = usize::try_from(target).ok()?;
            let raw_word = target_addr.wrapping_sub(copy_field);
            if raw_word == 0 {
                return None;
            }
            buf.get_mut(fixup.pos..fixup.pos.checked_add(width)?)?
                .copy_from_slice(&raw_word.to_le_bytes());
        }
        0x02 => {
            let value = u16::try_from(rebased).ok()?;
            buf.get_mut(fixup.pos..fixup.pos.checked_add(2)?)?
                .copy_from_slice(&value.to_le_bytes());
        }
        0x03 => {
            let value = u32::try_from(rebased).ok()?;
            buf.get_mut(fixup.pos..fixup.pos.checked_add(4)?)?
                .copy_from_slice(&value.to_le_bytes());
        }
        0x04 => {
            let value = u64::try_from(rebased).ok()?;
            buf.get_mut(fixup.pos..fixup.pos.checked_add(8)?)?
                .copy_from_slice(&value.to_le_bytes());
        }
        0x0a => {
            let value = i16::try_from(rebased).ok()?;
            buf.get_mut(fixup.pos..fixup.pos.checked_add(2)?)?
                .copy_from_slice(&value.to_le_bytes());
        }
        0x0b => {
            let value = i32::try_from(rebased).ok()?;
            buf.get_mut(fixup.pos..fixup.pos.checked_add(4)?)?
                .copy_from_slice(&value.to_le_bytes());
        }
        0x0c => {
            let value = i64::try_from(rebased).ok()?;
            buf.get_mut(fixup.pos..fixup.pos.checked_add(8)?)?
                .copy_from_slice(&value.to_le_bytes());
        }
        _ => return None,
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_safe_cfi_accepts_gnu_ld_plt_def_cfa_expression() {
        // Exact x86-64 GNU ld `.plt` FDE CFA expression:
        // DW_CFA_def_cfa_expression(breg7 +8; breg16 +0; lit15; and; lit9; ge; lit3; shl; plus)
        let plt_cfi = [
            0x0e, 0x10, 0x46, 0x0e, 0x18, 0x4a, 0x0f, 0x0b, 0x77, 0x08, 0x80, 0x00, 0x3f, 0x1a,
            0x39, 0x2a, 0x33, 0x24, 0x22, 0x00, 0x00,
        ];
        assert!(copy_safe_cfi(&plt_cfi).is_some());
        // DW_CFA_expression(r6, breg7 +16) and DW_CFA_val_expression(r7, breg7 +8)
        assert!(copy_safe_cfi(&[0x10, 0x06, 0x02, 0x77, 0x10]).is_some());
        assert!(copy_safe_cfi(&[0x16, 0x07, 0x02, 0x77, 0x08]).is_some());
    }

    #[test]
    fn copy_safe_cfi_rejects_unsafe_empty_or_truncated_dwarf_expressions() {
        // Empty expression block.
        assert!(copy_safe_cfi(&[0x0f, 0x00]).is_none());
        // Truncated expression block (matches adjacent-property negative control).
        assert!(copy_safe_cfi(&[0x0f, 0x07, 0x08, 0x90, 0x01, 0x00, 0x00]).is_none());
        // Address-bearing DW_OP_addr (0x03).
        assert!(copy_safe_cfi(&[0x0f, 0x09, 0x03, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
        // Memory-deref DW_OP_deref (0x06) and DW_OP_xderef (0x18).
        assert!(copy_safe_cfi(&[0x0f, 0x03, 0x77, 0x08, 0x06]).is_none());
        assert!(copy_safe_cfi(&[0x0f, 0x04, 0x77, 0x08, 0x30, 0x18]).is_none());
    }
}
