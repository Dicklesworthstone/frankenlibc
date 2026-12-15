//! GNU symbol versions for the native link map.
//!
//! Read the runtime tables, not section headers. Keep version visibility apart
//! from ELF symbol visibility: foo@OLD is available to dlvsym but is not the
//! public dlsym default. Unversioned relocations additionally retain GNU's
//! version-index-2 compatibility rule. No function or IFUNC is executed here.

use std::collections::BTreeMap;

use frankenlibc_core::elf::hash::elf_hash;
use frankenlibc_core::elf::{Elf64Symbol, LoadedObject, ProgramType};

const VERSYM: i64 = 0x6fff_fff0;
const VERDEF: i64 = 0x6fff_fffc;
const VERDEFNUM: i64 = 0x6fff_fffd;
const VERNEED: i64 = 0x6fff_fffe;
const VERNEEDNUM: i64 = 0x6fff_ffff;

#[derive(Clone, Copy, Debug)]
pub(super) enum Lookup {
    Public,
    Relocation { hidden: bool },
}

#[derive(Debug)]
pub(super) struct RequiredVersion {
    pub(super) name: String,
    pub(super) hash: u32,
    pub(super) weak: bool,
}

#[derive(Debug)]
pub(super) struct Requirement {
    pub(super) library: String,
    pub(super) versions: Vec<RequiredVersion>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum SymbolIndexMode {
    /// Probe `LoadedObject.gnu_hash` directly (O(1) bloom + bucket, zero alloc).
    GnuHash,
    /// Probe `LoadedObject.elf_hash` directly (O(1) bucket, zero alloc).
    ElfHash,
    /// Fallback map built only when neither ELF hash table covers all exports
    /// (e.g. synthetic test objects without hash sections).
    #[default]
    FallbackMap,
}

#[derive(Debug, Default)]
pub(super) struct Table {
    versioned: bool,
    has_definitions: bool,
    raw: Vec<u16>,
    names: BTreeMap<u16, String>,
    hidden_requests: BTreeMap<u16, bool>,
    index_mode: SymbolIndexMode,
    symbols: BTreeMap<String, Vec<usize>>,
    pub(super) definitions: BTreeMap<String, u32>,
    pub(super) requirements: Vec<Requirement>,
}

fn bytes_at(bytes: &[u8], offset: usize, size: usize) -> Option<&[u8]> {
    bytes.get(offset..offset.checked_add(size)?)
}

fn word(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes_at(bytes, offset, 2)?.try_into().ok()?,
    ))
}

fn dword(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes_at(bytes, offset, 4)?.try_into().ok()?,
    ))
}

fn string(bytes: &[u8], offset: u32) -> Option<&str> {
    let bytes = bytes.get(usize::try_from(offset).ok()?..)?;
    std::str::from_utf8(bytes.get(..bytes.iter().position(|&byte| byte == 0)?)?).ok()
}

struct Image<'a> {
    bytes: &'a [u8],
    object: &'a LoadedObject,
}

impl<'a> Image<'a> {
    fn tail(&self, address: u64) -> Option<(u64, &'a [u8])> {
        let mut found: Option<(u64, &'a [u8])> = None;
        for header in self
            .object
            .program_headers
            .iter()
            .filter(|header| header.is_load())
        {
            let Some(delta) = address.checked_sub(header.p_vaddr) else {
                continue;
            };
            if delta >= header.p_filesz {
                continue;
            }
            let offset = header.p_offset.checked_add(delta)?;
            let bytes = bytes_at(
                self.bytes,
                usize::try_from(offset).ok()?,
                usize::try_from(header.p_filesz - delta).ok()?,
            )?;
            if let Some((previous_offset, previous)) = found {
                if offset != previous_offset {
                    return None;
                }
                if previous.len() >= bytes.len() {
                    continue;
                }
            }
            found = Some((offset, bytes));
        }
        found
    }

    fn span(&self, address: u64, size: usize) -> Option<&'a [u8]> {
        self.tail(address)?.1.get(..size)
    }

    fn dynamic(&self) -> Option<BTreeMap<i64, u64>> {
        let mut headers = self
            .object
            .program_headers
            .iter()
            .filter(|header| header.p_type == ProgramType::Dynamic);
        let Some(header) = headers.next() else {
            return Some(BTreeMap::new());
        };
        if headers.next().is_some() || header.p_filesz > header.p_memsz {
            return None;
        }
        let (offset, bytes) = self.tail(header.p_vaddr)?;
        if offset != header.p_offset {
            return None;
        }
        let size = usize::try_from(header.p_filesz).ok()?;
        if size % 16 != 0 {
            return None;
        }
        let mut tags = BTreeMap::new();
        for entry in bytes.get(..size)?.as_chunks::<16>().0 {
            let tag = i64::from_le_bytes(entry[..8].try_into().ok()?);
            let value = u64::from_le_bytes(entry[8..].try_into().ok()?);
            if tag == 0 {
                return Some(tags);
            }
            if matches!(
                tag,
                5 | 10 | VERSYM | VERDEF | VERDEFNUM | VERNEED | VERNEEDNUM
            ) && tags.insert(tag, value).is_some_and(|old| old != value)
            {
                return None;
            }
        }
        None
    }

    fn records(
        &self,
        tags: &BTreeMap<i64, u64>,
        address: i64,
        count: i64,
        width: usize,
    ) -> Option<(&'a [u8], usize)> {
        match (tags.get(&address), tags.get(&count)) {
            (None, None) => Some((&[], 0)),
            (Some(_), Some(0)) => Some((&[], 0)),
            (Some(&address), Some(&count)) => {
                let bytes = self.tail(address)?.1;
                let count = usize::try_from(count).ok()?;
                (count <= bytes.len() / width).then_some((bytes, count))
            }
            _ => None,
        }
    }
}

/// Validate one fixed-width record header at `offset` and compute the next
/// record's offset in the same table. Forward-only offsets (`next >= width`)
/// and terminal zero (`last == (next == 0)`) prevent cycles, while returning
/// only the header slice allows auxiliary entries (`vd_aux`/`vn_aux`) to live
/// either interleaved before `next` (GNU `ld.bfd`) or in a packed pool after
/// all parent headers (`lld`/`gold`/`mold`).
fn record_step(
    bytes: &[u8],
    offset: usize,
    width: usize,
    next_field: usize,
    last: bool,
) -> Option<(&[u8], usize)> {
    let header = bytes_at(bytes, offset, width)?;
    let next = usize::try_from(dword(header, next_field)?).ok()?;
    if last != (next == 0) || (next != 0 && next < width) {
        return None;
    }
    let next_offset = if next == 0 {
        bytes.len()
    } else {
        let advanced = offset.checked_add(next)?;
        if advanced > bytes.len() {
            return None;
        }
        advanced
    };
    Some((header, next_offset))
}

fn insert_name(names: &mut BTreeMap<u16, String>, index: u16, name: &str) -> Option<()> {
    if index == 0 || name.is_empty() {
        return None;
    }
    if names
        .insert(index, name.to_owned())
        .is_some_and(|old| old != name)
    {
        return None;
    }
    Some(())
}

impl Table {
    pub(super) fn parse(bytes: &[u8], object: &LoadedObject) -> Option<Self> {
        let image = Image { bytes, object };
        let tags = image.dynamic()?;
        let mut table = Self::default();
        let mut names = BTreeMap::new();
        let has_records =
            tags.contains_key(&VERDEF) || tags.contains_key(&VERNEED) || tags.contains_key(&VERSYM);
        let strings = if has_records {
            image.span(*tags.get(&5)?, usize::try_from(*tags.get(&10)?).ok()?)?
        } else {
            &[]
        };
        let (definitions, count) = image.records(&tags, VERDEF, VERDEFNUM, 20)?;
        let mut offset = 0;
        let mut def_aux_budget = definitions.len() / 8;
        for ordinal in 0..count {
            let (definition, next) =
                record_step(definitions, offset, 20, 16, ordinal + 1 == count)?;
            if word(definition, 0)? != 1 {
                return None;
            }
            let flags = word(definition, 2)?;
            let index = word(definition, 4)?;
            if index & 0x8000 != 0 {
                return None;
            }
            let aux_count = usize::from(word(definition, 6)?);
            let aux_rel = usize::try_from(dword(definition, 12)?).ok()?;
            if aux_count == 0 || aux_rel < 20 {
                return None;
            }
            def_aux_budget = def_aux_budget.checked_sub(aux_count)?;
            let mut aux = offset.checked_add(aux_rel)?;
            for aux_ordinal in 0..aux_count {
                let (entry, next_aux) =
                    record_step(definitions, aux, 8, 4, aux_ordinal + 1 == aux_count)?;
                let name = string(strings, dword(entry, 0)?)?;
                if aux_ordinal == 0 {
                    let hash = dword(definition, 8)?;
                    if hash != elf_hash(name.as_bytes()) || index == 0 || name.is_empty() {
                        return None;
                    }
                    // Skip VER_FLG_BASE (bit 0): it names the object's own
                    // SONAME (vd_ndx == 1), NOT a symbol version definition.
                    // Libraries linked with `--default-symver` (e.g. libjansson,
                    // libjson-glib, libraptor2) emit BOTH a VER_FLG_BASE record
                    // and a real ndx=2 VERDEF record with the same SONAME string.
                    if flags & 1 == 0 {
                        insert_name(&mut names, index, name)?;
                        if table.definitions.insert(name.to_owned(), hash).is_some() {
                            return None;
                        }
                    }
                }
                aux = next_aux;
            }
            offset = next;
        }
        table.has_definitions = !table.definitions.is_empty();
        let (requirements, count) = image.records(&tags, VERNEED, VERNEEDNUM, 16)?;
        let mut offset = 0;
        let mut need_aux_budget = requirements.len() / 16;
        for ordinal in 0..count {
            let (requirement, next) =
                record_step(requirements, offset, 16, 12, ordinal + 1 == count)?;
            if word(requirement, 0)? != 1 {
                return None;
            }
            let aux_count = usize::from(word(requirement, 2)?);
            let library = string(strings, dword(requirement, 4)?)?;
            if library.is_empty() {
                return None;
            }
            let mut required = Requirement {
                library: library.to_owned(),
                versions: Vec::new(),
            };
            let aux_rel = usize::try_from(dword(requirement, 8)?).ok()?;
            if aux_count == 0 || aux_rel < 16 {
                return None;
            }
            need_aux_budget = need_aux_budget.checked_sub(aux_count)?;
            let mut aux = offset.checked_add(aux_rel)?;
            for aux_ordinal in 0..aux_count {
                let (entry, next_aux) =
                    record_step(requirements, aux, 16, 12, aux_ordinal + 1 == aux_count)?;
                let raw = word(entry, 6)?;
                let index = raw & 0x7fff;
                if index <= 1 {
                    return None;
                }
                let name = string(strings, dword(entry, 8)?)?;
                let hash = dword(entry, 0)?;
                if hash != elf_hash(name.as_bytes()) {
                    return None;
                }
                insert_name(&mut names, index, name)?;
                let hidden = raw & 0x8000 != 0;
                if table
                    .hidden_requests
                    .insert(index, hidden)
                    .is_some_and(|old| old != hidden)
                {
                    return None;
                }
                required.versions.push(RequiredVersion {
                    name: name.to_owned(),
                    hash,
                    weak: word(entry, 4)? & 2 != 0,
                });
                aux = next_aux;
            }
            table.requirements.push(required);
            offset = next;
        }
        if let Some(&address) = tags.get(&VERSYM) {
            table.versioned = true;
            let bytes = image.span(address, object.dynsym.len().checked_mul(2)?)?;
            for entry in bytes.as_chunks::<2>().0 {
                let raw = u16::from_le_bytes(*entry);
                let index = raw & 0x7fff;
                table.raw.push(raw);
                if index > 1 && !names.contains_key(&index) {
                    return None;
                }
            }
        }
        table.names = names;
        let gnu_covers_all = object.gnu_hash.as_ref().is_some_and(|gnu| {
            let symoffset = gnu.header.symoffset as usize;
            symoffset <= object.dynsym.len()
                && object.dynsym[..symoffset]
                    .iter()
                    .all(|s| !s.is_defined() || s.is_local() || matches!(s.st_other & 3, 1 | 2))
        });
        if gnu_covers_all {
            table.index_mode = SymbolIndexMode::GnuHash;
            for symbol in &object.dynsym {
                if !symbol.is_defined() || symbol.is_local() || matches!(symbol.st_other & 3, 1 | 2)
                {
                    continue;
                }
                let _ = object.symbol_name(symbol)?;
            }
        } else if object
            .elf_hash
            .as_ref()
            .is_some_and(|h| h.bucket_count() > 0 && h.chain_len() >= object.dynsym.len())
        {
            table.index_mode = SymbolIndexMode::ElfHash;
            for symbol in &object.dynsym {
                if !symbol.is_defined() || symbol.is_local() || matches!(symbol.st_other & 3, 1 | 2)
                {
                    continue;
                }
                let _ = object.symbol_name(symbol)?;
            }
        } else {
            table.index_mode = SymbolIndexMode::FallbackMap;
            for (index, symbol) in object.dynsym.iter().enumerate() {
                if !symbol.is_defined() || symbol.is_local() || matches!(symbol.st_other & 3, 1 | 2)
                {
                    continue;
                }
                let name = object.symbol_name(symbol)?;
                if !name.is_empty() {
                    table
                        .symbols
                        .entry(name.to_owned())
                        .or_default()
                        .push(index);
                }
            }
        }
        Some(table)
    }

    /// GNU permits a truly unversioned replacement provider. A provider with
    /// VERDEF, however, must advertise every strong requested version even if
    /// no relocation in the consumer currently refers to it. Weak requirements
    /// do not make an otherwise compatible load fail.
    pub(super) fn satisfies(&self, requirement: &Requirement) -> bool {
        !self.has_definitions
            || requirement.versions.iter().all(|required| {
                required.weak || self.definitions.get(&required.name) == Some(&required.hash)
            })
    }

    pub(super) fn name(&self, index: usize) -> Option<&str> {
        let index = self.raw.get(index)? & 0x7fff;
        (index > 1)
            .then(|| self.names.get(&index).map(String::as_str))
            .flatten()
    }

    #[allow(dead_code)]
    pub(super) fn relocation(&self, index: usize) -> Lookup {
        let hidden = self
            .raw
            .get(index)
            .and_then(|raw| self.hidden_requests.get(&(raw & 0x7fff)))
            .copied()
            .unwrap_or(false);
        Lookup::Relocation { hidden }
    }

    pub(super) fn lookup<'a>(
        &self,
        object: &'a LoadedObject,
        name: &str,
        requested: Option<&str>,
        mode: Lookup,
    ) -> Option<&'a Elf64Symbol> {
        if name.is_empty() {
            return None;
        }
        let mut exact: Option<&'a Elf64Symbol> = None;
        let mut fallback: Option<&'a Elf64Symbol> = None;
        let mut ambiguous = false;
        let mut malformed = false;
        let mut consider = |slot: usize| -> core::ops::ControlFlow<()> {
            let Some(symbol) = object.dynsym.get(slot) else {
                malformed = true;
                return core::ops::ControlFlow::Break(());
            };
            if !symbol.is_defined() || symbol.is_local() || matches!(symbol.st_other & 3, 1 | 2) {
                return core::ops::ControlFlow::Continue(());
            }
            // Unversioned providers can interpose versioned imports and are
            // accepted by dlvsym. Do not confuse them with index 1 in a DSO
            // that *does* have a version table.
            if !self.versioned {
                exact = Some(symbol);
                return core::ops::ControlFlow::Break(());
            }
            let Some(&raw) = self.raw.get(slot) else {
                malformed = true;
                return core::ops::ControlFlow::Break(());
            };
            let index = raw & 0x7fff;
            if index == 0 {
                return core::ops::ControlFlow::Continue(());
            }
            if let Some(requested) = requested {
                if self.name(slot).unwrap_or("") == requested {
                    exact = Some(symbol);
                    return core::ops::ControlFlow::Break(());
                }
                if !matches!(mode, Lookup::Relocation { hidden: false })
                    || index != 1
                    || raw & 0x8000 != 0
                {
                    return core::ops::ControlFlow::Continue(());
                }
            } else {
                let compatibility = matches!(mode, Lookup::Relocation { .. }) && index == 2;
                if compatibility || (index == 1 && raw & 0x8000 == 0) {
                    exact = Some(symbol);
                    return core::ops::ControlFlow::Break(());
                }
                if raw & 0x8000 != 0 {
                    return core::ops::ControlFlow::Continue(());
                }
            }
            // GNU accepts a unique public version when no exact/base match
            // exists. Never choose one arbitrarily when a malformed table
            // exposes more than one public version of the same name. Guard
            // against cyclic SysV chains revisiting the same symbol slot.
            if let Some(prev) = fallback
                && !std::ptr::eq(prev, symbol)
            {
                ambiguous = true;
            }
            fallback = Some(symbol);
            core::ops::ControlFlow::Continue(())
        };
        match self.index_mode {
            SymbolIndexMode::GnuHash => {
                if let Some(gnu_hash) = &object.gnu_hash {
                    gnu_hash.for_each_match(
                        name.as_bytes(),
                        &object.dynsym,
                        &object.dynstr,
                        &mut consider,
                    );
                }
            }
            SymbolIndexMode::ElfHash => {
                if let Some(elf_hash_table) = &object.elf_hash {
                    let hash = elf_hash(name.as_bytes());
                    elf_hash_table.for_each_match(
                        hash,
                        name.as_bytes(),
                        &object.dynsym,
                        &object.dynstr,
                        &mut consider,
                    );
                }
            }
            SymbolIndexMode::FallbackMap => {
                if let Some(slots) = self.symbols.get(name) {
                    for &slot in slots {
                        if consider(slot).is_break() {
                            break;
                        }
                    }
                }
            }
        }
        if malformed {
            None
        } else if let Some(symbol) = exact {
            Some(symbol)
        } else if ambiguous {
            None
        } else {
            fallback
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use frankenlibc_core::elf::{Elf64ProgramHeader, ProgramFlags};

    fn push_u16(buf: &mut Vec<u8>, v: u16) {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    fn push_u32(buf: &mut Vec<u8>, v: u32) {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    fn push_dyn(buf: &mut Vec<u8>, tag: i64, val: u64) {
        buf.extend_from_slice(&tag.to_le_bytes());
        buf.extend_from_slice(&val.to_le_bytes());
    }

    fn build_packed_version_fixture() -> (Vec<u8>, LoadedObject, usize) {
        let mut bytes = Vec::new();
        // String table at offset 0.
        let strtab_off = bytes.len() as u64;
        bytes.push(0);
        let off_vdef_a = bytes.len() as u32;
        bytes.extend_from_slice(b"VDEF_A\0");
        let off_vdef_b = bytes.len() as u32;
        bytes.extend_from_slice(b"VDEF_B\0");
        let off_lib_a = bytes.len() as u32;
        bytes.extend_from_slice(b"liba.so\0");
        let off_lib_b = bytes.len() as u32;
        bytes.extend_from_slice(b"libb.so\0");
        let off_ver_a = bytes.len() as u32;
        bytes.extend_from_slice(b"VER_A\0");
        let off_ver_b = bytes.len() as u32;
        bytes.extend_from_slice(b"VER_B\0");
        let off_op = bytes.len() as u32;
        bytes.extend_from_slice(b"op\0");
        let strtab_sz = bytes.len() as u64 - strtab_off;
        while bytes.len() % 8 != 0 {
            bytes.push(0);
        }

        // Packed VERDEF: two 20-byte headers followed by a 3x8-byte aux pool
        // (`vd_aux = 40 > vd_next = 20`, matching lld/gold/mold layout).
        let verdef_off = bytes.len() as u64;
        // Verdef #0 at +0: index 2, aux_count 1, aux at +40, next at +20
        push_u16(&mut bytes, 1);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 2);
        push_u16(&mut bytes, 1);
        push_u32(&mut bytes, elf_hash(b"VDEF_A"));
        push_u32(&mut bytes, 40);
        push_u32(&mut bytes, 20);
        // Verdef #1 at +20: index 3, aux_count 2, aux at +28 (+48 from base), next 0
        push_u16(&mut bytes, 1);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 3);
        push_u16(&mut bytes, 2);
        push_u32(&mut bytes, elf_hash(b"VDEF_B"));
        push_u32(&mut bytes, 28);
        push_u32(&mut bytes, 0);
        // Verdaux pool at +40, +48, +56
        push_u32(&mut bytes, off_vdef_a);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, off_vdef_b);
        push_u32(&mut bytes, 8);
        push_u32(&mut bytes, off_vdef_a);
        push_u32(&mut bytes, 0);

        while bytes.len() % 8 != 0 {
            bytes.push(0);
        }
        // Packed VERNEED: two 16-byte headers followed by two 16-byte vernaux
        // entries (`vn_aux = 32 > vn_next = 16`, matching libLLVM.so.21.1).
        let verneed_off = bytes.len() as u64;
        // Verneed #0 at +0: aux_count 1, liba.so, aux at +32, next at +16
        push_u16(&mut bytes, 1);
        push_u16(&mut bytes, 1);
        push_u32(&mut bytes, off_lib_a);
        let vn0_aux_pos = bytes.len();
        push_u32(&mut bytes, 32);
        push_u32(&mut bytes, 16);
        // Verneed #1 at +16: aux_count 1, libb.so, aux at +32 (+48 from base), next 0
        push_u16(&mut bytes, 1);
        push_u16(&mut bytes, 1);
        push_u32(&mut bytes, off_lib_b);
        push_u32(&mut bytes, 32);
        push_u32(&mut bytes, 0);
        // Vernaux #0 at +32: VER_A, index 4, strong
        push_u32(&mut bytes, elf_hash(b"VER_A"));
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 4);
        push_u32(&mut bytes, off_ver_a);
        push_u32(&mut bytes, 0);
        // Vernaux #1 at +48: VER_B, index 5, weak (VER_FLG_WEAK = 2)
        push_u32(&mut bytes, elf_hash(b"VER_B"));
        push_u16(&mut bytes, 2);
        push_u16(&mut bytes, 5);
        push_u32(&mut bytes, off_ver_b);
        push_u32(&mut bytes, 0);

        // Null symbol, op@VDEF_A (non-default), op@@VDEF_B (default).
        let versym_off = bytes.len() as u64;
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0x8002);
        push_u16(&mut bytes, 3);
        while bytes.len() % 8 != 0 {
            bytes.push(0);
        }

        // PT_DYNAMIC
        let dyn_off = bytes.len() as u64;
        push_dyn(&mut bytes, 5, strtab_off);
        push_dyn(&mut bytes, 10, strtab_sz);
        push_dyn(&mut bytes, VERDEF, verdef_off);
        push_dyn(&mut bytes, VERDEFNUM, 2);
        push_dyn(&mut bytes, VERNEED, verneed_off);
        push_dyn(&mut bytes, VERNEEDNUM, 2);
        push_dyn(&mut bytes, VERSYM, versym_off);
        push_dyn(&mut bytes, 0, 0);
        let dyn_sz = bytes.len() as u64 - dyn_off;

        let total = bytes.len() as u64;
        let op = |st_value| Elf64Symbol {
            st_name: off_op,
            st_info: 0x12, // STB_GLOBAL | STT_FUNC
            st_other: 0,
            st_shndx: 1,
            st_value,
            st_size: 4,
        };
        let object = LoadedObject {
            base: 0,
            entry: None,
            program_headers: vec![
                Elf64ProgramHeader {
                    p_type: ProgramType::Load,
                    p_flags: ProgramFlags(ProgramFlags::PF_R),
                    p_offset: 0,
                    p_vaddr: 0,
                    p_paddr: 0,
                    p_filesz: total,
                    p_memsz: total,
                    p_align: 0x1000,
                },
                Elf64ProgramHeader {
                    p_type: ProgramType::Dynamic,
                    p_flags: ProgramFlags(ProgramFlags::PF_R),
                    p_offset: dyn_off,
                    p_vaddr: dyn_off,
                    p_paddr: dyn_off,
                    p_filesz: dyn_sz,
                    p_memsz: dyn_sz,
                    p_align: 8,
                },
            ],
            section_headers: Vec::new(),
            dynsym: vec![
                Elf64Symbol {
                    st_name: 0,
                    st_info: 0,
                    st_other: 0,
                    st_shndx: 0,
                    st_value: 0,
                    st_size: 0,
                },
                op(0x10),
                op(0x20),
            ],
            dynstr: bytes[..strtab_sz as usize].to_vec(),
            gnu_hash: None,
            elf_hash: None,
            soname: None,
            needed_libraries: Vec::new(),
            symbol_versions: Vec::new(),
            rela_dyn: Vec::new(),
            rela_plt: Vec::new(),
            relr_dyn: Vec::new(),
            legacy_init: None,
            legacy_fini: None,
            init_array: Vec::new(),
            fini_array: Vec::new(),
            relro_start: None,
            relro_size: 0,
            tls_segment: None,
        };
        (bytes, object, vn0_aux_pos)
    }

    #[test]
    fn public_lookup_distinguishes_old_default_and_absent_versions() {
        let (bytes, object, _) = build_packed_version_fixture();
        let table = Table::parse(&bytes, &object).expect("valid version tables");
        let lookup = |version| {
            table
                .lookup(&object, "op", version, Lookup::Public)
                .map(|symbol| symbol.st_value)
        };
        assert_eq!(lookup(Some("VDEF_A")), Some(0x10));
        assert_eq!(lookup(Some("VDEF_B")), Some(0x20));
        assert_eq!(lookup(None), Some(0x20));
        assert_eq!(lookup(Some("VDEF_C")), None);
        // An imported version name in the same object is not an export.
        assert_eq!(lookup(Some("VER_A")), None);
    }

    #[test]
    fn packed_verdef_and_verneed_aux_pools_parse_and_reject_corruption() {
        let (bytes, object, vn0_aux_pos) = build_packed_version_fixture();
        let table = Table::parse(&bytes, &object)
            .expect("packed lld/gold/mold VERDEF+VERNEED aux pools must parse");
        assert!(table.has_definitions);
        assert_eq!(table.definitions.get("VDEF_A"), Some(&elf_hash(b"VDEF_A")));
        assert_eq!(table.definitions.get("VDEF_B"), Some(&elf_hash(b"VDEF_B")));
        assert_eq!(table.requirements.len(), 2);
        assert_eq!(table.requirements[0].library, "liba.so");
        assert_eq!(table.requirements[0].versions.len(), 1);
        assert_eq!(table.requirements[0].versions[0].name, "VER_A");
        assert!(!table.requirements[0].versions[0].weak);
        assert_eq!(table.requirements[1].library, "libb.so");
        assert_eq!(table.requirements[1].versions.len(), 1);
        assert_eq!(table.requirements[1].versions[0].name, "VER_B");
        assert!(table.requirements[1].versions[0].weak);

        // Out-of-bounds aux offset must be rejected.
        let mut oob = bytes.clone();
        oob[vn0_aux_pos..vn0_aux_pos + 4].copy_from_slice(&0xffff_u32.to_le_bytes());
        assert!(Table::parse(&oob, &object).is_none());

        // Overlapping vn_next (< 16) must still be rejected as malformed/cyclic.
        let mut bad_next = bytes;
        bad_next[vn0_aux_pos + 4..vn0_aux_pos + 8].copy_from_slice(&8_u32.to_le_bytes());
        assert!(Table::parse(&bad_next, &object).is_none());
    }

    #[test]
    fn default_symver_ver_flg_base_and_soname_verdef_parse_cleanly() {
        // Exact `--default-symver` layout (libjansson, libjson-glib, libraptor2):
        // Record 0 has VER_FLG_BASE (flags=1, vd_ndx=1, name="libjansson.so.4")
        // Record 1 has flags=0, vd_ndx=2, name="libjansson.so.4" (same string!).
        let mut bytes = vec![0u8];
        let off_soname = bytes.len() as u32;
        bytes.extend_from_slice(b"libjansson.so.4\0");
        let off_sym = bytes.len() as u32;
        bytes.extend_from_slice(b"json_loads\0");
        let strtab_sz = bytes.len() as u64;
        while bytes.len() % 8 != 0 {
            bytes.push(0);
        }

        let verdef_off = bytes.len() as u64;
        let soname_hash = elf_hash(b"libjansson.so.4");
        // Verdef #0: VER_FLG_BASE (flags = 1), vd_ndx = 1, aux at +20, next at +28
        push_u16(&mut bytes, 1);
        push_u16(&mut bytes, 1); // VER_FLG_BASE
        push_u16(&mut bytes, 1);
        push_u16(&mut bytes, 1);
        push_u32(&mut bytes, soname_hash);
        push_u32(&mut bytes, 20);
        push_u32(&mut bytes, 28);
        push_u32(&mut bytes, off_soname);
        push_u32(&mut bytes, 0);
        // Verdef #1: flags = 0, vd_ndx = 2, same SONAME string, aux at +20, next = 0
        push_u16(&mut bytes, 1);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 2);
        push_u16(&mut bytes, 1);
        push_u32(&mut bytes, soname_hash);
        push_u32(&mut bytes, 20);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, off_soname);
        push_u32(&mut bytes, 0);

        // VERSYM: slot 0 = 0 (UNDEF), slot 1 = 2 (libjansson.so.4)
        let versym_off = bytes.len() as u64;
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 2);
        while bytes.len() % 8 != 0 {
            bytes.push(0);
        }

        let dyn_off = bytes.len() as u64;
        push_dyn(&mut bytes, 5, 0);
        push_dyn(&mut bytes, 10, strtab_sz);
        push_dyn(&mut bytes, VERDEF, verdef_off);
        push_dyn(&mut bytes, VERDEFNUM, 2);
        push_dyn(&mut bytes, VERSYM, versym_off);
        push_dyn(&mut bytes, 0, 0);
        let dyn_sz = bytes.len() as u64 - dyn_off;
        let total = bytes.len() as u64;

        let object = LoadedObject {
            base: 0,
            entry: None,
            program_headers: vec![
                Elf64ProgramHeader {
                    p_type: ProgramType::Load,
                    p_flags: ProgramFlags(ProgramFlags::PF_R),
                    p_offset: 0,
                    p_vaddr: 0,
                    p_paddr: 0,
                    p_filesz: total,
                    p_memsz: total,
                    p_align: 0x1000,
                },
                Elf64ProgramHeader {
                    p_type: ProgramType::Dynamic,
                    p_flags: ProgramFlags(ProgramFlags::PF_R),
                    p_offset: dyn_off,
                    p_vaddr: dyn_off,
                    p_paddr: dyn_off,
                    p_filesz: dyn_sz,
                    p_memsz: dyn_sz,
                    p_align: 8,
                },
            ],
            section_headers: Vec::new(),
            dynsym: vec![
                Elf64Symbol {
                    st_name: 0,
                    st_info: 0,
                    st_other: 0,
                    st_shndx: 0,
                    st_value: 0,
                    st_size: 0,
                },
                Elf64Symbol {
                    st_name: off_sym,
                    st_info: (1 << 4) | 2, // STB_GLOBAL | STT_FUNC
                    st_other: 0,
                    st_shndx: 1,
                    st_value: 0x1000,
                    st_size: 16,
                },
            ],
            dynstr: bytes[..strtab_sz as usize].to_vec(),
            gnu_hash: None,
            elf_hash: None,
            soname: Some("libjansson.so.4".to_owned()),
            needed_libraries: Vec::new(),
            symbol_versions: Vec::new(),
            rela_dyn: Vec::new(),
            rela_plt: Vec::new(),
            relr_dyn: Vec::new(),
            legacy_init: None,
            legacy_fini: None,
            init_array: Vec::new(),
            fini_array: Vec::new(),
            relro_start: None,
            relro_size: 0,
            tls_segment: None,
        };

        let table = Table::parse(&bytes, &object)
            .expect("--default-symver VER_FLG_BASE + matching ndx=2 VERDEF must parse");
        assert!(table.has_definitions);
        assert_eq!(table.definitions.len(), 1);
        assert_eq!(table.definitions.get("libjansson.so.4"), Some(&soname_hash));
        let req_ok = Requirement {
            library: "libjansson.so.4".to_owned(),
            versions: vec![RequiredVersion {
                name: "libjansson.so.4".to_owned(),
                hash: soname_hash,
                weak: false,
            }],
        };
        assert!(table.satisfies(&req_ok));
        let req_missing = Requirement {
            library: "libjansson.so.4".to_owned(),
            versions: vec![RequiredVersion {
                name: "OTHER_1.0".to_owned(),
                hash: elf_hash(b"OTHER_1.0"),
                weak: false,
            }],
        };
        assert!(!table.satisfies(&req_missing));
        assert!(
            table
                .lookup(
                    &object,
                    "json_loads",
                    Some("libjansson.so.4"),
                    Lookup::Public
                )
                .is_some()
        );
    }

    #[test]
    fn ver_flg_base_only_does_not_publish_version_definitions() {
        let mut bytes = vec![0u8];
        let off_soname = bytes.len() as u32;
        bytes.extend_from_slice(b"libbaseonly.so.1\0");
        let strtab_sz = bytes.len() as u64;
        while bytes.len() % 8 != 0 {
            bytes.push(0);
        }
        let verdef_off = bytes.len() as u64;
        let soname_hash = elf_hash(b"libbaseonly.so.1");
        // Single VER_FLG_BASE record (flags = 1, vd_ndx = 1, next = 0).
        push_u16(&mut bytes, 1);
        push_u16(&mut bytes, 1);
        push_u16(&mut bytes, 1);
        push_u16(&mut bytes, 1);
        push_u32(&mut bytes, soname_hash);
        push_u32(&mut bytes, 20);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, off_soname);
        push_u32(&mut bytes, 0);
        while bytes.len() % 8 != 0 {
            bytes.push(0);
        }
        let dyn_off = bytes.len() as u64;
        push_dyn(&mut bytes, 5, 0);
        push_dyn(&mut bytes, 10, strtab_sz);
        push_dyn(&mut bytes, VERDEF, verdef_off);
        push_dyn(&mut bytes, VERDEFNUM, 1);
        push_dyn(&mut bytes, 0, 0);
        let dyn_sz = bytes.len() as u64 - dyn_off;
        let total = bytes.len() as u64;
        let object = LoadedObject {
            base: 0,
            entry: None,
            program_headers: vec![
                Elf64ProgramHeader {
                    p_type: ProgramType::Load,
                    p_flags: ProgramFlags(ProgramFlags::PF_R),
                    p_offset: 0,
                    p_vaddr: 0,
                    p_paddr: 0,
                    p_filesz: total,
                    p_memsz: total,
                    p_align: 0x1000,
                },
                Elf64ProgramHeader {
                    p_type: ProgramType::Dynamic,
                    p_flags: ProgramFlags(ProgramFlags::PF_R),
                    p_offset: dyn_off,
                    p_vaddr: dyn_off,
                    p_paddr: dyn_off,
                    p_filesz: dyn_sz,
                    p_memsz: dyn_sz,
                    p_align: 8,
                },
            ],
            section_headers: Vec::new(),
            dynsym: vec![Elf64Symbol {
                st_name: 0,
                st_info: 0,
                st_other: 0,
                st_shndx: 0,
                st_value: 0,
                st_size: 0,
            }],
            dynstr: bytes[..strtab_sz as usize].to_vec(),
            gnu_hash: None,
            elf_hash: None,
            soname: Some("libbaseonly.so.1".to_owned()),
            needed_libraries: Vec::new(),
            symbol_versions: Vec::new(),
            rela_dyn: Vec::new(),
            rela_plt: Vec::new(),
            relr_dyn: Vec::new(),
            legacy_init: None,
            legacy_fini: None,
            init_array: Vec::new(),
            fini_array: Vec::new(),
            relro_start: None,
            relro_size: 0,
            tls_segment: None,
        };

        let table = Table::parse(&bytes, &object).expect("base-only VERDEF must parse");
        assert!(!table.has_definitions);
        assert!(table.definitions.is_empty());
        // Unversioned provider satisfies requirements per GNU ELF spec.
        let req = Requirement {
            library: "libbaseonly.so.1".to_owned(),
            versions: vec![RequiredVersion {
                name: "ANY_1.0".to_owned(),
                hash: elf_hash(b"ANY_1.0"),
                weak: false,
            }],
        };
        assert!(table.satisfies(&req));
    }
}
