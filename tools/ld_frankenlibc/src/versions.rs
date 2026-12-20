//! GNU version requirements and definitions in the mapped PT_LOAD segments.
//! Section headers are optional in an executable. All indices used for runtime
//! binding come from the dynamic tables instead.
use super::{
    Elf64Phdr, MAP_ANONYMOUS, MAP_PRIVATE, PF_R, PROT_READ, PROT_WRITE, PT_LOAD, fail, sys_mmap,
};

const VERSYM: i64 = 0x6fff_fff0;
const VERDEF: i64 = 0x6fff_fffc;
const VERDEFNUM: i64 = 0x6fff_fffd;
const VERNEED: i64 = 0x6fff_fffe;
const VERNEEDNUM: i64 = 0x6fff_ffff;
const DT_STRSZ: i64 = 10;
const HIDDEN: u16 = 0x8000;
const INDEX: u16 = 0x7fff;

fn malformed() -> ! {
    fail(b"invalid ELF symbol version table")
}

#[derive(Default)]
pub(super) struct Tags {
    strsz: usize,
    symbols: usize,
    definitions: usize,
    definition_count: usize,
    needs: usize,
    need_count: usize,
}

impl Tags {
    pub(super) fn read(&mut self, tag: i64, value: usize) {
        match tag {
            DT_STRSZ => self.strsz = value,
            VERSYM => self.symbols = value,
            VERDEF => self.definitions = value,
            VERDEFNUM => self.definition_count = value,
            VERNEED => self.needs = value,
            VERNEEDNUM => self.need_count = value,
            _ => {}
        }
    }
}

unsafe fn mapped_tail(base: usize, phdrs: &[Elf64Phdr], address: usize) -> &'static [u8] {
    for ph in phdrs {
        if ph.p_type == PT_LOAD
            && ph.p_flags & PF_R != 0
            && let Some(delta) = address.checked_sub(base.wrapping_add(ph.p_vaddr as usize))
            && delta < ph.p_filesz as usize
        {
            let size = ph.p_filesz as usize - delta;
            if size <= isize::MAX as usize && address.checked_add(size).is_some() {
                return core::slice::from_raw_parts(address as *const u8, size);
            }
        }
    }
    malformed()
}

fn word(buf: &[u8], offset: usize) -> u16 {
    let bytes = buf
        .get(offset..)
        .and_then(|s| s.first_chunk::<2>())
        .unwrap_or_else(|| malformed());
    u16::from_le_bytes(*bytes)
}
fn dword(buf: &[u8], offset: usize) -> u32 {
    let bytes = buf
        .get(offset..)
        .and_then(|s| s.first_chunk::<4>())
        .unwrap_or_else(|| malformed());
    u32::from_le_bytes(*bytes)
}

// Each record's `next` and `aux` offsets are relative to the record itself.
// Pass both the fixed-width header and the full tail from this record onward so
// both interleaved (`ld.bfd`) and packed-header (`lld`/`gold`/`mold`) layouts
// resolve auxiliary chains safely while staying strictly forward-only.
fn records(
    mut bytes: &'static [u8],
    count: usize,
    header: usize,
    mut visit: impl FnMut(&'static [u8], &'static [u8]),
) {
    if count > bytes.len() / header {
        malformed()
    }
    for i in 0..count {
        if bytes.len() < header {
            malformed()
        }
        let next = dword(bytes, header - 4) as usize;
        let last = i + 1 == count;
        if (next == 0) != last || (!last && (next < header || next > bytes.len())) {
            malformed()
        }
        visit(&bytes[..header], bytes);
        if !last {
            bytes = &bytes[next..];
        }
    }
}

#[derive(Clone, Copy)]
struct Slot {
    name: u32,
    hash: u32,
    present: bool,
    hidden_request: bool,
}
#[derive(Clone, Copy)]
pub(super) struct Request {
    pub name: &'static [u8],
    hash: u32,
    hidden: bool,
}

#[derive(Clone, Copy)]
pub(super) struct Versions {
    symbols: &'static [u8],
    strings: &'static [u8],
    definitions: &'static [u8],
    definition_count: usize,
    needs: &'static [u8],
    need_count: usize,
    slots: &'static [Slot],
}

impl Versions {
    pub(super) const EMPTY: Self = Self {
        symbols: &[],
        strings: &[],
        definitions: &[],
        definition_count: 0,
        needs: &[],
        need_count: 0,
        slots: &[],
    };

    pub(super) unsafe fn load(
        base: usize,
        phdrs: &[Elf64Phdr],
        strtab: *const u8,
        tags: Tags,
    ) -> Self {
        // Even an unversioned requester needs a bounded view of its
        // dynamic strings for DT_NEEDED during dependency discovery.
        if tags.strsz == 0
            && tags.symbols == 0
            && tags.definitions == 0
            && tags.needs == 0
            && tags.definition_count == 0
            && tags.need_count == 0
        {
            return Self::EMPTY;
        }
        if strtab.is_null()
            || (tags.definitions == 0) != (tags.definition_count == 0)
            || (tags.needs == 0) != (tags.need_count == 0)
        {
            malformed()
        }
        let view = |offset| {
            if offset == 0 {
                &[][..]
            } else {
                mapped_tail(base, phdrs, base.wrapping_add(offset))
            }
        };
        let mut versions = Self {
            symbols: view(tags.symbols),
            strings: mapped_tail(base, phdrs, strtab as usize)
                .get(..tags.strsz)
                .unwrap_or_else(|| malformed()),
            definitions: view(tags.definitions),
            definition_count: tags.definition_count,
            needs: view(tags.needs),
            need_count: tags.need_count,
            slots: &[],
        };
        let mut max = 0;
        versions.for_each_version(|raw, _, _, _, _| max = max.max((raw & INDEX) as usize));
        if max > 0 {
            let len = max + 1;
            let size = len * core::mem::size_of::<Slot>();
            let ptr = sys_mmap(
                0,
                size,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            );
            if ptr < 0 {
                fail(b"cannot allocate ELF version index")
            }
            // Anonymous zero-fill represents an absent slot. No version index
            // exceeds 15 bits, regardless of the file's declared record counts.
            let slots = core::slice::from_raw_parts_mut(ptr as *mut Slot, len);
            versions.for_each_version(|raw, hash, name, _, _| {
                let old = &mut slots[(raw & INDEX) as usize];
                if old.present
                    && (old.hash != hash || versions.string(old.name) != versions.string(name))
                {
                    malformed()
                }
                *old = Slot {
                    name,
                    hash,
                    present: true,
                    hidden_request: raw & HIDDEN != 0,
                };
            });
            versions.slots = slots;
        }
        versions
    }

    /// The temporary index is needed only while binding the initial images.
    /// The caller owns the unique published object and has finished every lookup.
    pub(super) unsafe fn release_index(&mut self) {
        let address = self.slots.as_ptr() as usize;
        let size = core::mem::size_of_val(self.slots);
        *self = Self::EMPTY;
        if size != 0 {
            super::syscall3(super::sysnr::MUNMAP, address, size, 0);
        }
    }

    pub(super) fn dynamic_string(&self, offset: usize) -> Option<&'static [u8]> {
        let tail = self.strings.get(offset..)?;
        let end = tail.iter().position(|&v| v == 0)?;
        Some(&tail[..end])
    }

    fn string(&self, offset: u32) -> &'static [u8] {
        self.dynamic_string(offset as usize)
            .unwrap_or_else(|| malformed())
    }

    fn for_each_version(&self, mut visit: impl FnMut(u16, u32, u32, Option<&'static [u8]>, bool)) {
        let mut def_aux_budget = self.definitions.len() / 8;
        records(self.definitions, self.definition_count, 20, |rec, tail| {
            let aux_count = word(rec, 6) as usize;
            if word(rec, 0) != 1 || aux_count == 0 {
                malformed()
            }
            def_aux_budget = def_aux_budget
                .checked_sub(aux_count)
                .unwrap_or_else(|| malformed());
            let aux = dword(rec, 12) as usize;
            if aux < 20 {
                malformed()
            }
            let aux_tail = tail.get(aux..).unwrap_or_else(|| malformed());
            let mut primary_name = None;
            records(aux_tail, aux_count, 8, |entry, _| {
                let name = dword(entry, 0);
                let _ = self.string(name);
                if primary_name.is_none() {
                    primary_name = Some(name);
                }
            });
            let name = primary_name.unwrap_or_else(|| malformed());
            let index = word(rec, 4);
            if index == 0 || index & HIDDEN != 0 || self.string(name).is_empty() {
                malformed()
            }
            visit(index, dword(rec, 8), name, None, false);
        });
        let mut need_aux_budget = self.needs.len() / 16;
        records(self.needs, self.need_count, 16, |rec, tail| {
            if word(rec, 0) != 1 {
                malformed()
            }
            let library = self.string(dword(rec, 4));
            let aux = dword(rec, 8) as usize;
            let count = word(rec, 2) as usize;
            if aux < 16 || count == 0 || library.is_empty() {
                malformed()
            }
            need_aux_budget = need_aux_budget
                .checked_sub(count)
                .unwrap_or_else(|| malformed());
            records(
                tail.get(aux..).unwrap_or_else(|| malformed()),
                count,
                16,
                |entry, _| {
                    let raw = word(entry, 6);
                    let name = dword(entry, 8);
                    if raw & INDEX < 2 || self.string(name).is_empty() {
                        malformed()
                    }
                    visit(
                        raw,
                        dword(entry, 0),
                        name,
                        Some(library),
                        word(entry, 4) & 2 != 0,
                    );
                },
            );
        });
    }

    pub(super) fn check_requirements(&self, mut provider: impl FnMut(&[u8]) -> Option<Self>) {
        self.for_each_version(|_, hash, offset, lib, weak| {
            if weak {
                return;
            }
            if let Some(lib) = lib
                && let Some(other) = provider(lib)
                && other.definition_count != 0
            {
                let name = self.string(offset);
                let mut found = false;
                let mut has_non_base = false;
                records(
                    other.definitions,
                    other.definition_count,
                    20,
                    |rec, tail| {
                        // Skip VER_FLG_BASE (bit 0), which names the file's SONAME
                        // rather than an exported symbol version definition.
                        if word(rec, 2) & 1 == 0 {
                            has_non_base = true;
                            if dword(rec, 8) == hash {
                                let aux = dword(rec, 12) as usize;
                                let aux_slice = tail.get(aux..).unwrap_or_else(|| malformed());
                                found |= other.string(dword(aux_slice, 0)) == name;
                            }
                        }
                    },
                );
                if has_non_base && !found {
                    super::sys_write_stderr(b"ld-frankenlibc: missing version ");
                    super::sys_write_stderr(name);
                    super::sys_write_stderr(b" in ");
                    super::sys_write_stderr(lib);
                    super::sys_write_stderr(b"\n");
                    super::sys_exit_group(127)
                }
            }
        });
    }

    fn raw(&self, sym: usize) -> u16 {
        if self.symbols.is_empty() {
            return 1;
        }
        word(
            self.symbols,
            sym.checked_mul(2).unwrap_or_else(|| malformed()),
        )
    }

    pub(super) fn request(&self, sym: usize) -> Option<Request> {
        let index = self.raw(sym) & INDEX;
        if index < 2 {
            return None;
        }
        let v = self
            .slots
            .get(index as usize)
            .filter(|v| v.present)
            .unwrap_or_else(|| malformed());
        Some(Request {
            name: self.string(v.name),
            hash: v.hash,
            hidden: v.hidden_request,
        })
    }

    pub(super) fn match_symbol(&self, sym: usize, request: Option<Request>) -> VersionMatch {
        if self.symbols.is_empty() {
            return VersionMatch::Exact;
        }
        let raw = self.raw(sym);
        let index = raw & INDEX;
        if index == 0 {
            return VersionMatch::Reject;
        }
        if let Some(want) = request {
            if self
                .request(sym)
                .is_some_and(|v| v.hash == want.hash && v.name == want.name)
            {
                return VersionMatch::Exact;
            }
            if index == 1 && raw & HIDDEN == 0 && !want.hidden {
                return VersionMatch::Fallback;
            }
        } else {
            if index == 2 || (index == 1 && raw & HIDDEN == 0) {
                return VersionMatch::Exact;
            }
            if raw & HIDDEN == 0 {
                return VersionMatch::Fallback;
            }
        }
        VersionMatch::Reject
    }
}

pub(super) enum VersionMatch {
    Exact,
    Fallback,
    Reject,
}
