//! Borrowed, allocation-free decoding of the administrator's ldconfig cache.
//!
//! This startup reader follows the same on-disk contract as dlfcn_cache, but
//! needs neither libc nor an allocator. All offsets are checked against the
//! declared tables. A malformed optional hwcaps extension disables optimized
//! entries without discarding valid baseline entries. Selection is stable by
//! CPU/OS capability rank, independently of the order written by ldconfig.

use core::ops::Range;

use super::hwcaps::Capabilities;

pub(super) const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 131_072;
const MAX_STRING: usize = 4096;
const NEW_MAGIC: &[u8] = b"glibc-ld.so.cache1.1";
const OLD_MAGIC: &[u8] = b"ld.so-1.7.0";
const NEW_HEADER: usize = 48;
const OLD_HEADER: usize = 16;
const NEW_ENTRY: usize = 24;
const OLD_ENTRY: usize = 12;
const EXTENSION_MAGIC: u32 = 0xeaa4_2174;
const HWCAP_EXTENSION: u64 = 1 << 62;
const ISA_INDEX_MASK: u64 = 0x3ff;
const BASELINE_RANK: usize = 3;

/// The same directories govern fallback search and DF_1_NODEFLIB filtering.
/// Keep the installed FrankenLibC prefix ahead of the distro fallbacks.
pub(super) const DEFAULT_DIRECTORIES: &[&[u8]] = if cfg!(target_arch = "aarch64") {
    &[
        b"/usr/lib/frankenlibc",
        b"/lib/frankenlibc",
        b"/lib/aarch64-linux-gnu",
        b"/usr/lib/aarch64-linux-gnu",
        b"/lib64",
        b"/usr/lib64",
        b"/lib",
        b"/usr/lib",
    ]
} else {
    &[
        b"/usr/lib/frankenlibc",
        b"/lib/frankenlibc",
        b"/lib/x86_64-linux-gnu",
        b"/usr/lib/x86_64-linux-gnu",
        b"/lib64",
        b"/usr/lib64",
        b"/lib",
        b"/usr/lib",
    ]
};

pub(super) const fn native_flags() -> u32 {
    if cfg!(target_arch = "x86_64") {
        0x0303 // FLAG_X8664_LIB64 | FLAG_ELF_LIBC6; excludes i386 and x32.
    } else if cfg!(target_arch = "aarch64") {
        0x0a03 // FLAG_AARCH64_LIB64 | FLAG_ELF_LIBC6.
    } else {
        u32::MAX
    }
}

fn word(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn entries_end(start: usize, count: u32, size: usize) -> Option<usize> {
    let count = usize::try_from(count).ok()?;
    if count > MAX_ENTRIES {
        return None;
    }
    start.checked_add(count.checked_mul(size)?)
}

#[derive(Debug)]
pub(super) struct Cache<'a> {
    bytes: &'a [u8],
    entries: &'a [u8],
    entry_size: usize,
    strings: Range<usize>,
    string_base: usize,
    hwcaps: Option<&'a [u8]>,
}

impl<'a> Cache<'a> {
    pub(super) fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        if bytes.starts_with(b"glibc-ld.so.cache") {
            return Self::modern(bytes, 0);
        }
        if !bytes.starts_with(OLD_MAGIC) {
            return None;
        }
        let end = entries_end(OLD_HEADER, word(bytes, 12)?, OLD_ENTRY)?;
        let entries = bytes.get(OLD_HEADER..end)?;
        let aligned = end.checked_add(7)? & !7;
        if bytes
            .get(aligned..)
            .is_some_and(|tail| tail.starts_with(b"glibc-ld.so.cache"))
        {
            // A corrupt embedded new table must not silently downgrade to an
            // old table which discarded architecture/capability information.
            return Self::modern(bytes, aligned);
        }
        Some(Self {
            bytes,
            entries,
            entry_size: OLD_ENTRY,
            strings: end..bytes.len(),
            string_base: end,
            hwcaps: None,
        })
    }

    fn modern(bytes: &'a [u8], base: usize) -> Option<Self> {
        let start = base.checked_add(NEW_HEADER)?;
        let header = bytes.get(base..start)?;
        if !header.starts_with(NEW_MAGIC) {
            return None;
        }
        let endian = header[28] & 3;
        let native_endian = if cfg!(target_endian = "little") { 2 } else { 3 };
        // Zero is the pre-endianness-field layout; higher flag bits are reserved.
        if endian != 0 && endian != native_endian {
            return None;
        }
        let end = entries_end(start, word(header, 20)?, NEW_ENTRY)?;
        let strings_end = end.checked_add(usize::try_from(word(header, 24)?).ok()?)?;
        bytes.get(end..strings_end)?;
        Some(Self {
            bytes,
            entries: bytes.get(start..end)?,
            entry_size: NEW_ENTRY,
            strings: end..strings_end,
            // Entry strings are relative to the modern header, including in
            // combined old/new caches. Extension offsets are absolute instead.
            string_base: base,
            // Only a standalone modern cache authorizes optional-ISA entries.
            // Combined compatibility caches retain baseline selection, matching
            // the live GNU oracle in tests/search.py (including real ldconfig
            // output). Their modern table still supplies checked ABI/strings.
            hwcaps: if base == 0 {
                extension(bytes, word(header, 32)?, strings_end)
            } else {
                None
            },
        })
    }

    fn string(&self, offset: u32) -> Option<&'a [u8]> {
        let start = self
            .string_base
            .checked_add(usize::try_from(offset).ok()?)?;
        if !self.strings.contains(&start) {
            return None;
        }
        let tail = self.bytes.get(start..self.strings.end)?;
        let end = tail.iter().take(MAX_STRING).position(|&byte| byte == 0)?;
        Some(&tail[..end])
    }

    fn rank(&self, entry: &[u8], capabilities: Capabilities) -> Option<usize> {
        if self.entry_size == OLD_ENTRY {
            return Some(BASELINE_RANK);
        }
        let bits = u64::from_ne_bytes(entry.get(16..24)?.try_into().ok()?);
        if bits == 0 {
            return Some(BASELINE_RANK);
        }
        if (bits >> 32) & !ISA_INDEX_MASK != HWCAP_EXTENSION >> 32 {
            return None;
        }
        let table = self.hwcaps?;
        let index = usize::try_from(bits as u32).ok()?.checked_mul(4)?;
        let name = self.string(word(table, index)?)?;
        capabilities.rank(name, ((bits >> 32) & ISA_INDEX_MASK) as u32)
    }

    /// Try whole cached pathnames in capability order, then baseline order.
    /// The callback can reject missing/stale files and continue to the next
    /// candidate. Four bounded scans avoid heap allocation or fixed result caps.
    pub(super) fn find<T>(
        &self,
        name: &[u8],
        capabilities: Capabilities,
        no_default: bool,
        mut accept: impl FnMut(&[u8]) -> Option<T>,
    ) -> Option<T> {
        if name.is_empty() || name.len() >= MAX_STRING || name.contains(&0) || name.contains(&b'/')
        {
            return None;
        }
        for wanted in 0..=BASELINE_RANK {
            for entry in self.entries.chunks_exact(self.entry_size) {
                if word(entry, 0) != Some(native_flags())
                    || word(entry, 4).and_then(|offset| self.string(offset)) != Some(name)
                    || self.rank(entry, capabilities) != Some(wanted)
                {
                    continue;
                }
                let Some(path) = word(entry, 8).and_then(|offset| self.string(offset)) else {
                    continue;
                };
                if !path.starts_with(b"/")
                    || (no_default && is_default_path(path))
                    || (wanted == BASELINE_RANK
                        && path
                            .split(|&c| c == b'/')
                            .any(|part| part == b"glibc-hwcaps"))
                {
                    continue;
                }
                if let Some(result) = accept(path) {
                    return Some(result);
                }
            }
        }
        None
    }
}

fn is_default_path(path: &[u8]) -> bool {
    DEFAULT_DIRECTORIES.iter().any(|directory| {
        // Compare components so /lib64-extra and /usr/library are not treated
        // as default directories, but their glibc-hwcaps descendants are.
        let mut components = path
            .split(|&c| c == b'/')
            .filter(|part| !part.is_empty() && *part != b".");
        directory
            .split(|&c| c == b'/')
            .filter(|part| !part.is_empty())
            .all(|part| components.next() == Some(part))
    })
}

fn extension(bytes: &[u8], offset: u32, strings_end: usize) -> Option<&[u8]> {
    let offset = usize::try_from(offset).ok()?;
    if offset == 0 || offset % 4 != 0 || offset < strings_end {
        return None;
    }
    if word(bytes, offset)? != EXTENSION_MAGIC {
        return None;
    }
    let count = usize::try_from(word(bytes, offset.checked_add(4)?)?).ok()?;
    let start = offset.checked_add(8)?;
    let end = start.checked_add(count.checked_mul(16)?)?;
    let sections = bytes.get(start..end)?;
    let mut result = None;
    for section in sections.chunks_exact(16) {
        let begin = usize::try_from(word(section, 8)?).ok()?;
        let length = usize::try_from(word(section, 12)?).ok()?;
        let limit = begin.checked_add(length)?;
        let contents = bytes.get(begin..limit)?;
        if word(section, 0)? == 1 {
            if result.is_some()
                || word(section, 4)? != 0
                || begin % 4 != 0
                || length == 0
                || length % 4 != 0
                || begin < strings_end
                || (begin < end && offset < limit)
            {
                return None;
            }
            result = Some(contents);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn put(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }

    fn fixture(entries: &[(&[u8], &[u8], u32, u64)], names: &[&[u8]]) -> Vec<u8> {
        let start = NEW_HEADER + entries.len() * NEW_ENTRY;
        let mut bytes = vec![0; start];
        bytes[..NEW_MAGIC.len()].copy_from_slice(NEW_MAGIC);
        put(&mut bytes, 20, entries.len() as u32);
        bytes[28] = if cfg!(target_endian = "little") { 2 } else { 3 };
        for (index, &(key, path, flags, hwcap)) in entries.iter().enumerate() {
            let offset = NEW_HEADER + index * NEW_ENTRY;
            let key_offset = bytes.len() as u32;
            bytes.extend_from_slice(key);
            bytes.push(0);
            let value_offset = bytes.len() as u32;
            bytes.extend_from_slice(path);
            bytes.push(0);
            put(&mut bytes, offset, flags);
            put(&mut bytes, offset + 4, key_offset);
            put(&mut bytes, offset + 8, value_offset);
            bytes[offset + 16..offset + 24].copy_from_slice(&hwcap.to_ne_bytes());
        }
        let mut offsets = Vec::new();
        for name in names {
            offsets.push(bytes.len() as u32);
            bytes.extend_from_slice(name);
            bytes.push(0);
        }
        let string_bytes = (bytes.len() - start) as u32;
        put(&mut bytes, 24, string_bytes);
        if !names.is_empty() {
            let extension = (bytes.len() + 3) & !3;
            bytes.resize(extension + 24 + offsets.len() * 4, 0);
            put(&mut bytes, 32, extension as u32);
            put(&mut bytes, extension, EXTENSION_MAGIC);
            put(&mut bytes, extension + 4, 1);
            put(&mut bytes, extension + 8, 1);
            put(&mut bytes, extension + 16, (extension + 24) as u32);
            put(&mut bytes, extension + 20, (offsets.len() * 4) as u32);
            for (index, offset) in offsets.into_iter().enumerate() {
                put(&mut bytes, extension + 24 + index * 4, offset);
            }
        }
        bytes
    }

    fn paths(bytes: &[u8], level: u8, no_default: bool) -> Vec<Vec<u8>> {
        let mut result = Vec::new();
        Cache::parse(bytes).unwrap().find(
            b"libchoice.so",
            Capabilities::for_x86_level(level),
            no_default,
            |path| {
                result.push(path.to_vec());
                None::<()>
            },
        );
        result
    }

    fn baseline() -> Vec<u8> {
        fixture(
            &[(b"libchoice.so", b"/vendor/libchoice.so", native_flags(), 0)],
            &[],
        )
    }

    #[test]
    fn modern_offsets_and_non_utf8_suffix_shared_strings() {
        let path = b"/vendor/\xff/libchoice.so";
        let mut bytes = fixture(&[(b"unused", path, native_flags(), 0)], &[]);
        let value = word(&bytes, NEW_HEADER + 8).unwrap();
        put(&mut bytes, NEW_HEADER + 4, value + (path.len() - 12) as u32);
        assert_eq!(paths(&bytes, 1, false), vec![path.to_vec()]);
    }

    #[test]
    fn old_cache_strings_are_relative_to_the_end_of_the_entry_table() {
        let mut bytes = vec![0; OLD_HEADER + OLD_ENTRY];
        bytes[..OLD_MAGIC.len()].copy_from_slice(OLD_MAGIC);
        put(&mut bytes, 12, 1);
        put(&mut bytes, OLD_HEADER, native_flags());
        put(&mut bytes, OLD_HEADER + 8, 13);
        bytes.extend_from_slice(b"libchoice.so\0/vendor/libchoice.so\0");
        assert_eq!(
            paths(&bytes, 1, false),
            vec![b"/vendor/libchoice.so".to_vec()]
        );
        put(&mut bytes, OLD_HEADER + 8, u32::MAX);
        assert!(paths(&bytes, 1, false).is_empty());
    }

    #[test]
    fn every_truncation_and_out_of_range_table_is_rejected() {
        let bytes = baseline();
        for end in 0..bytes.len() {
            assert!(Cache::parse(&bytes[..end]).is_none(), "length {end}");
        }
        for (field, value) in [(20, u32::MAX), (24, u32::MAX)] {
            let mut bad = bytes.clone();
            put(&mut bad, field, value);
            assert!(Cache::parse(&bad).is_none());
        }
        assert!(Cache::parse(&vec![0; MAX_BYTES + 1]).is_none());
    }

    #[test]
    fn strings_cannot_escape_the_declared_table_or_use_relative_paths() {
        for field in [NEW_HEADER + 4, NEW_HEADER + 8] {
            for offset in [0, NEW_HEADER as u32, u32::MAX] {
                let mut bad = baseline();
                put(&mut bad, field, offset);
                assert!(paths(&bad, 1, false).is_empty());
            }
        }
        let mut bad = baseline();
        *bad.last_mut().unwrap() = b'x';
        bad.extend_from_slice(&[0; 32]);
        assert!(paths(&bad, 1, false).is_empty());
        let relative = fixture(&[(b"libchoice.so", b"relative.so", native_flags(), 0)], &[]);
        assert!(paths(&relative, 1, false).is_empty());
    }

    #[test]
    fn incompatible_abi_and_endianness_do_not_select_a_library() {
        let wrong = fixture(&[(b"libchoice.so", b"/wrong.so", 0x0803, 0)], &[]);
        assert!(paths(&wrong, 1, false).is_empty());
        for endian in [1, if cfg!(target_endian = "little") { 3 } else { 2 }] {
            let mut bytes = baseline();
            bytes[28] = endian;
            assert!(Cache::parse(&bytes).is_none());
        }
        for endian in [0, if cfg!(target_endian = "little") { 2 } else { 3 }] {
            let mut bytes = baseline();
            bytes[28] = endian | 0x80;
            assert_eq!(paths(&bytes, 1, false).len(), 1);
        }
    }

    fn variants() -> Vec<u8> {
        fixture(
            &[
                (b"libchoice.so", b"/base.so", native_flags(), 0),
                (b"libchoice.so", b"/v2.so", native_flags(), HWCAP_EXTENSION),
                (
                    b"libchoice.so",
                    b"/v4.so",
                    native_flags(),
                    HWCAP_EXTENSION | 2,
                ),
                (
                    b"libchoice.so",
                    b"/v3.so",
                    native_flags(),
                    HWCAP_EXTENSION | 1,
                ),
            ],
            &[b"x86-64-v2", b"x86-64-v3", b"x86-64-v4"],
        )
    }

    #[test]
    fn hardware_ranking_precedes_file_order_and_missing_files_fall_back() {
        let bytes = variants();
        assert_eq!(paths(&bytes, 1, false), vec![b"/base.so".to_vec()]);
        assert_eq!(
            paths(&bytes, 3, false),
            vec![b"/v3.so".to_vec(), b"/v2.so".to_vec(), b"/base.so".to_vec()]
        );
        let accepted = Cache::parse(&bytes).unwrap().find(
            b"libchoice.so",
            Capabilities::for_x86_level(4),
            false,
            |path| (path == b"/base.so").then_some(17),
        );
        assert_eq!(accepted, Some(17));
    }

    #[test]
    fn malformed_extensions_preserve_only_valid_baseline_entries() {
        let seed = variants();
        let ext = word(&seed, 32).unwrap() as usize;
        for (offset, value) in [
            (32, 1),
            (32, u32::MAX),
            (ext, 0),
            (ext + 4, u32::MAX),
            (ext + 12, 1),
            (ext + 16, 0),
            (ext + 20, 3),
        ] {
            let mut bad = seed.clone();
            put(&mut bad, offset, value);
            assert_eq!(paths(&bad, 4, false), vec![b"/base.so".to_vec()]);
        }
        let strings_end = NEW_HEADER + 4 * NEW_ENTRY + word(&seed, 24).unwrap() as usize;
        for end in strings_end..seed.len() {
            assert_eq!(paths(&seed[..end], 4, false), vec![b"/base.so".to_vec()]);
        }
    }

    #[test]
    fn legacy_hwcaps_and_unknown_isa_requirements_are_never_baseline() {
        for bits in [
            1,
            HWCAP_EXTENSION | (3 << 32),
            HWCAP_EXTENSION | (1 << 63),
            HWCAP_EXTENSION | 9,
        ] {
            let bytes = fixture(
                &[(b"libchoice.so", b"/unsafe.so", native_flags(), bits)],
                &[b"x86-64-v2"],
            );
            assert!(paths(&bytes, 3, false).is_empty(), "bits {bits:#x}");
        }
        let bytes = fixture(
            &[(
                b"libchoice.so",
                b"/vendor/glibc-hwcaps/x86-64-v3/libchoice.so",
                native_flags(),
                0,
            )],
            &[],
        );
        assert!(paths(&bytes, 4, false).is_empty());
    }

    #[test]
    fn nodeflib_skips_default_descendants_but_retains_vendor_cache_entries() {
        let bytes = fixture(
            &[
                (b"libchoice.so", b"/lib64/libchoice.so", native_flags(), 0),
                (
                    b"libchoice.so",
                    b"/usr/lib/./libchoice.so",
                    native_flags(),
                    0,
                ),
                (
                    b"libchoice.so",
                    b"/lib64-extra/libchoice.so",
                    native_flags(),
                    0,
                ),
                (b"libchoice.so", b"/vendor/libchoice.so", native_flags(), 0),
            ],
            &[],
        );
        assert_eq!(paths(&bytes, 1, false).len(), 4);
        assert_eq!(
            paths(&bytes, 1, true),
            vec![
                b"/lib64-extra/libchoice.so".to_vec(),
                b"/vendor/libchoice.so".to_vec()
            ]
        );
        assert!(is_default_path(
            b"/lib/x86_64-linux-gnu/glibc-hwcaps/x86-64-v3/x.so"
        ));
        assert!(!is_default_path(b"/usr/library/x.so"));
    }

    #[test]
    fn combined_layout_uses_relative_strings_and_keeps_baseline_compatibility() {
        for count in 0..4 {
            let base = (OLD_HEADER + count * OLD_ENTRY + 7) & !7;
            let mut modern = variants();
            let ext = word(&modern, 32).unwrap() as usize;
            let data = word(&modern, ext + 16).unwrap() as usize;
            put(&mut modern, 32, (base + ext) as u32);
            put(&mut modern, ext + 16, (base + data) as u32);
            let mut bytes = vec![0; base];
            bytes[..OLD_MAGIC.len()].copy_from_slice(OLD_MAGIC);
            put(&mut bytes, 12, count as u32);
            bytes.extend_from_slice(&modern);
            assert_eq!(paths(&bytes, 4, false), vec![b"/base.so".to_vec()]);
            bytes[base + 18] = b'9';
            assert!(Cache::parse(&bytes).is_none());
        }
    }

    #[test]
    fn mutated_cache_bytes_never_escape_ranges_or_panic() {
        let seed = variants();
        for offset in 0..seed.len() {
            for byte in [0, 1, 0x7f, 0x80, 0xff] {
                let mut bytes = seed.clone();
                bytes[offset] = byte;
                if Cache::parse(&bytes).is_some() {
                    let selected = paths(&bytes, 4, false);
                    assert!(selected.len() <= 4);
                    assert!(selected.iter().all(|path| path.starts_with(b"/")));
                }
            }
        }
    }
}
