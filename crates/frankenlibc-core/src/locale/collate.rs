//! Multi-level collation over glibc's compiled `LC_COLLATE` tables.
//!
//! The compiled category (see [`super::data`]) carries, for multibyte
//! strings:
//!
//! * `NRULES` (item 0): the number of levels; 0 means plain byte order.
//! * `RULESETS` (item 1): `nrules` flag bytes per ruleset
//!   (`1` forward, `2` backward, `4` position).
//! * `TABLEMB` (item 2): 256 `i32`s indexed by a string's first byte. A
//!   non-negative value is the character's entry; a negative one points into
//!   `EXTRAMB` at a list of longer byte sequences (and ranges) starting with
//!   that byte.
//! * `WEIGHTMB` (item 3): per entry, for each level, a length byte followed by
//!   that many weight bytes.
//! * `EXTRAMB` (item 4) / `INDIRECTMB` (item 5): the multi-byte sequence lists
//!   and range offset tables.
//!
//! An entry is `(ruleset << 24) | weight_index`. Comparison runs level by
//! level: each string becomes a stream of weight *sequences*; runs of
//! characters whose ruleset is backward at this level are replayed in
//! reverse; zero-length sequences are ignorable and, on a position level,
//! the count of them before a sequence matters; a partially compared
//! sequence carries its rest into the next comparison; a string that ends
//! first sorts first. Strings equal at every level compare equal.
//!
//! Measured against glibc 2.43 `strcoll` under en_US.UTF-8: identical on
//! 30k random letter strings, 30k random punctuation/digit strings, and all
//! but 18 of 200k mixed strings (Latin, accents, CJK, digits, punctuation).
//! The residue is one glibc quirk: a backward-ruleset run (digits,
//! punctuation) that contains an ignorable character before a following
//! character, e.g. glibc orders `0-a` before `-0a` although its own
//! `strxfrm` keys order them the other way (244 of the 115,600 pairs of
//! all strings of length <= 4 over `{0 _ a -}`). Not reproduced.
//!
//! All table reads are bounds-checked: the data comes from files.

use super::data::CategoryBlob;

const SORT_BACKWARD: u8 = 2;
const SORT_POSITION: u8 = 4;

/// The multibyte collation tables of one locale.
#[derive(Clone, Copy, Debug)]
pub struct CollateTables<'a> {
    nrules: usize,
    rulesets: &'a [u8],
    table: &'a [u8],
    weights: &'a [u8],
    extra: &'a [u8],
    indirect: &'a [u8],
    // Items 9–12 use native-endian 32-bit words for the wide API.
    wide_table: &'a [u8],
    wide_weights: &'a [u8],
    wide_extra: &'a [u8],
    wide_indirect: &'a [u8],
    /// `COLLSEQMB` (item 16): one byte per byte value.
    collseq_mb: &'a [u8],
    /// `COLLSEQWC` (item 17): a wide character's collation-sequence value.
    collseq_wc: &'a [u8],
}

fn slice_between<'a>(blob: &CategoryBlob<'a>, item: usize, next: usize) -> Option<&'a [u8]> {
    let start = blob.offset(item)?;
    let end = blob.offset(next).unwrap_or(blob.bytes().len());
    blob.bytes().get(start..end.max(start))
}

fn i32_at(bytes: &[u8], index: usize) -> Option<i32> {
    let at = index.checked_mul(4)?;
    let b = bytes.get(at..at + 4)?;
    Some(i32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
}

impl<'a> CollateTables<'a> {
    /// Extract the tables from an `LC_COLLATE` blob. `None` when the blob
    /// has no rules (byte order) or is malformed.
    pub fn from_blob(blob: &CategoryBlob<'a>) -> Option<Self> {
        let nrules = blob.word(0)? as usize;
        if nrules == 0 {
            return None;
        }
        let rulesets = slice_between(blob, 1, 2)?;
        if rulesets.len() < nrules {
            return None;
        }
        let table = slice_between(blob, 2, 3)?;
        if table.len() < 256 * 4 {
            return None;
        }
        let mut tables = Self {
            nrules,
            rulesets,
            table,
            weights: slice_between(blob, 3, 4)?,
            extra: slice_between(blob, 4, 5)?,
            indirect: slice_between(blob, 5, 6)?,
            wide_table: slice_between(blob, 9, 10).unwrap_or(&[]),
            wide_weights: slice_between(blob, 10, 11).unwrap_or(&[]),
            wide_extra: slice_between(blob, 11, 12).unwrap_or(&[]),
            wide_indirect: slice_between(blob, 12, 13).unwrap_or(&[]),
            collseq_mb: slice_between(blob, 16, 17).unwrap_or(&[]),
            collseq_wc: slice_between(blob, 17, 18).unwrap_or(&[]),
        };
        // A narrow-only or incomplete image can still supply valid byte
        // collation. Use code-point order for wide calls if the top-level
        // index or the default character's complete weight record is absent.
        let first_level = tables.wide_table.get(20..);
        let bound = i32_at(tables.wide_table, 1).and_then(|n| usize::try_from(n).ok());
        if !bound
            .zip(first_level)
            .is_some_and(|(n, bytes)| n <= bytes.len() / 4)
            || tables.wide_level_weights(0, nrules - 1).is_none()
        {
            tables.wide_table = &[];
        }
        Some(tables)
    }

    /// The single-byte `COLLSEQMB` value of `byte`. glibc's regcomp orders a
    /// collating-symbol range endpoint (`[[.a.]-z]`) by this table even in a
    /// multibyte locale, where its small values fall below every
    /// [`collation_seq`](Self::collation_seq) of a letter.
    pub fn collation_seq_byte(&self, byte: u8) -> Option<u32> {
        self.collseq_mb
            .get(usize::from(byte))
            .map(|&v| u32::from(v))
    }

    /// The collation-sequence value of the wide character `wc`, which orders
    /// bracket ranges in regex and fnmatch (en_US: `[a-z]` holds à, é and ß
    /// but not `B`). `None` when the locale assigns `wc` no value.
    ///
    /// `COLLSEQWC` is a three-level table of `u32`s: a header `shift1, bound,
    /// shift2, mask2, mask3`, then `bound` first-level byte offsets of
    /// second-level tables (0: absent), whose entries are byte offsets of
    /// third-level tables of values.
    pub fn collation_seq(&self, wc: u32) -> Option<u32> {
        Self::lookup_wide(self.collseq_wc, wc).filter(|&v| v != u32::MAX)
    }

    fn lookup_wide(t: &[u8], wc: u32) -> Option<u32> {
        let word = |at: usize| i32_at_unaligned(t, at).map(|v| v as u32);
        let shift1 = word(0)?;
        let index1 = wc.checked_shr(shift1)? as usize;
        if index1 >= word(4)? as usize {
            return None;
        }
        let lookup1 = word(4 * (5 + index1))? as usize;
        if lookup1 == 0 {
            return None;
        }
        let index2 = (wc.checked_shr(word(8)?)? & word(12)?) as usize;
        let lookup2 = word(lookup1 + 4 * index2)? as usize;
        if lookup2 == 0 {
            return None;
        }
        let index3 = (wc & word(16)?) as usize;
        word(lookup2 + 4 * index3)
    }

    /// TABLEWC uses weight entry zero for an unlisted character. Negative
    /// entries select a list of contractions, ending in the one-character
    /// default. All offsets in EXTRAWC and INDIRECTWC count words.
    fn wide_index(&self, input: &[u32]) -> Option<(u32, usize)> {
        let entry = Self::lookup_wide(self.wide_table, *input.first()?).unwrap_or(0) as i32;
        if entry >= 0 {
            return Some((entry as u32, 1));
        }
        let mut list = self
            .wide_extra
            .get((entry.unsigned_abs() as usize).checked_mul(4)?..)?;
        loop {
            let entry = i32_at(list, 0)?;
            let len = usize::try_from(i32_at(list, 1)?).ok()?;
            let bytes = len.checked_mul(4)?;
            let (start, tail) = list.get(8..)?.split_at_checked(bytes)?;
            list = tail;
            if entry >= 0 {
                if let Some(chars) = input.get(1..=len)
                    && words(start).eq(chars.iter().copied())
                {
                    return Some((entry as u32, 1 + len));
                }
            } else {
                let (end, tail) = list.split_at_checked(bytes)?;
                list = tail;
                let Some(chars) = input.get(1..=len) else {
                    continue;
                };
                // A range has a common prefix and varies its last character.
                let (&last, prefix) = chars.split_last()?;
                let mut lo = words(start);
                let mut hi = words(end);
                let (low, high) = (lo.next_back()?, hi.next_back()?);
                if lo.eq(prefix.iter().copied())
                    && hi.eq(prefix.iter().copied())
                    && (low..=high).contains(&last)
                {
                    let index =
                        (entry.unsigned_abs() as usize).checked_add((last - low) as usize)?;
                    let weight = u32::try_from(i32_at(self.wide_indirect, index)?).ok()?;
                    return Some((weight, 1 + len));
                }
            }
        }
    }

    /// Look up the entry for the character at the start of `s`, returning
    /// it and the number of bytes consumed.
    fn find_index(&self, s: &[u8]) -> Option<(i32, usize)> {
        let first = *s.first()?;
        let i = i32_at(self.table, usize::from(first))?;
        if i >= 0 {
            return Some((i, 1));
        }
        // A list of longer sequences starting with `first`.
        let rest = &s[1..];
        let mut cp = usize::try_from(-(i as i64)).ok()?;
        loop {
            let idx = i32_at_unaligned(self.extra, cp)?;
            cp += 4;
            let nhere = usize::from(*self.extra.get(cp)?);
            cp += 1;
            let seq = self.extra.get(cp..cp + nhere)?;
            if idx >= 0 {
                // A single sequence; the list ends with a zero-length entry
                // standing for `first` alone.
                if rest.len() >= nhere && &rest[..nhere] == seq {
                    return Some((idx, 1 + nhere));
                }
                cp = align4(cp + nhere);
            } else {
                // A range [seq, end] of equal-length sequences.
                let end = self.extra.get(cp + nhere..cp + 2 * nhere)?;
                let n = nhere.min(rest.len());
                let cmp_lo = rest[..n].cmp(&seq[..n]);
                let in_range = rest.len() >= nhere
                    && cmp_lo != std::cmp::Ordering::Less
                    && rest[..nhere] <= *end;
                if !in_range {
                    cp = align4(cp + 2 * nhere);
                    continue;
                }
                // Offset of `rest` within the range, big-endian over the
                // differing bytes.
                let mut k = 0;
                while k < nhere && rest[k] == seq[k] {
                    k += 1;
                }
                // Per-byte differences are signed: a later byte may be
                // below the range start's byte at that position.
                let mut offset: i64 = 0;
                while k < nhere {
                    offset = (offset << 8) + i64::from(rest[k]) - i64::from(seq[k]);
                    k += 1;
                }
                let at = usize::try_from(-i64::from(idx) + offset).ok()?;
                return Some((i32_at(self.indirect, at)?, 1 + nhere));
            }
        }
    }

    /// The equivalence-class key of `s` when it is exactly one collating
    /// element: its ruleset and level-0 weights. Two characters are in the
    /// same `[=c=]` class iff their keys are equal, as glibc's regex and
    /// fnmatch decide it (so `a`, `A` and `à` share a class in en_US, and every
    /// ignorable character has the empty key). `None` for no entry.
    pub fn equivalence_key(&self, s: &[u8]) -> Option<(u32, &'a [u8])> {
        let (key, used) = self.leading_equivalence_key(s)?;
        (used == s.len()).then_some(key)
    }

    /// The equivalence-class key of the collating element at the start of
    /// `s`, and its length in bytes.
    pub fn leading_equivalence_key(&self, s: &[u8]) -> Option<((u32, &'a [u8]), usize)> {
        let (entry, used) = self.find_index(s)?;
        if entry == 0 {
            return None;
        }
        let e = entry as u32;
        Some((
            (e >> 24, self.level_weights((e & 0x00ff_ffff) as usize, 0)),
            used,
        ))
    }

    /// The entries of every character of `s` (stopping at NUL), as
    /// `(ruleset, weight_index)`.
    fn entries(&self, s: &[u8]) -> Vec<(usize, usize)> {
        let mut out = Vec::with_capacity(s.len());
        let mut pos = 0;
        while pos < s.len() && s[pos] != 0 {
            match self.find_index(&s[pos..]) {
                Some((entry, used)) => {
                    let e = entry as u32;
                    out.push(((e >> 24) as usize, (e & 0x00ff_ffff) as usize));
                    pos += used.max(1);
                }
                None => pos += 1,
            }
        }
        out
    }

    fn rule_flags(&self, ruleset: usize, pass: usize) -> u8 {
        self.rulesets
            .get(ruleset * self.nrules + pass)
            .copied()
            .unwrap_or(1)
    }

    /// The level-`pass` weights of the entry at `base`.
    fn level_weights(&self, base: usize, pass: usize) -> &'a [u8] {
        let mut idx = base;
        for _ in 0..pass {
            let Some(&len) = self.weights.get(idx) else {
                return &[];
            };
            idx += usize::from(len) + 1;
        }
        let Some(&len) = self.weights.get(idx) else {
            return &[];
        };
        self.weights
            .get(idx + 1..idx + 1 + usize::from(len))
            .unwrap_or(&[])
    }

    /// The weight sequences of one string at level `pass`, in comparison
    /// order: runs of characters whose ruleset is backward at this level are
    /// reversed. Empty sequences are ignorable.
    fn emitted<const WIDE: bool>(&self, entries: &[(usize, usize)], pass: usize) -> Vec<&'a [u8]> {
        let mut out = Vec::with_capacity(entries.len());
        self.emit_indices(entries, pass, |index| {
            out.push(if WIDE {
                self.wide_level_weights(index, pass).unwrap_or(&[])
            } else {
                self.level_weights(index, pass)
            })
        });
        out
    }

    fn emit_indices(&self, entries: &[(usize, usize)], pass: usize, mut emit: impl FnMut(usize)) {
        let mut i = 0;
        while i < entries.len() {
            if self.rule_flags(entries[i].0, pass) & SORT_BACKWARD != 0 {
                let mut j = i;
                while j < entries.len() && self.rule_flags(entries[j].0, pass) & SORT_BACKWARD != 0
                {
                    j += 1;
                }
                for k in (i..j).rev() {
                    emit(entries[k].1);
                }
                i = j;
            } else {
                emit(entries[i].1);
                i += 1;
            }
        }
    }

    fn wide_level_weights(&self, mut index: usize, pass: usize) -> Option<&'a [u8]> {
        for _ in 0..pass {
            let length = usize::try_from(i32_at(self.wide_weights, index)?).ok()?;
            index = index.checked_add(length + 1)?;
        }
        let length = usize::try_from(i32_at(self.wide_weights, index)?).ok()?;
        let start = index.checked_add(1)?;
        self.wide_weights
            .get(start.checked_mul(4)?..start.checked_add(length)?.checked_mul(4)?)
    }

    fn wide_entries(&self, mut input: &[u32]) -> Vec<(usize, usize)> {
        let mut entries = Vec::with_capacity(input.len());
        while !input.is_empty() && input[0] != 0 {
            let (entry, used) = self.wide_index(input).unwrap_or((0, 1));
            entries.push(((entry >> 24) as usize, (entry & 0x00ff_ffff) as usize));
            input = &input[used..];
        }
        entries
    }

    /// Wide transformation uses the active LC_COLLATE weights and positional
    /// counts in wchar_t units, independently of the LC_CTYPE encoding.
    pub fn wide_sort_key(&self, input: &[u32]) -> Vec<u32> {
        if self.wide_table.is_empty() {
            return input.iter().copied().take_while(|&wc| wc != 0).collect();
        }
        let entries = self.wide_entries(input);
        let mut key = Vec::new();
        let Some(&(rule, _)) = entries.first() else {
            return key;
        };
        for pass in 0..self.nrules {
            if pass > 0 {
                key.push(1);
            }
            let level_start = key.len();
            let position =
                self.rule_flags(if pass == 0 { 0 } else { rule }, pass) & SORT_POSITION != 0;
            let mut distance = 0u32;
            self.emit_indices(&entries, pass, |index| {
                distance = distance.saturating_add(1);
                if let Some(weights) = self.wide_level_weights(index, pass)
                    && !weights.is_empty()
                {
                    if position {
                        key.push(distance);
                    }
                    key.extend(words(weights));
                    distance = 0;
                }
            });
            if pass > 0 && pass + 1 == self.nrules && key.len() == level_start {
                key.pop();
            }
        }
        key
    }

    /// `strcoll` for two NUL-free byte strings (sign is what matters).
    pub fn compare(&self, s1: &[u8], s2: &[u8]) -> i32 {
        if s1.is_empty() || s2.is_empty() {
            return i32::from(!s1.is_empty()) - i32::from(!s2.is_empty());
        }
        self.compare_entries::<false>(&self.entries(s1), &self.entries(s2))
    }

    /// Wide comparison observes the same per-level rules and contraction
    /// boundaries as wide transformation, using numeric wide weights.
    pub fn wide_compare(&self, s1: &[u32], s2: &[u32]) -> i32 {
        if self.wide_table.is_empty() {
            return s1
                .iter()
                .take_while(|&&c| c != 0)
                .cmp(s2.iter().take_while(|&&c| c != 0)) as i32;
        }
        if s1.is_empty() || s2.is_empty() {
            return i32::from(!s1.is_empty()) - i32::from(!s2.is_empty());
        }
        self.compare_entries::<true>(&self.wide_entries(s1), &self.wide_entries(s2))
    }

    fn compare_entries<const WIDE: bool>(
        &self,
        e1: &[(usize, usize)],
        e2: &[(usize, usize)],
    ) -> i32 {
        let mut rule = 0usize;
        for pass in 0..self.nrules {
            let position = self.rule_flags(rule, pass) & SORT_POSITION != 0;
            let mut a = Stream::new(self.emitted::<WIDE>(e1, pass));
            let mut b = Stream::new(self.emitted::<WIDE>(e2, pass));
            loop {
                a.next_seq();
                b.next_seq();
                if a.cur.is_empty() || b.cur.is_empty() {
                    if a.cur.len() == b.cur.len() {
                        break;
                    }
                    return if a.cur.is_empty() { -1 } else { 1 };
                }
                if position && a.val != b.val {
                    return if a.val > b.val { 1 } else { -1 };
                }
                let common = a.cur.len().min(b.cur.len());
                if WIDE {
                    let order = words(&a.cur[..common]).cmp(words(&b.cur[..common]));
                    if !order.is_eq() {
                        return order as i32;
                    }
                } else if let Some(k) = (0..common).find(|&k| a.cur[k] != b.cur[k]) {
                    return i32::from(a.cur[k]) - i32::from(b.cur[k]);
                }
                a.cur = &a.cur[common..];
                b.cur = &b.cur[common..];
                if position && a.cur.len() != b.cur.len() {
                    return a.cur.len() as i32 - b.cur.len() as i32;
                }
            }
            rule = e1.first().map_or(0, |e| e.0);
        }
        0
    }
}

impl<'a> CollateTables<'a> {
    /// `strxfrm`'s sort key: each level's weights in comparison order,
    /// levels separated by `0x01`; on a position level every weight
    /// sequence is preceded by its encoded distance (1 + ignorables skipped).
    pub fn sort_key(&self, s: &[u8]) -> Vec<u8> {
        if s.is_empty() {
            return Vec::new();
        }
        let entries = self.entries(s);
        let mut key = Vec::new();
        let mut rule = 0usize;
        let mut last_level_start = 0;
        for pass in 0..self.nrules {
            if pass > 0 {
                key.push(1);
            }
            last_level_start = key.len();
            let position = self.rule_flags(rule, pass) & SORT_POSITION != 0;
            let mut distance = 0usize;
            for seq in self.emitted::<false>(&entries, pass) {
                distance += 1;
                if seq.is_empty() {
                    continue;
                }
                if position {
                    push_position_weight(&mut key, distance);
                }
                key.extend_from_slice(seq);
                distance = 0;
            }
            rule = entries.first().map_or(0, |e| e.0);
        }
        // glibc drops the separator before a last level that has no weights.
        if self.nrules > 1 && key.len() == last_level_start {
            key.pop();
        }
        key
    }
}

/// Position weights are integers, including values in the surrogate range.
/// GNU encodes its positive signed-int distances in one to six bytes.
fn push_position_weight(key: &mut Vec<u8>, distance: usize) {
    if distance < 0x80 {
        key.push(distance as u8);
        return;
    }
    let (prefix, trailing) = match distance {
        ..0x800 => (0xc0, 1),
        0x800..0x1_0000 => (0xe0, 2),
        0x1_0000..0x20_0000 => (0xf0, 3),
        0x20_0000..0x400_0000 => (0xf8, 4),
        0x400_0000..0x8000_0000 => (0xfc, 5),
        // Beyond the GNU signed-int domain, keep keys NUL-free and ordered.
        // The reserved prefix precedes a fixed-width base-64 representation.
        _ => (0xfe, usize::BITS.div_ceil(6)),
    };
    key.push(prefix | distance.checked_shr(6 * trailing).unwrap_or(0) as u8);
    for group in (0..trailing).rev() {
        key.push(0x80 | ((distance >> (group * 6)) & 0x3f) as u8);
    }
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn i32_at_unaligned(bytes: &[u8], at: usize) -> Option<i32> {
    let b = bytes.get(at..at + 4)?;
    Some(i32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
}

fn words(bytes: &[u8]) -> impl DoubleEndedIterator<Item = u32> + '_ {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_ne_bytes)
}

/// One string's weight-sequence stream at one level.
struct Stream<'a> {
    seqs: Vec<&'a [u8]>,
    next: usize,
    /// The unconsumed rest of the current sequence (empty = none / end).
    cur: &'a [u8],
    /// 1 + the ignorable sequences skipped to reach `cur`; 0 when `cur` is
    /// the remainder of a partially compared sequence.
    val: usize,
}

impl<'a> Stream<'a> {
    fn new(seqs: Vec<&'a [u8]>) -> Self {
        Self {
            seqs,
            next: 0,
            cur: &[],
            val: 0,
        }
    }

    fn next_seq(&mut self) {
        if !self.cur.is_empty() {
            self.val = 0;
            return;
        }
        let mut val = 0;
        while self.cur.is_empty() {
            val += 1;
            let Some(seq) = self.seqs.get(self.next) else {
                break;
            };
            self.cur = seq;
            self.next += 1;
        }
        self.val = val;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locale::data::LocaleArchive;

    fn en_us<'a>(archive: &'a [u8]) -> Option<CollateTables<'a>> {
        let archive = LocaleArchive::parse(archive)?;
        let blobs = archive.find(b"en_US.utf8")?;
        CollateTables::from_blob(&blobs[3]?)
    }

    #[test]
    fn narrow_only_image_retains_byte_weights_and_wide_codepoint_order() {
        // Six items suffice for byte collation. Byte 'a' maps to a
        // non-identity key even though the image has no wide tables.
        let header_size = 8 + 6 * 4;
        let table_offset = header_size + 8;
        let weights_offset = table_offset + 256 * 4;
        let end = weights_offset + 2;
        let mut bytes = Vec::new();
        for word in [
            0x2005_1017u32,
            6,
            header_size,
            header_size + 4,
            table_offset,
            weights_offset,
            end,
            end,
        ] {
            bytes.extend_from_slice(&word.to_ne_bytes());
        }
        bytes.extend_from_slice(&1u32.to_ne_bytes());
        bytes.extend_from_slice(&[1, 0, 0, 0]);
        bytes.resize(weights_offset as usize, 0);
        bytes.extend_from_slice(&[1, 42, 0]);
        let blob = CategoryBlob::parse(3, &bytes).unwrap();
        let tables = CollateTables::from_blob(&blob).unwrap();
        assert_eq!(tables.sort_key(b"a"), [42]);
        assert_eq!(tables.wide_sort_key(&[0x100, 0x101]), [0x100, 0x101]);
        assert!(tables.wide_compare(&[0x100], &[0x101]) < 0);
    }

    #[test]
    fn positional_byte_keys_encode_distances_without_nul_or_wraparound() {
        // At the only level 'x' is ignorable, while 'a' has one weight.
        let mut table = [0; 256 * 4];
        let a = usize::from(b'a') * 4;
        table[a..a + 4].copy_from_slice(&1i32.to_ne_bytes());
        let tables = CollateTables {
            nrules: 1,
            rulesets: &[1 | SORT_POSITION],
            table: &table,
            weights: &[0, 1, 42],
            extra: &[],
            indirect: &[],
            wide_table: &[],
            wide_weights: &[],
            wide_extra: &[],
            wide_indirect: &[],
            collseq_mb: &[],
            collseq_wc: &[],
        };
        for (distance, prefix) in [
            (127, &[0x7f][..]),
            (128, &[0xc2, 0x80]),
            (255, &[0xc3, 0xbf]),
            (256, &[0xc4, 0x80]),
            (2048, &[0xe0, 0xa0, 0x80]),
        ] {
            let mut input = vec![b'x'; distance - 1];
            input.push(b'a');
            let mut expected = prefix.to_vec();
            expected.push(42);
            assert_eq!(tables.sort_key(&input), expected);
        }
    }

    #[test]
    fn position_weights_cover_non_unicode_distances_and_remain_ordered() {
        let mut previous = Vec::new();
        for (distance, expected) in [
            (0xd800, &[0xed, 0xa0, 0x80][..]),
            (0x1_0000, &[0xf0, 0x90, 0x80, 0x80]),
            (0x20_0000, &[0xf8, 0x88, 0x80, 0x80, 0x80]),
            (0x400_0000, &[0xfc, 0x84, 0x80, 0x80, 0x80, 0x80]),
            (0x7fff_ffff, &[0xfd, 0xbf, 0xbf, 0xbf, 0xbf, 0xbf]),
        ] {
            let mut key = Vec::new();
            push_position_weight(&mut key, distance);
            assert_eq!(key, expected);
            assert!(previous < key);
            previous = key;
        }
        for distance in [0x8000_0000, 0x8000_0001, usize::MAX] {
            let mut key = Vec::new();
            push_position_weight(&mut key, distance);
            assert!(!key.contains(&0));
            assert!(previous < key);
            previous = key;
        }
    }

    #[test]
    fn en_us_orders_like_glibc_if_installed() {
        let Ok(bytes) = std::fs::read("/usr/lib/locale/locale-archive") else {
            return;
        };
        let Some(t) = en_us(&bytes) else {
            return;
        };
        // Case is a tertiary difference; letters dominate.
        assert!(t.compare(b"apple", b"Banana") < 0);
        assert!(t.compare(b"apple", b"Apple") < 0);
        assert!(t.compare("éclair".as_bytes(), b"eclair") > 0);
        assert!(t.compare(b"abc", b"abc") == 0);
        assert!(t.compare(b"", b"a") < 0);
        assert!(t.compare(b"a", b"ab") < 0);
        // strxfrm keys, byte-identical to glibc 2.43's.
        assert_eq!(t.sort_key(b"a"), [0x51, 1, 2, 1, 2, 1, 1, 0xe2, 0x94, 0x92]);
        assert_eq!(t.sort_key("中".as_bytes()), [0xe3, 0xaa, 0xaa, 1, 1]);
        assert_eq!(t.sort_key(b"-"), [1, 1, 1, 1, 0xc7, 0x9c]);
        assert!(t.sort_key(b"").is_empty());
    }
}
