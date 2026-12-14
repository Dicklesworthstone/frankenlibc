#![no_main]
//! Structure-aware fuzz target for `<mntent.h>` parser helpers.
//!
//! `frankenlibc_core::mntent` parses fstab/mtab lines and searches
//! comma-delimited mount option tokens. The unit tests cover curated rows;
//! this target widens coverage to arbitrary byte strings while checking
//! parser/search invariants that do not require a host oracle.
//!
//! Invariants:
//! - parse_mntent_line is deterministic and never panics on byte input.
//! - Parsed rows format back to a line that reparses to equivalent fields.
//! - has_mnt_opt only reports whole comma-token matches and agrees with a
//!   simple split-based reference.
//! - parse_mntent_freq_passno is deterministic for arbitrary byte fields.
//!
//! Seed files can force paths with `line:`, `opt:`, and `freq:` prefixes.
//! `opt:` and `freq:` payloads use a `\n---\n` split marker.
//!
//! Bead: bd-owyne

use arbitrary::{Arbitrary, Unstructured};
use frankenlibc_core::mntent::{
    MntFields, format_mntent_line, has_mnt_opt, parse_mntent_freq_passno, parse_mntent_line,
    unescape_mntent_field,
};
use libfuzzer_sys::fuzz_target;

const MAX_LINE: usize = 4096;
const MAX_OPTS: usize = 1024;
const MAX_FIELD: usize = 256;

#[derive(Debug, Arbitrary)]
struct MntentFuzzInput {
    line: Vec<u8>,
    opts: Vec<u8>,
    needle: Vec<u8>,
    freq: Vec<u8>,
    passno: Vec<u8>,
    op: u8,
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_LINE + MAX_OPTS + (MAX_FIELD * 3) + 64 {
        return;
    }

    if fuzz_directed_seed(data) {
        return;
    }

    if let Ok(input) = MntentFuzzInput::arbitrary(&mut Unstructured::new(data)) {
        fuzz_structured_input(&input);
    }
    fuzz_raw_seed(data);
});

fn fuzz_structured_input(input: &MntentFuzzInput) {
    if input.line.len() > MAX_LINE
        || input.opts.len() > MAX_OPTS
        || input.needle.len() > MAX_FIELD
        || input.freq.len() > MAX_FIELD
        || input.passno.len() > MAX_FIELD
    {
        return;
    }
    match input.op % 4 {
        0 => fuzz_parse_line(&input.line),
        1 => fuzz_option_lookup(&input.opts, &input.needle),
        2 => fuzz_freq_passno(&input.freq, &input.passno),
        3 => fuzz_all_paths(input),
        _ => unreachable!(),
    }
}

fn fuzz_directed_seed(data: &[u8]) -> bool {
    let Some((kind, payload)) = split_directive(data) else {
        return false;
    };

    if public_bytes_equal(kind, b"line") {
        fuzz_parse_line(trim_seed_newline(payload));
        return true;
    }

    if public_bytes_equal(kind, b"opt") {
        if let Some((opts, needle)) = split_marked_pair(payload, MAX_OPTS, MAX_FIELD) {
            fuzz_option_lookup(opts, needle);
        }
        return true;
    }

    if public_bytes_equal(kind, b"freq") {
        if let Some((freq, passno)) = split_marked_pair(payload, MAX_FIELD, MAX_FIELD) {
            fuzz_freq_passno(freq, passno);
        }
        return true;
    }

    false
}

fn split_directive(data: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(payload) = data.strip_prefix(b"line:") {
        return Some((b"line", payload));
    }
    if let Some(payload) = data.strip_prefix(b"opt:") {
        return Some((b"opt", payload));
    }
    if let Some(payload) = data.strip_prefix(b"freq:") {
        return Some((b"freq", payload));
    }
    None
}

fn fuzz_raw_seed(data: &[u8]) {
    if data.len() <= MAX_LINE {
        fuzz_parse_line(data);
    }
    if let Some((opts, needle)) = split_option_seed(data) {
        fuzz_option_lookup(opts, needle);
    }
}

fn split_option_seed(data: &[u8]) -> Option<(&[u8], &[u8])> {
    split_marked_pair(data, MAX_OPTS, MAX_FIELD)
}

fn split_marked_pair(data: &[u8], left_max: usize, right_max: usize) -> Option<(&[u8], &[u8])> {
    let marker = b"\n---\n";
    let split_at = data
        .windows(marker.len())
        .position(|window| public_bytes_equal(window, marker))?;
    let needle_start = split_at.checked_add(marker.len())?;
    let left = data.get(..split_at)?;
    let right = data.get(needle_start..)?;
    let right = trim_seed_newline(right);
    if left.len() > left_max || right.len() > right_max {
        return None;
    }
    Some((left, right))
}

fn trim_seed_newline(data: &[u8]) -> &[u8] {
    data.strip_suffix(b"\n").unwrap_or(data)
}

fn fuzz_parse_line(line: &[u8]) {
    let parsed = parse_mntent_line(line);
    let parsed_again = parse_mntent_line(line);
    assert_eq!(
        parsed, parsed_again,
        "parse_mntent_line is non-deterministic"
    );

    if let Some(fields) = parsed {
        // glibc getmntent_r accepts 1..4-field lines, filling absent string
        // fields with "" (only fsname is required on non-blank, non-comment lines).
        assert!(
            !fields.fsname.is_empty(),
            "parsed mntent rows must carry a non-empty fsname field"
        );
        if !fields.dir.is_empty() && !fields.mtype.is_empty() && !fields.opts.is_empty() {
            assert_format_roundtrip(fields);
        } else {
            let mut out = Vec::new();
            format_mntent_line(&fields, &mut out);
            let _ = parse_mntent_line(&out);
        }
        fuzz_option_lookup(fields.opts, b"rw");
        fuzz_option_lookup(fields.opts, b"ro");
    }
}

fn unescape_to_vec(src: &[u8]) -> Vec<u8> {
    let mut dst = vec![0u8; src.len()];
    let n = unescape_mntent_field(src, &mut dst);
    dst.truncate(n);
    dst
}

fn assert_format_roundtrip(fields: MntFields<'_>) {
    // parse_mntent_line returns raw escaped slices, whereas format_mntent_line
    // expects unescaped field values and escapes spaces/tabs/newlines/backslashes.
    let unescaped_fsname = unescape_to_vec(fields.fsname);
    let unescaped_dir = unescape_to_vec(fields.dir);
    let unescaped_mtype = unescape_to_vec(fields.mtype);
    let unescaped_opts = unescape_to_vec(fields.opts);
    let logical = MntFields {
        fsname: &unescaped_fsname,
        dir: &unescaped_dir,
        mtype: &unescaped_mtype,
        opts: &unescaped_opts,
        freq: fields.freq,
        passno: fields.passno,
    };
    let mut out = Vec::new();
    format_mntent_line(&logical, &mut out);
    let reparsed = parse_mntent_line(&out);
    assert!(reparsed.is_some(), "formatted mntent row must parse");
    let Some(reparsed) = reparsed else {
        return;
    };
    assert_eq!(
        unescape_to_vec(reparsed.fsname),
        unescaped_fsname,
        "fsname changed after format"
    );
    assert_eq!(
        unescape_to_vec(reparsed.dir),
        unescaped_dir,
        "dir changed after format"
    );
    assert_eq!(
        unescape_to_vec(reparsed.mtype),
        unescaped_mtype,
        "mtype changed after format"
    );
    assert_eq!(
        unescape_to_vec(reparsed.opts),
        unescaped_opts,
        "opts changed after format"
    );
    assert_eq!(reparsed.freq, fields.freq, "freq changed after format");
    assert_eq!(
        reparsed.passno, fields.passno,
        "passno changed after format"
    );
}

fn fuzz_option_lookup(opts: &[u8], needle: &[u8]) {
    let actual = has_mnt_opt(opts, needle);
    let actual_again = has_mnt_opt(opts, needle);
    assert_eq!(actual, actual_again, "has_mnt_opt is non-deterministic");

    let expected = reference_option_offset(opts, needle);
    assert_eq!(
        actual, expected,
        "has_mnt_opt disagrees with split reference: opts={opts:?} needle={needle:?}"
    );

    if let Some(offset) = actual {
        assert!(!needle.is_empty(), "empty needle must never match");
        let end = offset.saturating_add(needle.len());
        assert!(
            needle.len() <= opts.len().saturating_sub(offset),
            "reported option offset extends beyond opts"
        );
        let Some(reported) = opts.get(offset..end) else {
            return;
        };
        assert_eq!(
            reported, needle,
            "reported option offset does not point at needle"
        );
        if offset > 0 {
            let Some(previous) = opts.get(offset - 1) else {
                return;
            };
            assert!(
                is_option_separator(*previous),
                "reported option match is not start/comma bounded"
            );
        }
        if end < opts.len() {
            let Some(next) = opts.get(end) else {
                return;
            };
            assert!(
                is_option_terminator(*next),
                "reported option match is not end/comma/equals bounded"
            );
        }
    }
}

fn reference_option_offset(opts: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > opts.len() {
        return None;
    }
    let last_start = opts.len() - needle.len();
    for offset in 0..=last_start {
        if offset > 0 && !is_option_separator(opts[offset - 1]) {
            continue;
        }
        let end = offset + needle.len();
        if end < opts.len() && !is_option_terminator(opts[end]) {
            continue;
        }
        if public_bytes_equal(&opts[offset..end], needle) {
            return Some(offset);
        }
    }
    None
}

fn is_option_separator(byte: u8) -> bool {
    byte.cmp(&b',').is_eq()
}

fn is_option_terminator(byte: u8) -> bool {
    byte.cmp(&b',').is_eq() || byte.cmp(&b'=').is_eq()
}

fn public_bytes_equal(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && left.iter().zip(right).all(|(l, r)| l.cmp(r).is_eq())
}

fn fuzz_freq_passno(freq: &[u8], passno: &[u8]) {
    let first = parse_mntent_freq_passno(freq, passno);
    let second = parse_mntent_freq_passno(freq, passno);
    assert_eq!(
        first, second,
        "parse_mntent_freq_passno is non-deterministic"
    );
}

fn fuzz_all_paths(input: &MntentFuzzInput) {
    fuzz_parse_line(&input.line);
    fuzz_option_lookup(&input.opts, &input.needle);
    fuzz_freq_passno(&input.freq, &input.passno);
}
