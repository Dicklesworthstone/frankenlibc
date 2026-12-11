//! POSIX glob — pathname pattern expansion.
//!
//! Clean-room implementation of `glob()` per POSIX.1-2017 §12.
//! Uses `readdir`/`opendir` via std::fs and fnmatch-style pattern matching.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use super::fnmatch;

// ---------------------------------------------------------------------------
// POSIX glob constants (must match <glob.h> on glibc x86_64)
// ---------------------------------------------------------------------------

// Flags for glob()
pub const GLOB_ERR: i32 = 0x01;
pub const GLOB_MARK: i32 = 0x02;
pub const GLOB_NOSORT: i32 = 0x04;
pub const GLOB_DOOFFS: i32 = 0x08;
pub const GLOB_NOCHECK: i32 = 0x10;
pub const GLOB_APPEND: i32 = 0x20;
pub const GLOB_NOESCAPE: i32 = 0x40;
// GNU extensions
pub const GLOB_PERIOD: i32 = 0x80;
pub const GLOB_MAGCHAR: i32 = 0x100;
/// GNU `GLOB_BRACE`: expand `{a,b,...}` alternations before globbing. Value
/// matches glibc's `<glob.h>` (`GLOB_ALTDIRFUNC` 0x200 remains unimplemented;
/// see bd-2g7oyh.92).
pub const GLOB_BRACE: i32 = 0x400;
/// GNU `GLOB_NOMAGIC`: if the pattern contains no metacharacters, return it as
/// the sole match even when no file matches — like `GLOB_NOCHECK`, but only for
/// magic-free patterns (a magic pattern with no match still yields GLOB_NOMATCH
/// unless GLOB_NOCHECK is also set). Value matches glibc's `<glob.h>`.
pub const GLOB_NOMAGIC: i32 = 0x800;
pub const GLOB_TILDE: i32 = 0x1000;
pub const GLOB_ONLYDIR: i32 = 0x2000;
pub const GLOB_TILDE_CHECK: i32 = 0x4000;

// Error return values
pub const GLOB_NOSPACE: i32 = 1;
pub const GLOB_ABORTED: i32 = 2;
pub const GLOB_NOMATCH: i32 = 3;

// ---------------------------------------------------------------------------
// Core glob result
// ---------------------------------------------------------------------------

/// Result of a glob expansion.
#[derive(Debug)]
pub struct GlobResult {
    /// Matched pathnames as null-terminated byte strings.
    pub paths: Vec<Vec<u8>>,
}

// ---------------------------------------------------------------------------
// Pattern analysis helpers
// ---------------------------------------------------------------------------

/// Check if a byte is a glob metacharacter.
fn is_glob_meta(ch: u8) -> bool {
    matches!(ch, b'*' | b'?' | b'[')
}

/// Check if a pattern contains glob metacharacters.
fn has_magic(pat: &[u8], noescape: bool) -> bool {
    let mut i = 0;
    while i < pat.len() {
        if pat[i] == b'\\' && !noescape {
            // glibc's `__glob_pattern_type` flags a backslash escape as a
            // metacharacter: an escaped pattern is NOT magic-free, so it routes
            // through the directory walk (which unescapes via fnmatch) instead of
            // the literal stat/NOMAGIC shortcut. Treating "a\b" as magic-free
            // would stat the literal bytes "a\b" rather than match "ab".
            return true;
        }
        if is_glob_meta(pat[i]) {
            return true;
        }
        i += 1;
    }
    false
}

/// Split pattern into directory prefix (no metacharacters) and the rest.
/// Returns (dir, pattern_tail).
///
/// Mirrors `has_magic` in honoring `GLOB_NOESCAPE`: under `noescape`, `\` is a
/// literal byte rather than an escape, so the metacharacter scan must not skip
/// past it. If it did, a pattern such as `foo\*bar/baz` would have its magic
/// `*` folded into the literal directory prefix and `read_dir` would be called
/// on the literal path `foo\*bar` instead of pattern-matching `foo\*bar` as a
/// directory-component pattern with `\` literal and `*` wild.
fn split_pattern(pat: &[u8], noescape: bool) -> (&[u8], &[u8]) {
    // Find the last '/' before the first metacharacter.
    // A terminal slash qualifies the last component. Leave it in the tail even
    // when the component contains only quoted metacharacters.
    let mut first_meta = strip_trailing_slashes(pat).len();
    let mut i = 0;
    while i < first_meta {
        if pat[i] == b'\\' && !noescape {
            i += 2;
            continue;
        }
        if is_glob_meta(pat[i]) {
            first_meta = i;
            break;
        }
        i += 1;
    }

    // Walk back from first_meta to find the last '/'.
    let mut last_slash = None;
    for j in (0..first_meta).rev() {
        if pat[j] == b'/' {
            last_slash = Some(j);
            break;
        }
    }

    match last_slash {
        Some(pos) => (&pat[..pos + 1], &pat[pos + 1..]),
        None => (b"", pat),
    }
}

// ---------------------------------------------------------------------------
// fnmatch (single path component)
// ---------------------------------------------------------------------------

/// Matching and collation used for each expansion, including brace alternatives.
pub trait GlobLocale {
    fn matches_component(&self, pattern: &[u8], name: &[u8], flags: fnmatch::FnmatchFlags) -> bool {
        fnmatch::fnmatch_match(pattern, name, flags)
    }

    fn sort_paths(&self, paths: &mut [Vec<u8>]) {
        paths.sort();
    }

    /// Append a wildcard-free prefix, removing backslash quoting once.
    /// Locale-aware implementations preserve each encoded character's bytes.
    /// The caller handles GLOB_NOESCAPE by copying the prefix directly.
    fn append_literal_prefix(&self, prefix: &[u8], output: &mut Vec<u8>) {
        let mut bytes = prefix.iter().copied();
        while let Some(byte) = bytes.next() {
            output.push(if byte == b'\\' {
                bytes.next().unwrap_or(byte)
            } else {
                byte
            });
        }
    }
}

struct PosixLocale;
impl GlobLocale for PosixLocale {}

// ---------------------------------------------------------------------------
// Directory reading and expansion
// ---------------------------------------------------------------------------

/// Expand a glob pattern and return matching paths.
///
/// Directory/stat operations the glob walker needs. The default [`StdGlobFs`]
/// uses `std::fs`; the ABI layer supplies a `GLOB_ALTDIRFUNC`-backed
/// implementation that routes through the caller-provided
/// directory callbacks plus `gl_stat` and `gl_lstat` function pointers.
pub trait GlobFs {
    /// List the entry names in `dir_path`, EXCLUDING `.` and `..` (the engine
    /// re-introduces those itself). An empty `dir_path` means the current
    /// directory. `Err(errno)` reports a directory open/read failure — the
    /// walker treats `ENOTDIR` as "not a directory, skip" and routes other
    /// errnos through the error handler / `GLOB_ERR`.
    fn read_dir(&self, dir_path: &[u8]) -> Result<Vec<Vec<u8>>, i32>;

    /// Stat `path` FOLLOWING symlinks: `None` = does not exist / stat error,
    /// `Some(true)` = directory, `Some(false)` = non-directory. (Mirrors the
    /// engine's `std::fs::metadata().is_dir()` symlink-following semantics.)
    fn stat_is_dir(&self, path: &[u8]) -> Option<bool>;

    /// Check existence without following the final symlink. Directory marking
    /// and traversal still use stat_is_dir. Backends without symlinks can use
    /// the default; filesystem backends must preserve dangling symlink names.
    fn path_exists(&self, path: &[u8]) -> bool {
        self.stat_is_dir(path).is_some()
    }
}

/// Default `std::fs`-backed [`GlobFs`] — the filesystem the engine uses unless
/// the caller requests `GLOB_ALTDIRFUNC`.
pub struct StdGlobFs;

impl GlobFs for StdGlobFs {
    fn read_dir(&self, dir_path: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
        let path = if dir_path.is_empty() {
            Path::new(".")
        } else {
            Path::new(OsStr::from_bytes(dir_path))
        };
        match std::fs::read_dir(path) {
            // Rust's read_dir never yields "." / ".." — matching the contract.
            Ok(entries) => Ok(entries
                .flatten()
                .map(|e| e.file_name().as_bytes().to_vec())
                .collect()),
            Err(error) => Err(error.raw_os_error().unwrap_or(crate::errno::EIO)),
        }
    }

    fn stat_is_dir(&self, path: &[u8]) -> Option<bool> {
        std::fs::metadata(Path::new(OsStr::from_bytes(path)))
            .map(|m| m.is_dir())
            .ok()
    }

    fn path_exists(&self, path: &[u8]) -> bool {
        std::fs::symlink_metadata(Path::new(OsStr::from_bytes(path))).is_ok()
    }
}

pub fn glob_expand(pattern: &[u8], flags: i32) -> Result<GlobResult, i32> {
    glob_expand_with_error_handler(pattern, flags, |_, _| false)
}

/// Maximum brace-nesting recursion depth before brace expansion bails out.
/// Bounds stack use; glibc itself stack-overflows (SIGSEGV) on deeply nested
/// `{{{...}}}`, so a safe-Rust libc must cap this rather than crash.
const BRACE_MAX_DEPTH: usize = 256;
/// Maximum number of expanded patterns. Bounds the cartesian-product memory
/// blow-up of `{a,b}{a,b}...` (2^N); glibc OOMs/hangs, we return GLOB_NOSPACE.
const BRACE_MAX_EXPANSIONS: usize = 65_536;

/// Expand GNU brace alternations (`GLOB_BRACE`) into a list of concrete
/// patterns, matching glibc semantics: the leftmost balanced `{...}` group is
/// split on its top-level commas, each alternative is substituted into
/// prefix+alt+suffix, and the result is expanded recursively (yielding the
/// cartesian product across multiple groups and handling nesting). Braces with
/// no comma still expand (`{x}` -> `x`, `{}` -> ``); an unbalanced `{` or an
/// escaped `\{` is left literal. Numeric/alpha ranges (`{1..9}`) are NOT a
/// glibc GLOB_BRACE feature and remain literal.
///
/// Returns `Some(vec![pattern])` when no expansion applies, or `None` when the
/// pattern would exceed [`BRACE_MAX_DEPTH`] nesting or [`BRACE_MAX_EXPANSIONS`]
/// total expansions — a DoS guard the caller maps to `GLOB_NOSPACE`. (glibc has
/// no such guard and crashes/OOMs on these inputs.)
fn brace_expand(pat: &[u8], noescape: bool) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    brace_expand_into(pat, noescape, 0, &mut out)?;
    Some(out)
}

fn brace_expand_into(
    pat: &[u8],
    noescape: bool,
    depth: usize,
    out: &mut Vec<Vec<u8>>,
) -> Option<()> {
    if depth > BRACE_MAX_DEPTH || out.len() >= BRACE_MAX_EXPANSIONS {
        return None;
    }

    // Locate the first unescaped '{'.
    let mut i = 0;
    let open = loop {
        if i >= pat.len() {
            out.push(pat.to_vec()); // no brace -> literal
            return Some(());
        }
        let b = pat[i];
        if b == b'\\' && !noescape && i + 1 < pat.len() {
            i += 2;
            continue;
        }
        if b == b'{' {
            break i;
        }
        i += 1;
    };

    // Find the matching '}' (track nesting depth, respect escapes).
    let mut bdepth = 1;
    let mut j = open + 1;
    let close = loop {
        if j >= pat.len() {
            out.push(pat.to_vec()); // unbalanced -> literal
            return Some(());
        }
        let b = pat[j];
        if b == b'\\' && !noescape && j + 1 < pat.len() {
            j += 2;
            continue;
        }
        if b == b'{' {
            bdepth += 1;
        } else if b == b'}' {
            bdepth -= 1;
            if bdepth == 0 {
                break j;
            }
        }
        j += 1;
    };

    // Split the brace body on top-level commas.
    let inner = &pat[open + 1..close];
    let mut alts: Vec<&[u8]> = Vec::new();
    let mut start = 0;
    let mut d = 0;
    let mut k = 0;
    while k < inner.len() {
        let b = inner[k];
        if b == b'\\' && !noescape && k + 1 < inner.len() {
            k += 2;
            continue;
        }
        if b == b'{' {
            d += 1;
        } else if b == b'}' {
            d -= 1;
        } else if b == b',' && d == 0 {
            alts.push(&inner[start..k]);
            start = k + 1;
        }
        k += 1;
    }
    alts.push(&inner[start..]);

    let prefix = &pat[..open];
    let suffix = &pat[close + 1..];
    for alt in alts {
        let mut combined = Vec::with_capacity(prefix.len() + alt.len() + suffix.len());
        combined.extend_from_slice(prefix);
        combined.extend_from_slice(alt);
        combined.extend_from_slice(suffix);
        brace_expand_into(&combined, noescape, depth + 1, out)?;
    }
    Some(())
}

/// Expand a glob pattern and invoke `errfunc` on directory traversal errors.
///
/// The handler receives the path that failed and the raw OS errno. Returning
/// true requests POSIX `GLOB_ABORTED`; returning false lets traversal continue
/// unless `GLOB_ERR` is set.
pub fn glob_expand_with_error_handler<F>(
    pattern: &[u8],
    flags: i32,
    mut errfunc: F,
) -> Result<GlobResult, i32>
where
    F: FnMut(&[u8], i32) -> bool,
{
    glob_expand_with_fs(pattern, flags, &mut errfunc, &StdGlobFs)
}

/// Like [`glob_expand_with_error_handler`] but routes every directory/stat
/// operation through a caller-supplied [`GlobFs`] (the `GLOB_ALTDIRFUNC` path).
pub fn glob_expand_with_fs(
    pattern: &[u8],
    flags: i32,
    errfunc: &mut dyn FnMut(&[u8], i32) -> bool,
    fs: &dyn GlobFs,
) -> Result<GlobResult, i32> {
    glob_expand_with_locale(pattern, flags, errfunc, fs, &PosixLocale)
}

// Non-generic core taking the error handler via dynamic dispatch so the
// GLOB_BRACE recursion (and glob_recursive) do not blow the monomorphization
// recursion limit by nesting `&mut F` ever deeper.
/// Expand with the caller's filesystem and locale, sorting each brace alternative separately.
pub fn glob_expand_with_locale(
    pattern: &[u8],
    flags: i32,
    errfunc: &mut dyn FnMut(&[u8], i32) -> bool,
    fs: &dyn GlobFs,
    locale: &dyn GlobLocale,
) -> Result<GlobResult, i32> {
    glob_expand_with_literal_prefix(pattern, 0, flags, errfunc, fs, locale)
}

/// Expand a pattern whose initial bytes are an already-resolved literal path.
/// The prefix is never interpreted as quoting, braces, tilde or wildcards.
/// Its length is bounded by the input's first NUL byte, if present.
pub fn glob_expand_with_literal_prefix(
    pattern: &[u8],
    literal_prefix_len: usize,
    flags: i32,
    errfunc: &mut dyn FnMut(&[u8], i32) -> bool,
    fs: &dyn GlobFs,
    locale: &dyn GlobLocale,
) -> Result<GlobResult, i32> {
    // Find the pattern up to first null byte.
    let pat_len = pattern
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(pattern.len());
    let pat = &pattern[..pat_len];
    let mut literal_prefix_len = literal_prefix_len.min(pat.len());

    if pat.is_empty() {
        return Err(GLOB_NOMATCH);
    }

    // GLOB_BRACE: expand `{a,b,...}` alternations before globbing. Each expansion
    // is globbed independently and the per-expansion result batches are
    // concatenated in expansion order (no global re-sort, no de-duplication),
    // matching glibc. On a total no-match, GLOB_NOCHECK returns the original
    // (un-expanded) pattern. Done before tilde expansion so each expansion gets
    // its own tilde handling, exactly like glibc.
    if flags & GLOB_BRACE != 0 {
        let noescape = flags & GLOB_NOESCAPE != 0;
        // A pathological pattern (excessive brace nesting or cartesian blow-up)
        // returns None; surface it as GLOB_NOSPACE rather than crashing/OOMing.
        let suffix = &pat[literal_prefix_len..];
        let expansions = match brace_expand(suffix, noescape) {
            Some(e) => e,
            None => return Err(GLOB_NOSPACE),
        };
        if expansions.len() > 1 || expansions[0].as_slice() != suffix {
            // Inner globs must NOT carry GLOB_NOCHECK or GLOB_NOMAGIC: a
            // magic-free expansion that does not match should drop out, not
            // return itself. The no-match fallback below re-applies those flags
            // to the ORIGINAL (unexpanded) pattern, exactly as glibc does.
            let inner_flags = flags & !(GLOB_BRACE | GLOB_NOCHECK | GLOB_NOMAGIC | GLOB_APPEND);
            let mut combined: Vec<Vec<u8>> = Vec::new();
            for sub in &expansions {
                let mut prefixed = Vec::new();
                let sub = if literal_prefix_len == 0 {
                    sub.as_slice()
                } else {
                    prefixed.extend_from_slice(&pat[..literal_prefix_len]);
                    prefixed.extend_from_slice(sub);
                    prefixed.as_slice()
                };
                match glob_expand_with_literal_prefix(
                    sub,
                    literal_prefix_len,
                    inner_flags,
                    errfunc,
                    fs,
                    locale,
                ) {
                    Ok(res) => combined.extend(res.paths),
                    Err(GLOB_NOMATCH) => {}
                    Err(e) => return Err(e),
                }
            }
            if combined.is_empty() {
                // GLOB_NOCHECK always, or GLOB_NOMAGIC when the original pattern
                // is magic-free (`{}` braces are not magic to glibc), returns the
                // original unexpanded pattern (trailing slash stripped, as glibc)
                // as the sole match.
                if flags & GLOB_NOCHECK != 0
                    || (flags & GLOB_NOMAGIC != 0 && !has_magic(suffix, noescape))
                {
                    return Ok(GlobResult {
                        paths: vec![strip_trailing_slashes(pat).to_vec()],
                    });
                }
                return Err(GLOB_NOMATCH);
            }
            return Ok(GlobResult { paths: combined });
        }
    }

    // Handle tilde expansion (GLOB_TILDE / GLOB_TILDE_CHECK).
    let expanded;
    let pat = if literal_prefix_len == 0
        && (flags & GLOB_TILDE != 0 || flags & GLOB_TILDE_CHECK != 0)
        && pat[0] == b'~'
    {
        match expand_tilde(pat) {
            TildeExpansion::Expanded(v, home_len) => {
                literal_prefix_len = home_len;
                expanded = v;
                &expanded[..]
            }
            TildeExpansion::Unresolved => {
                // glibc: a `~`/`~user` it cannot resolve is left literal under
                // GLOB_TILDE, but GLOB_TILDE_CHECK turns the failure into an
                // immediate GLOB_NOMATCH.
                if flags & GLOB_TILDE_CHECK != 0 {
                    return Err(GLOB_NOMATCH);
                }
                pat
            }
        }
    } else {
        pat
    };
    let noescape = flags & GLOB_NOESCAPE != 0;

    // glibc strips trailing slash(es) from the pattern up front (remembering one
    // was present) so every no-match fallback returns the slash-stripped form
    // (`o/` + NOCHECK -> `o`, `{a,b}/` + NOMAGIC -> `{a,b}`). The root `/` is
    // preserved.
    let trailing_slash = pat.len() > 1 && pat.ends_with(b"/");
    // glibc returns "//" for a pattern of three or more slashes (and "/" for
    // one or two): it keeps the directory part before the last slash, reduced
    // to at most two trailing slashes.
    if pat.len() >= 3 && pat.iter().all(|&b| b == b'/') {
        return Ok(GlobResult {
            paths: vec![b"//".to_vec()],
        });
    }
    let pat: &[u8] = strip_trailing_slashes(pat);
    let literal_prefix_len = literal_prefix_len.min(pat.len());

    // Home-directory bytes are already literal, even when they contain syntax.
    if !has_magic(&pat[literal_prefix_len..], noescape) {
        // A trailing slash on a literal pattern is an existence check on the
        // slash-stripped name: glibc matches `BAR/` to the regular file `BAR`
        // (returned WITHOUT the slash) and `d/` to the directory `d` (WITH the
        // slash) — append `/` only when the entry is a directory (or GLOB_MARK).
        if fs.path_exists(pat) {
            let mut p = pat.to_vec();
            if (flags & GLOB_MARK != 0 || trailing_slash)
                && fs.stat_is_dir(pat) == Some(true)
                && !p.ends_with(b"/")
            {
                p.push(b'/');
            }
            return Ok(GlobResult { paths: vec![p] });
        }
        // The pattern is magic-free, so both GLOB_NOCHECK and GLOB_NOMAGIC make
        // an absent pattern its own sole result (GLOB_NOMAGIC applies ONLY to
        // magic-free patterns, which is exactly this branch).
        if flags & (GLOB_NOCHECK | GLOB_NOMAGIC) != 0 {
            return Ok(GlobResult {
                paths: vec![pat.to_vec()],
            });
        }
        return Err(GLOB_NOMATCH);
    }

    let mut results = Vec::new();
    // Re-append a single slash so glob_recursive sees the trailing-slash
    // directory constraint on the final component; it is stripped from the
    // NOCHECK fallback below.
    let mut walk_pat = pat.to_vec();
    if trailing_slash {
        walk_pat.push(b'/');
    }
    let (resolved_prefix, pattern) = walk_pat.split_at(literal_prefix_len);
    glob_recursive(
        resolved_prefix,
        pattern,
        flags,
        &mut results,
        errfunc,
        fs,
        locale,
    )?;

    if results.is_empty() {
        if flags & GLOB_NOCHECK != 0 {
            return Ok(GlobResult {
                paths: vec![pat.to_vec()],
            });
        }
        return Err(GLOB_NOMATCH);
    }

    if flags & GLOB_NOSORT == 0 {
        locale.sort_paths(&mut results);
    }

    Ok(GlobResult { paths: results })
}

/// Strip trailing `/` bytes from a pattern, preserving the root `/`. glibc
/// removes a trailing slash up front (remembering it imposed a directory
/// constraint) so every no-match fallback returns the slash-stripped pattern.
fn strip_trailing_slashes(pat: &[u8]) -> &[u8] {
    if pat.len() > 1 && pat.ends_with(b"/") {
        match pat.iter().rposition(|&b| b != b'/') {
            Some(i) => &pat[..i + 1],
            None => &pat[..1], // all slashes -> keep a single leading '/'
        }
    } else {
        pat
    }
}

/// Recursively expand a glob pattern with directory traversal.
///
/// `resolved_prefix` is the already-resolved literal directory path produced by
/// matching outer pattern components (or empty at the top level). It is treated
/// as literal bytes and never re-split for metacharacters, so a real directory
/// whose name legally contains `*`, `?`, or `[` is not re-interpreted as a
/// pattern on subsequent recursions. The previous design rebuilt the full path
/// (`resolved + name + "/" + rest`) and re-ran `split_pattern` on the whole
/// string, which let a literal `*` in a resolved directory name match
/// outer-level siblings and could recurse without progress.
fn glob_recursive(
    resolved_prefix: &[u8],
    pattern: &[u8],
    flags: i32,
    results: &mut Vec<Vec<u8>>,
    errfunc: &mut dyn FnMut(&[u8], i32) -> bool,
    fs: &dyn GlobFs,
    locale: &dyn GlobLocale,
) -> Result<(), i32> {
    let noescape = flags & GLOB_NOESCAPE != 0;
    if !resolved_prefix.is_empty() && !has_magic(pattern, noescape) {
        // When all remaining pattern components after a wildcard directory are
        // magic-free (e.g., `/*///...///sh`), stat the candidate path directly
        // instead of opening and scanning every candidate directory via
        // `read_dir` + `fnmatch`.
        let trailing_slash = pattern.len() > 1 && pattern.ends_with(b"/");
        let stripped = strip_trailing_slashes(pattern);
        let mut full_path = Vec::with_capacity(resolved_prefix.len() + stripped.len() + 1);
        full_path.extend_from_slice(resolved_prefix);
        full_path.extend_from_slice(stripped);
        if fs.path_exists(&full_path) {
            let needs_directory_type = flags & (GLOB_ONLYDIR | GLOB_MARK) != 0 || trailing_slash;
            let is_dir = needs_directory_type && fs.stat_is_dir(&full_path) == Some(true);
            if (flags & GLOB_ONLYDIR != 0 || trailing_slash) && !is_dir {
                return Ok(());
            }
            if (flags & GLOB_MARK != 0 || trailing_slash) && is_dir && !full_path.ends_with(b"/") {
                full_path.push(b'/');
            }
            results.push(full_path);
        }
        return Ok(());
    }
    let (dir_prefix, tail) = split_pattern(pattern, noescape);

    // Split tail at the next '/' to get the component pattern. A trailing slash
    // (nothing but '/' bytes after the component) is not a further component but
    // a directory constraint on this final match: glibc requires a WILDCARD
    // final component with a trailing slash to resolve to a directory and marks
    // it with '/' (so `*/` yields only `d/`, never the regular file `BAR`).
    let (component_pat, rest, trailing_slash) = match tail.iter().position(|&b| b == b'/') {
        Some(pos) => {
            let after = &tail[pos + 1..];
            if after.iter().all(|&b| b == b'/') {
                (&tail[..pos], &[] as &[u8], true)
            } else {
                (&tail[..pos], after, false)
            }
        }
        None => (tail, &[] as &[u8], false),
    };

    // Only dir_prefix still contains pattern syntax. Its wildcard-free bytes
    // may quote literal metacharacters, spaces, backslashes or separators.
    // Decode it once before filesystem access; resolved_prefix already contains
    // actual directory names and must never be decoded or matched again.
    let mut full_dir = Vec::with_capacity(resolved_prefix.len() + dir_prefix.len());
    full_dir.extend_from_slice(resolved_prefix);
    if noescape {
        full_dir.extend_from_slice(dir_prefix);
    } else {
        locale.append_literal_prefix(dir_prefix, &mut full_dir);
    }
    // A root directory prefix can also come from tilde expansion. Join an
    // exactly doubled root separator as before: `//b*n/sh` yields `/bin/sh`,
    // while `///b*n/sh` keeps `///bin/sh`.
    if full_dir == b"//" {
        full_dir.truncate(1);
    }

    // Read directory entries through the configured filesystem backend.
    let dir_entries = match fs.read_dir(&full_dir) {
        Ok(e) => e,
        Err(errno) => {
            if errno == crate::errno::ENOTDIR {
                return Ok(());
            }
            let failed_path = failed_directory_path(&full_dir);
            let callback_aborted = errfunc(&failed_path, errno);
            if callback_aborted || flags & GLOB_ERR != 0 {
                return Err(GLOB_ABORTED);
            }
            return Ok(());
        }
    };

    // The backend yields entries WITHOUT "." / "..", but glibc's `readdir`
    // always includes them, so re-introduce them unconditionally. The component
    // matcher's PERIOD flag requires an explicit (possibly escaped) leading
    // period unless GLOB_PERIOD is set. Under GLOB_PERIOD even wildcard and
    // bracket patterns may match these entries as final components.
    let mut names: Vec<Vec<u8>> = vec![b".".to_vec(), b"..".to_vec()];
    names.extend(dir_entries);

    let mut match_flags = if noescape {
        fnmatch::FnmatchFlags::NOESCAPE
    } else {
        fnmatch::FnmatchFlags::NONE
    };
    if flags & GLOB_PERIOD == 0 {
        // The matcher understands an escaped leading period as an explicit
        // literal, while still rejecting wildcard/bracket matches of it.
        match_flags |= fnmatch::FnmatchFlags::PERIOD;
    }
    let explicit_dot =
        component_pat.starts_with(b".") || (!noescape && component_pat.starts_with(b"\\."));
    for name_bytes in &names {
        let name_bytes = name_bytes.as_slice();

        if !locale.matches_component(component_pat, name_bytes, match_flags) {
            continue;
        }

        // Build the full path = resolved_prefix + dir_prefix + name.
        let mut full_path = Vec::with_capacity(full_dir.len() + name_bytes.len());
        full_path.extend_from_slice(&full_dir);
        full_path.extend_from_slice(name_bytes);

        // Resolve whether this entry is (or points to) a directory.
        // `DirEntry::file_type()` reflects `lstat` — it does NOT follow
        // symlinks, so a symlink-to-directory would report as a plain
        // symlink. glibc's glob() stats (follows symlinks) here, so a
        // symlinked directory is traversed for intermediate components,
        // gets a trailing '/' under GLOB_MARK, and is accepted under
        // GLOB_ONLYDIR. Use a symlink-following stat to match. A broken
        // symlink errors out and is treated as a non-directory.
        let resolves_to_dir = fs.stat_is_dir(&full_path).unwrap_or(false);

        if rest.is_empty() {
            // No more pattern components — this is a final match. A trailing
            // slash (like GLOB_ONLYDIR) restricts the match to directories and
            // (like GLOB_MARK) appends a '/'.
            if (flags & GLOB_ONLYDIR != 0 || trailing_slash) && !resolves_to_dir {
                continue;
            }
            if (flags & GLOB_MARK != 0 || trailing_slash) && resolves_to_dir {
                full_path.push(b'/');
            }
            results.push(full_path);
        } else if resolves_to_dir && !((name_bytes == b"." || name_bytes == b"..") && !explicit_dot)
        {
            // More pattern components remain — recurse with the matched
            // directory absorbed into resolved_prefix (treated as literal).
            // glibc descends into "." / ".." for an intermediate component ONLY
            // when the component pattern explicitly begins with a literal or
            // escaped '.' (e.g. `.[!a-c]/x` -> `../x`); a wildcard like `*`/`?`
            // matches them as a FINAL component but never DESCENDS, so `*/x` yields no "./x".
            // `rest` becomes the new pattern to split. Absorbing the resolved
            // name as a literal prevents metacharacters in it (`*`, `?`, `[` are
            // all legal POSIX filename bytes) from being re-interpreted as
            // pattern syntax on subsequent recursions.
            // The separator after a WILDCARD component: glibc joins the matched
            // directory with one '/' for a single slash and with exactly "//"
            // for any longer run (`/b*n////sh` -> `/bin//sh`), so a pattern
            // like `/*` + 9997 slashes + `sh` resolves instead of building a
            // path past PATH_MAX (gnulib test-glob, sourceware PR30635).
            // Separators inside a literal prefix stay verbatim (split_pattern
            // keeps those in `dir_prefix`).
            let extra = rest.iter().take_while(|&&b| b == b'/').count();
            full_path.push(b'/');
            if extra > 0 {
                full_path.push(b'/');
            }
            glob_recursive(
                &full_path,
                &rest[extra..],
                flags,
                results,
                errfunc,
                fs,
                locale,
            )?;
        }
    }

    Ok(())
}

fn failed_directory_path(dir_prefix: &[u8]) -> Vec<u8> {
    if dir_prefix.is_empty() {
        return b".".to_vec();
    }
    if dir_prefix.len() > 1 && dir_prefix.ends_with(b"/") {
        return dir_prefix[..dir_prefix.len() - 1].to_vec();
    }
    dir_prefix.to_vec()
}

/// Expand ~ to $HOME.
/// Outcome of tilde expansion. `Unresolved` lets the caller honour
/// GLOB_TILDE_CHECK (→ GLOB_NOMATCH) vs plain GLOB_TILDE (leave literal).
enum TildeExpansion {
    /// Expanded path plus the byte length of its literal home-directory prefix.
    Expanded(Vec<u8>, usize),
    /// Could not resolve: no `$HOME` for a bare `~`, or `~user` with no such
    /// user in `/etc/passwd`.
    Unresolved,
}

/// Expand a leading `~` / `~user` (the caller guarantees `pat[0] == b'~'`):
///   - `~` / `~/...`  → `$HOME` + remainder (glibc's `getpwuid(getuid())`
///     fallback when `$HOME` is unset needs the uid, which the safe-Rust core
///     cannot obtain, so that rare case stays Unresolved → literal/NOMATCH).
///   - `~user` / `~user/...` → that user's `pw_dir` from `/etc/passwd`.
fn expand_tilde(pat: &[u8]) -> TildeExpansion {
    debug_assert_eq!(pat.first(), Some(&b'~'));

    // The name spec runs from just after `~` up to the first `/` (or end); the
    // remainder (including that `/`, if any) is appended verbatim.
    let spec_end = pat[1..]
        .iter()
        .position(|&b| b == b'/')
        .map_or(pat.len(), |p| p + 1);
    let rest = &pat[spec_end..];

    if spec_end == 1 {
        // `~` or `~/...` — use $HOME.
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            let mut result = home.as_os_str().as_bytes().to_vec();
            let home_len = result.len();
            result.extend_from_slice(rest);
            return TildeExpansion::Expanded(result, home_len);
        }
        return TildeExpansion::Unresolved;
    }

    // `~user` / `~user/...` — look up the user's home directory in /etc/passwd.
    let user = &pat[1..spec_end];
    if let Ok(content) = std::fs::read("/etc/passwd")
        && let Some(pw) = crate::pwd::lookup_by_name(&content, user)
        && !pw.pw_dir.is_empty()
    {
        let mut result = pw.pw_dir.clone();
        let home_len = result.len();
        result.extend_from_slice(rest);
        return TildeExpansion::Expanded(result, home_len);
    }
    TildeExpansion::Unresolved
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_has_magic() {
        assert!(!has_magic(b"hello", false));
        assert!(!has_magic(b"/usr/lib", false));
        assert!(has_magic(b"*.txt", false));
        assert!(has_magic(b"file?.log", false));
        assert!(has_magic(b"[abc]", false));
        // A backslash escape (with escaping enabled) counts as a metacharacter,
        // matching glibc's `__glob_pattern_type` — escaped patterns route through
        // the directory walk, not the literal stat/NOMAGIC shortcut.
        assert!(has_magic(b"\\*escaped", false));
        // With GLOB_NOESCAPE the backslash is a literal, but the `*` is magic.
        assert!(has_magic(b"\\*", true));
        // A bare literal stays magic-free.
        assert!(!has_magic(b"plain\\", true)); // noescape: trailing '\' is literal
    }

    #[test]
    fn test_split_pattern() {
        let (dir, tail) = split_pattern(b"/usr/lib/*.so", false);
        assert_eq!(dir, b"/usr/lib/");
        assert_eq!(tail, b"*.so");

        let (dir, tail) = split_pattern(b"*.txt", false);
        assert_eq!(dir, b"");
        assert_eq!(tail, b"*.txt");

        let (dir, tail) = split_pattern(b"/absolute/path", false);
        assert_eq!(dir, b"/absolute/");
        assert_eq!(tail, b"path");
    }

    #[test]
    fn slash_runs_join_like_glibc() {
        let first = |pat: &[u8]| glob_expand(pat, 0).map(|r| r.paths[0].clone());
        // A run after a wildcard component becomes "//"; a literal prefix
        // keeps its slashes; a leading "//" directory joins as "/".
        assert_eq!(first(b"/b*n////sh"), Ok(b"/bin//sh".to_vec()));
        assert_eq!(first(b"/b*n/sh"), Ok(b"/bin/sh".to_vec()));
        assert_eq!(first(b"//b*n/sh"), Ok(b"/bin/sh".to_vec()));
        assert_eq!(first(b"///b*n/sh"), Ok(b"///bin/sh".to_vec()));
        assert!(first(b"/bin///s?").unwrap().starts_with(b"/bin///s"));
        // All-slash patterns: "/" for one or two, "//" for more.
        assert_eq!(first(b"//"), Ok(b"/".to_vec()));
        assert_eq!(first(b"/////"), Ok(b"//".to_vec()));
        // Thousands of slashes after a wildcard stay under PATH_MAX.
        let mut long = b"/*".to_vec();
        long.extend(std::iter::repeat_n(b'/', 9995));
        long.extend_from_slice(b"sh");
        assert_eq!(first(&long), Ok(b"/bin//sh".to_vec()));
    }

    #[test]
    fn split_pattern_honors_glob_noescape() {
        // Without GLOB_NOESCAPE the backslash escapes the next byte, so the
        // metacharacter scan correctly skips past `\*` and `*` does not count
        // as magic; the whole prefix `foo\*bar/` is the literal directory.
        let (dir, tail) = split_pattern(b"foo\\*bar/baz", false);
        assert_eq!(dir, b"foo\\*bar/");
        assert_eq!(tail, b"baz");

        // Under GLOB_NOESCAPE the backslash is a literal byte; the `*` keeps
        // its magic meaning, so the literal directory prefix is empty (there
        // is no `/` before the first metacharacter).
        let (dir, tail) = split_pattern(b"foo\\*bar/baz", true);
        assert_eq!(dir, b"");
        assert_eq!(tail, b"foo\\*bar/baz");

        // Agreement with has_magic, which is the contract this split assumes.
        assert!(has_magic(b"foo\\*bar/baz", true));
    }

    fn fnmatch_component(pattern: &[u8], name: &[u8], noescape: bool) -> bool {
        let flags = if noescape {
            fnmatch::FnmatchFlags::NOESCAPE
        } else {
            fnmatch::FnmatchFlags::NONE
        };
        PosixLocale.matches_component(pattern, name, flags)
    }

    #[test]
    fn test_fnmatch_component_basic() {
        assert!(fnmatch_component(b"*", b"hello", false));
        assert!(fnmatch_component(b"*.txt", b"file.txt", false));
        assert!(!fnmatch_component(b"*.txt", b"file.rs", false));
        assert!(fnmatch_component(b"file?", b"file1", false));
        assert!(!fnmatch_component(b"file?", b"file12", false));
        assert!(fnmatch_component(b"hello", b"hello", false));
        assert!(!fnmatch_component(b"hello", b"world", false));
    }

    #[test]
    fn test_fnmatch_component_brackets() {
        assert!(fnmatch_component(b"[abc]", b"a", false));
        assert!(fnmatch_component(b"[abc]", b"b", false));
        assert!(!fnmatch_component(b"[abc]", b"d", false));
        assert!(fnmatch_component(b"[a-z]", b"m", false));
        assert!(!fnmatch_component(b"[a-z]", b"M", false));
        assert!(fnmatch_component(b"[!abc]", b"d", false));
        assert!(!fnmatch_component(b"[!abc]", b"a", false));
    }

    #[test]
    fn test_fnmatch_component_escape() {
        assert!(fnmatch_component(b"\\*", b"*", false));
        assert!(!fnmatch_component(b"\\*", b"hello", false));
        // With noescape, backslash is literal
        assert!(!fnmatch_component(b"\\*", b"*", true));
        assert!(fnmatch_component(b"\\*", b"\\anything", true));
    }

    #[test]
    fn test_fnmatch_component_posix_classes() {
        // POSIX character classes inside bracket expressions (bd-u1358).
        assert!(fnmatch_component(b"[[:digit:]]", b"7", false));
        assert!(!fnmatch_component(b"[[:digit:]]", b"x", false));
        assert!(fnmatch_component(
            b"file[[:digit:]].txt",
            b"file3.txt",
            false
        ));
        assert!(!fnmatch_component(
            b"file[[:digit:]].txt",
            b"filex.txt",
            false
        ));
        assert!(fnmatch_component(b"[[:alpha:]]*", b"hello", false));
        assert!(!fnmatch_component(b"[[:alpha:]]*", b"1abc", false));
    }

    #[test]
    fn test_glob_expand_literal() {
        // A literal pattern that exists
        let result = glob_expand(b"/tmp\0", 0);
        assert!(result.is_ok());
        let res = result.unwrap();
        assert_eq!(res.paths.len(), 1);
        assert_eq!(res.paths[0], b"/tmp");
    }

    #[test]
    fn test_glob_expand_nonexistent_nocheck() {
        let result = glob_expand(b"/nonexistent_path_xyz\0", GLOB_NOCHECK);
        assert!(result.is_ok());
        let res = result.unwrap();
        assert_eq!(res.paths.len(), 1);
        assert_eq!(res.paths[0], b"/nonexistent_path_xyz");
    }

    #[test]
    fn test_glob_expand_nonexistent_nomatch() {
        let result = glob_expand(b"/nonexistent_path_xyz\0", 0);
        assert_eq!(result.unwrap_err(), GLOB_NOMATCH);
    }

    #[test]
    fn test_glob_nomagic_returns_magic_free_pattern() {
        // GLOB_NOMAGIC: a magic-free pattern with no match returns itself.
        let res = glob_expand(b"/nonexistent_path_xyz\0", GLOB_NOMAGIC).unwrap();
        assert_eq!(res.paths.len(), 1);
        assert_eq!(res.paths[0], b"/nonexistent_path_xyz");
    }

    #[test]
    fn test_glob_nomagic_does_not_apply_to_magic_pattern() {
        // GLOB_NOMAGIC applies ONLY to magic-free patterns; a no-match magic
        // pattern still yields GLOB_NOMATCH (unlike GLOB_NOCHECK).
        let result = glob_expand(b"/nonexistent_dir_xyz/*.nope\0", GLOB_NOMAGIC);
        assert_eq!(result.unwrap_err(), GLOB_NOMATCH);
        // GLOB_NOCHECK on the same magic pattern DOES return the pattern.
        let res = glob_expand(b"/nonexistent_dir_xyz/*.nope\0", GLOB_NOCHECK).unwrap();
        assert_eq!(res.paths[0], b"/nonexistent_dir_xyz/*.nope");
    }

    #[test]
    fn test_glob_expand_wildcard() {
        // /tmp should exist and contain entries
        let result = glob_expand(b"/tmp/*\0", 0);
        // On most systems /tmp has at least something; if not, NOMATCH is ok
        match result {
            Ok(res) => {
                assert!(!res.paths.is_empty());
                // All paths should start with /tmp/
                for p in &res.paths {
                    assert!(p.starts_with(b"/tmp/"));
                }
                // Should be sorted
                for w in res.paths.windows(2) {
                    assert!(w[0] <= w[1]);
                }
            }
            Err(GLOB_NOMATCH) => {} // empty /tmp is fine
            Err(e) => panic!("unexpected error: {e}"),
        }
    }

    #[test]
    fn directory_error_callback_can_abort() {
        let (blocked_dir, pattern) = unreadable_directory_pattern("errfunc_abort");
        // Skip when the unreadable-dir premise doesn't hold (process is root, or a
        // permission-ignoring filesystem): then opendir/readdir succeeds, no error is
        // raised, and the errfunc is never called. The CI/rch fleet is mixed root and
        // non-root, which made this test flake GREEN<->RED across workers (bd-2g7oyh).
        if std::fs::read_dir(&blocked_dir).is_ok() {
            restore_directory(&blocked_dir);
            return;
        }

        let mut calls = 0;
        let mut observed_path = Vec::new();
        let mut observed_errno = 0;
        let result = glob_expand_with_error_handler(&pattern, 0, |path, errno| {
            calls += 1;
            observed_path = path.to_vec();
            observed_errno = errno;
            true
        });
        restore_directory(&blocked_dir);

        assert_eq!(result.unwrap_err(), GLOB_ABORTED);
        assert_eq!(calls, 1);
        assert_eq!(observed_path, blocked_dir.as_os_str().as_bytes());
        assert_ne!(observed_errno, 0);
    }

    #[test]
    fn directory_error_callback_can_continue() {
        let (blocked_dir, pattern) = unreadable_directory_pattern("errfunc_continue");
        // Skip under root / permission-ignoring FS where the unreadable-dir premise
        // doesn't hold (mixed root/non-root fleet flakiness, bd-2g7oyh).
        if std::fs::read_dir(&blocked_dir).is_ok() {
            restore_directory(&blocked_dir);
            return;
        }

        let mut calls = 0;
        let result = glob_expand_with_error_handler(&pattern, 0, |_, _| {
            calls += 1;
            false
        });
        restore_directory(&blocked_dir);

        assert_eq!(result.unwrap_err(), GLOB_NOMATCH);
        assert_eq!(calls, 1);
    }

    #[test]
    fn glob_err_aborts_after_callback() {
        let (blocked_dir, pattern) = unreadable_directory_pattern("errfunc_glob_err");
        // Skip under root / permission-ignoring FS where the unreadable-dir premise
        // doesn't hold (mixed root/non-root fleet flakiness, bd-2g7oyh).
        if std::fs::read_dir(&blocked_dir).is_ok() {
            restore_directory(&blocked_dir);
            return;
        }

        let mut calls = 0;
        let result = glob_expand_with_error_handler(&pattern, GLOB_ERR, |_, _| {
            calls += 1;
            false
        });
        restore_directory(&blocked_dir);

        assert_eq!(result.unwrap_err(), GLOB_ABORTED);
        assert_eq!(calls, 1);
    }

    #[test]
    fn test_tilde_expansion() {
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            let expected = format!("{home}/test");
            match expand_tilde(b"~/test") {
                TildeExpansion::Expanded(v, _) => assert_eq!(v, expected.as_bytes()),
                TildeExpansion::Unresolved => panic!("~ with HOME set should expand"),
            }
        }
        // `~user` for a definitely-absent user is unresolved.
        assert!(matches!(
            expand_tilde(b"~no_such_user_zzz_qx/x"),
            TildeExpansion::Unresolved
        ));
        // `~root` resolves on a standard system (root always has a passwd entry).
        if let Ok(content) = std::fs::read("/etc/passwd")
            && let Some(pw) = crate::pwd::lookup_by_name(&content, b"root")
            && !pw.pw_dir.is_empty()
        {
            let mut expected = pw.pw_dir.clone();
            expected.extend_from_slice(b"/x");
            match expand_tilde(b"~root/x") {
                TildeExpansion::Expanded(v, _) => assert_eq!(v, expected),
                TildeExpansion::Unresolved => panic!("~root should resolve"),
            }
        }
    }

    #[test]
    fn test_glob_mark() {
        let result = glob_expand(b"/tmp\0", GLOB_MARK);
        assert!(result.is_ok());
        let res = result.unwrap();
        assert_eq!(res.paths.len(), 1);
        // /tmp is a directory, so GLOB_MARK appends /
        assert!(res.paths[0].ends_with(b"/"));
    }

    // glibc trailing-slash parity: a literal final component with a trailing
    // slash matches a regular FILE too (returned without the slash) and a
    // directory (with the slash); a WILDCARD final component with a trailing
    // slash matches ONLY directories (with the slash). The no-match NOCHECK
    // fallback returns the pattern with trailing slashes stripped.
    #[test]
    fn trailing_slash_matches_files_literally_dirs_only_for_wildcards() {
        let dir = unique_glob_test_dir("trailing_slash");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("BAR"), b"x").unwrap();
        std::fs::create_dir_all(dir.join("d")).unwrap();
        let base = dir.as_os_str().as_bytes().to_vec();
        let pat = |s: &str| {
            let mut p = base.clone();
            p.extend_from_slice(s.as_bytes());
            p.push(0);
            p
        };
        let names = |r: GlobResult| -> Vec<String> {
            r.paths
                .iter()
                .map(|p| {
                    let s = String::from_utf8_lossy(p);
                    let trimmed = s.strip_suffix('/').unwrap_or(&s);
                    let last = trimmed.rsplit('/').next().unwrap();
                    if s.ends_with('/') {
                        format!("{last}/")
                    } else {
                        last.to_string()
                    }
                })
                .collect()
        };

        // Literal file + slash -> the file, WITHOUT a slash.
        assert_eq!(names(glob_expand(&pat("/BAR/"), 0).unwrap()), vec!["BAR"]);
        // Literal dir + slash -> the dir, WITH a slash.
        assert_eq!(names(glob_expand(&pat("/d/"), 0).unwrap()), vec!["d/"]);
        // Wildcard + slash -> ONLY the directory, marked (the file is excluded).
        assert_eq!(names(glob_expand(&pat("/*/"), 0).unwrap()), vec!["d/"]);
        std::fs::create_dir(dir.join("star*dir")).unwrap();
        std::fs::write(dir.join("star*file"), b"").unwrap();
        for pattern in [r"/star\*dir/", r"/star\*dir///"] {
            assert_eq!(
                names(glob_expand(&pat(pattern), 0).unwrap()),
                vec!["star*dir/"]
            );
        }
        assert_eq!(
            glob_expand(&pat(r"/star\*file/"), 0).unwrap_err(),
            GLOB_NOMATCH
        );
        // No-match wildcard + slash + NOCHECK -> pattern with the slash stripped.
        assert_eq!(
            names(glob_expand(&pat("/BA?/"), GLOB_NOCHECK).unwrap()),
            vec!["BA?"]
        );
        // No-match literal + slash + NOCHECK -> pattern with the slash stripped.
        assert_eq!(
            names(glob_expand(&pat("/zzz/"), GLOB_NOCHECK).unwrap()),
            vec!["zzz"]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn noescape_treats_backslash_star_as_magic() {
        let temp = unique_glob_test_dir("noescape");
        std::fs::create_dir_all(&temp).unwrap();
        let escaped_name = b"\\alpha";
        let escaped_path = temp.join(OsStr::from_bytes(escaped_name));
        std::fs::write(&escaped_path, b"test").unwrap();

        let mut pattern = temp.as_os_str().as_bytes().to_vec();
        pattern.extend_from_slice(b"/\\*\0");

        let result = glob_expand(&pattern, GLOB_NOESCAPE);
        assert!(result.is_ok(), "pattern should be treated as magic");
        let res = result.unwrap();
        assert_eq!(res.paths.len(), 1);
        assert_eq!(res.paths[0], escaped_path.as_os_str().as_bytes());
        assert!(has_magic(b"\\*", true));
    }

    #[test]
    fn glob_traverses_and_marks_symlinked_directories() {
        // glibc's glob() stats (follows symlinks) when deciding whether an
        // entry is a directory, so a symlink-to-directory is recursed into
        // for intermediate components and marked with '/' under GLOB_MARK.
        // A regression guard: DirEntry::file_type() does not follow symlinks.
        let temp = unique_glob_test_dir("symlink_dir");
        let real_dir = temp.join("realdir");
        std::fs::create_dir_all(&real_dir).unwrap();
        std::fs::write(real_dir.join("target.txt"), b"hi").unwrap();
        let link_dir = temp.join("linkdir");
        std::os::unix::fs::symlink("realdir", &link_dir).unwrap();

        // Intermediate component: must recurse through the symlink.
        let mut recurse_pat = temp.as_os_str().as_bytes().to_vec();
        recurse_pat.extend_from_slice(b"/linkdir/*\0");
        let res = glob_expand(&recurse_pat, 0).expect("symlinked dir must be traversed");
        assert_eq!(res.paths.len(), 1);
        assert!(res.paths[0].ends_with(b"/linkdir/target.txt"));

        // GLOB_MARK: the symlink-to-directory must get a trailing '/'.
        let mut mark_pat = temp.as_os_str().as_bytes().to_vec();
        mark_pat.extend_from_slice(b"/link*\0");
        let marked = glob_expand(&mark_pat, GLOB_MARK).expect("linkdir must match");
        assert_eq!(marked.paths.len(), 1);
        assert!(
            marked.paths[0].ends_with(b"/"),
            "symlinked directory must be marked with trailing slash"
        );

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn glob_expand_sorts_via_strcoll() {
        // glibc's glob() collates results via strcoll() rather than raw byte
        // order; FrankenLibC's strcoll degrades to strcmp under the C/POSIX
        // locale so the ordering still matches byte order. This regression
        // pins that the routing exists (glob_expand calls strcoll, not just
        // Vec::sort), and that under the default locale ordering is the
        // expected C-locale byte order with uppercase ASCII before lowercase.
        let temp = unique_glob_test_dir("strcoll_sort");
        std::fs::create_dir_all(&temp).unwrap();
        for name in [b"Apple" as &[u8], b"banana", b"Cherry", b"apple"] {
            std::fs::write(temp.join(OsStr::from_bytes(name)), b"").unwrap();
        }

        let mut pat = temp.as_os_str().as_bytes().to_vec();
        pat.extend_from_slice(b"/*\0");
        let res = glob_expand(&pat, 0).expect("glob must match files");
        let basenames: Vec<&[u8]> = res
            .paths
            .iter()
            .map(|p| p.rsplit(|&b| b == b'/').next().unwrap_or(p))
            .collect();

        // C-locale strcmp byte order: uppercase ASCII (0x41..) precedes
        // lowercase ASCII (0x61..).
        assert_eq!(
            basenames,
            vec![&b"Apple"[..], b"Cherry", b"apple", b"banana"],
            "glob results must collate via strcoll (byte order under C locale)"
        );

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn glob_does_not_reinterpret_resolved_directory_names_as_patterns() {
        // A real directory whose name legally contains a glob metacharacter
        // (here `*`) must not be re-interpreted as a pattern when the glob
        // recursion descends through it. The previous design rebuilt the
        // full path (`dir_prefix + name + "/" + rest`) and re-ran
        // `split_pattern` on the whole string, which let the literal `*` in
        // the resolved name re-match outer-level siblings on each recursion
        // and could recurse without progress (effectively unbounded).
        let temp = unique_glob_test_dir("literal_star_dir");
        let star_dir = temp.join("a*b");
        let sibling = temp.join("axxb");
        std::fs::create_dir_all(&star_dir).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(star_dir.join("inside.txt"), b"target").unwrap();
        std::fs::write(sibling.join("inside.txt"), b"decoy").unwrap();

        // Outer-level pattern `a*b` legitimately matches both `a*b` (a
        // wildcard-style match against the literal `*` in the name) and
        // `axxb`; within each, `inside.txt` is matched literally. What must
        // NOT happen is unbounded recursion or duplicate hits from
        // re-running the splitter on the resolved name.
        let mut pat = temp.as_os_str().as_bytes().to_vec();
        pat.extend_from_slice(b"/a*b/inside.txt\0");

        let res = glob_expand(&pat, 0).expect("must match across both real dirs");
        let mut found: Vec<&[u8]> = res.paths.iter().map(|p| p.as_slice()).collect();
        found.sort();
        assert_eq!(found.len(), 2, "got {:?}", res.paths);
        assert!(found[0].ends_with(b"/a*b/inside.txt"));
        assert!(found[1].ends_with(b"/axxb/inside.txt"));

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn glob_literal_prefix_is_opaque_to_brace_expansion() {
        let temp = unique_glob_test_dir("literal_brace_prefix");
        let home = temp.join(r"home\*{a,b}");
        std::fs::create_dir_all(&home).unwrap();
        for name in ["one.txt", "two.txt"] {
            std::fs::write(home.join(name), b"target").unwrap();
        }
        let prefix = home.as_os_str().as_bytes();
        let mut pattern = prefix.to_vec();
        pattern.extend_from_slice(b"/{two,one}.txt");
        let result = glob_expand_with_literal_prefix(
            &pattern,
            prefix.len(),
            GLOB_BRACE,
            &mut |_, _| false,
            &StdGlobFs,
            &PosixLocale,
        )
        .unwrap();
        assert_eq!(
            result.paths,
            vec![
                home.join("two.txt").as_os_str().as_bytes().to_vec(),
                home.join("one.txt").as_os_str().as_bytes().to_vec(),
            ]
        );

        let mut missing = prefix.to_vec();
        missing.extend_from_slice(b"/{missing,absent}.txt");
        for flag in [GLOB_NOCHECK, GLOB_NOMAGIC] {
            let result = glob_expand_with_literal_prefix(
                &missing,
                prefix.len(),
                GLOB_BRACE | flag,
                &mut |_, _| false,
                &StdGlobFs,
                &PosixLocale,
            )
            .unwrap();
            assert_eq!(result.paths, vec![missing.clone()]);
        }
        let _ = std::fs::remove_dir_all(&temp);
    }

    fn unique_glob_test_dir(name: &str) -> std::path::PathBuf {
        let unique = format!(
            "frankenlibc_glob_{name}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        std::env::temp_dir().join(unique)
    }

    fn unreadable_directory_pattern(name: &str) -> (std::path::PathBuf, Vec<u8>) {
        let temp = unique_glob_test_dir(name);
        let blocked_dir = temp.join("blocked");
        std::fs::create_dir_all(&blocked_dir).unwrap();
        set_directory_mode(&blocked_dir, 0o000);

        let mut pattern = blocked_dir.as_os_str().as_bytes().to_vec();
        pattern.extend_from_slice(b"/*\0");
        (blocked_dir, pattern)
    }

    fn restore_directory(path: &std::path::Path) {
        set_directory_mode(path, 0o700);
    }

    fn set_directory_mode(path: &std::path::Path, mode: u32) {
        let mut permissions = std::fs::metadata(path).unwrap().permissions();
        permissions.set_mode(mode);
        std::fs::set_permissions(path, permissions).unwrap();
    }
}
