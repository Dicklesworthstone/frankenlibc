//! POSIX regex engine — clean-room Thompson NFA implementation.
//!
//! Supports both Basic Regular Expressions (BRE) and Extended Regular
//! Expressions (ERE) per POSIX.1-2017 §9.3 and §9.4.
//!
//! # Implementation strategy
//!
//! 1. Parse regex pattern into an AST
//! 2. Compile AST to an NFA (Thompson construction)
//! 3. Simulate NFA with tagged transitions for submatch extraction
//! 4. Use a bounded backtracking path for BRE backreferences, which are not
//!    regular and cannot be represented by Thompson NFA transitions.
//!
//! Uses POSIX leftmost-longest match semantics.

// Uses std prelude: Box, Vec, String are available without explicit imports.

use crate::locale::collate::CollateTables;

// ---------------------------------------------------------------------------
// POSIX constants (must match <regex.h> on glibc x86_64)
// ---------------------------------------------------------------------------

// cflags for regcomp
pub const REG_EXTENDED: i32 = 1;
pub const REG_ICASE: i32 = 2;
pub const REG_NEWLINE: i32 = 4;
pub const REG_NOSUB: i32 = 8;
/// fl-internal cflag (not a POSIX value): GNU `re_pattern_buffer.newline_anchor`.
/// `^`/`$` also match after/before `\n`, but unlike REG_NEWLINE `.` and
/// nonmatching lists still match `\n`. Used by the `re_search` family (sed `s///M`).
pub const REG_NEWLINE_ANCHOR: i32 = 1 << 20;
/// fl-internal cflag: `.` matches NUL (GNU syntax without RE_DOT_NOT_NULL, e.g.
/// sed). Only observable on the binary-safe byte paths.
pub const REG_DOT_NUL: i32 = 1 << 21;
/// fl-internal cflag: `.` does not match `\n` (GNU syntax without RE_DOT_NEWLINE).
pub const REG_DOT_NOT_NEWLINE: i32 = 1 << 22;
/// fl-internal cflag: nonmatching lists do not match `\n` (GNU
/// RE_HAT_LISTS_NOT_NEWLINE; sed `s///M`).
pub const REG_LIST_NOT_NEWLINE: i32 = 1 << 23;
/// fl-internal cflag: ERE `* + ? {` with nothing to repeat (pattern, group or
/// alternative start, or after an anchor) are skipped instead of REG_BADRPT
/// (GNU RE_CONTEXT_INDEP_OPS without RE_CONTEXT_INVALID_OPS; egrep syntax).
pub const REG_CONTEXT_INDEP_OPS: i32 = 1 << 24;
/// fl-internal cflag: a malformed ERE interval is a literal `{` (GNU
/// RE_INVALID_INTERVAL_ORD; egrep syntax).
pub const REG_INVALID_INTERVAL_ORD: i32 = 1 << 25;
/// fl-internal cflag: `\1`..`\9` are literal digits (GNU RE_NO_BK_REFS; awk).
pub const REG_NO_BK_REFS: i32 = 1 << 26;
/// fl-internal cflag: ERE `{` is an ordinary character (GNU syntax without
/// RE_INTERVALS; awk).
pub const REG_NO_INTERVALS: i32 = 1 << 27;
/// fl-internal cflag: a newline separates alternatives (GNU RE_NEWLINE_ALT;
/// grep/egrep pattern lists).
pub const REG_NEWLINE_ALT: i32 = 1 << 28;
/// fl-internal cflag: ERE `* + ? {` with nothing to repeat are ordinary
/// characters (GNU syntax with neither RE_CONTEXT_INDEP_OPS nor
/// RE_CONTEXT_INVALID_OPS; awk).
pub const REG_LEADING_OPS_LITERAL: i32 = 1 << 29;
/// fl-internal cflag: BRE `*` / `\{` may follow another quantifier instead of
/// REG_BADRPT (GNU syntax without RE_CONTEXT_INVALID_DUP; grep).
pub const REG_DUP_STACKS: i32 = 1 << 30;
/// fl-internal cflag: an unmatched ERE `)` is REG_ERPAREN instead of a literal
/// (GNU ERE syntax without RE_UNMATCHED_RIGHT_PAREN_ORD).
pub const REG_RPAREN_ERROR: i32 = 1 << 19;
/// fl-internal cflag: an unmatched BRE `\)` is a literal `)` instead of
/// REG_ERPAREN (GNU BRE syntax with RE_UNMATCHED_RIGHT_PAREN_ORD).
pub const REG_RPAREN_ORD: i32 = 1 << 18;
/// fl-internal cflag: in a BRE, unescaped `+` and `?` are the operators and
/// `\+`/`\?` literals (GNU syntax without RE_BK_PLUS_QM, e.g. the default
/// Emacs syntax 0 that coreutils tac's separator regex uses).
pub const REG_PLUS_QM_OPS: i32 = 1 << 17;
/// fl-internal cflag: the pattern was compiled in a UTF-8 locale, as glibc's
/// regcomp decides from LC_CTYPE at compile time. `.`, bracket expressions and
/// `\w`/`\s` then match one whole character (1..=4 bytes) and never an invalid
/// byte; named classes, ICASE and word boundaries classify wide characters.
pub const REG_UTF8: i32 = 1 << 16;
/// fl-internal cflag: `[:` inside a bracket expression is two literal
/// characters, not the start of a named class (GNU syntax without
/// RE_CHAR_CLASSES, e.g. the Emacs syntax m4 uses: glibc compiles m4's
/// `[^][:]` as "not `]`, `[` or `:`").
pub const REG_NO_CHAR_CLASSES: i32 = 1 << 15;
/// fl-internal cflag: a bracket range whose end precedes its start (`[z-a]`)
/// is empty instead of REG_ERANGE (GNU syntax without RE_NO_EMPTY_RANGES,
/// e.g. Emacs syntax).
pub const REG_EMPTY_RANGES: i32 = 1 << 14;
/// fl-internal cflag: `\` inside a bracket expression quotes the next
/// character (GNU RE_BACKSLASH_ESCAPE_IN_LISTS, the awk syntaxes: `[\]]`
/// is the one-member list "]").
pub const REG_BACKSLASH_IN_LISTS: i32 = 1 << 13;
/// fl-internal cflag: the GNU escapes `\w \W \s \S \b \B \< \> \` \'` are
/// ordinary characters (GNU RE_NO_GNU_OPS, e.g. AWK and POSIX_AWK syntax).
pub const REG_NO_GNU_OPS: i32 = 1 << 12;
/// fl-internal cflag: in a BRE, `\|`, `\+` and `\?` are ordinary characters
/// (GNU RE_LIMITED_OPS, e.g. RE_SYNTAX_POSIX_MINIMAL_BASIC).
pub const REG_LIMITED_OPS: i32 = 1 << 11;

// eflags for regexec
pub const REG_NOTBOL: i32 = 1;
pub const REG_NOTEOL: i32 = 2;
/// BSD/GNU extension: the match region is `string[pmatch[0].rm_so..rm_eo]`
/// (embedded NULs allowed, no NUL terminator required). Handled in the ABI
/// `regexec` wrapper, not the core engine.
pub const REG_STARTEND: i32 = 4;

// Error codes
pub const REG_NOMATCH: i32 = 1;
pub const REG_BADPAT: i32 = 2;
pub const REG_ECOLLATE: i32 = 3;
pub const REG_ECTYPE: i32 = 4;
pub const REG_EESCAPE: i32 = 5;
pub const REG_ESUBREG: i32 = 6;
pub const REG_EBRACK: i32 = 7;
pub const REG_EPAREN: i32 = 8;
pub const REG_EBRACE: i32 = 9;
pub const REG_BADBR: i32 = 10;
pub const REG_ERANGE: i32 = 11;
pub const REG_ESPACE: i32 = 12;
pub const REG_BADRPT: i32 = 13;
// GNU extensions to the POSIX error codes (used only by `regerror` messages).
pub const REG_EEND: i32 = 14;
pub const REG_ESIZE: i32 = 15;
pub const REG_ERPAREN: i32 = 16;

/// POSIX `RE_DUP_MAX`: the largest permitted interval (`{n,m}`) bound.
/// A bound exceeding this is rejected with `REG_BADBR` per POSIX.2.
pub const RE_DUP_MAX: u32 = 32767;

// ---------------------------------------------------------------------------
// regmatch_t equivalent
// ---------------------------------------------------------------------------

/// POSIX regmatch_t — submatch offsets.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RegMatch {
    pub rm_so: i32,
    pub rm_eo: i32,
}

impl Default for RegMatch {
    fn default() -> Self {
        Self {
            rm_so: -1,
            rm_eo: -1,
        }
    }
}

// ---------------------------------------------------------------------------
// AST
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Ast {
    Literal(u8),
    AnyChar,
    CharClass {
        ranges: Vec<(u8, u8)>,
        negated: bool,
    },
    /// One whole character in a UTF-8 pattern (REG_UTF8), 1..=4 bytes.
    MbChar(Box<MbClass>),
    Anchor(AnchorKind),
    Group {
        index: usize, // 1-based
        inner: Box<Ast>,
    },
    BackRef(usize),
    Concat(Vec<Ast>),
    Alternate(Box<Ast>, Box<Ast>),
    Repeat {
        inner: Box<Ast>,
        min: u32,
        max: Option<u32>, // None = unbounded
    },
}

#[derive(Debug, Clone, Copy)]
enum AnchorKind {
    /// `^`. `line` is set for a NON-leading `^` in an ERE (one not at the start
    /// of the pattern / a group / an alternative): glibc makes such a `^` match
    /// after a mid-string `\n` even WITHOUT REG_NEWLINE. A leading `^` (and every
    /// BRE `^`) has `line == false` and uses the compiled REG_NEWLINE flag.
    Start { line: bool },
    /// `$`. `line` is set for a NON-terminal `$` in an ERE (one not at the end of
    /// the pattern / a group / an alternative): glibc makes such a `$` match
    /// before a mid-string `\n` even WITHOUT REG_NEWLINE.
    End { line: bool },
    /// GNU `\b` (word boundary) / `\B` (non-boundary) zero-width assertions.
    WordBoundary { negate: bool },
    /// GNU `\<` — match at the start of a word.
    WordStart,
    /// GNU `\>` — match at the end of a word.
    WordEnd,
    /// GNU `` \` `` — match at the start of the buffer (always position 0,
    /// regardless of REG_NOTBOL or REG_NEWLINE; unlike `^`).
    BufferStart,
    /// GNU `\'` — match at the end of the buffer (always the final position,
    /// regardless of REG_NOTEOL or REG_NEWLINE; unlike `$`).
    BufferEnd,
}

/// A byte is a "word" character for `\b`/`\<`/`\>`/`\w`: `[A-Za-z0-9_]`.
#[inline]
fn regex_is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Decode the UTF-8 character at the start of `s`: `(codepoint, length)`, or
/// `None` for an invalid or truncated sequence. Overlong forms, surrogates and
/// values past U+10FFFF are invalid, as for glibc's UTF-8 `mbrtowc`.
#[inline]
fn decode_utf8(s: &[u8]) -> Option<(u32, usize)> {
    let b0 = *s.first()?;
    if b0 < 0x80 {
        return Some((u32::from(b0), 1));
    }
    let (len, init, min) = match b0 {
        0xC2..=0xDF => (2, u32::from(b0 & 0x1F), 0x80),
        0xE0..=0xEF => (3, u32::from(b0 & 0x0F), 0x800),
        0xF0..=0xF4 => (4, u32::from(b0 & 0x07), 0x1_0000),
        _ => return None,
    };
    let tail = s.get(1..len)?;
    let mut cp = init;
    for &b in tail {
        if b & 0xC0 != 0x80 {
            return None;
        }
        cp = (cp << 6) | u32::from(b & 0x3F);
    }
    if cp < min || cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
        return None;
    }
    Some((cp, len))
}

/// The character ending exactly at byte offset `end` of `s`, if the bytes
/// before `end` end with a complete valid UTF-8 sequence.
#[inline]
fn decode_utf8_before(s: &[u8], end: usize) -> Option<u32> {
    for len in 1..=4.min(end) {
        if let Some((cp, n)) = decode_utf8(&s[end - len..end])
            && n == len
        {
            return Some(cp);
        }
    }
    None
}

#[inline]
fn regex_is_word_char(cp: u32) -> bool {
    cp == u32::from(b'_') || crate::string::wchar::iswalnum(cp)
}

/// Whether the characters on each side of byte offset `pos` are word
/// characters (text edges are not). In a UTF-8 locale these are whole
/// characters, as glibc's `IS_WIDE_WORD_CHAR` (`iswalnum` or `_`); an invalid
/// byte is never a word character.
#[inline]
fn word_sides(input: &[u8], pos: usize, utf8: bool) -> (bool, bool) {
    if !utf8 {
        let left = pos > 0 && regex_is_word_byte(input[pos - 1]);
        let right = pos < input.len() && regex_is_word_byte(input[pos]);
        return (left, right);
    }
    let left = pos > 0 && decode_utf8_before(input, pos).is_some_and(regex_is_word_char);
    let right =
        decode_utf8(&input[pos.min(input.len())..]).is_some_and(|(cp, _)| regex_is_word_char(cp));
    (left, right)
}

// Named character classes of a multibyte bracket expression (`MbClass::classes`).
const MB_ALPHA: u16 = 1 << 0;
const MB_UPPER: u16 = 1 << 1;
const MB_LOWER: u16 = 1 << 2;
const MB_DIGIT: u16 = 1 << 3;
const MB_ALNUM: u16 = 1 << 4;
const MB_SPACE: u16 = 1 << 5;
const MB_BLANK: u16 = 1 << 6;
const MB_PRINT: u16 = 1 << 7;
const MB_GRAPH: u16 = 1 << 8;
const MB_CNTRL: u16 = 1 << 9;
const MB_PUNCT: u16 = 1 << 10;
const MB_XDIGIT: u16 = 1 << 11;
/// `\w`: `iswalnum` or `_`.
const MB_WORD: u16 = 1 << 12;

/// One character of a UTF-8 pattern: `.`, a bracket expression, `\w`/`\W`,
/// `\s`/`\S`, or a case-folded literal. Matches exactly one valid character;
/// invalid bytes match nothing, as in glibc (`.` and `[^x]` skip them).
#[derive(Debug, Clone)]
struct MbClass {
    /// ASCII members, with negation, ICASE folding, and the newline/NUL rules
    /// for `.` and nonmatching lists already applied.
    ascii: [u64; 2],
    /// Non-ASCII members before negation: codepoint ranges ...
    ranges: Vec<(u32, u32)>,
    /// ... and named classes (`MB_*` bits).
    classes: u16,
    negated: bool,
    icase: bool,
    /// ICASE: `towupper` of every single-character member. glibc compares
    /// case-insensitively by uppercase: `x` matches member `m` iff
    /// `towupper(x) == towupper(m)` (so µ, Μ and μ match each other, while
    /// the Ohm sign, Kelvin sign and ẞ match only themselves).
    folded: Vec<u32>,
    /// Equivalence classes `[=c=]` of a locale with collation rules: the
    /// classes' keys (non-ASCII characters are members iff their key is
    /// one of these; ASCII members are already in `ascii`) ...
    equiv: Vec<(u32, &'static [u8])>,
    /// ... ranges of collation-sequence values (`[a-z]` under collation
    /// rules) ...
    coll_ranges: Vec<(u32, u32)>,
    /// ... and the tables that key and order a character.
    collate: Option<CollateTables<'static>>,
}

/// Non-ASCII characters whose uppercase is an ASCII letter (dotless ı -> I,
/// long ſ -> S). Under ICASE in a UTF-8 locale they match those letters.
const MB_ASCII_UPPER_FOLDS: [u32; 2] = [0x131, 0x17F];

impl MbClass {
    fn new(
        ascii: [u64; 2],
        ranges: Vec<(u32, u32)>,
        classes: u16,
        negated: bool,
        icase: bool,
    ) -> Self {
        let mut ascii = ascii;
        let mut folded = Vec::new();
        if icase {
            for &(lo, hi) in &ranges {
                if lo != hi {
                    continue;
                }
                let upper = crate::string::wchar::towupper(lo);
                folded.push(upper);
                // ı / ſ: their ASCII uppercase letter, in both cases, matches.
                if lo >= 0x80 && upper < 0x80 {
                    let upper = upper as u8;
                    for b in [upper, upper.to_ascii_lowercase()] {
                        let bit = 1u64 << (b & 63);
                        if negated {
                            ascii[(b >> 6) as usize] &= !bit;
                        } else {
                            ascii[(b >> 6) as usize] |= bit;
                        }
                    }
                }
            }
            folded.sort_unstable();
            folded.dedup();
        }
        Self {
            ascii,
            ranges,
            classes,
            negated,
            icase,
            folded,
            equiv: Vec::new(),
            coll_ranges: Vec::new(),
            collate: None,
        }
    }

    /// Whether one valid character `cp` is a member.
    #[inline]
    fn matches_cp(&self, cp: u32) -> bool {
        if cp < 0x80 {
            return (self.ascii[(cp >> 6) as usize] >> (cp & 63)) & 1 != 0;
        }
        let hit = self.contains(cp) || (self.icase && self.contains_icase(cp));
        hit != self.negated
    }

    /// ICASE membership of a non-ASCII `cp` that is not itself a member:
    /// single members by uppercase equality; ranges and named classes through
    /// `cp`'s case variants.
    fn contains_icase(&self, cp: u32) -> bool {
        let upper = crate::string::wchar::towupper(cp);
        if self.folded.binary_search(&upper).is_ok() {
            return true;
        }
        let lower = crate::string::wchar::towlower(cp);
        let wide = |c: u32| {
            self.ranges
                .iter()
                .any(|&(lo, hi)| lo != hi && (lo..=hi).contains(&c))
                || self.class_contains(c)
        };
        (upper != cp && wide(upper)) || (lower != cp && wide(lower))
    }

    fn contains(&self, cp: u32) -> bool {
        self.ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&cp))
            || self.class_contains(cp)
            || self.equiv_contains(cp)
            || self.coll_range_contains(cp)
    }

    /// Whether `cp`'s collation-sequence value is in one of the bracket's
    /// collation ranges.
    fn coll_range_contains(&self, cp: u32) -> bool {
        if self.coll_ranges.is_empty() {
            return false;
        }
        let seq = self.collate.as_ref().and_then(|t| t.collation_seq(cp));
        seq.is_some_and(|v| {
            self.coll_ranges
                .iter()
                .any(|&(lo, hi)| (lo..=hi).contains(&v))
        })
    }

    /// Whether `cp` is in one of the bracket's equivalence classes: its
    /// collation key (ruleset + level-0 weights) equals a class's.
    fn equiv_contains(&self, cp: u32) -> bool {
        let Some(tables) = self.collate.as_ref() else {
            return false;
        };
        let Some(ch) = char::from_u32(cp) else {
            return false;
        };
        let mut buf = [0u8; 4];
        let key = tables.equivalence_key(ch.encode_utf8(&mut buf).as_bytes());
        key.is_some_and(|key| self.equiv.contains(&key))
    }

    fn class_contains(&self, cp: u32) -> bool {
        use crate::string::wchar as w;
        let c = self.classes;
        c != 0
            && ((c & MB_ALPHA != 0 && w::iswalpha(cp))
                || (c & MB_UPPER != 0 && w::iswupper(cp))
                || (c & MB_LOWER != 0 && w::iswlower(cp))
                || (c & MB_DIGIT != 0 && w::iswdigit(cp))
                || (c & MB_ALNUM != 0 && w::iswalnum(cp))
                || (c & MB_SPACE != 0 && w::iswspace(cp))
                || (c & MB_BLANK != 0 && w::iswblank(cp))
                || (c & MB_PRINT != 0 && w::iswprint(cp))
                || (c & MB_GRAPH != 0 && w::iswgraph(cp))
                || (c & MB_CNTRL != 0 && w::iswcntrl(cp))
                || (c & MB_PUNCT != 0 && w::iswpunct(cp))
                || (c & MB_XDIGIT != 0 && w::iswxdigit(cp))
                || (c & MB_WORD != 0 && regex_is_word_char(cp)))
    }

    /// The character at the start of `s`, if it is a member: its byte length.
    #[inline]
    fn match_at(&self, s: &[u8]) -> Option<usize> {
        let (cp, len) = decode_utf8(s)?;
        self.matches_cp(cp).then_some(len)
    }

    /// The byte values a match can begin with (a superset: every lead byte
    /// when any non-ASCII character could match).
    fn first_bytes(&self) -> FirstByteSet {
        let mut set = FirstByteSet::empty();
        for b in 0u8..0x80 {
            if (self.ascii[(b >> 6) as usize] >> (b & 63)) & 1 != 0 {
                set.insert(b);
            }
        }
        if self.negated
            || self.classes != 0
            || !self.ranges.is_empty()
            || !self.equiv.is_empty()
            || !self.coll_ranges.is_empty()
        {
            set = set.union(FirstByteSet::range(0xC2, 0xF4));
        }
        set
    }
}

// ---------------------------------------------------------------------------
// Compile-time complexity certificate
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegexComplexityClass {
    Linear,
    SuperLinear,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegexRiskReason {
    NestedUnboundedRepeat,
    NullableRepeatedTerm,
    AmbiguousRepeatedAlternation,
    BackReference,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegexComplexityCertificate {
    pub pattern_hash: u64,
    pub complexity: RegexComplexityClass,
    pub estimated_nfa_states: usize,
    pub max_repeat_depth: u32,
    pub unbounded_repeat_count: u32,
    pub risk_reason: Option<RegexRiskReason>,
}

#[derive(Debug, Clone, Copy)]
struct FirstByteSet {
    words: [u64; 4],
    any: bool,
}

impl FirstByteSet {
    fn empty() -> Self {
        Self {
            words: [0; 4],
            any: false,
        }
    }

    fn any() -> Self {
        Self {
            words: [u64::MAX; 4],
            any: true,
        }
    }

    /// True iff `byte` is a member of this first-byte set.
    fn contains(&self, byte: u8) -> bool {
        if self.any {
            return true;
        }
        let index = (byte / 64) as usize;
        let bit = byte % 64;
        self.words[index] & (1u64 << bit) != 0
    }

    /// Number of bytes in the set (256 when `any`).
    fn count(&self) -> u32 {
        if self.any {
            return 256;
        }
        self.words.iter().map(|w| w.count_ones()).sum()
    }

    /// `Some((lo, hi))` iff the set is exactly one CONTIGUOUS byte range (e.g.
    /// `[0-9]`, `[a-z]`). Then membership is `b.wrapping_sub(lo) <= hi-lo`, which
    /// the compiler auto-vectorizes — far faster than the per-byte bitset lookup
    /// when scanning a long non-prefilter region for the next start byte. `None`
    /// for `any`, empty, or non-contiguous sets (where the bitset path is kept).
    fn as_range(&self) -> Option<(u8, u8)> {
        if self.any {
            return None;
        }
        let total: u32 = self.words.iter().map(|w| w.count_ones()).sum();
        if total == 0 {
            return None;
        }
        // First/last set bit across the 256-bit table, a word at a time (this
        // runs once per search: a per-byte scan was ~250 bit tests per call).
        let (lo_word, lo_bits) = self.words.iter().enumerate().find(|(_, w)| **w != 0)?;
        let (hi_word, hi_bits) = self
            .words
            .iter()
            .enumerate()
            .rev()
            .find(|(_, w)| **w != 0)?;
        let lo = (lo_word * 64 + lo_bits.trailing_zeros() as usize) as u8;
        let hi = (hi_word * 64 + 63 - hi_bits.leading_zeros() as usize) as u8;
        // Contiguous iff the population exactly fills [lo, hi].
        if total == (hi - lo) as u32 + 1 {
            Some((lo, hi))
        } else {
            None
        }
    }

    fn singleton(byte: u8) -> Self {
        let mut set = Self::empty();
        set.insert(byte);
        set
    }

    fn range(lo: u8, hi: u8) -> Self {
        let mut set = Self::empty();
        let mut byte = lo;
        loop {
            set.insert(byte);
            if byte == hi {
                break;
            }
            byte = byte.saturating_add(1);
        }
        set
    }

    fn insert(&mut self, byte: u8) {
        let index = (byte / 64) as usize;
        let bit = byte % 64;
        self.words[index] |= 1u64 << bit;
    }

    /// Add the opposite ASCII case of every letter already in the set, so the
    /// set is sound as a first-byte prefilter under case-insensitive matching
    /// (a literal `e` then matches a start byte of `e` *or* `E`).
    fn fold_ascii_case(mut self) -> Self {
        if self.any {
            return self;
        }
        for b in b'A'..=b'Z' {
            if self.contains(b) {
                self.insert(b + 32);
            }
        }
        for b in b'a'..=b'z' {
            if self.contains(b) {
                self.insert(b - 32);
            }
        }
        self
    }

    fn union(self, other: Self) -> Self {
        if self.any || other.any {
            return Self::any();
        }
        let mut out = Self::empty();
        for (dst, (left, right)) in out
            .words
            .iter_mut()
            .zip(self.words.into_iter().zip(other.words))
        {
            *dst = left | right;
        }
        out
    }

    fn overlaps(self, other: Self) -> bool {
        if self.any || other.any {
            return true;
        }
        self.words
            .iter()
            .zip(other.words.iter())
            .any(|(left, right)| (*left & *right) != 0)
    }
}

#[derive(Clone, Copy)]
struct AstAnalysis {
    nullable: bool,
    first_bytes: FirstByteSet,
    contains_unbounded_repeat: bool,
    unbounded_repeat_count: u32,
    max_repeat_depth: u32,
    complexity: RegexComplexityClass,
    risk_reason: Option<RegexRiskReason>,
}

impl AstAnalysis {
    fn linear(nullable: bool, first_bytes: FirstByteSet) -> Self {
        Self {
            nullable,
            first_bytes,
            contains_unbounded_repeat: false,
            unbounded_repeat_count: 0,
            max_repeat_depth: 0,
            complexity: RegexComplexityClass::Linear,
            risk_reason: None,
        }
    }

    fn merge_risk(&mut self, other: Self) {
        if self.risk_reason.is_none() {
            self.risk_reason = other.risk_reason;
        }
        if matches!(other.complexity, RegexComplexityClass::SuperLinear) {
            self.complexity = RegexComplexityClass::SuperLinear;
        }
    }

    fn mark_super_linear(&mut self, reason: RegexRiskReason) {
        self.complexity = RegexComplexityClass::SuperLinear;
        if self.risk_reason.is_none() {
            self.risk_reason = Some(reason);
        }
    }
}

fn stable_pattern_hash(pattern: &[u8]) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

    let mut hash = FNV_OFFSET;
    for byte in pattern {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn strip_groups(mut ast: &Ast) -> &Ast {
    while let Ast::Group { inner, .. } = ast {
        ast = inner.as_ref();
    }
    ast
}

/// The maximal run of leading literal bytes a match must consume at its start:
/// for `Concat`, consecutive `Literal` items from the front (each unwrapped of
/// groups); for a bare `Literal`, that one byte; otherwise empty. Because these
/// bytes are the first thing every match consumes, a match can only begin where
/// this exact byte sequence occurs — letting the search jump there with a SIMD
/// substring scan (`memmem`) instead of probing each position.
fn leading_literal_prefix(ast: &Ast) -> Vec<u8> {
    match strip_groups(ast) {
        Ast::Literal(byte) => vec![*byte],
        Ast::Concat(items) => {
            let mut out = Vec::new();
            for item in items {
                match strip_groups(item) {
                    Ast::Literal(byte) => out.push(*byte),
                    _ => break,
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

/// True iff the AST is ENTIRELY literal bytes (a single `Literal` or a `Concat` of
/// only `Literal`s) — no metacharacters, groups, anchors, classes, or quantifiers.
/// Such a pattern's `leading_literal_prefix` IS the whole match, so a match is exactly
/// the leftmost `memmem`/`strcasestr` occurrence — no NFA verification is needed.
fn is_all_literal(ast: &Ast) -> bool {
    match ast {
        Ast::Literal(_) => true,
        Ast::Concat(items) => {
            !items.is_empty() && items.iter().all(|it| matches!(it, Ast::Literal(_)))
        }
        _ => false,
    }
}

/// The literal bytes of a `^literal` pattern: a `Concat` whose first item is a
/// non-line `Anchor(Start)` and whose remaining items are all `Literal`s. Such a
/// pattern (compiled WITHOUT REG_NEWLINE) matches ONLY at input position 0, so a match
/// is a direct prefix comparison there — no NFA. Returns `None` for line-mode anchors
/// or any non-literal tail.
fn anchored_literal_bytes(ast: &Ast) -> Option<Vec<u8>> {
    let Ast::Concat(items) = ast else { return None };
    if !matches!(
        items.first(),
        Some(Ast::Anchor(AnchorKind::Start { line: false }))
    ) {
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    for it in &items[1..] {
        match it {
            Ast::Literal(b) => out.push(*b),
            _ => return None,
        }
    }
    (!out.is_empty()).then_some(out)
}

/// A `prefix.*suffix` pattern: a `Concat` of `<literals> Repeat{AnyChar,0,None} <literals>`
/// (either literal run may be EMPTY, e.g. `.*z` / `a.*` / `.*`) and nothing else. POSIX
/// leftmost-longest makes its match a closed form computed with two SIMD searches, no NFA:
/// an empty prefix ⇒ start 0, an empty suffix ⇒ end = input length. Only valid WITHOUT
/// REG_NEWLINE (there `.` excludes `\n`, so `.*` can't span a newline). Returns
/// `(prefix, suffix)` or `None`.
fn lit_dotstar_lit_bytes(ast: &Ast) -> Option<(Vec<u8>, Vec<u8>)> {
    let Ast::Concat(items) = ast else { return None };
    let mut prefix = Vec::new();
    let mut i = 0;
    while let Some(Ast::Literal(b)) = items.get(i) {
        prefix.push(*b);
        i += 1;
    }
    // The `.*`: Repeat over AnyChar, min 0, unbounded.
    match items.get(i) {
        Some(Ast::Repeat {
            inner,
            min: 0,
            max: None,
        }) if is_any_char(inner) => i += 1,
        _ => return None,
    }
    let mut suffix = Vec::new();
    while let Some(it) = items.get(i) {
        match it {
            Ast::Literal(b) => suffix.push(*b),
            _ => return None,
        }
        i += 1;
    }
    Some((prefix, suffix))
}

/// `.` matching every character, byte-wise or (UTF-8 patterns) every valid
/// character. The `prefix.*suffix` closed form holds for the UTF-8 one only
/// over valid UTF-8; `PikeVm::execute` checks the spanned bytes.
fn is_any_char(ast: &Ast) -> bool {
    match ast {
        Ast::AnyChar => true,
        Ast::MbChar(class) => {
            class.negated
                && class.ranges.is_empty()
                && class.classes == 0
                && class.equiv.is_empty()
                && class.coll_ranges.is_empty()
                && class.ascii[0] | 1 == u64::MAX
                && class.ascii[1] == u64::MAX
        }
        _ => false,
    }
}

/// Find the leftmost occurrence of `needle` in `haystack`, case-insensitively
/// (ASCII) when `icase`. Backs the regex literal-prefix jump: SIMD `memmem` for
/// the case-sensitive path, SIMD-folded `strcasestr` for the case-insensitive
/// one (both match the engine's ASCII-only case folding exactly).
fn find_literal(haystack: &[u8], needle: &[u8], icase: bool) -> Option<usize> {
    if icase {
        crate::string::str::strcasestr(haystack, needle)
    } else {
        crate::string::mem::memmem(haystack, haystack.len(), needle, needle.len())
    }
}

fn analyze_ast(ast: &Ast) -> AstAnalysis {
    match ast {
        Ast::Literal(byte) => AstAnalysis::linear(false, FirstByteSet::singleton(*byte)),
        Ast::AnyChar => AstAnalysis::linear(false, FirstByteSet::any()),
        Ast::CharClass { ranges, negated } => {
            if *negated {
                // A negated class matches the complement of its ranges (modulo
                // newline/locale rules). Conservatively report `any` so the
                // first-byte prefilter never wrongly skips a valid start — the
                // exact set would have to mirror the VM's negation+newline
                // handling, which is not worth the parity risk here.
                AstAnalysis::linear(false, FirstByteSet::any())
            } else {
                let mut set = FirstByteSet::empty();
                for &(lo, hi) in ranges {
                    set = set.union(FirstByteSet::range(lo, hi));
                }
                AstAnalysis::linear(false, set)
            }
        }
        Ast::MbChar(class) => AstAnalysis::linear(false, class.first_bytes()),
        Ast::Anchor(_) => AstAnalysis::linear(true, FirstByteSet::empty()),
        Ast::Group { inner, .. } => analyze_ast(inner),
        Ast::BackRef(_) => {
            let mut out = AstAnalysis::linear(true, FirstByteSet::any());
            out.mark_super_linear(RegexRiskReason::BackReference);
            out
        }
        Ast::Concat(items) => {
            let mut out = AstAnalysis::linear(true, FirstByteSet::empty());
            let mut prefix_nullable = true;

            for item in items {
                let analysis = analyze_ast(item);
                out.merge_risk(analysis);
                out.unbounded_repeat_count += analysis.unbounded_repeat_count;
                out.max_repeat_depth = out.max_repeat_depth.max(analysis.max_repeat_depth);
                out.contains_unbounded_repeat |= analysis.contains_unbounded_repeat;

                if prefix_nullable {
                    out.first_bytes = out.first_bytes.union(analysis.first_bytes);
                }
                prefix_nullable &= analysis.nullable;
            }

            out.nullable = prefix_nullable;
            out
        }
        Ast::Alternate(left, right) => {
            let left_analysis = analyze_ast(left);
            let right_analysis = analyze_ast(right);
            let mut out = AstAnalysis::linear(
                left_analysis.nullable || right_analysis.nullable,
                left_analysis.first_bytes.union(right_analysis.first_bytes),
            );
            out.unbounded_repeat_count =
                left_analysis.unbounded_repeat_count + right_analysis.unbounded_repeat_count;
            out.max_repeat_depth = left_analysis
                .max_repeat_depth
                .max(right_analysis.max_repeat_depth);
            out.contains_unbounded_repeat =
                left_analysis.contains_unbounded_repeat || right_analysis.contains_unbounded_repeat;
            out.merge_risk(left_analysis);
            out.merge_risk(right_analysis);
            out
        }
        Ast::Repeat { inner, min, max } => {
            let inner_analysis = analyze_ast(inner);
            let repeated = max.is_none() || max.is_some_and(|count| count > 1);
            let mut out = AstAnalysis::linear(
                *min == 0 || inner_analysis.nullable,
                inner_analysis.first_bytes,
            );
            out.unbounded_repeat_count =
                inner_analysis.unbounded_repeat_count + u32::from(max.is_none());
            out.contains_unbounded_repeat =
                inner_analysis.contains_unbounded_repeat || max.is_none();
            out.max_repeat_depth = inner_analysis.max_repeat_depth + u32::from(repeated);
            out.merge_risk(inner_analysis);

            if repeated && inner_analysis.nullable {
                out.mark_super_linear(RegexRiskReason::NullableRepeatedTerm);
            }
            if max.is_none() && inner_analysis.contains_unbounded_repeat {
                out.mark_super_linear(RegexRiskReason::NestedUnboundedRepeat);
            }
            if repeated && let Ast::Alternate(left, right) = strip_groups(inner.as_ref()) {
                let left_analysis = analyze_ast(left);
                let right_analysis = analyze_ast(right);
                if left_analysis
                    .first_bytes
                    .overlaps(right_analysis.first_bytes)
                    || left_analysis.nullable
                    || right_analysis.nullable
                {
                    out.mark_super_linear(RegexRiskReason::AmbiguousRepeatedAlternation);
                }
            }

            out
        }
    }
}

fn ast_contains_backref(ast: &Ast) -> bool {
    match ast {
        Ast::BackRef(_) => true,
        Ast::Group { inner, .. } => ast_contains_backref(inner),
        Ast::Concat(items) => items.iter().any(ast_contains_backref),
        Ast::Alternate(left, right) => ast_contains_backref(left) || ast_contains_backref(right),
        Ast::Repeat { inner, .. } => ast_contains_backref(inner),
        Ast::Literal(_)
        | Ast::AnyChar
        | Ast::CharClass { .. }
        | Ast::MbChar(_)
        | Ast::Anchor(_) => false,
    }
}

fn estimate_nfa_states(ast: &Ast) -> usize {
    match ast {
        Ast::Literal(_)
        | Ast::AnyChar
        | Ast::CharClass { .. }
        | Ast::Anchor(_)
        | Ast::BackRef(_) => 1,
        // The character instruction plus its three continuation slots.
        Ast::MbChar(_) => 4,
        Ast::Group { inner, .. } => estimate_nfa_states(inner).saturating_add(2),
        Ast::Concat(items) => items.iter().fold(0usize, |sum, item| {
            sum.saturating_add(estimate_nfa_states(item))
        }),
        Ast::Alternate(left, right) => estimate_nfa_states(left)
            .saturating_add(estimate_nfa_states(right))
            .saturating_add(2),
        Ast::Repeat { inner, min, max } => {
            let inner_states = estimate_nfa_states(inner);
            let required = inner_states.saturating_mul(*min as usize);
            match max {
                None => required.saturating_add(inner_states).saturating_add(2),
                Some(max_count) => {
                    let optional_count = max_count.saturating_sub(*min) as usize;
                    required.saturating_add(
                        optional_count.saturating_mul(inner_states.saturating_add(1)),
                    )
                }
            }
        }
    }
}

fn build_complexity_certificate(
    pattern: &[u8],
    ast: &Ast,
    estimated_nfa_states: usize,
) -> RegexComplexityCertificate {
    let analysis = analyze_ast(ast);
    RegexComplexityCertificate {
        pattern_hash: stable_pattern_hash(pattern),
        complexity: analysis.complexity,
        estimated_nfa_states,
        max_repeat_depth: analysis.max_repeat_depth,
        unbounded_repeat_count: analysis.unbounded_repeat_count,
        risk_reason: analysis.risk_reason,
    }
}

// ---------------------------------------------------------------------------
// NFA
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum NfaInstr {
    Match(MatchKind),
    Split(usize, usize), // prefer first, then second
    Jump(usize),
    Save(usize), // save position into slot index
    /// Epsilon guard on the post-body EXIT edge of an unbounded repeat. The
    /// just-completed iteration may flow to the loop exit (recording its
    /// submatch) only if it consumed input (`sp > slots[iter_start]`) OR the
    /// whole repeat has consumed nothing so far (`sp == slots[group_start]`).
    /// This reproduces glibc's POSIX rule: a `*`/`+` takes at most one empty
    /// iteration, and only when no non-empty iteration preceded — so a trailing
    /// empty iteration never overwrites a real capture (e.g. `(b*)+` on "bb"
    /// keeps g1=[2,4]), while a genuinely-empty group still records its
    /// participating span (e.g. `.()*a` on "ba" gives g1=[1,1]). bd-1djvkw.
    RepeatExitGuard {
        group_start: usize,
        iter_start: usize,
    },
    Accept,
}

#[derive(Debug, Clone)]
enum MatchKind {
    Literal(u8),
    LiteralCi(u8, u8), // lowercase, uppercase
    AnyChar {
        newline: bool,
        /// `.` also matches NUL (REG_DOT_NUL).
        nul: bool,
    },
    CharClass {
        /// 256-bit membership table with negation, ICASE case-folding and
        /// REG_NEWLINE all baked in at compile time, so `matches_byte` is a single
        /// O(1) bit lookup instead of a per-byte range scan (and, for ICASE, a
        /// nested per-range character loop). `bit[c]` set ⇔ byte `c` matches.
        set: [u64; 4],
    },
    /// One whole UTF-8 character at `sp` (REG_UTF8). Always followed by three
    /// `MbCont`; a match of length `n` continues at `pc + 5 - n`, so exactly
    /// `n - 1` continuation bytes remain to step over. It decodes ahead of `sp`,
    /// so an NFA containing it is not byte-local (no membership DFA).
    MbChar(Box<MbClass>),
    /// A continuation byte of the character an `MbChar` already validated.
    MbCont,
    AnchorStart {
        newline: bool,
    },
    AnchorEnd {
        newline: bool,
    },
    /// GNU `\b` / `\B` word-boundary assertion (zero-width).
    WordBoundary {
        negate: bool,
    },
    /// GNU `\<` — start-of-word assertion (zero-width).
    WordStart,
    /// GNU `\>` — end-of-word assertion (zero-width).
    WordEnd,
    /// GNU `` \` `` — start-of-buffer assertion (position 0, zero-width).
    BufferStart,
    /// GNU `\'` — end-of-buffer assertion (final position, zero-width).
    BufferEnd,
}

/// Precompute a `MatchKind::CharClass` 256-bit membership table at compile time so
/// the hot `matches_byte` is a single bit lookup. Negation, ICASE case-folding and
/// REG_NEWLINE are all baked in (semantics are byte-identical to the former
/// per-byte range scan — verified by the regex glibc-differential fuzz suite).
fn build_class_bitset(ranges: &[(u8, u8)], negated: bool, icase: bool, newline: bool) -> [u64; 4] {
    let mut set = [0u64; 4];
    for &(lo, hi) in ranges {
        for b in lo..=hi {
            set[(b >> 6) as usize] |= 1u64 << (b & 63);
            if icase && b.is_ascii_alphabetic() {
                let s = b ^ 0x20; // ASCII case swap
                set[(s >> 6) as usize] |= 1u64 << (s & 63);
            }
        }
    }
    if negated {
        for w in &mut set {
            *w = !*w;
        }
        // POSIX REG_NEWLINE: a nonmatching (negated) list never matches '\n'.
        if newline {
            set[(b'\n' >> 6) as usize] &= !(1u64 << (b'\n' & 63));
        }
    }
    set
}

/// `true` iff byte `b` is a member of the 256-bit class table.
#[inline]
fn class_set_contains(set: &[u64; 4], b: u8) -> bool {
    (set[(b >> 6) as usize] >> (b & 63)) & 1 != 0
}

/// `true` iff the two 256-bit class tables share no byte.
#[inline]
fn sets_disjoint(a: &[u64; 4], b: &[u64; 4]) -> bool {
    a[0] & b[0] == 0 && a[1] & b[1] == 0 && a[2] & b[2] == 0 && a[3] & b[3] == 0
}

// ---------------------------------------------------------------------------
// Compiled regex
// ---------------------------------------------------------------------------

struct MembershipDfa {
    /// Complete transition table: `transitions[state * 256 + byte]`.
    transitions: Box<[u16]>,
    accepting: Box<[bool]>,
}

impl core::fmt::Debug for MembershipDfa {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MembershipDfa")
            .field("states", &self.accepting.len())
            .field("transitions", &self.transitions.len())
            .finish()
    }
}

impl MembershipDfa {
    #[inline]
    fn is_match(&self, input: &[u8]) -> bool {
        let mut state = 0usize;
        if self.accepting[state] {
            return true;
        }
        for &byte in input {
            state = usize::from(self.transitions[state * 256 + usize::from(byte)]);
            if self.accepting[state] {
                return true;
            }
        }
        false
    }
}

#[derive(Debug)]
pub struct CompiledRegex {
    nfa: Vec<NfaInstr>,
    backtrack_ast: Option<Ast>,
    num_groups: usize,
    /// Total VM slot count: the `(num_groups+1)*2` capture slots plus any hidden
    /// repeat-progress slots allocated by the compiler. Threads allocate this
    /// many slots so `RepeatExitGuard` indices stay in bounds.
    total_slots: usize,
    nosub: bool,
    icase: bool,
    /// `.` excludes `\n` (REG_NEWLINE or REG_DOT_NOT_NEWLINE).
    newline: bool,
    /// Nonmatching lists exclude `\n` (REG_NEWLINE or REG_LIST_NOT_NEWLINE).
    list_newline: bool,
    /// `^`/`$` match at line boundaries (REG_NEWLINE or REG_NEWLINE_ANCHOR).
    anchor_newline: bool,
    /// `.` matches NUL (REG_DOT_NUL).
    dot_nul: bool,
    /// Compiled with REG_UTF8.
    utf8: bool,
    complexity_certificate: RegexComplexityCertificate,
    /// Set of bytes that can begin a match, when a sound first-byte prefilter
    /// applies (non-nullable, non-`.`-leading, case-sensitive). `Some` lets the
    /// unanchored search loop skip start positions whose byte cannot begin a
    /// match — avoiding the per-start thread/Vec setup — turning the worst case
    /// (no match, rare first byte) from O(n^2) toward O(n). `None` = no skip.
    prefilter: Option<FirstByteSet>,
    /// Leading literal byte sequence (>= 2 bytes) every match must consume at
    /// its start, when one applies (non-nullable, case-sensitive). `Some` lets
    /// the search jump straight to occurrences via SIMD `memmem` — far stronger
    /// than the single-byte `prefilter` when the first byte is common but the
    /// full literal is rare (e.g. `error:` in prose). Mutually exclusive with
    /// `prefilter` (set only when this is `None`).
    literal_prefix: Option<Vec<u8>>,
    /// The whole pattern is exactly `literal_prefix` (an all-`Literal` AST with no
    /// captures/anchors/quantifiers): the leftmost `memmem`/`strcasestr` occurrence IS
    /// the full match, so `execute` returns `[start, start+len]` directly with no NFA
    /// `run_from` verification (the per-hit NFA sim was ~6-10x glibc on literal patterns).
    literal_is_whole: bool,
    /// `^literal` (non-line start anchor + all-literal tail, compiled without REG_NEWLINE,
    /// no captures): matches ONLY at position 0, so `execute` answers with a direct prefix
    /// compare there — no NFA (was ~10x glibc on `^foo`-style anchored literals).
    anchored_literal: Option<Vec<u8>>,
    /// `prefix.*suffix` (both non-empty literals, no captures, no REG_NEWLINE): the
    /// greedy leftmost-longest match is `[first prefix, last suffix + len]`, found with
    /// two SIMD searches — no per-start NFA (was ~30x glibc on `a.*z`-style patterns).
    dotstar_lits: Option<(Vec<u8>, Vec<u8>)>,
    /// Byte values that MUST appear somewhere in every string this regex matches
    /// (computed soundly + conservatively from the AST; always a SUBSET of the true
    /// required set). If the input lacks any of them, no match is possible, so the
    /// VM can be skipped entirely with a cheap SIMD `memchr` per byte. Empty when
    /// case-insensitive (a literal could match either case) or when a `literal_prefix`
    /// already covers the search via `memmem`. Never gates on NUL.
    required_bytes: Vec<u8>,
    /// A contiguous byte run (>= 2 bytes) that MUST appear in every match — the longest
    /// top-level literal run in the AST. Strictly stronger than `required_bytes` for these
    /// bytes: if the input lacks the SUBSTRING, no match is possible, even when the
    /// individual bytes are all present but scattered (the common case for literal-ish
    /// patterns over natural text). Checked with one SIMD `memmem`. Empty when ICASE, when
    /// a `literal_prefix` already drives the search, or when no >= 2-byte run exists.
    required_substring: Vec<u8>,
    /// Precomputed exact membership automaton for closure-heavy `REG_NOSUB`
    /// patterns whose first-byte prefilter cannot answer a positive match.
    /// Construction is bounded; `None` preserves the existing NFA path.
    nosub_prefilter_dfa: Option<MembershipDfa>,
    /// `PikeVm::build_bulk_loop_table` of `nfa`, built once here instead of on
    /// every search (it is O(nfa²) with allocations, a fixed cost per
    /// `regexec`/`re_search` call that dominated short-line workloads like sed).
    bulk_table: Vec<Option<[u64; 4]>>,
    /// For position-independent NFAs, every PC's leftmost-start epsilon closure,
    /// built once here instead of lazily (with a `Box` per PC) on every search.
    closure_table: Option<ClosureTable>,
}

/// Epsilon closures of every PC, flattened: the closure of `pc` (in thread
/// priority order) is `pcs[offsets[pc]..offsets[pc + 1]]`.
#[derive(Debug)]
struct ClosureTable {
    offsets: Vec<u32>,
    pcs: Vec<u32>,
}

impl ClosureTable {
    /// Total closure entries allowed (4 bytes each): past this, searches keep the
    /// lazy per-call cache, which only materializes the PCs a search reaches.
    const MAX_ENTRIES: usize = 1 << 16;

    #[inline]
    fn closure(&self, pc: usize) -> &[u32] {
        &self.pcs[self.offsets[pc] as usize..self.offsets[pc + 1] as usize]
    }
}

impl CompiledRegex {
    fn num_slots(&self) -> usize {
        self.total_slots
    }

    pub fn num_regs(&self) -> usize {
        self.num_groups + 1
    }

    pub fn nosub(&self) -> bool {
        self.nosub
    }

    /// Whether the pattern was compiled with REG_NEWLINE (`^`/`$` match at
    /// line boundaries). Used by the REG_STARTEND wrapper to decide whether a
    /// `\n` just before the match region makes its first position a BOL.
    pub fn newline_mode(&self) -> bool {
        self.anchor_newline
    }

    pub fn complexity_certificate(&self) -> RegexComplexityCertificate {
        self.complexity_certificate
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

/// Internal parse results for a malformed ERE interval, mapped to REG_EBRACE /
/// REG_BADBR (or a literal `{` under REG_INVALID_INTERVAL_ORD).
const MALFORMED_INTERVAL_EBRACE: i32 = -1001;
const MALFORMED_INTERVAL_BADBR: i32 = -1002;

struct Parser<'a> {
    pat: &'a [u8],
    pos: usize,
    extended: bool,
    group_count: usize,
    /// ERE: an operator with nothing to repeat is skipped (REG_CONTEXT_INDEP_OPS).
    ignore_leading_ops: bool,
    /// ERE: a malformed interval is a literal `{` (REG_INVALID_INTERVAL_ORD).
    invalid_interval_literal: bool,
    /// The next `{` was restored from a malformed interval: take it literally.
    literal_brace_next: bool,
    /// `\1`..`\9` are literal digits (REG_NO_BK_REFS).
    no_backrefs: bool,
    /// ERE `{` is an ordinary character (REG_NO_INTERVALS).
    no_intervals: bool,
    /// A newline separates alternatives like `|` (REG_NEWLINE_ALT).
    newline_alt: bool,
    /// ERE `* + ? {` with nothing to repeat are literals (REG_LEADING_OPS_LITERAL).
    leading_ops_literal: bool,
    /// BRE `*` / `\{` may follow another quantifier (REG_DUP_STACKS).
    dup_stacks: bool,
    /// Open groups enclosing the current position (an unmatched close paren
    /// is one seen at depth 0).
    group_depth: usize,
    /// An unmatched `)` (ERE) / `\)` (BRE) is an ordinary character instead
    /// of REG_ERPAREN (GNU RE_UNMATCHED_RIGHT_PAREN_ORD; POSIX regcomp ERE).
    rparen_literal: bool,
    /// BRE: unescaped `+`/`?` are operators (REG_PLUS_QM_OPS).
    plus_qm_ops: bool,
    /// UTF-8 locale (REG_UTF8): multibyte characters are single atoms.
    utf8: bool,
    /// `[:name:]` classes are recognised in brackets (not REG_NO_CHAR_CLASSES).
    char_classes: bool,
    /// `[z-a]` is an empty range, not REG_ERANGE (REG_EMPTY_RANGES).
    empty_ranges: bool,
    /// `\` quotes the next bracket member (REG_BACKSLASH_IN_LISTS).
    backslash_in_lists: bool,
    /// The GNU escapes are ordinary characters (REG_NO_GNU_OPS).
    gnu_ops: bool,
    /// BRE `\|`, `\+`, `\?` are ordinary characters (REG_LIMITED_OPS).
    limited_ops: bool,
    /// The locale's collation rules, which define `[=c=]` (None: the class
    /// of a character is that character, as in the C locale).
    collate: Option<CollateTables<'static>>,
    // What an `MbClass` bakes in at parse time: ICASE, `.` excluding `\n`
    // (REG_NEWLINE / REG_DOT_NOT_NEWLINE), nonmatching lists excluding `\n`
    // (REG_NEWLINE / REG_LIST_NOT_NEWLINE), `.` matching NUL (REG_DOT_NUL).
    icase: bool,
    dot_newline: bool,
    list_newline: bool,
    dot_nul: bool,
}

impl<'a> Parser<'a> {
    fn new(pat: &'a [u8], cflags: i32) -> Self {
        Self {
            pat,
            pos: 0,
            extended: cflags & REG_EXTENDED != 0,
            group_count: 0,
            ignore_leading_ops: cflags & REG_CONTEXT_INDEP_OPS != 0,
            invalid_interval_literal: cflags & REG_INVALID_INTERVAL_ORD != 0,
            literal_brace_next: false,
            no_backrefs: cflags & REG_NO_BK_REFS != 0,
            no_intervals: cflags & REG_NO_INTERVALS != 0,
            newline_alt: cflags & REG_NEWLINE_ALT != 0,
            leading_ops_literal: cflags & REG_LEADING_OPS_LITERAL != 0,
            dup_stacks: cflags & REG_DUP_STACKS != 0,
            group_depth: 0,
            // glibc: regcomp's ERE syntax has RE_UNMATCHED_RIGHT_PAREN_ORD
            // (`a)` matches "a)"), its BRE syntax does not (`a\)` is an error).
            rparen_literal: if cflags & REG_EXTENDED != 0 {
                cflags & REG_RPAREN_ERROR == 0
            } else {
                cflags & REG_RPAREN_ORD != 0
            },
            plus_qm_ops: cflags & REG_PLUS_QM_OPS != 0,
            utf8: cflags & REG_UTF8 != 0,
            char_classes: cflags & REG_NO_CHAR_CLASSES == 0,
            empty_ranges: cflags & REG_EMPTY_RANGES != 0,
            backslash_in_lists: cflags & REG_BACKSLASH_IN_LISTS != 0,
            gnu_ops: cflags & REG_NO_GNU_OPS == 0,
            limited_ops: cflags & REG_LIMITED_OPS != 0,
            collate: None,
            icase: cflags & REG_ICASE != 0,
            dot_newline: cflags & (REG_NEWLINE | REG_DOT_NOT_NEWLINE) != 0,
            list_newline: cflags & (REG_NEWLINE | REG_LIST_NOT_NEWLINE) != 0,
            dot_nul: cflags & REG_DOT_NUL != 0,
        }
    }

    /// A one-character class over ASCII `ascii_ranges` plus non-ASCII
    /// codepoint `ranges` and named `classes`, with this pattern's ICASE and
    /// nonmatching-list newline rule applied.
    fn mb_class(
        &self,
        ascii_ranges: &[(u8, u8)],
        ranges: Vec<(u32, u32)>,
        classes: u16,
        negated: bool,
    ) -> Ast {
        let set = build_class_bitset(ascii_ranges, negated, self.icase, self.list_newline);
        Ast::MbChar(Box::new(MbClass::new(
            [set[0], set[1]],
            ranges,
            classes,
            negated,
            self.icase,
        )))
    }

    /// `.` in a UTF-8 pattern: any valid character, minus `\n` and NUL where
    /// the syntax excludes them.
    fn mb_dot(&self) -> Ast {
        let mut ascii = [u64::MAX, u64::MAX];
        if self.dot_newline {
            ascii[0] &= !(1u64 << b'\n');
        }
        if !self.dot_nul {
            ascii[0] &= !1;
        }
        Ast::MbChar(Box::new(MbClass::new(ascii, Vec::new(), 0, true, false)))
    }

    /// Under ICASE in a UTF-8 pattern, an ASCII letter that a non-ASCII
    /// character uppercases to (i/I: ı, s/S: ſ) matches that character too, so
    /// it is a one-character class instead of a byte literal.
    fn icase_ascii_needs_mb(&self, ch: u8) -> bool {
        self.utf8
            && self.icase
            && MB_ASCII_UPPER_FOLDS
                .iter()
                .any(|&cp| crate::string::wchar::towupper(cp) == u32::from(ch.to_ascii_uppercase()))
    }

    /// In a UTF-8 pattern, the whole valid multibyte character starting at
    /// `pos` (consumed) as one atom: its bytes in sequence, or under ICASE a
    /// class of its case variants. `None` (nothing consumed) for an ASCII or
    /// invalid byte, which stays a single-byte literal as in glibc.
    fn take_mb_literal(&mut self) -> Option<Ast> {
        if !self.utf8 {
            return None;
        }
        let (cp, len) = decode_utf8(&self.pat[self.pos..])?;
        if len < 2 {
            return None;
        }
        let bytes = &self.pat[self.pos..self.pos + len];
        self.pos += len;
        let cased =
            crate::string::wchar::towlower(cp) != cp || crate::string::wchar::towupper(cp) != cp;
        Some(if self.icase && cased {
            self.mb_class(&[], vec![(cp, cp)], 0, false)
        } else {
            Ast::Concat(bytes.iter().map(|&b| Ast::Literal(b)).collect())
        })
    }

    /// At an alternative separator: `|` (ERE), `\|` (BRE), or a newline
    /// under REG_NEWLINE_ALT. Returns its length.
    fn alternative_separator(&self) -> Option<usize> {
        match self.peek() {
            Some(b'\n') if self.newline_alt => Some(1),
            Some(b'|') if self.extended => Some(1),
            Some(b'\\')
                if !self.extended
                    && !self.limited_ops
                    && self.pat.get(self.pos + 1) == Some(&b'|') =>
            {
                Some(2)
            }
            _ => None,
        }
    }

    fn peek(&self) -> Option<u8> {
        if self.pos < self.pat.len() {
            Some(self.pat[self.pos])
        } else {
            None
        }
    }

    fn advance(&mut self) -> Option<u8> {
        if self.pos < self.pat.len() {
            let ch = self.pat[self.pos];
            self.pos += 1;
            Some(ch)
        } else {
            None
        }
    }

    fn parse(&mut self) -> Result<Ast, i32> {
        let ast = self.parse_alternation()?;
        if self.pos < self.pat.len() {
            // Unparsed characters remain (unmatched close parens are handled
            // in parse_concat).
            return Err(REG_BADPAT);
        }
        Ok(ast)
    }

    fn parse_alternation(&mut self) -> Result<Ast, i32> {
        let mut left = self.parse_concat()?;
        while let Some(len) = self.alternative_separator() {
            self.pos += len;
            let right = self.parse_concat()?;
            left = Ast::Alternate(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_concat(&mut self) -> Result<Ast, i32> {
        let mut items = Vec::new();

        loop {
            if self.alternative_separator().is_some() {
                break;
            }
            let close_paren = if self.extended {
                self.peek() == Some(b')')
            } else {
                self.pos + 1 < self.pat.len()
                    && self.pat[self.pos] == b'\\'
                    && self.pat[self.pos + 1] == b')'
            };
            if close_paren {
                if self.group_depth > 0 {
                    break;
                }
                // Unmatched: an ordinary character where the syntax says so
                // (parse_atom yields the literal), else glibc's REG_ERPAREN.
                if !self.rparen_literal {
                    return Err(REG_ERPAREN);
                }
            }
            match self.peek() {
                None => break,
                _ => match self.parse_quantified()? {
                    // An unquantified multibyte literal's bytes join the run, so
                    // the literal-prefix and required-substring scans see them.
                    Ast::Concat(bytes) => items.extend(bytes),
                    atom => items.push(atom),
                },
            }
        }

        match items.len() {
            0 => Ok(Ast::Concat(Vec::new())),
            1 => Ok(items.into_iter().next().unwrap()),
            _ => Ok(Ast::Concat(items)),
        }
    }

    fn parse_quantified(&mut self) -> Result<Ast, i32> {
        let mut node = self.parse_atom()?;
        // Quantifiers STACK (glibc/GNU): a quantifier following another wraps the
        // already-quantified node. ERE lets `* + ? {m,n}` all stack freely (e.g.
        // `a*+` = `(a*)+`, `a{2}{3}` = `(a{2}){3}`). BRE lets the GNU `\+`/`\?`
        // stack onto any prior quantifier (`a*\+`, `a\{2\}\+`), but a `*` or
        // `\{` AFTER a quantifier is REG_BADRPT. Loop to consume the run.
        let mut quantified = false;
        loop {
            if self.extended {
                // glibc: an anchor is never repeated; an operator after it
                // starts a new expression (REG_BADRPT for `^*`, skipped under
                // REG_CONTEXT_INDEP_OPS). That is parse_atom's business.
                if matches!(node, Ast::Anchor(_)) {
                    return Ok(node);
                }
                match self.peek() {
                    Some(b'*') => {
                        self.advance();
                        node = Ast::Repeat {
                            inner: Box::new(node),
                            min: 0,
                            max: None,
                        };
                    }
                    Some(b'+') => {
                        self.advance();
                        node = Ast::Repeat {
                            inner: Box::new(node),
                            min: 1,
                            max: None,
                        };
                    }
                    Some(b'?') => {
                        self.advance();
                        node = Ast::Repeat {
                            inner: Box::new(node),
                            min: 0,
                            max: Some(1),
                        };
                    }
                    Some(b'{') if !self.no_intervals => {
                        node = self.parse_brace_quantifier(node)?;
                        if self.literal_brace_next {
                            // Malformed interval kept as text: `{` is the next atom.
                            return Ok(node);
                        }
                    }
                    _ => return Ok(node),
                }
                quantified = true;
            } else {
                // BRE: * is a quantifier only after a quantifiable atom. POSIX: a
                // `*` immediately following a leading anchor (`^` at RE/subexpr/
                // alternative start, or the GNU `\<`/`\>`/`\b`/`\B` assertions) is
                // a LITERAL `*` — those assertions are not quantifiable (glibc:
                // `^*0` is `^` + literal `*` + `0`; `^**0` is `^` + literal `*`
                // repeated). So only treat `*` as a quantifier on a non-anchor.
                match self.peek() {
                    Some(b'*') => {
                        if quantified && !self.dup_stacks {
                            // glibc: a `*` after another quantifier is REG_BADRPT
                            // (RE_CONTEXT_INVALID_DUP, as POSIX regcomp has).
                            return Err(REG_BADRPT);
                        }
                        if matches!(node, Ast::Anchor(_)) {
                            return Ok(node);
                        }
                        self.advance();
                        node = Ast::Repeat {
                            inner: Box::new(node),
                            min: 0,
                            max: None,
                        };
                        quantified = true;
                    }
                    // Syntax without RE_BK_PLUS_QM: unescaped `+`/`?` repeat.
                    Some(op @ (b'+' | b'?')) if self.plus_qm_ops => {
                        if matches!(node, Ast::Anchor(_)) {
                            return Ok(node);
                        }
                        self.advance();
                        node = Ast::Repeat {
                            inner: Box::new(node),
                            min: u32::from(op == b'+'),
                            max: if op == b'?' { Some(1) } else { None },
                        };
                        quantified = true;
                    }
                    _ => {
                        // BRE GNU quantifier extensions: `\{m,n\}`, `\+`, `\?`.
                        // Plain `+`/`?` are literals in BRE.
                        if self.pos + 1 < self.pat.len() && self.pat[self.pos] == b'\\' {
                            match self.pat[self.pos + 1] {
                                b'+' | b'?' if self.plus_qm_ops || self.limited_ops => {
                                    return Ok(node);
                                }
                                b'{' if self.no_intervals => return Ok(node),
                                b'{' => {
                                    if matches!(node, Ast::Anchor(_)) {
                                        // An anchor is not repeated: the `\{`
                                        // starts the next expression (parse_atom).
                                        return Ok(node);
                                    }
                                    if quantified && !self.dup_stacks {
                                        // glibc: `\{` after a quantifier is BADRPT.
                                        return Err(REG_BADRPT);
                                    }
                                    self.pos += 2; // skip \{
                                    node = self.parse_bre_brace_quantifier(node)?;
                                    quantified = true;
                                }
                                b'+' => {
                                    self.pos += 2; // skip \+
                                    node = Ast::Repeat {
                                        inner: Box::new(node),
                                        min: 1,
                                        max: None,
                                    };
                                    quantified = true;
                                }
                                b'?' => {
                                    self.pos += 2; // skip \?
                                    node = Ast::Repeat {
                                        inner: Box::new(node),
                                        min: 0,
                                        max: Some(1),
                                    };
                                    quantified = true;
                                }
                                _ => return Ok(node),
                            }
                        } else {
                            return Ok(node);
                        }
                    }
                }
            }
        }
    }

    fn parse_brace_quantifier(&mut self, atom: Ast) -> Result<Ast, i32> {
        let brace = self.pos;
        match self.parse_brace_bounds() {
            Ok((min, max)) => Ok(Ast::Repeat {
                inner: Box::new(atom),
                min,
                max,
            }),
            // GNU RE_INVALID_INTERVAL_ORD: a malformed interval is not an
            // error; its `{` is an ordinary character (egrep `a{1` matches
            // the text "a{1"). Out-of-order bounds stay REG_BADBR, as glibc.
            Err(MALFORMED_INTERVAL_EBRACE | MALFORMED_INTERVAL_BADBR)
                if self.invalid_interval_literal =>
            {
                self.pos = brace;
                self.literal_brace_next = true;
                Ok(atom)
            }
            Err(MALFORMED_INTERVAL_EBRACE) => Err(REG_EBRACE),
            Err(MALFORMED_INTERVAL_BADBR) => Err(REG_BADBR),
            Err(e) => Err(e),
        }
    }

    /// Parse `{m}`, `{m,}`, `{,n}` or `{m,n}` with `pos` at the `{`. As glibc:
    /// running out of pattern before the `}` is REG_EBRACE (`a{1,`), any other
    /// non-digit is REG_BADBR (`a{x}`), as is `{}`; both come back as the
    /// MALFORMED_INTERVAL_* markers so the caller can apply
    /// RE_INVALID_INTERVAL_ORD.
    fn parse_brace_bounds(&mut self) -> Result<(u32, Option<u32>), i32> {
        self.advance(); // skip {
        // One bound: digits up to `,` or `}`. None = empty, Err = bad content.
        let bound = |p: &mut Self| -> Result<Option<u32>, i32> {
            let mut val: Option<u32> = None;
            let mut bad = false;
            loop {
                match p.peek() {
                    None => return Err(MALFORMED_INTERVAL_EBRACE),
                    Some(b',' | b'}') => break,
                    Some(c) if c.is_ascii_digit() => {
                        p.advance();
                        val = val
                            .unwrap_or(0)
                            .checked_mul(10)
                            .and_then(|v| v.checked_add((c - b'0') as u32))
                            .or(Some(u32::MAX));
                    }
                    Some(_) => {
                        p.advance();
                        bad = true;
                    }
                }
            }
            if bad {
                // glibc keeps scanning to the `}`; an unterminated one is EBRACE.
                return Err(MALFORMED_INTERVAL_BADBR);
            }
            Ok(val)
        };
        let first = bound(self)?;
        let (min, max) = if self.peek() == Some(b',') {
            self.advance();
            let second = bound(self)?;
            if self.peek() != Some(b'}') {
                // A second comma (`{1,2,3}`): REG_BADBR even under
                // RE_INVALID_INTERVAL_ORD, as glibc.
                return Err(REG_BADBR);
            }
            (first.unwrap_or(0), second)
        } else {
            // `{}`: no bound at all — REG_BADBR even under
            // RE_INVALID_INTERVAL_ORD, as glibc.
            let Some(m) = first else {
                return Err(REG_BADBR);
            };
            (m, Some(m))
        };
        self.advance(); // skip }
        if max.is_some_and(|m| m < min) {
            return Err(REG_BADBR);
        }
        // POSIX.2: an interval bound larger than RE_DUP_MAX is REG_BADBR.
        if min > RE_DUP_MAX || max.is_some_and(|m| m > RE_DUP_MAX) {
            return Err(REG_BADBR);
        }
        Ok((min, max))
    }

    /// `\{m\}`, `\{m,\}`, `\{,n\}` or `\{m,n\}` with `pos` just past `\{`. As
    /// glibc: running out of pattern before `\}` is REG_EBRACE (`a\{1,x`),
    /// other bad content is REG_BADBR (`a\{1a\}`, `a\{\}`, a second comma).
    fn parse_bre_brace_quantifier(&mut self, atom: Ast) -> Result<Ast, i32> {
        fn at_close(p: &Parser<'_>) -> bool {
            p.pat.get(p.pos) == Some(&b'\\') && p.pat.get(p.pos + 1) == Some(&b'}')
        }
        // One bound: digits up to `,` or `\}`. None = empty.
        fn bound(p: &mut Parser<'_>) -> Result<Option<u32>, i32> {
            let mut val: Option<u32> = None;
            let mut bad = false;
            loop {
                if p.pos >= p.pat.len() {
                    return Err(REG_EBRACE);
                }
                if at_close(p) || p.pat[p.pos] == b',' {
                    break;
                }
                let c = p.pat[p.pos];
                p.pos += 1;
                if c.is_ascii_digit() {
                    val = Some(
                        val.unwrap_or(0)
                            .saturating_mul(10)
                            .saturating_add((c - b'0') as u32),
                    );
                } else {
                    bad = true;
                }
            }
            if bad { Err(REG_BADBR) } else { Ok(val) }
        }
        let first = bound(self)?;
        let (min, max) = if self.peek() == Some(b',') {
            self.advance();
            let second = bound(self)?;
            if !at_close(self) {
                return Err(REG_BADBR);
            }
            (first.unwrap_or(0), second)
        } else {
            let Some(m) = first else {
                return Err(REG_BADBR);
            };
            (m, Some(m))
        };
        self.pos += 2; // skip \}
        if max.is_some_and(|m| m < min) {
            return Err(REG_BADBR);
        }
        // POSIX.2: an interval bound larger than RE_DUP_MAX is REG_BADBR.
        if min > RE_DUP_MAX || max.is_some_and(|m| m > RE_DUP_MAX) {
            return Err(REG_BADBR);
        }

        Ok(Ast::Repeat {
            inner: Box::new(atom),
            min,
            max,
        })
    }

    fn parse_atom(&mut self) -> Result<Ast, i32> {
        match self.peek() {
            None => Err(REG_BADPAT),
            Some(b'^') => {
                // ERE: `^` is always an anchor. BRE: only at the start of the
                // RE or right after `\(` / `\|`; elsewhere it is a literal. The
                // newline-aware `line` flag is filled in by `mark_line_anchors`
                // after the whole AST is built (it needs prefix-nullability).
                let anchored = self.extended
                    || self.pos == 0
                    || self.pat[..self.pos].ends_with(b"\\(")
                    || self.pat[..self.pos].ends_with(b"\\|");
                self.advance();
                if anchored {
                    Ok(Ast::Anchor(AnchorKind::Start { line: false }))
                } else {
                    Ok(Ast::Literal(b'^'))
                }
            }
            Some(b'$') => {
                // ERE: `$` is always an anchor. BRE: only at the end of the
                // RE or right before `\)` / `\|`; elsewhere it is a literal.
                let rest = &self.pat[self.pos + 1..];
                let anchored = self.extended
                    || rest.is_empty()
                    || rest.starts_with(b"\\)")
                    || rest.starts_with(b"\\|");
                self.advance();
                if anchored {
                    Ok(Ast::Anchor(AnchorKind::End { line: false }))
                } else {
                    Ok(Ast::Literal(b'$'))
                }
            }
            Some(b'.') => {
                self.advance();
                Ok(if self.utf8 {
                    self.mb_dot()
                } else {
                    Ast::AnyChar
                })
            }
            Some(b'[') => self.parse_bracket(),
            Some(b'(') if self.extended => {
                self.advance();
                self.group_count += 1;
                let idx = self.group_count;
                self.group_depth += 1;
                let inner = self.parse_alternation();
                self.group_depth -= 1;
                let inner = inner?;
                if self.advance() != Some(b')') {
                    return Err(REG_EPAREN);
                }
                Ok(Ast::Group {
                    index: idx,
                    inner: Box::new(inner),
                })
            }
            Some(b'\\') => {
                self.advance();
                match self.peek() {
                    None => Err(REG_EESCAPE),
                    Some(b'(') if !self.extended => {
                        self.advance();
                        self.group_count += 1;
                        let idx = self.group_count;
                        self.group_depth += 1;
                        let inner = self.parse_alternation();
                        self.group_depth -= 1;
                        let inner = inner?;
                        // Expect \)
                        if self.pos + 1 < self.pat.len()
                            && self.pat[self.pos] == b'\\'
                            && self.pat[self.pos + 1] == b')'
                        {
                            self.pos += 2;
                        } else {
                            return Err(REG_EPAREN);
                        }
                        Ok(Ast::Group {
                            index: idx,
                            inner: Box::new(inner),
                        })
                    }
                    // Backreference, in ERE too: glibc accepts `\N` with
                    // REG_EXTENDED (`(a)\1` matches "aa"); fl matched a literal
                    // digit (gnulib test-regex: 24 ERE backref cases).
                    Some(ch @ b'1'..=b'9') if !self.no_backrefs => {
                        self.advance();
                        let idx = (ch - b'0') as usize;
                        if idx > self.group_count {
                            return Err(REG_ESUBREG);
                        }
                        Ok(Ast::BackRef(idx))
                    }
                    // GNU word-boundary assertions (zero-width), valid in both
                    // BRE and ERE — matching glibc. Previously these fell through
                    // to the literal case (`\b` matched a literal 'b'). All the
                    // GNU escapes below are ordinary characters under
                    // RE_NO_GNU_OPS (the `Some(ch)` arm).
                    Some(b'b') if self.gnu_ops => {
                        self.advance();
                        Ok(Ast::Anchor(AnchorKind::WordBoundary { negate: false }))
                    }
                    Some(b'B') if self.gnu_ops => {
                        self.advance();
                        Ok(Ast::Anchor(AnchorKind::WordBoundary { negate: true }))
                    }
                    Some(b'<') if self.gnu_ops => {
                        self.advance();
                        Ok(Ast::Anchor(AnchorKind::WordStart))
                    }
                    Some(b'>') if self.gnu_ops => {
                        self.advance();
                        Ok(Ast::Anchor(AnchorKind::WordEnd))
                    }
                    // GNU buffer anchors: `` \` `` start-of-buffer, `\'` end.
                    Some(b'`') if self.gnu_ops => {
                        self.advance();
                        Ok(Ast::Anchor(AnchorKind::BufferStart))
                    }
                    Some(b'\'') if self.gnu_ops => {
                        self.advance();
                        Ok(Ast::Anchor(AnchorKind::BufferEnd))
                    }
                    // GNU character-class escapes: `\w` == [_[:alnum:]],
                    // `\s` == [[:space:]], and their negations `\W`/`\S`; in a
                    // UTF-8 pattern they classify whole characters.
                    Some(op @ (b'w' | b'W' | b's' | b'S')) if self.gnu_ops => {
                        self.advance();
                        let word = op.eq_ignore_ascii_case(&b'w');
                        let negated = op.is_ascii_uppercase();
                        let ranges: Vec<(u8, u8)> = if word {
                            vec![(b'0', b'9'), (b'A', b'Z'), (b'a', b'z'), (b'_', b'_')]
                        } else {
                            // [ \t\n\v\f\r] — whitespace bytes 0x09..=0x0D plus space.
                            vec![(0x09, 0x0D), (b' ', b' ')]
                        };
                        Ok(if self.utf8 {
                            let class = if word { MB_WORD } else { MB_SPACE };
                            self.mb_class(&ranges, Vec::new(), class, negated)
                        } else {
                            Ast::CharClass { ranges, negated }
                        })
                    }
                    // A BRE interval with nothing to repeat (pattern start, or
                    // after an anchor): REG_BADRPT under RE_CONTEXT_INVALID_DUP
                    // (POSIX regcomp), else an ordinary `{` (GNU expr/grep:
                    // `^\{1\}` matches the text "{1}").
                    Some(b'{') if !self.extended && !self.dup_stacks => Err(REG_BADRPT),
                    Some(ch) => {
                        if let Some(atom) = self.take_mb_literal() {
                            return Ok(atom);
                        }
                        self.advance();
                        if self.icase_ascii_needs_mb(ch) {
                            let cp = u32::from(ch);
                            return Ok(self.mb_class(&[(ch, ch)], vec![(cp, cp)], 0, false));
                        }
                        // Escaped metacharacter becomes literal
                        Ok(Ast::Literal(ch))
                    }
                }
            }
            Some(ch) => {
                // In ERE, these are special and shouldn't appear as atoms
                if self.extended
                    && (ch == b'*'
                        || ch == b'+'
                        || ch == b'?'
                        || (ch == b'{' && !self.no_intervals))
                {
                    if ch == b'{' && self.literal_brace_next {
                        self.literal_brace_next = false;
                        self.advance();
                        return Ok(Ast::Literal(b'{'));
                    }
                    if self.leading_ops_literal {
                        // GNU syntax with neither RE_CONTEXT_INDEP_OPS nor
                        // RE_CONTEXT_INVALID_OPS (awk): an ordinary character.
                        self.advance();
                        return Ok(Ast::Literal(ch));
                    }
                    if self.ignore_leading_ops {
                        // GNU RE_CONTEXT_INDEP_OPS: nothing to repeat, so the
                        // operator is dropped (egrep `*a` == `a`, `{1` == `1`).
                        self.advance();
                        if self.peek().is_none()
                            || self.peek() == Some(b')')
                            || self.alternative_separator().is_some()
                        {
                            return Ok(Ast::Concat(Vec::new()));
                        }
                        return self.parse_atom();
                    }
                    return Err(REG_BADRPT);
                }
                if let Some(atom) = self.take_mb_literal() {
                    return Ok(atom);
                }
                self.advance();
                if self.icase_ascii_needs_mb(ch) {
                    let cp = u32::from(ch);
                    return Ok(self.mb_class(&[(ch, ch)], vec![(cp, cp)], 0, false));
                }
                Ok(Ast::Literal(ch))
            }
        }
    }

    fn parse_bracket(&mut self) -> Result<Ast, i32> {
        self.advance(); // skip [
        let mut negated = false;
        // Byte members (ASCII members in a UTF-8 pattern) ...
        let mut ranges: Vec<(u8, u8)> = Vec::new();
        // ... and, in a UTF-8 pattern, the non-ASCII members and named classes.
        let mut mb_ranges: Vec<(u32, u32)> = Vec::new();
        let mut classes: u16 = 0;
        // ... and, in a UTF-8 pattern of a collating locale, the equivalence
        // classes' keys.
        let mut equiv: Vec<(u32, &'static [u8])> = Vec::new();
        // ... and its collation-sequence ranges.
        let mut coll_ranges: Vec<(u32, u32)> = Vec::new();
        // Add the members `lo..=hi` (codepoints; bytes outside UTF-8 mode). A
        // UTF-8 pattern keeps every member as a codepoint range too, for the
        // ICASE uppercase comparison of non-ASCII input.
        fn add(utf8: bool, lo: u32, hi: u32, ranges: &mut Vec<(u8, u8)>, mb: &mut Vec<(u32, u32)>) {
            if !utf8 {
                ranges.push((lo as u8, hi as u8));
                return;
            }
            if lo < 0x80 {
                ranges.push((lo as u8, hi.min(0x7F) as u8));
            }
            mb.push((lo, hi));
        }

        if self.peek() == Some(b'^') {
            negated = true;
            self.advance();
        }

        // First character can be ] without closing
        if self.peek() == Some(b']') {
            ranges.push((b']', b']'));
            self.advance();
        }

        loop {
            match self.peek() {
                None => return Err(REG_EBRACK),
                Some(b']') => {
                    self.advance();
                    break;
                }
                // POSIX character class `[:alpha:]`. Like an equivalence class it
                // may not be a range endpoint — a following `-` (not closing the
                // bracket) is REG_ERANGE, matching glibc.
                Some(b'[') if self.char_classes && self.pat.get(self.pos + 1) == Some(&b':') => {
                    self.advance(); // [
                    self.advance(); // :
                    let (class_ranges, class_bit) = self.parse_posix_class()?;
                    ranges.extend_from_slice(&class_ranges);
                    classes |= class_bit;
                    if self.peek() == Some(b'-')
                        && self.pat.get(self.pos + 1).is_some_and(|&b| b != b']')
                    {
                        return Err(REG_ERANGE);
                    }
                }
                // Equivalence class `[=c=]`. In the C locale the class of a
                // character is just that character. It may NOT be a range
                // endpoint — a following `-` (not closing the bracket) is
                // REG_ERANGE, matching glibc.
                Some(b'[') if self.pat.get(self.pos + 1) == Some(&b'=') => {
                    self.advance(); // [
                    self.advance(); // =
                    let ch = self.read_coll_element(b'=')?;
                    if self.peek() == Some(b'-')
                        && self.pat.get(self.pos + 1).is_some_and(|&b| b != b']')
                    {
                        return Err(REG_ERANGE);
                    }
                    // With collation rules the class is every character of
                    // equal primary weight: single bytes (ASCII in a UTF-8
                    // pattern) are expanded here, other characters keyed at
                    // match time, as glibc's regexec does.
                    match (self.collate, self.equivalence_key(ch)) {
                        (Some(tables), Some(key)) => {
                            let top = if self.utf8 { 0x7F } else { 0xFF };
                            for b in 0..=top {
                                if tables.equivalence_key(&[b]) == Some(key) {
                                    let b = u32::from(b);
                                    add(self.utf8, b, b, &mut ranges, &mut mb_ranges);
                                }
                            }
                            if self.utf8 {
                                equiv.push(key);
                            }
                        }
                        _ => add(self.utf8, ch, ch, &mut ranges, &mut mb_ranges),
                    }
                }
                // A literal character or a collating symbol `[.c.]`; either may
                // be a range endpoint (`[[.a.]-z]` == `[a-z]` in the C locale).
                _ => {
                    let start_sym = self.at_collating_symbol();
                    let start = self.read_bracket_element()?;
                    if self.peek() == Some(b'-')
                        && self.pat.get(self.pos + 1).is_some_and(|&b| b != b']')
                    {
                        self.advance(); // skip -
                        let end_sym = self.at_collating_symbol();
                        let end = self.read_bracket_element()?;
                        match (self.utf8, self.collate) {
                            // Collation rules order a UTF-8 range by collation
                            // sequence (en_US `[a-z]` holds à, é and ß, not B):
                            // ASCII members now, the rest at match time.
                            (true, Some(tables)) => {
                                // A collating-symbol endpoint takes the byte
                                // table's value, as in glibc.
                                let seq = |ch: u32, sym: bool| {
                                    if sym {
                                        tables.collation_seq_byte(u8::try_from(ch).ok()?)
                                    } else {
                                        tables.collation_seq(ch)
                                    }
                                };
                                let (Some(lo), Some(hi)) =
                                    (seq(start, start_sym), seq(end, end_sym))
                                else {
                                    return Err(REG_ECOLLATE);
                                };
                                if lo <= hi {
                                    for b in 0..0x80u32 {
                                        if tables
                                            .collation_seq(b)
                                            .is_some_and(|v| (lo..=hi).contains(&v))
                                        {
                                            add(true, b, b, &mut ranges, &mut mb_ranges);
                                        }
                                    }
                                    coll_ranges.push((lo, hi));
                                } else if !self.empty_ranges {
                                    return Err(REG_ERANGE);
                                }
                            }
                            // Without rules (C.UTF-8) glibc has no sequence
                            // value for a multibyte endpoint.
                            (true, None) if start >= 0x80 || end >= 0x80 => {
                                return Err(REG_ECOLLATE);
                            }
                            _ => {
                                if end >= start {
                                    add(self.utf8, start, end, &mut ranges, &mut mb_ranges);
                                } else if !self.empty_ranges {
                                    return Err(REG_ERANGE);
                                }
                            }
                        }
                    } else {
                        add(self.utf8, start, start, &mut ranges, &mut mb_ranges);
                    }
                }
            }
        }

        // A UTF-8 bracket that can match a non-ASCII character is one whole
        // character: a nonmatching list, a non-ASCII member, a named class
        // with non-ASCII members (all but digit and xdigit), or under ICASE an
        // ASCII letter some non-ASCII character uppercases to.
        if self.utf8
            && (negated
                || mb_ranges.iter().any(|&(_, hi)| hi >= 0x80)
                || classes & !(MB_DIGIT | MB_XDIGIT) != 0
                || !equiv.is_empty()
                || !coll_ranges.is_empty()
                || ranges
                    .iter()
                    .any(|&(lo, hi)| (lo..=hi).any(|b| self.icase_ascii_needs_mb(b))))
        {
            let mut class = self.mb_class(&ranges, mb_ranges, classes, negated);
            if let Ast::MbChar(mb) = &mut class
                && (!equiv.is_empty() || !coll_ranges.is_empty())
            {
                mb.equiv = equiv;
                mb.coll_ranges = coll_ranges;
                mb.collate = self.collate;
            }
            return Ok(class);
        }
        Ok(Ast::CharClass { ranges, negated })
    }

    /// The collation key of the equivalence-class name `ch` (a codepoint in a
    /// UTF-8 pattern, else a byte), when the locale has collation rules.
    fn equivalence_key(&self, ch: u32) -> Option<(u32, &'static [u8])> {
        let tables = self.collate.as_ref()?;
        if self.utf8 {
            let mut buf = [0u8; 4];
            tables.equivalence_key(char::from_u32(ch)?.encode_utf8(&mut buf).as_bytes())
        } else {
            tables.equivalence_key(&[u8::try_from(ch).ok()?])
        }
    }

    /// Read one range-eligible bracket element: a collating symbol `[.c.]`
    /// (yielding its single collating character) or a plain literal character
    /// (one byte, or in a UTF-8 pattern one whole character).
    fn at_collating_symbol(&self) -> bool {
        self.peek() == Some(b'[') && self.pat.get(self.pos + 1) == Some(&b'.')
    }

    fn read_bracket_element(&mut self) -> Result<u32, i32> {
        if self.peek() == Some(b'[') && self.pat.get(self.pos + 1) == Some(&b'.') {
            self.advance(); // [
            self.advance(); // .
            self.read_coll_element(b'.')
        } else {
            // RE_BACKSLASH_ESCAPE_IN_LISTS: `\c` is the member `c`; a
            // trailing `\` is an unmatched bracket, as in glibc.
            if self.backslash_in_lists && self.peek() == Some(b'\\') {
                self.advance();
                if self.peek().is_none() {
                    return Err(REG_EBRACK);
                }
            }
            if self.utf8
                && let Some((cp, len)) = decode_utf8(&self.pat[self.pos..])
            {
                self.pos += len;
                return Ok(cp);
            }
            self.advance().map(u32::from).ok_or(REG_EBRACK)
        }
    }

    /// Read the body of an equivalence class (`marker == b'='`) or collating
    /// symbol (`marker == b'.'`) up to the closing `marker` + `]`, having
    /// already consumed the opening `[` and `marker`. In the C locale a valid
    /// element is exactly one character (in a UTF-8 pattern, possibly several
    /// bytes); an unterminated body is REG_EBRACK and an empty or
    /// multi-character (named) body is REG_ECOLLATE — matching glibc.
    fn read_coll_element(&mut self, marker: u8) -> Result<u32, i32> {
        let mut buf: Vec<u8> = Vec::new();
        loop {
            match self.peek() {
                None => return Err(REG_EBRACK),
                Some(b) if b == marker && self.pat.get(self.pos + 1) == Some(&b']') => {
                    self.advance(); // marker
                    self.advance(); // ]
                    break;
                }
                Some(b) => {
                    buf.push(b);
                    self.advance();
                }
            }
        }
        if buf.len() == 1 {
            return Ok(u32::from(buf[0]));
        }
        // A multibyte character is an equivalence-class name only under
        // collation rules; glibc rejects it as a collating symbol (it is in
        // no locale's symbol table) and, without rules (C.UTF-8), as a class.
        if self.utf8
            && marker == b'='
            && self.collate.is_some()
            && let Some((cp, len)) = decode_utf8(&buf)
            && len == buf.len()
        {
            return Ok(cp);
        }
        Err(REG_ECOLLATE)
    }

    /// A named class `[:name:]` (opening `[:` consumed): its ASCII members
    /// and its `MB_*` bit for the non-ASCII members of a UTF-8 pattern.
    fn parse_posix_class(&mut self) -> Result<(Vec<(u8, u8)>, u16), i32> {
        // The name runs to the first `:]`, as in glibc: with none before the
        // end of the pattern the bracket is unmatched (REG_EBRACK, e.g.
        // `[^][:]*`); a terminated but unknown name is REG_ECTYPE.
        let start = self.pos;
        let Some(len) = self.pat[start..].windows(2).position(|w| w == b":]") else {
            return Err(REG_EBRACK);
        };
        self.pos = start + len;
        let class_name = &self.pat[start..self.pos];
        self.pos += 2; // skip :]

        let (ranges, bit) = match class_name {
            b"alpha" => (vec![(b'A', b'Z'), (b'a', b'z')], MB_ALPHA),
            b"upper" => (vec![(b'A', b'Z')], MB_UPPER),
            b"lower" => (vec![(b'a', b'z')], MB_LOWER),
            b"digit" => (vec![(b'0', b'9')], MB_DIGIT),
            b"alnum" => (vec![(b'A', b'Z'), (b'a', b'z'), (b'0', b'9')], MB_ALNUM),
            b"space" => (
                vec![
                    (b' ', b' '),
                    (b'\t', b'\t'),
                    (b'\n', b'\n'),
                    (b'\r', b'\r'),
                    (b'\x0b', b'\x0b'),
                    (b'\x0c', b'\x0c'),
                ],
                MB_SPACE,
            ),
            b"blank" => (vec![(b' ', b' '), (b'\t', b'\t')], MB_BLANK),
            b"print" => (vec![(b' ', b'~')], MB_PRINT),
            b"graph" => (vec![(b'!', b'~')], MB_GRAPH),
            b"cntrl" => (vec![(0, 0x1f), (0x7f, 0x7f)], MB_CNTRL),
            b"punct" => (
                vec![(b'!', b'/'), (b':', b'@'), (b'[', b'`'), (b'{', b'~')],
                MB_PUNCT,
            ),
            b"xdigit" => (vec![(b'0', b'9'), (b'A', b'F'), (b'a', b'f')], MB_XDIGIT),
            _ => return Err(REG_ECTYPE),
        };
        Ok((ranges, bit))
    }
}

// ---------------------------------------------------------------------------
// NFA Compiler
// ---------------------------------------------------------------------------

struct Compiler {
    nfa: Vec<NfaInstr>,
    compile_icase: bool,
    /// `.` excludes `\n` (REG_NEWLINE or REG_DOT_NOT_NEWLINE).
    compile_newline: bool,
    /// Nonmatching lists exclude `\n` (REG_NEWLINE or REG_LIST_NOT_NEWLINE).
    compile_list_newline: bool,
    compile_anchor_newline: bool,
    compile_dot_nul: bool,
    /// Next free slot index for hidden (non-capture) repeat-progress slots.
    /// Capture slots are `0..(num_groups+1)*2`; hidden slots are allocated
    /// above them, two per unbounded repeat (group-start and iteration-start).
    next_hidden_slot: usize,
}

impl Compiler {
    fn new(cflags: i32, num_groups: usize) -> Self {
        let newline = cflags & REG_NEWLINE != 0;
        Self {
            nfa: Vec::new(),
            compile_icase: cflags & REG_ICASE != 0,
            compile_newline: newline || cflags & REG_DOT_NOT_NEWLINE != 0,
            compile_list_newline: newline || cflags & REG_LIST_NOT_NEWLINE != 0,
            compile_anchor_newline: newline || cflags & REG_NEWLINE_ANCHOR != 0,
            compile_dot_nul: cflags & REG_DOT_NUL != 0,
            next_hidden_slot: (num_groups + 1) * 2,
        }
    }

    /// Reserve one hidden progress slot.
    fn alloc_hidden_slot(&mut self) -> usize {
        let s = self.next_hidden_slot;
        self.next_hidden_slot += 1;
        s
    }

    fn emit(&mut self, instr: NfaInstr) -> usize {
        let idx = self.nfa.len();
        self.nfa.push(instr);
        idx
    }

    fn compile(&mut self, ast: &Ast) {
        match ast {
            Ast::Literal(ch) => {
                if self.compile_icase && ch.is_ascii_alphabetic() {
                    let lo = ch.to_ascii_lowercase();
                    let hi = ch.to_ascii_uppercase();
                    self.emit(NfaInstr::Match(MatchKind::LiteralCi(lo, hi)));
                } else {
                    self.emit(NfaInstr::Match(MatchKind::Literal(*ch)));
                }
            }
            Ast::AnyChar => {
                self.emit(NfaInstr::Match(MatchKind::AnyChar {
                    newline: self.compile_newline,
                    nul: self.compile_dot_nul,
                }));
            }
            Ast::CharClass { ranges, negated } => {
                self.emit(NfaInstr::Match(MatchKind::CharClass {
                    set: build_class_bitset(
                        ranges,
                        *negated,
                        self.compile_icase,
                        self.compile_list_newline,
                    ),
                }));
            }
            Ast::MbChar(class) => {
                self.emit(NfaInstr::Match(MatchKind::MbChar(class.clone())));
                for _ in 0..3 {
                    self.emit(NfaInstr::Match(MatchKind::MbCont));
                }
            }
            Ast::Anchor(AnchorKind::Start { line }) => {
                self.emit(NfaInstr::Match(MatchKind::AnchorStart {
                    newline: *line || self.compile_anchor_newline,
                }));
            }
            Ast::Anchor(AnchorKind::End { line }) => {
                self.emit(NfaInstr::Match(MatchKind::AnchorEnd {
                    newline: *line || self.compile_anchor_newline,
                }));
            }
            Ast::Anchor(AnchorKind::WordBoundary { negate }) => {
                self.emit(NfaInstr::Match(MatchKind::WordBoundary { negate: *negate }));
            }
            Ast::Anchor(AnchorKind::WordStart) => {
                self.emit(NfaInstr::Match(MatchKind::WordStart));
            }
            Ast::Anchor(AnchorKind::WordEnd) => {
                self.emit(NfaInstr::Match(MatchKind::WordEnd));
            }
            Ast::Anchor(AnchorKind::BufferStart) => {
                self.emit(NfaInstr::Match(MatchKind::BufferStart));
            }
            Ast::Anchor(AnchorKind::BufferEnd) => {
                self.emit(NfaInstr::Match(MatchKind::BufferEnd));
            }
            Ast::Concat(items) => {
                for item in items {
                    self.compile(item);
                }
            }
            Ast::Group { index, inner } => {
                let open_slot = index * 2;
                let close_slot = index * 2 + 1;
                self.emit(NfaInstr::Save(open_slot));
                self.compile(inner);
                self.emit(NfaInstr::Save(close_slot));
            }
            Ast::BackRef(_) => unreachable!("backreferences use the backtracking regex engine"),
            Ast::Alternate(left, right) => {
                let split_idx = self.emit(NfaInstr::Split(0, 0)); // placeholder
                self.compile(left);
                let jmp_idx = self.emit(NfaInstr::Jump(0)); // placeholder
                let right_start = self.nfa.len();
                self.compile(right);
                let end = self.nfa.len();
                self.nfa[split_idx] = NfaInstr::Split(split_idx + 1, right_start);
                self.nfa[jmp_idx] = NfaInstr::Jump(end);
            }
            Ast::Repeat { inner, min, max } => {
                // Hidden slot recording the input position where the WHOLE repeat
                // began (before the required min copies), so the unbounded loop's
                // empty-iteration guard can tell "the whole group consumed
                // nothing" from "only a trailing iteration is empty". Allocated
                // for unbounded repeats only (the only case the guard applies to).
                let group_start_slot = if max.is_none() {
                    let s = self.alloc_hidden_slot();
                    self.emit(NfaInstr::Save(s));
                    Some(s)
                } else {
                    None
                };

                // Emit min required copies
                for _ in 0..*min {
                    self.compile(inner);
                }

                match max {
                    None => {
                        // Unbounded greedy loop. Structure:
                        //   split: Split(body, exit)        ; prefer another iteration
                        //   body:  Save(iter_start); <inner>
                        //   post:  Split(split, guard)       ; prefer to loop again
                        //   guard: RepeatExitGuard(gs, is); Jump(exit)
                        //   exit:
                        // The guard lets an iteration flow to `exit` (recording
                        // its submatch) only if it consumed input or the whole
                        // repeat is still empty — reproducing glibc's at-most-one
                        // leading empty iteration (bd-1djvkw).
                        let group_start = group_start_slot.expect("unbounded repeat has gs slot");
                        let iter_start = self.alloc_hidden_slot();
                        let split_idx = self.emit(NfaInstr::Split(0, 0)); // patched below
                        self.emit(NfaInstr::Save(iter_start));
                        self.compile(inner);
                        let post_idx = self.emit(NfaInstr::Split(0, 0)); // patched below
                        let guard_idx = self.emit(NfaInstr::RepeatExitGuard {
                            group_start,
                            iter_start,
                        });
                        let jump_idx = self.emit(NfaInstr::Jump(0)); // patched below
                        let end = self.nfa.len();
                        // greedy: split prefers body (split_idx+1), else exit.
                        self.nfa[split_idx] = NfaInstr::Split(split_idx + 1, end);
                        // post: prefer looping (back to split), else the guard.
                        self.nfa[post_idx] = NfaInstr::Split(split_idx, guard_idx);
                        self.nfa[jump_idx] = NfaInstr::Jump(end);
                    }
                    Some(max_val) => {
                        // Bounded: emit optional copies for (max - min)
                        let remaining = max_val - min;
                        for _ in 0..remaining {
                            let split_idx = self.emit(NfaInstr::Split(0, 0));
                            self.compile(inner);
                            let end = self.nfa.len();
                            self.nfa[split_idx] = NfaInstr::Split(split_idx + 1, end);
                        }
                    }
                }
            }
        }
    }

    fn finish(mut self) -> Vec<NfaInstr> {
        self.nfa.push(NfaInstr::Accept);
        self.nfa
    }
}

// ---------------------------------------------------------------------------
// NFA Simulation — Pike VM with POSIX leftmost-longest semantics
// ---------------------------------------------------------------------------

struct PikeVm<'a> {
    nfa: &'a [NfaInstr],
    input: &'a [u8],
    num_slots: usize,
    eflags: i32,
    prefilter: Option<FirstByteSet>,
    literal_prefix: Option<&'a [u8]>,
    /// When true, the literal-prefix jump uses a case-insensitive substring
    /// search (the regex itself matches case-insensitively).
    literal_icase: bool,
    /// The whole pattern is `literal_prefix` — return the memmem hit directly, no NFA.
    literal_is_whole: bool,
    /// `^literal` (position-0-only): direct prefix compare at 0, no NFA.
    anchored_literal: Option<&'a [u8]>,
    /// `prefix.*suffix`: (prefix, suffix) literals — greedy span via two SIMD searches.
    dotstar_lits: Option<(&'a [u8], &'a [u8])>,
    /// Earliest position a match may START at. Bytes before it are still input:
    /// `^`, `\b`, `\<` at `min_start` see the byte before it, as glibc's
    /// re_search/REG_STARTEND do when searching from an offset of a longer string.
    min_start: usize,
    /// The compile-time `build_bulk_loop_table` of `nfa`; `None` builds it per search.
    bulk_table: Option<&'a [Option<[u64; 4]>]>,
    /// The compile-time `build_closure_table` of `nfa`; `None` closes lazily.
    closure_table: Option<&'a ClosureTable>,
    /// Compiled with REG_UTF8: word assertions classify whole characters.
    utf8: bool,
}

/// Thread state in Pike VM
#[derive(Clone)]
struct Thread {
    pc: usize,
    slots: SlotBuf,
}

/// NFA sizes whose per-search closure `visited` stamps live on the stack.
const VISITED_INLINE: usize = 64;

/// Slots a `SlotBuf` holds without a heap allocation: whole match plus three
/// groups, or fewer groups plus hidden repeat-progress slots.
const SLOT_INLINE: usize = 8;

/// A thread's capture slots. Every `Split` in the epsilon closure clones them,
/// so as a `Vec` each clone was a malloc/free pair — the dominant cost of a
/// search over a short input (sed calls re_search per line and per match).
/// Inline for the common small case, heap beyond `SLOT_INLINE`.
#[derive(Clone)]
enum SlotBuf {
    Inline { len: u8, buf: [i32; SLOT_INLINE] },
    Heap(Vec<i32>),
}

impl SlotBuf {
    /// `n` unset (-1) slots with the whole-match start at `start`.
    fn starting(n: usize, start: usize) -> Self {
        let mut slots = if n <= SLOT_INLINE {
            SlotBuf::Inline {
                len: n as u8,
                buf: [-1; SLOT_INLINE],
            }
        } else {
            SlotBuf::Heap(vec![-1; n])
        };
        if let Some(s0) = slots.first_mut() {
            *s0 = start as i32;
        }
        slots
    }

    fn from_slice(slots: &[i32]) -> Self {
        if slots.len() <= SLOT_INLINE {
            let mut buf = [-1; SLOT_INLINE];
            buf[..slots.len()].copy_from_slice(slots);
            SlotBuf::Inline {
                len: slots.len() as u8,
                buf,
            }
        } else {
            SlotBuf::Heap(slots.to_vec())
        }
    }
}

impl core::ops::Deref for SlotBuf {
    type Target = [i32];

    #[inline]
    fn deref(&self) -> &[i32] {
        match self {
            SlotBuf::Inline { len, buf } => &buf[..*len as usize],
            SlotBuf::Heap(slots) => slots,
        }
    }
}

impl core::ops::DerefMut for SlotBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut [i32] {
        match self {
            SlotBuf::Inline { len, buf } => &mut buf[..*len as usize],
            SlotBuf::Heap(slots) => slots,
        }
    }
}

#[derive(Clone, Copy)]
struct VmAnchors {
    notbol: bool,
    noteol: bool,
}

/// Deferred branches in a depth-first epsilon traversal. Small closures use
/// inline storage; larger ones retain spill capacity across input positions.
/// A visited instruction can schedule at most one deferred branch, so storage
/// is bounded by the NFA size rather than by an arbitrary recursion cutoff.
struct EpsilonStack<T> {
    inline: [Option<T>; 8],
    inline_len: usize,
    spill: Vec<T>,
}

impl<T> EpsilonStack<T> {
    fn new() -> Self {
        Self {
            inline: std::array::from_fn(|_| None),
            inline_len: 0,
            spill: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.inline_len == 0 && self.spill.is_empty()
    }

    fn push(&mut self, value: T) {
        if self.inline_len < self.inline.len() {
            self.inline[self.inline_len] = Some(value);
            self.inline_len += 1;
        } else {
            self.spill.push(value);
        }
    }

    fn pop(&mut self) -> Option<T> {
        if let Some(value) = self.spill.pop() {
            return Some(value);
        }
        if self.inline_len == 0 {
            return None;
        }
        self.inline_len -= 1;
        self.inline[self.inline_len].take()
    }
}

struct ClosureState<'a> {
    visited: &'a mut [u64],
    generation: u64,
    pending: EpsilonStack<Thread>,
}

impl<'a> PikeVm<'a> {
    fn new(
        nfa: &'a [NfaInstr],
        input: &'a [u8],
        num_slots: usize,
        eflags: i32,
        prefilter: Option<FirstByteSet>,
        literal_icase: bool,
    ) -> Self {
        Self {
            nfa,
            input,
            num_slots,
            eflags,
            prefilter,
            literal_prefix: None,
            literal_icase,
            literal_is_whole: false,
            anchored_literal: None,
            dotstar_lits: None,
            min_start: 0,
            bulk_table: None,
            closure_table: None,
            utf8: false,
        }
    }

    fn with_literals(
        mut self,
        literal_prefix: Option<&'a [u8]>,
        literal_is_whole: bool,
        anchored_literal: Option<&'a [u8]>,
        dotstar_lits: Option<(&'a [u8], &'a [u8])>,
    ) -> Self {
        self.literal_prefix = literal_prefix;
        self.literal_is_whole = literal_is_whole;
        self.anchored_literal = anchored_literal;
        self.dotstar_lits = dotstar_lits;
        self
    }

    /// Search for matches starting at or after `min_start` only.
    fn starting_at(mut self, min_start: usize) -> Self {
        self.min_start = min_start;
        self
    }

    /// Classify word characters as UTF-8 characters (REG_UTF8 patterns).
    fn with_utf8(mut self, utf8: bool) -> Self {
        self.utf8 = utf8;
        self
    }

    /// Use `table`, the precomputed `build_bulk_loop_table` of this NFA.
    fn with_bulk_table(mut self, table: &'a [Option<[u64; 4]>]) -> Self {
        self.bulk_table = Some(table);
        self
    }

    /// Use `table`, the precomputed `build_closure_table` of this NFA.
    fn with_closure_table(mut self, table: Option<&'a ClosureTable>) -> Self {
        self.closure_table = table;
        self
    }

    /// Every PC's leftmost-start epsilon closure, for a position-independent NFA
    /// (no anchors or word assertions, so a closure depends only on its PC —
    /// the same soundness condition as `lm_push_cached_closure`'s lazy cache).
    /// `None` when the NFA is position-dependent or the table would exceed
    /// `ClosureTable::MAX_ENTRIES`.
    fn build_closure_table(&self) -> Option<ClosureTable> {
        if !self.is_pos_independent() {
            return None;
        }
        let n = self.nfa.len();
        let mut offsets = Vec::with_capacity(n + 1);
        let mut pcs: Vec<u32> = Vec::new();
        let mut visited = vec![0u64; n];
        let mut list: Vec<(usize, usize)> = Vec::new();
        let mut pending = EpsilonStack::new();
        offsets.push(0u32);
        for pc in 0..n {
            list.clear();
            self.lm_closure(
                pc,
                0,
                0,
                false,
                false,
                &mut list,
                &mut visited,
                pc as u64 + 1,
                &mut pending,
            );
            if pcs.len() + list.len() > ClosureTable::MAX_ENTRIES {
                return None;
            }
            pcs.extend(list.iter().map(|&(closed_pc, _)| closed_pc as u32));
            offsets.push(pcs.len() as u32);
        }
        Some(ClosureTable { offsets, pcs })
    }

    /// True iff a match cannot begin at `start` because its byte is not in the
    /// prefilter's first-byte set (or there is no byte left). Sound only because
    /// the prefilter is built for non-nullable, determinate-first-byte patterns.
    #[inline]
    fn prefilter_skips(&self, start: usize) -> bool {
        match self.prefilter {
            Some(fb) => start >= self.input.len() || !fb.contains(self.input[start]),
            None => false,
        }
    }

    /// For a `literal_prefix` pattern, the PC of the single determinate `Match`
    /// that MUST consume the byte right after the prefix (e.g. the `[0-9]` in
    /// `error[0-9]`). Lets the literal-prefix loop PEEK that byte and skip the
    /// whole `run_from` when it cannot match — the common "prefix is frequent, full
    /// match is rare" case. `None` (no peek) when the post-prefix is nullable or
    /// branches (a `Split`/`Accept`), or the leading shape is unexpected — so the
    /// peek can never wrongly skip a real match. Computed once per search (cheap).
    fn post_prefix_peek_pc(&self, prefix_len: usize) -> Option<usize> {
        let mut pc = 0usize;
        let mut counted = 0usize;
        // Skip leading zero-width Save (group-start) ops, then consume exactly
        // `prefix_len` consecutive literal Matches (the prefix itself).
        while counted < prefix_len {
            match self.nfa.get(pc)? {
                NfaInstr::Save(_) if counted == 0 => pc += 1,
                NfaInstr::Match(MatchKind::Literal(_) | MatchKind::LiteralCi(_, _)) => {
                    counted += 1;
                    pc += 1;
                }
                _ => return None,
            }
        }
        // Skip trailing zero-width Save, then accept a determinate byte Match.
        loop {
            match self.nfa.get(pc)? {
                NfaInstr::Save(_) => pc += 1,
                NfaInstr::Match(
                    MatchKind::Literal(_)
                    | MatchKind::LiteralCi(_, _)
                    | MatchKind::CharClass { .. },
                ) => return Some(pc),
                _ => return None, // Split / Accept / AnyChar / anchor → not a mandatory byte
            }
        }
    }

    /// Run the NFA, returning submatch slots if a match is found.
    /// For POSIX leftmost-longest: try each start position from left;
    /// for each start position, run all threads to find longest match.
    fn execute(&self) -> Option<Vec<i32>> {
        // Pure-literal short-circuit, BEFORE any NFA setup (visited alloc, bulk-loop
        // table, prescan): the whole pattern IS `literal_prefix`, so the leftmost
        // memmem/strcasestr occurrence is exactly the full match. num_slots == 2 (no
        // captures) ⇒ [start, start+len] is the complete result. Anchors/notbol/noteol
        // can't apply (an all-literal AST has no `^`/`$`). This turns the ~6x-glibc
        // literal-regexec into a single SIMD substring search.
        let min = self.min_start;
        if min > self.input.len() {
            return None;
        }
        if self.literal_is_whole
            && let Some(lit) = self.literal_prefix
        {
            return find_literal(&self.input[min..], lit, self.literal_icase).map(|rel| {
                let off = min + rel;
                let mut slots = vec![-1i32; self.num_slots];
                slots[0] = off as i32;
                slots[1] = (off + lit.len()) as i32;
                slots
            });
        }
        // Anchored-literal short-circuit: `^literal` (no REG_NEWLINE) matches ONLY at
        // position 0, and only if position 0 is a line start (not REG_NOTBOL). Without
        // newline mode `^` matches nowhere else, so it's a single prefix compare there.
        if let Some(lit) = self.anchored_literal {
            let notbol = self.eflags & REG_NOTBOL != 0;
            // Only position 0 is a line start here; a later search start is not.
            if !notbol && min == 0 && self.input.len() >= lit.len() {
                let head = &self.input[..lit.len()];
                let hit = if self.literal_icase {
                    head.eq_ignore_ascii_case(lit)
                } else {
                    head == lit
                };
                if hit {
                    let mut slots = vec![-1i32; self.num_slots];
                    slots[0] = 0;
                    slots[1] = lit.len() as i32;
                    return Some(slots);
                }
            }
            return None;
        }
        // `prefix.*suffix` short-circuit (no REG_NEWLINE): POSIX leftmost-longest is the
        // FIRST prefix occurrence, then the greedy `.*` extends to the LAST suffix at/after
        // the prefix end — two SIMD searches, no NFA. (`.` spans anything incl `\n` here
        // since this path is only taken without REG_NEWLINE.)
        if let Some((prefix, suffix)) = self.dotstar_lits {
            // Start: first prefix occurrence (empty prefix ⇒ 0 — `.*` matches from 0).
            let start = if prefix.is_empty() {
                min
            } else {
                min + find_literal(&self.input[min..], prefix, self.literal_icase)?
            };
            let after = start + prefix.len();
            // End: the greedy `.*` extends to the LAST suffix at/after `after` (empty
            // suffix ⇒ input end).
            let end = if suffix.is_empty() {
                self.input.len()
            } else {
                let region = &self.input[after..];
                let last_rel = if suffix.len() == 1 {
                    let sb = suffix[0];
                    if self.literal_icase {
                        let lo = sb.to_ascii_lowercase();
                        region.iter().rposition(|&b| b.to_ascii_lowercase() == lo)
                    } else {
                        region.iter().rposition(|&b| b == sb)
                    }
                } else if region.len() >= suffix.len() {
                    (0..=region.len() - suffix.len()).rev().find(|&k| {
                        let w = &region[k..k + suffix.len()];
                        if self.literal_icase {
                            w.eq_ignore_ascii_case(suffix)
                        } else {
                            w == suffix
                        }
                    })
                } else {
                    None
                };
                after + last_rel? + suffix.len()
            };
            // A UTF-8 `.` skips invalid bytes: the closed form holds only when
            // the bytes `.*` spans are valid UTF-8; otherwise the NFA decides.
            if !self.utf8 || core::str::from_utf8(&self.input[after..end - suffix.len()]).is_ok() {
                let mut slots = vec![-1i32; self.num_slots];
                slots[0] = start as i32;
                slots[1] = end as i32;
                return Some(slots);
            }
        }
        let notbol = self.eflags & REG_NOTBOL != 0;
        let noteol = self.eflags & REG_NOTEOL != 0;
        let input_len = self.input.len();

        // Closure-dedup scratch shared across every run_from in this execute:
        // `visited[pc] == cur_generation` means "already added in the set being built".
        // `generation` is monotonic (never reset) so a fresh per-build value never
        // collides with a stale stamp — letting us reuse one allocation (none at
        // all for small NFAs, whose stamps live on the stack).
        let mut visited_inline = [0u64; VISITED_INLINE];
        let mut visited_heap = Vec::new();
        let visited: &mut [u64] = if self.nfa.len() <= VISITED_INLINE {
            &mut visited_inline[..self.nfa.len()]
        } else {
            visited_heap.resize(self.nfa.len(), 0u64);
            &mut visited_heap
        };
        let mut generation = 0u64;

        // For large inputs, a single forward membership pass rules out a match
        // in O(n*m) instead of re-simulating from every start (O(n^2)) when
        // nothing matches — the worst case for `.`/`*`-leading patterns no
        // prefilter can prune. On a match it early-exits and we fall through to
        // the exact leftmost-longest search below. Sound: any_match reuses
        // add_thread, so it has no false negatives (never skips a real match).
        // Skip this O(n*m) forward pass whenever a cheaper path will determine the
        // result: a `literal_prefix` (SIMD memmem/strcasestr jump straight to
        // occurrences), or a first-byte `prefilter` on a SMALL nfa (the per-start
        // `run_from` below fails within a few bytes, so no O(n^2) blow-up). Running
        // the prescan first paid the full per-position thread-seeding cost
        // (~34 ns/byte → ~140 µs/4 KiB) before ever reaching those fast paths — the
        // pathological cost on `needle[0-9]+`-style absent searches. It is still
        // run for no-prefilter patterns and CLOSURE-HEAVY nfas (e.g. `a?…a?b` on
        // all-'a'), where per-start re-simulation would be O(n^2*m).
        const PRESCAN_MIN_LEN: usize = 256;
        const PRESCAN_SMALL_NFA: usize = 64;
        let cheaper_path = self.literal_prefix.is_some()
            || (self.prefilter.is_some() && self.nfa.len() < PRESCAN_SMALL_NFA);
        // `any_match` sweeps from offset 0; from a later start it would rescan the
        // prefix on every call (quadratic across a re_search restart loop).
        if !cheaper_path
            && min == 0
            && input_len > PRESCAN_MIN_LEN
            && !self.any_match(notbol, noteol, visited, &mut generation)
        {
            return None;
        }

        // The `class+`/`class*` bulk-consume table is a pure function of the NFA:
        // compiled patterns carry it (built once at regcomp); otherwise build it
        // once per search and lend it to every leftmost_start / run_from below.
        let owned_bulk_table;
        let bulk_table: &[Option<[u64; 4]>] = match self.bulk_table {
            Some(table) => table,
            None => {
                owned_bulk_table = self.build_bulk_loop_table();
                &owned_bulk_table
            }
        };

        // Literal-prefix fast path: a match can only begin where the leading
        // literal occurs, so jump straight to each occurrence with SIMD memmem
        // instead of probing every start. Leftmost preserved (memmem scans L->R).
        if let Some(lit) = self.literal_prefix {
            // The mandatory byte-Match right after the prefix, if any: peek it to
            // skip `run_from` at occurrences where the full match obviously can't
            // begin (the prefix recurs but the next byte fails) — the dominant cost
            // of literal-prefix-loop patterns like `error[0-9]` over prose.
            let peek_pc = self.post_prefix_peek_pc(lit.len());
            let mut from = min;
            while from + lit.len() <= input_len {
                let off = find_literal(&self.input[from..], lit, self.literal_icase)?;
                let start = from + off;
                if let Some(ppc) = peek_pc {
                    let next = start + lit.len();
                    let can_continue = next < input_len
                        && matches!(&self.nfa[ppc], NfaInstr::Match(mk)
                            if self.matches_byte(mk, self.input[next]));
                    if !can_continue {
                        from = start + 1;
                        continue;
                    }
                }
                let slots = SlotBuf::starting(self.num_slots, start);
                if let Some(matched_slots) = self.run_from(
                    start,
                    &slots,
                    VmAnchors { notbol, noteol },
                    visited,
                    &mut generation,
                    bulk_table,
                ) {
                    return Some(matched_slots);
                }
                from = start + 1;
            }
            return None;
        }

        // Find the leftmost matching START in one merged unanchored sweep
        // (O(n·m)) instead of probing every start with `run_from` (O(n²·m) when
        // no prefilter prunes and the match is late — a regex-DoS vector). The
        // exact captures still come from a single `run_from` at that start, so
        // the result is identical to the per-start loop below; a debug build
        // asserts that isomorphism on every input (so the differential fuzz
        // proves it across 2320 patterns vs glibc).
        let s_star = self.leftmost_start(notbol, noteol, bulk_table);

        #[cfg(debug_assertions)]
        {
            let mut probe = None;
            for start in min..=input_len {
                if self.prefilter_skips(start) {
                    continue;
                }
                let mut slots = vec![-1i32; self.num_slots];
                slots[0] = start as i32;
                if self
                    .run_from(
                        start,
                        &slots,
                        VmAnchors { notbol, noteol },
                        visited,
                        &mut generation,
                        bulk_table,
                    )
                    .is_some()
                {
                    probe = Some(start);
                    break;
                }
            }
            debug_assert_eq!(
                s_star, probe,
                "leftmost_start disagrees with the per-start run_from probe"
            );
        }

        let start = s_star?;
        let slots = SlotBuf::starting(self.num_slots, start); // group 0 start
        self.run_from(
            start,
            &slots,
            VmAnchors { notbol, noteol },
            visited,
            &mut generation,
            bulk_table,
        )
    }

    /// Membership-only single forward pass: does ANY match exist? Seeds a
    /// start-thread at every position (so a match may begin anywhere) and
    /// accepts on the first reachable `Accept`. Reuses `add_thread`, so its
    /// epsilon-closure and anchor handling are byte-identical to the real
    /// search — guaranteeing no false negatives (it never reports "no match"
    /// when one exists). Slots are irrelevant here, so a dummy is carried.
    /// True when the NFA has no position-dependent zero-width assertion (no
    /// anchor or word-boundary). For such patterns the epsilon-closure and the
    /// byte transitions depend only on the input byte, so a deterministic
    /// closure-set automaton (lazy DFA) over the membership simulation is exact.
    fn is_pos_independent(&self) -> bool {
        !self.nfa.iter().any(|i| {
            matches!(
                i,
                NfaInstr::Match(
                    MatchKind::AnchorStart { .. }
                        | MatchKind::AnchorEnd { .. }
                        | MatchKind::WordBoundary { .. }
                        | MatchKind::WordStart
                        | MatchKind::WordEnd
                        | MatchKind::BufferStart
                        | MatchKind::BufferEnd
                )
            )
        })
    }

    /// True when every consuming instruction decides on the current byte alone.
    /// `MbChar` decodes the bytes after it, so a DFA keyed on single bytes
    /// cannot represent it.
    fn is_byte_local(&self) -> bool {
        !self
            .nfa
            .iter()
            .any(|i| matches!(i, NfaInstr::Match(MatchKind::MbChar(_))))
    }

    /// Epsilon-closure frontier of `entries`: the consuming-`Match` and `Accept`
    /// PCs reachable through Split/Jump/Save, sorted+deduped so the set can key a
    /// DFA state. Reuses `add_thread` in membership mode (empty slots, so every
    /// closure clone is allocation-free and `Save` is a no-op).
    fn dfa_frontier(
        &self,
        entries: &[usize],
        scratch: &mut Vec<Thread>,
        visited: &mut [u64],
        generation: &mut u64,
    ) -> Vec<usize> {
        *generation += 1;
        let mut closure = ClosureState {
            visited,
            generation: *generation,
            pending: EpsilonStack::new(),
        };
        let anchors = VmAnchors {
            notbol: false,
            noteol: false,
        };
        scratch.clear();
        for &pc in entries {
            self.add_thread(
                scratch,
                Thread {
                    pc,
                    slots: SlotBuf::from_slice(&[]),
                },
                0,
                anchors,
                &mut closure,
            );
        }
        let mut pcs: Vec<usize> = scratch.iter().map(|t| t.pc).collect();
        pcs.sort_unstable();
        pcs.dedup();
        pcs
    }

    /// Intern a frontier PC-set into a DFA state id, recording whether it
    /// accepts (contains an `Accept` PC).
    fn dfa_intern(
        &self,
        pcs: Vec<usize>,
        interner: &mut std::collections::HashMap<Box<[usize]>, u32>,
        state_pcs: &mut Vec<Box<[usize]>>,
        state_accepts: &mut Vec<bool>,
    ) -> u32 {
        let key: Box<[usize]> = pcs.into_boxed_slice();
        if let Some(&id) = interner.get(&key) {
            return id;
        }
        let id = state_pcs.len() as u32;
        let accepts = key
            .iter()
            .any(|&pc| matches!(self.nfa[pc], NfaInstr::Accept));
        state_pcs.push(key.clone());
        state_accepts.push(accepts);
        interner.insert(key, id);
        id
    }

    /// Build a complete immutable membership DFA once at `regcomp` time for the
    /// bounded closure-heavy lane. States are canonical epsilon-closure PC sets;
    /// every byte transition re-seeds PC 0, exactly matching the unanchored lazy
    /// DFA below. Any state/work/frontier budget exhaustion returns `None`, so
    /// regex compilation still succeeds and execution uses the existing engine.
    fn precompute_membership_dfa(&self) -> Option<MembershipDfa> {
        const MIN_NFA_INSTRS: usize = 16;
        const MAX_NFA_INSTRS: usize = 256;
        const MAX_STATES: usize = 4096;
        const MAX_FRONTIER_PCS: usize = 65_536;
        const MAX_PC_INSPECTIONS: usize = 1_000_000;

        if !(MIN_NFA_INSTRS..=MAX_NFA_INSTRS).contains(&self.nfa.len())
            || !self.is_pos_independent()
            || !self.is_byte_local()
        {
            return None;
        }

        let mut scratch: Vec<Thread> = Vec::new();
        let mut visited = vec![0u64; self.nfa.len()];
        let mut generation = 0u64;
        let mut interner: std::collections::HashMap<Box<[usize]>, u32> =
            std::collections::HashMap::new();
        let mut state_pcs: Vec<Box<[usize]>> = Vec::new();
        let mut accepting: Vec<bool> = Vec::new();
        let mut transitions: Vec<u16> = Vec::new();

        let start = self.dfa_frontier(&[0], &mut scratch, &mut visited, &mut generation);
        let start_id = self.dfa_intern(start, &mut interner, &mut state_pcs, &mut accepting);
        debug_assert_eq!(start_id, 0);

        let mut frontier_pcs = state_pcs[0].len();
        let mut pc_inspections = 0usize;
        let mut entries: Vec<usize> = Vec::new();
        let mut state = 0usize;
        while state < state_pcs.len() {
            if state_pcs.len() > MAX_STATES {
                return None;
            }
            let pcs = state_pcs[state].clone();
            let row = state * 256;
            transitions.resize(row + 256, 0);

            for byte in u8::MIN..=u8::MAX {
                // `dfa_frontier` can visit every NFA instruction while walking
                // epsilon edges. Charge that conservative upper bound as well
                // as the consuming frontier scan so the advertised work budget
                // bounds the dominant closure work, not just its cheap prelude.
                let transition_work = pcs.len().checked_add(self.nfa.len())?;
                pc_inspections = pc_inspections.checked_add(transition_work)?;
                if pc_inspections > MAX_PC_INSPECTIONS {
                    return None;
                }

                entries.clear();
                entries.push(0);
                for &pc in pcs.iter() {
                    if let NfaInstr::Match(mk) = &self.nfa[pc]
                        && self.matches_byte(mk, byte)
                    {
                        entries.push(pc + 1);
                    }
                }

                let frontier =
                    self.dfa_frontier(&entries, &mut scratch, &mut visited, &mut generation);
                let old_len = state_pcs.len();
                let next = self.dfa_intern(frontier, &mut interner, &mut state_pcs, &mut accepting);
                if state_pcs.len() != old_len {
                    frontier_pcs = frontier_pcs.checked_add(state_pcs.last()?.len())?;
                    if state_pcs.len() > MAX_STATES || frontier_pcs > MAX_FRONTIER_PCS {
                        return None;
                    }
                }
                transitions[row + usize::from(byte)] = u16::try_from(next).ok()?;
            }
            state += 1;
        }

        Some(MembershipDfa {
            transitions: transitions.into_boxed_slice(),
            accepting: accepting.into_boxed_slice(),
        })
    }

    /// Lazy-DFA membership scan for position-independent patterns: does the
    /// pattern match starting at ANY position? Interns epsilon-closure frontier
    /// sets as DFA states and memoizes `(state, byte) -> state` transitions,
    /// turning the prescan's per-position O(m) closure re-walk into amortized
    /// O(1) lookups — O(n) overall once the DFA warms up, vs the NFA
    /// simulation's O(n*m) on closure-heavy patterns. Every transition re-seeds
    /// the start PC so the scan stays unanchored (matching `any_match_nfa`'s
    /// per-position start re-seed). Returns `None` on state-cap overflow
    /// (pathological state explosion) so the caller falls back to the NFA.
    fn any_match_dfa(&self, visited: &mut [u64], generation: &mut u64) -> Option<bool> {
        const MAX_STATES: usize = 4096;
        let mut scratch: Vec<Thread> = Vec::new();
        let mut interner: std::collections::HashMap<Box<[usize]>, u32> =
            std::collections::HashMap::new();
        let mut state_pcs: Vec<Box<[usize]>> = Vec::new();
        let mut state_accepts: Vec<bool> = Vec::new();
        // Flat transition table: `trans[state*256 + b]` = next state, `u32::MAX` =
        // uncomputed. An array index (~2 ns) per byte instead of a `HashMap<(u32,u8)>`
        // hash+probe (~18 ns) — the per-byte cost that dominated long no-prefilter
        // runs (e.g. `[^"]*"` was ~18 ns/byte = 74 µs/4 KiB). One row per interned
        // state (≤ MAX_STATES), grown lazily as states are added.
        let mut trans: Vec<u32> = Vec::new();

        let start = self.dfa_frontier(&[0], &mut scratch, visited, generation);
        let mut state = self.dfa_intern(start, &mut interner, &mut state_pcs, &mut state_accepts);
        trans.resize(state_pcs.len() * 256, u32::MAX);

        let input_len = self.input.len();
        let mut sp = 0usize;
        loop {
            if state_accepts[state as usize] {
                return Some(true);
            }
            if sp >= input_len {
                return Some(false);
            }
            let b = self.input[sp];
            let idx = state as usize * 256 + b as usize;
            state = if trans[idx] != u32::MAX {
                trans[idx]
            } else {
                let mut entries: Vec<usize> =
                    Vec::with_capacity(state_pcs[state as usize].len() + 1);
                entries.push(0); // unanchored: re-seed the start PC every step
                for &pc in state_pcs[state as usize].iter() {
                    if let NfaInstr::Match(mk) = &self.nfa[pc]
                        && self.matches_byte(mk, b)
                    {
                        entries.push(pc + 1);
                    }
                }
                let frontier = self.dfa_frontier(&entries, &mut scratch, visited, generation);
                let nid =
                    self.dfa_intern(frontier, &mut interner, &mut state_pcs, &mut state_accepts);
                if state_pcs.len() > MAX_STATES {
                    return None; // state explosion → fall back to NFA simulation
                }
                // `dfa_intern` may have added a state — grow the table to match.
                if trans.len() < state_pcs.len() * 256 {
                    trans.resize(state_pcs.len() * 256, u32::MAX);
                }
                trans[idx] = nid; // `idx` is the old state's row, still valid
                nid
            };
            sp += 1;
        }
    }

    /// Membership prescan: does the pattern match at ANY position? Dispatches to
    /// the lazy DFA for position-independent patterns (the closure-heavy case
    /// the prescan exists for), falling back to the bounded NFA simulation for
    /// anchored/word-boundary patterns or on DFA state-cap overflow.
    fn any_match(
        &self,
        notbol: bool,
        noteol: bool,
        visited: &mut [u64],
        generation: &mut u64,
    ) -> bool {
        if self.is_pos_independent()
            && self.is_byte_local()
            && let Some(result) = self.any_match_dfa(visited, generation)
        {
            return result;
        }
        // DFA hit the state cap; fall back to the bounded NFA simulation.
        self.any_match_nfa(notbol, noteol, visited, generation)
    }

    fn any_match_nfa(
        &self,
        notbol: bool,
        noteol: bool,
        visited: &mut [u64],
        generation: &mut u64,
    ) -> bool {
        let input_len = self.input.len();
        // Membership-only: captures are never read here, so carry an EMPTY slots
        // vec. Every `slots.clone()` in the epsilon closure below is then a
        // zero-allocation clone of an empty Vec, and `Save` is bounds-guarded to a
        // no-op — turning the prior O(n*m) per-thread heap-clone storm (the
        // closure-heavy `a?…a?b` worst case) into pure pointer chasing.
        let dummy = SlotBuf::from_slice(&[]);
        let mut current: Vec<Thread> = Vec::new();
        let mut next: Vec<Thread> = Vec::new();
        let anchors = VmAnchors { notbol, noteol };
        let mut closure = ClosureState {
            visited,
            generation: 0,
            pending: EpsilonStack::new(),
        };

        // Seed the start-thread at position 0 (its own closure generation).
        *generation += 1;
        closure.generation = *generation;
        self.add_thread(
            &mut current,
            Thread {
                pc: 0,
                slots: dummy.clone(),
            },
            0,
            anchors,
            &mut closure,
        );

        // When the NFA has NO position-dependent epsilon assertion (no anchor /
        // word-boundary anywhere), the closure from pc=0 reaches the SAME Match
        // set at every start position. Capture it once and replay it below instead
        // of re-walking the whole closure at each of the n positions — the
        // closure-heavy `a?…a?b` prescan worst case becomes a flat PC copy.
        let pos_independent = !self.nfa.iter().any(|i| {
            matches!(
                i,
                NfaInstr::Match(
                    MatchKind::AnchorStart { .. }
                        | MatchKind::AnchorEnd { .. }
                        | MatchKind::WordBoundary { .. }
                        | MatchKind::WordStart
                        | MatchKind::WordEnd
                        | MatchKind::BufferStart
                        | MatchKind::BufferEnd
                )
            )
        });
        let start_pcs: Vec<usize> = if pos_independent {
            current.iter().map(|t| t.pc).collect()
        } else {
            Vec::new()
        };

        let mut sp = 0;
        loop {
            *generation += 1;
            closure.generation = *generation;
            for t in current.drain(..) {
                if t.pc >= self.nfa.len() {
                    continue;
                }
                match &self.nfa[t.pc] {
                    NfaInstr::Accept => return true,
                    NfaInstr::Match(mk) => {
                        if let Some(target) = self.step_target(t.pc, mk, sp) {
                            self.add_thread(
                                &mut next,
                                Thread {
                                    pc: target,
                                    slots: t.slots,
                                },
                                sp + 1,
                                anchors,
                                &mut closure,
                            );
                        }
                    }
                    _ => {}
                }
            }
            if sp >= input_len {
                return false;
            }
            sp += 1;
            // Seed a fresh start-thread at the new position. For position-
            // independent patterns, replay the cached start closure (gen-stamped
            // for dedup against carried threads) instead of re-walking it; the
            // membership pass ignores thread order, so this is exact.
            if pos_independent {
                for &pc in &start_pcs {
                    if closure.visited[pc] != closure.generation {
                        closure.visited[pc] = closure.generation;
                        next.push(Thread {
                            pc,
                            slots: dummy.clone(),
                        });
                    }
                }
            } else {
                self.add_thread(
                    &mut next,
                    Thread {
                        pc: 0,
                        slots: dummy.clone(),
                    },
                    sp,
                    anchors,
                    &mut closure,
                );
            }
            core::mem::swap(&mut current, &mut next);
            next.clear();
        }
    }

    /// Epsilon-closure for the leftmost-start finder. Deferred Split branches
    /// are visited in depth-first priority order, as in `add_thread`, while
    /// carrying only the match's start position. Captures are recovered by
    /// `run_from` at the chosen start.
    ///
    /// Mark PCs when visited, not when scheduled: a higher-priority branch may
    /// reach a deferred PC first. The first (smallest) start reaching a PC wins.
    #[allow(clippy::too_many_arguments)]
    fn lm_closure(
        &self,
        mut pc: usize,
        start: usize,
        sp: usize,
        notbol: bool,
        noteol: bool,
        list: &mut Vec<(usize, usize)>,
        visited: &mut [u64],
        cur_gen: u64,
        pending: &mut EpsilonStack<usize>,
    ) {
        debug_assert!(pending.is_empty());
        let anchors = VmAnchors { notbol, noteol };
        loop {
            if pc < self.nfa.len() && visited[pc] != cur_gen {
                visited[pc] = cur_gen;
                match &self.nfa[pc] {
                    NfaInstr::Split(a, b) => {
                        pending.push(*b);
                        pc = *a;
                        continue;
                    }
                    NfaInstr::Jump(target) => {
                        pc = *target;
                        continue;
                    }
                    NfaInstr::Save(_) | NfaInstr::RepeatExitGuard { .. } => {
                        // Membership/leftmost-start has no captures. The
                        // empty-iteration guard only affects submatch recording.
                        pc += 1;
                        continue;
                    }
                    NfaInstr::Match(kind) => match self.zero_width_result(kind, sp, anchors) {
                        Some(true) => {
                            pc += 1;
                            continue;
                        }
                        Some(false) => {}
                        None => list.push((pc, start)),
                    },
                    NfaInstr::Accept => list.push((pc, start)),
                }
            }
            let Some(next) = pending.pop() else {
                return;
            };
            pc = next;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn lm_push_cached_closure(
        &self,
        pc: usize,
        start: usize,
        sp: usize,
        notbol: bool,
        noteol: bool,
        list: &mut Vec<(usize, usize)>,
        visited: &mut [u64],
        cur_gen: u64,
        use_cache: bool,
        cache: &mut [Option<Box<[usize]>>],
        cache_visited: &mut [u64],
        cache_gen: &mut u64,
        cache_scratch: &mut Vec<(usize, usize)>,
        pending: &mut EpsilonStack<usize>,
    ) {
        if let Some(table) = self.closure_table {
            if pc >= self.nfa.len() {
                return;
            }
            for &closed_pc in table.closure(pc) {
                let closed_pc = closed_pc as usize;
                if visited[closed_pc] != cur_gen {
                    visited[closed_pc] = cur_gen;
                    list.push((closed_pc, start));
                }
            }
            return;
        }
        if !use_cache {
            self.lm_closure(
                pc, start, sp, notbol, noteol, list, visited, cur_gen, pending,
            );
            return;
        }
        if pc >= cache.len() {
            return;
        }
        if cache[pc].is_none() {
            *cache_gen = cache_gen.wrapping_add(1);
            if *cache_gen == 0 {
                cache_visited.fill(0);
                *cache_gen = 1;
            }
            cache_scratch.clear();
            // Position-independent NFAs have no anchors or word assertions, so
            // the closure PCs depend only on the source PC, not on input offset.
            self.lm_closure(
                pc,
                0,
                0,
                false,
                false,
                cache_scratch,
                cache_visited,
                *cache_gen,
                pending,
            );
            cache[pc] = Some(
                cache_scratch
                    .iter()
                    .map(|&(closed_pc, _)| closed_pc)
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            );
        }
        if let Some(pcs) = &cache[pc] {
            for &closed_pc in pcs.iter() {
                if visited[closed_pc] != cur_gen {
                    visited[closed_pc] = cur_gen;
                    list.push((closed_pc, start));
                }
            }
        }
    }

    /// Find the leftmost START position at which the pattern matches, in a
    /// SINGLE unanchored NFA sweep that merges all start positions (deduped),
    /// instead of the per-start `run_from` probe loop. This is the leftmost
    /// match-start that `execute`'s `for start in 0..=len` loop would return —
    /// proven by an isomorphism `debug_assert` there — but in O(n·m) worst case
    /// rather than O(n²·m): every (pc, position) state is processed once across
    /// all starts. Threads carry their start; on `Accept` the smallest start
    /// wins. Pruning threads whose start exceeds the best, and returning as soon
    /// as no live thread can start earlier, keeps early/short matches O(match).
    fn leftmost_start(
        &self,
        notbol: bool,
        noteol: bool,
        bulk_table: &[Option<[u64; 4]>],
    ) -> Option<usize> {
        let input_len = self.input.len();
        let mut visited_inline = [0u64; VISITED_INLINE];
        let mut visited_heap = Vec::new();
        let visited: &mut [u64] = if self.nfa.len() <= VISITED_INLINE {
            &mut visited_inline[..self.nfa.len()]
        } else {
            visited_heap.resize(self.nfa.len(), 0u64);
            &mut visited_heap
        };
        let mut cur_gen = 0u64;
        // Each PC enters a set at most once (`visited` dedup): one allocation
        // per list instead of repeated growth.
        let mut current: Vec<(usize, usize)> = Vec::with_capacity(self.nfa.len());
        let mut next: Vec<(usize, usize)> = Vec::with_capacity(self.nfa.len());
        let mut best: Option<usize> = None;
        // A precomputed closure table (see `lm_push_cached_closure`) supersedes
        // the lazy per-search cache.
        let use_closure_cache = self.closure_table.is_none() && self.is_pos_independent();
        let mut closure_cache: Vec<Option<Box<[usize]>>> = if use_closure_cache {
            vec![None; self.nfa.len()]
        } else {
            Vec::new()
        };
        let mut cache_visited = if use_closure_cache {
            vec![0u64; self.nfa.len()]
        } else {
            Vec::new()
        };
        let mut cache_gen = 0u64;
        let mut cache_scratch: Vec<(usize, usize)> = Vec::new();
        let mut pending = EpsilonStack::new();

        cur_gen += 1;
        // A start whose first byte is not in the prefilter's first-byte set can
        // never begin a match (the prefilter implies a non-nullable, determinate-
        // first-byte pattern), so skip seeding it — exactly the soundness the
        // `#[cfg(debug_assertions)]` probe in `execute` checks via `prefilter_skips`.
        // The first seed sits at `min_start` (0 unless searching from an offset);
        // every later seed is at a later position.
        let min = self.min_start;
        if !self.prefilter_skips(min) {
            self.lm_push_cached_closure(
                0,
                min,
                min,
                notbol,
                noteol,
                &mut current,
                visited,
                cur_gen,
                use_closure_cache,
                &mut closure_cache,
                &mut cache_visited,
                &mut cache_gen,
                &mut cache_scratch,
                &mut pending,
            );
        }

        // Lazily-cached "is the prefilter one contiguous range?" — computed on the
        // first empty-region jump (so prefilter-less / no-jump searches pay nothing).
        let mut prefilter_range: Option<Option<(u8, u8)>> = None;
        let mut sp = min;
        loop {
            cur_gen += 1;
            for &(pc, start) in current.iter() {
                // A thread that starts at or after the best-known start cannot
                // lower it (and `> best` could never win leftmost), so skip it.
                if best.is_some_and(|b| start >= b) {
                    continue;
                }
                match &self.nfa[pc] {
                    NfaInstr::Accept => {
                        best = Some(best.map_or(start, |b| b.min(start)));
                    }
                    NfaInstr::Match(mk) => {
                        if let Some(target) = self.step_target(pc, mk, sp) {
                            self.lm_push_cached_closure(
                                target,
                                start,
                                sp + 1,
                                notbol,
                                noteol,
                                &mut next,
                                visited,
                                cur_gen,
                                use_closure_cache,
                                &mut closure_cache,
                                &mut cache_visited,
                                &mut cache_gen,
                                &mut cache_scratch,
                                &mut pending,
                            );
                        }
                    }
                    _ => {}
                }
            }
            if sp >= input_len {
                return best;
            }
            sp += 1;
            // Seed a fresh start at the new position only if it could still beat
            // the best-known start (a later start can never be more leftmost) AND
            // its first byte can actually begin a match (prefilter prune — skips
            // the wasted epsilon-closure on every non-first-byte position, the
            // O(n) win on determinate-first-byte patterns over large inputs).
            if best.is_none_or(|b| sp < b) && !self.prefilter_skips(sp) {
                self.lm_push_cached_closure(
                    0,
                    sp,
                    sp,
                    notbol,
                    noteol,
                    &mut next,
                    visited,
                    cur_gen,
                    use_closure_cache,
                    &mut closure_cache,
                    &mut cache_visited,
                    &mut cache_gen,
                    &mut cache_scratch,
                    &mut pending,
                );
            }
            core::mem::swap(&mut current, &mut next);
            next.clear();
            // Fast-forward over dead regions: with no thread live and no match yet,
            // the next match can only BEGIN at the next prefilter byte, so scan
            // straight to it instead of stepping one empty position per iteration
            // (each otherwise pays the sweep's Vec-swap + seed machinery — the O(n)
            // residual that left determinate-first-byte search ~4x off glibc even
            // after the seed-prune). Sound: `current` is empty so nothing needs to
            // consume the skipped bytes, and a non-prefilter byte can never seed a
            // match — exactly the `prefilter_skips` predicate the debug probe checks.
            if best.is_none()
                && current.is_empty()
                && let Some(fb) = self.prefilter
            {
                let range = *prefilter_range.get_or_insert_with(|| fb.as_range());
                let found = self.input.get(sp + 1..).and_then(|rest| match range {
                    // Contiguous range → auto-vectorizing `(b - lo) <= hi-lo` scan.
                    Some((lo, hi)) => {
                        let span = hi - lo;
                        rest.iter().position(|&b| b.wrapping_sub(lo) <= span)
                    }
                    None => rest.iter().position(|&b| fb.contains(b)),
                });
                match found {
                    // `off` is measured from sp+1; the next iteration's `sp += 1`
                    // then lands the seed exactly on that prefilter byte.
                    Some(off) => sp += off,
                    // No further prefilter byte (or no byte left): no match can
                    // begin — and `best` is None here, so the result is None.
                    None => return best,
                }
            }
            // Fast-forward over a CLASS RUN: when the live set is exactly a
            // bulk-safe `class+` loop body plus its first-byte-disjoint exit (one
            // start, no match yet), every byte in the class keeps that 2-state set
            // invariant — the loop re-loops, the exit cannot fire — so scan straight
            // to the first non-class byte instead of re-deriving the closure at each
            // position. Sound: the set is a fixed point over the run, and a later
            // start inside the run can only be less-leftmost than the live one, so
            // the seeds skipped here never win. Generalizes the empty-region jump
            // above from "no live thread" to "one looping disjoint class".
            if best.is_none()
                && sp < input_len
                && let Some(class) = self.bulk_loop_class_lm(bulk_table, &current)
                && class_set_contains(&class, self.input[sp])
            {
                let e = self.input[sp..]
                    .iter()
                    .position(|&b| !class_set_contains(&class, b))
                    .map_or(input_len, |o| sp + o);
                sp = e;
            }
            // `best` is final once no live thread can start earlier AND no later
            // seed could either (reseeding stops once `sp >= best`). Until then
            // the sweep must continue even when `current` is momentarily empty:
            // a fresh start seeded at a later position may still match (e.g.
            // `^world` only becomes viable just after the newline).
            if let Some(b) = best
                && sp >= b
                && !current.iter().any(|&(_, s)| s < b)
            {
                return Some(b);
            }
        }
    }

    /// Core bulk-safe test over a live PikeVm thread set (by PC): the set is a fixed
    /// point under a class run iff EXACTLY ONE thread is a `class+`/`class*` loop body
    /// (per `table`) and EVERY other thread is a `Match` whose accepted bytes are
    /// DISJOINT from that class (so no other thread fires, and none is `Accept`, while
    /// the run continues). Returns the loop class. Covers single- and multi-exit
    /// follows (`[0-9]+END`, `[0-9]+(END|STOP)`, `\w+[ \t;]`, `[^"]*"`).
    fn bulk_class_core(
        &self,
        table: &[Option<[u64; 4]>],
        pcs: impl Iterator<Item = usize> + Clone,
    ) -> Option<[u64; 4]> {
        let mut class: Option<[u64; 4]> = None;
        for pc in pcs.clone() {
            if let Some(c) = table[pc] {
                if class.is_some() {
                    return None; // more than one looping class — bail conservatively
                }
                class = Some(c);
            }
        }
        let class = class?;
        for pc in pcs {
            if table[pc].is_some() {
                continue; // the loop body itself
            }
            // Every non-loop thread must be a determinate Match disjoint from the
            // class (`None` rules out Accept / AnyChar / anchors — can't bulk past).
            match self.match_byte_set(pc) {
                Some(s) if sets_disjoint(&class, &s) => {}
                _ => return None,
            }
        }
        Some(class)
    }

    /// `leftmost_start` wrapper: bulk-safe only when every live thread shares one
    /// start (a single match attempt), else a skipped position could host a
    /// different, more-leftmost start.
    fn bulk_loop_class_lm(
        &self,
        table: &[Option<[u64; 4]>],
        current: &[(usize, usize)],
    ) -> Option<[u64; 4]> {
        if current.len() < 2 {
            return None;
        }
        let s0 = current[0].1;
        if current.iter().any(|&(_, s)| s != s0) {
            return None;
        }
        self.bulk_class_core(table, current.iter().map(|&(pc, _)| pc))
    }

    /// `run_from` wrapper: single start, so no shared-start guard is needed.
    fn bulk_loop_class_rf(
        &self,
        table: &[Option<[u64; 4]>],
        current: &[Thread],
    ) -> Option<[u64; 4]> {
        if current.len() < 2 {
            return None;
        }
        self.bulk_class_core(table, current.iter().map(|t| t.pc))
    }

    /// Precompute, once per search, the loop-body class of every PC that begins a
    /// `class+`/`class*` iteration: `nfa[pc]` is `Match(CharClass)` and its successor
    /// `Split` has a branch that epsilon-reaches back to `pc` (the `+`/`*` emit
    /// routes the loop-back through `Split`/`Save`/`RepeatExitGuard`/`Jump`, so the
    /// back-edge is indirect — a direct `Split(..pc..)` test misses it). `None`
    /// elsewhere. O(nfa²) once; the runtime bulk-scan is then a table lookup.
    fn build_bulk_loop_table(&self) -> Vec<Option<[u64; 4]>> {
        let n = self.nfa.len();
        let mut table = vec![None; n];
        let mut visited = vec![false; n];
        for pc in 0..n {
            let NfaInstr::Match(MatchKind::CharClass { set }) = &self.nfa[pc] else {
                continue;
            };
            // `pc` is a `class+`/`class*` loop body iff, after consuming a class byte
            // and stepping to `pc+1`, an epsilon path leads back to `pc` (to consume
            // again). This is structure-agnostic: `+` routes the back-edge through a
            // post-`Split`, `*` through a `Jump` to a leading `Split`, etc.
            //
            // And the back-edge must be Save-free: the bulk skip in `run_from` keeps
            // the loop body's slots as they were at the run's first byte, so a group
            // nested inside the repetition (`(([a-z])+) `) would keep its first
            // iteration's start where POSIX wants the last one's ([1,5] reported
            // for glibc's [4,5] on "jumps ").
            visited.iter_mut().for_each(|v| *v = false);
            if self.epsilon_reaches(pc + 1, pc, &mut visited)
                && !self.epsilon_reaches_through_save(pc + 1, pc)
            {
                table[pc] = Some(*set);
            }
        }
        table
    }

    /// True iff `from` reaches `target` over epsilon (`Split`/`Jump`/`Save`/
    /// `RepeatExitGuard`) edges without consuming input. `visited` is reusable
    /// scratch (cleared by the caller); `Match`/`Accept` indices are leaves.
    /// True iff some epsilon path from `from` to `target` passes through a `Save`.
    fn epsilon_reaches_through_save(&self, from: usize, target: usize) -> bool {
        let n = self.nfa.len();
        // State: (pc, a Save seen on the way here).
        let mut seen = vec![[false; 2]; n];
        let mut stack = vec![(from, false)];
        while let Some((p, saved)) = stack.pop() {
            if p == target {
                if saved {
                    return true;
                }
                continue;
            }
            if p >= n || seen[p][saved as usize] {
                continue;
            }
            seen[p][saved as usize] = true;
            match &self.nfa[p] {
                NfaInstr::Split(a, b) => {
                    stack.push((*a, saved));
                    stack.push((*b, saved));
                }
                NfaInstr::Jump(t) => stack.push((*t, saved)),
                NfaInstr::Save(_) => stack.push((p + 1, true)),
                NfaInstr::RepeatExitGuard { .. } => stack.push((p + 1, saved)),
                NfaInstr::Match(_) | NfaInstr::Accept => {}
            }
        }
        false
    }

    fn epsilon_reaches(&self, from: usize, target: usize, visited: &mut [bool]) -> bool {
        let mut stack = vec![from];
        while let Some(p) = stack.pop() {
            if p == target {
                return true;
            }
            if p >= self.nfa.len() || visited[p] {
                continue;
            }
            visited[p] = true;
            match &self.nfa[p] {
                NfaInstr::Split(a, b) => {
                    stack.push(*a);
                    stack.push(*b);
                }
                NfaInstr::Jump(t) => stack.push(*t),
                NfaInstr::Save(_) | NfaInstr::RepeatExitGuard { .. } => stack.push(p + 1),
                NfaInstr::Match(_) | NfaInstr::Accept => {}
            }
        }
        false
    }

    /// The set of bytes `nfa[pc]`'s `Match` accepts, as a 256-bit table, or `None`
    /// when it is not a determinate byte test (`AnyChar`, anchors, non-`Match`).
    fn match_byte_set(&self, pc: usize) -> Option<[u64; 4]> {
        let NfaInstr::Match(mk) = self.nfa.get(pc)? else {
            return None;
        };
        let mut set = [0u64; 4];
        let mut bit = |b: u8| set[(b >> 6) as usize] |= 1u64 << (b & 63);
        match mk {
            MatchKind::Literal(c) => bit(*c),
            MatchKind::LiteralCi(lo, hi) => {
                bit(*lo);
                bit(*hi);
            }
            MatchKind::CharClass { set: s } => return Some(*s),
            _ => return None, // AnyChar / anchors: not disjointable
        }
        Some(set)
    }

    fn run_from(
        &self,
        start: usize,
        initial_slots: &[i32],
        anchors: VmAnchors,
        visited: &mut [u64],
        generation: &mut u64,
        bulk_table: &[Option<[u64; 4]>],
    ) -> Option<Vec<i32>> {
        // A thread set holds each PC at most once (closure dedup), so one
        // allocation per list covers the whole run instead of repeated growth.
        let mut current: Vec<Thread> = Vec::with_capacity(self.nfa.len());
        let mut next: Vec<Thread> = Vec::with_capacity(self.nfa.len());
        let mut best: Option<SlotBuf> = None;
        let mut closure = ClosureState {
            visited,
            generation: 0,
            pending: EpsilonStack::new(),
        };

        // Add initial thread (its own closure generation).
        let init_thread = Thread {
            pc: 0,
            slots: SlotBuf::from_slice(initial_slots),
        };
        *generation += 1;
        closure.generation = *generation;
        self.add_thread(&mut current, init_thread, start, anchors, &mut closure);

        let input_len = self.input.len();
        let mut sp = start;

        loop {
            // Each step builds the `next` set in a fresh closure generation.
            *generation += 1;
            closure.generation = *generation;
            // Process all current threads
            for t in current.drain(..) {
                if t.pc >= self.nfa.len() {
                    continue;
                }
                match &self.nfa[t.pc] {
                    NfaInstr::Match(mk) => {
                        if let Some(target) = self.step_target(t.pc, mk, sp) {
                            let new_t = Thread {
                                pc: target,
                                slots: t.slots,
                            };
                            self.add_thread(&mut next, new_t, sp + 1, anchors, &mut closure);
                        }
                    }
                    NfaInstr::Accept => {
                        let mut final_slots = t.slots;
                        final_slots[1] = sp as i32; // group 0 end
                        // POSIX: prefer longest match
                        if let Some(ref existing) = best {
                            if final_slots[1] > existing[1] {
                                best = Some(final_slots);
                            }
                        } else {
                            best = Some(final_slots);
                        }
                    }
                    // Split/Jump/Save should have been handled in add_thread
                    _ => {}
                }
            }

            if sp >= input_len {
                break;
            }
            if next.is_empty() && best.is_some() {
                break;
            }
            if next.is_empty() {
                break;
            }

            sp += 1;
            core::mem::swap(&mut current, &mut next);
            next.clear();
            // Bulk class-run fast-forward (mirrors `leftmost_start`): when the live
            // set is a `class+` loop body plus its first-byte-disjoint exit (two
            // threads, no match yet), every class byte keeps the set invariant and
            // leaves the capture slots untouched (the loop body has no `Save`), so
            // scan to the first non-class byte instead of re-deriving the closure at
            // each. This is the half of the long-run win `leftmost_start` cannot
            // reach alone (it confirms the start; `run_from` still walks the run to
            // extract the bounds). `run_from` is single-start, so the pair helper's
            // equal-start guard is satisfied with a shared dummy start.
            //
            // Stop ONE BYTE SHORT of the run's end. The loop body carries no Save,
            // but the exit thread already went through the closure that closes the
            // group, so its copy of the group's end slot was stamped where the set
            // was derived -- the run's first byte. Landing on `e` kept that stale
            // stamp: `([a-z]+) ` on "jumps " reported group 1 as [0,1], and sed's
            // `s/([a-z]+) ([a-z]+)/\2 \1/` swapped "j" instead of "jumps". At
            // `e - 1` the stale exit thread dies on the last class byte (its first
            // byte is disjoint from the class) and the loop body consuming that byte
            // re-derives the exit closure at `e`, with the right stamp.
            if best.is_none()
                && sp < input_len
                && let Some(class) = self.bulk_loop_class_rf(bulk_table, &current)
                && class_set_contains(&class, self.input[sp])
            {
                let e = self.input[sp..]
                    .iter()
                    .position(|&b| !class_set_contains(&class, b))
                    .map_or(input_len, |o| sp + o);
                sp = e - 1;
            }
        }

        best.map(|slots| slots.to_vec())
    }

    /// Add a thread and its epsilon closure without recursive stack growth.
    /// Each instruction is visited at most once per generation. Defer the
    /// lower-priority Split branch so capture selection keeps the same
    /// depth-first, first-PC-wins order as the consuming thread sets.
    fn add_thread(
        &self,
        threads: &mut Vec<Thread>,
        mut t: Thread,
        sp: usize,
        anchors: VmAnchors,
        closure: &mut ClosureState<'_>,
    ) {
        debug_assert!(closure.pending.is_empty());
        loop {
            if t.pc < self.nfa.len() && closure.visited[t.pc] != closure.generation {
                closure.visited[t.pc] = closure.generation;
                match &self.nfa[t.pc] {
                    NfaInstr::Split(a, b) => {
                        closure.pending.push(Thread {
                            pc: *b,
                            slots: t.slots.clone(),
                        });
                        t.pc = *a;
                        continue;
                    }
                    NfaInstr::Jump(target) => {
                        t.pc = *target;
                        continue;
                    }
                    NfaInstr::Save(slot) => {
                        // Membership-only threads carry no capture slots.
                        if *slot < t.slots.len() {
                            t.slots[*slot] = sp as i32;
                        }
                        t.pc += 1;
                        continue;
                    }
                    NfaInstr::RepeatExitGuard {
                        group_start,
                        iter_start,
                    } => {
                        // A trailing empty iteration must not overwrite an
                        // earlier non-empty capture. Membership ignores this
                        // guard because it does not record captures.
                        let proceed = if *iter_start < t.slots.len() && *group_start < t.slots.len()
                        {
                            sp as i32 > t.slots[*iter_start] || sp as i32 == t.slots[*group_start]
                        } else {
                            true
                        };
                        if proceed {
                            t.pc += 1;
                            continue;
                        }
                    }
                    NfaInstr::Match(kind) => match self.zero_width_result(kind, sp, anchors) {
                        Some(true) => {
                            t.pc += 1;
                            continue;
                        }
                        Some(false) => {}
                        None => threads.push(t),
                    },
                    NfaInstr::Accept => threads.push(t),
                }
            }
            let Some(next) = closure.pending.pop() else {
                return;
            };
            t = next;
        }
    }

    /// `None` denotes a consuming instruction; assertions are evaluated in
    /// both closure paths with identical position and anchor semantics.
    fn zero_width_result(&self, kind: &MatchKind, sp: usize, anchors: VmAnchors) -> Option<bool> {
        match kind {
            MatchKind::AnchorStart { newline } => {
                Some(self.check_anchor_start(sp, anchors.notbol, *newline))
            }
            MatchKind::AnchorEnd { newline } => {
                Some(self.check_anchor_end(sp, anchors.noteol, *newline))
            }
            MatchKind::WordBoundary { .. }
            | MatchKind::WordStart
            | MatchKind::WordEnd
            | MatchKind::BufferStart
            | MatchKind::BufferEnd => Some(self.check_word_assertion(kind, sp)),
            _ => None,
        }
    }

    fn check_anchor_start(&self, sp: usize, notbol: bool, newline: bool) -> bool {
        if sp == 0 {
            return !notbol;
        }
        if newline && sp > 0 && self.input[sp - 1] == b'\n' {
            return true;
        }
        false
    }

    fn check_anchor_end(&self, sp: usize, noteol: bool, newline: bool) -> bool {
        if sp == self.input.len() {
            return !noteol;
        }
        if newline && sp < self.input.len() && self.input[sp] == b'\n' {
            return true;
        }
        false
    }

    /// Evaluate a GNU word assertion at byte position `sp`. A position straddles
    /// a "left" char (`input[sp-1]`, absent at the text start) and a "right" char
    /// (`input[sp]`, absent at the text end); text edges count as non-word.
    fn check_word_assertion(&self, mk: &MatchKind, sp: usize) -> bool {
        let (left, right) = word_sides(self.input, sp, self.utf8);
        match mk {
            MatchKind::WordBoundary { negate } => (left != right) != *negate,
            MatchKind::WordStart => !left && right,
            MatchKind::WordEnd => left && !right,
            // GNU buffer anchors: always the buffer edges (REG_NOTBOL/NOTEOL and
            // REG_NEWLINE do not affect them, unlike `^`/`$`).
            MatchKind::BufferStart => sp == 0,
            MatchKind::BufferEnd => sp == self.input.len(),
            _ => false,
        }
    }

    /// The PC a thread at `pc` continues from once its consuming `mk` accepts
    /// the input at `sp`, or `None` when it does not match there. Every byte
    /// step goes through here: an `MbChar` consumes its lead byte and skips
    /// the continuation slots its character does not need.
    #[inline]
    fn step_target(&self, pc: usize, mk: &MatchKind, sp: usize) -> Option<usize> {
        if sp >= self.input.len() {
            return None;
        }
        match mk {
            MatchKind::MbChar(class) => class.match_at(&self.input[sp..]).map(|len| pc + 5 - len),
            _ => self.matches_byte(mk, self.input[sp]).then_some(pc + 1),
        }
    }

    /// Whether a consuming `MatchKind` accepts the byte `ch`. This is the
    /// position-independent core of [`matches`](Self::matches) (which only adds
    /// the bounds check) — the single source of truth shared with the lazy-DFA
    /// membership scan in [`any_match_dfa`](Self::any_match_dfa). Zero-width
    /// assertions never consume a byte and return `false` here.
    fn matches_byte(&self, mk: &MatchKind, ch: u8) -> bool {
        match mk {
            MatchKind::Literal(lit) => ch == *lit,
            MatchKind::LiteralCi(lo, hi) => ch == *lo || ch == *hi,
            // glibc: `.` never matches NUL unless the GNU syntax lacks
            // RE_DOT_NOT_NULL (only reachable via the binary-safe byte path; the
            // C-string path has already truncated at NUL).
            MatchKind::AnyChar { newline, nul } => (*nul || ch != 0) && !(*newline && ch == b'\n'),
            MatchKind::CharClass { set } => {
                // Single O(1) bit lookup; negation / ICASE / REG_NEWLINE are baked
                // into `set` at compile time (see `build_class_bitset`).
                (set[(ch >> 6) as usize] >> (ch & 63)) & 1 != 0
            }
            // Its `MbChar` already validated the whole character.
            MatchKind::MbCont => ch & 0xC0 == 0x80,
            // Decodes ahead of the byte: only `step_target` can evaluate it, and
            // the byte-keyed paths that call this skip NFAs containing it.
            MatchKind::MbChar(_) => false,
            // Zero-width assertions are handled in add_thread, not here.
            MatchKind::AnchorStart { .. }
            | MatchKind::AnchorEnd { .. }
            | MatchKind::WordBoundary { .. }
            | MatchKind::WordStart
            | MatchKind::WordEnd
            | MatchKind::BufferStart
            | MatchKind::BufferEnd => false,
        }
    }
}

// ---------------------------------------------------------------------------
// Backreference execution — bounded backtracking for non-regular BREs
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct BacktrackState {
    pos: usize,
    slots: Vec<i32>,
}

#[derive(Clone, Copy)]
struct RepeatBounds {
    min: u32,
    max: Option<u32>,
}

#[derive(Clone, Copy)]
enum BacktrackInstruction<'a> {
    Ast(&'a Ast),
    CloseGroup(usize),
    Repeat {
        inner: &'a Ast,
        bounds: RepeatBounds,
        count: u32,
    },
    RepeatEnd {
        inner: &'a Ast,
        bounds: RepeatBounds,
        count: u32,
        previous_pos: usize,
    },
}

/// Continuations live in a flat arena: sharing a suffix only copies an index,
/// and releasing even a deeply nested execution cannot recursively drop frames.
#[derive(Clone, Copy)]
struct BacktrackContinuation<'a> {
    instruction: BacktrackInstruction<'a>,
    next: Option<usize>,
}

struct BacktrackThread {
    state: BacktrackState,
    next: Option<usize>,
}

struct BacktrackVm<'a> {
    ast: &'a Ast,
    input: &'a [u8],
    estimated_states: usize,
    num_slots: usize,
    icase: bool,
    newline: bool,
    list_newline: bool,
    anchor_newline: bool,
    dot_nul: bool,
    eflags: i32,
    prefilter: Option<FirstByteSet>,
    literal_prefix: Option<&'a [u8]>,
    /// Earliest match start; see `PikeVm::min_start`.
    min_start: usize,
    /// Compiled with REG_UTF8: word assertions classify whole characters.
    utf8: bool,
}

struct BacktrackConfig<'a> {
    ast: &'a Ast,
    input: &'a [u8],
    estimated_states: usize,
    num_slots: usize,
    icase: bool,
    newline: bool,
    list_newline: bool,
    anchor_newline: bool,
    dot_nul: bool,
    eflags: i32,
    prefilter: Option<FirstByteSet>,
    literal_prefix: Option<&'a [u8]>,
    utf8: bool,
}

impl<'a> BacktrackVm<'a> {
    // Bound retained execution storage separately from the input-scaled work
    // allowance. Hitting a limit is an error, never a discarded matching path.
    const MAX_CONTINUATIONS: usize = 1 << 20;
    const MAX_PENDING_THREADS: usize = 1 << 16;
    const MAX_CAPTURE_SLOTS: usize = 1 << 22;
    const MAX_WORK: usize = 1 << 28;

    fn new(config: BacktrackConfig<'a>) -> Self {
        Self {
            ast: config.ast,
            input: config.input,
            estimated_states: config.estimated_states,
            num_slots: config.num_slots,
            icase: config.icase,
            newline: config.newline,
            list_newline: config.list_newline,
            anchor_newline: config.anchor_newline,
            dot_nul: config.dot_nul,
            eflags: config.eflags,
            prefilter: config.prefilter,
            literal_prefix: config.literal_prefix,
            min_start: 0,
            utf8: config.utf8,
        }
    }

    /// Search for matches starting at or after `min_start` only.
    fn starting_at(mut self, min_start: usize) -> Self {
        self.min_start = min_start;
        self
    }

    /// Longest match anchored at exactly start, or an explicit resource error.
    fn try_start(&self, start: usize, remaining_work: &mut usize) -> Result<Option<Vec<i32>>, i32> {
        if self.num_slots > Self::MAX_CAPTURE_SLOTS {
            return Err(REG_ESPACE);
        }
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(self.num_slots)
            .map_err(|_| REG_ESPACE)?;
        slots.resize(self.num_slots, -1);
        slots[0] = start as i32;

        let mut continuations = Vec::new();
        let next = Self::continuation(
            &mut continuations,
            BacktrackInstruction::Ast(self.ast),
            None,
        )?;
        let mut pending = Vec::new();
        pending.try_reserve(1).map_err(|_| REG_ESPACE)?;
        pending.push(BacktrackThread {
            state: BacktrackState { pos: start, slots },
            next,
        });
        let mut best: Option<BacktrackState> = None;

        while let Some(mut thread) = pending.pop() {
            loop {
                let Some(index) = thread.next else {
                    // Equal-end paths retain the first captures, exactly as in
                    // the former greedy, left-before-right result enumeration.
                    let reaches_end = thread.state.pos == self.input.len();
                    if best
                        .as_ref()
                        .is_none_or(|current| thread.state.pos > current.pos)
                    {
                        thread.state.slots[1] = thread.state.pos as i32;
                        best = Some(thread.state);
                    }
                    // No later path can improve a full-input match; ties have
                    // already lost priority. Other partial matches remain
                    // provisional until every higher-end possibility is checked.
                    if reaches_end {
                        return Ok(best.map(|state| state.slots));
                    }
                    break;
                };
                Self::spend_work(remaining_work, 1)?;
                let continuation = continuations[index];
                thread.next = continuation.next;
                match continuation.instruction {
                    BacktrackInstruction::Ast(ast) => match ast {
                        Ast::Literal(byte) => {
                            if !self.byte_matches(*byte, thread.state.pos) {
                                break;
                            }
                            thread.state.pos += 1;
                        }
                        Ast::AnyChar => {
                            let pos = thread.state.pos;
                            if pos >= self.input.len()
                                || (!self.dot_nul && self.input[pos] == 0)
                                || (self.newline && self.input[pos] == b'\n')
                            {
                                break;
                            }
                            thread.state.pos += 1;
                        }
                        Ast::CharClass { ranges, negated } => {
                            if !self.char_class_matches(ranges, *negated, thread.state.pos) {
                                break;
                            }
                            thread.state.pos += 1;
                        }
                        Ast::MbChar(class) => {
                            let Some(len) = class
                                .match_at(&self.input[thread.state.pos.min(self.input.len())..])
                            else {
                                break;
                            };
                            thread.state.pos += len;
                        }
                        Ast::Anchor(AnchorKind::Start { line }) => {
                            if !self.check_anchor_start(thread.state.pos, *line) {
                                break;
                            }
                        }
                        Ast::Anchor(AnchorKind::End { line }) => {
                            if !self.check_anchor_end(thread.state.pos, *line) {
                                break;
                            }
                        }
                        Ast::Anchor(kind) => {
                            if !self.check_word_assertion(*kind, thread.state.pos) {
                                break;
                            }
                        }
                        Ast::Group { index, inner } => {
                            let open_slot = index * 2;
                            let close_slot = open_slot + 1;
                            if close_slot >= thread.state.slots.len() {
                                break;
                            }
                            thread.state.slots[open_slot] = thread.state.pos as i32;
                            thread.next = Self::continuation(
                                &mut continuations,
                                BacktrackInstruction::CloseGroup(close_slot),
                                thread.next,
                            )?;
                            thread.next = Self::continuation(
                                &mut continuations,
                                BacktrackInstruction::Ast(inner),
                                thread.next,
                            )?;
                        }
                        Ast::BackRef(index) => {
                            let Some(end) = self.match_backref(
                                *index,
                                thread.state.pos,
                                &thread.state.slots,
                                remaining_work,
                            )?
                            else {
                                break;
                            };
                            thread.state.pos = end;
                        }
                        Ast::Concat(items) => {
                            for item in items.iter().rev() {
                                thread.next = Self::continuation(
                                    &mut continuations,
                                    BacktrackInstruction::Ast(item),
                                    thread.next,
                                )?;
                            }
                        }
                        Ast::Alternate(left, right) => {
                            let deferred = Self::continuation(
                                &mut continuations,
                                BacktrackInstruction::Ast(right),
                                thread.next,
                            )?;
                            self.defer(&mut pending, &thread.state, deferred, remaining_work)?;
                            thread.next = Self::continuation(
                                &mut continuations,
                                BacktrackInstruction::Ast(left),
                                thread.next,
                            )?;
                        }
                        Ast::Repeat { inner, min, max } => {
                            thread.next = Self::continuation(
                                &mut continuations,
                                BacktrackInstruction::Repeat {
                                    inner,
                                    bounds: RepeatBounds {
                                        min: *min,
                                        max: *max,
                                    },
                                    count: 0,
                                },
                                thread.next,
                            )?;
                        }
                    },
                    BacktrackInstruction::CloseGroup(slot) => {
                        thread.state.slots[slot] = thread.state.pos as i32;
                    }
                    BacktrackInstruction::Repeat {
                        inner,
                        bounds,
                        count,
                    } => {
                        if bounds.max.is_none_or(|limit| count < limit) {
                            // LIFO: the stop path is deferred before entering
                            // another iteration, so more iterations win ties.
                            if count >= bounds.min {
                                self.defer(
                                    &mut pending,
                                    &thread.state,
                                    thread.next,
                                    remaining_work,
                                )?;
                            }
                            thread.next = Self::continuation(
                                &mut continuations,
                                BacktrackInstruction::RepeatEnd {
                                    inner,
                                    bounds,
                                    count,
                                    previous_pos: thread.state.pos,
                                },
                                thread.next,
                            )?;
                            thread.next = Self::continuation(
                                &mut continuations,
                                BacktrackInstruction::Ast(inner),
                                thread.next,
                            )?;
                        } else if count < bounds.min {
                            break;
                        }
                    }
                    BacktrackInstruction::RepeatEnd {
                        inner,
                        bounds,
                        count,
                        previous_pos,
                    } => {
                        if thread.state.pos == previous_pos {
                            // An initial empty iteration participates, and an
                            // empty iteration can satisfy an unmet minimum. A
                            // trailing empty iteration must not overwrite a
                            // consuming capture once the minimum is met (GNU
                            // bug 11053). Do not re-enter an empty repeat.
                            if count != 0 && count >= bounds.min {
                                break;
                            }
                        } else {
                            thread.next = Self::continuation(
                                &mut continuations,
                                BacktrackInstruction::Repeat {
                                    inner,
                                    bounds,
                                    count: count.checked_add(1).ok_or(REG_ESPACE)?,
                                },
                                thread.next,
                            )?;
                        }
                    }
                }
            }
        }
        Ok(best.map(|state| state.slots))
    }

    fn execute(&self) -> Result<Option<Vec<i32>>, i32> {
        // One allowance covers the entire search, including failed earlier
        // starts. Scale with input and compiled pattern size so ordinary long
        // inputs do not hit a fixed repetition-depth or small step ceiling.
        // Backreference languages can require exponential work; exceeding this
        // allowance is REG_ESPACE, never a proof that no match exists.
        let input_positions = self.input.len().saturating_add(1);
        // Even a simple duplicated-prefix pattern can compare successively
        // shorter captures on rejection. Allow that quadratic byte work as
        // well as structural traversal, while retaining an absolute ceiling.
        let mut remaining_work = input_positions
            .saturating_mul(self.estimated_states.max(1))
            .saturating_mul(64)
            .saturating_add(input_positions.saturating_mul(input_positions))
            .clamp(1 << 18, Self::MAX_WORK);

        if let Some(lit) = self.literal_prefix {
            let input_len = self.input.len();
            let mut from = self.min_start;
            while from + lit.len() <= input_len {
                let Some(off) = find_literal(&self.input[from..], lit, self.icase) else {
                    return Ok(None);
                };
                let start = from + off;
                if let Some(slots) = self.try_start(start, &mut remaining_work)? {
                    return Ok(Some(slots));
                }
                from = start + 1;
            }
            return Ok(None);
        }

        for start in self.min_start..=self.input.len() {
            if let Some(fb) = self.prefilter
                && (start >= self.input.len() || !fb.contains(self.input[start]))
            {
                continue;
            }
            if let Some(slots) = self.try_start(start, &mut remaining_work)? {
                return Ok(Some(slots));
            }
        }
        Ok(None)
    }

    fn spend_work(remaining: &mut usize, amount: usize) -> Result<(), i32> {
        *remaining = remaining.checked_sub(amount).ok_or(REG_ESPACE)?;
        Ok(())
    }

    fn continuation(
        arena: &mut Vec<BacktrackContinuation<'a>>,
        instruction: BacktrackInstruction<'a>,
        next: Option<usize>,
    ) -> Result<Option<usize>, i32> {
        if arena.len() >= Self::MAX_CONTINUATIONS {
            return Err(REG_ESPACE);
        }
        arena.try_reserve(1).map_err(|_| REG_ESPACE)?;
        let index = arena.len();
        arena.push(BacktrackContinuation { instruction, next });
        Ok(Some(index))
    }

    fn defer(
        &self,
        pending: &mut Vec<BacktrackThread>,
        state: &BacktrackState,
        next: Option<usize>,
        remaining_work: &mut usize,
    ) -> Result<(), i32> {
        // Include the active thread and its new deferred snapshot. Limit
        // captures as well as branch count: many groups make each state larger.
        if pending.len() >= Self::MAX_PENDING_THREADS
            || pending
                .len()
                .checked_add(2)
                .and_then(|count| count.checked_mul(self.num_slots))
                .is_none_or(|slots| slots > Self::MAX_CAPTURE_SLOTS)
        {
            return Err(REG_ESPACE);
        }
        Self::spend_work(remaining_work, self.num_slots)?;
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(state.slots.len())
            .map_err(|_| REG_ESPACE)?;
        slots.extend_from_slice(&state.slots);
        pending.try_reserve(1).map_err(|_| REG_ESPACE)?;
        pending.push(BacktrackThread {
            state: BacktrackState {
                pos: state.pos,
                slots,
            },
            next,
        });
        Ok(())
    }

    fn match_backref(
        &self,
        index: usize,
        pos: usize,
        slots: &[i32],
        remaining_work: &mut usize,
    ) -> Result<Option<usize>, i32> {
        let open_slot = index * 2;
        let close_slot = open_slot + 1;
        if close_slot >= slots.len() {
            return Ok(None);
        }
        let start = slots[open_slot];
        let end = slots[close_slot];
        if start < 0 || end < start {
            return Ok(None);
        }
        let captured = &self.input[start as usize..end as usize];
        if self.utf8 && self.icase {
            // ICASE uses the same uppercase equivalence as multibyte literals
            // and brackets. Equivalent characters need not occupy the same
            // number of bytes (for example, S and the long s U+017F).
            let mut capture_pos = 0;
            let mut candidate_pos = pos;
            while capture_pos < captured.len() {
                let Some(&actual) = self.input.get(candidate_pos) else {
                    return Ok(None);
                };
                let expected = captured[capture_pos];
                let (capture_len, candidate_len, matched) =
                    if expected.is_ascii() && actual.is_ascii() {
                        (1, 1, expected.eq_ignore_ascii_case(&actual))
                    } else {
                        match (
                            decode_utf8(&captured[capture_pos..]),
                            decode_utf8(&self.input[candidate_pos..]),
                        ) {
                            (Some((left, left_len)), Some((right, right_len))) => (
                                left_len,
                                right_len,
                                crate::string::wchar::towupper(left)
                                    == crate::string::wchar::towupper(right),
                            ),
                            // Raw-byte literals may capture malformed UTF-8.
                            // Compare opaque bytes exactly while still folding
                            // valid characters on either side of them.
                            _ => (1, 1, expected == actual),
                        }
                    };
                Self::spend_work(remaining_work, capture_len.max(candidate_len))?;
                if !matched {
                    return Ok(None);
                }
                capture_pos += capture_len;
                candidate_pos += candidate_len;
            }
            return Ok(Some(candidate_pos));
        }
        let Some(candidate_end) = pos.checked_add(captured.len()) else {
            return Ok(None);
        };
        if candidate_end > self.input.len() {
            return Ok(None);
        }
        Self::spend_work(remaining_work, captured.len())?;
        let candidate = &self.input[pos..candidate_end];
        Ok(self
            .slices_equal(captured, candidate)
            .then_some(candidate_end))
    }

    fn byte_matches(&self, expected: u8, pos: usize) -> bool {
        if pos >= self.input.len() {
            return false;
        }
        let actual = self.input[pos];
        if self.icase && expected.is_ascii_alphabetic() {
            actual.eq_ignore_ascii_case(&expected)
        } else {
            actual == expected
        }
    }

    fn char_class_matches(&self, ranges: &[(u8, u8)], negated: bool, pos: usize) -> bool {
        if pos >= self.input.len() {
            return false;
        }
        let ch = self.input[pos];
        let mut found = false;
        for &(lo, hi) in ranges {
            if self.icase {
                let ch_lo = ch.to_ascii_lowercase();
                for range_ch in lo..=hi {
                    if ch_lo == range_ch.to_ascii_lowercase() {
                        found = true;
                        break;
                    }
                }
            } else if ch >= lo && ch <= hi {
                found = true;
            }
            if found {
                break;
            }
        }
        if negated {
            // Under REG_NEWLINE a NONMATCHING list ("[^…]") never matches '\n',
            // even when '\n' is not listed (POSIX): "a <newline> shall not be
            // matched by ... any form of a nonmatching list".
            if self.list_newline && ch == b'\n' {
                return false;
            }
            !found
        } else {
            found
        }
    }

    fn slices_equal(&self, left: &[u8], right: &[u8]) -> bool {
        if left.len() != right.len() {
            return false;
        }
        left.iter().zip(right.iter()).all(|(a, b)| {
            if self.icase && a.is_ascii_alphabetic() {
                a.eq_ignore_ascii_case(b)
            } else {
                a == b
            }
        })
    }

    fn check_anchor_start(&self, pos: usize, line: bool) -> bool {
        let notbol = self.eflags & REG_NOTBOL != 0;
        if pos == 0 {
            return !notbol;
        }
        (line || self.anchor_newline) && self.input[pos - 1] == b'\n'
    }

    fn check_anchor_end(&self, pos: usize, line: bool) -> bool {
        let noteol = self.eflags & REG_NOTEOL != 0;
        if pos == self.input.len() {
            return !noteol;
        }
        (line || self.anchor_newline) && pos < self.input.len() && self.input[pos] == b'\n'
    }

    /// GNU word assertion (`\b`/`\B`/`\<`/`\>`) at `pos`; text edges count as
    /// non-word. Mirrors the Pike-VM evaluation for the backtracking path.
    fn check_word_assertion(&self, kind: AnchorKind, pos: usize) -> bool {
        let (left, right) = word_sides(self.input, pos, self.utf8);
        match kind {
            AnchorKind::WordBoundary { negate } => (left != right) != negate,
            AnchorKind::WordStart => !left && right,
            AnchorKind::WordEnd => left && !right,
            AnchorKind::BufferStart => pos == 0,
            AnchorKind::BufferEnd => pos == self.input.len(),
            _ => false,
        }
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

fn ast_nullable(ast: &Ast) -> bool {
    analyze_ast(ast).nullable
}

/// Set the `line` flag on every `^`/`$` anchor that is NOT at a buffer-boundary
/// position. `bol` is true while a nullable prefix can still place the cursor at
/// match offset 0 (so a `^` here is the buffer-start anchor); `eol` is true while
/// a nullable suffix can still place the cursor at the buffer end (so a `$` here
/// is the buffer-end anchor). A non-leading `^` (and a non-leading, non-terminal
/// `$`) becomes newline-aware — matching glibc, which treats such anchors as
/// line anchors even without REG_NEWLINE. Returns whether `ast` is nullable.
fn mark_line_anchors(ast: &mut Ast, bol: bool, eol: bool) -> bool {
    match ast {
        Ast::Anchor(AnchorKind::Start { line }) => {
            *line = !bol;
            true
        }
        Ast::Anchor(AnchorKind::End { line }) => {
            *line = !eol;
            true
        }
        Ast::Anchor(_) => true,
        Ast::Literal(_)
        | Ast::AnyChar
        | Ast::CharClass { .. }
        | Ast::MbChar(_)
        | Ast::BackRef(_) => false,
        Ast::Group { inner, .. } => mark_line_anchors(inner, bol, eol),
        Ast::Alternate(l, r) => {
            // Both branches start from the same surrounding context.
            let a = mark_line_anchors(l, bol, eol);
            let b = mark_line_anchors(r, bol, eol);
            a || b
        }
        Ast::Repeat { inner, min, .. } => {
            // The body may sit at offset 0 (zero prior iterations) and at the end
            // (zero following iterations), so it inherits both contexts.
            let inner_nullable = mark_line_anchors(inner, bol, eol);
            *min == 0 || inner_nullable
        }
        Ast::Concat(items) => {
            // SOUND subset: mark a `^`/`$` newline-aware only when the prefix
            // (for `^`) / suffix (for `$`) is NON-nullable — i.e. it DEFINITELY
            // consumes, so the anchor cannot sit at a buffer boundary. When the
            // neighbor is nullable (`c?^`, `$a*`) glibc's behavior is ambiguous
            // (and `nmatch`-dependent once a capture group is involved), so those
            // keep the plain buffer-anchor semantics — never a regression vs the
            // prior uniform handling. bol propagates left-to-right, eol
            // right-to-left, both gated on nullability.
            let n = items.len();
            let mut bol_at = vec![false; n];
            let mut cur = bol;
            for i in 0..n {
                bol_at[i] = cur;
                cur = cur && ast_nullable(&items[i]);
            }
            let mut eol_at = vec![false; n];
            let mut cur = eol;
            for i in (0..n).rev() {
                eol_at[i] = cur;
                cur = cur && ast_nullable(&items[i]);
            }
            for (i, item) in items.iter_mut().enumerate() {
                mark_line_anchors(item, bol_at[i], eol_at[i]);
            }
            // Return value is unused by callers; report concat nullability.
            items.iter().all(ast_nullable)
        }
    }
}

pub fn regex_compile(pattern: &[u8], cflags: i32) -> Result<Box<CompiledRegex>, i32> {
    // Find null-terminated length
    let pat_len = pattern
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(pattern.len());
    regex_compile_bytes(&pattern[..pat_len], cflags)
}

/// Compile a regex pattern from an exact byte slice without truncating at the
/// first embedded NUL. The old GNU regex APIs use explicit pattern lengths and
/// therefore must remain binary-safe.
pub fn regex_compile_bytes(pattern: &[u8], cflags: i32) -> Result<Box<CompiledRegex>, i32> {
    regex_compile_bytes_collated(pattern, cflags, None)
}

/// [`regex_compile_bytes`] in a locale whose collation rules `collate` define
/// the equivalence classes `[=c=]` (glibc regcomp reads them from LC_COLLATE).
pub fn regex_compile_bytes_collated(
    pattern: &[u8],
    cflags: i32,
    collate: Option<CollateTables<'static>>,
) -> Result<Box<CompiledRegex>, i32> {
    let pat = pattern;
    let mut parser = Parser::new(pat, cflags);
    parser.collate = collate;
    let mut ast = parser.parse()?;
    let num_groups = parser.group_count;

    // glibc mid-pattern line-anchor quirk: a `^`/`$` that is NOT at a buffer
    // boundary position matches at `\n` line boundaries even WITHOUT REG_NEWLINE.
    // Fill in the per-anchor `line` flag from prefix/suffix nullability (a `^`
    // is "leading" iff a nullable prefix can place it at offset 0; a `$` is
    // "terminal" iff a nullable suffix can place it at the buffer end). BRE only
    // keeps anchors at terminal/leading positions, so they stay `line == false`.
    mark_line_anchors(&mut ast, true, true);

    let icase = cflags & REG_ICASE != 0;
    let reg_newline = cflags & REG_NEWLINE != 0;
    // `newline`: `.` excludes `\n`; `list_newline`: nonmatching lists do.
    let newline = reg_newline || cflags & REG_DOT_NOT_NEWLINE != 0;
    let list_newline = reg_newline || cflags & REG_LIST_NOT_NEWLINE != 0;
    let anchor_newline = reg_newline || cflags & REG_NEWLINE_ANCHOR != 0;
    let nosub = cflags & REG_NOSUB != 0;
    let has_backref = ast_contains_backref(&ast);

    let mut total_slots = (num_groups + 1) * 2;
    let (nfa, estimated_states) = if has_backref {
        (Vec::new(), estimate_nfa_states(&ast))
    } else {
        let mut compiler = Compiler::new(cflags, num_groups);
        // Wrap entire pattern in group 0
        compiler.emit(NfaInstr::Save(0));
        compiler.compile(&ast);
        compiler.emit(NfaInstr::Save(1));
        total_slots = compiler.next_hidden_slot;
        let nfa = compiler.finish();
        let estimated_states = nfa.len();
        (nfa, estimated_states)
    };
    let complexity_certificate = build_complexity_certificate(pat, &ast, estimated_states);

    // First-byte prefilter: sound only when every match must consume a byte from
    // a determinate, proper subset of [0,256) at its start. `nullable` rules out
    // zero-width matches (which could start anywhere); `any` rules out
    // `.`-leading patterns; `icase` is excluded because the first-byte set is
    // computed case-sensitively from the AST. Anchors are handled for free: a
    // leading `^` is nullable so the concat prefix still yields the next literal
    // byte, and a non-line-start candidate simply fails the anchor in the VM.
    // A >= 2-byte leading literal lets the search jump via SIMD memmem; it
    // supersedes the single-byte set, so the two are mutually exclusive.
    let (literal_prefix, prefilter) = {
        let analysis = analyze_ast(&ast);
        if analysis.nullable {
            (None, None)
        } else if icase {
            // Case-insensitive: a >= 2-byte leading literal can still be jumped
            // to with a case-folding search (strcasestr); otherwise fold the
            // single-byte set so a start byte of either case stays a candidate.
            let lit = leading_literal_prefix(&ast);
            if lit.len() >= 2 {
                (Some(lit), None)
            } else {
                let fb = analysis.first_bytes.fold_ascii_case();
                if !fb.any && fb.count() > 0 {
                    (None, Some(fb))
                } else {
                    (None, None)
                }
            }
        } else {
            let lit = leading_literal_prefix(&ast);
            // A single leading byte is better served by the first-byte prefilter,
            // except when it is the WHOLE pattern (`s/a/b/g`): then it is a
            // `literal_is_whole` memchr with no NFA run per match.
            let whole_single_byte =
                lit.len() == 1 && num_groups == 0 && !has_backref && is_all_literal(&ast);
            if lit.len() >= 2 || whole_single_byte {
                (Some(lit), None)
            } else if !analysis.first_bytes.any && analysis.first_bytes.count() > 0 {
                (None, Some(analysis.first_bytes))
            } else {
                (None, None)
            }
        }
    };

    // Required-literal fast-reject set (a sound subset of the bytes every match must
    // contain). Skip when case-insensitive (a literal could match either case) or when
    // a `literal_prefix` already drives a memmem search — both make it redundant.
    let required_bytes = if icase || literal_prefix.is_some() {
        Vec::new()
    } else {
        required_literal_bytes(&ast)
    };

    // Required contiguous substring (longest top-level literal run, >= 2 bytes). Same
    // skip conditions as `required_bytes`; strictly stronger when it applies.
    let required_substring = if icase || literal_prefix.is_some() {
        Vec::new()
    } else {
        required_literal_run(&ast)
    };

    // Pure-literal short-circuit eligibility: the whole AST is literal bytes, a
    // `literal_prefix` drives the search, and there are no captures/backrefs to fill.
    let literal_is_whole =
        literal_prefix.is_some() && num_groups == 0 && !has_backref && is_all_literal(&ast);

    // `^literal` position-0-only fast path: only when NOT REG_NEWLINE (else `^` also
    // matches after every `\n`) and no captures/backrefs.
    let anchored_literal = if !anchor_newline && num_groups == 0 && !has_backref {
        anchored_literal_bytes(&ast)
    } else {
        None
    };

    // `prefix.*suffix` fast path: only without REG_NEWLINE (`.` would exclude `\n`) and
    // with no captures/backrefs to fill.
    let dotstar_lits = if !newline && num_groups == 0 && !has_backref {
        lit_dotstar_lit_bytes(&ast)
    } else {
        None
    };

    let backtrack_ast = if has_backref { Some(ast) } else { None };

    let mut compiled = Box::new(CompiledRegex {
        nfa,
        backtrack_ast,
        num_groups,
        total_slots,
        nosub,
        icase,
        newline,
        list_newline,
        anchor_newline,
        dot_nul: cflags & REG_DOT_NUL != 0,
        utf8: cflags & REG_UTF8 != 0,
        complexity_certificate,
        prefilter,
        literal_prefix,
        literal_is_whole,
        anchored_literal,
        dotstar_lits,
        required_bytes,
        required_substring,
        nosub_prefilter_dfa: None,
        bulk_table: Vec::new(),
        closure_table: None,
    });

    // Backreference patterns run on the backtracker, which never reads the table.
    if compiled.backtrack_ast.is_none() {
        let vm = PikeVm::new(&compiled.nfa, &[], compiled.num_slots(), 0, None, false);
        compiled.bulk_table = vm.build_bulk_loop_table();
        compiled.closure_table = vm.build_closure_table();
    }

    // The documented closure-heavy REG_NOSUB residual is a prefilter-only
    // pattern: negative inputs fast-reject, but positive inputs otherwise rebuild
    // a lazy DFA/NFA frontier on every call. Move that bounded, exact membership
    // automaton to regcomp. Every ineligible or over-budget pattern keeps the old
    // execution path, and no offset-producing path ever consults this table.
    if compiled.nosub
        && compiled.backtrack_ast.is_none()
        && compiled.prefilter.is_some()
        && compiled.literal_prefix.is_none()
        && compiled.anchored_literal.is_none()
        && compiled.dotstar_lits.is_none()
    {
        let membership_dfa = {
            let vm = PikeVm::new(
                &compiled.nfa,
                &[],
                compiled.num_slots(),
                0,
                compiled.prefilter,
                compiled.icase,
            );
            vm.precompute_membership_dfa()
        };
        compiled.nosub_prefilter_dfa = membership_dfa;
    }

    Ok(compiled)
}

/// Execute a compiled regex against a C string.
/// Returns 0, REG_NOMATCH, or REG_ESPACE if execution cannot be completed.
pub fn regex_exec(
    compiled: &CompiledRegex,
    input: &[u8],
    matches: &mut [RegMatch],
    eflags: i32,
) -> i32 {
    let input_len = input.iter().position(|&b| b == 0).unwrap_or(input.len());
    regex_exec_bytes(compiled, &input[..input_len], matches, eflags)
}

/// Execute against an exact byte slice, preserving embedded NULs.
/// Resource failure is reported before any caller match slots are changed.
pub fn regex_exec_bytes(
    compiled: &CompiledRegex,
    input: &[u8],
    matches: &mut [RegMatch],
    eflags: i32,
) -> i32 {
    if compiled.nosub || matches.is_empty() {
        return match regex_is_match_bytes_checked(compiled, input, eflags) {
            Ok(true) => 0,
            Ok(false) => REG_NOMATCH,
            Err(error) => error,
        };
    }

    match regex_exec_byte_slots(compiled, input, eflags) {
        Err(error) => error,
        Ok(None) => REG_NOMATCH,
        Ok(Some(slots)) => {
            // Hidden repeat-progress slots must never leak into pmatch.
            let cap = (compiled.num_groups + 1) * 2;
            for (i, m) in matches.iter_mut().enumerate() {
                let eo_idx = i * 2 + 1;
                if eo_idx < cap {
                    m.rm_so = slots[i * 2];
                    m.rm_eo = slots[eo_idx];
                } else {
                    m.rm_so = -1;
                    m.rm_eo = -1;
                }
            }
            0
        }
    }
}

/// Compatibility boolean helper: false includes execution resource failure.
/// Use regex_is_match_checked or regex_exec when errors must be distinguished.
pub fn regex_is_match(compiled: &CompiledRegex, input: &[u8], eflags: i32) -> bool {
    regex_is_match_checked(compiled, input, eflags).unwrap_or(false)
}

/// Membership over a C string, preserving execution errors.
pub fn regex_is_match_checked(
    compiled: &CompiledRegex,
    input: &[u8],
    eflags: i32,
) -> Result<bool, i32> {
    let input_len = input.iter().position(|&b| b == 0).unwrap_or(input.len());
    regex_is_match_bytes_checked(compiled, &input[..input_len], eflags)
}

/// Compatibility boolean helper over exact bytes; false includes resource
/// failure. Error-sensitive callers use regex_is_match_bytes_checked.
pub fn regex_is_match_bytes(compiled: &CompiledRegex, input: &[u8], eflags: i32) -> bool {
    regex_is_match_bytes_checked(compiled, input, eflags).unwrap_or(false)
}

/// Exact-byte membership with an explicit resource-error channel. Regular
/// patterns retain their precompiled/lazy-DFA and literal-prefilter paths.
pub fn regex_is_match_bytes_checked(
    compiled: &CompiledRegex,
    input: &[u8],
    eflags: i32,
) -> Result<bool, i32> {
    if regex_required_fast_rejects(compiled, input) {
        return Ok(false);
    }

    if let Some(dfa) = &compiled.nosub_prefilter_dfa {
        return Ok(dfa.is_match(input));
    }

    if compiled.backtrack_ast.is_some()
        || compiled.literal_prefix.is_some()
        || compiled.prefilter.is_some()
    {
        return regex_exec_byte_slots_from(compiled, input, 0, eflags, false)
            .map(|slots| slots.is_some());
    }

    let vm = PikeVm::new(
        &compiled.nfa,
        input,
        compiled.num_slots(),
        eflags,
        compiled.prefilter,
        compiled.icase,
    )
    .with_utf8(compiled.utf8);
    let notbol = eflags & REG_NOTBOL != 0;
    let noteol = eflags & REG_NOTEOL != 0;
    let mut visited = vec![0u64; compiled.nfa.len()];
    let mut generation = 0u64;
    Ok(vm.any_match(notbol, noteol, &mut visited, &mut generation))
}

/// Whole-match offsets, including REG_NOSUB patterns. This compatibility helper
/// returns None for resource failure; regex_exec preserves the error code.
pub fn regex_match_bounds(
    compiled: &CompiledRegex,
    input: &[u8],
    eflags: i32,
) -> Option<(i32, i32)> {
    let slots = regex_exec_cstring_slots(compiled, input, eflags)
        .ok()
        .flatten()?;
    Some((*slots.first().unwrap_or(&-1), *slots.get(1).unwrap_or(&-1)))
}

/// Exact-byte whole-match offsets. None includes resource failure; use
/// regex_match_bounds_bytes_from_checked to distinguish it from no match.
pub fn regex_match_bounds_bytes(
    compiled: &CompiledRegex,
    input: &[u8],
    eflags: i32,
) -> Option<(i32, i32)> {
    regex_match_bounds_bytes_from_checked(compiled, input, 0, eflags)
        .ok()
        .flatten()
}

/// Leftmost match at or after start, with offsets relative to the whole input.
/// Returns 0, REG_NOMATCH, or REG_ESPACE; failure leaves matches unchanged.
pub fn regex_exec_bytes_from(
    compiled: &CompiledRegex,
    input: &[u8],
    start: usize,
    matches: &mut [RegMatch],
    eflags: i32,
) -> i32 {
    let slots = match regex_exec_byte_slots_from(compiled, input, start, eflags, true) {
        Err(error) => return error,
        Ok(None) => return REG_NOMATCH,
        Ok(Some(slots)) => slots,
    };
    if compiled.nosub {
        return 0;
    }
    let cap = (compiled.num_groups + 1) * 2;
    for (i, m) in matches.iter_mut().enumerate() {
        let eo_idx = i * 2 + 1;
        if eo_idx < cap && eo_idx < slots.len() {
            m.rm_so = slots[i * 2];
            m.rm_eo = slots[eo_idx];
        } else {
            m.rm_so = -1;
            m.rm_eo = -1;
        }
    }
    0
}

/// Whole-match offsets starting at or after start. None includes resource
/// failure; use the checked variant when that distinction is observable.
pub fn regex_match_bounds_bytes_from(
    compiled: &CompiledRegex,
    input: &[u8],
    start: usize,
    eflags: i32,
) -> Option<(i32, i32)> {
    regex_match_bounds_bytes_from_checked(compiled, input, start, eflags)
        .ok()
        .flatten()
}

/// Error-preserving whole-match offsets for the GNU search/match adapters.
pub fn regex_match_bounds_bytes_from_checked(
    compiled: &CompiledRegex,
    input: &[u8],
    start: usize,
    eflags: i32,
) -> Result<Option<(i32, i32)>, i32> {
    regex_exec_byte_slots_from(compiled, input, start, eflags, true).map(|slots| {
        slots.map(|slots| (*slots.first().unwrap_or(&-1), *slots.get(1).unwrap_or(&-1)))
    })
}

/// Bytes that MUST appear in every string the regex matches — a sound, conservative
/// necessary condition for a match. Used as a `memchr` fast-reject before the VM.
///
/// SOUNDNESS: the returned set is always a SUBSET of the true required set, so a byte
/// present here is genuinely required in every match (its absence proves no match).
/// Built so that uncertainty only ever DROPS bytes (never adds a non-required one):
/// `Repeat{min=0}` (can match empty), `Alternate` (no byte need be common to both
/// branches), `AnyChar`/`CharClass`/`Anchor`/`BackRef` all contribute nothing.
fn required_literal_bytes(ast: &Ast) -> Vec<u8> {
    fn collect(ast: &Ast, out: &mut Vec<u8>) {
        match ast {
            Ast::Literal(b) => out.push(*b),
            Ast::Group { inner, .. } => collect(inner, out),
            Ast::Concat(items) => {
                for it in items {
                    collect(it, out);
                }
            }
            Ast::Repeat { inner, min, .. } if *min >= 1 => {
                collect(inner, out);
            }
            // Alternate / AnyChar / CharClass / Anchor / BackRef: no single byte is
            // guaranteed across all matches — contribute nothing (keeps the set sound).
            _ => {}
        }
    }
    let mut set = Vec::new();
    collect(ast, &mut set);
    set.sort_unstable();
    set.dedup();
    set.retain(|&b| b != 0); // never gate on NUL (cstring inputs exclude it)
    set
}

/// Longest contiguous run of literal bytes that every match must contain — a SOUND
/// required substring used as a `memmem` fast-reject. Scans the top-level `Concat` for the
/// longest maximal run of consecutive `Ast::Literal` nodes (which are matched contiguously)
/// and recurses into a sole `Group`. Anything non-literal (`Repeat`, `Alternate`,
/// `AnyChar`, `CharClass`, `Anchor`, `BackRef`) breaks the run. Conservative: the result is
/// always a genuinely-required contiguous substring, so its absence proves no-match.
/// Returns empty if the longest run is < 2 bytes or contains a NUL.
fn required_literal_run(ast: &Ast) -> Vec<u8> {
    fn scan(ast: &Ast) -> Vec<u8> {
        match ast {
            Ast::Group { inner, .. } => scan(inner),
            Ast::Concat(items) => {
                let mut best: Vec<u8> = Vec::new();
                let mut cur: Vec<u8> = Vec::new();
                for it in items {
                    if let Ast::Literal(b) = it {
                        cur.push(*b);
                    } else {
                        if cur.len() > best.len() {
                            best = core::mem::take(&mut cur);
                        } else {
                            cur.clear();
                        }
                    }
                }
                if cur.len() > best.len() {
                    best = cur;
                }
                best
            }
            _ => Vec::new(),
        }
    }
    let run = scan(ast);
    if run.len() >= 2 && !run.contains(&0) {
        run
    } else {
        Vec::new()
    }
}

fn regex_exec_cstring_slots(
    compiled: &CompiledRegex,
    input: &[u8],
    eflags: i32,
) -> Result<Option<Vec<i32>>, i32> {
    // Find null-terminated length
    let input_len = input.iter().position(|&b| b == 0).unwrap_or(input.len());
    regex_exec_byte_slots(compiled, &input[..input_len], eflags)
}

fn regex_exec_byte_slots(
    compiled: &CompiledRegex,
    input: &[u8],
    eflags: i32,
) -> Result<Option<Vec<i32>>, i32> {
    regex_exec_byte_slots_from(compiled, input, 0, eflags, true)
}

/// Leftmost match of `compiled` in `input` that starts at or after `start`.
/// Returned offsets are relative to the whole `input`. The bytes before `start`
/// remain context, exactly as in glibc's `re_search` from an offset and
/// `regexec(REG_STARTEND)`: `^` (with REG_NEWLINE), `\<`, `\>`, `\b` and `\B`
/// at `start` see the byte before it, and REG_NOTBOL only concerns offset 0.
/// With `offsets == false` only the presence of an Ok(Some(_)) result is
/// meaningful: a REG_NOSUB pattern may return an empty vector after membership.
fn regex_exec_byte_slots_from(
    compiled: &CompiledRegex,
    input: &[u8],
    start: usize,
    eflags: i32,
    offsets: bool,
) -> Result<Option<Vec<i32>>, i32> {
    let num_slots = compiled.num_slots();

    if start > input.len() {
        return Ok(None);
    }
    // Every match lies inside input[start..], so its required bytes must too.
    if regex_required_fast_rejects(compiled, &input[start..]) {
        return Ok(None);
    }

    if let Some(ast) = compiled.backtrack_ast.as_ref() {
        let vm = BacktrackVm::new(BacktrackConfig {
            ast,
            input,
            estimated_states: compiled.complexity_certificate.estimated_nfa_states,
            num_slots,
            icase: compiled.icase,
            newline: compiled.newline,
            list_newline: compiled.list_newline,
            anchor_newline: compiled.anchor_newline,
            dot_nul: compiled.dot_nul,
            eflags,
            prefilter: compiled.prefilter,
            literal_prefix: compiled.literal_prefix.as_deref(),
            utf8: compiled.utf8,
        })
        .starting_at(start);
        return vm.execute();
    }

    let vm = PikeVm::new(
        &compiled.nfa,
        input,
        num_slots,
        eflags,
        compiled.prefilter,
        compiled.icase,
    )
    .with_literals(
        compiled.literal_prefix.as_deref(),
        compiled.literal_is_whole,
        compiled.anchored_literal.as_deref(),
        compiled
            .dotstar_lits
            .as_ref()
            .map(|(p, s)| (p.as_slice(), s.as_slice())),
    )
    .starting_at(start)
    .with_utf8(compiled.utf8)
    .with_bulk_table(&compiled.bulk_table)
    .with_closure_table(compiled.closure_table.as_ref());

    // REG_NOSUB fast path: only the boolean match/no-match decision is
    // observable (pmatch is never filled), so skip the O(n*m) leftmost_start +
    // run_from offset search and answer with the exact membership pass — a lazy
    // DFA for position-independent patterns. `any_match` has neither false
    // negatives nor false positives (reaching an `Accept` proves a real match
    // path exists; it is already trusted as `execute`'s sound prescan), so it
    // agrees with `execute().is_some()` on every input. Skipped when a literal
    // prefix is present: `execute` already jumps straight to occurrences via
    // SIMD memmem there, which beats seeding a thread at every position.
    // `any_match` seeds from offset 0, so it only applies to whole-input searches.
    if !offsets && compiled.nosub && compiled.literal_prefix.is_none() && start == 0 {
        let notbol = eflags & REG_NOTBOL != 0;
        let noteol = eflags & REG_NOTEOL != 0;
        let mut visited = vec![0u64; compiled.nfa.len()];
        let mut generation = 0u64;
        return Ok(
            if vm.any_match(notbol, noteol, &mut visited, &mut generation) {
                Some(Vec::new())
            } else {
                None
            },
        );
    }

    Ok(vm.execute())
}

fn regex_required_fast_rejects(compiled: &CompiledRegex, input: &[u8]) -> bool {
    // Required-substring fast reject (strongest): every match must contain this contiguous
    // run, so if `memmem` can't find it, no match is possible — and unlike the per-byte
    // check below, this still rejects when the run's individual bytes are all present but
    // SCATTERED (the common case for literal-ish patterns over natural text).
    if !compiled.required_substring.is_empty() {
        let sub = &compiled.required_substring;
        if crate::string::mem::memmem(input, input.len(), sub, sub.len()).is_none() {
            return true;
        }
    }

    // Required-literal fast reject: every match must contain each byte in
    // `required_bytes` (a sound subset of the truly-required bytes). If the input
    // lacks any of them, no match is possible — a SIMD `memchr` per byte is far cheaper
    // than seeding the VM at every start position. Sound: the set never holds a
    // non-required byte, so a real match is never wrongly rejected.
    for &rb in &compiled.required_bytes {
        if crate::string::mem::memchr(input, rb, input.len()).is_none() {
            return true;
        }
    }
    false
}

/// Map an error code to a human-readable message.
pub fn regex_error(errcode: i32) -> &'static str {
    match errcode {
        0 => "Success",
        REG_NOMATCH => "No match",
        REG_BADPAT => "Invalid regular expression",
        // Messages are glibc's exact `__re_error_msgid` strings so `regerror`
        // output is byte-identical (verified by conformance_diff_regerror).
        REG_ECOLLATE => "Invalid collation character",
        REG_ECTYPE => "Invalid character class name",
        REG_EESCAPE => "Trailing backslash",
        REG_ESUBREG => "Invalid back reference",
        REG_EBRACK => "Unmatched [, [^, [:, [., or [=",
        REG_EPAREN => "Unmatched ( or \\(",
        REG_EBRACE => "Unmatched \\{",
        REG_BADBR => "Invalid content of \\{\\}",
        REG_ERANGE => "Invalid range end",
        REG_ESPACE => "Memory exhausted",
        REG_BADRPT => "Invalid preceding regular expression",
        REG_EEND => "Premature end of regular expression",
        REG_ESIZE => "Regular expression too big",
        REG_ERPAREN => "Unmatched ) or \\)",
        _ => "Unknown error",
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    type MatchBounds = Option<(i32, i32)>;
    type BorrowedRegexCase<'a> = (&'a str, &'a str, MatchBounds);
    type OwnedRegexCase<'a> = (&'a str, String, MatchBounds);

    fn compile_and_match(pattern: &str, input: &str, cflags: i32) -> bool {
        let compiled = regex_compile(pattern.as_bytes(), cflags).unwrap();
        let mut matches = [RegMatch::default(); 10];
        regex_exec(&compiled, input.as_bytes(), &mut matches, 0) == 0
    }

    fn compile_and_submatch(pattern: &str, input: &str, cflags: i32) -> (bool, Vec<(i32, i32)>) {
        let compiled = regex_compile(pattern.as_bytes(), cflags).unwrap();
        let mut matches = [RegMatch::default(); 10];
        let result = regex_exec(&compiled, input.as_bytes(), &mut matches, 0);
        let subs: Vec<(i32, i32)> = matches.iter().map(|m| (m.rm_so, m.rm_eo)).collect();
        (result == 0, subs)
    }

    #[test]
    fn backref_long_repeats_preserve_matches_and_rejections() {
        for length in [1018usize, 1020, 1200, 8192, 16384] {
            let even = vec![b'a'; length];
            let odd = vec![b'a'; length + 1];
            for flags in [0, REG_NOSUB] {
                let compiled = regex_compile_bytes(br"^\(a*\)\1$", flags).unwrap();
                for nmatch in [0, 2] {
                    let mut matches = vec![
                        RegMatch {
                            rm_so: -7,
                            rm_eo: -9
                        };
                        nmatch
                    ];
                    assert_eq!(
                        regex_exec_bytes(&compiled, &even, &mut matches, 0),
                        0,
                        "even length={length}, flags={flags}, nmatch={nmatch}"
                    );
                    if flags & REG_NOSUB == 0 && nmatch > 0 {
                        assert_eq!((matches[0].rm_so, matches[0].rm_eo), (0, length as i32));
                        assert_eq!(
                            (matches[1].rm_so, matches[1].rm_eo),
                            (0, (length / 2) as i32)
                        );
                    }
                    assert_eq!(
                        regex_exec_bytes(&compiled, &odd, &mut matches, 0),
                        REG_NOMATCH,
                        "odd length={}, flags={flags}, nmatch={nmatch}",
                        length + 1
                    );
                }
            }
        }

        // A non-anchored search still chooses the first start and longest
        // duplicate, including an odd input whose last byte is left unmatched.
        let compiled = regex_compile_bytes(br"\(a*\)\1", 0).unwrap();
        let mut input = b"xx".to_vec();
        input.extend_from_slice(&vec![b'a'; 8193]);
        let mut matches = [RegMatch::default(); 2];
        assert_eq!(
            regex_exec_bytes_from(&compiled, &input, 2, &mut matches, 0),
            0
        );
        assert_eq!((matches[0].rm_so, matches[0].rm_eo), (2, 8194));
        assert_eq!((matches[1].rm_so, matches[1].rm_eo), (2, 4098));
    }

    #[test]
    fn backref_iterative_capture_priority_matches_gnu() {
        type CaptureCase<'a> = (&'a [u8], &'a [u8], &'a [(i32, i32)]);
        let cases: &[CaptureCase<'_>] = &[
            (br"^\(a*\)\1\(a*\)$", b"aaa", &[(0, 3), (0, 1), (2, 3)]),
            (br"^\(a\|aa\)*\1$", b"aaaa", &[(0, 4), (2, 3)]),
            (br"\(a*\)*a*\1", b"a", &[(0, 1), (0, 0)]),
            (br"^\(\(a\)\|b\)*\2$", b"aba", &[(0, 3), (1, 2), (0, 1)]),
            (br"^\(a*\)\1$", b"", &[(0, 0), (0, 0)]),
        ];
        for &(pattern, input, expected) in cases {
            let compiled = regex_compile_bytes(pattern, 0).unwrap();
            let mut matches = vec![RegMatch::default(); expected.len()];
            assert_eq!(regex_exec_bytes(&compiled, input, &mut matches, 0), 0);
            assert_eq!(
                matches
                    .iter()
                    .map(|m| (m.rm_so, m.rm_eo))
                    .collect::<Vec<_>>(),
                expected,
                "pattern={pattern:?}, input={input:?}"
            );
        }
        let absent = regex_compile_bytes(br"^\(a\)\?\1$", 0).unwrap();
        assert_eq!(regex_exec_bytes(&absent, b"", &mut [], 0), REG_NOMATCH);
    }

    #[test]
    fn backref_utf8_icase_matches_characters_with_byte_offsets() {
        // C.UTF-8 GNU observations: uppercase equality includes sigma's two
        // lowercase forms, dotless i and long s, but not Kelvin/Ohm signs.
        let cases = [
            ("éÉ", Some(2)),
            ("Éé", Some(2)),
            ("Σσ", Some(2)),
            ("Σς", Some(2)),
            ("ςσ", Some(2)),
            ("Sſ", Some(1)),
            ("ſs", Some(2)),
            ("Iı", Some(1)),
            ("ıi", Some(2)),
            ("éaÉA", Some(3)),
            ("ſéSÉ", Some(4)),
            ("SÉſé", Some(3)),
            ("sΣſς", Some(3)),
            ("𐐀𐐨", Some(4)),
            ("kK", None),
            ("Kk", None),
            ("iİ", None),
            ("ßẞ", None),
            ("ωΩ", None),
            ("ab", None),
            ("éE", None),
            ("é", None),
            ("ſ", None),
        ];
        for (pattern, syntax) in [(r"^(.+)\1$", REG_EXTENDED), (r"^\(.\+\)\1$", 0)] {
            for flags in [
                syntax | REG_UTF8 | REG_ICASE,
                syntax | REG_UTF8 | REG_ICASE | REG_NOSUB,
            ] {
                let compiled = regex_compile_bytes(pattern.as_bytes(), flags).unwrap();
                for (input, capture_end) in cases {
                    for nmatch in [0, 3] {
                        let mut matches = vec![RegMatch::default(); nmatch];
                        assert_eq!(
                            regex_exec_bytes(&compiled, input.as_bytes(), &mut matches, 0),
                            if capture_end.is_some() {
                                0
                            } else {
                                REG_NOMATCH
                            },
                            "pattern={pattern:?}, input={input:?}, flags={flags}, nmatch={nmatch}"
                        );
                        if let Some(end) = capture_end
                            && nmatch > 0
                            && flags & REG_NOSUB == 0
                        {
                            assert_eq!(
                                (matches[0].rm_so, matches[0].rm_eo),
                                (0, input.len() as i32)
                            );
                            assert_eq!((matches[1].rm_so, matches[1].rm_eo), (0, end));
                            assert_eq!((matches[2].rm_so, matches[2].rm_eo), (-1, -1));
                        }
                    }
                }
            }
        }
        let flags = REG_EXTENDED | REG_UTF8 | REG_ICASE;
        for (pattern, input, expected) in [
            (r"^(s)\1(.)$", "ſS!", [(0, 4), (0, 2), (3, 4)]),
            (r"^(.+)\1(.)$", "ſéSÉ!", [(0, 8), (0, 4), (7, 8)]),
            (r"(.)\1", "xSſy", [(1, 4), (1, 2), (-1, -1)]),
            (r"^(.*)\1$", "", [(0, 0), (0, 0), (-1, -1)]),
        ] {
            let compiled = regex_compile_bytes(pattern.as_bytes(), flags).unwrap();
            let mut matches = [RegMatch::default(); 3];
            assert_eq!(
                regex_exec_bytes(&compiled, input.as_bytes(), &mut matches, 0),
                0
            );
            assert_eq!(matches.map(|m| (m.rm_so, m.rm_eo)), expected);
        }
        assert!(!compile_and_match(r"^(.)?\1$", "", flags));
    }

    #[test]
    fn backref_utf8_icase_respects_bounds_and_opaque_bytes() {
        let flags = REG_EXTENDED | REG_UTF8 | REG_ICASE;
        let compiled = regex_compile_bytes(br"(s)\1", flags).unwrap();
        let input = "é\0Sſ!".as_bytes();
        let mut matches = [RegMatch::default(); 2];
        assert_eq!(
            regex_exec_bytes_from(&compiled, input, 3, &mut matches, 0),
            0
        );
        assert_eq!((matches[0].rm_so, matches[0].rm_eo), (3, 6));
        assert_eq!((matches[1].rm_so, matches[1].rm_eo), (3, 4));
        // The bound cuts through the second character; no decoder may inspect
        // the remaining backing bytes to complete it.
        assert_eq!(
            regex_exec_bytes_from(&compiled, &input[..5], 3, &mut matches, 0),
            REG_NOMATCH
        );

        let opaque_cases: &[(&[u8], &[u8], bool)] = &[
            (b"^(\xff)\\1$", b"\xff\xff", true),
            (b"^(\xc3)\\1$", b"\xc3\xc3", true),
            (b"^(\xc9)\\1$", b"\xc9\xc9", true),
            (b"^(\xc9)\\1$", b"\xc9\xc3\x89", false),
            (b"^(s\xff)\\1$", b"s\xffS\xff", true),
            (b"^(\xc3\xa9\xff)\\1$", b"\xc3\xa9\xff\xc3\x89\xff", true),
            (b"^(s\xff)\\1$", b"s\xff\xc5\xbf\xff", true),
            (b"^(s\xff)\\1$", b"\xc5\xbf\xffS\xff", true),
            (b"^(\xffs)\\1$", b"\xffs\xff\xc5\xbf", true),
            (b"^(\xff\xc3\xa9)\\1$", b"\xff\xc3\xa9\xff\xc3\x89", true),
            (br"^(s)\1$", b"S\xc5", false),
            (br"^(.)\1$", b"\xc3\xa9\xa9", false),
        ];
        for &(pattern, input, expected) in opaque_cases {
            let compiled = regex_compile_bytes(pattern, flags).unwrap();
            assert_eq!(
                regex_exec_bytes(&compiled, input, &mut matches, 0) == 0,
                expected
            );
        }
        for flags in [
            REG_EXTENDED,
            REG_EXTENDED | REG_UTF8,
            REG_EXTENDED | REG_ICASE,
        ] {
            assert!(compile_and_match(r"^(é)\1$", "éé", flags));
            assert!(!compile_and_match(r"^(é)\1$", "éÉ", flags));
        }
        assert!(compile_and_match(
            r"^(a)\1$",
            "aA",
            REG_EXTENDED | REG_ICASE
        ));
    }

    #[test]
    fn backref_resource_errors_preserve_match_outputs() {
        let mut input = vec![b'a'; 40];
        input.push(b'b');
        for (pattern, syntax) in [
            (br"^\(a\|aa\)*\1$".as_slice(), 0),
            // The first alternative finds a short match; it must not be
            // published when finding the longest alternative exhausts work.
            (br"^\(a\)\1\|\(a\|aa\)*\2$".as_slice(), 0),
            (br"^(a|aa)*\1$".as_slice(), REG_EXTENDED),
        ] {
            for flags in [syntax, syntax | REG_NOSUB] {
                let compiled = regex_compile_bytes(pattern, flags).unwrap();
                let mut matches = [RegMatch {
                    rm_so: -7,
                    rm_eo: -9,
                }; 3];
                assert_eq!(
                    regex_exec_bytes(&compiled, &input, &mut matches, 0),
                    REG_ESPACE,
                    "pattern={pattern:?}, flags={flags}"
                );
                assert!(matches.iter().all(|m| (m.rm_so, m.rm_eo) == (-7, -9)));
                assert_eq!(regex_exec(&compiled, &input, &mut [], 0), REG_ESPACE);
                assert_eq!(
                    regex_exec_bytes_from(&compiled, &input, 0, &mut matches, 0),
                    REG_ESPACE
                );
                assert!(matches.iter().all(|m| (m.rm_so, m.rm_eo) == (-7, -9)));
                assert_eq!(
                    regex_is_match_bytes_checked(&compiled, &input, 0),
                    Err(REG_ESPACE)
                );
                assert_eq!(
                    regex_match_bounds_bytes_from_checked(&compiled, &input, 0, 0),
                    Err(REG_ESPACE)
                );
            }
        }
        // The multibyte comparison also consumes the shared execution budget.
        let input = format!("{}b", "é".repeat(40));
        for flags in [
            REG_EXTENDED | REG_UTF8 | REG_ICASE,
            REG_EXTENDED | REG_UTF8 | REG_ICASE | REG_NOSUB,
        ] {
            let compiled = regex_compile_bytes(r"^(é|éé)*\1$".as_bytes(), flags).unwrap();
            let mut matches = [RegMatch {
                rm_so: -7,
                rm_eo: -9,
            }; 2];
            assert_eq!(
                regex_exec_bytes(&compiled, input.as_bytes(), &mut matches, 0),
                REG_ESPACE
            );
            assert!(matches.iter().all(|m| (m.rm_so, m.rm_eo) == (-7, -9)));
            assert_eq!(
                regex_is_match_bytes_checked(&compiled, input.as_bytes(), 0),
                Err(REG_ESPACE)
            );
        }
    }

    #[test]
    fn long_epsilon_chains_preserve_matches_and_rejections() {
        for count in [255, 256, 257, 512] {
            let optional = "a?".repeat(count);
            for pattern in [format!("^{optional}b$"), format!("{optional}b")] {
                for flags in [REG_EXTENDED, REG_EXTENDED | REG_NOSUB] {
                    let compiled = regex_compile_bytes(pattern.as_bytes(), flags).unwrap();
                    for input in [b"b".as_slice(), b"aaab"] {
                        let mut matches = [RegMatch::default(); 1];
                        assert_eq!(
                            regex_exec_bytes(&compiled, input, &mut matches, 0),
                            0,
                            "count={count}, pattern={pattern:?}, flags={flags}, input={input:?}"
                        );
                        assert!(regex_is_match_bytes(&compiled, input, 0));
                        if flags & REG_NOSUB == 0 {
                            assert_eq!(
                                (matches[0].rm_so, matches[0].rm_eo),
                                (0, input.len() as i32)
                            );
                        }
                    }
                    assert!(!regex_is_match_bytes(&compiled, b"aaac", 0));
                }
            }
        }
    }

    #[test]
    fn long_epsilon_save_chains_preserve_capture_priority() {
        let groups = 300;
        let pattern = format!("^{}(a?)(a?)b$", "()".repeat(groups));
        let compiled = regex_compile_bytes(pattern.as_bytes(), REG_EXTENDED).unwrap();
        let mut matches = vec![RegMatch::default(); groups + 3];
        assert_eq!(regex_exec_bytes(&compiled, b"ab", &mut matches, 0), 0);
        assert_eq!((matches[0].rm_so, matches[0].rm_eo), (0, 2));
        for (index, matched) in matches[1..=groups].iter().enumerate() {
            assert_eq!(
                (matched.rm_so, matched.rm_eo),
                (0, 0),
                "empty group {index}"
            );
        }
        assert_eq!(
            (matches[groups + 1].rm_so, matches[groups + 1].rm_eo),
            (0, 1)
        );
        assert_eq!(
            (matches[groups + 2].rm_so, matches[groups + 2].rm_eo),
            (1, 1)
        );
    }

    #[test]
    fn long_epsilon_alternations_preserve_all_branches() {
        let pattern = format!("^({}b)$", "a|".repeat(300));
        let compiled = regex_compile_bytes(pattern.as_bytes(), REG_EXTENDED).unwrap();
        for input in [b"a".as_slice(), b"b"] {
            let mut matches = [RegMatch::default(); 2];
            assert_eq!(regex_exec_bytes(&compiled, input, &mut matches, 0), 0);
            assert_eq!((matches[0].rm_so, matches[0].rm_eo), (0, 1));
            assert_eq!((matches[1].rm_so, matches[1].rm_eo), (0, 1));
            assert!(regex_is_match_bytes(&compiled, input, 0));
        }
        assert!(!regex_is_match_bytes(&compiled, b"c", 0));
    }

    /// Empty/nullable quantified-group submatch offsets must record the
    /// PARTICIPATING empty span [p,p] like glibc, not drop to [-1,-1], while a
    /// trailing empty iteration must NOT overwrite a non-empty capture (the
    /// `..(b*)+` case that regressed a prior naive fix). bd-1djvkw. Expected
    /// offsets captured from host glibc.
    #[test]
    fn empty_iter_submatch_offsets_match_glibc() {
        // (pattern, input, [(group, so, eo) ...]) — REG_EXTENDED.
        type SubmatchCase = (&'static str, &'static str, &'static [(usize, i32, i32)]);
        let cases: &[SubmatchCase] = &[
            (".()*a", "ba", &[(0, 0, 2), (1, 1, 1)]),
            ("(a?)*", ".baaa", &[(0, 0, 0), (1, 0, 0)]),
            ("(a*)*b?", "b", &[(0, 0, 1), (1, 0, 0)]),
            ("((a?b?))*", "", &[(0, 0, 0), (1, 0, 0), (2, 0, 0)]),
            ("a(a*)*", ".ab", &[(0, 1, 2), (1, 2, 2)]),
            ("((a*)*a)", "abaaa", &[(0, 0, 1), (1, 0, 1), (2, 0, 0)]),
            // Trailing empty iteration must keep the non-empty capture [2,4].
            ("..(b*)+", "aabba", &[(0, 0, 4), (1, 2, 4)]),
        ];
        for &(pat, inp, expect) in cases {
            let (matched, subs) = compile_and_submatch(pat, inp, REG_EXTENDED);
            assert!(matched, "pattern {pat:?} on {inp:?} should match");
            for &(g, so, eo) in expect {
                assert_eq!(
                    subs[g],
                    (so, eo),
                    "pattern {pat:?} on {inp:?}: group {g} = {:?}, want ({so},{eo})",
                    subs[g]
                );
            }
        }
    }

    /// REG_UTF8 (a UTF-8 LC_CTYPE at regcomp): one whole character per `.`,
    /// bracket, `\w`; invalid bytes never match `.` or a nonmatching list;
    /// ICASE by towupper equality. Expected bounds captured from host glibc
    /// 2.43 under C.UTF-8 (tests/integration/fixture_regex_utf8.c).
    #[test]
    fn utf8_patterns_match_whole_characters_like_glibc() {
        fn bounds(pat: &[u8], input: &[u8], cflags: i32) -> Option<(i32, i32, i32, i32)> {
            let compiled = regex_compile_bytes(pat, cflags | REG_UTF8).unwrap();
            let mut m = [RegMatch::default(); 2];
            (regex_exec_bytes(&compiled, input, &mut m, 0) == 0)
                .then(|| (m[0].rm_so, m[0].rm_eo, m[1].rm_so, m[1].rm_eo))
        }
        const E: i32 = REG_EXTENDED;
        type Utf8Case<'a> = (&'a [u8], &'a [u8], i32, Option<(i32, i32)>);
        let cases: &[Utf8Case<'_>] = &[
            (b".", "é".as_bytes(), E, Some((0, 2))),
            (b"^.$", "é".as_bytes(), E, Some((0, 2))),
            (b"^..$", "é".as_bytes(), E, None),
            (b".$", "aé".as_bytes(), E, Some((1, 3))),
            (b"[[:lower:]]", "é".as_bytes(), E, Some((0, 2))),
            (b"[[:upper:]]", "xÉ".as_bytes(), E, Some((1, 3))),
            (b"[[:alpha:]]+", "1été!".as_bytes(), E, Some((1, 6))),
            (b"[^a]", "é".as_bytes(), E, Some((0, 2))),
            ("é*".as_bytes(), "ééx".as_bytes(), E, Some((0, 4))),
            ("^é\\{2\\}$".as_bytes(), "éé".as_bytes(), 0, Some((0, 4))),
            ("[é]".as_bytes(), "xé".as_bytes(), E, Some((1, 3))),
            (b"\\w+", "été x".as_bytes(), E, Some((0, 5))),
            (b"\\bt", "ét".as_bytes(), E, None),
            (b"\\W", "é-".as_bytes(), E, Some((2, 3))),
            ("É".as_bytes(), "é".as_bytes(), E | REG_ICASE, Some((0, 2))),
            (b".", b"\xff", E, None),
            (b"a.b", b"a\xffb", E, None),
            (b"a..b", "aéb".as_bytes(), E, None),
            (b"[^x]", b"\xff", E, None),
            (b"\xa9", "é".as_bytes(), E, Some((1, 2))),
            ("€.".as_bytes(), "€😀".as_bytes(), E, Some((0, 7))),
            (b"x*", "é".as_bytes(), E, Some((0, 0))),
            // `prefix.*suffix` closed form: only over valid UTF-8.
            (b"a.*b", "xaébéb!".as_bytes(), E, Some((1, 8))),
            (b"a.*b", b"a\xffb", E, None),
            (b"a.*b", b"ab\xffab", E, Some((0, 2))),
            // µ (U+00B5), Μ (U+039C) and μ (U+03BC) share an uppercase; the
            // Ohm sign (U+2126) uppercases to itself, so ω does not match it.
            ("µ".as_bytes(), "μ".as_bytes(), E | REG_ICASE, Some((0, 2))),
            ("ω".as_bytes(), "\u{2126}".as_bytes(), E | REG_ICASE, None),
            (b"s", "ſ".as_bytes(), E | REG_ICASE, Some((0, 2))),
            (b"[s]", "ſ".as_bytes(), E | REG_ICASE, Some((0, 2))),
            ("ı".as_bytes(), b"I", E | REG_ICASE, Some((0, 1))),
        ];
        for &(pat, input, cflags, want) in cases {
            let got = bounds(pat, input, cflags).map(|(so, eo, _, _)| (so, eo));
            assert_eq!(got, want, "pattern {pat:?} on {input:?}");
        }
        // A backreference repeats the whole captured character.
        assert_eq!(bounds(b"(.)\\1", "éé".as_bytes(), E), Some((0, 4, 0, 2)));
        // Without REG_UTF8 the same patterns stay byte-oriented.
        let compiled = regex_compile_bytes(b"^.$", E).unwrap();
        let mut m = [RegMatch::default(); 1];
        assert_eq!(
            regex_exec_bytes(&compiled, "é".as_bytes(), &mut m, 0),
            REG_NOMATCH
        );
    }

    #[test]
    fn cstring_exec_stops_at_embedded_nul() {
        let compiled = regex_compile(b"c", REG_EXTENDED).unwrap();
        let mut matches = [RegMatch::default(); 2];
        assert_eq!(
            regex_exec(&compiled, b"ab\0c", &mut matches, 0),
            REG_NOMATCH
        );
        assert_eq!(regex_match_bounds(&compiled, b"ab\0c", 0), None);
    }

    #[test]
    fn byte_exec_preserves_embedded_nul_bytes() {
        let compiled = regex_compile(b"c", REG_EXTENDED).unwrap();
        let mut matches = [RegMatch::default(); 2];
        assert_eq!(regex_exec_bytes(&compiled, b"ab\0c", &mut matches, 0), 0);
        assert_eq!(matches[0].rm_so, 3);
        assert_eq!(matches[0].rm_eo, 4);
        assert_eq!(
            regex_match_bounds_bytes(&compiled, b"ab\0c", 0),
            Some((3, 4))
        );
    }

    #[test]
    fn cstring_compile_truncates_pattern_at_embedded_nul() {
        let compiled = regex_compile(b"c\0d", REG_EXTENDED).unwrap();
        assert_eq!(
            regex_match_bounds_bytes(&compiled, b"xc\0dy", 0),
            Some((1, 2))
        );
    }

    #[test]
    fn byte_compile_preserves_embedded_nul_bytes() {
        let compiled = regex_compile_bytes(b"c\0d", REG_EXTENDED).unwrap();
        let mut matches = [RegMatch::default(); 2];
        assert_eq!(regex_exec_bytes(&compiled, b"xc\0dy", &mut matches, 0), 0);
        assert_eq!(matches[0].rm_so, 1);
        assert_eq!(matches[0].rm_eo, 4);
        assert_eq!(
            regex_match_bounds_bytes(&compiled, b"xc\0dy", 0),
            Some((1, 4))
        );
    }

    #[test]
    fn literal_match() {
        assert!(compile_and_match("hello", "hello world", REG_EXTENDED));
        assert!(compile_and_match("world", "hello world", REG_EXTENDED));
        assert!(!compile_and_match("xyz", "hello world", REG_EXTENDED));
    }

    #[test]
    fn dot_matches_any() {
        assert!(compile_and_match("h.llo", "hello", REG_EXTENDED));
        assert!(compile_and_match("h..lo", "hello", REG_EXTENDED));
        assert!(!compile_and_match("h...lo", "hello", REG_EXTENDED));
    }

    #[test]
    fn anchors() {
        assert!(compile_and_match("^hello", "hello world", REG_EXTENDED));
        assert!(!compile_and_match("^world", "hello world", REG_EXTENDED));
        assert!(compile_and_match("world$", "hello world", REG_EXTENDED));
        assert!(!compile_and_match("hello$", "hello world", REG_EXTENDED));
        assert!(compile_and_match(
            "^hello world$",
            "hello world",
            REG_EXTENDED
        ));
    }

    #[test]
    fn star_quantifier() {
        assert!(compile_and_match("ab*c", "ac", REG_EXTENDED));
        assert!(compile_and_match("ab*c", "abc", REG_EXTENDED));
        assert!(compile_and_match("ab*c", "abbbbc", REG_EXTENDED));
        assert!(!compile_and_match("ab*c", "abbbbd", REG_EXTENDED));
    }

    #[test]
    fn plus_quantifier() {
        assert!(!compile_and_match("ab+c", "ac", REG_EXTENDED));
        assert!(compile_and_match("ab+c", "abc", REG_EXTENDED));
        assert!(compile_and_match("ab+c", "abbbbc", REG_EXTENDED));
    }

    #[test]
    fn question_quantifier() {
        assert!(compile_and_match("ab?c", "ac", REG_EXTENDED));
        assert!(compile_and_match("ab?c", "abc", REG_EXTENDED));
        assert!(!compile_and_match("ab?c", "abbc", REG_EXTENDED));
    }

    #[test]
    fn alternation() {
        assert!(compile_and_match("cat|dog", "I have a cat", REG_EXTENDED));
        assert!(compile_and_match("cat|dog", "I have a dog", REG_EXTENDED));
        assert!(!compile_and_match("cat|dog", "I have a fish", REG_EXTENDED));
    }

    #[test]
    fn character_class() {
        assert!(compile_and_match("[abc]", "a", REG_EXTENDED));
        assert!(compile_and_match("[abc]", "b", REG_EXTENDED));
        assert!(!compile_and_match("[abc]", "d", REG_EXTENDED));
        assert!(compile_and_match("[a-z]", "m", REG_EXTENDED));
        assert!(!compile_and_match("[a-z]", "M", REG_EXTENDED));
    }

    #[test]
    fn negated_character_class() {
        assert!(!compile_and_match("[^abc]", "a", REG_EXTENDED));
        assert!(compile_and_match("[^abc]", "d", REG_EXTENDED));
    }

    #[test]
    fn first_byte_prefilter_preserves_match_positions() {
        // Each case exercises the unanchored search where the first-byte
        // prefilter skips non-candidate starts. The whole-match offsets must be
        // identical to a full scan: match at start / middle / not-at-all, plus
        // char-class / plus / negated-class / backref leading bytes.
        let cases: &[BorrowedRegexCase<'_>] = &[
            ("abc", "abcxx", Some((0, 3))),      // at start
            ("abc", "xxabcxx", Some((2, 5))),    // skip to candidate in the middle
            ("abc", "xxxxxxxx", None),           // absent -> skip everything
            ("abc", "ababcab", Some((2, 5))),    // false candidate at 0, real at 2
            ("[xy]z", "aazbxz", Some((4, 6))),   // char-class first byte
            ("a+b", "cccaaab", Some((3, 7))),    // plus-leading
            ("[^abc]d", "xxbdyd", Some((4, 6))), // negated class (prefilter=any)
            ("xyz", "", None),                   // empty input
        ];
        for &(pat, input, expected) in cases {
            let (matched, subs) = compile_and_submatch(pat, input, REG_EXTENDED);
            let got = if matched { Some(subs[0]) } else { None };
            assert_eq!(got, expected, "pattern {pat:?} on input {input:?}");
        }
    }

    #[test]
    fn icase_first_byte_prefilter_folds_case() {
        // The case-folded first-byte prefilter must not skip a start whose byte
        // is the opposite case of the pattern's first literal.
        let icase = REG_EXTENDED | REG_ICASE;
        let cases: &[BorrowedRegexCase<'_>] = &[
            ("abc", "xxABCxx", Some((2, 5))), // upper input, lower pattern
            ("ABC", "xxabcxx", Some((2, 5))), // lower input, upper pattern
            ("abc", "xxAbCxx", Some((2, 5))), // mixed
            ("abc", "xxxyzxx", None),         // absent
            ("a+b", "cccAAAB", Some((3, 7))), // folded plus-leading
        ];
        for &(pat, input, expected) in cases {
            let (matched, subs) = compile_and_submatch(pat, input, icase);
            let got = if matched { Some(subs[0]) } else { None };
            assert_eq!(got, expected, "icase pattern {pat:?} on input {input:?}");
        }
    }

    #[test]
    fn membership_prescan_preserves_results_on_large_inputs() {
        // Inputs > the prescan threshold (256) so the single-pass membership
        // guard fires. `.`/`*`-leading patterns have no prefilter, so this is
        // exactly the path the prescan must keep correct: no-match returns None
        // in one pass; a real match (incl. at the very end) still falls through
        // to the exact search and reports identical bounds.
        let big = 600usize;
        let a_run: String = core::iter::repeat_n('a', big).collect();
        let cases: &[OwnedRegexCase<'_>] = &[
            (".*x", a_run.clone(), None), // no-match, prescan rules out
            (".*x", format!("{a_run}x"), Some((0, big as i32 + 1))), // match at end
            ("a*z", a_run.clone(), None), // greedy no-match
            ("[bc]+", a_run.clone(), None), // class, none present
            (
                "a",
                format!("{}a{}", "b".repeat(300), "b".repeat(300)),
                Some((300, 301)),
            ), // match mid
        ];
        for (pat, input, expected) in cases {
            let (matched, subs) = compile_and_submatch(pat, input, REG_EXTENDED);
            let got = if matched { Some(subs[0]) } else { None };
            assert_eq!(
                got,
                *expected,
                "prescan pattern {pat:?} on len-{} input",
                input.len()
            );
        }
    }

    #[test]
    fn nosub_prefilter_dfa_preserves_closure_membership() {
        let flags = REG_EXTENDED | REG_NOSUB;
        let matching = regex_compile(b"a*a*a*a*a*a*a*a*b", flags).unwrap();
        assert!(matching.nosub_prefilter_dfa.is_some());
        let mut no_matches: [RegMatch; 0] = [];
        assert_eq!(
            regex_exec(
                &matching,
                b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab",
                &mut no_matches,
                0,
            ),
            0
        );

        // Both mandatory bytes are present, so the required-byte reject cannot
        // answer this case; the cached DFA must prove the ordering mismatch.
        let nonmatching = regex_compile(b"a*a*a*a*a*a*a*a*ab", flags).unwrap();
        assert!(nonmatching.nosub_prefilter_dfa.is_some());
        assert_eq!(
            regex_exec(&nonmatching, b"ba", &mut no_matches, 0),
            REG_NOMATCH
        );

        // The compile budget is a performance guard, never a new rejection:
        // an oversized but valid pattern keeps the established engine.
        let oversized_pattern = format!("{}b", "a?".repeat(130));
        let oversized = regex_compile(oversized_pattern.as_bytes(), flags).unwrap();
        assert!(oversized.nosub_prefilter_dfa.is_none());
        assert_eq!(regex_exec(&oversized, b"b", &mut no_matches, 0), 0);
    }

    #[test]
    fn case_insensitive() {
        assert!(compile_and_match(
            "hello",
            "HELLO",
            REG_EXTENDED | REG_ICASE
        ));
        assert!(compile_and_match(
            "HELLO",
            "hello",
            REG_EXTENDED | REG_ICASE
        ));
    }

    #[test]
    fn submatch_groups() {
        let (matched, subs) = compile_and_submatch("(foo)(bar)", "foobar", REG_EXTENDED);
        assert!(matched);
        assert_eq!(subs[0], (0, 6)); // whole match
        assert_eq!(subs[1], (0, 3)); // group 1
        assert_eq!(subs[2], (3, 6)); // group 2
    }

    #[test]
    fn brace_quantifier() {
        assert!(compile_and_match("a{3}", "aaa", REG_EXTENDED));
        assert!(!compile_and_match("a{3}", "aa", REG_EXTENDED));
        assert!(compile_and_match("a{2,4}", "aaa", REG_EXTENDED));
        assert!(compile_and_match("a{2,}", "aaaaaaa", REG_EXTENDED));
    }

    #[test]
    fn posix_class() {
        assert!(compile_and_match("[[:digit:]]", "5", REG_EXTENDED));
        assert!(!compile_and_match("[[:digit:]]", "a", REG_EXTENDED));
        assert!(compile_and_match("[[:alpha:]]", "Z", REG_EXTENDED));
        assert!(!compile_and_match("[[:alpha:]]", "5", REG_EXTENDED));
    }

    #[test]
    fn bre_basic() {
        // BRE: no REG_EXTENDED
        assert!(compile_and_match("hello", "hello", 0));
        assert!(compile_and_match("h.llo", "hello", 0));
        assert!(compile_and_match("ab*c", "abbc", 0));
    }

    #[test]
    fn bre_backreferences_match_captured_text() {
        let (matched, subs) = compile_and_submatch("\\(ab*\\)c\\1", "zzabbcabb", 0);
        assert!(matched);
        assert_eq!(subs[0], (2, 9));
        assert_eq!(subs[1], (2, 5));

        assert!(compile_and_match("\\(a\\)\\1", "aa", 0));
        assert!(!compile_and_match("\\(a\\)\\1", "ab", 0));
    }

    #[test]
    fn bre_invalid_backreferences_fail_at_compile_time() {
        assert_eq!(regex_compile(b"\\1", 0).unwrap_err(), REG_ESUBREG);
        assert_eq!(regex_compile(b"\\(a\\)\\2", 0).unwrap_err(), REG_ESUBREG);
    }

    #[test]
    fn bre_caret_dollar_are_literal_when_not_anchoring() {
        // POSIX BRE: `^`/`$` are literals except at anchor positions.
        assert!(compile_and_match("a^b", "a^b", 0));
        assert!(compile_and_match("a$b", "a$b", 0));
        assert!(!compile_and_match("a^b", "axb", 0));
        // Still anchors at the ends of the BRE.
        assert!(compile_and_match("^ab", "abc", 0));
        assert!(compile_and_match("bc$", "abc", 0));
        // Anchor positions inside subexpressions.
        assert!(compile_and_match("\\(^a\\)", "abc", 0));
        // In ERE, `^`/`$` are always anchors, so `a^b` cannot match.
        assert!(!compile_and_match("a^b", "a^b", REG_EXTENDED));
    }

    #[test]
    fn brace_interval_edges() {
        // GNU extension: `{,m}` means `{0,m}` — the longest match is "aaa".
        let (ok, subs) = compile_and_submatch("a{,3}", "aaaaa", REG_EXTENDED);
        assert!(ok);
        assert_eq!(subs[0], (0, 3));
        assert!(compile_and_match("a{,3}", "", REG_EXTENDED));
        // A malformed brace is REG_EBRACE; empty `{}` is REG_BADBR.
        assert_eq!(regex_compile(b"a{", REG_EXTENDED).unwrap_err(), REG_EBRACE);
        assert_eq!(regex_compile(b"a{}", REG_EXTENDED).unwrap_err(), REG_BADBR);
        // An interval bound past RE_DUP_MAX is rejected (REG_BADBR).
        assert_eq!(
            regex_compile(b"a{32768}", REG_EXTENDED).unwrap_err(),
            REG_BADBR
        );
        assert!(regex_compile(b"a{32767}", REG_EXTENDED).is_ok());
    }

    #[test]
    fn error_codes() {
        // Messages mirror glibc's __re_error_msgid byte-for-byte
        // (conformance_diff_regerror gates this vs the live host).
        assert_eq!(regex_error(REG_NOMATCH), "No match");
        assert_eq!(regex_error(REG_BADPAT), "Invalid regular expression");
        assert_eq!(regex_error(REG_EBRACK), "Unmatched [, [^, [:, [., or [=");
        assert_eq!(regex_error(REG_ECOLLATE), "Invalid collation character");
        assert_eq!(regex_error(REG_EEND), "Premature end of regular expression");
        assert_eq!(regex_error(REG_ERPAREN), "Unmatched ) or \\)");
    }

    #[test]
    fn newline_handling() {
        // With REG_NEWLINE, ^ and $ match at newlines
        assert!(compile_and_match(
            "^world",
            "hello\nworld",
            REG_EXTENDED | REG_NEWLINE
        ));
        assert!(compile_and_match(
            "hello$",
            "hello\nworld",
            REG_EXTENDED | REG_NEWLINE
        ));
    }

    #[test]
    fn newline_anchor_moves_anchors_but_not_dot() {
        // GNU newline_anchor (sed `s///M`): `^`/`$` match at `\n`, but `.` and
        // nonmatching lists still match `\n` (unlike REG_NEWLINE).
        let f = REG_NEWLINE_ANCHOR;
        let bounds = |pat: &[u8], input: &[u8], cflags: i32, from: usize| {
            let re = regex_compile_bytes(pat, cflags).unwrap();
            regex_match_bounds_bytes_from(&re, input, from, 0)
        };
        assert_eq!(bounds(b"^b", b"foo\nbar", f, 1), Some((4, 5)));
        assert_eq!(bounds(b"^b", b"foo\nbar", 0, 1), None);
        assert_eq!(bounds(b"o$", b"foo\nbar", f, 0), Some((2, 3)));
        assert_eq!(bounds(b"o.b", b"foo\nbar", f, 0), Some((2, 5)));
        assert_eq!(bounds(b"o[^x]b", b"foo\nbar", f, 0), Some((2, 5)));
        assert_eq!(bounds(b"o.b", b"foo\nbar", REG_NEWLINE, 0), None);
        // `^foo` literal fast path must not pin the match to position 0.
        assert_eq!(bounds(b"^bar", b"foo\nbar", f, 0), Some((4, 7)));
        // Backreference patterns run on the backtracking VM.
        assert_eq!(bounds(b"^\\(b\\)a", b"ab\nba", f, 0), Some((3, 5)));
        assert_eq!(bounds(b"^\\(b\\)\\1", b"ab\nbb", f, 0), Some((3, 5)));
        assert_eq!(bounds(b"^\\(b\\)\\1", b"ab\nbb", 0, 0), None);
    }

    #[test]
    fn backref_patterns_give_earlier_repeats_greedy_priority() {
        // Expected spans are glibc 2.39 regexec output (sed's dc.sed looped
        // forever when `0*` matched empty and `\2` took the leading zero).
        let groups = |pat: &[u8], input: &[u8]| {
            let re = regex_compile_bytes(pat, 0).unwrap();
            let mut m = vec![RegMatch::default(); re.num_regs()];
            assert_eq!(regex_exec_bytes_from(&re, input, 0, &mut m, 0), 0);
            m.iter().map(|r| (r.rm_so, r.rm_eo)).collect::<Vec<_>>()
        };
        assert_eq!(
            groups(
                b"~\\(-*\\)\\1\\(-*\\);0*\\([^;]*[0-9]\\)[^~]*",
                b"~;020.02;0~"
            ),
            [(0, 10), (1, 1), (1, 1), (3, 8)]
        );
        assert_eq!(
            groups(b"\\(a*\\)\\1;0*\\([^;]*[0-9]\\)[^~]*", b";020.02;0~"),
            [(0, 9), (0, 0), (2, 7)]
        );
        assert_eq!(
            groups(b"\\(a*\\)\\1;0*\\([0-9]*\\)", b";0202"),
            [(0, 5), (0, 0), (2, 5)]
        );
        assert_eq!(
            groups(b"\\(a\\)\\1*b*\\(b*\\)", b"abbb"),
            [(0, 4), (0, 1), (4, 4)]
        );
        assert_eq!(
            groups(b"\\(x*\\)\\1a*\\(a*\\)", b"aaa"),
            [(0, 3), (0, 0), (3, 3)]
        );
        // An empty backreference satisfies a counted minimum (sed misc.pl `factor`).
        assert_eq!(
            groups(b"^\\(a*\\)\\1\\{9\\}\\(a\\{0,9\\}\\)\\([0-9]*\\)", b"a1;"),
            [(0, 2), (0, 0), (0, 1), (1, 2)]
        );
    }

    #[test]
    fn ere_backrefs_anchor_repeats_and_interval_errors_match_glibc() {
        // Error codes are glibc 2.39 regcomp(REG_EXTENDED) results.
        let err = |p: &[u8]| regex_compile(p, REG_EXTENDED).err();
        assert_eq!(err(b"a{1"), Some(REG_EBRACE));
        assert_eq!(err(b"a{1,"), Some(REG_EBRACE));
        assert_eq!(err(b"a{1x"), Some(REG_EBRACE));
        assert_eq!(err(b"a{x}"), Some(REG_BADBR));
        assert_eq!(err(b"a{}"), Some(REG_BADBR));
        assert_eq!(err(b"a{2,1}"), Some(REG_BADBR));
        assert_eq!(err(b"a{1,2,3}"), Some(REG_BADBR));
        assert_eq!(err(b"^*a"), Some(REG_BADRPT));
        assert_eq!(err(b"x$*"), Some(REG_BADRPT));
        assert_eq!(err(b"(|*a)"), Some(REG_BADRPT));
        // `\N` is a backreference in ERE too (glibc: `(a)\1` matches "aa").
        assert!(compile_and_match("(a)\\1", "xaa", REG_EXTENDED));
        assert!(!compile_and_match("(a)\\1", "xa1", REG_EXTENDED));
        assert_eq!(err(b"(a)\\2"), Some(REG_ESUBREG));
        // BRE without a group is ESUBREG; `a**` is BADRPT in POSIX BRE.
        assert_eq!(regex_compile(b"(a)\\1", 0).err(), Some(REG_ESUBREG));
        assert_eq!(regex_compile(b"a**", 0).err(), Some(REG_BADRPT));
        // Unmatched close paren: literal in POSIX ERE, ERPAREN in BRE (glibc's
        // regcomp then reports it as EPAREN; the ABI maps it).
        assert!(compile_and_match("a)", "xa)", REG_EXTENDED));
        assert_eq!(regex_compile(b"a\\)", 0).err(), Some(REG_ERPAREN));
        assert_eq!(regex_compile(b"\\)", 0).err(), Some(REG_ERPAREN));
        // BRE interval errors, as glibc regcomp.
        assert_eq!(regex_compile(b"a\\{1a\\}", 0).err(), Some(REG_BADBR));
        assert_eq!(regex_compile(b"a\\{1,x", 0).err(), Some(REG_EBRACE));
        // A BRE `\{` with nothing to repeat is BADRPT under POSIX regcomp...
        assert_eq!(regex_compile(b"\\{1\\}", 0).err(), Some(REG_BADRPT));
        assert_eq!(regex_compile(b"^\\{1\\}", 0).err(), Some(REG_BADRPT));
        // ...and literal text without RE_CONTEXT_INVALID_DUP (coreutils expr).
        assert!(compile_and_match("^\\{1\\}", "{1}", REG_DUP_STACKS));
        // Syntax 0 (no RE_BK_PLUS_QM): `+`/`?` repeat, `\+` is literal.
        assert!(compile_and_match("\\._+", "x.__", REG_PLUS_QM_OPS));
        assert!(!compile_and_match("a\\+", "aa", REG_PLUS_QM_OPS));
        assert!(compile_and_match("a\\+", "a+", REG_PLUS_QM_OPS));
    }

    #[test]
    fn gnu_syntax_flags_follow_glibc() {
        let first = |p: &[u8], cflags: i32, s: &[u8]| {
            let re = regex_compile_bytes(p, REG_EXTENDED | cflags).unwrap();
            regex_match_bounds_bytes_from(&re, s, 0, 0).map(|(so, _)| so)
        };
        let s = b"xa{1aa*a1";
        // egrep (RE_CONTEXT_INDEP_OPS): an operator with nothing to repeat is dropped.
        assert_eq!(first(b"*a", REG_CONTEXT_INDEP_OPS, s), Some(1));
        assert_eq!(first(b"{1", REG_CONTEXT_INDEP_OPS, s), Some(3));
        assert_eq!(first(b"a|*b", REG_CONTEXT_INDEP_OPS, s), Some(1));
        // RE_INVALID_INTERVAL_ORD: a malformed interval is literal text...
        assert_eq!(first(b"a{1", REG_INVALID_INTERVAL_ORD, s), Some(1));
        // ...but `{}` and `{1,2,3}` stay errors.
        assert!(regex_compile_bytes(b"a{}", REG_EXTENDED | REG_INVALID_INTERVAL_ORD).is_err());
        assert!(regex_compile_bytes(b"a{1,2,3}", REG_EXTENDED | REG_INVALID_INTERVAL_ORD).is_err());
        // awk: leading operators literal, no intervals, no backreferences.
        assert_eq!(first(b"*a", REG_LEADING_OPS_LITERAL, s), Some(6));
        assert_eq!(first(b"a{1", REG_NO_INTERVALS, s), Some(1));
        assert_eq!(first(b"(a)\\1", REG_NO_BK_REFS, s), Some(7));
        // grep/egrep: a newline separates alternatives.
        assert_eq!(first(b"zz\na", REG_NEWLINE_ALT, s), Some(1));
        // grep BRE: `a**` stacks.
        assert!(regex_compile_bytes(b"a**", REG_DUP_STACKS).is_ok());
    }

    /// Without RE_CHAR_CLASSES (m4's Emacs syntax) `[:` in a bracket is two
    /// literal characters; with classes, a `[:` never closed by `:]` is an
    /// unmatched bracket. Expected values measured on glibc 2.43
    /// (re_compile_pattern + re_search over "ab:c x:y abc]d").
    #[test]
    fn char_classes_follow_the_gnu_syntax() {
        let subject = b"ab:c x:y abc]d";
        let re = regex_compile_bytes(b"[^][:]*", REG_NO_CHAR_CLASSES).unwrap();
        assert_eq!(
            regex_match_bounds_bytes_from(&re, subject, 0, 0),
            Some((0, 2))
        );
        let re = regex_compile_bytes(
            br"^\(.\)[ \t]*\(::\)\?\([^][:]\|:[^:]\)*",
            REG_NO_CHAR_CLASSES,
        )
        .unwrap();
        assert_eq!(
            regex_match_bounds_bytes_from(&re, subject, 0, 0),
            Some((0, 12))
        );
        assert_eq!(regex_compile_bytes(b"[^][:]*", 0).err(), Some(REG_EBRACK));
        assert_eq!(
            regex_compile_bytes(b"[^][:]*", REG_EXTENDED).err(),
            Some(REG_EBRACK)
        );
        assert_eq!(
            regex_compile_bytes(br"\([^][:]\|:[^:]\)*", 0).err(),
            Some(REG_ECTYPE)
        );
        // Classes still work where the syntax has them.
        let re = regex_compile_bytes(b"[[:alpha:]]*", 0).unwrap();
        assert_eq!(
            regex_match_bounds_bytes_from(&re, subject, 0, 0),
            Some((0, 2))
        );
    }

    /// The remaining GNU syntax bits re_compile_pattern honours. Expected
    /// bounds are glibc 2.43's re_search results on the same subject (probe
    /// scratch resynmx.c: AWK, EMACS and POSIX_MINIMAL_BASIC syntaxes).
    #[test]
    fn gnu_syntax_bits_empty_ranges_list_escapes_gnu_ops_limited_ops() {
        let subject = b"xx aab a^b a$b ]x a-z 22 b\naab}a{,2} *a +a a.c aa x:y a]";
        let bounds = |pat: &[u8], cflags: i32| {
            let re = regex_compile_bytes(pat, cflags).unwrap();
            regex_match_bounds_bytes_from(&re, subject, 0, 0)
        };
        // Without RE_NO_EMPTY_RANGES `[z-a]` is empty, not "Invalid range end".
        assert_eq!(regex_compile_bytes(b"[z-a]", 0).err(), Some(REG_ERANGE));
        assert_eq!(bounds(b"[z-a]", REG_EMPTY_RANGES), None);
        assert_eq!(bounds(b"x[z-a]*x", REG_EMPTY_RANGES), Some((0, 2)));
        // RE_BACKSLASH_ESCAPE_IN_LISTS: `\` quotes the next member.
        assert_eq!(bounds(br"[\]]x", REG_BACKSLASH_IN_LISTS), Some((15, 17)));
        let awk = REG_EXTENDED | REG_BACKSLASH_IN_LISTS;
        assert_eq!(bounds(br"[a\-z]+", awk), Some((3, 5)));
        assert_eq!(bounds(br"[a\-z]+", REG_EXTENDED), Some((0, 2)));
        // RE_NO_GNU_OPS: the GNU escapes are the plain characters.
        assert_eq!(bounds(br"\wb", REG_NO_GNU_OPS), None);
        assert_eq!(bounds(br"\Wb", REG_NO_GNU_OPS), None);
        assert_eq!(bounds(br"\sb", REG_NO_GNU_OPS), None);
        assert_eq!(bounds(br"\wb", 0), Some((4, 6)));
        let re = regex_compile_bytes(br"\<w\>\b", REG_NO_GNU_OPS).unwrap();
        assert_eq!(
            regex_match_bounds_bytes_from(&re, b"a<w>b", 0, 0),
            Some((1, 5))
        );
        // RE_LIMITED_OPS: BRE `\|`, `\+`, `\?` are the plain characters.
        assert_eq!(bounds(br"x\|^a", REG_LIMITED_OPS), None);
        assert_eq!(bounds(br"a\+", REG_LIMITED_OPS), None);
        assert_eq!(bounds(br"a\?", REG_LIMITED_OPS), None);
        assert_eq!(bounds(br"a\|b", REG_LIMITED_OPS), None);
        assert_eq!(bounds(br"a\|b", 0), Some((3, 4)));
        let re = regex_compile_bytes(br"a\+b\?c\|d", REG_LIMITED_OPS).unwrap();
        assert_eq!(
            regex_match_bounds_bytes_from(&re, b"a+b?c|d", 0, 0),
            Some((0, 7))
        );
    }

    #[test]
    fn dot_nul_lets_dot_match_nul_byte() {
        let bounds = |pat: &[u8], cflags: i32| {
            let re = regex_compile_bytes(pat, cflags).unwrap();
            regex_match_bounds_bytes_from(&re, b"\0x", 0, 0)
        };
        assert_eq!(bounds(b"^.", 0), None);
        assert_eq!(bounds(b"^.", REG_DOT_NUL), Some((0, 1)));
        // Backtracking VM (backreference forces it).
        assert_eq!(bounds(b"^\\(.\\)\\1*x", 0), None);
        assert_eq!(bounds(b"^\\(.\\)\\1*x", REG_DOT_NUL), Some((0, 2)));
    }

    #[test]
    fn empty_pattern() {
        assert!(compile_and_match("", "hello", REG_EXTENDED));
        assert!(compile_and_match("", "", REG_EXTENDED));
    }

    #[test]
    fn escaped_metachar() {
        assert!(compile_and_match("a\\.b", "a.b", REG_EXTENDED));
        assert!(!compile_and_match("a\\.b", "axb", REG_EXTENDED));
    }

    #[test]
    fn complexity_certificate_marks_linear_patterns() {
        let compiled = regex_compile(b"(foo|bar)+baz", REG_EXTENDED).unwrap();
        let certificate = compiled.complexity_certificate();
        assert_eq!(certificate.complexity, RegexComplexityClass::Linear);
        assert_eq!(certificate.risk_reason, None);
        assert!(certificate.estimated_nfa_states > 0);
        assert!(certificate.pattern_hash != 0);
    }

    #[test]
    fn complexity_certificate_marks_risky_patterns_without_rejecting_them() {
        let cases = [
            (b"(a+)+$".as_slice(), RegexRiskReason::NestedUnboundedRepeat),
            (
                b"(a|aa)+$".as_slice(),
                RegexRiskReason::AmbiguousRepeatedAlternation,
            ),
            (b"(a?)+$".as_slice(), RegexRiskReason::NullableRepeatedTerm),
        ];

        for (pattern, expected_reason) in cases {
            let compiled = regex_compile(pattern, REG_EXTENDED).unwrap();
            let certificate = compiled.complexity_certificate();
            assert_eq!(certificate.complexity, RegexComplexityClass::SuperLinear);
            assert_eq!(certificate.risk_reason, Some(expected_reason));
        }

        assert!(compile_and_match("(a+)+$", "aaaa", REG_EXTENDED));
        assert!(compile_and_match("([a-z]+)*$", "abcxyz", REG_EXTENDED));
    }

    #[test]
    fn reg_notbol_prevents_caret_match_at_start() {
        // Without REG_NOTBOL, "^abc" matches "abc" at position 0.
        let compiled = regex_compile(b"^abc", REG_EXTENDED).unwrap();
        let m1 = regex_match_bounds(&compiled, b"abc\0", 0);
        assert!(m1.is_some(), "^abc should match 'abc' without REG_NOTBOL");

        // With REG_NOTBOL, "^abc" does not match "abc" because the start
        // is not treated as beginning-of-line.
        let m2 = regex_match_bounds(&compiled, b"abc\0", REG_NOTBOL);
        assert!(m2.is_none(), "^abc should NOT match 'abc' with REG_NOTBOL");

        // "^" still matches after embedded newline if REG_NEWLINE is set.
        let compiled2 = regex_compile(b"^abc", REG_EXTENDED | REG_NEWLINE).unwrap();
        let m3 = regex_match_bounds(&compiled2, b"\nabc\0", REG_NOTBOL);
        assert!(
            m3.is_some(),
            "^abc should match after newline with REG_NEWLINE even with REG_NOTBOL"
        );
    }

    #[test]
    fn glibc_empty_pattern_matches_anywhere() {
        // glibc: regcomp("", REG_EXTENDED) succeeds, regexec matches anywhere
        let compiled = regex_compile(b"", REG_EXTENDED).unwrap();
        let m = regex_match_bounds(&compiled, b"anything\0", 0);
        assert!(m.is_some(), "empty pattern should match");
        // Empty pattern matches at position 0 with length 0.
        let (start, end) = m.unwrap();
        assert_eq!((start, end), (0, 0));
    }

    #[test]
    fn glibc_dot_matches_newline_without_reg_newline() {
        // glibc: without REG_NEWLINE, '.' matches '\n'
        let compiled = regex_compile(b"a.c", REG_EXTENDED).unwrap();
        let m = regex_match_bounds(&compiled, b"a\nc\0", 0);
        assert!(m.is_some(), "'.' should match newline without REG_NEWLINE");
    }

    #[test]
    fn glibc_optional_matches_empty() {
        // glibc: 'a?' matches empty string at position 0
        let compiled = regex_compile(b"a?", REG_EXTENDED).unwrap();
        let m = regex_match_bounds(&compiled, b"\0", 0);
        assert!(m.is_some(), "'a?' should match empty string");
        let (start, end) = m.unwrap();
        assert_eq!((start, end), (0, 0));
    }

    #[test]
    fn glibc_invalid_interval_returns_reg_badbr() {
        // glibc: a{{5,3}} returns REG_BADBR (invalid interval)
        let result = regex_compile(b"a{5,3}", REG_EXTENDED);
        assert!(result.is_err(), "a{{5,3}} should fail to compile");
        let err = result.unwrap_err();
        assert_eq!(err, REG_BADBR, "should return REG_BADBR");
    }

    #[test]
    fn glibc_unmatched_star_returns_reg_badrpt() {
        // glibc: '*' without preceding atom returns REG_BADRPT
        let result = regex_compile(b"*", REG_EXTENDED);
        assert!(result.is_err(), "'*' alone should fail to compile");
        let err = result.unwrap_err();
        assert_eq!(err, REG_BADRPT, "should return REG_BADRPT");
    }
}
