//! GNU gettext message catalogs: the `.mo` file format, `Plural-Forms`
//! expressions and the order in which locale-name variants are searched.
//!
//! Pure functions over bytes. The ABI decides which files to open, caches the
//! catalogs, and hands C callers pointers into the mapped file.

use core::cmp::Ordering;

/// Magic number of a `.mo` file, read in the byte order it was written in.
const MO_MAGIC: u32 = 0x9504_12de;

/// One `.mo` file: two parallel tables of (length, offset) string
/// descriptors, originals sorted bytewise (as GNU `msgfmt` writes them).
#[derive(Clone, Copy)]
pub struct MoCatalog<'a> {
    data: &'a [u8],
    big_endian: bool,
    count: usize,
    originals: usize,
    translations: usize,
    system: Option<SystemTables>,
}

#[derive(Clone, Copy)]
struct SystemTables {
    segments: usize,
    segment_count: usize,
    originals: usize,
    translations: usize,
    count: usize,
}

/// GNU libc's `<inttypes.h>` expansions, including the promoted 8- and
/// 16-bit printf arguments. Catalogs use the macro name without brackets.
fn system_segment(name: &[u8]) -> Option<(&'static [u8], &[u8])> {
    if name == b"I" {
        return Some((b"", name));
    }
    let rest = name.strip_prefix(b"PRI")?;
    let (conversion, width) = rest.split_first()?;
    if !matches!(conversion, b'd' | b'i' | b'o' | b'u' | b'x' | b'X') {
        return None;
    }
    let long: &[u8] = if cfg!(target_pointer_width = "64") {
        b"l"
    } else {
        b""
    };
    let long64: &[u8] = if cfg!(target_pointer_width = "64") {
        b"l"
    } else {
        b"ll"
    };
    let prefix: &[u8] = match width {
        b"8" | b"16" | b"32" | b"LEAST8" | b"LEAST16" | b"LEAST32" | b"FAST8" => b"",
        b"64" | b"LEAST64" | b"FAST64" | b"MAX" => long64,
        b"FAST16" | b"FAST32" | b"PTR" => long,
        _ => return None,
    };
    Some((prefix, &rest[..1]))
}

impl<'a> MoCatalog<'a> {
    /// Validate the header; `None` for anything that is not a `.mo` file of
    /// major revision 0 or 1 whose descriptor tables lie inside `data`.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let magic = u32::from_le_bytes(data.get(0..4)?.try_into().ok()?);
        let big_endian = if magic == MO_MAGIC {
            false
        } else if magic.swap_bytes() == MO_MAGIC {
            true
        } else {
            return None;
        };
        let mut catalog = Self {
            data,
            big_endian,
            count: 0,
            originals: 0,
            translations: 0,
            system: None,
        };
        let revision = catalog.word(4)?;
        if revision >> 16 > 1 {
            return None;
        }
        let count = catalog.word(8)? as usize;
        let table_bytes = count.checked_mul(8)?;
        for table in [catalog.word(12)? as usize, catalog.word(16)? as usize] {
            if table.checked_add(table_bytes)? > data.len() {
                return None;
            }
        }
        catalog.count = count;
        catalog.originals = catalog.word(12)? as usize;
        catalog.translations = catalog.word(16)? as usize;
        if revision & 0xffff != 0 {
            // The revision-1 extension has a mandatory hash table, followed
            // by segment-name descriptors and two parallel arrays of offsets.
            let hash_count = catalog.word(20)? as usize;
            if hash_count <= 2 {
                return None;
            }
            let table = |at, count: usize, stride| {
                let start = catalog.word(at)? as usize;
                data.get(start..start.checked_add(count.checked_mul(stride)?)?)?;
                Some(start)
            };
            table(24, hash_count, 4)?;
            let segment_count = catalog.word(28)? as usize;
            let count = catalog.word(36)? as usize;
            catalog.system = Some(SystemTables {
                segment_count,
                segments: table(32, segment_count, 8)?,
                count,
                originals: table(40, count, 4)?,
                translations: table(44, count, 4)?,
            });
        }
        Some(catalog)
    }

    fn word(&self, at: usize) -> Option<u32> {
        let bytes: [u8; 4] = self.data.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    }

    /// Entry `index` of a descriptor table as `(offset, len)`. The format
    /// stores a NUL after every string; an entry without one is unusable,
    /// since C callers receive a pointer to it.
    fn string(&self, table: usize, index: usize) -> Option<(usize, usize)> {
        let at = table + 8 * index;
        let len = self.word(at)? as usize;
        let offset = self.word(at + 4)? as usize;
        (self.data.get(offset.checked_add(len)?) == Some(&0)).then_some((offset, len))
    }

    /// The translation of `msgid` as `(offset, len)` into the catalog bytes.
    /// A plural entry's original is `singular\0plural`; it is found by its
    /// singular, and its translation holds the NUL-separated plural forms.
    pub fn find(&self, msgid: &[u8]) -> Option<(usize, usize)> {
        let (mut lo, mut hi) = (0, self.count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (offset, len) = self.string(self.originals, mid)?;
            let original = &self.data[offset..offset + len];
            let key = original
                .iter()
                .position(|&b| b == 0)
                .map_or(original, |nul| &original[..nul]);
            match key.cmp(msgid) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => return self.string(self.translations, mid),
            }
        }
        None
    }

    /// Visit literal runs and ABI-specific segments in one original or
    /// translated string. The last literal run includes its terminating NUL.
    fn visit_system_string(
        &self,
        tables: SystemTables,
        descriptor: usize,
        mut visit: impl FnMut(&[u8]) -> Option<()>,
    ) -> Option<()> {
        let mut literal = self.word(descriptor)? as usize;
        let mut pair = descriptor.checked_add(4)?;
        loop {
            let length = self.word(pair)? as usize;
            let segment = self.word(pair.checked_add(4)?)?;
            let end = literal.checked_add(length)?;
            let bytes = self.data.get(literal..end)?;
            if segment == u32::MAX {
                if bytes.last() != Some(&0) {
                    return None;
                }
                return visit(bytes);
            }
            visit(bytes)?;
            let index = segment as usize;
            if index >= tables.segment_count {
                return None;
            }
            let name = tables.segments + index * 8;
            let size = self.word(name)? as usize;
            let at = self.word(name + 4)? as usize;
            let name = self
                .data
                .get(at..at.checked_add(size)?)?
                .strip_suffix(&[0])?;
            let (prefix, spec) = system_segment(name)?;
            visit(prefix)?;
            visit(spec)?;
            literal = end;
            pair = pair.checked_add(8)?;
        }
    }

    /// Expand the translation for a revision-1 message, preserving all
    /// plural forms and the final NUL. Compare original runs directly so a
    /// miss never allocates or copies a catalog's candidate format strings.
    pub fn system_translation(&self, msgid: &[u8]) -> Option<Vec<u8>> {
        let tables = self.system?;
        for i in 0..tables.count {
            let original = self.word(tables.originals + 4 * i)? as usize;
            let mut remaining = Some(msgid);
            let matched = self.visit_system_string(tables, original, |part| {
                if let Some(rest) = remaining {
                    if let Some(nul) = part.iter().position(|&b| b == 0) {
                        if rest != &part[..nul] {
                            return None;
                        }
                        remaining = None;
                    } else {
                        remaining = Some(rest.strip_prefix(part)?);
                    }
                }
                Some(())
            });
            if matched.is_none() || remaining.is_some() {
                continue;
            }
            let translation = self.word(tables.translations + 4 * i)? as usize;
            let mut out = Vec::new();
            if self
                .visit_system_string(tables, translation, |part| {
                    out.try_reserve(part.len()).ok()?;
                    out.extend_from_slice(part);
                    Some(())
                })
                .is_some()
            {
                return Some(out);
            }
        }
        None
    }

    /// Does a failed ordinary lookup need to consult the extension table?
    pub fn has_system_messages(&self) -> bool {
        self.system.is_some_and(|tables| tables.count != 0)
    }

    /// The whole catalog image that `find` offsets index.
    pub fn bytes(&self) -> &'a [u8] {
        self.data
    }

    /// The header: the translation of the empty msgid.
    pub fn header(&self) -> &'a [u8] {
        self.find(b"")
            .map_or(&[][..], |(offset, len)| &self.data[offset..offset + len])
    }
}

/// `field=` value inside the header (`charset=UTF-8`), up to whitespace or `;`.
fn header_value<'h>(header: &'h [u8], field: &[u8]) -> Option<&'h [u8]> {
    let start = header.windows(field.len()).position(|w| w == field)? + field.len();
    let rest = &header[start..];
    let end = rest
        .iter()
        .position(|&b| b == b';' || b.is_ascii_whitespace())
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// The charset a catalog's strings are written in (`Content-Type: ...;
/// charset=UTF-8`), if the header names one.
pub fn header_charset(header: &[u8]) -> Option<&[u8]> {
    header_value(header, b"charset=")
}

/// Codeset names compared as glibc normalizes them: letters lowercased,
/// punctuation dropped (`UTF-8` == `utf8`).
pub fn same_codeset(a: &[u8], b: &[u8]) -> bool {
    let norm = |s: &[u8]| {
        s.iter()
            .filter(|b| b.is_ascii_alphanumeric())
            .map(u8::to_ascii_lowercase)
            .collect::<Vec<u8>>()
    };
    norm(a) == norm(b)
}

/// A catalog's plural rule: how many forms it has and which one `n` selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluralRule {
    nplurals: u64,
    program: Vec<Instruction>,
    stack_depth: usize,
}

/// Flat ownership keeps long, left-associative expressions safe to evaluate,
/// clone, and drop. Branch targets always point forward and are fixed before
/// the parser publishes a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Instruction {
    N,
    Num(u64),
    Not,
    Truth,
    Binary(BinOp),
    /// Keep a normalized result on the taken branch; otherwise consume the
    /// left operand so the right operand can supply the result.
    ShortCircuit {
        when: bool,
        target: usize,
    },
    /// Consume a ternary condition on both paths.
    BranchIfFalse(usize),
    Jump(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BinOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

impl BinOp {
    /// Binding strength; larger binds tighter. All are left-associative.
    fn precedence(self) -> u8 {
        match self {
            Self::Or => 1,
            Self::And => 2,
            Self::Eq | Self::Ne => 3,
            Self::Lt | Self::Gt | Self::Le | Self::Ge => 4,
            Self::Add | Self::Sub => 5,
            Self::Mul | Self::Div | Self::Rem => 6,
        }
    }
}

/// Bound recursive syntax parsing. Flat binary chains compile in a loop and
/// never become recursive ownership or evaluation chains. Real rules
/// (Arabic's six forms) nest about a dozen levels.
const MAX_DEPTH: usize = 100;

struct Parser<'s> {
    src: &'s [u8],
    pos: usize,
    depth: usize,
    program: Vec<Instruction>,
}

impl Parser<'_> {
    fn skip_space(&mut self) {
        while self
            .src
            .get(self.pos)
            .is_some_and(|b| b.is_ascii_whitespace() && *b != b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_space();
        self.src.get(self.pos).copied()
    }

    fn eat(&mut self, token: &[u8]) -> bool {
        self.skip_space();
        if self.src[self.pos..].starts_with(token) {
            self.pos += token.len();
            true
        } else {
            false
        }
    }

    /// The binary operator at the cursor and its token length.
    fn binop(&mut self) -> Option<(BinOp, usize)> {
        self.skip_space();
        Some(match &self.src[self.pos..] {
            [b'|', b'|', ..] => (BinOp::Or, 2),
            [b'&', b'&', ..] => (BinOp::And, 2),
            [b'=', b'=', ..] => (BinOp::Eq, 2),
            [b'!', b'=', ..] => (BinOp::Ne, 2),
            [b'<', b'=', ..] => (BinOp::Le, 2),
            [b'>', b'=', ..] => (BinOp::Ge, 2),
            [b'<', ..] => (BinOp::Lt, 1),
            [b'>', ..] => (BinOp::Gt, 1),
            [b'+', ..] => (BinOp::Add, 1),
            [b'-', ..] => (BinOp::Sub, 1),
            [b'*', ..] => (BinOp::Mul, 1),
            [b'/', ..] => (BinOp::Div, 1),
            [b'%', ..] => (BinOp::Rem, 1),
            _ => return None,
        })
    }

    /// `cond ? a : b`, right-associative, below every binary operator.
    /// Return the maximum number of simultaneously live operand values.
    fn conditional(&mut self) -> Option<usize> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return None;
        }
        let cond = self.binary(1)?;
        let stack_depth = if self.eat(b"?") {
            let branch = self.program.len();
            self.program.push(Instruction::BranchIfFalse(0));
            let then = self.conditional()?;
            if !self.eat(b":") {
                return None;
            }
            let jump = self.program.len();
            self.program.push(Instruction::Jump(0));
            self.program[branch] = Instruction::BranchIfFalse(self.program.len());
            let other = self.conditional()?;
            self.program[jump] = Instruction::Jump(self.program.len());
            // The condition is consumed before either selected branch runs.
            cond.max(then).max(other)
        } else {
            cond
        };
        self.depth -= 1;
        Some(stack_depth)
    }

    fn binary(&mut self, min_precedence: u8) -> Option<usize> {
        let mut lhs = self.unary()?;
        while let Some((op, len)) = self.binop() {
            let precedence = op.precedence();
            if precedence < min_precedence {
                break;
            }
            self.pos += len;
            let short_circuit = match op {
                BinOp::Or => Some(true),
                BinOp::And => Some(false),
                _ => None,
            };
            let branch = self.program.len();
            if let Some(when) = short_circuit {
                self.program
                    .push(Instruction::ShortCircuit { when, target: 0 });
            }
            let rhs = self.binary(precedence + 1)?;
            if let Some(when) = short_circuit {
                self.program.push(Instruction::Truth);
                self.program[branch] = Instruction::ShortCircuit {
                    when,
                    target: self.program.len(),
                };
                // The non-short-circuit path consumes lhs before rhs.
                lhs = lhs.max(rhs);
            } else {
                self.program.push(Instruction::Binary(op));
                // lhs remains live while rhs is evaluated.
                lhs = lhs.max(rhs.checked_add(1)?);
            }
        }
        Some(lhs)
    }

    fn unary(&mut self) -> Option<usize> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return None;
        }
        let stack_depth = match self.peek()? {
            b'!' if self.src.get(self.pos + 1) != Some(&b'=') => {
                self.pos += 1;
                let inner = self.unary()?;
                self.program.push(Instruction::Not);
                inner
            }
            b'(' => {
                self.pos += 1;
                let inner = self.conditional()?;
                if !self.eat(b")") {
                    return None;
                }
                inner
            }
            b'n' => {
                self.pos += 1;
                self.program.push(Instruction::N);
                1
            }
            b'0'..=b'9' => {
                let mut value: u64 = 0;
                while let Some(d @ b'0'..=b'9') = self.src.get(self.pos).copied() {
                    value = value.wrapping_mul(10).wrapping_add(u64::from(d - b'0'));
                    self.pos += 1;
                }
                self.program.push(Instruction::Num(value));
                1
            }
            _ => return None,
        };
        self.depth -= 1;
        Some(stack_depth)
    }
}

impl Default for PluralRule {
    /// The Germanic rule gettext assumes when a catalog declares none:
    /// two forms, the singular for exactly one.
    fn default() -> Self {
        Self {
            nplurals: 2,
            program: vec![
                Instruction::N,
                Instruction::Num(1),
                Instruction::Binary(BinOp::Ne),
            ],
            stack_depth: 2,
        }
    }
}

impl PluralRule {
    /// The rule a catalog header declares (`Plural-Forms: nplurals=3;
    /// plural=...;`), or the default when it is absent or malformed.
    pub fn from_header(header: &[u8]) -> Self {
        Self::parse_header(header).unwrap_or_default()
    }

    fn parse_header(header: &[u8]) -> Option<Self> {
        let find = |key: &[u8]| {
            header
                .windows(key.len())
                .position(|w| w == key)
                .map(|at| at + key.len())
        };
        let mut nplurals_at = find(b"nplurals=")?;
        while header.get(nplurals_at).is_some_and(u8::is_ascii_whitespace) {
            nplurals_at += 1;
        }
        let digits = header[nplurals_at..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits == 0 {
            return None;
        }
        let nplurals = header[nplurals_at..nplurals_at + digits]
            .iter()
            .fold(0u64, |v, d| {
                v.wrapping_mul(10).wrapping_add(u64::from(d - b'0'))
            });
        // "plural=" cannot match inside "nplurals=": the 's' intervenes.
        let start = find(b"plural=")?;
        let end = header[start..]
            .iter()
            .position(|&b| b == b';' || b == b'\n')
            .map_or(header.len(), |len| start + len);
        let mut parser = Parser {
            src: &header[start..end],
            pos: 0,
            depth: 0,
            program: Vec::new(),
        };
        let stack_depth = parser.conditional()?;
        parser.skip_space();
        (parser.pos == parser.src.len()).then_some(Self {
            nplurals,
            program: parser.program,
            stack_depth,
        })
    }

    /// Execute a parser-produced program. Every instruction's stack effect
    /// and every control-flow join are accounted for by `stack_depth`: both
    /// arms of a conditional leave one value, as do short-circuit branches.
    fn eval(&self, n: u64, stack: &mut [u64]) -> u64 {
        let mut used = 0;
        let mut pc = 0;
        while let Some(&instruction) = self.program.get(pc) {
            match instruction {
                Instruction::N | Instruction::Num(_) => {
                    stack[used] = match instruction {
                        Instruction::Num(value) => value,
                        _ => n,
                    };
                    used += 1;
                }
                Instruction::Not => stack[used - 1] = u64::from(stack[used - 1] == 0),
                Instruction::Truth => stack[used - 1] = u64::from(stack[used - 1] != 0),
                Instruction::ShortCircuit { when, target } => {
                    let truth = stack[used - 1] != 0;
                    if truth == when {
                        stack[used - 1] = u64::from(truth);
                        pc = target;
                        continue;
                    }
                    used -= 1;
                }
                Instruction::BranchIfFalse(target) => {
                    used -= 1;
                    if stack[used] == 0 {
                        pc = target;
                        continue;
                    }
                }
                Instruction::Jump(target) => {
                    pc = target;
                    continue;
                }
                Instruction::Binary(op) => {
                    let y = stack[used - 1];
                    used -= 1;
                    let x = stack[used - 1];
                    stack[used - 1] = match op {
                        BinOp::Eq => u64::from(x == y),
                        BinOp::Ne => u64::from(x != y),
                        BinOp::Lt => u64::from(x < y),
                        BinOp::Gt => u64::from(x > y),
                        BinOp::Le => u64::from(x <= y),
                        BinOp::Ge => u64::from(x >= y),
                        BinOp::Add => x.wrapping_add(y),
                        BinOp::Sub => x.wrapping_sub(y),
                        BinOp::Mul => x.wrapping_mul(y),
                        BinOp::Div => x.checked_div(y).unwrap_or(0),
                        BinOp::Rem => x.checked_rem(y).unwrap_or(0),
                        BinOp::Or | BinOp::And => unreachable!(),
                    };
                }
            }
            pc += 1;
        }
        debug_assert_eq!(used, 1);
        stack[0]
    }

    /// The plural form `n` selects; an out-of-range result selects form 0.
    pub fn index(&self, n: u64) -> usize {
        // Common language rules need only a handful of live operands. Keep
        // their lookup path allocation-free, with exact-size spill storage
        // for the less common deeply nested arithmetic rules.
        let index = if self.stack_depth <= 16 {
            self.eval(n, &mut [0; 16])
        } else {
            self.eval(n, &mut vec![0; self.stack_depth])
        };
        if index >= self.nplurals {
            0
        } else {
            index as usize
        }
    }
}

/// Form `index` of a plural translation (`form0\0form1\0...`) as an offset
/// into it, or `None` when the translation has fewer forms.
pub fn plural_form(translation: &[u8], index: usize) -> Option<usize> {
    let mut offset = 0;
    for _ in 0..index {
        offset += translation[offset..].iter().position(|&b| b == 0)? + 1;
        if offset >= translation.len() {
            return None;
        }
    }
    Some(offset)
}

/// Whether a locale name selects untranslated messages: `C`, `POSIX`, or a
/// `C.<codeset>` variant such as `C.UTF-8`.
pub fn is_c_locale(name: &[u8]) -> bool {
    name == b"C" || name == b"POSIX" || name.starts_with(b"C.")
}

/// The directory names searched for locale `name`, most specific first:
/// `en_US.UTF-8` gives `en_US.UTF-8`, `en_US.utf8`, `en_US`, `en.UTF-8`,
/// `en.utf8`, `en` -- the order glibc 2.43 opens them in (strace). The
/// normalized codeset (alphanumerics, lowercased, `iso` before an all-digit
/// name) is tried only when it differs from the codeset as written.
pub fn locale_variants(name: &[u8]) -> Vec<Vec<u8>> {
    let split =
        |s: &[u8], stops: &[u8]| s.iter().position(|b| stops.contains(b)).unwrap_or(s.len());
    let language_end = split(name, b"_.@");
    let language = &name[..language_end];
    let mut rest = &name[language_end..];
    let territory_end = if rest.first() == Some(&b'_') {
        split(rest, b".@")
    } else {
        0
    };
    let territory = &rest[..territory_end];
    rest = &rest[territory_end..];
    let codeset_end = if rest.first() == Some(&b'.') {
        split(rest, b"@")
    } else {
        0
    };
    let codeset = &rest[..codeset_end];
    let modifier = &rest[codeset_end..];

    let mut normalized = Vec::new();
    if codeset.len() > 1 {
        let body = &codeset[1..];
        normalized.push(b'.');
        if body.iter().all(|b| !b.is_ascii_alphabetic()) {
            normalized.extend_from_slice(b"iso");
        }
        normalized.extend(
            body.iter()
                .filter(|b| b.is_ascii_alphanumeric())
                .map(u8::to_ascii_lowercase),
        );
    }

    const NORM: u8 = 1;
    const CODESET: u8 = 2;
    const TERRITORY: u8 = 4;
    const MODIFIER: u8 = 8;
    let mut mask = 0;
    if !territory.is_empty() {
        mask |= TERRITORY;
    }
    if codeset.len() > 1 {
        mask |= CODESET;
        if normalized != codeset {
            mask |= NORM;
        }
    }
    if !modifier.is_empty() {
        mask |= MODIFIER;
    }
    let mut variants = Vec::new();
    for bits in (0..=mask).rev() {
        if bits & !mask != 0 || (bits & CODESET != 0 && bits & NORM != 0) {
            continue;
        }
        let mut variant = language.to_vec();
        if bits & TERRITORY != 0 {
            variant.extend_from_slice(territory);
        }
        if bits & CODESET != 0 {
            variant.extend_from_slice(codeset);
        }
        if bits & NORM != 0 {
            variant.extend_from_slice(&normalized);
        }
        if bits & MODIFIER != 0 {
            variant.extend_from_slice(modifier);
        }
        variants.push(variant);
    }
    variants
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_segments_follow_target_inttypes_and_gnu_digit_flag() {
        let long64: &[u8] = if cfg!(target_pointer_width = "64") {
            b"l"
        } else {
            b"ll"
        };
        let pointer: &[u8] = if cfg!(target_pointer_width = "64") {
            b"l"
        } else {
            b""
        };
        for (name, prefix, conversion) in [
            (&b"I"[..], &b""[..], &b"I"[..]),
            (b"PRId8", b"", b"d"),
            (b"PRIiLEAST16", b"", b"i"),
            (b"PRIoFAST8", b"", b"o"),
            (b"PRIuFAST32", pointer, b"u"),
            (b"PRIx64", long64, b"x"),
            (b"PRIXMAX", long64, b"X"),
            (b"PRIXPTR", pointer, b"X"),
        ] {
            assert_eq!(system_segment(name), Some((prefix, conversion)));
        }
        for name in [&b"PRI"[..], b"SCNd16", b"PRIu128", b"unrecognized"] {
            assert_eq!(system_segment(name), None);
        }
    }

    /// A little-endian `.mo` image with `entries` (sorted here, as msgfmt does).
    fn build_mo(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut entries = entries.to_vec();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        let n = entries.len();
        let originals = 28;
        let translations = originals + 8 * n;
        let mut strings = translations + 8 * n;
        let mut out = Vec::new();
        for word in [
            MO_MAGIC,
            0,
            n as u32,
            originals as u32,
            translations as u32,
            0,
            0,
        ] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        let mut blob = Vec::new();
        let originals_then_translations = entries
            .iter()
            .map(|e| e.0)
            .chain(entries.iter().map(|e| e.1));
        for s in originals_then_translations {
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            out.extend_from_slice(&(strings as u32).to_le_bytes());
            strings += s.len() + 1;
            blob.extend_from_slice(s);
            blob.push(0);
        }
        out.extend_from_slice(&blob);
        out
    }

    fn text(data: &[u8], found: Option<(usize, usize)>) -> Option<&[u8]> {
        found.map(|(offset, len)| &data[offset..offset + len])
    }

    #[test]
    fn finds_entries_by_singular_and_rejects_non_catalogs() {
        let mo = build_mo(&[
            (b"", b"Content-Type: text/plain; charset=UTF-8\nPlural-Forms: nplurals=2; plural=(n != 1);\n"),
            (b"hello", b"bonjour"),
            (b"%d file\0%d files", b"%d fichier\0%d fichiers"),
            (b"zebra", b"z\xc3\xa8bre"),
        ]);
        let cat = MoCatalog::parse(&mo).expect("valid catalog");
        assert_eq!(text(&mo, cat.find(b"hello")), Some(&b"bonjour"[..]));
        assert_eq!(text(&mo, cat.find(b"zebra")), Some(&b"z\xc3\xa8bre"[..]));
        assert_eq!(
            text(&mo, cat.find(b"%d file")),
            Some(&b"%d fichier\0%d fichiers"[..])
        );
        assert_eq!(cat.find(b"%d files"), None);
        assert_eq!(cat.find(b"hell"), None);
        assert_eq!(cat.find(b"absent"), None);
        assert_eq!(header_charset(cat.header()), Some(&b"UTF-8"[..]));

        // The same catalog written big-endian: header and both descriptor tables.
        let mut big = mo.clone();
        for word in big[..28 + 16 * 4].as_chunks_mut::<4>().0 {
            word.reverse();
        }
        let big_cat = MoCatalog::parse(&big).expect("swapped magic selects big-endian");
        assert_eq!(text(&big, big_cat.find(b"hello")), Some(&b"bonjour"[..]));
        assert!(MoCatalog::parse(&mo[..20]).is_none());
        assert!(MoCatalog::parse(b"not a catalog at all, nothing here").is_none());
        // Descriptor table past the end of the file.
        let mut truncated = mo.clone();
        truncated.truncate(40);
        assert!(MoCatalog::parse(&truncated).is_none());
    }

    #[test]
    fn entry_without_trailing_nul_is_not_returned() {
        let mut mo = build_mo(&[(b"a", b"x")]);
        let last = mo.len() - 1;
        mo[last] = b'!';
        let cat = MoCatalog::parse(&mo).unwrap();
        assert_eq!(cat.find(b"a"), None);
    }

    fn rule(header: &str) -> PluralRule {
        PluralRule::parse_header(header.as_bytes()).expect(header)
    }

    #[test]
    fn plural_rules_of_real_languages() {
        let polish = rule(
            "Plural-Forms: nplurals=3; plural=(n==1 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);",
        );
        let got: Vec<usize> = [0, 1, 2, 4, 5, 12, 21, 22, 25, 112, 122]
            .iter()
            .map(|&n| polish.index(n))
            .collect();
        assert_eq!(got, [2, 0, 1, 1, 2, 2, 2, 1, 2, 2, 1]);

        let arabic = rule(
            "nplurals=6; plural=n==0 ? 0 : n==1 ? 1 : n==2 ? 2 : n%100>=3 && n%100<=10 ? 3 : n%100>=11 ? 4 : 5;",
        );
        let got: Vec<usize> = [0, 1, 2, 3, 10, 11, 99, 100, 102]
            .iter()
            .map(|&n| arabic.index(n))
            .collect();
        assert_eq!(got, [0, 1, 2, 3, 3, 4, 4, 5, 5]);

        let french = rule("nplurals=2; plural=(n > 1);");
        assert_eq!(
            (french.index(0), french.index(1), french.index(2)),
            (0, 0, 1)
        );
        let japanese = rule("nplurals=1; plural=0;");
        assert_eq!(japanese.index(7), 0);
        let not = rule("nplurals=2; plural=!(n == 1);");
        assert_eq!((not.index(1), not.index(3)), (0, 1));
        let arithmetic = rule("nplurals=9; plural=n*2-1+4/2;");
        assert_eq!(arithmetic.index(3), 7);
    }

    #[test]
    fn malformed_or_absent_rules_fall_back_to_germanic() {
        let default = PluralRule::default();
        for header in [
            "",
            "Plural-Forms: nplurals=; plural=n;",
            "Plural-Forms: nplurals=2; plural=n !== 1;",
            "Plural-Forms: nplurals=2; plural=(n != 1;",
            "Plural-Forms: nplurals=2; plural=x;",
            "Plural-Forms: nplurals=2;",
        ] {
            assert_eq!(
                PluralRule::from_header(header.as_bytes()),
                default,
                "{header:?}"
            );
        }
        assert_eq!(
            (default.index(0), default.index(1), default.index(2)),
            (1, 0, 1)
        );
        // Out-of-range results and division by zero select form 0.
        assert_eq!(rule("nplurals=2; plural=n;").index(5), 0);
        assert_eq!(rule("nplurals=3; plural=10/n;").index(0), 0);
        assert_eq!(rule("nplurals=3; plural=n != 0 && 4 % n;").index(0), 0);
        // Hostile nesting is rejected, not a stack overflow.
        let deep = format!(
            "nplurals=2; plural={}n{};",
            "(".repeat(5000),
            ")".repeat(5000)
        );
        assert_eq!(PluralRule::from_header(deep.as_bytes()), default);
    }

    #[test]
    fn flat_plural_rules_evaluate_clone_and_drop_on_small_stack() {
        std::thread::Builder::new()
            .stack_size(1024 * 1024)
            .spawn(|| {
                let header = format!("nplurals=2; plural={}n != 1;", "0 + ".repeat(100_000));
                let parsed = rule(&header);
                for n in [0, 1, 2, 100, u64::MAX] {
                    assert_eq!(parsed.index(n), usize::from(n != 1));
                }
                let cloned = parsed.clone();
                assert_eq!(cloned, parsed);
                drop(parsed);
                assert_eq!(cloned.index(1), 0);
                drop(cloned);
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn malformed_flat_plural_rules_clean_up_on_small_stack() {
        std::thread::Builder::new()
            .stack_size(1024 * 1024)
            .spawn(|| {
                for suffix in ["", "n trailing"] {
                    let header =
                        format!("nplurals=2; plural={}{};", "0 + ".repeat(100_000), suffix);
                    assert_eq!(
                        PluralRule::from_header(header.as_bytes()),
                        PluralRule::default()
                    );
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn plural_branches_preserve_precedence_and_live_operands() {
        for (expression, zero, one, two) in [
            ("3 + (n == 1 ? 5 : 7) * 2", 17, 13, 17),
            ("n ? 3 + (n == 1 ? 4 : 5) : 6", 6, 7, 8),
            ("(n ? 2 : 4) + (n == 1 ? 3 : 5)", 9, 5, 7),
            ("2 + (n || 4) * 3", 5, 5, 5),
            ("2 + (n && 4) * 3", 2, 5, 5),
            ("n && (n == 1 || n == 2)", 0, 1, 1),
            ("n || n == 1 && 7", 0, 1, 1),
            ("n == 0 || n == 1 ? 3 : 4", 3, 3, 4),
            ("n ? n == 1 ? 3 : 4 : 5", 5, 3, 4),
            ("n && 0 || 2 && 3", 1, 1, 1),
            ("20 / 2 / 2 - n", 5, 4, 3),
            ("10 - 3 - n", 7, 6, 5),
            ("!n + !!n * 3", 1, 3, 3),
        ] {
            let parsed = rule(&format!("nplurals=32; plural={expression};"));
            assert_eq!(
                [parsed.index(0), parsed.index(1), parsed.index(2)],
                [zero, one, two],
                "{expression}"
            );
        }

        // More than the inline operand capacity, but valid syntactic nesting.
        // Each left operand remains live while the nested right side runs.
        let header = format!(
            "nplurals=100; plural={}n{};",
            "1 + (".repeat(24),
            ")".repeat(24)
        );
        let parsed = rule(&header);
        for n in [0, 1, 2, 25, u64::MAX] {
            assert_eq!(parsed.index(n), n.wrapping_add(24) as usize);
        }
    }

    #[test]
    fn plural_forms_are_selected_by_index() {
        let t = b"one\0few\0many";
        assert_eq!(plural_form(t, 0), Some(0));
        assert_eq!(plural_form(t, 1), Some(4));
        assert_eq!(plural_form(t, 2), Some(8));
        assert_eq!(plural_form(t, 3), None);
        assert_eq!(plural_form(b"only", 1), None);
    }

    fn names(variants: Vec<Vec<u8>>) -> Vec<String> {
        variants
            .into_iter()
            .map(|v| String::from_utf8(v).unwrap())
            .collect()
    }

    #[test]
    fn locale_variants_match_glibc_search_order() {
        assert_eq!(
            names(locale_variants(b"en_US.UTF-8")),
            [
                "en_US.UTF-8",
                "en_US.utf8",
                "en_US",
                "en.UTF-8",
                "en.utf8",
                "en"
            ]
        );
        assert_eq!(names(locale_variants(b"en_GB")), ["en_GB", "en"]);
        assert_eq!(names(locale_variants(b"fr")), ["fr"]);
        // An already-normalized codeset is not tried twice.
        assert_eq!(
            names(locale_variants(b"de_DE.utf8")),
            ["de_DE.utf8", "de_DE", "de.utf8", "de"]
        );
        assert_eq!(
            names(locale_variants(b"sr_RS.UTF-8@latin")),
            [
                "sr_RS.UTF-8@latin",
                "sr_RS.utf8@latin",
                "sr_RS@latin",
                "sr.UTF-8@latin",
                "sr.utf8@latin",
                "sr@latin",
                "sr_RS.UTF-8",
                "sr_RS.utf8",
                "sr_RS",
                "sr.UTF-8",
                "sr.utf8",
                "sr",
            ]
        );
        assert_eq!(
            names(locale_variants(b"pl_PL.8859-2")),
            [
                "pl_PL.8859-2",
                "pl_PL.iso88592",
                "pl_PL",
                "pl.8859-2",
                "pl.iso88592",
                "pl"
            ]
        );
    }

    #[test]
    fn c_locales_and_codesets() {
        assert!(is_c_locale(b"C") && is_c_locale(b"POSIX") && is_c_locale(b"C.UTF-8"));
        assert!(!is_c_locale(b"en_US.UTF-8") && !is_c_locale(b"Ca"));
        assert!(same_codeset(b"UTF-8", b"utf8"));
        assert!(!same_codeset(b"UTF-8", b"ISO-8859-1"));
    }
}
