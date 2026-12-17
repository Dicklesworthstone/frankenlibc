//! Exact decimal expansion of IEEE-754 binary128 (`_Float128`) values.
//!
//! A binary128 value is a dyadic rational `m · 2^E`, which therefore has a
//! *finite* exact decimal expansion. This module produces that exact
//! significand-digit string and its base-10 exponent with **no rounding**,
//! using a minimal big-integer. It is the foundation for a byte-exact
//! `strfromf128` formatter (bd-trosmi): the rounding and `%a/%e/%f/%g` format
//! assembly are layered on top of this exact decomposition by the caller.
//!
//! Binary128 APIs take a raw 128-bit pattern (`u128`) rather than a `f128`, so
//! they need no nightly `f128` feature. Binary64 and x87 adapters reuse the
//! exact engine while preserving their hexadecimal encoding conventions.
//! Tests remain independent of argument-passing ABI concerns.

/// The calling thread's floating-point rounding direction. Formatting reads
/// hardware state, so fesetenv and direct environment restoration work without
/// maintaining a second, potentially stale software copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoundingMode {
    Nearest,
    Downward,
    Upward,
    TowardZero,
}

impl RoundingMode {
    /// Read the architectural rounding control without changing exception
    /// flags or the caller's control word. This is the hardware boundary;
    /// digit generation and rounding below remain entirely safe Rust.
    #[allow(unsafe_code)]
    pub fn current() -> Self {
        #[cfg(target_arch = "x86_64")]
        {
            let mut control = 0u16;
            // SAFETY: fnstcw writes exactly two bytes to live stack storage and
            // neither changes the x87 environment nor reads caller memory.
            unsafe {
                core::arch::asm!("fnstcw [{}]", in(reg) &mut control, options(nostack, preserves_flags));
            }
            match (control >> 10) & 3 {
                1 => Self::Downward,
                2 => Self::Upward,
                3 => Self::TowardZero,
                _ => Self::Nearest,
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            let control: u64;
            // SAFETY: reading FPCR is unprivileged and has no memory or
            // floating-point status side effects.
            unsafe {
                core::arch::asm!("mrs {}, fpcr", out(reg) control, options(nomem, nostack, preserves_flags));
            }
            match (control >> 22) & 3 {
                1 => Self::Upward,
                2 => Self::Downward,
                3 => Self::TowardZero,
                _ => Self::Nearest,
            }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        Self::Nearest
    }

    fn magnitude(self, negative: bool) -> MagnitudeRounding {
        match self {
            Self::Nearest => MagnitudeRounding::Even,
            Self::Upward if !negative => MagnitudeRounding::Away,
            Self::Downward if negative => MagnitudeRounding::Away,
            _ => MagnitudeRounding::Truncate,
        }
    }
}

/// Binary formats accepted by the exact string-conversion engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryFormat {
    Binary32,
    Binary64,
    X87,
    Binary128,
}

impl BinaryFormat {
    const fn precision(self) -> u32 {
        match self {
            Self::Binary32 => 24,
            Self::Binary64 => 53,
            Self::X87 => 64,
            Self::Binary128 => 113,
        }
    }

    const fn bias(self) -> i64 {
        match self {
            Self::Binary32 => 127,
            Self::Binary64 => 1023,
            Self::X87 | Self::Binary128 => 16383,
        }
    }

    const fn min_exponent(self) -> i64 {
        1 - self.bias()
    }

    const fn min_subnormal_exponent(self) -> i64 {
        self.min_exponent() - (self.precision() - 1) as i64
    }

    const fn significand_storage_bits(self) -> u32 {
        match self {
            Self::X87 => 64,
            _ => self.precision() - 1,
        }
    }

    const fn sign(self, negative: bool) -> u128 {
        if !negative {
            return 0;
        }
        1u128
            << match self {
                Self::Binary32 => 31,
                Self::Binary64 => 63,
                Self::X87 => 79,
                Self::Binary128 => 127,
            }
    }

    fn encode(self, negative: bool, significand: u128, exponent: u16) -> u128 {
        let stored = self.significand_storage_bits();
        self.sign(negative)
            | (u128::from(exponent) << stored)
            | (significand & ((1u128 << stored) - 1))
    }

    fn infinity(self, negative: bool) -> u128 {
        let integer_bit = if self == Self::X87 { 1u128 << 63 } else { 0 };
        self.encode(negative, integer_bit, (2 * self.bias() + 1) as u16)
    }

    fn quiet_nan(self, negative: bool, payload: u64) -> u128 {
        let quiet_bit = 1u128 << (self.precision() - 2);
        let integer_bit = if self == Self::X87 { 1u128 << 63 } else { 0 };
        self.encode(
            negative,
            integer_bit | quiet_bit | (u128::from(payload) & (quiet_bit - 1)),
            (2 * self.bias() + 1) as u16,
        )
    }

    fn max_finite(self, negative: bool) -> u128 {
        self.encode(
            negative,
            (1u128 << self.precision()) - 1,
            (2 * self.bias()) as u16,
        )
    }
}

/// Floating-point exceptions and range errors implied by a conversion,
/// computed without changing hardware flags. The ABI applies these only
/// after selecting the final token.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FloatStatus {
    pub inexact: bool,
    pub underflow: bool,
    pub overflow: bool,
    /// A GNU NaN payload integer exceeded `u64::MAX`. This sets `ERANGE`
    /// without raising a floating-point exception.
    pub payload_overflow: bool,
}

impl FloatStatus {
    /// Whether the conversion must report `ERANGE`.
    pub const fn range_error(self) -> bool {
        self.underflow || self.overflow || self.payload_overflow
    }
}

/// A rounded value in the destination format's storage representation.
/// X87 uses the low 80 bits, with its sign in bit 79 and explicit integer bit
/// in bit 63. No conversion through another floating-point type is involved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinaryConversion {
    pub bits: u128,
    pub status: FloatStatus,
}

/// A C floating-point token and its correctly rounded destination value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinaryParse {
    pub bits: u128,
    pub consumed: usize,
    pub status: FloatStatus,
}

#[derive(Clone, Copy)]
enum MagnitudeRounding {
    Even,
    Away,
    Truncate,
}

impl MagnitudeRounding {
    fn increment(self, first: u8, half: u8, rest: bool, odd: bool) -> bool {
        match self {
            Self::Even => first > half || (first == half && (rest || odd)),
            Self::Away => first != 0 || rest,
            Self::Truncate => false,
        }
    }
}

/// A minimal big unsigned integer: base-2^32, little-endian limbs, with no
/// trailing zero limbs (the value zero is the empty limb vector).
#[derive(Clone)]
struct BigUint {
    limbs: Vec<u32>,
}

impl BigUint {
    fn from_u128(mut v: u128) -> Self {
        let mut limbs = Vec::new();
        while v != 0 {
            limbs.push((v & 0xffff_ffff) as u32);
            v >>= 32;
        }
        BigUint { limbs }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn is_odd(&self) -> bool {
        self.limbs.first().is_some_and(|&l| l & 1 == 1)
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn one() -> Self {
        BigUint { limbs: vec![1] }
    }

    /// Number of significant bits (0 for the value zero).
    fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }

    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        use core::cmp::Ordering;
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for i in (0..self.limbs.len()).rev() {
            if self.limbs[i] != other.limbs[i] {
                return self.limbs[i].cmp(&other.limbs[i]);
            }
        }
        Ordering::Equal
    }

    /// `self += x` (small).
    fn add_small(&mut self, x: u32) {
        let mut carry = x as u64;
        let mut i = 0;
        while carry != 0 {
            if i == self.limbs.len() {
                self.limbs.push(0);
            }
            let cur = self.limbs[i] as u64 + carry;
            self.limbs[i] = (cur & 0xffff_ffff) as u32;
            carry = cur >> 32;
            i += 1;
        }
    }

    /// `self -= other`, assuming `self >= other`.
    fn sub_assign(&mut self, other: &Self) {
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let o = if i < other.limbs.len() {
                other.limbs[i] as i64
            } else {
                0
            };
            let mut d = self.limbs[i] as i64 - o - borrow;
            if d < 0 {
                d += 1 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            self.limbs[i] = d as u32;
        }
        self.normalize();
    }

    /// `self *= 2` (shift left one bit, in place).
    fn shl1_inplace(&mut self) {
        let mut carry = 0u32;
        for l in self.limbs.iter_mut() {
            let nc = *l >> 31;
            *l = (*l << 1) | carry;
            carry = nc;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    fn get_bit(&self, i: usize) -> bool {
        let (w, b) = (i / 32, i % 32);
        self.limbs.get(w).is_some_and(|&l| (l >> b) & 1 == 1)
    }

    fn set_bit0(&mut self) {
        if self.limbs.is_empty() {
            self.limbs.push(1);
        } else {
            self.limbs[0] |= 1;
        }
    }

    /// Truncating division with remainder via binary long division.
    /// Returns (quotient, remainder). `d` must be nonzero.
    fn divrem(&self, d: &BigUint) -> (BigUint, BigUint) {
        use core::cmp::Ordering;
        if self.cmp(d) == Ordering::Less {
            return (BigUint { limbs: Vec::new() }, self.clone());
        }
        // The top d.len() - 1 limbs form a prefix strictly smaller than d.
        // Processing them bit by bit would only copy them into the remainder
        // and emit zeros. Start there directly: even with a huge denominator
        // floating conversion needs only a few quotient limbs.
        let low_words = self.limbs.len() - d.limbs.len() + 1;
        let mut q = BigUint {
            limbs: vec![0; low_words],
        };
        let mut r = BigUint {
            limbs: Vec::with_capacity(d.limbs.len() + 1),
        };
        r.limbs.extend_from_slice(&self.limbs[low_words..]);
        for i in (0..self.bit_len().min(32 * low_words)).rev() {
            r.shl1_inplace();
            if self.get_bit(i) {
                r.set_bit0();
            }
            if r.cmp(d) != Ordering::Less {
                r.sub_assign(d);
                q.limbs[i / 32] |= 1 << (i % 32);
            }
        }
        q.normalize();
        (q, r)
    }

    /// Round `self / d` once and retain whether any remainder was discarded.
    /// `d` must be nonzero. The direction applies to the unsigned magnitude.
    fn round_div(&self, d: &BigUint, rounding: MagnitudeRounding) -> (BigUint, bool) {
        use core::cmp::Ordering;
        let (mut q, r) = self.divrem(d);
        let inexact = !r.is_zero();
        match rounding {
            MagnitudeRounding::Away if inexact => q.add_small(1),
            MagnitudeRounding::Even => {
                let mut r2 = r;
                r2.shl1_inplace();
                let comparison = r2.cmp(d);
                if comparison == Ordering::Greater || (comparison == Ordering::Equal && q.is_odd())
                {
                    q.add_small(1);
                }
            }
            _ => {}
        }
        (q, inexact)
    }

    /// `self * 10^p`.
    fn mul_pow10(self, p: u32) -> Self {
        self.mul_pow5(p).shl_bits(p)
    }

    fn from_decimal(digits: impl Iterator<Item = u8>) -> BigUint {
        let mut b = BigUint { limbs: Vec::new() };
        let mut chunk = 0u32;
        let mut len = 0;
        for digit in digits {
            chunk = chunk * 10 + u32::from(digit - b'0');
            len += 1;
            if len == 9 {
                b.mul_small(1_000_000_000);
                b.add_small(chunk);
                chunk = 0;
                len = 0;
            }
        }
        if len != 0 {
            b.mul_small(10u32.pow(len));
            b.add_small(chunk);
        }
        b
    }

    /// `self << bits`.
    fn shl_bits(mut self, bits: u32) -> Self {
        if self.is_zero() || bits == 0 {
            return self;
        }
        let word_shift = (bits / 32) as usize;
        let bit_shift = bits % 32;
        let mut out = vec![0u32; word_shift];
        if bit_shift == 0 {
            out.extend_from_slice(&self.limbs);
        } else {
            let mut carry = 0u64;
            for &l in &self.limbs {
                let cur = ((l as u64) << bit_shift) | carry;
                out.push((cur & 0xffff_ffff) as u32);
                carry = cur >> 32;
            }
            if carry != 0 {
                out.push(carry as u32);
            }
        }
        self.limbs = out;
        self.normalize();
        self
    }

    /// `self *= x` for a small (< 2^32) multiplier.
    fn mul_small(&mut self, x: u32) {
        if x == 0 {
            self.limbs.clear();
            return;
        }
        if self.is_zero() {
            return;
        }
        let mut carry = 0u64;
        for l in self.limbs.iter_mut() {
            let cur = (*l as u64) * (x as u64) + carry;
            *l = (cur & 0xffff_ffff) as u32;
            carry = cur >> 32;
        }
        if carry != 0 {
            self.limbs.push(carry as u32);
        }
    }

    /// `self *= 5^k`, multiplying in 5^13 chunks (5^13 = 1_220_703_125 < 2^32).
    fn mul_pow5(mut self, k: u32) -> Self {
        let mut rem = k;
        while rem >= 13 {
            self.mul_small(1_220_703_125);
            rem -= 13;
        }
        if rem > 0 {
            self.mul_small(5u32.pow(rem));
        }
        self
    }

    /// Divide `self` by `d` in place; return the remainder.
    fn divmod_small(&mut self, d: u32) -> u32 {
        let mut rem = 0u64;
        for l in self.limbs.iter_mut().rev() {
            let cur = (rem << 32) | (*l as u64);
            *l = (cur / d as u64) as u32;
            rem = cur % d as u64;
        }
        self.normalize();
        rem as u32
    }

    /// Exact decimal digits, most-significant first, no leading zeros.
    fn into_decimal_digits(mut self) -> Vec<u8> {
        if self.is_zero() {
            return vec![b'0'];
        }
        // Extract base-10^9 chunks, least-significant first.
        let mut chunks: Vec<u32> = Vec::new();
        while !self.is_zero() {
            chunks.push(self.divmod_small(1_000_000_000));
        }
        let mut out = Vec::new();
        let last = chunks.len() - 1;
        out.extend_from_slice(chunks[last].to_string().as_bytes());
        for i in (0..last).rev() {
            // Each lower chunk is exactly 9 digits, zero-padded.
            let g = chunks[i];
            let mut div = 100_000_000;
            while div != 0 {
                out.push(b'0' + ((g / div) % 10) as u8);
                div /= 10;
            }
        }
        out
    }
}

/// Classification and exact decimal significand of a binary128 value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum F128Class {
    Zero {
        negative: bool,
    },
    Infinity {
        negative: bool,
    },
    Nan {
        negative: bool,
        quiet: bool,
        payload: u128,
    },
    /// Finite nonzero. The exact magnitude equals
    /// `(digits as a decimal integer) · 10^exp10`. `digits` are ASCII `b'0'..=b'9'`,
    /// most-significant first, with no leading and no trailing zeros.
    Finite {
        negative: bool,
        digits: Vec<u8>,
        exp10: i32,
    },
}

const BIAS: i32 = 16383;
const MANT_BITS: i32 = 112;

/// Decompose the raw 128-bit pattern of an IEEE-754 binary128 value into its
/// classification and (for finite values) exact decimal significand.
pub fn classify_binary128(bits: u128) -> F128Class {
    let negative = (bits >> 127) & 1 == 1;
    let exp_field = ((bits >> 112) & 0x7fff) as i32;
    let mantissa = bits & ((1u128 << 112) - 1);

    if exp_field == 0x7fff {
        if mantissa == 0 {
            return F128Class::Infinity { negative };
        }
        let quiet = (mantissa >> 111) & 1 == 1;
        let payload = mantissa & ((1u128 << 111) - 1);
        return F128Class::Nan {
            negative,
            quiet,
            payload,
        };
    }

    // Significand integer `m` and binary exponent `e` such that value = m · 2^e.
    let (m, e): (u128, i32) = if exp_field == 0 {
        if mantissa == 0 {
            return F128Class::Zero { negative };
        }
        // Subnormal: no implicit leading bit, exponent fixed at 1 - BIAS.
        (mantissa, 1 - BIAS - MANT_BITS)
    } else {
        // Normal: implicit leading 1.
        ((1u128 << 112) | mantissa, exp_field - BIAS - MANT_BITS)
    };

    // value = m · 2^e. Build an integer N and exp10 with value = N · 10^exp10:
    //   e >= 0:  N = m << e,        exp10 = 0
    //   e <  0:  N = m · 5^(-e),    exp10 = e   (since 2^e = 5^(-e) · 10^e)
    let (big, mut exp10) = if e >= 0 {
        (BigUint::from_u128(m).shl_bits(e as u32), 0i32)
    } else {
        (BigUint::from_u128(m).mul_pow5((-e) as u32), e)
    };

    let mut digits = big.into_decimal_digits();
    // Normalize to the canonical significand: strip trailing zeros into exp10.
    while digits.len() > 1 && digits.last() == Some(&b'0') {
        digits.pop();
        exp10 += 1;
    }
    F128Class::Finite {
        negative,
        digits,
        exp10,
    }
}

/// Correctly-rounded (round-half-to-even) IEEE-754 binary128 bit pattern for
/// the value `(-1)^negative · S · 10^dexp`, where `S` is the nonnegative integer
/// formed by the ASCII decimal `digits` (most-significant first). Handles
/// normal, subnormal, signed zero, and overflow-to-infinity — the core of a
/// correctly-rounded strtof128 (bd-nkr0ga).
pub fn decimal_to_binary128(negative: bool, digits: &[u8], dexp: i32) -> u128 {
    decimal_to_binary(
        negative,
        digits,
        i64::from(dexp),
        BinaryFormat::Binary128,
        RoundingMode::Nearest,
    )
    .bits
}

/// Convert an exact decimal significand directly to its destination format.
/// The exponent and leading/trailing zeros are normalized before allocating
/// large integers; even saturated exponent fields have bounded work.
pub fn decimal_to_binary(
    negative: bool,
    digits: &[u8],
    dexp: i64,
    format: BinaryFormat,
    rounding: RoundingMode,
) -> BinaryConversion {
    decimal_parts_to_binary(negative, digits, &[], dexp, format, rounding)
}

/// Inclusive bounds [lo, hi] times 2^exp, with the top bit of lo set.
/// Any interval that cannot stay normalized in u128 goes to exact division.
#[derive(Clone, Copy)]
struct DyadicInterval {
    lo: u128,
    hi: u128,
    exp: i64,
}

impl DyadicInterval {
    fn integer(n: u128, tail: bool) -> Option<Self> {
        debug_assert!(n != 0 && n < 10u128.pow(38));
        let shift = n.leading_zeros();
        let hi = n + u128::from(tail);
        if hi.leading_zeros() != shift {
            return None;
        }
        Some(Self {
            lo: n << shift,
            hi: hi << shift,
            exp: -i64::from(shift),
        })
    }

    /// Scale by 10^k or its reciprocal for 1 <= k <= 27. The odd part
    /// 5^k fits in 63 bits. Two division steps give the full normalized
    /// reciprocal, with room to shift the first remainder inside u128.
    fn power(k: u32, reciprocal: bool) -> Self {
        debug_assert!((1..=27).contains(&k));
        if !reciprocal {
            let n = 10u128.pow(k);
            let shift = n.leading_zeros();
            return Self {
                lo: n << shift,
                hi: n << shift,
                exp: -i64::from(shift),
            };
        }
        let den = 5u128.pow(k);
        let shift = 128 - den.leading_zeros();
        let top = 1u128 << 127;
        let lo = ((top / den) << shift) | (((top % den) << shift) / den);
        Self {
            lo,
            hi: lo + 1,
            exp: -i64::from(127 + shift + k),
        }
    }

    /// A product has 255 or 256 bits. Drop the same number from both
    /// endpoints, rounding the lower one down and the upper one up.
    fn mul(self, other: Self) -> Option<Self> {
        let (low_tail, mut lo) = self.lo.carrying_mul(other.lo, 0);
        let (mut high_tail, mut hi) = self.hi.carrying_mul(other.hi, 0);
        let mut exp = self.exp + other.exp + 128;
        if lo < 1 << 127 {
            lo = (lo << 1) | (low_tail >> 127);
            hi = hi.checked_mul(2)? | (high_tail >> 127);
            high_tail <<= 1;
            exp -= 1;
        }
        hi = hi.checked_add(u128::from(high_tail != 0))?;
        Some(Self { lo, hi, exp })
    }
}

/// Scale the first 38 significant digits by powers of ten. A nonzero
/// suffix puts the original value between the prefix and its successor.
/// Return a representative only if no rounding boundary or exact result
/// can occur inside the interval, including on the finer unbounded grid
/// used to determine tininess.
fn bounded_decimal(
    digits: impl Iterator<Item = u8>,
    significant: usize,
    order: i64,
    precision: u32,
) -> Option<(u128, i64)> {
    let count = significant.min(38);
    let prefix = digits
        .take(count)
        .fold(0u128, |n, d| n * 10 + u128::from(d - b'0'));
    let mut value = DyadicInterval::integer(prefix, significant > count)?;
    let power = order - count as i64;
    let k = power.unsigned_abs() as u32;
    let remainder = k % 27;
    if remainder != 0 {
        value = value.mul(DyadicInterval::power(remainder, power < 0))?;
    }
    let mut chunks = k / 27;
    if chunks != 0 {
        let mut factor = DyadicInterval::power(27, power < 0);
        loop {
            if chunks & 1 != 0 {
                value = value.mul(factor)?;
            }
            chunks >>= 1;
            if chunks == 0 {
                break;
            }
            factor = factor.mul(factor)?;
        }
    }
    // At precision p the top p+1 bits identify the half-ulp cell. If
    // the interval has width, require it strictly inside one such cell.
    // Otherwise an exact midpoint or exact number could change the result
    // or its inexact flag even if both endpoints round to the same bits.
    let drop = 127 - precision;
    if value.lo != value.hi
        && (value.lo >> drop != value.hi >> drop || value.lo & ((1 << drop) - 1) == 0)
    {
        return None;
    }
    Some((value.lo, value.exp))
}

fn decimal_parts_to_binary(
    negative: bool,
    integer: &[u8],
    fraction: &[u8],
    dexp: i64,
    format: BinaryFormat,
    rounding: RoundingMode,
) -> BinaryConversion {
    // dexp already accounts for the radix. Keep the two slices separate so
    // even a million-digit token needs no copy of its significand.
    let digits = integer.iter().chain(fraction).copied();
    let Some(lead) = digits.clone().position(|d| d != b'0') else {
        return exact_binary(format.sign(negative));
    };
    let length = integer.len() + fraction.len() - lead;
    let decimal_exponent = dexp.saturating_add(length as i64);
    let (minimum_order, maximum_order) = match format {
        BinaryFormat::Binary32 => (-60, 50),
        BinaryFormat::Binary64 => (-400, 400),
        BinaryFormat::X87 | BinaryFormat::Binary128 => (-5100, 5000),
    };
    if decimal_exponent > maximum_order {
        return overflow_binary(negative, format, rounding);
    }
    if decimal_exponent < minimum_order {
        return tiny_binary(negative, format, rounding);
    }

    let trailing = digits.clone().rev().take_while(|&d| d == b'0').count();
    let significant = length - trailing;
    let digits = digits.skip(lead);
    if let Some((m, e2)) = bounded_decimal(
        digits.clone(),
        significant,
        decimal_exponent,
        format.precision(),
    ) {
        return dyadic_to_binary(negative, m, e2, format, rounding);
    }

    // Bound the exact arithmetic even when a long significand cancels a
    // large negative exponent. If x >= 10^(order-1), then x >= 2^lower
    // since 10 < 16. At precision p every possible rounding boundary
    // (including midpoints) at this magnitude is a multiple of 2^(lower-p).
    // The subnormal grid is coarser still. Hence all boundaries terminate
    // within p-lower decimal places. A nonzero tail past that grid can be
    // replaced by a single 1: the value stays in the same open interval,
    // preserving both directed rounding and exactness.
    let lower = 4 * (decimal_exponent - 1).min(0);
    let limit = (decimal_exponent + i64::from(format.precision()) - lower) as usize;
    let kept = significant.min(limit);
    let mut s = BigUint::from_decimal(digits.take(kept));
    let mut dexp = decimal_exponent - kept as i64;
    if significant > kept {
        s.mul_small(10);
        s.add_small(1);
        dexp -= 1;
    }
    // value = num/den, exact.
    let (num, den) = if dexp >= 0 {
        (s.mul_pow10(dexp as u32), BigUint::one())
    } else {
        (s, BigUint::one().mul_pow10((-dexp) as u32))
    };
    rational_to_binary(negative, &num, &den, format, rounding)
}

/// Correctly-rounded x87 80-bit extended ("long double" on x86-64 SysV) for the
/// value `(-1)^negative · S · 10^dexp`, returned as the ten bytes as they sit in
/// memory: significand first, little-endian, then the sign/exponent halfword.
///
/// ## Why this is not "parse to binary128, then narrow"
///
/// That can DOUBLE ROUND: an intermediate value may land exactly on an x87
/// midpoint after losing a nonzero tail. Sharing the original exact rational
/// lets each destination make its own single rounding decision.
///
/// ## The layout differs from IEEE in a way that matters twice
///
/// x87 stores the leading one EXPLICITLY, in bit 63 of the significand, where
/// binary64/binary128 leave it implicit. Two consequences:
///
///  * the exponent offset changes. A 64-bit significand puts the binary point
///    63 places up, so `exp_field = k + 63 + 16383`, against binary128's
///    `k + 112 + 16383`.
///  * subnormal promotion must be done BY HAND. An implicit-bit encoding can
///    let a carry out of the fraction field land in the exponent field and
///    promote itself to the smallest normal; here bit 63 belongs to the
///    significand, so a subnormal that rounds up to `2^63` has to have its
///    exponent field set to 1 explicitly. The numeric scale of exponent fields
///    0 and 1 is identical — both mean `2^-16445` per unit — which is precisely
///    what makes that rewrite value-preserving.
pub fn decimal_to_x87_extended(negative: bool, digits: &[u8], dexp: i32) -> [u8; 10] {
    x87_storage(
        decimal_to_binary(
            negative,
            digits,
            i64::from(dexp),
            BinaryFormat::X87,
            RoundingMode::Nearest,
        )
        .bits,
    )
}

/// Pack a sign, a 64-bit significand and a 15-bit exponent field into the ten
/// bytes of an x87 extended value, in memory order.
fn encode_x87(negative: bool, significand: u64, exp_field: u16) -> [u8; 10] {
    let mut out = [0u8; 10];
    out[..8].copy_from_slice(&significand.to_le_bytes());
    let high = (u16::from(negative) << 15) | (exp_field & 0x7fff);
    out[8..].copy_from_slice(&high.to_le_bytes());
    out
}

pub(crate) fn x87_storage(bits: u128) -> [u8; 10] {
    encode_x87(
        bits & (1u128 << 79) != 0,
        bits as u64,
        ((bits >> 64) & 0x7fff) as u16,
    )
}

/// Low 128 bits of a (<=128-bit) BigUint.
fn low128(b: &BigUint) -> u128 {
    let g = |i: usize| b.limbs.get(i).map_or(0u128, |&l| l as u128);
    g(0) | (g(1) << 32) | (g(2) << 64) | (g(3) << 96)
}

fn exact_binary(bits: u128) -> BinaryConversion {
    BinaryConversion {
        bits,
        status: FloatStatus::default(),
    }
}

fn overflow_binary(
    negative: bool,
    format: BinaryFormat,
    rounding: RoundingMode,
) -> BinaryConversion {
    let bits = match rounding.magnitude(negative) {
        MagnitudeRounding::Truncate => format.max_finite(negative),
        _ => format.infinity(negative),
    };
    BinaryConversion {
        bits,
        status: FloatStatus {
            inexact: true,
            overflow: true,
            ..FloatStatus::default()
        },
    }
}

/// A nonzero magnitude strictly below half the smallest subnormal.
fn tiny_binary(negative: bool, format: BinaryFormat, rounding: RoundingMode) -> BinaryConversion {
    let significand = u128::from(matches!(
        rounding.magnitude(negative),
        MagnitudeRounding::Away
    ));
    BinaryConversion {
        bits: format.encode(negative, significand, 0),
        status: FloatStatus {
            inexact: true,
            underflow: true,
            ..FloatStatus::default()
        },
    }
}

fn round_binary_grid(
    num: &BigUint,
    den: &BigUint,
    quantum: i64,
    rounding: MagnitudeRounding,
) -> (u128, bool) {
    let (significand, inexact) = if quantum >= 0 {
        num.round_div(&den.clone().shl_bits(quantum as u32), rounding)
    } else {
        num.clone()
            .shl_bits((-quantum) as u32)
            .round_div(den, rounding)
    };
    (low128(&significand), inexact)
}

/// Find the leading binary exponent of the original rational.
fn rational_to_binary(
    negative: bool,
    num: &BigUint,
    den: &BigUint,
    format: BinaryFormat,
    rounding: RoundingMode,
) -> BinaryConversion {
    if num.is_zero() {
        return exact_binary(format.sign(negative));
    }
    let mut exponent = num.bit_len() as i64 - den.bit_len() as i64;
    let comparison = if exponent >= 0 {
        num.cmp(&den.clone().shl_bits(exponent as u32))
    } else {
        num.clone().shl_bits((-exponent) as u32).cmp(den)
    };
    if comparison == core::cmp::Ordering::Less {
        exponent -= 1;
    }
    round_to_format(negative, exponent, format, rounding, |quantum, mode| {
        round_binary_grid(num, den, quantum, mode)
    })
}

/// Round the original magnitude to multiples of 2^quantum. Rounding with
/// an unbounded exponent establishes overflow and tininess. For a tiny value,
/// use the ORIGINAL magnitude again on the subnormal grid to avoid a second
/// rounding of an already rounded significand.
fn round_to_format(
    negative: bool,
    mut exponent: i64,
    format: BinaryFormat,
    rounding: RoundingMode,
    round: impl Fn(i64, MagnitudeRounding) -> (u128, bool),
) -> BinaryConversion {
    if exponent > format.bias() {
        return overflow_binary(negative, format, rounding);
    }
    if exponent < format.min_subnormal_exponent() - 1 {
        return tiny_binary(negative, format, rounding);
    }
    let precision = format.precision();
    let magnitude_rounding = rounding.magnitude(negative);
    let (mut significand, inexact) = round(exponent - i64::from(precision - 1), magnitude_rounding);
    if significand >= 1u128 << precision {
        significand >>= 1;
        exponent += 1;
    }
    if exponent > format.bias() {
        return overflow_binary(negative, format, rounding);
    }
    if exponent < format.min_exponent() {
        let (significand, inexact) = round(format.min_subnormal_exponent(), magnitude_rounding);
        // A carry promotes to the smallest normal, including x87's explicit
        // integer bit. Tininess was established before restricting the grid:
        // an inexact midpoint can therefore report underflow even when its
        // final value is the smallest normal.
        let exponent_field = u16::from(significand >= 1u128 << (precision - 1));
        return BinaryConversion {
            bits: format.encode(negative, significand, exponent_field),
            status: FloatStatus {
                inexact,
                underflow: inexact,
                ..FloatStatus::default()
            },
        };
    }
    BinaryConversion {
        bits: format.encode(negative, significand, (exponent + format.bias()) as u16),
        status: FloatStatus {
            inexact,
            ..FloatStatus::default()
        },
    }
}

/// Correctly-rounded binary128 bits for a hexadecimal-float significand:
/// `(-1)^negative · M · 2^(binexp - 4·frac_hex_len)`, where `M` is the integer
/// formed by `int_hex` ++ `frac_hex` (ASCII hex digits) and `binexp` is the
/// value of the `p` exponent. Handles overflow/subnormal/zero like the decimal
/// path.
pub fn hex_to_binary128(negative: bool, int_hex: &[u8], frac_hex: &[u8], binexp: i64) -> u128 {
    hex_to_binary(
        negative,
        int_hex,
        frac_hex,
        binexp,
        BinaryFormat::Binary128,
        RoundingMode::Nearest,
    )
    .bits
}

/// Convert a hexadecimal significand and exponent with one rounding to the
/// selected format. Magnitude bounds include every significand digit before
/// any exponent-dependent allocation, including very long cancelling inputs.
pub fn hex_to_binary(
    negative: bool,
    int_hex: &[u8],
    frac_hex: &[u8],
    binexp: i64,
    format: BinaryFormat,
    rounding: RoundingMode,
) -> BinaryConversion {
    // Keep at least 117 significant bits: binary128, the widest destination,
    // needs 113 plus a halfway bit. Digits below this window can affect a
    // rounding decision only by making the discarded remainder nonzero.
    let mut prefix = 0u128;
    let mut omitted = 0i64;
    let mut sticky = false;
    for &h in int_hex.iter().chain(frac_hex.iter()) {
        let digit = (h as char).to_digit(16).unwrap_or(0);
        if prefix < 1 << 116 {
            prefix = (prefix << 4) | u128::from(digit);
        } else {
            omitted += 1;
            sticky |= digit != 0;
        }
    }
    if prefix == 0 {
        return exact_binary(format.sign(negative));
    }
    let m = prefix | u128::from(sticky);
    let shift = (omitted - frac_hex.len() as i64).saturating_mul(4);
    let e2 = binexp.saturating_add(shift);
    dyadic_to_binary(negative, m, e2, format, rounding)
}

/// Round a nonzero m * 2^e2 directly, including the half-minimum grid.
fn dyadic_to_binary(
    negative: bool,
    m: u128,
    e2: i64,
    format: BinaryFormat,
    rounding: RoundingMode,
) -> BinaryConversion {
    let order = e2.saturating_add(i64::from(127 - m.leading_zeros()));
    round_to_format(negative, order, format, rounding, |quantum, mode| {
        // m * 2^e2 is already binary. Range checks precede this callback:
        // left alignment fits the destination precision, and even at half
        // the smallest subnormal we discard at most all 128 bits of m.
        let drop = quantum - e2;
        if drop <= 0 {
            return (m << -drop, false);
        }
        let kept = (m >> (drop - 1)) >> 1;
        let half = 1u128 << (drop - 1);
        let first = u8::from(m & half != 0);
        let rest = m & (half - 1) != 0;
        let increment = mode.increment(first, 1, rest, kept & 1 != 0);
        (kept + u128::from(increment), first != 0 || rest)
    })
}

/// `ecvt`-style digits for an x87 `long double`: `ndigit` significant digits,
/// the decimal-point position, and the sign.
///
/// EXACT. The value is widened to binary128 — which loses nothing, the formats
/// share an exponent field and binary128's significand contains x87's — and
/// [`classify_binary128`] yields its exact decimal expansion, which is then
/// rounded once to `ndigit` places. Nothing is routed through `f64`.
///
/// That matters at the seventeenth digit and beyond, which is exactly where a
/// live comparison against glibc caught the previous implementation: for `0.1`
/// at `ndigit = 17` an f64 round-trip gives `10000000000000001` where the long
/// double's own expansion gives `10000000000000000`.
///
/// Non-finite values follow the `ecvt` convention rather than the numeric one:
/// the digit string is `"inf"`/`"nan"` (with a leading `-` when negative),
/// `decpt` is 0, and the returned sign flag is false — the sign travels in the
/// string. That is what glibc does and what fl's `f64` `ecvt` already did.
pub fn x87_ecvt(bytes: &[u8; 10], ndigit: usize) -> (Vec<u8>, i32, bool) {
    match classify_binary128(x87_to_binary128(bytes)) {
        F128Class::Zero { negative } => (vec![b'0'; ndigit], 1, negative),
        F128Class::Infinity { negative } => {
            if ndigit == 0 {
                (Vec::new(), 1, false)
            } else {
                (nonfinite_digits(negative, b"inf"), 0, false)
            }
        }
        F128Class::Nan { negative, .. } => {
            if ndigit == 0 {
                (Vec::new(), 1, false)
            } else {
                (nonfinite_digits(negative, b"nan"), 0, false)
            }
        }
        F128Class::Finite {
            negative,
            digits,
            exp10,
        } => {
            if ndigit == 0 {
                // glibc returns an empty string and leaves decpt at the value's
                // own decimal point.
                return (Vec::new(), exp10 + digits.len() as i32, negative);
            }
            let (mut rounded, rexp) = round_to_sig_digits(&digits, exp10, ndigit);
            // `decpt` is invariant under the padding below: appending a zero
            // multiplies the integer by ten and drops the exponent by one.
            let decpt = rexp + rounded.len() as i32;
            rounded.resize(ndigit, b'0');
            (rounded, decpt, negative)
        }
    }
}

/// `fcvt`-style digits for an x87 `long double`: `ndigit` digits AFTER the
/// decimal point (negative `ndigit` rounds the integer part to `10^|ndigit|`).
///
/// Expressed through [`x87_ecvt`], because "n digits after the point" is "the
/// digits before the point, plus n, significant digits" — the count is only
/// knowable after the exact expansion places the point.
pub fn x87_fcvt(bytes: &[u8; 10], ndigit: i32) -> (Vec<u8>, i32, bool) {
    match classify_binary128(x87_to_binary128(bytes)) {
        F128Class::Zero { negative } => {
            // glibc `qfcvt(±0.0L, nd)` emits one leading zero plus `max(0, nd)`
            // fractional zeros (`nd <= 0 -> "0"`, `nd == 1 -> "00"`, `dp == 1`).
            let count = (ndigit.max(0) as usize).saturating_add(1);
            (vec![b'0'; count], 1, negative)
        }
        F128Class::Infinity { negative } => (nonfinite_digits(negative, b"inf"), 0, false),
        F128Class::Nan { negative, .. } => (nonfinite_digits(negative, b"nan"), 0, false),
        F128Class::Finite {
            negative,
            digits,
            exp10,
        } => {
            let point = exp10 + digits.len() as i32;
            let ndigit = if ndigit < 0 {
                // Negative `ndigit` rounds the integer part to the 10^|ndigit|
                // place while keeping at least the leading significant digit.
                // Values with |x| < 10 (`point <= 1`) clamp to the units place
                // (`ndigit = 0`), matching glibc (`0.6 -> "1"`, `0.5 -> "0"`,
                // `9.5 -> "10"`, `123456.0, -3 -> "123000"`).
                if point >= 2 {
                    let sig = point.saturating_add(ndigit).max(1) as usize;
                    let (mut rounded, rexp) = round_to_sig_digits(&digits, exp10, sig);
                    let decpt = rexp + rounded.len() as i32;
                    rounded.resize(decpt.max(0) as usize, b'0');
                    return (rounded, decpt, negative);
                }
                0
            } else {
                ndigit
            };
            let significant = point.saturating_add(ndigit);
            if significant <= 0 {
                // Below the requested place the whole value rounds to 0 or to a
                // single 1, and glibc's rendering of that is not the obvious
                // one. Measured:
                //
                //     qfcvt(0.6,    0) = "1"  decpt  1     qfcvt(0.5,  0) = "0" decpt  1
                //     qfcvt(0.05,   1) = "1"  decpt  0     qfcvt(0.04, 1) = ""  decpt -1
                //     qfcvt(0.006,  2) = "1"  decpt -1     qfcvt(0.005,2) = ""  decpt -2
                //
                // so a rounded-up result is "1" at decpt 1-ndigit, while a
                // rounded-down one is an EMPTY string at decpt -ndigit — except
                // at ndigit 0, where it is "0" at decpt 1, the same shape as a
                // true zero. Ties go to even, which is why 0.5 and 0.005 round
                // DOWN.
                let rounds_up = rounds_up_to_one(&digits, point, ndigit);
                return if rounds_up {
                    (vec![b'1'], 1 - ndigit, negative)
                } else if ndigit == 0 {
                    (vec![b'0'], 1, negative)
                } else {
                    (Vec::new(), -ndigit, negative)
                };
            }
            let (mut rounded, rexp) = round_to_sig_digits(&digits, exp10, significant as usize);
            let decpt = rexp + rounded.len() as i32;
            // Rounding can carry a place (0.99 -> 1.0), which changes how many
            // digits sit after the point.
            let want = decpt.saturating_add(ndigit).max(0) as usize;
            rounded.resize(want, b'0');
            (rounded, decpt, negative)
        }
    }
}

/// Does `0.<digits> * 10^point` reach one half of `10^-ndigit`?
///
/// Only asked when the value rounds away entirely, so the answer decides
/// between a single `1` and nothing. Comparing in normalised form avoids any
/// arithmetic: the threshold is `0.5 * 10^-ndigit`, so the exponents decide it
/// unless they are equal, and then the digits do. A tie goes to even, which
/// means DOWN — the alternative would be 1, which is odd.
fn rounds_up_to_one(digits: &[u8], point: i32, ndigit: i32) -> bool {
    match point.cmp(&-ndigit) {
        core::cmp::Ordering::Greater => true,
        core::cmp::Ordering::Less => false,
        core::cmp::Ordering::Equal => match digits.first().copied().unwrap_or(b'0').cmp(&b'5') {
            core::cmp::Ordering::Greater => true,
            core::cmp::Ordering::Less => false,
            // Exactly one half unless something nonzero follows.
            core::cmp::Ordering::Equal => digits[1..].iter().any(|&d| d != b'0'),
        },
    }
}

/// `ecvt`'s rendering of a non-finite: the sign lives in the string.
fn nonfinite_digits(negative: bool, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 1);
    if negative {
        out.push(b'-');
    }
    out.extend_from_slice(body);
    out
}

/// Widen an x87 80-bit extended value to IEEE binary128. EXACT, never rounds.
///
/// ## Why it cannot lose anything
///
/// The two formats were designed with the same exponent field: fifteen bits,
/// bias 16383. x87 carries a 64-bit significand and binary128 a 113-bit one, so
/// every x87 value has an exact binary128 image — including the subnormals,
/// because x87's smallest is `2^-16445` and binary128's is `2^-16494`, sixty-odd
/// binades further down.
///
/// ## Why one expression covers every class
///
/// x87 stores its leading one EXPLICITLY in bit 63; binary128 leaves it
/// implicit. Masking bit 63 off is therefore exactly the conversion for a
/// normal, and for a subnormal that bit is already clear, so the same mask is a
/// no-op. The exponent field is copied unchanged in both cases. That leaves
/// infinities and NaNs, which also fall out: an infinity is significand `2^63`,
/// which masks to a zero fraction; and a NaN's quiet bit at 62 lands on
/// binary128's quiet bit at 111, carrying its payload with it.
///
/// Verified against exact rational arithmetic over 3806 values covering normals,
/// x87 subnormals, both zeroes and the boundary encodings.
///
/// The point of it: fl already has correctly-rounded decimal *output* for
/// binary128 ([`classify_binary128`] hands back exact digits), so anything that
/// must print a `long double` can widen first and reuse that, rather than grow a
/// second decimal formatter.
pub fn x87_to_binary128(bytes: &[u8; 10]) -> u128 {
    let significand = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let sign_exp = u16::from_le_bytes([bytes[8], bytes[9]]);
    let sign = u128::from(sign_exp >> 15) << 127;
    let exp_field = u128::from(sign_exp & 0x7fff);
    // Drop the explicit integer bit; shift the remaining 63 into the top of
    // binary128's 112-bit fraction.
    let fraction = u128::from(significand & ((1u64 << 63) - 1)) << 49;
    sign | (exp_field << 112) | fraction
}

/// binary128 bits to x87 80-bit extended under explicit IEEE-754 rounding mode
/// (`0 = FE_TONEAREST`, `1 = FE_DOWNWARD`, `2 = FE_UPWARD`, `3 = FE_TOWARDZERO`).
///
/// Returns `(bytes, inexact, overflow, underflow, invalid)` so callers
/// implementing C23 narrowing operations (`f64x*f128`) can honor directed
/// rounding and raise the exact IEEE-754 exceptions on the binary128 → x87
/// narrowing step (including `invalid` when an sNaN operand is quieted).
pub fn binary128_to_x87_rounded(bits: u128, rm: u32) -> ([u8; 10], bool, bool, bool, bool) {
    let sign = (bits >> 127) as u16;
    let magnitude = bits & !(1u128 << 127);
    let exp_field = (magnitude >> 112) as u16;
    let frac112 = magnitude & ((1u128 << 112) - 1);
    let (exp, frac63, inexact, overflow, underflow, invalid) = if exp_field == 0x7fff {
        if frac112 == 0 {
            (0x7fff, 0u64, false, false, false, false)
        } else {
            // Quiet sNaNs unconditionally while preserving top payload bits.
            let is_snan = (frac112 & (1u128 << 111)) == 0;
            let payload = ((frac112 >> 49) as u64) | (1u64 << 62);
            (0x7fff, payload, false, false, false, is_snan)
        }
    } else {
        let mut q = magnitude >> 49;
        let rem = magnitude & ((1u128 << 49) - 1);
        let half = 1u128 << 48;
        let inexact = rem != 0;
        let round_up = match rm {
            1 => inexact && sign == 1, // FE_DOWNWARD
            2 => inexact && sign == 0, // FE_UPWARD
            3 => false,                // FE_TOWARDZERO
            _ => rem > half || (rem == half && (q & 1) == 1),
        };
        if round_up {
            q += 1;
        }
        let exp = (q >> 63) as u16;
        let frac63 = (q & ((1u128 << 63) - 1)) as u64;
        let overflow = exp == 0x7fff;
        // IEEE-754 §7.5 tininess-after-rounding (x86_64/x87 standard):
        // when exp_field == 0 and rounding is inexact, underflow is raised unless
        // the unbounded-exponent 64-bit significand rounding already reaches 2^-16382.
        let carries_unbounded = match rm {
            1 => sign == 1 && magnitude > ((1u128 << 112) - (1u128 << 48)),
            2 => sign == 0 && magnitude > ((1u128 << 112) - (1u128 << 48)),
            3 => false,
            _ => magnitude >= ((1u128 << 112) - (1u128 << 47)),
        };
        let underflow = exp_field == 0 && inexact && !carries_unbounded;
        (exp, frac63, inexact || overflow, overflow, underflow, false)
    };
    // The explicit integer bit: set for normals, infinities and NaNs.
    let int_bit = if exp == 0 { 0 } else { 1u64 << 63 };
    let mut out = [0u8; 10];
    out[..8].copy_from_slice(&(int_bit | frac63).to_le_bytes());
    out[8..].copy_from_slice(&((sign << 15) | exp).to_le_bytes());
    (out, inexact, overflow, underflow, invalid)
}

/// Narrow binary128 bits to IEEE-754 binary32 or binary64 under explicit
/// rounding mode (`0 = FE_TONEAREST`, `1 = FE_DOWNWARD`, `2 = FE_UPWARD`,
/// `3 = FE_TOWARDZERO`), returning `(bits, inexact, overflow, underflow, invalid)`.
/// Uses IEEE-754 §7.5 tininess-after-rounding (matching x86_64 SSE / aarch64).
fn binary128_to_ieee_narrow(
    bits: u128,
    rm: u32,
    exp_bits: u32,
    frac_bits: u32,
) -> (u64, bool, bool, bool, bool) {
    let exp_max = (1i32 << exp_bits) - 1;
    let bias = exp_max >> 1;
    let min_normal_exp = 1 - bias;
    let max_normal_exp = bias;
    let sign = ((bits >> 127) & 1) as u64;
    let sign_shift = exp_bits + frac_bits;
    let exp_field = ((bits >> 112) & 0x7fff) as u32;
    let frac112 = bits & ((1u128 << 112) - 1);

    if exp_field == 0x7fff {
        if frac112 == 0 {
            return (
                (sign << sign_shift) | ((exp_max as u64) << frac_bits),
                false,
                false,
                false,
                false,
            );
        }
        let is_snan = (frac112 & (1u128 << 111)) == 0;
        let qbit = 1u64 << (frac_bits - 1);
        let payload = ((frac112 >> (112 - frac_bits)) as u64) | qbit;
        return (
            (sign << sign_shift) | ((exp_max as u64) << frac_bits) | payload,
            false,
            false,
            false,
            is_snan,
        );
    }
    if exp_field == 0 && frac112 == 0 {
        return (sign << sign_shift, false, false, false, false);
    }

    let (unbiased_exp, sig113) = if exp_field != 0 {
        (exp_field as i32 - 16_383, (1u128 << 112) | frac112)
    } else {
        let shift = frac112.leading_zeros() as i32 - 15;
        (1 - 16_383 - shift, frac112 << (shift as u32))
    };

    // Unbounded-exponent rounding: gives the exact normal result AND the
    // IEEE-754 §7.5 tininess-after-rounding predicate for subnormals.
    let drop = 112 - frac_bits;
    let u_q = sig113 >> drop;
    let u_rem = sig113 & ((1u128 << drop) - 1);
    let u_half = 1u128 << (drop - 1);
    let u_inexact = u_rem != 0;
    let u_round_up = match rm {
        1 => u_inexact && sign == 1,
        2 => u_inexact && sign == 0,
        3 => false,
        _ => u_rem > u_half || (u_rem == u_half && (u_q & 1) == 1),
    };
    let mut u_q_rounded = u_q + u128::from(u_round_up);
    let mut u_exp = unbiased_exp;
    if u_q_rounded == (1u128 << (frac_bits + 1)) {
        u_q_rounded >>= 1;
        u_exp += 1;
    }

    if u_exp > max_normal_exp {
        let to_inf = match rm {
            1 => sign == 1,
            2 => sign == 0,
            3 => false,
            _ => true,
        };
        let out = if to_inf {
            (sign << sign_shift) | ((exp_max as u64) << frac_bits)
        } else {
            (sign << sign_shift) | (((exp_max - 1) as u64) << frac_bits) | ((1u64 << frac_bits) - 1)
        };
        return (out, true, true, false, false);
    }

    if unbiased_exp >= min_normal_exp {
        let biased_exp = (u_exp + bias) as u64;
        let frac = (u_q_rounded as u64) & ((1u64 << frac_bits) - 1);
        let out = (sign << sign_shift) | (biased_exp << frac_bits) | frac;
        return (out, u_inexact, false, false, false);
    }

    // Subnormal destination range (`unbiased_exp < min_normal_exp`).
    let shift = (min_normal_exp - unbiased_exp) as u32;
    let total_drop = drop + shift;
    let (q_sub, sub_inexact) = if total_drop > 113 {
        let round_up = match rm {
            1 => sign == 1,
            2 => sign == 0,
            _ => false,
        };
        (u64::from(round_up), true)
    } else {
        let (q_raw, rem) = if total_drop == 113 {
            (0u128, sig113)
        } else {
            (sig113 >> total_drop, sig113 & ((1u128 << total_drop) - 1))
        };
        let half = 1u128 << (total_drop - 1);
        let inexact = rem != 0;
        let round_up = match rm {
            1 => inexact && sign == 1,
            2 => inexact && sign == 0,
            3 => false,
            _ => rem > half || (rem == half && (q_raw & 1) == 1),
        };
        ((q_raw as u64) + u64::from(round_up), inexact)
    };
    let out = (sign << sign_shift) | q_sub;
    let underflow = u_exp < min_normal_exp && sub_inexact;
    (out, sub_inexact, false, underflow, false)
}

/// binary128 bits to IEEE-754 binary64 (`f64`) under explicit rounding mode.
/// Returns `(value, inexact, overflow, underflow, invalid)`.
pub fn binary128_to_f64_rounded(bits: u128, rm: u32) -> (f64, bool, bool, bool, bool) {
    let (out, inexact, overflow, underflow, invalid) = binary128_to_ieee_narrow(bits, rm, 11, 52);
    (f64::from_bits(out), inexact, overflow, underflow, invalid)
}

/// binary128 bits to IEEE-754 binary32 (`f32`) under explicit rounding mode.
/// Returns `(value, inexact, overflow, underflow, invalid)`.
pub fn binary128_to_f32_rounded(bits: u128, rm: u32) -> (f32, bool, bool, bool, bool) {
    let (out, inexact, overflow, underflow, invalid) = binary128_to_ieee_narrow(bits, rm, 8, 23);
    (
        f32::from_bits(out as u32),
        inexact,
        overflow,
        underflow,
        invalid,
    )
}

/// binary128 bits to x87 80-bit extended, rounded to nearest-even.
///
/// The inverse of [`x87_to_binary128`] wherever that one is defined, and the
/// rounding step for any `long double` result computed in binary128. Both
/// formats have a 15-bit exponent with bias 16383, so only the fraction
/// narrows (112 to 63 bits): `exponent:fraction` rounded as one integer lets a
/// carry out of the fraction bump the exponent -- into the next binade, from
/// subnormal to normal, or to infinity. NaNs keep their top payload bits and
/// are unconditionally quieted (bit 62 set).
pub fn binary128_to_x87(bits: u128) -> [u8; 10] {
    binary128_to_x87_rounded(bits, 0).0
}

/// Correctly-rounded x87 80-bit extended for the hexadecimal value
/// `(-1)^negative · 0x<int_hex>.<frac_hex> · 2^binexp`.
///
/// The sibling of [`hex_to_binary128`], and rounded once for the same reason
/// [`decimal_to_x87_extended`] is.
pub fn hex_to_x87_extended(
    negative: bool,
    int_hex: &[u8],
    frac_hex: &[u8],
    binexp: i64,
) -> [u8; 10] {
    x87_storage(
        hex_to_binary(
            negative,
            int_hex,
            frac_hex,
            binexp,
            BinaryFormat::X87,
            RoundingMode::Nearest,
        )
        .bits,
    )
}

/// What [`strtold_scan`] found.
pub struct X87Scan {
    /// The x87 extended value, in memory order.
    pub bytes: [u8; 10],
    /// Bytes consumed. Zero means no conversion was performed, and the caller
    /// must set `endptr` to the ORIGINAL pointer rather than to the point where
    /// scanning stopped.
    pub consumed: usize,
    /// Whether the caller should set `ERANGE`.
    pub range_error: bool,
}

/// Scan the C `strtod` grammar and produce an x87 extended value.
///
/// This is `strtold`'s whole front end: leading whitespace, an optional sign,
/// then `inf`/`infinity`, `nan[(n-char-sequence)]`, a hexadecimal
/// `0x<hex>[.<hex>][p<exp>]`, or a decimal `<digits>[.<digits>][e<exp>]`.
///
/// ## Rules that are not what the wording suggests
///
/// All of these were read off glibc rather than off the standard, and each one
/// would be a plausible thing to get wrong:
///
/// ```text
///   "1e"        consumes 1, not 2   an incomplete exponent BACKTRACKS
///   "0x"        consumes 1, not 2   the "0" survives as a decimal zero
///   "0x.p1"     consumes 1          likewise: no hex digits at all
///   "0x1"       consumes 3          the p-exponent is OPTIONAL
///   "nan(0x10)" payload 16          the n-char-sequence is parsed BASE-0
///   "nan(abc)"  payload 0           a failed payload parse is 0, not a refusal
///   "nan(12"    consumes 3          an unterminated sequence is not consumed
///   "- 1"       consumes 0          no space is allowed after the sign
///   "  1.5xyz"  consumes 5          trailing garbage simply ends the scan
/// ```
///
/// Range status comes from the exact conversion, rather than the encoded
/// result's exponent: exact subnormals preserve `errno`, while a tiny inexact
/// value can report `ERANGE` even if rounding promotes it to the smallest
/// normal. This core convenience API uses round-to-nearest, ties-to-even;
/// ABI entrypoints pass the caller's direction to [`parse_binary_c`].
pub fn strtold_scan(s: &[u8]) -> X87Scan {
    // A non-"." LC_NUMERIC radix: parse the C form (offsets unchanged).
    match crate::stdlib::conversion::c_radix_copy(s) {
        Some(c_form) => strtold_scan_c(&c_form),
        None => strtold_scan_c(s),
    }
}

/// [`strtold_scan`] for input whose radix is ".", independent of the current
/// locale. ABI callers use this after resolving an explicit locale object.
pub fn strtold_scan_c(s: &[u8]) -> X87Scan {
    let parsed = parse_binary_c(s, BinaryFormat::X87, RoundingMode::Nearest);
    X87Scan {
        bytes: x87_storage(parsed.bits),
        consumed: parsed.consumed,
        range_error: parsed.status.range_error(),
    }
}

/// Round short decimal tokens without allocating digit or big-integer buffers.
/// The scanner has already checked the digits and adjusted the exponent for
/// the radix position. Nonzero magnitudes here lie in [10^-19, 10^38), so
/// even binary32 is normal and finite, including a possible rounding carry.
fn short_decimal(
    negative: bool,
    integer: &[u8],
    fraction: &[u8],
    dexp: i64,
    format: BinaryFormat,
    rounding: RoundingMode,
) -> Option<BinaryConversion> {
    if integer.len() + fraction.len() > 19 || !(-19..=19).contains(&dexp) {
        return None;
    }
    // Both factors fit u64, and their product fits u128.
    let digits = integer
        .iter()
        .chain(fraction)
        .fold(0u64, |n, &d| n * 10 + u64::from(d - b'0'));
    if digits == 0 {
        return Some(exact_binary(format.sign(negative)));
    }
    let scale = u128::from(10u64.pow(dexp.unsigned_abs() as u32));
    let (mut num, mut den) = if dexp < 0 {
        (u128::from(digits), scale)
    } else {
        (u128::from(digits) * scale, 1)
    };

    // Align the leading bits to find floor(log2(num/den)). The initial
    // difference of bit lengths can overestimate the exponent by one.
    let mut exponent = i64::from(den.leading_zeros()) - i64::from(num.leading_zeros());
    let below = if exponent >= 0 {
        num < den << exponent
    } else {
        num << -exponent < den
    };
    exponent -= i64::from(below);
    let precision = format.precision();
    let shift = i64::from(precision - 1) - exponent;
    let mut high = 0;
    if shift > i64::from(num.leading_zeros()) {
        // Only a fractional binary128 conversion can overflow the alignment.
        // num and den then fit 64 bits, so shift > 64. Divide the high
        // part first and carry its exact remainder into the low 64 bits.
        // The aligned numerator is < 2^113 * den, so both steps fit u128.
        num <<= shift - 64;
        high = (num / den) << 64;
        num = (num % den) << 64;
    } else if shift >= 0 {
        num <<= shift;
    } else {
        // den * 2^exponent <= num, so this smaller shift always fits.
        den <<= -shift;
    }

    let mut significand = high | (num / den);
    let remainder = num % den;
    let inexact = remainder != 0;
    let increment = match rounding.magnitude(negative) {
        MagnitudeRounding::Even => {
            remainder > den - remainder || (remainder == den - remainder && significand & 1 != 0)
        }
        MagnitudeRounding::Away => inexact,
        MagnitudeRounding::Truncate => false,
    };
    significand += u128::from(increment);
    if significand == 1u128 << precision {
        significand >>= 1;
        exponent += 1;
    }
    Some(BinaryConversion {
        bits: format.encode(negative, significand, (exponent + format.bias()) as u16),
        status: FloatStatus {
            inexact,
            ..FloatStatus::default()
        },
    })
}

/// Scan a bounded C-locale floating-point subject sequence and round its
/// exact value directly to the requested destination format. Input may be
/// NUL-terminated or end at the slice boundary. No floating-point operations
/// or environment mutations occur, so callers may discard a speculative
/// prefix without leaking exception flags.
pub fn parse_binary_c(s: &[u8], format: BinaryFormat, rounding: RoundingMode) -> BinaryParse {
    let at = |i: usize| -> u8 { s.get(i).copied().unwrap_or(0) };
    let is_digit = |b: u8| b.is_ascii_digit();
    let is_hex = |b: u8| b.is_ascii_hexdigit();
    let eq_ci = |b: u8, c: u8| b.to_ascii_lowercase() == c;
    let matches_ci =
        |i: usize, word: &[u8]| word.iter().enumerate().all(|(k, &c)| eq_ci(at(i + k), c));

    let mut i = 0usize;
    while matches!(at(i), b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut negative = false;
    match at(i) {
        b'+' => i += 1,
        b'-' => {
            negative = true;
            i += 1;
        }
        _ => {}
    }

    if matches_ci(i, b"inf") {
        let mut j = i + 3;
        if matches_ci(j, b"inity") {
            j += 5;
        }
        return BinaryParse {
            bits: format.infinity(negative),
            consumed: j,
            status: FloatStatus::default(),
        };
    }

    if matches_ci(i, b"nan") {
        let mut j = i + 3;
        let mut payload = 0u64;
        let mut payload_overflow = false;
        if at(j) == b'(' {
            let start = j + 1;
            let mut k = start;
            while k < s.len() && (at(k).is_ascii_alphanumeric() || at(k) == b'_') {
                k += 1;
            }
            if at(k) == b')' {
                (payload, payload_overflow) = parse_nan_tag(&s[start..k]);
                j = k + 1;
            }
        }
        return BinaryParse {
            bits: format.quiet_nan(negative, payload),
            consumed: j,
            status: FloatStatus {
                payload_overflow,
                ..FloatStatus::default()
            },
        };
    }

    if at(i) == b'0' && eq_ci(at(i + 1), b'x') {
        let int_start = i + 2;
        let mut j = int_start;
        while is_hex(at(j)) && j < s.len() {
            j += 1;
        }
        let int_end = j;
        let (mut frac_start, mut frac_end) = (j, j);
        if at(j) == b'.' {
            j += 1;
            frac_start = j;
            while is_hex(at(j)) && j < s.len() {
                j += 1;
            }
            frac_end = j;
        }
        if int_end != int_start || frac_end != frac_start {
            let mut binexp = 0i64;
            let mut after = j;
            if eq_ci(at(j), b'p') {
                let mut e = j + 1;
                let mut eneg = false;
                match at(e) {
                    b'+' => e += 1,
                    b'-' => {
                        eneg = true;
                        e += 1;
                    }
                    _ => {}
                }
                let digits_start = e;
                let mut value = 0i64;
                while is_digit(at(e)) && e < s.len() {
                    value = value
                        .saturating_mul(10)
                        .saturating_add(i64::from(at(e) - b'0'));
                    e += 1;
                }
                if e > digits_start {
                    binexp = if eneg { -value } else { value };
                    after = e;
                }
            }
            let converted = hex_to_binary(
                negative,
                &s[int_start..int_end],
                &s[frac_start..frac_end],
                binexp,
                format,
                rounding,
            );
            return BinaryParse {
                bits: converted.bits,
                consumed: after,
                status: converted.status,
            };
        }
        // "0x" with no hex digits at all: the "0" is a decimal zero and the "x"
        // is not consumed.
        return BinaryParse {
            bits: format.sign(negative),
            consumed: i + 1,
            status: FloatStatus::default(),
        };
    }

    let int_start = i;
    while is_digit(at(i)) && i < s.len() {
        i += 1;
    }
    let int_end = i;
    let (mut frac_start, mut frac_end) = (i, i);
    if at(i) == b'.' {
        i += 1;
        frac_start = i;
        while is_digit(at(i)) && i < s.len() {
            i += 1;
        }
        frac_end = i;
    }
    if int_end == int_start && frac_end == frac_start {
        // No conversion. `consumed` is zero so the caller restores the original
        // pointer rather than reporting where the scan gave up.
        return BinaryParse {
            bits: 0,
            consumed: 0,
            status: FloatStatus::default(),
        };
    }

    let mut dexp_e = 0i64;
    let mut after = i;
    if eq_ci(at(i), b'e') {
        let mut e = i + 1;
        let mut eneg = false;
        match at(e) {
            b'+' => e += 1,
            b'-' => {
                eneg = true;
                e += 1;
            }
            _ => {}
        }
        let digits_start = e;
        let mut value = 0i64;
        while is_digit(at(e)) && e < s.len() {
            value = value
                .saturating_mul(10)
                .saturating_add(i64::from(at(e) - b'0'));
            e += 1;
        }
        if e > digits_start {
            dexp_e = if eneg { -value } else { value };
            after = e;
        }
    }

    let integer = &s[int_start..int_end];
    let fraction = &s[frac_start..frac_end];
    let dexp = dexp_e.saturating_sub(fraction.len() as i64);
    let converted = short_decimal(negative, integer, fraction, dexp, format, rounding)
        .unwrap_or_else(|| {
            decimal_parts_to_binary(negative, integer, fraction, dexp, format, rounding)
        });
    BinaryParse {
        bits: converted.bits,
        consumed: after,
        status: converted.status,
    }
}

/// GNU NaN tags use a base-0 unsigned 64-bit integer for every destination
/// width, including binary128. A nonnumeric suffix discards the payload, but
/// does not discard a range error from an overflowing numeric prefix.
fn parse_nan_tag(seq: &[u8]) -> (u64, bool) {
    let mut i = 0usize;
    let mut radix = 10u32;
    if seq.len() > i + 1 && seq[i] == b'0' && (seq[i + 1] | 0x20) == b'x' {
        radix = 16;
        i += 2;
    } else if seq.len() > i && seq[i] == b'0' {
        radix = 8;
        i += 1;
    }
    let start = i;
    let mut value = 0u64;
    let mut overflow = false;
    while i < seq.len() {
        match (seq[i] as char).to_digit(radix) {
            Some(d) => {
                if let Some(next) = value
                    .checked_mul(u64::from(radix))
                    .and_then(|v| v.checked_add(u64::from(d)))
                {
                    value = next;
                } else {
                    value = u64::MAX;
                    overflow = true;
                }
                i += 1;
            }
            None => break,
        }
    }
    if i == start || i != seq.len() {
        (0, overflow)
    } else {
        (value, overflow)
    }
}

/// Round a canonical significand (`digits`, `exp10`) — where the value equals
/// `(digits as integer) · 10^exp10` — to at most `max_sig` significant decimal
/// digits using round-half-to-even, returning a new canonical `(digits, exp10)`
/// (trailing zeros stripped). `max_sig` must be >= 1.
///
/// This is the rounding primitive shared by the `%e`/`%g` conversions; `%f`
/// rounding to a fixed number of fractional places maps onto it by choosing
/// `max_sig` from the value's magnitude.
pub fn round_to_sig_digits(digits: &[u8], exp10: i32, max_sig: usize) -> (Vec<u8>, i32) {
    round_to_sig_digits_with(digits, exp10, max_sig, MagnitudeRounding::Even)
}

fn round_to_sig_digits_with(
    digits: &[u8],
    exp10: i32,
    max_sig: usize,
    rounding: MagnitudeRounding,
) -> (Vec<u8>, i32) {
    let n = digits.len();
    if max_sig == 0 || n <= max_sig {
        return (digits.to_vec(), exp10);
    }
    let dropped = n - max_sig;
    let mut kept: Vec<u8> = digits[..max_sig].to_vec();
    let round_up = rounding.increment(
        digits[max_sig] - b'0',
        5,
        digits[max_sig + 1..].iter().any(|&d| d != b'0'),
        (kept[max_sig - 1] - b'0') % 2 == 1,
    );
    let mut new_exp10 = exp10 + dropped as i32;
    if round_up {
        let mut i = max_sig;
        loop {
            if i == 0 {
                // Carry out of the most-significant digit: 99..9 -> 100..0.
                // Keep `max_sig` significant digits by dropping the new trailing
                // zero and bumping the exponent.
                kept.insert(0, b'1');
                kept.pop();
                new_exp10 += 1;
                break;
            }
            i -= 1;
            if kept[i] == b'9' {
                kept[i] = b'0';
            } else {
                kept[i] += 1;
                break;
            }
        }
    }
    while kept.len() > 1 && kept.last() == Some(&b'0') {
        kept.pop();
        new_exp10 += 1;
    }
    (kept, new_exp10)
}

/// A parsed `strfrom`-style conversion spec: `%[flags][width][.precision]CONV`.
#[derive(Clone, Copy, Debug)]
pub struct FmtSpec {
    pub conv: u8,
    pub precision: Option<usize>,
    pub width: usize,
    pub left: bool,
    pub plus: bool,
    pub space: bool,
    pub alt: bool,
    pub zero: bool,
}

fn sci_exp(digits: &[u8], exp10: i32) -> i32 {
    exp10 + digits.len() as i32 - 1
}

fn finite_parts(cls: &F128Class) -> (Vec<u8>, i32) {
    match cls {
        F128Class::Finite { digits, exp10, .. } => (digits.clone(), *exp10),
        F128Class::Zero { .. } => (vec![b'0'], 0),
        _ => (vec![b'0'], 0),
    }
}

/// Scientific (`%e`) body, unsigned. `p` fractional digits; `strip` removes
/// trailing zeros (for `%g`).
fn render_e(
    digits: &[u8],
    exp10: i32,
    p: usize,
    upper: bool,
    alt: bool,
    strip: bool,
    rounding: MagnitudeRounding,
) -> Vec<u8> {
    let (rd, rexp10) = round_to_sig_digits_with(digits, exp10, p + 1, rounding);
    let x = sci_exp(&rd, rexp10);
    let mut sig = rd;
    while sig.len() < p + 1 {
        sig.push(b'0');
    }
    let d0 = sig[0];
    let mut frac: Vec<u8> = sig[1..p + 1].to_vec();
    if strip {
        while frac.last() == Some(&b'0') {
            frac.pop();
        }
    }
    let mut out = vec![d0];
    if !frac.is_empty() {
        out.push(b'.');
        out.extend_from_slice(&frac);
    } else if alt {
        out.push(b'.');
    }
    out.push(if upper { b'E' } else { b'e' });
    out.push(if x < 0 { b'-' } else { b'+' });
    let es = x.unsigned_abs().to_string();
    if es.len() < 2 {
        out.push(b'0');
    }
    out.extend_from_slice(es.as_bytes());
    out
}

/// Fixed-point (`%f`) body, unsigned. `p` fractional digits; `strip` for `%g`.
fn render_f(
    digits: &[u8],
    exp10: i32,
    p: usize,
    alt: bool,
    strip: bool,
    rounding: MagnitudeRounding,
) -> Vec<u8> {
    let x0 = sci_exp(digits, exp10);
    let keep = x0 + 1 + p as i32;
    let (rd, rexp10) = if keep >= 1 {
        round_to_sig_digits_with(digits, exp10, keep as usize, rounding)
    } else {
        // Value is below the last retained fractional place: rounds to 0, or up
        // to one unit in the last place if it is >= half.
        let round_up = if keep == 0 {
            rounding.increment(
                digits[0] - b'0',
                5,
                digits[1..].iter().any(|&d| d != b'0'),
                false,
            )
        } else {
            rounding.increment(0, 5, digits.iter().any(|&d| d != b'0'), false)
        };
        if round_up {
            (vec![b'1'], -(p as i32))
        } else {
            (vec![b'0'], 0)
        }
    };
    let x = sci_exp(&rd, rexp10);
    let digit_at = |k: i32| -> u8 {
        let i = x - k;
        if i >= 0 && (i as usize) < rd.len() {
            rd[i as usize]
        } else {
            b'0'
        }
    };
    let mut int_part = Vec::new();
    if x < 0 {
        int_part.push(b'0');
    } else {
        for k in (0..=x).rev() {
            int_part.push(digit_at(k));
        }
    }
    let mut frac = Vec::new();
    for kk in 1..=p as i32 {
        frac.push(digit_at(-kk));
    }
    if strip {
        while frac.last() == Some(&b'0') {
            frac.pop();
        }
    }
    let mut out = int_part;
    if !frac.is_empty() {
        out.push(b'.');
        out.extend_from_slice(&frac);
    } else if alt {
        out.push(b'.');
    }
    out
}

/// General (`%g`) body, unsigned.
fn render_g(
    digits: &[u8],
    exp10: i32,
    precision: Option<usize>,
    upper: bool,
    alt: bool,
    rounding: MagnitudeRounding,
) -> Vec<u8> {
    let mut p = precision.unwrap_or(6);
    if p == 0 {
        p = 1;
    }
    let (rd, rexp10) = round_to_sig_digits_with(digits, exp10, p, rounding);
    let x = sci_exp(&rd, rexp10);
    if x < -4 || x >= p as i32 {
        render_e(digits, exp10, p - 1, upper, alt, !alt, rounding)
    } else {
        render_f(
            digits,
            exp10,
            (p as i32 - 1 - x).max(0) as usize,
            alt,
            !alt,
            rounding,
        )
    }
}

/// Round a hex-float significand — a leading digit plus its fraction nibbles —
/// to `p_opt` fraction digits, in place, and return the leading digit.
///
/// Round the hexadecimal digits in the active magnitude direction. The
/// default is half-to-even. MEASURED against the running glibc: at precision 0
/// `0x8.8` stays `0x8` (kept digit even) while `0x9.8` becomes `0xa` (odd rounds
/// up), and `0x8.8000000000000001` goes to `0x9` because a nonzero tail past the
/// `8` breaks the tie. With no precision the fraction keeps every significant
/// digit and trailing zeros are stripped.
///
/// The carry can push the leading digit past `0xf`. binary128 enters with a lead
/// of 0 or 1 and cannot, but an x87 significand's leading nibble is `0x8..0xf`
/// for every normal, so [`render_a_x87`] renormalises on the way out.
fn round_hex_nibbles(
    nibs: &mut Vec<u8>,
    lead: u32,
    p_opt: Option<usize>,
    rounding: MagnitudeRounding,
) -> u32 {
    let mut lead = lead;
    match p_opt {
        Some(p) if p < nibs.len() => {
            let round_nib = nibs[p];
            let rest_nonzero = nibs[p + 1..].iter().any(|&x| x != 0);
            let last_kept = if p == 0 { lead as u8 } else { nibs[p - 1] };
            let round_up = rounding.increment(round_nib, 8, rest_nonzero, (last_kept & 1) == 1);
            nibs.truncate(p);
            if round_up {
                let mut carry = true;
                let mut i = p;
                while carry && i > 0 {
                    i -= 1;
                    if nibs[i] == 0xf {
                        nibs[i] = 0;
                    } else {
                        nibs[i] += 1;
                        carry = false;
                    }
                }
                if carry {
                    lead += 1;
                }
            }
        }
        Some(p) => {
            while nibs.len() < p {
                nibs.push(0);
            }
        }
        None => {
            while nibs.last() == Some(&0) {
                nibs.pop();
            }
        }
    }
    lead
}

/// Hex float (`%a`) body, unsigned, including the `0x`/`0X` prefix.
fn render_a(
    bits: u128,
    p_opt: Option<usize>,
    upper: bool,
    alt: bool,
    rounding: MagnitudeRounding,
) -> Vec<u8> {
    let exp_field = ((bits >> 112) & 0x7fff) as i32;
    let mantissa = bits & ((1u128 << 112) - 1);
    let (lead, exp2): (u32, i32) = if exp_field == 0 {
        if mantissa == 0 { (0, 0) } else { (0, -16382) }
    } else {
        (1, exp_field - 16383)
    };
    let mut nibs: Vec<u8> = (0..28)
        .rev()
        .map(|i| ((mantissa >> (i * 4)) & 0xf) as u8)
        .collect();
    let lead = round_hex_nibbles(&mut nibs, lead, p_opt, rounding);
    emit_hex_float(lead, &nibs, exp2, upper, alt)
}

/// Hex float (`%La`) body for an x87 80-bit extended value, unsigned.
///
/// ## Why this is not `render_a` on the widened value
///
/// `%a` renders an ENCODING, not just a value, and glibc renders a `long
/// double`'s from the x87 significand as it stands: the leading hex digit is the
/// TOP NIBBLE of the 64-bit significand — `0x8..0xf` for every normal, because
/// x87 stores its integer bit explicitly — and the exponent is the unbiased one
/// less three, since three of that digit's four bits sit left of the binary
/// point. Widening to binary128 and reusing [`render_a`] prints the same VALUE
/// in the `0x1.<...>` form: `0x1.921fb54442d18468p+1` for pi where glibc prints
/// `0xc.90fdaa22168c235p-2`. Equal numbers, different strings, and `%a` is
/// compared as a string.
fn render_a_x87(
    significand: u64,
    exp_field: u16,
    p_opt: Option<usize>,
    upper: bool,
    alt: bool,
    rounding: MagnitudeRounding,
) -> Vec<u8> {
    // Exponent fields 0 and 1 denote the same scale, so `max(1)` is the whole
    // subnormal handling — the leading nibble is simply 0 there, which is why
    // `0x0.000000000000001p-16385` is how glibc prints the smallest subnormal.
    // Zero is the one value that does not follow: it prints at `p+0`, not at the
    // subnormal exponent.
    let (lead, mut exp2) = if significand == 0 && exp_field == 0 {
        (0u32, 0i32)
    } else {
        (
            (significand >> 60) as u32,
            i32::from(exp_field.max(1)) - 16383 - 3,
        )
    };
    let mut nibs: Vec<u8> = (0..15)
        .rev()
        .map(|i| ((significand >> (i * 4)) & 0xf) as u8)
        .collect();
    let mut lead = round_hex_nibbles(&mut nibs, lead, p_opt, rounding);
    if lead > 0xf {
        // The carry left the leading digit entirely: `0xf.8` at precision 0 is
        // `0x1p+1`, not `0x10p-3`. One hex digit is four binades.
        lead = 1;
        exp2 += 4;
    }
    emit_hex_float(lead, &nibs, exp2, upper, alt)
}

/// Assemble `0x<lead>[.<nibs>]p<exp2>` from an already-rounded significand.
fn emit_hex_float(lead: u32, nibs: &[u8], exp2: i32, upper: bool, alt: bool) -> Vec<u8> {
    let hexdig: &[u8] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out: Vec<u8> = if upper {
        b"0X".to_vec()
    } else {
        b"0x".to_vec()
    };
    out.push(hexdig[lead as usize]);
    if !nibs.is_empty() || alt {
        out.push(b'.');
        for &nb in nibs {
            out.push(hexdig[nb as usize]);
        }
    }
    out.push(if upper { b'P' } else { b'p' });
    out.push(if exp2 < 0 { b'-' } else { b'+' });
    out.extend_from_slice(exp2.unsigned_abs().to_string().as_bytes());
    out
}

/// Apply minimum field width to `sign ++ body`. `is_hex` marks `%a` so the `0`
/// flag pads after the `0x` prefix. Specials pass `numeric = false` to force
/// space padding regardless of the `0` flag.
fn assemble(sign: &[u8], body: &[u8], spec: &FmtSpec, is_hex: bool, numeric: bool) -> Vec<u8> {
    let content = sign.len() + body.len();
    if content >= spec.width {
        let mut v = Vec::with_capacity(content);
        v.extend_from_slice(sign);
        v.extend_from_slice(body);
        return v;
    }
    let pad = spec.width - content;
    if spec.left {
        let mut v = Vec::from(sign);
        v.extend_from_slice(body);
        v.extend(std::iter::repeat_n(b' ', pad));
        v
    } else if spec.zero && numeric {
        let split = if is_hex { 2 } else { 0 };
        let mut v = Vec::from(sign);
        v.extend_from_slice(&body[..split]);
        v.extend(std::iter::repeat_n(b'0', pad));
        v.extend_from_slice(&body[split..]);
        v
    } else {
        let mut v: Vec<u8> = std::iter::repeat_n(b' ', pad).collect();
        v.extend_from_slice(sign);
        v.extend_from_slice(body);
        v
    }
}

/// Widen the encoding exactly, including binary64 subnormals and NaN payloads.
/// No floating arithmetic can introduce an extra rounding step here.
fn binary64_to_binary128(bits: u64) -> u128 {
    let sign = u128::from(bits >> 63) << 127;
    let exponent = ((bits >> 52) & 0x7ff) as i32;
    let fraction = bits & ((1u64 << 52) - 1);
    match exponent {
        0 if fraction == 0 => sign,
        0 => {
            let top = 63 - fraction.leading_zeros();
            let normalized = u128::from(fraction) << (112 - top);
            sign | (((top as i32 - 1074 + 16383) as u128) << 112)
                | (normalized & ((1u128 << 112) - 1))
        }
        0x7ff => sign | (0x7fffu128 << 112) | (u128::from(fraction) << 60),
        _ => sign | (((exponent - 1023 + 16383) as u128) << 112) | (u128::from(fraction) << 60),
    }
}

/// Format a binary64 value using the exact shared rounding engine. Decimal
/// conversions widen without loss. Hex conversions retain binary64's encoding:
/// subnormals have a leading zero and exponent -1022, rather than the widened
/// binary128 value's normalized exponent.
pub fn format_binary64(value: f64, spec: &FmtSpec) -> Vec<u8> {
    let bits = value.to_bits();
    if !spec.conv.eq_ignore_ascii_case(&b'a') || !value.is_finite() || value == 0.0 {
        return format_binary128(binary64_to_binary128(bits), spec);
    }
    let negative = bits >> 63 != 0;
    let exponent = ((bits >> 52) & 0x7ff) as i32;
    let fraction = bits & ((1u64 << 52) - 1);
    let mut nibs: Vec<u8> = (0..13)
        .rev()
        .map(|i| ((fraction >> (i * 4)) & 0xf) as u8)
        .collect();
    let lead = round_hex_nibbles(
        &mut nibs,
        u32::from(exponent != 0),
        spec.precision,
        RoundingMode::current().magnitude(negative),
    );
    let upper = spec.conv.is_ascii_uppercase();
    let body = emit_hex_float(
        lead,
        &nibs,
        if exponent == 0 {
            -1022
        } else {
            exponent - 1023
        },
        upper,
        spec.alt,
    );
    let sign: &[u8] = if negative {
        b"-"
    } else if spec.plus {
        b"+"
    } else if spec.space {
        b" "
    } else {
        b""
    };
    assemble(sign, &body, spec, true, true)
}

/// Format a binary128 value per `spec`, returning the bytes (no NUL), matching
/// glibc's `strfromf128` / `printf` float conversions.
pub fn format_binary128(bits: u128, spec: &FmtSpec) -> Vec<u8> {
    let upper = spec.conv.is_ascii_uppercase();
    let cls = classify_binary128(bits);
    let negative = match cls {
        F128Class::Zero { negative }
        | F128Class::Infinity { negative }
        | F128Class::Nan { negative, .. }
        | F128Class::Finite { negative, .. } => negative,
    };
    let sign: &[u8] = if negative {
        b"-"
    } else if spec.plus {
        b"+"
    } else if spec.space {
        b" "
    } else {
        b""
    };

    if matches!(cls, F128Class::Infinity { .. }) {
        let b = if upper {
            b"INF".as_ref()
        } else {
            b"inf".as_ref()
        };
        return assemble(sign, b, spec, false, false);
    }
    if matches!(cls, F128Class::Nan { .. }) {
        let b = if upper {
            b"NAN".as_ref()
        } else {
            b"nan".as_ref()
        };
        return assemble(sign, b, spec, false, false);
    }

    let conv = spec.conv.to_ascii_lowercase();
    let rounding = RoundingMode::current().magnitude(negative);
    let body = match conv {
        b'a' => render_a(bits, spec.precision, upper, spec.alt, rounding),
        b'e' => {
            let (d, e) = finite_parts(&cls);
            render_e(
                &d,
                e,
                spec.precision.unwrap_or(6),
                upper,
                spec.alt,
                false,
                rounding,
            )
        }
        b'f' => {
            let (d, e) = finite_parts(&cls);
            render_f(
                &d,
                e,
                spec.precision.unwrap_or(6),
                spec.alt,
                false,
                rounding,
            )
        }
        b'g' => {
            let (d, e) = finite_parts(&cls);
            render_g(&d, e, spec.precision, upper, spec.alt, rounding)
        }
        _ => Vec::new(),
    };
    assemble(sign, &body, spec, conv == b'a', true)
}

/// Format an x87 80-bit extended (`long double`) value per `spec`, returning the
/// bytes (no NUL), matching glibc's `%Lf` / `%Le` / `%Lg` / `%La` family.
///
/// ## Why the decimal conversions do not need their own formatter
///
/// [`x87_to_binary128`] is EXACT, so the digits [`classify_binary128`] hands
/// back for the widened value are the x87 value's own digits. `%Lf` therefore
/// reuses the binary128 renderer rather than growing a second decimal path.
///
/// `%a` cannot take that route — it renders the encoding, and glibc renders a
/// long double's from the x87 significand. See [`render_a_x87`].
pub fn format_x87(bytes: &[u8; 10], spec: &FmtSpec) -> Vec<u8> {
    if !spec.conv.eq_ignore_ascii_case(&b'a') {
        return format_binary128(x87_to_binary128(bytes), spec);
    }
    let significand = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let sign_exp = u16::from_le_bytes([bytes[8], bytes[9]]);
    let exp_field = sign_exp & 0x7fff;
    let upper = spec.conv.is_ascii_uppercase();
    let sign: &[u8] = if sign_exp >> 15 != 0 {
        b"-"
    } else if spec.plus {
        b"+"
    } else if spec.space {
        b" "
    } else {
        b""
    };
    if exp_field == 0x7fff {
        // Infinity is significand `2^63` exactly; anything else with a full
        // exponent field is a NaN. Both print as words, and `assemble` is told
        // they are not numeric so the `0` flag cannot pad them with zeroes.
        let body: &[u8] = match (significand << 1 == 0, upper) {
            (true, false) => b"inf",
            (true, true) => b"INF",
            (false, false) => b"nan",
            (false, true) => b"NAN",
        };
        return assemble(sign, body, spec, false, false);
    }
    let body = render_a_x87(
        significand,
        exp_field,
        spec.precision,
        upper,
        spec.alt,
        RoundingMode::current().magnitude(sign_exp >> 15 != 0),
    );
    assemble(sign, &body, spec, true, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn division_preserves_quotient_and_remainder_across_limb_boundaries() {
        for bit in [0, 1, 30, 31, 32, 33, 63, 64, 65, 95, 96, 97, 126, 127] {
            let power = 1u128 << bit;
            for d in [power, power + 1, power | (power - 1)] {
                for n in [0, d - 1, d, d.saturating_add(1), u128::MAX] {
                    let (q, r) = BigUint::from_u128(n).divrem(&BigUint::from_u128(d));
                    assert_eq!((low128(&q), low128(&r)), (n / d, n % d), "{n} / {d}");
                }
            }
        }
        let d = BigUint::one().mul_pow10(4900);
        for shift in [0, 31, 32, 63, 64, 112] {
            let mut n = d.clone().shl_bits(shift);
            n.add_small(17);
            let (q, r) = n.divrem(&d);
            assert_eq!(low128(&q), 1 << shift);
            assert_eq!(r.limbs, [17]);
            n.sub_assign(&BigUint::from_u128(18));
            let (q, mut r) = n.divrem(&d);
            assert_eq!(low128(&q), (1 << shift) - 1);
            r.add_small(1);
            assert_eq!(r.limbs, d.limbs);
        }
    }

    fn bits(sign: u128, ef: u128, m: u128) -> u128 {
        (sign << 127) | (ef << 112) | m
    }

    fn finite(b: u128) -> (bool, String, i32) {
        match classify_binary128(b) {
            F128Class::Finite {
                negative,
                digits,
                exp10,
            } => (negative, String::from_utf8(digits).unwrap(), exp10),
            other => panic!("expected finite, got {other:?}"),
        }
    }

    #[test]
    fn exact_simple_values() {
        assert_eq!(finite(bits(0, 0x3FFF, 0)), (false, "1".into(), 0)); // 1.0
        assert_eq!(finite(bits(0, 0x4000, 0)), (false, "2".into(), 0)); // 2.0
        assert_eq!(finite(bits(0, 0x3FFE, 0)), (false, "5".into(), -1)); // 0.5
        assert_eq!(finite(bits(0, 0x3FFD, 0)), (false, "25".into(), -2)); // 0.25
        assert_eq!(finite(bits(0, 0x4000, 1 << 111)), (false, "3".into(), 0)); // 3.0
        assert_eq!(finite(bits(0, 0x4002, 1 << 110)), (false, "1".into(), 1)); // 10.0
        assert_eq!(finite(bits(1, 0x3FFF, 0)), (true, "1".into(), 0)); // -1.0
    }

    #[test]
    fn exact_tiny_normal_2_pow_minus_120() {
        let (neg, d, e) = finite(bits(0, 0x3F87, 0));
        assert!(!neg);
        assert_eq!(
            d,
            "752316384526264005099991383822237233803945956334136013765601092018187046051025390625"
        );
        assert_eq!(e, -120);
    }

    #[test]
    fn exact_smallest_subnormal_2_pow_minus_16494() {
        let (neg, d, e) = finite(bits(0, 0, 1));
        assert!(!neg);
        assert_eq!(d.len(), 11529);
        assert!(d.starts_with("64751751194380251109"));
        assert!(d.ends_with("41301822662353515625"));
        assert_eq!(e, -16494);
    }

    fn round(d: &str, exp10: i32, max_sig: usize) -> (String, i32) {
        let (r, e) = round_to_sig_digits(d.as_bytes(), exp10, max_sig);
        (String::from_utf8(r).unwrap(), e)
    }

    #[test]
    fn rounds_half_to_even() {
        // No rounding needed.
        assert_eq!(round("12345", 0, 5), ("12345".into(), 0));
        assert_eq!(round("12345", 0, 9), ("12345".into(), 0));
        // > 5 rounds up.
        assert_eq!(round("126", 0, 2), ("13".into(), 1));
        // < 5 truncates.
        assert_eq!(round("124", 0, 2), ("12".into(), 1));
        // Exact tie, last kept digit even -> stay; odd -> up.
        assert_eq!(round("125", 0, 2), ("12".into(), 1)); // 12 even
        assert_eq!(round("135", 0, 2), ("14".into(), 1)); // 13 odd -> 14
        // Tie with trailing nonzero -> always up.
        assert_eq!(round("1251", 0, 2), ("13".into(), 2));
        // Carry out of all-nines, with trailing-zero strip.
        assert_eq!(round("999500", 0, 3), ("1".into(), 6)); // -> 1_000_000
        assert_eq!(round("9996", 0, 3), ("1".into(), 4)); // 1000 -> 1e4
        // exp10 is preserved/offset, not assumed zero.
        assert_eq!(round("1999", -3, 1), ("2".into(), 0)); // 1.999 -> 2
    }

    #[test]
    fn directed_decimal_rounding_preserves_exactness_and_handles_carry() {
        let up = MagnitudeRounding::Away;
        let down = MagnitudeRounding::Truncate;
        assert_eq!(
            round_to_sig_digits_with(b"125", -2, 2, up),
            (b"13".to_vec(), -1)
        );
        assert_eq!(
            round_to_sig_digits_with(b"125", -2, 2, down),
            (b"12".to_vec(), -1)
        );
        assert_eq!(
            round_to_sig_digits_with(b"100", 0, 1, up),
            (b"1".to_vec(), 2)
        );
        assert_eq!(
            round_to_sig_digits_with(b"9991", 0, 3, up),
            (b"1".to_vec(), 4)
        );
        assert_eq!(render_f(b"1", -1000, 2, false, false, up), b"0.01");
        assert_eq!(render_f(b"1", -1000, 2, false, false, down), b"0.00");
    }

    #[test]
    fn directed_hex_rounding_crosses_the_leading_digit() {
        let up = MagnitudeRounding::Away;
        let down = MagnitudeRounding::Truncate;
        assert_eq!(
            render_a_x87(0xf000_0000_0000_0001, 0x3fff, Some(0), false, false, up),
            b"0x1p+1"
        );
        assert_eq!(
            render_a_x87(0xf000_0000_0000_0001, 0x3fff, Some(0), false, false, down),
            b"0xfp-3"
        );
        assert_eq!(render_a_x87(1, 0, Some(0), false, false, up), b"0x1p-16385");
        assert_eq!(
            render_a_x87(1, 0, Some(0), false, false, down),
            b"0x0p-16385"
        );
    }

    fn fmt(b: u128, conv: u8, precision: Option<usize>) -> String {
        let spec = FmtSpec {
            conv,
            precision,
            width: 0,
            left: false,
            plus: false,
            space: false,
            alt: false,
            zero: false,
        };
        String::from_utf8(format_binary128(b, &spec)).unwrap()
    }

    #[test]
    fn formats_basic() {
        assert_eq!(fmt(bits(0, 0x3FFF, 0), b'g', None), "1");
        assert_eq!(fmt(bits(0, 0x3FFF, 0), b'e', None), "1.000000e+00");
        assert_eq!(fmt(bits(0, 0x3FFF, 0), b'f', None), "1.000000");
        assert_eq!(fmt(bits(0, 0x3FFF, 0), b'a', None), "0x1p+0");
        assert_eq!(fmt(bits(0, 0x4000, 1 << 111), b'a', None), "0x1.8p+1"); // 3.0
        assert_eq!(fmt(bits(0, 0x4002, 1 << 110), b'g', None), "10"); // 10.0
        assert_eq!(fmt(bits(0, 0, 0), b'e', None), "0.000000e+00"); // 0.0
        assert_eq!(fmt(bits(0, 0, 0), b'a', None), "0x0p+0");
        assert_eq!(fmt(bits(0, 0x4000, 1 << 111), b'a', Some(0)), "0x2p+1"); // 3.0 %.0a
    }

    #[test]
    fn binary64_widens_subnormals_and_preserves_special_encodings() {
        assert_eq!(binary64_to_binary128(1), bits(0, 0x3bcd, 0));
        assert_eq!(binary64_to_binary128(1u64 << 63), 1u128 << 127);
        assert_eq!(binary64_to_binary128(1.0f64.to_bits()), bits(0, 0x3fff, 0));
        assert_eq!(
            binary64_to_binary128(0x7ff8_0000_0000_0123),
            bits(0, 0x7fff, (1u128 << 111) | (0x123u128 << 60))
        );
    }

    #[test]
    fn binary64_hex_retains_the_narrow_subnormal_exponent() {
        let spec = FmtSpec {
            conv: b'a',
            precision: None,
            width: 0,
            left: false,
            plus: false,
            space: false,
            alt: false,
            zero: false,
        };
        assert_eq!(
            format_binary64(f64::from_bits(1), &spec),
            b"0x0.0000000000001p-1022"
        );
        assert_eq!(format_binary64(f64::MAX, &spec), b"0x1.fffffffffffffp+1023");
        assert_eq!(format_binary64(-0.0, &spec), b"-0x0p+0");
    }

    #[test]
    fn parses_decimal_to_bits() {
        // Exactly-representable values: known bit patterns.
        assert_eq!(decimal_to_binary128(false, b"1", 0), bits(0, 0x3FFF, 0)); // 1.0
        assert_eq!(decimal_to_binary128(false, b"2", 0), bits(0, 0x4000, 0)); // 2.0
        assert_eq!(decimal_to_binary128(false, b"5", -1), bits(0, 0x3FFE, 0)); // 0.5
        assert_eq!(decimal_to_binary128(false, b"25", -2), bits(0, 0x3FFD, 0)); // 0.25
        assert_eq!(
            decimal_to_binary128(false, b"3", 0),
            bits(0, 0x4000, 1 << 111)
        ); // 3.0
        assert_eq!(
            decimal_to_binary128(false, b"10", 0),
            bits(0, 0x4002, 1 << 110)
        ); // 10.0
        assert_eq!(decimal_to_binary128(false, b"1000", -3), bits(0, 0x3FFF, 0)); // 1.0 (1000e-3)
        // Signed zero.
        assert_eq!(decimal_to_binary128(false, b"0", 0), 0);
        assert_eq!(decimal_to_binary128(true, b"0", 0), 1u128 << 127);
        assert_eq!(decimal_to_binary128(true, b"1", 0), bits(1, 0x3FFF, 0)); // -1.0
        // Overflow -> +/-inf.
        assert_eq!(decimal_to_binary128(false, b"1", 5000), bits(0, 0x7FFF, 0));
        assert_eq!(decimal_to_binary128(true, b"1", 5000), bits(1, 0x7FFF, 0));
        // Round-trip a known decimal expansion back to its source bits: 2^-120
        // formats to this exact decimal (see exact_tiny_normal test), so parsing
        // it must reproduce 2^-120's bits.
        let tiny =
            "752316384526264005099991383822237233803945956334136013765601092018187046051025390625";
        assert_eq!(
            decimal_to_binary128(false, tiny.as_bytes(), -120),
            bits(0, 0x3F87, 0)
        );
    }

    #[test]
    fn parses_hex_to_bits() {
        assert_eq!(hex_to_binary128(false, b"1", b"", 0), bits(0, 0x3FFF, 0)); // 0x1p0 = 1
        assert_eq!(hex_to_binary128(false, b"1", b"", 1), bits(0, 0x4000, 0)); // 0x1p1 = 2
        assert_eq!(
            hex_to_binary128(false, b"1", b"8", 1),
            bits(0, 0x4000, 1 << 111)
        ); // 0x1.8p1 = 3
        assert_eq!(hex_to_binary128(false, b"0", b"1", 0), bits(0, 0x3FFB, 0)); // 0x0.1 = 2^-4
        assert_eq!(hex_to_binary128(true, b"1", b"", 0), bits(1, 0x3FFF, 0)); // -1
        assert_eq!(hex_to_binary128(false, b"0", b"0", 0), 0); // zero
        // 0x1.(28 f's)p0: exactly 113 significant bits, no rounding -> all-ones mantissa.
        assert_eq!(
            hex_to_binary128(false, b"1", b"ffffffffffffffffffffffffffff", 0),
            bits(0, 0x3FFF, (1u128 << 112) - 1)
        );
    }

    #[test]
    fn classifies_specials() {
        assert_eq!(
            classify_binary128(bits(0, 0x7FFF, 0)),
            F128Class::Infinity { negative: false }
        );
        assert_eq!(
            classify_binary128(bits(1, 0x7FFF, 0)),
            F128Class::Infinity { negative: true }
        );
        assert_eq!(
            classify_binary128(bits(0, 0, 0)),
            F128Class::Zero { negative: false }
        );
        assert_eq!(
            classify_binary128(bits(1, 0, 0)),
            F128Class::Zero { negative: true }
        );
        match classify_binary128(bits(0, 0x7FFF, 1 << 111)) {
            F128Class::Nan {
                quiet, negative, ..
            } => {
                assert!(quiet);
                assert!(!negative);
            }
            o => panic!("expected quiet NaN, got {o:?}"),
        }
        match classify_binary128(bits(0, 0x7FFF, 1)) {
            F128Class::Nan { quiet, payload, .. } => {
                assert!(!quiet);
                assert_eq!(payload, 1);
            }
            o => panic!("expected signaling NaN, got {o:?}"),
        }
    }

    /// Every expectation here is the raw ten bytes glibc's `strtold` produced on
    /// this host, read straight out of a `long double` with `memcpy` -- not a
    /// rendering, so nothing is lost on the way to the table. Written MSB-first
    /// as sign|exponent|significand, which is the readable order and the reverse
    /// of the in-memory order this function returns.
    fn x87(negative: bool, digits: &[u8], dexp: i32) -> u128 {
        let bytes = decimal_to_x87_extended(negative, digits, dexp);
        let mut value = 0u128;
        for &byte in bytes.iter().rev() {
            value = (value << 8) | u128::from(byte);
        }
        value
    }

    #[test]
    fn x87_matches_glibc_strtold() {
        for (digits, dexp, expected) in [
            (&b"1"[..], 0, 0x3fff_8000_0000_0000_0000u128),
            (b"2", 0, 0x4000_8000_0000_0000_0000),
            (b"5", -1, 0x3ffe_8000_0000_0000_0000),
            (b"15", -1, 0x3fff_c000_0000_0000_0000),
            (b"1", -1, 0x3ffb_cccc_cccc_cccc_cccd),
            (b"1", 1, 0x4002_a000_0000_0000_0000),
            (b"314159265358979323846", -20, 0x4000_c90f_daa2_2168_c235),
            (b"1", 100, 0x414b_924d_692c_a61b_e758),
            (b"1", -100, 0x3eb2_dff9_7724_7029_7ebd),
        ] {
            assert_eq!(
                x87(false, digits, dexp),
                expected,
                "digits={digits:?} dexp={dexp}"
            );
        }
    }

    /// The tie rule is round-half-to-EVEN, and 2^64+1 is the cleanest witness:
    /// it sits exactly between 2^64 and 2^64+2, and the even neighbour wins.
    #[test]
    fn x87_ties_round_to_even() {
        // 18446744073709551617 == 2^64 + 1 -> 2^64, significand 0x8000..
        assert_eq!(
            x87(false, b"18446744073709551617", 0),
            0x403f_8000_0000_0000_0000
        );
        // 36893488147419103233 == 2^65 + 1 -> 2^65
        assert_eq!(
            x87(false, b"36893488147419103233", 0),
            0x4040_8000_0000_0000_0000
        );
    }

    #[test]
    fn x87_sign_and_zero() {
        assert_eq!(x87(false, b"0", 0), 0);
        assert_eq!(x87(true, b"0", 0), 1u128 << 79);
        assert_eq!(
            x87(true, b"1", 0),
            (1u128 << 79) | 0x3fff_8000_0000_0000_0000
        );
        assert_eq!(x87(false, b"000", 5), 0, "an all-zero significand is zero");
    }

    /// Overflow produces an infinity with the integer bit SET. A clear bit 63
    /// with a full exponent is a "pseudo-infinity", which no x87 since the 80287
    /// generates and which later parts treat as invalid, so emitting one would
    /// be worse than wrong -- it would fault on use.
    #[test]
    fn x87_overflows_to_infinity() {
        assert_eq!(x87(false, b"1", 4933), 0x7fff_8000_0000_0000_0000);
        assert_eq!(
            x87(true, b"1", 4933),
            (1u128 << 79) | 0x7fff_8000_0000_0000_0000
        );
        // Largest finite still normal.
        assert_eq!(x87(false, b"1", 4932), 0x7ffe_d72c_b2a9_5c7e_f6cd);
        // The absurd-exponent guard must take the same path, not a different one.
        assert_eq!(x87(false, b"1", 999_999_999), 0x7fff_8000_0000_0000_0000);
        assert_eq!(
            x87(true, b"1", 999_999_999),
            (1u128 << 79) | 0x7fff_8000_0000_0000_0000,
            "the guard must preserve the sign, as glibc does"
        );
    }

    #[test]
    fn x87_subnormals() {
        // 1e-4950 lands on 3 ulps of the subnormal grid.
        assert_eq!(x87(false, b"1", -4950), 3);
        assert_eq!(x87(false, b"1", -4951), 0);
        // Exactly the smallest subnormal, 2^-16445.
        assert_eq!(x87(false, b"36451995318824746025", -4970), 1);
        // Half of it straddles the tie: below rounds to zero (even), above to 1.
        assert_eq!(x87(false, b"18225997659412373012", -4970), 0);
        assert_eq!(x87(false, b"18225997659412373013", -4970), 1);
        assert_eq!(x87(false, b"1", -999_999_999), 0);
    }

    /// The branch that has no counterpart in binary128. A value strictly BELOW
    /// the smallest normal can round up onto it, and because x87 keeps the
    /// leading one in bit 63 of the significand rather than implying it, the
    /// exponent field has to be raised to 1 by hand -- binary128 gets that for
    /// free from a carry out of its fraction field. Getting this wrong yields a
    /// "pseudo-denormal": exponent field 0 with bit 63 set, which is not the
    /// number meant.
    #[test]
    fn x87_subnormal_rounds_up_onto_the_smallest_normal() {
        let digits = b"336210314311209350617154782902469073753486919650598574469885";
        assert_eq!(
            x87(false, digits, -4991),
            0x0001_8000_0000_0000_0000,
            "must promote to exponent field 1 with the integer bit set"
        );
        // And the smallest normal itself, reached through the normal path.
        assert_eq!(
            x87(false, b"33621031431120935063", -4951),
            0x0001_8000_0000_0000_0000
        );
    }

    /// The ten bytes come back in MEMORY order: significand first, little-endian,
    /// then the sign/exponent halfword. `fld tbyte` reads exactly this.
    #[test]
    fn x87_byte_order_is_memory_order() {
        let one = decimal_to_x87_extended(false, b"1", 0);
        assert_eq!(
            one,
            [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0xff, 0x3f],
            "1.0 is significand 0x8000000000000000, exponent 0x3fff"
        );
        let minus_one = decimal_to_x87_extended(true, b"1", 0);
        assert_eq!(
            minus_one[9], 0xbf,
            "the sign is the top bit of the last byte"
        );
    }

    /// The whole scanner against glibc's `strtold`, comparing all three things
    /// it produces: the value, how many bytes it consumed, and whether it
    /// raised ERANGE. Each row is what glibc actually did on this host --
    /// value read as the raw ten bytes out of a `long double`, offset as
    /// `end - nptr`, errno checked for ERANGE.
    ///
    /// The corner cases are the point. Nine of these rows contradict a
    /// reasonable reading of the standard, and every one of them was found by
    /// running glibc rather than by reasoning: see `strtold_scan`'s docs.
    #[test]
    fn strtold_scan_matches_glibc() {
        // The element type is spelled out, and the first row is sliced, so
        // every row unsize-coerces to `&[u8]`. Without that the array literal
        // takes its element type from the first row's LENGTH, and each row of a
        // different length is an E0308 — 43 of them, which is exactly what
        // stopped frankenlibc-core compiling the first time this table was
        // built by a generator rather than written by hand.
        let cases: &[(&[u8], usize, u128, bool)] = &[
            (&b"  1.5xyz"[..], 5, 0x3fffc000000000000000u128, false),
            (b"+.5", 3, 0x3ffe8000000000000000u128, false),
            (b".", 0, 0x00000000000000000000u128, false),
            (b"e5", 0, 0x00000000000000000000u128, false),
            (b"1e", 1, 0x3fff8000000000000000u128, false),
            (b"1e+", 1, 0x3fff8000000000000000u128, false),
            (b"0x", 1, 0x00000000000000000000u128, false),
            (b"0x1p3", 5, 0x40028000000000000000u128, false),
            (b"0x1.8p1", 7, 0x4000c000000000000000u128, false),
            (b"inf", 3, 0x7fff8000000000000000u128, false),
            (b"INFINITY", 8, 0x7fff8000000000000000u128, false),
            (b"nan", 3, 0x7fffc000000000000000u128, false),
            (b"nan(123)", 8, 0x7fffc00000000000007bu128, false),
            (b"-inf", 4, 0xffff8000000000000000u128, false),
            (b"1e999999", 8, 0x7fff8000000000000000u128, true),
            (b"1e-999999", 9, 0x00000000000000000000u128, true),
            (b"abc", 0, 0x00000000000000000000u128, false),
            (b"  +0X1.FP-2z", 11, 0x3ffdf800000000000000u128, false),
            (b".5e2", 4, 0x4004c800000000000000u128, false),
            (b"5.", 2, 0x4001a000000000000000u128, false),
            (b"1_000", 1, 0x3fff8000000000000000u128, false),
            (b"0x1", 3, 0x3fff8000000000000000u128, false),
            (b"0x.8p0", 6, 0x3ffe8000000000000000u128, false),
            (b"0x1p", 3, 0x3fff8000000000000000u128, false),
            (b"0x.p1", 1, 0x00000000000000000000u128, false),
            (b"nan()", 5, 0x7fffc000000000000000u128, false),
            (b"nan(abc)", 8, 0x7fffc000000000000000u128, false),
            (b"nan(0x10)", 9, 0x7fffc000000000000010u128, false),
            (b"nan(12", 3, 0x7fffc000000000000000u128, false),
            (b"infinit", 3, 0x7fff8000000000000000u128, false),
            (b"iNfInItY", 8, 0x7fff8000000000000000u128, false),
            (b"1.5e+3", 6, 0x4009bb80000000000000u128, false),
            (b"0x1p999999", 10, 0x7fff8000000000000000u128, true),
            (b"0x1p-999999", 11, 0x00000000000000000000u128, true),
            (b"- 1", 0, 0x00000000000000000000u128, false),
            (b"-.e3", 0, 0x00000000000000000000u128, false),
            (b"00.5", 4, 0x3ffe8000000000000000u128, false),
            (b"0x0p0", 5, 0x00000000000000000000u128, false),
            (b"-0", 2, 0x80000000000000000000u128, false),
            (b"0X1P4", 5, 0x40038000000000000000u128, false),
            (b"1", 1, 0x3fff8000000000000000u128, false),
            (b"0", 1, 0x00000000000000000000u128, false),
            (
                b"3.14159265358979323846",
                22,
                0x4000c90fdaa22168c235u128,
                false,
            ),
            (b"1e4933", 6, 0x7fff8000000000000000u128, true),
            (b"1e-4950", 7, 0x00000000000000000003u128, true),
            (b"1e-4951", 7, 0x00000000000000000000u128, true),
            (
                b"3.6451995318824746025e-4951",
                27,
                0x00000000000000000001u128,
                true,
            ),
            (
                b"3.3621031431120935063e-4932",
                27,
                0x00018000000000000000u128,
                false,
            ),
            (b"0x8p-4", 6, 0x3ffe8000000000000000u128, false),
        ];
        for &(input, consumed, bits, range_error) in cases {
            let scan = strtold_scan(input);
            let mut got = 0u128;
            for &byte in scan.bytes.iter().rev() {
                got = (got << 8) | u128::from(byte);
            }
            let shown = core::str::from_utf8(input).unwrap_or("<non-utf8>");
            assert_eq!(got, bits, "value for {shown:?}");
            assert_eq!(scan.consumed, consumed, "endptr offset for {shown:?}");
            assert_eq!(scan.range_error, range_error, "ERANGE for {shown:?}");
        }
    }

    /// A no-conversion input must report ZERO consumed, not the offset where
    /// scanning stopped. The distinction is what lets `strtold` restore the
    /// caller's original pointer, which is how a caller detects that nothing
    /// was parsed at all.
    #[test]
    fn strtold_scan_reports_no_conversion_as_zero() {
        for input in [&b""[..], b"abc", b".", b"e5", b"- 1", b"  ", b"+", b"-.e3"] {
            assert_eq!(
                strtold_scan(input).consumed,
                0,
                "{:?} must consume nothing",
                core::str::from_utf8(input).unwrap_or("<non-utf8>")
            );
        }
    }

    // Independent of both fast paths and the truncation of very long
    // significands. Test inputs have bounded lengths and exponents.
    fn reference_decimal(
        negative: bool,
        digits: &[u8],
        power: i64,
        format: BinaryFormat,
        rounding: RoundingMode,
    ) -> BinaryConversion {
        let num = BigUint::from_decimal(digits.iter().copied()).mul_pow10(power.max(0) as u32);
        let den = BigUint::one().mul_pow10((-power).max(0) as u32);
        rational_to_binary(negative, &num, &den, format, rounding)
    }

    #[test]
    fn decimal_intervals_match_exact_scaling_across_the_exponent_range() {
        let digits = b"731256987654321098765432101234567890123456789";
        for format in [
            BinaryFormat::Binary32,
            BinaryFormat::Binary64,
            BinaryFormat::X87,
            BinaryFormat::Binary128,
        ] {
            let edge = match format {
                BinaryFormat::Binary32 => 38,
                BinaryFormat::Binary64 => 308,
                _ => 4932,
            };
            for order in [-edge, -55, -28, 1, 26, 27, 38, 64, 65, 66, 92, edge] {
                let power = order - digits.len() as i64;
                let bounded = bounded_decimal(
                    digits.iter().copied(),
                    digits.len(),
                    order,
                    format.precision(),
                );
                let (m, e2) = bounded.expect("non-boundary prefix should resolve without division");
                for negative in [false, true] {
                    for mode in [
                        RoundingMode::Nearest,
                        RoundingMode::TowardZero,
                        RoundingMode::Upward,
                        RoundingMode::Downward,
                    ] {
                        let expected = reference_decimal(negative, digits, power, format, mode);
                        assert_eq!(
                            dyadic_to_binary(negative, m, e2, format, mode),
                            expected,
                            "{negative} {order} {format:?} {mode:?}"
                        );
                        assert_eq!(
                            decimal_to_binary(negative, digits, power, format, mode),
                            expected
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn decimal_intervals_preserve_exact_results_and_midpoints() {
        // The two bounds of 5^k * 10^-k can both round to 2^-k while
        // individually being inexact. The midpoint cases differ by one
        // decimal unit well beyond the retained prefix.
        for format in [
            BinaryFormat::Binary32,
            BinaryFormat::Binary64,
            BinaryFormat::X87,
            BinaryFormat::Binary128,
        ] {
            let p = format.precision();
            let exact = BigUint::one().mul_pow5(125).into_decimal_digits();
            let parsed = decimal_to_binary(false, &exact, -125, format, RoundingMode::Nearest);
            assert!(!parsed.status.inexact);
            assert_eq!(
                parsed,
                reference_decimal(false, &exact, -125, format, RoundingMode::Nearest)
            );
            let mut midpoint = BigUint::from_u128((1 << p) + 1).mul_pow5(p).mul_pow10(50);
            midpoint.sub_assign(&BigUint::one());
            for _ in 0..3 {
                let digits = midpoint.clone().into_decimal_digits();
                let power = -i64::from(p) - 50;
                for mode in [RoundingMode::Nearest, RoundingMode::Upward] {
                    assert_eq!(
                        decimal_to_binary(false, &digits, power, format, mode),
                        reference_decimal(false, &digits, power, format, mode)
                    );
                }
                midpoint.add_small(1);
            }
        }
    }

    #[test]
    fn short_decimals_match_big_integer_rounding_and_token_boundaries() {
        // Include exact halfway cases with even and odd low bits, a carry
        // into the next binade, and the largest product in the short path.
        for digits in [
            "0",
            "1",
            "5",
            "000125",
            "16777217",
            "16777219",
            "33554431",
            "9007199254740993",
            "9007199254740995",
            "18014398509481983",
            "1844674407370955161",
            "9999999999999999999",
        ] {
            for exponent in -19..=19 {
                let split = (exponent + 19) as usize % (digits.len() + 1);
                let (whole, fraction) = digits.split_at(split);
                let power = exponent + fraction.len() as i64;
                for negative in [false, true] {
                    let sign = if negative { '-' } else { '+' };
                    let token = format!(" {sign}{whole}.{fraction}e{power:+};");
                    for format in [
                        BinaryFormat::Binary32,
                        BinaryFormat::Binary64,
                        BinaryFormat::X87,
                        BinaryFormat::Binary128,
                    ] {
                        for rounding in [
                            RoundingMode::Nearest,
                            RoundingMode::TowardZero,
                            RoundingMode::Downward,
                            RoundingMode::Upward,
                        ] {
                            let expected = reference_decimal(
                                negative,
                                digits.as_bytes(),
                                exponent,
                                format,
                                rounding,
                            );
                            let actual = parse_binary_c(token.as_bytes(), format, rounding);
                            assert_eq!(
                                actual,
                                BinaryParse {
                                    bits: expected.bits,
                                    consumed: token.len() - 1,
                                    status: expected.status,
                                },
                                "{token} {format:?} {rounding:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn short_decimal_checks_storage_before_scaling() {
        let convert = |digits: &[u8], exponent, format| {
            short_decimal(false, digits, b"", exponent, format, RoundingMode::Nearest)
        };
        for exponent in -19..=19 {
            for digits in [b"1".as_slice(), b"9999999999999999999"] {
                for format in [BinaryFormat::X87, BinaryFormat::Binary128] {
                    let short = convert(digits, exponent, format).unwrap();
                    let expected =
                        reference_decimal(false, digits, exponent, format, RoundingMode::Nearest);
                    assert_eq!(short, expected);
                }
            }
        }
        assert!(convert(b"10000000000000000000", 0, BinaryFormat::Binary32).is_none());
        for exponent in [i64::MIN, -20, 20, i64::MAX] {
            assert!(convert(b"1", exponent, BinaryFormat::Binary64).is_none());
        }
    }

    #[test]
    fn binary_parser_rounds_once_to_each_destination() {
        let above_float_midpoint = b"0x1.000001000000000000000001p0";
        let parsed = parse_binary_c(
            above_float_midpoint,
            BinaryFormat::Binary32,
            RoundingMode::Nearest,
        );
        assert_eq!(parsed.bits, 0x3f80_0001);
        assert_eq!(parsed.consumed, above_float_midpoint.len());
        assert!(parsed.status.inexact);
        assert!(!parsed.status.range_error());

        for (format, low, high, sign) in [
            (
                BinaryFormat::Binary32,
                0x3dcc_cccc,
                0x3dcc_cccd,
                1u128 << 31,
            ),
            (
                BinaryFormat::Binary64,
                0x3fb9_9999_9999_9999,
                0x3fb9_9999_9999_999a,
                1u128 << 63,
            ),
            (
                BinaryFormat::X87,
                0x3ffb_cccc_cccc_cccc_cccc,
                0x3ffb_cccc_cccc_cccc_cccd,
                1u128 << 79,
            ),
            (
                BinaryFormat::Binary128,
                0x3ffb_9999_9999_9999_9999_9999_9999_9999,
                0x3ffb_9999_9999_9999_9999_9999_9999_999a,
                1u128 << 127,
            ),
        ] {
            for mode in [
                RoundingMode::Nearest,
                RoundingMode::Downward,
                RoundingMode::Upward,
                RoundingMode::TowardZero,
            ] {
                for negative in [false, true] {
                    let input = if negative { &b"-0.1"[..] } else { &b"0.1"[..] };
                    let round_up = mode == RoundingMode::Nearest
                        || (mode == RoundingMode::Upward && !negative)
                        || (mode == RoundingMode::Downward && negative);
                    let parsed = parse_binary_c(input, format, mode);
                    assert_eq!(
                        parsed.bits,
                        (if round_up { high } else { low }) | (if negative { sign } else { 0 }),
                        "{format:?} {mode:?} {negative}"
                    );
                    assert_eq!(
                        parsed.status,
                        FloatStatus {
                            inexact: true,
                            ..FloatStatus::default()
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn binary_parser_distinguishes_exact_tiny_and_directed_range_results() {
        for (format, min_subnormal_exponent, sign, max_finite, infinity) in [
            (
                BinaryFormat::Binary32,
                -149,
                1u128 << 31,
                0x7f7f_ffff,
                0x7f80_0000,
            ),
            (
                BinaryFormat::Binary64,
                -1074,
                1u128 << 63,
                0x7fef_ffff_ffff_ffff,
                0x7ff0_0000_0000_0000,
            ),
            (
                BinaryFormat::X87,
                -16445,
                1u128 << 79,
                0x7ffe_ffff_ffff_ffff_ffff,
                0x7fff_8000_0000_0000_0000,
            ),
            (
                BinaryFormat::Binary128,
                -16494,
                1u128 << 127,
                0x7ffe_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
                0x7fff_0000_0000_0000_0000_0000_0000_0000,
            ),
        ] {
            for mode in [
                RoundingMode::Nearest,
                RoundingMode::Downward,
                RoundingMode::Upward,
                RoundingMode::TowardZero,
            ] {
                for negative in [false, true] {
                    let prefix = if negative { "-" } else { "" };
                    let sign = if negative { sign } else { 0 };
                    let exact = format!("{prefix}0x1p{min_subnormal_exponent}");
                    let parsed = parse_binary_c(exact.as_bytes(), format, mode);
                    assert_eq!(parsed.bits, sign | 1);
                    assert_eq!(parsed.status, FloatStatus::default());

                    let away = (mode == RoundingMode::Upward && !negative)
                        || (mode == RoundingMode::Downward && negative);
                    let half = format!("{prefix}0x1p{}", min_subnormal_exponent - 1);
                    let parsed = parse_binary_c(half.as_bytes(), format, mode);
                    assert_eq!(parsed.bits, sign | u128::from(away));
                    assert_eq!(
                        parsed.status,
                        FloatStatus {
                            inexact: true,
                            underflow: true,
                            ..FloatStatus::default()
                        }
                    );

                    let huge = format!("{prefix}10e9999999999999999999999999999");
                    let parsed = parse_binary_c(huge.as_bytes(), format, mode);
                    let expected = if away || mode == RoundingMode::Nearest {
                        infinity
                    } else {
                        max_finite
                    };
                    assert_eq!(parsed.bits, sign | expected);
                    assert_eq!(
                        parsed.status,
                        FloatStatus {
                            inexact: true,
                            overflow: true,
                            ..FloatStatus::default()
                        }
                    );

                    let zero = format!("{prefix}0e-9999999999999999999999999999");
                    let parsed = parse_binary_c(zero.as_bytes(), format, mode);
                    assert_eq!(parsed.bits, sign);
                    assert_eq!(parsed.status, FloatStatus::default());
                }
            }
        }
    }

    #[test]
    fn long_decimal_tails_preserve_midpoints_and_directed_rounding() {
        let tail = "0".repeat(4096);
        for format in [
            BinaryFormat::Binary32,
            BinaryFormat::Binary64,
            BinaryFormat::X87,
            BinaryFormat::Binary128,
        ] {
            // 1 + 2^-p = 1 + 5^p / 10^p is exactly halfway to the next value.
            let p = format.precision();
            let digits = BigUint::one().mul_pow5(p).into_decimal_digits();
            let fraction = String::from_utf8(digits).unwrap();
            let tie = format!("1.{:0>width$}", fraction, width = p as usize);
            for negative in [false, true] {
                let sign = if negative { "-" } else { "" };
                let one = format.encode(negative, 1 << (p - 1), format.bias() as u16);
                for rounding in [
                    RoundingMode::Nearest,
                    RoundingMode::Upward,
                    RoundingMode::Downward,
                    RoundingMode::TowardZero,
                ] {
                    let away = matches!(
                        (negative, rounding),
                        (true, RoundingMode::Downward) | (false, RoundingMode::Upward)
                    );
                    for (suffix, up) in
                        [("", away), ("1", away || rounding == RoundingMode::Nearest)]
                    {
                        let input = format!("{sign}000{tie}{tail}{suffix}!");
                        let parsed = parse_binary_c(input.as_bytes(), format, rounding);
                        assert_eq!(parsed.bits, one + u128::from(up));
                        assert_eq!(parsed.consumed, input.len() - 1);
                        assert_eq!(
                            parsed.status,
                            FloatStatus {
                                inexact: true,
                                ..FloatStatus::default()
                            }
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn long_decimal_exponent_cancellation_preserves_exactness_and_range_flags() {
        let tail = "0".repeat(1_000_000);
        let one = format!("1{tail}e-{}!", tail.len());
        let exact = parse_binary_c(
            one.as_bytes(),
            BinaryFormat::Binary64,
            RoundingMode::Nearest,
        );
        assert_eq!(exact.consumed, one.len() - 1);
        assert_eq!(exact.bits, u128::from(1f64.to_bits()));
        assert_eq!(exact.status, FloatStatus::default());

        // A nonzero digit far past the retained prefix must break a tie at
        // half the least binary32 subnormal, even for the public digits API.
        let mut half = BigUint::one().mul_pow5(150).into_decimal_digits();
        half.extend_from_slice(tail.as_bytes());
        let exponent = -150 - tail.len() as i64;
        let convert = |d: &[u8], e| {
            decimal_to_binary(false, d, e, BinaryFormat::Binary32, RoundingMode::Nearest)
        };
        let tie = convert(&half, exponent);
        assert_eq!(tie.bits, 0);
        assert!(tie.status.underflow && tie.status.inexact);
        half.push(b'1');
        let above = convert(&half, exponent - 1);
        assert_eq!(above.bits, 1);
        assert_eq!(above.status, tie.status);
    }

    #[test]
    fn hex_shifts_match_exact_division_at_format_boundaries() {
        for format in [
            BinaryFormat::Binary32,
            BinaryFormat::Binary64,
            BinaryFormat::X87,
            BinaryFormat::Binary128,
        ] {
            let top = 1u128 << 127;
            let half = 1u128 << (127 - format.precision());
            for m in [1, 3, top + half - 1, top + half, top + half + 1, u128::MAX] {
                let hex = format!("{m:x}");
                for order in [
                    format.min_subnormal_exponent() - 1,
                    format.min_subnormal_exponent(),
                    format.min_exponent() - 1,
                    format.min_exponent(),
                    0,
                    format.bias(),
                ] {
                    let exp = order - i64::from(m.ilog2());
                    let num = BigUint::from_u128(m).shl_bits(exp.max(0) as u32);
                    let den = BigUint::one().shl_bits((-exp).max(0) as u32);
                    for negative in [false, true] {
                        for rounding in [
                            RoundingMode::Nearest,
                            RoundingMode::TowardZero,
                            RoundingMode::Upward,
                            RoundingMode::Downward,
                        ] {
                            assert_eq!(
                                hex_to_binary(negative, hex.as_bytes(), b"", exp, format, rounding),
                                rational_to_binary(negative, &num, &den, format, rounding),
                                "{negative} 0x{hex}p{exp} {format:?} {rounding:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn long_hex_significands_keep_scale_and_halfway_information() {
        for format in [
            BinaryFormat::Binary32,
            BinaryFormat::Binary64,
            BinaryFormat::X87,
            BinaryFormat::Binary128,
        ] {
            // At 1 the halfway bit has weight 2^-precision. Extend the
            // significand by thousands of nibbles before breaking the tie.
            let precision = format.precision() as usize;
            let zeros = (precision - 1) / 4;
            let halfway = b"8421"[(precision - 1) % 4] as char;
            let tie = format!("0x1.{}{halfway}", "0".repeat(zeros));
            let tail = "0".repeat(4096);
            let one = parse_binary_c(b"1", format, RoundingMode::Nearest).bits;
            for rounding in [
                RoundingMode::Nearest,
                RoundingMode::Upward,
                RoundingMode::Downward,
                RoundingMode::TowardZero,
            ] {
                let long_tie = parse_binary_c(format!("{tie}{tail}").as_bytes(), format, rounding);
                let above = parse_binary_c(format!("{tie}{tail}1").as_bytes(), format, rounding);
                assert_eq!(
                    long_tie.bits,
                    one + u128::from(rounding == RoundingMode::Upward)
                );
                assert_eq!(
                    above.bits,
                    one + u128::from(matches!(
                        rounding,
                        RoundingMode::Nearest | RoundingMode::Upward
                    ))
                );
                assert!(long_tie.status.inexact && above.status.inexact);
            }
            let cancelling = format!("0x1{tail}p-{}", 4 * tail.len());
            let exact = parse_binary_c(cancelling.as_bytes(), format, RoundingMode::Nearest);
            assert_eq!(exact.bits, one);
            assert_eq!(exact.status, FloatStatus::default());
        }
    }

    #[test]
    fn binary_parser_tininess_uses_unbounded_precision_rounding() {
        // Both round to the smallest normal. Half a subnormal ULP below it
        // remains tiny at precision 24 with an unrestricted exponent; one
        // quarter of that ULP already rounds to a normal at that stage.
        for (input, underflow) in [
            (&b"0x1.fffffep-127"[..], true),
            (&b"0x1.ffffffp-127"[..], false),
        ] {
            let parsed = parse_binary_c(input, BinaryFormat::Binary32, RoundingMode::Nearest);
            assert_eq!(parsed.bits, 0x0080_0000);
            assert!(parsed.status.inexact);
            assert_eq!(parsed.status.underflow, underflow);
        }
    }

    #[test]
    fn binary_parser_preserves_grammar_and_nan_payload_status() {
        for format in [
            BinaryFormat::Binary32,
            BinaryFormat::Binary64,
            BinaryFormat::X87,
            BinaryFormat::Binary128,
        ] {
            for input in [&b""[..], b" \t-.", b"  +", b"e1", b"- 1"] {
                let parsed = parse_binary_c(input, format, RoundingMode::Nearest);
                assert_eq!(parsed.bits, 0);
                assert_eq!(parsed.consumed, 0);
                assert_eq!(parsed.status, FloatStatus::default());
            }
            for (input, consumed) in [(&b"1e+"[..], 1), (b"0x1p-", 3), (b"1\0e999", 1)] {
                let parsed = parse_binary_c(input, format, RoundingMode::Nearest);
                assert_eq!(parsed.consumed, consumed);
                assert_eq!(
                    parsed.bits,
                    decimal_to_binary(false, b"1", 0, format, RoundingMode::Nearest).bits
                );
                assert_eq!(parsed.status, FloatStatus::default());
            }
            for (input, payload, overflow) in [
                (&b"nan(42)"[..], 42, false),
                (b"nan(123xyz)", 0, false),
                (b"nan(089)", 0, false),
                (b"nan(18446744073709551616)", u64::MAX, true),
                (b"nan(18446744073709551616xyz)", 0, true),
            ] {
                let parsed = parse_binary_c(input, format, RoundingMode::Nearest);
                assert_eq!(parsed.bits, format.quiet_nan(false, payload));
                assert_eq!(parsed.consumed, input.len());
                assert_eq!(
                    parsed.status,
                    FloatStatus {
                        payload_overflow: overflow,
                        ..FloatStatus::default()
                    }
                );
            }
        }
    }

    #[test]
    fn hex_extreme_exponents_bound_big_integer_work() {
        for negative in [false, true] {
            let sign = u128::from(negative) << 127;
            assert_eq!(
                hex_to_binary128(negative, b"1", b"8", i64::MAX),
                sign | (0x7fffu128 << 112)
            );
            assert_eq!(hex_to_binary128(negative, b"1", b"8", i64::MIN), sign);
            assert_eq!(
                hex_to_x87_extended(negative, b"1", b"8", i64::MAX),
                encode_x87(negative, 1 << 63, 0x7fff)
            );
            assert_eq!(
                hex_to_x87_extended(negative, b"1", b"8", i64::MIN),
                encode_x87(negative, 0, 0)
            );
            for exponent in [i64::MIN, i64::MAX] {
                assert_eq!(hex_to_binary128(negative, b"0", b"0", exponent), sign);
                assert_eq!(
                    hex_to_x87_extended(negative, b"0", b"0", exponent),
                    encode_x87(negative, 0, 0)
                );
            }
        }
    }

    #[test]
    fn decimal_extreme_exponents_preserve_sign_and_zero() {
        for negative in [false, true] {
            let sign = u128::from(negative) << 127;
            for digits in [&b"1"[..], &b"10"[..], &b"1000"[..]] {
                assert_eq!(
                    decimal_to_binary128(negative, digits, i32::MAX),
                    sign | (0x7fffu128 << 112)
                );
                assert_eq!(decimal_to_binary128(negative, digits, i32::MIN), sign);
                assert_eq!(
                    decimal_to_x87_extended(negative, digits, i32::MAX),
                    encode_x87(negative, 1 << 63, 0x7fff)
                );
                assert_eq!(
                    decimal_to_x87_extended(negative, digits, i32::MIN),
                    encode_x87(negative, 0, 0)
                );
            }
            for exponent in [i32::MIN, i32::MAX] {
                assert_eq!(decimal_to_binary128(negative, b"000", exponent), sign);
                assert_eq!(
                    decimal_to_x87_extended(negative, b"000", exponent),
                    encode_x87(negative, 0, 0)
                );
            }
        }
    }

    #[test]
    fn hex_exponent_bounds_include_significand_magnitude() {
        // Appending fractional zeros leaves the value exactly one even when
        // the internal integer and negative binary scale each exceed 20k bits.
        let fraction = vec![b'0'; 6_000];
        assert_eq!(
            hex_to_binary128(false, b"1", &fraction, 0),
            0x3fffu128 << 112
        );
        assert_eq!(
            hex_to_x87_extended(false, b"1", &fraction, 0),
            encode_x87(false, 1 << 63, 0x3fff)
        );
        // Keep half-minimum-subnormal ties inside the exact rounding path.
        assert_eq!(hex_to_binary128(false, b"1", b"", -16495), 0);
        assert_eq!(hex_to_binary128(false, b"1", b"8", -16495), 1);
        assert_eq!(
            hex_to_x87_extended(false, b"1", b"", -16446),
            encode_x87(false, 0, 0)
        );
        assert_eq!(
            hex_to_x87_extended(false, b"1", b"8", -16446),
            encode_x87(false, 1, 0)
        );
    }

    /// NaN carries the integer bit AND the quiet bit. An x87 NaN with a clear
    /// integer bit is a "pseudo-NaN", which later parts reject as invalid
    /// rather than treating as a NaN, so the sloppy encoding would fault.
    #[test]
    fn strtold_scan_nan_is_quiet_and_not_pseudo() {
        let scan = strtold_scan(b"nan");
        assert_eq!(u16::from_le_bytes([scan.bytes[8], scan.bytes[9]]), 0x7fff);
        let significand = u64::from_le_bytes(scan.bytes[..8].try_into().unwrap());
        assert_eq!(
            significand >> 62,
            0b11,
            "integer and quiet bits must both be set"
        );
        // The payload is parsed base-0, so this is 16, not 10 and not a refusal.
        let payload = strtold_scan(b"nan(0x10)");
        assert_eq!(
            u64::from_le_bytes(payload.bytes[..8].try_into().unwrap()) & 0xff,
            16
        );
    }

    /// The widening is exact, so it is checked by round-tripping a value the
    /// decimal path already pins: 12.5 is x87 exponent 0x4002 with significand
    /// 0xc800000000000000, and binary128 must describe the same number.
    #[test]
    fn x87_widens_to_binary128_exactly() {
        let twelve_and_a_half = decimal_to_x87_extended(false, b"125", -1);
        let wide = x87_to_binary128(&twelve_and_a_half);
        // 12.5 == 1.5625 x 2^3, so the exponent field is 16386 and the
        // fraction is 0.5625 == 9/16, i.e. 9 << 108.
        assert_eq!((wide >> 112) & 0x7fff, 16386);
        assert_eq!(wide >> 127, 0);
        assert_eq!(wide & ((1u128 << 112) - 1), 9u128 << 108);
    }

    fn x87_enc(sign: bool, exp: u16, significand: u64) -> [u8; 10] {
        let mut b = [0u8; 10];
        b[..8].copy_from_slice(&significand.to_le_bytes());
        b[8..].copy_from_slice(&((u16::from(sign) << 15) | exp).to_le_bytes());
        b
    }

    /// Narrowing undoes widening exactly for every canonical x87 encoding:
    /// zeros, subnormals, normals across the exponent range, infinities, NaNs.
    #[test]
    fn binary128_to_x87_round_trips_every_canonical_encoding() {
        let significands = [
            1u64 << 63,
            (1u64 << 63) | 1,
            u64::MAX,
            0xc90f_daa2_2168_c235,
            (1u64 << 63) | (1u64 << 62),
        ];
        let mut cases = 0;
        for sign in [false, true] {
            for exp in [1u16, 2, 0x3ffe, 0x3fff, 0x4000, 0x403e, 0x7ffd, 0x7ffe] {
                for &s in &significands {
                    let v = x87_enc(sign, exp, s);
                    assert_eq!(binary128_to_x87(x87_to_binary128(&v)), v, "{v:02x?}");
                    cases += 1;
                }
            }
            for s in [0u64, 1, 0x7fff_ffff_ffff_ffff, 0x1234_5678] {
                let v = x87_enc(sign, 0, s);
                assert_eq!(binary128_to_x87(x87_to_binary128(&v)), v, "{v:02x?}");
                cases += 1;
            }
            let inf = x87_enc(sign, 0x7fff, 1u64 << 63);
            assert_eq!(binary128_to_x87(x87_to_binary128(&inf)), inf);
            let qnan = x87_enc(sign, 0x7fff, (1u64 << 63) | (1u64 << 62) | 0xabc);
            assert_eq!(binary128_to_x87(x87_to_binary128(&qnan)), qnan);
            cases += 2;
        }
        assert_eq!(cases, 2 * (8 * 5 + 4 + 2));
    }

    /// The 49 dropped bits round to nearest, ties to even, with carries into
    /// the exponent (next binade, subnormal -> normal, overflow -> infinity).
    #[test]
    fn binary128_to_x87_rounds_to_nearest_even() {
        let one = 0x3fffu128 << 112;
        let half_ulp = 1u128 << 48;
        // 1 + half an x87 ulp: tie, even (fraction 0) stays.
        assert_eq!(
            binary128_to_x87(one | half_ulp),
            x87_enc(false, 0x3fff, 1u64 << 63)
        );
        // Just above the tie rounds up.
        assert_eq!(
            binary128_to_x87(one | half_ulp | 1),
            x87_enc(false, 0x3fff, (1u64 << 63) | 1)
        );
        // Odd fraction + exact tie rounds up to even.
        assert_eq!(
            binary128_to_x87(one | (1u128 << 49) | half_ulp),
            x87_enc(false, 0x3fff, (1u64 << 63) | 2)
        );
        // All-ones fraction carries into the exponent: 2 - tiny -> 2.
        let below_two = one | ((1u128 << 112) - 1);
        assert_eq!(
            binary128_to_x87(below_two),
            x87_enc(false, 0x4000, 1u64 << 63)
        );
        // Largest subnormal + carry becomes the smallest normal.
        let sub = (1u128 << 112) - 1;
        assert_eq!(binary128_to_x87(sub), x87_enc(false, 1, 1u64 << 63));
        // Overflow past the largest finite value is infinity.
        let max = (0x7ffeu128 << 112) | ((1u128 << 112) - 1);
        assert_eq!(binary128_to_x87(max), x87_enc(false, 0x7fff, 1u64 << 63));
        // A NaN whose payload lives only in the dropped bits stays a NaN.
        let nan = (0x7fffu128 << 112) | 1;
        assert_eq!(
            binary128_to_x87(nan),
            x87_enc(false, 0x7fff, (1u64 << 63) | (1u64 << 62))
        );
        // Signaling NaN sets `invalid = true` and quiets the NaN; quiet NaN does not.
        let (_, inx, ovf, unf, inv) = binary128_to_x87_rounded(nan, 0);
        assert!((inx, ovf, unf, inv) == (false, false, false, true));
        let qnan = (0x7fffu128 << 112) | (1u128 << 111) | 1;
        let (_, inx, ovf, unf, inv) = binary128_to_x87_rounded(qnan, 0);
        assert!((inx, ovf, unf, inv) == (false, false, false, false));
    }

    #[test]
    fn binary128_to_f64_and_f32_rounded_modes_and_tininess_after_rounding() {
        // Normal rounding across all 4 IEEE rounding modes (1.0 + 1 bit below f64/f32 lsb).
        let one = 0x3fffu128 << 112;
        let tiny_above_one = one | 1;
        let (v, inx, ovf, unf, inv) = binary128_to_f64_rounded(tiny_above_one, 0);
        assert_eq!(
            (v.to_bits(), inx, ovf, unf, inv),
            (1.0f64.to_bits(), true, false, false, false)
        );
        let (v, inx, ovf, unf, inv) = binary128_to_f64_rounded(tiny_above_one, 2); // FE_UPWARD
        assert_eq!(
            (v.to_bits(), inx, ovf, unf, inv),
            (1.0f64.to_bits() + 1, true, false, false, false)
        );
        let (v32, inx, ovf, unf, inv) = binary128_to_f32_rounded(tiny_above_one, 2); // FE_UPWARD
        assert_eq!(
            (v32.to_bits(), inx, ovf, unf, inv),
            (1.0f32.to_bits() + 1, true, false, false, false)
        );
        // Directed overflow stays finite MAX with overflow=true, inexact=true.
        let big = 0x4fffu128 << 112; // 2^4096
        let (v, inx, ovf, unf, inv) = binary128_to_f64_rounded(big, 3); // FE_TOWARDZERO
        assert_eq!(
            (v.to_bits(), inx, ovf, unf, inv),
            (f64::MAX.to_bits(), true, true, false, false)
        );
        let (v, inx, ovf, unf, inv) = binary128_to_f64_rounded(big, 0); // FE_TONEAREST
        assert_eq!(
            (v.to_bits(), inx, ovf, unf, inv),
            (f64::INFINITY.to_bits(), true, true, false, false)
        );
        let (v32, inx, ovf, unf, inv) = binary128_to_f32_rounded(big, 1); // FE_DOWNWARD on +big -> f32::MAX
        assert_eq!(
            (v32.to_bits(), inx, ovf, unf, inv),
            (f32::MAX.to_bits(), true, true, false, false)
        );
        // IEEE-754 §7.5 tininess AFTER rounding: just below f64 MIN_POSITIVE
        // (2^-1022 - 2^-1076) rounds to MIN_POSITIVE under FE_TONEAREST -> NO underflow!
        let just_below_f64_min = ((16383u128 - 1023) << 112) | ((1u128 << 112) - 1);
        let (v, inx, ovf, unf, inv) = binary128_to_f64_rounded(just_below_f64_min, 0);
        assert_eq!(v.to_bits(), f64::MIN_POSITIVE.to_bits());
        assert_eq!((inx, ovf, unf, inv), (true, false, false, false));
        // Under FE_TOWARDZERO the same value stays subnormal -> underflow = true.
        let (v_rz, inx_rz, ovf_rz, unf_rz, inv_rz) =
            binary128_to_f64_rounded(just_below_f64_min, 3);
        assert_eq!(v_rz.to_bits(), (1u64 << 52) - 1);
        assert_eq!((inx_rz, ovf_rz, unf_rz, inv_rz), (true, false, true, false));
        // Exact subnormal raises NO underflow and NO inexact.
        let exact_sub = (16383u128 - 1074) << 112; // f64 smallest subnormal 2^-1074
        let (v, inx, ovf, unf, inv) = binary128_to_f64_rounded(exact_sub, 0);
        assert_eq!(
            (v.to_bits(), inx, ovf, unf, inv),
            (1u64, false, false, false, false)
        );
        // sNaN raises invalid and quiets.
        let snan = (0x7fffu128 << 112) | 0x123;
        let (q64, inx64, ovf64, unf64, inv64) = binary128_to_f64_rounded(snan, 0);
        assert!(q64.is_nan());
        assert_eq!((q64.to_bits() >> 51) & 1, 1);
        assert_eq!((inx64, ovf64, unf64, inv64), (false, false, false, true));
    }

    /// Every class maps through the one expression: the boundary encodings are
    /// where a special case would otherwise be needed, so they get their own arm.
    #[test]
    fn x87_widening_covers_the_boundary_encodings() {
        // +0 and -0.
        assert_eq!(x87_to_binary128(&[0; 10]), 0);
        let mut minus_zero = [0u8; 10];
        minus_zero[9] = 0x80;
        assert_eq!(x87_to_binary128(&minus_zero), 1u128 << 127);

        // Infinity: significand 2^63 masks to a zero fraction.
        let mut inf = [0u8; 10];
        inf[7] = 0x80;
        inf[8] = 0xff;
        inf[9] = 0x7f;
        let wide = x87_to_binary128(&inf);
        assert_eq!((wide >> 112) & 0x7fff, 0x7fff);
        assert_eq!(
            wide & ((1u128 << 112) - 1),
            0,
            "infinity must have no payload"
        );

        // Quiet NaN: x87's quiet bit 62 must land on binary128's bit 111.
        let mut nan = inf;
        nan[7] = 0xc0;
        let wide = x87_to_binary128(&nan);
        assert_eq!((wide >> 111) & 1, 1, "the quiet bit must survive widening");

        // The smallest x87 subnormal stays a binary128 subnormal, exactly.
        let mut tiny = [0u8; 10];
        tiny[0] = 1;
        let wide = x87_to_binary128(&tiny);
        assert_eq!((wide >> 112) & 0x7fff, 0, "still subnormal");
        assert_eq!(wide & ((1u128 << 112) - 1), 1u128 << 49);
    }

    // -----------------------------------------------------------------------
    // format_x87 — every expectation below was READ OFF THE RUNNING GLIBC with
    // a C probe, not derived from the standard. The x87 `%a` form in particular
    // is not what widening to binary128 would print, so these strings are the
    // only thing that distinguishes a correct implementation from a
    // correct-looking one (bd-longdouble-varargs-43usjw).
    // -----------------------------------------------------------------------

    fn ld_fmt(bytes: &[u8; 10], conv: u8, precision: Option<usize>) -> String {
        let spec = FmtSpec {
            conv,
            precision,
            width: 0,
            left: false,
            plus: false,
            space: false,
            alt: false,
            zero: false,
        };
        String::from_utf8(format_x87(bytes, &spec)).unwrap()
    }

    /// pi as `long double`: `0xc90fdaa22168c235 * 2^-63`, the value a C compiler
    /// stores for the `3.14159265358979323846264338327950288L` literal.
    fn x87_pi() -> [u8; 10] {
        encode_x87(false, 0xc90f_daa2_2168_c235, 0x4000)
    }

    #[test]
    fn long_double_decimal_carries_more_than_f64() {
        // THE DEFECT THIS EXISTS FOR: rendering pi through an `f64` gives
        // 3.1415926535897931159979635 at this precision. Every digit from the
        // 17th on is different, so this arm cannot pass on the old path.
        assert_eq!(
            ld_fmt(&x87_pi(), b'f', Some(25)),
            "3.1415926535897932385128090"
        );
        assert_eq!(
            ld_fmt(&x87_pi(), b'e', Some(30)),
            "3.141592653589793238512808959406e+00"
        );
        assert_eq!(
            ld_fmt(&x87_pi(), b'g', Some(30)),
            "3.14159265358979323851280895941"
        );
        assert_eq!(ld_fmt(&x87_pi(), b'f', None), "3.141593");
    }

    #[test]
    fn long_double_decimal_beyond_the_f64_exponent_range() {
        // 1e400 is an ordinary finite long double and an f64 infinity, so a
        // round trip through f64 cannot produce these digits at all.
        let big = decimal_to_x87_extended(false, b"1", 400);
        assert_eq!(
            ld_fmt(&big, b'e', Some(30)),
            "1.000000000000000000028188068395e+400"
        );
        let tiny = decimal_to_x87_extended(false, b"1", -400);
        assert_eq!(
            ld_fmt(&tiny, b'e', Some(30)),
            "9.999999999999999999793291563521e-401"
        );
    }

    #[test]
    fn long_double_hex_uses_the_x87_form_not_the_widened_one() {
        // Widening to binary128 and calling render_a would print
        // "0x1.921fb54442d18468p+1" — the same number, a different string.
        assert_eq!(ld_fmt(&x87_pi(), b'a', None), "0xc.90fdaa22168c235p-2");
        assert_eq!(ld_fmt(&x87_pi(), b'a', Some(3)), "0xc.910p-2");
        assert_eq!(
            ld_fmt(&encode_x87(false, 1 << 63, 0x3fff), b'a', None),
            "0x8p-3",
            "1.0"
        );
        assert_eq!(
            ld_fmt(
                &encode_x87(false, 0xc800_0000_0000_0000, 0x4002),
                b'a',
                None
            ),
            "0xc.8p+0",
            "12.5"
        );
        assert_eq!(ld_fmt(&encode_x87(false, 0, 0), b'a', None), "0x0p+0");
        assert_eq!(ld_fmt(&encode_x87(true, 0, 0), b'a', None), "-0x0p+0");
        assert_eq!(
            ld_fmt(&encode_x87(false, 1, 0), b'a', None),
            "0x0.000000000000001p-16385",
            "smallest subnormal — the leading nibble really is 0"
        );
        assert_eq!(
            ld_fmt(&encode_x87(false, 1 << 63, 1), b'a', None),
            "0x8p-16385",
            "exponent fields 0 and 1 denote the same scale"
        );
    }

    #[test]
    fn long_double_hex_rounds_half_to_even_and_renormalises() {
        let at = |sig: u64, p: usize| ld_fmt(&encode_x87(false, sig, 0x3fff), b'a', Some(p));
        // Exact tie: the kept digit decides. 0x8 is even and stays; 0x9 is odd
        // and rounds up.
        assert_eq!(at(0x8800_0000_0000_0000, 0), "0x8p-3");
        assert_eq!(at(0x9800_0000_0000_0000, 0), "0xap-3");
        // A nonzero tail past the 8 breaks the tie upward.
        assert_eq!(at(0x8800_0000_0000_0001, 0), "0x9p-3");
        assert_eq!(at(0x87ff_ffff_ffff_ffff, 0), "0x8p-3");
        // Carry out of the leading digit: 0xf.8 is 0x1p+1, not 0x10p-3.
        assert_eq!(at(0xf800_0000_0000_0000, 0), "0x1p+1");
        assert_eq!(at(0xffff_ffff_ffff_ffff, 1), "0x1.0p+1");
        // Padding when the precision exceeds the significand.
        assert_eq!(at(0x8000_0000_0000_0000, 5), "0x8.00000p-3");
    }

    #[test]
    fn long_double_specials_and_flags() {
        let inf = encode_x87(false, 1 << 63, 0x7fff);
        let neg_inf = encode_x87(true, 1 << 63, 0x7fff);
        let nan = encode_x87(false, (1 << 63) | (1 << 62), 0x7fff);
        assert_eq!(ld_fmt(&inf, b'a', None), "inf");
        assert_eq!(ld_fmt(&neg_inf, b'f', None), "-inf");
        assert_eq!(ld_fmt(&nan, b'a', None), "nan");
        assert_eq!(ld_fmt(&nan, b'A', None), "NAN");
        assert_eq!(ld_fmt(&inf, b'A', None), "INF");

        let spec = |conv: u8, precision, width, left, plus, alt, zero| FmtSpec {
            conv,
            precision,
            width,
            left,
            plus,
            space: false,
            alt,
            zero,
        };
        let fmt = |s: FmtSpec| String::from_utf8(format_x87(&x87_pi(), &s)).unwrap();
        assert_eq!(
            fmt(spec(b'A', None, 0, false, false, false, false)),
            "0XC.90FDAA22168C235P-2"
        );
        assert_eq!(
            fmt(spec(b'a', None, 0, false, true, false, false)),
            "+0xc.90fdaa22168c235p-2"
        );
        assert_eq!(
            fmt(spec(b'a', Some(0), 0, false, false, true, false)),
            "0xd.p-2",
            "the alt form keeps the point with no fraction digits"
        );
        assert_eq!(
            fmt(spec(b'e', Some(5), 20, true, false, false, false)),
            "3.14159e+00         "
        );
        assert_eq!(
            fmt(spec(b'g', Some(20), 0, false, true, false, false)),
            "+3.1415926535897932385"
        );
        assert_eq!(fmt(spec(b'f', Some(0), 0, false, false, true, false)), "3.");
    }
}
