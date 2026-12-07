//! PTR answers for the NSS networks database (RFC 1101).

use super::{AddressAnswer, QueryError, ptr_hostname, question, records_for_question};
use crate::resolv::dns::{qclass, qtype};

/// GNU reserves space for this many alias pointers, including its terminator.
pub const ALIAS_SLOTS: usize = 48;

/// Network numbers are host-order, with leading address octets provided for
/// short numbers. Both 0xc00002 and 0xc0000200 query 0.2.0.192.in-addr.arpa.
pub fn reverse_name(number: u32) -> String {
    let address = if number == 0 {
        0
    } else {
        number << (number.leading_zeros() / 8 * 8)
    };
    let [a, b, c, d] = address.to_be_bytes();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

/// Strip host octets, retaining the short network number used by netent.
pub fn short_number(mut number: u32) -> u32 {
    while number != 0 && number & 255 == 0 {
        number >>= 8;
    }
    number
}

/// A by-name answer may contain ordinary aliases before a numeric reverse
/// owner. GNU accepts one through four labels with decimal, octal or hex
/// base indicators and folds them from least to most significant.
pub fn ptr_number(target: &[u8]) -> Option<u32> {
    let mut number = 0;
    let mut rest = target;
    for shift in [0, 8, 16, 24] {
        let dot = rest.iter().position(|&byte| byte == b'.')?;
        let label = &rest[..dot];
        rest = &rest[dot + 1..];
        let (digits, base) = match label {
            [b'0', b'x' | b'X', digits @ ..] if !digits.is_empty() => (digits, 16),
            [b'0', b'x' | b'X'] | [] => return None,
            [b'0', digits @ ..] if !digits.is_empty() => (digits, 8),
            _ => (label, 10),
        };
        // The GNU netdb parser ignores non-digits within a component and
        // accumulates in uint32_t, including its wrapping arithmetic.
        let mut part = 0u32;
        for &digit in digits {
            if let Some(digit) = char::from(digit).to_digit(base) {
                part = part.wrapping_mul(base).wrapping_add(digit);
            }
        }
        number |= part << shift;
        if rest.eq_ignore_ascii_case(b"in-addr.arpa") {
            return Some(number);
        }
    }
    None
}

pub struct PtrTargets {
    pub names: Vec<Vec<u8>>,
    /// The provider temporarily expands the RR owner at the same offset as
    /// its PTR target. This can require more than the published strings.
    pub text_capacity: usize,
}

/// Read an answer already matched by the resolver's raw query/search transport.
/// Compressed names are expanded in their original packet. PTRs on unrelated
/// owners never become network entries or aliases.
pub fn ptr_targets(packet: &[u8]) -> Result<PtrTargets, QueryError> {
    let (owner, fields) = question(packet).ok_or(QueryError::InvalidResponse)?;
    if fields[..2] != qtype::PTR.to_be_bytes() || fields[2..] != qclass::IN.to_be_bytes() {
        return Err(QueryError::InvalidResponse);
    }
    let mut visited = vec![owner];
    let mut ttl = u32::MAX;
    let answer = records_for_question(
        packet,
        qtype::PTR,
        owner,
        &mut visited,
        &mut ttl,
        &mut Vec::new(),
    )?;
    let mut names = Vec::new();
    let mut used = 0;
    let mut text_capacity = 0;
    if let AddressAnswer::Complete(reply) = answer {
        for record in reply.records {
            let name = ptr_hostname(&record.rdata).ok_or(QueryError::InvalidResponse)?;
            text_capacity = text_capacity.max(used + record.name.len().max(name.len()) + 1);
            if names.len() < ALIAS_SLOTS - 2 {
                used += name.len() + 1;
                names.push(name);
            }
        }
    }
    Ok(PtrTargets {
        names,
        text_capacity,
    })
}
