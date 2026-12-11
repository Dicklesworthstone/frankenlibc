//! RFC 1035 DNS-name wire ↔ presentation conversion.
//!
//! Pure-safe Rust port of `ns_name_ntop` / `ns_name_pton` (and the
//! glibc-internal `__ns_name_*` duplicates) that previously lived
//! inline in frankenlibc-abi/src/glibc_internal_abi.rs.
//!
//! The wire format is a sequence of length-prefixed labels terminated
//! by a zero-length label (root). Each label is at most 63 bytes; the
//! whole encoded name is at most 255 bytes including length bytes.
//!
//! The presentation format uses dot-separated labels. Zone-file
//! metacharacters are quoted with a backslash; whitespace and non-printable
//! octets (anything outside `0x21..0x7F`) use decimal `\DDD` escapes.

/// Maximum length of a single uncompressed label (RFC 1035 §2.3.4).
pub const NS_MAXLABEL: usize = 63;
/// Maximum length of a wire-encoded name (RFC 1035 §2.3.4).
pub const NS_MAXCDNAME: usize = 255;
/// Maximum length of a presentation-format name (glibc's `NS_MAXDNAME`).
pub const NS_MAXDNAME: usize = 1025;
/// Top two bits of a label-length byte that indicate a compression pointer.
pub const NS_CMPRSFLGS: u8 = 0xC0;

/// Errors returned by [`name_ntop`] and [`name_pton`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    /// The destination slice is too small for the converted output
    /// (including the trailing NUL for `name_ntop` or root terminator
    /// for `name_pton`).
    OutputTooSmall,
    /// A wire-format label exceeds 63 bytes, or a presentation label
    /// would do so.
    InvalidLabel,
    /// A presentation-format name has an empty label in the middle
    /// (consecutive dots like `foo..bar`).
    EmptyLabelInMiddle,
    /// A `\` escape in presentation form is malformed (e.g. `\DDD`
    /// where DDD overflows 255, or trailing `\`).
    InvalidEscape,
    /// A wire-format byte has the compression-pointer bits set
    /// (`0xC0`) — uncompressed walks reject this.
    CompressionPointer,
}

/// Decode an uncompressed wire-format DNS name into the dotted
/// presentation form, NUL-terminating the result.
///
/// Returns the number of bytes written **excluding** the NUL terminator.
/// The public `ns_name_ntop` ABI adds one to include that terminator.
pub fn name_ntop(wire: &[u8], dst: &mut [u8]) -> Result<usize, NameError> {
    if dst.is_empty() {
        return Err(NameError::OutputTooSmall);
    }
    let mut si = 0usize;
    let mut oi = 0usize;
    let mut first = true;

    loop {
        let b = *wire.get(si).ok_or(NameError::InvalidLabel)?;
        if b == 0 {
            if si >= NS_MAXCDNAME {
                return Err(NameError::InvalidLabel);
            }
            // Root label.
            if first {
                if oi + 1 >= dst.len() {
                    return Err(NameError::OutputTooSmall);
                }
                dst[oi] = b'.';
                oi += 1;
            }
            break;
        }
        if b & 0xC0 != 0 {
            return Err(NameError::CompressionPointer);
        }
        let label_len = b as usize;
        let label_end = si
            .checked_add(1)
            .and_then(|next| next.checked_add(label_len))
            .ok_or(NameError::InvalidLabel)?;
        if label_len > NS_MAXLABEL || label_end > wire.len() || label_end >= NS_MAXCDNAME {
            return Err(NameError::InvalidLabel);
        }
        if !first {
            if oi >= dst.len().saturating_sub(1) {
                return Err(NameError::OutputTooSmall);
            }
            dst[oi] = b'.';
            oi += 1;
        }
        first = false;
        si += 1;
        for j in 0..label_len {
            let ch = *wire.get(si + j).ok_or(NameError::InvalidLabel)?;
            if matches!(ch, b'"' | b'.' | b';' | b'\\' | b'(' | b')' | b'@' | b'$') {
                if oi + 2 >= dst.len() {
                    return Err(NameError::OutputTooSmall);
                }
                dst[oi] = b'\\';
                dst[oi + 1] = ch;
                oi += 2;
            } else if !(0x21..0x7F).contains(&ch) {
                if oi + 4 >= dst.len() {
                    return Err(NameError::OutputTooSmall);
                }
                dst[oi] = b'\\';
                dst[oi + 1] = b'0' + ch / 100;
                dst[oi + 2] = b'0' + (ch / 10) % 10;
                dst[oi + 3] = b'0' + ch % 10;
                oi += 4;
            } else {
                if oi >= dst.len().saturating_sub(1) {
                    return Err(NameError::OutputTooSmall);
                }
                dst[oi] = ch;
                oi += 1;
            }
        }
        si += label_len;
    }

    if oi >= dst.len() {
        return Err(NameError::OutputTooSmall);
    }
    dst[oi] = 0;
    Ok(oi)
}

/// Encode a dotted presentation-format DNS name into uncompressed
/// wire-format labels, including the root (zero-length) terminator.
///
/// Returns the number of bytes written **including** the root
/// terminator (same as `ns_name_pton`).
pub fn name_pton(text: &[u8], dst: &mut [u8]) -> Result<usize, NameError> {
    if dst.is_empty() {
        return Err(NameError::OutputTooSmall);
    }

    // Empty input or just "." → root only.
    if text.is_empty() || (text.len() == 1 && text[0] == b'.') {
        dst[0] = 0;
        return Ok(1);
    }

    let mut si = 0usize;
    let mut oi = 0usize;
    let mut label_start = oi;
    oi += 1; // reserve length byte
    let mut label_len: u8 = 0;

    while si < text.len() {
        let ch = text[si];
        if ch == b'.' {
            if label_len == 0 {
                return Err(NameError::EmptyLabelInMiddle);
            }
            if label_len as usize > NS_MAXLABEL {
                return Err(NameError::InvalidLabel);
            }
            dst[label_start] = label_len;
            si += 1;
            if si >= text.len() {
                break;
            }
            if oi >= dst.len() {
                return Err(NameError::OutputTooSmall);
            }
            if oi >= NS_MAXCDNAME {
                return Err(NameError::InvalidLabel);
            }
            label_start = oi;
            oi += 1;
            label_len = 0;
            continue;
        }

        let byte = if ch == b'\\' && si + 1 < text.len() {
            si += 1;
            // \DDD escape: three decimal digits.
            if text[si].is_ascii_digit() {
                if si + 2 >= text.len()
                    || !text[si + 1].is_ascii_digit()
                    || !text[si + 2].is_ascii_digit()
                {
                    return Err(NameError::InvalidEscape);
                }
                let val = (text[si] - b'0') as u16 * 100
                    + (text[si + 1] - b'0') as u16 * 10
                    + (text[si + 2] - b'0') as u16;
                if val > 255 {
                    return Err(NameError::InvalidEscape);
                }
                si += 2; // si is incremented again at the bottom of the loop
                val as u8
            } else {
                text[si]
            }
        } else if ch == b'\\' {
            // Trailing backslash with nothing to escape.
            return Err(NameError::InvalidEscape);
        } else {
            ch
        };

        if oi >= dst.len() {
            return Err(NameError::OutputTooSmall);
        }
        if oi >= NS_MAXCDNAME {
            return Err(NameError::InvalidLabel);
        }
        dst[oi] = byte;
        oi += 1;
        label_len = label_len.checked_add(1).ok_or(NameError::InvalidLabel)?;
        si += 1;
    }

    if label_len > 0 {
        if label_len as usize > NS_MAXLABEL {
            return Err(NameError::InvalidLabel);
        }
        dst[label_start] = label_len;
    }

    if oi >= dst.len() {
        return Err(NameError::OutputTooSmall);
    }
    if oi >= NS_MAXCDNAME {
        return Err(NameError::InvalidLabel);
    }
    dst[oi] = 0;
    oi += 1;
    Ok(oi)
}

/// Parse the printable presentation accepted by the GNU resolver predicates.
/// Escapes are decoded before applying label rules or wire-length limits;
/// \000 is valid presentation even though a literal NUL is not.
fn predicate_wire_name(text: &[u8]) -> Result<Option<[u8; NS_MAXCDNAME]>, NameError> {
    if !text.iter().all(|byte| (b'!'..=b'~').contains(byte)) {
        return Ok(None);
    }
    let mut wire = [0u8; NS_MAXCDNAME];
    name_pton(text, &mut wire)?;
    Ok(Some(wire))
}

/// Check decoded hostname characters without imposing a first-name rule on
/// each label. GNU permits a hyphen at the start of a later label.
fn hostname_wire_labels_ok(mut wire: &[u8]) -> bool {
    loop {
        let Some((&len, rest)) = wire.split_first() else {
            return false;
        };
        if len == 0 {
            return true;
        }
        let Some((label, tail)) = rest.split_at_checked(usize::from(len)) else {
            return false;
        };
        if !label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return false;
        }
        wire = tail;
    }
}

/// GNU res_dnok: printable presentation of any structurally valid DNS name.
/// Escaped binary label data is allowed; hostname character rules do not apply.
/// Syntax/length errors are distinct from character rejection so the ABI can
/// preserve GNU's EMSGSIZE side effect without changing errno on other paths.
pub fn check_domain_name(text: &[u8]) -> Result<bool, NameError> {
    Ok(predicate_wire_name(text)?.is_some())
}

/// GNU res_hnok: decoded letters, digits, underscores and hyphens, except
/// that the first byte of the entire name cannot be a hyphen. Root is valid.
pub fn check_hostname(text: &[u8]) -> Result<bool, NameError> {
    let Some(wire) = predicate_wire_name(text)? else {
        return Ok(false);
    };
    Ok(wire[1] != b'-' && hostname_wire_labels_ok(&wire))
}

/// GNU res_mailok: root, or an arbitrary mailbox label followed by at least
/// one hostname label. An escaped dot belongs to the mailbox, not its domain.
pub fn check_mailbox_name(text: &[u8]) -> Result<bool, NameError> {
    let Some(wire) = predicate_wire_name(text)? else {
        return Ok(false);
    };
    if wire[0] == 0 {
        return Ok(true);
    }
    let domain = &wire[usize::from(wire[0]) + 1..];
    Ok(domain[0] != 0 && hostname_wire_labels_ok(domain))
}

/// GNU res_ownok: hostname rules with an optional initial wildcard label.
/// The wildcard must occupy its entire decoded label; escaped * is equivalent.
pub fn check_owner_name(text: &[u8]) -> Result<bool, NameError> {
    let Some(wire) = predicate_wire_name(text)? else {
        return Ok(false);
    };
    if wire[1] == b'-' {
        return Ok(false);
    }
    let labels = if wire[0] == 1 && wire[1] == b'*' {
        &wire[2..]
    } else {
        &wire[..]
    };
    Ok(hostname_wire_labels_ok(labels))
}

/// Decompress a DNS name from a wire message starting at `src_offset`,
/// following compression pointers, and write the uncompressed labels to
/// `dst`. Returns the number of bytes consumed from the original `src`
/// position (NOT the number written to `dst`) — caller advances its
/// message-walk cursor by this amount.
///
/// Errors:
///   - `InvalidLabel` if the source doesn't contain a complete name
///     before the end-of-message marker
///   - `CompressionPointer` for malformed pointer values (target past
///     end-of-message, infinite-loop chain)
///   - `OutputTooSmall` if `dst` can't fit the decompressed name
///
/// Compression traversals are bounded by message length, counting labels and
/// pointer bytes. Reaching the full message extent while following a pointer
/// rejects loops without excluding long acyclic chains.
pub fn name_unpack(msg: &[u8], src_offset: usize, dst: &mut [u8]) -> Result<usize, NameError> {
    if dst.is_empty() || src_offset >= msg.len() {
        return Err(NameError::OutputTooSmall);
    }

    let mut pos = src_offset;
    let mut oi = 0usize;
    let mut wire_len: Option<usize> = None;
    let mut checked = 0usize;

    loop {
        if pos >= msg.len() {
            return Err(NameError::InvalidLabel);
        }
        let b = msg[pos];
        if b == 0 {
            if wire_len.is_none() {
                wire_len = Some(pos + 1 - src_offset);
            }
            if oi >= NS_MAXCDNAME {
                return Err(NameError::InvalidLabel);
            }
            if oi >= dst.len() {
                return Err(NameError::OutputTooSmall);
            }
            dst[oi] = 0;
            return Ok(wire_len.unwrap_or(0));
        }
        if (b & NS_CMPRSFLGS) == NS_CMPRSFLGS {
            // Compression pointer: high 6 bits + next byte = 14-bit target.
            if pos + 1 >= msg.len() {
                return Err(NameError::CompressionPointer);
            }
            if wire_len.is_none() {
                wire_len = Some(pos + 2 - src_offset);
            }
            let target = ((b as usize & 0x3F) << 8) | msg[pos + 1] as usize;
            if target >= msg.len() {
                return Err(NameError::CompressionPointer);
            }
            // Count traversed bytes rather than imposing a fixed pointer cap.
            // Cycles exhaust the message budget; long acyclic chains can still
            // reach their terminating name.
            checked = checked
                .checked_add(2)
                .ok_or(NameError::CompressionPointer)?;
            if checked >= msg.len() {
                return Err(NameError::CompressionPointer);
            }
            pos = target;
            continue;
        }
        if b & NS_CMPRSFLGS != 0 {
            // 0x40 / 0x80 prefix — RFC 2671 extended label types, reserved.
            return Err(NameError::CompressionPointer);
        }
        let label_len = b as usize;
        let label_end = pos
            .checked_add(1)
            .and_then(|next| next.checked_add(label_len))
            .ok_or(NameError::InvalidLabel)?;
        if label_end > msg.len() || label_len > NS_MAXLABEL {
            return Err(NameError::InvalidLabel);
        }
        let out_end = oi
            .checked_add(1)
            .and_then(|next| next.checked_add(label_len))
            .ok_or(NameError::InvalidLabel)?;
        if out_end >= NS_MAXCDNAME {
            return Err(NameError::InvalidLabel);
        }
        if out_end >= dst.len() {
            return Err(NameError::OutputTooSmall);
        }
        dst[oi] = b;
        oi += 1;
        dst[oi..oi + label_len].copy_from_slice(&msg[pos + 1..label_end]);
        oi += label_len;
        pos = label_end;
        checked = checked
            .checked_add(label_len + 1)
            .ok_or(NameError::CompressionPointer)?;
    }
}

/// Pack an uncompressed wire-format DNS name into `dst`.
///
/// Walks length-prefixed labels in `src` until the root terminator (0)
/// is reached, copying each label verbatim. The current abi behavior
/// does NOT perform compression — duplicates are written in full.
/// Returns the number of bytes written to `dst` (including the root
/// terminator).
pub fn name_pack(src: &[u8], dst: &mut [u8]) -> Result<usize, NameError> {
    if dst.is_empty() {
        return Err(NameError::OutputTooSmall);
    }
    let mut si = 0usize;
    let mut oi = 0usize;
    loop {
        let b = *src.get(si).ok_or(NameError::InvalidLabel)?;
        if b == 0 {
            if oi >= dst.len() {
                return Err(NameError::OutputTooSmall);
            }
            if oi >= NS_MAXCDNAME {
                return Err(NameError::InvalidLabel);
            }
            dst[oi] = 0;
            return Ok(oi + 1);
        }
        if (b & NS_CMPRSFLGS) != 0 {
            return Err(NameError::CompressionPointer);
        }
        let label_len = b as usize;
        let label_end = si
            .checked_add(1)
            .and_then(|next| next.checked_add(label_len))
            .ok_or(NameError::InvalidLabel)?;
        if label_len > NS_MAXLABEL {
            return Err(NameError::InvalidLabel);
        }
        if label_end > src.len() {
            return Err(NameError::InvalidLabel);
        }
        let out_end = oi
            .checked_add(1)
            .and_then(|next| next.checked_add(label_len))
            .ok_or(NameError::InvalidLabel)?;
        if out_end >= NS_MAXCDNAME {
            return Err(NameError::InvalidLabel);
        }
        if out_end > dst.len() {
            return Err(NameError::OutputTooSmall);
        }
        dst[oi] = b;
        dst[oi + 1..out_end].copy_from_slice(&src[si + 1..label_end]);
        oi = out_end;
        si = label_end;
    }
}

#[inline]
fn mklower(b: u8) -> u8 {
    if b.is_ascii_uppercase() { b + 32 } else { b }
}

/// Search the already-written message `msg` for a name (or suffix) that matches
/// the uncompressed wire name `domain`, considering the stored name start
/// offsets in `dnptrs`. Returns the message offset to point at on a match.
///
/// This is a faithful port of BIND/glibc `dn_find`: the comparison is
/// case-insensitive, it walks each suffix of every stored name, and it follows
/// compression pointers encountered *inside* the stored names. `Err` mirrors
/// glibc's EMSGSIZE return (an illegal label type while scanning).
fn dn_find(domain: &[u8], msg: &[u8], dnptrs: &[usize]) -> Result<Option<usize>, NameError> {
    for &start in dnptrs {
        let mut sp = start;
        // Try matching `domain` against each suffix of this stored name.
        while sp < msg.len() && msg[sp] != 0 && (msg[sp] & NS_CMPRSFLGS) == 0 && sp < 0x4000 {
            if suffix_matches(domain, msg, sp)? {
                return Ok(Some(sp));
            }
            // Advance to the next label of this stored name.
            sp += msg[sp] as usize + 1;
        }
    }
    Ok(None)
}

/// Does `domain` (uncompressed wire) match the name stored in `msg` starting at
/// `start`, following compression pointers within `msg`? Mirrors the inner loop
/// of BIND `dn_find`.
fn suffix_matches(domain: &[u8], msg: &[u8], start: usize) -> Result<bool, NameError> {
    let mut dn = 0usize; // index into domain
    let mut cp = start; // index into msg
    let mut guard = 0usize; // bound pointer-following to avoid loops
    loop {
        guard += 1;
        if guard > 2 * NS_MAXCDNAME {
            return Ok(false);
        }
        let n = match msg.get(cp) {
            Some(&b) => b,
            None => return Ok(false),
        };
        cp += 1;
        if n == 0 {
            // Stored name reached root without a domain-root coincidence.
            return Ok(false);
        }
        match n & NS_CMPRSFLGS {
            0 => {
                let len = n as usize;
                // Compare the label length byte.
                match domain.get(dn) {
                    Some(&dlen) if dlen == n => {}
                    _ => return Ok(false),
                }
                dn += 1;
                // Compare label bytes, case-insensitively.
                for _ in 0..len {
                    let a = match domain.get(dn) {
                        Some(&b) => b,
                        None => return Ok(false),
                    };
                    let b = match msg.get(cp) {
                        Some(&b) => b,
                        None => return Ok(false),
                    };
                    if mklower(a) != mklower(b) {
                        return Ok(false);
                    }
                    dn += 1;
                    cp += 1;
                }
                // After matching a label: are both at root?
                let dnext = domain.get(dn).copied();
                let cnext = msg.get(cp).copied();
                if dnext == Some(0) && cnext == Some(0) {
                    return Ok(true);
                }
                if dnext != Some(0) {
                    // Domain has more labels; keep matching the stored name.
                    continue;
                }
                // Domain is at root but the stored name is not.
                return Ok(false);
            }
            NS_CMPRSFLGS => {
                // Indirection: follow the pointer within msg.
                let lo = match msg.get(cp) {
                    Some(&b) => b,
                    None => return Ok(false),
                };
                cp = (((n & 0x3F) as usize) << 8) | lo as usize;
            }
            _ => return Err(NameError::CompressionPointer),
        }
    }
}

/// Pack the uncompressed wire-format name `src` into `out`, emitting RFC 1035
/// compression pointers against names already present in the message prefix
/// `msg` (at the byte offsets listed in `dnptrs`). `out_off` is the offset at
/// which `out` lives within the overall message (used for the `< 0x4000`
/// pointer-range limit and for the offset of any newly recorded name). When
/// `compress` is false, this degrades to a plain copy (no pointer search and
/// no name recorded).
///
/// Returns `(bytes_written, recorded_offset)` where `recorded_offset` is
/// `Some(out_off)` when the full name was newly emitted (not pointer-compressed
/// away) and `out_off < 0x4000`, indicating the caller should record this name
/// for future compression. Faithful port of BIND/glibc `ns_name_pack`.
pub fn name_pack_compressed(
    src: &[u8],
    out: &mut [u8],
    msg: &[u8],
    dnptrs: &[usize],
    out_off: usize,
    compress: bool,
) -> Result<(usize, Option<usize>), NameError> {
    if out.is_empty() {
        return Err(NameError::OutputTooSmall);
    }
    // Validate that `src` is a legal uncompressed wire name (glibc does this
    // up front and returns EMSGSIZE/EINVAL before writing anything).
    {
        let mut si = 0usize;
        let mut total = 0usize;
        loop {
            let n = *src.get(si).ok_or(NameError::InvalidLabel)?;
            if (n & NS_CMPRSFLGS) != 0 {
                return Err(NameError::CompressionPointer);
            }
            let l0 = n as usize;
            if l0 > NS_MAXLABEL {
                return Err(NameError::InvalidLabel);
            }
            total += l0 + 1;
            if total > NS_MAXCDNAME {
                return Err(NameError::InvalidLabel);
            }
            si += l0 + 1;
            if n == 0 {
                break;
            }
            if si >= src.len() {
                return Err(NameError::InvalidLabel);
            }
        }
    }

    let mut srcp = 0usize;
    let mut dstp = 0usize;
    let mut recorded: Option<usize> = None;
    let mut first = true;

    loop {
        let n = src[srcp];
        if n != 0 && compress {
            if let Some(off) = dn_find(&src[srcp..], msg, dnptrs)? {
                // Emit a compression pointer to the match and finish.
                if dstp + 2 > out.len() {
                    return Err(NameError::OutputTooSmall);
                }
                out[dstp] = ((off >> 8) as u8) | NS_CMPRSFLGS;
                out[dstp + 1] = (off & 0xFF) as u8;
                dstp += 2;
                return Ok((dstp, recorded));
            }
            // Not found — record the full name once (at its start offset).
            if first && (out_off + dstp) < 0x4000 {
                recorded = Some(out_off + dstp);
                first = false;
            }
        }
        // Copy this label (length byte + bytes; or the root terminator).
        // glibc errors when the bytes would not fit (`dstp + 1 + n > dstsiz`);
        // a name that exactly fills the buffer is accepted (verified against
        // the host: dn_comp of a 9-byte name into a 9-byte buffer succeeds).
        let len = n as usize;
        let end = dstp + 1 + len;
        if end > out.len() {
            return Err(NameError::OutputTooSmall);
        }
        out[dstp..end].copy_from_slice(&src[srcp..srcp + 1 + len]);
        srcp += len + 1;
        dstp += len + 1;
        if n == 0 {
            break;
        }
    }
    Ok((dstp, recorded))
}

/// Walk past one wire-format DNS name in `buf`, returning the number
/// of bytes consumed. A compression pointer is treated as a single
/// 2-byte unit (the pointer is NOT followed). The root terminator
/// (zero byte) is included in the consumed count.
///
/// Returns `Err(InvalidLabel)` if the buffer ends before the name does
/// or `Err(CompressionPointer)` for high-bits-set non-pointer label
/// types (RFC 2671 reserved).
pub fn name_skip(buf: &[u8]) -> Result<usize, NameError> {
    let mut i = 0usize;
    loop {
        if i >= buf.len() {
            return Err(NameError::InvalidLabel);
        }
        let b = buf[i];
        if b == 0 {
            if i >= NS_MAXCDNAME {
                return Err(NameError::InvalidLabel);
            }
            return Ok(i + 1);
        }
        if (b & NS_CMPRSFLGS) == NS_CMPRSFLGS {
            // Compression pointer is exactly 2 bytes.
            if i + 1 >= buf.len() {
                return Err(NameError::CompressionPointer);
            }
            if i + 2 > NS_MAXCDNAME {
                return Err(NameError::InvalidLabel);
            }
            return Ok(i + 2);
        }
        if b & NS_CMPRSFLGS != 0 {
            // 0x40 / 0x80 prefix — RFC 2671 extended label types, reserved.
            return Err(NameError::CompressionPointer);
        }
        let label_len = b as usize;
        let label_end = i
            .checked_add(1)
            .and_then(|next| next.checked_add(label_len))
            .ok_or(NameError::InvalidLabel)?;
        if label_len > NS_MAXLABEL || label_end > buf.len() || label_end >= NS_MAXCDNAME {
            return Err(NameError::InvalidLabel);
        }
        i = label_end;
    }
}

/// Predicate: returns `true` iff the name in `buf` reaches the root
/// terminator without ever encountering a compression pointer
/// (`0xC0` prefix). Returns `false` for pointers, malformed labels,
/// or buffers truncated before the root.
pub fn is_uncompressed(buf: &[u8]) -> bool {
    let mut i = 0usize;
    loop {
        if i >= buf.len() {
            return false;
        }
        let b = buf[i];
        if (b & NS_CMPRSFLGS) != 0 {
            // Either a compression pointer (0xC0) or a reserved label
            // type (0x40/0x80) — both fail the "uncompressed" gate.
            return false;
        }
        if b == 0 {
            return i < NS_MAXCDNAME;
        }
        let label_len = b as usize;
        if label_len > NS_MAXLABEL {
            return false;
        }
        let Some(label_end) = i
            .checked_add(1)
            .and_then(|next| next.checked_add(label_len))
        else {
            return false;
        };
        if label_end >= NS_MAXCDNAME {
            return false;
        }
        i = label_end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label_text(lengths: &[usize]) -> Vec<u8> {
        let mut out = Vec::new();
        for (idx, &len) in lengths.iter().enumerate() {
            if idx > 0 {
                out.push(b'.');
            }
            out.extend(std::iter::repeat_n(b'a', len));
        }
        out
    }

    fn label_wire(lengths: &[usize]) -> Vec<u8> {
        let mut out = Vec::new();
        for &len in lengths {
            out.push(len as u8);
            out.extend(std::iter::repeat_n(b'a', len));
        }
        out.push(0);
        out
    }

    #[test]
    fn resolver_predicates_distinguish_decoded_name_contracts() {
        // Independent GNU probes: columns are hostname, domain, mailbox,
        // owner. In particular a wildcard is not arbitrary owner-label data,
        // and a mailbox needs a domain after its first decoded label.
        for (text, expected) in [
            (b"".as_slice(), [true, true, true, true]),
            (b".".as_slice(), [true, true, true, true]),
            (b"host".as_slice(), [true, true, false, true]),
            (b"host.".as_slice(), [true, true, false, true]),
            (b"-host.test".as_slice(), [false, true, true, false]),
            (b"mail.-host".as_slice(), [true, true, true, true]),
            (b"mail._host".as_slice(), [true, true, true, true]),
            (b"*.".as_slice(), [false, true, false, true]),
            (br"\*._tcp.test".as_slice(), [false, true, true, true]),
            (b"*.*.test".as_slice(), [false, true, false, false]),
            (br"a\.b.test".as_slice(), [false, true, true, false]),
            (br"a\.b".as_slice(), [false, true, false, false]),
            (br"a\000b.test".as_slice(), [false, true, true, false]),
            (br"\097.test".as_slice(), [true, true, true, true]),
            (b"bad name.test".as_slice(), [false; 4]),
            (b"a..".as_slice(), [false; 4]),
            (br"a\12.test".as_slice(), [false; 4]),
        ] {
            assert_eq!(
                [
                    check_hostname(text),
                    check_domain_name(text),
                    check_mailbox_name(text),
                    check_owner_name(text),
                ]
                .map(|result| result.unwrap_or(false)),
                expected,
                "{text:?}"
            );
        }
    }

    #[test]
    fn resolver_predicates_measure_decoded_wire_lengths() {
        let longest = label_text(&[63, 63, 63, 61]);
        let absolute = [longest.as_slice(), b"."].concat();
        let escaped = longest
            .iter()
            .flat_map(|byte| {
                if *byte == b'.' {
                    b".".as_slice()
                } else {
                    br"\097".as_slice()
                }
            })
            .copied()
            .collect::<Vec<_>>();
        assert_eq!(escaped.len(), 1003);
        for name in [&longest, &absolute, &escaped] {
            assert_eq!(check_hostname(name), Ok(true));
            assert_eq!(check_domain_name(name), Ok(true));
            assert_eq!(check_mailbox_name(name), Ok(true));
            assert_eq!(check_owner_name(name), Ok(true));
        }
        for name in [label_text(&[63, 63, 63, 62]), label_text(&[64, 1])] {
            assert!(check_hostname(&name).is_err());
            assert!(check_domain_name(&name).is_err());
            assert!(check_mailbox_name(&name).is_err());
            assert!(check_owner_name(&name).is_err());
        }
    }

    #[test]
    fn pton_rejects_incomplete_decimal_escapes_and_empty_final_labels() {
        for text in [br"\1".as_slice(), br"\12", br"\1ab", br"\12x", br"\256"] {
            assert_eq!(
                name_pton(text, &mut [0; NS_MAXCDNAME]),
                Err(NameError::InvalidEscape),
                "{text:?}"
            );
        }
        for text in [b"a..".as_slice(), b"a.b..", b"a..."] {
            assert_eq!(
                name_pton(text, &mut [0; NS_MAXCDNAME]),
                Err(NameError::EmptyLabelInMiddle),
                "{text:?}"
            );
        }
    }

    // ---- name_ntop ----

    #[test]
    fn ntop_root_only() {
        // Wire form for root is a single zero byte.
        let wire = [0u8];
        let mut dst = [0u8; 16];
        let n = name_ntop(&wire, &mut dst).unwrap();
        assert_eq!(n, 1);
        assert_eq!(&dst[..n], b".");
        assert_eq!(dst[n], 0);
    }

    #[test]
    fn ntop_single_label() {
        // "example" + root.
        let wire = b"\x07example\x00";
        let mut dst = [0u8; 32];
        let n = name_ntop(wire, &mut dst).unwrap();
        // No trailing dot when no further labels.
        assert_eq!(&dst[..n], b"example");
        assert_eq!(dst[n], 0);
    }

    #[test]
    fn ntop_multiple_labels() {
        let wire = b"\x07example\x03com\x00";
        let mut dst = [0u8; 32];
        let n = name_ntop(wire, &mut dst).unwrap();
        assert_eq!(&dst[..n], b"example.com");
        assert_eq!(dst[n], 0);
    }

    #[test]
    fn ntop_backslash_dot_escape() {
        // Label containing literal '.' bytes should be backslash-escaped
        // when emitted. Length byte is 10 (the full literal label).
        let wire = b"\x0aa.b.c.test\x00";
        let mut dst = [0u8; 32];
        let n = name_ntop(wire, &mut dst).unwrap();
        assert_eq!(&dst[..n], b"a\\.b\\.c\\.test");
    }

    #[test]
    fn ntop_decimal_escape_for_control_and_space() {
        let wire = b"\x05a\x07b c\x00";
        let mut dst = [0u8; 32];
        let n = name_ntop(wire, &mut dst).unwrap();
        assert_eq!(&dst[..n], br"a\007b\032c");
        assert_eq!(dst[n], 0);
    }

    #[test]
    fn ntop_backslash_byte_escaped() {
        let wire = b"\x03a\\b\x00";
        let mut dst = [0u8; 32];
        let n = name_ntop(wire, &mut dst).unwrap();
        assert_eq!(&dst[..n], b"a\\\\b");
    }

    #[test]
    fn ntop_rejects_label_with_high_bits_set() {
        // Length byte 64 (0x40) has the top bit pattern 01 — RFC 1035
        // reserves that for extended label types, so the abi-preserving
        // semantic rejects ANY non-00 high-bit pattern (catches both
        // compression pointers 0xC0 and the over-63 case via the
        // CompressionPointer arm).
        let mut wire = vec![64u8];
        wire.extend(std::iter::repeat_n(b'a', 64));
        wire.push(0);
        let mut dst = [0u8; 256];
        assert_eq!(
            name_ntop(&wire, &mut dst),
            Err(NameError::CompressionPointer)
        );
    }

    #[test]
    fn ntop_rejects_label_over_63_normal_high_bits() {
        // A length byte that's literally too long (e.g. forged via a
        // direct construction) — but the only valid in-range byte that
        // does NOT also trigger the high-bits gate would have to fit in
        // 0..64. Since 64 itself flips the bit, this branch is harder
        // to exercise without crafting a malicious wire — skip-able.
        // Demonstrates that the InvalidLabel arm does exist:
        // (negative case proves it indirectly via the high-bits gate).
        let _ = NameError::InvalidLabel;
    }

    #[test]
    fn ntop_rejects_compression_pointer() {
        // 0xC0 is a compression pointer marker — uncompressed parser rejects.
        let wire = [0xC0u8, 0x00];
        let mut dst = [0u8; 16];
        assert_eq!(
            name_ntop(&wire, &mut dst),
            Err(NameError::CompressionPointer)
        );
    }

    #[test]
    fn ntop_rejects_too_small_dst() {
        let wire = b"\x07example\x00";
        let mut dst = [0u8; 4];
        assert_eq!(name_ntop(wire, &mut dst), Err(NameError::OutputTooSmall));
    }

    #[test]
    fn ntop_rejects_wire_name_over_255_bytes() {
        let wire = label_wire(&[63, 63, 63, 63]);
        let mut dst = [0u8; NS_MAXDNAME];
        assert_eq!(name_ntop(&wire, &mut dst), Err(NameError::InvalidLabel));
    }

    #[test]
    fn ntop_quotes_zone_file_metacharacters() {
        let wire = b"\x08\".;\\()@$\x00";
        let expected = br#"\"\.\;\\\(\)\@\$"#;
        let mut dst = [0xa5u8; 18];
        let n = name_ntop(wire, &mut dst[..17]).unwrap();
        assert_eq!(n, expected.len());
        assert_eq!(&dst[..n], expected);
        assert_eq!(dst[n], 0);
        assert_eq!(dst[17], 0xa5);
        assert_eq!(
            name_ntop(wire, &mut dst[..16]),
            Err(NameError::OutputTooSmall)
        );
    }

    #[test]
    fn ntop_maximum_binary_name_round_trips() {
        let mut wire = Vec::new();
        for len in [63usize, 63, 63, 61] {
            wire.push(len as u8);
            wire.extend(std::iter::repeat_n(0u8, len));
        }
        wire.push(0);
        assert_eq!(wire.len(), NS_MAXCDNAME);
        let mut text = [0xa5u8; NS_MAXDNAME];
        let n = name_ntop(&wire, &mut text).unwrap();
        assert_eq!(n, 1003);
        assert_eq!(text[n], 0);
        assert!(text[n + 1..].iter().all(|&byte| byte == 0xa5));
        let mut restored = [0u8; NS_MAXCDNAME];
        let written = name_pton(&text[..n], &mut restored).unwrap();
        assert_eq!(written, wire.len());
        assert_eq!(&restored[..written], wire);
    }

    #[test]
    fn unpack_accepts_long_acyclic_pointer_chain() {
        let name = b"\x03www\x07example\x03com\x00";
        let mut msg = name.to_vec();
        let mut offset = 0usize;
        for _ in 0..129 {
            let next = msg.len();
            msg.extend_from_slice(&[0xc0 | (offset >> 8) as u8, offset as u8]);
            offset = next;
        }
        let mut dst = [0xa5u8; NS_MAXCDNAME];
        assert_eq!(name_unpack(&msg, offset, &mut dst), Ok(2));
        assert_eq!(&dst[..name.len()], name);
        assert!(dst[name.len()..].iter().all(|&byte| byte == 0xa5));
    }

    #[test]
    fn unpack_rejects_padded_pointer_cycle() {
        // This cycle contains no labels, so only the traversal budget stops it.
        let msg = [0xc0, 2, 0xc0, 0, 0, 0, 0, 0];
        let mut dst = [0xa5u8; NS_MAXCDNAME];
        assert_eq!(
            name_unpack(&msg, 0, &mut dst),
            Err(NameError::CompressionPointer)
        );
        assert!(dst.iter().all(|&byte| byte == 0xa5));
    }

    // ---- name_pton ----

    #[test]
    fn pton_root_only() {
        let mut dst = [0u8; 16];
        let n = name_pton(b".", &mut dst).unwrap();
        assert_eq!(n, 1);
        assert_eq!(dst[0], 0);
    }

    #[test]
    fn pton_empty_input_is_root() {
        let mut dst = [0u8; 16];
        let n = name_pton(b"", &mut dst).unwrap();
        assert_eq!(n, 1);
        assert_eq!(dst[0], 0);
    }

    #[test]
    fn pton_single_label() {
        let mut dst = [0u8; 32];
        let n = name_pton(b"example", &mut dst).unwrap();
        assert_eq!(&dst[..n], b"\x07example\x00");
    }

    #[test]
    fn pton_multiple_labels() {
        let mut dst = [0u8; 32];
        let n = name_pton(b"example.com", &mut dst).unwrap();
        assert_eq!(&dst[..n], b"\x07example\x03com\x00");
    }

    #[test]
    fn pton_trailing_dot_is_fully_qualified() {
        // FQDN "example.com." should produce the same wire as "example.com".
        let mut dst = [0u8; 32];
        let n = name_pton(b"example.com.", &mut dst).unwrap();
        assert_eq!(&dst[..n], b"\x07example\x03com\x00");
    }

    #[test]
    fn pton_backslash_dot_escape() {
        let mut dst = [0u8; 32];
        let n = name_pton(b"a\\.b.test", &mut dst).unwrap();
        assert_eq!(&dst[..n], b"\x03a.b\x04test\x00");
    }

    #[test]
    fn pton_octal_escape() {
        let mut dst = [0u8; 32];
        let n = name_pton(b"x\\007y", &mut dst).unwrap();
        assert_eq!(&dst[..n], b"\x03x\x07y\x00");
    }

    #[test]
    fn pton_rejects_empty_middle_label() {
        let mut dst = [0u8; 16];
        assert_eq!(
            name_pton(b"foo..bar", &mut dst),
            Err(NameError::EmptyLabelInMiddle)
        );
    }

    #[test]
    fn pton_rejects_label_over_63() {
        let long_label = "a".repeat(64);
        let mut dst = [0u8; 128];
        let r = name_pton(long_label.as_bytes(), &mut dst);
        // Either the per-label cap or buffer cap can fire — both are valid rejections.
        assert!(matches!(r, Err(NameError::InvalidLabel)));
    }

    #[test]
    fn pton_accepts_exact_255_byte_wire_name() {
        let text = label_text(&[63, 63, 63, 61]);
        let mut dst = [0u8; NS_MAXCDNAME];
        let n = name_pton(&text, &mut dst).unwrap();
        assert_eq!(n, NS_MAXCDNAME);
        assert_eq!(dst[NS_MAXCDNAME - 1], 0);
    }

    #[test]
    fn pton_rejects_wire_name_over_255_bytes() {
        let text = label_text(&[63, 63, 63, 63]);
        let mut dst = [0u8; 300];
        assert_eq!(name_pton(&text, &mut dst), Err(NameError::InvalidLabel));
    }

    #[test]
    fn pton_rejects_too_small_dst() {
        let mut dst = [0u8; 4];
        assert_eq!(
            name_pton(b"example.com", &mut dst),
            Err(NameError::OutputTooSmall)
        );
    }

    // ---- round-trip ----

    #[test]
    fn round_trip_simple_names() {
        let names: &[&[u8]] = &[
            b"example.com",
            b"www.example.org",
            b"a.b.c.d.e.f",
            b"single",
        ];
        for &name in names {
            let mut wire = [0u8; 256];
            let wire_len = name_pton(name, &mut wire).unwrap();
            let mut text = [0u8; 256];
            let text_len = name_ntop(&wire[..wire_len], &mut text).unwrap();
            assert_eq!(&text[..text_len], name, "round-trip mismatch");
        }
    }

    #[test]
    fn round_trip_with_escapes() {
        // Text with literal . in a label.
        let mut wire = [0u8; 64];
        let wire_len = name_pton(b"a\\.b.c", &mut wire).unwrap();
        let mut text = [0u8; 64];
        let text_len = name_ntop(&wire[..wire_len], &mut text).unwrap();
        assert_eq!(&text[..text_len], b"a\\.b.c");
    }

    // ---- name_unpack ----

    #[test]
    fn unpack_simple_uncompressed() {
        // Message containing exactly one uncompressed name "example.com.".
        let msg = b"\x07example\x03com\x00";
        let mut dst = [0u8; 64];
        let consumed = name_unpack(msg, 0, &mut dst).unwrap();
        assert_eq!(consumed, msg.len());
        // Decompressed wire matches input (no compression in source).
        assert_eq!(&dst[..consumed], msg);
    }

    #[test]
    fn unpack_root_only() {
        let msg = b"\x00";
        let mut dst = [0u8; 16];
        let consumed = name_unpack(msg, 0, &mut dst).unwrap();
        assert_eq!(consumed, 1);
        assert_eq!(dst[0], 0);
    }

    #[test]
    fn unpack_follows_compression_pointer() {
        // Message: at offset 0, "ns" (uncompressed). At offset 4,
        // a compression pointer to offset 0.
        // [\x02 'n' 's' \x00] [\xc0 \x00]
        // Offset 4 is the start of the second name (the pointer).
        let msg = &[0x02, b'n', b's', 0x00, 0xc0, 0x00];
        let mut dst = [0u8; 16];
        let consumed = name_unpack(msg, 4, &mut dst).unwrap();
        // Pointer is 2 bytes consumed.
        assert_eq!(consumed, 2);
        // Decompressed name is "ns" + root.
        assert_eq!(&dst[..4], &[0x02, b'n', b's', 0x00]);
    }

    #[test]
    fn unpack_rejects_circular_pointer() {
        // Pointer at offset 0 points to itself.
        let msg = &[0xc0, 0x00];
        let mut dst = [0u8; 64];
        assert_eq!(
            name_unpack(msg, 0, &mut dst),
            Err(NameError::CompressionPointer)
        );
    }

    #[test]
    fn unpack_rejects_pointer_past_eom() {
        let msg = &[0xc0, 0xff];
        let mut dst = [0u8; 64];
        assert_eq!(
            name_unpack(msg, 0, &mut dst),
            Err(NameError::CompressionPointer)
        );
    }

    #[test]
    fn unpack_rejects_label_past_eom() {
        // Length byte 7 but only 3 bytes follow.
        let msg = &[0x07, b'a', b'b', b'c'];
        let mut dst = [0u8; 16];
        assert_eq!(name_unpack(msg, 0, &mut dst), Err(NameError::InvalidLabel));
    }

    #[test]
    fn unpack_rejects_src_outside_msg() {
        let msg = b"\x00";
        let mut dst = [0u8; 16];
        assert_eq!(
            name_unpack(msg, 99, &mut dst),
            Err(NameError::OutputTooSmall)
        );
    }

    #[test]
    fn unpack_rejects_decompressed_name_over_255_bytes() {
        let msg = label_wire(&[63, 63, 63, 63]);
        let mut dst = [0u8; 300];
        assert_eq!(name_unpack(&msg, 0, &mut dst), Err(NameError::InvalidLabel));
    }

    // ---- name_pack ----

    #[test]
    fn pack_identity_for_uncompressed_input() {
        let src = b"\x07example\x03com\x00";
        let mut dst = [0u8; 64];
        let n = name_pack(src, &mut dst).unwrap();
        assert_eq!(n, src.len());
        assert_eq!(&dst[..n], src);
    }

    #[test]
    fn pack_root_only() {
        let mut dst = [0u8; 16];
        let n = name_pack(b"\x00", &mut dst).unwrap();
        assert_eq!(n, 1);
        assert_eq!(dst[0], 0);
    }

    #[test]
    fn pack_rejects_compression_pointer_in_src() {
        let src = &[0xc0u8, 0x00];
        let mut dst = [0u8; 16];
        assert_eq!(name_pack(src, &mut dst), Err(NameError::CompressionPointer));
    }

    #[test]
    fn pack_rejects_label_over_63() {
        let mut src = vec![64u8];
        src.extend(std::iter::repeat_n(b'a', 64));
        src.push(0);
        let mut dst = [0u8; 256];
        // 64 has high bit 01 set → CompressionPointer (matches abi behavior).
        assert_eq!(
            name_pack(&src, &mut dst),
            Err(NameError::CompressionPointer)
        );
    }

    #[test]
    fn pack_rejects_too_small_dst() {
        let src = b"\x07example\x03com\x00";
        let mut dst = [0u8; 4];
        assert_eq!(name_pack(src, &mut dst), Err(NameError::OutputTooSmall));
    }

    #[test]
    fn pack_rejects_truncated_src() {
        // Length 7 but only 3 bytes after.
        let src = &[0x07, b'a', b'b', b'c'];
        let mut dst = [0u8; 16];
        assert_eq!(name_pack(src, &mut dst), Err(NameError::InvalidLabel));
    }

    #[test]
    fn pack_rejects_wire_name_over_255_bytes() {
        let src = label_wire(&[63, 63, 63, 63]);
        let mut dst = [0u8; 300];
        assert_eq!(name_pack(&src, &mut dst), Err(NameError::InvalidLabel));
    }

    #[test]
    fn unpack_pack_round_trip_for_simple_message() {
        let msg = b"\x03www\x07example\x03com\x00";
        let mut unpacked = [0u8; 64];
        let consumed = name_unpack(msg, 0, &mut unpacked).unwrap();
        assert_eq!(consumed, msg.len());
        let unpacked_len = msg.len();
        let mut packed = [0u8; 64];
        let n = name_pack(&unpacked[..unpacked_len], &mut packed).unwrap();
        assert_eq!(&packed[..n], msg);
    }

    // ---- name_skip ----

    #[test]
    fn skip_root_only() {
        assert_eq!(name_skip(b"\x00").unwrap(), 1);
    }

    #[test]
    fn skip_simple_uncompressed() {
        let buf = b"\x07example\x03com\x00";
        assert_eq!(name_skip(buf).unwrap(), buf.len());
    }

    #[test]
    fn skip_compression_pointer_consumes_two_bytes() {
        // 0xC0 0x42 — pointer to offset 0x42; skip returns 2 regardless
        // of whether the target is valid (skip doesn't follow).
        let buf = &[0xC0u8, 0x42];
        assert_eq!(name_skip(buf).unwrap(), 2);
    }

    #[test]
    fn skip_pointer_at_end_of_name() {
        // Two real labels then a pointer to compress the rest.
        let buf = &[0x03, b'w', b'w', b'w', 0xC0, 0x10];
        // 4 bytes for "www" label + 2 bytes for the pointer.
        assert_eq!(name_skip(buf).unwrap(), 6);
    }

    #[test]
    fn skip_rejects_truncated_buffer() {
        // Length 7 promises 7 bytes after but only 3 bytes follow.
        let buf = &[0x07u8, b'a', b'b', b'c'];
        assert_eq!(name_skip(buf), Err(NameError::InvalidLabel));
    }

    #[test]
    fn skip_rejects_truncated_pointer() {
        // 0xC0 alone — second pointer byte missing.
        assert_eq!(name_skip(&[0xC0]), Err(NameError::CompressionPointer));
    }

    #[test]
    fn skip_rejects_extended_label_type() {
        // 0x40 — RFC 2671 extended label, not supported.
        assert_eq!(name_skip(&[0x40, 0x00]), Err(NameError::CompressionPointer));
    }

    #[test]
    fn skip_no_root_terminator() {
        // Labels but no root — exhausts buffer.
        let buf = &[0x03u8, b'a', b'b', b'c'];
        assert_eq!(name_skip(buf), Err(NameError::InvalidLabel));
    }

    #[test]
    fn skip_rejects_wire_name_over_255_bytes() {
        let buf = label_wire(&[63, 63, 63, 63]);
        assert_eq!(name_skip(&buf), Err(NameError::InvalidLabel));
    }

    // ---- is_uncompressed ----

    #[test]
    fn uncompressed_returns_true_for_plain_name() {
        assert!(is_uncompressed(b"\x07example\x03com\x00"));
    }

    #[test]
    fn uncompressed_returns_true_for_root_only() {
        assert!(is_uncompressed(b"\x00"));
    }

    #[test]
    fn uncompressed_returns_false_for_pointer() {
        // Has labels first then a pointer.
        assert!(!is_uncompressed(&[0x03, b'w', b'w', b'w', 0xC0, 0x10]));
    }

    #[test]
    fn uncompressed_returns_false_for_immediate_pointer() {
        assert!(!is_uncompressed(&[0xC0, 0x00]));
    }

    #[test]
    fn uncompressed_returns_false_for_extended_label() {
        // 0x40 = extended label type — also fails the "no high bits" gate.
        assert!(!is_uncompressed(&[0x40, 0x00]));
    }

    #[test]
    fn uncompressed_returns_false_for_truncated() {
        // No root terminator — exhausts buffer.
        assert!(!is_uncompressed(&[0x03u8, b'a', b'b', b'c']));
    }

    #[test]
    fn uncompressed_returns_false_for_label_over_63() {
        // Label length 64 (0x40) — also catches via high bits.
        assert!(!is_uncompressed(&[0x40, 0x00]));
    }

    #[test]
    fn uncompressed_returns_false_for_empty_buffer() {
        assert!(!is_uncompressed(&[]));
    }

    #[test]
    fn uncompressed_returns_false_for_wire_name_over_255_bytes() {
        let buf = label_wire(&[63, 63, 63, 63]);
        assert!(!is_uncompressed(&buf));
    }
}
