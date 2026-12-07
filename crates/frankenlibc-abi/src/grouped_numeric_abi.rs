//! GNU integer entry points which opt into LC_NUMERIC thousands grouping.

use crate::locale_abi::NumericLocale;
use core::ffi::{c_char, c_int};
use frankenlibc_core::locale::grouping::grouped_integer_prefix;

type Parser<T, R> = unsafe extern "C" fn(*const T, *mut *mut T, c_int) -> R;

/// Recognize only the decimal field. The ordinary parser handles signedness,
/// saturation and errno. Return the end position in original source units.
fn grouped_field(
    base: c_int,
    read: impl Fn(usize) -> u32,
    space: impl Fn(u32) -> bool,
    separator_len: usize,
    separator_unit: impl Fn(usize) -> u32,
    rule: &[u8],
) -> Option<(Vec<u8>, usize)> {
    if separator_len == 0 || !matches!(rule.first(), Some(1..=126)) {
        return None;
    }
    let mut start = 0;
    while space(read(start)) {
        start += 1;
    }
    let sign = read(start);
    let signed = sign == u32::from(b'-') || sign == u32::from(b'+');
    start += usize::from(signed);
    if base == 0 && read(start) == u32::from(b'0') {
        return None; // Octal and hexadecimal prefixes do not use grouping.
    }
    let digit = |wc: u32| (48..=57).contains(&wc);
    let separator = |at| (0..separator_len).all(|i| read(at + i) == separator_unit(i));
    let mut end = start;
    while digit(read(end)) {
        end += 1;
    }
    if end == start || !separator(end) {
        return None;
    }
    let mut field: Vec<u8> = (start..end).map(|i| read(i) as u8).collect();
    loop {
        field.push(b',');
        end += separator_len;
        while digit(read(end)) {
            field.push(read(end) as u8);
            end += 1;
        }
        if !separator(end) {
            break;
        }
    }
    let valid = grouped_integer_prefix(&field, rule, separator_len);
    field.truncate(valid);
    let separators = field.iter().filter(|&&c| c == b',').count();
    let consumed = start + valid + separators * (separator_len - 1);
    field.retain(|&b| b != b',');
    if signed {
        field.insert(0, sign as u8);
    }
    field.push(0);
    Some((field, consumed))
}

pub(crate) unsafe fn narrow<R>(
    input: *const c_char,
    end: *mut *mut c_char,
    base: c_int,
    group: c_int,
    parse: Parser<c_char, R>,
) -> R {
    if group != 0 && !input.is_null() && matches!(base, 0 | 10) {
        let locale = NumericLocale::current();
        if !locale.separator.is_empty() {
            let bound = crate::malloc_abi::known_remaining(input as usize).unwrap_or(usize::MAX);
            // Each match stops at the first mismatched byte, including NUL.
            let read = |i| {
                if i < bound {
                    u32::from(unsafe { *input.cast::<u8>().add(i) })
                } else {
                    0
                }
            };
            if let Some((digits, consumed)) = grouped_field(
                base,
                read,
                |wc| locale.byte_is_space(wc as u8),
                locale.separator.len(),
                |i| u32::from(locale.separator[i]),
                locale.grouping,
            ) {
                let value = unsafe { parse(digits.as_ptr().cast(), core::ptr::null_mut(), 10) };
                if !end.is_null() {
                    unsafe { *end = input.add(consumed).cast_mut() };
                }
                return value;
            }
        }
    }
    unsafe { parse(input, end, base) }
}

pub(crate) unsafe fn wide<R>(
    input: *const libc::wchar_t,
    end: *mut *mut libc::wchar_t,
    base: c_int,
    group: c_int,
    parse: Parser<libc::wchar_t, R>,
) -> R {
    if group != 0 && !input.is_null() && matches!(base, 0 | 10) {
        let locale = NumericLocale::current();
        if locale.wide_separator != 0 {
            let bound = crate::malloc_abi::known_remaining(input as usize)
                .map_or(usize::MAX, |n| n / size_of::<libc::wchar_t>());
            let read = |i| {
                if i < bound {
                    unsafe { *input.add(i) as u32 }
                } else {
                    0
                }
            };
            if let Some((digits, consumed)) = grouped_field(
                base,
                read,
                |wc| locale.wide_is_space(wc),
                1,
                |_| locale.wide_separator,
                locale.grouping,
            ) {
                let wide: Vec<_> = digits.into_iter().map(|b| b as libc::wchar_t).collect();
                let value = unsafe { parse(wide.as_ptr(), core::ptr::null_mut(), 10) };
                if !end.is_null() {
                    unsafe { *end = input.add(consumed).cast_mut() };
                }
                return value;
            }
        }
    }
    unsafe { parse(input, end, base) }
}
