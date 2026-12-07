//! Validation of the integer part of a locale-grouped decimal number.

/// GNU narrow integer conversion consumes complete multibyte thousands
/// separators after the first digit, including adjacent or trailing ones.
/// A wide separator occupies one source unit and follows the width rules.
pub fn grouped_integer_prefix(field: &[u8], rule: &[u8], separator_units: usize) -> usize {
    if separator_units > 1
        && field.first().is_some_and(u8::is_ascii_digit)
        && matches!(rule.first(), Some(1..=126))
    {
        field.len()
    } else {
        grouped_prefix(field, rule)
    }
}

/// Return the length of the longest correctly grouped prefix. The caller has
/// already recognized the locale separator and represented it as a comma.
/// A missing final rule byte (the locale string's NUL) repeats the last width.
pub fn grouped_prefix(field: &[u8], rule: &[u8]) -> usize {
    let mut parts = field.split(|&b| b == b',');
    let first = parts.next().map_or(0, <[u8]>::len);
    let count = rule
        .iter()
        .position(|&w| w == 0 || w >= 127)
        .unwrap_or(rule.len());
    let widths = &rule[..count];
    if first == 0 || widths.is_empty() || first == field.len() {
        return first;
    }

    let repeat = rule.get(count).copied().unwrap_or(0) == 0;
    let last_width = usize::from(widths[count - 1]);
    let mut previous = std::collections::VecDeque::new();
    let mut best = first;
    let mut start = first + 1;
    for (index, part) in parts.enumerate() {
        let separators = index + 1;
        if previous.len() == count {
            // This interior group now occupies the repeating part of the
            // pattern. An incorrect width here also invalidates every suffix.
            if !repeat || previous.pop_front() != Some(last_width) {
                break;
            }
        }
        let leading_fits = match widths.get(separators) {
            Some(&w) => first <= usize::from(w),
            None => !repeat || first <= last_width,
        };
        if leading_fits
            && part.len() >= usize::from(widths[0])
            && previous
                .iter()
                .rev()
                .zip(&widths[1..])
                .all(|(&n, &w)| n == usize::from(w))
        {
            best = start + usize::from(widths[0]);
        }
        start += part.len() + 1;
        previous.push_back(part.len());
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn narrow_multibyte_integer_separators_keep_the_original_field() {
        for (field, single, multibyte) in [
            (&b"1,2"[..], 1, 3),
            (b"1,,2", 1, 4),
            (b"1,", 1, 2),
            (b"1,2345", 5, 6),
            (b",123", 0, 0),
        ] {
            assert_eq!(grouped_integer_prefix(field, &[3], 1), single);
            assert_eq!(grouped_integer_prefix(field, &[3], 3), multibyte);
        }
    }

    #[test]
    fn longest_grouped_prefix() {
        for (text, rule, len) in [
            ("1,234,5678", &[3][..], 9),
            ("1,234,56", &[3], 5),
            ("12,34,567", &[3], 2),
            ("12,34,567", &[3, 2], 9),
            ("1234,567", &[3, 127], 8),
            ("1234,567,890", &[3, 127], 8),
            ("1,,234", &[3], 1),
        ] {
            assert_eq!(grouped_prefix(text.as_bytes(), rule), len, "{text}");
        }
    }
}
