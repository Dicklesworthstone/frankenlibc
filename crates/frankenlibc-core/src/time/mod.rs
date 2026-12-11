//! Time and date functions.
//!
//! Implements `<time.h>` pure-logic helpers. Actual syscall invocations
//! (`clock_gettime`, etc.) live in the ABI crate; this module provides
//! validators and the `epoch_to_broken_down` converter.

pub mod tz;

/// Represents a timespec value (seconds + nanoseconds).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Timespec {
    /// Seconds.
    pub tv_sec: i64,
    /// Nanoseconds (0 to 999_999_999).
    pub tv_nsec: i64,
}

/// Clock identifiers for `clock_gettime`.
pub const CLOCK_REALTIME: i32 = 0;
pub const CLOCK_MONOTONIC: i32 = 1;
pub const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;

/// POSIX `CLOCKS_PER_SEC` — microseconds per clock tick.
pub const CLOCKS_PER_SEC: i64 = 1_000_000;

/// Returns `true` if `clock_id` is a known valid clock.
#[inline]
pub fn valid_clock_id(clock_id: i32) -> bool {
    matches!(
        clock_id,
        CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_PROCESS_CPUTIME_ID
    )
}

/// Broken-down time representation (like `struct tm`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrokenDownTime {
    /// Seconds (0-60, 60 for leap second).
    pub tm_sec: i32,
    /// Minutes (0-59).
    pub tm_min: i32,
    /// Hours (0-23).
    pub tm_hour: i32,
    /// Day of month (1-31).
    pub tm_mday: i32,
    /// Month (0-11).
    pub tm_mon: i32,
    /// Years since 1900.
    pub tm_year: i32,
    /// Day of week (0-6, Sunday = 0).
    pub tm_wday: i32,
    /// Day of year (0-365).
    pub tm_yday: i32,
    /// Daylight saving time flag.
    pub tm_isdst: i32,
    /// Seconds east of UTC (glibc `tm_gmtoff`). Used by `strftime` `%z`; fl's
    /// own gmtime/localtime always produce 0 (UTC), but a caller (or `strptime
    /// %z`) may set it and `%z` must honour it, exactly like glibc.
    pub tm_gmtoff: i64,
    /// Timezone-name bytes (glibc `tm_zone`), NUL-padded; `zone[0] == 0` means
    /// "unset". Used by `strftime` `%Z`, which echoes it when present and falls
    /// back to "UTC" (fl's only timezone) otherwise — matching glibc, whose `%Z`
    /// reads tm_zone or the process zone. Only the ABI `strftime` populates it
    /// (from the caller's `tm_zone`); fl's own gmtime/localtime set it on the
    /// `struct tm` instead. A name longer than 15 bytes is truncated.
    pub zone: [u8; 16],
    /// The seconds since the epoch `%s` prints, when the caller knows them.
    /// glibc's `%s` is `mktime` of the fields in the LOCAL zone, which this
    /// pure formatter cannot compute; the ABI fills it. `None` falls back to
    /// reading the fields as UTC.
    pub epoch_s: Option<i64>,
}

/// Returns `true` if `year` is a leap year (Gregorian).
#[inline]
fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Days in each month for a non-leap year. Retained as a public constant
/// for callers in the abi crate that mirror glibc's per-month tables.
#[allow(dead_code)]
const DAYS_IN_MONTH: [i32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/// Days from the proleptic Gregorian Unix epoch (1970-01-01) to (year, month, day),
/// where month is 1..=12 and day is 1-based.
///
/// Closed-form O(1) algorithm by Howard Hinnant
/// (<https://howardhinnant.github.io/date_algorithms.html>), which sidesteps
/// the year-walking loop that would spin for billions of iterations on
/// extreme `tm_year` inputs (DoS vector when an attacker controls the
/// broken-down time fed to `mktime`/`timegm`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    // era is the index of the 400-year cycle the year falls in. Use
    // Euclidean division so negative years bin to the correct era.
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // in [0, 399]
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // in [0, 146096]
    era * 146097 + doe - 719468
}

/// Inverse of [`days_from_civil`]: given days since 1970-01-01, return
/// `(year, month_1based, day)`. Closed-form O(1).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097; // in [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // in [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // in [0, 365]
    let mp = (5 * doy + 2) / 153; // in [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // in [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // in [1, 12]
    let year = y + (m <= 2) as i64;
    (year, m, d)
}

/// Convert seconds since Unix epoch to broken-down UTC time.
///
/// Handles negative epochs (pre-1970). UTC only — no timezone/DST.
/// Maximum epoch second whose corresponding year still fits a `tm_year`
/// field (which is a `c_int` = i32). Beyond this, a glibc-faithful
/// implementation must return NULL from gmtime/localtime/etc. — and
/// crucially, `epoch_to_broken_down` itself would otherwise spin in a
/// year-walking loop for billions of iterations.
///
/// Computed as: max safe year = i32::MAX + 1900 ≈ 2.147e9, days from
/// epoch ≈ 2.147e9 * 365.2425, seconds ≈ days * 86400 ≈ 6.78e16.
/// We pick a slightly conservative ±6.78e16 as the cutoff.
pub const EPOCH_RANGE_LIMIT: i64 = 67_768_036_191_676_800;

/// Like [`epoch_to_broken_down`] but returns `None` if `epoch_secs` would
/// overflow `tm_year` (matching glibc's NULL-return contract on
/// `gmtime`/`localtime` for extreme inputs).
pub fn epoch_to_broken_down_checked(epoch_secs: i64) -> Option<BrokenDownTime> {
    // glibc returns NULL exactly when the resulting year does not fit `tm_year`
    // (a `c_int`). `civil_from_days` is O(1), so we compute the year directly and
    // check that boundary PRECISELY rather than using the conservative
    // ±EPOCH_RANGE_LIMIT cutoff, which rejected years (e.g. tm_year ≈ -2147483510)
    // that glibc still represents. (Found by gmtime_r_wide_range_differential_fuzz.)
    let days = epoch_secs.div_euclid(86400);
    // Single civil computation shared with the assembly below (was: one here for
    // the overflow test + a second inside `epoch_to_broken_down`).
    let (year, month_1based, day) = civil_from_days(days);
    let tm_year = year - 1900;
    if tm_year < i32::MIN as i64 || tm_year > i32::MAX as i64 {
        return None;
    }
    let rem = epoch_secs - days * 86400;
    Some(build_broken_down(rem, days, year, month_1based, day))
}

pub fn epoch_to_broken_down(epoch_secs: i64) -> BrokenDownTime {
    // Seconds within the day. Use Euclidean division so negative epochs
    // (pre-1970) round toward -∞ correctly.
    let days = epoch_secs.div_euclid(86400);
    // `rem` == `epoch_secs.rem_euclid(86400)`: derive it from `days` with one
    // multiply+subtract instead of a second euclidean division.
    let rem = epoch_secs - days * 86400;
    // O(1) civil-from-days for year / month / day.
    let (year, month_1based, day) = civil_from_days(days);
    build_broken_down(rem, days, year, month_1based, day)
}

/// Assemble a [`BrokenDownTime`] from an already-computed day count, intra-day
/// remainder, and civil (year, month, day). Shared by [`epoch_to_broken_down`]
/// and [`epoch_to_broken_down_checked`] so `gmtime_r` runs `civil_from_days`
/// exactly once (the checked path used to compute it twice — once for the
/// tm_year overflow test, once inside `epoch_to_broken_down`).
#[inline]
fn build_broken_down(
    rem: i64,
    days: i64,
    year: i64,
    month_1based: i64,
    day: i64,
) -> BrokenDownTime {
    let tm_sec = (rem % 60) as i32;
    let tm_min = ((rem / 60) % 60) as i32;
    let tm_hour = (rem / 3600) as i32;

    // Day of week: Jan 1 1970 was Thursday (4). Euclidean mod 7.
    let tm_wday = ((days + 4).rem_euclid(7)) as i32;

    let mon = (month_1based - 1) as i32;
    // tm_yday = days from Jan 1 of `year` to today. Byte-identical to
    // `days - days_from_civil(year, 1, 1)` but via a cumulative-days table + a
    // proleptic-Gregorian leap test, avoiding a second full civil computation.
    // (`year % k == 0` divisibility tests are sign-agnostic, so this is correct
    // for negative/pre-epoch years too.)
    const CUM_DAYS: [i32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let is_leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let tm_yday = CUM_DAYS[mon as usize] + (day as i32 - 1) + (month_1based > 2 && is_leap) as i32;

    BrokenDownTime {
        tm_sec,
        tm_min,
        tm_hour,
        tm_mday: day as i32,
        tm_mon: mon,
        tm_year: (year - 1900) as i32,
        tm_wday,
        tm_yday,
        tm_isdst: 0,
        tm_gmtoff: 0, // gmtime/localtime are UTC in fl
        zone: [0; 16],
        epoch_s: None,
    }
}

/// Convert broken-down UTC time back to seconds since Unix epoch.
///
/// This is the inverse of `epoch_to_broken_down`. Fields are normalized
/// (e.g. tm_mon=13 rolls into the next year). Only UTC — no timezone.
pub fn broken_down_to_epoch(bd: &BrokenDownTime) -> i64 {
    // Normalize month into [0,11] range, adjusting year.
    let mut year = bd.tm_year as i64 + 1900;
    let mut mon = bd.tm_mon as i64;
    if !(0..=11).contains(&mon) {
        year += mon.div_euclid(12);
        mon = mon.rem_euclid(12);
    }

    // O(1) civil → days closed-form. days_from_civil takes month in 1..=12
    // and day in 1..=31; mon is 0..=11 so we add 1.
    let days = days_from_civil(year, mon + 1, bd.tm_mday as i64);

    days * 86400 + bd.tm_hour as i64 * 3600 + bd.tm_min as i64 * 60 + bd.tm_sec as i64
}

/// Day-of-week abbreviations.
const WDAY_NAMES: [&[u8; 3]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];

/// Month abbreviations.
const MON_NAMES: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// Format broken-down time as asctime string: "Day Mon DD HH:MM:SS YYYY\n\0".
///
/// This is the capped form used by the reentrant `asctime_r`/`ctime_r`: glibc
/// bounds those to the 26-byte contract buffer and returns NULL (EOVERFLOW)
/// rather than truncate when the result would not fit (e.g. a year outside
/// [-999, 9999]). The non-reentrant `asctime`/`ctime` use [`format_asctime_full`]
/// instead, which has no 26-byte ceiling (glibc's static buffer is wider).
///
/// Writes at most `buf.len()` bytes into `buf` (including NUL terminator).
/// Returns the number of bytes written (excluding NUL), or 0 on error.
pub fn format_asctime(bd: &BrokenDownTime, buf: &mut [u8]) -> usize {
    format_asctime_inner(bd, buf, true)
}

/// Like [`format_asctime`] but without the 26-byte ceiling — bounded only by
/// `buf.len()`. Used by the non-reentrant `asctime`/`ctime`, which glibc lets
/// succeed for years that overflow the 26-byte reentrant buffer (e.g. 10000+).
pub fn format_asctime_full(bd: &BrokenDownTime, buf: &mut [u8]) -> usize {
    format_asctime_inner(bd, buf, false)
}

fn format_asctime_inner(bd: &BrokenDownTime, buf: &mut [u8], cap_26: bool) -> usize {
    // Need at least 26 bytes (24 chars + newline + NUL)
    if buf.len() < 26 {
        return 0;
    }

    // glibc prints "???" for an out-of-range weekday/month rather than wrapping
    // the index. (The old rem_euclid always landed in-bounds, so the "???"
    // fallback below never fired.)
    let wday_name = match bd.tm_wday {
        0..=6 => std::str::from_utf8(WDAY_NAMES[bd.tm_wday as usize]).unwrap_or("???"),
        _ => "???",
    };
    let mon_name = match bd.tm_mon {
        0..=11 => std::str::from_utf8(MON_NAMES[bd.tm_mon as usize]).unwrap_or("???"),
        _ => "???",
    };
    // glibc computes the printed year as `tm_year + 1900` in an `int` and returns
    // NULL (EOVERFLOW) when that addition overflows — independent of buffer size.
    // tm_year is the C `int` field, so mirror the i32 overflow exactly.
    let year = match bd.tm_year.checked_add(1900) {
        Some(y) => y as i64,
        None => return 0,
    };

    // POSIX/glibc format: `"%.3s %.3s%3d %.2d:%.2d:%.2d %d\n"`. Note the
    // day field is `%3d` (no preceding literal space), so a 3-digit day
    // packs flush against the month name ("Jan100"). Year has no width
    // specifier — single-digit years print as "1", not "   1".
    // Format into a fixed stack buffer with the SAME format args (so the output
    // is byte-identical to the old `format!` path) but without the per-call heap
    // String allocation — asctime/ctime were ~2.8x slower than glibc purely from
    // that malloc plus the formatting machinery's allocation.
    struct StackFmt {
        buf: [u8; 64],
        pos: usize,
    }
    impl core::fmt::Write for StackFmt {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let b = s.as_bytes();
            let end = self.pos.checked_add(b.len()).ok_or(core::fmt::Error)?;
            if end > self.buf.len() {
                return Err(core::fmt::Error);
            }
            self.buf[self.pos..end].copy_from_slice(b);
            self.pos = end;
            Ok(())
        }
    }
    let mut sf = StackFmt {
        buf: [0u8; 64],
        pos: 0,
    };
    // NOTE(bd-2g7oyh): byte-level fast path for the in-range common case — i.e. all output of
    // gmtime/localtime (mday 1-31, h/m/s 0-59, year 0-9999, valid wday/mon). This
    // avoids the `core::fmt::write` machinery (asctime was ~157 ns vs glibc ~225;
    // the byte writer is ~3x faster, bd-2g7oyh). It is byte-identical to the
    // format_args path below FOR THESE values: `{:>3}` of 1..=99 is space-pad to 3,
    // `{:02}` of 0..=99 is 2-digit zero-pad, `{}` of 0..=9999 has no pad/sign. Any
    // out-of-range field (negative, >9999, "???") falls through to format_args,
    // which keeps its exact (signed/padded) semantics.
    let fast = (1..=99).contains(&bd.tm_mday)
        && (0..=99).contains(&bd.tm_hour)
        && (0..=99).contains(&bd.tm_min)
        && (0..=99).contains(&bd.tm_sec)
        && (0..=9999).contains(&year)
        && (0..=6).contains(&bd.tm_wday)
        && (0..=11).contains(&bd.tm_mon);
    if fast {
        let b = &mut sf.buf;
        b[0..3].copy_from_slice(WDAY_NAMES[bd.tm_wday as usize]);
        b[3] = b' ';
        b[4..7].copy_from_slice(MON_NAMES[bd.tm_mon as usize]);
        let mut p = 7usize;
        // `{:>3}` mday (1..=99): space-padded to width 3.
        let md = bd.tm_mday as u8;
        if md < 10 {
            b[p] = b' ';
            b[p + 1] = b' ';
            b[p + 2] = b'0' + md;
        } else {
            b[p] = b' ';
            b[p + 1] = b'0' + md / 10;
            b[p + 2] = b'0' + md % 10;
        }
        p += 3;
        b[p] = b' ';
        // `{:02}` HH:MM:SS.
        let h = bd.tm_hour as u8;
        let mi = bd.tm_min as u8;
        let s = bd.tm_sec as u8;
        b[p + 1] = b'0' + h / 10;
        b[p + 2] = b'0' + h % 10;
        b[p + 3] = b':';
        b[p + 4] = b'0' + mi / 10;
        b[p + 5] = b'0' + mi % 10;
        b[p + 6] = b':';
        b[p + 7] = b'0' + s / 10;
        b[p + 8] = b'0' + s % 10;
        b[p + 9] = b' ';
        p += 10;
        // `{}` year (0..=9999): no leading zeros, no sign.
        let y = year as u16;
        if y >= 1000 {
            b[p] = b'0' + (y / 1000) as u8;
            b[p + 1] = b'0' + (y / 100 % 10) as u8;
            b[p + 2] = b'0' + (y / 10 % 10) as u8;
            b[p + 3] = b'0' + (y % 10) as u8;
            p += 4;
        } else if y >= 100 {
            b[p] = b'0' + (y / 100) as u8;
            b[p + 1] = b'0' + (y / 10 % 10) as u8;
            b[p + 2] = b'0' + (y % 10) as u8;
            p += 3;
        } else if y >= 10 {
            b[p] = b'0' + (y / 10) as u8;
            b[p + 1] = b'0' + (y % 10) as u8;
            p += 2;
        } else {
            b[p] = b'0' + y as u8;
            p += 1;
        }
        b[p] = b'\n';
        p += 1;
        sf.pos = p;
    } else if core::fmt::write(
        &mut sf,
        format_args!(
            "{} {}{:>3} {:02}:{:02}:{:02} {}\n",
            wday_name, mon_name, bd.tm_mday, bd.tm_hour, bd.tm_min, bd.tm_sec, year,
        ),
    )
    .is_err()
    {
        // A year too wide for the 64-byte scratch (impossible for any real epoch)
        // errors out; treat that exactly like the old > 26-byte overflow path below.
        return 0;
    }
    let bytes = &sf.buf[..sf.pos];
    // Reentrant path: glibc bounds the output to the 26-byte contract buffer and
    // returns NULL (EOVERFLOW) rather than TRUNCATE when it would not fit — e.g.
    // a year outside [-999, 9999] (a 5+ char "%d") makes the string 26 bytes (27
    // with NUL). Found by asctime_r_differential_fuzz. The non-reentrant path
    // (cap_26 == false) is bounded only by the caller buffer.
    let limit = if cap_26 { 26 } else { buf.len() };
    if bytes.len() + 1 > limit {
        return 0;
    }
    let copy_len = bytes.len().min(buf.len() - 1);
    buf[..copy_len].copy_from_slice(&bytes[..copy_len]);
    buf[copy_len] = 0;
    copy_len
}

/// POSIX `difftime` — difference in seconds between two `time_t` values.
///
/// Convert to `f64` before subtracting so that full-range i64 inputs
/// (e.g. `i64::MAX - i64::MIN`) do not overflow the integer type. f64
/// has enough dynamic range to represent the difference (with some
/// loss of precision for epochs outside ±2^53) — glibc's difftime
/// behaves the same way (bd-5koo6).
#[inline]
pub fn difftime(time1: i64, time0: i64) -> f64 {
    (time1 as f64) - (time0 as f64)
}

/// Full day-of-week names.
const WDAY_FULL_NAMES: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

/// Full month names.
const MON_FULL_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// ISO 8601 week number and year calculation.
///
/// Returns (iso_year, iso_week) where iso_week is 1-53.
///
/// Uses i64 arithmetic throughout because POSIX leaves the BrokenDownTime
/// field ranges undefined (e.g. tm_yday is signed int) and out-of-range
/// inputs from a callers like fuzz harnesses must not overflow i32
/// (bd-7rxtm).
fn iso_week(bd: &BrokenDownTime) -> (i64, i32) {
    let year = bd.tm_year as i64 + 1900;
    let yday = bd.tm_yday as i64;
    // ISO weekday: Monday=1 .. Sunday=7
    let wday_iso = if bd.tm_wday == 0 {
        7i64
    } else {
        bd.tm_wday as i64
    };
    // Day of year of the Thursday in the same ISO week
    let thu_yday = yday - wday_iso + 4;
    // ISO year that Thursday belongs to
    let mut iso_y = year;
    if thu_yday < 0 {
        // Thursday is in previous year
        iso_y -= 1;
        let prev_days: i64 = if is_leap_year(iso_y) { 366 } else { 365 };
        let week = ((thu_yday + prev_days) / 7 + 1) as i32;
        return (iso_y, week);
    }
    let year_days: i64 = if is_leap_year(year) { 366 } else { 365 };
    if thu_yday >= year_days {
        // Thursday is in next year
        iso_y += 1;
        return (iso_y, 1);
    }
    let week = (thu_yday / 7 + 1) as i32;
    (iso_y, week)
}

/// Format broken-down time according to a format string (like POSIX `strftime`).
///
/// Writes formatted output into `buf`. Returns the number of bytes written
/// (excluding the NUL terminator), or 0 if the buffer is too small.
///
/// Supports these conversion specifiers:
/// `%a` abbreviated weekday, `%A` full weekday, `%b`/`%h` abbreviated month,
/// `%B` full month, `%c` preferred date/time, `%C` century, `%d` zero-padded day,
/// `%D` equivalent to `%m/%d/%y`, `%e` space-padded day, `%F` ISO date `%Y-%m-%d`,
/// `%G` ISO year, `%g` ISO year (2-digit), `%H` hour (24h), `%I` hour (12h),
/// `%j` day of year, `%k` space-padded hour (24h), `%l` space-padded hour (12h),
/// `%m` month (01-12), `%M` minute, `%n` newline, `%p` AM/PM, `%P` am/pm,
/// `%r` 12-hour time, `%R` `%H:%M`, `%s` epoch seconds, `%S` second,
/// `%t` tab, `%T` `%H:%M:%S`, `%u` ISO weekday (1-7), `%V` ISO week (01-53),
/// `%w` weekday (0-6), `%W` Monday-based week, `%x` preferred date,
/// `%X` preferred time, `%y` year (2-digit), `%Y` full year, `%z` timezone offset,
/// `%Z` timezone name, `%%` literal percent.
pub fn format_strftime(fmt: &[u8], bd: &BrokenDownTime, buf: &mut [u8]) -> usize {
    // Pure-literal format (no `%` directive): a direct copy, skipping the four
    // specifier fast-path probes AND the per-char general loop below — which
    // together cost ~14-18x glibc on a literal-only format (e.g. "ABCDEFGH"),
    // where glibc is essentially a memcpy. Byte-identical to running the general
    // loop on a `%`-free format: same bytes, same `buf[len] = 0` NUL, same
    // truncate-to-0 when the result plus terminator does not fit (`len >= buf.len()`).
    if !fmt.contains(&b'%') {
        if fmt.len() >= buf.len() {
            return 0;
        }
        buf[..fmt.len()].copy_from_slice(fmt);
        buf[fmt.len()] = 0;
        return fmt.len();
    }
    // Alias normalization before leaf dispatch. Every exact leaf below matches on
    // literal byte equality of the WHOLE format (`fmt != b"%H:%M:%S"` and friends),
    // so the C-standard aliases were invisible to all of them and fell through to
    // the general loop — which then re-expanded them via `push_composite!` and
    // re-walked the result. Measured: `%T` was 3.46x SLOWER than glibc while
    // `%H:%M:%S`, which produces byte-identical output, was 1.69x FASTER; `%F` was
    // 3.44x slower against `%Y-%m-%d`'s 2.22x faster. Rewriting the alias to its
    // expansion is a definitional identity — ISO C 7.27.3.5 defines `%T` as
    // "equivalent to %H:%M:%S", `%F` as `%Y-%m-%d`, `%R` as `%H:%M` — not a
    // semantic change, so the existing differential gates over the expansions
    // already cover it. Out-of-range fields still make the leaf return None and
    // fall through to the general loop, exactly as the expansion would.
    let fmt = strftime_alias_expansion(fmt).unwrap_or(fmt);

    if let Some(n) = format_strftime_hms(fmt, bd, buf) {
        return n;
    }
    if let Some(n) = format_strftime_hm(fmt, bd, buf) {
        return n;
    }
    if let Some(n) = format_strftime_numeric_19(fmt, bd, buf) {
        return n;
    }
    if let Some(n) = format_strftime_compact_14(fmt, bd, buf) {
        return n;
    }
    if let Some(n) = format_strftime_rfc3164(
        fmt, bd.tm_mon, bd.tm_mday, bd.tm_hour, bd.tm_min, bd.tm_sec, buf,
    ) {
        return n;
    }
    if let Some(n) = format_strftime_http_date(
        fmt, bd.tm_wday, bd.tm_mday, bd.tm_mon, bd.tm_year, bd.tm_hour, bd.tm_min, bd.tm_sec, buf,
    ) {
        return n;
    }
    if fmt == b"%c"
        && let Some(n) = format_strftime_c_locale_datetime(
            bd.tm_wday, bd.tm_mon, bd.tm_mday, bd.tm_year, bd.tm_hour, bd.tm_min, bd.tm_sec, buf,
        )
    {
        return n;
    }
    if let Some(n) = format_strftime_ymdhm(fmt, bd, buf) {
        return n;
    }
    if let Some(n) = format_strftime_ymd(fmt, bd, buf) {
        return n;
    }
    if let Some(n) = format_strftime_mdy(fmt, bd, buf) {
        return n;
    }
    if let Some(n) = format_strftime_dmy(fmt, bd, buf) {
        return n;
    }
    if let Some(n) = format_strftime_simple_numeric(fmt, bd, buf) {
        return n;
    }
    if fmt == b"%j"
        && let Some(n) = format_strftime_day_of_year(bd.tm_yday, buf)
    {
        return n;
    }
    if fmt == b"%b" {
        return format_strftime_abbrev_month(bd.tm_mon, buf);
    }
    if fmt == b"%B" {
        return format_strftime_full_month(bd.tm_mon, buf);
    }
    if fmt == b"%A" {
        return format_strftime_full_weekday(bd.tm_wday, buf);
    }

    format_strftime_general(fmt, bd, buf, None)
}

/// LC_TIME data `strftime` consults: names, AM/PM strings and the formats
/// behind `%c`, `%x`, `%X` and `%r`.
#[derive(Clone, Copy, Debug)]
pub struct TimeLocale<'a> {
    pub abday: [&'a [u8]; 7],
    pub day: [&'a [u8]; 7],
    pub abmon: [&'a [u8]; 12],
    pub mon: [&'a [u8]; 12],
    /// Standalone month names used by the O modifier.
    pub altmon: [&'a [u8]; 12],
    pub abaltmon: [&'a [u8]; 12],
    /// LC_TIME represents each whole number from 0 through 99 by one string.
    pub alt_digits: [&'a [u8]; 100],
    pub am_pm: [&'a [u8]; 2],
    pub d_t_fmt: &'a [u8],
    pub d_fmt: &'a [u8],
    pub t_fmt: &'a [u8],
    pub t_fmt_ampm: &'a [u8],
}

/// `strftime` under a named locale's LC_TIME data.
pub fn format_strftime_locale(
    fmt: &[u8],
    bd: &BrokenDownTime,
    buf: &mut [u8],
    loc: &TimeLocale<'_>,
) -> usize {
    format_strftime_general(fmt, bd, buf, Some(loc))
}

/// Expand a composite's sub-format: through the C fast paths when there is
/// no locale, else through the locale-aware general loop.
fn format_strftime_sub(
    sub: &[u8],
    bd: &BrokenDownTime,
    buf: &mut [u8],
    loc: Option<&TimeLocale<'_>>,
) -> usize {
    match loc {
        None => format_strftime(sub, bd, buf),
        Some(_) => format_strftime_general(sub, bd, buf, loc),
    }
}

/// The general directive loop, shared by the C and locale formatters.
fn format_strftime_general(
    fmt: &[u8],
    bd: &BrokenDownTime,
    buf: &mut [u8],
    loc: Option<&TimeLocale<'_>>,
) -> usize {
    if !fmt.contains(&b'%') {
        if fmt.len() >= buf.len() {
            return 0;
        }
        buf[..fmt.len()].copy_from_slice(fmt);
        buf[fmt.len()] = 0;
        return fmt.len();
    }
    let mut pos = 0usize;
    let mut i = 0usize;

    macro_rules! push {
        ($b:expr) => {
            if pos >= buf.len().saturating_sub(1) {
                return 0;
            }
            buf[pos] = $b;
            pos += 1;
        };
    }

    macro_rules! push_str {
        ($s:expr) => {
            for &b in $s {
                push!(b);
            }
        };
    }

    // Padding style for numeric conversions
    #[derive(Clone, Copy)]
    enum Pad {
        Zero,
        Space,
        None,
    }

    // GNU case-transform flags: `^` upper-cases, `#` toggles to the opposite of
    // the field's conventional case (names -> upper, AM/PM & zone -> lower).
    #[derive(Clone, Copy, PartialEq)]
    enum CaseFlag {
        None,
        Upper,
        Swap,
    }

    // glibc accepts the `E`/`O` locale modifier only on a per-specifier subset
    // (probed from host glibc); elsewhere the whole directive renders literally.
    // The set includes the format-control specifiers `%`, `n`, `t` — glibc
    // renders `%E%`/`%O%` as a literal `%`, like `%En`/`%Et` give newline/tab.
    const E_MODIFIABLE: &[u8] = b"%cCnpPrRstTuxXyYzZ";
    const O_MODIFIABLE: &[u8] = b"%bBCdegGhHIjklmMnpPrRsStTuUVwWyzZ";

    // Helper: write decimal with specified padding style and width
    macro_rules! push_dec_pad {
        ($val:expr, $width:expr, $pad:expr) => {{
            let mut tmp = [0u8; 20];
            let v = $val as i64;
            let negative = v < 0;
            let mut uv = if negative { (-v) as u64 } else { v as u64 };
            let mut len = 0usize;
            if uv == 0 {
                tmp[0] = b'0';
                len = 1;
            } else {
                while uv > 0 {
                    tmp[len] = b'0' + (uv % 10) as u8;
                    uv /= 10;
                    len += 1;
                }
            }
            let w: usize = $width;
            let total_len = if negative { len + 1 } else { len };
            match $pad {
                Pad::Zero => {
                    if negative {
                        push!(b'-');
                    }
                    if len < w {
                        for _ in 0..(w - len) {
                            push!(b'0');
                        }
                    }
                }
                Pad::Space => {
                    if total_len < w {
                        for _ in 0..(w - total_len) {
                            push!(b' ');
                        }
                    }
                    if negative {
                        push!(b'-');
                    }
                }
                Pad::None => {
                    if negative {
                        push!(b'-');
                    }
                }
            }
            for j in (0..len).rev() {
                push!(tmp[j]);
            }
        }};
    }

    while i < fmt.len() {
        if fmt[i] != b'%' {
            push!(fmt[i]);
            i += 1;
            continue;
        }
        i += 1; // skip '%'
        if i >= fmt.len() {
            // Trailing '%' with no conversion specifier - output literal '%'
            // to match glibc behavior.
            push!(b'%');
            break;
        }

        // Parse optional modifier flags: '-' (no padding), '_' (space), '0' (zero)
        // Track start position so we can output the literal if incomplete.
        let spec_start = i - 1; // points to the '%'
        let mut pad_override: Option<Pad> = None;
        let mut case_flag = CaseFlag::None;
        loop {
            if i >= fmt.len() {
                break;
            }
            match fmt[i] {
                b'-' => {
                    pad_override = Some(Pad::None);
                    i += 1;
                }
                b'_' => {
                    pad_override = Some(Pad::Space);
                    i += 1;
                }
                b'0' => {
                    pad_override = Some(Pad::Zero);
                    i += 1;
                }
                b'^' => {
                    case_flag = CaseFlag::Upper;
                    i += 1;
                }
                b'#' => {
                    case_flag = CaseFlag::Swap;
                    i += 1;
                }
                _ => break,
            }
        }
        if i >= fmt.len() {
            // Incomplete specifier after flags - output literal (e.g. "%-" → "%-")
            for &b in &fmt[spec_start..] {
                push!(b);
            }
            break;
        }

        // Parse optional explicit width (e.g., %6Y for 6-character zero-padded year)
        let mut width_override: Option<usize> = None;
        while i < fmt.len() && fmt[i].is_ascii_digit() {
            let digit = (fmt[i] - b'0') as usize;
            // Saturate: "%99999999999999999999Y" must not overflow (it wrapped
            // to an arbitrary width in release); an oversized width simply
            // exceeds the caller's buffer and strftime returns 0.
            width_override = Some(
                width_override
                    .unwrap_or(0)
                    .saturating_mul(10)
                    .saturating_add(digit),
            );
            i += 1;
        }
        if i >= fmt.len() {
            // Incomplete specifier after width - output literal (e.g. "%-5" → "%-5")
            for &b in &fmt[spec_start..] {
                push!(b);
            }
            break;
        }

        // Optional `E`/`O` locale modifier. In the C locale it is a no-op on the
        // specifiers glibc accepts it on; for the rest glibc renders the entire
        // directive (flags/width/modifier/spec) literally, so mirror that.
        let alternate = fmt.get(i) == Some(&b'O');
        if i < fmt.len() && (fmt[i] == b'E' || fmt[i] == b'O') {
            let modifier = fmt[i];
            i += 1;
            if i >= fmt.len() {
                for &b in &fmt[spec_start..] {
                    push!(b);
                }
                break;
            }
            let table = if modifier == b'E' {
                E_MODIFIABLE
            } else {
                O_MODIFIABLE
            };
            if !table.contains(&fmt[i]) {
                // Rejected combination: emit the literal `%…<mod><spec>`.
                for &b in &fmt[spec_start..=i] {
                    push!(b);
                }
                i += 1;
                continue;
            }
        }

        // Macro to apply the override or use default padding
        macro_rules! push_dec_mod {
            ($val:expr, $width:expr, $default:expr) => {{
                let nat: usize = $width;
                // glibc width/pad model:
                //  * default / `0`: zero-pad; the explicit width is a MINIMUM on
                //    top of the specifier's natural width (`%01m` -> "09").
                //  * `_`: like default but SPACE-padded; the natural width is
                //    still a floor (`%_S` -> " 3", `%_5H` -> "   20").
                //  * `-`: drop the natural floor entirely — with a width,
                //    space-pad to exactly it; with none, no padding at all
                //    (`%-1I` -> "4", `%-I` -> "4").
                let (w, p) = match pad_override {
                    Some(Pad::None) => match width_override {
                        Some(wo) => (wo, Pad::Space),
                        None => (0, Pad::None),
                    },
                    Some(Pad::Space) => (width_override.map_or(nat, |wo| wo.max(nat)), Pad::Space),
                    Some(Pad::Zero) => (width_override.map_or(nat, |wo| wo.max(nat)), Pad::Zero),
                    None => (width_override.map_or(nat, |wo| wo.max(nat)), $default),
                };
                let value = $val as i64;
                if alternate
                    && fmt[i] != b's'
                    && let Some(digits) = usize::try_from(value)
                        .ok()
                        .and_then(|n| loc?.alt_digits.get(n))
                        .filter(|digits| !digits.is_empty())
                {
                    push_str_field!(*digits, false, false);
                } else {
                    push_dec_pad!(value, w, p);
                }
            }};
        }

        // Emit a string specifier with the GNU case transform + field width.
        // `caret_upper` is whether `^` upper-cases (false for `%P`, whose
        // lowercase form glibc leaves untouched); `hash_upper` selects `#`'s
        // direction (names & %P -> upper, AM/PM & zone -> lower). Width
        // right-justifies, padding with spaces (or zeros only when the explicit
        // `0` flag is present); no padding once wide enough.
        macro_rules! push_str_field {
            ($bytes:expr, $caret_upper:expr, $hash_upper:expr) => {{
                let src: &[u8] = $bytes;
                let fits = width_override.map_or(true, |w| src.len() >= w);
                if case_flag == CaseFlag::None && fits {
                    push_str!(src);
                } else {
                    let mut tmp: Vec<u8> = src.to_vec();
                    match case_flag {
                        CaseFlag::Upper => {
                            if $caret_upper {
                                tmp.make_ascii_uppercase();
                            }
                        }
                        CaseFlag::Swap => {
                            if $hash_upper {
                                tmp.make_ascii_uppercase();
                            } else {
                                tmp.make_ascii_lowercase();
                            }
                        }
                        CaseFlag::None => {}
                    }
                    if let Some(w) = width_override {
                        if tmp.len() < w {
                            let padc = if matches!(pad_override, Some(Pad::Zero)) {
                                b'0'
                            } else {
                                b' '
                            };
                            for _ in 0..(w - tmp.len()) {
                                push!(padc);
                            }
                        }
                    }
                    push_str!(&tmp);
                }
            }};
        }

        // Emit a COMPOSITE specifier (%c %r %D %F %R %T %x %X) by recursively
        // rendering its C-locale expansion, then applying the OUTER field width
        // and case flags to the whole result (glibc: width right-justifies and
        // pads with spaces, or zeros with the `0` flag; `^` upper-cases the whole
        // expansion; `#` is a no-op on composites). The sub-format has no flags,
        // so its bytes are identical to the previous inline rendering when no
        // outer flag/width is present.
        macro_rules! push_composite {
            ($sub:expr) => {{
                let needs_case = case_flag == CaseFlag::Upper; // `#` no-ops here
                if !needs_case && width_override.is_none() {
                    // Common case (no `^`/width on the composite): expand the sub-format
                    // DIRECTLY into the output buffer at `pos` — no 256-byte scratch to
                    // zero + no scratch→buf copy. That recursion-into-scratch made the
                    // compound specifiers ~20x slower than the equivalent explicit format
                    // (%FT%T was 377ns vs 17ns for "%Y-%m-%d %H:%M:%S"; strftime_survey).
                    // A composite sub-format is never empty, so n==0 means the output
                    // buffer overflowed — propagate it exactly like `push!`.
                    let n = format_strftime_sub($sub, bd, &mut buf[pos..], loc);
                    if n == 0 {
                        return 0;
                    }
                    pos += n;
                } else {
                    // Case-transform or width-override on a composite: needs the whole
                    // expansion materialized first (rare — `%^c`, `%20D`, …).
                    let mut scratch = [0u8; 256];
                    let n = format_strftime_sub($sub, bd, &mut scratch, loc);
                    let src: &[u8] = &scratch[..n];
                    let fits = width_override.map_or(true, |w| src.len() >= w);
                    if !needs_case && fits {
                        push_str!(src);
                    } else {
                        let mut tmp: Vec<u8> = src.to_vec();
                        if needs_case {
                            tmp.make_ascii_uppercase();
                        }
                        if let Some(w) = width_override {
                            if tmp.len() < w {
                                let padc = if matches!(pad_override, Some(Pad::Zero)) {
                                    b'0'
                                } else {
                                    b' '
                                };
                                for _ in 0..(w - tmp.len()) {
                                    push!(padc);
                                }
                            }
                        }
                        push_str!(&tmp);
                    }
                }
            }};
        }

        match fmt[i] {
            // glibc emits a literal "?" when tm_wday / tm_mon is outside its
            // valid range (0..=6 / 0..=11) instead of wrapping into a wrong name
            // — matched here for malformed-tm parity (fl previously rem_euclid'd
            // the index, so tm_wday=8 wrongly printed "Mon").
            b'a' => {
                let name: &[u8] = if (0..=6).contains(&bd.tm_wday) {
                    loc.map_or(WDAY_NAMES[bd.tm_wday as usize], |l| {
                        l.abday[bd.tm_wday as usize]
                    })
                } else {
                    b"?"
                };
                push_str_field!(name, true, true);
            }
            b'A' => {
                let name: &[u8] = if (0..=6).contains(&bd.tm_wday) {
                    loc.map_or(WDAY_FULL_NAMES[bd.tm_wday as usize].as_bytes(), |l| {
                        l.day[bd.tm_wday as usize]
                    })
                } else {
                    b"?"
                };
                push_str_field!(name, true, true);
            }
            b'b' | b'h' => {
                let name: &[u8] = if (0..=11).contains(&bd.tm_mon) {
                    loc.map_or(MON_NAMES[bd.tm_mon as usize], |l| {
                        (if alternate { &l.abaltmon } else { &l.abmon })[bd.tm_mon as usize]
                    })
                } else {
                    b"?"
                };
                push_str_field!(name, true, true);
            }
            b'B' => {
                let name: &[u8] = if (0..=11).contains(&bd.tm_mon) {
                    loc.map_or(MON_FULL_NAMES[bd.tm_mon as usize].as_bytes(), |l| {
                        (if alternate { &l.altmon } else { &l.mon })[bd.tm_mon as usize]
                    })
                } else {
                    b"?"
                };
                push_str_field!(name, true, true);
            }
            b'c' => {
                // Preferred date/time: the locale's D_T_FMT (C: "%a %b %e %H:%M:%S %Y").
                push_composite!(loc.map_or(&b"%a %b %e %H:%M:%S %Y"[..], |l| l.d_t_fmt));
            }
            b'C' => {
                // %C is the bare-decimal century (year / 100). glibc uses
                // `%d` with no width: year 0 → "0", year 200 → "2",
                // year 99999 → "999". The division floors toward negative
                // infinity (glibc behavior), so year -50 → -1 and year
                // -101 → -2; this keeps %C consistent with %y (which uses a
                // positive 0–99 modulus) so %C%y reconstructs negative years.
                let century = (bd.tm_year as i64 + 1900).div_euclid(100);
                push_dec_mod!(century, 0, Pad::Zero);
            }
            b'd' => {
                push_dec_mod!(bd.tm_mday, 2, Pad::Zero);
            }
            b'D' => {
                push_composite!(b"%m/%d/%y");
            }
            b'e' => {
                push_dec_mod!(bd.tm_mday, 2, Pad::Space);
            }
            b'F' => {
                push_composite!(b"%Y-%m-%d");
            }
            b'G' => {
                let (iso_y, _) = iso_week(bd);
                push_dec_mod!(iso_y, 0, Pad::Zero);
            }
            b'g' => {
                let (iso_y, _) = iso_week(bd);
                push_dec_mod!(iso_y.rem_euclid(100), 2, Pad::Zero);
            }
            b'H' => {
                push_dec_mod!(bd.tm_hour, 2, Pad::Zero);
            }
            b'I' => {
                let h = bd.tm_hour % 12;
                push_dec_mod!(if h == 0 { 12 } else { h }, 2, Pad::Zero);
            }
            b'j' => {
                push_dec_mod!(bd.tm_yday as i64 + 1, 3, Pad::Zero);
            }
            b'k' => {
                push_dec_mod!(bd.tm_hour, 2, Pad::Space);
            }
            b'l' => {
                let h = bd.tm_hour % 12;
                push_dec_mod!(if h == 0 { 12 } else { h }, 2, Pad::Space);
            }
            b'm' => {
                push_dec_mod!(bd.tm_mon as i64 + 1, 2, Pad::Zero);
            }
            b'M' => {
                push_dec_mod!(bd.tm_min, 2, Pad::Zero);
            }
            b'n' => {
                push_str_field!(b"\n", true, false);
            }
            b'p' => {
                let s: &[u8] = match loc {
                    Some(l) => l.am_pm[usize::from(bd.tm_hour >= 12)],
                    None if bd.tm_hour < 12 => b"AM",
                    None => b"PM",
                };
                push_str_field!(s, true, false);
            }
            b'P' => {
                let lower: Vec<u8>;
                let s: &[u8] = match loc {
                    Some(l) => {
                        lower = l.am_pm[usize::from(bd.tm_hour >= 12)].to_ascii_lowercase();
                        &lower
                    }
                    None if bd.tm_hour < 12 => b"am",
                    None => b"pm",
                };
                push_str_field!(s, false, false);
            }
            b'r' => {
                // T_FMT_AMPM; glibc falls back to the POSIX form when empty.
                push_composite!(match loc {
                    Some(l) if !l.t_fmt_ampm.is_empty() => l.t_fmt_ampm,
                    _ => &b"%I:%M:%S %p"[..],
                });
            }
            b'R' => {
                push_composite!(b"%H:%M");
            }
            b's' => {
                // Seconds since epoch: the caller's local-time value when given.
                let epoch = bd.epoch_s.unwrap_or_else(|| broken_down_to_epoch(bd));
                push_dec_mod!(epoch, 1, Pad::Space);
            }
            b'S' => {
                push_dec_mod!(bd.tm_sec, 2, Pad::Zero);
            }
            b't' => {
                push_str_field!(b"\t", true, false);
            }
            b'T' => {
                push_composite!(b"%H:%M:%S");
            }
            b'u' => {
                // ISO weekday: Monday=1 .. Sunday=7
                let u = if bd.tm_wday == 0 { 7 } else { bd.tm_wday };
                push_dec_mod!(u, 1, Pad::Zero);
            }
            b'U' => {
                // Sunday-based week number. Widen to i64 to absorb
                // arbitrary out-of-range tm_yday/tm_wday without
                // overflowing i32 (bd-7rxtm).
                let wnum = (bd.tm_yday as i64 + 7 - bd.tm_wday as i64) / 7;
                push_dec_mod!(wnum, 2, Pad::Zero);
            }
            b'V' => {
                let (_, w) = iso_week(bd);
                push_dec_mod!(w, 2, Pad::Zero);
            }
            b'w' => {
                push_dec_mod!(bd.tm_wday, 1, Pad::Zero);
            }
            b'W' => {
                // Monday-based week number. Widen to i64 to absorb
                // arbitrary out-of-range tm_yday/tm_wday without
                // overflowing i32 (bd-7rxtm).
                let monday_wday = if bd.tm_wday == 0 {
                    6i64
                } else {
                    bd.tm_wday as i64 - 1
                };
                let wnum = (bd.tm_yday as i64 + 7 - monday_wday) / 7;
                push_dec_mod!(wnum, 2, Pad::Zero);
            }
            b'x' => {
                push_composite!(loc.map_or(&b"%m/%d/%y"[..], |l| l.d_fmt));
            }
            b'X' => {
                push_composite!(loc.map_or(&b"%H:%M:%S"[..], |l| l.t_fmt));
            }
            b'y' => {
                push_dec_mod!((bd.tm_year as i64 + 1900).rem_euclid(100), 2, Pad::Zero);
            }
            b'Y' => {
                // Default: bare decimal (width 0). With explicit width (e.g. %6Y),
                // zero-pads to that width. Year 50 prints as "50", %6Y prints "000050".
                push_dec_mod!(bd.tm_year as i64 + 1900, 0, Pad::Zero);
            }
            b'z' => {
                // UTC offset from tm_gmtoff, formatted ±HHMM like glibc (which
                // reads the field regardless of how it was set — localtime,
                // strptime %z, or by hand). tm_isdst < 0 prints nothing, as in
                // glibc (the offset is unknown).
                if bd.tm_isdst < 0 {
                    i += 1;
                    continue;
                }
                let off = bd.tm_gmtoff;
                let sign = if off < 0 { b'-' } else { b'+' };
                let abs = off.unsigned_abs();
                let hh = abs / 3600;
                let mm = (abs % 3600) / 60;
                if alternate {
                    push_str_field!(&[sign], false, false);
                    push_dec_mod!(hh * 100 + mm, 4, Pad::Zero);
                    i += 1;
                    continue;
                }
                push!(sign);
                push!(b'0' + ((hh / 10) % 10) as u8);
                push!(b'0' + (hh % 10) as u8);
                push!(b'0' + ((mm / 10) % 10) as u8);
                push!(b'0' + (mm % 10) as u8);
            }
            b'Z' => {
                // Timezone name. glibc echoes tm_zone when present, else the
                // process zone. fl populates bd.zone from the caller's tm_zone
                // (gmtime sets "GMT", localtime "UTC"); when unset, fl's only
                // timezone is UTC, so fall back to "UTC" (matching glibc under
                // TZ=UTC and fl's own localtime).
                let end = bd
                    .zone
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(bd.zone.len());
                // glibc: without tm_zone, tm_isdst < 0 prints nothing; the ABI
                // supplies tzname[tm_isdst > 0] for the other cases.
                let zone: &[u8] = if end > 0 {
                    &bd.zone[..end]
                } else if bd.tm_isdst < 0 {
                    b""
                } else {
                    b"UTC"
                };
                push_str_field!(zone, true, false);
            }
            b'%' => {
                push!(b'%');
            }
            _ => {
                // Unknown specifier — output literal
                push!(b'%');
                push!(fmt[i]);
            }
        }
        i += 1;
    }

    if pos < buf.len() {
        buf[pos] = 0; // NUL terminate
    }
    pos
}

#[inline]
/// Map a bare C-standard alias format to its defining expansion.
///
/// ISO C 7.27.3.5 specifies these as exact equivalents, so this is a definitional
/// rewrite rather than a behavioural one. Only whole-format aliases are mapped: an
/// alias embedded in a larger format (`"[%T]"`) still goes to the general loop,
/// which expands it via `push_composite!` as before.
///
/// `%D` is deliberately absent — its expansion `%m/%d/%y` has no leaf, so rewriting
/// it would move work without removing any.
fn strftime_alias_expansion(fmt: &[u8]) -> Option<&'static [u8]> {
    match fmt {
        b"%T" => Some(b"%H:%M:%S"),
        b"%F" => Some(b"%Y-%m-%d"),
        b"%R" => Some(b"%H:%M"),
        _ => None,
    }
}

fn format_strftime_hms(fmt: &[u8], bd: &BrokenDownTime, buf: &mut [u8]) -> Option<usize> {
    if fmt != b"%H:%M:%S" {
        return None;
    }

    format_strftime_hms_time(bd.tm_hour, bd.tm_min, bd.tm_sec, buf)
}

/// Emit normalized 24-hour time for the exact `%H:%M:%S` / `%T` family.
///
/// The leap-second-inclusive 24 by 60 by 61 domain is finite and independent
/// of locale. Non-normalized fields return `None` so callers can preserve the
/// general format interpreter's extended behavior.
#[inline]
pub fn format_strftime_hms_time(
    hour: i32,
    minute: i32,
    second: i32,
    buf: &mut [u8],
) -> Option<usize> {
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=60).contains(&second) {
        return None;
    }

    const OUT_LEN: usize = 8;
    if buf.len() <= OUT_LEN {
        return Some(0);
    }

    write_two_digits(&mut buf[0..2], hour as u32);
    buf[2] = b':';
    write_two_digits(&mut buf[3..5], minute as u32);
    buf[5] = b':';
    write_two_digits(&mut buf[6..8], second as u32);
    buf[OUT_LEN] = 0;
    Some(OUT_LEN)
}

/// Emit the normalized C-locale `%r` language `%I:%M:%S %p`.
///
/// The 24-hour input domain maps directly to one of two fixed AM/PM suffixes;
/// non-normalized fields retain the generic formatter through `None` fallback.
#[inline]
pub fn format_strftime_hms_12_time(
    hour: i32,
    minute: i32,
    second: i32,
    buf: &mut [u8],
) -> Option<usize> {
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=60).contains(&second) {
        return None;
    }
    const OUT_LEN: usize = 11;
    if buf.len() <= OUT_LEN {
        return Some(0);
    }
    let hour_12 = match hour % 12 {
        0 => 12,
        value => value,
    };
    write_two_digits(&mut buf[0..2], hour_12 as u32);
    buf[2] = b':';
    write_two_digits(&mut buf[3..5], minute as u32);
    buf[5] = b':';
    write_two_digits(&mut buf[6..8], second as u32);
    buf[8] = b' ';
    buf[9..11].copy_from_slice(if hour < 12 { b"AM" } else { b"PM" });
    buf[OUT_LEN] = 0;
    Some(OUT_LEN)
}

/// Emit the exact C-locale RFC3164 timestamp `%b %e %H:%M:%S`.
///
/// The exact format and normalized field domains form a bounded deterministic
/// transducer: 12 months, 31 days, 24 hours, 60 minutes, and 61 seconds.
/// Non-exact formats and non-normalized fields return `None` so the general
/// formatter retains its existing flags, locale, and malformed-field behavior.
#[inline]
pub fn format_strftime_rfc3164(
    fmt: &[u8],
    month: i32,
    day: i32,
    hour: i32,
    minute: i32,
    second: i32,
    buf: &mut [u8],
) -> Option<usize> {
    if fmt != b"%b %e %H:%M:%S"
        || !(0..=11).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }

    const OUT_LEN: usize = 15;
    if buf.len() <= OUT_LEN {
        // Preserve the existing general loop's short-buffer writes without
        // routing this exact leaf through an interposable memory primitive.
        return None;
    }

    let month_name = MON_NAMES[month as usize];
    buf[0] = month_name[0];
    buf[1] = month_name[1];
    buf[2] = month_name[2];
    buf[3] = b' ';
    if day < 10 {
        buf[4] = b' ';
        buf[5] = b'0' + day as u8;
    } else {
        write_two_digits(&mut buf[4..6], day as u32);
    }
    buf[6] = b' ';
    write_two_digits(&mut buf[7..9], hour as u32);
    buf[9] = b':';
    write_two_digits(&mut buf[10..12], minute as u32);
    buf[12] = b':';
    write_two_digits(&mut buf[13..15], second as u32);
    buf[OUT_LEN] = 0;
    Some(OUT_LEN)
}

/// Emit the exact C-locale HTTP-date `%a, %d %b %Y %H:%M:%S GMT`.
///
/// Exact-format dispatch makes this a finite transducer over the normalized
/// weekday, calendar-field, and clock-field domains. Non-exact formats,
/// non-normalized referenced fields, and short buffers return `None` so the
/// general formatter retains its existing behavior.
#[allow(clippy::too_many_arguments)] // Scalar-only ABI projection is the fast-path invariant.
#[inline]
pub fn format_strftime_http_date(
    fmt: &[u8],
    weekday: i32,
    day: i32,
    month: i32,
    year_since_1900: i32,
    hour: i32,
    minute: i32,
    second: i32,
    buf: &mut [u8],
) -> Option<usize> {
    let year = year_since_1900 as i64 + 1900;
    if fmt != b"%a, %d %b %Y %H:%M:%S GMT"
        || !(0..=6).contains(&weekday)
        || !(1..=31).contains(&day)
        || !(0..=11).contains(&month)
        || !(1000..=9999).contains(&year)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }

    const OUT_LEN: usize = 29;
    if buf.len() <= OUT_LEN {
        return None;
    }

    let weekday_name = WDAY_NAMES[weekday as usize];
    let month_name = MON_NAMES[month as usize];
    buf[0..3].copy_from_slice(weekday_name);
    buf[3] = b',';
    buf[4] = b' ';
    write_two_digits(&mut buf[5..7], day as u32);
    buf[7] = b' ';
    buf[8..11].copy_from_slice(month_name);
    buf[11] = b' ';
    let year = year as u32;
    buf[12] = b'0' + ((year / 1000) % 10) as u8;
    buf[13] = b'0' + ((year / 100) % 10) as u8;
    buf[14] = b'0' + ((year / 10) % 10) as u8;
    buf[15] = b'0' + (year % 10) as u8;
    buf[16] = b' ';
    write_two_digits(&mut buf[17..19], hour as u32);
    buf[19] = b':';
    write_two_digits(&mut buf[20..22], minute as u32);
    buf[22] = b':';
    write_two_digits(&mut buf[23..25], second as u32);
    buf[25..29].copy_from_slice(b" GMT");
    buf[OUT_LEN] = 0;
    Some(OUT_LEN)
}

/// Emit the exact C-locale `%c` representation `%a %b %e %H:%M:%S %Y`.
///
/// `%c` normally enters the locale/configuration interpreter, expands another
/// format, and recursively walks eight directives and literals. FrankenLibC's
/// process locale is the C locale, so normalized fields and a four-digit year
/// define a closed finite transducer with one fixed 24-byte output. Inputs
/// outside that certified domain return `None` and retain the general path.
#[allow(clippy::too_many_arguments)] // Scalar projection is the closed-transducer boundary.
#[inline]
pub fn format_strftime_c_locale_datetime(
    weekday: i32,
    month: i32,
    day: i32,
    year_since_1900: i32,
    hour: i32,
    minute: i32,
    second: i32,
    buf: &mut [u8],
) -> Option<usize> {
    let year = i64::from(year_since_1900) + 1900;
    if !(0..=6).contains(&weekday)
        || !(0..=11).contains(&month)
        || !(1..=31).contains(&day)
        || !(1000..=9999).contains(&year)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }

    const OUT_LEN: usize = 24;
    if buf.len() <= OUT_LEN {
        // The generic formatter's partial writes on failure remain untouched.
        return None;
    }

    buf[0..3].copy_from_slice(WDAY_NAMES[weekday as usize]);
    buf[3] = b' ';
    buf[4..7].copy_from_slice(MON_NAMES[month as usize]);
    buf[7] = b' ';
    if day < 10 {
        buf[8] = b' ';
        buf[9] = b'0' + day as u8;
    } else {
        write_two_digits(&mut buf[8..10], day as u32);
    }
    buf[10] = b' ';
    write_two_digits(&mut buf[11..13], hour as u32);
    buf[13] = b':';
    write_two_digits(&mut buf[14..16], minute as u32);
    buf[16] = b':';
    write_two_digits(&mut buf[17..19], second as u32);
    buf[19] = b' ';
    let year = year as u32;
    buf[20] = b'0' + (year / 1000) as u8;
    buf[21] = b'0' + ((year / 100) % 10) as u8;
    buf[22] = b'0' + ((year / 10) % 10) as u8;
    buf[23] = b'0' + (year % 10) as u8;
    buf[OUT_LEN] = 0;
    Some(OUT_LEN)
}

/// Resolve one unmodified C-locale name conversion to its fixed byte string.
///
/// `field` is `tm_wday` for `%a`/`%A` and `tm_mon` for `%b`/`%B`/`%h`.
/// Out-of-domain fields deliberately preserve the general formatter's `?`.
#[inline]
pub fn strftime_c_locale_name(conversion: u8, field: i32) -> Option<&'static [u8]> {
    Some(match conversion {
        b'a' => {
            if (0..=6).contains(&field) {
                WDAY_NAMES[field as usize]
            } else {
                b"?"
            }
        }
        b'A' => {
            if (0..=6).contains(&field) {
                WDAY_FULL_NAMES[field as usize].as_bytes()
            } else {
                b"?"
            }
        }
        b'b' | b'h' => {
            if (0..=11).contains(&field) {
                MON_NAMES[field as usize]
            } else {
                b"?"
            }
        }
        b'B' => {
            if (0..=11).contains(&field) {
                MON_FULL_NAMES[field as usize].as_bytes()
            } else {
                b"?"
            }
        }
        _ => return None,
    })
}

/// Emit one C-locale full weekday name for the exact `%A` transducer leaf.
#[inline]
pub fn format_strftime_full_weekday(wday: i32, buf: &mut [u8]) -> usize {
    // `%A` is a finite-state leaf in the format transducer: the general parser's
    // flags, width, modifier, case, and allocation branches cannot affect this
    // exact format. Map the seven weekday states directly to their C-locale names.
    let name = if (0..=6).contains(&wday) {
        WDAY_FULL_NAMES[wday as usize].as_bytes()
    } else {
        b"?"
    };
    if name.len() >= buf.len() {
        // glibc leaves the destination unchanged when the exact leaf cannot
        // fit.  Returning before the first store makes this fast path failure
        // atomic, rather than exposing a partial weekday prefix.
        return 0;
    }
    buf[..name.len()].copy_from_slice(name);
    buf[name.len()] = 0;
    name.len()
}

/// Emit one C-locale abbreviated month name for the exact `%b` transducer leaf.
#[inline]
pub fn format_strftime_abbrev_month(month: i32, buf: &mut [u8]) -> usize {
    // The normalized `%b` domain is a 12-state finite transducer with a
    // fixed three-byte output. Flags, width, case, modifiers, `%h`, and mixed
    // formats stay on the general parser because dispatch requires exact `%b`.
    let name: &[u8] = if (0..=11).contains(&month) {
        MON_NAMES[month as usize]
    } else {
        b"?"
    };
    if name.len() >= buf.len() {
        // Keep the observable failure contract shared with `%A`: no partial
        // C-locale month prefix when there is no room for its terminator.
        return 0;
    }
    buf[..name.len()].copy_from_slice(name);
    buf[name.len()] = 0;
    name.len()
}

/// Emit one C-locale full month name for the exact `%B` transducer leaf.
#[inline]
pub fn format_strftime_full_month(month: i32, buf: &mut [u8]) -> usize {
    // The normalized `%B` domain is a 12-state finite transducer. Exact-format
    // dispatch makes flags, width, case, modifiers, and mixed literal handling
    // impossible here; all non-exact formats stay on the general parser.
    let name = if (0..=11).contains(&month) {
        MON_FULL_NAMES[month as usize].as_bytes()
    } else {
        b"?"
    };
    if name.len() >= buf.len() {
        // As above, preserve the caller buffer on the zero-return path.
        return 0;
    }
    buf[..name.len()].copy_from_slice(name);
    buf[name.len()] = 0;
    name.len()
}

/// Emit the exact `%j` day-of-year leaf for its POSIX normalized domain.
#[inline]
pub fn format_strftime_day_of_year(yday: i32, buf: &mut [u8]) -> Option<usize> {
    // POSIX `tm_yday` is zero-based. On the normalized 0..=365 domain `%j`
    // therefore has exactly 366 states and always emits three decimal digits.
    // Out-of-range fields return `None` so the existing general formatter keeps
    // its historical behavior for non-normalized caller input.
    if !(0..=365).contains(&yday) {
        return None;
    }

    const OUT_LEN: usize = 3;
    if buf.len() <= OUT_LEN {
        return Some(0);
    }

    let day = (yday + 1) as u32;
    buf[0] = b'0' + (day / 100) as u8;
    buf[1] = b'0' + ((day / 10) % 10) as u8;
    buf[2] = b'0' + (day % 10) as u8;
    buf[OUT_LEN] = 0;
    Some(OUT_LEN)
}

#[inline]
fn format_strftime_hm(fmt: &[u8], bd: &BrokenDownTime, buf: &mut [u8]) -> Option<usize> {
    if fmt != b"%H:%M" {
        return None;
    }

    format_strftime_hm_time(bd.tm_hour, bd.tm_min, buf)
}

/// Emit normalized 24-hour time for the exact `%H:%M` / `%R` family.
///
/// The 24 by 60 input domain is a finite, locale-independent transducer. Fields
/// outside that domain return `None`, allowing the generic formatter to retain
/// its existing behavior for non-normalized caller input.
#[inline]
pub fn format_strftime_hm_time(hour: i32, minute: i32, buf: &mut [u8]) -> Option<usize> {
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) {
        return None;
    }

    const OUT_LEN: usize = 5;
    if buf.len() <= OUT_LEN {
        return Some(0);
    }

    write_two_digits(&mut buf[0..2], hour as u32);
    buf[2] = b':';
    write_two_digits(&mut buf[3..5], minute as u32);
    buf[OUT_LEN] = 0;
    Some(OUT_LEN)
}

#[inline]
fn format_strftime_ymd(fmt: &[u8], bd: &BrokenDownTime, buf: &mut [u8]) -> Option<usize> {
    // "%Y-%m-%d" (ISO date, and the expansion of %F / part of %D). Recognizing it here
    // means the %F/%FT%T/%F %T family — the standard timestamp formats — hits this O(1)
    // path instead of `%F` recursing into the ~45ns/specifier general loop (that recursion
    // was the bulk of %FT%T's 3.6x-vs-glibc loss; strftime_survey). Same 4-digit-year
    // constraint as numeric_19 (glibc %Y is unpadded below 1000 -> general loop handles it).
    if fmt != b"%Y-%m-%d" {
        return None;
    }

    format_strftime_ymd_date(bd.tm_year, bd.tm_mon, bd.tm_mday, buf)
}

/// Emit the normalized four-digit ISO date used by `%Y-%m-%d` and `%F`.
///
/// The finite year/month/day domain is locale-independent. Non-normalized
/// fields return `None` so callers retain the generic formatter's extended
/// year and malformed-field behavior.
#[inline]
pub fn format_strftime_ymd_date(
    tm_year: i32,
    month: i32,
    day: i32,
    buf: &mut [u8],
) -> Option<usize> {
    let year = tm_year as i64 + 1900;
    if !(1000..=9999).contains(&year) || !(0..=11).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    const OUT_LEN: usize = 10;
    if buf.len() <= OUT_LEN {
        return Some(0);
    }
    let year = year as u32;
    buf[0] = b'0' + ((year / 1000) % 10) as u8;
    buf[1] = b'0' + ((year / 100) % 10) as u8;
    buf[2] = b'0' + ((year / 10) % 10) as u8;
    buf[3] = b'0' + (year % 10) as u8;
    buf[4] = b'-';
    write_two_digits(&mut buf[5..7], (month + 1) as u32);
    buf[7] = b'-';
    write_two_digits(&mut buf[8..10], day as u32);
    buf[OUT_LEN] = 0;
    Some(OUT_LEN)
}

#[inline]
fn format_strftime_ymdhm(fmt: &[u8], bd: &BrokenDownTime, buf: &mut [u8]) -> Option<usize> {
    // "%Y-%m-%d %H:%M" — the seconds-less log-timestamp form, extremely common.
    // Like `%H:%M` it otherwise fell to the two-pass `simple_numeric` and ran
    // ~1.6x its own `%Y-%m-%d %H:%M:%S` exact path despite LESS output (an
    // inversion). Single-pass exact match, same 4-digit-year domain as
    // numeric_19; byte-identical (out-of-range -> None -> same prior path).
    if fmt != b"%Y-%m-%d %H:%M" {
        return None;
    }
    let year = bd.tm_year as i64 + 1900;
    if !(1000..=9999).contains(&year)
        || !(0..=11).contains(&bd.tm_mon)
        || !(1..=31).contains(&bd.tm_mday)
        || !(0..=23).contains(&bd.tm_hour)
        || !(0..=59).contains(&bd.tm_min)
    {
        return None;
    }
    const OUT_LEN: usize = 16;
    if buf.len() <= OUT_LEN {
        return Some(0);
    }
    let year = year as u32;
    buf[0] = b'0' + ((year / 1000) % 10) as u8;
    buf[1] = b'0' + ((year / 100) % 10) as u8;
    buf[2] = b'0' + ((year / 10) % 10) as u8;
    buf[3] = b'0' + (year % 10) as u8;
    buf[4] = b'-';
    write_two_digits(&mut buf[5..7], (bd.tm_mon + 1) as u32);
    buf[7] = b'-';
    write_two_digits(&mut buf[8..10], bd.tm_mday as u32);
    buf[10] = b' ';
    write_two_digits(&mut buf[11..13], bd.tm_hour as u32);
    buf[13] = b':';
    write_two_digits(&mut buf[14..16], bd.tm_min as u32);
    buf[OUT_LEN] = 0;
    Some(OUT_LEN)
}

#[inline]
fn format_strftime_mdy(fmt: &[u8], bd: &BrokenDownTime, buf: &mut [u8]) -> Option<usize> {
    // "%m/%d/%Y" — US-style date, extremely common. Numeric-only so it fell to the
    // two-pass simple_numeric and ran ~2x its exact-match sibling `%Y-%m-%d` for the
    // same 10-char output — leaving fl only at PARITY with glibc (0.95x) instead of
    // ~0.45x. Single-pass exact match; byte-identical (out-of-range -> None -> the
    // same prior path).
    if fmt != b"%m/%d/%Y" {
        return None;
    }

    format_strftime_mdy_date(bd.tm_year, bd.tm_mon, bd.tm_mday, buf)
}

/// Emits the normalized, locale-independent `%m/%d/%Y` date language.
///
/// Four-digit years and normalized calendar fields form the certified fast
/// domain. Callers must retain the general formatter for inputs outside it.
#[inline]
pub fn format_strftime_mdy_date(
    tm_year: i32,
    month: i32,
    day: i32,
    buf: &mut [u8],
) -> Option<usize> {
    let year = tm_year as i64 + 1900;
    if !(1000..=9999).contains(&year) || !(0..=11).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    const OUT_LEN: usize = 10;
    if buf.len() <= OUT_LEN {
        return Some(0);
    }
    write_two_digits(&mut buf[0..2], (month + 1) as u32);
    buf[2] = b'/';
    write_two_digits(&mut buf[3..5], day as u32);
    buf[5] = b'/';
    let year = year as u32;
    buf[6] = b'0' + ((year / 1000) % 10) as u8;
    buf[7] = b'0' + ((year / 100) % 10) as u8;
    buf[8] = b'0' + ((year / 10) % 10) as u8;
    buf[9] = b'0' + (year % 10) as u8;
    buf[OUT_LEN] = 0;
    Some(OUT_LEN)
}

/// Emits the normalized `%m/%d/%y` date language used by exact `%D`.
///
/// The four-digit normalized input domain keeps the fast leaf aligned with the
/// existing date transducers; the emitted year is its POSIX two-digit residue.
#[inline]
pub fn format_strftime_mdy_short_date(
    tm_year: i32,
    month: i32,
    day: i32,
    buf: &mut [u8],
) -> Option<usize> {
    let year = tm_year as i64 + 1900;
    if !(1000..=9999).contains(&year) || !(0..=11).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    const OUT_LEN: usize = 8;
    if buf.len() <= OUT_LEN {
        return Some(0);
    }
    write_two_digits(&mut buf[0..2], (month + 1) as u32);
    buf[2] = b'/';
    write_two_digits(&mut buf[3..5], day as u32);
    buf[5] = b'/';
    write_two_digits(&mut buf[6..8], year.rem_euclid(100) as u32);
    buf[OUT_LEN] = 0;
    Some(OUT_LEN)
}

#[inline]
fn format_strftime_dmy(fmt: &[u8], bd: &BrokenDownTime, buf: &mut [u8]) -> Option<usize> {
    if fmt != b"%d/%m/%Y" {
        return None;
    }

    format_strftime_dmy_date(bd.tm_year, bd.tm_mon, bd.tm_mday, buf)
}

/// Emits the normalized, locale-independent `%d/%m/%Y` date language.
///
/// Four-digit years and normalized calendar fields form the certified fast
/// domain. Callers must retain the general formatter for inputs outside it.
#[inline]
pub fn format_strftime_dmy_date(
    tm_year: i32,
    month: i32,
    day: i32,
    buf: &mut [u8],
) -> Option<usize> {
    let year = tm_year as i64 + 1900;
    if !(1000..=9999).contains(&year) || !(0..=11).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    const OUT_LEN: usize = 10;
    if buf.len() <= OUT_LEN {
        return Some(0);
    }

    write_two_digits(&mut buf[0..2], day as u32);
    buf[2] = b'/';
    write_two_digits(&mut buf[3..5], (month + 1) as u32);
    buf[5] = b'/';
    let year = year as u32;
    buf[6] = b'0' + ((year / 1000) % 10) as u8;
    buf[7] = b'0' + ((year / 100) % 10) as u8;
    buf[8] = b'0' + ((year / 10) % 10) as u8;
    buf[9] = b'0' + (year % 10) as u8;
    buf[OUT_LEN] = 0;
    Some(OUT_LEN)
}

#[inline]
fn format_strftime_numeric_19(fmt: &[u8], bd: &BrokenDownTime, buf: &mut [u8]) -> Option<usize> {
    if fmt != b"%Y-%m-%d %H:%M:%S" {
        return None;
    }

    format_strftime_numeric_datetime(
        bd.tm_year, bd.tm_mon, bd.tm_mday, bd.tm_hour, bd.tm_min, bd.tm_sec, buf,
    )
}

/// Emits the normalized, locale-independent `%Y-%m-%d %H:%M:%S` language.
///
/// The accepted domain is deliberately closed: four-digit calendar years,
/// normalized month/day/hour/minute fields, and POSIX's leap-second value 60.
/// Callers must fall back to the general formatter when this returns `None`.
#[inline]
pub fn format_strftime_numeric_datetime(
    tm_year: i32,
    month: i32,
    day: i32,
    hour: i32,
    minute: i32,
    second: i32,
    buf: &mut [u8],
) -> Option<usize> {
    let year = tm_year as i64 + 1900;
    if !(1000..=9999).contains(&year)
        || !(0..=11).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }

    const OUT_LEN: usize = 19;
    if buf.len() <= OUT_LEN {
        return Some(0);
    }

    let year = year as u32;
    let month = (month + 1) as u32;
    let day = day as u32;
    let hour = hour as u32;
    let minute = minute as u32;
    let second = second as u32;

    buf[0] = b'0' + ((year / 1000) % 10) as u8;
    buf[1] = b'0' + ((year / 100) % 10) as u8;
    buf[2] = b'0' + ((year / 10) % 10) as u8;
    buf[3] = b'0' + (year % 10) as u8;
    buf[4] = b'-';
    write_two_digits(&mut buf[5..7], month);
    buf[7] = b'-';
    write_two_digits(&mut buf[8..10], day);
    buf[10] = b' ';
    write_two_digits(&mut buf[11..13], hour);
    buf[13] = b':';
    write_two_digits(&mut buf[14..16], minute);
    buf[16] = b':';
    write_two_digits(&mut buf[17..19], second);
    buf[OUT_LEN] = 0;
    Some(OUT_LEN)
}

#[inline]
fn format_strftime_compact_14(fmt: &[u8], bd: &BrokenDownTime, buf: &mut [u8]) -> Option<usize> {
    if fmt != b"%Y%m%d%H%M%S" {
        return None;
    }

    format_strftime_compact_datetime(
        bd.tm_year, bd.tm_mon, bd.tm_mday, bd.tm_hour, bd.tm_min, bd.tm_sec, buf,
    )
}

/// Emits the normalized, locale-independent `%Y%m%d%H%M%S` language.
///
/// This is the compact representation of the same closed field domain as
/// [`format_strftime_numeric_datetime`]. Callers retain the general formatter
/// as the fallback for non-normalized fields.
#[inline]
pub fn format_strftime_compact_datetime(
    tm_year: i32,
    month: i32,
    day: i32,
    hour: i32,
    minute: i32,
    second: i32,
    buf: &mut [u8],
) -> Option<usize> {
    let year = tm_year as i64 + 1900;
    if !(1000..=9999).contains(&year)
        || !(0..=11).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }

    const OUT_LEN: usize = 14;
    if buf.len() <= OUT_LEN {
        return Some(0);
    }

    let year = year as u32;
    buf[0] = b'0' + ((year / 1000) % 10) as u8;
    buf[1] = b'0' + ((year / 100) % 10) as u8;
    buf[2] = b'0' + ((year / 10) % 10) as u8;
    buf[3] = b'0' + (year % 10) as u8;
    write_two_digits(&mut buf[4..6], (month + 1) as u32);
    write_two_digits(&mut buf[6..8], day as u32);
    write_two_digits(&mut buf[8..10], hour as u32);
    write_two_digits(&mut buf[10..12], minute as u32);
    write_two_digits(&mut buf[12..14], second as u32);
    buf[OUT_LEN] = 0;
    Some(OUT_LEN)
}

/// Formats the locale-independent fixed-width numeric subset without entering
/// the general flag/modifier parser. The first pass proves that the format has
/// at least one numeric directive, every directive is supported, every
/// referenced field is in the fixed-width domain, and the complete output fits
/// before the second pass writes a byte.
#[inline(never)]
fn format_strftime_simple_numeric(
    fmt: &[u8],
    bd: &BrokenDownTime,
    buf: &mut [u8],
) -> Option<usize> {
    let mut out_len = 0usize;
    let mut has_numeric = false;
    let mut i = 0usize;

    while i < fmt.len() {
        if fmt[i] != b'%' {
            out_len = out_len.checked_add(1)?;
            i += 1;
            continue;
        }

        i += 1;
        let specifier = *fmt.get(i)?;
        let width = match specifier {
            b'%' => 1,
            b'Y' => {
                has_numeric = true;
                let year = bd.tm_year as i64 + 1900;
                if !(1000..=9999).contains(&year) {
                    return None;
                }
                4
            }
            b'm' => {
                has_numeric = true;
                if !(0..=11).contains(&bd.tm_mon) {
                    return None;
                }
                2
            }
            b'd' => {
                has_numeric = true;
                if !(1..=31).contains(&bd.tm_mday) {
                    return None;
                }
                2
            }
            b'H' => {
                has_numeric = true;
                if !(0..=23).contains(&bd.tm_hour) {
                    return None;
                }
                2
            }
            b'M' => {
                has_numeric = true;
                if !(0..=59).contains(&bd.tm_min) {
                    return None;
                }
                2
            }
            b'S' => {
                has_numeric = true;
                if !(0..=60).contains(&bd.tm_sec) {
                    return None;
                }
                2
            }
            _ => return None,
        };
        out_len = out_len.checked_add(width)?;
        i += 1;
    }

    if !has_numeric {
        return None;
    }

    if buf.len() <= out_len {
        return Some(0);
    }

    let mut pos = 0usize;
    i = 0;
    while i < fmt.len() {
        if fmt[i] != b'%' {
            buf[pos] = fmt[i];
            pos += 1;
            i += 1;
            continue;
        }

        i += 1;
        match fmt[i] {
            b'%' => {
                buf[pos] = b'%';
                pos += 1;
            }
            b'Y' => {
                let year = (bd.tm_year as i64 + 1900) as u32;
                buf[pos] = b'0' + ((year / 1000) % 10) as u8;
                buf[pos + 1] = b'0' + ((year / 100) % 10) as u8;
                buf[pos + 2] = b'0' + ((year / 10) % 10) as u8;
                buf[pos + 3] = b'0' + (year % 10) as u8;
                pos += 4;
            }
            b'm' => {
                write_two_digits(&mut buf[pos..pos + 2], (bd.tm_mon + 1) as u32);
                pos += 2;
            }
            b'd' => {
                write_two_digits(&mut buf[pos..pos + 2], bd.tm_mday as u32);
                pos += 2;
            }
            b'H' => {
                write_two_digits(&mut buf[pos..pos + 2], bd.tm_hour as u32);
                pos += 2;
            }
            b'M' => {
                write_two_digits(&mut buf[pos..pos + 2], bd.tm_min as u32);
                pos += 2;
            }
            b'S' => {
                write_two_digits(&mut buf[pos..pos + 2], bd.tm_sec as u32);
                pos += 2;
            }
            _ => unreachable!("first pass accepted only simple numeric directives"),
        }
        i += 1;
    }

    debug_assert_eq!(pos, out_len);
    buf[out_len] = 0;
    Some(out_len)
}

#[inline]
fn write_two_digits(dst: &mut [u8], value: u32) {
    debug_assert_eq!(dst.len(), 2);
    debug_assert!(value <= 99);
    dst[0] = b'0' + (value / 10) as u8;
    dst[1] = b'0' + (value % 10) as u8;
}

/// Additional clock IDs accepted by the kernel.
pub const CLOCK_MONOTONIC_RAW: i32 = 4;
pub const CLOCK_REALTIME_COARSE: i32 = 5;
pub const CLOCK_MONOTONIC_COARSE: i32 = 6;
pub const CLOCK_BOOTTIME: i32 = 7;
pub const CLOCK_THREAD_CPUTIME_ID: i32 = 3;

/// Extended clock validity check (accepts all common Linux clock IDs).
#[inline]
pub fn valid_clock_id_extended(clock_id: i32) -> bool {
    matches!(
        clock_id,
        CLOCK_REALTIME
            | CLOCK_MONOTONIC
            | CLOCK_PROCESS_CPUTIME_ID
            | CLOCK_THREAD_CPUTIME_ID
            | CLOCK_MONOTONIC_RAW
            | CLOCK_REALTIME_COARSE
            | CLOCK_MONOTONIC_COARSE
            | CLOCK_BOOTTIME
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_clock_id() {
        assert!(valid_clock_id(CLOCK_REALTIME));
        assert!(valid_clock_id(CLOCK_MONOTONIC));
        assert!(valid_clock_id(CLOCK_PROCESS_CPUTIME_ID));
        assert!(!valid_clock_id(-1));
        assert!(!valid_clock_id(99));
    }

    #[test]
    fn epoch_zero() {
        let t = epoch_to_broken_down(0);
        assert_eq!(t.tm_year, 70); // 1970
        assert_eq!(t.tm_mon, 0); // January
        assert_eq!(t.tm_mday, 1);
        assert_eq!(t.tm_hour, 0);
        assert_eq!(t.tm_min, 0);
        assert_eq!(t.tm_sec, 0);
        assert_eq!(t.tm_wday, 4); // Thursday
        assert_eq!(t.tm_yday, 0);
    }

    #[test]
    fn known_timestamp() {
        // 2024-01-01 00:00:00 UTC = 1704067200
        let t = epoch_to_broken_down(1_704_067_200);
        assert_eq!(t.tm_year, 124); // 2024 - 1900
        assert_eq!(t.tm_mon, 0); // January
        assert_eq!(t.tm_mday, 1);
        assert_eq!(t.tm_hour, 0);
        assert_eq!(t.tm_min, 0);
        assert_eq!(t.tm_sec, 0);
        assert_eq!(t.tm_wday, 1); // Monday
        assert_eq!(t.tm_yday, 0);
    }

    #[test]
    fn leap_year_feb29() {
        // 2024-02-29 12:00:00 UTC = 1709208000
        let t = epoch_to_broken_down(1_709_208_000);
        assert_eq!(t.tm_year, 124);
        assert_eq!(t.tm_mon, 1); // February
        assert_eq!(t.tm_mday, 29);
        assert_eq!(t.tm_hour, 12);
    }

    #[test]
    fn negative_epoch() {
        // 1969-12-31 23:59:59 UTC = -1
        let t = epoch_to_broken_down(-1);
        assert_eq!(t.tm_year, 69); // 1969
        assert_eq!(t.tm_mon, 11); // December
        assert_eq!(t.tm_mday, 31);
        assert_eq!(t.tm_hour, 23);
        assert_eq!(t.tm_min, 59);
        assert_eq!(t.tm_sec, 59);
        assert_eq!(t.tm_wday, 3); // Wednesday
    }

    #[test]
    fn year_2000_boundary() {
        // 2000-01-01 00:00:00 UTC = 946684800
        let t = epoch_to_broken_down(946_684_800);
        assert_eq!(t.tm_year, 100);
        assert_eq!(t.tm_mon, 0);
        assert_eq!(t.tm_mday, 1);
        assert_eq!(t.tm_wday, 6); // Saturday
    }

    #[test]
    fn is_leap_year_check() {
        assert!(is_leap_year(2000));
        assert!(is_leap_year(2024));
        assert!(!is_leap_year(1900));
        assert!(!is_leap_year(2023));
        assert!(is_leap_year(2400));
    }

    #[test]
    fn end_of_year() {
        // 2023-12-31 23:59:59 UTC = 1704067199
        let t = epoch_to_broken_down(1_704_067_199);
        assert_eq!(t.tm_year, 123);
        assert_eq!(t.tm_mon, 11); // December
        assert_eq!(t.tm_mday, 31);
        assert_eq!(t.tm_hour, 23);
        assert_eq!(t.tm_min, 59);
        assert_eq!(t.tm_sec, 59);
        assert_eq!(t.tm_yday, 364);
    }

    // --- broken_down_to_epoch tests ---

    #[test]
    fn roundtrip_epoch_zero() {
        let bd = epoch_to_broken_down(0);
        assert_eq!(broken_down_to_epoch(&bd), 0);
    }

    #[test]
    fn roundtrip_known_timestamp() {
        let ts = 1_704_067_200i64; // 2024-01-01 00:00:00 UTC
        let bd = epoch_to_broken_down(ts);
        assert_eq!(broken_down_to_epoch(&bd), ts);
    }

    #[test]
    fn roundtrip_negative_epoch() {
        let ts = -1i64;
        let bd = epoch_to_broken_down(ts);
        assert_eq!(broken_down_to_epoch(&bd), ts);
    }

    #[test]
    fn roundtrip_leap_year() {
        let ts = 1_709_208_000i64; // 2024-02-29 12:00:00 UTC
        let bd = epoch_to_broken_down(ts);
        assert_eq!(broken_down_to_epoch(&bd), ts);
    }

    #[test]
    fn roundtrip_y2k() {
        let ts = 946_684_800i64; // 2000-01-01 00:00:00 UTC
        let bd = epoch_to_broken_down(ts);
        assert_eq!(broken_down_to_epoch(&bd), ts);
    }

    #[test]
    fn broken_down_to_epoch_normalizes_day_overflow() {
        // January 32 should normalize to February 1
        let bd = BrokenDownTime {
            tm_year: 70, // 1970
            tm_mon: 0,   // January
            tm_mday: 32, // 32nd day = Feb 1
            tm_hour: 0,
            tm_min: 0,
            tm_sec: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: 0,
            tm_gmtoff: 0,
            zone: [0; 16],
            epoch_s: None,
        };
        let epoch = broken_down_to_epoch(&bd);
        let normalized = epoch_to_broken_down(epoch);
        assert_eq!(normalized.tm_mon, 1); // February
        assert_eq!(normalized.tm_mday, 1);
    }

    #[test]
    fn broken_down_to_epoch_normalizes_month_overflow() {
        // Month 13 should normalize to February of next year
        let bd = BrokenDownTime {
            tm_year: 70, // 1970
            tm_mon: 13,  // 14th month = February 1971
            tm_mday: 15,
            tm_hour: 0,
            tm_min: 0,
            tm_sec: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: 0,
            tm_gmtoff: 0,
            zone: [0; 16],
            epoch_s: None,
        };
        let epoch = broken_down_to_epoch(&bd);
        let normalized = epoch_to_broken_down(epoch);
        assert_eq!(normalized.tm_year, 71); // 1971
        assert_eq!(normalized.tm_mon, 1); // February
        assert_eq!(normalized.tm_mday, 15);
    }

    // --- format_asctime tests ---

    #[test]
    fn asctime_epoch_zero() {
        let bd = epoch_to_broken_down(0);
        let mut buf = [0u8; 64];
        let n = format_asctime(&bd, &mut buf);
        assert!(n > 0);
        let s = std::str::from_utf8(&buf[..n]).unwrap();
        assert_eq!(s, "Thu Jan  1 00:00:00 1970\n");
    }

    #[test]
    fn asctime_known_date() {
        let bd = epoch_to_broken_down(1_704_067_200); // 2024-01-01 00:00:00 UTC
        let mut buf = [0u8; 64];
        let n = format_asctime(&bd, &mut buf);
        assert!(n > 0);
        let s = std::str::from_utf8(&buf[..n]).unwrap();
        assert_eq!(s, "Mon Jan  1 00:00:00 2024\n");
    }

    #[test]
    fn asctime_buffer_too_small() {
        let bd = epoch_to_broken_down(0);
        let mut buf = [0u8; 10];
        assert_eq!(format_asctime(&bd, &mut buf), 0);
    }

    // --- difftime tests ---

    #[test]
    fn difftime_basic() {
        assert_eq!(difftime(100, 50), 50.0);
        assert_eq!(difftime(0, 100), -100.0);
        assert_eq!(difftime(0, 0), 0.0);
    }

    // --- valid_clock_id_extended tests ---

    // --- format_strftime tests ---

    #[test]
    fn strftime_iso_date() {
        let bd = epoch_to_broken_down(1_704_067_200); // 2024-01-01 00:00:00 UTC
        let mut buf = [0u8; 64];
        let n = format_strftime(b"%Y-%m-%d", &bd, &mut buf);
        assert_eq!(&buf[..n], b"2024-01-01");
    }

    #[test]
    fn strftime_overflowing_width_fails_cleanly() {
        // Found by fuzz_time: the width parse multiplied past usize::MAX.
        let bd = epoch_to_broken_down(1_704_067_200);
        let mut buf = [0u8; 64];
        for fmt in [
            &b"%99999999999999999999999Y"[..],
            b"%_99999999999999999999999B",
            b"%-99999999999999999999999c",
        ] {
            assert_eq!(format_strftime(fmt, &bd, &mut buf), 0);
        }
        let n = format_strftime(b"%05Y", &bd, &mut buf);
        assert_eq!(&buf[..n], b"02024");
    }

    #[test]
    fn strftime_full_datetime() {
        let bd = epoch_to_broken_down(1_704_067_200);
        let mut buf = [0u8; 64];
        let n = format_strftime(b"%F %T", &bd, &mut buf);
        assert_eq!(&buf[..n], b"2024-01-01 00:00:00");
    }

    #[test]
    fn strftime_c_locale_name_selects_all_states() {
        for (weekday, short, full) in [
            (0, b"Sun".as_slice(), b"Sunday".as_slice()),
            (1, b"Mon".as_slice(), b"Monday".as_slice()),
            (2, b"Tue".as_slice(), b"Tuesday".as_slice()),
            (3, b"Wed".as_slice(), b"Wednesday".as_slice()),
            (4, b"Thu".as_slice(), b"Thursday".as_slice()),
            (5, b"Fri".as_slice(), b"Friday".as_slice()),
            (6, b"Sat".as_slice(), b"Saturday".as_slice()),
        ] {
            assert_eq!(strftime_c_locale_name(b'a', weekday), Some(short));
            assert_eq!(strftime_c_locale_name(b'A', weekday), Some(full));
        }
        for month in 0..=11 {
            assert_eq!(
                strftime_c_locale_name(b'b', month),
                Some(MON_NAMES[month as usize].as_slice())
            );
            assert_eq!(
                strftime_c_locale_name(b'h', month),
                Some(MON_NAMES[month as usize].as_slice())
            );
            assert_eq!(
                strftime_c_locale_name(b'B', month),
                Some(MON_FULL_NAMES[month as usize].as_bytes())
            );
        }
        assert_eq!(strftime_c_locale_name(b'A', -1), Some(b"?".as_slice()));
        assert_eq!(strftime_c_locale_name(b'B', 12), Some(b"?".as_slice()));
        assert_eq!(strftime_c_locale_name(b'Y', 2024), None);
    }

    #[test]
    fn strftime_full_weekday_exact_all_states() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        let expected = [
            b"Sunday".as_slice(),
            b"Monday",
            b"Tuesday",
            b"Wednesday",
            b"Thursday",
            b"Friday",
            b"Saturday",
        ];
        for (wday, name) in expected.into_iter().enumerate() {
            bd.tm_wday = wday as i32;
            let mut buf = [0x55u8; 16];
            let n = format_strftime(b"%A", &bd, &mut buf);
            assert_eq!(n, name.len());
            assert_eq!(&buf[..n], name);
            assert_eq!(buf[n], 0);
        }
    }

    #[test]
    fn strftime_full_weekday_preserves_malformed_and_short_buffer_atomicity() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        bd.tm_wday = -1;
        let mut malformed = [0x55u8; 2];
        assert_eq!(format_strftime(b"%A", &bd, &mut malformed), 1);
        assert_eq!(&malformed, b"?\0");

        bd.tm_wday = 3;
        let mut short = [0x55u8; 5];
        assert_eq!(format_strftime(b"%A", &bd, &mut short), 0);
        assert_eq!(&short, b"UUUUU");
    }

    #[test]
    fn strftime_full_month_exact_all_states_and_boundaries() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        let expected = [
            b"January".as_slice(),
            b"February",
            b"March",
            b"April",
            b"May",
            b"June",
            b"July",
            b"August",
            b"September",
            b"October",
            b"November",
            b"December",
        ];
        for (month, name) in expected.into_iter().enumerate() {
            bd.tm_mon = month as i32;
            let mut buf = [0x55u8; 16];
            let n = format_strftime(b"%B", &bd, &mut buf);
            assert_eq!(n, name.len());
            assert_eq!(&buf[..n], name);
            assert_eq!(buf[n], 0);
        }

        bd.tm_mon = 12;
        let mut malformed = [0x55u8; 2];
        assert_eq!(format_strftime(b"%B", &bd, &mut malformed), 1);
        assert_eq!(&malformed, b"?\0");

        bd.tm_mon = 8;
        let mut short = [0x55u8; 5];
        assert_eq!(format_strftime(b"%B", &bd, &mut short), 0);
        assert_eq!(&short, b"UUUUU");
    }

    #[test]
    fn strftime_abbrev_month_exact_all_states_and_boundaries() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        let expected = [
            b"Jan".as_slice(),
            b"Feb",
            b"Mar",
            b"Apr",
            b"May",
            b"Jun",
            b"Jul",
            b"Aug",
            b"Sep",
            b"Oct",
            b"Nov",
            b"Dec",
        ];
        for (month, name) in expected.into_iter().enumerate() {
            bd.tm_mon = month as i32;
            let mut buf = [0x55u8; 4];
            let n = format_strftime(b"%b", &bd, &mut buf);
            assert_eq!(n, name.len());
            assert_eq!(&buf[..n], name);
            assert_eq!(buf[n], 0);
        }

        bd.tm_mon = -1;
        let mut malformed = [0x55u8; 2];
        assert_eq!(format_strftime(b"%b", &bd, &mut malformed), 1);
        assert_eq!(&malformed, b"?\0");

        bd.tm_mon = 8;
        let mut short = [0x55u8; 3];
        assert_eq!(format_strftime(b"%b", &bd, &mut short), 0);
        assert_eq!(&short, b"UUU");
    }

    #[test]
    fn strftime_rfc3164_exact_boundary_product_and_capacity_boundaries() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        let months = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        for (month, month_name) in months.into_iter().enumerate() {
            for day in [1, 9, 10, 31] {
                for hour in [0, 23] {
                    for minute in [0, 59] {
                        for second in [0, 59, 60] {
                            bd.tm_mon = month as i32;
                            bd.tm_mday = day;
                            bd.tm_hour = hour;
                            bd.tm_min = minute;
                            bd.tm_sec = second;
                            let mut buf = [0x55u8; 16];
                            let n = format_strftime(b"%b %e %H:%M:%S", &bd, &mut buf);
                            let expected =
                                format!("{month_name} {day:>2} {hour:02}:{minute:02}:{second:02}");
                            assert_eq!(n, 15);
                            assert_eq!(&buf[..n], expected.as_bytes());
                            assert_eq!(buf[n], 0);
                        }
                    }
                }
            }
        }

        bd.tm_mon = 0;
        bd.tm_mday = 1;
        bd.tm_hour = 0;
        bd.tm_min = 0;
        bd.tm_sec = 0;
        let expected = b"Jan  1 00:00:00";
        let mut direct_short = [0x55u8; 15];
        assert_eq!(
            format_strftime_rfc3164(
                b"%b %e %H:%M:%S",
                bd.tm_mon,
                bd.tm_mday,
                bd.tm_hour,
                bd.tm_min,
                bd.tm_sec,
                &mut direct_short,
            ),
            None
        );
        assert_eq!(direct_short, [0x55; 15]);
        for capacity in 0usize..=15 {
            let mut buf = [0x55u8; 16];
            let n = format_strftime(b"%b %e %H:%M:%S", &bd, &mut buf[..capacity]);
            assert_eq!(n, 0);
            let prefix_len = capacity.saturating_sub(1);
            assert_eq!(&buf[..prefix_len], &expected[..prefix_len]);
            assert!(buf[prefix_len..].iter().all(|byte| *byte == 0x55));
        }
    }

    #[test]
    fn strftime_rfc3164_nonexact_and_malformed_inputs_fall_back() {
        let mut buf = [0x55u8; 64];
        for format in [
            b"[%b %e %H:%M:%S]".as_slice(),
            b"%h %e %H:%M:%S",
            b"%b %d %H:%M:%S",
            b"%b %e %H:%M:%S ",
        ] {
            assert_eq!(
                format_strftime_rfc3164(format, 0, 1, 0, 0, 0, &mut buf),
                None
            );
        }
        for (month, day, hour, minute, second) in [
            (-1, 1, 0, 0, 0),
            (12, 1, 0, 0, 0),
            (0, 0, 0, 0, 0),
            (0, 32, 0, 0, 0),
            (0, 1, -1, 0, 0),
            (0, 1, 24, 0, 0),
            (0, 1, 0, -1, 0),
            (0, 1, 0, 60, 0),
            (0, 1, 0, 0, -1),
            (0, 1, 0, 0, 61),
        ] {
            assert_eq!(
                format_strftime_rfc3164(
                    b"%b %e %H:%M:%S",
                    month,
                    day,
                    hour,
                    minute,
                    second,
                    &mut buf,
                ),
                None
            );
        }

        let mut bd = epoch_to_broken_down(1_704_067_200);
        bd.tm_hour = 99;
        let n = format_strftime(b"%b %e %H:%M:%S", &bd, &mut buf);
        assert_eq!(&buf[..n], b"Jan  1 99:00:00");
    }

    #[test]
    fn strftime_http_date_exact_boundary_product_and_capacity_boundaries() {
        let mut bd = epoch_to_broken_down(1_700_000_000);
        let weekdays = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        let months = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        for (weekday, weekday_name) in weekdays.into_iter().enumerate() {
            for (month, month_name) in months.into_iter().enumerate() {
                for day in [1, 9, 10, 31] {
                    for year in [1000, 9999] {
                        for hour in [0, 23] {
                            for minute in [0, 59] {
                                for second in [0, 59, 60] {
                                    bd.tm_wday = weekday as i32;
                                    bd.tm_mday = day;
                                    bd.tm_mon = month as i32;
                                    bd.tm_year = year - 1900;
                                    bd.tm_hour = hour;
                                    bd.tm_min = minute;
                                    bd.tm_sec = second;
                                    let mut buf = [0x55u8; 30];
                                    let n = format_strftime(
                                        b"%a, %d %b %Y %H:%M:%S GMT",
                                        &bd,
                                        &mut buf,
                                    );
                                    let expected = format!(
                                        "{weekday_name}, {day:02} {month_name} {year:04} \
                                         {hour:02}:{minute:02}:{second:02} GMT"
                                    );
                                    assert_eq!(n, 29);
                                    assert_eq!(&buf[..n], expected.as_bytes());
                                    assert_eq!(buf[n], 0);
                                }
                            }
                        }
                    }
                }
            }
        }

        bd.tm_wday = 2;
        bd.tm_mday = 14;
        bd.tm_mon = 10;
        bd.tm_year = 123;
        bd.tm_hour = 22;
        bd.tm_min = 13;
        bd.tm_sec = 20;
        let expected = b"Tue, 14 Nov 2023 22:13:20 GMT";
        let mut direct_short = [0x55u8; 29];
        assert_eq!(
            format_strftime_http_date(
                b"%a, %d %b %Y %H:%M:%S GMT",
                bd.tm_wday,
                bd.tm_mday,
                bd.tm_mon,
                bd.tm_year,
                bd.tm_hour,
                bd.tm_min,
                bd.tm_sec,
                &mut direct_short,
            ),
            None
        );
        assert_eq!(direct_short, [0x55; 29]);
        for capacity in 0usize..=29 {
            let mut buf = [0x55u8; 30];
            let n = format_strftime(b"%a, %d %b %Y %H:%M:%S GMT", &bd, &mut buf[..capacity]);
            assert_eq!(n, 0);
            let prefix_len = capacity.saturating_sub(1);
            assert_eq!(&buf[..prefix_len], &expected[..prefix_len]);
            assert!(buf[prefix_len..].iter().all(|byte| *byte == 0x55));
        }
    }

    #[test]
    fn strftime_http_date_nonexact_and_malformed_inputs_fall_back() {
        let mut buf = [0x55u8; 64];
        for format in [
            b"[%a, %d %b %Y %H:%M:%S GMT]".as_slice(),
            b"%A, %d %b %Y %H:%M:%S GMT",
            b"%a, %e %b %Y %H:%M:%S GMT",
            b"%a, %d %b %Y %H:%M:%S UTC",
        ] {
            assert_eq!(
                format_strftime_http_date(format, 2, 14, 10, 123, 22, 13, 20, &mut buf),
                None
            );
        }
        for (weekday, day, month, year, hour, minute, second) in [
            (-1, 14, 10, 123, 22, 13, 20),
            (7, 14, 10, 123, 22, 13, 20),
            (2, 0, 10, 123, 22, 13, 20),
            (2, 32, 10, 123, 22, 13, 20),
            (2, 14, -1, 123, 22, 13, 20),
            (2, 14, 12, 123, 22, 13, 20),
            (2, 14, 10, -901, 22, 13, 20),
            (2, 14, 10, 8100, 22, 13, 20),
            (2, 14, 10, 123, -1, 13, 20),
            (2, 14, 10, 123, 24, 13, 20),
            (2, 14, 10, 123, 22, -1, 20),
            (2, 14, 10, 123, 22, 60, 20),
            (2, 14, 10, 123, 22, 13, -1),
            (2, 14, 10, 123, 22, 13, 61),
        ] {
            assert_eq!(
                format_strftime_http_date(
                    b"%a, %d %b %Y %H:%M:%S GMT",
                    weekday,
                    day,
                    month,
                    year,
                    hour,
                    minute,
                    second,
                    &mut buf,
                ),
                None
            );
        }

        let mut bd = epoch_to_broken_down(1_700_000_000);
        bd.tm_hour = 99;
        let n = format_strftime(b"%a, %d %b %Y %H:%M:%S GMT", &bd, &mut buf);
        assert_eq!(&buf[..n], b"Tue, 14 Nov 2023 99:13:20 GMT");
    }

    #[test]
    fn strftime_c_locale_datetime_exact_and_fallback_boundaries() {
        let mut bd = epoch_to_broken_down(1_700_000_000);
        bd.tm_wday = 2;
        bd.tm_mon = 10;
        bd.tm_mday = 14;
        bd.tm_year = 123;
        bd.tm_hour = 22;
        bd.tm_min = 13;
        bd.tm_sec = 20;
        let expected = b"Tue Nov 14 22:13:20 2023";

        let mut buf = [0x55u8; 25];
        assert_eq!(format_strftime(b"%c", &bd, &mut buf), 24);
        assert_eq!(&buf[..24], expected);
        assert_eq!(buf[24], 0);

        let mut direct_short = [0x55u8; 24];
        assert_eq!(
            format_strftime_c_locale_datetime(
                bd.tm_wday,
                bd.tm_mon,
                bd.tm_mday,
                bd.tm_year,
                bd.tm_hour,
                bd.tm_min,
                bd.tm_sec,
                &mut direct_short,
            ),
            None
        );
        assert_eq!(direct_short, [0x55; 24]);
        for capacity in 0usize..=24 {
            let mut short = [0x55u8; 25];
            assert_eq!(format_strftime(b"%c", &bd, &mut short[..capacity]), 0);
            let prefix_len = capacity.saturating_sub(1);
            assert_eq!(&short[..prefix_len], &expected[..prefix_len]);
            assert!(short[prefix_len..].iter().all(|byte| *byte == 0x55));
        }

        for (weekday, month, day, year, hour, minute, second) in [
            (-1, 10, 14, 123, 22, 13, 20),
            (7, 10, 14, 123, 22, 13, 20),
            (2, -1, 14, 123, 22, 13, 20),
            (2, 12, 14, 123, 22, 13, 20),
            (2, 10, 0, 123, 22, 13, 20),
            (2, 10, 32, 123, 22, 13, 20),
            (2, 10, 14, -901, 22, 13, 20),
            (2, 10, 14, 8100, 22, 13, 20),
            (2, 10, 14, 123, -1, 13, 20),
            (2, 10, 14, 123, 24, 13, 20),
            (2, 10, 14, 123, 22, -1, 20),
            (2, 10, 14, 123, 22, 60, 20),
            (2, 10, 14, 123, 22, 13, -1),
            (2, 10, 14, 123, 22, 13, 61),
        ] {
            assert_eq!(
                format_strftime_c_locale_datetime(
                    weekday, month, day, year, hour, minute, second, &mut buf,
                ),
                None
            );
        }
    }

    #[test]
    fn strftime_day_of_year_exact_all_states_and_boundaries() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        for yday in 0..=365 {
            bd.tm_yday = yday;
            let mut buf = [0x55u8; 4];
            let n = format_strftime(b"%j", &bd, &mut buf);
            let day = yday + 1;
            assert_eq!(n, 3);
            assert_eq!(buf[0], b'0' + (day / 100) as u8);
            assert_eq!(buf[1], b'0' + ((day / 10) % 10) as u8);
            assert_eq!(buf[2], b'0' + (day % 10) as u8);
            assert_eq!(buf[3], 0);
        }

        let mut short = [0x55u8; 3];
        assert_eq!(format_strftime(b"%j", &bd, &mut short), 0);
        assert_eq!(short, [0x55u8; 3]);
        assert_eq!(format_strftime_day_of_year(-1, &mut short), None);
        assert_eq!(format_strftime_day_of_year(366, &mut short), None);
    }

    #[test]
    fn strftime_numeric_19_exact_fit() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        bd.tm_hour = 14;
        bd.tm_min = 30;
        bd.tm_sec = 45;
        let mut buf = [0x55u8; 20];
        let n = format_strftime(b"%Y-%m-%d %H:%M:%S", &bd, &mut buf);

        assert_eq!(n, 19);
        assert_eq!(&buf[..19], b"2024-01-01 14:30:45");
        assert_eq!(buf[19], 0);
    }

    #[test]
    fn strftime_compact_14_exact_fit() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        bd.tm_hour = 14;
        bd.tm_min = 30;
        bd.tm_sec = 45;
        let mut buf = [0x55u8; 15];
        let n = format_strftime(b"%Y%m%d%H%M%S", &bd, &mut buf);

        assert_eq!(n, 14);
        assert_eq!(&buf[..14], b"20240101143045");
        assert_eq!(buf[14], 0);
    }

    #[test]
    fn strftime_dmy_exact_fit() {
        let bd = epoch_to_broken_down(1_704_067_200);
        let mut buf = [0x55u8; 11];
        let n = format_strftime(b"%d/%m/%Y", &bd, &mut buf);

        assert_eq!(n, 10);
        assert_eq!(&buf[..10], b"01/01/2024");
        assert_eq!(buf[10], 0);
    }

    #[test]
    fn strftime_mdy_exact_fit() {
        let bd = epoch_to_broken_down(1_704_067_200);
        let mut buf = [0x55u8; 11];
        let n = format_strftime(b"%m/%d/%Y", &bd, &mut buf);

        assert_eq!(n, 10);
        assert_eq!(&buf[..10], b"01/01/2024");
        assert_eq!(buf[10], 0);
    }

    #[test]
    fn strftime_hms_fast_path_exact_fit() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        bd.tm_hour = 14;
        bd.tm_min = 30;
        bd.tm_sec = 45;
        let mut buf = [0x55u8; 9];
        let n = format_strftime(b"%H:%M:%S", &bd, &mut buf);

        assert_eq!(n, 8);
        assert_eq!(&buf[..8], b"14:30:45");
        assert_eq!(buf[8], 0);
    }

    #[test]
    fn strftime_hms_fast_path_buffer_too_small() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        bd.tm_hour = 14;
        bd.tm_min = 30;
        bd.tm_sec = 45;
        let mut buf = [0x55u8; 8];
        let n = format_strftime(b"%H:%M:%S", &bd, &mut buf);

        assert_eq!(n, 0);
        assert_eq!(buf, [0x55u8; 8]);
    }

    #[test]
    fn strftime_hms_fast_path_invalid_fields_fall_back() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        bd.tm_hour = 99;
        bd.tm_min = 30;
        bd.tm_sec = 45;
        let mut buf = [0u8; 64];
        let n = format_strftime(b"%H:%M:%S", &bd, &mut buf);

        assert_eq!(&buf[..n], b"99:30:45");
    }

    #[test]
    fn strftime_hm_fast_path_exact_fit() {
        let mut buf = [0x55u8; 6];

        assert_eq!(format_strftime_hm_time(0, 59, &mut buf), Some(5));
        assert_eq!(&buf, b"00:59\0");
    }

    #[test]
    fn strftime_hm_fast_path_rejects_non_normalized_fields() {
        let mut buf = [0x55u8; 6];

        assert_eq!(format_strftime_hm_time(24, 0, &mut buf), None);
        assert_eq!(format_strftime_hm_time(0, 60, &mut buf), None);
        assert_eq!(buf, [0x55u8; 6]);
    }

    #[test]
    fn strftime_simple_numeric_mixed_format() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        bd.tm_hour = 14;
        bd.tm_min = 30;
        bd.tm_sec = 45;
        let mut buf = [0x55u8; 64];
        let n = format_strftime(b"%H:%M %Y/%m/%d %% %S", &bd, &mut buf);

        assert_eq!(&buf[..n], b"14:30 2024/01/01 % 45");
        assert_eq!(buf[n], 0);
    }

    #[test]
    fn strftime_simple_numeric_hm_exact_fit() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        bd.tm_year = i32::MAX;
        bd.tm_mon = i32::MIN;
        bd.tm_mday = i32::MAX;
        bd.tm_hour = 14;
        bd.tm_min = 30;
        bd.tm_sec = i32::MAX;
        let mut buf = [0x55u8; 6];

        assert_eq!(
            format_strftime_simple_numeric(b"%H:%M", &bd, &mut buf),
            Some(5)
        );
        assert_eq!(&buf, b"14:30\0");
    }

    #[test]
    fn strftime_simple_numeric_too_small_does_not_write() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        bd.tm_hour = 14;
        bd.tm_min = 30;
        let mut buf = [0x55u8; 5];

        assert_eq!(
            format_strftime_simple_numeric(b"%H:%M", &bd, &mut buf),
            Some(0)
        );
        assert_eq!(buf, [0x55u8; 5]);
    }

    #[test]
    fn strftime_simple_numeric_rejects_before_writing() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        bd.tm_hour = 14;
        bd.tm_min = 30;
        let mut buf = [0x55u8; 32];

        assert_eq!(
            format_strftime_simple_numeric(b"prefix %H:%M %A", &bd, &mut buf),
            None
        );
        assert_eq!(buf, [0x55u8; 32]);

        bd.tm_hour = 99;
        assert_eq!(
            format_strftime_simple_numeric(b"prefix %H:%M", &bd, &mut buf),
            None
        );
        assert_eq!(buf, [0x55u8; 32]);

        for fmt in [
            b"prefix %H:%M %".as_slice(),
            b"prefix %H:%M %-H".as_slice(),
            b"prefix %H:%M %0H".as_slice(),
            b"prefix %H:%M %OH".as_slice(),
        ] {
            bd.tm_hour = 14;
            assert_eq!(format_strftime_simple_numeric(fmt, &bd, &mut buf), None);
            assert_eq!(buf, [0x55u8; 32]);
        }
    }

    #[test]
    fn strftime_simple_numeric_preserves_literal_routing() {
        let bd = epoch_to_broken_down(1_704_067_200);
        let mut buf = [0x55u8; 8];

        assert_eq!(format_strftime_simple_numeric(b"", &bd, &mut buf), None);
        assert_eq!(format_strftime_simple_numeric(b"text", &bd, &mut buf), None);
        assert_eq!(format_strftime_simple_numeric(b"%%Y", &bd, &mut buf), None);
        assert_eq!(buf, [0x55u8; 8]);

        assert_eq!(
            format_strftime_simple_numeric(b"%%%Y", &bd, &mut buf),
            Some(5)
        );
        assert_eq!(&buf[..6], b"%2024\0");
    }

    #[test]
    fn strftime_simple_numeric_invalid_fields_fall_back() {
        let mut bd = epoch_to_broken_down(1_704_067_200);
        bd.tm_hour = 99;
        bd.tm_min = 30;
        let mut buf = [0u8; 64];
        let n = format_strftime(b"%H:%M", &bd, &mut buf);

        assert_eq!(&buf[..n], b"99:30");
    }

    #[test]
    fn strftime_12h_ampm() {
        // 2024-01-01 15:30:45 UTC = 1704067200 + 15*3600 + 30*60 + 45 = 1704123045
        let bd = epoch_to_broken_down(1_704_123_045);
        let mut buf = [0u8; 64];
        let n = format_strftime(b"%I:%M:%S %p", &bd, &mut buf);
        assert_eq!(&buf[..n], b"03:30:45 PM");
    }

    #[test]
    fn strftime_day_of_year() {
        // Feb 15, 2024 = day 46
        let bd = epoch_to_broken_down(1_708_041_600); // 2024-02-16 00:00:00
        let mut buf = [0u8; 64];
        let n = format_strftime(b"%j", &bd, &mut buf);
        assert_eq!(&buf[..n], b"047"); // Feb 16 = day 47
    }

    #[test]
    fn strftime_percent_literal() {
        let bd = epoch_to_broken_down(0);
        let mut buf = [0u8; 64];
        let n = format_strftime(b"100%%", &bd, &mut buf);
        assert_eq!(&buf[..n], b"100%");
    }

    #[test]
    fn strftime_trailing_percent_is_literal() {
        // glibc outputs a trailing '%' literally (no conversion specifier follows).
        let bd = epoch_to_broken_down(0);
        let mut buf = [0u8; 64];
        let n = format_strftime(b"foo%", &bd, &mut buf);
        assert_eq!(&buf[..n], b"foo%");

        // Same for trailing '%-' (flag but no conversion)
        let n = format_strftime(b"bar%-", &bd, &mut buf);
        assert_eq!(&buf[..n], b"bar%-");
    }

    #[test]
    fn strftime_epoch_seconds() {
        let bd = epoch_to_broken_down(1_704_067_200);
        let mut buf = [0u8; 64];
        let n = format_strftime(b"%s", &bd, &mut buf);
        assert_eq!(&buf[..n], b"1704067200");
    }

    #[test]
    fn strftime_century_floors_for_negative_years() {
        // %C floors year/100 (glibc behavior): year -50 -> -1, -101 -> -2.
        let mut bd = epoch_to_broken_down(0);
        let mut buf = [0u8; 64];

        bd.tm_year = -1950; // year -50
        let n = format_strftime(b"%C", &bd, &mut buf);
        assert_eq!(&buf[..n], b"-1");

        bd.tm_year = -2001; // year -101
        let n = format_strftime(b"%C", &bd, &mut buf);
        assert_eq!(&buf[..n], b"-2");

        bd.tm_year = 100; // year 2000
        let n = format_strftime(b"%C", &bd, &mut buf);
        assert_eq!(&buf[..n], b"20");
    }

    #[test]
    fn strftime_zone_name() {
        // %Z echoes bd.zone when set; falls back to "UTC" (fl's only timezone)
        // when unset. The ABI layer fills bd.zone from the caller's tm_zone.
        let mut bd = epoch_to_broken_down(1_704_067_200);
        let mut buf = [0u8; 64];
        let n = format_strftime(b"%Z", &bd, &mut buf);
        assert_eq!(&buf[..n], b"UTC", "unset zone falls back to UTC");

        bd.zone[..3].copy_from_slice(b"GMT");
        let n = format_strftime(b"%Z", &bd, &mut buf);
        assert_eq!(&buf[..n], b"GMT", "set zone is echoed");

        bd.zone = [0; 16];
        bd.zone[..3].copy_from_slice(b"PST");
        let n = format_strftime(b"%Z", &bd, &mut buf);
        assert_eq!(&buf[..n], b"PST");
    }

    #[test]
    fn strftime_weekday_names() {
        let bd = epoch_to_broken_down(1_704_067_200); // Monday
        let mut buf = [0u8; 64];
        let n = format_strftime(b"%a %A", &bd, &mut buf);
        assert_eq!(&buf[..n], b"Mon Monday");
    }

    #[test]
    fn strftime_month_names() {
        let bd = epoch_to_broken_down(1_704_067_200); // January
        let mut buf = [0u8; 64];
        let n = format_strftime(b"%b %B", &bd, &mut buf);
        assert_eq!(&buf[..n], b"Jan January");
    }

    #[test]
    fn strftime_buffer_too_small_returns_zero() {
        let bd = epoch_to_broken_down(0);
        let mut buf = [0u8; 3];
        let n = format_strftime(b"%Y-%m-%d", &bd, &mut buf);
        assert_eq!(n, 0);
    }

    #[test]
    fn strftime_iso_week() {
        // 2024-01-01 is Monday of ISO week 1
        let bd = epoch_to_broken_down(1_704_067_200);
        let mut buf = [0u8; 64];
        let n = format_strftime(b"%G-W%V-%u", &bd, &mut buf);
        assert_eq!(&buf[..n], b"2024-W01-1");
    }

    #[test]
    fn strftime_iso_week_year_boundary() {
        // Jan 1, 2021 is a Friday - belongs to ISO week 53 of 2020
        // (ISO year differs from calendar year)
        let mut bd = BrokenDownTime {
            tm_year: 121, // 2021
            tm_mon: 0,    // January
            tm_mday: 1,
            tm_wday: 5, // Friday
            tm_yday: 0,
            ..Default::default()
        };
        let mut buf = [0u8; 64];
        let n = format_strftime(b"%G-W%V-%u", &bd, &mut buf);
        assert_eq!(&buf[..n], b"2020-W53-5");

        // Dec 31, 2020 is Thursday - ISO week 53 of 2020
        bd.tm_year = 120; // 2020
        bd.tm_mon = 11; // December
        bd.tm_mday = 31;
        bd.tm_wday = 4; // Thursday
        bd.tm_yday = 365; // leap year
        let n = format_strftime(b"%G-W%V-%u", &bd, &mut buf);
        assert_eq!(&buf[..n], b"2020-W53-4");
    }

    #[test]
    fn strftime_newline_and_tab() {
        let bd = epoch_to_broken_down(0);
        let mut buf = [0u8; 64];
        let n = format_strftime(b"a%nb%tc", &bd, &mut buf);
        assert_eq!(&buf[..n], b"a\nb\tc");
    }

    #[test]
    fn strftime_padding_modifiers() {
        // March 5, 2025 14:30:45 (mday=5 tests padding)
        let mut bd = BrokenDownTime {
            tm_year: 125, // 2025
            tm_mon: 2,    // March
            tm_mday: 5,
            tm_hour: 14,
            tm_min: 30,
            tm_sec: 45,
            tm_wday: 3, // Wednesday
            tm_yday: 63,
            ..Default::default()
        };

        let mut buf = [0u8; 64];

        // %d default is zero-padded
        let n = format_strftime(b"%d", &bd, &mut buf);
        assert_eq!(&buf[..n], b"05");

        // %-d no padding
        let n = format_strftime(b"%-d", &bd, &mut buf);
        assert_eq!(&buf[..n], b"5");

        // %_d space padding
        let n = format_strftime(b"%_d", &bd, &mut buf);
        assert_eq!(&buf[..n], b" 5");

        // %0d explicit zero padding
        let n = format_strftime(b"%0d", &bd, &mut buf);
        assert_eq!(&buf[..n], b"05");

        // %e default is space-padded, %-e removes padding
        let n = format_strftime(b"%e", &bd, &mut buf);
        assert_eq!(&buf[..n], b" 5");
        let n = format_strftime(b"%-e", &bd, &mut buf);
        assert_eq!(&buf[..n], b"5");

        // %H, %M, %S modifiers
        let n = format_strftime(b"%-H:%-M:%-S", &bd, &mut buf);
        assert_eq!(&buf[..n], b"14:30:45"); // all two-digit, no change

        // Test with single-digit hour (9 AM)
        bd.tm_hour = 9;
        let n = format_strftime(b"[%H] [%-H] [%_H]", &bd, &mut buf);
        assert_eq!(&buf[..n], b"[09] [9] [ 9]");

        // Explicit width specifier (glibc extension)
        bd.tm_year = 124; // 2024
        let n = format_strftime(b"%Y", &bd, &mut buf);
        assert_eq!(&buf[..n], b"2024"); // default: no padding
        let n = format_strftime(b"%6Y", &bd, &mut buf);
        assert_eq!(&buf[..n], b"002024"); // width 6, zero-padded
        let n = format_strftime(b"%-6Y", &bd, &mut buf);
        assert_eq!(&buf[..n], b"  2024"); // width 6, space-padded (- suppresses zeros)
        let n = format_strftime(b"%_6Y", &bd, &mut buf);
        assert_eq!(&buf[..n], b"  2024"); // width 6, space-padded
    }

    // --- valid_clock_id_extended tests ---

    #[test]
    fn test_extended_clock_ids() {
        assert!(valid_clock_id_extended(CLOCK_REALTIME));
        assert!(valid_clock_id_extended(CLOCK_MONOTONIC));
        assert!(valid_clock_id_extended(CLOCK_THREAD_CPUTIME_ID));
        assert!(valid_clock_id_extended(CLOCK_MONOTONIC_RAW));
        assert!(valid_clock_id_extended(CLOCK_BOOTTIME));
        assert!(!valid_clock_id_extended(99));
        assert!(!valid_clock_id_extended(-1));
    }

    /// Regression for bd-7rxtm: difftime on full-range i64 inputs
    /// used to overflow the i64 subtraction (e.g. i64::MAX - i64::MIN).
    /// Surfaced via fuzz_time. The fix converts to f64 before
    /// subtracting — matches glibc's behavior.
    #[test]
    fn difftime_does_not_overflow_on_extreme_epochs() {
        let d = difftime(i64::MAX, i64::MIN);
        assert!(
            d.is_finite(),
            "difftime({:x}, {:x}) = {d}",
            i64::MAX,
            i64::MIN
        );
        assert!(d > 0.0);
        let d_inv = difftime(i64::MIN, i64::MAX);
        assert!(d_inv.is_finite());
        assert!(d_inv < 0.0);
        // Antisymmetry at value level.
        assert_eq!(d, -d_inv);
        // Degenerate self-difference.
        assert_eq!(difftime(i64::MAX, i64::MAX), 0.0);
        assert_eq!(difftime(i64::MIN, i64::MIN), 0.0);
    }

    /// Regression for bd-7rxtm: out-of-range BrokenDownTime fields
    /// (which POSIX does not constrain at the API boundary) used to
    /// overflow i32 inside iso_week / %U / %W formatting and panic
    /// with debug_assertions. Surfaced via fuzz_strftime.
    #[test]
    fn format_strftime_does_not_overflow_on_extreme_tm_fields() {
        let bd = BrokenDownTime {
            tm_sec: i32::MIN,
            tm_min: i32::MIN,
            tm_hour: i32::MAX,
            tm_mday: i32::MAX,
            tm_mon: i32::MIN,
            tm_year: 0,
            tm_wday: i32::MAX,
            tm_yday: i32::MIN,
            tm_isdst: 0,
            tm_gmtoff: 0,
            zone: [0; 16],
            epoch_s: None,
        };
        let mut buf = [0u8; 256];
        // Each of the previously-overflowing specifiers must complete
        // without panicking.
        let _ = format_strftime(b"%V", &bd, &mut buf);
        let _ = format_strftime(b"%U", &bd, &mut buf);
        let _ = format_strftime(b"%W", &bd, &mut buf);
        let _ = format_strftime(b"%G", &bd, &mut buf);
        let _ = format_strftime(b"%g", &bd, &mut buf);

        // %m/%D/%F/%x add 1 to tm_mon and %j adds 1 to tm_yday. With the
        // field already at i32::MAX, that `+ 1` overflows i32 unless the
        // arithmetic widens to i64 first. Exercise the max-valued fields
        // explicitly — tm_mon/tm_yday at i32::MIN above already covers the
        // lower bound, but only i32::MAX triggers the +1 overflow.
        let bd_max = BrokenDownTime {
            tm_sec: i32::MAX,
            tm_min: i32::MAX,
            tm_hour: i32::MAX,
            tm_mday: i32::MAX,
            tm_mon: i32::MAX,
            tm_year: 0,
            tm_wday: i32::MAX,
            tm_yday: i32::MAX,
            tm_isdst: 0,
            tm_gmtoff: 0,
            zone: [0; 16],
            epoch_s: None,
        };
        let _ = format_strftime(b"%m", &bd_max, &mut buf);
        let _ = format_strftime(b"%j", &bd_max, &mut buf);
        let _ = format_strftime(b"%D", &bd_max, &mut buf);
        let _ = format_strftime(b"%F", &bd_max, &mut buf);
        let _ = format_strftime(b"%x", &bd_max, &mut buf);
    }

    #[test]
    fn glibc_gmtime_epoch_zero_parity() {
        // glibc: gmtime(0) = 1970-01-01 00:00:00 UTC
        let bd = epoch_to_broken_down(0);
        assert_eq!(bd.tm_year, 70); // 1970 - 1900
        assert_eq!(bd.tm_mon, 0); // January
        assert_eq!(bd.tm_mday, 1);
        assert_eq!(bd.tm_hour, 0);
        assert_eq!(bd.tm_min, 0);
        assert_eq!(bd.tm_sec, 0);
        assert_eq!(bd.tm_wday, 4); // Thursday
        assert_eq!(bd.tm_yday, 0);
    }

    #[test]
    fn glibc_mktime_normalizes_feb30() {
        // glibc: mktime(2024-02-30) normalizes to 2024-03-01
        let bd = BrokenDownTime {
            tm_year: 124, // 2024
            tm_mon: 1,    // February
            tm_mday: 30,  // Invalid for Feb
            tm_hour: 0,
            tm_min: 0,
            tm_sec: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: -1,
            tm_gmtoff: 0,
            zone: [0; 16],
            epoch_s: None,
        };
        // broken_down_to_epoch normalizes and epoch_to_broken_down gives us back
        let epoch = broken_down_to_epoch(&bd);
        let normalized = epoch_to_broken_down(epoch);
        // Feb has 29 days in 2024 (leap year), so Feb 30 → Mar 1
        assert_eq!(normalized.tm_mon, 2); // March
        assert_eq!(normalized.tm_mday, 1);
    }

    #[test]
    fn glibc_strftime_buffer_exact_fit() {
        // glibc: strftime returns length written when buffer is exact size
        let bd = BrokenDownTime {
            tm_year: 126, // 2026
            tm_mon: 4,    // May
            tm_mday: 23,
            tm_hour: 14,
            tm_min: 30,
            tm_sec: 45,
            tm_wday: 5,
            tm_yday: 142,
            tm_isdst: 0,
            tm_gmtoff: 0,
            zone: [0; 16],
            epoch_s: None,
        };
        // "%Y-%m-%d" = "2026-05-23" = 10 chars + NUL = 11 bytes
        let mut buf = [0u8; 11];
        let ret = format_strftime(b"%Y-%m-%d", &bd, &mut buf);
        assert_eq!(ret, 10);
        assert_eq!(&buf[..10], b"2026-05-23");
    }

    #[test]
    fn glibc_clock_id_constants() {
        // CLOCK_* constants must match glibc/Linux values
        assert_eq!(CLOCK_REALTIME, 0);
        assert_eq!(CLOCK_MONOTONIC, 1);
        assert_eq!(CLOCK_PROCESS_CPUTIME_ID, 2);
        assert_eq!(CLOCK_THREAD_CPUTIME_ID, 3);
        assert_eq!(CLOCK_MONOTONIC_RAW, 4);
        assert_eq!(CLOCK_REALTIME_COARSE, 5);
        assert_eq!(CLOCK_MONOTONIC_COARSE, 6);
        assert_eq!(CLOCK_BOOTTIME, 7);
    }
}
