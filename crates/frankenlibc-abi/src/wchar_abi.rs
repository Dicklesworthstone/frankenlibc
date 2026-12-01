//! ABI layer for `<wchar.h>` functions.
//!
//! Handles wide-character (32-bit) string operations.
//! On Linux/glibc, `wchar_t` is 32-bit (UTF-32).
//!
use std::ffi::{c_char, c_int, c_long, c_longlong, c_ulong, c_ulonglong, c_void};
use std::mem::size_of;
use std::simd::{Select, Simd, cmp::SimdPartialEq, cmp::SimdPartialOrd};
use std::sync::{Mutex, OnceLock};

use frankenlibc_core::float128::{BinaryFormat, BinaryParse, RoundingMode};
use frankenlibc_core::stdio::StdioStream;
use frankenlibc_core::stdio::ValueArgKind;
use frankenlibc_core::stdio::printf::{FormatSegment, parse_format_string};
use frankenlibc_membrane::heal::{HealingAction, RepairLogContext, global_healing_policy};
use frankenlibc_membrane::runtime_math::{ApiFamily, MembraneAction};

use crate::errno_abi::set_abi_errno;
use crate::locale_abi::NumericLocale;
use crate::malloc_abi::known_remaining;
use crate::runtime_policy;
use crate::stdio_abi::PrintfArgumentBuffer;
use crate::string_abi::known_remaining_for_write;
use crate::util::{ArtifactHashMap, artifact_hash_map, scan_c_string};

#[inline]
fn repair_enabled(heals_enabled: bool, action: MembraneAction) -> bool {
    heals_enabled || matches!(action, MembraneAction::Repair(_))
}

fn record_truncation(symbol: &'static str, requested: usize, truncated: usize, address: usize) {
    global_healing_policy().record(
        "wide_string",
        symbol,
        &HealingAction::TruncateWithNull {
            requested,
            truncated,
        },
        RepairLogContext::new(0, Some(address)),
    );
}

#[inline]
fn bound_causing_address(
    primary_addr: usize,
    primary_remaining: Option<usize>,
    secondary_addr: Option<usize>,
    secondary_remaining: Option<usize>,
) -> usize {
    match (primary_remaining, secondary_remaining) {
        (None, Some(_)) => secondary_addr.unwrap_or(primary_addr),
        (Some(primary), Some(secondary)) if secondary < primary => {
            secondary_addr.unwrap_or(primary_addr)
        }
        _ => primary_addr,
    }
}

/// Convert byte count to wchar count (assuming 4-byte wchar_t).
fn bytes_to_wchars(bytes: usize) -> usize {
    bytes / 4
}

#[inline]
fn clamp_hardened_dst_bytes(symbol: &'static str, dst: usize, requested: usize) -> usize {
    if runtime_policy::strict_passthrough_active() || !runtime_policy::mode().heals_enabled() {
        return requested;
    }
    match known_remaining_for_write(dst, requested) {
        Some(rem) if rem < requested => {
            global_healing_policy().record(
                "wide_string",
                symbol,
                &HealingAction::ClampSize {
                    requested,
                    clamped: rem,
                },
                RepairLogContext::new(0, Some(dst)),
            );
            rem
        }
        _ => requested,
    }
}

#[inline]
fn clamp_hardened_dst_wchars(symbol: &'static str, dst: usize, requested: usize) -> usize {
    if runtime_policy::strict_passthrough_active() || !runtime_policy::mode().heals_enabled() {
        return requested;
    }
    let req_bytes = requested.saturating_mul(std::mem::size_of::<u32>());
    match known_remaining_for_write(dst, req_bytes).map(bytes_to_wchars) {
        Some(rem) if rem < requested => {
            global_healing_policy().record(
                "wide_string",
                symbol,
                &HealingAction::ClampSize {
                    requested,
                    clamped: rem,
                },
                RepairLogContext::new(0, Some(dst)),
            );
            rem
        }
        _ => requested,
    }
}

unsafe fn bounded_cstr_bytes<'a>(ptr: *const u8) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: ptr is a caller-provided C string; known_remaining limits scans
    // over tracked malloc-backed buffers before they can cross the allocation.
    let (len, terminated) =
        unsafe { scan_c_string(ptr.cast::<c_char>(), known_remaining(ptr as usize)) };
    if !terminated {
        return None;
    }
    // SAFETY: scan_c_string observed len readable bytes before the terminator.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

#[derive(Clone, Copy)]
struct WideMemStreamSync {
    buf_loc: *mut *mut u32,
    size_loc: *mut usize,
    remaining_output: Option<usize>,
}

static WIDE_MEM_STREAMS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

// SAFETY: These raw pointers are only dereferenced while holding the registry
// mutex, and POSIX requires the caller-provided buf/size locations to remain
// valid for the lifetime of the open_wmemstream stream.
unsafe impl Send for WideMemStreamSync {}

fn wide_memstream_registry() -> &'static Mutex<Option<ArtifactHashMap<usize, WideMemStreamSync>>> {
    static REGISTRY: OnceLock<Mutex<Option<ArtifactHashMap<usize, WideMemStreamSync>>>> =
        OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(Some(artifact_hash_map())))
}

#[inline]
fn lock_wide_memstream_registry()
-> std::sync::MutexGuard<'static, Option<ArtifactHashMap<usize, WideMemStreamSync>>> {
    crate::runtime_policy::lock_std_mutex_preserving_errno(wide_memstream_registry())
}

/// A registered swprintf uses the same wide stream as callbacks, with its
/// caller's capacity enforced before output can reach a later directive.
pub(crate) fn limit_open_wmemstream(stream: *mut c_void, capacity: usize) -> bool {
    let id = crate::stdio_abi::stream_id_from_handle(stream);
    let mut guard = lock_wide_memstream_registry();
    let Some(info) = guard.as_mut().and_then(|map| map.get_mut(&id)) else {
        return false;
    };
    info.remaining_output = Some(capacity);
    true
}

/// None means a normal FILE; Some((n, bounded)) describes a wide memory stream
/// and grants at most the requested wide characters.
/// A zero-sized reservation queries the bound without consuming it. Never
/// hold this registry lock while executing an I/O operation or user callback.
pub(crate) fn reserve_wide_output(stream: *mut c_void, requested: usize) -> Option<(usize, bool)> {
    if WIDE_MEM_STREAMS.load(std::sync::atomic::Ordering::Acquire) == 0 {
        return None;
    }
    let id = crate::stdio_abi::stream_id_from_handle(stream);
    let mut guard = lock_wide_memstream_registry();
    let info = guard.as_mut()?.get_mut(&id)?;
    let Some(remaining) = info.remaining_output.as_mut() else {
        return Some((requested, false));
    };
    let granted = requested.min(*remaining);
    *remaining -= granted;
    Some((granted, true))
}

pub(crate) unsafe fn sync_open_wmemstream_to_caller(
    id: usize,
    stream: &mut StdioStream,
    closing: bool,
) -> bool {
    let guard = lock_wide_memstream_registry();
    if let Some(ref map) = *guard
        && let Some(info) = map.get(&id)
    {
        let Some(data) = stream.mem_wide_data() else {
            return true;
        };
        // A flush publishes the current wchar position while preserving an
        // older tail. Closing terminates the returned buffer at that position.
        // No locale conversion is involved, even for non-Unicode wchar values.
        let reported = (stream.offset().max(0) as usize).min(data.len());
        let length = if closing { reported } else { data.len() };
        let Some(alloc_size) = length
            .checked_add(1)
            .and_then(|count| count.checked_mul(size_of::<u32>()))
        else {
            stream.set_error();
            unsafe { set_abi_errno(libc::ENOMEM) };
            return false;
        };
        let buf = unsafe { crate::malloc_abi::raw_alloc(alloc_size) } as *mut u32;
        if buf.is_null() {
            stream.set_error();
            unsafe { set_abi_errno(libc::ENOMEM) };
            return false;
        }
        // SAFETY: the private source and fresh allocation cannot overlap;
        // both cover length initialized wchar elements plus the terminator.
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), buf, length);
            *buf.add(length) = 0;
        }
        let previous = unsafe { *info.buf_loc };
        unsafe {
            *info.buf_loc = buf;
            *info.size_loc = reported;
        }
        if !previous.is_null() {
            unsafe { crate::malloc_abi::raw_free(previous.cast::<c_void>()) };
        }
    }
    true
}

pub(crate) fn unregister_open_wmemstream(id: usize) {
    let mut guard = lock_wide_memstream_registry();
    if let Some(ref mut map) = *guard
        && map.remove(&id).is_some()
    {
        WIDE_MEM_STREAMS.fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

pub(crate) fn fwide_orientation(stream: *mut c_void) -> Option<c_int> {
    let id = crate::stdio_abi::stream_id_from_handle(stream);
    let guard = lock_wide_memstream_registry();
    guard
        .as_ref()
        .and_then(|map| map.contains_key(&id).then_some(1))
}

/// Scan a wide string with an optional hard bound (in elements).
///
/// Returns `(len, terminated)` where:
/// - `len` is the element length before the first NUL or before the bound.
/// - `terminated` indicates whether a NUL wide-char was observed.
unsafe fn scan_w_string(ptr: *const u32, bound: Option<usize>) -> (usize, bool) {
    match bound {
        Some(0) => (0, false),
        Some(limit) => {
            // Page-safe bounded SIMD NUL scan: stops at the first NUL or `limit`
            // without reading across a trailing PROT_NONE guard page.
            let r = unsafe { wide_nul_or_bound(ptr, limit) };
            (r, r < limit)
        }
        None => {
            // Page-safe SIMD NUL scan (aligned-head-mask + 128B min-combine unroll;
            // guard-page proven). 7-17x over the old scalar element loop — and this
            // helper feeds wcsspn/wcscspn/wcspbrk/wcstok + every unbounded wide caller.
            (unsafe { wide_strlen_unbounded(ptr) }, true)
        }
    }
}

unsafe fn scan_known_multibyte_string(ptr: *const std::ffi::c_char) -> Option<usize> {
    let (len, terminated) = unsafe { scan_c_string(ptr, known_remaining(ptr as usize)) };
    if terminated { Some(len) } else { None }
}

unsafe fn scan_known_wide_string(ptr: *const u32) -> Option<usize> {
    let bound = known_remaining(ptr as usize).map(bytes_to_wchars);
    let (len, terminated) = unsafe { scan_w_string(ptr, bound) };
    if terminated { Some(len) } else { None }
}

/// A complete known allocation inside the current page can keep the existing
/// whole-string SIMD path. Foreign and cross-page buffers need output-bounded
/// windows: their unused tail need not be readable.
fn conversion_needs_windows(address: usize) -> bool {
    let page_remaining = WIDE_SCAN_PAGE - (address & (WIDE_SCAN_PAGE - 1));
    known_remaining(address).is_none_or(|remaining| remaining > page_remaining)
}

/// Convert a write-limited multibyte source without an unbounded NUL prescan.
///
/// # Safety
/// The caller supplies live source/cursor/state objects and `len` writable
/// destination elements. Source bytes needed before NUL, error or output
/// exhaustion are readable; `ps` is non-null and holds a valid mbstate_t.
unsafe fn decode_string_windows(
    dst: *mut libc::wchar_t,
    src: *mut *const c_char,
    len: usize,
    ps: *mut c_void,
) -> usize {
    let mut written = 0;
    // SAFETY: source/state objects satisfy the helper's caller contract.
    let mut pending_start = unsafe { *src };
    while written < len {
        // SAFETY: src points to a live cursor; completed conversions return below.
        let current = unsafe { *src };
        let page_remaining = WIDE_SCAN_PAGE - (current as usize & (WIDE_SCAN_PAGE - 1));
        let source_bound = known_remaining(current as usize);
        // One input byte produces at most one wide character. This byte budget
        // cannot reach a later page just to fill unused output slots. A split
        // UTF-8 character resumes through the existing bounded decoder/state.
        let window = page_remaining.min(len - written);
        let window = source_bound.map_or(window, |bound| window.min(bound));
        if window == 0 {
            // SAFETY: errno is the current thread's ABI slot.
            unsafe { set_abi_errno(libc::EILSEQ) };
            return usize::MAX;
        }
        // SAFETY: the bounded scan stays in the current readable page and stops
        // at NUL. Known allocation extents further restrict that window.
        let (bytes, terminated) = unsafe { scan_c_string(current, Some(window)) };
        let readable = bytes + usize::from(terminated);
        // SAFETY: ps is a live non-null state; its first byte is the prefix count.
        let had_pending = unsafe { *ps.cast::<u8>() != 0 };
        if !had_pending {
            pending_start = current;
        }
        // SAFETY: scan established this source window; the destination suffix
        // and explicit state remain live. No implicit-state borrow is nested.
        let count = unsafe { mbsnrtowcs(dst.add(written), src, readable, len - written, ps) };
        // SAFETY: the bounded converter updates this caller-owned cursor.
        let next = unsafe { *src };
        if count == usize::MAX {
            if had_pending && next == current {
                // Internal windows must not move the reported error position
                // into a character whose prefix began in an earlier window.
                // SAFETY: pending_start is a saved cursor into the same input.
                unsafe { *src = pending_start };
            }
            return usize::MAX;
        }
        written += count;
        if next.is_null() || written == len {
            return written;
        }
        // SAFETY: the decoder's private prefix count is at most five bytes.
        let pending = usize::from(unsafe { *ps.cast::<u8>() });
        if pending != 0 && count != 0 {
            // A newly pending character follows a completed character from
            // this window, so all of its prefix bytes belong to this call.
            // SAFETY: these bytes were consumed by the bounded decoder.
            pending_start = unsafe { next.sub(pending) };
        }
        if !terminated && source_bound == Some(readable) {
            // Preserve the tracked-source exhaustion error when more output
            // was requested. Exact output exhaustion returned normally above.
            // SAFETY: errno is the current thread's ABI slot.
            unsafe { set_abi_errno(libc::EILSEQ) };
            return usize::MAX;
        }
    }
    written
}

/// Write-limited wide conversion using the existing whole-character encoder.
///
/// # Safety
/// Source/cursor and `len` destination bytes are live. The source is readable
/// through NUL, an encoding error or the last character needed for the output.
unsafe fn encode_string_windows(
    dst: *mut c_char,
    src: *mut *const libc::wchar_t,
    len: usize,
    ps: *mut c_void,
) -> usize {
    let mut written = 0;
    while written < len {
        // SAFETY: src points to a live cursor; a NUL cursor returns below.
        let current = unsafe { *src };
        let page_remaining = WIDE_SCAN_PAGE - (current as usize & (WIDE_SCAN_PAGE - 1));
        let source_bound = known_remaining(current as usize).map(bytes_to_wchars);
        let window = (page_remaining / std::mem::size_of::<u32>()).min(len - written);
        let window = source_bound.map_or(window, |bound| window.min(bound));
        if window == 0 {
            // SAFETY: errno is the current thread's ABI slot.
            unsafe { set_abi_errno(libc::EILSEQ) };
            return usize::MAX;
        }
        // SAFETY: the bounded NUL scan cannot reach a later page; source
        // alignment and any known allocation extent bound the wide window.
        let (chars, terminated) = unsafe { scan_w_string(current.cast(), Some(window)) };
        let readable = chars + usize::from(terminated);
        // SAFETY: the scan established this readable source window and the
        // output suffix is writable. The encoder never splits a character.
        let count = unsafe { wcsnrtombs(dst.add(written), src, readable, len - written, ps) };
        if count == usize::MAX {
            return usize::MAX;
        }
        written += count;
        // SAFETY: src is the live cursor updated by the bounded encoder.
        let next = unsafe { *src };
        if next.is_null() || written == len {
            return written;
        }
        // A whole character can need more bytes than remain in the output.
        // In that case the encoder stopped before the end of this window.
        // SAFETY: readable elements belong to the scanned source window.
        if next != unsafe { current.add(readable) } {
            return written;
        }
        if !terminated && source_bound == Some(readable) {
            // SAFETY: preserve the tracked-source exhaustion error.
            unsafe { set_abi_errno(libc::EILSEQ) };
            return usize::MAX;
        }
    }
    written
}

unsafe fn bounded_wide_len(ptr: *const u32) -> usize {
    let bound = known_remaining(ptr as usize).map(bytes_to_wchars);
    let (len, _) = unsafe { scan_w_string(ptr, bound) };
    len
}

// ---------------------------------------------------------------------------
// wcslen
// ---------------------------------------------------------------------------

/// Page-safe unbounded SIMD wcslen for raw (untracked) wide strings. Aligned-head-mask
/// (align the u32 pointer down to a 32-byte boundary, mask the head lanes that precede
/// `s`) + an escalated 128-byte (4×8-lane-u32) min-combine unroll. A 32-byte-aligned
/// 8-lane load and a 128-byte-aligned unroll load each stay within one 4 KiB page
/// (32|4096, 128|4096), so no per-chunk page guard is needed — the same discipline as
/// the byte `scan_c_string` None path (guard-page proven). ~7-17x over the scalar loop,
/// parity-to-WIN vs glibc wcslen for >=1024.
#[inline]
unsafe fn wide_strlen_unbounded(s: *const u32) -> usize {
    use std::simd::cmp::SimdOrd;
    let z = Simd::<u32, 8>::splat(0);
    let pb = s as usize;
    let align = (pb & 31) >> 2; // u32 elements before the 32-byte boundary (0..=7)
    // SAFETY: `base` is in the same mapped page as `s` (aligned down ≤ 28 bytes).
    let base = unsafe { s.sub(align) };
    let v0 = Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(base, 8) });
    let m0 = v0.simd_eq(z).to_bitmask() & !((1u64 << align) - 1);
    if m0 != 0 {
        return m0.trailing_zeros() as usize - align;
    }
    let mut i = 8 - align; // s+i is 32-byte (8-u32) aligned
    // 8-lane tier: step 32 B/iter until `s+i` reaches the next 128-byte boundary, then
    // escalate to the 128B min-combine unroll. A short string terminates in this tier
    // before it ever reaches the boundary (each 8-lane load already probes 32 B), so we
    // no longer wait for the old i>=64 (256 B) gate that kept medium strings — the whole
    // 32..256-wchar band — stuck at 32 B/iter and losing to glibc's early 128 B loop.
    // 128-alignment keeps every 128 B window inside one page (128 | 4096), so this is
    // still page-safe for the untracked/unbounded scan.
    while (pb + i * 4) & 127 != 0 {
        // SAFETY: s+i is 32-byte aligned ⇒ the 32-byte window stays in one page.
        let v = Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(s.add(i), 8) });
        let m = v.simd_eq(z).to_bitmask();
        if m != 0 {
            return i + m.trailing_zeros() as usize;
        }
        i += 8;
    }
    loop {
        // SAFETY: s+i is 128-byte aligned ⇒ [i, i+32) (128 bytes) stays in one page.
        let a = Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(s.add(i), 8) });
        let b = Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(s.add(i + 8), 8) });
        let c = Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(s.add(i + 16), 8) });
        let d = Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(s.add(i + 24), 8) });
        if a.simd_min(b).simd_min(c.simd_min(d)).simd_eq(z).any() {
            let ma = a.simd_eq(z).to_bitmask();
            if ma != 0 {
                return i + ma.trailing_zeros() as usize;
            }
            let mb = b.simd_eq(z).to_bitmask();
            if mb != 0 {
                return i + 8 + mb.trailing_zeros() as usize;
            }
            let mc = c.simd_eq(z).to_bitmask();
            if mc != 0 {
                return i + 16 + mc.trailing_zeros() as usize;
            }
            return i + 24 + d.simd_eq(z).to_bitmask().trailing_zeros() as usize;
        }
        i += 32;
    }
}

/// Bounded SIMD wcslen within `limit` wide chars (tracked allocations): reads only within
/// `limit`, so no page guard is needed. Returns the NUL index or `limit`.
#[inline]
unsafe fn wide_strlen_bounded(s: *const u32, limit: usize) -> usize {
    use std::simd::cmp::SimdOrd;
    let z = Simd::<u32, 8>::splat(0);
    let mut i = 0usize;
    while i + 32 <= limit {
        let a = Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(s.add(i), 8) });
        let b = Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(s.add(i + 8), 8) });
        let c = Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(s.add(i + 16), 8) });
        let d = Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(s.add(i + 24), 8) });
        if a.simd_min(b).simd_min(c.simd_min(d)).simd_eq(z).any() {
            for j in 0..32 {
                if unsafe { *s.add(i + j) } == 0 {
                    return i + j;
                }
            }
        }
        i += 32;
    }
    while i + 8 <= limit {
        let v = Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(s.add(i), 8) });
        let m = v.simd_eq(z).to_bitmask();
        if m != 0 {
            return i + m.trailing_zeros() as usize;
        }
        i += 8;
    }
    while i < limit {
        if unsafe { *s.add(i) } == 0 {
            return i;
        }
        i += 1;
    }
    limit
}

/// Fused single-pass wcscpy for raw (untracked, strict-mode) wide strings: copies `src`
/// through its terminating NUL into `dst` in ONE pass, writing exactly `len + 1` wide
/// chars. Replaces the prior two-pass `scan_w_string` + `copy_nonoverlapping` (the copy
/// lowered to the interposed fl `memcpy` symbol — an ABI-entry + membrane call, ~6x
/// glibc at small sizes and ~2x the memory traffic at large). Aligned-load-down +
/// head-mask read discipline (32|4096 keeps each 8-lane read in one page); full NUL-free
/// 8-lane chunks are SIMD-stored, the NUL-containing tail is copied scalar up to and
/// including the NUL, so `dst` receives byte-for-byte the same `len + 1` chars as glibc.
///
/// Bounded wide copy of exactly `count` u32 chars (no NUL scan). 8-lane SIMD store loop +
/// scalar tail — never lowers to the interposed `memcpy` symbol (`copy_to_slice` is a
/// vector store), so an n-bounded wide copy skips the symbol round trip. dst/src disjoint.
///
/// # Safety
/// `src`/`dst` valid for `count` u32 reads/writes and non-overlapping.
#[inline]
unsafe fn wide_copy_n(dst: *mut u32, src: *const u32, count: usize) {
    // Large copies: a wide (u32) copy of `count` elements is byte-for-byte a forward
    // memcpy of `count*4` bytes — and every caller here is disjoint/forward (memcpy
    // semantics), never an overlapping move. For count >= 1024 (>= 4 KiB) delegate to the
    // shared byte-copy primitive, which has the tuned size dispatch (AVX vmovdqu loop for
    // mid-large / rep movsb only >=128 KiB). The inline 8-lane loop below emits only
    // 32 bytes/iter with a single accumulator and lost 1.28-1.66x to glibc's memcpy (==
    // what glibc's wmemcpy calls) from 4 KiB up (measured wmemcpy_ab); the byte primitive
    // brings 64 KiB to parity and 4-16 KiB from ~1.6x to ~1.3x. Below 4 KiB the inline
    // loop stays — it beats the byte primitive's per-call dispatch + small-size floor
    // (raw_overlap_copy is ~2.1x at 256 B). `count*4` cannot overflow for any real buffer.
    if count >= 1024 {
        unsafe {
            crate::string_abi::raw_overlap_copy(dst.cast::<u8>(), src.cast::<u8>(), count * 4)
        };
        return;
    }
    let mut i = 0usize;
    while i + 8 <= count {
        let v = Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(src.add(i), 8) });
        v.copy_to_slice(unsafe { std::slice::from_raw_parts_mut(dst.add(i), 8) });
        i += 8;
    }
    while i < count {
        unsafe { *dst.add(i) = *src.add(i) };
        i += 1;
    }
}

/// Overlap-safe wide move of `count` u32 elements (the C `wmemmove` contract).
///
/// Self-contained so it does NOT route through the `memmove` symbol that
/// `std::ptr::copy` lowers to: in a binary that links frankenlibc, that symbol is
/// frankenlibc's own SIMD `memmove`, whose backward-overlap path was observed to
/// mis-copy the tail of an overlapping wide move under some builds (the
/// `conformance_diff_wcs_copy::wmemmove_overlap` failure; see NEGATIVE_EVIDENCE.md).
/// Here we pick the copy direction explicitly: a forward copy is safe whenever the
/// destination is not ahead of the source within the source extent (disjoint, or
/// dst <= src); otherwise we copy backward element-wise so no element is read after
/// it has been overwritten. Forward runs use the fast wide SIMD copy; the rarer
/// backward-overlap case takes a correct scalar loop.
///
/// # Safety
/// `src`/`dst` must be valid for `count` u32 reads/writes; they may overlap.
#[inline]
unsafe fn wide_move_n(dst: *mut u32, src: *const u32, count: usize) {
    if count == 0 {
        return;
    }
    let d = dst as usize;
    let s = src as usize;
    // dst strictly ahead of src and within [src, src+count) ⇒ forward would clobber
    // not-yet-read source elements. Copy backward (high→low) in that case only.
    if d > s && d < s + count * 4 {
        let mut k = count;
        while k > 0 {
            k -= 1;
            // SAFETY: k < count; both pointers valid for count elements.
            unsafe { *dst.add(k) = *src.add(k) };
        }
    } else {
        // Disjoint or dst behind src ⇒ a forward copy never reads an overwritten
        // element. `wide_copy_n` is forward-only and stays off the memmove symbol.
        unsafe { wide_copy_n(dst, src, count) };
    }
}

/// Copies `n` wide chars (1..=8) with OVERLAPPING power-of-two moves instead of an
/// element-at-a-time loop.
///
/// The two moves rewrite some of the same source data, which is harmless, and
/// together they touch exactly `[0, n)` — that is what makes this usable where a
/// full 8-lane store is not: `wcscpy`'s destination is only guaranteed `len + 1`
/// elements, so a fixed-width store past the terminator would overrun the
/// caller's buffer.
///
/// Deliberately plain `read`/`write` of `[u32; N]` rather than
/// `copy_nonoverlapping`: inside this crate the latter lowers to a CALL to fl's
/// own interposed `memcpy` (measured +46 Ir on this very function), whereas these
/// become inline 16- and 8-byte moves.
///
/// # Safety
/// `n` must be in `1..=8`; `src` must be readable and `dst` writable for `n`
/// elements; the two regions must not overlap.
#[inline(always)]
unsafe fn copy_wide_small(dst: *mut u32, src: *const u32, n: usize) {
    debug_assert!((1..=8).contains(&n));
    unsafe {
        if n >= 4 {
            let head = core::ptr::read(src.cast::<[u32; 4]>());
            let tail = core::ptr::read(src.add(n - 4).cast::<[u32; 4]>());
            core::ptr::write(dst.cast::<[u32; 4]>(), head);
            core::ptr::write(dst.add(n - 4).cast::<[u32; 4]>(), tail);
        } else if n >= 2 {
            let head = core::ptr::read(src.cast::<[u32; 2]>());
            let tail = core::ptr::read(src.add(n - 2).cast::<[u32; 2]>());
            core::ptr::write(dst.cast::<[u32; 2]>(), head);
            core::ptr::write(dst.add(n - 2).cast::<[u32; 2]>(), tail);
        } else {
            *dst = *src;
        }
    }
}

unsafe fn wide_fused_copy(dst: *mut u32, src: *const u32) -> usize {
    use std::simd::cmp::SimdOrd;
    let z = Simd::<u32, 8>::splat(0);
    let pb = src as usize;
    let align = (pb & 31) >> 2; // u32 elements before the 32-byte boundary (0..=7)
    // SAFETY: `base` is aligned down <= 28 bytes, in the same mapped page as `src`.
    let base = unsafe { src.sub(align) };
    let v0 = Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(base, 8) });
    let m0 = v0.simd_eq(z).to_bitmask() & !((1u64 << align) - 1);
    if m0 != 0 {
        // NUL within the first (masked) window: copy src[0..=nul] inclusive.
        let nul = m0.trailing_zeros() as usize - align;
        // SAFETY: nul < 8, so nul+1 is in 1..=8; dst has room for len+1.
        unsafe { copy_wide_small(dst, src, nul + 1) };
        return nul;
    }
    // First (partial) chunk [src, base+8): (8 - align) elements, all confirmed non-NUL.
    let first = 8 - align;
    // SAFETY: `align` is 0..=7 so `first` is 1..=8; these lanes are non-NUL chars
    // within the just-read window.
    unsafe { copy_wide_small(dst, src, first) };
    let mut i = first; // src+i is 32-byte (8-u32) aligned

    // 8-lane step: reads/stores one 32-byte chunk at src+i (32-byte aligned ⇒ the load
    // never crosses a page). Copies through the NUL and returns its index if present,
    // else stores the full chunk and reports "advance 8".
    macro_rules! lane8 {
        () => {{
            // SAFETY: src+i is 32-byte aligned ⇒ this 8-lane (32-byte) load stays in-page.
            let v =
                Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(src.add(i), 8) });
            let m = v.simd_eq(z).to_bitmask();
            if m != 0 {
                let nul = m.trailing_zeros() as usize;
                // SAFETY: nul < 8; copies through the NUL, dst has room for len+1.
                unsafe { copy_wide_small(dst.add(i), src.add(i), nul + 1) };
                return i + nul;
            }
            // No NUL: all 8 lanes are real chars ⇒ dst has room for [i, i+8).
            v.copy_to_slice(unsafe { std::slice::from_raw_parts_mut(dst.add(i), 8) });
            i += 8;
        }};
    }

    // Prologue: two plain 8-lane chunks. Very short strings (<= ~24 wchars) reach their
    // NUL here and return before any wide read, so the 128-byte tier never over-reads a
    // short string's tail (which regressed small sizes when the tier ran unconditionally).
    // Long strings pay two trivial iterations, then reap the wide tier. Measured
    // (wfused_copy_ab, in-process new-vs-old): n=16 0.98x, n=64 0.92x, n=256 1.23x,
    // n=1024 1.89x, n=4096 1.49x — the deployed wcscpy/wcpcpy strict hot path.
    lane8!();
    lane8!();
    // A THIRD 8-lane chunk, carrying the prologue to i = 32. A fine length sweep
    // found the band the first two left underserved: fl's excess over glibc sits
    // at +38..40 Ir for L <= 23 and jumps to +60 at L = 24, exactly where the NUL
    // stops being reachable from the prologue and the 128-byte tier is entered
    // instead, loading four 32-byte chunks when one or two suffice (worst point
    // L = 25 at 2.658x). Stopping at 32 rather than 40 keeps the wide tier's entry
    // a multiple of its own 32-element stride -- a four-chunk prologue reached
    // i = 40 and cost every length from 40 up 4 to 26 Ir.
    lane8!();

    loop {
        // 128-byte (4×8-lane) tier, page-guarded: four 32-byte chunks per iteration, run
        // only while reading 128 bytes ahead stays within the current page. The min-reduce
        // `min(c0,c1,c2,c3)` has a zero lane iff some chunk holds a NUL; when clean we
        // bulk-store all 128 bytes and skip four separate NUL branches. Byte-identical to
        // the 8-lane loop (same chars copied, same NUL index returned).
        while (unsafe { src.add(i) } as usize & 0xFFF) <= 0x1000 - 128 {
            // SAFETY: guard guarantees [src+i, src+i+32 u32) is in the same mapped page.
            let c0 =
                Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(src.add(i), 8) });
            let c1 = Simd::<u32, 8>::from_slice(unsafe {
                std::slice::from_raw_parts(src.add(i + 8), 8)
            });
            let c2 = Simd::<u32, 8>::from_slice(unsafe {
                std::slice::from_raw_parts(src.add(i + 16), 8)
            });
            let c3 = Simd::<u32, 8>::from_slice(unsafe {
                std::slice::from_raw_parts(src.add(i + 24), 8)
            });
            if c0.simd_min(c1).simd_min(c2.simd_min(c3)).simd_eq(z).any() {
                // A NUL is in these 128 bytes: copy each chunk exactly, stopping at it.
                for (k, c) in [c0, c1, c2, c3].iter().enumerate() {
                    let m = c.simd_eq(z).to_bitmask();
                    if m != 0 {
                        let nul = m.trailing_zeros() as usize;
                        let off = i + k * 8;
                        // SAFETY: nul < 8; copies through the NUL, dst has room for len+1.
                        unsafe { copy_wide_small(dst.add(off), src.add(off), nul + 1) };
                        return off + nul;
                    }
                    // SAFETY: this chunk is NUL-free ⇒ dst has room for [i+k*8, +8).
                    c.copy_to_slice(unsafe {
                        std::slice::from_raw_parts_mut(dst.add(i + k * 8), 8)
                    });
                }
                unreachable!("min-reduce reported a NUL that no chunk contained");
            }
            // No NUL in 128 bytes: bulk-store all four chunks (unaligned stores).
            c0.copy_to_slice(unsafe { std::slice::from_raw_parts_mut(dst.add(i), 8) });
            c1.copy_to_slice(unsafe { std::slice::from_raw_parts_mut(dst.add(i + 8), 8) });
            c2.copy_to_slice(unsafe { std::slice::from_raw_parts_mut(dst.add(i + 16), 8) });
            c3.copy_to_slice(unsafe { std::slice::from_raw_parts_mut(dst.add(i + 24), 8) });
            i += 32;
        }
        // Near a page boundary the wide read could fault; the 8-lane step is always safe
        // (32-aligned 32-byte read) and keeps i 32-aligned, so a later iteration re-enters
        // the wide tier once past the boundary.
        lane8!();
    }
}

/// Fused bounded copy CORE for the wide n-copy/append family: copies the real (non-NUL)
/// chars of `src` into `dst` up to the terminating NUL or `n` wchars (whichever comes
/// first) in ONE page-guarded 128B (4×8-lane) pass, and returns `min(wcslen(src), n)` —
/// the number of chars written. It does NOT write a terminator or pad; the caller decides:
/// `wcsncpy`/`wcpncpy` zero-pad `[ret, n)`, `wcsncat` writes a single NUL at `dst[ret]`.
///
/// Replaces the deployed scan-then-copy two-pass (`scan_w_string` + `wide_copy_n`) which
/// reads the copied region twice and, for `n < 1024`, copies only 8 lanes/iter. Measured
/// (wcsncpy_fused_ab, in-process vs the old 8-lane two-pass) 1.03–2.34x. Byte-identical.
///
/// # Safety
/// `src` valid up to its NUL or `n` wchars; `dst` valid for `n` wchars. Disjoint.
#[inline]
unsafe fn wide_fused_ncopy(dst: *mut u32, src: *const u32, n: usize) -> usize {
    use std::simd::cmp::SimdOrd;
    let z = Simd::<u32, 8>::splat(0);
    let mut i = 0usize;
    // 128B tier: four 32-byte chunks per iter, only while a 128B read stays in-page AND
    // stays within the n-bounded window. min-reduce flags a NUL anywhere in the 128B.
    while i + 32 <= n && (unsafe { src.add(i) } as usize & 0xFFF) <= 0x1000 - 128 {
        let c0 = Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(src.add(i), 8) });
        let c1 =
            Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(src.add(i + 8), 8) });
        let c2 =
            Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(src.add(i + 16), 8) });
        let c3 =
            Simd::<u32, 8>::from_slice(unsafe { std::slice::from_raw_parts(src.add(i + 24), 8) });
        if c0.simd_min(c1).simd_min(c2.simd_min(c3)).simd_eq(z).any() {
            // A NUL is in these 128 bytes: copy the real chars of each clean chunk, then on
            // the NUL-bearing chunk copy up to (not incl.) the NUL and return its index.
            for (k, c) in [c0, c1, c2, c3].iter().enumerate() {
                let m = c.simd_eq(z).to_bitmask();
                if m != 0 {
                    let nul = i + k * 8 + m.trailing_zeros() as usize;
                    for j in (i + k * 8)..nul {
                        // SAFETY: real (non-NUL) chars before the terminator.
                        unsafe { *dst.add(j) = *src.add(j) };
                    }
                    return nul;
                }
                // SAFETY: NUL-free chunk ⇒ dst has room for [i+k*8, +8).
                c.copy_to_slice(unsafe { std::slice::from_raw_parts_mut(dst.add(i + k * 8), 8) });
            }
            unreachable!("min-reduce reported a NUL that no chunk contained");
        }
        // No NUL in 128 bytes: bulk-store all four chunks.
        c0.copy_to_slice(unsafe { std::slice::from_raw_parts_mut(dst.add(i), 8) });
        c1.copy_to_slice(unsafe { std::slice::from_raw_parts_mut(dst.add(i + 8), 8) });
        c2.copy_to_slice(unsafe { std::slice::from_raw_parts_mut(dst.add(i + 16), 8) });
        c3.copy_to_slice(unsafe { std::slice::from_raw_parts_mut(dst.add(i + 24), 8) });
        i += 32;
    }
    // 8-lane / scalar tail: within the last <128B (or near a page edge / n boundary).
    while i < n {
        // SAFETY: i < n ⇒ src+i / dst+i in-bounds.
        let c = unsafe { *src.add(i) };
        if c == 0 {
            return i;
        }
        unsafe { *dst.add(i) = c };
        i += 1;
    }
    n
}

/// `wcsncpy`/`wcpncpy` body: fused copy of `min(strlen,n)` chars then zero-pad `[ret, n)`.
/// Returns `min(wcslen(src), n)` — the `wcpncpy` end offset (`dst + ret`), ignored by
/// `wcsncpy`. Byte-identical to the old scan-then-copy-then-pad two-pass.
///
/// # Safety
/// `src` valid up to its NUL or `n` wchars; `dst` valid for `n` wchars. Disjoint.
#[inline]
unsafe fn wide_fused_copy_n(dst: *mut u32, src: *const u32, n: usize) -> usize {
    let copied = unsafe { wide_fused_ncopy(dst, src, n) };
    if copied < n {
        // SAFETY: [copied, n) in-bounds for dst; writes the NUL + pad.
        unsafe { std::slice::from_raw_parts_mut(dst.add(copied), n - copied).fill(0) };
    }
    copied
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcslen(s: *const u32) -> usize {
    if s.is_null() {
        return 0;
    }

    // Strict-mode fast path (DEFAULT deployed): the raw page-safe SIMD scan to NUL is
    // byte-identical to the strict full body for BOTH tracked and untracked pointers
    // (strict = no heal, so bounded and unbounded scans return the same length for a
    // valid string). Skips known_remaining + decide + observe entirely — mirroring the
    // narrow `strlen` fast path (which likewise covers tracked pointers in strict).
    // Hardened mode keeps the full validating/healing path below.
    if runtime_policy::strict_passthrough_active() {
        return unsafe { wide_strlen_unbounded(s) };
    }

    // Cold tail in its own frame, as the narrow string entries already do. This
    // entry opened `push rbp/r15/r14/rbx; sub $0x48,%rsp` — four callee-saved
    // registers and a 72-byte frame sized for the validating/healing path below,
    // rented by the strict fast path above on every call. Measured on the narrow
    // family, same shape: a flat 11-16 Ir per call. Unlike `strlen`, nothing
    // between the strict gate and here is a re-entrancy bypass, so the cut is at
    // the gate itself.
    unsafe { wcslen_validating(s) }
}

#[cold]
#[inline(never)]
unsafe fn wcslen_validating(s: *const u32) -> usize {
    let known = known_remaining(s as usize);
    let (_mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        s as usize,
        0,
        false,
        known.is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 6, true);
        return 0;
    }

    if let Some(bytes_rem) = known {
        let limit = bytes_to_wchars(bytes_rem);
        // SAFETY: bounded SIMD scan within the known allocation extent (no page guard
        // needed — reads stay within `limit`). Returns the NUL index or `limit`.
        let found = unsafe { wide_strlen_bounded(s, limit) };
        if found < limit {
            runtime_policy::observe(
                ApiFamily::StringMemory,
                decision.profile,
                runtime_policy::scaled_cost(7, found * 4),
                false,
            );
            return found;
        }
        let action = HealingAction::TruncateWithNull {
            requested: limit.saturating_add(1),
            truncated: limit,
        };
        global_healing_policy().record(
            "wide_string",
            "wcslen",
            &action,
            RepairLogContext::new(0, Some(s as usize)),
        );
        runtime_policy::observe(
            ApiFamily::StringMemory,
            decision.profile,
            runtime_policy::scaled_cost(7, limit * 4),
            true,
        );
        return limit;
    }

    // SAFETY: untracked raw wide string — page-safe SIMD scan (aligned-head-mask +
    // escalated 128B min-combine unroll; 32|4096 + 128|4096 aligned loads never cross a
    // page). 7-17x over the old scalar loop, parity-to-win vs glibc. Same libc-like
    // raw-scan semantics (first NUL).
    let len = unsafe { wide_strlen_unbounded(s) };
    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(7, len * 4),
        false,
    );
    len
}

// ---------------------------------------------------------------------------
// wcscpy
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcscpy(dst: *mut u32, src: *const u32) -> *mut u32 {
    if dst.is_null() || src.is_null() {
        return dst;
    }

    // Strict-mode fast path (DEFAULT deployed): byte-identical to the unbounded
    // scalar copy branch below, but skips the (write) decide + observe membrane
    // path — which for the wide write family is ~655ns/call — and upgrades the
    // scalar wchar loop to a SIMD length scan + bulk copy.
    if runtime_policy::strict_passthrough_active() {
        // Fused single-pass copy-through-NUL: no scan_w_string + interposed-memcpy
        // round trip (that was ~6x glibc at small sizes / ~2x traffic at large).
        unsafe { wide_fused_copy(dst, src) };
        return dst;
    }

    // Cold tail in its own frame; see `wcsncmp_validating`. Same 6-push / 88-byte
    // frame rented by the strict fast path above on every call.
    unsafe { wcscpy_validating(dst, src) }
}

#[cold]
#[inline(never)]
unsafe fn wcscpy_validating(dst: *mut u32, src: *const u32) -> *mut u32 {
    let dst_bound = known_remaining(dst as usize).map(bytes_to_wchars);
    let src_bound = known_remaining(src as usize).map(bytes_to_wchars);
    let (_mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        dst as usize,
        0,
        true,
        dst_bound.is_none() && src_bound.is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 7, true);
        return std::ptr::null_mut();
    }

    let bounded = dst_bound.is_some() || src_bound.is_some();

    // SAFETY: known allocations are read/written only within their live extent;
    // untracked strict-mode strings preserve raw libc copy semantics.
    let (copied_len, adverse) = unsafe {
        if bounded {
            let (src_len, src_terminated) = scan_w_string(src, src_bound);
            let requested = src_len.saturating_add(1);
            match dst_bound {
                Some(0) => {
                    record_truncation("wcscpy", requested, 0, dst as usize);
                    (0, true)
                }
                Some(limit) => {
                    let max_payload = limit.saturating_sub(1);
                    let copy_payload = src_len.min(max_payload);
                    if copy_payload > 0 {
                        std::ptr::copy_nonoverlapping(src, dst, copy_payload);
                    }
                    *dst.add(copy_payload) = 0;
                    let truncated = !src_terminated || copy_payload < src_len;
                    if truncated {
                        let address = if copy_payload < src_len {
                            dst as usize
                        } else {
                            src as usize
                        };
                        record_truncation("wcscpy", requested, copy_payload, address);
                    }
                    (copy_payload.saturating_add(1), truncated)
                }
                None => {
                    if src_bound.is_some() {
                        if src_len > 0 {
                            std::ptr::copy_nonoverlapping(src, dst, src_len);
                        }
                        *dst.add(src_len) = 0;
                        if !src_terminated {
                            record_truncation("wcscpy", requested, src_len, src as usize);
                        }
                        (requested, !src_terminated)
                    } else {
                        let mut i = 0usize;
                        loop {
                            let ch = *src.add(i);
                            *dst.add(i) = ch;
                            if ch == 0 {
                                break (i.saturating_add(1), false);
                            }
                            i += 1;
                        }
                    }
                }
            }
        } else {
            let mut i = 0usize;
            loop {
                let ch = *src.add(i);
                *dst.add(i) = ch;
                if ch == 0 {
                    break (i.saturating_add(1), false);
                }
                i += 1;
            }
        }
    };

    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(8, copied_len * 4),
        adverse,
    );
    dst
}

// ---------------------------------------------------------------------------
// wcsncpy
// ---------------------------------------------------------------------------

#[inline(never)]
unsafe extern "C" fn wide_fused_copy_n_returning_dst(
    dst: *mut u32,
    src: *const u32,
    n: usize,
) -> *mut u32 {
    // Fused single-pass scan+copy+pad (128B tier) instead of the scan_w_string +
    // wide_copy_n two-pass (two reads of the copied region; 8-lane copy for n<1024).
    // Byte-identical; measured 1.12-1.43x (wcsncpy_fused_ab). See wide_fused_copy_n.
    unsafe { wide_fused_copy_n(dst, src, n) };
    // Prevent IPSCCP `returned` propagation so `wcsncpy` emits a 0-push `jmp`.
    core::hint::black_box(dst)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsncpy(dst: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    if dst.is_null() || src.is_null() || n == 0 {
        return dst;
    }

    // Strict-mode fast path (DEFAULT deployed): byte-identical to the strict
    // copy-then-NUL-pad body below — copy `min(strlen(src)+1, n)` wchars (through
    // the terminator if it fits), zero-pad the remainder to `n`. Sibling tail-call
    // keeps `wcsncpy` 0-push frameless instead of renting the validating frame.
    if runtime_policy::strict_passthrough_active() {
        return unsafe { wide_fused_copy_n_returning_dst(dst, src, n) };
    }

    unsafe { wcsncpy_validating(dst, src, n) }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn wcsncpy_validating(dst: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        dst as usize,
        n.saturating_mul(4),
        true,
        known_remaining(dst as usize).is_none() && known_remaining(src as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 8, true);
        return std::ptr::null_mut();
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let src_bound = if repair {
        known_remaining(src as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let dst_bound = if repair {
        known_remaining(dst as usize).map(bytes_to_wchars)
    } else {
        None
    };

    // SAFETY: strict mode follows libc semantics; hardened mode bounds reads/writes.
    let (copy_len, clamped) = unsafe {
        let mut i = 0usize;
        let mut adverse = false;
        let max_copy = if let Some(limit) = dst_bound.filter(|_| repair) {
            limit.min(n)
        } else {
            n
        };

        while i < max_copy {
            if repair && src_bound.is_some_and(|b| i >= b) {
                // Hit source bound unexpectedly
                adverse = true;
                break;
            }
            let ch = *src.add(i);
            *dst.add(i) = ch;
            i += 1;
            if ch == 0 {
                break;
            }
        }

        // Check if we were clamped by dst size
        if repair && dst_bound.is_some() && n > max_copy {
            adverse = true;
            record_truncation("wcsncpy", n, max_copy, dst as usize);
        }

        // Pad with NULs
        while i < max_copy {
            *dst.add(i) = 0;
            i += 1;
        }

        (i, adverse)
    };

    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(8, copy_len * 4),
        clamped,
    );
    dst
}

// ---------------------------------------------------------------------------
// wcscat
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcscat(dst: *mut u32, src: *const u32) -> *mut u32 {
    if dst.is_null() || src.is_null() {
        return dst;
    }

    // Strict-mode fast path (DEFAULT deployed): byte-identical to the strict
    // unbounded append below (scalar loop → SIMD scan + bulk copy), skipping the
    // ~640ns wide WRITE membrane full path (see wcscpy).
    if runtime_policy::strict_passthrough_active() {
        unsafe {
            // The dst-end scan is inherent to wcscat (find the append point); the src
            // side then fuses scan+copy in one pass (no scan_w_string + interposed
            // memcpy round trip — the wcscpy fix).
            let (dst_len, _) = scan_w_string(dst.cast_const(), None);
            wide_fused_copy(dst.add(dst_len), src);
        }
        return dst;
    }

    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        dst as usize,
        0,
        true,
        known_remaining(dst as usize).is_none() && known_remaining(src as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 8, true);
        return std::ptr::null_mut();
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let dst_bound = if repair {
        known_remaining(dst as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let src_bound = if repair {
        known_remaining(src as usize).map(bytes_to_wchars)
    } else {
        None
    };

    // SAFETY: strict mode preserves raw wcscat behavior; hardened mode bounds writes.
    let (work, adverse) = unsafe {
        let (dst_len, dst_terminated) = scan_w_string(dst.cast_const(), dst_bound);
        let (src_len, src_terminated) = scan_w_string(src, src_bound);
        if repair {
            match dst_bound {
                Some(0) => {
                    record_truncation("wcscat", src_len.saturating_add(1), 0, dst as usize);
                    (0, true)
                }
                Some(limit) => {
                    if !dst_terminated {
                        *dst.add(limit.saturating_sub(1)) = 0;
                        record_truncation("wcscat", limit, limit.saturating_sub(1), dst as usize);
                        (limit, true)
                    } else {
                        let available = limit.saturating_sub(dst_len.saturating_add(1));
                        let copy_payload = src_len.min(available);
                        if copy_payload > 0 {
                            std::ptr::copy_nonoverlapping(src, dst.add(dst_len), copy_payload);
                        }
                        *dst.add(dst_len.saturating_add(copy_payload)) = 0;
                        let truncated = !src_terminated || copy_payload < src_len;
                        if truncated {
                            let address = if copy_payload < src_len {
                                dst as usize
                            } else {
                                src as usize
                            };
                            record_truncation(
                                "wcscat",
                                src_len.saturating_add(1),
                                copy_payload,
                                address,
                            );
                        }
                        (
                            dst_len.saturating_add(copy_payload).saturating_add(1),
                            truncated,
                        )
                    }
                }
                None => {
                    let mut d = dst_len;
                    let mut s = 0usize;
                    loop {
                        let ch = *src.add(s);
                        *dst.add(d) = ch;
                        if ch == 0 {
                            break (d.saturating_add(1), false);
                        }
                        d += 1;
                        s += 1;
                    }
                }
            }
        } else {
            let mut d = dst_len;
            let mut s = 0usize;
            loop {
                let ch = *src.add(s);
                *dst.add(d) = ch;
                if ch == 0 {
                    break (d.saturating_add(1), false);
                }
                d += 1;
                s += 1;
            }
        }
    };
    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(9, work * 4),
        adverse,
    );
    dst
}

/// True iff a 32-byte read at `addr` stays within `addr`'s own 4096-byte page,
/// so a wide dual-pointer vector load cannot fault past a NUL near a page
/// boundary. Neither `s1` nor `s2` can be pre-aligned, hence the per-read guard.
#[inline(always)]
fn wide32_read_within_page(addr: usize) -> bool {
    (addr & 0xFFF) <= 0x1000 - 32
}

/// Fused portable-SIMD wide-string compare: 8 `u32` (wchar_t) lanes per 32-byte
/// window. `bound` is in elements. Returns `(result, span_elements, hit_limit)`:
/// `result` is the signed difference (`-1`/`0`/`+1`, wchar_t compared as i32) at
/// the first differing element or shared NUL; `hit_limit` means `bound` elements
/// compared equal with no NUL. Equal-and-NUL-free windows advance 8 elements;
/// others resolve element-wise (identical to the scalar loop). Wide reads are
/// page-cross guarded (dual pointers can't be pre-aligned). 8 lanes per window
/// amortise the guard cost — unlike a 2-lane u64-SWAR, which lost to scalar.
unsafe fn scan_wcscmp_simd<const BOUNDED: bool>(
    s1: *const u32,
    s2: *const u32,
    bound: usize,
) -> (c_int, usize, bool) {
    const WLANES: usize = 8;
    let zv = Simd::<u32, WLANES>::splat(0);
    // HOISTED WHOLE-RANGE PAGE CHECK. The 8-lane tier below re-ran
    // `wide32_read_within_page` for BOTH operands on every 32-byte window; at a
    // bound of 31 wchars that is four iterations and eight guard evaluations.
    // Line-level profiling (callgrind --dump-line, two-point) charged 18 of the
    // scanner's 119 Ir to that helper alone.
    //
    // The guard is loop-invariant whenever the whole compared range sits inside
    // one page for both pointers: no window drawn from `[0, bound)` can then
    // cross a page, so the per-window checks are dead weight. Computed once here,
    // it short-circuits them. Only meaningful when `BOUNDED` -- an unbounded
    // `wcscmp` has `bound == usize::MAX`, the span test fails, and the per-window
    // guards stay exactly as they were.
    let whole_range_in_page = BOUNDED
        && bound <= 0x1000 / 4
        && (s1 as usize & 0xFFF) + bound * 4 <= 0x1000
        && (s2 as usize & 0xFFF) + bound * 4 <= 0x1000;
    let mut i = 0usize;
    loop {
        // HOIST THE DEAD TIER GATES. Both wide tiers below are gated on a whole
        // panel fitting under `bound`, so for `bound < WLANES` NEITHER can ever
        // fire -- and yet the loop re-tested both, plus their page guards, on
        // every one of the up-to-seven scalar passes that actually do the work.
        // `wcsncmp` at bound 7 measured 274 Ir against live glibc's 44 (6.227x),
        // the worst wide-string ratio in the suite, for seven element compares.
        //
        // The gates are loop-invariant and LLVM will not unswitch this loop on a
        // runtime `bound` -- too many exits -- so the hoist has to be written.
        // A NESTED `bound >= 32` around the 128B tier alone was measured too. It
        // buys a further +13 to +21 Ir on bounds in [WLANES, 32), which pay for a
        // 128B tier they can never reach -- but it costs -9 Ir at bounds 32 and 64,
        // where that tier DOES fire, and those are the op's best ratios already.
        // Not taken: this guard is free everywhere. For `BOUNDED == false`
        // (`wcscmp`) both terms are const `true` and the guards vanish, which is
        // what keeps the unbounded hot loop byte-identical.
        //
        // Indentation inside the guards is deliberately left as it was; reflowing
        // would rewrite the whole body for no semantic change.
        if !BOUNDED || bound >= WLANES {
            // 128-byte (32-wchar) unrolled fast path: the 32B/iter loop below re-ran the dual
            // page-guard + bounds check every 8 wchars — ~2.2x slower than glibc for long equal
            // wide strings (measured wcscmp_sweep, grows with n ⇒ per-element throughput, not
            // splits). One guard covers the full 128B window (both pointers in-page), four
            // 8-lane `(ne | eq-zero)` masks OR-combined so the all-equal case takes a SINGLE
            // branch and advances 32 wchars; a flagged window scalar-resolves the first
            // differing-or-NUL element (needed for the sign). Byte-identical to the 8-lane path.
            if i + 32 <= bound
                && (s1 as usize + i * 4) & 0xFFF <= 0x1000 - 128
                && (s2 as usize + i * 4) & 0xFFF <= 0x1000 - 128
            {
                // SAFETY: the 128B window [i, i+32) wchars stays within both pages and bound.
                let flag = |off: usize| -> u64 {
                    let a = Simd::<u32, WLANES>::from_array(unsafe {
                        core::ptr::read(s1.add(i + off).cast::<[u32; WLANES]>())
                    });
                    let b = Simd::<u32, WLANES>::from_array(unsafe {
                        core::ptr::read(s2.add(i + off).cast::<[u32; WLANES]>())
                    });
                    (a.simd_ne(b) | a.simd_eq(zv)).to_bitmask()
                };
                let f0 = flag(0);
                let f1 = flag(8);
                let f2 = flag(16);
                let f3 = flag(24);
                if f0 | f1 | f2 | f3 == 0 {
                    i += 32;
                    continue;
                }
                // Resolve from the lane mask, not a scalar re-scan. Each `flag` is
                // `(differs | s1-is-NUL)`, so its lowest set bit is exactly the element
                // the old `for j in 0..WLANES` loop walked forward to find — up to eight
                // loads and compares to recover an index the mask already held. Measured
                // (callgrind two-point vs live glibc in the same process image):
                // `scan_wcscmp_simd` spent 203 Ir comparing 31 wchars against 58 Ir for
                // glibc's entire `__wcsncmp_avx2` call. Same fix, same reason, as the
                // `memrchr` mask resolve.
                let (base, m) = if f0 != 0 {
                    (i, f0)
                } else if f1 != 0 {
                    (i + 8, f1)
                } else if f2 != 0 {
                    (i + 16, f2)
                } else {
                    (i + 24, f3)
                };
                let idx = base + m.trailing_zeros() as usize;
                // SAFETY: idx < i+32 <= bound; within the just-read in-page window.
                let a = unsafe { *s1.add(idx) };
                let b = unsafe { *s2.add(idx) };
                if a != b {
                    return (if (a as i32) < (b as i32) { -1 } else { 1 }, idx + 1, false);
                }
                // Equal at a flagged lane ⇒ the flag came from the NUL term ⇒ equal strings.
                return (0, idx + 1, false);
            }
            if i + WLANES <= bound
                && (whole_range_in_page
                    || (wide32_read_within_page(s1.wrapping_add(i) as usize)
                        && wide32_read_within_page(s2.wrapping_add(i) as usize)))
            {
                // SAFETY: both 32-byte reads stay within their pages and within bound.
                // When `whole_range_in_page` holds, `[0, bound)` lies in a single page
                // for both operands, so `[i, i+WLANES) ⊆ [0, bound)` cannot cross one.
                // Raw array loads (not Rust slices over C memory) mirror wcschr.
                let va = Simd::<u32, WLANES>::from_array(unsafe {
                    core::ptr::read(s1.add(i).cast::<[u32; WLANES]>())
                });
                let vb = Simd::<u32, WLANES>::from_array(unsafe {
                    core::ptr::read(s2.add(i).cast::<[u32; WLANES]>())
                });
                // One combined mask instead of an equality test plus a NUL test plus a
                // scalar re-scan: same `(differs | s1-is-NUL)` predicate the 128B tier
                // uses, resolved the same O(1) way.
                let m = (va.simd_ne(vb) | va.simd_eq(zv)).to_bitmask();
                if m == 0 {
                    i += WLANES;
                    continue;
                }
                let idx = i + m.trailing_zeros() as usize;
                // SAFETY: idx < i+WLANES <= bound.
                let a = unsafe { *s1.add(idx) };
                let b = unsafe { *s2.add(idx) };
                if a != b {
                    return (if (a as i32) < (b as i32) { -1 } else { 1 }, idx + 1, false);
                }
                return (0, idx + 1, false);
            }
        }
        if i >= bound {
            return (0, bound, true);
        }
        // OVERLAPPING FINAL PANEL. Both tiers above are gated on a whole panel
        // fitting under `bound`, so a bound that is not a multiple of the tier
        // width drops its remainder here and compared it ONE ELEMENT AT A TIME.
        // `wcsncmp(a, b, 31)` is the worst case and not a contrived one: `32 <= 31`
        // keeps it out of the 128B tier entirely, then `24 + 8 <= 31` fails too, so
        // seven of its thirty-one elements were scalar. Measured (callgrind
        // two-point vs live glibc in the same process image) that left `wcsncmp` at
        // 4.033x while the same mask fix took unbounded `wcscmp` to 2.413x.
        //
        // One panel ending exactly at `bound` covers the whole remainder; lanes
        // below `i` are masked off because the overlap re-reads elements already
        // compared. Same overlapping-probe shape as `scan_c_string`'s small-bound
        // tiers, and page-guarded like every other read here.
        // `i + WLANES > bound` is REQUIRED, not implied. The 8-lane tier declines
        // for two different reasons -- a short remainder OR a failed page guard --
        // and only the first makes `bound - WLANES` meaningful. Without this term,
        // an unbounded `wcscmp` (`bound == usize::MAX`) that declined on its page
        // guard computed `start = usize::MAX - 8` and read a wild address:
        // 114 conformance failures, all `wcscmp` page-edge cases, fl returning 0
        // where glibc returned -1. With it, `start <= i` holds by construction and
        // the shift below is in range.
        if BOUNDED
            && bound >= WLANES
            && i + WLANES > bound
            && wide32_read_within_page(s1.wrapping_add(bound - WLANES) as usize)
            && wide32_read_within_page(s2.wrapping_add(bound - WLANES) as usize)
        {
            // Outlined. Inlining this block cost unbounded `wcscmp` 15 Ir -- it never
            // executes there (`bound == usize::MAX` can never satisfy
            // `i + WLANES > bound`), so the loss was pure code layout in the hot loop.
            // SAFETY: `start <= i < bound`, and [start, bound) is one 32-byte window
            // page-guarded by the caller.
            return unsafe { wcscmp_tail_panel(s1, s2, bound, i) };
        }
        // SAFETY: i < bound.
        let a = unsafe { *s1.add(i) };
        let b = unsafe { *s2.add(i) };
        if a != b {
            return (if (a as i32) < (b as i32) { -1 } else { 1 }, i + 1, false);
        }
        if a == 0 {
            return (0, i + 1, false);
        }
        i += 1;
    }
}

/// Resolves the final partial panel of [`scan_wcscmp_simd`] when `bound` is not a
/// multiple of the lane width.
///
/// Kept out of line: the caller's loop is the hot path for the unbounded
/// (`wcscmp`) case, which can never reach here, and inlining this cost that case
/// 15 Ir in pure code layout.
///
/// # Safety
/// `start = bound - WLANES` must satisfy `start <= i < bound`, and the 32-byte
/// window at `start` must be page-safe on both operands -- both established by the
/// caller's guard.
#[cold]
#[inline(never)]
unsafe fn wcscmp_tail_panel(
    s1: *const u32,
    s2: *const u32,
    bound: usize,
    i: usize,
) -> (c_int, usize, bool) {
    const WLANES: usize = 8;
    let zv = Simd::<u32, WLANES>::splat(0);
    let start = bound - WLANES;
    let skip = i - start;
    // SAFETY: caller guarantees the window is in-page on both operands.
    let va = Simd::<u32, WLANES>::from_array(unsafe {
        core::ptr::read(s1.add(start).cast::<[u32; WLANES]>())
    });
    let vb = Simd::<u32, WLANES>::from_array(unsafe {
        core::ptr::read(s2.add(start).cast::<[u32; WLANES]>())
    });
    let m = (va.simd_ne(vb) | va.simd_eq(zv)).to_bitmask() & !((1u64 << skip) - 1);
    if m == 0 {
        // Every element in [i, bound) is equal and non-NUL: bound reached.
        return (0, bound, true);
    }
    let idx = start + m.trailing_zeros() as usize;
    // SAFETY: i <= idx < bound.
    let a = unsafe { *s1.add(idx) };
    let b = unsafe { *s2.add(idx) };
    if a != b {
        return (if (a as i32) < (b as i32) { -1 } else { 1 }, idx + 1, false);
    }
    (0, idx + 1, false)
}

/// Benchmark/test hook for [`scan_wcscmp_simd`]. Not part of the public ABI.
///
/// # Safety
/// `s1`/`s2` must be NUL-terminated, or valid for `bound` elements.
#[doc(hidden)]
pub unsafe fn bench_scan_wcscmp_simd(s1: *const u32, s2: *const u32, bound: usize) -> c_int {
    unsafe { scan_wcscmp_simd::<true>(s1, s2, bound).0 }
}

// ---------------------------------------------------------------------------
// wcscmp
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcscmp(s1: *const u32, s2: *const u32) -> c_int {
    if s1.is_null() || s2.is_null() {
        return 0;
    }

    // Strict-mode fast path (the DEFAULT deployed mode): strict passthrough does no
    // validation (cmp_bound == None), so the result is exactly the wide-SIMD core
    // compare. Skip decide + observe + known_remaining (byte-identical to the strict
    // full path: scan_wcscmp_simd with no limit), mirroring the narrow `strcmp` and
    // the math/ctype membrane fast paths. The wide-char family was omitted from this
    // optimization, paying a flat ~9-10ns membrane tax per call. Hardened mode keeps
    // the full validating path below.
    if runtime_policy::strict_passthrough_active() {
        let (r, _span, _hit) = unsafe { scan_wcscmp_simd::<false>(s1, s2, usize::MAX) };
        return r;
    }

    // COLD-TAIL SPLIT. The strict fast path needs its arguments and one call; the
    // validating body below needs the lot. Sharing one frame charged EVERY call for the
    // validating path's registers -- the prologue carried four to six callee-saved pushes
    // plus `sub $0x48,%rsp`. `wcsrchr` had the identical shape and this same split was
    // worth +11.00 Ir at every measured length; `wcslen` and `wcscpy` already carry it and
    // enter on a single push. These four were left without it.
    //
    // Cut at the strict gate: unlike `strlen` and `memcmp` there is no
    // `raw_passthrough`-style re-entrancy bypass between the gate and the validating body
    // here, so nothing that must stay inline is being moved behind `#[cold]`.
    unsafe { wcscmp_validating(s1, s2) }
}

#[cold]
#[inline(never)]
unsafe fn wcscmp_validating(s1: *const u32, s2: *const u32) -> c_int {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        s1 as usize,
        0,
        false,
        known_remaining(s1 as usize).is_none() && known_remaining(s2 as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 6, true);
        return 0;
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let lhs_bound = if repair {
        known_remaining(s1 as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let rhs_bound = if repair {
        known_remaining(s2 as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let cmp_bound = match (lhs_bound, rhs_bound) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    // Fused portable-SIMD wide compare (shared scan_wcscmp_simd), byte-identical
    // to the old scalar element loop. `cmp_bound == None` => no limit; any
    // hit-limit is the membrane bound, so it maps directly to `adverse`.
    let (result, adverse, span) = unsafe {
        let (r, span, hit_limit) =
            scan_wcscmp_simd::<true>(s1, s2, cmp_bound.unwrap_or(usize::MAX));
        (r, hit_limit, span)
    };

    if adverse {
        record_truncation(
            "wcscmp",
            cmp_bound.unwrap_or(span),
            span,
            bound_causing_address(s1 as usize, lhs_bound, Some(s2 as usize), rhs_bound),
        );
    }
    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(7, span * 4),
        adverse,
    );
    result
}

// ---------------------------------------------------------------------------
// wcsncmp
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsncmp(s1: *const u32, s2: *const u32, n: usize) -> c_int {
    if s1.is_null() || s2.is_null() || n == 0 {
        return 0;
    }

    // Strict-mode fast path (DEFAULT deployed): strict passthrough has no membrane
    // clamp (`cmp_bound == Some(n)`, `adverse` false), byte-identical to the strict
    // full path (core compare bounded by `n`); skips the decide + observe tax.
    if runtime_policy::strict_passthrough_active() {
        let (r, _span, _hit) = unsafe { scan_wcscmp_simd::<true>(s1, s2, n) };
        return r;
    }

    // Cold tail in its own frame, as `wcslen` and the narrow string entries do.
    // This entry rented `push rbp/r15/r14/r13/r12/rbx; sub $0x58,%rsp` from the
    // validating path below on every strict call. Measured on the same shape
    // elsewhere in this family: a flat 11-16 Ir. Nothing between the strict gate
    // and here is a re-entrancy bypass, so the cut is at the gate itself.
    unsafe { wcsncmp_validating(s1, s2, n) }
}

#[cold]
#[inline(never)]
unsafe fn wcsncmp_validating(s1: *const u32, s2: *const u32, n: usize) -> c_int {
    let lhs_rem_bytes = known_remaining(s1 as usize);
    let rhs_rem_bytes = known_remaining(s2 as usize);
    let req_bytes = n.saturating_mul(4);
    let decision_bytes = match (lhs_rem_bytes, rhs_rem_bytes) {
        (Some(a), Some(b)) => a.min(b).min(req_bytes),
        (Some(a), None) => a.min(req_bytes),
        (None, Some(b)) => b.min(req_bytes),
        (None, None) => req_bytes.min(WIDE_SCAN_PAGE),
    };
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        s1 as usize,
        decision_bytes,
        false,
        lhs_rem_bytes.is_none() && rhs_rem_bytes.is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 6, true);
        return 0;
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let lhs_bound = if repair {
        known_remaining(s1 as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let rhs_bound = if repair {
        known_remaining(s2 as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let cmp_bound = match (lhs_bound, rhs_bound) {
        (Some(a), Some(b)) => Some(a.min(b).min(n)),
        (Some(a), None) => Some(a.min(n)),
        (None, Some(b)) => Some(b.min(n)),
        (None, None) => Some(n),
    };

    // Fused portable-SIMD wide compare (shared scan_wcscmp_simd); `cmp_bound` is
    // always Some here. `adverse` only when the limit came from a membrane clamp
    // (not n), matching the old scalar loop exactly.
    let limit = cmp_bound.expect("wcsncmp cmp_bound is always Some");
    let (result, adverse, span) = unsafe {
        let (r, span, hit_limit) = scan_wcscmp_simd::<true>(s1, s2, limit);
        let adverse_local =
            hit_limit && limit < n && (lhs_bound == Some(limit) || rhs_bound == Some(limit));
        (r, adverse_local, span)
    };

    if adverse {
        record_truncation(
            "wcsncmp",
            cmp_bound.unwrap_or(span),
            span,
            bound_causing_address(s1 as usize, lhs_bound, Some(s2 as usize), rhs_bound),
        );
    }
    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(7, span * 4),
        adverse,
    );
    result
}

/// Portable-SIMD scan of a NUL-terminated wide string for the first element equal
/// to `c` OR the terminating NUL. Returns `(index, found_c)`; `c == 0` reports the
/// NUL as a found match (matching `wcschr(s, '\0')`). Probes 8 `u32` lanes at a
/// time with `simd_eq(c) | simd_eq(0)`, resolving the exact element only inside a
/// flagged window. The pointer is aligned to 32 bytes first so each vector load
/// stays within one page and cannot fault past the NUL — the wide analogue of the
/// align-to-8 discipline used by the narrow SWAR scans.
unsafe fn wide_find_or_nul_simd(s: *const u32, c: u32) -> (usize, bool) {
    use std::simd::cmp::SimdOrd;
    const LANES: usize = 8;
    let cv = Simd::<u32, LANES>::splat(c);
    let zv = Simd::<u32, LANES>::splat(0);
    let pb = s as usize;
    // Aligned-load-down + head-mask instead of an element-by-element scalar head
    // (was up to 7 scalar iters to reach 32-byte alignment): load the 8-lane panel
    // containing `s`, mask off lanes before `s`, and resolve in one SIMD step —
    // the same head trick that closed narrow strchr's short-string floor (847363e6e).
    // ~1.4-2.8x faster than the scalar head at small/medium wide strings.
    let align = (pb & 31) >> 2; // elements before the 32-byte boundary (0..=7)
    // SAFETY: `base` is aligned down <= 28 bytes, so it stays in the same mapped page
    // as `s`; the 32-byte load never crosses a page boundary.
    let base = unsafe { s.sub(align) };
    let v0 =
        Simd::<u32, LANES>::from_array(unsafe { core::ptr::read(base.cast::<[u32; LANES]>()) });
    // `min(v ^ c, v)` has a zero lane iff v == c (v^c == 0) OR v == 0 — collapses the
    // two-target (c-or-NUL) detection into a single compare, so the folded tier below
    // can min-combine 4 vectors into one reduction (the wcslen-style kernel).
    let m0 = ((v0 ^ cv).simd_min(v0)).simd_eq(zv).to_bitmask() & !((1u64 << align) - 1);
    if m0 != 0 {
        let pos = m0.trailing_zeros() as usize; // lane within the base window
        // SAFETY: `pos < LANES` within the just-read window.
        let is_c = unsafe { *base.add(pos) } == c;
        return (pos - align, is_c);
    }
    let mut i = LANES - align; // s+i is 32-byte (8-u32) aligned
    loop {
        // Length-escalated folded 4x8 = 32-lane (128-byte) tier: one combined
        // reduction per 128 bytes for the bulk of long wide strings, matching glibc's
        // unrolled wcschr. Gated on `i >= 32` so short strings (already resolved above
        // or in the 32-byte panel) never pay the folded overhead — the escalation
        // guard that kept strchr's folded-128 tier (bd-4rxozm) regression-free.
        // Page-guarded so the 128-byte read never crosses into an adjacent (possibly
        // unmapped) page; a folded hit falls through to the 32-byte/scalar resolve
        // below, which returns the exact first c-or-NUL index unchanged.
        if i >= 32 && (pb + i * 4) & 0xFFF <= 0x1000 - 128 {
            // SAFETY: the 128-byte window stays within the current mapped page.
            let b = unsafe { s.add(i) };
            let x0 = Simd::<u32, LANES>::from_array(unsafe {
                core::ptr::read(b.cast::<[u32; LANES]>())
            });
            let x1 = Simd::<u32, LANES>::from_array(unsafe {
                core::ptr::read(b.add(LANES).cast::<[u32; LANES]>())
            });
            let x2 = Simd::<u32, LANES>::from_array(unsafe {
                core::ptr::read(b.add(2 * LANES).cast::<[u32; LANES]>())
            });
            let x3 = Simd::<u32, LANES>::from_array(unsafe {
                core::ptr::read(b.add(3 * LANES).cast::<[u32; LANES]>())
            });
            let e0 = (x0 ^ cv).simd_min(x0);
            let e1 = (x1 ^ cv).simd_min(x1);
            let e2 = (x2 ^ cv).simd_min(x2);
            let e3 = (x3 ^ cv).simd_min(x3);
            if !e0.simd_min(e1).simd_min(e2.simd_min(e3)).simd_eq(zv).any() {
                i += 4 * LANES;
                continue;
            }
        }
        // SAFETY: `s + i` is 32-byte aligned, so this 32-byte load stays inside
        // the current page; the string is NUL-terminated within a mapped page.
        let v = Simd::<u32, LANES>::from_array(unsafe {
            core::ptr::read(s.add(i).cast::<[u32; LANES]>())
        });
        // Resolve exactly as the head-mask path above does, instead of asking
        // `.any()` and then re-walking the panel. The head was already mask-resolved;
        // this loop body still ran `for j in 0..LANES` — up to eight loads and two
        // compares each to recover an index the same vector compare already held.
        // Measured (callgrind two-point vs live glibc in the same process image):
        // `wide_find_or_nul_simd` spent 93 Ir finding a `c` at element 30 against
        // 44 Ir for glibc's entire `__wcschr_avx2` call.
        let m = ((v ^ cv).simd_min(v)).simd_eq(zv).to_bitmask();
        if m != 0 {
            let j = m.trailing_zeros() as usize;
            // SAFETY: `j < LANES` within the just-read window. One re-read separates
            // "found c" from "hit the terminator", which the min-combine conflates —
            // and it keeps the original precedence: when `c == 0` the lane matches
            // `c` first, so `is_c` is true, exactly as the old loop returned.
            let is_c = unsafe { *s.add(i + j) } == c;
            return (i + j, is_c);
        }
        i += LANES;
    }
}

/// Benchmark/test hook for [`wide_find_or_nul_simd`]. Not part of the public ABI.
///
/// # Safety
/// `s` must be a valid NUL-terminated wide string.
#[doc(hidden)]
pub unsafe fn bench_wide_find_or_nul_simd(s: *const u32, c: u32) -> (usize, bool) {
    unsafe { wide_find_or_nul_simd(s, c) }
}

/// Portable-SIMD scan for the last `c` before the first NUL in a wide string.
/// Returns `(last_index, span_including_nul)`. It uses the same aligned
/// c-or-NUL panel discipline as [`wide_find_or_nul_simd`] and only resolves
/// lanes scalar when a panel contains either the target or the terminator.
unsafe fn wide_last_before_nul_simd(s: *const u32, c: u32) -> (Option<usize>, usize) {
    if c == 0 {
        // SAFETY: caller guarantees a valid NUL-terminated string.
        let (idx, _) = unsafe { wide_find_or_nul_simd(s, 0) };
        return (Some(idx), idx.saturating_add(1));
    }

    // c != 0 here, so a NUL lane is never a `c` lane. Find the LAST `c` before the NUL with a
    // fold-forward pass: align UP to 128 bytes (an 8-lane ramp resolving into `last`), then a pure
    // 128-byte-ALIGNED fold loop that is page-safe by alignment (128 | 4096 ⇒ every 128-byte read
    // stays in one page, no per-iter guard — same discipline as `wide_strlen_unbounded`). The fold
    // does ONLY a `.any()` per 128 bytes, remembering the START of the last nul-free block that
    // holds a `c` (`last_c_block`); ALL per-lane extraction is DEFERRED to the block containing the
    // NUL. So the dense path pays no per-panel extraction at all — the old 8-lane loop's per-block
    // mask extraction on a frequent `c` was what left it 2.3-2.8x slower than glibc.
    // Measured (examples/wcsrchr_fold128_ab.rs, byte-identical (last,span)): 0.32-0.83x of the old
    // 8-lane scan across absent/frequent/periodic-`c` densities at n=256..65536, closing the glibc
    // gap from 1.4-2.8x to ~0.9-1.2x (parity, beating glibc on frequent `c`). An always-on 128B
    // fold (extraction per block) regressed the periodic case, and a panel-0-first fold regressed
    // the dense path via loop bloat — both rejected in the same probe.
    const LANES: usize = 8;
    let cv = Simd::<u32, LANES>::splat(c);
    let zv = Simd::<u32, LANES>::splat(0);
    let mut last = None;
    let pb = s as usize;
    let mut i = 0usize;

    // Head: ONE MASKED PANEL to 32-byte alignment, not a scalar loop.
    //
    // The old loop stepped one wide char at a time until `s + i` was 32-byte aligned --
    // up to seven iterations of an eleven-instruction body. That never showed up in this
    // suite because the `wcsrchr` benchmark used an `_Alignas(128)` buffer, which skips
    // the head AND the ramp entirely: the most favourable alignment there is. Pricing the
    // other offsets shows what it hid -- at wchar offset 1, length 31, fl is 201 Ir
    // against live glibc's 84 (2.393x) versus 108/69 (1.565x) at offset 0, and the scanner
    // alone doubles from 86 Ir to 172. glibc pays +15 for the same misalignment; fl pays
    // +93.
    //
    // Load the 32-byte-aligned block CONTAINING `s` and mask off the lanes before it. That
    // read is page-safe for the same reason the narrow `scan_c_string_for_set4` head is:
    // aligning DOWN stays inside the 32-byte block that holds `s`, which the caller has
    // already promised is readable. Lane `k` of the panel is `s` index `k - skip`.
    // ...but only when the head is long enough to be worth a panel. The masked load,
    // its two compares and the mask arithmetic cost about what THREE scalar iterations
    // do, so a start that is already one or two wide chars from 32-byte alignment is
    // cheaper the old way. Measured: at wchar offsets 1 and 3 (seven and five scalar
    // steps) the panel is +45 and +27 Ir, and at offsets 7 and 15 (one step each) it is
    // -11. `head_lanes` is `LANES - align_lanes` by construction, so this is a compile-
    // time-shaped comparison on a value already in hand.
    let align_lanes = (pb & 31) / 4;
    let head_lanes = LANES - align_lanes;
    if align_lanes != 0 && head_lanes >= 3 {
        let skip = align_lanes;
        // SAFETY: `base` is the 32-byte-aligned start of the block containing `s`, so the
        // 32-byte read stays within one page and within a block the caller can read.
        let base = unsafe { s.sub(skip) };
        let v =
            Simd::<u32, LANES>::from_array(unsafe { core::ptr::read(base.cast::<[u32; LANES]>()) });
        let keep = !((1u64 << skip) - 1);
        let zm = v.simd_eq(zv).to_bitmask() & keep;
        let cm = v.simd_eq(cv).to_bitmask() & keep;
        if zm != 0 {
            // NUL inside the head block. `p` is its lane; translate to an `s` index.
            let p = zm.trailing_zeros() as usize;
            let cb = cm & ((1u64 << p) - 1);
            if cb != 0 {
                let k = 63 - cb.leading_zeros() as usize;
                return (Some(k - skip), p - skip + 1);
            }
            return (last, p - skip + 1);
        }
        if cm != 0 {
            let k = 63 - cm.leading_zeros() as usize;
            last = Some(k - skip);
        }
        i = LANES - skip;
    } else if align_lanes != 0 {
        // Short head (one or two wide chars): the original scalar walk, which beats the
        // panel at this length.
        while i < head_lanes {
            // SAFETY: caller guarantees a valid NUL-terminated string.
            let ch = unsafe { *s.add(i) };
            if ch == c {
                last = Some(i);
            }
            if ch == 0 {
                return (last, i.saturating_add(1));
            }
            i += 1;
        }
    }

    // Ramp: 8-lane (32-byte, in-page) resolve into `last` until `s + i` is 128-byte aligned.
    while (pb + i * 4) & 127 != 0 {
        // SAFETY: `s + i` is 32-byte aligned, so this 32-byte load stays inside the current page;
        // the string is NUL-terminated within a mapped page.
        let v = Simd::<u32, LANES>::from_array(unsafe {
            core::ptr::read(s.add(i).cast::<[u32; LANES]>())
        });
        let eqc = v.simd_eq(cv);
        let eqz = v.simd_eq(zv);
        if (eqc | eqz).any() {
            let zm = eqz.to_bitmask();
            if zm != 0 {
                let p = zm.trailing_zeros() as usize;
                let cm_before = eqc.to_bitmask() & ((1u64 << p) - 1);
                if cm_before != 0 {
                    last = Some(i + (63 - cm_before.leading_zeros() as usize));
                }
                return (last, i + p + 1);
            }
            last = Some(i + (63 - eqc.to_bitmask().leading_zeros() as usize));
        }
        i += LANES;
    }

    // 128-byte-aligned fold loop (page-safe by alignment). Track the last nul-free block with a
    // `c`; defer per-lane extraction to the NUL block.
    let mut last_c_block: Option<usize> = None;
    loop {
        // SAFETY: `s + i` is 128-byte aligned, so [i, i+32) u32 (128 bytes) stays within one 4 KiB
        // page; the NUL is within a mapped page so the scan stops at/before it.
        let v0 = Simd::<u32, LANES>::from_array(unsafe {
            core::ptr::read(s.add(i).cast::<[u32; LANES]>())
        });
        let v1 = Simd::<u32, LANES>::from_array(unsafe {
            core::ptr::read(s.add(i + 8).cast::<[u32; LANES]>())
        });
        let v2 = Simd::<u32, LANES>::from_array(unsafe {
            core::ptr::read(s.add(i + 16).cast::<[u32; LANES]>())
        });
        let v3 = Simd::<u32, LANES>::from_array(unsafe {
            core::ptr::read(s.add(i + 24).cast::<[u32; LANES]>())
        });
        let (c0, c1, c2, c3) = (
            v0.simd_eq(cv),
            v1.simd_eq(cv),
            v2.simd_eq(cv),
            v3.simd_eq(cv),
        );
        let (z0, z1, z2, z3) = (
            v0.simd_eq(zv),
            v1.simd_eq(zv),
            v2.simd_eq(zv),
            v3.simd_eq(zv),
        );
        if !((z0 | z1) | (z2 | z3)).any() {
            // No NUL in this 128-byte block: remember it if it holds a `c`; defer extraction.
            if ((c0 | c1) | (c2 | c3)).any() {
                last_c_block = Some(i);
            }
            i += 32;
            continue;
        }
        // NUL is in this block. Resolve PANEL BY PANEL, not by combining all eight masks.
        //
        // The old form built two 32-lane bitmasks by shifting four `to_bitmask()` results
        // together -- eight of them. On a `Mask<i32, 8>` that call is not one instruction:
        // it lowers to `vextracti128` + `vpackssdw` + `vpacksswb` + `vpmovmskb`, because
        // 32-bit lanes have to be narrowed to bytes before a movemask. Eight of those
        // chains is most of the terminal block's cost, and instruction-level counting put
        // the whole scanner at 86 STRAIGHT-LINE instructions for an 8-wide-char string --
        // no loop iterations at all -- against live glibc's 43 for the entire call.
        //
        // The NUL lives in exactly ONE panel, and panels after it cannot matter. So find
        // that panel first, then walk backwards for the last `c` at or before it. Panels
        // past the NUL are never narrowed, and in the common short-string case only two or
        // three masks are extracted instead of eight.
        //
        // Byte-identical by construction: `zm.trailing_zeros()` is the first NUL lane in
        // panel order, which is what the panel scan finds; and the last `c` strictly before
        // it is the highest set `c` bit below that lane, which the backward walk finds in
        // the same order the combined mask's `leading_zeros` did.
        // NO ARRAYS. A first attempt indexed `[c0, c1, c2, c3]` by the NUL's panel; that
        // dynamic index forced all four 256-bit masks to the stack and measured -10 Ir at
        // length 8 and -27 at length 31. Everything below uses constant indices only, so
        // the masks stay in registers.
        //
        // The four NUL bitmasks are needed either way to locate the terminator. What this
        // avoids is narrowing the `c` masks of panels that cannot matter: `to_bitmask()` on
        // a `Mask<i32, 8>` lowers to `vextracti128` + `vpackssdw` + `vpacksswb` +
        // `vpmovmskb`, and the old form ran eight of those chains unconditionally.
        let z0b = z0.to_bitmask();
        let z1b = z1.to_bitmask();
        let z2b = z2.to_bitmask();
        let z3b = z3.to_bitmask();
        let (nul_panel, nul_off) = if z0b != 0 {
            (0usize, z0b.trailing_zeros() as usize)
        } else if z1b != 0 {
            (1usize, z1b.trailing_zeros() as usize)
        } else if z2b != 0 {
            (2usize, z2b.trailing_zeros() as usize)
        } else {
            (3usize, z3b.trailing_zeros() as usize)
        };
        let p = nul_panel * LANES + nul_off;
        // Highest `c` lane strictly below `nul_off` within the NUL's own panel.
        let before = |m: u64, panel: usize| -> Option<usize> {
            let m = m & ((1u64 << nul_off) - 1);
            (m != 0).then(|| panel * LANES + (63 - m.leading_zeros() as usize))
        };
        // Highest `c` lane anywhere in an earlier panel.
        let whole = |m: u64, panel: usize| -> Option<usize> {
            (m != 0).then(|| panel * LANES + (63 - m.leading_zeros() as usize))
        };
        let hit = match nul_panel {
            0 => before(c0.to_bitmask(), 0),
            1 => before(c1.to_bitmask(), 1).or_else(|| whole(c0.to_bitmask(), 0)),
            2 => before(c2.to_bitmask(), 2)
                .or_else(|| whole(c1.to_bitmask(), 1))
                .or_else(|| whole(c0.to_bitmask(), 0)),
            _ => before(c3.to_bitmask(), 3)
                .or_else(|| whole(c2.to_bitmask(), 2))
                .or_else(|| whole(c1.to_bitmask(), 1))
                .or_else(|| whole(c0.to_bitmask(), 0)),
        };
        if let Some(off) = hit {
            // A `c` before the NUL in THIS block dominates any earlier block.
            return (Some(i + off), i + p + 1);
        }
        // No `c` before the NUL here: the answer is the last `c` in the last remembered nul-free
        // block (later than the ramp `last`), else the head/ramp `last`.
        if let Some(b) = last_c_block {
            // SAFETY: `b` is a 128-byte-aligned, nul-free block earlier than the NUL block, so
            // [b, b+32) u32 stays within one mapped page.
            let b0 = Simd::<u32, LANES>::from_array(unsafe {
                core::ptr::read(s.add(b).cast::<[u32; LANES]>())
            });
            let b1 = Simd::<u32, LANES>::from_array(unsafe {
                core::ptr::read(s.add(b + 8).cast::<[u32; LANES]>())
            });
            let b2 = Simd::<u32, LANES>::from_array(unsafe {
                core::ptr::read(s.add(b + 16).cast::<[u32; LANES]>())
            });
            let b3 = Simd::<u32, LANES>::from_array(unsafe {
                core::ptr::read(s.add(b + 24).cast::<[u32; LANES]>())
            });
            let bcm = b0.simd_eq(cv).to_bitmask()
                | (b1.simd_eq(cv).to_bitmask() << 8)
                | (b2.simd_eq(cv).to_bitmask() << 16)
                | (b3.simd_eq(cv).to_bitmask() << 24);
            return (Some(b + (63 - bcm.leading_zeros() as usize)), i + p + 1);
        }
        return (last, i + p + 1);
    }
}

/// Benchmark/test hook for [`wide_last_before_nul_simd`] (the wcsrchr scan).
/// Not part of the public ABI.
///
/// # Safety
/// `s` must be a valid NUL-terminated wide string.
#[doc(hidden)]
pub unsafe fn bench_wide_last_before_nul_simd(s: *const u32, c: u32) -> (Option<usize>, usize) {
    unsafe { wide_last_before_nul_simd(s, c) }
}

// ---------------------------------------------------------------------------
// wcschr
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcschr(s: *const u32, c: u32) -> *mut u32 {
    if s.is_null() {
        return std::ptr::null_mut();
    }

    // Strict-mode fast path (DEFAULT deployed): strict passthrough has `bound ==
    // None`, so this is byte-identical to the `bound.is_none()` branch below.
    // Skips the ~9-10ns decide + observe membrane tax, mirroring narrow `strchr`
    // and the math/ctype fast paths.
    if runtime_policy::strict_passthrough_active() {
        let (idx, found) = unsafe { wide_find_or_nul_simd(s, c) };
        return if found {
            unsafe { s.add(idx) as *mut u32 }
        } else {
            std::ptr::null_mut()
        };
    }

    // COLD-TAIL SPLIT. The strict fast path needs its arguments and one call; the
    // validating body below needs the lot. Sharing one frame charged EVERY call for the
    // validating path's registers -- the prologue carried four to six callee-saved pushes
    // plus `sub $0x48,%rsp`. `wcsrchr` had the identical shape and this same split was
    // worth +11.00 Ir at every measured length; `wcslen` and `wcscpy` already carry it and
    // enter on a single push. These four were left without it.
    //
    // Cut at the strict gate: unlike `strlen` and `memcmp` there is no
    // `raw_passthrough`-style re-entrancy bypass between the gate and the validating body
    // here, so nothing that must stay inline is being moved behind `#[cold]`.
    unsafe { wcschr_validating(s, c) }
}

#[cold]
#[inline(never)]
unsafe fn wcschr_validating(s: *const u32, c: u32) -> *mut u32 {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        s as usize,
        0,
        false,
        known_remaining(s as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 6, true);
        return std::ptr::null_mut();
    }

    let bound = if repair_enabled(mode.heals_enabled(), decision.action) {
        known_remaining(s as usize).map(bytes_to_wchars)
    } else {
        None
    };

    // SAFETY: strict mode preserves raw wcschr behavior; hardened mode bounds scan.
    let (out, adverse, span) = unsafe {
        if bound.is_none() {
            // Common path: SIMD scan for `c`-or-NUL (byte-identical to the scalar
            // loop, including c=='\0' returning the terminator).
            let (idx, found) = wide_find_or_nul_simd(s, c);
            if found {
                (s.add(idx) as *mut u32, false, idx.saturating_add(1))
            } else {
                (std::ptr::null_mut(), false, idx.saturating_add(1))
            }
        } else {
            let mut i = 0usize;
            loop {
                if let Some(limit) = bound
                    && i >= limit
                {
                    break (std::ptr::null_mut(), true, i);
                }
                let ch = *s.add(i);
                if ch == c {
                    break (s.add(i) as *mut u32, false, i.saturating_add(1));
                }
                if ch == 0 {
                    break (std::ptr::null_mut(), false, i.saturating_add(1));
                }
                i += 1;
            }
        }
    };

    if adverse {
        record_truncation("wcschr", bound.unwrap_or(span), span, s as usize);
    }
    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(6, span * 4),
        adverse,
    );
    out
}

// ---------------------------------------------------------------------------
// wcsrchr
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsrchr(s: *const u32, c: u32) -> *mut u32 {
    if s.is_null() {
        return std::ptr::null_mut();
    }

    // Strict-mode fast path (DEFAULT deployed): strict passthrough has `bound ==
    // None`, byte-identical to the `bound.is_none()` branch below; skips the
    // decide + observe membrane tax.
    if runtime_policy::strict_passthrough_active() {
        let (last, _span) = unsafe { wide_last_before_nul_simd(s, c) };
        return last.map_or(std::ptr::null_mut(), |idx| unsafe {
            s.add(idx) as *mut u32
        });
    }

    // COLD-TAIL SPLIT. The strict fast path needs `s`, `c` and one call; the validating
    // body below needs the lot. Sharing one frame charged EVERY call for the validating
    // path's registers -- the prologue was `push %rbp; push %r15; push %r14; push %r12;
    // push %rbx; sub $0x40,%rsp`, five callee-saved registers and sixty-four bytes of
    // stack, on a function whose deployed path is a null test, a mode test and a call.
    //
    // That fixed charge is what makes SHORT wide strings lose: `wcsrchr` measured a flat
    // 126 Ir at BOTH length 8 and length 31 against live glibc's 43 and 69 -- 2.930x at
    // length 8, the worst ratio standing in the suite. `strcspn` had the identical shape
    // and this same split took it from 1.333x to parity.
    unsafe { wcsrchr_validating(s, c) }
}

#[cold]
#[inline(never)]
unsafe fn wcsrchr_validating(s: *const u32, c: u32) -> *mut u32 {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        s as usize,
        0,
        false,
        known_remaining(s as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 6, true);
        return std::ptr::null_mut();
    }

    let bound = if repair_enabled(mode.heals_enabled(), decision.action) {
        known_remaining(s as usize).map(bytes_to_wchars)
    } else {
        None
    };

    let (result, adverse, span) = unsafe {
        if bound.is_none() {
            let (last, span) = wide_last_before_nul_simd(s, c);
            (
                last.map_or(std::ptr::null_mut(), |idx| s.add(idx) as *mut u32),
                false,
                span,
            )
        } else {
            let mut result_local: *mut u32 = std::ptr::null_mut();
            let mut i = 0usize;
            loop {
                if let Some(limit) = bound
                    && i >= limit
                {
                    break (result_local, true, i);
                }
                let ch = *s.add(i);
                if ch == c {
                    result_local = s.add(i) as *mut u32;
                }
                if ch == 0 {
                    break (result_local, false, i.saturating_add(1));
                }
                i += 1;
            }
        }
    };
    if adverse {
        record_truncation("wcsrchr", bound.unwrap_or(span), span, s as usize);
    }
    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(6, span * 4),
        adverse,
    );
    result
}

// ---------------------------------------------------------------------------
// wcsstr
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
/// FUSED wcsstr for a NUL-terminated wide haystack (2 <= needle_len <= 256): the
/// wide analog of the byte `substr_fused` — search the haystack one page-bounded
/// chunk at a time (`wide_core::wcsstr` per window with a `needle_len-1` carry-over),
/// returning at the first match, so an EARLY match never pre-scans the whole
/// haystack. After `FUSED_EARLY_WINDOW` wchars with no match, finish the tail with a
/// single `scan_w_string(None)` + one search (ORIG's shape → absent ~ORIG).
/// Byte-identical to `wide_core::wcsstr` over the full NUL-terminated haystack.
///
/// PAGE-SAFE: each chunk read is bounded to the wchars remaining in the CURRENT
/// (mapped) 4 KiB page (`(4096 - (addr & 0xFFF)) / 4`, exact since wchar_t* is
/// 4-aligned); if no NUL is found before the boundary the string continues, so the
/// next page is mapped. `known_remaining` is unused (the strict path already scans
/// with `None`), so no tracked-buffer bounding is dropped.
///
/// # Safety
/// `haystack` valid NUL-terminated wide string; `needle` readable for `needle_len`
/// wchars with `2 <= needle_len <= 256`.
unsafe fn wcsstr_fused(haystack: *const u32, needle: *const u32, needle_len: usize) -> *mut u32 {
    // SAFETY: needle readable for needle_len wchars (caller contract).
    let ns = unsafe { std::slice::from_raw_parts(needle, needle_len) };
    let n0 = ns[0];
    let mut pos = 0usize; // absolute wchar offset to resume the first-wchar scan
    let mut miss_work = 0usize;
    loop {
        // First occurrence of needle[0] at/after `pos`, or the terminating NUL —
        // ONE page-safe NUL-aware pass (wcschr's scanner; guard-page proven), no
        // separate per-chunk NUL scan (the old chunked path double-scanned).
        // SAFETY: page-safe wide scan.
        let (i, found) = unsafe { wide_find_or_nul_simd(haystack.add(pos), n0) };
        if !found {
            return std::ptr::null_mut(); // NUL before another needle[0]
        }
        let cand = pos + i;
        // Verify needle[1..] at cand+1; stop at first mismatch or NUL (needle has no
        // NUL). Page-safe: reads only up to the NUL, which is mapped.
        let mut k = 1usize;
        let mut matched = true;
        while k < needle_len {
            // SAFETY: cand+k <= wcslen while wchars match, so within the mapped string.
            if unsafe { *haystack.add(cand + k) } != ns[k] {
                matched = false;
                break;
            }
            k += 1;
        }
        if matched {
            return unsafe { haystack.add(cand) as *mut u32 };
        }
        miss_work += needle_len;
        pos = cand + 1;
        // O(n+m) Two-Way bailout once verify work outweighs the scan distance
        // (adversarial common first wchar).
        if miss_work > cand.max(256) {
            // SAFETY: page-safe scan to NUL, then a bounded slice search.
            let (rest, _) = unsafe { scan_w_string(haystack.add(cand), None) };
            let win = unsafe { std::slice::from_raw_parts(haystack.add(cand), rest) };
            return match wide_core::wcsstr(win, ns) {
                Some(idx) => unsafe { haystack.add(cand + idx) as *mut u32 },
                None => std::ptr::null_mut(),
            };
        }
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsstr(haystack: *const u32, needle: *const u32) -> *mut u32 {
    if haystack.is_null() {
        return std::ptr::null_mut();
    }
    if needle.is_null() {
        return haystack as *mut u32;
    }

    // Strict-mode fast path (DEFAULT deployed): strict passthrough has both bounds
    // == None, so both scans terminate (not adverse) — byte-identical to the strict
    // full body below; skips the decide + observe membrane tax.
    //
    // TRACKED INVALID INPUT REFUSES (bd-7ilguh): a wide string whose TRACKED
    // allocation carries no NUL is not a string; scanning past the tracked extent
    // (glibc UB parity) reads heap garbage and can "match" it, inventing a
    // substring the caller never wrote. When the allocator knows the extent and
    // the scan hits the end without a terminator, the deterministic repair is to
    // refuse: return NULL ("not found"), never a match inside invented data.
    // Untracked pointers (string literals, stack arrays) keep byte-identical
    // glibc semantics — no bound is knowable, so nothing changes.
    if runtime_policy::strict_passthrough_active() {
        return unsafe {
            let needle_track = known_remaining(needle as usize).map(bytes_to_wchars);
            let (needle_len, needle_terminated) = scan_w_string(needle, needle_track);
            if needle_track.is_some() && !needle_terminated {
                return std::ptr::null_mut();
            }
            if needle_len == 0 {
                return haystack as *mut u32;
            }
            // A tracked haystack without a terminator refuses too; untracked
            // haystacks keep the fused no-prescan path (no bound is knowable).
            let hay_track = known_remaining(haystack as usize).map(bytes_to_wchars);
            if let Some(bound) = hay_track {
                let (_, hay_terminated) = scan_w_string(haystack, Some(bound));
                if !hay_terminated {
                    return std::ptr::null_mut();
                }
            }
            // FUSED page-chunked search — no whole-haystack pre-scan, returns at the
            // first match (mirrors the byte strstr fused path). The strict path already
            // scans with None (no tracked-buffer bound), so nothing is dropped.
            if (2..=256).contains(&needle_len) {
                return wcsstr_fused(haystack, needle, needle_len);
            }
            let (hay_len, _) = scan_w_string(haystack, None);
            if hay_len >= needle_len {
                let hay_slice = std::slice::from_raw_parts(haystack, hay_len);
                let needle_slice = std::slice::from_raw_parts(needle, needle_len);
                match wide_core::wcsstr(hay_slice, needle_slice) {
                    Some(idx) => haystack.add(idx) as *mut u32,
                    None => std::ptr::null_mut(),
                }
            } else {
                std::ptr::null_mut()
            }
        };
    }

    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        haystack as usize,
        0,
        false,
        known_remaining(haystack as usize).is_none() && known_remaining(needle as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 10, true);
        return std::ptr::null_mut();
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let hay_bound = if repair {
        known_remaining(haystack as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let needle_bound = if repair {
        known_remaining(needle as usize).map(bytes_to_wchars)
    } else {
        None
    };

    let (out, adverse, work) = unsafe {
        let (needle_len, needle_terminated) = scan_w_string(needle, needle_bound);
        let (hay_len, hay_terminated) = scan_w_string(haystack, hay_bound);
        let mut out_local = std::ptr::null_mut();
        let work_local;

        // TRACKED INVALID INPUT REFUSES (bd-7ilguh): mirrors the strict fast
        // path. A bounded scan that hit its tracked extent without a NUL means
        // the caller handed us a non-string; searching the clamped extent would
        // invent a match inside data the caller never NUL-terminated. Refuse
        // (NULL) and let the existing truncation-evidence recording below audit
        // the refusal — do NOT search the clamped extent.
        let tracked_invalid = (needle_bound.is_some() && !needle_terminated)
            || (hay_bound.is_some() && !hay_terminated);
        if tracked_invalid {
            work_local = hay_len.max(needle_len);
        } else if needle_len == 0 {
            out_local = haystack as *mut u32;
            work_local = 1;
        } else if hay_len >= needle_len {
            // Route to the core wide Two-Way searcher (O(hay+needle)) instead of
            // the old O(hay_len * needle_len) double loop (CPU-DoS vector on
            // adversarial inputs). `hay_len`/`needle_len` already bake in any
            // membrane clamp, so the bounded slices are safe. Byte-identical
            // leftmost match.
            let hay_slice = std::slice::from_raw_parts(haystack, hay_len);
            let needle_slice = std::slice::from_raw_parts(needle, needle_len);
            match wide_core::wcsstr(hay_slice, needle_slice) {
                Some(idx) => {
                    out_local = haystack.add(idx) as *mut u32;
                    work_local = idx.saturating_add(needle_len);
                }
                None => {
                    work_local = hay_len;
                }
            }
        } else {
            work_local = hay_len;
        }

        (
            out_local,
            !hay_terminated || !needle_terminated,
            work_local.max(needle_len),
        )
    };

    if adverse {
        record_truncation(
            "wcsstr",
            hay_bound
                .unwrap_or(work)
                .saturating_add(needle_bound.unwrap_or(0)),
            work,
            bound_causing_address(
                haystack as usize,
                hay_bound,
                Some(needle as usize),
                needle_bound,
            ),
        );
    }
    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(10, work * 4),
        adverse,
    );
    out
}

// ---------------------------------------------------------------------------
// wmemcpy
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wmemcpy(dst: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    if n == 0 {
        return dst;
    }
    if dst.is_null() || src.is_null() {
        return std::ptr::null_mut();
    }

    // Strict-mode fast path (DEFAULT deployed): strict passthrough does not clamp
    // (`copy_len == n`), byte-identical to the strict full path; skips the decide +
    // observe membrane tax (~9-10ns/call, see wcscmp). Cold validating tail is split
    // out so strict calls stay 0-push frameless.
    if runtime_policy::strict_passthrough_active() {
        // Inline SIMD copy instead of std::ptr::copy (which for a wide u32 copy lowers to
        // the interposed memmove symbol — measured ~34x glibc, 1408ns at n=1024). wmemcpy's
        // C contract is disjoint (memcpy semantics), so the forward wide_copy_n is correct.
        unsafe { wide_copy_n(dst, src, n) };
        return dst;
    }

    unsafe { wmemcpy_validating(dst, src, n) }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn wmemcpy_validating(dst: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        dst as usize,
        n.saturating_mul(4),
        true,
        known_remaining(dst as usize).is_none() && known_remaining(src as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(
            ApiFamily::StringMemory,
            decision.profile,
            runtime_policy::scaled_cost(7, n.saturating_mul(4)),
            true,
        );
        return std::ptr::null_mut();
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let src_bound = if repair {
        known_remaining(src as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let dst_bound = if repair {
        known_remaining_for_write(dst as usize, n.saturating_mul(4)).map(bytes_to_wchars)
    } else {
        None
    };

    let (copy_len, clamped) = if repair {
        let max_src = src_bound.unwrap_or(usize::MAX);
        let max_dst = dst_bound.unwrap_or(usize::MAX);
        let limit = max_src.min(max_dst);
        if n > limit {
            record_truncation(
                "wmemcpy",
                n,
                limit,
                bound_causing_address(dst as usize, dst_bound, Some(src as usize), src_bound),
            );
            (limit, true)
        } else {
            (n, false)
        }
    } else {
        (n, false)
    };

    if copy_len > 0 {
        unsafe {
            std::ptr::copy_nonoverlapping(src, dst, copy_len);
        }
    }

    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(7, copy_len * 4),
        clamped,
    );
    dst
}

// ---------------------------------------------------------------------------
// wmemmove
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wmemmove(dst: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    if n == 0 {
        return dst;
    }
    if dst.is_null() || src.is_null() {
        return std::ptr::null_mut();
    }

    // Strict-mode fast path (DEFAULT deployed): strict passthrough does not clamp
    // (`copy_len == n`), byte-identical to the strict full path; skips the decide +
    // observe membrane tax. Uses the self-contained overlap-safe move (NOT std::ptr::copy
    // → the buggy frankenlibc memmove symbol, see wide_move_n).
    if runtime_policy::strict_passthrough_active() {
        unsafe { wide_move_n(dst, src, n) };
        return dst;
    }

    unsafe { wmemmove_validating(dst, src, n) }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn wmemmove_validating(dst: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        dst as usize,
        n.saturating_mul(4),
        true,
        known_remaining(dst as usize).is_none() && known_remaining(src as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(
            ApiFamily::StringMemory,
            decision.profile,
            runtime_policy::scaled_cost(8, n.saturating_mul(4)),
            true,
        );
        return std::ptr::null_mut();
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let mut copy_len = n;
    let mut clamped = false;

    if repair {
        let src_rem = known_remaining(src as usize)
            .map(bytes_to_wchars)
            .unwrap_or(usize::MAX);
        let dst_rem = known_remaining_for_write(dst as usize, n.saturating_mul(4))
            .map(bytes_to_wchars)
            .unwrap_or(usize::MAX);
        let limit = src_rem.min(dst_rem);
        if n > limit {
            copy_len = limit;
            clamped = true;
            let address = if src_rem < dst_rem {
                src as usize
            } else {
                dst as usize
            };
            record_truncation("wmemmove", n, limit, address);
        }
    }

    if copy_len > 0 {
        // Overlap-safe, self-contained (avoids the buggy memmove symbol std::ptr::copy
        // would call — see wide_move_n).
        unsafe {
            wide_move_n(dst, src, copy_len);
        }
    }

    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(8, copy_len * 4),
        clamped,
    );
    dst
}

// ---------------------------------------------------------------------------
// wmemset
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wmemset(dst: *mut u32, c: u32, n: usize) -> *mut u32 {
    if n == 0 {
        return dst;
    }
    if dst.is_null() {
        return std::ptr::null_mut();
    }

    // Strict-mode fast path (DEFAULT deployed): strict passthrough does not clamp
    // (`fill_len == n`), byte-identical to the strict full path; skips the decide +
    // observe membrane tax. Cold validating tail is split out so strict calls stay
    // frameless.
    if runtime_policy::strict_passthrough_active() {
        unsafe { std::slice::from_raw_parts_mut(dst, n).fill(c) };
        return dst;
    }

    unsafe { wmemset_validating(dst, c, n) }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn wmemset_validating(dst: *mut u32, c: u32, n: usize) -> *mut u32 {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        dst as usize,
        n.saturating_mul(4),
        true,
        known_remaining(dst as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(
            ApiFamily::StringMemory,
            decision.profile,
            runtime_policy::scaled_cost(6, n.saturating_mul(4)),
            true,
        );
        return std::ptr::null_mut();
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let mut fill_len = n;
    let mut clamped = false;

    if repair {
        let dst_rem = known_remaining_for_write(dst as usize, n.saturating_mul(4))
            .map(bytes_to_wchars)
            .unwrap_or(usize::MAX);
        if n > dst_rem {
            fill_len = dst_rem;
            clamped = true;
            record_truncation("wmemset", n, dst_rem, dst as usize);
        }
    }

    if fill_len > 0 {
        unsafe {
            let slice = std::slice::from_raw_parts_mut(dst, fill_len);
            slice.fill(c);
        }
    }

    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(6, fill_len * 4),
        clamped,
    );
    dst
}

// ---------------------------------------------------------------------------
// wmemcmp
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wmemcmp(s1: *const u32, s2: *const u32, n: usize) -> c_int {
    if n == 0 {
        return 0;
    }
    if s1.is_null() || s2.is_null() {
        return 0;
    }

    // Strict-mode fast path (DEFAULT deployed): strict passthrough has no clamp
    // (`cmp_len == n`), byte-identical to the strict body — SIMD core wmemcmp over
    // exactly `n` elements. Skips the decide + observe membrane tax.
    if runtime_policy::strict_passthrough_active() {
        return unsafe {
            let a = std::slice::from_raw_parts(s1, n);
            let b = std::slice::from_raw_parts(s2, n);
            frankenlibc_core::string::wide::wmemcmp(a, b, n)
        };
    }

    // COLD-TAIL SPLIT. The strict fast path needs its arguments and one call; the
    // validating body below needs the lot. Sharing one frame charged EVERY call for the
    // validating path's registers -- the prologue carried four to six callee-saved pushes
    // plus `sub $0x48,%rsp`. `wcsrchr` had the identical shape and this same split was
    // worth +11.00 Ir at every measured length; `wcslen` and `wcscpy` already carry it and
    // enter on a single push. These four were left without it.
    //
    // Cut at the strict gate: unlike `strlen` and `memcmp` there is no
    // `raw_passthrough`-style re-entrancy bypass between the gate and the validating body
    // here, so nothing that must stay inline is being moved behind `#[cold]`.
    unsafe { wmemcmp_validating(s1, s2, n) }
}

#[cold]
#[inline(never)]
unsafe fn wmemcmp_validating(s1: *const u32, s2: *const u32, n: usize) -> c_int {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        s1 as usize,
        n.saturating_mul(4),
        false,
        known_remaining(s1 as usize).is_none() && known_remaining(s2 as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(
            ApiFamily::StringMemory,
            decision.profile,
            runtime_policy::scaled_cost(6, n.saturating_mul(4)),
            true,
        );
        return 0;
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let mut cmp_len = n;
    let mut clamped = false;

    if repair {
        let s1_rem = known_remaining(s1 as usize)
            .map(bytes_to_wchars)
            .unwrap_or(usize::MAX);
        let s2_rem = known_remaining(s2 as usize)
            .map(bytes_to_wchars)
            .unwrap_or(usize::MAX);
        let limit = s1_rem.min(s2_rem);
        if n > limit {
            cmp_len = limit;
            clamped = true;
            let address = if s2_rem < s1_rem {
                s2 as usize
            } else {
                s1 as usize
            };
            record_truncation("wmemcmp", n, limit, address);
        }
    }

    // Delegate to the SIMD core wmemcmp (unrolled Simd<u32,N> equality panels)
    // instead of the scalar element loop; identical signed-wchar_t semantics
    // (-1/0/1 on the first differing element, all-equal => 0).
    let result = unsafe {
        let a = std::slice::from_raw_parts(s1, cmp_len);
        let b = std::slice::from_raw_parts(s2, cmp_len);
        frankenlibc_core::string::wide::wmemcmp(a, b, cmp_len)
    };

    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(6, cmp_len * 4),
        clamped,
    );
    result
}

// ---------------------------------------------------------------------------
// wmemchr
// ---------------------------------------------------------------------------

#[inline(always)]
unsafe fn wmemchr_page_bounded(s: *const u32, c: u32, bound: usize) -> Option<usize> {
    if bound <= wide_elems_to_page_end(s) {
        let slice = unsafe { std::slice::from_raw_parts(s, bound) };
        return frankenlibc_core::string::wide::wmemchr(slice, c, bound);
    }
    unsafe { wmemchr_page_bounded_long(s, c, bound) }
}

#[inline(never)]
unsafe fn wmemchr_page_bounded_long(s: *const u32, c: u32, bound: usize) -> Option<usize> {
    const ELEM: usize = size_of::<u32>();
    let mut done = 0usize;
    while done < bound {
        let here = s.wrapping_add(done);
        let to_page_end = WIDE_SCAN_PAGE - (here as usize & (WIDE_SCAN_PAGE - 1));
        let chunk = (bound - done).min((to_page_end / ELEM).max(1));
        let slice = unsafe { std::slice::from_raw_parts(here, chunk) };
        if let Some(idx) = frankenlibc_core::string::wide::wmemchr(slice, c, chunk) {
            return Some(done + idx);
        }
        done += chunk;
    }
    None
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wmemchr(s: *const u32, c: u32, n: usize) -> *mut u32 {
    if n == 0 || s.is_null() {
        return std::ptr::null_mut();
    }

    // Strict-mode fast path (DEFAULT deployed): strict passthrough does not clamp
    // (`repair` false → `scan_len == n`), so this is byte-identical to the strict
    // full path; skips the decide + observe membrane tax (~9-10ns/call, see wcscmp).
    if runtime_policy::strict_passthrough_active() {
        return match unsafe { wmemchr_page_bounded(s, c, n) } {
            Some(i) => s.wrapping_add(i) as *mut u32,
            None => std::ptr::null_mut(),
        };
    }

    // COLD-TAIL SPLIT. The strict fast path needs its arguments and one call; the
    // validating body below needs the lot. Sharing one frame charged EVERY call for the
    // validating path's registers -- the prologue carried four to six callee-saved pushes
    // plus `sub $0x48,%rsp`. `wcsrchr` had the identical shape and this same split was
    // worth +11.00 Ir at every measured length; `wcslen` and `wcscpy` already carry it and
    // enter on a single push. These four were left without it.
    //
    // Cut at the strict gate: unlike `strlen` and `memcmp` there is no
    // `raw_passthrough`-style re-entrancy bypass between the gate and the validating body
    // here, so nothing that must stay inline is being moved behind `#[cold]`.
    unsafe { wmemchr_validating(s, c, n) }
}

#[cold]
#[inline(never)]
unsafe fn wmemchr_validating(s: *const u32, c: u32, n: usize) -> *mut u32 {
    let rem_bytes = known_remaining(s as usize);
    let req_bytes = n.saturating_mul(4);
    let decision_bytes =
        rem_bytes.map_or_else(|| req_bytes.min(WIDE_SCAN_PAGE), |b| req_bytes.min(b));
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        s as usize,
        decision_bytes,
        false,
        rem_bytes.is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(
            ApiFamily::StringMemory,
            decision.profile,
            runtime_policy::scaled_cost(6, decision_bytes),
            true,
        );
        return std::ptr::null_mut();
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let mut scan_len = n;
    let mut clamped_by_rem = false;

    if repair {
        let s_rem = rem_bytes.map(bytes_to_wchars).unwrap_or(usize::MAX);
        if n > s_rem {
            scan_len = s_rem;
            clamped_by_rem = true;
        }
    }

    // Delegate to the page-bounded SIMD core wmemchr (64-lane Simd<u32> panels + O(1) lane resolve).
    let found = if scan_len == 0 {
        None
    } else {
        unsafe { wmemchr_page_bounded(s, c, scan_len) }
    };
    let adverse = clamped_by_rem && found.is_none();
    if adverse {
        record_truncation("wmemchr", n, scan_len, s as usize);
    }
    let scanned_elems = found.map_or(scan_len, |i| i.saturating_add(1));

    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(6, scanned_elems.saturating_mul(4)),
        adverse,
    );
    match found {
        Some(i) => s.wrapping_add(i) as *mut u32,
        None => std::ptr::null_mut(),
    }
}

// ---------------------------------------------------------------------------
// wcsncat
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsncat(dst: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    if dst.is_null() || src.is_null() || n == 0 {
        return dst;
    }

    // Strict-mode fast path (DEFAULT deployed): byte-identical to the strict
    // unbounded append below — append `min(strlen(src), n)` wchars at dst's end,
    // then NUL-terminate. Skips the ~640ns wide WRITE membrane full path (see wcscpy).
    if runtime_policy::strict_passthrough_active() {
        unsafe {
            // Append point (inherent dst-end scan), then FUSE the bounded src scan+copy in
            // one pass (128B tier) instead of the scan_w_string(Some(n)) + wide_copy_n
            // two-pass (two reads; 8-lane copy for n<1024). wide_fused_ncopy copies the
            // min(strlen(src),n) real chars and returns the count; we NUL-terminate. Byte-
            // identical; same fused kernel measured 1.03-2.34x for wcsncpy (wcsncpy_fused_ab).
            let (dst_len, _) = scan_w_string(dst.cast_const(), None);
            let copy_len = wide_fused_ncopy(dst.add(dst_len), src, n);
            *dst.add(dst_len + copy_len) = 0;
        }
        return dst;
    }

    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        dst as usize,
        0,
        true,
        known_remaining(dst as usize).is_none() && known_remaining(src as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 8, true);
        return std::ptr::null_mut();
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let dst_bound = if repair {
        known_remaining(dst as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let src_bound = if repair {
        known_remaining(src as usize).map(bytes_to_wchars)
    } else {
        None
    };

    let (work, adverse) = unsafe {
        let (dst_len, _dst_terminated) = scan_w_string(dst.cast_const(), dst_bound);
        let (src_len, src_terminated) = scan_w_string(src, src_bound);
        let copy_len = src_len.min(n);

        if repair {
            match dst_bound {
                Some(0) => {
                    record_truncation("wcsncat", copy_len.saturating_add(1), 0, dst as usize);
                    (0, true)
                }
                Some(limit) => {
                    let available = limit.saturating_sub(dst_len.saturating_add(1));
                    let actual_copy = copy_len.min(available);
                    if actual_copy > 0 {
                        std::ptr::copy_nonoverlapping(src, dst.add(dst_len), actual_copy);
                    }
                    *dst.add(dst_len.saturating_add(actual_copy)) = 0;
                    let truncated = !src_terminated || actual_copy < copy_len;
                    if truncated {
                        let address = if actual_copy < copy_len {
                            dst as usize
                        } else {
                            src as usize
                        };
                        record_truncation(
                            "wcsncat",
                            copy_len.saturating_add(1),
                            actual_copy,
                            address,
                        );
                    }
                    (
                        dst_len.saturating_add(actual_copy).saturating_add(1),
                        truncated,
                    )
                }
                None => {
                    if copy_len > 0 {
                        std::ptr::copy_nonoverlapping(src, dst.add(dst_len), copy_len);
                    }
                    *dst.add(dst_len + copy_len) = 0;
                    (dst_len + copy_len + 1, false)
                }
            }
        } else {
            if copy_len > 0 {
                std::ptr::copy_nonoverlapping(src, dst.add(dst_len), copy_len);
            }
            *dst.add(dst_len + copy_len) = 0;
            (dst_len + copy_len + 1, false)
        }
    };

    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(9, work * 4),
        adverse,
    );
    dst
}

// ---------------------------------------------------------------------------
// wcsdup
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsdup(s: *const u32) -> *mut u32 {
    if s.is_null() {
        return std::ptr::null_mut();
    }

    // Strict-mode fast path (DEFAULT deployed): byte-identical to the strict body
    // (repair=false → bound None → scan s, malloc(len+1), copy, NUL). Skips decide +
    // observe. Mirrors narrow `strdup` + `wcscpy` fast paths. (malloc dominates, so the
    // margin is smaller than the pure-scan fns, but wcsdup is hot in wide code.)
    if runtime_policy::strict_passthrough_active() {
        return unsafe {
            let (len, _) = scan_w_string(s, None);
            let ptr = crate::malloc_abi::malloc((len + 1) * 4) as *mut u32;
            if ptr.is_null() {
                return std::ptr::null_mut();
            }
            // Inline SIMD copy, not copy_nonoverlapping (wide u32 copy -> interposed
            // memcpy symbol, ~2 GB/s / up to 34x glibc at large len). `len` is already
            // known from the scan above, so wide_copy_n copies exactly it.
            wide_copy_n(ptr, s, len);
            *ptr.add(len) = 0;
            ptr
        };
    }

    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        s as usize,
        0,
        false,
        known_remaining(s as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 8, true);
        return std::ptr::null_mut();
    }

    let bound = if repair_enabled(mode.heals_enabled(), decision.action) {
        known_remaining(s as usize).map(bytes_to_wchars)
    } else {
        None
    };

    unsafe {
        let (len, _terminated) = scan_w_string(s, bound);
        let alloc_elems = len + 1;
        let alloc_bytes = alloc_elems * 4;

        // Route through FrankenLibC's allocator entrypoint so replacement
        // builds do not retain a direct host libc allocation edge.
        let ptr = crate::malloc_abi::malloc(alloc_bytes) as *mut u32;
        if ptr.is_null() {
            runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 8, true);
            return std::ptr::null_mut();
        }

        std::ptr::copy_nonoverlapping(s, ptr, len);
        *ptr.add(len) = 0;

        runtime_policy::observe(
            ApiFamily::StringMemory,
            decision.profile,
            runtime_policy::scaled_cost(8, alloc_bytes),
            false,
        );
        ptr
    }
}

// ---------------------------------------------------------------------------
// wcsspn
// ---------------------------------------------------------------------------

/// O(1)-lookup wide character set for wcsspn/wcscspn/wcspbrk. A 128-entry ASCII table
/// gives O(1) membership for the common ASCII case; non-ASCII set members fall back to a
/// linear scan of the original slice. Replaces the per-character linear `set.contains(c)`
/// (O(s_len * set_len)) — measured 1.8-4.5x over the scalar loop and 2.6-6.7x over glibc.
struct WideCharSet<'a> {
    ascii: [bool; 128],
    rest: &'a [u32],
    has_nonascii: bool,
}

impl<'a> WideCharSet<'a> {
    /// # Safety
    /// `set` must be valid for `len` elements.
    unsafe fn new(set: *const u32, len: usize) -> Self {
        let mut ascii = [false; 128];
        let mut has_nonascii = false;
        for k in 0..len {
            let a = unsafe { *set.add(k) };
            if a < 128 {
                ascii[a as usize] = true;
            } else {
                has_nonascii = true;
            }
        }
        let rest = unsafe { std::slice::from_raw_parts(set, len) };
        Self {
            ascii,
            rest,
            has_nonascii,
        }
    }

    #[inline]
    fn contains(&self, c: u32) -> bool {
        if c < 128 {
            self.ascii[c as usize]
        } else {
            self.has_nonascii && self.rest.contains(&c)
        }
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsspn(s: *const u32, accept: *const u32) -> usize {
    if s.is_null() || accept.is_null() {
        return 0;
    }

    // Strict-mode fast path (DEFAULT deployed): strict passthrough has both bounds
    // == None, byte-identical to the strict full body below; skips the decide +
    // observe membrane tax (~9-10ns/call, see wcscmp).
    if runtime_policy::strict_passthrough_active() {
        return unsafe {
            let (accept_len, _) = scan_w_string(accept, None);
            // LAZY early-stopping scan — stop at the first non-member (or NUL, which is
            // never in the accept set), with NO full-haystack pre-scan. The old body did
            // scan_w_string(s) over the WHOLE string first, making an early stop O(n)
            // instead of O(span) (glibc stops early); this matches the narrow strspn.
            if accept_len == 1 {
                // 1-char accept: direct compare, no WideCharSet build (the 128-bool init).
                let c = *accept;
                let mut i = 0usize;
                while *s.add(i) == c {
                    i += 1;
                }
                return i;
            }
            // DIRECT COMPARE for 2..=4 members, the gap the narrow side does not have.
            // `strspn` and `strcspn` both intercept accept sets of 1..=4 with splat
            // compares before any set structure is built; the wide side stopped at 1 and
            // sent everything larger to `WideCharSet::new`, which zeroes and fills a
            // 128-bool table. That table is why this entry carried `sub $0x118` -- 280
            // bytes of stack -- and it was being built to answer a question four
            // comparisons settle.
            //
            // Measured against live glibc before this change: `wcsspn` with a 3-member set
            // was 112.97 Ir against 42.00 (2.690x), the worst ratio in the suite, on a call
            // that stops at the FIRST element -- so nearly all of it was table build.
            //
            // Padding with `a0` when the set is shorter is safe: `accept_len >= 2` here and
            // `accept` is NUL-terminated, so `a0` is never 0 and a NUL in `s` still fails
            // every comparison and ends the span, exactly as the table did.
            // `(2..=4)`, NOT `<= 4`. An EMPTY accept set also satisfies `<= 4`, and then
            // `a0` is the terminator itself: `*accept.add(1)` reads past the end of the
            // set, and a NUL in `s` matches `a0`, so the span runs off the string. The
            // `WideCharSet` path handled length 0 correctly by having no members at all.
            // Caught by the empty-set case in `wspan_conf` -- 4 failures, strict mode only,
            // because hardened never takes this fast path.
            // `(2..=3)`, not `(2..=4)`. Four members were measured and REJECTED: the
            // direct chain costs one comparison per member per element, so at four it
            // loses to a single table lookup once the span is long -- `wcsspn` with a
            // 4-member set over a 100-element span measured -56 Ir, while two and three
            // members won +332 and +333. Three is where the crossover sits on this shape.
            if (2..=3).contains(&accept_len) {
                let a0 = *accept;
                let a1 = *accept.add(1);
                let a2 = if accept_len > 2 { *accept.add(2) } else { a0 };
                let mut i = 0usize;
                loop {
                    let ch = *s.add(i);
                    if ch != a0 && ch != a1 && ch != a2 {
                        return i;
                    }
                    i += 1;
                }
            }
            let set = WideCharSet::new(accept, accept_len);
            let mut i = 0usize;
            while set.contains(*s.add(i)) {
                i += 1;
            }
            i
        };
    }

    // COLD-TAIL SPLIT. The strict fast path needs its two pointers and a scan; the
    // validating body below needs the lot. Sharing one frame charged EVERY call for the
    // validating path's registers. Prologue survey of the deployed object put these four
    // among the most expensive entries in the library: `wcsspn`, `wcspbrk` and `wcscspn`
    // each entered on six callee-saved pushes plus `sub $0x128,%rsp` -- 296 bytes of
    // stack -- and `strpbrk` on six pushes plus `sub $0xb8`.
    //
    // Their siblings already had it: `strspn` and `strcspn` carry `_validating` splits,
    // and the same cut was worth +13 to +17 Ir on `wcschr`/`wmemchr`/`wmemcmp`/`wcscmp`
    // and +11 on `wcsrchr`. Cut at the strict gate: none of these four has a
    // `raw_passthrough`-style re-entrancy bypass between the gate and the validating
    // body, which is the thing that forces `strlen` and `memcmp` to cut lower.
    unsafe { wcsspn_validating(s, accept) }
}

#[cold]
#[inline(never)]
unsafe fn wcsspn_validating(s: *const u32, accept: *const u32) -> usize {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        s as usize,
        0,
        false,
        known_remaining(s as usize).is_none() && known_remaining(accept as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 7, true);
        return 0;
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let s_bound = if repair {
        known_remaining(s as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let accept_bound = if repair {
        known_remaining(accept as usize).map(bytes_to_wchars)
    } else {
        None
    };

    let result = unsafe {
        let (accept_len, _) = scan_w_string(accept, accept_bound);
        let set = WideCharSet::new(accept, accept_len);
        let (s_len, _) = scan_w_string(s, s_bound);
        let mut count = 0usize;
        for i in 0..s_len {
            if set.contains(*s.add(i)) {
                count += 1;
            } else {
                break;
            }
        }
        count
    };

    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(7, result * 4),
        false,
    );
    result
}

// ---------------------------------------------------------------------------
// wcscspn
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcscspn(s: *const u32, reject: *const u32) -> usize {
    if s.is_null() || reject.is_null() {
        return 0;
    }

    // Strict-mode fast path (DEFAULT deployed): byte-identical to the strict full
    // body below; skips the decide + observe membrane tax.
    if runtime_policy::strict_passthrough_active() {
        return unsafe {
            let (reject_len, _) = scan_w_string(reject, None);
            // LAZY early-stopping scan — stop at the first reject member OR the NUL, with
            // NO full-haystack pre-scan (the old scan_w_string(s) made an early stop O(n)
            // instead of O(span)). NB: unlike wcsspn, the NUL is NOT a reject member, so
            // the NUL terminator must be tested explicitly.
            if reject_len == 1 {
                let c = *reject;
                let mut i = 0usize;
                loop {
                    let x = *s.add(i);
                    if x == 0 || x == c {
                        break;
                    }
                    i += 1;
                }
                return i;
            }
            let set = WideCharSet::new(reject, reject_len);
            let mut i = 0usize;
            loop {
                let x = *s.add(i);
                if x == 0 || set.contains(x) {
                    break;
                }
                i += 1;
            }
            i
        };
    }

    // COLD-TAIL SPLIT. The strict fast path needs its two pointers and a scan; the
    // validating body below needs the lot. Sharing one frame charged EVERY call for the
    // validating path's registers. Prologue survey of the deployed object put these four
    // among the most expensive entries in the library: `wcsspn`, `wcspbrk` and `wcscspn`
    // each entered on six callee-saved pushes plus `sub $0x128,%rsp` -- 296 bytes of
    // stack -- and `strpbrk` on six pushes plus `sub $0xb8`.
    //
    // Their siblings already had it: `strspn` and `strcspn` carry `_validating` splits,
    // and the same cut was worth +13 to +17 Ir on `wcschr`/`wmemchr`/`wmemcmp`/`wcscmp`
    // and +11 on `wcsrchr`. Cut at the strict gate: none of these four has a
    // `raw_passthrough`-style re-entrancy bypass between the gate and the validating
    // body, which is the thing that forces `strlen` and `memcmp` to cut lower.
    unsafe { wcscspn_validating(s, reject) }
}

#[cold]
#[inline(never)]
unsafe fn wcscspn_validating(s: *const u32, reject: *const u32) -> usize {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        s as usize,
        0,
        false,
        known_remaining(s as usize).is_none() && known_remaining(reject as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 7, true);
        return 0;
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let s_bound = if repair {
        known_remaining(s as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let reject_bound = if repair {
        known_remaining(reject as usize).map(bytes_to_wchars)
    } else {
        None
    };

    let result = unsafe {
        let (reject_len, _) = scan_w_string(reject, reject_bound);
        let set = WideCharSet::new(reject, reject_len);
        let (s_len, _) = scan_w_string(s, s_bound);
        let mut count = 0usize;
        for i in 0..s_len {
            if set.contains(*s.add(i)) {
                break;
            }
            count += 1;
        }
        count
    };

    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(7, result * 4),
        false,
    );
    result
}

// ---------------------------------------------------------------------------
// wcspbrk
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcspbrk(s: *const u32, accept: *const u32) -> *mut u32 {
    if s.is_null() || accept.is_null() {
        return std::ptr::null_mut();
    }

    // Strict-mode fast path (DEFAULT deployed): byte-identical to the strict full
    // body below; skips the decide + observe membrane tax.
    if runtime_policy::strict_passthrough_active() {
        unsafe {
            let (accept_len, _) = scan_w_string(accept, None);
            // LAZY early-stopping scan — return at the first accept member, null at the
            // NUL, with NO full-haystack pre-scan (the old scan_w_string(s) made an early
            // hit O(n) instead of O(span)).
            if accept_len == 1 {
                let c = *accept;
                let mut i = 0usize;
                loop {
                    let x = *s.add(i);
                    if x == 0 {
                        return std::ptr::null_mut();
                    }
                    if x == c {
                        return s.add(i) as *mut u32;
                    }
                    i += 1;
                }
            }
            let set = WideCharSet::new(accept, accept_len);
            let mut i = 0usize;
            loop {
                let x = *s.add(i);
                if x == 0 {
                    return std::ptr::null_mut();
                }
                if set.contains(x) {
                    return s.add(i) as *mut u32;
                }
                i += 1;
            }
        }
    }

    // COLD-TAIL SPLIT. The strict fast path needs its two pointers and a scan; the
    // validating body below needs the lot. Sharing one frame charged EVERY call for the
    // validating path's registers. Prologue survey of the deployed object put these four
    // among the most expensive entries in the library: `wcsspn`, `wcspbrk` and `wcscspn`
    // each entered on six callee-saved pushes plus `sub $0x128,%rsp` -- 296 bytes of
    // stack -- and `strpbrk` on six pushes plus `sub $0xb8`.
    //
    // Their siblings already had it: `strspn` and `strcspn` carry `_validating` splits,
    // and the same cut was worth +13 to +17 Ir on `wcschr`/`wmemchr`/`wmemcmp`/`wcscmp`
    // and +11 on `wcsrchr`. Cut at the strict gate: none of these four has a
    // `raw_passthrough`-style re-entrancy bypass between the gate and the validating
    // body, which is the thing that forces `strlen` and `memcmp` to cut lower.
    unsafe { wcspbrk_validating(s, accept) }
}

#[cold]
#[inline(never)]
unsafe fn wcspbrk_validating(s: *const u32, accept: *const u32) -> *mut u32 {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        s as usize,
        0,
        false,
        known_remaining(s as usize).is_none() && known_remaining(accept as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 7, true);
        return std::ptr::null_mut();
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let s_bound = if repair {
        known_remaining(s as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let accept_bound = if repair {
        known_remaining(accept as usize).map(bytes_to_wchars)
    } else {
        None
    };

    let (result, span) = unsafe {
        let (accept_len, _) = scan_w_string(accept, accept_bound);
        let set = WideCharSet::new(accept, accept_len);
        let (s_len, _) = scan_w_string(s, s_bound);
        let mut found: *mut u32 = std::ptr::null_mut();
        let mut work = s_len;
        for i in 0..s_len {
            if set.contains(*s.add(i)) {
                found = s.add(i) as *mut u32;
                work = i + 1;
                break;
            }
        }
        (found, work)
    };

    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(7, span * 4),
        false,
    );
    result
}

// ---------------------------------------------------------------------------
// wcstok
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstok(
    s: *mut u32,
    delim: *const u32,
    save_ptr: *mut *mut u32,
) -> *mut u32 {
    if delim.is_null() || save_ptr.is_null() {
        return std::ptr::null_mut();
    }

    // Determine the starting pointer: s if non-null, else *save_ptr
    let start = unsafe {
        if !s.is_null() {
            s
        } else {
            let saved = *save_ptr;
            if saved.is_null() {
                return std::ptr::null_mut();
            }
            saved
        }
    };

    // Strict-mode fast path (DEFAULT deployed): byte-identical to the full body's
    // delim scan + skip-leading/find-end tokenize + `*save_ptr` update, but skips the
    // WRITE decide + observe membrane (the wide write family is ~655ns/call). Strict =
    // glibc semantics (no clamp), so the in-place NUL write is unchanged; hardened mode
    // keeps the full validating path below.
    if runtime_policy::strict_passthrough_active() {
        return unsafe {
            // Unbounded page-safe delim scan (valid delim is NUL-terminated), skipping
            // the per-token known_remaining touch — matches narrow strtok/strsep + the
            // wcslen fast path. (wcstok's delim-rejection test is #[ignore]'d / hardened
            // only.)
            let (delim_len, delim_terminated) = scan_w_string(delim, None);
            if !delim_terminated {
                return std::ptr::null_mut();
            }
            let delims = WideCharSet::new(delim, delim_len);
            let mut pos = start;
            loop {
                let ch = *pos;
                if ch == 0 {
                    *save_ptr = pos;
                    return std::ptr::null_mut();
                }
                if !delims.contains(ch) {
                    break;
                }
                pos = pos.add(1);
            }
            let token_start = pos;
            loop {
                let ch = *pos;
                if ch == 0 {
                    *save_ptr = pos;
                    break;
                }
                if delims.contains(ch) {
                    *pos = 0;
                    *save_ptr = pos.add(1);
                    break;
                }
                pos = pos.add(1);
            }
            token_start
        };
    }

    let (_, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        start as usize,
        0,
        true,
        known_remaining(start as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 8, true);
        return std::ptr::null_mut();
    }

    let delim_bound = known_remaining(delim as usize).map(bytes_to_wchars);
    let (delim_len, delim_terminated) = unsafe { scan_w_string(delim, delim_bound) };
    if !delim_terminated {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 8, true);
        return std::ptr::null_mut();
    }
    // O(1)-membership delimiter set (ASCII table + non-ASCII fallback) instead of a
    // per-char linear `delim_slice.contains(ch)` in both scan loops below — O(token_len *
    // delim_len) → O(token_len). Same lever as wcsspn (561d9d238).
    let delims = unsafe { WideCharSet::new(delim, delim_len) };

    unsafe {
        // Skip leading delimiters
        let mut pos = start;
        loop {
            let ch = *pos;
            if ch == 0 {
                *save_ptr = pos;
                runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 7, false);
                return std::ptr::null_mut();
            }
            if !delims.contains(ch) {
                break;
            }
            pos = pos.add(1);
        }

        // Find end of token
        let token_start = pos;
        loop {
            let ch = *pos;
            if ch == 0 {
                *save_ptr = pos;
                break;
            }
            if delims.contains(ch) {
                *pos = 0;
                *save_ptr = pos.add(1);
                break;
            }
            pos = pos.add(1);
        }

        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 8, false);
        token_start
    }
}

#[allow(dead_code)]
fn maybe_clamp_wchars(
    symbol: &'static str,
    requested: usize, // elements
    src_addr: Option<usize>,
    dst_addr: Option<usize>,
    enable_repair: bool,
) -> (usize, bool) {
    if !enable_repair || requested == 0 {
        return (requested, false);
    }

    let src_remaining = src_addr.and_then(known_remaining);
    let dst_remaining = dst_addr.and_then(known_remaining);

    let req_bytes = requested.saturating_mul(4);
    let action = global_healing_policy().heal_copy_bounds(req_bytes, src_remaining, dst_remaining);

    match action {
        HealingAction::ClampSize { clamped, .. } => {
            // A destination is the primary pointer for copy operations; a
            // strictly smaller source extent is the actual clamp cause. Equal
            // extents remain attributed to the destination.
            let address = match (src_remaining, dst_remaining) {
                (Some(src_bound), Some(dst_bound)) if src_bound < dst_bound => src_addr,
                (_, Some(_)) => dst_addr,
                (Some(_), None) => src_addr,
                (None, None) => dst_addr.or(src_addr),
            };
            global_healing_policy().record(
                "wide_string",
                symbol,
                &action,
                RepairLogContext::new(0, address),
            );
            (bytes_to_wchars(clamped), true)
        }
        _ => (requested, false),
    }
}

// ===========================================================================
// Multibyte ↔ wide character conversion functions
// ===========================================================================

use frankenlibc_core::stdlib::conversion::ConversionStatus;
use frankenlibc_core::string::{wchar as wchar_core, wide as wide_core};

// ---------------------------------------------------------------------------
// Locale-aware multibyte codec
// ---------------------------------------------------------------------------

/// The multibyte codec of the ACTIVE locale.
///
/// `frankenlibc_core::string::wchar` is deliberately stateless — core does not
/// and should not know what locale the process selected — so the dispatch has to
/// live here, at the ABI boundary that owns that state. Every conversion
/// entrypoint in this file calls through `codec::` rather than `wchar_core::`
/// for exactly one reason: a `setlocale(LC_ALL,"C")` that changed `MB_CUR_MAX`
/// and `CODESET` but left the codec decoding UTF-8 would be a worse defect than
/// the divergence it was meant to fix, and routing at a single chokepoint is
/// what makes that state unrepresentable.
///
/// UTF-8 retains the core implementation. C rejects non-ASCII bytes, while a
/// named locale uses its immutable native iconv mapping. Stateless multibyte
/// codecs share the restartable prefix storage used by UTF-8; single-byte
/// codecs reject undefined bytes immediately instead of retaining a prefix.
mod codec {
    use super::wchar_core;
    use crate::locale_abi::{MultibyteCodec, active_multibyte_codec};
    use frankenlibc_core::string::wchar::Utf8Step;

    #[inline]
    pub(super) fn ascii_compatible() -> bool {
        active_multibyte_codec().is_ascii_compatible()
    }

    /// Decode one character, as [`wchar_core::utf8_decode_step`].
    ///
    /// In ASCII there is no `Incomplete`: a single byte either is a character or
    /// is not one, so a non-empty window never returns `Incomplete`. That
    /// distinction is load-bearing for the restartable entrypoints, which treat
    /// `Incomplete` as "ask me again with more bytes" — in the C locale there is
    /// never more to ask for.
    #[inline]
    pub(super) fn utf8_decode_step(bytes: &[u8]) -> Utf8Step {
        active_multibyte_codec().decode(bytes)
    }

    /// Decode one character, as [`wchar_core::mbtowc`].
    #[inline]
    pub(super) fn mbtowc(src: &[u8]) -> Option<(u32, usize)> {
        match active_multibyte_codec().decode(src) {
            Utf8Step::Char { wc, len } => Some((wc, len)),
            Utf8Step::Incomplete | Utf8Step::Invalid => None,
        }
    }

    /// Width of the next character, as [`wchar_core::mblen`].
    ///
    /// The empty and NUL cases answer `Some(0)`, NOT `Some(1)` and not `None`.
    /// POSIX has `mblen` report 0 for the terminator, and `wchar_core::mblen`
    /// already special-cases both ahead of its decode. Writing this arm as a
    /// bare "is it ASCII" test dropped that, and `mblen("\0", 1)` answered 1
    /// where glibc answers 0 — caught by `conformance_diff_mb_singlechar`'s
    /// `diff_mblen_nul_returns_zero` the moment the startup default made the
    /// ASCII path reachable. Keep the two guards ahead of the width test.
    #[inline]
    pub(super) fn mblen(src: &[u8]) -> Option<usize> {
        match src.first() {
            None => Some(0),
            Some(&0) => Some(0),
            Some(_) => mbtowc(src).map(|(_, len)| len),
        }
    }

    #[inline]
    fn utf8_lead_expected_len(b0: u8) -> usize {
        match b0 {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            0xF8..=0xFB => 5,
            0xFC..=0xFD => 6,
            _ => 1,
        }
    }

    /// Read at most one multibyte character's worth of bytes from `s` (`n >= 1`)
    /// without forming an unbounded `slice::from_raw_parts(s, n)` or reading
    /// past an already-invalid continuation byte into an unmapped guard page.
    ///
    /// # Safety
    /// `s` must be non-null and readable up to the first complete character,
    /// invalid byte, or `n` bytes (whichever comes first). `pending_prefix.len()`
    /// must be `<= 5`.
    #[inline]
    pub(super) unsafe fn read_bounded_window<'a>(
        s: *const u8,
        n: usize,
        pending_prefix: &[u8],
        out: &'a mut [u8; 6],
    ) -> &'a [u8] {
        debug_assert!(n >= 1);
        let pcount = pending_prefix.len();
        let codec = active_multibyte_codec();
        if let MultibyteCodec::Stateless(codec) = codec {
            // Named multibyte codecs can need two, three, or four bytes. Ask
            // the decoder after each byte so shorter characters and invalid
            // prefixes never cause a speculative read into the next page.
            let width = codec.max_width();
            if pcount >= width
                || (pcount > 0 && !matches!(codec.decode(pending_prefix), Utf8Step::Incomplete))
            {
                return &[];
            }
            out[..pcount].copy_from_slice(pending_prefix);
            let take = n.min(width - pcount);
            for idx in 0..take {
                // SAFETY: the previous prefix was incomplete, and this byte
                // is within both the caller's bound and the codec's width.
                out[pcount + idx] = unsafe { *s.add(idx) };
                if !matches!(codec.decode(&out[..=pcount + idx]), Utf8Step::Incomplete) {
                    return &out[..=pcount + idx];
                }
            }
            return &out[..pcount + take];
        }
        if !matches!(codec, MultibyteCodec::Utf8) {
            if pcount > 0 {
                return &[];
            }
            out[0] = unsafe { *s };
            return &out[..1];
        }
        if pcount == 0 {
            let b0 = unsafe { *s };
            out[0] = b0;
            let limit = n.min(utf8_lead_expected_len(b0));
            for idx in 1..limit {
                let b = unsafe { *s.add(idx) };
                out[idx] = b;
                if (b & 0xC0) != 0x80 {
                    return &out[..=idx];
                }
            }
            &out[..limit]
        } else {
            out[..pcount].copy_from_slice(pending_prefix);
            let expected = utf8_lead_expected_len(out[0]);
            if expected <= pcount || out[1..pcount].iter().any(|&b| (b & 0xC0) != 0x80) {
                return &[];
            }
            let needed = expected - pcount;
            let take = n.min(needed).min(6 - pcount);
            for idx in 0..take {
                let b = unsafe { *s.add(idx) };
                out[pcount + idx] = b;
                if (b & 0xC0) != 0x80 {
                    return &out[..=(pcount + idx)];
                }
            }
            &out[..pcount + take]
        }
    }

    /// Encode one character, as [`wchar_core::wctomb`].
    #[inline]
    pub(super) fn wctomb(wc: u32, dest: &mut [u8]) -> Option<usize> {
        wctomb_with(active_multibyte_codec(), wc, dest)
    }

    /// Use one immutable codec across a conversion's sizing and writing passes.
    #[inline]
    pub(super) fn wctomb_with(codec: MultibyteCodec, wc: u32, dest: &mut [u8]) -> Option<usize> {
        codec.encode(wc, dest)
    }

    /// Count-mode decode, as [`wchar_core::mbs_decoded_len`].
    #[inline]
    pub(super) fn mbs_decoded_len(src: &[u8]) -> Option<usize> {
        let codec = active_multibyte_codec();
        if matches!(codec, MultibyteCodec::Utf8) {
            return wchar_core::mbs_decoded_len(src);
        }
        let mut count = 0usize;
        let mut consumed = 0usize;
        while consumed < src.len() {
            let Utf8Step::Char { wc, len } = codec.decode(&src[consumed..]) else {
                return None;
            };
            if wc == 0 {
                return Some(count);
            }
            count += 1;
            consumed += len;
        }
        Some(count)
    }

    /// Count-mode encode, as [`wchar_core::wcs_encoded_len`].
    #[inline]
    pub(super) fn wcs_encoded_len(src: &[u32]) -> Option<usize> {
        let codec = active_multibyte_codec();
        if matches!(codec, MultibyteCodec::Utf8) {
            return wchar_core::wcs_encoded_len(src);
        }
        let mut count = 0usize;
        let mut encoded = [0u8; 4];
        for &wc in src {
            count += codec.encode(wc, &mut encoded)?;
        }
        Some(count)
    }

    // Preserve the SIMD ASCII prefixes only when both encoding directions
    // have the ASCII identity. EBCDIC and other low-byte remappings must use
    // their native tables even for byte values or codepoints below 0x80.

    /// See [`wchar_core::mbs_decoded_len_prefix`].
    #[inline]
    pub(super) fn mbs_decoded_len_prefix(src: &[u8]) -> (usize, usize) {
        if ascii_compatible() {
            wchar_core::mbs_decoded_len_prefix(src)
        } else {
            (0, 0)
        }
    }

    /// See [`wchar_core::mbs_decode_prefix`].
    #[inline]
    pub(super) fn mbs_decode_prefix(dst: &mut [u32], src: &[u8]) -> (usize, usize) {
        if ascii_compatible() {
            wchar_core::mbs_decode_prefix(dst, src)
        } else {
            (0, 0)
        }
    }

    /// See [`wchar_core::wcs_simd_prefix`].
    #[inline]
    pub(super) fn wcs_simd_prefix(dst: &mut [u8], src: &[u32]) -> (usize, usize) {
        if ascii_compatible() {
            wchar_core::wcs_simd_prefix(dst, src)
        } else {
            (0, 0)
        }
    }

    /// See [`wchar_core::wcs_ascii_prefix_len`].
    #[inline]
    pub(super) fn wcs_ascii_prefix_len(src: &[u32]) -> usize {
        if ascii_compatible() {
            wchar_core::wcs_ascii_prefix_len(src)
        } else {
            0
        }
    }
}

// ---------------------------------------------------------------------------
// mblen
// ---------------------------------------------------------------------------

/// POSIX `mblen` — determine number of bytes in a multibyte character.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mblen(s: *const u8, n: usize) -> c_int {
    if s.is_null() {
        return 0; // state query: stateless encoding (returns 0)
    }
    // GNU's nonrestartable conversions recognize a readable terminator even
    // with n == 0. The restartable interfaces instead return incomplete there.
    // SAFETY: a non-null source points to a readable character per the ABI.
    if unsafe { *s } == 0 {
        return 0;
    }
    if n == 0 {
        // Zero bytes cannot constitute a complete multibyte character.
        return -1;
    }
    let mut window = [0u8; 6];
    let slice = unsafe { codec::read_bounded_window(s, n, &[], &mut window) };
    match codec::mblen(slice) {
        Some(0) => 0,
        Some(len) => len as c_int,
        None => {
            // The legacy return folds invalid and incomplete into -1, but
            // only malformed input sets EILSEQ. A short valid prefix leaves
            // errno alone, including when the caller supplied n == 0 above.
            if matches!(
                codec::utf8_decode_step(slice),
                wchar_core::Utf8Step::Invalid
            ) {
                // SAFETY: errno is this thread's ABI error slot.
                unsafe { set_abi_errno(libc::EILSEQ) };
            }
            -1
        }
    }
}

// ---------------------------------------------------------------------------
// mbtowc
// ---------------------------------------------------------------------------

/// POSIX `mbtowc` — convert multibyte character to wide character.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mbtowc(pwc: *mut u32, s: *const u8, n: usize) -> c_int {
    let result = with_implicit_mbstate(MultibyteState::LegacyWide, |state| {
        if s.is_null() {
            // Unlike mbrtowc(NULL source), the legacy call resets its state.
            // SAFETY: the slot is private, initialized mbstate_t storage.
            unsafe { mbstate_partial_clear(state) };
            return 0;
        }
        // A terminator bypasses the decoder, even with a pending prefix or
        // n == 0; it does not reset that prefix. Only NULL source resets it.
        // SAFETY: the ABI requires a readable character at non-null s.
        if unsafe { *s } == 0 {
            if !pwc.is_null() {
                // SAFETY: a non-null output points to writable wchar_t.
                unsafe { *pwc = 0 };
            }
            return 0;
        }
        // SAFETY: input/output have the ordinary conversion contract, and the
        // explicit private slot keeps this stream apart from mbrtowc's state.
        unsafe { mbrtowc(pwc.cast(), s.cast(), n, state) }
    });
    if result >= usize::MAX - 1 {
        -1
    } else {
        result as c_int
    }
}

// ---------------------------------------------------------------------------
// wctomb
// ---------------------------------------------------------------------------

/// POSIX `wctomb` — convert wide character to multibyte character.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wctomb(s: *mut u8, wc: u32) -> c_int {
    if s.is_null() {
        return 0; // stateless encoding
    }
    // Encode into a small stack buffer first so hardened mode can check the
    // exact encoded byte count against tracked allocation bounds without ever
    // overflowing or forming an over-wide `&mut [u8]` on a short heap buffer.
    let capacity = crate::locale_abi::mb_cur_max().min(6);
    let mut tmp = [0u8; 6];
    match codec::wctomb(wc, &mut tmp[..capacity]) {
        Some(n) => {
            if clamp_hardened_dst_bytes("wctomb", s as usize, n) < n {
                unsafe { set_abi_errno(libc::EILSEQ) };
                return -1;
            }
            // SAFETY: caller provides writable storage for `n` bytes (verified in hardened mode).
            unsafe { std::ptr::copy_nonoverlapping(tmp.as_ptr(), s, n) };
            n as c_int
        }
        None => {
            unsafe { set_abi_errno(libc::EILSEQ) };
            -1
        }
    }
}

// ---------------------------------------------------------------------------
// mbstowcs
// ---------------------------------------------------------------------------

/// POSIX `mbstowcs` — convert multibyte string to wide string.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mbstowcs(dst: *mut u32, src: *const u8, n: usize) -> usize {
    if src.is_null() {
        return usize::MAX; // (size_t)-1
    }
    let n = if dst.is_null() {
        n
    } else {
        clamp_hardened_dst_wchars("mbstowcs", dst as usize, n)
    };
    if !dst.is_null() {
        if n == 0 {
            return 0;
        }
        if conversion_needs_windows(src as usize) {
            let mut source = src.cast::<c_char>();
            let mut state = [0u8; 8];
            // SAFETY: local cursor/state are live; caller owns both buffers.
            return unsafe {
                decode_string_windows(dst.cast(), &mut source, n, state.as_mut_ptr().cast())
            };
        }
    }
    let src_len = match unsafe { scan_known_multibyte_string(src.cast()) } {
        Some(src_len) => src_len,
        None => {
            unsafe { set_abi_errno(libc::EILSEQ) };
            return usize::MAX;
        }
    };
    let src_slice = unsafe { std::slice::from_raw_parts(src, src_len.saturating_add(1)) }; // include NUL
    if dst.is_null() {
        // Count mode: SIMD-decode-and-count via `mbs_decoded_len` (mirrors the
        // write path's validated ASCII/2/3/4-byte windows, tallying code points
        // instead of widening) — was a scalar per-char `mbtowc` loop, 2.4-3.5x
        // LOSS vs glibc. Byte-identical: same validation, same `None` at the first
        // invalid sequence.
        return match codec::mbs_decoded_len(src_slice) {
            Some(count) => count,
            None => {
                // An invalid or unrepresentable character: EILSEQ, as glibc.
                unsafe { set_abi_errno(libc::EILSEQ) };
                usize::MAX
            }
        };
    }
    // Avoid `from_raw_parts_mut(dst, n)` with unchecked `n` (e.g., `SIZE_MAX`):
    // widen only exact leading ASCII prefixes via `dst_window` sized strictly to
    // the bytes actually converted, and write multibyte/NUL outputs via raw pointers.
    let mut i = 0usize;
    let mut written = 0usize;
    while i < src_slice.len() && written < n {
        let ascii_len = codec::mbs_decoded_len_prefix(&src_slice[i..]).0;
        let chunk = (n - written).min(ascii_len);
        if chunk > 0 {
            // SAFETY: `chunk <= ascii_len` guarantees every element in `0..chunk`
            // is written by `mbs_decode_prefix` within the caller's `n`-element buffer.
            let dst_window = unsafe { std::slice::from_raw_parts_mut(dst.add(written), chunk) };
            let (chars, bytes) = codec::mbs_decode_prefix(dst_window, &src_slice[i..i + chunk]);
            i += bytes;
            written += chars;
            continue;
        }
        if src_slice[i] == 0 {
            // SAFETY: `written < n` by loop guard.
            unsafe { *dst.add(written) = 0 };
            return written;
        }
        match codec::mbtowc(&src_slice[i..]) {
            Some((wc, used)) => {
                // SAFETY: `written < n` by loop guard.
                unsafe { *dst.add(written) = wc };
                written += 1;
                i += used;
            }
            None => {
                // An invalid or unrepresentable character: EILSEQ, as glibc.
                unsafe { set_abi_errno(libc::EILSEQ) };
                return usize::MAX;
            }
        }
    }
    written
}

// ---------------------------------------------------------------------------
// wcstombs
// ---------------------------------------------------------------------------

/// POSIX `wcstombs` — convert wide string to multibyte string.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstombs(dst: *mut u8, src: *const u32, n: usize) -> usize {
    if src.is_null() {
        return usize::MAX;
    }
    let n = if dst.is_null() {
        n
    } else {
        clamp_hardened_dst_bytes("wcstombs", dst as usize, n)
    };
    if !dst.is_null() {
        if n == 0 {
            return 0;
        }
        if conversion_needs_windows(src as usize) {
            let mut source = src.cast::<libc::wchar_t>();
            // SAFETY: local cursor is live; caller owns both buffers. This
            // encoder is stateless in the supported ASCII/UTF-8 locales.
            return unsafe {
                encode_string_windows(dst.cast(), &mut source, n, std::ptr::null_mut())
            };
        }
    }
    let wlen = match unsafe { scan_known_wide_string(src) } {
        Some(wlen) => wlen,
        None => {
            unsafe { set_abi_errno(libc::EILSEQ) };
            return usize::MAX;
        }
    };
    let src_slice = unsafe { std::slice::from_raw_parts(src, wlen + 1) }; // include NUL
    if dst.is_null() {
        // Count mode: SIMD-sum the UTF-8 byte length over the char window (was a
        // scalar per-char `wctomb` length loop). Byte-identical — `wcs_encoded_len`
        // returns the same total and the same `None`-at-first-unrepresentable-char.
        return match codec::wcs_encoded_len(&src_slice[..wlen]) {
            Some(count) => count,
            None => {
                // An invalid or unrepresentable character: EILSEQ, as glibc.
                unsafe { set_abi_errno(libc::EILSEQ) };
                usize::MAX
            }
        };
    }
    // Avoid `from_raw_parts_mut(dst, n)` with unchecked `n` (e.g., `SIZE_MAX`):
    // narrow only exact leading ASCII prefixes sized to the bytes actually
    // written, and copy multibyte/NUL bytes via raw pointer ops.
    let mut idx = 0usize;
    let mut written = 0usize;
    let mut tmp = [0u8; 6];
    while idx < wlen && written < n {
        let ascii_len = codec::wcs_ascii_prefix_len(&src_slice[idx..wlen]);
        let chunk = (n - written).min(ascii_len);
        if chunk > 0 {
            // SAFETY: `chunk <= ascii_len` guarantees every byte in `0..chunk`
            // is written by `wcs_simd_prefix` within the caller's `n`-byte buffer.
            let dst_window = unsafe { std::slice::from_raw_parts_mut(dst.add(written), chunk) };
            let (chars, bytes) = codec::wcs_simd_prefix(dst_window, &src_slice[idx..idx + chunk]);
            idx += chars;
            written += bytes;
            continue;
        }
        let Some(bytes) = codec::wctomb(src_slice[idx], &mut tmp) else {
            // An invalid or unrepresentable character: EILSEQ, as glibc.
            unsafe { set_abi_errno(libc::EILSEQ) };
            return usize::MAX;
        };
        if bytes > n - written {
            return written;
        }
        // SAFETY: `written + bytes <= n` and `dst` is writable for converted bytes.
        unsafe { std::ptr::copy_nonoverlapping(tmp.as_ptr(), dst.add(written), bytes) };
        written += bytes;
        idx += 1;
    }
    if idx == wlen && written < n {
        // SAFETY: `written < n` leaves room for the terminating NUL.
        unsafe { *dst.add(written) = 0 };
    }
    written
}

// ===========================================================================
// Wide character classification functions (wctype.h)
// ===========================================================================
//
// Behaviour follows the active LC_CTYPE: ASCII only in the C locale (as
// glibc's built-in C locale), the installed locale's compiled tables for a
// named locale or C.UTF-8, and fl's built-in Unicode tables otherwise.

/// Class indices into `frankenlibc_core::locale::data::WIDE_CLASSES`.
const WC_UPPER: usize = 0;
const WC_LOWER: usize = 1;
const WC_ALPHA: usize = 2;
const WC_DIGIT: usize = 3;
const WC_XDIGIT: usize = 4;
const WC_SPACE: usize = 5;
const WC_PRINT: usize = 6;
const WC_GRAPH: usize = 7;
const WC_BLANK: usize = 8;
const WC_CNTRL: usize = 9;
const WC_PUNCT: usize = 10;
const WC_ALNUM: usize = 11;

#[inline(always)]
fn ascii_wide_class(class: usize, wc: u32) -> bool {
    if wc > 0x7f {
        return false;
    }
    let c = wc as u8;
    match class {
        WC_UPPER => c.is_ascii_uppercase(),
        WC_LOWER => c.is_ascii_lowercase(),
        WC_ALPHA => c.is_ascii_alphabetic(),
        WC_DIGIT => c.is_ascii_digit(),
        WC_XDIGIT => c.is_ascii_hexdigit(),
        WC_SPACE => matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'),
        WC_PRINT => (0x20..=0x7e).contains(&c),
        WC_GRAPH => (0x21..=0x7e).contains(&c),
        WC_BLANK => c == b' ' || c == b'\t',
        WC_CNTRL => c < 0x20 || c == 0x7f,
        WC_PUNCT => c.is_ascii_punctuation(),
        WC_ALNUM => c.is_ascii_alphanumeric(),
        _ => false,
    }
}

#[inline(always)]
fn wide_class(class: usize, wc: u32, builtin: fn(u32) -> bool) -> c_int {
    wide_class_in(crate::locale_abi::wide_ctype(), class, wc, builtin)
}

#[inline(always)]
fn wide_class_in(
    ctype: crate::locale_abi::WideCtype,
    class: usize,
    wc: u32,
    builtin: fn(u32) -> bool,
) -> c_int {
    c_int::from(match ctype {
        crate::locale_abi::WideCtype::Tables(t) => t.is_class(class, wc),
        crate::locale_abi::WideCtype::Ascii => ascii_wide_class(class, wc),
        crate::locale_abi::WideCtype::Builtin => builtin(wc),
    })
}

#[inline(always)]
fn wide_width(wc: u32) -> c_int {
    match crate::locale_abi::wide_ctype() {
        crate::locale_abi::WideCtype::Tables(t) => t.width(wc),
        crate::locale_abi::WideCtype::Ascii => match wc {
            0 => 0,
            0x20..=0x7e => 1,
            _ => -1,
        },
        crate::locale_abi::WideCtype::Builtin => wchar_core::wcwidth(wc) as c_int,
    }
}

/// POSIX `towupper` — convert wide character to uppercase.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn towupper(wc: u32) -> u32 {
    wide_upper_in(crate::locale_abi::wide_ctype(), wc)
}

#[inline]
fn wide_upper_in(ctype: crate::locale_abi::WideCtype, wc: u32) -> u32 {
    match ctype {
        crate::locale_abi::WideCtype::Tables(t) => t.to_upper(wc),
        crate::locale_abi::WideCtype::Ascii => {
            if (u32::from(b'a')..=u32::from(b'z')).contains(&wc) {
                wc - 32
            } else {
                wc
            }
        }
        crate::locale_abi::WideCtype::Builtin => wchar_core::towupper(wc),
    }
}

/// POSIX `towlower` — convert wide character to lowercase.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn towlower(wc: u32) -> u32 {
    wide_lower_in(crate::locale_abi::wide_ctype(), wc)
}

#[inline]
fn wide_lower_in(ctype: crate::locale_abi::WideCtype, wc: u32) -> u32 {
    match ctype {
        crate::locale_abi::WideCtype::Tables(t) => t.to_lower(wc),
        crate::locale_abi::WideCtype::Ascii => {
            if (u32::from(b'A')..=u32::from(b'Z')).contains(&wc) {
                wc + 32
            } else {
                wc
            }
        }
        crate::locale_abi::WideCtype::Builtin => wchar_core::towlower(wc),
    }
}

/// POSIX `iswalnum` — test for alphanumeric wide character.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswalnum(wc: u32) -> c_int {
    wide_class(WC_ALNUM, wc, wchar_core::iswalnum)
}

/// POSIX `iswalpha` — test for alphabetic wide character.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswalpha(wc: u32) -> c_int {
    wide_class(WC_ALPHA, wc, wchar_core::iswalpha)
}

/// POSIX `iswdigit` — test for decimal digit wide character.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswdigit(wc: u32) -> c_int {
    wide_class(WC_DIGIT, wc, wchar_core::iswdigit)
}

/// POSIX `iswlower` — test for lowercase wide character.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswlower(wc: u32) -> c_int {
    wide_class(WC_LOWER, wc, wchar_core::iswlower)
}

/// POSIX `iswupper` — test for uppercase wide character.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswupper(wc: u32) -> c_int {
    wide_class(WC_UPPER, wc, wchar_core::iswupper)
}

/// POSIX `iswspace` — test for whitespace wide character.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswspace(wc: u32) -> c_int {
    wide_class(WC_SPACE, wc, wchar_core::iswspace)
}

/// POSIX `iswprint` — test for printable wide character.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswprint(wc: u32) -> c_int {
    wide_class(WC_PRINT, wc, wchar_core::iswprint)
}

/// `wcwidth` — determine display width of a wide character.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcwidth(wc: u32) -> c_int {
    wide_width(wc)
}

// [End of wchar string functions]

// ---------------------------------------------------------------------------
// mkstemp — create a temporary file from a template
// ---------------------------------------------------------------------------

/// POSIX `mkstemp` — create a unique temporary file.
///
/// The template must end with "XXXXXX" which gets replaced with unique chars.
/// Returns the file descriptor on success, -1 on error.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mkstemp(template: *mut std::ffi::c_char) -> c_int {
    let (_, decision) = runtime_policy::decide(
        ApiFamily::Stdlib,
        template as usize,
        0,
        true,
        template.is_null() || known_remaining(template as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(libc::EPERM) };
        runtime_policy::observe(ApiFamily::Stdlib, decision.profile, 8, true);
        return -1;
    }

    // SAFETY: mkstemp is equivalent to mkstemps with suffix length 0.
    let fd = unsafe { crate::stdlib_abi::mkstemps(template, 0) };
    runtime_policy::observe(ApiFamily::Stdlib, decision.profile, 12, fd < 0);
    fd
}

/// Page granularity, the unit at which readability is decided.
const WIDE_SCAN_PAGE: usize = 4096;

/// Bounded wide NUL scan whose read footprint stops at the terminator, not at
/// `bound`. Returns the index of the first NUL, or `bound`.
///
/// # Why the slice cannot just be `bound` long
///
/// `wcsnlen(s, n)` treats `n` as a CEILING: a caller may pass `wcsnlen(p, 64)`
/// for a 2-element string placed 8 bytes from the end of its mapping, and glibc
/// completes that call. Handing `wide_core::wcsnlen` a `bound`-long slice both
/// asserts a readability the caller never promised and licenses the scan to load
/// a full panel before testing for the NUL — `bounded_scan_guard_page_safety`
/// measured the resulting SIGSEGV at every `n >= 4`, including bounds no fast
/// path from 79899b3f0 covers, so the folded scan has the same footprint.
///
/// Readability is page-granular, so the elements from `s` to the end of `s`'s
/// own page are readable whenever `s` is; each chunk is clamped there and the
/// scan's slice is then genuinely valid. Advancing past a page boundary requires
/// having found no NUL in the page just read, which leaves `bound` unspent and so
/// obliges the caller to have mapped what follows.
///
/// # Shape (bd-rc0923-epic-eeuy4f.13)
///
/// A bound under [`WIDE_TWIN_MIN_SPAN`] that ends inside `s`'s page -- the
/// common short call -- is scanned inline with no call on its path, so
/// `wcsnlen` stays the leaf it was before the AVX2 twin existed. Everything
/// else goes to [`wide_nul_or_bound_long`]. With the twin's call inlined into
/// `wcsnlen` itself, every call paid seven callee-saved pushes, and bounds
/// 4..128 measured 1.05-1.42x main's x86-64-v3 build (incumbent_coverage_ab
/// bounded_len vs live glibc, hz4) against 0.93-1.31x for the call-free scan.
///
/// # Safety
///
/// `s` must be readable up to the first NUL or `bound` wide elements, whichever
/// comes first.
#[inline(always)]
unsafe fn wide_nul_or_bound(s: *const u32, bound: usize) -> usize {
    if bound < WIDE_TWIN_MIN_SPAN && bound <= wide_elems_to_page_end(s) {
        // SAFETY: all `bound` elements lie in `s`'s page, which is mapped
        // because `s` is readable, so the slice the scan takes is valid.
        return unsafe { core_wcsnlen_body(s, bound) };
    }
    // SAFETY: forwarded from the caller's contract.
    unsafe { wide_nul_or_bound_long(s, bound) }
}

/// Spans of at least this many elements -- where the core wcsnlen's 64-lane
/// fold runs -- are scanned by its AVX2 twin on CPUs with AVX2. Below that the
/// check and the call cost more than SSE2 loses: with every span dispatched,
/// bounds 4..128 measured 1.35-1.63x the v3 build.
const WIDE_TWIN_MIN_SPAN: usize = 256;

/// Whole elements from `s` to the end of its page. Bounds are compared against
/// this rather than multiplied up to bytes, because `bound` is caller-controlled
/// and `wcsnlen(p, SIZE_MAX)` is a legal call whose byte count would wrap.
#[inline(always)]
fn wide_elems_to_page_end(s: *const u32) -> usize {
    (WIDE_SCAN_PAGE - (s as usize & (WIDE_SCAN_PAGE - 1))) / size_of::<u32>()
}

/// `wide_core::wcsnlen` over `n` readable elements at `s`, compiled for the
/// baseline in the caller.
///
/// # Safety
///
/// `n` elements at `s` must be readable.
#[inline(always)]
unsafe fn core_wcsnlen_body(s: *const u32, n: usize) -> usize {
    // SAFETY: the caller guarantees `n` readable elements at `s`.
    unsafe { wide_core::wcsnlen(std::slice::from_raw_parts(s, n), n) }
}

crate::string_abi::avx2_dispatch! {
    /// `wide_core::wcsnlen` over `n` readable elements at `s`, as an AVX2
    /// build on CPUs that have it: its `Simd<u32>` panels are SSE2 in the
    /// baseline x86-64 build, where wcsnlen at a 4096 bound measured 3.0x
    /// the x86-64-v3 build against live glibc (bd-rc0923-epic-eeuy4f.13).
    #[inline(always)]
    unsafe fn core_wcsnlen_avx2(s: *const u32, n: usize) -> usize => core_wcsnlen_body;
}

/// [`wide_nul_or_bound`] for a bound of [`WIDE_TWIN_MIN_SPAN`]+ elements or one
/// that leaves `s`'s page. Out of line, so its calls -- and the registers they
/// make `wcsnlen` save -- stay off the short path.
///
/// # Safety
///
/// As for [`wide_nul_or_bound`].
#[inline(never)]
unsafe fn wide_nul_or_bound_long(s: *const u32, bound: usize) -> usize {
    /// Spans of [`WIDE_TWIN_MIN_SPAN`]+ go to the twin, shorter ones (a page
    /// head or tail) run inline.
    #[inline(always)]
    unsafe fn core_wcsnlen(s: *const u32, n: usize) -> usize {
        if n >= WIDE_TWIN_MIN_SPAN {
            // SAFETY: forwarded from the caller's contract.
            unsafe { core_wcsnlen_avx2(s, n) }
        } else {
            // SAFETY: forwarded from the caller's contract.
            unsafe { core_wcsnlen_body(s, n) }
        }
    }

    const ELEM: usize = size_of::<u32>();

    // The whole bound lies in one page, which is mapped because `s` is
    // readable, so the slice the scan takes is valid.
    if bound <= wide_elems_to_page_end(s) {
        // SAFETY: as argued above, all `bound` elements are readable.
        return unsafe { core_wcsnlen(s, bound) };
    }

    let mut done = 0usize;
    while done < bound {
        // SAFETY: `done < bound` keeps this inside the promised region.
        let here = unsafe { s.add(done) };
        let to_page_end = WIDE_SCAN_PAGE - (here as usize & (WIDE_SCAN_PAGE - 1));
        // Whole elements only. A 4-aligned `here` — the only alignment at which
        // `*const u32` reads are defined — always divides evenly, so the `max`
        // arm is unreachable for conforming callers; it matters only that a
        // misaligned pointer cannot make `chunk` zero and spin. Reading the one
        // element straddling the boundary is legitimate there: no NUL has been
        // seen and `done < bound`, so that element is obliged to be readable.
        let chunk = (bound - done).min((to_page_end / ELEM).max(1));
        // SAFETY: element `done` is readable, hence its whole page is, and
        // `chunk` stops at that page's end.
        let idx = unsafe { core_wcsnlen(here, chunk) };
        if idx < chunk {
            return done + idx;
        }
        done += chunk;
    }
    bound
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsnlen(s: *const libc::wchar_t, maxlen: usize) -> usize {
    if s.is_null() || maxlen == 0 {
        return 0;
    }

    // Strict-mode fast path (DEFAULT deployed): strict passthrough gates the
    // `known_remaining` clamp on `repair` (false in strict) → `limit == maxlen`,
    // byte-identical to the strict full body (bounded wide NUL scan). Skips the
    // decide + observe membrane tax. (Wide analog of the strnlen fast path; unlike
    // `wcslen`, wcsnlen does NOT honor `known` ungated.)
    if runtime_policy::strict_passthrough_active() {
        // SAFETY: `maxlen` is wcsnlen's ceiling, not a readability promise, which
        // is exactly `wide_nul_or_bound`'s contract.
        return unsafe { wide_nul_or_bound(s as *const u32, maxlen) };
    }

    // Cold tail in its own frame, as `wcslen`/`wcsncmp`/`wcscpy` already do. This
    // entry rented `push rbp/r15/r14/r13/r12/rbx; sub $0x48,%rsp` from the
    // validating path below on every strict call. Nothing between the strict gate
    // and here is a re-entrancy bypass, so the cut is at the gate.
    unsafe { wcsnlen_validating(s, maxlen) }
}

#[cold]
#[inline(never)]
unsafe fn wcsnlen_validating(s: *const libc::wchar_t, maxlen: usize) -> usize {
    let rem_bytes = known_remaining(s as usize);
    let req_bytes = maxlen.saturating_mul(4);
    let decision_bytes =
        rem_bytes.map_or_else(|| req_bytes.min(WIDE_SCAN_PAGE), |b| req_bytes.min(b));
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        s as usize,
        decision_bytes,
        false,
        rem_bytes.is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 5, true);
        return 0;
    }

    let mut limit = maxlen;
    let mut clamped_by_rem = false;
    if repair_enabled(mode.heals_enabled(), decision.action)
        && let Some(bytes) = rem_bytes
    {
        let bounded = bytes_to_wchars(bytes).min(maxlen);
        if bounded < maxlen {
            clamped_by_rem = true;
        }
        limit = bounded;
    }

    // SAFETY: `limit` is a ceiling on the reads from `s` — the membrane clamp can
    // only shrink `maxlen`, never certify that many elements are readable — so
    // this needs the nul-or-bound contract.
    let len = unsafe { wide_nul_or_bound(s as *const u32, limit) };
    let adverse = clamped_by_rem && len == limit;
    if adverse {
        record_truncation("wcsnlen", maxlen, limit, s as usize);
    }
    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(5, len.saturating_mul(4)),
        adverse,
    );
    len
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcswidth(s: *const libc::wchar_t, n: usize) -> c_int {
    if s.is_null() {
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    }
    // SAFETY: `wcsnlen` bounds the visible logical string length by `n`.
    let len = unsafe { wcsnlen(s, n) };
    // SAFETY: `len <= n`; this limits reads to the caller-provided bound.
    let slice = unsafe { std::slice::from_raw_parts(s as *const u32, len) };
    if matches!(
        crate::locale_abi::wide_ctype(),
        crate::locale_abi::WideCtype::Builtin
    ) {
        return wide_core::wcswidth(slice, len) as c_int;
    }
    let mut total: c_int = 0;
    for &wc in slice {
        let w = wide_width(wc);
        if w < 0 {
            return -1;
        }
        total += w;
    }
    total
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wctob(c: u32) -> c_int {
    if c == u32::MAX {
        return libc::EOF;
    }
    let mut byte = [0u8; 1];
    match codec::wctomb(c, &mut byte) {
        Some(1) => c_int::from(byte[0]),
        _ => libc::EOF,
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn btowc(c: c_int) -> u32 {
    if !(c_int::from(i8::MIN)..=c_int::from(u8::MAX)).contains(&c) || c == libc::EOF {
        return u32::MAX;
    }
    crate::locale_abi::active_multibyte_codec()
        .btowc(c as u8)
        .unwrap_or(u32::MAX)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcrtomb(
    s: *mut std::ffi::c_char,
    wc: libc::wchar_t,
    _ps: *mut std::ffi::c_void,
) -> usize {
    let mut tmp = [0u8; 6];

    // Every supported locale is stateless: resetting is encoding one NUL.
    if s.is_null() {
        return 1;
    }

    // ASCII fast path: a wchar in 0x00..=0x7F encodes to the single byte equal to
    // its value only when the active codec preserves ASCII. `wc as u32` keeps
    // negative wchars off this path; low-remapping codecs use the table below.
    if (wc as u32) < 0x80 && codec::ascii_compatible() {
        if clamp_hardened_dst_bytes("wcrtomb", s as usize, 1) < 1 {
            unsafe { set_abi_errno(libc::EILSEQ) };
            return usize::MAX;
        }
        // SAFETY: caller guarantees `s` points to writable storage for >= 1 byte.
        unsafe { *(s as *mut u8) = wc as u8 };
        return 1;
    }

    match codec::wctomb(wc as u32, &mut tmp) {
        Some(len) => {
            if clamp_hardened_dst_bytes("wcrtomb", s as usize, len) < len {
                unsafe { set_abi_errno(libc::EILSEQ) };
                return usize::MAX;
            }
            // SAFETY: caller guarantees `s` points to writable storage for the resulting sequence.
            unsafe { std::ptr::copy_nonoverlapping(tmp.as_ptr(), s as *mut u8, len) };
            len
        }
        None => {
            // SAFETY: setting thread-local errno through libc ABI helper.
            unsafe { set_abi_errno(libc::EILSEQ) };
            usize::MAX
        }
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mbrtowc(
    pwc: *mut libc::wchar_t,
    s: *const std::ffi::c_char,
    n: usize,
    ps: *mut std::ffi::c_void,
) -> usize {
    const MB_INCOMPLETE: usize = usize::MAX - 1;

    if ps.is_null() {
        return with_implicit_mbstate(MultibyteState::Wide, |state| {
            // SAFETY: state is private to this function on the current thread;
            // the input/output retain the caller's ordinary conversion contract.
            unsafe { mbrtowc(pwc, s, n, state) }
        });
    }

    // A NULL source means conversion of NUL without storing a wide character.
    // Feeding it through the same engine also reports EILSEQ when a pending
    // prefix cannot be completed by that NUL, rather than silently losing it.
    if s.is_null() {
        // SAFETY: the literal has one readable NUL; state remains caller-owned.
        return unsafe { mbrtowc(std::ptr::null_mut(), c"".as_ptr(), 1, ps) };
    }
    if n == 0 {
        return MB_INCOMPLETE;
    }

    // ASCII fast path: when there is NO pending partial sequence — `ps` is null OR holds
    // an empty state (count byte == 0) — a byte < 0x80 is a complete single-byte character
    // whose value equals its codepoint in every supported locale (C and UTF-8 agree on
    // 0x00..=0x7F). Skip the partial-state reassembly buffer and the RFC-3629 decoder.
    // Byte-identical to the full path: with an empty state the load is a no-op, ASCII
    // creates no partial, and clearing an already-empty state is a no-op. Extending this
    // beyond the `ps.is_null()` case is the common stateful hot path (partials only occur
    // at buffer boundaries), where it was previously paying load+copy+decode+clear.
    let no_pending = ps.is_null() || unsafe { *(ps as *const u8) } == 0;
    if no_pending {
        // SAFETY: caller guarantees `s` points to at least `n` (>= 1) bytes.
        let b0 = unsafe { *(s as *const u8) };
        if b0 < 0x80 && codec::ascii_compatible() {
            if !pwc.is_null() {
                // SAFETY: pwc is a caller-provided out pointer.
                unsafe { *pwc = b0 as libc::wchar_t };
            }
            return if b0 == 0 { 0 } else { 1 };
        }
    }

    // Reassemble any partial multibyte sequence stored in `ps` from a previous
    // call (POSIX requires resuming an incomplete sequence across calls), then
    // append up to a full char's worth of the new bytes. When there is NO pending
    // partial (the common case — `no_pending`, reused from the ASCII probe above),
    // decode DIRECTLY from `s`: skip the mbstate load and the reassembly-buffer copy
    // (nothing to reassemble). Byte-identical to the buffered path.
    let mut buf = [0u8; 8];
    let mut window = [0u8; 6];
    let (decode_slice, pcount): (&[u8], usize) = if no_pending {
        // SAFETY: inspect only up to the character's lead-byte width (or first
        // invalid continuation byte), bounded by `n`, never reading across a
        // trailing unmapped guard page or calling `from_raw_parts(s, usize::MAX)`.
        (
            unsafe { codec::read_bounded_window(s as *const u8, n, &[], &mut window) },
            0,
        )
    } else {
        // SAFETY: ps is a valid mbstate_t per the C contract.
        let pc = unsafe { mbstate_partial_load(ps, &mut buf) };
        let pc_clamped = pc.min(5);
        (
            unsafe {
                codec::read_bounded_window(s as *const u8, n, &buf[..pc_clamped], &mut window)
            },
            pc_clamped,
        )
    };
    let total = decode_slice.len();
    if pcount > 0 && total == 0 {
        unsafe { set_abi_errno(libc::EILSEQ) };
        return usize::MAX;
    }

    // Decode using the selected locale: `Incomplete` accumulates bytes and
    // returns (size_t)-2; `Invalid` reports EILSEQ. This shares the native
    // mappings with mbtowc, string conversions, and the stream codecs.
    match codec::utf8_decode_step(decode_slice) {
        wchar_core::Utf8Step::Char { wc, len } => {
            if len <= pcount && pcount > 0 {
                unsafe { set_abi_errno(libc::EILSEQ) };
                return usize::MAX;
            }
            // `len` is the whole char length; bytes consumed FROM THIS CALL are
            // the ones beyond what `ps` already held.
            let from_call = len - pcount;
            // Only clear when a partial was actually consumed; an empty state (the
            // `no_pending`/`pcount == 0` path) is already clear, so the write is skipped.
            if !ps.is_null() && pcount > 0 {
                // SAFETY: ps is a valid mbstate_t per the C contract.
                unsafe { mbstate_partial_clear(ps) };
            }
            if !pwc.is_null() {
                // SAFETY: pwc is caller-provided out pointer.
                unsafe { *pwc = wc as libc::wchar_t };
            }
            // A NUL wide character yields a return of 0 per POSIX.
            if wc == 0 { 0 } else { from_call }
        }
        wchar_core::Utf8Step::Incomplete => {
            // Still a partial sequence: absorb the new bytes into `ps`. A valid
            // UTF-8 prefix is at most 5 bytes short of a 6-byte char (the
            // obsolete RFC 2279 forms fl decodes for C.UTF-8 parity), and an
            // `Incomplete` prefix never exceeds 5 bytes, so the partial region
            // ([0..6]) always has room.
            if !ps.is_null() && total <= 5 {
                // SAFETY: ps is a valid mbstate_t per the C contract.
                unsafe { mbstate_partial_store(ps, decode_slice) };
            }
            MB_INCOMPLETE
        }
        wchar_core::Utf8Step::Invalid => {
            // SAFETY: setting thread-local errno through libc ABI helper.
            unsafe { set_abi_errno(libc::EILSEQ) };
            usize::MAX
        }
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mbsrtowcs(
    dst: *mut libc::wchar_t,
    src: *mut *const std::ffi::c_char,
    len: usize,
    ps: *mut std::ffi::c_void,
) -> usize {
    if src.is_null() {
        // SAFETY: setting thread-local errno through libc ABI helper.
        unsafe { set_abi_errno(libc::EINVAL) };
        return usize::MAX;
    }

    // SAFETY: src is validated non-null above.
    let src_ptr = unsafe { *src };
    if src_ptr.is_null() {
        return 0;
    }
    let len = if dst.is_null() {
        len
    } else {
        clamp_hardened_dst_wchars("mbsrtowcs", dst as usize, len)
    };
    if !dst.is_null() && len == 0 {
        return 0;
    }
    if ps.is_null() {
        return with_implicit_mbstate(MultibyteState::String, |state| {
            // SAFETY: this entrypoint owns the internal state; the caller's
            // source and destination remain live throughout the nested call.
            unsafe { mbsrtowcs(dst, src, len, state) }
        });
    }

    if !dst.is_null() && conversion_needs_windows(src_ptr as usize) {
        // SAFETY: caller supplies live cursors/buffers and ps is non-null here.
        return unsafe { decode_string_windows(dst, src, len, ps) };
    }

    let src_len = match unsafe { scan_known_multibyte_string(src_ptr) } {
        Some(src_len) => src_len,
        None => {
            // SAFETY: setting thread-local errno through libc ABI helper.
            unsafe { set_abi_errno(libc::EILSEQ) };
            return usize::MAX;
        }
    };
    let src_len_with_nul = src_len.saturating_add(1);
    // The SIMD decoder below starts at a character boundary. A caller may
    // instead supply a prefix saved by mbrtowc; resume that prefix through the
    // bounded decoder, including its count-only state snapshot. Keep the
    // existing validated initial-state fast paths for ordinary strings.
    // SAFETY: ps is a live mbstate_t; byte zero records the pending byte count.
    if unsafe { *ps.cast::<u8>() != 0 } {
        // SAFETY: the scan established the readable source length through NUL;
        // destination and state satisfy the public converter's contract.
        return unsafe { mbsnrtowcs(dst, src, src_len_with_nul, len, ps) };
    }
    // SAFETY: bounded by strlen + NUL.
    let src_bytes = unsafe { std::slice::from_raw_parts(src_ptr as *const u8, src_len_with_nul) };

    // Count-only mode: SIMD-decode-and-count via `mbs_decoded_len` (the write
    // path's validated ASCII/2/3/4-byte windows, tallying code points) — was an
    // ASCII-prefix bulk plus a scalar `mbtowc` per multibyte char, so contiguous
    // non-Latin runs lost ~2-3x to glibc. Byte-identical: same validation, same
    // EILSEQ at the first invalid sequence; count mode leaves *src untouched.
    if dst.is_null() {
        return match codec::mbs_decoded_len(src_bytes) {
            Some(count) => count,
            None => {
                // SAFETY: setting thread-local errno through libc ABI helper.
                unsafe { set_abi_errno(libc::EILSEQ) };
                usize::MAX
            }
        };
    }

    // Avoid `from_raw_parts_mut(dst, len)` with unchecked `len` (e.g., `SIZE_MAX`):
    // widen only exact leading ASCII prefixes via `dst_window` sized strictly to
    // the elements actually converted, and write scalar outputs via raw pointers.
    let mut i = 0usize;
    let mut written = 0usize;
    while i < src_bytes.len() {
        let ascii_len = codec::mbs_decoded_len_prefix(&src_bytes[i..]).0;
        let chunk = (len - written).min(ascii_len);
        if chunk > 0 {
            // SAFETY: `chunk <= ascii_len` and `written + chunk <= len`; every
            // element in `dst_window` is written within the caller's destination.
            let dst_window =
                unsafe { std::slice::from_raw_parts_mut((dst as *mut u32).add(written), chunk) };
            let (chars, bytes) = codec::mbs_decode_prefix(dst_window, &src_bytes[i..i + chunk]);
            i += bytes;
            written += chars;
        }
        // Destination-full is checked BEFORE the terminating NUL: when exactly
        // `len` wide chars have been produced and the next source byte is the
        // NUL, glibc treats the stop as len-limited — it returns the count and
        // leaves *src pointing AT the NUL (one more call needed), rather than
        // consuming the NUL and nulling *src. Checking NUL first would wrongly
        // report completion. (bd-2g7oyh.185)
        if written >= len {
            // SAFETY: src is non-null and points to caller-owned pointer storage.
            unsafe { *src = src_ptr.add(i) };
            return written;
        }
        if src_bytes[i] == 0 {
            // Room is guaranteed here (written < len), so store the terminator.
            unsafe { *(dst as *mut u32).add(written) = 0 };
            // SAFETY: src is non-null and points to caller-owned pointer storage.
            unsafe { *src = std::ptr::null() };
            return written;
        }
        match codec::mbtowc(&src_bytes[i..]) {
            Some((wc, used)) => {
                unsafe { *(dst as *mut u32).add(written) = wc };
                written += 1;
                i += used;
            }
            None => {
                // *src points at the START of the offending multibyte character
                // (the POSIX-specified position). glibc's exact byte differs in
                // a len-dependent, internally-inconsistent way on malformed input
                // (it reports the breaking byte at len==1 but the char start at
                // len>=2 for the same input) — FrankenLibC stays consistent and
                // does not mirror that quirk. (bd-2g7oyh.185)
                // SAFETY: src is non-null and points to caller-owned pointer storage.
                unsafe { *src = src_ptr.add(i) };
                // SAFETY: setting thread-local errno through libc ABI helper.
                unsafe { set_abi_errno(libc::EILSEQ) };
                return usize::MAX;
            }
        }
    }

    // SAFETY: src is non-null and points to caller-owned pointer storage.
    unsafe { *src = src_ptr.add(i) };
    written
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsrtombs(
    dst: *mut std::ffi::c_char,
    src: *mut *const libc::wchar_t,
    len: usize,
    _ps: *mut std::ffi::c_void,
) -> usize {
    if src.is_null() {
        // SAFETY: setting thread-local errno through libc ABI helper.
        unsafe { set_abi_errno(libc::EINVAL) };
        return usize::MAX;
    }

    // SAFETY: src is validated non-null above.
    let src_ptr = unsafe { *src };
    if src_ptr.is_null() {
        return 0;
    }
    let len = if dst.is_null() {
        len
    } else {
        clamp_hardened_dst_bytes("wcsrtombs", dst as usize, len)
    };
    if !dst.is_null() {
        if len == 0 {
            return 0;
        }
        if conversion_needs_windows(src_ptr as usize) {
            // SAFETY: caller supplies the source cursor and writable output.
            return unsafe { encode_string_windows(dst, src, len, _ps) };
        }
    }

    let src_len = match unsafe { scan_known_wide_string(src_ptr as *const u32) } {
        Some(src_len) => src_len,
        None => {
            unsafe { set_abi_errno(libc::EILSEQ) };
            return usize::MAX;
        }
    };
    // SAFETY: include terminating NUL.
    let src_slice = unsafe { std::slice::from_raw_parts(src_ptr as *const u32, src_len + 1) };

    // Count-only mode: SIMD-sum the UTF-8 byte length over the char window
    // (`src_slice[..src_len]` excludes the terminating NUL) — was a scalar
    // per-char loop. Byte-identical: `wcs_encoded_len` returns the same total and
    // the same EILSEQ at the first unrepresentable char.
    if dst.is_null() {
        return match codec::wcs_encoded_len(&src_slice[..src_len]) {
            Some(bytes) => bytes,
            None => {
                // SAFETY: setting thread-local errno through libc ABI helper.
                unsafe { set_abi_errno(libc::EILSEQ) };
                usize::MAX
            }
        };
    }

    // Avoid `from_raw_parts_mut(dst, len)` with unchecked `len` (e.g., `SIZE_MAX`):
    // narrow only exact leading ASCII prefixes sized strictly to bytes actually
    // written, and copy multibyte/NUL outputs via raw pointer ops.
    let dst_u8 = dst as *mut u8;
    let mut written = 0usize;
    let mut idx = 0usize;
    while idx < src_len {
        let ascii_len = codec::wcs_ascii_prefix_len(&src_slice[idx..src_len]);
        let chunk = (len - written).min(ascii_len);
        if chunk > 0 {
            // SAFETY: `chunk <= ascii_len` and `written + chunk <= len`; every
            // byte in `dst_window` is written within the caller's destination.
            let dst_window = unsafe { std::slice::from_raw_parts_mut(dst_u8.add(written), chunk) };
            let (chars, bytes) = codec::wcs_simd_prefix(dst_window, &src_slice[idx..idx + chunk]);
            idx += chars;
            written += bytes;
            if idx >= src_len {
                break;
            }
        }
        // Stop when the destination is already full BEFORE evaluating the next
        // character: glibc reports the len-limit (return count, *src at the next
        // char) rather than an EILSEQ from a subsequent un-encodable wchar that
        // would never have been written anyway. (bd-2g7oyh.185)
        if written >= len {
            // SAFETY: src is non-null and points to caller-owned pointer storage.
            unsafe { *src = src_ptr.add(idx) };
            return written;
        }
        let wc = src_slice[idx];
        let mut tmp = [0u8; 6];
        let n = match codec::wctomb(wc, &mut tmp) {
            Some(v) => v,
            None => {
                // SAFETY: src is non-null and points to caller-owned pointer storage.
                unsafe { *src = src_ptr.add(idx) };
                // SAFETY: setting thread-local errno through libc ABI helper.
                unsafe { set_abi_errno(libc::EILSEQ) };
                return usize::MAX;
            }
        };
        if n > len - written {
            // SAFETY: src is non-null and points to caller-owned pointer storage.
            unsafe { *src = src_ptr.add(idx) };
            return written;
        }
        // SAFETY: `written + n <= len` and `dst_u8` is writable for converted bytes.
        unsafe { std::ptr::copy_nonoverlapping(tmp.as_ptr(), dst_u8.add(written), n) };
        written += n;
        idx += 1;
    }

    if written < len {
        unsafe { *dst_u8.add(written) = 0 };
        // SAFETY: src is non-null and points to caller-owned pointer storage.
        unsafe { *src = std::ptr::null() };
    } else {
        // SAFETY: src is non-null and points to caller-owned pointer storage.
        unsafe { *src = src_ptr.add(idx) };
    }
    written
}

// wide_is_space, wide_digit_value, wide_is_ascii_hexdigit,
// parse_wide_signed, parse_wide_unsigned all moved to
// frankenlibc_core::stdlib::conversion (wcstol_impl / wcstoul_impl).
// The wcstol / wcstoul abi shims below call the core functions
// directly.

/// Stack buffer size for the ASCII projection used by the wide float/int parsers. Covers
/// every realistic numeric string (even `0.` + ~500 digits) so the common case does ZERO
/// heap allocation; pathologically long inputs fall back to `heap`.
const WIDE_ASCII_STACK: usize = 512;

/// Initial bounded-scan window for the wide float parsers. Any non-pathological numeric string
/// (the longest normal f64 literal `-1.7976931348623157e+308` is 24 chars; hex floats similar)
/// fits within this, so the common case scans/projects O(window) not O(buffer). Numbers
/// (or leading-whitespace runs) that fill the whole window trigger a one-shot unbounded re-scan
/// in `wide_parse_float`, so correctness holds for arbitrarily long inputs.
const WIDE_FLOAT_SCAN: usize = 32;

/// Bound on the numeric-token scan for the wide integer parsers (`wide_numeric_token_len`).
/// Real tokens end far sooner (the scan stops at the first non-numeric char); this only caps a
/// pathologically long all-alnum run, which triggers a one-shot unbounded re-scan when it is a
/// genuine number. 512 covers e.g. base-2 u64 (64 digits) with generous headroom.
const WIDE_INT_SCAN: usize = 512;

/// Length of the leading run that could belong to a C numeric token: ASCII whitespace (skipped
/// by the parser) then a body of alphanumerics (digits in any base 2-36, plus inf/nan letters)
/// and the punctuation a number may contain (`+ - . ( )` — signs, radix point, `nan(seq)`
/// parens; `x`/`p` are letters). Stops at the first char outside that set (or NUL), returning
/// `(len, hit_bound)`. Deliberately OVER-inclusive: the parser returns the exact `consumed`, so
/// scanning a couple extra chars is harmless — the point is to be O(token), NOT O(buffer) like
/// the old `scan_w_string(None)` (which made a number in a long tail 2-10x slower than glibc).
unsafe fn wide_numeric_token_len(nptr: *const u32, bound: usize) -> (usize, bool) {
    let mut i = 0usize;
    // Leading ASCII whitespace (space, \t \n \v \f \r).
    while i < bound {
        let c = unsafe { *nptr.add(i) };
        if matches!(c, 0x09..=0x0d | 0x20) {
            i += 1;
        } else {
            break;
        }
    }
    // Numeric-token body.
    while i < bound {
        let c = unsafe { *nptr.add(i) };
        if c == 0 {
            return (i, false);
        }
        let in_body = c < 0x80 && {
            let b = c as u8;
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.' | b'(' | b')')
        };
        if in_body {
            i += 1;
        } else {
            return (i, false);
        }
    }
    (i, true) // hit the bound without a terminator
}

/// Scan the body of a C/POSIX floating-point token starting AFTER leading
/// whitespace, stopping at the exact first wide character that cannot legally
/// extend the active grammar production (`inf[inity]`, `nan[(n-char-seq)]`,
/// hex float, or decimal float).
///
/// Never reads past the first non-matching character, matching glibc's online
/// `wcstod`/`wcstof`/`wcstold` lexer and preventing over-reads into a trailing
/// `PROT_NONE` guard page (e.g. `L"3.5x"`).
unsafe fn scan_w_float_body(ptr: *const u32, limit: usize, wide_radix: u32) -> (usize, bool) {
    let mut i = 0usize;
    macro_rules! peek {
        () => {{
            if i >= limit {
                return (i, true);
            }
            // SAFETY: caller guarantees `ptr` is readable up to the first
            // non-matching float token character (or `limit`).
            unsafe { *ptr.add(i) }
        }};
    }
    // Optional sign.
    let first = peek!();
    if first == b'+' as u32 || first == b'-' as u32 {
        i += 1;
    }
    let c = peek!();
    if c == 0 {
        return (i, false);
    }
    // `inf` / `infinity` (case-insensitive).
    if c == b'i' as u32 || c == b'I' as u32 {
        const INF: &[u8] = b"infinity";
        let mut k = 0usize;
        while k < INF.len() {
            let ch = peek!();
            if ch < 0x80 && (ch as u8).eq_ignore_ascii_case(&INF[k]) {
                i += 1;
                k += 1;
            } else {
                break;
            }
        }
        return (i, false);
    }
    // `nan` / `nan([0-9A-Za-z_]*)` (case-insensitive).
    if c == b'n' as u32 || c == b'N' as u32 {
        const NAN: &[u8] = b"nan";
        let mut k = 0usize;
        while k < NAN.len() {
            let ch = peek!();
            if ch < 0x80 && (ch as u8).eq_ignore_ascii_case(&NAN[k]) {
                i += 1;
                k += 1;
            } else {
                return (i, false);
            }
        }
        if peek!() == b'(' as u32 {
            i += 1;
            loop {
                let ch = peek!();
                if ch < 0x80 && ((ch as u8).is_ascii_alphanumeric() || ch == b'_' as u32) {
                    i += 1;
                } else {
                    if ch == b')' as u32 {
                        i += 1;
                    }
                    break;
                }
            }
        }
        return (i, false);
    }
    // Hex float: `0[xX]` followed by hex digits / radix / `[pP][+-]?digits`.
    if c == b'0' as u32 {
        i += 1;
        let next = peek!();
        if next == b'x' as u32 || next == b'X' as u32 {
            i += 1;
            let mut any_hex = false;
            loop {
                let ch = peek!();
                if ch < 0x80 && (ch as u8).is_ascii_hexdigit() {
                    any_hex = true;
                    i += 1;
                } else {
                    break;
                }
            }
            if peek!() == wide_radix {
                i += 1;
                loop {
                    let ch = peek!();
                    if ch < 0x80 && (ch as u8).is_ascii_hexdigit() {
                        any_hex = true;
                        i += 1;
                    } else {
                        break;
                    }
                }
            }
            if any_hex {
                let ep = peek!();
                if ep == b'p' as u32 || ep == b'P' as u32 {
                    i += 1;
                    let sign = peek!();
                    if sign == b'+' as u32 || sign == b'-' as u32 {
                        i += 1;
                    }
                    loop {
                        let ch = peek!();
                        if ch < 0x80 && (ch as u8).is_ascii_digit() {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                }
            }
            return (i, false);
        }
    }
    // Decimal float: `[0-9]* [radix [0-9]*] [[eE][+-]?[0-9]+]`.
    let mut any_digit = c == b'0' as u32;
    loop {
        let ch = peek!();
        if ch < 0x80 && (ch as u8).is_ascii_digit() {
            any_digit = true;
            i += 1;
        } else {
            break;
        }
    }
    if peek!() == wide_radix {
        i += 1;
        loop {
            let ch = peek!();
            if ch < 0x80 && (ch as u8).is_ascii_digit() {
                any_digit = true;
                i += 1;
            } else {
                break;
            }
        }
    }
    if any_digit {
        let ee = peek!();
        if ee == b'e' as u32 || ee == b'E' as u32 {
            i += 1;
            let sign = peek!();
            if sign == b'+' as u32 || sign == b'-' as u32 {
                i += 1;
            }
            loop {
                let ch = peek!();
                if ch < 0x80 && (ch as u8).is_ascii_digit() {
                    i += 1;
                } else {
                    break;
                }
            }
        }
    }
    (i, false)
}

/// Scan a bounded C-locale wide float token (leading C whitespace including
/// `\v` `0x0b` + maximal float grammar body), returning `(len, hit_limit)`.
unsafe fn scan_w_float_token(nptr: *const u32, limit: usize) -> (usize, bool) {
    let mut leading = 0usize;
    while leading < limit {
        // SAFETY: caller guarantees `nptr` is readable through the token boundary.
        let wc = unsafe { *nptr.add(leading) };
        if matches!(wc, 0x09..=0x0d | 0x20) {
            leading += 1;
        } else {
            break;
        }
    }
    if leading == limit {
        return (leading, true);
    }
    let (body_len, hit_limit) =
        unsafe { scan_w_float_body(nptr.add(leading), limit - leading, b'.' as u32) };
    (leading + body_len, hit_limit)
}

/// Project an ASCII wide slice `s` as NUL-terminated bytes, WITHOUT a per-call
/// heap allocation for the common short-numeric case.
/// `stack` and `heap` must outlive the returned slice.
fn project_wide_ascii_into<'a>(
    s: &[u32],
    stack: &'a mut [u8; WIDE_ASCII_STACK],
    heap: &'a mut Vec<u8>,
) -> &'a [u8] {
    let n = s.len();
    if n < WIDE_ASCII_STACK {
        for i in 0..n {
            stack[i] = s[i] as u8;
        }
        stack[n] = 0;
        &stack[..=n]
    } else {
        heap.clear();
        heap.reserve(n + 1);
        for &wc in s {
            heap.push(wc as u8);
        }
        heap.push(0);
        &heap[..]
    }
}

/// Shared body for the wide float parsers (`wcstod`/`wcstof`/`wcstold`). Returns
/// `(value, consumed, is_erange)`; the caller writes `endptr`/`errno`.
///
/// KEY: scans only the grammar-bounded float token (`scan_w_float_token`), not
/// to the string's NUL. This is both O(number) (avoiding O(buffer) scans) and
/// guard-page safe (never reading past the first non-float character such as
/// `'x'` in `L"3.5x"`).
pub(crate) unsafe fn wide_parse_float<T: Copy>(
    nptr: *const libc::wchar_t,
    locale: NumericLocale,
    parse: impl Fn(&[u8]) -> (T, usize, bool),
    is_erange: impl Fn(T, &[u8], bool) -> bool,
) -> (T, usize, bool) {
    let mut ascii_stack = [0u8; WIDE_ASCII_STACK];
    let mut ascii_heap: Vec<u8> = Vec::new();
    if !locale.wide_is_c() {
        let bound = known_remaining(nptr as usize).map_or(usize::MAX, bytes_to_wchars);
        let mut leading = 0;
        while leading < bound {
            // SAFETY: each read is before the token boundary and inside a known
            // allocation when available. Only initial LC_CTYPE space is skipped.
            let wc = unsafe { *nptr.add(leading) as u32 };
            if wc == 0 || !locale.wide_is_space(wc) {
                break;
            }
            leading += 1;
        }
        // Wide decimal points occupy one wchar regardless of their multibyte
        // representation. A non-ASCII point gets a non-ASCII placeholder that
        // cannot collide with any other accepted token character.
        let radix = u8::try_from(locale.wide_radix)
            .ok()
            .filter(u8::is_ascii)
            .unwrap_or(0xff);
        let (len, _) = unsafe {
            scan_w_float_body(
                (nptr as *const u32).add(leading),
                bound - leading,
                locale.wide_radix,
            )
        };
        let projected = if len <= WIDE_ASCII_STACK {
            for (i, dst) in ascii_stack.iter_mut().enumerate().take(len) {
                // SAFETY: `len` was scanned within `bound - leading`.
                let wc = unsafe { *nptr.add(leading + i) as u32 };
                *dst = if wc == locale.wide_radix {
                    radix
                } else {
                    wc as u8
                };
            }
            &ascii_stack[..len]
        } else {
            ascii_heap.reserve(len);
            for i in 0..len {
                // SAFETY: `len` was scanned within `bound - leading`.
                let wc = unsafe { *nptr.add(leading + i) as u32 };
                ascii_heap.push(if wc == locale.wide_radix {
                    radix
                } else {
                    wc as u8
                });
            }
            &ascii_heap[..]
        };
        let token =
            frankenlibc_core::stdlib::conversion::LocaleFloatToken::new(projected, &[radix]);
        let (value, consumed, exact) = parse(token.bytes());
        let erange = consumed > 0 && is_erange(value, &token.bytes()[..consumed], exact);
        return (
            value,
            if consumed == 0 { 0 } else { leading + consumed },
            erange,
        );
    }
    // SAFETY: grammar-bounded scan; reads at most WIDE_FLOAT_SCAN wchars and
    // never reads past the first non-matching character.
    let (mut len, hit_limit) = unsafe { scan_w_float_token(nptr as *const u32, WIDE_FLOAT_SCAN) };
    if hit_limit {
        // Long float (> WIDE_FLOAT_SCAN wchars): finish scanning the exact
        // grammar token without ever crossing past the token boundary.
        let (flen, _) = unsafe { scan_w_float_token(nptr as *const u32, usize::MAX) };
        len = flen;
    }
    // SAFETY: bounded by the measured ASCII token length.
    let slice = unsafe { std::slice::from_raw_parts(nptr as *const u32, len) };
    let projected = project_wide_ascii_into(slice, &mut ascii_stack, &mut ascii_heap);
    let (value, consumed, exact) = parse(projected);
    let erange =
        consumed > 0 && is_erange(value, &projected[..consumed.min(projected.len())], exact);
    (value, consumed, erange)
}

/// Shared body for the wide integer parsers (`wcstol`/`wcstoul`). Returns the parser's
/// `(value, consumed, status)`; the caller writes `endptr`/`errno` per its own status rules.
///
/// KEY (same as `wide_parse_float`): scans BOUNDED to `WIDE_INT_SCAN`, not to the NUL. The old
/// `scan_w_string(None)` was O(whole buffer) per call — a short integer followed by a long tail
/// was 2-10x slower than glibc (measured wcstol_longbuf_ab), quadratic across a buffer. The
/// integer lives in the bounded window; only if the parse consumes the ENTIRE window with no NUL
/// (it may legitimately extend — 64-digit base-2, long leading-zero/whitespace runs) do we
/// re-scan unbounded for an exact value+endptr.
/// Wide value of an ASCII digit `wc` in `base` (10 or 16), or `None`. Non-ASCII (wc >= 0x80)
/// is never a digit here (glibc's wide int parse only accepts ASCII 0-9/a-f/A-F).
#[inline]
fn wide_digit_value(wc: u32, base: c_int) -> Option<u32> {
    if wc >= 0x80 {
        return None;
    }
    let b = wc as u8;
    let v = match b {
        b'0'..=b'9' => (b - b'0') as u32,
        b'a'..=b'z' => (b - b'a') as u32 + 10,
        b'A'..=b'Z' => (b - b'A') as u32 + 10,
        _ => return None,
    };
    if v < base as u32 { Some(v) } else { None }
}

/// SIGNED single-pass wide integer parse for base 10/16 — the wide analog of
/// `stdlib_abi::parse_strtol_c_string_fast`, replacing the two-pass
/// `wide_numeric_token_len` + `wcstol_impl` (a pre-scan of the token followed by a re-parse
/// of the same chars) that made wcstol/wcstoll ~1.4-2.1x slower than glibc's single pass
/// (wcstol_survey). Byte-identical to `wcstol_impl` for base 10/16 (same whitespace/sign/
/// 0x-prefix/overflow-cutoff logic, mirrored from the deployed narrow fast path); returns
/// `None` for any other base so the caller falls back to the full core parser.
///
/// # Safety
/// `nptr` must point to a valid NUL-terminated wide string.
#[inline]
unsafe fn parse_wcstol_fast(
    nptr: *const u32,
    base: c_int,
) -> Option<(i64, usize, ConversionStatus)> {
    if base != 10 && base != 16 {
        return None;
    }
    let mut i = 0usize;
    // Leading ASCII whitespace (space, \t \n \v \f \r) — matches wcstol_impl's wide_is_space.
    loop {
        let c = unsafe { *nptr.add(i) };
        if matches!(c, 0x09..=0x0d | 0x20) {
            i += 1;
        } else {
            break;
        }
    }
    let mut c = unsafe { *nptr.add(i) };
    let negative = if c == b'-' as u32 {
        i += 1;
        c = unsafe { *nptr.add(i) };
        true
    } else if c == b'+' as u32 {
        i += 1;
        c = unsafe { *nptr.add(i) };
        false
    } else {
        false
    };
    let radix = base as u64;
    // Optional 0x/0X prefix for base 16 (only when a hex digit follows).
    if base == 16 && c == b'0' as u32 {
        let n = unsafe { *nptr.add(i + 1) };
        if n == b'x' as u32 || n == b'X' as u32 {
            let after = unsafe { *nptr.add(i + 2) };
            if wide_digit_value(after, 16).is_some() {
                i += 2;
                c = after;
            }
        }
    }
    let limit = if negative {
        (i64::MAX as u64) + 1
    } else {
        i64::MAX as u64
    };
    let cutoff = limit / radix;
    let cutlim = limit % radix;
    let mut acc = 0u64;
    let mut any_digits = false;
    let mut overflow = false;
    while let Some(digit) = wide_digit_value(c, base) {
        any_digits = true;
        if !overflow {
            if acc > cutoff || (acc == cutoff && digit as u64 > cutlim) {
                overflow = true;
            } else {
                acc = acc * radix + digit as u64;
            }
        }
        i += 1;
        c = unsafe { *nptr.add(i) };
    }
    if !any_digits {
        return Some((0, 0, ConversionStatus::Success));
    }
    if overflow {
        return Some(if negative {
            (i64::MIN, i, ConversionStatus::Underflow)
        } else {
            (i64::MAX, i, ConversionStatus::Overflow)
        });
    }
    let value = if negative {
        if acc == limit {
            i64::MIN
        } else {
            -(acc as i64)
        }
    } else {
        acc as i64
    };
    Some((value, i, ConversionStatus::Success))
}

/// UNSIGNED single-pass wide integer parse for base 10/16 — the wcstoul/wcstoull analog of
/// [`parse_wcstol_fast`], replacing the two-pass `wide_numeric_token_len` + `wcstoul_impl`.
/// Byte-identical to `wcstoul_impl` for base 10/16: same whitespace/sign/0x-prefix handling,
/// the same checked-arithmetic overflow (→ `u64::MAX`, ERANGE), and glibc's `-`-negation
/// (`acc.wrapping_neg()`). Returns `None` for base 0/other → the caller falls back.
///
/// # Safety
/// `nptr` must point to a valid NUL-terminated wide string.
#[inline]
unsafe fn parse_wcstoul_fast(
    nptr: *const u32,
    base: c_int,
) -> Option<(u64, usize, ConversionStatus)> {
    if base != 10 && base != 16 {
        return None;
    }
    let mut i = 0usize;
    loop {
        let c = unsafe { *nptr.add(i) };
        if matches!(c, 0x09..=0x0d | 0x20) {
            i += 1;
        } else {
            break;
        }
    }
    let mut c = unsafe { *nptr.add(i) };
    let negative = if c == b'-' as u32 {
        i += 1;
        c = unsafe { *nptr.add(i) };
        true
    } else if c == b'+' as u32 {
        i += 1;
        c = unsafe { *nptr.add(i) };
        false
    } else {
        false
    };
    if base == 16 && c == b'0' as u32 {
        let n = unsafe { *nptr.add(i + 1) };
        if n == b'x' as u32 || n == b'X' as u32 {
            let after = unsafe { *nptr.add(i + 2) };
            if wide_digit_value(after, 16).is_some() {
                i += 2;
                c = after;
            }
        }
    }
    let radix = base as u64;
    let mut acc = 0u64;
    let mut any_digits = false;
    let mut overflow = false;
    while let Some(digit) = wide_digit_value(c, base) {
        any_digits = true;
        if !overflow {
            match acc
                .checked_mul(radix)
                .and_then(|a| a.checked_add(digit as u64))
            {
                Some(v) => acc = v,
                None => overflow = true,
            }
        }
        i += 1;
        c = unsafe { *nptr.add(i) };
    }
    if !any_digits {
        return Some((0, 0, ConversionStatus::Success));
    }
    if overflow {
        return Some((u64::MAX, i, ConversionStatus::Overflow));
    }
    let value = if negative { acc.wrapping_neg() } else { acc };
    Some((value, i, ConversionStatus::Success))
}

/// Single-pass fast path for `wcstod`/`wcstold` when the token is a PLAIN base-10 integer
/// exactly representable in `f64` (|value| ≤ 2^53): `[ws][sign][digits]` with the stop char
/// NOT continuing the number (`.eExXpP`). Returns `(value, consumed)`; `None` (→ the full
/// `wide_parse_float` path) for anything else — floats, hex, inf/nan, or a magnitude past
/// 2^53. An exact integer is byte-identical to strtod's result and never sets ERANGE, so the
/// caller just writes `endptr` and returns. Skips the scan+ASCII-project+strtod machinery
/// that gave a ~26ns floor even on "0" (glibc fast-paths it to ~11ns; wcstod_survey).
///
/// # Safety
/// `nptr` must point to a valid NUL-terminated wide string.
#[inline]
unsafe fn parse_wcstod_integer_fast(nptr: *const u32) -> Option<(f64, usize)> {
    let mut i = 0usize;
    loop {
        let c = unsafe { *nptr.add(i) };
        if matches!(c, 0x09..=0x0d | 0x20) {
            i += 1;
        } else {
            break;
        }
    }
    let negative = {
        let c = unsafe { *nptr.add(i) };
        if c == b'-' as u32 {
            i += 1;
            true
        } else if c == b'+' as u32 {
            i += 1;
            false
        } else {
            false
        }
    };
    let digit_start = i;
    let mut acc = 0u64;
    loop {
        let c = unsafe { *nptr.add(i) };
        if !(b'0' as u32..=b'9' as u32).contains(&c) {
            break;
        }
        i += 1;
        acc = acc.wrapping_mul(10).wrapping_add((c - b'0' as u32) as u64);
        if acc > (1u64 << 53) {
            return None; // not exactly representable in f64 — take the full path
        }
    }
    if i == digit_start {
        return None; // no digits (sign-only, inf/nan, empty)
    }
    // A stop char that could continue the number means strtod would consume more (float
    // fraction/exponent, or a 0x/0Xp hex float) — defer to the full path for exactness.
    let stop = unsafe { *nptr.add(i) };
    if stop == b'.' as u32
        || stop == b'e' as u32
        || stop == b'E' as u32
        || stop == b'x' as u32
        || stop == b'X' as u32
        || stop == b'p' as u32
        || stop == b'P' as u32
    {
        return None;
    }
    // Encode the known-exact integer directly. An unsigned-to-float cast can
    // lower to floating subtraction, whose exact zero is negative under
    // FE_DOWNWARD; applying the input sign afterward would reverse both zeros.
    // Here acc <= 2^53, so normalizing it loses no nonzero significand bits.
    let magnitude = if acc == 0 {
        0
    } else {
        let leading = acc.leading_zeros();
        let exponent = u64::from(63 - leading) + 1023;
        let significand = (acc << leading) >> 11;
        (exponent << 52) | (significand & ((1u64 << 52) - 1))
    };
    Some((f64::from_bits(magnitude | (u64::from(negative) << 63)), i))
}

// A bounded window can end before the first digit, or between a permitted
// prefix marker and its first digit. Other short parses already found their
// boundary and must not pay for an unrelated long alphanumeric tail.
fn wide_integer_prefix_may_extend(s: &[u32], base: c_int, binary: bool) -> bool {
    let mut start = 0;
    while start < s.len() && matches!(s[start], 0x09..=0x0d | 0x20) {
        start += 1;
    }
    if start < s.len() && matches!(s[start], 0x2b | 0x2d) {
        start += 1;
    }
    if start == s.len() {
        return true;
    }
    let tail = &s[start..];
    ((base == 0 || base == 16) && matches!(tail, [0x30, 0x78 | 0x58]))
        || (binary && (base == 0 || base == 2) && matches!(tail, [0x30, 0x62 | 0x42]))
}

unsafe fn wide_parse_int<T: Copy>(
    nptr: *const libc::wchar_t,
    base: c_int,
    allow_binary_prefix: bool,
    parse: impl Fn(&[u32], c_int) -> (T, usize, ConversionStatus),
) -> (T, usize, ConversionStatus) {
    // SAFETY: token scan reads at most WIDE_INT_SCAN wchars from a valid wide string.
    let (tlen, hit_bound) = unsafe { wide_numeric_token_len(nptr as *const u32, WIDE_INT_SCAN) };
    // SAFETY: bounded by the measured token length.
    let slice = unsafe { std::slice::from_raw_parts(nptr as *const u32, tlen) };
    let (value, consumed, status) = parse(slice, base);
    // Extend only a potentially incomplete token, including a window filled
    // by leading whitespace/sign or ending in an incomplete permitted prefix.
    if hit_bound
        && status != ConversionStatus::InvalidBase
        && (consumed >= tlen || wide_integer_prefix_may_extend(slice, base, allow_binary_prefix))
    {
        // SAFETY: unbounded token scan of the same valid wide string.
        let (flen, _) = unsafe { wide_numeric_token_len(nptr as *const u32, usize::MAX) };
        // SAFETY: bounded by the measured full token length.
        let fslice = unsafe { std::slice::from_raw_parts(nptr as *const u32, flen) };
        return parse(fslice, base);
    }
    (value, consumed, status)
}

/// The core integer engines consume C-syntax digits. Only their leading
/// whitespace depends on LC_CTYPE, so snapshot that facet at the boundary and
/// keep the existing single-pass C fast paths unchanged. Do not use Unicode's
/// general whitespace property: glibc deliberately excludes nonbreaking spaces.
///
/// # Safety
/// `nptr` points to the caller's readable, NUL-terminated wide string.
unsafe fn wide_integer_leading_space(nptr: *const libc::wchar_t, locale: NumericLocale) -> usize {
    if locale.wide_is_c() {
        return 0;
    }
    let mut leading = 0;
    loop {
        // SAFETY: each read precedes the first NUL in the caller's string.
        let wc = unsafe { *nptr.add(leading) as u32 };
        if wc == 0 || !locale.wide_is_space(wc) {
            return leading;
        }
        leading += 1;
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstol(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
) -> std::ffi::c_long {
    // SAFETY: preserve the caller's wide-string/endptr contract in the shared body.
    unsafe { wcstol_with_binary_prefix(nptr, endptr, base, false) }
}

/// Shared ABI body; the caller supplies a readable terminated wide string
/// and, when non-null, writable end-pointer storage.
pub(crate) unsafe fn wcstol_with_binary_prefix(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    allow_binary_prefix: bool,
) -> std::ffi::c_long {
    // SAFETY: preserve the public string/endptr contract with a stable snapshot
    // of the active thread or process locale, without changing either one.
    unsafe {
        wcstol_in(
            nptr,
            endptr,
            base,
            allow_binary_prefix,
            NumericLocale::current(),
        )
    }
}

unsafe fn wcstol_in(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    allow_binary_prefix: bool,
    locale: NumericLocale,
) -> std::ffi::c_long {
    if nptr.is_null() {
        if !endptr.is_null() {
            // SAFETY: caller-provided endptr is writable when non-null.
            unsafe { *endptr = nptr as *mut libc::wchar_t };
        }
        return 0;
    }
    // GNU validates the base before inspecting input and leaves endptr alone.
    if base != 0 && !(2..=36).contains(&base) {
        // SAFETY: writes this thread's ABI errno.
        unsafe { set_abi_errno(libc::EINVAL) };
        return 0;
    }

    // SAFETY: nptr retains the public NUL-terminated wide-string contract.
    let leading = unsafe { wide_integer_leading_space(nptr, locale) };
    // SAFETY: leading stops at the first nonspace or NUL, inside the string.
    let start = unsafe { nptr.add(leading) };

    // Single-pass fast path for base 10/16 (parse_wcstol_fast); the two-pass
    // wide_numeric_token_len + wcstol_impl fallback handles base 0 and other bases.
    // SAFETY: nptr is non-null and retains the public wide-string contract;
    // both paths bound consumed by the input's measured numeric prefix.
    let (value, consumed, status) = unsafe {
        match parse_wcstol_fast(start as *const u32, base) {
            Some(r) => r,
            None => wide_parse_int(start, base, allow_binary_prefix, |s, b| {
                frankenlibc_core::stdlib::conversion::wcstol_impl_with_binary_prefix(
                    s,
                    b,
                    allow_binary_prefix,
                )
            }),
        }
    };
    // A sign/prefix without any digit consumes nothing, including skipped
    // locale whitespace. Successful and overflowing parses include that prefix.
    let consumed = if consumed == 0 { 0 } else { leading + consumed };

    // glibc leaves *endptr untouched on an invalid base (it validates the base
    // before any parsing); every other status writes the consumed position.
    if !endptr.is_null() && status != ConversionStatus::InvalidBase {
        // SAFETY: consumed is bounded by scanned string length.
        unsafe { *endptr = (nptr as *mut libc::wchar_t).add(consumed) };
    }

    match status {
        ConversionStatus::InvalidBase => unsafe { set_abi_errno(libc::EINVAL) },
        ConversionStatus::Overflow | ConversionStatus::Underflow => unsafe {
            set_abi_errno(libc::ERANGE)
        },
        ConversionStatus::Success => {}
    }

    value as std::ffi::c_long
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoul(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
) -> std::ffi::c_ulong {
    // SAFETY: preserve the caller's wide-string/endptr contract in the shared body.
    unsafe { wcstoul_with_binary_prefix(nptr, endptr, base, false) }
}

/// Unsigned shared ABI body with the same pointer contract as wcstoul.
pub(crate) unsafe fn wcstoul_with_binary_prefix(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    allow_binary_prefix: bool,
) -> std::ffi::c_ulong {
    // SAFETY: preserve the caller's pointer contract with the active snapshot.
    unsafe {
        wcstoul_in(
            nptr,
            endptr,
            base,
            allow_binary_prefix,
            NumericLocale::current(),
        )
    }
}

unsafe fn wcstoul_in(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    allow_binary_prefix: bool,
    locale: NumericLocale,
) -> std::ffi::c_ulong {
    if nptr.is_null() {
        if !endptr.is_null() {
            // SAFETY: caller-provided endptr is writable when non-null.
            unsafe { *endptr = nptr as *mut libc::wchar_t };
        }
        return 0;
    }
    if base != 0 && !(2..=36).contains(&base) {
        // SAFETY: writes this thread's ABI errno, without inspecting input.
        unsafe { set_abi_errno(libc::EINVAL) };
        return 0;
    }

    // SAFETY: nptr is the caller's readable terminated wide string.
    let leading = unsafe { wide_integer_leading_space(nptr, locale) };
    // SAFETY: leading points inside that string, at nonspace or NUL.
    let start = unsafe { nptr.add(leading) };

    // Single-pass fast path for base 10/16 (parse_wcstoul_fast); base 0/other fall back to
    // the two-pass wide_numeric_token_len + wcstoul_impl.
    // SAFETY: nptr is non-null and retains the public wide-string contract;
    // both paths bound consumed by the input's measured numeric prefix.
    let (value, consumed, status) = unsafe {
        match parse_wcstoul_fast(start as *const u32, base) {
            Some(r) => r,
            None => wide_parse_int(start, base, allow_binary_prefix, |s, b| {
                frankenlibc_core::stdlib::conversion::wcstoul_impl_with_binary_prefix(
                    s,
                    b,
                    allow_binary_prefix,
                )
            }),
        }
    };
    let consumed = if consumed == 0 { 0 } else { leading + consumed };

    // glibc leaves *endptr untouched on an invalid base (it validates the base
    // before any parsing); every other status writes the consumed position.
    if !endptr.is_null() && status != ConversionStatus::InvalidBase {
        // SAFETY: consumed is bounded by scanned string length.
        unsafe { *endptr = (nptr as *mut libc::wchar_t).add(consumed) };
    }

    match status {
        ConversionStatus::InvalidBase => unsafe { set_abi_errno(libc::EINVAL) },
        ConversionStatus::Overflow => unsafe { set_abi_errno(libc::ERANGE) },
        ConversionStatus::Underflow | ConversionStatus::Success => {}
    }

    value as std::ffi::c_ulong
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstod(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
) -> f64 {
    unsafe { wcstod_in(nptr, endptr, NumericLocale::current()) }
}

unsafe fn wcstod_in(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    locale: NumericLocale,
) -> f64 {
    if nptr.is_null() {
        if !endptr.is_null() {
            // SAFETY: caller-provided endptr is writable when non-null.
            unsafe { *endptr = nptr as *mut libc::wchar_t };
        }
        return 0.0;
    }

    // Fast path: a plain integer exactly representable in f64 (see parse_wcstod_integer_fast)
    // skips the scan+project+strtod machinery. Exact ⇒ no ERANGE; just write endptr + return.
    // It ends the integer at any non-digit, so only under a "." radix: under de_DE's ','
    // "1,5" is 1.5, not 1.
    if locale.wide_is_c()
        && let Some((value, consumed)) = unsafe { parse_wcstod_integer_fast(nptr as *const u32) }
    {
        if !endptr.is_null() {
            unsafe { *endptr = (nptr as *mut libc::wchar_t).add(consumed) };
        }
        return value;
    }

    // Probe a bounded window without changing errno or floating status. Only
    // the final result is published if an incomplete token requires extension.
    let rounding = RoundingMode::current();
    let (parsed, consumed, _) = unsafe {
        wide_parse_float(
            nptr,
            locale,
            |ascii: &[u8]| {
                if locale.wide_is_c()
                    && let Some((v, c, status)) =
                        crate::stdlib_abi::parse_strtod_c_string_fast(ascii.as_ptr().cast(), false)
                {
                    return (
                        BinaryParse {
                            bits: u128::from(v.to_bits()),
                            consumed: c,
                            status,
                        },
                        c,
                        false,
                    );
                }
                crate::stdlib_abi::parse_float_c(ascii, BinaryFormat::Binary64, rounding)
            },
            |_parsed, _prefix, range_error| range_error,
        )
    };
    if !endptr.is_null() {
        // SAFETY: consumed is bounded by the parsed prefix length.
        unsafe { *endptr = (nptr as *mut libc::wchar_t).add(consumed) };
    }
    crate::stdlib_abi::apply_float_status(parsed.status);
    f64::from_bits(parsed.bits as u64)
}

// ---------------------------------------------------------------------------
// Wide I/O functions — mixed (implemented + glibc passthrough)
// ---------------------------------------------------------------------------

const WEOF_VALUE: u32 = u32::MAX;

// ===========================================================================
// Wide I/O imports and macros
// ===========================================================================

use frankenlibc_core::stdio::printf::LengthMod;
use frankenlibc_core::stdio::scanf::{
    InlineVec, ScanSpec, WideScanContext, WideScanEvent, WideScanInput, WideScanProgress,
    WideScanReadPurpose, WideScanSession, WideScanWriteError,
};

/// Extract variadic args for wide printf — mirrors extract_va_args from stdio_abi.
/// Extract wide-printf variadic arguments, choosing a reader that can see them
/// all.
///
/// Identical reasoning to the narrow `extract_va_args`: a `long double` is
/// class X87 and passed in MEMORY, `next_arg` dispatches on the Rust type and
/// no Rust type classifies as X87, so `%Lf` cannot be read through it. Reading
/// it as a double also leaves the caller's sixteen stack bytes unconsumed, so
/// every FOLLOWING conversion reads the wrong argument.
///
/// The va_list walker in `stdio_abi` handles it correctly and the wide `vw*`
/// entry points already call it, so a format carrying a long double routes
/// there. Everything else keeps the register path, byte-identical.
macro_rules! extract_wprintf_args {
    ($segments:expr, $args:expr, $buf:expr, $extract_count:expr) => {{
        if $segments.has_long_double() {
            // `$args` is already `&mut VaListImpl`; taking another reference
            // would hand the walker a pointer to the REFERENCE, which reads a
            // pointer where gp_offset belongs. That mistake on the narrow side
            // printed "0.000000" for 1.0L — the x87 significand reinterpreted.
            let _ap = core::ptr::from_mut($args).cast::<core::ffi::c_void>();
            // SAFETY: `_ap` addresses this frame's va_list for the call.
            unsafe { ($buf).extract($segments, _ap) }
        } else {
            extract_wprintf_args_registers!($segments, $args, $buf, $extract_count)
        }
    }};
}

macro_rules! extract_wprintf_args_registers {
    ($segments:expr, $args:expr, $buf:expr, $extract_count:expr) => {{
        let mut _idx = 0usize;
        let (_values, _plan) = ($buf).parts_mut();
        if let Some(_plan) = _plan {
            for _kind in _plan.iter().take($extract_count) {
                match _kind {
                    ValueArgKind::Gp => {
                        if _idx < $extract_count {
                            _values[_idx] = unsafe { $args.next_arg::<u64>() };
                            _idx += 1;
                        }
                    }
                    ValueArgKind::Fp => {
                        if _idx < $extract_count {
                            _values[_idx] = unsafe { $args.next_arg::<f64>() }.to_bits();
                            _idx += 1;
                        }
                    }
                    // UNREACHABLE by construction: a format containing a
                    // `%Lf` sets `has_long_double`, and the dispatcher above
                    // sends those to the va_list walker, which is the only
                    // reader that can see an X87 stack slot. `next_arg` has no
                    // X87 case to offer, so this arm stores the NULL that an
                    // X87 slot means "no argument" with, rather than inventing an
                    // address the renderer would dereference: the slot for an X87
                    // spec carries the argument ADDRESS, not its value, and only
                    // `vprintf_read_x87` can produce one;
                    // `positional_x87_implies_has_long_double` in core pins the
                    // routing invariant so it cannot drift into being live.
                    ValueArgKind::X87 => {
                        debug_assert!(
                            false,
                            "X87 reached the register extractor: has_long_double \
                             disagreed with the argument plan"
                        );
                        // Still CONSUMES the register slot the pre-address
                        // version did, so a broken invariant moves the cursor
                        // exactly as before and only the stored value changes.
                        let _ = unsafe { $args.next_arg::<f64>() };
                        if _idx < $extract_count {
                            _values[_idx] = 0;
                            _idx += 1;
                        }
                    }
                }
            }
        } else {
            for seg in $segments {
                if let FormatSegment::Spec(spec) = seg {
                    if spec.width.uses_arg() && _idx < $extract_count {
                        _values[_idx] = unsafe { $args.next_arg::<u64>() };
                        _idx += 1;
                    }
                    if spec.precision.uses_arg() && _idx < $extract_count {
                        _values[_idx] = unsafe { $args.next_arg::<u64>() };
                        _idx += 1;
                    }
                    // Share the parser's value classification with the narrow
                    // extractor. Unknown conversions and %m consume stars but
                    // no value; a default GP read here shifts every later
                    // argument and can turn an integer into a string pointer.
                    match spec.value_arg_kind() {
                        Some(ValueArgKind::Fp) if _idx < $extract_count => {
                            // SAFETY: the parsed directive requires a promoted
                            // double in this caller's live va_list.
                            _values[_idx] = unsafe { $args.next_arg::<f64>() }.to_bits();
                            _idx += 1;
                        }
                        Some(ValueArgKind::Gp) if _idx < $extract_count => {
                            // SAFETY: GP arguments occupy an eight-byte slot
                            // in the supported variadic ABIs.
                            _values[_idx] = unsafe { $args.next_arg::<u64>() };
                            _idx += 1;
                        }
                        Some(ValueArgKind::X87) => {
                            // The outer macro routes every X87 format through
                            // the raw walker before this macro can run.
                            debug_assert!(false, "X87 reached wide register extraction");
                        }
                        _ => {}
                    }
                }
            }
        }
        _idx
    }};
}

#[derive(Default)]
struct WideScanAllocation {
    destination: *mut *mut u8,
    buffer: *mut u8,
}

/// A text field stays private until it is complete. Dropping a partial `%m`
/// field on mismatch, encoding failure, or cancellation releases its storage.
struct WideScanPendingText {
    destination: *mut c_void,
    output: *mut u8,
    written: usize,
    capacity: usize,
    alloc: bool,
    wide: bool,
    terminator_bytes: usize,
    hardened_limit: Option<usize>,
    hardened_clamped: bool,
}

impl Drop for WideScanPendingText {
    fn drop(&mut self) {
        if self.alloc && !self.output.is_null() {
            // SAFETY: an unfinished field owns this unpublished allocation.
            // Successful completion transfers it by clearing `output` first.
            unsafe { crate::malloc_abi::free(self.output.cast()) };
        }
    }
}

/// One assignment path for plain, va_list, and ISO-dialect wide scanf calls.
/// Values are written as the scanner reaches them; an encoding error must not
/// assign a later field or leave a stream past the failing wide character.
pub(crate) struct WideScanWriter {
    ap: *mut c_void,
    codec: crate::locale_abi::MultibyteCodec,
    arguments: InlineVec<*mut c_void, 4>,
    sequential: usize,
    allocations: InlineVec<WideScanAllocation, 4>,
    pending_text: Option<WideScanPendingText>,
    pub(crate) error: Option<c_int>,
    pub(crate) allocation_failure: bool,
    legacy_prefix_assigned: bool,
    narrow_input: bool,
}

impl WideScanWriter {
    fn new(ap: *mut c_void) -> Self {
        Self {
            ap,
            codec: crate::locale_abi::active_multibyte_codec(),
            arguments: InlineVec::default(),
            sequential: 0,
            allocations: InlineVec::default(),
            pending_text: None,
            error: None,
            allocation_failure: false,
            legacy_prefix_assigned: false,
            narrow_input: false,
        }
    }

    /// Narrow FILE scans share the destination and `%m` lifecycle. Their
    /// ordinary text events are bytes, while `l` events are already decoded.
    pub(crate) fn new_narrow(ap: *mut c_void) -> Self {
        Self {
            narrow_input: true,
            ..Self::new(ap)
        }
    }

    /// GNU assignment allocation can finish a prefix when growth fails.
    pub(crate) fn assigned_count(&self, count: c_int) -> c_int {
        count.saturating_add(c_int::from(self.legacy_prefix_assigned))
    }

    /// Fetch only the arguments required by reached conversions. Positional
    /// references can repeat or reorder pointers, including stack arguments.
    unsafe fn destination(&mut self, spec: &ScanSpec) -> *mut c_void {
        let index = if let Some(index) = spec.argument_index {
            index.get() as usize - 1
        } else {
            let index = self.sequential;
            self.sequential += 1;
            index
        };
        while self.arguments.len() <= index {
            // SAFETY: all scanf arguments, including those skipped by an N$
            // reference, are pointers in the caller's live va_list.
            let argument = unsafe { super::stdio_abi::va_next_pointer(self.ap) };
            self.arguments.push(argument);
        }
        self.arguments[index]
    }

    unsafe fn release_failed_allocations(&mut self, destination: *mut c_void) {
        self.error = Some(libc::ENOMEM);
        self.allocation_failure = true;
        // GNU releases earlier allocations from this call on ENOMEM and
        // clears their receiving pointers. Encoding failures keep them.
        for allocation in self.allocations.as_mut_slice() {
            // SAFETY: these buffers were allocated by this writer and have not
            // been freed; each receiving pointer is a live caller argument.
            unsafe {
                crate::malloc_abi::free(allocation.buffer.cast());
                *allocation.destination = std::ptr::null_mut();
            }
        }
        // SAFETY: the failed assignment-allocation argument is a char ** or
        // wchar_t **; both store an object pointer of the supported ABI size.
        unsafe { *destination.cast::<*mut u8>() = std::ptr::null_mut() };
    }

    unsafe fn begin_stream_text(&mut self, spec: &ScanSpec) -> Result<(), WideScanWriteError> {
        // SAFETY: the core begins each reached, nonsuppressed field once.
        let destination = unsafe { self.destination(spec) };
        let wide = spec.length == LengthMod::L;
        let terminator_bytes = if !spec.writes_string_buffer() {
            0
        } else if wide {
            size_of::<libc::wchar_t>()
        } else {
            1
        };
        if spec.alloc {
            if !runtime_policy::strict_passthrough_active()
                && runtime_policy::mode().heals_enabled()
                && (destination.is_null()
                    || known_remaining_for_write(destination as usize, size_of::<*mut u8>())
                        .is_some_and(|rem| rem < size_of::<*mut u8>()))
            {
                let (family, symbol) = if wide {
                    ("wide_string", "wscanf")
                } else {
                    ("stdio", "scanf")
                };
                global_healing_policy().record(
                    family,
                    symbol,
                    &HealingAction::ReturnSafeDefault,
                    RepairLogContext::new(
                        0,
                        (!destination.is_null()).then_some(destination as usize),
                    ),
                );
                return Err(WideScanWriteError {
                    input_failure: true,
                });
            }
            // SAFETY: a reached %m clears its receiving pointer even when it
            // cannot match; a later unreached field is never touched.
            unsafe { *destination.cast::<*mut u8>() = std::ptr::null_mut() };
        }
        let hardened_limit = if !spec.alloc
            && !runtime_policy::strict_passthrough_active()
            && runtime_policy::mode().heals_enabled()
        {
            if destination.is_null() {
                Some(0)
            } else {
                known_remaining_for_write(destination as usize, usize::MAX)
            }
        } else {
            None
        };
        let mut text = WideScanPendingText {
            destination,
            output: if spec.alloc {
                std::ptr::null_mut()
            } else {
                destination.cast()
            },
            written: 0,
            capacity: 0,
            alloc: spec.alloc,
            wide,
            terminator_bytes,
            hardened_limit,
            hardened_clamped: false,
        };
        if spec.legacy_alloc || (spec.alloc && spec.writes_char_buffer()) {
            // Keep initial allocation failure before the first source read,
            // while bounding the reservation independently of a huge width.
            // Later appends grow storage from characters actually supplied.
            let units = if spec.legacy_alloc {
                100
            } else {
                spec.width
                    .unwrap_or(1)
                    .clamp(1, if wide { 1024 } else { 100 })
            };
            let unit_bytes = if wide { size_of::<libc::wchar_t>() } else { 1 };
            let capacity = units * unit_bytes;
            // SAFETY: at most 1024 wchar_t elements are reserved, and malloc
            // supplies their required alignment. Storage is not yet published.
            text.output = unsafe { crate::malloc_abi::malloc(capacity).cast() };
            if text.output.is_null() {
                if spec.legacy_alloc {
                    // GNU leaves earlier assignments in caller ownership.
                    self.error = Some(libc::ENOMEM);
                    return Err(WideScanWriteError {
                        input_failure: false,
                    });
                }
                // SAFETY: this field owns no allocation; its receiving pointer
                // and all completed earlier allocation arguments remain live.
                return Err(unsafe { self.stream_allocation_failed(destination) });
            }
            text.capacity = capacity;
        }
        self.pending_text = Some(text);
        Ok(())
    }

    unsafe fn stream_allocation_failed(&mut self, destination: *mut c_void) -> WideScanWriteError {
        // Release the current unpublished allocation before earlier completed
        // %m fields. ENOMEM is fatal even after successful assignments.
        self.pending_text = None;
        // SAFETY: completed allocations and all receiving pointers are live.
        unsafe { self.release_failed_allocations(destination) };
        WideScanWriteError {
            input_failure: true,
        }
    }

    /// Every previous append reserved space for the terminator. A legacy
    /// field can therefore transfer its completed prefix without allocating.
    unsafe fn finish_legacy_prefix(&mut self) -> WideScanWriteError {
        // SAFETY: a legacy field starts with an owned buffer. Finishing it
        // writes its reserved terminator and transfers the buffer to the caller.
        if let Some(mut text) = self.pending_text.take() {
            unsafe {
                std::ptr::write_bytes(text.output.add(text.written), 0, text.terminator_bytes);
                *text.destination.cast::<*mut u8>() =
                    std::mem::replace(&mut text.output, std::ptr::null_mut());
            }
            self.legacy_prefix_assigned = true;
        }
        self.error = Some(libc::ENOMEM);
        WideScanWriteError {
            input_failure: false,
        }
    }

    unsafe fn write_stream_character(
        &mut self,
        spec: &ScanSpec,
        wc: u32,
    ) -> Result<(), WideScanWriteError> {
        let Some(text) = self.pending_text.as_mut() else {
            return Ok(());
        };
        let mut encoded = [0u8; 6];
        let width = if text.wide {
            size_of::<libc::wchar_t>()
        } else if self.narrow_input {
            encoded[0] = wc as u8;
            1
        } else if let Some(width) = self.codec.encode(wc, &mut encoded) {
            width
        } else {
            // The scalar was consumed, but no later input may be requested.
            // Fixed destinations keep their prefix; an unfinished %m is freed.
            self.pending_text = None;
            self.error = Some(libc::EILSEQ);
            return Err(WideScanWriteError {
                input_failure: spec.writes_char_buffer(),
            });
        };
        let needed = text
            .written
            .checked_add(width)
            .and_then(|bytes| bytes.checked_add(text.terminator_bytes));
        let Some(needed) = needed else {
            if spec.legacy_alloc {
                return Err(unsafe { self.finish_legacy_prefix() });
            }
            if text.alloc {
                let destination = text.destination;
                // SAFETY: the active field owns its receiving pointer.
                return Err(unsafe { self.stream_allocation_failed(destination) });
            }
            self.pending_text = None;
            self.error = Some(libc::EOVERFLOW);
            return Err(WideScanWriteError {
                input_failure: true,
            });
        };
        if !text.alloc
            && let Some(limit) = text.hardened_limit
            && (text.hardened_clamped || needed > limit)
        {
            if !text.hardened_clamped {
                text.hardened_clamped = true;
                let (family, symbol) = if text.wide {
                    ("wide_string", "wscanf")
                } else {
                    ("stdio", "scanf")
                };
                let action = if text.terminator_bytes != 0 {
                    HealingAction::TruncateWithNull {
                        requested: needed,
                        truncated: text.written,
                    }
                } else {
                    HealingAction::ClampSize {
                        requested: needed,
                        clamped: text.written,
                    }
                };
                global_healing_policy().record(
                    family,
                    symbol,
                    &action,
                    RepairLogContext::new(
                        0,
                        (!text.destination.is_null()).then_some(text.destination as usize),
                    ),
                );
            }
            return Ok(());
        }
        if text.alloc && needed > text.capacity {
            let mut capacity = needed.max(text.capacity.saturating_mul(2)).max(64);
            // SAFETY: output is NULL or an allocation owned by this field.
            // Failed realloc leaves the old allocation available for cleanup.
            let mut output =
                unsafe { crate::malloc_abi::realloc(text.output.cast(), capacity).cast::<u8>() };
            if output.is_null() && capacity > needed {
                // A failed geometric reservation does not mean the next unit
                // and its terminator cannot fit. GNU retries that exact size.
                capacity = needed;
                output = unsafe { crate::malloc_abi::realloc(text.output.cast(), capacity).cast() };
            }
            if output.is_null() {
                if spec.legacy_alloc {
                    return Err(unsafe { self.finish_legacy_prefix() });
                }
                let destination = text.destination;
                // SAFETY: every allocation still belongs to its tracked owner.
                return Err(unsafe { self.stream_allocation_failed(destination) });
            }
            text.output = output;
            text.capacity = capacity;
        }
        // SAFETY: fixed destinations have the capacity required by the format;
        // %m fields reserved this full character and their one terminator.
        unsafe {
            if text.wide {
                text.output
                    .add(text.written)
                    .cast::<libc::wchar_t>()
                    .write(wc as libc::wchar_t);
            } else {
                std::ptr::copy_nonoverlapping(
                    encoded.as_ptr(),
                    text.output.add(text.written),
                    width,
                );
            }
        }
        text.written += width;
        Ok(())
    }

    unsafe fn finish_stream_text(&mut self) -> Result<(), WideScanWriteError> {
        let Some(mut text) = self.pending_text.take() else {
            return Ok(());
        };
        if text.alloc && text.output.is_null() {
            let size = text.terminator_bytes.max(1);
            // SAFETY: malloc supplies alignment for either destination type.
            text.output = unsafe { crate::malloc_abi::malloc(size).cast() };
            if text.output.is_null() {
                // SAFETY: this field owns no buffer; completed %m fields and
                // this receiving pointer remain live.
                return Err(unsafe { self.stream_allocation_failed(text.destination) });
            }
        }
        if text.terminator_bytes != 0 {
            let fits_terminator = text.alloc
                || text.hardened_limit.is_none_or(|limit| {
                    text.written
                        .checked_add(text.terminator_bytes)
                        .is_some_and(|end| end <= limit)
                });
            if fits_terminator {
                // SAFETY: every append reserved this single string terminator.
                unsafe {
                    std::ptr::write_bytes(text.output.add(text.written), 0, text.terminator_bytes);
                }
            } else if !text.hardened_clamped {
                let (family, symbol) = if text.wide {
                    ("wide_string", "wscanf")
                } else {
                    ("stdio", "scanf")
                };
                global_healing_policy().record(
                    family,
                    symbol,
                    &HealingAction::ClampSize {
                        requested: text.terminator_bytes,
                        clamped: 0,
                    },
                    RepairLogContext::new(
                        0,
                        (!text.destination.is_null()).then_some(text.destination as usize),
                    ),
                );
            }
        }
        if text.alloc {
            let output = std::mem::replace(&mut text.output, std::ptr::null_mut());
            // SAFETY: publish a complete allocation only after conversion and
            // termination; it now belongs to the caller.
            unsafe { *text.destination.cast::<*mut u8>() = output };
            self.allocations.push(WideScanAllocation {
                destination: text.destination.cast(),
                buffer: output,
            });
        }
        Ok(())
    }

    pub(crate) unsafe fn write_stream_event(
        &mut self,
        spec: &ScanSpec,
        event: WideScanEvent,
        _context: WideScanContext,
    ) -> Result<(), WideScanWriteError> {
        match event {
            WideScanEvent::BeginText => {
                // SAFETY: the caller supplied the reached field's argument.
                unsafe { self.begin_stream_text(spec) }
            }
            WideScanEvent::Character(wc) => {
                // SAFETY: BeginText established a live destination.
                unsafe { self.write_stream_character(spec, wc) }
            }
            WideScanEvent::EndText => {
                // SAFETY: the active field has matched its input.
                unsafe { self.finish_stream_text() }
            }
            WideScanEvent::AbortText => {
                self.pending_text = None;
                Ok(())
            }
            WideScanEvent::Value(value) => {
                // SAFETY: numeric and %n events each consume one destination
                // and use the existing type-specific native store.
                let destination = unsafe { self.destination(spec) };
                unsafe { super::stdio_abi::vscanf_write_one(&value, spec, destination) };
                Ok(())
            }
        }
    }
}

// ===========================================================================
// Native wide I/O helpers
// ===========================================================================

#[inline]
fn wide_compiler_tls_cache_available() -> bool {
    !frankenlibc_membrane::tls_cache::native_threads_may_share_compiler_tls()
}

thread_local! {
    static WPRINTF_FORMAT_BUF: std::cell::RefCell<Vec<u8>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

struct PooledWideFormat {
    buf: Vec<u8>,
}

impl PooledWideFormat {
    #[inline]
    fn as_bytes(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for PooledWideFormat {
    fn drop(&mut self) {
        // A formatting callback may have admitted the first native thread
        // after this buffer was taken. Never return it into inherited TLS.
        if !wide_compiler_tls_cache_available() {
            return;
        }
        let mut buf = std::mem::take(&mut self.buf);
        buf.clear();
        let _ = WPRINTF_FORMAT_BUF.try_with(|slot| {
            if let Ok(mut slot) = slot.try_borrow_mut()
                && slot.capacity() < buf.capacity()
            {
                *slot = buf;
            }
        });
    }
}

/// Read a NUL-terminated wide string into UTF-8 bytes.
/// Format specifiers are all ASCII, so this is safe for format string conversion.
unsafe fn wide_to_narrow_into(wcs: *const libc::wchar_t, buf: &mut Vec<u8>) {
    buf.clear();
    if wcs.is_null() {
        return;
    }
    let mut p = wcs;
    loop {
        let wc = unsafe { *p } as u32;
        if wc == 0 {
            break;
        }
        // Encode the wide char as UTF-8 bytes.
        if wc < 0x80 {
            buf.push(wc as u8);
        } else if wc < 0x800 {
            buf.push(0xC0 | (wc >> 6) as u8);
            buf.push(0x80 | (wc & 0x3F) as u8);
        } else if wc < 0x10000 {
            buf.push(0xE0 | (wc >> 12) as u8);
            buf.push(0x80 | ((wc >> 6) & 0x3F) as u8);
            buf.push(0x80 | (wc & 0x3F) as u8);
        } else if wc < 0x110000 {
            buf.push(0xF0 | (wc >> 18) as u8);
            buf.push(0x80 | ((wc >> 12) & 0x3F) as u8);
            buf.push(0x80 | ((wc >> 6) & 0x3F) as u8);
            buf.push(0x80 | (wc & 0x3F) as u8);
        } else {
            // Invalid Unicode — substitute U+FFFD.
            buf.extend_from_slice(&[0xEF, 0xBF, 0xBD]);
        }
        p = unsafe { p.add(1) };
    }
}

/// Read a NUL-terminated wide string into a Vec of bytes (UTF-8 encoding).
unsafe fn wide_to_narrow(wcs: *const libc::wchar_t) -> Vec<u8> {
    let mut buf = Vec::new();
    unsafe { wide_to_narrow_into(wcs, &mut buf) };
    buf
}

unsafe fn wide_to_narrow_pooled(wcs: *const libc::wchar_t) -> PooledWideFormat {
    let mut buf = if wide_compiler_tls_cache_available() {
        WPRINTF_FORMAT_BUF
            .try_with(|slot| {
                slot.try_borrow_mut()
                    .ok()
                    .map(|mut guard| std::mem::take(&mut *guard))
            })
            .ok()
            .flatten()
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    unsafe { wide_to_narrow_into(wcs, &mut buf) };
    PooledWideFormat { buf }
}

/// Hold the creator's real format-pool borrow across native-thread admission.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn with_wchar_format_pool_borrow_for_tests<R>(f: impl FnOnce() -> R) -> R {
    assert!(wide_compiler_tls_cache_available());
    WPRINTF_FORMAT_BUF.with(|slot| {
        let _borrow = slot.borrow_mut();
        f()
    })
}

// The inline `#[cfg(test)] mod wide_format_pool_tests` that stood here never
// compiled: lib.rs declares this module `#[cfg(not(test))]`, so its two tests
// built in neither configuration (bd-xh08pf). They drove `wide_to_narrow`,
// `wide_to_narrow_pooled` and `WPRINTF_FORMAT_BUF` directly, all private.
//
// Reconstructed in tests/wchar_abi_test.rs through `swprintf`, the caller that
// drives this conversion — the wide FORMAT string is what gets converted, so a
// format carrying an invalid codepoint and a shorter format issued right after a
// longer one reach the same code:
//   swprintf_wide_format_replaces_invalid_codepoint
//   swprintf_reused_format_buffer_does_not_leak_between_calls
// The capacity assertion is dropped: retention has no caller-visible consequence
// beyond the next call rendering correctly, which the second test covers.
// Mutation-checked: emitting '?' instead of U+FFFD here fails the first test.

/// Read only the narrow `%s` characters consumed by a wide printf.
/// Precision counts wide characters, so an invalid suffix after that limit
/// must remain unexamined. This is the locale conversion boundary; subsequent
/// wide rendering carries internal UTF-8, including wide-origin text that the
/// caller's multibyte locale need not represent.
///
/// # Safety
/// Input is readable through NUL or the complete characters required by the
/// precision. No byte after a satisfied precision needs to be accessible.
pub(crate) unsafe fn printf_multibyte_prefix(
    bytes: *const u8,
    limit: Option<usize>,
) -> Option<(usize, usize)> {
    let Some(limit) = limit else {
        // Keep the existing page-safe string scan for unbounded input.
        // SAFETY: absent a precision, the caller supplies a terminated string.
        let bytes = unsafe { super::stdio_abi::c_str_bytes(bytes.cast()) };
        let mut consumed = 0;
        let mut count = 0;
        while consumed < bytes.len() {
            let (_, advance) = codec::mbtowc(&bytes[consumed..])?;
            consumed += advance;
            count += 1;
        }
        return Some((consumed, count));
    };
    let available = if super::runtime_policy::strict_passthrough_active() {
        None
    } else {
        known_remaining(bytes as usize)
    };
    let mut consumed = 0;
    let mut count = 0;
    while count < limit && available.is_none_or(|n| consumed < n) {
        // SAFETY: precision is not yet satisfied; the caller promises the next
        // character or terminator is readable, subject to a known heap bound.
        let first = unsafe { *bytes.add(consumed) };
        if first == 0 {
            break;
        }
        let mut sequence = [0; 6];
        sequence[0] = first;
        let mut len = 1;
        loop {
            use frankenlibc_core::string::wchar::Utf8Step;
            match codec::utf8_decode_step(&sequence[..len]) {
                Utf8Step::Char { len: advance, .. } => {
                    consumed += advance;
                    count += 1;
                    break;
                }
                Utf8Step::Invalid => return None,
                Utf8Step::Incomplete => {
                    let offset = consumed.checked_add(len)?;
                    if len == sequence.len() || available.is_some_and(|n| offset >= n) {
                        return None;
                    }
                    // SAFETY: only a still-incomplete, required character asks
                    // for another byte, never a completed precision or NUL.
                    let next = unsafe { *bytes.add(offset) };
                    if next == 0 {
                        return None;
                    }
                    sequence[len] = next;
                    len += 1;
                }
            }
        }
    }
    Some((consumed, count))
}

/// Carry a validated narrow printf prefix into the renderer's UTF-8 transport.
/// The prefix scanner already checked UTF-8/ASCII; other named codecs
/// still need transcoding even when the FILE itself is bound to UTF-8.
pub(crate) fn printf_multibyte_utf8(bytes: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
    let codec = crate::locale_abi::active_multibyte_codec();
    if matches!(
        codec,
        crate::locale_abi::MultibyteCodec::Ascii | crate::locale_abi::MultibyteCodec::Utf8
    ) {
        return Some(std::borrow::Cow::Borrowed(bytes));
    }
    let mut utf8 = Vec::with_capacity(bytes.len());
    let mut consumed = 0;
    while consumed < bytes.len() {
        let wchar_core::Utf8Step::Char { wc, len } = codec.decode(&bytes[consumed..]) else {
            return None;
        };
        let character = char::from_u32(wc)?;
        let mut encoded = [0; 4];
        utf8.extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
        consumed += len;
    }
    Some(std::borrow::Cow::Owned(utf8))
}

/// Decode the wide renderer's internal transport into a bounded wchar buffer.
/// Narrow arguments have already passed the locale codec at their conversion;
/// wide literals and wide arguments must not be converted through it again.
fn narrow_to_wide_buf(narrow: &[u8], dst: *mut libc::wchar_t, n: usize) -> Option<usize> {
    if dst.is_null() || n == 0 {
        // Just count the wide chars that would be produced.
        return narrow_to_wide_count(narrow);
    }
    let max_chars = n.saturating_sub(1); // Reserve space for NUL.
    let mut written = 0usize;
    let mut i = 0usize;
    while i < narrow.len() && written < max_chars {
        // `None` here is a genuine EILSEQ, not "ran out of room": the room
        // check is the loop condition above.
        let (cp, advance) = wchar_core::mbtowc(&narrow[i..])?;
        // SAFETY: `written < max_chars <= n - 1`, so this and the terminator
        // below are both inside the caller's buffer.
        unsafe { *dst.add(written) = cp as libc::wchar_t };
        written += 1;
        i += advance;
    }
    // Anything left over must still CONVERT even though it will not be stored,
    // because glibc reports EILSEQ for a bad byte past the truncation point
    // rather than silently succeeding on a short buffer.
    while i < narrow.len() {
        let (_, advance) = wchar_core::mbtowc(&narrow[i..])?;
        i += advance;
    }
    // SAFETY: `written <= n - 1`.
    unsafe { *dst.add(written) = 0 };
    Some(written)
}

/// Count wide characters in internal transport, independently of LC_CTYPE.
pub(crate) fn narrow_to_wide_count(narrow: &[u8]) -> Option<usize> {
    let mut count = 0usize;
    let mut i = 0usize;
    while i < narrow.len() {
        let (_, advance) = wchar_core::mbtowc(&narrow[i..])?;
        count += 1;
        i += advance;
    }
    Some(count)
}

/// Shared tail for the `swprintf` family: widen `rendered` into `s`, honouring
/// the buffer bound, and report glibc's return value.
///
/// Returns `-1` with `EILSEQ` when internal transport cannot decode the rendered
/// bytes, and `-1` with `E2BIG` when the output simply did not fit — two
/// different failures that share a return value, which is why they are
/// distinguished here rather than at each call site.
fn finish_swprintf(rendered: &[u8], s: *mut libc::wchar_t, n: usize) -> c_int {
    let Some(wide_count) = narrow_to_wide_count(rendered) else {
        unsafe { set_abi_errno(libc::EILSEQ) };
        return -1;
    };
    if wide_count >= n {
        // glibc still writes the TRUNCATED prefix plus a NUL rather than
        // emptying the buffer.
        if narrow_to_wide_buf(rendered, s, n).is_none() {
            // SAFETY: errno is this thread's writable error slot.
            unsafe { set_abi_errno(libc::EILSEQ) };
        } else if n != 0 {
            // SAFETY: GNU reports truncation through this thread's errno;
            // n==0 retains the entrypoint's no-write/no-errno contract.
            unsafe { set_abi_errno(libc::E2BIG) };
        }
        return -1;
    }
    if narrow_to_wide_buf(rendered, s, n).is_none() {
        unsafe { set_abi_errno(libc::EILSEQ) };
        return -1;
    }
    wide_count as c_int
}

/// Finish a wide-only rendering without passing its internal UTF-8 transport
/// through the caller's multibyte locale.  The format literals and `%lc`/`%ls`
/// arguments already began as wide characters; applying `LC_CTYPE` to them on
/// the way back would create a conversion glibc never performs.
fn finish_swprintf_wide_origin(rendered: &[u8], s: *mut libc::wchar_t, n: usize) -> Option<c_int> {
    let rendered = std::str::from_utf8(rendered).ok()?;
    let wide_count = rendered.chars().count();
    if !s.is_null() && n != 0 {
        let copy_len = wide_count.min(n.saturating_sub(1));
        for (index, ch) in rendered.chars().take(copy_len).enumerate() {
            // SAFETY: `index < copy_len < n`, so each output character and the
            // terminator below are inside the caller-provided destination.
            unsafe { *s.add(index) = ch as u32 as libc::wchar_t };
        }
        // SAFETY: `copy_len < n` whenever `n != 0`.
        unsafe { *s.add(copy_len) = 0 };
    }
    Some(if wide_count >= n {
        -1
    } else {
        wide_count as c_int
    })
}

/// True when the wide printf renderer's byte buffer contains only its own
/// UTF-8 transport: wide literals, ASCII integer output, and wide `%lc`/`%ls`
/// output.  A narrow `%s` remains deliberately excluded because those bytes
/// are caller multibyte data and must still be checked by `LC_CTYPE`.
unsafe fn wide_format_has_only_wide_origin(format: *const libc::wchar_t) -> bool {
    let mut cursor = format;
    loop {
        let wc = unsafe { *cursor } as u32;
        if wc == 0 {
            return true;
        }
        if wc > 0x10ffff {
            return false;
        }
        if wc != b'%' as u32 {
            cursor = unsafe { cursor.add(1) };
            continue;
        }

        cursor = unsafe { cursor.add(1) };
        if unsafe { *cursor } as u32 == b'%' as u32 {
            cursor = unsafe { cursor.add(1) };
            continue;
        }
        while {
            let flag = unsafe { *cursor } as u32;
            flag == b'-' as u32
                || flag == b'+' as u32
                || flag == b' ' as u32
                || flag == b'#' as u32
                || flag == b'0' as u32
        } {
            cursor = unsafe { cursor.add(1) };
        }
        while {
            let digit = unsafe { *cursor } as u32;
            digit >= b'0' as u32 && digit <= b'9' as u32
        } {
            cursor = unsafe { cursor.add(1) };
        }
        if unsafe { *cursor } as u32 == b'.' as u32 {
            cursor = unsafe { cursor.add(1) };
            while {
                let digit = unsafe { *cursor } as u32;
                digit >= b'0' as u32 && digit <= b'9' as u32
            } {
                cursor = unsafe { cursor.add(1) };
            }
        }

        let length = unsafe { *cursor } as u32;
        if length == b'h' as u32
            || length == b'l' as u32
            || length == b'j' as u32
            || length == b'z' as u32
            || length == b't' as u32
            || length == b'L' as u32
        {
            cursor = unsafe { cursor.add(1) };
            if (length == b'h' as u32 || length == b'l' as u32)
                && unsafe { *cursor } as u32 == length
            {
                cursor = unsafe { cursor.add(1) };
            }
        }

        let conversion = unsafe { *cursor } as u32;
        let ascii_integer = conversion == b'd' as u32
            || conversion == b'i' as u32
            || conversion == b'u' as u32
            || conversion == b'o' as u32
            || conversion == b'x' as u32
            || conversion == b'X' as u32;
        let wide_conversion = (length == b'l' as u32
            && (conversion == b'c' as u32 || conversion == b's' as u32))
            || conversion == b'C' as u32
            || conversion == b'S' as u32;
        let allowed = ascii_integer || wide_conversion;
        if !allowed {
            return false;
        }
        cursor = unsafe { cursor.add(1) };
    }
}

#[inline]
unsafe fn is_exact_wide_percent_ls(format: *const libc::wchar_t) -> bool {
    unsafe {
        *format == b'%' as libc::wchar_t
            && *format.add(1) == b'l' as libc::wchar_t
            && *format.add(2) == b's' as libc::wchar_t
            && *format.add(3) == 0
    }
}

#[inline]
unsafe fn is_exact_wide_percent_d(format: *const libc::wchar_t) -> bool {
    // SAFETY: `swprintf` format pointers are required to reference a
    // NUL-terminated wide string. Short-circuiting avoids reading past the
    // terminator unless the prefix is exactly "%d".
    unsafe {
        *format == b'%' as libc::wchar_t
            && *format.add(1) == b'd' as libc::wchar_t
            && *format.add(2) == 0
    }
}

unsafe fn swprintf_direct_i32(dst: *mut libc::wchar_t, n: usize, value: c_int) -> c_int {
    let mut out = [0 as libc::wchar_t; 11];
    let mut len = 0usize;
    let signed = value as i64;
    let mut mag = if signed < 0 {
        out[0] = b'-' as libc::wchar_t;
        len = 1;
        signed.unsigned_abs()
    } else {
        signed as u64
    };

    let mut digits = [0u8; 10];
    let mut idx = digits.len();
    loop {
        idx -= 1;
        digits[idx] = b'0' + (mag % 10) as u8;
        mag /= 10;
        if mag == 0 {
            break;
        }
    }
    for &digit in &digits[idx..] {
        out[len] = digit as libc::wchar_t;
        len += 1;
    }

    if !dst.is_null() && n != 0 {
        let copy_len = len.min(n.saturating_sub(1));
        if copy_len != 0 {
            // SAFETY: `out[..copy_len]` was initialized above and `copy_len`
            // is bounded by the caller-provided destination capacity minus
            // the trailing NUL slot.
            unsafe { std::ptr::copy_nonoverlapping(out.as_ptr(), dst, copy_len) };
        }
        // SAFETY: `copy_len < n` when `n != 0`, so the terminator lands
        // within the destination object promised by the C ABI caller.
        unsafe { *dst.add(copy_len) = 0 };
    }

    if len >= n { -1 } else { len as c_int }
}

unsafe fn swprintf_direct_wide_string(
    dst: *mut libc::wchar_t,
    n: usize,
    src: *const libc::wchar_t,
) -> c_int {
    const NULL_WIDE: [libc::wchar_t; 6] = [
        b'(' as libc::wchar_t,
        b'n' as libc::wchar_t,
        b'u' as libc::wchar_t,
        b'l' as libc::wchar_t,
        b'l' as libc::wchar_t,
        b')' as libc::wchar_t,
    ];

    let (input, produced_len): (*const libc::wchar_t, usize) = if src.is_null() {
        (NULL_WIDE.as_ptr(), NULL_WIDE.len())
    } else {
        (src, unsafe { bounded_wide_len(src.cast::<u32>()) })
    };

    if !dst.is_null() && n != 0 {
        let copy_len = produced_len.min(n.saturating_sub(1));
        if copy_len != 0 {
            unsafe { std::ptr::copy_nonoverlapping(input, dst, copy_len) };
        }
        unsafe { *dst.add(copy_len) = 0 };
    }

    if produced_len >= n {
        -1
    } else {
        produced_len as c_int
    }
}

// Use the alias below at the two call sites so they read identically.
// `decode_utf8_lossy` is deliberately NO LONGER imported here. The widen path
// was its last caller, and it now goes through `codec`, which honours LC_CTYPE
// and can FAIL. Re-importing it would make it easy to reintroduce the
// substitute-U+FFFD-for-EILSEQ behaviour that this file measured as a
// divergence from glibc in both the C and C.UTF-8 locales.

// Host FILE objects own their conversion state as well as their buffers.
// Calling a byte operation on one after fwide(..., 1) loses that state and is
// not a valid implementation of wide I/O. Resolve the matching wide operation
// only for a foreign handle, before taking any native FILE lock.
#[cfg(not(feature = "standalone"))]
pub(crate) unsafe fn try_host_wide_io<R>(
    stream: *mut c_void,
    slot: &OnceLock<usize>,
    symbol: &'static str,
    failure: R,
    call: impl FnOnce(usize) -> R,
) -> Option<R> {
    if stream.is_null() {
        return None;
    }
    // SAFETY: the ABI accessor returns this thread's writable errno cell.
    let entry_errno = unsafe { *crate::errno_abi::__errno_location() };
    let id = super::stdio_abi::stream_id_from_handle(stream);
    if !super::stdio_abi::may_delegate_to_host(stream, id) {
        // Ownership checks must not change a native operation's entry errno.
        unsafe { set_abi_errno(entry_errno) };
        return None;
    }
    let Some(address) = crate::host_resolve::resolve_host_symbol_cached(slot, symbol) else {
        // A foreign wide stream must never fall through to native byte I/O.
        unsafe { set_abi_errno(libc::ENOSYS) };
        return Some(failure);
    };
    let Some(errno_location) = crate::host_resolve::host_errno_location_raw() else {
        unsafe { set_abi_errno(libc::ENOSYS) };
        return Some(failure);
    };
    // SAFETY: this is the resolved host accessor for the calling thread.
    let host_errno = unsafe { errno_location() };
    if host_errno.is_null() {
        unsafe { set_abi_errno(libc::ENOSYS) };
        return Some(failure);
    }
    // Resolution may allocate or inspect mappings. Start the host operation
    // with the caller's errno, including when native threads own another cell.
    unsafe { *host_errno = entry_errno };
    let result = call(address);
    // Capture errno before bookkeeping can allocate, and preserve clean EOF's
    // unchanged errno as well as genuine read/write/conversion failures.
    let error = unsafe { *host_errno };
    super::stdio_abi::mark_host_io_started(stream);
    unsafe { set_abi_errno(error) };
    Some(result)
}

#[cfg(not(feature = "standalone"))]
unsafe fn try_host_fgetwc(stream: *mut c_void, unlocked: bool) -> Option<u32> {
    static LOCKED: OnceLock<usize> = OnceLock::new();
    static UNLOCKED: OnceLock<usize> = OnceLock::new();
    let (slot, symbol) = if unlocked {
        (&UNLOCKED, "fgetwc_unlocked")
    } else {
        (&LOCKED, "fgetwc")
    };
    let call = |address| {
        // SAFETY: the exact host symbol has this ABI; the caller keeps its
        // foreign FILE alive. The unlocked form must not acquire a FILE lock.
        let host: unsafe extern "C-unwind" fn(*mut c_void) -> u32 =
            unsafe { std::mem::transmute(address) };
        unsafe { host(stream) }
    };
    // SAFETY: ownership and symbol checks precede the matching host operation.
    unsafe { try_host_wide_io(stream, slot, symbol, WEOF_VALUE, call) }
}

#[cfg(not(feature = "standalone"))]
unsafe fn try_host_fputwc(wc: u32, stream: *mut c_void, unlocked: bool) -> Option<u32> {
    static LOCKED: OnceLock<usize> = OnceLock::new();
    static UNLOCKED: OnceLock<usize> = OnceLock::new();
    let (slot, symbol) = if unlocked {
        (&UNLOCKED, "fputwc_unlocked")
    } else {
        (&LOCKED, "fputwc")
    };
    let call = |address| {
        // SAFETY: this is the GNU wchar_t/FILE ABI for the selected operation,
        // with a live foreign FILE and its own retained output codec.
        let host: unsafe extern "C-unwind" fn(libc::wchar_t, *mut c_void) -> u32 =
            unsafe { std::mem::transmute(address) };
        unsafe { host(wc as libc::wchar_t, stream) }
    };
    // SAFETY: ownership and symbol checks precede the matching host operation.
    unsafe { try_host_wide_io(stream, slot, symbol, WEOF_VALUE, call) }
}

#[cfg(not(feature = "standalone"))]
unsafe fn try_host_ungetwc(wc: u32, stream: *mut c_void) -> Option<u32> {
    if wc == WEOF_VALUE {
        return None;
    }
    static HOST: OnceLock<usize> = OnceLock::new();
    let call = |address| {
        // SAFETY: the resolved pushback operation owns this live foreign FILE.
        let host: unsafe extern "C" fn(u32, *mut c_void) -> u32 =
            unsafe { std::mem::transmute(address) };
        unsafe { host(wc, stream) }
    };
    // SAFETY: ownership and symbol checks precede the matching host operation.
    unsafe { try_host_wide_io(stream, &HOST, "ungetwc", WEOF_VALUE, call) }
}

#[cfg(not(feature = "standalone"))]
unsafe fn try_host_fgetws(
    ws: *mut libc::wchar_t,
    n: c_int,
    stream: *mut c_void,
    unlocked: bool,
) -> Option<*mut libc::wchar_t> {
    if ws.is_null() || n <= 0 {
        return None;
    }
    static LOCKED: OnceLock<usize> = OnceLock::new();
    static UNLOCKED: OnceLock<usize> = OnceLock::new();
    let (slot, symbol) = if unlocked {
        (&UNLOCKED, "fgetws_unlocked")
    } else {
        (&LOCKED, "fgetws")
    };
    let call = |address| {
        // SAFETY: the caller supplies n writable wchar_t elements and a live
        // FILE; the selected host line reader has this exact ABI.
        let host: unsafe extern "C-unwind" fn(
            *mut libc::wchar_t,
            c_int,
            *mut c_void,
        ) -> *mut libc::wchar_t = unsafe { std::mem::transmute(address) };
        unsafe { host(ws, n, stream) }
    };
    // SAFETY: ownership and symbol checks precede the matching host operation.
    unsafe { try_host_wide_io(stream, slot, symbol, std::ptr::null_mut(), call) }
}

#[cfg(not(feature = "standalone"))]
unsafe fn try_host_fputws(
    ws: *const libc::wchar_t,
    stream: *mut c_void,
    unlocked: bool,
) -> Option<c_int> {
    if ws.is_null() {
        return None;
    }
    static LOCKED: OnceLock<usize> = OnceLock::new();
    static UNLOCKED: OnceLock<usize> = OnceLock::new();
    let (slot, symbol) = if unlocked {
        (&UNLOCKED, "fputws_unlocked")
    } else {
        (&LOCKED, "fputws")
    };
    let call = |address| {
        // SAFETY: ws is a terminated wide string and the foreign FILE remains
        // live; conversion and buffering belong to this exact host operation.
        let host: unsafe extern "C-unwind" fn(*const libc::wchar_t, *mut c_void) -> c_int =
            unsafe { std::mem::transmute(address) };
        unsafe { host(ws, stream) }
    };
    // SAFETY: ownership and symbol checks precede the matching host operation.
    unsafe { try_host_wide_io(stream, slot, symbol, libc::EOF, call) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn fgetwc(stream: *mut std::ffi::c_void) -> u32 {
    unsafe { fgetwc_for_caller(stream, core::intrinsics::return_address() as usize) }
}

pub(crate) unsafe fn fgetwc_for_caller(stream: *mut std::ffi::c_void, caller: usize) -> u32 {
    #[cfg(not(feature = "standalone"))]
    if let Some(result) = unsafe { try_host_fgetwc(stream, false) } {
        return result;
    }
    let _lock = unsafe { super::stdio_abi::StdioLockGuard::acquire(stream) };
    unsafe { fgetwc_unlocked_for_caller(stream, caller) }
}

pub(crate) unsafe fn fgetwc_unlocked_for_caller(stream: *mut c_void, caller: usize) -> u32 {
    #[cfg(not(feature = "standalone"))]
    if let Some(result) = unsafe { try_host_fgetwc(stream, true) } {
        return result;
    }
    if stream.is_null() || !super::stdio_abi::orient_stream_wide(stream) {
        return WEOF_VALUE;
    }
    if let Some(value) = super::stdio_abi::read_wide_pushback(stream) {
        return value;
    }
    let (codec, at_eof) = super::stdio_abi::stream_wide_read_context(stream);
    if at_eof {
        return WEOF_VALUE;
    }

    super::stdio_abi::with_wide_io_active(|| {
        let mut bytes = [0u8; 6];
        let mut length = 0usize;
        loop {
            // SAFETY: delegated to stdio ABI layer with validated stream handle.
            let next = unsafe { super::stdio_abi::fgetc_unlocked_for_caller(stream, caller) };
            if next == libc::EOF {
                if length != 0
                    && !super::stdio_abi::restore_wide_read(stream, &bytes[..length], true, false)
                {
                    for &byte in bytes[..length].iter().rev() {
                        // SAFETY: restore consumed bytes to the same foreign stream.
                        unsafe { super::stdio_abi::ungetc_without_lock(byte as c_int, stream) };
                    }
                }
                return WEOF_VALUE;
            }
            bytes[length] = next as u8;
            length += 1;
            match codec.decode(&bytes[..length]) {
                wchar_core::Utf8Step::Char { wc, .. } => return wc,
                wchar_core::Utf8Step::Incomplete if length < bytes.len() => {}
                wchar_core::Utf8Step::Invalid | wchar_core::Utf8Step::Incomplete => {
                    if !super::stdio_abi::restore_wide_read(stream, &bytes[..length], false, true) {
                        for &byte in bytes[..length].iter().rev() {
                            // SAFETY: restore consumed bytes to the same foreign stream.
                            unsafe { super::stdio_abi::ungetc_without_lock(byte as c_int, stream) };
                        }
                    }
                    // SAFETY: thread-local errno update.
                    unsafe { set_abi_errno(libc::EILSEQ) };
                    return WEOF_VALUE;
                }
            }
        }
    })
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn fputwc(wc: u32, stream: *mut std::ffi::c_void) -> u32 {
    unsafe { fputwc_for_caller(wc, stream, core::intrinsics::return_address() as usize) }
}

pub(crate) unsafe fn fputwc_for_caller(
    wc: u32,
    stream: *mut std::ffi::c_void,
    caller: usize,
) -> u32 {
    #[cfg(not(feature = "standalone"))]
    if let Some(result) = unsafe { try_host_fputwc(wc, stream, false) } {
        return result;
    }
    let _lock = unsafe { super::stdio_abi::StdioLockGuard::acquire(stream) };
    unsafe { fputwc_unlocked_for_caller(wc, stream, caller) }
}

/// Encode one wide output character without allocating or splitting an
/// external character across staging buffers. The destination codec belongs
/// to the FILE; only its transliteration table follows the conversion-time
/// locale. Preflight a replacement before publishing any of its characters,
/// so an unavailable ASCII mapping can fall back to `?` atomically.
fn emit_stdio_wchar(
    stream: *mut c_void,
    codec: crate::locale_abi::MultibyteCodec,
    wc: u32,
    mut emit: impl FnMut(&[u8]) -> bool,
) -> bool {
    let mut encoded = [0u8; 6];
    if let Some(length) = codec.encode(wc, &mut encoded) {
        return emit(&encoded[..length]);
    }
    let mut replacement = match super::stdio_abi::unbuffered_wide_transliteration_locale(stream) {
        Some(utf8) => frankenlibc_core::iconv::transliteration(wc, utf8),
        None => b"?",
    };
    if replacement.is_empty() {
        return super::stdio_abi::admit_empty_wide_output(stream);
    }
    if !replacement
        .iter()
        .all(|&byte| codec.encode(u32::from(byte), &mut encoded).is_some())
    {
        replacement = b"?";
    }
    for &byte in replacement {
        let Some(length) = codec.encode(u32::from(byte), &mut encoded) else {
            // SAFETY: only this thread's errno cell is changed; no output has
            // been emitted when the preflight selected an unavailable fallback.
            unsafe { set_abi_errno(libc::EILSEQ) };
            return false;
        };
        if !emit(&encoded[..length]) {
            return false;
        }
    }
    true
}

pub(crate) unsafe fn fputwc_unlocked_for_caller(
    wc: u32,
    stream: *mut c_void,
    caller: usize,
) -> u32 {
    #[cfg(not(feature = "standalone"))]
    if let Some(result) = unsafe { try_host_fputwc(wc, stream, true) } {
        return result;
    }
    if stream.is_null() || !super::stdio_abi::orient_stream_wide(stream) {
        return WEOF_VALUE;
    }
    if reserve_wide_output(stream, 0).is_some() {
        let written = super::stdio_abi::with_wide_memstream_write_unlocked(stream, |destination| {
            if reserve_wide_output(stream, 1) == Some((0, true)) {
                // SAFETY: exhaustion is local to this bounded formatting stream.
                unsafe { set_abi_errno(libc::E2BIG) };
                return false;
            }
            super::stdio_abi::write_wide_memstream_chunk(destination, &[wc])
        });
        return if written { wc } else { WEOF_VALUE };
    }
    if let Some(written) = super::stdio_abi::with_wide_fd_write_unlocked(stream, |destination| {
        // SAFETY: the public entry owns the FILE lock (unless unlocked), and
        // the cell keeps all queued and converted output alive across writes.
        unsafe {
            super::stdio_abi::write_wide_fd_chunk(destination, &[wc], caller)
                && super::stdio_abi::finish_wide_fd_write(
                    destination,
                    wc == u32::from(b'\n'),
                    caller,
                )
        }
    }) {
        return if written { wc } else { WEOF_VALUE };
    }
    // Foreign and memory fallback retains the codec selected at orientation.
    let codec = super::stdio_abi::stream_wide_codec(stream);

    super::stdio_abi::with_wide_io_active(|| {
        let written = emit_stdio_wchar(stream, codec, wc, |encoded| {
            for &byte in encoded {
                // SAFETY: delegated to stdio with the live wide stream and
                // original public caller for cancellation admission.
                if unsafe {
                    super::stdio_abi::fputc_unlocked_for_caller(byte as c_int, stream, caller)
                } == libc::EOF
                {
                    return false;
                }
            }
            true
        });
        if written { wc } else { WEOF_VALUE }
    })
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ungetwc(wc: u32, stream: *mut std::ffi::c_void) -> u32 {
    #[cfg(not(feature = "standalone"))]
    if let Some(result) = unsafe { try_host_ungetwc(wc, stream) } {
        return result;
    }
    let _lock = unsafe { super::stdio_abi::StdioLockGuard::acquire(stream) };
    unsafe { ungetwc_without_lock(wc, stream) }
}

pub(crate) unsafe fn ungetwc_without_lock(wc: u32, stream: *mut c_void) -> u32 {
    #[cfg(not(feature = "standalone"))]
    if let Some(result) = unsafe { try_host_ungetwc(wc, stream) } {
        return result;
    }
    if stream.is_null() || wc == WEOF_VALUE || !super::stdio_abi::orient_stream_ungetwc(stream) {
        return WEOF_VALUE;
    }
    match super::stdio_abi::push_wide_character(stream, wc) {
        Ok(()) => wc,
        Err(error) => {
            // SAFETY: update only the current thread's errno after a failed
            // push. Successful pushback neither converts wc nor changes errno.
            unsafe { set_abi_errno(error) };
            WEOF_VALUE
        }
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn fgetws(
    ws: *mut libc::wchar_t,
    n: c_int,
    stream: *mut std::ffi::c_void,
) -> *mut libc::wchar_t {
    unsafe { fgetws_for_caller(ws, n, stream, core::intrinsics::return_address() as usize) }
}

#[inline]
fn clamp_fgetws_count(ws: *mut libc::wchar_t, n: c_int) -> Option<c_int> {
    if ws.is_null() || n <= 0 {
        return None;
    }
    let requested = n as usize;
    let clamped = clamp_hardened_dst_wchars("fgetws", ws as usize, requested);
    if clamped == 0 {
        return None;
    }
    Some(clamped as c_int)
}

pub(crate) unsafe fn fgetws_for_caller(
    ws: *mut libc::wchar_t,
    n: c_int,
    stream: *mut std::ffi::c_void,
    caller: usize,
) -> *mut libc::wchar_t {
    let Some(n) = clamp_fgetws_count(ws, n) else {
        return std::ptr::null_mut();
    };
    #[cfg(not(feature = "standalone"))]
    if let Some(result) = unsafe { try_host_fgetws(ws, n, stream, false) } {
        return result;
    }
    let _lock = unsafe { super::stdio_abi::StdioLockGuard::acquire(stream) };
    unsafe { fgetws_unlocked_inner(ws, n, stream, caller) }
}

pub(crate) unsafe fn fgetws_unlocked_for_caller(
    ws: *mut libc::wchar_t,
    n: c_int,
    stream: *mut c_void,
    caller: usize,
) -> *mut libc::wchar_t {
    let Some(n) = clamp_fgetws_count(ws, n) else {
        return std::ptr::null_mut();
    };
    #[cfg(not(feature = "standalone"))]
    if let Some(result) = unsafe { try_host_fgetws(ws, n, stream, true) } {
        return result;
    }
    unsafe { fgetws_unlocked_inner(ws, n, stream, caller) }
}

unsafe fn fgetws_unlocked_inner(
    ws: *mut libc::wchar_t,
    n: c_int,
    stream: *mut c_void,
    caller: usize,
) -> *mut libc::wchar_t {
    if ws.is_null() || stream.is_null() || n <= 0 || !super::stdio_abi::orient_stream_wide(stream) {
        return std::ptr::null_mut();
    }

    super::stdio_abi::with_wide_io_active(|| {
        let cap = n as usize;
        let max = cap - 1;
        if max > 0 {
            // SAFETY: `ws` is valid for `cap` wchar_t elements; `max == cap - 1`.
            let dst = unsafe { std::slice::from_raw_parts_mut(ws as *mut u32, max) };
            if let Some((read, had_error)) =
                unsafe { super::stdio_abi::read_cached_ascii_line_wide(stream, dst, caller) }
            {
                if read == 0 || had_error {
                    return std::ptr::null_mut();
                }
                // SAFETY: `read <= max < cap`, so the terminator is in bounds.
                unsafe { *ws.add(read) = 0 };
                return ws;
            }
        }

        let mut written = 0usize;
        let mut hit_eof = false;
        while written + 1 < cap {
            // SAFETY: delegated to this ABI implementation with validated stream.
            let wc = unsafe { fgetwc_unlocked_for_caller(stream, caller) };
            if wc == WEOF_VALUE {
                // A new read/encoding error fails even after a valid prefix.
                // Clean EOF may coexist with a sticky error from an earlier
                // call; GNU also returns a prefix when a nonblocking read
                // encounters EAGAIN. Neither case is a new line failure.
                // SAFETY: the same validated stream remains live for this read.
                let at_eof = unsafe { super::stdio_abi::feof_unlocked(stream) } != 0;
                let failed = unsafe { super::stdio_abi::ferror_unlocked(stream) } != 0;
                let error = unsafe { *crate::errno_abi::__errno_location() };
                if failed && !at_eof && error != libc::EAGAIN {
                    return std::ptr::null_mut();
                }
                hit_eof = true;
                break;
            }

            // SAFETY: bounded by `cap`.
            unsafe { *ws.add(written) = wc as libc::wchar_t };
            written += 1;
            if wc == b'\n' as u32 {
                break;
            }
        }

        // Clean EOF returns NULL when no wide character was read. A degenerate
        // `n == 1` (cap-1 == 0, the loop never runs) is NOT an
        // EOF — glibc writes the terminating L'\0' and returns `ws` (an empty string).
        if written == 0 && hit_eof {
            return std::ptr::null_mut();
        }

        // SAFETY: bounded by `cap` (cap >= 1, so index 0 is in range).
        unsafe { *ws.add(written) = 0 };
        ws
    })
}

/// Bench hook: ORIG per-wide-char fgetws loop (fgetwc per output char).
/// Not part of the ABI.
#[doc(hidden)]
pub unsafe fn bench_fgetws_percall(
    ws: *mut libc::wchar_t,
    n: c_int,
    stream: *mut std::ffi::c_void,
) -> *mut libc::wchar_t {
    if ws.is_null() || stream.is_null() || n <= 0 {
        return std::ptr::null_mut();
    }

    let cap = n as usize;
    let mut written = 0usize;
    let mut hit_eof = false;
    while written + 1 < cap {
        // SAFETY: delegated to the deployed wide-char reader.
        let wc = unsafe { fgetwc(stream) };
        if wc == WEOF_VALUE {
            hit_eof = true;
            break;
        }

        // SAFETY: bounded by `cap`.
        unsafe { *ws.add(written) = wc as libc::wchar_t };
        written += 1;
        if wc == b'\n' as u32 {
            break;
        }
    }

    if written == 0 && hit_eof {
        return std::ptr::null_mut();
    }

    // SAFETY: bounded by `cap` (cap >= 1, so index 0 is in range).
    unsafe { *ws.add(written) = 0 };
    ws
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn fputws(
    ws: *const libc::wchar_t,
    stream: *mut std::ffi::c_void,
) -> c_int {
    unsafe { fputws_for_caller(ws, stream, core::intrinsics::return_address() as usize) }
}

pub(crate) unsafe fn fputws_for_caller(
    ws: *const libc::wchar_t,
    stream: *mut std::ffi::c_void,
    caller: usize,
) -> c_int {
    #[cfg(not(feature = "standalone"))]
    if let Some(result) = unsafe { try_host_fputws(ws, stream, false) } {
        return result;
    }
    let _lock = unsafe { super::stdio_abi::StdioLockGuard::acquire(stream) };
    unsafe { fputws_unlocked_for_caller(ws, stream, caller) }
}

pub(crate) unsafe fn fputws_unlocked_for_caller(
    ws: *const libc::wchar_t,
    stream: *mut c_void,
    caller: usize,
) -> c_int {
    #[cfg(not(feature = "standalone"))]
    if let Some(result) = unsafe { try_host_fputws(ws, stream, true) } {
        return result;
    }
    if ws.is_null() || stream.is_null() {
        return libc::EOF;
    }

    unsafe { fputws_impl(ws, stream, caller) }
}

/// Queue native descriptor output as wchar_t values so conversion occurs at
/// its actual flush point. Wide memory streams retain their direct storage;
/// foreign/legacy fallback paths keep the FILE's bound external codec.
#[inline]
unsafe fn fputws_impl(
    ws: *const libc::wchar_t,
    stream: *mut std::ffi::c_void,
    caller: usize,
) -> c_int {
    if !super::stdio_abi::orient_stream_wide(stream) {
        return libc::EOF;
    }
    let memory_output = reserve_wide_output(stream, 0);
    if memory_output.is_some() {
        // Wide memory output has no encoding step. In particular, writing a
        // shorter encoding over a longer one must replace one wchar, without
        // leaving bytes from the old character behind it.
        let written = super::stdio_abi::with_wide_memstream_write_unlocked(stream, |destination| {
            let mut offset = 0;
            loop {
                let mut chunk = [0u32; 256];
                let mut count = 0;
                while count < chunk.len() {
                    // SAFETY: ws denotes a live NUL-terminated wchar_t string.
                    let value = unsafe { *ws.add(offset + count) } as u32;
                    if value == 0 {
                        break;
                    }
                    chunk[count] = value;
                    count += 1;
                }
                let granted = reserve_wide_output(stream, count).map_or(0, |(granted, _)| granted);
                if !super::stdio_abi::write_wide_memstream_chunk(destination, &chunk[..granted]) {
                    return false;
                }
                if granted != count {
                    unsafe { set_abi_errno(libc::E2BIG) };
                    return false;
                }
                if count < chunk.len() {
                    return true;
                }
                offset += count;
            }
        });
        return if written { 0 } else { libc::EOF };
    }
    if let Some(written) = super::stdio_abi::with_wide_fd_write_unlocked(stream, |destination| {
        let mut length = 0;
        // GNU chooses bulk line behavior from the complete string length and
        // the buffer space at operation entry, before emitting any character.
        // SAFETY: ws denotes the caller's NUL-terminated wchar_t string.
        while unsafe { *ws.add(length) } != 0 {
            length += 1;
        }
        let mut output = super::stdio_abi::WideFdBulkWrite::new(destination, length);
        let mut offset = 0;
        while offset < length {
            let mut chunk = [0u32; 256];
            let count = (length - offset).min(chunk.len());
            for (index, value) in chunk[..count].iter_mut().enumerate() {
                // SAFETY: the length pass established these initialized units.
                *value = unsafe { *ws.add(offset + index) } as u32;
            }
            // SAFETY: the operation owns the FILE/cell locks and the chunk is
            // initialized; the sink retains converted bytes across cancellation.
            if !unsafe { output.write(destination, &chunk[..count], caller) } {
                return false;
            }
            offset += count;
        }
        // SAFETY: the FILE and cell remain exclusively held.
        unsafe { output.finish(destination, caller) }
    }) {
        return if written { 0 } else { libc::EOF };
    }
    let codec = super::stdio_abi::stream_wide_codec(stream);

    super::stdio_abi::with_wide_io_active(|| {
        // Worst-case 6 bytes/wchar (wctomb RFC-2279), so a wlen<=CAP/6 string always fits without
        // wcstombs truncating on `dest` room. Longer strings drop to the per-char fallback.
        const CAP: usize = 1536;
        let max_wchars = CAP / 6;
        let mut wlen = 0usize;
        while wlen <= max_wchars {
            // SAFETY: caller provides a NUL-terminated wide string.
            if unsafe { *ws.add(wlen) } == 0 {
                break;
            }
            wlen += 1;
        }
        // Gate the bulk path on wlen >= 16: below the measured crossover the per-char loop is
        // faster (the stack-buffer + wcstombs setup exceeds a handful of fast fputc calls; wn=8
        // was 7% slower). At wlen>=16 bulk wins decisively (wn=64: 9.4x). Strict improvement.
        if (16..=max_wchars).contains(&wlen) {
            let mut buf = [0u8; CAP];
            // SAFETY: `ws` is valid for `wlen` wide chars (NUL found at `wlen`).
            let src = unsafe { std::slice::from_raw_parts(ws as *const u32, wlen) };
            if let Some(nbytes) = codec.encode_prefix(&mut buf, src) {
                if nbytes == 0 {
                    return 0;
                }
                // SAFETY: valid stream; `buf[..nbytes]` initialized by wcstombs.
                return if unsafe {
                    super::stdio_abi::fwrite_unlocked_for_caller(
                        buf.as_ptr().cast(),
                        1,
                        nbytes,
                        stream,
                        caller,
                    )
                } == nbytes
                {
                    0
                } else {
                    libc::EOF
                };
            }
            // Unencodable wchar: fall through to the per-char loop (glibc '?' substitution).
        }
        // Per-char fallback: long strings (> CAP/6) or an unencodable wchar.
        let mut idx = 0usize;
        loop {
            // SAFETY: caller provides NUL-terminated wide string.
            let wc = unsafe { *ws.add(idx) as u32 };
            if wc == 0 {
                return 0;
            }
            // SAFETY: delegated to this ABI implementation with validated stream.
            if unsafe { fputwc_unlocked_for_caller(wc, stream, caller) } == WEOF_VALUE {
                return libc::EOF;
            }
            idx += 1;
        }
    })
}

/// Bench hook: OLD per-wide-char fputws (fputwc loop). Not part of the ABI.
#[doc(hidden)]
pub unsafe fn bench_fputws_percall(
    ws: *const libc::wchar_t,
    stream: *mut std::ffi::c_void,
) -> c_int {
    if ws.is_null() || stream.is_null() {
        return libc::EOF;
    }
    let mut idx = 0usize;
    loop {
        let wc = unsafe { *ws.add(idx) as u32 };
        if wc == 0 {
            return 0;
        }
        if unsafe { fputwc(wc, stream) } == WEOF_VALUE {
            return libc::EOF;
        }
        idx += 1;
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn getwchar() -> u32 {
    unsafe {
        fgetwc_for_caller(
            super::stdio_abi::active_stdin_stream(),
            core::intrinsics::return_address() as usize,
        )
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn putwchar(wc: u32) -> u32 {
    unsafe {
        fputwc_for_caller(
            wc,
            super::stdio_abi::active_stdout_stream(),
            core::intrinsics::return_address() as usize,
        )
    }
}

// ===========================================================================
// wprintf family — Implemented (native printf engine + wide conversion)
// ===========================================================================

/// Native `swprintf`: format into wide buffer with size limit.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn swprintf(
    s: *mut libc::wchar_t,
    n: usize,
    format: *const libc::wchar_t,
    mut args: ...
) -> c_int {
    if format.is_null() || n == 0 {
        return -1;
    }
    let n = if s.is_null() {
        n
    } else {
        clamp_hardened_dst_wchars("swprintf", s as usize, n)
    };
    if n == 0 {
        return -1;
    }
    if super::stdio_abi::printf_extensions_active() {
        // SAFETY: the wide format and this frame's C va_list remain live.
        let fmt = unsafe { wide_to_narrow_pooled(format) };
        return unsafe {
            super::stdio_abi::registered_swprintf(
                s,
                n,
                fmt.as_bytes(),
                core::ptr::from_mut(&mut args).cast(),
            )
        };
    }
    if unsafe { is_exact_wide_percent_ls(format) } {
        let arg = unsafe { args.next_arg::<*const libc::wchar_t>() };
        return unsafe { swprintf_direct_wide_string(s, n, arg) };
    }
    // SAFETY: `format` is the same NUL-terminated wide string already
    // accepted by the surrounding `swprintf` path.
    if unsafe { is_exact_wide_percent_d(format) } {
        // SAFETY: the exact `%d` format consumes one promoted C `int` vararg.
        let arg = unsafe { args.next_arg::<c_int>() };
        // SAFETY: `swprintf_direct_i32` writes at most `n` wide characters to
        // the caller-provided destination and mirrors the generic truncation
        // contract for this exact format.
        return unsafe { swprintf_direct_i32(s, n, arg) };
    }
    let fmt_narrow = unsafe { wide_to_narrow_pooled(format) };
    let segments = parse_format_string(fmt_narrow.as_bytes());
    if segments
        .iter()
        .any(|segment| matches!(segment, FormatSegment::Spec(spec) if spec.stores_count()))
    {
        // Count stores are observable during formatting. Use the existing
        // incremental wide sink so exhaustion stops before an unreachable %n,
        // while an exact fill still reaches the count directives GNU executes.
        // The direct formats above contain no count stores and keep their path.
        return unsafe {
            super::stdio_abi::registered_swprintf(
                s,
                n,
                fmt_narrow.as_bytes(),
                core::ptr::from_mut(&mut args).cast(),
            )
        };
    }
    let mut arg_buf = match PrintfArgumentBuffer::new(&segments) {
        Ok(buffer) => buffer,
        Err(error) => {
            unsafe { set_abi_errno(error) };
            return -1;
        }
    };
    let extract_count = arg_buf.len();
    extract_wprintf_args!(&segments, &mut args, &mut arg_buf, extract_count);

    let rendered = unsafe {
        super::stdio_abi::render_wprintf("swprintf", &segments, arg_buf.as_ptr(), extract_count)
    };
    if let Some(errno) = super::stdio_abi::take_render_failure() {
        // GNU publishes the completed prefix and a terminator on a buffer
        // conversion failure; the failing conversion itself emits nothing.
        let _ = finish_swprintf(&rendered, s, n);
        unsafe { set_abi_errno(errno) };
        return -1;
    }

    if unsafe { wide_format_has_only_wide_origin(format) }
        && let Some(result) = finish_swprintf_wide_origin(&rendered, s, n)
    {
        return result;
    }

    // swprintf: if the output (including NUL) would exceed n, return -1 — but
    // glibc still writes the TRUNCATED prefix (min(n-1, produced) wide chars)
    // followed by a NUL, exactly like the success path, rather than emptying the
    // buffer. narrow_to_wide_buf does precisely that (and no-ops for null/n==0).
    finish_swprintf(&rendered, s, n)
}

// The renderer and registered printf callbacks remain native, while a
// foreign FILE keeps its own orientation and conversion state.
unsafe fn orient_wprintf_stream(stream: *mut c_void) -> bool {
    #[cfg(not(feature = "standalone"))]
    {
        static HOST: OnceLock<usize> = OnceLock::new();
        let call = |address| {
            // SAFETY: the selected host function owns this live foreign FILE.
            let host: unsafe extern "C" fn(*mut c_void, c_int) -> c_int =
                unsafe { std::mem::transmute(address) };
            unsafe { host(stream, 1) }
        };
        // Orient before rendering, including empty output and reached %n
        // stores. Byte-oriented host streams reject the entire operation.
        if let Some(orientation) = unsafe { try_host_wide_io(stream, &HOST, "fwide", 0, call) } {
            return orientation > 0;
        }
    }
    super::stdio_abi::orient_stream_wide(stream)
}

/// Write the completed wide rendering through its FILE, including buffering
/// and memory streams. Keep both the rendered buffer and the wide-I/O guard
/// outside the narrow layer's cancellable syscall window.
unsafe fn write_wprintf_rendered(
    stream: *mut std::ffi::c_void,
    rendered: &[u8],
    caller: usize,
) -> c_int {
    // Validate the internal transport and bound the wide-character result
    // before output. Embedded NUL contributes one character to the count.
    let Some(wide_count) = narrow_to_wide_count(rendered) else {
        unsafe { set_abi_errno(libc::EILSEQ) };
        return -1;
    };
    let Ok(wide_count) = c_int::try_from(wide_count) else {
        unsafe { set_abi_errno(libc::EOVERFLOW) };
        return -1;
    };
    #[cfg(not(feature = "standalone"))]
    {
        static HOST: OnceLock<usize> = OnceLock::new();
        let call = |address| -> Result<c_int, c_int> {
            // SAFETY: every caller holds the operation's FILE lock, unless
            // the stream explicitly requests caller-managed locking.
            let host: unsafe extern "C-unwind" fn(libc::wchar_t, *mut c_void) -> u32 =
                unsafe { std::mem::transmute(address) };
            let mut offset = 0;
            while offset < rendered.len() {
                let (wc, length) = wchar_core::mbtowc(&rendered[offset..]).ok_or(libc::EILSEQ)?;
                // The host owns the retained codec and conversion state.
                // NUL is one wide output character, never a terminator.
                if unsafe { host(wc as libc::wchar_t, stream) } == WEOF_VALUE {
                    return Ok(-1);
                }
                offset += length;
            }
            Ok(wide_count)
        };
        // Keep native formatting and registered conversions intact; only
        // the output sink belongs to the foreign FILE's provider.
        if let Some(result) =
            unsafe { try_host_wide_io(stream, &HOST, "fputwc_unlocked", Ok(-1), call) }
        {
            return match result {
                Ok(count) => count,
                Err(error) => {
                    unsafe { set_abi_errno(error) };
                    -1
                }
            };
        }
    }
    if reserve_wide_output(stream, 0).is_some() {
        let written = super::stdio_abi::with_wide_memstream_write(stream, |destination| {
            let mut offset = 0;
            while offset < rendered.len() {
                let mut chunk = [0u32; 256];
                let mut count = 0;
                while count < chunk.len() && offset < rendered.len() {
                    // The complete transport was validated before any output.
                    let Some((wc, length)) = wchar_core::mbtowc(&rendered[offset..]) else {
                        unsafe { set_abi_errno(libc::EILSEQ) };
                        return false;
                    };
                    chunk[count] = wc;
                    count += 1;
                    offset += length;
                }
                let granted = reserve_wide_output(stream, count).map_or(0, |(granted, _)| granted);
                if !super::stdio_abi::write_wide_memstream_chunk(destination, &chunk[..granted]) {
                    return false;
                }
                if granted != count {
                    unsafe { set_abi_errno(libc::E2BIG) };
                    return false;
                }
            }
            true
        });
        return if written { wide_count } else { -1 };
    }
    if let Some(written) = super::stdio_abi::with_wide_fd_write_unlocked(stream, |destination| {
        let mut offset = 0;
        while offset < rendered.len() {
            // GNU's wide formatter submits 128-wchar staging spans to FILE.
            // Each span takes its own initial-capacity snapshot: a newline in
            // an earlier span must not force a later formatted tail to flush.
            let mut chunk = [0u32; 128];
            let mut count = 0;
            while count < chunk.len() && offset < rendered.len() {
                let wchar_core::Utf8Step::Char { wc, len } =
                    wchar_core::utf8_decode_step(&rendered[offset..])
                else {
                    // SAFETY: only the calling thread's errno is changed.
                    unsafe { set_abi_errno(libc::EILSEQ) };
                    return false;
                };
                chunk[count] = wc;
                count += 1;
                offset += len;
            }
            let mut output = super::stdio_abi::WideFdBulkWrite::new(destination, count);
            // SAFETY: the rendered transport was validated and the cell owns
            // queued output across every cancellable descriptor write.
            if !unsafe { output.write(destination, &chunk[..count], caller) } {
                return false;
            }
            // Embedded NUL remains one output wchar, not a string terminator.
            // SAFETY: the FILE and cell remain exclusively held.
            if !unsafe { output.finish(destination, caller) } {
                return false;
            }
        }
        true
    }) {
        return if written { wide_count } else { -1 };
    }
    // External fallback keeps the codec fixed by its first wide orientation.
    let codec = super::stdio_abi::stream_wide_codec(stream);
    super::stdio_abi::with_wide_io_active(|| {
        if matches!(codec, crate::locale_abi::MultibyteCodec::Utf8) {
            // SAFETY: rendered is initialized, and the caller oriented stream
            // wide. Keep the direct UTF-8 write and the original caller.
            let written = unsafe {
                super::stdio_abi::fwrite_for_caller(
                    rendered.as_ptr().cast(),
                    1,
                    rendered.len(),
                    stream,
                    caller,
                )
            };
            return if written == rendered.len() {
                wide_count
            } else {
                -1
            };
        }

        // Keep all chunks under one operation lock, respecting caller-managed
        // locking. The guard also releases it during cancellation unwind.
        let _lock = unsafe { super::stdio_abi::StdioLockGuard::acquire(stream) };

        // Keep staging bounded, including for arbitrarily long renderings,
        // and retain complete external characters at every chunk boundary.
        let mut chunk = [0u8; 1024];
        let mut used = 0;
        let mut offset = 0;
        while offset < rendered.len() {
            let wchar_core::Utf8Step::Char { wc, len } =
                wchar_core::utf8_decode_step(&rendered[offset..])
            else {
                unsafe { set_abi_errno(libc::EILSEQ) };
                return -1;
            };
            if !emit_stdio_wchar(stream, codec, wc, |encoded| {
                if encoded.len() > chunk.len() - used {
                    // SAFETY: only complete external characters are staged;
                    // preserve the first failed write's errno and do not retry.
                    if unsafe {
                        super::stdio_abi::fwrite_for_caller(
                            chunk.as_ptr().cast(),
                            1,
                            used,
                            stream,
                            caller,
                        )
                    } != used
                    {
                        return false;
                    }
                    used = 0;
                }
                chunk[used..used + encoded.len()].copy_from_slice(encoded);
                used += encoded.len();
                true
            }) {
                return -1;
            }
            // NUL is an ordinary output character with a one-byte transport
            // step; a zero-byte transliteration also consumes its wide unit.
            offset += len;
        }
        // SAFETY: chunk[..used] contains complete encoded characters and stays
        // live outside the narrow write's cancellation window.
        if used != 0
            && unsafe {
                super::stdio_abi::fwrite_for_caller(chunk.as_ptr().cast(), 1, used, stream, caller)
            } != used
        {
            return -1;
        }
        wide_count
    })
}

/// Native `wprintf`: format to stdout.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn wprintf(format: *const libc::wchar_t, mut args: ...) -> c_int {
    let _lock = unsafe {
        super::stdio_abi::StdioLockGuard::acquire(super::stdio_abi::active_stdout_stream())
    };
    let caller = core::intrinsics::return_address() as usize;
    let stdout_ptr = super::stdio_abi::active_stdout_stream();
    if format.is_null() || !unsafe { orient_wprintf_stream(stdout_ptr) } {
        return -1;
    }
    let fmt_narrow = unsafe { wide_to_narrow_pooled(format) };
    if super::stdio_abi::printf_extensions_active() {
        // SAFETY: stdout is wide-oriented and this frame owns the va_list.
        return unsafe {
            super::stdio_abi::registered_printf_stream_for_caller(
                stdout_ptr,
                fmt_narrow.as_bytes(),
                core::ptr::from_mut(&mut args).cast(),
                true,
                caller,
            )
        };
    }
    let segments = parse_format_string(fmt_narrow.as_bytes());
    let mut arg_buf = match PrintfArgumentBuffer::new(&segments) {
        Ok(buffer) => buffer,
        Err(error) => {
            unsafe { set_abi_errno(error) };
            return -1;
        }
    };
    let extract_count = arg_buf.len();
    extract_wprintf_args!(&segments, &mut args, &mut arg_buf, extract_count);

    let rendered = unsafe {
        super::stdio_abi::render_wprintf("wprintf", &segments, arg_buf.as_ptr(), extract_count)
    };
    if let Some(errno) = super::stdio_abi::take_render_failure() {
        unsafe { set_abi_errno(errno) };
        return -1;
    }
    unsafe { write_wprintf_rendered(stdout_ptr, &rendered, caller) }
}

/// Native `fwprintf`: format to stream.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn fwprintf(
    stream: *mut std::ffi::c_void,
    format: *const libc::wchar_t,
    mut args: ...
) -> c_int {
    let _lock = unsafe { super::stdio_abi::StdioLockGuard::acquire(stream) };
    let caller = core::intrinsics::return_address() as usize;
    if format.is_null() || stream.is_null() || !unsafe { orient_wprintf_stream(stream) } {
        return -1;
    }
    let fmt_narrow = unsafe { wide_to_narrow_pooled(format) };
    if super::stdio_abi::printf_extensions_active() {
        // SAFETY: stream is wide-oriented and this frame owns the va_list.
        return unsafe {
            super::stdio_abi::registered_printf_stream_for_caller(
                stream,
                fmt_narrow.as_bytes(),
                core::ptr::from_mut(&mut args).cast(),
                true,
                caller,
            )
        };
    }
    let segments = parse_format_string(fmt_narrow.as_bytes());
    let mut arg_buf = match PrintfArgumentBuffer::new(&segments) {
        Ok(buffer) => buffer,
        Err(error) => {
            unsafe { set_abi_errno(error) };
            return -1;
        }
    };
    let extract_count = arg_buf.len();
    extract_wprintf_args!(&segments, &mut args, &mut arg_buf, extract_count);

    let rendered = unsafe {
        super::stdio_abi::render_wprintf("fwprintf", &segments, arg_buf.as_ptr(), extract_count)
    };
    if let Some(errno) = super::stdio_abi::take_render_failure() {
        unsafe { set_abi_errno(errno) };
        return -1;
    }
    unsafe { write_wprintf_rendered(stream, &rendered, caller) }
}

/// Native `vswprintf`: format into wide buffer from va_list.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn vswprintf(
    s: *mut libc::wchar_t,
    n: usize,
    format: *const libc::wchar_t,
    ap: *mut std::ffi::c_void,
) -> c_int {
    if format.is_null() || n == 0 {
        return -1;
    }
    let n = if s.is_null() {
        n
    } else {
        clamp_hardened_dst_wchars("vswprintf", s as usize, n)
    };
    if n == 0 {
        return -1;
    }
    let fmt_narrow = unsafe { wide_to_narrow_pooled(format) };
    if super::stdio_abi::printf_extensions_active() {
        // SAFETY: the caller supplies the wide output and matching C va_list.
        return unsafe { super::stdio_abi::registered_swprintf(s, n, fmt_narrow.as_bytes(), ap) };
    }
    let segments = parse_format_string(fmt_narrow.as_bytes());
    if segments
        .iter()
        .any(|segment| matches!(segment, FormatSegment::Spec(spec) if spec.stores_count()))
    {
        // Match swprintf's incremental ordering for ordinary count directives,
        // even when no GNU conversion has been registered in this process.
        return unsafe { super::stdio_abi::registered_swprintf(s, n, fmt_narrow.as_bytes(), ap) };
    }
    let mut arg_buf = match PrintfArgumentBuffer::new(&segments) {
        Ok(buffer) => buffer,
        Err(error) => {
            unsafe { set_abi_errno(error) };
            return -1;
        }
    };
    let extract_count = arg_buf.len();
    unsafe { arg_buf.extract(&segments, ap) };

    let rendered = unsafe {
        super::stdio_abi::render_wprintf("vswprintf", &segments, arg_buf.as_ptr(), extract_count)
    };
    if let Some(errno) = super::stdio_abi::take_render_failure() {
        // Keep the same prefix-on-error contract as the variadic entrypoint.
        let _ = finish_swprintf(&rendered, s, n);
        unsafe { set_abi_errno(errno) };
        return -1;
    }

    // On truncation glibc writes the truncated prefix + NUL (not just an empty
    // buffer) and returns -1; mirror swprintf.
    finish_swprintf(&rendered, s, n)
}

/// Native `vwprintf`: format to stdout from va_list.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn vwprintf(
    format: *const libc::wchar_t,
    ap: *mut std::ffi::c_void,
) -> c_int {
    unsafe { vwprintf_for_caller(format, ap, core::intrinsics::return_address() as usize) }
}

pub(crate) unsafe fn vwprintf_for_caller(
    format: *const libc::wchar_t,
    ap: *mut std::ffi::c_void,
    caller: usize,
) -> c_int {
    let _lock = unsafe {
        super::stdio_abi::StdioLockGuard::acquire(super::stdio_abi::active_stdout_stream())
    };
    let stdout_ptr = super::stdio_abi::active_stdout_stream();
    if format.is_null() || !unsafe { orient_wprintf_stream(stdout_ptr) } {
        return -1;
    }
    let fmt_narrow = unsafe { wide_to_narrow_pooled(format) };
    if super::stdio_abi::printf_extensions_active() {
        // SAFETY: stdout is wide-oriented and ap matches this format.
        return unsafe {
            super::stdio_abi::registered_printf_stream_for_caller(
                stdout_ptr,
                fmt_narrow.as_bytes(),
                ap,
                true,
                caller,
            )
        };
    }
    let segments = parse_format_string(fmt_narrow.as_bytes());
    let mut arg_buf = match PrintfArgumentBuffer::new(&segments) {
        Ok(buffer) => buffer,
        Err(error) => {
            unsafe { set_abi_errno(error) };
            return -1;
        }
    };
    let extract_count = arg_buf.len();
    unsafe { arg_buf.extract(&segments, ap) };

    let rendered = unsafe {
        super::stdio_abi::render_wprintf("vwprintf", &segments, arg_buf.as_ptr(), extract_count)
    };
    if let Some(errno) = super::stdio_abi::take_render_failure() {
        unsafe { set_abi_errno(errno) };
        return -1;
    }
    unsafe { write_wprintf_rendered(stdout_ptr, &rendered, caller) }
}

/// Native `vfwprintf`: format to stream from va_list.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn vfwprintf(
    stream: *mut std::ffi::c_void,
    format: *const libc::wchar_t,
    ap: *mut std::ffi::c_void,
) -> c_int {
    unsafe {
        vfwprintf_for_caller(
            stream,
            format,
            ap,
            core::intrinsics::return_address() as usize,
        )
    }
}

pub(crate) unsafe fn vfwprintf_for_caller(
    stream: *mut std::ffi::c_void,
    format: *const libc::wchar_t,
    ap: *mut std::ffi::c_void,
    caller: usize,
) -> c_int {
    let _lock = unsafe { super::stdio_abi::StdioLockGuard::acquire(stream) };
    if format.is_null() || stream.is_null() || !unsafe { orient_wprintf_stream(stream) } {
        return -1;
    }
    let fmt_narrow = unsafe { wide_to_narrow_pooled(format) };
    if super::stdio_abi::printf_extensions_active() {
        // SAFETY: stream is wide-oriented and ap matches this format.
        return unsafe {
            super::stdio_abi::registered_printf_stream_for_caller(
                stream,
                fmt_narrow.as_bytes(),
                ap,
                true,
                caller,
            )
        };
    }
    let segments = parse_format_string(fmt_narrow.as_bytes());
    let mut arg_buf = match PrintfArgumentBuffer::new(&segments) {
        Ok(buffer) => buffer,
        Err(error) => {
            unsafe { set_abi_errno(error) };
            return -1;
        }
    };
    let extract_count = arg_buf.len();
    unsafe { arg_buf.extract(&segments, ap) };

    let rendered = unsafe {
        super::stdio_abi::render_wprintf("vfwprintf", &segments, arg_buf.as_ptr(), extract_count)
    };
    if let Some(errno) = super::stdio_abi::take_render_failure() {
        unsafe { set_abi_errno(errno) };
        return -1;
    }
    unsafe { write_wprintf_rendered(stream, &rendered, caller) }
}

// ===========================================================================
// wscanf family — Implemented (native scanf engine + wide conversion)
// ===========================================================================

use super::stdio_abi::ScanfDialect;

unsafe fn wide_scanf_format_cstr(format: *const libc::wchar_t) -> Option<std::ffi::CString> {
    let fmt_narrow = unsafe { wide_to_narrow(format) };
    if fmt_narrow.is_empty() {
        None
    } else {
        Some(std::ffi::CString::new(fmt_narrow).unwrap_or_default())
    }
}

struct WideScanOutcome {
    count: c_int,
    input_failure: bool,
    allocation_failure: bool,
    error: Option<c_int>,
}

impl WideScanOutcome {
    fn return_value(&self) -> c_int {
        if let Some(error) = self.error {
            // Publish conversion errors after the stream's cursor restoration
            // and all temporary writer allocations have been released.
            unsafe { set_abi_errno(error) };
        }
        if self.allocation_failure || (self.input_failure && self.count == 0) {
            libc::EOF
        } else {
            self.count
        }
    }
}

/// Scan the original wchar_t elements on demand. Wide destinations copy raw
/// values, including GNU's extended wchar_t range; only narrow destinations
/// encode through LC_CTYPE. A UTF-8 intermediate would replace valid values
/// above U+10FFFF and reject surrogate-valued wide input before assignment.
unsafe fn scan_wide_buffer(
    input: *const libc::wchar_t,
    format: *const c_char,
    ap: *mut c_void,
    dialect: ScanfDialect,
) -> Option<WideScanOutcome> {
    let locale = NumericLocale::current();
    let directives = super::stdio_abi::scanf_wide_directives(format, dialect, locale)?;
    let mut session = WideScanSession::new(directives.as_slice(), locale.wide_radix);
    let mut writer = WideScanWriter::new(ap);
    let mut cursor = input;
    let mut supplied = None;
    let summary = loop {
        match session.resume(
            supplied.take(),
            &mut |spec, event, context| {
                // SAFETY: the live va_list describes each reached destination.
                // The shared writer preserves positional and %m ownership.
                unsafe { writer.write_stream_event(spec, event, context) }
            },
            &|wc| locale.wide_is_space(wc),
        ) {
            WideScanProgress::Complete(summary) => break summary,
            WideScanProgress::NeedInput(_) => {
                // SAFETY: swscanf's input is a terminated wchar_t string.
                // Read only at the scanner's request and never beyond NUL.
                let wc = unsafe { *cursor } as u32;
                supplied = Some(if wc == 0 || wc == WEOF_VALUE {
                    WideScanInput::Eof
                } else {
                    // SAFETY: this non-NUL element precedes the terminator.
                    cursor = unsafe { cursor.add(1) };
                    WideScanInput::Character(wc)
                });
            }
        }
    };
    // SAFETY: the current thread owns its errno slot.
    let error = writer.error.unwrap_or_else(|| {
        if session.invalid_bit_width() {
            libc::EINVAL
        } else {
            unsafe { *crate::errno_abi::__errno_location() }
        }
    });
    let outcome = WideScanOutcome {
        count: writer.assigned_count(summary.count),
        input_failure: summary.input_failure,
        allocation_failure: writer.allocation_failure,
        // Preserve conversion errno across partial-field and parser cleanup.
        error: Some(error),
    };
    Some(outcome)
}

/// Pull one decoded character only when the current directive demands it.
/// This keeps finite fields usable on live pipes and lets a destination
/// encoding failure stop before any following input is read.
unsafe fn scan_wide_stream(
    stream: *mut c_void,
    format: *const c_char,
    ap: *mut c_void,
    caller: usize,
    dialect: ScanfDialect,
) -> Option<WideScanOutcome> {
    let locale = NumericLocale::current();
    let directives = super::stdio_abi::scanf_wide_directives(format, dialect, locale)?;
    let mut session = WideScanSession::new(directives.as_slice(), locale.wide_radix);
    let mut writer = WideScanWriter::new(ap);
    let mut input = None;
    // Keep errno outside temporary allocation and pushback cleanup. Explicit
    // format whitespace preserves the value immediately before its read.
    let mut scan_errno = unsafe { *crate::errno_abi::__errno_location() };
    let summary = loop {
        let progress = session.resume(
            input.take(),
            &mut |spec, event, context| {
                // SAFETY: the live va_list matches this parsed format; each
                // event belongs to a reached nonsuppressed conversion.
                unsafe { writer.write_stream_event(spec, event, context) }
            },
            &|wc| locale.wide_is_space(wc),
        );
        match progress {
            WideScanProgress::Complete(summary) => break summary,
            WideScanProgress::NeedInput(purpose) => {
                let before_read = unsafe { *crate::errno_abi::__errno_location() };
                // SAFETY: the caller holds the FILE lock for the whole scan;
                // this read retains its original cancellation caller.
                let wc = unsafe { fgetwc_for_caller(stream, caller) };
                input = Some(if wc != WEOF_VALUE {
                    WideScanInput::Character(wc)
                } else if unsafe { super::stdio_abi::feof(stream) } != 0 {
                    // A sticky error from an earlier operation does not turn
                    // a clean EOF encountered now into a new read error.
                    WideScanInput::Eof
                } else {
                    WideScanInput::Error
                });
                if matches!(purpose, WideScanReadPurpose::FormatWhitespace) {
                    unsafe { set_abi_errno(before_read) };
                }
                scan_errno = unsafe { *crate::errno_abi::__errno_location() };
            }
        }
    };
    let mut outcome = WideScanOutcome {
        count: writer.assigned_count(summary.count),
        input_failure: summary.input_failure,
        allocation_failure: writer.allocation_failure,
        error: Some(writer.error.unwrap_or(if session.invalid_bit_width() {
            libc::EINVAL
        } else {
            scan_errno
        })),
    };
    for wc in session.unread().rev() {
        // SAFETY: these complete characters were read from this same stream.
        // Ordinary pushback clears EOF so a restored numeric suffix remains
        // readable; incomplete external-byte rollback belongs to fgetwc.
        if unsafe { ungetwc(wc, stream) } == WEOF_VALUE {
            outcome.input_failure = true;
            outcome.error = Some(unsafe { *crate::errno_abi::__errno_location() });
            break;
        }
    }
    Some(outcome)
}

/// Native `swscanf`: scan from wide string.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn swscanf(
    s: *const libc::wchar_t,
    format: *const libc::wchar_t,
    mut args: ...
) -> c_int {
    unsafe {
        vswscanf_with_dialect(
            s,
            format,
            std::ptr::addr_of_mut!(args).cast(),
            ScanfDialect::Legacy,
        )
    }
}

/// A single wide character requires no speculative byte refill after it has
/// been obtained. In particular, a buffered `%lc` must not block or act on a
/// pending cancellation by reading beyond its one requested character.
unsafe fn scan_one_wide_char(
    stream: *mut std::ffi::c_void,
    destination: *mut libc::wchar_t,
    caller: usize,
) -> c_int {
    let wc = unsafe { fgetwc_for_caller(stream, caller) };
    if wc == WEOF_VALUE {
        return libc::EOF;
    }
    // SAFETY: a non-suppressed %lc requires one writable wchar_t argument.
    unsafe { *destination = wc as libc::wchar_t };
    1
}

/// Native `wscanf`: scan from stdin.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn wscanf(format: *const libc::wchar_t, mut args: ...) -> c_int {
    unsafe {
        vwscanf_with_dialect(
            format,
            std::ptr::addr_of_mut!(args).cast(),
            core::intrinsics::return_address() as usize,
            ScanfDialect::Legacy,
        )
    }
}

/// Native `fwscanf`: scan from stream.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn fwscanf(
    stream: *mut std::ffi::c_void,
    format: *const libc::wchar_t,
    mut args: ...
) -> c_int {
    unsafe {
        vfwscanf_with_dialect(
            stream,
            format,
            std::ptr::addr_of_mut!(args).cast(),
            core::intrinsics::return_address() as usize,
            ScanfDialect::Legacy,
        )
    }
}

/// Native `vswscanf`: scan from wide string with va_list.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn vswscanf(
    s: *const libc::wchar_t,
    format: *const libc::wchar_t,
    ap: *mut std::ffi::c_void,
) -> c_int {
    unsafe { vswscanf_with_dialect(s, format, ap, ScanfDialect::Legacy) }
}

pub(crate) unsafe fn vswscanf_with_dialect(
    s: *const libc::wchar_t,
    format: *const libc::wchar_t,
    ap: *mut std::ffi::c_void,
    dialect: ScanfDialect,
) -> c_int {
    if s.is_null() || format.is_null() || ap.is_null() {
        return libc::EOF;
    }
    let Some(fmt_cstr) = (unsafe { wide_scanf_format_cstr(format) }) else {
        return 0;
    };
    let Some(outcome) = (unsafe { scan_wide_buffer(s, fmt_cstr.as_ptr(), ap, dialect) }) else {
        return libc::EOF;
    };
    outcome.return_value()
}

/// Native `vwscanf`: scan from stdin with va_list.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn vwscanf(
    format: *const libc::wchar_t,
    ap: *mut std::ffi::c_void,
) -> c_int {
    unsafe { vwscanf_for_caller(format, ap, core::intrinsics::return_address() as usize) }
}

pub(crate) unsafe fn vwscanf_for_caller(
    format: *const libc::wchar_t,
    ap: *mut std::ffi::c_void,
    caller: usize,
) -> c_int {
    unsafe { vwscanf_with_dialect(format, ap, caller, ScanfDialect::Legacy) }
}

pub(crate) unsafe fn vwscanf_with_dialect(
    format: *const libc::wchar_t,
    ap: *mut std::ffi::c_void,
    caller: usize,
    dialect: ScanfDialect,
) -> c_int {
    unsafe {
        vfwscanf_with_dialect(
            super::stdio_abi::active_stdin_stream(),
            format,
            ap,
            caller,
            dialect,
        )
    }
}

/// Native `vfwscanf`: scan from stream with va_list.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn vfwscanf(
    stream: *mut std::ffi::c_void,
    format: *const libc::wchar_t,
    ap: *mut std::ffi::c_void,
) -> c_int {
    unsafe {
        vfwscanf_for_caller(
            stream,
            format,
            ap,
            core::intrinsics::return_address() as usize,
        )
    }
}

pub(crate) unsafe fn vfwscanf_for_caller(
    stream: *mut std::ffi::c_void,
    format: *const libc::wchar_t,
    ap: *mut std::ffi::c_void,
    caller: usize,
) -> c_int {
    unsafe { vfwscanf_with_dialect(stream, format, ap, caller, ScanfDialect::Legacy) }
}

pub(crate) unsafe fn vfwscanf_with_dialect(
    stream: *mut std::ffi::c_void,
    format: *const libc::wchar_t,
    ap: *mut std::ffi::c_void,
    caller: usize,
    dialect: ScanfDialect,
) -> c_int {
    if stream.is_null() || format.is_null() || ap.is_null() {
        return libc::EOF;
    }
    #[cfg(not(feature = "standalone"))]
    if let Some(result) =
        unsafe { super::stdio_abi::try_host_vfwscanf(stream, format, ap, dialect) }
    {
        return result;
    }
    // A formatted scan is one FILE operation, including parsing, reads,
    // assignments, and pushback. Respect caller-managed locking and release
    // an acquired recursive lock on cancellation.
    let _lock = unsafe { super::stdio_abi::StdioLockGuard::acquire(stream) };
    if !super::stdio_abi::orient_stream_wide(stream) {
        return libc::EOF;
    }
    let Some(fmt_cstr) = (unsafe { wide_scanf_format_cstr(format) }) else {
        return 0;
    };
    if fmt_cstr.as_bytes() == b"%lc" {
        // SAFETY: ap is a live va_list and the format consumes a wchar_t pointer.
        let destination = unsafe { super::stdio_abi::va_next_pointer(ap) }.cast();
        return unsafe { scan_one_wide_char(stream, destination, caller) };
    }
    let Some(outcome) =
        (unsafe { scan_wide_stream(stream, fmt_cstr.as_ptr(), ap, caller, dialect) })
    else {
        return libc::EOF;
    };
    drop(_lock);
    outcome.return_value()
}

// ---------------------------------------------------------------------------
// Wide char classification extras — Implemented
// ---------------------------------------------------------------------------

/// POSIX `iswblank` — test for blank wide character.
///
/// glibc-exact via the generated UTF-8 ctype table (bd-2g7oyh.254).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswblank(wc: u32) -> c_int {
    wide_class(WC_BLANK, wc, wchar_core::iswblank)
}

/// POSIX `iswcntrl` — test for control wide character.
///
/// glibc-exact via the generated UTF-8 ctype table (bd-2g7oyh.254).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswcntrl(wc: u32) -> c_int {
    wide_class(WC_CNTRL, wc, wchar_core::iswcntrl)
}

/// POSIX `iswgraph` — test for graphic wide character.
///
/// glibc-exact via the generated UTF-8 ctype table (bd-2g7oyh.254).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswgraph(wc: u32) -> c_int {
    wide_class(WC_GRAPH, wc, wchar_core::iswgraph)
}

/// POSIX `iswpunct` — test for punctuation wide character.
///
/// glibc-exact via the generated UTF-8 ctype table (bd-2g7oyh.254).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswpunct(wc: u32) -> c_int {
    wide_class(WC_PUNCT, wc, wchar_core::iswpunct)
}

/// POSIX `iswxdigit` — test for hexadecimal digit wide character.
///
/// glibc-exact via the generated UTF-8 ctype table (bd-2g7oyh.254).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswxdigit(wc: u32) -> c_int {
    wide_class(WC_XDIGIT, wc, wchar_core::iswxdigit)
}

// ---------------------------------------------------------------------------
// Wide string conversion extras — Implemented
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoll(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
) -> i64 {
    // SAFETY: `wcstol` already enforces conversion contract and pointer progression.
    unsafe { wcstol(nptr, endptr, base) as i64 }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoull(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
) -> u64 {
    // SAFETY: `wcstoul` already enforces conversion contract and pointer progression.
    unsafe { wcstoul(nptr, endptr, base) as u64 }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
) -> f32 {
    unsafe { wcstof_in(nptr, endptr, NumericLocale::current()) }
}

unsafe fn wcstof_in(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    locale: NumericLocale,
) -> f32 {
    if nptr.is_null() {
        if !endptr.is_null() {
            // SAFETY: caller-provided endptr is writable when non-null.
            unsafe { *endptr = nptr as *mut libc::wchar_t };
        }
        return 0.0;
    }

    // Bounded scan + zero-alloc projection (see wide_parse_float): O(number), not O(buffer).
    let rounding = RoundingMode::current();
    let (parsed, consumed, _) = unsafe {
        wide_parse_float(
            nptr,
            locale,
            |ascii| crate::stdlib_abi::parse_float_c(ascii, BinaryFormat::Binary32, rounding),
            |_parsed, _prefix, range_error| range_error,
        )
    };
    if !endptr.is_null() {
        // SAFETY: consumed is bounded by the parsed prefix length.
        unsafe { *endptr = (nptr as *mut libc::wchar_t).add(consumed) };
    }
    crate::stdlib_abi::apply_float_status(parsed.status);
    f32::from_bits(parsed.bits as u32)
}

#[inline]
fn wide_ascii_eq(wide: &[u32], ascii: &[u8]) -> bool {
    wide.len() == ascii.len()
        && wide
            .iter()
            .zip(ascii.iter())
            .all(|(&wc, &byte)| wc == u32::from(byte))
}

unsafe fn try_wcsftime_numeric_fast(
    s: *mut libc::wchar_t,
    maxsize: usize,
    format: &[u32],
    tm: *const libc::tm,
) -> Option<usize> {
    const YMD_HMS: u8 = 0;
    const HMS: u8 = 1;
    const HM: u8 = 2;
    const YMD: u8 = 3;
    const YMDHM: u8 = 4;
    const MDY: u8 = 5;
    const ISO_T: u8 = 6;

    let mode = if wide_ascii_eq(format, b"%Y-%m-%d %H:%M:%S") {
        YMD_HMS
    } else if wide_ascii_eq(format, b"%Y-%m-%dT%H:%M:%S") || wide_ascii_eq(format, b"%FT%T") {
        ISO_T
    } else if wide_ascii_eq(format, b"%H:%M:%S") {
        HMS
    } else if wide_ascii_eq(format, b"%H:%M") {
        HM
    } else if wide_ascii_eq(format, b"%Y-%m-%d") {
        YMD
    } else if wide_ascii_eq(format, b"%Y-%m-%d %H:%M") {
        YMDHM
    } else if wide_ascii_eq(format, b"%m/%d/%Y") {
        MDY
    } else {
        return None;
    };

    // SAFETY: caller already checked `tm` is non-null; these exact numeric
    // formats only need the scalar fields below and do not read tm_zone.
    let tm = unsafe { &*tm };
    let year = i64::from(tm.tm_year) + 1900;
    // `has_date` = the y/m/d fields are read (ISO `%Y-%m-%d...` OR the US `%m/%d/%Y`);
    // `needs_date` = the ISO `YYYY-MM-DD` prefix is written (MDY writes its own order).
    let has_date = matches!(mode, YMD_HMS | YMD | YMDHM | MDY | ISO_T);
    let needs_date = matches!(mode, YMD_HMS | YMD | YMDHM | ISO_T);
    let needs_time = matches!(mode, YMD_HMS | HMS | HM | YMDHM | ISO_T);
    // No-seconds modes: `%H:%M` and `%Y-%m-%d %H:%M`.
    let no_secs = matches!(mode, HM | YMDHM);
    if has_date
        && (!(1000..=9999).contains(&year)
            || !(0..=11).contains(&tm.tm_mon)
            || !(1..=31).contains(&tm.tm_mday))
    {
        return None;
    }
    if needs_time
        && (!(0..=23).contains(&tm.tm_hour)
            || !(0..=59).contains(&tm.tm_min)
            || (!no_secs && !(0..=60).contains(&tm.tm_sec)))
    {
        return None;
    }

    let out_len = match mode {
        YMD_HMS => 19,
        HMS => 8,
        HM => 5,
        YMD => 10,
        YMDHM => 16,
        MDY => 10,
        ISO_T => 19,
        _ => unreachable!(),
    };
    if maxsize <= out_len {
        return Some(0);
    }

    let mut out = [0u8; 19];
    let mut pos = 0usize;
    if mode == MDY {
        // "MM/DD/YYYY" — US order/separator, distinct from the ISO `needs_date` prefix.
        let month = (tm.tm_mon + 1) as u32;
        out[0] = b'0' + (month / 10) as u8;
        out[1] = b'0' + (month % 10) as u8;
        out[2] = b'/';
        let day = tm.tm_mday as u32;
        out[3] = b'0' + (day / 10) as u8;
        out[4] = b'0' + (day % 10) as u8;
        out[5] = b'/';
        let y = year as u32;
        out[6] = b'0' + ((y / 1000) % 10) as u8;
        out[7] = b'0' + ((y / 100) % 10) as u8;
        out[8] = b'0' + ((y / 10) % 10) as u8;
        out[9] = b'0' + (y % 10) as u8;
    }
    if needs_date {
        let year = year as u32;
        out[pos] = b'0' + ((year / 1000) % 10) as u8;
        out[pos + 1] = b'0' + ((year / 100) % 10) as u8;
        out[pos + 2] = b'0' + ((year / 10) % 10) as u8;
        out[pos + 3] = b'0' + (year % 10) as u8;
        out[pos + 4] = b'-';
        let month = (tm.tm_mon + 1) as u32;
        out[pos + 5] = b'0' + (month / 10) as u8;
        out[pos + 6] = b'0' + (month % 10) as u8;
        out[pos + 7] = b'-';
        let day = tm.tm_mday as u32;
        out[pos + 8] = b'0' + (day / 10) as u8;
        out[pos + 9] = b'0' + (day % 10) as u8;
        pos += 10;
        if matches!(mode, YMD_HMS | YMDHM | ISO_T) {
            out[pos] = if mode == ISO_T { b'T' } else { b' ' };
            pos += 1;
        }
    }
    if needs_time {
        let hour = tm.tm_hour as u32;
        out[pos] = b'0' + (hour / 10) as u8;
        out[pos + 1] = b'0' + (hour % 10) as u8;
        out[pos + 2] = b':';
        let minute = tm.tm_min as u32;
        out[pos + 3] = b'0' + (minute / 10) as u8;
        out[pos + 4] = b'0' + (minute % 10) as u8;
        if !no_secs {
            out[pos + 5] = b':';
            let second = tm.tm_sec as u32;
            out[pos + 6] = b'0' + (second / 10) as u8;
            out[pos + 7] = b'0' + (second % 10) as u8;
        }
    }

    for (idx, &byte) in out[..out_len].iter().enumerate() {
        // SAFETY: `maxsize > out_len`, so all output chars and the terminator
        // fit in the caller-provided wide buffer.
        unsafe { *s.add(idx) = byte as libc::wchar_t };
    }
    // SAFETY: see loop safety above.
    unsafe { *s.add(out_len) = 0 };
    Some(out_len)
}

#[inline]
unsafe fn write_wide_ascii(s: *mut libc::wchar_t, maxsize: usize, bytes: &[u8]) -> usize {
    if maxsize <= bytes.len() {
        return 0;
    }
    for (idx, &byte) in bytes.iter().enumerate() {
        // SAFETY: `maxsize > bytes.len()`, so all chars and the terminator fit.
        unsafe { *s.add(idx) = byte as libc::wchar_t };
    }
    // SAFETY: see loop safety above.
    unsafe { *s.add(bytes.len()) = 0 };
    bytes.len()
}

unsafe fn try_wcsftime_name_fast(
    s: *mut libc::wchar_t,
    maxsize: usize,
    format: &[u32],
    tm: *const libc::tm,
) -> Option<usize> {
    const WDAY_ABBR: [&[u8]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
    const WDAY_FULL: [&[u8]; 7] = [
        b"Sunday",
        b"Monday",
        b"Tuesday",
        b"Wednesday",
        b"Thursday",
        b"Friday",
        b"Saturday",
    ];
    const MON_ABBR: [&[u8]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    const MON_FULL: [&[u8]; 12] = [
        b"January",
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

    let mode = if wide_ascii_eq(format, b"%A") {
        b'A'
    } else if wide_ascii_eq(format, b"%a") {
        b'a'
    } else if wide_ascii_eq(format, b"%B") {
        b'B'
    } else if wide_ascii_eq(format, b"%b") || wide_ascii_eq(format, b"%h") {
        b'b'
    } else {
        return None;
    };

    // SAFETY: caller already checked `tm` is non-null; exact C-locale name
    // formats only need the scalar weekday/month fields below.
    let tm = unsafe { &*tm };
    let bytes: &[u8] = match mode {
        b'A' => {
            if (0..=6).contains(&tm.tm_wday) {
                WDAY_FULL[tm.tm_wday as usize]
            } else {
                b"?"
            }
        }
        b'a' => {
            if (0..=6).contains(&tm.tm_wday) {
                WDAY_ABBR[tm.tm_wday as usize]
            } else {
                b"?"
            }
        }
        b'B' => {
            if (0..=11).contains(&tm.tm_mon) {
                MON_FULL[tm.tm_mon as usize]
            } else {
                b"?"
            }
        }
        b'b' => {
            if (0..=11).contains(&tm.tm_mon) {
                MON_ABBR[tm.tm_mon as usize]
            } else {
                b"?"
            }
        }
        _ => unreachable!(),
    };

    Some(unsafe { write_wide_ascii(s, maxsize, bytes) })
}

/// Parse a wide string under the `strtod` grammar and write the x87 80-bit
/// extended result to `out` as ten bytes in memory order.
///
/// The wide side needs no scanning machinery of its own: [`wide_parse_float`] is
/// already generic over `T: Copy`, and `[u8; 10]` is `Copy`, so this is the same
/// bounded-scan-and-project path `wcstod` uses with a different payload. The
/// projection is one ASCII byte per wide character, which is why `consumed`
/// carries straight over to a wide-pointer offset.
///
/// See [`crate::stdlib_abi::strtold_into`] for why the value leaves through
/// memory rather than a return value.
///
/// # Safety
///
/// `nptr` must be NUL-terminated or NULL, `endptr` writable when non-NULL, and
/// `out` must address ten writable bytes.
pub unsafe extern "C" fn wcstold_into(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    out: *mut u8,
) {
    unsafe { wcstold_in(nptr, endptr, NumericLocale::current(), out) };
}

unsafe fn wcstold_in(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    locale: NumericLocale,
    out: *mut u8,
) {
    if nptr.is_null() {
        // SAFETY: the caller guarantees ten writable bytes.
        unsafe { core::ptr::write_bytes(out, 0, 10) };
        if !endptr.is_null() {
            // SAFETY: non-null by the branch, writable by contract.
            unsafe { *endptr = nptr as *mut libc::wchar_t };
        }
        return;
    }
    let rounding = RoundingMode::current();
    // SAFETY: bounded scan and projection over a valid wide string.
    let (parsed, consumed, _) = unsafe {
        wide_parse_float(
            nptr,
            locale,
            |ascii| crate::stdlib_abi::parse_float_c(ascii, BinaryFormat::X87, rounding),
            |_parsed, _prefix, range_error| range_error,
        )
    };
    let bytes = parsed.bits.to_le_bytes();
    // SAFETY: ten writable bytes by contract.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), out, 10) };
    if !endptr.is_null() {
        // SAFETY: `consumed` is bounded by the parsed prefix length.
        unsafe { *endptr = (nptr as *mut libc::wchar_t).add(consumed) };
    }
    crate::stdlib_abi::apply_float_status(parsed.status);
}

/// `wcstold` — wide string to `long double`, returned in ST(0).
///
/// A naked shim for the same reason [`crate::stdlib_abi::strtold`] is: on
/// x86-64 SysV a `long double` return lives in the x87 register stack, which
/// Rust cannot express. This previously returned `f64` from `wcstod` and left
/// ST(0) untouched, so a C caller read stale x87 state rather than a value.
///
/// # Safety
///
/// Same contract as C's `wcstold`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
#[unsafe(naked)]
pub unsafe extern "C" fn wcstold(_nptr: *const libc::wchar_t, _endptr: *mut *mut libc::wchar_t) {
    core::arch::naked_asm!(
        "sub rsp, 24",
        "mov rdx, rsp",
        "call {into}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        into = sym wcstold_into,
    )
}

/// `wcstold` where `long double` is not x87; see [`crate::stdlib_abi::strtold`].
#[cfg(not(target_arch = "x86_64"))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstold(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
) -> f64 {
    // SAFETY: ABI contract mirrors wcstod.
    unsafe { wcstod(nptr, endptr) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsftime(
    s: *mut libc::wchar_t,
    maxsize: usize,
    format: *const libc::wchar_t,
    tm: *const std::ffi::c_void,
) -> usize {
    if s.is_null() || format.is_null() || tm.is_null() || maxsize == 0 {
        return 0;
    }
    let maxsize = clamp_hardened_dst_wchars("wcsftime", s as usize, maxsize);
    if maxsize == 0 {
        return 0;
    }

    // SAFETY: format is non-null and scanned until NUL.
    let fmt_len = unsafe { wcslen(format as *const u32) };
    // SAFETY: bounded by measured format length.
    let fmt_slice = unsafe { std::slice::from_raw_parts(format as *const u32, fmt_len) };

    if !fmt_slice.contains(&('%' as u32)) {
        if fmt_len >= maxsize {
            return 0;
        }
        for i in 0..fmt_len {
            // SAFETY: format has fmt_len readable wide chars; s has room for
            // fmt_len chars plus NUL because fmt_len < maxsize.
            unsafe { *s.add(i) = *format.add(i) };
        }
        // SAFETY: fmt_len < maxsize.
        unsafe { *s.add(fmt_len) = 0 };
        return fmt_len;
    }

    if let Some(n) = unsafe { try_wcsftime_name_fast(s, maxsize, fmt_slice, tm as *const libc::tm) }
    {
        return n;
    }

    if let Some(n) =
        unsafe { try_wcsftime_numeric_fast(s, maxsize, fmt_slice, tm as *const libc::tm) }
    {
        return n;
    }

    // Transcode the wide format to a multibyte C-string. Stack buffer for the
    // common short format (wcsftime_survey showed two heap Vec allocations
    // dominated the path). Heap only for a >85-char format.
    const FMT_STACK: usize = 512;
    let fmt_budget = fmt_len.saturating_mul(6).saturating_add(1);
    let mut fmt_stack = [0u8; FMT_STACK];
    let mut fmt_heap: Vec<u8> = Vec::new();
    let use_fmt_stack = fmt_budget <= FMT_STACK;
    {
        let buf: &mut [u8] = if use_fmt_stack {
            &mut fmt_stack[..]
        } else {
            fmt_heap = vec![0u8; fmt_budget];
            &mut fmt_heap[..]
        };
        let mut w = 0usize;
        for &wc in fmt_slice {
            // ASCII fast path: an ASCII wchar narrows 1:1 to its byte.
            if wc < 0x80 && codec::ascii_compatible() {
                buf[w] = wc as u8;
                w += 1;
                continue;
            }
            let mut tmp = [0u8; 6];
            let Some(n) = codec::wctomb(wc, &mut tmp) else {
                // SAFETY: thread-local errno update.
                unsafe { set_abi_errno(libc::EILSEQ) };
                return 0;
            };
            buf[w..w + n].copy_from_slice(&tmp[..n]);
            w += n;
        }
        buf[w] = 0;
    }
    let fmt_ptr = if use_fmt_stack {
        fmt_stack.as_ptr()
    } else {
        fmt_heap.as_ptr()
    } as *const std::ffi::c_char;

    // Output buffer: try a stack buffer first; fall back to the conservative
    // `maxsize*6` heap budget only if the output would truncate and that budget
    // exceeds the stack.
    const OUT_STACK: usize = 1024;
    let out_budget = maxsize.saturating_mul(6).max(1);
    let mut out_stack = [0u8; OUT_STACK];
    let mut out_heap: Vec<u8>;
    let stack_cap = out_budget.min(OUT_STACK);
    // SAFETY: buffers are valid; time_abi::strftime enforces byte-capacity + NUL semantics.
    let mut out_len = unsafe {
        super::time_abi::strftime(
            out_stack.as_mut_ptr() as *mut std::ffi::c_char,
            stack_cap,
            fmt_ptr,
            tm as *const libc::tm,
        )
    };
    let out_ptr: *const u8 = if out_len > 0 {
        out_stack.as_ptr()
    } else if out_budget > OUT_STACK {
        // The stack may have been too small — retry with the full budget on the heap.
        out_heap = vec![0u8; out_budget];
        // SAFETY: heap buffer is valid for its length.
        out_len = unsafe {
            super::time_abi::strftime(
                out_heap.as_mut_ptr() as *mut std::ffi::c_char,
                out_heap.len(),
                fmt_ptr,
                tm as *const libc::tm,
            )
        };
        if out_len == 0 {
            return 0;
        }
        out_heap.as_ptr()
    } else {
        return 0;
    };
    // SAFETY: `out_ptr` is valid for `out_len` bytes (written by strftime).
    let out_mb = unsafe { std::slice::from_raw_parts(out_ptr, out_len) };

    let mut mb_i = 0usize;
    let mut wide_i = 0usize;
    while mb_i < out_len {
        if wide_i.saturating_add(1) >= maxsize {
            return 0;
        }
        // ASCII fast path: an ASCII output byte widens 1:1 to its codepoint.
        let b0 = out_mb[mb_i];
        if b0 < 0x80 && codec::ascii_compatible() {
            // SAFETY: `wide_i < maxsize` is enforced above.
            unsafe { *s.add(wide_i) = b0 as libc::wchar_t };
            wide_i += 1;
            mb_i += 1;
            continue;
        }
        match codec::mbtowc(&out_mb[mb_i..out_len]) {
            Some((wc, used)) => {
                // SAFETY: `wide_i < maxsize` is enforced above.
                unsafe { *s.add(wide_i) = wc as libc::wchar_t };
                wide_i += 1;
                mb_i += used;
            }
            None => {
                // SAFETY: thread-local errno update.
                unsafe { set_abi_errno(libc::EILSEQ) };
                return 0;
            }
        }
    }

    // SAFETY: `wide_i < maxsize` is enforced in the loop.
    unsafe { *s.add(wide_i) = 0 };
    wide_i
}

/// The active named collation and two wide strings as UTF-8, when an
/// LC_COLLATE with rules is active under a UTF-8 LC_CTYPE (the tables index
/// the locale's multibyte form). `None` falls back to code-point order.
unsafe fn named_wide_collation(
    s1: *const libc::wchar_t,
    s2: *const libc::wchar_t,
) -> Option<(
    frankenlibc_core::locale::collate::CollateTables<'static>,
    Vec<u8>,
    Vec<u8>,
)> {
    if s1.is_null()
        || s2.is_null()
        || !matches!(
            crate::locale_abi::active_charset(),
            crate::locale_abi::Charset::Utf8
        )
    {
        return None;
    }
    let tables = crate::locale_abi::named_collate()?;
    let utf8 = |s: *const libc::wchar_t| -> Option<Vec<u8>> {
        // SAFETY: wcscoll/wcsxfrm's contract: NUL-terminated wide strings.
        let len = unsafe { wcslen(s as *const u32) };
        let wide = unsafe { std::slice::from_raw_parts(s.cast::<u32>(), len) };
        let mut out = Vec::with_capacity(len);
        for &c in wide {
            let mut buf = [0u8; 4];
            out.extend_from_slice(char::from_u32(c)?.encode_utf8(&mut buf).as_bytes());
        }
        Some(out)
    };
    Some((tables, utf8(s1)?, utf8(s2)?))
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcscoll(s1: *const libc::wchar_t, s2: *const libc::wchar_t) -> c_int {
    // A named UTF-8 LC_COLLATE: the narrow strings' collation (the same
    // weights glibc applies to both forms).
    if let Some((tables, a, b)) = unsafe { named_wide_collation(s1, s2) } {
        return tables.compare(&a, &b);
    }
    // C/POSIX locale: collation order IS code-point order, so wcscoll == wcscmp.
    // Delegate to the wcscmp ABI (fused single-pass 128-byte-SIMD scan with early
    // exit) instead of the old 2× wcslen length scans + a separate
    // `wide_core::wcscmp` compare pass — that triple pass made wcscoll slower than
    // glibc wcscoll on equal strings. Mirrors the narrow strcoll -> strcmp fix
    // (string_abi.rs). `wcscmp` returns 0 on a NULL operand, matching the old guard.
    unsafe { wcscmp(s1 as *const u32, s2 as *const u32) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsxfrm(
    dest: *mut libc::wchar_t,
    src: *const libc::wchar_t,
    n: usize,
) -> usize {
    if src.is_null() {
        return 0;
    }
    let n = if dest.is_null() || n == 0 {
        n
    } else {
        clamp_hardened_dst_wchars("wcsxfrm", dest as usize, n)
    };

    // A named UTF-8 LC_COLLATE: strxfrm's sort key of the narrow string, one
    // key byte per wide char. Key bytes are nonzero and wchar_t compares
    // them in the same order, so wcscmp on these keys orders like wcscoll.
    // (glibc's wide keys hold other values; their order is the same.)
    if let Some((tables, key_src, _)) = unsafe { named_wide_collation(src, src) } {
        let key = tables.sort_key(&key_src);
        if !dest.is_null() && key.len() < n {
            for (i, &byte) in key.iter().enumerate() {
                // SAFETY: the caller provides `n` > key.len() wide chars at dest.
                unsafe { *dest.add(i) = libc::wchar_t::from(byte) };
            }
            // SAFETY: as above; index key.len() < n.
            unsafe { *dest.add(key.len()) = 0 };
        }
        return key.len();
    }

    // SAFETY: source string is scanned until NUL.
    let src_len = unsafe { wcslen(src as *const u32) };
    if dest.is_null() || n == 0 {
        return src_len;
    }

    // glibc fills up to `n` wide chars of the transform and writes a NUL ONLY
    // when it fits (`copy_len < n`); for `n <= src_len` the written prefix is
    // left UNTERMINATED (POSIX: contents are indeterminate once the return value
    // is >= n, but glibc is deterministic and the narrow strxfrm already matches
    // this). The previous code reserved n-1 and always terminated, diverging.
    let copy_len = src_len.min(n);
    // SAFETY: destination and source are caller-provided valid buffers for the requested range.
    unsafe {
        if copy_len > 0 {
            // Inline SIMD copy, not copy_nonoverlapping: in this crate (which defines the
            // no_mangle memcpy) a wide copy_nonoverlapping compiles to a slow naive loop
            // (~2 GB/s / up to 34x glibc at large len — the wide-copy-symbol trap).
            wide_copy_n(dest.cast::<u32>(), src.cast::<u32>(), copy_len);
        }
        if copy_len < n {
            *dest.add(copy_len) = 0;
        }
    }
    src_len
}

// ---------------------------------------------------------------------------
// wcpcpy  (GNU extension)
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcpcpy(dst: *mut u32, src: *const u32) -> *mut u32 {
    if dst.is_null() || src.is_null() {
        return dst;
    }

    // Strict-mode fast path (DEFAULT deployed): byte-identical to the strict unbounded
    // copy body — SIMD length scan + bulk copy through the terminator — returning the
    // end pointer `dst + len` (at the NUL), the wide stpcpy result. Skips the membrane
    // tax (wide analog of the wcscpy fast path, returning the end ptr).
    if runtime_policy::strict_passthrough_active() {
        // Fused single-pass copy-through-NUL (see wide_fused_copy); returns the end
        // pointer dst+len (the wide stpcpy result) from the length it already found —
        // no scan_w_string + interposed-memcpy round trip.
        return unsafe { dst.add(wide_fused_copy(dst, src)) };
    }

    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        dst as usize,
        0,
        true,
        known_remaining(dst as usize).is_none() && known_remaining(src as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 7, true);
        return std::ptr::null_mut();
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let src_bound = if repair {
        known_remaining(src as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let dst_bound = if repair {
        known_remaining(dst as usize).map(bytes_to_wchars)
    } else {
        None
    };

    // SAFETY: strict mode follows libc semantics; hardened mode bounds reads/writes.
    let (nul_offset, adverse) = unsafe {
        let (src_len, src_terminated) = scan_w_string(src, src_bound);
        let requested = src_len.saturating_add(1);
        if repair {
            match dst_bound {
                Some(0) => {
                    record_truncation("wcpcpy", requested, 0, dst as usize);
                    (0usize, true)
                }
                Some(limit) => {
                    let max_payload = limit.saturating_sub(1);
                    let copy_payload = src_len.min(max_payload);
                    if copy_payload > 0 {
                        std::ptr::copy_nonoverlapping(src, dst, copy_payload);
                    }
                    *dst.add(copy_payload) = 0;
                    let truncated = !src_terminated || copy_payload < src_len;
                    if truncated {
                        let address = if copy_payload < src_len {
                            dst as usize
                        } else {
                            src as usize
                        };
                        record_truncation("wcpcpy", requested, copy_payload, address);
                    }
                    (copy_payload, truncated)
                }
                None => {
                    let mut i = 0usize;
                    loop {
                        let ch = *src.add(i);
                        *dst.add(i) = ch;
                        if ch == 0 {
                            break (i, false);
                        }
                        i += 1;
                    }
                }
            }
        } else {
            let mut i = 0usize;
            loop {
                let ch = *src.add(i);
                *dst.add(i) = ch;
                if ch == 0 {
                    break (i, false);
                }
                i += 1;
            }
        }
    };

    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(7, nul_offset * 4),
        adverse,
    );
    // Return pointer to the NUL terminator in dst
    unsafe { dst.add(nul_offset) }
}

// ---------------------------------------------------------------------------
// wcpncpy  (GNU extension)
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcpncpy(dst: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    if dst.is_null() || src.is_null() || n == 0 {
        return dst;
    }

    // Strict-mode fast path (DEFAULT deployed): byte-identical to the strict body —
    // scan src (`src_bound==None`), copy `min(len,n)`, NUL-pad the remainder, return
    // the end pointer (first NUL, or dst+n). Skips the membrane tax (wide stpncpy).
    if runtime_policy::strict_passthrough_active() {
        // Fused single-pass scan+copy+pad; returns min(strlen,n) = the wcpncpy end offset
        // (dst+ret is the first NUL, or dst+n if truncated). Replaces the scan_w_string +
        // wide_copy_n two-pass. Byte-identical; measured 1.12-1.43x (wcsncpy_fused_ab).
        return unsafe { dst.add(wide_fused_copy_n(dst, src, n)) };
    }

    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        dst as usize,
        n.saturating_mul(4),
        true,
        known_remaining(dst as usize).is_none() && known_remaining(src as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 7, true);
        return std::ptr::null_mut();
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let src_bound = if repair {
        known_remaining(src as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let dst_bound = if repair {
        known_remaining(dst as usize).map(bytes_to_wchars)
    } else {
        None
    };

    // SAFETY: strict mode follows libc semantics; hardened mode bounds both src and dst.
    let (end_offset, written_wchars, adverse) = unsafe {
        let mut adverse = false;
        let max_copy = if let Some(limit) = dst_bound.filter(|_| repair) {
            if n > limit {
                adverse = true;
                record_truncation("wcpncpy", n, limit, dst as usize);
            }
            limit.min(n)
        } else {
            n
        };
        let (src_len, src_terminated) = scan_w_string(src, src_bound);
        if repair && !src_terminated && src_bound.is_some_and(|b| b < max_copy) {
            adverse = true;
        }
        let copy_len = src_len.min(max_copy);

        if copy_len > 0 {
            std::ptr::copy_nonoverlapping(src, dst, copy_len);
        }

        // Pad remainder up to `max_copy` with NULs
        if copy_len < max_copy {
            for i in copy_len..max_copy {
                *dst.add(i) = 0;
            }
            (copy_len, max_copy, adverse) // return pointer to first NUL
        } else {
            (max_copy, max_copy, adverse) // filled max_copy, return dst+max_copy
        }
    };

    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(7, written_wchars.saturating_mul(4)),
        adverse,
    );
    unsafe { dst.add(end_offset) }
}

// ---------------------------------------------------------------------------
// wcscasecmp  (GNU extension)
// ---------------------------------------------------------------------------

/// Simple ASCII case-fold for wide characters (A-Z → a-z).
#[inline]
fn abi_towlower(c: u32) -> u32 {
    if (0x41..=0x5A).contains(&c) {
        c + 0x20
    } else {
        c
    }
}

/// Branchless SIMD ASCII lowercase over 8 `u32` (wchar_t) lanes — folds only
/// `'A'..='Z'` to `'a'..='z'` (C/POSIX-locale `towlower`, matching
/// [`abi_towlower`]). SIMD lanes are independent, so the per-lane range test
/// `(0x41 <= v <= 0x5A)` needs no borrow-safety guard (unlike the narrow SWAR
/// case-fold): a mask selects `0x20` to add.
#[inline(always)]
fn wide_ascii_lower_simd(v: Simd<u32, 8>) -> Simd<u32, 8> {
    let is_upper = v.simd_ge(Simd::splat(0x41)) & v.simd_le(Simd::splat(0x5A));
    is_upper.select(v + Simd::splat(0x20), v)
}

/// Fused portable-SIMD wide case-insensitive compare: 8 `u32` lanes per 32-byte
/// window, ASCII-folded. `bound` in elements. Returns `(result, span, hit_limit)`
/// where `result` is the folded-codepoint difference `towlower(a)-towlower(b)` at
/// the first folded-differing element or NUL-stop (matching glibc's wint_t
/// arithmetic, not a bare sign). Equal-folded-and-NUL-free windows advance 8;
/// others resolve element-wise (identical to the scalar [`abi_towlower`] loop).
/// Dual-pointer reads are page-cross guarded like [`scan_wcscmp_simd`].
unsafe fn scan_wcscasecmp_simd(
    s1: *const u32,
    s2: *const u32,
    bound: usize,
) -> (c_int, usize, bool) {
    const WLANES: usize = 8;
    let zv = Simd::<u32, WLANES>::splat(0);
    let mut i = 0usize;
    loop {
        if i + WLANES <= bound
            && wide32_read_within_page(s1.wrapping_add(i) as usize)
            && wide32_read_within_page(s2.wrapping_add(i) as usize)
        {
            // SAFETY: both 32-byte reads stay within their pages and within bound.
            let va = Simd::<u32, WLANES>::from_array(unsafe {
                core::ptr::read(s1.add(i).cast::<[u32; WLANES]>())
            });
            let vb = Simd::<u32, WLANES>::from_array(unsafe {
                core::ptr::read(s2.add(i).cast::<[u32; WLANES]>())
            });
            if wide_ascii_lower_simd(va) == wide_ascii_lower_simd(vb) && !va.simd_eq(zv).any() {
                i += WLANES;
                continue;
            }
            for j in 0..WLANES {
                // SAFETY: i+j < bound.
                let raw = unsafe { *s1.add(i + j) };
                let a = abi_towlower(raw);
                let b = abi_towlower(unsafe { *s2.add(i + j) });
                if a != b || raw == 0 {
                    return (a.wrapping_sub(b) as i32, i + j + 1, false);
                }
            }
            i += WLANES; // defensive: a flagged window always returns above.
            continue;
        }
        if i >= bound {
            return (0, bound, true);
        }
        // SAFETY: i < bound.
        let raw = unsafe { *s1.add(i) };
        let a = abi_towlower(raw);
        let b = abi_towlower(unsafe { *s2.add(i) });
        if a != b || raw == 0 {
            return (a.wrapping_sub(b) as i32, i + 1, false);
        }
        i += 1;
    }
}

/// Benchmark/test hook for [`scan_wcscasecmp_simd`]. Not part of the public ABI.
///
/// # Safety
/// `s1`/`s2` must be NUL-terminated, or valid for `bound` elements.
#[doc(hidden)]
pub unsafe fn bench_scan_wcscasecmp_simd(s1: *const u32, s2: *const u32, bound: usize) -> c_int {
    unsafe { scan_wcscasecmp_simd(s1, s2, bound).0 }
}

/// Compare using one immutable LC_CTYPE snapshot. ASCII folding is valid for
/// the C locale only: even ASCII `I` has a different lowercase in Turkish.
/// Other locales use their complete wide mapping, stopping at the first NUL
/// or requested bound without reading a later page.
unsafe fn scan_wcscasecmp_in(
    s1: *const u32,
    s2: *const u32,
    bound: usize,
    ctype: crate::locale_abi::WideCtype,
) -> (c_int, usize, bool) {
    if matches!(ctype, crate::locale_abi::WideCtype::Ascii) {
        // SAFETY: the same bounded/NUL-terminated input contract applies.
        return unsafe { scan_wcscasecmp_simd(s1, s2, bound) };
    }
    let mut i = 0;
    while i < bound {
        // SAFETY: callers supply readable strings through the first NUL, or
        // `bound` readable elements. No lookahead spans a terminator.
        let (raw, other) = unsafe { (*s1.add(i), *s2.add(i)) };
        let left = wide_lower_in(ctype, raw);
        let right = wide_lower_in(ctype, other);
        i += 1;
        if left != right || raw == 0 {
            return (left.wrapping_sub(right) as c_int, i, false);
        }
    }
    (0, bound, true)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcscasecmp(s1: *const u32, s2: *const u32) -> c_int {
    // SAFETY: this is the public string contract with the current LC_CTYPE.
    unsafe { wcscasecmp_in(s1, s2, crate::locale_abi::wide_ctype()) }
}

#[inline]
unsafe fn wcscasecmp_in(
    s1: *const u32,
    s2: *const u32,
    ctype: crate::locale_abi::WideCtype,
) -> c_int {
    if s1.is_null() || s2.is_null() {
        return 0;
    }

    // Strict-mode fast path (DEFAULT deployed): strict passthrough has
    // `cmp_bound == None`, so this is byte-identical to the strict full path
    // (a scan with no limit); skips the decide + observe tax.
    if runtime_policy::strict_passthrough_active() {
        let (r, _span, _hit) = unsafe { scan_wcscasecmp_in(s1, s2, usize::MAX, ctype) };
        return r;
    }

    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        s1 as usize,
        0,
        false,
        known_remaining(s1 as usize).is_none() && known_remaining(s2 as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 6, true);
        return 0;
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let lhs_bound = if repair {
        known_remaining(s1 as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let rhs_bound = if repair {
        known_remaining(s2 as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let cmp_bound = match (lhs_bound, rhs_bound) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    // `cmp_bound == None` means no limit. Any hit-limit is the membrane
    // bound, so it maps directly to `adverse` in every locale.
    let (result, adverse, span) = unsafe {
        let (r, span, hit_limit) =
            scan_wcscasecmp_in(s1, s2, cmp_bound.unwrap_or(usize::MAX), ctype);
        (r, hit_limit, span)
    };

    if adverse {
        record_truncation(
            "wcscasecmp",
            cmp_bound.unwrap_or(span),
            span,
            bound_causing_address(s1 as usize, lhs_bound, Some(s2 as usize), rhs_bound),
        );
    }
    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(7, span * 4),
        adverse,
    );
    result
}

// ---------------------------------------------------------------------------
// wcsncasecmp  (GNU extension)
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsncasecmp(s1: *const u32, s2: *const u32, n: usize) -> c_int {
    // SAFETY: this is the public bounded string contract and current locale.
    unsafe { wcsncasecmp_in(s1, s2, n, crate::locale_abi::wide_ctype()) }
}

#[inline]
unsafe fn wcsncasecmp_in(
    s1: *const u32,
    s2: *const u32,
    n: usize,
    ctype: crate::locale_abi::WideCtype,
) -> c_int {
    if s1.is_null() || s2.is_null() || n == 0 {
        return 0;
    }

    // Strict-mode fast path (DEFAULT deployed): strict passthrough has no membrane
    // clamp (`cmp_bound == Some(n)`, `adverse` false), byte-identical to the strict
    // full path (locale-aware compare bounded by `n`); skips the decide +
    // observe tax.
    if runtime_policy::strict_passthrough_active() {
        let (r, _span, _hit) = unsafe { scan_wcscasecmp_in(s1, s2, n, ctype) };
        return r;
    }

    let lhs_rem_bytes = known_remaining(s1 as usize);
    let rhs_rem_bytes = known_remaining(s2 as usize);
    let req_bytes = n.saturating_mul(4);
    let decision_bytes = match (lhs_rem_bytes, rhs_rem_bytes) {
        (Some(a), Some(b)) => a.min(b).min(req_bytes),
        (Some(a), None) => a.min(req_bytes),
        (None, Some(b)) => b.min(req_bytes),
        (None, None) => req_bytes.min(WIDE_SCAN_PAGE),
    };
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        s1 as usize,
        decision_bytes,
        false,
        lhs_rem_bytes.is_none() && rhs_rem_bytes.is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::StringMemory, decision.profile, 6, true);
        return 0;
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let lhs_bound = if repair {
        known_remaining(s1 as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let rhs_bound = if repair {
        known_remaining(s2 as usize).map(bytes_to_wchars)
    } else {
        None
    };
    let cmp_bound = match (lhs_bound, rhs_bound) {
        (Some(a), Some(b)) => Some(a.min(b).min(n)),
        (Some(a), None) => Some(a.min(n)),
        (None, Some(b)) => Some(b.min(n)),
        (None, None) => Some(n),
    };

    // `cmp_bound` is always Some here. `adverse` only when the limit is reached
    // before n (a membrane clamp), matching the old scalar loop exactly.
    let limit = cmp_bound.expect("wcsncasecmp cmp_bound is always Some");
    let (result, adverse, span) = unsafe {
        let (r, span, hit_limit) = scan_wcscasecmp_in(s1, s2, limit, ctype);
        (r, hit_limit && limit < n, span)
    };

    if adverse {
        record_truncation(
            "wcsncasecmp",
            cmp_bound.unwrap_or(span),
            span,
            bound_causing_address(s1 as usize, lhs_bound, Some(s2 as usize), rhs_bound),
        );
    }
    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(7, span * 4),
        adverse,
    );
    result
}

// ---------------------------------------------------------------------------
// wmemrchr  (GNU extension)
// ---------------------------------------------------------------------------

#[inline(never)]
unsafe extern "C" fn wmemrchr_strict(s: *const u32, c: u32, n: usize) -> *mut u32 {
    unsafe {
        let slice = std::slice::from_raw_parts(s, n);
        match frankenlibc_core::string::wide::wmemrchr(slice, c, n) {
            Some(i) => s.add(i) as *mut u32,
            None => std::ptr::null_mut(),
        }
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wmemrchr(s: *const u32, c: u32, n: usize) -> *mut u32 {
    if n == 0 || s.is_null() {
        return std::ptr::null_mut();
    }

    // Strict-mode fast path (DEFAULT deployed): sibling tail-call keeps
    // `wmemrchr` 0-push frameless instead of renting the validating frame.
    if runtime_policy::strict_passthrough_active() {
        return unsafe { wmemrchr_strict(s, c, n) };
    }

    unsafe { wmemrchr_validating(s, c, n) }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn wmemrchr_validating(s: *const u32, c: u32, n: usize) -> *mut u32 {
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::StringMemory,
        s as usize,
        n.saturating_mul(4),
        false,
        known_remaining(s as usize).is_none(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(
            ApiFamily::StringMemory,
            decision.profile,
            runtime_policy::scaled_cost(6, n.saturating_mul(4)),
            true,
        );
        return std::ptr::null_mut();
    }

    let repair = repair_enabled(mode.heals_enabled(), decision.action);
    let mut scan_len = n;
    let mut clamped = false;

    if repair {
        let s_rem = known_remaining(s as usize)
            .map(bytes_to_wchars)
            .unwrap_or(usize::MAX);
        if n > s_rem {
            scan_len = s_rem;
            clamped = true;
            record_truncation("wmemrchr", n, s_rem, s as usize);
        }
    }

    let result = unsafe {
        let slice = std::slice::from_raw_parts(s, scan_len);
        match frankenlibc_core::string::wide::wmemrchr(slice, c, scan_len) {
            Some(i) => s.add(i) as *mut u32,
            None => std::ptr::null_mut(),
        }
    };

    runtime_policy::observe(
        ApiFamily::StringMemory,
        decision.profile,
        runtime_policy::scaled_cost(6, scan_len * 4),
        clamped,
    );
    result
}

// ===========================================================================
// Locale-aware wide character _l variants
// ===========================================================================

/// Wide character type descriptor used by wctype/iswctype.
/// We encode POSIX character classes as small integers.
type WctypeT = usize;

/// Wide character transformation descriptor (matches glibc c_ulong).
type WctransT = std::ffi::c_ulong;

/// `wctype_l` — get wide character class by name (locale variant).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wctype_l(name: *const u8, _locale: *mut std::ffi::c_void) -> WctypeT {
    unsafe { wctype(name) }
}

/// `wctype` — get wide character class by name.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wctype(name: *const u8) -> WctypeT {
    let Some(name) = (unsafe { bounded_cstr_bytes(name) }) else {
        return 0;
    };
    match name {
        b"alnum" => 1,
        b"alpha" => 2,
        b"blank" => 3,
        b"cntrl" => 4,
        b"digit" => 5,
        b"graph" => 6,
        b"lower" => 7,
        b"print" => 8,
        b"punct" => 9,
        b"space" => 10,
        b"upper" => 11,
        b"xdigit" => 12,
        _ => 0,
    }
}

/// `iswctype_l` — test wide character classification (locale variant).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswctype_l(wc: u32, desc: WctypeT, locale: *mut std::ffi::c_void) -> i32 {
    // Descriptors name the same twelve standard classes in every locale;
    // their membership comes from the supplied object's LC_CTYPE tables.
    match desc {
        1 => unsafe { iswalnum_l(wc, locale) },
        2 => unsafe { iswalpha_l(wc, locale) },
        3 => unsafe { iswblank_l(wc, locale) },
        4 => unsafe { iswcntrl_l(wc, locale) },
        5 => unsafe { iswdigit_l(wc, locale) },
        6 => unsafe { iswgraph_l(wc, locale) },
        7 => unsafe { iswlower_l(wc, locale) },
        8 => unsafe { iswprint_l(wc, locale) },
        9 => unsafe { iswpunct_l(wc, locale) },
        10 => unsafe { iswspace_l(wc, locale) },
        11 => unsafe { iswupper_l(wc, locale) },
        12 => unsafe { iswxdigit_l(wc, locale) },
        _ => 0,
    }
}

/// `iswctype` — test wide character classification.
///
/// Dispatches to the matching `iswX` routine so non-ASCII codepoints get the
/// same treatment as direct calls. The previous implementation restricted
/// classification to ASCII, which broke programs that asked
/// `iswctype(wctype("alpha"), 0x4E00)` for CJK or other non-Latin letters.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswctype(wc: u32, desc: WctypeT) -> i32 {
    match desc {
        1 => unsafe { iswalnum(wc) },
        2 => unsafe { iswalpha(wc) },
        3 => unsafe { iswblank(wc) },
        4 => unsafe { iswcntrl(wc) },
        5 => unsafe { iswdigit(wc) },
        6 => unsafe { iswgraph(wc) },
        7 => unsafe { iswlower(wc) },
        8 => unsafe { iswprint(wc) },
        9 => unsafe { iswpunct(wc) },
        10 => unsafe { iswspace(wc) },
        11 => unsafe { iswupper(wc) },
        12 => unsafe { iswxdigit(wc) },
        _ => 0,
    }
}

/// `towupper_l` — convert wide character to uppercase (locale variant).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn towupper_l(wc: u32, locale: *mut std::ffi::c_void) -> u32 {
    wide_upper_in(crate::locale_abi::handle_wide_ctype(locale), wc)
}

/// `towlower_l` — convert wide character to lowercase (locale variant).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn towlower_l(wc: u32, locale: *mut std::ffi::c_void) -> u32 {
    wide_lower_in(crate::locale_abi::handle_wide_ctype(locale), wc)
}

// ===========================================================================
// Wide string locale-aware _l variants (C locale passthrough)
// ===========================================================================

/// `wcscoll_l` — locale-aware wide string comparison.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcscoll_l(
    s1: *const libc::wchar_t,
    s2: *const libc::wchar_t,
    locale: *mut c_void,
) -> c_int {
    crate::locale_abi::with_locale(locale, || unsafe { wcscoll(s1, s2) })
}

/// `wcsxfrm_l` — locale-aware wide string transformation.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsxfrm_l(
    dest: *mut libc::wchar_t,
    src: *const libc::wchar_t,
    n: usize,
    locale: *mut c_void,
) -> usize {
    crate::locale_abi::with_locale(locale, || unsafe { wcsxfrm(dest, src, n) })
}

/// `wcsftime_l` — locale-aware wide string strftime.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsftime_l(
    s: *mut libc::wchar_t,
    maxsize: usize,
    format: *const libc::wchar_t,
    tm: *const c_void,
    locale: *mut c_void,
) -> usize {
    crate::locale_abi::with_locale(locale, || unsafe { wcsftime(s, maxsize, format, tm) })
}

/// `wcstol_l` — locale-aware wide string to long.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstol_l(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    locale: *mut c_void,
) -> c_long {
    // SAFETY: forward the public pointers and explicit locale to the shared body.
    unsafe { wcstol_l_with_binary_prefix(nptr, endptr, base, locale, false) }
}

/// Explicit-locale signed body shared by legacy and C23 exports.
///
/// # Safety
/// The caller supplies the same string/endptr and locale contracts as wcstol_l.
pub(crate) unsafe fn wcstol_l_with_binary_prefix(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    locale: *mut c_void,
    allow_binary_prefix: bool,
) -> c_long {
    let Some(locale) = NumericLocale::for_handle(locale) else {
        // SAFETY: errno is thread-local; a non-null endptr is writable by contract.
        unsafe {
            set_abi_errno(libc::EINVAL);
            if !endptr.is_null() {
                *endptr = nptr.cast_mut();
            }
        }
        return 0;
    };
    // SAFETY: the snapshot is independent of the caller's ambient locale, and
    // the shared parser retains the original pointer and prefix contracts.
    unsafe { wcstol_in(nptr, endptr, base, allow_binary_prefix, locale) }
}

/// `wcstoul_l` — locale-aware wide string to unsigned long.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoul_l(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    locale: *mut c_void,
) -> c_ulong {
    // SAFETY: forward the original pointers and explicit locale.
    unsafe { wcstoul_l_with_binary_prefix(nptr, endptr, base, locale, false) }
}

/// Explicit-locale unsigned body shared by legacy and C23 exports.
///
/// # Safety
/// The caller supplies the same string/endptr and locale contracts as wcstoul_l.
pub(crate) unsafe fn wcstoul_l_with_binary_prefix(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    locale: *mut c_void,
    allow_binary_prefix: bool,
) -> c_ulong {
    let Some(locale) = NumericLocale::for_handle(locale) else {
        // SAFETY: errno is thread-local; a non-null endptr is writable by contract.
        unsafe {
            set_abi_errno(libc::EINVAL);
            if !endptr.is_null() {
                *endptr = nptr.cast_mut();
            }
        }
        return 0;
    };
    // SAFETY: preserve the original pointer and binary-prefix contracts.
    unsafe { wcstoul_in(nptr, endptr, base, allow_binary_prefix, locale) }
}

/// `wcstoll_l` — locale-aware wide string to long long.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoll_l(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    locale: *mut c_void,
) -> c_longlong {
    // SAFETY: Linux LP64 long and long long share the return representation.
    unsafe { wcstol_l(nptr, endptr, base, locale) as c_longlong }
}

/// `wcstoull_l` — locale-aware wide string to unsigned long long.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoull_l(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    locale: *mut c_void,
) -> c_ulonglong {
    // SAFETY: Linux LP64 unsigned long and long long share the representation.
    unsafe { wcstoul_l(nptr, endptr, base, locale) as c_ulonglong }
}

/// `wcstof_l` — locale-aware wide string to float.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof_l(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    locale: *mut c_void,
) -> f32 {
    let Some(locale) = NumericLocale::for_handle(locale) else {
        unsafe { set_abi_errno(libc::EINVAL) };
        if !endptr.is_null() {
            unsafe { *endptr = nptr.cast_mut() };
        }
        return 0.0;
    };
    unsafe { wcstof_in(nptr, endptr, locale) }
}

/// `wcstod_l` — locale-aware wide string to double.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstod_l(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    locale: *mut c_void,
) -> f64 {
    let Some(locale) = NumericLocale::for_handle(locale) else {
        unsafe { set_abi_errno(libc::EINVAL) };
        if !endptr.is_null() {
            unsafe { *endptr = nptr.cast_mut() };
        }
        return 0.0;
    };
    unsafe { wcstod_in(nptr, endptr, locale) }
}

/// Memory-returning form of `wcstold_l` used by x87 ABI shims.
///
/// # Safety
///
/// The input and end-pointer requirements are those of `wcstold_l`; `out`
/// addresses ten writable bytes.
pub unsafe extern "C" fn wcstold_l_into(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    locale: *mut c_void,
    out: *mut u8,
) {
    let Some(locale) = NumericLocale::for_handle(locale) else {
        unsafe { set_abi_errno(libc::EINVAL) };
        unsafe { core::ptr::write_bytes(out, 0, 10) };
        if !endptr.is_null() {
            unsafe { *endptr = nptr.cast_mut() };
        }
        return;
    };
    unsafe { wcstold_in(nptr, endptr, locale, out) };
}

/// `wcstold_l` — locale-aware wide string to `long double`, returned in ST(0).
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
#[unsafe(naked)]
pub unsafe extern "C" fn wcstold_l(
    _nptr: *const libc::wchar_t,
    _endptr: *mut *mut libc::wchar_t,
    _locale: *mut c_void,
) {
    // Keep the locale in RDX and pass the output slot as the fourth argument.
    core::arch::naked_asm!(
        "sub rsp, 24",
        "mov rcx, rsp",
        "call {into}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        into = sym wcstold_l_into,
    )
}

/// `wcstold_l` where `long double` is not x87; see [`crate::stdlib_abi::strtold`].
#[cfg(not(target_arch = "x86_64"))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstold_l(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    locale: *mut c_void,
) -> f64 {
    unsafe { wcstod_l(nptr, endptr, locale) }
}

// ===========================================================================
// Multibyte — mbsinit, mbrlen, mbsnrtowcs, wcsnrtombs
// ===========================================================================

/// `mbsinit` — test initial shift state.
/// Returns nonzero iff `ps` is in the initial conversion state (or is NULL).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mbsinit(ps: *const c_void) -> c_int {
    if ps.is_null() {
        return 1;
    }
    // UTF-8 itself is stateless, but FrankenLibC's restartable converters DO
    // accumulate cross-call state in `*ps`: mbrtowc stores a pending partial
    // multibyte prefix as a leading count byte at offset 0 (0 = none), and
    // mbrtoc16/c16rtomb store a pending UTF-16 high surrogate as a u16 in bytes
    // [6..8] (0 = none). glibc's mbsinit returns 0 ("not initial") whenever a
    // conversion is mid-sequence, so we must too — returning 1 unconditionally
    // was wrong and broke callers probing for incomplete input. bd-28s12s.
    // SAFETY: ps is a valid mbstate_t (>= 8 bytes) per the C contract.
    let raw = unsafe { (ps as *const u8).cast::<[u8; 8]>().read_unaligned() };
    let partial_pending = raw[0] != 0;
    let surrogate_pending = raw[6] != 0 || raw[7] != 0;
    if partial_pending || surrogate_pending {
        0
    } else {
        1
    }
}

/// `mbrlen` — determine number of bytes in next multibyte character.
/// Wraps `mbrtowc` with NULL destination.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mbrlen(s: *const c_char, n: usize, ps: *mut c_void) -> usize {
    if ps.is_null() {
        return with_implicit_mbstate(MultibyteState::Length, |state| {
            // SAFETY: state is mbrlen's own live internal conversion state.
            unsafe { mbrtowc(std::ptr::null_mut(), s, n, state) }
        });
    }
    unsafe { mbrtowc(std::ptr::null_mut(), s, n, ps) }
}

/// `mbsnrtowcs` — convert multibyte string to wide string (bounded source).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mbsnrtowcs(
    dst: *mut libc::wchar_t,
    src: *mut *const c_char,
    nms: usize,
    len: usize,
    ps: *mut c_void,
) -> usize {
    if src.is_null() || unsafe { (*src).is_null() } {
        return 0;
    }
    if ps.is_null() {
        return with_implicit_mbstate(MultibyteState::BoundedString, |state| {
            // SAFETY: the string converter must not borrow mbrtowc's implicit
            // state for its internal scalar calls. All buffers remain caller-owned.
            unsafe { mbsnrtowcs(dst, src, nms, len, state) }
        });
    }
    if dst.is_null() {
        // Sizing must leave both the caller's source and conversion state
        // unchanged, including a pending prefix. Decode using private copies
        // rather than restoring caller memory after the conversion.
        // SAFETY: src and ps are live caller objects; mbstate_t occupies eight
        // bytes on the supported ABI. The copies outlive the entire decoder.
        let mut source = unsafe { *src };
        let mut state = unsafe { ps.cast::<[u8; 8]>().read_unaligned() };
        // SAFETY: private pointer/state storage is valid and the source window
        // has the same validity required by the public entrypoint.
        return unsafe {
            mbsnrtowcs_convert(dst, &mut source, nms, len, state.as_mut_ptr().cast())
        };
    }
    let len = clamp_hardened_dst_wchars("mbsnrtowcs", dst as usize, len);
    // SAFETY: source, destination and explicit state meet the caller contract.
    unsafe { mbsnrtowcs_convert(dst, src, nms, len, ps) }
}

/// Decode with writable source/state cursors. The ABI wrapper snapshots these
/// cursors for count-only calls; write calls retain the streaming postconditions.
///
/// # Safety
/// `src` and non-null `ps` must be live writable objects. Strict or untracked
/// input must provide the readable window; hardened tracked input is bounded by
/// its allocation. A non-null `dst` must contain `len` writable wide chars.
unsafe fn mbsnrtowcs_convert(
    dst: *mut libc::wchar_t,
    src: *mut *const c_char,
    nms: usize,
    len: usize,
    ps: *mut c_void,
) -> usize {
    if nms == 0 || (!dst.is_null() && len == 0) {
        return 0;
    }
    // SAFETY: src is a live pointer cursor supplied by the ABI wrapper.
    let mut s = unsafe { *src };
    // The requested byte limit is not proof that a tracked source is readable.
    // Bound both SIMD lookahead and scalar partial-sequence reads before either
    // path touches the source. Strict mode retains its ordinary caller contract.
    let (nms, source_clamped) =
        if runtime_policy::strict_passthrough_active() || !runtime_policy::mode().heals_enabled() {
            (nms, false)
        } else {
            match known_remaining(s as usize) {
                Some(remaining) if remaining < nms => {
                    global_healing_policy().record(
                        "wide_string",
                        "mbsnrtowcs",
                        &HealingAction::ClampSize {
                            requested: nms,
                            clamped: remaining,
                        },
                        RepairLogContext::new(0, Some(s as usize)),
                    );
                    (remaining, true)
                }
                _ => (nms, false),
            }
        };
    let mut written = 0usize;
    let mut consumed = 0usize;
    // The SIMD ASCII fast path is valid only from an INITIAL conversion state.
    // If a partial multibyte sequence is pending (from an earlier nms-truncated
    // call), the next byte must be a continuation (>= 0x80); an ASCII byte there
    // is EILSEQ, which only the scalar `mbrtowc` detects. Both the caller's
    // state and this function's internal state have a zero count when initial.
    // After any complete character the state returns to initial.
    // SAFETY: when non-null, `ps` is a valid `mbstate_t` (>= 8 bytes) per the C
    // contract, so byte 0 (the mbrtowc partial count) is readable.
    let mut state_initial = unsafe { *(ps as *const u8) == 0 };

    while consumed < nms && (dst.is_null() || written < len) {
        let remaining = nms - consumed;

        // SIMD-widen the leading ASCII run (each byte 0x01..=0x7F is exactly one
        // wide char), bounded by the nms window and destination capacity. This
        // bypasses the per-character ABI `mbrtowc` (membrane + state machinery)
        // for ASCII, which dominates real text. Byte-for-byte identical: only
        // bytes < 0x80 are consumed, which `mbrtowc` maps 1:1 to the same
        // codepoint, and the run stops at the first NUL / multibyte lead so every
        // terminator / multibyte / error case stays in the scalar step below.
        if state_initial {
            // Clamp the SIMD/mbtowc lookahead window to the remainder of `s`'s
            // current 4 KiB page (as well as `remaining`). POSIX guarantees
            // `mbsnrtowcs` stops at the first NUL or EILSEQ without reading
            // beyond it; constructing a slice spanning `remaining` bytes when
            // `nms` exceeds the string's length lets SIMD loads cross into a
            // trailing PROT_NONE guard page (and also handles `nms > isize::MAX`
            // without a separate clamp since `page_rem <= 4096`).
            let page_rem = WIDE_SCAN_PAGE - ((s as usize) & (WIDE_SCAN_PAGE - 1));
            let window_bytes = remaining.min(page_rem);
            // SAFETY: `s` points to at least 1 readable byte in its mapped page
            // (`consumed < nms`), so `window_bytes <= page_rem` stays strictly
            // inside that mapped page and never crosses a trailing guard page.
            let src_window = unsafe { std::slice::from_raw_parts(s as *const u8, window_bytes) };
            // (chars consumed, bytes consumed) — equal for the ASCII-only write
            // path, distinct for the count path which also fast-forwards contiguous
            // multibyte runs.
            let (chars, bytes) = if dst.is_null() {
                // Count mode: SIMD-count the leading ASCII run within the nms window;
                // the scalar `mbrtowc` below resolves NUL / MB_INCOMPLETE / EILSEQ
                // and any sequence straddling the nms or page boundary.
                codec::mbs_decoded_len_prefix(src_window)
            } else {
                // Size `dst_window` strictly to the leading ASCII run we are actually
                // about to write so `from_raw_parts_mut` never forms an oversized
                // `&mut [u32]` past a small caller buffer when `len == usize::MAX`.
                let ascii_len = codec::mbs_decoded_len_prefix(src_window).0;
                let dst_cap = (len - written).min(ascii_len);
                if dst_cap > 0 {
                    // SAFETY: `dst_cap <= ascii_len` and `written + dst_cap <= len`,
                    // so every element in `dst_window` is written by `mbs_decode_prefix`.
                    let dst_window = unsafe {
                        std::slice::from_raw_parts_mut(dst.add(written) as *mut u32, dst_cap)
                    };
                    codec::mbs_decode_prefix(dst_window, &src_window[..dst_cap])
                } else {
                    (0, 0)
                }
            };
            if chars > 0 {
                consumed += bytes;
                written += chars;
                s = unsafe { s.add(bytes) };
                continue;
            }
            // The SIMD prefix made no progress ⇒ an isolated multibyte char / NUL /
            // an nms- or page-boundary sequence. Fast-path the common complete-char
            // case through the inlinable core `mbtowc` instead of the exported
            // extern "C" `mbrtowc` (a PLT call that never inlines + re-runs the
            // null/ASCII guards) — this is the interleaved-text ("café") hot path,
            // where the scalar step is hit once per lone accent. NUL, an
            // nms-truncated or page-straddling sequence, and EILSEQ all fall
            // through to `mbrtowc` below (which reads byte-by-byte through
            // `read_bounded_window`) for their exact contract.
            let b0 = unsafe { *(s as *const u8) };
            if b0 != 0 {
                // SAFETY: `window_bytes <= page_rem` stays inside `s`'s mapped page.
                let win =
                    unsafe { std::slice::from_raw_parts(s as *const u8, window_bytes.min(6)) };
                if let Some((wc, used)) = codec::mbtowc(win) {
                    if !dst.is_null() {
                        // SAFETY: the loop guard guarantees `written < len` in write mode.
                        unsafe { *dst.add(written) = wc as libc::wchar_t };
                    }
                    written += 1;
                    consumed += used;
                    s = unsafe { s.add(used) };
                    continue;
                }
            }
        }

        let mut wc: libc::wchar_t = 0;
        let ret = unsafe { mbrtowc(&mut wc, s, remaining, ps) };
        match ret {
            0 => {
                // null character
                if !dst.is_null() {
                    unsafe { *dst.add(written) = 0 };
                }
                unsafe { *src = std::ptr::null() };
                return written;
            }
            // Error sentinels are not byte counts, even when nms is SIZE_MAX.
            r if r < usize::MAX - 1 && r <= remaining => {
                if !dst.is_null() {
                    unsafe { *dst.add(written) = wc };
                }
                written += 1;
                consumed += r;
                s = unsafe { s.add(r) };
                // A complete character was decoded: the conversion state is
                // initial again, so the SIMD fast path is valid next iteration.
                state_initial = true;
            }
            r if r == usize::MAX - 1 => {
                // MB_INCOMPLETE: the `nms`-byte source window ends in the middle
                // of a valid multibyte char. glibc is NOT an error here — it
                // CONSUMES the remaining window bytes (they carry into *ps as a
                // partial sequence), advances *src to the nms boundary, and
                // returns the count of fully converted characters. (bd-2g7oyh.186)
                unsafe { *src = s.add(remaining) };
                if source_clamped {
                    // The caller requested more bytes than the allocation owns.
                    // Retain the consumed prefix in ps so another buffer can
                    // resume it, but do not report a successful full window.
                    // SAFETY: errno is thread-local ABI storage.
                    unsafe { set_abi_errno(libc::EILSEQ) };
                    return usize::MAX;
                }
                return written;
            }
            _ => {
                // genuine encoding error (EILSEQ)
                unsafe { *src = s };
                return usize::MAX; // (size_t)-1
            }
        }
    }
    unsafe { *src = s };
    if source_clamped && (dst.is_null() || written < len) {
        // As in decode_string_windows, exhausting tracked storage without a
        // terminator is an error. A full destination remains a normal stop.
        // SAFETY: errno is thread-local ABI storage.
        unsafe { set_abi_errno(libc::EILSEQ) };
        return usize::MAX;
    }
    written
}

/// `wcsnrtombs` — convert wide string to multibyte string (bounded source).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsnrtombs(
    dst: *mut c_char,
    src: *mut *const libc::wchar_t,
    nwc: usize,
    len: usize,
    _ps: *mut c_void,
) -> usize {
    if src.is_null() || unsafe { (*src).is_null() } {
        return 0;
    }
    let len = if dst.is_null() {
        len
    } else {
        clamp_hardened_dst_bytes("wcsnrtombs", dst as usize, len)
    };
    let mut s = unsafe { *src };
    let mut written = 0usize;
    let mut wchars_consumed = 0usize;
    let mut buf = [0u8; 6]; // MB_CUR_MAX for UTF-8 (RFC 2279 form)
    let source_bound = known_remaining(s as usize).map(bytes_to_wchars);
    let max_wchars = source_bound.map(|bound| bound.min(nwc)).unwrap_or(nwc);

    // A wide-char limit above `isize::MAX / 4` cannot describe a real string and
    // cannot be turned into a slice, so every window below clamps it: a caller
    // that passes `(size_t)-1` (typically by using an error return it never
    // checked) used to abort the process inside `slice::from_raw_parts` instead of
    // getting a real conversion. Measured on golden_wchar_nrt_simd; the caller's
    // unchecked `(size_t)-1` is a bug in its own right, but converting it into a
    // process abort is not the library's job (bd-7ilguh).
    const MAX_CONSTRUCTIBLE_WCHARS: usize = isize::MAX as usize / std::mem::size_of::<u32>();
    let max_wchars = max_wchars.min(MAX_CONSTRUCTIBLE_WCHARS);

    // Count-only mode (dst == NULL): SIMD-sum the UTF-8 byte length over the
    // bounded char window instead of the scalar per-char `wcrtomb` count loop
    // below (which only bulk-counted the ASCII prefix and paid `wcrtomb` per
    // multibyte wchar — 2.2-4.6x LOSS vs glibc on non-Latin text). `max_wchars`
    // already folds in `nwc` and the known source bound; a bounded SIMD NUL scan
    // ends the window at the first NUL within it (NUL is neither counted nor
    // consumed). Byte-identical: `wcs_encoded_len` returns the same total and the
    // same EILSEQ (`None`) at the first unrepresentable wchar as the scalar loop,
    // and the tracked-source-underrun EILSEQ (bd-2g7oyh) is reproduced explicitly.
    // This is the same lever wcstombs/wcsrtombs count mode already ship. POSIX
    // leaves `*src` untouched when dst is NULL, so we return without updating it.
    if dst.is_null() {
        let mut cur = s as *const u32;
        let mut counted = 0usize;
        let mut scanned = 0usize;
        let mut terminated = false;
        while scanned < max_wchars {
            let remaining_wc = max_wchars - scanned;
            let page_rem_wc = wide_elems_to_page_end(cur);
            // Process at most one mapped page at a time so a NUL terminator or
            // an unrepresentable wchar (EILSEQ) right before a PROT_NONE guard
            // page stops before touching the next page.
            let chunk_limit = remaining_wc.min(page_rem_wc.max(1));
            let (count_len, chunk_term) = unsafe { scan_w_string(cur, Some(chunk_limit)) };
            // SAFETY: `count_len <= chunk_limit` readable wide chars before NUL.
            let window = unsafe { std::slice::from_raw_parts(cur, count_len) };
            // Bulk-count the leading ASCII run (each 0x01..=0x7F wchar is
            // exactly one byte) with the cheap single-pass `wcs_ascii_prefix_len`,
            // then sum only the multibyte remainder.
            let a = codec::wcs_ascii_prefix_len(window);
            match codec::wcs_encoded_len(&window[a..]) {
                Some(bytes) => counted += a + bytes,
                None => {
                    // Unrepresentable wchar (surrogate / out-of-range): EILSEQ,
                    // exactly as the scalar `wcrtomb` step reports.
                    unsafe { set_abi_errno(libc::EILSEQ) };
                    return usize::MAX;
                }
            }
            if chunk_term {
                terminated = true;
                break;
            }
            scanned += count_len;
            // SAFETY: `count_len == chunk_limit <= remaining_wc` non-NUL elements were scanned.
            cur = unsafe { cur.add(count_len) };
        }
        if !terminated && source_bound.is_some_and(|bound| bound < nwc) {
            // Consumed the whole known source without reaching a NUL and the source
            // is shorter than nwc → the tracked-source-underrun EILSEQ (bd-2g7oyh),
            // matching the post-loop check on the write path.
            unsafe { set_abi_errno(libc::EILSEQ) };
            return usize::MAX;
        }
        return counted;
    }

    // Stop as soon as the destination is full (`written == len`) BEFORE reading
    // the next source wchar: both NUL and non-NUL break at `written >= len`,
    // and reading `*s` past an exact-fit slice would fault if a PROT_NONE guard
    // page sits immediately after the converted elements.
    while wchars_consumed < max_wchars && written < len {
        // SIMD-narrow the leading ASCII wide-char run (each 0x01..=0x7F wchar
        // encodes to exactly one byte), bounded by the source wchar window,
        // the current 4 KiB page, and the destination byte capacity.
        let remaining_wc = max_wchars - wchars_consumed;
        let page_rem_wc = wide_elems_to_page_end(s as *const u32);
        let window_wc = remaining_wc.min(page_rem_wc);
        if window_wc > 0 {
            // SAFETY: `s` points to at least 1 readable wide char in its mapped
            // page, so `window_wc <= page_rem_wc` stays strictly inside that
            // mapped page (and `<= 1024 <= isize::MAX / 4`).
            let src_window = unsafe { std::slice::from_raw_parts(s as *const u32, window_wc) };
            // Size `dst_window` strictly to the leading ASCII run actually written
            // so `from_raw_parts_mut` never spans past a small caller buffer when
            // `len == usize::MAX`.
            let ascii_len = codec::wcs_ascii_prefix_len(src_window);
            let dst_cap = (len - written).min(ascii_len);
            if dst_cap > 0 {
                // SAFETY: `dst_cap <= ascii_len` and `written + dst_cap <= len`,
                // so every byte in `dst_window` is written by `wcs_simd_prefix`.
                let dst_window =
                    unsafe { std::slice::from_raw_parts_mut(dst.add(written) as *mut u8, dst_cap) };
                let (chars, bytes) = codec::wcs_simd_prefix(dst_window, &src_window[..dst_cap]);
                if chars > 0 {
                    written += bytes;
                    wchars_consumed += chars;
                    s = unsafe { s.add(chars) };
                    continue;
                }
            }
        }

        let wc = unsafe { *s };
        if wc == 0 {
            // SAFETY: `dst` is non-null and `written < len` by the loop guard.
            unsafe { *dst.add(written) = 0 };
            unsafe { *src = std::ptr::null() };
            return written;
        }

        // Always encode into the scratch buffer first, then copy only what fits.
        // (The previous `written + 4 <= len` direct-write assumed a 4-byte max
        // and could overflow `dst` by up to 2 bytes for a 5/6-byte UTF-8 form —
        // fl's encoder emits up to MB_CUR_MAX==6 bytes. bd-2g7oyh.186)
        // Encode via the inlinable core `wctomb` instead of the exported extern "C"
        // `wcrtomb` (a PLT call that never inlines + re-runs the null/ASCII guards) —
        // this scalar step fires once per isolated wide char in interleaved text,
        // the "mixed" encode hot path. Byte-identical: for the stateless UTF-8
        // locale `wcrtomb` is exactly `wctomb` + an ASCII shortcut that `wctomb`
        // also takes + errno-on-EILSEQ; `ps` carries no shift state. (cf. the
        // mbsnrtowcs decode fast-path, 50fe148ac.)
        let ret = match codec::wctomb(wc as u32, &mut buf) {
            Some(n) => n,
            None => {
                // un-encodable wide char (EILSEQ): leave *src at the offending char.
                // `wcrtomb` sets errno on EILSEQ; set it here since `wctomb` does not.
                unsafe { set_abi_errno(libc::EILSEQ) };
                unsafe { *src = s };
                return usize::MAX;
            }
        };
        if written + ret > len {
            break; // the whole character does not fit — never split it
        }
        // SAFETY: `dst` is non-null (`dst.is_null()` returned above) and
        // `written + ret <= len` was verified above.
        unsafe {
            std::ptr::copy_nonoverlapping(buf.as_ptr() as *const c_char, dst.add(written), ret);
        }
        written += ret;
        wchars_consumed += 1;
        s = unsafe { s.add(1) };
    }
    if written < len
        && source_bound.is_some_and(|bound| bound < nwc)
        && wchars_consumed == max_wchars
    {
        unsafe { set_abi_errno(libc::EILSEQ) };
        return usize::MAX;
    }
    unsafe { *src = s };
    written
}

// ===========================================================================
// Wide string extensions
// ===========================================================================

/// GNU `wcschrnul` — like wcschr but returns end-of-string if not found.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcschrnul(
    s: *const libc::wchar_t,
    wc: libc::wchar_t,
) -> *mut libc::wchar_t {
    if s.is_null() {
        return std::ptr::null_mut();
    }
    // SIMD scan for `wc`-or-NUL (was a scalar per-wide-char loop, ~1.47x slower than
    // glibc's scalar wcschrnul; the SIMD scan WINS ~5x). Byte-identical: returns the
    // first `wc`-or-NUL position (the NUL terminator when `wc` is not found), exactly
    // like the scalar `*p == wc || *p == 0` loop. bd-2g7oyh.
    let (idx, _found) = unsafe { wide_find_or_nul_simd(s as *const u32, wc as u32) };
    unsafe { (s as *const u32).add(idx) as *mut libc::wchar_t }
}

/// BSD `wcslcat` — size-bounded wide string concatenation.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcslcat(
    dst: *mut libc::wchar_t,
    src: *const libc::wchar_t,
    siz: usize,
) -> usize {
    if dst.is_null() || src.is_null() {
        return 0;
    }
    let siz = clamp_hardened_dst_wchars("wcslcat", dst as usize, siz);
    let mut dlen = 0usize;
    while dlen < siz && unsafe { *dst.add(dlen) } != 0 {
        dlen += 1;
    }
    if dlen == siz {
        // dst not NUL-terminated within siz
        let slen = unsafe { bounded_wide_len(src.cast::<u32>()) };
        return siz.saturating_add(slen);
    }
    let slen = unsafe { bounded_wide_len(src.cast::<u32>()) };
    let copy_len = slen.min(siz - dlen - 1);
    for i in 0..copy_len {
        unsafe { *dst.add(dlen + i) = *src.add(i) };
    }
    unsafe { *dst.add(dlen + copy_len) = 0 };
    dlen.saturating_add(slen)
}

/// BSD `wcslcpy` — size-bounded wide string copy.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcslcpy(
    dst: *mut libc::wchar_t,
    src: *const libc::wchar_t,
    siz: usize,
) -> usize {
    if dst.is_null() || src.is_null() || siz == 0 {
        if src.is_null() {
            return 0;
        }
        return unsafe { bounded_wide_len(src.cast::<u32>()) };
    }
    let siz = clamp_hardened_dst_wchars("wcslcpy", dst as usize, siz);
    if siz == 0 {
        return unsafe { bounded_wide_len(src.cast::<u32>()) };
    }
    let src_len = unsafe { bounded_wide_len(src.cast::<u32>()) };
    let copy_len = src_len.min(siz - 1);
    for i in 0..copy_len {
        unsafe { *dst.add(i) = *src.add(i) };
    }
    unsafe { *dst.add(copy_len) = 0 };
    src_len
}

/// `wcstoimax` — convert wide string to intmax_t.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoimax(nptr: *const u32, endptr: *mut *mut u32, base: c_int) -> i64 {
    unsafe {
        wcstol(
            nptr.cast::<libc::wchar_t>(),
            endptr.cast::<*mut libc::wchar_t>(),
            base,
        ) as i64
    }
}

/// `wcstoumax` — convert wide string to uintmax_t.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoumax(nptr: *const u32, endptr: *mut *mut u32, base: c_int) -> u64 {
    unsafe {
        wcstoul(
            nptr.cast::<libc::wchar_t>(),
            endptr.cast::<*mut libc::wchar_t>(),
            base,
        ) as u64
    }
}

/// `open_wmemstream` — open wide memory stream.
///
/// Native implementation: storage and positions both count wchar_t elements,
/// with no intermediate locale or UTF-8 conversion.
/// The buffer pointer (*bufp) is updated after each flush/close with the wide char contents.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn open_wmemstream(bufp: *mut *mut u32, sizep: *mut usize) -> *mut c_void {
    if bufp.is_null() || sizep.is_null() {
        unsafe { set_abi_errno(libc::EINVAL) };
        return std::ptr::null_mut();
    }

    // Allocate initial wide buffer (empty, NUL-terminated).
    let initial = unsafe { crate::malloc_abi::raw_alloc(size_of::<u32>()) } as *mut u32;
    if initial.is_null() {
        unsafe { set_abi_errno(libc::ENOMEM) };
        return std::ptr::null_mut();
    }
    unsafe {
        *initial = 0; // NUL wchar_t
        *bufp = initial;
        *sizep = 0;
    }

    let stream = frankenlibc_core::stdio::StdioStream::new_mem_wide_dynamic();
    let handle = crate::stdio_abi::register_memory_stream_with_native_handle(
        stream,
        crate::io_internal_abi::NativeFileBacking::MemoryGrowing {
            buf_ptr: bufp.cast::<*mut c_char>(),
            size_ptr: sizep,
            capacity: size_of::<u32>(),
            data: Vec::new(),
        },
        frankenlibc_core::stdio::OpenFlags {
            writable: true,
            ..Default::default()
        },
        -1,
    );
    if handle.is_null() {
        unsafe {
            crate::malloc_abi::free(initial.cast::<c_void>());
            *bufp = std::ptr::null_mut();
            *sizep = 0;
        }
        return std::ptr::null_mut();
    }
    let id = crate::stdio_abi::stream_id_from_handle(handle);
    let mut guard = lock_wide_memstream_registry();
    let map = guard.get_or_insert_with(artifact_hash_map);
    map.insert(
        id,
        WideMemStreamSync {
            buf_loc: bufp,
            size_loc: sizep,
            remaining_output: None,
        },
    );
    WIDE_MEM_STREAMS.fetch_add(1, std::sync::atomic::Ordering::Release);

    handle
}

/// `getwc` — alias for fgetwc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn getwc(stream: *mut libc::FILE) -> u32 {
    unsafe { fgetwc_for_caller(stream.cast(), core::intrinsics::return_address() as usize) }
}

/// `putwc` — alias for fputwc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn putwc(wc: libc::wchar_t, stream: *mut libc::FILE) -> u32 {
    unsafe {
        fputwc_for_caller(
            wc as u32,
            stream.cast(),
            core::intrinsics::return_address() as usize,
        )
    }
}

/// `fgetwc_unlocked` — unlocked fgetwc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn fgetwc_unlocked(stream: *mut libc::FILE) -> u32 {
    unsafe {
        fgetwc_unlocked_for_caller(stream.cast(), core::intrinsics::return_address() as usize)
    }
}

/// `fgetws_unlocked` — unlocked fgetws.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn fgetws_unlocked(
    ws: *mut libc::wchar_t,
    n: std::ffi::c_int,
    stream: *mut libc::FILE,
) -> *mut libc::wchar_t {
    unsafe {
        fgetws_unlocked_for_caller(
            ws,
            n,
            stream.cast(),
            core::intrinsics::return_address() as usize,
        )
    }
}

/// `fputwc_unlocked` — unlocked fputwc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn fputwc_unlocked(wc: libc::wchar_t, stream: *mut libc::FILE) -> u32 {
    unsafe {
        fputwc_unlocked_for_caller(
            wc as u32,
            stream.cast(),
            core::intrinsics::return_address() as usize,
        )
    }
}

/// `fputws_unlocked` — unlocked fputws.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn fputws_unlocked(
    ws: *const libc::wchar_t,
    stream: *mut libc::FILE,
) -> std::ffi::c_int {
    unsafe {
        fputws_unlocked_for_caller(
            ws,
            stream.cast(),
            core::intrinsics::return_address() as usize,
        )
    }
}

/// `getwc_unlocked` — unlocked getwc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn getwc_unlocked(stream: *mut libc::FILE) -> u32 {
    unsafe {
        fgetwc_unlocked_for_caller(stream.cast(), core::intrinsics::return_address() as usize)
    }
}

/// `getwchar_unlocked` — unlocked getwchar.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn getwchar_unlocked() -> u32 {
    unsafe {
        fgetwc_unlocked_for_caller(
            super::stdio_abi::active_stdin_stream(),
            core::intrinsics::return_address() as usize,
        )
    }
}

/// `putwc_unlocked` — unlocked putwc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn putwc_unlocked(wc: u32, stream: *mut c_void) -> u32 {
    unsafe { fputwc_unlocked_for_caller(wc, stream, core::intrinsics::return_address() as usize) }
}

/// `putwchar_unlocked` — unlocked putwchar.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn putwchar_unlocked(wc: u32) -> u32 {
    unsafe {
        fputwc_unlocked_for_caller(
            wc,
            super::stdio_abi::active_stdout_stream(),
            core::intrinsics::return_address() as usize,
        )
    }
}

// ===========================================================================
// C11 uchar.h — char16_t / char32_t conversion
// ===========================================================================

// C11 7.28.1 and 7.29.6.3 give each restartable entrypoint its own internal
// mbstate_t when ps is NULL. Keep the whole state, not only a UTF-16 surrogate:
// split UTF-8 input must resume too, and encoding must not clobber decoding.
enum MultibyteState {
    Wide,
    Length,
    Utf32,
    Utf16,
    Utf16Encode,
    BoundedString,
    String,
    LegacyWide,
}

// Native callers need independent pending input, including when their creator
// has already started a conversion. Hosted default callers retain the same
// compiler-TLS state through admission and all late host C++ TLS callbacks.
static MULTIBYTE_STATES_OWNED_TLS: crate::owned_tls_cache::OwnedTlsCache<[[u8; 8]; 8]> =
    crate::owned_tls_cache::OwnedTlsCache::new(|| [[0; 8]; 8]);

#[cfg(not(feature = "owned-tls-cache"))]
thread_local! {
    static MULTIBYTE_STATES: std::cell::RefCell<[[u8; 8]; 8]> =
        const { std::cell::RefCell::new([[0; 8]; 8]) };
}

#[inline]
fn with_implicit_mbstate(which: MultibyteState, f: impl FnOnce(*mut c_void) -> usize) -> usize {
    // The nested converter is always given an explicit non-null state. It
    // neither reborrows this storage nor calls user callbacks, and the state
    // pointer cannot escape through the scalar return value.
    #[cfg(feature = "owned-tls-cache")]
    {
        MULTIBYTE_STATES_OWNED_TLS.with(|states| f(states[which as usize].as_mut_ptr().cast()))
    }
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        if !wide_compiler_tls_cache_available() {
            let tid = frankenlibc_core::syscall::sys_gettid();
            if tid <= 0 {
                // Without identity, neither compiler TLS nor a private key can
                // establish ownership. Never operate on a creator's state.
                std::process::abort();
            }
            if frankenlibc_core::pthread::thread::handle_for_tid(tid).is_some() {
                return MULTIBYTE_STATES_OWNED_TLS
                    .with(|states| f(states[which as usize].as_mut_ptr().cast()));
            }
        }
        MULTIBYTE_STATES.with(|states| f(states.borrow_mut()[which as usize].as_mut_ptr().cast()))
    }
}

/// Read the pending UTF-16 surrogate for an `mbrtoc16`/`c16rtomb` stream. glibc
/// keeps this state in the caller's `mbstate_t` so independent conversion
/// streams never collide; when `ps` is non-null we do the same, reading the
/// surrogate as a `u16` from bytes [6..8] of the state (`0` = none — a pending
/// surrogate is always 0xD800..=0xDFFF, so it is never zero). mbrtowc's
/// partial-multibyte state lives in bytes [0..6] of the same `mbstate_t`; the
/// two never overlap *in practice* because a pending surrogate only exists
/// AFTER a complete character has decoded (cleared partial), and a UTF-16 stream
/// only ever decodes <=4-byte UTF-8 (partial <= 3 bytes, never reaching [4..6]).
/// A null caller state has already been replaced with this entrypoint's own
/// internal state before reaching this helper.
#[inline]
unsafe fn c16_pending_get(ps: *const c_void) -> u32 {
    // SAFETY: `ps` is a valid `mbstate_t` (>= 8 bytes) per the C contract.
    let raw = unsafe { (ps as *const u8).add(6).cast::<u16>().read_unaligned() };
    raw as u32
}

/// Store (or clear, with `value == 0`) the pending UTF-16 surrogate for a
/// stream, after resolving any implicit state. See [`c16_pending_get`].
#[inline]
unsafe fn c16_pending_set(ps: *mut c_void, value: u32) {
    // SAFETY: `ps` is a valid `mbstate_t` (>= 8 bytes) per the C contract.
    unsafe {
        (ps as *mut u8)
            .add(6)
            .cast::<u16>()
            .write_unaligned(value as u16)
    };
}

/// Load mbrtowc's partial-multibyte state from bytes [0..6] of `ps`: byte 0 is
/// the count (0..=5) of pending lead bytes, bytes [1..1+count] are those bytes.
/// Five bytes of headroom lets an obsolete 6-byte UTF-8 sequence (RFC 2279,
/// which fl decodes for C.UTF-8 parity with glibc) be reassembled across
/// incremental calls. Returns the count (clamped to 5) and copies the bytes into
/// `out`.
#[inline]
unsafe fn mbstate_partial_load(ps: *const c_void, out: &mut [u8; 8]) -> usize {
    // SAFETY: `ps` is a valid `mbstate_t` (>= 8 bytes) per the C contract.
    let raw = unsafe { (ps as *const u8).cast::<[u8; 6]>().read_unaligned() };
    let count = (raw[0] as usize).min(5);
    out[..count].copy_from_slice(&raw[1..1 + count]);
    count
}

/// Store `bytes` (len <= 5) as mbrtowc's pending partial-multibyte state into
/// bytes [0..6] of `ps`, without touching the surrogate slot in [6..8].
#[inline]
unsafe fn mbstate_partial_store(ps: *mut c_void, bytes: &[u8]) {
    let mut raw = [0u8; 6];
    raw[0] = bytes.len() as u8;
    raw[1..1 + bytes.len()].copy_from_slice(bytes);
    // SAFETY: `ps` is a valid `mbstate_t` (>= 8 bytes) per the C contract.
    unsafe { (ps as *mut u8).cast::<[u8; 6]>().write_unaligned(raw) };
}

/// Clear mbrtowc's partial-multibyte state (bytes [0..6] of `ps`), leaving the
/// surrogate slot in [6..8] untouched.
#[inline]
unsafe fn mbstate_partial_clear(ps: *mut c_void) {
    // SAFETY: `ps` is a valid `mbstate_t` (>= 8 bytes) per the C contract.
    unsafe { (ps as *mut u8).cast::<[u8; 6]>().write_unaligned([0u8; 6]) };
}

/// `c32rtomb` — convert char32_t to multibyte (UTF-8).
/// On Linux, char32_t == wchar_t (both are UTF-32), so this delegates to wcrtomb.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn c32rtomb(s: *mut c_char, c32: u32, ps: *mut c_void) -> usize {
    unsafe { wcrtomb(s, c32 as libc::wchar_t, ps) }
}

/// `mbrtoc32` — convert multibyte to char32_t (UTF-32).
/// On Linux, char32_t == wchar_t, so this delegates to mbrtowc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mbrtoc32(
    pc32: *mut u32,
    s: *const c_char,
    n: usize,
    ps: *mut c_void,
) -> usize {
    if ps.is_null() {
        return with_implicit_mbstate(MultibyteState::Utf32, |state| {
            // SAFETY: state is private to mbrtoc32 and the buffers retain the
            // original caller's conversion preconditions.
            unsafe { mbrtoc32(pc32, s, n, state) }
        });
    }
    let mut wc: libc::wchar_t = 0;
    let dst = if pc32.is_null() {
        &mut wc as *mut libc::wchar_t
    } else {
        pc32 as *mut libc::wchar_t
    };
    unsafe { mbrtowc(dst, s, n, ps) }
}

/// `c16rtomb` — convert char16_t to multibyte (UTF-8).
/// Handles UTF-16 surrogate pairs via thread-local state.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn c16rtomb(s: *mut c_char, c16: u16, ps: *mut c_void) -> usize {
    if ps.is_null() {
        return with_implicit_mbstate(MultibyteState::Utf16Encode, |state| {
            // SAFETY: state is c16rtomb's own live internal conversion state.
            unsafe { c16rtomb(s, c16, state) }
        });
    }
    // NULL output ignores c16 and resets the encoder, including a pending high
    // surrogate. In the supported C/UTF-8 encodings the reset emits one NUL.
    if s.is_null() {
        // SAFETY: ps is a live explicit or internal eight-byte mbstate_t.
        unsafe {
            mbstate_partial_clear(ps);
            c16_pending_set(ps, 0);
        }
        return 1;
    }
    let pending = unsafe { c16_pending_get(ps) };

    if pending != 0 {
        // We have a high surrogate pending; this should be the low surrogate.
        unsafe { c16_pending_set(ps, 0) };
        if !(0xDC00..=0xDFFF).contains(&(c16 as u32)) {
            // Invalid: low surrogate expected but not found.
            unsafe { set_abi_errno(libc::EILSEQ) };
            return usize::MAX;
        }
        // Decode surrogate pair to Unicode code point.
        let cp = 0x10000 + ((pending - 0xD800) << 10) + (c16 as u32 - 0xDC00);
        return unsafe { c32rtomb(s, cp, ps) };
    }

    if (0xD800..=0xDBFF).contains(&(c16 as u32)) {
        // High surrogate — store and return 0 (no bytes yet).
        unsafe { c16_pending_set(ps, c16 as u32) };
        return 0;
    }

    if (0xDC00..=0xDFFF).contains(&(c16 as u32)) {
        // Lone low surrogate is an error.
        unsafe { set_abi_errno(libc::EILSEQ) };
        return usize::MAX;
    }

    // BMP character — convert directly.
    unsafe { c32rtomb(s, c16 as u32, ps) }
}

/// `mbrtoc16` — convert multibyte to char16_t (UTF-16).
/// May produce surrogate pairs for characters outside the BMP.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mbrtoc16(
    pc16: *mut u16,
    s: *const c_char,
    n: usize,
    ps: *mut c_void,
) -> usize {
    if ps.is_null() {
        return with_implicit_mbstate(MultibyteState::Utf16, |state| {
            // SAFETY: state is mbrtoc16's own live internal conversion state.
            unsafe { mbrtoc16(pc16, s, n, state) }
        });
    }
    // s == NULL is mbrtoc16(NULL, "", 1, ps): nothing is stored (as mbrtowc).
    let pc16 = if s.is_null() {
        std::ptr::null_mut()
    } else {
        pc16
    };
    let pending = unsafe { c16_pending_get(ps) };

    if pending != 0 {
        // We have a pending low surrogate to deliver.
        unsafe { c16_pending_set(ps, 0) };
        if !pc16.is_null() {
            unsafe { *pc16 = pending as u16 };
        }
        return usize::MAX - 2; // (size_t)-3: indicates stored character returned
    }

    let mut c32: u32 = 0;
    let ret = unsafe { mbrtoc32(&mut c32, s, n, ps) };

    if ret > n {
        // Error or incomplete — pass through.
        return ret;
    }

    if c32 > 0xFFFF {
        // Outside BMP — need surrogate pair.
        let cp = c32 - 0x10000;
        let high = 0xD800 + (cp >> 10);
        let low = 0xDC00 + (cp & 0x3FF);

        if !pc16.is_null() {
            unsafe { *pc16 = high as u16 };
        }
        // Store low surrogate for next call.
        unsafe { c16_pending_set(ps, low) };
        return ret;
    }

    if !pc16.is_null() {
        unsafe { *pc16 = c32 as u16 };
    }
    ret
}

// ===========================================================================
// C23 __isoc23_* wide aliases — GCC 14+ with -std=c23 emits these
// ===========================================================================
// ===========================================================================
// isw*_l / tow*_l — POSIX wide ctype locale variants
// ===========================================================================

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswalnum_l(wc: u32, locale: *mut c_void) -> c_int {
    wide_class_in(
        crate::locale_abi::handle_wide_ctype(locale),
        WC_ALNUM,
        wc,
        wchar_core::iswalnum,
    )
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswalpha_l(wc: u32, locale: *mut c_void) -> c_int {
    wide_class_in(
        crate::locale_abi::handle_wide_ctype(locale),
        WC_ALPHA,
        wc,
        wchar_core::iswalpha,
    )
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswblank_l(wc: u32, locale: *mut c_void) -> c_int {
    wide_class_in(
        crate::locale_abi::handle_wide_ctype(locale),
        WC_BLANK,
        wc,
        wchar_core::iswblank,
    )
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswcntrl_l(wc: u32, locale: *mut c_void) -> c_int {
    wide_class_in(
        crate::locale_abi::handle_wide_ctype(locale),
        WC_CNTRL,
        wc,
        wchar_core::iswcntrl,
    )
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswdigit_l(wc: u32, locale: *mut c_void) -> c_int {
    wide_class_in(
        crate::locale_abi::handle_wide_ctype(locale),
        WC_DIGIT,
        wc,
        wchar_core::iswdigit,
    )
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswgraph_l(wc: u32, locale: *mut c_void) -> c_int {
    wide_class_in(
        crate::locale_abi::handle_wide_ctype(locale),
        WC_GRAPH,
        wc,
        wchar_core::iswgraph,
    )
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswlower_l(wc: u32, locale: *mut c_void) -> c_int {
    wide_class_in(
        crate::locale_abi::handle_wide_ctype(locale),
        WC_LOWER,
        wc,
        wchar_core::iswlower,
    )
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswprint_l(wc: u32, locale: *mut c_void) -> c_int {
    wide_class_in(
        crate::locale_abi::handle_wide_ctype(locale),
        WC_PRINT,
        wc,
        wchar_core::iswprint,
    )
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswpunct_l(wc: u32, locale: *mut c_void) -> c_int {
    wide_class_in(
        crate::locale_abi::handle_wide_ctype(locale),
        WC_PUNCT,
        wc,
        wchar_core::iswpunct,
    )
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswspace_l(wc: u32, locale: *mut c_void) -> c_int {
    wide_class_in(
        crate::locale_abi::handle_wide_ctype(locale),
        WC_SPACE,
        wc,
        wchar_core::iswspace,
    )
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswupper_l(wc: u32, locale: *mut c_void) -> c_int {
    wide_class_in(
        crate::locale_abi::handle_wide_ctype(locale),
        WC_UPPER,
        wc,
        wchar_core::iswupper,
    )
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iswxdigit_l(wc: u32, locale: *mut c_void) -> c_int {
    wide_class_in(
        crate::locale_abi::handle_wide_ctype(locale),
        WC_XDIGIT,
        wc,
        wchar_core::iswxdigit,
    )
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wctrans_l(property: *const u8, _l: *mut c_void) -> WctransT {
    let Some(property) = (unsafe { bounded_cstr_bytes(property) }) else {
        return 0;
    };
    match property {
        b"toupper" => 1,
        b"tolower" => 2,
        _ => 0,
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn towctrans_l(wc: u32, desc: WctransT, locale: *mut c_void) -> u32 {
    match desc {
        1 => unsafe { towupper_l(wc, locale) },
        2 => unsafe { towlower_l(wc, locale) },
        _ => wc,
    }
}

// ===========================================================================
// __isw*_l / __tow*_l — glibc double-underscore internal aliases
// ===========================================================================

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iswalnum_l(wc: u32, l: *mut c_void) -> c_int {
    unsafe { iswalnum_l(wc, l) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iswalpha_l(wc: u32, l: *mut c_void) -> c_int {
    unsafe { iswalpha_l(wc, l) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iswblank_l(wc: u32, l: *mut c_void) -> c_int {
    unsafe { iswblank_l(wc, l) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iswcntrl_l(wc: u32, l: *mut c_void) -> c_int {
    unsafe { iswcntrl_l(wc, l) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iswctype_l(wc: u32, desc: WctypeT, l: *mut c_void) -> c_int {
    unsafe { iswctype_l(wc, desc, l) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iswdigit_l(wc: u32, l: *mut c_void) -> c_int {
    unsafe { iswdigit_l(wc, l) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iswgraph_l(wc: u32, l: *mut c_void) -> c_int {
    unsafe { iswgraph_l(wc, l) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iswlower_l(wc: u32, l: *mut c_void) -> c_int {
    unsafe { iswlower_l(wc, l) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iswprint_l(wc: u32, l: *mut c_void) -> c_int {
    unsafe { iswprint_l(wc, l) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iswpunct_l(wc: u32, l: *mut c_void) -> c_int {
    unsafe { iswpunct_l(wc, l) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iswspace_l(wc: u32, l: *mut c_void) -> c_int {
    unsafe { iswspace_l(wc, l) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iswupper_l(wc: u32, l: *mut c_void) -> c_int {
    unsafe { iswupper_l(wc, l) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iswxdigit_l(wc: u32, l: *mut c_void) -> c_int {
    unsafe { iswxdigit_l(wc, l) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __towctrans_l(wc: u32, desc: WctransT, l: *mut c_void) -> u32 {
    unsafe { towctrans_l(wc, desc, l) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __towlower_l(wc: u32, l: *mut c_void) -> u32 {
    unsafe { towlower_l(wc, l) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __towupper_l(wc: u32, l: *mut c_void) -> u32 {
    unsafe { towupper_l(wc, l) }
}

// ===========================================================================
// __wcs* locale/internal aliases
// ===========================================================================

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcscasecmp_l(
    s1: *const libc::wchar_t,
    s2: *const libc::wchar_t,
    locale: *mut c_void,
) -> c_int {
    // SAFETY: preserve the existing bounds/membrane policy using this handle's
    // immutable category, with no temporary change to the calling thread.
    unsafe {
        wcscasecmp_in(
            s1.cast(),
            s2.cast(),
            crate::locale_abi::handle_wide_ctype(locale),
        )
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcsncasecmp_l(
    s1: *const libc::wchar_t,
    s2: *const libc::wchar_t,
    n: usize,
    locale: *mut c_void,
) -> c_int {
    // SAFETY: the bounded inputs retain their public string contract.
    unsafe {
        wcsncasecmp_in(
            s1.cast(),
            s2.cast(),
            n,
            crate::locale_abi::handle_wide_ctype(locale),
        )
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcscoll_l(
    s1: *const libc::wchar_t,
    s2: *const libc::wchar_t,
    l: *mut c_void,
) -> c_int {
    // libstdc++'s std::collate<wchar_t>: collate in that locale.
    unsafe { wcscoll_l(s1, s2, l) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcsxfrm_l(
    dst: *mut libc::wchar_t,
    src: *const libc::wchar_t,
    n: usize,
    l: *mut c_void,
) -> usize {
    unsafe { wcsxfrm_l(dst, src, n, l) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstol_l(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    l: *mut c_void,
) -> c_long {
    unsafe { wcstol_l(nptr, endptr, base, l) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstoul_l(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    l: *mut c_void,
) -> c_ulong {
    unsafe { wcstoul_l(nptr, endptr, base, l) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstoll_l(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    l: *mut c_void,
) -> c_longlong {
    unsafe { wcstoll_l(nptr, endptr, base, l) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstoull_l(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    l: *mut c_void,
) -> c_ulonglong {
    unsafe { wcstoull_l(nptr, endptr, base, l) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstod_l(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    locale: *mut c_void,
) -> f64 {
    unsafe { wcstod_l(nptr, endptr, locale) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstof_l(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    locale: *mut c_void,
) -> f32 {
    unsafe { wcstof_l(nptr, endptr, locale) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub unsafe extern "C" fn __wcstold_l(
    _nptr: *const libc::wchar_t,
    _endptr: *mut *mut libc::wchar_t,
    _l: *mut c_void,
) {
    // Preserve the explicit locale and the public long-double calling convention.
    core::arch::naked_asm!(
        "sub rsp, 24",
        "mov rcx, rsp",
        "call {into}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        into = sym wcstold_l_into,
    )
}

/// See [`crate::stdlib_abi::strtold`] for why non-x86-64 keeps the old shape.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
#[cfg(not(target_arch = "x86_64"))]
pub unsafe extern "C" fn __wcstold_l(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    locale: *mut c_void,
) -> f64 {
    unsafe { wcstod_l(nptr, endptr, locale) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstol_internal(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    _group: c_int,
) -> c_long {
    unsafe { wcstol(nptr, endptr, base) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstoul_internal(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    _group: c_int,
) -> c_ulong {
    unsafe { wcstoul(nptr, endptr, base) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstoll_internal(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    _group: c_int,
) -> c_longlong {
    unsafe { wcstoll(nptr, endptr, base) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstoull_internal(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    base: c_int,
    _group: c_int,
) -> c_ulonglong {
    unsafe { wcstoull(nptr, endptr, base) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstod_internal(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    _group: c_int,
) -> f64 {
    unsafe { wcstod(nptr, endptr) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstof_internal(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    _group: c_int,
) -> f32 {
    unsafe { wcstof(nptr, endptr) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub unsafe extern "C" fn __wcstold_internal(
    _nptr: *const libc::wchar_t,
    _endptr: *mut *mut libc::wchar_t,
    _group: c_int,
) {
    // The third argument (group) arrives in RDX and is discarded, which
    // is what lets the out-buffer pointer take its place. Every previous body
    // ignored it too.
    core::arch::naked_asm!(
        "sub rsp, 24",
        "mov rdx, rsp",
        "call {into}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        into = sym wcstold_into,
    )
}

/// See [`crate::stdlib_abi::strtold`] for why non-x86-64 keeps the old shape.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
#[cfg(not(target_arch = "x86_64"))]
pub unsafe extern "C" fn __wcstold_internal(
    nptr: *const libc::wchar_t,
    endptr: *mut *mut libc::wchar_t,
    _group: c_int,
) -> f64 {
    unsafe { wcstod(nptr, endptr) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcsftime_l(
    s: *mut libc::wchar_t,
    max: usize,
    format: *const libc::wchar_t,
    tm: *const c_void,
    _l: *mut c_void,
) -> usize {
    // Delegate to the optimized C-locale `wcsftime` (stack buffers + ASCII bulk transcode),
    // exactly like `wcsftime_l` does. The old separate body heap-allocated a `max*4` buffer
    // per call AND widened the multibyte output byte-by-byte (`b as wchar_t`), which is also
    // WRONG for any non-ASCII output (wcsftime decodes it with mbtowc). So this is both a
    // large speedup (it had the pre-fix wcsftime's ~5-32x-glibc overhead) and a correctness fix.
    // Formats in the locale `_l`, as `wcsftime_l` does.
    unsafe { wcsftime_l(s, max, format, tm, _l) }
}

// ===========================================================================
// NetBSD libutil — fgetwln (wide-char counterpart of fgetln)
// ===========================================================================
//
// `wchar_t * fgetwln(FILE * restrict stream, size_t * restrict lenp);`
//
// Reads the next line from `stream` (up to and including the trailing
// L'\n', or to EOF) and returns a pointer into a thread-local buffer
// plus the line length, in wide characters, via `*lenp`. Returns NULL
// (with `*lenp = 0`) on EOF before any character is read or on error.
//
// The returned pointer remains valid until the next `fgetwln` call on
// the same thread. The buffer is NOT NUL-terminated and callers MUST
// NOT modify or `free()` it.
//
// Built atop our own `fgetwc`, which already handles UTF-8 decoding and
// pushback of incomplete sequences.

static FGETWLN_BUFFER_OWNED_TLS: crate::owned_tls_cache::OwnedTlsCache<Vec<libc::wchar_t>> =
    crate::owned_tls_cache::OwnedTlsCache::new(Vec::new);

#[cfg(not(feature = "owned-tls-cache"))]
thread_local! {
    static FGETWLN_BUFFER: crate::util::TlsHeapCell<std::cell::RefCell<Vec<libc::wchar_t>>> =
        const { crate::util::TlsHeapCell::new() };
}

fn fgetwln_read_into_buffer(
    stream: *mut std::ffi::c_void,
    buf: &mut Vec<libc::wchar_t>,
    caller: usize,
) -> Option<(*mut libc::wchar_t, usize)> {
    buf.clear();
    loop {
        // SAFETY: stream is a valid FILE* per caller; fgetwc handles UTF-8
        // decode and pushback of incomplete sequences.
        let wc = unsafe { fgetwc_for_caller(stream, caller) };
        if wc == WEOF_VALUE {
            // EOF or decode error. If we already have characters, return them
            // (last line without trailing newline).
            if buf.is_empty() {
                return None;
            }
            break;
        }
        buf.push(wc as libc::wchar_t);
        if wc == 0x0A {
            break;
        }
    }
    let ptr = buf.as_mut_ptr();
    let n = buf.len();
    Some((ptr, n))
}

#[cfg(feature = "owned-tls-cache")]
fn fgetwln_current_buffer(
    stream: *mut std::ffi::c_void,
    caller: usize,
) -> Option<(*mut libc::wchar_t, usize)> {
    FGETWLN_BUFFER_OWNED_TLS.with(|buf| fgetwln_read_into_buffer(stream, buf, caller))
}

#[cfg(not(feature = "owned-tls-cache"))]
fn fgetwln_current_buffer(
    stream: *mut std::ffi::c_void,
    caller: usize,
) -> Option<(*mut libc::wchar_t, usize)> {
    if !wide_compiler_tls_cache_available() {
        // Keep any pointer returned before admission alive in the creator's
        // dormant buffer. New calls use their own lifecycle-owned storage.
        return FGETWLN_BUFFER_OWNED_TLS.with(|buf| fgetwln_read_into_buffer(stream, buf, caller));
    }
    FGETWLN_BUFFER.with(|slot| {
        slot.with_init(
            || std::cell::RefCell::new(Vec::new()),
            |cell| {
                let mut buf = cell.borrow_mut();
                fgetwln_read_into_buffer(stream, &mut buf, caller)
            },
        )
    })
}

/// NetBSD libutil `fgetwln(stream, *lenp)` — wide-character line
/// reader. See module-level comment for semantics.
///
/// # Safety
///
/// `stream` must be a valid `FILE *`. `lenp`, when non-NULL, must
/// point to writable `size_t` storage.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn fgetwln(
    stream: *mut std::ffi::c_void,
    lenp: *mut usize,
) -> *mut libc::wchar_t {
    if stream.is_null() {
        if !lenp.is_null() {
            // SAFETY: caller-supplied writable slot.
            unsafe { *lenp = 0 };
        }
        return std::ptr::null_mut();
    }

    let result = fgetwln_current_buffer(stream, core::intrinsics::return_address() as usize);

    match result {
        Some((ptr, n)) => {
            if !lenp.is_null() {
                // SAFETY: caller-supplied writable slot.
                unsafe { *lenp = n };
            }
            ptr
        }
        None => {
            if !lenp.is_null() {
                // SAFETY: caller-supplied writable slot.
                unsafe { *lenp = 0 };
            }
            std::ptr::null_mut()
        }
    }
}
