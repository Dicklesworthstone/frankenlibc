//! ABI layer for `<locale.h>` functions.
//!
//! Process-global locales and POSIX per-thread locale objects share immutable
//! category data. `setlocale` changes the global locale; `uselocale` selects a
//! thread's independent category snapshot without mutating global state.

use std::ffi::{CStr, CString, c_char, c_int, c_ulong, c_void};
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};

use frankenlibc_core::locale as locale_core;
use frankenlibc_membrane::runtime_math::{ApiFamily, MembraneAction};

use crate::errno_abi::set_abi_errno;
use crate::runtime_policy;
use crate::util::{ArtifactHashMap, artifact_hash_map, scan_c_string};

#[inline]
fn known_locale_string_remaining(ptr: usize) -> Option<usize> {
    #[cfg(not(test))]
    {
        crate::malloc_abi::known_remaining(ptr)
    }

    #[cfg(test)]
    {
        let _ = ptr;
        None
    }
}

/// Read a user-supplied C string pointer with a known-region bound so a
/// non-NUL-terminated argument cannot walk arbitrary process memory.
/// Returns `None` for null or unterminated input. (bd-z4k96)
#[inline]
unsafe fn bounded_cstr_slice<'a>(ptr: *const c_char) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    let (len, terminated) =
        unsafe { scan_c_string(ptr, known_locale_string_remaining(ptr as usize)) };
    if !terminated {
        return None;
    }
    Some(unsafe { core::slice::from_raw_parts(ptr as *const u8, len) })
}

#[inline]
unsafe fn read_bounded_cstr(ptr: *const c_char) -> Option<Vec<u8>> {
    unsafe { bounded_cstr_slice(ptr) }.map(|bytes| bytes.to_vec())
}

/// Character encoding string for the UTF-8 locale.
static UTF8_LOCALE_CODESET: &[u8] = b"UTF-8\0";
/// Character encoding string for the POSIX C locale.
///
/// Measured, not assumed: host glibc 2.42 reports `ANSI_X3.4-1968` for
/// `nl_langinfo(CODESET)` under `LC_ALL=C`, with `MB_CUR_MAX == 1`.
static C_LOCALE_CODESET: &[u8] = b"ANSI_X3.4-1968\0";

// ---------------------------------------------------------------------------
// Active locale
// ---------------------------------------------------------------------------

/// The encodings of the built-in C and C.UTF-8 locales.
///
/// These are not decoration: the whole point of separating them is that the
/// reported locale NAME, the reported CODESET, `MB_CUR_MAX` and the multibyte
/// codec itself must move together. Named single-byte locales additionally
/// carry an immutable native codec in their loaded category. A build where
/// `setlocale(LC_ALL,"C")` reports `"C"` while the codec keeps decoding UTF-8
/// matches neither glibc nor this library's own contract, and would make
/// `MB_CUR_MAX` disagree with what `wctomb` actually emits. Conversion and
/// metadata derive from the same
/// selected category, including its native codec when it is a named locale.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Charset {
    /// 7-bit ASCII, the POSIX C locale's encoding (`ANSI_X3.4-1968`).
    ///
    /// Measured against host glibc 2.42 under `LC_ALL=C`: every byte `>= 0x80`
    /// is `EILSEQ` on decode — including a well-formed UTF-8 lead byte, which
    /// is rejected at the lead rather than consumed — and every wide character
    /// `>= U+0080` is `EILSEQ` on encode. `0x00..=0x7F` maps to itself.
    Ascii,
    /// UTF-8, as `C.UTF-8` (`MB_CUR_MAX == 6`, glibc's historical RFC 2279 size).
    Utf8,
}

/// glibc keeps the selected UTF-8 spelling in each category, including
/// locale_t snapshots. Only POSIX is canonicalized to C.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum BuiltinLocale {
    C,
    Utf8,
    Utf8Compact,
}

impl BuiltinLocale {
    const ALL: [Self; 3] = [Self::C, Self::Utf8, Self::Utf8Compact];

    const fn name(self) -> &'static CStr {
        match self {
            Self::C => c"C",
            Self::Utf8 => c"C.UTF-8",
            Self::Utf8Compact => c"C.utf8",
        }
    }

    fn charset(self) -> Charset {
        match self {
            Self::C => Charset::Ascii,
            Self::Utf8 | Self::Utf8Compact => Charset::Utf8,
        }
    }
}

impl From<Charset> for BuiltinLocale {
    fn from(charset: Charset) -> Self {
        match charset {
            Charset::Ascii => Self::C,
            Charset::Utf8 => Self::Utf8,
        }
    }
}

/// The process-wide built-in locale, or the fallback codec for a named locale.
///
/// DEFAULT IS `Ascii`, MATCHING glibc: a C program that never calls `setlocale`
/// runs in the `"C"` locale, where `MB_CUR_MAX` is 1 and `mbrtowc` refuses every
/// byte `>= 0x80`. fl previously started in UTF-8, which made
/// `setlocale(LC_ALL,NULL)` at startup report `C.UTF-8` where glibc reports `C`.
///
/// The flip is what makes the never-called-`setlocale` path agree with the
/// incumbent, and it is why the differential helpers that used to put only the
/// HOST into `C.UTF-8` (`libc::setlocale`) now put fl there too — otherwise they
/// would compare an ASCII fl against an UTF-8 glibc and fail for a reason that
/// has nothing to do with what they test.
/// PER-CATEGORY, not one value for the process. `setlocale(LC_NUMERIC, "C")`
/// must leave `LC_CTYPE` alone, and `setlocale(LC_ALL, NULL)` must be able to
/// report that they now differ — neither is expressible with a single slot.
///
/// Twelve slots, indexed by `locale_core::category_slot`, which skips `LC_ALL`.
/// `LC_ALL` sits at 6 in the MIDDLE of the numeric range, so indexing directly
/// by category number would leave a hole at the pseudo-category.
static ACTIVE_BUILTIN: [AtomicU8; locale_core::CATEGORY_COUNT] =
    [const { AtomicU8::new(BuiltinLocale::C as u8) }; locale_core::CATEGORY_COUNT];

/// Direct pointer for `nl_langinfo(CODESET)`, published in lockstep with `ACTIVE_BUILTIN`.
static ACTIVE_CODESET_PTR: AtomicPtr<c_char> =
    AtomicPtr::new(C_LOCALE_CODESET.as_ptr() as *mut c_char);

#[inline]
fn category_builtin(cat: c_int) -> BuiltinLocale {
    // LC_ALL has no slot. Conversion entrypoints consult LC_CTYPE.
    let slot = locale_core::category_slot(cat).unwrap_or(locale_core::LC_CTYPE as usize);
    match ACTIVE_BUILTIN[slot].load(Ordering::Acquire) {
        tag if tag == BuiltinLocale::Utf8 as u8 => BuiltinLocale::Utf8,
        tag if tag == BuiltinLocale::Utf8Compact as u8 => BuiltinLocale::Utf8Compact,
        _ => BuiltinLocale::C,
    }
}

/// The character set a single category is set to.
#[inline]
fn category_charset(cat: c_int) -> Charset {
    category_builtin(cat).charset()
}

/// The built-in character-set selection for metadata and transliteration.
///
/// This is `LC_CTYPE` specifically, not "the locale": POSIX puts character
/// classification and multibyte conversion under `LC_CTYPE`, so a program that
/// sets only `LC_NUMERIC` to `C.UTF-8` must NOT get a UTF-8 codec. Conversion
/// entrypoints use `active_multibyte_codec` to include named encoding data.
#[inline]
pub(crate) fn active_charset() -> Charset {
    if let Some(category) = thread_category(locale_core::LC_CTYPE) {
        return resolved_charset(category);
    }
    category_charset(locale_core::LC_CTYPE)
}

/// The actual conversion engine selected by LC_CTYPE. Named locale codecs
/// are built once, then borrowed without allocation or locks while converting.
pub(crate) use frankenlibc_core::iconv::MultibyteCodec;

#[inline]
pub(crate) fn active_multibyte_codec() -> MultibyteCodec {
    let category = thread_category(locale_core::LC_CTYPE)
        .or_else(|| global_named(locale_core::LC_CTYPE).map(Resolved::Named));
    if let Some(Resolved::Named(named)) = category {
        if let Some(codec) = named.single_byte_codec.as_ref() {
            return MultibyteCodec::SingleByte(codec);
        }
        if let Some(codec) = named.multibyte_codec {
            return MultibyteCodec::Stateless(codec);
        }
    }
    let charset =
        category.map_or_else(|| category_charset(locale_core::LC_CTYPE), resolved_charset);
    match charset {
        Charset::Ascii => MultibyteCodec::Ascii,
        Charset::Utf8 => MultibyteCodec::Utf8,
    }
}

/// Set one category, or every category when `cat` is `LC_ALL`.
fn set_category_builtin(cat: c_int, locale: BuiltinLocale) {
    let encoded = locale as u8;
    let cptr = codeset_ptr(locale.charset()) as *mut c_char;
    match locale_core::category_slot(cat) {
        Some(slot) => {
            ACTIVE_BUILTIN[slot].store(encoded, Ordering::Release);
            if slot == locale_core::LC_CTYPE as usize {
                ACTIVE_CODESET_PTR.store(cptr, Ordering::Release);
            }
        }
        None => {
            for slot in &ACTIVE_BUILTIN {
                slot.store(encoded, Ordering::Release);
            }
            ACTIVE_CODESET_PTR.store(cptr, Ordering::Release);
        }
    }
}

#[cfg(test)]
#[allow(dead_code)]
#[inline]
fn set_active_charset(charset: Charset) {
    set_category_builtin(locale_core::LC_ALL, charset.into());
}

/// Storage for the `LC_ALL` composite string.
///
/// glibc returns a pointer to internal storage that the next `setlocale` may
/// overwrite, and callers are expected to copy it. This mirrors that contract
/// rather than leaking a fresh allocation per query.
static COMPOSITE_BUF: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// Build the `LC_ALL` answer: a single name when every category agrees, and
/// glibc's `LC_CTYPE=..;LC_NUMERIC=..;..` composite when they do not.
///
/// Measured against glibc 2.42. With only `LC_CTYPE` moved to `C.UTF-8` it
/// answers the full twelve-field composite; with every category on the same
/// locale it answers the bare name. The field ORDER is glibc's, not the numeric
/// category order — see `locale_core::COMPOSITE_ORDER`.
fn lc_all_report() -> *const c_char {
    let first = category_name(locale_core::COMPOSITE_ORDER[0].1);
    if locale_core::COMPOSITE_ORDER
        .iter()
        .all(|(_, cat)| category_name(*cat) == first)
    {
        return first.as_ptr() as *const c_char;
    }

    let mut buf = crate::runtime_policy::lock_std_mutex_preserving_errno(&COMPOSITE_BUF);
    buf.clear();
    for (index, (name, cat)) in locale_core::COMPOSITE_ORDER.iter().enumerate() {
        if index > 0 {
            buf.push(b';');
        }
        buf.extend_from_slice(name.as_bytes());
        buf.push(b'=');
        // Names are NUL-terminated statics; the composite wants the text only.
        let text = category_name(*cat);
        buf.extend_from_slice(&text[..text.len() - 1]);
    }
    buf.push(0);
    buf.as_ptr() as *const c_char
}

/// Test hook: restore the startup locale so a test that selects one cannot
/// leak it into the arms libtest runs alongside it on other threads.
///
/// Restores `Ascii`, which is the startup default — not `Utf8`. A reset that
/// put the process somewhere it never starts would hide exactly the
/// cross-arm leakage it exists to prevent.
#[doc(hidden)]
pub fn locale_reset_active_charset_for_tests() {
    with_thread_locale(|selected| selected.set(None));
    frankenlibc_core::stdio::printf::clear_thread_numeric();
    // EVERY category, not just LC_CTYPE. A reset that left one category on
    // C.UTF-8 would make the next arm's `setlocale(LC_ALL, NULL)` return a
    // composite string, which is exactly the cross-arm leak this exists to stop.
    for slot in &NAMED {
        slot.store(std::ptr::null_mut(), Ordering::Release);
    }
    CTYPE_TABLES.store(std::ptr::null_mut(), Ordering::Release);
    set_category_builtin(locale_core::LC_ALL, BuiltinLocale::C);
    crate::ctype_abi::refresh_thread_ctype_slots();
}

/// The `nl_langinfo(CODESET)` string for `charset`.
#[cfg(test)]
#[allow(dead_code)]
#[inline]
fn codeset_for(charset: Charset) -> &'static [u8] {
    match charset {
        Charset::Ascii => C_LOCALE_CODESET,
        Charset::Utf8 => UTF8_LOCALE_CODESET,
    }
}

/// Which locale a requested name selects, or `None` if fl does not ship it.
///
/// `""` is deliberately NOT folded in with `"C"`, though `locale_core::
/// is_c_locale` groups them: POSIX gives `""` "derive from the environment"
/// semantics, and on a host whose `LANG` is a UTF-8 locale glibc answers
/// `setlocale(LC_ALL,"")` with that UTF-8 locale, not with `"C"`. Mapping `""`
/// onto the ASCII C locale would therefore be a fresh divergence introduced by
/// the very change meant to remove one.
#[inline]
fn builtin_for_request(name: &[u8]) -> Option<BuiltinLocale> {
    if name == b"POSIX" {
        return Some(BuiltinLocale::C);
    }
    BuiltinLocale::ALL
        .into_iter()
        .find(|locale| locale.name().to_bytes() == name)
}

// ---------------------------------------------------------------------------
// Named locales: glibc's compiled locale data
// ---------------------------------------------------------------------------

use frankenlibc_core::locale::data::{CategoryBlob, LocaleArchive};

/// One category of a named locale: the name `setlocale` reports (as the
/// caller spelled it, NUL-terminated) and the compiled blob. Loaded once per
/// (category, name, source trust) and kept for the process lifetime.
struct NamedCategory {
    category: c_int,
    name: Box<[u8]>,
    blob: CategoryBlob<'static>,
    /// Only default archive/directory data may be reused when environment
    /// paths are untrusted. A LOCPATH cache hit must not bypass that decision.
    system_source: bool,
    /// For LC_CTYPE: the wide-character class/case/width tables.
    ctype: Option<frankenlibc_core::locale::data::CtypeTables<'static>>,
    /// For LC_CTYPE: the single-byte tables, when they differ from C's.
    bytes: Option<&'static ByteCtype>,
    /// For a supported single-byte LC_CTYPE: native byte/Unicode conversion.
    /// Classification tables alone do not describe the external encoding.
    single_byte_codec: Option<frankenlibc_core::iconv::SingleByteCodec>,
    /// For a supported stateless multibyte LC_CTYPE: one scalar per character.
    multibyte_codec: Option<frankenlibc_core::iconv::StatelessMultibyteCodec>,
    /// Decoded LC_TIME strings, shared by formatting and parsing.
    time: OnceLock<Box<frankenlibc_core::time::TimeLocale<'static>>>,
    /// For LC_COLLATE: lazily parsed collation tables.
    collate: OnceLock<Option<frankenlibc_core::locale::collate::CollateTables<'static>>>,
}

/// A named LC_CTYPE's single-byte tables, glibc's `_NL_CTYPE_CLASS`,
/// `_NL_CTYPE_TOUPPER` and `_NL_CTYPE_TOLOWER`: 384 entries each, for
/// `c` in -128..=255, in `<ctype.h>`'s bit layout. Kept only when they differ
/// from the C tables -- in UTF-8 locales that is the Turkic dotless i
/// (tr_TR: `toupper('i') == 'i'`, `tolower('I') == 'I'`, because their case
/// partners are multibyte), in single-byte locales the upper half.
pub(crate) struct ByteCtype {
    pub(crate) class: [u16; 384],
    pub(crate) toupper: [i32; 384],
    pub(crate) tolower: [i32; 384],
}

/// Set once any loaded LC_CTYPE has [`ByteCtype`] tables; until then every
/// byte classification is the C table's, with no locale lookup.
static NON_C_BYTE_CTYPE: AtomicBool = AtomicBool::new(false);

fn byte_ctype_from_blob(blob: &CategoryBlob<'static>) -> Option<&'static ByteCtype> {
    let table = |index: usize, width: usize| -> Option<&[u8]> {
        let off = blob.offset(index)?;
        blob.bytes().get(off..off.checked_add(384 * width)?)
    };
    let (class, upper, lower) = (table(0, 2)?, table(1, 4)?, table(3, 4)?);
    let mut tables = ByteCtype {
        class: [0; 384],
        toupper: [0; 384],
        tolower: [0; 384],
    };
    for i in 0..384 {
        tables.class[i] = u16::from_ne_bytes([class[2 * i], class[2 * i + 1]]);
        let word =
            |t: &[u8]| i32::from_ne_bytes([t[4 * i], t[4 * i + 1], t[4 * i + 2], t[4 * i + 3]]);
        tables.toupper[i] = word(upper);
        tables.tolower[i] = word(lower);
    }
    if tables.class == crate::ctype_abi::CTYPE_B_TABLE
        && tables.toupper == crate::ctype_abi::TOUPPER_TABLE
        && tables.tolower == crate::ctype_abi::TOLOWER_TABLE
    {
        return None;
    }
    NON_C_BYTE_CTYPE.store(true, Ordering::Release);
    Some(Box::leak(Box::new(tables)))
}

fn category_byte_ctype(category: Resolved) -> Option<&'static ByteCtype> {
    match category {
        Resolved::Named(n) => n.bytes,
        Resolved::Builtin(_) => None,
    }
}

/// The calling thread's LC_CTYPE byte tables (`None`: the C tables).
#[inline]
pub(crate) fn thread_byte_ctype() -> Option<&'static ByteCtype> {
    if !NON_C_BYTE_CTYPE.load(Ordering::Acquire) {
        return None;
    }
    named(locale_core::LC_CTYPE).and_then(|n| n.bytes)
}

/// The byte tables of a `locale_t`'s LC_CTYPE (`None`: the C tables).
pub(crate) fn handle_byte_ctype(handle: LocaleT) -> Option<&'static ByteCtype> {
    if !NON_C_BYTE_CTYPE.load(Ordering::Acquire) {
        return None;
    }
    let slot = locale_core::category_slot(locale_core::LC_CTYPE)?;
    categories_for_handle(handle).and_then(|categories| category_byte_ctype(categories[slot]))
}

/// The wide-character tables of the active LC_CTYPE (null: see
/// [`wide_ctype`]).
static CTYPE_TABLES: AtomicPtr<frankenlibc_core::locale::data::CtypeTables<'static>> =
    AtomicPtr::new(std::ptr::null_mut());

/// How wide-character classification, case mapping and `wcwidth` behave.
#[allow(dead_code)]
#[derive(Clone, Copy)]
pub(crate) enum WideCtype {
    /// The C/POSIX locale: ASCII only, as glibc's built-in C locale.
    Ascii,
    /// The active locale's compiled tables.
    Tables(&'static frankenlibc_core::locale::data::CtypeTables<'static>),
    /// UTF-8 with no locale data available: fl's built-in Unicode tables.
    Builtin,
}

#[cold]
#[inline(never)]
fn wide_ctype_thread_override(category: Resolved) -> WideCtype {
    let tables = match category {
        Resolved::Named(n) => n.ctype.as_ref(),
        Resolved::Builtin(BuiltinLocale::C) => None,
        Resolved::Builtin(BuiltinLocale::Utf8 | BuiltinLocale::Utf8Compact) => {
            // SAFETY: cached pointers refer to immutable, leaked tables.
            unsafe { c_utf8_ctype_tables().as_ref() }
        }
    };
    if let Some(tables) = tables {
        return WideCtype::Tables(tables);
    }
    match resolved_charset(category) {
        Charset::Ascii => WideCtype::Ascii,
        Charset::Utf8 => WideCtype::Builtin,
    }
}

#[inline(always)]
pub(crate) fn wide_ctype() -> WideCtype {
    if THREAD_LOCALE_EVER_USED.load(Ordering::Relaxed)
        && let Some(category) = thread_category(locale_core::LC_CTYPE)
    {
        return wide_ctype_thread_override(category);
    }
    // SAFETY: published pointers come from leaked, never-freed tables.
    if let Some(t) = unsafe { CTYPE_TABLES.load(Ordering::Acquire).as_ref() } {
        return WideCtype::Tables(t);
    }
    match category_charset(locale_core::LC_CTYPE) {
        Charset::Ascii => WideCtype::Ascii,
        Charset::Utf8 => WideCtype::Builtin,
    }
}

/// Borrow the immutable LC_CTYPE tables of an explicit locale object without
/// selecting it on this thread. The copied category view does not borrow the
/// handle registry, and loaded tables remain alive independently of the object.
/// Null/unknown handles retain the existing current-locale fallback; POSIX does
/// not define those inputs (or LC_GLOBAL_LOCALE) for the wide `_l` functions.
#[inline]
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn handle_wide_ctype(handle: LocaleT) -> WideCtype {
    if handle.is_null() {
        return wide_ctype();
    }
    categories_for_handle(handle).map_or_else(wide_ctype, |categories| {
        wide_ctype_thread_override(categories[locale_core::LC_CTYPE as usize])
    })
}

/// glibc's C.UTF-8 is compiled locale data too; use it when installed so
/// classification matches the system's Unicode version.
fn c_utf8_ctype_tables() -> *mut frankenlibc_core::locale::data::CtypeTables<'static> {
    static TABLES: OnceLock<usize> = OnceLock::new();
    *TABLES.get_or_init(|| {
        load_category(locale_core::LC_CTYPE, b"C.utf8")
            .and_then(|n| n.ctype.as_ref())
            .map_or(0, |t| (t as *const _) as usize)
    }) as *mut _
}

/// Per-category named locale (by `category_slot`); null = built-in C data.
static NAMED: [AtomicPtr<NamedCategory>; locale_core::CATEGORY_COUNT] =
    [const { AtomicPtr::new(std::ptr::null_mut()) }; locale_core::CATEGORY_COUNT];

/// Whether any category is on a named locale (keeps the C fast paths free
/// of per-category loads until one is).
static NAMED_ANY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Every category ever loaded, reused for later requests.
static LOADED: Mutex<Vec<&'static NamedCategory>> = Mutex::new(Vec::new());

#[inline]
fn global_named(category: c_int) -> Option<&'static NamedCategory> {
    if !NAMED_ANY.load(Ordering::Acquire) {
        return None;
    }
    let slot = locale_core::category_slot(category)?;
    // SAFETY: published pointers come from leaked `NamedCategory` values.
    unsafe { NAMED[slot].load(Ordering::Acquire).as_ref() }
}

#[inline]
fn named(category: c_int) -> Option<&'static NamedCategory> {
    match thread_category(category) {
        Some(Resolved::Named(n)) => Some(n),
        // An explicit C category overrides a named global category too.
        Some(Resolved::Builtin(_)) => None,
        None => global_named(category),
    }
}

/// GNU iconv takes transliteration rules from the converting thread's
/// LC_CTYPE at call time, even for descriptors opened in a different locale.
pub(crate) fn iconv_in_current_locale(
    descriptor: &mut frankenlibc_core::iconv::IconvDescriptor,
    input: Option<&[u8]>,
    output: &mut [u8],
) -> Result<frankenlibc_core::iconv::IconvResult, frankenlibc_core::iconv::IconvError> {
    let ctype = named(locale_core::LC_CTYPE).map(|category| category.blob);
    descriptor.set_translit_utf8_locale(matches!(active_charset(), Charset::Utf8));
    frankenlibc_core::iconv::iconv_with_ctype(descriptor, input, output, ctype)
}

/// Map a whole file read-only for the process lifetime.
fn map_file(path: &[u8]) -> Option<&'static [u8]> {
    let mut stack_buf = [0u8; 512];
    let heap_buf;
    let cpath_ptr = if path.len() < stack_buf.len() {
        stack_buf[..path.len()].copy_from_slice(path);
        stack_buf[path.len()] = 0;
        stack_buf.as_ptr()
    } else {
        let mut v = Vec::with_capacity(path.len() + 1);
        v.extend_from_slice(path);
        v.push(0);
        heap_buf = v;
        heap_buf.as_ptr()
    };
    // SAFETY: NUL-terminated path; the mapping is never unmapped.
    unsafe {
        let fd = frankenlibc_core::syscall::sys_openat(
            libc::AT_FDCWD,
            cpath_ptr,
            libc::O_RDONLY | libc::O_CLOEXEC,
            0,
        )
        .ok()?;
        let mut st: libc::stat = std::mem::zeroed();
        let ok =
            frankenlibc_core::syscall::sys_fstat(fd, (&mut st as *mut libc::stat).cast()).is_ok();
        let len = st.st_size as usize;
        let map = if ok && len > 0 {
            frankenlibc_core::syscall::sys_mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                fd,
                0,
            )
            .ok()
        } else {
            None
        };
        let _ = frankenlibc_core::syscall::sys_close(fd);
        map.map(|p| std::slice::from_raw_parts(p.cast_const(), len))
    }
}

/// The system locale archive (glibc's default location).
fn locale_archive() -> Option<LocaleArchive<'static>> {
    static ARCHIVE: OnceLock<Option<LocaleArchive<'static>>> = OnceLock::new();
    *ARCHIVE.get_or_init(|| LocaleArchive::parse(map_file(b"/usr/lib/locale/locale-archive")?))
}

/// The file a category lives in inside an unpacked locale directory.
fn category_file(category: c_int) -> Option<&'static [u8]> {
    Some(match category {
        0 => b"LC_CTYPE",
        1 => b"LC_NUMERIC",
        2 => b"LC_TIME",
        3 => b"LC_COLLATE",
        4 => b"LC_MONETARY",
        5 => b"LC_MESSAGES/SYS_LC_MESSAGES",
        7 => b"LC_PAPER",
        8 => b"LC_NAME",
        9 => b"LC_ADDRESS",
        10 => b"LC_TELEPHONE",
        11 => b"LC_MEASUREMENT",
        12 => b"LC_IDENTIFICATION",
        _ => return None,
    })
}

/// Map a validated category from one unpacked locale directory.
fn directory_category(
    dir: &[u8],
    candidate: &[u8],
    file: &[u8],
    category: c_int,
) -> Option<CategoryBlob<'static>> {
    let total_len = dir.len() + 1 + candidate.len() + 1 + file.len();
    let mut stack_path = [0u8; 512];
    let bytes = if total_len <= stack_path.len() {
        let mut pos = 0;
        stack_path[pos..pos + dir.len()].copy_from_slice(dir);
        pos += dir.len();
        stack_path[pos] = b'/';
        pos += 1;
        stack_path[pos..pos + candidate.len()].copy_from_slice(candidate);
        pos += candidate.len();
        stack_path[pos] = b'/';
        pos += 1;
        stack_path[pos..pos + file.len()].copy_from_slice(file);
        map_file(&stack_path[..total_len])
    } else {
        let mut path = Vec::with_capacity(total_len);
        path.extend_from_slice(dir);
        path.push(b'/');
        path.extend_from_slice(candidate);
        path.push(b'/');
        path.extend_from_slice(file);
        map_file(&path)
    };
    CategoryBlob::parse(category as usize, bytes?)
}

/// Load a named category from the archive or unpacked locale directories.
fn load_category(category: c_int, name: &[u8]) -> Option<&'static NamedCategory> {
    if name.contains(&b'/') || name == b"." || name == b".." {
        return None;
    }
    let environment_allowed = !is_secure_execution();
    let mut loaded = crate::runtime_policy::lock_std_mutex_preserving_errno(&LOADED);
    if let Some(hit) = loaded.iter().find(|n| {
        n.category == category
            && n.name[..n.name.len() - 1] == *name
            && (environment_allowed || n.system_source)
    }) {
        return Some(hit);
    }
    let file = category_file(category)?;
    #[cfg(not(test))]
    let locpath_os = crate::stdlib_abi::secure_var_os("LOCPATH").filter(|v| !v.is_empty());
    #[cfg(test)]
    let locpath_os = if environment_allowed {
        std::env::var_os("LOCPATH").filter(|v| !v.is_empty())
    } else {
        None
    };
    let locpath_bytes: Option<&[u8]> = locpath_os
        .as_deref()
        .map(std::os::unix::ffi::OsStrExt::as_bytes);
    let mut system_source = true;
    let mut blob = None;
    let mut norm_buf = [0u8; 128];
    let norm_heap: Option<Vec<u8>>;
    let mut second_candidate: Option<&[u8]> = None;
    if let Some(dot) = name.iter().position(|&b| b == b'.') {
        let rest = &name[dot + 1..];
        let (codeset, modifier) = match rest.iter().position(|&b| b == b'@') {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, &[][..]),
        };
        let mut cs_stack = [0u8; 64];
        let cs_heap;
        let norm_codeset: &[u8] = if codeset.len() <= 60 {
            let mut n = 0usize;
            let mut all_digit = true;
            for &b in codeset {
                if b.is_ascii_alphanumeric() {
                    let lower = b.to_ascii_lowercase();
                    if !lower.is_ascii_digit() {
                        all_digit = false;
                    }
                    cs_stack[n] = lower;
                    n += 1;
                }
            }
            if n > 0 && all_digit {
                cs_stack.copy_within(0..n, 3);
                cs_stack[..3].copy_from_slice(b"iso");
                n += 3;
            }
            &cs_stack[..n]
        } else {
            cs_heap = frankenlibc_core::locale::data::normalize_codeset(codeset);
            &cs_heap
        };
        let total = (dot + 1) + norm_codeset.len() + modifier.len();
        if total <= norm_buf.len() {
            norm_buf[..=dot].copy_from_slice(&name[..=dot]);
            norm_buf[dot + 1..dot + 1 + norm_codeset.len()].copy_from_slice(norm_codeset);
            norm_buf[dot + 1 + norm_codeset.len()..total].copy_from_slice(modifier);
            if &norm_buf[..total] != name {
                second_candidate = Some(&norm_buf[..total]);
            }
        } else {
            let mut v = Vec::with_capacity(total);
            v.extend_from_slice(&name[..=dot]);
            v.extend_from_slice(norm_codeset);
            v.extend_from_slice(modifier);
            if v.as_slice() != name {
                norm_heap = Some(v);
                second_candidate = norm_heap.as_deref();
            }
        }
    }
    let candidates = [Some(name), second_candidate];
    if locpath_bytes.is_none()
        && let Some(archive) = locale_archive()
    {
        for candidate in candidates.into_iter().flatten() {
            if let Some(blobs) = archive.find(candidate)
                && let Some(b) = blobs[category as usize]
            {
                blob = Some(b);
                break;
            }
        }
    }
    if blob.is_none() {
        // glibc searches all directories for one spelling before trying the
        // normalized spelling. The system directory is last even with LOCPATH
        // set; only the packed archive is disabled by an explicit search path.
        for candidate in candidates.into_iter().flatten() {
            blob = locpath_bytes.and_then(|paths| {
                paths
                    .split(|&b| b == b':')
                    .filter(|dir| !dir.is_empty())
                    .find_map(|dir| directory_category(dir, candidate, file, category))
            });
            if blob.is_some() {
                system_source = false;
                break;
            }
            blob = directory_category(b"/usr/lib/locale", candidate, file, category);
            if blob.is_some() {
                break;
            }
        }
    }
    let blob = blob?;
    let mut stored = Vec::with_capacity(name.len() + 1);
    stored.extend_from_slice(name);
    stored.push(0);
    let (single_byte_codec, multibyte_codec) = if category == locale_core::LC_CTYPE {
        let codeset = blob.string(14)?;
        if codeset.eq_ignore_ascii_case(b"UTF-8") {
            (None, None)
        } else if blob.word(13)? == 1 {
            (
                Some(frankenlibc_core::iconv::SingleByteCodec::from_name(
                    codeset,
                )?),
                None,
            )
        } else {
            // An accepted locale must have a working conversion engine, not
            // merely a CODESET string. Only stateless engines whose partial
            // prefix fits mbstate_t are admitted; shift-state and decomposing
            // encodings still need their own restart-state representation.
            let codec = frankenlibc_core::iconv::StatelessMultibyteCodec::from_name(codeset)?;
            if blob.word(13)? as usize != codec.max_width() {
                return None;
            }
            (None, Some(codec))
        }
    } else {
        (None, None)
    };
    let (ctype, bytes) = if category == locale_core::LC_CTYPE {
        (
            frankenlibc_core::locale::data::CtypeTables::from_blob(&blob),
            byte_ctype_from_blob(&blob),
        )
    } else {
        (None, None)
    };
    let entry: &'static NamedCategory = Box::leak(Box::new(NamedCategory {
        category,
        name: stored.into_boxed_slice(),
        blob,
        system_source,
        ctype,
        bytes,
        single_byte_codec,
        multibyte_codec,
        time: OnceLock::new(),
        collate: OnceLock::new(),
    }));
    if loaded.is_empty() {
        loaded.reserve(24);
    }
    loaded.push(entry);
    Some(entry)
}

/// What a requested locale name selects for one category.
#[derive(Clone, Copy)]
enum Resolved {
    Builtin(BuiltinLocale),
    Named(&'static NamedCategory),
}

fn resolve_category(category: c_int, name: &[u8]) -> Option<Resolved> {
    if let Some(locale) = builtin_for_request(name) {
        return Some(Resolved::Builtin(locale));
    }
    load_category(category, name).map(Resolved::Named)
}

/// Built-in fallback used for category metadata and Unicode transliteration.
/// Conversion dispatch uses `active_multibyte_codec` and the named codec too.
fn named_charset(n: &NamedCategory) -> Charset {
    // CODESET is LC_CTYPE item 14.
    match n.blob.string(14) {
        Some(cs) if cs.eq_ignore_ascii_case(b"UTF-8") => Charset::Utf8,
        _ => Charset::Ascii,
    }
}

#[inline]
fn resolved_charset(category: Resolved) -> Charset {
    match category {
        Resolved::Builtin(locale) => locale.charset(),
        Resolved::Named(n) => named_charset(n),
    }
}

#[inline]
fn resolved_name(category: Resolved) -> &'static [u8] {
    match category {
        Resolved::Builtin(locale) => locale.name().to_bytes_with_nul(),
        Resolved::Named(n) => &n.name,
    }
}

fn apply_category(category: c_int, resolved: Resolved) {
    let Some(slot) = locale_core::category_slot(category) else {
        return;
    };
    if category == locale_core::LC_NUMERIC {
        // printf's radix, and the `'` flag's separator and group sizes.
        let (decimal_point, separator, grouping) = match &resolved {
            Resolved::Named(n) => {
                let field = |index: usize| -> &'static [u8] {
                    n.blob.offset(index).map_or(&[], |off| {
                        let bytes = &n.blob.bytes()[off..];
                        &bytes[..bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len())]
                    })
                };
                (field(0), field(1), field(2))
            }
            Resolved::Builtin(_) => (&b"."[..], &[][..], &[][..]),
        };
        frankenlibc_core::stdio::printf::set_numeric_decimal_point(decimal_point);
        frankenlibc_core::stdio::printf::set_numeric_grouping(separator, grouping);
    }
    match resolved {
        Resolved::Builtin(locale) => {
            NAMED[slot].store(std::ptr::null_mut(), Ordering::Release);
            set_category_builtin(category, locale);
            if category == locale_core::LC_CTYPE {
                let tables = match locale.charset() {
                    Charset::Ascii => std::ptr::null_mut(),
                    Charset::Utf8 => c_utf8_ctype_tables(),
                };
                CTYPE_TABLES.store(tables, Ordering::Release);
            }
        }
        Resolved::Named(n) => {
            NAMED[slot].store((n as *const NamedCategory).cast_mut(), Ordering::Release);
            NAMED_ANY.store(true, Ordering::Release);
            let charset = if category == locale_core::LC_CTYPE {
                named_charset(n)
            } else {
                Charset::Ascii
            };
            set_category_builtin(category, charset.into());
            if category == locale_core::LC_CTYPE {
                let tables = n.ctype.as_ref().map_or(std::ptr::null_mut(), |t| {
                    (t as *const frankenlibc_core::locale::data::CtypeTables<'static>).cast_mut()
                });
                CTYPE_TABLES.store(tables, Ordering::Release);
            }
            if category == locale_core::LC_CTYPE
                && let Some(off) = n.blob.offset(14)
            {
                ACTIVE_CODESET_PTR.store(
                    n.blob.bytes()[off..].as_ptr().cast::<c_char>().cast_mut(),
                    Ordering::Release,
                );
            }
        }
    }
    if category == locale_core::LC_CTYPE {
        crate::ctype_abi::refresh_thread_ctype_slots();
    }
}

#[inline]
fn global_category(category: c_int) -> Resolved {
    global_named(category).map_or_else(
        || Resolved::Builtin(category_builtin(category)),
        Resolved::Named,
    )
}

/// The name `setlocale` reports for one category. Always process-global,
/// even when the calling thread has selected an explicit locale object.
fn category_name(category: c_int) -> &'static [u8] {
    resolved_name(global_category(category))
}

/// The environment's locale name for one category: `LC_ALL`, then the
/// category's own variable, then `LANG`, then `"C"`; empty values don't count.
fn env_name_for_category(category: c_int) -> Vec<u8> {
    fn var(name: &str) -> Option<Vec<u8>> {
        let value = std::env::var_os(name)?;
        let bytes = value.as_os_str().as_bytes().to_vec();
        if bytes.is_empty() { None } else { Some(bytes) }
    }
    let specific = locale_core::COMPOSITE_ORDER
        .iter()
        .find(|(_, cat)| *cat == category)
        .map(|(name, _)| *name);
    var("LC_ALL")
        .or_else(|| specific.and_then(var))
        .or_else(|| var("LANG"))
        .unwrap_or_else(|| b"C".to_vec())
}

/// Resolve all selected categories before publishing any state. A semicolon
/// distinguishes GNU composite names from ordinary locale names. In a composite
/// every selected category must occur, and the last assignment to a category wins.
fn resolve_categories(
    mask: c_int,
    name: &[u8],
    mut categories: LocaleCategories,
) -> Result<LocaleCategories, c_int> {
    let mut names = [name; locale_core::CATEGORY_COUNT];
    if name.contains(&b';') {
        let mut assigned = 0;
        let mut rest = name;
        while let Some(eq) = rest.iter().position(|&b| b == b'=') {
            let slot = locale_core::COMPOSITE_ORDER
                .iter()
                .position(|(key, _)| key.as_bytes() == &rest[..eq])
                .ok_or(libc::EINVAL)?;
            let value = &rest[eq + 1..];
            let end = value.iter().position(|&b| b == b';').unwrap_or(value.len());
            names[slot] = &value[..end];
            assigned |= 1 << locale_core::COMPOSITE_ORDER[slot].1;
            rest = value.get(end + 1..).unwrap_or_default();
        }
        if assigned & mask != mask {
            return Err(libc::EINVAL);
        }
    }

    for (slot, ((_, cat), name)) in locale_core::COMPOSITE_ORDER
        .into_iter()
        .zip(names)
        .enumerate()
    {
        if mask & (1 << cat) == 0 {
            continue;
        }
        let env_name;
        let request = if name.is_empty() {
            env_name = env_name_for_category(cat);
            env_name.as_slice()
        } else {
            name
        };
        categories[slot] = resolve_category(cat, request).ok_or(libc::ENOENT)?;
    }
    Ok(categories)
}

/// Static `struct lconv` for the C locale.
///
/// POSIX specifies that localeconv() returns a pointer to a static struct
/// that is overwritten by subsequent calls. We keep a single global instance.
static LCONV: LConv = LConv {
    decimal_point: b".\0" as *const u8 as *const c_char,
    thousands_sep: b"\0" as *const u8 as *const c_char,
    grouping: b"\0" as *const u8 as *const c_char,
    int_curr_symbol: b"\0" as *const u8 as *const c_char,
    currency_symbol: b"\0" as *const u8 as *const c_char,
    mon_decimal_point: b"\0" as *const u8 as *const c_char,
    mon_thousands_sep: b"\0" as *const u8 as *const c_char,
    mon_grouping: b"\0" as *const u8 as *const c_char,
    positive_sign: b"\0" as *const u8 as *const c_char,
    negative_sign: b"\0" as *const u8 as *const c_char,
    int_frac_digits: 127, // CHAR_MAX
    frac_digits: 127,
    p_cs_precedes: 127,
    p_sep_by_space: 127,
    n_cs_precedes: 127,
    n_sep_by_space: 127,
    p_sign_posn: 127,
    n_sign_posn: 127,
    int_p_cs_precedes: 127,
    int_p_sep_by_space: 127,
    int_n_cs_precedes: 127,
    int_n_sep_by_space: 127,
    int_p_sign_posn: 127,
    int_n_sign_posn: 127,
};

/// C-compatible `struct lconv`.
#[repr(C)]
pub struct LConv {
    decimal_point: *const c_char,
    thousands_sep: *const c_char,
    grouping: *const c_char,
    int_curr_symbol: *const c_char,
    currency_symbol: *const c_char,
    mon_decimal_point: *const c_char,
    mon_thousands_sep: *const c_char,
    mon_grouping: *const c_char,
    positive_sign: *const c_char,
    negative_sign: *const c_char,
    int_frac_digits: c_char,
    frac_digits: c_char,
    p_cs_precedes: c_char,
    p_sep_by_space: c_char,
    n_cs_precedes: c_char,
    n_sep_by_space: c_char,
    p_sign_posn: c_char,
    n_sign_posn: c_char,
    int_p_cs_precedes: c_char,
    int_p_sep_by_space: c_char,
    int_n_cs_precedes: c_char,
    int_n_sep_by_space: c_char,
    int_p_sign_posn: c_char,
    int_n_sign_posn: c_char,
}

// SAFETY: LConv contains only static pointers and scalars, all read-only.
unsafe impl Sync for LConv {}

// ---------------------------------------------------------------------------
// setlocale
// ---------------------------------------------------------------------------

/// POSIX `setlocale`.
///
/// Queries report the selected category names. C, POSIX, C.UTF-8 and C.utf8
/// are built in. Other names require compiled locale data.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setlocale(category: c_int, locale: *const c_char) -> *const c_char {
    let (_mode, decision) =
        runtime_policy::decide(ApiFamily::Locale, category as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::Locale, decision.profile, 5, true);
        return std::ptr::null();
    }

    // Validate category.
    if !locale_core::valid_category(category) {
        unsafe { set_abi_errno(libc::EINVAL) };
        runtime_policy::observe(ApiFamily::Locale, decision.profile, 5, true);
        return std::ptr::null();
    }

    // Query mode: locale is NULL. Reports what THIS CATEGORY is set to, and for
    // `LC_ALL` either the shared name or glibc's composite string when the
    // categories disagree.
    if locale.is_null() {
        runtime_policy::observe(ApiFamily::Locale, decision.profile, 5, false);
        return if category == locale_core::LC_ALL {
            lc_all_report()
        } else {
            category_name(category).as_ptr() as *const c_char
        };
    }

    // Parse the locale name with a known-region bound. A non-NUL-terminated
    // pointer must be rejected instead of walking unbounded memory. (bd-z4k96)
    let Some(name) = (unsafe { bounded_cstr_slice(locale) }) else {
        runtime_policy::observe(ApiFamily::Locale, decision.profile, 5, true);
        return std::ptr::null();
    };

    if category != locale_core::LC_ALL {
        let env_req;
        let req: &[u8] = if name.is_empty() {
            env_req = env_name_for_category(category);
            &env_req
        } else {
            name
        };
        let Some(r) = resolve_category(category, req) else {
            unsafe { set_abi_errno(libc::ENOENT) };
            runtime_policy::observe(ApiFamily::Locale, decision.profile, 8, true);
            return std::ptr::null();
        };
        apply_category(category, r);
        bump_catalog_counter();
        runtime_policy::observe(ApiFamily::Locale, decision.profile, 8, false);
        return category_name(category).as_ptr() as *const c_char;
    }

    let resolved = match resolve_categories(libc::LC_ALL_MASK, name, C_CATEGORIES) {
        Ok(categories) => categories,
        Err(error) => {
            unsafe { set_abi_errno(error) };
            runtime_policy::observe(ApiFamily::Locale, decision.profile, 8, true);
            return std::ptr::null();
        }
    };
    for ((_, cat), category) in locale_core::COMPOSITE_ORDER.into_iter().zip(resolved) {
        apply_category(cat, category);
    }
    bump_catalog_counter();
    runtime_policy::observe(ApiFamily::Locale, decision.profile, 8, false);
    lc_all_report()
}

/// The maximum multibyte width of the ACTIVE conversion codec.
///
/// Both values are measured against host glibc 2.42 rather than reasoned from
/// the encodings: `LC_ALL=C` reports 1, `LC_ALL=C.UTF-8` reports 6. The six is
/// glibc's historical RFC 2279 size and is deliberately larger than the four
/// bytes RFC 3629 can actually need, which is why callers size buffers by this
/// value and not by what `wctomb` emits.
#[inline]
pub(crate) fn mb_cur_max() -> libc::size_t {
    match active_multibyte_codec() {
        MultibyteCodec::Ascii | MultibyteCodec::SingleByte(_) => 1,
        MultibyteCodec::Utf8 => 6,
        MultibyteCodec::Stateless(codec) => codec.max_width(),
    }
}

// ---------------------------------------------------------------------------
// localeconv
// ---------------------------------------------------------------------------

/// POSIX `localeconv`.
///
/// Returns a pointer to a static `struct lconv` with C-locale defaults.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn localeconv() -> *const LConv {
    if let Some(lconv) = named_localeconv() {
        return lconv;
    }
    // Deployed strict mode can only return Allow for Locale, and this
    // input-free entrypoint always returns the same immutable C-locale table.
    // Skip the observation-only policy round trip; hardened mode and tests keep
    // the full path below.
    if runtime_policy::strict_passthrough_active() {
        return &LCONV;
    }
    let (_, decision) = runtime_policy::decide(ApiFamily::Locale, 0, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::Locale, decision.profile, 4, true);
        return std::ptr::null();
    }
    runtime_policy::observe(ApiFamily::Locale, decision.profile, 4, false);
    &LCONV
}

/// Collation tables when LC_COLLATE is on a named locale with rules
/// (`None` for byte-order collation, including C and C.UTF-8).
#[allow(dead_code)]
#[inline]
pub(crate) fn named_collate() -> Option<frankenlibc_core::locale::collate::CollateTables<'static>> {
    let n = named(locale_core::LC_COLLATE)?;
    *n.collate
        .get_or_init(|| frankenlibc_core::locale::collate::CollateTables::from_blob(&n.blob))
}

/// YESEXPR and NOEXPR from the same selected LC_MESSAGES category.
pub(crate) fn named_response_patterns() -> Option<[Option<&'static [u8]>; 2]> {
    let messages = named(locale_core::LC_MESSAGES)?;
    Some([messages.blob.string(0), messages.blob.string(1)])
}

/// LC_TIME names, whole-number alternative digits, and composite formats.
pub(crate) fn named_time_locale() -> Option<&'static frankenlibc_core::time::TimeLocale<'static>> {
    let n = named(locale_core::LC_TIME)?;
    Some(n.time.get_or_init(|| {
        let s = |i: usize| n.blob.string(i).unwrap_or(b"");
        let alt_month = |base: usize, ordinary: usize, i: usize| {
            n.blob.string(base + i).unwrap_or_else(|| s(ordinary + i))
        };
        // ALT_DIGITS contains up to 100 NUL-terminated strings. Pin the
        // read to this item even if a truncated locale omits some entries.
        let item = n.blob.offset(47).map_or(&[][..], |start| {
            let end = (0..n.blob.len())
                .filter_map(|i| n.blob.offset(i))
                .filter(|&off| off > start)
                .min()
                .unwrap_or(n.blob.bytes().len());
            &n.blob.bytes()[start..end]
        });
        let mut entries = item.split_inclusive(|&b| b == 0);
        Box::new(frankenlibc_core::time::TimeLocale {
            abday: std::array::from_fn(s),
            day: std::array::from_fn(|i| s(7 + i)),
            abmon: std::array::from_fn(|i| s(14 + i)),
            mon: std::array::from_fn(|i| s(26 + i)),
            altmon: std::array::from_fn(|i| alt_month(111, 26, i)),
            abaltmon: std::array::from_fn(|i| alt_month(135, 14, i)),
            alt_digits: std::array::from_fn(|_| {
                entries
                    .next()
                    .and_then(|entry| entry.strip_suffix(&[0]))
                    .unwrap_or(b"")
            }),
            am_pm: [s(38), s(39)],
            d_t_fmt: s(40),
            d_fmt: s(41),
            t_fmt: s(42),
            t_fmt_ampm: s(43),
        })
    }))
}

pub(crate) struct TimeParseLocale {
    pub(crate) time: &'static frankenlibc_core::time::TimeLocale<'static>,
    pub(crate) ctype: Option<&'static ByteCtype>,
}

pub(crate) fn time_parse_locale() -> Option<TimeParseLocale> {
    Some(TimeParseLocale {
        time: named_time_locale()?,
        ctype: thread_byte_ctype(),
    })
}

/// Retain the active monetary category independently of localeconv's mutable
/// result object. C monetary formatting falls back to LC_NUMERIC's radix;
/// None identifies the unchanged C/POSIX fast path with a dot radix.
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn monetary_format_locale()
-> Option<frankenlibc_core::locale::strfmon::MonetaryLocale<'static>> {
    use frankenlibc_core::locale::strfmon::MonetaryLocale;

    let monetary = named(locale_core::LC_MONETARY);
    let numeric_radix = named(locale_core::LC_NUMERIC)
        .and_then(|category| category.blob.string(0))
        .filter(|radix| !radix.is_empty())
        .unwrap_or(b".");
    let Some(category) = monetary else {
        return (numeric_radix != b".").then_some(MonetaryLocale {
            decimal_point: numeric_radix,
            ..MonetaryLocale::C
        });
    };
    let string = |index| category.blob.string(index).unwrap_or(b"");
    let byte = |index| category.blob.byte(index).unwrap_or(127);
    let monetary_radix = string(2);
    Some(MonetaryLocale {
        currency_symbol: string(1),
        int_curr_symbol: string(0),
        decimal_point: if monetary_radix.is_empty() {
            numeric_radix
        } else {
            monetary_radix
        },
        thousands_sep: string(3),
        grouping: string(4),
        positive_sign: string(5),
        negative_sign: string(6),
        int_frac_digits: byte(7),
        frac_digits: byte(8),
        p_cs_precedes: byte(9),
        p_sep_by_space: byte(10),
        n_cs_precedes: byte(11),
        n_sep_by_space: byte(12),
        p_sign_posn: byte(13),
        n_sign_posn: byte(14),
        int_p_cs_precedes: byte(16),
        int_p_sep_by_space: byte(17),
        int_n_cs_precedes: byte(18),
        int_n_sep_by_space: byte(19),
        int_p_sign_posn: byte(20),
        int_n_sign_posn: byte(21),
    })
}

/// `localeconv`'s result when LC_NUMERIC or LC_MONETARY is on a named
/// locale. Like glibc, one process-wide struct refilled on each call.
struct NamedLconvCell(std::cell::UnsafeCell<LConv>);
// SAFETY: POSIX makes localeconv's result non-reentrant; concurrent callers
// racing on it is the documented C contract, as in glibc.
unsafe impl Sync for NamedLconvCell {}
static NAMED_LCONV: NamedLconvCell = NamedLconvCell(std::cell::UnsafeCell::new(LConv {
    decimal_point: std::ptr::null(),
    thousands_sep: std::ptr::null(),
    grouping: std::ptr::null(),
    int_curr_symbol: std::ptr::null(),
    currency_symbol: std::ptr::null(),
    mon_decimal_point: std::ptr::null(),
    mon_thousands_sep: std::ptr::null(),
    mon_grouping: std::ptr::null(),
    positive_sign: std::ptr::null(),
    negative_sign: std::ptr::null(),
    int_frac_digits: 127,
    frac_digits: 127,
    p_cs_precedes: 127,
    p_sep_by_space: 127,
    n_cs_precedes: 127,
    n_sep_by_space: 127,
    p_sign_posn: 127,
    n_sign_posn: 127,
    int_p_cs_precedes: 127,
    int_p_sep_by_space: 127,
    int_n_cs_precedes: 127,
    int_n_sep_by_space: 127,
    int_p_sign_posn: 127,
    int_n_sign_posn: 127,
}));

fn named_localeconv() -> Option<*const LConv> {
    let numeric = named(locale_core::LC_NUMERIC);
    let monetary = named(locale_core::LC_MONETARY);
    if numeric.is_none() && monetary.is_none() {
        return None;
    }
    let string = |n: Option<&'static NamedCategory>, index: usize, c_value: *const c_char| {
        n.and_then(|n| {
            n.blob
                .offset(index)
                .map(|off| n.blob.bytes()[off..].as_ptr().cast::<c_char>())
        })
        .unwrap_or(c_value)
    };
    // A grouping of CHAR_MAX (either signedness) means "no grouping": "".
    let grouping = |n: Option<&'static NamedCategory>, index: usize| {
        let p = string(n, index, c"".as_ptr());
        // SAFETY: blob strings are NUL-terminated within the mapping.
        match unsafe { *p.cast::<u8>() } {
            0x7f | 0xff => c"".as_ptr(),
            _ => p,
        }
    };
    let byte = |index: usize| {
        monetary
            .and_then(|n| n.blob.byte(index))
            .map_or(127, |b| b as c_char)
    };
    let c = &LCONV;
    let lconv = LConv {
        decimal_point: string(numeric, 0, c.decimal_point),
        thousands_sep: string(numeric, 1, c.thousands_sep),
        grouping: if numeric.is_some() {
            grouping(numeric, 2)
        } else {
            c.grouping
        },
        int_curr_symbol: string(monetary, 0, c.int_curr_symbol),
        currency_symbol: string(monetary, 1, c.currency_symbol),
        mon_decimal_point: string(monetary, 2, c.mon_decimal_point),
        mon_thousands_sep: string(monetary, 3, c.mon_thousands_sep),
        mon_grouping: if monetary.is_some() {
            grouping(monetary, 4)
        } else {
            c.mon_grouping
        },
        positive_sign: string(monetary, 5, c.positive_sign),
        negative_sign: string(monetary, 6, c.negative_sign),
        int_frac_digits: byte(7),
        frac_digits: byte(8),
        p_cs_precedes: byte(9),
        p_sep_by_space: byte(10),
        n_cs_precedes: byte(11),
        n_sep_by_space: byte(12),
        p_sign_posn: byte(13),
        n_sign_posn: byte(14),
        int_p_cs_precedes: byte(16),
        int_p_sep_by_space: byte(17),
        int_n_cs_precedes: byte(18),
        int_n_sep_by_space: byte(19),
        int_p_sign_posn: byte(20),
        int_n_sign_posn: byte(21),
    };
    // SAFETY: see NamedLconvCell.
    unsafe { *NAMED_LCONV.0.get() = lconv };
    Some(NAMED_LCONV.0.get().cast_const())
}

// ---------------------------------------------------------------------------
// nl_langinfo
// ---------------------------------------------------------------------------

// The `nl_langinfo` table for a given character set.
//
// Only `CODESET` varies: every other item in the POSIX C locale is identical
// between `C` and `C.UTF-8` (both are the unlocalised English set), which is
// why the parameter threads through to exactly one arm.

#[repr(transparent)]
struct PtrTable<const N: usize>([*const c_char; N]);
unsafe impl<const N: usize> Sync for PtrTable<N> {}

/// All 50 contiguous LC_TIME string items (offsets 0..=49 from `libc::ABDAY_1`).
///
/// In glibc, LC_TIME category enumerators start at `_NL_ITEM(__LC_TIME, 0)` (`ABDAY_1`, 131072)
/// and run contiguously through `_NL_ITEM(__LC_TIME, 49)` (`ERA_T_FMT`, 131121).
/// Storing direct `*const c_char` pointers avoids fat slice `&[u8]` overhead and branch misprediction.
static LC_TIME_C_TABLE: PtrTable<50> = PtrTable([
    // ABDAY_1..=ABDAY_7 — offsets 0..=6
    c"Sun".as_ptr(),
    c"Mon".as_ptr(),
    c"Tue".as_ptr(),
    c"Wed".as_ptr(),
    c"Thu".as_ptr(),
    c"Fri".as_ptr(),
    c"Sat".as_ptr(),
    // DAY_1..=DAY_7 — offsets 7..=13
    c"Sunday".as_ptr(),
    c"Monday".as_ptr(),
    c"Tuesday".as_ptr(),
    c"Wednesday".as_ptr(),
    c"Thursday".as_ptr(),
    c"Friday".as_ptr(),
    c"Saturday".as_ptr(),
    // ABMON_1..=ABMON_12 — offsets 14..=25
    c"Jan".as_ptr(),
    c"Feb".as_ptr(),
    c"Mar".as_ptr(),
    c"Apr".as_ptr(),
    c"May".as_ptr(),
    c"Jun".as_ptr(),
    c"Jul".as_ptr(),
    c"Aug".as_ptr(),
    c"Sep".as_ptr(),
    c"Oct".as_ptr(),
    c"Nov".as_ptr(),
    c"Dec".as_ptr(),
    // MON_1..=MON_12 — offsets 26..=37
    c"January".as_ptr(),
    c"February".as_ptr(),
    c"March".as_ptr(),
    c"April".as_ptr(),
    c"May".as_ptr(),
    c"June".as_ptr(),
    c"July".as_ptr(),
    c"August".as_ptr(),
    c"September".as_ptr(),
    c"October".as_ptr(),
    c"November".as_ptr(),
    c"December".as_ptr(),
    // AM_STR, PM_STR — offsets 38..=39
    c"AM".as_ptr(),
    c"PM".as_ptr(),
    // D_T_FMT, D_FMT, T_FMT, T_FMT_AMPM — offsets 40..=43
    c"%a %b %e %H:%M:%S %Y".as_ptr(),
    c"%m/%d/%y".as_ptr(),
    c"%H:%M:%S".as_ptr(),
    c"%I:%M:%S %p".as_ptr(),
    // ERA, __ERA_YEAR, ERA_D_FMT, ALT_DIGITS, ERA_D_T_FMT, ERA_T_FMT — offsets 44..=49
    c"".as_ptr(),
    c"".as_ptr(),
    c"".as_ptr(),
    c"".as_ptr(),
    c"".as_ptr(),
    c"".as_ptr(),
]);

/// Widen a NUL-terminated ASCII byte string into a `wchar_t` (u32) string.
const fn widen<const N: usize>(s: &[u8; N]) -> [u32; N] {
    let mut out = [0u32; N];
    let mut i = 0;
    while i < N {
        out[i] = s[i] as u32;
        i += 1;
    }
    out
}

/// A static `wchar_t` string, as the `*const c_char` nl_langinfo returns.
macro_rules! wstr {
    ($s:literal) => {{
        static W: [u32; $s.len()] = widen($s);
        W.as_ptr().cast::<c_char>()
    }};
}

/// Offset of `_NL_TIME_CODESET`, which follows the active charset.
const LC_TIME_CODESET_OFFSET: usize = 110;

/// LC_TIME items 50..=158 of glibc's C locale, after ERA_T_FMT: the era
/// count, the `wchar_t` forms of every name and format, the week data, the
/// `%+` date format, and the C23/POSIX ALTMON_n / _NL_ABALTMON_n names with
/// their wide forms. fl returned `""` for all of them, so ALTMON_1 was empty
/// (gnulib test-nl_langinfo) and a `_NL_W*` item read as a wide string ran off
/// a one-byte narrow literal. Word items are the value itself as the pointer,
/// as glibc returns them. Offset 110 (`_NL_TIME_CODESET`) is a placeholder:
/// callers return the charset's codeset.
static LC_TIME_EXT_C_TABLE: PtrTable<109> = PtrTable([
    // 50 _NL_TIME_ERA_NUM_ENTRIES (word 0), 51 _NL_TIME_ERA_ENTRIES
    core::ptr::null(),
    c"".as_ptr(),
    // 52..=58 _NL_WABDAY_1..7
    wstr!(b"Sun\0"),
    wstr!(b"Mon\0"),
    wstr!(b"Tue\0"),
    wstr!(b"Wed\0"),
    wstr!(b"Thu\0"),
    wstr!(b"Fri\0"),
    wstr!(b"Sat\0"),
    // 59..=65 _NL_WDAY_1..7
    wstr!(b"Sunday\0"),
    wstr!(b"Monday\0"),
    wstr!(b"Tuesday\0"),
    wstr!(b"Wednesday\0"),
    wstr!(b"Thursday\0"),
    wstr!(b"Friday\0"),
    wstr!(b"Saturday\0"),
    // 66..=77 _NL_WABMON_1..12
    wstr!(b"Jan\0"),
    wstr!(b"Feb\0"),
    wstr!(b"Mar\0"),
    wstr!(b"Apr\0"),
    wstr!(b"May\0"),
    wstr!(b"Jun\0"),
    wstr!(b"Jul\0"),
    wstr!(b"Aug\0"),
    wstr!(b"Sep\0"),
    wstr!(b"Oct\0"),
    wstr!(b"Nov\0"),
    wstr!(b"Dec\0"),
    // 78..=89 _NL_WMON_1..12
    wstr!(b"January\0"),
    wstr!(b"February\0"),
    wstr!(b"March\0"),
    wstr!(b"April\0"),
    wstr!(b"May\0"),
    wstr!(b"June\0"),
    wstr!(b"July\0"),
    wstr!(b"August\0"),
    wstr!(b"September\0"),
    wstr!(b"October\0"),
    wstr!(b"November\0"),
    wstr!(b"December\0"),
    // 90..=95 _NL_WAM_STR, _NL_WPM_STR, _NL_WD_T_FMT, _NL_WD_FMT, _NL_WT_FMT,
    // _NL_WT_FMT_AMPM
    wstr!(b"AM\0"),
    wstr!(b"PM\0"),
    wstr!(b"%a %b %e %H:%M:%S %Y\0"),
    wstr!(b"%m/%d/%y\0"),
    wstr!(b"%H:%M:%S\0"),
    wstr!(b"%I:%M:%S %p\0"),
    // 96..=100 _NL_WERA_YEAR, _NL_WERA_D_FMT, _NL_WALT_DIGITS,
    // _NL_WERA_D_T_FMT, _NL_WERA_T_FMT
    wstr!(b"\0"),
    wstr!(b"\0"),
    wstr!(b"\0"),
    wstr!(b"\0"),
    wstr!(b"\0"),
    // 101 _NL_TIME_WEEK_NDAYS, 102 _NL_TIME_WEEK_1STDAY (word),
    // 103 _NL_TIME_WEEK_1STWEEK, 104 _NL_TIME_FIRST_WEEKDAY,
    // 105 _NL_TIME_FIRST_WORKDAY, 106 _NL_TIME_CAL_DIRECTION
    c"\x07".as_ptr(),
    core::ptr::without_provenance(19971130),
    c"\x04".as_ptr(),
    c"\x01".as_ptr(),
    c"\x02".as_ptr(),
    c"\x01".as_ptr(),
    // 107 _NL_TIME_TIMEZONE, 108 _DATE_FMT, 109 _NL_W_DATE_FMT,
    // 110 _NL_TIME_CODESET (placeholder, see above)
    c"".as_ptr(),
    c"%a %b %e %H:%M:%S %Z %Y".as_ptr(),
    wstr!(b"%a %b %e %H:%M:%S %Z %Y\0"),
    c"".as_ptr(),
    // 111..=122 ALTMON_1..12
    c"January".as_ptr(),
    c"February".as_ptr(),
    c"March".as_ptr(),
    c"April".as_ptr(),
    c"May".as_ptr(),
    c"June".as_ptr(),
    c"July".as_ptr(),
    c"August".as_ptr(),
    c"September".as_ptr(),
    c"October".as_ptr(),
    c"November".as_ptr(),
    c"December".as_ptr(),
    // 123..=134 _NL_WALTMON_1..12
    wstr!(b"January\0"),
    wstr!(b"February\0"),
    wstr!(b"March\0"),
    wstr!(b"April\0"),
    wstr!(b"May\0"),
    wstr!(b"June\0"),
    wstr!(b"July\0"),
    wstr!(b"August\0"),
    wstr!(b"September\0"),
    wstr!(b"October\0"),
    wstr!(b"November\0"),
    wstr!(b"December\0"),
    // 135..=146 _NL_ABALTMON_1..12
    c"Jan".as_ptr(),
    c"Feb".as_ptr(),
    c"Mar".as_ptr(),
    c"Apr".as_ptr(),
    c"May".as_ptr(),
    c"Jun".as_ptr(),
    c"Jul".as_ptr(),
    c"Aug".as_ptr(),
    c"Sep".as_ptr(),
    c"Oct".as_ptr(),
    c"Nov".as_ptr(),
    c"Dec".as_ptr(),
    // 147..=158 _NL_WABALTMON_1..12
    wstr!(b"Jan\0"),
    wstr!(b"Feb\0"),
    wstr!(b"Mar\0"),
    wstr!(b"Apr\0"),
    wstr!(b"May\0"),
    wstr!(b"Jun\0"),
    wstr!(b"Jul\0"),
    wstr!(b"Aug\0"),
    wstr!(b"Sep\0"),
    wstr!(b"Oct\0"),
    wstr!(b"Nov\0"),
    wstr!(b"Dec\0"),
]);

/// LC_TIME item at `offset` (from ABDAY_1) past the 50-entry base table, if
/// it is one of the C locale's 50..=158 items. `codeset` serves offset 110.
#[inline]
fn lc_time_ext_c(offset: usize, codeset: impl FnOnce() -> *const c_char) -> Option<*const c_char> {
    if !(50..159).contains(&offset) {
        return None;
    }
    if offset == LC_TIME_CODESET_OFFSET {
        return Some(codeset());
    }
    Some(LC_TIME_EXT_C_TABLE.0[offset - 50])
}

// Compile-time offset assertions for the tables above.
const _: () = assert!(libc::ABDAY_1 + 111 == 0x2006f); // ALTMON_1
const _: () = assert!(libc::ABDAY_1 + 135 == 0x20087); // _NL_ABALTMON_1
const _: () = assert!(libc::ABDAY_1 + 108 == 0x2006c); // _DATE_FMT
const _: () = assert!(libc::DAY_1 - libc::ABDAY_1 == 7);
const _: () = assert!(libc::DAY_7 - libc::ABDAY_1 == 13);
const _: () = assert!(libc::ABMON_1 - libc::ABDAY_1 == 14);
const _: () = assert!(libc::ABMON_12 - libc::ABDAY_1 == 25);
const _: () = assert!(libc::MON_1 - libc::ABDAY_1 == 26);
const _: () = assert!(libc::MON_12 - libc::ABDAY_1 == 37);
const _: () = assert!(libc::AM_STR - libc::ABDAY_1 == 38);
const _: () = assert!(libc::PM_STR - libc::ABDAY_1 == 39);
const _: () = assert!(libc::D_T_FMT - libc::ABDAY_1 == 40);
const _: () = assert!(libc::D_FMT - libc::ABDAY_1 == 41);
const _: () = assert!(libc::T_FMT - libc::ABDAY_1 == 42);
const _: () = assert!(libc::T_FMT_AMPM - libc::ABDAY_1 == 43);
const _: () = assert!(libc::ERA - libc::ABDAY_1 == 44);
const _: () = assert!(libc::ERA_D_FMT - libc::ABDAY_1 == 46);
const _: () = assert!(libc::ALT_DIGITS - libc::ABDAY_1 == 47);
const _: () = assert!(libc::ERA_D_T_FMT - libc::ABDAY_1 == 48);
const _: () = assert!(libc::ERA_T_FMT - libc::ABDAY_1 == 49);

const _: () = assert!(libc::CODESET == 14);
const _: () = assert!(libc::RADIXCHAR == 65536);
const _: () = assert!(libc::THOUSEP == 65537);
const _: () = assert!(libc::YESEXPR == 327680);
const _: () = assert!(libc::NOEXPR == 327681);
const _: () = assert!(libc::CRNCYSTR == 262159);
const _: () = assert!(libc::CRNCYSTR - (4 << 16) == 15);
const _: () = assert!(libc::RADIXCHAR - (1 << 16) == 0);
const _: () = assert!(libc::THOUSEP - (1 << 16) == 1);
const _: () = assert!(libc::YESEXPR - (5 << 16) == 0);
const _: () = assert!(libc::NOEXPR - (5 << 16) == 1);

#[inline(always)]
fn codeset_ptr(charset: Charset) -> *const c_char {
    match charset {
        Charset::Ascii => C_LOCALE_CODESET.as_ptr() as *const c_char,
        Charset::Utf8 => UTF8_LOCALE_CODESET.as_ptr() as *const c_char,
    }
}

/// The C locale's items outside LC_TIME, as glibc defines them. `Codeset`
/// marks each category's CODESET item, which follows the active charset;
/// `Int` items are glibc's word-valued items, returned as the pointer value
/// itself (paper height/width, country number, MB_CUR_MAX, ...). `List` is a
/// run of NUL-terminated strings ended by an empty one, `Wide` a `wchar_t`
/// string or word array, and `ByCharset` an item whose C and C.UTF-8 values
/// differ.
enum CItem {
    Str(&'static CStr),
    List(&'static [u8]),
    Wide(&'static [u32]),
    Int(usize),
    Codeset,
    ByCharset(&'static CItem, &'static CItem),
}

/// LC_CTYPE (category 0). The class/case/width/transliteration tables are not
/// served for the built-in locales (`""`), so `_NL_CTYPE_TRANSLIT_TAB_SIZE`
/// reports 0 entries rather than glibc's table size, keeping a caller that
/// walks the table inside it.
const LC_CTYPE_C: &[CItem] = &[
    // 0..=9 class/case tables and gaps
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    // 10 _NL_CTYPE_CLASS_NAMES, 11 _NL_CTYPE_MAP_NAMES
    CItem::ByCharset(
        &CItem::List(b"upper\0lower\0alpha\0digit\0xdigit\0space\0print\0graph\0blank\0cntrl\0punct\0alnum\0\0"),
        &CItem::List(b"upper\0lower\0alpha\0digit\0xdigit\0space\0print\0graph\0blank\0cntrl\0punct\0alnum\0combining\0combining_level3\0\0"),
    ),
    CItem::ByCharset(
        &CItem::List(b"toupper\0tolower\0\0"),
        &CItem::List(b"toupper\0tolower\0totitle\0\0"),
    ),
    // 12 _NL_CTYPE_WIDTH table
    CItem::Str(c""),
    // 13 _NL_CTYPE_MB_CUR_MAX, 14 CODESET
    CItem::ByCharset(&CItem::Int(1), &CItem::Int(6)),
    CItem::Codeset,
    // 15, 16 _NL_CTYPE_TOUPPER32/_NL_CTYPE_TOLOWER32
    CItem::Str(c""),
    CItem::Str(c""),
    // 17 _NL_CTYPE_CLASS_OFFSET, 18 _NL_CTYPE_MAP_OFFSET
    CItem::Int(72),
    CItem::ByCharset(&CItem::Int(84), &CItem::Int(86)),
    // 19 _NL_CTYPE_INDIGITS_MB_LEN, 20..=29 _NL_CTYPE_INDIGITS0_MB..9
    CItem::Int(1),
    CItem::Str(c"0"),
    CItem::Str(c"1"),
    CItem::Str(c"2"),
    CItem::Str(c"3"),
    CItem::Str(c"4"),
    CItem::Str(c"5"),
    CItem::Str(c"6"),
    CItem::Str(c"7"),
    CItem::Str(c"8"),
    CItem::Str(c"9"),
    // 30 _NL_CTYPE_INDIGITS_WC_LEN, 31..=40 _NL_CTYPE_INDIGITS0_WC..9
    CItem::Int(1),
    CItem::Wide(&[0x30, 0]),
    CItem::Wide(&[0x31, 0]),
    CItem::Wide(&[0x32, 0]),
    CItem::Wide(&[0x33, 0]),
    CItem::Wide(&[0x34, 0]),
    CItem::Wide(&[0x35, 0]),
    CItem::Wide(&[0x36, 0]),
    CItem::Wide(&[0x37, 0]),
    CItem::Wide(&[0x38, 0]),
    CItem::Wide(&[0x39, 0]),
    // 41..=50 _NL_CTYPE_OUTDIGIT0_MB..9
    CItem::Str(c"0"),
    CItem::Str(c"1"),
    CItem::Str(c"2"),
    CItem::Str(c"3"),
    CItem::Str(c"4"),
    CItem::Str(c"5"),
    CItem::Str(c"6"),
    CItem::Str(c"7"),
    CItem::Str(c"8"),
    CItem::Str(c"9"),
    // 51..=60 _NL_CTYPE_OUTDIGIT0_WC..9
    CItem::Int(0x30),
    CItem::Int(0x31),
    CItem::Int(0x32),
    CItem::Int(0x33),
    CItem::Int(0x34),
    CItem::Int(0x35),
    CItem::Int(0x36),
    CItem::Int(0x37),
    CItem::Int(0x38),
    CItem::Int(0x39),
    // 61 _NL_CTYPE_TRANSLIT_TAB_SIZE, 62..=65 the table itself
    CItem::Int(0),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    // 66 _NL_CTYPE_TRANSLIT_DEFAULT_MISSING_LEN, 67 ..._DEFAULT_MISSING
    CItem::Int(1),
    CItem::Wide(&[b'?' as u32, 0]),
    // 68 _NL_CTYPE_TRANSLIT_IGNORE_LEN, 69 _NL_CTYPE_TRANSLIT_IGNORE
    CItem::Int(0),
    CItem::Str(c""),
    // 70 _NL_CTYPE_MAP_TO_NONASCII, 71 _NL_CTYPE_NONASCII_CASE
    CItem::Int(0),
    CItem::Int(0),
];

/// LC_NUMERIC (category 1): RADIXCHAR, THOUSEP, grouping, the wide radix and
/// separator, CODESET.
const LC_NUMERIC_C: &[CItem] = &[
    CItem::Str(c"."),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Int(b'.' as usize),
    CItem::Int(0),
    CItem::Codeset,
];

/// LC_COLLATE (category 3): no rules, no tables.
const LC_COLLATE_C: &[CItem] = &[
    // 0 _NL_COLLATE_NRULES
    CItem::Int(0),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    // 13 _NL_COLLATE_SYMB_HASH_SIZEMB
    CItem::Int(0),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Codeset,
];

/// LC_MONETARY (category 4). Every `char`-valued field is CHAR_MAX ("not
/// available"), as POSIX specifies for the C locale.
const LC_MONETARY_C: &[CItem] = &[
    // 0..=6 int_curr_symbol .. negative_sign
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    // 7..=14 int_frac_digits .. n_sign_posn
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    // 15 CRNCYSTR
    CItem::Str(c"-"),
    // 16..=21 int_p_cs_precedes .. int_n_sign_posn
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    // 22, 23 duo_int_curr_symbol, duo_currency_symbol
    CItem::Str(c""),
    CItem::Str(c""),
    // 24..=37 duo_int_frac_digits .. duo_int_n_sign_posn
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    CItem::Str(c"\xff"),
    // 38..=41 uno_valid_from/to, duo_valid_from/to
    CItem::Int(10101),
    CItem::Int(99991231),
    CItem::Int(10101),
    CItem::Int(99991231),
    // 42 conversion_rate (two words), 43, 44 wide decimal point/separator
    CItem::Wide(&[1, 1]),
    CItem::Int(0),
    CItem::Int(0),
    CItem::Codeset,
];

/// LC_MESSAGES (category 5): YESEXPR, NOEXPR, YESSTR, NOSTR, CODESET.
const LC_MESSAGES_C: &[CItem] = &[
    CItem::Str(c"^[yY]"),
    CItem::Str(c"^[nN]"),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Codeset,
];

const LC_PAPER_C: &[CItem] = &[CItem::Int(297), CItem::Int(210), CItem::Codeset];
const LC_NAME_C: &[CItem] = &[
    CItem::Str(c"%p%t%g%t%m%t%f"),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Codeset,
];
const LC_ADDRESS_C: &[CItem] = &[
    CItem::Str(c"%a%N%f%N%d%N%b%N%s %h %e %r%N%C-%z %T%N%c%N"),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Int(0),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Codeset,
];
const LC_TELEPHONE_C: &[CItem] = &[
    CItem::Str(c"+%c %a %l"),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Codeset,
];
// _NL_MEASUREMENT_MEASUREMENT is the byte 1 (metric), not a C string of text.
const LC_MEASUREMENT_C: &[CItem] = &[CItem::Str(c"\x01"), CItem::Codeset];
/// LC_IDENTIFICATION (category 12). glibc's C.UTF-8 is a compiled locale with
/// its own identification block; C keeps the ISO 14652 FDCC-set one.
const LC_IDENTIFICATION_C: &[CItem] = &[
    CItem::ByCharset(
        &CItem::Str(c"ISO/IEC 14652 i18n FDCC-set"),
        &CItem::Str(c"C locale"),
    ),
    CItem::ByCharset(
        &CItem::Str(c"ISO/IEC JTC1/SC22/WG20 - internationalization"),
        &CItem::Str(c""),
    ),
    CItem::ByCharset(
        &CItem::Str(c"C/o Keld Simonsen, Skt. Jorgens Alle 8, DK-1615 Kobenhavn V"),
        &CItem::Str(c""),
    ),
    CItem::ByCharset(&CItem::Str(c"Keld Simonsen"), &CItem::Str(c"")),
    CItem::ByCharset(
        &CItem::Str(c"keld@dkuug.dk"),
        &CItem::Str(c"bug-glibc-locales@gnu.org"),
    ),
    CItem::ByCharset(&CItem::Str(c"+45 3122-6543"), &CItem::Str(c"")),
    CItem::ByCharset(&CItem::Str(c"+45 3325-6543"), &CItem::Str(c"")),
    CItem::Str(c""),
    CItem::ByCharset(&CItem::Str(c"ISO"), &CItem::Str(c"")),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::Str(c""),
    CItem::ByCharset(&CItem::Str(c"1.0"), &CItem::Str(c"2.1")),
    CItem::ByCharset(&CItem::Str(c"1997-12-20"), &CItem::Str(c"2022-01-30")),
    CItem::ByCharset(&CItem::Str(c"i18n:1999"), &CItem::Str(c"i18n:2012")),
    CItem::Codeset,
];

/// The pointer `nl_langinfo` returns for one built-in item; `codeset` is only
/// consulted for the items that depend on it.
#[inline]
fn citem_ptr(item: &CItem, codeset: impl FnOnce() -> *const c_char) -> *const c_char {
    let codeset = match item {
        CItem::Codeset | CItem::ByCharset(..) => codeset(),
        _ => std::ptr::null(),
    };
    citem_ptr_with_codeset(item, codeset)
}

fn citem_ptr_with_codeset(item: &CItem, codeset: *const c_char) -> *const c_char {
    match item {
        CItem::Str(s) => s.as_ptr(),
        CItem::List(bytes) => bytes.as_ptr().cast(),
        CItem::Wide(words) => words.as_ptr().cast(),
        CItem::Int(v) => std::ptr::without_provenance(*v),
        CItem::Codeset => codeset,
        // A built-in category's codeset pointer is one of the two static
        // names (an LC_CTYPE item is served here only while LC_CTYPE is
        // built in).
        CItem::ByCharset(ascii, utf8) => citem_ptr_with_codeset(
            if codeset == codeset_ptr(Charset::Utf8) {
                utf8
            } else {
                ascii
            },
            codeset,
        ),
    }
}

#[inline(always)]
fn langinfo_non_time_non_codeset(
    item: libc::nl_item,
    codeset: impl FnOnce() -> *const c_char,
) -> *const c_char {
    let category = (item as u32) >> 16;
    let index = ((item as u32) & 0xffff) as usize;
    let table = match category {
        0 => LC_CTYPE_C,
        1 => LC_NUMERIC_C,
        3 => LC_COLLATE_C,
        4 => LC_MONETARY_C,
        5 => LC_MESSAGES_C,
        7 => LC_PAPER_C,
        8 => LC_NAME_C,
        9 => LC_ADDRESS_C,
        10 => LC_TELEPHONE_C,
        11 => LC_MEASUREMENT_C,
        12 => LC_IDENTIFICATION_C,
        _ => return c"".as_ptr(),
    };
    // perl's Langinfo.t and XS-APItest locale.t check
    // _NL_IDENTIFICATION_TERRITORY == "ISO"; `locale -k` prints them all.
    table
        .get(index)
        .map_or(c"".as_ptr(), |entry| citem_ptr(entry, codeset))
}

#[inline(always)]
fn langinfo_c_fast(item: libc::nl_item, charset: Charset) -> *const c_char {
    let offset = item.wrapping_sub(libc::ABDAY_1) as usize;
    if offset < 50 {
        // SAFETY: offset is bounds-checked < 50.
        return unsafe { *LC_TIME_C_TABLE.0.get_unchecked(offset) };
    }
    if let Some(p) = lc_time_ext_c(offset, || codeset_ptr(charset)) {
        return p;
    }
    if item == libc::CODESET {
        return codeset_ptr(charset);
    }
    langinfo_non_time_non_codeset(item, || codeset_ptr(charset))
}

#[cold]
#[inline(never)]
fn nl_langinfo_with_policy(item: libc::nl_item) -> *const c_char {
    let (_, decision) = runtime_policy::decide(ApiFamily::Locale, item as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::Locale, decision.profile, 6, true);
        return std::ptr::null();
    }

    let category = ((item as u32) >> 16) as c_int;
    let charset = thread_category(category)
        .map(resolved_charset)
        .unwrap_or_else(|| category_charset(category));
    let value = langinfo_c_fast(item, charset);
    runtime_policy::observe(ApiFamily::Locale, decision.profile, 6, false);
    value
}

/// Whether item `index` of `category` is one of glibc's word-valued items,
/// which `nl_langinfo` returns as the number itself cast to a pointer (as the
/// built-in tables' `CItem::Int` entries are), not a pointer to the number.
/// `locale -k`, util-linux `cal` (`_NL_TIME_WEEK_1STDAY`) and paper/measurement
/// queries read them through a `{ char *string; unsigned int word; }` union.
#[inline]
fn is_word_item(category: u32, index: usize) -> bool {
    match category {
        // MB_CUR_MAX, CLASS_OFFSET, MAP_OFFSET, INDIGITS_MB_LEN,
        // INDIGITS_WC_LEN, OUTDIGIT0..9_WC, TRANSLIT_TAB_SIZE,
        // TRANSLIT_DEFAULT_MISSING_LEN, TRANSLIT_IGNORE_LEN, MAP_TO_NONASCII,
        // NONASCII_CASE
        0 => matches!(index, 13 | 17 | 18 | 19 | 30 | 51..=61 | 66 | 68 | 70 | 71),
        // DECIMAL_POINT_WC, THOUSANDS_SEP_WC
        1 => matches!(index, 3 | 4),
        // ERA_NUM_ENTRIES, WEEK_1STDAY
        2 => matches!(index, 50 | 102),
        // NRULES, SYMB_HASH_SIZEMB
        3 => matches!(index, 0 | 13),
        // UNO/DUO_VALID_FROM/TO, DECIMAL_POINT_WC, THOUSANDS_SEP_WC
        4 => matches!(index, 38..=41 | 43 | 44),
        // PAPER_HEIGHT, PAPER_WIDTH
        7 => matches!(index, 0 | 1),
        // ADDRESS_COUNTRY_NUM
        9 => index == 6,
        _ => false,
    }
}

/// Item `index` of a compiled category blob (`""` for an index it lacks).
#[inline]
fn blob_langinfo(n: &NamedCategory, index: usize) -> *const c_char {
    if is_word_item(n.category as u32, index) {
        return n.blob.word(index).map_or(c"".as_ptr(), |word| {
            std::ptr::without_provenance(word as usize)
        });
    }
    n.blob
        .offset(index)
        .map_or(c"".as_ptr(), |off| n.blob.bytes()[off..].as_ptr().cast())
}

/// `nl_langinfo` for a category on a named locale: the item straight from
/// the compiled blob.
#[inline(always)]
fn named_langinfo(item: libc::nl_item) -> Option<*const c_char> {
    let n = named(((item as u32) >> 16) as c_int)?;
    Some(blob_langinfo(n, ((item as u32) & 0xffff) as usize))
}

#[inline]
fn resolved_langinfo(item: libc::nl_item, category: Resolved) -> *const c_char {
    if item as u32 & 0xffff == 0xffff {
        return resolved_name(category).as_ptr().cast();
    }
    match category {
        Resolved::Builtin(locale) => langinfo_c_fast(item, locale.charset()),
        Resolved::Named(n) => blob_langinfo(n, (item as u32 & 0xffff) as usize),
    }
}

#[inline(always)]
fn active_codeset_ptr() -> *const c_char {
    if let Some(category) = thread_category(locale_core::LC_CTYPE) {
        return resolved_langinfo(libc::CODESET, category);
    }
    ACTIVE_CODESET_PTR.load(Ordering::Acquire)
}

#[inline(always)]
fn category_codeset_ptr(category: c_int) -> *const c_char {
    if let Some(resolved) = thread_category(category) {
        return codeset_ptr(resolved_charset(resolved));
    }
    codeset_ptr(category_charset(category))
}

#[cold]
#[inline(never)]
extern "C" fn nl_langinfo_slow(item: libc::nl_item) -> *const c_char {
    // GNU _NL_LOCALE_NAME(category) uses the final item index, not an
    // offset into a compiled category blob.
    if item as u32 & 0xffff == 0xffff {
        let category = ((item as u32) >> 16) as c_int;
        if locale_core::category_slot(category).is_none() {
            return c"".as_ptr();
        }
        return thread_category(category).map_or_else(
            || category_name(category).as_ptr().cast(),
            |resolved| resolved_name(resolved).as_ptr().cast(),
        );
    }
    if let Some(value) = named_langinfo(item) {
        return value;
    }
    if runtime_policy::strict_passthrough_active() {
        let offset = item.wrapping_sub(libc::ABDAY_1) as usize;
        if offset < 50 {
            // SAFETY: offset is bounds-checked < 50.
            return unsafe { *LC_TIME_C_TABLE.0.get_unchecked(offset) };
        }
        if let Some(p) = lc_time_ext_c(offset, || category_codeset_ptr(locale_core::LC_TIME)) {
            return p;
        }
        if item == libc::CODESET {
            return active_codeset_ptr();
        }
        let category = ((item as u32) >> 16) as c_int;
        return langinfo_non_time_non_codeset(item, || category_codeset_ptr(category));
    }
    nl_langinfo_with_policy(item)
}

/// POSIX `nl_langinfo`.
///
/// `CODESET` follows the active locale (`ANSI_X3.4-1968` under `C`, `UTF-8`
/// under `C.UTF-8`); `RADIXCHAR` is `"."` and `THOUSEP` is `""` in both, as in
/// glibc's C locale. Unsupported items return `""`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nl_langinfo(item: libc::nl_item) -> *const c_char {
    // Strict-mode frameless C/C.UTF-8 fast path: when neither `uselocale` nor
    // a named locale has been activated, every non-`_NL_LOCALE_NAME` query
    // reads immutable C-locale tables or `ACTIVE_CODESET_PTR` with zero calls
    // and zero callee-saved register spills.
    if runtime_policy::strict_passthrough_active()
        && !THREAD_LOCALE_EVER_USED.load(Ordering::Acquire)
        && !NAMED_ANY.load(Ordering::Acquire)
    {
        if item == libc::CODESET {
            return ACTIVE_CODESET_PTR.load(Ordering::Acquire);
        }
        let offset = item.wrapping_sub(libc::ABDAY_1) as usize;
        if offset < 50 {
            // SAFETY: offset is bounds-checked < 50.
            return unsafe { *LC_TIME_C_TABLE.0.get_unchecked(offset) };
        }
        if item as u32 & 0xffff != 0xffff {
            if let Some(p) = lc_time_ext_c(offset, || {
                codeset_ptr(category_charset(locale_core::LC_TIME))
            }) {
                return p;
            }
            let category = ((item as u32) >> 16) as c_int;
            return langinfo_non_time_non_codeset(item, || codeset_ptr(category_charset(category)));
        }
    }
    nl_langinfo_slow(item)
}

// ---------------------------------------------------------------------------
// gettext family — GNU .mo message catalogs
// ---------------------------------------------------------------------------
//
// Catalogs live at <dir>/<locale variant>/<category>/<domain>.mo, where <dir>
// is the domain's bindtextdomain directory (default /usr/share/locale) and the
// locale names come from LANGUAGE (a colon list) or, without it, from the
// category's current locale. A C-family category locale disables translation
// and LANGUAGE alike. Every existing variant file is consulted in order, per
// msgid, as glibc does. Catalogs are mapped once and never unmapped, so the
// returned pointers stay valid; misses are cached too, like glibc's loaded-
// domain list. A translation whose catalog charset differs from the target
// codeset (domain binding, then OUTPUT_CHARSET, then LC_CTYPE) is converted
// with iconv //TRANSLIT once and cached; invalid input leaves it untranslated.
// Locale alias files are not yet consulted.

use frankenlibc_core::locale::gettext as mo;

struct LoadedCatalog {
    catalog: mo::MoCatalog<'static>,
    expanded: Mutex<std::collections::HashMap<Vec<u8>, &'static [u8]>>,
    plural: mo::PluralRule,
    charset: Option<&'static [u8]>,
}

impl LoadedCatalog {
    /// Ordinary entries borrow the mapped file. Keep expanded revision-1
    /// translations at stable addresses, including across codeset rebindings.
    fn entry(&self, msgid: &[u8]) -> Option<&'static [u8]> {
        if let Some((offset, len)) = self.catalog.find(msgid) {
            return Some(&self.catalog.bytes()[offset..=offset + len]);
        }
        if !self.catalog.has_system_messages() {
            return None;
        }
        let mut expanded = crate::runtime_policy::lock_std_mutex_preserving_errno(&self.expanded);
        if let Some(entry) = expanded.get(msgid) {
            return Some(*entry);
        }
        let entry = self.catalog.system_translation(msgid)?;
        let entry: &'static [u8] = Box::leak(entry.into_boxed_slice());
        expanded.insert(msgid.to_vec(), entry);
        Some(entry)
    }

    /// Whether this catalog's text can be returned as-is to a caller
    /// expecting `target`-encoded strings.
    fn needs_no_conversion(&self, target: &[u8]) -> bool {
        match self.charset {
            None => true,
            Some(cs) => {
                mo::same_codeset(cs, target)
                    || [&b"ASCII"[..], b"US-ASCII", b"ANSI_X3.4-1968", b"CHARSET"]
                        .iter()
                        .any(|ascii| mo::same_codeset(cs, ascii))
            }
        }
    }
}

type ConvertedEntryKey = (usize, usize, Vec<u8>);
type TranslationCacheKey = (Vec<u8>, Vec<u8>, c_int, Vec<u8>);
type TranslationCacheValue = (c_int, &'static [u8], &'static mo::PluralRule);

#[derive(Default)]
struct CatalogCache {
    /// File path -> its catalog, or None when absent or not a catalog.
    files: std::collections::HashMap<Vec<u8>, Option<&'static LoadedCatalog>>,
    /// (dir, languages, category, domain) -> every catalog to consult, in order.
    searches: std::collections::HashMap<Vec<u8>, &'static [&'static LoadedCatalog]>,
    /// (catalog, stable entry address, target codeset) -> the converted entry with its
    /// NUL, or None when the entry is not valid in the catalog's charset.
    converted: std::collections::HashMap<ConvertedEntryKey, Option<&'static [u8]>>,
    /// glibc's known-translation cache: (msgid, domain, category, category
    /// locale name) -> (catalog counter when found, entry, its plural rule).
    /// LANGUAGE is not part of the key, so -- exactly as in glibc -- changing
    /// it at run time has no effect on a cached msgid until the counter moves.
    translations: std::collections::HashMap<TranslationCacheKey, TranslationCacheValue>,
}

/// glibc's `_nl_msg_cat_cntr`, which invalidates cached translations.
/// Measured on glibc 2.43: every successful setlocale and every textdomain
/// set advances it, bindtextdomain and bind_textdomain_codeset only when
/// they change the binding, and loading a catalog does not. Programs bump it
/// themselves to apply a changed LANGUAGE.
#[cfg(not(test))]
fn catalog_counter() -> &'static std::sync::atomic::AtomicI32 {
    // SAFETY: the exported c_int is 4-byte aligned, lives for the whole
    // process, and every Rust access goes through this atomic view.
    unsafe {
        std::sync::atomic::AtomicI32::from_ptr(std::ptr::addr_of_mut!(
            crate::glibc_internal_abi::_nl_msg_cat_cntr
        ))
    }
}

/// Unit tests do not build `glibc_internal_abi`, which owns the export.
#[cfg(test)]
fn catalog_counter() -> &'static std::sync::atomic::AtomicI32 {
    static COUNTER: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    &COUNTER
}

fn bump_catalog_counter() {
    catalog_counter().fetch_add(1, Ordering::Relaxed);
}

/// Translation entry of `loaded`, re-encoded from the
/// catalog's charset into `target` (all plural forms; NULs pass through).
fn converted_entry(
    loaded: &'static LoadedCatalog,
    entry: &'static [u8],
    target: &[u8],
) -> Option<&'static [u8]> {
    let key = (
        loaded as *const LoadedCatalog as usize,
        entry.as_ptr() as usize,
        target.to_vec(),
    );
    let mut cache = lock_catalog_cache();
    if let Some(hit) = cache.converted.get(&key) {
        return *hit;
    }
    let convert = || -> Option<&'static [u8]> {
        use frankenlibc_core::iconv as conv;
        let mut tocode = target.to_vec();
        tocode.extend_from_slice(b"//TRANSLIT");
        let mut cd = conv::iconv_open(&tocode, loaded.charset?)?;
        let mut input = entry.strip_suffix(&[0])?;
        let mut out = vec![0u8; input.len().checked_mul(4)?.checked_add(16)?];
        let mut written = 0;
        loop {
            match iconv_in_current_locale(&mut cd, Some(input), &mut out[written..]) {
                Ok(done) => {
                    written += done.out_written;
                    break;
                }
                Err(e) if e.code == conv::ICONV_E2BIG => {
                    written += e.out_written;
                    input = &input[e.in_consumed..];
                    out.resize(out.len() * 2, 0);
                }
                Err(_) => return None,
            }
        }
        // Return a stateful encoding to its initial shift state.
        written += conv::iconv(&mut cd, None, &mut out[written..])
            .ok()?
            .out_written;
        out.truncate(written);
        out.push(0);
        Some(Box::leak(out.into_boxed_slice()))
    };
    let converted = convert();
    cache.converted.insert(key, converted);
    converted
}

fn catalog_cache() -> &'static Mutex<CatalogCache> {
    static CACHE: OnceLock<Mutex<CatalogCache>> = OnceLock::new();
    CACHE.get_or_init(Mutex::default)
}

#[inline]
fn lock_catalog_cache() -> std::sync::MutexGuard<'static, CatalogCache> {
    crate::runtime_policy::lock_std_mutex_preserving_errno(catalog_cache())
}

fn load_catalog(cache: &mut CatalogCache, path: Vec<u8>) -> Option<&'static LoadedCatalog> {
    if let Some(hit) = cache.files.get(&path) {
        return *hit;
    }
    let loaded = map_file(&path)
        .and_then(mo::MoCatalog::parse)
        .map(|catalog| {
            let header = catalog.header();
            &*Box::leak(Box::new(LoadedCatalog {
                catalog,
                expanded: Mutex::default(),
                plural: mo::PluralRule::from_header(header),
                charset: mo::header_charset(header),
            }))
        });
    cache.files.insert(path, loaded);
    loaded
}

/// The directory name of a category inside a message-catalog tree.
fn catalog_category_dir(category: c_int) -> Option<&'static [u8]> {
    Some(match category {
        5 => b"LC_MESSAGES",
        _ => category_file(category)?,
    })
}

/// The catalogs consulted for `domain`, in search order.
fn catalogs_for(
    dir: &[u8],
    languages: &[u8],
    category_dir: &[u8],
    domain: &[u8],
) -> &'static [&'static LoadedCatalog] {
    let mut key =
        Vec::with_capacity(dir.len() + languages.len() + category_dir.len() + domain.len() + 3);
    for part in [dir, languages, category_dir, domain] {
        key.extend_from_slice(part);
        key.push(0);
    }
    let mut cache = lock_catalog_cache();
    if let Some(hit) = cache.searches.get(&key) {
        return hit;
    }
    let mut found = Vec::new();
    for language in languages.split(|&b| b == b':').filter(|l| !l.is_empty()) {
        // LANGUAGE selects locale names within the caller's catalog root,
        // never paths. Apply this in every mode so an unprivileged lookup
        // cannot prime the catalog cache with data outside the bound tree.
        if language.contains(&b'/') || language == b".." {
            continue;
        }
        if mo::is_c_locale(language) {
            break;
        }
        for variant in mo::locale_variants(language) {
            // Codeset/modifier fallback must preserve the same boundary.
            if variant.contains(&b'/') || variant.as_slice() == b".." {
                continue;
            }
            let mut path = dir.to_vec();
            for part in [&variant[..], category_dir] {
                path.push(b'/');
                path.extend_from_slice(part);
            }
            path.push(b'/');
            path.extend_from_slice(domain);
            path.extend_from_slice(b".mo");
            if let Some(catalog) = load_catalog(&mut cache, path) {
                found.push(catalog);
            }
        }
    }
    let list: &'static [&'static LoadedCatalog] = Box::leak(found.into_boxed_slice());
    cache.searches.insert(key, list);
    list
}

/// Bytes of a caller's C string, bounded like `read_bounded_cstr` but borrowed.
unsafe fn bounded_cstr<'a>(ptr: *const c_char) -> Option<&'a [u8]> {
    let (len, terminated) =
        unsafe { scan_c_string(ptr, known_locale_string_remaining(ptr as usize)) };
    // SAFETY: scan_c_string read `len` bytes before the terminator.
    terminated.then(|| unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), len) })
}

/// The shared body of the gettext family (glibc's `__dcigettext`). The
/// plural variants pass `plural`; `msgid2` and `n` are ignored otherwise.
pub(crate) unsafe fn dcigettext(
    domainname: *const c_char,
    msgid1: *const c_char,
    msgid2: *const c_char,
    plural: bool,
    n: c_ulong,
    category: c_int,
) -> *mut c_char {
    let untranslated = if plural && n != 1 { msgid2 } else { msgid1 } as *mut c_char;
    if msgid1.is_null() || untranslated.is_null() {
        return std::ptr::null_mut();
    }
    let Some(category_dir) = catalog_category_dir(category) else {
        return untranslated;
    };
    let locale = thread_category(category).map_or_else(|| category_name(category), resolved_name);
    let locale = locale.strip_suffix(b"\0").unwrap_or(locale);
    if mo::is_c_locale(locale) {
        return untranslated;
    }

    // Lookups may map files; callers rely on errno surviving gettext.
    // SAFETY: __errno_location returns this thread's errno slot.
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let found = unsafe { lookup_translation(domainname, msgid1, category, category_dir, locale) };
    unsafe { set_abi_errno(saved_errno) };
    let Some((entry, rule)) = found else {
        return untranslated;
    };
    let mut start = 0;
    if plural {
        match mo::plural_form(&entry[..entry.len() - 1], rule.index(n)) {
            Some(form) => start = form,
            // Fewer forms than the rule selects: glibc returns msgid1.
            None => return msgid1.cast_mut(),
        }
    }
    entry[start..].as_ptr().cast::<c_char>().cast_mut()
}

/// The translation entry of `msgid1` (every plural form, with its NUL, in
/// the caller's codeset) and the plural rule of the catalog it came from.
unsafe fn lookup_translation(
    domainname: *const c_char,
    msgid1: *const c_char,
    category: c_int,
    category_dir: &[u8],
    locale: &[u8],
) -> Option<(&'static [u8], &'static mo::PluralRule)> {
    let msgid = unsafe { bounded_cstr(msgid1) }?;
    let domain_ptr = if domainname.is_null() {
        TEXT_DOMAIN_CURRENT.load(Ordering::Acquire).cast_const()
    } else {
        domainname
    };
    let domain = unsafe { bounded_cstr(domain_ptr) }?;
    if domain.is_empty() || domain.contains(&b'/') {
        return None;
    }
    let key = (msgid.to_vec(), domain.to_vec(), category, locale.to_vec());
    {
        let cache = lock_catalog_cache();
        if let Some(&(stamp, entry, rule)) = cache.translations.get(&key)
            && stamp == catalog_counter().load(Ordering::Relaxed)
        {
            return Some((entry, rule));
        }
    }
    let found = search_catalogs(msgid, domain, category_dir, locale)?;
    let stamp = catalog_counter().load(Ordering::Relaxed);
    let mut cache = lock_catalog_cache();
    cache.translations.insert(key, (stamp, found.0, found.1));
    Some(found)
}

/// Search every catalog LANGUAGE (or the category's locale) selects.
fn search_catalogs(
    msgid: &[u8],
    domain: &[u8],
    category_dir: &[u8],
    locale: &[u8],
) -> Option<(&'static [u8], &'static mo::PluralRule)> {
    let (dir, codeset) = {
        let bindings =
            crate::runtime_policy::lock_std_mutex_preserving_errno(locale_dir_bindings());
        // SAFETY: bound strings are NUL-terminated and kept alive in `pool`.
        let owned = |ptr: &*mut c_char| unsafe { CStr::from_ptr(*ptr) }.to_bytes().to_vec();
        let dir = bindings.current_by_domain.get(domain).map_or_else(
            || DEFAULT_LOCALE_DIR[..DEFAULT_LOCALE_DIR.len() - 1].to_vec(),
            owned,
        );
        (dir, bindings.codeset_by_domain.get(domain).map(owned))
    };
    let language_env = std::env::var_os("LANGUAGE").filter(|v| !v.is_empty());
    let languages = language_env.as_ref().map_or(locale, |v| v.as_bytes());

    for loaded in catalogs_for(&dir, languages, category_dir, domain) {
        let Some(entry) = loaded.entry(msgid) else {
            continue;
        };
        // GNU samples OUTPUT_CHARSET on the first translated message that
        // actually needs a default target. Missing msgids and explicit domain
        // bindings must not freeze that process-wide choice.
        let target = codeset.as_deref().unwrap_or_else(|| {
            static OUTPUT_CHARSET: OnceLock<Option<std::ffi::OsString>> = OnceLock::new();
            OUTPUT_CHARSET
                .get_or_init(|| std::env::var_os("OUTPUT_CHARSET").filter(|v| !v.is_empty()))
                .as_deref()
                .map_or_else(
                    // SAFETY: the active category owns a static NUL-terminated codeset.
                    || unsafe { CStr::from_ptr(active_codeset_ptr()) }.to_bytes(),
                    |charset| charset.as_bytes(),
                )
        });
        // The entry and its terminating NUL, in the caller's codeset.
        let entry: &'static [u8] = if loaded.needs_no_conversion(target) {
            entry
        } else {
            converted_entry(loaded, entry, target)?
        };
        return Some((entry, &loaded.plural));
    }
    None
}

/// GNU `gettext`: translate `msgid` in the current text domain.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn gettext(msgid: *const c_char) -> *mut c_char {
    unsafe {
        dcigettext(
            std::ptr::null(),
            msgid,
            std::ptr::null(),
            false,
            1,
            libc::LC_MESSAGES,
        )
    }
}

/// GNU `dgettext`: translate `msgid` in `domainname`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn dgettext(domainname: *const c_char, msgid: *const c_char) -> *mut c_char {
    unsafe {
        dcigettext(
            domainname,
            msgid,
            std::ptr::null(),
            false,
            1,
            libc::LC_MESSAGES,
        )
    }
}

/// GNU `ngettext`: the plural form of `msgid` that `n` selects.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ngettext(
    msgid: *const c_char,
    msgid_plural: *const c_char,
    n: libc::c_ulong,
) -> *mut c_char {
    unsafe {
        dcigettext(
            std::ptr::null(),
            msgid,
            msgid_plural,
            true,
            n,
            libc::LC_MESSAGES,
        )
    }
}

/// Default text domain name.
static DEFAULT_TEXT_DOMAIN: &[u8] = b"messages\0";
/// Lock-free publication point for the current text domain.
///
/// Writers allocate an immutable `CString`, retain it permanently in
/// `TextDomainState::pool`, then publish its pointer with `Release`. Readers
/// acquire that pointer without taking the writer mutex. Because published
/// allocations are never reclaimed, a concurrent or later query cannot
/// observe a dangling pointer.
static TEXT_DOMAIN_CURRENT: AtomicPtr<c_char> =
    AtomicPtr::new(DEFAULT_TEXT_DOMAIN.as_ptr() as *mut c_char);
/// Default locale directory.
static DEFAULT_LOCALE_DIR: &[u8] = b"/usr/share/locale\0";

struct TextDomainState {
    pool: Vec<CString>,
}

struct LocaleDirState {
    current_by_domain: ArtifactHashMap<Vec<u8>, *mut c_char>,
    /// `bind_textdomain_codeset` selections (strings owned by `pool`).
    codeset_by_domain: ArtifactHashMap<Vec<u8>, *mut c_char>,
    pool: Vec<CString>,
}

// SAFETY: access is synchronized via the surrounding Mutex, and the raw
// pointers refer either to static storage or heap allocations owned by `pool`.
unsafe impl Send for LocaleDirState {}

fn text_domain_storage() -> &'static Mutex<TextDomainState> {
    static STORAGE: OnceLock<Mutex<TextDomainState>> = OnceLock::new();
    STORAGE.get_or_init(|| Mutex::new(TextDomainState { pool: Vec::new() }))
}

fn locale_dir_bindings() -> &'static Mutex<LocaleDirState> {
    static STORAGE: OnceLock<Mutex<LocaleDirState>> = OnceLock::new();
    STORAGE.get_or_init(|| {
        Mutex::new(LocaleDirState {
            current_by_domain: artifact_hash_map(),
            codeset_by_domain: artifact_hash_map(),
            pool: Vec::new(),
        })
    })
}

/// Test hook: reset process-global gettext domain state for deterministic
/// integration tests that exercise `textdomain`/`bindtextdomain`.
#[doc(hidden)]
pub fn locale_reset_gettext_state_for_tests() {
    let _domains = crate::runtime_policy::lock_std_mutex_preserving_errno(text_domain_storage());
    TEXT_DOMAIN_CURRENT.store(
        DEFAULT_TEXT_DOMAIN.as_ptr() as *mut c_char,
        Ordering::Release,
    );

    let mut bindings =
        crate::runtime_policy::lock_std_mutex_preserving_errno(locale_dir_bindings());
    bindings.current_by_domain.clear();
    bindings.codeset_by_domain.clear();
    bindings.pool.clear();
}

/// GNU `textdomain` — set/query current text domain.
///
/// In C-locale mode, the domain is irrelevant since no translations are loaded.
/// Returns the domain name for API compatibility.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn textdomain(domainname: *const c_char) -> *mut c_char {
    if domainname.is_null() {
        return TEXT_DOMAIN_CURRENT.load(Ordering::Acquire);
    }
    // Read the domain name through the bounded helper so a non-NUL-terminated
    // pointer cannot walk arbitrary memory, and the empty-string path is
    // discovered from the bounded bytes rather than a raw dereference of the
    // first byte. (bd-z4k96)
    let Some(name) = (unsafe { read_bounded_cstr(domainname) }) else {
        return TEXT_DOMAIN_CURRENT.load(Ordering::Acquire);
    };
    let mut state = crate::runtime_policy::lock_std_mutex_preserving_errno(text_domain_storage());
    if name.is_empty() {
        let default = DEFAULT_TEXT_DOMAIN.as_ptr() as *mut c_char;
        TEXT_DOMAIN_CURRENT.store(default, Ordering::Release);
        bump_catalog_counter();
        return default;
    }
    let Ok(owned) = CString::new(name) else {
        return TEXT_DOMAIN_CURRENT.load(Ordering::Acquire);
    };
    let ptr = owned.as_ptr() as *mut c_char;
    state.pool.push(owned);
    TEXT_DOMAIN_CURRENT.store(ptr, Ordering::Release);
    bump_catalog_counter();
    ptr
}

/// GNU `bindtextdomain` — bind a text domain to a locale directory.
///
/// In C-locale mode, no catalog lookup occurs. Returns the dirname for
/// API compatibility.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn bindtextdomain(
    domainname: *const c_char,
    dirname: *const c_char,
) -> *mut c_char {
    // Bound both inputs to prevent unbounded memory walks via CStr::from_ptr
    // when a caller passes a non-NUL-terminated pointer. (bd-z4k96)
    let Some(domain) = (unsafe { read_bounded_cstr(domainname) }) else {
        return std::ptr::null_mut();
    };
    if domain.is_empty() {
        return std::ptr::null_mut();
    }
    let mut bindings =
        crate::runtime_policy::lock_std_mutex_preserving_errno(locale_dir_bindings());

    if dirname.is_null() {
        if let Some(bound) = bindings.current_by_domain.get(&domain) {
            *bound
        } else {
            DEFAULT_LOCALE_DIR.as_ptr() as *mut c_char
        }
    } else {
        let Some(dir) = (unsafe { read_bounded_cstr(dirname) }) else {
            return std::ptr::null_mut();
        };
        if let Some(&bound) = bindings.current_by_domain.get(&domain)
            // SAFETY: bound directories are NUL-terminated and kept in `pool`.
            && unsafe { CStr::from_ptr(bound) }.to_bytes() == dir.as_slice()
        {
            return bound;
        }
        let Ok(owned) = CString::new(dir) else {
            return std::ptr::null_mut();
        };
        let ptr = owned.as_ptr() as *mut c_char;
        bindings.pool.push(owned);
        bindings.current_by_domain.insert(domain, ptr);
        bump_catalog_counter();
        ptr
    }
}

/// GNU `bind_textdomain_codeset`: select (or, with a NULL `codeset`, query)
/// the encoding `domainname`'s translations are returned in. NULL when no
/// codeset has been bound, or for a NULL/empty domain.
#[allow(dead_code)]
pub(crate) unsafe fn bind_textdomain_codeset_impl(
    domainname: *const c_char,
    codeset: *const c_char,
) -> *mut c_char {
    let Some(domain) = (unsafe { read_bounded_cstr(domainname) }) else {
        return std::ptr::null_mut();
    };
    if domain.is_empty() {
        return std::ptr::null_mut();
    }
    let mut bindings =
        crate::runtime_policy::lock_std_mutex_preserving_errno(locale_dir_bindings());
    if codeset.is_null() {
        return bindings
            .codeset_by_domain
            .get(&domain)
            .copied()
            .unwrap_or(std::ptr::null_mut());
    }
    let Some(Ok(owned)) = (unsafe { read_bounded_cstr(codeset) }).map(CString::new) else {
        return std::ptr::null_mut();
    };
    if let Some(&bound) = bindings.codeset_by_domain.get(&domain)
        // SAFETY: bound codesets are NUL-terminated and kept in `pool`.
        && unsafe { CStr::from_ptr(bound) } == owned.as_c_str()
    {
        return bound;
    }
    let ptr = owned.as_ptr().cast_mut();
    bindings.pool.push(owned);
    bindings.codeset_by_domain.insert(domain, ptr);
    bump_catalog_counter();
    ptr
}

// ---------------------------------------------------------------------------
// POSIX 2008 locale objects and thread-local selection
// ---------------------------------------------------------------------------

/// Opaque locale handle type (matches glibc `locale_t` = `__locale_t`).
pub type LocaleT = *mut std::ffi::c_void;

/// Immutable all-C and all-UTF-8 objects need no allocation or reclamation.
/// Mixed and named objects have the same ABI prefix and an owned snapshot.
static C_LOCALE_HANDLE: GlibcLocaleStruct = GlibcLocaleStruct::new(BuiltinLocale::C.name());
static UTF8_LOCALE_HANDLE: GlibcLocaleStruct = GlibcLocaleStruct::new(BuiltinLocale::Utf8.name());
static UTF8_COMPACT_LOCALE_HANDLE: GlibcLocaleStruct =
    GlibcLocaleStruct::new(BuiltinLocale::Utf8Compact.name());

/// glibc's `struct __locale_struct` (locale/xlocale.h), which `locale_t`
/// points at. It is not opaque in practice: libstdc++ builds `ctype<char>`
/// from `__cloc->__ctype_b/__ctype_tolower/__ctype_toupper`, and glibc's own
/// `isalpha_l`-style macros index `__ctype_b` directly. Handing out a pointer
/// to a lone byte made every C++ `istream >> x` dereference garbage
/// (bd-rc0923-epic-eeuy4f.2). `__locales` stays null: fl does not export
/// glibc's per-category `__locale_data` and nothing reachable reads it.
#[repr(C)]
struct GlibcLocaleStruct {
    locales: [*const std::ffi::c_void; 13],
    ctype_b: *const u16,
    ctype_tolower: *const i32,
    ctype_toupper: *const i32,
    names: [*const c_char; 13],
}

// SAFETY: every field points at immutable 'static data. Moving an owned
// prefix between threads neither moves nor mutates any pointed-to table.
unsafe impl Sync for GlibcLocaleStruct {}
unsafe impl Send for GlibcLocaleStruct {}

impl GlibcLocaleStruct {
    const fn new(name: &'static CStr) -> Self {
        Self {
            locales: [std::ptr::null(); 13],
            // glibc tables are indexed from -128, so the public pointer is
            // table + 128 (same convention as __ctype_b_loc).
            ctype_b: (&raw const crate::ctype_abi::CTYPE_B_TABLE)
                .cast::<u16>()
                .wrapping_add(128),
            ctype_tolower: (&raw const crate::ctype_abi::TOLOWER_TABLE)
                .cast::<i32>()
                .wrapping_add(128),
            ctype_toupper: (&raw const crate::ctype_abi::TOUPPER_TABLE)
                .cast::<i32>()
                .wrapping_add(128),
            names: [name.as_ptr(); 13],
        }
    }
}

const VALID_NEWLOCALE_CATEGORY_MASK: c_int = libc::LC_ALL_MASK;
const GLOBAL_LOCALE_HANDLE: LocaleT = usize::MAX as LocaleT;
type LocaleCategories = [Resolved; locale_core::CATEGORY_COUNT];
const C_CATEGORIES: LocaleCategories =
    [Resolved::Builtin(BuiltinLocale::C); locale_core::CATEGORY_COUNT];

/// The C caller sees the ABI prefix at offset zero. Category payloads contain
/// only values and process-lifetime references, never mutable global slots.
#[repr(C)]
struct LocaleObject {
    abi: GlibcLocaleStruct,
    categories: LocaleCategories,
}

#[derive(Clone, Copy)]
struct LocaleSelection {
    // Opaque identity only; category snapshots do not dereference this value.
    handle: usize,
    categories: LocaleCategories,
}

#[derive(Clone, Copy)]
struct CachedLocaleHandle {
    handle: usize,
    epoch: u64,
    categories: LocaleCategories,
}

static LOCALE_OBJECTS_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
/// Set once any thread selects a non-global locale via `uselocale`; until then
/// `thread_category` skips the per-call TLS lookup on `isw*`/`tow*`/`mbrtowc`.
static THREAD_LOCALE_EVER_USED: AtomicBool = AtomicBool::new(false);

struct LocaleThreadState {
    selected: std::cell::Cell<Option<LocaleSelection>>,
    handles: std::cell::Cell<[Option<CachedLocaleHandle>; 2]>,
}

static LOCALE_OWNED_TLS: crate::owned_tls_cache::OwnedTlsCache<LocaleThreadState> =
    crate::owned_tls_cache::OwnedTlsCache::new(|| LocaleThreadState {
        // POSIX pthread_create does not inherit the creator's thread locale.
        selected: std::cell::Cell::new(None),
        handles: std::cell::Cell::new([None, None]),
    });

#[cfg(not(feature = "owned-tls-cache"))]
std::thread_local! {
    // Copy the immutable view when selecting a handle. Locale-sensitive hot
    // paths need neither a registry lock nor a dereference of a caller handle.
    // None denotes the LIVE global locale, not a frozen copy of it.
    static THREAD_LOCALE: crate::util::TlsHeapCell<std::cell::Cell<Option<LocaleSelection>>> =
        const { crate::util::TlsHeapCell::new() };
    // 2-entry per-thread MRU cache of custom `locale_t` handles so repeated
    // `uselocale(loc)` / `*_l(..., loc)` calls resolve without taking the
    // process-wide `locale_objects().lock()` mutex (bd-rc0923-epic-eeuy4f.30).
    // Invalidated whenever `retire_locale` bumps `LOCALE_OBJECTS_EPOCH`.
    static THREAD_HANDLE_CACHE: crate::util::TlsHeapCell<
        std::cell::Cell<[Option<CachedLocaleHandle>; 2]>,
    > = const { crate::util::TlsHeapCell::new() };
}

#[inline]
fn with_thread_locale<R>(f: impl FnOnce(&std::cell::Cell<Option<LocaleSelection>>) -> R) -> R {
    #[cfg(feature = "owned-tls-cache")]
    {
        LOCALE_OWNED_TLS.with(|state| f(&state.selected))
    }
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        if crate::owned_tls_cache::uses_owned_tls() {
            return LOCALE_OWNED_TLS.with(|state| f(&state.selected));
        }
        // `TlsHeapCell::with` yields the cell, not the inner locale slot.
        THREAD_LOCALE.with(|slot| slot.with_init(|| std::cell::Cell::new(None), f))
    }
}

#[inline]
fn with_thread_handle_cache<R>(
    f: impl FnOnce(&std::cell::Cell<[Option<CachedLocaleHandle>; 2]>) -> R,
) -> R {
    #[cfg(feature = "owned-tls-cache")]
    {
        LOCALE_OWNED_TLS.with(|state| f(&state.handles))
    }
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        if crate::owned_tls_cache::uses_owned_tls() {
            return LOCALE_OWNED_TLS.with(|state| f(&state.handles));
        }
        THREAD_HANDLE_CACHE.with(|slot| slot.with_init(|| std::cell::Cell::new([None, None]), f))
    }
}

#[inline]
fn thread_category(category: c_int) -> Option<Resolved> {
    if !THREAD_LOCALE_EVER_USED.load(Ordering::Relaxed) {
        return None;
    }
    let slot = locale_core::category_slot(category)?;
    with_thread_locale(|selected| selected.get().map(|view| view.categories[slot]))
}

/// Stable boxes are required: C callers retain addresses while the registry
/// grows. Only object creation/selection/destruction accesses this registry.
#[allow(clippy::vec_box)]
fn locale_objects() -> &'static Mutex<Vec<Box<LocaleObject>>> {
    static OBJECTS: Mutex<Vec<Box<LocaleObject>>> = Mutex::new(Vec::new());
    &OBJECTS
}

/// Return a pointer to use as the C-locale handle.
#[inline]
fn c_locale_handle() -> LocaleT {
    std::ptr::addr_of!(C_LOCALE_HANDLE) as LocaleT
}

#[inline]
fn locale_handle_for(locale: BuiltinLocale) -> LocaleT {
    match locale {
        BuiltinLocale::C => c_locale_handle(),
        BuiltinLocale::Utf8 => std::ptr::addr_of!(UTF8_LOCALE_HANDLE) as LocaleT,
        BuiltinLocale::Utf8Compact => std::ptr::addr_of!(UTF8_COMPACT_LOCALE_HANDLE) as LocaleT,
    }
}

#[inline]
fn builtin_for_handle(handle: LocaleT) -> Option<BuiltinLocale> {
    BuiltinLocale::ALL
        .into_iter()
        .find(|&locale| handle == locale_handle_for(locale))
}

fn global_categories() -> LocaleCategories {
    let mut categories = C_CATEGORIES;
    for &(_, category) in &locale_core::COMPOSITE_ORDER {
        if let Some(slot) = locale_core::category_slot(category) {
            categories[slot] = global_category(category);
        }
    }
    categories
}

/// Validate without dereferencing untrusted locale_t values. Global snapshots
/// deliberately ignore the calling thread's selected locale.
fn categories_for_handle(handle: LocaleT) -> Option<LocaleCategories> {
    if handle == GLOBAL_LOCALE_HANDLE {
        return Some(global_categories());
    }
    if let Some(locale) = builtin_for_handle(handle) {
        return Some([Resolved::Builtin(locale); locale_core::CATEGORY_COUNT]);
    }
    let key = handle as usize;
    let epoch = LOCALE_OBJECTS_EPOCH.load(Ordering::Acquire);
    if let Some(categories) = with_thread_handle_cache(|cache| {
        let slots = cache.get();
        if let Some(entry) = slots[0]
            && entry.handle == key
            && entry.epoch == epoch
        {
            return Some(entry.categories);
        }
        if let Some(entry) = slots[1]
            && entry.handle == key
            && entry.epoch == epoch
        {
            cache.set([Some(entry), slots[0]]);
            return Some(entry.categories);
        }
        None
    }) {
        return Some(categories);
    }
    let (found, live_epoch) = {
        let objects = crate::runtime_policy::lock_std_mutex_preserving_errno(locale_objects());
        let live_epoch = LOCALE_OBJECTS_EPOCH.load(Ordering::Relaxed);
        let found = objects.iter().find_map(|object| {
            let address = (&**object as *const LocaleObject)
                .cast_mut()
                .cast::<c_void>();
            (address == handle).then_some(object.categories)
        });
        (found, live_epoch)
    };
    if let Some(categories) = found {
        with_thread_handle_cache(|cache| {
            let slots = cache.get();
            cache.set([
                Some(CachedLocaleHandle {
                    handle: key,
                    epoch: live_epoch,
                    categories,
                }),
                slots[0],
            ]);
        });
    }
    found
}

/// The two independent locale facets read by a floating conversion. Category
/// data is immutable and retained for the process lifetime, so this snapshot
/// neither borrows a locale object nor changes the calling thread's selection.
/// Like its ABI conversion callers, it is excluded from the lib unit-test build.
#[cfg(not(test))]
#[derive(Clone, Copy)]
pub(crate) struct NumericLocale {
    pub(crate) radix: &'static [u8],
    pub(crate) wide_radix: u32,
    pub(crate) separator: &'static [u8],
    pub(crate) wide_separator: u32,
    pub(crate) grouping: &'static [u8],
    ctype: Resolved,
}

#[cfg(not(test))]
impl NumericLocale {
    fn from_categories(numeric: Resolved, ctype: Resolved) -> Self {
        let (radix, wide_radix) = match numeric {
            Resolved::Builtin(_) => (&b"."[..], u32::from(b'.')),
            Resolved::Named(category) => (
                category
                    .blob
                    .string(0)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(b"."),
                // _NL_NUMERIC_DECIMAL_POINT_WC is a word, independent of the
                // LC_CTYPE encoding in a mixed-category locale object.
                category
                    .blob
                    .word(3)
                    .filter(|&wc| wc != 0)
                    .unwrap_or(u32::from(b'.')),
            ),
        };
        let (separator, wide_separator, grouping) = match numeric {
            Resolved::Builtin(_) => (&b""[..], 0, &b""[..]),
            Resolved::Named(category) => (
                category.blob.string(1).unwrap_or_default(),
                category.blob.word(4).unwrap_or(0),
                category.blob.string(2).unwrap_or_default(),
            ),
        };
        Self {
            radix,
            wide_radix,
            separator,
            wide_separator,
            grouping,
            ctype,
        }
    }

    #[inline]
    pub(crate) fn current() -> Self {
        let category = |cat| thread_category(cat).unwrap_or_else(|| global_category(cat));
        Self::from_categories(
            category(locale_core::LC_NUMERIC),
            category(locale_core::LC_CTYPE),
        )
    }

    pub(crate) fn for_handle(handle: LocaleT) -> Option<Self> {
        let categories = categories_for_handle(handle)?;
        Some(Self::from_categories(
            categories[locale_core::LC_NUMERIC as usize],
            categories[locale_core::LC_CTYPE as usize],
        ))
    }

    #[inline]
    pub(crate) fn narrow_is_c(self) -> bool {
        self.radix == b"." && category_byte_ctype(self.ctype).is_none()
    }

    #[inline]
    pub(crate) fn wide_is_c(self) -> bool {
        self.wide_radix == u32::from(b'.')
            && matches!(self.ctype, Resolved::Builtin(BuiltinLocale::C))
    }

    #[inline]
    pub(crate) fn byte_is_space(self, byte: u8) -> bool {
        match category_byte_ctype(self.ctype) {
            // glibc's public ctype class words store _ISspace in network
            // byte order. Bytes are unsigned here, as required by isspace.
            Some(tables) => tables.class[usize::from(byte) + 128] & (1u16 << 5).to_be() != 0,
            None => matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'),
        }
    }

    pub(crate) fn wide_is_space(self, wc: u32) -> bool {
        let tables = match self.ctype {
            Resolved::Named(category) => category.ctype.as_ref(),
            Resolved::Builtin(BuiltinLocale::C) => {
                return matches!(wc, 0x09..=0x0d | 0x20);
            }
            Resolved::Builtin(BuiltinLocale::Utf8 | BuiltinLocale::Utf8Compact) => {
                // SAFETY: the cache retains immutable compiled tables.
                unsafe { c_utf8_ctype_tables().as_ref() }
            }
        };
        tables.map_or_else(
            || frankenlibc_core::string::wchar::iswspace(wc),
            |tables| tables.is_class(5, wc),
        )
    }
}

fn store_locale(categories: LocaleCategories) -> Result<LocaleT, c_int> {
    if let Resolved::Builtin(locale) = categories[0]
        && categories
            .iter()
            .all(|category| matches!(*category, Resolved::Builtin(other) if other == locale))
    {
        return Ok(locale_handle_for(locale));
    }
    let mut abi = GlibcLocaleStruct::new(c"C");
    for &(_, category) in &locale_core::COMPOSITE_ORDER {
        if let Some(slot) = locale_core::category_slot(category) {
            abi.names[category as usize] = resolved_name(categories[slot]).as_ptr().cast();
        }
    }
    // isalpha_l-style macros and libstdc++'s ctype<char> index these directly.
    if let Some(slot) = locale_core::category_slot(locale_core::LC_CTYPE)
        && let Some(tables) = category_byte_ctype(categories[slot])
    {
        abi.ctype_b = tables.class.as_ptr().wrapping_add(128);
        abi.ctype_toupper = tables.toupper.as_ptr().wrapping_add(128);
        abi.ctype_tolower = tables.tolower.as_ptr().wrapping_add(128);
    }
    let mut objects = crate::runtime_policy::lock_std_mutex_preserving_errno(locale_objects());
    objects.try_reserve(1).map_err(|_| libc::ENOMEM)?;
    let layout = std::alloc::Layout::new::<LocaleObject>();
    // SAFETY: allocate a correctly aligned object, initialize it exactly once,
    // then transfer ownership to a Box using the same global allocator.
    let ptr = unsafe { std::alloc::alloc(layout).cast::<LocaleObject>() };
    if ptr.is_null() {
        return Err(libc::ENOMEM);
    }
    unsafe {
        ptr.write(LocaleObject { abi, categories });
        objects.push(Box::from_raw(ptr));
    }
    Ok(ptr.cast())
}

fn retire_locale(handle: LocaleT) {
    let retired = {
        let mut objects = crate::runtime_policy::lock_std_mutex_preserving_errno(locale_objects());
        let removed = objects
            .iter()
            .position(|object| {
                (&**object as *const LocaleObject)
                    .cast_mut()
                    .cast::<c_void>()
                    == handle
            })
            .map(|index| objects.swap_remove(index));
        if removed.is_some() {
            LOCALE_OBJECTS_EPOCH.fetch_add(1, Ordering::Release);
        }
        removed
    };
    // Reclamation can enter the allocator; do it outside the registry lock.
    drop(retired);
}

/// glibc treats a mask of exactly `1 << LC_ALL` as `LC_ALL_MASK` before its
/// sanity check; only the LC_ALL bit *combined with* other bits is invalid.
/// libstdc++ creates its C locale with `__newlocale(1 << LC_ALL, "C", 0)`, so
/// rejecting the exact form aborts every C++ program at load (bd-rc0923-epic-eeuy4f.2).
#[inline]
fn normalize_newlocale_category_mask(category_mask: c_int) -> c_int {
    if category_mask == 1 << libc::LC_ALL {
        libc::LC_ALL_MASK
    } else {
        category_mask
    }
}

#[inline]
fn valid_newlocale_category_mask(category_mask: c_int) -> bool {
    category_mask >= 0 && (category_mask & !VALID_NEWLOCALE_CATEGORY_MASK) == 0
}

/// POSIX `newlocale`: construct a category snapshot, inheriting unselected
/// categories from base, or C when base is null. Failure leaves base intact;
/// success consumes it. Creating an object never changes the active locale.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn newlocale(
    category_mask: c_int,
    locale: *const c_char,
    base: LocaleT,
) -> LocaleT {
    let (_, decision) =
        runtime_policy::decide(ApiFamily::Locale, category_mask as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::Locale, decision.profile, 6, true);
        return std::ptr::null_mut();
    }

    let mask = normalize_newlocale_category_mask(category_mask);
    if !valid_newlocale_category_mask(mask) || locale.is_null() || base == GLOBAL_LOCALE_HANDLE {
        unsafe { set_abi_errno(libc::EINVAL) };
        runtime_policy::observe(ApiFamily::Locale, decision.profile, 6, true);
        return std::ptr::null_mut();
    }

    // Bounded read rejects non-NUL-terminated pointers at the boundary
    // instead of walking memory through CStr::from_ptr. (bd-z4k96)
    let Some(name) = (unsafe { bounded_cstr_slice(locale) }) else {
        unsafe { set_abi_errno(libc::EINVAL) };
        runtime_policy::observe(ApiFamily::Locale, decision.profile, 6, true);
        return std::ptr::null_mut();
    };
    let categories = if base.is_null() {
        C_CATEGORIES
    } else if let Some(categories) = categories_for_handle(base) {
        categories
    } else {
        unsafe { set_abi_errno(libc::EINVAL) };
        runtime_policy::observe(ApiFamily::Locale, decision.profile, 6, true);
        return std::ptr::null_mut();
    };
    if mask == 0 {
        runtime_policy::observe(ApiFamily::Locale, decision.profile, 6, false);
        return if base.is_null() {
            c_locale_handle()
        } else {
            base
        };
    }

    let result = match resolve_categories(mask, name, categories).and_then(store_locale) {
        Ok(handle) => handle,
        Err(error) => {
            unsafe { set_abi_errno(error) };
            runtime_policy::observe(ApiFamily::Locale, decision.profile, 6, true);
            return std::ptr::null_mut();
        }
    };
    if !base.is_null() && base != result {
        retire_locale(base);
    }
    runtime_policy::observe(ApiFamily::Locale, decision.profile, 6, false);
    result
}

/// Run `f` with `locale` as this thread's locale: the `*_l` functions
/// (strcoll_l, strftime_l, ...) read their locale argument where the plain
/// ones read the thread's (uselocale) or the global locale. They used to
/// ignore the argument, so `strftime_l(.., newlocale("en_US.UTF-8"))` gave C
/// output. An invalid handle runs `f` under the current locale (uselocale
/// has set EINVAL).
#[allow(dead_code)]
pub(crate) fn with_locale<R>(locale: LocaleT, f: impl FnOnce() -> R) -> R {
    if locale.is_null() {
        return f();
    }
    let next = if locale == GLOBAL_LOCALE_HANDLE {
        None
    } else if let Some(categories) = categories_for_handle(locale) {
        THREAD_LOCALE_EVER_USED.store(true, Ordering::Release);
        Some(LocaleSelection {
            handle: locale as usize,
            categories,
        })
    } else {
        unsafe { set_abi_errno(libc::EINVAL) };
        return f();
    };
    struct RestoreLocale(Option<LocaleSelection>);
    impl Drop for RestoreLocale {
        fn drop(&mut self) {
            install_thread_locale(self.0);
        }
    }
    let previous = with_thread_locale(std::cell::Cell::get);
    install_thread_locale(next);
    let _restore = RestoreLocale(previous);
    // No owned-cache borrow spans application code or unwinding. The guard
    // restores numeric settings and stable ctype slots as well as selection.
    f()
}

fn install_thread_locale(selection: Option<LocaleSelection>) {
    with_thread_locale(|selected| selected.set(selection));
    if let Some(selection) = selection {
        // printf's radix and `'` grouping follow the same LC_NUMERIC snapshot
        // used by the conversion and langinfo entrypoints.
        if let Some(slot) = locale_core::category_slot(locale_core::LC_NUMERIC) {
            let field = |item: libc::nl_item| {
                // SAFETY: resolved_langinfo returns a NUL-terminated static string.
                unsafe { CStr::from_ptr(resolved_langinfo(item, selection.categories[slot])) }
                    .to_bytes()
            };
            frankenlibc_core::stdio::printf::set_thread_numeric(
                field(libc::RADIXCHAR),
                field(libc::THOUSEP),
                field(NL_GROUPING),
            );
        }
    } else {
        frankenlibc_core::stdio::printf::clear_thread_numeric();
    }
    crate::ctype_abi::refresh_thread_ctype_slots();
}

/// POSIX `uselocale`: null queries, LC_GLOBAL_LOCALE restores live global
/// lookup, and an object selects an immutable view for this thread only.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn uselocale(newloc: LocaleT) -> LocaleT {
    let previous = with_thread_locale(|selected| {
        selected
            .get()
            .map_or(GLOBAL_LOCALE_HANDLE, |view| view.handle as LocaleT)
    });
    if newloc.is_null() {
        return previous;
    }
    if newloc == GLOBAL_LOCALE_HANDLE {
        install_thread_locale(None);
        return previous;
    }
    let Some(categories) = categories_for_handle(newloc) else {
        unsafe { set_abi_errno(libc::EINVAL) };
        return std::ptr::null_mut();
    };
    THREAD_LOCALE_EVER_USED.store(true, Ordering::Release);
    install_thread_locale(Some(LocaleSelection {
        handle: newloc as usize,
        categories,
    }));
    previous
}

/// glibc's `__GROUPING` langinfo item (LC_NUMERIC index 2).
const NL_GROUPING: libc::nl_item = (locale_core::LC_NUMERIC << 16) | 2;

/// POSIX `freelocale`: release an owned object. Built-in immutable handles
/// need no reclamation; category data itself remains cached independently.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn freelocale(locale: LocaleT) {
    if !locale.is_null() && locale != GLOBAL_LOCALE_HANDLE && builtin_for_handle(locale).is_none() {
        retire_locale(locale);
    }
}

/// POSIX `duplocale`: retain every category independently of the source's
/// lifetime, including a snapshot of the GLOBAL (not current thread) locale.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn duplocale(locale: LocaleT) -> LocaleT {
    let Some(categories) = categories_for_handle(locale) else {
        unsafe { set_abi_errno(libc::EINVAL) };
        return std::ptr::null_mut();
    };
    match store_locale(categories) {
        Ok(handle) => handle,
        Err(error) => {
            unsafe { set_abi_errno(error) };
            std::ptr::null_mut()
        }
    }
}

/// POSIX `nl_langinfo_l`: select the item's category from the explicit object,
/// without switching this thread or reading the active process locale.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nl_langinfo_l(item: libc::nl_item, locale: *mut c_void) -> *const c_char {
    let Some(slot) = locale_core::category_slot(((item as u32) >> 16) as c_int) else {
        return c"".as_ptr();
    };
    let Some(categories) = categories_for_handle(locale) else {
        unsafe { set_abi_errno(libc::EINVAL) };
        return c"".as_ptr();
    };
    resolved_langinfo(item, categories[slot])
}

// ===========================================================================
// XSI message catalogs — catopen / catgets / catclose
// ===========================================================================

/// nl_catd type — opaque message catalog descriptor.
#[allow(non_camel_case_types)]
pub type nl_catd = isize;

const INVALID_NL_CATD: nl_catd = -1;
/// `<nl_types.h>`: take `%L` from the LC_MESSAGES locale rather than `LANG`.
const NL_CAT_LOCALE: c_int = 1;

use frankenlibc_core::locale::catgets::MessageCatalog;

struct CatalogRegistry {
    next_id: nl_catd,
    open: ArtifactHashMap<nl_catd, MessageCatalog>,
}

fn catalog_registry() -> &'static Mutex<CatalogRegistry> {
    static STORAGE: OnceLock<Mutex<CatalogRegistry>> = OnceLock::new();
    STORAGE.get_or_init(|| {
        Mutex::new(CatalogRegistry {
            next_id: 1,
            open: artifact_hash_map(),
        })
    })
}

fn next_catalog_id(registry: &mut CatalogRegistry) -> nl_catd {
    loop {
        let candidate = registry.next_id;
        registry.next_id = registry.next_id.checked_add(1).unwrap_or(1);
        if registry.next_id == INVALID_NL_CATD {
            registry.next_id = 1;
        }
        if candidate != INVALID_NL_CATD && !registry.open.contains_key(&candidate) {
            return candidate;
        }
    }
}

/// Test hook: clear any process-global catalog descriptors for deterministic
/// locale ABI tests.
#[doc(hidden)]
pub fn locale_reset_catalog_state_for_tests() {
    let mut registry = crate::runtime_policy::lock_std_mutex_preserving_errno(catalog_registry());
    registry.next_id = 1;
    registry.open.clear();
}

/// `catopen` — open a message catalog.
///
/// A name containing `/` is opened as given. Any other name is searched for
/// through the `NLSPATH` templates and then the default
/// `/usr/share/locale/%L[/LC_MESSAGES]/%N` ones, with `%L` taken from the
/// LC_MESSAGES locale for `NL_CAT_LOCALE` and from `LANG` otherwise. The first
/// candidate that opens decides the result: a directory or malformed file there
/// is EINVAL even if a later candidate is valid, as in glibc.
///
/// An empty name is searched for too, with `%N` expanding to nothing, so the
/// candidates are locale directories. That is why glibc's errno for
/// `catopen("")` depends on the environment -- EINVAL when
/// `/usr/share/locale/<LANG>/` exists, ENOENT under `LANG=C` -- and why fixing
/// it to one constant flip-flopped three times (56cbe3fc8, fb7d7cc03,
/// 9e801d705), each time matching whichever host ran the gate.
#[inline]
fn is_secure_execution() -> bool {
    #[cfg(not(test))]
    {
        !crate::stdlib_abi::secure_environment_allowed()
    }

    #[cfg(test)]
    {
        let Ok(bytes) = std::fs::read("/proc/self/auxv") else {
            return true;
        };
        let word_bytes = std::mem::size_of::<usize>();
        let pair_bytes = 2 * word_bytes;
        for pair in bytes.chunks_exact(pair_bytes) {
            let mut key = [0u8; std::mem::size_of::<usize>()];
            let mut val = [0u8; std::mem::size_of::<usize>()];
            key.copy_from_slice(&pair[..word_bytes]);
            val.copy_from_slice(&pair[word_bytes..]);
            let at = usize::from_ne_bytes(key) as c_ulong;
            if at == 0 {
                break;
            }
            if at == libc::AT_SECURE {
                return usize::from_ne_bytes(val) != 0;
            }
        }
        true
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn catopen(name: *const c_char, oflag: c_int) -> nl_catd {
    if name.is_null() {
        unsafe { set_abi_errno(libc::EINVAL) };
        return INVALID_NL_CATD;
    }

    // Bounded read rejects non-NUL-terminated pointers at the boundary. (bd-z4k96)
    let Some(name_bytes) = (unsafe { read_bounded_cstr(name) }) else {
        unsafe { set_abi_errno(libc::EINVAL) };
        return INVALID_NL_CATD;
    };
    let secure = is_secure_execution();
    let mut locale = if oflag == NL_CAT_LOCALE {
        // Stored NUL-terminated for setlocale's return value.
        let name = category_name(libc::LC_MESSAGES);
        name.split(|&b| b == 0).next().unwrap_or(name).to_vec()
    } else if secure {
        // In setuid/AT_SECURE execution, untrusted LANG must never steer
        // catalog lookup outside the system locale tree (matches catalog_path.rs).
        b"C".to_vec()
    } else {
        #[cfg(not(test))]
        {
            crate::stdlib_abi::getenv_bytes_copy(b"LANG").unwrap_or_default()
        }
        #[cfg(test)]
        {
            std::env::var_os("LANG")
                .map(|v| v.as_os_str().as_bytes().to_vec())
                .unwrap_or_default()
        }
    };
    // Reject '/' and '..' path traversal components in secure mode even if
    // LC_MESSAGES came from setlocale().
    if secure
        && (locale.contains(&b'/') || locale == b".." || locale.windows(2).any(|w| w == b".."))
    {
        locale = b"C".to_vec();
    }
    let nlspath = if secure {
        None
    } else {
        #[cfg(not(test))]
        {
            crate::stdlib_abi::getenv_bytes_copy(b"NLSPATH")
        }
        #[cfg(test)]
        {
            std::env::var_os("NLSPATH").map(|v| v.as_os_str().as_bytes().to_vec())
        }
    };

    let catalog =
        match crate::locale_catalog::open(&name_bytes, &locale, nlspath.as_deref(), secure) {
            Ok(catalog) => catalog,
            Err(errno) => {
                // 0: a malformed catalog, which glibc rejects without touching errno.
                if errno != 0 {
                    unsafe { set_abi_errno(errno) };
                }
                return INVALID_NL_CATD;
            }
        };

    let mut registry = crate::runtime_policy::lock_std_mutex_preserving_errno(catalog_registry());
    let id = next_catalog_id(&mut registry);
    registry.open.insert(id, catalog);
    id
}

/// `catgets` — read a message from a catalog.
///
/// Mirrors glibc's forgiving contract for failed `catopen` descriptors:
/// `catgets((nl_catd)-1, ...)` simply returns the default string.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn catgets(
    catd: nl_catd,
    set_id: c_int,
    msg_id: c_int,
    s: *const c_char,
) -> *const c_char {
    if catd == INVALID_NL_CATD || set_id < 0 || msg_id < 0 {
        return s;
    }

    let registry = crate::runtime_policy::lock_std_mutex_preserving_errno(catalog_registry());
    let Some(catalog) = registry.open.get(&catd) else {
        unsafe { set_abi_errno(libc::EBADF) };
        return s;
    };

    if let Some(offset) = catalog.message_offset(set_id, msg_id) {
        // Construct the *const c_char from the catalog's owned strings
        // blob. The pointer is valid until the descriptor is closed —
        // that's the documented catgets contract.
        catalog.strings[offset..].as_ptr().cast::<c_char>()
    } else {
        unsafe { set_abi_errno(libc::ENOMSG) };
        s
    }
}

/// `catclose` — close a message catalog.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn catclose(catd: nl_catd) -> c_int {
    if catd == INVALID_NL_CATD {
        unsafe { set_abi_errno(libc::EBADF) };
        return -1;
    }

    let mut registry = crate::runtime_policy::lock_std_mutex_preserving_errno(catalog_registry());
    if registry.open.remove(&catd).is_some() {
        0
    } else {
        unsafe { set_abi_errno(libc::EBADF) };
        -1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn builtin_locales_keep_time_and_response_fallbacks() {
        for locale in BuiltinLocale::ALL {
            with_locale(locale_handle_for(locale), || {
                assert_eq!(named_response_patterns(), None);
                assert!(named_time_locale().is_none());
                if let Some(parse) = time_parse_locale() {
                    panic!(
                        "unexpected named time data in builtin locale: day={:?}, byte table={}",
                        parse.time.day[0],
                        parse.ctype.is_some()
                    );
                }
            });
        }
    }

    /// A process that has not called `setlocale` is in the `"C"` locale.
    ///
    /// This asserted `C.UTF-8`, which is what fl used to report before
    /// b5aef5e3a deliberately flipped the default to POSIX C to match the
    /// incumbent (bd-1kxrmz). The assertion was left pinning the value that
    /// commit set out to change, and has been red ever since -- unnoticed
    /// because the abi suite was aborting during the build.
    ///
    /// Measured on this host, from a C program that calls nothing first:
    ///     setlocale(LC_ALL, NULL) == "C"
    ///     nl_langinfo(CODESET)    == "ANSI_X3.4-1968"
    ///     MB_CUR_MAX              == 1
    #[test]
    fn setlocale_query_at_startup_returns_posix_c() {
        // SAFETY: Null locale means query mode.
        let result = unsafe { setlocale(locale_core::LC_ALL, std::ptr::null()) };
        assert!(!result.is_null());
        let name = unsafe { CStr::from_ptr(result) }.to_bytes();
        assert_eq!(
            name, b"C",
            "a program that never calls setlocale is in the C locale, as glibc reports"
        );
    }

    #[test]
    fn setlocale_invalid_category_sets_einval() {
        let c_name = b"C\0";
        unsafe { set_abi_errno(0) };
        // SAFETY: The locale string is NUL-terminated; the category is invalid.
        let result = unsafe { setlocale(-1, c_name.as_ptr() as *const c_char) };
        assert!(result.is_null());
        assert_eq!(
            unsafe { *crate::errno_abi::__errno_location() },
            libc::EINVAL
        );
    }

    #[test]
    fn setlocale_unavailable_locale_sets_enoent() {
        let missing = b"frankenlibc.definitely_missing.UTF-8\0";
        unsafe { set_abi_errno(0) };
        // SAFETY: The locale string is NUL-terminated and names an unavailable locale.
        let result = unsafe { setlocale(locale_core::LC_ALL, missing.as_ptr() as *const c_char) };
        assert!(result.is_null());
        assert_eq!(
            unsafe { *crate::errno_abi::__errno_location() },
            libc::ENOENT
        );
    }

    #[test]
    fn localeconv_returns_c_locale() {
        // SAFETY: No arguments.
        let conv = unsafe { localeconv() };
        assert!(!conv.is_null());
        let dp = unsafe { CStr::from_ptr((*conv).decimal_point) };
        assert_eq!(dp.to_bytes(), b".");
    }

    /// `CODESET` in the startup locale is glibc's ASCII name, not UTF-8.
    ///
    /// Stale for the same reason as `setlocale_query_at_startup_returns_posix_c`
    /// above: it pins fl's pre-b5aef5e3a default. glibc on this host reports
    /// `ANSI_X3.4-1968` from a fresh process, and the whole point of that commit
    /// was to agree with it.
    #[test]
    fn nl_langinfo_codeset_at_startup_is_ascii() {
        // SAFETY: CODESET is a valid item.
        let result = unsafe { nl_langinfo(libc::CODESET) };
        assert!(!result.is_null());
        let val = unsafe { CStr::from_ptr(result) };
        assert_eq!(
            val.to_bytes(),
            b"ANSI_X3.4-1968",
            "the C locale's codeset is glibc's ASCII name"
        );
    }

    #[test]
    fn nl_langinfo_crncystr_returns_dash() {
        // glibc C locale returns "-" for CRNCYSTR (currency precedes negative amounts).
        let result = unsafe { nl_langinfo(libc::CRNCYSTR) };
        assert!(!result.is_null());
        let val = unsafe { CStr::from_ptr(result) };
        assert_eq!(val.to_bytes(), b"-");
    }

    #[test]
    fn nl_langinfo_per_category_codeset_follows_each_category() {
        // Thread-local locale with LC_CTYPE=C.UTF-8 and all other categories=C
        // matches glibc: CODESET is UTF-8 while _NL_{TIME,NUMERIC,MESSAGES}_CODESET
        // remain ANSI_X3.4-1968.
        let c_base = unsafe { newlocale(libc::LC_ALL_MASK, c"C".as_ptr(), std::ptr::null_mut()) };
        assert!(!c_base.is_null());
        let mixed = unsafe { newlocale(libc::LC_CTYPE_MASK, c"C.UTF-8".as_ptr(), c_base) };
        assert!(!mixed.is_null());
        let prev = unsafe { uselocale(mixed) };
        assert!(!prev.is_null());

        let got_ctype = unsafe { CStr::from_ptr(nl_langinfo(libc::CODESET)) }.to_bytes();
        let got_time = unsafe { CStr::from_ptr(nl_langinfo(0x0002_006e)) }.to_bytes();
        let got_numeric = unsafe { CStr::from_ptr(nl_langinfo(0x0001_0005)) }.to_bytes();
        let got_messages = unsafe { CStr::from_ptr(nl_langinfo(0x0005_0004)) }.to_bytes();

        unsafe {
            uselocale(prev);
            freelocale(mixed);
        }

        assert_eq!(got_ctype, b"UTF-8");
        assert_eq!(got_time, b"ANSI_X3.4-1968");
        assert_eq!(got_numeric, b"ANSI_X3.4-1968");
        assert_eq!(got_messages, b"ANSI_X3.4-1968");

        // And the converse: LC_TIME=C.UTF-8 with LC_CTYPE=C.
        let c_base2 = unsafe { newlocale(libc::LC_ALL_MASK, c"C".as_ptr(), std::ptr::null_mut()) };
        assert!(!c_base2.is_null());
        let time_utf8 = unsafe { newlocale(libc::LC_TIME_MASK, c"C.UTF-8".as_ptr(), c_base2) };
        assert!(!time_utf8.is_null());
        let prev2 = unsafe { uselocale(time_utf8) };
        assert!(!prev2.is_null());

        let got_ctype2 = unsafe { CStr::from_ptr(nl_langinfo(libc::CODESET)) }.to_bytes();
        let got_time2 = unsafe { CStr::from_ptr(nl_langinfo(0x0002_006e)) }.to_bytes();

        unsafe {
            uselocale(prev2);
            freelocale(time_utf8);
        }

        assert_eq!(got_ctype2, b"ANSI_X3.4-1968");
        assert_eq!(got_time2, b"UTF-8");
    }

    #[test]
    fn newlocale_c_locale_succeeds() {
        let c_name = b"C\0";
        // SAFETY: Valid C-locale name.
        let loc = unsafe {
            newlocale(
                libc::LC_ALL_MASK,
                c_name.as_ptr() as *const c_char,
                std::ptr::null_mut(),
            )
        };
        assert!(!loc.is_null());
    }

    #[test]
    fn newlocale_rejects_lc_all_category_bit() {
        let c_name = b"C\0";
        let invalid_mask = libc::LC_ALL_MASK | (1 << libc::LC_ALL);
        unsafe { set_abi_errno(0) };
        // SAFETY: Valid C-locale name with an invalid category-mask bit.
        let loc = unsafe {
            newlocale(
                invalid_mask,
                c_name.as_ptr() as *const c_char,
                std::ptr::null_mut(),
            )
        };
        assert!(loc.is_null());
        assert_eq!(
            unsafe { *crate::errno_abi::__errno_location() },
            libc::EINVAL
        );
    }

    #[test]
    fn newlocale_accepts_exact_lc_all_bit_as_all_mask() {
        // glibc normalizes a mask of exactly `1 << LC_ALL` to LC_ALL_MASK;
        // libstdc++'s static init depends on it.
        for name in [&b"C\0"[..], b"POSIX\0", b"C.UTF-8\0", b"C.utf8\0"] {
            // SAFETY: NUL-terminated locale name, null base.
            let loc = unsafe {
                newlocale(
                    1 << libc::LC_ALL,
                    name.as_ptr() as *const c_char,
                    std::ptr::null_mut(),
                )
            };
            assert!(!loc.is_null(), "exact 1<<LC_ALL rejected for {name:?}");
        }
    }

    #[test]
    fn newlocale_null_locale_sets_einval() {
        unsafe { set_abi_errno(0) };
        // SAFETY: Null locale pointer exercises the ABI error path.
        let loc = unsafe { newlocale(libc::LC_ALL_MASK, std::ptr::null(), std::ptr::null_mut()) };
        assert!(loc.is_null());
        assert_eq!(
            unsafe { *crate::errno_abi::__errno_location() },
            libc::EINVAL
        );
    }

    #[test]
    fn newlocale_unavailable_locale_sets_enoent() {
        let missing = b"frankenlibc.definitely_missing.UTF-8\0";
        unsafe { set_abi_errno(0) };
        // SAFETY: The locale string is NUL-terminated and names an unavailable locale.
        let loc = unsafe {
            newlocale(
                libc::LC_ALL_MASK,
                missing.as_ptr() as *const c_char,
                std::ptr::null_mut(),
            )
        };
        assert!(loc.is_null());
        assert_eq!(
            unsafe { *crate::errno_abi::__errno_location() },
            libc::ENOENT
        );
    }

    #[test]
    fn uselocale_returns_handle() {
        // SAFETY: Null means query only.
        let loc = unsafe { uselocale(std::ptr::null_mut()) };
        assert!(!loc.is_null());
    }

    #[test]
    fn duplocale_returns_handle() {
        let handle = c_locale_handle();
        // SAFETY: Valid locale handle.
        let dup = unsafe { duplocale(handle) };
        assert!(!dup.is_null());
        assert_eq!(dup, handle);
    }

    #[test]
    fn freelocale_is_noop() {
        let handle = c_locale_handle();
        // SAFETY: Valid locale handle.
        unsafe { freelocale(handle) };
        // No crash, no-op verified.
    }

    // catopen("") has no fixed errno: glibc searches for the empty name, and
    // the answer depends on which locale directories exist for LANG. The
    // constant this file used to pin (EINVAL, then ENOENT, then EINVAL again)
    // was right only on the host that last ran it. The environment-free half
    // is `locale_catalog::tests::empty_name_is_searched_and_fails_by_what_the_
    // directories_hold`; conformance_diff_catopen compares against the host
    // glibc in the same process environment.

    #[test]
    fn catopen_directory_name_sets_einval() {
        // "./", not ".": a name without a slash is searched for through
        // NLSPATH, so "." does not name the working directory.
        let current_dir = b"./\0";
        unsafe { set_abi_errno(0) };
        // SAFETY: The catalog name pointer is NUL-terminated.
        let catd = unsafe { catopen(current_dir.as_ptr() as *const c_char, 0) };
        assert_eq!(catd, INVALID_NL_CATD);
        assert_eq!(
            unsafe { *crate::errno_abi::__errno_location() },
            libc::EINVAL
        );
    }

    #[test]
    fn locale_objects_keep_every_category_in_all_mask_combinations() {
        for subset in 0usize..(1 << locale_core::CATEGORY_COUNT) {
            let mut mask = 0;
            for (index, &(_, category)) in locale_core::COMPOSITE_ORDER.iter().enumerate() {
                if subset & (1 << index) != 0 {
                    mask |= 1 << category;
                }
            }
            let handle = unsafe { newlocale(mask, c"C.UTF-8".as_ptr(), std::ptr::null_mut()) };
            assert!(!handle.is_null());
            for &(_, category) in &locale_core::COMPOSITE_ORDER {
                let item = (category << 16) | 0xffff;
                let expected = if mask & (1 << category) != 0 {
                    b"C.UTF-8\0".as_slice()
                } else {
                    b"C\0".as_slice()
                };
                let actual = unsafe { CStr::from_ptr(nl_langinfo_l(item, handle)) };
                assert_eq!(
                    actual.to_bytes_with_nul(),
                    expected,
                    "mask={mask}, category={category}"
                );
                // The C++-visible prefix must agree with the accessor too.
                let prefix = unsafe { &*handle.cast::<GlibcLocaleStruct>() };
                let direct = unsafe { CStr::from_ptr(prefix.names[category as usize]) };
                assert_eq!(direct.to_bytes_with_nul(), expected);
            }
            unsafe { freelocale(handle) };
        }
    }

    #[test]
    fn locale_objects_keep_utf8_spelling_when_only_the_name_changes() {
        // SAFETY: Names are static C strings. Each handle is checked before use.
        // Only the duplicate is consumed, and each live handle keeps its ABI
        // prefix and NUL-terminated category names valid until freelocale.
        unsafe {
            let uniform = newlocale(libc::LC_ALL_MASK, c"C.utf8".as_ptr(), std::ptr::null_mut());
            assert!(!uniform.is_null());
            let base = duplocale(uniform);
            assert!(!base.is_null());
            let mixed = newlocale(libc::LC_NUMERIC_MASK, c"C.UTF-8".as_ptr(), base);
            assert!(!mixed.is_null());
            for (handle, numeric) in [(mixed, c"C.UTF-8"), (uniform, c"C.utf8")] {
                let prefix = &*handle.cast::<GlibcLocaleStruct>();
                for &(_, category) in &locale_core::COMPOSITE_ORDER {
                    let expected = if category == libc::LC_NUMERIC {
                        numeric
                    } else {
                        c"C.utf8"
                    };
                    let item = (category << 16) | 0xffff;
                    let name = nl_langinfo_l(item, handle);
                    assert!(!name.is_null());
                    assert_eq!(CStr::from_ptr(name), expected);
                    let direct = prefix.names[category as usize];
                    assert!(!direct.is_null());
                    assert_eq!(CStr::from_ptr(direct), expected);
                }
                with_locale(handle, || {
                    assert_eq!(active_charset(), Charset::Utf8);
                    assert_eq!(mb_cur_max(), 6);
                    assert!(matches!(active_multibyte_codec(), MultibyteCodec::Utf8));
                });
                freelocale(handle);
            }
        }
    }

    #[test]
    fn locale_objects_duplicate_and_compose_without_aliasing_base() {
        let base = unsafe {
            newlocale(
                libc::LC_CTYPE_MASK,
                c"C.UTF-8".as_ptr(),
                std::ptr::null_mut(),
            )
        };
        assert!(!base.is_null());
        let duplicate = unsafe { duplocale(base) };
        assert!(!duplicate.is_null());
        assert_ne!(duplicate, base);
        unsafe { freelocale(base) };
        let updated = unsafe { newlocale(libc::LC_TIME_MASK, c"C.UTF-8".as_ptr(), duplicate) };
        assert!(!updated.is_null());
        let codeset = unsafe { CStr::from_ptr(nl_langinfo_l(libc::CODESET, updated)) };
        assert_eq!(codeset.to_bytes(), b"UTF-8");
        let time_name =
            unsafe { CStr::from_ptr(nl_langinfo_l((libc::LC_TIME << 16) | 0xffff, updated)) };
        assert_eq!(time_name.to_bytes(), b"C.UTF-8");
        unsafe { freelocale(updated) };
    }

    #[test]
    fn locale_objects_failed_update_preserves_base() {
        let base = unsafe {
            newlocale(
                libc::LC_CTYPE_MASK,
                c"C.UTF-8".as_ptr(),
                std::ptr::null_mut(),
            )
        };
        assert!(!base.is_null());
        let failed = unsafe {
            newlocale(
                libc::LC_TIME_MASK,
                c"frankenlibc.definitely_missing.UTF-8".as_ptr(),
                base,
            )
        };
        assert!(failed.is_null());
        assert_eq!(
            unsafe { *crate::errno_abi::__errno_location() },
            libc::ENOENT
        );
        assert!(categories_for_handle(base).is_some());
        let codeset = unsafe { CStr::from_ptr(nl_langinfo_l(libc::CODESET, base)) };
        assert_eq!(codeset.to_bytes(), b"UTF-8");
        unsafe { freelocale(base) };
    }

    #[test]
    fn locale_objects_zero_mask_does_not_resolve_the_name() {
        let handle = unsafe {
            newlocale(
                0,
                c"frankenlibc.definitely_missing.UTF-8".as_ptr(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(handle, c_locale_handle());
        let base = unsafe {
            newlocale(
                libc::LC_CTYPE_MASK,
                c"C.UTF-8".as_ptr(),
                std::ptr::null_mut(),
            )
        };
        assert!(!base.is_null());
        let unchanged = unsafe { newlocale(0, c"missing".as_ptr(), base) };
        assert_eq!(unchanged, base);
        unsafe { freelocale(base) };
    }

    #[test]
    fn locale_objects_thread_selection_and_invalid_handle() {
        let previous = unsafe { uselocale(std::ptr::null_mut()) };
        let utf8 = locale_handle_for(BuiltinLocale::Utf8);
        assert_eq!(unsafe { uselocale(utf8) }, previous);
        assert_eq!(active_charset(), Charset::Utf8);
        assert_eq!(mb_cur_max(), 6);
        assert_eq!(unsafe { uselocale(std::ptr::null_mut()) }, utf8);
        assert!(unsafe { uselocale(1usize as LocaleT) }.is_null());
        assert_eq!(unsafe { uselocale(std::ptr::null_mut()) }, utf8);
        assert_eq!(unsafe { uselocale(c_locale_handle()) }, utf8);
        assert_eq!(active_charset(), Charset::Ascii);
        assert!(matches!(wide_ctype(), WideCtype::Ascii));
        unsafe { uselocale(previous) };
    }

    #[test]
    fn locale_objects_global_duplicate_ignores_thread_selection() {
        let expected = category_charset(locale_core::LC_CTYPE);
        let previous = unsafe { uselocale(locale_handle_for(BuiltinLocale::Utf8)) };
        let duplicate = unsafe { duplocale(GLOBAL_LOCALE_HANDLE) };
        assert!(!duplicate.is_null());
        let categories = categories_for_handle(duplicate).unwrap();
        assert_eq!(
            resolved_charset(categories[locale_core::LC_CTYPE as usize]),
            expected
        );
        assert_eq!(active_charset(), Charset::Utf8);
        unsafe {
            uselocale(previous);
            freelocale(duplicate);
        }
    }

    #[test]
    fn locale_objects_threads_start_global_and_do_not_share_selection() {
        let previous = unsafe { uselocale(locale_handle_for(BuiltinLocale::Utf8)) };
        let worker = std::thread::spawn(|| {
            assert_eq!(
                unsafe { uselocale(std::ptr::null_mut()) },
                GLOBAL_LOCALE_HANDLE
            );
            assert_eq!(
                unsafe { uselocale(c_locale_handle()) },
                GLOBAL_LOCALE_HANDLE
            );
            assert_eq!(active_charset(), Charset::Ascii);
            unsafe { uselocale(GLOBAL_LOCALE_HANDLE) };
        });
        worker.join().unwrap();
        assert_eq!(active_charset(), Charset::Utf8);
        unsafe { uselocale(previous) };
    }

    #[test]
    fn locale_objects_scoped_selection_restores_after_nested_unwind() {
        let utf8 = locale_handle_for(BuiltinLocale::Utf8);
        let previous = unsafe { uselocale(utf8) };
        let result = std::panic::catch_unwind(|| {
            with_locale(c_locale_handle(), || {
                assert_eq!(active_charset(), Charset::Ascii);
                assert_eq!(
                    unsafe { uselocale(std::ptr::null_mut()) },
                    c_locale_handle()
                );
                with_locale(utf8, || {
                    assert_eq!(active_charset(), Charset::Utf8);
                    assert_eq!(unsafe { uselocale(std::ptr::null_mut()) }, utf8);
                    panic!("unwind through nested locale scopes");
                });
            });
        });
        assert!(result.is_err());
        assert_eq!(unsafe { uselocale(std::ptr::null_mut()) }, utf8);
        assert_eq!(active_charset(), Charset::Utf8);
        assert!(frankenlibc_core::stdio::printf::numeric_radix_is_dot());
        unsafe { uselocale(previous) };
    }

    #[test]
    fn locale_objects_tls_handle_cache_and_invalidation() {
        let loc_a = unsafe {
            newlocale(
                libc::LC_CTYPE_MASK,
                c"C.UTF-8".as_ptr(),
                std::ptr::null_mut(),
            )
        };
        let loc_b = unsafe {
            newlocale(
                libc::LC_NUMERIC_MASK,
                c"C.UTF-8".as_ptr(),
                std::ptr::null_mut(),
            )
        };
        assert!(!loc_a.is_null());
        assert!(!loc_b.is_null());
        assert!(builtin_for_handle(loc_a).is_none());
        assert!(builtin_for_handle(loc_b).is_none());

        // Populate both slots of the 2-entry TLS MRU cache and acquire the
        // non-reentrant registry mutex without an intervening parallel-test
        // `freelocale` bumping `LOCALE_OBJECTS_EPOCH`. Once `_held` is acquired,
        // no concurrent thread can bump `LOCALE_OBJECTS_EPOCH`, so any TLS cache
        // miss on `loc_a` or `loc_b` would deadlock immediately.
        {
            let _held = loop {
                let epoch_start = LOCALE_OBJECTS_EPOCH.load(Ordering::Acquire);
                let cats_a = categories_for_handle(loc_a).expect("loc_a should resolve");
                let cats_b = categories_for_handle(loc_b).expect("loc_b should resolve");
                assert_eq!(
                    resolved_charset(cats_a[locale_core::LC_CTYPE as usize]),
                    Charset::Utf8
                );
                assert_eq!(
                    resolved_charset(cats_b[locale_core::LC_NUMERIC as usize]),
                    Charset::Utf8
                );
                let guard = locale_objects().lock().unwrap_or_else(|e| e.into_inner());
                if LOCALE_OBJECTS_EPOCH.load(Ordering::Acquire) == epoch_start {
                    break guard;
                }
                drop(guard);
            };
            let hit_b1 = categories_for_handle(loc_b).expect("loc_b should hit TLS cache");
            assert_eq!(
                resolved_charset(hit_b1[locale_core::LC_NUMERIC as usize]),
                Charset::Utf8
            );
            assert_eq!(
                resolved_charset(hit_b1[locale_core::LC_CTYPE as usize]),
                Charset::Ascii
            );
            let hit_a = categories_for_handle(loc_a).expect("loc_a should hit TLS cache");
            assert_eq!(
                resolved_charset(hit_a[locale_core::LC_CTYPE as usize]),
                Charset::Utf8
            );
            assert_eq!(
                resolved_charset(hit_a[locale_core::LC_NUMERIC as usize]),
                Charset::Ascii
            );
            let hit_b2 = categories_for_handle(loc_b).expect("loc_b should hit TLS cache again");
            assert_eq!(
                resolved_charset(hit_b2[locale_core::LC_NUMERIC as usize]),
                Charset::Utf8
            );
        }

        // Retiring `loc_a` must bump `LOCALE_OBJECTS_EPOCH` and invalidate stale
        // TLS cache entries while still allowing `loc_b` to re-populate on lookup.
        let epoch_before = LOCALE_OBJECTS_EPOCH.load(Ordering::Acquire);
        unsafe { freelocale(loc_a) };
        let epoch_after = LOCALE_OBJECTS_EPOCH.load(Ordering::Acquire);
        assert!(epoch_after > epoch_before);
        assert!(categories_for_handle(loc_a).is_none());
        let repopulated_b =
            categories_for_handle(loc_b).expect("loc_b should re-resolve after epoch bump");
        assert_eq!(
            resolved_charset(repopulated_b[locale_core::LC_NUMERIC as usize]),
            Charset::Utf8
        );

        unsafe { freelocale(loc_b) };
        assert!(categories_for_handle(loc_b).is_none());
    }
}
