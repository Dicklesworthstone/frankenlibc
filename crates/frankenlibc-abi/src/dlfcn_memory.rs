//! Allocation, virtual memory, string and scalar entry points for the native loader.
//!
//! Bind to FrankenLibC's existing ABI bodies, never to host allocator addresses
//! discovered by symbol name. In particular, calloc/realloc/strdup results must
//! remain compatible with the free already supplied to native plugins.
//! This is a bounded addition to the runtime surface, not a new libc engine.

use crate::{
    ctype_abi as ctype, glibc_internal_abi as internal, io_abi as io_raw, isoc_abi as c23,
    locale_abi as locale, malloc_abi as allocation, mmap_abi as mapping, stdbit_abi as stdbit,
    stdlib_abi as stdlib, string_abi as strings, unistd_abi as unistd, wchar_abi as wide,
};

#[path = "dlfcn_io.rs"]
mod io;

#[path = "dlfcn_encoding.rs"]
mod encoding;

#[path = "dlfcn_identity.rs"]
mod identity;

#[path = "dlfcn_netdb.rs"]
mod netdb;

#[path = "dlfcn_calendar.rs"]
mod calendar;

#[path = "dlfcn_math.rs"]
mod math;

#[path = "dlfcn_stdio.rs"]
mod stdio;

#[path = "dlfcn_pthread.rs"]
mod pthread;

#[path = "dlfcn_fortify.rs"]
mod fortify;
#[path = "dlfcn_semaphore.rs"]
mod semaphore;
#[path = "dlfcn_thread_control.rs"]
mod thread_control;

// x86-64's original regex ABI predates length-bounded matching. Match the
// whole NUL-terminated string and retain the two historical anchor controls.
#[cfg(target_arch = "x86_64")]
unsafe extern "C" fn regexec_compat(
    compiled: *const core::ffi::c_void,
    text: *const core::ffi::c_char,
    nmatch: usize,
    matches: *mut core::ffi::c_void,
    flags: core::ffi::c_int,
) -> core::ffi::c_int {
    use frankenlibc_core::string::regex::{REG_NOTBOL, REG_NOTEOL};

    // SAFETY: the caller supplies the ordinary regexec objects and a terminated string.
    unsafe {
        strings::regexec(
            compiled,
            text,
            nmatch,
            matches,
            flags & (REG_NOTBOL | REG_NOTEOL),
        )
    }
}

/// Only the real baseline symbol version for this target is advertised. A
/// private/future version is not interchangeable with an unversioned lookup.
/// Callers perform native DSO scope/preemption checks before this fallback.
pub(super) fn address(name: &str, version: Option<&str>) -> Option<u64> {
    if let Some(address) = encoding::address(name, version) {
        return Some(address);
    }
    if let Some(address) = identity::address(name, version) {
        return Some(address);
    }
    if let Some(address) = netdb::address(name, version) {
        return Some(address);
    }
    if let Some(address) = calendar::address(name, version) {
        return Some(address);
    }
    if let Some(address) = math::address(name, version) {
        return Some(address);
    }
    if let Some(address) = semaphore::address(name, version) {
        return Some(address);
    }
    if let Some(address) = thread_control::address(name, version) {
        return Some(address);
    }
    if let Some(address) = fortify::address(name, version) {
        return Some(address);
    }
    if let Some(address) = io::address(name, version) {
        return Some(address);
    }
    if let Some(address) = stdio::address(name, version) {
        return Some(address);
    }
    if let Some(address) = pthread::address(name, version) {
        return Some(address);
    }
    let baseline = if cfg!(target_arch = "aarch64") {
        "GLIBC_2.17"
    } else {
        "GLIBC_2.2.5"
    };
    let f128_base = if cfg!(target_arch = "aarch64") {
        "GLIBC_2.27"
    } else {
        "GLIBC_2.26"
    };
    // These APIs postdate the x86-64 baseline. A known name with an unsupported
    // version must stay rejected by runtime_export, rather than escaping into
    // host lookup and a different errno, environment or callback domain.
    let versioned = match name {
        // x86-64 kept the pre-2.14 memcpy ABI as an overlap-safe memmove
        // alias. Default/new imports use memcpy; other architectures retain
        // their own baseline. Recognizing the name here also prevents an
        // unsupported version from escaping into the generic builtin table
        // or the host's dynamic-lookup namespace.
        #[cfg(target_arch = "x86_64")]
        "memcpy" if version == Some(baseline) => Some((strings::memmove as *const (), baseline)),
        "memcpy" => Some((
            strings::memcpy as *const (),
            if cfg!(target_arch = "x86_64") {
                "GLIBC_2.14"
            } else {
                baseline
            },
        )),
        #[cfg(target_arch = "x86_64")]
        "regexec" if version == Some(baseline) => Some((regexec_compat as *const (), baseline)),
        "regexec" => Some((
            strings::regexec as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.3.4"
            },
        )),
        "aligned_alloc" => Some((
            allocation::aligned_alloc as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.16"
            },
        )),
        "malloc_info" => Some((
            allocation::malloc_info as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.10"
            },
        )),
        "reallocarray" => Some((stdlib::reallocarray as *const (), "GLIBC_2.26")),
        "mallinfo2" => Some((allocation::mallinfo2 as *const (), "GLIBC_2.33")),
        "mlock2" => Some((mapping::mlock2 as *const (), "GLIBC_2.27")),
        "secure_getenv" => Some((stdlib::secure_getenv as *const (), "GLIBC_2.17")),
        "explicit_bzero" => Some((strings::explicit_bzero as *const (), "GLIBC_2.25")),
        "strerrordesc_np" => Some((strings::strerrordesc_np as *const (), "GLIBC_2.32")),
        "strerrorname_np" => Some((strings::strerrorname_np as *const (), "GLIBC_2.32")),
        "__memcmpeq" => Some((strings::__memcmpeq as *const (), "GLIBC_2.35")),
        "strlcpy" => Some((strings::strlcpy as *const (), "GLIBC_2.38")),
        "strlcat" => Some((strings::strlcat as *const (), "GLIBC_2.38")),
        "wcslcpy" => Some((wide::wcslcpy as *const (), "GLIBC_2.38")),
        "wcslcat" => Some((wide::wcslcat as *const (), "GLIBC_2.38")),
        // C23 / glibc 2.43 allocator, alignment, and unsigned-magnitude entrypoints.
        "free_sized" => Some((allocation::free_sized as *const (), "GLIBC_2.43")),
        "free_aligned_sized" => Some((allocation::free_aligned_sized as *const (), "GLIBC_2.43")),
        "memalignment" => Some((internal::memalignment as *const (), "GLIBC_2.43")),
        "umaxabs" => Some((internal::umaxabs as *const (), "GLIBC_2.43")),
        // TS 18661-3 binary128 (_Float128) string/wide conversions (GLIBC_2.26 on x86_64, GLIBC_2.27 on aarch64).
        "strtof128" => Some((internal::strtof128 as *const (), f128_base)),
        "strtof128_l" => Some((internal::strtof128_l as *const (), f128_base)),
        "strfromf128" => Some((internal::strfromf128 as *const (), f128_base)),
        "wcstof128" => Some((internal::wcstof128 as *const (), f128_base)),
        "wcstof128_l" => Some((internal::wcstof128_l as *const (), f128_base)),
        // TS 18661-3 binary32/binary64/binary32x/binary64x string/wide conversions (GLIBC_2.27).
        "strtof32" => Some((internal::strtof32 as *const (), "GLIBC_2.27")),
        "strtof32_l" => Some((internal::strtof32_l as *const (), "GLIBC_2.27")),
        "strtof64" => Some((internal::strtof64 as *const (), "GLIBC_2.27")),
        "strtof64_l" => Some((internal::strtof64_l as *const (), "GLIBC_2.27")),
        "strtof32x" => Some((internal::strtof32x as *const (), "GLIBC_2.27")),
        "strtof32x_l" => Some((internal::strtof32x_l as *const (), "GLIBC_2.27")),
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        "strtof64x" => Some((internal::strtof64x as *const (), "GLIBC_2.27")),
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        "strtof64x_l" => Some((internal::strtof64x_l as *const (), "GLIBC_2.27")),
        "strfromf32" => Some((internal::strfromf32 as *const (), "GLIBC_2.27")),
        "strfromf64" => Some((internal::strfromf64 as *const (), "GLIBC_2.27")),
        "strfromf32x" => Some((internal::strfromf32x as *const (), "GLIBC_2.27")),
        #[cfg(all(target_arch = "x86_64", not(debug_assertions), not(test)))]
        "strfromf64x" => Some((
            crate::legacy_math_abi::x87_math_entry::strfromf64x as *const (),
            "GLIBC_2.27",
        )),
        #[cfg(target_arch = "aarch64")]
        "strfromf64x" => Some((internal::strfromf128 as *const (), "GLIBC_2.27")),
        #[cfg(all(target_arch = "x86_64", not(debug_assertions), not(test)))]
        "strfroml" => Some((
            crate::legacy_math_abi::x87_math_entry::strfroml as *const (),
            "GLIBC_2.25",
        )),
        #[cfg(target_arch = "aarch64")]
        "strfroml" => Some((internal::strfromf128 as *const (), "GLIBC_2.25")),
        "wcstof32" => Some((internal::wcstof32 as *const (), "GLIBC_2.27")),
        "wcstof32_l" => Some((internal::wcstof32_l as *const (), "GLIBC_2.27")),
        "wcstof64" => Some((internal::wcstof64 as *const (), "GLIBC_2.27")),
        "wcstof64_l" => Some((internal::wcstof64_l as *const (), "GLIBC_2.27")),
        "wcstof32x" => Some((internal::wcstof32x as *const (), "GLIBC_2.27")),
        "wcstof32x_l" => Some((internal::wcstof32x_l as *const (), "GLIBC_2.27")),
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        "wcstof64x" => Some((internal::wcstof64x as *const (), "GLIBC_2.27")),
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        "wcstof64x_l" => Some((internal::wcstof64x_l as *const (), "GLIBC_2.27")),
        // Private runtime helpers imported by glibc-ecosystem DSOs (GLIBC_PRIVATE).
        "__close_nocancel" => Some((internal::__close_nocancel as *const (), "GLIBC_PRIVATE")),
        "__close_nocancel_nostatus" => Some((
            internal::__close_nocancel_nostatus as *const (),
            "GLIBC_PRIVATE",
        )),
        "__open_nocancel" => Some((internal::__open_nocancel as *const (), "GLIBC_PRIVATE")),
        "__open64_nocancel" => Some((internal::__open64_nocancel as *const (), "GLIBC_PRIVATE")),
        "__read_nocancel" => Some((internal::__read_nocancel as *const (), "GLIBC_PRIVATE")),
        "__write_nocancel" => Some((internal::__write_nocancel as *const (), "GLIBC_PRIVATE")),
        "__pread64_nocancel" => Some((internal::__pread64_nocancel as *const (), "GLIBC_PRIVATE")),
        "__mmap" => Some((internal::__mmap as *const (), "GLIBC_PRIVATE")),
        "__munmap" => Some((internal::__munmap as *const (), "GLIBC_PRIVATE")),
        "__mprotect" => Some((internal::__mprotect as *const (), "GLIBC_PRIVATE")),
        "__madvise" => Some((internal::__madvise as *const (), "GLIBC_PRIVATE")),
        "__libc_fatal" => Some((internal::__libc_fatal as *const (), "GLIBC_PRIVATE")),
        "__lll_lock_wait_private" => Some((
            internal::__lll_lock_wait_private as *const (),
            "GLIBC_PRIVATE",
        )),
        "__lll_lock_wake_private" => Some((
            internal::__lll_lock_wake_private as *const (),
            "GLIBC_PRIVATE",
        )),
        "__nptl_create_event" => {
            Some((internal::__nptl_create_event as *const (), "GLIBC_PRIVATE"))
        }
        "__nptl_death_event" => Some((internal::__nptl_death_event as *const (), "GLIBC_PRIVATE")),
        "isctype" => Some((
            internal::isctype as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.3"
            },
        )),
        "getsourcefilter" => Some((
            internal::getsourcefilter as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.3.4"
            },
        )),
        "setsourcefilter" => Some((
            internal::setsourcefilter as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.3.4"
            },
        )),
        "getipv4sourcefilter" => Some((
            internal::getipv4sourcefilter as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.3.4"
            },
        )),
        "setipv4sourcefilter" => Some((
            internal::setipv4sourcefilter as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.3.4"
            },
        )),
        #[cfg(target_arch = "x86_64")]
        "__x86_get_cpuid_feature_leaf" => Some((
            internal::__x86_get_cpuid_feature_leaf as *const (),
            "GLIBC_2.33",
        )),
        // `glob`/`glob64` carry both GLIBC_2.27 (default) and baseline compat symbols.
        "glob" if version == Some(baseline) => Some((strings::glob as *const (), baseline)),
        "glob" => Some((strings::glob as *const (), "GLIBC_2.27")),
        "glob64" if version == Some(baseline) => Some((unistd::glob64 as *const (), baseline)),
        "glob64" => Some((unistd::glob64 as *const (), "GLIBC_2.27")),
        // `realpath@GLIBC_2.2.5` (x86_64 `__old_realpath`) rejects NULL
        // `resolved_path` with `EINVAL`; `GLIBC_2.3` (default) allocates on NULL.
        #[cfg(not(target_arch = "aarch64"))]
        "realpath" if version == Some(baseline) => {
            Some((old_realpath_2_2_5 as *const (), baseline))
        }
        "realpath" => Some((
            stdlib::realpath as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.3"
            },
        )),
        "__xpg_strerror_r" => Some((
            stdlib::__xpg_strerror_r as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.3.4"
            },
        )),
        "strerror_l" => Some((
            unistd::strerror_l as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.6"
            },
        )),
        "mkostemp" => Some((
            stdlib::mkostemp as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.7"
            },
        )),
        "mkostemp64" => Some((
            internal::mkostemp64 as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.7"
            },
        )),
        "__cxa_at_quick_exit" => Some((
            stdlib::__cxa_at_quick_exit as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.10"
            },
        )),
        "mkstemps" => Some((
            stdlib::mkstemps as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.11"
            },
        )),
        "mkstemps64" => Some((
            internal::mkstemps64 as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.11"
            },
        )),
        "mkostemps" => Some((
            stdlib::mkostemps as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.11"
            },
        )),
        "mkostemps64" => Some((
            internal::mkostemps64 as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.11"
            },
        )),
        "getauxval" => Some((
            stdlib::getauxval as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.16"
            },
        )),
        "qsort_r" => Some((
            stdlib::qsort_r as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.8"
            },
        )),
        _ => None,
    };
    if let Some((function, expected_version)) = versioned {
        return version
            .is_none_or(|version| version == expected_version)
            .then_some(function as usize as u64);
    }
    let locale_version = if cfg!(target_arch = "aarch64") {
        baseline
    } else {
        "GLIBC_2.3"
    };
    // Locale objects and their consumers must use the same native registry.
    // A host newlocale handle is not interchangeable with a native snapshot.
    // The private aliases predate the public POSIX names on x86-64, except
    // __uselocale, whose version is the same as its public counterpart.
    let locale_function = match name {
        "newlocale" => Some((locale::newlocale as *const (), locale_version)),
        "duplocale" => Some((locale::duplocale as *const (), locale_version)),
        "freelocale" => Some((locale::freelocale as *const (), locale_version)),
        "uselocale" => Some((locale::uselocale as *const (), locale_version)),
        "nl_langinfo_l" => Some((locale::nl_langinfo_l as *const (), locale_version)),
        "strtod_l" => Some((stdlib::strtod_l as *const (), locale_version)),
        "strtof_l" => Some((stdlib::strtof_l as *const (), locale_version)),
        "wcstod_l" => Some((wide::wcstod_l as *const (), locale_version)),
        "wcstof_l" => Some((wide::wcstof_l as *const (), locale_version)),
        #[cfg(target_arch = "x86_64")]
        "strtold_l" => Some((stdlib::strtold_l as *const (), locale_version)),
        #[cfg(target_arch = "x86_64")]
        "wcstold_l" => Some((wide::wcstold_l as *const (), locale_version)),
        "__newlocale" => Some((internal::__newlocale as *const (), baseline)),
        "__duplocale" => Some((internal::__duplocale as *const (), baseline)),
        "__freelocale" => Some((internal::__freelocale as *const (), baseline)),
        "__uselocale" => Some((internal::__uselocale as *const (), locale_version)),
        "__nl_langinfo_l" => Some((internal::__nl_langinfo_l as *const (), baseline)),
        "__strtod_l" => Some((strings::__strtod_l as *const (), baseline)),
        "__strtof_l" => Some((strings::__strtof_l as *const (), baseline)),
        "__wcstod_l" => Some((wide::__wcstod_l as *const (), baseline)),
        "__wcstof_l" => Some((wide::__wcstof_l as *const (), baseline)),
        #[cfg(target_arch = "x86_64")]
        "__strtold_l" => Some((strings::__strtold_l as *const (), baseline)),
        #[cfg(target_arch = "x86_64")]
        "__wcstold_l" => Some((wide::__wcstold_l as *const (), baseline)),
        // Byte/wide ctype, string, and wide-string `*_l` consumers share the
        // same native `locale_t` registry as `newlocale`/`uselocale`.
        "isalnum_l" => Some((ctype::isalnum_l as *const (), locale_version)),
        "isalpha_l" => Some((ctype::isalpha_l as *const (), locale_version)),
        "isblank_l" => Some((ctype::isblank_l as *const (), locale_version)),
        "iscntrl_l" => Some((ctype::iscntrl_l as *const (), locale_version)),
        "isdigit_l" => Some((ctype::isdigit_l as *const (), locale_version)),
        "isgraph_l" => Some((ctype::isgraph_l as *const (), locale_version)),
        "islower_l" => Some((ctype::islower_l as *const (), locale_version)),
        "isprint_l" => Some((ctype::isprint_l as *const (), locale_version)),
        "ispunct_l" => Some((ctype::ispunct_l as *const (), locale_version)),
        "isspace_l" => Some((ctype::isspace_l as *const (), locale_version)),
        "isupper_l" => Some((ctype::isupper_l as *const (), locale_version)),
        "isxdigit_l" => Some((ctype::isxdigit_l as *const (), locale_version)),
        "tolower_l" => Some((ctype::tolower_l as *const (), locale_version)),
        "toupper_l" => Some((ctype::toupper_l as *const (), locale_version)),
        "__isalnum_l" => Some((ctype::__isalnum_l as *const (), baseline)),
        "__isalpha_l" => Some((ctype::__isalpha_l as *const (), baseline)),
        "__isblank_l" => Some((ctype::__isblank_l as *const (), baseline)),
        "__iscntrl_l" => Some((ctype::__iscntrl_l as *const (), baseline)),
        "__isdigit_l" => Some((ctype::__isdigit_l as *const (), baseline)),
        "__isgraph_l" => Some((ctype::__isgraph_l as *const (), baseline)),
        "__islower_l" => Some((ctype::__islower_l as *const (), baseline)),
        "__isprint_l" => Some((ctype::__isprint_l as *const (), baseline)),
        "__ispunct_l" => Some((ctype::__ispunct_l as *const (), baseline)),
        "__isspace_l" => Some((ctype::__isspace_l as *const (), baseline)),
        "__isupper_l" => Some((ctype::__isupper_l as *const (), baseline)),
        "__isxdigit_l" => Some((ctype::__isxdigit_l as *const (), baseline)),
        "__isascii_l" => Some((ctype::__isascii_l as *const (), baseline)),
        "__toascii_l" => Some((ctype::__toascii_l as *const (), baseline)),
        "__tolower_l" => Some((ctype::__tolower_l as *const (), baseline)),
        "__toupper_l" => Some((ctype::__toupper_l as *const (), baseline)),
        "iswalnum_l" => Some((wide::iswalnum_l as *const (), locale_version)),
        "iswalpha_l" => Some((wide::iswalpha_l as *const (), locale_version)),
        "iswblank_l" => Some((wide::iswblank_l as *const (), locale_version)),
        "iswcntrl_l" => Some((wide::iswcntrl_l as *const (), locale_version)),
        "iswdigit_l" => Some((wide::iswdigit_l as *const (), locale_version)),
        "iswgraph_l" => Some((wide::iswgraph_l as *const (), locale_version)),
        "iswlower_l" => Some((wide::iswlower_l as *const (), locale_version)),
        "iswprint_l" => Some((wide::iswprint_l as *const (), locale_version)),
        "iswpunct_l" => Some((wide::iswpunct_l as *const (), locale_version)),
        "iswspace_l" => Some((wide::iswspace_l as *const (), locale_version)),
        "iswupper_l" => Some((wide::iswupper_l as *const (), locale_version)),
        "iswxdigit_l" => Some((wide::iswxdigit_l as *const (), locale_version)),
        "towlower_l" => Some((wide::towlower_l as *const (), locale_version)),
        "towupper_l" => Some((wide::towupper_l as *const (), locale_version)),
        "wctype_l" => Some((wide::wctype_l as *const (), locale_version)),
        "iswctype_l" => Some((wide::iswctype_l as *const (), locale_version)),
        "wctrans_l" => Some((wide::wctrans_l as *const (), locale_version)),
        "towctrans_l" => Some((wide::towctrans_l as *const (), locale_version)),
        "__iswalnum_l" => Some((wide::__iswalnum_l as *const (), baseline)),
        "__iswalpha_l" => Some((wide::__iswalpha_l as *const (), baseline)),
        "__iswblank_l" => Some((wide::__iswblank_l as *const (), baseline)),
        "__iswcntrl_l" => Some((wide::__iswcntrl_l as *const (), baseline)),
        "__iswdigit_l" => Some((wide::__iswdigit_l as *const (), baseline)),
        "__iswgraph_l" => Some((wide::__iswgraph_l as *const (), baseline)),
        "__iswlower_l" => Some((wide::__iswlower_l as *const (), baseline)),
        "__iswprint_l" => Some((wide::__iswprint_l as *const (), baseline)),
        "__iswpunct_l" => Some((wide::__iswpunct_l as *const (), baseline)),
        "__iswspace_l" => Some((wide::__iswspace_l as *const (), baseline)),
        "__iswupper_l" => Some((wide::__iswupper_l as *const (), baseline)),
        "__iswxdigit_l" => Some((wide::__iswxdigit_l as *const (), baseline)),
        "__towlower_l" => Some((wide::__towlower_l as *const (), baseline)),
        "__towupper_l" => Some((wide::__towupper_l as *const (), baseline)),
        "__wctype_l" => Some((internal::__wctype_l as *const (), baseline)),
        "__iswctype_l" => Some((wide::__iswctype_l as *const (), baseline)),
        "__wctrans_l" => Some((internal::__wctrans_l as *const (), baseline)),
        "__towctrans_l" => Some((wide::__towctrans_l as *const (), baseline)),
        "strcasecmp_l" => Some((strings::strcasecmp_l as *const (), locale_version)),
        "strncasecmp_l" => Some((strings::strncasecmp_l as *const (), locale_version)),
        "strcoll_l" => Some((unistd::strcoll_l as *const (), locale_version)),
        "strxfrm_l" => Some((unistd::strxfrm_l as *const (), locale_version)),
        "__strcasecmp_l" => Some((strings::__strcasecmp_l as *const (), baseline)),
        "__strncasecmp_l" => Some((strings::__strncasecmp_l as *const (), baseline)),
        "__strcoll_l" => Some((strings::__strcoll_l as *const (), baseline)),
        "__strxfrm_l" => Some((strings::__strxfrm_l as *const (), baseline)),
        "wcscasecmp_l" => Some((internal::wcscasecmp_l as *const (), locale_version)),
        "wcsncasecmp_l" => Some((internal::wcsncasecmp_l as *const (), locale_version)),
        "wcscoll_l" => Some((wide::wcscoll_l as *const (), locale_version)),
        "wcsxfrm_l" => Some((wide::wcsxfrm_l as *const (), locale_version)),
        "wcsftime_l" => Some((wide::wcsftime_l as *const (), locale_version)),
        "__wcscasecmp_l" => Some((wide::__wcscasecmp_l as *const (), baseline)),
        "__wcsncasecmp_l" => Some((wide::__wcsncasecmp_l as *const (), baseline)),
        "__wcscoll_l" => Some((wide::__wcscoll_l as *const (), baseline)),
        "__wcsxfrm_l" => Some((wide::__wcsxfrm_l as *const (), baseline)),
        _ => None,
    };
    if let Some((function, expected_version)) = locale_function {
        return version
            .is_none_or(|version| version == expected_version)
            .then_some(function as usize as u64);
    }
    // Narrow long-long locale aliases arrived later on x86-64; their wide
    // counterparts use GLIBC_2.3. All legacy names share the ARM baseline.
    let narrow_ll_locale_version = if cfg!(target_arch = "aarch64") {
        baseline
    } else {
        "GLIBC_2.3.3"
    };
    let integer = match name {
        "strtol_l" => Some((stdlib::strtol_l as *const (), locale_version)),
        "strtoul_l" => Some((stdlib::strtoul_l as *const (), locale_version)),
        "strtoll_l" => Some((stdlib::strtoll_l as *const (), narrow_ll_locale_version)),
        "strtoull_l" => Some((stdlib::strtoull_l as *const (), narrow_ll_locale_version)),
        "wcstol_l" => Some((wide::wcstol_l as *const (), locale_version)),
        "wcstoul_l" => Some((wide::wcstoul_l as *const (), locale_version)),
        "wcstoll_l" => Some((wide::wcstoll_l as *const (), locale_version)),
        "wcstoull_l" => Some((wide::wcstoull_l as *const (), locale_version)),
        "__isoc23_strtol" => Some((c23::__isoc23_strtol as *const (), "GLIBC_2.38")),
        "__isoc23_strtoul" => Some((c23::__isoc23_strtoul as *const (), "GLIBC_2.38")),
        "__isoc23_strtoll" => Some((c23::__isoc23_strtoll as *const (), "GLIBC_2.38")),
        "__isoc23_strtoull" => Some((c23::__isoc23_strtoull as *const (), "GLIBC_2.38")),
        "__isoc23_strtoimax" => Some((c23::__isoc23_strtoimax as *const (), "GLIBC_2.38")),
        "__isoc23_strtoumax" => Some((c23::__isoc23_strtoumax as *const (), "GLIBC_2.38")),
        "__isoc23_strtol_l" => Some((c23::__isoc23_strtol_l as *const (), "GLIBC_2.38")),
        "__isoc23_strtoul_l" => Some((c23::__isoc23_strtoul_l as *const (), "GLIBC_2.38")),
        "__isoc23_strtoll_l" => Some((c23::__isoc23_strtoll_l as *const (), "GLIBC_2.38")),
        "__isoc23_strtoull_l" => Some((c23::__isoc23_strtoull_l as *const (), "GLIBC_2.38")),
        "__isoc23_wcstol" => Some((c23::__isoc23_wcstol as *const (), "GLIBC_2.38")),
        "__isoc23_wcstoul" => Some((c23::__isoc23_wcstoul as *const (), "GLIBC_2.38")),
        "__isoc23_wcstoll" => Some((c23::__isoc23_wcstoll as *const (), "GLIBC_2.38")),
        "__isoc23_wcstoull" => Some((c23::__isoc23_wcstoull as *const (), "GLIBC_2.38")),
        "__isoc23_wcstoimax" => Some((c23::__isoc23_wcstoimax as *const (), "GLIBC_2.38")),
        "__isoc23_wcstoumax" => Some((c23::__isoc23_wcstoumax as *const (), "GLIBC_2.38")),
        "__isoc23_wcstol_l" => Some((c23::__isoc23_wcstol_l as *const (), "GLIBC_2.38")),
        "__isoc23_wcstoul_l" => Some((c23::__isoc23_wcstoul_l as *const (), "GLIBC_2.38")),
        "__isoc23_wcstoll_l" => Some((c23::__isoc23_wcstoll_l as *const (), "GLIBC_2.38")),
        "__isoc23_wcstoull_l" => Some((c23::__isoc23_wcstoull_l as *const (), "GLIBC_2.38")),
        // C23 / GNU post-baseline string, integer, printf-extension, and runtime helpers.
        "__isctype" => Some((internal::__isctype as *const (), locale_version)),
        "strfmon_l" => Some((unistd::strfmon_l as *const (), locale_version)),
        "register_printf_specifier" => Some((
            internal::register_printf_specifier as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.10"
            },
        )),
        "register_printf_modifier" => Some((
            internal::register_printf_modifier as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.10"
            },
        )),
        "register_printf_type" => Some((
            internal::register_printf_type as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.10"
            },
        )),
        "__getauxval" => Some((
            internal::__getauxval as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.16"
            },
        )),
        "strfromd" => Some((strings::strfromd as *const (), "GLIBC_2.25")),
        "strfromf" => Some((strings::strfromf as *const (), "GLIBC_2.25")),
        "uabs" => Some((internal::uabs as *const (), "GLIBC_2.42")),
        "ulabs" => Some((internal::ulabs as *const (), "GLIBC_2.42")),
        "ullabs" => Some((internal::ullabs as *const (), "GLIBC_2.42")),
        "memset_explicit" => Some((strings::memset_explicit as *const (), "GLIBC_2.43")),
        // C23 `<stdbit.h>` bit-manipulation family (GLIBC_2.39 on both architectures).
        "stdc_leading_zeros_uc" => Some((stdbit::stdc_leading_zeros_uc as *const (), "GLIBC_2.39")),
        "stdc_leading_zeros_us" => Some((stdbit::stdc_leading_zeros_us as *const (), "GLIBC_2.39")),
        "stdc_leading_zeros_ui" => Some((stdbit::stdc_leading_zeros_ui as *const (), "GLIBC_2.39")),
        "stdc_leading_zeros_ul" => Some((stdbit::stdc_leading_zeros_ul as *const (), "GLIBC_2.39")),
        "stdc_leading_zeros_ull" => {
            Some((stdbit::stdc_leading_zeros_ull as *const (), "GLIBC_2.39"))
        }
        "stdc_leading_ones_uc" => Some((stdbit::stdc_leading_ones_uc as *const (), "GLIBC_2.39")),
        "stdc_leading_ones_us" => Some((stdbit::stdc_leading_ones_us as *const (), "GLIBC_2.39")),
        "stdc_leading_ones_ui" => Some((stdbit::stdc_leading_ones_ui as *const (), "GLIBC_2.39")),
        "stdc_leading_ones_ul" => Some((stdbit::stdc_leading_ones_ul as *const (), "GLIBC_2.39")),
        "stdc_leading_ones_ull" => Some((stdbit::stdc_leading_ones_ull as *const (), "GLIBC_2.39")),
        "stdc_trailing_zeros_uc" => {
            Some((stdbit::stdc_trailing_zeros_uc as *const (), "GLIBC_2.39"))
        }
        "stdc_trailing_zeros_us" => {
            Some((stdbit::stdc_trailing_zeros_us as *const (), "GLIBC_2.39"))
        }
        "stdc_trailing_zeros_ui" => {
            Some((stdbit::stdc_trailing_zeros_ui as *const (), "GLIBC_2.39"))
        }
        "stdc_trailing_zeros_ul" => {
            Some((stdbit::stdc_trailing_zeros_ul as *const (), "GLIBC_2.39"))
        }
        "stdc_trailing_zeros_ull" => {
            Some((stdbit::stdc_trailing_zeros_ull as *const (), "GLIBC_2.39"))
        }
        "stdc_trailing_ones_uc" => Some((stdbit::stdc_trailing_ones_uc as *const (), "GLIBC_2.39")),
        "stdc_trailing_ones_us" => Some((stdbit::stdc_trailing_ones_us as *const (), "GLIBC_2.39")),
        "stdc_trailing_ones_ui" => Some((stdbit::stdc_trailing_ones_ui as *const (), "GLIBC_2.39")),
        "stdc_trailing_ones_ul" => Some((stdbit::stdc_trailing_ones_ul as *const (), "GLIBC_2.39")),
        "stdc_trailing_ones_ull" => {
            Some((stdbit::stdc_trailing_ones_ull as *const (), "GLIBC_2.39"))
        }
        "stdc_first_leading_zero_uc" => Some((
            stdbit::stdc_first_leading_zero_uc as *const (),
            "GLIBC_2.39",
        )),
        "stdc_first_leading_zero_us" => Some((
            stdbit::stdc_first_leading_zero_us as *const (),
            "GLIBC_2.39",
        )),
        "stdc_first_leading_zero_ui" => Some((
            stdbit::stdc_first_leading_zero_ui as *const (),
            "GLIBC_2.39",
        )),
        "stdc_first_leading_zero_ul" => Some((
            stdbit::stdc_first_leading_zero_ul as *const (),
            "GLIBC_2.39",
        )),
        "stdc_first_leading_zero_ull" => Some((
            stdbit::stdc_first_leading_zero_ull as *const (),
            "GLIBC_2.39",
        )),
        "stdc_first_leading_one_uc" => {
            Some((stdbit::stdc_first_leading_one_uc as *const (), "GLIBC_2.39"))
        }
        "stdc_first_leading_one_us" => {
            Some((stdbit::stdc_first_leading_one_us as *const (), "GLIBC_2.39"))
        }
        "stdc_first_leading_one_ui" => {
            Some((stdbit::stdc_first_leading_one_ui as *const (), "GLIBC_2.39"))
        }
        "stdc_first_leading_one_ul" => {
            Some((stdbit::stdc_first_leading_one_ul as *const (), "GLIBC_2.39"))
        }
        "stdc_first_leading_one_ull" => Some((
            stdbit::stdc_first_leading_one_ull as *const (),
            "GLIBC_2.39",
        )),
        "stdc_first_trailing_zero_uc" => Some((
            stdbit::stdc_first_trailing_zero_uc as *const (),
            "GLIBC_2.39",
        )),
        "stdc_first_trailing_zero_us" => Some((
            stdbit::stdc_first_trailing_zero_us as *const (),
            "GLIBC_2.39",
        )),
        "stdc_first_trailing_zero_ui" => Some((
            stdbit::stdc_first_trailing_zero_ui as *const (),
            "GLIBC_2.39",
        )),
        "stdc_first_trailing_zero_ul" => Some((
            stdbit::stdc_first_trailing_zero_ul as *const (),
            "GLIBC_2.39",
        )),
        "stdc_first_trailing_zero_ull" => Some((
            stdbit::stdc_first_trailing_zero_ull as *const (),
            "GLIBC_2.39",
        )),
        "stdc_first_trailing_one_uc" => Some((
            stdbit::stdc_first_trailing_one_uc as *const (),
            "GLIBC_2.39",
        )),
        "stdc_first_trailing_one_us" => Some((
            stdbit::stdc_first_trailing_one_us as *const (),
            "GLIBC_2.39",
        )),
        "stdc_first_trailing_one_ui" => Some((
            stdbit::stdc_first_trailing_one_ui as *const (),
            "GLIBC_2.39",
        )),
        "stdc_first_trailing_one_ul" => Some((
            stdbit::stdc_first_trailing_one_ul as *const (),
            "GLIBC_2.39",
        )),
        "stdc_first_trailing_one_ull" => Some((
            stdbit::stdc_first_trailing_one_ull as *const (),
            "GLIBC_2.39",
        )),
        "stdc_count_zeros_uc" => Some((stdbit::stdc_count_zeros_uc as *const (), "GLIBC_2.39")),
        "stdc_count_zeros_us" => Some((stdbit::stdc_count_zeros_us as *const (), "GLIBC_2.39")),
        "stdc_count_zeros_ui" => Some((stdbit::stdc_count_zeros_ui as *const (), "GLIBC_2.39")),
        "stdc_count_zeros_ul" => Some((stdbit::stdc_count_zeros_ul as *const (), "GLIBC_2.39")),
        "stdc_count_zeros_ull" => Some((stdbit::stdc_count_zeros_ull as *const (), "GLIBC_2.39")),
        "stdc_count_ones_uc" => Some((stdbit::stdc_count_ones_uc as *const (), "GLIBC_2.39")),
        "stdc_count_ones_us" => Some((stdbit::stdc_count_ones_us as *const (), "GLIBC_2.39")),
        "stdc_count_ones_ui" => Some((stdbit::stdc_count_ones_ui as *const (), "GLIBC_2.39")),
        "stdc_count_ones_ul" => Some((stdbit::stdc_count_ones_ul as *const (), "GLIBC_2.39")),
        "stdc_count_ones_ull" => Some((stdbit::stdc_count_ones_ull as *const (), "GLIBC_2.39")),
        "stdc_has_single_bit_uc" => {
            Some((stdbit::stdc_has_single_bit_uc as *const (), "GLIBC_2.39"))
        }
        "stdc_has_single_bit_us" => {
            Some((stdbit::stdc_has_single_bit_us as *const (), "GLIBC_2.39"))
        }
        "stdc_has_single_bit_ui" => {
            Some((stdbit::stdc_has_single_bit_ui as *const (), "GLIBC_2.39"))
        }
        "stdc_has_single_bit_ul" => {
            Some((stdbit::stdc_has_single_bit_ul as *const (), "GLIBC_2.39"))
        }
        "stdc_has_single_bit_ull" => {
            Some((stdbit::stdc_has_single_bit_ull as *const (), "GLIBC_2.39"))
        }
        "stdc_bit_width_uc" => Some((stdbit::stdc_bit_width_uc as *const (), "GLIBC_2.39")),
        "stdc_bit_width_us" => Some((stdbit::stdc_bit_width_us as *const (), "GLIBC_2.39")),
        "stdc_bit_width_ui" => Some((stdbit::stdc_bit_width_ui as *const (), "GLIBC_2.39")),
        "stdc_bit_width_ul" => Some((stdbit::stdc_bit_width_ul as *const (), "GLIBC_2.39")),
        "stdc_bit_width_ull" => Some((stdbit::stdc_bit_width_ull as *const (), "GLIBC_2.39")),
        "stdc_bit_floor_uc" => Some((stdbit::stdc_bit_floor_uc as *const (), "GLIBC_2.39")),
        "stdc_bit_floor_us" => Some((stdbit::stdc_bit_floor_us as *const (), "GLIBC_2.39")),
        "stdc_bit_floor_ui" => Some((stdbit::stdc_bit_floor_ui as *const (), "GLIBC_2.39")),
        "stdc_bit_floor_ul" => Some((stdbit::stdc_bit_floor_ul as *const (), "GLIBC_2.39")),
        "stdc_bit_floor_ull" => Some((stdbit::stdc_bit_floor_ull as *const (), "GLIBC_2.39")),
        "stdc_bit_ceil_uc" => Some((stdbit::stdc_bit_ceil_uc as *const (), "GLIBC_2.39")),
        "stdc_bit_ceil_us" => Some((stdbit::stdc_bit_ceil_us as *const (), "GLIBC_2.39")),
        "stdc_bit_ceil_ui" => Some((stdbit::stdc_bit_ceil_ui as *const (), "GLIBC_2.39")),
        "stdc_bit_ceil_ul" => Some((stdbit::stdc_bit_ceil_ul as *const (), "GLIBC_2.39")),
        "stdc_bit_ceil_ull" => Some((stdbit::stdc_bit_ceil_ull as *const (), "GLIBC_2.39")),
        _ => None,
    };
    if let Some((function, expected_version)) = integer {
        return version
            .is_none_or(|version| version == expected_version)
            .then_some(function as usize as u64);
    }
    // The table accessors were introduced after the x86-64 baseline. Keep
    // their real version separate from the ordinary byte-ctype functions.
    let ctype_table = match name {
        "__ctype_b_loc" => Some(ctype::__ctype_b_loc as *const ()),
        "__ctype_tolower_loc" => Some(ctype::__ctype_tolower_loc as *const ()),
        "__ctype_toupper_loc" => Some(ctype::__ctype_toupper_loc as *const ()),
        _ => None,
    };
    if let Some(function) = ctype_table {
        let table_version = if cfg!(target_arch = "aarch64") {
            baseline
        } else {
            "GLIBC_2.3"
        };
        return version
            .is_none_or(|version| version == table_version)
            .then_some(function as usize as u64);
    }
    // Compat-only legacy symbols (glibc exports `@GLIBC_2.2.5` / `@GLIBC_2.17`
    // or `@GLIBC_2.42` without a default `@@` entry, so unversioned `dlsym`
    // returns NULL).
    if name == "cfree" {
        return (version == Some(baseline))
            .then_some(allocation::cfree as *const () as usize as u64);
    }
    if name == "__default_morecore" {
        return (version == Some(baseline))
            .then_some(internal::__default_morecore as *const () as usize as u64);
    }
    if name == "uimaxabs" {
        return (version == Some("GLIBC_2.42"))
            .then_some(internal::uimaxabs as *const () as usize as u64);
    }
    if version.is_some_and(|version| version != baseline) {
        return None;
    }
    let function = match name {
        // These two were already direct-import builtins. Dynamic lookup must
        // use the same frontends as the newly admitted allocation functions.
        "malloc" => allocation::malloc as *const (),
        "free" => allocation::free as *const (),
        "calloc" => allocation::calloc as *const (),
        "realloc" => allocation::realloc as *const (),
        "posix_memalign" => allocation::posix_memalign as *const (),
        "memalign" => allocation::memalign as *const (),
        "valloc" => allocation::valloc as *const (),
        "pvalloc" => allocation::pvalloc as *const (),
        "mallopt" => allocation::mallopt as *const (),
        "malloc_usable_size" => allocation::malloc_usable_size as *const (),
        "malloc_trim" => allocation::malloc_trim as *const (),
        "mallinfo" => allocation::mallinfo as *const (),
        "malloc_stats" => allocation::malloc_stats as *const (),
        // Internal allocator aliases and heap-debugging hooks MUST share the
        // same owned allocator domain as `malloc`/`free`.
        "__libc_malloc" => internal::__libc_malloc as *const (),
        "__libc_calloc" => internal::__libc_calloc as *const (),
        "__libc_realloc" => internal::__libc_realloc as *const (),
        "__libc_free" => internal::__libc_free as *const (),
        "__libc_memalign" => internal::__libc_memalign as *const (),
        "__libc_valloc" => internal::__libc_valloc as *const (),
        "__libc_pvalloc" => internal::__libc_pvalloc as *const (),
        "__libc_mallinfo" => internal::__libc_mallinfo as *const (),
        "__libc_mallopt" => internal::__libc_mallopt as *const (),
        "__libc_freeres" => allocation::__libc_freeres as *const (),
        "mtrace" => unistd::mtrace as *const (),
        "muntrace" => unistd::muntrace as *const (),
        "mcheck" => unistd::mcheck as *const (),
        "mcheck_pedantic" => unistd::mcheck_pedantic as *const (),
        "mcheck_check_all" => unistd::mcheck_check_all as *const (),
        "mprobe" => unistd::mprobe as *const (),
        // Native plugins share the ABI's VM policy, syscall and errno paths.
        // Taking the real function address also retains msync's unwind ABI.
        "getpagesize" => unistd::getpagesize as *const (),
        "sysconf" => unistd::sysconf as *const (),
        "mmap" => mapping::mmap as *const (),
        "mmap64" => unistd::mmap64 as *const (),
        "munmap" => mapping::munmap as *const (),
        "mprotect" => mapping::mprotect as *const (),
        "msync" => mapping::msync as *const (),
        "madvise" => mapping::madvise as *const (),
        "posix_madvise" => unistd::posix_madvise as *const (),
        "mincore" => unistd::mincore as *const (),
        "mremap" => mapping::mremap as *const (),
        "mlock" => mapping::mlock as *const (),
        "munlock" => mapping::munlock as *const (),
        "mlockall" => mapping::mlockall as *const (),
        "munlockall" => mapping::munlockall as *const (),
        "atoi" => stdlib::atoi as *const (),
        "atol" => stdlib::atol as *const (),
        "atoll" => stdlib::atoll as *const (),
        "atof" => stdlib::atof as *const (),
        "strtod" => stdlib::strtod as *const (),
        "strtof" => stdlib::strtof as *const (),
        "wcstod" => wide::wcstod as *const (),
        "wcstof" => wide::wcstof as *const (),
        // Use the actual x87 return shims, not the f64 conversion functions.
        // The current non-x86-64 bodies do not implement binary128 long double.
        #[cfg(target_arch = "x86_64")]
        "strtold" => stdlib::strtold as *const (),
        #[cfg(target_arch = "x86_64")]
        "wcstold" => wide::wcstold as *const (),
        "setlocale" => locale::setlocale as *const (),
        "localeconv" => locale::localeconv as *const (),
        "nl_langinfo" => locale::nl_langinfo as *const (),
        // Share the process environment and putenv's caller-owned storage with
        // ordinary ABI callers; never resolve an independent host-only table.
        "getenv" => stdlib::getenv as *const (),
        "setenv" => stdlib::setenv as *const (),
        "unsetenv" => stdlib::unsetenv as *const (),
        "putenv" => stdlib::putenv as *const (),
        "clearenv" => stdlib::clearenv as *const (),
        // The direct addresses retain extern "C-unwind" for user comparators.
        "qsort" => stdlib::qsort as *const (),
        "bsearch" => stdlib::bsearch as *const (),
        "strtol" => stdlib::strtol as *const (),
        "strtoul" => stdlib::strtoul as *const (),
        "strtoll" => stdlib::strtoll as *const (),
        "strtoull" => stdlib::strtoull as *const (),
        "strtoimax" => stdlib::strtoimax as *const (),
        "strtoumax" => stdlib::strtoumax as *const (),
        "wcstol" => wide::wcstol as *const (),
        "wcstoul" => wide::wcstoul as *const (),
        "wcstoll" => wide::wcstoll as *const (),
        "wcstoull" => wide::wcstoull as *const (),
        "wcstoimax" => wide::wcstoimax as *const (),
        "wcstoumax" => wide::wcstoumax as *const (),
        "isalnum" => ctype::isalnum as *const (),
        "isalpha" => ctype::isalpha as *const (),
        "isblank" => ctype::isblank as *const (),
        "iscntrl" => ctype::iscntrl as *const (),
        "isdigit" => ctype::isdigit as *const (),
        "isgraph" => ctype::isgraph as *const (),
        "islower" => ctype::islower as *const (),
        "isprint" => ctype::isprint as *const (),
        "ispunct" => ctype::ispunct as *const (),
        "isspace" => ctype::isspace as *const (),
        "isupper" => ctype::isupper as *const (),
        "isxdigit" => ctype::isxdigit as *const (),
        "isascii" => ctype::isascii as *const (),
        "toascii" => ctype::toascii as *const (),
        "tolower" => ctype::tolower as *const (),
        "toupper" => ctype::toupper as *const (),
        // These original builtins need the same authoritative, per-symbol
        // version policy as the rest of the owned memory/string runtime.
        "memmove" => strings::memmove as *const (),
        "memset" => strings::memset as *const (),
        "strlen" => strings::strlen as *const (),
        "strcmp" => strings::strcmp as *const (),
        "memchr" => strings::memchr as *const (),
        "memrchr" => strings::memrchr as *const (),
        "memcmp" => strings::memcmp as *const (),
        "strchr" => strings::strchr as *const (),
        "strrchr" => strings::strrchr as *const (),
        "strncmp" => strings::strncmp as *const (),
        "strnlen" => strings::strnlen as *const (),
        "strstr" => strings::strstr as *const (),
        "strdup" => strings::strdup as *const (),
        "strndup" => strings::strndup as *const (),
        "strcpy" => strings::strcpy as *const (),
        "strncpy" => strings::strncpy as *const (),
        "strcat" => strings::strcat as *const (),
        "strncat" => strings::strncat as *const (),
        "strspn" => strings::strspn as *const (),
        "strcspn" => strings::strcspn as *const (),
        // regex_t owns a compiled engine handle. Its lifecycle must stay
        // within the same runtime across relocation and dynamic lookup.
        "regcomp" => strings::regcomp as *const (),
        "regfree" => strings::regfree as *const (),
        "regerror" => strings::regerror as *const (),
        "fnmatch" => strings::fnmatch as *const (),
        "strpbrk" => strings::strpbrk as *const (),
        // Extended string, wide-string, glob, argz/envz, message-catalog,
        // getopt, and stdlib PRNG/lifecycle entrypoints sharing FrankenLibC's
        // allocator, locale, optarg, and errno state.
        "strcasecmp" => strings::strcasecmp as *const (),
        "strncasecmp" => strings::strncasecmp as *const (),
        "strcoll" => strings::strcoll as *const (),
        "strxfrm" => strings::strxfrm as *const (),
        "strcasestr" => strings::strcasestr as *const (),
        "strtok" => strings::strtok as *const (),
        "strtok_r" => strings::strtok_r as *const (),
        "strsep" => strings::strsep as *const (),
        "stpcpy" => strings::stpcpy as *const (),
        "stpncpy" => strings::stpncpy as *const (),
        "mempcpy" => strings::mempcpy as *const (),
        "memmem" => strings::memmem as *const (),
        "memccpy" => strings::memccpy as *const (),
        "rawmemchr" => strings::rawmemchr as *const (),
        "strchrnul" => strings::strchrnul as *const (),
        "strerror" => strings::strerror as *const (),
        "strerror_r" => strings::strerror_r as *const (),
        "strsignal" => strings::strsignal as *const (),
        "psignal" => strings::psignal as *const (),
        "bzero" => strings::bzero as *const (),
        "bcmp" => strings::bcmp as *const (),
        "bcopy" => strings::bcopy as *const (),
        "index" => strings::index as *const (),
        "rindex" => strings::rindex as *const (),
        "swab" => strings::swab as *const (),
        "strverscmp" => strings::strverscmp as *const (),
        "globfree" => strings::globfree as *const (),
        "globfree64" => unistd::globfree64 as *const (),
        "argz_create" => strings::argz_create as *const (),
        "argz_create_sep" => strings::argz_create_sep as *const (),
        "argz_count" => strings::argz_count as *const (),
        "argz_extract" => strings::argz_extract as *const (),
        "argz_stringify" => strings::argz_stringify as *const (),
        "argz_append" => strings::argz_append as *const (),
        "argz_add" => strings::argz_add as *const (),
        "argz_add_sep" => strings::argz_add_sep as *const (),
        "argz_delete" => strings::argz_delete as *const (),
        "argz_insert" => strings::argz_insert as *const (),
        "argz_next" => strings::argz_next as *const (),
        "argz_replace" => strings::argz_replace as *const (),
        "envz_entry" => strings::envz_entry as *const (),
        "envz_get" => strings::envz_get as *const (),
        "envz_add" => strings::envz_add as *const (),
        "envz_merge" => strings::envz_merge as *const (),
        "envz_remove" => strings::envz_remove as *const (),
        "envz_strip" => strings::envz_strip as *const (),
        "wcslen" => wide::wcslen as *const (),
        "wcsnlen" => wide::wcsnlen as *const (),
        "wcscmp" => wide::wcscmp as *const (),
        "wcsncmp" => wide::wcsncmp as *const (),
        "wcscpy" => wide::wcscpy as *const (),
        "wcsncpy" => wide::wcsncpy as *const (),
        "wcscat" => wide::wcscat as *const (),
        "wcsncat" => wide::wcsncat as *const (),
        "wcpcpy" => wide::wcpcpy as *const (),
        "wcpncpy" => wide::wcpncpy as *const (),
        "wcschr" => wide::wcschr as *const (),
        "wcsrchr" => wide::wcsrchr as *const (),
        "wcschrnul" => wide::wcschrnul as *const (),
        "wcsstr" => wide::wcsstr as *const (),
        "wcswcs" => internal::wcswcs as *const (),
        "wcspbrk" => wide::wcspbrk as *const (),
        "wcsspn" => wide::wcsspn as *const (),
        "wcscspn" => wide::wcscspn as *const (),
        "wcstok" => wide::wcstok as *const (),
        "wcsdup" => wide::wcsdup as *const (),
        "wcscoll" => wide::wcscoll as *const (),
        "wcsxfrm" => wide::wcsxfrm as *const (),
        "wcscasecmp" => wide::wcscasecmp as *const (),
        "wcsncasecmp" => wide::wcsncasecmp as *const (),
        "wcsftime" => wide::wcsftime as *const (),
        "wcwidth" => wide::wcwidth as *const (),
        "wcswidth" => wide::wcswidth as *const (),
        "wmemcpy" => wide::wmemcpy as *const (),
        "wmemmove" => wide::wmemmove as *const (),
        "wmemset" => wide::wmemset as *const (),
        "wmemcmp" => wide::wmemcmp as *const (),
        "wmemchr" => wide::wmemchr as *const (),
        "wmempcpy" => internal::wmempcpy as *const (),
        "iswalnum" => wide::iswalnum as *const (),
        "iswalpha" => wide::iswalpha as *const (),
        "iswblank" => wide::iswblank as *const (),
        "iswcntrl" => wide::iswcntrl as *const (),
        "iswdigit" => wide::iswdigit as *const (),
        "iswgraph" => wide::iswgraph as *const (),
        "iswlower" => wide::iswlower as *const (),
        "iswprint" => wide::iswprint as *const (),
        "iswpunct" => wide::iswpunct as *const (),
        "iswspace" => wide::iswspace as *const (),
        "iswupper" => wide::iswupper as *const (),
        "iswxdigit" => wide::iswxdigit as *const (),
        "towlower" => wide::towlower as *const (),
        "towupper" => wide::towupper as *const (),
        "wctype" => wide::wctype as *const (),
        "iswctype" => wide::iswctype as *const (),
        "wctrans" => unistd::wctrans as *const (),
        "towctrans" => unistd::towctrans as *const (),
        "gettext" => locale::gettext as *const (),
        "dgettext" => locale::dgettext as *const (),
        "ngettext" => locale::ngettext as *const (),
        "dcgettext" => unistd::dcgettext as *const (),
        "dngettext" => unistd::dngettext as *const (),
        "dcngettext" => unistd::dcngettext as *const (),
        "textdomain" => locale::textdomain as *const (),
        "bindtextdomain" => locale::bindtextdomain as *const (),
        "bind_textdomain_codeset" => unistd::bind_textdomain_codeset as *const (),
        "catopen" => locale::catopen as *const (),
        "catgets" => locale::catgets as *const (),
        "catclose" => locale::catclose as *const (),
        "getopt" => unistd::getopt as *const (),
        "getopt_long" => unistd::getopt_long as *const (),
        "getopt_long_only" => unistd::getopt_long_only as *const (),
        "on_exit" => stdlib::on_exit as *const (),
        "abort" => stdlib::abort as *const (),
        "__assert_fail" => stdlib::__assert_fail as *const (),
        "__assert_perror_fail" => stdlib::__assert_perror_fail as *const (),
        "__assert" => stdlib::__assert as *const (),
        "canonicalize_file_name" => unistd::canonicalize_file_name as *const (),
        "mkstemp" => wide::mkstemp as *const (),
        "mkstemp64" => internal::mkstemp64 as *const (),
        "mkdtemp" => unistd::mkdtemp as *const (),
        "rand" => stdlib::rand as *const (),
        "srand" => stdlib::srand as *const (),
        "rand_r" => stdlib::rand_r as *const (),
        "random" => stdlib::random as *const (),
        "srandom" => stdlib::srandom as *const (),
        "initstate" => stdlib::initstate as *const (),
        "setstate" => stdlib::setstate as *const (),
        "random_r" => stdlib::random_r as *const (),
        "srandom_r" => stdlib::srandom_r as *const (),
        "initstate_r" => stdlib::initstate_r as *const (),
        "setstate_r" => stdlib::setstate_r as *const (),
        "drand48" => stdlib::drand48 as *const (),
        "erand48" => stdlib::erand48 as *const (),
        "lrand48" => stdlib::lrand48 as *const (),
        "nrand48" => stdlib::nrand48 as *const (),
        "mrand48" => stdlib::mrand48 as *const (),
        "jrand48" => stdlib::jrand48 as *const (),
        "srand48" => stdlib::srand48 as *const (),
        "seed48" => stdlib::seed48 as *const (),
        "lcong48" => stdlib::lcong48 as *const (),
        "drand48_r" => stdlib::drand48_r as *const (),
        "erand48_r" => stdlib::erand48_r as *const (),
        "lrand48_r" => stdlib::lrand48_r as *const (),
        "nrand48_r" => stdlib::nrand48_r as *const (),
        "mrand48_r" => stdlib::mrand48_r as *const (),
        "jrand48_r" => stdlib::jrand48_r as *const (),
        "srand48_r" => stdlib::srand48_r as *const (),
        "seed48_r" => stdlib::seed48_r as *const (),
        "lcong48_r" => stdlib::lcong48_r as *const (),
        "abs" => stdlib::abs as *const (),
        "labs" => stdlib::labs as *const (),
        "llabs" => stdlib::llabs as *const (),
        "imaxabs" => stdlib::imaxabs as *const (),
        "div" => stdlib::div as *const (),
        "ldiv" => stdlib::ldiv as *const (),
        "lldiv" => stdlib::lldiv as *const (),
        "imaxdiv" => stdlib::imaxdiv as *const (),
        "ffs" => stdlib::ffs as *const (),
        "ffsl" => stdlib::ffsl as *const (),
        "ffsll" => stdlib::ffsll as *const (),
        "confstr" => stdlib::confstr as *const (),
        "get_nprocs" => stdlib::get_nprocs as *const (),
        "get_nprocs_conf" => stdlib::get_nprocs_conf as *const (),
        "get_phys_pages" => stdlib::get_phys_pages as *const (),
        "get_avphys_pages" => stdlib::get_avphys_pages as *const (),
        "getloadavg" => stdlib::getloadavg as *const (),
        "basename" => stdlib::basename as *const (),
        "dirname" => stdlib::dirname as *const (),
        "error" => stdlib::error as *const (),
        "error_at_line" => stdlib::error_at_line as *const (),
        "getsubopt" => stdlib::getsubopt as *const (),
        // GNU printf-extension, obstack, regex, formatting, and baseline aliases.
        "__sysconf" => internal::__sysconf as *const (),
        "strfmon" => unistd::strfmon as *const (),
        "__strfmon_l" => strings::__strfmon_l as *const (),
        "parse_printf_format" => internal::parse_printf_format as *const (),
        "register_printf_function" => internal::register_printf_function as *const (),
        "printf_size" => internal::printf_size as *const (),
        "printf_size_info" => internal::printf_size_info as *const (),
        "_obstack_begin" => internal::_obstack_begin as *const (),
        "_obstack_begin_1" => internal::_obstack_begin_1 as *const (),
        "_obstack_newchunk" => internal::_obstack_newchunk as *const (),
        "_obstack_free" => internal::_obstack_free as *const (),
        "_obstack_allocated_p" => internal::_obstack_allocated_p as *const (),
        "_obstack_memory_used" => internal::_obstack_memory_used as *const (),
        "obstack_free" => unistd::obstack_free as *const (),
        "obstack_printf" => unistd::obstack_printf as *const (),
        "obstack_vprintf" => unistd::obstack_vprintf as *const (),
        "re_compile_pattern" => strings::re_compile_pattern as *const (),
        "re_compile_fastmap" => strings::re_compile_fastmap as *const (),
        "re_search" => strings::re_search as *const (),
        "re_search_2" => strings::re_search_2 as *const (),
        "re_match" => strings::re_match as *const (),
        "re_match_2" => strings::re_match_2 as *const (),
        "re_set_syntax" => strings::re_set_syntax as *const (),
        "re_set_registers" => strings::re_set_registers as *const (),
        "re_comp" => internal::re_comp as *const (),
        "re_exec" => internal::re_exec as *const (),
        "glob_pattern_p" => stdlib::glob_pattern_p as *const (),
        "strtoq" => stdlib::strtoq as *const (),
        "strtouq" => stdlib::strtouq as *const (),
        "wcstoq" => internal::wcstoq as *const (),
        "wcstouq" => internal::wcstouq as *const (),
        "a64l" => stdlib::a64l as *const (),
        "l64a" => stdlib::l64a as *const (),
        "ecvt" => stdlib::ecvt as *const (),
        "ecvt_r" => stdlib::ecvt_r as *const (),
        "fcvt" => stdlib::fcvt as *const (),
        "fcvt_r" => stdlib::fcvt_r as *const (),
        "gcvt" => stdlib::gcvt as *const (),
        "getwd" => internal::getwd as *const (),
        "__mempcpy" => strings::__mempcpy as *const (),
        "__stpcpy" => strings::__stpcpy as *const (),
        "__stpncpy" => strings::__stpncpy as *const (),
        "__rawmemchr" => strings::__rawmemchr as *const (),
        "__strdup" => strings::__strdup as *const (),
        "__strndup" => strings::__strndup as *const (),
        "__strcasecmp" => strings::__strcasecmp as *const (),
        "__strcasestr" => strings::__strcasestr as *const (),
        "__strtok_r" => strings::__strtok_r as *const (),
        "__strerror_r" => strings::__strerror_r as *const (),
        "__strverscmp" => strings::__strverscmp as *const (),
        "__strsep_g" => strings::__strsep_g as *const (),
        "__strtol_l" => strings::__strtol_l as *const (),
        "__strtoul_l" => strings::__strtoul_l as *const (),
        "__strtoll_l" => strings::__strtoll_l as *const (),
        "__strtoull_l" => strings::__strtoull_l as *const (),
        "__wcstol_l" => wide::__wcstol_l as *const (),
        "__wcstoul_l" => wide::__wcstoul_l as *const (),
        "__wcstoll_l" => wide::__wcstoll_l as *const (),
        "__wcstoull_l" => wide::__wcstoull_l as *const (),
        "__strtod_internal" => strings::__strtod_internal as *const (),
        "__strtof_internal" => strings::__strtof_internal as *const (),
        "__strtol_internal" => strings::__strtol_internal as *const (),
        "__strtoul_internal" => strings::__strtoul_internal as *const (),
        "__strtoll_internal" => strings::__strtoll_internal as *const (),
        "__strtoull_internal" => strings::__strtoull_internal as *const (),
        "__wcstod_internal" => wide::__wcstod_internal as *const (),
        "__wcstof_internal" => wide::__wcstof_internal as *const (),
        "__wcstol_internal" => wide::__wcstol_internal as *const (),
        "__wcstoul_internal" => wide::__wcstoul_internal as *const (),
        "__wcstoll_internal" => wide::__wcstoll_internal as *const (),
        "__wcstoull_internal" => wide::__wcstoull_internal as *const (),
        "__argz_count" => internal::__argz_count as *const (),
        "__argz_next" => internal::__argz_next as *const (),
        "__argz_stringify" => internal::__argz_stringify as *const (),
        "__backtrace" => internal::__backtrace as *const (),
        "__backtrace_symbols" => internal::__backtrace_symbols as *const (),
        "__backtrace_symbols_fd" => internal::__backtrace_symbols_fd as *const (),
        "__bzero" => internal::__bzero as *const (),
        "__ffs" => internal::__ffs as *const (),
        "__pipe" => io_raw::__pipe as *const (),
        "__close" => internal::__close as *const (),
        "__connect" => internal::__connect as *const (),
        "__dup2" => internal::__dup2 as *const (),
        "__fcntl" => internal::__fcntl as *const (),
        "__fork" => internal::__fork as *const (),
        "__clone" => internal::__clone as *const (),
        "__getpagesize" => internal::__getpagesize as *const (),
        "__getpgid" => internal::__getpgid as *const (),
        "__getpid" => internal::__getpid as *const (),
        "__gettimeofday" => internal::__gettimeofday as *const (),
        "__gmtime_r" => unistd::__gmtime_r as *const (),
        "__dcgettext" => internal::__dcgettext as *const (),
        "__dgettext" => internal::__dgettext as *const (),
        "__cmsg_nxthdr" => internal::__cmsg_nxthdr as *const (),
        // Core sched/mntent/process/ctype/syscall/utmp/fstab/ttyent helpers.
        "__sched_yield" => internal::__sched_yield as *const (),
        "__sched_getparam" => internal::__sched_getparam as *const (),
        "__sched_getscheduler" => internal::__sched_getscheduler as *const (),
        "__sched_setscheduler" => internal::__sched_setscheduler as *const (),
        "__sched_get_priority_min" => internal::__sched_get_priority_min as *const (),
        "__sched_get_priority_max" => internal::__sched_get_priority_max as *const (),
        "__setmntent" => internal::__setmntent as *const (),
        "__getmntent_r" => internal::__getmntent_r as *const (),
        "__endmntent" => internal::__endmntent as *const (),
        "__setpgid" => internal::__setpgid as *const (),
        "__bsd_getpgrp" => internal::__bsd_getpgrp as *const (),
        "__adjtimex" => internal::__adjtimex as *const (),
        #[cfg(target_arch = "x86_64")]
        "arch_prctl" => internal::arch_prctl as *const (),
        #[cfg(target_arch = "x86_64")]
        "__arch_prctl" => internal::__arch_prctl as *const (),
        "klogctl" => internal::klogctl as *const (),
        "reboot" => unistd::reboot as *const (),
        "_tolower" => internal::_tolower as *const (),
        "_toupper" => internal::_toupper as *const (),
        "__iswctype" => internal::__iswctype as *const (),
        "__towctrans" => internal::__towctrans as *const (),
        "ftime" => internal::ftime as *const (),
        "memfrob" => unistd::memfrob as *const (),
        "strfry" => unistd::strfry as *const (),
        "getutmp" => unistd::getutmp as *const (),
        "getutmpx" => unistd::getutmpx as *const (),
        "updwtmp" => unistd::updwtmp as *const (),
        "updwtmpx" => unistd::updwtmpx as *const (),
        "setfsent" => unistd::setfsent as *const (),
        "getfsent" => unistd::getfsent as *const (),
        "getfsfile" => unistd::getfsfile as *const (),
        "getfsspec" => unistd::getfsspec as *const (),
        "endfsent" => unistd::endfsent as *const (),
        "setttyent" => unistd::setttyent as *const (),
        "getttyent" => unistd::getttyent as *const (),
        "getttynam" => unistd::getttynam as *const (),
        "endttyent" => unistd::endttyent as *const (),
        "_dl_mcount_wrapper_check" => internal::_dl_mcount_wrapper_check as *const (),
        _ => return None,
    };
    Some(function as usize as u64)
}

#[cfg(not(target_arch = "aarch64"))]
unsafe extern "C" fn old_realpath_2_2_5(
    path: *const std::ffi::c_char,
    resolved_path: *mut std::ffi::c_char,
) -> *mut std::ffi::c_char {
    if resolved_path.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return std::ptr::null_mut();
    }
    unsafe { stdlib::realpath(path, resolved_path) }
}
