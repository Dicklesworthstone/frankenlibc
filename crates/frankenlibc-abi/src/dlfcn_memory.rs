//! Allocation, virtual memory, string and scalar entry points for the native loader.
//!
//! Bind to FrankenLibC's existing ABI bodies, never to host allocator addresses
//! discovered by symbol name. In particular, calloc/realloc/strdup results must
//! remain compatible with the free already supplied to native plugins.
//! This is a bounded addition to the runtime surface, not a new libc engine.

use crate::{
    ctype_abi as ctype, glibc_internal_abi as internal, isoc_abi as c23, locale_abi as locale,
    malloc_abi as allocation, mmap_abi as mapping, stdlib_abi as stdlib, string_abi as strings,
    unistd_abi as unistd, wchar_abi as wide,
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
    // without a default `@@` entry, so unversioned `dlsym` returns NULL).
    if name == "cfree" {
        return (version == Some(baseline)).then_some(allocation::cfree as *const () as usize as u64);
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
