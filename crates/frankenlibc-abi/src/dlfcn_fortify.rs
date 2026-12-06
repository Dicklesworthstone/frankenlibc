//! Native-loader bindings for compiler-generated fortified calls.
//!
//! These are addresses of the existing checked ABI implementations, not
//! unchecked substitutes. The same allocator, FILE registry, errno provider,
//! and cancellation frontends serve ordinary and fortified plugin calls.

use crate::{fortify_abi as checked, glibc_internal_abi as internal};

pub(super) fn address(name: &str, version: Option<&str>) -> Option<u64> {
    let function = match name {
        "__memcpy_chk" => checked::__memcpy_chk as *const (),
        "__memmove_chk" => checked::__memmove_chk as *const (),
        "__memset_chk" => checked::__memset_chk as *const (),
        "__mempcpy_chk" => internal::__mempcpy_chk as *const (),
        "__strcpy_chk" => checked::__strcpy_chk as *const (),
        "__strncpy_chk" => checked::__strncpy_chk as *const (),
        "__strcat_chk" => checked::__strcat_chk as *const (),
        "__strncat_chk" => checked::__strncat_chk as *const (),
        "__stpcpy_chk" => checked::__stpcpy_chk as *const (),
        "__stpncpy_chk" => checked::__stpncpy_chk as *const (),
        "__strlcpy_chk" => internal::__strlcpy_chk as *const (),
        "__strlcat_chk" => internal::__strlcat_chk as *const (),
        "__chk_fail" => checked::__chk_fail as *const (),
        "__stack_chk_fail" => checked::__stack_chk_fail as *const (),
        "__fortify_fail" => checked::__fortify_fail as *const (),
        "__fdelt_chk" => checked::__fdelt_chk as *const (),
        "__fdelt_warn" => internal::__fdelt_warn as *const (),
        "__read_chk" => checked::__read_chk as *const (),
        "__pread_chk" => checked::__pread_chk as *const (),
        "__pread64_chk" => checked::__pread64_chk as *const (),
        "__getcwd_chk" => checked::__getcwd_chk as *const (),
        "__getwd_chk" => checked::__getwd_chk as *const (),
        "__realpath_chk" => checked::__realpath_chk as *const (),
        "__readlink_chk" => checked::__readlink_chk as *const (),
        "__readlinkat_chk" => checked::__readlinkat_chk as *const (),
        "__gethostname_chk" => checked::__gethostname_chk as *const (),
        "__getdomainname_chk" => checked::__getdomainname_chk as *const (),
        "__getlogin_r_chk" => checked::__getlogin_r_chk as *const (),
        "__ttyname_r_chk" => checked::__ttyname_r_chk as *const (),
        "__confstr_chk" => checked::__confstr_chk as *const (),
        "__getgroups_chk" => checked::__getgroups_chk as *const (),
        "__ptsname_r_chk" => checked::__ptsname_r_chk as *const (),
        "__recv_chk" => checked::__recv_chk as *const (),
        "__recvfrom_chk" => checked::__recvfrom_chk as *const (),
        "__poll_chk" => checked::__poll_chk as *const (),
        "__ppoll_chk" => checked::__ppoll_chk as *const (),
        "__open_2" => checked::__open_2 as *const (),
        "__open64_2" => checked::__open64_2 as *const (),
        "__openat_2" => checked::__openat_2 as *const (),
        "__openat64_2" => checked::__openat64_2 as *const (),
        "__sprintf_chk" => checked::__sprintf_chk as *const (),
        "__snprintf_chk" => checked::__snprintf_chk as *const (),
        "__vsprintf_chk" => checked::__vsprintf_chk as *const (),
        "__vsnprintf_chk" => checked::__vsnprintf_chk as *const (),
        "__printf_chk" => checked::__printf_chk as *const (),
        "__vprintf_chk" => checked::__vprintf_chk as *const (),
        "__fprintf_chk" => checked::__fprintf_chk as *const (),
        "__vfprintf_chk" => checked::__vfprintf_chk as *const (),
        "__dprintf_chk" => checked::__dprintf_chk as *const (),
        "__vdprintf_chk" => checked::__vdprintf_chk as *const (),
        "__asprintf_chk" => checked::__asprintf_chk as *const (),
        "__vasprintf_chk" => checked::__vasprintf_chk as *const (),
        "__obstack_printf_chk" => internal::__obstack_printf_chk as *const (),
        "__obstack_vprintf_chk" => internal::__obstack_vprintf_chk as *const (),
        "__syslog_chk" => checked::__syslog_chk as *const (),
        "__vsyslog_chk" => checked::__vsyslog_chk as *const (),
        "__gets_chk" => checked::__gets_chk as *const (),
        "__fgets_chk" => checked::__fgets_chk as *const (),
        "__fgets_unlocked_chk" => checked::__fgets_unlocked_chk as *const (),
        "__fread_chk" => checked::__fread_chk as *const (),
        "__fread_unlocked_chk" => checked::__fread_unlocked_chk as *const (),
        "__explicit_bzero_chk" => checked::__explicit_bzero_chk as *const (),
        "__memset_explicit_chk" => checked::__memset_explicit_chk as *const (),
        "__wcscpy_chk" => checked::__wcscpy_chk as *const (),
        "__wcsncpy_chk" => checked::__wcsncpy_chk as *const (),
        "__wcscat_chk" => checked::__wcscat_chk as *const (),
        "__wcsncat_chk" => checked::__wcsncat_chk as *const (),
        "__wcslcpy_chk" => internal::__wcslcpy_chk as *const (),
        "__wcslcat_chk" => internal::__wcslcat_chk as *const (),
        "__wcpcpy_chk" => internal::__wcpcpy_chk as *const (),
        "__wcpncpy_chk" => internal::__wcpncpy_chk as *const (),
        "__wmemcpy_chk" => checked::__wmemcpy_chk as *const (),
        "__wmemmove_chk" => checked::__wmemmove_chk as *const (),
        "__wmempcpy_chk" => internal::__wmempcpy_chk as *const (),
        "__wmemset_chk" => checked::__wmemset_chk as *const (),
        "__swprintf_chk" => checked::__swprintf_chk as *const (),
        "__vswprintf_chk" => checked::__vswprintf_chk as *const (),
        "__wprintf_chk" => checked::__wprintf_chk as *const (),
        "__vwprintf_chk" => checked::__vwprintf_chk as *const (),
        "__fwprintf_chk" => checked::__fwprintf_chk as *const (),
        "__vfwprintf_chk" => checked::__vfwprintf_chk as *const (),
        "__fgetws_chk" => checked::__fgetws_chk as *const (),
        "__fgetws_unlocked_chk" => checked::__fgetws_unlocked_chk as *const (),
        "__mbstowcs_chk" => checked::__mbstowcs_chk as *const (),
        "__wcstombs_chk" => checked::__wcstombs_chk as *const (),
        "__mbsrtowcs_chk" => checked::__mbsrtowcs_chk as *const (),
        "__wcsrtombs_chk" => checked::__wcsrtombs_chk as *const (),
        "__mbsnrtowcs_chk" => checked::__mbsnrtowcs_chk as *const (),
        "__wcsnrtombs_chk" => checked::__wcsnrtombs_chk as *const (),
        "__wcrtomb_chk" => internal::__wcrtomb_chk as *const (),
        "__wctomb_chk" => checked::__wctomb_chk as *const (),
        "__longjmp_chk" => checked::__longjmp_chk as *const (),
        "__inet_ntop_chk" => internal::__inet_ntop_chk as *const (),
        "__inet_pton_chk" => internal::__inet_pton_chk as *const (),
        _ => return None,
    };
    let introduced = match name {
        "__fortify_fail" => "GLIBC_PRIVATE",
        "__memset_explicit_chk" => "GLIBC_2.43",
        "__inet_ntop_chk" | "__inet_pton_chk" => "GLIBC_2.42",
        "__strlcpy_chk" | "__strlcat_chk" | "__wcslcpy_chk" | "__wcslcat_chk" => "GLIBC_2.38",
        "__explicit_bzero_chk" => "GLIBC_2.25",
        "__poll_chk" | "__ppoll_chk" => "GLIBC_2.16",
        "__fdelt_chk" | "__fdelt_warn" => "GLIBC_2.15",
        "__longjmp_chk" => "GLIBC_2.11",
        "__dprintf_chk"
        | "__vdprintf_chk"
        | "__asprintf_chk"
        | "__vasprintf_chk"
        | "__obstack_printf_chk"
        | "__obstack_vprintf_chk" => "GLIBC_2.8",
        "__open_2"
        | "__open64_2"
        | "__openat_2"
        | "__openat64_2"
        | "__fread_chk"
        | "__fread_unlocked_chk" => "GLIBC_2.7",
        "__readlinkat_chk" => "GLIBC_2.5",
        "__stpncpy_chk"
        | "__stack_chk_fail"
        | "__read_chk"
        | "__pread_chk"
        | "__pread64_chk"
        | "__getcwd_chk"
        | "__getwd_chk"
        | "__realpath_chk"
        | "__readlink_chk"
        | "__gethostname_chk"
        | "__getdomainname_chk"
        | "__getlogin_r_chk"
        | "__ttyname_r_chk"
        | "__confstr_chk"
        | "__getgroups_chk"
        | "__ptsname_r_chk"
        | "__recv_chk"
        | "__recvfrom_chk"
        | "__syslog_chk"
        | "__vsyslog_chk"
        | "__fgets_chk"
        | "__fgets_unlocked_chk"
        | "__wcscpy_chk"
        | "__wcsncpy_chk"
        | "__wcscat_chk"
        | "__wcsncat_chk"
        | "__wcpcpy_chk"
        | "__wcpncpy_chk"
        | "__wmemcpy_chk"
        | "__wmemmove_chk"
        | "__wmempcpy_chk"
        | "__wmemset_chk"
        | "__swprintf_chk"
        | "__vswprintf_chk"
        | "__wprintf_chk"
        | "__vwprintf_chk"
        | "__fwprintf_chk"
        | "__vfwprintf_chk"
        | "__fgetws_chk"
        | "__fgetws_unlocked_chk"
        | "__mbstowcs_chk"
        | "__wcstombs_chk"
        | "__mbsrtowcs_chk"
        | "__wcsrtombs_chk"
        | "__mbsnrtowcs_chk"
        | "__wcsnrtombs_chk"
        | "__wcrtomb_chk"
        | "__wctomb_chk" => "GLIBC_2.4",
        _ => "GLIBC_2.3.4",
    };
    // Earlier introductions collapse to AArch64's GLIBC_2.17 baseline, while
    // post-2.17 additions retain their actual introduction versions.
    let supported = if cfg!(target_arch = "aarch64")
        && !matches!(
            introduced,
            "GLIBC_2.25" | "GLIBC_2.38" | "GLIBC_2.42" | "GLIBC_2.43" | "GLIBC_PRIVATE"
        ) {
        "GLIBC_2.17"
    } else {
        introduced
    };
    if version.is_some_and(|requested| requested != supported) {
        return None;
    }
    Some(function as usize as u64)
}
