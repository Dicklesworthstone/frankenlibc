//! Network database entry points for native ELF plugins.
//!
//! Lookups, enumeration cursors, borrowed answers, and h_errno must remain in
//! the same owned runtime as ordinary ABI callers and configured NSS sources.

use crate::{
    glibc_internal_abi as internal, inet_abi as inet, resolv_abi as resolv, unistd_abi as unistd,
};

pub(super) fn address(name: &str, version: Option<&str>) -> Option<u64> {
    // Files-backed NSS plugins pass FILE objects and saved byte offsets to
    // these helpers. Keep their private ABI in the same stream ownership
    // domain as the stdio imports, including dynamically obtained pointers.
    let private = match name {
        "__nss_database_get" => Some(crate::nss_host_compat::database_get_native as *const ()),
        "__nss_lookup_function" => {
            Some(crate::nss_host_compat::lookup_function_native as *const ())
        }
        "__nss_lookup" => Some(crate::nss_host_compat::lookup_native as *const ()),
        "__nss_next2" => Some(crate::nss_host_compat::next_native as *const ()),
        "__nss_group_lookup2" => Some(crate::nss_host_compat::group_lookup_native as *const ()),
        "__nss_hosts_lookup2" => Some(crate::nss_host_compat::hosts_lookup_native as *const ()),
        "__nss_passwd_lookup2" => Some(crate::nss_host_compat::passwd_lookup_native as *const ()),
        "__nss_services_lookup2" => {
            Some(crate::nss_host_compat::services_lookup_native as *const ())
        }
        "__nss_files_fopen" => Some(crate::nss_host_compat::files_fopen_native as *const ()),
        "__nss_readline" => Some(unistd::__nss_readline as *const ()),
        "__nss_parse_line_result" => Some(unistd::__nss_parse_line_result as *const ()),
        _ => None,
    };
    if let Some(function) = private {
        return version
            .is_none_or(|version| version == "GLIBC_PRIVATE")
            .then_some(function as usize as u64);
    }
    let baseline = if cfg!(target_arch = "aarch64") {
        "GLIBC_2.17"
    } else {
        "GLIBC_2.2.5"
    };
    if version.is_some_and(|version| version != baseline) {
        return None;
    }
    let function = match name {
        "__h_errno_location" => resolv::__h_errno_location as *const (),
        "hstrerror" => unistd::hstrerror as *const (),
        "herror" => unistd::herror as *const (),
        "gethostbyname" => resolv::gethostbyname as *const (),
        "gethostbyname2" => unistd::gethostbyname2 as *const (),
        "gethostbyaddr" => resolv::gethostbyaddr as *const (),
        "gethostbyname_r" => inet::gethostbyname_r as *const (),
        "gethostbyname2_r" => unistd::gethostbyname2_r as *const (),
        "gethostbyaddr_r" => inet::gethostbyaddr_r as *const (),
        "sethostent" => unistd::sethostent as *const (),
        "gethostent" => unistd::gethostent as *const (),
        "gethostent_r" => unistd::gethostent_r as *const (),
        "endhostent" => unistd::endhostent as *const (),
        "getnetent" => unistd::getnetent as *const (),
        "getnetent_r" => unistd::getnetent_r as *const (),
        "getnetbyname" => unistd::getnetbyname as *const (),
        "getnetbyname_r" => unistd::getnetbyname_r as *const (),
        "getnetbyaddr" => unistd::getnetbyaddr as *const (),
        "getnetbyaddr_r" => unistd::getnetbyaddr_r as *const (),
        "setnetent" => unistd::setnetent as *const (),
        "endnetent" => unistd::endnetent as *const (),
        "getservbyname" => resolv::getservbyname as *const (),
        "getservbyport" => resolv::getservbyport as *const (),
        "getservbyname_r" => inet::getservbyname_r as *const (),
        "getservbyport_r" => inet::getservbyport_r as *const (),
        "setservent" => unistd::setservent as *const (),
        "getservent" => unistd::getservent as *const (),
        "getservent_r" => unistd::getservent_r as *const (),
        "endservent" => unistd::endservent as *const (),
        "getprotobyname" => resolv::getprotobyname as *const (),
        "getprotobynumber" => resolv::getprotobynumber as *const (),
        "getprotobyname_r" => unistd::getprotobyname_r as *const (),
        "getprotobynumber_r" => unistd::getprotobynumber_r as *const (),
        "setprotoent" => unistd::setprotoent as *const (),
        "getprotoent" => unistd::getprotoent as *const (),
        "getprotoent_r" => unistd::getprotoent_r as *const (),
        "endprotoent" => unistd::endprotoent as *const (),
        "getrpcbyname" => unistd::getrpcbyname as *const (),
        "getrpcbynumber" => unistd::getrpcbynumber as *const (),
        "getrpcbyname_r" => unistd::getrpcbyname_r as *const (),
        "getrpcbynumber_r" => unistd::getrpcbynumber_r as *const (),
        "setrpcent" => unistd::setrpcent as *const (),
        "getrpcent" => unistd::getrpcent as *const (),
        "getrpcent_r" => unistd::getrpcent_r as *const (),
        "endrpcent" => unistd::endrpcent as *const (),
        "__libc_sa_len" => internal::__libc_sa_len as *const (),
        "__nss_configure_lookup" => internal::__nss_configure_lookup as *const (),
        "__nss_hostname_digits_dots" => internal::__nss_hostname_digits_dots as *const (),
        "__res_randomid" => internal::__res_randomid as *const (),
        "innetgr" => internal::innetgr as *const (),
        "setnetgrent" => unistd::setnetgrent as *const (),
        "getnetgrent" => unistd::getnetgrent as *const (),
        "getnetgrent_r" => unistd::getnetgrent_r as *const (),
        "endnetgrent" => unistd::endnetgrent as *const (),
        "setaliasent" => internal::setaliasent as *const (),
        "getaliasent" => unistd::getaliasent as *const (),
        "getaliasent_r" => unistd::getaliasent_r as *const (),
        "getaliasbyname" => unistd::getaliasbyname as *const (),
        "getaliasbyname_r" => unistd::getaliasbyname_r as *const (),
        "endaliasent" => unistd::endaliasent as *const (),
        "rcmd" => internal::rcmd as *const (),
        "rcmd_af" => internal::rcmd_af as *const (),
        "rresvport" => internal::rresvport as *const (),
        "rresvport_af" => internal::rresvport_af as *const (),
        "ruserok" => internal::ruserok as *const (),
        "ruserok_af" => internal::ruserok_af as *const (),
        _ => return None,
    };
    Some(function as usize as u64)
}
