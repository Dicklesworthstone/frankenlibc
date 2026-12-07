//! Native account lookup, enumeration, and process credential bindings.
//!
//! Keep selected NSS sources, borrowed result storage, enumeration cursors, and
//! caller-buffer retries in the same runtime as ordinary ABI callers.

use crate::{
    glibc_internal_abi as internal, grp_abi as group, pwd_abi as passwd, stdlib_abi as stdlib,
    unistd_abi as unistd,
};

pub(super) fn address(name: &str, version: Option<&str>) -> Option<u64> {
    let baseline = if cfg!(target_arch = "aarch64") {
        "GLIBC_2.17"
    } else {
        "GLIBC_2.2.5"
    };
    let gshadow_version = if cfg!(target_arch = "aarch64") {
        baseline
    } else {
        "GLIBC_2.10"
    };
    // gshadow entrypoints arrived in glibc 2.10 on x86-64 (baseline on aarch64).
    let gshadow = match name {
        "setsgent" => Some(passwd::setsgent as *const ()),
        "getsgent" => Some(passwd::getsgent as *const ()),
        "endsgent" => Some(passwd::endsgent as *const ()),
        "getsgnam" => Some(passwd::getsgnam as *const ()),
        "fgetsgent" => Some(passwd::fgetsgent as *const ()),
        "sgetsgent" => Some(passwd::sgetsgent as *const ()),
        "putsgent" => Some(passwd::putsgent as *const ()),
        "getsgent_r" => Some(passwd::getsgent_r as *const ()),
        "getsgnam_r" => Some(passwd::getsgnam_r as *const ()),
        "fgetsgent_r" => Some(passwd::fgetsgent_r as *const ()),
        "sgetsgent_r" => Some(passwd::sgetsgent_r as *const ()),
        _ => None,
    };
    if let Some(function) = gshadow {
        return version
            .is_none_or(|v| v == gshadow_version)
            .then_some(function as usize as u64);
    }
    // libutil utmp/wtmp helpers merged into libc at GLIBC_2.34 while retaining
    // baseline compat versions.
    let libutil_merged = match name {
        "login" => Some(unistd::login as *const ()),
        "logout" => Some(unistd::logout as *const ()),
        "logwtmp" => Some(unistd::logwtmp as *const ()),
        _ => None,
    };
    if let Some(function) = libutil_merged {
        return version
            .is_none_or(|v| v == baseline || v == "GLIBC_2.34")
            .then_some(function as usize as u64);
    }
    if version.is_some_and(|version| version != baseline) {
        return None;
    }
    let function = match name {
        "getpwnam" => passwd::getpwnam as *const (),
        "getpwuid" => passwd::getpwuid as *const (),
        "getpwnam_r" => passwd::getpwnam_r as *const (),
        "getpwuid_r" => passwd::getpwuid_r as *const (),
        "setpwent" => passwd::setpwent as *const (),
        "getpwent" => passwd::getpwent as *const (),
        "getpwent_r" => passwd::getpwent_r as *const (),
        "endpwent" => passwd::endpwent as *const (),
        "getgrnam" => group::getgrnam as *const (),
        "getgrgid" => group::getgrgid as *const (),
        "getgrnam_r" => group::getgrnam_r as *const (),
        "getgrgid_r" => group::getgrgid_r as *const (),
        "setgrent" => group::setgrent as *const (),
        "getgrent" => group::getgrent as *const (),
        "getgrent_r" => group::getgrent_r as *const (),
        "endgrent" => group::endgrent as *const (),
        "getgrouplist" => unistd::getgrouplist as *const (),
        "getuid" => unistd::getuid as *const (),
        "geteuid" => unistd::geteuid as *const (),
        "getgid" => unistd::getgid as *const (),
        "getegid" => unistd::getegid as *const (),
        "getresuid" => unistd::getresuid as *const (),
        "getresgid" => unistd::getresgid as *const (),
        "getgroups" => unistd::getgroups as *const (),
        // Use the ABI's backend selection and process-wide host rendezvous;
        // native import binding must not introduce a per-task syscall shim.
        "setuid" => unistd::setuid as *const (),
        "seteuid" => unistd::seteuid as *const (),
        "setreuid" => unistd::setreuid as *const (),
        "setresuid" => unistd::setresuid as *const (),
        "setgid" => unistd::setgid as *const (),
        "setegid" => unistd::setegid as *const (),
        "setregid" => unistd::setregid as *const (),
        "setresgid" => unistd::setresgid as *const (),
        "setgroups" => unistd::setgroups as *const (),
        "initgroups" => unistd::initgroups as *const (),
        "getlogin" => unistd::getlogin as *const (),
        "getlogin_r" => unistd::getlogin_r as *const (),
        "cuserid" => unistd::cuserid as *const (),
        "getspnam" => passwd::getspnam as *const (),
        "getspnam_r" => passwd::getspnam_r as *const (),
        "getspent" => passwd::getspent as *const (),
        "getspent_r" => passwd::getspent_r as *const (),
        "setspent" => passwd::setspent as *const (),
        "endspent" => passwd::endspent as *const (),
        "fgetspent" => unistd::fgetspent as *const (),
        "fgetspent_r" => unistd::fgetspent_r as *const (),
        "sgetspent" => internal::sgetspent as *const (),
        "sgetspent_r" => internal::sgetspent_r as *const (),
        "getusershell" => stdlib::getusershell as *const (),
        "setusershell" => stdlib::setusershell as *const (),
        "endusershell" => stdlib::endusershell as *const (),
        // utmpx / utmp accounting and passwd/group/shadow locking & file helpers.
        "setutxent" => unistd::setutxent as *const (),
        "getutxent" => unistd::getutxent as *const (),
        "endutxent" => unistd::endutxent as *const (),
        "getutxid" => unistd::getutxid as *const (),
        "getutxline" => unistd::getutxline as *const (),
        "pututxline" => unistd::pututxline as *const (),
        "utmpxname" => unistd::utmpxname as *const (),
        "setutent" => unistd::setutent as *const (),
        "getutent" => unistd::getutent as *const (),
        "endutent" => unistd::endutent as *const (),
        "getutid" => unistd::getutid as *const (),
        "getutline" => unistd::getutline as *const (),
        "pututline" => unistd::pututline as *const (),
        "utmpname" => unistd::utmpname as *const (),
        "getutent_r" => unistd::getutent_r as *const (),
        "getutid_r" => unistd::getutid_r as *const (),
        "getutline_r" => unistd::getutline_r as *const (),
        "lckpwdf" => passwd::lckpwdf as *const (),
        "ulckpwdf" => passwd::ulckpwdf as *const (),
        "fgetpwent" => unistd::fgetpwent as *const (),
        "fgetpwent_r" => unistd::fgetpwent_r as *const (),
        "fgetgrent" => unistd::fgetgrent as *const (),
        "fgetgrent_r" => unistd::fgetgrent_r as *const (),
        "putpwent" => internal::putpwent as *const (),
        "putgrent" => internal::putgrent as *const (),
        "putspent" => unistd::putspent as *const (),
        _ => return None,
    };
    Some(function as usize as u64)
}
