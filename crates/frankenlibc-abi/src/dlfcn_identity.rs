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
        _ => return None,
    };
    Some(function as usize as u64)
}
