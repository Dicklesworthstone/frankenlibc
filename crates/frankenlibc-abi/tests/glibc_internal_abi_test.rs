#![feature(f128)]
#![cfg(target_os = "linux")]

//! Integration tests for glibc_internal_abi entrypoints.

use frankenlibc_abi::errno_abi::__errno_location;
use frankenlibc_abi::glibc_internal_abi::{
    __argz_count,
    __argz_next,
    __argz_stringify,
    __asprintf,
    __call_tls_dtors,
    __copy_grp,
    __cyg_profile_func_enter,
    __cyg_profile_func_exit,
    __fentry__,
    __file_change_detection_for_path,
    __file_change_detection_for_stat,
    __file_is_unchanged,
    __fseeko64,
    __ftello64,
    __gconv,
    __gconv_close,
    __gconv_create_spec,
    __gconv_destroy_spec,
    __gconv_get_alias_db,
    __gconv_get_cache,
    __gconv_get_modules_db,
    __gconv_open,
    __gconv_transliterate,
    __idna_from_dns_encoding,
    __idna_to_dns_encoding,
    __inet_aton_exact,
    __inet_pton_length,
    __inet6_scopeid_pton,
    __libc_init_first,
    __libc_sa_len,
    __merge_grp,
    __mktemp,
    __monstartup,
    __ns_name_compress,
    __ns_name_ntop,
    __ns_name_pack,
    __ns_name_pton,
    __ns_name_skip,
    __ns_name_uncompress,
    __ns_name_uncompressed_p,
    __ns_name_unpack,
    __ns_samename,
    __nss_configure_lookup,
    __nss_database_lookup,
    __nss_group_lookup,
    __nss_hostname_digits_dots,
    __nss_hosts_lookup,
    __nss_next,
    __nss_passwd_lookup,
    __obstack_printf_chk,
    __obstack_vprintf_chk,
    __overflow,
    __pread64,
    __pread64_nocancel,
    __printf_fp,
    __profile_frequency,
    __read,
    __read_nocancel,
    // Session 13 additions:
    __res_mkquery,
    __res_send,
    __res_state,
    __resolv_context_freeres,
    __resolv_context_get,
    __resolv_context_get_override,
    __resolv_context_get_preinit,
    __resolv_context_put,
    __shm_get_name,
    __strlcat_chk,
    __strlcpy_chk,
    __strtof128_internal,
    __twalk_r,
    __uflow,
    __underflow,
    __wcpcpy_chk,
    __wcslcat_chk,
    __wcslcpy_chk,
    __wcstof128_internal,
    __woverflow,
    __wuflow,
    __wunderflow,
    _dl_find_object,
    _dl_mcount_wrapper,
    _dl_mcount_wrapper_check,
    _mcleanup,
    _mcount,
    _obstack_allocated_p,
    _obstack_begin,
    _obstack_free,
    _obstack_memory_used,
    _obstack_newchunk,
    _pthread_cleanup_pop,
    _pthread_cleanup_pop_restore,
    _pthread_cleanup_push,
    _pthread_cleanup_push_defer,
    bdflush,
    chflags,
    create_module,
    dysize,
    fattach,
    fchflags,
    fdetach,
    get_kernel_syms,
    getmsg,
    getpmsg,
    getpw,
    gtty,
    inet6_opt_append,
    inet6_opt_find,
    inet6_opt_finish,
    inet6_opt_get_val,
    inet6_opt_init,
    inet6_opt_next,
    inet6_opt_set_val,
    inet6_rth_add,
    inet6_rth_getaddr,
    inet6_rth_init,
    inet6_rth_reverse,
    inet6_rth_segments,
    inet6_rth_space,
    iruserok,
    iruserok_af,
    isastream,
    mcount,
    moncontrol,
    monstartup,
    nfsservctl,
    ns_name_compress,
    ns_name_ntop,
    ns_name_pack,
    ns_name_pton,
    ns_name_skip,
    ns_name_uncompress,
    ns_name_unpack,
    parse_printf_format,
    printf_size,
    printf_size_info,
    profil,
    pthread_kill_other_threads_np,
    putgrent,
    putmsg,
    putpmsg,
    putpwent,
    query_module,
    rcmd,
    rcmd_af,
    register_printf_function,
    register_printf_modifier,
    register_printf_specifier,
    register_printf_type,
    res_dnok,
    res_hnok,
    res_mailok,
    res_mkquery,
    res_nmkquery,
    res_nquery,
    res_nquerydomain,
    res_nsearch,
    res_nsend,
    res_ownok,
    res_querydomain,
    res_send,
    revoke,
    rexec,
    rexec_af,
    rresvport_af,
    ruserok,
    ruserok_af,
    ruserpass,
    setlogin,
    sgetspent_r,
    sprofil,
    sstk,
    stty,
    sysctl,
    tr_break,
    uselib,
    ustat,
    vlimit,
    vtimes,
    wcswcs,
    xprt_register,
    xprt_unregister,
};
use frankenlibc_abi::stdio_abi::{fclose, tmpfile};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

unsafe extern "C" {
    #[link_name = "chflags"]
    fn host_chflags(path: *const c_char, flags: libc::c_ulong) -> c_int;
    #[link_name = "dysize"]
    fn host_dysize(year: c_int) -> c_int;
    #[link_name = "__profile_frequency"]
    fn host_profile_frequency() -> c_int;
    #[link_name = "__libc_sa_len"]
    fn host_libc_sa_len(af: u16) -> c_int;
    #[link_name = "fchflags"]
    fn host_fchflags(fd: c_int, flags: libc::c_ulong) -> c_int;
    #[link_name = "gtty"]
    fn host_gtty(fd: c_int, params: *mut c_void) -> c_int;
    #[link_name = "res_hnok"]
    fn host_res_hnok(dn: *const c_char) -> c_int;
    #[link_name = "res_dnok"]
    fn host_res_dnok(dn: *const c_char) -> c_int;
    #[link_name = "res_mailok"]
    fn host_res_mailok(dn: *const c_char) -> c_int;
    #[link_name = "res_ownok"]
    fn host_res_ownok(dn: *const c_char) -> c_int;
    #[link_name = "stty"]
    fn host_stty(fd: c_int, params: *const c_void) -> c_int;
    #[link_name = "revoke"]
    fn host_revoke(path: *const c_char) -> c_int;
    #[link_name = "setlogin"]
    fn host_setlogin(name: *const c_char) -> c_int;
    #[link_name = "sprofil"]
    fn host_sprofil(
        profp: *mut c_void,
        profcnt: c_int,
        tvp: *mut c_void,
        flags: libc::c_uint,
    ) -> c_int;
    #[link_name = "profil"]
    fn host_profil(
        buf: *mut c_void,
        bufsiz: libc::size_t,
        offset: libc::size_t,
        scale: libc::c_uint,
    ) -> c_int;
    #[link_name = "vlimit"]
    fn host_vlimit(resource: c_int, value: c_int) -> c_int;
    #[link_name = "inet6_opt_init"]
    fn host_inet6_opt_init(extbuf: *mut c_void, extlen: c_int) -> c_int;
}

// ---------------------------------------------------------------------------
// Host oracles for symbols glibc 2.42 keeps only as COMPAT versions (bd-r71n1b)
//
// These 17 entry points are still IN libc.so.6, but with no default version:
//
//   nm -D libc.so.6 | grep -w isastream  ->  isastream@GLIBC_2.2.5    single @
//   nm -D libc.so.6 | grep -w vlimit     ->  vlimit@@GLIBC_2.2.5      double @, fine
//
// A plain `extern "C" { fn isastream(..); }` therefore fails to LINK, which took
// this entire 293-test binary dark after the glibc 2.42 upgrade — invisible,
// because a target that does not build cannot fail a run that does not name it.
//
// `dlsym` does not help: it resolves the DEFAULT version and returns null when
// there is none. Measured on this host — dlsym=null, dlvsym=FOUND for every one
// of them. So each is resolved at runtime with `dlvsym(.., "GLIBC_2.2.5")`,
// wrapped in a function of the SAME name and signature the extern block used, so
// no call site changes and the arms keep asserting exactly what they did before.
// ---------------------------------------------------------------------------

unsafe extern "C" {
    fn dlvsym(handle: *mut c_void, symbol: *const c_char, version: *const c_char) -> *mut c_void;
}

/// Resolve a compat-only libc symbol, or fail loudly.
///
/// A null here means the host dropped the symbol entirely rather than demoting
/// it, which is a different situation from the one this shim exists for and
/// should be seen rather than silently skipped.
fn compat_sym(name: &CStr) -> *mut c_void {
    let h = unsafe { libc::dlopen(c"libc.so.6".as_ptr(), libc::RTLD_NOW) };
    assert!(!h.is_null(), "dlopen(libc.so.6) failed");
    let p = unsafe { dlvsym(h, name.as_ptr(), c"GLIBC_2.2.5".as_ptr()) };
    assert!(
        !p.is_null(),
        "dlvsym({name:?}, GLIBC_2.2.5) failed — the symbol is gone, not merely compat-only"
    );
    p
}

macro_rules! compat_host_fn {
    ($wrapper:ident, $sym:expr, ($($arg:ident: $ty:ty),* $(,)?) -> $ret:ty) => {
        #[allow(non_snake_case)]
        unsafe fn $wrapper($($arg: $ty),*) -> $ret {
            type F = unsafe extern "C" fn($($ty),*) -> $ret;
            let f: F = unsafe { core::mem::transmute(compat_sym($sym)) };
            unsafe { f($($arg),*) }
        }
    };
}

compat_host_fn!(host_bdflush, c"bdflush", (func: c_int, data: libc::c_long) -> c_int);
compat_host_fn!(host_create_module, c"create_module", (name: *const c_char, size: libc::size_t) -> libc::c_long);
compat_host_fn!(host_fattach, c"fattach", (fd: c_int, path: *const c_char) -> c_int);
compat_host_fn!(host_fdetach, c"fdetach", (path: *const c_char) -> c_int);
compat_host_fn!(host_get_kernel_syms, c"get_kernel_syms", (table: *mut c_void) -> c_int);
compat_host_fn!(host_getmsg, c"getmsg", (fd: c_int, ctlptr: *mut c_void, dataptr: *mut c_void, flags: *mut c_int) -> c_int);
compat_host_fn!(host_getpmsg, c"getpmsg", (fd: c_int, ctlptr: *mut c_void, dataptr: *mut c_void, bandp: *mut c_int, flags: *mut c_int) -> c_int);
compat_host_fn!(host_isastream, c"isastream", (fd: c_int) -> c_int);
compat_host_fn!(host_nfsservctl, c"nfsservctl", (cmd: c_int, argp: *mut c_void, resp: *mut c_void) -> c_int);
compat_host_fn!(host_putmsg, c"putmsg", (fd: c_int, ctlptr: *const c_void, dataptr: *const c_void, flags: c_int) -> c_int);
compat_host_fn!(host_putpmsg, c"putpmsg", (fd: c_int, ctlptr: *const c_void, dataptr: *const c_void, band: c_int, flags: c_int) -> c_int);
compat_host_fn!(host_query_module, c"query_module", (name: *const c_char, which: c_int, buf: *mut c_void, bufsize: libc::size_t, ret: *mut libc::size_t) -> c_int);
compat_host_fn!(host_sstk, c"sstk", (increment: c_int) -> c_int);
compat_host_fn!(host_sysctl, c"sysctl", (args: *mut c_int, nlen: c_int, oldval: *mut c_void, oldlenp: *mut libc::size_t, newval: *mut c_void, newlen: libc::size_t) -> c_int);
compat_host_fn!(host_uselib, c"uselib", (library: *const c_char) -> c_int);
compat_host_fn!(host_ustat, c"ustat", (dev: libc::dev_t, ubuf: *mut c_void) -> c_int);
compat_host_fn!(host_vtimes, c"vtimes", (current: *mut c_void, child: *mut c_void) -> c_int);

const LIM_NORAISE: c_int = 0;
const LIM_CORE: c_int = 5;

#[test]
fn dysize_matches_host_leap_year_sweep() {
    for year in [
        c_int::MIN,
        -2400,
        -2100,
        -400,
        -100,
        -4,
        -1,
        0,
        1,
        4,
        100,
        400,
        1900,
        1999,
        2000,
        2004,
        2024,
        2100,
        2400,
        c_int::MAX,
    ] {
        let host = unsafe { host_dysize(year) };
        let abi = unsafe { dysize(year) };
        assert_eq!(abi, host, "dysize({year})");
    }
}

#[test]
fn fchflags_negative_fd_matches_host_einval() {
    unsafe {
        *libc::__errno_location() = 0;
        let host_result = host_fchflags(-1, 0);
        let host_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_result = fchflags(-1, 0);
        let fl_errno = errno_value();

        assert_eq!((fl_result, fl_errno), (host_result, host_errno));
        assert_eq!((fl_result, fl_errno), (-1, libc::EINVAL));
    }
}

#[test]
fn fchflags_valid_fd_matches_host_enosys() {
    let path = CString::new("/dev/null").unwrap();
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
    assert!(fd >= 0, "open /dev/null failed");

    unsafe {
        *libc::__errno_location() = 0;
        let host_result = host_fchflags(fd, 0);
        let host_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_result = fchflags(fd, 0);
        let fl_errno = errno_value();
        let _ = libc::close(fd);

        assert_eq!((fl_result, fl_errno), (host_result, host_errno));
        assert_eq!((fl_result, fl_errno), (-1, libc::ENOSYS));
    }
}

#[test]
fn bsd_path_and_login_stubs_match_host_enosys() {
    let path = CString::new("/nonexistent/frankenlibc-chflags").unwrap();
    let login = CString::new("frankenlibc").unwrap();

    unsafe {
        *libc::__errno_location() = 0;
        let host_chflags_result = host_chflags(path.as_ptr(), 0);
        let host_chflags_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_chflags_result = chflags(path.as_ptr(), 0);
        let fl_chflags_errno = errno_value();

        assert_eq!(
            (fl_chflags_result, fl_chflags_errno),
            (host_chflags_result, host_chflags_errno)
        );
        assert_eq!((fl_chflags_result, fl_chflags_errno), (-1, libc::ENOSYS));

        *libc::__errno_location() = 0;
        let host_setlogin_result = host_setlogin(login.as_ptr());
        let host_setlogin_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_setlogin_result = setlogin(login.as_ptr());
        let fl_setlogin_errno = errno_value();

        assert_eq!(
            (fl_setlogin_result, fl_setlogin_errno),
            (host_setlogin_result, host_setlogin_errno)
        );
        assert_eq!((fl_setlogin_result, fl_setlogin_errno), (-1, libc::ENOSYS));
    }
}

#[test]
fn revoke_stub_matches_host_enosys() {
    let path = CString::new("/nonexistent/frankenlibc-revoke").unwrap();

    unsafe {
        *libc::__errno_location() = 0;
        let host_result = host_revoke(path.as_ptr());
        let host_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_result = revoke(path.as_ptr());
        let fl_errno = errno_value();

        assert_eq!((fl_result, fl_errno), (host_result, host_errno));
        assert_eq!((fl_result, fl_errno), (-1, libc::ENOSYS));
    }
}

#[test]
fn obsolete_linux_stubs_match_host_enosys() {
    unsafe {
        *libc::__errno_location() = 0;
        let host_bdflush_result = host_bdflush(0, 0);
        let host_bdflush_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_bdflush_result = bdflush(0, 0);
        let fl_bdflush_errno = errno_value();

        assert_eq!(
            (fl_bdflush_result, fl_bdflush_errno),
            (host_bdflush_result, host_bdflush_errno)
        );
        assert_eq!((fl_bdflush_result, fl_bdflush_errno), (-1, libc::ENOSYS));

        *libc::__errno_location() = 0;
        let host_sstk_result = host_sstk(0);
        let host_sstk_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_sstk_result = sstk(0);
        let fl_sstk_errno = errno_value();

        assert_eq!(
            (fl_sstk_result, fl_sstk_errno),
            (host_sstk_result, host_sstk_errno)
        );
        assert_eq!((fl_sstk_result, fl_sstk_errno), (-1, libc::ENOSYS));
    }
}

#[test]
fn obsolete_module_syscall_stubs_match_host_enosys() {
    let module_name = CString::new("frankenlibc_probe").unwrap();
    let mut ret_size = libc::size_t::MAX;

    unsafe {
        *libc::__errno_location() = 0;
        let host_create_result = host_create_module(module_name.as_ptr(), 0);
        let host_create_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_create_result = create_module(module_name.as_ptr(), 0);
        let fl_create_errno = errno_value();

        assert_eq!(
            (fl_create_result, fl_create_errno),
            (host_create_result, host_create_errno)
        );
        assert_eq!((fl_create_result, fl_create_errno), (-1, libc::ENOSYS));

        *libc::__errno_location() = 0;
        let host_syms_result = host_get_kernel_syms(ptr::null_mut());
        let host_syms_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_syms_result = get_kernel_syms(ptr::null_mut());
        let fl_syms_errno = errno_value();

        assert_eq!(
            (fl_syms_result, fl_syms_errno),
            (host_syms_result, host_syms_errno)
        );
        assert_eq!((fl_syms_result, fl_syms_errno), (-1, libc::ENOSYS));

        *libc::__errno_location() = 0;
        let host_query_result =
            host_query_module(module_name.as_ptr(), 0, ptr::null_mut(), 0, &mut ret_size);
        let host_query_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_query_result =
            query_module(module_name.as_ptr(), 0, ptr::null_mut(), 0, &mut ret_size);
        let fl_query_errno = errno_value();

        assert_eq!(
            (fl_query_result, fl_query_errno),
            (host_query_result, host_query_errno)
        );
        assert_eq!((fl_query_result, fl_query_errno), (-1, libc::ENOSYS));
    }
}

/// `ustat` is NOT an ENOSYS stub, which is what this arm used to assert while it
/// was dark. glibc 2.28 dropped the header declaration but kept the compat
/// symbol, and that symbol is still a plain wrapper over the live `ustat`
/// syscall. Measured against glibc 2.42 on Linux 6.17 in this process:
///
///   ustat(0, buf)         -> -1 / EINVAL   (device 0 has no mounted superblock)
///   ustat(dev("/"), buf)  ->  0 / errno untouched
///   ustat(dev("/"), NULL) -> -1 / EFAULT
///
/// The unknown-device arm is the one that bites a blanket-ENOSYS
/// implementation: EINVAL is produced by the kernel's superblock lookup, so a
/// stub cannot fake it without actually issuing the syscall.
#[test]
fn ustat_matches_host_for_unknown_and_mounted_devices() {
    // struct ustat is 32 bytes; the kernel zeroes all of it and then fills only
    // f_tfree (offset 0) and f_tinode (offset 8), so bytes 16..32 are a
    // deterministic all-zero witness that the write actually came from the
    // kernel through our pointer.
    const USTAT_SIZE: usize = 32;
    const KERNEL_ZEROED_TAIL: std::ops::Range<usize> = 16..32;

    unsafe {
        let mut host_buf = [0xAAu8; USTAT_SIZE];
        let mut fl_buf = [0xAAu8; USTAT_SIZE];

        // --- unknown device -------------------------------------------------
        *libc::__errno_location() = 0;
        let host_unknown = host_ustat(0, host_buf.as_mut_ptr().cast());
        let host_unknown_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_unknown = ustat(0, fl_buf.as_mut_ptr().cast());
        let fl_unknown_errno = errno_value();

        assert_eq!(
            (fl_unknown, fl_unknown_errno),
            (host_unknown, host_unknown_errno),
            "ustat(0) diverges from host"
        );
        assert_eq!(
            (fl_unknown, fl_unknown_errno),
            (-1, libc::EINVAL),
            "oracle said EINVAL for an unmounted device; ENOSYS here means the syscall was never issued"
        );
        // Nothing was written on the failure path, by either side.
        assert_eq!(fl_buf, [0xAAu8; USTAT_SIZE]);
        assert_eq!(host_buf, [0xAAu8; USTAT_SIZE]);

        // --- mounted device -------------------------------------------------
        let mut root_stat = std::mem::zeroed::<libc::stat>();
        assert_eq!(libc::stat(c"/".as_ptr(), &mut root_stat), 0);
        let root_dev = root_stat.st_dev;

        *libc::__errno_location() = 0;
        let host_mounted = host_ustat(root_dev, host_buf.as_mut_ptr().cast());
        let host_mounted_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_mounted = ustat(root_dev, fl_buf.as_mut_ptr().cast());
        let fl_mounted_errno = errno_value();

        assert_eq!(
            (fl_mounted, fl_mounted_errno),
            (host_mounted, host_mounted_errno),
            "ustat(dev of /) diverges from host"
        );
        if host_mounted == 0 {
            // f_tfree/f_tinode are live counters and can move between the two
            // calls on a busy filesystem, so only the kernel-zeroed tail is
            // compared for equality — but both sides must have been written.
            assert_eq!(
                fl_buf[KERNEL_ZEROED_TAIL], host_buf[KERNEL_ZEROED_TAIL],
                "kernel-zeroed tail differs between fl and host"
            );
            assert_eq!(fl_buf[KERNEL_ZEROED_TAIL], [0u8; 16]);
            assert_ne!(
                fl_buf[..8],
                [0xAAu8; 8],
                "fl left the buffer untouched — the syscall never wrote through our pointer"
            );
        }

        // --- NULL destination on a device the kernel accepts ----------------
        *libc::__errno_location() = 0;
        let host_null = host_ustat(root_dev, ptr::null_mut());
        let host_null_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_null = ustat(root_dev, ptr::null_mut());
        let fl_null_errno = errno_value();

        assert_eq!(
            (fl_null, fl_null_errno),
            (host_null, host_null_errno),
            "ustat(dev of /, NULL) diverges from host"
        );
    }
}

/// `vtimes` is NOT an ENOSYS stub either — that assertion was the second one
/// hiding behind the `ustat` failure in this same arm. glibc keeps it as a live
/// `getrusage` wrapper. Measured against glibc 2.42 in this process:
///
///   vtimes(NULL, NULL)  -> 0, errno untouched
///   vtimes(buf, NULL)   -> 0, and 40 bytes of `struct vtimes` are filled
///                          EXCEPT words 3 (vm_ixrss) and 4 (vm_maxrss), which
///                          glibc declares but never assigns
///
/// The counters are live, so nothing here compares fl's numbers to a constant.
/// Each fl call is SANDWICHED between two host calls and must land inside the
/// bracket they define. That is what pins the unit: the header calls it 1/HZ
/// (=1/100 here) but it is really 1/60, and after a fifth of a second of burned
/// CPU a 1/100 reading sits far outside a 1/60 bracket.
#[test]
fn vtimes_matches_host_getrusage_sampling() {
    const WORDS: usize = 10;
    const SENTINEL: u8 = 0xAA;
    // Words glibc leaves alone; every other word is a monotone rusage counter.
    const UNASSIGNED: [usize; 2] = [3, 4];

    fn words_of(buf: &[u8; WORDS * 4]) -> [i32; WORDS] {
        std::array::from_fn(|i| i32::from_ne_bytes(buf[i * 4..i * 4 + 4].try_into().unwrap()))
    }

    unsafe {
        // --- both NULL: pure return/errno contract --------------------------
        *libc::__errno_location() = 0;
        let host_null = host_vtimes(ptr::null_mut(), ptr::null_mut());
        let host_null_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_null = vtimes(ptr::null_mut(), ptr::null_mut());
        let fl_null_errno = errno_value();

        assert_eq!(
            (fl_null, fl_null_errno),
            (host_null, host_null_errno),
            "vtimes(NULL, NULL) diverges from host"
        );
        assert_eq!(
            (fl_null, fl_null_errno),
            (0, 0),
            "oracle said success; -1/ENOSYS here means vtimes is still a stub"
        );

        // Burn enough user CPU that a 1/HZ reading cannot be mistaken for a
        // 1/60 one (0.2 s is 12 units at 1/60 and 20 at 1/100).
        let mut spin = 0u64;
        let mut usage = std::mem::zeroed::<libc::rusage>();
        loop {
            for _ in 0..200_000 {
                spin = std::hint::black_box(spin.wrapping_mul(6364136223846793005).wrapping_add(1));
            }
            assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &mut usage), 0);
            if usage.ru_utime.tv_sec > 0 || usage.ru_utime.tv_usec >= 200_000 {
                break;
            }
        }

        // --- RUSAGE_SELF, fl bracketed by two host samples ------------------
        for who_is_child in [false, true] {
            let mut before = [SENTINEL; WORDS * 4];
            let mut fl_buf = [SENTINEL; WORDS * 4];
            let mut after = [SENTINEL; WORDS * 4];

            let (b, f, a) = if who_is_child {
                (
                    host_vtimes(ptr::null_mut(), before.as_mut_ptr().cast()),
                    vtimes(ptr::null_mut(), fl_buf.as_mut_ptr().cast()),
                    host_vtimes(ptr::null_mut(), after.as_mut_ptr().cast()),
                )
            } else {
                (
                    host_vtimes(before.as_mut_ptr().cast(), ptr::null_mut()),
                    vtimes(fl_buf.as_mut_ptr().cast(), ptr::null_mut()),
                    host_vtimes(after.as_mut_ptr().cast(), ptr::null_mut()),
                )
            };
            assert_eq!((b, f, a), (0, 0, 0), "child={who_is_child}: call failed");

            let (before, fl_words, after) =
                (words_of(&before), words_of(&fl_buf), words_of(&after));
            let untouched = i32::from_ne_bytes([SENTINEL; 4]);
            for i in 0..WORDS {
                if UNASSIGNED.contains(&i) {
                    assert_eq!(
                        (before[i], fl_words[i], after[i]),
                        (untouched, untouched, untouched),
                        "child={who_is_child}: word {i} must be left to the caller"
                    );
                    continue;
                }
                assert_ne!(
                    fl_words[i], untouched,
                    "child={who_is_child}: word {i} was never written"
                );
                // Every remaining field is a monotone rusage counter, so fl's
                // sample must sit inside the bracket the host's two samples
                // define — a wrong time unit lands outside it.
                assert!(
                    before[i] <= fl_words[i] && fl_words[i] <= after[i],
                    "child={who_is_child}: word {i} = {} outside host bracket [{}, {}]",
                    fl_words[i],
                    before[i],
                    after[i]
                );
            }
            if !who_is_child {
                assert!(
                    fl_words[0] > 0,
                    "burned CPU should be visible in vm_utime, got {}",
                    fl_words[0]
                );
            }
        }
    }
}

/// `sprofil` is the third arm that was hiding behind `ustat` in this test — it
/// asserted ENOSYS, and glibc succeeds. Measured against glibc 2.42:
///
///   sprofil(NULL, 0, NULL, 0)  -> 0, errno untouched
///   sprofil(NULL, 0, &tv,  0)  -> 0, tv = {0, 1000000 / __profile_frequency()}
///
/// The `tvp` arm is the one that bites a bare `return 0`: glibc reports the
/// sampling period there whatever `profcnt` says. The enable path (profcnt > 0)
/// is deliberately not exercised — glibc dereferences `profp` without checking
/// it and segfaults, so there is no host answer to compare against.
/// fl does not deliver samples yet either way; that gap is bd-br5a1b.
#[test]
fn sprofil_reports_the_sampling_period_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
        let host_result = host_sprofil(ptr::null_mut(), 0, ptr::null_mut(), 0);
        let host_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_result = sprofil(ptr::null_mut(), 0, ptr::null_mut(), 0);
        let fl_errno = errno_value();

        assert_eq!((fl_result, fl_errno), (host_result, host_errno));
        assert_eq!(
            (fl_result, fl_errno),
            (0, 0),
            "oracle said success; -1/ENOSYS here means sprofil is still a stub"
        );

        let sentinel = libc::timeval {
            tv_sec: -1,
            tv_usec: -1,
        };
        let mut host_tv = sentinel;
        let mut fl_tv = sentinel;

        assert_eq!(
            host_sprofil(ptr::null_mut(), 0, (&raw mut host_tv).cast(), 0),
            0
        );
        assert_eq!(sprofil(ptr::null_mut(), 0, (&raw mut fl_tv).cast(), 0), 0);

        assert_eq!(
            (fl_tv.tv_sec, fl_tv.tv_usec),
            (host_tv.tv_sec, host_tv.tv_usec),
            "sampling period written to tvp diverges from host"
        );
        assert_eq!(
            (fl_tv.tv_sec, fl_tv.tv_usec),
            (0, (1_000_000 / __profile_frequency()) as libc::suseconds_t),
            "period must be 1/__profile_frequency() seconds, not the sentinel"
        );
    }
}

#[test]
fn obsolete_kernel_accounting_stubs_match_host_enosys() {
    unsafe {
        *libc::__errno_location() = 0;
        let host_nfs_result = host_nfsservctl(0, ptr::null_mut(), ptr::null_mut());
        let host_nfs_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_nfs_result = nfsservctl(0, ptr::null_mut(), ptr::null_mut());
        let fl_nfs_errno = errno_value();

        assert_eq!(
            (fl_nfs_result, fl_nfs_errno),
            (host_nfs_result, host_nfs_errno)
        );
        assert_eq!((fl_nfs_result, fl_nfs_errno), (-1, libc::ENOSYS));

        *libc::__errno_location() = 0;
        let host_sysctl_result = host_sysctl(
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        let host_sysctl_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_sysctl_result = sysctl(
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
        );
        let fl_sysctl_errno = errno_value();

        assert_eq!(
            (fl_sysctl_result, fl_sysctl_errno),
            (host_sysctl_result, host_sysctl_errno)
        );
        assert_eq!((fl_sysctl_result, fl_sysctl_errno), (-1, libc::ENOSYS));
    }
}

#[test]
fn streams_compatibility_stubs_match_host_enosys() {
    let path = CString::new("/tmp/frankenlibc_stream_probe").unwrap();
    let mut flags = 0;
    let mut band = 0;

    unsafe {
        *libc::__errno_location() = 0;
        let host_fattach_result = host_fattach(0, path.as_ptr());
        let host_fattach_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_fattach_result = fattach(0, path.as_ptr());
        let fl_fattach_errno = errno_value();

        assert_eq!(
            (fl_fattach_result, fl_fattach_errno),
            (host_fattach_result, host_fattach_errno)
        );
        assert_eq!((fl_fattach_result, fl_fattach_errno), (-1, libc::ENOSYS));

        *libc::__errno_location() = 0;
        let host_fdetach_result = host_fdetach(path.as_ptr());
        let host_fdetach_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_fdetach_result = fdetach(path.as_ptr());
        let fl_fdetach_errno = errno_value();

        assert_eq!(
            (fl_fdetach_result, fl_fdetach_errno),
            (host_fdetach_result, host_fdetach_errno)
        );
        assert_eq!((fl_fdetach_result, fl_fdetach_errno), (-1, libc::ENOSYS));

        *libc::__errno_location() = 0;
        let host_getmsg_result = host_getmsg(0, ptr::null_mut(), ptr::null_mut(), &mut flags);
        let host_getmsg_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_getmsg_result = getmsg(0, ptr::null_mut(), ptr::null_mut(), &mut flags);
        let fl_getmsg_errno = errno_value();

        assert_eq!(
            (fl_getmsg_result, fl_getmsg_errno),
            (host_getmsg_result, host_getmsg_errno)
        );
        assert_eq!((fl_getmsg_result, fl_getmsg_errno), (-1, libc::ENOSYS));

        *libc::__errno_location() = 0;
        let host_getpmsg_result =
            host_getpmsg(0, ptr::null_mut(), ptr::null_mut(), &mut band, &mut flags);
        let host_getpmsg_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_getpmsg_result = getpmsg(0, ptr::null_mut(), ptr::null_mut(), &mut band, &mut flags);
        let fl_getpmsg_errno = errno_value();

        assert_eq!(
            (fl_getpmsg_result, fl_getpmsg_errno),
            (host_getpmsg_result, host_getpmsg_errno)
        );
        assert_eq!((fl_getpmsg_result, fl_getpmsg_errno), (-1, libc::ENOSYS));

        *libc::__errno_location() = 0;
        let host_putmsg_result = host_putmsg(0, ptr::null(), ptr::null(), 0);
        let host_putmsg_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_putmsg_result = putmsg(0, ptr::null(), ptr::null(), 0);
        let fl_putmsg_errno = errno_value();

        assert_eq!(
            (fl_putmsg_result, fl_putmsg_errno),
            (host_putmsg_result, host_putmsg_errno)
        );
        assert_eq!((fl_putmsg_result, fl_putmsg_errno), (-1, libc::ENOSYS));

        *libc::__errno_location() = 0;
        let host_putpmsg_result = host_putpmsg(0, ptr::null(), ptr::null(), 0, 0);
        let host_putpmsg_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_putpmsg_result = putpmsg(0, ptr::null(), ptr::null(), 0, 0);
        let fl_putpmsg_errno = errno_value();

        assert_eq!(
            (fl_putpmsg_result, fl_putpmsg_errno),
            (host_putpmsg_result, host_putpmsg_errno)
        );
        assert_eq!((fl_putpmsg_result, fl_putpmsg_errno), (-1, libc::ENOSYS));
    }
}

#[test]
fn isastream_matches_host_default_for_regular_and_invalid_fds() {
    // Linux has no STREAMS, so a VALID descriptor always answers 0 — but glibc
    // validates the descriptor first and an invalid one is EBADF, not 0. The
    // old expectation was a flat (0, 0) for BOTH fds, which encoded fl's bug
    // (it ignored `fd` entirely) as the contract. Measured on live glibc 2.42,
    // via dlvsym since isastream is compat-only:
    //   isastream(-1) -> -1, errno 9 (EBADF)
    //   isastream( 0) ->  0, errno 0
    //   isastream( 1) ->  0, errno 0
    // bd-86hcwh.
    for (fd, expected) in [(0, (0, 0)), (-1, (-1, libc::EBADF))] {
        unsafe {
            *libc::__errno_location() = 0;
            let host_result = host_isastream(fd);
            let host_errno = *libc::__errno_location();

            clear_errno();
            *libc::__errno_location() = 0;
            let fl_result = isastream(fd);
            let fl_errno = errno_value();

            assert_eq!(
                (fl_result, fl_errno),
                (host_result, host_errno),
                "isastream({fd}) should match host libc"
            );
            // Assert what the ORACLE produced as well: if fl and the host both
            // regressed to ignoring the descriptor, the equality above would
            // still hold, which is exactly how this went unnoticed.
            assert_eq!(
                (host_result, host_errno),
                expected,
                "isastream({fd}): glibc 2.42 was measured to give {expected:?}"
            );
        }
    }
}

#[test]
fn uselib_deprecated_syscall_matches_host_enosys() {
    let path = CString::new("/nonexistent/frankenlibc_uselib_probe.so").unwrap();

    unsafe {
        *libc::__errno_location() = 0;
        let host_result = host_uselib(path.as_ptr());
        let host_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_result = uselib(path.as_ptr());
        let fl_errno = errno_value();

        assert_eq!((fl_result, fl_errno), (host_result, host_errno));
        assert_eq!((fl_result, fl_errno), (-1, libc::ENOSYS));
    }
}

#[test]
fn sgtty_legacy_stubs_match_host_enosys() {
    let mut params = [0u8; 64];

    unsafe {
        *libc::__errno_location() = 0;
        let host_gtty_result = host_gtty(0, params.as_mut_ptr().cast());
        let host_gtty_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_gtty_result = gtty(0, params.as_mut_ptr().cast());
        let fl_gtty_errno = errno_value();

        assert_eq!(
            (fl_gtty_result, fl_gtty_errno),
            (host_gtty_result, host_gtty_errno)
        );
        assert_eq!((fl_gtty_result, fl_gtty_errno), (-1, libc::ENOSYS));

        *libc::__errno_location() = 0;
        let host_stty_result = host_stty(0, params.as_ptr().cast());
        let host_stty_errno = *libc::__errno_location();

        clear_errno();
        *libc::__errno_location() = 0;
        let fl_stty_result = stty(0, params.as_ptr().cast());
        let fl_stty_errno = errno_value();

        assert_eq!(
            (fl_stty_result, fl_stty_errno),
            (host_stty_result, host_stty_errno)
        );
        assert_eq!((fl_stty_result, fl_stty_errno), (-1, libc::ENOSYS));
    }
}

#[test]
fn vlimit_rejects_invalid_resources_like_host() {
    for resource in [LIM_NORAISE, -1, 999] {
        unsafe {
            *libc::__errno_location() = 0;
            let host_result = host_vlimit(resource, 0);
            let host_errno = *libc::__errno_location();

            clear_errno();
            *libc::__errno_location() = 0;
            let fl_result = vlimit(resource, 0);
            let fl_errno = errno_value();

            assert_eq!((fl_result, fl_errno), (host_result, host_errno));
            assert_eq!((fl_result, fl_errno), (-1, libc::EINVAL));
        }
    }
}

fn assert_core_vlimit_child(label: &str, use_host: bool, value: c_int, expected: libc::rlim_t) {
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed for {label}");

    if pid == 0 {
        unsafe {
            let result = if use_host {
                host_vlimit(LIM_CORE, value)
            } else {
                vlimit(LIM_CORE, value)
            };
            if result != 0 {
                libc::_exit(10);
            }
            let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
            if libc::getrlimit(libc::RLIMIT_CORE, limit.as_mut_ptr()) != 0 {
                libc::_exit(11);
            }
            let limit = limit.assume_init();
            if limit.rlim_cur != expected {
                libc::_exit(12);
            }
            libc::_exit(0);
        }
    }

    let mut status: c_int = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(
        libc::WIFEXITED(status),
        "{label} child did not exit normally"
    );
    assert_eq!(libc::WEXITSTATUS(status), 0, "{label} child failed");
}

#[test]
fn vlimit_sets_soft_limit_like_host_in_child() {
    assert_core_vlimit_child("host vlimit LIM_CORE zero", true, 0, 0);
    assert_core_vlimit_child("frankenlibc vlimit LIM_CORE zero", false, 0, 0);
}

// ===========================================================================
// DNS name validators
// ===========================================================================

#[test]
fn res_hnok_accepts_valid_hostnames() {
    for raw in ["example.com", "my-host.example.com", "localhost"] {
        let name = CString::new(raw).unwrap();
        let host = unsafe { host_res_hnok(name.as_ptr()) };
        let fl = unsafe { res_hnok(name.as_ptr()) };
        assert_eq!(fl, host, "res_hnok({raw})");
        assert_eq!(fl, 1, "res_hnok({raw}) expected acceptance");
    }
}

#[test]
fn res_hnok_rejects_invalid_hostnames() {
    // The premise "an underscore makes a hostname invalid" is WRONG for glibc's
    // res_hnok, and this arm used to assert it. Measured on live glibc 2.42:
    //
    //   res_hnok("bad_host.com")     = 1   underscore is ACCEPTED
    //   res_hnok("good.example.com") = 1
    //   res_hnok("bad host")         = 0   space
    //   res_hnok("-lead.com")        = 0   label starting with '-'
    //   res_hnok("a..b")             = 0   empty label
    //
    // res_hnok is deliberately lenient — it is a transport-level sanity check,
    // not an RFC-1123 validator. fl already agreed with the host on every one of
    // these; only the expectation was wrong, which is why this showed up the
    // moment the target was relit (bd-r71n1b) rather than as a real defect.
    // Corrected against measurement, not relaxed to whatever passed. bd-86hcwh.
    for (raw, expected) in [
        ("bad host", 0),
        ("-lead.com", 0),
        ("a..b", 0),
        ("bad_host.com", 1),
        ("good.example.com", 1),
    ] {
        let name = CString::new(raw).unwrap();
        let host = unsafe { host_res_hnok(name.as_ptr()) };
        let fl = unsafe { res_hnok(name.as_ptr()) };
        assert_eq!(fl, host, "res_hnok({raw}): fl and host disagree");
        // Assert what the ORACLE produced too: if both sides ever started
        // accepting everything, the equality above would still hold.
        assert_eq!(
            host, expected,
            "res_hnok({raw}): glibc 2.42 was measured to return {expected}"
        );
    }

    assert_eq!(unsafe { res_hnok(ptr::null()) }, 0);
}

#[test]
fn res_hnok_matches_host_label_boundaries() {
    for raw in [
        "",
        "-bad.example",
        "bad-.example",
        "example.com.",
        "two..dots",
    ] {
        let name = CString::new(raw).unwrap();
        let host = unsafe { host_res_hnok(name.as_ptr()) };
        let fl = unsafe { res_hnok(name.as_ptr()) };
        assert_eq!(fl, host, "res_hnok({raw:?})");
    }
}

#[test]
fn res_dnok_accepts_underscores() {
    for raw in ["_sip._tcp.example.com", "example.com"] {
        let name = CString::new(raw).unwrap();
        let host = unsafe { host_res_dnok(name.as_ptr()) };
        let fl = unsafe { res_dnok(name.as_ptr()) };
        assert_eq!(fl, host, "res_dnok({raw})");
        assert_eq!(fl, 1, "res_dnok({raw}) expected acceptance");
    }
}

#[test]
fn res_dnok_matches_host_empty_label_rejections() {
    for raw in ["two..dots", "bad name"] {
        let name = CString::new(raw).unwrap();
        let host = unsafe { host_res_dnok(name.as_ptr()) };
        let fl = unsafe { res_dnok(name.as_ptr()) };
        assert_eq!(fl, host, "res_dnok({raw:?})");
    }
}

#[test]
fn res_mailok_matches_host_mailbox_labels() {
    for raw in [
        "user.example.com",
        "user+tag.example.com",
        "user@example.com",
        "bad name",
    ] {
        let name = CString::new(raw).unwrap();
        let host = unsafe { host_res_mailok(name.as_ptr()) };
        let fl = unsafe { res_mailok(name.as_ptr()) };
        assert_eq!(fl, host, "res_mailok({raw})");
    }
}

#[test]
fn res_ownok_matches_host_owner_names() {
    for raw in [
        "_srv.example.com",
        "example.com",
        "user@example.com",
        "bad name",
    ] {
        let name = CString::new(raw).unwrap();
        let host = unsafe { host_res_ownok(name.as_ptr()) };
        let fl = unsafe { res_ownok(name.as_ptr()) };
        assert_eq!(fl, host, "res_ownok({raw})");
    }
}

// ===========================================================================
// gconv shims over native iconv
// ===========================================================================

/// glibc's `struct gconv_spec` (>= 2.32).
#[repr(C)]
struct GconvSpec {
    fromcode: *mut c_char,
    tocode: *mut c_char,
    translit: bool,
    ignore: bool,
}

fn empty_gconv_spec() -> GconvSpec {
    GconvSpec {
        fromcode: ptr::null_mut(),
        tocode: ptr::null_mut(),
        translit: false,
        ignore: false,
    }
}

#[test]
fn gconv_spec_parses_suffixes_and_opens_like_glibc() {
    // iconv(1) calls __gconv_create_spec(&spec, from, to) then
    // __gconv_open(&spec, &cd, 0) and passes cd to iconv()/iconv_close().
    let from = CString::new("UTF-8").unwrap();
    let to = CString::new("utf-16le//translit,IGNORE").unwrap();
    let mut spec = empty_gconv_spec();
    let spec_ptr: *mut c_void = (&mut spec as *mut GconvSpec).cast();
    let ret = unsafe { __gconv_create_spec(spec_ptr, from.as_ptr(), to.as_ptr()) };
    assert_eq!(ret, spec_ptr);
    assert_eq!(
        unsafe { CStr::from_ptr(spec.fromcode) }.to_bytes(),
        b"UTF-8"
    );
    assert_eq!(
        unsafe { CStr::from_ptr(spec.tocode) }.to_bytes(),
        b"utf-16le"
    );
    assert!(spec.translit && spec.ignore);

    let mut handle = ptr::null_mut();
    assert_eq!(unsafe { __gconv_open(spec_ptr, &mut handle, 0) }, 0);
    assert!(!handle.is_null());
    unsafe { __gconv_destroy_spec(spec_ptr) };
    assert!(spec.fromcode.is_null() && spec.tocode.is_null());
    assert_eq!(unsafe { __gconv_close(handle) }, 0);
}

#[test]
fn gconv_open_unsupported_codec_returns_noconv() {
    let from = CString::new("UTF-8").unwrap();
    let to = CString::new("NO-SUCH-CODESET").unwrap();
    let mut spec = empty_gconv_spec();
    let spec_ptr: *mut c_void = (&mut spec as *mut GconvSpec).cast();
    assert_eq!(
        unsafe { __gconv_create_spec(spec_ptr, from.as_ptr(), to.as_ptr()) },
        spec_ptr
    );
    let mut handle = ptr::null_mut();
    // glibc's __GCONV_NOCONV is 1.
    assert_eq!(unsafe { __gconv_open(spec_ptr, &mut handle, 0) }, 1);
    assert!(handle.is_null());
    unsafe { __gconv_destroy_spec(spec_ptr) };
}

#[test]
fn gconv_close_rejects_null_handle() {
    // __GCONV_NOCONV (glibc itself would dereference the null handle).
    assert_eq!(unsafe { __gconv_close(ptr::null_mut()) }, 1);
}

#[test]
fn gconv_create_spec_null_arguments_return_null() {
    let name = CString::new("UTF-8").unwrap();
    let mut spec = empty_gconv_spec();
    let spec_ptr: *mut c_void = (&mut spec as *mut GconvSpec).cast();
    assert!(
        unsafe { __gconv_create_spec(ptr::null_mut(), name.as_ptr(), name.as_ptr()) }.is_null()
    );
    assert!(unsafe { __gconv_create_spec(spec_ptr, ptr::null(), name.as_ptr()) }.is_null());
}

#[test]
fn gconv_destroy_spec_null_is_safe_noop() {
    unsafe { __gconv_destroy_spec(ptr::null_mut()) };
}

// ---------------------------------------------------------------------------
// __gconv_get_* database accessors
// ---------------------------------------------------------------------------

#[test]
fn gconv_get_alias_db_returns_null() {
    assert!(unsafe { __gconv_get_alias_db() }.is_null());
}

#[test]
fn gconv_get_cache_maps_the_system_cache() {
    // iconv -l reads charset names straight from this mapping.
    let cache = unsafe { __gconv_get_cache() };
    let present = [
        "/usr/lib/x86_64-linux-gnu/gconv/gconv-modules.cache",
        "/usr/lib64/gconv/gconv-modules.cache",
        "/usr/lib/gconv/gconv-modules.cache",
    ]
    .iter()
    .any(|p| std::path::Path::new(p).exists());
    if !present || std::env::var_os("GCONV_PATH").is_some() {
        assert!(cache.is_null());
        return;
    }
    assert!(!cache.is_null());
    let magic = unsafe { cache.cast::<u32>().read() };
    assert_eq!(magic, 0x2001_0324, "GCONVCACHE_MAGIC");
}

#[test]
fn gconv_get_modules_db_returns_null() {
    assert!(unsafe { __gconv_get_modules_db() }.is_null());
}

// ---------------------------------------------------------------------------
// __gconv — conversion step — native safe-default tests
// ---------------------------------------------------------------------------

#[test]
fn gconv_step_returns_noconv_and_zeroes_written() {
    let mut written: usize = 42;
    let rc = unsafe {
        __gconv(
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut written,
        )
    };
    assert_eq!(rc, 1); // glibc __GCONV_NOCONV
    assert_eq!(written, 0, "irreversible count should be zeroed");
}

#[test]
fn gconv_step_null_written_ptr_does_not_crash() {
    let rc = unsafe {
        __gconv(
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert_eq!(rc, 1); // glibc __GCONV_NOCONV
}

#[test]
fn gconv_owned_handle_converts_latin1_to_utf8() {
    use frankenlibc_abi::glibc_internal_abi::{
        __gconv_close, __gconv_create_spec, __gconv_destroy_spec, __gconv_open,
    };
    let from = CString::new("ISO-8859-1").unwrap();
    let to = CString::new("UTF-8").unwrap();
    let mut spec = [0u64; 4];
    let created =
        unsafe { __gconv_create_spec(spec.as_mut_ptr().cast(), from.as_ptr(), to.as_ptr()) };
    assert!(!created.is_null());
    let mut handle: *mut c_void = ptr::null_mut();
    let open_rc = unsafe { __gconv_open(spec.as_mut_ptr().cast(), &mut handle, 0) };
    unsafe { __gconv_destroy_spec(spec.as_mut_ptr().cast()) };
    assert_eq!(open_rc, 0);
    assert!(!handle.is_null());

    let input: [u8; 4] = [b'c', b'a', b'f', 0xe9]; // "café" in ISO-8859-1
    let mut in_ptr: *const c_void = input.as_ptr().cast();
    let in_end: *const c_void = unsafe { input.as_ptr().add(input.len()) }.cast();
    let mut output = [0u8; 16];
    let mut out_ptr: *mut c_void = output.as_mut_ptr().cast();
    let out_end: *mut c_void = unsafe { output.as_mut_ptr().add(output.len()) }.cast();
    let mut irreversible: usize = 99;
    let rc = unsafe {
        __gconv(
            handle,
            &mut in_ptr,
            in_end,
            &mut out_ptr,
            out_end,
            &mut irreversible,
        )
    };
    assert_eq!(rc, 0); // __GCONV_OK
    assert_eq!(irreversible, 0);
    assert_eq!(in_ptr, in_end);
    let written = (out_ptr as usize) - (output.as_ptr() as usize);
    assert_eq!(&output[..written], "café".as_bytes());
    assert_eq!(unsafe { __gconv_close(handle) }, 0);
}

// ---------------------------------------------------------------------------
// __gconv_transliterate — native safe-default tests
// ---------------------------------------------------------------------------

#[test]
fn gconv_transliterate_returns_noconv() {
    let rc = unsafe {
        __gconv_transliterate(
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert_eq!(rc, 1); // glibc __GCONV_NOCONV
}

// ===========================================================================
// parse_printf_format
// ===========================================================================

// Values from GNU printf.h, independently checked by the live C fixture.
const PA_INT: i32 = 0;
const PA_CHAR: i32 = 1;
const PA_STRING: i32 = 3;
const PA_POINTER: i32 = 5;
const PA_DOUBLE: i32 = 7;
const PA_FLAG_LONG: i32 = 0x200;

#[test]
fn parse_printf_format_simple_types() {
    let fmt = CString::new("%d %s %f %p").unwrap();
    let mut types = [0i32; 8];
    let count = unsafe { parse_printf_format(fmt.as_ptr(), 8, types.as_mut_ptr()) };
    assert_eq!(count, 4);
    assert_eq!(types[0], PA_INT);
    assert_eq!(types[1], PA_STRING);
    assert_eq!(types[2], PA_DOUBLE);
    assert_eq!(types[3], PA_POINTER);
}

#[test]
fn parse_printf_format_length_modifiers() {
    let fmt = CString::new("%ld %lld %hd %c").unwrap();
    let mut types = [0i32; 8];
    let count = unsafe { parse_printf_format(fmt.as_ptr(), 8, types.as_mut_ptr()) };
    assert_eq!(count, 4);
    assert_eq!(types[0], PA_INT | PA_FLAG_LONG);
    assert_eq!(types[1], PA_INT | PA_FLAG_LONG); // LP64: long == long long representation
    assert_eq!(types[2], PA_INT | 0x400); // PA_FLAG_SHORT
    assert_eq!(types[3], PA_CHAR);
}

#[test]
fn parse_printf_format_star_width_and_precision() {
    let fmt = CString::new("%*.*f").unwrap();
    let mut types = [0i32; 8];
    let count = unsafe { parse_printf_format(fmt.as_ptr(), 8, types.as_mut_ptr()) };
    // star width → int, star precision → int, then double
    assert_eq!(count, 3);
    assert_eq!(types[0], PA_INT);
    assert_eq!(types[1], PA_INT);
    assert_eq!(types[2], PA_DOUBLE);
}

#[test]
fn parse_printf_format_percent_literal_not_counted() {
    let fmt = CString::new("100%% done %d").unwrap();
    let mut types = [0i32; 8];
    let count = unsafe { parse_printf_format(fmt.as_ptr(), 8, types.as_mut_ptr()) };
    assert_eq!(count, 1);
    assert_eq!(types[0], PA_INT);
}

#[test]
fn parse_printf_format_null_argtypes_just_counts() {
    let fmt = CString::new("%d %s %f").unwrap();
    let count = unsafe { parse_printf_format(fmt.as_ptr(), 0, ptr::null_mut()) };
    assert_eq!(count, 3);
}

#[test]
fn parse_printf_format_null_fmt_returns_zero() {
    let count = unsafe { parse_printf_format(ptr::null(), 0, ptr::null_mut()) };
    assert_eq!(count, 0);
}

#[test]
fn parse_printf_format_positional_slots_and_write_bounds() {
    let fmt = CString::new("%3$*2$.*1$f %5$s %m %% %Q").unwrap();
    let mut types = [-77; 7];
    assert_eq!(
        unsafe { parse_printf_format(fmt.as_ptr(), 3, types.as_mut_ptr()) },
        5
    );
    assert_eq!(types, [PA_INT, PA_INT, PA_DOUBLE, -77, -77, -77, -77]);
    assert_eq!(
        unsafe { parse_printf_format(fmt.as_ptr(), 7, types.as_mut_ptr()) },
        5
    );
    assert_eq!(types, [PA_INT, PA_INT, PA_DOUBLE, -77, PA_STRING, -77, -77]);
}

#[test]
fn parse_printf_format_wide_aliases_and_count_pointers() {
    let fmt = CString::new("%lc %C %ls %S %hhn %lln %Lf %hhd").unwrap();
    let mut types = [-77; 8];
    assert_eq!(
        unsafe { parse_printf_format(fmt.as_ptr(), 8, types.as_mut_ptr()) },
        8
    );
    assert_eq!(
        types,
        [PA_CHAR, 2, PA_STRING, 4, 0x800, 0x800, 263, PA_CHAR]
    );
}

#[test]
fn parse_printf_format_no_value_positions_preserve_holes() {
    let fmt = CString::new("%5$Q %3$m %2$%").unwrap();
    let mut types = [-77; 5];
    assert_eq!(
        unsafe { parse_printf_format(fmt.as_ptr(), 5, types.as_mut_ptr()) },
        5
    );
    assert_eq!(types, [-77; 5]);
    let overflow = CString::new("%2147483648$d").unwrap();
    assert_eq!(
        unsafe { parse_printf_format(overflow.as_ptr(), 1, types.as_mut_ptr()) },
        1
    );
    assert_eq!(types, [PA_INT, -77, -77, -77, -77]);
}

// ===========================================================================
// Reserved-port search and unsupported-family contracts
// ===========================================================================

#[test]
fn reserved_port_candidates_cover_every_port_from_every_seed() {
    let expected: std::collections::BTreeSet<u16> = (512..=1023).collect();
    for seed in 512..=1023 {
        let ports: Vec<_> = frankenlibc_core::socket::reserved_port_candidates(seed).collect();
        assert_eq!(ports.len(), 512, "seed {seed}");
        assert_eq!(ports.first().copied(), Some(seed as u16));
        assert_eq!(
            ports
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>(),
            expected
        );
        for adjacent in ports.windows(2) {
            if adjacent[0] == 512 {
                assert_eq!(adjacent[1], 1023);
            } else {
                assert_eq!(adjacent[1] + 1, adjacent[0]);
            }
        }
    }
}

#[test]
fn reserved_port_rejects_noninternet_families() {
    for family in [libc::AF_UNSPEC, libc::AF_UNIX, libc::AF_NETLINK, 65535] {
        let mut port = 512;
        // SAFETY: port is a live writable int; errno belongs to this thread.
        let (result, error) = unsafe {
            *__errno_location() = 0;
            let result = rresvport_af(&mut port, family as libc::sa_family_t);
            (result, *__errno_location())
        };
        assert_eq!(result, -1, "family {family}");
        assert_eq!(error, libc::EAFNOSUPPORT, "family {family}");
        assert_eq!(port, 512);
    }
}

// ===========================================================================
// Security deny stubs: rcmd/rexec/ruserok/iruserok/ruserpass
// ===========================================================================

#[test]
fn iruserok_always_denies() {
    let user = CString::new("root").unwrap();
    let ruser = CString::new("attacker").unwrap();
    let result = unsafe { iruserok(0x7f000001, 0, ruser.as_ptr(), user.as_ptr()) };
    assert_eq!(result, -1, "iruserok should deny all .rhosts auth");
}

#[test]
fn iruserok_af_always_denies() {
    let user = CString::new("root").unwrap();
    let ruser = CString::new("attacker").unwrap();
    let addr: u32 = 0x7f000001;
    let result = unsafe {
        iruserok_af(
            &addr as *const u32 as *const std::ffi::c_void,
            0,
            ruser.as_ptr(),
            user.as_ptr(),
            libc::AF_INET,
        )
    };
    assert_eq!(result, -1);
}

#[test]
fn ruserok_always_denies() {
    let host = CString::new("attacker.example.com").unwrap();
    let user = CString::new("root").unwrap();
    let ruser = CString::new("attacker").unwrap();
    let result = unsafe { ruserok(host.as_ptr(), 0, ruser.as_ptr(), user.as_ptr()) };
    assert_eq!(result, -1);
}

#[test]
fn ruserok_af_always_denies() {
    let host = CString::new("attacker.example.com").unwrap();
    let user = CString::new("root").unwrap();
    let ruser = CString::new("attacker").unwrap();
    let result = unsafe {
        ruserok_af(
            host.as_ptr(),
            0,
            ruser.as_ptr(),
            user.as_ptr(),
            libc::AF_INET,
        )
    };
    assert_eq!(result, -1);
}

#[test]
fn rcmd_returns_enosys() {
    let host = CString::new("target.example.com").unwrap();
    let mut host_ptr = host.as_ptr() as *mut libc::c_char;
    let user = CString::new("user").unwrap();
    let cmd = CString::new("id").unwrap();
    let result = unsafe {
        rcmd(
            &mut host_ptr,
            514,
            user.as_ptr(),
            user.as_ptr(),
            cmd.as_ptr(),
            ptr::null_mut(),
        )
    };
    assert_eq!(result, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::ENOSYS);
}

#[test]
fn rcmd_af_returns_enosys() {
    let host = CString::new("target.example.com").unwrap();
    let mut host_ptr = host.as_ptr() as *mut libc::c_char;
    let user = CString::new("user").unwrap();
    let cmd = CString::new("id").unwrap();
    let result = unsafe {
        rcmd_af(
            &mut host_ptr,
            514,
            user.as_ptr(),
            user.as_ptr(),
            cmd.as_ptr(),
            ptr::null_mut(),
            libc::AF_INET,
        )
    };
    assert_eq!(result, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::ENOSYS);
}

#[test]
fn rexec_returns_enosys() {
    let host = CString::new("target.example.com").unwrap();
    let mut host_ptr = host.as_ptr() as *mut libc::c_char;
    let user = CString::new("user").unwrap();
    let pass = CString::new("pass").unwrap();
    let cmd = CString::new("id").unwrap();
    let result = unsafe {
        rexec(
            &mut host_ptr,
            512,
            user.as_ptr(),
            pass.as_ptr(),
            cmd.as_ptr(),
            ptr::null_mut(),
        )
    };
    assert_eq!(result, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::ENOSYS);
}

#[test]
fn rexec_af_returns_enosys() {
    let host = CString::new("target.example.com").unwrap();
    let mut host_ptr = host.as_ptr() as *mut libc::c_char;
    let user = CString::new("user").unwrap();
    let pass = CString::new("pass").unwrap();
    let cmd = CString::new("id").unwrap();
    let result = unsafe {
        rexec_af(
            &mut host_ptr,
            512,
            user.as_ptr(),
            pass.as_ptr(),
            cmd.as_ptr(),
            ptr::null_mut(),
            libc::AF_INET,
        )
    };
    assert_eq!(result, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::ENOSYS);
}

#[test]
fn ruserpass_returns_error_with_null_credentials() {
    let host = CString::new("example.com").unwrap();
    let mut name_ptr: *const libc::c_char = ptr::null();
    let mut pass_ptr: *const libc::c_char = ptr::null();
    let result = unsafe { ruserpass(host.as_ptr(), &mut name_ptr, &mut pass_ptr) };
    assert_eq!(result, -1);
    assert!(name_ptr.is_null(), "ruserpass should not set name");
    assert!(pass_ptr.is_null(), "ruserpass should not set pass");
}

// ===========================================================================
// ns_name_* DNS wire format (7 symbols)
// ===========================================================================

// Helper: build wire-format labels from dotted name (for test setup).
fn make_wire_name(dotted: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let parts: Vec<&str> = if dotted.is_empty() {
        vec![]
    } else {
        dotted.split('.').collect()
    };
    for label in &parts {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0); // root terminator
    out
}

unsafe fn malloc_unterminated(bytes: &[u8]) -> *mut c_char {
    let raw = unsafe { frankenlibc_abi::malloc_abi::malloc(bytes.len()) }.cast::<u8>();
    assert!(!raw.is_null());
    let usable = unsafe { frankenlibc_abi::malloc_abi::malloc_usable_size(raw.cast()) };
    unsafe { std::ptr::write_bytes(raw, 0x7f, usable.max(bytes.len())) };
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), raw, bytes.len()) };
    raw.cast()
}

unsafe fn malloc_unterminated_wide(wchars: &[libc::wchar_t]) -> *mut libc::wchar_t {
    let bytes = std::mem::size_of_val(wchars);
    let raw = unsafe { frankenlibc_abi::malloc_abi::malloc(bytes) }.cast::<u8>();
    assert!(!raw.is_null());
    let usable = unsafe { frankenlibc_abi::malloc_abi::malloc_usable_size(raw.cast()) };
    unsafe { std::ptr::write_bytes(raw, 0x7f, usable.max(bytes)) };
    unsafe { std::ptr::copy_nonoverlapping(wchars.as_ptr(), raw.cast(), wchars.len()) };
    raw.cast()
}

unsafe fn malloc_tracked_zeroed_bytes(len: usize) -> *mut c_void {
    assert!(len > 0);
    let raw = unsafe { frankenlibc_abi::malloc_abi::malloc(len) };
    assert!(!raw.is_null());
    unsafe { std::ptr::write_bytes(raw.cast::<u8>(), 0, len) };
    raw
}

fn clear_errno() {
    unsafe { *__errno_location() = 0 };
}

fn errno_value() -> c_int {
    unsafe { *__errno_location() }
}

fn pipe_with_payload(payload: &[u8]) -> [c_int; 2] {
    let mut fds = [-1, -1];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    assert_eq!(
        unsafe { libc::write(fds[1], payload.as_ptr().cast(), payload.len()) },
        payload.len() as isize,
    );
    fds
}

fn memfd_with_payload(payload: &[u8]) -> c_int {
    let name = CString::new("frankenlibc-internal-pread").unwrap();
    let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), 0) as c_int };
    assert!(fd >= 0, "memfd_create failed with errno {}", errno_value());
    assert_eq!(
        unsafe { libc::write(fd, payload.as_ptr().cast(), payload.len()) },
        payload.len() as isize,
    );
    fd
}

#[test]
fn strl_chk_bounds_tracked_unterminated_source() {
    unsafe {
        let src = malloc_unterminated(b"ABC");
        let mut copied = [0 as c_char; 2];
        let copied_len = __strlcpy_chk(copied.as_mut_ptr(), src, copied.len(), copied.len());
        assert_eq!(copied_len, 3);
        assert_eq!(copied[0] as u8, b'A');
        assert_eq!(copied[1], 0);

        let mut appended = [0 as c_char; 3];
        appended[0] = b'X' as c_char;
        appended[1] = 0;
        let appended_len =
            __strlcat_chk(appended.as_mut_ptr(), src, appended.len(), appended.len());
        assert_eq!(appended_len, 4);
        assert_eq!(appended[0] as u8, b'X');
        assert_eq!(appended[1] as u8, b'A');
        assert_eq!(appended[2], 0);

        frankenlibc_abi::malloc_abi::free(src.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn internal_read_rejects_tracked_short_output_buffer() {
    let fds = pipe_with_payload(b"read");
    unsafe {
        let raw = malloc_tracked_zeroed_bytes(1);
        clear_errno();
        let n = __read(fds[0], raw, 4);
        assert_eq!(n, -1);
        assert_eq!(errno_value(), libc::EFAULT);
        assert_eq!(raw.cast::<u8>().read(), 0);
        frankenlibc_abi::malloc_abi::free(raw);
        libc::close(fds[0]);
        libc::close(fds[1]);
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn internal_read_nocancel_rejects_tracked_short_output_buffer() {
    let fds = pipe_with_payload(b"read");
    unsafe {
        let raw = malloc_tracked_zeroed_bytes(1);
        clear_errno();
        let n = __read_nocancel(fds[0], raw, 4);
        assert_eq!(n, -1);
        assert_eq!(errno_value(), libc::EFAULT);
        assert_eq!(raw.cast::<u8>().read(), 0);
        frankenlibc_abi::malloc_abi::free(raw);
        libc::close(fds[0]);
        libc::close(fds[1]);
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn internal_pread64_rejects_tracked_short_output_buffer() {
    let fd = memfd_with_payload(b"pread");
    unsafe {
        let raw = malloc_tracked_zeroed_bytes(1);
        clear_errno();
        let n = __pread64(fd, raw, 5, 0);
        assert_eq!(n, -1);
        assert_eq!(errno_value(), libc::EFAULT);
        assert_eq!(raw.cast::<u8>().read(), 0);
        frankenlibc_abi::malloc_abi::free(raw);
        libc::close(fd);
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn internal_pread64_nocancel_rejects_tracked_short_output_buffer() {
    let fd = memfd_with_payload(b"pread");
    unsafe {
        let raw = malloc_tracked_zeroed_bytes(1);
        clear_errno();
        let n = __pread64_nocancel(fd, raw, 5, 0);
        assert_eq!(n, -1);
        assert_eq!(errno_value(), libc::EFAULT);
        assert_eq!(raw.cast::<u8>().read(), 0);
        frankenlibc_abi::malloc_abi::free(raw);
        libc::close(fd);
    }
}

#[test]
fn wcsl_chk_bounds_tracked_unterminated_source() {
    unsafe {
        let src = malloc_unterminated_wide(&[
            b'A' as libc::wchar_t,
            b'B' as libc::wchar_t,
            b'C' as libc::wchar_t,
        ]);
        let mut copied = [0 as libc::wchar_t; 2];
        let copied_len = __wcslcpy_chk(copied.as_mut_ptr(), src, copied.len(), copied.len());
        assert_eq!(copied_len, 3);
        assert_eq!(copied[0], b'A' as libc::wchar_t);
        assert_eq!(copied[1], 0);

        let mut appended = [0 as libc::wchar_t; 3];
        appended[0] = b'X' as libc::wchar_t;
        appended[1] = 0;
        let appended_len =
            __wcslcat_chk(appended.as_mut_ptr(), src, appended.len(), appended.len());
        assert_eq!(appended_len, 4);
        assert_eq!(appended[0], b'X' as libc::wchar_t);
        assert_eq!(appended[1], b'A' as libc::wchar_t);
        assert_eq!(appended[2], 0);

        frankenlibc_abi::malloc_abi::free(src.cast());
    }
}

#[test]
fn wcpcpy_chk_copies_and_returns_end_pointer() {
    let src = [
        b'A' as libc::wchar_t,
        b'B' as libc::wchar_t,
        0 as libc::wchar_t,
    ];
    let mut dst = [0 as libc::wchar_t; 3];
    let end = unsafe { __wcpcpy_chk(dst.as_mut_ptr(), src.as_ptr(), dst.len()) };
    assert_eq!(dst, src);
    assert_eq!(end, unsafe { dst.as_mut_ptr().add(2) });
}

#[test]
fn wcswcs_finds_substring() {
    let hay = [
        b'A' as libc::wchar_t,
        b'B' as libc::wchar_t,
        b'C' as libc::wchar_t,
        0 as libc::wchar_t,
    ];
    let needle = [
        b'B' as libc::wchar_t,
        b'C' as libc::wchar_t,
        0 as libc::wchar_t,
    ];
    let found = unsafe { wcswcs(hay.as_ptr(), needle.as_ptr()) };
    assert_eq!(found, unsafe { hay.as_ptr().add(1) as *mut libc::wchar_t });
}

#[test]
fn wcswcs_bounds_tracked_unterminated_inputs() {
    unsafe {
        let hay = malloc_unterminated_wide(&[
            b'A' as libc::wchar_t,
            b'B' as libc::wchar_t,
            b'C' as libc::wchar_t,
        ]);
        let missing = [b'Z' as libc::wchar_t, 0 as libc::wchar_t];
        assert!(wcswcs(hay, missing.as_ptr()).is_null());

        let terminated_hay = [
            b'A' as libc::wchar_t,
            b'B' as libc::wchar_t,
            b'C' as libc::wchar_t,
            0 as libc::wchar_t,
        ];
        let unterminated_needle = malloc_unterminated_wide(&[b'B' as libc::wchar_t]);
        assert!(wcswcs(terminated_hay.as_ptr(), unterminated_needle).is_null());

        frankenlibc_abi::malloc_abi::free(hay.cast());
        frankenlibc_abi::malloc_abi::free(unterminated_needle.cast());
    }
}

#[test]
fn ns_name_pton_encodes_domain_to_wire() {
    let name = CString::new("example.com").unwrap();
    let mut buf = [0u8; 64];
    let ret = unsafe { ns_name_pton(name.as_ptr(), buf.as_mut_ptr() as *mut _, buf.len()) };
    // glibc/BIND ns_name_pton returns 0 (not fully qualified: no trailing dot)
    // or 1 (fully qualified) — NOT the wire byte count.
    assert_eq!(
        ret, 0,
        "ns_name_pton(\"example.com\") should report not-FQDN"
    );
    // Expected wire: \x07example\x03com\x00
    assert_eq!(buf[0], 7); // "example" length
    assert_eq!(&buf[1..8], b"example");
    assert_eq!(buf[8], 3); // "com" length
    assert_eq!(&buf[9..12], b"com");
    assert_eq!(buf[12], 0); // root terminator
    // A fully-qualified name (trailing dot) reports 1.
    let fq = CString::new("example.com.").unwrap();
    let mut fqbuf = [0u8; 64];
    let fqret = unsafe { ns_name_pton(fq.as_ptr(), fqbuf.as_mut_ptr() as *mut _, fqbuf.len()) };
    assert_eq!(
        fqret, 1,
        "ns_name_pton(\"example.com.\") should report FQDN"
    );
}

#[test]
fn ns_name_pton_handles_root_domain() {
    let name = CString::new(".").unwrap();
    let mut buf = [0u8; 4];
    let ret = unsafe { ns_name_pton(name.as_ptr(), buf.as_mut_ptr() as *mut _, buf.len()) };
    assert_eq!(ret, 1);
    assert_eq!(buf[0], 0); // Just root terminator.
}

#[test]
fn ns_name_pton_null_returns_error() {
    let ret = unsafe { ns_name_pton(ptr::null(), ptr::null_mut(), 0) };
    assert_eq!(ret, -1);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn resolver_name_functions_reject_tracked_unterminated_names() {
    let name = b"unterminated.example";

    unsafe {
        let raw = malloc_unterminated(name);
        assert_eq!(res_hnok(raw), 0);
        assert_eq!(res_dnok(raw), 0);
        assert_eq!(res_mailok(raw), 0);

        let mut wire = [0u8; 64];
        assert_eq!(ns_name_pton(raw, wire.as_mut_ptr().cast(), wire.len()), -1);
        assert_eq!(__ns_name_pton(raw, wire.as_mut_ptr(), wire.len()), -1);

        let mut packet = [0u8; 512];
        *__errno_location() = 0;
        let query_len = __res_mkquery(
            0,
            raw,
            1,
            1,
            ptr::null(),
            0,
            ptr::null(),
            packet.as_mut_ptr().cast(),
            packet.len() as i32,
        );
        let err = *__errno_location();
        frankenlibc_abi::malloc_abi::free(raw.cast());

        assert_eq!(query_len, -1);
        assert_eq!(err, libc::EINVAL);
    }
}

#[test]
fn resolver_output_functions_cap_tracked_short_buffers() {
    let name = CString::new("example.com").unwrap();
    let wire = make_wire_name("example.com");

    unsafe {
        let raw = malloc_tracked_zeroed_bytes(2);

        clear_errno();
        assert_eq!(ns_name_pton(name.as_ptr(), raw, 64), -1);
        assert_eq!(errno_value(), libc::EMSGSIZE);

        clear_errno();
        assert_eq!(__ns_name_pton(name.as_ptr(), raw.cast(), 64), -1);
        assert_eq!(errno_value(), libc::EMSGSIZE);

        clear_errno();
        assert_eq!(
            ns_name_ntop(wire.as_ptr().cast(), raw.cast::<c_char>(), 64),
            -1
        );
        assert_eq!(errno_value(), libc::EMSGSIZE);

        clear_errno();
        assert_eq!(__ns_name_ntop(wire.as_ptr(), raw.cast::<c_char>(), 64), -1);
        assert_eq!(errno_value(), libc::EMSGSIZE);

        clear_errno();
        assert_eq!(
            ns_name_pack(
                wire.as_ptr().cast(),
                raw,
                64,
                ptr::null_mut(),
                ptr::null_mut(),
            ),
            -1
        );

        clear_errno();
        assert_eq!(
            __ns_name_pack(wire.as_ptr(), raw.cast(), 64, ptr::null_mut(), ptr::null(),),
            -1
        );
        assert_eq!(errno_value(), libc::EMSGSIZE);

        std::ptr::write_bytes(raw.cast::<u8>(), 0, 2);
        clear_errno();
        let query_len = __res_mkquery(
            0,
            name.as_ptr(),
            1,
            1,
            ptr::null(),
            0,
            ptr::null(),
            raw,
            512,
        );
        assert_eq!(query_len, -1);
        assert_eq!(raw.cast::<u8>().read(), 0);

        frankenlibc_abi::malloc_abi::free(raw);
    }
}

#[test]
fn resolver_wire_input_functions_bound_tracked_names() {
    unsafe {
        let root = malloc_tracked_zeroed_bytes(1).cast::<u8>();
        *root = 0;

        let mut text = [0u8; 8];
        // glibc ns_name_ntop returns the byte count INCLUDING the NUL: root
        // renders "." (1 char) + NUL => 2.
        assert_eq!(
            ns_name_ntop(root.cast(), text.as_mut_ptr().cast(), text.len()),
            2
        );
        let rendered = std::ffi::CStr::from_ptr(text.as_ptr().cast());
        assert_eq!(rendered.to_bytes(), b".");

        let mut internal_text = [0u8; 8];
        assert_eq!(
            __ns_name_ntop(root, internal_text.as_mut_ptr().cast(), internal_text.len()),
            2
        );
        let rendered = std::ffi::CStr::from_ptr(internal_text.as_ptr().cast());
        assert_eq!(rendered.to_bytes(), b".");

        let mut packed = [0x7eu8; 4];
        assert_eq!(
            ns_name_pack(
                root.cast(),
                packed.as_mut_ptr().cast(),
                packed.len() as c_int,
                ptr::null_mut(),
                ptr::null_mut(),
            ),
            1
        );
        assert_eq!(packed[0], 0);
        assert_eq!(packed[1], 0x7e);

        let mut internal_packed = [0x7eu8; 4];
        assert_eq!(
            __ns_name_pack(
                root,
                internal_packed.as_mut_ptr(),
                internal_packed.len() as c_int,
                ptr::null_mut(),
                ptr::null(),
            ),
            1
        );
        assert_eq!(internal_packed[0], 0);
        assert_eq!(internal_packed[1], 0x7e);

        *root = 3;
        assert_eq!(
            ns_name_ntop(root.cast(), text.as_mut_ptr().cast(), text.len()),
            -1
        );
        clear_errno();
        assert_eq!(
            __ns_name_ntop(root, internal_text.as_mut_ptr().cast(), internal_text.len()),
            -1
        );
        assert_eq!(errno_value(), libc::EMSGSIZE);
        assert_eq!(
            ns_name_pack(
                root.cast(),
                packed.as_mut_ptr().cast(),
                packed.len() as c_int,
                ptr::null_mut(),
                ptr::null_mut(),
            ),
            -1
        );
        clear_errno();
        assert_eq!(
            __ns_name_pack(
                root,
                internal_packed.as_mut_ptr(),
                internal_packed.len() as c_int,
                ptr::null_mut(),
                ptr::null(),
            ),
            -1
        );
        assert_eq!(errno_value(), libc::EMSGSIZE);

        frankenlibc_abi::malloc_abi::free(root.cast());
    }
}

#[test]
fn ns_name_ntop_decodes_wire_to_text() {
    let wire = make_wire_name("example.com");
    let mut buf = [0u8; 256];
    let ret = unsafe {
        ns_name_ntop(
            wire.as_ptr() as *const _,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
        )
    };
    assert!(ret > 0, "ns_name_ntop returned {ret}");
    let text = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr() as *const _) };
    assert_eq!(text.to_str().unwrap(), "example.com");
}

#[test]
fn ns_name_ntop_root_outputs_dot() {
    let wire: [u8; 1] = [0]; // Root label only.
    let mut buf = [0u8; 4];
    let ret = unsafe {
        ns_name_ntop(
            wire.as_ptr() as *const _,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
        )
    };
    assert!(ret > 0);
    assert_eq!(buf[0], b'.');
    assert_eq!(buf[1], 0);
}

#[test]
fn ns_name_ntop_null_returns_error() {
    let ret = unsafe { ns_name_ntop(ptr::null(), ptr::null_mut(), 0) };
    assert_eq!(ret, -1);
}

#[test]
fn ns_name_pton_ntop_roundtrip() {
    let name = CString::new("sub.example.org").unwrap();
    let mut wire = [0u8; 64];
    // ns_name_pton returns the FQDN flag, not a length: "sub.example.org" has
    // no trailing dot, so it reports 0 (not fully qualified).
    let fq = unsafe { ns_name_pton(name.as_ptr(), wire.as_mut_ptr() as *mut _, wire.len()) };
    assert_eq!(fq, 0);

    let mut text = [0u8; 256];
    let text_len = unsafe {
        ns_name_ntop(
            wire.as_ptr() as *const _,
            text.as_mut_ptr() as *mut libc::c_char,
            text.len(),
        )
    };
    assert!(text_len > 0);
    let result = unsafe { std::ffi::CStr::from_ptr(text.as_ptr() as *const _) };
    assert_eq!(result.to_str().unwrap(), "sub.example.org");
}

#[test]
fn ns_name_skip_advances_past_name() {
    let wire = make_wire_name("foo.bar");
    let start = wire.as_ptr() as *const std::ffi::c_void;
    let eom = unsafe { wire.as_ptr().add(wire.len()) as *const std::ffi::c_void };
    let mut cur = start;
    let ret = unsafe { ns_name_skip(&mut cur, eom) };
    assert_eq!(ret, 0, "ns_name_skip should return 0 on success");
    assert_eq!(
        cur as usize - start as usize,
        wire.len(),
        "should advance past entire name"
    );
}

#[test]
fn ns_name_skip_handles_compression_pointer() {
    // Build a message with a compression pointer: \xC0\x00 (points to offset 0).
    // Place a normal name at offset 0, then a pointer at offset N.
    let mut msg = make_wire_name("test.com"); // 10 bytes: \x04test\x03com\x00
    let ptr_offset = msg.len();
    msg.push(0xC0); // Compression pointer high byte.
    msg.push(0x00); // Points to offset 0.

    let start = unsafe { msg.as_ptr().add(ptr_offset) as *const std::ffi::c_void };
    let eom = unsafe { msg.as_ptr().add(msg.len()) as *const std::ffi::c_void };
    let mut cur = start;
    let ret = unsafe { ns_name_skip(&mut cur, eom) };
    assert_eq!(ret, 0);
    assert_eq!(cur as usize - start as usize, 2, "pointer consumes 2 bytes");
}

#[test]
fn ns_name_skip_null_returns_error() {
    let ret = unsafe { ns_name_skip(ptr::null_mut(), ptr::null()) };
    assert_eq!(ret, -1);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn ns_name_skip_rejects_tracked_short_message() {
    unsafe {
        let raw = malloc_tracked_zeroed_bytes(1).cast::<u8>();
        *raw = 0;
        let start = raw.cast::<std::ffi::c_void>();
        let mut cur = start.cast_const();
        let eom = raw.wrapping_add(2).cast::<std::ffi::c_void>();
        let ret = ns_name_skip(&mut cur, eom);
        assert_eq!(ret, -1);
        assert_eq!(cur, start.cast_const());
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

#[test]
fn ns_name_unpack_decompresses_wire_name() {
    // Build a DNS message: header (12 bytes) + "example.com" wire name + pointer back to name.
    let mut msg = vec![0u8; 12]; // Fake DNS header.
    let name_offset = msg.len();
    msg.extend_from_slice(&make_wire_name("example.com"));
    let ptr_offset = msg.len();
    msg.push(0xC0);
    msg.push(name_offset as u8); // Points back to the name.

    let mut dst = [0u8; 256];
    let consumed = unsafe {
        ns_name_unpack(
            msg.as_ptr() as *const _,
            msg.as_ptr().add(msg.len()) as *const _,
            msg.as_ptr().add(ptr_offset) as *const _,
            dst.as_mut_ptr() as *mut _,
            dst.len(),
        )
    };
    assert_eq!(consumed, 2, "pointer consumes 2 bytes from source");
    // dst should contain uncompressed wire: \x07example\x03com\x00
    assert_eq!(dst[0], 7);
    assert_eq!(&dst[1..8], b"example");
    assert_eq!(dst[8], 3);
    assert_eq!(&dst[9..12], b"com");
    assert_eq!(dst[12], 0);
}

#[test]
fn ns_name_unpack_copies_uncompressed_name() {
    let wire = make_wire_name("test.org");
    let mut dst = [0u8; 64];
    let consumed = unsafe {
        ns_name_unpack(
            wire.as_ptr() as *const _,
            wire.as_ptr().add(wire.len()) as *const _,
            wire.as_ptr() as *const _,
            dst.as_mut_ptr() as *mut _,
            dst.len(),
        )
    };
    assert_eq!(consumed as usize, wire.len());
    assert_eq!(&dst[..wire.len()], &wire[..]);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn ns_name_unpack_rejects_tracked_short_message_span() {
    unsafe {
        let raw = malloc_tracked_zeroed_bytes(1).cast::<u8>();
        *raw = 0;
        let oversized_eom = raw.wrapping_add(2).cast::<c_void>();
        let mut dst = [0x7eu8; 8];
        let ret = ns_name_unpack(
            raw.cast(),
            oversized_eom,
            raw.cast(),
            dst.as_mut_ptr().cast(),
            dst.len(),
        );
        assert_eq!(ret, -1);
        assert_eq!(dst[0], 0x7e);
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

#[test]
fn ns_name_pack_copies_labels() {
    let wire = make_wire_name("hello.world");
    let mut dst = [0u8; 64];
    let written = unsafe {
        ns_name_pack(
            wire.as_ptr() as *const _,
            dst.as_mut_ptr() as *mut _,
            dst.len() as i32,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert_eq!(written as usize, wire.len());
    assert_eq!(&dst[..wire.len()], &wire[..]);
}

#[test]
fn ns_name_compress_text_to_wire() {
    let name = CString::new("dns.example.net").unwrap();
    let mut dst = [0u8; 64];
    let written = unsafe {
        ns_name_compress(
            name.as_ptr(),
            dst.as_mut_ptr() as *mut _,
            dst.len(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert!(written > 0, "ns_name_compress returned {written}");
    // Verify wire format.
    assert_eq!(dst[0], 3); // "dns"
    assert_eq!(&dst[1..4], b"dns");
    assert_eq!(dst[4], 7); // "example"
    assert_eq!(&dst[5..12], b"example");
    assert_eq!(dst[12], 3); // "net"
    assert_eq!(&dst[13..16], b"net");
    assert_eq!(dst[16], 0); // root
    assert_eq!(written, 17);
}

#[test]
fn ns_name_uncompress_wire_to_text() {
    // Reuse the unpack message with a compression pointer.
    let mut msg = vec![0u8; 12]; // Fake DNS header.
    let name_offset = msg.len();
    msg.extend_from_slice(&make_wire_name("resolv.conf"));
    let ptr_offset = msg.len();
    msg.push(0xC0);
    msg.push(name_offset as u8);

    let mut text = [0u8; 256];
    let consumed = unsafe {
        ns_name_uncompress(
            msg.as_ptr() as *const _,
            msg.as_ptr().add(msg.len()) as *const _,
            msg.as_ptr().add(ptr_offset) as *const _,
            text.as_mut_ptr() as *mut libc::c_char,
            text.len(),
        )
    };
    assert_eq!(consumed, 2);
    let result = unsafe { std::ffi::CStr::from_ptr(text.as_ptr() as *const _) };
    assert_eq!(result.to_str().unwrap(), "resolv.conf");
}

#[test]
fn ns_name_compress_uncompress_roundtrip() {
    let name = CString::new("a.b.c.d.example.com").unwrap();
    let mut wire = [0u8; 128];
    let wire_len = unsafe {
        ns_name_compress(
            name.as_ptr(),
            wire.as_mut_ptr() as *mut _,
            wire.len(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert!(wire_len > 0);

    // Build a fake message with just the wire name.
    let msg = &wire[..wire_len as usize];
    let mut text = [0u8; 256];
    let consumed = unsafe {
        ns_name_uncompress(
            msg.as_ptr() as *const _,
            msg.as_ptr().add(msg.len()) as *const _,
            msg.as_ptr() as *const _,
            text.as_mut_ptr() as *mut libc::c_char,
            text.len(),
        )
    };
    assert!(consumed > 0);
    let result = unsafe { std::ffi::CStr::from_ptr(text.as_ptr() as *const _) };
    assert_eq!(result.to_str().unwrap(), "a.b.c.d.example.com");
}

// ===========================================================================
// inet6_opt_* — IPv6 extension header option helpers (RFC 3542)
// ===========================================================================

#[test]
fn inet6_opt_init_returns_header_size() {
    // NULL buffer → returns minimum header size (2).
    let ret = unsafe { inet6_opt_init(ptr::null_mut(), 0) };
    assert_eq!(ret, 2);
}

/// This arm used to assert that `inet6_opt_init` ZEROES the first two header
/// bytes. It does not, and neither does glibc — the name
/// `inet6_opt_init_initializes_buffer` encoded a premise nobody had measured
/// while the target was dark. Measured against live glibc 2.42 in this process:
///
///   extlen=8    -> 2, extbuf[0] untouched, extbuf[1] = 0    (8/8 - 1)
///   extlen=16   -> 2, extbuf[0] untouched, extbuf[1] = 1
///   extlen=64   -> 2, extbuf[0] untouched, extbuf[1] = 7
///   extlen=2040 -> 2, extbuf[0] untouched, extbuf[1] = 254  (largest accepted)
///   extlen=0 / 15 / -8 / 2056 -> -1, buffer untouched
///   extbuf=NULL -> 2 for ANY extlen, including 0
///
/// The next-header byte (`ip6h_nxt`) is the caller's to fill in; only
/// `ip6h_len` is written, and it is derived from the BUFFER length, not from
/// however much of it eventually gets used.
#[test]
fn inet6_opt_init_matches_host_header_length_encoding() {
    const FILL: u8 = 0xFF;

    for extlen in [8i32, 16, 64, 2040, 0, 15, -8, 2056] {
        let mut host_buf = [FILL; 2048];
        let mut fl_buf = [FILL; 2048];

        let host_ret = unsafe { host_inet6_opt_init(host_buf.as_mut_ptr().cast(), extlen) };
        let fl_ret = unsafe { inet6_opt_init(fl_buf.as_mut_ptr().cast(), extlen) };

        assert_eq!(fl_ret, host_ret, "return diverges at extlen={extlen}");
        assert_eq!(fl_buf, host_buf, "buffer diverges at extlen={extlen}");

        if host_ret == 2 {
            // Positive multiple of 8, at most 256*8: header ext length in
            // 8-octet units minus the leading 8.
            assert_eq!(fl_buf[1], (extlen / 8 - 1) as u8, "ip6h_len at {extlen}");
            assert_eq!(
                fl_buf[0], FILL,
                "ip6h_nxt must stay the caller's at {extlen}"
            );
        } else {
            assert_eq!(fl_ret, -1, "unexpected return at extlen={extlen}");
            assert_eq!(fl_buf[0], FILL, "rejected extlen={extlen} must not write");
            assert_eq!(fl_buf[1], FILL, "rejected extlen={extlen} must not write");
        }
    }

    // A NULL extbuf reports the header size for ANY extlen — glibc never even
    // range-checks it, so the rejection above is buffer-conditional.
    for extlen in [0i32, 15, 16, 2056] {
        let host_ret = unsafe { host_inet6_opt_init(ptr::null_mut(), extlen) };
        let fl_ret = unsafe { inet6_opt_init(ptr::null_mut(), extlen) };
        assert_eq!(fl_ret, host_ret, "NULL extbuf diverges at extlen={extlen}");
        assert_eq!(fl_ret, 2, "NULL extbuf must report sizeof(struct ip6_hbh)");
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn inet6_opt_helpers_reject_tracked_short_buffers() {
    unsafe {
        let one_byte = malloc_tracked_zeroed_bytes(1);
        assert_eq!(inet6_opt_init(one_byte, 64), -1);
        assert_eq!(one_byte.cast::<u8>().read(), 0);
        frankenlibc_abi::malloc_abi::free(one_byte);

        let ext = malloc_tracked_zeroed_bytes(4);
        assert_eq!(inet6_opt_init(ext, 64), 2);
        let mut databuf = ptr::null_mut();
        assert_eq!(inet6_opt_append(ext, 64, 2, 0x22, 4, 2, &mut databuf), -1);
        assert!(databuf.is_null());

        let mut opt_type = 0u8;
        let mut opt_len = 0u32;
        assert_eq!(
            inet6_opt_next(ext, 64, 2, &mut opt_type, &mut opt_len, ptr::null_mut()),
            -1
        );
        frankenlibc_abi::malloc_abi::free(ext);

        let data = malloc_tracked_zeroed_bytes(1);
        let value = [1u8, 2, 3, 4];
        assert_eq!(inet6_opt_set_val(data, 0, value.as_ptr().cast(), 4), -1);
        assert_eq!(data.cast::<u8>().read(), 0);
        frankenlibc_abi::malloc_abi::free(data);

        let src = [1u8, 2, 3, 4];
        let out = malloc_tracked_zeroed_bytes(1);
        assert_eq!(
            inet6_opt_get_val(src.as_ptr().cast_mut().cast(), 0, out, 4),
            -1
        );
        assert_eq!(out.cast::<u8>().read(), 0);
        frankenlibc_abi::malloc_abi::free(out);

        let mut buf = [0u8; 64];
        let off = inet6_opt_init(buf.as_mut_ptr().cast(), buf.len() as c_int);
        let off = inet6_opt_append(
            buf.as_mut_ptr().cast(),
            buf.len() as c_int,
            off,
            0x33,
            2,
            1,
            ptr::null_mut(),
        );
        let total = inet6_opt_finish(buf.as_mut_ptr().cast(), buf.len() as c_int, off);

        let short_lenp = malloc_tracked_zeroed_bytes(1).cast::<u32>();
        let mut opt_type = 0u8;
        assert_eq!(
            inet6_opt_next(
                buf.as_mut_ptr().cast(),
                total,
                2,
                &mut opt_type,
                short_lenp,
                ptr::null_mut(),
            ),
            -1
        );
        assert_eq!(short_lenp.cast::<u8>().read(), 0);
        frankenlibc_abi::malloc_abi::free(short_lenp.cast());

        let short_databufp = malloc_tracked_zeroed_bytes(1).cast::<*mut c_void>();
        let mut opt_len = 0u32;
        assert_eq!(
            inet6_opt_find(
                buf.as_mut_ptr().cast(),
                total,
                2,
                0x33,
                &mut opt_len,
                short_databufp,
            ),
            -1
        );
        assert_eq!(short_databufp.cast::<u8>().read(), 0);
        frankenlibc_abi::malloc_abi::free(short_databufp.cast());
    }
}

#[test]
fn inet6_opt_append_set_val_finish_roundtrip() {
    let mut buf = [0u8; 64];
    // Init the header.
    let off = unsafe { inet6_opt_init(buf.as_mut_ptr() as *mut _, buf.len() as i32) };
    assert_eq!(off, 2);

    // Append an option: type 42, length 4, alignment 4.
    let mut databuf: *mut std::ffi::c_void = ptr::null_mut();
    let off2 = unsafe {
        inet6_opt_append(
            buf.as_mut_ptr() as *mut _,
            buf.len() as i32,
            off,
            42,
            4,
            4,
            &mut databuf,
        )
    };
    assert!(off2 > off, "append should advance offset");
    assert!(!databuf.is_null(), "databuf should be set");

    // Set a value in the option data area.
    let val: u32 = 0xDEADBEEF;
    let set_ret = unsafe {
        inet6_opt_set_val(
            databuf,
            0,
            &val as *const u32 as *const _,
            std::mem::size_of::<u32>() as i32,
        )
    };
    assert_eq!(set_ret, 4);

    // Finish the header.
    let total = unsafe { inet6_opt_finish(buf.as_mut_ptr() as *mut _, buf.len() as i32, off2) };
    assert!(total > 0);
    assert_eq!(total % 8, 0, "total must be 8-byte aligned");
}

#[test]
fn inet6_opt_next_iterates_options() {
    let mut buf = [0u8; 64];
    let off = unsafe { inet6_opt_init(buf.as_mut_ptr() as *mut _, buf.len() as i32) };

    // Append two options with different types.
    let off2 = unsafe {
        inet6_opt_append(
            buf.as_mut_ptr() as *mut _,
            buf.len() as i32,
            off,
            10,
            2,
            1,
            ptr::null_mut(),
        )
    };
    assert!(off2 > 0);

    let off3 = unsafe {
        inet6_opt_append(
            buf.as_mut_ptr() as *mut _,
            buf.len() as i32,
            off2,
            20,
            3,
            1,
            ptr::null_mut(),
        )
    };
    assert!(off3 > 0);

    let total = unsafe { inet6_opt_finish(buf.as_mut_ptr() as *mut _, buf.len() as i32, off3) };
    assert!(total > 0);

    // Iterate: should find type 10 first, then type 20.
    let mut typ: u8 = 0;
    let mut len: u32 = 0;
    let next1 = unsafe {
        inet6_opt_next(
            buf.as_mut_ptr() as *mut _,
            total,
            off,
            &mut typ,
            &mut len,
            ptr::null_mut(),
        )
    };
    assert!(next1 > 0);
    assert_eq!(typ, 10);

    let next2 = unsafe {
        inet6_opt_next(
            buf.as_mut_ptr() as *mut _,
            total,
            next1,
            &mut typ,
            &mut len,
            ptr::null_mut(),
        )
    };
    assert!(next2 > 0);
    assert_eq!(typ, 20);
}

#[test]
fn inet6_opt_find_locates_option_by_type() {
    let mut buf = [0u8; 64];
    let off = unsafe { inet6_opt_init(buf.as_mut_ptr() as *mut _, buf.len() as i32) };

    let off2 = unsafe {
        inet6_opt_append(
            buf.as_mut_ptr() as *mut _,
            buf.len() as i32,
            off,
            10,
            2,
            1,
            ptr::null_mut(),
        )
    };
    let off3 = unsafe {
        inet6_opt_append(
            buf.as_mut_ptr() as *mut _,
            buf.len() as i32,
            off2,
            20,
            3,
            1,
            ptr::null_mut(),
        )
    };
    let total = unsafe { inet6_opt_finish(buf.as_mut_ptr() as *mut _, buf.len() as i32, off3) };

    // Find type 20, skipping type 10.
    let mut len: u32 = 0;
    let found = unsafe {
        inet6_opt_find(
            buf.as_mut_ptr() as *mut _,
            total,
            off,
            20,
            &mut len,
            ptr::null_mut(),
        )
    };
    assert!(found > 0, "should find type 20");
    assert_eq!(len, 3);

    // Find type 99 (doesn't exist).
    let not_found = unsafe {
        inet6_opt_find(
            buf.as_mut_ptr() as *mut _,
            total,
            off,
            99,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert_eq!(not_found, -1);
}

#[test]
fn inet6_opt_get_val_reads_back_data() {
    let mut buf = [0u8; 64];
    let off = unsafe { inet6_opt_init(buf.as_mut_ptr() as *mut _, buf.len() as i32) };
    let mut databuf: *mut std::ffi::c_void = ptr::null_mut();
    let off2 = unsafe {
        inet6_opt_append(
            buf.as_mut_ptr() as *mut _,
            buf.len() as i32,
            off,
            42,
            4,
            4,
            &mut databuf,
        )
    };
    assert!(off2 > 0);

    // Write value.
    let val: u32 = 0x12345678;
    unsafe { inet6_opt_set_val(databuf, 0, &val as *const _ as *const _, 4) };

    // Read it back.
    let mut readback: u32 = 0;
    let ret = unsafe { inet6_opt_get_val(databuf, 0, &mut readback as *mut _ as *mut _, 4) };
    assert_eq!(ret, 4);
    assert_eq!(readback, 0x12345678);
}

// ===========================================================================
// inet6_rth_* — IPv6 routing header (RFC 3542)
// ===========================================================================

#[test]
fn inet6_rth_space_computes_size() {
    let space = unsafe { inet6_rth_space(0, 3) };
    // Type 0: 8 header + 3 * 16 addresses = 56.
    assert_eq!(space, 56);

    // Invalid type.
    assert_eq!(unsafe { inet6_rth_space(99, 1) }, 0);

    // Negative segments.
    assert_eq!(unsafe { inet6_rth_space(0, -1) }, 0);
}

#[test]
fn inet6_rth_init_and_add_roundtrip() {
    let mut buf = [0u8; 64];
    let bp = unsafe { inet6_rth_init(buf.as_mut_ptr() as *mut _, 64, 0, 2) };
    assert!(!bp.is_null());

    // Header should be initialized.
    assert_eq!(buf[2], 0); // Routing type 0.

    // Add two addresses.
    let addr1 = [1u8; 16]; // Fake in6_addr.
    let addr2 = [2u8; 16];
    assert_eq!(unsafe { inet6_rth_add(bp, addr1.as_ptr() as *const _) }, 0);
    assert_eq!(unsafe { inet6_rth_add(bp, addr2.as_ptr() as *const _) }, 0);

    // Third add should fail (only 2 segments allocated).
    let addr3 = [3u8; 16];
    assert_eq!(unsafe { inet6_rth_add(bp, addr3.as_ptr() as *const _) }, -1);

    // Check segments.
    assert_eq!(unsafe { inet6_rth_segments(bp as *const _) }, 2);

    // Get addresses back.
    let a1 = unsafe { inet6_rth_getaddr(bp as *const _, 0) };
    assert!(!a1.is_null());
    let a1_bytes = unsafe { std::slice::from_raw_parts(a1 as *const u8, 16) };
    assert_eq!(a1_bytes, &addr1);

    let a2 = unsafe { inet6_rth_getaddr(bp as *const _, 1) };
    let a2_bytes = unsafe { std::slice::from_raw_parts(a2 as *const u8, 16) };
    assert_eq!(a2_bytes, &addr2);

    // Out of range.
    assert!(unsafe { inet6_rth_getaddr(bp as *const _, 2) }.is_null());
}

#[test]
fn inet6_rth_reverse_swaps_addresses() {
    let mut buf = [0u8; 64];
    let bp = unsafe { inet6_rth_init(buf.as_mut_ptr() as *mut _, 64, 0, 3) };
    assert!(!bp.is_null());

    let addr_a = [0xAAu8; 16];
    let addr_b = [0xBBu8; 16];
    let addr_c = [0xCCu8; 16];
    unsafe {
        inet6_rth_add(bp, addr_a.as_ptr() as *const _);
        inet6_rth_add(bp, addr_b.as_ptr() as *const _);
        inet6_rth_add(bp, addr_c.as_ptr() as *const _);
    }

    let mut out = [0u8; 64];
    let ret = unsafe { inet6_rth_reverse(bp as *const _, out.as_mut_ptr() as *mut _) };
    assert_eq!(ret, 0);

    // First address in reversed header should be addr_c.
    let r0 = unsafe { inet6_rth_getaddr(out.as_ptr() as *const _, 0) };
    let r0_bytes = unsafe { std::slice::from_raw_parts(r0 as *const u8, 16) };
    assert_eq!(r0_bytes, &addr_c);

    // Last address should be addr_a.
    let r2 = unsafe { inet6_rth_getaddr(out.as_ptr() as *const _, 2) };
    let r2_bytes = unsafe { std::slice::from_raw_parts(r2 as *const u8, 16) };
    assert_eq!(r2_bytes, &addr_a);
}

#[test]
fn inet6_rth_init_too_small_returns_null() {
    let mut buf = [0u8; 4]; // Too small for any routing header.
    let bp = unsafe { inet6_rth_init(buf.as_mut_ptr() as *mut _, 4, 0, 1) };
    assert!(bp.is_null());
}

// ===========================================================================
// GNU printf extension registration and callback dispatch
// ===========================================================================

#[test]
fn register_printf_function_rejects_invalid_specifier() {
    let r = unsafe { register_printf_function(-1, ptr::null_mut(), ptr::null_mut()) };
    assert_eq!(r, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn register_printf_modifier_rejects_null() {
    let r = unsafe { register_printf_modifier(ptr::null()) };
    assert_eq!(r, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn register_printf_specifier_rejects_invalid_specifier() {
    let r = unsafe { register_printf_specifier(256, ptr::null_mut(), ptr::null_mut()) };
    assert_eq!(r, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn register_printf_type_rejects_null() {
    let r = unsafe { register_printf_type(ptr::null_mut()) };
    assert_eq!(r, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn register_printf_callbacks_render_and_parse() {
    // Registration is process-wide. Isolate the custom conversions so other
    // integration tests retain their unregistered parser and fast paths.
    const CHILD: &str = "FRANKENLIBC_PRINTF_EXTENSIONS_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "register_printf_callbacks_render_and_parse",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "stdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    use frankenlibc_abi::stdio_abi::{asprintf, fprintf, snprintf};
    use std::ffi::{CStr, c_char, c_int, c_void};
    use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

    #[repr(C)]
    struct Info {
        precision: c_int,
        width: c_int,
        spec: libc::wchar_t,
        flags: u16,
        user: u16,
        pad: libc::wchar_t,
    }

    unsafe extern "C" fn integer_info(_: *const Info, n: usize, types: *mut c_int) -> c_int {
        // Reentrant registration from arginfo must not acquire a held lock.
        // SAFETY: clearing an unused conversion requires no callback pointers.
        if unsafe { register_printf_specifier(b'V' as c_int, ptr::null_mut(), ptr::null_mut()) }
            != 0
        {
            return -1;
        }
        if n != 0 {
            // SAFETY: the callback contract grants n writable type slots.
            unsafe { *types = 0 };
        }
        1
    }

    unsafe extern "C" fn integer_render(
        stream: *mut c_void,
        _: *const Info,
        args: *const *const c_void,
    ) -> c_int {
        // SAFETY: integer_info declares a single PA_INT argument. This nested
        // formatting call also exercises recursive locking of the same FILE.
        let value = unsafe { *(*args).cast::<c_int>() };
        unsafe { fprintf(stream, c"[%u]".as_ptr(), value as libc::c_uint) }
    }

    static PAIR_INFO_CALLS: AtomicUsize = AtomicUsize::new(0);
    static LAST_CUSTOM_TYPE: AtomicI32 = AtomicI32::new(0);

    unsafe extern "C" fn pair_info(
        _: *const Info,
        n: usize,
        types: *mut c_int,
        sizes: *mut c_int,
    ) -> c_int {
        PAIR_INFO_CALLS.fetch_add(1, Ordering::Relaxed);
        for (i, kind) in [0, 3].into_iter().enumerate().take(n) {
            // SAFETY: both outputs have n slots under the sized arginfo ABI.
            unsafe {
                *types.add(i) = kind;
                *sizes.add(i) = 0;
            }
        }
        2
    }

    unsafe extern "C" fn sentinel_type_reader(mem: *mut c_void, _ap: *mut c_void) {
        // SAFETY: custom_type_info declares sizeof(u64) bytes of custom storage.
        unsafe { *mem.cast::<u64>() = 0x5eed_cafe_1234_5678 };
    }

    unsafe extern "C" fn custom_type_info(
        _: *const Info,
        n: usize,
        types: *mut c_int,
        sizes: *mut c_int,
    ) -> c_int {
        if n != 0 {
            unsafe {
                *types = LAST_CUSTOM_TYPE.load(Ordering::Relaxed);
                if !sizes.is_null() {
                    *sizes = std::mem::size_of::<u64>() as c_int;
                }
            }
        }
        1
    }

    unsafe extern "C" fn custom_type_render(
        stream: *mut c_void,
        _: *const Info,
        args: *const *const c_void,
    ) -> c_int {
        // SAFETY: custom storage pointer sits behind one extra indirection level.
        let ptr_to_val = unsafe { *(*args).cast::<*const u64>() };
        let val = unsafe { *ptr_to_val };
        unsafe { fprintf(stream, c"%llx".as_ptr(), val as libc::c_ulonglong) }
    }

    unsafe extern "C" fn pair_render(
        stream: *mut c_void,
        _: *const Info,
        args: *const *const c_void,
    ) -> c_int {
        // SAFETY: pair_info declares PA_INT followed by PA_STRING. The latter
        // points to the argument's pointer slot, not directly to string bytes.
        let value = unsafe { *(*args).cast::<c_int>() };
        let text = unsafe { *(*args.add(1)).cast::<*const c_char>() };
        unsafe { fprintf(stream, c"%d:%s".as_ptr(), value, text) }
    }

    unsafe extern "C" fn override_info(
        info: *const Info,
        n: usize,
        types: *mut c_int,
        _: *mut c_int,
    ) -> c_int {
        // SAFETY: every callback receives a live printf_info for this directive.
        if unsafe { (*info).flags } & 8 != 0 {
            return -1;
        }
        if n != 0 {
            unsafe { *types = 0 };
        }
        1
    }

    unsafe extern "C" fn override_render(
        stream: *mut c_void,
        info: *const Info,
        args: *const *const c_void,
    ) -> c_int {
        // SAFETY: info is live, and the accepted conversion declares one int.
        if unsafe { (*info).width } == 6 {
            return -2;
        }
        unsafe { integer_render(stream, info, args) }
    }

    // SAFETY: all registered functions above use the declared GNU C callback
    // ABI and remain loaded throughout this child process.
    unsafe {
        assert_eq!(
            register_printf_function(
                b'Q' as c_int,
                integer_render as *const () as *mut c_void,
                integer_info as *const () as *mut c_void
            ),
            0
        );
        assert_eq!(
            register_printf_specifier(
                b'R' as c_int,
                pair_render as *const () as *mut c_void,
                pair_info as *const () as *mut c_void
            ),
            0
        );

        let mut types = [-77; 4];
        PAIR_INFO_CALLS.store(0, Ordering::Relaxed);
        assert_eq!(parse_printf_format(c"%R".as_ptr(), 0, ptr::null_mut()), 2);
        assert_eq!(PAIR_INFO_CALLS.load(Ordering::Relaxed), 1);

        PAIR_INFO_CALLS.store(0, Ordering::Relaxed);
        assert_eq!(
            parse_printf_format(c"%2$R".as_ptr(), 1, types.as_mut_ptr()),
            2
        );
        assert_eq!(PAIR_INFO_CALLS.load(Ordering::Relaxed), 1);
        assert_eq!(types[0], -77);

        PAIR_INFO_CALLS.store(0, Ordering::Relaxed);
        assert_eq!(
            parse_printf_format(c"%2$R|%1$d".as_ptr(), 3, types.as_mut_ptr()),
            2
        );
        assert_eq!(PAIR_INFO_CALLS.load(Ordering::Relaxed), 2);
        assert_eq!(types, [0, 0, 3, -77]);
        let mut native_types = [-77; 11];
        assert_eq!(
            parse_printf_format(
                c"%ls%lc%S%C%hhd%hd%ld%lld%Ld%Lf%llf".as_ptr(),
                native_types.len(),
                native_types.as_mut_ptr()
            ),
            11
        );
        assert_eq!(
            native_types,
            [3, 1, 4, 2, 1, 0x400, 0x200, 0x200, 0, 0x107, 0x107]
        );

        let mut buf = [0x55 as c_char; 64];
        let mut written = -1;
        let rc = snprintf(
            buf.as_mut_ptr(),
            buf.len(),
            c"pre%Q%n:%d".as_ptr(),
            17 as c_int,
            &mut written as *mut c_int,
            29 as c_int,
        );
        assert_eq!(rc, 10);
        assert_eq!(written, 7);
        assert_eq!(CStr::from_ptr(buf.as_ptr()).to_bytes(), b"pre[17]:29");
        buf.fill(0x55);
        assert_eq!(
            snprintf(
                buf.as_mut_ptr(),
                6,
                c"%2$R|%1$d".as_ptr(),
                7 as c_int,
                9 as c_int,
                c"pair".as_ptr()
            ),
            8
        );
        assert_eq!(CStr::from_ptr(buf.as_ptr()).to_bytes(), b"9:pai");
        assert_eq!(buf[6], 0x55);
        assert_eq!(
            snprintf(
                ptr::null_mut(),
                0,
                c"%R".as_ptr(),
                9 as c_int,
                c"pair".as_ptr()
            ),
            6
        );

        let mut allocated = ptr::null_mut();
        assert_eq!(
            asprintf(
                &mut allocated,
                c"%R".as_ptr(),
                42 as c_int,
                c"allocated".as_ptr()
            ),
            12
        );
        assert_eq!(CStr::from_ptr(allocated).to_bytes(), b"42:allocated");
        frankenlibc_abi::malloc_abi::free(allocated.cast());

        assert_eq!(
            register_printf_specifier(
                b'd' as c_int,
                override_render as *const () as *mut c_void,
                override_info as *const () as *mut c_void
            ),
            0
        );
        for (format, value, expected) in [
            (c"%d", 17, b"[17]".as_slice()),
            (c"%#d", 18, b"18".as_slice()),
            (c"%6d", 19, b"    19".as_slice()),
        ] {
            assert_eq!(
                snprintf(buf.as_mut_ptr(), buf.len(), format.as_ptr(), value as c_int),
                expected.len() as c_int
            );
            assert_eq!(CStr::from_ptr(buf.as_ptr()).to_bytes(), expected);
        }
        assert_eq!(
            register_printf_specifier(b'd' as c_int, ptr::null_mut(), ptr::null_mut()),
            0
        );
        assert_eq!(
            snprintf(buf.as_mut_ptr(), buf.len(), c"%d".as_ptr(), 31 as c_int),
            2
        );
        assert_eq!(CStr::from_ptr(buf.as_ptr()).to_bytes(), b"31");
        assert_eq!(
            register_printf_function(b'Q' as c_int, ptr::null_mut(), ptr::null_mut()),
            0
        );
        assert_eq!(
            register_printf_specifier(b'R' as c_int, ptr::null_mut(), ptr::null_mut()),
            0
        );
        assert_eq!(snprintf(buf.as_mut_ptr(), buf.len(), c"%Q".as_ptr()), 2);
        assert_eq!(CStr::from_ptr(buf.as_ptr()).to_bytes(), b"%Q");

        // Exhaust all 16 modifier slots and verify ENOSPC on the 17th.
        let mod_name = [b'z' as libc::wchar_t, 0];
        for slot in 0..16 {
            let bit = register_printf_modifier(mod_name.as_ptr());
            assert_eq!(bit, 1 << slot);
        }
        *__errno_location() = 0;
        assert_eq!(register_printf_modifier(mod_name.as_ptr()), -1);
        assert_eq!(*__errno_location(), libc::ENOSPC);

        // Exhaust all 248 custom type slots (8..=255) and verify ENOSPC at 256
        // so custom type codes never collide with PA_FLAG_MASK (0xff00).
        for expected_kind in 8..=255 {
            let kind = register_printf_type(sentinel_type_reader as *const () as *mut c_void);
            assert_eq!(kind, expected_kind);
            LAST_CUSTOM_TYPE.store(kind, Ordering::Relaxed);
        }
        *__errno_location() = 0;
        assert_eq!(
            register_printf_type(sentinel_type_reader as *const () as *mut c_void),
            -1
        );
        assert_eq!(*__errno_location(), libc::ENOSPC);

        assert_eq!(
            register_printf_specifier(
                b'Z' as c_int,
                custom_type_render as *const () as *mut c_void,
                custom_type_info as *const () as *mut c_void
            ),
            0
        );
        assert_eq!(
            snprintf(buf.as_mut_ptr(), buf.len(), c"%Z".as_ptr(), 0 as c_int),
            16
        );
        assert_eq!(CStr::from_ptr(buf.as_ptr()).to_bytes(), b"5eedcafe12345678");

        // Regression: PA_FLAG_LONG / PA_FLAG_SHORT combined with builtin PA_*
        // base types (e.g. PA_STRING | PA_FLAG_LONG = 0x203, PA_DOUBLE | PA_FLAG_LONG = 0x207,
        // PA_INT | PA_FLAG_SHORT = 0x400) must still consume their va_list slots
        // without desynchronizing trailing format arguments.
        unsafe extern "C" fn flagged_builtin_info(
            _: *const Info,
            n: usize,
            types: *mut c_int,
            sizes: *mut c_int,
        ) -> c_int {
            for (i, kind) in [0x203, 0x207, 0x400].into_iter().enumerate().take(n) {
                unsafe {
                    *types.add(i) = kind;
                    if !sizes.is_null() {
                        *sizes.add(i) = 0;
                    }
                }
            }
            3
        }
        unsafe extern "C" fn flagged_builtin_render(
            stream: *mut c_void,
            _: *const Info,
            args: *const *const c_void,
        ) -> c_int {
            let s_ptr = unsafe { *(*args).cast::<*const c_char>() };
            let f_val = unsafe { *(*args.add(1)).cast::<f64>() };
            let h_val = unsafe { *(*args.add(2)).cast::<c_int>() };
            unsafe { fprintf(stream, c"%s:%.1f:%d".as_ptr(), s_ptr, f_val, h_val) }
        }
        assert_eq!(
            register_printf_specifier(
                b'Y' as c_int,
                flagged_builtin_render as *const () as *mut c_void,
                flagged_builtin_info as *const () as *mut c_void
            ),
            0
        );
        let rc = snprintf(
            buf.as_mut_ptr(),
            buf.len(),
            c"%Y|%s".as_ptr(),
            c"wide".as_ptr(),
            2.5f64,
            -7i32,
            c"tail".as_ptr(),
        );
        assert_eq!(rc, 16);
        assert_eq!(CStr::from_ptr(buf.as_ptr()).to_bytes(), b"wide:2.5:-7|tail");
        assert_eq!(
            register_printf_specifier(b'Y' as c_int, ptr::null_mut(), ptr::null_mut()),
            0
        );
    }
}

#[test]
fn printf_size_returns_negative() {
    let r = unsafe { printf_size(ptr::null_mut(), ptr::null(), ptr::null()) };
    assert_eq!(r, -1);
}

#[test]
fn printf_size_info_counts_without_storage() {
    let r = unsafe { printf_size_info(ptr::null(), 0, ptr::null_mut()) };
    assert_eq!(r, 1);
}

#[test]
fn printf_size_info_gnu_layout_and_single_slot() {
    #[repr(C)]
    struct Info {
        precision: i32,
        width: i32,
        spec: i32,
        flags: u16,
        user: u16,
        pad: i32,
    }
    assert_eq!(std::mem::size_of::<Info>(), 20);
    let mut info = Info {
        precision: -1,
        width: 0,
        spec: 115,
        flags: 0,
        user: 0,
        pad: 32,
    };
    for (flags, expected) in [(0, 7), (1, 263), (4096, 7), (4097, 263)] {
        info.flags = flags;
        for n in 0..=2 {
            let mut types = [-77; 3];
            let rc =
                unsafe { printf_size_info((&info as *const Info).cast(), n, types.as_mut_ptr()) };
            assert_eq!(rc, 1);
            assert_eq!(types, [if n == 0 { -77 } else { expected }, -77, -77]);
        }
    }
}

// ===========================================================================
// Session 13: xprt stubs (no-op)
// ===========================================================================

#[test]
fn xprt_register_noop() {
    // Just verify it doesn't crash
    unsafe { xprt_register(ptr::null_mut()) };
}

#[test]
fn xprt_unregister_noop() {
    unsafe { xprt_unregister(ptr::null_mut()) };
}

// ===========================================================================
// GNU argz internal aliases
// ===========================================================================

#[test]
fn argz_internals_handle_valid_tracked_buffer() {
    unsafe {
        const ARGZ: [u8; 8] = [b'o', b'n', b'e', 0, b't', b'w', b'o', 0];
        const STRINGIFIED: [u8; 8] = [b'o', b'n', b'e', b':', b't', b'w', b'o', 0];
        let raw = malloc_tracked_zeroed_bytes(8).cast::<c_char>();
        std::ptr::copy_nonoverlapping(ARGZ.as_ptr(), raw.cast::<u8>(), ARGZ.len());

        assert_eq!(__argz_count(raw, 8), 2);
        assert_eq!(__argz_next(raw, 8, ptr::null()), raw);
        assert_eq!(__argz_next(raw, 8, raw), raw.add(4));
        assert!(__argz_next(raw, 8, raw.add(4)).is_null());

        __argz_stringify(raw, 8, b':' as c_int);
        assert_eq!(std::slice::from_raw_parts(raw.cast::<u8>(), 8), STRINGIFIED);
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn argz_internals_reject_tracked_short_buffers() {
    unsafe {
        let raw = malloc_tracked_zeroed_bytes(3).cast::<c_char>();
        std::ptr::copy_nonoverlapping(b"a\0b".as_ptr(), raw.cast::<u8>(), 3);

        assert_eq!(__argz_count(raw, 4), 0);
        assert!(__argz_next(raw, 4, ptr::null()).is_null());

        __argz_stringify(raw, 4, b':' as c_int);
        assert_eq!(std::slice::from_raw_parts(raw.cast::<u8>(), 3), b"a\0b");
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

// ===========================================================================
// Session 13: NSS stubs
// ===========================================================================

#[test]
fn nss_configure_lookup_returns_zero() {
    const CHILD: &str = "FRANKENLIBC_NSS_CONFIGURE_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        // Runtime configuration now has process-wide effects. Keep this
        // smoke test from freezing the configuration used by sibling tests.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "nss_configure_lookup_returns_zero",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output);
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }
    let db = CString::new("passwd").unwrap();
    let service = CString::new("files").unwrap();
    let r = unsafe { __nss_configure_lookup(db.as_ptr(), service.as_ptr()) };
    assert_eq!(r, 0);
}

#[test]
fn nss_database_lookup_returns_unavail() {
    let db = CString::new("passwd").unwrap();
    let r =
        unsafe { __nss_database_lookup(db.as_ptr(), ptr::null(), ptr::null(), ptr::null_mut()) };
    assert_eq!(r, -1); // NSS_STATUS_UNAVAIL
}

#[test]
fn nss_group_lookup_returns_unavail() {
    let name = CString::new("root").unwrap();
    let r = unsafe {
        __nss_group_lookup(
            ptr::null_mut(),
            ptr::null_mut(),
            name.as_ptr(),
            ptr::null_mut(),
        )
    };
    assert_eq!(r, -1);
}

#[test]
fn nss_hostname_digits_dots_returns_zero() {
    let name = CString::new("192.168.1.1").unwrap();
    let r = unsafe { __nss_hostname_digits_dots(name.as_ptr(), ptr::null_mut()) };
    assert_eq!(r, 0);
}

#[test]
fn nss_hosts_lookup_returns_unavail() {
    let name = CString::new("localhost").unwrap();
    let r = unsafe {
        __nss_hosts_lookup(
            ptr::null_mut(),
            ptr::null_mut(),
            name.as_ptr(),
            ptr::null_mut(),
        )
    };
    assert_eq!(r, -1);
}

#[test]
fn nss_next_returns_unavail() {
    let name = CString::new("getpwnam_r").unwrap();
    let r = unsafe { __nss_next(ptr::null_mut(), name.as_ptr(), ptr::null_mut(), 0) };
    assert_eq!(r, -1);
}

#[test]
fn nss_passwd_lookup_returns_unavail() {
    let name = CString::new("root").unwrap();
    let r = unsafe {
        __nss_passwd_lookup(
            ptr::null_mut(),
            ptr::null_mut(),
            name.as_ptr(),
            ptr::null_mut(),
        )
    };
    assert_eq!(r, -1);
}

// ===========================================================================
// Session 13: pthread_cleanup
// ===========================================================================

#[test]
fn pthread_cleanup_push_pop_executes_handler() {
    use std::sync::atomic::{AtomicI32, Ordering};
    static CALLED: AtomicI32 = AtomicI32::new(0);

    unsafe extern "C" fn handler(arg: *mut std::ffi::c_void) {
        let val = arg as usize as i32;
        CALLED.store(val, Ordering::SeqCst);
    }

    // The GNU cleanup buffer is 32 bytes with pointer alignment on both ISAs.
    let mut buf = [0usize; 4];
    let buf_ptr = buf.as_mut_ptr() as *mut std::ffi::c_void;

    CALLED.store(0, Ordering::SeqCst);
    unsafe {
        _pthread_cleanup_push(
            buf_ptr,
            handler as *mut std::ffi::c_void,
            42usize as *mut std::ffi::c_void,
        );
        _pthread_cleanup_pop(buf_ptr, 1); // execute=1
    }
    assert_eq!(CALLED.load(Ordering::SeqCst), 42);
}

#[test]
fn pthread_cleanup_pop_no_execute() {
    use std::sync::atomic::{AtomicI32, Ordering};
    static CALLED2: AtomicI32 = AtomicI32::new(0);

    unsafe extern "C" fn handler2(arg: *mut std::ffi::c_void) {
        let _ = arg;
        CALLED2.store(99, Ordering::SeqCst);
    }

    let mut buf = [0usize; 4];
    let buf_ptr = buf.as_mut_ptr() as *mut std::ffi::c_void;

    CALLED2.store(0, Ordering::SeqCst);
    unsafe {
        _pthread_cleanup_push(buf_ptr, handler2 as *mut std::ffi::c_void, ptr::null_mut());
        _pthread_cleanup_pop(buf_ptr, 0); // execute=0
    }
    assert_eq!(CALLED2.load(Ordering::SeqCst), 0); // handler NOT called
}

#[test]
fn pthread_cleanup_push_defer_pop_restore() {
    use std::sync::atomic::{AtomicI32, Ordering};
    static CALLED3: AtomicI32 = AtomicI32::new(0);

    unsafe extern "C" fn handler3(arg: *mut std::ffi::c_void) {
        let val = arg as usize as i32;
        CALLED3.store(val, Ordering::SeqCst);
    }

    let mut buf = [0usize; 4];
    let buf_ptr = buf.as_mut_ptr() as *mut std::ffi::c_void;

    CALLED3.store(0, Ordering::SeqCst);
    unsafe {
        _pthread_cleanup_push_defer(
            buf_ptr,
            handler3 as *mut std::ffi::c_void,
            7usize as *mut std::ffi::c_void,
        );
        _pthread_cleanup_pop_restore(buf_ptr, 1);
    }
    assert_eq!(CALLED3.load(Ordering::SeqCst), 7);
}

fn check_legacy_cleanup_cancellation_types() {
    use frankenlibc_abi::pthread_abi::{pthread_setcancelstate, pthread_setcanceltype};
    const ENABLE: libc::c_int = 0;
    const DISABLE: libc::c_int = 1;
    const DEFERRED: libc::c_int = 0;
    const ASYNCHRONOUS: libc::c_int = 1;

    struct Probe {
        calls: usize,
        cancel_type: libc::c_int,
        result: libc::c_int,
    }
    unsafe extern "C-unwind" fn record_type(argument: *mut std::ffi::c_void) {
        // SAFETY: the test keeps this probe live until its matching pop.
        let probe = unsafe { &mut *argument.cast::<Probe>() };
        probe.calls += 1;
        probe.result = unsafe { pthread_setcanceltype(DEFERRED, &mut probe.cancel_type) };
        probe.result |= unsafe { pthread_setcanceltype(probe.cancel_type, ptr::null_mut()) };
    }

    let mut outer = [0usize; 4];
    let mut inner = [0usize; 4];
    let mut outer_probe = Probe {
        calls: 0,
        cancel_type: -1,
        result: -1,
    };
    let mut inner_probe = Probe {
        calls: 0,
        cancel_type: -1,
        result: -1,
    };
    let mut saved_state = ENABLE;
    let mut saved_type = DEFERRED;
    let (mut in_outer, mut in_inner, mut after_inner, mut after_outer) = (-1, -1, -1, -1);
    // Keep cancellation disabled while observing asynchronous settings, and
    // restore all state/pop all buffers before any assertion can unwind.
    let results = unsafe {
        let disable = pthread_setcancelstate(DISABLE, &mut saved_state);
        let asynchronous = pthread_setcanceltype(ASYNCHRONOUS, &mut saved_type);
        _pthread_cleanup_push_defer(
            outer.as_mut_ptr().cast(),
            record_type as *mut std::ffi::c_void,
            std::ptr::from_mut(&mut outer_probe).cast(),
        );
        let observe_outer = pthread_setcanceltype(DEFERRED, &mut in_outer);
        _pthread_cleanup_push_defer(
            inner.as_mut_ptr().cast(),
            record_type as *mut std::ffi::c_void,
            std::ptr::from_mut(&mut inner_probe).cast(),
        );
        // Ordinary nested deferred regions restore the outer asynchronous
        // setting. Deliberate type changes inside a region are checked against
        // the actual GNU C cleanup entrypoints in the differential test below.
        let change_inner = pthread_setcanceltype(DEFERRED, &mut in_inner);
        _pthread_cleanup_pop_restore(inner.as_mut_ptr().cast(), 1);
        let observe_inner = pthread_setcanceltype(DEFERRED, &mut after_inner);
        _pthread_cleanup_pop_restore(outer.as_mut_ptr().cast(), 1);
        let restore_type = pthread_setcanceltype(saved_type, &mut after_outer);
        let restore_state = pthread_setcancelstate(saved_state, ptr::null_mut());
        [
            disable,
            asynchronous,
            observe_outer,
            change_inner,
            observe_inner,
            restore_type,
            restore_state,
        ]
    };
    assert_eq!(results, [0; 7]);
    assert_eq!(
        (in_outer, in_inner, after_inner),
        (DEFERRED, DEFERRED, DEFERRED)
    );
    assert_eq!(after_outer, ASYNCHRONOUS);
    assert_eq!((inner_probe.calls, outer_probe.calls), (1, 1));
    assert_eq!((inner_probe.result, outer_probe.result), (0, 0));
    assert_eq!(inner_probe.cancel_type, DEFERRED);
    assert_eq!(
        outer_probe.cancel_type, ASYNCHRONOUS,
        "restore must precede the handler"
    );
}

#[test]
fn pthread_cleanup_defer_restores_nested_cancellation_types() {
    check_legacy_cleanup_cancellation_types();
}

#[test]
fn pthread_cleanup_native_defer_restores_nested_cancellation_types() {
    use frankenlibc_abi::pthread_abi::{
        pthread_threading_restore_for_tests, pthread_threading_swap_force_native_for_tests,
    };
    struct RestoreBackend(bool);
    impl Drop for RestoreBackend {
        fn drop(&mut self) {
            pthread_threading_restore_for_tests(self.0);
        }
    }
    let _restore = RestoreBackend(pthread_threading_swap_force_native_for_tests());
    check_legacy_cleanup_cancellation_types();
}

type CleanupSetCancel = unsafe extern "C-unwind" fn(c_int, *mut c_int) -> c_int;
type CleanupPush = unsafe extern "C-unwind" fn(*mut c_void, *mut c_void, *mut c_void);
type CleanupPop = unsafe extern "C-unwind" fn(*mut c_void, c_int);
type CleanupRegister = unsafe extern "C-unwind" fn(*mut c_void);

#[derive(Clone, Copy)]
struct CleanupFunctions {
    set_state: CleanupSetCancel,
    set_type: CleanupSetCancel,
    push_defer: CleanupPush,
    pop_restore: CleanupPop,
    register_defer: CleanupRegister,
    unregister_restore: CleanupRegister,
}

impl CleanupFunctions {
    fn candidate() -> Self {
        use frankenlibc_abi::pthread_abi::{
            __pthread_register_cancel_defer, __pthread_unregister_cancel_restore,
            pthread_setcancelstate, pthread_setcanceltype,
        };
        Self {
            set_state: pthread_setcancelstate,
            set_type: pthread_setcanceltype,
            push_defer: _pthread_cleanup_push_defer,
            pop_restore: _pthread_cleanup_pop_restore,
            register_defer: __pthread_register_cancel_defer,
            unregister_restore: __pthread_unregister_cancel_restore,
        }
    }
}

struct HostCleanupFunctions {
    handle: *mut c_void,
    functions: CleanupFunctions,
}

impl HostCleanupFunctions {
    fn new() -> Self {
        // Open the independent GNU provider explicitly. The legacy defer pair
        // can be compat-only, so a missing default version is not a skip.
        // SAFETY: the library name is terminated and RTLD_NOW is a valid mode.
        let handle = unsafe { libc::dlopen(c"libc.so.6".as_ptr(), libc::RTLD_NOW) };
        assert!(!handle.is_null(), "GNU cleanup oracle must be available");
        let symbol = |name: &CStr| {
            // SAFETY: this handle remains open and the symbol is terminated.
            let mut address = unsafe { libc::dlsym(handle, name.as_ptr()) };
            if address.is_null() {
                let version = if cfg!(target_arch = "aarch64") {
                    c"GLIBC_2.17"
                } else {
                    c"GLIBC_2.2.5"
                };
                // SAFETY: both names remain live and the handle is still open.
                address = unsafe { dlvsym(handle, name.as_ptr(), version.as_ptr()) };
            }
            assert!(!address.is_null(), "GNU cleanup oracle lacks {name:?}");
            let mut info = std::mem::MaybeUninit::<libc::Dl_info>::uninit();
            // SAFETY: address belongs to a loaded object and info is writable.
            assert_ne!(unsafe { libc::dladdr(address, info.as_mut_ptr()) }, 0);
            // SAFETY: successful dladdr initialized info, including its name.
            let info = unsafe { info.assume_init() };
            assert!(!info.dli_fname.is_null());
            // SAFETY: dladdr's name remains terminated and live with the handle.
            let provider = unsafe { CStr::from_ptr(info.dli_fname) }.to_bytes();
            assert!(
                provider.ends_with(b"/libc.so.6") || provider == b"libc.so.6",
                "{name:?} resolved outside GNU libc: {provider:?}"
            );
            address
        };
        // SAFETY: each provider-checked symbol has the corresponding GNU ABI.
        let functions = unsafe {
            CleanupFunctions {
                set_state: std::mem::transmute::<*mut c_void, CleanupSetCancel>(symbol(
                    c"pthread_setcancelstate",
                )),
                set_type: std::mem::transmute::<*mut c_void, CleanupSetCancel>(symbol(
                    c"pthread_setcanceltype",
                )),
                push_defer: std::mem::transmute::<*mut c_void, CleanupPush>(symbol(
                    c"_pthread_cleanup_push_defer",
                )),
                pop_restore: std::mem::transmute::<*mut c_void, CleanupPop>(symbol(
                    c"_pthread_cleanup_pop_restore",
                )),
                register_defer: std::mem::transmute::<*mut c_void, CleanupRegister>(symbol(
                    c"__pthread_register_cancel_defer",
                )),
                unregister_restore: std::mem::transmute::<*mut c_void, CleanupRegister>(symbol(
                    c"__pthread_unregister_cancel_restore",
                )),
            }
        };
        Self { handle, functions }
    }
}

impl Drop for HostCleanupFunctions {
    fn drop(&mut self) {
        // SAFETY: every registered buffer was popped before the oracle leaves
        // scope, and no copied function pointer is used after this point.
        unsafe { libc::dlclose(self.handle) };
    }
}

#[derive(Clone, Copy, Debug)]
enum CleanupRegistration {
    Legacy,
    JumpBuffer,
}

#[derive(Debug, PartialEq, Eq)]
struct CleanupTypeObservation {
    results: [c_int; 5],
    after_push: c_int,
    after_pop: c_int,
    callback_calls: usize,
    callback_type: c_int,
    callback_result: c_int,
}

fn observe_cleanup_types(
    functions: CleanupFunctions,
    registration: CleanupRegistration,
    initial_type: c_int,
    body_type: c_int,
    execute: c_int,
) -> CleanupTypeObservation {
    struct Probe {
        set_type: CleanupSetCancel,
        calls: usize,
        cancel_type: c_int,
        result: c_int,
    }
    unsafe extern "C-unwind" fn record_type(argument: *mut c_void) {
        // SAFETY: the case keeps this probe live and cancellation disabled
        // until its matching pop. No assertion or allocation runs in a frame.
        let probe = unsafe { &mut *argument.cast::<Probe>() };
        probe.calls += 1;
        // SAFETY: the selected provider accepts this live output slot; disabled
        // cancellation prevents either setting change from unwinding.
        probe.result = unsafe { (probe.set_type)(0, &mut probe.cancel_type) };
        // SAFETY: restore the just-observed valid type without an output slot.
        probe.result |= unsafe { (probe.set_type)(probe.cancel_type, ptr::null_mut()) };
    }

    // Large enough for the GNU C jump-buffer/private words on x86_64 and
    // aarch64, as well as the smaller legacy cleanup buffer. Cancellation is
    // disabled: these cases register/unregister, never perform a longjmp.
    #[repr(align(16))]
    struct Buffer([usize; 32]);
    let mut buffer = Buffer([0; 32]);
    let buffer = buffer.0.as_mut_ptr().cast::<c_void>();
    let mut probe = Probe {
        set_type: functions.set_type,
        calls: 0,
        cancel_type: -1,
        result: 0,
    };
    let argument = std::ptr::from_mut(&mut probe).cast::<c_void>();
    let (mut saved_state, mut saved_type, mut after_push, mut after_pop) = (0, 0, -1, -1);
    // SAFETY: both providers use these live, aligned buffers and signatures.
    // Cancellation remains disabled while a buffer is registered. Restore both
    // settings and pop the buffer before assertions can unwind.
    let results = unsafe {
        let disable = (functions.set_state)(1, &mut saved_state);
        let enter = (functions.set_type)(initial_type, &mut saved_type);
        match registration {
            CleanupRegistration::Legacy => {
                (functions.push_defer)(buffer, record_type as *mut c_void, argument);
            }
            CleanupRegistration::JumpBuffer => (functions.register_defer)(buffer),
        }
        let change = (functions.set_type)(body_type, &mut after_push);
        match registration {
            CleanupRegistration::Legacy => (functions.pop_restore)(buffer, execute),
            CleanupRegistration::JumpBuffer => {
                (functions.unregister_restore)(buffer);
                // The modern C macro invokes the callback itself after the
                // unregister returns. Its observed cancellation type matters.
                if execute != 0 {
                    record_type(argument);
                }
            }
        }
        let restore_type = (functions.set_type)(saved_type, &mut after_pop);
        let restore_state = (functions.set_state)(saved_state, ptr::null_mut());
        [disable, enter, change, restore_type, restore_state]
    };
    CleanupTypeObservation {
        results,
        after_push,
        after_pop,
        callback_calls: probe.calls,
        callback_type: probe.cancel_type,
        callback_result: probe.result,
    }
}

fn check_cleanup_type_changes_against_gnu() {
    let host = HostCleanupFunctions::new();
    let candidate = CleanupFunctions::candidate();
    let mut mismatches = Vec::new();
    let mut cases = 0;
    for registration in [CleanupRegistration::Legacy, CleanupRegistration::JumpBuffer] {
        for initial_type in [0, 1] {
            for body_type in [0, 1] {
                for execute in [0, 1] {
                    let expected = observe_cleanup_types(
                        host.functions,
                        registration,
                        initial_type,
                        body_type,
                        execute,
                    );
                    let actual = observe_cleanup_types(
                        candidate,
                        registration,
                        initial_type,
                        body_type,
                        execute,
                    );
                    cases += 1;
                    assert_eq!(expected.results, [0; 5]);
                    assert_eq!(expected.after_push, 0, "push must defer cancellation");
                    assert_eq!(expected.callback_calls, execute as usize);
                    assert_eq!(expected.callback_result, 0);
                    if actual != expected {
                        mismatches.push(format!(
                            "{registration:?} initial={initial_type} body={body_type} execute={execute}: GNU={expected:?}, native={actual:?}"
                        ));
                    }
                }
            }
        }
    }
    assert_eq!(cases, 16);
    eprintln!(
        "GNU cleanup type comparisons: {cases} executed, {} mismatches",
        mismatches.len()
    );
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn pthread_cleanup_type_changes_match_gnu() {
    check_cleanup_type_changes_against_gnu();
}

#[test]
fn pthread_cleanup_native_type_changes_match_gnu() {
    use frankenlibc_abi::pthread_abi::{
        pthread_threading_restore_for_tests, pthread_threading_swap_force_native_for_tests,
    };
    struct RestoreBackend(bool);
    impl Drop for RestoreBackend {
        fn drop(&mut self) {
            pthread_threading_restore_for_tests(self.0);
        }
    }
    let _restore = RestoreBackend(pthread_threading_swap_force_native_for_tests());
    check_cleanup_type_changes_against_gnu();
}

#[derive(Debug, PartialEq, Eq)]
struct NestedCleanupTypeObservation {
    results: [c_int; 6],
    in_outer: c_int,
    in_inner: c_int,
    after_inner_pop: c_int,
    after_outer_pop: c_int,
    inner_cb_type: c_int,
    outer_cb_type: c_int,
}

fn observe_nested_cleanup_types(
    functions: CleanupFunctions,
    outer_reg: CleanupRegistration,
    inner_reg: CleanupRegistration,
    initial_type: c_int,
    outer_body_type: c_int,
    inner_body_type: c_int,
) -> NestedCleanupTypeObservation {
    struct Probe {
        set_type: CleanupSetCancel,
        calls: usize,
        cancel_type: c_int,
    }
    unsafe extern "C-unwind" fn record_type(argument: *mut c_void) {
        let probe = unsafe { &mut *argument.cast::<Probe>() };
        probe.calls += 1;
        let _ = unsafe { (probe.set_type)(0, &mut probe.cancel_type) };
        let _ = unsafe { (probe.set_type)(probe.cancel_type, ptr::null_mut()) };
    }

    #[repr(align(16))]
    struct Buffer([usize; 32]);
    let mut outer_buf = Buffer([0; 32]);
    let mut inner_buf = Buffer([0; 32]);
    let outer_ptr = outer_buf.0.as_mut_ptr().cast::<c_void>();
    let inner_ptr = inner_buf.0.as_mut_ptr().cast::<c_void>();
    let mut outer_probe = Probe {
        set_type: functions.set_type,
        calls: 0,
        cancel_type: -1,
    };
    let mut inner_probe = Probe {
        set_type: functions.set_type,
        calls: 0,
        cancel_type: -1,
    };
    let outer_arg = std::ptr::from_mut(&mut outer_probe).cast::<c_void>();
    let inner_arg = std::ptr::from_mut(&mut inner_probe).cast::<c_void>();
    let (mut saved_state, mut saved_type) = (0, 0);
    let (mut in_outer, mut in_inner, mut after_inner_pop, mut after_outer_pop) = (-1, -1, -1, -1);

    let results = unsafe {
        let r0 = (functions.set_state)(1, &mut saved_state);
        let r1 = (functions.set_type)(initial_type, &mut saved_type);
        match outer_reg {
            CleanupRegistration::Legacy => {
                (functions.push_defer)(outer_ptr, record_type as *mut c_void, outer_arg);
            }
            CleanupRegistration::JumpBuffer => (functions.register_defer)(outer_ptr),
        }
        let r2 = (functions.set_type)(outer_body_type, &mut in_outer);
        match inner_reg {
            CleanupRegistration::Legacy => {
                (functions.push_defer)(inner_ptr, record_type as *mut c_void, inner_arg);
            }
            CleanupRegistration::JumpBuffer => (functions.register_defer)(inner_ptr),
        }
        let r3 = (functions.set_type)(inner_body_type, &mut in_inner);
        match inner_reg {
            CleanupRegistration::Legacy => (functions.pop_restore)(inner_ptr, 1),
            CleanupRegistration::JumpBuffer => {
                (functions.unregister_restore)(inner_ptr);
                record_type(inner_arg);
            }
        }
        // Observe type after inner pop without disturbing it before outer pop.
        let _ = (functions.set_type)(0, &mut after_inner_pop);
        let _ = (functions.set_type)(after_inner_pop, ptr::null_mut());
        match outer_reg {
            CleanupRegistration::Legacy => (functions.pop_restore)(outer_ptr, 1),
            CleanupRegistration::JumpBuffer => {
                (functions.unregister_restore)(outer_ptr);
                record_type(outer_arg);
            }
        }
        let r4 = (functions.set_type)(saved_type, &mut after_outer_pop);
        let r5 = (functions.set_state)(saved_state, ptr::null_mut());
        [r0, r1, r2, r3, r4, r5]
    };

    assert_eq!((outer_probe.calls, inner_probe.calls), (1, 1));
    NestedCleanupTypeObservation {
        results,
        in_outer,
        in_inner,
        after_inner_pop,
        after_outer_pop,
        inner_cb_type: inner_probe.cancel_type,
        outer_cb_type: outer_probe.cancel_type,
    }
}

fn check_nested_cleanup_type_changes_against_gnu() {
    let host = HostCleanupFunctions::new();
    let candidate = CleanupFunctions::candidate();
    let mut mismatches = Vec::new();
    let mut cases = 0;
    for outer_reg in [CleanupRegistration::Legacy, CleanupRegistration::JumpBuffer] {
        for inner_reg in [CleanupRegistration::Legacy, CleanupRegistration::JumpBuffer] {
            for initial_type in [0, 1] {
                for outer_body_type in [0, 1] {
                    for inner_body_type in [0, 1] {
                        let expected = observe_nested_cleanup_types(
                            host.functions,
                            outer_reg,
                            inner_reg,
                            initial_type,
                            outer_body_type,
                            inner_body_type,
                        );
                        let actual = observe_nested_cleanup_types(
                            candidate,
                            outer_reg,
                            inner_reg,
                            initial_type,
                            outer_body_type,
                            inner_body_type,
                        );
                        cases += 1;
                        assert_eq!(expected.results, [0; 6]);
                        if actual != expected {
                            mismatches.push(format!(
                                "outer={outer_reg:?} inner={inner_reg:?} init={initial_type} outer_body={outer_body_type} inner_body={inner_body_type}: GNU={expected:?}, candidate={actual:?}"
                            ));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 32);
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn pthread_cleanup_nested_type_changes_match_gnu() {
    check_nested_cleanup_type_changes_against_gnu();
}

#[test]
fn pthread_cleanup_native_nested_type_changes_match_gnu() {
    use frankenlibc_abi::pthread_abi::{
        pthread_threading_restore_for_tests, pthread_threading_swap_force_native_for_tests,
    };
    struct RestoreBackend(bool);
    impl Drop for RestoreBackend {
        fn drop(&mut self) {
            pthread_threading_restore_for_tests(self.0);
        }
    }
    let _restore = RestoreBackend(pthread_threading_swap_force_native_for_tests());
    check_nested_cleanup_type_changes_against_gnu();
}

// ===========================================================================
// Session 13: obstack
// ===========================================================================

// Use libc malloc/free as chunk allocators for obstack tests
unsafe extern "C" {
    fn malloc(size: usize) -> *mut std::ffi::c_void;
    fn free(ptr: *mut std::ffi::c_void);
}

static OBSTACK_CHUNK_ALLOC_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

unsafe extern "C" fn counting_obstack_chunkfun(size: usize) -> *mut u8 {
    OBSTACK_CHUNK_ALLOC_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    unsafe { malloc(size).cast::<u8>() }
}

unsafe extern "C" fn counting_obstack_freefun(ptr: *mut u8) {
    unsafe { free(ptr.cast()) };
}

#[repr(C)]
struct ObstackTestView {
    chunk_size: i64,
    chunk: *mut c_void,
    object_base: *mut u8,
    next_free: *mut u8,
    chunk_limit: *mut u8,
    temp: i64,
    alignment_mask: i32,
    chunkfun: *mut c_void,
    freefun: *mut c_void,
    extra_arg: *mut c_void,
    flags: u32,
}

unsafe extern "C" fn call_obstack_vprintf_chk(
    h: *mut c_void,
    flag: c_int,
    fmt: *const c_char,
    mut args: ...
) -> c_int {
    unsafe { __obstack_vprintf_chk(h, flag, fmt, std::ptr::addr_of_mut!(args).cast()) }
}

unsafe fn obstack_current_object_bytes(h: *mut c_void) -> Vec<u8> {
    let h = h as *const ObstackTestView;
    unsafe {
        assert!(!(*h).object_base.is_null());
        assert!(!(*h).next_free.is_null());
        let len = (*h).next_free.offset_from((*h).object_base);
        assert!(len >= 0, "obstack next_free should not precede object_base");
        std::slice::from_raw_parts((*h).object_base, len as usize).to_vec()
    }
}

#[test]
fn obstack_begin_and_allocated_p() {
    // struct obstack contains pointers, needs 8-byte alignment
    let mut obstack_buf = [0u64; 16]; // 128 bytes, naturally 8-byte aligned
    let h = obstack_buf.as_mut_ptr() as *mut std::ffi::c_void;

    let result = unsafe {
        _obstack_begin(
            h,
            4096,
            8,
            malloc as *mut std::ffi::c_void,
            free as *mut std::ffi::c_void,
        )
    };
    assert_eq!(result, 1, "obstack_begin should succeed");

    // Memory used should be positive (at least one chunk allocated)
    let mem = unsafe { _obstack_memory_used(h) };
    assert!(mem > 0, "memory_used should be > 0 after init");

    // A random stack pointer should NOT be allocated from this obstack
    let stack_var: i32 = 42;
    let r = unsafe { _obstack_allocated_p(h, &stack_var as *const i32 as *const std::ffi::c_void) };
    assert_eq!(r, 0, "stack variable should not be in obstack");

    // Clean up
    unsafe { _obstack_free(h, ptr::null_mut()) };
}

#[test]
fn obstack_begin_rejects_unrepresentable_alignment_without_allocating() {
    let mut obstack_buf = [0u64; 16];
    let h = obstack_buf.as_mut_ptr() as *mut c_void;
    OBSTACK_CHUNK_ALLOC_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);

    for bad_align in [-1 as c_int, i32::MAX] {
        let result = unsafe {
            _obstack_begin(
                h,
                4096,
                bad_align,
                counting_obstack_chunkfun as *mut c_void,
                counting_obstack_freefun as *mut c_void,
            )
        };
        assert_eq!(
            result, 0,
            "unrepresentable alignment {bad_align} should fail closed"
        );
    }
    assert_eq!(
        OBSTACK_CHUNK_ALLOC_CALLS.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "alignment validation should run before chunk allocation"
    );
}

#[test]
fn obstack_begin_rejects_oversized_chunk_without_allocating() {
    let mut obstack_buf = [0u64; 16];
    let h = obstack_buf.as_mut_ptr() as *mut c_void;
    OBSTACK_CHUNK_ALLOC_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);

    let result = unsafe {
        _obstack_begin(
            h,
            -1,
            8,
            counting_obstack_chunkfun as *mut c_void,
            counting_obstack_freefun as *mut c_void,
        )
    };

    assert_eq!(result, 0, "negative chunk size should fail closed");
    assert_eq!(
        OBSTACK_CHUNK_ALLOC_CALLS.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "size validation should run before chunk allocation"
    );
}

#[test]
fn obstack_begin_1_passes_extra_arg_on_initial_chunk_and_free() {
    static EXTRA_ALLOC_CTX: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    static EXTRA_FREE_CTX: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    unsafe extern "C" fn chunk_with_arg(arg: *mut c_void, size: usize) -> *mut u8 {
        EXTRA_ALLOC_CTX.store(arg as usize, std::sync::atomic::Ordering::SeqCst);
        unsafe { malloc(size).cast::<u8>() }
    }
    unsafe extern "C" fn free_with_arg(arg: *mut c_void, ptr: *mut u8) {
        EXTRA_FREE_CTX.store(arg as usize, std::sync::atomic::Ordering::SeqCst);
        unsafe { free(ptr.cast()) };
    }

    let mut ctx_token: usize = 0x51a7_c0de;
    let ctx_ptr = std::ptr::from_mut(&mut ctx_token).cast::<c_void>();
    EXTRA_ALLOC_CTX.store(0, std::sync::atomic::Ordering::SeqCst);
    EXTRA_FREE_CTX.store(0, std::sync::atomic::Ordering::SeqCst);

    let mut obstack_buf = [0u64; 16];
    let h = obstack_buf.as_mut_ptr() as *mut c_void;
    let ok = unsafe {
        frankenlibc_abi::glibc_internal_abi::_obstack_begin_1(
            h,
            128,
            8,
            chunk_with_arg as *mut c_void,
            free_with_arg as *mut c_void,
            ctx_ptr,
        )
    };
    assert_eq!(ok, 1, "_obstack_begin_1 should succeed");
    assert_eq!(
        EXTRA_ALLOC_CTX.load(std::sync::atomic::Ordering::SeqCst),
        ctx_ptr as usize,
        "_obstack_begin_1 must pass extra_arg to chunkfun during initial chunk allocation"
    );
    unsafe { _obstack_free(h, ptr::null_mut()) };
    assert_eq!(
        EXTRA_FREE_CTX.load(std::sync::atomic::Ordering::SeqCst),
        ctx_ptr as usize,
        "_obstack_free must pass extra_arg to freefun"
    );
}

#[test]
fn obstack_begin_large_alignment_keeps_object_inside_chunk() {
    let mut obstack_buf = [0u64; 16];
    let h = obstack_buf.as_mut_ptr() as *mut c_void;

    let result = unsafe { _obstack_begin(h, 64, 4096, malloc as *mut c_void, free as *mut c_void) };
    assert_eq!(result, 1, "large valid alignment should succeed");

    let view = h as *const ObstackTestView;
    unsafe {
        let object_base = (*view).object_base as usize;
        let chunk = (*view).chunk as usize;
        let chunk_limit = (*view).chunk_limit as usize;
        let chunk_payload_start = chunk + (2 * std::mem::size_of::<*mut c_void>());

        assert_eq!(object_base % 4096, 0, "object base should honor alignment");
        assert!(
            object_base >= chunk_payload_start,
            "object base should not point before chunk payload"
        );
        assert!(
            object_base < chunk_limit,
            "object base must stay inside the allocated chunk"
        );
    }

    unsafe { _obstack_free(h, ptr::null_mut()) };
}

#[test]
fn obstack_newchunk_grows() {
    let mut obstack_buf = [0u64; 16]; // 8-byte aligned
    let h = obstack_buf.as_mut_ptr() as *mut std::ffi::c_void;

    let result = unsafe {
        _obstack_begin(
            h,
            64, // small chunk size to force newchunk
            8,
            malloc as *mut std::ffi::c_void,
            free as *mut std::ffi::c_void,
        )
    };
    assert_eq!(result, 1);

    // Request a new chunk larger than initial
    unsafe { _obstack_newchunk(h, 256) };

    // Memory should have grown
    let mem = unsafe { _obstack_memory_used(h) };
    assert!(mem >= 256, "memory should be at least 256 after newchunk");

    unsafe { _obstack_free(h, ptr::null_mut()) };
}

#[test]
fn obstack_printf_chk_formats_into_current_object() {
    let mut obstack_buf = [0u64; 16];
    let h = obstack_buf.as_mut_ptr() as *mut c_void;
    let result = unsafe { _obstack_begin(h, 4096, 8, malloc as *mut c_void, free as *mut c_void) };
    assert_eq!(result, 1);

    let label = CString::new("ok").unwrap();
    let ret = unsafe { __obstack_printf_chk(h, 2, c"chk-%d:%s".as_ptr(), 7i32, label.as_ptr()) };
    assert_eq!(ret, 8);
    let bytes = unsafe { obstack_current_object_bytes(h) };
    assert_eq!(bytes, b"chk-7:ok");

    unsafe { _obstack_free(h, ptr::null_mut()) };
}

#[test]
fn obstack_vprintf_chk_delegates_to_native_formatter() {
    let mut obstack_buf = [0u64; 16];
    let h = obstack_buf.as_mut_ptr() as *mut c_void;
    let result = unsafe { _obstack_begin(h, 4096, 8, malloc as *mut c_void, free as *mut c_void) };
    assert_eq!(result, 1);

    let label = CString::new("vp").unwrap();
    let ret = unsafe { call_obstack_vprintf_chk(h, 1, c"v-%u:%s".as_ptr(), 42u32, label.as_ptr()) };
    assert_eq!(ret, 7);
    let bytes = unsafe { obstack_current_object_bytes(h) };
    assert_eq!(bytes, b"v-42:vp");

    unsafe { _obstack_free(h, ptr::null_mut()) };
}

#[test]
fn obstack_printf_chk_rejects_null_inputs() {
    assert_eq!(
        unsafe { __obstack_printf_chk(ptr::null_mut(), 0, c"ignored".as_ptr()) },
        -1
    );
    assert_eq!(
        unsafe { call_obstack_vprintf_chk(ptr::null_mut(), 0, c"ignored".as_ptr()) },
        -1
    );

    let mut obstack_buf = [0u64; 16];
    let h = obstack_buf.as_mut_ptr() as *mut c_void;
    let result = unsafe { _obstack_begin(h, 4096, 8, malloc as *mut c_void, free as *mut c_void) };
    assert_eq!(result, 1);
    assert_eq!(unsafe { __obstack_printf_chk(h, 0, ptr::null()) }, -1);
    assert_eq!(unsafe { call_obstack_vprintf_chk(h, 0, ptr::null()) }, -1);
    unsafe { _obstack_free(h, ptr::null_mut()) };
}

// ===========================================================================
// Session 13: __asprintf, __printf_fp, _dl_find_object
// ===========================================================================

#[test]
fn asprintf_internal_forwards_variadic_arguments() {
    let mut output = ptr::null_mut();
    let count = unsafe {
        __asprintf(
            &mut output,
            c"%s:%d".as_ptr(),
            c"hello".as_ptr(),
            17 as c_int,
        )
    };
    assert_eq!(count, 8);
    assert!(!output.is_null());
    assert_eq!(unsafe { CStr::from_ptr(output) }.to_bytes(), b"hello:17");
    // SAFETY: the native alias allocates with FrankenLibC's allocator, which
    // remains distinct from the host free declared for obstack tests below.
    unsafe { frankenlibc_abi::malloc_abi::free(output.cast()) };

    output = ptr::null_mut();
    assert_eq!(unsafe { __asprintf(&mut output, c"".as_ptr()) }, 0);
    assert!(!output.is_null());
    assert_eq!(unsafe { CStr::from_ptr(output) }.to_bytes(), b"");
    // SAFETY: release through the allocator that produced the empty string.
    unsafe { frankenlibc_abi::malloc_abi::free(output.cast()) };

    assert_eq!(
        unsafe { __asprintf(ptr::null_mut(), c"ignored".as_ptr()) },
        -1
    );
}

#[test]
fn printf_fp_returns_negative() {
    let r = unsafe { __printf_fp(ptr::null_mut(), ptr::null(), ptr::null()) };
    assert_eq!(r, -1);
}

#[path = "common/dlsym_oracle.rs"]
mod printf_fp_oracle;

/// Keep the GNU callback layout explicit: the two u16 fields share the C
/// bitfield/user word, and pad follows them at offset sixteen.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct FpCallbackInfo {
    precision: c_int,
    width: c_int,
    spec: libc::wchar_t,
    flags: u16,
    user: u16,
    pad: libc::wchar_t,
}

type FpCallback =
    unsafe extern "C-unwind" fn(*mut c_void, *const c_void, *const *const c_void) -> c_int;
type FpFinish = unsafe extern "C-unwind" fn(*mut c_void) -> c_int;

// Keep the regression executable against the original C-only stub as well
// as the repaired C-unwind helper; call its declared type without transmuting
// a function pointer or substituting a test implementation.
unsafe extern "C-unwind" fn native_fp_callback(
    stream: *mut c_void,
    info: *const c_void,
    args: *const *const c_void,
) -> c_int {
    // SAFETY: the test supplies a live FILE, metadata and argument-address slot.
    unsafe { __printf_fp(stream, info, args) }
}

struct FpOracleApi {
    render: FpCallback,
    memory: unsafe extern "C" fn(*mut c_void, usize, *const c_char) -> *mut c_void,
    wide_memory: unsafe extern "C" fn(*mut *mut u32, *mut usize) -> *mut c_void,
    flush: FpFinish,
    close: FpFinish,
    error: FpFinish,
    errno: unsafe extern "C" fn() -> *mut c_int,
    free: unsafe extern "C" fn(*mut c_void),
}

impl FpOracleApi {
    fn new(native: bool) -> Self {
        use frankenlibc_abi::{malloc_abi, stdio_abi, wchar_abi};
        if native {
            Self {
                render: native_fp_callback,
                memory: stdio_abi::fmemopen,
                wide_memory: wchar_abi::open_wmemstream,
                flush: stdio_abi::fflush,
                close: stdio_abi::fclose,
                error: stdio_abi::ferror,
                errno: __errno_location,
                free: malloc_abi::free,
            }
        } else {
            // SAFETY: each signature matches the GNU declaration. The common
            // resolver rejects an oracle that resolves to the tested frontend.
            unsafe {
                Self {
                    render: printf_fp_oracle::host_fn(c"__printf_fp", __printf_fp as *const ()),
                    memory: printf_fp_oracle::host_fn(
                        c"fmemopen",
                        stdio_abi::fmemopen as *const (),
                    ),
                    wide_memory: printf_fp_oracle::host_fn(
                        c"open_wmemstream",
                        wchar_abi::open_wmemstream as *const (),
                    ),
                    flush: printf_fp_oracle::host_fn(c"fflush", stdio_abi::fflush as *const ()),
                    close: printf_fp_oracle::host_fn(c"fclose", stdio_abi::fclose as *const ()),
                    error: printf_fp_oracle::host_fn(c"ferror", stdio_abi::ferror as *const ()),
                    errno: printf_fp_oracle::host_fn(
                        c"__errno_location",
                        __errno_location as *const (),
                    ),
                    free: printf_fp_oracle::host_fn(c"free", malloc_abi::free as *const ()),
                }
            }
        }
    }

    /// Both providers receive the same metadata and argument bytes, but each
    /// owns its own FILE, errno location and allocation/free pair.
    unsafe fn output(
        &self,
        info: &FpCallbackInfo,
        value: *const c_void,
    ) -> (c_int, c_int, Vec<u32>) {
        let args = [value];
        if info.flags & (1 << 10) != 0 {
            let mut buffer = ptr::null_mut();
            let mut length = 0usize;
            // SAFETY: the output slots remain alive through closing the stream.
            let stream = unsafe { (self.wide_memory)(&mut buffer, &mut length) };
            assert!(!stream.is_null());
            // SAFETY: all callback metadata and the value are live for the call.
            let (result, error) = unsafe {
                *(self.errno)() = libc::E2BIG;
                let result = (self.render)(
                    stream,
                    (info as *const FpCallbackInfo).cast(),
                    args.as_ptr(),
                );
                (result, *(self.errno)())
            };
            assert_eq!(unsafe { (self.flush)(stream) }, 0);
            assert_eq!(unsafe { (self.close)(stream) }, 0);
            assert!(!buffer.is_null());
            // SAFETY: successful close publishes length initialized wide chars.
            let output = unsafe { std::slice::from_raw_parts(buffer, length).to_vec() };
            assert_eq!(unsafe { *buffer.add(length) }, 0);
            unsafe { (self.free)(buffer.cast()) };
            (result, error, output)
        } else {
            let mut buffer = [0xa5u8; 8192];
            // SAFETY: fmemopen borrows the initialized buffer until close.
            let stream =
                unsafe { (self.memory)(buffer.as_mut_ptr().cast(), buffer.len(), c"w".as_ptr()) };
            assert!(!stream.is_null());
            // SAFETY: callback pointers and stream are live, as in the wide arm.
            let (result, error) = unsafe {
                *(self.errno)() = libc::E2BIG;
                let result = (self.render)(
                    stream,
                    (info as *const FpCallbackInfo).cast(),
                    args.as_ptr(),
                );
                (result, *(self.errno)())
            };
            assert_eq!(unsafe { (self.flush)(stream) }, 0);
            assert_eq!(unsafe { (self.close)(stream) }, 0);
            let length = buffer
                .iter()
                .position(|&byte| byte == 0)
                .expect("terminator");
            assert!(buffer[length + 1..].iter().all(|&byte| byte == 0xa5));
            (
                result,
                error,
                buffer[..length]
                    .iter()
                    .map(|&byte| u32::from(byte))
                    .collect(),
            )
        }
    }
}

#[test]
fn printf_fp_double_formats_match_live_gnu() {
    assert_eq!(std::mem::size_of::<FpCallbackInfo>(), 20);
    assert_eq!(std::mem::offset_of!(FpCallbackInfo, pad), 16);
    let native = FpOracleApi::new(true);
    let host = FpOracleApi::new(false);
    let values = [
        0.0,
        -0.0,
        1.25,
        -1.25,
        9.999,
        1e20,
        1e-20,
        f64::from_bits(1),
        f64::MAX,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NAN,
    ];
    for value in values {
        for conversion in *b"eEfFgG" {
            for precision in [-1, 0, 2, 17] {
                for (width, flags, pad) in [
                    (0, 0, b' '),
                    (23, 1 << 6, b' '),
                    (23, (1 << 3) | (1 << 4), b'0'),
                    (23, (1 << 5) | (1 << 6), b' '),
                    (23, (1 << 5) | (1 << 6), b'0'),
                    (23, 1 << 4, b'x'),
                    (23, (1 << 5) | (1 << 6), b'x'),
                ] {
                    for wide in [false, true] {
                        let info = FpCallbackInfo {
                            precision,
                            width,
                            spec: conversion as libc::wchar_t,
                            flags: flags | if wide { 1 << 10 } else { 0 },
                            user: 0,
                            pad: pad as libc::wchar_t,
                        };
                        let value_ptr = (&value as *const f64).cast();
                        let expected = unsafe { host.output(&info, value_ptr) };
                        assert_eq!(expected.0 as usize, expected.2.len(), "GNU {info:?}");
                        assert_eq!(
                            unsafe { native.output(&info, value_ptr) },
                            expected,
                            "{info:?}, value bits {:016x}",
                            value.to_bits()
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn printf_fp_localized_width_counts_characters_and_returns_bytes() {
    use frankenlibc_core::stdio::printf::{clear_thread_numeric, set_thread_numeric};
    struct RestoreNumeric;
    impl Drop for RestoreNumeric {
        fn drop(&mut self) {
            clear_thread_numeric();
        }
    }
    let native = FpOracleApi::new(true);
    let _restore = RestoreNumeric;
    // GNU fr_FR grouping, installed directly in the formatter's thread-local
    // cache so this regression does not depend on host locale data packages.
    set_thread_numeric(b",", "\u{202f}".as_bytes(), &[3, 0]);
    let value = 1_234_567.25f64;
    let digits = "1\u{202f}234\u{202f}567,25";
    for pad in [' ', '0', 'x'] {
        for left in [false, true] {
            let padding = pad.to_string().repeat(10);
            let expected = if left {
                format!("+{digits}{padding}")
            } else if pad == '0' {
                format!("+{padding}{digits}")
            } else {
                format!("{padding}+{digits}")
            };
            assert_eq!(expected.chars().count(), 23);
            assert_eq!(expected.len(), 27);
            for wide in [false, true] {
                let info = FpCallbackInfo {
                    precision: 2,
                    width: 23,
                    spec: b'f' as libc::wchar_t,
                    flags: (1 << 6)
                        | (1 << 7)
                        | if left { 1 << 5 } else { 0 }
                        | if wide { 1 << 10 } else { 0 },
                    user: 0,
                    pad: pad as libc::wchar_t,
                };
                let output = if wide {
                    expected.chars().map(u32::from).collect()
                } else {
                    expected.bytes().map(u32::from).collect()
                };
                assert_eq!(
                    unsafe { native.output(&info, (&value as *const f64).cast()) },
                    (if wide { 23 } else { 27 }, libc::E2BIG, output),
                    "{info:?}"
                );
            }
        }
    }
}

#[test]
fn printf_fp_wide_padding_matches_gnu_byte_conversion() {
    let native = FpOracleApi::new(true);
    let host = FpOracleApi::new(false);
    for value in [1.25f64, -1.25, f64::INFINITY, f64::NAN] {
        for pad in ['\u{202f}', '\u{2605}', '\u{1030}'] {
            for left in [false, true] {
                let info = FpCallbackInfo {
                    precision: 2,
                    width: 12,
                    spec: b'f' as libc::wchar_t,
                    flags: (1 << 6) | (1 << 10) | if left { 1 << 5 } else { 0 },
                    user: 0,
                    pad: pad as libc::wchar_t,
                };
                let value_ptr = (&value as *const f64).cast();
                assert_eq!(
                    unsafe { native.output(&info, value_ptr) },
                    unsafe { host.output(&info, value_ptr) },
                    "{info:?}, bits={:016x}",
                    value.to_bits()
                );
            }
        }
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn printf_fp_long_double_preserves_extended_range_and_precision() {
    let native = FpOracleApi::new(true);
    let host = FpOracleApi::new(false);
    // Exact x87 encodings, independent of the native float conversion code:
    // 1 + 2^-63, pi, 2^1024, a subnormal, negative zero and infinity.
    for (significand, exponent) in [
        (0x8000_0000_0000_0001u64, 0x3fffu16),
        (0xc90f_daa2_2168_c235, 0x4000),
        (0x8000_0000_0000_0000, 0x43ff),
        (1, 0),
        (0, 0x8000),
        (0x8000_0000_0000_0000, 0x7fff),
    ] {
        let mut value = [0u8; 16];
        value[..8].copy_from_slice(&significand.to_ne_bytes());
        value[8..10].copy_from_slice(&exponent.to_ne_bytes());
        for conversion in *b"eEfFgG" {
            for precision in [0, 6, 25] {
                for wide in [false, true] {
                    let info = FpCallbackInfo {
                        precision,
                        width: 30,
                        spec: conversion as libc::wchar_t,
                        flags: 1 | (1 << 6) | if wide { 1 << 10 } else { 0 },
                        user: 0,
                        pad: b'0' as libc::wchar_t,
                    };
                    let expected = unsafe { host.output(&info, value.as_ptr().cast()) };
                    assert_eq!(expected.0 as usize, expected.2.len());
                    assert_eq!(
                        unsafe { native.output(&info, value.as_ptr().cast()) },
                        expected,
                        "{info:?}, x87={value:02x?}"
                    );
                }
            }
        }
    }
}

#[test]
fn printf_fp_stream_errors_match_live_gnu() {
    for native in [false, true] {
        let api = FpOracleApi::new(native);
        let mut buffer = *b"unchanged\0";
        let original = buffer;
        // SAFETY: a read-only memory stream with a live backing buffer.
        let stream =
            unsafe { (api.memory)(buffer.as_mut_ptr().cast(), buffer.len(), c"r".as_ptr()) };
        assert!(!stream.is_null());
        let info = FpCallbackInfo {
            precision: 2,
            width: 0,
            spec: b'f' as libc::wchar_t,
            flags: 0,
            user: 0,
            pad: b' ' as libc::wchar_t,
        };
        let value = 1.25f64;
        let args = [(&value as *const f64).cast::<c_void>()];
        // SAFETY: the read-only stream rejects the attempted output, and the
        // value and metadata are valid for both independent providers.
        unsafe {
            *(api.errno)() = 0;
            assert_eq!(
                (api.render)(
                    stream,
                    (&info as *const FpCallbackInfo).cast(),
                    args.as_ptr()
                ),
                -1,
                "native={native}"
            );
            assert_eq!(*(api.errno)(), libc::EBADF, "native={native}");
            assert_ne!((api.error)(stream), 0, "native={native}");
            assert_eq!((api.close)(stream), 0);
        }
        assert_eq!(buffer, original);
    }
}

#[test]
fn printf_fp_binary128_keeps_bits_beyond_double_precision() {
    let native = FpOracleApi::new(true);
    let host = FpOracleApi::new(false);
    // 1 + 2^-112 and 2^1024: neither value can be narrowed to double.
    for value in [(0x3fffu128 << 112) | 1, 0x43ffu128 << 112] {
        for conversion in *b"eEfFgG" {
            for wide in [false, true] {
                let info = FpCallbackInfo {
                    precision: 40,
                    width: 0,
                    spec: conversion as libc::wchar_t,
                    flags: 1 | (1 << 12) | if wide { 1 << 10 } else { 0 },
                    user: 0,
                    pad: b' ' as libc::wchar_t,
                };
                let value_ptr = (&value as *const u128).cast();
                let expected = unsafe { host.output(&info, value_ptr) };
                assert_eq!(expected.0 as usize, expected.2.len());
                assert_eq!(
                    unsafe { native.output(&info, value_ptr) },
                    expected,
                    "{info:?}, binary128={value:032x}"
                );
            }
        }
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn printf_fp_obeys_all_rounding_modes() {
    use frankenlibc_abi::fenv_abi::{fegetround, fesetround};
    struct Restore(c_int);
    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: restore the calling thread's saved floating environment.
            unsafe { fesetround(self.0) };
        }
    }
    let _restore = Restore(unsafe { fegetround() });
    let native = FpOracleApi::new(true);
    let host = FpOracleApi::new(false);
    // x86 fenv encodings: nearest, downward, upward, toward zero.
    for rounding in [0, 0x400, 0x800, 0xc00] {
        assert_eq!(unsafe { fesetround(rounding) }, 0);
        for value in [2.5f64, -2.5, 0.125, -0.125, 9.999, -9.999] {
            for conversion in *b"efg" {
                for precision in [0, 2] {
                    let info = FpCallbackInfo {
                        precision,
                        width: 12,
                        spec: conversion as libc::wchar_t,
                        flags: 1 << 6,
                        user: 0,
                        pad: b'0' as libc::wchar_t,
                    };
                    let value_ptr = (&value as *const f64).cast();
                    assert_eq!(
                        unsafe { native.output(&info, value_ptr) },
                        unsafe { host.output(&info, value_ptr) },
                        "{info:?}, rounding={rounding:#x}, bits={:016x}",
                        value.to_bits()
                    );
                }
            }
        }
    }
}

#[test]
fn overflow_family_routes_through_native_stream_helpers() {
    let stream = unsafe { tmpfile() };
    assert!(
        !stream.is_null(),
        "tmpfile should create a native test stream"
    );

    assert_eq!(unsafe { __overflow(stream, b'A' as c_int) }, b'A' as c_int);
    assert_eq!(unsafe { __overflow(stream, b'B' as c_int) }, b'B' as c_int);
    assert_eq!(unsafe { __overflow(stream, 0x123) }, 0x23);
    assert_eq!(unsafe { __overflow(stream, -2) }, 0xFE);
    assert_eq!(unsafe { __overflow(stream, libc::EOF) }, 0);
    assert_eq!(unsafe { __fseeko64(stream, 0, libc::SEEK_SET) }, 0);

    assert_eq!(unsafe { __underflow(stream) }, b'A' as c_int);
    assert_eq!(unsafe { __uflow(stream) }, b'A' as c_int);
    assert_eq!(unsafe { __uflow(stream) }, b'B' as c_int);
    assert_eq!(unsafe { __uflow(stream) }, 0x23);
    assert_eq!(unsafe { __uflow(stream) }, 0xFE);

    assert_eq!(unsafe { fclose(stream) }, 0);
}

#[test]
fn wide_overflow_family_routes_through_native_stream_helpers() {
    let stream = unsafe { tmpfile() };
    assert!(
        !stream.is_null(),
        "tmpfile should create a native wide test stream"
    );
    let wide_eof = usize::MAX as libc::wchar_t;

    assert_eq!(
        unsafe { __woverflow(stream, b'W' as libc::wchar_t) },
        b'W' as libc::wchar_t
    );
    assert_eq!(
        unsafe { __woverflow(stream, b'X' as libc::wchar_t) },
        b'X' as libc::wchar_t
    );
    assert_eq!(unsafe { __woverflow(stream, wide_eof) }, 0);
    assert_eq!(unsafe { __fseeko64(stream, 0, libc::SEEK_SET) }, 0);

    assert_eq!(unsafe { __wunderflow(stream) }, b'W' as libc::wchar_t);
    assert_eq!(unsafe { __wuflow(stream) }, b'W' as libc::wchar_t);
    assert_eq!(unsafe { __wuflow(stream) }, b'X' as libc::wchar_t);
    assert_eq!(unsafe { __wuflow(stream) }, wide_eof);

    assert_eq!(unsafe { fclose(stream) }, 0);
}

#[test]
fn overflow_family_null_streams_fail_with_einval() {
    unsafe { *__errno_location() = 0 };
    let r = unsafe { __overflow(ptr::null_mut(), b'A' as c_int) };
    assert_eq!(r, libc::EOF);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);

    unsafe { *__errno_location() = 0 };
    let r = unsafe { __uflow(ptr::null_mut()) };
    assert_eq!(r, libc::EOF);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);

    unsafe { *__errno_location() = 0 };
    let r = unsafe { __underflow(ptr::null_mut()) };
    assert_eq!(r, libc::EOF);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn wide_overflow_family_null_streams_fail_with_wide_eof() {
    let wide_eof = usize::MAX as libc::wchar_t;

    unsafe { *__errno_location() = 0 };
    let r = unsafe { __woverflow(ptr::null_mut(), 'A' as i32) };
    assert_eq!(r, wide_eof);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);

    unsafe { *__errno_location() = 0 };
    let r = unsafe { __wuflow(ptr::null_mut()) };
    assert_eq!(r, wide_eof);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);

    unsafe { *__errno_location() = 0 };
    let r = unsafe { __wunderflow(ptr::null_mut()) };
    assert_eq!(r, wide_eof);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

// ===========================================================================
// res_* public forwarders (delegate to native __res_* implementations)
// ===========================================================================

#[test]
fn res_mkquery_null_returns_error() {
    // res_mkquery with null dname should return -1 (via __res_mkquery GCT)
    let r = unsafe {
        res_mkquery(
            0,
            ptr::null(),
            1, // C_IN
            1, // T_A
            ptr::null(),
            0,
            ptr::null(),
            ptr::null_mut(),
            0,
        )
    };
    assert!(r <= 0);
}

#[test]
fn res_nmkquery_null_statp_returns_error() {
    let r = unsafe {
        res_nmkquery(
            ptr::null_mut(),
            0,
            ptr::null(),
            1,
            1,
            ptr::null(),
            0,
            ptr::null(),
            ptr::null_mut(),
            0,
        )
    };
    assert!(r <= 0);
}

#[test]
fn res_nquery_null_statp_returns_error() {
    let r = unsafe { res_nquery(ptr::null_mut(), ptr::null(), 1, 1, ptr::null_mut(), 0) };
    assert!(r <= 0);
}

#[test]
fn res_nquerydomain_null_returns_error() {
    let r = unsafe {
        res_nquerydomain(
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            1,
            1,
            ptr::null_mut(),
            0,
        )
    };
    assert!(r <= 0);
}

#[test]
fn res_nsearch_null_returns_error() {
    let r = unsafe { res_nsearch(ptr::null_mut(), ptr::null(), 1, 1, ptr::null_mut(), 0) };
    assert!(r <= 0);
}

#[test]
fn res_nsend_null_returns_error() {
    let r = unsafe { res_nsend(ptr::null_mut(), ptr::null(), 0, ptr::null_mut(), 0) };
    assert!(r <= 0);
}

#[test]
fn res_querydomain_null_returns_error() {
    let r = unsafe { res_querydomain(ptr::null(), ptr::null(), 1, 1, ptr::null_mut(), 0) };
    assert!(r <= 0);
}

#[test]
fn res_send_null_returns_error() {
    let r = unsafe { res_send(ptr::null(), 0, ptr::null_mut(), 0) };
    assert!(r <= 0);
}

// ===========================================================================
// Session 14: nativized DNS + f128 tests
// ===========================================================================

#[test]
fn res_mkquery_builds_valid_query() {
    let name = CString::new("example.com").unwrap();
    let mut buf = [0u8; 512];
    let len = unsafe {
        __res_mkquery(
            0, // QUERY
            name.as_ptr(),
            1, // C_IN
            1, // T_A
            ptr::null(),
            0,
            ptr::null(),
            buf.as_mut_ptr().cast(),
            512,
        )
    };
    // Minimum: 12 (header) + 13 (example.com encoded) + 4 (qtype+qclass) = 29
    assert!(len >= 29, "expected >= 29 bytes, got {len}");
    // QR bit should be 0 (query), RD bit should be 1
    assert_eq!(buf[2] & 0x80, 0, "QR should be 0 (query)");
    assert_eq!(buf[2] & 0x01, 1, "RD should be 1");
    // QDCOUNT should be 1
    assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 1);
}

#[test]
fn res_mkquery_unsupported_op_returns_error() {
    let name = CString::new("test.com").unwrap();
    let mut buf = [0u8; 512];
    let len = unsafe {
        __res_mkquery(
            1, // IQUERY — unsupported
            name.as_ptr(),
            1,
            1,
            ptr::null(),
            0,
            ptr::null(),
            buf.as_mut_ptr().cast(),
            512,
        )
    };
    assert_eq!(len, -1);
}

#[test]
fn res_mkquery_buffer_too_small_returns_error() {
    let name = CString::new("example.com").unwrap();
    let mut buf = [0u8; 10]; // too small
    let len = unsafe {
        __res_mkquery(
            0,
            name.as_ptr(),
            1,
            1,
            ptr::null(),
            0,
            ptr::null(),
            buf.as_mut_ptr().cast(),
            10,
        )
    };
    assert_eq!(len, -1);
}

#[test]
fn res_mkquery_rejects_invalid_domain_names() {
    let invalid_domains = [
        String::from_utf8(vec![b'a'; 64]).unwrap(),
        "a..b".to_owned(),
    ];
    for invalid in invalid_domains {
        let name = CString::new(invalid.as_str()).unwrap();
        let mut buf = [0u8; 512];
        clear_errno();
        let len = unsafe {
            __res_mkquery(
                0,
                name.as_ptr(),
                1,
                1,
                ptr::null(),
                0,
                ptr::null(),
                buf.as_mut_ptr().cast(),
                512,
            )
        };
        assert_eq!(len, -1, "invalid domain {invalid:?} should fail");
        assert_eq!(errno_value(), libc::EMSGSIZE);
    }
}

#[test]
fn res_send_null_msg_returns_error() {
    let r = unsafe { __res_send(ptr::null(), 0, ptr::null_mut(), 0) };
    assert_eq!(r, -1);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn res_send_rejects_tracked_short_query() {
    unsafe {
        let query = malloc_tracked_zeroed_bytes(12);
        let mut answer = [0u8; 32];
        let r = __res_send(query, 13, answer.as_mut_ptr().cast(), answer.len() as c_int);
        assert_eq!(r, -1);
        assert!(answer.iter().all(|byte| *byte == 0));
        frankenlibc_abi::malloc_abi::free(query);
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn res_send_rejects_tracked_short_answer() {
    unsafe {
        let query = [0u8; 12];
        let answer = malloc_tracked_zeroed_bytes(1);
        let r = __res_send(query.as_ptr().cast(), query.len() as c_int, answer, 512);
        assert_eq!(r, -1);
        assert_eq!(answer.cast::<u8>().read(), 0);
        frankenlibc_abi::malloc_abi::free(answer);
    }
}

#[test]
fn res_state_returns_non_null() {
    let state = unsafe { __res_state() };
    assert!(
        !state.is_null(),
        "__res_state should return non-null TLS pointer"
    );
    // Calling twice in the same thread should return the same pointer.
    let state2 = unsafe { __res_state() };
    assert_eq!(
        state, state2,
        "__res_state should be stable within a thread"
    );
}

#[test]
fn strtof128_internal_parses_number() {
    let input = CString::new("3.25").unwrap();
    let mut endptr: *mut libc::c_char = ptr::null_mut();
    let val = unsafe { __strtof128_internal(input.as_ptr(), &mut endptr, 0) };
    assert!((val - 3.25f128).abs() < 1e-10f128);
    assert!(!endptr.is_null());
}

#[test]
fn strtof128_internal_null_returns_zero() {
    let input = CString::new("").unwrap();
    let mut endptr: *mut libc::c_char = ptr::null_mut();
    let val = unsafe { __strtof128_internal(input.as_ptr(), &mut endptr, 0) };
    assert_eq!(val, 0.0f128);
}

#[test]
fn wcstof128_internal_parses_number() {
    let input: Vec<i32> = "1.625\0".chars().map(|c| c as i32).collect();
    let mut endptr: *mut i32 = ptr::null_mut();
    let val = unsafe { __wcstof128_internal(input.as_ptr(), &mut endptr, 0) };
    assert!((val - 1.625).abs() < 1e-10);
}

#[test]
fn dl_find_object_returns_not_found() {
    let r = unsafe { _dl_find_object(ptr::null_mut(), ptr::null_mut()) };
    assert_eq!(r, -1);
}

// ===========================================================================
// Session 19: Native DNS name functions (__ns_name_* batch)
// ===========================================================================

#[test]
fn ns_name_ntop_converts_wire_to_dotted() {
    // Wire format: \x07example\x03com\x00
    let wire: &[u8] = &[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ];
    let mut buf = [0i8; 256];
    let ret = unsafe { __ns_name_ntop(wire.as_ptr(), buf.as_mut_ptr(), 256) };
    assert!(ret > 0, "ns_name_ntop should return positive length");
    let s = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
    assert_eq!(s.to_str().unwrap(), "example.com");
}

#[test]
fn ns_name_ntop_root_domain() {
    let wire: &[u8] = &[0]; // root domain
    let mut buf = [0i8; 256];
    let ret = unsafe { __ns_name_ntop(wire.as_ptr(), buf.as_mut_ptr(), 256) };
    assert!(ret > 0);
    let s = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
    assert_eq!(s.to_str().unwrap(), ".");
}

#[test]
fn ns_name_pton_converts_dotted_to_wire() {
    let name = CString::new("example.com").unwrap();
    let mut buf = [0u8; 256];
    let ret = unsafe { __ns_name_pton(name.as_ptr(), buf.as_mut_ptr(), 256) };
    assert!(ret >= 0, "ns_name_pton should succeed");
    // Verify wire format: \x07example\x03com\x00
    assert_eq!(buf[0], 7); // "example" length
    assert_eq!(&buf[1..8], b"example");
    assert_eq!(buf[8], 3); // "com" length
    assert_eq!(&buf[9..12], b"com");
    assert_eq!(buf[12], 0); // terminator
}

#[test]
fn ns_name_pton_fully_qualified() {
    let name = CString::new("example.com.").unwrap();
    let mut buf = [0u8; 256];
    let ret = unsafe { __ns_name_pton(name.as_ptr(), buf.as_mut_ptr(), 256) };
    assert_eq!(
        ret, 1,
        "trailing dot means fully qualified, should return 1"
    );
}

#[test]
fn ns_name_unpack_simple() {
    // Message containing an uncompressed name: \x07example\x03com\x00
    let msg: &[u8] = &[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ];
    let mut buf = [0u8; 255];
    let ret = unsafe {
        __ns_name_unpack(
            msg.as_ptr(),
            msg.as_ptr().add(msg.len()),
            msg.as_ptr(),
            buf.as_mut_ptr(),
            255,
        )
    };
    assert!(ret > 0, "ns_name_unpack should return consumed bytes");
    assert_eq!(ret as usize, msg.len());
}

#[test]
fn ns_name_unpack_with_compression() {
    // Simulate a message with a compression pointer.
    // bytes 0-12: \x07example\x03com\x00  (the name)
    // bytes 13-14: \xC0\x00  (compression pointer to offset 0)
    let msg: &[u8] = &[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0xC0, 0x00,
    ];
    let mut buf = [0u8; 255];
    let ret = unsafe {
        __ns_name_unpack(
            msg.as_ptr(),
            msg.as_ptr().add(msg.len()),
            msg.as_ptr().add(13), // start at compression pointer
            buf.as_mut_ptr(),
            255,
        )
    };
    assert!(ret > 0, "ns_name_unpack should follow compression pointer");
    assert_eq!(ret, 2, "should consume 2 bytes (the compression pointer)");
    // Result should be the uncompressed name
    assert_eq!(buf[0], 7);
    assert_eq!(&buf[1..8], b"example");
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn internal_ns_name_unpack_rejects_tracked_short_message_span() {
    unsafe {
        let raw = malloc_tracked_zeroed_bytes(1).cast::<u8>();
        *raw = 0;
        let oversized_eom = raw.wrapping_add(2);
        let mut dst = [0x7eu8; 8];
        clear_errno();
        let ret = __ns_name_unpack(raw, oversized_eom, raw, dst.as_mut_ptr(), dst.len());
        assert_eq!(ret, -1);
        assert_eq!(errno_value(), libc::EMSGSIZE);
        assert_eq!(dst[0], 0x7e);
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

#[test]
fn ns_name_pack_simple() {
    // Pack an uncompressed wire-format name
    let src: &[u8] = &[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ];
    let mut dst = [0u8; 256];
    let ret = unsafe {
        __ns_name_pack(
            src.as_ptr(),
            dst.as_mut_ptr(),
            256,
            ptr::null_mut(),
            ptr::null(),
        )
    };
    assert_eq!(ret as usize, src.len());
    assert_eq!(&dst[..src.len()], src);
}

#[test]
fn ns_name_skip_uncompressed() {
    let msg: &[u8] = &[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 42,
    ];
    let mut ptr: *const u8 = msg.as_ptr();
    let eom = unsafe { msg.as_ptr().add(msg.len()) };
    let ret = unsafe { __ns_name_skip(&mut ptr, eom) };
    assert_eq!(ret, 0, "ns_name_skip should succeed");
    // ptr should now point past the name (to the 42 byte)
    assert_eq!(unsafe { ptr.offset_from(msg.as_ptr()) } as usize, 13);
}

#[test]
fn ns_name_skip_compressed() {
    let msg: &[u8] = &[0xC0, 0x00, 42]; // compression pointer + trailing data
    let mut ptr: *const u8 = msg.as_ptr();
    let eom = unsafe { msg.as_ptr().add(msg.len()) };
    let ret = unsafe { __ns_name_skip(&mut ptr, eom) };
    assert_eq!(ret, 0);
    assert_eq!(unsafe { ptr.offset_from(msg.as_ptr()) } as usize, 2);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn internal_ns_name_skip_rejects_tracked_short_message() {
    unsafe {
        let raw = malloc_tracked_zeroed_bytes(1).cast::<u8>();
        *raw = 0;
        let mut ptr = raw.cast_const();
        let eom = raw.wrapping_add(2).cast_const();
        let ret = __ns_name_skip(&mut ptr, eom);
        assert_eq!(ret, -1);
        assert_eq!(ptr, raw.cast_const());
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

#[test]
fn ns_name_uncompress_roundtrip() {
    let msg: &[u8] = &[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ];
    let mut buf = [0i8; 256];
    let ret = unsafe {
        __ns_name_uncompress(
            msg.as_ptr(),
            msg.as_ptr().add(msg.len()),
            msg.as_ptr(),
            buf.as_mut_ptr(),
            256,
        )
    };
    assert!(ret > 0);
    let s = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
    assert_eq!(s.to_str().unwrap(), "example.com");
}

#[test]
fn ns_name_compress_roundtrip() {
    let name = CString::new("test.example.com").unwrap();
    let mut wire = [0u8; 256];
    let ret = unsafe {
        __ns_name_compress(
            name.as_ptr(),
            wire.as_mut_ptr(),
            256,
            ptr::null_mut(),
            ptr::null(),
        )
    };
    assert!(ret > 0, "ns_name_compress should succeed");
    // Now uncompress to verify roundtrip
    let mut dotted = [0i8; 256];
    let ret2 = unsafe {
        __ns_name_uncompress(
            wire.as_ptr(),
            wire.as_ptr().add(ret as usize),
            wire.as_ptr(),
            dotted.as_mut_ptr(),
            256,
        )
    };
    assert!(ret2 > 0);
    let s = unsafe { std::ffi::CStr::from_ptr(dotted.as_ptr()) };
    assert_eq!(s.to_str().unwrap(), "test.example.com");
}

#[test]
fn ns_name_uncompressed_p_returns_true_for_simple() {
    let msg: &[u8] = &[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ];
    let ret = unsafe {
        __ns_name_uncompressed_p(msg.as_ptr(), msg.as_ptr().add(msg.len()), msg.as_ptr())
    };
    assert_eq!(ret, 1, "simple name should be uncompressed");
}

#[test]
fn ns_name_uncompressed_p_returns_false_for_pointer() {
    let msg: &[u8] = &[
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0xC0, 0x00,
    ];
    let ret = unsafe {
        __ns_name_uncompressed_p(
            msg.as_ptr(),
            msg.as_ptr().add(msg.len()),
            msg.as_ptr().add(13), // points to compression pointer
        )
    };
    assert_eq!(ret, 0, "compression pointer should be detected");
}

#[test]
fn ns_name_uncompressed_p_bounds_tracked_message() {
    unsafe {
        let msg = malloc_tracked_zeroed_bytes(1).cast::<u8>();
        *msg = 0;

        assert_eq!(__ns_name_uncompressed_p(msg, msg.add(1), msg), 1);

        let oversized_eom = ((msg as usize) + 2) as *const u8;
        assert_eq!(__ns_name_uncompressed_p(msg, oversized_eom, msg), 0);

        *msg = 3;
        assert_eq!(__ns_name_uncompressed_p(msg, msg.add(1), msg), 0);

        frankenlibc_abi::malloc_abi::free(msg.cast());
    }
}

#[test]
fn ns_samename_same_names() {
    let a = CString::new("example.com").unwrap();
    let b = CString::new("example.com").unwrap();
    assert_eq!(unsafe { __ns_samename(a.as_ptr(), b.as_ptr()) }, 1);
}

#[test]
fn ns_samename_case_insensitive() {
    let a = CString::new("Example.COM").unwrap();
    let b = CString::new("example.com").unwrap();
    assert_eq!(unsafe { __ns_samename(a.as_ptr(), b.as_ptr()) }, 1);
}

#[test]
fn ns_samename_trailing_dot() {
    let a = CString::new("example.com.").unwrap();
    let b = CString::new("example.com").unwrap();
    assert_eq!(unsafe { __ns_samename(a.as_ptr(), b.as_ptr()) }, 1);
}

#[test]
fn ns_samename_different_names() {
    let a = CString::new("example.com").unwrap();
    let b = CString::new("example.org").unwrap();
    assert_eq!(unsafe { __ns_samename(a.as_ptr(), b.as_ptr()) }, 0);
}

// ===========================================================================
// Session 19: __twalk_r (native reentrant tree walk)
// ===========================================================================

#[test]
fn twalk_r_counts_nodes() {
    use frankenlibc_abi::search_abi::{tdelete, tsearch};
    use std::os::raw::c_void;

    unsafe extern "C-unwind" fn cmp(a: *const c_void, b: *const c_void) -> libc::c_int {
        let a = a as usize;
        let b = b as usize;
        (a > b) as libc::c_int - (a < b) as libc::c_int
    }

    unsafe extern "C-unwind" fn counter(
        _node: *const c_void,
        visit: libc::c_int,
        _level: libc::c_int,
        closure: *mut c_void,
    ) {
        // Count only on preorder (0) or leaf (3), visiting each node exactly once
        if visit == 0 || visit == 3 {
            unsafe {
                let cnt = &mut *(closure as *mut i32);
                *cnt += 1;
            }
        }
    }

    let mut root: *mut c_void = ptr::null_mut();
    // Insert 5 values
    for i in 1..=5 {
        unsafe { tsearch(i as *const c_void, &mut root, cmp) };
    }

    let mut count: i32 = 0;
    unsafe {
        __twalk_r(root, counter, &mut count as *mut i32 as *mut c_void);
    }
    assert_eq!(count, 5, "twalk_r should visit all 5 nodes");

    // Cleanup
    for i in 1..=5 {
        unsafe { tdelete(i as *const c_void, &mut root, cmp) };
    }
}

// ===========================================================================
// Session 19: __mktemp (native)
// ===========================================================================

#[test]
fn mktemp_replaces_x_chars() {
    let mut template: Vec<u8> = b"/tmp/test_XXXXXX\0".to_vec();
    let result = unsafe { __mktemp(template.as_mut_ptr() as *mut libc::c_char) };
    assert!(!result.is_null());
    // Verify the X chars were replaced
    let s = unsafe { std::ffi::CStr::from_ptr(result) };
    let name = s.to_str().unwrap();
    assert!(name.starts_with("/tmp/test_"));
    assert!(!name.contains("XXXXXX"), "X chars should be replaced");
}

#[test]
fn mktemp_rejects_short_template() {
    let mut template: Vec<u8> = b"short\0".to_vec();
    let result = unsafe { __mktemp(template.as_mut_ptr() as *mut libc::c_char) };
    assert!(!result.is_null());
    // First byte should be 0 (error)
    assert_eq!(unsafe { *result } as u8, 0);
}

#[test]
fn internal_stdio_aliases_follow_native_seek_and_tell_contracts() {
    let stream = unsafe { frankenlibc_abi::stdio_abi::tmpfile() };
    assert!(!stream.is_null());

    let data = b"0123456789";
    let written =
        unsafe { frankenlibc_abi::stdio_abi::fwrite(data.as_ptr().cast(), 1, data.len(), stream) };
    assert_eq!(written, data.len());

    assert_eq!(unsafe { __fseeko64(stream, 7, libc::SEEK_SET) }, 0);
    assert_eq!(unsafe { __ftello64(stream) }, 7);

    assert_eq!(
        unsafe { __fseeko64(std::ptr::null_mut(), 0, libc::SEEK_SET) },
        -1
    );
    assert_eq!(unsafe { __ftello64(std::ptr::null_mut()) }, -1);

    assert_eq!(unsafe { frankenlibc_abi::stdio_abi::fclose(stream) }, 0);
}

#[test]
fn resolv_context_native_shim_reuses_tls_context_and_preserves_errno() {
    let ctx1 = unsafe { __resolv_context_get() };
    assert!(!ctx1.is_null());

    let ctx2 = unsafe { __resolv_context_get() };
    assert_eq!(ctx1, ctx2);

    unsafe { *frankenlibc_abi::errno_abi::__errno_location() = libc::EINTR };
    unsafe { *frankenlibc_abi::resolv_abi::__h_errno_location() = 17 };
    unsafe { __resolv_context_put(ctx2) };
    assert_eq!(
        unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
        libc::EINTR
    );
    assert_eq!(
        unsafe { *frankenlibc_abi::resolv_abi::__h_errno_location() },
        17
    );

    let ctx3 = unsafe { __resolv_context_get_preinit() };
    assert_eq!(ctx1, ctx3);

    unsafe { *frankenlibc_abi::errno_abi::__errno_location() = libc::EAGAIN };
    unsafe { *frankenlibc_abi::resolv_abi::__h_errno_location() = 23 };
    unsafe { __resolv_context_put(ctx3) };
    assert_eq!(
        unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
        libc::EAGAIN
    );
    assert_eq!(
        unsafe { *frankenlibc_abi::resolv_abi::__h_errno_location() },
        23
    );

    unsafe { __resolv_context_put(ctx1) };
}

#[test]
fn resolv_context_override_and_freeres_follow_local_contract() {
    let base = unsafe { __resolv_context_get() };
    assert!(!base.is_null());

    let mut override_state = [0u8; 640];
    let override_ctx = unsafe { __resolv_context_get_override(override_state.as_mut_ptr().cast()) };
    assert!(!override_ctx.is_null());
    assert_ne!(base, override_ctx);

    unsafe { *frankenlibc_abi::errno_abi::__errno_location() = libc::ERANGE };
    unsafe { *frankenlibc_abi::resolv_abi::__h_errno_location() = 29 };
    unsafe { __resolv_context_freeres() };
    assert_eq!(
        unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
        libc::ERANGE
    );
    assert_eq!(
        unsafe { *frankenlibc_abi::resolv_abi::__h_errno_location() },
        29
    );

    let fresh = unsafe { __resolv_context_get() };
    assert!(!fresh.is_null());
    unsafe { __resolv_context_put(fresh) };
}

#[test]
fn resolv_context_override_rejects_null_state() {
    unsafe { *frankenlibc_abi::errno_abi::__errno_location() = 0 };
    let ctx = unsafe { __resolv_context_get_override(std::ptr::null_mut()) };
    assert!(ctx.is_null());
    assert_eq!(
        unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
        libc::EINVAL
    );
}

#[test]
fn resolv_context_survives_native_thread_admission() {
    const CHILD: &str = "FRANKENLIBC_RESOLV_CONTEXT_ADMISSION_CHILD";
    const NAME: &str = "resolv_context_survives_native_thread_admission";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .expect("start isolated resolver-context admission test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed;"),
            "resolver-context admission status={}\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    // Native admission changes process-wide dispatch irreversibly. Bound this
    // isolated child, including a failed synchronization or native join.
    unsafe { libc::alarm(15) };

    struct NativeProbe {
        creator: usize,
        hosted: usize,
        creator_state: usize,
    }
    unsafe extern "C" fn native_worker(raw: *mut libc::c_void) -> *mut libc::c_void {
        let probe = unsafe { &*raw.cast::<NativeProbe>() };
        let mut failures = 0usize;
        if frankenlibc_core::pthread::thread::handle_for_tid(
            frankenlibc_core::syscall::sys_gettid(),
        )
        .is_none()
        {
            failures |= 1;
        }
        let base = unsafe { __resolv_context_get() };
        if base.is_null() || base as usize == probe.creator || base as usize == probe.hosted {
            return (failures | 2) as *mut libc::c_void;
        }
        if unsafe { __res_state() } as usize == probe.creator_state {
            failures |= 4;
        }
        let second = unsafe { __resolv_context_get_preinit() };
        if second != base {
            failures |= 8;
        }
        let mut state = [0usize; 80];
        let override_ctx = unsafe { __resolv_context_get_override(state.as_mut_ptr().cast()) };
        if override_ctx.is_null() || override_ctx == base {
            failures |= 16;
        }
        unsafe {
            *__errno_location() = libc::EINTR;
            *frankenlibc_abi::resolv_abi::__h_errno_location() = 71;
            __resolv_context_put(override_ctx);
        }
        if unsafe { *__errno_location() } != libc::EINTR
            || unsafe { *frankenlibc_abi::resolv_abi::__h_errno_location() } != 71
        {
            failures |= 32;
        }
        let restored = unsafe { __resolv_context_get() };
        if restored != base {
            failures |= 64;
        }
        unsafe {
            __resolv_context_put(restored);
            __resolv_context_put(second);
            __resolv_context_put(base);
        }
        failures as *mut libc::c_void
    }

    // This hosted thread predates admission but does not create the native
    // worker. Migrating only the creator's TLS head cannot preserve its stack.
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let hosted = std::thread::spawn(move || {
        let base = unsafe { __resolv_context_get() };
        assert!(!base.is_null());
        let mut state = [0usize; 80];
        let override_ctx = unsafe { __resolv_context_get_override(state.as_mut_ptr().cast()) };
        assert!(!override_ctx.is_null());
        ready_tx.send(base as usize).unwrap();
        release_rx.recv().unwrap();
        unsafe {
            *__errno_location() = libc::EAGAIN;
            *frankenlibc_abi::resolv_abi::__h_errno_location() = 73;
            __resolv_context_put(override_ctx);
        }
        let errors = unsafe {
            (
                *__errno_location(),
                *frankenlibc_abi::resolv_abi::__h_errno_location(),
            )
        };
        let restored = unsafe { __resolv_context_get_preinit() };
        let retained = restored == base;
        unsafe {
            __resolv_context_put(restored);
            __resolv_context_put(base);
        }
        (retained, errors)
    });
    let hosted_base = ready_rx.recv().unwrap();
    let creator = unsafe { __resolv_context_get() };
    assert!(!creator.is_null());
    let mut creator_state = [0usize; 80];
    let creator_override =
        unsafe { __resolv_context_get_override(creator_state.as_mut_ptr().cast()) };
    assert!(!creator_override.is_null());
    let mut probe = NativeProbe {
        creator: creator as usize,
        hosted: hosted_base,
        creator_state: unsafe { __res_state() } as usize,
    };
    let previous = frankenlibc_abi::pthread_abi::pthread_threading_swap_force_native_for_tests();
    let mut thread = 0;
    assert_eq!(
        unsafe {
            frankenlibc_abi::pthread_abi::pthread_create(
                &mut thread,
                std::ptr::null(),
                Some(native_worker),
                (&raw mut probe).cast(),
            )
        },
        0
    );
    let mut native_result = std::ptr::null_mut();
    assert_eq!(
        unsafe { frankenlibc_abi::pthread_abi::pthread_join(thread, &mut native_result) },
        0
    );
    frankenlibc_abi::pthread_abi::pthread_threading_restore_for_tests(previous);
    release_tx.send(()).unwrap();
    let (hosted_retained, hosted_errors) = hosted.join().unwrap();

    unsafe { __resolv_context_put(creator_override) };
    let restored_creator = unsafe { __resolv_context_get() };
    let creator_retained = restored_creator == creator;
    unsafe {
        __resolv_context_put(restored_creator);
        __resolv_context_put(creator);
        libc::alarm(0);
    }
    assert!(
        native_result.is_null(),
        "native context failures={native_result:p}"
    );
    assert!(creator_retained, "native creator lost its context stack");
    assert_eq!(hosted_errors, (libc::EAGAIN, 73));
    assert!(
        hosted_retained,
        "another thread's native admission orphaned the hosted resolver-context stack"
    );
}

// ===========================================================================
// Session 19: __shm_get_name (native)
// ===========================================================================

#[test]
fn shm_get_name_constructs_path() {
    let name = CString::new("test_segment").unwrap();
    let mut buf = [0u8; 256];
    let ret = unsafe {
        __shm_get_name(
            buf.as_mut_ptr() as *mut std::os::raw::c_void,
            256,
            name.as_ptr(),
        )
    };
    assert_eq!(ret, 0, "should succeed");
    let s = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr() as *const libc::c_char) };
    assert_eq!(s.to_str().unwrap(), "/dev/shm/test_segment");
}

#[test]
fn shm_get_name_rejects_slash() {
    let name = CString::new("bad/name").unwrap();
    let mut buf = [0u8; 256];
    let ret = unsafe {
        __shm_get_name(
            buf.as_mut_ptr() as *mut std::os::raw::c_void,
            256,
            name.as_ptr(),
        )
    };
    assert_eq!(ret, libc::EINVAL);
}

#[test]
fn shm_get_name_rejects_dot() {
    let name = CString::new(".").unwrap();
    let mut buf = [0u8; 256];
    let ret = unsafe {
        __shm_get_name(
            buf.as_mut_ptr() as *mut std::os::raw::c_void,
            256,
            name.as_ptr(),
        )
    };
    assert_eq!(ret, libc::EINVAL);
}

#[test]
fn shm_get_name_rejects_dotdot() {
    let name = CString::new("..").unwrap();
    let mut buf = [0u8; 256];
    let ret = unsafe {
        __shm_get_name(
            buf.as_mut_ptr() as *mut std::os::raw::c_void,
            256,
            name.as_ptr(),
        )
    };
    assert_eq!(ret, libc::EINVAL);
}

// ===========================================================================
// Session 19: File change detection (native)
// ===========================================================================

#[test]
fn file_change_detection_for_path_works() {
    // Use /etc/hostname which should exist on Linux
    let path = CString::new("/etc/hostname").unwrap();
    let mut result = [0u64; 8]; // 8-byte aligned for FileChangeDetection
    let ret = unsafe {
        __file_change_detection_for_path(
            result.as_mut_ptr() as *mut std::os::raw::c_void,
            path.as_ptr(),
        )
    };
    assert_eq!(ret, 1, "should succeed for existing file");
}

#[test]
fn file_change_detection_for_nonexistent() {
    let path = CString::new("/nonexistent_file_12345").unwrap();
    let mut result = [0u64; 8];
    let ret = unsafe {
        __file_change_detection_for_path(
            result.as_mut_ptr() as *mut std::os::raw::c_void,
            path.as_ptr(),
        )
    };
    assert_eq!(ret, 0, "should fail for nonexistent file");
}

#[test]
fn file_is_unchanged_same_data() {
    let path = CString::new("/etc/hostname").unwrap();
    let mut det1 = [0u64; 8];
    let mut det2 = [0u64; 8];
    unsafe {
        __file_change_detection_for_path(
            det1.as_mut_ptr() as *mut std::os::raw::c_void,
            path.as_ptr(),
        );
        __file_change_detection_for_path(
            det2.as_mut_ptr() as *mut std::os::raw::c_void,
            path.as_ptr(),
        );
    }
    let unchanged = unsafe {
        __file_is_unchanged(
            det1.as_ptr() as *const std::os::raw::c_void,
            det2.as_ptr() as *const std::os::raw::c_void,
        )
    };
    assert_eq!(unchanged, 1, "same file should be unchanged");
}

#[test]
fn file_change_detection_for_stat_works() {
    let path = CString::new("/etc/hostname").unwrap();
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    unsafe { libc::stat(path.as_ptr(), &mut st) };
    let mut result = [0u64; 8];
    let ret = unsafe {
        __file_change_detection_for_stat(
            result.as_mut_ptr() as *mut std::os::raw::c_void,
            &st as *const libc::stat as *const std::os::raw::c_void,
        )
    };
    assert_eq!(ret, 1, "should succeed");
}

// ===========================================================================
// Session 19: __copy_grp and __merge_grp (native)
// ===========================================================================

#[test]
fn copy_grp_copies_all_fields() {
    let name = CString::new("testgrp").unwrap();
    let passwd = CString::new("x").unwrap();
    let mem1 = CString::new("alice").unwrap();
    let mem2 = CString::new("bob").unwrap();
    let mut members: [*mut c_char; 3] = [
        mem1.as_ptr() as *mut c_char,
        mem2.as_ptr() as *mut c_char,
        std::ptr::null_mut(),
    ];
    let src = libc::group {
        gr_name: name.as_ptr() as *mut c_char,
        gr_passwd: passwd.as_ptr() as *mut c_char,
        gr_gid: 1234,
        gr_mem: members.as_mut_ptr(),
    };
    let mut dest: libc::group = unsafe { std::mem::zeroed() };
    let mut buf = [0u8; 512];
    let mut result: *mut std::os::raw::c_void = std::ptr::null_mut();
    let ret = unsafe {
        __copy_grp(
            &mut dest as *mut libc::group as *mut std::os::raw::c_void,
            &src as *const libc::group as *const std::os::raw::c_void,
            buf.as_mut_ptr() as *mut c_char,
            512,
            &mut result,
        )
    };
    assert_eq!(ret, 0, "copy should succeed");
    assert!(!result.is_null());
    assert_eq!(dest.gr_gid, 1234);
    unsafe {
        assert_eq!(CStr::from_ptr(dest.gr_name).to_str().unwrap(), "testgrp");
        assert_eq!(CStr::from_ptr(dest.gr_passwd).to_str().unwrap(), "x");
        assert!(!dest.gr_mem.is_null());
        assert_eq!(
            CStr::from_ptr(*dest.gr_mem.add(0)).to_str().unwrap(),
            "alice"
        );
        assert_eq!(CStr::from_ptr(*dest.gr_mem.add(1)).to_str().unwrap(), "bob");
        assert!((*dest.gr_mem.add(2)).is_null());
    }
}

#[test]
fn copy_grp_erange_on_small_buffer() {
    let name = CString::new("testgrp").unwrap();
    let passwd = CString::new("x").unwrap();
    let mut members: [*mut c_char; 1] = [std::ptr::null_mut()];
    let src = libc::group {
        gr_name: name.as_ptr() as *mut c_char,
        gr_passwd: passwd.as_ptr() as *mut c_char,
        gr_gid: 1,
        gr_mem: members.as_mut_ptr(),
    };
    let mut dest: libc::group = unsafe { std::mem::zeroed() };
    let mut buf = [0u8; 4]; // way too small
    let mut result: *mut std::os::raw::c_void = std::ptr::null_mut();
    let ret = unsafe {
        __copy_grp(
            &mut dest as *mut libc::group as *mut std::os::raw::c_void,
            &src as *const libc::group as *const std::os::raw::c_void,
            buf.as_mut_ptr() as *mut c_char,
            4,
            &mut result,
        )
    };
    assert_eq!(ret, libc::ERANGE, "should fail with ERANGE on tiny buffer");
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn putgrent_rejects_tracked_unterminated_group_fields() {
    let raw_name = unsafe { malloc_unterminated(b"unterminated-group") };
    let mut stream_buf: *mut c_char = std::ptr::null_mut();
    let mut stream_len: usize = 0;
    let stream =
        unsafe { frankenlibc_abi::stdio_abi::open_memstream(&mut stream_buf, &mut stream_len) };
    if stream.is_null() {
        unsafe { frankenlibc_abi::malloc_abi::free(raw_name.cast()) };
        return;
    }

    let mut members: [*mut c_char; 1] = [std::ptr::null_mut()];
    let entry = libc::group {
        gr_name: raw_name,
        gr_passwd: std::ptr::null_mut(),
        gr_gid: 42,
        gr_mem: members.as_mut_ptr(),
    };

    unsafe {
        *__errno_location() = 0;
        let rc = putgrent(&entry as *const libc::group as *const _, stream);
        let err = *__errno_location();
        let close_rc = frankenlibc_abi::stdio_abi::fclose(stream);
        frankenlibc_abi::malloc_abi::free(raw_name.cast());
        if !stream_buf.is_null() {
            frankenlibc_abi::malloc_abi::free(stream_buf.cast());
        }

        assert_eq!(rc, -1);
        assert_eq!(err, libc::EINVAL);
        assert_eq!(close_rc, 0);
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn putgrent_rejects_tracked_unterminated_member_list() {
    let name = CString::new("testgrp").unwrap();
    let member = CString::new("alice").unwrap();
    let members = unsafe {
        frankenlibc_abi::malloc_abi::malloc(std::mem::size_of::<*mut c_char>())
            .cast::<*mut c_char>()
    };
    assert!(!members.is_null());
    unsafe { *members = member.as_ptr() as *mut c_char };

    let mut stream_buf: *mut c_char = std::ptr::null_mut();
    let mut stream_len: usize = 0;
    let stream =
        unsafe { frankenlibc_abi::stdio_abi::open_memstream(&mut stream_buf, &mut stream_len) };
    if stream.is_null() {
        unsafe { frankenlibc_abi::malloc_abi::free(members.cast()) };
        return;
    }

    let entry = libc::group {
        gr_name: name.as_ptr() as *mut c_char,
        gr_passwd: std::ptr::null_mut(),
        gr_gid: 42,
        gr_mem: members,
    };

    unsafe {
        *__errno_location() = 0;
        let rc = putgrent(&entry as *const libc::group as *const _, stream);
        let err = *__errno_location();
        let close_rc = frankenlibc_abi::stdio_abi::fclose(stream);
        frankenlibc_abi::malloc_abi::free(members.cast());
        if !stream_buf.is_null() {
            frankenlibc_abi::malloc_abi::free(stream_buf.cast());
        }

        assert_eq!(rc, -1);
        assert_eq!(err, libc::EINVAL);
        assert_eq!(close_rc, 0);
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn putpwent_rejects_tracked_unterminated_passwd_fields() {
    let raw_name = unsafe { malloc_unterminated(b"unterminated-user") };
    let mut stream_buf: *mut c_char = std::ptr::null_mut();
    let mut stream_len: usize = 0;
    let stream =
        unsafe { frankenlibc_abi::stdio_abi::open_memstream(&mut stream_buf, &mut stream_len) };
    if stream.is_null() {
        unsafe { frankenlibc_abi::malloc_abi::free(raw_name.cast()) };
        return;
    }

    let entry = libc::passwd {
        pw_name: raw_name,
        pw_passwd: std::ptr::null_mut(),
        pw_uid: 1000,
        pw_gid: 1000,
        pw_gecos: std::ptr::null_mut(),
        pw_dir: std::ptr::null_mut(),
        pw_shell: std::ptr::null_mut(),
    };

    unsafe {
        *__errno_location() = 0;
        let rc = putpwent(&entry as *const libc::passwd as *const _, stream);
        let err = *__errno_location();
        let close_rc = frankenlibc_abi::stdio_abi::fclose(stream);
        frankenlibc_abi::malloc_abi::free(raw_name.cast());
        if !stream_buf.is_null() {
            frankenlibc_abi::malloc_abi::free(stream_buf.cast());
        }

        assert_eq!(rc, -1);
        assert_eq!(err, libc::EINVAL);
        assert_eq!(close_rc, 0);
    }
}

#[test]
fn getpw_preserves_non_utf8_passwd_field_bytes() {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/tmp/glibc-internal-tests");
    std::fs::create_dir_all(&dir).expect("create test temp dir");
    let path = dir.join(format!("getpw-nonutf8-{}.passwd", std::process::id()));
    let mut content = b"raw:x:4242:7:name-".to_vec();
    content.push(0xff);
    content.extend_from_slice(b":/home/raw:/bin/sh\n");
    std::fs::write(&path, content).expect("write test passwd file");

    unsafe {
        std::env::set_var("FRANKENLIBC_PASSWD_PATH", &path);
    }
    let mut buf = [0 as c_char; 128];
    let rc = unsafe { getpw(4242, buf.as_mut_ptr()) };
    unsafe {
        std::env::remove_var("FRANKENLIBC_PASSWD_PATH");
    }

    assert_eq!(rc, 0);
    let nul = buf
        .iter()
        .position(|&b| b == 0)
        .expect("getpw output should be nul-terminated");
    let bytes: Vec<u8> = buf[..nul].iter().map(|&b| b as u8).collect();
    assert_eq!(bytes, b"raw:x:4242:7:name-\xff:/home/raw:/bin/sh");
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn sgetspent_r_rejects_tracked_unterminated_shadow_line() {
    let raw_line = unsafe { malloc_unterminated(b"root:*:1::::::") };
    let mut spbuf: libc::spwd = unsafe { std::mem::zeroed() };
    let mut storage = [0 as c_char; 64];
    let mut result: *mut std::ffi::c_void = std::ptr::null_mut();

    unsafe {
        let rc = sgetspent_r(
            raw_line,
            &mut spbuf as *mut libc::spwd as *mut std::ffi::c_void,
            storage.as_mut_ptr(),
            storage.len(),
            &mut result,
        );
        frankenlibc_abi::malloc_abi::free(raw_line.cast());

        assert_eq!(rc, libc::EINVAL);
        assert!(result.is_null());
    }
}

#[test]
fn merge_grp_adds_new_members() {
    let name = CString::new("grp").unwrap();
    let passwd = CString::new("x").unwrap();
    let alice = CString::new("alice").unwrap();
    let bob = CString::new("bob").unwrap();
    let charlie = CString::new("charlie").unwrap();

    // dest has alice
    let mut dest_members: [*mut c_char; 2] = [alice.as_ptr() as *mut c_char, std::ptr::null_mut()];
    let mut dest = libc::group {
        gr_name: name.as_ptr() as *mut c_char,
        gr_passwd: passwd.as_ptr() as *mut c_char,
        gr_gid: 100,
        gr_mem: dest_members.as_mut_ptr(),
    };

    // src has alice (dup) and bob and charlie (new)
    let mut src_members: [*mut c_char; 4] = [
        alice.as_ptr() as *mut c_char,
        bob.as_ptr() as *mut c_char,
        charlie.as_ptr() as *mut c_char,
        std::ptr::null_mut(),
    ];
    let src = libc::group {
        gr_name: name.as_ptr() as *mut c_char,
        gr_passwd: passwd.as_ptr() as *mut c_char,
        gr_gid: 100,
        gr_mem: src_members.as_mut_ptr(),
    };

    let mut buf = [0u8; 1024];
    let mut result: *mut std::os::raw::c_void = std::ptr::null_mut();
    let ret = unsafe {
        __merge_grp(
            &mut dest as *mut libc::group as *mut std::os::raw::c_void,
            &src as *const libc::group as *const std::os::raw::c_void,
            buf.as_mut_ptr() as *mut c_char,
            1024,
            &mut result,
        )
    };
    assert_eq!(ret, 0, "merge should succeed");
    assert!(!result.is_null());

    // Collect merged members
    let mut merged = Vec::new();
    unsafe {
        let mut i = 0;
        while !(*dest.gr_mem.add(i)).is_null() {
            merged.push(
                CStr::from_ptr(*dest.gr_mem.add(i))
                    .to_str()
                    .unwrap()
                    .to_string(),
            );
            i += 1;
        }
    }
    assert_eq!(merged.len(), 3, "should have 3 unique members");
    assert!(merged.contains(&"alice".to_string()));
    assert!(merged.contains(&"bob".to_string()));
    assert!(merged.contains(&"charlie".to_string()));
}

// ===========================================================================
// __inet_aton_exact — strict inet_aton (no trailing garbage)
// ===========================================================================

#[test]
fn test_inet_aton_exact_basic() {
    let mut addr: u32 = 0;
    let rc = unsafe { __inet_aton_exact(c"192.168.1.1".as_ptr(), &mut addr) };
    assert_eq!(rc, 1);
    assert_eq!(addr.to_ne_bytes(), [192, 168, 1, 1]);
}

#[test]
fn test_inet_aton_exact_loopback() {
    let mut addr: u32 = 0;
    let rc = unsafe { __inet_aton_exact(c"127.0.0.1".as_ptr(), &mut addr) };
    assert_eq!(rc, 1);
    assert_eq!(addr.to_ne_bytes(), [127, 0, 0, 1]);
}

#[test]
fn test_inet_aton_exact_zero() {
    let mut addr: u32 = 0xFFFF_FFFF;
    let rc = unsafe { __inet_aton_exact(c"0.0.0.0".as_ptr(), &mut addr) };
    assert_eq!(rc, 1);
    assert_eq!(addr, 0);
}

#[test]
fn test_inet_aton_exact_broadcast() {
    let mut addr: u32 = 0;
    let rc = unsafe { __inet_aton_exact(c"255.255.255.255".as_ptr(), &mut addr) };
    assert_eq!(rc, 1);
    assert_eq!(addr.to_ne_bytes(), [255, 255, 255, 255]);
}

#[test]
fn test_inet_aton_exact_invalid_empty() {
    let mut addr: u32 = 0;
    let rc = unsafe { __inet_aton_exact(c"".as_ptr(), &mut addr) };
    assert_eq!(rc, 0);
}

#[test]
fn test_inet_aton_exact_invalid_text() {
    let mut addr: u32 = 0;
    let rc = unsafe { __inet_aton_exact(c"not_an_ip".as_ptr(), &mut addr) };
    assert_eq!(rc, 0);
}

#[test]
fn test_inet_aton_exact_invalid_too_few_octets() {
    let mut addr: u32 = 0;
    let rc = unsafe { __inet_aton_exact(c"1.2.3".as_ptr(), &mut addr) };
    assert_eq!(rc, 0);
}

#[test]
fn test_inet_aton_exact_invalid_overflow() {
    let mut addr: u32 = 0;
    let rc = unsafe { __inet_aton_exact(c"256.0.0.1".as_ptr(), &mut addr) };
    assert_eq!(rc, 0);
}

#[test]
fn test_inet_aton_exact_null_input() {
    let mut addr: u32 = 0;
    let rc = unsafe { __inet_aton_exact(std::ptr::null(), &mut addr) };
    assert_eq!(rc, 0);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn inet_text_parsers_reject_tracked_unterminated_inputs() {
    unsafe {
        let raw_ip = malloc_unterminated(b"192.168.1.1");
        let mut addr: u32 = 0;
        assert_eq!(__inet_aton_exact(raw_ip, &mut addr), 0);
        assert_eq!(
            frankenlibc_abi::glibc_internal_abi::inet_network(raw_ip),
            u32::MAX
        );

        let mut net = [0u8; 4];
        *__errno_location() = 0;
        let prefix = frankenlibc_abi::glibc_internal_abi::inet_net_pton(
            libc::AF_INET,
            raw_ip,
            net.as_mut_ptr().cast(),
            net.len(),
        );
        let net_errno = *__errno_location();
        frankenlibc_abi::malloc_abi::free(raw_ip.cast());
        assert_eq!(prefix, -1);
        assert_eq!(net_errno, libc::EINVAL);

        let raw_nsap = malloc_unterminated(b"47000580ffff");
        let mut nsap = [0u8; 8];
        let parsed = frankenlibc_abi::glibc_internal_abi::inet_nsap_addr(
            raw_nsap,
            nsap.as_mut_ptr().cast(),
            nsap.len() as i32,
        );
        frankenlibc_abi::malloc_abi::free(raw_nsap.cast());
        assert_eq!(parsed, 0);
    }
}

#[test]
fn inet_nsap_addr_rejects_glibc_invalid_separators_at_abi_boundary() -> Result<(), &'static str> {
    const CASES: [&[u8]; 5] = [
        b"0.1 2.3 4 5\0",
        b"01 23 45\0",
        b"0.12345\0",
        b"01.2.3\0",
        b"0xab\0",
    ];

    for text in CASES {
        let mut out = [0u8; 8];
        let parsed = unsafe {
            frankenlibc_abi::glibc_internal_abi::inet_nsap_addr(
                text.as_ptr().cast(),
                out.as_mut_ptr().cast(),
                8,
            )
        };
        if parsed != 0 {
            return Err("glibc-invalid NSAP separator form should be rejected");
        }
    }

    Ok(())
}

#[test]
fn inet_nsap_helpers_cap_tracked_short_buffers() {
    unsafe {
        let text = CString::new("abcd").unwrap();
        let out = malloc_tracked_zeroed_bytes(1).cast::<u8>();
        let parsed =
            frankenlibc_abi::glibc_internal_abi::inet_nsap_addr(text.as_ptr(), out.cast(), 8);
        assert_eq!(parsed, 1);
        assert_eq!(*out, 0xab);
        frankenlibc_abi::malloc_abi::free(out.cast());

        let src = [0xab, 0xcd];
        let short_text = malloc_tracked_zeroed_bytes(4).cast::<c_char>();
        std::ptr::write_bytes(short_text.cast::<u8>(), 0x7e, 4);
        let returned = frankenlibc_abi::glibc_internal_abi::inet_nsap_ntoa(
            src.len() as c_int,
            src.as_ptr().cast(),
            short_text,
        );
        assert_eq!(returned, short_text);
        assert_eq!(*short_text, 0);
        assert_eq!(*short_text.add(1) as u8, 0x7e);
        frankenlibc_abi::malloc_abi::free(short_text.cast());

        let short_src = malloc_tracked_zeroed_bytes(1).cast::<u8>();
        *short_src = 0xab;
        let mut text_buf = [0x7eu8; 16];
        let returned = frankenlibc_abi::glibc_internal_abi::inet_nsap_ntoa(
            2,
            short_src.cast(),
            text_buf.as_mut_ptr().cast(),
        );
        assert_eq!(returned, text_buf.as_mut_ptr().cast::<c_char>());
        assert_eq!(text_buf[0], 0);
        assert_eq!(text_buf[1], 0x7e);
        frankenlibc_abi::malloc_abi::free(short_src.cast());
    }
}

// ===========================================================================
// __inet_pton_length — inet_pton with explicit source length
// ===========================================================================

#[test]
fn test_inet_pton_length_ipv4() {
    let src = b"10.0.0.1";
    let mut dst = [0u8; 4];
    let rc = unsafe {
        __inet_pton_length(
            2, // AF_INET
            src.as_ptr() as *const std::ffi::c_char,
            src.len(),
            dst.as_mut_ptr() as *mut std::ffi::c_void,
        )
    };
    assert_eq!(rc, 1);
    assert_eq!(dst, [10, 0, 0, 1]);
}

#[test]
fn test_inet_pton_length_ipv6_loopback() {
    let src = b"::1";
    let mut dst = [0u8; 16];
    let rc = unsafe {
        __inet_pton_length(
            10, // AF_INET6
            src.as_ptr() as *const std::ffi::c_char,
            src.len(),
            dst.as_mut_ptr() as *mut std::ffi::c_void,
        )
    };
    assert_eq!(rc, 1);
    assert_eq!(dst[15], 1);
    assert_eq!(dst[..15], [0u8; 15]);
}

#[test]
fn test_inet_pton_length_ipv4_with_extra_ignored() {
    // Pass only the first 7 bytes: "10.0.0." — should fail because incomplete
    let src = b"10.0.0.1GARBAGE";
    let mut dst = [0u8; 4];
    let rc = unsafe {
        __inet_pton_length(
            2,
            src.as_ptr() as *const std::ffi::c_char,
            8, // Only "10.0.0.1"
            dst.as_mut_ptr() as *mut std::ffi::c_void,
        )
    };
    assert_eq!(rc, 1);
    assert_eq!(dst, [10, 0, 0, 1]);
}

#[test]
fn test_inet_pton_length_truncated_fails() {
    let src = b"10.0.0.1";
    let mut dst = [0u8; 4];
    let rc = unsafe {
        __inet_pton_length(
            2,
            src.as_ptr() as *const std::ffi::c_char,
            5, // Only "10.0." — incomplete
            dst.as_mut_ptr() as *mut std::ffi::c_void,
        )
    };
    assert_eq!(rc, 0); // Invalid address
}

#[test]
fn test_inet_pton_length_unsupported_family() {
    let src = b"10.0.0.1";
    let mut dst = [0u8; 16];
    let rc = unsafe {
        __inet_pton_length(
            99, // Unsupported
            src.as_ptr() as *const std::ffi::c_char,
            src.len(),
            dst.as_mut_ptr() as *mut std::ffi::c_void,
        )
    };
    assert_eq!(rc, -1);
}

#[test]
fn test_inet_pton_length_null_src() {
    let mut dst = [0u8; 4];
    let rc = unsafe {
        __inet_pton_length(
            2,
            std::ptr::null(),
            0,
            dst.as_mut_ptr() as *mut std::ffi::c_void,
        )
    };
    assert_eq!(rc, -1);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn inet_pton_length_rejects_tracked_short_source() {
    unsafe {
        let src = malloc_tracked_zeroed_bytes(4).cast::<u8>();
        std::ptr::copy_nonoverlapping(b"10.0".as_ptr(), src, 4);
        let mut dst = [0xa5u8; 4];
        let rc = __inet_pton_length(2, src.cast(), 8, dst.as_mut_ptr().cast());
        assert_eq!(rc, -1);
        assert_eq!(dst, [0xa5; 4]);
        frankenlibc_abi::malloc_abi::free(src.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn inet_pton_length_rejects_tracked_short_destination() {
    unsafe {
        let src = b"10.0.0.1";
        let dst = malloc_tracked_zeroed_bytes(2).cast::<u8>();
        std::ptr::write_bytes(dst, 0xa5, 2);
        let rc = __inet_pton_length(2, src.as_ptr().cast(), src.len(), dst.cast());
        assert_eq!(rc, -1);
        assert_eq!(*dst, 0xa5);
        assert_eq!(*dst.add(1), 0xa5);
        frankenlibc_abi::malloc_abi::free(dst.cast());
    }
}

// ===========================================================================
// __inet6_scopeid_pton — parse IPv6 scope ID
// ===========================================================================

#[test]
fn test_inet6_scopeid_pton_numeric() {
    let scope = c"42";
    let addr = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut out = 0xdead_beefu32;
    let rc = unsafe { __inet6_scopeid_pton(addr.as_ptr().cast(), scope.as_ptr(), &mut out) };
    assert_eq!(rc, 0);
    assert_eq!(out, 42);
}

#[test]
fn test_inet6_scopeid_pton_zero() {
    let scope = c"0";
    let addr = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut out = 0xdead_beefu32;
    let rc = unsafe { __inet6_scopeid_pton(addr.as_ptr().cast(), scope.as_ptr(), &mut out) };
    assert_eq!(rc, 0);
    assert_eq!(out, 0);
}

#[test]
fn test_inet6_scopeid_pton_large_and_overflow_numeric() {
    let addr = [0x20u8, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut out = 0xdead_beefu32;
    let rc =
        unsafe { __inet6_scopeid_pton(addr.as_ptr().cast(), c"4294967295".as_ptr(), &mut out) };
    assert_eq!(rc, 0);
    assert_eq!(out, u32::MAX);

    let mut sentinel = 0xdead_beefu32;
    let rc_ov = unsafe {
        __inet6_scopeid_pton(addr.as_ptr().cast(), c"4294967296".as_ptr(), &mut sentinel)
    };
    assert_eq!(rc_ov, -1);
    assert_eq!(sentinel, 0xdead_beef);
    assert_eq!(
        unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
        libc::EINVAL
    );
}

#[test]
fn test_inet6_scopeid_pton_null_or_empty_returns_einval() {
    let addr = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1u8];
    let mut out = 0x1234_5678u32;
    let rc_null = unsafe { __inet6_scopeid_pton(addr.as_ptr().cast(), std::ptr::null(), &mut out) };
    assert_eq!(rc_null, -1);
    assert_eq!(out, 0x1234_5678);
    assert_eq!(
        unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
        libc::EINVAL
    );

    let rc_empty = unsafe { __inet6_scopeid_pton(addr.as_ptr().cast(), c"".as_ptr(), &mut out) };
    assert_eq!(rc_empty, -1);
    assert_eq!(out, 0x1234_5678);
    assert_eq!(
        unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
        libc::EINVAL
    );
}

#[test]
fn test_inet6_scopeid_pton_linklocal_vs_global_iface_name() {
    let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1u8];
    let gl = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1u8];
    let mut out = 0u32;
    let rc_ll = unsafe { __inet6_scopeid_pton(ll.as_ptr().cast(), c"lo".as_ptr(), &mut out) };
    assert_eq!(rc_ll, 0);
    assert!(out > 0);

    let mut sentinel = 0xdead_beefu32;
    let rc_gl = unsafe { __inet6_scopeid_pton(gl.as_ptr().cast(), c"lo".as_ptr(), &mut sentinel) };
    assert_eq!(rc_gl, -1);
    assert_eq!(sentinel, 0xdead_beef);
    assert_eq!(
        unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
        libc::EINVAL
    );
}

#[test]
fn test_inet6_scopeid_pton_invalid_name_and_syntax() {
    let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1u8];
    for bad in [c"nonexistent_iface_xyz_12345", c"+1", c"-1", c" 1", c"1 "] {
        let mut out = 0xdead_beefu32;
        let rc = unsafe { __inet6_scopeid_pton(ll.as_ptr().cast(), bad.as_ptr(), &mut out) };
        assert_eq!(rc, -1, "expected failure for {bad:?}");
        assert_eq!(out, 0xdead_beef);
        assert_eq!(
            unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
            libc::EINVAL
        );
    }
}

// ===========================================================================
// IDNA encoding/decoding tests (native Punycode, RFC 3492)
// ===========================================================================
//
// EVERY BUFFER THESE TESTS RECEIVE IS RELEASED WITH `frankenlibc_abi::malloc_abi::free`,
// not `libc::free`. `__idna_to_dns_encoding`/`__idna_from_dns_encoding` allocate
// through fl's allocator entrypoint (the segment heap), and in a test binary
// `libc::free` is glibc's — there is no interposition here — so a shared free
// hands glibc a chunk header it never wrote and the process aborts with
// "free(): invalid size", which is what this section did before
// bd-reality-202609-lx578q.7. A deployed caller under LD_PRELOAD sees `free()`
// resolve to fl's own, which is why the ABI contract itself is unchanged.

struct IdnaUtf8Locale {
    selected: frankenlibc_abi::locale_abi::LocaleT,
    previous: frankenlibc_abi::locale_abi::LocaleT,
}

impl IdnaUtf8Locale {
    fn new() -> Self {
        // SAFETY: select only this test thread's LC_CTYPE and retain both
        // handles until the original selection has been restored.
        unsafe {
            let selected = frankenlibc_abi::locale_abi::newlocale(
                libc::LC_CTYPE_MASK,
                c"C.UTF-8".as_ptr(),
                std::ptr::null_mut(),
            );
            assert!(!selected.is_null());
            let previous = frankenlibc_abi::locale_abi::uselocale(selected);
            assert!(!previous.is_null());
            Self { selected, previous }
        }
    }
}

impl Drop for IdnaUtf8Locale {
    fn drop(&mut self) {
        // SAFETY: the selected locale remains live and belongs to this scope.
        unsafe {
            frankenlibc_abi::locale_abi::uselocale(self.previous);
            frankenlibc_abi::locale_abi::freelocale(self.selected);
        }
    }
}

#[test]
fn test_idna_to_dns_ascii_passthrough() {
    // Pure ASCII hostname should pass through unchanged.
    let name = std::ffi::CString::new("example.com").unwrap();
    let mut result: *mut std::ffi::c_char = std::ptr::null_mut();
    let rc = unsafe { __idna_to_dns_encoding(name.as_ptr(), &mut result) };
    assert_eq!(rc, 0);
    assert!(!result.is_null());
    let out = unsafe { std::ffi::CStr::from_ptr(result) }
        .to_str()
        .unwrap();
    assert_eq!(out, "example.com");
    unsafe { frankenlibc_abi::malloc_abi::free(result as *mut std::ffi::c_void) };
}

#[test]
fn test_idna_to_dns_unicode_label() {
    let _locale = IdnaUtf8Locale::new();
    // "münchen.de" should encode to "xn--mnchen-3ya.de"
    let name = std::ffi::CString::new("münchen.de").unwrap();
    let mut result: *mut std::ffi::c_char = std::ptr::null_mut();
    let rc = unsafe { __idna_to_dns_encoding(name.as_ptr(), &mut result) };
    assert_eq!(rc, 0);
    assert!(!result.is_null());
    let out = unsafe { std::ffi::CStr::from_ptr(result) }
        .to_str()
        .unwrap();
    assert_eq!(out, "xn--mnchen-3ya.de");
    unsafe { frankenlibc_abi::malloc_abi::free(result as *mut std::ffi::c_void) };
}

#[test]
fn test_idna_to_dns_chinese() {
    let _locale = IdnaUtf8Locale::new();
    // Chinese domain label.
    let name = std::ffi::CString::new("中文.com").unwrap();
    let mut result: *mut std::ffi::c_char = std::ptr::null_mut();
    let rc = unsafe { __idna_to_dns_encoding(name.as_ptr(), &mut result) };
    assert_eq!(rc, 0);
    assert!(!result.is_null());
    let out = unsafe { std::ffi::CStr::from_ptr(result) }
        .to_str()
        .unwrap();
    // "中文" in Punycode is "fiq228c".
    assert_eq!(out, "xn--fiq228c.com");
    unsafe { frankenlibc_abi::malloc_abi::free(result as *mut std::ffi::c_void) };
}

#[test]
fn test_idna_to_dns_null_input() {
    let mut result: *mut std::ffi::c_char = std::ptr::null_mut();
    let rc = unsafe { __idna_to_dns_encoding(std::ptr::null(), &mut result) };
    assert_eq!(rc, libc::EAI_FAIL);
}

#[test]
fn test_idna_to_dns_null_result_ptr() {
    let name = std::ffi::CString::new("test.com").unwrap();
    let rc = unsafe { __idna_to_dns_encoding(name.as_ptr(), std::ptr::null_mut()) };
    assert_eq!(rc, libc::EAI_FAIL);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn test_idna_rejects_tracked_unterminated_names() {
    let name = b"m\xc3\xbcnchen.de";

    unsafe {
        let raw = malloc_unterminated(name);
        let mut encoded: *mut std::ffi::c_char = std::ptr::null_mut();
        let encode_rc = __idna_to_dns_encoding(raw, &mut encoded);
        assert_eq!(encode_rc, libc::EAI_FAIL);
        assert!(encoded.is_null());

        let mut decoded: *mut std::ffi::c_char = std::ptr::null_mut();
        let decode_rc = __idna_from_dns_encoding(raw, &mut decoded);
        frankenlibc_abi::malloc_abi::free(raw.cast());

        assert_eq!(decode_rc, libc::EAI_FAIL);
        assert!(decoded.is_null());
    }
}

#[test]
fn test_idna_from_dns_ascii_passthrough() {
    // Pure ASCII hostname should pass through unchanged.
    let name = std::ffi::CString::new("example.com").unwrap();
    let mut result: *mut std::ffi::c_char = std::ptr::null_mut();
    let rc = unsafe { __idna_from_dns_encoding(name.as_ptr(), &mut result) };
    assert_eq!(rc, 0);
    assert!(!result.is_null());
    let out = unsafe { std::ffi::CStr::from_ptr(result) }
        .to_str()
        .unwrap();
    assert_eq!(out, "example.com");
    unsafe { frankenlibc_abi::malloc_abi::free(result as *mut std::ffi::c_void) };
}

#[test]
fn test_idna_from_dns_punycode_label() {
    // "xn--mnchen-3ya.de" should decode to "münchen.de"
    let name = std::ffi::CString::new("xn--mnchen-3ya.de").unwrap();
    let mut result: *mut std::ffi::c_char = std::ptr::null_mut();
    let rc = unsafe { __idna_from_dns_encoding(name.as_ptr(), &mut result) };
    assert_eq!(rc, 0);
    assert!(!result.is_null());
    let out = unsafe { std::ffi::CStr::from_ptr(result) }
        .to_str()
        .unwrap();
    assert_eq!(out, "münchen.de");
    unsafe { frankenlibc_abi::malloc_abi::free(result as *mut std::ffi::c_void) };
}

#[test]
fn test_idna_from_dns_chinese_punycode() {
    // "xn--fiq228c.com" should decode back to "中文.com"
    let name = std::ffi::CString::new("xn--fiq228c.com").unwrap();
    let mut result: *mut std::ffi::c_char = std::ptr::null_mut();
    let rc = unsafe { __idna_from_dns_encoding(name.as_ptr(), &mut result) };
    assert_eq!(rc, 0);
    assert!(!result.is_null());
    let out = unsafe { std::ffi::CStr::from_ptr(result) }
        .to_str()
        .unwrap();
    assert_eq!(out, "中文.com");
    unsafe { frankenlibc_abi::malloc_abi::free(result as *mut std::ffi::c_void) };
}

#[test]
fn test_idna_roundtrip_unicode() {
    let _locale = IdnaUtf8Locale::new();
    // Encode then decode should produce original.
    let original = "münchen.de";
    let name = std::ffi::CString::new(original).unwrap();

    // Encode.
    let mut encoded: *mut std::ffi::c_char = std::ptr::null_mut();
    let rc = unsafe { __idna_to_dns_encoding(name.as_ptr(), &mut encoded) };
    assert_eq!(rc, 0);
    assert!(!encoded.is_null());

    // Decode.
    let mut decoded: *mut std::ffi::c_char = std::ptr::null_mut();
    let rc2 = unsafe { __idna_from_dns_encoding(encoded, &mut decoded) };
    assert_eq!(rc2, 0);
    assert!(!decoded.is_null());

    let result = unsafe { std::ffi::CStr::from_ptr(decoded) }
        .to_str()
        .unwrap();
    assert_eq!(result, original);

    unsafe {
        frankenlibc_abi::malloc_abi::free(encoded as *mut std::ffi::c_void);
        frankenlibc_abi::malloc_abi::free(decoded as *mut std::ffi::c_void);
    }
}

#[test]
fn test_idna_from_dns_null_input() {
    let mut result: *mut std::ffi::c_char = std::ptr::null_mut();
    let rc = unsafe { __idna_from_dns_encoding(std::ptr::null(), &mut result) };
    assert_eq!(rc, libc::EAI_FAIL);
}

#[test]
fn test_idna_from_dns_case_insensitive_prefix() {
    // xn-- prefix matching should be case-insensitive.
    let name = std::ffi::CString::new("XN--mnchen-3ya.de").unwrap();
    let mut result: *mut std::ffi::c_char = std::ptr::null_mut();
    let rc = unsafe { __idna_from_dns_encoding(name.as_ptr(), &mut result) };
    assert_eq!(rc, 0);
    assert!(!result.is_null());
    let out = unsafe { std::ffi::CStr::from_ptr(result) }
        .to_str()
        .unwrap();
    assert_eq!(out, "münchen.de");
    unsafe { frankenlibc_abi::malloc_abi::free(result as *mut std::ffi::c_void) };
}

#[test]
fn test_idna_roundtrip_japanese() {
    let _locale = IdnaUtf8Locale::new();
    // Japanese domain: "日本語.jp"
    let original = "日本語.jp";
    let name = std::ffi::CString::new(original).unwrap();

    let mut encoded: *mut std::ffi::c_char = std::ptr::null_mut();
    let rc = unsafe { __idna_to_dns_encoding(name.as_ptr(), &mut encoded) };
    assert_eq!(rc, 0);
    assert!(!encoded.is_null());

    let ace = unsafe { std::ffi::CStr::from_ptr(encoded) }
        .to_str()
        .unwrap();
    assert!(ace.starts_with("xn--"), "expected xn-- prefix, got: {ace}");
    assert!(ace.ends_with(".jp"), "expected .jp suffix, got: {ace}");

    let mut decoded: *mut std::ffi::c_char = std::ptr::null_mut();
    let rc2 = unsafe { __idna_from_dns_encoding(encoded, &mut decoded) };
    assert_eq!(rc2, 0);
    let result = unsafe { std::ffi::CStr::from_ptr(decoded) }
        .to_str()
        .unwrap();
    assert_eq!(result, original);

    unsafe {
        frankenlibc_abi::malloc_abi::free(encoded as *mut std::ffi::c_void);
        frankenlibc_abi::malloc_abi::free(decoded as *mut std::ffi::c_void);
    }
}

// ===========================================================================
// __call_tls_dtors tests (native TLS destructor invocation)
// ===========================================================================

fn run_tls_dtor_test_thread(entry: extern "C" fn(*mut std::ffi::c_void) -> *mut std::ffi::c_void) {
    let mut thread = std::mem::MaybeUninit::<libc::pthread_t>::uninit();
    let create_rc = unsafe {
        libc::pthread_create(
            thread.as_mut_ptr(),
            std::ptr::null(),
            entry,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(create_rc, 0, "pthread_create should succeed");

    let mut retval = std::ptr::null_mut();
    let join_rc = unsafe { libc::pthread_join(thread.assume_init(), &mut retval) };
    assert_eq!(join_rc, 0, "pthread_join should succeed");
    assert!(retval.is_null(), "TLS dtor test thread should exit cleanly");
}

#[test]
fn test_call_tls_dtors_noop_when_empty() {
    extern "C" fn entry(_arg: *mut std::ffi::c_void) -> *mut std::ffi::c_void {
        frankenlibc_abi::startup_abi::clear_tls_dtors_for_tests();
        unsafe { __call_tls_dtors() };
        std::ptr::null_mut()
    }

    run_tls_dtor_test_thread(entry);
}

#[test]
fn test_call_tls_dtors_invokes_registered() {
    use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};

    static DTOR_COUNT: AtomicU32 = AtomicU32::new(0);
    static REGISTER_RC: AtomicI32 = AtomicI32::new(0);

    unsafe extern "C" fn test_dtor(_obj: *mut std::ffi::c_void) {
        DTOR_COUNT.fetch_add(1, Ordering::SeqCst);
    }

    extern "C" fn entry(_arg: *mut std::ffi::c_void) -> *mut std::ffi::c_void {
        DTOR_COUNT.store(0, Ordering::SeqCst);
        REGISTER_RC.store(0, Ordering::SeqCst);
        frankenlibc_abi::startup_abi::clear_tls_dtors_for_tests();

        for _ in 0..3 {
            let rc = unsafe {
                frankenlibc_abi::startup_abi::register_tls_dtor_for_tests(
                    test_dtor,
                    std::ptr::null_mut(),
                )
            };
            if rc != 0 {
                REGISTER_RC.store(rc, Ordering::SeqCst);
                return std::ptr::dangling_mut::<std::ffi::c_void>();
            }
        }

        unsafe { __call_tls_dtors() };
        std::ptr::null_mut()
    }

    run_tls_dtor_test_thread(entry);
    assert_eq!(REGISTER_RC.load(Ordering::SeqCst), 0);
    assert_eq!(DTOR_COUNT.load(Ordering::SeqCst), 3);
}

#[test]
fn test_call_tls_dtors_lifo_order() {
    use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};

    static ORDER_INDEX: AtomicUsize = AtomicUsize::new(0);
    static ORDER_0: AtomicU64 = AtomicU64::new(0);
    static ORDER_1: AtomicU64 = AtomicU64::new(0);
    static ORDER_2: AtomicU64 = AtomicU64::new(0);
    static REGISTER_RC: AtomicI32 = AtomicI32::new(0);

    unsafe extern "C" fn order_dtor(obj: *mut std::ffi::c_void) {
        let val = obj as u64;
        match ORDER_INDEX.fetch_add(1, Ordering::SeqCst) {
            0 => ORDER_0.store(val, Ordering::SeqCst),
            1 => ORDER_1.store(val, Ordering::SeqCst),
            2 => ORDER_2.store(val, Ordering::SeqCst),
            _ => {}
        }
    }

    extern "C" fn entry(_arg: *mut std::ffi::c_void) -> *mut std::ffi::c_void {
        ORDER_INDEX.store(0, Ordering::SeqCst);
        ORDER_0.store(0, Ordering::SeqCst);
        ORDER_1.store(0, Ordering::SeqCst);
        ORDER_2.store(0, Ordering::SeqCst);
        REGISTER_RC.store(0, Ordering::SeqCst);
        frankenlibc_abi::startup_abi::clear_tls_dtors_for_tests();

        for i in 1u64..=3 {
            let rc = unsafe {
                frankenlibc_abi::startup_abi::register_tls_dtor_for_tests(
                    order_dtor,
                    i as *mut std::ffi::c_void,
                )
            };
            if rc != 0 {
                REGISTER_RC.store(rc, Ordering::SeqCst);
                return std::ptr::dangling_mut::<std::ffi::c_void>();
            }
        }

        unsafe { __call_tls_dtors() };
        std::ptr::null_mut()
    }

    run_tls_dtor_test_thread(entry);
    assert_eq!(REGISTER_RC.load(Ordering::SeqCst), 0);
    assert_eq!(ORDER_INDEX.load(Ordering::SeqCst), 3);
    assert_eq!(ORDER_0.load(Ordering::SeqCst), 3);
    assert_eq!(ORDER_1.load(Ordering::SeqCst), 2);
    assert_eq!(ORDER_2.load(Ordering::SeqCst), 1);
}

#[test]
fn test_call_tls_dtors_nested_registration_preserves_lifo() {
    use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

    static ORDER: AtomicUsize = AtomicUsize::new(0);
    static AFTER_FIRST: AtomicUsize = AtomicUsize::new(0);
    static REGISTER_RC: AtomicI32 = AtomicI32::new(0);

    unsafe extern "C" fn nested_dtor(obj: *mut std::ffi::c_void) {
        // The pointer carries an integer tag only; it is never dereferenced.
        let tag = obj as usize;
        ORDER.store(ORDER.load(Ordering::SeqCst) * 10 + tag, Ordering::SeqCst);
        if tag == 2 {
            // SAFETY: the callback is valid and its integer tag is not dereferenced.
            let rc = unsafe {
                frankenlibc_abi::startup_abi::register_tls_dtor_for_tests(
                    nested_dtor,
                    3usize as *mut std::ffi::c_void,
                )
            };
            REGISTER_RC.store(rc, Ordering::SeqCst);
        }
    }

    extern "C" fn entry(_arg: *mut std::ffi::c_void) -> *mut std::ffi::c_void {
        ORDER.store(0, Ordering::SeqCst);
        AFTER_FIRST.store(0, Ordering::SeqCst);
        REGISTER_RC.store(0, Ordering::SeqCst);
        frankenlibc_abi::startup_abi::clear_tls_dtors_for_tests();
        for tag in 1usize..=2 {
            // SAFETY: the callback is valid and its integer tag is not dereferenced.
            let rc = unsafe {
                frankenlibc_abi::startup_abi::register_tls_dtor_for_tests(
                    nested_dtor,
                    tag as *mut std::ffi::c_void,
                )
            };
            if rc != 0 {
                REGISTER_RC.store(rc, Ordering::SeqCst);
                return std::ptr::dangling_mut::<std::ffi::c_void>();
            }
        }
        // SAFETY: this thread registered all callbacks and their object tags.
        unsafe { __call_tls_dtors() };
        AFTER_FIRST.store(ORDER.load(Ordering::SeqCst), Ordering::SeqCst);
        // SAFETY: a repeated drain must be a no-op after the first completes.
        unsafe { __call_tls_dtors() };
        std::ptr::null_mut()
    }

    run_tls_dtor_test_thread(entry);
    assert_eq!(REGISTER_RC.load(Ordering::SeqCst), 0);
    assert_eq!(AFTER_FIRST.load(Ordering::SeqCst), 231);
    assert_eq!(ORDER.load(Ordering::SeqCst), 231);
}

#[test]
fn test_call_tls_dtors_drains_list() {
    use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};

    static DTOR2_COUNT: AtomicU32 = AtomicU32::new(0);
    static REGISTER_RC: AtomicI32 = AtomicI32::new(0);
    static AFTER_FIRST_CALL: AtomicU32 = AtomicU32::new(0);
    static AFTER_SECOND_CALL: AtomicU32 = AtomicU32::new(0);

    unsafe extern "C" fn dtor2(_obj: *mut std::ffi::c_void) {
        DTOR2_COUNT.fetch_add(1, Ordering::SeqCst);
    }

    extern "C" fn entry(_arg: *mut std::ffi::c_void) -> *mut std::ffi::c_void {
        DTOR2_COUNT.store(0, Ordering::SeqCst);
        REGISTER_RC.store(0, Ordering::SeqCst);
        AFTER_FIRST_CALL.store(0, Ordering::SeqCst);
        AFTER_SECOND_CALL.store(0, Ordering::SeqCst);
        frankenlibc_abi::startup_abi::clear_tls_dtors_for_tests();

        let rc = unsafe {
            frankenlibc_abi::startup_abi::register_tls_dtor_for_tests(dtor2, std::ptr::null_mut())
        };
        if rc != 0 {
            REGISTER_RC.store(rc, Ordering::SeqCst);
            return std::ptr::dangling_mut::<std::ffi::c_void>();
        }

        unsafe { __call_tls_dtors() };
        AFTER_FIRST_CALL.store(DTOR2_COUNT.load(Ordering::SeqCst), Ordering::SeqCst);

        unsafe { __call_tls_dtors() };
        AFTER_SECOND_CALL.store(DTOR2_COUNT.load(Ordering::SeqCst), Ordering::SeqCst);
        std::ptr::null_mut()
    }

    run_tls_dtor_test_thread(entry);
    assert_eq!(REGISTER_RC.load(Ordering::SeqCst), 0);
    assert_eq!(AFTER_FIRST_CALL.load(Ordering::SeqCst), 1);
    assert_eq!(AFTER_SECOND_CALL.load(Ordering::SeqCst), 1);
}

// ---------------------------------------------------------------------------
// __b64_ntop / __b64_pton (BIND/libresolv RFC 4648 base64)
// ---------------------------------------------------------------------------

use frankenlibc_abi::glibc_internal_abi::{__b64_ntop, __b64_pton, b64_ntop, b64_pton};

#[test]
fn b64_ntop_rfc4648_vector() {
    let src = b"foobar";
    let mut buf = [0u8; 16];
    let n = unsafe {
        b64_ntop(
            src.as_ptr(),
            src.len(),
            buf.as_mut_ptr() as *mut std::ffi::c_char,
            buf.len(),
        )
    };
    assert_eq!(n, 8);
    assert_eq!(&buf[..n as usize], b"Zm9vYmFy");
    assert_eq!(buf[n as usize], 0);
}

#[test]
fn b64_ntop_returns_minus_one_when_target_too_small() {
    let src = b"foobar";
    let mut buf = [0u8; 4];
    let n = unsafe {
        b64_ntop(
            src.as_ptr(),
            src.len(),
            buf.as_mut_ptr() as *mut std::ffi::c_char,
            buf.len(),
        )
    };
    assert_eq!(n, -1);
}

#[test]
fn b64_ntop_handles_empty_src() {
    let mut buf = [0xffu8; 4];
    let n = unsafe {
        b64_ntop(
            std::ptr::null(),
            0,
            buf.as_mut_ptr() as *mut std::ffi::c_char,
            buf.len(),
        )
    };
    assert_eq!(n, 0);
    assert_eq!(
        buf[0], 0,
        "empty src must produce empty NUL-terminated string"
    );
}

#[test]
fn b64_ntop_null_target_is_error() {
    let src = b"x";
    let n = unsafe { b64_ntop(src.as_ptr(), src.len(), std::ptr::null_mut(), 0) };
    assert_eq!(n, -1);
}

#[test]
fn b64_ntop_rejects_unrepresentable_target_size() {
    let src = b"x";
    let mut buf = [0u8; 1];
    let n = unsafe {
        b64_ntop(
            src.as_ptr(),
            src.len(),
            buf.as_mut_ptr() as *mut std::ffi::c_char,
            usize::MAX,
        )
    };
    assert_eq!(n, -1);
}

#[test]
fn b64_pton_rfc4648_vector() {
    let s = b"Zm9vYmFy\0";
    let mut buf = [0u8; 8];
    let n = unsafe {
        b64_pton(
            s.as_ptr() as *const std::ffi::c_char,
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    assert_eq!(n, 6);
    assert_eq!(&buf[..n as usize], b"foobar");
}

#[test]
fn b64_pton_returns_minus_one_for_invalid_char() {
    let s = b"Zm9v!Zg==\0";
    let mut buf = [0u8; 8];
    let n = unsafe {
        b64_pton(
            s.as_ptr() as *const std::ffi::c_char,
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    assert_eq!(n, -1);
}

#[test]
fn b64_pton_returns_minus_one_when_target_too_small() {
    let s = b"Zm9v\0";
    let mut buf = [0u8; 1];
    let n = unsafe {
        b64_pton(
            s.as_ptr() as *const std::ffi::c_char,
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    assert_eq!(n, -1);
}

#[test]
fn b64_pton_rejects_unrepresentable_target_size() {
    let s = b"AA==\0";
    let mut buf = [0u8; 1];
    let n = unsafe {
        b64_pton(
            s.as_ptr() as *const std::ffi::c_char,
            buf.as_mut_ptr(),
            usize::MAX,
        )
    };
    assert_eq!(n, -1);
}

#[test]
fn b64_pton_null_src_is_error() {
    let mut buf = [0u8; 8];
    let n = unsafe { b64_pton(std::ptr::null(), buf.as_mut_ptr(), buf.len()) };
    assert_eq!(n, -1);
}

#[test]
fn b64_pton_null_target_reports_decoded_length() {
    let s = b"Zm9v\0";
    let n = unsafe {
        b64_pton(
            s.as_ptr() as *const std::ffi::c_char,
            std::ptr::null_mut(),
            0,
        )
    };
    assert_eq!(n, 3);

    let alias_n = unsafe {
        __b64_pton(
            s.as_ptr() as *const std::ffi::c_char,
            std::ptr::null_mut(),
            128,
        )
    };
    assert_eq!(alias_n, 3);

    let ignored_size_n = unsafe {
        b64_pton(
            s.as_ptr() as *const std::ffi::c_char,
            std::ptr::null_mut(),
            usize::MAX,
        )
    };
    assert_eq!(ignored_size_n, 3);
}

#[test]
fn b64_pton_skips_whitespace_for_wrapped_input() {
    let s = b"Zm9v\nYmFy\n\0";
    let mut buf = [0u8; 8];
    let n = unsafe {
        b64_pton(
            s.as_ptr() as *const std::ffi::c_char,
            buf.as_mut_ptr(),
            buf.len(),
        )
    };
    assert_eq!(n, 6);
    assert_eq!(&buf[..n as usize], b"foobar");
}

#[test]
fn underscore_b64_ntop_alias_matches_b64_ntop() {
    let src = b"hi";
    let mut buf1 = [0u8; 8];
    let mut buf2 = [0u8; 8];
    let n1 = unsafe {
        b64_ntop(
            src.as_ptr(),
            src.len(),
            buf1.as_mut_ptr() as *mut std::ffi::c_char,
            buf1.len(),
        )
    };
    let n2 = unsafe {
        __b64_ntop(
            src.as_ptr(),
            src.len(),
            buf2.as_mut_ptr() as *mut std::ffi::c_char,
            buf2.len(),
        )
    };
    assert_eq!(n1, n2);
    assert_eq!(buf1, buf2);
}

#[test]
fn underscore_b64_pton_alias_matches_b64_pton() {
    let s = b"aGk=\0";
    let mut buf1 = [0u8; 4];
    let mut buf2 = [0u8; 4];
    let n1 = unsafe {
        b64_pton(
            s.as_ptr() as *const std::ffi::c_char,
            buf1.as_mut_ptr(),
            buf1.len(),
        )
    };
    let n2 = unsafe {
        __b64_pton(
            s.as_ptr() as *const std::ffi::c_char,
            buf2.as_mut_ptr(),
            buf2.len(),
        )
    };
    assert_eq!(n1, n2);
    assert_eq!(buf1, buf2);
}

#[test]
fn b64_round_trip_arbitrary_bytes() {
    let input: Vec<u8> = (0u8..=200).collect();
    let mut enc = vec![0u8; (input.len().div_ceil(3)) * 4 + 1];
    let enc_n = unsafe {
        b64_ntop(
            input.as_ptr(),
            input.len(),
            enc.as_mut_ptr() as *mut std::ffi::c_char,
            enc.len(),
        )
    };
    assert!(enc_n > 0);

    let mut dec = vec![0u8; input.len()];
    let dec_n = unsafe {
        b64_pton(
            enc.as_ptr() as *const std::ffi::c_char,
            dec.as_mut_ptr(),
            dec.len(),
        )
    };
    assert_eq!(dec_n as usize, input.len());
    assert_eq!(dec, input);
}

// ---------------------------------------------------------------------------
// inet_net_pton / inet_net_ntop (BIND/libresolv CIDR codec)
// ---------------------------------------------------------------------------

use frankenlibc_abi::glibc_internal_abi::{inet_net_ntop, inet_net_pton};

#[test]
fn inet_net_pton_full_dotted_quad() {
    let s = c"192.168.0.1";
    let mut dst = [0u8; 4];
    let p = unsafe {
        inet_net_pton(
            libc::AF_INET,
            s.as_ptr(),
            dst.as_mut_ptr() as *mut std::ffi::c_void,
            dst.len(),
        )
    };
    assert_eq!(p, 32);
    assert_eq!(dst, [192, 168, 0, 1]);
}

#[test]
fn inet_net_pton_implicit_prefix() {
    let s = c"10";
    let mut dst = [0u8; 4];
    let p = unsafe {
        inet_net_pton(
            libc::AF_INET,
            s.as_ptr(),
            dst.as_mut_ptr() as *mut std::ffi::c_void,
            dst.len(),
        )
    };
    assert_eq!(p, 8);
    assert_eq!(dst[0], 10);
}

#[test]
fn inet_net_pton_explicit_prefix() {
    let s = c"192.168.0/24";
    let mut dst = [0u8; 4];
    let p = unsafe {
        inet_net_pton(
            libc::AF_INET,
            s.as_ptr(),
            dst.as_mut_ptr() as *mut std::ffi::c_void,
            dst.len(),
        )
    };
    assert_eq!(p, 24);
    assert_eq!(&dst[..3], &[192, 168, 0]);
}

#[test]
fn inet_net_pton_invalid_returns_minus_one_with_einval() {
    let s = c"256.0.0.1";
    let mut dst = [0u8; 4];
    unsafe { *__errno_location() = 0 };
    let p = unsafe {
        inet_net_pton(
            libc::AF_INET,
            s.as_ptr(),
            dst.as_mut_ptr() as *mut std::ffi::c_void,
            dst.len(),
        )
    };
    assert_eq!(p, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn inet_net_pton_buffer_too_small_sets_emsgsize() {
    let s = c"192.168.0.1";
    let mut dst = [0u8; 1];
    unsafe { *__errno_location() = 0 };
    let p = unsafe {
        inet_net_pton(
            libc::AF_INET,
            s.as_ptr(),
            dst.as_mut_ptr() as *mut std::ffi::c_void,
            dst.len(),
        )
    };
    assert_eq!(p, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EMSGSIZE);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn inet_net_pton_caps_tracked_short_output_buffer() {
    let s = c"192.168.0.1";
    unsafe {
        let raw = malloc_tracked_zeroed_bytes(1);
        clear_errno();
        let p = inet_net_pton(libc::AF_INET, s.as_ptr(), raw, 4);
        assert_eq!(p, -1);
        assert_eq!(errno_value(), libc::EMSGSIZE);
        assert_eq!(raw.cast::<u8>().read(), 0);
        frankenlibc_abi::malloc_abi::free(raw);
    }
}

#[test]
fn inet_net_pton_unknown_af_sets_eafnosupport() {
    let s = c"192.168.0/24";
    let mut dst = [0u8; 4];
    unsafe { *__errno_location() = 0 };
    let p = unsafe {
        inet_net_pton(
            libc::AF_INET6,
            s.as_ptr(),
            dst.as_mut_ptr() as *mut std::ffi::c_void,
            dst.len(),
        )
    };
    assert_eq!(p, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EAFNOSUPPORT);
}

#[test]
fn inet_net_pton_null_src_returns_einval() {
    let mut dst = [0u8; 4];
    unsafe { *__errno_location() = 0 };
    let p = unsafe {
        inet_net_pton(
            libc::AF_INET,
            std::ptr::null(),
            dst.as_mut_ptr() as *mut std::ffi::c_void,
            dst.len(),
        )
    };
    assert_eq!(p, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn inet_net_ntop_renders_24_bit_network() {
    let bytes = [192u8, 168, 0];
    let mut dst = [0u8; 32];
    let p = unsafe {
        inet_net_ntop(
            libc::AF_INET,
            bytes.as_ptr() as *const std::ffi::c_void,
            24,
            dst.as_mut_ptr() as *mut std::ffi::c_char,
            dst.len(),
        )
    };
    assert!(!p.is_null());
    let s = unsafe { std::ffi::CStr::from_ptr(p) }.to_bytes();
    assert_eq!(s, b"192.168.0/24");
}

#[test]
fn inet_net_ntop_renders_full_host() {
    let bytes = [192u8, 168, 0, 1];
    let mut dst = [0u8; 32];
    let p = unsafe {
        inet_net_ntop(
            libc::AF_INET,
            bytes.as_ptr() as *const std::ffi::c_void,
            32,
            dst.as_mut_ptr() as *mut std::ffi::c_char,
            dst.len(),
        )
    };
    assert!(!p.is_null());
    let s = unsafe { std::ffi::CStr::from_ptr(p) }.to_bytes();
    assert_eq!(s, b"192.168.0.1/32");
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn inet_net_ntop_caps_tracked_short_output_buffer() {
    let bytes = [192u8, 168, 0, 1];
    unsafe {
        let raw = malloc_tracked_zeroed_bytes(4);
        clear_errno();
        let p = inet_net_ntop(libc::AF_INET, bytes.as_ptr().cast(), 32, raw.cast(), 32);
        assert!(p.is_null());
        assert_eq!(errno_value(), libc::EMSGSIZE);
        assert_eq!(raw.cast::<u8>().read(), 0);
        frankenlibc_abi::malloc_abi::free(raw);
    }
}

#[test]
fn inet_net_ntop_buffer_too_small_returns_null_with_emsgsize() {
    let bytes = [192u8, 168, 0, 1];
    let mut dst = [0u8; 4]; // can't fit "192.168.0.1\0"
    unsafe { *__errno_location() = 0 };
    let p = unsafe {
        inet_net_ntop(
            libc::AF_INET,
            bytes.as_ptr() as *const std::ffi::c_void,
            32,
            dst.as_mut_ptr() as *mut std::ffi::c_char,
            dst.len(),
        )
    };
    assert!(p.is_null());
    assert_eq!(unsafe { *__errno_location() }, libc::EMSGSIZE);
}

#[test]
fn inet_net_ntop_unknown_af_returns_null_with_eafnosupport() {
    let bytes = [192u8, 168, 0, 1];
    let mut dst = [0u8; 32];
    unsafe { *__errno_location() = 0 };
    let p = unsafe {
        inet_net_ntop(
            libc::AF_INET6,
            bytes.as_ptr() as *const std::ffi::c_void,
            32,
            dst.as_mut_ptr() as *mut std::ffi::c_char,
            dst.len(),
        )
    };
    assert!(p.is_null());
    assert_eq!(unsafe { *__errno_location() }, libc::EAFNOSUPPORT);
}

#[test]
fn inet_net_round_trip_via_abi() {
    // pton "10.1/16" → bytes [10,1] + prefix 16 → ntop → "10.1/16".
    let s = c"10.1/16";
    let mut bytes = [0u8; 4];
    let p = unsafe {
        inet_net_pton(
            libc::AF_INET,
            s.as_ptr(),
            bytes.as_mut_ptr() as *mut std::ffi::c_void,
            bytes.len(),
        )
    };
    assert_eq!(p, 16);

    let mut dst = [0u8; 32];
    let out = unsafe {
        inet_net_ntop(
            libc::AF_INET,
            bytes.as_ptr() as *const std::ffi::c_void,
            p,
            dst.as_mut_ptr() as *mut std::ffi::c_char,
            dst.len(),
        )
    };
    assert!(!out.is_null());
    let result = unsafe { std::ffi::CStr::from_ptr(out) }.to_bytes();
    assert_eq!(result, b"10.1/16");
}

// ---------------------------------------------------------------------------
// __libc_alloca_cutoff / __libc_use_alloca
// ---------------------------------------------------------------------------

use frankenlibc_abi::glibc_internal_abi::{__libc_alloca_cutoff, __libc_use_alloca};

#[test]
fn libc_sa_len_matches_host_socket_family_table() {
    for (family, expected) in [
        (
            libc::AF_UNIX as u16,
            std::mem::size_of::<libc::sockaddr_un>() as c_int,
        ),
        (
            libc::AF_INET as u16,
            std::mem::size_of::<libc::sockaddr_in>() as c_int,
        ),
        (
            libc::AF_INET6 as u16,
            std::mem::size_of::<libc::sockaddr_in6>() as c_int,
        ),
        (u16::MAX, 0),
    ] {
        let host = unsafe { host_libc_sa_len(family) };
        let fl = unsafe { __libc_sa_len(family) };
        assert_eq!(fl, host, "__libc_sa_len({family})");
        assert_eq!(fl, expected, "__libc_sa_len({family}) expected size");
    }
}

#[test]
fn libc_alloca_cutoff_returns_one_for_small_sizes() {
    assert_eq!(unsafe { __libc_alloca_cutoff(0) }, 1);
    assert_eq!(unsafe { __libc_alloca_cutoff(1) }, 1);
    assert_eq!(unsafe { __libc_alloca_cutoff(64) }, 1);
    assert_eq!(unsafe { __libc_alloca_cutoff(1024) }, 1);
}

#[test]
fn libc_alloca_cutoff_returns_zero_for_huge_sizes() {
    // Sizes well above any plausible threshold (1 MiB, 1 GiB, SIZE_MAX).
    assert_eq!(unsafe { __libc_alloca_cutoff(1 << 20) }, 0);
    assert_eq!(unsafe { __libc_alloca_cutoff(1 << 30) }, 0);
    assert_eq!(unsafe { __libc_alloca_cutoff(usize::MAX) }, 0);
}

#[test]
fn libc_use_alloca_matches_libc_alloca_cutoff() {
    for size in [
        0usize,
        1,
        64,
        4096,
        16384,
        65536,
        1 << 20,
        1 << 30,
        usize::MAX,
    ] {
        assert_eq!(
            unsafe { __libc_use_alloca(size) },
            unsafe { __libc_alloca_cutoff(size) },
            "divergence at size {size}",
        );
    }
}

// ---------------------------------------------------------------------------
// __libc_fatal (glibc internal noreturn fatal-error helper)
// ---------------------------------------------------------------------------

use frankenlibc_abi::glibc_internal_abi::__libc_fatal;

static LIBC_FATAL_TEST_LOCK: Mutex<()> = Mutex::new(());

/// Exit code the child uses if `__libc_fatal` ever RETURNS instead of aborting.
/// Without it a non-aborting child would fall back into libtest, duplicate the
/// harness output and then be indistinguishable from a hang.
const LIBC_FATAL_CHILD_RETURNED: c_int = 101;

/// These three arms fork out of a MULTI-THREADED libtest process, so the child
/// inherits only the forking thread — any fl lock (errno, runtime_policy) that
/// another test thread happened to hold at fork time is frozen held in the
/// child. `LIBC_FATAL_TEST_LOCK` serializes the three arms against each other
/// but cannot exclude the other ~270 tests, so the child can legitimately be
/// slow, and under load it can be VERY slow.
///
/// A 5-second deadline here is what made bd-3aktsp look like a flake: the same
/// target came out 272/0 twice in isolation and 271/1 inside a 54-target
/// parallel run on a shared worker, on the identical commit. A wall-clock
/// threshold that a busy machine can cross is not a test result. The deadline
/// is now generous enough that crossing it means genuinely wedged, and every
/// outcome is reported as WHAT it was rather than as one undifferentiated
/// timeout, so the next occurrence is attributable instead of anonymous.
fn wait_for_sigabrt_child(pid: libc::pid_t) {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut status: c_int = 0;
    loop {
        let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if waited == pid {
            if libc::WIFEXITED(status) {
                let code = libc::WEXITSTATUS(status);
                assert_ne!(
                    code, LIBC_FATAL_CHILD_RETURNED,
                    "__libc_fatal RETURNED to its caller instead of aborting"
                );
                panic!("child {pid} exited with code {code} instead of raising SIGABRT");
            }
            assert!(
                libc::WIFSIGNALED(status),
                "child {pid} neither exited nor was signalled; status={status:#x}"
            );
            assert_eq!(
                libc::WTERMSIG(status),
                libc::SIGABRT,
                "child {pid} died of signal {}, not SIGABRT",
                libc::WTERMSIG(status)
            );
            return;
        }
        assert_eq!(waited, 0, "waitpid failed while waiting for child {pid}");

        if Instant::now() >= deadline {
            // Distinguish "still running" from "already a zombie we raced" so a
            // future failure names its own cause.
            let alive = unsafe { libc::kill(pid, 0) } == 0;
            unsafe {
                let _ = libc::kill(pid, libc::SIGKILL);
                let _ = libc::waitpid(pid, &mut status, 0);
            }
            panic!(
                "child {pid} did not raise SIGABRT within 60s (still alive: {alive}); \
                 status after SIGKILL={status:#x}. A child that is alive but never aborts \
                 is wedged on an fl lock held by another thread at fork time, NOT slow."
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
#[allow(unreachable_code)]
fn libc_fatal_aborts_child_with_message() {
    let _guard = LIBC_FATAL_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // The function never returns and aborts the process. Run it
    // in a forked child so we can observe SIGABRT without
    // killing the test runner.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let msg = c"frankenlibc test fatal\n";
        unsafe { __libc_fatal(msg.as_ptr()) };
        // Unreachable if the contract holds. _exit (not return) so a breach is
        // reported as a breach instead of re-entering libtest in a forked child.
        unsafe { libc::_exit(LIBC_FATAL_CHILD_RETURNED) };
    }
    wait_for_sigabrt_child(pid);
}

#[test]
#[allow(unreachable_code)]
fn libc_fatal_null_message_still_aborts_with_fallback() {
    let _guard = LIBC_FATAL_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        unsafe { __libc_fatal(std::ptr::null()) };
        unsafe { libc::_exit(LIBC_FATAL_CHILD_RETURNED) };
    }
    wait_for_sigabrt_child(pid);
}

#[test]
#[allow(unreachable_code)]
fn libc_fatal_unterminated_message_still_aborts_with_fallback() {
    let _guard = LIBC_FATAL_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let raw_message = unsafe { malloc_unterminated(b"unterminated fatal message") };
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        unsafe { __libc_fatal(raw_message) };
        unsafe { libc::_exit(LIBC_FATAL_CHILD_RETURNED) };
    }
    wait_for_sigabrt_child(pid);
    unsafe {
        frankenlibc_abi::malloc_abi::free(raw_message.cast());
    }
}

// ---------------------------------------------------------------------------
// __libc_csu_init / __libc_csu_fini (glibc startup stub no-ops)
// ---------------------------------------------------------------------------

use frankenlibc_abi::glibc_internal_abi::{__libc_csu_fini, __libc_csu_init};

#[test]
fn libc_csu_init_is_a_no_op() {
    // Just verify the symbol resolves and the call returns.
    unsafe { __libc_csu_init(0, std::ptr::null_mut(), std::ptr::null_mut()) };
}

#[test]
fn libc_csu_init_with_argv_envp_is_a_no_op() {
    let arg0 = std::ffi::CString::new("test").unwrap();
    let mut argv: [*mut std::ffi::c_char; 2] = [arg0.as_ptr() as *mut _, std::ptr::null_mut()];
    let mut envp: [*mut std::ffi::c_char; 1] = [std::ptr::null_mut()];
    unsafe { __libc_csu_init(1, argv.as_mut_ptr(), envp.as_mut_ptr()) };
}

#[test]
fn libc_csu_fini_is_a_no_op() {
    unsafe { __libc_csu_fini() };
}

#[test]
fn libc_init_first_accepts_null_startup_vectors() {
    unsafe { __libc_init_first(0, ptr::null_mut(), ptr::null_mut()) };
}

#[test]
fn deprecated_pthread_kill_other_threads_np_is_no_op_success() {
    assert_eq!(unsafe { pthread_kill_other_threads_np() }, 0);
}

#[test]
fn profiling_entry_hooks_are_no_ops() {
    let self_pc = profiling_entry_hooks_are_no_ops as *const () as *mut c_void;
    let caller = ptr::null_mut();

    unsafe {
        __cyg_profile_func_enter(self_pc, caller);
        __cyg_profile_func_exit(self_pc, caller);
        __fentry__();
        _dl_mcount_wrapper(0);
        _dl_mcount_wrapper_check(0);
        _mcleanup();
        _mcount();
        mcount();
        __monstartup(0, 4096);
        monstartup(0, 4096);
        moncontrol(0);
        moncontrol(1);
        tr_break();
    }
}

#[test]
fn profiling_frequency_and_profil_safe_defaults_are_stable() {
    let host_frequency = unsafe { host_profile_frequency() };
    let fl_frequency = unsafe { __profile_frequency() };
    assert_eq!(fl_frequency, host_frequency);
    assert_eq!(fl_frequency, 100);

    // profil(NULL, 0, ...) disables profiling and succeeds without touching
    // errno on either side. That contract is only observable if each arm's OWN
    // errno slot is preseeded with the sentinel: fl and host keep separate
    // errno locations, and this arm used to seed the host's and then CLEAR
    // fl's, so it compared a survived EAGAIN against a zero it had just
    // written itself. Seed both, then require both to still read EAGAIN.
    unsafe {
        *libc::__errno_location() = libc::EAGAIN;
        let host_result = host_profil(ptr::null_mut(), 0, 0, 0);
        let host_errno = *libc::__errno_location();

        *__errno_location() = libc::EAGAIN;
        *libc::__errno_location() = libc::EAGAIN;
        let fl_result = profil(ptr::null_mut(), 0, 0, 0);
        let fl_errno = errno_value();

        assert_eq!((fl_result, fl_errno), (host_result, host_errno));
        assert_eq!(
            (fl_result, fl_errno),
            (0, libc::EAGAIN),
            "profil must succeed and leave the caller's errno alone"
        );
    }
}

#[inline(never)]
fn burn_profile_cpu() {
    let mut usage = unsafe { std::mem::zeroed::<libc::rusage>() };
    let mut spin = 0u64;
    loop {
        for _ in 0..200_000 {
            spin = std::hint::black_box(spin.wrapping_mul(6364136223846793005).wrapping_add(1));
        }
        assert_eq!(
            unsafe { libc::getrusage(libc::RUSAGE_SELF, &raw mut usage) },
            0
        );
        if usage.ru_utime.tv_sec > 0 || usage.ru_utime.tv_usec >= 250_000 {
            break;
        }
    }
    std::hint::black_box(spin);
}

static PROFIL_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn profil_records_pc_samples() {
    let _lock = PROFIL_TEST_LOCK.lock().unwrap();
    // `profil` owns the process's SIGPROF disposition while it is active.  A
    // fork keeps that global state out of the parallel libtest parent and also
    // proves the observable contract: burning CPU changes a caller buffer.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let mut samples = [0u16; 32_768];
        let result = unsafe {
            profil(
                samples.as_mut_ptr().cast(),
                std::mem::size_of_val(&samples),
                burn_profile_cpu as *const () as usize,
                u16::MAX as libc::c_uint,
            )
        };
        if result != 0 {
            unsafe { libc::_exit(1) };
        }
        burn_profile_cpu();
        if unsafe { profil(ptr::null_mut(), 0, 0, 0) } != 0 {
            unsafe { libc::_exit(2) };
        }
        let sampled = samples.iter().any(|&sample| sample != 0);
        unsafe { libc::_exit(if sampled { 0 } else { 3 }) };
    }

    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "profil child failed with status {status:#x}"
    );
}

#[repr(C)]
struct SprofilRegion {
    base: *mut c_void,
    size: libc::size_t,
    offset: libc::size_t,
    scale: libc::c_ulong,
}

#[test]
fn sprofil_records_samples_in_the_matching_region_only() {
    let _lock = PROFIL_TEST_LOCK.lock().unwrap();
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let mut matching = [0u16; 32_768];
        let mut wrong = [0u16; 32_768];
        let regions = [
            SprofilRegion {
                base: matching.as_mut_ptr().cast(),
                size: std::mem::size_of_val(&matching),
                offset: burn_profile_cpu as *const () as usize,
                scale: u16::MAX as libc::c_ulong,
            },
            SprofilRegion {
                base: wrong.as_mut_ptr().cast(),
                size: std::mem::size_of_val(&wrong),
                offset: 0,
                scale: u16::MAX as libc::c_ulong,
            },
        ];
        let mut period = unsafe { std::mem::zeroed::<libc::timeval>() };
        if unsafe {
            sprofil(
                regions.as_ptr().cast_mut().cast(),
                2,
                (&raw mut period).cast(),
                0,
            )
        } != 0
        {
            unsafe { libc::_exit(1) };
        }
        burn_profile_cpu();
        if unsafe { sprofil(ptr::null_mut(), 0, ptr::null_mut(), 0) } != 0 {
            unsafe { libc::_exit(2) };
        }
        let matching_hit = matching.iter().any(|&sample| sample != 0);
        let wrong_hit = wrong.iter().any(|&sample| sample != 0);
        unsafe { libc::_exit(if matching_hit && !wrong_hit { 0 } else { 3 }) };
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "sprofil child failed with status {status:#x}"
    );
}

// ---------------------------------------------------------------------------
// __nss_lookup_function / __nss_hosts_lookup2 / __nss_next2
// ---------------------------------------------------------------------------

use frankenlibc_abi::glibc_internal_abi::{
    __nss_hosts_lookup2, __nss_lookup_function, __nss_next2,
};

#[test]
fn nss_lookup_function_returns_null() {
    let name = std::ffi::CString::new("getpwnam_r").unwrap();
    let p = unsafe { __nss_lookup_function(std::ptr::null_mut(), name.as_ptr()) };
    assert!(p.is_null());
}

#[test]
fn nss_hosts_lookup2_returns_unavail() {
    let name = std::ffi::CString::new("localhost").unwrap();
    let mut nip: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut errnop: c_int = 0;
    let mut h_errnop: c_int = 0;
    let rc = unsafe {
        __nss_hosts_lookup2(
            &mut nip,
            name.as_ptr(),
            libc::AF_INET,
            std::ptr::null_mut(),
            &mut errnop,
            &mut h_errnop,
        )
    };
    assert_eq!(rc, -1);
}

#[test]
fn nss_next2_returns_unavail() {
    let fct = std::ffi::CString::new("getpwnam_r").unwrap();
    let fct2 = std::ffi::CString::new("_nss_compat_getpwnam_r").unwrap();
    let mut ni: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut fctp: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut status: c_int = 0;
    let rc = unsafe {
        __nss_next2(
            &mut ni,
            fct.as_ptr(),
            fct2.as_ptr(),
            &mut fctp,
            &mut status,
            0,
        )
    };
    assert_eq!(rc, -1);
}

// ---------------------------------------------------------------------------
// Tests for 4 GLIBC_PRIVATE last-mile internal symbols (bd-kapb7)
// ---------------------------------------------------------------------------

#[test]
fn libc_dlerror_result_default_is_null() {
    use frankenlibc_abi::glibc_internal_abi::__libc_dlerror_result;
    let p = unsafe { (&raw const __libc_dlerror_result).read() };
    assert!(p.is_null());
}

#[test]
fn itoa_lower_digits_table_is_lowercase_hex() {
    use frankenlibc_abi::glibc_internal_abi::_itoa_lower_digits;
    let bytes: &[std::ffi::c_char; 36] = &_itoa_lower_digits;
    let s: Vec<u8> = bytes.iter().map(|c| *c as u8).collect();
    assert_eq!(&s, b"0123456789abcdefghijklmnopqrstuvwxyz");
}

#[test]
fn libc_fcntl64_forwards_to_fcntl_getfd() {
    use frankenlibc_abi::glibc_internal_abi::__libc_fcntl64;
    let f = std::fs::File::open("/dev/null").unwrap();
    let fd = std::os::unix::io::AsRawFd::as_raw_fd(&f);
    let flags = unsafe { __libc_fcntl64(fd, libc::F_GETFD, 0) };
    assert!(flags >= 0);
}

#[test]
fn libc_fcntl64_setfd_roundtrip() {
    use frankenlibc_abi::glibc_internal_abi::__libc_fcntl64;
    let f = std::fs::File::open("/dev/null").unwrap();
    let fd = std::os::unix::io::AsRawFd::as_raw_fd(&f);
    let original = unsafe { __libc_fcntl64(fd, libc::F_GETFD, 0) };
    assert!(original >= 0);
    let target = original | libc::FD_CLOEXEC;
    let rc = unsafe { __libc_fcntl64(fd, libc::F_SETFD, target as std::ffi::c_long) };
    assert_eq!(rc, 0);
    let after = unsafe { __libc_fcntl64(fd, libc::F_GETFD, 0) };
    assert_eq!(after & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
}

#[test]
fn libc_fcntl64_invalid_fd_returns_minus_one() {
    use frankenlibc_abi::glibc_internal_abi::__libc_fcntl64;
    let rc = unsafe { __libc_fcntl64(-1, libc::F_GETFD, 0) };
    assert_eq!(rc, -1);
}

#[test]
fn libc_mallinfo_reports_nonzero_arena_or_uordblks() {
    use frankenlibc_abi::glibc_internal_abi::__libc_mallinfo;
    use frankenlibc_abi::malloc_abi::{free, malloc, malloc_stats_init_for_tests};

    // Ensure FrankenLibC's allocator stats, not Rust's allocator, have live bytes.
    malloc_stats_init_for_tests();
    let bumper = unsafe { malloc(65536) };
    assert!(!bumper.is_null());
    let info = unsafe { __libc_mallinfo() };
    unsafe { free(bumper) };

    assert!(info.arena > 0 || info.uordblks > 0);
}

// ---------------------------------------------------------------------------
// Tests for 3 _Float128 libm classification helpers (bd-sy6p6)
// ---------------------------------------------------------------------------

#[test]
fn fpclassifyf128_classifies_nan_inf_zero_normal() {
    use frankenlibc_abi::glibc_internal_abi::__fpclassifyf128;
    // FP_NAN = 0, FP_INFINITE = 1, FP_ZERO = 2, FP_SUBNORMAL = 3, FP_NORMAL = 4
    assert_eq!(unsafe { __fpclassifyf128(f128::NAN) }, 0);
    assert_eq!(unsafe { __fpclassifyf128(f128::INFINITY) }, 1);
    assert_eq!(unsafe { __fpclassifyf128(0.0f128) }, 2);
    assert_eq!(unsafe { __fpclassifyf128(1.0f128) }, 4);
}

#[test]
fn isinff128_returns_signed_one_for_inf_zero_otherwise() {
    use frankenlibc_abi::glibc_internal_abi::__isinff128;
    assert_eq!(unsafe { __isinff128(f128::INFINITY) }, 1);
    assert_eq!(unsafe { __isinff128(f128::NEG_INFINITY) }, -1);
    assert_eq!(unsafe { __isinff128(0.0f128) }, 0);
    assert_eq!(unsafe { __isinff128(1.0f128) }, 0);
    assert_eq!(unsafe { __isinff128(f128::NAN) }, 0);
}

#[test]
fn signbitf128_distinguishes_positive_and_negative_zero() {
    use frankenlibc_abi::glibc_internal_abi::__signbitf128;
    assert_eq!(unsafe { __signbitf128(1.0f128) }, 0);
    assert_eq!(unsafe { __signbitf128(-1.0f128) }, 8);
    assert_eq!(unsafe { __signbitf128(0.0f128) }, 0);
    assert_eq!(unsafe { __signbitf128(-0.0f128) }, 8);
}

// ---------------------------------------------------------------------------
// Tests for 50 GLIBC_PRIVATE _thread_db_* libthread_db.so.1 introspection
// constants (bd-qn6q1)
// ---------------------------------------------------------------------------

#[test]
fn thread_db_offset_constants_are_zero_placeholders() {
    use frankenlibc_abi::glibc_internal_abi::*;
    // Sample-check that the offset/sizeof constants ship as zeroed
    // placeholders so libthread_db sees "no thread layout exposed".
    assert_eq!(_thread_db_const_thread_area, 0);
    assert_eq!(_thread_db_sizeof_pthread, 0);
    assert_eq!(_thread_db_sizeof_dtv_slotinfo, 0);
    assert_eq!(_thread_db_sizeof_pthread_key_data, 0);
    assert_eq!(_thread_db_sizeof_pthread_key_struct, 0);
    assert_eq!(_thread_db_pthread_tid, 0);
    assert_eq!(_thread_db_pthread_specific, 0);
    assert_eq!(_thread_db_pthread_list, 0);
    assert_eq!(_thread_db_link_map_l_tls_modid, 0);
    assert_eq!(_thread_db_link_map_l_tls_offset, 0);
    assert_eq!(_thread_db_dtv_dtv, 0);
    assert_eq!(_thread_db_dtv_t_pointer_val, 0);
    assert_eq!(_thread_db_td_eventbuf_t_eventnum, 0);
    assert_eq!(_thread_db_td_thr_events_t_event_bits, 0);
}

#[test]
fn thread_db_nptl_aliases_are_zero_placeholders() {
    use frankenlibc_abi::glibc_internal_abi::*;
    assert_eq!(_thread_db___nptl_last_event, 0);
    assert_eq!(_thread_db___nptl_nthreads, 0);
    assert_eq!(_thread_db___nptl_rtld_global, 0);
    assert_eq!(_thread_db___pthread_keys, 0);
}

#[test]
fn thread_db_key_struct_constants_are_zero_placeholders() {
    use frankenlibc_abi::glibc_internal_abi::*;
    assert_eq!(_thread_db_pthread_key_data_data, 0);
    assert_eq!(_thread_db_pthread_key_data_level2_data, 0);
    assert_eq!(_thread_db_pthread_key_data_seq, 0);
    assert_eq!(_thread_db_pthread_key_struct_destr, 0);
    assert_eq!(_thread_db_pthread_key_struct_seq, 0);
    assert_eq!(_thread_db_sizeof_pthread_key_data_level2, 0);
}

#[test]
fn thread_db_eventbuf_constants_are_zero_placeholders() {
    use frankenlibc_abi::glibc_internal_abi::*;
    assert_eq!(_thread_db_pthread_eventbuf, 0);
    assert_eq!(_thread_db_pthread_eventbuf_eventmask, 0);
    assert_eq!(_thread_db_pthread_eventbuf_eventmask_event_bits, 0);
    assert_eq!(_thread_db_sizeof_td_eventbuf_t, 0);
    assert_eq!(_thread_db_td_eventbuf_t_eventdata, 0);
    assert_eq!(_thread_db_pthread_nextevent, 0);
    assert_eq!(_thread_db_pthread_report_events, 0);
    assert_eq!(_thread_db_sizeof_td_thr_events_t, 0);
}

#[test]
fn thread_db_pthread_misc_constants_are_zero_placeholders() {
    use frankenlibc_abi::glibc_internal_abi::*;
    assert_eq!(_thread_db_pthread_cancelhandling, 0);
    assert_eq!(_thread_db_pthread_dtvp, 0);
    assert_eq!(_thread_db_pthread_schedparam_sched_priority, 0);
    assert_eq!(_thread_db_pthread_schedpolicy, 0);
    assert_eq!(_thread_db_pthread_start_routine, 0);
}

#[test]
fn thread_db_dtv_and_list_constants_are_zero_placeholders() {
    use frankenlibc_abi::glibc_internal_abi::*;
    assert_eq!(_thread_db_dtv_slotinfo_gen, 0);
    assert_eq!(_thread_db_dtv_slotinfo_list_len, 0);
    assert_eq!(_thread_db_dtv_slotinfo_list_next, 0);
    assert_eq!(_thread_db_dtv_slotinfo_list_slotinfo, 0);
    assert_eq!(_thread_db_dtv_slotinfo_map, 0);
    assert_eq!(_thread_db_dtv_t_counter, 0);
    assert_eq!(_thread_db_sizeof_dtv_slotinfo_list, 0);
    assert_eq!(_thread_db_list_t_next, 0);
    assert_eq!(_thread_db_list_t_prev, 0);
    assert_eq!(_thread_db_sizeof_list_t, 0);
}

#[test]
fn thread_db_rtld_global_constants_are_zero_placeholders() {
    use frankenlibc_abi::glibc_internal_abi::*;
    assert_eq!(_thread_db_rtld_global__dl_stack_used, 0);
    assert_eq!(_thread_db_rtld_global__dl_stack_user, 0);
    assert_eq!(_thread_db_rtld_global__dl_tls_dtv_slotinfo_list, 0);
}

#[test]
fn printf_fp_wide_concurrent_wmemstream_preserves_errno() {
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(6));
    let mut handles = Vec::with_capacity(6);
    for tid in 0..6usize {
        let barrier = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let api = FpOracleApi::new(true);
            let info = FpCallbackInfo {
                precision: 6,
                width: 12,
                spec: i32::from(b'f'),
                flags: 1 << 10, // wide = 1
                user: 0,
                pad: i32::from(b' '),
            };
            barrier.wait();
            for iter in 0..200usize {
                let val: f64 = -1234.56789 + ((tid * 200 + iter) as f64) * 0.125;
                unsafe {
                    *(api.errno)() = libc::E2BIG;
                }
                let mut buffer = ptr::null_mut();
                let mut length = 0usize;
                let stream = unsafe { (api.wide_memory)(&mut buffer, &mut length) };
                assert!(!stream.is_null());
                assert_eq!(
                    unsafe { *(api.errno)() },
                    libc::E2BIG,
                    "open_wmemstream clobbered errno on thread {tid} iter {iter}"
                );
                let args = [(&raw const val).cast::<c_void>()];
                let rc = unsafe {
                    (api.render)(stream, (&raw const info).cast::<c_void>(), args.as_ptr())
                };
                assert!(rc >= 12);
                assert_eq!(
                    unsafe { *(api.errno)() },
                    libc::E2BIG,
                    "__printf_fp on wide stream clobbered errno on thread {tid} iter {iter}"
                );
                assert_eq!(unsafe { (api.flush)(stream) }, 0);
                assert_eq!(
                    unsafe { *(api.errno)() },
                    libc::E2BIG,
                    "fflush on wide stream clobbered errno on thread {tid} iter {iter}"
                );
                assert_eq!(unsafe { (api.close)(stream) }, 0);
                assert_eq!(
                    unsafe { *(api.errno)() },
                    libc::E2BIG,
                    "fclose on wide stream clobbered errno on thread {tid} iter {iter}"
                );
                assert!(!buffer.is_null());
                assert_eq!(length, rc as usize);
                unsafe { (api.free)(buffer.cast()) };
            }
        }));
    }
    for handle in handles {
        handle
            .join()
            .expect("wide __printf_fp errno worker panicked");
    }
}

#[test]
fn test_strto_nan_payloads_and_endptr() {
    use frankenlibc_abi::glibc_internal_abi::{__strtod_nan, __strtof_nan, __strtof128_nan};

    let cases: &[(&std::ffi::CStr, std::ffi::c_char, isize, u64)] = &[
        (c"", b')' as std::ffi::c_char, 0, 0),
        (c"0x1234", b')' as std::ffi::c_char, 6, 0),
        (c"0x1234)x", b')' as std::ffi::c_char, 6, 0x1234),
        (c"42)", b')' as std::ffi::c_char, 2, 42),
        (c"077)", b')' as std::ffi::c_char, 3, 0o77),
        (c"abc)", b')' as std::ffi::c_char, 3, 0),
        (c"12_3)", b')' as std::ffi::c_char, 4, 0),
        (c"12 3)", b')' as std::ffi::c_char, 2, 0),
        (c"+1)", b')' as std::ffi::c_char, 0, 0),
        (c"0x)", b')' as std::ffi::c_char, 2, 0),
        (
            c"0x1ffffffffffffffff)",
            b')' as std::ffi::c_char,
            19,
            u64::MAX,
        ),
        (
            c"0xdeadbeefcafebabe12345678)",
            b')' as std::ffi::c_char,
            26,
            u64::MAX,
        ),
        (c"0x42", 0, 4, 0x42),
    ];
    for &(s, stop, expected_off, expected_payload) in cases {
        let mut ep_d: *mut std::ffi::c_char = std::ptr::null_mut();
        let d = unsafe { __strtod_nan(s.as_ptr(), &mut ep_d, stop) };
        assert_eq!(
            unsafe { ep_d.offset_from(s.as_ptr()) },
            expected_off,
            "__strtod_nan endptr mismatch for {s:?}"
        );
        assert_eq!(
            d.to_bits(),
            0x7ff8_0000_0000_0000u64 | (expected_payload & 0x0007_ffff_ffff_ffff),
            "__strtod_nan bits mismatch for {s:?}"
        );

        let mut ep_f: *mut std::ffi::c_char = std::ptr::null_mut();
        let f = unsafe { __strtof_nan(s.as_ptr(), &mut ep_f, stop) };
        assert_eq!(unsafe { ep_f.offset_from(s.as_ptr()) }, expected_off);
        assert_eq!(
            f.to_bits(),
            0x7fc0_0000u32 | ((expected_payload as u32) & 0x003f_ffff)
        );

        let mut ep_q: *mut std::ffi::c_char = std::ptr::null_mut();
        let q = unsafe { __strtof128_nan(s.as_ptr(), &mut ep_q, stop) };
        assert_eq!(unsafe { ep_q.offset_from(s.as_ptr()) }, expected_off);
        assert_eq!(
            q.to_bits(),
            0x7fff_8000_0000_0000_0000_0000_0000_0000u128 | (expected_payload as u128),
            "__strtof128_nan bits mismatch for {s:?}"
        );
    }

    // Null endptr must still parse payload without crashing.
    let q_null = unsafe {
        __strtof128_nan(
            c"0x55)".as_ptr(),
            std::ptr::null_mut(),
            b')' as std::ffi::c_char,
        )
    };
    assert_eq!(
        q_null.to_bits(),
        0x7fff_8000_0000_0000_0000_0000_0000_0055u128
    );
}

#[test]
fn test_dl_find_object_null_rejected_and_self_resolves() {
    use frankenlibc_abi::glibc_internal_abi::_dl_find_object;

    #[repr(C)]
    struct TestDlFindObject {
        dlfo_flags: u64,
        dlfo_map_start: *mut c_void,
        dlfo_map_end: *mut c_void,
        dlfo_link_map: *mut c_void,
        dlfo_eh_frame: *mut c_void,
        dlfo_sframe: *mut c_void,
        __dlfo_reserved: [u64; 6],
    }

    let mut obj: TestDlFindObject = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { _dl_find_object(std::ptr::null_mut(), (&raw mut obj).cast()) },
        -1
    );
    let self_addr = test_dl_find_object_null_rejected_and_self_resolves as *const () as *mut c_void;
    assert_eq!(
        unsafe { _dl_find_object(self_addr, std::ptr::null_mut()) },
        -1
    );
    let rc = unsafe { _dl_find_object(self_addr, (&raw mut obj).cast()) };
    assert_eq!(rc, 0, "_dl_find_object must resolve own code address");
    assert!(
        (obj.dlfo_map_start as usize) <= (self_addr as usize)
            && (self_addr as usize) < (obj.dlfo_map_end as usize),
        "returned [map_start, map_end) must contain queried address"
    );
}

#[test]
fn wave38_x86_cpuid_feature_leaf_abi_and_bounds() {
    use frankenlibc_abi::glibc_internal_abi::{__x86_get_cpuid_feature_leaf, CpuidFeature};

    assert_eq!(std::mem::size_of::<CpuidFeature>(), 32);
    let leaf0 = unsafe { __x86_get_cpuid_feature_leaf(0) };
    assert!(!leaf0.is_null());
    #[cfg(target_arch = "x86_64")]
    {
        let f0 = unsafe { *leaf0 };
        // Every x86_64 CPU has SSE2 (bit 26 of leaf 1 EDX) both present and active.
        assert_ne!(f0.cpuid_array[3] & (1 << 26), 0, "SSE2 must be present");
        assert_ne!(f0.active_array[3] & (1 << 26), 0, "SSE2 must be active");
        // active_array must always be a subset of cpuid_array.
        for idx in 0..10u32 {
            let f = unsafe { *__x86_get_cpuid_feature_leaf(idx) };
            for r in 0..4 {
                assert_eq!(
                    f.active_array[r] & !f.cpuid_array[r],
                    0,
                    "leaf {idx} reg {r} active_array has bit not in cpuid_array"
                );
            }
        }
    }
    // Out-of-range index returns a static zeroed CpuidFeature (never NULL).
    let oob = unsafe { __x86_get_cpuid_feature_leaf(99) };
    assert!(!oob.is_null());
    let zero = unsafe { *oob };
    assert_eq!(zero.cpuid_array, [0; 4]);
    assert_eq!(zero.active_array, [0; 4]);
}

static OBSTACK_HANDLER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn wave38_obstack_default_16b_align_geometric_growth_and_oom_handler() {
    use frankenlibc_abi::glibc_internal_abi::{
        _obstack_begin, _obstack_free, _obstack_memory_used, _obstack_newchunk,
        obstack_alloc_failed_handler,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Default alignment == 0 gives 16-byte alignment (alignof(max_align_t)).
    let mut obstack_buf = [0u64; 16];
    let h = obstack_buf.as_mut_ptr() as *mut c_void;
    assert_eq!(
        unsafe { _obstack_begin(h, 64, 0, malloc as *mut c_void, free as *mut c_void) },
        1
    );
    let view = h as *mut ObstackTestView;
    unsafe {
        assert_eq!((*view).alignment_mask, 15, "default alignment must be 16B");
        assert_eq!(((*view).object_base as usize) % 16, 0);
    }

    // 2. Geometric growth + empty old-chunk reclamation when growing an object.
    static ALLOCS: AtomicUsize = AtomicUsize::new(0);
    static FREES: AtomicUsize = AtomicUsize::new(0);
    unsafe extern "C" fn track_alloc(sz: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::SeqCst);
        unsafe { malloc(sz).cast::<u8>() }
    }
    unsafe extern "C" fn track_free(p: *mut u8) {
        FREES.fetch_add(1, Ordering::SeqCst);
        unsafe { free(p.cast()) };
    }
    unsafe { _obstack_free(h, ptr::null_mut()) };
    ALLOCS.store(0, Ordering::SeqCst);
    FREES.store(0, Ordering::SeqCst);
    assert_eq!(
        unsafe {
            _obstack_begin(
                h,
                64,
                0,
                track_alloc as *mut c_void,
                track_free as *mut c_void,
            )
        },
        1
    );
    // Simulate growing a single object 20 times past chunk_limit; empty old
    // chunks must be reclaimed so total memory stays linear and frees occur.
    for step in 0..20usize {
        unsafe {
            let need = 64 + step * 32;
            _obstack_newchunk(h, need as c_int);
            (*view).next_free = (*view).next_free.add(need);
        }
    }
    assert!(
        FREES.load(Ordering::SeqCst) >= 15,
        "empty old chunks must be reclaimed during geometric object growth (frees={})",
        FREES.load(Ordering::SeqCst)
    );
    assert!(unsafe { _obstack_memory_used(h) } > 0);
    unsafe { _obstack_free(h, ptr::null_mut()) };
    assert_eq!(ALLOCS.load(Ordering::SeqCst), FREES.load(Ordering::SeqCst));

    // 3. Default `obstack_alloc_failed_handler` is non-NULL, and OOM invokes it.
    static OOM_CALLS: AtomicUsize = AtomicUsize::new(0);
    unsafe extern "C" fn custom_oom() {
        OOM_CALLS.fetch_add(1, Ordering::SeqCst);
    }
    unsafe extern "C" fn fail_alloc(_sz: usize) -> *mut u8 {
        ptr::null_mut()
    }
    let _guard = OBSTACK_HANDLER_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    struct HandlerRestore(*mut c_void);
    impl Drop for HandlerRestore {
        fn drop(&mut self) {
            unsafe {
                std::ptr::write(&raw mut obstack_alloc_failed_handler, self.0);
            }
        }
    }
    let prev = unsafe { std::ptr::read(&raw const obstack_alloc_failed_handler) };
    assert!(
        !prev.is_null(),
        "default obstack_alloc_failed_handler must be initialized"
    );
    let _restore = HandlerRestore(prev);
    OOM_CALLS.store(0, Ordering::SeqCst);
    unsafe {
        std::ptr::write(
            &raw mut obstack_alloc_failed_handler,
            custom_oom as unsafe extern "C" fn() as *const () as *mut c_void,
        );
    }
    let rc = unsafe { _obstack_begin(h, 64, 0, fail_alloc as *mut c_void, free as *mut c_void) };
    drop(_restore);
    assert_eq!(rc, 0);
    assert_eq!(
        OOM_CALLS.load(Ordering::SeqCst),
        1,
        "OOM in _obstack_begin must invoke obstack_alloc_failed_handler"
    );
}

// Infer the exported object's type without creating a reference to a mutable static.
fn elf_object_size<T>(_: *const T) -> usize {
    std::mem::size_of::<T>()
}

#[test]
fn wave38_elf_object_types_and_sizes_match_glibc() {
    use frankenlibc_abi::glibc_internal_abi::{
        __ctype_b, __ctype_tolower, __ctype_toupper, __ctype32_b, __ctype32_tolower,
        __ctype32_toupper, __default_morecore, __fpu_control, __morecore, __nptl_version,
        _sys_errlist, _sys_nerr, sys_errlist, sys_nerr,
    };

    unsafe {
        // Legacy __ctype_* are 8B pointers into the -128..=255 tables.
        let b = std::ptr::read(&raw const __ctype_b);
        let lo = std::ptr::read(&raw const __ctype_tolower);
        let hi = std::ptr::read(&raw const __ctype_toupper);
        let b32 = std::ptr::read(&raw const __ctype32_b);
        assert!(!b.is_null() && !lo.is_null() && !hi.is_null() && !b32.is_null());
        assert_eq!(*lo.offset(b'A' as isize), b'a' as c_int);
        assert_eq!(*hi.offset(b'a' as isize), b'A' as c_int);
        let expected_b32 = if cfg!(target_endian = "little") {
            (*b.offset(b'0' as isize) as u32) << 16
        } else {
            *b.offset(b'0' as isize) as u32
        };
        assert_eq!(*b32.offset(b'0' as isize), expected_b32);
        assert_eq!(
            std::ptr::read(&raw const __ctype32_tolower),
            std::ptr::read(&raw const __ctype_tolower)
        );
        assert_eq!(
            std::ptr::read(&raw const __ctype32_toupper),
            std::ptr::read(&raw const __ctype_toupper)
        );

        // __default_morecore is a callable function; __morecore points to it.
        assert_eq!(
            std::ptr::read(&raw const __morecore),
            __default_morecore as *const () as *mut c_void
        );
        assert!(!__default_morecore(0).is_null());

        // sys_errlist / _sys_errlist have 135 entries (1080B on LP64) with NULL at 41, 58, 134.
        assert_eq!(std::ptr::read(&raw const sys_nerr), 135);
        assert_eq!(std::ptr::read(&raw const _sys_nerr), 135);
        assert_eq!(
            elf_object_size(&raw const sys_errlist),
            135 * std::mem::size_of::<*const c_char>()
        );
        assert_eq!(
            elf_object_size(&raw const _sys_errlist),
            135 * std::mem::size_of::<*const c_char>()
        );
        let e0 = std::ptr::read((&raw const sys_errlist).cast::<*const c_char>());
        assert_eq!(CStr::from_ptr(e0).to_bytes(), b"Success");
        assert!(std::ptr::read((&raw const sys_errlist).cast::<*const c_char>().add(41)).is_null());
        assert!(std::ptr::read((&raw const sys_errlist).cast::<*const c_char>().add(58)).is_null());
        assert!(
            std::ptr::read((&raw const sys_errlist).cast::<*const c_char>().add(134)).is_null()
        );

        // __fpu_control is 2 bytes on x86_64, 4 bytes on aarch64.
        #[cfg(not(target_arch = "aarch64"))]
        assert_eq!(elf_object_size(&raw const __fpu_control), 2);
        #[cfg(target_arch = "aarch64")]
        assert_eq!(elf_object_size(&raw const __fpu_control), 4);

        // __nptl_version is 5 bytes ("2.43\0").
        assert_eq!(&__nptl_version, b"2.43\0");
    }
}

#[test]
fn wave39_obstack_allocated_p_includes_chunk_limit_and_cpuid_active_subset() {
    use frankenlibc_abi::glibc_internal_abi::{
        _obstack_allocated_p, _obstack_begin, _obstack_free,
    };
    use frankenlibc_abi::malloc_abi::{free, malloc};

    // `_obstack_allocated_p` uses `obj <= chunk_limit` (one-past-end for empty objects
    // at chunk end) and returns 0 strictly past `chunk_limit`.
    let mut raw = [0usize; 16];
    let h = raw.as_mut_ptr().cast::<c_void>();
    unsafe {
        assert_eq!(
            _obstack_begin(h, 64, 0, malloc as *mut c_void, free as *mut c_void),
            1
        );
        let chunk_ptr = raw[1] as *const usize;
        assert!(!chunk_ptr.is_null());
        let chunk_limit = *chunk_ptr as *const u8;
        let obj_base = raw[2] as *const u8;
        assert_eq!(_obstack_allocated_p(h, obj_base.cast()), 1);
        assert_eq!(
            _obstack_allocated_p(h, chunk_limit.cast()),
            1,
            "one-past-end chunk_limit must be treated as allocated (empty object at end)"
        );
        assert_eq!(
            _obstack_allocated_p(h, chunk_limit.wrapping_add(1).cast()),
            0,
            "address strictly past chunk_limit must not be reported allocated"
        );
        _obstack_free(h, std::ptr::null_mut());
    }

    // Active CPUID bits must always be a subset of hardware cpuid_array bits,
    // including leaf 9 (`CPUID_INDEX_24_ECX_0` / AVX10).
    #[cfg(target_arch = "x86_64")]
    unsafe {
        use frankenlibc_abi::glibc_internal_abi::__x86_get_cpuid_feature_leaf;

        for idx in 0..10u32 {
            let leaf = *__x86_get_cpuid_feature_leaf(idx);
            for w in 0..4 {
                assert_eq!(
                    leaf.active_array[w] & !leaf.cpuid_array[w],
                    0,
                    "leaf {idx} word {w}: active bits must be subset of hardware CPUID bits"
                );
            }
        }
    }
}

#[test]
fn wave40_pthread_keys_size_and_lll_lock_wait_contended_protocol() {
    use frankenlibc_abi::glibc_internal_abi::{
        __lll_lock_wait_private, __lll_lock_wake_private, __pthread_keys,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::time::{Duration, Instant};

    // Match glibc's `PTHREAD_KEYS_MAX (1024) * sizeof(struct pthread_key_struct)` = 16,384 bytes on LP64.
    assert_eq!(
        elf_object_size(&raw const __pthread_keys),
        1024 * 2 * std::mem::size_of::<usize>()
    );

    // Null futex pointers must be safe no-ops.
    unsafe {
        __lll_lock_wait_private(std::ptr::null_mut());
        __lll_lock_wake_private(std::ptr::null_mut());
    }

    // Exercise glibc's 3-state futex protocol: owner holds uncontended state `1`,
    // waiter must transition `1 -> 2` and sleep until owner stores `0` and wakes it.
    let lock = Arc::new(AtomicI32::new(1));
    let acquired = Arc::new(AtomicI32::new(0));
    let lock_bg = Arc::clone(&lock);
    let acquired_bg = Arc::clone(&acquired);
    let waiter = std::thread::spawn(move || {
        unsafe {
            __lll_lock_wait_private(lock_bg.as_ptr());
        }
        acquired_bg.store(1, Ordering::Release);
    });

    // Wait up to 2s for the waiter to mark the futex contended (`2`).
    let deadline = Instant::now() + Duration::from_secs(2);
    while lock.load(Ordering::Acquire) != 2 {
        assert!(
            Instant::now() < deadline,
            "__lll_lock_wait_private failed to transition futex from 1 -> 2"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        acquired.load(Ordering::Acquire),
        0,
        "waiter must remain blocked while lock is held"
    );

    // Release and wake the contended waiter.
    let prev = lock.swap(0, Ordering::Release);
    assert_eq!(prev, 2);
    unsafe {
        __lll_lock_wake_private(lock.as_ptr());
    }
    waiter.join().expect("waiter thread must complete cleanly");
    assert_eq!(acquired.load(Ordering::Acquire), 1);
    assert_eq!(
        lock.load(Ordering::Acquire),
        2,
        "acquired waiter leaves contended marker `2` per glibc lll_lock contract"
    );
}

#[test]
fn wave41_lll_lock_already_contended_errno_misaligned_and_obstack_unwind() {
    use frankenlibc_abi::errno_abi::{__errno_location, set_abi_errno};
    use frankenlibc_abi::glibc_internal_abi::{
        __lll_lock_wait_private, __lll_lock_wake_private, _obstack_begin, _obstack_free,
        _obstack_newchunk,
    };
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    // 1. Misaligned non-null futex pointer must return safely without UB or spin.
    let mut aligned_buf = [0u32; 4];
    let misaligned = unsafe {
        aligned_buf
            .as_mut_ptr()
            .cast::<u8>()
            .add(1)
            .cast::<libc::c_int>()
    };
    assert_ne!((misaligned as usize) % 4, 0);
    unsafe { __lll_lock_wait_private(misaligned) };

    // 2. Already-contended (*futex == 2) entry branch wakes cleanly and preserves errno.
    let lock = Arc::new(AtomicI32::new(2));
    let entered = Arc::new(AtomicBool::new(false));
    let preserved_errno = Arc::new(AtomicI32::new(0));
    let lock_bg = Arc::clone(&lock);
    let entered_bg = Arc::clone(&entered);
    let preserved_bg = Arc::clone(&preserved_errno);
    let waiter = std::thread::spawn(move || unsafe {
        set_abi_errno(libc::EACCES);
        entered_bg.store(true, Ordering::Release);
        __lll_lock_wait_private(lock_bg.as_ptr());
        preserved_bg.store(*__errno_location(), Ordering::Release);
    });
    while !entered.load(Ordering::Acquire) {
        std::thread::yield_now();
    }
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(lock.swap(0, Ordering::Release), 2);
    unsafe { __lll_lock_wake_private(lock.as_ptr()) };
    waiter.join().expect("contended waiter must wake cleanly");
    assert_eq!(preserved_errno.load(Ordering::Acquire), libc::EACCES);
    assert_eq!(lock.load(Ordering::Acquire), 2);

    // 3. _obstack_free must unlink (*h).chunk BEFORE calling C-unwind freefun so
    // unwinding out of freefun and re-invoking _obstack_free(h, NULL) never
    // double-frees or dereferences already-freed chunks.
    static TRACKER_LOCK: Mutex<()> = Mutex::new(());
    static FREED_PTRS: Mutex<Vec<usize>> = Mutex::new(Vec::new());
    static PANIC_ON_CALL: AtomicI32 = AtomicI32::new(0);
    static FREE_CALLS: AtomicI32 = AtomicI32::new(0);

    unsafe extern "C-unwind" fn unwind_test_chunkfun(size: usize) -> *mut u8 {
        unsafe { malloc(size).cast::<u8>() }
    }
    unsafe extern "C-unwind" fn unwind_test_freefun(ptr: *mut u8) {
        let n = FREE_CALLS.fetch_add(1, Ordering::SeqCst) + 1;
        let addr = ptr as usize;
        if n == PANIC_ON_CALL.load(Ordering::SeqCst) {
            // Free this chunk and then unwind (simulating a throwing C++ destructor
            // or hook after chunk release). Because _obstack_free already unlinked
            // it from (*h).chunk, cleanup must NOT free it a second time.
            FREED_PTRS.lock().unwrap().push(addr);
            unsafe { free(ptr.cast()) };
            panic!("simulated C-unwind from obstack freefun");
        }
        FREED_PTRS.lock().unwrap().push(addr);
        unsafe { free(ptr.cast()) };
    }

    let _guard = TRACKER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    FREED_PTRS.lock().unwrap().clear();
    FREE_CALLS.store(0, Ordering::SeqCst);
    PANIC_ON_CALL.store(2, Ordering::SeqCst);

    let mut obstack_buf = [0u64; 16];
    let h = obstack_buf.as_mut_ptr() as *mut std::ffi::c_void;
    assert_eq!(
        unsafe {
            _obstack_begin(
                h,
                128,
                8,
                unwind_test_chunkfun as *const () as *mut std::ffi::c_void,
                unwind_test_freefun as *const () as *mut std::ffi::c_void,
            )
        },
        1
    );
    let view = h as *mut ObstackTestView;
    // Retain 3 live chunks on the chain (C3 -> C2 -> C1) by advancing object_base
    // inside each chunk before triggering _obstack_newchunk.
    unsafe {
        (*view).next_free = (*view).object_base.add(16);
        (*view).object_base = (*view).next_free;
        _obstack_newchunk(h, 256);
        (*view).next_free = (*view).object_base.add(16);
        (*view).object_base = (*view).next_free;
        _obstack_newchunk(h, 256);
    }

    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        _obstack_free(h, ptr::null_mut());
    }));
    assert!(
        unwound.is_err(),
        "expected freefun panic to unwind through _obstack_free"
    );

    // Disable panic trigger and complete obstack teardown.
    PANIC_ON_CALL.store(0, Ordering::SeqCst);
    unsafe { _obstack_free(h, ptr::null_mut()) };

    let freed = FREED_PTRS.lock().unwrap().clone();
    let unique: std::collections::HashSet<usize> = freed.iter().copied().collect();
    assert_eq!(
        freed.len(),
        3,
        "all 3 chunks must be freed across the unwind + cleanup pass: {freed:?}"
    );
    assert_eq!(
        unique.len(),
        freed.len(),
        "no chunk may be double-freed after C-unwind out of _obstack_free: {freed:?}"
    );
}

#[test]
fn obstack_begin_common_failure_and_unwind_leave_null_chunk() {
    use frankenlibc_abi::glibc_internal_abi::obstack_alloc_failed_handler;
    use std::sync::atomic::{AtomicI32, Ordering};

    static FAIL_FREE_CALLS: AtomicI32 = AtomicI32::new(0);
    static FAIL_OOM_CALLS: AtomicI32 = AtomicI32::new(0);

    unsafe extern "C" fn non_exiting_oom() {
        FAIL_OOM_CALLS.fetch_add(1, Ordering::SeqCst);
    }
    unsafe extern "C-unwind" fn null_chunkfun(_size: usize) -> *mut u8 {
        ptr::null_mut()
    }
    unsafe extern "C-unwind" fn panic_chunkfun(_size: usize) -> *mut u8 {
        panic!("simulated C-unwind from obstack chunkfun");
    }
    unsafe extern "C-unwind" fn counting_freefun(_ptr: *mut u8) {
        FAIL_FREE_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    struct HandlerRestore(*mut c_void);
    impl Drop for HandlerRestore {
        fn drop(&mut self) {
            unsafe {
                std::ptr::write(&raw mut obstack_alloc_failed_handler, self.0);
            }
        }
    }

    let _handler_guard = OBSTACK_HANDLER_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let prev = unsafe { std::ptr::read(&raw const obstack_alloc_failed_handler) };
    let _restore = HandlerRestore(prev);
    unsafe {
        std::ptr::write(
            &raw mut obstack_alloc_failed_handler,
            non_exiting_oom as unsafe extern "C" fn() as *const () as *mut c_void,
        );
    }

    FAIL_FREE_CALLS.store(0, Ordering::SeqCst);
    FAIL_OOM_CALLS.store(0, Ordering::SeqCst);

    // Case 1: chunkfun returns NULL on poisoned (uninitialized, 8-byte aligned) obstack storage.
    let mut poisoned = [0xAAAA_AAAA_AAAA_AAAA_u64; 16];
    let h = poisoned.as_mut_ptr().cast::<c_void>();
    let rc = unsafe {
        _obstack_begin(
            h,
            128,
            8,
            null_chunkfun as *const () as *mut c_void,
            counting_freefun as *const () as *mut c_void,
        )
    };
    assert_eq!(rc, 0, "_obstack_begin must return 0 on allocation failure");
    assert_eq!(FAIL_OOM_CALLS.load(Ordering::SeqCst), 1);
    let view = h.cast::<ObstackTestView>();
    unsafe {
        assert!(
            (*view).chunk.is_null(),
            "chunk must be null after failed begin"
        );
        assert!((*view).object_base.is_null());
        assert!((*view).next_free.is_null());
        assert!((*view).chunk_limit.is_null());
        assert_ne!(
            (*view).flags & (1 << 2),
            0,
            "OBSTACK_FLAG_ALLOC_FAILED must be set"
        );
        _obstack_free(h, ptr::null_mut());
    }
    assert_eq!(FAIL_FREE_CALLS.load(Ordering::SeqCst), 0);

    // Case 2: chunkfun unwinds via C-unwind on poisoned storage; cleanup via
    // _obstack_free(h, NULL) must observe null chunk rather than 0xBBBB... garbage.
    let mut poisoned2 = [0xBBBB_BBBB_BBBB_BBBB_u64; 16];
    let h2 = poisoned2.as_mut_ptr().cast::<c_void>();
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        let _ = _obstack_begin(
            h2,
            128,
            8,
            panic_chunkfun as *const () as *mut c_void,
            counting_freefun as *const () as *mut c_void,
        );
    }));
    assert!(
        unwound.is_err(),
        "expected chunkfun panic to unwind cleanly"
    );
    let view2 = h2.cast::<ObstackTestView>();
    unsafe {
        assert!(
            (*view2).chunk.is_null(),
            "chunk must be initialized to null before invoking chunkfun"
        );
        _obstack_free(h2, ptr::null_mut());
    }
    assert_eq!(FAIL_FREE_CALLS.load(Ordering::SeqCst), 0);
}
