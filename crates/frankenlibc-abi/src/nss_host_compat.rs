//! Private NSS dependencies with explicit provider ownership.
//!
//! A host-loaded `libnss_compat` calls back into libc for its action lists,
//! files, and private netgroup cursors. Its bridge keeps those objects with
//! GNU. Standalone and native ELF modules use owned action arrays and the
//! same configured service policies as public NSS lookups.
//!
//! Native ELF modules use a separate file opener backed by the native stdio
//! registry. Returning an owned FILE there must not change the GNU-owned
//! objects supplied to interposed host modules.

use std::ffi::{c_char, c_int, c_void};

#[cfg(not(feature = "standalone"))]
fn resolve(symbol: &'static str) -> Option<usize> {
    // SAFETY: the canonical errno cell belongs to this calling thread.
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    // This resolver reads the host object's own ELF definition rather than
    // using interposable dlsym scope. Do not compare it with the address of
    // our exported veneer: in a dlopen-local DSO that reference can itself be
    // preempted by the host, falsely rejecting the correct host callback.
    let address = crate::host_resolve::resolve_host_symbol_raw(symbol);
    // SAFETY: discovering the host must not alter the callback's input errno.
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    address
}

/// Native action lists have the private `nss_action` array layout: an opaque
/// module pointer followed by two bits per status, with a null-module terminator.
/// The pointed-to module is owned here and must never enter a GNU helper. A
/// client may inspect actions or advance the array; module internals stay opaque.
mod native_actions {
    use frankenlibc_core::nss::{Action, Database, Service, Status};
    use std::collections::BTreeMap;
    use std::ffi::{CStr, c_char, c_int, c_void};
    use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

    #[repr(C)]
    struct ActionRecord {
        module: usize,
        action_bits: u32,
    }

    struct NativeModule {
        _name: Vec<u8>,
    }

    struct Snapshot {
        records: Box<[ActionRecord]>,
        services: Arc<Vec<Service>>,
    }

    #[derive(Default)]
    pub(super) struct Registry {
        modules: BTreeMap<Vec<u8>, Box<NativeModule>>,
        // Private callers retain raw cursors across configuration overrides.
        // Keep old immutable generations alive for the process lifetime.
        snapshots: Vec<Arc<Snapshot>>,
    }

    static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
        modules: BTreeMap::new(),
        snapshots: Vec::new(),
    });

    pub(super) fn try_lock_for_fork() -> Option<MutexGuard<'static, Registry>> {
        match REGISTRY.try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::Poisoned(error)) => Some(error.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }

    fn sources(database: c_int) -> Option<Arc<Vec<Service>>> {
        // The GNU enumeration includes all three compatibility databases;
        // omitting them shifts passwd, hosts and every later database.
        let database = match database {
            0 => Database::Aliases,
            1 => Database::Ethers,
            2 => Database::Group,
            3 => Database::GroupCompat,
            4 => Database::Gshadow,
            5 => {
                return Some(Arc::new(
                    crate::nss_module::hosts_policy().enumeration_sources(),
                ));
            }
            6 => Database::Initgroups,
            7 => Database::Netgroup,
            8 => Database::Networks,
            9 => Database::Passwd,
            10 => Database::PasswdCompat,
            11 => Database::Protocols,
            12 => Database::Publickey,
            13 => Database::Rpc,
            14 => Database::Services,
            15 => Database::Shadow,
            16 => Database::ShadowCompat,
            _ => return None,
        };
        Some(crate::nss_module::services(database))
    }

    fn action_bits(service: &Service) -> u32 {
        // nss_status is TRYAGAIN=-2, UNAVAIL=-1, NOTFOUND=0,
        // SUCCESS=1, RETURN=2. Continue=0, Return=1, Merge=2.
        [
            service.action(Status::TryAgain),
            service.action(Status::Unavailable),
            service.action(Status::NotFound),
            service.action(Status::Success),
            service.return_action(),
        ]
        .into_iter()
        .enumerate()
        .fold(0, |bits, (index, action)| {
            let action = match action {
                Action::Continue => 0,
                Action::Return => 1,
                Action::Merge => 2,
            };
            bits | (action << (2 * index))
        })
    }

    pub(super) unsafe fn database_get(database: c_int, output: *mut *mut c_void) -> bool {
        if output.is_null() {
            unsafe { super::fail(libc::EINVAL, std::ptr::null_mut()) };
            return false;
        }
        // Configuration I/O and its mutex precede the registry acquisition.
        let Some(services) = sources(database) else {
            unsafe { super::fail(libc::EINVAL, std::ptr::null_mut()) };
            return false;
        };
        let mut registry = REGISTRY.lock().unwrap_or_else(|error| error.into_inner());
        let existing = registry
            .snapshots
            .iter()
            .find(|snapshot| snapshot.services == services)
            .map(|snapshot| snapshot.records.as_ptr());
        let records = existing.unwrap_or_else(|| {
            let mut records = Vec::with_capacity(services.len() + 1);
            for service in services.iter() {
                let module = registry
                    .modules
                    .entry(service.name().to_vec())
                    .or_insert_with(|| {
                        Box::new(NativeModule {
                            _name: service.name().to_vec(),
                        })
                    });
                records.push(ActionRecord {
                    module: (&**module as *const NativeModule) as usize,
                    action_bits: action_bits(service),
                });
            }
            records.push(ActionRecord {
                module: 0,
                action_bits: 0,
            });
            let snapshot = Arc::new(Snapshot {
                records: records.into_boxed_slice(),
                services,
            });
            let pointer = snapshot.records.as_ptr();
            registry.snapshots.push(snapshot);
            pointer
        });
        // SAFETY: the caller supplies a writable pointer cell; retained
        // snapshots keep this aligned action array stable across overrides.
        unsafe { output.write(records.cast_mut().cast()) };
        true
    }

    fn position(pointer: *mut c_void) -> Option<(Arc<Snapshot>, usize)> {
        let address = pointer as usize;
        let registry = REGISTRY.lock().unwrap_or_else(|error| error.into_inner());
        registry.snapshots.iter().find_map(|snapshot| {
            let start = snapshot.records.as_ptr() as usize;
            let offset = address.checked_sub(start)?;
            let size = std::mem::size_of::<ActionRecord>();
            (offset < std::mem::size_of_val(&*snapshot.records) && offset.is_multiple_of(size))
                .then(|| (Arc::clone(snapshot), offset / size))
        })
    }

    fn builtin(service: &[u8], function: &str) -> Option<usize> {
        use crate::unistd_abi as n;
        // The shared library binds these non-malloc functions locally
        // (-Bsymbolic-functions); Rust test builds use mangled addresses.
        // Files/DNS are built in and must not depend on compatibility DSOs.
        let address = match (service, function) {
            (b"files", "endaliasent") => n::_nss_files_endaliasent as *const (),
            (b"files", "endetherent") => n::_nss_files_endetherent as *const (),
            (b"files", "endgrent") => n::_nss_files_endgrent as *const (),
            (b"files", "endhostent") => n::_nss_files_endhostent as *const (),
            (b"files", "endnetent") => n::_nss_files_endnetent as *const (),
            (b"files", "endnetgrent") => n::_nss_files_endnetgrent as *const (),
            (b"files", "endprotoent") => n::_nss_files_endprotoent as *const (),
            (b"files", "endpwent") => n::_nss_files_endpwent as *const (),
            (b"files", "endrpcent") => n::_nss_files_endrpcent as *const (),
            (b"files", "endsgent") => n::_nss_files_endsgent as *const (),
            (b"files", "endspent") => n::_nss_files_endspent as *const (),
            (b"files", "endservent") => n::_nss_files_endservent as *const (),
            (b"files", "setaliasent") => n::_nss_files_setaliasent as *const (),
            (b"files", "setetherent") => n::_nss_files_setetherent as *const (),
            (b"files", "setgrent") => n::_nss_files_setgrent as *const (),
            (b"files", "sethostent") => n::_nss_files_sethostent as *const (),
            (b"files", "setnetent") => n::_nss_files_setnetent as *const (),
            (b"files", "setnetgrent") => n::_nss_files_setnetgrent as *const (),
            (b"files", "setprotoent") => n::_nss_files_setprotoent as *const (),
            (b"files", "setpwent") => n::_nss_files_setpwent as *const (),
            (b"files", "setrpcent") => n::_nss_files_setrpcent as *const (),
            (b"files", "setsgent") => n::_nss_files_setsgent as *const (),
            (b"files", "setspent") => n::_nss_files_setspent as *const (),
            (b"files", "setservent") => n::_nss_files_setservent as *const (),
            (b"files", "getaliasbyname_r") => n::_nss_files_getaliasbyname_r as *const (),
            (b"files", "getaliasent_r") => n::_nss_files_getaliasent_r as *const (),
            (b"files", "getetherent_r") => n::_nss_files_getetherent_r as *const (),
            (b"files", "getgrent_r") => n::_nss_files_getgrent_r as *const (),
            (b"files", "getgrgid_r") => n::_nss_files_getgrgid_r as *const (),
            (b"files", "getgrnam_r") => n::_nss_files_getgrnam_r as *const (),
            (b"files", "gethostent_r") => n::_nss_files_gethostent_r as *const (),
            (b"files", "gethostbyname_r") => n::_nss_files_gethostbyname_r as *const (),
            (b"files", "gethostbyname2_r") => n::_nss_files_gethostbyname2_r as *const (),
            (b"files", "gethostbyname3_r") => n::_nss_files_gethostbyname3_r as *const (),
            (b"files", "gethostbyname4_r") => n::_nss_files_gethostbyname4_r as *const (),
            (b"files", "gethostbyaddr_r") => n::_nss_files_gethostbyaddr_r as *const (),
            (b"files", "gethostbyaddr2_r") => n::_nss_files_gethostbyaddr2_r as *const (),
            (b"files", "getcanonname_r") => n::_nss_files_getcanonname_r as *const (),
            (b"files", "gethostton_r") => n::_nss_files_gethostton_r as *const (),
            (b"files", "getntohost_r") => n::_nss_files_getntohost_r as *const (),
            (b"files", "getnetent_r") => n::_nss_files_getnetent_r as *const (),
            (b"files", "getnetbyaddr_r") => n::_nss_files_getnetbyaddr_r as *const (),
            (b"files", "getnetbyname_r") => n::_nss_files_getnetbyname_r as *const (),
            (b"files", "getnetgrent_r") => n::_nss_files_getnetgrent_r as *const (),
            (b"files", "getprotoent_r") => n::_nss_files_getprotoent_r as *const (),
            (b"files", "getprotobyname_r") => n::_nss_files_getprotobyname_r as *const (),
            (b"files", "getprotobynumber_r") => n::_nss_files_getprotobynumber_r as *const (),
            (b"files", "getpwent_r") => n::_nss_files_getpwent_r as *const (),
            (b"files", "getpwnam_r") => n::_nss_files_getpwnam_r as *const (),
            (b"files", "getpwuid_r") => n::_nss_files_getpwuid_r as *const (),
            (b"files", "getrpcent_r") => n::_nss_files_getrpcent_r as *const (),
            (b"files", "getrpcbyname_r") => n::_nss_files_getrpcbyname_r as *const (),
            (b"files", "getrpcbynumber_r") => n::_nss_files_getrpcbynumber_r as *const (),
            (b"files", "getsgent_r") => n::_nss_files_getsgent_r as *const (),
            (b"files", "getsgnam_r") => n::_nss_files_getsgnam_r as *const (),
            (b"files", "getspent_r") => n::_nss_files_getspent_r as *const (),
            (b"files", "getspnam_r") => n::_nss_files_getspnam_r as *const (),
            (b"files", "getservent_r") => n::_nss_files_getservent_r as *const (),
            (b"files", "getservbyname_r") => n::_nss_files_getservbyname_r as *const (),
            (b"files", "getservbyport_r") => n::_nss_files_getservbyport_r as *const (),
            (b"files", "initgroups_dyn") => n::_nss_files_initgroups_dyn as *const (),
            (b"dns", "gethostbyname_r") => n::_nss_dns_gethostbyname_r as *const (),
            (b"dns", "gethostbyname2_r") => n::_nss_dns_gethostbyname2_r as *const (),
            (b"dns", "gethostbyname3_r") => n::_nss_dns_gethostbyname3_r as *const (),
            (b"dns", "gethostbyname4_r") => n::_nss_dns_gethostbyname4_r as *const (),
            (b"dns", "gethostbyaddr_r") => n::_nss_dns_gethostbyaddr_r as *const (),
            (b"dns", "gethostbyaddr2_r") => n::_nss_dns_gethostbyaddr2_r as *const (),
            (b"dns", "getcanonname_r") => n::_nss_dns_getcanonname_r as *const (),
            (b"dns", "getnetbyname_r") => n::_nss_dns_getnetbyname_r as *const (),
            (b"dns", "getnetbyaddr_r") => n::_nss_dns_getnetbyaddr_r as *const (),
            _ => return None,
        };
        Some(address as usize)
    }

    unsafe fn function(service: &Service, name: *const c_char) -> *mut c_void {
        if name.is_null() {
            return std::ptr::null_mut();
        }
        // SAFETY: private lookup callers supply a terminated callback name.
        let Ok(name) = (unsafe { CStr::from_ptr(name) }).to_str() else {
            return std::ptr::null_mut();
        };
        let address = match service.name() {
            b"files" | b"dns" => builtin(service.name(), name),
            other => crate::nss_module::module_function(other, name),
        };
        address.unwrap_or(0) as *mut c_void
    }

    pub(super) unsafe fn lookup_function(pointer: *mut c_void, name: *const c_char) -> *mut c_void {
        let Some((snapshot, index)) = position(pointer) else {
            unsafe { super::fail(libc::EINVAL, std::ptr::null_mut()) };
            return std::ptr::null_mut();
        };
        let Some(service) = snapshot.services.get(index) else {
            return std::ptr::null_mut();
        };
        // SAFETY: resolution occurs after releasing the registry mutex, so
        // a module constructor may reenter lookup/configuration or fork.
        unsafe { function(service, name) }
    }

    pub(super) unsafe fn lookup(
        cursor: *mut *mut c_void,
        name: *const c_char,
        fallback: *const c_char,
        output: *mut *mut c_void,
    ) -> c_int {
        if cursor.is_null() || name.is_null() || output.is_null() {
            unsafe { super::fail(libc::EINVAL, std::ptr::null_mut()) };
            return -1;
        }
        // SAFETY: the caller supplies a readable/writable action cursor cell.
        let Some((snapshot, mut index)) = position(unsafe { cursor.read() }) else {
            unsafe { super::fail(libc::EINVAL, std::ptr::null_mut()) };
            return -1;
        };
        loop {
            let Some(service) = snapshot.services.get(index) else {
                unsafe { output.write(std::ptr::null_mut()) };
                return 1;
            };
            let mut callback = unsafe { function(service, name) };
            if callback.is_null() && !fallback.is_null() {
                callback = unsafe { function(service, fallback) };
            }
            // SAFETY: the output slots belong to the caller. The action
            // array remains retained after the temporary Arc is released.
            unsafe {
                output.write(callback);
                cursor.write(snapshot.records.as_ptr().add(index).cast_mut().cast());
            }
            if !callback.is_null() {
                return 0;
            }
            if index + 1 == snapshot.services.len() {
                return 1;
            }
            if service.action(Status::Unavailable) != Action::Continue {
                return -1;
            }
            index += 1;
        }
    }

    pub(super) unsafe fn next(
        cursor: *mut *mut c_void,
        name: *const c_char,
        fallback: *const c_char,
        output: *mut *mut c_void,
        status: c_int,
        all_values: c_int,
    ) -> c_int {
        if cursor.is_null() || name.is_null() || output.is_null() || !(-2..=2).contains(&status) {
            unsafe { super::fail(libc::EINVAL, std::ptr::null_mut()) };
            return -1;
        }
        let Some((snapshot, index)) = position(unsafe { cursor.read() }) else {
            unsafe { super::fail(libc::EINVAL, std::ptr::null_mut()) };
            return -1;
        };
        let Some(service) = snapshot.services.get(index) else {
            return -1;
        };
        let stop = if all_values != 0 {
            [
                Status::Success,
                Status::NotFound,
                Status::Unavailable,
                Status::TryAgain,
            ]
            .into_iter()
            .all(|status| service.action(status) == Action::Return)
        } else if status == 2 {
            service.return_action() == Action::Return
        } else {
            service.action(Status::from_raw(status)) == Action::Return
        };
        if stop {
            return 1;
        }
        if index + 1 >= snapshot.services.len() {
            return -1;
        }
        unsafe { cursor.write(snapshot.records.as_ptr().add(index + 1).cast_mut().cast()) };
        // next2 reports exhaustion as -1, unlike initial lookup's 1.
        match unsafe { lookup(cursor, name, fallback, output) } {
            0 => 0,
            _ => -1,
        }
    }
}

pub(crate) struct NativeActionsForkGuard {
    _registry: std::sync::MutexGuard<'static, native_actions::Registry>,
}

pub(crate) fn try_lock_native_actions_for_fork() -> Option<NativeActionsForkGuard> {
    Some(NativeActionsForkGuard {
        _registry: native_actions::try_lock_for_fork()?,
    })
}

// Standalone netgroup cursors are independent of the native action arrays.
#[cfg(feature = "standalone")]
mod standalone_nss {
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::{CStr, c_char, c_int, c_void};
    use std::sync::{Mutex, OnceLock};

    #[derive(Clone, Debug)]
    struct NetgroupTriple {
        host: Option<String>,
        user: Option<String>,
        domain: Option<String>,
    }

    struct NetgroupCursor {
        triples: Vec<NetgroupTriple>,
        index: usize,
    }

    static NETGROUP_CURSORS: OnceLock<Mutex<BTreeMap<usize, NetgroupCursor>>> = OnceLock::new();

    fn cursors() -> &'static Mutex<BTreeMap<usize, NetgroupCursor>> {
        NETGROUP_CURSORS.get_or_init(|| Mutex::new(BTreeMap::new()))
    }

    fn parse_etc_netgroup() -> BTreeMap<String, Vec<String>> {
        let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let Ok(raw) = std::fs::read_to_string("/etc/netgroup") else {
            return map;
        };
        let mut logical_lines = Vec::new();
        let mut current = String::new();
        for line in raw.lines() {
            let trimmed_end = line.trim_end_matches('\r');
            if let Some(prefix) = trimmed_end.strip_suffix('\\') {
                current.push_str(prefix);
                current.push(' ');
            } else {
                current.push_str(trimmed_end);
                logical_lines.push(std::mem::take(&mut current));
            }
        }
        if !current.is_empty() {
            logical_lines.push(current);
        }
        for line in logical_lines {
            let cleaned = line.split('#').next().unwrap_or("").trim();
            if cleaned.is_empty() {
                continue;
            }
            let mut parts = cleaned.split_whitespace();
            let Some(name) = parts.next() else {
                continue;
            };
            let members: Vec<String> = parts.map(ToString::to_string).collect();
            map.entry(name.to_string()).or_default().extend(members);
        }
        map
    }

    fn expand_netgroup(
        name: &str,
        table: &BTreeMap<String, Vec<String>>,
        visited: &mut BTreeSet<String>,
        out: &mut Vec<NetgroupTriple>,
    ) {
        if !visited.insert(name.to_string()) {
            return;
        }
        let Some(members) = table.get(name) else {
            return;
        };
        for member in members {
            if let Some(inner) = member.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
                let mut fields = inner.splitn(3, ',');
                let h = fields.next().unwrap_or("").trim();
                let u = fields.next().unwrap_or("").trim();
                let d = fields.next().unwrap_or("").trim();
                out.push(NetgroupTriple {
                    host: (!h.is_empty()).then(|| h.to_string()),
                    user: (!u.is_empty()).then(|| u.to_string()),
                    domain: (!d.is_empty()).then(|| d.to_string()),
                });
            } else {
                expand_netgroup(member, table, visited, out);
            }
        }
    }

    pub(super) unsafe fn setnetgrent(group: *const c_char, state: *mut c_void) -> c_int {
        let Ok(group_name) = (unsafe { CStr::from_ptr(group) }).to_str() else {
            unsafe { super::fail(libc::EINVAL, std::ptr::null_mut()) };
            return 0;
        };
        let table = parse_etc_netgroup();
        if !table.contains_key(group_name) {
            let mut map = cursors().lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&(state as usize));
            return 0;
        }
        let mut triples = Vec::new();
        let mut visited = BTreeSet::new();
        expand_netgroup(group_name, &table, &mut visited, &mut triples);
        let mut map = cursors().lock().unwrap_or_else(|e| e.into_inner());
        map.insert(state as usize, NetgroupCursor { triples, index: 0 });
        1
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) unsafe fn getnetgrent_r(
        host: *mut *mut c_char,
        user: *mut *mut c_char,
        domain: *mut *mut c_char,
        state: *mut c_void,
        buffer: *mut c_char,
        length: usize,
        errnop: *mut c_int,
    ) -> c_int {
        let mut map = cursors().lock().unwrap_or_else(|e| e.into_inner());
        let Some(cursor) = map.get_mut(&(state as usize)) else {
            unsafe { errnop.write(libc::ENOENT) };
            return 0;
        };
        let Some(triple) = cursor.triples.get(cursor.index) else {
            return 0;
        };
        let needed = triple.host.as_ref().map_or(0, |s| s.len() + 1)
            + triple.user.as_ref().map_or(0, |s| s.len() + 1)
            + triple.domain.as_ref().map_or(0, |s| s.len() + 1);
        if needed > length {
            unsafe { super::fail(libc::ERANGE, errnop) };
            return 0;
        }
        let mut offset = 0usize;
        let write_opt = |opt: Option<&str>, out_slot: *mut *mut c_char, off: &mut usize| unsafe {
            if let Some(val) = opt {
                let dst = buffer.add(*off);
                std::ptr::copy_nonoverlapping(val.as_ptr().cast::<c_char>(), dst, val.len());
                dst.add(val.len()).write(0);
                out_slot.write(dst);
                *off += val.len() + 1;
            } else {
                out_slot.write(std::ptr::null_mut());
            }
        };
        write_opt(triple.host.as_deref(), host, &mut offset);
        write_opt(triple.user.as_deref(), user, &mut offset);
        write_opt(triple.domain.as_deref(), domain, &mut offset);
        cursor.index += 1;
        1
    }

    pub(super) unsafe fn endnetgrent(state: *mut c_void) {
        let mut map = cursors().lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&(state as usize));
    }
}

unsafe fn fail(error: c_int, errnop: *mut c_int) {
    // SAFETY: errno belongs to this thread; a nonnull errnop is a writable
    // error cell under the private NSS callback contract.
    unsafe {
        crate::errno_abi::set_abi_errno(error);
        if !errnop.is_null() {
            errnop.write(error);
        }
    }
}

/// Open a seekable NSS data source in the native stdio ownership domain.
/// Read access is non-cancelling and the descriptor is closed across exec.
/// The returned stream uses caller-managed locking, as NSS modules expect.
///
/// # Safety
/// A nonnull path points to a live NUL-terminated pathname. The caller owns
/// the returned FILE and closes it through native stdio.
pub(crate) unsafe extern "C-unwind" fn files_fopen_native(path: *const c_char) -> *mut c_void {
    // SAFETY: native fopen validates the path and creates its own FILE;
    // mode "rce" selects read-only, non-cancelling, close-on-exec access.
    let stream = unsafe { crate::stdio_abi::fopen(path, c"rce".as_ptr()) };
    if stream.is_null() {
        return stream;
    }
    // NSS parsers must be able to reread a physical record after ERANGE.
    // Check that requirement before publishing a stream to the module.
    if unsafe { crate::stdio_abi::fseeko64(stream, 0, libc::SEEK_SET) } == 0 {
        // SAFETY: the newly created stream has not escaped this function,
        // so no other caller can race the locking-mode change.
        const BY_CALLER: c_int = 2;
        let _ = unsafe { crate::stdio_abi::stream_set_locking(stream, BY_CALLER) };
        return stream;
    }
    // SAFETY: retire the native FILE and its descriptor before publishing
    // the NSS seekability error; cleanup must not overwrite that errno.
    unsafe {
        crate::stdio_abi::fclose_for_caller(stream, core::intrinsics::return_address() as usize);
        fail(libc::ESPIPE, std::ptr::null_mut());
    }
    std::ptr::null_mut()
}

/// Open a GNU-owned FILE for a host NSS module, including its close-on-exec
/// and stream setup semantics. The caller closes it through the same owner.
#[cfg(not(feature = "standalone"))]
pub(crate) unsafe fn files_fopen(path: *const c_char) -> *mut c_void {
    if path.is_null() {
        // SAFETY: no external output cell is supplied.
        unsafe { fail(libc::EINVAL, std::ptr::null_mut()) };
        return std::ptr::null_mut();
    }
    let Some(address) = resolve("__nss_files_fopen") else {
        // SAFETY: no external output cell is supplied.
        unsafe { fail(libc::ENOSYS, std::ptr::null_mut()) };
        return std::ptr::null_mut();
    };
    type Callback = unsafe extern "C" fn(*const c_char) -> *mut c_void;
    // SAFETY: the host export has the private NSS fopen declaration. The
    // caller keeps its terminated path alive throughout this operation.
    let callback: Callback = unsafe { core::mem::transmute(address) };
    unsafe { callback(path) }
}

/// Return the host's opaque action list (or native `/etc/nsswitch.conf` action handle
/// in standalone mode).
pub(crate) unsafe fn database_get(database: c_int, actions: *mut *mut c_void) -> bool {
    if actions.is_null() || !(0..17).contains(&database) {
        // SAFETY: failure leaves the caller's opaque output untouched.
        unsafe { fail(libc::EINVAL, std::ptr::null_mut()) };
        return false;
    }
    #[cfg(feature = "standalone")]
    {
        unsafe { database_get_native(database, actions) }
    }
    #[cfg(not(feature = "standalone"))]
    {
        let Some(address) = resolve("__nss_database_get") else {
            // SAFETY: no external error cell is supplied.
            unsafe { fail(libc::ENOSYS, std::ptr::null_mut()) };
            return false;
        };
        type Callback = unsafe extern "C" fn(c_int, *mut *mut c_void) -> bool;
        // SAFETY: nss_database.h declares a C bool, not int. The output slot is
        // writable and the database identifier is a valid host enumeration value.
        let callback: Callback = unsafe { core::mem::transmute(address) };
        unsafe { callback(database, actions) }
    }
}

/// Resolve a callback in an action-list entry.
pub(crate) unsafe fn lookup_function(service: *mut c_void, function: *const c_char) -> *mut c_void {
    if service.is_null() || function.is_null() {
        // SAFETY: no external output cell is supplied.
        unsafe { fail(libc::EINVAL, std::ptr::null_mut()) };
        return std::ptr::null_mut();
    }
    #[cfg(feature = "standalone")]
    {
        unsafe { lookup_function_native(service, function) }
    }
    #[cfg(not(feature = "standalone"))]
    {
        let Some(address) = resolve("__nss_lookup_function") else {
            // SAFETY: no external output cell is supplied.
            unsafe { fail(libc::ENOSYS, std::ptr::null_mut()) };
            return std::ptr::null_mut();
        };
        type Callback = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
        // SAFETY: the service was supplied by the host's database_get and remains
        // host-owned; the terminated callback name is live for the entire call.
        let callback: Callback = unsafe { core::mem::transmute(address) };
        unsafe { callback(service, function) }
    }
}

/// Native entrypoints are also bound into the owned ELF loader. They never
/// pass an owned action pointer to a host helper, even in an interpose build.
pub(crate) unsafe extern "C" fn database_get_native(
    database: c_int,
    actions: *mut *mut c_void,
) -> bool {
    unsafe { native_actions::database_get(database, actions) }
}

pub(crate) unsafe extern "C" fn lookup_function_native(
    service: *mut c_void,
    function: *const c_char,
) -> *mut c_void {
    unsafe { native_actions::lookup_function(service, function) }
}

pub(crate) unsafe extern "C" fn lookup_native(
    cursor: *mut *mut c_void,
    function: *const c_char,
    fallback: *const c_char,
    output: *mut *mut c_void,
) -> c_int {
    unsafe { native_actions::lookup(cursor, function, fallback, output) }
}

pub(crate) unsafe extern "C" fn next_native(
    cursor: *mut *mut c_void,
    function: *const c_char,
    fallback: *const c_char,
    output: *mut *mut c_void,
    status: c_int,
    all_values: c_int,
) -> c_int {
    unsafe { native_actions::next(cursor, function, fallback, output, status, all_values) }
}

macro_rules! native_database_lookup {
    ($name:ident, $database:expr) => {
        pub(crate) unsafe extern "C" fn $name(
            cursor: *mut *mut c_void,
            function: *const c_char,
            fallback: *const c_char,
            output: *mut *mut c_void,
        ) -> c_int {
            if unsafe { database_get_native($database, cursor) } {
                unsafe { lookup_native(cursor, function, fallback, output) }
            } else {
                -1
            }
        }
    };
}

native_database_lookup!(group_lookup_native, 2);
native_database_lookup!(hosts_lookup_native, 5);
native_database_lookup!(passwd_lookup_native, 9);
native_database_lookup!(services_lookup_native, 14);

/// Resolve the current callback, skipping unavailable modules as configured.
pub(crate) unsafe fn lookup(
    cursor: *mut *mut c_void,
    function: *const c_char,
    fallback: *const c_char,
    output: *mut *mut c_void,
) -> c_int {
    if cursor.is_null()
        || function.is_null()
        || output.is_null()
        || unsafe { cursor.read() }.is_null()
    {
        unsafe { fail(libc::EINVAL, std::ptr::null_mut()) };
        return -1;
    }
    #[cfg(feature = "standalone")]
    {
        unsafe { lookup_native(cursor, function, fallback, output) }
    }
    #[cfg(not(feature = "standalone"))]
    {
        let Some(address) = resolve("__nss_lookup") else {
            unsafe { fail(libc::ENOSYS, std::ptr::null_mut()) };
            return -1;
        };
        type Callback = unsafe extern "C" fn(
            *mut *mut c_void,
            *const c_char,
            *const c_char,
            *mut *mut c_void,
        ) -> c_int;
        // SAFETY: GNU receives only its own action list and the exact
        // nsswitch.h signature, with caller-owned cursor/output cells.
        let callback: Callback = unsafe { core::mem::transmute(address) };
        unsafe { callback(cursor, function, fallback, output) }
    }
}

/// Advance a list owned by the same provider that created it.
pub(crate) unsafe fn next(
    cursor: *mut *mut c_void,
    function: *const c_char,
    fallback: *const c_char,
    output: *mut *mut c_void,
    status: c_int,
    all_values: c_int,
) -> c_int {
    if cursor.is_null()
        || function.is_null()
        || output.is_null()
        || unsafe { cursor.read() }.is_null()
        || !(-2..=2).contains(&status)
    {
        unsafe { fail(libc::EINVAL, std::ptr::null_mut()) };
        return -1;
    }
    #[cfg(feature = "standalone")]
    {
        unsafe { next_native(cursor, function, fallback, output, status, all_values) }
    }
    #[cfg(not(feature = "standalone"))]
    {
        let Some(address) = resolve("__nss_next2") else {
            unsafe { fail(libc::ENOSYS, std::ptr::null_mut()) };
            return -1;
        };
        type Callback = unsafe extern "C" fn(
            *mut *mut c_void,
            *const c_char,
            *const c_char,
            *mut *mut c_void,
            c_int,
            c_int,
        ) -> c_int;
        // SAFETY: status is passed by value, as required by nsswitch.h;
        // neither the host's action array nor callbacks change ownership.
        let callback: Callback = unsafe { core::mem::transmute(address) };
        unsafe { callback(cursor, function, fallback, output, status, all_values) }
    }
}

pub(crate) unsafe fn database_lookup(
    symbol: &'static str,
    database: c_int,
    cursor: *mut *mut c_void,
    function: *const c_char,
    fallback: *const c_char,
    output: *mut *mut c_void,
) -> c_int {
    if cursor.is_null() || function.is_null() || output.is_null() {
        unsafe { fail(libc::EINVAL, std::ptr::null_mut()) };
        return -1;
    }
    #[cfg(feature = "standalone")]
    {
        let _ = symbol;
        if unsafe { database_get_native(database, cursor) } {
            unsafe { lookup_native(cursor, function, fallback, output) }
        } else {
            -1
        }
    }
    #[cfg(not(feature = "standalone"))]
    {
        let _ = database;
        let Some(address) = resolve(symbol) else {
            unsafe { fail(libc::ENOSYS, std::ptr::null_mut()) };
            return -1;
        };
        type Callback = unsafe extern "C" fn(
            *mut *mut c_void,
            *const c_char,
            *const c_char,
            *mut *mut c_void,
        ) -> c_int;
        // SAFETY: all modern per-database lookup2 helpers take this same
        // four-argument signature and initialize a host-owned action list.
        let callback: Callback = unsafe { core::mem::transmute(address) };
        unsafe { callback(cursor, function, fallback, output) }
    }
}

/// Initialize the private netgroup cursor (native `/etc/netgroup` in standalone mode).
pub(crate) unsafe fn setnetgrent(group: *const c_char, state: *mut c_void) -> c_int {
    if group.is_null() || state.is_null() {
        // SAFETY: no external error cell is supplied.
        unsafe { fail(libc::EINVAL, std::ptr::null_mut()) };
        return 0;
    }
    #[cfg(feature = "standalone")]
    {
        unsafe { standalone_nss::setnetgrent(group, state) }
    }
    #[cfg(not(feature = "standalone"))]
    {
        let Some(address) = resolve("__internal_setnetgrent") else {
            // SAFETY: unavailable setup publishes no fake initialized cursor.
            unsafe { fail(libc::ENOSYS, std::ptr::null_mut()) };
            return 0;
        };
        type Callback = unsafe extern "C" fn(*const c_char, *mut c_void) -> c_int;
        // SAFETY: GNU's private declaration takes a group and its caller-owned
        // __netgrent. Only the host accesses this opaque object's layout.
        let callback: Callback = unsafe { core::mem::transmute(address) };
        unsafe { callback(group, state) }
    }
}

/// Advance one independently owned netgroup cursor with the exact caller buffer.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn getnetgrent_r(
    host: *mut *mut c_char,
    user: *mut *mut c_char,
    domain: *mut *mut c_char,
    state: *mut c_void,
    buffer: *mut c_char,
    length: usize,
    errnop: *mut c_int,
) -> c_int {
    if host.is_null()
        || user.is_null()
        || domain.is_null()
        || state.is_null()
        || buffer.is_null()
        || errnop.is_null()
    {
        // SAFETY: the optional error cell is writable by the NSS contract.
        unsafe { fail(libc::EINVAL, errnop) };
        return 0;
    }
    #[cfg(feature = "standalone")]
    {
        unsafe { standalone_nss::getnetgrent_r(host, user, domain, state, buffer, length, errnop) }
    }
    #[cfg(not(feature = "standalone"))]
    {
        let Some(address) = resolve("__internal_getnetgrent_r") else {
            // SAFETY: the complete error cell was supplied above.
            unsafe { fail(libc::ENOSYS, errnop) };
            return 0;
        };
        type Callback = unsafe extern "C" fn(
            *mut *mut c_char,
            *mut *mut c_char,
            *mut *mut c_char,
            *mut c_void,
            *mut c_char,
            usize,
            *mut c_int,
        ) -> c_int;
        // SAFETY: this is the private header's signature; the host initialized
        // state and owns its allocations. All caller outputs remain writable.
        let callback: Callback = unsafe { core::mem::transmute(address) };
        unsafe { callback(host, user, domain, state, buffer, length, errnop) }
    }
}

/// Release a netgroup cursor through the same owner. This ABI returns void.
pub(crate) unsafe fn endnetgrent(state: *mut c_void) {
    if state.is_null() {
        // SAFETY: no external error cell is supplied.
        unsafe { fail(libc::EINVAL, std::ptr::null_mut()) };
        return;
    }
    #[cfg(feature = "standalone")]
    {
        unsafe { standalone_nss::endnetgrent(state) };
    }
    #[cfg(not(feature = "standalone"))]
    {
        let Some(address) = resolve("__internal_endnetgrent") else {
            // SAFETY: standalone never created host-owned state to release.
            unsafe { fail(libc::ENOSYS, std::ptr::null_mut()) };
            return;
        };
        type Callback = unsafe extern "C" fn(*mut c_void);
        // SAFETY: the private declaration returns void. The host owns every
        // pointer in its caller-owned cursor and performs the matching cleanup.
        let callback: Callback = unsafe { core::mem::transmute(address) };
        unsafe { callback(state) };
    }
}
