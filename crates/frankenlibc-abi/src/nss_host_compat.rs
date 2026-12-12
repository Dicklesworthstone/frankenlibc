//! Private NSS dependencies with explicit provider ownership.
//!
//! A host-loaded `libnss_compat` calls back into libc for its action lists,
//! files, and private netgroup cursors. Its bridge keeps those objects with
//! GNU; host-only callbacks report ENOSYS in standalone mode.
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

// In standalone mode, private GNU NSS helpers run natively against `/etc/nsswitch.conf`,
// `/etc/netgroup`, and FrankenLibC's own native ELF `dlopen` loader (zero host glibc, zero ENOSYS).
#[cfg(feature = "standalone")]
mod standalone_nss {
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::sync::{Mutex, OnceLock};

    /// glibc `enum nss_database` indices (`nss/nss_database.h`).
    const DATABASE_NAMES: &[&str] = &[
        "aliases",
        "ethers",
        "group",
        "gshadow",
        "hosts",
        "initgroups",
        "netgroup",
        "networks",
        "passwd",
        "protocols",
        "publickey",
        "rpc",
        "services",
        "shadow",
    ];

    struct StandaloneServiceEntry {
        service_name: String,
    }

    struct StandaloneRegistry {
        /// Valid opaque service entry addresses (`Box::into_raw`) mapped to their service name.
        services: BTreeMap<usize, StandaloneServiceEntry>,
        /// Cached head pointer per `nss_database` index.
        databases: BTreeMap<c_int, usize>,
        /// Cached `dlopen` handles per NSS service module (`libnss_<service>.so.2`).
        handles: BTreeMap<String, usize>,
    }

    impl StandaloneRegistry {
        fn new() -> Self {
            Self {
                services: BTreeMap::new(),
                databases: BTreeMap::new(),
                handles: BTreeMap::new(),
            }
        }
    }

    static REGISTRY: OnceLock<Mutex<StandaloneRegistry>> = OnceLock::new();

    fn registry() -> &'static Mutex<StandaloneRegistry> {
        REGISTRY.get_or_init(|| Mutex::new(StandaloneRegistry::new()))
    }

    fn parse_nsswitch_services(db_name: &str) -> Vec<String> {
        let content = std::fs::read_to_string("/etc/nsswitch.conf").unwrap_or_default();
        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if let Some((key, rest)) = line.split_once(':')
                && key.trim() == db_name
            {
                let mut out = Vec::new();
                let mut in_bracket = false;
                for token in rest.split_whitespace() {
                    if token.starts_with('[') {
                        in_bracket = !token.ends_with(']');
                        continue;
                    }
                    if in_bracket {
                        if token.ends_with(']') {
                            in_bracket = false;
                        }
                        continue;
                    }
                    if !token.is_empty() {
                        out.push(token.to_string());
                    }
                }
                if !out.is_empty() {
                    return out;
                }
            }
        }
        vec!["files".to_string()]
    }

    pub(super) unsafe fn database_get(database: c_int, actions: *mut *mut c_void) -> bool {
        let Some(&db_name) = usize::try_from(database)
            .ok()
            .and_then(|idx| DATABASE_NAMES.get(idx))
        else {
            unsafe { super::fail(libc::EINVAL, std::ptr::null_mut()) };
            return false;
        };
        let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&cached) = reg.databases.get(&database) {
            unsafe { actions.write(cached as *mut c_void) };
            return true;
        }
        let services = parse_nsswitch_services(db_name);
        let first_service = services
            .into_iter()
            .next()
            .unwrap_or_else(|| "files".to_string());
        // Allocate a stable process-lifetime sentinel token for this database's primary service.
        let token = Box::into_raw(Box::new(0usize)) as usize;
        reg.services.insert(
            token,
            StandaloneServiceEntry {
                service_name: first_service,
            },
        );
        reg.databases.insert(database, token);
        unsafe { actions.write(token as *mut c_void) };
        true
    }

    pub(super) unsafe fn lookup_function(
        service: *mut c_void,
        function: *const c_char,
    ) -> *mut c_void {
        let Ok(func_str) = (unsafe { CStr::from_ptr(function) }).to_str() else {
            unsafe { super::fail(libc::EINVAL, std::ptr::null_mut()) };
            return std::ptr::null_mut();
        };
        let service_name = {
            let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = reg.services.get(&(service as usize)) else {
                unsafe { super::fail(libc::EINVAL, std::ptr::null_mut()) };
                return std::ptr::null_mut();
            };
            entry.service_name.clone()
        };

        let handle = {
            let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
            reg.handles.get(&service_name).copied()
        };
        let handle = match handle {
            Some(addr) => addr as *mut c_void,
            None => {
                let soname = format!("libnss_{service_name}.so.2");
                let Ok(c_soname) = CString::new(soname) else {
                    return std::ptr::null_mut();
                };
                // SAFETY: native dlopen resolves NSS plugins without host glibc.
                let opened = unsafe {
                    crate::dlfcn_abi::dlopen(c_soname.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL)
                };
                if opened.is_null() {
                    return std::ptr::null_mut();
                }
                let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
                reg.handles.insert(service_name.clone(), opened as usize);
                opened
            }
        };

        let sym_name = format!("_nss_{service_name}_{func_str}");
        let Ok(c_sym) = CString::new(sym_name) else {
            return std::ptr::null_mut();
        };
        // SAFETY: `handle` is a live native dlopen handle and `c_sym` is NUL-terminated.
        unsafe { crate::dlfcn_abi::dlsym(handle, c_sym.as_ptr()) }
    }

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
    if actions.is_null() || database < 0 {
        // SAFETY: failure leaves the caller's opaque output untouched.
        unsafe { fail(libc::EINVAL, std::ptr::null_mut()) };
        return false;
    }
    #[cfg(feature = "standalone")]
    {
        unsafe { standalone_nss::database_get(database, actions) }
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
        unsafe { standalone_nss::lookup_function(service, function) }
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
