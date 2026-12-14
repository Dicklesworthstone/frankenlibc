//! Dynamically loaded NSS service modules (`libnss_<service>.so.2`).
//!
//! glibc resolves every nsswitch.conf source other than its built-in ones by
//! loading `libnss_<service>.so.2` and calling `_nss_<service>_<function>`
//! entry points (the public module ABI documented in the GNU libc manual,
//! "Adding another Service to NSS"). That is how `sss` (SSSD/LDAP/AD),
//! `systemd` (DynamicUser, systemd-homed), `winbind`, `ldap`, `mymachines`,
//! `extrausers` and friends provide users and groups. fl used to read
//! `/etc/passwd` and `/etc/group` only, so on any host configured with such a
//! source those users and groups did not exist under fl.
//!
//! This module owns the mechanics: reading nsswitch.conf (cached by file
//! fingerprint), loading modules once per process, and copying reentrant
//! callback results into fl's owned entry types. Calls that own their scratch
//! budget grow it on ERANGE. The policy -- source order, status actions, group
//! merge, initgroups de-duplication -- lives in `frankenlibc_core::nss`.
//! Hosts use the same module loader with `addrinfo::hosts_policy` for source
//! order and actions. Forward/reverse hostent results, aliases, address lists,
//! and the gethostbyname3_r canonical-name extension are copied before release.
//! gethostbyname4_r tuples retain mixed address families and IPv6 scope IDs.
//! Netgroups retain each selected module's set/get/end cursor, resolve nested
//! names through the captured source policy, and preserve NULL wildcards.
//! Public enumeration uses the caller's exact buffer budget; independent
//! membership queries use GNU's fixed 1024-byte module buffer.
//!
//! Interpose builds retain the host loader's module and allocator namespace.
//! Standalone builds use the owned loader and its matching allocation exports;
//! an unsupported object remains unavailable without falling back to the host.

use std::ffi::{CStr, c_char, c_int, c_long, c_void};
use std::mem::{MaybeUninit, size_of};
use std::sync::{Arc, Mutex};

use frankenlibc_core::nss::{Answer, Database, Service, SourceKind, Status};

const NSSWITCH_PATH: &str = "/etc/nsswitch.conf";
const NSSWITCH_PATH_ENV: &str = "FRANKENLIBC_NSSWITCH_CONF";

/// Identity of a files-provider image. Modification time and length alone do
/// not detect atomic replacement or an in-place update that restores mtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FilesFingerprint {
    device: u64,
    inode: u64,
    len: u64,
    modified_sec: i64,
    modified_nsec: i64,
    changed_sec: i64,
    changed_nsec: i64,
}

impl FilesFingerprint {
    pub(crate) fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;

        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            len: metadata.len(),
            modified_sec: metadata.mtime(),
            modified_nsec: metadata.mtime_nsec(),
            changed_sec: metadata.ctime(),
            changed_nsec: metadata.ctime_nsec(),
        }
    }

    pub(crate) fn from_stat(stat: &libc::stat) -> Option<Self> {
        Some(Self {
            device: stat.st_dev,
            inode: stat.st_ino,
            len: u64::try_from(stat.st_size).ok()?,
            modified_sec: stat.st_mtime,
            modified_nsec: stat.st_mtime_nsec,
            changed_sec: stat.st_ctime,
            changed_nsec: stat.st_ctime_nsec,
        })
    }
}

/// Read and identify the same opened file, even when its pathname is replaced
/// during the read. A fresh pathname stat must never label bytes from an older
/// descriptor. A concurrent in-place write can still affect the returned bytes,
/// as with an ordinary files lookup, but changed metadata prevents caching them.
/// Nonregular and virtual files without a matching size are also read uncached.
pub(crate) fn read_files_snapshot(
    path: &std::path::Path,
) -> std::io::Result<(Vec<u8>, Option<FilesFingerprint>)> {
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let before = file.metadata().ok().filter(|metadata| metadata.is_file());
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let after = file.metadata().ok().filter(|metadata| metadata.is_file());
    let fingerprint = before.zip(after).and_then(|(before, after)| {
        let before = FilesFingerprint::from_metadata(&before);
        let after = FilesFingerprint::from_metadata(&after);
        (before == after && after.len == bytes.len() as u64).then_some(after)
    });
    Ok((bytes, fingerprint))
}

/// Initial capacity for module calls that own their scratch budget.
const INITIAL_SCRATCH: usize = 1024;
/// Maximum growth for internally owned module scratch buffers.
const MAX_SCRATCH: usize = 1 << 24;

const DATABASE_COUNT: usize = 16;

struct ConfigCache {
    path: Vec<u8>,
    fingerprint: Option<FilesFingerprint>,
    /// Source lists per database, parsed from the cached image.
    parsed: [Option<Arc<Vec<Service>>>; DATABASE_COUNT],
    /// Whether the image has its own `initgroups:` line.
    initgroups_explicit: Option<bool>,
    /// Process-local overrides are independent of the on-disk image. A
    /// fingerprint or path change must never erase an explicit selection.
    overrides: [Option<Arc<Vec<Service>>>; DATABASE_COUNT],
    hosts_override: Option<Arc<frankenlibc_core::addrinfo::hosts_policy::HostsPolicy>>,
    hosts_parsed: Option<Arc<frankenlibc_core::addrinfo::hosts_policy::HostsPolicy>>,
    /// GNU freezes the whole configuration on the first successful runtime
    /// override, even for databases that have not been queried yet.
    frozen: bool,
    snapshot: Option<Vec<u8>>,
}

static CONFIG: Mutex<ConfigCache> = Mutex::new(ConfigCache {
    path: Vec::new(),
    fingerprint: None,
    parsed: [const { None }; DATABASE_COUNT],
    initgroups_explicit: None,
    overrides: [const { None }; DATABASE_COUNT],
    hosts_override: None,
    hosts_parsed: None,
    frozen: false,
    snapshot: None,
});

pub(crate) enum ConfigureError {
    UnknownDatabase,
    InvalidServiceLine,
}

/// Install an immutable service-list snapshot for a supported database.
/// Parse before taking the cache lock: a rejected replacement leaves the old
/// selection intact, and lookups already holding an Arc finish on that image.
pub(crate) fn configure_lookup(database: &[u8], line: &[u8]) -> Result<(), ConfigureError> {
    if database == b"hosts" {
        let policy = frankenlibc_core::addrinfo::hosts_policy::HostsPolicy::from_service_line(line)
            .map_err(|_| ConfigureError::InvalidServiceLine)?;
        with_current_config(|cache| {
            cache.frozen = true;
            cache.hosts_override = Some(Arc::new(policy));
        });
        return Ok(());
    }
    let database = match database {
        b"passwd" => Database::Passwd,
        b"group" => Database::Group,
        b"shadow" => Database::Shadow,
        b"gshadow" => Database::Gshadow,
        b"initgroups" => Database::Initgroups,
        b"publickey" => Database::Publickey,
        b"services" => Database::Services,
        b"protocols" => Database::Protocols,
        b"networks" => Database::Networks,
        b"ethers" => Database::Ethers,
        b"rpc" => Database::Rpc,
        b"netgroup" => Database::Netgroup,
        b"aliases" => Database::Aliases,
        b"passwd_compat" => Database::PasswdCompat,
        b"group_compat" => Database::GroupCompat,
        b"shadow_compat" => Database::ShadowCompat,
        _ => return Err(ConfigureError::UnknownDatabase),
    };
    let services = frankenlibc_core::nss::parse_sources(line)
        .map_err(|_| ConfigureError::InvalidServiceLine)?;
    with_current_config(|cache| {
        cache.frozen = true;
        cache.overrides[database_slot(database)] = Some(Arc::new(services));
        // Implicit initgroups follows later group overrides. Shadow's fallback
        // comes from the configuration file, not a runtime passwd override.
        if database == Database::Group {
            cache.parsed[database_slot(Database::Initgroups)] = None;
        }
    });
    Ok(())
}

/// Hosts and accounts share one configuration image and override lifetime.
pub(crate) fn hosts_policy() -> Arc<frankenlibc_core::addrinfo::hosts_policy::HostsPolicy> {
    with_current_config(|cache| {
        if let Some(policy) = cache
            .hosts_override
            .as_ref()
            .or(cache.hosts_parsed.as_ref())
        {
            return Arc::clone(policy);
        }
        let policy = Arc::new(
            cache
                .snapshot
                .as_deref()
                .and_then(|content| {
                    frankenlibc_core::addrinfo::hosts_policy::HostsPolicy::parse(content).ok()
                })
                .unwrap_or_default(),
        );
        cache.hosts_parsed = Some(Arc::clone(&policy));
        policy
    })
}

fn database_slot(database: Database) -> usize {
    match database {
        Database::Passwd => 0,
        Database::Group => 1,
        Database::Shadow => 2,
        Database::Initgroups => 3,
        Database::Publickey => 4,
        Database::Services => 5,
        Database::Netgroup => 6,
        Database::Protocols => 7,
        Database::Rpc => 8,
        Database::Networks => 9,
        Database::Ethers => 10,
        Database::Aliases => 11,
        Database::PasswdCompat => 12,
        Database::GroupCompat => 13,
        Database::ShadowCompat => 14,
        Database::Gshadow => 15,
    }
}

fn config_path() -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    // This path chooses both identity data and loadable NSS service modules.
    // Secure or unknown startup state must use the system configuration.
    crate::stdlib_abi::secure_var_os(NSSWITCH_PATH_ENV)
        .filter(|v| !v.is_empty())
        .map(|v| v.as_bytes().to_vec())
        .unwrap_or_else(|| NSSWITCH_PATH.as_bytes().to_vec())
}

fn fingerprint(path: &[u8]) -> Option<FilesFingerprint> {
    let mut cpath = path.to_vec();
    cpath.push(0);
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: cpath is NUL-terminated; st is writable stat storage.
    unsafe {
        frankenlibc_core::syscall::sys_newfstatat(
            libc::AT_FDCWD,
            cpath.as_ptr(),
            st.as_mut_ptr().cast::<u8>(),
            0,
        )
    }
    .ok()?;
    // SAFETY: the syscall succeeded, so the stat buffer is initialized.
    let st = unsafe { st.assume_init() };
    FilesFingerprint::from_stat(&st)
}

/// The configured sources for `database`. nsswitch.conf is re-read and
/// re-parsed whenever its fingerprint changes until the first successful
/// runtime override freezes the image. A missing or unreadable file means the
/// built-in default (`nis nisplus` for publickey and `files` for accounts).
pub(crate) fn services(database: Database) -> Arc<Vec<Service>> {
    with_current_config(|cache| configured_services(cache, database))
}

fn configured_services(cache: &mut ConfigCache, database: Database) -> Arc<Vec<Service>> {
    let slot = database_slot(database);
    if let Some(selected) = &cache.overrides[slot] {
        return Arc::clone(selected);
    }
    if let Some(parsed) = &cache.parsed[slot] {
        return Arc::clone(parsed);
    }
    let content = cache.snapshot.as_deref();
    let fallback = match database {
        Database::Initgroups => {
            // Derive sources and the SUCCESS rule from the same file read,
            // including before a runtime override freezes the image.
            let explicit = frankenlibc_core::nss::has_database_line(content, database);
            cache.initgroups_explicit = Some(explicit);
            (!explicit).then_some(Database::Group)
        }
        _ => None,
    };
    if let Some(fallback) = fallback
        && let Some(selected) = &cache.overrides[database_slot(fallback)]
    {
        let selected = Arc::clone(selected);
        cache.parsed[slot] = Some(Arc::clone(&selected));
        return selected;
    }
    let parsed = Arc::new(frankenlibc_core::nss::services_for(content, database));
    cache.parsed[slot] = Some(Arc::clone(&parsed));
    parsed
}

/// Snapshot the initgroups sources and their SUCCESS-action rule together.
/// A concurrent override must not combine an old source list with the new
/// list's explicit/implicit policy.
pub(crate) fn initgroups_policy() -> (Arc<Vec<Service>>, bool) {
    with_current_config(|cache| {
        let services = configured_services(cache, Database::Initgroups);
        if cache.overrides[database_slot(Database::Initgroups)].is_some() {
            return (services, true);
        }
        // configured_services publishes this flag alongside a parsed list.
        let explicit = cache.initgroups_explicit.unwrap_or(false);
        (services, explicit)
    })
}

/// Run `f` on the configuration cache after revalidating it against the
/// file's current fingerprint. All databases parse the same descriptor image.
fn with_current_config<R>(f: impl FnOnce(&mut ConfigCache) -> R) -> R {
    use std::os::unix::ffi::OsStrExt;

    let path = config_path();
    let mut cache = CONFIG.lock().unwrap_or_else(|e| e.into_inner());
    if !cache.frozen
        && !(cache.path == path
            && cache.fingerprint.is_some()
            && cache.fingerprint == fingerprint(&path))
    {
        let file = std::path::Path::new(std::ffi::OsStr::from_bytes(&path));
        let (snapshot, fingerprint) = match read_files_snapshot(file) {
            Ok((bytes, fingerprint)) => (Some(bytes), fingerprint),
            Err(_) => (None, None),
        };
        cache.path = path;
        cache.snapshot = snapshot;
        cache.fingerprint = fingerprint;
        cache.parsed = [const { None }; DATABASE_COUNT];
        cache.initgroups_explicit = None;
        cache.hosts_parsed = None;
    }
    f(&mut cache)
}

/// True when `services` is exactly the native files source, the default and
/// by far the most common configuration: callers keep their cached files fast
/// paths and never touch the module machinery.
pub(crate) fn is_files_only(services: &[Service]) -> bool {
    matches!(services, [only] if only.kind() == SourceKind::Files)
}

// ---------------------------------------------------------------------------
// Module loading
// ---------------------------------------------------------------------------

struct LoadedModule {
    service: Vec<u8>,
    /// Selected loader's handle; 0 when the module could not be loaded.
    handle: usize,
    /// Resolved entry points (function name, address; 0 = absent).
    symbols: Vec<(String, usize)>,
}

static MODULES: Mutex<Vec<LoadedModule>> = Mutex::new(Vec::new());

#[cfg(not(feature = "standalone"))]
fn module_dlopen(path: &CStr) -> usize {
    type DlopenFn = unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void;
    let Some(addr) = crate::host_resolve::resolve_host_symbol_raw("dlopen") else {
        return 0;
    };
    // SAFETY: the host loader's dlopen has this signature.
    let dlopen: DlopenFn = unsafe { core::mem::transmute(addr) };
    // SAFETY: path is a valid C string.
    unsafe { dlopen(path.as_ptr(), libc::RTLD_LAZY) as usize }
}

#[cfg(feature = "standalone")]
fn module_dlopen(path: &CStr) -> usize {
    // SAFETY: path is a live C string. The standalone public loader owns
    // both the mapping and its dependencies and never delegates to the host.
    unsafe { crate::dlfcn_abi::dlopen(path.as_ptr(), libc::RTLD_LAZY) as usize }
}

#[cfg(not(feature = "standalone"))]
fn module_dlsym(handle: usize, name: &CStr) -> usize {
    type DlsymFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
    let Some(addr) = crate::host_resolve::resolve_host_symbol_raw("dlsym") else {
        return 0;
    };
    // SAFETY: the host loader's dlsym has this signature.
    let dlsym: DlsymFn = unsafe { core::mem::transmute(addr) };
    // SAFETY: handle came from the host dlopen (or is RTLD_DEFAULT); name is a C string.
    unsafe { dlsym(handle as *mut c_void, name.as_ptr()) as usize }
}

#[cfg(feature = "standalone")]
fn module_dlsym(handle: usize, name: &CStr) -> usize {
    // SAFETY: handles come from the same owned loader and name is a C string.
    unsafe { crate::dlfcn_abi::dlsym(handle as *mut c_void, name.as_ptr()) as usize }
}

fn valid_service_name(service: &[u8]) -> bool {
    !service.is_empty()
        && service.len() <= 64
        && service
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'.'))
}

/// Address of `_nss_<service>_<function>`, loading the module on first use.
/// `None` when the module or the entry point does not exist.
///
/// The table lock is never held across `dlopen`/`dlsym`: a module's
/// constructor may itself use the name service.
pub(crate) fn module_function(service: &[u8], function: &str) -> Option<usize> {
    // The compatibility provider owns its local files and remote policy.
    // Bind hidden bodies, never preemptible exported function-item addresses.
    if service == b"compat" {
        return crate::nss_compat::function(function);
    }
    if !valid_service_name(service) {
        return None;
    }
    let handle = {
        let modules = MODULES.lock().unwrap_or_else(|e| e.into_inner());
        match modules.iter().find(|m| m.service == service) {
            Some(module) if module.handle == 0 => return None,
            Some(module) => {
                if let Some(&(_, addr)) = module.symbols.iter().find(|(n, _)| *n == function) {
                    return (addr != 0).then_some(addr);
                }
                Some(module.handle)
            }
            None => None,
        }
    };
    let handle = handle.unwrap_or_else(|| {
        let mut path = b"libnss_".to_vec();
        path.extend_from_slice(service);
        path.extend_from_slice(b".so.2\0");
        let opened = CStr::from_bytes_with_nul(&path).map_or(0, module_dlopen);
        let mut modules = MODULES.lock().unwrap_or_else(|e| e.into_inner());
        match modules.iter().find(|m| m.service == service) {
            // Another thread won the race; its handle names the same object.
            Some(module) => module.handle,
            None => {
                modules.push(LoadedModule {
                    service: service.to_vec(),
                    handle: opened,
                    symbols: Vec::new(),
                });
                opened
            }
        }
    });
    if handle == 0 {
        return None;
    }
    let mut symbol = b"_nss_".to_vec();
    symbol.extend_from_slice(service);
    symbol.push(b'_');
    symbol.extend_from_slice(function.as_bytes());
    symbol.push(0);
    let addr = CStr::from_bytes_with_nul(&symbol).map_or(0, |name| module_dlsym(handle, name));
    let mut modules = MODULES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(module) = modules.iter_mut().find(|m| m.service == service)
        && !module.symbols.iter().any(|(n, _)| *n == function)
    {
        module.symbols.push((function.to_owned(), addr));
    }
    (addr != 0).then_some(addr)
}

/// Whether the module for `service` has already been loaded (successfully).
/// Used by `end*ent`, which must not load a module just to close it.
fn module_loaded(service: &[u8]) -> bool {
    if service == b"compat" {
        return true;
    }
    MODULES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .any(|m| m.service == service && m.handle != 0)
}

// ---------------------------------------------------------------------------
// Calling entry points
// ---------------------------------------------------------------------------

/// Outcome of one raw module call.
enum Raw {
    Status(Status, c_int),
    /// TRYAGAIN with ERANGE: retry with a larger scratch buffer.
    Range,
}

fn classify(status: c_int, errnop: c_int) -> Raw {
    let status = Status::from_raw(status);
    if status == Status::TryAgain && errnop == libc::ERANGE {
        Raw::Range
    } else {
        Raw::Status(status, errnop)
    }
}

/// Allocate before extending the initialized length so allocation failure can
/// reach the public lookup as ENOMEM instead of invoking Rust's OOM abort.
/// Clear the reused prefix too: each callback historically received fresh,
/// zeroed storage, including after a partially written ERANGE result.
fn resize_owned_scratch(scratch: &mut Vec<u8>, size: usize) -> Result<(), c_int> {
    scratch
        .try_reserve_exact(size.saturating_sub(scratch.len()))
        .map_err(|_| libc::ENOMEM)?;
    scratch.fill(0);
    scratch.resize(size, 0);
    Ok(())
}

/// Call `invoke(buf, len, &mut errno)` with a scratch buffer that doubles on
/// ERANGE, then `convert` the SUCCESS result while the buffer is alive.
fn with_scratch<T>(
    mut invoke: impl FnMut(*mut c_char, usize, &mut c_int) -> c_int,
    mut convert: impl FnMut() -> Option<T>,
) -> Answer<T> {
    let mut size = INITIAL_SCRATCH;
    let mut scratch = Vec::new();
    loop {
        if let Err(error) = resize_owned_scratch(&mut scratch, size) {
            return Answer::Unavailable(error);
        }
        let mut err: c_int = 0;
        let rc = invoke(
            scratch.as_mut_ptr().cast::<c_char>(),
            scratch.len(),
            &mut err,
        );
        match classify(rc, err) {
            Raw::Range if size < MAX_SCRATCH => size *= 2,
            Raw::Range => return Answer::Unavailable(libc::ERANGE),
            Raw::Status(Status::Success, _) => {
                return match convert() {
                    Some(value) => Answer::Found(value),
                    None => Answer::Unavailable(libc::EINVAL),
                };
            }
            Raw::Status(Status::NotFound, _) => return Answer::NotFound,
            Raw::Status(Status::TryAgain, e) => return Answer::TryAgain(e),
            Raw::Status(Status::Unavailable, e) => return Answer::Unavailable(e),
        }
    }
}

/// Copy a module-provided C string (NULL reads as empty).
///
/// # Safety
/// `ptr` is NULL or a NUL-terminated string the module just returned.
unsafe fn owned(ptr: *const c_char) -> Vec<u8> {
    if ptr.is_null() {
        Vec::new()
    } else {
        // SAFETY: per the module ABI, result strings are NUL-terminated.
        unsafe { CStr::from_ptr(ptr) }.to_bytes().to_vec()
    }
}

// ---------------------------------------------------------------------------
// Stateful netgroup modules
// ---------------------------------------------------------------------------

/// A module's NULL field is a wildcard. A non-NULL empty string is a literal
/// empty value, so the files parser's empty-vector representation is not enough.
pub(crate) struct NetgroupTriple {
    pub host: Option<Vec<u8>>,
    pub user: Option<Vec<u8>>,
    pub domain: Option<Vec<u8>>,
    // GNU's files parser reserves three field terminators even for wildcards.
    // A module's NULL fields require no output bytes; non-NULL empty fields do.
    buffer_nuls: usize,
}

impl NetgroupTriple {
    pub(crate) fn required_buffer_size(&self) -> Option<usize> {
        [&self.host, &self.user, &self.domain]
            .into_iter()
            .try_fold(self.buffer_nuls, |size, field| {
                size.checked_add(field.as_ref().map_or(0, Vec::len))
            })
    }
}

enum NetgroupMember {
    Triple(NetgroupTriple),
    Group(Vec<u8>),
}

/// GNU's LP64 __netgrent module ABI, as declared by nss/netgroup.h.
/// The three callback declarations are provided by the installed <nss.h>.
/// The opaque pointers belong to the module; only its end callback frees them.
#[repr(C)]
pub(crate) struct NetgroupModuleState {
    pub(crate) kind: c_int,
    pub(crate) value: [*const c_char; 3],
    pub(crate) data: *mut c_char,
    pub(crate) data_size: usize,
    pub(crate) position: usize,
    pub(crate) first: c_int,
    known_groups: *mut c_void,
    needed_groups: *mut c_void,
    service: *mut c_void,
}

const _: () = {
    assert!(size_of::<NetgroupModuleState>() == 88);
    assert!(std::mem::offset_of!(NetgroupModuleState, value) == 8);
    assert!(std::mem::offset_of!(NetgroupModuleState, data) == 32);
    assert!(std::mem::offset_of!(NetgroupModuleState, position) == 48);
    assert!(std::mem::offset_of!(NetgroupModuleState, first) == 56);
    assert!(std::mem::offset_of!(NetgroupModuleState, service) == 80);
};

type SetNetgroupFn = unsafe extern "C" fn(*const c_char, *mut NetgroupModuleState) -> c_int;
type GetNetgroupFn =
    unsafe extern "C" fn(*mut NetgroupModuleState, *mut c_char, usize, *mut c_int) -> c_int;
type EndNetgroupFn = unsafe extern "C" fn(*mut NetgroupModuleState) -> c_int;

struct NetgroupModuleCursor {
    // Pin the callback state at one address from set through end, even when the
    // owning session moves into TLS or is temporarily leased out for a callback.
    state: Box<NetgroupModuleState>,
    get: GetNetgroupFn,
    end: EndNetgroupFn,
    scratch: Vec<u8>,
}

// SAFETY: GNU's reentrant netgroup module API stores per-enumeration state in
// the caller's __netgrent. This cursor uniquely owns that state and buffer;
// no callback can run concurrently, and no borrowed result escapes next().
unsafe impl Send for NetgroupModuleCursor {}

impl Drop for NetgroupModuleCursor {
    fn drop(&mut self) {
        // SAFETY: the matching end callback receives the same live state as
        // set/get. Cleanup must not overwrite the result's observable errno.
        unsafe {
            let error = crate::errno_abi::__errno_location();
            let saved = *error;
            (self.end)(&mut *self.state);
            *error = saved;
        }
    }
}

impl NetgroupModuleCursor {
    fn open(service: &[u8], group: &[u8]) -> (c_int, Option<Self>, c_int) {
        // An absent NSS module or missing netgroup entrypoints yield
        // NSS_STATUS_UNAVAIL without setting errno (matching glibc's
        // setnetgrent/innetgr behavior on e.g. `netgroup: nis`). Preserve
        // thread-local errno across `module_function` so a failing dlopen
        // search under standalone/LD_PRELOAD cannot clobber caller errno.
        let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
        let set = module_function(service, "setnetgrent");
        let get = set.and_then(|_| module_function(service, "getnetgrent_r"));
        let end = get.and_then(|_| module_function(service, "endnetgrent"));
        unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
        let (Some(set), Some(get), Some(end)) = (set, get, end) else {
            return (-1, None, 0);
        };
        let Ok(group) = std::ffi::CString::new(group) else {
            return (-1, None, libc::EINVAL);
        };
        // SAFETY: symbols have the signatures in <nss.h>. All-zero pointer,
        // integer and union storage is the initial GNU module state.
        let (set, get, end, state) = unsafe {
            (
                core::mem::transmute::<usize, SetNetgroupFn>(set),
                core::mem::transmute::<usize, GetNetgroupFn>(get),
                core::mem::transmute::<usize, EndNetgroupFn>(end),
                Box::new(std::mem::zeroed::<NetgroupModuleState>()),
            )
        };
        let mut cursor = Self {
            state,
            get,
            end,
            scratch: vec![0; INITIAL_SCRATCH],
        };
        // setnetgrent has no errnop argument: preserve the caller's errno while
        // retaining any failure written by the module itself.
        let (status, error) = unsafe {
            let error = crate::errno_abi::__errno_location();
            let saved = *error;
            *error = 0;
            let status = set(group.as_ptr(), &mut *cursor.state);
            let result = *error;
            *error = saved;
            (status, result)
        };
        if status == 1 {
            (status, Some(cursor), error)
        } else {
            // Drop also runs after failed setup, allowing a module to release
            // a partial allocation. It never changes the captured failure.
            (status, None, error)
        }
    }

    fn resize_scratch(&mut self, capacity: usize) -> Result<(), c_int> {
        if capacity > self.scratch.len() {
            self.scratch
                .try_reserve_exact(capacity - self.scratch.len())
                .map_err(|_| libc::ENOMEM)?;
        }
        self.scratch.resize(capacity, 0);
        Ok(())
    }

    fn next(&mut self, capacity: usize) -> Result<Option<NetgroupMember>, c_int> {
        // Both enumeration and membership expose this budget to the module,
        // including for group references and private scratch. Growing here
        // would hide an observable ERANGE or incorrectly grant membership.
        self.resize_scratch(capacity)?;
        // GNU passes its errno slot directly. Preserve untouched errnop and
        // errors from NOTFOUND even when a pending child later yields a tuple.
        let error = unsafe { crate::errno_abi::__errno_location() };
        // SAFETY: state and scratch are unique writable module storage; error
        // names this thread's canonical errno cell. No Rust reference spans
        // the callback, which may itself call other libc functions.
        let status = unsafe {
            (self.get)(
                &mut *self.state,
                self.scratch.as_mut_ptr().cast(),
                self.scratch.len(),
                error,
            )
        };
        match status {
            1 => match self.state.kind {
                0 => {
                    // SAFETY: a successful NSS result supplies live
                    // NUL-terminated strings or NULL wildcards. Copy
                    // before another callback can invalidate them.
                    let field = |pointer: *const c_char| {
                        (!pointer.is_null()).then(|| unsafe { owned(pointer) })
                    };
                    Ok(Some(NetgroupMember::Triple(NetgroupTriple {
                        host: field(self.state.value[0]),
                        user: field(self.state.value[1]),
                        domain: field(self.state.value[2]),
                        buffer_nuls: self
                            .state
                            .value
                            .iter()
                            .filter(|pointer| !pointer.is_null())
                            .count(),
                    })))
                }
                1 if !self.state.value[0].is_null() => {
                    // SAFETY: kind=group supplies a live group name.
                    Ok(Some(NetgroupMember::Group(unsafe {
                        owned(self.state.value[0])
                    })))
                }
                _ => Err(libc::EINVAL),
            },
            // Both statuses finish this group and permit queued children.
            0 | 2 => Ok(None),
            -2 | -1 => Err(unsafe { *error }),
            _ => Err(libc::EINVAL),
        }
    }
}

enum NetgroupSource {
    Files(frankenlibc_core::netgroup::NetgroupFileCursor),
    Module(NetgroupModuleCursor),
}

impl NetgroupSource {
    fn next(&mut self, capacity: usize) -> Result<Option<NetgroupMember>, c_int> {
        match self {
            Self::Module(cursor) => cursor.next(capacity),
            Self::Files(cursor) => {
                use frankenlibc_core::netgroup::NetgroupFileMember;

                let item = cursor.next_member(capacity).map_err(|_| libc::ERANGE)?;
                Ok(item.map(|member| match member {
                    NetgroupFileMember::Group(name) => NetgroupMember::Group(name),
                    NetgroupFileMember::Triple(triple) => {
                        let field = |value: Vec<u8>| (!value.is_empty()).then_some(value);
                        NetgroupMember::Triple(NetgroupTriple {
                            host: field(triple.host),
                            user: field(triple.user),
                            domain: field(triple.domain),
                            buffer_nuls: 3,
                        })
                    }
                }))
            }
        }
    }
}

/// One independent traversal. Source selection follows setnetgrent statuses;
/// read failures never authorize falling through to a different source.
/// Nested names share one configuration image and are expanded without Rust
/// recursion, so cycles cannot exhaust the stack.
pub(crate) struct NetgroupSession {
    services: Arc<Vec<Service>>,
    membership: bool,
    files: Option<Result<Vec<u8>, c_int>>,
    source: Option<NetgroupSource>,
    visited: std::collections::HashSet<Vec<u8>>,
    pending: Vec<Vec<u8>>,
}

impl NetgroupSession {
    pub(crate) fn open(group: &[u8], membership: bool) -> Result<Option<Self>, c_int> {
        let mut session = Self {
            services: services(Database::Netgroup),
            membership,
            files: None,
            source: None,
            visited: std::collections::HashSet::new(),
            pending: Vec::new(),
        };
        let Some(source) = session.select_source(group)? else {
            return Ok(None);
        };
        session.visited.insert(group.to_vec());
        session.source = Some(source);
        Ok(Some(session))
    }

    fn select_source(&mut self, group: &[u8]) -> Result<Option<NetgroupSource>, c_int> {
        use frankenlibc_core::nss::Action;

        for (index, service) in self.services.iter().enumerate() {
            let (raw_status, source, error) = if service.name() == b"files" {
                let content = self.files.get_or_insert_with(|| {
                    std::fs::read(crate::unistd_abi::NETGROUP_PATH)
                        .map_err(|error| error.raw_os_error().unwrap_or(libc::EIO))
                });
                match content {
                    Ok(bytes) => {
                        match frankenlibc_core::netgroup::NetgroupFileCursor::open(bytes, group) {
                            Some(cursor) => (1, Some(NetgroupSource::Files(cursor)), 0),
                            None => (0, None, 0),
                        }
                    }
                    Err(error) if matches!(*error, libc::ENOMEM | libc::EAGAIN) => {
                        (-2, None, *error)
                    }
                    Err(error) => (-1, None, *error),
                }
            } else {
                let (status, cursor, error) = NetgroupModuleCursor::open(service.name(), group);
                (status, cursor.map(NetgroupSource::Module), error)
            };
            // RETURN stops by default. Negated status clauses can change its
            // action independently of the four ordinary status actions.
            if raw_status == 2 {
                if service.return_action() != Action::Continue {
                    return Ok(None);
                }
                continue;
            }
            let status = Status::from_raw(raw_status);
            let stop = index + 1 == self.services.len()
                || service.action(status) != Action::Continue
                || (self.membership && status == Status::Success);
            if stop {
                return match source {
                    Some(source) => Ok(Some(source)),
                    None if error != 0 => Err(error),
                    None => Ok(None),
                };
            }
            // A SUCCESS=continue cursor is dropped here before opening the
            // next source. A module never shares another module's private data.
        }
        Ok(None)
    }

    /// GNU membership uses a fixed 1024-byte module buffer. A provider's
    /// ERANGE must deny this lookup, even when its final fields would fit.
    pub(crate) fn next(&mut self) -> Result<Option<NetgroupTriple>, c_int> {
        self.next_with_capacity(INITIAL_SCRATCH)
    }

    /// Public enumeration must preserve the caller's exact module buffer
    /// contract. An ERANGE leaves this cursor positioned for the next call.
    pub(crate) fn next_for_buffer(
        &mut self,
        capacity: usize,
    ) -> Result<Option<NetgroupTriple>, c_int> {
        self.next_with_capacity(capacity)
    }

    fn next_with_capacity(&mut self, capacity: usize) -> Result<Option<NetgroupTriple>, c_int> {
        loop {
            if let Some(source) = self.source.as_mut() {
                match source.next(capacity)? {
                    Some(NetgroupMember::Triple(triple)) => return Ok(Some(triple)),
                    Some(NetgroupMember::Group(group)) => {
                        // GNU suppresses references already awaiting lookup,
                        // not just groups already visited. Deduplicating only
                        // when popping would reorder A B A into A B.
                        if !self.visited.contains(&group) && !self.pending.contains(&group) {
                            self.pending.push(group);
                        }
                        continue;
                    }
                    None => self.source = None,
                }
            }
            let Some(group) = self.pending.pop() else {
                return Ok(None);
            };
            if !self.visited.insert(group.clone()) {
                continue;
            }
            self.source = self.select_source(&group)?;
        }
    }
}

/// The port variant retains the complete C int in network byte order.
/// Narrowing it before a module call would make invalid high bits alias a
/// valid service and would change a module's own matching contract.
#[derive(Clone, Copy)]
pub(crate) enum ServiceKey<'a> {
    Name(&'a [u8]),
    Port(c_int),
}

type ServiceNameFn = unsafe extern "C" fn(
    *const c_char,
    *const c_char,
    *mut libc::servent,
    *mut c_char,
    usize,
    *mut c_int,
) -> c_int;
type ServicePortFn = unsafe extern "C" fn(
    c_int,
    *const c_char,
    *mut libc::servent,
    *mut c_char,
    usize,
    *mut c_int,
) -> c_int;

struct ServiceQuery<'a> {
    address: usize,
    key: ServiceKey<'a>,
    name: Vec<u8>,
    protocol: Option<Vec<u8>>,
}

impl<'a> ServiceQuery<'a> {
    fn new(service: &[u8], key: ServiceKey<'a>, protocol: Option<&[u8]>) -> Option<Self> {
        let function = match key {
            ServiceKey::Name(_) => "getservbyname_r",
            ServiceKey::Port(_) => "getservbyport_r",
        };
        let address = module_function(service, function)?;
        let terminated = |bytes: &[u8]| {
            let mut value = Vec::with_capacity(bytes.len() + 1);
            value.extend_from_slice(bytes);
            value.push(0);
            value
        };
        Some(Self {
            address,
            key,
            name: match key {
                ServiceKey::Name(name) => terminated(name),
                ServiceKey::Port(_) => Vec::new(),
            },
            protocol: protocol.map(terminated),
        })
    }

    /// # Safety
    /// `out`, `buf[..len]`, and `error` are writable for the NSS callback.
    unsafe fn call(
        &self,
        out: *mut libc::servent,
        buf: *mut c_char,
        len: usize,
        error: *mut c_int,
    ) -> c_int {
        let protocol = self
            .protocol
            .as_ref()
            .map_or(std::ptr::null(), |value| value.as_ptr().cast());
        match self.key {
            ServiceKey::Name(_) => {
                // SAFETY: this address was resolved with the by-name NSS ABI;
                // argument strings are terminated and the caller owns outputs.
                let call: ServiceNameFn = unsafe { core::mem::transmute(self.address) };
                unsafe { call(self.name.as_ptr().cast(), protocol, out, buf, len, error) }
            }
            ServiceKey::Port(port) => {
                // SAFETY: the by-port ABI takes an int, not a host-order u16.
                let call: ServicePortFn = unsafe { core::mem::transmute(self.address) };
                unsafe { call(port, protocol, out, buf, len, error) }
            }
        }
    }

    /// # Safety
    /// `out` and `buf[..len]` are writable for the installed NSS callback.
    unsafe fn answer(&self, out: *mut libc::servent, buf: *mut c_char, len: usize) -> Answer<()> {
        // GNU passes the calling thread's errno address to service modules.
        // A provider that leaves errnop untouched on failure preserves the
        // incoming errno; a successful lookup or definitive miss clears it.
        // Keep a raw pointer so reentrant callbacks do not alias a Rust borrow.
        let error = unsafe { crate::errno_abi::__errno_location() };
        let status = unsafe { self.call(out, buf, len, error) };
        match classify(status, unsafe { *error }) {
            Raw::Range => Answer::BufferTooSmall,
            Raw::Status(Status::Success, _) => Answer::Found(()),
            Raw::Status(Status::NotFound, _) => Answer::NotFound,
            Raw::Status(Status::TryAgain, error) => Answer::TryAgain(error),
            Raw::Status(Status::Unavailable, error) => Answer::Unavailable(error),
        }
    }
}

/// # Safety
/// A successful installed module supplies terminated strings and alias table
/// that remain readable until its caller buffer is released.
unsafe fn service_from_c(entry: &libc::servent) -> Option<frankenlibc_core::resolv::ServiceEntry> {
    if entry.s_name.is_null() || entry.s_proto.is_null() {
        return None;
    }
    let mut aliases = Vec::new();
    if !entry.s_aliases.is_null() {
        for index in 0..MAX_SCRATCH / size_of::<usize>() {
            // SAFETY: the successful module result supplies a terminated table.
            let alias = unsafe { *entry.s_aliases.add(index) };
            if alias.is_null() {
                break;
            }
            // SAFETY: each non-null table entry is a terminated string.
            aliases.push(unsafe { owned(alias) });
            if index + 1 == MAX_SCRATCH / size_of::<usize>() {
                return None;
            }
        }
    }
    Some(frankenlibc_core::resolv::ServiceEntry {
        // SAFETY: name/protocol satisfy the successful module result contract.
        name: unsafe { owned(entry.s_name) },
        protocol: unsafe { owned(entry.s_proto) },
        port: u16::from_be(entry.s_port as u16),
        aliases,
    })
}

/// Own every result field before growing/releasing the module scratch buffer.
pub(crate) fn service_entry(
    service: &[u8],
    key: ServiceKey<'_>,
    protocol: Option<&[u8]>,
) -> Answer<frankenlibc_core::resolv::ServiceEntry> {
    let Some(query) = ServiceQuery::new(service, key, protocol) else {
        return Answer::Unavailable(missing_source());
    };
    let mut out = MaybeUninit::<libc::servent>::zeroed();
    let out = out.as_mut_ptr();
    let mut size = INITIAL_SCRATCH;
    let mut scratch = Vec::new();
    loop {
        if let Err(error) = resize_owned_scratch(&mut scratch, size) {
            return Answer::Unavailable(error);
        }
        // SAFETY: out and this iteration's scratch buffer are live.
        match unsafe { query.answer(out, scratch.as_mut_ptr().cast(), scratch.len()) } {
            Answer::BufferTooSmall if size < MAX_SCRATCH => size *= 2,
            Answer::Found(()) => {
                // SAFETY: copy every field before this scratch buffer drops.
                return unsafe { service_from_c(&*out) }
                    .map_or(Answer::Unavailable(libc::EINVAL), Answer::Found);
            }
            Answer::NotFound => return Answer::NotFound,
            Answer::Unavailable(error) => return Answer::Unavailable(error),
            Answer::TryAgain(error) => return Answer::TryAgain(error),
            // An exhausted scratch budget is still ERANGE, not UNAVAIL:
            // source actions must not turn it into a later source's answer.
            Answer::BufferTooSmall => return Answer::BufferTooSmall,
        }
    }
}

/// The reentrant APIs pass the actual caller buffer to the module. In
/// particular, ERANGE must stop source traversal even when TRYAGAIN=continue;
/// silently growing an internal buffer would execute later sources wrongly.
///
/// # Safety
/// `out` is writable and `buf` covers `len` writable bytes for the callback.
pub(crate) unsafe fn service_entry_r(
    service: &[u8],
    key: ServiceKey<'_>,
    protocol: Option<&[u8]>,
    out: *mut libc::servent,
    buf: *mut c_char,
    len: usize,
) -> Answer<()> {
    let Some(query) = ServiceQuery::new(service, key, protocol) else {
        return Answer::Unavailable(missing_source());
    };
    // SAFETY: the caller validated its result and buffer before dispatch.
    unsafe { query.answer(out, buf, len) }
}

/// These databases share GNU's set/get/end source traversal, while keeping
/// their entry layouts and callback signatures distinct.
#[derive(Clone, Copy)]
pub(crate) enum NetdbDatabase {
    Services,
    Protocols,
    Hosts,
    Rpc,
    Passwd,
    Group,
    Shadow,
    Gshadow,
    Networks,
    Aliases,
}

impl NetdbDatabase {
    pub(crate) fn sources(self) -> Arc<Vec<Service>> {
        match self {
            Self::Services => services(Database::Services),
            Self::Protocols => services(Database::Protocols),
            Self::Hosts => Arc::new(hosts_policy().enumeration_sources()),
            Self::Rpc => services(Database::Rpc),
            Self::Passwd => services(Database::Passwd),
            Self::Group => services(Database::Group),
            Self::Shadow => services(Database::Shadow),
            Self::Gshadow => services(Database::Gshadow),
            Self::Networks => services(Database::Networks),
            Self::Aliases => services(Database::Aliases),
        }
    }

    pub(crate) fn native_files(self, source: &Service) -> bool {
        match self {
            Self::Passwd | Self::Group | Self::Shadow => source.kind() == SourceKind::Files,
            _ => source.name() == b"files",
        }
    }

    fn functions(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Services => ("setservent", "getservent_r", "endservent"),
            Self::Protocols => ("setprotoent", "getprotoent_r", "endprotoent"),
            Self::Hosts => ("sethostent", "gethostent_r", "endhostent"),
            Self::Rpc => ("setrpcent", "getrpcent_r", "endrpcent"),
            Self::Passwd => ("setpwent", "getpwent_r", "endpwent"),
            Self::Group => ("setgrent", "getgrent_r", "endgrent"),
            Self::Shadow => ("setspent", "getspent_r", "endspent"),
            Self::Gshadow => ("setsgent", "getsgent_r", "endsgent"),
            Self::Networks => ("setnetent", "getnetent_r", "endnetent"),
            Self::Aliases => ("setaliasent", "getaliasent_r", "endaliasent"),
        }
    }
}

/// Resolved enumeration callback. Modules remain loaded in the process cache;
/// invoking it requires no loader/configuration lock or thread-storage borrow.
pub(crate) struct NetdbEnumeration {
    next: usize,
    database: NetdbDatabase,
}

impl NetdbEnumeration {
    /// # Safety
    /// The output object and exact caller buffer are writable for the callback.
    pub(crate) unsafe fn next_r(
        &self,
        output: *mut c_void,
        buffer: *mut c_char,
        capacity: usize,
    ) -> c_int {
        // Enumeration preserves the module's errno, including untouched
        // success/miss slots, unlike the keyed services lookup adapter.
        let error = unsafe { crate::errno_abi::__errno_location() };
        // SAFETY: construction resolves the function for this exact database;
        // callers supply its matching complete output layout.
        unsafe {
            match self.database {
                NetdbDatabase::Services => {
                    let next: GetEntFn<libc::servent> = core::mem::transmute(self.next);
                    next(output.cast(), buffer, capacity, error)
                }
                NetdbDatabase::Protocols => {
                    let next: GetEntFn<libc::protoent> = core::mem::transmute(self.next);
                    next(output.cast(), buffer, capacity, error)
                }
                NetdbDatabase::Rpc => {
                    let next: GetEntFn<crate::unistd_abi::RpcEnt> = core::mem::transmute(self.next);
                    next(output.cast(), buffer, capacity, error)
                }
                NetdbDatabase::Passwd => {
                    let next: GetEntFn<libc::passwd> = core::mem::transmute(self.next);
                    next(output.cast(), buffer, capacity, error)
                }
                NetdbDatabase::Group => {
                    let next: GetEntFn<libc::group> = core::mem::transmute(self.next);
                    next(output.cast(), buffer, capacity, error)
                }
                NetdbDatabase::Shadow => {
                    let next: GetEntFn<libc::spwd> = core::mem::transmute(self.next);
                    next(output.cast(), buffer, capacity, error)
                }
                NetdbDatabase::Gshadow => {
                    let next: GetEntFn<crate::pwd_abi::Sgrp> = core::mem::transmute(self.next);
                    next(output.cast(), buffer, capacity, error)
                }
                NetdbDatabase::Aliases => {
                    let next: GetEntFn<crate::aliases_abi::AliasEnt> =
                        core::mem::transmute(self.next);
                    next(output.cast(), buffer, capacity, error)
                }
                NetdbDatabase::Hosts => {
                    type GetHostEntFn = unsafe extern "C" fn(
                        *mut libc::hostent,
                        *mut c_char,
                        usize,
                        *mut c_int,
                        *mut c_int,
                    ) -> c_int;
                    let next: GetHostEntFn = core::mem::transmute(self.next);
                    // GNU public enumeration supplies global h_errno to the
                    // provider, leaving gethostent_r's explicit slot untouched.
                    next(
                        output.cast(),
                        buffer,
                        capacity,
                        error,
                        crate::resolv_abi::__h_errno_location(),
                    )
                }
                NetdbDatabase::Networks => {
                    type GetNetEntFn = unsafe extern "C" fn(
                        *mut crate::unistd_abi::NetEnt,
                        *mut c_char,
                        usize,
                        *mut c_int,
                        *mut c_int,
                    ) -> c_int;
                    let next: GetNetEntFn = core::mem::transmute(self.next);
                    // Like host enumeration, GNU's network wrapper passes the
                    // canonical resolver error cell, not its explicit output.
                    next(
                        output.cast(),
                        buffer,
                        capacity,
                        error,
                        crate::resolv_abi::__h_errno_location(),
                    )
                }
            }
        }
    }
}

pub(crate) fn netdb_enumeration(
    database: NetdbDatabase,
    service: &[u8],
) -> Option<NetdbEnumeration> {
    let next = module_function(service, database.functions().1)?;
    Some(NetdbEnumeration { next, database })
}

pub(crate) fn netdb_setent(
    database: NetdbDatabase,
    service: &[u8],
    stayopen: c_int,
) -> Option<c_int> {
    let address = module_function(service, database.functions().0)?;
    if matches!(database, NetdbDatabase::Aliases) {
        // SAFETY: aliases is the NSS database whose set callback takes no
        // stay-open argument. Do not call it through a mismatched Rust type.
        let function: EndEntFn = unsafe { core::mem::transmute(address) };
        Some(unsafe { function() })
    } else {
        // SAFETY: the remaining NSS set callbacks take one int.
        let function: SetEntFn = unsafe { core::mem::transmute(address) };
        Some(unsafe { function(stayopen) })
    }
}

pub(crate) fn netdb_endent(database: NetdbDatabase, service: &[u8]) -> Option<c_int> {
    // GNU enumeration cleanup may visit a configured module before any get
    // callback has loaded it. Preserve absence separately from callback status.
    let address = module_function(service, database.functions().2)?;
    // SAFETY: these NSS end callbacks take no arguments and return nss_status.
    let function: EndEntFn = unsafe { core::mem::transmute(address) };
    Some(unsafe { function() })
}

/// Invoke the configured aliases provider using the caller's exact buffer.
/// Missing entry points remain distinct from a provider returning UNAVAIL.
///
/// # Safety
/// The name is terminated and the complete output and buffer are writable.
pub(crate) unsafe fn alias_by_name_r(
    service: &[u8],
    name: *const c_char,
    output: *mut crate::aliases_abi::AliasEnt,
    buffer: *mut c_char,
    capacity: usize,
) -> Option<c_int> {
    let error = unsafe { crate::errno_abi::__errno_location() };
    let saved_errno = unsafe { *error };
    let address = module_function(service, "getaliasbyname_r");
    // SAFETY: loader bookkeeping must not replace the caller's error value.
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    type ByName = unsafe extern "C" fn(
        *const c_char,
        *mut crate::aliases_abi::AliasEnt,
        *mut c_char,
        usize,
        *mut c_int,
    ) -> c_int;
    // SAFETY: this symbol has the documented NSS aliases callback signature.
    let function: ByName = unsafe { core::mem::transmute(address?) };
    Some(unsafe { function(name, output, buffer, capacity, error) })
}

/// Public legacy hosts operations select their own NSS entry point. These
/// must not use the newer gethostbyname3_r/gethostbyaddr2_r preference used
/// by lookups which own their scratch storage.
#[derive(Clone, Copy)]
pub(crate) enum HostLookup<'a> {
    Name(&'a CStr),
    NameFamily(&'a CStr, c_int),
    Address(std::net::IpAddr),
}

/// Invoke a hosts provider with the public reentrant caller's exact buffer.
/// In particular, TRYAGAIN/ERANGE with TRY_AGAIN is a provider failure, not
/// permission to grow private scratch and conceal that failure from callers.
/// Missing modules and entry points are distinct from an UNAVAIL callback.
///
/// # Safety
/// The complete hostent, buf[..len], and h_errnop are writable for the foreign
/// callback. A name remains a live terminated string throughout the call.
pub(crate) unsafe fn host_entry_r(
    service: &[u8],
    key: HostLookup<'_>,
    out: *mut libc::hostent,
    buf: *mut c_char,
    len: usize,
    h_errnop: *mut c_int,
) -> Option<c_int> {
    let function = match key {
        HostLookup::Name(_) => "gethostbyname_r",
        HostLookup::NameFamily(..) => "gethostbyname2_r",
        HostLookup::Address(_) => "gethostbyaddr_r",
    };
    // SAFETY: errno belongs to the calling thread. Loader bookkeeping must
    // not replace either the caller's initial error or a preceding answer.
    let error = unsafe { crate::errno_abi::__errno_location() };
    let saved_errno = unsafe { *error };
    let address = module_function(service, function);
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    let address = address?;
    // SAFETY: the selected public NSS symbol fixes each callback's ABI; the
    // validated caller storage and lookup key remain live across the call.
    Some(unsafe {
        match key {
            HostLookup::Name(name) => {
                type ByName = unsafe extern "C" fn(
                    *const c_char,
                    *mut libc::hostent,
                    *mut c_char,
                    usize,
                    *mut c_int,
                    *mut c_int,
                ) -> c_int;
                let call: ByName = core::mem::transmute(address);
                call(name.as_ptr(), out, buf, len, error, h_errnop)
            }
            HostLookup::NameFamily(name, family) => {
                type ByNameFamily = unsafe extern "C" fn(
                    *const c_char,
                    c_int,
                    *mut libc::hostent,
                    *mut c_char,
                    usize,
                    *mut c_int,
                    *mut c_int,
                ) -> c_int;
                let call: ByNameFamily = core::mem::transmute(address);
                call(name.as_ptr(), family, out, buf, len, error, h_errnop)
            }
            HostLookup::Address(ip) => {
                type ByAddress = unsafe extern "C" fn(
                    *const c_void,
                    libc::socklen_t,
                    c_int,
                    *mut libc::hostent,
                    *mut c_char,
                    usize,
                    *mut c_int,
                    *mut c_int,
                ) -> c_int;
                let call: ByAddress = core::mem::transmute(address);
                let mut bytes = [0u8; 16];
                let (family, width) = match ip {
                    std::net::IpAddr::V4(ip) => {
                        bytes[..4].copy_from_slice(&ip.octets());
                        (libc::AF_INET, 4)
                    }
                    std::net::IpAddr::V6(ip) => {
                        bytes.copy_from_slice(&ip.octets());
                        (libc::AF_INET6, 16)
                    }
                };
                call(
                    bytes.as_ptr().cast(),
                    width,
                    family,
                    out,
                    buf,
                    len,
                    error,
                    h_errnop,
                )
            }
        }
    })
}

/// Both keyed ethers callbacks receive a key pointer, an etherent header and
/// caller-owned scratch. The key points to either a C name or six octets.
pub(crate) type EtherLookupFn =
    unsafe extern "C" fn(*const c_void, *mut c_void, *mut c_char, usize, *mut c_int) -> c_int;

pub(crate) fn ether_lookup_function(service: &[u8], by_name: bool) -> Option<EtherLookupFn> {
    let function = if by_name {
        "gethostton_r"
    } else {
        "getntohost_r"
    };
    let address = module_function(service, function)?;
    // SAFETY: these two NSS symbols have the keyed ethers provider ABI.
    Some(unsafe { core::mem::transmute::<usize, EtherLookupFn>(address) })
}

/// Invoke a networks provider with the caller's exact buffer and error slots.
/// Absence is distinct from a callback returning UNAVAIL: skipping a missing
/// later module must retain the last callback's status and resolver error.
///
/// # Safety
/// Any name is a live terminated string. The complete netent, buf[..len] and
/// h_errnop are writable and remain live throughout the foreign callback.
pub(crate) unsafe fn network_entry_r(
    service: &[u8],
    key: crate::unistd_abi::NetworkKey,
    out: *mut crate::unistd_abi::NetEnt,
    buf: *mut c_char,
    len: usize,
    h_errnop: *mut c_int,
) -> Option<c_int> {
    use crate::unistd_abi::{NetEnt, NetworkKey};
    let function = match key {
        NetworkKey::Name(_) => "getnetbyname_r",
        NetworkKey::Address(..) => "getnetbyaddr_r",
    };
    // SAFETY: this is the current thread's canonical errno cell.
    let error = unsafe { crate::errno_abi::__errno_location() };
    let saved_errno = unsafe { *error };
    let address = module_function(service, function);
    // Loader bookkeeping is not a provider answer.
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    let address = address?;
    // SAFETY: the selected symbol fixes the NSS callback ABI. The validated
    // caller storage and owned name remain live across this call.
    Some(unsafe {
        match key {
            NetworkKey::Name(name) => {
                type ByName = unsafe extern "C" fn(
                    *const c_char,
                    *mut NetEnt,
                    *mut c_char,
                    usize,
                    *mut c_int,
                    *mut c_int,
                ) -> c_int;
                let call: ByName = core::mem::transmute(address);
                call(name, out, buf, len, error, h_errnop)
            }
            NetworkKey::Address(number, family) => {
                type ByAddress = unsafe extern "C" fn(
                    u32,
                    c_int,
                    *mut NetEnt,
                    *mut c_char,
                    usize,
                    *mut c_int,
                    *mut c_int,
                ) -> c_int;
                let call: ByAddress = core::mem::transmute(address);
                call(number, family, out, buf, len, error, h_errnop)
            }
        }
    })
}

/// Dispatch an RPC lookup with the caller's exact buffer. Provider errno
/// remains live across source transitions; the public wrapper clears it only
/// after a final successful lookup or definitive miss.
///
/// # Safety
/// The complete rpcent object and buf[..len] are writable for the callback.
pub(crate) unsafe fn rpc_entry_r(
    service: &[u8],
    key: crate::unistd_abi::RpcLookup<'_>,
    out: *mut crate::unistd_abi::RpcEnt,
    buf: *mut c_char,
    len: usize,
) -> Answer<()> {
    use crate::unistd_abi::{RpcEnt, RpcLookup};
    let function = match key {
        RpcLookup::Name(_) => "getrpcbyname_r",
        RpcLookup::Number(_) => "getrpcbynumber_r",
    };
    let Some(address) = module_function(service, function) else {
        return Answer::Unavailable(missing_source());
    };
    // SAFETY: the canonical errno cell belongs to this thread.
    let error = unsafe { crate::errno_abi::__errno_location() };
    // SAFETY: the lookup name determines the installed module's signature.
    // Caller storage and the terminated key remain live across the callback.
    let status = unsafe {
        match key {
            RpcLookup::Name(name) => {
                let mut terminated = name.to_vec();
                terminated.push(0);
                let call: ByNameFn<RpcEnt> = core::mem::transmute(address);
                call(terminated.as_ptr().cast(), out, buf, len, error)
            }
            RpcLookup::Number(number) => {
                type ByNumber = unsafe extern "C" fn(
                    c_int,
                    *mut RpcEnt,
                    *mut c_char,
                    usize,
                    *mut c_int,
                ) -> c_int;
                let call: ByNumber = core::mem::transmute(address);
                call(number, out, buf, len, error)
            }
        }
    };
    match classify(status, unsafe { *error }) {
        Raw::Range => Answer::BufferTooSmall,
        Raw::Status(Status::Success, _) => Answer::Found(()),
        Raw::Status(Status::NotFound, _) => Answer::NotFound,
        Raw::Status(Status::TryAgain, error) => Answer::TryAgain(error),
        Raw::Status(Status::Unavailable, error) => Answer::Unavailable(error),
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ProtocolKey<'a> {
    Name(&'a [u8]),
    Number(c_int),
}

struct ProtocolQuery<'a> {
    address: usize,
    key: ProtocolKey<'a>,
    name: Vec<u8>,
}

impl<'a> ProtocolQuery<'a> {
    fn new(service: &[u8], key: ProtocolKey<'a>) -> Option<Self> {
        let function = match key {
            ProtocolKey::Name(_) => "getprotobyname_r",
            ProtocolKey::Number(_) => "getprotobynumber_r",
        };
        let address = module_function(service, function)?;
        let name = match key {
            ProtocolKey::Name(name) => {
                let mut terminated = name.to_vec();
                terminated.push(0);
                terminated
            }
            ProtocolKey::Number(_) => Vec::new(),
        };
        Some(Self { address, key, name })
    }

    /// # Safety
    /// `out` and `buf[..len]` are writable for the configured NSS callback.
    unsafe fn answer(&self, out: *mut libc::protoent, buf: *mut c_char, len: usize) -> Answer<()> {
        type ByNumber = unsafe extern "C" fn(
            c_int,
            *mut libc::protoent,
            *mut c_char,
            usize,
            *mut c_int,
        ) -> c_int;
        let error = unsafe { crate::errno_abi::__errno_location() };
        // SAFETY: the selected lookup name determines the exact module ABI;
        // the terminated key and caller-owned objects remain live throughout.
        let status = unsafe {
            match self.key {
                ProtocolKey::Name(_) => {
                    let call: ByNameFn<libc::protoent> = core::mem::transmute(self.address);
                    call(self.name.as_ptr().cast(), out, buf, len, error)
                }
                ProtocolKey::Number(number) => {
                    let call: ByNumber = core::mem::transmute(self.address);
                    call(number, out, buf, len, error)
                }
            }
        };
        match classify(status, unsafe { *error }) {
            Raw::Range => Answer::BufferTooSmall,
            Raw::Status(Status::Success, _) => Answer::Found(()),
            Raw::Status(Status::NotFound, _) => Answer::NotFound,
            Raw::Status(Status::TryAgain, error) => Answer::TryAgain(error),
            Raw::Status(Status::Unavailable, error) => Answer::Unavailable(error),
        }
    }
}

/// # Safety
/// A successful NSS module provides terminated strings and an alias table
/// valid until its caller-owned scratch buffer is released.
unsafe fn protocol_from_c(
    entry: &libc::protoent,
) -> Option<frankenlibc_core::resolv::ProtocolEntry> {
    if entry.p_name.is_null() {
        return None;
    }
    let mut aliases = Vec::new();
    if !entry.p_aliases.is_null() {
        for index in 0..MAX_SCRATCH / size_of::<usize>() {
            // SAFETY: the successful module supplies a terminated pointer table.
            let alias = unsafe { *entry.p_aliases.add(index) };
            if alias.is_null() {
                break;
            }
            aliases.push(unsafe { owned(alias) });
            if index + 1 == MAX_SCRATCH / size_of::<usize>() {
                return None;
            }
        }
    }
    Some(frankenlibc_core::resolv::ProtocolEntry {
        // SAFETY: the successful module supplies a terminated name.
        name: unsafe { owned(entry.p_name) },
        number: entry.p_proto,
        aliases,
    })
}

pub(crate) fn protocol_entry(
    service: &[u8],
    key: ProtocolKey<'_>,
) -> Answer<frankenlibc_core::resolv::ProtocolEntry> {
    let Some(query) = ProtocolQuery::new(service, key) else {
        return Answer::Unavailable(missing_source());
    };
    let mut out = MaybeUninit::<libc::protoent>::zeroed();
    let mut size = INITIAL_SCRATCH;
    let mut scratch = Vec::new();
    loop {
        if let Err(error) = resize_owned_scratch(&mut scratch, size) {
            return Answer::Unavailable(error);
        }
        // SAFETY: the result and complete scratch storage live across the call.
        match unsafe { query.answer(out.as_mut_ptr(), scratch.as_mut_ptr().cast(), size) } {
            Answer::BufferTooSmall if size < MAX_SCRATCH => size *= 2,
            Answer::Found(()) => {
                // SAFETY: copy every field before dropping the module scratch.
                return unsafe { protocol_from_c(out.assume_init_ref()) }
                    .map_or(Answer::Unavailable(libc::EINVAL), Answer::Found);
            }
            Answer::NotFound => return Answer::NotFound,
            Answer::Unavailable(error) => return Answer::Unavailable(error),
            Answer::TryAgain(error) => return Answer::TryAgain(error),
            Answer::BufferTooSmall => return Answer::BufferTooSmall,
        }
    }
}

/// # Safety
/// The caller has checked its complete protoent and exact buffer capacity.
pub(crate) unsafe fn protocol_entry_r(
    service: &[u8],
    key: ProtocolKey<'_>,
    out: *mut libc::protoent,
    buf: *mut c_char,
    len: usize,
) -> Answer<()> {
    let Some(query) = ProtocolQuery::new(service, key) else {
        return Answer::Unavailable(missing_source());
    };
    unsafe { query.answer(out, buf, len) }
}

/// Every pointer returned by a hosts module is copied before its scratch
/// buffer is released. The canonical-name extension is distinct from h_name.
pub(crate) struct HostEntry {
    pub name: Vec<u8>,
    pub canonical_name: Option<Vec<u8>>,
    pub aliases: Vec<Vec<u8>>,
    pub addresses: Vec<std::net::IpAddr>,
}

/// The getaddrinfo module ABI can return both families in one list and attach
/// an interface scope to each IPv6 address. A hostent cannot represent these.
pub(crate) struct AddrInfoEntry {
    pub canonical_name: Option<Vec<u8>>,
    pub addresses: Vec<(std::net::IpAddr, u32)>,
}

/// Public <nss.h> layout for gethostbyname4_r.
#[repr(C)]
struct GaihAddrTuple {
    next: *mut GaihAddrTuple,
    name: *mut c_char,
    family: c_int,
    address: [u32; 4],
    scope_id: u32,
}

type HostAnswer = frankenlibc_core::addrinfo::hosts_policy::BackendResult<HostEntry, c_int>;

/// # Safety
/// The installed NSS module returned SUCCESS and its hostent fields follow
/// the public NSS ABI, including NUL-terminated string and pointer arrays.
unsafe fn host_from_c(host: &libc::hostent, family: c_int) -> Option<HostEntry> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let width = match family {
        libc::AF_INET => 4,
        libc::AF_INET6 => 16,
        _ => return None,
    };
    if host.h_addrtype != family
        || host.h_length != width
        || host.h_name.is_null()
        || host.h_addr_list.is_null()
    {
        return None;
    }
    let mut aliases = Vec::new();
    if !host.h_aliases.is_null() {
        for index in 0..MAX_SCRATCH / size_of::<usize>() {
            // SAFETY: the module's successful result supplies a terminated table.
            let alias = unsafe { *host.h_aliases.add(index) };
            if alias.is_null() {
                break;
            }
            aliases.push(unsafe { owned(alias) });
            if index + 1 == MAX_SCRATCH / size_of::<usize>() {
                return None;
            }
        }
    }
    let mut addresses = Vec::new();
    for index in 0..MAX_SCRATCH / size_of::<usize>() {
        // SAFETY: each address has h_length bytes; byte arrays need no alignment.
        let address = unsafe { *host.h_addr_list.add(index) };
        if address.is_null() {
            break;
        }
        addresses.push(if family == libc::AF_INET {
            IpAddr::V4(Ipv4Addr::from(unsafe { *address.cast::<[u8; 4]>() }))
        } else {
            IpAddr::V6(Ipv6Addr::from(unsafe { *address.cast::<[u8; 16]>() }))
        });
        if index + 1 == MAX_SCRATCH / size_of::<usize>() {
            return None;
        }
    }
    if addresses.is_empty() {
        return None;
    }
    Some(HostEntry {
        name: unsafe { owned(host.h_name) },
        canonical_name: None,
        aliases,
        addresses,
    })
}

fn host_answer<T>(
    answer: Answer<T>,
    host_error: c_int,
) -> frankenlibc_core::addrinfo::hosts_policy::BackendResult<T, c_int> {
    use frankenlibc_core::addrinfo::hosts_policy::BackendResult;
    match answer {
        Answer::Found(entry) => BackendResult::Success(entry),
        Answer::NotFound => BackendResult::NotFound(if host_error == 4 {
            libc::EAI_NODATA
        } else {
            libc::EAI_NONAME
        }),
        Answer::TryAgain(_) => BackendResult::TryAgain(libc::EAI_AGAIN),
        Answer::Unavailable(_) | Answer::BufferTooSmall => {
            BackendResult::Unavailable(libc::EAI_FAIL)
        }
    }
}

/// Try the combined-family entry point used for AF_UNSPEC getaddrinfo.
/// None means the module has no such symbol. A negative answer must reach the
/// NSS status policy without falling back to another operation in that module.
pub(crate) fn gethostbyname4(
    service: &[u8],
    name: &[u8],
) -> Option<frankenlibc_core::addrinfo::hosts_policy::BackendResult<AddrInfoEntry, c_int>> {
    use frankenlibc_core::addrinfo::hosts_policy::BackendResult;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    if name.contains(&0) {
        return Some(BackendResult::Unavailable(libc::EAI_FAIL));
    }
    let address = module_function(service, "gethostbyname4_r")?;
    type Name4 = unsafe extern "C" fn(
        *const c_char,
        *mut *mut GaihAddrTuple,
        *mut c_char,
        usize,
        *mut c_int,
        *mut c_int,
        *mut i32,
    ) -> c_int;
    // SAFETY: the loaded symbol implements the public NSS tuple prototype.
    let function: Name4 = unsafe { core::mem::transmute(address) };
    let mut key = name.to_vec();
    key.push(0);
    let first = std::cell::Cell::new(std::ptr::null_mut::<GaihAddrTuple>());
    let host_error = std::cell::Cell::new(0);
    let result = with_scratch(
        |buf, len, errno| {
            // An ERANGE attempt may have published a partial list into its
            // old scratch allocation. Start every retry with a fresh output.
            let mut head = std::ptr::null_mut();
            let mut h_errno = 0;
            let mut ttl = 0;
            // SAFETY: all output slots and the supplied scratch buffer remain
            // writable for this call; the input name is NUL-terminated.
            let status = unsafe {
                function(
                    key.as_ptr().cast(),
                    &mut head,
                    buf,
                    len,
                    errno,
                    &mut h_errno,
                    &mut ttl,
                )
            };
            first.set(head);
            host_error.set(h_errno);
            status
        },
        || {
            let mut current = first.get();
            if current.is_null() {
                return None;
            }
            // SAFETY: SUCCESS supplies a valid first tuple and an optional
            // NUL-terminated name; conversion precedes scratch deallocation.
            let canonical_name =
                unsafe { (!(*current).name.is_null()).then(|| owned((*current).name)) };
            let mut addresses = Vec::new();
            let mut visited = std::collections::HashSet::new();
            while !current.is_null() {
                if addresses.len() >= MAX_SCRATCH / size_of::<GaihAddrTuple>()
                    || !visited.insert(current as usize)
                {
                    return None;
                }
                // SAFETY: the module's successful list follows the public ABI.
                // The traversal bound and visited set reject cyclic results.
                let tuple = unsafe { &*current };
                let (address, scope_id) = match tuple.family {
                    libc::AF_INET => (
                        IpAddr::V4(Ipv4Addr::from(tuple.address[0].to_ne_bytes())),
                        0,
                    ),
                    libc::AF_INET6 => {
                        let mut bytes = [0u8; 16];
                        for (target, word) in
                            bytes.as_chunks_mut::<4>().0.iter_mut().zip(tuple.address)
                        {
                            target.copy_from_slice(&word.to_ne_bytes());
                        }
                        (IpAddr::V6(Ipv6Addr::from(bytes)), tuple.scope_id)
                    }
                    _ => return None,
                };
                addresses.push((address, scope_id));
                current = tuple.next;
            }
            Some(AddrInfoEntry {
                canonical_name,
                addresses,
            })
        },
    );
    Some(host_answer(result, host_error.get()))
}

/// When a family-specific lookup supplies no canonical name, GNU asks the
/// same provider to canonicalize the first successful hostent's h_name.
pub(crate) fn getcanonname(service: &[u8], host_name: &[u8]) -> Option<Vec<u8>> {
    type Canon = unsafe extern "C" fn(
        *const c_char,
        *mut c_char,
        usize,
        *mut *mut c_char,
        *mut c_int,
        *mut c_int,
    ) -> c_int;
    let address = module_function(service, "getcanonname_r")?;
    let mut name = host_name.to_vec();
    name.push(0);
    let mut scratch = [0 as c_char; 256];
    let mut result = std::ptr::null_mut();
    // SAFETY: this is the configured provider's getcanonname_r entrypoint.
    // The name, scratch, and real thread-local error cells live through the
    // call. Copy the answer before releasing provider-owned or scratch data.
    unsafe {
        let call: Canon = core::mem::transmute(address);
        let status = call(
            name.as_ptr().cast(),
            scratch.as_mut_ptr(),
            scratch.len(),
            &mut result,
            crate::errno_abi::__errno_location(),
            crate::resolv_abi::__h_errno_location(),
        );
        if Status::from_raw(status) != Status::Success || result.is_null() {
            return None;
        }
        // A provider may return a suffix within either input or scratch, or
        // a pointer to its own static string. Intersect the first two spans
        // with allocator bounds before looking for the terminating NUL.
        let bound = [
            scratch.as_ptr_range(),
            name.as_ptr_range().start.cast()..name.as_ptr_range().end.cast(),
        ]
        .into_iter()
        .find(|range| range.start <= result.cast_const() && result.cast_const() <= range.end)
        .map(|range| range.end as usize - result as usize);
        let (length, terminated) = crate::util::scan_c_string(result, bound);
        terminated.then(|| std::slice::from_raw_parts(result.cast::<u8>(), length).to_vec())
    }
}

/// Query the newest available hosts entry point. Falling back is only for an
/// absent symbol, never for a negative answer from an implemented operation.
pub(crate) fn gethostbyname(service: &[u8], name: &[u8], family: c_int) -> HostAnswer {
    use frankenlibc_core::addrinfo::hosts_policy::BackendResult;
    if !matches!(family, libc::AF_INET | libc::AF_INET6) || name.contains(&0) {
        return BackendResult::Unavailable(libc::EAI_FAIL);
    }
    let selected = module_function(service, "gethostbyname3_r")
        .map(|address| (address, 3))
        .or_else(|| module_function(service, "gethostbyname2_r").map(|address| (address, 2)))
        .or_else(|| {
            (family == libc::AF_INET)
                .then(|| module_function(service, "gethostbyname_r"))
                .flatten()
                .map(|address| (address, 1))
        });
    let Some((address, version)) = selected else {
        return BackendResult::Unavailable(libc::EAI_NONAME);
    };
    type Name3 = unsafe extern "C" fn(
        *const c_char,
        c_int,
        *mut libc::hostent,
        *mut c_char,
        usize,
        *mut c_int,
        *mut c_int,
        *mut i32,
        *mut *mut c_char,
    ) -> c_int;
    type Name2 = unsafe extern "C" fn(
        *const c_char,
        c_int,
        *mut libc::hostent,
        *mut c_char,
        usize,
        *mut c_int,
        *mut c_int,
    ) -> c_int;
    type Name1 = unsafe extern "C" fn(
        *const c_char,
        *mut libc::hostent,
        *mut c_char,
        usize,
        *mut c_int,
        *mut c_int,
    ) -> c_int;
    let mut key = name.to_vec();
    key.push(0);
    let mut out = MaybeUninit::<libc::hostent>::zeroed();
    let out = out.as_mut_ptr();
    let host_error = std::cell::Cell::new(0);
    let canonical = std::cell::Cell::new(std::ptr::null_mut::<c_char>());
    let result = with_scratch(
        |buf, len, errno| {
            let mut h_errno = 0;
            let mut ttl = 0;
            let mut canon = std::ptr::null_mut();
            // SAFETY: selected symbol has the documented versioned NSS ABI;
            // key and every output buffer remain alive throughout the call.
            let status = unsafe {
                match version {
                    3 => {
                        let f: Name3 = core::mem::transmute(address);
                        f(
                            key.as_ptr().cast(),
                            family,
                            out,
                            buf,
                            len,
                            errno,
                            &mut h_errno,
                            &mut ttl,
                            &mut canon,
                        )
                    }
                    2 => {
                        let f: Name2 = core::mem::transmute(address);
                        f(
                            key.as_ptr().cast(),
                            family,
                            out,
                            buf,
                            len,
                            errno,
                            &mut h_errno,
                        )
                    }
                    _ => {
                        let f: Name1 = core::mem::transmute(address);
                        f(key.as_ptr().cast(), out, buf, len, errno, &mut h_errno)
                    }
                }
            };
            host_error.set(h_errno);
            canonical.set(canon);
            status
        },
        || {
            // SAFETY: conversion runs only after SUCCESS, before scratch drops.
            let mut entry = unsafe { host_from_c(&*out, family) }?;
            if !canonical.get().is_null() {
                entry.canonical_name = Some(unsafe { owned(canonical.get()) });
            }
            Some(entry)
        },
    );
    host_answer(result, host_error.get())
}

pub(crate) fn gethostbyaddr(service: &[u8], address: std::net::IpAddr) -> HostAnswer {
    use frankenlibc_core::addrinfo::hosts_policy::BackendResult;
    let selected = module_function(service, "gethostbyaddr2_r")
        .map(|address| (address, true))
        .or_else(|| module_function(service, "gethostbyaddr_r").map(|address| (address, false)));
    let Some((function, extended)) = selected else {
        return BackendResult::Unavailable(libc::EAI_NONAME);
    };
    type Addr2 = unsafe extern "C" fn(
        *const c_void,
        libc::socklen_t,
        c_int,
        *mut libc::hostent,
        *mut c_char,
        usize,
        *mut c_int,
        *mut c_int,
        *mut i32,
    ) -> c_int;
    type Addr1 = unsafe extern "C" fn(
        *const c_void,
        libc::socklen_t,
        c_int,
        *mut libc::hostent,
        *mut c_char,
        usize,
        *mut c_int,
        *mut c_int,
    ) -> c_int;
    let (family, bytes) = match address {
        std::net::IpAddr::V4(ip) => (libc::AF_INET, ip.octets().to_vec()),
        std::net::IpAddr::V6(ip) => (libc::AF_INET6, ip.octets().to_vec()),
    };
    let mut out = MaybeUninit::<libc::hostent>::zeroed();
    let out = out.as_mut_ptr();
    let host_error = std::cell::Cell::new(0);
    let result = with_scratch(
        |buf, len, errno| {
            let mut h_errno = 0;
            let mut ttl = 0;
            // SAFETY: the module's version selects the exact NSS prototype.
            let status = unsafe {
                if extended {
                    let f: Addr2 = core::mem::transmute(function);
                    f(
                        bytes.as_ptr().cast(),
                        bytes.len() as libc::socklen_t,
                        family,
                        out,
                        buf,
                        len,
                        errno,
                        &mut h_errno,
                        &mut ttl,
                    )
                } else {
                    let f: Addr1 = core::mem::transmute(function);
                    f(
                        bytes.as_ptr().cast(),
                        bytes.len() as libc::socklen_t,
                        family,
                        out,
                        buf,
                        len,
                        errno,
                        &mut h_errno,
                    )
                }
            };
            host_error.set(h_errno);
            status
        },
        // SAFETY: conversion runs only after SUCCESS, before scratch drops.
        || unsafe { host_from_c(&*out, family) },
    );
    host_answer(result, host_error.get())
}

/// # Safety
/// `pw` was filled by a module call that reported SUCCESS.
pub(crate) unsafe fn passwd_from_c(pw: &libc::passwd) -> frankenlibc_core::pwd::Passwd {
    // SAFETY: SUCCESS means every string field is NULL or a valid C string.
    unsafe {
        frankenlibc_core::pwd::Passwd {
            pw_name: owned(pw.pw_name),
            pw_passwd: owned(pw.pw_passwd),
            pw_uid: pw.pw_uid,
            pw_gid: pw.pw_gid,
            pw_gecos: owned(pw.pw_gecos),
            pw_dir: owned(pw.pw_dir),
            pw_shell: owned(pw.pw_shell),
            nis_compat_null_fields: false,
        }
    }
}

/// # Safety
/// `gr` was filled by a module call that reported SUCCESS.
pub(crate) unsafe fn group_from_c(gr: &libc::group) -> frankenlibc_core::grp::Group {
    let mut members = Vec::new();
    if !gr.gr_mem.is_null() {
        let mut index = 0usize;
        loop {
            // SAFETY: gr_mem is a NULL-terminated array of C strings.
            let member = unsafe { *gr.gr_mem.add(index) };
            if member.is_null() {
                break;
            }
            // SAFETY: each entry is a valid C string.
            members.push(unsafe { owned(member) });
            index += 1;
        }
    }
    frankenlibc_core::grp::Group {
        // SAFETY: SUCCESS means the string fields are NULL or valid C strings.
        gr_name: unsafe { owned(gr.gr_name) },
        gr_passwd: unsafe { owned(gr.gr_passwd) },
        gr_gid: gr.gr_gid,
        gr_mem: members,
        nis_compat_null_fields: false,
    }
}

/// # Safety
/// `sp` was filled by a module call that reported SUCCESS.
pub(crate) unsafe fn shadow_from_c(sp: &libc::spwd) -> frankenlibc_core::pwd::shadow::ShadowEntry {
    frankenlibc_core::pwd::shadow::ShadowEntry {
        // SAFETY: SUCCESS means the string fields are NULL or valid C strings.
        name: unsafe { owned(sp.sp_namp) },
        passwd: unsafe { owned(sp.sp_pwdp) },
        lstchg: sp.sp_lstchg,
        min: sp.sp_min,
        max: sp.sp_max,
        warn: sp.sp_warn,
        inact: sp.sp_inact,
        expire: sp.sp_expire,
        flag: sp.sp_flag,
    }
}

/// The errno a missing module or entry point reports: glibc leaves errno
/// untouched for a source it could not load, and the `_r` functions return
/// whatever errno then holds.
fn missing_source() -> c_int {
    // SAFETY: __errno_location returns this thread's errno slot.
    unsafe { *crate::errno_abi::__errno_location() }
}

/// Secure RPC modules have fixed-output entry points rather than the account
/// databases' resizable `_r` ABI. Keep their outputs private until SUCCESS so
/// a failed or malformed answer cannot publish a partial local identity.
pub(crate) fn netname2user(
    service: &[u8],
    netname: &[u8],
) -> Answer<frankenlibc_core::rpc::NetidUser> {
    use frankenlibc_core::rpc::{NETID_MAX_GROUPS, NetidUser};
    type Function = unsafe extern "C" fn(
        *mut c_char,
        *mut libc::uid_t,
        *mut libc::gid_t,
        *mut c_int,
        *mut libc::gid_t,
        *mut c_int,
    ) -> c_int;
    let Some(address) = module_function(service, "netname2user") else {
        return Answer::Unavailable(missing_source());
    };
    let mut key = netname.to_vec();
    key.push(0);
    let mut groups = Vec::<libc::gid_t>::new();
    if groups.try_reserve_exact(NETID_MAX_GROUPS).is_err() {
        return Answer::TryAgain(libc::ENOMEM);
    }
    groups.resize(NETID_MAX_GROUPS, 0);
    let mut uid = 0;
    let mut gid = 0;
    let mut count = 0;
    // SAFETY: this is the six-argument nss_netname2user signature declared in
    // GNU <nss.h>. Older modules may ignore the final errno argument.
    let function: Function = unsafe { core::mem::transmute(address) };
    // SAFETY: the thread's errno slot is writable for the duration of the call.
    let error = unsafe { crate::errno_abi::__errno_location() };
    // SAFETY: key is a mutable C string; all scalar outputs and the public
    // NGROUPS-sized group array are owned, aligned and live across the call.
    let status = unsafe {
        function(
            key.as_mut_ptr().cast(),
            &mut uid,
            &mut gid,
            &mut count,
            groups.as_mut_ptr(),
            error,
        )
    };
    // SAFETY: error is this thread's valid errno pointer.
    let error = unsafe { *error };
    match Status::from_raw(status) {
        Status::Success if count >= 0 && count as usize <= NETID_MAX_GROUPS => {
            groups.truncate(count as usize);
            Answer::Found(NetidUser { uid, gid, groups })
        }
        Status::Success => Answer::Unavailable(libc::EINVAL),
        Status::NotFound => Answer::NotFound,
        Status::Unavailable => Answer::Unavailable(error),
        Status::TryAgain => Answer::TryAgain(error),
    }
}

/// Call the public `nss_getpublickey(const char *, char *, int *)` ABI.
pub(crate) fn getpublickey(
    service: &[u8],
    netname: &[u8],
) -> Answer<[u8; frankenlibc_core::rpc::PUBLICKEY_HEX_BYTES]> {
    use frankenlibc_core::rpc::PUBLICKEY_HEX_BYTES;
    type Function = unsafe extern "C" fn(*const c_char, *mut c_char, *mut c_int) -> c_int;
    let Some(address) = module_function(service, "getpublickey") else {
        return Answer::Unavailable(missing_source());
    };
    let mut key = netname.to_vec();
    key.push(0);
    let mut output = [0xffu8; PUBLICKEY_HEX_BYTES + 1];
    // SAFETY: the loaded entry point has the public nss_getpublickey signature.
    let function: Function = unsafe { core::mem::transmute(address) };
    // SAFETY: the thread's errno slot is valid throughout the module call.
    let error = unsafe { crate::errno_abi::__errno_location() };
    // SAFETY: key is a C string and the output holds a full HEXKEYBYTES key
    // plus NUL, as required by the public Secure RPC module ABI.
    let status = unsafe { function(key.as_ptr().cast(), output.as_mut_ptr().cast(), error) };
    // SAFETY: error is this thread's valid errno pointer.
    let error = unsafe { *error };
    match Status::from_raw(status) {
        Status::Success
            if output[PUBLICKEY_HEX_BYTES] == 0
                && output[..PUBLICKEY_HEX_BYTES]
                    .iter()
                    .all(u8::is_ascii_hexdigit) =>
        {
            let mut public = [0; PUBLICKEY_HEX_BYTES];
            public.copy_from_slice(&output[..PUBLICKEY_HEX_BYTES]);
            Answer::Found(public)
        }
        Status::Success => Answer::Unavailable(libc::EINVAL),
        Status::NotFound => Answer::NotFound,
        Status::Unavailable => Answer::Unavailable(error),
        Status::TryAgain => Answer::TryAgain(error),
    }
}

/// Call GNU's four-argument `nss_getsecretkey` ABI. An empty successful
/// result means that the password failed; it must retain NSS SUCCESS status.
pub(crate) fn getsecretkey(
    service: &[u8],
    netname: &[u8],
    password: &[u8],
) -> Answer<frankenlibc_core::rpc::secret::SecretKey> {
    use frankenlibc_core::rpc::{PUBLICKEY_HEX_BYTES, secret::SecretKey};
    type Function =
        unsafe extern "C" fn(*const c_char, *mut c_char, *mut c_char, *mut c_int) -> c_int;
    let Some(address) = module_function(service, "getsecretkey") else {
        return Answer::Unavailable(missing_source());
    };
    let mut name = Vec::new();
    let mut passwd = Vec::new();
    if name.try_reserve_exact(netname.len() + 1).is_err()
        || passwd.try_reserve_exact(password.len() + 1).is_err()
    {
        return Answer::TryAgain(libc::ENOMEM);
    }
    name.extend_from_slice(netname);
    name.push(0);
    passwd.extend_from_slice(password);
    passwd.push(0);
    let mut output = [0xffu8; PUBLICKEY_HEX_BYTES + 1];
    // SAFETY: GNU <nss.h> declares name, output, mutable password, errno in
    // this order. Both strings and the complete fixed-size output are private.
    let function: Function = unsafe { core::mem::transmute(address) };
    // SAFETY: the calling thread owns this writable errno slot.
    let error = unsafe { crate::errno_abi::__errno_location() };
    // SAFETY: all arguments stay live through the call. The full password is
    // passed to modules; only the native files DES backend truncates to eight.
    let status = unsafe {
        function(
            name.as_ptr().cast(),
            output.as_mut_ptr().cast(),
            passwd.as_mut_ptr().cast(),
            error,
        )
    };
    // SAFETY: error remains this thread's valid errno pointer.
    let error = unsafe { *error };
    match Status::from_raw(status) {
        Status::Success if output[0] == 0 => Answer::Found(SecretKey::WrongPassword),
        Status::Success
            if output[PUBLICKEY_HEX_BYTES] == 0
                && output[..PUBLICKEY_HEX_BYTES]
                    .iter()
                    .all(u8::is_ascii_hexdigit) =>
        {
            let mut secret = [0; PUBLICKEY_HEX_BYTES];
            secret.copy_from_slice(&output[..PUBLICKEY_HEX_BYTES]);
            Answer::Found(SecretKey::Key(secret))
        }
        Status::Success => Answer::Unavailable(libc::EINVAL),
        Status::NotFound => Answer::NotFound,
        Status::Unavailable => Answer::Unavailable(error),
        Status::TryAgain => Answer::TryAgain(error),
    }
}

type ByNameFn<T> =
    unsafe extern "C" fn(*const c_char, *mut T, *mut c_char, usize, *mut c_int) -> c_int;
type ByIdFn<T> = unsafe extern "C" fn(u32, *mut T, *mut c_char, usize, *mut c_int) -> c_int;
type GetEntFn<T> = unsafe extern "C" fn(*mut T, *mut c_char, usize, *mut c_int) -> c_int;
type SetEntFn = unsafe extern "C" fn(c_int) -> c_int;
type EndEntFn = unsafe extern "C" fn() -> c_int;

/// Preserve the exact caller-owned account buffer, including its alignment.
/// ERANGE stops a public `_r` call regardless of the configured TRYAGAIN
/// action; only non-reentrant entry points may grow their scratch buffer.
pub(crate) fn account_caller_answer(status: c_int, error: c_int) -> Answer<()> {
    match classify(status, error) {
        Raw::Range => Answer::BufferTooSmall,
        Raw::Status(Status::Success, _) => Answer::Found(()),
        Raw::Status(Status::NotFound, _) => Answer::NotFound,
        Raw::Status(Status::TryAgain, error) => Answer::TryAgain(error),
        Raw::Status(Status::Unavailable, error) => Answer::Unavailable(error),
    }
}

/// Write a native files result without losing the switch's error category.
pub(crate) fn write_account_answer<T>(
    answer: Answer<T>,
    write: impl FnOnce(T) -> c_int,
) -> Answer<()> {
    match answer {
        Answer::Found(entry) => match write(entry) {
            0 => Answer::Found(()),
            libc::ERANGE => Answer::BufferTooSmall,
            error => Answer::Unavailable(error),
        },
        Answer::NotFound => Answer::NotFound,
        Answer::Unavailable(error) => Answer::Unavailable(error),
        Answer::TryAgain(error) => Answer::TryAgain(error),
        Answer::BufferTooSmall => Answer::BufferTooSmall,
    }
}

pub(crate) struct AccountCall {
    pub answer: Answer<()>,
    /// False when no provider was entered, so a held group still occupies
    /// its original caller-buffer layout.
    pub invoked: bool,
}

/// # Safety
/// `function` must select the NSS by-name signature for `T`. The complete
/// `out` object and `buf[..len]` are writable throughout the provider call.
pub(crate) unsafe fn account_by_name_r<T>(
    service: &[u8],
    function: &'static str,
    key: &[u8],
    out: *mut T,
    buf: *mut c_char,
    len: usize,
) -> AccountCall {
    let Some(address) = module_function(service, function) else {
        return AccountCall {
            answer: Answer::Unavailable(missing_source()),
            invoked: false,
        };
    };
    let mut key_c = key.to_vec();
    key_c.push(0);
    // SAFETY: the selected entry point has the caller's specified signature.
    let function: ByNameFn<T> = unsafe { core::mem::transmute(address) };
    // SAFETY: the canonical errno cell belongs to the calling thread.
    let error = unsafe { crate::errno_abi::__errno_location() };
    // SAFETY: the terminated key and caller-owned outputs remain live.
    let status = unsafe { function(key_c.as_ptr().cast(), out, buf, len, error) };
    AccountCall {
        answer: account_caller_answer(status, unsafe { *error }),
        invoked: true,
    }
}

/// # Safety
/// As for `account_by_name_r`, with the NSS uid/gid signature for `T`.
pub(crate) unsafe fn account_by_id_r<T>(
    service: &[u8],
    function: &'static str,
    id: u32,
    out: *mut T,
    buf: *mut c_char,
    len: usize,
) -> AccountCall {
    let Some(address) = module_function(service, function) else {
        return AccountCall {
            answer: Answer::Unavailable(missing_source()),
            invoked: false,
        };
    };
    // SAFETY: the selected entry point has the caller's specified signature.
    let function: ByIdFn<T> = unsafe { core::mem::transmute(address) };
    // SAFETY: the canonical errno cell belongs to the calling thread.
    let error = unsafe { crate::errno_abi::__errno_location() };
    // SAFETY: the complete output and exact buffer stay writable in the call.
    let status = unsafe { function(id, out, buf, len, error) };
    AccountCall {
        answer: account_caller_answer(status, unsafe { *error }),
        invoked: true,
    }
}

/// Publish only the final selected result, after all source actions ran.
///
/// # Safety
/// `result` is writable; `out` contains a provider/native result on SUCCESS.
pub(crate) unsafe fn finish_account_r<T>(
    answer: Answer<()>,
    out: *mut T,
    result: *mut *mut T,
) -> c_int {
    let error = match answer {
        Answer::Found(()) => {
            // SAFETY: callers have validated the complete result pointer slot.
            unsafe { *result = out };
            0
        }
        Answer::NotFound => 0,
        Answer::Unavailable(error) | Answer::TryAgain(error) => error,
        Answer::BufferTooSmall => libc::ERANGE,
    };
    // Account providers share the incoming errno across source transitions;
    // only the public lookup's final status normalizes it. A successful
    // lookup or miss clears errno, including a prior provider's error.
    // SAFETY: this is the calling thread's canonical errno slot.
    unsafe { crate::errno_abi::set_abi_errno(error) };
    error
}

fn call_by_name<T, R>(
    service: &[u8],
    function: &'static str,
    key: &[u8],
    convert: unsafe fn(&T) -> R,
) -> Answer<R> {
    let Some(addr) = module_function(service, function) else {
        return Answer::Unavailable(missing_source());
    };
    let mut key_c = key.to_vec();
    key_c.push(0);
    // SAFETY: the entry point has the documented reentrant by-name signature.
    let f: ByNameFn<T> = unsafe { core::mem::transmute(addr) };
    let mut out = MaybeUninit::<T>::zeroed();
    let out = out.as_mut_ptr();
    with_scratch(
        // SAFETY: key_c is NUL-terminated; out/buf/err are valid for the call.
        |buf, len, err| unsafe { f(key_c.as_ptr().cast(), out, buf, len, err) },
        // SAFETY: called only after SUCCESS, while the scratch buffer is alive.
        || Some(unsafe { convert(&*out) }),
    )
}

fn call_by_id<T, R>(
    service: &[u8],
    function: &'static str,
    id: u32,
    convert: unsafe fn(&T) -> R,
) -> Answer<R> {
    let Some(addr) = module_function(service, function) else {
        return Answer::Unavailable(missing_source());
    };
    // SAFETY: the entry point has the documented reentrant by-id signature.
    let f: ByIdFn<T> = unsafe { core::mem::transmute(addr) };
    let mut out = MaybeUninit::<T>::zeroed();
    let out = out.as_mut_ptr();
    with_scratch(
        // SAFETY: out/buf/err are valid for the call.
        |buf, len, err| unsafe { f(id, out, buf, len, err) },
        // SAFETY: called only after SUCCESS, while the scratch buffer is alive.
        || Some(unsafe { convert(&*out) }),
    )
}

fn call_getent<T, R>(
    service: &[u8],
    function: &'static str,
    convert: unsafe fn(&T) -> R,
) -> Answer<R> {
    let Some(addr) = module_function(service, function) else {
        return Answer::Unavailable(missing_source());
    };
    // SAFETY: the entry point has the documented reentrant getent signature.
    let f: GetEntFn<T> = unsafe { core::mem::transmute(addr) };
    let mut out = MaybeUninit::<T>::zeroed();
    let out = out.as_mut_ptr();
    with_scratch(
        // SAFETY: out/buf/err are valid for the call.
        |buf, len, err| unsafe { f(out, buf, len, err) },
        // SAFETY: called only after SUCCESS, while the scratch buffer is alive.
        || Some(unsafe { convert(&*out) }),
    )
}

/// Call `_nss_<service>_set<db>ent(0)`. A missing module or entry point is an
/// unavailable source.
fn call_setent(service: &[u8], function: &'static str) -> Status {
    let Some(addr) = module_function(service, function) else {
        return Status::Unavailable;
    };
    // SAFETY: setXXent takes the stayopen flag and returns an nss_status.
    let f: SetEntFn = unsafe { core::mem::transmute(addr) };
    // SAFETY: plain call with an int argument.
    Status::from_raw(unsafe { f(0) })
}

fn call_endent(service: &[u8], function: &'static str) {
    if !module_loaded(service) {
        return;
    }
    if let Some(addr) = module_function(service, function) {
        // SAFETY: endXXent takes no arguments and returns an nss_status.
        let f: EndEntFn = unsafe { core::mem::transmute(addr) };
        // SAFETY: plain call.
        let _ = unsafe { f() };
    }
}

pub(crate) fn getpwnam(service: &[u8], name: &[u8]) -> Answer<frankenlibc_core::pwd::Passwd> {
    call_by_name::<libc::passwd, _>(service, "getpwnam_r", name, passwd_from_c)
}

pub(crate) fn getpwuid(service: &[u8], uid: u32) -> Answer<frankenlibc_core::pwd::Passwd> {
    call_by_id::<libc::passwd, _>(service, "getpwuid_r", uid, passwd_from_c)
}

pub(crate) fn getgrnam(service: &[u8], name: &[u8]) -> Answer<frankenlibc_core::grp::Group> {
    call_by_name::<libc::group, _>(service, "getgrnam_r", name, group_from_c)
}

pub(crate) fn getgrgid(service: &[u8], gid: u32) -> Answer<frankenlibc_core::grp::Group> {
    call_by_id::<libc::group, _>(service, "getgrgid_r", gid, group_from_c)
}

pub(crate) fn getspnam(
    service: &[u8],
    name: &[u8],
) -> Answer<frankenlibc_core::pwd::shadow::ShadowEntry> {
    call_by_name::<libc::spwd, _>(service, "getspnam_r", name, shadow_from_c)
}

/// The group merge rule measured on glibc: same name and gid, members
/// appended without de-duplication, the held entry's other fields kept.
pub(crate) fn merge_group(
    held: &mut frankenlibc_core::grp::Group,
    next: frankenlibc_core::grp::Group,
) -> bool {
    if held.gr_name != next.gr_name || held.gr_gid != next.gr_gid {
        return false;
    }
    held.gr_mem.extend(next.gr_mem);
    true
}

// ---------------------------------------------------------------------------
// Enumeration across sources
// ---------------------------------------------------------------------------

/// Each account database has one process-wide public traversal. Reentrant
/// callers own their output, and nonreentrant answer buffers stay per-thread.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntDb {
    Passwd,
    Group,
    Shadow,
    Gshadow,
}

impl EntDb {
    const fn index(self) -> usize {
        match self {
            Self::Passwd => 0,
            Self::Group => 1,
            Self::Shadow => 2,
            Self::Gshadow => 3,
        }
    }

    const fn enumeration(self) -> NetdbDatabase {
        match self {
            Self::Passwd => NetdbDatabase::Passwd,
            Self::Group => NetdbDatabase::Group,
            Self::Shadow => NetdbDatabase::Shadow,
            Self::Gshadow => NetdbDatabase::Gshadow,
        }
    }
}

#[repr(C)]
union AccountEnumerationOutput {
    passwd: MaybeUninit<libc::passwd>,
    group: MaybeUninit<libc::group>,
    shadow: MaybeUninit<libc::spwd>,
    gshadow: MaybeUninit<crate::pwd_abi::Sgrp>,
}

struct AccountEnumerationState {
    buffer: Vec<u8>,
    output: AccountEnumerationOutput,
}

// SAFETY: an owned cache slot belongs to one native thread. Output pointers
// address that owner's leased buffer and never migrate to another slot.
unsafe impl Send for AccountEnumerationState {}

impl AccountEnumerationState {
    const fn new() -> Self {
        Self {
            buffer: Vec::new(),
            output: AccountEnumerationOutput {
                passwd: MaybeUninit::uninit(),
            },
        }
    }

    unsafe fn output(&mut self, database: EntDb) -> *mut c_void {
        // SAFETY: these fields provide storage only; the matching complete C
        // result is written before any caller receives the pointer.
        unsafe {
            match database {
                EntDb::Passwd => self.output.passwd.as_mut_ptr().cast(),
                EntDb::Group => self.output.group.as_mut_ptr().cast(),
                EntDb::Shadow => self.output.shadow.as_mut_ptr().cast(),
                EntDb::Gshadow => self.output.gshadow.as_mut_ptr().cast(),
            }
        }
    }

    fn all() -> [Self; 4] {
        [Self::new(), Self::new(), Self::new(), Self::new()]
    }
}

static ACCOUNT_ENUMERATION_OWNED_TLS: crate::owned_tls_cache::OwnedTlsCache<
    [AccountEnumerationState; 4],
> = crate::owned_tls_cache::OwnedTlsCache::new(AccountEnumerationState::all);

#[cfg(not(feature = "owned-tls-cache"))]
std::thread_local! {
    static ACCOUNT_ENUMERATION: crate::util::TlsHeapCell<
        std::cell::UnsafeCell<[AccountEnumerationState; 4]>,
    > = const { crate::util::TlsHeapCell::new() };
}

fn with_account_enumeration<R>(
    database: EntDb,
    callback: impl FnOnce(&mut AccountEnumerationState) -> R,
) -> R {
    #[cfg(feature = "owned-tls-cache")]
    {
        ACCOUNT_ENUMERATION_OWNED_TLS.with(|states| callback(&mut states[database.index()]))
    }
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        if crate::owned_tls_cache::uses_owned_tls() {
            return ACCOUNT_ENUMERATION_OWNED_TLS
                .with(|states| callback(&mut states[database.index()]));
        }
        ACCOUNT_ENUMERATION.with(|slot| {
            slot.with_init(
                || std::cell::UnsafeCell::new(AccountEnumerationState::all()),
                |cell| {
                    // SAFETY: this short owner-local access cannot run foreign
                    // callbacks, and no state reference escapes it.
                    callback(unsafe { &mut (*cell.get())[database.index()] })
                },
            )
        })
    }
}

struct AccountTraversalState {
    iteration: crate::unistd_abi::NetdbIteration,
}

struct AccountTraversal {
    state: Mutex<AccountTraversalState>,
    // Writes require `state`; atomic reads can detect an outer lease without
    // locking another database and creating a cross-database lock cycle.
    owner: std::sync::atomic::AtomicI32,
    available: std::sync::Condvar,
}

impl AccountTraversal {
    const fn new(database: EntDb) -> Self {
        Self {
            state: Mutex::new(AccountTraversalState {
                iteration: crate::unistd_abi::NetdbIteration::new(database.enumeration()),
            }),
            owner: std::sync::atomic::AtomicI32::new(0),
            available: std::sync::Condvar::new(),
        }
    }
}

static ACCOUNT_TRAVERSALS: [AccountTraversal; 4] = [
    AccountTraversal::new(EntDb::Passwd),
    AccountTraversal::new(EntDb::Group),
    AccountTraversal::new(EntDb::Shadow),
    AccountTraversal::new(EntDb::Gshadow),
];

pub(crate) fn try_lock_account_state<T>(
    mutex: &'static Mutex<T>,
) -> Option<std::sync::MutexGuard<'static, T>> {
    match mutex.try_lock() {
        Ok(guard) => Some(guard),
        Err(std::sync::TryLockError::Poisoned(error)) => Some(error.into_inner()),
        Err(std::sync::TryLockError::WouldBlock) => None,
    }
}

#[cfg(feature = "conformance-testing")]
static FORK_REGISTRY_CONTENTION: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

fn try_lock_registry_for_fork<T>(
    mutex: &'static Mutex<T>,
    _registry_mask: u8,
) -> Option<std::sync::MutexGuard<'static, T>> {
    let guard = try_lock_account_state(mutex);
    #[cfg(feature = "conformance-testing")]
    if guard.is_none() {
        // Observation only: the actual failed acquisition still causes the
        // enclosing all-or-none attempt to release its partial lock set.
        FORK_REGISTRY_CONTENTION.fetch_or(_registry_mask, std::sync::atomic::Ordering::Release);
    }
    guard
}

pub(crate) struct AccountForkGuard {
    _states: [std::sync::MutexGuard<'static, AccountTraversalState>; 4],
    _passwd: crate::pwd_abi::AccountFilesForkGuard,
    _group: crate::grp_abi::GroupFilesForkGuard,
    _config: std::sync::MutexGuard<'static, ConfigCache>,
    _modules: std::sync::MutexGuard<'static, Vec<LoadedModule>>,
    _private_actions: crate::nss_host_compat::NativeActionsForkGuard,
    compat: crate::nss_compat::CompatForkGuard,
    parent_tid: c_int,
}

impl AccountForkGuard {
    pub(crate) fn release_in_parent(self) {
        drop(self);
    }

    pub(crate) fn release_in_child(mut self) {
        use std::sync::atomic::Ordering;
        let child_tid = frankenlibc_core::syscall::sys_gettid();
        // `self._states` keeps every state mutex held throughout these writes.
        for traversal in &ACCOUNT_TRAVERSALS {
            let owner = traversal.owner.load(Ordering::Relaxed);
            if owner == self.parent_tid {
                // A provider that forked keeps its lease on this thread's
                // stack. Nested same-database calls must still reject reentry.
                traversal.owner.store(child_tid, Ordering::Release);
            } else if owner != 0 {
                // The cursor was moved to a vanished thread before clone.
                // Its replacement is already empty; do not wait for that
                // thread or inspect its interrupted provider-local storage.
                traversal.owner.store(0, Ordering::Release);
            }
        }
        self.compat.adopt_in_child();
        // These std mutexes have no owner TID or waiter handoff to adopt.
        drop(self);
    }
}

/// Acquire after loader preparation and before stdio/environment/allocator
/// locks. No provider runs under these mutexes, so an active provider need not
/// finish before fork. Native files mutation is held at a complete record.
pub(crate) fn account_fork_prepare() -> AccountForkGuard {
    let parent_tid = frankenlibc_core::syscall::sys_gettid();
    loop {
        // Files callbacks and public cursor publication have different lock
        // orders. Take all locks or none, without initializing unused stores.
        let guard = (|| {
            Some(AccountForkGuard {
                _states: [
                    try_lock_account_state(&ACCOUNT_TRAVERSALS[0].state)?,
                    try_lock_account_state(&ACCOUNT_TRAVERSALS[1].state)?,
                    try_lock_account_state(&ACCOUNT_TRAVERSALS[2].state)?,
                    try_lock_account_state(&ACCOUNT_TRAVERSALS[3].state)?,
                ],
                _passwd: crate::pwd_abi::try_lock_account_files_for_fork()?,
                _group: crate::grp_abi::try_lock_group_files_for_fork()?,
                _config: try_lock_registry_for_fork(&CONFIG, 1)?,
                _modules: try_lock_registry_for_fork(&MODULES, 2)?,
                _private_actions: crate::nss_host_compat::try_lock_native_actions_for_fork()?,
                compat: crate::nss_compat::try_lock_for_fork(parent_tid)?,
                parent_tid,
            })
        })();
        if let Some(guard) = guard {
            return guard;
        }
        std::thread::yield_now();
    }
}

/// Deterministic conformance gate around the actual configuration mutex.
#[cfg(feature = "conformance-testing")]
pub(crate) fn with_configuration_locked_for_conformance<R>(callback: impl FnOnce() -> R) -> R {
    let _guard = CONFIG.lock().unwrap_or_else(|error| error.into_inner());
    callback()
}

/// Deterministic conformance gate around the actual module-cache mutex.
#[cfg(feature = "conformance-testing")]
pub(crate) fn with_module_cache_locked_for_conformance<R>(callback: impl FnOnce() -> R) -> R {
    let _guard = MODULES.lock().unwrap_or_else(|error| error.into_inner());
    callback()
}

#[cfg(feature = "conformance-testing")]
pub(crate) fn registry_fork_contention_for_conformance(reset: bool) -> u8 {
    use std::sync::atomic::Ordering;
    if reset {
        FORK_REGISTRY_CONTENTION.swap(0, Ordering::AcqRel)
    } else {
        FORK_REGISTRY_CONTENTION.load(Ordering::Acquire)
    }
}

/// Lease the process cursor without holding its mutex across a provider.
/// Other threads wait for that cursor; same-database reentry fails explicitly.
/// Scratch is taken from the calling thread and returned to that thread.
struct AccountIterationLease {
    database: EntDb,
    iteration: crate::unistd_abi::NetdbIteration,
    buffer: Vec<u8>,
}

impl AccountIterationLease {
    fn acquire(database: EntDb) -> Option<Self> {
        use std::sync::atomic::Ordering;
        // SAFETY: the canonical errno cell belongs to this caller.
        let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
        let traversal = &ACCOUNT_TRAVERSALS[database.index()];
        let owner = frankenlibc_core::syscall::sys_gettid();
        let mut state = traversal.state.lock().unwrap_or_else(|e| e.into_inner());
        if traversal.owner.load(Ordering::Relaxed) == owner {
            unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
            return None;
        }
        while traversal.owner.load(Ordering::Relaxed) != 0 {
            // A provider may enter an idle different database, but cannot
            // wait for a thread whose provider may need this outer lease.
            // Inspect owner markers without acquiring other state mutexes.
            if ACCOUNT_TRAVERSALS
                .iter()
                .any(|other| other.owner.load(Ordering::Acquire) == owner)
            {
                unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
                return None;
            }
            state = traversal
                .available
                .wait(state)
                .unwrap_or_else(|e| e.into_inner());
        }
        traversal.owner.store(owner, Ordering::Release);
        let mut lease = Self {
            database,
            iteration: std::mem::replace(
                &mut state.iteration,
                crate::unistd_abi::NetdbIteration::new(database.enumeration()),
            ),
            buffer: Vec::new(),
        };
        drop(state);
        lease.buffer =
            with_account_enumeration(database, |state| std::mem::take(&mut state.buffer));
        // TLS initialization must not replace the errno supplied to a module.
        unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
        Some(lease)
    }
}

impl Drop for AccountIterationLease {
    fn drop(&mut self) {
        // SAFETY: preserve the final provider's errno across storage cleanup.
        let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
        let iteration = std::mem::replace(
            &mut self.iteration,
            crate::unistd_abi::NetdbIteration::new(self.database.enumeration()),
        );
        let buffer = std::mem::take(&mut self.buffer);
        with_account_enumeration(self.database, |state| state.buffer = buffer);
        let traversal = &ACCOUNT_TRAVERSALS[self.database.index()];
        let mut state = traversal.state.lock().unwrap_or_else(|e| e.into_inner());
        state.iteration = iteration;
        traversal
            .owner
            .store(0, std::sync::atomic::Ordering::Release);
        drop(state);
        traversal.available.notify_one();
        unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    }
}

pub(crate) fn account_setent(database: EntDb) {
    let Some(mut lease) = AccountIterationLease::acquire(database) else {
        unsafe { crate::errno_abi::set_abi_errno(libc::EDEADLK) };
        return;
    };
    lease.iteration.rewind(0);
}

pub(crate) fn account_endent(database: EntDb) {
    let Some(mut lease) = AccountIterationLease::acquire(database) else {
        unsafe { crate::errno_abi::set_abi_errno(libc::EDEADLK) };
        return;
    };
    lease.iteration.end();
}

/// # Safety
/// The database matches the C layout of `T`; `output`, `buffer[..capacity]`,
/// and `result` are validated writable caller storage. The result slot was
/// cleared before entering this dispatcher.
pub(crate) unsafe fn account_getent_r<T>(
    database: EntDb,
    output: *mut T,
    buffer: *mut c_char,
    capacity: usize,
    result: *mut *mut T,
) -> c_int {
    let Some(mut lease) = AccountIterationLease::acquire(database) else {
        unsafe { crate::errno_abi::set_abi_errno(libc::EDEADLK) };
        return libc::EDEADLK;
    };
    // SAFETY: the typed output and exact caller buffer survive each callback.
    let status = unsafe { lease.iteration.next_r(output.cast(), buffer, capacity) };
    match Status::from_raw(status) {
        Status::Success => {
            unsafe { *result = output };
            0
        }
        Status::TryAgain => unsafe { *crate::errno_abi::__errno_location() },
        // Unlike keyed lookups, get*ent_r reports ENOENT for EOF while
        // preserving the provider's separate errno value.
        _ => libc::ENOENT,
    }
}

fn account_getent_static<T: Copy>(database: EntDb) -> *mut T {
    let Some(mut lease) = AccountIterationLease::acquire(database) else {
        unsafe { crate::errno_abi::set_abi_errno(libc::EDEADLK) };
        return std::ptr::null_mut();
    };
    let mut output = MaybeUninit::<T>::uninit();
    let mut capacity = lease.buffer.len().max(INITIAL_SCRATCH);
    loop {
        if capacity > lease.buffer.len() {
            let additional = capacity - lease.buffer.len();
            if lease.buffer.try_reserve_exact(additional).is_err() {
                unsafe { crate::errno_abi::set_abi_errno(libc::ENOMEM) };
                return std::ptr::null_mut();
            }
            lease.buffer.resize(capacity, 0);
        }
        // SAFETY: the private wrappers select T's matching database. Neither
        // the output nor leased scratch moves during a provider callback.
        let status = unsafe {
            lease.iteration.next_r(
                output.as_mut_ptr().cast(),
                lease.buffer.as_mut_ptr().cast(),
                capacity,
            )
        };
        if Status::from_raw(status) == Status::Success {
            let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
            // SAFETY: SUCCESS initialized the complete C result.
            let output = unsafe { output.assume_init() };
            drop(lease);
            let result = with_account_enumeration(database, |state| {
                // SAFETY: the wrapper fixes T to the database's C layout.
                // Returning the lease restored the backing allocation; this
                // owner's output slot stays at a stable address.
                unsafe {
                    let result = state.output(database).cast::<T>();
                    result.write(output);
                    result
                }
            });
            unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
            return result;
        }
        if Status::from_raw(status) != Status::TryAgain
            || unsafe { *crate::errno_abi::__errno_location() } != libc::ERANGE
        {
            return std::ptr::null_mut();
        }
        let Some(next) = capacity
            .checked_mul(2)
            .filter(|size| *size <= isize::MAX as usize)
        else {
            unsafe { crate::errno_abi::set_abi_errno(libc::ENOMEM) };
            return std::ptr::null_mut();
        };
        capacity = next;
    }
}

pub(crate) fn account_getpwent() -> *mut libc::passwd {
    account_getent_static::<libc::passwd>(EntDb::Passwd)
}

pub(crate) fn account_getgrent() -> *mut libc::group {
    account_getent_static::<libc::group>(EntDb::Group)
}

pub(crate) fn account_getspent() -> *mut libc::spwd {
    account_getent_static::<libc::spwd>(EntDb::Shadow)
}

pub(crate) fn account_getsgent() -> *mut crate::pwd_abi::Sgrp {
    account_getent_static::<crate::pwd_abi::Sgrp>(EntDb::Gshadow)
}

/// initgroups' module fallback owns scratch independently of public traversal.
pub(crate) fn getgrent(service: &[u8]) -> Answer<frankenlibc_core::grp::Group> {
    call_getent::<libc::group, _>(service, "getgrent_r", group_from_c)
}

// ---------------------------------------------------------------------------
// initgroups
// ---------------------------------------------------------------------------

type InitgroupsDynFn = unsafe extern "C" fn(
    *const c_char,
    u32,
    *mut c_long,
    *mut c_long,
    *mut *mut u32,
    c_long,
    *mut c_int,
) -> c_int;

type MallocFn = unsafe extern "C" fn(usize) -> *mut c_void;
type FreeFn = unsafe extern "C" fn(*mut c_void);

/// The allocator a module's `realloc` of the group array binds to: the host
/// process's global exports in interpose builds, or the owned loader's runtime
/// exports in standalone builds. Never mix the two allocation namespaces.
#[cfg(not(feature = "standalone"))]
fn global_allocator() -> Option<(MallocFn, FreeFn)> {
    let default = libc::RTLD_DEFAULT as usize;
    let malloc = module_dlsym(default, c"malloc");
    let free = module_dlsym(default, c"free");
    if malloc == 0 || free == 0 {
        return None;
    }
    // SAFETY: these exports have the malloc and free ABIs in the same loader
    // namespace used to bind the module's realloc.
    unsafe {
        Some((
            core::mem::transmute::<usize, MallocFn>(malloc),
            core::mem::transmute::<usize, FreeFn>(free),
        ))
    }
}

#[cfg(feature = "standalone")]
fn global_allocator() -> Option<(MallocFn, FreeFn)> {
    // These exact frontends also bind native DSO malloc/realloc/free imports.
    Some((crate::malloc_abi::malloc, crate::malloc_abi::free))
}

/// One module's contribution to a user's supplementary groups: its gids
/// (excluding `base`) and its status. Uses `_nss_<service>_initgroups_dyn`
/// when the module has it, else walks the module's group enumeration.
pub(crate) fn initgroups_segment(
    service: &[u8],
    user: &[u8],
    base: u32,
    current: &[u32],
    limit: c_long,
) -> (Status, Vec<u32>) {
    if let Some(addr) = module_function(service, "initgroups_dyn") {
        return initgroups_dyn(addr, user, base, current, limit);
    }
    initgroups_by_enumeration(service, user, base)
}

fn initgroups_dyn(
    addr: usize,
    user: &[u8],
    base: u32,
    current: &[u32],
    limit: c_long,
) -> (Status, Vec<u32>) {
    let mut error = 0;
    initgroups_dyn_with_error(addr, user, base, current, limit, &mut error)
}

/// Invoke a backend in its own allocation namespace while preserving the
/// provider's errno output. Compat needs that output even when its local
/// prefix makes the complete operation successful.
pub(crate) fn initgroups_dyn_with_error(
    addr: usize,
    user: &[u8],
    base: u32,
    current: &[u32],
    limit: c_long,
    error: &mut c_int,
) -> (Status, Vec<u32>) {
    let Some((malloc, free)) = global_allocator() else {
        return (Status::Unavailable, Vec::new());
    };
    let capacity = current.len().max(1) + 32;
    let capacity = if limit > 0 {
        capacity.min(limit as usize).max(current.len()).max(1)
    } else {
        capacity
    };
    // SAFETY: plain allocation of `capacity` gids from the global allocator,
    // which the module's realloc also uses.
    let array = unsafe { malloc(capacity * std::mem::size_of::<u32>()) }.cast::<u32>();
    if array.is_null() {
        *error = libc::ENOMEM;
        return (Status::TryAgain, Vec::new());
    }
    // SAFETY: `array` holds `capacity` >= current.len() gids.
    unsafe { std::ptr::copy_nonoverlapping(current.as_ptr(), array, current.len()) };
    let mut start: c_long = current.len() as c_long;
    let mut size: c_long = capacity as c_long;
    let mut groups = array;
    let mut user_c = user.to_vec();
    user_c.push(0);
    // SAFETY: the entry point has the documented initgroups_dyn signature;
    // start/size/groups describe a malloc'd array the module may realloc.
    let f: InitgroupsDynFn = unsafe { core::mem::transmute(addr) };
    let status = Status::from_raw(unsafe {
        f(
            user_c.as_ptr().cast(),
            base,
            &mut start,
            &mut size,
            &mut groups,
            limit,
            error,
        )
    });
    let mut segment = Vec::new();
    if !groups.is_null() {
        let end = (start.max(0) as usize).min(size.max(0) as usize);
        for index in current.len()..end {
            // SAFETY: indices below `start` (<= size) are initialized gids.
            segment.push(unsafe { *groups.add(index) });
        }
        // SAFETY: the array came from (and was possibly resized by) the global allocator.
        unsafe { free(groups.cast()) };
    }
    (status, segment)
}

fn initgroups_by_enumeration(service: &[u8], user: &[u8], base: u32) -> (Status, Vec<u32>) {
    if module_function(service, "getgrent_r").is_none() {
        return (Status::Unavailable, Vec::new());
    }
    let status = call_setent(service, "setgrent");
    if status != Status::Success {
        return (status, Vec::new());
    }
    let mut segment = Vec::new();
    while let Answer::Found(group) = getgrent(service) {
        if group.gr_gid != base
            && group.gr_mem.iter().any(|m| m.as_slice() == user)
            && !segment.contains(&group.gr_gid)
        {
            segment.push(group.gr_gid);
        }
    }
    call_endent(service, "endgrent");
    (Status::Success, segment)
}
