//! Caller-relative native dlopen, using the existing search and group loader.
//!
//! Snapshot immutable search metadata at first load. No reread of a replaced
//! backing file can change the calling object's RPATH/RUNPATH or ORIGIN.
//! A temporary pin retains the caller while file I/O runs without either lock.

use std::ffi::{c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use frankenlibc_membrane::runtime_math::{ApiFamily, MembraneAction};

use super::super as abi;
#[cfg(not(feature = "standalone"))]
use super::RootParseOutcome;
use super::{
    NativeLoadError, NativeReopen, OPERATIONS, PreparedDso, ResidentPin, SearchContext,
    SearchPaths, absolute_path, dlfcn_core, ifunc, initialize, lifecycle, lookup,
    native_dso_id_from_handle, open_file, prepare_file, prepare_group, process_exit, publish_group,
    registry, reopen, reopen_native_soname_in_namespace,
};
use crate::runtime_policy;

#[derive(Clone)]
pub(super) struct Metadata {
    origin: PathBuf,
    search: Arc<SearchPaths>,
    // Empty in the resident metadata; filled from live loader ancestry only
    // in the per-call snapshot. A retired parent's path cannot remain active.
    inherited: Vec<PathBuf>,
}

impl std::fmt::Debug for Metadata {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenMetadata")
            .field("origin", &self.origin)
            .field("inherited", &self.inherited)
            .finish_non_exhaustive()
    }
}

impl Metadata {
    pub(super) fn new(prepared: &PreparedDso) -> Option<Self> {
        Some(Self {
            origin: prepared.path.parent()?.to_owned(),
            search: Arc::clone(&prepared.search),
            inherited: Vec::new(),
        })
    }

    pub(super) fn search_directories_for(
        dsos: &[super::NativeDso],
        id: usize,
    ) -> Vec<(PathBuf, u32)> {
        let context = SearchContext::process();
        if let Some(meta) = Self::snapshot(dsos, id) {
            meta.search.search_directories(&meta.inherited, &context)
        } else {
            SearchPaths::default().search_directories(&[], &context)
        }
    }

    fn snapshot(dsos: &[super::NativeDso], caller: usize) -> Option<Self> {
        let dso = dsos.iter().find(|dso| dso.id == caller)?;
        let mut metadata = dso.open_metadata.clone();
        let mut parent = dso.loader;
        let mut ancestors = Vec::new();
        while let Some(id) = parent {
            let Some(dso) = dsos.iter().find(|dso| dso.id == id) else {
                break;
            };
            if ancestors.contains(&id) || id == caller {
                return None;
            }
            ancestors.push(id);
            parent = dso.loader;
        }
        // Nearest surviving loader's RPATH precedes more distant ancestors.
        // RUNPATH is never inherited. Reopens do not invent a new ancestry.
        for id in ancestors.into_iter().rev() {
            let ancestor = dsos.iter().find(|dso| dso.id == id)?;
            metadata.inherited = ancestor
                .open_metadata
                .search
                .child_rpaths(&metadata.inherited);
        }
        Some(metadata)
    }
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn native_dlopen(_name: *const c_char, _flags: c_int) -> *mut c_void {
    std::arch::naked_asm!("mov rdx, [rsp]", "jmp {entry}", entry = sym entry);
}

#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
unsafe extern "C" fn native_dlopen(_name: *const c_char, _flags: c_int) -> *mut c_void {
    std::arch::naked_asm!("mov x2, x30", "b {entry}", entry = sym entry);
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
unsafe extern "C" fn native_dlopen(name: *const c_char, flags: c_int) -> *mut c_void {
    unsafe { entry(name, flags, 0) }
}

pub(super) fn resolver_address() -> u64 {
    native_dlopen as *const () as usize as u64
}

unsafe extern "C" fn entry(name: *const c_char, flags: c_int, caller_pc: usize) -> *mut c_void {
    // SAFETY: the shared bridge preserves the caller's public dlopen arguments.
    unsafe { dispatch(name, flags, caller_pc, None) }
}

pub(super) unsafe extern "C" fn bound_entry(
    name: *const c_char,
    flags: c_int,
    caller_pc: usize,
    origin: usize,
) -> *mut c_void {
    // SAFETY: a per-object bridge supplies immutable origin, with no new frame.
    unsafe { dispatch(name, flags, caller_pc, Some(origin)) }
}

unsafe fn dispatch(
    name: *const c_char,
    flags: c_int,
    caller_pc: usize,
    origin: Option<usize>,
) -> *mut c_void {
    // Pending IFUNC code is not yet in the registry. Reject before caller
    // classification rather than forwarding its unknown PC into host dlopen.
    if ifunc::active() || process_exit::unloading() {
        abi::set_dlerror(dlfcn_core::ERR_LOADER_BUSY);
        return std::ptr::null_mut();
    }
    let snapshot = {
        let _operation = OPERATIONS.lock();
        let Ok(mut dsos) = registry().lock() else {
            abi::set_dlerror(dlfcn_core::ERR_NOT_FOUND);
            return std::ptr::null_mut();
        };
        let id = lookup::caller_id(&dsos, caller_pc)
            .or_else(|| origin.filter(|id| dsos.iter().any(|dso| dso.id == *id)));
        match id {
            Some(id) => {
                let Some(metadata) = Metadata::snapshot(&dsos, id) else {
                    abi::set_dlerror(dlfcn_core::ERR_NOT_FOUND);
                    return std::ptr::null_mut();
                };
                let Some(dso) = dsos.iter_mut().find(|dso| dso.id == id) else {
                    abi::set_dlerror(dlfcn_core::ERR_NOT_FOUND);
                    return std::ptr::null_mut();
                };
                let Some(pins) = dso.load_pins.checked_add(1) else {
                    abi::set_dlerror(dlfcn_core::ERR_NOT_FOUND);
                    return std::ptr::null_mut();
                };
                dso.load_pins = pins;
                Some((ResidentPin { id }, metadata))
            }
            None => None,
        }
    };
    let Some((_caller_pin, metadata)) = snapshot else {
        // Missing bound provenance is not permission to search relative to
        // the executable or let a host loader reinterpret a native request.
        if origin.is_some() {
            abi::set_dlerror(dlfcn_core::ERR_NOT_FOUND);
            return std::ptr::null_mut();
        }
        return unsafe { abi::dlopen(name, flags) };
    };
    if !dlfcn_core::valid_flags(flags) {
        abi::set_dlerror(dlfcn_core::ERR_INVALID_FLAGS);
        return std::ptr::null_mut();
    }
    // NULL/empty names keep the public main-program-handle contract.
    if name.is_null() {
        return unsafe { abi::dlopen(name, flags) };
    }
    let Some(name_bytes) = (unsafe { abi::bounded_cstr_bytes(name) }) else {
        abi::set_dlerror(dlfcn_core::ERR_NOT_FOUND);
        return std::ptr::null_mut();
    };
    if name_bytes.is_empty() {
        return unsafe { abi::dlopen(name, flags) };
    }
    #[cfg(feature = "standalone")]
    if abi::standalone_is_owned_runtime_soname_bytes(name_bytes) {
        return unsafe { abi::dlopen(name, flags) };
    }
    #[cfg(feature = "standalone")]
    if let Some(startup_handle) = abi::standalone_startup_handle_by_soname(name_bytes) {
        abi::clear_dlerror();
        return startup_handle;
    }
    let (_, decision) = runtime_policy::decide(ApiFamily::Loader, name as usize, 0, false, true, 0);
    let mut declined = None;
    let result = if matches!(decision.action, MembraneAction::Deny) {
        Err(NativeLoadError::NotFound)
    } else {
        load(name_bytes, flags, Some(&metadata), &mut declined)
    };
    let result = match result {
        Ok(handle) => {
            abi::clear_dlerror();
            handle
        }
        Err(err) => {
            abi::set_dlerror(err.as_dlerror());
            // Preserve the interpose policy for a selected host-coupled file.
            // Never repeat native relocation/IFUNC execution or ask the host
            // to reinterpret a bare name relative to this Rust wrapper.
            #[cfg(not(feature = "standalone"))]
            if let Some(declined) = declined
                && let Some(path) = declined.host_path()
            {
                abi::NATIVE_PATHNAME_FALLBACKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let handle = unsafe { abi::host_dlopen_with_error(path.as_ptr(), flags) };
                runtime_policy::observe(ApiFamily::Loader, decision.profile, 12, handle.is_null());
                return handle;
            }
            std::ptr::null_mut()
        }
    };
    runtime_policy::observe(ApiFamily::Loader, decision.profile, 12, result.is_null());
    result
}

/// Retain the exact selected regular file and its parsed root metadata (if any)
/// for fallback classification without re-reading or re-parsing the image.
pub(in crate::dlfcn_abi) struct Declined {
    #[cfg(not(feature = "standalone"))]
    path: PathBuf,
    #[cfg(not(feature = "standalone"))]
    device: u64,
    #[cfg(not(feature = "standalone"))]
    inode: u64,
    #[cfg(not(feature = "standalone"))]
    parsed: RootParseOutcome,
}

#[cfg(not(feature = "standalone"))]
impl Declined {
    pub(in crate::dlfcn_abi) fn device(&self) -> u64 {
        self.device
    }

    pub(in crate::dlfcn_abi) fn inode(&self) -> u64 {
        self.inode
    }

    pub(in crate::dlfcn_abi) fn parsed_host_verdict(&self) -> Option<bool> {
        if ifunc::active() || process_exit::unloading() {
            return Some(false);
        }
        match &self.parsed {
            RootParseOutcome::HostCoupled => Some(true),
            RootParseOutcome::Parsed(object) => Some(super::host_may_load_parsed_object(object)),
            RootParseOutcome::InvalidElf => Some(false),
            RootParseOutcome::NotAttempted => None,
        }
    }

    fn host_path(self) -> Option<std::ffi::CString> {
        use std::os::unix::ffi::OsStrExt;
        if ifunc::active() || process_exit::unloading() {
            return None;
        }
        // A replaced pathname must not bypass a rejected native image or turn
        // the classification read into a blocking FIFO/device read. The host
        // loader still owns its own final pathname open and error handling.
        let (_, device, inode) = open_file(&self.path)?;
        if (device, inode) != (self.device, self.inode) {
            return None;
        }
        let allowed = self.parsed_host_verdict().unwrap_or_else(|| {
            super::host_may_load_declined_object(self.path.as_os_str().as_bytes())
        });
        if !allowed {
            return None;
        }
        std::ffi::CString::new(self.path.as_os_str().as_bytes()).ok()
    }
}

/// Shared native loading path for public and caller-relative entry points.
/// `declined` is populated only for a previously unowned, selected pathname;
/// resident reopen rejection never permits a second host-owned copy. Only the
/// private caller path returns Ok(NULL), for an error-free NOLOAD absence.
pub(super) fn load(
    name: &[u8],
    flags: c_int,
    caller: Option<&Metadata>,
    declined: &mut Option<Declined>,
) -> Result<*mut c_void, NativeLoadError> {
    load_in_namespace(name, flags, caller, declined, 0)
}

pub(super) fn load_in_namespace(
    name: &[u8],
    flags: c_int,
    caller: Option<&Metadata>,
    declined: &mut Option<Declined>,
    namespace_id: libc::c_long,
) -> Result<*mut c_void, NativeLoadError> {
    *declined = None;
    if ifunc::active() || process_exit::unloading() {
        return Err(NativeLoadError::LoaderBusy);
    }
    if name.is_empty() || name.contains(&0) {
        return Err(NativeLoadError::NotFound);
    }
    // Capture at load entry, before relocation resolvers can run user code.
    // GNU passes this same envp through the whole constructor group even if
    // an IFUNC resolver replaces environ before initialization begins.
    let arguments = lifecycle::InitArguments::current();
    if !name.contains(&b'/') {
        match reopen_native_soname_in_namespace(name, flags, namespace_id) {
            NativeReopen::Opened(handle) => return Ok(handle),
            NativeReopen::Rejected => return Err(NativeLoadError::LoaderBusy),
            NativeReopen::Missing => {}
        }
    }
    let context = SearchContext::process();
    let candidates = if let Some(caller) = caller {
        caller
            .search
            .candidates(name, &caller.origin, &caller.inherited, &context)
            .ok_or(NativeLoadError::NotFound)?
    } else {
        let origin = if SearchPaths::requires_origin(name) {
            let executable =
                std::fs::read_link("/proc/self/exe").map_err(|_| NativeLoadError::NotFound)?;
            Some(
                executable
                    .parent()
                    .ok_or(NativeLoadError::NotFound)?
                    .to_owned(),
            )
        } else {
            None
        };
        SearchPaths::default()
            .candidates(
                name,
                origin.as_deref().unwrap_or(Path::new("/")),
                &[],
                &context,
            )
            .ok_or(NativeLoadError::NotFound)?
    };
    let (path, file, device, inode) = candidates
        .into_iter()
        .find_map(|candidate| {
            let path = absolute_path(&candidate)?;
            open_file(&path).map(|(file, device, inode)| (path, file, device, inode))
        })
        .ok_or(NativeLoadError::NotFound)?;
    {
        let _operation = OPERATIONS.lock();
        if process_exit::unloading() {
            return Err(NativeLoadError::LoaderBusy);
        }
        let mut dsos = registry().lock().map_err(|_| NativeLoadError::LoaderBusy)?;
        if let Some(index) = dsos.iter().position(|dso| {
            dso.namespace_id == namespace_id && dso.device == device && dso.inode == inode
        }) {
            let handle = reopen(&mut dsos, index, flags).ok_or(NativeLoadError::LoaderBusy)?;
            let id = dsos[index].id;
            drop(dsos);
            initialize(id, &arguments).ok_or(NativeLoadError::InitFailed)?;
            return Ok(handle);
        }
    }
    #[cfg(not(feature = "standalone"))]
    {
        *declined = Some(Declined {
            path: path.clone(),
            device,
            inode,
            parsed: RootParseOutcome::NotAttempted,
        });
    }
    if caller.is_none() && flags & dlfcn_core::RTLD_NOLOAD != 0 {
        return Err(NativeLoadError::NotFound);
    }
    let root = prepare_file(
        file,
        device,
        inode,
        &path,
        &context,
        #[cfg(not(feature = "standalone"))]
        declined.as_mut().map(|d| &mut d.parsed),
    )?;
    if flags & dlfcn_core::RTLD_NOLOAD != 0 {
        // A valid but absent native object is an error-free NULL result. A
        // host-coupled object must still consult host NOLOAD; it may already
        // be resident in that separate namespace. Never map either here.
        #[cfg(not(feature = "standalone"))]
        if let Some(obj) = root.object.as_ref()
            && super::host_may_load_parsed_object(obj)
        {
            if let Some(declined) = declined.as_mut()
                && let Some(obj) = root.object
            {
                declined.parsed = RootParseOutcome::Parsed(obj);
            }
            return Err(NativeLoadError::NotFound);
        }
        *declined = None;
        return Ok(std::ptr::null_mut());
    }
    // dlopen creates an independent load group. Caller RPATH locates its root
    // but must NOT leak into that new root's transitive dependency search.
    // The new object's own RPATH/RUNPATH still govern ordinary DT_NEEDED.
    let mut group = prepare_group(
        root,
        &context,
        namespace_id,
        #[cfg(not(feature = "standalone"))]
        declined.as_mut().map(|d| &mut d.parsed),
    )?;
    let _operation = OPERATIONS.lock();
    if process_exit::unloading() {
        #[cfg(not(feature = "standalone"))]
        if let Some(declined) = declined.as_mut()
            && let Some(obj) = group.swap_remove(0).object
        {
            declined.parsed = RootParseOutcome::Parsed(obj);
        }
        return Err(NativeLoadError::LoaderBusy);
    }
    if process_exit::install().is_none() {
        #[cfg(not(feature = "standalone"))]
        if let Some(declined) = declined.as_mut()
            && let Some(obj) = group.swap_remove(0).object
        {
            declined.parsed = RootParseOutcome::Parsed(obj);
        }
        return Err(NativeLoadError::LoaderBusy);
    }
    {
        let Ok(dsos) = registry().lock() else {
            #[cfg(not(feature = "standalone"))]
            if let Some(declined) = declined.as_mut()
                && let Some(obj) = group.swap_remove(0).object
            {
                declined.parsed = RootParseOutcome::Parsed(obj);
            }
            return Err(NativeLoadError::LoaderBusy);
        };
        if dsos.iter().any(|dso| {
            dso.namespace_id == namespace_id && dso.device == device && dso.inode == inode
        }) {
            // Another transaction may have published while file I/O ran.
            // Even if its reopen is rejected, it remains the sole owner.
            *declined = None;
        }
    }
    let result = match publish_group(&mut group, flags, namespace_id) {
        Ok(result) => result,
        Err(err) => {
            #[cfg(not(feature = "standalone"))]
            if let Some(declined) = declined.as_mut()
                && let Some(obj) = group.swap_remove(0).object
            {
                declined.parsed = RootParseOutcome::Parsed(obj);
            }
            return Err(err);
        }
    };
    // Publication has selected the sole native owner. Any later failure must
    // not be rescued by publishing a second copy through the host loader.
    *declined = None;
    let id = native_dso_id_from_handle(result).ok_or(NativeLoadError::InitFailed)?;
    initialize(id, &arguments).ok_or(NativeLoadError::InitFailed)?;
    Ok(result)
}
