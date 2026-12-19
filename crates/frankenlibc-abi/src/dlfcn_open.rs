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
            if !err.forbids_fallback()
                && let Some(declined) = declined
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
    // UCR-33 (bd-fos-ucr-33-xb3): Qualify the prepared closure BEFORE publishing,
    // binding relocations, invoking IFUNC resolvers, or running DT_INIT/DT_INIT_ARRAY.
    let mut effective_flags = flags;
    let mut effective_namespace_id = namespace_id;
    let mut rung15_isolated = false;
    match qualify_dlopen_group(&group, flags, namespace_id, true) {
        ClosureVerdict::Admit => {}
        ClosureVerdict::IsolateRung15 {
            isolated_namespace_id,
        } => {
            effective_flags = (flags & !dlfcn_core::RTLD_GLOBAL) | dlfcn_core::RTLD_LOCAL;
            effective_namespace_id = isolated_namespace_id;
            rung15_isolated = true;
            // If `prepare_group` pinned any resident dependencies from `namespace_id`
            // and we are isolating into a distinct namespace, rebuild the group in
            // `effective_namespace_id` so the isolated adapter gets its own closure
            // with zero cross-namespace resident bindings, then re-verify qualification.
            if effective_namespace_id != namespace_id
                && group.iter().any(|dso| !dso.resident_pins.is_empty())
            {
                let mut root0 = group.swap_remove(0);
                root0.needed.clear();
                root0.needed_by_name.clear();
                root0.resident_pins.clear();
                drop(group);
                group = prepare_group(
                    root0,
                    &context,
                    effective_namespace_id,
                    #[cfg(not(feature = "standalone"))]
                    declined.as_mut().map(|d| &mut d.parsed),
                )?;
                if matches!(
                    qualify_dlopen_group(&group, effective_flags, effective_namespace_id, false),
                    ClosureVerdict::Deny
                ) {
                    *declined = None;
                    return Err(NativeLoadError::ClosureDenied);
                }
            }
        }
        ClosureVerdict::Deny => {
            *declined = None;
            return Err(NativeLoadError::ClosureDenied);
        }
    }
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
            dso.namespace_id == effective_namespace_id && dso.device == device && dso.inode == inode
        }) {
            // Another transaction may have published while file I/O ran.
            // Even if its reopen is rejected, it remains the sole owner.
            *declined = None;
        }
    }
    let result = match publish_group(
        &mut group,
        effective_flags,
        effective_namespace_id,
        rung15_isolated,
    ) {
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

// ---------------------------------------------------------------------------
// Pre-Binding dlopen Closure Qualification, Deny-and-Learn & Rung 1.5 Adapters
// (UCR-33 / bd-fos-ucr-33-xb3)
// ---------------------------------------------------------------------------

const ALLOCATOR_INTERPOSE_SYMBOLS: &[&str] = &[
    "malloc",
    "free",
    "calloc",
    "realloc",
    "posix_memalign",
    "aligned_alloc",
    "memalign",
    "valloc",
    "pvalloc",
    "malloc_usable_size",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DlopenClosureMode {
    Off,
    Strict,
    Reachable,
}

impl DlopenClosureMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Strict => "strict",
            Self::Reachable => "reachable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DlopenAllocatorPolicy {
    Observe,
    Deny,
    IsolateRung15,
}

impl DlopenAllocatorPolicy {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Deny => "deny",
            Self::IsolateRung15 => "isolate_rung15",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DsoPolicyVerdict {
    Admit,
    RequireRung15Isolation,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClosureVerdict {
    Admit,
    IsolateRung15 { isolated_namespace_id: libc::c_long },
    Deny,
}

#[derive(Debug, Default)]
struct ClosureAllowlist {
    strict_entries: Vec<String>,
    reachable_entries: Vec<String>,
    adapter_entries: Vec<String>,
    allocator_exempt: Vec<String>,
}

impl ClosureAllowlist {
    fn parse(contents: &str) -> Self {
        let mut list = Self::default();
        for raw in contents.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(rest) = line.strip_prefix("reachable:") {
                let tok = rest.trim();
                if !tok.is_empty() {
                    list.reachable_entries.push(tok.to_string());
                }
            } else if let Some(rest) = line.strip_prefix("strict:") {
                let tok = rest.trim();
                if !tok.is_empty() {
                    list.strict_entries.push(tok.to_string());
                }
            } else if let Some(rest) = line.strip_prefix("adapter:") {
                let tok = rest.trim();
                if !tok.is_empty() {
                    list.adapter_entries.push(tok.to_string());
                }
            } else if let Some(rest) = line.strip_prefix("allow_allocator_interpose:") {
                let tok = rest.trim();
                if !tok.is_empty() {
                    list.allocator_exempt.push(tok.to_string());
                }
            } else {
                list.strict_entries.push(line.to_string());
            }
        }
        list
    }

    fn matches_any(entries: &[String], path: &Path, soname: Option<&str>) -> bool {
        let full = path.to_string_lossy();
        let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        entries.iter().any(|tok| {
            tok == base || tok == full.as_ref() || soname.is_some_and(|sn| sn == tok.as_str())
        })
    }

    fn permits(&self, mode: DlopenClosureMode, path: &Path, soname: Option<&str>) -> bool {
        if Self::matches_any(&self.strict_entries, path, soname) {
            return true;
        }
        mode == DlopenClosureMode::Reachable
            && Self::matches_any(&self.reachable_entries, path, soname)
    }

    fn permits_adapter(&self, path: &Path, soname: Option<&str>) -> bool {
        Self::matches_any(&self.adapter_entries, path, soname)
    }

    fn exempts_allocator(&self, path: &Path, soname: Option<&str>) -> bool {
        Self::matches_any(&self.allocator_exempt, path, soname)
    }
}

fn detect_prepared_allocator_symbols(dso: &PreparedDso) -> Vec<&'static str> {
    let Some(obj) = dso.object.as_ref() else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for &sym_name in ALLOCATOR_INTERPOSE_SYMBOLS {
        if let Some(sym) = obj.lookup_symbol(sym_name)
            && sym.is_defined()
            && !sym.is_local()
        {
            found.push(sym_name);
        }
    }
    found
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push('?'),
            c => out.push(c),
        }
    }
    out
}

fn append_deny_learn_jsonl(
    log_path: Option<&Path>,
    event: &str,
    mode: DlopenClosureMode,
    dso_name: &str,
    reason: &str,
    allocator_symbols: &[&str],
    adapter_mode: Option<&str>,
) {
    let Some(path) = log_path else {
        return;
    };
    let syms_json = allocator_symbols
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect::<Vec<_>>()
        .join(",");
    let adapter_field = adapter_mode.map_or_else(
        || String::from("null"),
        |m| format!("\"{}\"", json_escape(m)),
    );
    let line = format!(
        "{{\"event\":\"{}\",\"mode\":\"{}\",\"dso\":\"{}\",\"reason\":\"{}\",\"exported_allocator_symbols\":[{}],\"adapter_mode\":{},\"resolvers_run\":0,\"initializers_run\":0}}\n",
        json_escape(event),
        mode.as_str(),
        json_escape(dso_name),
        json_escape(reason),
        syms_json,
        adapter_field
    );
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        use std::io::Write as _;
        let _ = file.write_all(line.as_bytes());
    }
}

/// Pure per-DSO closure qualification decision (no namespace allocation side
/// effects). Real runtime libc aliases are returned before `load_in_namespace`,
/// so disk DSOs reaching this check cannot bypass qualification by spoofing
/// `DT_SONAME = "libc.so.6"`.
#[allow(clippy::too_many_arguments)]
fn evaluate_dlopen_policy(
    mode: DlopenClosureMode,
    alloc_policy: DlopenAllocatorPolicy,
    allowlist: &ClosureAllowlist,
    rung15_opt_in: bool,
    path: &Path,
    soname: Option<&str>,
    exported_allocs: &[&str],
    log_path: Option<&Path>,
) -> DsoPolicyVerdict {
    let dso_label = soname
        .or_else(|| path.file_name().and_then(|n| n.to_str()))
        .unwrap_or("<unnamed>");

    let mut wants_rung15_isolation = false;

    if !exported_allocs.is_empty() {
        append_deny_learn_jsonl(
            log_path,
            "dlopen_allocator_interposition",
            mode,
            dso_label,
            alloc_policy.as_str(),
            exported_allocs,
            None,
        );
        if !allowlist.exempts_allocator(path, soname) {
            match alloc_policy {
                DlopenAllocatorPolicy::Deny => {
                    append_deny_learn_jsonl(
                        log_path,
                        "dlopen_closure_denied",
                        mode,
                        dso_label,
                        "exported_allocator_symbol_denied",
                        exported_allocs,
                        None,
                    );
                    return DsoPolicyVerdict::Deny;
                }
                DlopenAllocatorPolicy::IsolateRung15 => {
                    if mode == DlopenClosureMode::Strict || !rung15_opt_in {
                        append_deny_learn_jsonl(
                            log_path,
                            "dlopen_closure_denied",
                            mode,
                            dso_label,
                            "exported_allocator_symbol_requires_rung15",
                            exported_allocs,
                            None,
                        );
                        return DsoPolicyVerdict::Deny;
                    }
                    wants_rung15_isolation = true;
                }
                DlopenAllocatorPolicy::Observe => {}
            }
        }
    }

    if mode != DlopenClosureMode::Off && !allowlist.permits(mode, path, soname) {
        let adapter_allowed = rung15_opt_in
            && mode == DlopenClosureMode::Reachable
            && (allowlist.permits_adapter(path, soname)
                || std::env::var("FRANKENLIBC_RUNG15_ADAPTER_ALLOW_UNPROFILED")
                    .ok()
                    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true")));
        if adapter_allowed {
            wants_rung15_isolation = true;
        } else {
            let reason = match mode {
                DlopenClosureMode::Strict => "unqualified_dlopen_in_strict_mode",
                DlopenClosureMode::Reachable => "unqualified_dlopen_miss_deny_and_learn",
                DlopenClosureMode::Off => "off",
            };
            append_deny_learn_jsonl(
                log_path,
                "dlopen_closure_denied",
                mode,
                dso_label,
                reason,
                exported_allocs,
                None,
            );
            return DsoPolicyVerdict::Deny;
        }
    }

    if wants_rung15_isolation {
        return DsoPolicyVerdict::RequireRung15Isolation;
    }

    DsoPolicyVerdict::Admit
}

fn qualify_dlopen_group(
    group: &[PreparedDso],
    _flags: c_int,
    namespace_id: libc::c_long,
    allocate_isolated_namespace: bool,
) -> ClosureVerdict {
    let mode = match std::env::var("FRANKENLIBC_CLOSURE_MODE")
        .ok()
        .as_deref()
        .map(str::trim)
    {
        Some("strict") => DlopenClosureMode::Strict,
        Some("reachable") => DlopenClosureMode::Reachable,
        _ => DlopenClosureMode::Off,
    };
    let explicit_alloc_policy = match std::env::var("FRANKENLIBC_ALLOCATOR_INTERPOSE_POLICY")
        .ok()
        .as_deref()
        .map(str::trim)
    {
        Some("deny") => Some(DlopenAllocatorPolicy::Deny),
        Some("isolate") | Some("rung15") | Some("adapt") => {
            Some(DlopenAllocatorPolicy::IsolateRung15)
        }
        Some("observe") | Some("warn") => Some(DlopenAllocatorPolicy::Observe),
        _ => None,
    };
    if mode == DlopenClosureMode::Off && explicit_alloc_policy.is_none() {
        return ClosureVerdict::Admit;
    }

    let alloc_policy = explicit_alloc_policy.unwrap_or(match mode {
        DlopenClosureMode::Strict => DlopenAllocatorPolicy::Deny,
        DlopenClosureMode::Reachable | DlopenClosureMode::Off => DlopenAllocatorPolicy::Observe,
    });
    let rung15_opt_in = std::env::var("FRANKENLIBC_RUNG15_ADAPTER")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        || std::env::var("FRANKENLIBC_CLOSURE_ADAPTER")
            .ok()
            .is_some_and(|v| v.eq_ignore_ascii_case("rung15"));
    let log_path = std::env::var_os("FRANKENLIBC_CLOSURE_DENY_LEARN_LOG")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from);
    let allowlist = match std::env::var("FRANKENLIBC_CLOSURE_ALLOWLIST") {
        Ok(p) if !p.trim().is_empty() => match std::fs::read_to_string(&p) {
            Ok(text) => ClosureAllowlist::parse(&text),
            Err(_) => {
                append_deny_learn_jsonl(
                    log_path.as_deref(),
                    "dlopen_closure_denied",
                    mode,
                    "<allowlist>",
                    "allowlist_missing_or_unreadable",
                    &[],
                    None,
                );
                return ClosureVerdict::Deny;
            }
        },
        _ => ClosureAllowlist::default(),
    };

    let mut isolated_dsos: Vec<(String, Vec<&'static str>)> = Vec::new();
    for dso in group {
        let soname = dso.object.as_ref().and_then(|o| o.soname.as_deref());
        let exported_allocs = detect_prepared_allocator_symbols(dso);
        match evaluate_dlopen_policy(
            mode,
            alloc_policy,
            &allowlist,
            rung15_opt_in,
            &dso.path,
            soname,
            &exported_allocs,
            log_path.as_deref(),
        ) {
            DsoPolicyVerdict::Admit => {}
            DsoPolicyVerdict::Deny => return ClosureVerdict::Deny,
            DsoPolicyVerdict::RequireRung15Isolation => {
                let label = soname
                    .or_else(|| dso.path.file_name().and_then(|n| n.to_str()))
                    .unwrap_or("<unnamed>")
                    .to_string();
                isolated_dsos.push((label, exported_allocs));
            }
        }
    }

    if isolated_dsos.is_empty() {
        return ClosureVerdict::Admit;
    }

    // Allocate AT MOST ONE isolated namespace only after every DSO in the load
    // group has passed qualification; fail closed if the namespace pool is full.
    #[cfg(feature = "standalone")]
    let isolated_namespace_id = if allocate_isolated_namespace {
        let Some(ns) = super::allocate_namespace_id() else {
            append_deny_learn_jsonl(
                log_path.as_deref(),
                "dlopen_closure_denied",
                mode,
                &isolated_dsos[0].0,
                "rung15_namespace_pool_exhausted",
                &isolated_dsos[0].1,
                None,
            );
            return ClosureVerdict::Deny;
        };
        ns
    } else {
        namespace_id
    };
    #[cfg(not(feature = "standalone"))]
    let isolated_namespace_id = {
        let _ = allocate_isolated_namespace;
        namespace_id
    };

    if allocate_isolated_namespace {
        for (label, allocs) in &isolated_dsos {
            append_deny_learn_jsonl(
                log_path.as_deref(),
                "dlopen_rung15_isolated_adapter",
                mode,
                label,
                "opt_in_rung15_isolated_adapter",
                allocs,
                Some("rung15_isolated"),
            );
        }
    }
    ClosureVerdict::IsolateRung15 {
        isolated_namespace_id,
    }
}

#[cfg(test)]
mod closure_qualification_tests {
    use super::*;

    #[test]
    fn strict_vs_reachable_allowlist_and_deny_learn_behavior() {
        let allowlist = ClosureAllowlist::parse(
            "# comment\nlibcore.so\nreachable:libplugin_profiled.so\nadapter:libplugin_adapted.so\n",
        );
        let log_path = std::env::temp_dir().join(format!(
            "frankenlibc_ucr33_dlopen_qual_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&log_path);

        // 1. Profiled reachable plugin passes in reachable mode, refused in strict mode
        let reachable_verdict = evaluate_dlopen_policy(
            DlopenClosureMode::Reachable,
            DlopenAllocatorPolicy::Observe,
            &allowlist,
            false,
            Path::new("/tmp/libplugin_profiled.so"),
            Some("libplugin_profiled.so"),
            &[],
            Some(&log_path),
        );
        assert_eq!(reachable_verdict, DsoPolicyVerdict::Admit);

        let strict_verdict = evaluate_dlopen_policy(
            DlopenClosureMode::Strict,
            DlopenAllocatorPolicy::Deny,
            &allowlist,
            false,
            Path::new("/tmp/libplugin_profiled.so"),
            Some("libplugin_profiled.so"),
            &[],
            Some(&log_path),
        );
        assert_eq!(strict_verdict, DsoPolicyVerdict::Deny);

        // 2. Unqualified plugin denied and learned (even if spoofing DT_SONAME=libc.so.6!)
        let miss_verdict = evaluate_dlopen_policy(
            DlopenClosureMode::Reachable,
            DlopenAllocatorPolicy::Observe,
            &allowlist,
            false,
            Path::new("/tmp/librogue_unqualified.so"),
            Some("librogue_unqualified.so"),
            &[],
            Some(&log_path),
        );
        assert_eq!(miss_verdict, DsoPolicyVerdict::Deny);

        let spoof_verdict = evaluate_dlopen_policy(
            DlopenClosureMode::Strict,
            DlopenAllocatorPolicy::Deny,
            &allowlist,
            false,
            Path::new("/tmp/libspoof.so"),
            Some("libc.so.6"),
            &[],
            Some(&log_path),
        );
        assert_eq!(
            spoof_verdict,
            DsoPolicyVerdict::Deny,
            "spoofing DT_SONAME=libc.so.6 must NOT bypass dlopen closure qualification"
        );

        // 3. Opt-in Rung 1.5 isolated adapter admits adapter-listed plugin in reachable mode
        let adapter_verdict = evaluate_dlopen_policy(
            DlopenClosureMode::Reachable,
            DlopenAllocatorPolicy::Observe,
            &allowlist,
            true,
            Path::new("/tmp/libplugin_adapted.so"),
            Some("libplugin_adapted.so"),
            &[],
            Some(&log_path),
        );
        assert_eq!(adapter_verdict, DsoPolicyVerdict::RequireRung15Isolation);

        // 4. Exported allocator interposer denied under Deny policy even if in allowlist
        let alloc_verdict = evaluate_dlopen_policy(
            DlopenClosureMode::Strict,
            DlopenAllocatorPolicy::Deny,
            &allowlist,
            false,
            Path::new("/tmp/libcore.so"),
            Some("libcore.so"),
            &["malloc", "free"],
            Some(&log_path),
        );
        assert_eq!(alloc_verdict, DsoPolicyVerdict::Deny);

        let log_body = std::fs::read_to_string(&log_path).expect("deny-and-learn log written");
        assert!(log_body.contains("\"event\":\"dlopen_closure_denied\""));
        assert!(log_body.contains("librogue_unqualified.so"));
        assert!(log_body.contains("\"event\":\"dlopen_allocator_interposition\""));
        assert!(log_body.contains("\"malloc\",\"free\""));
        assert!(log_body.contains("\"initializers_run\":0"));
        let _ = std::fs::remove_file(&log_path);
    }
}
