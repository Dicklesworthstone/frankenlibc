//! Native mmap-backed DSO groups. File I/O happens before the registry lock;
//! mappings and relocation edges are published only after the whole group binds.
//!
//! Native constructors/destructors run outside the registry mutex, under a
//! reentrant operation lock. General-/local-dynamic TLS, GNU2 TLSDESC and eager
//! IFUNC are owned here; initial-exec TLS remains unsupported.
//! No dependency is delegated to the host loader.

use std::cell::RefCell;
#[cfg(not(feature = "standalone"))]
use std::ffi::OsStr;
use std::ffi::{CString, c_int, c_void};
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use frankenlibc_core::dlfcn as dlfcn_core;
use frankenlibc_core::elf::{
    Elf64Rela, ElfLoader, LoadImagePlan, LoadedObject, PltBindingPolicy, ProgramType, SymbolLookup,
};
use frankenlibc_core::syscall as raw_syscall;

#[path = "dlfcn_candidate.rs"]
mod candidate;

#[path = "dlfcn_map_layout.rs"]
mod map_layout;

#[path = "dlfcn_requirements.rs"]
mod requirements;

#[path = "dlfcn_search.rs"]
mod search;
use search::{SearchContext, SearchPaths};

#[path = "dlfcn_lifecycle.rs"]
mod lifecycle;

#[path = "dlfcn_initfirst.rs"]
mod initialization;

#[path = "dlfcn_tls.rs"]
mod tls;

#[cfg(any(feature = "standalone", feature = "conformance-testing"))]
pub(super) fn tls_address(module_id: usize, offset: usize) -> *mut c_void {
    tls::module_address(module_id, offset)
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) unsafe fn initialize_surplus_static_tls_for_new_thread(tp: usize) {
    unsafe { tls::initialize_surplus_static_tls_for_new_thread(tp) };
}

#[path = "dlfcn_thread_exit.rs"]
mod thread_exit;
#[cfg(not(test))]
pub(crate) use thread_exit::{ThreadExitForkGuard, lock_thread_exit_for_fork};
pub(crate) use thread_exit::{
    drain_current as drain_current_thread_tls_destructors, prepare_native_public_tls_destructors,
    register_native_public_tls_destructor,
};

#[path = "dlfcn_ifunc.rs"]
mod ifunc;

#[path = "dlfcn_binding.rs"]
mod binding;

#[path = "dlfcn_lookup.rs"]
mod lookup;

// Public lookup needs the same provider/version policy (both standalone
// lookup and interpose compat-only filtering) without using the private
// bridges that preserve a native DSO caller's return PC.
pub(super) fn runtime_export(name: &str, version: Option<&str>) -> Option<Option<u64>> {
    lookup::runtime_export(name, version)
}

#[cfg(feature = "standalone")]
pub(super) unsafe fn resolve_native_caller_next(
    caller: usize,
    name: *const std::ffi::c_char,
    version: Option<*const std::ffi::c_char>,
) -> Option<Option<*mut c_void>> {
    unsafe { lookup::native_caller_next(caller, name, version) }
}

#[path = "dlfcn_open.rs"]
mod open;

#[path = "dlfcn_unique.rs"]
mod unique;

#[path = "dlfcn_versions.rs"]
mod versions;

#[path = "dlfcn_cxa.rs"]
mod cxa;

#[path = "dlfcn_process_exit.rs"]
mod process_exit;

#[path = "dlfcn_info.rs"]
mod introspection;
pub(crate) use introspection::query as query_object_info;
pub(super) use introspection::resolver_address as info_resolver_address;
#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) use introspection::standalone_main_tls_block;
#[cfg(feature = "standalone")]
pub(super) use introspection::standalone_main_tls_info;

#[path = "dlfcn_find_object.rs"]
mod find_object;
pub(crate) use find_object::query as find_native_object;

#[path = "dlfcn_inspection.rs"]
mod inspection;
#[cfg(feature = "standalone")]
pub(crate) use inspection::DlFindObject;
pub(super) use inspection::address_info as native_address_info;
pub(crate) use inspection::address_info_extra as native_address_info_extra;
pub(crate) use inspection::find_object as native_find_object;

#[path = "dlfcn_phdr.rs"]
mod phdr;
pub(super) use phdr::iterate as iterate_phdr;

#[path = "dlfcn_unwind.rs"]
mod unwind;

// Lock order: operation lock -> registry. The operation lock is recursive for
// same-thread constructor/finalizer reentry; other threads cannot observe a
// partially initialized object. No registry guard crosses a user callback.
// Native clones can inherit compiler TLS, and their first creation can change
// the allocator's fast owner key. Always use the kernel TID for this lock.
static OPERATIONS: crate::util::AbiReentrantMutex<(), true> =
    crate::util::AbiReentrantMutex::new_kernel_tid(());

/// Serialize the loader before the fork wrappers acquire stdio, environment,
/// arena and allocator locks. A fork from a constructor/finalizer adds one
/// recursion level while preserving its outer operation in both processes.
pub(crate) struct NativeForkGuard {
    parent_tid: usize,
    _guard: crate::util::AbiReentrantMutexGuard<'static, (), true>,
}

pub(crate) fn fork_prepare() -> NativeForkGuard {
    let guard = OPERATIONS.lock();
    NativeForkGuard {
        parent_tid: crate::util::AbiReentrantMutex::<(), true>::current_owner_tid(),
        _guard: guard,
    }
}

impl NativeForkGuard {
    /// Repair ownership before any child-side runtime repair can reenter the
    /// loader. Repeating the adoption in release_in_child is harmless.
    ///
    /// # Safety
    /// Only the freshly forked child may call this, before another thread
    /// exists. This guard was acquired by the surviving forking thread.
    pub(crate) unsafe fn adopt_in_child(&self) {
        // SAFETY: the wrapper guarantees the fresh-child preconditions.
        unsafe { OPERATIONS.adopt_in_fork_child(self.parent_tid) };
    }

    pub(crate) fn release_in_parent(self) {}

    pub(crate) fn release_in_child(self) {
        // SAFETY: only the fork wrappers' pid==0 branches call this method.
        unsafe { self.adopt_in_child() };
    }
}

// All accesses occur under OPERATIONS. Nested dlclose calls update reference
// counts, but only the outer collector runs finalizers and retires mappings.
static COLLECTING: AtomicBool = AtomicBool::new(false);
struct CollectionGuard;
impl Drop for CollectionGuard {
    fn drop(&mut self) {
        COLLECTING.store(false, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InitState {
    Pending,
    Running,
    Live,
}

const HANDLE_TAG: usize = 0x4d;
const HANDLE_MASK: usize = 0xff;
const MAX_GROUP_OBJECTS: usize = 256;
const DF_1_NODELETE: u64 = 0x8;
const DF_1_INITFIRST: u64 = 0x20;
const DF_1_NOOPEN: u64 = 0x40;
const DF_1_PIE: u64 = 0x0800_0000;

#[derive(Debug)]
struct Mapping {
    base: usize,
    len: usize,
}

impl Mapping {
    fn allocate(object: &LoadedObject, image: &LoadImagePlan) -> Option<Self> {
        let layout = map_layout::Reservation::new(
            image.image_len,
            image.low_vaddr,
            object
                .program_headers
                .iter()
                .filter(|header| header.is_load())
                .map(|header| (header.p_vaddr, header.p_offset, header.p_align)),
        )?;
        // Reserve inaccessible address space first. A larger PT_LOAD alignment
        // is obtained entirely inside this fresh reservation, never by replacing
        // another mapping. Excess prefix/suffix pages are returned to the OS.
        let base = unsafe {
            raw_syscall::sys_mmap(
                std::ptr::null_mut(),
                layout.reserve_len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        }
        .ok()?;
        let mut mapping = Self {
            base: base as usize,
            len: layout.reserve_len,
        };
        let placement = layout.place(mapping.base)?;
        if placement.prefix != 0 {
            // SAFETY: the checked placement partitions our owned reservation
            // into page-aligned, non-overlapping ranges. After each successful
            // unmap, update the guard BEFORE the next fallible operation.
            unsafe { raw_syscall::sys_munmap(mapping.base as *mut u8, placement.prefix) }.ok()?;
            mapping.base = placement.base;
            mapping.len -= placement.prefix;
        }
        if placement.suffix != 0 {
            let end = mapping.base.checked_add(layout.image_len)?;
            unsafe { raw_syscall::sys_munmap(end as *mut u8, placement.suffix) }.ok()?;
            mapping.len = layout.image_len;
        }
        // SAFETY: this guard now owns exactly the retained image. No executable
        // permission is granted while copying/relocating; protect_object still
        // installs segment permissions, inaccessible holes and final RELRO.
        unsafe {
            raw_syscall::sys_mprotect(
                mapping.base as *mut u8,
                mapping.len,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        }
        .ok()?;
        Some(mapping)
    }

    /// Convert an ELF virtual address to an offset in this owned mapping.
    /// The mapping start and ELF load bias differ for nonzero-low images.
    fn offset(&self, object: &LoadedObject, vaddr: u64) -> Option<usize> {
        let address = usize::try_from(object.base.checked_add(vaddr)?).ok()?;
        address.checked_sub(self.base)
    }

    fn range(
        &self,
        object: &LoadedObject,
        vaddr: u64,
        size: usize,
    ) -> Option<std::ops::Range<usize>> {
        let start = self.offset(object, vaddr)?;
        let end = start.checked_add(size)?;
        (end <= self.len).then_some(start..end)
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: this guard exclusively owns this complete anonymous mapping.
        // It is dropped on rollback or after the last reachable loader root
        // disappears. As with dlclose generally, callers must stop executing
        // code from an object before releasing their last handle to it.
        let _ = unsafe { raw_syscall::sys_munmap(self.base as *mut u8, self.len) };
    }
}

#[derive(Debug)]
struct NativeDso {
    id: usize,
    /// Dynamic linker namespace (`0 = LM_ID_BASE`, `1..16 = dlmopen` secondary namespaces).
    namespace_id: libc::c_long,
    device: u64,
    inode: u64,
    // Keep the opened inode alive even after unlink/replacement of the path.
    _file: File,
    // dladdr strings must outlive a lookup and retain the requested pathname.
    name: CString,
    info: introspection::Metadata,
    open_metadata: open::Metadata,
    references: usize,
    // In-flight dependency staging retains mappings without inventing public
    // dlopen references that a concurrent dlclose could consume.
    load_pins: usize,
    nodelete: bool,
    // Consumed once by the publication group's constructor scheduler.
    initialize_first: bool,
    global: bool,
    // Global visibility is ordered by promotion, not original mapping time.
    global_rank: usize,
    // Rung 1.5 isolated adapters must never be promoted to global scope on reopen.
    rung15_isolated: bool,
    symbolic: bool,
    // Original DT_NEEDED loader parent, never changed by later scope joins.
    // Non-owning ID: it may retire before this DSO and is never reused.
    loader: Option<usize>,
    // Caller-relative lookup memberships, not owning lifetime edges.
    lookup_scopes: Vec<lookup::LocalScope>,
    lookup_bridges: lookup::BoundCalls,
    // DT_NEEDED order is the lookup scope; relocation-only providers are
    // lifetime edges, not additional members of a handle's lookup scope.
    needed: Vec<usize>,
    needed_by_name: Vec<(String, usize)>,
    dependencies: Vec<usize>,
    // Rust drops fields in declaration order: unregister unwind tables while
    // their bytes are still mapped, on both rollback and ordinary retirement.
    unwind: unwind::Frames,
    mapping: Mapping,
    phdrs: phdr::Headers,
    object: LoadedObject,
    versions: versions::Table,
    callbacks: lifecycle::Callbacks,
    tls: Option<Arc<tls::Module>>,
    tls_relocations: Vec<Elf64Rela>,
    tls_descriptors: tls::Descriptors,
    thread_exit_pins: usize,
    state: InitState,
    initialized_at: usize,
    retiring: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dependency {
    Prepared(usize),
    Resident(usize),
}

// A prepared transaction owns these guards until publication or rollback.
// Releasing the last staging pin must collect a provider whose final public
// handle was closed during file I/O, including after a failed consumer load.
struct ResidentPin {
    id: usize,
}

impl Drop for ResidentPin {
    fn drop(&mut self) {
        let _operation = OPERATIONS.lock();
        let Ok(mut dsos) = registry().lock() else {
            return;
        };
        if let Some(dso) = dsos.iter_mut().find(|dso| dso.id == self.id) {
            let Some(pins) = dso.load_pins.checked_sub(1) else {
                return;
            };
            dso.load_pins = pins;
        }
        drop(dsos);
        // Process teardown owns its own finalization order. Otherwise this
        // may invoke callbacks, so neither registry nor file I/O is held.
        if !process_exit::unloading() {
            let _ = collect_unreachable();
        }
    }
}

struct PreparedDso {
    file: File,
    device: u64,
    inode: u64,
    bytes: Vec<u8>,
    object: Option<LoadedObject>,
    image: LoadImagePlan,
    flags: u64,
    needed: Vec<Dependency>,
    needed_by_name: Vec<(String, Dependency)>,
    resident_pins: Vec<ResidentPin>,
    path: PathBuf,
    search: Arc<SearchPaths>,
    inherited_rpaths: Vec<PathBuf>,
    lifecycle: lifecycle::Layout,
}

static NATIVE_DSOS: OnceLock<Mutex<Vec<NativeDso>>> = OnceLock::new();
// The standalone public __tls_get_addr accepts both startup DTV IDs and
// native dlopen IDs. Keep these namespaces disjoint, including future loads.
#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const FIRST_NATIVE_ID: usize = frankenlibc_core::pthread::thread::MAX_STATIC_TLS_MODULES + 1;
#[cfg(not(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
const FIRST_NATIVE_ID: usize = 1;
static NEXT_ID: AtomicUsize = AtomicUsize::new(FIRST_NATIVE_ID);
#[cfg(feature = "standalone")]
static NEXT_NAMESPACE_ID: AtomicUsize = AtomicUsize::new(1);
#[cfg(feature = "standalone")]
const MAX_NATIVE_NAMESPACES: libc::c_long = 16;

#[cfg(feature = "standalone")]
pub(super) fn allocate_namespace_id() -> Option<libc::c_long> {
    let mut cur = NEXT_NAMESPACE_ID.load(Ordering::Acquire);
    while (cur as libc::c_long) < MAX_NATIVE_NAMESPACES {
        match NEXT_NAMESPACE_ID.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(cur as libc::c_long),
            Err(actual) => cur = actual,
        }
    }
    None
}

#[cfg(feature = "standalone")]
pub(super) fn namespace_is_valid(lmid: libc::c_long) -> bool {
    lmid == 0
        || (lmid > 0
            && lmid < MAX_NATIVE_NAMESPACES
            && (lmid as usize) < NEXT_NAMESPACE_ID.load(Ordering::Acquire))
}

fn registry() -> &'static Mutex<Vec<NativeDso>> {
    NATIVE_DSOS.get_or_init(|| Mutex::new(Vec::new()))
}

fn handle(id: usize) -> *mut c_void {
    ((id << 8) | HANDLE_TAG) as *mut c_void
}

pub(super) fn native_dso_id_from_handle(handle: *mut c_void) -> Option<usize> {
    let value = handle as usize;
    (value & HANDLE_MASK == HANDLE_TAG).then_some(value >> 8)
}

#[doc(hidden)]
pub fn native_dso_handle_for_tests(handle: *mut c_void) -> bool {
    let Some(id) = native_dso_id_from_handle(handle) else {
        return false;
    };
    let _operation = OPERATIONS.lock();
    registry()
        .lock()
        .map(|dsos| dsos.iter().any(|dso| dso.id == id))
        .unwrap_or(false)
}

fn next_id() -> Option<usize> {
    NEXT_ID
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| {
            (id <= (usize::MAX >> 8)).then_some(id + 1)
        })
        .ok()
}

fn absolute_path(path: &Path) -> Option<PathBuf> {
    if path.is_absolute() {
        Some(path.to_owned())
    } else {
        Some(std::env::current_dir().ok()?.join(path))
    }
}

fn open_file(path: &Path) -> Option<(File, u64, u64)> {
    // A FIFO must not block before its type can be checked. Never perform this
    // open, or the subsequent read/parse, while holding the loader registry.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    if candidate::incompatible(&file) {
        // Continue search only for an unowned, incompatible object. A resident
        // image remains authoritative even if its backing inode was modified;
        // the ordinary reopen/pin paths below still enforce its lifetime state.
        // The positional header read above holds neither loader lock.
        let _operation = OPERATIONS.lock();
        let dsos = registry().lock().ok()?;
        if !dsos
            .iter()
            .any(|dso| dso.device == metadata.dev() && dso.inode == metadata.ino())
        {
            return None;
        }
    }
    Some((file, metadata.dev(), metadata.ino()))
}

// Read runtime metadata rather than section headers: stripped objects retain
// their load restrictions. Reject ambiguous/truncated dynamic segments before
// mapping, TLS allocation, IFUNC execution, or constructor side effects.
fn dynamic_flags(bytes: &[u8], object: &LoadedObject) -> Result<u64, NativeLoadError> {
    let invalid = NativeLoadError::InvalidElf;
    let mut headers = object
        .program_headers
        .iter()
        .filter(|header| header.p_type == ProgramType::Dynamic);
    let Some(header) = headers.next() else {
        return Ok(0);
    };
    if headers.next().is_some() || header.p_filesz > header.p_memsz {
        return Err(invalid);
    }
    if !object.program_headers.iter().any(|load| {
        if !load.is_load() {
            return false;
        }
        let Some(delta) = header.p_vaddr.checked_sub(load.p_vaddr) else {
            return false;
        };
        load.p_offset.checked_add(delta) == Some(header.p_offset)
            && delta
                .checked_add(header.p_filesz)
                .is_some_and(|end| end <= load.p_filesz)
    }) {
        return Err(invalid);
    }
    let offset = usize::try_from(header.p_offset).map_err(|_| invalid)?;
    let size = usize::try_from(header.p_filesz).map_err(|_| invalid)?;
    let segment = bytes
        .get(offset..offset.checked_add(size).ok_or(invalid)?)
        .ok_or(invalid)?;
    let (entries, trailing) = segment.as_chunks::<16>();
    if !trailing.is_empty() {
        return Err(invalid);
    }
    let mut flags = None;
    for entry in entries {
        let tag = i64::from_le_bytes(entry[..8].try_into().map_err(|_| invalid)?);
        let value = u64::from_le_bytes(entry[8..].try_into().map_err(|_| invalid)?);
        if tag == 0 {
            return Ok(flags.unwrap_or(0));
        }
        if let Some(reason) = requirements::unsupported(tag, value) {
            return Err(NativeLoadError::UnsupportedRequirement(reason));
        }
        if tag == requirements::DT_FLAGS_1 {
            if flags.is_some_and(|old| old != value) {
                return Err(invalid);
            }
            flags = Some(value);
        }
    }
    Err(invalid)
}

#[cfg(not(feature = "standalone"))]
#[allow(clippy::large_enum_variant)]
pub(super) enum RootParseOutcome {
    NotAttempted,
    InvalidElf,
    HostCoupled,
    Parsed(LoadedObject),
}

#[cfg(not(feature = "standalone"))]
struct ParsedOnDrop<'a> {
    slot: Option<&'a mut RootParseOutcome>,
    object: Option<LoadedObject>,
}

#[cfg(not(feature = "standalone"))]
impl Drop for ParsedOnDrop<'_> {
    fn drop(&mut self) {
        if let (Some(slot), Some(object)) = (self.slot.take(), self.object.take()) {
            *slot = RootParseOutcome::Parsed(object);
        }
    }
}

#[cfg(not(feature = "standalone"))]
fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> bool {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        match file.read_at(buf, offset) {
            Ok(0) => return false,
            Ok(n) => {
                buf = &mut buf[n..];
                offset = match offset.checked_add(n as u64) {
                    Some(next) => next,
                    None => return false,
                };
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    true
}

#[cfg(not(feature = "standalone"))]
fn vaddr_to_file_offset_raw(phdrs: &[u8], vaddr: u64, size: u64) -> Option<u64> {
    let mut resolved = None;
    for ph in phdrs.as_chunks::<56>().0 {
        let p_type = u32::from_le_bytes(ph[0..4].try_into().ok()?);
        if p_type != 1 {
            continue;
        }
        let p_offset = u64::from_le_bytes(ph[8..16].try_into().ok()?);
        let p_vaddr = u64::from_le_bytes(ph[16..24].try_into().ok()?);
        let p_filesz = u64::from_le_bytes(ph[32..40].try_into().ok()?);
        let delta = match vaddr.checked_sub(p_vaddr) {
            Some(d) if d < p_filesz => d,
            _ => continue,
        };
        if delta.checked_add(size)? > p_filesz {
            continue;
        }
        let file_off = p_offset.checked_add(delta)?;
        if let Some(prev) = resolved
            && prev != file_off
        {
            return None;
        }
        resolved = Some(file_off);
    }
    resolved
}

/// Fast positional check for normal glibc-linked shared objects whose
/// `PT_DYNAMIC` `DT_NEEDED` table names a library in `HOST_RUNTIME_SONAMES`.
/// Avoids reading multi-megabyte `.text`/`.rodata` sections and parsing tens of
/// thousands of symbols/relocations when the native loader will immediately
/// decline the object and hand it to host `dlopen`.
#[cfg(not(feature = "standalone"))]
fn file_needs_host_runtime(file: &File) -> bool {
    const NATIVE_MACHINE: u16 = if cfg!(target_arch = "x86_64") {
        62
    } else if cfg!(target_arch = "aarch64") {
        183
    } else {
        0
    };
    let mut hdr = [0u8; 64];
    if !read_exact_at(file, &mut hdr, 0) {
        return false;
    }
    if &hdr[..7] != b"\x7fELF\x02\x01\x01"
        || hdr[16..18] != [3, 0]
        || u16::from_le_bytes([hdr[18], hdr[19]]) != NATIVE_MACHINE
        || hdr[20..24] != [1, 0, 0, 0]
    {
        return false;
    }
    let e_phoff = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
    let e_phentsize = u16::from_le_bytes([hdr[54], hdr[55]]);
    let e_phnum = u16::from_le_bytes([hdr[56], hdr[57]]) as usize;
    if e_phentsize != 56 || e_phnum == 0 || e_phnum > 64 {
        return false;
    }
    let mut phdrs_buf = [0u8; 56 * 64];
    let phdrs = &mut phdrs_buf[..56 * e_phnum];
    if !read_exact_at(file, phdrs, e_phoff) {
        return false;
    }
    let mut dyn_phdr = None;
    for ph in phdrs.as_chunks::<56>().0 {
        let p_type = u32::from_le_bytes(ph[0..4].try_into().unwrap());
        if p_type == 2 {
            if dyn_phdr.is_some() {
                return false;
            }
            let p_offset = u64::from_le_bytes(ph[8..16].try_into().unwrap());
            let p_vaddr = u64::from_le_bytes(ph[16..24].try_into().unwrap());
            let p_filesz = u64::from_le_bytes(ph[32..40].try_into().unwrap());
            let p_memsz = u64::from_le_bytes(ph[40..48].try_into().unwrap());
            dyn_phdr = Some((p_offset, p_vaddr, p_filesz, p_memsz));
        }
    }
    let Some((dyn_offset, dyn_vaddr, dyn_filesz, dyn_memsz)) = dyn_phdr else {
        return false;
    };
    if dyn_filesz > dyn_memsz
        || dyn_filesz == 0
        || dyn_filesz % 16 != 0
        || dyn_filesz > 8192
        || vaddr_to_file_offset_raw(phdrs, dyn_vaddr, dyn_filesz) != Some(dyn_offset)
    {
        return false;
    }
    let mut dyn_buf = [0u8; 8192];
    let dyn_slice = &mut dyn_buf[..dyn_filesz as usize];
    if !read_exact_at(file, dyn_slice, dyn_offset) {
        return false;
    }
    let mut strtab_vaddr = None;
    let mut strsz = None;
    let mut needed = [0u64; 32];
    let mut needed_len = 0usize;
    let mut terminated = false;
    for entry in dyn_slice.as_chunks::<16>().0 {
        let tag = i64::from_le_bytes(entry[..8].try_into().unwrap());
        let val = u64::from_le_bytes(entry[8..].try_into().unwrap());
        if tag == 0 {
            terminated = true;
            break;
        }
        match tag {
            1 => {
                if needed_len >= needed.len() {
                    return false;
                }
                needed[needed_len] = val;
                needed_len += 1;
            }
            5 => {
                if strtab_vaddr.replace(val).is_some_and(|prev| prev != val) {
                    return false;
                }
            }
            10 => {
                if strsz.replace(val).is_some_and(|prev| prev != val) {
                    return false;
                }
            }
            17 => return false,
            18 if val != 0 => return false,
            _ => {}
        }
    }
    if !terminated || needed_len == 0 {
        return false;
    }
    let (Some(strtab_vaddr), Some(strsz)) = (strtab_vaddr, strsz) else {
        return false;
    };
    if strsz == 0 {
        return false;
    }
    let Some(strtab_offset) = vaddr_to_file_offset_raw(phdrs, strtab_vaddr, strsz) else {
        return false;
    };
    for &off in &needed[..needed_len] {
        if off >= strsz {
            return false;
        }
        let max_read = (strsz - off).min(32) as usize;
        let mut name_buf = [0u8; 32];
        let Some(read_off) = strtab_offset.checked_add(off) else {
            return false;
        };
        if !read_exact_at(file, &mut name_buf[..max_read], read_off) {
            return false;
        }
        let Some(nul) = name_buf[..max_read].iter().position(|&b| b == 0) else {
            continue;
        };
        if let Ok(name) = std::str::from_utf8(&name_buf[..nul])
            && HOST_RUNTIME_SONAMES.contains(&name)
        {
            return true;
        }
    }
    false
}

/// Categorized native loader failure, mapping to static zero-allocation
/// `dlerror()` diagnostics without compromising reentrancy or owned-TLS safety.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::dlfcn_abi) enum NativeLoadError {
    NotFound,
    InvalidElf,
    UnsupportedRequirement(&'static core::ffi::CStr),
    NoOpenOrPie,
    UnsupportedTls,
    MissingDependency,
    VersionMismatch,
    RelocationFailed,
    TlsRelocationFailed,
    InitFailed,
    LoaderBusy,
    ClosureDenied,
}

impl NativeLoadError {
    // A native group refusal is final even when another dependency makes
    // its root eligible for ordinary interpose fallback.
    #[cfg(not(feature = "standalone"))]
    pub(in crate::dlfcn_abi) fn forbids_fallback(self) -> bool {
        matches!(self, Self::ClosureDenied | Self::UnsupportedRequirement(_))
    }

    pub(in crate::dlfcn_abi) const fn as_dlerror(self) -> &'static [u8] {
        match self {
            Self::NotFound => dlfcn_core::ERR_NOT_FOUND,
            Self::InvalidElf => dlfcn_core::ERR_INVALID_ELF,
            Self::UnsupportedRequirement(reason) => reason.to_bytes_with_nul(),
            Self::NoOpenOrPie => dlfcn_core::ERR_NOOPEN_OR_PIE,
            Self::UnsupportedTls => dlfcn_core::ERR_UNSUPPORTED_TLS,
            Self::MissingDependency => dlfcn_core::ERR_MISSING_DEPENDENCY,
            Self::VersionMismatch => dlfcn_core::ERR_VERSION_MISMATCH,
            Self::RelocationFailed => dlfcn_core::ERR_RELOCATION_FAILED,
            Self::TlsRelocationFailed => dlfcn_core::ERR_TLS_RELOCATION_FAILED,
            Self::InitFailed => dlfcn_core::ERR_INIT_FAILED,
            Self::LoaderBusy => dlfcn_core::ERR_LOADER_BUSY,
            Self::ClosureDenied => b"closure qualification denied\0",
        }
    }
}

fn prepare_file(
    mut file: File,
    device: u64,
    inode: u64,
    requested_path: &Path,
    context: &SearchContext,
    #[cfg(not(feature = "standalone"))] parsed_out: Option<&mut RootParseOutcome>,
) -> Result<PreparedDso, NativeLoadError> {
    #[cfg(not(feature = "standalone"))]
    let mut parsed_out = parsed_out;
    #[cfg(not(feature = "standalone"))]
    if let Some(slot) = parsed_out.as_deref_mut() {
        *slot = RootParseOutcome::InvalidElf;
    }
    #[cfg(not(feature = "standalone"))]
    if file_needs_host_runtime(&file) {
        if let Some(slot) = parsed_out {
            *slot = RootParseOutcome::HostCoupled;
        }
        return Err(NativeLoadError::MissingDependency);
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|_| NativeLoadError::NotFound)?;
    let loader = ElfLoader::new(0);
    let object = loader
        .parse(&bytes)
        .map_err(|_| NativeLoadError::InvalidElf)?;
    #[cfg(not(feature = "standalone"))]
    let mut parsed_guard = ParsedOnDrop {
        slot: parsed_out,
        object: Some(object),
    };
    #[cfg(not(feature = "standalone"))]
    let object_ref = parsed_guard.object.as_ref().unwrap();
    #[cfg(feature = "standalone")]
    let object_ref = &object;
    #[cfg(not(feature = "standalone"))]
    if object_ref
        .needed_libraries
        .iter()
        .any(|needed| HOST_RUNTIME_SONAMES.contains(&needed.as_str()))
    {
        return Err(NativeLoadError::MissingDependency);
    }
    // The metadata reader alone does not reject unsupported ELF header versions.
    if !candidate::versions_supported(&bytes) {
        return Err(NativeLoadError::InvalidElf);
    }
    // ET_EXEC cannot be safely relocated as an ordinary shared library.
    if bytes.get(16..18) != Some([3, 0].as_slice()) {
        return Err(NativeLoadError::InvalidElf);
    }
    tls::validate(object_ref, &bytes)?;
    let flags = dynamic_flags(&bytes, object_ref)?;
    // PIE also has ET_DYN, but is not a dlopen-able shared library. NOOPEN
    // applies to dependencies as well as the explicitly requested root.
    if flags & (DF_1_NOOPEN | DF_1_PIE) != 0 {
        return Err(NativeLoadError::NoOpenOrPie);
    }
    let lifecycle =
        lifecycle::Layout::parse(&bytes, object_ref).ok_or(NativeLoadError::InvalidElf)?;
    let image = loader
        .plan_load_image(&bytes, object_ref)
        .map_err(|_| NativeLoadError::InvalidElf)?;
    if image.image_len == 0 {
        return Err(NativeLoadError::InvalidElf);
    }
    // $ORIGIN follows the name used to load this object, not the symlink
    // target. Identity still comes from the retained descriptor. Callers make
    // the requested pathname absolute before opening, so a later chdir cannot
    // rebase its relative directory while parsing or staging dependencies.
    let path = requested_path.to_owned();
    let search = Arc::new(
        SearchPaths::parse(
            &bytes,
            object_ref,
            path.parent().ok_or(NativeLoadError::InvalidElf)?,
            context,
        )
        .ok_or(NativeLoadError::InvalidElf)?,
    );
    #[cfg(not(feature = "standalone"))]
    let object = parsed_guard.object.take().unwrap();
    Ok(PreparedDso {
        file,
        device,
        inode,
        bytes,
        object: Some(object),
        image,
        flags,
        needed: Vec::new(),
        needed_by_name: Vec::new(),
        resident_pins: Vec::new(),
        path,
        search,
        inherited_rpaths: Vec::new(),
        lifecycle,
    })
}

// Match the resident link map BEFORE filesystem search. A loaded SONAME (or
// an established DT_NEEDED alias) remains usable after rename/unlink or package
// replacement. For path aliases, an opened inode can identify the same image.
// Some(None) means absent; None means the transaction cannot safely continue.
fn pin_resident_dependency(
    name: &str,
    identity: Option<(u64, u64)>,
    namespace_id: libc::c_long,
) -> Option<Option<ResidentPin>> {
    let _operation = OPERATIONS.lock();
    if process_exit::unloading() {
        return None;
    }
    let mut dsos = registry().lock().ok()?;
    let index = dsos.iter().position(|dso| {
        if dso.retiring || dso.namespace_id != namespace_id {
            return false;
        }
        if let Some((device, inode)) = identity {
            return dso.device == device && dso.inode == inode;
        }
        dso.object.soname.as_deref() == Some(name)
            || dsos.iter().any(|consumer| {
                !consumer.retiring
                    && consumer.namespace_id == namespace_id
                    && consumer
                        .needed_by_name
                        .iter()
                        .any(|(alias, id)| alias == name && *id == dso.id)
            })
    });
    let Some(index) = index else {
        return Some(None);
    };
    let dso = &mut dsos[index];
    dso.load_pins = dso.load_pins.checked_add(1)?;
    Some(Some(ResidentPin { id: dso.id }))
}

#[cfg(not(feature = "standalone"))]
struct GroupRootOnDrop<'a> {
    slot: Option<&'a mut RootParseOutcome>,
    group: Vec<PreparedDso>,
}

#[cfg(not(feature = "standalone"))]
impl Drop for GroupRootOnDrop<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take()
            && !self.group.is_empty()
            && let Some(object) = self.group.swap_remove(0).object
        {
            *slot = RootParseOutcome::Parsed(object);
        }
    }
}

fn prepare_group(
    root: PreparedDso,
    context: &SearchContext,
    namespace_id: libc::c_long,
    #[cfg(not(feature = "standalone"))] parsed_out: Option<&mut RootParseOutcome>,
) -> Result<Vec<PreparedDso>, NativeLoadError> {
    #[cfg(not(feature = "standalone"))]
    let mut group_guard = GroupRootOnDrop {
        slot: parsed_out,
        group: vec![root],
    };
    #[cfg(not(feature = "standalone"))]
    let group = &mut group_guard.group;
    #[cfg(feature = "standalone")]
    let mut group = vec![root];
    let mut cursor = 0;
    while cursor < group.len() {
        let names = group[cursor]
            .object
            .as_ref()
            .ok_or(NativeLoadError::InvalidElf)?
            .needed_libraries
            .clone();
        let mut needed = Vec::new();
        let mut needed_by_name = Vec::new();
        for name in names {
            // Standalone processes own standard libc runtime SONAMEs (libc, libm,
            // libpthread, libdl, librt, libresolv, ld-linux) and already map
            // startup DT_NEEDED DSOs; never re-mmap them from disk.
            #[cfg(feature = "standalone")]
            if super::standalone_is_owned_runtime_soname(&name)
                || super::standalone_phdr_has_soname(&name)
            {
                continue;
            }
            if !name.as_bytes().contains(&b'/') {
                if let Some(pin) = pin_resident_dependency(&name, None, namespace_id)
                    .ok_or(NativeLoadError::LoaderBusy)?
                {
                    let dependency = Dependency::Resident(pin.id);
                    group[cursor].resident_pins.push(pin);
                    if !needed.contains(&dependency) {
                        needed.push(dependency);
                    }
                    needed_by_name.push((name, dependency));
                    continue;
                }
                if let Some(index) = group.iter().position(|dso| {
                    dso.object.as_ref().and_then(|obj| obj.soname.as_deref()) == Some(name.as_str())
                }) {
                    let dependency = Dependency::Prepared(index);
                    if !needed.contains(&dependency) {
                        needed.push(dependency);
                    }
                    needed_by_name.push((name, dependency));
                    continue;
                }
            }
            let parent = &group[cursor];
            let candidates = parent
                .search
                .candidates(
                    name.as_bytes(),
                    parent
                        .path
                        .parent()
                        .ok_or(NativeLoadError::MissingDependency)?,
                    &parent.inherited_rpaths,
                    context,
                )
                .ok_or(NativeLoadError::MissingDependency)?;
            let inherited = parent.search.child_rpaths(&parent.inherited_rpaths);
            let (path, file, device, inode) = candidates
                .into_iter()
                .find_map(|path| {
                    let path = absolute_path(&path)?;
                    open_file(&path).map(|(file, device, inode)| (path, file, device, inode))
                })
                .ok_or(NativeLoadError::MissingDependency)?;
            if let Some(pin) = pin_resident_dependency(&name, Some((device, inode)), namespace_id)
                .ok_or(NativeLoadError::LoaderBusy)?
            {
                let dependency = Dependency::Resident(pin.id);
                group[cursor].resident_pins.push(pin);
                if !needed.contains(&dependency) {
                    needed.push(dependency);
                }
                needed_by_name.push((name, dependency));
                continue;
            }
            let index = if let Some(index) = group
                .iter()
                .position(|dso| dso.device == device && dso.inode == inode)
            {
                index
            } else {
                if group.len() == MAX_GROUP_OBJECTS {
                    return Err(NativeLoadError::MissingDependency);
                }
                let mut dso = prepare_file(
                    file,
                    device,
                    inode,
                    &path,
                    context,
                    #[cfg(not(feature = "standalone"))]
                    None,
                )?;
                dso.inherited_rpaths = inherited;
                group.push(dso);
                group.len() - 1
            };
            let dependency = Dependency::Prepared(index);
            if !needed.contains(&dependency) {
                needed.push(dependency);
            }
            needed_by_name.push((name, dependency));
        }
        group[cursor].needed = needed;
        group[cursor].needed_by_name = needed_by_name;
        cursor += 1;
    }
    #[cfg(not(feature = "standalone"))]
    {
        group_guard.slot = None;
        Ok(std::mem::take(&mut group_guard.group))
    }
    #[cfg(feature = "standalone")]
    Ok(group)
}

fn find<'a>(
    resident: &'a [NativeDso],
    pending: &'a [NativeDso],
    id: usize,
) -> Option<&'a NativeDso> {
    resident.iter().chain(pending).find(|dso| dso.id == id)
}

fn lookup_order(resident: &[NativeDso], pending: &[NativeDso], root: usize) -> Vec<usize> {
    // dlsym(handle) searches breadth-first, not depth-first. Mark on insertion
    // so diamonds and dependency cycles neither duplicate nor reorder entries.
    let mut order = vec![root];
    let mut cursor = 0;
    while cursor < order.len() {
        if let Some(dso) = find(resident, pending, order[cursor]) {
            for &dependency in &dso.needed {
                if !order.contains(&dependency) {
                    order.push(dependency);
                }
            }
        }
        cursor += 1;
    }
    order
}

// Must be called with the registry locked. No additional lock or callback
// is involved, so relocation, TLS and IFUNC see one consistent global order
// scoped strictly to `namespace_id`.
fn global_scope_order(dsos: &[NativeDso], namespace_id: libc::c_long) -> Vec<usize> {
    let mut globals = dsos
        .iter()
        .filter(|dso| dso.global && !dso.retiring && dso.namespace_id == namespace_id)
        .map(|dso| (dso.global_rank, dso.id))
        .collect::<Vec<_>>();
    globals.sort_unstable();
    globals.into_iter().map(|(_, id)| id).collect()
}

fn promote_global(dsos: &mut [NativeDso], root: usize) {
    let namespace_id = dsos
        .iter()
        .find(|dso| dso.id == root)
        .map_or(0, |dso| dso.namespace_id);
    // A LOCAL object can predate every GLOBAL object. Promoting it appends
    // its BFS dependency closure; it must not jump ahead of existing globals.
    let mut order = global_scope_order(dsos, namespace_id);
    for id in lookup_order(dsos, &[], root) {
        if !order.contains(&id) {
            order.push(id);
        }
    }
    // Compact ranks after unload. Ranks are bounded by resident count, so
    // repeated opens cannot overflow a process-lifetime sequence counter.
    for (rank, id) in order.into_iter().enumerate() {
        if let Some(dso) = dsos
            .iter_mut()
            .find(|dso| dso.id == id && !dso.retiring && dso.namespace_id == namespace_id)
        {
            dso.global = true;
            dso.global_rank = rank;
        }
    }
}

fn reopen(dsos: &mut [NativeDso], index: usize, flags: c_int) -> Option<*mut c_void> {
    // Resurrection during a finalization batch is deliberately rejected. Its
    // dependency closure is pinned for callbacks, but is no longer admissible
    // for new consumers. Never return a soon-to-be-unmapped successful handle.
    if dsos[index].retiring {
        return None;
    }
    let references = dsos[index].references.checked_add(1)?;
    let id = dsos[index].id;
    dsos[index].references = references;
    dsos[index].nodelete |= flags & dlfcn_core::RTLD_NODELETE != 0;
    // Reopening a dependency gives it an independent local scope if its
    // original load-group root later retires. DEEPBIND cannot be added by reopen.
    lookup::attach_scope(dsos, id, false);
    if flags & dlfcn_core::RTLD_GLOBAL != 0 && !dsos[index].rung15_isolated {
        promote_global(dsos, id);
    }
    Some(handle(id))
}

fn map_object(
    prepared: &mut PreparedDso,
    id: usize,
    namespace_id: libc::c_long,
    needed: Vec<usize>,
    needed_by_name: Vec<(String, usize)>,
) -> Option<NativeDso> {
    let file = prepared.file.try_clone().ok()?;
    let len = prepared.image.image_len;
    let mapping = Mapping::allocate(prepared.object.as_ref()?, &prepared.image)?;
    let base = mapping.base as *mut u8;
    // SAFETY: the fresh anonymous mapping has exactly `len` writable zero-filled
    // bytes and is disjoint from `prepared.bytes`. Copy each PT_LOAD segment's
    // file range straight into the mapping (eliminating an intermediate Vec copy)
    // while leaving BSS zero-filled; the guard unmaps on every error path.
    let dst = unsafe { core::slice::from_raw_parts_mut(base, len) };
    for segment in &prepared.image.segments {
        if !segment.file_range.is_empty() {
            let src = prepared.bytes.get(segment.file_range.clone())?;
            let dst_start = segment.memory_range.start;
            let dst_end = dst_start.checked_add(src.len())?;
            dst.get_mut(dst_start..dst_end)?.copy_from_slice(src);
        }
    }
    let bias = (mapping.base as u64).checked_sub(prepared.image.low_vaddr)?;
    // Rebase the already-parsed ELF object in place instead of re-parsing the
    // entire ELF file a second time.
    prepared.object.as_mut()?.rebase(bias).ok()?;
    let object_ref = prepared.object.as_ref()?;
    let symbolic = binding::symbolic(&prepared.bytes, object_ref)?;
    let versions = versions::Table::parse(&prepared.bytes, object_ref)?;
    let phdrs = phdr::Headers::new(object_ref)?;
    let name = CString::new(prepared.path.as_os_str().as_bytes()).ok()?;
    let info = introspection::Metadata::new(id, object_ref, &name, &prepared.bytes)?;
    let open_metadata = open::Metadata::new(prepared)?;
    // Commit ownership only after every fallible step succeeds, then release
    // the raw file byte buffer immediately to keep peak RSS bounded.
    let mut object = prepared.object.take()?;
    let tls_relocations = tls::take_relocations(&mut object);
    prepared.bytes = Vec::new();
    Some(NativeDso {
        id,
        namespace_id,
        device: prepared.device,
        inode: prepared.inode,
        _file: file,
        name,
        info,
        open_metadata,
        references: 0,
        load_pins: 0,
        nodelete: prepared.flags & DF_1_NODELETE != 0,
        initialize_first: prepared.flags & DF_1_INITFIRST != 0,
        global: false,
        global_rank: 0,
        rung15_isolated: false,
        symbolic,
        loader: None,
        lookup_scopes: Vec::new(),
        lookup_bridges: lookup::BoundCalls::new(id),
        dependencies: needed.clone(),
        needed,
        needed_by_name,
        unwind: unwind::Frames::default(),
        mapping,
        phdrs,
        object,
        versions,
        callbacks: lifecycle::Callbacks::default(),
        tls: None,
        tls_relocations,
        tls_descriptors: tls::Descriptors::default(),
        thread_exit_pins: 0,
        state: InitState::Pending,
        initialized_at: 0,
        retiring: false,
    })
}

fn protect_object(dso: &NativeDso, image: &LoadImagePlan, apply_relro: bool) -> Option<()> {
    // Anonymous gaps between PT_LOAD segments must not remain writable.
    // SAFETY: this guard owns the entire page-aligned anonymous mapping.
    unsafe {
        raw_syscall::sys_mprotect(
            dso.mapping.base as *mut u8,
            dso.mapping.len,
            libc::PROT_NONE,
        )
    }
    .ok()?;
    for segment in &image.segments {
        if segment.memory_size == 0 || segment.map_size == 0 {
            continue;
        }
        let offset = usize::try_from(segment.map_addr.checked_sub(image.low_vaddr)?).ok()?;
        let len = usize::try_from(segment.map_size).ok()?;
        if offset.checked_add(len)? > dso.mapping.len {
            return None;
        }
        if !apply_relro
            && segment.prot & (libc::PROT_WRITE | libc::PROT_EXEC)
                == (libc::PROT_WRITE | libc::PROT_EXEC)
        {
            return None;
        }
        let address = dso.mapping.base.checked_add(offset)? as *mut u8;
        // SAFETY: checked range inside this mapping; page alignment and flags
        // come from the validated materialized PT_LOAD image.
        unsafe { raw_syscall::sys_mprotect(address, len, segment.prot) }.ok()?;
    }
    if apply_relro && let Some(range) = &image.relro_range {
        let pages = map_layout::relro_pages(range, dso.mapping.len)?;
        if !pages.is_empty() {
            let address = dso.mapping.base.checked_add(pages.start)? as *mut u8;
            // SAFETY: the checked page interval excludes a partial trailing
            // page, which can also contain the object's writable data.
            unsafe { raw_syscall::sys_mprotect(address, pages.len(), libc::PROT_READ) }.ok()?;
        }
    }
    Some(())
}

struct Resolver<'a> {
    scope: Vec<&'a NativeDso>,
    before_process_len: usize,
    providers: RefCell<Vec<usize>>,
    // None only for empty-scope runtime builtin lookup. Native definition
    // selection shares one transaction across ordinary, TLS and IFUNC passes.
    unique: Option<&'a unique::Transaction>,
}

impl SymbolLookup for Resolver<'_> {
    fn lookup(&self, name: &str) -> Option<u64> {
        self.lookup_versioned(name, None)
    }

    fn lookup_versioned(&self, name: &str, version: Option<&str>) -> Option<u64> {
        if name == "__tls_get_addr" {
            return tls::resolver_address(version);
        }
        if name == "__cxa_thread_atexit_impl" {
            return thread_exit::resolver_address(version);
        }
        if matches!(
            name,
            "__cxa_atexit" | "__cxa_finalize" | "__register_atfork"
        ) {
            return cxa::resolver_address(name, version);
        }
        if matches!(name, "exit" | "_Exit" | "_exit" | "quick_exit") {
            return process_exit::resolver_address(name, version);
        }
        for dso in &self.scope {
            if let Some(symbol) = dso.versions.lookup(
                &dso.object,
                name,
                version,
                versions::Lookup::Relocation { hidden: false },
            ) {
                // All IFUNC references belong to the explicit late pass.
                if symbol.is_tls() || symbol.is_ifunc() {
                    return None;
                }
                let definition = self.unique?.select(dso, symbol)?;
                let address = definition.address()?;
                let mut providers = self.providers.borrow_mut();
                if !providers.contains(&definition.provider) {
                    providers.push(definition.provider);
                }
                return Some(address);
            }
        }
        if matches!(name, "dlinfo" | "dladdr1") {
            return introspection::resolver_address(name, version);
        }
        if version.is_some_and(|name| !super::version_supported(name.as_bytes())) {
            return None;
        }
        if matches!(name, "dlopen" | "dlsym" | "dlvsym") {
            return lookup::resolver_address(name, version);
        }
        let address = super::resolve_exported_symbol(name.as_bytes());
        (!address.is_null()).then_some(address as u64)
    }
}

fn publish_group(
    group: &mut [PreparedDso],
    flags: c_int,
    namespace_id: libc::c_long,
    rung15_isolated: bool,
) -> Result<*mut c_void, NativeLoadError> {
    // Rollback must release the registry mutex (scoped inside
    // `publish_group_inner`) before dropping pending registrations, whose
    // runtime may allocate/free its private unwind bookkeeping.
    let mut pending = Vec::new();
    let result = publish_group_inner(group, flags, namespace_id, rung15_isolated, &mut pending);
    #[cfg(not(feature = "standalone"))]
    if result.is_err()
        && !group.is_empty()
        && group[0].object.is_none()
        && let Some(pos) = pending
            .iter()
            .position(|dso| dso.device == group[0].device && dso.inode == group[0].inode)
    {
        group[0].object = Some(pending.swap_remove(pos).object);
    }
    result
}

fn publish_group_inner(
    group: &mut [PreparedDso],
    flags: c_int,
    namespace_id: libc::c_long,
    rung15_isolated: bool,
    pending: &mut Vec<NativeDso>,
) -> Result<*mut c_void, NativeLoadError> {
    let mut dsos = registry().lock().map_err(|_| NativeLoadError::LoaderBusy)?;
    // Another opener may have completed while this transaction read its files.
    if let Some(index) = dsos.iter().position(|dso| {
        dso.namespace_id == namespace_id
            && dso.device == group[0].device
            && dso.inode == group[0].inode
    }) {
        return reopen(&mut dsos, index, flags).ok_or(NativeLoadError::LoaderBusy);
    }

    // Reuse resident identities, and do not restage the dependencies of an
    // already-loaded object (its original image, not today's file, owns them).
    let mut ids = vec![None; group.len()];
    let mut visit = vec![0];
    let mut new_indexes = Vec::new();
    let mut cursor = 0;
    while cursor < visit.len() {
        let index = visit[cursor];
        if ids[index].is_none() {
            let prepared = &group[index];
            if let Some(dso) = dsos.iter().find(|dso| {
                dso.namespace_id == namespace_id
                    && dso.device == prepared.device
                    && dso.inode == prepared.inode
            }) {
                if dso.retiring {
                    return Err(NativeLoadError::LoaderBusy);
                }
                ids[index] = Some(dso.id);
            } else {
                ids[index] = Some(next_id().ok_or(NativeLoadError::LoaderBusy)?);
                new_indexes.push(index);
                visit.extend(
                    prepared
                        .needed
                        .iter()
                        .filter_map(|dependency| match dependency {
                            Dependency::Prepared(index) => Some(*index),
                            Dependency::Resident(_) => None,
                        }),
                );
            }
        }
        cursor += 1;
    }

    // Prepared edges address this transaction; resident edges address the
    // original link map and are kept alive by the group's staging guards.
    let dependency_id = |dependency: Dependency| -> Option<usize> {
        match dependency {
            Dependency::Prepared(index) => ids.get(index).copied().flatten(),
            Dependency::Resident(id) => dsos
                .iter()
                .find(|dso| dso.id == id && !dso.retiring)
                .map(|dso| dso.id),
        }
    };
    let root = ids[0].ok_or(NativeLoadError::InvalidElf)?;
    for &index in &new_indexes {
        let needed = group[index]
            .needed
            .iter()
            .map(|&dependency| dependency_id(dependency))
            .collect::<Option<Vec<_>>>()
            .ok_or(NativeLoadError::MissingDependency)?;
        let needed_by_name = group[index]
            .needed_by_name
            .iter()
            .map(|(name, dependency)| Some((name.clone(), dependency_id(*dependency)?)))
            .collect::<Option<Vec<_>>>()
            .ok_or(NativeLoadError::MissingDependency)?;
        let mut mapped = map_object(
            &mut group[index],
            ids[index].ok_or(NativeLoadError::InvalidElf)?,
            namespace_id,
            needed,
            needed_by_name,
        )
        .ok_or(NativeLoadError::InvalidElf)?;
        mapped.rung15_isolated = rung15_isolated;
        pending.push(mapped);
    }
    // Version requirements are a dependency contract, not merely a filter on
    // symbols that happen to be relocated. Validate against the named direct
    // provider's ORIGINAL image before any resolver, initializer or publication.
    for dso in pending.iter() {
        let provider_requirements = &dso.versions.requirements;
        for requirement in provider_requirements {
            #[cfg(feature = "standalone")]
            if super::standalone_is_owned_runtime_soname(&requirement.library) {
                if requirement.versions.iter().all(|req| {
                    req.weak || super::standalone_runtime_version_supported(req.name.as_bytes())
                }) {
                    continue;
                }
                return Err(NativeLoadError::VersionMismatch);
            }
            #[cfg(feature = "standalone")]
            {
                let required_versions: Vec<&str> = requirement
                    .versions
                    .iter()
                    .filter(|req| !req.weak)
                    .map(|req| req.name.as_str())
                    .collect();
                if let Some(satisfied) = super::standalone_phdr_satisfies_verneed(
                    &requirement.library,
                    &required_versions,
                ) {
                    if satisfied {
                        continue;
                    }
                    return Err(NativeLoadError::VersionMismatch);
                }
            }
            let provider_id = dso
                .needed_by_name
                .iter()
                .find(|(name, _)| name == &requirement.library)
                .map(|(_, id)| *id)
                .or_else(|| {
                    dso.needed.iter().copied().find(|&id| {
                        find(&dsos, pending, id).is_some_and(|provider| {
                            provider.object.soname.as_deref() == Some(requirement.library.as_str())
                        })
                    })
                })
                .ok_or(NativeLoadError::VersionMismatch)?;
            if !find(&dsos, pending, provider_id)
                .ok_or(NativeLoadError::VersionMismatch)?
                .versions
                .satisfies(requirement)
            {
                return Err(NativeLoadError::VersionMismatch);
            }
        }
    }
    // A failed load must not reserve a process-lifetime unique name or pin a
    // resident provider. All binding passes share unpublished first selections.
    let unique = unique::Transaction::new();
    let direct = binding::prepare(&dsos, pending, root, flags, &unique)
        .ok_or(NativeLoadError::RelocationFailed)?;
    let indirect = ifunc::prepare(&dsos, pending, root, flags, &unique)
        .ok_or(NativeLoadError::RelocationFailed)?;
    // Every member is mapped before the first relocation. Forward references,
    // siblings and cycles therefore resolve without publishing partial DSOs.
    let mut edges = Vec::new();
    for (dso, plan) in pending.iter().zip(&direct) {
        let mut split = binding::split_scope(&dsos, pending, root, dso, flags)
            .ok_or(NativeLoadError::RelocationFailed)?;
        let before_process_len = split.before_process.len();
        split.before_process.extend(split.after_process);
        let resolver = Resolver {
            scope: split.before_process,
            before_process_len,
            providers: RefCell::new(Vec::new()),
            unique: Some(&unique),
        };
        // SAFETY: all pending mappings remain uniquely owned by this
        // transaction, are disjoint and writable, and no callback is invoked.
        let memory = unsafe {
            core::slice::from_raw_parts_mut(dso.mapping.base as *mut u8, dso.mapping.len)
        };
        let image_vaddr = (dso.mapping.base as u64)
            .checked_sub(dso.object.base)
            .ok_or(NativeLoadError::RelocationFailed)?;
        let ok = ElfLoader::new(dso.object.base)
            .with_image_vaddr(image_vaddr)
            .apply_relocations_checked(&dso.object, memory, &resolver, PltBindingPolicy::Eager);
        if !ok {
            return Err(NativeLoadError::RelocationFailed);
        }
        binding::apply(plan, memory, &resolver).ok_or(NativeLoadError::RelocationFailed)?;
        tls::relocate(dso, memory, &resolver).ok_or(NativeLoadError::TlsRelocationFailed)?;
        edges.push(resolver.providers.into_inner());
    }
    // Apply `R_X86_64_COPY` relocations in a second pass after every pending
    // object's direct/relative relocations have initialized provider data.
    for (dso, plan) in pending.iter().zip(&direct) {
        if !plan.has_copies() {
            continue;
        }
        binding::apply_copies(plan, dso.mapping.base, dso.mapping.len)
            .ok_or(NativeLoadError::RelocationFailed)?;
    }
    for (dso, providers) in pending.iter_mut().zip(edges) {
        for provider in providers {
            if provider != dso.id && !dso.dependencies.contains(&provider) {
                dso.dependencies.push(provider);
            }
        }
        dso.tls = tls::Module::capture(dso).ok_or(NativeLoadError::TlsRelocationFailed)?;
    }
    if indirect.iter().any(|plan| !plan.is_empty()) {
        for (dso, &index) in pending.iter().zip(&new_indexes) {
            protect_object(dso, &group[index].image, false)
                .ok_or(NativeLoadError::RelocationFailed)?;
        }
        let order = ifunc::execution_order(&dsos, pending, root);
        let context = ifunc::Context::new(&dsos, pending);
        // OPERATIONS stays held. Recursive load/lookup/close is rejected while
        // resolving, so residents cannot disappear while their addresses are
        // in use. The pending transaction is never exposed as a live handle.
        drop(dsos);
        let edges =
            ifunc::execute(context, &indirect, &order).ok_or(NativeLoadError::RelocationFailed)?;
        dsos = registry().lock().map_err(|_| NativeLoadError::LoaderBusy)?;
        for (dso, providers) in pending.iter_mut().zip(edges) {
            for provider in providers {
                if provider != dso.id && !dso.dependencies.contains(&provider) {
                    dso.dependencies.push(provider);
                }
            }
        }
        // Re-apply `R_X86_64_COPY` after IFUNC/IRELATIVE resolvers finish so
        // any copied struct/vtable from a pending DSO captures resolved IFUNC
        // pointers (COPY target segments remain writable prior to final RELRO).
        for (dso, plan) in pending.iter().zip(&direct) {
            if !plan.has_copies() {
                continue;
            }
            binding::apply_copies(plan, dso.mapping.base, dso.mapping.len)
                .ok_or(NativeLoadError::RelocationFailed)?;
        }
    }
    // Resolve every array from relocated memory before running constructors.
    // Also retain providers of callback addresses, even when no symbol
    // relocation was required to materialize that address.
    let mut lifecycle_data = Vec::new();
    for (dso, &index) in pending.iter().zip(&new_indexes) {
        let callbacks = group[index]
            .lifecycle
            .resolve(dso)
            .ok_or(NativeLoadError::InitFailed)?;
        let mut providers = Vec::new();
        for &address in callbacks.init.iter().chain(&callbacks.fini) {
            let provider = dsos
                .iter()
                .chain(pending.iter())
                .find(|provider| {
                    !provider.retiring && lifecycle::executable_address(provider, address)
                })
                .ok_or(NativeLoadError::InitFailed)?;
            if provider.id != dso.id && !providers.contains(&provider.id) {
                providers.push(provider.id);
            }
        }
        lifecycle_data.push((callbacks, providers));
    }
    for (dso, (callbacks, providers)) in pending.iter_mut().zip(lifecycle_data) {
        dso.callbacks = callbacks;
        for provider in providers {
            if !dso.dependencies.contains(&provider) {
                dso.dependencies.push(provider);
            }
        }
    }
    for (dso, &index) in pending.iter().zip(&new_indexes) {
        protect_object(dso, &group[index].image, true).ok_or(NativeLoadError::InvalidElf)?;
    }
    // Registration follows the last protection change, so rollback never
    // asks the unwinder to read a temporarily inaccessible metadata page.
    // Keep OPERATIONS, but release the registry across runtime bookkeeping.
    drop(dsos);
    for dso in pending.iter_mut() {
        dso.unwind = unwind::Frames::register(&dso.object, &dso.mapping)
            .ok_or(NativeLoadError::InitFailed)?;
    }
    dsos = registry().lock().map_err(|_| NativeLoadError::LoaderBusy)?;
    // Resident staging pins are temporary. No published reference, scope or
    // lifetime edge changes before this point. Dropping pending on failure
    // rolls back mappings; releasing the group's pins then permits collection.
    // Resolver side effects, like arbitrary constructor effects, are not undoable.
    let root_dso = pending
        .iter_mut()
        .find(|dso| dso.id == root)
        .ok_or(NativeLoadError::InvalidElf)?;
    root_dso.references = 1;
    root_dso.nodelete |= flags & dlfcn_core::RTLD_NODELETE != 0;
    // The last fallible publication step; successful unique ownership pins
    // only the selected provider, without making its local symbols global.
    unique
        .commit(&mut dsos, pending)
        .ok_or(NativeLoadError::RelocationFailed)?;
    initialization::select(pending);
    phdr::published(pending.len());
    let published_start = dsos.len();
    dsos.extend(pending.drain(..));
    introspection::refresh_links(&mut dsos);
    // Signal readers see only fully bound groups with stable public link maps.
    // Pending IFUNC execution above remains outside this published namespace.
    for dso in &dsos[published_start..] {
        dso.info.publish_find_object();
    }
    // Publish lookup membership only for a fully bound group. Neither failed
    // staging nor membership itself acquires a provider lifetime dependency.
    lookup::attach_scope(&mut dsos, root, flags & dlfcn_core::RTLD_DEEPBIND != 0);
    if flags & dlfcn_core::RTLD_GLOBAL != 0 {
        promote_global(&mut dsos, root);
    }
    Ok(handle(root))
}

/// Absence permits the interpose caller to search the host namespace. A
/// rejected native reopen does not: that would create a second owner/image.
pub(super) enum NativeReopen {
    Missing,
    Rejected,
    Opened(*mut c_void),
}

/// Reopen an already-owned SONAME without filesystem I/O. The same operation
/// lock, reference accounting and promotion rules apply as for pathname opens.
/// Keep rejection distinct from absence, including during IFUNC/process exit.
#[allow(dead_code)]
pub(super) fn reopen_native_soname(name: &[u8], flags: c_int) -> NativeReopen {
    reopen_native_soname_in_namespace(name, flags, 0)
}

pub(super) fn reopen_native_soname_in_namespace(
    name: &[u8],
    flags: c_int,
    namespace_id: libc::c_long,
) -> NativeReopen {
    if ifunc::active() || process_exit::unloading() {
        return NativeReopen::Rejected;
    }
    if name.is_empty() || name.contains(&0) || name.contains(&b'/') {
        return NativeReopen::Missing;
    }
    // Capture entry arguments before waiting for the loader operation lock.
    let arguments = lifecycle::InitArguments::current();
    let _operation = OPERATIONS.lock();
    if process_exit::unloading() {
        return NativeReopen::Rejected;
    }
    let Ok(mut dsos) = registry().lock() else {
        return NativeReopen::Rejected;
    };
    let Some(index) = dsos.iter().position(|dso| {
        dso.namespace_id == namespace_id
            && dso
                .object
                .soname
                .as_deref()
                .is_some_and(|soname| soname.as_bytes() == name)
    }) else {
        return NativeReopen::Missing;
    };
    let Some(handle) = reopen(&mut dsos, index, flags) else {
        return NativeReopen::Rejected;
    };
    let id = dsos[index].id;
    drop(dsos);
    // Constructors may reenter the loader; never hold the registry over them.
    if initialize(id, &arguments).is_none() {
        return NativeReopen::Rejected;
    }
    NativeReopen::Opened(handle)
}

#[allow(dead_code)]
pub(super) fn load_native_dso(name: &[u8], flags: c_int) -> Result<*mut c_void, NativeLoadError> {
    open::load_in_namespace(name, flags, None, &mut None, 0)
}

#[cfg(feature = "standalone")]
pub(super) fn load_native_dso_in_namespace(
    name: &[u8],
    flags: c_int,
    namespace_id: libc::c_long,
) -> Result<*mut c_void, NativeLoadError> {
    open::load_in_namespace(name, flags, None, &mut None, namespace_id)
}

#[cfg(not(feature = "standalone"))]
pub(super) fn load_native_dso_with_declined(
    name: &[u8],
    flags: c_int,
    declined: &mut Option<open::Declined>,
) -> Result<*mut c_void, NativeLoadError> {
    open::load(name, flags, None, declined)
}

/// Libraries owned by the host dynamic linker in an interpose (L0/L1)
/// process. An object that links against any of them cannot be isolated from
/// the host link map, so the native loader is not the right owner for it.
#[cfg(not(feature = "standalone"))]
const HOST_RUNTIME_SONAMES: &[&str] = &[
    "libc.so.6",
    "libm.so.6",
    "libmvec.so.1",
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
    "libutil.so.1",
    "libresolv.so.2",
    "libanl.so.1",
    "libcrypt.so.1",
    "libcrypt.so.2",
    "libgcc_s.so.1",
    "libstdc++.so.6",
    "ld-linux-x86-64.so.2",
    "ld-linux-aarch64.so.1",
];

/// Whether a pathname `dlopen` the native loader declined may be served by
/// the host loader instead (interpose builds only; bd-rc0923-epic-eeuy4f.3).
///
/// Only host-coupled objects qualify: those whose DT_NEEDED list names a host
/// runtime library (every normal glibc-linked DSO, including all Python
/// extension modules), and plugins that import symbols while naming no library
/// at all. Perl's XS modules (auto/Fcntl/Fcntl.so, POSIX.so, ...) are the
/// latter: no DT_NEEDED, and every Perl_* import resolves from the perl
/// executable and libperl, which only the host link map holds. The native
/// loader declines them and they used to stay declined, so `perl -MPOSIX` and
/// every module with XS code failed to load. Such a plugin qualifies only when
/// EVERY non-weak import resolves in the host's global scope: an object whose
/// imports cannot be satisfied anywhere, or that imports nothing, keeps the
/// native loader's fail-closed verdict -- a bad IFUNC resolver or TLSDESC pair
/// must not be "rescued" by the host (dlfcn_native_tlsdesc_test's bad objects
/// crashed the host loader when any importer qualified) -- and nothing falls
/// back while an IFUNC resolver is running (recursive loads must fail).
#[cfg(not(feature = "standalone"))]
pub(super) fn host_may_load_declined_object(name: &[u8]) -> bool {
    if ifunc::active() {
        return false;
    }
    let Ok(bytes) = std::fs::read(OsStr::from_bytes(name)) else {
        return false;
    };
    let Ok(object) = ElfLoader::new(0).parse(&bytes) else {
        return false;
    };
    host_may_load_parsed_object(&object)
}

#[cfg(not(feature = "standalone"))]
fn host_may_load_parsed_object(object: &LoadedObject) -> bool {
    object
        .needed_libraries
        .iter()
        .any(|needed| HOST_RUNTIME_SONAMES.contains(&needed.as_str()))
        || imports_resolve_in_host_scope(object)
}

/// True when `object` imports at least one non-weak symbol and the host's
/// global scope (the executable and everything it loaded) defines every one.
#[cfg(not(feature = "standalone"))]
fn imports_resolve_in_host_scope(object: &LoadedObject) -> bool {
    let mut imports = 0usize;
    for (_, symbol) in object.undefined_symbols() {
        if symbol.is_weak() {
            continue;
        }
        imports += 1;
        let Some(name) = object.symbol_name(symbol) else {
            return false;
        };
        let Ok(name) = std::ffi::CString::new(name) else {
            return false;
        };
        // SAFETY: `name` is NUL-terminated; RTLD_DEFAULT searches the host's
        // global scope without loading anything.
        match unsafe { super::host_dlsym(libc::RTLD_DEFAULT, name.as_ptr()) } {
            Some(address) if !address.is_null() => {}
            _ => return false,
        }
    }
    imports > 0
}

pub(super) fn resolve_native_dso_symbol(
    handle: *mut c_void,
    symbol_name: &[u8],
    version_name: Option<&[u8]>,
) -> Option<Option<*mut c_void>> {
    resolve_native_dso_symbol_inner(handle, symbol_name, version_name, false)
}

/// Public DEFAULT has program scope. Its successful provider must
/// survive closing the explicit open references, even for a NULL-valued IFUNC.
/// Native import bridges separately retain providers for their actual callers.
pub(super) fn resolve_program_default_symbol(
    symbol_name: &[u8],
    version_name: Option<&[u8]>,
) -> Option<Option<*mut c_void>> {
    resolve_native_dso_symbol_inner(
        super::main_program_handle(),
        symbol_name,
        version_name,
        true,
    )
}

fn resolve_native_dso_symbol_inner(
    handle: *mut c_void,
    symbol_name: &[u8],
    version_name: Option<&[u8]>,
    retain_for_program: bool,
) -> Option<Option<*mut c_void>> {
    // An explicit main-program handle can search native globals in either
    // build. The interpose ABI searches its host prefix before reaching here.
    // RTLD_DEFAULT/RTLD_NEXT need caller-relative scope and lifetime handling;
    // never silently interpret either pseudo-handle as this explicit handle.
    let id = if super::is_main_program_handle(handle) {
        None
    } else {
        Some(native_dso_id_from_handle(handle)?)
    };
    if ifunc::active() {
        return Some(None);
    }
    let symbol = std::str::from_utf8(symbol_name).ok()?;
    let version = match version_name {
        Some(bytes) => Some(std::str::from_utf8(bytes).ok()?),
        None => None,
    };
    let _operation = OPERATIONS.lock();
    let mut dsos = registry().lock().ok()?;
    let unique = unique::Transaction::new();
    let order = if let Some(id) = id {
        dsos.iter().find(|dso| dso.id == id)?;
        lookup_order(&dsos, &[], id)
    } else {
        global_scope_order(&dsos, 0)
    };
    for candidate in order {
        let dso = dsos.iter().find(|dso| dso.id == candidate)?;
        if let Some(symbol) =
            dso.versions
                .lookup(&dso.object, symbol, version, versions::Lookup::Public)
        {
            // Preserve handle/version scope selection, then canonicalize only
            // a GNU unique candidate. Its owner may be in another LOCAL group.
            let Some(definition) = unique.select(dso, symbol) else {
                return Some(None);
            };
            if definition.symbol.is_tls() {
                let module = dsos
                    .iter()
                    .find(|dso| dso.id == definition.provider)?
                    .tls
                    .clone()?;
                let offset = usize::try_from(definition.tls_offset(0)?).ok()?;
                // Materialize before publishing a first unique owner. Worker
                // teardown or allocation failure must not pin an otherwise
                // unloadable provider for a lookup that returned no address.
                // OPERATIONS retains the selected image while the registry is
                // unlocked; the Arc keeps its TLS template alive as well.
                drop(dsos);
                let Some(address) = tls::address(&module, offset) else {
                    return Some(None);
                };
                let mut dsos = registry().lock().ok()?;
                if unique.commit(&mut dsos, &mut []).is_none() {
                    return Some(None);
                }
                if retain_for_program {
                    dsos.iter_mut()
                        .find(|dso| dso.id == definition.provider)?
                        .nodelete = true;
                }
                return Some(Some(address));
            }
            let address = usize::try_from(definition.address()?).ok()?;
            if definition.symbol.is_ifunc() {
                drop(dsos);
                // Resolve before publishing a first unique selection: a failed
                // resolver must not establish process-lifetime ownership.
                let resolved = ifunc::resolve_symbol(id.unwrap_or(definition.provider), address);
                let Some(resolved) = resolved else {
                    return Some(None);
                };
                let mut dsos = registry().lock().ok()?;
                if unique.commit(&mut dsos, &mut []).is_none() {
                    return Some(None);
                }
                if retain_for_program {
                    // resolve_symbol already records a separately owned
                    // implementation as a dependency of this provider.
                    dsos.iter_mut()
                        .find(|dso| dso.id == definition.provider)?
                        .nodelete = true;
                }
                return Some(Some(resolved as *mut c_void));
            }
            if unique.commit(&mut dsos, &mut []).is_none() {
                return Some(None);
            }
            if retain_for_program {
                dsos.iter_mut()
                    .find(|dso| dso.id == definition.provider)?
                    .nodelete = true;
            }
            return Some(Some(address as *mut c_void));
        }
    }
    Some(None)
}

// Native constructor scheduling retains dependency lifetimes and supports
// the GNU initialization-priority flag without changing FINI dependencies.
fn initialize(root: usize, arguments: &lifecycle::InitArguments) -> Option<()> {
    initialization::initialize(root, arguments)
}

fn live_ids(dsos: &[NativeDso]) -> Vec<usize> {
    // Active initialization and finalization batches pin their entire closure
    // during reentrant operations, independent of explicit open counts.
    let mut live = dsos
        .iter()
        .filter(|dso| {
            dso.references != 0
                || dso.load_pins != 0
                || dso.thread_exit_pins != 0
                || dso.nodelete
                || dso.state != InitState::Live
                || dso.retiring
        })
        .map(|dso| dso.id)
        .collect::<Vec<_>>();
    let mut cursor = 0;
    while cursor < live.len() {
        if let Some(dso) = dsos.iter().find(|dso| dso.id == live[cursor]) {
            for &dependency in &dso.dependencies {
                if !live.contains(&dependency) {
                    live.push(dependency);
                }
            }
        }
        cursor += 1;
    }
    live
}

fn collect_unreachable() -> Option<()> {
    if COLLECTING.swap(true, Ordering::Relaxed) {
        return Some(());
    }
    let _collection = CollectionGuard;
    loop {
        let mut dsos = registry().lock().ok()?;
        let live = live_ids(&dsos);
        let mut retiring = dsos
            .iter()
            .filter(|dso| !live.contains(&dso.id))
            .map(|dso| {
                (
                    dso.initialized_at,
                    dso.id,
                    dso.mapping.base,
                    dso.mapping.len,
                )
            })
            .collect::<Vec<_>>();
        if retiring.is_empty() {
            return Some(());
        }
        retiring.sort_unstable_by(|left, right| right.cmp(left));
        let ids = retiring.iter().map(|entry| entry.1).collect::<Vec<_>>();
        let mut callbacks = Vec::new();
        for &id in &ids {
            let dso = dsos.iter_mut().find(|dso| dso.id == id)?;
            dso.retiring = true;
            callbacks.push((id, dso.callbacks.fini.clone()));
        }
        // Pin the WHOLE batch, not just the currently executing finalizer: a
        // dependency in a cycle may still call back into an earlier member.
        drop(dsos);
        for (id, callbacks) in callbacks {
            for address in callbacks {
                // SAFETY: all validated callback mappings remain pinned above.
                unsafe { lifecycle::call_fini(address) };
            }
            cxa::finalize_owners(&[id])?;
        }
        // A later finalizer may register onto an earlier member of a cycle.
        // Drain those entries too before dropping any mapping in this batch.
        cxa::finalize_owners(&ids)?;
        for &(_, _, start, length) in &retiring {
            // Custom CRTs need not call __cxa_finalize. Withdraw their
            // owner-tagged fork handlers while the token and code mappings
            // still exist, including registrations made by a later finalizer.
            // The batch remains pinned and operation-serialized; do not hold
            // the DSO registry mutex while retiring spill tokens can free.
            crate::pthread_abi::unregister_atfork_range(start, length);
        }
        let mut dsos = registry().lock().ok()?;
        let retired = dsos
            .extract_if(.., |dso| ids.contains(&dso.id))
            .collect::<Vec<_>>();
        introspection::refresh_links(&mut dsos);
        for dso in dsos.iter_mut() {
            dso.lookup_scopes.retain(|scope| !ids.contains(&scope.root));
        }
        phdr::retired(ids.len());
        drop(dsos);
        // Release unwind runtime bookkeeping while code/metadata is mapped,
        // without holding the registry mutex across allocator operations.
        drop(retired);
        // Nested closes can make an external provider unreachable. Recompute
        // after dropping this batch's edges instead of leaking that provider.
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum NativeDsoCloseResult {
    Closed,
    AlreadyClosed,
    BusyInIfunc,
}

pub(super) fn close_native_dso(handle: *mut c_void) -> Option<NativeDsoCloseResult> {
    let id = native_dso_id_from_handle(handle)?;
    if ifunc::active() {
        return Some(NativeDsoCloseResult::BusyInIfunc);
    }
    let _operation = OPERATIONS.lock();
    let mut dsos = registry().lock().ok()?;
    let dso = dsos.iter_mut().find(|dso| dso.id == id)?;
    if dso.references == 0 {
        return Some(NativeDsoCloseResult::AlreadyClosed);
    }
    dso.references -= 1;
    drop(dsos);
    collect_unreachable()?;
    Some(NativeDsoCloseResult::Closed)
}
