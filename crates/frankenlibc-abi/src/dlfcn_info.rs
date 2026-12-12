//! Introspection of native handles, without passing private IDs to host ld.so.
//!
//! Returned strings, link maps and program headers belong to a loaded object.
//! They are stable across registry growth/reopens, but NOT across its unload.
//! The five public link_map fields describe the owned segment of the link map;
//! they are not host-private link_map objects and must not enter host ld.so.
//! Inspection neither promotes visibility nor adds lifetime edges. In
//! particular, TLS_DATA observes this thread's block without allocating one.
//! The mapped dynamic table retains this loader's unrelocated pointer values:
//! consumers must add l_addr to address-valued tags. As with GNU link_map,
//! traversing l_next/l_prev concurrently with loading/unloading is not safe;
//! use the existing snapshot-pinned dl_iterate_phdr API for that purpose.

use std::ffi::{CStr, CString, c_char, c_int, c_long, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use frankenlibc_core::dlfcn as core;
use frankenlibc_core::elf::{LoadedObject, ProgramType};

use super::super as abi;
#[cfg(feature = "standalone")]
use super::search;
use super::{
    NATIVE_DSOS, NativeDso, OPERATIONS, find_object, ifunc, native_dso_id_from_handle, open, tls,
};

const ERR_REQUEST: &[u8] = b"unsupported dlinfo request\0";
const ERR_OUTPUT: &[u8] = b"invalid dlinfo output buffer\0";
const ERR_QUERY: &[u8] = b"dlinfo query failed\0";
type Outcome = Result<c_int, &'static [u8]>;

/// Public ELF64 link_map prefix. Address-valued words have the C pointer/Addr
/// layout on supported 64-bit targets. Keep exposed addresses as integers so
/// the owning Metadata is Send without claiming foreign pointers are Send.
/// C may read these five fields; private glibc link_map extensions do not exist.
#[derive(Debug, Default)]
#[repr(C)]
struct LinkMap {
    l_addr: usize,
    l_name: usize,
    l_ld: usize,
    l_next: AtomicUsize,
    l_prev: AtomicUsize,
}

#[derive(Debug)]
pub(super) struct Metadata {
    // Retire the signal-readable record before freeing its public link map.
    find_object: find_object::Registration,
    // C retains raw aliases while the loader updates the atomic list links.
    map: Box<LinkMap>,
    origin: CString,
    symbols: Option<SymbolTable>,
}

impl Metadata {
    pub(super) fn new(id: usize, object: &LoadedObject, name: &CStr, bytes: &[u8]) -> Option<Self> {
        let path = Path::new(std::ffi::OsStr::from_bytes(name.to_bytes()));
        let origin = CString::new(path.parent()?.as_os_str().as_bytes()).ok()?;
        let dynamic = object
            .program_headers
            .iter()
            .find(|header| header.p_type == ProgramType::Dynamic)
            .map(|header| object.base.checked_add(header.p_vaddr))
            .unwrap_or(Some(0))?;
        let map = Box::new(LinkMap {
            l_addr: usize::try_from(object.base).ok()?,
            l_name: name.as_ptr() as usize,
            l_ld: usize::try_from(dynamic).ok()?,
            ..LinkMap::default()
        });
        let mut first = u64::MAX;
        let mut end = 0;
        for header in object
            .program_headers
            .iter()
            .filter(|header| header.is_load() && header.p_memsz != 0)
        {
            first = first.min(header.p_vaddr);
            end = end.max(header.p_vaddr.checked_add(header.p_memsz)?);
        }
        let eh_frame = object
            .program_headers
            .iter()
            .find(|header| header.p_type == ProgramType::GnuEhFrame)
            .map(|header| object.base.checked_add(header.p_vaddr))
            .unwrap_or(Some(0))?;
        let find_object = find_object::Registration::new(
            id,
            find_object::Record {
                start: usize::try_from(object.base.checked_add(first)?).ok()?,
                end: usize::try_from(object.base.checked_add(end)?).ok()?,
                link_map: std::ptr::from_ref::<LinkMap>(&*map) as usize,
                eh_frame: usize::try_from(eh_frame).ok()?,
            },
        )?;
        Some(Self {
            find_object,
            map,
            origin,
            symbols: SymbolTable::parse(object, bytes)?,
        })
    }

    pub(super) fn publish_find_object(&self) {
        self.find_object.publish();
    }

    pub(super) fn address(&self) -> *mut c_void {
        std::ptr::from_ref::<LinkMap>(&*self.map).cast_mut().cast()
    }

    pub(super) fn symbol(&self, index: usize) -> *mut c_void {
        self.symbols
            .as_ref()
            .filter(|table| index < table.count)
            .map_or(std::ptr::null_mut(), |table| {
                (table.address + index * 24) as *mut c_void
            })
    }
}

/// The core's Elf64Symbol is NOT repr(C). Return actual serialized ELF64
/// records from the loaded PT_LOAD image, not a cast of that Rust struct and
/// not a temporary copy. Verify the file view matches the core's selected
/// table before ever exposing its address; section headers are not required.
#[derive(Debug)]
struct SymbolTable {
    address: usize,
    count: usize,
}

impl SymbolTable {
    fn parse(object: &LoadedObject, bytes: &[u8]) -> Option<Option<Self>> {
        let Some(dynamic) = object
            .program_headers
            .iter()
            .find(|header| header.p_type == ProgramType::Dynamic)
        else {
            return Some(None);
        };
        let start = usize::try_from(dynamic.p_offset).ok()?;
        let len = usize::try_from(dynamic.p_filesz).ok()?;
        let entries = bytes.get(start..start.checked_add(len)?)?;
        if entries.len() % 16 != 0 {
            return None;
        }
        let mut table = None;
        let mut entry_size = None;
        let mut terminated = false;
        for entry in entries.as_chunks::<16>().0 {
            let tag = i64::from_le_bytes(entry[..8].try_into().ok()?);
            let value = u64::from_le_bytes(entry[8..].try_into().ok()?);
            if tag == 0 {
                terminated = true;
                break;
            }
            let field = match tag {
                6 => &mut table,
                11 => &mut entry_size,
                _ => continue,
            };
            if field.is_some_and(|old| old != value) {
                return None;
            }
            *field = Some(value);
        }
        if !terminated {
            return None;
        }
        let Some(table) = table else {
            return Some(None);
        };
        if entry_size != Some(24) || table % 8 != 0 {
            return None;
        }
        let size = object.dynsym.len().checked_mul(24)?;
        let size64 = u64::try_from(size).ok()?;
        // A file-backed PT_LOAD range must contain the WHOLE table. A value
        // naming a hole, .bss, overflow, or the end of the file cannot escape.
        let file_offset = object.program_headers.iter().find_map(|header| {
            if !header.is_load() {
                return None;
            }
            let delta = table.checked_sub(header.p_vaddr)?;
            if delta.checked_add(size64)? > header.p_filesz {
                return None;
            }
            header.p_offset.checked_add(delta)
        })?;
        let file_offset = usize::try_from(file_offset).ok()?;
        let records = bytes.get(file_offset..file_offset.checked_add(size)?)?;
        for (record, symbol) in records.as_chunks::<24>().0.iter().zip(&object.dynsym) {
            if u32::from_le_bytes(record[..4].try_into().ok()?) != symbol.st_name
                || record[4] != symbol.st_info
                || record[5] != symbol.st_other
                || u16::from_le_bytes(record[6..8].try_into().ok()?) != symbol.st_shndx
                || u64::from_le_bytes(record[8..16].try_into().ok()?) != symbol.st_value
                || u64::from_le_bytes(record[16..24].try_into().ok()?) != symbol.st_size
            {
                return None;
            }
        }
        let address = usize::try_from(object.base.checked_add(table)?).ok()?;
        address.checked_add(size)?;
        Some(Some(Self {
            address,
            count: object.dynsym.len(),
        }))
    }
}

/// Called under both loader locks after publication/retirement, before any
/// callbacks. No allocation and no foreign callback occurs. Boxing prevents
/// growing or compacting Vec<NativeDso> from invalidating a saved link map.
pub(super) fn refresh_links(dsos: &mut [NativeDso]) {
    for index in 0..dsos.len() {
        let previous = index
            .checked_sub(1)
            .map_or(0, |previous| dsos[previous].info.address() as usize);
        let next = dsos
            .get(index + 1)
            .map_or(0, |next| next.info.address() as usize);
        dsos[index]
            .info
            .map
            .l_prev
            .store(previous, Ordering::Release);
        dsos[index].info.map.l_next.store(next, Ordering::Release);
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct DlSerpath {
    dls_name: *mut c_char,
    dls_flags: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct DlSerinfoHeader {
    dls_size: usize,
    dls_cnt: u32,
    _pad: u32,
}

/// Populate `Dl_serinfo` for GNU `dlinfo` `RTLD_DI_SERINFOSIZE` (5) and
/// `RTLD_DI_SERINFO` (4).
unsafe fn store_serinfo(request: c_int, result: *mut c_void, dirs: &[(PathBuf, u32)]) -> Outcome {
    let header_len = std::mem::size_of::<DlSerinfoHeader>();
    let entry_len = std::mem::size_of::<DlSerpath>();
    let min_struct_size = header_len + entry_len;
    let cnt = u32::try_from(dirs.len()).map_err(|_| ERR_QUERY)?;
    let array_slots = dirs.len().max(1);
    let header_and_array = array_slots
        .checked_mul(entry_len)
        .and_then(|n| header_len.checked_add(n))
        .ok_or(ERR_QUERY)?;
    let mut string_bytes = 0usize;
    for (path, _) in dirs {
        let bytes = path.as_os_str().as_bytes();
        string_bytes = string_bytes
            .checked_add(bytes.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(ERR_QUERY)?;
    }
    let total_size = header_and_array
        .checked_add(string_bytes)
        .ok_or(ERR_QUERY)?;
    if request == 5 {
        // RTLD_DI_SERINFOSIZE: caller passes a single `Dl_serinfo` struct.
        if !output_fits(result, min_struct_size) {
            return Err(ERR_OUTPUT);
        }
        unsafe {
            result
                .cast::<DlSerinfoHeader>()
                .write_unaligned(DlSerinfoHeader {
                    dls_size: total_size,
                    dls_cnt: cnt,
                    _pad: 0,
                });
        }
        return Ok(0);
    }
    // RTLD_DI_SERINFO (4): caller allocated at least `total_size` bytes.
    if !output_fits(result, total_size) {
        return Err(ERR_OUTPUT);
    }
    let prior = unsafe { result.cast::<DlSerinfoHeader>().read_unaligned() };
    if prior.dls_size != 0 && prior.dls_size < total_size {
        return Err(ERR_OUTPUT);
    }
    unsafe {
        result
            .cast::<DlSerinfoHeader>()
            .write_unaligned(DlSerinfoHeader {
                dls_size: total_size,
                dls_cnt: cnt,
                _pad: 0,
            });
    }
    let base = result.cast::<u8>();
    if dirs.is_empty() {
        unsafe {
            base.add(header_len)
                .cast::<DlSerpath>()
                .write_unaligned(DlSerpath {
                    dls_name: std::ptr::null_mut(),
                    dls_flags: 0,
                });
        }
        return Ok(0);
    }
    let mut str_offset = header_and_array;
    for (idx, (path, flags)) in dirs.iter().enumerate() {
        let bytes = path.as_os_str().as_bytes();
        let dst = unsafe { base.add(str_offset) };
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
            *dst.add(bytes.len()) = 0;
            base.add(header_len + idx * entry_len)
                .cast::<DlSerpath>()
                .write_unaligned(DlSerpath {
                    dls_name: dst.cast::<c_char>(),
                    dls_flags: *flags,
                });
        }
        str_offset += bytes.len() + 1;
    }
    Ok(0)
}

fn output_fits(result: *mut c_void, size: usize) -> bool {
    !result.is_null()
        && !crate::malloc_abi::known_remaining(result as usize)
            .is_some_and(|remaining| remaining < size)
}

unsafe fn store<T>(result: *mut c_void, value: T) -> Outcome {
    if !output_fits(result, std::mem::size_of::<T>()) {
        return Err(ERR_OUTPUT);
    }
    // SAFETY: the caller provides writable request-specific storage. Tracked
    // allocations are additionally bounded; untracked storage retains the C
    // API's size precondition. Unaligned writes avoid imposing extra alignment.
    unsafe { result.cast::<T>().write_unaligned(value) };
    Ok(0)
}

unsafe fn inspect(
    dsos: &[NativeDso],
    dso: &NativeDso,
    request: c_int,
    result: *mut c_void,
) -> Outcome {
    match request {
        // Report this object's owning dynamic linker namespace (`0 = LM_ID_BASE`,
        // `1..16 = dlmopen` secondary namespaces).
        1 => unsafe { store(result, dso.namespace_id as c_long) }, // RTLD_DI_LMID
        2 => unsafe { store(result, dso.info.address()) },         // RTLD_DI_LINKMAP
        4 | 5 => {
            let dirs = open::Metadata::search_directories_for(dsos, dso.id);
            unsafe { store_serinfo(request, result, &dirs) }
        }
        6 => {
            // RTLD_DI_ORIGIN: the GNU API unfortunately has no size argument.
            let bytes = dso.info.origin.as_bytes_with_nul();
            if !output_fits(result, bytes.len()) {
                return Err(ERR_OUTPUT);
            }
            // SAFETY: same output precondition as store; the retained origin
            // contains its terminator and does not depend on today's filesystem.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), result.cast(), bytes.len()) };
            Ok(0)
        }
        9 => unsafe { store(result, if dso.tls.is_some() { dso.id } else { 0usize }) },
        10 => {
            // RTLD_DI_TLS_DATA: soft lookup, never tls::address.
            let address = dso
                .tls
                .as_ref()
                .map_or(std::ptr::null_mut(), tls::allocated_address);
            unsafe { store(result, address) }
        }
        11 => {
            // RTLD_DI_PHDR returns the COUNT, not zero, on success.
            let (headers, count) = dso.phdrs.as_ptr_len();
            let count = c_int::try_from(count).map_err(|_| ERR_QUERY)?;
            unsafe { store(result, headers) }?;
            Ok(count)
        }
        _ => Err(ERR_REQUEST),
    }
}

/// None is an unowned handle; Some(Err) is an authoritative native refusal.
/// Classify by ID or by a live public link-map address WITHOUT dereferencing the
/// input. A stale tagged ID must never be forwarded as a host link_map pointer.
unsafe fn native_query(
    handle: *mut c_void,
    request: c_int,
    result: *mut c_void,
) -> Option<Outcome> {
    let id = native_dso_id_from_handle(handle);
    let Some(registry) = NATIVE_DSOS.get() else {
        return id.map(|_| Err(core::ERR_INVALID_HANDLE));
    };
    let _operation = OPERATIONS.lock();
    let Ok(dsos) = registry.lock() else {
        return Some(Err(ERR_QUERY));
    };
    let dso = dsos
        .iter()
        .find(|dso| id == Some(dso.id) || dso.info.address() == handle);
    match dso {
        // Finalizers may inspect their still-mapped retiring batch.
        Some(dso) => Some(unsafe { inspect(&dsos, dso, request, result) }),
        None => id.map(|_| Err(core::ERR_INVALID_HANDLE)),
    }
}

#[cfg(not(feature = "standalone"))]
unsafe fn host_query(handle: *mut c_void, request: c_int, result: *mut c_void) -> Outcome {
    type Info = unsafe extern "C" fn(*mut c_void, c_int, *mut c_void) -> c_int;
    type Error = unsafe extern "C" fn() -> *const c_char;
    type Open = unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void;
    type Close = unsafe extern "C" fn(*mut c_void) -> c_int;
    let resolve = crate::host_resolve::resolve_host_symbol_raw;
    let info = resolve("dlinfo").ok_or(ERR_QUERY)?;
    let error = resolve("dlerror").ok_or(ERR_QUERY)?;
    // Resolve all helpers before clearing host error state. A synthetic native
    // main handle is translated to a balanced real host main handle; the
    // sentinel itself is NEVER passed to glibc's dlinfo.
    let main = if abi::is_main_program_handle(handle) {
        Some((
            resolve("dlopen").ok_or(ERR_QUERY)?,
            resolve("dlclose").ok_or(ERR_QUERY)?,
        ))
    } else {
        None
    };
    // SAFETY: only the trusted host resolver supplies these exact ABI symbols.
    let info: Info = unsafe { std::mem::transmute(info) };
    let error: Error = unsafe { std::mem::transmute(error) };
    let (handle, close) = if let Some((open, close)) = main {
        let open: Open = unsafe { std::mem::transmute(open) };
        let close: Close = unsafe { std::mem::transmute(close) };
        let handle = unsafe { open(std::ptr::null(), core::RTLD_NOW) };
        if handle.is_null() {
            unsafe { error() };
            return Err(ERR_QUERY);
        }
        (handle, Some(close))
    } else {
        (handle, None)
    };
    unsafe { error() };
    // No native loader lock crosses a host call. Capture failure before close
    // can change its error buffer; report a stable native-owned error string.
    let rc = unsafe { info(handle, request, result) };
    let failed = !unsafe { error() }.is_null() || rc < 0;
    if let Some(close) = close {
        let _ = unsafe { close(handle) };
    }
    if failed { Err(ERR_QUERY) } else { Ok(rc) }
}

#[cfg(feature = "standalone")]
struct StandaloneMainInfo {
    /// Canonical pinned `link_map *` shared with `dladdr1` and `_dl_find_object`.
    map_ptr: usize,
    phdr_addr: usize,
    phdr_count: usize,
    tls_memsz: usize,
    tls_align: usize,
    tls_vmod: usize,
}

#[cfg(feature = "standalone")]
static STANDALONE_MAIN_INFO: std::sync::OnceLock<StandaloneMainInfo> = std::sync::OnceLock::new();

#[cfg(feature = "standalone")]
static STANDALONE_MAIN_ORIGIN: std::sync::OnceLock<CString> = std::sync::OnceLock::new();

#[cfg(feature = "standalone")]
fn standalone_main_origin() -> Option<&'static CString> {
    if let Some(cached) = STANDALONE_MAIN_ORIGIN.get() {
        return Some(cached);
    }
    if crate::malloc_abi::signal_handler_context_now().unwrap_or(true) {
        return None;
    }
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let origin = std::fs::read_link("/proc/self/exe").ok().and_then(|exe| {
        let parent = exe.parent()?;
        let bytes = if parent.as_os_str().is_empty() {
            b"/".as_slice()
        } else {
            parent.as_os_str().as_bytes()
        };
        CString::new(bytes).ok()
    });
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    let origin = origin?;
    let _ = STANDALONE_MAIN_ORIGIN.set(origin);
    STANDALONE_MAIN_ORIGIN.get()
}

#[cfg(feature = "standalone")]
fn standalone_main_info() -> Option<&'static StandaloneMainInfo> {
    static MAIN_NAME: [u8; 1] = [0];
    if let Some(cached) = STANDALONE_MAIN_INFO.get() {
        return Some(cached);
    }
    if crate::malloc_abi::signal_handler_context_now().unwrap_or(true) {
        return None;
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let head = unsafe { crate::glibc_internal_abi::owned_startup_map_head() };
        if !head.is_null() {
            // SAFETY: `ld-frankenlibc` publishes immutable `StartupMapObject`
            // records in static storage before running any user/libc code.
            let obj = unsafe { &*head };
            if !obj.phdr.is_null() && obj.phnum > 0 && obj.phnum <= 4096 {
                let phdrs = unsafe { std::slice::from_raw_parts(obj.phdr, obj.phnum) };
                let (tls_memsz, tls_align, tls_vmod) = phdrs
                    .iter()
                    .find(|phdr| phdr.p_type == libc::PT_TLS && phdr.p_memsz > 0)
                    .map_or((0, 1, 0), |phdr| {
                        let align = (phdr.p_align as usize).max(1);
                        (
                            phdr.p_memsz as usize,
                            align,
                            (phdr.p_vaddr as usize) % align,
                        )
                    });
                let built = StandaloneMainInfo {
                    map_ptr: head as usize,
                    phdr_addr: obj.phdr as usize,
                    phdr_count: obj.phnum,
                    tls_memsz,
                    tls_align,
                    tls_vmod,
                };
                let _ = STANDALONE_MAIN_INFO.set(built);
                return STANDALONE_MAIN_INFO.get();
            }
        }
    }
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let objects = abi::standalone_phdr_objects();
    abi::standalone_refresh_link_map_chain(&objects);
    let main = objects
        .into_iter()
        .find(|obj| obj.name == [0] && obj.source_table != 0 && !obj.phdrs.is_empty());
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    // Never poison `STANDALONE_MAIN_INFO` with a transient `None` (e.g. EMFILE).
    let main = main?;
    let dynamic = main
        .phdrs
        .iter()
        .find(|phdr| phdr.p_type == libc::PT_DYNAMIC)
        .and_then(|phdr| main.base.checked_add(phdr.p_vaddr as usize))
        .unwrap_or(0);
    let (tls_memsz, tls_align, tls_vmod) = main
        .phdrs
        .iter()
        .find(|phdr| phdr.p_type == libc::PT_TLS && phdr.p_memsz > 0)
        .map_or((0, 1, 0), |phdr| {
            let align = (phdr.p_align as usize).max(1);
            (
                phdr.p_memsz as usize,
                align,
                (phdr.p_vaddr as usize) % align,
            )
        });
    let map_ptr =
        abi::intern_standalone_link_map(main.base, MAIN_NAME.as_ptr().cast::<c_char>(), dynamic)
            as usize;
    if map_ptr == 0 {
        return None;
    }
    let built = StandaloneMainInfo {
        map_ptr,
        phdr_addr: main.source_table,
        phdr_count: main.phdrs.len(),
        tls_memsz,
        tls_align,
        tls_vmod,
    };
    let _ = STANDALONE_MAIN_INFO.set(built);
    STANDALONE_MAIN_INFO.get()
}

#[cfg(feature = "standalone")]
pub(in crate::dlfcn_abi) fn standalone_main_tls_info() -> Option<(usize, *mut c_void)> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let head = unsafe { crate::glibc_internal_abi::owned_startup_map_head() };
        if !head.is_null() {
            let obj = unsafe { &*head };
            if obj.tls_modid == 0 {
                return Some((0, std::ptr::null_mut()));
            }
            let pair = [obj.tls_modid, 0usize];
            let data = unsafe { crate::glibc_internal_abi::resolve_startup_tls(&pair) };
            return Some((obj.tls_modid, data));
        }
    }
    let info = standalone_main_info()?;
    if info.tls_memsz == 0 {
        return Some((0, std::ptr::null_mut()));
    }
    Some((1, standalone_main_tls_data(info)))
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(in crate::dlfcn_abi) fn standalone_main_tls_block() -> Option<(*mut c_void, usize)> {
    let info = standalone_main_info()?;
    if info.tls_memsz == 0 {
        return None;
    }
    let base = standalone_main_tls_data(info);
    if base.is_null() {
        return None;
    }
    Some((base, info.tls_memsz))
}

#[cfg(feature = "standalone")]
fn standalone_main_tls_data(info: &StandaloneMainInfo) -> *mut c_void {
    if info.tls_memsz == 0 {
        return std::ptr::null_mut();
    }
    let align = info.tls_align.max(1);
    #[cfg(target_arch = "x86_64")]
    {
        let tp: usize;
        // SAFETY: `%fs:0` holds the thread pointer on x86_64 Linux.
        unsafe {
            std::arch::asm!("mov {}, qword ptr fs:[0]", out(reg) tp, options(nostack, readonly, preserves_flags));
        }
        if tp == 0 {
            return std::ptr::null_mut();
        }
        let aligned = info
            .tls_memsz
            .saturating_add(info.tls_vmod)
            .saturating_add(align - 1)
            / align
            * align;
        let offset = aligned.saturating_sub(info.tls_vmod);
        tp.wrapping_sub(offset) as *mut c_void
    }
    #[cfg(target_arch = "aarch64")]
    {
        let tp: usize;
        // SAFETY: `tpidr_el0` holds the thread pointer on aarch64 Linux.
        unsafe {
            std::arch::asm!("mrs {}, tpidr_el0", out(reg) tp, options(nostack, nomem, preserves_flags));
        }
        if tp == 0 {
            return std::ptr::null_mut();
        }
        let tcb_size = 16usize;
        // Smallest offset >= TCB_SIZE congruent to `tls_vmod` modulo `align`
        // (ELF Variant I, matching `StaticTlsLayout::compute`).
        let offset = if align.is_power_of_two() {
            tcb_size.saturating_add(info.tls_vmod.wrapping_sub(tcb_size) & (align - 1))
        } else if info.tls_vmod >= tcb_size {
            info.tls_vmod
        } else {
            let rem = (tcb_size - info.tls_vmod) % align;
            if rem == 0 {
                tcb_size
            } else {
                tcb_size.saturating_add(align - rem)
            }
        };
        tp.wrapping_add(offset) as *mut c_void
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = align;
        std::ptr::null_mut()
    }
}

#[cfg(feature = "standalone")]
fn is_standalone_main_handle(handle: *mut c_void) -> bool {
    abi::is_main_program_handle(handle)
        || standalone_main_info().is_some_and(|info| info.map_ptr == handle as usize)
}

#[cfg(feature = "standalone")]
unsafe fn standalone_main_query(request: c_int, result: *mut c_void) -> Outcome {
    match request {
        1 => unsafe { store(result, 0 as c_long) }, // RTLD_DI_LMID
        2 => {
            // RTLD_DI_LINKMAP
            let info = standalone_main_info().ok_or(ERR_QUERY)?;
            unsafe { store(result, info.map_ptr as *mut c_void) }
        }
        4 | 5 => {
            let context = search::SearchContext::process();
            let origin_cstr = standalone_main_origin();
            let origin_path = origin_cstr
                .as_ref()
                .map(|c| std::path::Path::new(std::ffi::OsStr::from_bytes(c.as_bytes())));
            let (rpath, runpath, no_default) =
                abi::standalone_main_search_metadata().unwrap_or((None, None, false));
            let paths = search::SearchPaths::from_raw_dynamic(
                rpath.as_deref(),
                runpath.as_deref(),
                no_default,
                origin_path,
                &context,
            );
            let dirs = paths.search_directories(&[], &context);
            unsafe { store_serinfo(request, result, &dirs) }
        }
        6 => {
            // RTLD_DI_ORIGIN
            let origin = standalone_main_origin().ok_or(ERR_QUERY)?;
            let bytes = origin.as_bytes_with_nul();
            if !output_fits(result, bytes.len()) {
                return Err(ERR_OUTPUT);
            }
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), result.cast(), bytes.len()) };
            Ok(0)
        }
        9 => {
            // RTLD_DI_TLS_MODID: main executable carries module ID 1 when it has PT_TLS, else 0.
            let (modid, _) = standalone_main_tls_info().ok_or(ERR_QUERY)?;
            unsafe { store(result, modid) }
        }
        10 => {
            // RTLD_DI_TLS_DATA: current thread's main-module static TLS block (or NULL if no PT_TLS).
            let (_, data) = standalone_main_tls_info().ok_or(ERR_QUERY)?;
            unsafe { store(result, data) }
        }
        11 => {
            // RTLD_DI_PHDR returns the program header count on success.
            let info = standalone_main_info().ok_or(ERR_QUERY)?;
            let count = c_int::try_from(info.phdr_count).map_err(|_| ERR_QUERY)?;
            unsafe { store(result, info.phdr_addr as *const libc::Elf64_Phdr) }?;
            Ok(count)
        }
        _ => Err(ERR_REQUEST),
    }
}

#[cfg(feature = "standalone")]
unsafe fn standalone_startup_query(
    info: &abi::StandaloneStartupObjectInfo,
    request: c_int,
    result: *mut c_void,
) -> Outcome {
    match request {
        1 => unsafe { store(result, 0 as c_long) }, // RTLD_DI_LMID
        2 => unsafe { store(result, info.map_ptr as *mut c_void) }, // RTLD_DI_LINKMAP
        4 | 5 => {
            let context = search::SearchContext::process();
            let origin_path = info
                .origin
                .as_deref()
                .map(|bytes| std::path::Path::new(std::ffi::OsStr::from_bytes(bytes)));
            let paths = search::SearchPaths::from_raw_dynamic(
                info.rpath.as_deref(),
                info.runpath.as_deref(),
                info.no_default,
                origin_path,
                &context,
            );
            let inherited = if info.runpath.is_none() {
                let main_origin_cstr = standalone_main_origin();
                let main_origin_path = main_origin_cstr
                    .as_ref()
                    .map(|c| std::path::Path::new(std::ffi::OsStr::from_bytes(c.as_bytes())));
                let (main_rpath, main_runpath, main_no_default) =
                    abi::standalone_main_search_metadata().unwrap_or((None, None, false));
                search::SearchPaths::from_raw_dynamic(
                    main_rpath.as_deref(),
                    main_runpath.as_deref(),
                    main_no_default,
                    main_origin_path,
                    &context,
                )
                .child_rpaths(&[])
            } else {
                Vec::new()
            };
            let dirs = paths.search_directories(&inherited, &context);
            unsafe { store_serinfo(request, result, &dirs) }
        }
        6 => {
            let raw_origin = info.origin.as_deref().ok_or(ERR_QUERY)?;
            let origin = CString::new(raw_origin).map_err(|_| ERR_QUERY)?;
            let bytes = origin.as_bytes_with_nul();
            if !output_fits(result, bytes.len()) {
                return Err(ERR_OUTPUT);
            }
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), result.cast(), bytes.len()) };
            Ok(0)
        }
        9 => unsafe { store(result, info.tls_modid) }, // RTLD_DI_TLS_MODID
        10 => unsafe { store(result, info.tls_data) }, // RTLD_DI_TLS_DATA
        11 => {
            let count = c_int::try_from(info.phdr_count).map_err(|_| ERR_QUERY)?;
            unsafe { store(result, info.phdr_addr as *const libc::Elf64_Phdr) }?;
            Ok(count)
        }
        _ => Err(ERR_REQUEST),
    }
}

/// Native-plugin dlinfo routing for native, synthetic-main and host handles.
/// Native imports and caller-relative lookups bind here; the older direct
/// public compatibility export is a separate integration surface.
///
/// # Safety
/// result obeys the GNU request-specific writable-buffer contract; handle is
/// a live loader handle (stale tagged native handles are rejected defensively).
pub unsafe extern "C" fn query(handle: *mut c_void, request: c_int, result: *mut c_void) -> c_int {
    let outcome = if handle.is_null() || handle as usize == core::RTLD_NEXT {
        Err(core::ERR_INVALID_HANDLE)
    } else if result.is_null() {
        // Preserve the public wrapper's existing null-output errno contract.
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        Err(ERR_OUTPUT)
    } else if ifunc::active() {
        // No unpublished native identity can masquerade as a host handle.
        Err(ERR_QUERY)
    } else {
        // The main sentinel is byte-aligned and can have any low byte: test it
        // before applying the tagged-native-ID classifier.
        let owned = if abi::is_main_program_handle(handle) {
            None
        } else {
            unsafe { native_query(handle, request, result) }
        };
        if let Some(outcome) = owned {
            return match outcome {
                Ok(rc) => {
                    abi::clear_dlerror();
                    rc
                }
                Err(message) => {
                    abi::set_dlerror(message);
                    -1
                }
            };
        }
        #[cfg(not(feature = "standalone"))]
        {
            unsafe { host_query(handle, request, result) }
        }
        #[cfg(feature = "standalone")]
        {
            if is_standalone_main_handle(handle) {
                unsafe { standalone_main_query(request, result) }
            } else if let Some(startup) = abi::standalone_startup_object_by_link_map(handle) {
                if startup.is_main {
                    unsafe { standalone_main_query(request, result) }
                } else {
                    unsafe { standalone_startup_query(&startup, request, result) }
                }
            } else {
                Err(core::ERR_INVALID_HANDLE)
            }
        }
    };
    match outcome {
        Ok(rc) => {
            abi::clear_dlerror();
            rc
        }
        Err(message) => {
            abi::set_dlerror(message);
            -1
        }
    }
}

/// These versions belong to the introspection functions, not the generic
/// builtin allowlist. An ordinary DSO definition is considered before fallback.
pub(crate) fn resolver_address(name: &str, version: Option<&str>) -> Option<u64> {
    let compatibility = if cfg!(target_arch = "aarch64") {
        "GLIBC_2.17"
    } else {
        "GLIBC_2.3.3"
    };
    if version.is_some_and(|version| version != compatibility && version != "GLIBC_2.34") {
        return None;
    }
    match name {
        "dlinfo" => Some(query as *const () as usize as u64),
        "dladdr1" => Some(address_query as *const () as usize as u64),
        _ => None,
    }
}

/// Native-aware dladdr1 used by plugin imports and dynamically obtained APIs.
/// Public compatibility exports remain in glibc_internal_abi; fallback there
/// handles host/startup addresses without recursively invoking this entry.
///
/// # Safety
/// The output objects must satisfy dladdr1's request-specific C ABI contract.
pub unsafe extern "C" fn address_query(
    address: *const c_void,
    info: *mut c_void,
    extra: *mut *mut c_void,
    flags: c_int,
) -> c_int {
    if unsafe { super::inspection::address_info_extra(address, info.cast(), extra, flags) } {
        return 1;
    }
    unsafe { crate::glibc_internal_abi::dladdr1(address, info, extra, flags) }
}
