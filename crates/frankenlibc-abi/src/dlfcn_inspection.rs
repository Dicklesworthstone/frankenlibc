//! Inspection of ABI-owned native DSOs, independent of the host link map.
//!
//! Object and symbol names belong to the resident DSO, not temporary lookup
//! buffers. No registry reference escapes a lookup. Program-header iteration
//! (below) separately pins the complete snapshot across foreign callbacks.

use std::ffi::{CStr, c_void};

use frankenlibc_core::elf::{Elf64Symbol, LoadedObject, ProgramType};

use super::{NATIVE_DSOS, NativeDso, OPERATIONS};

/// Linux x86_64/aarch64 `struct dl_find_object` ABI (`<dlfcn.h>`, glibc >= 2.35).
#[repr(C)]
pub(crate) struct DlFindObject {
    pub dlfo_flags: u64,
    pub dlfo_map_start: *mut c_void,
    pub dlfo_map_end: *mut c_void,
    pub dlfo_link_map: *mut c_void,
    pub dlfo_eh_frame: *mut c_void,
    pub dlfo_sframe: *mut c_void,
    pub __dlfo_reserved: [u64; 6],
}

const _: () = {
    assert!(std::mem::size_of::<DlFindObject>() == 96);
};

/// Resolve a natively `dlopen`-ed object for `_dl_find_object` (used by `libgcc_s`
/// `_Unwind_Find_FDE` for C++ exception unwinding across native DSOs).
///
/// # Safety
/// `result` must point to writable `struct dl_find_object` storage.
pub(crate) unsafe fn find_object(address: *const c_void, result: *mut DlFindObject) -> bool {
    if address.is_null() || result.is_null() {
        return false;
    }
    let Some(registry) = NATIVE_DSOS.get() else {
        return false;
    };
    // `_dl_find_object` may be invoked from crash/profiling signal handlers while
    // `OPERATIONS` or `NATIVE_DSOS` is locked on this or another thread; never
    // block on either lock inside signal context, while preserving blocking
    // `OPERATIONS.lock()` for normal C++ exception unwinding.
    let in_signal = crate::malloc_abi::signal_handler_context_now().unwrap_or(true);
    let _operation = if in_signal {
        match OPERATIONS.try_lock() {
            Some(guard) => guard,
            None => return false,
        }
    } else {
        OPERATIONS.lock()
    };
    let dsos = if in_signal {
        let Ok(guard) = registry.try_lock() else {
            return false;
        };
        guard
    } else {
        registry.lock().unwrap_or_else(|e| e.into_inner())
    };
    let Some(dso) = dsos
        .iter()
        .find(|dso| contains_address(dso, address as usize))
    else {
        return false;
    };
    let map_end_rel = dso
        .object
        .program_headers
        .iter()
        .filter(|header| header.is_load())
        .filter_map(|header| header.p_vaddr.checked_add(header.p_memsz))
        .max()
        .unwrap_or(0);
    let map_end = dso
        .object
        .base
        .checked_add(map_end_rel)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(dso.mapping.base.saturating_add(dso.mapping.len))
        .min(dso.mapping.base.saturating_add(dso.mapping.len));
    let eh_frame = dso
        .object
        .program_headers
        .iter()
        .find(|header| header.p_type == ProgramType::GnuEhFrame)
        .and_then(|header| dso.object.base.checked_add(header.p_vaddr))
        .and_then(|addr| usize::try_from(addr).ok())
        .map_or(std::ptr::null_mut(), |addr| addr as *mut c_void);
    let out = DlFindObject {
        dlfo_flags: 0,
        dlfo_map_start: dso.mapping.base as *mut c_void,
        dlfo_map_end: map_end as *mut c_void,
        dlfo_link_map: dso.info.address(),
        dlfo_eh_frame: eh_frame,
        dlfo_sframe: std::ptr::null_mut(),
        __dlfo_reserved: [0u64; 6],
    };
    // SAFETY: caller supplied writable `struct dl_find_object` storage.
    unsafe { result.write(out) };
    true
}

/// Match the loaded image, including its inter-segment reservation, but not
/// the page-rounded tail after the last PT_LOAD's p_memsz. No queried address
/// is dereferenced. The first mapped address can differ from the ELF load bias.
fn contains_address(dso: &NativeDso, address: usize) -> bool {
    let Some(image_offset) = address.checked_sub(dso.mapping.base) else {
        return false;
    };
    let Some(offset) = (address as u64).checked_sub(dso.object.base) else {
        return false;
    };
    let end = dso
        .object
        .program_headers
        .iter()
        .filter(|header| header.is_load())
        .filter_map(|header| header.p_vaddr.checked_add(header.p_memsz))
        .max()
        .unwrap_or(0);
    offset < end && image_offset < dso.mapping.len
}

fn symbol_name<'a>(object: &'a LoadedObject, symbol: &Elf64Symbol) -> Option<&'a CStr> {
    // ELF names are bytes, not necessarily UTF-8. Reuse the retained dynstr
    // allocation so the returned C string survives subsequent dlfcn calls.
    let bytes = object.dynstr.get(symbol.st_name as usize..)?;
    let name = CStr::from_bytes_until_nul(bytes).ok()?;
    (!name.to_bytes().is_empty()).then_some(name)
}

fn symbol_start(object: &LoadedObject, symbol: &Elf64Symbol, address: u64) -> Option<u64> {
    // STB_GLOBAL, STB_WEAK and STB_GNU_UNIQUE; STV_DEFAULT or STV_PROTECTED.
    // TLS values are offsets, not process addresses. Merely inspecting an
    // IFUNC must never invoke its resolver.
    if !symbol.is_defined()
        || !matches!(symbol.st_info >> 4, 1 | 2 | 10)
        || !matches!(symbol.st_other & 3, 0 | 3)
        || !matches!(symbol.st_info & 15, 0 | 1 | 2 | 10)
    {
        return None;
    }
    let start = symbol.definition_address(object.base)?;
    let offset = address.checked_sub(start)?;
    // A zero-sized symbol matches its exact address, not all later bytes.
    // A nonzero-sized symbol does not claim its one-past-the-end address.
    (offset < symbol.st_size || (symbol.st_size == 0 && offset == 0)).then_some(start)
}

/// Resolve a native object without invoking user code or a host loader.
///
/// # Safety
/// `info` must be writable Dl_info storage. The caller must retain the DSO
/// while using returned pointers, just as for host dladdr/dlsym pointers.
pub(crate) unsafe fn address_info(address: *const c_void, info: *mut libc::Dl_info) -> bool {
    unsafe { address_info_extra(address, info, std::ptr::null_mut(), 0) }
}

/// Shared dladdr/dladdr1 selection. Extra ELF pointers are backed by the DSO,
/// not Rust's layout-unstable Elf64Symbol value or a stack-local copy.
/// Unknown flags leave extra_info untouched, matching the host interface.
///
/// # Safety
/// In addition to address_info's contract, extra_info, when non-null and the
/// flag is recognized, must point to a writable pointer-sized output object.
pub(crate) unsafe fn address_info_extra(
    address: *const c_void,
    info: *mut libc::Dl_info,
    extra_info: *mut *mut c_void,
    flags: std::ffi::c_int,
) -> bool {
    if address.is_null() || info.is_null() {
        return false;
    }
    // Do not initialize the native loader merely because bootstrap code asks
    // about an address in the host. No native DSO can predate this registry.
    let Some(registry) = NATIVE_DSOS.get() else {
        return false;
    };
    let _operation = OPERATIONS.lock();
    let dsos = registry
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(dso) = dsos
        .iter()
        .find(|dso| contains_address(dso, address as usize))
    else {
        return false;
    };
    // Retiring DSOs remain inspectable while their finalizers execute.
    let mut result = libc::Dl_info {
        dli_fname: dso.name.as_ptr(),
        dli_fbase: dso.mapping.base as *mut c_void,
        dli_sname: std::ptr::null(),
        dli_saddr: std::ptr::null_mut(),
    };
    let mut best = None;
    let mut selected = None;
    for (index, symbol) in dso.object.dynsym.iter().enumerate() {
        let Some(start) = symbol_start(&dso.object, symbol, address as usize as u64) else {
            continue;
        };
        if best.is_some_and(|previous| start <= previous) {
            continue;
        }
        let Some(name) = symbol_name(&dso.object, symbol) else {
            continue;
        };
        best = Some(start);
        selected = Some(index);
        result.dli_sname = name.as_ptr();
        result.dli_saddr = start as usize as *mut c_void;
    }
    // SAFETY: caller supplies valid writable storage; resident allocations
    // backing both strings cannot move while this registry guard is held.
    unsafe { info.write(result) };
    if !extra_info.is_null() {
        let extra = match flags {
            1 => Some(selected.map_or(std::ptr::null_mut(), |index| dso.info.symbol(index))),
            2 => Some(dso.info.address()),
            _ => None,
        };
        // SAFETY: caller supplies pointer output storage for recognized flags.
        // Both pointees remain stable until this object's eventual unload.
        if let Some(extra) = extra {
            unsafe { extra_info.write(extra) };
        }
    }
    true
}
