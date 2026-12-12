//! Native ELF symbol preemption and per-load binding scopes.
//!
//! An ordinary default-visible definition is not necessarily its own provider.
//! Relocations search the load's scope; explicit-handle dlsym still searches
//! that handle's breadth-first dependency closure. Keep these two operations
//! separate. The pure core retains ownership of relocation arithmetic.

use std::ffi::{c_char, c_int, c_long, c_void};

use frankenlibc_core::dlfcn::RTLD_DEEPBIND;
use frankenlibc_core::elf::relocation::{
    RelocationContext, compute_copy_relocation, compute_relocation, compute_size_relocation,
};
use frankenlibc_core::elf::{LoadedObject, ProgramType, RelocationType};

use super::{NativeDso, Resolver, lookup_order, unique};

/// Both the historical DT_SYMBOLIC tag and DF_SYMBOLIC request own-object
/// lookup before the normal global scope. Parse runtime metadata, not linker
/// command lines: a stripped or independently produced DSO has the same ABI.
pub(super) fn symbolic(bytes: &[u8], object: &LoadedObject) -> Option<bool> {
    let mut symbolic = false;
    for header in &object.program_headers {
        if header.p_type != ProgramType::Dynamic {
            continue;
        }
        let offset = usize::try_from(header.p_offset).ok()?;
        let size = usize::try_from(header.p_filesz).ok()?;
        let entries = bytes.get(offset..offset.checked_add(size)?)?;
        if size % 16 != 0 {
            return None;
        }
        let mut terminated = false;
        for entry in entries.as_chunks::<16>().0 {
            let tag = i64::from_le_bytes(entry[..8].try_into().ok()?);
            let value = u64::from_le_bytes(entry[8..].try_into().ok()?);
            match tag {
                0 => {
                    terminated = true;
                    break;
                }
                16 => symbolic = true,
                30 => symbolic |= value & 2 != 0,
                _ => {}
            }
        }
        if !terminated {
            return None;
        }
    }
    Some(symbolic)
}

pub(super) struct SplitScope<'a> {
    pub(super) before_process: Vec<&'a NativeDso>,
    pub(super) after_process: Vec<&'a NativeDso>,
}

pub(super) fn split_scope<'a>(
    resident: &'a [NativeDso],
    pending: &'a [NativeDso],
    root: usize,
    requester: &'a NativeDso,
    flags: c_int,
) -> Option<SplitScope<'a>> {
    let local = lookup_order(resident, pending, root);
    let global = super::global_scope_order(resident, requester.namespace_id);
    let mut before_ids = Vec::new();
    let mut after_ids = Vec::new();
    if requester.symbolic {
        before_ids.push(requester.id);
    }
    if flags & RTLD_DEEPBIND != 0 {
        for id in local {
            if !before_ids.contains(&id) {
                before_ids.push(id);
            }
        }
        for id in global {
            if !before_ids.contains(&id) && !after_ids.contains(&id) {
                after_ids.push(id);
            }
        }
    } else {
        for id in global.into_iter().chain(local) {
            if !before_ids.contains(&id) && !after_ids.contains(&id) {
                after_ids.push(id);
            }
        }
    }
    let mut before_process = Vec::with_capacity(before_ids.len());
    for id in before_ids {
        let dso = super::find(resident, pending, id)?;
        if dso.retiring {
            return None;
        }
        before_process.push(dso);
    }
    let mut after_process = Vec::with_capacity(after_ids.len());
    for id in after_ids {
        let dso = super::find(resident, pending, id)?;
        if dso.retiring {
            return None;
        }
        after_process.push(dso);
    }
    Some(SplitScope {
        before_process,
        after_process,
    })
}

#[derive(Clone, Copy)]
pub(super) struct Definition {
    pub(super) address: u64,
    // None for runtime builtins whose symbol-table metadata is not available.
    // A real zero-sized definition and an unresolved weak symbol are Some(0).
    pub(super) size: Option<u64>,
    pub(super) provider: Option<usize>,
    pub(super) indirect: bool,
}

fn own_definition(dso: &NativeDso, index: usize) -> Option<Definition> {
    let symbol = dso.object.dynsym.get(index)?;
    if !symbol.is_defined() || symbol.is_tls() {
        return None;
    }
    Some(Definition {
        address: symbol.definition_address(dso.object.base)?,
        size: Some(symbol.st_size),
        provider: Some(dso.id),
        indirect: symbol.is_ifunc(),
    })
}

pub(super) type StartupSnapshotCell =
    std::cell::OnceCell<Option<super::super::StartupProcessSnapshot>>;

fn lookup_startup_non_libc(
    startup_snapshot: &StartupSnapshotCell,
    symbol: &[u8],
    version: Option<&[u8]>,
    relocation_hidden: Option<bool>,
    data_only: bool,
    resolve_ifunc: bool,
) -> super::super::StandaloneSymLookup {
    let Some(snapshot) = startup_snapshot
        .get_or_init(super::super::snapshot_startup_process_objects)
        .as_ref()
    else {
        return super::super::StandaloneSymLookup::Miss;
    };
    snapshot.lookup_non_libc_symbol_versioned_with_size(
        symbol,
        version,
        relocation_hidden,
        data_only,
        resolve_ifunc,
    )
}

fn relocation_hidden_flag(dso: &NativeDso, index: usize) -> Option<bool> {
    match dso.versions.relocation(index) {
        super::versions::Lookup::Relocation { hidden } => Some(hidden),
        super::versions::Lookup::Public => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn lookup_in_providers(
    dso: &NativeDso,
    index: usize,
    name: &str,
    version: Option<&str>,
    providers: &[&NativeDso],
    exclude_self: bool,
    reject_ifunc: bool,
    check_startup_unique: bool,
    startup_snapshot: &StartupSnapshotCell,
    unique: &unique::Transaction,
) -> Option<Result<Definition, ()>> {
    for provider in providers {
        if exclude_self && provider.id == dso.id {
            continue;
        }
        if let Some(found) = provider.versions.lookup(
            &provider.object,
            name,
            version,
            dso.versions.relocation(index),
        ) {
            if !found.is_defined() || matches!(found.st_other & 3, 1 | 2) {
                continue;
            }
            if found.is_tls() || (reject_ifunc && found.is_ifunc()) {
                return Some(Err(()));
            }
            // GNU `STB_GNU_UNIQUE` (bind == 10) enforces a single process-wide
            // data instance across `RTLD_DEEPBIND` / `DT_SYMBOLIC` boundaries:
            // check startup non-libc DSOs (data objects only) before publishing
            // a separate native copy.
            if check_startup_unique
                && (found.st_info >> 4) == 10
                && version.is_none_or(|v| !v.starts_with("GLIBC_"))
            {
                match lookup_startup_non_libc(
                    startup_snapshot,
                    name.as_bytes(),
                    version.map(str::as_bytes),
                    relocation_hidden_flag(dso, index),
                    true,
                    false,
                ) {
                    super::super::StandaloneSymLookup::Hit(address, st_size, _is_ifunc) => {
                        return Some(Ok(Definition {
                            address: address as usize as u64,
                            size: Some(st_size),
                            provider: None,
                            indirect: false,
                        }));
                    }
                    super::super::StandaloneSymLookup::TlsConflict => return Some(Err(())),
                    super::super::StandaloneSymLookup::Miss => {}
                }
            }
            let Some(selected) = unique.select(provider, found) else {
                return Some(Err(()));
            };
            let Some(address) = selected.address() else {
                return Some(Err(()));
            };
            return Some(Ok(Definition {
                address,
                size: Some(selected.symbol.st_size),
                provider: Some(selected.provider),
                indirect: !reject_ifunc && selected.symbol.is_ifunc(),
            }));
        }
    }
    None
}

pub(super) fn select(
    dso: &NativeDso,
    index: usize,
    scope: &SplitScope<'_>,
    startup_snapshot: &StartupSnapshotCell,
    unique: &unique::Transaction,
) -> Option<Definition> {
    let symbol = dso.object.dynsym.get(index)?;
    if symbol.is_tls() {
        return None;
    }
    // Local/hidden/internal/protected references cannot be interposed, even
    // when the process has an earlier definition with exactly the same name.
    if symbol.is_local() || symbol.st_other & 3 != 0 {
        if symbol.is_defined() {
            return own_definition(dso, index);
        }
        return symbol.is_weak().then_some(Definition {
            address: 0,
            size: Some(0),
            provider: None,
            indirect: false,
        });
    }
    let name = dso.object.symbol_name(symbol)?;
    let version = dso.versions.name(index);
    // Native module IDs and native __dso_handle values must never reach the
    // host runtime. Use the same version-checked private ABI path as ordinary
    // resolution; prebinding must not bypass newly implemented runtime hooks.
    if symbol.is_undefined()
        && matches!(
            name,
            "__tls_get_addr"
                | "__cxa_thread_atexit_impl"
                | "__cxa_atexit"
                | "__cxa_finalize"
                | "__register_atfork"
        )
    {
        let runtime = Resolver {
            scope: Vec::new(),
            before_process_len: 0,
            providers: std::cell::RefCell::new(Vec::new()),
            unique: None,
        };
        let address =
            frankenlibc_core::elf::SymbolLookup::lookup_versioned(&runtime, name, version)?;
        return Some(Definition {
            address,
            size: None,
            provider: None,
            indirect: false,
        });
    }
    if let Some(found) = lookup_in_providers(
        dso,
        index,
        name,
        version,
        &scope.before_process,
        false,
        false,
        true,
        startup_snapshot,
        unique,
    ) {
        return found.ok();
    }
    // Non-DEEPBIND/non-SYMBOLIC relocations search the main executable
    // (`-rdynamic`) and startup DSOs (excluding FrankenLibC and host runtime)
    // BEFORE `after_process` (loaded native plugins), matching ELF global
    // preemption order in ALL builds (`default`, `owned-tls-cache`, `standalone`).
    // Startup `STT_GNU_IFUNC` resolvers are deferred to `dlfcn_ifunc::execute`
    // (`resolve_ifunc = false`) so user machine code never runs under `registry().lock()`.
    if version.is_none_or(|v| !v.starts_with("GLIBC_")) {
        match lookup_startup_non_libc(
            startup_snapshot,
            name.as_bytes(),
            version.map(str::as_bytes),
            relocation_hidden_flag(dso, index),
            false,
            false,
        ) {
            super::super::StandaloneSymLookup::Hit(address, st_size, is_ifunc) => {
                return Some(Definition {
                    address: address as usize as u64,
                    size: Some(st_size),
                    provider: None,
                    indirect: is_ifunc,
                });
            }
            super::super::StandaloneSymLookup::TlsConflict => return None,
            super::super::StandaloneSymLookup::Miss => {}
        }
    }
    if let Some(found) = lookup_in_providers(
        dso,
        index,
        name,
        version,
        &scope.after_process,
        false,
        false,
        false,
        startup_snapshot,
        unique,
    ) {
        return found.ok();
    }
    if let Some(address) = super::lookup::bound_resolver_address(dso, name, version) {
        return address
            .map(|address| Definition {
                address,
                size: None,
                provider: None,
                indirect: false,
            })
            .or_else(|| {
                symbol.is_weak().then_some(Definition {
                    address: 0,
                    size: Some(0),
                    provider: None,
                    indirect: false,
                })
            });
    }
    // Check runtime data globals BEFORE function `runtime_export` so shared
    // symbols like `stdin`/`stdout`/`stderr`/`tzname`/`timezone`/`daylight`
    // retain exact `size: Some(...)` metadata for `R_X86_64_SIZE*` and
    // `R_X86_64_COPY` relocations, and enforce exact per-symbol versioning.
    if let Some(data) = runtime_data_export_checked(name, version) {
        return data
            .map(|(address, size)| Definition {
                address,
                size: Some(size),
                provider: None,
                indirect: false,
            })
            .or_else(|| {
                symbol.is_weak().then_some(Definition {
                    address: 0,
                    size: Some(0),
                    provider: None,
                    indirect: false,
                })
            });
    }
    // A recognized runtime name owns its version decision. In particular,
    // the generic GLIBC allowlist must not resurrect malloc@GLIBC_2.34, and
    // an unsupported fmemopen version must not pick a host FILE producer.
    // Scoped DSO definitions above still win, including custom versions.
    if let Some(address) = super::lookup::runtime_export(name, version) {
        return address
            .map(|address| Definition {
                address,
                size: None,
                provider: None,
                indirect: false,
            })
            .or_else(|| {
                symbol.is_weak().then_some(Definition {
                    address: 0,
                    size: Some(0),
                    provider: None,
                    indirect: false,
                })
            });
    }
    // Keep ordinary builtin fallback on the same ABI/version path too. An
    // empty scope cannot accidentally select a different native provider.
    let runtime = Resolver {
        scope: Vec::new(),
        before_process_len: 0,
        providers: std::cell::RefCell::new(Vec::new()),
        unique: None,
    };
    // Share the extended allocation/string runtime with dynamic native
    // lookups, only after ordinary scope and version selection have missed.
    if let Some(address) =
        frankenlibc_core::elf::SymbolLookup::lookup_versioned(&runtime, name, version)
            .or_else(|| super::lookup::resolver_address(name, version))
    {
        return Some(Definition {
            address,
            size: None,
            provider: None,
            indirect: false,
        });
    }
    // Standalone startup non-libc lookup already ran between `before_process`
    // and `after_process` above in ELF preemption order.
    symbol.is_weak().then_some(Definition {
        address: 0,
        size: Some(0),
        provider: None,
        indirect: false,
    })
}

/// Authoritative runtime data global lookup distinguishing an unknown name
/// (`None`) from a known global with an unsupported version (`Some(None)`).
pub(super) fn runtime_data_export_checked(
    name: &str,
    version: Option<&str>,
) -> Option<Option<(u64, u64)>> {
    let baseline = if cfg!(target_arch = "aarch64") {
        "GLIBC_2.17"
    } else {
        "GLIBC_2.2.5"
    };
    // Compat-only symbols (no default `@@` version in glibc 2.32+): require an
    // explicit matching version tag and reject unversioned `dlsym` (`None`).
    match name {
        "sys_siglist" | "_sys_siglist" => {
            let addr = if name == "sys_siglist" {
                core::ptr::addr_of!(crate::string_abi::sys_siglist) as usize as u64
            } else {
                core::ptr::addr_of!(crate::string_abi::_sys_siglist) as usize as u64
            };
            let max_size = core::mem::size_of_val(&crate::string_abi::sys_siglist) as u64;
            let resolved = if cfg!(target_arch = "aarch64") {
                (version == Some(baseline)).then_some((addr, max_size))
            } else {
                match version {
                    Some("GLIBC_2.2.5") => Some((addr, 512u64.min(max_size))),
                    Some("GLIBC_2.3.3") => Some((addr, 520u64.min(max_size))),
                    _ => None,
                }
            };
            return Some(resolved);
        }
        "sys_sigabbrev" => {
            let addr =
                core::ptr::addr_of!(crate::glibc_internal_abi::sys_sigabbrev) as usize as u64;
            let max_size = core::mem::size_of::<[*const c_char; 65]>() as u64;
            let resolved = if cfg!(target_arch = "aarch64") {
                (version == Some(baseline)).then_some((addr, max_size))
            } else {
                match version {
                    Some("GLIBC_2.2.5") => Some((addr, 512u64.min(max_size))),
                    Some("GLIBC_2.3.3") => Some((addr, 520u64.min(max_size))),
                    _ => None,
                }
            };
            return Some(resolved);
        }
        "sys_nerr" | "_sys_nerr" => {
            // glibc pins `sys_nerr`/`_sys_nerr` per version to match the exact
            // element count of that version's `sys_errlist` COPY relocation
            // (125@2.2.5, 126@2.3, 132@2.4, 135@2.12).
            static SYS_NERR_2_2_5: c_int = 125;
            static SYS_NERR_2_3: c_int = 126;
            static SYS_NERR_2_4: c_int = 132;
            let addr_latest = if name == "sys_nerr" {
                core::ptr::addr_of!(crate::glibc_internal_abi::sys_nerr) as usize as u64
            } else {
                core::ptr::addr_of!(crate::glibc_internal_abi::_sys_nerr) as usize as u64
            };
            let resolved_addr = if cfg!(target_arch = "aarch64") {
                (version == Some(baseline)).then_some(addr_latest)
            } else {
                match version {
                    Some("GLIBC_2.2.5") => {
                        Some(core::ptr::addr_of!(SYS_NERR_2_2_5) as usize as u64)
                    }
                    Some("GLIBC_2.3") => Some(core::ptr::addr_of!(SYS_NERR_2_3) as usize as u64),
                    Some("GLIBC_2.4") => Some(core::ptr::addr_of!(SYS_NERR_2_4) as usize as u64),
                    Some("GLIBC_2.12") => Some(addr_latest),
                    _ => None,
                }
            };
            return Some(resolved_addr.map(|addr| (addr, core::mem::size_of::<c_int>() as u64)));
        }
        "sys_errlist" | "_sys_errlist" => {
            let addr = if name == "sys_errlist" {
                core::ptr::addr_of!(crate::glibc_internal_abi::sys_errlist) as usize as u64
            } else {
                core::ptr::addr_of!(crate::glibc_internal_abi::_sys_errlist) as usize as u64
            };
            let max_size = core::mem::size_of::<[*const c_char; 135]>() as u64;
            let resolved = if cfg!(target_arch = "aarch64") {
                (version == Some(baseline)).then_some((addr, max_size))
            } else {
                match version {
                    Some("GLIBC_2.2.5") => Some((addr, 1000u64.min(max_size))),
                    Some("GLIBC_2.3") => Some((addr, 1008u64.min(max_size))),
                    Some("GLIBC_2.4") => Some((addr, 1056u64.min(max_size))),
                    Some("GLIBC_2.12") => Some((addr, 1080u64.min(max_size))),
                    _ => None,
                }
            };
            return Some(resolved);
        }
        "__ctype_b" => {
            let addr = core::ptr::addr_of!(crate::glibc_internal_abi::__ctype_b) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*const u16>() as u64)),
            );
        }
        "__ctype_tolower" => {
            let addr =
                core::ptr::addr_of!(crate::glibc_internal_abi::__ctype_tolower) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*const c_int>() as u64)),
            );
        }
        "__ctype_toupper" => {
            let addr =
                core::ptr::addr_of!(crate::glibc_internal_abi::__ctype_toupper) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*const c_int>() as u64)),
            );
        }
        "__ctype32_b" => {
            let addr = core::ptr::addr_of!(crate::glibc_internal_abi::__ctype32_b) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*const std::ffi::c_uint>() as u64)),
            );
        }
        "__ctype32_tolower" => {
            let addr =
                core::ptr::addr_of!(crate::glibc_internal_abi::__ctype32_tolower) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*const c_int>() as u64)),
            );
        }
        "__ctype32_toupper" => {
            let addr =
                core::ptr::addr_of!(crate::glibc_internal_abi::__ctype32_toupper) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*const c_int>() as u64)),
            );
        }
        "__morecore" => {
            let addr = core::ptr::addr_of!(crate::glibc_internal_abi::__morecore) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_void>() as u64)),
            );
        }
        "_res_opcodes" => {
            let addr = core::ptr::addr_of!(crate::resolv_abi::_res_opcodes) as usize as u64;
            return Some((version == Some(baseline)).then_some((
                addr,
                core::mem::size_of_val(&crate::resolv_abi::_res_opcodes) as u64,
            )));
        }
        "_res" => {
            let addr = core::ptr::addr_of!(crate::glibc_internal_abi::_res) as usize as u64;
            return Some((version == Some(baseline)).then_some((addr, 568)));
        }
        "loc1" => {
            let addr = core::ptr::addr_of!(crate::glibc_internal_abi::loc1) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_char>() as u64)),
            );
        }
        "loc2" => {
            let addr = core::ptr::addr_of!(crate::glibc_internal_abi::loc2) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_char>() as u64)),
            );
        }
        "locs" => {
            let addr = core::ptr::addr_of!(crate::glibc_internal_abi::locs) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_char>() as u64)),
            );
        }
        "_obstack" => {
            let addr = core::ptr::addr_of!(crate::glibc_internal_abi::_obstack) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_void>() as u64)),
            );
        }
        "_null_auth" => {
            let addr = core::ptr::addr_of!(crate::glibc_internal_abi::_null_auth) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<[u64; 3]>() as u64)),
            );
        }
        "rpc_createerr" => {
            let addr =
                core::ptr::addr_of!(crate::glibc_internal_abi::rpc_createerr) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<[u64; 4]>() as u64)),
            );
        }
        "svc_fdset" => {
            let addr = core::ptr::addr_of!(crate::glibc_internal_abi::svc_fdset) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<libc::fd_set>() as u64)),
            );
        }
        "svc_pollfd" => {
            let addr = core::ptr::addr_of!(crate::glibc_internal_abi::svc_pollfd) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_void>() as u64)),
            );
        }
        "svc_max_pollfd" => {
            let addr =
                core::ptr::addr_of!(crate::glibc_internal_abi::svc_max_pollfd) as usize as u64;
            return Some(
                (version == Some(baseline)).then_some((addr, core::mem::size_of::<c_int>() as u64)),
            );
        }
        "__malloc_hook" => {
            let addr =
                core::ptr::addr_of!(crate::glibc_internal_abi::__malloc_hook) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_void>() as u64)),
            );
        }
        "__free_hook" => {
            let addr = core::ptr::addr_of!(crate::glibc_internal_abi::__free_hook) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_void>() as u64)),
            );
        }
        "__realloc_hook" => {
            let addr =
                core::ptr::addr_of!(crate::glibc_internal_abi::__realloc_hook) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_void>() as u64)),
            );
        }
        "__memalign_hook" => {
            let addr =
                core::ptr::addr_of!(crate::glibc_internal_abi::__memalign_hook) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_void>() as u64)),
            );
        }
        "__malloc_initialize_hook" => {
            let addr = core::ptr::addr_of!(crate::glibc_internal_abi::__malloc_initialize_hook)
                as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_void>() as u64)),
            );
        }
        "__after_morecore_hook" => {
            let addr = core::ptr::addr_of!(crate::glibc_internal_abi::__after_morecore_hook)
                as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_void>() as u64)),
            );
        }
        "mallwatch" => {
            let addr = core::ptr::addr_of!(crate::glibc_internal_abi::mallwatch) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_void>() as u64)),
            );
        }
        "svcauthdes_stats" => {
            let addr =
                core::ptr::addr_of!(crate::glibc_internal_abi::svcauthdes_stats) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<[libc::c_ulong; 3]>() as u64)),
            );
        }
        "__key_decryptsession_pk_LOCAL" => {
            let addr =
                core::ptr::addr_of!(crate::rpc_abi::__key_decryptsession_pk_LOCAL) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_void>() as u64)),
            );
        }
        "__key_encryptsession_pk_LOCAL" => {
            let addr =
                core::ptr::addr_of!(crate::rpc_abi::__key_encryptsession_pk_LOCAL) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_void>() as u64)),
            );
        }
        "__key_gendes_LOCAL" => {
            let addr = core::ptr::addr_of!(crate::rpc_abi::__key_gendes_LOCAL) as usize as u64;
            return Some(
                (version == Some(baseline))
                    .then_some((addr, core::mem::size_of::<*mut c_void>() as u64)),
            );
        }
        _ => {}
    }

    let (addr, size, expected_version) = match name {
        "__libc_single_threaded" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__libc_single_threaded) as usize as u64,
            core::mem::size_of::<u8>() as u64,
            "GLIBC_2.32",
        ),
        #[cfg(target_arch = "aarch64")]
        "__stack_chk_guard" => (
            core::ptr::addr_of!(crate::unistd_abi::__stack_chk_guard) as usize as u64,
            core::mem::size_of::<usize>() as u64,
            "GLIBC_2.17",
        ),
        "__signgam" => (
            core::ptr::addr_of!(crate::math_abi::__signgam) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            "GLIBC_2.23",
        ),
        "__abort_msg" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__abort_msg) as usize as u64,
            core::mem::size_of::<*mut c_char>() as u64,
            "GLIBC_PRIVATE",
        ),
        "_itoa_lower_digits" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::_itoa_lower_digits) as usize as u64,
            core::mem::size_of_val(&crate::glibc_internal_abi::_itoa_lower_digits) as u64,
            "GLIBC_PRIVATE",
        ),
        "__nptl_version" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__nptl_version) as usize as u64,
            core::mem::size_of_val(&crate::glibc_internal_abi::__nptl_version) as u64,
            "GLIBC_PRIVATE",
        ),
        "__nptl_nthreads" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__nptl_nthreads) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            "GLIBC_PRIVATE",
        ),
        "__nptl_last_event" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__nptl_last_event) as usize as u64,
            core::mem::size_of::<*mut c_void>() as u64,
            "GLIBC_PRIVATE",
        ),
        "__nptl_threads_events" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__nptl_threads_events) as usize as u64,
            core::mem::size_of::<libc::c_ulong>() as u64,
            "GLIBC_PRIVATE",
        ),
        "__nptl_rtld_global" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__nptl_rtld_global) as usize as u64,
            core::mem::size_of::<*mut c_void>() as u64,
            "GLIBC_PRIVATE",
        ),
        "__pthread_keys" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__pthread_keys) as usize as u64,
            core::mem::size_of::<[usize; crate::glibc_internal_abi::GLIBC_PTHREAD_KEYS_USIZES]>()
                as u64,
            "GLIBC_PRIVATE",
        ),
        "in6addr_any" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::in6addr_any) as usize as u64,
            16,
            baseline,
        ),
        "in6addr_loopback" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::in6addr_loopback) as usize as u64,
            16,
            baseline,
        ),
        "__progname" => (
            core::ptr::addr_of!(crate::startup_abi::__progname) as usize as u64,
            core::mem::size_of::<*mut c_char>() as u64,
            baseline,
        ),
        "__progname_full" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__progname_full) as usize as u64,
            core::mem::size_of::<*const c_char>() as u64,
            baseline,
        ),
        "stdin" => (
            core::ptr::addr_of!(crate::stdio_abi::stdin) as usize as u64,
            core::mem::size_of::<*mut c_void>() as u64,
            baseline,
        ),
        "stdout" => (
            core::ptr::addr_of!(crate::stdio_abi::stdout) as usize as u64,
            core::mem::size_of::<*mut c_void>() as u64,
            baseline,
        ),
        "stderr" => (
            core::ptr::addr_of!(crate::stdio_abi::stderr) as usize as u64,
            core::mem::size_of::<*mut c_void>() as u64,
            baseline,
        ),
        "_IO_2_1_stdin_" => (
            core::ptr::addr_of!(crate::io_internal_abi::_IO_2_1_stdin_) as usize as u64,
            core::mem::size_of::<crate::io_internal_abi::GlibcIoFilePlus>() as u64,
            baseline,
        ),
        "_IO_2_1_stdout_" => (
            core::ptr::addr_of!(crate::io_internal_abi::_IO_2_1_stdout_) as usize as u64,
            core::mem::size_of::<crate::io_internal_abi::GlibcIoFilePlus>() as u64,
            baseline,
        ),
        "_IO_2_1_stderr_" => (
            core::ptr::addr_of!(crate::io_internal_abi::_IO_2_1_stderr_) as usize as u64,
            core::mem::size_of::<crate::io_internal_abi::GlibcIoFilePlus>() as u64,
            baseline,
        ),
        "_IO_list_all" => (
            core::ptr::addr_of!(crate::io_internal_abi::_IO_list_all) as usize as u64,
            core::mem::size_of::<*mut c_void>() as u64,
            baseline,
        ),
        "_IO_file_jumps" => (
            core::ptr::addr_of!(crate::io_internal_abi::_IO_file_jumps) as usize as u64,
            core::mem::size_of::<crate::io_internal_abi::_IO_jump_t>() as u64,
            baseline,
        ),
        "_IO_wfile_jumps" => (
            core::ptr::addr_of!(crate::io_internal_abi::_IO_wfile_jumps) as usize as u64,
            core::mem::size_of::<crate::io_internal_abi::_IO_jump_t>() as u64,
            baseline,
        ),
        "environ" | "_environ" | "__environ" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::environ) as usize as u64,
            core::mem::size_of::<*mut *mut c_char>() as u64,
            baseline,
        ),
        "optarg" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::optarg) as usize as u64,
            core::mem::size_of::<*mut c_char>() as u64,
            baseline,
        ),
        "optind" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::optind) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            baseline,
        ),
        "opterr" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::opterr) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            baseline,
        ),
        "optopt" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::optopt) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            baseline,
        ),
        "timezone" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::timezone) as usize as u64,
            core::mem::size_of::<c_long>() as u64,
            baseline,
        ),
        "__timezone" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__timezone) as usize as u64,
            core::mem::size_of::<c_long>() as u64,
            baseline,
        ),
        "daylight" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::daylight) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            baseline,
        ),
        "__daylight" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__daylight) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            baseline,
        ),
        "tzname" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::tzname) as usize as u64,
            core::mem::size_of::<[*mut c_char; 2]>() as u64,
            baseline,
        ),
        "__tzname" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__tzname) as usize as u64,
            core::mem::size_of::<[*mut c_char; 2]>() as u64,
            baseline,
        ),
        "signgam" => (
            core::ptr::addr_of!(crate::math_abi::signgam) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            baseline,
        ),
        "error_message_count" => (
            core::ptr::addr_of!(crate::stdlib_abi::error_message_count) as usize as u64,
            core::mem::size_of::<u32>() as u64,
            baseline,
        ),
        "error_one_per_line" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::error_one_per_line) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            baseline,
        ),
        "error_print_progname" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::error_print_progname) as usize as u64,
            core::mem::size_of::<*mut c_void>() as u64,
            baseline,
        ),
        "argp_err_exit_status" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::argp_err_exit_status) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            baseline,
        ),
        "argp_program_bug_address" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::argp_program_bug_address) as usize
                as u64,
            core::mem::size_of::<*const c_char>() as u64,
            baseline,
        ),
        "argp_program_version" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::argp_program_version) as usize as u64,
            core::mem::size_of::<*const c_char>() as u64,
            baseline,
        ),
        "argp_program_version_hook" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::argp_program_version_hook) as usize
                as u64,
            core::mem::size_of::<*mut c_void>() as u64,
            baseline,
        ),
        "program_invocation_name" => (
            core::ptr::addr_of!(crate::startup_abi::program_invocation_name) as usize as u64,
            core::mem::size_of::<*mut c_char>() as u64,
            baseline,
        ),
        "program_invocation_short_name" => (
            core::ptr::addr_of!(crate::startup_abi::program_invocation_short_name) as usize as u64,
            core::mem::size_of::<*mut c_char>() as u64,
            baseline,
        ),
        "_res_hconf" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::_res_hconf) as usize as u64,
            core::mem::size_of::<[u8; 72]>() as u64,
            baseline,
        ),
        "getdate_err" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::getdate_err) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            baseline,
        ),
        "re_syntax_options" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::re_syntax_options) as usize as u64,
            core::mem::size_of::<libc::c_ulong>() as u64,
            baseline,
        ),
        "re_max_failures" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::re_max_failures) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            baseline,
        ),
        "obstack_alloc_failed_handler" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::obstack_alloc_failed_handler) as usize
                as u64,
            core::mem::size_of::<*mut c_void>() as u64,
            baseline,
        ),
        "obstack_exit_failure" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::obstack_exit_failure) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            baseline,
        ),
        "h_errlist" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::h_errlist) as usize as u64,
            core::mem::size_of::<[*mut c_char; 5]>() as u64,
            baseline,
        ),
        "h_nerr" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::h_nerr) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            baseline,
        ),
        "_libc_intl_domainname" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::_libc_intl_domainname) as usize as u64,
            core::mem::size_of_val(&crate::glibc_internal_abi::_libc_intl_domainname) as u64,
            baseline,
        ),
        "_nl_default_dirname" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::_nl_default_dirname) as usize as u64,
            core::mem::size_of::<[u8; 18]>() as u64,
            baseline,
        ),
        "_nl_domain_bindings" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::_nl_domain_bindings) as usize as u64,
            core::mem::size_of::<*mut c_void>() as u64,
            baseline,
        ),
        "_nl_msg_cat_cntr" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::_nl_msg_cat_cntr) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            baseline,
        ),
        "__curbrk" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__curbrk) as usize as u64,
            core::mem::size_of::<*mut c_void>() as u64,
            baseline,
        ),
        "__fpu_control" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__fpu_control) as usize as u64,
            if cfg!(target_arch = "aarch64") {
                core::mem::size_of::<u32>() as u64
            } else {
                core::mem::size_of::<u16>() as u64
            },
            baseline,
        ),
        "__rcmd_errstr" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__rcmd_errstr) as usize as u64,
            core::mem::size_of::<*const c_char>() as u64,
            baseline,
        ),
        "__check_rhosts_file" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::__check_rhosts_file) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            baseline,
        ),
        "rexecoptions" => (
            core::ptr::addr_of!(crate::glibc_internal_abi::rexecoptions) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
            baseline,
        ),
        "__p_class_syms" => (
            core::ptr::addr_of!(crate::resolv_abi::__p_class_syms) as usize as u64,
            core::mem::size_of_val(&crate::resolv_abi::__p_class_syms) as u64,
            baseline,
        ),
        "__p_type_syms" => (
            core::ptr::addr_of!(crate::resolv_abi::__p_type_syms) as usize as u64,
            core::mem::size_of_val(&crate::resolv_abi::__p_type_syms) as u64,
            baseline,
        ),
        // `_LIB_VERSION` is a compat-only libm data global (`@GLIBC_2.2.5` /
        // `@GLIBC_2.17` with no default `@@` entry): unversioned lookups return
        // `Some(None)` so they do not escape to host lookup or claim a default.
        "_LIB_VERSION" => {
            return Some((version == Some(baseline)).then_some((
                core::ptr::addr_of!(crate::math_abi::_LIB_VERSION) as usize as u64,
                core::mem::size_of::<c_int>() as u64,
            )));
        }
        _ => return None,
    };
    Some(
        version
            .is_none_or(|v| v == expected_version)
            .then_some((addr, size)),
    )
}

/// Resolve the source provider for an `R_X86_64_COPY` relocation.
///
/// Per the ELF64 x86-64 ABI (`ELF_RTYPE_CLASS_COPY`), the requesting object
/// itself MUST be excluded from the search so it copies the initialized bytes
/// from a defining dependency DSO (or runtime data export) rather than its own
/// zero-initialized `.bss` slot.
fn select_copy_source(
    dso: &NativeDso,
    index: usize,
    scope: &SplitScope<'_>,
    startup_snapshot: &StartupSnapshotCell,
    unique: &unique::Transaction,
) -> Option<Definition> {
    let symbol = dso.object.dynsym.get(index)?;
    if symbol.is_tls() {
        return None;
    }
    let name = dso.object.symbol_name(symbol)?;
    let version = dso.versions.name(index);
    if let Some(found) = lookup_in_providers(
        dso,
        index,
        name,
        version,
        &scope.before_process,
        true,
        true,
        true,
        startup_snapshot,
        unique,
    ) {
        return found.ok();
    }
    if version.is_none_or(|v| !v.starts_with("GLIBC_")) {
        match lookup_startup_non_libc(
            startup_snapshot,
            name.as_bytes(),
            version.map(str::as_bytes),
            relocation_hidden_flag(dso, index),
            true,
            false,
        ) {
            super::super::StandaloneSymLookup::Hit(address, st_size, _is_ifunc) => {
                return Some(Definition {
                    address: address as usize as u64,
                    size: Some(st_size),
                    provider: None,
                    indirect: false,
                });
            }
            super::super::StandaloneSymLookup::TlsConflict => return None,
            super::super::StandaloneSymLookup::Miss => {}
        }
    }
    if let Some(found) = lookup_in_providers(
        dso,
        index,
        name,
        version,
        &scope.after_process,
        true,
        true,
        false,
        startup_snapshot,
        unique,
    ) {
        return found.ok();
    }
    if let Some(Some((address, size))) = runtime_data_export_checked(name, version) {
        return Some(Definition {
            address,
            size: Some(size),
            provider: None,
            indirect: false,
        });
    }
    symbol.is_weak().then_some(Definition {
        address: 0,
        size: Some(0),
        provider: None,
        indirect: false,
    })
}

struct Write {
    offset: usize,
    value: u64,
    width: usize,
}

struct CopyOp {
    dst_offset: usize,
    src_addr: usize,
    len: usize,
}

pub(super) struct Plan {
    writes: Vec<Write>,
    copies: Vec<CopyOp>,
    providers: Vec<usize>,
}

impl Plan {
    pub(super) fn has_copies(&self) -> bool {
        !self.copies.is_empty()
    }
}

/// Prebind ordinary symbol relocations using the runtime scope, instead of
/// submitting default-visible definitions to the core's definition-first
/// helper. Indirect address selections stay for the explicit IFUNC pass;
/// size selections use their metadata immediately without executing a resolver;
/// copy relocations (`R_X86_64_COPY`) resolve their source provider outside the
/// requester and execute in `apply_copies` after all pending data segments are
/// relocated. No mapping, resident lifetime edge or symbol definition is mutated here.
pub(super) fn prepare(
    resident: &[NativeDso],
    pending: &mut [NativeDso],
    root: usize,
    flags: c_int,
    unique: &unique::Transaction,
) -> Option<Vec<Plan>> {
    let startup_snapshot = StartupSnapshotCell::new();
    let mut plans = Vec::with_capacity(pending.len());
    let mut handled_masks = Vec::with_capacity(pending.len());
    for dso in pending.iter() {
        let scope = split_scope(resident, pending, root, dso, flags)?;
        let mut plan = Plan {
            writes: Vec::new(),
            copies: Vec::new(),
            providers: Vec::new(),
        };
        let dyn_len = dso.object.rela_dyn.len();
        let mut handled_dyn = vec![false; dyn_len];
        let mut handled_plt = vec![false; dso.object.rela_plt.len()];
        // Per-DSO `sym_idx` cache: large DSOs (e.g. `libLLVM.so.21.1`) reference
        // the same symbol across many `.rela.dyn`/`.rela.plt` entries; caching
        // resolved non-COPY definitions eliminates 6-7x redundant lookups.
        let mut cached_defs: Vec<Option<Definition>> = vec![None; dso.object.dynsym.len()];
        for (idx, relocation) in dso
            .object
            .rela_dyn
            .iter()
            .chain(&dso.object.rela_plt)
            .enumerate()
        {
            if relocation.reloc_type().is_copy() {
                if relocation.symbol_index() == 0 {
                    return None;
                }
                let sym_idx = relocation.symbol_index() as usize;
                let req_sym = dso.object.dynsym.get(sym_idx)?;
                let definition =
                    select_copy_source(dso, sym_idx, &scope, &startup_snapshot, unique)?;
                if definition.indirect {
                    return None;
                }
                let len =
                    compute_copy_relocation(relocation, req_sym.st_size, definition.size?).ok()?;
                let end = relocation.r_offset.checked_add(len as u64)?;
                if !dso.object.program_headers.iter().any(|header| {
                    header.is_load()
                        && header.p_flags.is_writable()
                        && !header.p_flags.is_executable()
                        && header.p_vaddr <= relocation.r_offset
                        && header
                            .p_vaddr
                            .checked_add(header.p_memsz)
                            .is_some_and(|limit| end <= limit)
                }) {
                    return None;
                }
                let dst_offset = if len > 0 {
                    dso.mapping
                        .range(&dso.object, relocation.r_offset, len)?
                        .start
                } else {
                    0
                };
                if len > 0
                    && definition.address != 0
                    && let Some(provider_id) = definition.provider
                {
                    let provider = super::find(resident, pending, provider_id)?;
                    let src_vaddr = definition.address.checked_sub(provider.object.base)?;
                    let src_end = src_vaddr.checked_add(len as u64)?;
                    if !provider.object.program_headers.iter().any(|header| {
                        header.is_load()
                            && header.p_flags.is_readable()
                            && header.p_vaddr <= src_vaddr
                            && header
                                .p_vaddr
                                .checked_add(header.p_memsz)
                                .is_some_and(|limit| src_end <= limit)
                    }) {
                        return None;
                    }
                    provider.mapping.range(&provider.object, src_vaddr, len)?;
                }
                plan.copies.push(CopyOp {
                    dst_offset,
                    src_addr: usize::try_from(definition.address).ok()?,
                    len,
                });
                if idx < dyn_len {
                    handled_dyn[idx] = true;
                } else {
                    handled_plt[idx - dyn_len] = true;
                }
                if let Some(provider) = definition.provider
                    && provider != dso.id
                    && !plan.providers.contains(&provider)
                {
                    plan.providers.push(provider);
                }
                continue;
            }
            let size_relocation = relocation.reloc_type().is_size();
            if (relocation.symbol_index() == 0 && !size_relocation)
                || matches!(
                    relocation.reloc_type(),
                    RelocationType::None | RelocationType::Relative | RelocationType::IRelative
                )
            {
                continue;
            }
            let definition = if relocation.symbol_index() == 0 {
                // STN_UNDEF has zero size and requires no provider lookup.
                Definition {
                    address: 0,
                    size: Some(0),
                    provider: None,
                    indirect: false,
                }
            } else {
                let sym_idx = relocation.symbol_index() as usize;
                if let Some(cached) = cached_defs.get(sym_idx).copied().flatten() {
                    cached
                } else {
                    let resolved = select(dso, sym_idx, &scope, &startup_snapshot, unique)?;
                    if let Some(slot) = cached_defs.get_mut(sym_idx) {
                        *slot = Some(resolved);
                    }
                    resolved
                }
            };
            let (value, width) = if size_relocation {
                // Z belongs to the selected provider, including preempting
                // GLOBAL definitions and DEEPBIND's local scope. In particular
                // an undefined requester commonly has st_size == 0. An IFUNC
                // size is metadata: do NOT invoke its resolver for this fixup.
                // Missing builtin metadata is a rejection, never address-as-size.
                compute_size_relocation(relocation, definition.size?).ok()?
            } else {
                if definition.indirect {
                    continue;
                }
                compute_relocation(
                    relocation,
                    definition.address,
                    &RelocationContext::new(dso.object.base),
                )
                .ok()?
            };
            let offset = dso
                .mapping
                .range(&dso.object, relocation.r_offset, width)?
                .start;
            let end = relocation.r_offset.checked_add(width as u64)?;
            if !dso.object.program_headers.iter().any(|header| {
                header.is_load()
                    && header.p_vaddr <= relocation.r_offset
                    && header
                        .p_vaddr
                        .checked_add(header.p_memsz)
                        .is_some_and(|limit| end <= limit)
            }) {
                return None;
            }
            plan.writes.push(Write {
                offset,
                value,
                width,
            });
            if idx < dyn_len {
                handled_dyn[idx] = true;
            } else {
                handled_plt[idx - dyn_len] = true;
            }
            if let Some(provider) = definition.provider
                && provider != dso.id
                && !plan.providers.contains(&provider)
            {
                plan.providers.push(provider);
            }
        }
        plans.push(plan);
        handled_masks.push((handled_dyn, handled_plt));
    }
    for (dso, (handled_dyn, handled_plt)) in pending.iter_mut().zip(handled_masks) {
        let mut idx = 0usize;
        dso.object.rela_dyn.retain(|_| {
            let keep = !handled_dyn[idx];
            idx += 1;
            keep
        });
        let mut idx = 0usize;
        dso.object.rela_plt.retain(|_| {
            let keep = !handled_plt[idx];
            idx += 1;
            keep
        });
    }
    Some(plans)
}

pub(super) fn apply(plan: &Plan, memory: &mut [u8], resolver: &Resolver<'_>) -> Option<()> {
    for write in &plan.writes {
        memory
            .get_mut(write.offset..write.offset.checked_add(write.width)?)?
            .copy_from_slice(write.value.to_le_bytes().get(..write.width)?);
    }
    let mut providers = resolver.providers.borrow_mut();
    for &provider in &plan.providers {
        if !providers.contains(&provider) {
            providers.push(provider);
        }
    }
    Some(())
}

/// Apply prepared `R_X86_64_COPY` relocations after all pending providers have
/// completed their direct/relative (or IFUNC) relocations.
///
/// Uses raw pointer copies into each validated writable `CopyOp` target range
/// rather than constructing a whole-mapping `&mut [u8]`, because the post-IFUNC
/// pass runs after `protect_object(..., false)` has set inter-segment gaps to
/// `PROT_NONE` and read-only segments to `PROT_READ` / `PROT_READ | PROT_EXEC`.
pub(super) fn apply_copies(plan: &Plan, base: usize, mapping_len: usize) -> Option<()> {
    for copy in &plan.copies {
        if copy.len == 0 || copy.src_addr == 0 {
            continue;
        }
        let dst_end = copy.dst_offset.checked_add(copy.len)?;
        if dst_end > mapping_len {
            return None;
        }
        let dst_addr = base.checked_add(copy.dst_offset)?;
        // SAFETY: `prepare` verified that `[dst_addr, dst_addr + len)` resides
        // inside a writable, non-executable `PT_LOAD` segment of this uniquely
        // owned pending mapping (pre-RELRO), and `[src_addr, src_addr + len)`
        // resides inside a readable provider `PT_LOAD` segment (or exact-sized
        // runtime data global) disjoint from the requesting object's mapping.
        unsafe {
            core::ptr::copy_nonoverlapping(
                copy.src_addr as *const u8,
                dst_addr as *mut u8,
                copy.len,
            );
        }
    }
    Some(())
}
