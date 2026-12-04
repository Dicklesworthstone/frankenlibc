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
use frankenlibc_core::elf::{Elf64Rela, LoadedObject, ProgramType, RelocationType};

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

pub(super) fn scope<'a>(
    resident: &'a [NativeDso],
    pending: &'a [NativeDso],
    root: usize,
    requester: &'a NativeDso,
    flags: c_int,
) -> Option<Vec<&'a NativeDso>> {
    let local = lookup_order(resident, pending, root);
    let global = super::global_scope_order(resident);
    let mut ids = Vec::new();
    if requester.symbolic {
        ids.push(requester.id);
    }
    if flags & RTLD_DEEPBIND != 0 {
        ids.extend(local);
        ids.extend(global);
    } else {
        ids.extend(global);
        ids.extend(local);
    }
    let mut result = Vec::new();
    for id in ids {
        if !result.iter().any(|dso: &&NativeDso| dso.id == id) {
            let dso = super::find(resident, pending, id)?;
            if dso.retiring {
                return None;
            }
            result.push(dso);
        }
    }
    Some(result)
}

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

pub(super) fn select(
    dso: &NativeDso,
    index: usize,
    scope: &[&NativeDso],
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
    for provider in scope {
        if let Some(found) = provider.versions.lookup(
            &provider.object,
            name,
            version,
            dso.versions.relocation(index),
        ) {
            if !found.is_defined() || matches!(found.st_other & 3, 1 | 2) {
                continue;
            }
            if found.is_tls() {
                return None;
            }
            let selected = unique.select(provider, found)?;
            return Some(Definition {
                address: selected.address()?,
                size: Some(selected.symbol.st_size),
                provider: Some(selected.provider),
                indirect: selected.symbol.is_ifunc(),
            });
        }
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
    if let Some((address, size)) = runtime_data_export(name, version) {
        return Some(Definition {
            address,
            size: Some(size),
            provider: None,
            indirect: false,
        });
    }
    // Standalone fallback: resolve main-executable (`-rdynamic`) and already-mapped
    // startup DSO symbols (excluding host `libc.so.6`) so ordinary `gcc -shared`
    // plugins can call host-program callbacks and startup dependencies.
    // Never bypass version rejection for `GLIBC_*`-versioned imports.
    #[cfg(feature = "standalone")]
    if version.is_none_or(|v| !v.starts_with("GLIBC_"))
        && let Some(address) =
            super::super::standalone_process_lookup_non_libc_symbol(name.as_bytes())
    {
        return Some(Definition {
            address: address as usize as u64,
            size: None,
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

fn runtime_data_export(name: &str, version: Option<&str>) -> Option<(u64, u64)> {
    let baseline = if cfg!(target_arch = "aarch64") {
        "GLIBC_2.17"
    } else {
        "GLIBC_2.2.5"
    };
    let version_ok = match name {
        "__libc_single_threaded" => version.is_none_or(|v| v == "GLIBC_2.32"),
        "__signgam" => version.is_none_or(|v| v == "GLIBC_2.23"),
        "__stack_chk_guard" => version
            .is_none_or(|v| v == baseline || (cfg!(target_arch = "x86_64") && v == "GLIBC_2.10")),
        "sys_siglist" | "_sys_siglist" => version
            .is_none_or(|v| v == baseline || (cfg!(target_arch = "x86_64") && v == "GLIBC_2.3.3")),
        _ => version.is_none_or(|v| v == baseline),
    };
    if !version_ok {
        return None;
    }
    match name {
        "__libc_single_threaded" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::__libc_single_threaded) as usize as u64,
            core::mem::size_of::<u8>() as u64,
        )),
        "__stack_chk_guard" => Some((
            core::ptr::addr_of!(crate::unistd_abi::__stack_chk_guard) as usize as u64,
            core::mem::size_of::<usize>() as u64,
        )),
        "in6addr_any" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::in6addr_any) as usize as u64,
            16,
        )),
        "in6addr_loopback" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::in6addr_loopback) as usize as u64,
            16,
        )),
        "__progname" => Some((
            core::ptr::addr_of!(crate::startup_abi::__progname) as usize as u64,
            core::mem::size_of::<*mut c_char>() as u64,
        )),
        "__progname_full" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::__progname_full) as usize as u64,
            core::mem::size_of::<*const c_char>() as u64,
        )),
        "stdin" => Some((
            core::ptr::addr_of!(crate::stdio_abi::stdin) as usize as u64,
            core::mem::size_of::<*mut c_void>() as u64,
        )),
        "stdout" => Some((
            core::ptr::addr_of!(crate::stdio_abi::stdout) as usize as u64,
            core::mem::size_of::<*mut c_void>() as u64,
        )),
        "stderr" => Some((
            core::ptr::addr_of!(crate::stdio_abi::stderr) as usize as u64,
            core::mem::size_of::<*mut c_void>() as u64,
        )),
        "_IO_2_1_stdin_" => Some((
            core::ptr::addr_of!(crate::io_internal_abi::_IO_2_1_stdin_) as usize as u64,
            core::mem::size_of::<crate::io_internal_abi::GlibcIoFilePlus>() as u64,
        )),
        "_IO_2_1_stdout_" => Some((
            core::ptr::addr_of!(crate::io_internal_abi::_IO_2_1_stdout_) as usize as u64,
            core::mem::size_of::<crate::io_internal_abi::GlibcIoFilePlus>() as u64,
        )),
        "_IO_2_1_stderr_" => Some((
            core::ptr::addr_of!(crate::io_internal_abi::_IO_2_1_stderr_) as usize as u64,
            core::mem::size_of::<crate::io_internal_abi::GlibcIoFilePlus>() as u64,
        )),
        "environ" | "_environ" | "__environ" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::environ) as usize as u64,
            core::mem::size_of::<*mut *mut c_char>() as u64,
        )),
        "optarg" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::optarg) as usize as u64,
            core::mem::size_of::<*mut c_char>() as u64,
        )),
        "optind" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::optind) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
        )),
        "opterr" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::opterr) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
        )),
        "optopt" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::optopt) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
        )),
        "timezone" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::timezone) as usize as u64,
            core::mem::size_of::<c_long>() as u64,
        )),
        "__timezone" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::__timezone) as usize as u64,
            core::mem::size_of::<c_long>() as u64,
        )),
        "daylight" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::daylight) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
        )),
        "__daylight" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::__daylight) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
        )),
        "tzname" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::tzname) as usize as u64,
            core::mem::size_of::<[*mut c_char; 2]>() as u64,
        )),
        "__tzname" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::__tzname) as usize as u64,
            core::mem::size_of::<[*mut c_char; 2]>() as u64,
        )),
        "signgam" => Some((
            core::ptr::addr_of!(crate::math_abi::signgam) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
        )),
        "__signgam" => Some((
            core::ptr::addr_of!(crate::math_abi::__signgam) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
        )),
        "error_message_count" => Some((
            core::ptr::addr_of!(crate::stdlib_abi::error_message_count) as usize as u64,
            core::mem::size_of::<u32>() as u64,
        )),
        "error_one_per_line" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::error_one_per_line) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
        )),
        "error_print_progname" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::error_print_progname) as usize as u64,
            core::mem::size_of::<*mut c_void>() as u64,
        )),
        "argp_err_exit_status" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::argp_err_exit_status) as usize as u64,
            core::mem::size_of::<c_int>() as u64,
        )),
        "argp_program_bug_address" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::argp_program_bug_address) as usize
                as u64,
            core::mem::size_of::<*const c_char>() as u64,
        )),
        "argp_program_version" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::argp_program_version) as usize as u64,
            core::mem::size_of::<*const c_char>() as u64,
        )),
        "argp_program_version_hook" => Some((
            core::ptr::addr_of!(crate::glibc_internal_abi::argp_program_version_hook) as usize
                as u64,
            core::mem::size_of::<*mut c_void>() as u64,
        )),
        "sys_siglist" => Some((
            core::ptr::addr_of!(crate::string_abi::sys_siglist) as usize as u64,
            core::mem::size_of_val(&crate::string_abi::sys_siglist) as u64,
        )),
        "_sys_siglist" => Some((
            core::ptr::addr_of!(crate::string_abi::_sys_siglist) as usize as u64,
            core::mem::size_of_val(&crate::string_abi::_sys_siglist) as u64,
        )),
        "program_invocation_name" => Some((
            core::ptr::addr_of!(crate::startup_abi::program_invocation_name) as usize as u64,
            core::mem::size_of::<*mut c_char>() as u64,
        )),
        "program_invocation_short_name" => Some((
            core::ptr::addr_of!(crate::startup_abi::program_invocation_short_name) as usize as u64,
            core::mem::size_of::<*mut c_char>() as u64,
        )),
        _ => None,
    }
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
    scope: &[&NativeDso],
    unique: &unique::Transaction,
) -> Option<Definition> {
    let symbol = dso.object.dynsym.get(index)?;
    if symbol.is_tls() {
        return None;
    }
    let name = dso.object.symbol_name(symbol)?;
    let version = dso.versions.name(index);
    for provider in scope {
        if provider.id == dso.id {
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
            if found.is_tls() || found.is_ifunc() {
                return None;
            }
            let selected = unique.select(provider, found)?;
            return Some(Definition {
                address: selected.address()?,
                size: Some(selected.symbol.st_size),
                provider: Some(selected.provider),
                indirect: false,
            });
        }
    }
    if let Some((address, size)) = runtime_data_export(name, version) {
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
    relocation: Elf64Rela,
    offset: usize,
    value: u64,
    width: usize,
}

struct CopyOp {
    relocation: Elf64Rela,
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

fn same_entry(left: &Elf64Rela, right: &Elf64Rela) -> bool {
    left.r_offset == right.r_offset
        && left.r_info == right.r_info
        && left.r_addend == right.r_addend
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
    let mut plans = Vec::new();
    for dso in pending.iter() {
        let scope = scope(resident, pending, root, dso, flags)?;
        let mut plan = Plan {
            writes: Vec::new(),
            copies: Vec::new(),
            providers: Vec::new(),
        };
        for relocation in dso.object.rela_dyn.iter().chain(&dso.object.rela_plt) {
            if relocation.reloc_type().is_copy() {
                if relocation.symbol_index() == 0 {
                    return None;
                }
                let sym_idx = relocation.symbol_index() as usize;
                let req_sym = dso.object.dynsym.get(sym_idx)?;
                let definition = select_copy_source(dso, sym_idx, &scope, unique)?;
                if definition.indirect {
                    return None;
                }
                let len =
                    compute_copy_relocation(relocation, req_sym.st_size, definition.size?).ok()?;
                let end = relocation.r_offset.checked_add(len as u64)?;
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
                    relocation: *relocation,
                    dst_offset,
                    src_addr: usize::try_from(definition.address).ok()?,
                    len,
                });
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
                select(dso, relocation.symbol_index() as usize, &scope, unique)?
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
                relocation: *relocation,
                offset,
                value,
                width,
            });
            if let Some(provider) = definition.provider
                && provider != dso.id
                && !plan.providers.contains(&provider)
            {
                plan.providers.push(provider);
            }
        }
        plans.push(plan);
    }
    for (dso, plan) in pending.iter_mut().zip(&plans) {
        for table in [&mut dso.object.rela_dyn, &mut dso.object.rela_plt] {
            table.retain(|entry| {
                !plan
                    .writes
                    .iter()
                    .any(|write| same_entry(entry, &write.relocation))
                    && !plan
                        .copies
                        .iter()
                        .any(|copy| same_entry(entry, &copy.relocation))
            });
        }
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
/// completed their direct/relative relocations.
pub(super) fn apply_copies(plan: &Plan, memory: &mut [u8]) -> Option<()> {
    for copy in &plan.copies {
        if copy.len == 0 || copy.src_addr == 0 {
            continue;
        }
        let dst = memory.get_mut(copy.dst_offset..copy.dst_offset.checked_add(copy.len)?)?;
        // SAFETY: `prepare` verified that `[src_addr, src_addr + len)` resides inside
        // a mapped provider `PT_LOAD` segment (or exact-sized runtime data global) and
        // is disjoint from the requesting object's mapping.
        let src = unsafe { core::slice::from_raw_parts(copy.src_addr as *const u8, copy.len) };
        dst.copy_from_slice(src);
    }
    Some(())
}
