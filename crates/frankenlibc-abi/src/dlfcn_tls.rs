//! Owned general-/local-dynamic TLS for native x86-64 DSO groups.
//!
//! DTPMOD64 names a native object, DTPOFF64 is an offset in its PT_TLS block.
//! These IDs NEVER enter the host DTV: only relocations in native mappings are
//! bound to our private __tls_get_addr. GNU2 TLSDESC uses the same native TLS
//! blocks through a register-preserving resolver. Initial-exec remains rejected.
//! Templates are captured after relocation, before any constructor executes.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::cell::RefCell;
use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::{Arc, Weak};

#[cfg(not(target_arch = "aarch64"))]
use frankenlibc_core::elf::RelocationType;
use frankenlibc_core::elf::{Elf64Rela, Elf64Symbol, LoadedObject, ProgramType};

use super::{NativeDso, OPERATIONS, Resolver, registry};

// The pure core engine deliberately does not execute TLS relocations. Keep
// recognition here until that engine has a TLS execution context of its own.
#[cfg(target_arch = "x86_64")]
const R_X86_64_TLSDESC: u32 = 36;
#[cfg(target_arch = "aarch64")]
const R_AARCH64_TLS_DTPMOD: u32 = 1028;
#[cfg(target_arch = "aarch64")]
const R_AARCH64_TLS_DTPREL: u32 = 1029;
#[cfg(all(feature = "standalone", target_arch = "aarch64"))]
const R_AARCH64_TLS_TPREL: u32 = 1030;
#[cfg(target_arch = "aarch64")]
const R_AARCH64_TLSDESC: u32 = 1031;

#[cfg(target_arch = "aarch64")]
fn is_dtpmod(relocation: &Elf64Rela) -> bool {
    relocation.reloc_type().to_u32() == R_AARCH64_TLS_DTPMOD
}

#[cfg(not(target_arch = "aarch64"))]
fn is_dtpmod(relocation: &Elf64Rela) -> bool {
    matches!(relocation.reloc_type(), RelocationType::DtpMod64)
}

#[cfg(target_arch = "aarch64")]
fn is_dtpoff(relocation: &Elf64Rela) -> bool {
    relocation.reloc_type().to_u32() == R_AARCH64_TLS_DTPREL
}

#[cfg(not(target_arch = "aarch64"))]
fn is_dtpoff(relocation: &Elf64Rela) -> bool {
    matches!(relocation.reloc_type(), RelocationType::DtpOff64)
}

#[cfg(target_arch = "x86_64")]
fn is_descriptor(relocation: &Elf64Rela) -> bool {
    relocation.reloc_type().to_u32() == R_X86_64_TLSDESC
}

#[cfg(target_arch = "aarch64")]
fn is_descriptor(relocation: &Elf64Rela) -> bool {
    relocation.reloc_type().to_u32() == R_AARCH64_TLSDESC
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn is_descriptor(_relocation: &Elf64Rela) -> bool {
    false
}

#[cfg(all(feature = "standalone", target_arch = "x86_64"))]
const R_X86_64_TPOFF64: u32 = 18;

#[cfg(all(feature = "standalone", target_arch = "x86_64"))]
fn is_tpoff(relocation: &Elf64Rela) -> bool {
    relocation.reloc_type().to_u32() == R_X86_64_TPOFF64
}

#[cfg(all(feature = "standalone", target_arch = "aarch64"))]
fn is_tpoff(relocation: &Elf64Rela) -> bool {
    relocation.reloc_type().to_u32() == R_AARCH64_TLS_TPREL
}

#[cfg(not(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn is_tpoff(_relocation: &Elf64Rela) -> bool {
    false
}

pub(super) fn handles(relocation: &Elf64Rela) -> bool {
    is_dtpmod(relocation)
        || is_dtpoff(relocation)
        || is_descriptor(relocation)
        || is_tpoff(relocation)
}

fn load_contains(object: &LoadedObject, start: u64, size: u64) -> bool {
    let Some(end) = start.checked_add(size) else {
        return false;
    };
    object.program_headers.iter().any(|header| {
        header.is_load()
            && header.p_vaddr <= start
            && header
                .p_vaddr
                .checked_add(header.p_memsz)
                .is_some_and(|limit| end <= limit)
    })
}

#[cfg(all(feature = "standalone", target_arch = "x86_64"))]
fn is_unsupported_tls_reloc_type(raw_type: u32) -> bool {
    matches!(raw_type, 19..=23 | 34 | 35)
}

#[cfg(all(not(feature = "standalone"), target_arch = "x86_64"))]
fn is_unsupported_tls_reloc_type(raw_type: u32) -> bool {
    matches!(raw_type, 18..=23 | 34 | 35)
}

#[cfg(all(feature = "standalone", target_arch = "aarch64"))]
fn is_unsupported_tls_reloc_type(_raw_type: u32) -> bool {
    false
}

#[cfg(all(not(feature = "standalone"), target_arch = "aarch64"))]
fn is_unsupported_tls_reloc_type(raw_type: u32) -> bool {
    raw_type == 1030
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn is_unsupported_tls_reloc_type(_raw_type: u32) -> bool {
    false
}

pub(super) fn validate(object: &LoadedObject, bytes: &[u8]) -> Result<(), super::NativeLoadError> {
    use super::NativeLoadError;
    if object
        .program_headers
        .iter()
        .filter(|header| header.p_type == ProgramType::Tls)
        .count()
        > 1
    {
        return Err(NativeLoadError::UnsupportedTls);
    }
    if let Some(segment) = &object.tls_segment {
        let size = usize::try_from(segment.memsz).map_err(|_| NativeLoadError::UnsupportedTls)?;
        let align =
            usize::try_from(segment.align.max(1)).map_err(|_| NativeLoadError::UnsupportedTls)?;
        if !align.is_power_of_two() || segment.filesz > segment.memsz {
            return Err(NativeLoadError::UnsupportedTls);
        }
        let first_byte = usize::try_from(segment.vaddr % align as u64)
            .map_err(|_| NativeLoadError::UnsupportedTls)?;
        let total = size
            .checked_add(first_byte)
            .ok_or(NativeLoadError::UnsupportedTls)?;
        Layout::from_size_align(total.max(1), align)
            .map_err(|_| NativeLoadError::UnsupportedTls)?;
        let start =
            usize::try_from(segment.file_offset).map_err(|_| NativeLoadError::UnsupportedTls)?;
        let count = usize::try_from(segment.filesz).map_err(|_| NativeLoadError::UnsupportedTls)?;
        let end = start
            .checked_add(count)
            .ok_or(NativeLoadError::UnsupportedTls)?;
        bytes
            .get(start..end)
            .ok_or(NativeLoadError::UnsupportedTls)?;
        if count != 0 {
            // The initialized template must agree with the PT_LOAD file view,
            // not point into an anonymous hole or an unrelated file range.
            let backed = object.program_headers.iter().any(|header| {
                if !header.is_load() || header.p_vaddr > segment.vaddr {
                    return false;
                }
                let offset = segment.vaddr - header.p_vaddr;
                header.p_offset.checked_add(offset) == Some(segment.file_offset)
                    && offset
                        .checked_add(segment.filesz)
                        .is_some_and(|end| end <= header.p_filesz)
            });
            if !backed || !load_contains(object, segment.vaddr, segment.filesz) {
                return Err(NativeLoadError::UnsupportedTls);
            }
        }
    }
    for symbol in &object.dynsym {
        if symbol.is_tls() && !symbol.is_undefined() {
            symbol_offset(object, symbol).ok_or(NativeLoadError::UnsupportedTls)?;
        }
    }
    for relocation in object.rela_dyn.iter().chain(&object.rela_plt) {
        if handles(relocation) {
            // A descriptor is TWO words. Validating only the function word can
            // let its argument overwrite a PT_LOAD gap or the end of a mapping.
            let width = if is_descriptor(relocation) { 16 } else { 8 };
            if !load_contains(object, relocation.r_offset, width) {
                return Err(NativeLoadError::UnsupportedTls);
            }
        } else {
            let targets_tls_symbol = relocation.symbol_index() != 0
                && object
                    .dynsym
                    .get(relocation.symbol_index() as usize)
                    .is_some_and(|symbol| symbol.is_tls());
            if !relocation.reloc_type().is_supported() {
                if targets_tls_symbol
                    || is_unsupported_tls_reloc_type(relocation.reloc_type().to_u32())
                {
                    return Err(NativeLoadError::UnsupportedTls);
                }
                return Err(NativeLoadError::RelocationFailed);
            }
            // A TLS offset is not an ordinary load-biased data address.
            if targets_tls_symbol {
                return Err(NativeLoadError::UnsupportedTls);
            }
        }
    }
    Ok(())
}

fn symbol_offset(object: &LoadedObject, symbol: &Elf64Symbol) -> Option<u64> {
    if !symbol.is_tls() || !symbol.is_defined() || symbol.st_shndx >= 0xff00 {
        return None;
    }
    let segment = object.tls_segment.as_ref()?;
    (symbol.st_value.checked_add(symbol.st_size)? <= segment.memsz).then_some(symbol.st_value)
}

/// Move the ABI-owned relocations out of the pure core relocation engine.
/// Keep them on NativeDso so they cannot be silently skipped or double-applied.
pub(super) fn take_relocations(object: &mut LoadedObject) -> Vec<Elf64Rela> {
    let mut tls = Vec::new();
    for relocations in [&mut object.rela_dyn, &mut object.rela_plt] {
        relocations.retain(|relocation| {
            if handles(relocation) {
                tls.push(*relocation);
                false
            } else {
                true
            }
        });
    }
    tls
}

enum Definition {
    // A canonical unique TLS owner need not belong to the current LOCAL scope.
    // Keep its module identity, offset and bounds rather than a scope borrow.
    Tls {
        provider: usize,
        offset: u64,
        limit: u64,
    },
    /// Startup-object (`module_id` in `1..=MAX_STATIC_TLS_MODULES`) `STT_TLS`
    /// symbol in standalone mode, resolved either via `ld-frankenlibc`'s owned
    /// startup map/resolver (any startup DSO) or module 1's ABI-fixed static
    /// TLS block under `LD_PRELOAD=standalone` (never registered as a
    /// `NativeDso` provider edge for `dlclose`).
    #[cfg(all(
        feature = "standalone",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    StartupTls {
        module_id: usize,
        offset: u64,
        limit: u64,
    },
    UndefinedWeak,
}

fn lookup_tls_in_providers(
    dso: &NativeDso,
    resolver: &Resolver<'_>,
    providers: &[&NativeDso],
    index: usize,
    name: &str,
    version: Option<&str>,
) -> Option<Result<Definition, ()>> {
    for provider in providers {
        if let Some(symbol) = provider.versions.lookup(
            &provider.object,
            name,
            version,
            dso.versions.relocation(index),
        ) {
            // A malformed or non-TLS definition is an error, not an unresolved
            // weak reference. Validate before selecting unique ownership.
            let Some(_) = symbol_offset(&provider.object, symbol) else {
                return Some(Err(()));
            };
            let Some(unique) = resolver.unique else {
                return Some(Err(()));
            };
            let Some(selected) = unique.select(provider, symbol) else {
                return Some(Err(()));
            };
            let (Some(offset), Some(limit)) = (selected.tls_offset(0), selected.tls_limit()) else {
                return Some(Err(()));
            };
            return Some(Ok(Definition::Tls {
                provider: selected.provider,
                offset,
                limit,
            }));
        }
    }
    None
}

fn definition(
    dso: &NativeDso,
    resolver: &Resolver<'_>,
    index: usize,
    #[cfg(all(
        feature = "standalone",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    startup_snapshot: &super::binding::StartupSnapshotCell,
) -> Option<Definition> {
    if index == 0 {
        let limit = dso.object.tls_segment.as_ref()?.memsz;
        return Some(Definition::Tls {
            provider: dso.id,
            offset: 0,
            limit,
        });
    }
    let requested = dso.object.dynsym.get(index)?;
    if !requested.is_tls() {
        return None;
    }
    // Local/hidden/internal/protected definitions cannot be preempted.
    if requested.is_defined() && (requested.is_local() || requested.st_other & 3 != 0) {
        return Some(Definition::Tls {
            provider: dso.id,
            offset: symbol_offset(&dso.object, requested)?,
            limit: dso.object.tls_segment.as_ref()?.memsz,
        });
    }
    let name = dso.object.symbol_name(requested)?;
    let version = dso.versions.name(index);
    let split = resolver.before_process_len.min(resolver.scope.len());
    if let Some(found) = lookup_tls_in_providers(
        dso,
        resolver,
        &resolver.scope[..split],
        index,
        name,
        version,
    ) {
        return found.ok();
    }
    #[cfg(all(
        feature = "standalone",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let relocation_hidden = match dso.versions.relocation(index) {
            super::versions::Lookup::Relocation { hidden } => Some(hidden),
            super::versions::Lookup::Public => None,
        };
        let lookup = startup_snapshot
            .get_or_init(crate::dlfcn_abi::snapshot_startup_process_objects)
            .as_ref()
            .map_or(crate::dlfcn_abi::MainTlsLookup::NotFound, |snapshot| {
                snapshot.lookup_startup_tls_symbol(
                    name.as_bytes(),
                    version.map(str::as_bytes),
                    relocation_hidden,
                )
            });
        match lookup {
            crate::dlfcn_abi::MainTlsLookup::Found {
                module_id,
                offset,
                limit,
            } => {
                return Some(Definition::StartupTls {
                    module_id,
                    offset,
                    limit,
                });
            }
            crate::dlfcn_abi::MainTlsLookup::NonTlsConflict
            | crate::dlfcn_abi::MainTlsLookup::TlsUnavailable => {
                // Match `lookup_tls_in_providers`: a non-TLS, malformed, or
                // unmaterializable definition in a startup object is fatal,
                // never silently skipped to bind against a later DSO.
                return None;
            }
            crate::dlfcn_abi::MainTlsLookup::NotFound => {}
        }
    }
    if let Some(found) = lookup_tls_in_providers(
        dso,
        resolver,
        &resolver.scope[split..],
        index,
        name,
        version,
    ) {
        return found.ok();
    }
    // No host fallback: a host TLS offset/module ID is not usable in our DTV.
    (requested.is_undefined() && requested.is_weak()).then_some(Definition::UndefinedWeak)
}

fn addend_offset(offset: u64, limit: u64, addend: i64) -> Option<u64> {
    let value = u64::try_from(i128::from(offset) + i128::from(addend)).ok()?;
    (value <= limit).then_some(value)
}

pub(super) fn relocate(dso: &NativeDso, memory: &mut [u8], resolver: &Resolver<'_>) -> Option<()> {
    #[cfg(all(
        feature = "standalone",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    let startup_snapshot = super::binding::StartupSnapshotCell::new();
    for relocation in &dso.tls_relocations {
        let definition = definition(
            dso,
            resolver,
            relocation.symbol_index() as usize,
            #[cfg(all(
                feature = "standalone",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            &startup_snapshot,
        )?;
        let width = if is_descriptor(relocation) { 16 } else { 8 };
        let start = dso
            .mapping
            .range(&dso.object, relocation.r_offset, width)?
            .start;
        if is_descriptor(relocation) {
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            {
                let (module, offset) = match definition {
                    Definition::Tls {
                        provider,
                        offset,
                        limit,
                    } => {
                        let offset = addend_offset(offset, limit, relocation.r_addend)?;
                        let mut providers = resolver.providers.borrow_mut();
                        if !providers.contains(&provider) {
                            providers.push(provider);
                        }
                        (provider, usize::try_from(offset).ok()?)
                    }
                    #[cfg(feature = "standalone")]
                    Definition::StartupTls {
                        module_id,
                        offset,
                        limit,
                    } => {
                        let offset = addend_offset(offset, limit, relocation.r_addend)?;
                        (module_id, usize::try_from(offset).ok()?)
                    }
                    // The compiler adds the thread pointer to the resolver result.
                    // An unresolved weak TLS symbol must yield NULL + A, NOT TP+A.
                    // Module zero is private to descriptors; native IDs start at 1.
                    Definition::UndefinedWeak => (0, relocation.r_addend as usize),
                };
                let target = memory.get_mut(start..start.checked_add(16)?)?;
                let argument = dso.tls_descriptors.allocate(module, offset)?;
                target[..8].copy_from_slice(
                    &(frankenlibc_native_tlsdesc as *const () as usize as u64).to_le_bytes(),
                );
                target[8..].copy_from_slice(&argument.to_le_bytes());
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                return None;
            }
        } else if is_tpoff(relocation) {
            #[cfg(all(
                feature = "standalone",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            {
                let value = resolve_tpoff64_value(dso, resolver, definition, relocation.r_addend)?;
                memory
                    .get_mut(start..start.checked_add(8)?)?
                    .copy_from_slice(&value.to_le_bytes());
            }
            #[cfg(not(all(
                feature = "standalone",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )))]
            {
                return None;
            }
        } else {
            // Preserve the existing GD/LD contract; missing weak module-index
            // pairs are not implicitly treated as host DTV module zero.
            let (provider, offset, limit, record_provider) = match definition {
                Definition::Tls {
                    provider,
                    offset,
                    limit,
                } => (provider, offset, limit, true),
                #[cfg(all(
                    feature = "standalone",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))]
                Definition::StartupTls {
                    module_id,
                    offset,
                    limit,
                } => (module_id, offset, limit, false),
                Definition::UndefinedWeak => return None,
            };
            let value = if is_dtpmod(relocation) {
                provider as u64
            } else if is_dtpoff(relocation) {
                addend_offset(offset, limit, relocation.r_addend)?
            } else {
                return None;
            };
            memory
                .get_mut(start..start.checked_add(8)?)?
                .copy_from_slice(&value.to_le_bytes());
            if record_provider {
                let mut providers = resolver.providers.borrow_mut();
                if !providers.contains(&provider) {
                    providers.push(provider);
                }
            }
        }
    }
    Some(())
}

/// Arguments are owned by the descriptor's DSO, not its TLS provider or the
/// loading thread. Boxing keeps addresses stable when pending/resident vectors
/// grow. Dropping a failed transaction or the retired DSO frees every argument.
#[derive(Debug, Default)]
pub(super) struct Descriptors {
    #[allow(clippy::vec_box)]
    arguments: RefCell<Vec<Box<TlsIndex>>>,
}

impl Descriptors {
    #[allow(dead_code)]
    fn allocate(&self, module: usize, offset: usize) -> Option<u64> {
        let mut arguments = self.arguments.try_borrow_mut().ok()?;
        arguments.try_reserve(1).ok()?;
        let argument = Box::new(TlsIndex { module, offset });
        let address = (&*argument as *const TlsIndex) as usize as u64;
        arguments.push(argument);
        Some(address)
    }
}

// This is NOT a C-callable function: RAX supplies the descriptor, and every
// register except RAX/EFLAGS must survive, including x87 and enabled vector
// state. The assembly bridge calls the ordinary C-ABI helper only after saving
// that state, and returns an offset relative to the host thread pointer.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    include_str!("dlfcn_tlsdesc_x86_64.S"),
    resolver = sym descriptor_address,
    options(att_syntax),
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    include_str!("dlfcn_tlsdesc_aarch64.S"),
    resolver = sym descriptor_address,
);
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
unsafe extern "C" {
    fn frankenlibc_native_tlsdesc();
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
unsafe extern "C" fn descriptor_address(index: *const TlsIndex) -> *mut c_void {
    // SAFETY: the descriptor points to a stable, DSO-owned argument. The code
    // using the descriptor must, like any DSO code, retain the containing DSO.
    let argument = unsafe { std::ptr::read_unaligned(index) };
    if argument.module == 0 {
        argument.offset as *mut c_void
    } else {
        // Share generation checks, thread-exit state and temporary IFUNC TLS
        // with GD/LD. A descriptor never allocates a second TLS block.
        unsafe { get_addr(index) }
    }
}

#[derive(Debug)]
pub(super) struct Module {
    id: usize,
    size: usize,
    first_byte: usize,
    layout: Layout,
    template: Vec<u8>,
}

impl Module {
    pub(super) fn capture(dso: &NativeDso) -> Option<Option<Arc<Self>>> {
        let Some(segment) = &dso.object.tls_segment else {
            return Some(None);
        };
        let size = usize::try_from(segment.memsz).ok()?;
        let align = usize::try_from(segment.align.max(1)).ok()?;
        let first_byte = usize::try_from(segment.vaddr % align as u64).ok()?;
        let layout = Layout::from_size_align(size.checked_add(first_byte)?.max(1), align).ok()?;
        let count = usize::try_from(segment.filesz).ok()?;
        let start = dso.mapping.range(&dso.object, segment.vaddr, count)?.start;
        let mut template = Vec::new();
        template.try_reserve_exact(count).ok()?;
        if count != 0 {
            // SAFETY: validated PT_TLS/PT_LOAD range of an unpublished RW
            // mapping. Capture AFTER all ordinary relocations, not raw bytes.
            // Indirect relocations into the template are rejected separately.
            let bytes = unsafe {
                std::slice::from_raw_parts((dso.mapping.base + start) as *const u8, count)
            };
            template.extend_from_slice(bytes);
        }
        Some(Some(Arc::new(Self {
            id: dso.id,
            size,
            first_byte,
            layout,
            template,
        })))
    }
}

pub(super) struct Block {
    id: usize,
    // Hosted blocks retain the existing weak lifetime check. Native blocks
    // use registry IDs instead: dropping a last Weak could free a host-heap
    // Arc allocation on a clone thread with inherited allocator TLS.
    module: Option<Weak<Module>>,
    allocation: NonNull<u8>,
    data: NonNull<u8>,
    layout: Layout,
    native_allocation: Option<super::thread_exit::MappedAllocation>,
}

impl Block {
    fn new(module: &Arc<Module>, native: bool) -> Option<Self> {
        let native_allocation = if native {
            Some(super::thread_exit::MappedAllocation::new(module.layout)?)
        } else {
            None
        };
        let allocation = if let Some(mapping) = &native_allocation {
            NonNull::new(mapping.as_ptr())?
        } else {
            // SAFETY: validated hosted layout; matching dealloc below.
            NonNull::new(unsafe { alloc_zeroed(module.layout) })?
        };
        // SAFETY: first_byte + size fits the allocation. The zero tail is .tbss.
        let data = unsafe { NonNull::new_unchecked(allocation.as_ptr().add(module.first_byte)) };
        unsafe {
            std::ptr::copy_nonoverlapping(
                module.template.as_ptr(),
                data.as_ptr(),
                module.template.len(),
            )
        };
        Some(Self {
            id: module.id,
            module: if native {
                None
            } else {
                Some(Arc::downgrade(module))
            },
            allocation,
            data,
            layout: module.layout,
            native_allocation,
        })
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        if self.native_allocation.is_none() {
            // SAFETY: hosted allocation with its exact original layout.
            unsafe { dealloc(self.allocation.as_ptr(), self.layout) };
        }
        // Native mappings are released by their field's Drop, with no host
        // heap reference count or allocator call in this path.
    }
}

pub(super) fn address(module: &Arc<Module>, offset: usize) -> Option<*mut c_void> {
    if offset > module.size {
        return None;
    }
    let _operation = OPERATIONS.lock();
    super::thread_exit::with_state(|state| {
        let mut blocks = state.blocks.try_borrow_mut().ok()?;
        // Weak ownership permits dlclose to unload modules. Never reuse an ID:
        // stale per-thread blocks cannot become the TLS of a later dlopen.
        if state.native {
            // Every caller materializes outside the registry lock. OPERATIONS
            // protects module identity while we prune without owning a Weak.
            let dsos = registry().lock().ok()?;
            blocks.retain(|block| {
                block.id == module.id
                    || dsos.iter().any(|dso| dso.id == block.id)
                    || super::ifunc::temporary_tls_module(block.id).is_some()
            });
        } else {
            blocks.retain(|block| {
                block
                    .module
                    .as_ref()
                    .is_some_and(|module| module.strong_count() != 0)
            });
        }
        let index = match blocks.iter().position(|block| block.id == module.id) {
            Some(index) => index,
            None => {
                blocks.try_reserve(1)?;
                blocks.push_reserved(Block::new(module, state.native)?);
                blocks.len() - 1
            }
        };
        // SAFETY: checked module-relative offset, possibly one-past the block.
        Some(unsafe { blocks[index].data.as_ptr().add(offset) }.cast())
    })
}

/// Return only an already allocated block for the calling thread. Unlike
/// dlsym/__tls_get_addr, dl_iterate_phdr must not allocate a module's TLS.
pub(super) fn allocated_address(module: &Arc<Module>) -> *mut c_void {
    super::thread_exit::with_existing_state(|state| {
        let blocks = state.blocks.try_borrow().ok()?;
        blocks
            .iter()
            .find(|block| block.id == module.id)
            .map(|block| block.data.as_ptr().cast())
    })
    .unwrap_or(std::ptr::null_mut())
}

#[repr(C)]
#[derive(Debug)]
struct TlsIndex {
    module: usize,
    offset: usize,
}

unsafe extern "C" fn get_addr(index: *const TlsIndex) -> *mut c_void {
    if index.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: native compiler-emitted TLS sequences pass a readable GOT pair.
    let index = unsafe { std::ptr::read_unaligned(index) };
    module_address(index.module, index.offset)
}

/// Resolve only an owned loader module. Host module IDs share the same integer
/// namespace and must never enter this path through an interposed public call.
pub(super) fn module_address(module_id: usize, offset: usize) -> *mut c_void {
    #[cfg(all(
        feature = "standalone",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if module_id <= frankenlibc_core::pthread::thread::MAX_STATIC_TLS_MODULES {
        let pair = [module_id, offset];
        // First consult an owned ELF interpreter's startup TLS resolver (covers
        // startup modules 1..=64 and module 0 absent-weak traditional GD under
        // ld-frankenlibc; lock-free single Acquire load when absent).
        let resolved = unsafe { crate::glibc_internal_abi::resolve_startup_tls(&pair) };
        if !resolved.is_null() {
            return resolved;
        }
        // Under LD_PRELOAD=standalone (foreign interpreter, no startup resolver),
        // never inspect a foreign DTV for module >= 2. Module 1 (main executable)
        // has an ABI-fixed static TLS offset determined solely by its own PT_TLS.
        if module_id == 1
            && let Some((base, limit)) = super::introspection::standalone_main_tls_block()
            && offset <= limit
        {
            // SAFETY: `offset <= limit` within main executable's static TLS block
            // (including one-past-the-end, matching `address`).
            return unsafe { base.cast::<u8>().add(offset) }.cast();
        }
        return std::ptr::null_mut();
    }
    if module_id == 0 {
        return std::ptr::null_mut();
    }
    let _operation = OPERATIONS.lock();
    // The loading thread may use its own TLS from an IFUNC resolver before
    // registry publication. This private scope never exposes a partial handle.
    let module = super::ifunc::temporary_tls_module(module_id).or_else(|| {
        registry().lock().ok().and_then(|dsos| {
            dsos.iter()
                .find(|dso| dso.id == module_id)
                .and_then(|dso| dso.tls.clone())
        })
    });
    #[cfg(all(
        feature = "standalone",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if let Some(addr) = surplus_static_tls_address(module_id, offset) {
        return addr;
    }
    module
        .and_then(|module| address(&module, offset))
        .unwrap_or(std::ptr::null_mut())
}

pub(super) fn resolver_address(version: Option<&str>) -> Option<u64> {
    // Keep this private; interposing it on the host would interpret unrelated
    // host module IDs. Match glibc's arch-specific `__tls_get_addr` version.
    #[cfg(target_arch = "aarch64")]
    const TLS_GET_ADDR_VERSION: &str = "GLIBC_2.17";
    #[cfg(not(target_arch = "aarch64"))]
    const TLS_GET_ADDR_VERSION: &str = "GLIBC_2.3";
    if version.is_some_and(|version| version != TLS_GET_ADDR_VERSION) {
        return None;
    }
    Some(get_addr as *const () as usize as u64)
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
struct SurplusStaticTlsSlot {
    module_id: usize,
    tp_offset: isize,
    memsz: usize,
    template: Vec<u8>,
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
struct SurplusStaticTlsState {
    startup_tcb_offset: Option<usize>,
    used: usize,
    slots: Vec<SurplusStaticTlsSlot>,
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
static SURPLUS_STATIC_TLS: std::sync::OnceLock<std::sync::Mutex<SurplusStaticTlsState>> =
    std::sync::OnceLock::new();

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn surplus_state() -> &'static std::sync::Mutex<SurplusStaticTlsState> {
    SURPLUS_STATIC_TLS.get_or_init(|| {
        std::sync::Mutex::new(SurplusStaticTlsState {
            startup_tcb_offset: None,
            used: 0,
            slots: Vec::new(),
        })
    })
}

#[cfg(all(feature = "standalone", target_arch = "x86_64"))]
#[inline]
fn current_thread_pointer() -> usize {
    let tp: usize;
    // SAFETY: reading `%fs:0` yields the calling thread's x86_64 TCB self-pointer.
    unsafe {
        core::arch::asm!("mov {}, qword ptr fs:[0]", out(reg) tp, options(nostack, readonly, preserves_flags));
    }
    tp
}

#[cfg(all(feature = "standalone", target_arch = "aarch64"))]
#[inline]
fn current_thread_pointer() -> usize {
    let tp: usize;
    // SAFETY: reading `tpidr_el0` yields the calling thread's Variant I TCB pointer.
    unsafe {
        core::arch::asm!("mrs {}, tpidr_el0", out(reg) tp, options(nostack, readonly, preserves_flags));
    }
    tp
}

#[cfg(all(feature = "standalone", target_arch = "x86_64"))]
fn compute_startup_tcb_offset(tp: usize) -> Option<usize> {
    let head = unsafe { crate::glibc_internal_abi::owned_startup_map_head() };
    if head.is_null() || tp == 0 {
        return None;
    }
    let mut cur = head;
    let mut max_neg = 0usize;
    let mut max_align = 64usize;
    for _ in 0..514 {
        if cur.is_null() {
            break;
        }
        // SAFETY: `ld-frankenlibc` publishes immutable process-lifetime `StartupMapObject` nodes.
        let obj = unsafe { &*cur };
        if obj.tls_modid != 0 {
            let pair = [obj.tls_modid, 0usize];
            let block = unsafe { crate::glibc_internal_abi::resolve_startup_tls(&pair) } as usize;
            if block != 0 && block < tp {
                max_neg = max_neg.max(tp - block);
            }
            if !obj.phdr.is_null() && obj.phnum > 0 {
                let phdrs = unsafe { std::slice::from_raw_parts(obj.phdr, obj.phnum) };
                for ph in phdrs {
                    if ph.p_type == libc::PT_TLS {
                        let a = (ph.p_align as usize).max(1);
                        if a.is_power_of_two() && a > max_align {
                            max_align = a;
                        }
                    }
                }
            }
        }
        cur = obj.next;
    }
    let mask = max_align - 1;
    Some((max_neg + mask) & !mask)
}

#[cfg(all(feature = "standalone", target_arch = "aarch64"))]
fn compute_startup_tcb_offset(tp: usize) -> Option<usize> {
    let head = unsafe { crate::glibc_internal_abi::owned_startup_map_head() };
    if head.is_null() || tp == 0 {
        return None;
    }
    let mut cur = head;
    // Variant I TCB header occupies `[tp .. tp + 16)`.
    let mut max_pos = 16usize;
    for _ in 0..514 {
        if cur.is_null() {
            break;
        }
        // SAFETY: `ld-frankenlibc` publishes immutable process-lifetime `StartupMapObject` nodes.
        let obj = unsafe { &*cur };
        if obj.tls_modid != 0 {
            let pair = [obj.tls_modid, 0usize];
            let block = unsafe { crate::glibc_internal_abi::resolve_startup_tls(&pair) } as usize;
            let mut memsz = 0usize;
            if !obj.phdr.is_null() && obj.phnum > 0 {
                let phdrs = unsafe { std::slice::from_raw_parts(obj.phdr, obj.phnum) };
                for ph in phdrs {
                    if ph.p_type == libc::PT_TLS {
                        memsz = ph.p_memsz as usize;
                    }
                }
            }
            if block >= tp {
                max_pos = max_pos.max((block - tp).saturating_add(memsz));
            }
        }
        cur = obj.next;
    }
    Some((max_pos + 15) & !15)
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn surplus_static_tls_address(module_id: usize, offset: usize) -> Option<*mut c_void> {
    let guard = surplus_state().lock().ok()?;
    let slot = guard.slots.iter().find(|s| s.module_id == module_id)?;
    if offset > slot.memsz {
        return None;
    }
    let tp = current_thread_pointer();
    if tp == 0 {
        return None;
    }
    Some(
        (tp as isize)
            .wrapping_add(slot.tp_offset)
            .wrapping_add(offset as isize) as *mut c_void,
    )
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn resolve_tpoff64_value(
    dso: &NativeDso,
    resolver: &Resolver<'_>,
    definition: Definition,
    addend: i64,
) -> Option<u64> {
    let tp = current_thread_pointer();
    if tp == 0 || unsafe { crate::glibc_internal_abi::owned_startup_map_head() }.is_null() {
        return None;
    }
    match definition {
        Definition::UndefinedWeak => Some(addend as u64),
        Definition::StartupTls {
            module_id,
            offset,
            limit,
        } => {
            let sym_off = addend_offset(offset, limit, addend)?;
            let pair = [module_id, 0usize];
            let block = unsafe { crate::glibc_internal_abi::resolve_startup_tls(&pair) } as usize;
            if block == 0 {
                return None;
            }
            let tp_off = (block as isize).wrapping_sub(tp as isize);
            Some((tp_off.wrapping_add(sym_off as isize)) as i64 as u64)
        }
        Definition::Tls {
            provider,
            offset,
            limit,
        } => {
            let sym_off = addend_offset(offset, limit, addend)?;
            let provider_dso = if provider == dso.id {
                dso
            } else {
                resolver
                    .scope
                    .iter()
                    .copied()
                    .find(|candidate| candidate.id == provider)?
            };
            let segment = provider_dso.object.tls_segment.as_ref()?;
            let memsz = usize::try_from(segment.memsz).ok()?;
            let align = usize::try_from(segment.align.max(1)).ok()?;
            if !align.is_power_of_two() {
                return None;
            }
            let first_byte = usize::try_from(segment.vaddr % align as u64).ok()?;
            let filesz = usize::try_from(segment.filesz).ok()?;

            let mut state = surplus_state().lock().ok()?;
            let base_offset = match state.startup_tcb_offset {
                Some(v) => v,
                None => {
                    let computed = compute_startup_tcb_offset(tp)?;
                    state.startup_tcb_offset = Some(computed);
                    computed
                }
            };
            let tp_offset = if let Some(existing) =
                state.slots.iter().find(|s| s.module_id == provider)
            {
                existing.tp_offset
            } else {
                #[cfg(target_arch = "x86_64")]
                let (next_used, tp_off) = {
                    let raw_end = state.used.checked_add(memsz)?.checked_add(first_byte)?;
                    let aligned_end = (raw_end.checked_add(align - 1)?) & !(align - 1);
                    let next_used = aligned_end.checked_sub(first_byte)?;
                    if next_used > frankenlibc_core::pthread::thread::STATIC_TLS_SURPLUS {
                        return None;
                    }
                    let total_neg = base_offset.checked_add(next_used)?;
                    (next_used, -(isize::try_from(total_neg).ok()?))
                };
                #[cfg(target_arch = "aarch64")]
                let (next_used, tp_off) = {
                    let cur = base_offset.checked_add(state.used)?;
                    let pad = first_byte.wrapping_sub(cur) & (align - 1);
                    let slot_off = cur.checked_add(pad)?;
                    let slot_end = slot_off.checked_add(memsz)?;
                    let next_used = slot_end.checked_sub(base_offset)?;
                    if next_used > frankenlibc_core::pthread::thread::STATIC_TLS_SURPLUS {
                        return None;
                    }
                    (next_used, isize::try_from(slot_off).ok()?)
                };
                let mut template = Vec::new();
                if filesz > 0 {
                    let start = provider_dso
                        .mapping
                        .range(&provider_dso.object, segment.vaddr, filesz)?
                        .start;
                    template.try_reserve_exact(filesz).ok()?;
                    // SAFETY: validated PT_TLS template inside `provider_dso`'s mapped ELF image.
                    let src = unsafe {
                        std::slice::from_raw_parts(
                            (provider_dso.mapping.base + start) as *const u8,
                            filesz,
                        )
                    };
                    template.extend_from_slice(src);
                }
                // Populate the current thread's surplus static TLS slot immediately.
                let dst = (tp as isize).wrapping_add(tp_off) as *mut u8;
                // SAFETY: surplus static TLS region was mapped RW by `ld-frankenlibc` /
                // `allocate_standalone_thread_tls`.
                unsafe {
                    if !template.is_empty() {
                        std::ptr::copy_nonoverlapping(template.as_ptr(), dst, template.len());
                    }
                    if memsz > template.len() {
                        std::ptr::write_bytes(dst.add(template.len()), 0, memsz - template.len());
                    }
                }
                state.used = next_used;
                state.slots.push(SurplusStaticTlsSlot {
                    module_id: provider,
                    tp_offset: tp_off,
                    memsz,
                    template,
                });
                tp_off
            };
            drop(state);

            let mut providers = resolver.providers.borrow_mut();
            if !providers.contains(&provider) {
                providers.push(provider);
            }
            Some((tp_offset.wrapping_add(sym_off as isize)) as i64 as u64)
        }
    }
}

/// Populate all dynamically loaded `DF_STATIC_TLS` surplus slots into a newly
/// allocated standalone worker thread's TCB before `clone(CLONE_SETTLS)`.
#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) unsafe fn initialize_surplus_static_tls_for_new_thread(tp: usize) {
    let Ok(state) = surplus_state().lock() else {
        return;
    };
    for slot in &state.slots {
        let dst = (tp as isize).wrapping_add(slot.tp_offset) as *mut u8;
        // SAFETY: `allocate_standalone_thread_tls` reserved `STATIC_TLS_SURPLUS` bytes
        // strictly below `tp - startup_tcb_offset`, matching `slot.tp_offset`.
        unsafe {
            if !slot.template.is_empty() {
                std::ptr::copy_nonoverlapping(slot.template.as_ptr(), dst, slot.template.len());
            }
            if slot.memsz > slot.template.len() {
                std::ptr::write_bytes(
                    dst.add(slot.template.len()),
                    0,
                    slot.memsz - slot.template.len(),
                );
            }
        }
    }
}
