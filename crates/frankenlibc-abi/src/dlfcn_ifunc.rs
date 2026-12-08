//! Eager GNU IFUNC/IRELATIVE execution for native x86-64 ELF groups.
//!
//! Ordinary relocations finish throughout the group before any resolver runs.
//! Resolver calls hold the recursive operation lock, never the registry mutex.
//! The unpublished group is visible only to its calling thread's TLS resolver.
//! Recursive native loader operations are rejected: returning a handle during
//! relocation would expose a transaction which can still fail and be unmapped.
//! Lazy PLT binding and IFUNC-valued TLS template relocations remain unsupported.

use std::ffi::c_int;
use std::marker::PhantomData;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicPtr, Ordering};

use frankenlibc_core::elf::{Elf64ProgramHeader, Elf64Rela, ProgramType, RelocationType};
use frankenlibc_core::pthread::thread::current_thread_handle;

use super::{NativeDso, binding, lifecycle, registry, thread_exit, tls, unique};

std::thread_local! {
    // Real hosted threads already have independent compiler TLS. This trivial
    // borrowed slot needs neither heap ownership nor a host pthread-key
    // reclaimer merely to execute a resolver that never uses dynamic TLS.
    // Publish one atomic thin pointer: a signal may inspect it at any point.
    static HOST_MODULES: AtomicPtr<thread_exit::TemporaryTlsModules> =
        const { AtomicPtr::new(std::ptr::null_mut()) };
}

pub(super) fn active() -> bool {
    if current_thread_handle().is_some() {
        thread_exit::with_existing_state(|state| {
            Some(!state.ifunc_modules.load(Ordering::Acquire).is_null())
        })
        .unwrap_or(false)
    } else {
        HOST_MODULES
            .try_with(|slot| !slot.load(Ordering::Acquire).is_null())
            .unwrap_or(true)
    }
}

pub(super) fn temporary_tls_module(id: usize) -> Option<Arc<tls::Module>> {
    let modules = if current_thread_handle().is_some() {
        thread_exit::with_existing_state(|state| {
            NonNull::new(state.ifunc_modules.load(Ordering::Acquire))
        })
    } else {
        HOST_MODULES
            .try_with(|slot| NonNull::new(slot.load(Ordering::Acquire)))
            .ok()
            .flatten()
    }?;
    // SAFETY: Execution's lifetime retains the immutable Context Vec
    // on this thread's stack and clears the pointer before it can expire.
    unsafe { modules.as_ref() }
        .iter()
        .find(|(module, _)| *module == id)
        .map(|(_, module)| Arc::clone(module))
}

struct Execution<'a> {
    state: Option<NonNull<thread_exit::ThreadState>>,
    modules: PhantomData<&'a thread_exit::TemporaryTlsModules>,
}
impl<'a> Execution<'a> {
    fn enter(modules: &'a thread_exit::TemporaryTlsModules) -> Option<Self> {
        let pointer = std::ptr::from_ref(modules).cast_mut();
        if current_thread_handle().is_none() {
            return HOST_MODULES
                .try_with(|slot| {
                    slot.compare_exchange(
                        std::ptr::null_mut(),
                        pointer,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .ok()?;
                    Some(Self {
                        state: None,
                        modules: PhantomData,
                    })
                })
                .ok()
                .flatten();
        }
        thread_exit::with_state(|state| {
            state
                .ifunc_modules
                .compare_exchange(
                    std::ptr::null_mut(),
                    pointer,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .ok()?;
            Some(Self {
                state: Some(NonNull::from(state)),
                modules: PhantomData,
            })
        })
    }
}
impl Drop for Execution<'_> {
    fn drop(&mut self) {
        // SAFETY: this guard remains on the owning thread and its ThreadState
        // outlives the execution. Release the borrow before Context is dropped.
        if let Some(state) = self.state {
            unsafe { state.as_ref() }
                .ifunc_modules
                .store(std::ptr::null_mut(), Ordering::Release);
        } else {
            let _ =
                HOST_MODULES.try_with(|slot| slot.store(std::ptr::null_mut(), Ordering::Release));
        }
    }
}

#[derive(Clone)]
struct ObjectImage {
    id: usize,
    base: usize,
    len: usize,
    bias: u64,
    headers: Vec<Elf64ProgramHeader>,
}

impl ObjectImage {
    fn executable(&self, address: usize) -> bool {
        let Some(image_offset) = address.checked_sub(self.base) else {
            return false;
        };
        if image_offset >= self.len {
            return false;
        }
        let Some(offset) = (address as u64).checked_sub(self.bias) else {
            return false;
        };
        let mut backed = false;
        let mut executable = false;
        // Match native protect_object and lifecycle::executable_address,
        // including last-segment-wins page permissions and final RELRO.
        for header in &self.headers {
            if !header.is_load() || header.p_memsz == 0 {
                continue;
            }
            let Some(end) = header.p_vaddr.checked_add(header.p_memsz) else {
                return false;
            };
            let Some(page_end) = end.checked_add(4095).map(|end| end & !4095) else {
                return false;
            };
            backed |= header.p_vaddr <= offset && offset < end;
            if (header.p_vaddr & !4095) <= offset && offset < page_end {
                executable = header.p_flags.0 & 1 != 0;
            }
        }
        for header in &self.headers {
            if header.p_type != ProgramType::GnuRelro || header.p_memsz == 0 {
                continue;
            }
            let Some(start) = self
                .bias
                .checked_add(header.p_vaddr)
                .and_then(|start| usize::try_from(start).ok())
                .and_then(|start| start.checked_sub(self.base))
            else {
                return false;
            };
            let Some(end) = usize::try_from(header.p_memsz)
                .ok()
                .and_then(|size| start.checked_add(size))
            else {
                return false;
            };
            // Match the exact interval installed by protect_object. A trailing
            // partial RELRO page retains its PT_LOAD execution permission.
            let Some(pages) = super::map_layout::relro_pages(&(start..end), self.len) else {
                return false;
            };
            if pages.contains(&image_offset) {
                return false;
            }
        }
        backed && executable
    }
}

pub(super) struct Context {
    images: Vec<ObjectImage>,
    modules: Vec<(usize, Arc<tls::Module>)>,
}

impl Context {
    pub(super) fn new(resident: &[NativeDso], pending: &[NativeDso]) -> Self {
        let objects = resident.iter().chain(pending).filter(|dso| !dso.retiring);
        Self {
            images: objects
                .clone()
                .map(|dso| ObjectImage {
                    id: dso.id,
                    base: dso.mapping.base,
                    len: dso.mapping.len,
                    bias: dso.object.base,
                    headers: dso.object.program_headers.clone(),
                })
                .collect(),
            modules: objects
                .filter_map(|dso| dso.tls.as_ref().map(|module| (dso.id, Arc::clone(module))))
                .collect(),
        }
    }
    fn provider(&self, address: usize) -> Option<usize> {
        self.images
            .iter()
            .find(|image| image.executable(address))
            .map(|image| image.id)
    }
}

#[derive(Clone)]
pub(super) struct Fixup {
    relocation: Elf64Rela,
    target: usize,
    resolver: usize,
    provider: Option<usize>,
}

// These are the dynamic IFUNC forms emitted by the supported PIC toolchains.
// Do not silently treat a resolver address as an implementation for other
// forms: reject them until their overflow/text-relocation contract is owned.
fn indirect_form(relocation: &Elf64Rela) -> bool {
    matches!(
        relocation.reloc_type(),
        RelocationType::R64
            | RelocationType::GlobDat
            | RelocationType::JumpSlot
            | RelocationType::IRelative
    )
}

fn writable_target(dso: &NativeDso, offset: u64) -> Option<usize> {
    let range = dso.mapping.range(&dso.object, offset, 8)?;
    let end = offset.checked_add(8)?;
    if !dso.object.program_headers.iter().any(|header| {
        header.is_load()
            && header.p_vaddr <= offset
            && header
                .p_vaddr
                .checked_add(header.p_memsz)
                .is_some_and(|limit| end <= limit)
    }) {
        return None;
    }
    // A late write must stay in writable, non-executable pages before RELRO.
    // No temporary RWX permissions, and no write through an RX text mapping.
    for address in [offset, end - 1] {
        let mut flags = 0;
        for header in &dso.object.program_headers {
            if !header.is_load() || header.p_memsz == 0 {
                continue;
            }
            let page_end = header
                .p_vaddr
                .checked_add(header.p_memsz)?
                .checked_add(4095)?
                & !4095;
            if (header.p_vaddr & !4095) <= address && address < page_end {
                flags = header.p_flags.0;
            }
        }
        if flags & 3 != 2 {
            return None;
        }
    }
    // Capturing a template before a resolver must not freeze an unresolved
    // function pointer into the first thread's block or erase resolver writes.
    if let Some(segment) = &dso.object.tls_segment {
        let template_end = segment.vaddr.checked_add(segment.filesz)?;
        if offset < template_end && segment.vaddr < end {
            return None;
        }
    }
    dso.mapping.base.checked_add(range.start)
}

/// Identify indirect relocations without calling any machine code. The core
/// continues to own all ordinary arithmetic, including compressed RELR.
pub(super) fn prepare(
    resident: &[NativeDso],
    pending: &mut [NativeDso],
    root: usize,
    flags: c_int,
    unique: &unique::Transaction,
) -> Option<Vec<Vec<Fixup>>> {
    let startup_snapshot = binding::StartupSnapshotCell::new();
    let mut plans = Vec::with_capacity(pending.len());
    let mut handled_masks = Vec::with_capacity(pending.len());
    for dso in pending.iter() {
        let scope = binding::split_scope(resident, pending, root, dso, flags)?;
        let mut fixups = Vec::new();
        let dyn_len = dso.object.rela_dyn.len();
        let mut handled_dyn = vec![false; dyn_len];
        let mut handled_plt = vec![false; dso.object.rela_plt.len()];
        for (idx, relocation) in dso
            .object
            .rela_dyn
            .iter()
            .chain(&dso.object.rela_plt)
            .enumerate()
        {
            let indirect = if relocation.reloc_type() == RelocationType::IRelative {
                if relocation.symbol_index() != 0 {
                    return None;
                }
                let address =
                    usize::try_from(dso.object.base as i128 + relocation.r_addend as i128).ok()?;
                Some((Some(dso.id), address))
            } else if matches!(
                relocation.reloc_type(),
                RelocationType::None | RelocationType::Relative | RelocationType::Copy
            ) {
                None
            } else if relocation.symbol_index() != 0 {
                let definition = binding::select(
                    dso,
                    relocation.symbol_index() as usize,
                    &scope,
                    &startup_snapshot,
                    unique,
                )?;
                if definition.indirect {
                    Some((
                        definition.provider,
                        usize::try_from(definition.address).ok()?,
                    ))
                } else {
                    None
                }
            } else {
                None
            };
            if let Some((provider, address)) = indirect {
                if !indirect_form(relocation) {
                    return None;
                }
                if let Some(provider_id) = provider {
                    let owner = super::find(resident, pending, provider_id)?;
                    if !lifecycle::executable_address(owner, address) {
                        return None;
                    }
                }
                fixups.push(Fixup {
                    relocation: *relocation,
                    resolver: address,
                    provider,
                    target: writable_target(dso, relocation.r_offset)?,
                });
                if idx < dyn_len {
                    handled_dyn[idx] = true;
                } else {
                    handled_plt[idx - dyn_len] = true;
                }
            }
        }
        plans.push(fixups);
        handled_masks.push((handled_dyn, handled_plt));
    }
    // Validate every plan before removing any entry. The tables retained here
    // are exactly the ones subsequently submitted to the ordinary core engine.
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

pub(super) fn execution_order(
    resident: &[NativeDso],
    pending: &[NativeDso],
    root: usize,
) -> Vec<usize> {
    let mut stack = vec![(root, false)];
    let mut seen = Vec::new();
    let mut order = Vec::new();
    while let Some((id, ready)) = stack.pop() {
        if ready {
            if let Some(index) = pending.iter().position(|dso| dso.id == id) {
                order.push(index);
            }
        } else if !seen.contains(&id) {
            seen.push(id);
            stack.push((id, true));
            if let Some(dso) = super::find(resident, pending, id) {
                stack.extend(dso.needed.iter().rev().map(|&id| (id, false)));
            }
        }
    }
    order
}

unsafe fn invoke(address: usize) -> usize {
    // SAFETY: callers validate executable native code and keep all owning
    // mappings alive. x86-64 GNU IFUNC resolvers take no arguments; AArch64
    // GNU IFUNC resolvers receive `AT_HWCAP` in x0.
    #[cfg(target_arch = "aarch64")]
    {
        let hwcap = unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_HWCAP) } as u64;
        let resolver: unsafe extern "C" fn(u64) -> usize = unsafe { std::mem::transmute(address) };
        unsafe { resolver(hwcap) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let resolver: unsafe extern "C" fn() -> usize = unsafe { std::mem::transmute(address) };
        unsafe { resolver() }
    }
}

pub(super) fn execute(
    context: Context,
    plans: &[Vec<Fixup>],
    order: &[usize],
) -> Option<Vec<Vec<usize>>> {
    let _execution = Execution::enter(&context.modules)?;
    let mut providers = vec![Vec::new(); plans.len()];
    for &index in order {
        for fixup in plans.get(index)? {
            // No registry lock or Rust reference to mapped bytes crosses this
            // call. Every ordinary relocation and TLS template is ready.
            let selected = unsafe { invoke(fixup.resolver) };
            if let Some(provider_id) = fixup.provider {
                if !providers[index].contains(&provider_id) {
                    providers[index].push(provider_id);
                }
                if selected != 0 {
                    let provider = context.provider(selected)?;
                    if !providers[index].contains(&provider) {
                        providers[index].push(provider);
                    }
                }
            } else if selected != 0
                && let Some(provider) = context.provider(selected)
                && !providers[index].contains(&provider)
            {
                providers[index].push(provider);
            }
            let value = if fixup.relocation.reloc_type() == RelocationType::R64 {
                usize::try_from(selected as i128 + fixup.relocation.r_addend as i128).ok()?
            } else {
                selected
            };
            // SAFETY: preflight checked the full eight-byte PT_LOAD range and
            // writable/non-executable stage permissions. RELRO is applied later.
            unsafe { std::ptr::write_unaligned(fixup.target as *mut usize, value) };
        }
    }
    Some(providers)
}

/// dlsym resolves IFUNC anew on every request; PLT/data relocations retain the
/// previously selected address. The caller holds OPERATIONS for this function.
pub(super) fn resolve_symbol(root: usize, resolver: usize) -> Option<usize> {
    let context = {
        let dsos = registry().lock().ok()?;
        let context = Context::new(&dsos, &[]);
        context.provider(resolver)?;
        context
    };
    let _execution = Execution::enter(&context.modules)?;
    let selected = unsafe { invoke(resolver) };
    if selected != 0 {
        let provider = context.provider(selected)?;
        let mut dsos = registry().lock().ok()?;
        let owner = dsos.iter_mut().find(|dso| dso.id == root)?;
        if provider != root && !owner.dependencies.contains(&provider) {
            owner.dependencies.push(provider);
        }
    }
    Some(selected)
}
