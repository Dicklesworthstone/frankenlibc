//! ELF object loader and symbol resolution.
//!
//! This module provides the high-level interface for loading shared objects
//! and resolving symbols. It coordinates parsing, relocation, and symbol
//! lookup across the ELF infrastructure.
//!
//! # Phase 1 Limitations
//!
//! - No IFUNC support
//! - Dependency graph and symbol-scope planning only; no mmap-backed dlopen yet
//! - x86_64 Linux only
//!
//! # TLS Support (bd-73h55.2.4)
//!
//! TLS for dynamically loaded objects is supported via:
//! - PT_TLS segment parsing → `TlsSegment` in `LoadedObject`
//! - TLS module ID allocation → `TlsModuleRegistry`
//! - DTV growth on dlopen → managed by the ABI layer

use super::{
    ElfError, ElfResult,
    hash::{ElfHashTable, GnuHashTable, elf_hash},
    header::Elf64Header,
    program::{Elf64ProgramHeader, ProgramFlags, ProgramType, parse_program_headers},
    relocation::{
        Elf64Rela, RelocationContext, RelocationResult, RelocationType, compute_relocation,
        expand_relr_entries, parse_relocations, parse_relr_entries,
    },
    section::{Elf64SectionHeader, SectionType, parse_section_headers},
    symbol::{Elf64Symbol, get_string, parse_symbols},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

#[path = "dynamic_segment.rs"]
mod dynamic_segment;

const LOAD_PAGE_SIZE: u64 = 4096;
const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_INIT: i64 = 12;
const DT_FINI: i64 = 13;
const DT_SONAME: i64 = 14;

/// TLS segment metadata from PT_TLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSegment {
    /// Virtual address of the TLS template image.
    pub vaddr: u64,
    /// File size of the TLS initialized data.
    pub filesz: u64,
    /// Memory size including BSS (zero-initialized tail).
    pub memsz: u64,
    /// Alignment requirement (must be power of two or zero).
    pub align: u64,
    /// File offset for copying initialization data.
    pub file_offset: u64,
}

impl TlsSegment {
    /// Size of zero-initialized TLS tail (.tbss).
    pub fn bss_size(&self) -> u64 {
        self.memsz.saturating_sub(self.filesz)
    }
}

/// A registered TLS module for dynamic loading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsModule {
    /// Unique module ID (1-based, 0 is reserved for the executable).
    pub module_id: u64,
    /// Size of the TLS block.
    pub size: u64,
    /// Alignment requirement.
    pub align: u64,
    /// Pointer to initialization data (or null for zero-init).
    pub init_image: Option<u64>,
    /// Size of initialization data.
    pub init_size: u64,
}

/// Registry for TLS modules loaded via dlopen.
///
/// Each dynamically loaded object with PT_TLS receives a unique module ID.
/// The DTV (dynamic thread vector) is extended to accommodate new modules.
#[derive(Debug, Default)]
pub struct TlsModuleRegistry {
    /// Registered modules in allocation order.
    modules: Vec<TlsModule>,
    /// Next module ID to allocate (starts at 1, 0 is reserved).
    next_id: u64,
}

impl TlsModuleRegistry {
    /// Create a new empty registry.
    pub fn new() -> Self {
        Self {
            modules: Vec::new(),
            next_id: 1,
        }
    }

    /// Register a TLS module and return its assigned module ID.
    pub fn register(&mut self, segment: &TlsSegment, init_image: Option<u64>) -> u64 {
        let module_id = self.next_id;
        self.next_id += 1;
        self.modules.push(TlsModule {
            module_id,
            size: segment.memsz,
            align: if segment.align == 0 { 1 } else { segment.align },
            init_image,
            init_size: segment.filesz,
        });
        module_id
    }

    /// Get a module by ID.
    pub fn get(&self, module_id: u64) -> Option<&TlsModule> {
        self.modules.iter().find(|m| m.module_id == module_id)
    }

    /// Number of registered modules.
    pub fn count(&self) -> usize {
        self.modules.len()
    }

    /// Iterate over all registered modules.
    pub fn iter(&self) -> impl Iterator<Item = &TlsModule> {
        self.modules.iter()
    }
}

/// A loaded ELF object.
#[derive(Debug)]
pub struct LoadedObject {
    /// Base address where object is loaded
    pub base: u64,
    /// Entry point address (if executable)
    pub entry: Option<u64>,
    /// Program headers
    pub program_headers: Vec<Elf64ProgramHeader>,
    /// Section headers (if available)
    pub section_headers: Vec<Elf64SectionHeader>,
    /// Dynamic symbols
    pub dynsym: Vec<Elf64Symbol>,
    /// Dynamic string table
    pub dynstr: Vec<u8>,
    /// GNU hash table for fast lookup
    pub gnu_hash: Option<GnuHashTable>,
    /// ELF hash table for legacy lookup
    pub elf_hash: Option<ElfHashTable>,
    /// Shared-object name from DT_SONAME, if present
    pub soname: Option<String>,
    /// DT_NEEDED dependency names in declaration order
    pub needed_libraries: Vec<String>,
    /// Parsed symbol version names indexed by dynsym slot
    pub symbol_versions: Vec<Option<String>>,
    /// Relocations to apply
    pub rela_dyn: Vec<Elf64Rela>,
    /// PLT relocations
    pub rela_plt: Vec<Elf64Rela>,
    /// Expanded DT_RELR/.relr.dyn relative relocation target offsets
    pub relr_dyn: Vec<u64>,
    /// Legacy DT_INIT/_init function, if present
    pub legacy_init: Option<u64>,
    /// Legacy DT_FINI/_fini function, if present
    pub legacy_fini: Option<u64>,
    /// Initialization functions in linker-emitted priority order
    pub init_array: Vec<u64>,
    /// Finalization functions in linker-emitted priority order
    pub fini_array: Vec<u64>,
    /// RELRO start address (for mprotect)
    pub relro_start: Option<u64>,
    /// RELRO size
    pub relro_size: u64,
    /// TLS segment from PT_TLS, if present.
    pub tls_segment: Option<TlsSegment>,
}

/// A page-aligned PT_LOAD mapping decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadSegmentMapping {
    /// Program-header index from the parsed object.
    pub segment_index: usize,
    /// Original ELF virtual address of this segment.
    pub virtual_addr: u64,
    /// Runtime address for the segment contents.
    pub runtime_addr: u64,
    /// Page-aligned runtime address that an mmap-based loader would request.
    pub map_addr: u64,
    /// Page-aligned file offset that an mmap-based loader would request.
    pub map_file_offset: u64,
    /// Page-aligned mapping length.
    pub map_size: u64,
    /// Unaligned file offset of segment bytes.
    pub file_offset: u64,
    /// Number of bytes copied from the ELF file.
    pub file_size: u64,
    /// Number of bytes materialized in memory, including BSS.
    pub memory_size: u64,
    /// mmap protection bitmask derived from the ELF flags.
    pub prot: i32,
    /// Original ELF flags.
    pub flags: ProgramFlags,
    /// Range in the source ELF byte slice.
    pub file_range: Range<usize>,
    /// Range in the materialized load image.
    pub memory_range: Range<usize>,
    /// Zero-filled BSS tail in the materialized load image.
    pub bss_range: Range<usize>,
}

/// Validated PT_LOAD mapping layout without an intermediate heap copy of the
/// image bytes. Callers backed by `mmap` can copy file bytes directly from the
/// source buffer into their zero-filled mapping using `segments`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadImagePlan {
    /// Runtime base used by the loader.
    pub base: u64,
    /// Lowest page-aligned ELF virtual address covered by PT_LOAD.
    pub low_vaddr: u64,
    /// Exclusive highest page-aligned ELF virtual address covered by PT_LOAD.
    pub high_vaddr: u64,
    /// Total contiguous virtual image size (`high_vaddr - low_vaddr`).
    pub image_len: usize,
    /// Per-segment mapping decisions.
    pub segments: Vec<LoadSegmentMapping>,
    /// RELRO range in the contiguous image, if the object has PT_GNU_RELRO.
    pub relro_range: Option<Range<usize>>,
    /// Runtime RELRO address range, if the object has PT_GNU_RELRO.
    pub relro_runtime_range: Option<Range<u64>>,
}

/// A deterministic safe representation of the memory image for PT_LOAD segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadImage {
    /// Runtime base used by the loader.
    pub base: u64,
    /// Lowest page-aligned ELF virtual address covered by PT_LOAD.
    pub low_vaddr: u64,
    /// Exclusive highest page-aligned ELF virtual address covered by PT_LOAD.
    pub high_vaddr: u64,
    /// Contiguous zero-initialized image with file bytes copied into place.
    pub memory: Vec<u8>,
    /// Per-segment mapping decisions.
    pub segments: Vec<LoadSegmentMapping>,
    /// RELRO range in `memory`, if the object has PT_GNU_RELRO.
    pub relro_range: Option<Range<usize>>,
    /// Runtime RELRO address range, if the object has PT_GNU_RELRO.
    pub relro_runtime_range: Option<Range<u64>>,
}

/// RTLD_LOCAL/RTLD_GLOBAL visibility for a loaded object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtldVisibility {
    /// Visible only through its own handle and dependency closure.
    Local,
    /// Participates in process-global lookup.
    Global,
}

/// Symbol lookup scopes used by `dlsym`/`dlvsym`-style requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtldLookupScope {
    /// `RTLD_DEFAULT`: search process-global objects in link-map order.
    Global,
    /// Explicit handle lookup: search the object and its DT_NEEDED closure.
    Local { object_index: usize },
    /// `RTLD_NEXT`: search global objects after the caller object.
    Next { after_object_index: usize },
}

/// A loaded object plus the metadata a link map needs for scoped lookup.
#[derive(Debug, Clone, Copy)]
pub struct LinkMapObject<'a> {
    /// Loader-facing stable name, usually a path or SONAME.
    pub name: &'a str,
    /// Parsed object.
    pub object: &'a LoadedObject,
    /// Visibility selected by dlopen flags.
    pub visibility: RtldVisibility,
}

/// One object in the DT_NEEDED dependency graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyNode {
    /// Index into the input link-map object slice.
    pub object_index: usize,
    /// Stable object name used for diagnostics.
    pub name: String,
    /// DT_NEEDED names in declaration order.
    pub needed_libraries: Vec<String>,
    /// Resolved dependencies as link-map object indexes.
    pub dependencies: Vec<usize>,
    /// DT_NEEDED names that were not present in the current link map.
    pub unresolved_needed: Vec<String>,
}

/// Deterministic DT_NEEDED graph with dependency-component lifecycle order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyGraph {
    /// Per-object dependency records.
    pub nodes: Vec<DependencyNode>,
    /// Dependency SCCs before users, with each component emitted once.
    /// Cycles use deterministic reverse discovery order within the component.
    /// For acyclic graphs this is the usual dependency-first topological order.
    pub topological_order: Vec<usize>,
}

/// Lifecycle callback kind for loaded ELF objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleFunctionKind {
    /// Legacy DT_INIT/_init callback.
    LegacyInit,
    /// DT_INIT_ARRAY/.init_array callback.
    InitArray,
    /// DT_FINI_ARRAY/.fini_array callback.
    FiniArray,
    /// Legacy DT_FINI/_fini callback.
    LegacyFini,
}

/// One ordered init/fini callback in the loader lifecycle plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleFunction {
    /// Link-map object index that owns the callback.
    pub object_index: usize,
    /// Stable object name used in structured lifecycle logs.
    pub object_name: String,
    /// Runtime callback address.
    pub address: u64,
    /// Callback source/kind.
    pub kind: LifecycleFunctionKind,
    /// Original array ordinal for array callbacks, or zero for legacy callbacks.
    pub ordinal: usize,
}

/// Dependency-aware constructor/destructor execution plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecyclePlan {
    /// Constructors in dependency-before-dependent order.
    pub init_order: Vec<LifecycleFunction>,
    /// Destructors in reverse dependency order.
    pub fini_order: Vec<LifecycleFunction>,
}

/// Resolved symbol metadata from a scoped lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSymbol {
    /// Link-map object index that supplied the symbol.
    pub object_index: usize,
    /// Dynamic symbol table index.
    pub symbol_index: usize,
    /// Runtime address, unbiased for SHN_ABS and load-biased otherwise.
    pub address: u64,
    /// Parsed GNU version string, if present.
    pub version: Option<String>,
}

/// Structured trace event for a symbol-scope search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolLookupTraceEvent {
    /// Link-map object index considered by the resolver.
    pub object_index: usize,
    /// Stable object name considered by the resolver.
    pub object_name: String,
    /// Whether this object supplied the requested symbol.
    pub matched: bool,
    /// Stable machine-readable reason.
    pub reason: &'static str,
}

/// Symbol lookup result plus the search trace used for audit logging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolLookupReport {
    /// Resolved symbol, if any object in scope supplied it.
    pub symbol: Option<ResolvedSymbol>,
    /// Ordered search trace.
    pub trace: Vec<SymbolLookupTraceEvent>,
}

/// Version-aware resolver over a native loader link map.
#[derive(Debug, Clone)]
pub struct ScopedSymbolResolver<'a> {
    objects: Vec<LinkMapObject<'a>>,
    graph: DependencyGraph,
}

/// Binding policy for PLT relocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PltBindingPolicy {
    /// Apply jump-slot relocations during relocation processing.
    Eager,
    /// Leave jump-slot relocations for first-call binding.
    Lazy,
}

/// Relocation table that supplied a trace event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocationTable {
    /// Expanded DT_RELR/.relr.dyn targets.
    RelrDyn,
    /// RELA dynamic relocations.
    RelaDyn,
    /// RELA PLT relocations.
    RelaPlt,
}

/// Structured trace entry for one relocation decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelocationTraceEvent {
    /// Batch-wide zero-based relocation index.
    pub index: usize,
    /// Source relocation table.
    pub table: RelocationTable,
    /// Relocation type processed at this index.
    pub reloc_type: RelocationType,
    /// Dynamic symbol table index from `r_info`, if this came from RELA.
    pub symbol_index: u32,
    /// Runtime memory offset targeted by the relocation.
    pub offset: u64,
    /// Number of bytes written for successful applications.
    pub write_size: usize,
    /// Result of the relocation decision.
    pub result: RelocationResult,
}

/// Structured relocation batch report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelocationBatchReport {
    /// PLT binding policy used for this batch.
    pub policy: PltBindingPolicy,
    /// Per-relocation trace events in application order.
    pub events: Vec<RelocationTraceEvent>,
    /// Aggregate counters derived from `events`.
    pub stats: RelocationStats,
}

impl RelocationBatchReport {
    /// Return the legacy `(index, result)` view for callers that only need status.
    pub fn results(&self) -> Vec<(usize, RelocationResult)> {
        self.events
            .iter()
            .map(|event| (event.index, event.result))
            .collect()
    }
}

impl LoadedObject {
    /// Update this object's load bias in place without re-parsing the ELF image.
    /// Adjusts every base-relative runtime address (`entry`, `legacy_init`,
    /// `legacy_fini`, `relro_start`) with overflow checks matching `parse()`.
    pub fn rebase(&mut self, new_base: u64) -> ElfResult<()> {
        let old_base = self.base;
        let shift = |kind: &'static str, addr: Option<u64>| -> ElfResult<Option<u64>> {
            addr.map(|v| {
                let rel = v
                    .checked_sub(old_base)
                    .ok_or(ElfError::InvalidOffset { kind, offset: v })?;
                checked_add_u64(kind, new_base, rel)
            })
            .transpose()
        };
        let entry = shift("e_entry", self.entry)?;
        let legacy_init = shift("DT_INIT", self.legacy_init)?;
        let legacy_fini = shift("DT_FINI", self.legacy_fini)?;
        let relro_start = shift("PT_GNU_RELRO start", self.relro_start)?;
        if let Some(start) = relro_start {
            checked_add_u64("PT_GNU_RELRO end", start, self.relro_size)?;
        }
        self.base = new_base;
        self.entry = entry;
        self.legacy_init = legacy_init;
        self.legacy_fini = legacy_fini;
        self.relro_start = relro_start;
        Ok(())
    }

    /// Check if this object has any unsupported relocations.
    pub fn has_unsupported_relocations(&self) -> bool {
        self.rela_dyn
            .iter()
            .chain(self.rela_plt.iter())
            .any(|r| !r.reloc_type().is_supported())
    }

    /// Get the list of undefined symbols that need resolution.
    pub fn undefined_symbols(&self) -> impl Iterator<Item = (u32, &Elf64Symbol)> {
        self.dynsym
            .iter()
            .enumerate()
            .filter(|(_, sym)| sym.is_undefined() && !sym.is_local())
            .map(|(i, sym)| (i as u32, sym))
    }

    /// Look up a symbol by name in this object.
    pub fn lookup_symbol(&self, name: &str) -> Option<&Elf64Symbol> {
        self.lookup_symbol_versioned(name, None)
    }

    /// Look up a symbol by name and version in this object.
    pub fn lookup_symbol_versioned(
        &self,
        name: &str,
        version: Option<&str>,
    ) -> Option<&Elf64Symbol> {
        self.lookup_symbol_index(name, version)
            .and_then(|idx| self.dynsym.get(idx))
    }

    /// Get a symbol's name from the dynamic string table.
    pub fn symbol_name(&self, sym: &Elf64Symbol) -> Option<&str> {
        get_string(&self.dynstr, sym.st_name).ok()
    }

    /// Get the parsed version string for the dynsym slot, if present.
    pub fn symbol_version_by_index(&self, index: usize) -> Option<&str> {
        self.symbol_versions
            .get(index)
            .and_then(|version| version.as_deref())
    }

    fn lookup_symbol_index(&self, name: &str, version: Option<&str>) -> Option<usize> {
        if let Some(gnu_hash) = &self.gnu_hash
            && let Some(idx) = gnu_hash.lookup(name.as_bytes(), &self.dynsym, &self.dynstr)
            && self.symbol_matches_request(idx as usize, name, version)
        {
            return Some(idx as usize);
        }

        if let Some(elf_hash_table) = &self.elf_hash {
            let hash = elf_hash(name.as_bytes());
            if let Some(idx) =
                elf_hash_table.lookup(hash, name.as_bytes(), &self.dynsym, &self.dynstr)
                && self.symbol_matches_request(idx as usize, name, version)
            {
                return Some(idx as usize);
            }
        }

        self.dynsym
            .iter()
            .enumerate()
            .find(|(idx, _)| self.symbol_matches_request(*idx, name, version))
            .map(|(idx, _)| idx)
    }

    fn symbol_matches_request(&self, idx: usize, name: &str, version: Option<&str>) -> bool {
        let Some(sym) = self.dynsym.get(idx) else {
            return false;
        };
        if sym.is_undefined() || sym.is_local() || sym.is_hidden() {
            return false;
        }
        let Ok(sym_name) = get_string(&self.dynstr, sym.st_name) else {
            return false;
        };
        if sym_name != name {
            return false;
        }
        version.is_none_or(|requested| self.symbol_version_by_index(idx) == Some(requested))
    }
}

impl DependencyGraph {
    /// Build a DT_NEEDED dependency graph from link-map objects.
    pub fn build(objects: &[LinkMapObject<'_>]) -> ElfResult<Self> {
        let mut object_by_name = BTreeMap::new();
        for (idx, object) in objects.iter().enumerate() {
            if !object.name.is_empty() {
                object_by_name.entry(object.name).or_insert(idx);
            }
            if let Some(soname) = &object.object.soname {
                object_by_name.entry(soname.as_str()).or_insert(idx);
            }
        }

        let mut nodes = Vec::with_capacity(objects.len());
        for (object_index, object) in objects.iter().enumerate() {
            let mut dependencies = Vec::new();
            let mut unresolved_needed = Vec::new();
            for needed in &object.object.needed_libraries {
                if let Some(idx) = object_by_name.get(needed.as_str()) {
                    dependencies.push(*idx);
                } else {
                    unresolved_needed.push(needed.clone());
                }
            }

            nodes.push(DependencyNode {
                object_index,
                name: link_map_object_name(object, object_index),
                needed_libraries: object.object.needed_libraries.clone(),
                dependencies,
                unresolved_needed,
            });
        }

        let topological_order = dependency_topological_order(&nodes)?;
        Ok(Self {
            nodes,
            topological_order,
        })
    }

    /// Return object indexes in breadth-first explicit-handle lookup order.
    /// Within a level, preserve DT_NEEDED declaration order; visit each object once.
    pub fn local_lookup_order(&self, object_index: usize) -> ElfResult<Vec<usize>> {
        if object_index >= self.nodes.len() {
            return Err(ElfError::InvalidObjectIndex(object_index));
        }
        let mut order = Vec::new();
        let mut seen = BTreeSet::new();
        collect_local_lookup_order(object_index, &self.nodes, &mut seen, &mut order)?;
        Ok(order)
    }

    /// True when any DT_NEEDED entry could not be matched to a loaded object.
    pub fn has_unresolved_dependencies(&self) -> bool {
        self.nodes
            .iter()
            .any(|node| !node.unresolved_needed.is_empty())
    }

    /// Build the init/fini callback plan for a link map.
    ///
    /// Constructors run dependency components before their users. Cycles are
    /// kept contiguous with deterministic internal order; their members cannot
    /// all run after their own dependencies. For each object, legacy
    /// DT_INIT runs before .init_array, and .init_array preserves linker order
    /// so section-suffix priorities remain intact. Destructors run the reverse:
    /// objects are visited in reverse planned order, each .fini_array is
    /// consumed backward, then legacy DT_FINI runs last for that object.
    pub fn lifecycle_plan(&self, objects: &[LinkMapObject<'_>]) -> ElfResult<LifecyclePlan> {
        let mut init_order = Vec::new();
        for &object_index in &self.topological_order {
            let link_object = objects
                .get(object_index)
                .ok_or(ElfError::InvalidObjectIndex(object_index))?;
            let object_name = link_map_object_name(link_object, object_index);
            if let Some(address) = link_object.object.legacy_init {
                init_order.push(LifecycleFunction {
                    object_index,
                    object_name: object_name.clone(),
                    address,
                    kind: LifecycleFunctionKind::LegacyInit,
                    ordinal: 0,
                });
            }
            for (ordinal, &address) in link_object.object.init_array.iter().enumerate() {
                init_order.push(LifecycleFunction {
                    object_index,
                    object_name: object_name.clone(),
                    address,
                    kind: LifecycleFunctionKind::InitArray,
                    ordinal,
                });
            }
        }

        let mut fini_order = Vec::new();
        for &object_index in self.topological_order.iter().rev() {
            let link_object = objects
                .get(object_index)
                .ok_or(ElfError::InvalidObjectIndex(object_index))?;
            let object_name = link_map_object_name(link_object, object_index);
            for (ordinal, &address) in link_object.object.fini_array.iter().enumerate().rev() {
                fini_order.push(LifecycleFunction {
                    object_index,
                    object_name: object_name.clone(),
                    address,
                    kind: LifecycleFunctionKind::FiniArray,
                    ordinal,
                });
            }
            if let Some(address) = link_object.object.legacy_fini {
                fini_order.push(LifecycleFunction {
                    object_index,
                    object_name,
                    address,
                    kind: LifecycleFunctionKind::LegacyFini,
                    ordinal: 0,
                });
            }
        }

        Ok(LifecyclePlan {
            init_order,
            fini_order,
        })
    }
}

impl<'a> ScopedSymbolResolver<'a> {
    /// Build a scoped resolver, including legal cyclic DT_NEEDED dependencies.
    pub fn new(objects: Vec<LinkMapObject<'a>>) -> ElfResult<Self> {
        let graph = DependencyGraph::build(&objects)?;
        Ok(Self { objects, graph })
    }

    /// Return the resolved dependency graph used by this resolver.
    pub fn dependency_graph(&self) -> &DependencyGraph {
        &self.graph
    }

    /// Resolve a symbol and retain a structured search trace.
    pub fn resolve_with_trace(
        &self,
        name: &str,
        version: Option<&str>,
        scope: RtldLookupScope,
    ) -> ElfResult<SymbolLookupReport> {
        let mut trace = Vec::new();
        let search_order = self.lookup_order(scope, &mut trace)?;

        for object_index in search_order {
            let Some(link_object) = self.objects.get(object_index) else {
                continue;
            };
            if let Some(symbol_index) = link_object.object.lookup_symbol_index(name, version) {
                let Some(symbol) = link_object.object.dynsym.get(symbol_index) else {
                    continue;
                };
                let address = symbol.definition_address(link_object.object.base).ok_or(
                    ElfError::InvalidOffset {
                        kind: "symbol address",
                        offset: symbol.st_value,
                    },
                )?;
                trace.push(SymbolLookupTraceEvent {
                    object_index,
                    object_name: link_map_object_name(link_object, object_index),
                    matched: true,
                    reason: "matched",
                });
                return Ok(SymbolLookupReport {
                    symbol: Some(ResolvedSymbol {
                        object_index,
                        symbol_index,
                        address,
                        version: link_object
                            .object
                            .symbol_version_by_index(symbol_index)
                            .map(str::to_owned),
                    }),
                    trace,
                });
            }
            trace.push(SymbolLookupTraceEvent {
                object_index,
                object_name: link_map_object_name(link_object, object_index),
                matched: false,
                reason: "not_found",
            });
        }

        Ok(SymbolLookupReport {
            symbol: None,
            trace,
        })
    }

    /// Resolve a symbol without retaining the trace.
    pub fn resolve(
        &self,
        name: &str,
        version: Option<&str>,
        scope: RtldLookupScope,
    ) -> ElfResult<Option<ResolvedSymbol>> {
        Ok(self.resolve_with_trace(name, version, scope)?.symbol)
    }

    fn lookup_order(
        &self,
        scope: RtldLookupScope,
        trace: &mut Vec<SymbolLookupTraceEvent>,
    ) -> ElfResult<Vec<usize>> {
        match scope {
            RtldLookupScope::Global => Ok(self.global_lookup_order(trace)),
            RtldLookupScope::Local { object_index } => self.graph.local_lookup_order(object_index),
            RtldLookupScope::Next { after_object_index } => {
                if after_object_index >= self.objects.len() {
                    return Err(ElfError::InvalidObjectIndex(after_object_index));
                }
                Ok(self.next_lookup_order(after_object_index, trace))
            }
        }
    }

    fn global_lookup_order(&self, trace: &mut Vec<SymbolLookupTraceEvent>) -> Vec<usize> {
        let mut order = Vec::new();
        for (object_index, object) in self.objects.iter().enumerate() {
            if object.visibility == RtldVisibility::Global {
                order.push(object_index);
            } else {
                trace.push(SymbolLookupTraceEvent {
                    object_index,
                    object_name: link_map_object_name(object, object_index),
                    matched: false,
                    reason: "skipped_local_visibility",
                });
            }
        }
        order
    }

    fn next_lookup_order(
        &self,
        after_object_index: usize,
        trace: &mut Vec<SymbolLookupTraceEvent>,
    ) -> Vec<usize> {
        let mut order = Vec::new();
        for (object_index, object) in self.objects.iter().enumerate() {
            if object_index <= after_object_index {
                trace.push(SymbolLookupTraceEvent {
                    object_index,
                    object_name: link_map_object_name(object, object_index),
                    matched: false,
                    reason: "skipped_before_rtld_next_anchor",
                });
            } else if object.visibility == RtldVisibility::Global {
                order.push(object_index);
            } else {
                trace.push(SymbolLookupTraceEvent {
                    object_index,
                    object_name: link_map_object_name(object, object_index),
                    matched: false,
                    reason: "skipped_local_visibility",
                });
            }
        }
        order
    }
}

/// Symbol lookup trait for external symbol resolution.
pub trait SymbolLookup {
    /// Look up a symbol by name.
    ///
    /// Returns the symbol's runtime address, or None if not found.
    fn lookup(&self, name: &str) -> Option<u64>;

    /// Look up a symbol with version information.
    ///
    /// Default implementation ignores version and calls `lookup`.
    fn lookup_versioned(&self, name: &str, _version: Option<&str>) -> Option<u64> {
        self.lookup(name)
    }

    /// Resolve a GNU IFUNC resolver address to the selected implementation.
    ///
    /// The core loader stays safe Rust, so the environment embedding it owns the
    /// actual call into resolver machine code and returns the resolved address.
    fn resolve_ifunc(&self, _resolver_address: u64) -> Option<u64> {
        None
    }
}

/// Simple symbol lookup that returns None for all queries.
pub struct NullSymbolLookup;

impl SymbolLookup for NullSymbolLookup {
    fn lookup(&self, _name: &str) -> Option<u64> {
        None
    }
}

/// ELF loader for parsing and loading shared objects.
pub struct ElfLoader {
    /// Relocation context
    ctx: RelocationContext,
    /// ELF virtual address represented by the first byte of a relocation
    /// buffer. This is independent of the runtime load bias in `ctx.base`.
    image_vaddr: u64,
}

impl ElfLoader {
    /// Create a new ELF loader with the given base address.
    pub fn new(base: u64) -> Self {
        Self {
            ctx: RelocationContext::new(base),
            image_vaddr: 0,
        }
    }

    /// Relocate a materialized image whose lowest PT_LOAD address is nonzero.
    /// Relocation expressions still use the original ELF virtual addresses;
    /// only reads and writes into the supplied slice subtract this origin.
    pub fn with_image_vaddr(mut self, image_vaddr: u64) -> Self {
        self.image_vaddr = image_vaddr;
        self
    }

    /// Set the GOT base address.
    pub fn with_got(mut self, got: u64) -> Self {
        self.ctx = self.ctx.with_got(got);
        self
    }

    /// Parse an ELF file from a byte slice.
    ///
    /// This parses all headers and tables but does not apply relocations.
    pub fn parse(&self, data: &[u8]) -> ElfResult<LoadedObject> {
        // Parse header
        let header = Elf64Header::parse(data)?;
        header.validate_for_x86_64()?;

        // Parse program headers
        let program_headers =
            parse_program_headers(data, header.e_phoff, header.e_phentsize, header.e_phnum)?;

        // PT_DYNAMIC is authoritative for every runtime image, not just an
        // image stripped of section headers. SHT_RELA may also describe debug
        // or --emit-relocs data which must never be applied at runtime, and
        // stale section metadata must not rescue malformed dynamic tables.
        let dynamic_phdr = program_headers
            .iter()
            .find(|ph| matches!(ph.p_type, ProgramType::Dynamic));
        if let Some(dynamic_phdr) = dynamic_phdr {
            let mut object = dynamic_segment::parse(
                data,
                &header,
                &program_headers,
                dynamic_phdr,
                self.ctx.base,
            )?;
            // Retain optional introspection data when readable. It is not a
            // prerequisite for execution and cannot override runtime tables.
            if header.e_shoff != 0 && header.e_shnum != 0 {
                object.section_headers =
                    parse_section_headers(data, header.e_shoff, header.e_shentsize, header.e_shnum)
                        .unwrap_or_default();
            }
            return Ok(object);
        }

        // Non-dynamic objects retain the existing section-based inspection.
        let section_headers = if header.e_shoff != 0 && header.e_shnum != 0 {
            parse_section_headers(data, header.e_shoff, header.e_shentsize, header.e_shnum)?
        } else {
            Vec::new()
        };

        // Extract dynamic info from PT_DYNAMIC segment
        let dynamic_metadata = parse_dynamic_metadata(data, &section_headers, self.ctx.base)?;

        let (
            dynsym,
            dynstr,
            gnu_hash,
            elf_hash,
            symbol_versions,
            rela_dyn,
            rela_plt,
            relr_dyn,
            init_array,
            fini_array,
        ) = if let Some(dyn_phdr) = dynamic_phdr {
            self.parse_dynamic_segment(data, &header, dyn_phdr, &section_headers)?
        } else {
            (
                Vec::new(),
                Vec::new(),
                None,
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        };

        // Find RELRO segment
        let (relro_start, relro_size) = program_headers
            .iter()
            .find(|ph| ph.is_relro())
            .map(|ph| (Some(self.ctx.base + ph.p_vaddr), ph.p_memsz))
            .unwrap_or((None, 0));

        // Find TLS segment (PT_TLS)
        let tls_segment = program_headers
            .iter()
            .find(|ph| ph.is_tls())
            .map(|ph| TlsSegment {
                vaddr: ph.p_vaddr,
                filesz: ph.p_filesz,
                memsz: ph.p_memsz,
                align: ph.p_align,
                file_offset: ph.p_offset,
            });

        // Determine entry point
        let entry = if header.e_entry != 0 {
            Some(self.ctx.base + header.e_entry)
        } else {
            None
        };

        Ok(LoadedObject {
            base: self.ctx.base,
            entry,
            program_headers,
            section_headers,
            dynsym,
            dynstr,
            gnu_hash,
            elf_hash,
            soname: dynamic_metadata.soname,
            needed_libraries: dynamic_metadata.needed_libraries,
            symbol_versions,
            rela_dyn,
            rela_plt,
            relr_dyn,
            legacy_init: dynamic_metadata.legacy_init,
            legacy_fini: dynamic_metadata.legacy_fini,
            init_array,
            fini_array,
            relro_start,
            relro_size,
            tls_segment,
        })
    }

    /// Validate PT_LOAD segments and compute a deterministic mapping plan
    /// without allocating an intermediate heap buffer for the image bytes.
    pub fn plan_load_image(&self, data: &[u8], obj: &LoadedObject) -> ElfResult<LoadImagePlan> {
        let load_segments: Vec<(usize, &Elf64ProgramHeader)> = obj
            .program_headers
            .iter()
            .enumerate()
            .filter(|(_, header)| header.is_load())
            .collect();
        if load_segments.is_empty() {
            return Err(ElfError::InvalidOffset {
                kind: "PT_LOAD segment table",
                offset: 0,
            });
        }

        let mut low_vaddr = u64::MAX;
        let mut high_vaddr = 0u64;
        for (_, header) in &load_segments {
            validate_load_segment(data.len(), header)?;
            low_vaddr = low_vaddr.min(page_floor(header.p_vaddr));
            let segment_end =
                checked_add_u64("PT_LOAD virtual range", header.p_vaddr, header.p_memsz)?;
            high_vaddr = high_vaddr.max(page_ceil(segment_end)?);
        }

        let image_len = checked_usize(
            "PT_LOAD image size",
            high_vaddr
                .checked_sub(low_vaddr)
                .ok_or(ElfError::InvalidOffset {
                    kind: "PT_LOAD image range",
                    offset: high_vaddr,
                })?,
        )?;
        let mut segments = Vec::with_capacity(load_segments.len());

        for (segment_index, header) in load_segments {
            let file_range = checked_file_range(data.len(), header.p_offset, header.p_filesz)?;
            let memory_range = image_range_for_vaddr(low_vaddr, header.p_vaddr, header.p_memsz)?;
            if memory_range.end > image_len {
                return Err(ElfError::BufferTooSmall {
                    needed: memory_range.end,
                    available: image_len,
                });
            }

            let file_memory_range =
                image_range_for_vaddr(low_vaddr, header.p_vaddr, header.p_filesz)?;
            if !file_range.is_empty() {
                if file_range.end > data.len() {
                    return Err(ElfError::BufferTooSmall {
                        needed: file_range.end,
                        available: data.len(),
                    });
                }
                if file_memory_range.end > image_len {
                    return Err(ElfError::BufferTooSmall {
                        needed: file_memory_range.end,
                        available: image_len,
                    });
                }
            }

            let bss_start_vaddr =
                checked_add_u64("PT_LOAD BSS start", header.p_vaddr, header.p_filesz)?;
            let bss_range = image_range_for_vaddr(low_vaddr, bss_start_vaddr, header.bss_size())?;
            let map_vaddr = page_floor(header.p_vaddr);
            let map_end = page_ceil(checked_add_u64(
                "PT_LOAD mapping range",
                header.p_vaddr,
                header.p_memsz,
            )?)?;

            segments.push(LoadSegmentMapping {
                segment_index,
                virtual_addr: header.p_vaddr,
                runtime_addr: checked_add_u64(
                    "PT_LOAD runtime address",
                    self.ctx.base,
                    header.p_vaddr,
                )?,
                map_addr: checked_add_u64("PT_LOAD map address", self.ctx.base, map_vaddr)?,
                map_file_offset: page_floor(header.p_offset),
                map_size: if header.p_memsz == 0 {
                    0
                } else {
                    map_end
                        .checked_sub(map_vaddr)
                        .ok_or(ElfError::InvalidOffset {
                            kind: "PT_LOAD mapping range",
                            offset: map_end,
                        })?
                },
                file_offset: header.p_offset,
                file_size: header.p_filesz,
                memory_size: header.p_memsz,
                prot: header.p_flags.to_mmap_prot(),
                flags: header.p_flags,
                file_range,
                memory_range,
                bss_range,
            });
        }

        let relro_range = obj
            .program_headers
            .iter()
            .find(|header| header.is_relro())
            .map(|header| image_range_for_vaddr(low_vaddr, header.p_vaddr, header.p_memsz))
            .transpose()?;
        let relro_runtime_range = obj
            .program_headers
            .iter()
            .find(|header| header.is_relro())
            .map(|header| {
                let start =
                    checked_add_u64("PT_GNU_RELRO runtime start", self.ctx.base, header.p_vaddr)?;
                let end = checked_add_u64("PT_GNU_RELRO runtime end", start, header.p_memsz)?;
                Ok(start..end)
            })
            .transpose()?;

        Ok(LoadImagePlan {
            base: self.ctx.base,
            low_vaddr,
            high_vaddr,
            image_len,
            segments,
            relro_range,
            relro_runtime_range,
        })
    }

    /// Materialize PT_LOAD segments into a deterministic in-memory image.
    ///
    /// The core crate stays safe Rust, so this does not call `mmap`. It performs
    /// the same load-plan arithmetic an mmap-backed loader needs: validate
    /// offset/alignment invariants, derive page-aligned mapping addresses and
    /// protections, copy file-backed bytes, and leave the BSS tail zero-filled.
    pub fn materialize_load_image(&self, data: &[u8], obj: &LoadedObject) -> ElfResult<LoadImage> {
        let plan = self.plan_load_image(data, obj)?;
        let mut memory = vec![0u8; plan.image_len];
        for segment in &plan.segments {
            if !segment.file_range.is_empty() {
                let source =
                    data.get(segment.file_range.clone())
                        .ok_or(ElfError::BufferTooSmall {
                            needed: segment.file_range.end,
                            available: data.len(),
                        })?;
                let dst_start = segment.memory_range.start;
                let dst_end =
                    dst_start
                        .checked_add(source.len())
                        .ok_or(ElfError::InvalidOffset {
                            kind: "PT_LOAD copy range",
                            offset: dst_start as u64,
                        })?;
                let available = memory.len();
                let target =
                    memory
                        .get_mut(dst_start..dst_end)
                        .ok_or(ElfError::BufferTooSmall {
                            needed: dst_end,
                            available,
                        })?;
                target.copy_from_slice(source);
            }
        }
        Ok(LoadImage {
            base: plan.base,
            low_vaddr: plan.low_vaddr,
            high_vaddr: plan.high_vaddr,
            memory,
            segments: plan.segments,
            relro_range: plan.relro_range,
            relro_runtime_range: plan.relro_runtime_range,
        })
    }

    /// Parse the dynamic segment to extract symbols, strings, and relocations.
    #[allow(clippy::type_complexity)]
    fn parse_dynamic_segment(
        &self,
        data: &[u8],
        header: &Elf64Header,
        _dyn_phdr: &Elf64ProgramHeader,
        sections: &[Elf64SectionHeader],
    ) -> ElfResult<(
        Vec<Elf64Symbol>,
        Vec<u8>,
        Option<GnuHashTable>,
        Option<ElfHashTable>,
        Vec<Option<String>>,
        Vec<Elf64Rela>,
        Vec<Elf64Rela>,
        Vec<u64>,
        Vec<u64>,
        Vec<u64>,
    )> {
        let mut dynsym = Vec::new();
        let mut dynstr = Vec::new();
        let mut dynsym_section: Option<&Elf64SectionHeader> = None;
        let mut gnu_hash = None;
        let mut elf_hash = None;
        let mut rela_dyn = Vec::new();
        let mut rela_plt = Vec::new();
        let mut relr_dyn = Vec::new();
        let mut init_array = Vec::new();
        let mut fini_array = Vec::new();

        let shstrtab = section_string_table(data, header, sections);

        for section in sections {
            match section.sh_type {
                SectionType::Dynsym => {
                    dynsym = parse_symbols(data, section.sh_offset, section.sh_size)?;
                    dynsym_section = Some(section);
                }
                SectionType::Hash if elf_hash.is_none() => {
                    if let Some(bytes) = section_data(data, section) {
                        elf_hash = ElfHashTable::parse(bytes);
                    }
                }
                SectionType::GnuHash if gnu_hash.is_none() => {
                    if let Some(bytes) = section_data(data, section) {
                        gnu_hash = GnuHashTable::parse(bytes);
                    }
                }
                SectionType::Rela => {
                    let relocs = parse_relocations(data, section.sh_offset, section.sh_size)?;
                    let section_name = shstrtab.and_then(|table| section_name(section, table));
                    if section_name
                        .is_some_and(|name| name.contains(".plt") || name.contains(".iplt"))
                    {
                        rela_plt.extend(relocs);
                    } else {
                        rela_dyn.extend(relocs);
                    }
                }
                _ if section_is_relr(
                    section,
                    shstrtab.and_then(|table| section_name(section, table)),
                ) =>
                {
                    let entries = parse_relr_entries(data, section.sh_offset, section.sh_size)?;
                    relr_dyn.extend(expand_relr_entries(&entries)?);
                }
                SectionType::InitArray => {
                    if let Some(bytes) = section_data(data, section) {
                        init_array = parse_u64_array(bytes);
                    }
                }
                SectionType::FiniArray => {
                    if let Some(bytes) = section_data(data, section) {
                        fini_array = parse_u64_array(bytes);
                    }
                }
                SectionType::Strtab if dynstr.is_empty() => {
                    if let Some(dynsym_section) = dynsym_section
                        && let Some(linked) = sections.get(dynsym_section.sh_link as usize)
                        && std::ptr::eq(linked, section)
                        && let Some(bytes) = section_data(data, section)
                    {
                        dynstr = bytes.to_vec();
                    }
                }
                _ => {}
            }
        }

        if dynstr.is_empty()
            && let Some(dynsym_section) = dynsym_section
            && let Some(linked) = sections.get(dynsym_section.sh_link as usize)
            && let Some(bytes) = section_data(data, linked)
        {
            dynstr = bytes.to_vec();
        }

        let symbol_versions = if dynsym.is_empty() {
            Vec::new()
        } else {
            parse_symbol_versions(data, sections, dynsym.len())
        };

        Ok((
            dynsym,
            dynstr,
            gnu_hash,
            elf_hash,
            symbol_versions,
            rela_dyn,
            rela_plt,
            relr_dyn,
            init_array,
            fini_array,
        ))
    }

    /// Apply relocations to a loaded object.
    ///
    /// # Arguments
    ///
    /// * `obj` - The loaded object
    /// * `memory` - Mutable memory where relocations are applied
    /// * `resolver` - Symbol resolver for undefined symbols
    ///
    /// # Returns
    ///
    /// A list of relocation results (success, skipped, deferred, or error).
    pub fn apply_relocations<S: SymbolLookup>(
        &self,
        obj: &LoadedObject,
        memory: &mut [u8],
        resolver: &S,
    ) -> Vec<(usize, RelocationResult)> {
        self.apply_relocations_with_policy(obj, memory, resolver, PltBindingPolicy::Eager)
            .results()
    }

    /// Apply relocations and return a structured batch report.
    pub fn apply_relocations_with_policy<S: SymbolLookup>(
        &self,
        obj: &LoadedObject,
        memory: &mut [u8],
        resolver: &S,
        policy: PltBindingPolicy,
    ) -> RelocationBatchReport {
        let mut events =
            Vec::with_capacity(obj.relr_dyn.len() + obj.rela_dyn.len() + obj.rela_plt.len());
        let mut index = 0;

        for &offset in &obj.relr_dyn {
            let (result, write_size) = self.apply_relr_relative(memory, offset);
            events.push(RelocationTraceEvent {
                index,
                table: RelocationTable::RelrDyn,
                reloc_type: RelocationType::Relative,
                symbol_index: 0,
                offset,
                write_size,
                result,
            });
            index += 1;
        }

        for reloc in &obj.rela_dyn {
            let (result, write_size) = self.apply_single_relocation(obj, memory, reloc, resolver);
            events.push(RelocationTraceEvent {
                index,
                table: RelocationTable::RelaDyn,
                reloc_type: reloc.reloc_type(),
                symbol_index: reloc.symbol_index(),
                offset: reloc.r_offset,
                write_size,
                result,
            });
            index += 1;
        }

        for reloc in &obj.rela_plt {
            let (result, write_size) = if policy == PltBindingPolicy::Lazy
                && reloc.reloc_type() == RelocationType::JumpSlot
            {
                (RelocationResult::Deferred, 0)
            } else {
                self.apply_single_relocation(obj, memory, reloc, resolver)
            };
            events.push(RelocationTraceEvent {
                index,
                table: RelocationTable::RelaPlt,
                reloc_type: reloc.reloc_type(),
                symbol_index: reloc.symbol_index(),
                offset: reloc.r_offset,
                write_size,
                result,
            });
            index += 1;
        }

        let stats = RelocationStats::from_events(&events);
        RelocationBatchReport {
            policy,
            events,
            stats,
        }
    }

    /// Apply all relocations in place without allocating a per-relocation trace
    /// vector, returning `true` iff every entry resolved to `Applied` or
    /// `Skipped` (or `Deferred` for lazy PLT entries).
    pub fn apply_relocations_checked<S: SymbolLookup>(
        &self,
        obj: &LoadedObject,
        memory: &mut [u8],
        resolver: &S,
        policy: PltBindingPolicy,
    ) -> bool {
        for &offset in &obj.relr_dyn {
            let (result, _) = self.apply_relr_relative(memory, offset);
            if !matches!(
                result,
                RelocationResult::Applied | RelocationResult::Skipped
            ) {
                return false;
            }
        }
        for reloc in &obj.rela_dyn {
            let (result, _) = self.apply_single_relocation(obj, memory, reloc, resolver);
            if !matches!(
                result,
                RelocationResult::Applied | RelocationResult::Skipped
            ) {
                return false;
            }
        }
        for reloc in &obj.rela_plt {
            if policy == PltBindingPolicy::Lazy && reloc.reloc_type() == RelocationType::JumpSlot {
                continue;
            }
            let (result, _) = self.apply_single_relocation(obj, memory, reloc, resolver);
            if !matches!(
                result,
                RelocationResult::Applied | RelocationResult::Skipped
            ) {
                return false;
            }
        }
        true
    }

    /// Apply a single relocation.
    fn apply_single_relocation<S: SymbolLookup>(
        &self,
        obj: &LoadedObject,
        memory: &mut [u8],
        reloc: &Elf64Rela,
        resolver: &S,
    ) -> (RelocationResult, usize) {
        if reloc.reloc_type() == RelocationType::IRelative {
            return self.apply_irelative_relocation(memory, reloc, resolver);
        }

        let sym_idx = reloc.symbol_index();

        // Get symbol value
        let symbol_value = if sym_idx == 0 {
            0 // No symbol
        } else {
            let sym = match obj.dynsym.get(sym_idx as usize) {
                Some(s) => s,
                None => return (RelocationResult::SymbolNotFound, 0),
            };

            if sym.is_defined() {
                // Symbol defined in this object
                let symbol_address = match sym.definition_address(self.ctx.base) {
                    Some(value) => value,
                    None => return (RelocationResult::Overflow, 0),
                };
                if sym.is_ifunc() {
                    match resolver.resolve_ifunc(symbol_address) {
                        Some(addr) => addr,
                        None => return (RelocationResult::Unsupported(37), 0),
                    }
                } else {
                    symbol_address
                }
            } else {
                // Need external resolution
                let name = match get_string(&obj.dynstr, sym.st_name) {
                    Ok(n) => n,
                    Err(_) => return (RelocationResult::SymbolNotFound, 0),
                };
                let version = obj.symbol_version_by_index(sym_idx as usize);
                match resolver.lookup_versioned(name, version) {
                    Some(addr) => addr,
                    None if sym.is_weak() => 0, // Weak symbols resolve to 0 if not found
                    None => return (RelocationResult::SymbolNotFound, 0),
                }
            }
        };

        // Compute relocation value
        let (value, size) = match compute_relocation(reloc, symbol_value, &self.ctx) {
            Ok(v) => v,
            Err(r) => return (r, 0),
        };

        let Some(offset) = reloc.r_offset.checked_sub(self.image_vaddr) else {
            return (RelocationResult::Overflow, 0);
        };
        match write_relocation_value(memory, offset, value, size) {
            RelocationResult::Applied => (RelocationResult::Applied, size),
            result => (result, 0),
        }
    }

    fn apply_irelative_relocation<S: SymbolLookup>(
        &self,
        memory: &mut [u8],
        reloc: &Elf64Rela,
        resolver: &S,
    ) -> (RelocationResult, usize) {
        let Some(offset) = reloc.r_offset.checked_sub(self.image_vaddr) else {
            return (RelocationResult::Overflow, 0);
        };
        // Reject an invalid target before invoking a user IFUNC resolver.
        if read_relocation_value(memory, offset, 8).is_none() {
            return (RelocationResult::Overflow, 0);
        }
        let resolver_address = match add_signed_to_u64(self.ctx.base, reloc.r_addend) {
            Some(value) => value,
            None => return (RelocationResult::Overflow, 0),
        };
        let Some(value) = resolver.resolve_ifunc(resolver_address) else {
            return (RelocationResult::Unsupported(37), 0);
        };
        match write_relocation_value(memory, offset, value, 8) {
            RelocationResult::Applied => (RelocationResult::Applied, 8),
            result => (result, 0),
        }
    }

    fn apply_relr_relative(&self, memory: &mut [u8], offset: u64) -> (RelocationResult, usize) {
        let Some(offset) = offset.checked_sub(self.image_vaddr) else {
            return (RelocationResult::Overflow, 0);
        };
        let Some(addend) = read_relocation_value(memory, offset, 8) else {
            return (RelocationResult::Overflow, 0);
        };
        let Some(value) = self.ctx.base.checked_add(addend) else {
            return (RelocationResult::Overflow, 0);
        };
        match write_relocation_value(memory, offset, value, 8) {
            RelocationResult::Applied => (RelocationResult::Applied, 8),
            result => (result, 0),
        }
    }
}

fn add_signed_to_u64(lhs: u64, rhs: i64) -> Option<u64> {
    let value = i128::from(lhs) + i128::from(rhs);
    if value < 0 || value > i128::from(u64::MAX) {
        None
    } else {
        Some(value as u64)
    }
}

fn read_relocation_value(memory: &[u8], offset: u64, size: usize) -> Option<u64> {
    let offset = usize::try_from(offset).ok()?;
    let end = offset.checked_add(size)?;
    let bytes = memory.get(offset..end)?;
    match size {
        8 => Some(u64::from_le_bytes(bytes.try_into().ok()?)),
        _ => None,
    }
}

fn write_relocation_value(
    memory: &mut [u8],
    offset: u64,
    value: u64,
    size: usize,
) -> RelocationResult {
    let Ok(offset) = usize::try_from(offset) else {
        return RelocationResult::Overflow;
    };
    let Some(end) = offset.checked_add(size) else {
        return RelocationResult::Overflow;
    };
    let Some(target) = memory.get_mut(offset..end) else {
        return RelocationResult::Overflow;
    };

    match size {
        1 => {
            let Ok(value) = u8::try_from(value) else {
                return RelocationResult::Overflow;
            };
            target.copy_from_slice(&[value]);
        }
        2 => {
            let Ok(value) = u16::try_from(value) else {
                return RelocationResult::Overflow;
            };
            target.copy_from_slice(&value.to_le_bytes());
        }
        4 => {
            let Ok(value) = u32::try_from(value) else {
                return RelocationResult::Overflow;
            };
            target.copy_from_slice(&value.to_le_bytes());
        }
        8 => target.copy_from_slice(&value.to_le_bytes()),
        _ => return RelocationResult::Overflow,
    }

    RelocationResult::Applied
}

fn validate_load_segment(data_len: usize, header: &Elf64ProgramHeader) -> ElfResult<()> {
    if header.p_memsz < header.p_filesz {
        return Err(ElfError::InvalidOffset {
            kind: "PT_LOAD memory size",
            offset: header.p_memsz,
        });
    }
    if !header.is_valid_alignment() {
        return Err(ElfError::InvalidOffset {
            kind: "PT_LOAD alignment",
            offset: header.p_align,
        });
    }
    if header.p_align > 1 && header.p_vaddr % header.p_align != header.p_offset % header.p_align {
        return Err(ElfError::InvalidOffset {
            kind: "PT_LOAD congruence",
            offset: header.p_vaddr,
        });
    }
    checked_file_range(data_len, header.p_offset, header.p_filesz)?;
    Ok(())
}

fn checked_file_range(data_len: usize, offset: u64, size: u64) -> ElfResult<Range<usize>> {
    let end = checked_add_u64("PT_LOAD file range", offset, size)?;
    let start = checked_usize("PT_LOAD file offset", offset)?;
    let end = checked_usize("PT_LOAD file end", end)?;
    if end > data_len {
        return Err(ElfError::BufferTooSmall {
            needed: end,
            available: data_len,
        });
    }
    Ok(start..end)
}

fn image_range_for_vaddr(low_vaddr: u64, vaddr: u64, size: u64) -> ElfResult<Range<usize>> {
    let start = vaddr
        .checked_sub(low_vaddr)
        .ok_or(ElfError::InvalidOffset {
            kind: "PT_LOAD image address",
            offset: vaddr,
        })?;
    let end = checked_add_u64("PT_LOAD image range", start, size)?;
    Ok(checked_usize("PT_LOAD image offset", start)?..checked_usize("PT_LOAD image end", end)?)
}

fn page_floor(value: u64) -> u64 {
    value & !(LOAD_PAGE_SIZE - 1)
}

fn page_ceil(value: u64) -> ElfResult<u64> {
    Ok(page_floor(checked_add_u64(
        "PT_LOAD page alignment",
        value,
        LOAD_PAGE_SIZE - 1,
    )?))
}

fn checked_add_u64(kind: &'static str, lhs: u64, rhs: u64) -> ElfResult<u64> {
    lhs.checked_add(rhs)
        .ok_or(ElfError::InvalidOffset { kind, offset: lhs })
}

fn checked_usize(kind: &'static str, value: u64) -> ElfResult<usize> {
    usize::try_from(value).map_err(|_| ElfError::InvalidOffset {
        kind,
        offset: value,
    })
}

fn link_map_object_name(object: &LinkMapObject<'_>, object_index: usize) -> String {
    object
        .object
        .soname
        .clone()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| {
            if object.name.is_empty() {
                format!("<object:{object_index}>")
            } else {
                object.name.to_owned()
            }
        })
}

/// Emit dependency SCCs before their users. Within a cycle, emit reverse
/// discovery order; there is no dependency-respecting order inside an SCC.
/// This preserves the existing DFS postorder for acyclic inputs while keeping
/// every cycle contiguous, after all of its external dependencies.
fn dependency_topological_order(nodes: &[DependencyNode]) -> ElfResult<Vec<usize>> {
    const UNVISITED: usize = usize::MAX;
    let mut discovered = vec![UNVISITED; nodes.len()];
    let mut lowlink = vec![0; nodes.len()];
    let mut on_stack = vec![false; nodes.len()];
    let mut active = Vec::with_capacity(nodes.len());
    let mut frames: Vec<(usize, usize)> = Vec::new();
    let mut order = Vec::with_capacity(nodes.len());
    let mut serial = 0;

    for root in 0..nodes.len() {
        if discovered[root] != UNVISITED {
            continue;
        }
        discovered[root] = serial;
        lowlink[root] = serial;
        serial += 1;
        active.push(root);
        on_stack[root] = true;
        frames.push((root, 0));

        // Iterative Tarjan traversal: a long DT_NEEDED chain must not exhaust
        // the Rust call stack before the loader can return an error or a plan.
        while let Some(&(index, next_dependency)) = frames.last() {
            if let Some(&dependency) = nodes[index].dependencies.get(next_dependency) {
                if dependency >= nodes.len() {
                    return Err(ElfError::InvalidObjectIndex(dependency));
                }
                let frame_index = frames.len() - 1;
                frames[frame_index].1 += 1;
                if discovered[dependency] == UNVISITED {
                    discovered[dependency] = serial;
                    lowlink[dependency] = serial;
                    serial += 1;
                    active.push(dependency);
                    on_stack[dependency] = true;
                    frames.push((dependency, 0));
                } else if on_stack[dependency] {
                    lowlink[index] = lowlink[index].min(discovered[dependency]);
                }
                continue;
            }

            frames.pop();
            if lowlink[index] == discovered[index] {
                while let Some(member) = active.pop() {
                    on_stack[member] = false;
                    order.push(member);
                    if member == index {
                        break;
                    }
                }
            }
            if let Some(&(parent, _)) = frames.last() {
                lowlink[parent] = lowlink[parent].min(lowlink[index]);
            }
        }
    }
    Ok(order)
}

fn collect_local_lookup_order(
    object_index: usize,
    nodes: &[DependencyNode],
    seen: &mut BTreeSet<usize>,
    order: &mut Vec<usize>,
) -> ElfResult<()> {
    if object_index >= nodes.len() {
        return Err(ElfError::InvalidObjectIndex(object_index));
    }
    if !seen.insert(object_index) {
        return Ok(());
    }

    // dlsym(handle, ...) searches DT_NEEDED breadth first, not depth first.
    // The output doubles as the queue. Mark on enqueue so diamonds, duplicate
    // DT_NEEDED entries and cycles each contribute an object only once.
    let mut next = order.len();
    order.push(object_index);
    while next < order.len() {
        let index = order[next];
        next += 1;
        let node = nodes
            .get(index)
            .ok_or(ElfError::InvalidObjectIndex(index))?;
        for &dependency in &node.dependencies {
            if dependency >= nodes.len() {
                return Err(ElfError::InvalidObjectIndex(dependency));
            }
            if seen.insert(dependency) {
                order.push(dependency);
            }
        }
    }
    Ok(())
}

fn section_data<'a>(data: &'a [u8], section: &Elf64SectionHeader) -> Option<&'a [u8]> {
    let start = section.sh_offset as usize;
    let end = start.checked_add(section.sh_size as usize)?;
    data.get(start..end)
}

fn section_string_table<'a>(
    data: &'a [u8],
    header: &Elf64Header,
    sections: &[Elf64SectionHeader],
) -> Option<&'a [u8]> {
    sections
        .get(header.e_shstrndx as usize)
        .and_then(|section| section_data(data, section))
}

fn section_name<'a>(section: &Elf64SectionHeader, shstrtab: &'a [u8]) -> Option<&'a str> {
    get_string(shstrtab, section.sh_name).ok()
}

fn parse_u64_array(data: &[u8]) -> Vec<u64> {
    data.as_chunks::<8>()
        .0
        .iter()
        .copied()
        .map(u64::from_le_bytes)
        .collect()
}

fn section_is_relr(section: &Elf64SectionHeader, section_name: Option<&str>) -> bool {
    matches!(section.sh_type, SectionType::Unknown(19 | 0x6fff_ff00))
        || section_name.is_some_and(|name| name == ".relr.dyn" || name == ".relr.plt")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DynamicEntry {
    tag: i64,
    value: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DynamicMetadata {
    needed_libraries: Vec<String>,
    soname: Option<String>,
    legacy_init: Option<u64>,
    legacy_fini: Option<u64>,
}

fn parse_dynamic_metadata(
    data: &[u8],
    sections: &[Elf64SectionHeader],
    base: u64,
) -> ElfResult<DynamicMetadata> {
    let mut needed_libraries = Vec::new();
    let mut soname = None;
    let mut legacy_init = None;
    let mut legacy_fini = None;

    for section in sections.iter().filter(|section| section.is_dynamic()) {
        let Some(dynamic_bytes) = section_data(data, section) else {
            continue;
        };
        let strings = linked_string_table(data, sections, section);

        for entry in parse_dynamic_entries(dynamic_bytes) {
            match entry.tag {
                DT_NULL => break,
                DT_NEEDED => {
                    if let Some(strings) = strings
                        && let Some(name) = dynamic_string(strings, entry.value)
                    {
                        needed_libraries.push(name.to_owned());
                    }
                }
                DT_INIT if legacy_init.is_none() => {
                    legacy_init = Some(checked_add_u64(
                        "DT_INIT runtime address",
                        base,
                        entry.value,
                    )?);
                }
                DT_FINI if legacy_fini.is_none() => {
                    legacy_fini = Some(checked_add_u64(
                        "DT_FINI runtime address",
                        base,
                        entry.value,
                    )?);
                }
                DT_SONAME => {
                    if soname.is_none()
                        && let Some(strings) = strings
                        && let Some(name) = dynamic_string(strings, entry.value)
                    {
                        soname = Some(name.to_owned());
                    }
                }
                _ => {}
            }
        }
    }

    Ok(DynamicMetadata {
        needed_libraries,
        soname,
        legacy_init,
        legacy_fini,
    })
}

fn parse_dynamic_entries(data: &[u8]) -> impl Iterator<Item = DynamicEntry> + '_ {
    data.as_chunks::<16>().0.iter().map(|chunk| DynamicEntry {
        tag: i64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]),
        value: u64::from_le_bytes([
            chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14], chunk[15],
        ]),
    })
}

fn dynamic_string(strings: &[u8], value: u64) -> Option<&str> {
    let offset = u32::try_from(value).ok()?;
    get_string(strings, offset).ok()
}

fn parse_symbol_versions(
    data: &[u8],
    sections: &[Elf64SectionHeader],
    dynsym_len: usize,
) -> Vec<Option<String>> {
    let mut versions = vec![None; dynsym_len];
    let mut version_map = BTreeMap::new();
    let mut versym = Vec::new();

    for section in sections {
        match section.sh_type {
            SectionType::GnuVersym => {
                if let Some(bytes) = section_data(data, section) {
                    versym = bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .copied()
                        .map(u16::from_le_bytes)
                        .collect();
                }
            }
            SectionType::GnuVerdef => {
                if let Some(strings) = linked_string_table(data, sections, section)
                    && let Some(bytes) = section_data(data, section)
                {
                    parse_verdef_section(bytes, strings, &mut version_map);
                }
            }
            SectionType::GnuVerneed => {
                if let Some(strings) = linked_string_table(data, sections, section)
                    && let Some(bytes) = section_data(data, section)
                {
                    parse_verneed_section(bytes, strings, &mut version_map);
                }
            }
            _ => {}
        }
    }

    for (idx, raw) in versym.into_iter().enumerate().take(dynsym_len) {
        let version_idx = raw & 0x7fff;
        if version_idx > 1 {
            versions[idx] = version_map.get(&version_idx).cloned();
        }
    }

    versions
}

fn linked_string_table<'a>(
    data: &'a [u8],
    sections: &[Elf64SectionHeader],
    section: &Elf64SectionHeader,
) -> Option<&'a [u8]> {
    sections
        .get(section.sh_link as usize)
        .and_then(|linked| section_data(data, linked))
}

fn parse_verdef_section(data: &[u8], strings: &[u8], version_map: &mut BTreeMap<u16, String>) {
    let mut offset = 0usize;
    while offset + 20 <= data.len() {
        let version_index = u16::from_le_bytes([data[offset + 4], data[offset + 5]]);
        let aux_offset = u32::from_le_bytes([
            data[offset + 12],
            data[offset + 13],
            data[offset + 14],
            data[offset + 15],
        ]) as usize;
        let next_offset = u32::from_le_bytes([
            data[offset + 16],
            data[offset + 17],
            data[offset + 18],
            data[offset + 19],
        ]) as usize;

        if let Some(name) = parse_verdef_name(data, offset, aux_offset, strings) {
            version_map.insert(version_index, name);
        }

        if next_offset == 0 {
            break;
        }
        let Some(next) = offset.checked_add(next_offset) else {
            break;
        };
        if next <= offset {
            break;
        }
        offset = next;
    }
}

fn parse_verdef_name(
    data: &[u8],
    base: usize,
    aux_offset: usize,
    strings: &[u8],
) -> Option<String> {
    let aux = base.checked_add(aux_offset)?;
    let name_offset = u32::from_le_bytes([
        *data.get(aux)?,
        *data.get(aux + 1)?,
        *data.get(aux + 2)?,
        *data.get(aux + 3)?,
    ]);
    get_string(strings, name_offset).ok().map(str::to_owned)
}

fn parse_verneed_section(data: &[u8], strings: &[u8], version_map: &mut BTreeMap<u16, String>) {
    let mut offset = 0usize;
    while offset + 16 <= data.len() {
        let aux_offset = u32::from_le_bytes([
            data[offset + 8],
            data[offset + 9],
            data[offset + 10],
            data[offset + 11],
        ]) as usize;
        let next_offset = u32::from_le_bytes([
            data[offset + 12],
            data[offset + 13],
            data[offset + 14],
            data[offset + 15],
        ]) as usize;

        let mut aux = match offset.checked_add(aux_offset) {
            Some(aux) => aux,
            None => break,
        };

        while aux + 16 <= data.len() {
            let version_index = u16::from_le_bytes([data[aux + 6], data[aux + 7]]) & 0x7fff;
            let name_offset =
                u32::from_le_bytes([data[aux + 8], data[aux + 9], data[aux + 10], data[aux + 11]]);
            let aux_next = u32::from_le_bytes([
                data[aux + 12],
                data[aux + 13],
                data[aux + 14],
                data[aux + 15],
            ]) as usize;

            if version_index > 1
                && let Ok(name) = get_string(strings, name_offset)
            {
                version_map.insert(version_index, name.to_owned());
            }

            if aux_next == 0 {
                break;
            }
            let Some(next_aux) = aux.checked_add(aux_next) else {
                break;
            };
            if next_aux <= aux {
                break;
            }
            aux = next_aux;
        }

        if next_offset == 0 {
            break;
        }
        let Some(next) = offset.checked_add(next_offset) else {
            break;
        };
        if next <= offset {
            break;
        }
        offset = next;
    }
}

/// Statistics about relocation processing.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RelocationStats {
    /// Total relocations processed
    pub total: usize,
    /// Successfully applied
    pub applied: usize,
    /// Skipped (R_X86_64_NONE)
    pub skipped: usize,
    /// Deferred (e.g., COPY)
    pub deferred: usize,
    /// Failed due to missing symbol
    pub symbol_not_found: usize,
    /// Unsupported relocation type
    pub unsupported: usize,
    /// Overflow errors
    pub overflow: usize,
}

impl RelocationStats {
    /// Collect statistics from relocation results.
    pub fn from_results(results: &[(usize, RelocationResult)]) -> Self {
        let mut stats = Self {
            total: results.len(),
            ..Self::default()
        };

        for (_, result) in results {
            match result {
                RelocationResult::Applied => stats.applied += 1,
                RelocationResult::Skipped => stats.skipped += 1,
                RelocationResult::Deferred => stats.deferred += 1,
                RelocationResult::SymbolNotFound => stats.symbol_not_found += 1,
                RelocationResult::Unsupported(_) => stats.unsupported += 1,
                RelocationResult::Overflow => stats.overflow += 1,
            }
        }

        stats
    }

    /// Collect statistics from structured relocation trace events.
    pub fn from_events(events: &[RelocationTraceEvent]) -> Self {
        let results: Vec<(usize, RelocationResult)> = events
            .iter()
            .map(|event| (event.index, event.result))
            .collect();
        Self::from_results(&results)
    }

    /// Check if all relocations were successful.
    pub fn all_successful(&self) -> bool {
        self.symbol_not_found == 0 && self.unsupported == 0 && self.overflow == 0
    }
}

#[cfg(test)]
mod tests {
    use super::super::section::SectionFlags;
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn fixed_width_arrays_and_dynamic_entries_ignore_only_partial_tails() {
        let mut data = vec![
            1, 2, 3, 4, 5, 6, 7, 8, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88,
        ];
        data.extend_from_slice(&(-2i64).to_le_bytes());
        data.extend_from_slice(&0x1234_5678_9abc_def0u64.to_le_bytes());
        let words = [
            0x0807_0605_0403_0201,
            0x8899_aabb_ccdd_eeff,
            u64::MAX - 1,
            0x1234_5678_9abc_def0,
        ];
        let entries = [
            DynamicEntry {
                tag: 0x0807_0605_0403_0201,
                value: 0x8899_aabb_ccdd_eeff,
            },
            DynamicEntry {
                tag: -2,
                value: 0x1234_5678_9abc_def0,
            },
        ];
        for len in 0..=data.len() {
            assert_eq!(parse_u64_array(&data[..len]), words[..len / 8], "len={len}");
            assert_eq!(
                parse_dynamic_entries(&data[..len]).collect::<Vec<_>>(),
                entries[..len / 16],
                "len={len}"
            );
        }
    }

    #[test]
    fn symbol_versions_preserve_complete_words_and_hidden_bit() {
        let mut data = vec![0; 68];
        data[..7].copy_from_slice(&[0, 0, 0x23, 0x81, 0x23, 1, 0xff]);
        // One version definition: index 0x123, auxiliary record at +20,
        // name at string-table offset 1. Hidden and visible references agree.
        data[20..22].copy_from_slice(&0x123u16.to_le_bytes());
        data[28..32].copy_from_slice(&20u32.to_le_bytes());
        data[36..40].copy_from_slice(&1u32.to_le_bytes());
        data[64..68].copy_from_slice(b"\0V2\0");
        let mut definition = dynamic_section(16, 28, 2);
        definition.sh_type = SectionType::GnuVerdef;
        for len in 0..=7 {
            let mut versym = dynamic_section(0, len, 0);
            versym.sh_type = SectionType::GnuVersym;
            let sections = [versym, definition, strtab_section(64, 4)];
            let expected = vec![
                None,
                (len >= 4).then(|| "V2".to_owned()),
                (len >= 6).then(|| "V2".to_owned()),
                None,
            ];
            assert_eq!(
                parse_symbol_versions(&data, &sections, 4),
                expected,
                "len={len}"
            );
            assert_eq!(parse_symbol_versions(&data, &sections, 1), vec![None]);
        }
    }

    #[allow(dead_code)]
    struct TestResolver {
        symbols: Vec<(&'static str, u64)>,
    }

    impl SymbolLookup for TestResolver {
        fn lookup(&self, name: &str) -> Option<u64> {
            self.symbols
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, addr)| *addr)
        }
    }

    fn empty_loaded_object() -> LoadedObject {
        LoadedObject {
            base: 0,
            entry: None,
            program_headers: Vec::new(),
            section_headers: Vec::new(),
            dynsym: Vec::new(),
            dynstr: Vec::new(),
            gnu_hash: None,
            elf_hash: None,
            soname: None,
            needed_libraries: Vec::new(),
            symbol_versions: Vec::new(),
            rela_dyn: Vec::new(),
            rela_plt: Vec::new(),
            relr_dyn: Vec::new(),
            legacy_init: None,
            legacy_fini: None,
            init_array: Vec::new(),
            fini_array: Vec::new(),
            relro_start: None,
            relro_size: 0,
            tls_segment: None,
        }
    }

    fn load_header(
        p_offset: u64,
        p_vaddr: u64,
        p_filesz: u64,
        p_memsz: u64,
        p_align: u64,
        flags: ProgramFlags,
    ) -> Elf64ProgramHeader {
        Elf64ProgramHeader {
            p_type: ProgramType::Load,
            p_flags: flags,
            p_offset,
            p_vaddr,
            p_paddr: p_vaddr,
            p_filesz,
            p_memsz,
            p_align,
        }
    }

    fn relro_header(p_vaddr: u64, p_memsz: u64) -> Elf64ProgramHeader {
        Elf64ProgramHeader {
            p_type: ProgramType::GnuRelro,
            p_flags: ProgramFlags(ProgramFlags::PF_R),
            p_offset: 0,
            p_vaddr,
            p_paddr: p_vaddr,
            p_filesz: 0,
            p_memsz,
            p_align: LOAD_PAGE_SIZE,
        }
    }

    fn dynamic_section(offset: u64, size: u64, link: u32) -> Elf64SectionHeader {
        Elf64SectionHeader {
            sh_name: 0,
            sh_type: SectionType::Dynamic,
            sh_flags: SectionFlags(0),
            sh_addr: 0,
            sh_offset: offset,
            sh_size: size,
            sh_link: link,
            sh_info: 0,
            sh_addralign: 8,
            sh_entsize: 16,
        }
    }

    fn strtab_section(offset: u64, size: u64) -> Elf64SectionHeader {
        Elf64SectionHeader {
            sh_name: 0,
            sh_type: SectionType::Strtab,
            sh_flags: SectionFlags(0),
            sh_addr: 0,
            sh_offset: offset,
            sh_size: size,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 1,
            sh_entsize: 0,
        }
    }

    fn push_dynamic_entry(out: &mut Vec<u8>, tag: i64, value: u64) {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn object_with_symbols(
        base: u64,
        soname: Option<&str>,
        needed_libraries: &[&str],
        symbols: &[(&str, u64, Option<&str>)],
    ) -> ElfResult<LoadedObject> {
        let mut obj = empty_loaded_object();
        obj.base = base;
        obj.soname = soname.map(str::to_owned);
        obj.needed_libraries = needed_libraries
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
        obj.dynstr.push(0);
        obj.dynsym.push(Elf64Symbol {
            st_name: 0,
            st_info: 0,
            st_other: 0,
            st_shndx: 0,
            st_value: 0,
            st_size: 0,
        });
        obj.symbol_versions.push(None);

        for (name, value, version) in symbols {
            let name_offset =
                u32::try_from(obj.dynstr.len()).map_err(|_| ElfError::InvalidOffset {
                    kind: "test dynstr",
                    offset: u64::try_from(obj.dynstr.len()).unwrap_or(u64::MAX),
                })?;
            obj.dynstr.extend_from_slice(name.as_bytes());
            obj.dynstr.push(0);
            obj.dynsym.push(Elf64Symbol {
                st_name: name_offset,
                st_info: 0x12,
                st_other: 0,
                st_shndx: 1,
                st_value: *value,
                st_size: 0,
            });
            obj.symbol_versions.push(version.map(str::to_owned));
        }

        Ok(obj)
    }

    #[test]
    fn test_null_lookup() {
        let resolver = NullSymbolLookup;
        assert!(resolver.lookup("anything").is_none());
    }

    #[test]
    fn test_relocation_stats() {
        let results = vec![
            (0, RelocationResult::Applied),
            (1, RelocationResult::Applied),
            (2, RelocationResult::Skipped),
            (3, RelocationResult::SymbolNotFound),
            (4, RelocationResult::Unsupported(99)),
        ];

        let stats = RelocationStats::from_results(&results);
        assert_eq!(stats.total, 5);
        assert_eq!(stats.applied, 2);
        assert_eq!(stats.skipped, 1);
        assert_eq!(stats.symbol_not_found, 1);
        assert_eq!(stats.unsupported, 1);
        assert!(!stats.all_successful());
    }

    #[test]
    fn test_stats_all_successful() {
        let results = vec![
            (0, RelocationResult::Applied),
            (1, RelocationResult::Skipped),
            (2, RelocationResult::Applied),
        ];

        let stats = RelocationStats::from_results(&results);
        assert!(stats.all_successful());
    }

    #[test]
    fn test_loader_creation() {
        let loader = ElfLoader::new(0x7f00_0000_0000);
        assert_eq!(loader.ctx.base, 0x7f00_0000_0000);
        assert!(loader.ctx.got.is_none());

        let loader = loader.with_got(0x7f00_0000_1000);
        assert_eq!(loader.ctx.got, Some(0x7f00_0000_1000));
    }

    #[test]
    fn test_materialize_load_image_copies_segment_and_zeros_bss() -> ElfResult<()> {
        let loader = ElfLoader::new(0x7000_0000_0000);
        let mut data = vec![0u8; 0x3000];
        data[0x1000..0x1004].copy_from_slice(&[1, 2, 3, 4]);

        let mut obj = empty_loaded_object();
        obj.program_headers = vec![
            load_header(
                0x1000,
                0x401000,
                4,
                8,
                LOAD_PAGE_SIZE,
                ProgramFlags(ProgramFlags::PF_R | ProgramFlags::PF_W),
            ),
            relro_header(0x401004, 4),
        ];

        let image = loader.materialize_load_image(&data, &obj)?;

        assert_eq!(image.base, 0x7000_0000_0000);
        assert_eq!(image.low_vaddr, 0x401000);
        assert_eq!(image.high_vaddr, 0x402000);
        assert_eq!(&image.memory[0..8], &[1, 2, 3, 4, 0, 0, 0, 0]);
        assert_eq!(image.relro_range, Some(4..8));
        assert_eq!(
            image.relro_runtime_range,
            Some(0x7000_0040_1004..0x7000_0040_1008)
        );

        let segment = &image.segments[0];
        assert_eq!(segment.segment_index, 0);
        assert_eq!(segment.virtual_addr, 0x401000);
        assert_eq!(segment.runtime_addr, 0x7000_0040_1000);
        assert_eq!(segment.map_addr, 0x7000_0040_1000);
        assert_eq!(segment.map_file_offset, 0x1000);
        assert_eq!(segment.map_size, LOAD_PAGE_SIZE);
        assert_eq!(segment.file_range, 0x1000..0x1004);
        assert_eq!(segment.memory_range, 0..8);
        assert_eq!(segment.bss_range, 4..8);
        assert_eq!(segment.prot, 0x1 | 0x2);
        Ok(())
    }

    #[test]
    fn test_materialize_load_image_records_page_aligned_mapping_for_unaligned_segment()
    -> ElfResult<()> {
        let loader = ElfLoader::new(0x7000_0000_0000);
        let mut data = vec![0u8; 0x400];
        data[0x123..0x125].copy_from_slice(&[0xaa, 0xbb]);

        let mut obj = empty_loaded_object();
        obj.program_headers = vec![load_header(
            0x123,
            0x401123,
            2,
            3,
            LOAD_PAGE_SIZE,
            ProgramFlags(ProgramFlags::PF_R | ProgramFlags::PF_X),
        )];

        let image = loader.materialize_load_image(&data, &obj)?;
        let segment = &image.segments[0];

        assert_eq!(image.low_vaddr, 0x401000);
        assert_eq!(segment.map_addr, 0x7000_0040_1000);
        assert_eq!(segment.map_file_offset, 0);
        assert_eq!(segment.map_size, LOAD_PAGE_SIZE);
        assert_eq!(segment.file_range, 0x123..0x125);
        assert_eq!(segment.memory_range, 0x123..0x126);
        assert_eq!(segment.bss_range, 0x125..0x126);
        assert_eq!(&image.memory[0x123..0x126], &[0xaa, 0xbb, 0]);
        assert_eq!(segment.prot, 0x1 | 0x4);
        Ok(())
    }

    #[test]
    fn test_materialize_load_image_rejects_missing_load_segment() {
        let loader = ElfLoader::new(0x7000_0000_0000);
        let obj = empty_loaded_object();

        assert!(matches!(
            loader.materialize_load_image(&[], &obj),
            Err(ElfError::InvalidOffset {
                kind: "PT_LOAD segment table",
                offset: 0
            })
        ));
    }

    #[test]
    fn test_materialize_load_image_rejects_truncated_file_segment() {
        let loader = ElfLoader::new(0x7000_0000_0000);
        let mut obj = empty_loaded_object();
        obj.program_headers = vec![load_header(
            0x100,
            0x401100,
            0x1000,
            0x1000,
            LOAD_PAGE_SIZE,
            ProgramFlags(ProgramFlags::PF_R),
        )];

        assert!(matches!(
            loader.materialize_load_image(&[0u8; 0x200], &obj),
            Err(ElfError::BufferTooSmall { .. })
        ));
    }

    #[test]
    fn test_materialize_load_image_rejects_invalid_segment_contracts() {
        let loader = ElfLoader::new(0x7000_0000_0000);
        let mut obj = empty_loaded_object();
        obj.program_headers = vec![load_header(
            0x1000,
            0x401000,
            8,
            4,
            LOAD_PAGE_SIZE,
            ProgramFlags(ProgramFlags::PF_R),
        )];

        assert!(matches!(
            loader.materialize_load_image(&[0u8; 0x2000], &obj),
            Err(ElfError::InvalidOffset {
                kind: "PT_LOAD memory size",
                ..
            })
        ));

        obj.program_headers = vec![load_header(
            0x1001,
            0x401000,
            4,
            4,
            LOAD_PAGE_SIZE,
            ProgramFlags(ProgramFlags::PF_R),
        )];
        assert!(matches!(
            loader.materialize_load_image(&[0u8; 0x2000], &obj),
            Err(ElfError::InvalidOffset {
                kind: "PT_LOAD congruence",
                ..
            })
        ));
    }

    #[test]
    fn test_parse_dynamic_metadata_extracts_needed_soname_and_legacy_lifecycle() -> ElfResult<()> {
        let strings = b"\0libdep.so\0libroot.so\0";
        let mut dynamic = Vec::new();
        push_dynamic_entry(&mut dynamic, DT_NEEDED, 1);
        push_dynamic_entry(&mut dynamic, DT_INIT, 0x710);
        push_dynamic_entry(&mut dynamic, DT_FINI, 0x810);
        push_dynamic_entry(&mut dynamic, DT_SONAME, 11);
        push_dynamic_entry(&mut dynamic, DT_NULL, 0);

        let string_offset = dynamic.len();
        let mut data = dynamic;
        data.extend_from_slice(strings);
        let sections = vec![
            dynamic_section(0, string_offset as u64, 1),
            strtab_section(string_offset as u64, strings.len() as u64),
        ];

        let metadata = parse_dynamic_metadata(&data, &sections, 0x7000_0000)?;
        assert_eq!(metadata.needed_libraries, vec!["libdep.so"]);
        assert_eq!(metadata.soname.as_deref(), Some("libroot.so"));
        assert_eq!(metadata.legacy_init, Some(0x7000_0710));
        assert_eq!(metadata.legacy_fini, Some(0x7000_0810));
        Ok(())
    }

    #[test]
    fn test_dependency_graph_records_order_and_missing_dependency() -> ElfResult<()> {
        let root = object_with_symbols(0x1000, Some("app"), &["liba.so", "libmissing.so"], &[])?;
        let liba = object_with_symbols(0x2000, Some("liba.so"), &["libb.so"], &[])?;
        let libb = object_with_symbols(0x3000, Some("libb.so"), &[], &[])?;
        let objects = vec![
            LinkMapObject {
                name: "app",
                object: &root,
                visibility: RtldVisibility::Global,
            },
            LinkMapObject {
                name: "liba.so",
                object: &liba,
                visibility: RtldVisibility::Global,
            },
            LinkMapObject {
                name: "libb.so",
                object: &libb,
                visibility: RtldVisibility::Global,
            },
        ];

        let graph = DependencyGraph::build(&objects)?;
        assert_eq!(graph.nodes[0].dependencies, vec![1]);
        assert_eq!(graph.nodes[0].unresolved_needed, vec!["libmissing.so"]);
        assert!(graph.has_unresolved_dependencies());
        assert_eq!(graph.topological_order, vec![2, 1, 0]);
        assert_eq!(graph.local_lookup_order(0)?, vec![0, 1, 2]);
        Ok(())
    }

    #[test]
    fn test_dependency_graph_preserves_diamond_dependency_once() -> ElfResult<()> {
        let root = object_with_symbols(
            0x1000,
            Some("app"),
            &["liba.so", "libc.so"],
            &[("root_symbol", 0x10, None)],
        )?;
        let liba = object_with_symbols(0x2000, Some("liba.so"), &["libb.so"], &[])?;
        let libc = object_with_symbols(0x3000, Some("libc.so"), &["libb.so"], &[])?;
        let libb = object_with_symbols(
            0x4000,
            Some("libb.so"),
            &[],
            &[("shared_symbol", 0x40, None)],
        )?;
        let objects = vec![
            LinkMapObject {
                name: "app",
                object: &root,
                visibility: RtldVisibility::Global,
            },
            LinkMapObject {
                name: "liba.so",
                object: &liba,
                visibility: RtldVisibility::Global,
            },
            LinkMapObject {
                name: "libc.so",
                object: &libc,
                visibility: RtldVisibility::Global,
            },
            LinkMapObject {
                name: "libb.so",
                object: &libb,
                visibility: RtldVisibility::Global,
            },
        ];

        let graph = DependencyGraph::build(&objects)?;
        assert_eq!(graph.nodes[0].dependencies, vec![1, 2]);
        assert_eq!(graph.nodes[1].dependencies, vec![3]);
        assert_eq!(graph.nodes[2].dependencies, vec![3]);
        assert_eq!(graph.topological_order, vec![3, 1, 2, 0]);
        assert_eq!(graph.local_lookup_order(0)?, vec![0, 1, 2, 3]);
        Ok(())
    }

    fn dependency_scope_regression_graph(edges: &[&[usize]]) -> DependencyGraph {
        DependencyGraph {
            nodes: edges
                .iter()
                .enumerate()
                .map(|(object_index, dependencies)| DependencyNode {
                    object_index,
                    name: format!("object-{object_index}"),
                    needed_libraries: Vec::new(),
                    dependencies: dependencies.to_vec(),
                    unresolved_needed: Vec::new(),
                })
                .collect(),
            topological_order: Vec::new(),
        }
    }

    #[test]
    fn local_scope_prefers_direct_provider_over_transitive_provider() -> ElfResult<()> {
        let root = object_with_symbols(0x1000, Some("root"), &["left", "right"], &[])?;
        let left = object_with_symbols(0x2000, Some("left"), &["leaf"], &[])?;
        let leaf = object_with_symbols(
            0x3000,
            Some("leaf"),
            &[],
            &[("provider", 0x11, Some("VER_1"))],
        )?;
        let right = object_with_symbols(
            0x4000,
            Some("right"),
            &[],
            &[("provider", 0x22, Some("VER_1"))],
        )?;
        // Deliberately put the transitive provider earlier in link-map order.
        let resolver = ScopedSymbolResolver::new(vec![
            LinkMapObject {
                name: "root",
                object: &root,
                visibility: RtldVisibility::Local,
            },
            LinkMapObject {
                name: "left",
                object: &left,
                visibility: RtldVisibility::Local,
            },
            LinkMapObject {
                name: "leaf",
                object: &leaf,
                visibility: RtldVisibility::Local,
            },
            LinkMapObject {
                name: "right",
                object: &right,
                visibility: RtldVisibility::Local,
            },
        ])?;
        assert_eq!(
            resolver.dependency_graph().local_lookup_order(0)?,
            vec![0, 1, 3, 2]
        );
        for version in [None, Some("VER_1")] {
            let report = resolver.resolve_with_trace(
                "provider",
                version,
                RtldLookupScope::Local { object_index: 0 },
            )?;
            let symbol = report.symbol.expect("direct dependency exports provider");
            assert_eq!(symbol.object_index, 3);
            assert_eq!(symbol.address, 0x4022);
            assert_eq!(
                report
                    .trace
                    .iter()
                    .map(|event| event.object_index)
                    .collect::<Vec<_>>(),
                vec![0, 1, 3],
            );
        }
        let missing = resolver.resolve_with_trace(
            "absent",
            None,
            RtldLookupScope::Local { object_index: 0 },
        )?;
        assert!(missing.symbol.is_none());
        assert_eq!(
            missing
                .trace
                .iter()
                .map(|event| event.object_index)
                .collect::<Vec<_>>(),
            vec![0, 1, 3, 2],
        );
        Ok(())
    }

    #[test]
    fn local_scope_preserves_needed_order_and_deduplicates_on_enqueue() -> ElfResult<()> {
        let graph = dependency_scope_regression_graph(&[&[2, 1, 2], &[3], &[3], &[], &[]]);
        assert_eq!(graph.local_lookup_order(0)?, vec![0, 2, 1, 3]);
        assert_eq!(graph.local_lookup_order(2)?, vec![2, 3]);
        assert_eq!(graph.local_lookup_order(4)?, vec![4]);
        Ok(())
    }

    #[test]
    fn local_scope_rejects_invalid_root_and_dependency_indexes() {
        let graph = dependency_scope_regression_graph(&[&[1], &[99]]);
        assert!(matches!(
            graph.local_lookup_order(2),
            Err(ElfError::InvalidObjectIndex(2))
        ));
        assert!(matches!(
            graph.local_lookup_order(0),
            Err(ElfError::InvalidObjectIndex(99))
        ));
        let empty = dependency_scope_regression_graph(&[]);
        assert!(matches!(
            empty.local_lookup_order(0),
            Err(ElfError::InvalidObjectIndex(0))
        ));
    }

    #[test]
    fn local_scope_is_cycle_safe_without_recursive_stack_growth() -> ElfResult<()> {
        let count = 32_768;
        let graph = DependencyGraph {
            nodes: (0..count)
                .map(|object_index| DependencyNode {
                    object_index,
                    name: String::new(),
                    needed_libraries: Vec::new(),
                    dependencies: vec![(object_index + 1) % count],
                    unresolved_needed: Vec::new(),
                })
                .collect(),
            topological_order: Vec::new(),
        };
        assert_eq!(graph.local_lookup_order(0)?, (0..count).collect::<Vec<_>>());
        Ok(())
    }

    #[test]
    fn test_lifecycle_plan_orders_constructors_and_destructors_by_dependency() -> ElfResult<()> {
        let mut app = object_with_symbols(0x1000, Some("app"), &["liba.so"], &[])?;
        app.legacy_init = Some(0x1010);
        app.legacy_fini = Some(0x10f0);
        app.init_array = vec![0x1020, 0x1030];
        app.fini_array = vec![0x1040, 0x1050];

        let mut liba = object_with_symbols(0x2000, Some("liba.so"), &["libb.so"], &[])?;
        liba.legacy_init = Some(0x2010);
        liba.legacy_fini = Some(0x20f0);
        liba.init_array = vec![0x2020];
        liba.fini_array = vec![0x2040, 0x2050];

        let mut libb = object_with_symbols(0x3000, Some("libb.so"), &[], &[])?;
        libb.legacy_init = Some(0x3010);
        libb.legacy_fini = Some(0x30f0);

        let objects = vec![
            LinkMapObject {
                name: "app",
                object: &app,
                visibility: RtldVisibility::Global,
            },
            LinkMapObject {
                name: "liba.so",
                object: &liba,
                visibility: RtldVisibility::Global,
            },
            LinkMapObject {
                name: "libb.so",
                object: &libb,
                visibility: RtldVisibility::Global,
            },
        ];

        let graph = DependencyGraph::build(&objects)?;
        let plan = graph.lifecycle_plan(&objects)?;

        assert_eq!(
            plan.init_order
                .iter()
                .map(|entry| (entry.object_index, entry.kind, entry.ordinal, entry.address))
                .collect::<Vec<_>>(),
            vec![
                (2, LifecycleFunctionKind::LegacyInit, 0, 0x3010),
                (1, LifecycleFunctionKind::LegacyInit, 0, 0x2010),
                (1, LifecycleFunctionKind::InitArray, 0, 0x2020),
                (0, LifecycleFunctionKind::LegacyInit, 0, 0x1010),
                (0, LifecycleFunctionKind::InitArray, 0, 0x1020),
                (0, LifecycleFunctionKind::InitArray, 1, 0x1030),
            ]
        );
        assert_eq!(
            plan.fini_order
                .iter()
                .map(|entry| (entry.object_index, entry.kind, entry.ordinal, entry.address))
                .collect::<Vec<_>>(),
            vec![
                (0, LifecycleFunctionKind::FiniArray, 1, 0x1050),
                (0, LifecycleFunctionKind::FiniArray, 0, 0x1040),
                (0, LifecycleFunctionKind::LegacyFini, 0, 0x10f0),
                (1, LifecycleFunctionKind::FiniArray, 1, 0x2050),
                (1, LifecycleFunctionKind::FiniArray, 0, 0x2040),
                (1, LifecycleFunctionKind::LegacyFini, 0, 0x20f0),
                (2, LifecycleFunctionKind::LegacyFini, 0, 0x30f0),
            ]
        );
        assert_eq!(plan.init_order[0].object_name, "libb.so");
        Ok(())
    }

    #[test]
    fn test_lifecycle_plan_handles_constructor_dlopen_rebuild_order() -> ElfResult<()> {
        let mut app = object_with_symbols(0x1000, Some("app"), &[], &[])?;
        app.init_array = vec![0x1010];

        let initial_objects = vec![LinkMapObject {
            name: "app",
            object: &app,
            visibility: RtldVisibility::Global,
        }];
        let initial_plan =
            DependencyGraph::build(&initial_objects)?.lifecycle_plan(&initial_objects)?;
        assert_eq!(initial_plan.init_order[0].address, 0x1010);

        let mut plugin =
            object_with_symbols(0x2000, Some("libplugin.so"), &["libsupport.so"], &[])?;
        plugin.init_array = vec![0x2010];
        plugin.fini_array = vec![0x2020];
        let mut support = object_with_symbols(0x3000, Some("libsupport.so"), &[], &[])?;
        support.init_array = vec![0x3010];
        support.fini_array = vec![0x3020];

        let extended_objects = vec![
            LinkMapObject {
                name: "app",
                object: &app,
                visibility: RtldVisibility::Global,
            },
            LinkMapObject {
                name: "libplugin.so",
                object: &plugin,
                visibility: RtldVisibility::Local,
            },
            LinkMapObject {
                name: "libsupport.so",
                object: &support,
                visibility: RtldVisibility::Local,
            },
        ];
        let plan = DependencyGraph::build(&extended_objects)?.lifecycle_plan(&extended_objects)?;

        assert_eq!(
            plan.init_order
                .iter()
                .map(|entry| entry.object_name.as_str())
                .collect::<Vec<_>>(),
            vec!["app", "libsupport.so", "libplugin.so"]
        );
        assert_eq!(
            plan.fini_order
                .iter()
                .map(|entry| entry.object_name.as_str())
                .collect::<Vec<_>>(),
            vec!["libplugin.so", "libsupport.so"]
        );
        Ok(())
    }

    #[test]
    fn test_lifecycle_plan_rejects_stale_graph_indexes() -> ElfResult<()> {
        let app = object_with_symbols(0x1000, Some("app"), &[], &[])?;
        let objects = vec![LinkMapObject {
            name: "app",
            object: &app,
            visibility: RtldVisibility::Global,
        }];
        let graph = DependencyGraph {
            nodes: Vec::new(),
            topological_order: vec![1],
        };

        assert!(matches!(
            graph.lifecycle_plan(&objects),
            Err(ElfError::InvalidObjectIndex(1))
        ));
        Ok(())
    }

    #[test]
    fn test_dependency_graph_accepts_cycles() -> ElfResult<()> {
        let liba = object_with_symbols(0x1000, Some("liba.so"), &["libb.so"], &[])?;
        let libb = object_with_symbols(0x2000, Some("libb.so"), &["liba.so"], &[])?;
        let objects = vec![
            LinkMapObject {
                name: "liba.so",
                object: &liba,
                visibility: RtldVisibility::Global,
            },
            LinkMapObject {
                name: "libb.so",
                object: &libb,
                visibility: RtldVisibility::Global,
            },
        ];

        let graph = DependencyGraph::build(&objects)?;
        assert_eq!(graph.topological_order, vec![1, 0]);
        assert_eq!(graph.local_lookup_order(0)?, vec![0, 1]);
        assert_eq!(graph.local_lookup_order(1)?, vec![1, 0]);
        let resolver = ScopedSymbolResolver::new(objects)?;
        assert!(
            resolver
                .resolve("absent", None, RtldLookupScope::Local { object_index: 0 })?
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn dependency_order_keeps_cycles_after_all_external_dependencies() -> ElfResult<()> {
        // A -> B -> A, A -> C. Ignoring a DFS back edge emits B,C,A and
        // incorrectly initializes one cycle member before its external input.
        let graph = dependency_scope_regression_graph(&[&[1, 2], &[0], &[]]);
        assert_eq!(dependency_topological_order(&graph.nodes)?, vec![2, 1, 0]);
        let two_cycles = dependency_scope_regression_graph(&[&[1], &[0, 2], &[3], &[2]]);
        assert_eq!(
            dependency_topological_order(&two_cycles.nodes)?,
            vec![3, 2, 1, 0]
        );
        Ok(())
    }

    #[test]
    fn dependency_order_handles_self_edges_duplicates_and_disconnected_components() -> ElfResult<()>
    {
        let graph = dependency_scope_regression_graph(&[&[0, 1, 1], &[], &[3], &[2], &[]]);
        assert_eq!(
            dependency_topological_order(&graph.nodes)?,
            vec![1, 0, 3, 2, 4]
        );
        assert!(dependency_topological_order(&[])?.is_empty());
        Ok(())
    }

    #[test]
    fn dependency_order_rejects_invalid_edges() {
        let graph = dependency_scope_regression_graph(&[&[1], &[0, 99]]);
        assert!(matches!(
            dependency_topological_order(&graph.nodes),
            Err(ElfError::InvalidObjectIndex(99)),
        ));
    }

    #[test]
    fn dependency_order_handles_deep_chains_and_cycles_iteratively() -> ElfResult<()> {
        let count = 32_768;
        let mut nodes = (0..count)
            .map(|object_index| DependencyNode {
                object_index,
                name: String::new(),
                needed_libraries: Vec::new(),
                dependencies: vec![(object_index + 1) % count],
                unresolved_needed: Vec::new(),
            })
            .collect::<Vec<_>>();
        let expected = (0..count).rev().collect::<Vec<_>>();
        assert_eq!(dependency_topological_order(&nodes)?, expected);
        nodes[count - 1].dependencies.clear();
        assert_eq!(dependency_topological_order(&nodes)?, expected);
        Ok(())
    }

    #[test]
    fn lifecycle_cycle_schedules_each_callback_once_and_reverses_fini_order() -> ElfResult<()> {
        let mut a = object_with_symbols(0x1000, Some("a"), &["b", "support"], &[])?;
        a.legacy_init = Some(0x1000);
        a.init_array = vec![0x1010, 0x1020];
        a.legacy_fini = Some(0x10f0);
        a.fini_array = vec![0x1030, 0x1040];
        let mut b = object_with_symbols(0x2000, Some("b"), &["a"], &[])?;
        b.init_array = vec![0x2010];
        b.fini_array = vec![0x2020];
        let mut support = object_with_symbols(0x3000, Some("support"), &[], &[])?;
        support.init_array = vec![0x3010];
        support.fini_array = vec![0x3020];
        let objects = vec![
            LinkMapObject {
                name: "a",
                object: &a,
                visibility: RtldVisibility::Local,
            },
            LinkMapObject {
                name: "b",
                object: &b,
                visibility: RtldVisibility::Local,
            },
            LinkMapObject {
                name: "support",
                object: &support,
                visibility: RtldVisibility::Local,
            },
        ];
        let graph = DependencyGraph::build(&objects)?;
        assert_eq!(graph.topological_order, vec![2, 1, 0]);
        let plan = graph.lifecycle_plan(&objects)?;
        assert_eq!(
            plan.init_order
                .iter()
                .map(|entry| entry.address)
                .collect::<Vec<_>>(),
            vec![0x3010, 0x2010, 0x1000, 0x1010, 0x1020],
        );
        assert_eq!(
            plan.fini_order
                .iter()
                .map(|entry| entry.address)
                .collect::<Vec<_>>(),
            vec![0x1040, 0x1030, 0x10f0, 0x2020, 0x3020],
        );
        Ok(())
    }

    #[test]
    fn dependency_order_exhaustively_respects_scc_boundaries() -> ElfResult<()> {
        // Independent reachability closure is the oracle, not another Tarjan
        // implementation. Include every directed graph with up to four nodes.
        for count in 0usize..=4 {
            for edge_mask in 0u32..(1u32 << (count * count)) {
                let nodes = (0..count)
                    .map(|from| DependencyNode {
                        object_index: from,
                        name: String::new(),
                        needed_libraries: Vec::new(),
                        dependencies: (0..count)
                            .filter(|&to| edge_mask & (1 << (from * count + to)) != 0)
                            .collect(),
                        unresolved_needed: Vec::new(),
                    })
                    .collect::<Vec<_>>();
                let order = dependency_topological_order(&nodes)?;
                let mut sorted = order.clone();
                sorted.sort_unstable();
                assert_eq!(sorted, (0..count).collect::<Vec<_>>());
                assert_eq!(dependency_topological_order(&nodes)?, order);
                let mut reachable = vec![vec![false; count]; count];
                for (from, node) in nodes.iter().enumerate() {
                    reachable[from][from] = true;
                    for &to in &node.dependencies {
                        reachable[from][to] = true;
                    }
                }
                for via in 0..count {
                    for from in 0..count {
                        for to in 0..count {
                            let connected = reachable[from][via] && reachable[via][to];
                            reachable[from][to] |= connected;
                        }
                    }
                }
                let mut position = vec![0; count];
                for (rank, &node) in order.iter().enumerate() {
                    position[node] = rank;
                }
                for (from, node) in nodes.iter().enumerate() {
                    for &to in &node.dependencies {
                        if !reachable[to][from] {
                            assert!(
                                position[to] < position[from],
                                "mask={edge_mask:#x}: {from}->{to}"
                            );
                        }
                    }
                    let component = (0..count)
                        .filter(|&other| reachable[from][other] && reachable[other][from])
                        .map(|other| position[other])
                        .collect::<Vec<_>>();
                    let first = component.iter().copied().min().unwrap();
                    let last = component.iter().copied().max().unwrap();
                    assert_eq!(
                        last - first + 1,
                        component.len(),
                        "mask={edge_mask:#x}: split SCC"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn test_scoped_symbol_resolver_honors_global_local_next_and_versions() -> ElfResult<()> {
        let root = object_with_symbols(0x1000, Some("app"), &["liblocal.so", "libglobal.so"], &[])?;
        let local = object_with_symbols(
            0x2000,
            Some("liblocal.so"),
            &[],
            &[("only_local", 0x20, None)],
        )?;
        let global = object_with_symbols(
            0x3000,
            Some("libglobal.so"),
            &[],
            &[("target", 0x30, Some("VER_1"))],
        )?;
        let later = object_with_symbols(
            0x4000,
            Some("liblater.so"),
            &[],
            &[("target", 0x40, Some("VER_1"))],
        )?;
        let resolver = ScopedSymbolResolver::new(vec![
            LinkMapObject {
                name: "app",
                object: &root,
                visibility: RtldVisibility::Global,
            },
            LinkMapObject {
                name: "liblocal.so",
                object: &local,
                visibility: RtldVisibility::Local,
            },
            LinkMapObject {
                name: "libglobal.so",
                object: &global,
                visibility: RtldVisibility::Global,
            },
            LinkMapObject {
                name: "liblater.so",
                object: &later,
                visibility: RtldVisibility::Global,
            },
        ])?;

        let global_report =
            resolver.resolve_with_trace("only_local", None, RtldLookupScope::Global)?;
        assert!(global_report.symbol.is_none());
        assert!(global_report.trace.iter().any(|event| {
            event.object_index == 1 && event.reason == "skipped_local_visibility"
        }));

        let Some(local_symbol) = resolver.resolve(
            "only_local",
            None,
            RtldLookupScope::Local { object_index: 0 },
        )?
        else {
            return Err(ElfError::SymbolNotFound { name: "only_local" });
        };
        assert_eq!(local_symbol.object_index, 1);
        assert_eq!(local_symbol.address, 0x2020);

        let Some(versioned) = resolver.resolve("target", Some("VER_1"), RtldLookupScope::Global)?
        else {
            return Err(ElfError::SymbolNotFound { name: "target" });
        };
        assert_eq!(versioned.object_index, 2);
        assert_eq!(versioned.address, 0x3030);
        assert_eq!(versioned.version.as_deref(), Some("VER_1"));

        assert!(
            resolver
                .resolve("target", Some("VER_X"), RtldLookupScope::Global)?
                .is_none()
        );

        let Some(next) = resolver.resolve(
            "target",
            Some("VER_1"),
            RtldLookupScope::Next {
                after_object_index: 2,
            },
        )?
        else {
            return Err(ElfError::SymbolNotFound { name: "target" });
        };
        assert_eq!(next.object_index, 3);
        assert_eq!(next.address, 0x4040);
        Ok(())
    }

    #[test]
    fn absolute_symbol_relocation_ignores_load_bias() -> ElfResult<()> {
        let base = 0x7f00_0000_0000;
        let loader = ElfLoader::new(base);
        let mut obj = object_with_symbols(base, None, &[], &[("absolute", 0x4242, None)])?;
        obj.dynsym[1].st_shndx = super::super::symbol::section_index::SHN_ABS;
        obj.rela_dyn = vec![Elf64Rela {
            r_offset: 0,
            r_info: (1u64 << 32) | 1, // R_X86_64_64: S + A
            r_addend: 7,
        }];
        let mut memory = [0u8; 8];
        let results = loader.apply_relocations(&obj, &mut memory, &NullSymbolLookup);
        assert_eq!(results, vec![(0, RelocationResult::Applied)]);
        assert_eq!(u64::from_le_bytes(memory), 0x4249);
        Ok(())
    }

    #[test]
    fn absolute_symbol_scoped_lookup_ignores_load_bias() -> ElfResult<()> {
        let mut obj = object_with_symbols(u64::MAX, None, &[], &[("absolute", 0x4242, None)])?;
        obj.dynsym[1].st_shndx = super::super::symbol::section_index::SHN_ABS;
        let resolver = ScopedSymbolResolver::new(vec![LinkMapObject {
            name: "absolute-provider",
            object: &obj,
            visibility: RtldVisibility::Global,
        }])?;
        let resolved = resolver.resolve("absolute", None, RtldLookupScope::Global)?;
        assert_eq!(resolved.map(|symbol| symbol.address), Some(0x4242));
        Ok(())
    }

    #[test]
    fn test_lookup_symbol_versioned_prefers_matching_version() {
        let mut obj = empty_loaded_object();
        obj.dynstr = b"\0foo\0".to_vec();
        obj.dynsym = vec![
            Elf64Symbol {
                st_name: 0,
                st_info: 0,
                st_other: 0,
                st_shndx: 0,
                st_value: 0,
                st_size: 0,
            },
            Elf64Symbol {
                st_name: 1,
                st_info: 0x12,
                st_other: 0,
                st_shndx: 1,
                st_value: 0x1000,
                st_size: 0,
            },
            Elf64Symbol {
                st_name: 1,
                st_info: 0x12,
                st_other: 0,
                st_shndx: 1,
                st_value: 0x2000,
                st_size: 0,
            },
        ];
        obj.symbol_versions = vec![None, Some("VER_1".to_owned()), Some("VER_2".to_owned())];

        assert_eq!(obj.lookup_symbol("foo").unwrap().st_value, 0x1000);
        assert_eq!(
            obj.lookup_symbol_versioned("foo", Some("VER_2"))
                .unwrap()
                .st_value,
            0x2000
        );
        assert!(obj.lookup_symbol_versioned("foo", Some("VER_X")).is_none());
    }

    #[test]
    fn test_apply_relocations_passes_symbol_version_to_resolver() {
        struct RecordingResolver {
            resolved: u64,
            calls: RefCell<Vec<(String, Option<String>)>>,
        }

        impl SymbolLookup for RecordingResolver {
            fn lookup(&self, _name: &str) -> Option<u64> {
                None
            }

            fn lookup_versioned(&self, name: &str, version: Option<&str>) -> Option<u64> {
                self.calls
                    .borrow_mut()
                    .push((name.to_owned(), version.map(str::to_owned)));
                Some(self.resolved)
            }
        }

        let loader = ElfLoader::new(0x7f00_0000_0000);
        let mut obj = empty_loaded_object();
        obj.dynstr = b"\0malloc\0".to_vec();
        obj.dynsym = vec![
            Elf64Symbol {
                st_name: 0,
                st_info: 0,
                st_other: 0,
                st_shndx: 0,
                st_value: 0,
                st_size: 0,
            },
            Elf64Symbol {
                st_name: 1,
                st_info: 0x12,
                st_other: 0,
                st_shndx: 0,
                st_value: 0,
                st_size: 0,
            },
        ];
        obj.symbol_versions = vec![None, Some("GLIBC_2.2.5".to_owned())];
        obj.rela_dyn = vec![Elf64Rela {
            r_offset: 0,
            r_info: ((1u64) << 32) | 6,
            r_addend: 0,
        }];

        let resolver = RecordingResolver {
            resolved: 0x7f00_1234_5678,
            calls: RefCell::new(Vec::new()),
        };
        let mut memory = [0u8; 8];
        let results = loader.apply_relocations(&obj, &mut memory, &resolver);

        assert_eq!(results, vec![(0, RelocationResult::Applied)]);
        assert_eq!(u64::from_le_bytes(memory), resolver.resolved);
        assert_eq!(
            resolver.calls.into_inner(),
            vec![("malloc".to_owned(), Some("GLIBC_2.2.5".to_owned()))]
        );
    }

    #[test]
    fn relocation_batch_defers_lazy_jump_slots_and_applies_eager() {
        let loader = ElfLoader::new(0x7f00_0000_0000);
        let mut obj = empty_loaded_object();
        obj.dynstr = b"\0puts\0".to_vec();
        obj.dynsym = vec![
            Elf64Symbol {
                st_name: 0,
                st_info: 0,
                st_other: 0,
                st_shndx: 0,
                st_value: 0,
                st_size: 0,
            },
            Elf64Symbol {
                st_name: 1,
                st_info: 0x12,
                st_other: 0,
                st_shndx: 0,
                st_value: 0,
                st_size: 0,
            },
        ];
        obj.symbol_versions = vec![None, None];
        obj.rela_plt = vec![Elf64Rela {
            r_offset: 0,
            r_info: ((1u64) << 32) | RelocationType::JumpSlot.to_u32() as u64,
            r_addend: 0,
        }];

        let resolver = TestResolver {
            symbols: vec![("puts", 0x7f00_dead_beef)],
        };
        let mut memory = [0u8; 8];
        let lazy_report = loader.apply_relocations_with_policy(
            &obj,
            &mut memory,
            &resolver,
            PltBindingPolicy::Lazy,
        );

        assert_eq!(lazy_report.stats.total, 1);
        assert_eq!(lazy_report.stats.deferred, 1);
        assert_eq!(lazy_report.events[0].table, RelocationTable::RelaPlt);
        assert_eq!(lazy_report.events[0].write_size, 0);
        assert_eq!(u64::from_le_bytes(memory), 0);

        let eager_report = loader.apply_relocations_with_policy(
            &obj,
            &mut memory,
            &resolver,
            PltBindingPolicy::Eager,
        );
        assert_eq!(eager_report.stats.applied, 1);
        assert_eq!(eager_report.events[0].write_size, 8);
        assert_eq!(u64::from_le_bytes(memory), 0x7f00_dead_beef);
    }

    #[test]
    fn relocation_batch_applies_relr_relative_targets() {
        let loader = ElfLoader::new(0x1000);
        let mut obj = empty_loaded_object();
        obj.relr_dyn = vec![0, 8];

        let mut memory = [0u8; 16];
        memory[0..8].copy_from_slice(&0x20u64.to_le_bytes());
        memory[8..16].copy_from_slice(&0x30u64.to_le_bytes());

        let report = loader.apply_relocations_with_policy(
            &obj,
            &mut memory,
            &NullSymbolLookup,
            PltBindingPolicy::Eager,
        );

        assert_eq!(report.stats.applied, 2);
        assert_eq!(report.events[0].table, RelocationTable::RelrDyn);
        assert_eq!(report.events[0].reloc_type, RelocationType::Relative);
        assert_eq!(report.events[0].write_size, 8);
        assert_eq!(u64::from_le_bytes(memory[0..8].try_into().unwrap()), 0x1020);
        assert_eq!(
            u64::from_le_bytes(memory[8..16].try_into().unwrap()),
            0x1030
        );
    }

    #[test]
    fn relocation_batch_reports_out_of_bounds_without_panicking() {
        let loader = ElfLoader::new(0x1000);
        let mut obj = empty_loaded_object();
        obj.rela_dyn = vec![Elf64Rela {
            r_offset: 6,
            r_info: RelocationType::Relative.to_u32() as u64,
            r_addend: 0x20,
        }];

        let mut memory = [0u8; 8];
        let report = loader.apply_relocations_with_policy(
            &obj,
            &mut memory,
            &NullSymbolLookup,
            PltBindingPolicy::Eager,
        );

        assert_eq!(report.stats.overflow, 1);
        assert_eq!(report.events[0].result, RelocationResult::Overflow);
        assert_eq!(report.events[0].write_size, 0);
    }

    #[test]
    fn irelative_relocation_uses_resolver_callback() {
        struct IfuncResolver {
            calls: RefCell<Vec<u64>>,
        }

        impl SymbolLookup for IfuncResolver {
            fn lookup(&self, _name: &str) -> Option<u64> {
                None
            }

            fn resolve_ifunc(&self, resolver_address: u64) -> Option<u64> {
                self.calls.borrow_mut().push(resolver_address);
                if resolver_address == 0x1040 {
                    Some(0xfeed_face_cafe_beef)
                } else {
                    None
                }
            }
        }

        let loader = ElfLoader::new(0x1000);
        let mut obj = empty_loaded_object();
        obj.rela_dyn = vec![Elf64Rela {
            r_offset: 0,
            r_info: RelocationType::IRelative.to_u32() as u64,
            r_addend: 0x40,
        }];

        let resolver = IfuncResolver {
            calls: RefCell::new(Vec::new()),
        };
        let mut memory = [0u8; 8];
        let report = loader.apply_relocations_with_policy(
            &obj,
            &mut memory,
            &resolver,
            PltBindingPolicy::Eager,
        );

        assert_eq!(report.stats.applied, 1);
        assert_eq!(report.events[0].reloc_type, RelocationType::IRelative);
        assert_eq!(report.events[0].write_size, 8);
        assert_eq!(u64::from_le_bytes(memory), 0xfeed_face_cafe_beef);
        assert_eq!(resolver.calls.into_inner(), vec![0x1040]);
    }

    #[test]
    fn nonzero_image_relocations_preserve_virtual_address_expressions() -> ElfResult<()> {
        let low = 0x1_0001_1000u64;
        let bias = 0x7000_0000_0000u64;
        let loader = ElfLoader::new(bias).with_image_vaddr(low);
        let mut object = object_with_symbols(bias, None, &[], &[("data", low + 0x120, None)])?;
        object.relr_dyn = vec![low];
        object.rela_dyn = vec![
            Elf64Rela {
                r_offset: low + 8,
                r_info: RelocationType::Relative.to_u32() as u64,
                r_addend: (low + 0x100) as i64,
            },
            Elf64Rela {
                r_offset: low + 16,
                r_info: (1u64 << 32) | RelocationType::Pc32.to_u32() as u64,
                r_addend: 0,
            },
            Elf64Rela {
                r_offset: low + 24,
                r_info: (1u64 << 32) | RelocationType::R64.to_u32() as u64,
                r_addend: 7,
            },
        ];
        let mut memory = [0u8; 32];
        memory[..8].copy_from_slice(&(low + 0x80).to_le_bytes());
        let report = loader.apply_relocations_with_policy(
            &object,
            &mut memory,
            &NullSymbolLookup,
            PltBindingPolicy::Eager,
        );
        assert_eq!(report.stats.applied, 4);
        assert!(report.stats.all_successful());
        assert_eq!(
            u64::from_le_bytes(memory[..8].try_into().unwrap()),
            bias + low + 0x80
        );
        assert_eq!(
            u64::from_le_bytes(memory[8..16].try_into().unwrap()),
            bias + low + 0x100
        );
        assert_eq!(
            u32::from_le_bytes(memory[16..20].try_into().unwrap()),
            0x110
        );
        assert_eq!(
            u64::from_le_bytes(memory[24..].try_into().unwrap()),
            bias + low + 0x127
        );
        assert_eq!(
            report
                .events
                .iter()
                .map(|event| event.offset)
                .collect::<Vec<_>>(),
            [low, low + 8, low + 16, low + 24]
        );
        Ok(())
    }

    #[test]
    fn nonzero_image_ifunc_uses_bias_and_rejects_outside_targets_before_callback() {
        struct Resolver(RefCell<Vec<u64>>);
        impl SymbolLookup for Resolver {
            fn lookup(&self, _: &str) -> Option<u64> {
                None
            }
            fn resolve_ifunc(&self, address: u64) -> Option<u64> {
                self.0.borrow_mut().push(address);
                Some(0x1234_5678)
            }
        }
        let low = 0x11000;
        let bias = 0x7000_0000;
        let loader = ElfLoader::new(bias).with_image_vaddr(low);
        let resolver = Resolver(RefCell::new(Vec::new()));
        for target in [low - 1, low + 1, u64::MAX, low] {
            let mut object = empty_loaded_object();
            object.rela_dyn.push(Elf64Rela {
                r_offset: target,
                r_info: RelocationType::IRelative.to_u32() as u64,
                r_addend: (low + 0x200) as i64,
            });
            let mut memory = [0xa5u8; 8];
            let report = loader.apply_relocations_with_policy(
                &object,
                &mut memory,
                &resolver,
                PltBindingPolicy::Eager,
            );
            if target == low {
                assert_eq!(report.stats.applied, 1);
                assert_eq!(u64::from_le_bytes(memory), 0x1234_5678);
            } else {
                assert_eq!(report.stats.overflow, 1);
                assert_eq!(memory, [0xa5; 8]);
                assert!(resolver.0.borrow().is_empty());
            }
        }
        assert_eq!(resolver.0.into_inner(), [bias + low + 0x200]);
    }

    #[test]
    fn nonzero_image_relative_relocations_reject_underflow_and_partial_words() {
        let low = 0x11000;
        let loader = ElfLoader::new(0x7000_0000).with_image_vaddr(low);
        for target in [0, low - 1, low + 1, u64::MAX] {
            let mut object = empty_loaded_object();
            object.relr_dyn.push(target);
            object.rela_dyn.push(Elf64Rela {
                r_offset: target,
                r_info: RelocationType::Relative.to_u32() as u64,
                r_addend: low as i64,
            });
            let mut memory = [0xa5u8; 8];
            let report = loader.apply_relocations_with_policy(
                &object,
                &mut memory,
                &NullSymbolLookup,
                PltBindingPolicy::Eager,
            );
            assert_eq!(report.stats.overflow, 2);
            assert_eq!(memory, [0xa5; 8]);
        }
    }

    #[test]
    fn plan_load_image_matches_materialize_load_image() -> ElfResult<()> {
        let loader = ElfLoader::new(0x7000_0000_0000);
        let mut data = vec![0u8; 0x3000];
        data[0x1000..0x1004].copy_from_slice(&[1, 2, 3, 4]);
        let mut obj = empty_loaded_object();
        obj.program_headers = vec![
            load_header(
                0x1000,
                0x401000,
                4,
                8,
                LOAD_PAGE_SIZE,
                ProgramFlags(ProgramFlags::PF_R | ProgramFlags::PF_W),
            ),
            relro_header(0x401004, 4),
        ];

        let plan = loader.plan_load_image(&data, &obj)?;
        let image = loader.materialize_load_image(&data, &obj)?;

        assert_eq!(plan.base, image.base);
        assert_eq!(plan.low_vaddr, image.low_vaddr);
        assert_eq!(plan.high_vaddr, image.high_vaddr);
        assert_eq!(plan.image_len, image.memory.len());
        assert_eq!(plan.segments, image.segments);
        assert_eq!(plan.relro_range, image.relro_range);
        assert_eq!(plan.relro_runtime_range, image.relro_runtime_range);
        Ok(())
    }

    #[test]
    fn loaded_object_rebase_shifts_addresses_atomically() -> ElfResult<()> {
        let mut obj = empty_loaded_object();
        obj.base = 0x1000;
        obj.entry = Some(0x1120);
        obj.legacy_init = Some(0x1200);
        obj.legacy_fini = Some(0x1300);
        obj.relro_start = Some(0x2000);
        obj.relro_size = 0x400;

        // Forward rebase from 0x1000 to 0x7000_0000_0000.
        obj.rebase(0x7000_0000_0000)?;
        assert_eq!(obj.base, 0x7000_0000_0000);
        assert_eq!(obj.entry, Some(0x7000_0000_0120));
        assert_eq!(obj.legacy_init, Some(0x7000_0000_0200));
        assert_eq!(obj.legacy_fini, Some(0x7000_0000_0300));
        assert_eq!(obj.relro_start, Some(0x7000_0000_1000));

        // Backward rebase to 0 restores unbased offsets.
        obj.rebase(0)?;
        assert_eq!(obj.base, 0);
        assert_eq!(obj.entry, Some(0x120));
        assert_eq!(obj.legacy_init, Some(0x200));
        assert_eq!(obj.legacy_fini, Some(0x300));
        assert_eq!(obj.relro_start, Some(0x1000));

        // Overflowing RELRO end must fail atomically without mutating any field.
        let err = obj.rebase(u64::MAX - 0x1200).unwrap_err();
        assert!(matches!(err, ElfError::InvalidOffset { .. }));
        assert_eq!(obj.base, 0);
        assert_eq!(obj.entry, Some(0x120));
        assert_eq!(obj.legacy_init, Some(0x200));
        assert_eq!(obj.legacy_fini, Some(0x300));
        assert_eq!(obj.relro_start, Some(0x1000));
        Ok(())
    }

    #[test]
    fn plan_load_image_zero_memsz_unaligned_segment_sets_zero_map_size() -> ElfResult<()> {
        let loader = ElfLoader::new(0x7000_0000_0000);
        let data = vec![0u8; 0x3000];
        let mut obj = empty_loaded_object();
        obj.program_headers = vec![
            load_header(
                0x1000,
                0x1000,
                0x100,
                0x100,
                LOAD_PAGE_SIZE,
                ProgramFlags(ProgramFlags::PF_R),
            ),
            // Zero-sized unaligned PT_LOAD (e.g. empty section segment): map_size MUST be 0,
            // never 4096, so mprotect does not overwrite an overlapping page's permissions.
            load_header(
                0x1080,
                0x1080,
                0,
                0,
                LOAD_PAGE_SIZE,
                ProgramFlags(ProgramFlags::PF_R | ProgramFlags::PF_W),
            ),
        ];
        let plan = loader.plan_load_image(&data, &obj)?;
        assert_eq!(plan.segments.len(), 2);
        assert_eq!(plan.segments[0].map_size, LOAD_PAGE_SIZE);
        assert_eq!(plan.segments[1].memory_size, 0);
        assert_eq!(plan.segments[1].map_size, 0);
        Ok(())
    }

    #[test]
    fn apply_relocations_checked_matches_apply_relocations_with_policy() {
        let loader = ElfLoader::new(0x7000_0000).with_image_vaddr(0x1000);
        let mut obj = empty_loaded_object();
        obj.relr_dyn.push(0x1000);
        obj.rela_dyn.push(Elf64Rela {
            r_offset: 0x1008,
            r_info: RelocationType::Relative.to_u32() as u64,
            r_addend: 0x2000,
        });

        let mut mem_report = [0u8; 16];
        mem_report[0..8].copy_from_slice(&0x100u64.to_le_bytes());
        let mut mem_checked = mem_report;

        let report = loader.apply_relocations_with_policy(
            &obj,
            &mut mem_report,
            &NullSymbolLookup,
            PltBindingPolicy::Eager,
        );
        let ok = loader.apply_relocations_checked(
            &obj,
            &mut mem_checked,
            &NullSymbolLookup,
            PltBindingPolicy::Eager,
        );
        assert!(ok);
        assert!(report.events.iter().all(|e| matches!(
            e.result,
            RelocationResult::Applied | RelocationResult::Skipped
        )));
        assert_eq!(mem_checked, mem_report);

        // Out-of-bounds offset must fail in both paths.
        obj.rela_dyn.push(Elf64Rela {
            r_offset: 0x9000,
            r_info: RelocationType::Relative.to_u32() as u64,
            r_addend: 0,
        });
        let mut mem_fail = [0u8; 16];
        assert!(!loader.apply_relocations_checked(
            &obj,
            &mut mem_fail,
            &NullSymbolLookup,
            PltBindingPolicy::Eager,
        ));
    }
}
