//! SVR4 debugger rendezvous and the startup object list shared with the libc.
//! All pointers published here outlive the interpreter's bootstrap stack.

use super::*;
use core::ptr;
use core::sync::atomic::AtomicPtr;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct StartupObject {
    // SVR4 link_map prefix, followed by the FrankenLibC startup-map v1 fields.
    addr: usize,
    name: *const u8,
    ld: *const Elf64Dyn,
    next: *const StartupObject,
    prev: *const StartupObject,
    phdr: *const Elf64Phdr,
    phnum: usize,
    tls_modid: usize,
    tls_offset: isize,
}

impl StartupObject {
    const EMPTY: Self = Self {
        addr: 0,
        name: ptr::null(),
        ld: ptr::null(),
        next: ptr::null(),
        prev: ptr::null(),
        phdr: ptr::null(),
        phnum: 0,
        tls_modid: 0,
        tls_offset: 0,
    };

    fn from_object(obj: &LoadedObj) -> Self {
        Self {
            addr: obj.base,
            name: obj.debug_name,
            ld: obj.dyn_ptr,
            phdr: obj.phdr,
            phnum: obj.phnum,
            tls_modid: obj.tls_modid,
            tls_offset: obj.tls_tp_offset,
            ..Self::EMPTY
        }
    }
}

#[repr(C)]
struct RDebug {
    version: i32,
    map: *const StartupObject,
    brk: usize,
    state: i32,
    ldbase: usize,
}

// Bind the interpreter's own references locally even in the presence of
// dynamic symbols of the same names in the application. External debuggers
// can find the rendezvous before they can follow the DT_DEBUG entry.
core::arch::global_asm!(".protected _r_debug", ".protected _dl_debug_state");

#[unsafe(no_mangle)]
static mut _r_debug: RDebug = RDebug {
    version: 1,
    map: ptr::null(),
    brk: 0,
    state: 0,
    ldbase: 0,
};

#[unsafe(no_mangle)]
#[inline(never)]
unsafe extern "C" fn _dl_debug_state() {
    // An observable instruction and compiler memory barrier at the address
    // where debuggers set their shared-library event breakpoint.
    core::arch::asm!("nop", options(nostack, preserves_flags));
}

// Preserve the main node's address from RT_ADD through RT_CONSISTENT. Other
// nodes are allocated after discovery, once the actual object count is known.
static mut MAIN_OBJECT: StartupObject = StartupObject::EMPTY;
static READY: AtomicPtr<StartupObject> = AtomicPtr::new(ptr::null_mut());

pub(super) unsafe extern "C" fn startup_map_v1() -> *const StartupObject {
    READY.load(Ordering::Acquire)
}

pub(super) unsafe fn begin(main: &LoadedObj, at_base: usize) {
    let head = &raw mut MAIN_OBJECT;
    head.write(StartupObject::from_object(main));
    let debug = &raw mut _r_debug;
    (*debug).map = head;
    (*debug).brk = _dl_debug_state as *const () as usize;
    (*debug).ldbase = at_base;
    (*debug).state = 1; // RT_ADD

    // A linker can intentionally make .dynamic read-only. Only patch a slot
    // in a writable PT_DYNAMIC that is actually backed by a writable PT_LOAD.
    let phdrs = core::slice::from_raw_parts(main.phdr, main.phnum);
    if let Some(ph) = phdrs
        .iter()
        .find(|ph| ph.p_type == PT_DYNAMIC && ph.p_flags & PF_W != 0)
    {
        let count = ph.p_memsz as usize / core::mem::size_of::<Elf64Dyn>();
        for i in 0..count {
            let entry = main.dyn_ptr.add(i);
            if (*entry).d_tag == DT_NULL {
                break;
            }
            if (*entry).d_tag == DT_DEBUG {
                let slot_offset = entry as usize - main.base;
                if phdrs.iter().any(|load| {
                    load.p_type == PT_LOAD
                        && load.p_flags & PF_W != 0
                        && slot_offset
                            .checked_sub(load.p_vaddr as usize)
                            .and_then(|off| off.checked_add(core::mem::size_of::<Elf64Dyn>()))
                            .is_some_and(|end| end <= load.p_memsz as usize)
                }) {
                    (*entry.cast_mut()).d_val = debug as usize as u64;
                }
                break;
            }
        }
    }
    _dl_debug_state();
}

// Keep precisely the successful pathnames, including the terminators written
// by SearchPath::open. The growable search arena can then be released.
pub(super) unsafe fn retain_names(objects: &mut [LoadedObj], paths: &[SearchPath]) {
    let size = paths[1..objects.len()]
        .iter()
        .filter(|p| p.len != 0)
        .try_fold(0usize, |size, p| size.checked_add(p.len + 1))
        .filter(|&size| size <= isize::MAX as usize)
        .unwrap_or_else(|| fail(b"loaded object names are too large"));
    if size == 0 {
        return;
    }
    let storage = sys_mmap(
        0,
        size,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    if storage < 0 {
        fail(b"cannot retain loaded object names");
    }
    let mut cursor = storage as *mut u8;
    for (obj, path) in objects.iter_mut().zip(paths).skip(1) {
        if path.len != 0 {
            mem_copy(cursor, path.bytes.as_ptr(), path.len + 1);
            obj.debug_name = cursor;
            cursor = cursor.add(path.len + 1);
        }
    }
}

// Normally the PHDRs are part of the mapped ELF image. A valid linker script
// can exclude the headers from all loads, in which case keep a small read-only
// file mapping instead of exposing a pointer into map_dso_from_fd's stack.
pub(super) unsafe fn retained_phdrs(
    fd: isize,
    base: usize,
    phoff: usize,
    phend: usize,
    headers: &[Elf64Phdr],
) -> *const Elf64Phdr {
    for ph in headers {
        let offset = ph.p_offset as usize;
        if ph.p_type == PT_LOAD
            && ph.p_flags & PF_R != 0
            && phoff >= offset
            && phend - offset <= ph.p_filesz as usize
        {
            return base
                .wrapping_add(ph.p_vaddr as usize)
                .wrapping_add(phoff - offset) as *const _;
        }
    }
    let file = sys_mmap(0, phend, PROT_READ, MAP_PRIVATE, fd, 0);
    if file < 0 {
        fail(b"cannot retain ELF program headers");
    }
    (file as usize + phoff) as *const _
}

unsafe fn kernel_image(ehdr_addr: usize, name: *const u8) -> Option<StartupObject> {
    if ehdr_addr == 0 {
        return None;
    }
    let ehdr = &*(ehdr_addr as *const Elf64Ehdr);
    if ehdr.e_ident[..4] != *b"\x7fELF"
        || ehdr.e_phentsize as usize != core::mem::size_of::<Elf64Phdr>()
    {
        return None;
    }
    let phdr = (ehdr_addr + ehdr.e_phoff as usize) as *const Elf64Phdr;
    let phnum = ehdr.e_phnum as usize;
    let headers = core::slice::from_raw_parts(phdr, phnum);
    let first = headers
        .iter()
        .find(|ph| ph.p_type == PT_LOAD && ph.p_offset == 0)?;
    let base = ehdr_addr.wrapping_sub(first.p_vaddr as usize);
    let dynamic = headers.iter().find(|ph| ph.p_type == PT_DYNAMIC)?;
    let ld = base.wrapping_add(dynamic.p_vaddr as usize) as *const Elf64Dyn;
    let name = if name.is_null() {
        // A Linux vDSO supplies its architecture-specific name in DT_SONAME.
        // Read DT_STRTAB/DT_SONAME directly without parsing version tables or
        // allocating a version index page for the kernel vDSO.
        let mut strtab: *const u8 = core::ptr::null();
        let mut soname_off: usize = usize::MAX;
        let mut d = ld;
        while (*d).d_tag != DT_NULL {
            let entry = *d;
            let val = entry.d_val as usize;
            match entry.d_tag {
                DT_STRTAB => strtab = base.wrapping_add(val) as *const u8,
                DT_SONAME => soname_off = val,
                _ => {}
            }
            d = d.add(1);
        }
        if !strtab.is_null() && soname_off != usize::MAX {
            strtab.add(soname_off)
        } else {
            c"linux-vdso.so.1".as_ptr().cast()
        }
    } else {
        name
    };
    Some(StartupObject {
        addr: base,
        name,
        ld,
        phdr,
        phnum,
        ..StartupObject::EMPTY
    })
}

pub(super) unsafe fn finish(
    objects: &[LoadedObj],
    at_base: usize,
    at_vdso: usize,
    interp_path: &[u8],
) {
    // Apart from the static main node, the vDSO and interpreter may both be
    // outside the DT_NEEDED graph. The final links have process lifetime and
    // never point back into the movable discovery vectors.
    let capacity = objects
        .len()
        .checked_add(1)
        .unwrap_or_else(|| fail(b"startup object map is too large"));
    let nodes = startup_array::<StartupObject>(capacity);
    let head = &raw mut MAIN_OBJECT;
    head.write(StartupObject::from_object(&objects[0]));
    let mut previous = head;
    let mut count = 0;
    let mut append = |mut obj: StartupObject| {
        let node = nodes.add(count);
        obj.prev = previous;
        (*previous).next = node;
        node.write(obj);
        previous = node;
        count += 1;
    };
    if let Some(vdso) = kernel_image(at_vdso, ptr::null()) {
        append(vdso);
    }
    for obj in &objects[1..] {
        // A DT_NEEDED matching PT_INTERP is a symbol-scope entry for the
        // already-mapped interpreter. Publish that image exactly once below.
        if obj.base != at_base {
            append(StartupObject::from_object(obj));
        }
    }
    let name = if interp_path.is_empty() {
        c"ld-frankenlibc.so".as_ptr().cast()
    } else {
        interp_path.as_ptr()
    };
    if let Some(interp) = kernel_image(at_base, name) {
        append(interp);
    }
    READY.store(head, Ordering::Release);
    (*(&raw mut _r_debug)).state = 0; // RT_CONSISTENT
    _dl_debug_state();
}
