//! Recover the main image's load bias using the kernel's AT_PHDR and AT_ENTRY.
//! PT_PHDR is optional. A missing header is meaningful for both fixed executables
//! and position-independent executables, which need a nonzero relocation base.
use super::{Elf64Ehdr, Elf64Phdr, PF_R, PF_X, PT_LOAD, PT_PHDR, fail};
use core::mem::{MaybeUninit, size_of};

// Resolve this link-time symbol locally, before the interpreter's GOT has been
// relocated. Direct invocation has AT_BASE == 0: AT_PHDR/AT_ENTRY describe us,
// not a program already mapped by the kernel.
core::arch::global_asm!(".hidden __ehdr_start");

#[inline(always)]
pub(super) fn interpreter_base() -> usize {
    let base;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: PC-relative address materialization neither reads memory nor
    // depends on an unrelocated dynamic symbol.
    unsafe {
        core::arch::asm!(
            "lea {base}, [rip + __ehdr_start]",
            base = out(reg) base,
            options(nostack, nomem, preserves_flags),
        );
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: both relocations bind to this image's hidden ELF header symbol.
    unsafe {
        core::arch::asm!(
            "adrp {base}, __ehdr_start",
            "add {base}, {base}, :lo12:__ehdr_start",
            base = out(reg) base,
            options(nostack, nomem, preserves_flags),
        );
    }
    base
}

pub(super) struct Invocation<'a> {
    pub program: *const u8,
    pub name: &'a [u8],
    pub library_path: Option<&'a [u8]>,
    pub list: bool,
    skipped: usize,
}

fn stdout(bytes: &[u8]) {
    // SAFETY: the immutable byte slice remains readable for the write.
    unsafe {
        let _ = super::syscall3(super::sysnr::WRITE, 1, bytes.as_ptr() as usize, bytes.len());
    }
}

impl<'a> Invocation<'a> {
    /// Parse only the loader's argument prefix. All strings belong to the
    /// original kernel stack and remain live after its pointer array is moved.
    pub(super) unsafe fn parse(argc: usize, argv: *const *const u8) -> Self {
        let mut index = 1;
        let mut library_path = None;
        let mut list = false;
        while index < argc {
            let pointer = unsafe { *argv.add(index) };
            let bytes = unsafe { core::slice::from_raw_parts(pointer, super::cstr_len(pointer)) };
            match bytes {
                b"--help" => {
                    stdout(
                        b"Usage: ld-frankenlibc.so [OPTION]... PROGRAM [ARGS]...\n\
Load and run an ELF64 program with the FrankenLibC dynamic linker.\n\
  --library-path PATH  use PATH instead of LD_LIBRARY_PATH\n\
  --list               list dependencies without running program code\n\
  --help               display this help\n\
  --version            display the loader version\n\
  --                   end loader options\n",
                    );
                    super::sys_exit_group(0);
                }
                b"--version" => {
                    stdout(concat!("ld-frankenlibc ", env!("CARGO_PKG_VERSION"), "\n").as_bytes());
                    super::sys_exit_group(0);
                }
                b"--list" => list = true,
                b"--library-path" => {
                    index += 1;
                    if index == argc {
                        fail(b"--library-path requires a path");
                    }
                    let pointer = unsafe { *argv.add(index) };
                    library_path = Some(unsafe {
                        core::slice::from_raw_parts(pointer, super::cstr_len(pointer))
                    });
                }
                b"--" => {
                    index += 1;
                    break;
                }
                _ if bytes.starts_with(b"--library-path=") => {
                    library_path = Some(&bytes[b"--library-path=".len()..]);
                }
                _ if bytes.starts_with(b"-") => fail(b"unrecognized loader option"),
                _ => break,
            }
            index += 1;
        }
        if index >= argc {
            fail(b"missing program name (use --help for usage)");
        }
        let program = unsafe { *argv.add(index) };
        let name = unsafe { core::slice::from_raw_parts(program, super::cstr_len(program)) };
        Self {
            program,
            name,
            library_path,
            list,
            skipped: index,
        }
    }

    /// Remove the loader/options from the pointer vector, keeping the kernel's
    /// original, grow-down stack and its 16-byte entry alignment. Copy forward:
    /// every destination precedes its source, and strings/random bytes above
    /// the vector are untouched. The final two words are AT_NULL and its value.
    pub(super) unsafe fn prepare_stack(
        &self,
        sp: *const usize,
        aux_end: *const usize,
        object: &super::LoadedObj,
        entry: usize,
    ) -> (usize, *const *const u8, *const *const u8) {
        let argc = unsafe { *sp } - self.skipped;
        let source = unsafe { sp.add(1 + self.skipped) };
        let count = unsafe { aux_end.offset_from(source) } as usize;
        let output = sp.cast_mut();
        for index in 0..count {
            unsafe { output.add(index + 1).write(source.add(index).read()) };
        }
        unsafe { output.write(argc) };
        let argv = unsafe { sp.add(1) }.cast::<*const u8>();
        let envp = unsafe { sp.add(argc + 2) }.cast::<*const u8>();
        let mut environment = envp;
        while !unsafe { *environment }.is_null() {
            environment = unsafe { environment.add(1) };
        }
        let mut aux = unsafe { environment.add(1) }.cast::<usize>().cast_mut();
        while unsafe { *aux } != super::AT_NULL {
            let replacement = match unsafe { *aux } {
                super::AT_PHDR => Some(object.phdr as usize),
                super::AT_PHENT => Some(size_of::<Elf64Phdr>()),
                super::AT_PHNUM => Some(object.phnum),
                // GNU direct invocation leaves AT_BASE at zero. Keep the real
                // interpreter base separately for relocation/debugger state.
                super::AT_BASE => Some(0),
                super::AT_ENTRY => Some(entry),
                31 => Some(self.program as usize), // AT_EXECFN
                _ => None,
            };
            if let Some(value) = replacement {
                unsafe { aux.add(1).write(value) };
            }
            aux = unsafe { aux.add(2) };
        }
        (argc, argv, envp)
    }
}

/// /proc/self/exe still names the interpreter in direct mode. Resolve the
/// already-open program descriptor for its $ORIGIN; if procfs is unavailable,
/// the original spelling is sufficient while dependency discovery keeps cwd.
pub(super) unsafe fn opened_path(fd: isize, name: &[u8]) -> super::SearchPath {
    let mut path = super::SearchPath {
        bytes: [0; super::MAX_PATH_BUF],
        len: 0,
    };
    let mut link = [0u8; 64];
    let prefix = b"/proc/self/fd/";
    link[..prefix.len()].copy_from_slice(prefix);
    let mut digits = [0u8; 20];
    let mut cursor = digits.len();
    let mut value = fd as usize;
    loop {
        cursor -= 1;
        digits[cursor] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let end = prefix.len() + digits.len() - cursor;
    link[prefix.len()..end].copy_from_slice(&digits[cursor..]);
    let len = unsafe {
        super::syscall4(
            super::sysnr::READLINKAT,
            super::AT_FDCWD as usize,
            link.as_ptr() as usize,
            path.bytes.as_mut_ptr() as usize,
            path.bytes.len(),
        )
    };
    if len > 0 && (len as usize) < path.bytes.len() {
        path.len = len as usize;
    } else {
        path.append(name)
            .unwrap_or_else(|| fail(b"program pathname is too long"));
    }
    path.bytes[path.len] = 0;
    path
}

/// --list performs discovery and version checks, but never invokes IFUNCs,
/// constructors, finalizers, or the executable's entrypoint.
pub(super) unsafe fn list(objects: &[super::LoadedObj]) -> ! {
    for object in objects.iter().skip(1) {
        stdout(b"\t");
        if object.name_len != 0 {
            stdout(unsafe { core::slice::from_raw_parts(object.needed_name, object.name_len) });
        }
        stdout(b" => ");
        let name = object.debug_name;
        if !name.is_null() && unsafe { *name } != 0 {
            stdout(unsafe { core::slice::from_raw_parts(name, super::cstr_len(name)) });
        } else {
            stdout(b"ld-frankenlibc.so");
        }
        stdout(b"\n");
    }
    super::sys_exit_group(0)
}

fn header_bias(header: &Elf64Ehdr, phdrs: &[Elf64Phdr], entry: usize) -> Option<usize> {
    let table = phdrs.as_ptr() as usize;
    if header.e_ident[..7] != *b"\x7fELF\x02\x01\x01"
        || !matches!(header.e_type, 2 | 3)
        || header.e_ehsize as usize != size_of::<Elf64Ehdr>()
        || header.e_phentsize as usize != size_of::<Elf64Phdr>()
        || header.e_phnum as usize != phdrs.len()
        || header.e_phoff < size_of::<Elf64Ehdr>() as u64
    {
        return None;
    }
    let bias = entry.checked_sub(header.e_entry as usize)?;
    if header.e_type == 2 && bias != 0 {
        return None;
    }
    // Validate the inferred bias against two independent kernel addresses.
    let maps_table = phdrs.iter().any(|p| {
        p.p_type == PT_LOAD
            && p.p_flags & PF_R != 0
            && header
                .e_phoff
                .checked_sub(p.p_offset)
                .is_some_and(|offset| {
                    offset
                        .checked_add(core::mem::size_of_val(phdrs) as u64)
                        .is_some_and(|end| end <= p.p_filesz && end <= p.p_memsz)
                        && bias
                            .checked_add(p.p_vaddr as usize)
                            .and_then(|start| start.checked_add(offset as usize))
                            == Some(table)
                })
    });
    let maps_entry = phdrs.iter().any(|p| {
        p.p_type == PT_LOAD
            && p.p_flags & PF_X != 0
            && header
                .e_entry
                .checked_sub(p.p_vaddr)
                .is_some_and(|offset| offset < p.p_memsz)
    });
    (maps_table && maps_entry).then_some(bias)
}

/// The supplied table and entry come from the live kernel startup vector.
pub(super) unsafe fn load_bias(phdrs: &[Elf64Phdr], entry: usize, page_size: usize) -> usize {
    let table = phdrs.as_ptr() as usize;
    if let Some(phdr) = phdrs.iter().find(|p| p.p_type == PT_PHDR) {
        return table
            .checked_sub(phdr.p_vaddr as usize)
            .unwrap_or_else(|| fail(b"invalid main PT_PHDR address"));
    }
    // Most linkers place both headers on the same readable mapped page.
    // Read only within that page; the ELF table's file offset is not fixed.
    let page = super::align_down(table, page_size);
    if table - page >= size_of::<Elf64Ehdr>() {
        let header = unsafe { (page as *const Elf64Ehdr).read_unaligned() };
        if let Some(bias) = header_bias(&header, phdrs, entry) {
            return bias;
        }
    }

    // The ELF header can occupy a different page or be absent from PT_LOAD.
    // /proc/self/exe still names the loaded file after rename or unlink.
    let fd = unsafe { super::sys_openat(c"/proc/self/exe".as_ptr().cast()) };
    if fd >= 0 {
        let mut header = MaybeUninit::<Elf64Ehdr>::uninit();
        let complete =
            unsafe { super::sys_read_all(fd, header.as_mut_ptr().cast(), size_of::<Elf64Ehdr>()) };
        unsafe { super::sys_close(fd) };
        if complete
            && let Some(bias) = header_bias(unsafe { header.assume_init_ref() }, phdrs, entry)
        {
            return bias;
        }
    }
    fail(b"cannot locate main ELF image")
}
