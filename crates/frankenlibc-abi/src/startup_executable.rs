//! ELF constructor and finalizer discovery for the process executable.

use crate::startup_helpers::{
    EXECUTABLE_ELF_HEADER_BYTES, MAX_STARTUP_SCAN, executable_load_bias_from_header,
};
use std::ffi::{c_char, c_int};
type InitFn = unsafe extern "C" fn(c_int, *mut *mut c_char, *mut *mut c_char);
type FiniFn = unsafe extern "C" fn();

#[derive(Clone, Copy)]
struct OwnedMain {
    bias: usize,
    phdr: usize,
    phnum: usize,
}

#[derive(Clone, Copy, Default)]
struct OwnedStartup {
    installed: bool,
    main: Option<OwnedMain>,
}

/// Only the private, object-local handoff identifies our startup loader. A
/// foreign loader's link_map prefix does not include the owned PHDR fields.
fn owned_startup() -> OwnedStartup {
    #[cfg(all(
        feature = "standalone",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    // SAFETY: only the owned interpreter installs this object-local getter;
    // a foreign loader leaves the slot empty.
    if let Some((_, head)) = unsafe { crate::glibc_internal_abi::owned_startup_map_provider() } {
        let main = if head.is_null() {
            None
        } else {
            // SAFETY: the installed getter publishes immutable, process-lifetime
            // owned records. The first record always describes the executable.
            let object = unsafe { &*head };
            Some(OwnedMain {
                bias: object.addr,
                phdr: object.phdr as usize,
                phnum: object.phnum,
            })
        };
        return OwnedStartup {
            installed: true,
            main,
        };
    }
    OwnedStartup::default()
}

impl OwnedMain {
    fn load_bias(
        self,
        phdr_addr: usize,
        phdrs: &[libc::Elf64_Phdr],
        entry: Option<usize>,
    ) -> Result<usize, ()> {
        if self.phdr != phdr_addr
            || self.phnum != phdrs.len()
            || phdr_addr == 0
            || !phdr_addr.is_multiple_of(std::mem::align_of::<libc::Elf64_Phdr>())
            || phdrs.is_empty()
            || phdrs.len() > MAX_STARTUP_SCAN
        {
            return Err(());
        }
        let mut has_load = false;
        let mut entry_mapped = entry.is_none();
        for segment in phdrs.iter().filter(|p| p.p_type == libc::PT_LOAD) {
            let start = self
                .bias
                .checked_add(usize::try_from(segment.p_vaddr).map_err(|_| ())?)
                .ok_or(())?;
            let memory_size = usize::try_from(segment.p_memsz).map_err(|_| ())?;
            let memory_end = start.checked_add(memory_size).ok_or(())?;
            let file_size = usize::try_from(segment.p_filesz).map_err(|_| ())?;
            usize::try_from(segment.p_offset)
                .map_err(|_| ())?
                .checked_add(file_size)
                .ok_or(())?;
            if file_size > memory_size
                || (segment.p_align > 1
                    && (!segment.p_align.is_power_of_two()
                        || !(self.bias as u64).is_multiple_of(segment.p_align)
                        || segment.p_vaddr % segment.p_align != segment.p_offset % segment.p_align))
            {
                return Err(());
            }
            has_load |= memory_size != 0;
            entry_mapped |= entry.is_some_and(|entry| {
                segment.p_flags & libc::PF_X != 0 && entry >= start && entry < memory_end
            });
        }
        // The owned loader may retain PHDRs in a separate read-only mapping
        // when the file omits them from PT_LOAD. Exact record identity, rather
        // than guessing a neighboring ELF header, authenticates that table.
        if has_load && entry_mapped {
            Ok(self.bias)
        } else {
            Err(())
        }
    }
}

fn owns_executable_preinit(
    phdrs: &[libc::Elf64_Phdr],
    interpreter_base: usize,
    owned: OwnedStartup,
) -> bool {
    !phdrs.iter().any(|p| p.p_type == libc::PT_INTERP)
        && interpreter_base == 0
        // An installed getter already establishes loader ownership, even
        // before its list is published. A fully static executable has no
        // dynamic tables for that loader, so its static CRT still owns init.
        && (!owned.installed || !phdrs.iter().any(|p| p.p_type == libc::PT_DYNAMIC))
}

/// Read only the executable's fixed ELF header. This fallback runs before its
/// constructors and must not initialize stdio, resolve host symbols, or allocate.
fn read_executable_elf_header() -> Result<[u8; EXECUTABLE_ELF_HEADER_BYTES], ()> {
    use frankenlibc_core::syscall;

    let fd = loop {
        // SAFETY: the pathname is static and NUL-terminated.
        match unsafe {
            syscall::sys_openat(
                libc::AT_FDCWD,
                c"/proc/self/exe".as_ptr().cast(),
                libc::O_RDONLY | libc::O_CLOEXEC,
                0,
            )
        } {
            Ok(fd) => break fd,
            Err(libc::EINTR) => continue,
            Err(_) => return Err(()),
        }
    };
    let result = (|| {
        let mut header = [0u8; EXECUTABLE_ELF_HEADER_BYTES];
        let mut filled = 0;
        while filled < header.len() {
            let remaining = &mut header[filled..];
            // SAFETY: the private descriptor writes only into the remaining
            // portion of this live stack buffer.
            match unsafe { syscall::sys_read(fd, remaining.as_mut_ptr(), remaining.len()) } {
                Ok(0) => return Err(()),
                Ok(count) => filled += count,
                Err(libc::EINTR) => continue,
                Err(_) => return Err(()),
            }
        }
        Ok(header)
    })();
    // Linux closes the descriptor even when close reports EINTR; do not retry.
    let _ = syscall::sys_close(fd);
    result
}

/// Resolve the main executable's load bias from its startup headers.
/// Constructor dispatch and native TLS destructor ownership must admit the
/// same executable classes, including fixed executables and static PIEs without PT_PHDR.
/// Prefer the owned loader's exact main record; the unowned fallback uses raw
/// I/O only and never enters the host loader.
pub(crate) fn executable_load_bias(
    phdr_addr: usize,
    phdrs: &[libc::Elf64_Phdr],
    entry: Option<usize>,
) -> Result<usize, ()> {
    executable_load_bias_with_owner(phdr_addr, phdrs, entry, owned_startup())
}

fn executable_load_bias_with_owner(
    phdr_addr: usize,
    phdrs: &[libc::Elf64_Phdr],
    entry: Option<usize>,
    owned: OwnedStartup,
) -> Result<usize, ()> {
    if let Some(main) = owned.main {
        return main.load_bias(phdr_addr, phdrs, entry);
    }
    if let Some(header) = phdrs.iter().find(|header| header.p_type == libc::PT_PHDR) {
        // PT_PHDR supplies the link-time address for both PIE and ET_EXEC.
        phdr_addr
            .checked_sub(usize::try_from(header.p_vaddr).map_err(|_| ())?)
            .ok_or(())
    } else {
        // /proc/self/exe names the interpreter during direct invocation.
        // Do not substitute that unrelated header while its map is pending.
        if owned.installed {
            return Err(());
        }
        // Static PIEs commonly omit PT_PHDR. Match the executable file
        // header to the kernel's relocated program headers and entry point.
        let header = read_executable_elf_header()?;
        executable_load_bias_from_header(&header, phdr_addr, phdrs, entry.ok_or(())?)
    }
}

/// A static executable has no loader to run its executable's finalizers. Its
/// relocated callback table stays mapped for the process lifetime, including
/// after the initial thread exits. No pointer into its startup stack is kept.
pub(crate) struct ExecutableFini {
    entries: CallbackSlots,
    fini: usize,
}

impl ExecutableFini {
    /// SAFETY: the validated executable and its relocated table remain live.
    pub(crate) unsafe fn run(&self) {
        for slot in self.entries.clone().rev() {
            let address = unsafe { std::ptr::read_unaligned(slot as *const usize) };
            if address != 0 && address != usize::MAX {
                let callback: FiniFn = unsafe { std::mem::transmute(address) };
                unsafe { callback() };
            }
        }
        if self.fini != 0 {
            let callback: FiniFn = unsafe { std::mem::transmute(self.fini) };
            unsafe { callback() };
        }
    }
}

type CallbackSlots = std::iter::StepBy<std::ops::Range<usize>>;

/// Each slot is a relocated SysV function pointer. In a static PIE a stale
/// link-time value is not callable, so the dynamic walker checks each target
/// against the executable's loaded segments before invoking it.
unsafe fn run_initializers(
    entries: CallbackSlots,
    argc: c_int,
    argv: *mut *mut c_char,
    envp: *mut *mut c_char,
    callable: impl Fn(usize) -> bool,
) -> Result<(), ()> {
    for slot in entries {
        // SAFETY: the caller supplied a complete readable callback table.
        let address = unsafe { std::ptr::read_unaligned(slot as *const usize) };
        if address == 0 || address == usize::MAX {
            continue;
        }
        if !callable(address) {
            return Err(());
        }
        let callback: InitFn = unsafe { std::mem::transmute(address) };
        unsafe { callback(argc, argv, envp) };
    }
    Ok(())
}

/// Traditional static executables have no dynamic segment. The static linker
/// supplies these hidden array boundaries and crti supplies the optional
/// _init/_fini hooks. Weak references also allow a custom CRT or linker
/// script to omit an empty table or either hook.
unsafe fn call_static_linker_init(
    argc: c_int,
    argv: *mut *mut c_char,
    envp: *mut *mut c_char,
    register_fini: Option<impl FnOnce(ExecutableFini) -> Result<(), ()>>,
) -> Result<(), ()> {
    unsafe extern "C" {
        #[linkage = "extern_weak"]
        static __preinit_array_start: *const usize;
        #[linkage = "extern_weak"]
        static __preinit_array_end: *const usize;
        #[linkage = "extern_weak"]
        static __init_array_start: *const usize;
        #[linkage = "extern_weak"]
        static __init_array_end: *const usize;
        #[linkage = "extern_weak"]
        static __fini_array_start: *const usize;
        #[linkage = "extern_weak"]
        static __fini_array_end: *const usize;
        #[linkage = "extern_weak"]
        static _init: *const ();
        #[linkage = "extern_weak"]
        static _fini: *const ();
    }

    fn slots(start: *const usize, end: *const usize) -> Result<CallbackSlots, ()> {
        let (first, limit) = (start as usize, end as usize);
        let width = std::mem::size_of::<usize>();
        if start.is_null() != end.is_null()
            || limit < first
            || !first.is_multiple_of(width)
            || !limit.is_multiple_of(width)
        {
            return Err(());
        }
        Ok((first..limit).step_by(width))
    }
    // SAFETY: extern_weak gives the linker's address (null when absent).
    // No process-memory scan or filesystem lookup is needed for this image.
    let preinit = unsafe { slots(__preinit_array_start, __preinit_array_end)? };
    let init = unsafe { slots(__init_array_start, __init_array_end)? };
    if let Some(register) = register_fini {
        let entries = unsafe { slots(__fini_array_start, __fini_array_end)? };
        let fini = unsafe { _fini as usize };
        if fini != 0 || entries.len() != 0 {
            register(ExecutableFini { entries, fini })?;
        }
    }
    // These entries are resolved by the final static link, as is _init.
    unsafe { run_initializers(preinit, argc, argv, envp, |_| true)? };
    let hook = unsafe { _init };
    if !hook.is_null() {
        let callback: InitFn = unsafe { std::mem::transmute(hook) };
        unsafe { callback(argc, argv, envp) };
    }
    unsafe { run_initializers(init, argc, argv, envp, |_| true) }
}

/// Invoke the main ELF64 executable's constructors after relocation and runtime
/// bootstrap. With an ELF interpreter, its startup has already handled DSO
/// constructors and the executable's preinit array. Without one, this pass
/// owns preinitialization too. Callback pointers must already be relocated.
///
/// SAFETY: `auxv` is the real initial vector supplied by the kernel or the
/// owned interpreter, not a phase-0 fixture.
/// Its program headers describe the still-mapped main executable. The caller
/// invokes this once, only when no legacy csu init callback was supplied.
#[cfg(not(test))] // Only startup_abi receives the real initial vector.
pub(crate) unsafe fn call_executable_init(
    auxv: &[(usize, usize)],
    argc: c_int,
    argv: *mut *mut c_char,
    envp: *mut *mut c_char,
    register_fini: Option<impl FnOnce(ExecutableFini) -> Result<(), ()>>,
) -> Result<(), ()> {
    // SAFETY: this forwards the caller's live startup vectors and mappings.
    unsafe {
        call_executable_init_with_owner(auxv, argc, argv, envp, register_fini, owned_startup())
    }
}

unsafe fn call_executable_init_with_owner(
    auxv: &[(usize, usize)],
    argc: c_int,
    argv: *mut *mut c_char,
    envp: *mut *mut c_char,
    register_fini: Option<impl FnOnce(ExecutableFini) -> Result<(), ()>>,
    owned: OwnedStartup,
) -> Result<(), ()> {
    let aux = |key| auxv.iter().find(|&&(k, _)| k == key).map(|&(_, v)| v);
    let phdr_addr = aux(libc::AT_PHDR as usize).ok_or(())?;
    let phnum = aux(libc::AT_PHNUM as usize).ok_or(())?;
    let phent = aux(libc::AT_PHENT as usize).ok_or(())?;
    if std::mem::size_of::<usize>() != 8
        || phent != std::mem::size_of::<libc::Elf64_Phdr>()
        || phdr_addr == 0
        || !phdr_addr.is_multiple_of(std::mem::align_of::<libc::Elf64_Phdr>())
        || phnum == 0
        || phnum > MAX_STARTUP_SCAN
    {
        return Err(());
    }
    // SAFETY: AT_PHDR/PHNUM come from the real startup auxv; the entry layout and
    // bounded length were checked above. The loader keeps these headers mapped.
    let phdrs = unsafe { std::slice::from_raw_parts(phdr_addr as *const libc::Elf64_Phdr, phnum) };
    let owns_preinit =
        owns_executable_preinit(phdrs, aux(libc::AT_BASE as usize).unwrap_or(0), owned);
    let Some(dynamic) = phdrs.iter().find(|p| p.p_type == libc::PT_DYNAMIC) else {
        if owns_preinit {
            // SAFETY: without an interpreter or dynamic segment, the ABI was
            // statically linked into the process executable whose tables it uses.
            return unsafe { call_static_linker_init(argc, argv, envp, register_fini) };
        }
        return Ok(());
    };
    let bias =
        executable_load_bias_with_owner(phdr_addr, phdrs, aux(libc::AT_ENTRY as usize), owned)?;
    let mapped = |addr: usize, len: usize, flags: u32| {
        let Some(end) = addr.checked_add(len) else {
            return false;
        };
        phdrs.iter().any(|p| {
            if p.p_type != libc::PT_LOAD || p.p_flags & flags != flags {
                return false;
            }
            let Some(start) = bias.checked_add(p.p_vaddr as usize) else {
                return false;
            };
            let Some(limit) = start.checked_add(p.p_memsz as usize) else {
                return false;
            };
            addr >= start && end <= limit
        })
    };
    let dynamic_addr = bias.checked_add(dynamic.p_vaddr as usize).ok_or(())?;
    let dynamic_len = dynamic.p_memsz as usize;
    if !mapped(dynamic_addr, dynamic_len, libc::PF_R) {
        return Err(());
    }
    let mut preinit = 0usize;
    let mut preinit_bytes = 0usize;
    let mut init = 0usize;
    let mut array = 0usize;
    let mut array_bytes = 0usize;
    let mut fini = 0usize;
    let mut fini_array = 0usize;
    let mut fini_bytes = 0usize;
    let mut terminated = false;
    for offset in (0..dynamic_len / 16).map(|i| i * 16) {
        // SAFETY: each complete ELF64 dynamic entry lies in the checked readable
        // PT_DYNAMIC range. Unaligned reads do not impose extra ELF alignment.
        let [tag, value] =
            unsafe { std::ptr::read_unaligned((dynamic_addr + offset) as *const [u64; 2]) };
        match tag {
            0 => {
                terminated = true;
                break;
            }
            12 => init = value as usize,                    // DT_INIT
            13 => fini = value as usize,                    // DT_FINI
            26 => fini_array = value as usize,              // DT_FINI_ARRAY
            28 => fini_bytes = value as usize,              // DT_FINI_ARRAYSZ
            25 => array = value as usize,                   // DT_INIT_ARRAY
            27 => array_bytes = value as usize,             // DT_INIT_ARRAYSZ
            32 if owns_preinit => preinit = value as usize, // DT_PREINIT_ARRAY
            33 if owns_preinit => preinit_bytes = value as usize, // DT_PREINIT_ARRAYSZ
            _ => {}
        }
    }
    if !terminated {
        return Err(());
    }
    let init_addr = if init == 0 {
        0
    } else {
        bias.checked_add(init).ok_or(())?
    };
    if init_addr != 0 && !mapped(init_addr, 1, libc::PF_X) {
        return Err(());
    }
    let array_range = |address: usize, bytes: usize| -> Result<_, ()> {
        if !bytes.is_multiple_of(std::mem::size_of::<usize>()) {
            return Err(());
        }
        let start = bias.checked_add(address).ok_or(())?;
        if bytes != 0 && (address == 0 || !mapped(start, bytes, libc::PF_R)) {
            return Err(());
        }
        Ok((start..start.checked_add(bytes).ok_or(())?).step_by(std::mem::size_of::<usize>()))
    };
    let preinit_entries = array_range(preinit, preinit_bytes)?;
    let init_entries = array_range(array, array_bytes)?;
    if owns_preinit && let Some(register) = register_fini {
        let entries = array_range(fini_array, fini_bytes)?;
        let fini_addr = if fini == 0 {
            0
        } else {
            bias.checked_add(fini).ok_or(())?
        };
        if fini_addr != 0 && !mapped(fini_addr, 1, libc::PF_X) {
            return Err(());
        }
        for slot in entries.clone() {
            // SAFETY: array_range checked the complete readable table.
            let address = unsafe { std::ptr::read_unaligned(slot as *const usize) };
            if address != 0 && address != usize::MAX && !mapped(address, 1, libc::PF_X) {
                return Err(());
            }
        }
        if fini_addr != 0 || entries.len() != 0 {
            register(ExecutableFini {
                entries,
                fini: fini_addr,
            })?;
        }
    }
    let run_entries = |entries| unsafe {
        run_initializers(entries, argc, argv, envp, |address| {
            !owns_preinit || mapped(address, 1, libc::PF_X)
        })
    };
    run_entries(preinit_entries)?;
    if init_addr != 0 {
        // SAFETY: DT_INIT names executable code in this loaded image. The SysV
        // startup convention supplies argc/argv/envp, also accepted by void hooks.
        let callback: InitFn = unsafe { std::mem::transmute(init_addr) };
        unsafe { callback(argc, argv, envp) };
    }
    run_entries(init_entries)?;
    Ok(())
}

#[cfg(test)]
mod executable_init_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn executable_constructor_and_finalizer_ownership() {
        static FINI_TRACE: AtomicUsize = AtomicUsize::new(0);
        fn record_fini(digit: usize) {
            let trace = FINI_TRACE.load(Ordering::Relaxed);
            FINI_TRACE.store(trace * 10 + digit, Ordering::Relaxed);
        }
        unsafe extern "C" fn fini_first() {
            record_fini(1);
        }
        unsafe extern "C" fn fini_second() {
            record_fini(2);
        }
        unsafe extern "C" fn fini_hook() {
            record_fini(3);
        }
        // Pass the trace through the C vectors to exercise the callback ABI.
        unsafe fn record(argv: *mut *mut c_char, digit: u8) {
            let value = unsafe { (*argv).cast::<u8>() };
            unsafe { *value = *value * 10 + digit };
        }
        unsafe extern "C" fn preinit(_: c_int, argv: *mut *mut c_char, _: *mut *mut c_char) {
            unsafe { record(argv, 1) };
        }
        unsafe extern "C" fn init(_: c_int, argv: *mut *mut c_char, _: *mut *mut c_char) {
            unsafe { record(argv, 2) };
        }
        unsafe extern "C" fn constructor(_: c_int, argv: *mut *mut c_char, _: *mut *mut c_char) {
            unsafe { record(argv, 3) };
        }

        let preinit_array = [preinit as *const () as usize];
        let init_array = [constructor as *const () as usize];
        let fini_array = [
            fini_first as *const () as usize,
            fini_second as *const () as usize,
        ];
        let dynamic = [
            [32usize, preinit_array.as_ptr() as usize],
            [33, std::mem::size_of_val(&preinit_array)],
            [12, init as *const () as usize],
            [25, init_array.as_ptr() as usize],
            [27, std::mem::size_of_val(&init_array)],
            [13, fini_hook as *const () as usize],
            [26, fini_array.as_ptr() as usize],
            [28, std::mem::size_of_val(&fini_array)],
            [0, 0],
        ];
        // Model the validated mappings with one data range and one code range.
        let data_start = (dynamic.as_ptr() as usize)
            .min(preinit_array.as_ptr() as usize)
            .min(init_array.as_ptr() as usize)
            .min(fini_array.as_ptr() as usize);
        let data_end = (dynamic.as_ptr() as usize + std::mem::size_of_val(&dynamic))
            .max(preinit_array.as_ptr() as usize + std::mem::size_of_val(&preinit_array))
            .max(init_array.as_ptr() as usize + std::mem::size_of_val(&init_array))
            .max(fini_array.as_ptr() as usize + std::mem::size_of_val(&fini_array));
        let code = [
            preinit_array[0],
            dynamic[2][1],
            init_array[0],
            fini_array[0],
            fini_array[1],
            fini_hook as *const () as usize,
        ];
        let (code_start, code_end) = (*code.iter().min().unwrap(), *code.iter().max().unwrap());
        // SAFETY: the ELF C integer fields all admit zero (PT_NULL).
        let mut headers: [libc::Elf64_Phdr; 5] = unsafe { std::mem::zeroed() };
        headers[0].p_type = libc::PT_PHDR;
        headers[0].p_vaddr = headers.as_ptr() as u64;
        headers[1].p_type = libc::PT_LOAD;
        headers[1].p_flags = libc::PF_R;
        headers[1].p_vaddr = data_start as u64;
        headers[1].p_memsz = (data_end - data_start) as u64;
        headers[2].p_type = libc::PT_LOAD;
        headers[2].p_flags = libc::PF_X;
        headers[2].p_vaddr = code_start as u64;
        headers[2].p_memsz = (code_end - code_start + 1) as u64;
        headers[3].p_type = libc::PT_DYNAMIC;
        headers[3].p_vaddr = dynamic.as_ptr() as u64;
        headers[3].p_memsz = std::mem::size_of_val(&dynamic) as u64;

        let absent = OwnedStartup::default();
        let pending = OwnedStartup {
            installed: true,
            main: None,
        };
        let ready = OwnedStartup {
            installed: true,
            main: Some(OwnedMain {
                bias: 0,
                phdr: headers.as_ptr() as usize,
                phnum: headers.len(),
            }),
        };
        for (
            phdr_type,
            segment_type,
            interpreter_base,
            owned,
            provide_fini,
            expected,
            expected_fini,
        ) in [
            (libc::PT_PHDR, libc::PT_NULL, 0, absent, true, 123, 213),
            (libc::PT_PHDR, libc::PT_INTERP, 0, absent, true, 23, 0),
            (libc::PT_PHDR, libc::PT_NULL, 0x7000, absent, true, 23, 0),
            (libc::PT_PHDR, libc::PT_NULL, 0, absent, false, 123, 0),
            // Direct invocation has neither PT_INTERP nor a nonzero AT_BASE.
            // The installed loader still owns preinit/fini, even while its
            // startup map is pending; the CRT must run ordinary init exactly once.
            (libc::PT_PHDR, libc::PT_NULL, 0, pending, true, 23, 0),
            (libc::PT_PHDR, libc::PT_NULL, 0, ready, true, 23, 0),
            // The owned record must also supply the bias when PT_PHDR is absent.
            (libc::PT_NULL, libc::PT_NULL, 0, ready, true, 23, 0),
        ] {
            headers[0].p_type = phdr_type;
            headers[4].p_type = segment_type;
            let auxv = [
                (libc::AT_PHDR as usize, headers.as_ptr() as usize),
                (
                    libc::AT_PHENT as usize,
                    std::mem::size_of::<libc::Elf64_Phdr>(),
                ),
                (libc::AT_PHNUM as usize, headers.len()),
                (libc::AT_BASE as usize, interpreter_base),
            ];
            let mut trace = [0u8; 2];
            let mut argv = [trace.as_mut_ptr().cast(), std::ptr::null_mut()];
            let mut envp = [std::ptr::null_mut()];
            let mut registered = None;
            let trace_ptr = trace.as_mut_ptr();
            let register = |table| {
                assert_eq!(unsafe { *trace_ptr }, 0, "a preinitializer can call exit");
                registered = Some(table);
                Ok(())
            };
            // SAFETY: every described object and callback outlives initialization and finalization.
            unsafe {
                call_executable_init_with_owner(
                    &auxv,
                    1,
                    argv.as_mut_ptr(),
                    envp.as_mut_ptr(),
                    provide_fini.then_some(register),
                    owned,
                )
            }
            .expect("valid callback tables");
            assert_eq!(trace[0], expected);
            FINI_TRACE.store(0, Ordering::Relaxed);
            if let Some(table) = registered {
                unsafe { table.run() };
            }
            assert_eq!(FINI_TRACE.load(Ordering::Relaxed), expected_fini);
        }
    }

    fn owned_headers() -> [libc::Elf64_Phdr; 2] {
        [
            libc::Elf64_Phdr {
                p_type: libc::PT_LOAD,
                p_flags: libc::PF_R,
                p_offset: 0,
                p_vaddr: 0x400000,
                p_paddr: 0,
                p_filesz: 0x1000,
                p_memsz: 0x1000,
                p_align: 0x1000,
            },
            libc::Elf64_Phdr {
                p_type: libc::PT_LOAD,
                p_flags: libc::PF_R | libc::PF_X,
                p_offset: 0x1000,
                p_vaddr: 0x401000,
                p_paddr: 0,
                p_filesz: 0x1000,
                p_memsz: 0x2000,
                p_align: 0x1000,
            },
        ]
    }

    #[test]
    fn interpreter_load_bias_uses_relocated_phdr_without_underflow() {
        let mut headers = owned_headers();
        headers[0].p_type = libc::PT_PHDR;
        headers[0].p_vaddr = 0x40;
        assert_eq!(executable_load_bias(0x700040, &headers, None), Ok(0x700000));
        assert_eq!(executable_load_bias(0x40, &headers, None), Ok(0));
        assert_eq!(executable_load_bias(0x38, &headers, None), Err(()));
    }

    #[test]
    fn owned_direct_image_without_phdr_uses_target_bias() {
        let headers = owned_headers();
        for bias in [0, 0x70000000] {
            // A loader can retain an otherwise unmapped header table in a
            // separate mapping. Both placements identify this same target.
            for table in [bias + 0x400080, 0x20000080] {
                let owned = OwnedStartup {
                    installed: true,
                    main: Some(OwnedMain {
                        bias,
                        phdr: table,
                        phnum: headers.len(),
                    }),
                };
                assert_eq!(
                    executable_load_bias_with_owner(table, &headers, Some(bias + 0x401080), owned,),
                    Ok(bias),
                    "fixed and relocated targets must not read the test runner's /proc/self/exe",
                );
            }
        }
        let pending = OwnedStartup {
            installed: true,
            main: None,
        };
        assert_eq!(
            executable_load_bias_with_owner(0x400080, &headers, Some(0x401080), pending),
            Err(()),
            "an unpublished owned map cannot authorize the interpreter's file header",
        );
    }

    #[test]
    fn owned_direct_image_rejects_mismatched_records_and_invalid_loads() {
        let table = 0x70400080;
        let entry = 0x70401080;
        for case in 0..8 {
            let mut headers = owned_headers();
            let mut main = OwnedMain {
                bias: 0x70000000,
                phdr: table,
                phnum: headers.len(),
            };
            match case {
                0 => main.phdr += 8,
                1 => main.phnum -= 1,
                2 => main.bias += 1,
                3 => headers[0].p_memsz = headers[0].p_filesz - 1,
                4 => headers[0].p_vaddr = u64::MAX - 0x7ff,
                5 => headers[0].p_offset = u64::MAX - 0x7ff,
                6 => headers[0].p_align = 3,
                7 => headers[1].p_flags = libc::PF_R,
                _ => unreachable!(),
            }
            assert_eq!(
                executable_load_bias_with_owner(
                    table,
                    &headers,
                    Some(entry),
                    OwnedStartup {
                        installed: true,
                        main: Some(main),
                    },
                ),
                Err(()),
                "accepted invalid owned image case {case}",
            );
        }
    }

    #[test]
    fn direct_fully_static_image_keeps_static_linker_initialization() {
        let mut headers = owned_headers();
        for main in [
            None,
            Some(OwnedMain {
                bias: 0,
                phdr: headers.as_ptr() as usize,
                phnum: headers.len(),
            }),
        ] {
            let owned = OwnedStartup {
                installed: true,
                main,
            };
            // No DT_* arrays exist here for the loader to discover. Do not
            // invoke the unit-test executable's real static linker callbacks.
            assert!(owns_executable_preinit(&headers, 0, owned));
            headers[1].p_type = libc::PT_DYNAMIC;
            assert!(!owns_executable_preinit(&headers, 0, owned));
            headers[1].p_type = libc::PT_LOAD;
        }
    }
}
