//! ELF constructor and finalizer discovery for the process executable.

use crate::startup_helpers::{
    EXECUTABLE_ELF_HEADER_BYTES, MAX_STARTUP_SCAN, executable_load_bias_from_header,
};
use std::ffi::{c_char, c_int};
type InitFn = unsafe extern "C" fn(c_int, *mut *mut c_char, *mut *mut c_char);
type FiniFn = unsafe extern "C" fn();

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

/// Resolve the main executable's load bias from its kernel-supplied headers.
/// Constructor dispatch and native TLS destructor ownership must admit the
/// same executable classes, including fixed executables and static PIEs without PT_PHDR.
/// This fallback uses raw I/O only and never enters the host loader.
pub(crate) fn executable_load_bias(
    phdr_addr: usize,
    phdrs: &[libc::Elf64_Phdr],
    entry: Option<usize>,
) -> Result<usize, ()> {
    if let Some(header) = phdrs.iter().find(|header| header.p_type == libc::PT_PHDR) {
        // PT_PHDR supplies the link-time address for both PIE and ET_EXEC.
        phdr_addr
            .checked_sub(usize::try_from(header.p_vaddr).map_err(|_| ())?)
            .ok_or(())
    } else {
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
/// SAFETY: `auxv` is the real kernel startup vector, not a phase-0 fixture.
/// Its program headers describe the still-mapped main executable. The caller
/// invokes this once, only when no legacy csu init callback was supplied.
pub(crate) unsafe fn call_executable_init(
    auxv: &[(usize, usize)],
    argc: c_int,
    argv: *mut *mut c_char,
    envp: *mut *mut c_char,
    register_fini: Option<impl FnOnce(ExecutableFini) -> Result<(), ()>>,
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
    // SAFETY: AT_PHDR/PHNUM come from the real kernel auxv; the entry layout and
    // bounded length were checked above. The loader keeps these headers mapped.
    let phdrs = unsafe { std::slice::from_raw_parts(phdr_addr as *const libc::Elf64_Phdr, phnum) };
    let owns_preinit = !phdrs.iter().any(|p| p.p_type == libc::PT_INTERP)
        && aux(libc::AT_BASE as usize).unwrap_or(0) == 0;
    let Some(dynamic) = phdrs.iter().find(|p| p.p_type == libc::PT_DYNAMIC) else {
        if owns_preinit {
            // SAFETY: without an interpreter or dynamic segment, the ABI was
            // statically linked into the process executable whose tables it uses.
            return unsafe { call_static_linker_init(argc, argv, envp, register_fini) };
        }
        return Ok(());
    };
    let bias = executable_load_bias(phdr_addr, phdrs, aux(libc::AT_ENTRY as usize))?;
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
    fn static_image_owns_preinit_and_reverse_finalization() {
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

        for (segment_type, interpreter_base, provide_fini, expected, expected_fini) in [
            (libc::PT_NULL, 0, true, 123, 213),
            (libc::PT_INTERP, 0, true, 23, 0),
            (libc::PT_NULL, 0x7000, true, 23, 0),
            (libc::PT_NULL, 0, false, 123, 0),
        ] {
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
                call_executable_init(
                    &auxv,
                    1,
                    argv.as_mut_ptr(),
                    envp.as_mut_ptr(),
                    provide_fini.then_some(register),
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
}
