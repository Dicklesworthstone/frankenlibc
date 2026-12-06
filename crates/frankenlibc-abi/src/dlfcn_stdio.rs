//! Buffered stream frontends for the native loader.
//!
//! FILE pointers returned by a native fopen/fdopen must be consumed through
//! the same ABI stream registry, including functions obtained with dlsym.
//! Bind the existing implementations rather than importing a host FILE ABI
//! or adding a second stream registry. Native preemption is handled by the
//! caller before this runtime fallback; backend/mode policy is unchanged.

use crate::{
    glibc_internal_abi as internal, io_internal_abi as libio, isoc_abi as isoc, stdio_abi as stdio,
    stdlib_abi as stdlib, wchar_abi as wide,
};

pub(super) fn address(name: &str, version: Option<&str>) -> Option<u64> {
    let baseline = if cfg!(target_arch = "aarch64") {
        "GLIBC_2.17"
    } else {
        "GLIBC_2.2.5"
    };
    // `_IO_vfscanf` is a compat-only legacy export (`@GLIBC_2.2.5` / `@GLIBC_2.17`
    // with no default `@@` entry): unversioned `dlsym` returns NULL.
    if name == "_IO_vfscanf" {
        return (version == Some(baseline))
            .then_some(libio::_IO_vfscanf as *const () as usize as u64);
    }
    let introduced = match name {
        // The existing frontend implements the post-2.22 contract, including
        // zero-sized streams. Do not alias the incompatible old fmemopen ABI.
        "fmemopen" => "GLIBC_2.22",
        // C headers redirect scanf calls to these names. The C99 namespace
        // predates AArch64's baseline, while C23 postdates both baselines.
        "__isoc99_scanf" | "__isoc99_fscanf" | "__isoc99_sscanf" | "__isoc99_vscanf"
        | "__isoc99_vfscanf" | "__isoc99_vsscanf" | "__isoc99_wscanf" | "__isoc99_fwscanf"
        | "__isoc99_swscanf" | "__isoc99_vwscanf" | "__isoc99_vfwscanf" | "__isoc99_vswscanf"
            if cfg!(target_arch = "x86_64") =>
        {
            "GLIBC_2.7"
        }
        "__isoc23_scanf" | "__isoc23_fscanf" | "__isoc23_sscanf" | "__isoc23_vscanf"
        | "__isoc23_vfscanf" | "__isoc23_vsscanf" | "__isoc23_wscanf" | "__isoc23_fwscanf"
        | "__isoc23_swscanf" | "__isoc23_vwscanf" | "__isoc23_vfwscanf" | "__isoc23_vswscanf" => {
            "GLIBC_2.38"
        }
        // GNU introduced wide memory streams in GLIBC_2.4 (fortified wide `_chk`
        // entries live canonically in `dlfcn_fortify.rs`).
        "open_wmemstream" if cfg!(target_arch = "x86_64") => "GLIBC_2.4",
        _ => baseline,
    };
    if version.is_some_and(|version| version != introduced) {
        return None;
    }
    // Preserve each frontend's actual ABI (including C-unwind) by taking its
    // address directly. Do not fabricate a signature-erasing call wrapper.
    let function = match name {
        "fopen" => stdio::fopen as *const (),
        "fopen64" => stdio::fopen64 as *const (),
        "fdopen" => stdio::fdopen as *const (),
        "freopen" => stdio::freopen as *const (),
        "freopen64" => stdio::freopen64 as *const (),
        "fclose" => stdio::fclose as *const (),
        "fread" => stdio::fread as *const (),
        "fwrite" => stdio::fwrite as *const (),
        "fgetc" => stdio::fgetc as *const (),
        "fputc" => stdio::fputc as *const (),
        "fgets" => stdio::fgets as *const (),
        "fputs" => stdio::fputs as *const (),
        "ungetc" => stdio::ungetc as *const (),
        "fseek" => stdio::fseek as *const (),
        "ftell" => stdio::ftell as *const (),
        "fseeko" => stdio::fseeko as *const (),
        "ftello" => stdio::ftello as *const (),
        "fseeko64" => stdio::fseeko64 as *const (),
        "ftello64" => stdio::ftello64 as *const (),
        "fgetpos" => stdio::fgetpos as *const (),
        "fsetpos" => stdio::fsetpos as *const (),
        "fgetpos64" => stdio::fgetpos64 as *const (),
        "fsetpos64" => stdio::fsetpos64 as *const (),
        "rewind" => stdio::rewind as *const (),
        "feof" => stdio::feof as *const (),
        "ferror" => stdio::ferror as *const (),
        "clearerr" => stdio::clearerr as *const (),
        "fflush" => stdio::fflush as *const (),
        "setbuf" => stdio::setbuf as *const (),
        "setvbuf" => stdio::setvbuf as *const (),
        "fileno" => stdio::fileno as *const (),
        "flockfile" => stdio::flockfile as *const (),
        "ftrylockfile" => stdio::ftrylockfile as *const (),
        "funlockfile" => stdio::funlockfile as *const (),
        // Stream producers and aliases must stay in the same FILE ownership
        // domain as fclose/read/write, including callback-backed streams.
        "fopencookie" => stdio::fopencookie as *const (),
        "tmpfile" => stdio::tmpfile as *const (),
        "tmpfile64" => stdio::tmpfile64 as *const (),
        "popen" => stdio::popen as *const (),
        "pclose" => stdio::pclose as *const (),
        "getc" => stdio::getc as *const (),
        "putc" => stdio::putc as *const (),
        "getchar" => stdio::getchar as *const (),
        "putchar" => stdio::putchar as *const (),
        "getc_unlocked" => stdio::getc_unlocked as *const (),
        "putc_unlocked" => stdio::putc_unlocked as *const (),
        // Optimized GNU headers access the FILE windows directly and import
        // only these helpers on refill/overflow. They must use the same
        // registry as ordinary stdio and the stdio_ext.h operations below.
        "__uflow" => internal::__uflow as *const (),
        "__underflow" => internal::__underflow as *const (),
        "__overflow" => internal::__overflow as *const (),
        "__fbufsize" => internal::__fbufsize as *const (),
        "__freading" => internal::__freading as *const (),
        "__fwriting" => internal::__fwriting as *const (),
        "__freadable" => internal::__freadable as *const (),
        "__fwritable" => internal::__fwritable as *const (),
        "__flbf" => internal::__flbf as *const (),
        "__fpurge" => internal::__fpurge as *const (),
        "__fpending" => internal::__fpending as *const (),
        "_flushlbf" => internal::_flushlbf as *const (),
        "__fsetlocking" => internal::__fsetlocking as *const (),
        "fgetc_unlocked" => stdio::fgetc_unlocked as *const (),
        "fputc_unlocked" => stdio::fputc_unlocked as *const (),
        "getchar_unlocked" => stdio::getchar_unlocked as *const (),
        "putchar_unlocked" => stdio::putchar_unlocked as *const (),
        "fread_unlocked" => stdio::fread_unlocked as *const (),
        "fwrite_unlocked" => stdio::fwrite_unlocked as *const (),
        "fgets_unlocked" => stdio::fgets_unlocked as *const (),
        "fputs_unlocked" => stdio::fputs_unlocked as *const (),
        "fflush_unlocked" => stdio::fflush_unlocked as *const (),
        "feof_unlocked" => stdio::feof_unlocked as *const (),
        "ferror_unlocked" => stdio::ferror_unlocked as *const (),
        "clearerr_unlocked" => stdio::clearerr_unlocked as *const (),
        "fileno_unlocked" => stdio::fileno_unlocked as *const (),
        "fmemopen" => stdio::fmemopen as *const (),
        "open_memstream" => stdio::open_memstream as *const (),
        "getline" => stdio::getline as *const (),
        "getdelim" | "__getdelim" => stdio::getdelim as *const (),
        "printf" => stdio::printf as *const (),
        "vprintf" => stdio::vprintf as *const (),
        "fprintf" => stdio::fprintf as *const (),
        "vfprintf" => stdio::vfprintf as *const (),
        "snprintf" => stdio::snprintf as *const (),
        "vsnprintf" => stdio::vsnprintf as *const (),
        "sprintf" => stdio::sprintf as *const (),
        "vsprintf" => stdio::vsprintf as *const (),
        "asprintf" => stdio::asprintf as *const (),
        "vasprintf" => stdio::vasprintf as *const (),
        "scanf" => stdio::scanf as *const (),
        "fscanf" => stdio::fscanf as *const (),
        "sscanf" => stdio::sscanf as *const (),
        "vscanf" => stdio::vscanf as *const (),
        "vfscanf" => stdio::vfscanf as *const (),
        "vsscanf" => stdio::vsscanf as *const (),
        "__isoc99_scanf" => stdio::__isoc99_scanf as *const (),
        "__isoc99_fscanf" => stdio::__isoc99_fscanf as *const (),
        "__isoc99_sscanf" => stdio::__isoc99_sscanf as *const (),
        "__isoc99_vscanf" => stdio::__isoc99_vscanf as *const (),
        "__isoc99_vfscanf" => stdio::__isoc99_vfscanf as *const (),
        "__isoc99_vsscanf" => stdio::__isoc99_vsscanf as *const (),
        "__isoc23_scanf" => isoc::__isoc23_scanf as *const (),
        "__isoc23_fscanf" => isoc::__isoc23_fscanf as *const (),
        "__isoc23_sscanf" => isoc::__isoc23_sscanf as *const (),
        "__isoc23_vscanf" => isoc::__isoc23_vscanf as *const (),
        "__isoc23_vfscanf" => isoc::__isoc23_vfscanf as *const (),
        "__isoc23_vsscanf" => isoc::__isoc23_vsscanf as *const (),
        // Wide and byte operations must see the same FILE, orientation,
        // saved codec state and locks, including dynamically obtained calls.
        "fwide" => internal::fwide as *const (),
        "fgetwc" => wide::fgetwc as *const (),
        "getwc" => wide::getwc as *const (),
        "getwchar" => wide::getwchar as *const (),
        "fputwc" => wide::fputwc as *const (),
        "putwc" => wide::putwc as *const (),
        "putwchar" => wide::putwchar as *const (),
        "fgetws" => wide::fgetws as *const (),
        "fputws" => wide::fputws as *const (),
        "ungetwc" => wide::ungetwc as *const (),
        "fgetwc_unlocked" => wide::fgetwc_unlocked as *const (),
        "getwc_unlocked" => wide::getwc_unlocked as *const (),
        "getwchar_unlocked" => wide::getwchar_unlocked as *const (),
        "fputwc_unlocked" => wide::fputwc_unlocked as *const (),
        "putwc_unlocked" => wide::putwc_unlocked as *const (),
        "putwchar_unlocked" => wide::putwchar_unlocked as *const (),
        "fgetws_unlocked" => wide::fgetws_unlocked as *const (),
        "fputws_unlocked" => wide::fputws_unlocked as *const (),
        "open_wmemstream" => wide::open_wmemstream as *const (),
        "fwprintf" => wide::fwprintf as *const (),
        "vfwprintf" => wide::vfwprintf as *const (),
        "wprintf" => wide::wprintf as *const (),
        "vwprintf" => wide::vwprintf as *const (),
        "swprintf" => wide::swprintf as *const (),
        "vswprintf" => wide::vswprintf as *const (),
        "fwscanf" => wide::fwscanf as *const (),
        "vfwscanf" => wide::vfwscanf as *const (),
        "wscanf" => wide::wscanf as *const (),
        "vwscanf" => wide::vwscanf as *const (),
        "swscanf" => wide::swscanf as *const (),
        "vswscanf" => wide::vswscanf as *const (),
        "__isoc99_fwscanf" => isoc::__isoc99_fwscanf as *const (),
        "__isoc99_vfwscanf" => isoc::__isoc99_vfwscanf as *const (),
        "__isoc99_wscanf" => isoc::__isoc99_wscanf as *const (),
        "__isoc99_vwscanf" => isoc::__isoc99_vwscanf as *const (),
        "__isoc99_swscanf" => isoc::__isoc99_swscanf as *const (),
        "__isoc99_vswscanf" => isoc::__isoc99_vswscanf as *const (),
        "__isoc23_fwscanf" => isoc::__isoc23_fwscanf as *const (),
        "__isoc23_vfwscanf" => isoc::__isoc23_vfwscanf as *const (),
        "__isoc23_wscanf" => isoc::__isoc23_wscanf as *const (),
        "__isoc23_vwscanf" => isoc::__isoc23_vwscanf as *const (),
        "__isoc23_swscanf" => isoc::__isoc23_swscanf as *const (),
        "__isoc23_vswscanf" => isoc::__isoc23_vswscanf as *const (),
        // Remaining stream, formatting, and BSD/GNU stdio helpers sharing the
        // same native FILE registry and errno/malloc ownership domain.
        "puts" => stdio::puts as *const (),
        "dprintf" => stdio::dprintf as *const (),
        "vdprintf" => stdio::vdprintf as *const (),
        "perror" => stdio::perror as *const (),
        "fcloseall" => stdio::fcloseall as *const (),
        "setbuffer" => stdio::setbuffer as *const (),
        "setlinebuf" => stdio::setlinebuf as *const (),
        "remove" => stdio::remove as *const (),
        "tmpnam" => stdio::tmpnam as *const (),
        "tmpnam_r" => stdlib::tmpnam_r as *const (),
        "mktemp" => stdio::mktemp as *const (),
        "getw" => stdio::getw as *const (),
        "putw" => stdio::putw as *const (),
        "_IO_puts" => stdio::_IO_puts as *const (),
        "_IO_flockfile" => stdio::_IO_flockfile as *const (),
        "_IO_ftrylockfile" => stdio::_IO_ftrylockfile as *const (),
        "_IO_funlockfile" => stdio::_IO_funlockfile as *const (),
        "_IO_padn" => stdio::_IO_padn as *const (),
        "_IO_seekoff" => stdio::_IO_seekoff as *const (),
        "_IO_seekpos" => stdio::_IO_seekpos as *const (),
        "_IO_sgetn" => stdio::_IO_sgetn as *const (),
        // Legacy/libio `_IO_*` entrypoints MUST stay in the same native FILE
        // registry as `fopen`/`fclose`; never let a plugin mix host libio with
        // FrankenLibC's `FILE *` handles.
        "_IO_fopen" => libio::_IO_fopen as *const (),
        "_IO_fclose" => libio::_IO_fclose as *const (),
        "_IO_fread" => libio::_IO_fread as *const (),
        "_IO_fwrite" => libio::_IO_fwrite as *const (),
        "_IO_fflush" => libio::_IO_fflush as *const (),
        "_IO_fgets" => libio::_IO_fgets as *const (),
        "_IO_fputs" => libio::_IO_fputs as *const (),
        "_IO_getc" => libio::_IO_getc as *const (),
        "_IO_putc" => libio::_IO_putc as *const (),
        "_IO_feof" => libio::_IO_feof as *const (),
        "_IO_ferror" => libio::_IO_ferror as *const (),
        "_IO_ftell" => libio::_IO_ftell as *const (),
        "_IO_fgetpos" => libio::_IO_fgetpos as *const (),
        "_IO_fgetpos64" => libio::_IO_fgetpos64 as *const (),
        "_IO_fsetpos" => libio::_IO_fsetpos as *const (),
        "_IO_fsetpos64" => libio::_IO_fsetpos64 as *const (),
        "_IO_setbuffer" => libio::_IO_setbuffer as *const (),
        "_IO_setvbuf" => libio::_IO_setvbuf as *const (),
        "_IO_ungetc" => libio::_IO_ungetc as *const (),
        "_IO_vfprintf" => libio::_IO_vfprintf as *const (),
        "_IO_vsprintf" => libio::_IO_vsprintf as *const (),
        "_IO_sprintf" => libio::_IO_sprintf as *const (),
        "_IO_sscanf" => libio::_IO_sscanf as *const (),
        "_IO_printf" => libio::_IO_printf as *const (),
        "_IO_fprintf" => libio::_IO_fprintf as *const (),
        "_IO_fdopen" => libio::_IO_fdopen as *const (),
        "_IO_popen" => libio::_IO_popen as *const (),
        "_IO_proc_open" => libio::_IO_proc_open as *const (),
        "_IO_proc_close" => libio::_IO_proc_close as *const (),
        "_IO_do_write" => libio::_IO_do_write as *const (),
        "_IO_doallocbuf" => libio::_IO_doallocbuf as *const (),
        "_IO_file_attach" => libio::_IO_file_attach as *const (),
        "_IO_file_close" => libio::_IO_file_close as *const (),
        "_IO_file_close_it" => libio::_IO_file_close_it as *const (),
        "_IO_file_doallocate" => libio::_IO_file_doallocate as *const (),
        "_IO_file_finish" => libio::_IO_file_finish as *const (),
        "_IO_file_fopen" => libio::_IO_file_fopen as *const (),
        "_IO_file_init" => libio::_IO_file_init as *const (),
        "_IO_file_open" => libio::_IO_file_open as *const (),
        "_IO_file_overflow" => libio::_IO_file_overflow as *const (),
        "_IO_file_read" => libio::_IO_file_read as *const (),
        "_IO_file_seek" => libio::_IO_file_seek as *const (),
        "_IO_file_seekoff" => libio::_IO_file_seekoff as *const (),
        "_IO_file_setbuf" => libio::_IO_file_setbuf as *const (),
        "_IO_file_stat" => libio::_IO_file_stat as *const (),
        "_IO_file_sync" => libio::_IO_file_sync as *const (),
        "_IO_file_underflow" => libio::_IO_file_underflow as *const (),
        "_IO_file_write" => libio::_IO_file_write as *const (),
        "_IO_file_xsputn" => libio::_IO_file_xsputn as *const (),
        "_IO_flush_all" => libio::_IO_flush_all as *const (),
        "_IO_free_backup_area" => libio::_IO_free_backup_area as *const (),
        "_IO_getline" => libio::_IO_getline as *const (),
        "_IO_getline_info" => libio::_IO_getline_info as *const (),
        "_IO_gets" => libio::_IO_gets as *const (),
        "_IO_init" => libio::_IO_init as *const (),
        "_IO_init_marker" => libio::_IO_init_marker as *const (),
        "_IO_link_in" => libio::_IO_link_in as *const (),
        "_IO_marker_delta" => libio::_IO_marker_delta as *const (),
        "_IO_marker_difference" => libio::_IO_marker_difference as *const (),
        "_IO_peekc_locked" => libio::_IO_peekc_locked as *const (),
        "_IO_remove_marker" => libio::_IO_remove_marker as *const (),
        "_IO_seekmark" => libio::_IO_seekmark as *const (),
        "_IO_sputbackc" => libio::_IO_sputbackc as *const (),
        "_IO_sungetc" => libio::_IO_sungetc as *const (),
        "_IO_un_link" => libio::_IO_un_link as *const (),
        "_IO_unsave_markers" => libio::_IO_unsave_markers as *const (),
        "__asprintf" => internal::__asprintf as *const (),
        // These are addresses of FILE* variables, not FILE* values or
        // function pointers. GCC's inline vprintf reads stdout directly.
        "stdin" => (&raw mut stdio::stdin) as *const (),
        "stdout" => (&raw mut stdio::stdout) as *const (),
        "stderr" => (&raw mut stdio::stderr) as *const (),
        _ => return None,
    };
    Some(function as usize as u64)
}
