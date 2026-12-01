#![cfg(target_os = "linux")]
#![allow(unsafe_code)] // live host-glibc freopen oracle + real temp files

//! Differential gate for `freopen(NULL, mode, stream)` — the mode-change form
//! (bd-mpp7kt).
//!
//! POSIX leaves it implementation-defined; glibc implements it by reopening the
//! stream's OWN descriptor through `/proc/self/fd/N` and dup2-ing the result
//! back, so the caller keeps both its `FILE*` and its descriptor number.
//!
//! fl returned NULL with EINVAL — and did so *after* closing the descriptor,
//! so the stream was destroyed and the call still reported failure. A caller
//! that handles the NULL by retrying or by falling back to the original stream
//! was operating on a closed fd.
//!
//! Measured on live glibc 2.42 before being asserted:
//!
//! ```text
//!   f = fopen(p,"w"); fputs("line-one\n",f); fflush(f);
//!   freopen(NULL,"r",f) -> same FILE*, same fd (3), errno untouched
//!   fgets(f)            -> "line-one\n"
//!   freopen(NULL,"r+") on an "r" handle -> success, file NOT truncated
//! ```
//!
//! Each implementation drives its own temp file with its own stdio functions;
//! the two are never mixed.

use std::ffi::{CString, c_char, c_int, c_void};

mod g {
    use super::*;
    unsafe extern "C" {
        pub fn fopen(path: *const c_char, mode: *const c_char) -> *mut c_void;
        pub fn fdopen(fd: c_int, mode: *const c_char) -> *mut c_void;
        pub fn __errno_location() -> *mut c_int;
    }
    unsafe extern "C-unwind" {
        pub fn freopen(
            path: *const c_char,
            mode: *const c_char,
            stream: *mut c_void,
        ) -> *mut c_void;
        pub fn fwrite(data: *const c_void, size: usize, count: usize, fp: *mut c_void) -> usize;
        pub fn fputs(s: *const c_char, f: *mut c_void) -> c_int;
        pub fn fgets(buf: *mut c_char, n: c_int, f: *mut c_void) -> *mut c_char;
        pub fn fflush(f: *mut c_void) -> c_int;
        pub fn fclose(f: *mut c_void) -> c_int;
        pub fn fileno(f: *mut c_void) -> c_int;
        pub fn fgetc(stream: *mut c_void) -> c_int;
        pub fn fputc(byte: c_int, stream: *mut c_void) -> c_int;
        pub fn setvbuf(stream: *mut c_void, buffer: *mut c_char, mode: c_int, size: usize)
        -> c_int;
    }
}
use frankenlibc_abi::stdio_abi as fl;

const SENTINEL_ERRNO: c_int = 0x5EED;

fn plant_errno() {
    unsafe { *g::__errno_location() = SENTINEL_ERRNO };
}
fn read_errno() -> c_int {
    unsafe { *g::__errno_location() }
}

static CNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn tmp_path(tag: &str) -> (std::path::PathBuf, CString) {
    let n = CNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut p = std::env::temp_dir();
    p.push(format!("fl-freopen-{}-{}-{}", std::process::id(), tag, n));
    let _ = std::fs::remove_file(&p);
    let c = CString::new(p.to_string_lossy().as_bytes()).unwrap();
    (p, c)
}

/// What one implementation reports for the write-then-reopen-for-read script.
/// `(reopen returned non-null, fd preserved, errno after reopen, bytes read back)`
type Obs = (bool, bool, c_int, Vec<u8>);

macro_rules! write_then_reopen_read {
    ($m:ident, $tag:expr) => {{
        let (path, cpath) = tmp_path($tag);
        let payload = CString::new("line-one\n").unwrap();
        let mode_w = CString::new("w").unwrap();
        let mode_r = CString::new("r").unwrap();
        unsafe {
            let f = $m::fopen(cpath.as_ptr(), mode_w.as_ptr());
            assert!(!f.is_null(), "fopen(w) should succeed");
            $m::fputs(payload.as_ptr(), f);
            $m::fflush(f);
            let fd_before = $m::fileno(f);

            plant_errno();
            let r = $m::freopen(std::ptr::null(), mode_r.as_ptr(), f);
            let e = read_errno();

            let mut got = Vec::new();
            let fd_same = if r.is_null() {
                false
            } else {
                let same = $m::fileno(r) == fd_before;
                let mut buf = [0i8; 64];
                if !$m::fgets(buf.as_mut_ptr(), 64, r).is_null() {
                    for &b in buf.iter() {
                        if b == 0 {
                            break;
                        }
                        got.push(b as u8);
                    }
                }
                same
            };
            if !r.is_null() {
                $m::fclose(r);
            }
            let _ = std::fs::remove_file(&path);
            (!r.is_null(), fd_same, e, got)
        }
    }};
}

/// The headline contract: the mode change succeeds, the descriptor number is
/// preserved, errno is untouched, and the file's contents are readable through
/// the reopened stream.
#[test]
fn freopen_null_mode_change_matches_glibc() {
    let gg: Obs = write_then_reopen_read!(g, "g");
    let ff: Obs = write_then_reopen_read!(fl, "f");
    assert_eq!(
        ff, gg,
        "freopen(NULL,\"r\") after writing: fl={ff:?} glibc={gg:?} \
         (non_null, fd_preserved, errno, bytes_read)"
    );
    // Reference half, so the pair cannot drift together into both-broken.
    assert_eq!(
        (gg.0, gg.1, gg.2),
        (true, true, SENTINEL_ERRNO),
        "glibc: reopen succeeds, keeps the fd number, and leaves errno alone"
    );
    assert_eq!(
        gg.3, b"line-one\n",
        "glibc: the reopened stream reads the bytes written before the reopen"
    );
}

/// `r` -> `r+` must widen the mode without truncating. A NULL-pathname reopen
/// that went through the `w`-style path would silently empty the file, which
/// is the damaging way to get this wrong.
#[test]
fn freopen_null_does_not_truncate_matches_glibc() {
    fn run<F>(open: F, tag: &str) -> (bool, u64)
    where
        F: FnOnce(*const c_char, *const c_char, *const c_char) -> (bool, std::path::PathBuf),
    {
        let (path, cpath) = tmp_path(tag);
        std::fs::write(&path, b"0123456789").expect("seed file");
        let mode_r = CString::new("r").unwrap();
        let mode_rp = CString::new("r+").unwrap();
        let (ok, p) = open(cpath.as_ptr(), mode_r.as_ptr(), mode_rp.as_ptr());
        let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(u64::MAX);
        let _ = std::fs::remove_file(&p);
        let _ = path;
        (ok, size)
    }

    let gg = run(
        |cpath, mr, mrp| unsafe {
            let f = g::fopen(cpath, mr);
            assert!(!f.is_null());
            let r = g::freopen(std::ptr::null(), mrp, f);
            let ok = !r.is_null();
            if ok {
                g::fclose(r);
            } else {
                g::fclose(f);
            }
            let p = std::ffi::CStr::from_ptr(cpath)
                .to_string_lossy()
                .into_owned();
            (ok, std::path::PathBuf::from(p))
        },
        "gt",
    );
    let ff = run(
        |cpath, mr, mrp| unsafe {
            let f = fl::fopen(cpath, mr);
            assert!(!f.is_null());
            let r = fl::freopen(std::ptr::null(), mrp, f);
            let ok = !r.is_null();
            if ok {
                fl::fclose(r);
            } else {
                fl::fclose(f);
            }
            let p = std::ffi::CStr::from_ptr(cpath)
                .to_string_lossy()
                .into_owned();
            (ok, std::path::PathBuf::from(p))
        },
        "ft",
    );

    assert_eq!(
        ff, gg,
        "freopen(NULL,\"r+\") on an \"r\" handle: fl={ff:?} glibc={gg:?} (ok, file_size)"
    );
    assert_eq!(
        gg,
        (true, 10),
        "glibc: the mode widens and the 10 seeded bytes survive"
    );
}

mod blocking_reopen {
    use super::g as host;
    use super::*;
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::FileExt;
    use std::time::{Duration, Instant};

    #[derive(Clone, Copy)]
    struct Api {
        open: unsafe extern "C" fn(*const c_char, *const c_char) -> *mut c_void,
        fdopen: unsafe extern "C" fn(c_int, *const c_char) -> *mut c_void,
        reopen:
            unsafe extern "C-unwind" fn(*const c_char, *const c_char, *mut c_void) -> *mut c_void,
        close: unsafe extern "C-unwind" fn(*mut c_void) -> c_int,
        fileno: unsafe extern "C-unwind" fn(*mut c_void) -> c_int,
        get: unsafe extern "C-unwind" fn(*mut c_void) -> c_int,
        put: unsafe extern "C-unwind" fn(c_int, *mut c_void) -> c_int,
        write: unsafe extern "C-unwind" fn(*const c_void, usize, usize, *mut c_void) -> usize,
        setvbuf: unsafe extern "C-unwind" fn(*mut c_void, *mut c_char, c_int, usize) -> c_int,
    }

    fn isolated(test: &str, run: impl FnOnce(Api)) {
        const CHILD: &str = "FRANKENLIBC_FREOPEN_BLOCKING_CHILD";
        let Ok(provider) = std::env::var(CHILD) else {
            for (provider, mode) in [
                ("glibc", "strict"),
                ("native", "strict"),
                ("native", "hardened"),
            ] {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", test, "--nocapture", "--test-threads=1"])
                    .env(CHILD, provider)
                    .env("FRANKENLIBC_MODE", mode)
                    // A private GNU malloc arena can reserve address space
                    // before the bounded-memory case installs its limit.
                    .env("GLIBC_TUNABLES", "glibc.malloc.arena_max=1")
                    .env_remove("LD_PRELOAD")
                    .env_remove("LD_AUDIT")
                    .output()
                    .expect("run isolated blocking freopen differential");
                let report = String::from_utf8_lossy(&output.stdout);
                assert!(
                    output.status.success() && report.contains("1 passed"),
                    "{provider}/{mode}: {test} must execute and pass\n{report}\n{}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            return;
        };

        // SAFETY: this exact-filtered child owns the process-wide timeout.
        unsafe { libc::alarm(20) };
        assert_ne!(fl::freopen as *const (), host::freopen as *const ());
        let api = match provider.as_str() {
            "native" => Api {
                open: fl::fopen,
                fdopen: fl::fdopen,
                reopen: fl::freopen,
                close: fl::fclose,
                fileno: fl::fileno,
                get: fl::fgetc,
                put: fl::fputc,
                write: fl::fwrite,
                setvbuf: fl::setvbuf,
            },
            "glibc" => Api {
                open: host::fopen,
                fdopen: host::fdopen,
                reopen: host::freopen,
                close: host::fclose,
                fileno: host::fileno,
                get: host::fgetc,
                put: host::fputc,
                write: host::fwrite,
                setvbuf: host::setvbuf,
            },
            other => panic!("unexpected provider {other}"),
        };
        run(api);
        // SAFETY: all worker threads have joined before the timeout is cleared.
        unsafe { libc::alarm(0) };
    }

    /// Observe the actual blocked operation rather than racing a sleep against
    /// the worker. Argument zero is openat's dirfd or write's descriptor.
    fn wait_for_syscall(tid: libc::pid_t, number: libc::c_long, fd: Option<c_int>) {
        let path = format!("/proc/self/task/{tid}/syscall");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let state = std::fs::read_to_string(&path).expect("read worker syscall");
            let mut words = state.split_whitespace();
            let syscall = words
                .next()
                .and_then(|word| word.parse::<libc::c_long>().ok());
            let argument = words
                .next()
                .and_then(|word| usize::from_str_radix(word.trim_start_matches("0x"), 16).ok());
            if syscall == Some(number) && fd.is_none_or(|fd| argument == Some(fd as usize)) {
                return;
            }
            assert!(Instant::now() < deadline, "worker did not block: {state}");
            std::thread::yield_now();
        }
    }

    fn unrelated_stream(api: Api) {
        // SAFETY: strings are static and this fresh stream is owned here.
        unsafe {
            let other = (api.open)(c"/dev/null".as_ptr(), c"w".as_ptr());
            assert!(!other.is_null(), "unrelated fopen must remain usable");
            assert_eq!((api.close)(other), 0);
        }
    }

    #[test]
    fn large_buffer_flushes_on_reopen_under_memory_pressure() {
        isolated(
            "blocking_reopen::large_buffer_flushes_on_reopen_under_memory_pressure",
            |api| {
                const LENGTH: usize = 8 * 1024 * 1024;
                let mut storage = vec![0u8; LENGTH + 64];
                let payload = vec![b'Z'; LENGTH];
                // SAFETY: both caller allocations outlive the stdio calls.
                // A duplicate descriptor keeps the original file readable
                // after freopen redirects the FILE to a fresh destination.
                unsafe {
                    let fd = libc::memfd_create(c"freopen-output".as_ptr(), libc::MFD_CLOEXEC);
                    assert!(fd >= 0);
                    let observer = libc::dup(fd);
                    assert!(observer >= 0);
                    let original_file = std::fs::File::from_raw_fd(observer);
                    let fp = (api.fdopen)(fd, c"w".as_ptr());
                    assert!(!fp.is_null());
                    assert_eq!(
                        (api.setvbuf)(fp, storage.as_mut_ptr().cast(), libc::_IOFBF, storage.len()),
                        0
                    );
                    // Prime the write window to avoid GNU's initial direct write.
                    assert_eq!((api.put)(i32::from(b'A'), fp), i32::from(b'A'));
                    assert_eq!(
                        (api.write)(payload.as_ptr().cast(), 1, payload.len(), fp),
                        payload.len()
                    );
                    assert_eq!(original_file.metadata().unwrap().len(), 0);

                    let mut original: libc::rlimit = std::mem::zeroed();
                    assert_eq!(libc::getrlimit(libc::RLIMIT_AS, &mut original), 0);
                    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
                    let pages = statm
                        .split_whitespace()
                        .next()
                        .unwrap()
                        .parse::<u64>()
                        .unwrap();
                    let page_size = libc::sysconf(libc::_SC_PAGESIZE);
                    assert!(page_size > 0);
                    let limited = libc::rlimit {
                        rlim_cur: (pages * page_size as u64 + 512 * 1024).min(original.rlim_cur),
                        rlim_max: original.rlim_max,
                    };
                    assert_eq!(libc::setrlimit(libc::RLIMIT_AS, &limited), 0);
                    let result = (api.reopen)(c"/dev/null".as_ptr(), c"w".as_ptr(), fp);
                    let restored = libc::setrlimit(libc::RLIMIT_AS, &original);
                    assert_eq!(restored, 0);
                    assert_eq!(result, fp);
                    assert_eq!((api.fileno)(result), fd);
                    assert_eq!((api.close)(result), 0);
                    assert_eq!(original_file.metadata().unwrap().len(), LENGTH as u64 + 1);
                    original_file
                        .read_exact_at(&mut storage[..LENGTH + 1], 0)
                        .unwrap();
                    assert_eq!(storage[0], b'A');
                    assert!(storage[1..=LENGTH].iter().all(|&b| b == b'Z'));
                }
            },
        );
    }

    #[test]
    fn fifo_open_does_not_block_other_streams() {
        isolated(
            "blocking_reopen::fifo_open_does_not_block_other_streams",
            |api| {
                let (path, cpath) = tmp_path("blocking-fifo");
                // SAFETY: path and mode are valid; each FILE is used only by
                // its selected provider, and ownership moves to the worker.
                unsafe {
                    assert_eq!(libc::mkfifo(cpath.as_ptr(), 0o600), 0);
                    let stream = (api.open)(c"/dev/null".as_ptr(), c"r".as_ptr());
                    assert!(!stream.is_null());
                    let descriptor = (api.fileno)(stream);
                    let handle = stream as usize;
                    let worker_path = cpath.clone();
                    let (sender, receiver) = std::sync::mpsc::channel();
                    let worker = std::thread::spawn(move || {
                        sender
                            .send(libc::syscall(libc::SYS_gettid) as libc::pid_t)
                            .unwrap();
                        let reopened = (api.reopen)(
                            worker_path.as_ptr(),
                            c"r".as_ptr(),
                            handle as *mut c_void,
                        );
                        assert_eq!(reopened as usize, handle);
                        assert_eq!((api.fileno)(reopened), descriptor);
                        assert_eq!((api.get)(reopened), c_int::from(b'Q'));
                        assert_eq!((api.get)(reopened), libc::EOF);
                        assert_eq!((api.close)(reopened), 0);
                    });
                    wait_for_syscall(receiver.recv().unwrap(), libc::SYS_openat, None);

                    // The baseline held the global registry across openat.
                    // This open must finish before we release the FIFO reader.
                    unrelated_stream(api);
                    let writer = libc::open(cpath.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                    assert!(writer >= 0);
                    assert_eq!(libc::write(writer, b"Q".as_ptr().cast(), 1), 1);
                    assert_eq!(libc::close(writer), 0);
                    worker.join().unwrap();
                }
                std::fs::remove_file(path).unwrap();
            },
        );
    }

    #[test]
    fn pending_output_does_not_block_other_streams() {
        isolated(
            "blocking_reopen::pending_output_does_not_block_other_streams",
            |api| {
                let mut pipe = [-1; 2];
                let mut buffer = [0u8; 256];
                // SAFETY: the pipe and buffering storage remain live until
                // the worker finishes; only the worker owns the FILE thereafter.
                unsafe {
                    assert_eq!(libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC), 0);
                    let flags = libc::fcntl(pipe[1], libc::F_GETFL);
                    assert!(flags >= 0);
                    assert_eq!(
                        libc::fcntl(pipe[1], libc::F_SETFL, flags | libc::O_NONBLOCK),
                        0
                    );
                    let block = [b'x'; 4096];
                    let mut filled = 0;
                    loop {
                        let count = libc::write(pipe[1], block.as_ptr().cast(), block.len());
                        if count < 0 {
                            assert_eq!(*libc::__errno_location(), libc::EAGAIN);
                            break;
                        }
                        assert!(count > 0);
                        filled += count as usize;
                    }
                    assert_eq!(libc::fcntl(pipe[1], libc::F_SETFL, flags), 0);
                    let stream = (api.fdopen)(pipe[1], c"w".as_ptr());
                    assert!(!stream.is_null());
                    assert_eq!(
                        (api.setvbuf)(
                            stream,
                            buffer.as_mut_ptr().cast(),
                            libc::_IOFBF,
                            buffer.len(),
                        ),
                        0
                    );
                    assert_eq!((api.put)(c_int::from(b'Z'), stream), c_int::from(b'Z'));
                    let handle = stream as usize;
                    let descriptor = pipe[1];
                    let (sender, receiver) = std::sync::mpsc::channel();
                    let worker = std::thread::spawn(move || {
                        sender
                            .send(libc::syscall(libc::SYS_gettid) as libc::pid_t)
                            .unwrap();
                        let reopened = (api.reopen)(
                            c"/dev/null".as_ptr(),
                            c"w".as_ptr(),
                            handle as *mut c_void,
                        );
                        assert_eq!(reopened as usize, handle);
                        assert_eq!((api.fileno)(reopened), descriptor);
                        assert_eq!((api.close)(reopened), 0);
                    });
                    wait_for_syscall(receiver.recv().unwrap(), libc::SYS_write, Some(descriptor));

                    // Reopen must not hold the registry while flushing its
                    // old output: this stream is opened before draining it.
                    unrelated_stream(api);
                    let mut received = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let count = libc::read(pipe[0], chunk.as_mut_ptr().cast(), chunk.len());
                        assert!(count >= 0);
                        if count == 0 {
                            break;
                        }
                        received.extend_from_slice(&chunk[..count as usize]);
                    }
                    assert_eq!(received.len(), filled + 1);
                    assert!(received[..filled].iter().all(|&byte| byte == b'x'));
                    assert_eq!(received[filled], b'Z');
                    assert_eq!(libc::close(pipe[0]), 0);
                    worker.join().unwrap();
                }
            },
        );
    }
}
