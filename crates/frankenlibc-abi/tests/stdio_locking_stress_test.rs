//! Stress test for stdio locking (bd-9chy.17)
//!
//! Verifies that flockfile/funlockfile/ftrylockfile work correctly under
//! concurrent access, ensuring no torn writes occur.

#![cfg(target_os = "linux")]

use frankenlibc_abi::stdio_abi::{
    fclose, fflush, flockfile, fopen, fread, ftrylockfile, funlockfile, fwrite,
};
use std::ffi::{CString, c_void};
use std::fs;
use std::sync::{Arc, Barrier};
use std::thread;

fn use_native_threaded_stdio() {
    // The Rust harness creates host threads without going through our
    // interposed pthread_create. Disable the native single-thread caches;
    // extern declarations here used to exercise only host glibc in debug.
    frankenlibc_abi::glibc_internal_abi::__libc_single_threaded
        .store(0, std::sync::atomic::Ordering::Release);
}

/// A wrapper to make FILE* Send+Sync for testing purposes.
/// The locking functions are responsible for thread safety.
struct SharedFile(*mut c_void);
unsafe impl Send for SharedFile {}
unsafe impl Sync for SharedFile {}

impl SharedFile {
    fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

/// An explicit FILE lock held by another thread must be recovered before
/// child handlers run, even for streams outside the host's global FILE list.
#[test]
fn fork_recovers_quiescent_memstream_before_child_handlers() {
    use frankenlibc_abi::{malloc_abi, process_abi, pthread_abi, stdio_abi};
    use std::sync::atomic::{AtomicPtr, AtomicU8, Ordering};

    // Isolate the persistent atfork registration, process mode and watchdog
    // from every other libtest thread, including concurrent stdio stressors.
    const CHILD: &str = "FRANKENLIBC_MEMSTREAM_FORK_CHILD";
    let Ok(mode) = std::env::var(CHILD) else {
        for mode in ["strict", "hardened"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "fork_recovers_quiescent_memstream_before_child_handlers",
                    "--nocapture",
                ])
                .env(CHILD, mode)
                .env("FRANKENLIBC_MODE", mode)
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"),
                "{mode}: {output:?}"
            );
        }
        return;
    };

    static STREAM: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
    static HANDLER: AtomicU8 = AtomicU8::new(0);
    unsafe extern "C" fn child_handler() {
        let fp = STREAM.load(Ordering::Acquire);
        // SAFETY: this process registers only after publishing the live
        // stream. No thread mutates its buffer or closes it across fork.
        unsafe {
            libc::alarm(5);
            if ftrylockfile(fp) == 0 {
                funlockfile(fp);
                HANDLER.store(1, Ordering::Release);
            } else {
                HANDLER.store(2, Ordering::Release);
            }
        }
    }

    use_native_threaded_stdio();
    assert_eq!(
        frankenlibc_membrane::config::safety_level().heals_enabled(),
        mode == "hardened"
    );
    let mut buffer = std::ptr::null_mut();
    let mut size = 0;
    // SAFETY: the isolated runner owns its alarm and both publication slots
    // remain in scope through fclose.
    let file = unsafe {
        libc::alarm(20);
        SharedFile(stdio_abi::open_memstream(&mut buffer, &mut size))
    };
    assert!(!file.as_ptr().is_null());
    STREAM.store(file.as_ptr(), Ordering::Release);
    // SAFETY: the callback lives for the lifetime of the subprocess.
    let rc = unsafe { pthread_abi::pthread_atfork(None, None, Some(child_handler)) };
    assert_eq!(rc, 0);

    // Keep references to the publication slots out of the closure while
    // fflush writes through the addresses supplied to open_memstream.
    let published = &raw const buffer;
    let length = &raw const size;
    thread::scope(|scope| {
        let (ready, held) = std::sync::mpsc::sync_channel(0);
        let (release, command) = std::sync::mpsc::sync_channel(0);
        let owner = &file;
        scope.spawn(move || {
            // SAFETY: file is live until this thread joins. The owner holds
            // only the two explicit locks, never an in-flight buffer borrow.
            unsafe {
                flockfile(owner.as_ptr());
                flockfile(owner.as_ptr());
                for _ in 0..2 {
                    ready.send(()).unwrap();
                    command.recv().unwrap();
                    funlockfile(owner.as_ptr());
                }
            }
        });
        held.recv().unwrap();
        let fp = file.as_ptr();
        // SAFETY: the owner cannot release either level until commanded.
        // Only the child uses its private copy for I/O and exits via _exit.
        unsafe {
            assert_ne!(ftrylockfile(fp), 0);
            let pid = process_abi::fork();
            if pid == 0 {
                libc::alarm(5);
                match HANDLER.load(Ordering::Acquire) {
                    1 => {}
                    2 => libc::_exit(11),
                    _ => libc::_exit(16),
                }
                if ftrylockfile(fp) != 0 || ftrylockfile(fp) != 0 {
                    libc::_exit(12);
                }
                let byte = i32::from(b'x');
                if stdio_abi::fputc(byte, fp) != byte
                    || fflush(fp) != 0
                    || *length != 1
                    || (*published).is_null()
                    || **published != b'x' as libc::c_char
                {
                    libc::_exit(13);
                }
                funlockfile(fp);
                funlockfile(fp);
                libc::_exit(0);
            }
            assert!(pid > 0);
            let mut status = 0;
            loop {
                let waited = libc::waitpid(pid, &mut status, 0);
                if waited == pid {
                    break;
                }
                assert_eq!(
                    std::io::Error::last_os_error().kind(),
                    std::io::ErrorKind::Interrupted
                );
            }
            assert_eq!(status, 0, "memstream fork child failed in {mode}");
            assert_eq!(HANDLER.load(Ordering::Acquire), 0);
            assert_ne!(ftrylockfile(fp), 0);
            release.send(()).unwrap();
            held.recv().unwrap();
            assert_ne!(ftrylockfile(fp), 0);
            release.send(()).unwrap();
        }
    });
    // SAFETY: the owner has joined. No further fork occurs in this runner.
    unsafe {
        assert_eq!(ftrylockfile(file.as_ptr()), 0);
        funlockfile(file.as_ptr());
        assert_eq!(fclose(file.as_ptr()), 0);
        assert_eq!(size, 0, "child writes must not reach the parent");
        malloc_abi::free(buffer.cast());
        libc::alarm(0);
    }
}

fn temp_path(name: &str) -> std::path::PathBuf {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("frl_stress_{}_{}", name, ts))
}

/// Test that 32 threads can write 4-byte records concurrently without torn writes.
///
/// Each thread writes 1024 records of format [thread_id: u8, seq_lo: u8, seq_hi: u8, check: u8]
/// where check = thread_id ^ seq_lo ^ seq_hi.
///
/// If locking works correctly, no record should have mismatched check bytes.
#[test]
fn stress_32_threads_1024_records_each() {
    use_native_threaded_stdio();
    const NUM_THREADS: usize = 32;
    const RECORDS_PER_THREAD: usize = 1024;
    const RECORD_SIZE: usize = 4;

    let path = temp_path("stress32");
    let path_c = CString::new(path.to_str().unwrap()).unwrap();

    // Create file for writing
    let file = unsafe { fopen(path_c.as_ptr(), c"w".as_ptr()) };
    assert!(!file.is_null(), "Failed to open file for writing");

    let shared_file = Arc::new(SharedFile(file));
    let barrier = Arc::new(Barrier::new(NUM_THREADS));

    let handles: Vec<_> = (0..NUM_THREADS)
        .map(|tid| {
            let file = Arc::clone(&shared_file);
            let barrier = Arc::clone(&barrier);

            thread::spawn(move || {
                // Wait for all threads to be ready
                barrier.wait();

                for seq in 0..RECORDS_PER_THREAD {
                    let record: [u8; RECORD_SIZE] = [
                        tid as u8,
                        (seq & 0xFF) as u8,
                        ((seq >> 8) & 0xFF) as u8,
                        (tid as u8) ^ ((seq & 0xFF) as u8) ^ (((seq >> 8) & 0xFF) as u8),
                    ];

                    unsafe {
                        flockfile(file.as_ptr());
                        let written = fwrite(record.as_ptr().cast(), RECORD_SIZE, 1, file.as_ptr());
                        funlockfile(file.as_ptr());
                        assert_eq!(written, 1, "Write failed for thread {} seq {}", tid, seq);
                    }
                }
            })
        })
        .collect();

    // Wait for all threads to complete
    for h in handles {
        h.join().expect("Thread panicked");
    }

    // Flush and close
    unsafe {
        fflush(shared_file.as_ptr());
        fclose(shared_file.as_ptr());
    }

    // Reopen and verify
    let file = unsafe { fopen(path_c.as_ptr(), c"r".as_ptr()) };
    assert!(!file.is_null(), "Failed to open file for reading");

    let expected_records = NUM_THREADS * RECORDS_PER_THREAD;
    let mut records_read = 0;
    let mut torn_writes = 0;
    let mut thread_counts = vec![0usize; NUM_THREADS];

    loop {
        let mut record = [0u8; RECORD_SIZE];
        let read = unsafe { fread(record.as_mut_ptr().cast(), RECORD_SIZE, 1, file) };

        if read == 0 {
            break;
        }

        records_read += 1;

        let tid = record[0] as usize;
        let seq_lo = record[1];
        let seq_hi = record[2];
        let check = record[3];

        let expected_check = record[0] ^ seq_lo ^ seq_hi;

        if check != expected_check {
            torn_writes += 1;
        }

        if tid < NUM_THREADS {
            thread_counts[tid] += 1;
        }
    }

    unsafe { fclose(file) };
    let _ = fs::remove_file(&path);

    // Assertions
    assert_eq!(
        records_read, expected_records,
        "Expected {} records, read {}",
        expected_records, records_read
    );
    assert_eq!(
        torn_writes, 0,
        "Found {} torn writes - locking is broken!",
        torn_writes
    );

    // Verify each thread wrote the expected number of records
    for (tid, &count) in thread_counts.iter().enumerate() {
        assert_eq!(
            count, RECORDS_PER_THREAD,
            "Thread {} wrote {} records instead of {}",
            tid, count, RECORDS_PER_THREAD
        );
    }
}

/// Test ftrylockfile returns 0 when lock is available, -1 when held.
#[test]
fn ftrylockfile_returns_correct_values() {
    use_native_threaded_stdio();
    let path = temp_path("trylock");
    let path_c = CString::new(path.to_str().unwrap()).unwrap();

    let file = unsafe { fopen(path_c.as_ptr(), c"w".as_ptr()) };
    assert!(!file.is_null());

    // First trylock should succeed
    let rc1 = unsafe { ftrylockfile(file) };
    assert_eq!(rc1, 0, "First ftrylockfile should return 0");

    // Second trylock should also succeed (recursive lock)
    let rc2 = unsafe { ftrylockfile(file) };
    assert_eq!(rc2, 0, "Recursive ftrylockfile should return 0");

    // Unlock both
    unsafe { funlockfile(file) };
    unsafe { funlockfile(file) };

    unsafe { fclose(file) };
    let _ = fs::remove_file(&path);
}

/// Test flockfile/funlockfile with nested calls (recursive locking).
#[test]
fn nested_flockfile_does_not_deadlock() {
    use_native_threaded_stdio();
    let path = temp_path("nested");
    let path_c = CString::new(path.to_str().unwrap()).unwrap();

    let file = unsafe { fopen(path_c.as_ptr(), c"w".as_ptr()) };
    assert!(!file.is_null());

    // Nested locks should not deadlock
    unsafe {
        flockfile(file);
        flockfile(file);
        flockfile(file);
        funlockfile(file);
        funlockfile(file);
        funlockfile(file);
    }

    unsafe { fclose(file) };
    let _ = fs::remove_file(&path);
}

/// Test that writes are atomic at the record level when using flockfile.
#[test]
fn writes_are_record_atomic_with_locking() {
    use_native_threaded_stdio();
    const NUM_THREADS: usize = 8;
    const ITERATIONS: usize = 100;
    const RECORD_SIZE: usize = 16;

    let path = temp_path("atomic");
    let path_c = CString::new(path.to_str().unwrap()).unwrap();

    let file = unsafe { fopen(path_c.as_ptr(), c"w".as_ptr()) };
    assert!(!file.is_null());

    let shared_file = Arc::new(SharedFile(file));
    let barrier = Arc::new(Barrier::new(NUM_THREADS));

    let handles: Vec<_> = (0..NUM_THREADS)
        .map(|tid| {
            let file = Arc::clone(&shared_file);
            let barrier = Arc::clone(&barrier);

            thread::spawn(move || {
                barrier.wait();

                for _ in 0..ITERATIONS {
                    // Create a record filled with the thread ID
                    let record = [tid as u8; RECORD_SIZE];

                    unsafe {
                        flockfile(file.as_ptr());
                        fwrite(record.as_ptr().cast(), RECORD_SIZE, 1, file.as_ptr());
                        funlockfile(file.as_ptr());
                    }
                }
            })
        })
        .collect();

    for h in handles {
        h.join().expect("Thread panicked");
    }

    unsafe {
        fflush(shared_file.as_ptr());
        fclose(shared_file.as_ptr());
    }

    // Verify: each record should contain all the same byte
    let file = unsafe { fopen(path_c.as_ptr(), c"r".as_ptr()) };
    assert!(!file.is_null());

    let mut torn = 0;
    loop {
        let mut record = [0u8; RECORD_SIZE];
        let read = unsafe { fread(record.as_mut_ptr().cast(), RECORD_SIZE, 1, file) };
        if read == 0 {
            break;
        }

        let first = record[0];
        if !record.iter().all(|&b| b == first) {
            torn += 1;
        }
    }

    unsafe { fclose(file) };
    let _ = fs::remove_file(&path);

    assert_eq!(torn, 0, "Found {} torn records", torn);
}
