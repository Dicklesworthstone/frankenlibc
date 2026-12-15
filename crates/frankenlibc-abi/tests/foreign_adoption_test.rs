//! Tests for foreign FILE* adoption (bd-9chy.16)
//!
//! Verifies that the bloom filter ownership detection and foreign file
//! adoption infrastructure work correctly.

#![cfg(target_os = "linux")]

// Bare externs resolve to the host in debug builds. Call the implementation
// directly so even the ordinary cargo test profile exercises FrankenLibC.
use frankenlibc_abi::stdio_abi::{self, fclose, fflush, fileno, fopen, fread, fseek, fwrite};
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::MetadataExt;

fn temp_path(name: &str) -> std::path::PathBuf {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("frl_adopt_{}_{}", name, ts))
}

/// Test that fopen'd files can be used for I/O.
#[test]
fn fopen_file_is_usable() {
    let path = temp_path("usable");
    let path_c = CString::new(path.to_str().unwrap()).unwrap();

    // SAFETY: Both strings are NUL-terminated and live throughout the call.
    let file = unsafe { fopen(path_c.as_ptr(), c"w".as_ptr()) };
    assert!(!file.is_null(), "fopen should succeed");

    let data = b"Content-Type: application/octet-stream\r\n\r\n\x00\xff";
    // SAFETY: The input has data.len() readable bytes and file is open for writing.
    let written = unsafe { fwrite(data.as_ptr().cast(), 1, data.len(), file) };
    assert_eq!(written, data.len(), "fwrite should write all bytes");

    // SAFETY: We own the stream and close it once after flushing.
    unsafe {
        assert_eq!(fflush(file), 0);
        assert_eq!(fclose(file), 0);
    }

    // Verify data was written
    let contents = fs::read(&path).expect("should read file");
    assert_eq!(contents, data);

    let _ = fs::remove_file(&path);
}

/// Test that fileno returns a valid fd for fopen'd files.
#[test]
fn fileno_returns_valid_fd() {
    let path = temp_path("fileno");
    let path_c = CString::new(path.to_str().unwrap()).unwrap();

    // SAFETY: Both strings are NUL-terminated and live throughout the call.
    let file = unsafe { fopen(path_c.as_ptr(), c"w".as_ptr()) };
    assert!(!file.is_null());

    // SAFETY: file is still open and owned by this test.
    let fd = unsafe { fileno(file) };
    assert!(fd >= 0, "fileno should return non-negative fd, got {}", fd);
    let opened = fs::metadata(format!("/proc/self/fd/{fd}")).unwrap();
    let expected = fs::metadata(&path).unwrap();
    assert_eq!(
        (opened.dev(), opened.ino()),
        (expected.dev(), expected.ino())
    );
    // SAFETY: This is the only close of our stream.
    assert_eq!(unsafe { fclose(file) }, 0);
    let _ = fs::remove_file(&path);
}

/// Test that stdin/stdout/stderr have correct fds.
#[test]
fn stdio_fileno_correct() {
    // SAFETY: No test in this binary reassigns or closes the standard streams.
    unsafe {
        for (stream, expected) in [
            (stdio_abi::stdin, libc::STDIN_FILENO),
            (stdio_abi::stdout, libc::STDOUT_FILENO),
            (stdio_abi::stderr, libc::STDERR_FILENO),
        ] {
            assert!(!stream.is_null(), "missing standard stream {expected}");
            assert_eq!(fileno(stream), expected);
            assert_eq!(stdio_abi::fileno_unlocked(stream), expected);
        }
    }
}

/// Test that bloom filter doesn't cause false negatives.
///
/// This tests the classify_stream_for_locking path indirectly by
/// verifying that our streams are recognized as native.
#[test]
fn native_streams_recognized() {
    let path = temp_path("native");
    let path_c = CString::new(path.to_str().unwrap()).unwrap();

    // SAFETY: Both strings are NUL-terminated and live throughout the call.
    let file = unsafe { fopen(path_c.as_ptr(), c"w+".as_ptr()) };
    assert!(!file.is_null());
    assert!(!stdio_abi::stdio_may_delegate_to_host_for_tests(file));

    // Write and read back - this exercises the stream classification path
    let data = b"GET /index.html HTTP/1.1\r\n\r\n";
    // SAFETY: The input covers the requested length and file is open for update.
    let written = unsafe { fwrite(data.as_ptr().cast(), 1, data.len(), file) };
    assert_eq!(written, data.len());

    // Seek to start and read back
    // SAFETY: file is an open, seekable stream.
    assert_eq!(unsafe { fseek(file, 0, libc::SEEK_SET) }, 0);

    let mut buf = [0u8; 64];
    // SAFETY: buf has room for data.len() bytes and file was rewound.
    let read = unsafe { fread(buf.as_mut_ptr().cast(), 1, data.len(), file) };
    assert_eq!(read, data.len());
    assert_eq!(&buf[..data.len()], data);

    // SAFETY: This is the only close of our stream.
    assert_eq!(unsafe { fclose(file) }, 0);
    let _ = fs::remove_file(&path);
}
