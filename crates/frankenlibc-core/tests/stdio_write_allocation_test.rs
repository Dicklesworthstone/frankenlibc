//! Native output must report allocation failure without aborting or losing
//! bytes accepted by an earlier call. Denial is local to the current test
//! thread, so the test harness and concurrent tests retain their allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use frankenlibc_core::errno::{EBADF, ENOMEM};
use frankenlibc_core::stdio::buffer::UserBuffer;
use frankenlibc_core::stdio::{BufMode, OpenFlags, StdioStream, StreamBuffer};

thread_local! {
    static DENY_ALLOCATION: Cell<bool> = const { Cell::new(false) };
    static DENIED_COUNT: Cell<usize> = const { Cell::new(0) };
}

struct FailingAllocator;

fn allocation_denied() -> bool {
    if DENY_ALLOCATION.try_with(Cell::get).unwrap_or(false) {
        let _ = DENIED_COUNT.try_with(|count| count.set(count.get() + 1));
        true
    } else {
        false
    }
}

// SAFETY: successful operations and all deallocations use System with the
// original layout. A rejected allocation returns null as GlobalAlloc requires.
#[allow(unsafe_code)] // Test-only allocation boundary; stream operations remain safe Rust.
unsafe impl GlobalAlloc for FailingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if allocation_denied() {
            std::ptr::null_mut()
        } else {
            // SAFETY: forward the caller's valid allocation layout unchanged.
            unsafe { System.alloc(layout) }
        }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if allocation_denied() {
            std::ptr::null_mut()
        } else {
            // SAFETY: System initializes the allocation for the original layout.
            unsafe { System.alloc_zeroed(layout) }
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if allocation_denied() {
            std::ptr::null_mut()
        } else {
            // SAFETY: this live allocation came from System; retain its layout.
            unsafe { System.realloc(ptr, layout, size) }
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: every non-null allocation in this boundary came from System.
        unsafe { System.dealloc(ptr, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

fn without_allocations<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            DENY_ALLOCATION.set(false);
        }
    }
    DENIED_COUNT.set(0);
    DENY_ALLOCATION.set(true);
    let restore = Restore;
    let result = operation();
    drop(restore);
    (result, DENIED_COUNT.get())
}

fn output(mode: BufMode) -> StdioStream {
    let mut stream = StdioStream::with_mode(
        7,
        OpenFlags {
            writable: true,
            ..Default::default()
        },
        mode,
    );
    assert!(stream.set_buffering(mode, 128));
    stream
}

#[test]
fn cold_full_and_line_output_fail_without_changing_position_or_status_history() {
    for mode in [BufMode::Full, BufMode::Line] {
        let mut stream = output(mode);
        stream.set_offset(7);
        stream.set_eof();
        let (result, denied) = without_allocations(|| stream.buffer_write(b"x"));
        assert_eq!(result.unwrap_err(), ENOMEM);
        assert!(denied > 0, "the test must reach a real allocation");
        assert!(stream.is_error());
        assert!(stream.is_eof());
        assert_eq!(stream.offset(), 7);
        assert!(stream.pending_flush().is_empty());

        stream.clear_err();
        let result = stream.buffer_write(b"x").unwrap();
        assert_eq!(result.buffered, 1);
        assert!(!result.flush_needed);
        assert_eq!(stream.pending_flush(), b"x");
        assert!(!stream.is_error());
    }
}

#[test]
fn failed_flush_staging_preserves_prefix_and_retry_emits_every_byte_once() {
    for mode in [BufMode::Full, BufMode::Line] {
        let mut stream = output(mode);
        stream.buffer_write(b"old:").unwrap();
        stream.set_offset(4);
        let mut payload = [b'x'; 4096];
        if mode == BufMode::Line {
            payload[4095] = b'\n';
        }
        let (result, denied) = without_allocations(|| stream.buffer_write(&payload));
        assert_eq!(result.unwrap_err(), ENOMEM);
        assert!(denied > 0);
        assert!(stream.is_error());
        assert_eq!(stream.pending_flush(), b"old:");
        assert_eq!(stream.offset(), 4);

        stream.clear_err();
        let result = stream.buffer_write(&payload).unwrap();
        assert!(result.flush_needed);
        assert_eq!(result.flushed_from_buffer, 4);
        assert_eq!(result.flush_data.len() - 4 + result.buffered, payload.len());
        let mut emitted = result.flush_data.into_owned();
        emitted.extend_from_slice(stream.pending_flush());
        assert_eq!(&emitted[..4], b"old:");
        assert_eq!(&emitted[4..], &payload);
        assert!(!stream.is_error());
    }
}

#[test]
fn every_fast_output_path_falls_back_without_aborting_or_advancing() {
    for operation in 0..5 {
        let mode = if operation == 4 {
            BufMode::Line
        } else {
            BufMode::Full
        };
        let mut stream = output(mode);
        let ((accepted, error), denied) = without_allocations(|| {
            let accepted = match operation {
                0 => stream.fast_putc(b'x'),
                1 => stream.fast_write(b"body"),
                2 => stream.fast_puts(b"body"),
                _ => stream.fast_write_line_or_full(b"body"),
            };
            (accepted, stream.buffer_write(b"body").unwrap_err())
        });
        assert!(!accepted);
        assert_eq!(error, ENOMEM);
        assert!(denied >= 2);
        assert_eq!(stream.offset(), 0);
        assert!(stream.pending_flush().is_empty());
        assert!(stream.is_error());
    }
}

#[derive(Debug)]
struct BorrowedBytes([u8; 128]);

impl UserBuffer for BorrowedBytes {
    fn storage_window(&self) -> (usize, usize) {
        (self.0.as_ptr() as usize, self.0.len())
    }

    fn bytes(&self) -> &[u8] {
        &self.0
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

#[test]
fn already_allocated_and_caller_supplied_output_storage_stays_usable() {
    for borrowed in [false, true] {
        let mut stream = output(BufMode::Full);
        if borrowed {
            stream.use_borrowed_buffer(Box::new(BorrowedBytes([0; 128])));
        } else {
            stream.buffer_write(b"old:").unwrap();
            stream.mark_flushed();
        }
        let (accepted, denied) = without_allocations(|| stream.fast_puts(b"still works"));
        assert!(accepted);
        assert_eq!(denied, 0);
        assert_eq!(stream.pending_flush(), b"still works\n");
        assert_eq!(stream.offset(), 12);
        assert!(!stream.is_error());

        let payload = [b'x'; 256];
        let (result, denied) = without_allocations(|| stream.buffer_write(&payload));
        assert_eq!(result.unwrap_err(), ENOMEM);
        assert!(denied > 0);
        assert_eq!(stream.pending_flush(), b"still works\n");
        assert_eq!(stream.offset(), 12);
    }
}

#[test]
fn empty_write_and_unbuffered_output_do_not_allocate() {
    let mut line = output(BufMode::Line);
    let (result, denied) = without_allocations(|| line.buffer_write(&[]));
    assert_eq!(result.unwrap().buffered, 0);
    assert_eq!(denied, 0);
    assert!(line.pending_flush().is_empty());

    let mut direct = StreamBuffer::unbuffered();
    let bytes = b"direct output";
    let (result, denied) = without_allocations(|| direct.write(bytes));
    let result = result.unwrap();
    assert_eq!(denied, 0);
    assert!(result.flush_needed);
    assert_eq!(result.flush_data.as_ptr(), bytes.as_ptr());
    assert_eq!(result.flush_data.as_ref(), bytes);
}

#[test]
fn read_only_stream_reports_ebadf_without_attempting_allocation() {
    let mut stream = StdioStream::new(7, OpenFlags::default());
    let (result, denied) = without_allocations(|| stream.buffer_write(b"x"));
    assert_eq!(result.unwrap_err(), EBADF);
    assert_eq!(denied, 0);
    assert!(stream.is_error());
    assert_eq!(stream.offset(), 0);
}
