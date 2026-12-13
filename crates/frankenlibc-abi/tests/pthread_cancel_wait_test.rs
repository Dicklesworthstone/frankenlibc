#![cfg(target_os = "linux")]

//! Exercise the production native cancellation adapters in a real test target.
//! `pthread_abi` is excluded from library unit tests, so filtering its nested
//! tests with `--lib` would silently execute no tests.

// Keep the real signal handler, guard and stack-pointer capture together
// in the ABI crate. This target only imports the complete operation.
use frankenlibc_abi::pthread_abi::pinned_socket_fallback;

mod malloc_abi {
    pub(crate) fn known_remaining(address: usize) -> Option<usize> {
        frankenlibc_abi::malloc_abi::malloc_known_remaining_for_tests(
            address as *const std::ffi::c_void,
        )
    }
}
#[path = "../src/iov_snapshot.rs"]
mod iov_snapshot;
mod io_abi {
    pub(crate) use crate::iov_snapshot;
}

#[path = "../src/pthread_cancel_poll.rs"]
#[expect(
    dead_code,
    reason = "production adapter entrypoints are unused in this helper test target"
)]
mod cancel_poll;
#[path = "../src/pthread_cancel_wait.rs"]
#[expect(
    dead_code,
    reason = "production adapter entrypoints are unused in this helper test target"
)]
mod cancel_wait;
