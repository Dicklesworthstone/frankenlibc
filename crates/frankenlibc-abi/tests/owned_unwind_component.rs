//! Compile the unwinder's inline tests without replacing libtest's own unwinder.
//! The C++ component gate also uses these host boundaries when building its DSO.
//! The feature-enabled Cargo build has its own owned_unwind_abi_test target.
#![cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    not(all(test, feature = "owned-unwind-stub"))
))]
#![cfg_attr(test, feature(f128))]

pub mod dlfcn_abi {
    use std::ffi::{c_int, c_void};

    unsafe extern "C-unwind" {
        pub fn dl_iterate_phdr(
            callback: Option<
                unsafe extern "C-unwind" fn(*mut libc::dl_phdr_info, usize, *mut c_void) -> c_int,
            >,
            data: *mut c_void,
        ) -> c_int;
    }
}

pub mod pthread_abi {
    use std::ffi::c_void;
    use std::ptr::{NonNull, null, null_mut};

    fn image_base(address: *const c_void) -> Option<NonNull<c_void>> {
        let mut info = libc::Dl_info {
            dli_fname: null(),
            dli_fbase: null_mut(),
            dli_sname: null(),
            dli_saddr: null_mut(),
        };
        // SAFETY: dladdr treats address as a lookup key and info is writable.
        if unsafe { libc::dladdr(address, &mut info) } == 0 {
            return None;
        }
        NonNull::new(info.dli_fbase)
    }

    pub fn address_is_inside_this_object(address: usize) -> bool {
        let own = image_base(address_is_inside_this_object as *const () as *const _);
        own.is_some() && own == image_base(address as *const _)
    }
}

pub mod malloc_abi {
    // Host allocations never enter the standalone allocator or its size table.
    pub fn in_allocator_reentry_context() -> bool {
        false
    }

    pub fn known_remaining(_address: usize) -> Option<usize> {
        None
    }
}

pub mod stdlib_abi {
    pub fn secure_environment_allowed() -> bool {
        // SAFETY: errno is thread-local and getauxval reads the host's startup
        // vector. Preserve the caller's errno and deny an unavailable AT_SECURE.
        unsafe {
            let errno = libc::__errno_location();
            let saved = *errno;
            *errno = 0;
            let allowed = libc::getauxval(libc::AT_SECURE) == 0 && *errno == 0;
            *errno = saved;
            allowed
        }
    }

    /// # Safety
    /// The caller must prevent environment mutation while using the result.
    pub unsafe fn native_getenv(name: &[u8]) -> *mut libc::c_char {
        let Ok(name) = std::ffi::CString::new(name) else {
            return std::ptr::null_mut();
        };
        // SAFETY: name is NUL-terminated and lives through the lookup.
        unsafe { libc::getenv(name.as_ptr()) }
    }
}

pub mod signal_abi {
    // The host's own restorer is recognized by the fault-checked instruction
    // decoder. This entry supplies the component's distinct restorer address.
    #[unsafe(naked)]
    unsafe extern "C" fn component_rt_sigreturn() -> ! {
        // SAFETY: the only valid entry is from a Linux x86-64 signal frame.
        std::arch::naked_asm!("mov rax, 15", "syscall");
    }

    pub fn signal_restorer_trampoline_addr() -> usize {
        component_rt_sigreturn as *const () as usize
    }
}

#[allow(dead_code)]
#[path = "../src/iov_snapshot.rs"]
pub mod iov_snapshot;
pub mod io_abi {
    pub use super::iov_snapshot;
}

#[path = "../src/owned_unwind_abi.rs"]
pub mod owned_unwind_abi;
