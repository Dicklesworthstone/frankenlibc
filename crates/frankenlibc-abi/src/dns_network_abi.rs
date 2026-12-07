//! Native NSS DNS provider for struct netent.

use super::{
    NSS_NO_RECOVERY, NSS_STATUS_NOTFOUND, NSS_STATUS_SUCCESS, NSS_STATUS_TRYAGAIN,
    NSS_STATUS_UNAVAIL, NetEnt, NetworkKey, current_abi_errno, nss_files_host_status,
    nss_set_errnop, read_c_string_bytes, set_abi_errno, tracked_object_fits,
    tracked_output_capacity,
};
use frankenlibc_core::dns_transport::network::{
    ALIAS_SLOTS, ptr_number, ptr_targets, reverse_name, short_number,
};
use frankenlibc_core::resolv::dns::{qclass, qtype};
use std::ffi::{c_char, c_int, c_void};

pub(super) unsafe fn lookup(
    key: NetworkKey,
    result: *mut c_void,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
    h_errnop: *mut c_int,
) -> c_int {
    if matches!(key, NetworkKey::Address(_, family) if family != libc::AF_INET)
        || (!errnop.is_null() && !tracked_object_fits(errnop))
        || (!h_errnop.is_null() && !tracked_object_fits(h_errnop))
    {
        return NSS_STATUS_UNAVAIL;
    }
    let failure = |error| unsafe { nss_files_host_status(Err(error), errnop, h_errnop) };
    if !tracked_object_fits(result.cast::<NetEnt>()) || buffer.is_null() {
        return failure(libc::EINVAL);
    }

    let saved_errno = current_abi_errno();
    let mut name = match key {
        NetworkKey::Name(name) => {
            // SAFETY: copy the bounded input before it can overlap output.
            let Some(bytes) = (unsafe { read_c_string_bytes(name) }) else {
                return failure(libc::EINVAL);
            };
            bytes
        }
        NetworkKey::Address(number, _) => reverse_name(number).into_bytes(),
    };
    name.push(0);
    // A TCP DNS message has a 16-bit size. Keep large replies off the thread
    // stack and never reissue a successful query just to grow its result.
    let mut packet = Vec::new();
    if packet.try_reserve_exact(u16::MAX as usize).is_err() {
        return failure(libc::ENOMEM);
    }
    packet.resize(u16::MAX as usize, 0u8);
    let query = match key {
        NetworkKey::Name(_) => crate::resolv_state::global::search,
        NetworkKey::Address(..) => crate::resolv_state::global::query,
    };
    // SAFETY: the copied question is terminated, and packet owns its complete span.
    let length = unsafe {
        query(
            name.as_ptr().cast(),
            qclass::IN.into(),
            qtype::PTR.into(),
            packet.as_mut_ptr().cast(),
            packet.len() as c_int,
        )
    };
    if length < 0 {
        let error = current_abi_errno();
        // GNU's by-name provider publishes errno to the explicit slot. The
        // address provider restores incoming errno without changing that slot.
        unsafe {
            match key {
                NetworkKey::Name(_) => nss_set_errnop(errnop, error),
                NetworkKey::Address(..) => set_abi_errno(saved_errno),
            }
        }
        return if matches!(
            error,
            libc::ECONNREFUSED | libc::EPFNOSUPPORT | libc::EAFNOSUPPORT
        ) {
            NSS_STATUS_UNAVAIL
        } else {
            NSS_STATUS_NOTFOUND
        };
    }

    let capacity = tracked_output_capacity(buffer, buflen);
    let padding = buffer.align_offset(align_of::<*mut c_char>());
    let text_start = padding + size_of::<[*mut c_char; ALIAS_SLOTS]>();
    if capacity < text_start {
        return failure(libc::ERANGE);
    }
    let targets = match packet
        .get(..length as usize)
        .and_then(|wire| ptr_targets(wire).ok())
    {
        Some(targets) => targets,
        None => {
            // SAFETY: malformed DNS data belongs to the resolver's own error cell.
            unsafe { *crate::resolv_abi::__h_errno_location() = NSS_NO_RECOVERY };
            return NSS_STATUS_UNAVAIL;
        }
    };
    if targets.text_capacity > capacity - text_start {
        return failure(libc::ERANGE);
    }
    let number = match key {
        NetworkKey::Address(number, _) if !targets.names.is_empty() => Some(short_number(number)),
        NetworkKey::Address(..) => None,
        NetworkKey::Name(_) => targets.names.iter().find_map(|name| ptr_number(name)),
    };
    let Some(number) = number else {
        // SAFETY: this is the calling thread's canonical resolver error.
        unsafe { *crate::resolv_abi::__h_errno_location() = 2 }; // TRY_AGAIN
        return NSS_STATUS_TRYAGAIN;
    };

    // SAFETY: all strings and the aligned NULL-terminated pointer table fit
    // the caller's admitted buffer. Only publish fields after copying names.
    unsafe {
        let table = buffer.add(padding).cast::<*mut c_char>();
        let mut text = buffer.add(text_start);
        for (index, name) in targets.names.iter().enumerate() {
            table.add(index).write(text);
            std::ptr::copy_nonoverlapping(name.as_ptr().cast(), text, name.len());
            text.add(name.len()).write(0);
            text = text.add(name.len() + 1);
        }
        table.add(targets.names.len()).write(std::ptr::null_mut());
        let output = result.cast::<NetEnt>();
        (*output).n_addrtype = libc::AF_INET;
        (*output).n_net = number;
        (*output).n_aliases = match key {
            NetworkKey::Name(_) => table,
            NetworkKey::Address(..) => {
                (*output).n_name = table.read();
                table.add(1)
            }
        };
    }
    NSS_STATUS_SUCCESS
}
