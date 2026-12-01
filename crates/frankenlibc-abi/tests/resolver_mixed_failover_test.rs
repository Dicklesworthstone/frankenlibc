//! Mixed UDP failures must not suppress the final bare-name search candidate.
//! Both providers use real loopback sockets; GNU symbols resolve independently.
#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::ffi::{c_char, c_int, c_void};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use frankenlibc_abi::glibc_internal_abi::{__res_nclose, __res_nsearch, __res_nsend};
use frankenlibc_abi::resolv_state::{
    RES_DEFNAMES, RES_DNSRCH, RES_INIT, RES_NOALIASES, RES_RECURSE, State,
};
use frankenlibc_core::resolv::dns::{DnsMessage, qtype};

#[path = "common/dlsym_oracle.rs"]
mod dlsym_oracle;

type Send = unsafe extern "C" fn(*mut c_void, *const c_void, c_int, *mut c_void, c_int) -> c_int;
type Search =
    unsafe extern "C" fn(*mut c_void, *const c_char, c_int, c_int, *mut c_void, c_int) -> c_int;
type Close = unsafe extern "C" fn(*mut c_void);
type Errno = unsafe extern "C" fn() -> *mut c_int;

struct Provider {
    name: &'static str,
    send: Send,
    search: Search,
    close: Close,
    errno: Errno,
}

fn providers() -> [Provider; 2] {
    let native_errno = frankenlibc_abi::errno_abi::__errno_location;
    [
        Provider {
            name: "native",
            send: __res_nsend,
            search: __res_nsearch,
            close: __res_nclose,
            errno: native_errno,
        },
        Provider {
            name: "GNU",
            // SAFETY: these types match the C declarations; the helper rejects
            // an oracle that resolves to the corresponding native entry.
            send: unsafe { dlsym_oracle::host_fn(c"res_nsend", __res_nsend as *const ()) },
            search: unsafe { dlsym_oracle::host_fn(c"res_nsearch", __res_nsearch as *const ()) },
            close: unsafe { dlsym_oracle::host_fn(c"__res_nclose", __res_nclose as *const ()) },
            errno: unsafe { dlsym_oracle::host_fn(c"__errno_location", native_errno as *const ()) },
        },
    ]
}

fn configured(endpoints: [SocketAddr; 2]) -> State {
    let mut state = State::zeroed();
    state.options = RES_INIT | RES_RECURSE | RES_DEFNAMES | RES_DNSRCH | RES_NOALIASES;
    state.retrans = 1;
    state.retry = 1;
    state.nscount = 2;
    state.ndots_nsort = if cfg!(target_endian = "little") {
        1
    } else {
        1 << 28
    };
    state.dnsrch[0] = c"suffix.test".as_ptr().cast_mut();
    state.vcsock = -1;
    // Initialize the extension before either provider creates sockets.
    state.extension.ext.nssocks = [-1; 3];
    for (slot, endpoint) in state.nsaddr_list.iter_mut().zip(endpoints) {
        let SocketAddr::V4(endpoint) = endpoint else {
            panic!("IPv4 fixture")
        };
        slot.sin_family = libc::AF_INET as _;
        slot.sin_port = endpoint.port().to_be();
        slot.sin_addr.s_addr = u32::from_ne_bytes(endpoint.ip().octets());
    }
    state
}

fn refused_endpoint() -> (UdpSocket, SocketAddr) {
    // Reserve the port on another loopback address so no wildcard listener
    // can claim it while the test runs. The selected endpoint has no UDP peer.
    let guard = UdpSocket::bind("127.0.0.1:0").unwrap();
    let endpoint = SocketAddr::from(([127, 0, 0, 2], guard.local_addr().unwrap().port()));
    (guard, endpoint)
}

fn query() -> Vec<u8> {
    let mut wire = vec![0; 512];
    let length = DnsMessage::new_query(0x3142, b"found", qtype::A)
        .unwrap()
        .encode(&mut wire)
        .unwrap();
    wire.truncate(length);
    wire
}

fn call(
    provider: &Provider,
    state: &mut State,
    search: bool,
    output: &mut [u8],
) -> (c_int, c_int, c_int) {
    let sent = query();
    // SAFETY: caller-owned state and buffers stay live throughout the calls.
    // Close releases each provider's sockets after recording the result.
    unsafe {
        *(provider.errno)() = 0;
        let pointer = (state as *mut State).cast();
        let result = if search {
            (provider.search)(
                pointer,
                c"found".as_ptr(),
                1,
                1,
                output.as_mut_ptr().cast(),
                output.len() as _,
            )
        } else {
            (provider.send)(
                pointer,
                sent.as_ptr().cast(),
                sent.len() as _,
                output.as_mut_ptr().cast(),
                output.len() as _,
            )
        };
        let error = *(provider.errno)();
        let host_error = state.res_h_errno;
        (provider.close)(pointer);
        (result, error, host_error)
    }
}

#[test]
fn timeout_and_refusal_preserve_raw_errno_and_the_bare_search_fallback() {
    for provider in providers() {
        for reverse in [false, true] {
            for search in [true, false] {
                let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_millis(50)))
                    .unwrap();
                let (_guard, refused) = refused_endpoint();
                let mut endpoints = [socket.local_addr().unwrap(), refused];
                if reverse {
                    endpoints.reverse();
                }
                let mut state = configured(endpoints);
                let stopped = Arc::new(AtomicBool::new(false));
                let stop = Arc::clone(&stopped);
                let worker = thread::spawn(move || {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let mut names = Vec::new();
                    while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
                        let mut wire = [0; 512];
                        let (n, peer) = match socket.recv_from(&mut wire) {
                            Ok(received) => received,
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                                ) =>
                            {
                                continue;
                            }
                            Err(error) => panic!("DNS fixture: {error}"),
                        };
                        let question = DnsMessage::decode(&wire[..n]).unwrap().questions.remove(0);
                        assert_eq!(question.qtype, qtype::A);
                        names.push(question.qname.clone());
                        // Deliberately drop the suffix question. Only the bare
                        // candidate has a usable A answer.
                        if search && question.qname == b"found" {
                            let mut answer = wire[..n].to_vec();
                            answer[2] |= 0x80;
                            answer[3] = 0x80;
                            answer[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
                            answer.extend_from_slice(&[
                                0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 91,
                            ]);
                            socket.send_to(&answer, peer).unwrap();
                        }
                    }
                    names
                });
                let mut output = [0xa5; 514];
                state.res_h_errno = 71;
                let (result, error, host_error) =
                    call(&provider, &mut state, search, &mut output[1..513]);
                stopped.store(true, Ordering::Release);
                let names = worker.join().unwrap();
                let context = format!("{} reverse={reverse} search={search}", provider.name);
                assert_eq!((output[0], output[513]), (0xa5, 0xa5), "{context}");
                if search {
                    assert_eq!(
                        names,
                        [b"found.suffix.test".to_vec(), b"found".to_vec()],
                        "{context}"
                    );
                    assert_eq!(result, 39, "{context} errno={error}");
                    assert_eq!(output[result as usize], 91, "{context}");
                    assert_eq!(host_error, 2, "{context}");
                } else {
                    assert_eq!(names, [b"found".to_vec()], "{context}");
                    assert_eq!(result, -1, "{context}");
                    assert_eq!(error, libc::ETIMEDOUT, "{context}");
                    assert_eq!(host_error, 71, "{context}");
                }
            }
        }
    }
}

#[test]
fn every_nameserver_refusing_remains_distinct_from_a_timeout() {
    for provider in providers() {
        let (_first_guard, first) = refused_endpoint();
        let (_second_guard, second) = refused_endpoint();
        for search in [false, true] {
            let mut state = configured([first, second]);
            let mut output = [0xa5; 512];
            let (result, error, _) = call(&provider, &mut state, search, &mut output);
            assert_eq!(result, -1, "{} search={search}", provider.name);
            assert_eq!(
                error,
                libc::ECONNREFUSED,
                "{} search={search}",
                provider.name
            );
        }
    }
}
