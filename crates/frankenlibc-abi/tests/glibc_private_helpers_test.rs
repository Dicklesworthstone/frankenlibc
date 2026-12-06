#![cfg(target_os = "linux")]

//! glibc's GLIBC_PRIVATE allocation helpers, which glibc's own programs and
//! modules link against and which therefore bind to fl's exports under
//! preload: `__libc_scratch_buffer_*` (gencat, pldd, libnss_compat),
//! `__libc_dynarray_*` (getent), `__libc_alloc_buffer_*` and
//! `__open_catalog` (gencat). They used to be always-fail stubs, so
//! `getent initgroups` printed "Could not allocate group list" and gencat
//! could not update a catalog.
//!
//! Each case drives fl's implementation and host glibc's (looked up with
//! dlvsym(..., "GLIBC_PRIVATE")) through the same operations and compares
//! the observable state: return values, lengths, element counts, contents.

use std::ffi::{CString, c_char, c_int, c_void};

fn host<T: Copy>(name: &str) -> T {
    assert_eq!(std::mem::size_of::<T>(), std::mem::size_of::<usize>());
    let lib = unsafe { libc::dlopen(c"libc.so.6".as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
    assert!(!lib.is_null(), "libc.so.6 is loaded");
    let cname = CString::new(name).unwrap();
    let sym = unsafe { libc::dlvsym(lib, cname.as_ptr(), c"GLIBC_PRIVATE".as_ptr()) };
    assert!(!sym.is_null(), "host glibc exports {name}@GLIBC_PRIVATE");
    unsafe { std::mem::transmute_copy(&sym) }
}

#[repr(C)]
struct ScratchBuffer {
    data: *mut c_void,
    length: usize,
    space: Space,
}

#[repr(C, align(16))]
struct Space([u8; 1024]);

impl ScratchBuffer {
    fn new() -> Box<Self> {
        let mut b = Box::new(Self {
            data: std::ptr::null_mut(),
            length: 1024,
            space: Space([0; 1024]),
        });
        b.data = b.space.0.as_mut_ptr().cast();
        b
    }
    fn on_heap(&self) -> bool {
        self.data != self.space.0.as_ptr() as *mut c_void
    }
}

type GrowFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type SetArrayFn = unsafe extern "C" fn(*mut c_void, usize, usize) -> c_int;
type FreeFn = unsafe extern "C" fn(*mut c_void);

struct Scratch {
    grow: GrowFn,
    grow_preserve: GrowFn,
    set_array_size: SetArrayFn,
    free: FreeFn,
}

fn scratch_impls() -> [Scratch; 2] {
    [
        Scratch {
            grow: frankenlibc_abi::unistd_abi::__libc_scratch_buffer_grow,
            grow_preserve: frankenlibc_abi::unistd_abi::__libc_scratch_buffer_grow_preserve,
            set_array_size: frankenlibc_abi::unistd_abi::__libc_scratch_buffer_set_array_size,
            free: frankenlibc_abi::malloc_abi::free,
        },
        Scratch {
            grow: host("__libc_scratch_buffer_grow"),
            grow_preserve: host("__libc_scratch_buffer_grow_preserve"),
            set_array_size: host("__libc_scratch_buffer_set_array_size"),
            free: libc::free,
        },
    ]
}

/// One scenario's observations for an implementation.
fn scratch_transcript(imp: &Scratch) -> Vec<String> {
    let mut log = Vec::new();
    let mut b = ScratchBuffer::new();
    let p = &mut *b as *mut ScratchBuffer as *mut c_void;
    unsafe {
        // grow discards; the buffer moves to the heap at twice the size.
        let ok = (imp.grow)(p);
        log.push(format!(
            "grow ok={ok} len={} heap={}",
            b.length,
            b.on_heap()
        ));
        // grow_preserve keeps the bytes.
        for i in 0..b.length {
            *b.data.cast::<u8>().add(i) = (i % 251) as u8;
        }
        let ok = (imp.grow_preserve)(p);
        let kept = (0..2048).all(|i| *b.data.cast::<u8>().add(i) == (i % 251) as u8);
        log.push(format!(
            "grow_preserve ok={ok} len={} kept={kept}",
            b.length
        ));
        // Fits already: nothing changes.
        let ok = (imp.set_array_size)(p, 100, 40);
        log.push(format!("set_array_size small ok={ok} len={}", b.length));
        let ok = (imp.set_array_size)(p, 1000, 10);
        log.push(format!("set_array_size grow ok={ok} len={}", b.length));
        // Overflow fails and leaves the inline buffer behind.
        let ok = (imp.set_array_size)(p, usize::MAX / 2, 3);
        log.push(format!(
            "set_array_size overflow ok={ok} len={} heap={}",
            b.length,
            b.on_heap()
        ));
        // grow_preserve from the inline space copies it out.
        b.space.0[..4].copy_from_slice(b"abcd");
        let ok = (imp.grow_preserve)(p);
        log.push(format!(
            "grow_preserve inline ok={ok} len={} head={:?}",
            b.length,
            std::slice::from_raw_parts(b.data.cast::<u8>(), 4)
        ));
        if b.on_heap() {
            (imp.free)(b.data);
        }
    }
    log
}

#[test]
fn scratch_buffer_matches_host_glibc() {
    let [fl, glibc] = scratch_impls();
    assert_eq!(scratch_transcript(&fl), scratch_transcript(&glibc));
}

#[repr(C)]
struct Dynarray {
    used: usize,
    allocated: usize,
    array: *mut c_void,
}

#[repr(C)]
struct Finalized {
    array: *mut c_void,
    length: usize,
}

type EnlargeFn = unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> c_int;
type ResizeFn = unsafe extern "C" fn(*mut c_void, usize, *mut c_void, usize) -> c_int;
type FinalizeFn = unsafe extern "C" fn(*mut c_void, *mut c_void, usize, *mut c_void) -> c_int;

struct Dyn {
    enlarge: EnlargeFn,
    resize: ResizeFn,
    resize_clear: ResizeFn,
    finalize: FinalizeFn,
    free: FreeFn,
}

fn dyn_impls() -> [Dyn; 2] {
    use frankenlibc_abi::unistd_abi as u;
    [
        Dyn {
            enlarge: u::__libc_dynarray_emplace_enlarge,
            resize: u::__libc_dynarray_resize,
            resize_clear: u::__libc_dynarray_resize_clear,
            finalize: u::__libc_dynarray_finalize,
            free: frankenlibc_abi::malloc_abi::free,
        },
        Dyn {
            enlarge: host("__libc_dynarray_emplace_enlarge"),
            resize: host("__libc_dynarray_resize"),
            resize_clear: host("__libc_dynarray_resize_clear"),
            finalize: host("__libc_dynarray_finalize"),
            free: libc::free,
        },
    ]
}

fn dyn_transcript(imp: &Dyn) -> Vec<String> {
    let mut log = Vec::new();
    // A u32 dynarray with a 4-element scratch area, as DYNARRAY_INITIAL_SIZE
    // sets it up.
    let mut scratch = [0u32; 4];
    let scratch_ptr = scratch.as_mut_ptr().cast::<c_void>();
    let mut list = Dynarray {
        used: 0,
        allocated: 4,
        array: scratch_ptr,
    };
    let l = &mut list as *mut Dynarray as *mut c_void;
    unsafe {
        for i in 0..4 {
            *scratch_ptr.cast::<u32>().add(i) = 10 + i as u32;
        }
        list.used = 4;
        let ok = (imp.enlarge)(l, scratch_ptr, 4);
        let moved = list.array != scratch_ptr;
        let kept: Vec<u32> = (0..4).map(|i| *list.array.cast::<u32>().add(i)).collect();
        log.push(format!(
            "enlarge ok={ok} allocated={} moved={moved} kept={kept:?}",
            list.allocated
        ));
        let ok = (imp.enlarge)(l, scratch_ptr, 4);
        log.push(format!(
            "enlarge again ok={ok} allocated={}",
            list.allocated
        ));
        let ok = (imp.resize)(l, 5, scratch_ptr, 4);
        log.push(format!(
            "resize within ok={ok} used={} allocated={}",
            list.used, list.allocated
        ));
        let ok = (imp.resize)(l, 40, scratch_ptr, 4);
        log.push(format!(
            "resize grow ok={ok} used={} allocated={}",
            list.used, list.allocated
        ));
        // Shrinking goes through plain resize: glibc's own resize_clear is
        // only ever called to grow (its dynarray skeleton shrinks inline) and
        // underflows its memset when asked to shrink.
        let ok = (imp.resize)(l, 2, scratch_ptr, 4);
        log.push(format!("resize shrink ok={ok} used={}", list.used));
        let ok = (imp.resize_clear)(l, 60, scratch_ptr, 4);
        let zeros = (2..60).all(|i| *list.array.cast::<u32>().add(i) == 0);
        log.push(format!(
            "resize_clear grow ok={ok} used={} allocated={} zeroed={zeros}",
            list.used, list.allocated
        ));
        let ok = (imp.resize)(l, usize::MAX / 2, scratch_ptr, 4);
        log.push(format!("resize overflow ok={ok} used={}", list.used));
        let mut out = Finalized {
            array: std::ptr::null_mut(),
            length: 0,
        };
        let ok = (imp.finalize)(l, scratch_ptr, 4, (&mut out as *mut Finalized).cast());
        let head: Vec<u32> = (0..2).map(|i| *out.array.cast::<u32>().add(i)).collect();
        log.push(format!(
            "finalize ok={ok} length={} head={head:?}",
            out.length
        ));
        (imp.free)(out.array);

        // An empty list finalizes to NULL/0 and frees its heap array.
        let mut empty = Dynarray {
            used: 0,
            allocated: 4,
            array: scratch_ptr,
        };
        let e = &mut empty as *mut Dynarray as *mut c_void;
        let _ = (imp.enlarge)(e, scratch_ptr, 4);
        let ok = (imp.finalize)(e, scratch_ptr, 4, (&mut out as *mut Finalized).cast());
        log.push(format!(
            "finalize empty ok={ok} null={} length={}",
            out.array.is_null(),
            out.length
        ));
        // A list in the error state (allocated == SIZE_MAX) does not finalize.
        let mut failed = Dynarray {
            used: 0,
            allocated: usize::MAX,
            array: std::ptr::null_mut(),
        };
        let ok = (imp.finalize)(
            (&mut failed as *mut Dynarray).cast(),
            scratch_ptr,
            4,
            (&mut out as *mut Finalized).cast(),
        );
        log.push(format!("finalize failed-list ok={ok}"));
    }
    log
}

#[test]
fn dynarray_matches_host_glibc() {
    let [fl, glibc] = dyn_impls();
    assert_eq!(dyn_transcript(&fl), dyn_transcript(&glibc));
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AllocBuffer {
    current: usize,
    end: usize,
}

type AllocateFn = unsafe extern "C" fn(usize, *mut *mut c_void) -> AllocBuffer;
type AllocArrayFn = unsafe extern "C" fn(*mut AllocBuffer, usize, usize, usize) -> *mut c_void;
type CopyBytesFn = unsafe extern "C" fn(AllocBuffer, *const c_void, usize) -> AllocBuffer;
type CopyStringFn = unsafe extern "C" fn(AllocBuffer, *const c_char) -> AllocBuffer;

#[test]
fn alloc_buffer_matches_host_glibc() {
    let fl: (AllocateFn, AllocArrayFn, CopyBytesFn, CopyStringFn, FreeFn) = unsafe {
        use frankenlibc_abi::unistd_abi as u;
        (
            std::mem::transmute::<*const (), AllocateFn>(
                u::__libc_alloc_buffer_allocate as *const (),
            ),
            std::mem::transmute::<*const (), AllocArrayFn>(
                u::__libc_alloc_buffer_alloc_array as *const (),
            ),
            std::mem::transmute::<*const (), CopyBytesFn>(
                u::__libc_alloc_buffer_copy_bytes as *const (),
            ),
            std::mem::transmute::<*const (), CopyStringFn>(
                u::__libc_alloc_buffer_copy_string as *const (),
            ),
            frankenlibc_abi::malloc_abi::free,
        )
    };
    let glibc: (AllocateFn, AllocArrayFn, CopyBytesFn, CopyStringFn, FreeFn) = (
        host("__libc_alloc_buffer_allocate"),
        host("__libc_alloc_buffer_alloc_array"),
        host("__libc_alloc_buffer_copy_bytes"),
        host("__libc_alloc_buffer_copy_string"),
        libc::free,
    );
    let run = |(allocate, alloc_array, copy_bytes, copy_string, free): (
        AllocateFn,
        AllocArrayFn,
        CopyBytesFn,
        CopyStringFn,
        FreeFn,
    )| unsafe {
        let mut log = Vec::new();
        let mut block: *mut c_void = std::ptr::null_mut();
        let mut buf = allocate(64, &mut block);
        let base = block as usize;
        log.push(format!(
            "allocate span={} at_block={}",
            buf.end - buf.current,
            buf.current == base
        ));
        let p = alloc_array(&mut buf, 1, 1, 3);
        log.push(format!("bytes at={}", p as usize - base));
        let p = alloc_array(&mut buf, 8, 8, 2);
        log.push(format!(
            "array at={} aligned={}",
            p as usize - base,
            (p as usize).is_multiple_of(8)
        ));
        buf = copy_string(buf, c"hello".as_ptr());
        buf = copy_bytes(buf, b"xyz".as_ptr().cast(), 3);
        log.push(format!("after copies used={}", buf.current - base));
        let text = std::slice::from_raw_parts(block.cast::<u8>().add(19), 9).to_vec();
        log.push(format!("copied={text:?}"));
        let p = alloc_array(&mut buf, 16, 8, 4);
        log.push(format!(
            "overflow null={} failed={}",
            p.is_null(),
            buf == AllocBuffer { current: 0, end: 0 }
        ));
        let after = copy_string(buf, c"z".as_ptr());
        log.push(format!(
            "copy after failure stays failed={}",
            after == AllocBuffer { current: 0, end: 0 }
        ));
        free(block);
        log
    };
    assert_eq!(run(fl), run(glibc));
}

mod nss_line_protocol {
    use std::ffi::{CStr, c_char, c_int, c_void};

    use frankenlibc_abi::{errno_abi, stdio_abi, unistd_abi};

    type ReadLine =
        unsafe extern "C-unwind" fn(*mut c_void, *mut c_char, usize, *mut i64) -> c_int;
    type ParseLine = unsafe extern "C-unwind" fn(*mut c_void, i64, c_int) -> c_int;
    type MemOpen = unsafe extern "C" fn(*mut c_void, usize, *const c_char) -> *mut c_void;
    type FdOpen = unsafe extern "C" fn(c_int, *const c_char) -> *mut c_void;
    type CookieOpen =
        unsafe extern "C" fn(*mut c_void, *const c_char, stdio_abi::CookieIoFuncs) -> *mut c_void;
    type FileStatus = unsafe extern "C-unwind" fn(*mut c_void) -> c_int;
    type FileTell = unsafe extern "C-unwind" fn(*mut c_void) -> i64;
    type FileLock = unsafe extern "C" fn(*mut c_void);
    type ErrnoLocation = unsafe extern "C" fn() -> *mut c_int;

    #[derive(Clone, Copy)]
    struct FileApi {
        open: MemOpen,
        fdopen: FdOpen,
        cookie_open: CookieOpen,
        close: FileStatus,
        tell: FileTell,
        eof: FileStatus,
        error: FileStatus,
        lock: FileLock,
        unlock: FileLock,
    }

    #[derive(Clone, Copy)]
    struct Api {
        name: &'static str,
        read: ReadLine,
        parse: ParseLine,
        errno: ErrnoLocation,
        file: FileApi,
    }

    unsafe fn host_symbol<F: Copy>(name: &CStr, private: bool, native: *const ()) -> F {
        assert_eq!(
            std::mem::size_of::<F>(),
            std::mem::size_of::<*mut c_void>()
        );
        // SAFETY: libc is already loaded; names are NUL-terminated constants.
        let library = unsafe {
            libc::dlopen(c"libc.so.6".as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD)
        };
        assert!(!library.is_null(), "GNU libc oracle must be available");
        let address = if private {
            unsafe { libc::dlvsym(library, name.as_ptr(), c"GLIBC_PRIVATE".as_ptr()) }
        } else {
            unsafe { libc::dlsym(library, name.as_ptr()) }
        };
        assert!(!address.is_null(), "GNU oracle must export {name:?}");
        assert_ne!(
            address as usize, native as usize,
            "{name:?}: the reference must not resolve to the candidate"
        );
        // SAFETY: each caller supplies the exact C function signature.
        unsafe { std::mem::transmute_copy(&address) }
    }

    fn implementations() -> [Api; 3] {
        let native = Api {
            name: "native helper / native FILE",
            read: unistd_abi::__nss_readline,
            parse: unistd_abi::__nss_parse_line_result,
            errno: errno_abi::__errno_location,
            file: FileApi {
                open: stdio_abi::fmemopen,
                fdopen: stdio_abi::fdopen,
                cookie_open: stdio_abi::fopencookie,
                close: stdio_abi::fclose,
                tell: stdio_abi::ftello64,
                eof: stdio_abi::feof_unlocked,
                error: stdio_abi::ferror_unlocked,
                lock: stdio_abi::flockfile,
                unlock: stdio_abi::funlockfile,
            },
        };
        // SAFETY: every signature above agrees with the corresponding GNU
        // declaration; private NSS symbols are explicitly version-pinned.
        let host = unsafe {
            Api {
                name: "GNU helper / GNU FILE",
                read: host_symbol(
                    c"__nss_readline",
                    true,
                    unistd_abi::__nss_readline as *const (),
                ),
                parse: host_symbol(
                    c"__nss_parse_line_result",
                    true,
                    unistd_abi::__nss_parse_line_result as *const (),
                ),
                errno: host_symbol(
                    c"__errno_location",
                    false,
                    errno_abi::__errno_location as *const (),
                ),
                file: FileApi {
                    open: host_symbol(c"fmemopen", false, stdio_abi::fmemopen as *const ()),
                    fdopen: host_symbol(c"fdopen", false, stdio_abi::fdopen as *const ()),
                    cookie_open: host_symbol(
                        c"fopencookie",
                        false,
                        stdio_abi::fopencookie as *const (),
                    ),
                    close: host_symbol(c"fclose", false, stdio_abi::fclose as *const ()),
                    tell: host_symbol(c"ftello64", false, stdio_abi::ftello64 as *const ()),
                    eof: host_symbol(
                        c"feof_unlocked",
                        false,
                        stdio_abi::feof_unlocked as *const (),
                    ),
                    error: host_symbol(
                        c"ferror_unlocked",
                        false,
                        stdio_abi::ferror_unlocked as *const (),
                    ),
                    lock: host_symbol(c"flockfile", false, stdio_abi::flockfile as *const ()),
                    unlock: host_symbol(c"funlockfile", false, stdio_abi::funlockfile as *const ()),
                },
            }
        };
        let foreign = Api {
            name: "native helper / GNU FILE",
            file: host.file,
            ..native
        };
        [native, host, foreign]
    }

    struct Stream {
        api: Api,
        pointer: *mut c_void,
        // fmemopen may retain the original allocation until fclose.
        _storage: Vec<u8>,
    }

    impl Stream {
        fn memory(api: Api, input: &[u8], mode: &CStr) -> Self {
            let mut storage = input.to_vec();
            // SAFETY: writable backing storage stays alive in this fixture.
            let pointer = unsafe {
                (api.file.open)(
                    storage.as_mut_ptr().cast(),
                    storage.len(),
                    mode.as_ptr(),
                )
            };
            assert!(!pointer.is_null(), "{}: fmemopen", api.name);
            // The private NSS protocol uses unlocked stdio operations.
            unsafe { (api.file.lock)(pointer) };
            Self {
                api,
                pointer,
                _storage: storage,
            }
        }

        fn pipe(api: Api, input: &[u8]) -> Self {
            assert!(input.len() < 4096, "write must fit before starting the reader");
            let mut descriptors = [-1; 2];
            // SAFETY: the array has space for both descriptors.
            assert_eq!(unsafe { libc::pipe(descriptors.as_mut_ptr()) }, 0);
            assert_eq!(
                unsafe {
                    libc::write(descriptors[1], input.as_ptr().cast(), input.len())
                },
                input.len() as isize
            );
            assert_eq!(unsafe { libc::close(descriptors[1]) }, 0);
            let pointer = unsafe { (api.file.fdopen)(descriptors[0], c"r".as_ptr()) };
            assert!(!pointer.is_null(), "{}: fdopen", api.name);
            unsafe { (api.file.lock)(pointer) };
            Self {
                api,
                pointer,
                _storage: Vec::new(),
            }
        }

        fn observation(
            &self,
            result: c_int,
            error_number: c_int,
            offset: i64,
            record: Vec<u8>,
        ) -> Observation {
            // SAFETY: this fixture owns and locks the stream throughout.
            unsafe {
                Observation {
                    result,
                    error_number,
                    offset,
                    position: (self.api.file.tell)(self.pointer),
                    eof: (self.api.file.eof)(self.pointer) != 0,
                    error: (self.api.file.error)(self.pointer) != 0,
                    record,
                }
            }
        }

        fn read(&mut self, capacity: usize) -> Observation {
            let mut storage = vec![0xa5u8; capacity + 16];
            let mut offset = -99i64;
            // SAFETY: the buffer has exactly capacity admitted bytes, with
            // canaries outside it; the offset is aligned writable storage.
            let (result, error_number) = unsafe {
                *(self.api.errno)() = 73;
                let result = (self.api.read)(
                    self.pointer,
                    storage.as_mut_ptr().add(8).cast(),
                    capacity,
                    &mut offset,
                );
                (result, *(self.api.errno)())
            };
            assert_eq!(&storage[..8], &[0xa5; 8], "prefix canary");
            assert_eq!(&storage[capacity + 8..], &[0xa5; 8], "suffix canary");
            let record = if result == 0 {
                let output = &storage[8..capacity + 8];
                let length = output
                    .iter()
                    .position(|byte| *byte == 0)
                    .expect("a successful record must be NUL-terminated");
                output[..length].to_vec()
            } else {
                Vec::new()
            };
            self.observation(result, error_number, offset, record)
        }

        fn parse(&mut self, offset: i64, parsed: c_int) -> Observation {
            // SAFETY: valid parser outcomes are -1, 0 and 1; the stream is
            // held under its explicit lock and all offsets are representable.
            let (result, error_number) = unsafe {
                *(self.api.errno)() = 73;
                let result = (self.api.parse)(self.pointer, offset, parsed);
                (result, *(self.api.errno)())
            };
            self.observation(result, error_number, offset, Vec::new())
        }
    }

    impl Drop for Stream {
        fn drop(&mut self) {
            // SAFETY: release the fixture's explicit lock before closing the
            // owned FILE; backing memory is still alive until Drop returns.
            unsafe {
                (self.api.file.unlock)(self.pointer);
                assert_eq!((self.api.file.close)(self.pointer), 0);
            }
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Observation {
        result: c_int,
        error_number: c_int,
        offset: i64,
        position: i64,
        eof: bool,
        error: bool,
        record: Vec<u8>,
    }

    fn memory_transcript(
        api: Api,
        input: &[u8],
        capacities: &[usize],
    ) -> Vec<Observation> {
        let mut stream = Stream::memory(api, input, c"r");
        capacities.iter().map(|size| stream.read(*size)).collect()
    }

    #[test]
    fn records_and_buffer_retries_match_glibc() {
        let [native, host, foreign] = implementations();
        let cases: &[(&[u8], &[usize])] = &[
            (
                b"  #comment\n\n\t \nalpha:one\nbeta:two #tail\nend",
                &[64, 64, 64, 64],
            ),
            (b"", &[32]),
            (b" \t\n#last comment", &[32, 32]),
            (b"\0discard\nok\n", &[32, 32]),
            (b"ab\0cd\nnext\n", &[32, 32, 32]),
            (b"\xffname\n", &[32, 32]),
            (b"abc\n", &[0, 1, 2, 3, 4, 5, 6, 6]),
            (b"abc", &[0, 1, 2, 3, 4, 5, 5]),
            (b"#0123456789\nok\n", &[6, 32, 32]),
        ];
        for (index, (input, capacities)) in cases.iter().enumerate() {
            let expected = memory_transcript(host, input, capacities);
            for candidate in [native, foreign] {
                assert_eq!(
                    memory_transcript(candidate, input, capacities),
                    expected,
                    "{}: fixture {index}",
                    candidate.name
                );
            }
        }

        // Cross stdio's ordinary read-buffer size and then retry the complete
        // physical record without dropping or duplicating its next record.
        let mut long = vec![b'x'; 16_384];
        long.extend_from_slice(b"\ntail\n");
        let capacities = [64, long.len() + 2, 32, 32];
        let expected = memory_transcript(host, &long, &capacities);
        assert_eq!(expected[0].result, libc::ERANGE);
        assert_eq!(expected[0].position, 0);
        assert_eq!(expected[1].record.len(), 16_385);
        assert_eq!(expected[2].record, b"tail\n");
        assert_eq!(expected[3].result, libc::ENOENT);
        for candidate in [native, foreign] {
            assert_eq!(
                memory_transcript(candidate, &long, &capacities),
                expected,
                "{}: long record retry",
                candidate.name
            );
        }

        // GNU requires spare space after the terminating NUL: even a full
        // buffer ending exactly at a newline must be rewound and retried.
        let boundary = memory_transcript(host, b"abc\n", &[5, 6]);
        assert_eq!(boundary[0].result, libc::ERANGE);
        assert_eq!(boundary[0].offset, 0);
        assert_eq!(boundary[0].position, 0);
        assert_eq!(boundary[1].record, b"abc\n");
    }

    #[test]
    fn leading_whitespace_produces_terminated_canonical_records() {
        let [native, _host, foreign] = implementations();
        // Older GNU implementations omit the terminator when moving a
        // whitespace-trimmed record (glibc BZ#34765), exposing old tail bytes.
        // Check the corrected contract independently of the installed GNU
        // version. The differential fixtures use untrimmed valid records.
        let cases: &[(&[u8], &[u8])] = &[
            (b" abc\n", b"abc\n"),
            (b"  alpha:one\n", b"alpha:one\n"),
            (b"\t alpha:one\n", b"alpha:one\n"),
            (b"\x0b\x0c\r\t \xffname\n", b"\xffname\n"),
            (b" \0discard\n \tkept\n", b"kept\n"),
        ];
        for api in [native, foreign] {
            for (input, record) in cases {
                let observed = memory_transcript(api, input, &[64, 64]);
                assert_eq!(observed[0].result, 0, "{}", api.name);
                assert_eq!(observed[0].record.as_slice(), *record, "{}", api.name);
                assert_eq!(observed[0].error_number, 73, "{}", api.name);
                assert_eq!(observed[1].result, libc::ENOENT, "{}", api.name);
            }
            let retry = memory_transcript(api, b"   abc\n", &[4, 8, 9, 9]);
            for attempt in &retry[..2] {
                assert_eq!(attempt.result, libc::ERANGE, "{}", api.name);
                assert_eq!(attempt.offset, 0, "{}", api.name);
                assert_eq!(attempt.position, 0, "{}", api.name);
            }
            assert_eq!(retry[2].result, 0, "{}", api.name);
            assert_eq!(retry[2].record, b"abc\n", "{}", api.name);
            assert_eq!(retry[2].position, 7, "{}", api.name);
            assert_eq!(retry[3].result, libc::ENOENT, "{}", api.name);
        }
    }

    #[test]
    fn parser_results_and_rewind_failures_match_glibc() {
        let [native, host, foreign] = implementations();
        let transcript = |api: Api, offset, parsed| {
            let mut stream = Stream::memory(api, b"first\nsecond\n", c"r");
            vec![stream.read(64), stream.parse(offset, parsed), stream.read(64)]
        };
        for (offset, parsed) in [(0, 1), (0, 0), (0, -1), (-1, -1), (3, -1)] {
            let expected = transcript(host, offset, parsed);
            if parsed == 1 {
                assert_eq!(expected[1].result, 0);
                assert_eq!(expected[1].error_number, 73);
                assert_eq!(expected[2].record, b"second\n");
            } else if parsed == 0 {
                assert_eq!(expected[1].result, libc::EINVAL);
                assert_eq!(expected[2].record, b"second\n");
            } else if offset < 0 {
                assert_eq!(expected[1].result, libc::ESPIPE);
                assert!(expected[1].error);
                assert_eq!(expected[1].position, 6);
            } else {
                assert_eq!(expected[1].result, libc::ERANGE);
                assert_eq!(expected[1].position, offset);
            }
            for candidate in [native, foreign] {
                assert_eq!(
                    transcript(candidate, offset, parsed),
                    expected,
                    "{}: parser result {parsed}, offset {offset}",
                    candidate.name
                );
            }
        }
    }

    #[test]
    fn unseekable_streams_and_read_errors_match_glibc() {
        let [native, host, foreign] = implementations();
        let pipe_transcript = |api: Api, input: &[u8], capacities: &[usize]| {
            let mut stream = Stream::pipe(api, input);
            capacities
                .iter()
                .map(|size| stream.read(*size))
                .collect::<Vec<_>>()
        };
        let cases: &[(&[u8], &[usize])] = &[
            (b"one\ntwo\n", &[0, 1, 2, 32, 32, 32]),
            (b"abcdefgh\n", &[4, 32, 32]),
            (b"", &[32]),
            (b"\0discard\nok\n", &[32, 32]),
        ];
        for (index, (input, capacities)) in cases.iter().enumerate() {
            let expected = pipe_transcript(host, input, capacities);
            for candidate in [native, foreign] {
                assert_eq!(
                    pipe_transcript(candidate, input, capacities),
                    expected,
                    "{}: pipe fixture {index}",
                    candidate.name
                );
            }
        }
        let failed_retry = pipe_transcript(host, b"abcdefgh\n", &[4, 32, 32]);
        assert_eq!(failed_retry[0].result, libc::ESPIPE);
        assert_eq!(failed_retry[0].error_number, libc::ESPIPE);
        assert!(failed_retry[0].error);
        assert_eq!(failed_retry[0].offset, -1);
        assert_eq!(failed_retry[2].result, libc::ENOENT);
        assert!(failed_retry[2].error && failed_retry[2].eof);

        let failed_seek = |api: Api| {
            let mut stream = Stream::pipe(api, b"one\n");
            vec![stream.read(32), stream.parse(0, -1)]
        };
        let expected = failed_seek(host);
        assert_eq!(expected[1].result, libc::ESPIPE);
        assert!(expected[1].error);
        for candidate in [native, foreign] {
            assert_eq!(failed_seek(candidate), expected, "{}: failed seek", candidate.name);
        }

        let write_only = |api: Api| {
            let mut stream = Stream::memory(api, b"abc\n", c"w");
            stream.read(32)
        };
        let expected = write_only(host);
        assert_eq!(expected.result, libc::EBADF);
        assert!(expected.error);
        for candidate in [native, foreign] {
            assert_eq!(
                write_only(candidate),
                expected,
                "{}: write-only FILE",
                candidate.name
            );
        }
    }

    struct ReadFailure {
        errno: ErrnoLocation,
        error_number: c_int,
        calls: usize,
    }

    unsafe extern "C-unwind" fn fail_cookie_read(
        cookie: *mut c_void,
        _buffer: *mut c_char,
        _length: usize,
    ) -> isize {
        // SAFETY: the test keeps its ReadFailure alive until the FILE closes;
        // the stream is locked and this callback holds its exclusive access.
        let failure = unsafe { &mut *cookie.cast::<ReadFailure>() };
        failure.calls += 1;
        unsafe { *(failure.errno)() = failure.error_number };
        -1
    }

    #[test]
    fn io_erange_does_not_request_a_record_buffer_retry() {
        let [native, host, foreign] = implementations();
        for supplied_error in [libc::ERANGE, libc::EIO, libc::EAGAIN] {
            let expected_error = if supplied_error == libc::ERANGE {
                libc::EINVAL
            } else {
                supplied_error
            };
            for api in [host, native, foreign] {
                let mut failure = ReadFailure {
                    errno: api.errno,
                    error_number: supplied_error,
                    calls: 0,
                };
                // SAFETY: failure is declared before stream and therefore
                // remains alive until after stream's destructor closes FILE.
                let pointer = unsafe {
                    (api.file.cookie_open)(
                        (&mut failure as *mut ReadFailure).cast(),
                        c"r".as_ptr(),
                        stdio_abi::CookieIoFuncs {
                            read: Some(fail_cookie_read),
                            write: None,
                            seek: None,
                            close: None,
                        },
                    )
                };
                assert!(!pointer.is_null(), "{}: fopencookie", api.name);
                unsafe { (api.file.lock)(pointer) };
                let mut stream = Stream {
                    api,
                    pointer,
                    _storage: Vec::new(),
                };
                let observed = stream.read(32);
                assert!(failure.calls > 0, "read callback must execute");
                assert_eq!(
                    observed.result, expected_error,
                    "{}: callback errno {supplied_error}",
                    api.name
                );
                assert_eq!(
                    observed.error_number, expected_error,
                    "{}: callback errno must be translated consistently",
                    api.name
                );
                assert!(observed.error, "read failure must set FILE error");
                assert!(!observed.eof, "read failure is not end of input");
                assert_eq!(observed.offset, -1, "cookie has no seek callback");
            }
        }
    }
}
