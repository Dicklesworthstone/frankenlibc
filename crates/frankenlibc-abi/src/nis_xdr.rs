//! Server-independent XDR for the public GNU rpcsvc YP and NIS+ layouts.
//! The record definitions below describe both the native C fields and the
//! order in which to visit them. C padding never appears on the wire.

#[cfg(not(debug_assertions))]
use crate::malloc_abi::{calloc, free};
use crate::rpc_abi::{XDR_DECODE, XDR_ENCODE, XDR_FREE, Xdr, xdr_opaque, xdrmem_remaining_bytes};
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
#[cfg(debug_assertions)]
use probe::{calloc, free};

const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_ITEMS: usize = 4096;
type Status = Result<(), ()>;

pub(super) struct Stream {
    raw: *mut c_void,
    op: c_int,
    wire_left: usize,
    heap_left: usize,
}

impl Stream {
    fn new(raw: *mut c_void, op: c_int) -> Self {
        Self {
            raw,
            op,
            wire_left: MAX_BYTES,
            heap_left: MAX_BYTES,
        }
    }

    fn cleanup() -> Self {
        Self::new(ptr::null_mut(), XDR_FREE)
    }

    fn allocate<T>(&mut self, count: usize, min_wire: usize) -> Result<*mut T, ()> {
        // Reject impossible lengths before reserving native storage. Only
        // bytes() debits the budget, as fields are actually transferred.
        if min_wire > self.wire_left
            || xdrmem_remaining_bytes(self.raw).is_some_and(|left| min_wire > left as usize)
        {
            return Err(());
        }
        let size = count.checked_mul(size_of::<T>()).ok_or(())?;
        self.heap_left = self.heap_left.checked_sub(size).ok_or(())?;
        // SAFETY: all allocated types are C records with a valid all-zero
        // empty state and fundamental alignment. The product is bounded.
        let p = unsafe { calloc(count, size_of::<T>()).cast::<T>() };
        if p.is_null() { Err(()) } else { Ok(p) }
    }

    fn bytes(&mut self, data: *mut c_char, len: u32) -> Status {
        if self.op == XDR_FREE || len == 0 {
            return Ok(());
        }
        let padded = len.checked_add(3).ok_or(())? & !3;
        self.wire_left = self.wire_left.checked_sub(padded as usize).ok_or(())?;
        // SAFETY: callers supply either an encode field readable for len
        // bytes or private decode storage. xdr_opaque handles the padding.
        if data.is_null() || unsafe { xdr_opaque(self.raw, data, len) } == 0 {
            return Err(());
        }
        Ok(())
    }

    fn counted(
        &mut self,
        data: &mut *mut c_char,
        len: &mut u32,
        limit: usize,
        nul: bool,
    ) -> Status {
        if self.op == XDR_FREE {
            release(data);
            return Ok(());
        }
        len.visit(self)?;
        let n = *len as usize;
        if n > limit {
            return Err(());
        }
        if self.op == XDR_DECODE && (n != 0 || nul) {
            // The wire carries padding, the native string carries a NUL.
            *data = self.allocate(n + usize::from(nul), n.next_multiple_of(4))?;
        }
        self.bytes(*data, *len)
    }

    fn presence(&mut self, present: bool) -> Result<bool, ()> {
        let mut flag = u32::from(present);
        flag.visit(self)?;
        Ok(flag != 0)
    }
}

fn release<T>(slot: &mut *mut T) {
    if !slot.is_null() {
        // SAFETY: only decoder-owned, individually allocated fields reach
        // this path. Clear the owning slot before returning storage.
        unsafe { free(core::mem::replace(slot, ptr::null_mut()).cast()) };
    }
}

// Only C plain data with an all-zero empty representation implements Wire.
// Partial decodes must remain traversable in FREE mode at every fallible step.
pub(super) trait Wire: Copy {
    fn visit(&mut self, s: &mut Stream) -> Status;

    fn empty(&self) -> bool {
        true
    }
}

pub(super) unsafe fn run<T: Wire>(raw: *mut c_void, record: *mut c_void) -> c_int {
    let dst = record.cast::<T>();
    if dst.is_null() || !dst.is_aligned() {
        return 0;
    }
    // SAFETY: the C caller supplies the stream handle for the duration.
    let Some(op) = (unsafe { Xdr::operation(raw.cast()) }) else {
        return 0;
    };
    let mut s = Stream::new(raw, op);
    // SAFETY: the export fixes T to the rpcsvc layout. The caller supplies
    // a readable source or writable initialized destination, disjoint from
    // the stream. An encode copy leaves read-only input untouched.
    unsafe {
        match op {
            XDR_ENCODE => dst.read().visit(&mut s).is_ok().into(),
            XDR_FREE => (*dst).visit(&mut s).is_ok().into(),
            XDR_DECODE if (*dst).empty() => {
                let mut staged = core::mem::zeroed::<T>();
                if staged.visit(&mut s).is_err() {
                    let _ = staged.visit(&mut Stream::cleanup());
                    return 0;
                }
                dst.write(staged);
                1
            }
            _ => 0,
        }
    }
}

pub(super) type Word = u32;

impl Wire for u32 {
    fn visit(&mut self, s: &mut Stream) -> Status {
        let mut buf = self.to_be_bytes();
        s.bytes(buf.as_mut_ptr().cast(), 4)?;
        if s.op == XDR_DECODE {
            *self = Self::from_be_bytes(buf);
        }
        Ok(())
    }
}

impl Wire for u8 {
    fn visit(&mut self, s: &mut Stream) -> Status {
        let mut word = u32::from(*self);
        word.visit(s)?;
        *self = word as u8;
        Ok(())
    }
}

#[repr(transparent)]
#[derive(Clone, Copy)]
pub(super) struct Name<const LIMIT: usize = 1024>(*mut c_char);

impl<const LIMIT: usize> Wire for Name<LIMIT> {
    fn visit(&mut self, s: &mut Stream) -> Status {
        let mut len = 0;
        if s.op == XDR_ENCODE {
            if self.0.is_null() {
                return Err(());
            }
            // SAFETY: the caller supplies a C string. Inspect at most the
            // allowed bytes and the required terminator.
            len = unsafe { crate::string_abi::strnlen(self.0, LIMIT + 1) } as u32;
        }
        s.counted(&mut self.0, &mut len, LIMIT, true)
    }

    fn empty(&self) -> bool {
        self.0.is_null()
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Data {
    len: u32,
    data: *mut c_char,
}

impl Wire for Data {
    fn visit(&mut self, s: &mut Stream) -> Status {
        s.counted(&mut self.data, &mut self.len, MAX_BYTES, false)
    }

    fn empty(&self) -> bool {
        self.data.is_null()
    }
}

macro_rules! record {
    ($name:ident { $($field:ident: $ty:ty),+ $(,)? }) => {
        #[repr(C)]
        #[derive(Clone, Copy)]
        pub(super) struct $name {
            $($field: $ty),+
        }

        impl Wire for $name {
            fn visit(&mut self, s: &mut Stream) -> Status {
                $(self.$field.visit(s)?;)+
                Ok(())
            }

            fn empty(&self) -> bool {
                $(self.$field.empty())&&+
            }
        }
    };
}

record!(Pair {
    first: u32,
    second: u32
});
record!(MapParams {
    domain: Name,
    map: Name,
    order: u32,
    owner: Name
});
record!(NoKey {
    domain: Name,
    map: Name
});
record!(KeyRequest {
    domain: Name,
    map: Name,
    key: Data
});
record!(Transfer {
    params: MapParams,
    id: u32,
    protocol: u32,
    port: u32
});
record!(Delete {
    map: Name,
    key: Data
});
record!(Update {
    map: Name,
    key: Data,
    value: Data
});
record!(Value {
    status: u32,
    value: Data
});
record!(KeyValue {
    status: u32,
    value: Data,
    key: Data
});
record!(Master {
    status: u32,
    host: Name
});
record!(SetDomain {
    domain: Name,
    binding: Binding,
    version: u32
});
record!(MapResponse {
    status: u32,
    list: MapPtr
});

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct All {
    more: u32,
    body: AllBody,
}

#[repr(C)]
#[derive(Clone, Copy)]
union AllBody {
    entry: KeyValue,
}

impl Wire for All {
    fn visit(&mut self, s: &mut Stream) -> Status {
        let present = s.presence(self.more != 0)?;
        if s.op == XDR_DECODE {
            self.more = u32::from(present);
        }
        match self.more {
            0 => Ok(()),
            // SAFETY: only the true arm contains a key/value pair.
            1 => unsafe { self.body.entry.visit(s) },
            _ => Err(()),
        }
    }

    fn empty(&self) -> bool {
        self.more == 0
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Binding {
    address: u32,
    port: u16,
}

impl Wire for Binding {
    fn visit(&mut self, s: &mut Stream) -> Status {
        // Both fields are already in network order. The port's wire
        // padding must be independent of any padding in the C struct.
        s.bytes(ptr::addr_of_mut!(self.address).cast(), 4)?;
        s.bytes(ptr::addr_of_mut!(self.port).cast(), 2)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct BindResponse {
    status: u32,
    body: BindBody,
}

#[repr(C)]
#[derive(Clone, Copy)]
union BindBody {
    binding: Binding,
    error: u32,
}

impl Wire for BindResponse {
    fn visit(&mut self, s: &mut Stream) -> Status {
        self.status.visit(s)?;
        // SAFETY: the wire discriminant selects the initialized C union arm.
        unsafe {
            match self.status {
                1 => self.body.binding.visit(s),
                2 => self.body.error.visit(s),
                _ => Err(()),
            }
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct MapList {
    map: Name,
    next: MapPtr,
}

impl Wire for MapList {
    fn visit(&mut self, s: &mut Stream) -> Status {
        self.map.visit(s)?;
        self.next.tail(s, MAX_ITEMS - 1)
    }

    fn empty(&self) -> bool {
        self.map.empty() && self.next.empty()
    }
}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct MapPtr(*mut MapList);

impl Wire for MapPtr {
    fn visit(&mut self, s: &mut Stream) -> Status {
        self.tail(s, MAX_ITEMS)
    }

    fn empty(&self) -> bool {
        self.0.is_null()
    }
}

impl MapPtr {
    fn tail(&mut self, s: &mut Stream, mut left: usize) -> Status {
        // Each pointer has a presence flag. Walk iteratively so a long list
        // cannot exhaust the stack, including during partial cleanup.
        let mut slot = &mut self.0;
        let mut cursor = *slot;
        while s.presence(!cursor.is_null())? {
            left = left.checked_sub(1).ok_or(())?;
            if s.op == XDR_DECODE {
                // Even an empty map needs a length and a next-node flag.
                *slot = s.allocate(1, 8)?;
                cursor = *slot;
            }
            // SAFETY: the caller provides a readable encode list. Decode
            // links each zeroed node before reading its fields. Free unlinks
            // each owned node before advancing to its successor.
            unsafe {
                match s.op {
                    XDR_DECODE => {
                        (*cursor).map.visit(s)?;
                        slot = &mut (*cursor).next.0;
                        cursor = *slot;
                    }
                    XDR_FREE => {
                        (*cursor).map.visit(s)?;
                        let next = (*cursor).next.0;
                        release(slot);
                        *slot = next;
                        cursor = next;
                    }
                    _ => {
                        let mut node = cursor.read();
                        node.map.visit(s)?;
                        cursor = node.next.0;
                    }
                }
            }
        }
        Ok(())
    }
}

// NIS+ callback data is a counted array of optional nis_object pointers.
// Nested arrays share the same heap and wire budgets as their enclosing record.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Array<T> {
    len: u32,
    data: *mut T,
}

impl<T: Wire> Wire for Array<T> {
    fn visit(&mut self, s: &mut Stream) -> Status {
        self.len.visit(s)?;
        let n = self.len as usize;
        if s.op == XDR_FREE && self.data.is_null() {
            return Ok(());
        }
        if n > MAX_ITEMS {
            return Err(());
        }
        if s.op == XDR_DECODE && n != 0 {
            // Every array element here needs at least one four-byte word,
            // including absent object pointers and empty strings.
            self.data = s.allocate(n, n * 4)?;
        }
        if n != 0 && (self.data.is_null() || !self.data.is_aligned()) {
            return Err(());
        }
        for i in 0..n {
            // SAFETY: the C array contains n elements. Decode always
            // allocates the entire zeroed array before visiting any element.
            unsafe {
                let item = self.data.add(i);
                if s.op == XDR_ENCODE {
                    item.read().visit(s)?;
                } else {
                    (*item).visit(s)?;
                }
            }
        }
        if s.op == XDR_FREE {
            release(&mut self.data);
        }
        Ok(())
    }

    fn empty(&self) -> bool {
        self.data.is_null()
    }
}

type NisName = Name<MAX_BYTES>;
record!(Endpoint {
    address: NisName,
    family: NisName,
    protocol: NisName
});
record!(Server {
    name: NisName,
    endpoints: Array<Endpoint>,
    key_type: u32,
    key: Data
});
record!(Directory {
    name: NisName,
    kind: u32,
    servers: Array<Server>,
    ttl: u32,
    masks: Array<Pair>
});
record!(Group {
    flags: u32,
    members: Array<NisName>
});
record!(Column {
    name: NisName,
    flags: u32,
    rights: u32
});
record!(Table {
    kind: NisName,
    max_columns: u32,
    separator: u8,
    columns: Array<Column>,
    path: NisName
});
record!(Entry {
    kind: NisName,
    columns: Array<Value>
});
record!(Attribute {
    index: NisName,
    value: Data
});
record!(Link {
    kind: u32,
    attributes: Array<Attribute>,
    name: NisName
});
record!(ObjectHeader {
    created: u32,
    modified: u32,
    name: NisName,
    owner: NisName,
    group: NisName,
    domain: NisName,
    access: u32,
    ttl: u32
});

#[repr(C)]
#[derive(Clone, Copy)]
struct Object {
    header: ObjectHeader,
    kind: u32,
    body: ObjectBody,
}

#[repr(C)]
#[derive(Clone, Copy)]
union ObjectBody {
    directory: Directory,
    group: Group,
    table: Table,
    entry: Entry,
    link: Link,
    private: Data,
}

impl Wire for Object {
    fn visit(&mut self, s: &mut Stream) -> Status {
        self.header.visit(s)?;
        self.kind.visit(s)?;
        // SAFETY: the public zotypes tag selects one arm, with a void
        // default. During decode the selected arm starts zero-initialized.
        unsafe {
            match self.kind {
                2 => self.body.directory.visit(s),
                3 => self.body.group.visit(s),
                4 => self.body.table.visit(s),
                5 => self.body.entry.visit(s),
                6 => self.body.link.visit(s),
                7 => self.body.private.visit(s),
                _ => Ok(()),
            }
        }
    }
}

#[repr(transparent)]
#[derive(Clone, Copy)]
pub(super) struct ObjectPtr(*mut Object);

impl Wire for ObjectPtr {
    fn visit(&mut self, s: &mut Stream) -> Status {
        if !s.presence(!self.empty())? {
            return Ok(());
        }
        if s.op == XDR_DECODE {
            // Two timestamps, four name lengths, access, TTL and union tag.
            self.0 = s.allocate(1, 9 * 4)?;
        }
        if !self.0.is_aligned() {
            return Err(());
        }
        // SAFETY: presence means a live caller record for encode or a
        // decoder-owned object for decode/free. Only the latter is writable.
        unsafe {
            if s.op == XDR_ENCODE {
                return self.0.read().visit(s);
            }
            (*self.0).visit(s)?;
        }
        if s.op == XDR_FREE {
            release(&mut self.0);
        }
        Ok(())
    }

    fn empty(&self) -> bool {
        self.0.is_null()
    }
}

pub(super) type Callbacks = Array<ObjectPtr>;

type Foreach =
    unsafe extern "C" fn(c_int, *mut c_char, c_int, *mut c_char, c_int, *mut c_void) -> c_int;

#[repr(C)]
struct Callback {
    foreach: Option<Foreach>,
    context: *mut c_void,
}

pub(super) unsafe fn ypall(raw: *mut c_void, callback: *mut c_void) -> c_int {
    let cb = callback.cast::<Callback>();
    if cb.is_null() || !cb.is_aligned() {
        return 0;
    }
    // SAFETY: the caller keeps the XDR handle alive across all callbacks.
    match unsafe { Xdr::operation(raw.cast()) } {
        Some(XDR_FREE) => return 1,
        Some(XDR_DECODE) => {}
        _ => return 0,
    }
    // SAFETY: the caller supplies the initialized ypall_callback fields.
    let (Some(call), context) = (unsafe { ((*cb).foreach, (*cb).context) }) else {
        return 0;
    };
    let mut s = Stream::new(raw, XDR_DECODE);
    for index in 0..=MAX_ITEMS {
        match s.presence(false) {
            Ok(false) => return 1,
            Ok(true) if index < MAX_ITEMS => {}
            _ => return 0,
        }
        // SAFETY: null pointers and zero lengths are the empty KeyValue.
        let mut pair = unsafe { core::mem::zeroed::<KeyValue>() };
        let decoded = pair.visit(&mut s).is_ok();
        // GNU yp_all supplies a non-null address even for a zero-byte field.
        // These scratch bytes live just as long as the borrowed decode buffers.
        let mut empty_key = 0;
        let mut empty_value = 0;
        let key: *mut c_char = if pair.key.len == 0 {
            &mut empty_key
        } else {
            pair.key.data
        };
        let value: *mut c_char = if pair.value.len == 0 {
            &mut empty_value
        } else {
            pair.value.data
        };
        // SAFETY: byte counts fit in c_int under MAX_BYTES. The callback
        // borrows both buffers and receives the key first, unlike the wire.
        let stop = decoded
            && unsafe {
                call(
                    pair.status as c_int,
                    key,
                    pair.key.len as c_int,
                    value,
                    pair.value.len as c_int,
                    context,
                ) != 0
            };
        let _ = pair.visit(&mut Stream::cleanup());
        if !decoded {
            return 0;
        }
        if stop {
            return 1;
        }
    }
    0
}

// Scope failures to this decoder on the calling thread. The test runner,
// RPC stream, GNU reference and unrelated ABI calls keep their allocators.
#[cfg(debug_assertions)]
pub(super) mod probe {
    use crate::malloc_abi;
    use core::cell::RefCell;
    use core::ffi::c_void;
    use std::collections::HashSet;

    #[derive(Default)]
    struct Probe {
        fail_at: Option<usize>,
        attempts: usize,
        live: HashSet<usize>,
        invalid_free: bool,
    }

    thread_local! {
        static PROBE: RefCell<Option<Probe>> = const { RefCell::new(None) };
    }

    /// Fail one zero-based allocation attempt and check exact ownership at
    /// scope exit. A successful decode must also be freed inside the scope.
    pub fn with_nis_allocations_for_tests<R>(
        fail_at: Option<usize>,
        run: impl FnOnce() -> R,
    ) -> (R, usize) {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                PROBE.take();
            }
        }
        PROBE.with_borrow_mut(|slot| {
            assert!(slot.is_none());
            *slot = Some(Probe {
                fail_at,
                ..Probe::default()
            });
        });
        let _reset = Reset;
        let result = run();
        let probe = PROBE.take().expect("active NIS allocation probe");
        assert!(!probe.invalid_free, "duplicate or unowned NIS free");
        assert!(probe.live.is_empty(), "unreleased NIS allocations");
        (result, probe.attempts)
    }

    pub(super) unsafe fn calloc(count: usize, size: usize) -> *mut c_void {
        let fail = PROBE.with_borrow_mut(|slot| {
            slot.as_mut().is_some_and(|p| {
                let index = p.attempts;
                p.attempts += 1;
                p.fail_at == Some(index)
            })
        });
        if fail {
            return core::ptr::null_mut();
        }
        // SAFETY: the decoder has checked the product and the heap budget.
        let ptr = unsafe { malloc_abi::calloc(count, size) };
        if !ptr.is_null() {
            PROBE.with_borrow_mut(|slot| {
                if let Some(p) = slot {
                    p.live.insert(ptr as usize);
                }
            });
        }
        ptr
    }

    pub(super) unsafe fn free(ptr: *mut c_void) {
        let owned = PROBE.with_borrow_mut(|slot| {
            slot.as_mut().is_none_or(|p| {
                let owned = p.live.remove(&(ptr as usize));
                p.invalid_free |= !owned;
                owned
            })
        });
        if owned {
            // SAFETY: release passes a non-null allocation exactly once.
            unsafe { malloc_abi::free(ptr) };
        }
    }
}
