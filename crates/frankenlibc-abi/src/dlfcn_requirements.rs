//! Dynamic requirements shared by the freestanding interpreter and native
//! dlopen. Check tags before resolving strings or dispatching any user code.
//! An audit or filter name is an offset, including when its value is zero.

use core::ffi::CStr;

const DT_DEPAUDIT: i64 = 0x6fff_fefb;
const DT_AUDIT: i64 = 0x6fff_fefc;
const DT_AUXILIARY: i64 = 0x7fff_fffd;
const DT_FILTER: i64 = 0x7fff_ffff;
pub(super) const DT_FLAGS_1: i64 = 0x6fff_fffb;
const DF_1_LOADFLTR: u64 = 0x10;
const DF_1_GLOBAUDIT: u64 = 0x0100_0000;
const DF_1_WEAKFILTER: u64 = 0x2000_0000;

pub(super) fn unsupported(tag: i64, value: u64) -> Option<&'static CStr> {
    match tag {
        DT_AUDIT => Some(c"unsupported ELF requirement DT_AUDIT"),
        DT_DEPAUDIT => Some(c"unsupported ELF requirement DT_DEPAUDIT"),
        DT_FILTER => Some(c"unsupported ELF requirement DT_FILTER"),
        DT_AUXILIARY => Some(c"unsupported ELF requirement DT_AUXILIARY"),
        DT_FLAGS_1 if value & DF_1_LOADFLTR != 0 => {
            Some(c"unsupported ELF requirement DF_1_LOADFLTR")
        }
        DT_FLAGS_1 if value & DF_1_GLOBAUDIT != 0 => {
            Some(c"unsupported ELF requirement DF_1_GLOBAUDIT")
        }
        DT_FLAGS_1 if value & DF_1_WEAKFILTER != 0 => {
            Some(c"unsupported ELF requirement DF_1_WEAKFILTER")
        }
        _ => None,
    }
}
