//! Rust API compatibility facade for the versioned ELF math exports.
//!
//! C23 changes the C return types, not existing Rust callers of math_abi.
//! Most entries are unchanged. These explicit wrappers shadow the glob import
//! and pin cross-object calls to the integer-return version, rather than letting
//! an unversioned Rust reference bind to the new floating-return default.
pub use crate::legacy_math_abi::*;

// Expand the same table at the definition, Rust call and dynamic lookup
// sites. The version on an undefined reference is just as important as
// the one on the definition: an unqualified reference selects C23.
macro_rules! fromfp_scalars {
    ($emit:ident) => {
        $emit! {
            f64, i64, "GLIBC_2.25" => fromfp, fromfpx;
            f64, u64, "GLIBC_2.25" => ufromfp, ufromfpx;
            f32, i64, "GLIBC_2.25" => fromfpf, fromfpxf;
            f32, u64, "GLIBC_2.25" => ufromfpf, ufromfpxf;
            f32, i64, "GLIBC_2.27" => fromfpf32, fromfpxf32;
            f32, u64, "GLIBC_2.27" => ufromfpf32, ufromfpxf32;
            f64, i64, "GLIBC_2.27" => fromfpf64, fromfpxf64, fromfpf32x, fromfpxf32x;
            f64, u64, "GLIBC_2.27" => ufromfpf64, ufromfpxf64, ufromfpf32x, ufromfpxf32x;
            f128, i64, "GLIBC_2.26" => fromfpf128, fromfpxf128;
            f128, u64, "GLIBC_2.26" => ufromfpf128, ufromfpxf128;
        }
    };
}
#[cfg(not(test))]
pub(crate) use fromfp_scalars;

// The x87 naked entries take their actual arguments on the C stack. Their
// placeholder Rust signatures are only used to take addresses.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    not(debug_assertions),
    not(test)
))]
macro_rules! fromfp_x87 {
    ($emit:ident) => {
        $emit! {
            x87, i64, "GLIBC_2.25" => fromfpl, fromfpxl;
            x87, u64, "GLIBC_2.25" => ufromfpl, ufromfpxl;
            x87, i64, "GLIBC_2.27" => fromfpf64x, fromfpxf64x;
            x87, u64, "GLIBC_2.27" => ufromfpf64x, ufromfpxf64x;
        }
    };
}
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    not(debug_assertions),
    not(test)
))]
pub(crate) use fromfp_x87;

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    not(debug_assertions),
    not(test)
))]
macro_rules! bind_integer_versions {
    ($($ty:ident, $ret:ty, $version:literal => $($name:ident),+;)+) => {
        $($(core::arch::global_asm!(concat!(
            ".symver ", stringify!($name), ",", stringify!($name), "@", $version, ",remove",
        ));)+)+
    };
}
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    not(debug_assertions),
    not(test)
))]
pub(crate) use bind_integer_versions;

macro_rules! legacy {
    ($($ty:ty, $ret:ty, $version:literal => $($name:ident),+;)+) => {
        $($(
            #[cfg(all(target_os = "linux", target_arch = "x86_64",
                not(debug_assertions), not(test)))]
            #[inline]
            pub unsafe extern "C" fn $name(x: $ty, direction: i32, width: u32) -> $ret {
                unsafe extern "C" {
                    #[link_name = concat!(stringify!($name), "@", $version)]
                    fn integer_entry(x: $ty, direction: i32, width: u32) -> $ret;
                }
                // SAFETY: the pinned legacy version has exactly this ABI.
                unsafe { integer_entry(x, direction, width) }
            }
        )+)+
    };
}
fromfp_scalars!(legacy);
// The x86-64 Rust `l`/`f64x` placeholders are already mangled Rust functions;
// the real binary80 C entries are separate naked shims, so need no override.
