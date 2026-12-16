//! C23 floating-return exports alongside the original integer-return ABI.
//!
//! Each .symver must be assembled in the object defining its source symbol.
//! This module owns only the floating-return defaults. The legacy scalar
//! functions and x87 shims apply their versions in their own modules.

use frankenlibc_core::math::fromfp::{Format, Rounded, round_to_width};

fn finish(result: Rounded, signal_inexact: bool) -> u128 {
    // No floating arithmetic occurred in the core. Raise only the required
    // exception, without clearing a caller's existing flags or changing its
    // rounding mode. Domain errors must not add FE_INEXACT.
    if result.invalid {
        // SAFETY: scalar fenv/errno entry points, with x86-64 FE_INVALID.
        unsafe {
            crate::fenv_abi::feraiseexcept(0x01);
            crate::errno_abi::set_abi_errno(libc::EDOM);
        }
    } else if signal_inexact && result.inexact {
        // SAFETY: x86-64 FE_INEXACT; no pointers or external resources.
        unsafe { crate::fenv_abi::feraiseexcept(0x20) };
    }
    result.bits
}

macro_rules! c23_version {
    ($name:ident) => {
        core::arch::global_asm!(concat!(
            ".symver __frankenlibc_c23_",
            stringify!($name),
            ",",
            stringify!($name),
            "@@GLIBC_2.43,remove",
        ));
    };
}

macro_rules! floating {
    ($name:ident, $ty:ty, $bits:ty, $format:ident, $unsigned:expr, $inexact:expr) => {
        c23_version!($name);
        #[unsafe(export_name = concat!("__frankenlibc_c23_", stringify!($name)))]
        pub extern "C" fn $name(x: $ty, direction: i32, width: u32) -> $ty {
            let rounded = round_to_width(
                x.to_bits() as u128,
                Format::$format,
                direction,
                width,
                $unsigned,
            );
            <$ty>::from_bits(finish(rounded, $inexact) as $bits)
        }
    };
}
macro_rules! family {
    ($ty:ty, $bits:ty, $format:ident, $s:ident, $sx:ident, $u:ident, $ux:ident) => {
        floating!($s, $ty, $bits, $format, false, false);
        floating!($sx, $ty, $bits, $format, false, true);
        floating!($u, $ty, $bits, $format, true, false);
        floating!($ux, $ty, $bits, $format, true, true);
    };
}
family!(f64, u64, Binary64, fromfp, fromfpx, ufromfp, ufromfpx);
family!(f32, u32, Binary32, fromfpf, fromfpxf, ufromfpf, ufromfpxf);
family!(
    f32,
    u32,
    Binary32,
    fromfpf32,
    fromfpxf32,
    ufromfpf32,
    ufromfpxf32
);
family!(
    f64,
    u64,
    Binary64,
    fromfpf64,
    fromfpxf64,
    ufromfpf64,
    ufromfpxf64
);
family!(
    f64,
    u64,
    Binary64,
    fromfpf32x,
    fromfpxf32x,
    ufromfpf32x,
    ufromfpxf32x
);
family!(
    f128,
    u128,
    Binary128,
    fromfpf128,
    fromfpxf128,
    ufromfpf128,
    ufromfpxf128
);

unsafe extern "C" fn long_double(
    slot: *const u8,
    direction: i32,
    width: u32,
    unsigned: bool,
    inexact: bool,
) -> u128 {
    // SAFETY: the naked entry passes its caller's 16-byte long-double argument
    // slot. Read only the ten value bytes, never its indeterminate padding.
    let bits = unsafe {
        u128::from(slot.cast::<u64>().read_unaligned())
            | (u128::from(slot.add(8).cast::<u16>().read_unaligned()) << 64)
    };
    finish(
        round_to_width(bits, Format::Extended80, direction, width, unsigned),
        inexact,
    )
}

macro_rules! extended {
    ($name:ident, $unsigned:literal, $inexact:literal) => {
        c23_version!($name);
        // Rust has no binary80 type. The naked entry's actual C ABI is
        // (long double, int, unsigned) -> long double: stack input, ST(0) output.
        #[unsafe(naked)]
        #[unsafe(export_name = concat!("__frankenlibc_c23_", stringify!($name)))]
        pub unsafe extern "C" fn $name() {
            core::arch::naked_asm!(
                "mov edx, esi",
                "mov esi, edi",
                "lea rdi, [rsp + 8]",
                "mov ecx, {unsigned}",
                "mov r8d, {inexact}",
                "sub rsp, 8",
                "call {helper}",
                "sub rsp, 16",
                "mov [rsp], rax",
                "mov [rsp + 8], rdx",
                "fld tbyte ptr [rsp]",
                "add rsp, 24",
                "ret",
                helper = sym long_double,
                unsigned = const $unsigned,
                inexact = const $inexact,
            );
        }
    };
}
extended!(fromfpl, 0, 0);
extended!(fromfpxl, 0, 1);
extended!(ufromfpl, 1, 0);
extended!(ufromfpxl, 1, 1);
extended!(fromfpf64x, 0, 0);
extended!(fromfpxf64x, 0, 1);
extended!(ufromfpf64x, 1, 0);
extended!(ufromfpxf64x, 1, 1);

/// Take the actual ELF addresses for dlvsym. The assembler removes the
/// private C23 labels, and an unqualified reference to an integer entry
/// from another codegen unit would resolve to the floating-point default.
pub(crate) fn addresses(name: &str) -> Option<(*const (), *const (), &'static str)> {
    macro_rules! pair {
        ($name:ident, $version:literal, x87, $ret:ty) => {{
            // Address only. Mirror the naked shim declarations.
            unsafe extern "C" {
                #[link_name = concat!(stringify!($name), "@", $version)]
                fn old(slot: *const std::ffi::c_void) -> $ret;
                #[link_name = concat!(stringify!($name), "@GLIBC_2.43")]
                fn current();
            }
            (current as *const (), old as *const (), $version)
        }};
        ($name:ident, $version:literal, $ty:ident, $ret:ty) => {{
            unsafe extern "C" {
                #[link_name = concat!(stringify!($name), "@", $version)]
                fn old(x: $ty, direction: i32, width: u32) -> $ret;
                #[link_name = concat!(stringify!($name), "@GLIBC_2.43")]
                fn current(x: $ty, direction: i32, width: u32) -> $ty;
            }
            (current as *const (), old as *const (), $version)
        }};
    }
    macro_rules! lookup {
        ($($ty:ident, $ret:ty, $version:literal => $($entry:ident),+;)+) => {
            match name {
                $($(stringify!($entry) => return Some(pair!($entry, $version, $ty, $ret)),)+)+
                _ => {}
            }
        };
    }
    crate::math_abi::fromfp_scalars!(lookup);
    crate::math_abi::fromfp_x87!(lookup);
    None
}
