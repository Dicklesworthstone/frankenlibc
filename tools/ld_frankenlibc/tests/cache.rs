//! Run independently of the freestanding cdylib's panic/entrypoint definitions:
//! rustc --edition=2024 --test tools/ld_frankenlibc/tests/cache.rs -o /tmp/ld-cache-test
#[path = "../src/cache.rs"]
mod cache;
#[path = "../../../crates/frankenlibc-abi/src/dlfcn_hwcaps.rs"]
mod hwcaps;
