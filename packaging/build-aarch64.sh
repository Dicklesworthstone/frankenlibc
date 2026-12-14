#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "Building frankenlibc for aarch64-unknown-linux-gnu..."

# Check for cross-compiler
if ! command -v aarch64-linux-gnu-gcc &>/dev/null; then
    echo "ERROR: aarch64-linux-gnu-gcc not found"
    echo "Install with: sudo apt install gcc-aarch64-linux-gnu"
    exit 1
fi

# Set up cross-compilation environment
export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
export AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc

cd "$PROJECT_ROOT" || exit 1

# Build for aarch64
BUILD_FEATURES=()
TARGET_DIR=target
profile=interpose
if [[ "${STANDALONE:-0}" == "1" || "${1:-}" == "--standalone" ]]; then
    echo "Building standalone artifact..."
    # Cargo gives both profiles the same filename. Keep the interposer intact.
    TARGET_DIR=target/aarch64-standalone
    profile=standalone-replace
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=scripts/link_replacement.py
    export CARGO_PROFILE_RELEASE_PANIC=immediate-abort
    BUILD_FEATURES=(
        -Z "build-std=std,panic_abort"
        --features "standalone,owned-unwind-stub,owned-tls-cache"
        --config 'target.aarch64-unknown-linux-gnu.rustflags=["-Z","threads=4","-Cllvm-args=-enable-tlsdesc","-Z","unstable-options","-C","linker-features=+lld","-Clink-arg=--frankenlibc-aarch64"]'
    )
else
    echo "Building aarch64 artifact..."
fi

if command -v rch &>/dev/null; then
    rch exec --require-remote -- env \
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER}" \
        ${CARGO_PROFILE_RELEASE_PANIC:+CARGO_PROFILE_RELEASE_PANIC="${CARGO_PROFILE_RELEASE_PANIC}"} \
        CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
        AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar \
        cargo build \
        --target aarch64-unknown-linux-gnu \
        --release \
        ${BUILD_FEATURES[@]+"${BUILD_FEATURES[@]}"} \
        --manifest-path crates/frankenlibc-abi/Cargo.toml \
        --target-dir "$TARGET_DIR"
else
    cargo build \
        --target aarch64-unknown-linux-gnu \
        --release \
        ${BUILD_FEATURES[@]+"${BUILD_FEATURES[@]}"} \
        --manifest-path crates/frankenlibc-abi/Cargo.toml \
        --target-dir "$TARGET_DIR"
fi

ARTIFACT="$PROJECT_ROOT/$TARGET_DIR/aarch64-unknown-linux-gnu/release/libfrankenlibc_abi.so"
if [[ ! -f "$ARTIFACT" ]]; then
    echo "ERROR: aarch64 artifact not built"
    exit 1
fi

FILE_TYPE=$(file "$ARTIFACT")
if [[ "$FILE_TYPE" != *"ARM aarch64"* ]]; then
    echo "ERROR: expected an AArch64 artifact, got $FILE_TYPE" >&2
    exit 1
fi
if [[ "$profile" == standalone-replace ]]; then
    dynamic=$(readelf -dW "$ARTIFACT")
    if [[ "$dynamic" == *"(NEEDED)"* ]]; then
        echo "ERROR: standalone library has external dependencies" >&2
        exit 1
    fi
fi
python3 -B scripts/audit_abi_exports.py --profile "$profile" --library "$ARTIFACT"
echo ""
echo "SUCCESS: aarch64 $profile artifact built"
echo "  Artifact: $ARTIFACT"
echo "  Size: $(du -h "$ARTIFACT" | cut -f1)"

echo ""
echo "To run smoke tests on aarch64 hardware or qemu-aarch64:"
echo "  qemu-aarch64 -L /usr/aarch64-linux-gnu ./test_binary"
