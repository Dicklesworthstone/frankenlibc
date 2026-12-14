#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

echo "Building frankenlibc for aarch64-unknown-linux-gnu..."

cd "$PROJECT_ROOT" || exit 1
case "${1:-}" in
    ""|--standalone) ;;
    *) echo "Usage: $0 [--standalone]" >&2; exit 2 ;;
esac
if (( $# > 1 )); then echo "Usage: $0 [--standalone]" >&2; exit 2; fi
TARGET_DIR=target
profile=interpose
mode=--interpose-only
product=interpose_libfrankenlibc_abi.so
if [[ "${STANDALONE:-0}" == "1" || "${1:-}" == "--standalone" ]]; then
    echo "Building standalone artifact..."
    # Cargo gives both profiles the same filename. Keep the interposer intact.
    TARGET_DIR=target/aarch64-standalone
    profile=standalone-replace
    mode=--link
    product=libfrankenlibc_replace.so
fi

# Use the cross gate's audited RCH outputs, including its matching interpreter.
# Packaging must never pick up Cargo's last shared profile under release/.
RELEASE="$PROJECT_ROOT/$TARGET_DIR/aarch64-unknown-linux-gnu/release"
mkdir -p "$RELEASE"
stage="$(mktemp -d "$RELEASE/build-XXXXXXXX")"
AARCH64_CROSSCOMPILE_TARGET_DIR="$stage" bash scripts/check_aarch64_crosscompile.sh --rch "$mode"
ARTIFACT="$RELEASE/libfrankenlibc_abi.so"
install -m 755 -T "$stage/$product" "$ARTIFACT"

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
    install -m 755 -T "$stage/ld-frankenlibc-aarch64.so" "$RELEASE/ld-frankenlibc-aarch64.so"
    install -m 755 -T "$stage/interpose_libfrankenlibc_abi.so" "$RELEASE/interpose_libfrankenlibc_abi.so"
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
if [[ "$profile" == standalone-replace ]]; then
    echo "  Loader: $RELEASE/ld-frankenlibc-aarch64.so"
    echo "  Interposer from the same run: $stage/interpose_libfrankenlibc_abi.so"
    echo "  Run: AARCH64_CROSSCOMPILE_TARGET_DIR=$stage bash scripts/check_aarch64_full_parity.sh"
else
    echo "  Run: FRANKENLIBC_AARCH64_ARTIFACT=$ARTIFACT bash scripts/run_aarch64_smoke.sh"
fi
