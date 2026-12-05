#!/usr/bin/env bash
# Build Zurvan Android SDK (`libzurvan.so` across arm64-v8a, armeabi-v7a, x86_64)
# using `cargo-ndk` and stage a ready-to-drop-in `dist/android/` bundle.
#
# Prerequisites:
#   - Android NDK installed (ANDROID_NDK_HOME set)
#   - cargo install cargo-ndk
#   - rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist/android"
MIN_SDK="${ANDROID_MIN_SDK:-24}"
ABIS="${ANDROID_ABIS:-arm64-v8a armeabi-v7a x86_64}"

if ! command -v cargo-ndk >/dev/null 2>&1; then
  echo "error: cargo-ndk is required (install with: cargo install cargo-ndk)" >&2
  exit 1
fi

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}/jniLibs" "${OUT_DIR}/include" "${OUT_DIR}/kotlin/com/zurvan/core"

echo "==> Building libzurvan.so (--release --features mobile, minSdk=${MIN_SDK}) for: ${ABIS}"
NDK_ARGS=()
for abi in ${ABIS}; do
  NDK_ARGS+=(-t "${abi}")
done

(
  cd "${ROOT_DIR}"
  cargo ndk "${NDK_ARGS[@]}" -P "${MIN_SDK}" -o "${OUT_DIR}/jniLibs" \
    build -p zurvan-ffi --release --features mobile
)

cp "${ROOT_DIR}/crates/zurvan-ffi/include/zurvan.h" "${OUT_DIR}/include/zurvan.h"
cp "${SCRIPT_DIR}/ZurvanCore.kt" "${OUT_DIR}/kotlin/com/zurvan/core/ZurvanCore.kt"
cp "${SCRIPT_DIR}/ZurvanVpnService.kt" "${OUT_DIR}/kotlin/com/zurvan/core/ZurvanVpnService.kt"
cp "${ROOT_DIR}/LICENSE" "${OUT_DIR}/LICENSE"

echo "==> Android SDK staged at ${OUT_DIR}:"
find "${OUT_DIR}" -maxdepth 3 -type f | sort
