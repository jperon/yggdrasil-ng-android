#!/usr/bin/env bash
set -euo pipefail

# PROFILE=dev → build rapide sans --release (validation)
PROFILE="${PROFILE:-release}"
export PATH="$HOME/.cargo/bin:$PATH"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-/home/jacques/Android/Sdk/ndk/26.1.10909125}"
# mémoire machine limitée (~3 Gi libres) : éviter l'OOM concurrent
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"

rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

RELEASE_ARGS=()
if [ "$PROFILE" = "release" ]; then
    RELEASE_ARGS+=("--release")
fi

cd "$ROOT/rust"
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86 -t x86_64 \
  --platform 21 \
  --manifest-path Cargo.toml \
  -o ../app/src/main/jniLibs \
  build -p yggdrasil_mobile "${RELEASE_ARGS[@]}"

for abi in arm64-v8a armeabi-v7a x86 x86_64; do
    so="$ROOT/app/src/main/jniLibs/$abi/libyggdrasil_mobile.so"
    if [ ! -f "$so" ]; then
        echo "MISSING: $so" >&2
        exit 1
    fi
done
echo "OK: 4 ABIs libyggdrasil_mobile.so present"
