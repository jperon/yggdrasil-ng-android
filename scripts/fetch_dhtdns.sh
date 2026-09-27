#!/usr/bin/env bash
set -euo pipefail

# Construit le binaire dhtdns pour les architectures Android supportées et
# l'installe dans les jniLibs sous le nom `libdhtdns.so` (les seuls fichiers
# `lib*.so` sont extraits dans nativeLibraryDir, seul endroit d'où une app
# peut exécuter un binaire depuis Android 10).
#
# Seules arm64-v8a et x86_64 sont fournies : l'option dhtdns sera indisponible
# sur armeabi-v7a / x86.

DHTDNS="${DHTDNS:-/home/jacques/programmes/net/dhtdns-android}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
JNILIBS="$ROOT/app/src/main/jniLibs"

mkdir -p "$JNILIBS/arm64-v8a" "$JNILIBS/x86_64"

echo "==> build static-aarch64"
nix build "$DHTDNS#static-aarch64" -o /tmp/dhtdns-arm64
install -m 755 /tmp/dhtdns-arm64/bin/dhtdns "$JNILIBS/arm64-v8a/libdhtdns.so"

echo "==> build static (x86_64)"
nix build "$DHTDNS#static" -o /tmp/dhtdns-x86_64
install -m 755 /tmp/dhtdns-x86_64/bin/dhtdns "$JNILIBS/x86_64/libdhtdns.so"

echo "OK: libdhtdns.so installé pour arm64-v8a et x86_64"
