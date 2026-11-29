#!/usr/bin/env bash
#
# Builds a static libsodium xcframework for the Apple platforms QuickCrypto
# supports. Opt-in: Package.swift downloads it only when SODIUM_ENABLED=1.
#
# libsodium's own dist-build/apple-xcframework.sh also builds watchOS, arm64e and
# Catalyst; QuickCrypto doesn't target those, so this covers the same slice set
# as scripts/build-openssl-apple.sh instead. Headers (sodium.h, sodium/*.h) ship
# inside each slice, so SwiftPM puts them on the include path by itself.
#
# libsodium's symbols are not prefixed: an app that links another libsodium will
# see duplicate symbols (as with the previous CocoaPods source build).
#
# Outputs build/libsodium-apple/QuickCryptoSodium-<version>.zip, which
# Package.swift downloads from a GitHub release.
#
# Usage: scripts/build-libsodium-apple.sh [libsodium-version]

set -euo pipefail

SODIUM_VERSION="${1:-1.0.22}"
# Pinned for the default version. A GitHub release asset, not download.libsodium.org's
# -stable tarball: the latter is regenerated from the stable branch.
SODIUM_SHA256="${SODIUM_SHA256:-adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$ROOT/build/libsodium-apple"
SRC="$WORK/libsodium-$SODIUM_VERSION"
JOBS="$(sysctl -n hw.ncpu)"

# variant | sdk | archs | target triple suffix
SLICES=(
  "ios-arm64|iphoneos|arm64|apple-ios12.0"
  "ios-arm64_x86_64-simulator|iphonesimulator|arm64 x86_64|apple-ios12.0-simulator"
  "macos-arm64_x86_64|macosx|arm64 x86_64|apple-macos10.15"
  "tvos-arm64|appletvos|arm64|apple-tvos13.4"
  "tvos-arm64_x86_64-simulator|appletvsimulator|arm64 x86_64|apple-tvos13.4-simulator"
  "xros-arm64|xros|arm64|apple-xros1.0"
  "xros-arm64_x86_64-simulator|xrsimulator|arm64 x86_64|apple-xros1.0-simulator"
)

fetch_source() {
  mkdir -p "$WORK"
  [ -d "$SRC" ] && return
  local tarball="$WORK/libsodium-$SODIUM_VERSION.tar.gz"
  echo "==> Downloading libsodium $SODIUM_VERSION"
  curl -sSfL -o "$tarball" \
    "https://github.com/jedisct1/libsodium/releases/download/$SODIUM_VERSION-RELEASE/libsodium-$SODIUM_VERSION.tar.gz"
  echo "$SODIUM_SHA256  $tarball" | shasum -a 256 -c -
  tar xzf "$tarball" -C "$WORK"
}

build_arch() {
  local sdk="$1" arch="$2" triple_suffix="$3" out="$4"
  local sysroot host cross=""
  sysroot="$(xcrun --sdk "$sdk" --show-sdk-path)"
  case "$arch" in
    arm64) host="aarch64-apple-darwin" ;;
    x86_64) host="x86_64-apple-darwin"; [ "$(uname -m)" = x86_64 ] || cross="cross_compiling=yes" ;;
    *) echo "unsupported arch $arch" >&2; exit 1 ;;
  esac

  rm -rf "$out"
  mkdir -p "$out"
  (
    cd "$out"
    # -fPIC because these archives get linked into the app's binary.
    CC="$(xcrun --sdk "$sdk" -f clang) -target $arch-$triple_suffix -isysroot $sysroot" \
      "$SRC/configure" --host="$host" $cross --disable-shared --enable-static \
      --prefix="$out/install" CFLAGS="-O3 -fPIC" >configure.log 2>&1
    make -j"$JOBS" >build.log 2>&1
    make install >install.log 2>&1
  )
}

fetch_source

XCF="$WORK/xcframework"
DIST="$WORK/dist"
rm -rf "$XCF" "$DIST"
mkdir -p "$XCF" "$DIST"
create_args=()

for slice in "${SLICES[@]}"; do
  IFS='|' read -r variant sdk archs triple_suffix <<<"$slice"
  echo "==> Building $variant"
  arch_libs=()
  for arch in $archs; do
    out="$WORK/$variant/$arch"
    build_arch "$sdk" "$arch" "$triple_suffix" "$out"
    arch_libs+=("$out/install/lib/libsodium.a")
  done
  mkdir -p "$XCF/$variant/include"
  # sodium/version.h is generated at configure time but identical across slices.
  cp -R "$WORK/$variant/${archs%% *}/install/include/." "$XCF/$variant/include/"
  xcrun lipo -create "${arch_libs[@]}" -output "$XCF/$variant/libsodium.a"
  create_args+=(-library "$XCF/$variant/libsodium.a" -headers "$XCF/$variant/include")
done

xcrun xcodebuild -create-xcframework "${create_args[@]}" \
  -output "$DIST/QuickCryptoSodium.xcframework" >/dev/null

ZIP="$WORK/QuickCryptoSodium-$SODIUM_VERSION.zip"
(cd "$DIST" && rm -f "$ZIP" && zip -qry "$ZIP" .)

echo "==> $ZIP"
shasum -a 256 "$ZIP"
(cd "$WORK" && swift package compute-checksum "$ZIP")
