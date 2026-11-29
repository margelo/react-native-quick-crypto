#!/usr/bin/env bash
#
# Syntax-only compile (clang++ -std=c++20 -fsyntax-only) of the package's C++
# against Nitro Modules v1 for two targets:
#   ios      arm64-apple-ios16.0-simulator (Xcode iphonesimulator SDK)
#   android  aarch64-linux-android26 (NDK clang)
#
# Usage:
#   scripts/check-nitro-v1-compile.sh [--target ios|android|all] [--list] [files...]
#
# With no files, checks every hand-written TU in packages/react-native-quick-crypto/cpp,
# the nitrogen-generated shared/apple/android C++ TUs, and the ncrypto sources.
# With files, checks only those (paths relative to the cwd or the repo root, or absolute).
# Exits non-zero if any TU fails on any selected target.
#
# Prerequisites:
#   - bun install (nitro-core headers under node_modules, JSI headers from react-native)
#   - bun --filter="react-native-quick-crypto" specs (nitrogen output)
#   - Xcode with the iphonesimulator SDK (ios target)
#   - Android NDK (android target): $ANDROID_NDK_HOME, or $ANDROID_HOME/ndk/<newest>,
#     or ~/Library/Android/sdk/ndk/<newest>
#   - OpenSSL headers. iOS: packages/react-native-quick-crypto/ios/openssl (fetched by
#     `bun run prepare:openssl-apple` in the package; the checksum-pinned URL is in Package.swift).
#     Android: the openssl-static prefab headers from the Gradle cache (run the example's
#     Android build once), override with OPENSSL_ANDROID_INCLUDE; falls back to the iOS headers.
#   - Optional: SODIUM_ENABLED=1 adds the libsodium headers (build/libsodium-apple, or SODIUM_INCLUDE) and
#     BLSALLOC_SODIUM=1. JOBS=<n> sets parallelism.

set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pkg="$repo_root/packages/react-native-quick-crypto"
gen="$pkg/nitrogen/generated"

targets=(ios android)
list_only=0
files=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      case "${2:-}" in
        ios) targets=(ios) ;;
        android) targets=(android) ;;
        all) targets=(ios android) ;;
        *) echo "--target expects ios|android|all" >&2; exit 2 ;;
      esac
      shift 2
      ;;
    --list) list_only=1; shift ;;
    -h|--help) sed -n '2,/^set /p' "$0" | sed '$d'; exit 0 ;;
    *) files+=("$1"); shift ;;
  esac
done

die() { echo "error: $*" >&2; exit 2; }

find_nitro_core() {
  local d
  for d in "$pkg/node_modules/nitro-core" "$repo_root/node_modules/nitro-core"; do
    if [[ -d "$d/native/cpp/include" ]]; then echo "$d/native/cpp/include"; return; fi
  done
  die "nitro-core headers not found; run bun install"
}

find_jsi() {
  local d
  for d in "$repo_root/node_modules/react-native/ReactCommon/jsi" "$pkg/node_modules/react-native/ReactCommon/jsi"; do
    if [[ -d "$d/jsi" ]]; then echo "$d"; return; fi
  done
  die "JSI headers not found; run bun install"
}

find_ndk_clang() {
  local root="${ANDROID_NDK_HOME:-}"
  if [[ -z "$root" || ! -d "$root" ]]; then
    local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
    root="$(ls -d "$sdk"/ndk/*/ 2>/dev/null | sort -V | tail -1)"
    root="${root%/}"
  fi
  [[ -n "$root" && -d "$root" ]] || die "Android NDK not found; set ANDROID_NDK_HOME"
  local c
  for c in "$root"/toolchains/llvm/prebuilt/*/bin/clang++; do
    [[ -x "$c" ]] && { echo "$c"; return; }
  done
  die "clang++ not found in NDK $root"
}

find_android_openssl() {
  if [[ -n "${OPENSSL_ANDROID_INCLUDE:-}" ]]; then echo "$OPENSSL_ANDROID_INCLUDE"; return; fi
  local h
  h="$(ls -d "$HOME"/.gradle/caches/*/transforms/*/transformed/*openssl-static*/prefab/modules/crypto/include 2>/dev/null | tail -1)"
  if [[ -n "$h" ]]; then echo "$h"; else echo "$pkg/ios/openssl/include"; fi
}

default_files() {
  find "$pkg/cpp" -name '*.cpp' | sort
  find "$gen/shared/c++" -maxdepth 1 -name '*.cpp' | sort
  find "$pkg/deps/ncrypto/src" -maxdepth 1 -name '*.cpp' | sort
  if [[ "$1" == ios ]]; then
    find "$gen/apple/c++" -maxdepth 1 -name '*.cpp' | sort
    echo "$gen/apple/QuickCryptoAutolinking.cpp"
  else
    find "$gen/android/c++" -maxdepth 1 -name '*.cpp' | sort
    echo "$gen/android/QuickCryptoOnLoad.cpp"
  fi
}

nitro_include="$(find_nitro_core)"
jsi_include="$(find_jsi)"

common=(-std=c++20 -fsyntax-only -DNCRYPTO_EVP_ONLY=1
  -I "$nitro_include" -I "$jsi_include"
  -I "$gen/shared/c++/include" -I "$gen/shared/c++"
  -I "$pkg/deps/ncrypto/include" -I "$pkg/deps/simdutf/include" -I "$pkg/deps/simdutf/src"
  -I "$pkg/deps/blake3/c" -I "$pkg/deps/fastpbkdf2")
for d in "$pkg"/cpp/*/; do common+=(-I "${d%/}"); done
if [[ "${SODIUM_ENABLED:-0}" == 1 ]]; then
  sodium_inc="${SODIUM_INCLUDE:-$repo_root/build/libsodium-apple/dist/QuickCryptoSodium.xcframework/ios-arm64/Headers}"
  [[ -f "$sodium_inc/sodium.h" ]] || die "SODIUM_ENABLED=1 but $sodium_inc/sodium.h is missing; run scripts/build-libsodium-apple.sh or set SODIUM_INCLUDE"
  common+=(-DBLSALLOC_SODIUM=1 -I "$sodium_inc")
fi

build_cmd() {
  case "$1" in
    ios)
      local sdk
      sdk="$(xcrun --sdk iphonesimulator --show-sdk-path)" || die "iphonesimulator SDK not found"
      [[ -f "$pkg/ios/openssl/quickcrypto_openssl_prefix.h" ]] || die 'iOS OpenSSL missing; run `bun run prepare:openssl-apple` in the package'
      cmd=(xcrun --sdk iphonesimulator clang++ -target arm64-apple-ios16.0-simulator -isysroot "$sdk"
        -I "$gen/apple/c++/include" -I "$pkg/ios/openssl/include"
        -include "$pkg/ios/openssl/quickcrypto_openssl_prefix.h")
      ;;
    android)
      local ossl
      ossl="$(find_android_openssl)"
      [[ -d "$ossl/openssl" ]] || die "Android OpenSSL headers not found at $ossl"
      cmd=("$(find_ndk_clang)" --target=aarch64-linux-android26
        -I "$gen/android/include" -I "$gen/android/c++/include" -I "$ossl")
      ;;
  esac
  cmd+=("${common[@]}")
}

check_one() {
  local f="$1" out
  out="$("${cmd[@]}" "$f" 2>&1)"
  if [[ $? -ne 0 ]]; then
    printf 'FAIL %s\n%s\n' "$f" "$(echo "$out" | grep -E 'error' | head -"${MAXERR:-6}" | sed 's/^/     /')"
    return 1
  fi
  printf 'ok   %s\n' "$f"
}

rc=0
for target in "${targets[@]}"; do
  cmd=()
  build_cmd "$target"
  if [[ ${#files[@]} -gt 0 ]]; then
    tus=()
    for f in "${files[@]}"; do
      if [[ "$f" != /* ]]; then
        if [[ -f "$PWD/$f" ]]; then f="$PWD/$f"; else f="$repo_root/$f"; fi
      fi
      [[ -f "$f" ]] || die "no such file: $f"
      tus+=("$f")
    done
  else
    tus=()
    while IFS= read -r f; do tus+=("$f"); done < <(default_files "$target")
  fi
  if [[ $list_only -eq 1 ]]; then
    echo "== $target"; printf '%s\n' "${tus[@]}"; continue
  fi
  echo "== $target (${#tus[@]} TUs)"
  jobs="${JOBS:-$(sysctl -n hw.ncpu 2>/dev/null || nproc)}"
  results="$(mktemp)"
  export -f check_one
  printf '%s\0' "${tus[@]}" | CMDSTR="$(printf '%q ' "${cmd[@]}")" MAXERR="${MAXERR:-6}" xargs -0 -n 1 -P "$jobs" bash -c '
    eval "cmd=($CMDSTR)"
    '"$(declare -f check_one)"'
    check_one "$1"' _ >"$results"
  sed "s#$repo_root/##" "$results"
  fails="$(grep -c '^FAIL' "$results")"
  oks="$(grep -c '^ok ' "$results")"
  rm -f "$results"
  if [[ "$fails" -ne 0 || "$oks" -ne "${#tus[@]}" ]]; then
    echo "== $target: $fails TU(s) failed, $oks of ${#tus[@]} passed"
    rc=1
  else
    echo "== $target: all ${#tus[@]} TUs passed"
  fi
done
exit $rc
