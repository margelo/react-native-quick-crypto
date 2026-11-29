#!/usr/bin/env bash
#
# Bare-host smoke test: runs RNQC's shared JS entry and native sources inside
# Nitro Modules' standalone test runner (Hermes, no React Native).
#
# Usage:
#   scripts/bare-host.sh ios [--os VERSION] [--device NAME] [--skip-build]
#   scripts/bare-host.sh android [--skip-build]
#
# It clones margelo/nitro at the pinned NITRO_SHA (below) into build/bare-host/nitro
# (ignored), applies the overlay in example/test/bare/host, copies the package's
# shipped native files in as a local Swift package, bundles example/test/bare
# into the runner's JS, then builds and runs the runner on an iOS simulator.
# The result lands in build/bare-host/result-ios.txt; exits non-zero on failure.
#
# `android` builds the runner's instrumented JUnit library with QuickCrypto linked
# in (Gradle module overlay, Hermes built from source on first run) and runs
# connectedDebugAndroidTest on an arm64-v8a emulator or device. It uses the device
# named by ANDROID_SERIAL; otherwise it boots its own BARE_HOST_AVD (first
# arm64-v8a AVD when unset) on port 5584 and shuts it down afterwards. Other
# attached devices are never used implicitly.
# Result: build/bare-host/result-android.txt.
#
# Prerequisites: Xcode (iphonesimulator SDK and a simulator runtime), bun, cmake,
# ninja, git, rsync, a bun-installed repo (example/node_modules provides the
# base64-js and multiformats packages that aliases.mjs resolves), and network
# access on first run
# (Nitro, Hermes, OpenSSL binary target, simdutf-swift).
#
# Environment:
#   BARE_HOST_DIR        work directory (default: <repo>/build/bare-host)
#   BARE_HOST_HERMES_SEED  optional path to a prebuilt tests/standalone/.build/hermes
#                        from the same Nitro SHA, copied in to skip the cold Hermes build
#   BARE_HOST_IOS_OS     simulator OS version (default: newest installed iOS)
#   BARE_HOST_AVD        Android: AVD name to boot (when ANDROID_SERIAL is unset)

set -euo pipefail

# Must move with the Nitro Modules peer pin (1.0.0-alpha.nightly.138.g43e09c161101).
NITRO_SHA=43e09c161101c115720a1467a24e2d778131bfb8

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pkg="$repo_root/packages/react-native-quick-crypto"
overlay="$repo_root/example/test/bare/host"
bare_tests="$repo_root/example/test/bare"
work="${BARE_HOST_DIR:-$repo_root/build/bare-host}"
nitro="$work/nitro"

die() { echo "error: $*" >&2; exit 2; }
step() { echo "==> $*"; }

grep -q "\"nitro-core\": \"[^\"]*g${NITRO_SHA:0:12}\"" "$pkg/package.json" \
  || die "NITRO_SHA does not match the nitro-core peer pin in $pkg/package.json"

mode="${1:-}"
[[ -n "$mode" ]] && shift
ios_os="${BARE_HOST_IOS_OS:-}"
device=""
skip_build=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --os) ios_os="${2:?--os needs a version}"; shift 2 ;;
    --device) device="${2:?--device needs a name}"; shift 2 ;;
    --skip-build) skip_build=1; shift ;;
    -h|--help) sed -n '2,/^set /p' "$0" | sed '$d'; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done
case "$mode" in
  ios) ;;
  android) ;;
  *) die "usage: scripts/bare-host.sh ios|android [options]" ;;
esac

ensure_nitro() {
  step "Nitro checkout at ${NITRO_SHA:0:9}"
  if [[ "$(git -C "$nitro" rev-parse HEAD 2>/dev/null || true)" != "$NITRO_SHA" ]]; then
    rm -rf "$nitro"
    mkdir -p "$nitro"
    git -C "$nitro" init -q
    git -C "$nitro" remote add origin https://github.com/margelo/nitro.git
    git -C "$nitro" fetch -q --depth 1 --filter=blob:none origin "$NITRO_SHA"
    git -C "$nitro" checkout -q --detach FETCH_HEAD
  fi
  [[ "$(git -C "$nitro" rev-parse HEAD)" == "$NITRO_SHA" ]] || die "Nitro checkout is not at $NITRO_SHA"
  git -C "$nitro" submodule update --init --depth 1 -- tests/standalone/hermes/hermes
  (cd "$nitro" && bun install --frozen-lockfile)
}

apply_overlay() {
  step "Applying RNQC overlay"
  git -C "$nitro" checkout -q -- .
  git -C "$nitro" apply "$overlay/rnqc-overlay.patch"

  local pkg_dest="$nitro/tests/standalone/quick-crypto"
  if [[ "$mode" == ios && ! -d "$pkg/ios/openssl/include" ]]; then (cd "$pkg" && bun run prepare:openssl-apple); fi
  [[ -d "$pkg/nitrogen/generated" ]] || die "nitrogen output missing: run 'bun --filter=react-native-quick-crypto specs'"
  mkdir -p "$pkg_dest"
  rsync -a --delete \
    --include='/Package.swift' --include='/nitro.json' \
    --include='/apple/***' --include='/cpp/***' --include='/nitrogen/***' \
    --include='/android/' --include='/android/CMakeLists.txt' --include='/android/cmake/***' --include='/android/src/***' \
    --include='/ios/' --include='/ios/openssl/***' \
    --include='/deps/' --include='/deps/ncrypto/***' --include='/deps/simdutf/***' \
    --include='/deps/fastpbkdf2/***' --include='/deps/blake3/' --include='/deps/blake3/c/***' \
    --exclude='*' "$pkg/" "$pkg_dest/"
  # The package's own build.gradle needs React Native; the bare host links against nitro-core.
  cp "$overlay/android/build.gradle" "$overlay/android/host-hermes.cmake" "$pkg_dest/android/"

  # The runner discovers js/**/*.test.ts; the prelude must evaluate first.
  local js="$nitro/tests/standalone/test-runner/js"
  cp "$bare_tests/prelude.ts" "$js/rnqc-prelude.ts"
  { echo "import './rnqc-prelude'"; cat "$bare_tests/quick-crypto.test.ts"; } > "$js/quick-crypto.test.ts"
}

bundle_js() {
  step "Bundling JS"
  (cd "$nitro/tests/standalone/test-runner" && RNQC_BARE_ALIASES="$bare_tests/aliases.mjs" bun scripts/bundle.ts \
    && bun "$overlay/hermes-transform.mjs" build/runtime-tests.js)
}

seed_hermes() {
  local dest="$nitro/tests/standalone/.build/hermes"
  if [[ ! -d "$dest/NitroTestHermes.xcframework" && -n "${BARE_HOST_HERMES_SEED:-}" ]]; then
    step "Seeding Hermes from $BARE_HOST_HERMES_SEED"
    mkdir -p "$dest"
    [[ -d "$BARE_HOST_HERMES_SEED/NitroTestHermes.xcframework" ]] || die "no NitroTestHermes.xcframework in $BARE_HOST_HERMES_SEED"
    cp -R "$BARE_HOST_HERMES_SEED/NitroTestHermes.xcframework" "$dest/"
  fi
}

pick_ios_os() {
  [[ -n "$ios_os" ]] && return
  ios_os="$(xcrun simctl list runtimes available | sed -n 's/^iOS \([0-9.]*\) .*/\1/p' | sort -V | tail -1)"
  [[ -n "$ios_os" ]] || die "no iOS simulator runtime installed"
}

build_ios() {
  step "Building (Hermes is built cold when no XCFramework exists)"
  local args=(--arch arm64)
  [[ -d "$nitro/tests/standalone/.build/hermes/NitroTestHermes.xcframework" ]] && args+=(--skip-hermes-build)
  (cd "$nitro" && bun tests/standalone/test-runner/ios/build.mjs "${args[@]}") 2>&1 | tee "$work/ios-build.log"
  [[ ${PIPESTATUS[0]} -eq 0 ]] || return 1
  if grep -q 'duplicate symbol' "$work/ios-build.log"; then
    echo "build log contains duplicate symbols" >&2
    return 1
  fi
}

run_ios() {
  step "Running on iOS $ios_os simulator"
  local args=(--arch arm64 --os "$ios_os")
  [[ -n "$device" ]] && args+=(--device "$device")
  (cd "$nitro" && bun tests/standalone/test-runner/ios/run.mjs "${args[@]}") 2>&1 | tee "$work/ios-run.log"
  return "${PIPESTATUS[0]}"
}

android_home() { echo "${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"; }

emulator_pid=""
# shellcheck disable=SC2329 # invoked via trap
stop_emulator() {
  [[ -n "$emulator_pid" ]] || return 0
  adb -s "$android_serial" emu kill >/dev/null 2>&1 || kill "$emulator_pid" 2>/dev/null || true
  wait "$emulator_pid" 2>/dev/null || true
}

ensure_device() {
  local sdk; sdk="$(android_home)"
  export ANDROID_HOME="$sdk"
  export PATH="$sdk/platform-tools:$sdk/emulator:$PATH"
  android_serial="${ANDROID_SERIAL:-}"
  if [[ -z "$android_serial" ]]; then
    local avd="${BARE_HOST_AVD:-}"
    if [[ -z "$avd" ]]; then
      for candidate in $(emulator -list-avds); do
        if grep -q '^abi.type=arm64-v8a' "$HOME/.android/avd/$candidate.avd/config.ini" 2>/dev/null; then avd="$candidate"; break; fi
      done
    fi
    [[ -n "$avd" ]] || die "no arm64-v8a AVD found; set BARE_HOST_AVD"
    step "Booting AVD $avd on emulator-5584"
    emulator -avd "$avd" -port 5584 -no-window -no-snapshot -no-audio -no-boot-anim -gpu swiftshader_indirect \
      </dev/null >"$work/emulator.log" 2>&1 &
    emulator_pid=$!
    android_serial=emulator-5584
    trap stop_emulator EXIT
    local waited=0
    until [[ "$(adb -s "$android_serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == 1 ]]; do
      kill -0 "$emulator_pid" 2>/dev/null || { cat "$work/emulator.log" >&2; die "emulator exited"; }
      sleep 2; waited=$((waited + 2))
      [[ $waited -lt 300 ]] || die "emulator boot timed out"
    done
  fi
  export ANDROID_SERIAL="$android_serial"
  android_abi="$(adb -s "$android_serial" shell getprop ro.product.cpu.abi | tr -d '\r')"
  [[ "$android_abi" == arm64-v8a ]] || die "device ABI is $android_abi; the bare host builds arm64-v8a only"
  android_api="$(adb -s "$android_serial" shell getprop ro.build.version.sdk | tr -d '\r')"
}

run_android() {
  local gradle=("$nitro/tests/standalone/test-runner/android/gradlew" --no-daemon)
  (cd "$nitro/tests/standalone/test-runner/android" && ANDROID_SERIAL="$android_serial" "${gradle[@]}" :connectedDebugAndroidTest) 2>&1 | tee "$work/android-run.log"
  return "${PIPESTATUS[0]}"
}

# Prints "tests failures errors skipped" summed over the JUnit result files.
android_totals() {
  local dir="$nitro/tests/standalone/test-runner/android/build/outputs/androidTest-results/connected"
  find "$dir" -name 'TEST-*.xml' -print0 2>/dev/null | xargs -0 cat 2>/dev/null \
    | sed -n 's/.*<testsuite [^>]*tests="\([0-9]*\)"[^>]*failures="\([0-9]*\)"[^>]*errors="\([0-9]*\)".*/\1 \2 \3/p' \
    | awk '{t+=$1; f+=$2; e+=$3} END {print t+0, f+0, e+0}'
}

finish_android() {
  local status=$1 tests failures errors verdict=FAIL
  read -r tests failures errors <<<"$(android_totals)"
  local so; so="$(find "$nitro/tests/standalone/quick-crypto/android/build" -path '*obj/arm64-v8a/libQuickCrypto.so' -o -path '*stripped_native_libs*arm64-v8a/libQuickCrypto.so' 2>/dev/null | head -1)" || true
  local ndk_nm; ndk_nm="$(find "$(android_home)/ndk/$(sed -n 's/^nitroTestNdkVersion=//p' "$nitro/tests/standalone/test-runner/android/gradle.properties")" -name llvm-nm -path '*darwin*' 2>/dev/null | head -1)" || true
  local leaked="unknown"
  [[ -n "$so" && -n "$ndk_nm" ]] && leaked="$("$ndk_nm" -D --defined-only "$so" | grep -cE ' (EVP_|ERR_|SSL_)' || true)"
  if [[ $status -eq 0 && ${tests:-0} -gt 0 && ${failures:-0} -eq 0 && ${errors:-0} -eq 0 && "$leaked" == 0 ]]; then verdict=PASS; else status=1; fi
  {
    echo "BARE_HOST_RESULT $verdict"
    echo "platform: android API ${android_api:-?}, ${android_abi:-?}, $android_serial"
    echo "nitro: $NITRO_SHA"
    echo "rnqc: $(git -C "$repo_root" rev-parse HEAD)"
    echo "JUnit: tests=${tests:-0} failures=${failures:-0} errors=${errors:-0}"
    echo "libQuickCrypto.so exported EVP_/ERR_/SSL_ symbols: $leaked"
    grep -E 'quick-crypto' "$work/android-run.log" 2>/dev/null | head -5 || true
    echo "cases:"
    (cd "$nitro/tests/standalone/test-runner" && bun -e 'console.log(require("./build/runtime-tests.json")["quick-crypto"].join("\n"))') | sed 's/^/  /'
  } | tee "$work/result-android.txt"
  echo "result file: $work/result-android.txt"
  exit "$status"
}

if [[ "$mode" == android ]]; then
  mkdir -p "$work"
  ensure_nitro
  apply_overlay
  bundle_js
  ensure_device
  status=0
  if [[ $skip_build -eq 1 ]]; then step "Gradle (--skip-build is a no-op: connectedDebugAndroidTest builds)"; fi
  step "Running on $android_serial (API $android_api, $android_abi)"
  run_android || status=$?
  finish_android "$status"
fi

mkdir -p "$work"
ensure_nitro
apply_overlay
bundle_js
seed_hermes
pick_ios_os

status=0
if [[ $skip_build -eq 0 ]]; then build_ios || status=$?; fi
[[ $status -eq 0 ]] && { run_ios || status=$?; }

summary_line="$(grep -E '^Swift tests:' "$work/ios-run.log" 2>/dev/null | tail -1 || true)"
# The suite file's pass/fail line is the proof the bundle's smoke cases ran.
suite_pass=0
grep -q '^\[PASS\] quick-crypto\.test\.ts' "$work/ios-run.log" 2>/dev/null && suite_pass=1
if [[ $status -eq 0 && $suite_pass -eq 1 ]]; then verdict=PASS; else verdict=FAIL; status=1; fi
{
  echo "BARE_HOST_RESULT $verdict"
  echo "platform: ios simulator, iOS $ios_os, arm64"
  echo "nitro: $NITRO_SHA"
  echo "rnqc: $(git -C "$repo_root" rev-parse HEAD)"
  echo "${summary_line:-no Swift test summary}"
  grep -E '^\[(PASS|FAIL|SKIP)\] quick-crypto' "$work/ios-run.log" 2>/dev/null || true
  # The runner executes every case in the manifest and fails the suite if one fails.
  echo "cases:"
  (cd "$nitro/tests/standalone/test-runner" && bun -e 'console.log(require("./build/runtime-tests.json")["quick-crypto"].join("\n"))') | sed 's/^/  /'
} | tee "$work/result-ios.txt"
echo "result file: $work/result-ios.txt"
exit "$status"
