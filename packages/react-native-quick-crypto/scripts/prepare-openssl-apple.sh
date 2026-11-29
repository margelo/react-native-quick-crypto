#!/usr/bin/env bash
#
# Fetches the OpenSSL headers and prefix header that Package.swift compiles
# against. SwiftPM exposes only the binary target's library, so the headers come
# from the same release zip, verified against the checksum pinned in Package.swift.
# Extracted to ios/openssl (shipped in the npm tarball by `prepack`).

set -euo pipefail

pkg="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dest="$pkg/ios/openssl"
url="$(sed -n 's/^ *url: "\(.*openssl-apple-.*\.zip\)",$/\1/p' "$pkg/Package.swift")"
sha256="$(sed -n '/openssl-apple-.*\.zip/{n;s/^ *checksum: "\([0-9a-f]\{64\}\)"$/\1/p;}' "$pkg/Package.swift")"
[[ -n "$url" && -n "$sha256" ]] || { echo "error: OpenSSL url/checksum not found in Package.swift" >&2; exit 1; }

stamp="$dest/.sha256"
if [[ -f "$dest/quickcrypto_openssl_prefix.h" && -f "$stamp" && "$(cat "$stamp")" == "$sha256" ]]; then
  exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
echo "[QuickCrypto] Downloading OpenSSL headers from $url"
curl -sSfL --retry 3 --retry-all-errors --connect-timeout 30 --max-time 600 -o "$work/openssl.zip" "$url"

actual="$(shasum -a 256 "$work/openssl.zip" | cut -d' ' -f1)"
[[ "$actual" == "$sha256" ]] || { echo "error: OpenSSL checksum mismatch: expected $sha256, got $actual" >&2; exit 1; }

unzip -q "$work/openssl.zip" 'include/*' quickcrypto_openssl_prefix.h -d "$work/out"
rm -rf "$dest"
mkdir -p "$dest"
mv "$work/out/include" "$work/out/quickcrypto_openssl_prefix.h" "$dest/"
echo "$sha256" >"$stamp"
