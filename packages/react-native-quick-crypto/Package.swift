// swift-tools-version: 6.4

import Foundation
import PackageDescription

// React Native autolinking places this package next to NitroModules
// (build/generated/autolinking/libs/{NitroModules,QuickCrypto}); Nitro UI places
// it next to nitro-core (.nitro/native/{nitro-core,app-quickcrypto}). Any other host
// declares its own Nitro Modules dependency and compiles these sources itself.
let packageDirectory = URL(fileURLWithPath: Context.packageDirectory)
func sibling(_ name: String) -> Bool {
  FileManager.default.fileExists(
    atPath: packageDirectory.deletingLastPathComponent().appendingPathComponent("\(name)/Package.swift").path)
}
let reactNative = sibling("NitroModules")
let nitroPackage: String? = reactNative ? "NitroModules" : sibling("nitro-core") ? "nitro-core" : nil

let generated = "nitrogen/generated"
let cppDirectories =
  ((try? FileManager.default.contentsOfDirectory(atPath: packageDirectory.appendingPathComponent("cpp").path)) ?? [])
  .sorted().map { "cpp/\($0)" }
let headerPaths =
  ["apple/simdutf-shadow", "cpp"] + cppDirectories + [
    "\(generated)/shared/c++", "\(generated)/shared/c++/include",
    "deps/ncrypto/include", "deps/simdutf/include", "deps/simdutf/src",
    "deps/blake3/c", "deps/fastpbkdf2", "ios/openssl/include", "ios/openssl",
  ]

// Target path is the package root, so SwiftPM would otherwise scan these for resources.
let nonNativeDirectories = [
  "android", "build", "jest", "lib", "node_modules", "src", "test",
  "nitrogen/generated/android", "nitrogen/generated/shared/javascript",
].filter { FileManager.default.fileExists(atPath: packageDirectory.appendingPathComponent($0).path) }

// Every translation unit calls the renamed OpenSSL symbols; a missed rename is a
// link error, never a silent bind to a foreign OpenSSL.
let forceIncludePrefix: [String] = ["-include", "quickcrypto_openssl_prefix.h"]

// Opt-in libsodium (XSalsa20, XSalsa20-Poly1305, XChaCha20-Poly1305). SwiftPM caches
// manifest evaluation: after changing SODIUM_ENABLED, re-resolve the package.
let sodium = ProcessInfo.processInfo.environment["SODIUM_ENABLED"] == "1"

let defines: [(String, String?)] = [
  ("NCRYPTO_EVP_ONLY", "1"),
  // Nitro Modules links its own simdutf into the same image on Apple.
  ("simdutf", "rnqc_simdutf"),
  // x86 SIMD is not compiled; blake3_dispatch.c needs these to skip those symbols.
  ("BLAKE3_NO_AVX512", nil), ("BLAKE3_NO_AVX2", nil), ("BLAKE3_NO_SSE41", nil), ("BLAKE3_NO_SSE2", nil),
] + (sodium ? [("BLSALLOC_SODIUM", "1")] : [])

let package = Package(
  name: "QuickCrypto",
  platforms: [.iOS(.v16), .macOS(.v13), .tvOS(.v16), .visionOS(.v1)],
  products: [
    .library(name: "QuickCrypto", targets: ["QuickCrypto"]),
    .library(name: "QuickCryptoHash", targets: ["QuickCryptoHash"]),
  ],
  dependencies: nitroPackage.map { [.package(path: "../\($0)")] } ?? [],
  targets: [
    .binaryTarget(
      name: "QuickCryptoOpenSSL",
      url: "https://github.com/margelo/react-native-quick-crypto/releases/download/openssl-apple-3.6.2/QuickCryptoOpenSSL-3.6.2.zip",
      checksum: "a50e3c8473b0526b159ad8d105e97a90d1153a4a230388cc731ee23a7d0ad3a4"
    ),
    .target(
      name: "QuickCryptoHash",
      dependencies: ["QuickCryptoOpenSSL"],
      path: "native",
      sources: ["Sha256.cpp"],
      cxxSettings: [
        .headerSearchPath("../ios/openssl/include"),
        .headerSearchPath("../ios/openssl"),
        .unsafeFlags(forceIncludePrefix),
      ]
    ),
    .target(
      name: "QuickCrypto",
      dependencies: ["QuickCryptoOpenSSL"] + (sodium ? ["QuickCryptoSodium"] : [])
        + (nitroPackage.map { [.product(name: "NitroModules", package: $0)] } ?? []),
      path: ".",
      exclude: ["\(generated)/apple/c++/include/module.modulemap"] + nonNativeDirectories,
      sources: [
        "cpp", "\(generated)/shared/c++", "\(generated)/apple/c++",
        "\(generated)/apple/QuickCryptoAutolinking.cpp",
        "deps/ncrypto/src/aead.cpp", "deps/ncrypto/src/engine.cpp", "deps/ncrypto/src/ncrypto.cpp",
        "deps/simdutf/src/simdutf.cpp",
        "deps/fastpbkdf2/fastpbkdf2.c",
        "deps/blake3/c/blake3.c", "deps/blake3/c/blake3_dispatch.c", "deps/blake3/c/blake3_portable.c",
        "apple/blake3_neon.c",
      ] + (reactNative ? ["\(generated)/apple/QuickCryptoAutolinking.mm"] : []),
      publicHeadersPath: "\(generated)/apple/c++/include",
      cSettings: headerPaths.map { .headerSearchPath($0) }
        + defines.map { .define($0.0, to: $0.1) }
        + [.unsafeFlags(forceIncludePrefix)],
      cxxSettings: headerPaths.map { .headerSearchPath($0) }
        + defines.map { .define($0.0, to: $0.1) }
        + [
          .define("DEBUG", .when(configuration: .debug)),
          .define("NDEBUG", .when(configuration: .release)),
          .unsafeFlags(forceIncludePrefix),
        ]
    ),
  ] + (sodium ? [
    .binaryTarget(
      name: "QuickCryptoSodium",
      url: "https://github.com/margelo/react-native-quick-crypto/releases/download/libsodium-apple-1.0.22/QuickCryptoSodium-1.0.22.zip",
      checksum: "34afc8c748aeb1a1362a7a6b13309a8c168fe39073b046db34be7fe4c9a46be0"
    ),
  ] : []),
  cxxLanguageStandard: .cxx20
)
