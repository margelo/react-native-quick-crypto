# Nitro UI compiles cpp/ into the QuickCrypto static target. This adds the vendored
# dependencies, include paths and OpenSSL. Nitro UI's generated CMake uses the plain
# target_link_libraries signature, so this file does too.
set(QC_ROOT "${CMAKE_CURRENT_LIST_DIR}/..")
set(QC_DEPS "${QC_ROOT}/deps")

set(QC_BLAKE3 blake3.c blake3_dispatch.c blake3_portable.c)
if(CMAKE_ANDROID_ARCH_ABI STREQUAL "arm64-v8a")
  list(APPEND QC_BLAKE3 blake3_neon.c)
else()
  # x86 SIMD needs assembly we don't compile; fall back to portable C.
  target_compile_definitions(QuickCrypto PRIVATE BLAKE3_NO_SSE2 BLAKE3_NO_SSE41 BLAKE3_NO_AVX2 BLAKE3_NO_AVX512)
endif()
list(TRANSFORM QC_BLAKE3 PREPEND "${QC_DEPS}/blake3/c/")

target_include_directories(QuickCrypto PUBLIC "${QC_ROOT}/native/include")
target_sources(QuickCrypto PRIVATE
  "${QC_ROOT}/native/Sha256.cpp"
  ${QC_BLAKE3}
  "${QC_DEPS}/fastpbkdf2/fastpbkdf2.c"
  "${QC_DEPS}/ncrypto/src/aead.cpp"
  "${QC_DEPS}/ncrypto/src/engine.cpp"
  "${QC_DEPS}/ncrypto/src/ncrypto.cpp"
  "${QC_DEPS}/simdutf/src/simdutf.cpp"
)

# Nitro UI links its own simdutf C API into the same library, as Nitro Modules does on Apple.
target_compile_definitions(QuickCrypto PRIVATE NCRYPTO_EVP_ONLY=1 simdutf=rnqc_simdutf)
target_include_directories(QuickCrypto BEFORE PRIVATE "${QC_ROOT}/apple/simdutf-shadow")

# Most of the compile time is Nitro and JSI headers, so parse them once per batch.
set_target_properties(QuickCrypto PROPERTIES UNITY_BUILD ON UNITY_BUILD_BATCH_SIZE 8)

file(GLOB QC_CPP_DIRS LIST_DIRECTORIES true "${QC_ROOT}/cpp/*")
target_include_directories(QuickCrypto PRIVATE
  ${QC_CPP_DIRS}
  "${QC_DEPS}/blake3/c"
  "${QC_DEPS}/fastpbkdf2"
  "${QC_DEPS}/ncrypto/include"
  "${QC_DEPS}/simdutf/include"
  "${QC_DEPS}/simdutf/src"
)

# Nitro UI links other code with OpenSSL-named symbols (libwebsockets' mbedtls wrapper),
# so, as on Apple, every OpenSSL symbol is renamed to rnqc_* and our sources call those
# names through a prefix header generated from the same symbol list (see issue #1059).
# ponytail: the copies are made at configure time; the prefab path is versioned, so a
# new OpenSSL means a new path and a reconfigure.
find_package(opensslstatic REQUIRED CONFIG)
set(QC_OPENSSL "${CMAKE_CURRENT_BINARY_DIR}/quickcrypto-openssl")
file(MAKE_DIRECTORY "${QC_OPENSSL}")
set(QC_OPENSSL_LIBS "")
foreach(QC_LIB ssl crypto)
  get_target_property(QC_LIB_PATH opensslstatic::${QC_LIB} IMPORTED_LOCATION)
  list(APPEND QC_OPENSSL_LIBS "${QC_LIB_PATH}")
endforeach()
execute_process(
  COMMAND "${CMAKE_NM}" -g --defined-only --format=just-symbols ${QC_OPENSSL_LIBS}
  OUTPUT_VARIABLE QC_SYMBOLS COMMAND_ERROR_IS_FATAL ANY)
# Archive member headers end in ':'.
string(REGEX MATCHALL "[^\n]+" QC_NAMES "${QC_SYMBOLS}")
list(FILTER QC_NAMES EXCLUDE REGEX ":$")
list(REMOVE_DUPLICATES QC_NAMES)
# Names OpenSSL's headers already #define (EVP_aes_128_cfb -> EVP_aes_128_cfb128) redirect
# to a renamed symbol, so they get no #define of their own (as on Apple).
get_target_property(QC_OPENSSL_INCLUDE opensslstatic::crypto INTERFACE_INCLUDE_DIRECTORIES)
file(GLOB QC_OPENSSL_HEADERS "${QC_OPENSSL_INCLUDE}/openssl/*.h")
set(QC_HEADER_MACROS "")
foreach(QC_H IN LISTS QC_OPENSSL_HEADERS)
  file(STRINGS "${QC_H}" QC_DEFINES REGEX "^[ \t]*#[ \t]*define[ \t]+[A-Za-z_]")
  foreach(QC_D IN LISTS QC_DEFINES)
    string(REGEX REPLACE "^[ \t]*#[ \t]*define[ \t]+([A-Za-z_][A-Za-z0-9_]*).*" "\\1" QC_D "${QC_D}")
    list(APPEND QC_HEADER_MACROS "${QC_D}")
  endforeach()
endforeach()
set(QC_MAP "")
set(QC_HEADER "#pragma once\n")
foreach(QC_NAME IN LISTS QC_NAMES)
  string(APPEND QC_MAP "${QC_NAME} rnqc_${QC_NAME}\n")
  if(NOT QC_NAME IN_LIST QC_HEADER_MACROS)
    string(APPEND QC_HEADER "#define ${QC_NAME} rnqc_${QC_NAME}\n")
  endif()
endforeach()
file(WRITE "${QC_OPENSSL}/symbols.txt" "${QC_MAP}")
file(WRITE "${QC_OPENSSL}/include/quickcrypto_openssl_prefix.h" "${QC_HEADER}")
foreach(QC_LIB_PATH IN LISTS QC_OPENSSL_LIBS)
  get_filename_component(QC_LIB_NAME "${QC_LIB_PATH}" NAME)
  execute_process(
    COMMAND "${CMAKE_OBJCOPY}" "--redefine-syms=${QC_OPENSSL}/symbols.txt" "${QC_LIB_PATH}" "${QC_OPENSSL}/${QC_LIB_NAME}"
    COMMAND_ERROR_IS_FATAL ANY)
  target_link_libraries(QuickCrypto "${QC_OPENSSL}/${QC_LIB_NAME}")
endforeach()
target_include_directories(QuickCrypto PRIVATE "${QC_OPENSSL}/include" $<TARGET_PROPERTY:opensslstatic::crypto,INTERFACE_INCLUDE_DIRECTORIES>)
target_compile_options(QuickCrypto PRIVATE -include quickcrypto_openssl_prefix.h)
# Also keep them out of the runtime's dynamic symbol table.
target_link_options(NitroUIRuntime PRIVATE "-Wl,--exclude-libs,libssl.a:libcrypto.a")

if(QUICKCRYPTO_SODIUM)
  find_package(sodium REQUIRED CONFIG)
  target_compile_definitions(QuickCrypto PRIVATE BLSALLOC_SODIUM)
  target_link_libraries(QuickCrypto sodium::sodium)
endif()
