// SwiftPM cannot exclude a source per architecture, and blake3_neon.c includes
// <arm_neon.h> unconditionally, so it is only compiled where NEON exists.
#if defined(__aarch64__)
#include "../deps/blake3/c/blake3_neon.c"
#endif
