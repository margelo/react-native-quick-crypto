// Nitro Modules links simdutf-swift, whose C API exports the same unprefixed
// simdutf_* symbols. RNQC only uses the C++ API, so compile simdutf_c.cpp out:
// it is the last file simdutf.cpp includes, and its body is gated on this feature.
#include_next <simdutf_c.h>
#undef SIMDUTF_FEATURE_DETECT_ENCODING
#define SIMDUTF_FEATURE_DETECT_ENCODING 0
