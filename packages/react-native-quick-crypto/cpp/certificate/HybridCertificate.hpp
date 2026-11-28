#pragma once

#include <QuickCrypto/HybridCertificateSpec.hpp>

namespace margelo::nitro::crypto {

class HybridCertificate : public HybridCertificateSpec {
 public:
  static bool verifySpkac(const ArrayBuffer& spkac);
  static ArrayBuffer exportPublicKey(const ArrayBuffer& spkac);
  static ArrayBuffer exportChallenge(const ArrayBuffer& spkac);
};

} // namespace margelo::nitro::crypto
