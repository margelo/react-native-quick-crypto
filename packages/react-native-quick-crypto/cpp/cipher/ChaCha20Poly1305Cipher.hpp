#pragma once

#include "HybridCipher.hpp"

namespace margelo::nitro::crypto {

class ChaCha20Poly1305Cipher : public HybridCipher {
 public:
  ChaCha20Poly1305Cipher() = default;
  // Destructor defaulted: HybridCipher's unique_ptr ctx frees itself.
  ~ChaCha20Poly1305Cipher() override = default;

  void init(const ArrayBuffer& cipher_key, const ArrayBuffer& iv) override;
  ArrayBuffer update(const ArrayBuffer& data) override;
  ArrayBuffer final() override;
  bool setAAD(const ArrayBuffer& data, const std::optional<double>& plaintextLength) override;
  ArrayBuffer getAuthTag() override;
  bool setAuthTag(const ArrayBuffer& tag) override;

 private:
  // ChaCha20-Poly1305 uses a 256-bit key (32 bytes) and a 96-bit nonce (12 bytes)
  static constexpr int kKeySize = 32;
  static constexpr int kNonceSize = 12;
  static constexpr int kTagSize = 16; // Poly1305 tag is always 16 bytes
};

} // namespace margelo::nitro::crypto
