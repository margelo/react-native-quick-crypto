#pragma once

#include "HybridCipher.hpp"

namespace margelo::nitro::crypto {

class ChaCha20Cipher : public HybridCipher {
 public:
  ChaCha20Cipher() = default;
  // Destructor defaulted: HybridCipher's unique_ptr ctx frees itself.
  ~ChaCha20Cipher() override = default;

  void init(const ArrayBuffer& cipher_key, const ArrayBuffer& iv) override;
  ArrayBuffer update(const ArrayBuffer& data) override;
  ArrayBuffer final() override;

 private:
  // ChaCha20 uses a 256-bit key (32 bytes) and a 128-bit IV (16 bytes)
  static constexpr int kKeySize = 32;
  static constexpr int kIVSize = 16;
};

} // namespace margelo::nitro::crypto
