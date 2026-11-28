#pragma once

#include "HybridCipher.hpp"

namespace margelo::nitro::crypto {

class CCMCipher : public HybridCipher {
 public:
  CCMCipher() = default;
  // Destructor defaulted: HybridCipher's unique_ptr ctx frees itself.
  ~CCMCipher() override = default;

  void init(const ArrayBuffer& cipher_key, const ArrayBuffer& iv) override;
  ArrayBuffer update(const ArrayBuffer& data) override;
  ArrayBuffer final() override;
  bool setAAD(const ArrayBuffer& data, const std::optional<double>& plaintextLength) override;

 private:
  // CCM mode supports messages up to 2^(8L) - 1 bytes where L is the length of nonce
  // With a 12-byte nonce (L=3), max size is 2^24 - 1 bytes
  static constexpr int kMaxMessageSize = (1 << 24) - 1;
};

} // namespace margelo::nitro::crypto
