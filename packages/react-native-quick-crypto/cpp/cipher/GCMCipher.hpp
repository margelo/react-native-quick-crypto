#pragma once

#include "HybridCipher.hpp"

namespace margelo::nitro::crypto {

class GCMCipher : public HybridCipher {
 public:
  GCMCipher() = default;

  void init(const ArrayBuffer& cipher_key, const ArrayBuffer& iv) override;
};

} // namespace margelo::nitro::crypto
