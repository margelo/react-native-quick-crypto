#pragma once

#include <cmath>
#include <memory>

#include <QuickCrypto/HybridRandomSpec.hpp>

namespace margelo::nitro::crypto {

class HybridRandom : public HybridRandomSpec {
 public:
  static Promise<ArrayBuffer> randomFill(const ArrayBuffer& buffer, double dOffset, double dSize);
  static ArrayBuffer randomFillSync(const ArrayBuffer& buffer, double dOffset, double dSize);
};

} // namespace margelo::nitro::crypto
