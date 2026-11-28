#pragma once

#include <QuickCrypto/HybridPrimeSpec.hpp>

namespace margelo::nitro::crypto {

class HybridPrime : public HybridPrimeSpec {
 public:
  static Promise<ArrayBuffer> generatePrime(double size, bool safe, const std::optional<ArrayBuffer>& add,
                                            const std::optional<ArrayBuffer>& rem);
  static ArrayBuffer generatePrimeSync(double size, bool safe, const std::optional<ArrayBuffer>& add,
                                       const std::optional<ArrayBuffer>& rem);
  static Promise<bool> checkPrime(const ArrayBuffer& candidate, double checks);
  static bool checkPrimeSync(const ArrayBuffer& candidate, double checks);
};

} // namespace margelo::nitro::crypto
