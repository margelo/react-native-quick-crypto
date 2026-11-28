#pragma once

#include <NitroModules/ArrayBuffer.hpp>
#include <NitroModules/Promise.hpp>
#include <memory>
#include <optional>
#include <string>

#include <QuickCrypto/HybridArgon2Spec.hpp>

namespace margelo::nitro::crypto {

using namespace facebook;

class HybridArgon2 : public HybridArgon2Spec {
 public:
  static Promise<ArrayBuffer> hash(const std::string& algorithm, const ArrayBuffer& message, const ArrayBuffer& nonce, double parallelism,
                                   double tagLength, double memory, double passes, double version, const std::optional<ArrayBuffer>& secret,
                                   const std::optional<ArrayBuffer>& associatedData);

  static ArrayBuffer hashSync(const std::string& algorithm, const ArrayBuffer& message, const ArrayBuffer& nonce, double parallelism,
                              double tagLength, double memory, double passes, double version, const std::optional<ArrayBuffer>& secret,
                              const std::optional<ArrayBuffer>& associatedData);
};

} // namespace margelo::nitro::crypto
