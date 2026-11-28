#pragma once

#include <NitroModules/ArrayBuffer.hpp>
#include <NitroModules/Promise.hpp>
#include <memory>
#include <optional>
#include <string>

#include <QuickCrypto/HybridTurboShakeSpec.hpp>

namespace margelo::nitro::crypto {

using namespace facebook;

class HybridTurboShake : public HybridTurboShakeSpec {
 public:
  static Promise<ArrayBuffer> turboShake(TurboShakeVariant variant, double domainSeparation, double outputLength, const ArrayBuffer& data);

  static Promise<ArrayBuffer> kangarooTwelve(KangarooTwelveVariant variant, double outputLength, const ArrayBuffer& data,
                                             const std::optional<ArrayBuffer>& customization);
};

} // namespace margelo::nitro::crypto
