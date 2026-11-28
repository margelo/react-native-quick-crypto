#pragma once

#include <NitroModules/ArrayBuffer.hpp>
#include <memory>
#include <openssl/evp.h>
#include <string>

#include <QuickCrypto/HybridHkdfSpec.hpp>

namespace margelo::nitro::crypto {

using namespace facebook;

class HybridHkdf : public HybridHkdfSpec {
 public:
  static ArrayBuffer deriveKeySync(const std::string& algorithm, const ArrayBuffer& key, const ArrayBuffer& salt, const ArrayBuffer& info,
                                   double length, HkdfMode mode);
  static Promise<ArrayBuffer> deriveKey(const std::string& algorithm, const ArrayBuffer& key, const ArrayBuffer& salt,
                                        const ArrayBuffer& info, double length, HkdfMode mode);
};

} // namespace margelo::nitro::crypto
