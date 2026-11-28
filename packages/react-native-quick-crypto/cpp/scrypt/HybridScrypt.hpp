#pragma once

#include <NitroModules/ArrayBuffer.hpp>
#include <NitroModules/Promise.hpp>
#include <memory>
#include <openssl/evp.h>
#include <string>

#include <QuickCrypto/HybridScryptSpec.hpp>

namespace margelo::nitro::crypto {

using namespace facebook;

class HybridScrypt : public HybridScryptSpec {
 public:
  static ArrayBuffer deriveKeySync(const ArrayBuffer& password, const ArrayBuffer& salt, double N, double r, double p, double maxmem,
                                   double keylen);
  static Promise<ArrayBuffer> deriveKey(const ArrayBuffer& password, const ArrayBuffer& salt, double N, double r, double p, double maxmem,
                                        double keylen);
};

} // namespace margelo::nitro::crypto
