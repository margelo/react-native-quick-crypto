#pragma once

#include <openssl/evp.h>

#include "fastpbkdf2.h"
#include <QuickCrypto/HybridPbkdf2Spec.hpp>

namespace margelo::nitro::crypto {

using namespace facebook;

class HybridPbkdf2 : public HybridPbkdf2Spec {
 public:
  static Promise<ArrayBuffer> pbkdf2(const ArrayBuffer& password, const ArrayBuffer& salt, double iterations, double keylen,
                                     const std::string& digest);

  static ArrayBuffer pbkdf2Sync(const ArrayBuffer& password, const ArrayBuffer& salt, double iterations, double keylen,
                                const std::string& digest);
};

} // namespace margelo::nitro::crypto
