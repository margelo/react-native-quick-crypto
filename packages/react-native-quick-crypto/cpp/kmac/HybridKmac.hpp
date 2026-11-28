#pragma once

#include <NitroModules/ArrayBuffer.hpp>
#include <memory>
#include <openssl/evp.h>
#include <string>

#include <QuickCrypto/HybridKmacSpec.hpp>

namespace margelo::nitro::crypto {

using namespace facebook;

using EVP_MAC_CTX_ptr = std::unique_ptr<EVP_MAC_CTX, decltype(&EVP_MAC_CTX_free)>;

class HybridKmac : public HybridKmacSpec {
 public:
  HybridKmac() = default;

 public:
  void createKmac(const std::string& algorithm, const ArrayBuffer& key, double outputLength,
                  const std::optional<ArrayBuffer>& customization) override;
  void update(const ArrayBuffer& data) override;
  ArrayBuffer digest() override;

 private:
  EVP_MAC_CTX_ptr ctx{nullptr, EVP_MAC_CTX_free};
  size_t outputLen = 0;
};

} // namespace margelo::nitro::crypto
