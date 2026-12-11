#include <NitroModules/ArrayBuffer.hpp>
#include <memory>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <string>
#include <vector>

#include "HybridKmac.hpp"
#include <ncrypto.h>

namespace margelo::nitro::crypto {

void HybridKmac::createKmac(const std::string& algorithm, const std::shared_ptr<ArrayBuffer>& key, double outputLength,
                            const std::optional<std::shared_ptr<ArrayBuffer>>& customization) {
  ncrypto::ClearErrorOnReturn clearErrorOnReturn;
  outputLen = static_cast<size_t>(outputLength);
  if (outputLen == 0) {
    throw std::runtime_error("KMAC output length must be greater than 0");
  }

  std::unique_ptr<EVP_MAC, decltype(&EVP_MAC_free)> mac(EVP_MAC_fetch(nullptr, algorithm.c_str(), nullptr), EVP_MAC_free);
  if (!mac) {
    throw std::runtime_error("Failed to fetch " + algorithm + " implementation: " + std::to_string(ERR_get_error()));
  }

  ctx.reset(EVP_MAC_CTX_new(mac.get()));
  if (!ctx) {
    throw std::runtime_error("Failed to create KMAC context: " + std::to_string(ERR_get_error()));
  }

  OSSL_PARAM params[3];
  size_t paramCount = 0;

  params[paramCount++] = OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &outputLen);

  std::vector<uint8_t> custData;
  if (customization.has_value() && customization.value()->size() > 0) {
    const auto& custBuf = customization.value();
    custData.assign(reinterpret_cast<const uint8_t*>(custBuf->data()), reinterpret_cast<const uint8_t*>(custBuf->data()) + custBuf->size());
    params[paramCount++] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_CUSTOM, custData.data(), custData.size());
  }

  params[paramCount] = OSSL_PARAM_construct_end();

  const uint8_t* keyData = reinterpret_cast<const uint8_t*>(key->data());
  size_t keySize = key->size();

  if (keySize == 0) {
    throw std::runtime_error("KMAC key must not be empty");
  }

  if (EVP_MAC_init(ctx.get(), keyData, keySize, params) != 1) {
    throw std::runtime_error("Failed to initialize KMAC: " + std::to_string(ERR_get_error()));
  }
}

void HybridKmac::update(const std::shared_ptr<ArrayBuffer>& data) {
  ncrypto::ClearErrorOnReturn clearErrorOnReturn;
  if (!ctx) {
    throw std::runtime_error("KMAC context not initialized");
  }

  if (EVP_MAC_update(ctx.get(), reinterpret_cast<const uint8_t*>(data->data()), data->size()) != 1) {
    throw std::runtime_error("Failed to update KMAC: " + std::to_string(ERR_get_error()));
  }
}

std::shared_ptr<ArrayBuffer> HybridKmac::digest() {
  ncrypto::ClearErrorOnReturn clearErrorOnReturn;
  if (!ctx) {
    throw std::runtime_error("KMAC context not initialized");
  }

  auto buffer = std::make_unique<uint8_t[]>(outputLen);

  if (EVP_MAC_final(ctx.get(), buffer.get(), nullptr, outputLen) != 1) {
    throw std::runtime_error("Failed to finalize KMAC digest: " + std::to_string(ERR_get_error()));
  }

  ctx.reset();

  uint8_t* raw_ptr = buffer.get();
  return std::make_shared<NativeArrayBuffer>(buffer.release(), outputLen, [raw_ptr]() { delete[] raw_ptr; });
}

} // namespace margelo::nitro::crypto
