#pragma once

#include <NitroModules/ArrayBuffer.hpp>
#include <memory>
#include <openssl/evp.h>
#include <optional>
#include <string>
#include <vector>

#include <QuickCrypto/HybridKeyObjectHandleSpec.hpp>
#include <QuickCrypto/HybridVerifyHandleSpec.hpp>

namespace margelo::nitro::crypto {

using namespace facebook;

class HybridVerifyHandle : public HybridVerifyHandleSpec {
 public:
  HybridVerifyHandle() = default;
  ~HybridVerifyHandle();

 public:
  void init(const std::string& algorithm) override;
  void update(const ArrayBuffer& data) override;
  bool verify(const std::shared_ptr<HybridKeyObjectHandleSpec>& keyHandle, const ArrayBuffer& signature,
              const std::optional<double>& padding, const std::optional<double>& saltLength, const std::optional<double>& dsaEncoding,
              const std::optional<ArrayBuffer>& context) override;
  Promise<bool> verifyOneShot(const std::string& algorithm, const ArrayBuffer& data,
                              const std::shared_ptr<HybridKeyObjectHandleSpec>& keyHandle, const ArrayBuffer& signature,
                              const std::optional<double>& padding, const std::optional<double>& saltLength,
                              const std::optional<double>& dsaEncoding, const std::optional<ArrayBuffer>& context) override;

 private:
  EVP_MD_CTX* md_ctx = nullptr;
  const EVP_MD* md = nullptr;
  std::string algorithm_name;
  // Buffer for accumulating data for one-shot verification (Ed25519/Ed448)
  std::vector<uint8_t> data_buffer;
};

} // namespace margelo::nitro::crypto
