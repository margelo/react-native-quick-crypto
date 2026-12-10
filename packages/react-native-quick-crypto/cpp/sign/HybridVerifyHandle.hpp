#pragma once

#include <NitroModules/ArrayBuffer.hpp>
#include <memory>
#include <openssl/evp.h>
#include <optional>
#include <string>
#include <vector>

#include "HybridKeyObjectHandleSpec.hpp"
#include "HybridVerifyHandleSpec.hpp"

namespace margelo::nitro::crypto {

using namespace facebook;

class HybridVerifyHandle : public HybridVerifyHandleSpec {
 public:
  HybridVerifyHandle() : HybridObject(TAG) {}
  ~HybridVerifyHandle();

 public:
  void init(const std::string& algorithm) override;
  void update(const std::shared_ptr<ArrayBuffer>& data) override;
  bool verify(const std::shared_ptr<HybridKeyObjectHandleSpec>& keyHandle, const std::shared_ptr<ArrayBuffer>& signature,
              std::optional<double> padding, std::optional<double> saltLength, std::optional<double> dsaEncoding,
              const std::optional<std::shared_ptr<ArrayBuffer>>& context) override;
  std::shared_ptr<Promise<bool>> verifyOneShot(const std::string& algorithm, const std::shared_ptr<ArrayBuffer>& data,
                                               const std::shared_ptr<HybridKeyObjectHandleSpec>& keyHandle,
                                               const std::shared_ptr<ArrayBuffer>& signature, std::optional<double> padding,
                                               std::optional<double> saltLength, std::optional<double> dsaEncoding,
                                               const std::optional<std::shared_ptr<ArrayBuffer>>& context) override;

 private:
  EVP_MD_CTX* md_ctx = nullptr;
  const EVP_MD* md = nullptr;
  std::string algorithm_name;
  // Buffer for accumulating data for one-shot verification (Ed25519/Ed448)
  std::vector<uint8_t> data_buffer;
};

} // namespace margelo::nitro::crypto
