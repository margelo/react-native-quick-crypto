#pragma once

#include <QuickCrypto/HybridRsaCipherSpec.hpp>
#include <memory>

namespace margelo::nitro::crypto {

class HybridRsaCipher : public HybridRsaCipherSpec {
 public:
  static ArrayBuffer encrypt(const std::shared_ptr<HybridKeyObjectHandleSpec>& keyHandle, const ArrayBuffer& data, double padding,
                             const std::string& hashAlgorithm, const std::optional<ArrayBuffer>& label);

  static ArrayBuffer decrypt(const std::shared_ptr<HybridKeyObjectHandleSpec>& keyHandle, const ArrayBuffer& data, double padding,
                             const std::string& hashAlgorithm, const std::optional<ArrayBuffer>& label);

  static ArrayBuffer publicDecrypt(const std::shared_ptr<HybridKeyObjectHandleSpec>& keyHandle, const ArrayBuffer& data, double padding);

  static ArrayBuffer privateEncrypt(const std::shared_ptr<HybridKeyObjectHandleSpec>& keyHandle, const ArrayBuffer& data, double padding);

  static ArrayBuffer privateDecrypt(const std::shared_ptr<HybridKeyObjectHandleSpec>& keyHandle, const ArrayBuffer& data, double padding,
                                    const std::string& hashAlgorithm, const std::optional<ArrayBuffer>& label);
};

} // namespace margelo::nitro::crypto
