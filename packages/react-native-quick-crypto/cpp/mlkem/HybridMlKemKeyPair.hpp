#pragma once

#include <memory>
#include <openssl/evp.h>
#include <string>

#include "QuickCryptoUtils.hpp"
#include <QuickCrypto/HybridMlKemKeyPairSpec.hpp>

namespace margelo::nitro::crypto {

class HybridMlKemKeyPair : public HybridMlKemKeyPairSpec {
 public:
  HybridMlKemKeyPair() = default;
  ~HybridMlKemKeyPair() override = default;

  void setVariant(const std::string& variant) override;

  Promise<void> generateKeyPair(double publicFormat, double publicType, double privateFormat, double privateType) override;
  void generateKeyPairSync(double publicFormat, double publicType, double privateFormat, double privateType) override;

  ArrayBuffer getPublicKey() override;
  ArrayBuffer getPrivateKey() override;

  void setPublicKey(const ArrayBuffer& keyData, double format, double type) override;
  void setPrivateKey(const ArrayBuffer& keyData, double format, double type) override;

  Promise<ArrayBuffer> encapsulate() override;
  ArrayBuffer encapsulateSync() override;

  Promise<ArrayBuffer> decapsulate(const ArrayBuffer& ciphertext) override;
  ArrayBuffer decapsulateSync(const ArrayBuffer& ciphertext) override;

 private:
  std::string variant_;

  using EVP_PKEY_ptr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
  EVP_PKEY_ptr pkey_{nullptr, EVP_PKEY_free};

  int publicFormat_ = -1;
  int publicType_ = -1;
  int privateFormat_ = -1;
  int privateType_ = -1;

  void checkKeyPair();
};

} // namespace margelo::nitro::crypto
