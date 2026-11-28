#pragma once

#include <memory>
#include <openssl/evp.h>
#include <string>

#include <QuickCrypto/HybridMlDsaKeyPairSpec.hpp>

namespace margelo::nitro::crypto {

class HybridMlDsaKeyPair : public HybridMlDsaKeyPairSpec {
 public:
  HybridMlDsaKeyPair() = default;
  ~HybridMlDsaKeyPair() override = default;

  Promise<void> generateKeyPair(double publicFormat, double publicType, double privateFormat, double privateType) override;

  void generateKeyPairSync(double publicFormat, double publicType, double privateFormat, double privateType) override;

  ArrayBuffer getPublicKey() override;
  ArrayBuffer getPrivateKey() override;

  Promise<ArrayBuffer> sign(const ArrayBuffer& message) override;

  ArrayBuffer signSync(const ArrayBuffer& message) override;

  Promise<bool> verify(const ArrayBuffer& signature, const ArrayBuffer& message) override;

  bool verifySync(const ArrayBuffer& signature, const ArrayBuffer& message) override;

  void setVariant(const std::string& variant) override;

 private:
  using EVP_PKEY_ptr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

  std::string variant_;
  EVP_PKEY_ptr pkey_{nullptr, EVP_PKEY_free};

  int publicFormat_ = -1;
  int publicType_ = -1;
  int privateFormat_ = -1;
  int privateType_ = -1;

  void checkKeyPair();
  int getEvpPkeyType() const;
};

} // namespace margelo::nitro::crypto
