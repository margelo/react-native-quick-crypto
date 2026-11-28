#pragma once

#include <memory>
#include <openssl/evp.h>

#include "QuickCryptoUtils.hpp"
#include <QuickCrypto/HybridDsaKeyPairSpec.hpp>

namespace margelo::nitro::crypto {

class HybridDsaKeyPair : public HybridDsaKeyPairSpec {
 public:
  HybridDsaKeyPair() = default;
  ~HybridDsaKeyPair() override = default;

 public:
  Promise<void> generateKeyPair() override;
  void generateKeyPairSync() override;
  void setModulusLength(double modulusLength) override;
  void setDivisorLength(double divisorLength) override;
  ArrayBuffer getPublicKey() override;
  ArrayBuffer getPrivateKey() override;

 private:
  int modulusLength_ = 0;
  int divisorLength_ = -1;

  using EVP_PKEY_ptr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
  EVP_PKEY_ptr pkey_{nullptr, EVP_PKEY_free};
};

} // namespace margelo::nitro::crypto
