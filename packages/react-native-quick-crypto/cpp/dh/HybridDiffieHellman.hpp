#pragma once

#include <memory>
#include <openssl/dh.h>
#include <openssl/evp.h>
#include <string>
#include <vector>

#include <QuickCrypto/HybridDiffieHellmanSpec.hpp>

namespace margelo::nitro::crypto {

using namespace facebook;
using margelo::nitro::ArrayBuffer;

using EVP_PKEY_ptr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

class HybridDiffieHellman : public HybridDiffieHellmanSpec {
 public:
  HybridDiffieHellman() : _pkey(nullptr, EVP_PKEY_free) {}
  virtual ~HybridDiffieHellman() = default;

  void init(const ArrayBuffer& prime, const ArrayBuffer& generator) override;
  void initWithSize(double primeLength, double generator) override;
  ArrayBuffer generateKeys() override;
  ArrayBuffer computeSecret(const ArrayBuffer& otherPublicKey) override;
  ArrayBuffer getPrime() override;
  ArrayBuffer getGenerator() override;
  ArrayBuffer getPublicKey() override;
  ArrayBuffer getPrivateKey() override;
  void setPublicKey(const ArrayBuffer& publicKey) override;
  void setPrivateKey(const ArrayBuffer& privateKey) override;
  double getVerifyError() override;

 private:
  EVP_PKEY_ptr _pkey;

  void ensureInitialized() const;
  const DH* getDH() const;
};

} // namespace margelo::nitro::crypto
