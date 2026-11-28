#include <memory>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <string>

#include "QuickCryptoUtils.hpp"
#include <QuickCrypto/HybridEdKeyPairSpec.hpp>

namespace margelo::nitro::crypto {

class HybridEdKeyPair : public HybridEdKeyPairSpec {
 public:
  HybridEdKeyPair() = default;
  ~HybridEdKeyPair() override = default;

 public:
  // Methods
  ArrayBuffer diffieHellman(const ArrayBuffer& privateKey, const ArrayBuffer& publicKey) override;

  Promise<void> generateKeyPair(double publicFormat, double publicType, double privateFormat, double privateType,
                                const std::optional<std::string>& cipher, const std::optional<ArrayBuffer>& passphrase) override;

  void generateKeyPairSync(double publicFormat, double publicType, double privateFormat, double privateType,
                           const std::optional<std::string>& cipher, const std::optional<ArrayBuffer>& passphrase) override;

  Promise<ArrayBuffer> sign(const ArrayBuffer& message, const std::optional<ArrayBuffer>& key) override;

  ArrayBuffer signSync(const ArrayBuffer& message, const std::optional<ArrayBuffer>& key) override;

  Promise<bool> verify(const ArrayBuffer& signature, const ArrayBuffer& message, const std::optional<ArrayBuffer>& key) override;

  bool verifySync(const ArrayBuffer& signature, const ArrayBuffer& message, const std::optional<ArrayBuffer>& key) override;

 protected:
  ArrayBuffer getPublicKey() override;

  ArrayBuffer getPrivateKey() override;

  void checkKeyPair();

  void setCurve(const std::string& curve) override;

 private:
  std::string curve;
  using EVP_PKEY_ptr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
  EVP_PKEY_ptr pkey_{nullptr, EVP_PKEY_free};

  // Encoding configuration for key export
  // Format: -1 = default (raw), 0 = DER, 1 = PEM
  // Type: 0 = PKCS1, 1 = PKCS8, 2 = SPKI, 3 = SEC1
  int publicFormat_ = -1;
  int publicType_ = -1;
  int privateFormat_ = -1;
  int privateType_ = -1;

  EVP_PKEY_ptr importPublicKey(const std::optional<ArrayBuffer>& key);
  EVP_PKEY_ptr importPrivateKey(const std::optional<ArrayBuffer>& key);
};

} // namespace margelo::nitro::crypto
