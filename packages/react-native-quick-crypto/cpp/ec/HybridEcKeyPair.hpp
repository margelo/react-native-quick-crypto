#include <memory>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <string>

#include "QuickCryptoUtils.hpp"
#include <QuickCrypto/HybridEcKeyPairSpec.hpp>

namespace margelo::nitro::crypto {

class HybridEcKeyPair : public HybridEcKeyPairSpec {
 public:
  HybridEcKeyPair() = default;
  ~HybridEcKeyPair() override = default;

 public:
  // Methods
  Promise<void> generateKeyPair() override;
  void generateKeyPairSync() override;
  KeyObject importKey(const std::string& format, const ArrayBuffer& keyData, const std::string& algorithm, bool extractable,
                      const std::vector<std::string>& keyUsages) override;
  ArrayBuffer exportKey(const KeyObject& key, const std::string& format) override;
  ArrayBuffer getPublicKey() override;
  ArrayBuffer getPrivateKey() override;

  void setCurve(const std::string& curve) override;
  ArrayBuffer sign(const ArrayBuffer& data, const std::string& hashAlgorithm) override;
  bool verify(const ArrayBuffer& data, const ArrayBuffer& signature, const std::string& hashAlgorithm) override;
  static std::vector<std::string> getSupportedCurves();

 protected:
  void checkKeyPair();

 private:
  std::string curve;
  using EVP_PKEY_ptr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
  EVP_PKEY_ptr pkey_{nullptr, EVP_PKEY_free};

  static int GetCurveFromName(const char* name);
};

} // namespace margelo::nitro::crypto
