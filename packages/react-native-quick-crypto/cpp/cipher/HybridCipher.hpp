#pragma once

#include <memory>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <optional>
#include <string>
#include <vector>

#include <QuickCrypto/CipherInfo.hpp>
#include <QuickCrypto/HybridCipherSpec.hpp>

namespace margelo::nitro::crypto {

// Owning smart pointer for EVP_CIPHER_CTX. Living in the base class means
// subclasses never have to remember to free it — the destruction order
// (subclass → base) automatically calls the deleter when the cipher object
// goes away. The previous design required each subclass to handle ctx in
// its destructor, and three subclasses (CCM, ChaCha20, ChaCha20-Poly1305)
// got it wrong by setting `ctx = nullptr` without calling the free first,
// leaking the OpenSSL cipher context. See audit Phase 1.3.
using EvpCipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

// Default tag length for OCB, SIV, CCM, ChaCha20-Poly1305
constexpr unsigned kDefaultAuthTagLength = 16;

// Tag lengths permitted by NIST SP 800-38D. OpenSSL verifies any prefix of the
// tag, so shorter ones have to be rejected here: a 1-byte tag is forgeable in 256 tries.
constexpr bool isValidGCMTagLength(size_t tag_len) {
  return tag_len == 4 || tag_len == 8 || (tag_len >= 12 && tag_len <= 16);
}

class HybridCipher : public HybridCipherSpec {
 public:
  HybridCipher() = default;
  ~HybridCipher() override;

 public:
  // Methods
  ArrayBuffer update(const ArrayBuffer& data) override;

  ArrayBuffer final() override;

  virtual void init(const ArrayBuffer& cipher_key, const ArrayBuffer& iv);

  void setArgs(const CipherArgs& args) override;

  bool setAAD(const ArrayBuffer& data, const std::optional<double>& plaintextLength) override;

  bool setAutoPadding(bool autoPad) override;

  bool setAuthTag(const ArrayBuffer& tag) override;

  ArrayBuffer getAuthTag() override;

  static std::vector<std::string> getSupportedCiphers();

  static std::optional<CipherInfo> getCipherInfo(const std::string& name, const std::optional<double>& keyLength,
                                                 const std::optional<double>& ivLength);

 protected:
  // Protected enums for state management
  enum CipherKind { kCipher, kDecipher };
  enum UpdateResult { kSuccess, kErrorMessageSize, kErrorState };
  enum AuthTagState { kAuthTagUnknown, kAuthTagKnown, kAuthTagPassedToOpenSSL };

 protected:
  // Properties
  bool is_cipher = true;
  bool is_finalized = false;
  std::string cipher_type;
  EvpCipherCtxPtr ctx{nullptr, EVP_CIPHER_CTX_free};
  bool pending_auth_failed = false;
  bool has_aad = false;
  // Tracks whether update() has been called on this cipher. Used to enforce
  // the AEAD ordering invariant that setAAD() must precede any update() call;
  // OpenSSL silently accepts misordered AAD/data on some modes (OCB,
  // ChaCha20-Poly1305), letting an attacker truncate authenticated data.
  bool has_update_called = false;
  uint8_t auth_tag[EVP_GCM_TLS_TAG_LEN];
  AuthTagState auth_tag_state;
  unsigned int auth_tag_len = 0;
  // Whether the caller chose auth_tag_len. If so, setAuthTag() must not accept any other length.
  bool has_explicit_auth_tag_len = false;
  int max_message_size;

 protected:
  // Methods
  int getMode();
  void checkCtx() const;
  void checkNotFinalized() const;
  void checkAADBeforeUpdate() const;
  bool maybePassAuthTagToOpenSSL();
  void checkAuthTagLength(size_t tag_len) const;
};

} // namespace margelo::nitro::crypto
