#pragma once

#ifdef BLSALLOC_SODIUM
#include "sodium.h"
#else
#define crypto_aead_xchacha20poly1305_ietf_KEYBYTES 32U
#define crypto_aead_xchacha20poly1305_ietf_NPUBBYTES 24U
#define crypto_aead_xchacha20poly1305_ietf_ABYTES 16U
#endif

#include <vector>

#include "HybridCipher.hpp"

namespace margelo::nitro::crypto {

class XChaCha20Poly1305Cipher : public HybridCipher {
 public:
  XChaCha20Poly1305Cipher() = default;
  ~XChaCha20Poly1305Cipher();

  void init(const ArrayBuffer& cipher_key, const ArrayBuffer& iv) override;
  ArrayBuffer update(const ArrayBuffer& data) override;
  ArrayBuffer final() override;
  bool setAAD(const ArrayBuffer& data, const std::optional<double>& plaintextLength) override;
  ArrayBuffer getAuthTag() override;
  bool setAuthTag(const ArrayBuffer& tag) override;
  bool setAutoPadding(bool autoPad) override;

 private:
  static constexpr size_t kKeySize = crypto_aead_xchacha20poly1305_ietf_KEYBYTES;
  static constexpr size_t kNonceSize = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
  static constexpr size_t kTagSize = crypto_aead_xchacha20poly1305_ietf_ABYTES;

  uint8_t key_[kKeySize];
  uint8_t nonce_[kNonceSize];
  std::vector<uint8_t> aad_;
  std::vector<uint8_t> data_buffer_;
  uint8_t auth_tag_[kTagSize];
};

} // namespace margelo::nitro::crypto
