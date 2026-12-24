#include "GCMCipher.hpp"
#include "QuickCryptoUtils.hpp"
#include <ncrypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdexcept>

namespace margelo::nitro::crypto {

void GCMCipher::init(const std::shared_ptr<ArrayBuffer> cipher_key, const std::shared_ptr<ArrayBuffer> iv) {
  ncrypto::ClearErrorOnReturn clearErrorOnReturn;
  // Resetting the unique_ptr frees any previous context.
  ctx.reset();
  is_finalized = false;
  has_update_called = false;
  has_aad = false;
  pending_auth_failed = false;
  auth_tag_state = kAuthTagUnknown;

  if (!isValidGCMTagLength(auth_tag_len)) {
    throw std::runtime_error("Invalid authentication tag length: " + std::to_string(auth_tag_len));
  }

  // 1. Get cipher implementation by name
  const EVP_CIPHER* cipher = EVP_get_cipherbyname(cipher_type.c_str());
  if (!cipher) {
    throw std::runtime_error("Unknown cipher " + cipher_type);
  }

  // 2. Create a new context
  ctx.reset(EVP_CIPHER_CTX_new());
  if (!ctx) {
    throw std::runtime_error("Failed to create cipher context");
  }

  // 3. Initialize with cipher type only (no key/IV yet)
  if (EVP_CipherInit_ex(ctx.get(), cipher, nullptr, nullptr, nullptr, is_cipher) != 1) {
    unsigned long err = ERR_get_error();
    char err_buf[256];
    ERR_error_string_n(err, err_buf, sizeof(err_buf));
    ctx.reset();
    throw std::runtime_error("GCMCipher: Failed initial CipherInit setup: " + std::string(err_buf));
  }

  // 4. Set IV length for non-standard IV sizes (GCM default is 96 bits/12 bytes)
  size_t iv_len = iv->size();

  if (iv_len != 12) { // Only set if not the default length
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv_len), nullptr) != 1) {
      unsigned long err = ERR_get_error();
      char err_buf[256];
      ERR_error_string_n(err, err_buf, sizeof(err_buf));
      ctx.reset();
      throw std::runtime_error("GCMCipher: Failed to set IV length: " + std::string(err_buf));
    }
  }

  // 5. Now set the key and IV
  const unsigned char* key_ptr = reinterpret_cast<const unsigned char*>(cipher_key->data());
  const unsigned char* iv_ptr = reinterpret_cast<const unsigned char*>(iv->data());

  if (EVP_CipherInit_ex(ctx.get(), nullptr, nullptr, key_ptr, iv_ptr, is_cipher) != 1) {
    unsigned long err = ERR_get_error();
    char err_buf[256];
    ERR_error_string_n(err, err_buf, sizeof(err_buf));
    ctx.reset();
    throw std::runtime_error("GCMCipher: Failed to set key/IV: " + std::string(err_buf));
  }
}

} // namespace margelo::nitro::crypto
