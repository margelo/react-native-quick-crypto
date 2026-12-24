#include "CCMCipher.hpp"
#include "QuickCryptoUtils.hpp"
#include <ncrypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdexcept>

namespace margelo::nitro::crypto {

void CCMCipher::init(const std::shared_ptr<ArrayBuffer> cipher_key, const std::shared_ptr<ArrayBuffer> iv) {
  ncrypto::ClearErrorOnReturn clearErrorOnReturn;
  // 1. Call the base class initializer first
  try {
    HybridCipher::init(cipher_key, iv);
  } catch (const std::exception& e) {
    throw; // Re-throw after logging
  }

  // Ensure context is valid after base init
  checkCtx();

  // 2. Perform CCM-specific initialization
  size_t iv_len = iv->size();

  // Set the IV length using CCM-specific control
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_CCM_SET_IVLEN, iv_len, nullptr) != 1) {
    unsigned long err = ERR_get_error();
    char err_buf[256];
    ERR_error_string_n(err, err_buf, sizeof(err_buf));
    throw std::runtime_error("CCMCipher: Failed to set IV length: " + std::string(err_buf));
  }

  // Set the expected/output tag length using CCM-specific control.
  // auth_tag_len should have been defaulted or set via setArgs in the base init.
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_CCM_SET_TAG, auth_tag_len, nullptr) != 1) {
    unsigned long err = ERR_get_error();
    char err_buf[256];
    ERR_error_string_n(err, err_buf, sizeof(err_buf));
    throw std::runtime_error("CCMCipher: Failed to set tag length: " + std::string(err_buf));
  }

  // Finally, initialize the key and IV using the parameters passed to this function.
  const unsigned char* key_ptr = reinterpret_cast<const unsigned char*>(cipher_key->data());
  const unsigned char* iv_ptr = reinterpret_cast<const unsigned char*>(iv->data());

  // The last argument (is_cipher) should be consistent with the initial setup call.
  if (EVP_CipherInit_ex(ctx.get(), nullptr, nullptr, key_ptr, iv_ptr, is_cipher) != 1) {
    unsigned long err = ERR_get_error();
    char err_buf[256];
    ERR_error_string_n(err, err_buf, sizeof(err_buf));
    throw std::runtime_error("CCMCipher: Failed to set key/IV: " + std::string(err_buf));
  }
}

std::shared_ptr<ArrayBuffer> CCMCipher::update(const std::shared_ptr<ArrayBuffer>& data) {
  ncrypto::ClearErrorOnReturn clearErrorOnReturn;
  checkCtx();
  checkNotFinalized();
  has_update_called = true;
  size_t in_len = data->size();
  if (in_len < 0 || in_len > INT_MAX) {
    throw std::runtime_error("Invalid message length");
  }
  int out_len = 0;

  if (!is_cipher) {
    maybePassAuthTagToOpenSSL();
  }

  int block_size = EVP_CIPHER_CTX_block_size(ctx.get());
  if (block_size <= 0) {
    throw std::runtime_error("Invalid block size in update");
  }
  out_len = in_len + block_size - 1;
  if (out_len < 0 || out_len < in_len) {
    throw std::runtime_error("Calculated output buffer size invalid in update");
  }

  auto out_buf = std::make_unique<unsigned char[]>(out_len);
  // OpenSSL treats a null input as "finalize", which skips tag verification.
  // Empty buffers may have a null data pointer, so never pass that on.
  static constexpr uint8_t kEmptyInput = 0;
  const uint8_t* in = in_len > 0 ? reinterpret_cast<const uint8_t*>(data->data()) : &kEmptyInput;

  int actual_out_len = 0;
  int ret = EVP_CipherUpdate(ctx.get(), out_buf.get(), &actual_out_len, in, in_len);

  if (!is_cipher) {
    // Decryption: tag verification happens during update for CCM. Don't
    // throw here — defer the failure to final() so callers see the standard
    // "auth tag mismatch on final" semantics. This also covers the misuse
    // case where setAuthTag() was never called: ret <= 0 here, we record
    // it, and final() turns it into a thrown error.
    if (ret <= 0) {
      pending_auth_failed = true;
      actual_out_len = 0;
    }
  } else {
    // Encryption: Check for standard errors
    if (ret != 1) {
      pending_auth_failed = true; // Should this be set for encryption failure?
      unsigned long err = ERR_get_error();
      char err_buf[256];
      ERR_error_string_n(err, err_buf, sizeof(err_buf));
      throw std::runtime_error("Error in update() performing encryption operation: " + std::string(err_buf));
    }
  }
  // If we reached here, the operation (encryption or decryption) succeeded

  unsigned char* final_output = out_buf.release();
  return std::make_shared<NativeArrayBuffer>(final_output, actual_out_len, [=]() { delete[] final_output; });
}

std::shared_ptr<ArrayBuffer> CCMCipher::final() {
  ncrypto::ClearErrorOnReturn clearErrorOnReturn;
  checkCtx();
  checkNotFinalized();

  // CCM decryption does not use final for the verification step itself
  // (that happens in update()), but final() is still where misuse must
  // surface — both "setAuthTag was never called" and "the tag we did set
  // didn't match the ciphertext" land here.
  if (!is_cipher) {
    // Without an update() (empty ciphertext) nothing has checked the tag yet.
    if (!has_update_called) {
      update(std::make_shared<NativeArrayBuffer>(nullptr, 0, nullptr));
    }
    is_finalized = true;
    if (auth_tag_state == kAuthTagUnknown || pending_auth_failed) {
      throw std::runtime_error("Unsupported state or unable to authenticate data");
    }
    auto empty_output = std::make_unique<unsigned char[]>(0);
    unsigned char* raw_ptr = empty_output.get();
    return std::make_shared<NativeArrayBuffer>(empty_output.release(), 0, [raw_ptr]() { delete[] raw_ptr; });
  }

  // Proceed only for encryption. An empty message without an update() still
  // needs its tag computed, which OpenSSL only does in the update step.
  if (!has_update_called) {
    update(std::make_shared<NativeArrayBuffer>(nullptr, 0, nullptr));
  }
  int block_size = EVP_CIPHER_CTX_block_size(ctx.get());
  if (block_size <= 0) {
    throw std::runtime_error("Invalid block size");
  }
  auto out_buf = std::make_unique<unsigned char[]>(block_size);
  int out_len = 0;

  if (!EVP_CipherFinal_ex(ctx.get(), out_buf.get(), &out_len)) {
    unsigned long err = ERR_get_error();
    char err_buf[256];
    ERR_error_string_n(err, err_buf, sizeof(err_buf));
    throw std::runtime_error("Encryption finalization failed: " + std::string(err_buf));
  }

  if (auth_tag_len == 0) {
    auth_tag_len = sizeof(auth_tag);
  }

  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_CCM_GET_TAG, auth_tag_len, auth_tag) != 1) {
    unsigned long err = ERR_get_error();
    char err_buf[256];
    ERR_error_string_n(err, err_buf, sizeof(err_buf));
    throw std::runtime_error("Failed to get auth tag after finalization: " + std::string(err_buf));
  }
  auth_tag_state = kAuthTagKnown;
  is_finalized = true;

  unsigned char* final_output = out_buf.release();
  return std::make_shared<NativeArrayBuffer>(final_output, out_len, [=]() { delete[] final_output; });
}

bool CCMCipher::setAAD(const std::shared_ptr<ArrayBuffer>& data, std::optional<double> plaintextLength) {
  ncrypto::ClearErrorOnReturn clearErrorOnReturn;
  checkCtx();
  checkAADBeforeUpdate();
  if (!plaintextLength.has_value()) {
    throw std::runtime_error("CCM mode requires plaintextLength to be set");
  }

  // IMPORTANT: For CCM decryption (!is_cipher), OpenSSL requires this initial update
  // call to specify the TOTAL LENGTH OF THE CIPHERTEXT, not the plaintext.
  // The caller (JS) must ensure `plaintextLength` holds the ciphertext length when decrypting.
  int data_len = static_cast<int>(plaintextLength.value());
  if (data_len > kMaxMessageSize) {
    throw std::runtime_error("Provided data length exceeds maximum allowed size");
  }

  if (!is_cipher) {
    if (!maybePassAuthTagToOpenSSL()) {
      unsigned long err = ERR_get_error();
      char err_buf[256];
      ERR_error_string_n(err, err_buf, sizeof(err_buf));
      throw std::runtime_error("setAAD: Failed to set auth tag parameters: " + std::string(err_buf));
    }
  }

  int out_len = 0;

  // Get AAD data and length *before* deciding whether to set total length
  size_t aad_len = data->size();

  // 1. Set the total *ciphertext* length. This seems necessary based on examples,
  //    BUT the wiki says "(only needed if AAD is passed)". Let's skip if decrypting and AAD length is 0.
  bool should_set_total_length = is_cipher || aad_len > 0;
  if (should_set_total_length) {
    if (EVP_CipherUpdate(ctx.get(), nullptr, &out_len, nullptr, data_len) != 1) {
      unsigned long err = ERR_get_error();
      char err_buf[256];
      ERR_error_string_n(err, err_buf, sizeof(err_buf));
      throw std::runtime_error("CCMCipher: Failed to set expected length: " + std::string(err_buf));
    }
  }

  // 2. Process AAD Data
  // Per OpenSSL CCM decryption examples, this MUST be called even if aad_len is 0.
  // Pass nullptr as the output buffer, the AAD data pointer, and its length.
  if (EVP_CipherUpdate(ctx.get(), nullptr, &out_len, data->data(), aad_len) != 1) {
    unsigned long err = ERR_get_error();
    char err_buf[256];
    ERR_error_string_n(err, err_buf, sizeof(err_buf));
    throw std::runtime_error("CCMCipher: Failed to update AAD: " + std::string(err_buf));
  }
  return true;
}

} // namespace margelo::nitro::crypto
