#include <algorithm> // For std::sort
#include <cstring>   // For std::memcpy
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include "HybridCipher.hpp"
#include "QuickCryptoUtils.hpp"

#include <ncrypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

namespace margelo::nitro::crypto {

// The unique_ptr in the base class destroys ctx automatically — nothing for
// us to do here. Subclasses MUST NOT touch ctx in their own destructors.
HybridCipher::~HybridCipher() = default;

void HybridCipher::checkCtx() const {
  if (!ctx) {
    throw std::runtime_error("Cipher context is not initialized or has been disposed.");
  }
}

void HybridCipher::checkNotFinalized() const {
  if (is_finalized) {
    throw std::runtime_error("Unsupported state or unable to authenticate data");
  }
}

void HybridCipher::checkAADBeforeUpdate() const {
  if (has_update_called) {
    throw std::runtime_error("setAAD must be called before update");
  }
}

void HybridCipher::checkAuthTagLength(size_t tag_len) const {
  if (has_explicit_auth_tag_len && tag_len != auth_tag_len) {
    throw std::runtime_error("Invalid authentication tag length: " + std::to_string(tag_len));
  }
}

bool HybridCipher::maybePassAuthTagToOpenSSL() {
  if (auth_tag_state == kAuthTagKnown) {
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, auth_tag, auth_tag_len),
                           OSSL_PARAM_construct_end()};
    if (!EVP_CIPHER_CTX_set_params(ctx.get(), params)) {
      unsigned long err = ERR_get_error();
      char err_buf[256];
      ERR_error_string_n(err, err_buf, sizeof(err_buf));
      return false;
    }
    auth_tag_state = kAuthTagPassedToOpenSSL;
  }
  return true;
}

void HybridCipher::init(const std::shared_ptr<ArrayBuffer> cipher_key, const std::shared_ptr<ArrayBuffer> iv) {
  ncrypto::ClearErrorOnReturn clearErrorOnReturn;
  // Resetting the unique_ptr frees any previous context.
  ctx.reset();
  is_finalized = false;
  has_update_called = false;
  has_aad = false;
  pending_auth_failed = false;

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

  // Initialise the encryption/decryption operation with the cipher type.
  // Key and IV will be set later by the derived class if needed.
  if (EVP_CipherInit_ex(ctx.get(), cipher, nullptr, nullptr, nullptr, is_cipher) != 1) {
    unsigned long err = ERR_get_error();
    char err_buf[256];
    ERR_error_string_n(err, err_buf, sizeof(err_buf));
    ctx.reset();
    throw std::runtime_error("HybridCipher: Failed initial CipherInit setup: " + std::string(err_buf));
  }

  // For base hybrid cipher, set key and IV immediately.
  // Derived classes like CCM might override init and handle this differently.
  const unsigned char* key_ptr = reinterpret_cast<const unsigned char*>(cipher_key->data());
  const unsigned char* iv_ptr = reinterpret_cast<const unsigned char*>(iv->data());

  if (EVP_CipherInit_ex(ctx.get(), nullptr, nullptr, key_ptr, iv_ptr, is_cipher) != 1) {
    unsigned long err = ERR_get_error();
    char err_buf[256];
    ERR_error_string_n(err, err_buf, sizeof(err_buf));
    ctx.reset();
    throw std::runtime_error("HybridCipher: Failed to set key/IV: " + std::string(err_buf));
  }

  // For AES-KW (wrap ciphers), set the WRAP_ALLOW flag and disable padding
  std::string cipher_name(cipher_type);
  if (cipher_name.find("-wrap") != std::string::npos) {
    // This flag is required for AES-KW in OpenSSL 3.x
    EVP_CIPHER_CTX_set_flags(ctx.get(), EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    EVP_CIPHER_CTX_set_padding(ctx.get(), 0);
  }
}

std::shared_ptr<ArrayBuffer> HybridCipher::update(const std::shared_ptr<ArrayBuffer>& data) {
  ncrypto::ClearErrorOnReturn clearErrorOnReturn;
  checkCtx();
  checkNotFinalized();
  has_update_called = true;
  size_t in_len = data->size();
  if (in_len > INT_MAX) {
    throw std::runtime_error("Message too long");
  }

  int out_len = in_len + EVP_CIPHER_CTX_block_size(ctx.get());
  auto out_buf = std::make_unique<uint8_t[]>(out_len);
  // Perform the cipher update operation. The real size of the output is
  // returned in out_len
  int ret = EVP_CipherUpdate(ctx.get(), out_buf.get(), &out_len, data->data(), in_len);

  if (!ret) {
    unsigned long err = ERR_get_error();
    char err_buf[256];
    ERR_error_string_n(err, err_buf, sizeof(err_buf));
    throw std::runtime_error("Cipher update failed: " + std::string(err_buf));
  }

  // Create and return a new buffer of exact size needed
  uint8_t* raw_ptr = out_buf.get();
  return std::make_shared<NativeArrayBuffer>(out_buf.release(), out_len, [raw_ptr]() { delete[] raw_ptr; });
}

std::shared_ptr<ArrayBuffer> HybridCipher::final() {
  ncrypto::ClearErrorOnReturn clearErrorOnReturn;
  checkCtx();
  checkNotFinalized();
  // Block size is max output size for final, unless EVP_CIPH_NO_PADDING is set
  int block_size = EVP_CIPHER_CTX_block_size(ctx.get());
  if (block_size <= 0)
    block_size = 16; // Default if block size is weird (e.g., 0)
  auto out_buf = std::make_unique<uint8_t[]>(block_size);
  int out_len = 0;

  int ret = EVP_CipherFinal_ex(ctx.get(), out_buf.get(), &out_len);
  if (!ret) {
    unsigned long err = ERR_get_error();
    char err_buf[256];
    ERR_error_string_n(err, err_buf, sizeof(err_buf));
    // Don't free context on error here either, rely on destructor
    throw std::runtime_error("Cipher final failed: " + std::string(err_buf));
  }

  // Get raw pointer before releasing unique_ptr
  uint8_t* raw_ptr = out_buf.get();
  // Create the specific NativeArrayBuffer first, using full namespace
  auto native_final_chunk = std::make_shared<margelo::nitro::NativeArrayBuffer>(out_buf.release(), static_cast<size_t>(out_len),
                                                                                [raw_ptr]() { delete[] raw_ptr; });

  // Context should NOT be freed here. It might be needed for getAuthTag() for GCM/OCB.
  // The context will be freed by the destructor (~HybridCipher) when the object goes out of scope.
  is_finalized = true;

  return native_final_chunk;
}

bool HybridCipher::setAAD(const std::shared_ptr<ArrayBuffer>& data, std::optional<double> plaintextLength) {
  ncrypto::ClearErrorOnReturn clearErrorOnReturn;
  checkCtx();
  checkAADBeforeUpdate();
  // Set the AAD
  int out_len;
  if (!EVP_CipherUpdate(ctx.get(), nullptr, &out_len, data->data(), data->size())) {
    return false;
  }

  has_aad = true;
  return true;
}

bool HybridCipher::setAutoPadding(bool autoPad) {
  checkCtx();
  return EVP_CIPHER_CTX_set_padding(ctx.get(), autoPad) == 1;
}

bool HybridCipher::setAuthTag(const std::shared_ptr<ArrayBuffer>& tag) {
  ncrypto::ClearErrorOnReturn clearErrorOnReturn;
  checkCtx();

  if (is_cipher) {
    throw std::runtime_error("setAuthTag can only be called during decryption.");
  }

  size_t tag_len = tag->size();
  uint8_t* tag_ptr = tag->data();
  checkAuthTagLength(tag_len);

  int mode = EVP_CIPHER_CTX_mode(ctx.get());

  if (mode == EVP_CIPH_GCM_MODE || mode == EVP_CIPH_OCB_MODE) {
    // Use EVP_CTRL_AEAD_SET_TAG for GCM/OCB decryption
    if (mode == EVP_CIPH_GCM_MODE ? !isValidGCMTagLength(tag_len) : (tag_len < 1 || tag_len > 16)) {
      throw std::runtime_error("Invalid authentication tag length: " + std::to_string(tag_len));
    }
    // Add check for valid cipher in context before setting tag
    // Use the correct OpenSSL 3 function: EVP_CIPHER_CTX_cipher
    if (!EVP_CIPHER_CTX_cipher(ctx.get())) {
      throw std::runtime_error("Context has no cipher set before setting GCM/OCB tag");
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, tag_len, tag_ptr) <= 0) {
      unsigned long err = ERR_get_error();
      char err_buf[256];
      ERR_error_string_n(err, err_buf, sizeof(err_buf));
      // Include the error code in the message
      throw std::runtime_error("Failed to set GCM/OCB auth tag: " + std::string(err_buf) + " (code: " + std::to_string(err) + ")");
    }
    auth_tag_state = kAuthTagPassedToOpenSSL; // Mark state
    return true;

  } else if (mode == EVP_CIPH_CCM_MODE) {
    // The tag length is fixed when the cipher is created (16 bytes unless
    // authTagLength says otherwise); a shorter tag must not be accepted.
    if (tag_len != auth_tag_len) {
      throw std::runtime_error("Invalid authentication tag length: " + std::to_string(tag_len));
    }
    auth_tag_state = kAuthTagKnown;
    // Copy directly into the member buffer (assuming uint8_t auth_tag[16])
    std::memcpy(auth_tag, tag_ptr, tag_len);
    return true;

  } else {
    // Not an AEAD mode that supports setAuthTag for decryption
    throw std::runtime_error("setAuthTag is not supported for the current cipher mode.");
  }
}

std::shared_ptr<ArrayBuffer> HybridCipher::getAuthTag() {
  ncrypto::ClearErrorOnReturn clearErrorOnReturn;
  checkCtx();

  int mode = EVP_CIPHER_CTX_mode(ctx.get());

  if (!is_cipher) {
    throw std::runtime_error("getAuthTag can only be called during encryption.");
  }

  if (mode == EVP_CIPH_GCM_MODE || mode == EVP_CIPH_OCB_MODE) {
    // Retrieve the tag using EVP_CIPHER_CTX_ctrl for GCM/OCB
    constexpr int max_tag_len = 16; // GCM/OCB tags are typically up to 16 bytes
    auto tag_buf = std::make_unique<uint8_t[]>(max_tag_len);

    int ret = EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, max_tag_len, tag_buf.get());

    if (ret <= 0) {
      unsigned long err = ERR_get_error();
      char err_buf[256];
      ERR_error_string_n(err, err_buf, sizeof(err_buf));
      throw std::runtime_error("Failed to get GCM/OCB auth tag: " + std::string(err_buf));
    }

    uint8_t* raw_ptr = tag_buf.get();
    auto final_tag_buffer =
        std::make_shared<margelo::nitro::NativeArrayBuffer>(tag_buf.release(), auth_tag_len, [raw_ptr]() { delete[] raw_ptr; });
    return final_tag_buffer;

  } else if (mode == EVP_CIPH_CCM_MODE) {
    // CCM: allow getAuthTag after encryption/finalization
    if (auth_tag_len > 0 && auth_tag_state == kAuthTagKnown) {
      // Return the stored tag buffer
      auto tag_buf = std::make_unique<uint8_t[]>(auth_tag_len);
      std::memcpy(tag_buf.get(), auth_tag, auth_tag_len);
      uint8_t* raw_ptr = tag_buf.get();
      auto final_tag_buffer =
          std::make_shared<margelo::nitro::NativeArrayBuffer>(tag_buf.release(), auth_tag_len, [raw_ptr]() { delete[] raw_ptr; });
      return final_tag_buffer;
    } else {
      throw std::runtime_error("CCM: Auth tag not available. Ensure encryption is finalized before calling getAuthTag.");
    }
  } else {
    // Not an AEAD mode that supports getAuthTag post-encryption
    throw std::runtime_error("getAuthTag is not supported for the current cipher mode.");
  }
}

int HybridCipher::getMode() {
  if (!ctx) {
    throw std::runtime_error("Cipher not initialized. Did you call setArgs()?");
  }
  return EVP_CIPHER_CTX_get_mode(ctx.get());
}

void HybridCipher::setArgs(const CipherArgs& args) {
  this->is_cipher = args.isCipher;
  this->cipher_type = args.cipherType;

  // Reset auth tag state
  auth_tag_state = kAuthTagUnknown;
  std::memset(auth_tag, 0, EVP_GCM_TLS_TAG_LEN);

  // Set auth tag length from args or use default
  has_explicit_auth_tag_len = args.authTagLen.has_value();
  if (args.authTagLen.has_value()) {
    if (!CheckIsUint32(args.authTagLen.value())) {
      throw std::runtime_error("authTagLen must be uint32");
    }
    uint32_t requested_len = static_cast<uint32_t>(args.authTagLen.value());
    if (requested_len > EVP_GCM_TLS_TAG_LEN) {
      throw std::runtime_error("Authentication tag length too large");
    }
    this->auth_tag_len = requested_len;
  } else {
    // Default to 16 bytes for all authenticated modes
    this->auth_tag_len = kDefaultAuthTagLength;
  }
}

// Corrected callback signature for EVP_CIPHER_do_all_provided
void collect_ciphers(EVP_CIPHER* cipher, void* arg) {
  auto* names = static_cast<std::vector<std::string>*>(arg);
  if (cipher == nullptr)
    return;
  // Note: EVP_CIPHER_get0_name expects const EVP_CIPHER*, but the callback provides EVP_CIPHER*.
  // This implicit const cast should be safe here.
  const char* name = EVP_CIPHER_get0_name(cipher);
  if (name != nullptr) {
    std::string name_str(name);
    if (name_str == "NULL" || name_str.find("CTS") != std::string::npos ||
        name_str.find("SIV") != std::string::npos ||  // Covers -SIV and -GCM-SIV
        name_str.find("WRAP") != std::string::npos || // Covers -WRAP-INV and -WRAP-PAD-INV
        name_str.find("SM4-") != std::string::npos ||
        name_str.find("-ETM") != std::string::npos) { // TLS-internal ciphers, not for general use
      return;                                         // Skip adding this cipher
    }

    // If not filtered out, add it to the list
    names->push_back(name_str); // Use name_str here
  }
}

std::vector<std::string> HybridCipher::getSupportedCiphers() {
  std::vector<std::string> cipher_names;

  // Use the simpler approach with the separate callback
  EVP_CIPHER_do_all_provided(nullptr, // Default library context
                             collect_ciphers, &cipher_names);

  // OpenSSL 3 doesn't guarantee sorted output with _do_all_provided, sort manually
  std::sort(cipher_names.begin(), cipher_names.end());

  return cipher_names;
}

std::optional<CipherInfo> HybridCipher::getCipherInfo(const std::string& name, std::optional<double> keyLength,
                                                      std::optional<double> ivLength) {
  auto cipher = ncrypto::Cipher::FromName(name.c_str());
  if (!cipher)
    return std::nullopt;

  size_t iv_length = cipher.getIvLength();
  size_t key_length = cipher.getKeyLength();

  if (keyLength.has_value() || ivLength.has_value()) {
    auto ctx = ncrypto::CipherCtxPointer::New();
    if (!ctx.init(cipher, true))
      return std::nullopt;

    if (keyLength.has_value()) {
      size_t check_len = static_cast<size_t>(keyLength.value());
      if (!ctx.setKeyLength(check_len))
        return std::nullopt;
      key_length = check_len;
    }

    if (ivLength.has_value()) {
      size_t check_len = static_cast<size_t>(ivLength.value());
      if (cipher.isCcmMode()) {
        if (check_len < 7 || check_len > 13)
          return std::nullopt;
      } else if (cipher.isGcmMode()) {
        // GCM accepts flexible IV lengths
      } else if (cipher.isOcbMode()) {
        if (!ctx.setIvLength(check_len))
          return std::nullopt;
      } else {
        if (check_len != iv_length)
          return std::nullopt;
      }
      iv_length = check_len;
    }
  }

  std::string name_str(cipher.getName());
  std::transform(name_str.begin(), name_str.end(), name_str.begin(), ::tolower);

  std::string mode_str(cipher.getModeLabel());

  std::optional<double> block_size = std::nullopt;
  if (!cipher.isStreamMode()) {
    block_size = static_cast<double>(cipher.getBlockSize());
  }

  std::optional<double> iv_len = std::nullopt;
  if (iv_length != 0) {
    iv_len = static_cast<double>(iv_length);
  }

  return CipherInfo{name_str, static_cast<double>(cipher.getNid()), mode_str, static_cast<double>(key_length), block_size, iv_len};
}

} // namespace margelo::nitro::crypto
