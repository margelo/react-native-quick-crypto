#include "HybridPbkdf2.hpp"
#include "QuickCryptoUtils.hpp"

namespace margelo::nitro::crypto {

Promise<ArrayBuffer> HybridPbkdf2::pbkdf2(const ArrayBuffer& password, const ArrayBuffer& salt, double iterations, double keylen,
                                          const std::string& digest) {
  // get owned NativeArrayBuffers before passing to sync function
  auto nativePassword = ToNativeArrayBuffer(password);
  auto nativeSalt = ToNativeArrayBuffer(salt);

  return Promise<ArrayBuffer>::async([nativePassword, nativeSalt, iterations, keylen, digest]() {
    return pbkdf2Sync(nativePassword, nativeSalt, iterations, keylen, digest);
  });
}

ArrayBuffer HybridPbkdf2::pbkdf2Sync(const ArrayBuffer& password, const ArrayBuffer& salt, double iterations, double keylen,
                                     const std::string& digest) {
  size_t bufferSize = static_cast<size_t>(keylen);
  auto out_buf = std::make_unique<uint8_t[]>(bufferSize);

  const uint8_t* passwordData = dataOrEmpty(password);
  const uint8_t* saltData = dataOrEmpty(salt);

  // use fastpbkdf2 when possible
  if (digest == "sha1") {
    fastpbkdf2_hmac_sha1(passwordData, password.size(), saltData, salt.size(), static_cast<uint32_t>(iterations), out_buf.get(),
                         bufferSize);
  } else if (digest == "sha256") {
    fastpbkdf2_hmac_sha256(passwordData, password.size(), saltData, salt.size(), static_cast<uint32_t>(iterations), out_buf.get(),
                           bufferSize);
  } else if (digest == "sha512") {
    fastpbkdf2_hmac_sha512(passwordData, password.size(), saltData, salt.size(), static_cast<uint32_t>(iterations), out_buf.get(),
                           bufferSize);
  } else {
    // fallback to OpenSSL
    auto* digestByName = EVP_get_digestbyname(digest.c_str());
    if (digestByName == nullptr) {
      throw std::runtime_error("Invalid hash-algorithm: " + digest);
    }
    const char* passAsCharA = reinterpret_cast<const char*>(passwordData);
    const unsigned char* saltAsCharA = saltData;
    PKCS5_PBKDF2_HMAC(passAsCharA, password.size(), saltAsCharA, salt.size(), static_cast<uint32_t>(iterations), digestByName, bufferSize,
                      out_buf.get());
  }

  uint8_t* raw_ptr = out_buf.release();
  return ArrayBuffer::wrap(raw_ptr, bufferSize, [raw_ptr]() { delete[] raw_ptr; });
}

} // namespace margelo::nitro::crypto
