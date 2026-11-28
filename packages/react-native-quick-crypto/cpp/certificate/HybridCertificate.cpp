#include "HybridCertificate.hpp"
#include "QuickCryptoUtils.hpp"
#include <ncrypto.h>
#include <openssl/crypto.h>

namespace margelo::nitro::crypto {

bool HybridCertificate::verifySpkac(const ArrayBuffer& spkac) {
  return ncrypto::VerifySpkac(reinterpret_cast<const char*>(dataOrEmpty(spkac)), spkac.size());
}

ArrayBuffer HybridCertificate::exportPublicKey(const ArrayBuffer& spkac) {
  auto bio = ncrypto::ExportPublicKey(reinterpret_cast<const char*>(dataOrEmpty(spkac)), spkac.size());

  if (!bio) {
    return ArrayBuffer::empty();
  }

  BUF_MEM* mem = bio;
  if (!mem || mem->length == 0) {
    return ArrayBuffer::empty();
  }

  return ToNativeArrayBuffer(reinterpret_cast<const uint8_t*>(mem->data), mem->length);
}

ArrayBuffer HybridCertificate::exportChallenge(const ArrayBuffer& spkac) {
  auto buf = ncrypto::ExportChallenge(reinterpret_cast<const char*>(dataOrEmpty(spkac)), spkac.size());

  if (buf.data == nullptr) {
    return ArrayBuffer::empty();
  }

  auto result = ToNativeArrayBuffer(reinterpret_cast<const uint8_t*>(buf.data), buf.len);
  OPENSSL_free(buf.data);
  return result;
}

} // namespace margelo::nitro::crypto
