#pragma once

#include <cstring>
#include <memory>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/dsa.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <string>
#include <string_view>
#include <vector>

#include "../utils/QuickCryptoUtils.hpp"

namespace margelo::nitro::crypto {

enum DSASigEnc {
  kSigEncDER = 0,
  kSigEncP1363 = 1,
};

inline std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> digestContextFor(const EVP_MD* md, const std::vector<uint8_t>& data) {
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};
  if (!ctx) {
    throw std::runtime_error("Failed to create message digest context");
  }
  if (md != nullptr && (EVP_DigestInit_ex(ctx.get(), md, nullptr) <= 0 || EVP_DigestUpdate(ctx.get(), data.data(), data.size()) <= 0)) {
    throw std::runtime_error("Failed to digest data");
  }
  return ctx;
}

inline std::vector<uint8_t> contextBytes(const std::optional<std::shared_ptr<ArrayBuffer>>& context) {
  if (!context.has_value() || !*context) {
    return {};
  }
  return std::vector<uint8_t>((*context)->data(), (*context)->data() + (*context)->size());
}

constexpr size_t kMaxSignatureContextLength = 255;

// Pure signature schemes: they sign the whole message in one shot, take no digest and accept a context.
// Matched by name: provider-only keys such as ML-DSA do not report their legacy NID through EVP_PKEY_id.
inline bool isOneShotVariant(EVP_PKEY* pkey) {
  if (EVP_PKEY_is_a(pkey, "ED25519") || EVP_PKEY_is_a(pkey, "ED448")) {
    return true;
  }
  const char* name = EVP_PKEY_get0_type_name(pkey);
  if (name == nullptr) {
    return false;
  }
  std::string_view type(name);
  return type.starts_with("ML-DSA-") || type.starts_with("SLH-DSA-");
}

// Whether to sign or verify in one shot. Like Node.js, a digest is rejected for a pure signature scheme.
inline bool useOneShot(EVP_PKEY* pkey, const EVP_MD* md) {
  if (!isOneShotVariant(pkey)) {
    return md == nullptr;
  }
  if (md != nullptr) {
    throw std::runtime_error("Unsupported crypto operation");
  }
  return true;
}

// Initializes a sign/verify context, passing a non-empty context string to OpenSSL as Node.js does.
// An empty context is equivalent to none.
inline void initDigestSignVerify(EVP_MD_CTX* ctx, EVP_PKEY* pkey, bool isSign, const std::vector<uint8_t>& context) {
  const char* failure = isSign ? "Failed to initialize one-shot signing" : "Failed to initialize one-shot verification";
  EVP_PKEY_CTX* pkey_ctx_raw = nullptr;
  if (context.empty()) {
    int ok = isSign ? EVP_DigestSignInit(ctx, &pkey_ctx_raw, nullptr, nullptr, pkey)
                    : EVP_DigestVerifyInit(ctx, &pkey_ctx_raw, nullptr, nullptr, pkey);
    if (ok <= 0) {
      throw std::runtime_error(failure);
    }
    return;
  }
  if (!isOneShotVariant(pkey)) {
    throw std::runtime_error("Context parameter is unsupported");
  }
  OSSL_PARAM params[3];
  size_t n = 0;
  params[n++] =
      OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, const_cast<uint8_t*>(context.data()), context.size());
  if (EVP_PKEY_is_a(pkey, "ED25519")) {
    params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_INSTANCE, const_cast<char*>("Ed25519ctx"), 0);
  }
  params[n] = OSSL_PARAM_construct_end();
  int ok = isSign ? EVP_DigestSignInit_ex(ctx, &pkey_ctx_raw, nullptr, nullptr, nullptr, pkey, params)
                  : EVP_DigestVerifyInit_ex(ctx, &pkey_ctx_raw, nullptr, nullptr, nullptr, pkey, params);
  if (ok <= 0) {
    throw std::runtime_error(failure);
  }
}

inline unsigned int getBytesOfRS(EVP_PKEY* pkey) {
  int bits;
  int base_id = EVP_PKEY_base_id(pkey);

  if (base_id == EVP_PKEY_DSA) {
    const DSA* dsa_key = EVP_PKEY_get0_DSA(pkey);
    bits = BN_num_bits(DSA_get0_q(dsa_key));
  } else if (base_id == EVP_PKEY_EC) {
    BIGNUM* order = nullptr;
    if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_ORDER, &order) != 1 || !order)
      return 0;
    bits = BN_num_bits(order);
    BN_free(order);
  } else {
    return 0;
  }

  return (bits + 7) / 8;
}

inline bool convertSignatureToP1363(const unsigned char* sig_data, size_t sig_len, unsigned char* out, size_t n) {
  ECDSA_SIG* asn1_sig = d2i_ECDSA_SIG(nullptr, &sig_data, sig_len);
  if (!asn1_sig)
    return false;

  const BIGNUM* pr = ECDSA_SIG_get0_r(asn1_sig);
  const BIGNUM* ps = ECDSA_SIG_get0_s(asn1_sig);

  bool success = BN_bn2binpad(pr, out, static_cast<int>(n)) > 0 && BN_bn2binpad(ps, out + n, static_cast<int>(n)) > 0;
  ECDSA_SIG_free(asn1_sig);
  return success;
}

inline std::unique_ptr<uint8_t[]> convertSignatureToDER(const unsigned char* sig_data, size_t sig_len, size_t n, size_t* out_len) {
  if (sig_len != 2 * n) {
    return nullptr;
  }

  ECDSA_SIG* asn1_sig = ECDSA_SIG_new();
  if (!asn1_sig)
    return nullptr;

  BIGNUM* r = BN_bin2bn(sig_data, static_cast<int>(n), nullptr);
  BIGNUM* s = BN_bin2bn(sig_data + n, static_cast<int>(n), nullptr);

  if (!r || !s || !ECDSA_SIG_set0(asn1_sig, r, s)) {
    if (r)
      BN_free(r);
    if (s)
      BN_free(s);
    ECDSA_SIG_free(asn1_sig);
    return nullptr;
  }

  int der_len = i2d_ECDSA_SIG(asn1_sig, nullptr);
  if (der_len <= 0) {
    ECDSA_SIG_free(asn1_sig);
    return nullptr;
  }

  auto der_buf = std::make_unique<uint8_t[]>(der_len);
  unsigned char* der_ptr = der_buf.get();
  i2d_ECDSA_SIG(asn1_sig, &der_ptr);

  ECDSA_SIG_free(asn1_sig);
  *out_len = der_len;
  return der_buf;
}

} // namespace margelo::nitro::crypto
