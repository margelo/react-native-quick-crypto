#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace margelo::nitro::crypto {

inline std::size_t slhDsaRawPrivateKeySize(std::string_view variant) {
  static constexpr std::array<std::pair<std::string_view, std::size_t>, 12> variants{{
      {"SLH-DSA-SHA2-128s", 64},
      {"SLH-DSA-SHA2-128f", 64},
      {"SLH-DSA-SHA2-192s", 96},
      {"SLH-DSA-SHA2-192f", 96},
      {"SLH-DSA-SHA2-256s", 128},
      {"SLH-DSA-SHA2-256f", 128},
      {"SLH-DSA-SHAKE-128s", 64},
      {"SLH-DSA-SHAKE-128f", 64},
      {"SLH-DSA-SHAKE-192s", 96},
      {"SLH-DSA-SHAKE-192f", 96},
      {"SLH-DSA-SHAKE-256s", 128},
      {"SLH-DSA-SHAKE-256f", 128},
  }};
  for (const auto& [name, size] : variants) {
    if (variant == name)
      return size;
  }
  return 0;
}

// FIPS 205: a private key is SK.seed || SK.prf || PK.seed || PK.root, n bytes
// each. Its seed is the first three fields.
enum class SlhDsaRawPrivateFormat { rawPrivate, rawSeed };

inline std::size_t slhDsaRawPrivateInputSize(std::string_view variant, SlhDsaRawPrivateFormat format) {
  const std::size_t size = slhDsaRawPrivateKeySize(variant);
  return format == SlhDsaRawPrivateFormat::rawSeed ? size / 4 * 3 : size;
}

inline const char* slhDsaRawPrivateError(SlhDsaRawPrivateFormat format) {
  return format == SlhDsaRawPrivateFormat::rawSeed ? "SLH-DSA raw seed import failed" : "SLH-DSA raw private key validation failed";
}

class SlhDsaRawPrivateKeyBusy final : public std::runtime_error {
 public:
  explicit SlhDsaRawPrivateKeyBusy(SlhDsaRawPrivateFormat format)
      : std::runtime_error(format == SlhDsaRawPrivateFormat::rawSeed ? "SLH-DSA raw seed import busy"
                                                                     : "SLH-DSA raw private key import busy") {}
};

// One bounded owned secret and one queued/running validation across runtimes.
class SlhDsaRawPrivateKeyValidation final {
 public:
  SlhDsaRawPrivateKeyValidation(std::string variant, SlhDsaRawPrivateFormat format, const uint8_t* input, std::size_t size)
      : variant_(std::move(variant)), format_(format), size_(slhDsaRawPrivateInputSize(variant_, format_)) {
    if (input == nullptr || size_ == 0 || size != size_)
      fail();
    if (inFlight_.test_and_set(std::memory_order_acquire))
      throw SlhDsaRawPrivateKeyBusy(format_);
    std::copy_n(input, size_, secret_.begin());
  }

  ~SlhDsaRawPrivateKeyValidation() {
    OPENSSL_cleanse(secret_.data(), secret_.size());
    inFlight_.clear(std::memory_order_release);
  }

  SlhDsaRawPrivateKeyValidation(const SlhDsaRawPrivateKeyValidation&) = delete;
  SlhDsaRawPrivateKeyValidation& operator=(const SlhDsaRawPrivateKeyValidation&) = delete;

  using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

  Key importKey() {
#if OPENSSL_VERSION_NUMBER >= 0x30600000L
    struct ErrorScope {
      ErrorScope() {
        ERR_clear_error();
      }
      ~ErrorScope() {
        ERR_clear_error();
      }
    } errors;
    if (format_ == SlhDsaRawPrivateFormat::rawSeed)
      return derive();
    Key key(EVP_PKEY_new_raw_private_key_ex(nullptr, variant_.c_str(), nullptr, secret_.data(), size_), EVP_PKEY_free);
    if (!key || EVP_PKEY_is_a(key.get(), variant_.c_str()) != 1)
      fail();
    const Context context(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr), EVP_PKEY_CTX_free);
    // Raw import accepts a supplied root. The provider must verify consistency.
    if (!context || EVP_PKEY_pairwise_check(context.get()) != 1)
      fail();
    std::vector<uint8_t> publicKey(size_ / 2);
    std::size_t size = publicKey.size();
    if (EVP_PKEY_get_raw_public_key(key.get(), publicKey.data(), &size) != 1 || size != publicKey.size() ||
        CRYPTO_memcmp(publicKey.data(), secret_.data() + size_ - publicKey.size(), publicKey.size()) != 0)
      fail();
    return key;
#else
    fail();
#endif
  }

 private:
#if OPENSSL_VERSION_NUMBER >= 0x30600000L
  using Context = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

  // FIPS 205 Algorithm 18 (slh_keygen_internal) with the seed as its inputs.
  // EVP_PKEY_fromdata does not accept an SLH-DSA seed. Key generation does.
  Key derive() {
    const Context context(EVP_PKEY_CTX_new_from_name(nullptr, variant_.c_str(), nullptr), EVP_PKEY_CTX_free);
    const OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_SLH_DSA_SEED, secret_.data(), size_),
                                 OSSL_PARAM_construct_end()};
    EVP_PKEY* generated = nullptr;
    if (!context || EVP_PKEY_keygen_init(context.get()) != 1 || EVP_PKEY_CTX_set_params(context.get(), params) != 1 ||
        EVP_PKEY_generate(context.get(), &generated) != 1)
      fail();
    Key key(generated, EVP_PKEY_free);
    // OpenSSL key generation ignores a parameter it does not know and returns a random key.
    std::array<uint8_t, 128> privateKey{};
    std::size_t size = privateKey.size();
    const bool seeded = EVP_PKEY_get_raw_private_key(key.get(), privateKey.data(), &size) == 1 && size == size_ / 3 * 4 &&
                        CRYPTO_memcmp(privateKey.data(), secret_.data(), size_) == 0;
    OPENSSL_cleanse(privateKey.data(), privateKey.size());
    if (!seeded)
      fail();
    return key;
  }
#endif

  [[noreturn]] void fail() const {
    throw std::runtime_error(slhDsaRawPrivateError(format_));
  }
  inline static std::atomic_flag inFlight_ = ATOMIC_FLAG_INIT;
  std::string variant_;
  SlhDsaRawPrivateFormat format_;
  std::size_t size_;
  std::array<uint8_t, 128> secret_{};
};

} // namespace margelo::nitro::crypto
