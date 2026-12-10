#pragma once

#include <memory>
#include <optional>
#include <string>

#include "KeyObjectData.hpp"
#include <QuickCrypto/HybridKeyObjectHandleSpec.hpp>
#include <QuickCrypto/JWK.hpp>
#include <QuickCrypto/KeyDetail.hpp>
#include <QuickCrypto/KeyType.hpp>
#include <QuickCrypto/NamedCurve.hpp>

namespace margelo::nitro::crypto {

enum class SlhDsaRawPrivateFormat;

class HybridKeyObjectHandle : public HybridKeyObjectHandleSpec {
 public:
  struct Class {
    using Base = HybridKeyObjectHandleSpec::Class;
    static constexpr const char* name = "KeyObjectHandle";
    static const std::shared_ptr<const HybridClass>& get();
  };

  HybridKeyObjectHandle();
  void dispose() override;

 public:
  ArrayBuffer exportKey(const std::optional<KFormatType>& format, const std::optional<KeyEncoding>& type,
                        const std::optional<std::string>& cipher, const std::optional<ArrayBuffer>& passphrase) override;

  JWK exportJwk(const JWK& key, bool handleRsaPss) override;

  ArrayBuffer exportRawPublic() override;

  ArrayBuffer exportRawPrivate() override;

  ArrayBuffer exportRawSeed() override;

  ArrayBuffer exportECPublicRaw(bool compressed) override;

  ArrayBuffer exportECPrivateRaw() override;

  AsymmetricKeyType getAsymmetricKeyType() override;

  bool init(KeyType keyType, const std::variant<ArrayBuffer, std::string>& key, const std::optional<KFormatType>& format,
            const std::optional<KeyEncoding>& type, const std::optional<ArrayBuffer>& passphrase) override;

  bool initECRaw(const std::string& namedCurve, const ArrayBuffer& keyData) override;

  bool initPqcRaw(const std::string& algorithmName, const ArrayBuffer& keyData, bool isPublic) override;

  bool initRawPublic(const std::string& asymmetricKeyType, const ArrayBuffer& keyData,
                     const std::optional<std::string>& namedCurve) override;

  bool initRawPrivate(const std::string& asymmetricKeyType, const ArrayBuffer& keyData,
                      const std::optional<std::string>& namedCurve) override;

  bool initRawSeed(const std::string& asymmetricKeyType, const ArrayBuffer& keyData) override;

  std::optional<KeyType> initJwk(const JWK& keyData, const std::optional<NamedCurve>& namedCurve) override;

  KeyDetail keyDetail() override;

  bool keyEquals(const std::shared_ptr<HybridKeyObjectHandleSpec>& other) override;

  double getSymmetricKeySize() override;

  bool checkEcKeyData() override;

  const KeyObjectData& getKeyObjectData() const {
    return data_;
  }

  void setKeyObjectData(KeyObjectData data) {
    data_ = std::move(data);
  }

 protected:
  const std::shared_ptr<const HybridClass>& getHybridClass() override {
    return Class::get();
  }

 private:
  facebook::jsi::Value importSlhDsaRawPrivateKey(facebook::jsi::Runtime& runtime, const facebook::jsi::Value& thisArg,
                                                 const facebook::jsi::Value* args, size_t argCount);
  facebook::jsi::Value importSlhDsaRawSeed(facebook::jsi::Runtime& runtime, const facebook::jsi::Value& thisArg,
                                           const facebook::jsi::Value* args, size_t argCount);
  facebook::jsi::Value importSlhDsaRawPrivate(facebook::jsi::Runtime& runtime, const facebook::jsi::Value* args, size_t argCount,
                                              SlhDsaRawPrivateFormat format);
  KeyObjectData data_;

  bool initRawKey(KeyType keyType, const ArrayBuffer& keyData);
};

} // namespace margelo::nitro::crypto
