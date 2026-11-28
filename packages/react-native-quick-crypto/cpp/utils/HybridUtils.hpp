#pragma once

#include <QuickCrypto/HybridUtilsSpec.hpp>

namespace margelo::nitro::crypto {

class HybridUtils : public HybridUtilsSpec {
 public:
  struct Class {
    using Base = HybridUtilsSpec::Class;
    static constexpr const char* name = "Utils";
    static const std::shared_ptr<const HybridClass>& get();
  };

  static bool timingSafeEqual(const ArrayBuffer& a, const ArrayBuffer& b);

 protected:
  const std::shared_ptr<const HybridClass>& getHybridClass() override {
    return Class::get();
  }

 private:
  facebook::jsi::Runtime* cachedRuntime_ = nullptr;
  bool cachedIsHermesRuntime_ = false;

  bool isHermesRuntime(facebook::jsi::Runtime& runtime);
  facebook::jsi::Value bufferToJsiString(facebook::jsi::Runtime& runtime, const facebook::jsi::Value& thisArg,
                                         const facebook::jsi::Value* args, size_t argCount);
  facebook::jsi::Value jsiStringToBuffer(facebook::jsi::Runtime& runtime, const facebook::jsi::Value& thisArg,
                                         const facebook::jsi::Value* args, size_t argCount);
};

} // namespace margelo::nitro::crypto
