#pragma once

#include <memory>
#include <optional>
#include <string>

#include "blake3.h"
#include <QuickCrypto/HybridBlake3Spec.hpp>

namespace margelo::nitro::crypto {

class HybridBlake3 : public HybridBlake3Spec {
 public:
  HybridBlake3() = default;
  ~HybridBlake3() = default;

 public:
  void initHash() override;
  void initKeyed(const ArrayBuffer& key) override;
  void initDeriveKey(const std::string& context) override;
  void update(const ArrayBuffer& data) override;
  ArrayBuffer digest(const std::optional<double>& length) override;
  void reset() override;
  std::shared_ptr<HybridBlake3Spec> copy() override;
  static std::string getVersion();

 private:
  blake3_hasher hasher;
  bool initialized = false;
  enum class Mode { Hash, Keyed, DeriveKey } mode = Mode::Hash;
  std::optional<std::array<uint8_t, BLAKE3_KEY_LEN>> key;
  std::optional<std::string> context;
};

} // namespace margelo::nitro::crypto
