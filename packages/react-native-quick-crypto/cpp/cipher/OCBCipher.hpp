#pragma once

#include "HybridCipher.hpp"

namespace margelo::nitro::crypto {

class OCBCipher : public HybridCipher {
 public:
  OCBCipher() = default;
  void init(const ArrayBuffer& key, const ArrayBuffer& iv, size_t tag_len = 16);

  ArrayBuffer getAuthTag() override;
  bool setAuthTag(const ArrayBuffer& tag) override;

 protected:
  size_t auth_tag_len = 16;
};

} // namespace margelo::nitro::crypto
