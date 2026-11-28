#include <NitroModules/ArrayBuffer.hpp>
#include <memory>
#include <openssl/evp.h>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include <QuickCrypto/HybridHmacSpec.hpp>

namespace margelo::nitro::crypto {

using namespace facebook;

class HybridHmac : public HybridHmacSpec {
 public:
  HybridHmac() = default;
  ~HybridHmac();

 public:
  // Methods
  void createHmac(const std::string& algorithm, const ArrayBuffer& key) override;
  void update(const std::variant<ArrayBuffer, std::string>& data) override;
  ArrayBuffer digest() override;

 private:
  // Properties
  EVP_MAC_CTX* ctx = nullptr;
  std::string algorithm = "";
};

} // namespace margelo::nitro::crypto
