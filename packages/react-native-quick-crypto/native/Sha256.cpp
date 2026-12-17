#include <QuickCrypto/Sha256.hpp>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdexcept>
#include <string>

namespace margelo::nitro::crypto {

namespace {
  [[noreturn]] void fail(const char* operation) {
    const auto error = ERR_get_error();
    ERR_clear_error();
    throw std::runtime_error(std::string("SHA-256 ") + operation + " failed (OpenSSL error " + std::to_string(error) + ")");
  }
} // namespace

struct Sha256::State {
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context{EVP_MD_CTX_new(), EVP_MD_CTX_free};
};

Sha256::Sha256() {
  ERR_clear_error();
  state = std::make_unique<State>();
  if (!state->context || EVP_DigestInit_ex(state->context.get(), EVP_sha256(), nullptr) != 1) {
    fail("initialization");
  }
}

Sha256::~Sha256() = default;

void Sha256::update(std::span<const std::uint8_t> bytes) {
  if (!state) {
    throw std::logic_error("SHA-256 stream is closed");
  }
  ERR_clear_error();
  if (EVP_DigestUpdate(state->context.get(), bytes.data(), bytes.size()) != 1) {
    state.reset();
    fail("update");
  }
}

std::array<std::uint8_t, 32> Sha256::digest() {
  if (!state) {
    throw std::logic_error("SHA-256 stream is closed");
  }
  auto finalState = std::move(state);
  std::array<std::uint8_t, 32> bytes;
  unsigned int length = 0;
  ERR_clear_error();
  if (EVP_DigestFinal_ex(finalState->context.get(), bytes.data(), &length) != 1 || length != bytes.size()) {
    fail("digest");
  }
  return bytes;
}

} // namespace margelo::nitro::crypto
