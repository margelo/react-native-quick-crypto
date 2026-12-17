#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <span>

namespace margelo::nitro::crypto {

/// Incremental SHA-256 for native byte streams. Each instance produces one digest.
class Sha256 final {
 public:
  Sha256();
  ~Sha256();
  Sha256(const Sha256&) = delete;
  Sha256& operator=(const Sha256&) = delete;

  /// Consumes the bytes synchronously without retaining the span.
  void update(std::span<const std::uint8_t> bytes);
  /// Further calls to update or digest throw std::logic_error.
  std::array<std::uint8_t, 32> digest();

 private:
  struct State;
  std::unique_ptr<State> state;
};

} // namespace margelo::nitro::crypto
