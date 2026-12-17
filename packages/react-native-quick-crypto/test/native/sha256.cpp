#include <QuickCrypto/Sha256.hpp>
#include <array>
#include <stdexcept>
#include <string>

using margelo::nitro::crypto::Sha256;

static void checkDigest(Sha256& hash, const std::string& expected) {
  constexpr char hex[] = "0123456789abcdef";
  std::string actual;
  for (auto byte : hash.digest()) {
    actual += hex[byte >> 4];
    actual += hex[byte & 15];
  }
  if (actual != expected) {
    throw std::runtime_error("SHA-256 vector mismatch");
  }
}

template <typename F>
static void expectClosed(F operation) {
  try {
    operation();
  } catch (const std::logic_error&) {
    return;
  }
  throw std::runtime_error("accepted a finalized SHA-256 stream");
}

int main() {
  // NIST SHA-256 examples. Interleave streams and overwrite the source after update.
  Sha256 empty;
  Sha256 abc;
  std::array<std::uint8_t, 2> bytes{'a', 'b'};
  abc.update(bytes);
  bytes[0] = 'c';
  empty.update({});
  checkDigest(empty, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  abc.update({});
  abc.update({bytes.data(), 1});
  checkDigest(abc, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  expectClosed([&] { abc.update(bytes); });
  expectClosed([&] { abc.digest(); });

  Sha256 million;
  std::array<std::uint8_t, 1000> block;
  block.fill('a');
  for (int i = 0; i < 1000; ++i) {
    million.update(block);
  }
  checkDigest(million, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}
