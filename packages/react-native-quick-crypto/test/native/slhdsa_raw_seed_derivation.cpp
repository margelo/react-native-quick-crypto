// Standalone regression test. Link with OpenSSL 3.6+ libcrypto; no React Native
// or ncrypto dependency is needed. This tests seed derivation against NIST
// vectors, not admission.
// From the package directory (with libcrypto pkg-config configured):
// c++ -std=c++20 test/native/slhdsa_raw_seed_derivation.cpp $(pkg-config --cflags --libs libcrypto) -o /tmp/rnqc-slh-seed
#include "../../cpp/slhdsa/SlhDsaRawPrivateKeyValidation.hpp"

#include <cstdio>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using margelo::nitro::crypto::SlhDsaRawPrivateFormat;
using margelo::nitro::crypto::SlhDsaRawPrivateKeyValidation;

struct Vector {
  const char* variant;
  int testCase;
  std::string_view privateKey;
};

// First test in each NIST ACVP keyGen FIPS 205 group, commit 975de31eb83d87039ec88934fdc47d8c312b892d.
// https://github.com/usnistgov/ACVP-Server/blob/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json
static constexpr Vector vectors[] = {
    {"SLH-DSA-SHA2-128s", 1,
     "173d04c938c1c36bf289c3c022d04b1463ae23c41aa546da589774ac20b745c40d794777914c99766827f0f09ca972be0162c10219d422adba1359e6aa65299c"},
    {"SLH-DSA-SHAKE-128s", 11,
     "c151951f3811029239b74add24c506afdd30363e156e6fe936ec6ed0231feb5c529ffe86200d1f32c2b60d0cd909f1900761f9b727afa724b47223016bb5b2ba"},
    {"SLH-DSA-SHA2-128f", 21,
     "c42bcb3b5a6f331f5cce899253c6d9e29ff2b7ead7a04bab1794db8cc659c3b4a868f1bd5debc12d4c9fad66aabd0a94b546df247be4c457f3d467cdfcfabd39"},
    {"SLH-DSA-SHAKE-128f", 31,
     "3956ab391b4d22fc907af0740326d061ab0eb206436f2b86ebe086d77739b3e456505c229f4e7fa6b201714c7dcc9da366578f1f24c3fe371c97c14ce0e79cdc"},
    {"SLH-DSA-SHA2-192s", 41,
     "040266529c1864088925506c20a624a2b6d50cd77c1c6f0d2841150ae8157512ef34a343ffea77ff7d9e814b45a8b41464462665f4202886206a8f632267186ca6a1c"
     "ad08a2b9a862c6a7bc4ac4aaa84accef60d529f0311274f205e8da642c9"},
    {"SLH-DSA-SHAKE-192s", 51,
     "8732621860e9a6e1887be55f7af692b98eb4c10b2599f94ad5cc9d6470d8b21136158e8b1710f1fbe03eced37ed4ac6853fc64d46d7e1653ebbb36ed5fbc12c6e7cef"
     "3cb756482c8c620452e864e8497e1b38a7b04449219acd9e4393f9c88ef"},
    {"SLH-DSA-SHA2-192f", 61,
     "a021b4b9d6dee168722bc10225e50a946642af630c3c7c7d69e3a40ba09df2ac165b792a07f064ac5fc28d8c99a580f4ee4823d09e79854706daa80ae3179b5bc8c2e"
     "9409d6328a33577fd584bc0784c559cdb2437a46f7f753c336369419acf"},
    {"SLH-DSA-SHAKE-192f", 71,
     "fb7a2c2c75ce6c96b5f4328e0ab300476fc6f864cb5b0b99990ecb726ca822a4e3652dd92ec0aab7637ea41c0482ae2868dcc671e3534f81a352c275b6a25f906d2ed"
     "0ff62b8b4e398f1a9876cb082a48e9ae2c862b289486a3925cefc6ff4be"},
    {"SLH-DSA-SHA2-256s", 81,
     "fcbf36a9807b30697be063a5105e091b412a391dd39e1326eba23cbd4096ca77ef4121c08dd71be913572f1f91e57d0acbcd5cec28539ac275832bbaa6c11081a0b4f"
     "5549ebcadb951dc2e512c76b0620d8fb8100b4ee886ef8784780d52a2543e57ab494d47068ffee4b8244aad6f19cdf94a2172bd134a15a6b5f298d5a80e"},
    {"SLH-DSA-SHAKE-256s", 91,
     "e440e39644a11a6a58e850c09c8f03c273e465237f3bef7c58de62281e676cea99c199c00db30f8499a61b5b9dc8a361725f6ae80e97037176f408c30b38844dd7b5e"
     "755b4879fde3288a21af3e32fbb006fd9b8bc2b180eb9b0d82c9f3157af02acd6b3198ee1c9fe9afe61fd86d1e0877ad9061980b57b178ce27191d8eb1b"},
    {"SLH-DSA-SHA2-256f", 101,
     "18523702a0fe2c9e488948b127185bab93d3f02c3d7c23a1b379f762de0509e56ab0d9f93540bd809d1d2e8a050440aa81e853750470e2b00c959dbd3be40e2bd7125"
     "f5d00ba47f1fc8d4c32c2f57c444bd384d7ce770bc50dd5980c1d1264d00ad5197ffcbaafe11b1e413f26adb1504ce1c3f5c40c1dcda14e99fd126d5b81"},
    {"SLH-DSA-SHAKE-256f", 111,
     "2ac9403858d186b172edd8df9c78a11449893681487d3af0dad0ec341e8aca48afa2771bae6c17dd6f77b4e3808b05f56f31b8f4128df2ccb677f0283cfb18da559bc"
     "883105e8ba0264648b532626155f87edb4bedcfc12a24204d3b696d53707a158ff5d30e3428183a3b3a96a0e4a341a2a16e5a6226af374d1efb39a35df6"},
};

static std::vector<uint8_t> fromHex(std::string_view hex) {
  std::vector<uint8_t> bytes(hex.size() / 2);
  for (std::size_t i = 0; i < bytes.size(); i++)
    bytes[i] = static_cast<uint8_t>(std::stoi(std::string(hex.substr(2 * i, 2)), nullptr, 16));
  return bytes;
}

static void expect(bool condition, const Vector& vector, const char* what) {
  if (!condition)
    throw std::runtime_error(std::string(vector.variant) + " NIST case " + std::to_string(vector.testCase) + ": " + what);
}

static SlhDsaRawPrivateKeyValidation::Key derive(const Vector& vector, const std::vector<uint8_t>& seed) {
  return SlhDsaRawPrivateKeyValidation(vector.variant, SlhDsaRawPrivateFormat::rawSeed, seed.data(), seed.size()).importKey();
}

int main() {
  for (const Vector& vector : vectors) {
    const auto expected = fromHex(vector.privateKey);
    const std::size_t n = expected.size() / 4;
    const std::vector<uint8_t> seed(expected.begin(), expected.begin() + 3 * n);
    const auto key = derive(vector, seed);

    std::vector<uint8_t> privateKey(expected.size());
    std::size_t size = privateKey.size();
    expect(EVP_PKEY_get_raw_private_key(key.get(), privateKey.data(), &size) == 1 && size == expected.size() && privateKey == expected,
           vector, "derived private key differs");
    std::vector<uint8_t> publicKey(2 * n);
    size = publicKey.size();
    expect(EVP_PKEY_get_raw_public_key(key.get(), publicKey.data(), &size) == 1 && size == publicKey.size() &&
               std::equal(publicKey.begin(), publicKey.end(), expected.begin() + 2 * n),
           vector, "derived public key differs");

    for (const auto format : {SlhDsaRawPrivateFormat::rawSeed, SlhDsaRawPrivateFormat::rawPrivate}) {
      const auto& wrong = format == SlhDsaRawPrivateFormat::rawSeed ? expected : seed;
      try {
        SlhDsaRawPrivateKeyValidation invalid(vector.variant, format, wrong.data(), wrong.size());
        expect(false, vector, "wrong input length was admitted");
      } catch (const std::runtime_error& error) {
        const std::string_view message =
            format == SlhDsaRawPrivateFormat::rawSeed ? "SLH-DSA raw seed import failed" : "SLH-DSA raw private key validation failed";
        expect(error.what() == message, vector, error.what());
      }
    }

    auto changed = seed;
    changed[0] ^= 1;
    size = privateKey.size();
    expect(EVP_PKEY_get_raw_private_key(derive(vector, changed).get(), privateKey.data(), &size) == 1 &&
               !std::equal(publicKey.begin(), publicKey.end(), privateKey.begin() + 2 * n),
           vector, "a different seed derived the same public key");
    std::printf("ok %s\n", vector.variant);
  }
}
