#include <fbjni/fbjni.h>
#include <jni.h>

#include <QuickCrypto/private/QuickCryptoOnLoad.hpp>

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
  return facebook::jni::initialize(vm, [] { margelo::nitro::crypto::registerAllNatives(); });
}
