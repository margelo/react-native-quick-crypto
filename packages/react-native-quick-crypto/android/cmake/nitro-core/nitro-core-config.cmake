# React Native hosts have no nitro-core prefab package. Map the bare target name onto
# react-native-nitro-modules so Nitrogen's "bare" +autolinking.cmake links unchanged.
find_package(react-native-nitro-modules REQUIRED CONFIG)
find_package(ReactAndroid REQUIRED CONFIG)
if(NOT TARGET nitro-core::NitroModules)
  add_library(nitro-core::NitroModules INTERFACE IMPORTED)
  target_link_libraries(nitro-core::NitroModules INTERFACE
    react-native-nitro-modules::NitroModules ReactAndroid::jsi ReactAndroid::reactnative)
  target_compile_definitions(nitro-core::NitroModules INTERFACE
    RN_SERIALIZABLE_STATE FOLLY_NO_CONFIG=1 FOLLY_HAVE_CLOCK_GETTIME=1 FOLLY_USE_LIBCPP=1
    FOLLY_CFG_NO_COROUTINES=1 FOLLY_MOBILE=1 FOLLY_HAVE_RECVMMSG=1 FOLLY_HAVE_PTHREAD=1
    FOLLY_HAVE_XSI_STRERROR_R=1)
endif()
set(nitro-core_FOUND TRUE)
