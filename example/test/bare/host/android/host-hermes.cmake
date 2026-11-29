find_package(hermes REQUIRED CONFIG)
cmake_language(DEFER DIRECTORY "${CMAKE_SOURCE_DIR}" CALL target_link_libraries QuickCrypto hermes::hermesvm)
