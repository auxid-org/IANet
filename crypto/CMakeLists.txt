# ianet-crypto: hashes, encryption, signatures and random numbers. It needs libauxid and AWS-LC.

include("${CMAKE_CURRENT_LIST_DIR}/../cmake/aws_lc.cmake")

add_library(ianet-crypto STATIC src/cpp/crypto.cpp)

target_sources(ianet-crypto
    PUBLIC FILE_SET ianet_crypto_modules TYPE CXX_MODULES
        BASE_DIRS "${CMAKE_CURRENT_LIST_DIR}/src/modules"
        FILES src/modules/ianet.crypto.cppm
)

target_link_libraries(ianet-crypto PUBLIC libauxid)
target_link_libraries(ianet-crypto PRIVATE crypto)
set_target_properties(ianet-crypto PROPERTIES CXX_SCAN_FOR_MODULES ON)

if(IANET_BUILD_TESTS)
    add_executable(ianet-crypto-tests tests/crypto_tests.cpp)
    target_link_libraries(ianet-crypto-tests PRIVATE libauxid ianet-crypto)
    set_target_properties(ianet-crypto-tests PROPERTIES CXX_SCAN_FOR_MODULES ON)
    add_test(NAME ianet-crypto COMMAND ianet-crypto-tests)
    set_tests_properties(ianet-crypto PROPERTIES TIMEOUT 60)
endif()
