# ianet-tls: TLS 1.2 and 1.3 for both sides, as a state machine. It needs libauxid and AWS-LC, and no socket.

include("${CMAKE_CURRENT_LIST_DIR}/../cmake/aws_lc.cmake")

add_library(ianet-tls STATIC
    src/cpp/native.cpp
    src/cpp/tls.cpp
)

target_sources(ianet-tls
    PUBLIC FILE_SET ianet_tls_modules TYPE CXX_MODULES
        BASE_DIRS "${CMAKE_CURRENT_LIST_DIR}/src/modules"
        FILES src/modules/ianet.tls.cppm
)

# A part that nobody else can import.
target_sources(ianet-tls
    PRIVATE FILE_SET ianet_tls_internal TYPE CXX_MODULES
        BASE_DIRS "${CMAKE_CURRENT_LIST_DIR}/src/modules"
        FILES src/modules/ianet.tls.native.cppm
)

target_link_libraries(ianet-tls PUBLIC libauxid)
target_link_libraries(ianet-tls PRIVATE ssl crypto)
if(WIN32)
    target_link_libraries(ianet-tls PRIVATE ws2_32 crypt32)
elseif(APPLE)
    target_link_libraries(ianet-tls PRIVATE "-framework Security" "-framework CoreFoundation")
endif()
set_target_properties(ianet-tls PROPERTIES CXX_SCAN_FOR_MODULES ON)

if(IANET_BUILD_TESTS)
    add_executable(ianet-tls-tests tests/tls_tests.cpp)
    target_link_libraries(ianet-tls-tests PRIVATE libauxid ianet-tls)
    target_compile_definitions(ianet-tls-tests PRIVATE FIXTURES="${CMAKE_CURRENT_LIST_DIR}/tests/fixtures/")
    set_target_properties(ianet-tls-tests PROPERTIES CXX_SCAN_FOR_MODULES ON)
    add_test(NAME ianet-tls COMMAND ianet-tls-tests)
    set_tests_properties(ianet-tls PROPERTIES TIMEOUT 60)
endif()
