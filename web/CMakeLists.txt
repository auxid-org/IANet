# ianet-web: a web server and a web client. It joins ianet-net, ianet-http and ianet-tls.

add_library(ianet-web STATIC
    src/cpp/client.cpp
    src/cpp/server.cpp
)

target_sources(ianet-web
    PUBLIC FILE_SET ianet_web_modules TYPE CXX_MODULES
        BASE_DIRS "${CMAKE_CURRENT_LIST_DIR}/src/modules"
        FILES src/modules/ianet.web.cppm
)

# A part that nobody else can import.
target_sources(ianet-web
    PRIVATE FILE_SET ianet_web_internal TYPE CXX_MODULES
        BASE_DIRS "${CMAKE_CURRENT_LIST_DIR}/src/modules"
        FILES src/modules/ianet.web.wire.cppm
)

target_link_libraries(ianet-web PUBLIC libauxid ianet-net ianet-http ianet-tls)
set_target_properties(ianet-web PROPERTIES CXX_SCAN_FOR_MODULES ON)

if(IANET_BUILD_TESTS)
    add_executable(ianet-web-tests tests/web_tests.cpp)
    target_link_libraries(ianet-web-tests PRIVATE libauxid ianet-web)
    target_compile_definitions(ianet-web-tests PRIVATE FIXTURES="${CMAKE_CURRENT_LIST_DIR}/../tls/tests/fixtures/")
    set_target_properties(ianet-web-tests PROPERTIES CXX_SCAN_FOR_MODULES ON)
    add_test(NAME ianet-web COMMAND ianet-web-tests)
    set_tests_properties(ianet-web PROPERTIES TIMEOUT 120)
endif()
