# ianet-http: HTTP/1.0 and HTTP/1.1 for both sides, as state machines. It needs nothing but libauxid, and no socket.

add_library(ianet-http STATIC
    src/cpp/connection.cpp
    src/cpp/message.cpp
)

target_sources(ianet-http
    PUBLIC FILE_SET ianet_http_modules TYPE CXX_MODULES
        BASE_DIRS "${CMAKE_CURRENT_LIST_DIR}/src/modules"
        FILES
            src/modules/ianet.http.cppm
            src/modules/ianet.http.message.cppm
)

target_link_libraries(ianet-http PUBLIC libauxid)
set_target_properties(ianet-http PROPERTIES CXX_SCAN_FOR_MODULES ON)

if(IANET_BUILD_TESTS)
    add_executable(ianet-http-tests tests/http_tests.cpp)
    target_link_libraries(ianet-http-tests PRIVATE libauxid libauxid-test ianet-http)
    set_target_properties(ianet-http-tests PROPERTIES CXX_SCAN_FOR_MODULES ON)
    add_test(NAME ianet-http COMMAND ianet-http-tests)
    set_tests_properties(ianet-http PROPERTIES TIMEOUT 60)

    # picohttpparser is only here to compare our parser with it.
    add_executable(ianet-http-compare tests/compare_tests.cpp tests/vendor/picohttpparser/picohttpparser.c)
    target_include_directories(ianet-http-compare PRIVATE tests)
    target_link_libraries(ianet-http-compare PRIVATE libauxid ianet-http)
    set_target_properties(ianet-http-compare PROPERTIES CXX_SCAN_FOR_MODULES ON)
    set_source_files_properties(tests/vendor/picohttpparser/picohttpparser.c PROPERTIES COMPILE_OPTIONS -w)
    add_test(NAME ianet-http-compare COMMAND ianet-http-compare)
    set_tests_properties(ianet-http-compare PROPERTIES TIMEOUT 120)
endif()
