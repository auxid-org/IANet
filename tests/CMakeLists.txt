add_executable(TestSuite
    cpp/main.cpp
    cpp/socket_tests.cpp
    cpp/http_tests.cpp
    cpp/tls_tests.cpp
)
target_link_libraries(TestSuite PRIVATE libauxid libauxid-test IANET)
if(WIN32)
    target_link_libraries(TestSuite PRIVATE bcrypt)
endif()
set_target_properties(TestSuite PROPERTIES CXX_SCAN_FOR_MODULES ON)

add_test(NAME TestSuite COMMAND TestSuite WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}")
set_tests_properties(TestSuite PROPERTIES TIMEOUT 300)
