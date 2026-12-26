# ianet-net: addresses, TCP, UDP, and waiting for many sockets. It needs nothing but libauxid.

add_library(ianet-net STATIC
    src/cpp/address.cpp
    src/cpp/poller.cpp
    src/cpp/socket.cpp
    src/cpp/system.cpp
)

target_sources(ianet-net
    PUBLIC FILE_SET ianet_net_modules TYPE CXX_MODULES
        BASE_DIRS "${CMAKE_CURRENT_LIST_DIR}/src/modules"
        FILES
            src/modules/ianet.net.cppm
            src/modules/ianet.net.address.cppm
)

# A part that nobody else can import.
target_sources(ianet-net
    PRIVATE FILE_SET ianet_net_internal TYPE CXX_MODULES
        BASE_DIRS "${CMAKE_CURRENT_LIST_DIR}/src/modules"
        FILES src/modules/ianet.net.system.cppm
)

target_link_libraries(ianet-net PUBLIC libauxid)
if(WIN32)
    target_link_libraries(ianet-net PRIVATE ws2_32)
endif()

set_target_properties(ianet-net PROPERTIES CXX_SCAN_FOR_MODULES ON)

if(IANET_BUILD_TESTS)
    add_executable(ianet-net-tests tests/net_tests.cpp)
    target_link_libraries(ianet-net-tests PRIVATE libauxid libauxid-test ianet-net)
    set_target_properties(ianet-net-tests PROPERTIES CXX_SCAN_FOR_MODULES ON)
    add_test(NAME ianet-net COMMAND ianet-net-tests)
    set_tests_properties(ianet-net PROPERTIES TIMEOUT 60)
endif()
