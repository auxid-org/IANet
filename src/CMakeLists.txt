add_library(IANET STATIC
    cpp/client.cpp
    cpp/connection.cpp
    cpp/context.cpp
    cpp/server.cpp
    cpp/socket.cpp
    cpp/http.cpp
    cpp/https.cpp
    cpp/tls_context.cpp
    cpp/crypto.cpp
    cpp/crypto_inner_sealer.cpp
    ../http/tests/vendor/picohttpparser/picohttpparser.c
)

target_sources(IANET
    PUBLIC FILE_SET ianet_modules TYPE CXX_MODULES
        BASE_DIRS "${CMAKE_CURRENT_LIST_DIR}/modules"
        FILES
            modules/ianet.cppm
            modules/ianet.socket.cppm
            modules/ianet.tls.cppm
            modules/ianet.crypto.cppm
            modules/ianet.crypto.types.cppm
            modules/ianet.http.cppm
            modules/ianet.https.cppm
)

# Parts that nobody else can import.
target_sources(IANET
    PRIVATE FILE_SET ianet_internal TYPE CXX_MODULES
        BASE_DIRS "${CMAKE_CURRENT_LIST_DIR}/modules"
        FILES
            modules/ianet.crypto.ssl.cppm
            modules/ianet.crypto.state.cppm
)

target_include_directories(IANET PRIVATE hpp cpp ../http/tests)

target_link_libraries(IANET PUBLIC libauxid)
target_link_libraries(IANET PRIVATE IANET::CryptoProvider)

if(WIN32)
    target_link_libraries(IANET PRIVATE ws2_32 bcrypt)
endif()

set_target_properties(IANET PROPERTIES CXX_SCAN_FOR_MODULES ON)
