# The C API as a shared library, with all parts and AWS-LC inside. Programs of any C or C++ compiler can use it.

file(STRINGS "${IANET_ROOT}/include/ianet/ianet.h" _version_lines REGEX "#define IANET_VERSION_(MAJOR|MINOR|PATCH) [0-9]+")
string(REGEX MATCHALL "[0-9]+" _version "${_version_lines}")
list(JOIN _version "." _version)

auxid_add_c_library(ianet_shared
    NAME ianet
    PREFIX ianet_
    VERSION ${_version}
    SOURCES src/common.cpp src/net.cpp src/http.cpp src/crypto.cpp src/tls.cpp src/web.cpp
    INCLUDE_DIR "${IANET_ROOT}/include"
    HEADERS ianet/ianet.h ianet/ianet.hpp
    LINK ianet-web ianet-tls ianet-http ianet-net ianet-crypto libauxid
)

if(IANET_BUILD_TESTS)
    add_executable(ianet-c-tests tests/c_api.c)
    set_target_properties(ianet-c-tests PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
    add_executable(ianet-wrapper-tests tests/wrapper.cpp)
    foreach(program IN ITEMS ianet-c-tests ianet-wrapper-tests)
        target_link_libraries(${program} PRIVATE ianet_shared)
        target_compile_options(${program} PRIVATE -Wall -Wextra -pedantic -Werror)
        target_compile_definitions(${program} PRIVATE FIXTURES="${IANET_ROOT}/tls/tests/fixtures/")
        if(WIN32)
            target_compile_definitions(${program} PRIVATE _CRT_SECURE_NO_WARNINGS) # fopen() and others are standard C.
            add_custom_command(TARGET ${program} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different $<TARGET_RUNTIME_DLLS:${program}> $<TARGET_FILE_DIR:${program}>
                COMMAND_EXPAND_LISTS)
        endif()
        add_test(NAME ${program} COMMAND ${program})
        set_tests_properties(${program} PROPERTIES TIMEOUT 60)
    endforeach()
    if(CMAKE_NM AND NOT WIN32)
        add_test(NAME ianet-c-exports COMMAND ${CMAKE_COMMAND}
            "-DNM=${CMAKE_NM}" "-DLIBRARY=$<TARGET_FILE:ianet_shared>" "-DDYNAMIC=$<$<PLATFORM_ID:Linux>:-D>"
            "-DHEADER=${IANET_ROOT}/include/ianet/ianet.h" -P "${CMAKE_CURRENT_LIST_DIR}/tests/exports.cmake")
    endif()
endif()
