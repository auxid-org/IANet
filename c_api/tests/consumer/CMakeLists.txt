# A project of its own, which finds the installed C library like any other user would. It needs no Clang:
#
#   cmake --install <build directory> --component ianet --prefix <somewhere>
#   cmake -S c_api/tests/consumer -B <another directory> -DCMAKE_PREFIX_PATH=<somewhere>

cmake_minimum_required(VERSION 3.28)

project(ianet-consumer C CXX)
enable_testing()

find_package(ianet 0.2 REQUIRED)

set(CMAKE_C_STANDARD 99)
set(CMAKE_CXX_STANDARD 17)

add_executable(ConsumerC ../c_api.c)
add_executable(ConsumerCpp ../wrapper.cpp)

foreach(program IN ITEMS ConsumerC ConsumerCpp)
    target_link_libraries(${program} PRIVATE ianet::ianet)
    target_compile_definitions(${program} PRIVATE FIXTURES="${CMAKE_CURRENT_LIST_DIR}/../../../tls/tests/fixtures/")
    if(MSVC)
        target_compile_options(${program} PRIVATE /W4 /WX /EHsc /D_CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(${program} PRIVATE -Wall -Wextra -pedantic -Werror)
    endif()
    if(WIN32)
        add_custom_command(TARGET ${program} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_directory $<TARGET_FILE_DIR:ianet::ianet> $<TARGET_FILE_DIR:${program}>)
    endif()
    add_test(NAME ${program} COMMAND ${program})
endforeach()
