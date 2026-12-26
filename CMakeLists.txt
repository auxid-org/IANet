cmake_minimum_required(VERSION 3.28)

project(IANET)
enable_testing()

if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
    set(IANET_IS_TOP_LEVEL ON)
else()
    set(IANET_IS_TOP_LEVEL OFF)
endif()

set(IANET_ROOT "${CMAKE_CURRENT_LIST_DIR}" CACHE INTERNAL "")

if(TARGET libauxid)
    message(STATUS "IANET: Using external LibAuxid provided by parent project")
else()
    message(STATUS "IANET: Building standalone, using local LibAuxid submodule")
    if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/libauxid/CMakeLists.txt")
        message(FATAL_ERROR "LibAuxid submodule missing! Run: git submodule update --init --recursive")
    endif()
    add_subdirectory(libauxid)
endif()

auxid_setup_project()

option(IANET_BUILD_TESTS "Build unit tests" ${IANET_IS_TOP_LEVEL})
option(IANET_BUILD_SHARED_C "Build the C API as a shared library, for programs of any compiler" ${IANET_IS_TOP_LEVEL})

set(IANET_PARTS net http crypto tls web CACHE STRING "Which parts to build. web needs net, http and tls")

foreach(part IN ITEMS net http crypto tls web) # Each one after those that it needs.
    if(part IN_LIST IANET_PARTS)
        add_subdirectory(${part})
        list(APPEND _ianet_targets ianet-${part})
    endif()
endforeach()
if(TARGET ianet-web AND NOT (TARGET ianet-net AND TARGET ianet-http AND TARGET ianet-tls))
    message(FATAL_ERROR "IANET_PARTS has web, which also needs net, http and tls")
endif()

# It has all parts in it.
list(LENGTH _ianet_targets _ianet_count)
if(IANET_BUILD_SHARED_C AND _ianet_count EQUAL 5 AND NOT EMSCRIPTEN)
    add_subdirectory(c_api)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/sandbox")
    add_subdirectory(sandbox)
endif()

include(cmake/docs.cmake)
