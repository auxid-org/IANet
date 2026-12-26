# AWS-LC, for ianet-crypto and ianet-tls. Its 4.x line gets security fixes for years, and little else changes.

include_guard(GLOBAL)
include(FetchContent)

# A function, so that its options stay here.
function(ianet_add_aws_lc)
    set(CMAKE_POLICY_DEFAULT_CMP0077 NEW)
    set(BUILD_SHARED_LIBS OFF)
    set(BUILD_LIBSSL ON)
    set(BUILD_TESTING OFF)
    set(BUILD_TOOL OFF)
    set(DISABLE_GO ON)
    set(DISABLE_PERL ON)
    unset(ENABLE_PRE_SONAME_BUILD CACHE)

    FetchContent_Declare(aws_lc
        URL https://github.com/aws/aws-lc/archive/refs/tags/v4.4.0.tar.gz
        URL_HASH SHA256=7ac07bd1b96128e8d600f2608826d98208149fa0ca1a9e9d6afaed09c0d9f6d9
        # The dates of the archive are old, so another version would not be built again.
        DOWNLOAD_EXTRACT_TIMESTAMP FALSE
        SYSTEM
        EXCLUDE_FROM_ALL
    )
    # Its warnings are errors, and a new compiler has new warnings. Its directories take this option from here, and
    # ours do not.
    get_directory_property(options COMPILE_OPTIONS)
    add_compile_options(-Wno-error)
    FetchContent_MakeAvailable(aws_lc)
    set_directory_properties(PROPERTIES COMPILE_OPTIONS "${options}")
endfunction()

ianet_add_aws_lc()

if(NOT TARGET ssl OR NOT TARGET crypto)
    message(FATAL_ERROR "ianet: AWS-LC did not provide its ssl and crypto targets")
endif()
