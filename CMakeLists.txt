cmake_minimum_required(VERSION 3.10)
project(yyraft LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(GNUInstallDirs)

# vendored secp256k1: a subset of upstream v0.8.0 (see src/thirdparty/secp256k1), kept
# exactly as upstream lays it out so secp256k1.c's "../include/..." includes resolve.
# the recovery module is what secp256k1_ecdsa_recover comes from, and upstream leaves it
# OFF by default, so it has to be switched on here rather than at configure time.
add_library(secp256k1 STATIC
    src/thirdparty/secp256k1/src/secp256k1.c
    src/thirdparty/secp256k1/src/precomputed_ecmult.c
    src/thirdparty/secp256k1/src/precomputed_ecmult_gen.c)
target_include_directories(secp256k1 PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src/thirdparty/secp256k1/include)
target_compile_definitions(secp256k1 PRIVATE ENABLE_MODULE_RECOVERY=1)

option(YYRAFT_ENABLE_WARNINGS "Build yyraft's own targets with -Wall -Wextra" ON)
if(YYRAFT_ENABLE_WARNINGS)
    add_compile_options(-Wall -Wextra)
endif()

# Compile-time swap for the signature scheme (see src/encryption.h). With this ON the signature
# field carries the sender's public key and the digest beside it instead of a secp256k1 signature,
# so nothing authenticates a message any more: a benchmark build, not a build for a network you do
# not control. encryption.h is header-only and the switch changes what its inline functions do, so
# every translation unit has to see it -- hence add_compile_definitions at the top level rather
# than a target property.
option(YYRAFT_SIGNATURE_NONE "Write pubkey||digest into the signature field instead of signing" OFF)
if(YYRAFT_SIGNATURE_NONE)
    add_compile_definitions(YYRAFT_SIGNATURE_NONE=1)
endif()

# -isystem is spelled out here rather than asked for via 
# target_include_directories(... SYSTEM ...) because that
# keyword needs CMake 3.25
add_compile_options(-isystem ${CMAKE_CURRENT_SOURCE_DIR}/src/thirdparty/yyasio)

file(GLOB SRCS "src/*.cpp")
add_library(yyraft STATIC ${SRCS})
target_include_directories(yyraft PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/src/thirdparty)
target_link_libraries(yyraft PUBLIC secp256k1)

# libcrypto is no longer a library dependency: encryption.h implements sha256 itself and
# does its curve maths through secp256k1. the unit tests still link it, on purpose, to use
# openssl as an independent oracle for those same routines (see test/CMakeLists.txt).
find_library(LIBDL_STATIC NAMES libdl.a)
find_library(LIBPTHREAD_STATIC NAMES libpthread.a)
if(LIBDL_STATIC)
    target_link_libraries(yyraft PUBLIC ${LIBDL_STATIC})
endif()
if(LIBPTHREAD_STATIC)
    target_link_libraries(yyraft PUBLIC ${LIBPTHREAD_STATIC})
endif()

# Swap the process allocator for tcmalloc. Nothing in src/ knows about this: tcmalloc takes over
# malloc and operator new by symbol interposition, so it is purely a link decision. It sits on
# yyraft's interface rather than on the demo targets alone so that the unit tests, the tools and
# the node binary all measure the same allocator -- an option that changes behaviour in only some
# of them is worse than no option.
#
# OFF by default: this is a performance knob, and glibc's malloc is what the library has been
# validated against. Requires libgoogle-perftools-dev (or any install that provides the
# unversioned libtcmalloc.so); the runtime-only soname is accepted as a fallback.
option(YYRAFT_TCMALLOC "Link against tcmalloc instead of the libc allocator" OFF)
if(YYRAFT_TCMALLOC)
    # tcmalloc and the address sanitizer both interpose allocation, so one of them silently wins
    # depending on link order -- and this project's CMAKE_CXX_FLAGS has carried -fsanitize=address
    # before. a hard stop beats a benchmark run measuring the wrong allocator.
    foreach(flag_var CMAKE_CXX_FLAGS CMAKE_C_FLAGS CMAKE_EXE_LINKER_FLAGS)
        if("${${flag_var}}" MATCHES "fsanitize")
            message(FATAL_ERROR "YYRAFT_TCMALLOC cannot be used with -fsanitize in ${flag_var}: "
                                "the sanitizer and tcmalloc both interpose malloc")
        endif()
    endforeach()

    find_library(TCMALLOC_LIBRARY NAMES tcmalloc)
    if(NOT TCMALLOC_LIBRARY)
        find_file(TCMALLOC_LIBRARY NAMES libtcmalloc.so.4
                  PATHS /usr/lib/x86_64-linux-gnu /lib/x86_64-linux-gnu /usr/lib /lib)
    endif()
    if(NOT TCMALLOC_LIBRARY)
        message(FATAL_ERROR "YYRAFT_TCMALLOC is ON but no libtcmalloc was found "
                            "(install libgoogle-perftools-dev)")
    endif()
    message(STATUS "Using tcmalloc: ${TCMALLOC_LIBRARY}")
    target_link_libraries(yyraft PUBLIC ${TCMALLOC_LIBRARY})
endif()

# Unit tests (optional, enable with -DBUILD_TESTING=ON)
option(BUILD_TESTING "Build unit tests" OFF)
if(BUILD_TESTING)
    enable_testing()
    add_subdirectory(test)
endif()

add_subdirectory(demo)
add_subdirectory(tools)
add_subdirectory(benchmark)

install(TARGETS yyraft secp256k1
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")

install(FILES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/include/yyraft.h"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
