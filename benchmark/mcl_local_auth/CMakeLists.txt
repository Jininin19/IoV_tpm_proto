cmake_minimum_required(VERSION 3.16)
project(mcl_local_auth LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
  cmake_policy(SET CMP0091 NEW)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set(MCL_ROOT "$ENV{MCL_ROOT}" CACHE PATH "Path to the root of herumi/mcl")

if(NOT MCL_ROOT)
  message(FATAL_ERROR "MCL_ROOT is not set. Pass -DMCL_ROOT=/path/to/mcl or export MCL_ROOT.")
endif()

set(MCL_INCLUDE_DIR "${MCL_ROOT}/include")

if(WIN32)
  set(MCL_LIBRARY "${MCL_ROOT}/lib/mcl.lib")
else()
  set(MCL_LIBRARY "${MCL_ROOT}/lib/libmcl.a")
endif()

if(NOT EXISTS "${MCL_INCLUDE_DIR}/mcl/bn.hpp")
  message(FATAL_ERROR "Cannot find ${MCL_INCLUDE_DIR}/mcl/bn.hpp")
endif()

if(NOT EXISTS "${MCL_LIBRARY}")
  message(FATAL_ERROR "Cannot find ${MCL_LIBRARY}. Build mcl first.")
endif()

find_library(GMP_LIB gmp)
find_library(CRYPTO_LIB crypto libcrypto)

add_executable(mcl_local_auth benchmark.cpp)
target_compile_definitions(mcl_local_auth PRIVATE MCL_FP_BIT=384)
if(MSVC)
  target_compile_options(mcl_local_auth PRIVATE /O2 /DNDEBUG)
else()
  target_compile_options(mcl_local_auth PRIVATE -O3 -DNDEBUG)
endif()
target_include_directories(mcl_local_auth PRIVATE "${MCL_INCLUDE_DIR}")
target_link_libraries(mcl_local_auth PRIVATE "${MCL_LIBRARY}")

if(GMP_LIB)
  target_link_libraries(mcl_local_auth PRIVATE "${GMP_LIB}")
endif()

if(CRYPTO_LIB)
  target_link_libraries(mcl_local_auth PRIVATE "${CRYPTO_LIB}")
endif()
