cmake_minimum_required(VERSION 3.16)
project(mcl_pairing_benchmark LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(MCL_ROOT "$ENV{MCL_ROOT}" CACHE PATH "Path to the root of herumi/mcl")

if(NOT MCL_ROOT)
  message(FATAL_ERROR "MCL_ROOT is not set. Pass -DMCL_ROOT=/path/to/mcl or export MCL_ROOT.")
endif()

set(MCL_INCLUDE_DIR "${MCL_ROOT}/include")
set(MCL_LIBRARY "${MCL_ROOT}/lib/libmcl.a")

if(NOT EXISTS "${MCL_INCLUDE_DIR}/mcl/bn.hpp")
  message(FATAL_ERROR "Cannot find ${MCL_INCLUDE_DIR}/mcl/bn.hpp")
endif()

if(NOT EXISTS "${MCL_LIBRARY}")
  message(FATAL_ERROR "Cannot find ${MCL_LIBRARY}. Build mcl first.")
endif()

find_library(GMP_LIB gmp)
find_library(CRYPTO_LIB crypto)

add_executable(mcl_pairing_benchmark benchmark.cpp)
target_compile_definitions(mcl_pairing_benchmark PRIVATE MCL_FP_BIT=384)
target_compile_options(mcl_pairing_benchmark PRIVATE -O3 -DNDEBUG)
target_include_directories(mcl_pairing_benchmark PRIVATE "${MCL_INCLUDE_DIR}")
target_link_libraries(mcl_pairing_benchmark PRIVATE "${MCL_LIBRARY}")

if(GMP_LIB)
  target_link_libraries(mcl_pairing_benchmark PRIVATE "${GMP_LIB}")
endif()

if(CRYPTO_LIB)
  target_link_libraries(mcl_pairing_benchmark PRIVATE "${CRYPTO_LIB}")
endif()
