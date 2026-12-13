cmake_minimum_required(VERSION 3.19)
project(HashSyncNativeValidation LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_FLAGS_RELEASE "-O2")

set(BSV_COMMIT "6504a3aff65ba97c0f6c80962b033e35ecbfed4b")
set(BSV_SOURCE_DIR "" CACHE PATH "Clean pinned official bitcoin-sv checkout")
if(NOT EXISTS "${BSV_SOURCE_DIR}/src/script/interpreter.cpp")
  message(FATAL_ERROR "Set BSV_SOURCE_DIR to the pinned official source checkout")
endif()
find_package(Git REQUIRED)
execute_process(COMMAND ${GIT_EXECUTABLE} rev-parse HEAD
  WORKING_DIRECTORY "${BSV_SOURCE_DIR}" OUTPUT_VARIABLE observed_commit
  OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
if(NOT observed_commit STREQUAL BSV_COMMIT)
  message(FATAL_ERROR "Unexpected BSV source revision: ${observed_commit}")
endif()
execute_process(COMMAND ${GIT_EXECUTABLE} diff --exit-code HEAD -- src
  WORKING_DIRECTORY "${BSV_SOURCE_DIR}" RESULT_VARIABLE dirty_source)
if(NOT dirty_source EQUAL 0)
  message(FATAL_ERROR "BSV source must be unmodified")
endif()

if(POLICY CMP0167)
  cmake_policy(SET CMP0167 OLD)
endif()
set(Boost_NO_BOOST_CMAKE ON)
find_package(Boost 1.74 REQUIRED COMPONENTS chrono)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
set(BSV_SRC "${BSV_SOURCE_DIR}/src")
list(APPEND CMAKE_MODULE_PATH "${BSV_SOURCE_DIR}/cmake/modules")

# Build the upstream configuration and cryptographic targets unchanged.
function(enable_coverage target)
endfunction()
set(ENABLE_CLANG_TIDY OFF)
set(BUILD_BITCOIN_WALLET OFF)
set(BUILD_BITCOIN_ZMQ OFF)
set(CRYPTO_USE_ASM OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXHAUSTIVE_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_CTIME_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_RECOVERY ON CACHE BOOL "" FORCE)
set(SECP256K1_INSTALL OFF CACHE BOOL "" FORCE)
set(UNIVALUE_BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory("${BSV_SRC}/config" "upstream/config")
add_subdirectory("${BSV_SRC}/crypto" "upstream/crypto")
add_subdirectory("${BSV_SRC}/secp256k1" "upstream/secp256k1")
add_subdirectory("${BSV_SRC}/univalue" "upstream/univalue")

# Original production implementation files; no reimplemented VM/checker.
add_library(bsv_interpreter STATIC
  "${BSV_SRC}/arith_uint256.cpp"
  "${BSV_SRC}/big_int.cpp"
  "${BSV_SRC}/configscriptpolicy.cpp"
  "${BSV_SRC}/hash.cpp"
  "${BSV_SRC}/primitives/transaction.cpp"
  "${BSV_SRC}/protocol_era.cpp"
  "${BSV_SRC}/pubkey.cpp"
  "${BSV_SRC}/rpc/text_writer.cpp"
  "${BSV_SRC}/script/conditional_tracker.cpp"
  "${BSV_SRC}/script/interpreter.cpp"
  "${BSV_SRC}/script/limitedstack.cpp"
  "${BSV_SRC}/script/opcodes.cpp"
  "${BSV_SRC}/script/script.cpp"
  "${BSV_SRC}/script/script_error.cpp"
  "${BSV_SRC}/script/script_flags.cpp"
  "${BSV_SRC}/script/script_num.cpp"
  "${BSV_SRC}/support/cleanse.cpp"
  "${BSV_SRC}/taskcancellation.cpp"
  "${BSV_SRC}/uint256.cpp"
  "${BSV_SRC}/utilstrencodings.cpp")
target_include_directories(bsv_interpreter PUBLIC
  "${BSV_SRC}" "${BSV_SRC}/secp256k1/include" "${CMAKE_CURRENT_BINARY_DIR}/upstream")
target_compile_definitions(bsv_interpreter PUBLIC HAVE_CONFIG_H)
target_link_libraries(bsv_interpreter PUBLIC crypto secp256k1 Boost::chrono OpenSSL::Crypto Threads::Threads)

add_executable(hashsync_native_check check.cpp)
target_compile_definitions(hashsync_native_check PRIVATE HASHSYNC_BSV_COMMIT="${BSV_COMMIT}")
target_link_libraries(hashsync_native_check PRIVATE bsv_interpreter univalue)
