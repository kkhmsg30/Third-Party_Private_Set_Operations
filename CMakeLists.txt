cmake_minimum_required(VERSION 3.20)

project(tp_artifact VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(TPPSI_VOLE_PREFIX "/opt/tppsi/vole" CACHE PATH
    "Prefix containing the pinned Vole-PSI/libOTe/cryptoTools installation")
set(TPPSI_SECURE_JOIN_PREFIX "/opt/tppsi/secure-join" CACHE PATH
    "Prefix containing the pinned secure-join installation")

if(NOT TPPSI_VOLE_PREFIX)
    message(FATAL_ERROR "TPPSI_VOLE_PREFIX is required")
endif()
if(NOT TPPSI_SECURE_JOIN_PREFIX)
    message(FATAL_ERROR "TPPSI_SECURE_JOIN_PREFIX is required")
endif()

list(PREPEND CMAKE_PREFIX_PATH
    "${TPPSI_VOLE_PREFIX}"
    "${TPPSI_SECURE_JOIN_PREFIX}")
set(SODIUM_MONTGOMERY OFF CACHE BOOL
    "Use libsodium's Montgomery field backend" FORCE)

find_package(volePSI CONFIG REQUIRED NO_DEFAULT_PATH
    PATHS "${TPPSI_VOLE_PREFIX}/lib/cmake/volePSI")

set(_fast_tp_secure_join_targets
    "${TPPSI_SECURE_JOIN_PREFIX}/lib/cmake/secureJoin/secureJoinTargets.cmake")
find_package(secureJoin CONFIG QUIET NO_DEFAULT_PATH
    PATHS "${TPPSI_SECURE_JOIN_PREFIX}/lib/cmake/secureJoin")
if(NOT TARGET visa::secureJoin)
    if(NOT EXISTS "${_fast_tp_secure_join_targets}")
        message(FATAL_ERROR "secure-join target export was not found")
    endif()
    include("${_fast_tp_secure_join_targets}")
endif()

add_library(fast-tp-peqt STATIC src/fast_tp/peqt.cpp)
target_include_directories(fast-tp-peqt PUBLIC include)
target_link_libraries(fast-tp-peqt PUBLIC visa::volePSI)
target_compile_options(fast-tp-peqt PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

add_library(fast-tp-protocol STATIC
    src/fast_tp/protocol.cpp
    src/fast_tp/timer.cpp)
target_include_directories(fast-tp-protocol PUBLIC include)
target_include_directories(fast-tp-protocol SYSTEM PRIVATE
    "${TPPSI_SECURE_JOIN_PREFIX}/include/secureJoin")
target_link_libraries(fast-tp-protocol PUBLIC visa::volePSI PRIVATE visa::secureJoin fast-tp-peqt)

add_library(shuffle-backend STATIC
    src/shuffle_backend/common/permute.cpp
    src/shuffle_backend/shuffle/MShuffle.cpp
    src/shuffle_backend/shuffle/ShareCorrelationGen.cpp)
target_link_libraries(shuffle-backend PUBLIC visa::volePSI)
add_library(fast-tp-shuffle STATIC src/fast_tp/shuffle.cpp)
target_include_directories(fast-tp-shuffle PUBLIC include PRIVATE src)
target_link_libraries(fast-tp-shuffle PUBLIC shuffle-backend)
target_compile_options(fast-tp-shuffle PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
target_link_libraries(fast-tp-protocol PRIVATE fast-tp-shuffle)
target_compile_options(fast-tp-protocol PRIVATE
    -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|i.86")
    target_compile_options(fast-tp-peqt PUBLIC -mpclmul -maes -msse2 -msse4.1)
    target_compile_options(fast-tp-protocol PRIVATE -mpclmul -maes -msse2 -msse4.1)
    target_compile_options(fast-tp-shuffle PUBLIC -mpclmul -maes -msse2 -msse4.1)
    target_compile_options(shuffle-backend PUBLIC -mpclmul -maes -msse2 -msse4.1)
endif()

add_library(fast-tp-psi-ca STATIC
    src/fast_tp/psi_ca.cpp
    src/fast_tp/psi_ca_timer.cpp)
# Pinned Binary Paxos reports gap overflow as an untyped file:line exception.
# Resolve that exact throw site from the installed header, so Encode=bot can
# be retried without swallowing unrelated runtime errors or hardcoding a line.
file(READ "${TPPSI_VOLE_PREFIX}/include/volePSI/PaxosImpl.h" _ca_paxos_impl)
string(REGEX MATCH "if \\(g > mG\\)[ \t\r\n]+throw RTE_LOC" _ca_gap_throw "${_ca_paxos_impl}")
if(NOT _ca_gap_throw)
    message(FATAL_ERROR "Unsupported Paxos gap-failure API; use the pinned Vole-PSI dependency")
endif()
string(FIND "${_ca_paxos_impl}" "${_ca_gap_throw}" _ca_gap_offset)
string(LENGTH "${_ca_gap_throw}" _ca_gap_length)
math(EXPR _ca_gap_end "${_ca_gap_offset} + ${_ca_gap_length}")
string(SUBSTRING "${_ca_paxos_impl}" 0 ${_ca_gap_end} _ca_gap_prefix)
string(REGEX MATCHALL "\n" _ca_gap_newlines "${_ca_gap_prefix}")
list(LENGTH _ca_gap_newlines _ca_gap_line)
math(EXPR _ca_gap_line "${_ca_gap_line} + 1")
target_compile_definitions(fast-tp-psi-ca PRIVATE
    FAST_TP_PAXOS_GAP_FAILURE="PaxosImpl.h:${_ca_gap_line}")
target_include_directories(fast-tp-psi-ca PUBLIC include)
target_include_directories(fast-tp-psi-ca SYSTEM PRIVATE
    "${TPPSI_SECURE_JOIN_PREFIX}/include/secureJoin")
target_link_libraries(fast-tp-psi-ca PUBLIC fast-tp-shuffle PRIVATE visa::secureJoin fast-tp-peqt)
target_compile_options(fast-tp-psi-ca PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)

# Zenodo pECRG calls OpenSSL's internal x86-64 x25519_scalar_mulx directly.
if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
    message(FATAL_ERROR "The selected Zenodo DDH backend requires x86-64")
endif()
set(TPPSI_OPENSSL_PREFIX "/opt/tppsi/openssl-3.0.22" CACHE PATH
    "Pinned OpenSSL with x25519_scalar_mulx exposed as in the Dockerfile")
if(NOT EXISTS "${TPPSI_OPENSSL_PREFIX}/lib/libcrypto.a")
    message(FATAL_ERROR "Build the pinned OpenSSL as shown in the Dockerfile, or set TPPSI_OPENSSL_PREFIX")
endif()
set(OPENSSL_ROOT_DIR "${TPPSI_OPENSSL_PREFIX}")
set(OPENSSL_USE_STATIC_LIBS TRUE)
set(OPENSSL_INCLUDE_DIR "${TPPSI_OPENSSL_PREFIX}/include" CACHE PATH "" FORCE)
set(OPENSSL_CRYPTO_LIBRARY "${TPPSI_OPENSSL_PREFIX}/lib/libcrypto.a" CACHE FILEPATH "" FORCE)
find_package(OpenSSL 3.0.22 EXACT REQUIRED COMPONENTS Crypto)
find_package(OpenMP REQUIRED COMPONENTS CXX)
include(CheckCXXSourceCompiles)
set(CMAKE_REQUIRED_LIBRARIES OpenSSL::Crypto)
unset(TPPSI_OPENSSL_HAS_MULX CACHE)
check_cxx_source_compiles("extern \"C\" void x25519_scalar_mulx(unsigned char*, const unsigned char*, const unsigned char*);
int main() { unsigned char a[32] = {}; x25519_scalar_mulx(a, a, a); }"
    TPPSI_OPENSSL_HAS_MULX)
unset(CMAKE_REQUIRED_LIBRARIES)
if(NOT TPPSI_OPENSSL_HAS_MULX)
    message(FATAL_ERROR "OpenSSL must expose x25519_scalar_mulx as required by the Zenodo readme")
endif()
add_library(comm-tp-ddh STATIC src/comm_tp/zenodo/curve25519.cpp)
target_include_directories(comm-tp-ddh PUBLIC src/comm_tp/zenodo)
target_link_libraries(comm-tp-ddh PUBLIC visa::volePSI OpenSSL::Crypto OpenMP::OpenMP_CXX)
# Upstream BytesToBlock aliases its SHA-256 byte array as an oc::block.
target_compile_options(comm-tp-ddh PRIVATE -fno-strict-aliasing)
add_library(comm-tp-protocol STATIC
    src/comm_tp/protocol.cpp
    src/comm_tp/timer.cpp)
target_include_directories(comm-tp-protocol PUBLIC include)
target_link_libraries(comm-tp-protocol PUBLIC visa::volePSI PRIVATE comm-tp-ddh)
target_compile_options(comm-tp-protocol PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
    target_compile_options(comm-tp-protocol PUBLIC -mpclmul -maes -msse2 -msse4.1)
endif()
# One synthetic benchmark executable for both protocol families.
add_executable(tp src/main.cpp src/benchmark_fixture.cpp)
target_include_directories(tp PRIVATE src/shuffle_backend)
target_link_libraries(tp PRIVATE fast-tp-protocol fast-tp-psi-ca comm-tp-protocol shuffle-backend)
target_compile_options(tp PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
install(TARGETS tp RUNTIME DESTINATION bin)

include(CTest)
if(BUILD_TESTING)
    add_executable(fast-tp-byte-labels-test tests/fast_tp_byte_labels.cpp)
    target_link_libraries(fast-tp-byte-labels-test PRIVATE fast-tp-peqt)
    add_test(NAME fast-tp-byte-labels COMMAND fast-tp-byte-labels-test)
    set_tests_properties(fast-tp-byte-labels PROPERTIES TIMEOUT 60)
    add_executable(comm-tp-ddh-test tests/comm_tp_ddh.cpp)
    target_link_libraries(comm-tp-ddh-test PRIVATE comm-tp-ddh)
    add_test(NAME comm-tp-ddh COMMAND comm-tp-ddh-test)
    set_tests_properties(comm-tp-ddh PROPERTIES TIMEOUT 60)
endif()
