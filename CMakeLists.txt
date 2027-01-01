cmake_minimum_required(VERSION 3.24)

project(UgaritFramwork VERSION 1.0.0 LANGUAGES C CXX)

if(CMAKE_C_COMPILER_ID STREQUAL "GNU" AND CMAKE_C_COMPILER_VERSION VERSION_LESS "14.2")
    message(FATAL_ERROR
        "Ugarit-Framwork requires GCC >= 14.2 for C23 internals (found ${CMAKE_C_COMPILER_VERSION}). "
        "On Ubuntu 24.04, configure with -DCMAKE_C_COMPILER=gcc-14 -DCMAKE_CXX_COMPILER=g++-14.")
endif()
if(CMAKE_C_COMPILER_ID MATCHES "Clang" AND CMAKE_C_COMPILER_VERSION VERSION_LESS "18.1")
    message(FATAL_ERROR
        "Ugarit-Framwork requires Clang >= 18.1 (found ${CMAKE_C_COMPILER_VERSION}).")
endif()

include(CheckCSourceCompiles)
set(_UGARIT_SAVED_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS}")
set(CMAKE_REQUIRED_FLAGS "-std=c23")
check_c_source_compiles("
#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 202000L
#error \"C23 (-std=c23) macro floor not met\"
#endif
static_assert(1);
int main(void) {
    bool ok = true;
    const void *p = nullptr;
    return (ok && p == nullptr) ? 0 : 1;
}
" UGARIT_HAVE_C23_FEATURES)
set(CMAKE_REQUIRED_FLAGS "${_UGARIT_SAVED_REQUIRED_FLAGS}")
if(NOT UGARIT_HAVE_C23_FEATURES)
    message(FATAL_ERROR
        "Compiler ${CMAKE_C_COMPILER_ID} ${CMAKE_C_COMPILER_VERSION} failed the C23 feature probe "
        "(requires __STDC_VERSION__ >= 202000L, single-arg static_assert, bool, nullptr under -std=c23).")
endif()

option(UGARIT_WERROR "Treat compiler warnings as errors (ON in dev/CI presets, OFF for packagers)" OFF)
set(UGARIT_EDITION "Enterprise" CACHE STRING "Ugarit edition: Enterprise or Lite")
set_property(CACHE UGARIT_EDITION PROPERTY STRINGS "Enterprise" "Lite")
option(UGARIT_ENABLE_ASAN "Enable AddressSanitizer + UndefinedBehaviorSanitizer (Linux/Clang)" OFF)
option(UGARIT_ENABLE_TSAN "Enable ThreadSanitizer (Linux/Clang; mutually exclusive with ASan)" OFF)
option(UGARIT_REQUIRE_OPENSSL4 "Require OpenSSL >= 4.0 at configure time (for linux-clang-openssl4)" OFF)
option(UGARIT_ENABLE_PKCS11 "Enable PKCS#11 KEK wrap/unwrap support" OFF)
option(UGARIT_ENABLE_IO_URING "Enable optional Linux io_uring async I/O backend (Gate C9)" OFF)
option(UGARIT_STRICT_TOOLCHAIN_PINS "Fail Gate C1 pin check if any OCI digest or MSYS2 hash is missing" ON)
option(UGARIT_BUILD_TESTS "Build and register Gate C1 conformance tests" ON)
option(UGARIT_BUILD_FUZZERS "Build libFuzzer targets (requires Clang on Linux)" OFF)

# Subproject safety: when Ugarit-Framwork is consumed via add_subdirectory() (e.g. the
# Ugarit-DBMS git submodule), its own tests, fuzzers, SBOM/tooling gates and install
# rules stay off unless explicitly requested. A consumer's UGARIT_BUILD_TESTS=ON then
# only enables the consumer's tests.
if(PROJECT_IS_TOP_LEVEL)
    set(_UGARIT_FW_TESTS_DEFAULT ${UGARIT_BUILD_TESTS})
    set(_UGARIT_FW_FUZZERS_DEFAULT ${UGARIT_BUILD_FUZZERS})
else()
    set(_UGARIT_FW_TESTS_DEFAULT OFF)
    set(_UGARIT_FW_FUZZERS_DEFAULT OFF)
endif()
option(UGARIT_FRAMEWORK_BUILD_TESTS "Build Ugarit-Framwork's own Gate C1-C8 tests" ${_UGARIT_FW_TESTS_DEFAULT})
option(UGARIT_FRAMEWORK_BUILD_FUZZERS "Build Ugarit-Framwork's own libFuzzer targets" ${_UGARIT_FW_FUZZERS_DEFAULT})
option(UGARIT_FRAMEWORK_INSTALL "Generate Ugarit-Framwork install rules" ${PROJECT_IS_TOP_LEVEL})

if(UGARIT_ENABLE_ASAN AND UGARIT_ENABLE_TSAN)
    message(FATAL_ERROR "UGARIT_ENABLE_ASAN and UGARIT_ENABLE_TSAN cannot be enabled together")
endif()

if(NOT UGARIT_EDITION STREQUAL "Enterprise" AND NOT UGARIT_EDITION STREQUAL "Lite")
    message(FATAL_ERROR "UGARIT_EDITION must be 'Enterprise' or 'Lite', got '${UGARIT_EDITION}'")
endif()

set(UGARIT_COMMON_WARNING_FLAGS -Wall -Wextra -Wpedantic)
if(UGARIT_WERROR)
    list(APPEND UGARIT_COMMON_WARNING_FLAGS -Werror)
endif()

set(UGARIT_SANITIZER_FLAGS "")
if(UGARIT_ENABLE_ASAN)
    set(UGARIT_SANITIZER_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer)
elseif(UGARIT_ENABLE_TSAN)
    set(UGARIT_SANITIZER_FLAGS -fsanitize=thread -fno-omit-frame-pointer)
endif()

if(UGARIT_REQUIRE_OPENSSL4)
    find_package(OpenSSL 4.0 REQUIRED)
else()
    find_package(OpenSSL 3.0 REQUIRED)
endif()
find_package(Threads REQUIRED)

add_library(ugarit_framework STATIC
    src/c/abi_core.c
    src/c/cpu_features.c
    src/c/platform_io.c
    src/c/crypto_openssl.c
    src/c/wire_frame.c
    src/cpp/status.cpp
    src/cpp/host_filesystem.cpp
    src/cpp/iouring_filesystem.cpp
    src/cpp/fault_filesystem.cpp
    src/cpp/keystore.cpp
    src/cpp/keystore_pkcs11.cpp
    src/cpp/manifest.cpp
    src/cpp/wal.cpp
    src/cpp/checkpoint.cpp
    src/cpp/backup_store.cpp
    src/cpp/lock_manager.cpp
    src/cpp/lz.cpp
    src/cpp/page_store.cpp
    src/cpp/storage_engine.cpp
    src/cpp/prepared.cpp
    src/cpp/removal.cpp
    src/cpp/placement.cpp
    src/cpp/cluster.cpp
    src/cpp/cluster_balance.cpp
    src/cpp/cluster_fragments.cpp
    src/cpp/page_pack.cpp
    src/cpp/zstd.cpp
    src/cpp/raft.cpp
    src/cpp/mvcc.cpp
    src/cpp/catalog.cpp
    src/cpp/auth.cpp
    src/cpp/scram.cpp
    src/cpp/scheduler.cpp
    src/cpp/spill_file.cpp
    src/cpp/network.cpp
    src/cpp/http.cpp
    src/cpp/status_page.cpp
    src/cpp/host_load.cpp
    src/cpp/tls_context.cpp
    src/cpp/wire_message.cpp
    src/cpp/frame_server.cpp
    src/cpp/frame_client.cpp
    src/cpp/alerts.cpp
    src/cpp/alert_channels.cpp
    src/cpp/row_set.cpp
    src/cpp/batches.cpp
    src/cpp/column_blocks.cpp
    src/cpp/indexes.cpp
    src/cpp/logical_types.cpp
    src/cpp/column_store.cpp
    src/cpp/config_file.cpp
    src/cpp/confined_process.cpp
    src/cpp/json.cpp
    src/cpp/secret_file.cpp
    src/cpp/kafka.cpp
    src/cpp/models.cpp
    src/cpp/odbc.cpp
    src/cpp/postgres_client.cpp
    src/cpp/xml.cpp
    src/cpp/geometry.cpp
    src/cpp/vectors.cpp
    src/cpp/regex.cpp
    src/cpp/cron.cpp
    src/cpp/functions.cpp
    src/cpp/earth.cpp
    src/cpp/times.cpp
    src/cpp/parquet.cpp
    src/cpp/text_search.cpp
    src/cpp/onnx.cpp
    src/cpp/training.cpp
    src/cpp/forecasting.cpp
    src/cpp/components.cpp
    src/cpp/extensions.cpp
    src/cpp/extension_hub.cpp
    src/cpp/released_apis.cpp
    src/cpp/use_log.cpp
)

add_library(ugarit::framework ALIAS ugarit_framework)

# Zstandard is built in. Its names stay hidden, because a program that loads the ODBC driver can have its own copy.
file(GLOB UGARIT_ZSTD_SOURCES CONFIGURE_DEPENDS
    third_party/zstd/lib/common/*.c third_party/zstd/lib/compress/*.c third_party/zstd/lib/decompress/*.c)
add_library(ugarit_zstd OBJECT ${UGARIT_ZSTD_SOURCES})
set_target_properties(ugarit_zstd PROPERTIES C_STANDARD 11 C_VISIBILITY_PRESET hidden POSITION_INDEPENDENT_CODE ON)
target_compile_definitions(ugarit_zstd PRIVATE ZSTD_DISABLE_ASM=1 ZSTDLIB_VISIBLE= ZSTDERRORLIB_VISIBLE=)
target_compile_options(ugarit_zstd PRIVATE ${UGARIT_SANITIZER_FLAGS})
target_sources(ugarit_framework PRIVATE $<TARGET_OBJECTS:ugarit_zstd>)
target_include_directories(ugarit_framework SYSTEM PRIVATE third_party/zstd/lib)

target_include_directories(ugarit_framework
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

set_target_properties(ugarit_framework PROPERTIES
    C_STANDARD 23
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)

if(UGARIT_EDITION STREQUAL "Lite")
    target_compile_definitions(ugarit_framework PUBLIC UGARIT_EDITION_LITE=1)
else()
    target_compile_definitions(ugarit_framework PUBLIC UGARIT_EDITION_ENTERPRISE=1)
endif()

set_source_files_properties(src/cpp/components.cpp PROPERTIES COMPILE_DEFINITIONS "UGARIT_FRAMEWORK_VERSION=\"${UgaritFramwork_VERSION}\"")
if(UGARIT_REQUIRE_OPENSSL4)
    target_compile_definitions(ugarit_framework PRIVATE UGARIT_HAS_OPENSSL4=1)
endif()

target_link_libraries(ugarit_framework PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
if(WIN32)
    target_link_libraries(ugarit_framework PRIVATE ws2_32 advapi32 crypt32)
elseif(UNIX)
    target_link_libraries(ugarit_framework PRIVATE ${CMAKE_DL_LIBS})
endif()

if(UGARIT_ENABLE_PKCS11)
    target_compile_definitions(ugarit_framework PRIVATE UGARIT_HAS_PKCS11=1)
    if(NOT WIN32 AND UGARIT_FRAMEWORK_BUILD_TESTS)
        find_library(UGARIT_SOFTHSM2_LIB NAMES softhsm2 PATH_SUFFIXES softhsm)
        if(NOT UGARIT_SOFTHSM2_LIB)
            message(FATAL_ERROR
                "UGARIT_ENABLE_PKCS11=ON on Linux requires SoftHSM2 (libsofthsm2.so) for linux-clang-pkcs11 CI.")
        endif()
    endif()
endif()

if(UGARIT_ENABLE_IO_URING)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR "UGARIT_ENABLE_IO_URING=ON is only supported on Linux")
    endif()
    find_library(UGARIT_URING_LIB NAMES uring REQUIRED)
    find_path(UGARIT_URING_INCLUDE_DIR NAMES liburing.h REQUIRED)
    target_compile_definitions(ugarit_framework PRIVATE UGARIT_HAS_IO_URING=1)
    target_include_directories(ugarit_framework PRIVATE ${UGARIT_URING_INCLUDE_DIR})
    target_link_libraries(ugarit_framework PRIVATE ${UGARIT_URING_LIB})
endif()

target_compile_options(ugarit_framework PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
if(UGARIT_SANITIZER_FLAGS)
    target_link_options(ugarit_framework PUBLIC ${UGARIT_SANITIZER_FLAGS})
endif()

if(UGARIT_FRAMEWORK_BUILD_TESTS)
    include(CTest)

    add_executable(c1_abi_c17_test tests/test_abi_c17.c)
    set_target_properties(c1_abi_c17_test PROPERTIES
        C_STANDARD 17
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
    target_link_libraries(c1_abi_c17_test PRIVATE ugarit_framework)
    target_compile_options(c1_abi_c17_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME c1_abi_c17_test COMMAND c1_abi_c17_test)

    add_executable(c1_c23_internal_test tests/test_c23_internal.c)
    set_target_properties(c1_c23_internal_test PROPERTIES
        C_STANDARD 23
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
    target_link_libraries(c1_c23_internal_test PRIVATE ugarit_framework)
    target_compile_options(c1_c23_internal_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME c1_c23_internal_test COMMAND c1_c23_internal_test)

    add_executable(c1_status_cpp20_test tests/test_status_cpp20.cpp)
    set_target_properties(c1_status_cpp20_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c1_status_cpp20_test PRIVATE ugarit_framework)
    target_compile_options(c1_status_cpp20_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME c1_status_cpp20_test COMMAND c1_status_cpp20_test)

    find_package(Python3 COMPONENTS Interpreter REQUIRED)
    execute_process(
        COMMAND ${Python3_EXECUTABLE} -c "import cffi"
        RESULT_VARIABLE _UGARIT_CFFI_RC
        OUTPUT_QUIET
        ERROR_QUIET
    )
    if(NOT _UGARIT_CFFI_RC EQUAL 0)
        message(FATAL_ERROR
            "Python3 'cffi' package is required for c1_cffi_abi_gate (install python3-cffi or pip install cffi).")
    endif()

    add_test(
        NAME c1_cffi_abi_gate
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cffi_abi.py
            --compiler ${CMAKE_C_COMPILER}
            --header ${CMAKE_CURRENT_SOURCE_DIR}/include/ugarit/framework/ugarit_abi.h
    )

    set(_PIN_MODE_ARGS "")
    if(UGARIT_STRICT_TOOLCHAIN_PINS)
        list(APPEND _PIN_MODE_ARGS --strict)
    endif()
    add_test(
        NAME c1_toolchain_pins_check
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_toolchain_pins.py
            --pins ${CMAKE_CURRENT_SOURCE_DIR}/cmake/toolchain_pins.json
            ${_PIN_MODE_ARGS}
    )

    add_executable(c2_lock_helper tests/c2_lock_helper.cpp)
    set_target_properties(c2_lock_helper PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c2_lock_helper PRIVATE ugarit_framework)
    target_compile_options(c2_lock_helper PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})

    add_executable(c2_platform_io_test tests/test_platform_io.cpp)
    set_target_properties(c2_platform_io_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c2_platform_io_test PRIVATE ugarit_framework)
    target_compile_options(c2_platform_io_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME c2_platform_io_test COMMAND c2_platform_io_test $<TARGET_FILE:c2_lock_helper>)

    add_executable(c2_fault_fs_test tests/test_fault_filesystem.cpp)
    set_target_properties(c2_fault_fs_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c2_fault_fs_test PRIVATE ugarit_framework)
    target_compile_options(c2_fault_fs_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME c2_fault_fs_test COMMAND c2_fault_fs_test)

    add_executable(c3_crypto_kat_test tests/test_crypto_kat.cpp)
    set_target_properties(c3_crypto_kat_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c3_crypto_kat_test PRIVATE ugarit_framework OpenSSL::Crypto)
    target_compile_options(c3_crypto_kat_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME c3_crypto_kat_test COMMAND c3_crypto_kat_test)

    add_executable(c3_keystore_test tests/test_keystore.cpp)
    set_target_properties(c3_keystore_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c3_keystore_test PRIVATE ugarit_framework)
    target_compile_options(c3_keystore_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME c3_keystore_test COMMAND c3_keystore_test)

    add_library(c3_mock_pkcs11_module SHARED tests/mock_pkcs11_module.c)
    set_target_properties(c3_mock_pkcs11_module PROPERTIES
        C_STANDARD 23
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF
    )
    target_include_directories(c3_mock_pkcs11_module PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_options(c3_mock_pkcs11_module PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})

    add_executable(c3_pkcs11_test tests/test_pkcs11.cpp)
    set_target_properties(c3_pkcs11_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c3_pkcs11_test PRIVATE ugarit_framework)
    target_compile_options(c3_pkcs11_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME c3_pkcs11_test COMMAND c3_pkcs11_test $<TARGET_FILE:c3_mock_pkcs11_module>)
    if(UGARIT_SOFTHSM2_LIB)
        add_test(NAME c3_pkcs11_softhsm_test COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_softhsm.sh $<TARGET_FILE:c3_pkcs11_test> ${UGARIT_SOFTHSM2_LIB})
    endif()

    add_executable(c3_crypto_cli tests/c3_crypto_cli.cpp)
    set_target_properties(c3_crypto_cli PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c3_crypto_cli PRIVATE ugarit_framework)
    target_compile_options(c3_crypto_cli PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(
        NAME c3_crypto_diff_test
        COMMAND ${Python3_EXECUTABLE}
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_crypto_diff.py
            --cli $<TARGET_FILE:c3_crypto_cli>
    )

    add_executable(c4_wal_crash_matrix_test tests/test_wal_crash_matrix.cpp)
    set_target_properties(c4_wal_crash_matrix_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c4_wal_crash_matrix_test PRIVATE ugarit_framework)
    target_compile_options(c4_wal_crash_matrix_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME c4_wal_crash_matrix_test COMMAND c4_wal_crash_matrix_test)

    add_executable(c4_wal_benchmark_test tests/test_wal_benchmark.cpp)
    set_target_properties(c4_wal_benchmark_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c4_wal_benchmark_test PRIVATE ugarit_framework)
    target_compile_options(c4_wal_benchmark_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME c4_wal_benchmark_test COMMAND c4_wal_benchmark_test)

    add_executable(c4_sigkill_helper tests/c4_sigkill_helper.cpp)
    set_target_properties(c4_sigkill_helper PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c4_sigkill_helper PRIVATE ugarit_framework)
    target_compile_options(c4_sigkill_helper PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})

    add_executable(c4_wal_sigkill_test tests/test_wal_sigkill.cpp)
    set_target_properties(c4_wal_sigkill_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c4_wal_sigkill_test PRIVATE ugarit_framework)
    target_compile_options(c4_wal_sigkill_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME c4_wal_sigkill_test COMMAND c4_wal_sigkill_test $<TARGET_FILE:c4_sigkill_helper>)

    add_executable(c5_backup_store_test tests/test_backup_store.cpp)
    set_target_properties(c5_backup_store_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c5_backup_store_test PRIVATE ugarit_framework)
    target_compile_options(c5_backup_store_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME c5_backup_store_test COMMAND c5_backup_store_test)

    add_executable(c6_mvcc_catalog_test tests/test_mvcc_catalog.cpp)
    set_target_properties(c6_mvcc_catalog_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c6_mvcc_catalog_test PRIVATE ugarit_framework)
    target_compile_options(c6_mvcc_catalog_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME c6_mvcc_catalog_test COMMAND c6_mvcc_catalog_test)

    add_executable(c6_page_store_test tests/test_page_store.cpp)
    set_target_properties(c6_page_store_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c6_page_store_test PRIVATE ugarit_framework)
    target_compile_options(c6_page_store_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    # One test for each part, so that they run side by side.
    foreach(part lz zstd random_changes_1 random_changes_2 random_changes_3 random_changes_4 random_changes_5 random_changes_6
                 file_does_not_grow power_loss damage_and_keys new_key readers_and_writer)
        add_test(NAME c6_page_store_test_${part} COMMAND c6_page_store_test ${part})
    endforeach()

    add_executable(c6_mvcc_pages_test tests/test_mvcc_pages.cpp)
    set_target_properties(c6_mvcc_pages_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c6_mvcc_pages_test PRIVATE ugarit_framework)
    target_compile_options(c6_mvcc_pages_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    foreach(part same_as_memory_1 same_as_memory_2 same_as_memory_3 same_as_memory_4
                 old_readers large_transaction_0 large_transaction_1 large_transaction_2 large_transaction_3 nothing_readable backup_and_restore smaller_file checkpoint_fails stored_bytes in_use)
        add_test(NAME c6_mvcc_pages_test_${part} COMMAND c6_mvcc_pages_test ${part})
    endforeach()

    foreach(name released_apis functions extension_hub vectors extensions use_log components forecasting confined_process decimal_math helpers statement_limits formats models_rows column_tables frame_server storage_engine prepared cluster)
        add_executable(c11_${name}_test tests/test_${name}.cpp)
        set_target_properties(c11_${name}_test PROPERTIES
            CXX_STANDARD 20
            CXX_STANDARD_REQUIRED ON
            CXX_EXTENSIONS OFF
        )
        target_link_libraries(c11_${name}_test PRIVATE ugarit_framework OpenSSL::SSL OpenSSL::Crypto)
        target_compile_options(c11_${name}_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
        add_test(NAME c11_${name}_test COMMAND c11_${name}_test)
    endforeach()
    # The public header and released-apis.json must say the same.
    add_test(NAME c11_released_apis_of_framework COMMAND c11_released_apis_test ${CMAKE_CURRENT_SOURCE_DIR}/released-apis.json
             ${CMAKE_CURRENT_SOURCE_DIR}/include/ugarit/framework/ugarit_abi.h)
    if(WIN32)
        # It starts a copy of itself where no DLL can be found.
        target_link_options(c11_confined_process_test PRIVATE -static)
    endif()

    foreach(name raft common_log)
        add_executable(c10_${name}_test tests/test_${name}.cpp)
        set_target_properties(c10_${name}_test PROPERTIES
            CXX_STANDARD 20
            CXX_STANDARD_REQUIRED ON
            CXX_EXTENSIONS OFF
        )
        target_link_libraries(c10_${name}_test PRIVATE ugarit_framework)
        target_compile_options(c10_${name}_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    endforeach()
    foreach(first 1 61 121)
        add_test(NAME c10_raft_test_${first} COMMAND c10_raft_test ${first} 60)
    endforeach()
    # The first seed and how many
    foreach(first 1 21 41)
        add_test(NAME c10_common_log_test_${first} COMMAND c10_common_log_test ${first} 20)
    endforeach()
    add_test(NAME c10_common_log_test_commits COMMAND c10_common_log_test commits)
    add_test(NAME c10_common_log_test_places COMMAND c10_common_log_test places 1 8)

    add_executable(c7_tls_scram_wire_test tests/test_tls_scram_wire.cpp)
    set_target_properties(c7_tls_scram_wire_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c7_tls_scram_wire_test PRIVATE ugarit_framework OpenSSL::SSL OpenSSL::Crypto)
    target_compile_options(c7_tls_scram_wire_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME c7_tls_scram_wire_test COMMAND c7_tls_scram_wire_test)

    add_executable(c8_fuzz_corpus_replay_test
        fuzz/corpus_replay_main.cpp
        fuzz/fuzz_wire_frame.cpp
        fuzz/fuzz_manifest_backup.cpp
        fuzz/fuzz_scram_gateway.cpp
        fuzz/fuzz_wal_recovery.cpp
    )
    set_target_properties(c8_fuzz_corpus_replay_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c8_fuzz_corpus_replay_test PRIVATE ugarit_framework)
    target_compile_options(c8_fuzz_corpus_replay_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(
        NAME c8_fuzz_corpus_replay_test
        COMMAND c8_fuzz_corpus_replay_test ${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus
    )

    find_package(Python3 COMPONENTS Interpreter REQUIRED)
    add_test(
        NAME c8_sbom_gate_test
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/scripts/generate_sbom.py --verify
    )

    add_executable(c9_iouring_cpu_test tests/test_c9_iouring_cpu.cpp)
    set_target_properties(c9_iouring_cpu_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
    target_link_libraries(c9_iouring_cpu_test PRIVATE ugarit_framework)
    target_compile_options(c9_iouring_cpu_test PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} ${UGARIT_SANITIZER_FLAGS})
    add_test(NAME c9_iouring_cpu_test COMMAND c9_iouring_cpu_test)
endif()

if(UGARIT_FRAMEWORK_BUILD_FUZZERS)
    foreach(_fuzzer_target IN ITEMS
        fuzz_wire_frame
        fuzz_manifest_backup
        fuzz_scram_gateway
        fuzz_wal_recovery
    )
        add_executable(${_fuzzer_target} fuzz/${_fuzzer_target}.cpp)
        set_target_properties(${_fuzzer_target} PROPERTIES
            CXX_STANDARD 20
            CXX_STANDARD_REQUIRED ON
            CXX_EXTENSIONS OFF
        )
        target_compile_definitions(${_fuzzer_target} PRIVATE UGARIT_LIBFUZZER_MAIN=1)
        target_link_libraries(${_fuzzer_target} PRIVATE ugarit_framework)
        target_compile_options(${_fuzzer_target} PRIVATE ${UGARIT_COMMON_WARNING_FLAGS} -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
        target_link_options(${_fuzzer_target} PRIVATE -fsanitize=fuzzer,address,undefined)
    endforeach()
endif()

if(UGARIT_FRAMEWORK_INSTALL)
    install(TARGETS ugarit_framework
        EXPORT ugarit_frameworkTargets
        ARCHIVE DESTINATION lib
    )
    install(DIRECTORY include/ugarit DESTINATION include)
endif()
