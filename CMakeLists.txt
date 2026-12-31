# Copyright (c) 2026 QuanuX
# SPDX-License-Identifier: AGPL-3.0-only
cmake_minimum_required(VERSION 3.31)
project(HiveDBRecovery VERSION 0.2.0 LANGUAGES CXX)
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
option(BUILD_TESTING "Run local recovery and crash tests" OFF)
find_package(HiveDBFence 0.2.0 EXACT CONFIG REQUIRED)
find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
add_compile_options(-Wall -Wextra -Wpedantic -Werror)
add_library(recovery STATIC src/recovery.cpp)
add_library(HiveDB::recovery ALIAS recovery)
set_target_properties(recovery PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(recovery PUBLIC cxx_std_26)
target_include_directories(recovery PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
target_link_libraries(recovery PUBLIC HiveDB::fence PRIVATE OpenSSL::Crypto)

set(package_dir "${CMAKE_INSTALL_LIBDIR}/cmake/HiveDBRecovery")
install(FILES LICENSE NOTICE DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/HiveDBRecovery")
install(FILES README.md DESTINATION "${CMAKE_INSTALL_DATADIR}/doc/HiveDBRecovery")
install(TARGETS recovery EXPORT HiveDBRecoveryTargets ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
install(FILES include/hivedb/recovery.hpp DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/hivedb")
install(EXPORT HiveDBRecoveryTargets NAMESPACE HiveDB:: DESTINATION "${package_dir}")
configure_package_config_file(cmake/HiveDBRecoveryConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/HiveDBRecoveryConfig.cmake" INSTALL_DESTINATION "${package_dir}")
write_basic_package_version_file("${CMAKE_CURRENT_BINARY_DIR}/HiveDBRecoveryConfigVersion.cmake"
    COMPATIBILITY ExactVersion)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/HiveDBRecoveryConfig.cmake"
              "${CMAKE_CURRENT_BINARY_DIR}/HiveDBRecoveryConfigVersion.cmake"
        DESTINATION "${package_dir}")

if(BUILD_TESTING)
    enable_testing()
    add_executable(recovery_test tests/recovery.cpp)
    target_link_libraries(recovery_test PRIVATE HiveDB::recovery)
    add_executable(recovery_crash tests/crash.cpp src/recovery.cpp)
    target_include_directories(recovery_crash PRIVATE include)
    target_compile_definitions(recovery_crash PRIVATE HIVEDB_RECOVERY_FAULT_TEST=1)
    target_link_libraries(recovery_crash PRIVATE HiveDB::fence OpenSSL::Crypto)
    add_test(NAME recovery COMMAND recovery_test)
    add_test(NAME recovery_crash COMMAND recovery_crash)
    set_tests_properties(recovery recovery_crash PROPERTIES TIMEOUT 120)
endif()
