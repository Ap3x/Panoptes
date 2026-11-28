# Purpose: Builds the Panoptes AMSI provider (PanoptesAmsix64.dll, and PanoptesAmsix86.dll for
#          32-bit AMSI hosts such as SysWOW64 PowerShell and 32-bit Office) plus its test,
#          Test_PanoptesAmsi<arch>.exe. Only the Windows SDK is needed (no vcpkg packages).
# Target:  Windows 10 22H2 (build 19045) x64/x86. Lab use only.
cmake_minimum_required(VERSION 3.21)
project(PanoptesAmsi
    VERSION 1.0
    DESCRIPTION "Panoptes AMSI provider"
    LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Static CRT: the DLL is loaded into arbitrary processes, so it must not depend on a VC runtime
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

if(NOT DEFINED PANOPTES_BIN_DIR)
    set(PANOPTES_BIN_DIR "${CMAKE_SOURCE_DIR}/bin")
endif()

if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(AMSI_ARCH x64)
else()
    set(AMSI_ARCH x86)
endif()
set(AMSI_TARGET ${PROJECT_NAME}${AMSI_ARCH})

add_library(${AMSI_TARGET} SHARED
    src/dllmain.cpp
    src/amsi_provider.cpp
    src/amsi_trace.cpp
    src/PanoptesAmsi.def
    include/amsi_provider.h
    include/amsi_trace.hpp
)
set_target_properties(${AMSI_TARGET} PROPERTIES
    OUTPUT_NAME "${AMSI_TARGET}"
    RUNTIME_OUTPUT_DIRECTORY "${PANOPTES_BIN_DIR}/${PRESET_NAME}")
target_include_directories(${AMSI_TARGET} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(${AMSI_TARGET} PRIVATE
    $<$<CONFIG:Debug>:_DEBUG>
    WIN32_LEAN_AND_MEAN
    UNICODE _UNICODE)
target_link_libraries(${AMSI_TARGET} PRIVATE ole32 advapi32 bcrypt)
if(MSVC)
    target_compile_options(${AMSI_TARGET} PRIVATE /W4 /guard:cf $<$<CONFIG:Release>:/O2>)
    target_link_options(${AMSI_TARGET} PRIVATE /guard:cf)
endif()

# The test is always built: it is small and is how the provider is validated on the target
add_executable(Test_PanoptesAmsi${AMSI_ARCH} test/Test_PanoptesAmsi.cpp)
set_target_properties(Test_PanoptesAmsi${AMSI_ARCH} PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${PANOPTES_BIN_DIR}/$<CONFIG>/tests")
target_include_directories(Test_PanoptesAmsi${AMSI_ARCH} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(Test_PanoptesAmsi${AMSI_ARCH} PRIVATE
    WIN32_LEAN_AND_MEAN UNICODE _UNICODE)
target_link_libraries(Test_PanoptesAmsi${AMSI_ARCH} PRIVATE amsi ole32)

# From the main (x64) project, also build the x86 DLL as a Win32 sub-build of this folder. It
# needs no vcpkg packages, so no toolchain file is passed
if(CMAKE_SIZEOF_VOID_P EQUAL 8 AND NOT PROJECT_IS_TOP_LEVEL)
    include(ExternalProject)
    ExternalProject_Add(${PROJECT_NAME}x86
        SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}"
        BINARY_DIR "${CMAKE_CURRENT_BINARY_DIR}/x86"
        CMAKE_GENERATOR "${CMAKE_GENERATOR}"
        CMAKE_GENERATOR_PLATFORM Win32
        CMAKE_ARGS
            -DPANOPTES_BIN_DIR=${PANOPTES_BIN_DIR}
            -DPRESET_NAME=${PRESET_NAME}
        BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR> --config $<CONFIG>
        INSTALL_COMMAND ""
        BUILD_ALWAYS ON
    )
endif()
