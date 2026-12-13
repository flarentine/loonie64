# Injection fixtures for manual end-to-end runs of loonie. Configured as a
# separate project so the main build and its CI stay unaffected:
#
#   cmake -S tests/e2e -B build-e2e -A x64
#   cmake --build build-e2e --config Release
#
# Outputs: testhost.exe (target fixture) and payload.dll (load fixture), both
# in build-e2e/bin/Release/.
cmake_minimum_required(VERSION 3.21)

project(loonie_e2e VERSION 0.7.0 LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "the injection fixtures are Windows-only")
endif()

if(NOT MSVC)
    message(FATAL_ERROR "the injection fixtures require the MSVC toolchain")
endif()

if(CMAKE_VS_PLATFORM_NAME AND NOT CMAKE_VS_PLATFORM_NAME STREQUAL "x64")
    message(FATAL_ERROR
        "the fixtures build for the x64 platform only (requested: ${CMAKE_VS_PLATFORM_NAME})")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Static runtime, matching loonie itself: the fixtures need no redistributable.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

set(FIXTURE_CXX_OPTIONS
    /W4
    /WX
    /permissive-
    /Zc:__cplusplus
    /utf-8
    /EHsc
    /guard:cf
    /sdl
)

add_executable(testhost testhost.cpp)
target_compile_options(testhost PRIVATE ${FIXTURE_CXX_OPTIONS})

add_library(payload SHARED payload.cpp)
target_compile_options(payload PRIVATE ${FIXTURE_CXX_OPTIONS})
