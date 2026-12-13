cmake_minimum_required(VERSION 3.21)

project(loonie VERSION 0.7.0 LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "loonie is a Windows-only project")
endif()

if(NOT MSVC)
    message(FATAL_ERROR "loonie requires the MSVC toolchain")
endif()

# The hijack mechanism is AMD64 machine code. The pointer size alone does not
# identify the target (ARM64 also has 8-byte pointers), so reject non-x64 MSVC
# platforms here; engine.cpp enforces the same rule at the source level.
if(CMAKE_VS_PLATFORM_NAME AND NOT CMAKE_VS_PLATFORM_NAME STREQUAL "x64")
    message(FATAL_ERROR
        "loonie builds for the x64 platform only (requested: ${CMAKE_VS_PLATFORM_NAME})")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# The C++ runtime is linked statically so the executable is self-contained.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

set(LOONIE_DEFINITIONS
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    UNICODE
    _UNICODE
    # Windows 10 1709 is the first release with IsWow64Process2.
    _WIN32_WINNT=0x0A00
)

set(LOONIE_CXX_OPTIONS
    /W4
    /WX
    /permissive-
    /Zc:__cplusplus
    /utf-8
    /EHsc
    /guard:cf
    /sdl
)

# The version lives here and nowhere else; main.cpp reads it at compile time.
add_executable(loonie
    src/main.cpp
    src/engine.cpp
    src/nt_api.cpp
    src/pe.cpp
    src/process.cpp
    src/stub.cpp
)

target_include_directories(loonie PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")

target_compile_definitions(loonie PRIVATE
    ${LOONIE_DEFINITIONS}
    LOONIE_VERSION=L\"${PROJECT_VERSION}\"
)

target_compile_options(loonie PRIVATE ${LOONIE_CXX_OPTIONS})

target_link_libraries(loonie PRIVATE
    user32
    advapi32
    bcrypt
)

# Injection requires elevation, which is enforced at runtime only when an
# injection is requested. The executable must start unelevated so that --help
# and --version work from a normal terminal.
target_link_options(loonie PRIVATE
    "/MANIFEST:EMBED"
    "/MANIFESTUAC:level='asInvoker' uiAccess='false'"
    "/GUARD:CF"
    "/CETCOMPAT"
)

enable_testing()

# Unit tests over the pure, untrusted-input cores: numeric parsing, PE header
# inspection, the system process table parser and stub code generation. No
# target process, no elevation.
add_executable(loonie_tests
    tests/test_main.cpp
    tests/test_numeric.cpp
    tests/test_pe.cpp
    tests/test_table.cpp
    tests/test_stub.cpp
    src/nt_api.cpp
    src/pe.cpp
    src/process.cpp
    src/stub.cpp
)

target_include_directories(loonie_tests PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests"
)

target_compile_definitions(loonie_tests PRIVATE ${LOONIE_DEFINITIONS})
target_compile_options(loonie_tests PRIVATE ${LOONIE_CXX_OPTIONS})
target_link_libraries(loonie_tests PRIVATE user32 bcrypt)

add_test(NAME loonie_tests COMMAND $<TARGET_FILE:loonie_tests>)
