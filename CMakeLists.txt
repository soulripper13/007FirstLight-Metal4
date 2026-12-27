cmake_minimum_required(VERSION 3.28)
project(007FirstLightMetal4 LANGUAGES C CXX OBJCXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_OBJCXX_STANDARD 20)
set(CMAKE_OBJCXX_STANDARD_REQUIRED ON)

find_path(CAPSTONE_INCLUDE_DIR capstone/capstone.h HINTS /opt/homebrew/opt/capstone/include)
find_library(CAPSTONE_LIBRARY capstone HINTS /opt/homebrew/opt/capstone/lib)
if(NOT CAPSTONE_INCLUDE_DIR OR NOT CAPSTONE_LIBRARY)
    message(FATAL_ERROR "Capstone not found; install with 'brew install capstone'.")
endif()

# 1. Static x86-64 -> C++20 Recompiler Generator
add_executable(recomp_gen
    recomp_gen/pe_image.cpp
    recomp_gen/lifter.cpp
    recomp_gen/main.cpp
)
target_include_directories(recomp_gen PRIVATE ${CAPSTONE_INCLUDE_DIR} recomp_gen)
target_link_libraries(recomp_gen PRIVATE ${CAPSTONE_LIBRARY})
target_compile_options(recomp_gen PRIVATE -Wall -Wextra -Wno-unused-parameter)

# 2. Native ARM64 + Metal 4 Runtime Library
add_library(recomp_runtime STATIC
    runtime/pe_loader.cpp
    runtime/shims_win32.cpp
    runtime/shims_extended.cpp
    runtime/physx_native.cpp
    runtime/steam_bridge.cpp
    runtime/native_hooks.cpp
    runtime/input_audio_backend.mm
    runtime/metal4_backend.mm
)
target_include_directories(recomp_runtime PUBLIC runtime)
target_compile_options(recomp_runtime PRIVATE
    $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Wno-unused-parameter>
    $<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc -Wall -Wextra -Wno-unused-parameter>
)
target_link_libraries(recomp_runtime PUBLIC
    "-framework Metal"
    "-framework QuartzCore"
    "-framework Cocoa"
    "-framework Foundation"
    "-framework GameController"
    "-framework AudioToolbox"
)

# Optional direct link against official Steamworks SDK (if -DSTEAMWORKS_SDK_DIR=/path/to/sdk is provided)
set(STEAMWORKS_SDK_DIR "" CACHE PATH "Path to Valve Steamworks SDK root (optional; runtime also probes via dlopen)")
if(STEAMWORKS_SDK_DIR AND EXISTS "${STEAMWORKS_SDK_DIR}/redistributable_bin/osx/libsteam_api.dylib")
    target_include_directories(recomp_runtime PUBLIC "${STEAMWORKS_SDK_DIR}/public")
    target_link_directories(recomp_runtime PUBLIC "${STEAMWORKS_SDK_DIR}/redistributable_bin/osx")
    target_link_libraries(recomp_runtime PUBLIC steam_api)
    file(COPY "${STEAMWORKS_SDK_DIR}/redistributable_bin/osx/libsteam_api.dylib" DESTINATION "${CMAKE_BINARY_DIR}")
    message(STATUS "Linking directly against Steamworks SDK: ${STEAMWORKS_SDK_DIR}/redistributable_bin/osx/libsteam_api.dylib")
endif()

# 3. Runtime & Metal 4 Smoke Tests (independent of huge generated slice)
enable_testing()
add_executable(recomp_runtime_tests tests/recomp_smoke_test.cpp)
target_link_libraries(recomp_runtime_tests PRIVATE recomp_runtime)
add_test(NAME recomp_runtime_tests COMMAND recomp_runtime_tests)

# 4. Optional target linking generated lifted slices for 007FirstLight.exe
set(GENERATED_DIR "generated" CACHE STRING "Directory of lifted sources, relative to the project root")
file(GLOB GENERATED_RECOMP_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/${GENERATED_DIR}/recomp_*.cpp")
if(GENERATED_RECOMP_SOURCES)
    add_executable(007FirstLight_recomp
        runtime/main.cpp
        ${GENERATED_DIR}/dispatch_table.cpp
        ${GENERATED_DIR}/iat_manifest.cpp
        ${GENERATED_RECOMP_SOURCES}
    )
    target_include_directories(007FirstLight_recomp PRIVATE ${GENERATED_DIR} runtime)
    target_link_libraries(007FirstLight_recomp PRIVATE recomp_runtime)
endif()
