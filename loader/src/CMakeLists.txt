cmake_minimum_required(VERSION 3.22.1)
project("loader")

set(CMAKE_CXX_STANDARD 23)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_definitions(-DZKSU_VERSION=\"${ZKSU_VERSION}\")

add_subdirectory(external)

aux_source_directory(common COMMON_SRC_LIST)
add_library(common STATIC ${COMMON_SRC_LIST})
target_include_directories(common PRIVATE include external/lzma)
target_link_libraries(common log lzma)

# From-scratch module loader (keeps Zygisk/ZN modules out of the dynamic
# linker's solist; see linker/linker.hpp).
aux_source_directory(linker LINKER_SRC_LIST)
add_library(modlinker STATIC ${LINKER_SRC_LIST})
target_include_directories(modlinker PRIVATE include linker)
target_link_libraries(modlinker log)

aux_source_directory(injector INJECTOR_SRC_LIST)
add_library(zygisk SHARED ${INJECTOR_SRC_LIST})
target_compile_options(zygisk PRIVATE -Wno-invalid-offsetof -Wno-unused-private-field)
target_include_directories(zygisk PRIVATE include external/lzma linker)
target_link_libraries(zygisk log common modlinker lsplt_static lzma)
if(NOT ANDROID_ABI STREQUAL "riscv64")
    target_include_directories(zygisk PRIVATE external/dobby/include external/bhook/bytehook/src/main/cpp/include)
    target_link_libraries(zygisk dobby bytehook_static yukiplt_static)
else()
    target_include_directories(zygisk PRIVATE external/rv64hook/compat)
    target_link_libraries(zygisk rv64hook-static)
endif()

add_executable(libzygisk_ptrace.so
    ptracer/main.cpp
    ptracer/ptracer.cpp
    ptracer/utils.cpp
)
target_include_directories(libzygisk_ptrace.so PRIVATE include)
target_link_libraries(libzygisk_ptrace.so log common)
# Keep both hash formats for compatibility with Android 17's linker.
target_link_options(libzygisk_ptrace.so PRIVATE "-Wl,--hash-style=both")

# Android 15+ devices may use 16 KiB base pages. Align every 64-bit ELF
# segment to that boundary; otherwise an RX/RW segment transition can share a
# kernel page and turn valid text into non-executable memory at runtime.
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(NYA_16K_LINK_OPTIONS "-Wl,-z,max-page-size=16384")
    target_link_options(zygisk PRIVATE ${NYA_16K_LINK_OPTIONS})
    target_link_options(libzygisk_ptrace.so PRIVATE ${NYA_16K_LINK_OPTIONS})
else()
    set(NYA_16K_LINK_OPTIONS "")
endif()

add_library(sys_bridge SHARED init_bridge/agent.cpp init_bridge/helper.cpp init_bridge/plt_hook.cpp)
target_include_directories(sys_bridge PRIVATE include)
target_compile_options(sys_bridge PRIVATE -fno-lto -fvisibility=hidden -fvisibility-inlines-hidden -fno-exceptions -fno-rtti)
target_link_options(sys_bridge PRIVATE -fno-lto -nostdlib++ "-Wl,--as-needed" "-Wl,--hash-style=both" ${NYA_16K_LINK_OPTIONS})
if(ANDROID_ABI STREQUAL "arm64-v8a")
    target_compile_options(sys_bridge PRIVATE -mbranch-protection=standard)
endif()
