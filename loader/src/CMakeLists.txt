cmake_minimum_required(VERSION 3.22.1)
project("loader")

set(CMAKE_CXX_STANDARD 23)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Scope volatile build/config macros strictly to the translation units that
# reference them so ccache stays warm across commits and work-dir overrides.
set_source_files_properties(injector/entry.cpp ptracer/main.cpp
    PROPERTIES COMPILE_DEFINITIONS "ZKSU_VERSION=\"${ZKSU_VERSION}\""
)
if(WORK_DIRECTORY)
    set_property(SOURCE ptracer/main.cpp APPEND PROPERTY COMPILE_DEFINITIONS "WORK_DIRECTORY=${WORK_DIRECTORY}")
endif()

add_subdirectory(external)

aux_source_directory(common COMMON_SRC_LIST)
add_library(common STATIC ${COMMON_SRC_LIST})
target_include_directories(common PRIVATE include external/lzma)
target_link_libraries(common log lzma)

# Quiet build of `common` for libzygisk.so in Release: strips injector format strings
# and LOG_TAG while keeping full logging in `common` for libzygisk_ptrace.so.
add_library(common_injector STATIC ${COMMON_SRC_LIST})
target_include_directories(common_injector PRIVATE include external/lzma)
target_compile_definitions(common_injector PRIVATE $<$<NOT:$<CONFIG:Debug>>:ZYGISK_INJECTOR_NO_LOG>)
target_link_libraries(common_injector log lzma)

# From-scratch module loader (keeps Zygisk/ZN modules out of the dynamic
# linker's solist; see linker/linker.hpp).
aux_source_directory(linker LINKER_SRC_LIST)
add_library(modlinker STATIC ${LINKER_SRC_LIST})
target_include_directories(modlinker PRIVATE include linker)
target_compile_definitions(modlinker PRIVATE $<$<NOT:$<CONFIG:Debug>>:ZYGISK_INJECTOR_NO_LOG>)
target_link_libraries(modlinker log)

aux_source_directory(injector INJECTOR_SRC_LIST)
add_library(zygisk SHARED ${INJECTOR_SRC_LIST})
# Suppress CMake's automatic -Wl,-soname,libzygisk.so (emitted after LINK_OPTIONS)
# so our neutral DT_SONAME below is the sole SONAME while the output file stays libzygisk.so.
set_target_properties(zygisk PROPERTIES NO_SONAME ON)
target_compile_options(zygisk PRIVATE -Wno-invalid-offsetof -Wno-unused-private-field)
target_compile_definitions(zygisk PRIVATE $<$<NOT:$<CONFIG:Debug>>:ZYGISK_INJECTOR_NO_LOG>)
target_include_directories(zygisk PRIVATE include external/lzma linker)
target_link_libraries(zygisk log common_injector modlinker lsplt_static lzma)
target_link_options(zygisk PRIVATE "-Wl,--as-needed" "-Wl,--hash-style=both" "-Wl,-soname,libandroid_compat.so")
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
    foreach(_bt_target common common_injector modlinker zygisk libzygisk_ptrace.so sys_bridge)
        target_compile_options(${_bt_target} PRIVATE -mbranch-protection=standard)
    endforeach()
endif()
