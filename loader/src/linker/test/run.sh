#!/usr/bin/env bash
# Build the custom-linker test harness and run it inside a bionic chroot for
# each architecture. Requires the dev-env to be set up (NDK + rootfs under
# /tmp/claude-0/rootfs). Not part of the Gradle build.
#
#   run.sh [aarch64|x86_64] ...    (default: both)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
LINKER_DIR="$(dirname "$HERE")"
INCLUDE_DIR="$LINKER_DIR/../include"
NDK="${ANDROID_NDK_HOME:-/opt/android-sdk/ndk/27.2.12479018}"
BIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
ROOTFS_BASE="${ROOTFS_BASE:-/tmp/claude-0/rootfs}"
OUT="${OUT:-/tmp/claude-0/linker-test}"
mkdir -p "$OUT"

declare -A TRIPLE=( [aarch64]=aarch64-linux-android [x86_64]=x86_64-linux-android )
declare -A ROOTDIR=( [aarch64]=arm64-v8a [x86_64]=x86_64 )
API=30

archs=("$@")
[ ${#archs[@]} -eq 0 ] && archs=(aarch64 x86_64)

for arch in "${archs[@]}"; do
    cc="$BIN/${TRIPLE[$arch]}$API-clang++"
    rootfs="$ROOTFS_BASE/${ROOTDIR[$arch]}"
    echo "############ $arch ############"

    # Three variants of the test lib, covering the relocation encodings a real
    # module might use. -fno-builtin-strlen guarantees tl_strlen_of() goes
    # through the strlen PLT/GOT slot for zn_hook_test.
    "$cc" -shared -fPIC -std=c++20 -fno-builtin-strlen -static-libstdc++ \
        -Wl,--pack-dyn-relocs=android "$HERE/test_lib.cpp" -o "$OUT/$arch-aps2.so"
    "$cc" -shared -fPIC -std=c++20 -fno-builtin-strlen -static-libstdc++ \
        -Wl,--pack-dyn-relocs=relr -Wl,-z,max-page-size=65536 \
        "$HERE/test_lib.cpp" -o "$OUT/$arch-relr64k.so"
    "$cc" -shared -fPIC -std=c++20 -fno-builtin-strlen -static-libstdc++ \
        -Wl,--pack-dyn-relocs=none "$HERE/test_lib.cpp" -o "$OUT/$arch-plain.so"

    # Module-shaped lib linked against SHARED libc++ (DT_NEEDED libc++_shared.so),
    # staged into the rootfs so the system linker can resolve it for the module's
    # cross-DSO C++. Exercises what the static-libstdc++ test_lib cannot.
    "$cc" -shared -fPIC -std=c++20 \
        "$HERE/mod_lib.cpp" -o "$OUT/$arch-mod.so"

    # AArch64 BTI variant: advertises GNU_PROPERTY_AARCH64_FEATURE_1_BTI, so the
    # loader adds PROT_BTI to its text. Confirms detection + that a BTI module
    # still loads and runs.
    if [ "$arch" = "aarch64" ]; then
        "$cc" -shared -fPIC -std=c++20 -mbranch-protection=standard \
            "$HERE/mod_lib.cpp" -o "$OUT/$arch-mod-bti.so"
    fi

    # Runner: compile the linker sources straight in (static lib equivalent).
    # static-libstdc++ so the chroot needs no libc++_shared.so.
    "$cc" -std=c++23 -fno-rtti -Wall -Wextra -static-libstdc++ \
        -I"$INCLUDE_DIR" -I"$LINKER_DIR" \
        "$HERE/runner.cpp" \
        "$LINKER_DIR/linker.cpp" "$LINKER_DIR/relocate.cpp" "$LINKER_DIR/interpose.cpp" "$LINKER_DIR/cfi.cpp" \
        -llog -o "$OUT/$arch-runner"

    # Stage into the rootfs and run under chroot (qemu-user handles aarch64).
    dst="$rootfs/data/local/tmp"
    mkdir -p "$dst"
    cp "$OUT/$arch-runner" "$dst/runner"
    cp "$OUT/$arch-aps2.so" "$OUT/$arch-relr64k.so" "$OUT/$arch-plain.so" "$OUT/$arch-mod.so" "$dst/"
    [ -f "$OUT/$arch-mod-bti.so" ] && cp "$OUT/$arch-mod-bti.so" "$dst/"
    mountpoint -q "$rootfs/proc" || mount -t proc proc "$rootfs/proc"
    mountpoint -q "$rootfs/dev" || mount --bind /dev "$rootfs/dev"

    chroot "$rootfs" /data/local/tmp/runner \
        /data/local/tmp/$arch-plain.so \
        /data/local/tmp/$arch-aps2.so \
        /data/local/tmp/$arch-relr64k.so

    echo "---- module-shaped (shared libc++) ----"
    mods="/data/local/tmp/$arch-mod.so"
    [ -f "$OUT/$arch-mod-bti.so" ] && mods="$mods /data/local/tmp/$arch-mod-bti.so"
    chroot "$rootfs" /data/local/tmp/runner --module $mods

    # spoof_module_maps() regression test: links the real clean.cpp (not a
    # reimplementation) and checks that clearing the write bit on our module's
    # RWX mapping never touches an unrelated RWX mapping elsewhere in the
    # process (e.g. an ART JIT cache). --gc-sections drops clean.cpp's unused
    # externals (Linker::, Atexit::, Fossil::) that this test never calls.
    echo "---- spoof_module_maps write-permission scoping ----"
    INJECTOR_DIR="$LINKER_DIR/../injector"
    "$cc" -std=c++23 -fno-exceptions -ffunction-sections -fdata-sections -Wl,--gc-sections \
        -I"$INCLUDE_DIR" -I"$INJECTOR_DIR" -I"$LINKER_DIR" \
        -I"$LINKER_DIR/../external/lsplt/lsplt/src/main/jni/include" \
        -I"$LINKER_DIR/../external/lzma" \
        "$HERE/spoof_rwx_test.cpp" "$INJECTOR_DIR/clean.cpp" "$LINKER_DIR/cfi.cpp" \
        -llog -o "$OUT/$arch-spoof-test"
    cp "$OUT/$arch-spoof-test" "$dst/spoof_test"
    chroot "$rootfs" /data/local/tmp/spoof_test

    # custom_linker / anonymous_memory config.prop toggle semantics.
    echo "---- config.prop toggle semantics ----"
    "$cc" -std=c++23 -fno-exceptions -ffunction-sections -fdata-sections -Wl,--gc-sections \
        -I"$INCLUDE_DIR" -I"$INJECTOR_DIR" -I"$LINKER_DIR" \
        -I"$LINKER_DIR/../external/lsplt/lsplt/src/main/jni/include" \
        -I"$LINKER_DIR/../external/lzma" \
        "$HERE/config_toggle_test.cpp" "$INJECTOR_DIR/clean.cpp" "$LINKER_DIR/cfi.cpp" \
        -llog -o "$OUT/$arch-config-test"
    cp "$OUT/$arch-config-test" "$dst/config_test"
    chroot "$rootfs" /data/local/tmp/config_test

    # zn::hook::pltHook lazy StubPool allocation + multi-backend handoff + out-of-order unhook.
    echo "---- zn::hook::pltHook lazy stub & chain lifecycle ----"
    COMMON_DIR="$LINKER_DIR/../common"
    EXT_DIR="$LINKER_DIR/../external"
    "$cc" -std=c++23 -fexceptions -ffunction-sections -fdata-sections -Wl,--gc-sections \
        -DYUKIPLT_STATIC=1 \
        -I"$INCLUDE_DIR" -I"$INJECTOR_DIR" -I"$LINKER_DIR" \
        -I"$EXT_DIR/lsplt/lsplt/src/main/jni/include" \
        -I"$EXT_DIR/lsplt/lsplt/src/main/jni" \
        -I"$EXT_DIR/yukiplt/include" -I"$EXT_DIR/yukiplt/src" \
        -I"$EXT_DIR/bhook/bytehook/src/main/cpp/include" \
        -I"$EXT_DIR/dobby/include" \
        -I"$EXT_DIR/lzma" \
        "$HERE/zn_hook_test.cpp" \
        "$INJECTOR_DIR/zn_hook.cpp" "$INJECTOR_DIR/clean.cpp" \
        "$COMMON_DIR/elf_util.cpp" "$LINKER_DIR/cfi.cpp" \
        "$EXT_DIR/lsplt/lsplt/src/main/jni/lsplt.cc" \
        "$EXT_DIR/lsplt/lsplt/src/main/jni/elf_util.cc" \
        "$EXT_DIR/yukiplt/src/"*.cpp \
        -ldl -llog -static-libstdc++ -o "$OUT/$arch-zn-hook-test"
    cp "$OUT/$arch-zn-hook-test" "$dst/zn_hook_test"
    chroot "$rootfs" /data/local/tmp/zn_hook_test /data/local/tmp/$arch-plain.so
done
