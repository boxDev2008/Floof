#!/usr/bin/env bash
# Builds release packages for Linux and Windows into dist/: floof-linux-x64/, floof-windows-x64/ and a zip of each.
# Both compilers link LLVM statically, from the official LLVM release archives cached in dist/.cache.
# Windows is cross-compiled with clang-cl and lld-link against the MSVC CRT and Windows SDK from xwin
# (XWIN_DIR, default ~/.cache/cargo-xwin/xwin; create one with: xwin --accept-license splat --output <dir>).
# Usage: ./dist.sh [linux|windows]...   (default: both)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
DIST="$ROOT/dist"
CACHE="$DIST/.cache"
TP="$ROOT/tools/thirdparty"
TP_SRC="$TP/src"

LLVM_VERSION="${LLVM_VERSION:-$(llvm-config --version)}"
LLVM_URL="https://github.com/llvm/llvm-project/releases/download/llvmorg-$LLVM_VERSION"
XWIN_DIR="${XWIN_DIR:-$HOME/.cache/cargo-xwin/xwin}"
JOBS="$(nproc)"
ZLIB_TAG=v1.3.1
ZSTD_TAG=v1.5.7

TARGETS=("$@")
[ ${#TARGETS[@]} -eq 0 ] && TARGETS=(linux windows)

for tool in clang clang++ clang-cl lld-link llvm-lib zip curl tar zstd; do
    command -v "$tool" > /dev/null || { echo "missing tool: $tool"; exit 1; }
done

mkdir -p "$CACHE"

fetch_source() {
    local repo="$1" dir="$2" tag="$3"
    if [ ! -d "$CACHE/src/$dir" ]; then
        git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$tag" \
            "https://github.com/$repo.git" "$CACHE/src/$dir"
    fi
}

ZLIB_SOURCES=(adler32 compress crc32 deflate gzclose gzlib gzread gzwrite infback inffast inflate inftrees trees
              uncompr zutil)

zstd_sources() {
    ls "$CACHE"/src/zstd/lib/{common,compress,decompress}/*.c
}

fetch_llvm() {
    local archive="$1" dir="$2"
    shift 2
    # .done records the extracted patterns, so adding a pattern re-extracts the archive
    if [ -f "$CACHE/$dir/.done" ] && [ "$(cat "$CACHE/$dir/.done")" = "$*" ]; then return; fi
    if [ ! -f "$CACHE/$archive" ]; then
        echo "downloading $archive"
        curl -fsSL -o "$CACHE/$archive.part" "$LLVM_URL/$archive"
        mv "$CACHE/$archive.part" "$CACHE/$archive"
    fi
    echo "extracting $archive"
    rm -rf "$CACHE/$dir"
    mkdir -p "$CACHE/$dir"
    tar --use-compress-program="zstd -d --long=31" -xf "$CACHE/$archive" -C "$CACHE/$dir" --strip-components=1 --wildcards "$@"
    echo "$*" > "$CACHE/$dir/.done"
    rm -f "$CACHE/$archive"
}

stage() {
    local out="$1"
    rm -rf "$out"
    mkdir -p "$out/lib/build/third_party"
    cp "$ROOT/LICENSE" "$out/"
    cp -r "$ROOT/lib/core" "$ROOT/lib/libc" "$ROOT/lib/vendor" "$out/lib/"
}

package() {
    local name="$1"
    rm -f "$DIST/$name.zip"
    (cd "$DIST" && zip -qr "$name.zip" "$name")
    echo "built dist/$name.zip ($(du -h "$DIST/$name.zip" | cut -f1))"
}

# Usage: linux_lib <output .a> <obj dir> <clang flags>... -- <sources>...
linux_lib() {
    local out="$1" obj_dir="$2"
    shift 2
    local flags=()
    while [ "$1" != "--" ]; do flags+=("$1"); shift; done
    shift
    mkdir -p "$obj_dir"
    local objs=() pids=()
    for f in "$@"; do
        local obj="$obj_dir/$(basename "${f%.*}").o"
        objs+=("$obj")
        clang -c -O2 -fPIC -DNDEBUG -w "${flags[@]}" -o "$obj" "$f" &
        pids+=($!)
        if [ ${#pids[@]} -ge "$JOBS" ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
    done
    for pid in "${pids[@]}"; do wait "$pid"; done
    rm -f "$out"
    ar rcs "$out" "${objs[@]}"
}

build_linux() {
    local llvm="$CACHE/llvm-linux" out="$DIST/floof-linux-x64"
    fetch_llvm "LLVM-$LLVM_VERSION-Linux-X64.tar.zst" llvm-linux \
        '*/include/llvm/*' '*/include/llvm-c/*' '*/include/lld/*' '*/lib/libLLVM*.a' '*/lib/liblld*.a' '*/bin/llvm-config' \
        '*/lib/clang/*/lib/*/libclang_rt.builtins.a' '*/lib/clang/*/lib/*/clang_rt.crt*.o'

    echo "building linux third-party libraries"
    "$TP/build.sh" > /dev/null

    echo "building zlib and zstd (linux)"
    fetch_source madler/zlib zlib "$ZLIB_TAG"
    fetch_source facebook/zstd zstd "$ZSTD_TAG"
    linux_lib "$CACHE/linux-deps/libz.a" "$CACHE/linux-deps/zlib" -DHAVE_UNISTD_H \
        -- $(printf "$CACHE/src/zlib/%s.c " "${ZLIB_SOURCES[@]}")
    linux_lib "$CACHE/linux-deps/libzstd.a" "$CACHE/linux-deps/zstd" -DZSTD_DISABLE_ASM -- $(zstd_sources)

    echo "building floof (linux)"
    stage "$out"
    clang++ -std=c++20 -O2 -DNDEBUG -fPIC -fexceptions -I"$ROOT/src" -I"$llvm/include" \
        "$ROOT/src/build.cpp" "$ROOT/tools/dist/polly_stub.cpp" -o "$out/floof" \
        "$llvm/lib/liblldELF.a" "$llvm/lib/liblldCommon.a" \
        $("$llvm/bin/llvm-config" --link-static --ldflags --libs all | sed 's/-lPolly[A-Za-z]*//g') \
        "$CACHE/linux-deps/libz.a" "$CACHE/linux-deps/libzstd.a" -lrt -ldl -lm -lpthread \
        -static-libstdc++ -static-libgcc
    strip "$out/floof"
    local rt
    rt="$(dirname "$(find "$llvm/lib/clang" -path '*x86_64*' -name libclang_rt.builtins.a | head -1)")"
    mkdir -p "$out/lib/build/runtime"
    cp "$rt/libclang_rt.builtins.a" "$rt/clang_rt.crtbegin.o" "$rt/clang_rt.crtend.o" "$out/lib/build/runtime/"
    cp "$ROOT"/lib/build/third_party/*.a "$out/lib/build/third_party/"
    package floof-linux-x64
}

WIN_INCLUDES=()
WIN_LIBPATHS=()

setup_windows_sdk() {
    [ -d "$XWIN_DIR/crt" ] && [ -d "$XWIN_DIR/sdk" ] || {
        echo "no MSVC CRT/SDK at $XWIN_DIR; run: xwin --accept-license splat --output $XWIN_DIR"
        exit 1
    }
    WIN_INCLUDES=(/imsvc "$XWIN_DIR/crt/include" /imsvc "$XWIN_DIR/sdk/include/ucrt"
                  /imsvc "$XWIN_DIR/sdk/include/um" /imsvc "$XWIN_DIR/sdk/include/shared")
    WIN_LIBPATHS=(/libpath:"$XWIN_DIR/crt/lib/x86_64" /libpath:"$XWIN_DIR/sdk/lib/um/x86_64"
                  /libpath:"$XWIN_DIR/sdk/lib/ucrt/x86_64")
}

# Usage: win_lib <output .lib> <obj dir> <clang-cl flags>... -- <sources>...
# Compiles the sources in parallel (with /MD unless the flags give /MT) and archives them into the .lib
win_lib() {
    local out="$1" obj_dir="$2"
    shift 2
    local flags=()
    while [ "$1" != "--" ]; do flags+=("$1"); shift; done
    shift
    mkdir -p "$obj_dir"
    local objs=() pids=()
    for f in "$@"; do
        local obj="$obj_dir/$(basename "${f%.*}").obj"
        objs+=("$obj")
        clang-cl --target=x86_64-pc-windows-msvc /nologo /c /O2 /MD /DNDEBUG -w \
            "${flags[@]}" "${WIN_INCLUDES[@]}" "/Fo$obj" "$f" &
        pids+=($!)
        if [ ${#pids[@]} -ge "$JOBS" ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
    done
    for pid in "${pids[@]}"; do wait "$pid"; done
    llvm-lib /nologo "/out:$out" "${objs[@]}"
}

build_windows_third_party() {
    local build="$CACHE/win-third-party"
    local imgui="$TP_SRC/cimgui/imgui"
    rm -rf "$build"
    mkdir -p "$build/headers"
    ln -s /usr/include/GLFW "$build/headers/GLFW"
    ln -s /usr/include/vulkan "$build/headers/vulkan"
    ln -s /usr/include/vk_video "$build/headers/vk_video"

    win_lib "$WIN_THIRD_PARTY/box2d.lib" "$build/box2d" /std:c17 -DBOX2D_VALIDATE -I"$TP_SRC/box2d/include" -I"$TP_SRC/box2d/src" \
        -- "$TP_SRC"/box2d/src/*.c
    win_lib "$WIN_THIRD_PARTY/miniaudio.lib" "$build/miniaudio" -I"$TP_SRC/miniaudio" -- "$TP_SRC/miniaudio/miniaudio.c"
    win_lib "$WIN_THIRD_PARTY/cimgui.lib" "$build/cimgui" /std:c++17 /GR- -I"$imgui" -I"$imgui/backends" -I"$TP_SRC/cimgui" \
        -I"$build/headers" '-DIMGUI_USER_CONFIG="../cimconfig.h"' '-DIMGUI_IMPL_API=extern "C"' \
        -DIMGUI_DISABLE_OBSOLETE_FUNCTIONS=1 -DCIMGUI_USE_GLFW -DCIMGUI_USE_OPENGL3 \
        -- "$TP_SRC/cimgui/cimgui.cpp" "$TP_SRC/cimgui/cimgui_impl.cpp" "$imgui"/imgui*.cpp \
        "$imgui/backends/imgui_impl_glfw.cpp" "$imgui/backends/imgui_impl_opengl3.cpp"
    win_lib "$WIN_THIRD_PARTY/stb.lib" "$build/stb" -I"$TP_SRC/stb" -I"$TP_SRC/stb_image_resize" -I"$TP_SRC/stb_sprintf" -I"$TP/stb" \
        -- "$TP"/stb/*.c
    win_lib "$WIN_THIRD_PARTY/mgapp.lib" "$build/magma" -I"$TP_SRC/magma" -I"$build/headers" -- "$TP/magma/mgapp.c"
    win_lib "$WIN_THIRD_PARTY/mgfx.lib" "$build/magma" -I"$TP_SRC/magma" -I"$build/headers" -- "$TP/magma/mgfx.c"
}

build_windows() {
    local llvm="$CACHE/llvm-windows" out="$DIST/floof-windows-x64"
    setup_windows_sdk
    fetch_llvm "clang+llvm-$LLVM_VERSION-x86_64-pc-windows-msvc.tar.zst" llvm-windows \
        '*/include/llvm/*' '*/include/llvm-c/*' '*/include/lld/*' '*/lib/LLVM*.lib' '*/lib/lld*.lib' \
        '*/lib/clang/*/lib/windows/clang_rt.builtins-x86_64.lib'

    [ -d "$TP_SRC/box2d" ] || "$TP/build.sh" > /dev/null

    stage "$out"
    WIN_THIRD_PARTY="$out/lib/build/third_party"
    echo "building windows third-party libraries"
    build_windows_third_party

    echo "building zlib and zstd (windows)"
    fetch_source madler/zlib zlib "$ZLIB_TAG"
    fetch_source facebook/zstd zstd "$ZSTD_TAG"
    win_lib "$CACHE/win-deps/zlib.lib" "$CACHE/win-deps/zlib" /MT \
        -- $(printf "$CACHE/src/zlib/%s.c " "${ZLIB_SOURCES[@]}")
    win_lib "$CACHE/win-deps/zstd.lib" "$CACHE/win-deps/zstd" /MT -DZSTD_DISABLE_ASM -- $(zstd_sources)
    win_lib "$CACHE/win-deps/libxml2_stub.lib" "$CACHE/win-deps/libxml2_stub" /MT -- "$ROOT/tools/dist/libxml2_stub.c"

    echo "building floof (windows)"
    local llvm_libs=()
    for lib in "$llvm"/lib/LLVM*.lib; do
        [ "$(basename "$lib")" = "LLVM-C.lib" ] || llvm_libs+=("$(basename "$lib")")
    done
    clang-cl --target=x86_64-pc-windows-msvc -fuse-ld=lld /nologo /std:c++20 /O2 /MT /EHsc /DNDEBUG /D_CRT_SECURE_NO_WARNINGS \
        "${WIN_INCLUDES[@]}" /I"$ROOT/src" /I"$llvm/include" \
        /Fo"$CACHE/floof-main.obj" /Fe"$out/floof.exe" "$ROOT/src/build.cpp" \
        /link "${WIN_LIBPATHS[@]}" /libpath:"$llvm/lib" lldCOFF.lib lldCommon.lib "${llvm_libs[@]}" \
        "$CACHE/win-deps/zlib.lib" "$CACHE/win-deps/zstd.lib" "$CACHE/win-deps/libxml2_stub.lib" version.lib ntdll.lib
    rm -f "$out/floof.lib" "$out/floof.exp"
    mkdir -p "$out/lib/build/runtime"
    cp "$(find "$llvm/lib/clang" -name clang_rt.builtins-x86_64.lib | head -1)" "$out/lib/build/runtime/clang_rt.builtins.lib"
    package floof-windows-x64
}

for target in "${TARGETS[@]}"; do
    case "$target" in
        linux) build_linux ;;
        windows) build_windows ;;
        *) echo "Usage: $0 [linux|windows]..."; exit 1 ;;
    esac
done
