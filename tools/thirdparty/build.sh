#!/usr/bin/env bash
# Fetches pinned releases of the vendor libraries into tools/thirdparty/src and builds them as static libraries for
# every platform into lib/build/<platform>/third_party: linux-x64 with clang, windows-x64 with MinGW-w64.
# Also copies the MinGW-w64 runtime that floof links Windows programs against into lib/build/windows-x64/runtime,
# and puts a Linux sysroot (glibc 2.31 and the system libraries the vendor modules require, from Debian 11) into
# lib/build/linux-x64/sysroot, so building for either platform needs nothing installed besides floof, from either
# platform, and the Linux programs run on any distribution with glibc 2.31 or newer.
# Needs: git, curl, unzip, xz, ar, tar, cmake, ninja, clang, wayland-scanner and MinGW-w64 (gcc, crt, winpthreads).
# Usage: tools/thirdparty/build.sh [linux|windows]...   (default: both)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SRC="$HERE/src"
BUILD_ROOT="$HERE/.build"
JOBS="$(nproc)"

BOX2D_TAG=v3.2.0
MINIAUDIO_TAG=0.11.26
CIMGUI_TAG=1.92.9
RAYLIB_TAG=6.2
GLFW_TAG=3.5.1
LUA_TAG=v5.5.1
SQLITE_VERSION=3540100
SQLITE_YEAR=2026
STB_COMMIT=6b5799bae8a1fe3792691ef4b72ae26434c3e799
STB_RESIZE_COMMIT=a4f303e34a92d1410d510cbe85a1781ce4b8c9fd
STB_SPRINTF_COMMIT=d9d1bb37d2ea313eb8a734452b178b2c27bbb951
MAGMA_COMMIT=a7b9a40e5ee61a34f90a39c56755b3edc19e2dce

DEBIAN_MIRROR=https://deb.debian.org/debian
DEBIAN_RELEASE=bullseye
# name or name@release: Magma needs the Vulkan 1.4 loader exports, which only link-time matter
SYSROOT_PACKAGES=(libc6 libc6-dev libgcc-s1 libx11-6 libxcursor1 libegl1 libvulkan1@trixie)

MINGW=x86_64-w64-mingw32
MINGW_SYSROOT="/usr/$MINGW"
MINGW_IMPORT_LIBS=(m synchronization advapi32 bcrypt comctl32 comdlg32 crypt32 d3d11 d3d12 d3dcompiler dbghelp dinput8 dwmapi dxgi dxguid
                   gdi32 hid imm32 iphlpapi kernel32 mswsock ntdll ole32 oleaut32 opengl32 psapi setupapi shell32 shlwapi
                   user32 userenv uuid version winhttp winmm winspool ws2_32 xinput)

PLATFORMS=("$@")
[ ${#PLATFORMS[@]} -eq 0 ] && PLATFORMS=(linux windows)

mkdir -p "$SRC"

fetch() {
    if [ ! -d "$SRC/$2" ]; then
        git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$3" \
            --recurse-submodules --shallow-submodules "https://github.com/$1.git" "$SRC/$2"
    fi
}

fetch_commit() {
    if [ ! -d "$SRC/$2" ]; then
        git init --quiet "$SRC/$2"
        git -C "$SRC/$2" fetch --quiet --depth 1 "https://github.com/$1.git" "$3"
        git -C "$SRC/$2" -c advice.detachedHead=false checkout --quiet FETCH_HEAD
    fi
}

fetch_sqlite() {
    if [ ! -f "$SRC/sqlite/sqlite3.c" ]; then
        local zip="$BUILD_ROOT/sqlite.zip"
        mkdir -p "$BUILD_ROOT"
        curl -fsSL -o "$zip" "https://www.sqlite.org/$SQLITE_YEAR/sqlite-amalgamation-$SQLITE_VERSION.zip"
        rm -rf "$SRC/sqlite" "$BUILD_ROOT/sqlite-unzip"
        unzip -q "$zip" -d "$BUILD_ROOT/sqlite-unzip"
        mv "$BUILD_ROOT"/sqlite-unzip/sqlite-amalgamation-* "$SRC/sqlite"
        rm -rf "$zip" "$BUILD_ROOT/sqlite-unzip"
    fi
}

fetch erincatto/box2d box2d "$BOX2D_TAG"
fetch mackron/miniaudio miniaudio "$MINIAUDIO_TAG"
fetch cimgui/cimgui cimgui "$CIMGUI_TAG"
fetch raysan5/raylib raylib "$RAYLIB_TAG"
fetch glfw/glfw glfw "$GLFW_TAG"
fetch lua/lua lua "$LUA_TAG"
fetch_sqlite
fetch_commit nothings/stb stb "$STB_COMMIT"
fetch_commit nothings/stb_image_resize stb_image_resize "$STB_RESIZE_COMMIT"
fetch_commit nothings/stb_sprintf stb_sprintf "$STB_SPRINTF_COMMIT"
fetch_commit boxDev2008/Magma magma "$MAGMA_COMMIT"

# Set by use_platform
CC= CXX= AR= LIB= BUILD= CFLAGS=() CMAKE_ARGS=() PLATFORM_DEFS=()

use_platform() {
    case "$1" in
        linux)
            CC=clang CXX=clang++ AR=ar
            LIB="$ROOT/lib/build/linux-x64/third_party"
            BUILD="$BUILD_ROOT/linux-x64"
            CFLAGS=(-O2 -fPIC -DNDEBUG -w)
            CMAKE_ARGS=(-DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_POSITION_INDEPENDENT_CODE=ON)
            PLATFORM_DEFS=(-DLUA_USE_LINUX)
            ;;
        windows)
            CC="clang --target=$MINGW" CXX="clang++ --target=$MINGW" AR="$MINGW-ar"
            LIB="$ROOT/lib/build/windows-x64/third_party"
            BUILD="$BUILD_ROOT/windows-x64"
            CFLAGS=(-O2 -DNDEBUG -w -I"$BUILD_ROOT/headers")
            CMAKE_ARGS=(-DCMAKE_SYSTEM_NAME=Windows -DCMAKE_C_COMPILER="$MINGW-gcc" -DCMAKE_CXX_COMPILER="$MINGW-g++"
                        -DCMAKE_RC_COMPILER="$MINGW-windres" -DCMAKE_FIND_ROOT_PATH="$MINGW_SYSROOT")
            PLATFORM_DEFS=()
            ;;
    esac
    rm -rf "$LIB"
    mkdir -p "$LIB" "$BUILD"
}

# Usage: c_lib <name> <compiler command> <flags>... -- <sources>...   builds lib<name>.a from the sources in parallel
c_lib() {
    local name="$1" compiler="$2"
    shift 2
    local flags=()
    while [ "$1" != "--" ]; do flags+=("$1"); shift; done
    shift
    local obj_dir="$BUILD/$name"
    rm -rf "$obj_dir"
    mkdir -p "$obj_dir"
    local objs=() pids=()
    for f in "$@"; do
        local obj="$obj_dir/$(basename "${f%.*}").o"
        objs+=("$obj")
        $compiler -c "${CFLAGS[@]}" "${flags[@]}" -o "$obj" "$f" &
        pids+=($!)
        if [ ${#pids[@]} -ge "$JOBS" ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
    done
    for pid in "${pids[@]}"; do wait "$pid"; done
    rm -f "$LIB/lib$name.a"
    "$AR" rcs "$LIB/lib$name.a" "${objs[@]}"
}

# Usage: cmake_lib <name> <source dir> <built library glob> <cmake options>...
cmake_lib() {
    local name="$1" dir="$2" glob="$3"
    shift 3
    rm -rf "$BUILD/$name"
    cmake -S "$dir" -B "$BUILD/$name" -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
        -Wno-unused-cli "${CMAKE_ARGS[@]}" "$@" > /dev/null
    cmake --build "$BUILD/$name" > /dev/null
    cp "$(find "$BUILD/$name" -name "$glob" | head -1)" "$LIB/lib$name.a"
}

build_libraries() {
    cmake_lib box2d "$SRC/box2d" 'libbox2d*.a' -DBOX2D_SAMPLES=OFF -DBOX2D_UNIT_TESTS=OFF -DBOX2D_BENCHMARKS=OFF
    cmake_lib glfw "$SRC/glfw" 'libglfw3.a' -DGLFW_BUILD_EXAMPLES=OFF -DGLFW_BUILD_TESTS=OFF -DGLFW_BUILD_DOCS=OFF
    cmake_lib raylib "$SRC/raylib" 'libraylib.a' -DBUILD_EXAMPLES=OFF -DPLATFORM=Desktop -DOPENGL_VERSION=3.3 \
        -DGLFW_BUILD_WAYLAND=ON -DGLFW_BUILD_X11=ON

    c_lib miniaudio "$CC" -I"$SRC/miniaudio" -- "$SRC/miniaudio/miniaudio.c"

    local lua_sources=()
    for f in "$SRC"/lua/*.c; do
        case "$(basename "$f")" in lua.c|luac.c|onelua.c|ltests.c) ;; *) lua_sources+=("$f") ;; esac
    done
    c_lib lua "$CC" -std=gnu99 "${PLATFORM_DEFS[@]}" -- "${lua_sources[@]}"

    c_lib sqlite3 "$CC" -DSQLITE_THREADSAFE=1 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_MATH_FUNCTIONS \
        -- "$SRC/sqlite/sqlite3.c"

    local imgui="$SRC/cimgui/imgui"
    c_lib cimgui "$CXX" -std=c++17 -fno-exceptions -fno-rtti -fno-threadsafe-statics -I"$imgui" -I"$imgui/backends" \
        -I"$SRC/cimgui" -I"$SRC/glfw/include" '-DIMGUI_USER_CONFIG="../cimconfig.h"' '-DIMGUI_IMPL_API=extern "C"' \
        -DIMGUI_DISABLE_OBSOLETE_FUNCTIONS=1 -DCIMGUI_USE_GLFW -DCIMGUI_USE_OPENGL3 \
        -- "$SRC/cimgui/cimgui.cpp" "$SRC/cimgui/cimgui_impl.cpp" "$imgui"/imgui*.cpp \
        "$imgui/backends/imgui_impl_glfw.cpp" "$imgui/backends/imgui_impl_opengl3.cpp"

    # One object per library from tools/thirdparty/stb, which also wraps stb_easy_font, stb_textedit and
    # stb_tilemap_editor so they can be used from a prebuilt archive
    c_lib stb "$CC" -I"$SRC/stb" -I"$SRC/stb_image_resize" -I"$SRC/stb_sprintf" -I"$HERE/stb" -- "$HERE"/stb/*.c

    # mgapp is built without its main(): Floof programs call mgapp_run themselves
    c_lib mgapp "$CC" -I"$SRC/magma" -- "$HERE/magma/mgapp.c"
    c_lib mgfx "$CC" -I"$SRC/magma" -- "$HERE/magma/mgfx.c"
}

stage_mingw_runtime() {
    local out="$ROOT/lib/build/windows-x64/runtime"
    local gcc_dir
    gcc_dir="$(dirname "$("$MINGW-gcc" -print-libgcc-file-name)")"
    rm -rf "$out"
    mkdir -p "$out"
    cp "$MINGW_SYSROOT/lib/crt2.o" "$gcc_dir/crtbegin.o" "$gcc_dir/crtend.o" "$gcc_dir/libgcc.a" "$gcc_dir/libgcc_eh.a" "$out/"
    for lib in mingw32 mingwex moldname msvcrt pthread "${MINGW_IMPORT_LIBS[@]}"; do
        cp "$MINGW_SYSROOT/lib/lib$lib.a" "$out/"
    done

    # MinGW-w64 has no import library for the Vulkan loader: make one from the functions vendor/vulkan.floof declares
    local def="$BUILD/vulkan-1.def"
    { echo "LIBRARY vulkan-1.dll"; echo "EXPORTS"
      grep -oE '^pub extern "C" [^(]* vk[A-Za-z0-9]+\(' "$ROOT/lib/vendor/vulkan.floof" | grep -oE 'vk[A-Za-z0-9]+\($' | tr -d '('
    } > "$def"
    "$MINGW-dlltool" -d "$def" -l "$out/libvulkan-1.a" -D vulkan-1.dll
}

# Copies <dir>/<lib>.so.<n> to <out>/<lib>.so.<n> and <out>/<lib>.so, so -l<lib> finds it without symlinks
sysroot_lib() {
    local dir="$1" so="$2" out="$3"
    cp "$dir/$so" "$out/$so"
    cp "$dir/$so" "$out/${so%%.so*}.so"
}

stage_linux_sysroot() {
    local out="$ROOT/lib/build/linux-x64/sysroot" work="$BUILD_ROOT/sysroot"
    rm -rf "$work" "$out"
    mkdir -p "$work/debs" "$work/root" "$out"
    for entry in "${SYSROOT_PACKAGES[@]}"; do
        local pkg="${entry%@*}" release="$DEBIAN_RELEASE" file
        [ "$entry" != "$pkg" ] && release="${entry#*@}"
        if [ ! -f "$work/Packages-$release" ]; then
            curl -fsSL "$DEBIAN_MIRROR/dists/$release/main/binary-amd64/Packages.xz" | xz -d > "$work/Packages-$release"
        fi
        file="$(awk -v p="$pkg" '$1 == "Package:" { hit = ($2 == p) } hit && $1 == "Filename:" { print $2; exit }' "$work/Packages-$release")"
        [ -n "$file" ] || { echo "no Debian package $pkg"; exit 1; }
        curl -fsSL -o "$work/debs/$pkg.deb" "$DEBIAN_MIRROR/$file"
        (cd "$work/debs" && ar x "$pkg.deb" && tar -xf data.tar.* -C "$work/root" && rm -f data.tar.* control.tar.* debian-binary)
    done
    local lib="$work/root/lib/x86_64-linux-gnu" usr="$work/root/usr/lib/x86_64-linux-gnu"
    cp "$usr/crt1.o" "$usr/Scrt1.o" "$usr/crti.o" "$usr/crtn.o" "$usr/libc_nonshared.a" "$out/"
    cp "$lib/libc.so.6" "$lib/ld-linux-x86-64.so.2" "$lib/libgcc_s.so.1" "$out/"
    printf 'GROUP ( libc.so.6 libc_nonshared.a AS_NEEDED ( ld-linux-x86-64.so.2 ) )\n' > "$out/libc.so"
    for so in libm.so.6 libpthread.so.0 libdl.so.2 librt.so.1; do sysroot_lib "$lib" "$so" "$out"; done
    for so in libX11.so.6 libXcursor.so.1 libEGL.so.1 libvulkan.so.1; do sysroot_lib "$usr" "$so" "$out"; done

    mkdir -p "$ROOT/lib/build/linux-x64/runtime"
    clang -c -O2 -fPIC -std=c99 -o "$work/compat.o" "$HERE/glibc/compat.c"
    rm -f "$ROOT/lib/build/linux-x64/runtime/libglibc_compat.a"
    ar rcs "$ROOT/lib/build/linux-x64/runtime/libglibc_compat.a" "$work/compat.o"
}

for platform in "${PLATFORMS[@]}"; do
    case "$platform" in
        linux)
            use_platform linux
            build_libraries
            # #pragma comment(lib) in the sources becomes an ELF .deplibs entry naming Windows libraries: the vendor
            # modules' require lines list what to link instead
            for lib in "$LIB"/*.a; do objcopy --remove-section=.deplibs "$lib"; done
            stage_linux_sysroot
            ;;
        windows)
            mkdir -p "$BUILD_ROOT/headers"
            ln -sfn /usr/include/vulkan "$BUILD_ROOT/headers/vulkan"
            ln -sfn /usr/include/vk_video "$BUILD_ROOT/headers/vk_video"
            use_platform windows
            build_libraries
            stage_mingw_runtime
            ;;
        *)
            echo "Usage: $0 [linux|windows]..."
            exit 1
            ;;
    esac
    echo "built $platform: $(cd "$LIB" && ls *.a | tr '\n' ' ')"
done
