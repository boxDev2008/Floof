#!/usr/bin/env bash
# Builds one release folder, dist/floof/, and dist/floof.zip: the compiler for every platform in bin/<platform>/
# (linux-x64, linux-arm64, windows-x64, windows-arm64), sharing lib/, which holds the standard library and
# lib/build/<platform>/ with the runtime and the static third-party libraries, so any compiler can build for any platform.
# The compilers link LLVM statically, from the official LLVM release archives cached in dist/.cache. There is none for
# riscv64, so floof can build riscv64 programs but does not run there itself.
# linux-arm64 is cross-compiled against a Debian 13 sysroot, downloaded into dist/.cache.
# The Windows compilers are cross-compiled with clang-cl and lld-link against the MSVC CRT and Windows SDK from xwin
# (XWIN_DIR, default ~/.cache/cargo-xwin/xwin; create one with:
# xwin --accept-license --manifest-version 18 --arch x86_64,aarch64 splat --output <dir>).
# Manifest 18 is Visual Studio 2026: LLVM's arm64 archive needs its newer C++ runtime.
# The third-party libraries and the MinGW-w64 runtime come from tools/thirdparty/build.sh.
# Usage: ./dist.sh [linux-x64|linux-arm64|windows-x64|windows-arm64]...   (default: all; builds only those compilers, the
# folder keeps the others)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
DIST="$ROOT/dist"
CACHE="$DIST/.cache"

# Not every LLVM release has an archive for all four platforms
LLVM_VERSION="${LLVM_VERSION:-23.1.7}"
LLVM_URL="https://github.com/llvm/llvm-project/releases/download/llvmorg-$LLVM_VERSION"
XWIN_DIR="${XWIN_DIR:-$HOME/.cache/cargo-xwin/xwin}"
JOBS="$(nproc)"
ZLIB_TAG=v1.3.1
ZSTD_TAG=v1.5.7
DEBIAN_MIRROR=https://deb.debian.org/debian
DEBIAN_RELEASE=trixie
ARM64_SYSROOT_PACKAGES=(libc6 libc6-dev linux-libc-dev libgcc-s1 libgcc-14-dev libstdc++-14-dev)

TARGETS=("$@")
[ ${#TARGETS[@]} -eq 0 ] && TARGETS=(linux-x64 linux-arm64 windows-x64 windows-arm64)

for tool in clang clang++ clang-cl ld.lld lld-link llvm-ar llvm-lib llvm-strip zip curl ar tar xz zstd; do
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

OUT="$DIST/floof"

stage() {
    mkdir -p "$OUT"
    rm -rf "$OUT/lib"
    mkdir -p "$OUT/lib/build"
    cp "$ROOT/LICENSE" "$OUT/"
    cp -r "$ROOT/lib/core" "$ROOT/lib/libc" "$ROOT/lib/vendor" "$OUT/lib/"
    for platform in linux-x64 linux-arm64 linux-riscv64 windows-x64 windows-arm64; do
        [ -d "$ROOT/lib/build/$platform/third_party" ] || { echo "missing lib/build/$platform: run tools/thirdparty/build.sh"; exit 1; }
        cp -r "$ROOT/lib/build/$platform" "$OUT/lib/build/"
    done
}

package() {
    rm -f "$DIST/floof.zip"
    (cd "$DIST" && zip -qr floof.zip floof)
    echo "built dist/floof.zip ($(du -h "$DIST/floof.zip" | cut -f1))"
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
        clang "${LINUX_FLAGS[@]}" -c -O2 -fPIC -DNDEBUG -w "${flags[@]}" -o "$obj" "$f" &
        pids+=($!)
        if [ ${#pids[@]} -ge "$JOBS" ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
    done
    for pid in "${pids[@]}"; do wait "$pid"; done
    rm -f "$out"
    llvm-ar rcs "$out" "${objs[@]}"
}

# Usage: fetch_arm64_sysroot <dir>
fetch_arm64_sysroot() {
    local root="$1" work="$CACHE/debs-arm64" pkg file
    if [ -f "$root/.done" ] && [ "$(cat "$root/.done")" = "${ARM64_SYSROOT_PACKAGES[*]}" ]; then return; fi
    echo "downloading the arm64 sysroot"
    rm -rf "$root" "$work"
    mkdir -p "$root/usr/lib" "$work"
    ln -s usr/lib "$root/lib"
    curl -fsSL "$DEBIAN_MIRROR/dists/$DEBIAN_RELEASE/main/binary-arm64/Packages.xz" | xz -d > "$work/Packages"
    for pkg in "${ARM64_SYSROOT_PACKAGES[@]}"; do
        file="$(awk -v p="$pkg" '$1 == "Package:" { hit = ($2 == p) } hit && $1 == "Filename:" { print $2; exit }' "$work/Packages")"
        [ -n "$file" ] || { echo "no Debian package $pkg"; exit 1; }
        curl -fsSL -o "$work/$pkg.deb" "$DEBIAN_MIRROR/$file"
        (cd "$work" && ar x "$pkg.deb" && tar -xf data.tar.* --keep-directory-symlink -C "$root" && rm -f data.tar.* control.tar.* debian-binary)
    done
    rm -rf "$work"
    echo "${ARM64_SYSROOT_PACKAGES[*]}" > "$root/.done"
}

# Flags that make clang build for the platform build_linux is working on
LINUX_FLAGS=()

# Usage: build_linux <x64|arm64>
build_linux() {
    local arch="$1" llvm="$CACHE/llvm-linux-$1" deps="$CACHE/linux-$1-deps" bin="$OUT/bin/linux-$1" llvm_arch=X64
    LINUX_FLAGS=()
    if [ "$arch" = arm64 ]; then
        llvm_arch=ARM64
        fetch_arm64_sysroot "$CACHE/sysroot-arm64"
        LINUX_FLAGS=(--target=aarch64-linux-gnu --sysroot="$CACHE/sysroot-arm64")
    fi
    fetch_llvm "LLVM-$LLVM_VERSION-Linux-$llvm_arch.tar.zst" "llvm-linux-$arch" \
        '*/include/llvm/*' '*/include/llvm-c/*' '*/include/lld/*' '*/lib/libLLVM*.a' '*/lib/liblld*.a' \
        '*/lib/clang/*/lib/*/libclang_rt.builtins.a' '*/lib/clang/*/lib/*/clang_rt.crt*.o'

    echo "building zlib and zstd (linux-$arch)"
    fetch_source madler/zlib zlib "$ZLIB_TAG"
    fetch_source facebook/zstd zstd "$ZSTD_TAG"
    linux_lib "$deps/libz.a" "$deps/zlib" -DHAVE_UNISTD_H -- $(printf "$CACHE/src/zlib/%s.c " "${ZLIB_SOURCES[@]}")
    linux_lib "$deps/libzstd.a" "$deps/zstd" -DZSTD_DISABLE_ASM -- $(zstd_sources)

    echo "building floof (linux-$arch)"
    mkdir -p "$bin"
    clang "${LINUX_FLAGS[@]}" -c -O2 -fPIC -o "$deps/libxml2_stub.o" "$ROOT/tools/dist/libxml2_stub.c"
    clang++ "${LINUX_FLAGS[@]}" -fuse-ld=lld -std=c++20 -O2 -DNDEBUG -fPIC -fexceptions -I"$ROOT/src" -I"$llvm/include" \
        "$ROOT/src/build.cpp" "$ROOT/tools/dist/polly_stub.cpp" "$deps/libxml2_stub.o" -o "$bin/floof" \
        "$llvm/lib/liblldELF.a" "$llvm/lib/liblldMinGW.a" "$llvm/lib/liblldCOFF.a" "$llvm/lib/liblldCommon.a" \
        -Wl,--start-group "$llvm"/lib/libLLVM*.a -Wl,--end-group \
        "$deps/libz.a" "$deps/libzstd.a" -lrt -ldl -lm -lpthread -static-libstdc++ -static-libgcc
    llvm-strip "$bin/floof"

    # tools/thirdparty/build.sh already puts clang's runtime for the other platforms into lib/build
    if [ "$arch" = x64 ]; then
        local rt
        rt="$(dirname "$(find "$llvm/lib/clang" -path '*x86_64*' -name libclang_rt.builtins.a | head -1)")"
        mkdir -p "$OUT/lib/build/linux-x64/runtime"
        cp "$rt/libclang_rt.builtins.a" "$rt/clang_rt.crtbegin.o" "$rt/clang_rt.crtend.o" "$OUT/lib/build/linux-x64/runtime/"
    fi
}

WIN_INCLUDES=()
WIN_LIBPATHS=()
WIN_TARGET=

# Usage: setup_windows_sdk <x86_64|aarch64>
setup_windows_sdk() {
    [ -d "$XWIN_DIR/crt/lib/$1" ] && [ -d "$XWIN_DIR/sdk/lib/um/$1" ] || {
        echo "no MSVC CRT/SDK for $1 at $XWIN_DIR; run: xwin --accept-license --manifest-version 18 --arch x86_64,aarch64 splat --output $XWIN_DIR"
        exit 1
    }
    WIN_TARGET="$1-pc-windows-msvc"
    WIN_INCLUDES=(/imsvc "$XWIN_DIR/crt/include" /imsvc "$XWIN_DIR/sdk/include/ucrt"
                  /imsvc "$XWIN_DIR/sdk/include/um" /imsvc "$XWIN_DIR/sdk/include/shared")
    WIN_LIBPATHS=(/libpath:"$XWIN_DIR/crt/lib/$1" /libpath:"$XWIN_DIR/sdk/lib/um/$1"
                  /libpath:"$XWIN_DIR/sdk/lib/ucrt/$1")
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
        clang-cl --target="$WIN_TARGET" /nologo /c /O2 /MD /DNDEBUG -w \
            "${flags[@]}" "${WIN_INCLUDES[@]}" "/Fo$obj" "$f" &
        pids+=($!)
        if [ ${#pids[@]} -ge "$JOBS" ]; then wait "${pids[0]}"; pids=("${pids[@]:1}"); fi
    done
    for pid in "${pids[@]}"; do wait "$pid"; done
    llvm-lib /nologo "/out:$out" "${objs[@]}"
}

# Usage: build_windows <x64|arm64>
build_windows() {
    local arch="$1" llvm="$CACHE/llvm-windows-$1" deps="$CACHE/windows-$1-deps" bin="$OUT/bin/windows-$1" llvm_arch=x86_64
    [ "$arch" = arm64 ] && llvm_arch=aarch64
    setup_windows_sdk "$llvm_arch"
    fetch_llvm "clang+llvm-$LLVM_VERSION-$llvm_arch-pc-windows-msvc.tar.zst" "llvm-windows-$arch" \
        '*/include/llvm/*' '*/include/llvm-c/*' '*/include/lld/*' '*/lib/LLVM*.lib' '*/lib/lld*.lib'

    echo "building zlib and zstd (windows-$arch)"
    fetch_source madler/zlib zlib "$ZLIB_TAG"
    fetch_source facebook/zstd zstd "$ZSTD_TAG"
    win_lib "$deps/zlib.lib" "$deps/zlib" /MT \
        -- $(printf "$CACHE/src/zlib/%s.c " "${ZLIB_SOURCES[@]}")
    win_lib "$deps/zstd.lib" "$deps/zstd" /MT -DZSTD_DISABLE_ASM -- $(zstd_sources)
    win_lib "$deps/libxml2_stub.lib" "$deps/libxml2_stub" /MT -- "$ROOT/tools/dist/libxml2_stub.c"

    echo "building floof (windows-$arch)"
    mkdir -p "$bin"
    local llvm_libs=()
    for lib in "$llvm"/lib/LLVM*.lib; do
        [ "$(basename "$lib")" = "LLVM-C.lib" ] || llvm_libs+=("$(basename "$lib")")
    done
    clang-cl --target="$WIN_TARGET" -fuse-ld=lld /nologo /std:c++20 /O2 /MT /EHsc /DNDEBUG /D_CRT_SECURE_NO_WARNINGS \
        "${WIN_INCLUDES[@]}" /I"$ROOT/src" /I"$llvm/include" \
        /Fo"$deps/floof-main.obj" /Fe"$bin/floof.exe" "$ROOT/src/build.cpp" \
        /link "${WIN_LIBPATHS[@]}" /libpath:"$llvm/lib" lldELF.lib lldMinGW.lib lldCOFF.lib lldCommon.lib "${llvm_libs[@]}" \
        "$deps/zlib.lib" "$deps/zstd.lib" "$deps/libxml2_stub.lib" version.lib ntdll.lib
    rm -f "$bin/floof.lib" "$bin/floof.exp"
}

stage
for target in "${TARGETS[@]}"; do
    case "$target" in
        linux-x64|linux-arm64) build_linux "${target#linux-}" ;;
        windows-x64|windows-arm64) build_windows "${target#windows-}" ;;
        *) echo "Usage: $0 [linux-x64|linux-arm64|windows-x64|windows-arm64]..."; exit 1 ;;
    esac
done
package
