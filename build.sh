#!/usr/bin/env bash

set -e

CONFIG="${1:-Debug}"

case "$CONFIG" in
    Debug)
        CXXFLAGS="-g -O0 -DDEBUG"
        OUTDIR="bin/Debug-Linux-x64"
        ;;
    Release)
        CXXFLAGS="-O2 -DNDEBUG -flto"
        OUTDIR="bin/Release-Linux-x64"
        ;;
    *)
        echo "Usage: $0 [Debug|Release]"
        exit 1
        ;;
esac

mkdir -p "$OUTDIR"

clang++ \
    $(llvm-config --cxxflags --ldflags) \
    -std=c++20 \
    -fPIC \
    -fexceptions \
    $CXXFLAGS \
    -Isrc \
    src/build.cpp \
    -lz -lzstd \
    -llldELF -llldMinGW -llldCOFF -llldCommon \
    $(llvm-config --libs all --system-libs) \
    -o "$OUTDIR/floof"

# compiler-rt's builtins and crtbegin/crtend, which floof links into every program in place of libgcc
RT_DIR="$(dirname "$(clang --rtlib=compiler-rt -print-libgcc-file-name)")"
mkdir -p lib/build/linux-x64/runtime
for f in libclang_rt.builtins.a clang_rt.crtbegin.o clang_rt.crtend.o; do
    [ -f "$RT_DIR/$f" ] || { echo "missing $RT_DIR/$f: install compiler-rt"; exit 1; }
    cp "$RT_DIR/$f" lib/build/linux-x64/runtime/
done
