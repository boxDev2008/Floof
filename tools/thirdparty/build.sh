#!/usr/bin/env bash
# Fetches pinned releases of Box2D, miniaudio and cimgui (Dear ImGui) into <project>/third_party
# and builds static libraries into <project>/lib for `library_paths = ["lib"]`.
# Usage: tools/thirdparty/build.sh <project dir>
set -e
PROJECT="$(cd "${1:?usage: build.sh <project dir>}" && pwd)"
SRC="$PROJECT/third_party"
LIB="$PROJECT/lib"
BUILD="$SRC/.build"

BOX2D_TAG=v3.2.0
MINIAUDIO_TAG=0.11.26
CIMGUI_TAG=1.92.9

mkdir -p "$SRC" "$LIB" "$BUILD"

fetch() {
    if [ ! -d "$SRC/$2" ]; then
        git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$3" \
            --recurse-submodules --shallow-submodules "https://github.com/$1.git" "$SRC/$2"
    fi
}

fetch erincatto/box2d box2d "$BOX2D_TAG"
fetch mackron/miniaudio miniaudio "$MINIAUDIO_TAG"
fetch cimgui/cimgui cimgui "$CIMGUI_TAG"

cmake -S "$SRC/box2d" -B "$BUILD/box2d" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang \
    -DBOX2D_SAMPLES=OFF -DBOX2D_UNIT_TESTS=OFF -DBOX2D_BENCHMARKS=OFF -DBUILD_SHARED_LIBS=OFF \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON > /dev/null
cmake --build "$BUILD/box2d" > /dev/null
cp "$(find "$BUILD/box2d" -name 'libbox2d*.a' | head -1)" "$LIB/libbox2d.a"

mkdir -p "$BUILD/miniaudio"
clang -c -O2 -fPIC -o "$BUILD/miniaudio/miniaudio.o" -x c "$SRC/miniaudio/miniaudio.c" -I"$SRC/miniaudio"
ar rcs "$LIB/libminiaudio.a" "$BUILD/miniaudio/miniaudio.o"

IMGUI="$SRC/cimgui/imgui"
mkdir -p "$BUILD/cimgui"
OBJS=()
for f in "$SRC/cimgui/cimgui.cpp" "$SRC/cimgui/cimgui_impl.cpp" "$IMGUI"/imgui*.cpp \
         "$IMGUI/backends/imgui_impl_glfw.cpp" "$IMGUI/backends/imgui_impl_opengl3.cpp"; do
    [ -f "$f" ] || continue
    o="$BUILD/cimgui/$(basename "$f" .cpp).o"
    clang++ -c -O2 -fPIC -fno-exceptions -fno-rtti -std=c++17 -I"$IMGUI" -I"$IMGUI/backends" -I"$SRC/cimgui" \
        -DIMGUI_USER_CONFIG='"../cimconfig.h"' -DIMGUI_IMPL_API='extern "C"' -DIMGUI_DISABLE_OBSOLETE_FUNCTIONS=1 \
        -DCIMGUI_USE_GLFW -DCIMGUI_USE_OPENGL3 -o "$o" "$f"
    OBJS+=("$o")
done
rm -f "$LIB/libcimgui.a"
ar rcs "$LIB/libcimgui.a" "${OBJS[@]}"

echo "built: $(cd "$LIB" && ls *.a | tr '\n' ' ')"
