#!/usr/bin/env bash
# Fetches pinned releases of Box2D, miniaudio, cimgui (Dear ImGui), the stb libraries and Magma (mgapp, mgfx) into tools/thirdparty/src
# and builds static libraries into lib/build/third_party, which floof links against when a project uses vendor.
# Usage: tools/thirdparty/build.sh
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$HERE/src"
LIB="$(cd "$HERE/../.." && pwd)/lib/build/third_party"
BUILD="$HERE/.build"

BOX2D_TAG=v3.2.0
MINIAUDIO_TAG=0.11.26
CIMGUI_TAG=1.92.9
STB_COMMIT=6b5799bae8a1fe3792691ef4b72ae26434c3e799
STB_RESIZE_COMMIT=a4f303e34a92d1410d510cbe85a1781ce4b8c9fd
STB_SPRINTF_COMMIT=d9d1bb37d2ea313eb8a734452b178b2c27bbb951
MAGMA_COMMIT=a7b9a40e5ee61a34f90a39c56755b3edc19e2dce

mkdir -p "$SRC" "$LIB" "$BUILD"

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

fetch erincatto/box2d box2d "$BOX2D_TAG"
fetch mackron/miniaudio miniaudio "$MINIAUDIO_TAG"
fetch cimgui/cimgui cimgui "$CIMGUI_TAG"
fetch_commit nothings/stb stb "$STB_COMMIT"
fetch_commit nothings/stb_image_resize stb_image_resize "$STB_RESIZE_COMMIT"
fetch_commit nothings/stb_sprintf stb_sprintf "$STB_SPRINTF_COMMIT"
fetch_commit boxDev2008/Magma magma "$MAGMA_COMMIT"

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

# One object per library from tools/thirdparty/stb, which also wraps stb_easy_font, stb_textedit and
# stb_tilemap_editor so they can be used from a prebuilt archive
mkdir -p "$BUILD/stb"
OBJS=()
for f in "$HERE"/stb/*.c; do
    o="$BUILD/stb/$(basename "$f" .c).o"
    clang -c -O2 -fPIC -w -I"$SRC/stb" -I"$SRC/stb_image_resize" -I"$SRC/stb_sprintf" -I"$HERE/stb" -o "$o" "$f"
    OBJS+=("$o")
done
rm -f "$LIB/libstb.a"
ar rcs "$LIB/libstb.a" "${OBJS[@]}"

# mgapp is built without its main(): Floof programs call mgapp_run themselves
mkdir -p "$BUILD/magma"
for m in mgapp mgfx; do
    clang -c -O2 -fPIC -w -I"$SRC/magma" -o "$BUILD/magma/$m.o" "$HERE/magma/$m.c"
    rm -f "$LIB/lib$m.a"
    ar rcs "$LIB/lib$m.a" "$BUILD/magma/$m.o"
done

echo "built: $(cd "$LIB" && ls *.a | tr '\n' ' ')"
