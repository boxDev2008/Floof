#!/usr/bin/env bash
# Builds build/floof-example.apk: main.floof and raylib, linked by the Android NDK, for arm64 phones and x86_64 emulators.
# Needs the Android SDK (ANDROID_HOME, default ~/Android/Sdk) with an NDK, build-tools and a platform, plus a JDK, cmake,
# ninja and zip.
# Usage: ./build.sh, then: adb install -r build/floof-example.apk
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="$HERE/build"
SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
MIN_API=28  # core.math needs getrandom, added in Android 9
FLOOF="${FLOOF:-$ROOT/bin/Release-Linux-x64/floof}"

newest() { ls -d "$1"/*/ 2> /dev/null | sort -V | tail -1 | sed 's:/$::'; }

NDK="${ANDROID_NDK_HOME:-$(newest "$SDK/ndk")}"
BUILD_TOOLS="$(newest "$SDK/build-tools")"
PLATFORM="$(newest "$SDK/platforms")"
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64"

for file in "$FLOOF" "$TOOLCHAIN/bin/clang" "$BUILD_TOOLS/aapt2" "$PLATFORM/android.jar"; do
    [ -e "$file" ] || { echo "missing $file"; exit 1; }
done

RAYLIB="${RAYLIB:-$ROOT/tools/thirdparty/src/raylib}"
[ -d "$RAYLIB" ] || { echo "missing $RAYLIB: run tools/thirdparty/build.sh or set RAYLIB to the raylib sources"; exit 1; }

build_abi() {
    local abi="$1" arch="$2"
    local target="$arch-linux-android$MIN_API" work="$OUT/$abi" libs="$OUT/apk/lib/$abi"
    mkdir -p "$work" "$libs"

    cmake -S "$RAYLIB" -B "$work/raylib" -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" -DANDROID_ABI="$abi" \
        -DANDROID_PLATFORM="android-$MIN_API" -DPLATFORM=Android -DBUILD_EXAMPLES=OFF > "$work/raylib.log"
    ninja -C "$work/raylib" >> "$work/raylib.log" || { tail -20 "$work/raylib.log"; return 1; }

    "$FLOOF" "$HERE/main.floof" -c -O aggressive --target "$target" -o "$work/main.o"

    # raylib's activity calls main(); -Bsymbolic keeps that call inside this library
    "$TOOLCHAIN/bin/clang" --target="$target" -shared -o "$libs/libmain.so" "$work/main.o" \
        "$(find "$work/raylib" -name libraylib.a)" -u ANativeActivity_onCreate \
        -Wl,--no-undefined -Wl,-Bsymbolic -Wl,--wrap=fopen -Wl,-z,max-page-size=16384 -Wl,-soname,libmain.so -s \
        -landroid -llog -lEGL -lGLESv2 -lOpenSLES -lm -ldl
}

rm -rf "$OUT/apk"
mkdir -p "$OUT/apk"
build_abi arm64-v8a aarch64 & ARM=$!
build_abi x86_64 x86_64 & X86=$!
wait "$ARM"
wait "$X86"

APK="$OUT/floof-example.apk"
"$BUILD_TOOLS/aapt2" link -I "$PLATFORM/android.jar" --manifest "$HERE/AndroidManifest.xml" -o "$OUT/unaligned.apk"
(cd "$OUT/apk" && zip -q -0 -r "$OUT/unaligned.apk" lib)
"$BUILD_TOOLS/zipalign" -f -P 16 4 "$OUT/unaligned.apk" "$APK"

KEY="$OUT/debug.keystore"
[ -f "$KEY" ] || keytool -genkeypair -keystore "$KEY" -storepass android -alias debug -keyalg RSA -validity 10000 \
    -dname "CN=Android Debug" 2> /dev/null
"$BUILD_TOOLS/apksigner" sign --ks "$KEY" --ks-pass pass:android "$APK"
rm -f "$OUT/unaligned.apk"

echo "Built $APK"
