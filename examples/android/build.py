#!/usr/bin/env python3
"""Builds build/floof-example.apk: main.floof and raylib, linked by the Android NDK, for arm64 phones and x86_64 emulators.

Needs the Android SDK (ANDROID_HOME, default ~/Android/Sdk) with an NDK, build-tools and a platform, plus a JDK, cmake and
ninja. Then install it with: adb install -r build/floof-example.apk
"""
import argparse
import os
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "tools"))
from buildtools import IS_WINDOWS, ROOT, BuildError, find, host_arch, main, newest, remake_dir, remove, run, run_parallel

HERE = Path(__file__).resolve().parent
OUT = HERE / "build"
MIN_API = 28  # core.math needs getrandom, added in Android 9
ABIS = {"arm64-v8a": "aarch64", "x86_64": "x86_64"}
EXE = ".exe" if IS_WINDOWS else ""
BAT = ".bat" if IS_WINDOWS else ""


def path_setting(name, default):
    return Path(os.environ[name]) if os.environ.get(name) else default


def build():
    argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter).parse_args()
    system = "Windows" if IS_WINDOWS else "Linux"
    floof = path_setting("FLOOF", ROOT / f"bin/Release-{system}-{host_arch()}/floof{EXE}")
    sdk = path_setting("ANDROID_HOME", Path.home() / "Android/Sdk")
    ndk = path_setting("ANDROID_NDK_HOME", newest(sdk / "ndk") or sdk / "ndk")
    build_tools = newest(sdk / "build-tools") or sdk / "build-tools"
    android_jar = (newest(sdk / "platforms") or sdk / "platforms") / "android.jar"
    clang = ndk / f"toolchains/llvm/prebuilt/{system.lower()}-x86_64/bin/clang{EXE}"
    for file in [floof, clang, build_tools / f"aapt2{EXE}", android_jar]:
        if not file.exists():
            raise BuildError(f"missing {file}")
    raylib = path_setting("RAYLIB", ROOT / "tools/thirdparty/src/raylib")
    if not raylib.is_dir():
        raise BuildError(f"missing {raylib}: run tools/thirdparty/build.py or set RAYLIB to the raylib sources")

    def build_abi(job):
        target = f"{ABIS[job.name]}-linux-android{MIN_API}"
        work, libs = OUT / job.name, OUT / "apk/lib" / job.name
        work.mkdir(parents=True, exist_ok=True)
        libs.mkdir(parents=True)
        job.run("cmake", "-S", raylib, "-B", work / "raylib", "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release",
                f"-DCMAKE_TOOLCHAIN_FILE={ndk / 'build/cmake/android.toolchain.cmake'}", f"-DANDROID_ABI={job.name}",
                f"-DANDROID_PLATFORM=android-{MIN_API}", "-DPLATFORM=Android", "-DBUILD_EXAMPLES=OFF")
        job.run("ninja", "-C", work / "raylib")
        job.run(floof, HERE / "main.floof", "-c", "-O", "aggressive", "--target", target, "-o", work / "main.o")
        # raylib's activity calls main(); -Bsymbolic keeps that call inside this library
        job.run(clang, f"--target={target}", "-shared", "-o", libs / "libmain.so", work / "main.o",
                find(work / "raylib", "libraylib.a"), "-u", "ANativeActivity_onCreate", "-Wl,--no-undefined", "-Wl,-Bsymbolic",
                "-Wl,--wrap=fopen", "-Wl,-z,max-page-size=16384", "-Wl,-soname,libmain.so", "-s",
                "-landroid", "-llog", "-lEGL", "-lGLESv2", "-lOpenSLES", "-lm", "-ldl")

    remake_dir(OUT / "apk")
    run_parallel(build_abi, list(ABIS), OUT / "logs")

    unaligned, apk, key = OUT / "unaligned.apk", OUT / "floof-example.apk", OUT / "debug.keystore"
    run(build_tools / f"aapt2{EXE}", "link", "-I", android_jar, "--manifest", HERE / "AndroidManifest.xml", "-o", unaligned)
    with zipfile.ZipFile(unaligned, "a", zipfile.ZIP_STORED) as archive:
        for file in sorted((OUT / "apk").rglob("*.so")):
            archive.write(file, file.relative_to(OUT / "apk"))
    run(build_tools / f"zipalign{EXE}", "-f", "-P", "16", "4", unaligned, apk)
    if not key.exists():
        run("keytool", "-genkeypair", "-keystore", key, "-storepass", "android", "-alias", "debug", "-keyalg", "RSA",
            "-validity", "10000", "-dname", "CN=Android Debug")
    run(build_tools / f"apksigner{BAT}", "sign", "--ks", key, "--ks-pass", "pass:android", apk)
    remove(unaligned)
    print(f"Built {apk}")


if __name__ == "__main__":
    main(build)
