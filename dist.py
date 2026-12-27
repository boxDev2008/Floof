#!/usr/bin/env python3
"""Builds one release archive per compiler, dist/floof-<platform>.zip. Each has a floof/ folder with the compiler for that
platform and all of lib/: the standard library and lib/build/<platform>/ for every platform, with the runtime and the
static third-party libraries, so any compiler can build for any platform.

The compilers link LLVM statically, from the official LLVM release archives cached in dist/.cache. There is none for
riscv64, so floof can build riscv64 programs but does not run there itself. linux-arm64 is cross-compiled against a
Debian 13 sysroot, downloaded into dist/.cache. The Windows compilers are cross-compiled with clang-cl and lld-link
against the MSVC CRT and Windows SDK from xwin (XWIN_DIR, default ~/.cache/cargo-xwin/xwin). Create one with:
  xwin --accept-license --manifest-version 18 --arch x86_64,aarch64 splat --output <dir>
Manifest 18 is Visual Studio 2026: LLVM's arm64 archive needs its newer C++ runtime.

The third-party libraries and the MinGW-w64 runtime come from tools/thirdparty/build.py. The compilers build in parallel,
with logs in dist/.cache/logs. Runs on Linux, also in WSL.
"""
import argparse
import os
import shutil
import sys
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))
from buildtools import (ROOT, BuildError, copy, digest, download, fetch_debs, git_clone, is_current, main, remake_dir,
                        remove, require_linux, require_tools, run_parallel, use_llvm_config, version)

DIST = ROOT / "dist"
CACHE = DIST / ".cache"
COMMON = CACHE / "stage/common"  # what every archive contains
BIN = CACHE / "stage/bin"
COMPILERS = ["linux-x64", "linux-arm64", "windows-x64", "windows-arm64"]
LIB_PLATFORMS = ["linux-x64", "linux-arm64", "linux-riscv64", "windows-x64", "windows-arm64"]

# Not every LLVM release has an archive for all four platforms
LLVM_VERSION = os.environ.get("LLVM_VERSION") or "23.1.7"
LLVM_URL = f"https://github.com/llvm/llvm-project/releases/download/llvmorg-{LLVM_VERSION}"
XWIN_DIR = Path(os.environ.get("XWIN_DIR") or Path.home() / ".cache/cargo-xwin/xwin")
ZLIB_TAG = "v1.3.1"
ZSTD_TAG = "v1.5.7"
ARM64_SYSROOT_RELEASE = "trixie"
ARM64_SYSROOT_PACKAGES = ["libc6", "libc6-dev", "linux-libc-dev", "libgcc-s1", "libgcc-14-dev", "libstdc++-14-dev"]

ZLIB_SOURCES = [CACHE / f"src/zlib-{ZLIB_TAG}/{name}.c" for name in [
    "adler32", "compress", "crc32", "deflate", "gzclose", "gzlib", "gzread", "gzwrite", "infback", "inffast", "inflate",
    "inftrees", "trees", "uncompr", "zutil"]]


def zstd_sources():
    return [path for part in ["common", "compress", "decompress"] for path in sorted(CACHE.glob(f"src/zstd-{ZSTD_TAG}/lib/{part}/*.c"))]


def fetch_source(repository, name, tag):
    folder = CACHE / f"src/{name}-{tag}"
    if not folder.is_dir():
        git_clone(repository, folder, tag)


def fetch_llvm(job, archive, folder, patterns):
    done = folder / ".done"  # records the extracted patterns, so adding a pattern extracts the archive again
    if is_current(done, " ".join(patterns)):
        return
    path = CACHE / archive
    if not path.exists():
        job.say(f"downloading {archive}")
        download(f"{LLVM_URL}/{archive}", path)
    job.say(f"extracting {archive}")
    remake_dir(folder)
    job.run("tar", "--use-compress-program=zstd -d --long=31", "-xf", path, "-C", folder, "--strip-components=1",
            "--wildcards", *patterns)
    done.write_text(" ".join(patterns))
    path.unlink()


def static_lib(job, out, sources, suffix, compile_command, archive_command):
    """Builds a static library if its sources, commands or compiler changed. The commands are lists to add files to."""
    key = digest(version("clang"), ZLIB_TAG, ZSTD_TAG, compile_command("<source>", "<object>"), archive_command, *sources)
    stamp = out.with_name(out.name + ".key")
    if is_current(stamp, key, out):
        return
    objects = job.compile(sources, out.with_suffix(""), suffix, compile_command)
    remove(out)
    job.run(*archive_command, *objects)
    stamp.write_text(key)


# ---- Linux

def fetch_arm64_sysroot(job, root):
    done = root / ".done"
    if is_current(done, " ".join(ARM64_SYSROOT_PACKAGES)):
        return
    job.say("downloading the arm64 sysroot")
    remake_dir(root)
    (root / "usr/lib").mkdir(parents=True)
    (root / "lib").symlink_to("usr/lib")
    work = CACHE / "debs-arm64"
    fetch_debs("arm64", ARM64_SYSROOT_RELEASE, ARM64_SYSROOT_PACKAGES, work, root)
    remove(work)
    done.write_text(" ".join(ARM64_SYSROOT_PACKAGES))


def build_linux(job, arch):
    llvm, deps, out = CACHE / f"llvm-linux-{arch}", CACHE / f"linux-{arch}-deps", BIN / f"linux-{arch}"
    target = []
    if arch == "arm64":
        fetch_arm64_sysroot(job, CACHE / "sysroot-arm64")
        target = ["--target=aarch64-linux-gnu", f"--sysroot={CACHE / 'sysroot-arm64'}"]
    fetch_llvm(job, f"LLVM-{LLVM_VERSION}-Linux-{arch.upper()}.tar.zst", llvm, [
        "*/include/llvm/*", "*/include/llvm-c/*", "*/include/lld/*", "*/lib/libLLVM*.a", "*/lib/liblld*.a",
        "*/lib/clang/*/lib/*/libclang_rt.builtins.a", "*/lib/clang/*/lib/*/clang_rt.crt*.o"])

    def lib(name, sources, *flags):
        static_lib(job, deps / name, sources, ".o",
                   lambda source, obj: ["clang", *target, "-c", "-O2", "-fPIC", "-DNDEBUG", "-w", *flags, "-o", obj, source],
                   ["llvm-ar", "rcs", deps / name])
        return deps / name

    job.say("building zlib, zstd and the libxml2 stub")
    deps.mkdir(exist_ok=True)
    libs = [lib("libz.a", ZLIB_SOURCES, "-DHAVE_UNISTD_H"), lib("libzstd.a", zstd_sources(), "-DZSTD_DISABLE_ASM"),
            lib("libxml2_stub.a", [ROOT / "tools/dist/libxml2_stub.c"])]

    job.say("building floof")
    out.mkdir(parents=True, exist_ok=True)
    job.run("clang++", *target, "-fuse-ld=lld", "-std=c++20", "-O2", "-DNDEBUG", "-fPIC", "-fexceptions",
            f"-I{ROOT / 'src'}", f"-I{llvm / 'include'}", ROOT / "src/build.cpp", ROOT / "tools/dist/polly_stub.cpp",
            "-o", out / "floof", *[llvm / f"lib/liblld{name}.a" for name in ["ELF", "MinGW", "COFF", "Common"]],
            "-Wl,--start-group", *sorted(llvm.glob("lib/libLLVM*.a")), "-Wl,--end-group", *libs,
            "-lrt", "-ldl", "-lm", "-lpthread", "-static-libstdc++", "-static-libgcc")
    job.run("llvm-strip", out / "floof")

    if arch == "x64":  # tools/thirdparty/build.py already puts clang's runtime for the other platforms into lib/build
        runtime = next(path.parent for path in llvm.glob("lib/clang/*/lib/*x86_64*/libclang_rt.builtins.a"))
        copy([runtime / name for name in ["libclang_rt.builtins.a", "clang_rt.crtbegin.o", "clang_rt.crtend.o"]],
             ROOT / "lib/build/linux-x64/runtime")


# ---- Windows

def build_windows(job, arch):
    llvm, deps, out = CACHE / f"llvm-windows-{arch}", CACHE / f"windows-{arch}-deps", BIN / f"windows-{arch}"
    machine = {"x64": "x86_64", "arm64": "aarch64"}[arch]
    if not (XWIN_DIR / f"crt/lib/{machine}").is_dir() or not (XWIN_DIR / f"sdk/lib/um/{machine}").is_dir():
        raise BuildError(f"no MSVC CRT/SDK for {machine} at {XWIN_DIR}; run: xwin --accept-license --manifest-version 18 "
                         f"--arch x86_64,aarch64 splat --output {XWIN_DIR}")
    fetch_llvm(job, f"clang+llvm-{LLVM_VERSION}-{machine}-pc-windows-msvc.tar.zst", llvm, [
        "*/include/llvm/*", "*/include/llvm-c/*", "*/include/lld/*", "*/lib/LLVM*.lib", "*/lib/lld*.lib"])

    clang_cl = ["clang-cl", f"--target={machine}-pc-windows-msvc", "/nologo", "/O2", "/MT", "/DNDEBUG"]
    for include in ["crt/include", "sdk/include/ucrt", "sdk/include/um", "sdk/include/shared"]:
        clang_cl += ["/imsvc", XWIN_DIR / include]

    def lib(name, sources, *flags):
        static_lib(job, deps / name, sources, ".obj",
                   lambda source, obj: [*clang_cl, "/c", "-w", *flags, f"/Fo{obj}", source],
                   ["llvm-lib", "/nologo", f"/out:{deps / name}"])
        return deps / name

    job.say("building zlib, zstd and the libxml2 stub")
    deps.mkdir(exist_ok=True)
    libs = [lib("zlib.lib", ZLIB_SOURCES), lib("zstd.lib", zstd_sources(), "-DZSTD_DISABLE_ASM"),
            lib("libxml2_stub.lib", [ROOT / "tools/dist/libxml2_stub.c"])]

    job.say("building floof")
    out.mkdir(parents=True, exist_ok=True)
    job.run(*clang_cl, "-fuse-ld=lld", "/std:c++20", "/EHsc", "/D_CRT_SECURE_NO_WARNINGS",
            f"/I{ROOT / 'src'}", f"/I{llvm / 'include'}", f"/Fo{deps / 'floof-main.obj'}", f"/Fe{out / 'floof.exe'}",
            ROOT / "src/build.cpp", "/link",
            *[f"/libpath:{XWIN_DIR / folder / machine}" for folder in ["crt/lib", "sdk/lib/um", "sdk/lib/ucrt"]],
            f"/libpath:{llvm / 'lib'}", "lldELF.lib", "lldMinGW.lib", "lldCOFF.lib", "lldCommon.lib",
            *[path.name for path in sorted(llvm.glob("lib/LLVM*.lib")) if path.name != "LLVM-C.lib"],
            *libs, "version.lib", "ntdll.lib")
    for leftover in ["floof.lib", "floof.exp"]:
        remove(out / leftover)


# ---- The release archives

def stage():
    remake_dir(COMMON)
    shutil.copy(ROOT / "LICENSE", COMMON)
    for name in ["core", "libc", "vendor"]:
        shutil.copytree(ROOT / "lib" / name, COMMON / "lib" / name)
    for platform in LIB_PLATFORMS:
        shutil.copytree(ROOT / "lib/build" / platform, COMMON / "lib/build" / platform)


def check_libs():
    for platform in LIB_PLATFORMS:
        if not (ROOT / f"lib/build/{platform}/third_party").is_dir():
            raise BuildError(f"missing lib/build/{platform}: run tools/thirdparty/build.py")


def package(name):
    path = DIST / f"floof-{name}.zip"
    part = path.with_name(path.name + ".part")
    with zipfile.ZipFile(part, "w", zipfile.ZIP_DEFLATED) as archive:
        for folder in [BIN / name, COMMON]:
            for file in sorted(folder.rglob("*")):
                archive.write(file, "floof" / file.relative_to(folder))
    part.replace(path)
    return f"built dist/{path.name} ({path.stat().st_size / 1e6:.0f} MB)"


def dist():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("compilers", nargs="*", metavar="compiler",
                        help=f"build only the archives for these: {', '.join(COMPILERS)} (default: all)")
    compilers = list(dict.fromkeys(parser.parse_args().compilers)) or COMPILERS
    if set(compilers) - set(COMPILERS):
        parser.error(f"expected {', '.join(COMPILERS)}")

    require_linux("dist.py")
    use_llvm_config()
    require_tools("git", "tar", "zstd", "clang", "clang++", "clang-cl", "ld.lld", "lld-link", "llvm-ar", "llvm-lib",
                  "llvm-strip")

    def build_compiler(job):
        system, arch = job.name.split("-")
        (build_linux if system == "linux" else build_windows)(job, arch)

    check_libs()
    fetch_source("madler/zlib", "zlib", ZLIB_TAG)
    fetch_source("facebook/zstd", "zstd", ZSTD_TAG)
    run_parallel(build_compiler, compilers, CACHE / "logs")
    if not (ROOT / "lib/build/linux-x64/runtime/libclang_rt.builtins.a").is_file():
        raise BuildError("missing clang's runtime in lib/build/linux-x64: build the linux-x64 compiler once")
    stage()
    with ThreadPoolExecutor(len(compilers)) as pool:
        print(*pool.map(package, compilers), sep="\n")


if __name__ == "__main__":
    main(dist)
