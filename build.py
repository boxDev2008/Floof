#!/usr/bin/env python3
"""Builds the compiler for this machine into bin/<config>-<OS>-<arch>/.

On Linux it needs clang and LLVM with llvm-config; on Windows, clang-cl and LLVM_DIR set to an LLVM install.
"""
import argparse
import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))
from buildtools import IS_WINDOWS, ROOT, BuildError, host_arch, main, output, run, use_llvm_config

LLD_LIBS = ["lldELF", "lldMinGW", "lldCOFF", "lldCommon"]


def build_linux(release, arch, out):
    use_llvm_config()
    flags = ["-O2", "-DNDEBUG"] if release else ["-g", "-O0", "-DDEBUG"]
    if shutil.which("ld.lld"):
        flags.append("-fuse-ld=lld")  # links much faster than the default linker
    run("clang++", *output("llvm-config", "--cxxflags", "--ldflags").split(), "-std=c++20", "-fPIC", "-fexceptions", *flags,
        f"-I{ROOT / 'src'}", ROOT / "src/build.cpp", "-lz", "-lzstd", *[f"-l{lib}" for lib in LLD_LIBS],
        *output("llvm-config", "--libs", "all", "--system-libs").split(), "-o", out / "floof")
    copy_runtime(arch)
    return out / "floof"


def copy_runtime(arch):
    """Copies compiler-rt's builtins and crtbegin/crtend, which floof links into every program in place of libgcc."""
    folder = Path(output("clang", "--rtlib=compiler-rt", "-print-libgcc-file-name")).parent
    runtime = ROOT / f"lib/build/linux-{arch}/runtime"
    runtime.mkdir(parents=True, exist_ok=True)
    machine = {"x64": "x86_64", "arm64": "aarch64"}.get(arch, arch)
    for name in ["libclang_rt.builtins.a", "clang_rt.crtbegin.o", "clang_rt.crtend.o"]:
        stem, suffix = os.path.splitext(name)
        # Debian and Ubuntu put the architecture in the name
        source = next((path for path in [folder / name, folder / f"{stem}-{machine}{suffix}"] if path.is_file()), None)
        if not source:
            raise BuildError(f"missing {folder / name}: install compiler-rt")
        shutil.copy(source, runtime / name)


def build_windows(release, arch, out):
    if not os.environ.get("LLVM_DIR"):
        raise BuildError("LLVM_DIR is not set. Set it to your LLVM installation directory.")
    llvm = Path(os.environ["LLVM_DIR"])
    flags = ["/O2", "/DNDEBUG"] if release else ["/Od", "/Zi", "/DDEBUG"]
    if shutil.which("lld-link"):
        flags.append("-fuse-ld=lld")
    llvm_libs = [lib.name for lib in sorted(llvm.glob("lib/LLVM*.lib")) if lib.name.lower() != "llvm-c.lib"]
    run("clang-cl", "/nologo", "/std:c++20", "/EHsc", "/MT", "/D_CRT_SECURE_NO_WARNINGS", *flags,
        "-Wno-unused-command-line-argument", f"/I{ROOT / 'src'}", f"/I{llvm / 'include'}", f"/Fe:{out / 'floof.exe'}",
        ROOT / "src/build.cpp", ROOT / "tools/dist/libxml2_stub.c", "/link", f"/LIBPATH:{llvm / 'lib'}",
        *[f"{lib}.lib" for lib in LLD_LIBS], *llvm_libs, "zlib.lib", "zstd.lib", "version.lib", "ntdll.lib")
    if not (ROOT / f"lib/build/windows-{arch}/runtime/crt2.o").exists():
        print(f"Note: lib/build/windows-{arch} is missing. Copy lib/build from a floof release or run "
              "tools/thirdparty/build.py on Linux.")
    return out / "floof.exe"


def build():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("config", nargs="?", default="Debug", type=str.capitalize, choices=["Debug", "Release"],
                        help="default: Debug")
    config = parser.parse_args().config
    arch = host_arch()
    out = ROOT / f"bin/{config}-{'Windows' if IS_WINDOWS else 'Linux'}-{arch}"
    out.mkdir(parents=True, exist_ok=True)
    built = (build_windows if IS_WINDOWS else build_linux)(config == "Release", arch, out)
    print(f"Built {built.relative_to(ROOT)}")


if __name__ == "__main__":
    main(build)
