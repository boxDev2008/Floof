#!/usr/bin/env python3
"""Fetches pinned releases of the vendor libraries into tools/thirdparty/src and builds them as static libraries for every
platform into lib/build/<platform>/third_party: linux-x64, linux-arm64 and linux-riscv64 with clang, windows-x64 with
MinGW-w64 and windows-arm64 with llvm-mingw.

Also copies the MinGW-w64 runtime that floof links Windows programs against into lib/build/windows-<arch>/runtime, and puts
a Linux sysroot (glibc 2.31 and the system libraries the vendor modules require, from Debian 11) into
lib/build/linux-<arch>/sysroot, so building for any platform needs nothing installed besides floof, from either platform,
and the Linux programs run on any distribution with glibc 2.31 or newer (2.41 on riscv64, which Debian only supports since
13). The cross-compiled Linux platforms also get clang's runtime from Debian.

Builds the platforms in parallel and only what changed since the last run: a library when its version, flags, compiler or
files in tools/thirdparty change, a sysroot when its package list does. Delete tools/thirdparty/.build to rebuild
everything, also after editing the fetched sources by hand. The logs are in tools/thirdparty/.build/logs.

Runs on Linux, also in WSL. Needs git, cmake, ninja, clang, binutils, llvm-objcopy and wayland-scanner, and MinGW-w64 (gcc,
crt, winpthreads) for windows, in /usr/x86_64-w64-mingw32 or MINGW_SYSROOT.
"""
import argparse
import os
import re
import shutil
import sys
import tarfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from buildtools import (ROOT, BuildError, copy, digest, download, extract, fetch_debs, find, git_clone, is_current, main,
                        output, remake_dir, remove, require_linux, require_tools, run, run_parallel, use_llvm_config, version)

HERE = Path(__file__).resolve().parent
SRC = HERE / "src"
BUILD = HERE / ".build"
PLATFORMS = ["linux", "linux-arm64", "linux-riscv64", "windows", "windows-arm64"]

# Folder in SRC: (GitHub repository, tag or commit)
SOURCES = {
    "box2d": ("erincatto/box2d", "v3.2.0"),
    "miniaudio": ("mackron/miniaudio", "0.11.26"),
    "cimgui": ("cimgui/cimgui", "1.92.9"),
    "raylib": ("raysan5/raylib", "6.2"),
    "glfw": ("glfw/glfw", "3.5.1"),
    "lua": ("lua/lua", "v5.5.1"),
    "stb": ("nothings/stb", "6b5799bae8a1fe3792691ef4b72ae26434c3e799"),
    "stb_image_resize": ("nothings/stb_image_resize", "a4f303e34a92d1410d510cbe85a1781ce4b8c9fd"),
    "stb_sprintf": ("nothings/stb_sprintf", "d9d1bb37d2ea313eb8a734452b178b2c27bbb951"),
}
SQLITE_VERSION = "3540100"
SQLITE_YEAR = "2026"
VERSIONS = {**{name: tag for name, (_, tag) in SOURCES.items()}, "sqlite": SQLITE_VERSION}

DEBIAN_RELEASE = "bullseye"
# name or name@release: vendor/vulkan.floof needs the Vulkan 1.4 loader exports, which only matter at link time
SYSROOT_PACKAGES = ["libc6", "libc6-dev", "linux-libc-dev", "libgcc-s1", "libx11-6", "libxcursor1", "libegl1",
                    "libvulkan1@trixie"]
CROSS_RUNTIME_PACKAGE = "libclang-rt-19-dev@trixie"
LINUX_TRIPLES = {"x64": "x86_64-linux-gnu", "arm64": "aarch64-linux-gnu", "riscv64": "riscv64-linux-gnu"}

LLVM_MINGW_TAG = "20261215"
LLVM_MINGW = BUILD / f"llvm-mingw-{LLVM_MINGW_TAG}-ucrt-ubuntu-22.04-x86_64"
MINGW = "x86_64-w64-mingw32"
MINGW_SYSROOT = Path(os.environ.get("MINGW_SYSROOT") or f"/usr/{MINGW}")
MINGW_LIBS = """mingw32 mingwex moldname msvcrt pthread
    m synchronization advapi32 bcrypt comctl32 comdlg32 crypt32 d3d11 d3d12 d3dcompiler dbghelp dinput8 dwmapi dxgi dxguid
    gdi32 hid imm32 iphlpapi kernel32 mswsock ntdll ole32 oleaut32 opengl32 psapi setupapi shell32 shlwapi user32 userenv
    uuid version winhttp winmm winspool ws2_32 xinput""".split()


# ---- Sources

def fetch_git(folder, repository, tag):
    if re.fullmatch(r"[0-9a-f]{40}", tag):  # a commit, which git clone cannot fetch by itself
        run("git", "init", "--quiet", folder)
        run("git", "-C", folder, "fetch", "--quiet", "--depth", "1", f"https://github.com/{repository}.git", tag)
        run("git", "-C", folder, "-c", "advice.detachedHead=false", "checkout", "--quiet", "FETCH_HEAD")
    else:
        git_clone(repository, folder, tag)


def fetch_sqlite(folder):
    archive, unpacked = BUILD / "sqlite.zip", BUILD / "sqlite-unzip"
    download(f"https://www.sqlite.org/{SQLITE_YEAR}/sqlite-amalgamation-{SQLITE_VERSION}.zip", archive)
    remake_dir(unpacked)
    with zipfile.ZipFile(archive) as content:
        content.extractall(unpacked)
    shutil.move(next(unpacked.glob("sqlite-amalgamation-*")), folder)
    remove(unpacked)
    remove(archive)


def fetch_source(name):
    folder, record = SRC / name, BUILD / "versions" / name
    if record.exists() and record.read_text().strip() != VERSIONS[name]:
        remove(folder)
    if not folder.exists():
        try:
            if name == "sqlite":
                fetch_sqlite(folder)
            else:
                fetch_git(folder, *SOURCES[name])
        except BaseException:
            remove(folder)  # half a source would count as fetched
            raise
    record.write_text(VERSIONS[name])


def fetch_sources():
    SRC.mkdir(exist_ok=True)
    (BUILD / "versions").mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(len(VERSIONS)) as pool:
        list(pool.map(fetch_source, VERSIONS))


# ---- Libraries

class Toolchain:
    """How to compile for one platform, and where its libraries go."""

    def __init__(self, job, sysroot_key=""):
        self.job = job
        self.name = {"linux": "linux-x64", "windows": "windows-x64"}.get(job.name, job.name)
        self.build = BUILD / self.name
        self.out = ROOT / f"lib/build/{self.name}/third_party"
        self.objcopy = None
        self.built = set()
        {"linux": self.linux, "linux-arm64": self.linux_cross, "linux-riscv64": self.linux_cross,
         "windows": self.windows, "windows-arm64": self.windows_arm64}[job.name]()
        self.identity = [version(*self.cc), sysroot_key, self.cflags, self.cmake]
        if job.name == "windows":
            self.identity.append(output(f"{MINGW}-gcc", "-dumpfullversion"))
        self.build.mkdir(parents=True, exist_ok=True)
        self.out.mkdir(parents=True, exist_ok=True)

    def linux(self):
        self.cc, self.cxx, self.ar, self.objcopy = ["clang"], ["clang++"], "ar", "objcopy"
        self.cflags = ["-O2", "-fPIC", "-DNDEBUG", "-w"]
        self.cmake = ["-DCMAKE_C_COMPILER=clang", "-DCMAKE_CXX_COMPILER=clang++", "-DCMAKE_POSITION_INDEPENDENT_CODE=ON"]
        self.lua_flags = ["-DLUA_USE_LINUX"]

    def linux_cross(self):
        arch = self.name.split("-")[1]
        triple, root = LINUX_TRIPLES[arch], BUILD / f"sysroot-{arch}/root"
        target = [f"--target={triple}", f"--sysroot={root}"]
        self.cc, self.cxx, self.ar, self.objcopy = ["clang", *target], ["clang++", *target], "ar", "llvm-objcopy"
        self.cflags = ["-O2", "-fPIC", "-DNDEBUG", "-w", "-idirafter", "/usr/include"]
        self.cmake = ["-DCMAKE_SYSTEM_NAME=Linux", f"-DCMAKE_SYSTEM_PROCESSOR={triple.split('-')[0]}",
                      f"-DCMAKE_SYSROOT={root}", "-DCMAKE_C_COMPILER=clang", "-DCMAKE_CXX_COMPILER=clang++",
                      f"-DCMAKE_C_COMPILER_TARGET={triple}", f"-DCMAKE_CXX_COMPILER_TARGET={triple}",
                      "-DCMAKE_C_FLAGS=-idirafter /usr/include", "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
                      "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY", f"-DX11_X11_LIB={root}/usr/lib/{triple}/libX11.so.6"]
        self.lua_flags = ["-DLUA_USE_LINUX"]

    def windows(self):
        self.cc, self.cxx, self.ar = ["clang", f"--target={MINGW}"], ["clang++", f"--target={MINGW}"], f"{MINGW}-ar"
        self.cflags = ["-O2", "-DNDEBUG", "-w"]
        self.cmake = ["-DCMAKE_SYSTEM_NAME=Windows", f"-DCMAKE_C_COMPILER={MINGW}-gcc", f"-DCMAKE_CXX_COMPILER={MINGW}-g++",
                      f"-DCMAKE_RC_COMPILER={MINGW}-windres", f"-DCMAKE_FIND_ROOT_PATH={MINGW_SYSROOT}"]
        self.lua_flags = []

    def windows_arm64(self):
        target = "aarch64-w64-mingw32"
        prefix = LLVM_MINGW / "bin" / target
        self.cc, self.cxx, self.ar = [f"{prefix}-clang"], [f"{prefix}-clang++"], LLVM_MINGW / "bin/llvm-ar"
        self.cflags = ["-O2", "-DNDEBUG", "-w", "-D_WIN32_WINNT=0x0A00"]
        self.cmake = ["-DCMAKE_SYSTEM_NAME=Windows", "-DCMAKE_SYSTEM_PROCESSOR=ARM64", f"-DCMAKE_C_COMPILER={prefix}-clang",
                      f"-DCMAKE_CXX_COMPILER={prefix}-clang++", f"-DCMAKE_RC_COMPILER={prefix}-windres",
                      f"-DCMAKE_AR={self.ar}", f"-DCMAKE_FIND_ROOT_PATH={LLVM_MINGW / target}"]
        self.lua_flags = []

    def library(self, name, uses, arguments, build, local=()):
        """Calls build(library path) if the versions of the sources it uses, its arguments, its files in this repository or
        the toolchain changed."""
        library, stamp = self.out / f"lib{name}.a", self.build / f"{name}.key"
        self.built.add(library)
        key = digest(self.identity, [VERSIONS[source] for source in uses], [str(part) for part in arguments], *local)
        if is_current(stamp, key, library):
            return
        remove(stamp)
        self.job.say(f"building {library.name}")
        build(library)
        if self.objcopy:
            # #pragma comment(lib) in the sources becomes an ELF .deplibs entry naming Windows libraries: the vendor
            # modules' require lines list what to link instead
            self.job.run(self.objcopy, "--remove-section=.deplibs", library)
        stamp.write_text(key)

    def c_library(self, name, uses, sources, flags=(), compiler=None, local=()):
        command = [*(compiler or self.cc), "-c", *self.cflags, *flags]

        def build(library):
            objects = self.job.compile(sources, self.build / name, ".o", lambda source, obj: [*command, "-o", obj, source])
            remove(library)
            self.job.run(self.ar, "rcs", library, *objects)

        self.library(name, uses, [*command, *sources], build, local)

    def cmake_library(self, name, pattern, *options):
        folder = self.build / name

        def build(library):
            remove(folder)
            self.job.run("cmake", "-S", SRC / name, "-B", folder, "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release",
                         "-DBUILD_SHARED_LIBS=OFF", "-Wno-unused-cli", *self.cmake, *options)
            self.job.run("cmake", "--build", folder, "--parallel", self.job.jobs)
            shutil.copy(find(folder, pattern), library)

        self.library(name, [name], options, build)


def build_libraries(toolchain):
    c, cmake = toolchain.c_library, toolchain.cmake_library
    cmake("box2d", "libbox2d*.a", "-DBOX2D_SAMPLES=OFF", "-DBOX2D_UNIT_TESTS=OFF", "-DBOX2D_BENCHMARKS=OFF")
    cmake("glfw", "libglfw3.a", "-DGLFW_BUILD_EXAMPLES=OFF", "-DGLFW_BUILD_TESTS=OFF", "-DGLFW_BUILD_DOCS=OFF")
    cmake("raylib", "libraylib.a", "-DBUILD_EXAMPLES=OFF", "-DPLATFORM=Desktop", "-DOPENGL_VERSION=3.3",
          "-DGLFW_BUILD_WAYLAND=ON", "-DGLFW_BUILD_X11=ON")

    c("miniaudio", ["miniaudio"], [SRC / "miniaudio/miniaudio.c"], [f"-I{SRC / 'miniaudio'}"])

    not_lua = {"lua.c", "luac.c", "onelua.c", "ltests.c"}
    c("lua", ["lua"], [path for path in sorted((SRC / "lua").glob("*.c")) if path.name not in not_lua],
      ["-std=gnu99", *toolchain.lua_flags])

    c("sqlite3", ["sqlite"], [SRC / "sqlite/sqlite3.c"],
      ["-DSQLITE_THREADSAFE=1", "-DSQLITE_ENABLE_FTS5", "-DSQLITE_ENABLE_RTREE", "-DSQLITE_ENABLE_MATH_FUNCTIONS"])

    cimgui, imgui = SRC / "cimgui", SRC / "cimgui/imgui"
    c("cimgui", ["cimgui", "glfw"],
      [cimgui / "cimgui.cpp", cimgui / "cimgui_impl.cpp", *sorted(imgui.glob("imgui*.cpp")),
       imgui / "backends/imgui_impl_glfw.cpp", imgui / "backends/imgui_impl_opengl3.cpp"],
      ["-std=c++17", "-fno-exceptions", "-fno-rtti", "-fno-threadsafe-statics", f"-I{imgui}", f"-I{imgui / 'backends'}",
       f"-I{cimgui}", f"-I{SRC / 'glfw/include'}", '-DIMGUI_USER_CONFIG="../cimconfig.h"', '-DIMGUI_IMPL_API=extern "C"',
       "-DIMGUI_DISABLE_OBSOLETE_FUNCTIONS=1", "-DCIMGUI_USE_GLFW", "-DCIMGUI_USE_OPENGL3"], toolchain.cxx)

    # One object per library from tools/thirdparty/stb, which also wraps stb_easy_font, stb_textedit and
    # stb_tilemap_editor so they can be used from a prebuilt archive
    c("stb", ["stb", "stb_image_resize", "stb_sprintf"], sorted((HERE / "stb").glob("*.c")),
      [f"-I{SRC / name}" for name in ["stb", "stb_image_resize", "stb_sprintf"]] + [f"-I{HERE / 'stb'}"],
      local=sorted(path for path in (HERE / "stb").iterdir() if path.is_file()))

    for library in toolchain.out.glob("*.a"):
        if library not in toolchain.built:
            remove(library)  # this script no longer builds it


# ---- Windows runtime

def fetch_llvm_mingw():
    if not LLVM_MINGW.is_dir():
        archive = BUILD / "llvm-mingw.tar.xz"
        download(f"https://github.com/mstorsjo/llvm-mingw/releases/download/{LLVM_MINGW_TAG}/{LLVM_MINGW.name}.tar.xz", archive)
        unpacked = BUILD / "llvm-mingw-unpack"
        remove(unpacked)
        with tarfile.open(archive) as tar:
            extract(tar, unpacked)
        shutil.move(unpacked / LLVM_MINGW.name, LLVM_MINGW)
        remove(unpacked)
        remove(archive)


def stage_mingw_runtime(toolchain, arch):
    out, stamp = ROOT / f"lib/build/windows-{arch}/runtime", toolchain.build / "runtime.key"
    vulkan = ROOT / "lib/vendor/vulkan.floof"
    key = digest(toolchain.identity, LLVM_MINGW_TAG, str(MINGW_SYSROOT), MINGW_LIBS, vulkan)
    if is_current(stamp, key, out / "crt2.o", out / "libvulkan-1.a"):
        return
    remove(stamp)
    remake_dir(out)
    if arch == "x64":
        gcc = Path(output(f"{MINGW}-gcc", "-print-libgcc-file-name")).parent
        sysroot, dlltool = MINGW_SYSROOT / "lib", [f"{MINGW}-dlltool"]
        copy([gcc / name for name in ["crtbegin.o", "crtend.o", "libgcc.a", "libgcc_eh.a"]], out)
    else:
        sysroot, dlltool = LLVM_MINGW / "aarch64-w64-mingw32/lib", [LLVM_MINGW / "bin/llvm-dlltool", "-m", "arm64"]
        copy([sysroot / "crtbegin.o", sysroot / "crtend.o"], out)
        shutil.copy(find(LLVM_MINGW / "lib/clang", "libclang_rt.builtins-aarch64.a"), out / "libclang_rt.builtins.a")
    copy([sysroot / "crt2.o", *[sysroot / f"lib{name}.a" for name in MINGW_LIBS]], out)

    # MinGW-w64 has no import library for the Vulkan loader: make one from the functions vendor/vulkan.floof declares
    functions = re.findall(r'^pub extern "C" [^(\n]* (vk[A-Za-z0-9]+)\(', vulkan.read_text(encoding="utf-8"), re.M)
    definition = toolchain.build / "vulkan-1.def"
    definition.write_text("\n".join(["LIBRARY vulkan-1.dll", "EXPORTS", *functions]) + "\n")
    toolchain.job.run(*dlltool, "-d", definition, "-l", out / "libvulkan-1.a", "-D", "vulkan-1.dll")
    stamp.write_text(key)


# ---- Linux sysroot

def stage_linux_sysroot(job, arch):
    """Puts the sysroot into lib/build and returns a key that changes when it does."""
    triple = LINUX_TRIPLES[arch]
    loader = {"x64": "ld-linux-x86-64.so.2", "arm64": "ld-linux-aarch64.so.1", "riscv64": "ld-linux-riscv64-lp64d.so.1"}[arch]
    debian_arch = {"x64": "amd64"}.get(arch, arch)
    release = "trixie" if arch == "riscv64" else DEBIAN_RELEASE
    platform, work = ROOT / f"lib/build/linux-{arch}", BUILD / f"sysroot-{arch}"
    out, runtime, root, stamp = platform / "sysroot", platform / "runtime", work / "root", work / ".key"
    compat = HERE / "glibc/compat.c"
    key = digest(arch, release, SYSROOT_PACKAGES, CROSS_RUNTIME_PACKAGE, version("clang"), compat)
    if is_current(stamp, key, out / "libvulkan.so", runtime / "libglibc_compat.a"):
        return key

    job.say("building the sysroot")
    remake_dir(work)
    remake_dir(out)
    runtime.mkdir(exist_ok=True)
    fetch_debs(debian_arch, release, SYSROOT_PACKAGES, work, root)

    def library(name):  # Debian 13 moved everything from /lib to /usr/lib
        for path in [root / "lib" / triple / name, root / "usr/lib" / triple / name]:
            if path.exists():
                return path
        raise BuildError(f"no {name} in the {arch} sysroot")

    copy([root / "usr/lib" / triple / name for name in ["crt1.o", "Scrt1.o", "crti.o", "crtn.o", "libc_nonshared.a"]], out)
    copy([library(name) for name in ["libc.so.6", loader, "libgcc_s.so.1"]], out)
    (out / "libc.so").write_text(f"GROUP ( libc.so.6 libc_nonshared.a AS_NEEDED ( {loader} ) )\n")
    for name in ["libm.so.6", "libpthread.so.0", "libdl.so.2", "librt.so.1", "libX11.so.6", "libXcursor.so.1", "libEGL.so.1",
                 "libvulkan.so.1"]:
        shutil.copy(library(name), out / name)
        shutil.copy(library(name), out / (name.split(".so")[0] + ".so"))  # so -l<lib> finds it without symlinks

    if arch != "x64":
        machine = triple.split("-")[0]
        fetch_debs(debian_arch, release, [CROSS_RUNTIME_PACKAGE], work, work / "rt")
        clang_rt = find(work / "rt", f"libclang_rt.builtins-{machine}.a").parent
        shutil.copy(clang_rt / f"libclang_rt.builtins-{machine}.a", runtime / "libclang_rt.builtins.a")
        for name in ["crtbegin", "crtend"]:
            shutil.copy(clang_rt / f"clang_rt.{name}-{machine}.o", runtime / f"clang_rt.{name}.o")

    job.run("clang", f"--target={triple}", f"--sysroot={root}", "-c", "-O2", "-fPIC", "-std=c99", "-o", work / "compat.o", compat)
    remove(runtime / "libglibc_compat.a")
    job.run("ar", "rcs", runtime / "libglibc_compat.a", work / "compat.o")
    stamp.write_text(key)
    return key


def build_platform(job):
    if job.name == "linux":
        build_libraries(Toolchain(job))
        stage_linux_sysroot(job, "x64")
    elif job.name.startswith("linux-"):
        sysroot_key = stage_linux_sysroot(job, job.name.split("-")[1])
        build_libraries(Toolchain(job, sysroot_key))
    else:
        if job.name == "windows-arm64":
            fetch_llvm_mingw()
        toolchain = Toolchain(job)
        build_libraries(toolchain)
        stage_mingw_runtime(toolchain, "arm64" if job.name == "windows-arm64" else "x64")


def build():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("platforms", nargs="*", metavar="platform", help=f"{', '.join(PLATFORMS)} (default: all)")
    platforms = list(dict.fromkeys(parser.parse_args().platforms)) or PLATFORMS
    if set(platforms) - set(PLATFORMS):
        parser.error(f"expected {', '.join(PLATFORMS)}")

    require_linux("tools/thirdparty/build.py")
    use_llvm_config()
    require_tools("git", "cmake", "ninja", "clang", "clang++", "ar", "objcopy", "llvm-objcopy", "wayland-scanner")
    if "windows" in platforms:
        require_tools(*[f"{MINGW}-{tool}" for tool in ["gcc", "g++", "ar", "windres", "dlltool"]])

    fetch_sources()
    run_parallel(build_platform, platforms, BUILD / "logs")


if __name__ == "__main__":
    main(build)
