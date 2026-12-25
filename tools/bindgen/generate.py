#!/usr/bin/env python3
"""Regenerates the vendor bindings in lib/vendor from the installed headers, the Vulkan registry, and the sources fetched by
tools/thirdparty/build.py. Runs on Linux, also in WSL. Name bindings to regenerate only those, like: raylib stb/image
"""
import argparse
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from buildtools import ROOT, cpu_count, main, output, require_linux, require_tools, use_llvm_config

HERE = Path(__file__).resolve().parent
OUT = ROOT / "lib/vendor"
THIRD = ROOT / "tools/thirdparty/src"
SHIM = ROOT / "tools/thirdparty/stb"
INCLUDE = Path("/usr/include")

M, DL, PTHREAD = "m @POSIX", "dl @LINUX", "pthread @LINUX"


def genc(name, headers, requires, *options, skip_macros=""):
    """The command that generates a binding with genc.py. A require is a library, or library @feature."""
    command = [HERE / "genc.py", *headers, "--out", OUT / f"{name}.floof"]
    for entry in requires:
        library, _, feature = entry.partition(" @")
        command += ["--require", f'require "{library}"' + (f" @feat({feature})" if feature else "") + ";"]
    command += options
    if skip_macros:
        command += ["--macro-skip", ",".join(skip_macros.split())]
    return command


def stb(name, header, *options, skip_macros=""):
    return genc(f"stb/{name}", [header], ["stb", M], "--include", THIRD / "stb", "--include", SHIM, "--enum-style", "const",
                *options, skip_macros=skip_macros)


def bindings():
    """Every binding: its name and the command that generates it."""
    commands = {
        "raylib": genc(
            "raylib", [INCLUDE / "raylib.h"],
            ["raylib", "X11 @LINUX", M, DL, PTHREAD, "opengl32 @WIN32", "gdi32 @WIN32", "winmm @WIN32"],
            skip_macros="RLAPI RAYLIB_H RL_MALLOC RL_CALLOC RL_REALLOC RL_FREE CLITERAL"),
        "glfw": genc(
            "glfw", [INCLUDE / "GLFW/glfw3.h"], ["glfw", M, DL, PTHREAD, "gdi32 @WIN32"],
            "--define", "GLFW_INCLUDE_NONE", "--define", "GLFW_INCLUDE_VULKAN",
            "--map", "VkInstance=void*", "--map", "VkPhysicalDevice=void*", "--map", "VkSurfaceKHR=void*",
            "--map", "VkResult=i32", "--map", "VkAllocationCallbacks=void", "--map", "PFN_vkGetInstanceProcAddr=void*",
            skip_macros="GLFWAPI APIENTRY WINGDIAPI CALLBACK GLFW_APIENTRY_DEFINED GLFW_WINGDIAPI_DEFINED "
                        "GLFW_CALLBACK_DEFINED GLAPIENTRY"),
        "vulkan": [HERE / "genvk.py", "--xml", "/usr/share/vulkan/registry/vk.xml", "--out", OUT / "vulkan.floof"],
        "sqlite": genc(
            "sqlite", [INCLUDE / "sqlite3.h"], ["sqlite3", M, DL, PTHREAD],
            "--skip", "^sqlite3_destructor_type$", "--extra", HERE / "extra/sqlite.floof", "--map", "void (*)(void *)=void*",
            skip_macros="SQLITE_EXTERN SQLITE_API SQLITE_CDECL SQLITE_APICALL SQLITE_STDCALL SQLITE_CALLBACK SQLITE_SYSAPI "
                        "SQLITE_DEPRECATED SQLITE_EXPERIMENTAL"),
        "lua": genc(
            "lua", [INCLUDE / name for name in ["luaconf.h", "lua.h", "lauxlib.h", "lualib.h"]], ["lua", M, DL],
            "--enum-style", "const", "--extra", HERE / "extra/lua.floof",
            skip_macros="LUA_API LUALIB_API LUAMOD_API LUAI_FUNC LUAI_DDEC LUAI_DDEF LUA_KCONTEXT"),
    }

    if (THIRD / "box2d").is_dir():
        include = THIRD / "box2d/include"
        commands["box2d"] = genc(
            "box2d", [include / "box2d/box2d.h"], ["box2d", M],
            "--include", include, "--accept", include / "box2d", "--enum-style", "const",
            skip_macros="B2_API B2_INLINE B2_LITERAL B2_ZERO_INIT BOX2D_EXPORT")

    if (THIRD / "miniaudio").is_dir():
        commands["miniaudio"] = genc(
            "miniaudio", [THIRD / "miniaudio/miniaudio.h"], ["miniaudio", M, "pthread @POSIX", DL], "--enum-style", "const",
            skip_macros="MA_API MA_INLINE MA_ATOMIC MA_NO_INLINE MA_FALLTHROUGH MA_ASSUME MA_DLL_IMPORT MA_DLL_EXPORT "
                        "MA_DLL_PRIVATE")

    if (THIRD / "cimgui").is_dir():
        commands["imgui"] = genc(
            "imgui", [THIRD / "cimgui/cimgui.h", THIRD / "cimgui/cimgui_impl.h"], ["cimgui", M, DL],
            "--define", "CIMGUI_DEFINE_ENUMS_AND_STRUCTS", "--define", "CIMGUI_USE_GLFW", "--define", "CIMGUI_USE_OPENGL3",
            "--enum-style", "const", skip_macros="CIMGUI_API EXTERN API CIMGUI_IMPL_API")

    if (THIRD / "stb").is_dir():
        src = THIRD / "stb"
        for command in [
            stb("image", src / "stb_image.h", skip_macros="STBIDEF"),
            stb("image_write", src / "stb_image_write.h", skip_macros="STBIWDEF"),
            stb("image_resize2", THIRD / "stb_image_resize/stb_image_resize2.h", skip_macros="STBIRDEF"),
            stb("truetype", SHIM / "stb_truetype_api.h", "--accept", src / "stb_truetype.h", skip_macros="STBTT_DEF"),
            stb("rect_pack", src / "stb_rect_pack.h", skip_macros="STBRP_DEF"),
            stb("vorbis", src / "stb_vorbis.c", "--define", "STB_VORBIS_HEADER_ONLY"),
            stb("hexwave", src / "stb_hexwave.h", skip_macros="STB_HEXWAVE_DEF"),
            stb("perlin", src / "stb_perlin.h"),
            stb("ds", src / "stb_ds.h"),
            stb("textedit", SHIM / "stb_textedit_api.h", "--accept", SHIM / "stb_textedit_api.h",
                "--accept", src / "stb_textedit.h"),
            stb("voxel_render", src / "stb_voxel_render.h", "--define", "STBVOX_CONFIG_MODE=0"),
            stb("dxt", src / "stb_dxt.h", skip_macros="STBDDEF"),
            stb("easy_font", SHIM / "stb_easy_font_api.h"),
            stb("tilemap_editor", SHIM / "stb_tilemap_editor_api.h", "--accept", SHIM / "stb_tilemap_editor_api.h",
                "--accept", src / "stb_tilemap_editor.h"),
            stb("herringbone_wang_tile", src / "stb_herringbone_wang_tile.h"),
            stb("c_lexer", src / "stb_c_lexer.h"),
            stb("divide", src / "stb_divide.h"),
            stb("connected_components", src / "stb_connected_components.h"),
            stb("leakcheck", src / "stb_leakcheck.h"),
            stb("include", src / "stb_include.h"),
            stb("sprintf", THIRD / "stb_sprintf/stb_sprintf.h",
                skip_macros="STBSP__PUBLICDEC STBSP__PUBLICDEF STBSP__ATTRIBUTE_FORMAT"),
        ]:
            path = command[command.index("--out") + 1]
            commands[f"stb/{path.stem}"] = command
    return commands


def generate():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("names", nargs="*", metavar="binding", help="default: all")
    names = parser.parse_args().names
    commands = bindings()
    unknown = [name for name in names if name not in commands]
    if unknown:
        parser.error(f"no binding {', '.join(unknown)}: expected {', '.join(commands)}")

    require_linux("tools/bindgen/generate.py")
    use_llvm_config()
    require_tools("clang", "llvm-objcopy")
    (OUT / "stb").mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(cpu_count()) as pool:
        results = {name: pool.submit(output, sys.executable, *commands[name]) for name in names or commands}
        for name, result in results.items():
            print(f"{name}: {result.result() or 'done'}", flush=True)


if __name__ == "__main__":
    main(generate)
