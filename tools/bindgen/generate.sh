#!/usr/bin/env bash
# Regenerates the vendor bindings in lib/vendor from the installed headers, the Vulkan registry,
# and the sources fetched by tools/thirdparty/build.sh.
# Usage: tools/bindgen/generate.sh
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(cd "$HERE/../.." && pwd)/lib/vendor"
THIRD="$HERE/../thirdparty/src"
mkdir -p "$OUT"

python3 "$HERE/genc.py" /usr/include/raylib.h --module raylib --out "$OUT/raylib.floof" \
    --require 'require "raylib";' --require 'require "X11" @feat(LINUX);' --require 'require "m" @feat(POSIX);' \
    --require 'require "dl" @feat(LINUX);' --require 'require "pthread" @feat(LINUX);' --require 'require "opengl32" @feat(WIN32);' \
    --require 'require "gdi32" @feat(WIN32);' --require 'require "winmm" @feat(WIN32);' \
    --macro-skip RLAPI,RAYLIB_H,RL_MALLOC,RL_CALLOC,RL_REALLOC,RL_FREE,CLITERAL

python3 "$HERE/genc.py" /usr/include/GLFW/glfw3.h --module glfw --out "$OUT/glfw.floof" \
    --require 'require "glfw";' --require 'require "m" @feat(POSIX);' --require 'require "dl" @feat(LINUX);' \
    --require 'require "pthread" @feat(LINUX);' --require 'require "gdi32" @feat(WIN32);' \
    --define GLFW_INCLUDE_NONE --define GLFW_INCLUDE_VULKAN \
    --map 'VkInstance=void*' --map 'VkPhysicalDevice=void*' --map 'VkSurfaceKHR=void*' \
    --map 'VkResult=i32' --map 'VkAllocationCallbacks=void' --map 'PFN_vkGetInstanceProcAddr=void*' \
    --macro-skip GLFWAPI,APIENTRY,WINGDIAPI,CALLBACK,GLFW_APIENTRY_DEFINED,GLFW_WINGDIAPI_DEFINED,GLFW_CALLBACK_DEFINED,GLAPIENTRY

python3 "$HERE/genvk.py" --xml /usr/share/vulkan/registry/vk.xml --out "$OUT/vulkan.floof"

python3 "$HERE/genc.py" /usr/include/sqlite3.h --module sqlite --out "$OUT/sqlite.floof" \
    --require 'require "sqlite3";' --require 'require "m" @feat(POSIX);' --require 'require "dl" @feat(LINUX);' \
    --require 'require "pthread" @feat(LINUX);' --skip '^sqlite3_destructor_type$' --extra "$HERE/extra/sqlite.floof" \
    --map 'void (*)(void *)=void*' \
    --macro-skip SQLITE_EXTERN,SQLITE_API,SQLITE_CDECL,SQLITE_APICALL,SQLITE_STDCALL,SQLITE_CALLBACK,SQLITE_SYSAPI,SQLITE_DEPRECATED,SQLITE_EXPERIMENTAL

python3 "$HERE/genc.py" /usr/include/luaconf.h /usr/include/lua.h /usr/include/lauxlib.h /usr/include/lualib.h \
    --module lua --out "$OUT/lua.floof" --require 'require "lua";' --require 'require "m" @feat(POSIX);' --require 'require "dl" @feat(LINUX);' \
    --enum-style const --extra "$HERE/extra/lua.floof" \
    --macro-skip LUA_API,LUALIB_API,LUAMOD_API,LUAI_FUNC,LUAI_DDEC,LUAI_DDEF,LUA_KCONTEXT

if [ -d "$THIRD/box2d" ]; then
    python3 "$HERE/genc.py" "$THIRD/box2d/include/box2d/box2d.h" --include "$THIRD/box2d/include" \
        --accept "$THIRD/box2d/include/box2d" --module box2d --out "$OUT/box2d.floof" \
        --require 'require "box2d";' --require 'require "m" @feat(POSIX);' --enum-style const \
        --macro-skip B2_API,B2_INLINE,B2_LITERAL,B2_ZERO_INIT,BOX2D_EXPORT
fi

if [ -d "$THIRD/miniaudio" ]; then
    python3 "$HERE/genc.py" "$THIRD/miniaudio/miniaudio.h" --module miniaudio --out "$OUT/miniaudio.floof" \
        --require 'require "miniaudio";' --require 'require "m" @feat(POSIX);' \
        --require 'require "pthread" @feat(POSIX);' --require 'require "dl" @feat(LINUX);' --enum-style const \
        --macro-skip MA_API,MA_INLINE,MA_ATOMIC,MA_NO_INLINE,MA_FALLTHROUGH,MA_ASSUME,MA_DLL_IMPORT,MA_DLL_EXPORT,MA_DLL_PRIVATE
fi

if [ -d "$THIRD/cimgui" ]; then
    python3 "$HERE/genc.py" "$THIRD/cimgui/cimgui.h" "$THIRD/cimgui/cimgui_impl.h" \
        --define CIMGUI_DEFINE_ENUMS_AND_STRUCTS --define CIMGUI_USE_GLFW --define CIMGUI_USE_OPENGL3 \
        --module imgui --out "$OUT/imgui.floof" --require 'require "cimgui";' \
        --require 'require "stdc++" @feat(POSIX);' --require 'require "m" @feat(POSIX);' --require 'require "dl" @feat(LINUX);' \
        --enum-style const --macro-skip CIMGUI_API,EXTERN,API,CIMGUI_IMPL_API
fi

if [ -d "$THIRD/stb" ]; then
    SHIM="$HERE/../thirdparty/stb"
    mkdir -p "$OUT/stb"
    stb() {
        local name="$1" header="$2"; shift 2
        python3 "$HERE/genc.py" "$header" --module "stb_$name" --out "$OUT/stb/$name.floof" \
            --include "$THIRD/stb" --include "$SHIM" --require 'require "stb";' --require 'require "m" @feat(POSIX);' \
            --enum-style const "$@"
    }
    stb image "$THIRD/stb/stb_image.h" --macro-skip STBIDEF
    stb image_write "$THIRD/stb/stb_image_write.h" --macro-skip STBIWDEF
    stb image_resize2 "$THIRD/stb_image_resize/stb_image_resize2.h" --macro-skip STBIRDEF
    stb truetype "$SHIM/stb_truetype_api.h" --accept "$THIRD/stb/stb_truetype.h" --macro-skip STBTT_DEF
    stb rect_pack "$THIRD/stb/stb_rect_pack.h" --macro-skip STBRP_DEF
    stb vorbis "$THIRD/stb/stb_vorbis.c" --define STB_VORBIS_HEADER_ONLY
    stb hexwave "$THIRD/stb/stb_hexwave.h" --macro-skip STB_HEXWAVE_DEF
    stb perlin "$THIRD/stb/stb_perlin.h"
    stb ds "$THIRD/stb/stb_ds.h"
    stb textedit "$SHIM/stb_textedit_api.h" --accept "$SHIM/stb_textedit_api.h" --accept "$THIRD/stb/stb_textedit.h"
    stb voxel_render "$THIRD/stb/stb_voxel_render.h" --define STBVOX_CONFIG_MODE=0
    stb dxt "$THIRD/stb/stb_dxt.h" --macro-skip STBDDEF
    stb easy_font "$SHIM/stb_easy_font_api.h"
    stb tilemap_editor "$SHIM/stb_tilemap_editor_api.h" \
        --accept "$SHIM/stb_tilemap_editor_api.h" --accept "$THIRD/stb/stb_tilemap_editor.h"
    stb herringbone_wang_tile "$THIRD/stb/stb_herringbone_wang_tile.h"
    stb c_lexer "$THIRD/stb/stb_c_lexer.h"
    stb divide "$THIRD/stb/stb_divide.h"
    stb connected_components "$THIRD/stb/stb_connected_components.h"
    stb leakcheck "$THIRD/stb/stb_leakcheck.h"
    stb include "$THIRD/stb/stb_include.h"
    stb sprintf "$THIRD/stb_sprintf/stb_sprintf.h" --macro-skip STBSP__PUBLICDEC,STBSP__PUBLICDEF,STBSP__ATTRIBUTE_FORMAT
fi

if [ -d "$THIRD/magma" ]; then
    mkdir -p "$OUT/magma"
    python3 "$HERE/genc.py" "$THIRD/magma/mgapp.h" --module mgapp --out "$OUT/magma/mgapp.floof" \
        --require 'require "mgapp";' --require 'require "X11" @feat(LINUX);' --require 'require "Xcursor" @feat(LINUX);' \
        --require 'require "user32" @feat(WIN32);' --require 'require "shell32" @feat(WIN32);' \
        --require 'require "imm32" @feat(WIN32);' --require 'require "gdi32" @feat(WIN32);' \
        --enum-style const --pascal-types --macro-skip MGAPP_API \
        --skip '^mgapp_event$' --extra "$HERE/extra/mgapp.floof"
    python3 "$HERE/genc.py" "$THIRD/magma/mgfx.h" --define MGFX_ALL --module mgfx --out "$OUT/magma/mgfx.floof" \
        --require 'require "mgfx";' --require 'require "vulkan" @feat(LINUX);' --require 'require "EGL" @feat(LINUX);' \
        --require 'require "vulkan-1" @feat(WIN32);' --require 'require "opengl32" @feat(WIN32);' \
        --require 'require "gdi32" @feat(WIN32);' --require 'require "dxgi" @feat(WIN32);' \
        --require 'require "d3d11" @feat(WIN32);' --require 'require "d3dcompiler" @feat(WIN32);' \
        --require 'require "dxguid" @feat(WIN32);' \
        --enum-style const --pascal-types --macro-skip MGFX_API,MGFX_ALL,MGFX_VULKAN,MGFX_OPENGL,MGFX_D3D11,MGFX_METAL
fi
