#!/usr/bin/env bash
# Regenerates the vendor bindings of a project from the installed headers, the Vulkan registry,
# and the sources fetched by tools/thirdparty/build.sh.
# Usage: tools/bindgen/generate.sh <project dir>
set -e
PROJECT="$(cd "${1:?usage: generate.sh <project dir>}" && pwd)"
OUT="$PROJECT/src/vendor"
THIRD="$PROJECT/third_party"
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$OUT"

python3 "$HERE/genc.py" /usr/include/raylib.h --namespace Raylib --out "$OUT/raylib.floof" \
    --require 'require "raylib";' \
    --macro-skip RLAPI,RAYLIB_H,RL_MALLOC,RL_CALLOC,RL_REALLOC,RL_FREE,CLITERAL

python3 "$HERE/genc.py" /usr/include/GLFW/glfw3.h --namespace Glfw --out "$OUT/glfw.floof" \
    --require 'require "glfw" @feat(POSIX);' --require 'require "glfw3" @feat(WIN32);' \
    --define GLFW_INCLUDE_NONE --define GLFW_INCLUDE_VULKAN \
    --map 'VkInstance=void*' --map 'VkPhysicalDevice=void*' --map 'VkSurfaceKHR=void*' \
    --map 'VkResult=i32' --map 'VkAllocationCallbacks=void' --map 'PFN_vkGetInstanceProcAddr=void*' \
    --macro-skip GLFWAPI,APIENTRY,WINGDIAPI,CALLBACK,GLFW_APIENTRY_DEFINED,GLFW_WINGDIAPI_DEFINED,GLFW_CALLBACK_DEFINED,GLAPIENTRY

python3 "$HERE/genvk.py" --xml /usr/share/vulkan/registry/vk.xml --out "$OUT/vulkan.floof"

python3 "$HERE/genc.py" /usr/include/sqlite3.h --namespace Sqlite --out "$OUT/sqlite.floof" \
    --require 'require "sqlite3";' --skip '^sqlite3_destructor_type$' --extra "$HERE/extra/sqlite.floof" \
    --map 'void (*)(void *)=void*' \
    --macro-skip SQLITE_EXTERN,SQLITE_API,SQLITE_CDECL,SQLITE_APICALL,SQLITE_STDCALL,SQLITE_CALLBACK,SQLITE_SYSAPI,SQLITE_DEPRECATED,SQLITE_EXPERIMENTAL

python3 "$HERE/genc.py" /usr/include/luaconf.h /usr/include/lua.h /usr/include/lauxlib.h /usr/include/lualib.h \
    --namespace Lua --out "$OUT/lua.floof" --require 'require "lua" @feat(POSIX);' --require 'require "lua55" @feat(WIN32);' \
    --enum-style const --extra "$HERE/extra/lua.floof" \
    --macro-skip LUA_API,LUALIB_API,LUAMOD_API,LUAI_FUNC,LUAI_DDEC,LUAI_DDEF,LUA_KCONTEXT

if [ -d "$THIRD/box2d" ]; then
    python3 "$HERE/genc.py" "$THIRD/box2d/include/box2d/box2d.h" --include "$THIRD/box2d/include" \
        --accept "$THIRD/box2d/include/box2d" --namespace Box2D --out "$OUT/box2d.floof" \
        --require 'require "box2d";' --require 'require "m" @feat(POSIX);' --enum-style const \
        --macro-skip B2_API,B2_INLINE,B2_LITERAL,B2_ZERO_INIT,BOX2D_EXPORT
fi

if [ -d "$THIRD/miniaudio" ]; then
    python3 "$HERE/genc.py" "$THIRD/miniaudio/miniaudio.h" --namespace Miniaudio --out "$OUT/miniaudio.floof" \
        --require 'require "miniaudio";' --require 'require "m" @feat(POSIX);' \
        --require 'require "pthread" @feat(POSIX);' --require 'require "dl" @feat(LINUX);' --enum-style const \
        --macro-skip MA_API,MA_INLINE,MA_ATOMIC,MA_NO_INLINE,MA_FALLTHROUGH,MA_ASSUME,MA_DLL_IMPORT,MA_DLL_EXPORT,MA_DLL_PRIVATE
fi

if [ -d "$THIRD/cimgui" ]; then
    python3 "$HERE/genc.py" "$THIRD/cimgui/cimgui.h" "$THIRD/cimgui/cimgui_impl.h" \
        --define CIMGUI_DEFINE_ENUMS_AND_STRUCTS --define CIMGUI_USE_GLFW --define CIMGUI_USE_OPENGL3 \
        --namespace Imgui --out "$OUT/imgui.floof" --require 'require "cimgui";' \
        --require 'require "stdc++" @feat(POSIX);' --require 'require "m" @feat(POSIX);' --require 'require "dl" @feat(LINUX);' \
        --enum-style const --macro-skip CIMGUI_API,EXTERN,API,CIMGUI_IMPL_API
fi
