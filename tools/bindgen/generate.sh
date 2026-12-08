#!/usr/bin/env bash
# Regenerates the vendor bindings from the installed headers and Vulkan registry.
# Usage: tools/bindgen/generate.sh <project>/src/vendor
set -e
OUT="${1:?usage: generate.sh <vendor dir>}"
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
