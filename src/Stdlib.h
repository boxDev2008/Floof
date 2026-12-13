#pragma once

#include <filesystem>
#include <string>
#include <vector>
#include <cstdlib>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace stdlib
{
    namespace fs = std::filesystem;

    struct Library
    {
        const char* name;
    };

    inline const std::vector<Library>& libraries(void)
    {
        static const std::vector<Library> libs = {{"libc"}, {"core"}, {"vendor"}};
        return libs;
    }

    inline fs::path executable_path(void)
    {
        std::error_code ec;
#ifdef _WIN32
        std::wstring buf(MAX_PATH, L'\0');
        while (true)
        {
            DWORD n = GetModuleFileNameW(nullptr, buf.data(), (DWORD)buf.size());
            if (n == 0)
                return {};
            if (n < buf.size())
            {
                buf.resize(n);
                break;
            }
            buf.resize(buf.size() * 2);
        }
        return fs::path(buf);
#else
        fs::path p = fs::read_symlink("/proc/self/exe", ec);
        return ec ? fs::path() : p;
#endif
    }

    static bool looks_like_root(const fs::path& dir)
    {
        std::error_code ec;
        for (const auto& lib : libraries())
            if (fs::is_directory(dir / lib.name, ec))
                return true;
        return false;
    }

    inline fs::path root(void)
    {
        static const fs::path root = []() -> fs::path
        {
            if (const char* home = std::getenv("FLOOF_HOME"); home && *home)
            {
                fs::path p = fs::path(home) / "lib";
                if (looks_like_root(p))
                    return fs::weakly_canonical(p);
            }

            fs::path exe = executable_path();
            if (exe.empty())
                return {};
            for (fs::path dir = exe.parent_path(); !dir.empty(); dir = dir.parent_path())
            {
                if (looks_like_root(dir / "lib"))
                    return fs::weakly_canonical(dir / "lib");
                if (dir == dir.parent_path())
                    break;
            }
            return {};
        }();
        return root;
    }

    inline bool contains(const fs::path& dir, const fs::path& file)
    {
        if (dir.empty())
            return false;
        auto rel = fs::relative(file, dir).generic_string();
        return !rel.empty() && rel.rfind("..", 0) != 0;
    }
}
