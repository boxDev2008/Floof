#pragma once

#include <filesystem>
#include <string>
#include <vector>
#include <set>
#include <cstdlib>
#include <stdexcept>
#include <algorithm>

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
        std::vector<const char*> deps;
    };

    // Listed in dependency order: a library only depends on the ones before it
    inline const std::vector<Library>& Libraries(void)
    {
        static const std::vector<Library> libs = {
            {"libc",   {}},
            {"core",   {"libc"}},
            {"vendor", {}},
        };
        return libs;
    }

    inline const Library* Find(const std::string& name)
    {
        for (const auto& lib : Libraries())
            if (name == lib.name) return &lib;
        return nullptr;
    }

    inline std::vector<std::string> DefaultSelection(void)
    {
        std::vector<std::string> out;
        for (const auto& lib : Libraries()) out.push_back(lib.name);
        return out;
    }

    // Checks names and dependencies, and returns the selection in dependency order
    inline std::vector<std::string> Normalize(const std::vector<std::string>& selected)
    {
        std::set<std::string> chosen(selected.begin(), selected.end());
        for (const auto& name : chosen)
        {
            const Library* lib = Find(name);
            if (!lib)
                throw std::runtime_error("Unknown standard library '" + name + "' in build.toml (expected libc, core or vendor)");
            for (const char* dep : lib->deps)
                if (!chosen.count(dep))
                    throw std::runtime_error("Standard library '" + name + "' needs '" + dep + "': add it to linker.stdlib in build.toml");
        }

        std::vector<std::string> out;
        for (const auto& lib : Libraries())
            if (chosen.count(lib.name)) out.push_back(lib.name);
        return out;
    }

    inline fs::path ExecutablePath(void)
    {
        std::error_code ec;
#ifdef _WIN32
        std::wstring buf(MAX_PATH, L'\0');
        while (true)
        {
            DWORD n = GetModuleFileNameW(nullptr, buf.data(), (DWORD)buf.size());
            if (n == 0) return {};
            if (n < buf.size()) { buf.resize(n); break; }
            buf.resize(buf.size() * 2);
        }
        return fs::path(buf);
#else
        fs::path p = fs::read_symlink("/proc/self/exe", ec);
        return ec ? fs::path() : p;
#endif
    }

    static bool LooksLikeRoot(const fs::path& dir)
    {
        std::error_code ec;
        for (const auto& lib : Libraries())
            if (fs::is_directory(dir / lib.name, ec)) return true;
        return false;
    }

    // The folder holding libc/, core/ and vendor/: $FLOOF_HOME/lib, or the first lib/ found
    // walking up from the compiler executable (bin/<config>/floof in a checkout, floof beside lib/ when shipped)
    inline fs::path Root(void)
    {
        static const fs::path root = []() -> fs::path
        {
            if (const char* home = std::getenv("FLOOF_HOME"); home && *home)
            {
                fs::path p = fs::path(home) / "lib";
                if (LooksLikeRoot(p)) return fs::weakly_canonical(p);
            }

            fs::path exe = ExecutablePath();
            if (exe.empty()) return {};
            for (fs::path dir = exe.parent_path(); !dir.empty(); dir = dir.parent_path())
            {
                if (LooksLikeRoot(dir / "lib")) return fs::weakly_canonical(dir / "lib");
                if (dir == dir.parent_path()) break;
            }
            return {};
        }();
        return root;
    }

    inline bool Contains(const fs::path& dir, const fs::path& file)
    {
        if (dir.empty()) return false;
        auto rel = fs::relative(file, dir).generic_string();
        return !rel.empty() && rel.rfind("..", 0) != 0;
    }
}
