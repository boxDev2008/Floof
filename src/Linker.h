#pragma once

#include <lld/Common/Driver.h>
#include <llvm/Support/raw_ostream.h>
#include <llvm/TargetParser/Triple.h>

#include <filesystem>
#include <stdexcept>
#include <string>
#include <vector>

#ifdef _WIN32
LLD_HAS_DRIVER(coff)
#else
LLD_HAS_DRIVER(elf)
#endif

namespace linker
{
    namespace fs = std::filesystem;

    struct Job
    {
        llvm::Triple triple;
        fs::path output;
        std::vector<fs::path> inputs;
        std::vector<std::string> libraryPaths;
        std::vector<std::string> libraries;
        fs::path runtimeDir;
        bool debug = false;
    };

    inline fs::path runtimeFile(const Job& job, const char* name)
    {
        fs::path file = job.runtimeDir / name;
        if (!fs::exists(file))
            throw std::runtime_error("Missing " + file.string() + ": rebuild floof or reinstall its lib/ folder");
        return file;
    }

    inline std::vector<fs::path> systemLibDirs(const llvm::Triple& triple)
    {
        const std::string multiarch = triple.getArchName().str() + "-linux-gnu";
        std::vector<fs::path> dirs;
        for (const fs::path& dir : {fs::path("/usr/lib") / multiarch, fs::path("/lib") / multiarch,
                                    fs::path("/usr/lib64"), fs::path("/lib64"), fs::path("/usr/lib"), fs::path("/lib")})
            if (fs::is_directory(dir))
                dirs.push_back(dir);
        return dirs;
    }

    inline const char* elfEmulation(const llvm::Triple& triple)
    {
        switch (triple.getArch())
        {
            case llvm::Triple::x86_64:  return "elf_x86_64";
            case llvm::Triple::x86:     return "elf_i386";
            case llvm::Triple::aarch64: return "aarch64linux";
            case llvm::Triple::riscv64: return "elf64lriscv";
            default: throw std::runtime_error("Linking is not supported for " + triple.str());
        }
    }

    inline const char* dynamicLinker(const llvm::Triple& triple)
    {
        switch (triple.getArch())
        {
            case llvm::Triple::x86_64:  return "/lib64/ld-linux-x86-64.so.2";
            case llvm::Triple::x86:     return "/lib/ld-linux.so.2";
            case llvm::Triple::aarch64: return "/lib/ld-linux-aarch64.so.1";
            case llvm::Triple::riscv64: return "/lib/ld-linux-riscv64-lp64d.so.1";
            default: throw std::runtime_error("Linking is not supported for " + triple.str());
        }
    }

    inline std::vector<std::string> elfArgs(const Job& job)
    {
        const auto libDirs = systemLibDirs(job.triple);
        const fs::path builtins = runtimeFile(job, "libclang_rt.builtins.a");
        const fs::path crtBegin = runtimeFile(job, "clang_rt.crtbegin.o");
        const fs::path crtEnd = runtimeFile(job, "clang_rt.crtend.o");

        fs::path crtDir;
        bool pie = true;
        for (const auto& dir : libDirs)
            if (fs::exists(dir / "Scrt1.o"))
            {
                crtDir = dir;
                break;
            }
        if (crtDir.empty())
        {
            pie = false;
            for (const auto& dir : libDirs)
                if (fs::exists(dir / "crt1.o"))
                {
                    crtDir = dir;
                    break;
                }
        }
        if (crtDir.empty())
            throw std::runtime_error("Could not find the C runtime startup files (Scrt1.o / crt1.o): "
                                     "install your distribution's libc development package (e.g. libc6-dev)");

        std::vector<std::string> args = {"ld.lld", "--hash-style=gnu", "--build-id", "--eh-frame-hdr",
                                         "-m", elfEmulation(job.triple)};
        if (pie)
            args.push_back("-pie");
        args.insert(args.end(), {"-dynamic-linker", dynamicLinker(job.triple), "-o", job.output.string()});

        args.push_back((crtDir / (pie ? "Scrt1.o" : "crt1.o")).string());
        args.push_back((crtDir / "crti.o").string());
        args.push_back(crtBegin.string());

        for (const auto& p : job.libraryPaths)
            args.push_back("-L" + p);
        for (const auto& d : libDirs)
            args.push_back("-L" + d.string());

        for (const auto& i : job.inputs)
            args.push_back(i.string());
        for (const auto& l : job.libraries)
            args.push_back("-l" + l);

        bool hasUnwinder = false;
        for (const auto& d : libDirs)
            if (fs::exists(d / "libgcc_s.so.1"))
            {
                hasUnwinder = true;
                break;
            }

        args.push_back(builtins.string());
        if (hasUnwinder)
            args.insert(args.end(), {"--as-needed", "-l:libgcc_s.so.1", "--no-as-needed"});
        args.insert(args.end(), {"-lc", builtins.string()});

        args.push_back(crtEnd.string());
        args.push_back((crtDir / "crtn.o").string());
        return args;
    }

    inline std::vector<std::string> coffArgs(const Job& job)
    {
        std::vector<std::string> args = {"lld-link", "/nologo", "/out:" + job.output.string(),
                                         "/defaultlib:libcmt", "/defaultlib:oldnames"};
        if (job.debug)
            args.push_back("/debug");
        for (const auto& p : job.libraryPaths)
            args.push_back("/libpath:" + p);
        for (const auto& i : job.inputs)
            args.push_back(i.string());
        for (const auto& l : job.libraries)
            args.push_back(fs::path(l).has_extension() ? l : l + ".lib");
        args.push_back(runtimeFile(job, "clang_rt.builtins.lib").string());
        return args;
    }

    inline std::string Link(const Job& job)
    {
#ifdef _WIN32
        if (!job.triple.isOSWindows() || !job.triple.isKnownWindowsMSVCEnvironment())
            throw std::runtime_error("Linking is not supported for " + job.triple.str());
        std::vector<std::string> args = coffArgs(job);
        const lld::DriverDef driver = {lld::WinLink, &lld::coff::link};
#else
        if (!job.triple.isOSBinFormatELF())
            throw std::runtime_error("Linking is not supported for " + job.triple.str());
        std::vector<std::string> args = elfArgs(job);
        const lld::DriverDef driver = {lld::Gnu, &lld::elf::link};
#endif

        std::vector<const char*> argv;
        for (const auto& a : args)
            argv.push_back(a.c_str());

        std::string output;
        llvm::raw_string_ostream os(output);
        lld::Result result = lld::lldMain(argv, os, os, {driver});
        os.flush();
        while (!output.empty() && output.back() == '\n')
            output.pop_back();

        if (result.retCode != 0)
            throw std::runtime_error("Linking failed:\n" + output);
        return output;
    }
}
