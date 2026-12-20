LLD_HAS_DRIVER(mingw)
LLD_HAS_DRIVER(elf)

namespace linker
{
    namespace fs = std::filesystem;

    struct Job
    {
        llvm::Triple triple;
        fs::path output;
        std::vector<fs::path> inputs;
        std::vector<std::string> library_paths;
        std::vector<std::string> libraries;
        fs::path platform_dir;
        bool debug = false;
    };

    inline fs::path runtime_file(const Job& job, const char* name)
    {
        fs::path file = job.platform_dir / "runtime" / name;
        if (!fs::exists(file))
            throw std::runtime_error("Missing " + file.string() + ": rebuild floof or reinstall its lib/ folder");
        return file;
    }

    inline std::vector<fs::path> system_lib_dirs(const llvm::Triple& triple)
    {
        const std::string multiarch = triple.getArchName().str() + "-linux-gnu";
        std::vector<fs::path> dirs;
        for (const fs::path& dir : {fs::path("/usr/lib") / multiarch, fs::path("/lib") / multiarch,
                                    fs::path("/usr/lib64"), fs::path("/lib64"), fs::path("/usr/lib"), fs::path("/lib")})
            if (fs::is_directory(dir))
                dirs.push_back(dir);
        return dirs;
    }

    inline const char* elf_emulation(const llvm::Triple& triple)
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

    inline const char* dynamic_linker(const llvm::Triple& triple)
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

    inline std::vector<std::string> elf_args(const Job& job)
    {
        const fs::path sysroot = job.platform_dir / "sysroot";
        if (!fs::exists(sysroot / "Scrt1.o"))
            throw std::runtime_error("Missing " + (sysroot / "Scrt1.o").string() + ": reinstall floof's lib/ folder");
        const fs::path builtins = runtime_file(job, "libclang_rt.builtins.a");
        const fs::path crt_begin = runtime_file(job, "clang_rt.crtbegin.o");
        const fs::path crt_end = runtime_file(job, "clang_rt.crtend.o");

        std::vector<std::string> args = {"ld.lld", "--hash-style=gnu", "--build-id", "--eh-frame-hdr",
                                         "-m", elf_emulation(job.triple), "-pie", "--allow-shlib-undefined",
                                         "-dynamic-linker", dynamic_linker(job.triple), "-o", job.output.string(),
                                         (sysroot / "Scrt1.o").string(), (sysroot / "crti.o").string(), crt_begin.string()};

        for (const auto& p : job.library_paths)
            args.push_back("-L" + p);
        args.push_back("-L" + sysroot.string());
        if (job.triple.getArch() == llvm::Triple(llvm::sys::getDefaultTargetTriple()).getArch())
            for (const auto& d : system_lib_dirs(job.triple))
                args.push_back("-L" + d.string());

        for (const auto& i : job.inputs)
            args.push_back(i.string());
        for (const auto& l : job.libraries)
            args.push_back("-l" + l);

        args.push_back(runtime_file(job, "libglibc_compat.a").string());
        args.push_back(builtins.string());
        args.insert(args.end(), {"--as-needed", (sysroot / "libgcc_s.so.1").string(), "-lpthread", "-ldl", "-lrt", "-lm",
                                 "--no-as-needed", "-lc", builtins.string(), crt_end.string(), (sysroot / "crtn.o").string()});
        return args;
    }

    inline std::vector<std::string> mingw_args(const Job& job)
    {
        const bool arm64 = job.triple.getArch() == llvm::Triple::aarch64;
        if (!arm64 && job.triple.getArch() != llvm::Triple::x86_64)
            throw std::runtime_error("Linking is not supported for " + job.triple.str());
        const fs::path runtime = runtime_file(job, "crt2.o").parent_path();

        std::vector<std::string> args = {"ld.lld", "-m", arm64 ? "arm64pe" : "i386pep", "-o", job.output.string(),
                                         (runtime / "crt2.o").string(), (runtime / "crtbegin.o").string()};
        for (const auto& p : job.library_paths)
            args.push_back("-L" + p);
        args.push_back("-L" + runtime.string());

        for (const auto& i : job.inputs)
            args.push_back(i.string());
        for (const auto& l : job.libraries)
            args.push_back("-l" + l);

        const std::vector<std::string> runtime_libs = arm64
            ? std::vector<std::string>{"mingw32", "clang_rt.builtins", "moldname", "mingwex", "msvcrt", "kernel32",
                                       "pthread", "advapi32", "shell32", "user32", "clang_rt.builtins"}
            : std::vector<std::string>{"mingw32", "gcc", "gcc_eh", "moldname", "mingwex", "msvcrt", "kernel32",
                                       "pthread", "advapi32", "shell32", "user32"};
        for (const auto& lib : runtime_libs)
            args.push_back("-l" + lib);
        args.push_back((runtime / "crtend.o").string());
        return args;
    }

    inline std::string link(const Job& job)
    {
        std::vector<std::string> args;
        lld::DriverDef driver = {lld::MinGW, &lld::mingw::link};
        if (job.triple.isWindowsGNUEnvironment())
            args = mingw_args(job);
        else if (job.triple.isOSBinFormatELF() && job.triple.isOSLinux())
        {
            args = elf_args(job);
            driver = {lld::Gnu, &lld::elf::link};
        }
        else
            throw std::runtime_error("Linking is not supported for " + job.triple.str());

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
