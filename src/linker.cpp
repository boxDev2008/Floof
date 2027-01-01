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
        fs::path platform_directory;
        bool debug = false;
        bool object_only = false;
        target::OptimizationLevel optimization = target::OptimizationLevel::None;
        target::Subsystem subsystem = target::Subsystem::Console;
        std::string cpu_features;
    };

    inline fs::path runtime_file(const Job& job, const char* name)
    {
        fs::path file = job.platform_directory / "runtime" / name;
        if (!fs::exists(file))
            throw std::runtime_error("Missing " + file.string() + ": rebuild floof or reinstall its lib/ folder");

        return file;
    }

    inline std::vector<fs::path> system_library_directories(const llvm::Triple& triple)
    {
        const std::string multiarch = triple.getArchName().str() + "-linux-gnu";

        const std::vector<fs::path> candidates = {
            "/usr/lib/" + multiarch, "/lib/" + multiarch, "/usr/lib64", "/lib64", "/usr/lib", "/lib"
        };

        std::vector<fs::path> directories;

        for (const fs::path& directory : candidates)
            if (fs::is_directory(directory))
                directories.push_back(directory);

        return directories;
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

    inline void add_library_paths(std::vector<std::string>& arguments, const Job& job)
    {
        for (const auto& path : job.library_paths)
            arguments.push_back("-L" + path);
    }

    inline void add_link_time_optimization(std::vector<std::string>& arguments, const Job& job)
    {
        if (job.optimization == target::OptimizationLevel::None)
            return;

        const std::string level = job.optimization == target::OptimizationLevel::Aggressive ? "3" : "2";
        arguments.push_back("--lto-O" + level);
        arguments.push_back("--lto-CGO" + level);

        if (job.triple.getArch() == llvm::Triple::riscv64)
            arguments.insert(arguments.end(), {"-mllvm", "-mattr=" + job.cpu_features});

        if (job.triple.hasDefaultEmulatedTLS())
            arguments.insert(arguments.end(), {"-mllvm", "-emulated-tls"});
    }

    inline void add_inputs(std::vector<std::string>& arguments, const Job& job)
    {
        for (const auto& input : job.inputs)
            arguments.push_back(input.string());

        for (const auto& library : job.libraries)
            arguments.push_back("-l" + library);
    }

    inline bool is_host_architecture(const llvm::Triple& triple)
    {
        return triple.getArch() == llvm::Triple(llvm::sys::getDefaultTargetTriple()).getArch();
    }

    inline std::vector<std::string> elf_arguments(const Job& job)
    {
        const fs::path sysroot = job.platform_directory / "sysroot";
        if (!fs::exists(sysroot / "Scrt1.o"))
            throw std::runtime_error("Missing " + (sysroot / "Scrt1.o").string() + ": reinstall floof's lib/ folder");

        const std::string builtins = runtime_file(job, "libclang_rt.builtins.a").string();
        const std::string crt_begin = runtime_file(job, "clang_rt.crtbegin.o").string();
        const std::string crt_end = runtime_file(job, "clang_rt.crtend.o").string();

        std::vector<std::string> arguments = {
            "ld.lld", "--hash-style=gnu", "--build-id", "--eh-frame-hdr", "-m", elf_emulation(job.triple),
            "-pie", "--allow-shlib-undefined", "-dynamic-linker", dynamic_linker(job.triple),
            "-o", job.output.string(),
            (sysroot / "Scrt1.o").string(), (sysroot / "crti.o").string(), crt_begin
        };

        add_link_time_optimization(arguments, job);
        add_library_paths(arguments, job);
        arguments.push_back("-L" + sysroot.string());

        if (is_host_architecture(job.triple))
            for (const auto& directory : system_library_directories(job.triple))
                arguments.push_back("-L" + directory.string());

        add_inputs(arguments, job);

        arguments.insert(arguments.end(), {
            runtime_file(job, "libglibc_compat.a").string(), builtins,
            "--as-needed", (sysroot / "libgcc_s.so.1").string(), "-lpthread", "-ldl", "-lrt", "-lm", "--no-as-needed",
            "-lc", builtins, crt_end, (sysroot / "crtn.o").string()
        });

        return arguments;
    }

    inline std::vector<std::string> object_arguments(const Job& job)
    {
        std::vector<std::string> arguments = {
            "ld.lld", "-r", "-m", elf_emulation(job.triple), "-o", job.output.string()
        };

        add_link_time_optimization(arguments, job);

        for (const auto& input : job.inputs)
            arguments.push_back(input.string());

        return arguments;
    }

    inline std::vector<std::string> mingw_runtime_libraries(bool is_arm64)
    {
        if (is_arm64)
            return {
                "mingw32", "clang_rt.builtins", "moldname", "mingwex", "msvcrt", "kernel32",
                "pthread", "advapi32", "shell32", "user32", "clang_rt.builtins"
            };

        return {
            "mingw32", "gcc", "gcc_eh", "moldname", "mingwex", "msvcrt", "kernel32",
            "pthread", "advapi32", "shell32", "user32"
        };
    }

    inline std::vector<std::string> mingw_arguments(const Job& job)
    {
        const bool is_arm64 = job.triple.getArch() == llvm::Triple::aarch64;
        if (!is_arm64 && job.triple.getArch() != llvm::Triple::x86_64)
            throw std::runtime_error("Linking is not supported for " + job.triple.str());

        const fs::path runtime = runtime_file(job, "crt2.o").parent_path();

        std::vector<std::string> arguments = {
            "ld.lld", "-m", is_arm64 ? "arm64pe" : "i386pep", "-o", job.output.string(),
            "--subsystem", job.subsystem == target::Subsystem::Windows ? "windows" : "console",
            (runtime / "crt2.o").string(), (runtime / "crtbegin.o").string()
        };

        add_link_time_optimization(arguments, job);
        add_library_paths(arguments, job);
        arguments.push_back("-L" + runtime.string());
        add_inputs(arguments, job);

        for (const auto& library : mingw_runtime_libraries(is_arm64))
            arguments.push_back("-l" + library);

        arguments.push_back((runtime / "crtend.o").string());

        return arguments;
    }

    inline std::string run_linker(const std::vector<std::string>& arguments, const lld::DriverDef& driver)
    {
        std::vector<const char*> argv;

        for (const auto& argument : arguments)
            argv.push_back(argument.c_str());

        std::string output;
        llvm::raw_string_ostream stream(output);

        llvm::CrashRecoveryContext::Enable();
        const lld::Result result = lld::lldMain(argv, stream, stream, {driver});
        stream.flush();

        while (!output.empty() && output.back() == '\n')
            output.pop_back();

        if (result.retCode != 0)
            throw std::runtime_error("Linking failed:\n" + output);

        return output;
    }

    inline std::string link(const Job& job)
    {
        if (job.object_only)
        {
            if (!job.triple.isOSBinFormatELF())
                throw std::runtime_error("-c is only supported for Linux and Android targets");

            return run_linker(object_arguments(job), {lld::Gnu, &lld::elf::link});
        }

        if (job.triple.isAndroid())
            throw std::runtime_error("Android programs are linked by the NDK: build an object file with -c");

        if (job.triple.isWindowsGNUEnvironment())
            return run_linker(mingw_arguments(job), {lld::MinGW, &lld::mingw::link});

        if (job.triple.isOSBinFormatELF() && job.triple.isOSLinux())
            return run_linker(elf_arguments(job), {lld::Gnu, &lld::elf::link});

        throw std::runtime_error("Linking is not supported for " + job.triple.str());
    }
}
