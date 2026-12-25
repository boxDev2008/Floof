namespace target
{
    constexpr const char* RISCV_BASE_FEATURES = "+m,+a,+f,+d";
    constexpr const char* RISCV_GENERIC_FEATURES = "+m,+a,+f,+d,+c,+zicsr,+zifencei";
    constexpr const char* RISCV_ABI = "lp64d";

    enum class OptimizationLevel { None, Minimal, Aggressive };
    enum class Subsystem { Console, Windows };

    inline void initialize_llvm(void)
    {
        llvm::InitializeAllTargetInfos();
        llvm::InitializeAllTargets();
        llvm::InitializeAllTargetMCs();
        llvm::InitializeAllAsmParsers();
        llvm::InitializeAllAsmPrinters();
    }

    inline void add_flags(std::set<std::string>& flags, const llvm::Triple& triple)
    {
        if (triple.isOSWindows())
            flags.insert("WIN32");

        if (triple.isOSDarwin())
            flags.insert("DARWIN");

        if (triple.isOSLinux())
            flags.insert("LINUX");

        if (triple.isAndroid())
            flags.insert("ANDROID");

        if (triple.isOSLinux() && !triple.isAndroid())
            flags.insert("GLIBC");

        if (triple.isOSFreeBSD() || triple.isOSNetBSD() || triple.isOSOpenBSD() || triple.isOSDragonFly())
            flags.insert("BSD_FAMILY");

        if (!triple.isOSWindows())
            flags.insert("POSIX");

        switch (triple.getArch())
        {
            case llvm::Triple::x86_64:  flags.insert("X86_64");  break;
            case llvm::Triple::x86:     flags.insert("X86");     break;
            case llvm::Triple::aarch64: flags.insert("AARCH64"); break;
            case llvm::Triple::riscv64: flags.insert("RISCV64"); break;
            case llvm::Triple::riscv32: flags.insert("RISCV32"); break;
            case llvm::Triple::wasm32:  flags.insert("WASM32");  break;
            case llvm::Triple::wasm64:  flags.insert("WASM64");  break;
            default: break;
        }

        if (triple.isArch64Bit())
            flags.insert("ARCH_64_BIT");
        else if (triple.isArch32Bit())
            flags.insert("ARCH_32_BIT");

        flags.insert(triple.isLittleEndian() ? "LITTLE_ENDIAN" : "BIG_ENDIAN");
    }

    inline llvm::CodeGenOptLevel code_generator_level(OptimizationLevel level)
    {
        switch (level)
        {
            case OptimizationLevel::None:       return llvm::CodeGenOptLevel::None;
            case OptimizationLevel::Minimal:    return llvm::CodeGenOptLevel::Default;
            case OptimizationLevel::Aggressive: return llvm::CodeGenOptLevel::Aggressive;
        }

        return llvm::CodeGenOptLevel::None;
    }

    inline llvm::Triple host_triple(void)
    {
        llvm::Triple host(llvm::sys::getDefaultTargetTriple());

        if (host.isOSWindows())
            return llvm::Triple(host.getArchName().str() + "-w64-windows-gnu");

        return host;
    }

    inline llvm::Triple::ArchType parse_arch(const std::string& name)
    {
        if (name == "x64" || name == "x86_64")
            return llvm::Triple::x86_64;

        if (name == "arm64" || name == "aarch64")
            return llvm::Triple::aarch64;

        if (name == "riscv64")
            return llvm::Triple::riscv64;

        throw std::runtime_error("Unknown architecture '" + name + "' (expected x64, arm64 or riscv64)");
    }

    inline void check_supported(const llvm::Triple& triple)
    {
        const llvm::Triple::ArchType arch = triple.getArch();
        if (arch != llvm::Triple::x86_64 && arch != llvm::Triple::aarch64 && arch != llvm::Triple::riscv64)
            throw std::runtime_error(
                "Architecture '" + triple.getArchName().str() + "' is not supported (expected x64, arm64 or riscv64)"
            );

        if (triple.isOSWindows() && arch == llvm::Triple::riscv64)
            throw std::runtime_error("Windows is only supported on x64 and arm64");
    }

    inline llvm::Triple parse_full_triple(const std::string& name, const std::string& arch)
    {
        if (!arch.empty())
            throw std::runtime_error("--arch cannot be combined with a full LLVM triple in --target");

        return llvm::Triple(llvm::Triple::normalize(name));
    }

    inline llvm::Triple make_triple(const std::string& system, const std::string& arch)
    {
        llvm::Triple triple = host_triple();
        const std::string host_arch = triple.getArchName().str();

        if (system == "linux")
            triple = llvm::Triple(host_arch + "-pc-linux-gnu");
        else if (system == "windows")
            triple = llvm::Triple(host_arch + "-w64-windows-gnu");
        else if (!system.empty())
            throw std::runtime_error("Unknown target '" + system + "' (expected linux, windows or an LLVM triple)");

        if (!arch.empty())
            triple.setArch(parse_arch(arch));

        return triple;
    }

    inline llvm::Triple resolve_triple(const std::string& system, const std::string& arch)
    {
        const bool is_full_triple = std::count(system.begin(), system.end(), '-') >= 2;
        const llvm::Triple triple = is_full_triple ? parse_full_triple(system, arch) : make_triple(system, arch);
        check_supported(triple);

        return triple;
    }

    inline std::string feature_string(const llvm::StringMap<bool>& features)
    {
        std::string out;

        for (const auto& feature : features)
        {
            if (!out.empty())
                out += ",";

            out += (feature.second ? "+" : "-") + feature.first().str();
        }

        return out;
    }

    struct Cpu
    {
        std::string name = "generic";
        std::string features;
    };

    inline Cpu native_cpu(const llvm::Triple& triple)
    {
        if (triple.getArch() != llvm::Triple(llvm::sys::getDefaultTargetTriple()).getArch())
            throw std::runtime_error("--cpu native needs --arch to match this machine");

        return {llvm::sys::getHostCPUName().str(), feature_string(llvm::sys::getHostCPUFeatures())};
    }

    inline Cpu resolve_cpu(const std::string& name, const llvm::Triple& triple, const llvm::Target& target)
    {
        const bool is_riscv = triple.getArch() == llvm::Triple::riscv64;

        const bool is_generic = name.empty() || name == "generic";
        if (is_generic)
            return is_riscv ? Cpu{"generic-rv64", RISCV_GENERIC_FEATURES} : Cpu{};

        if (name == "native")
            return native_cpu(triple);

        std::unique_ptr<llvm::MCSubtargetInfo> info(target.createMCSubtargetInfo(triple, "", ""));

        if (!info || !info->isCPUStringValid(name))
            throw std::runtime_error("Unknown CPU '" + name + "' for " + triple.getArchName().str());

        return {name, is_riscv ? RISCV_BASE_FEATURES : ""};
    }

    inline std::string system_name(const llvm::Triple& triple)
    {
        if (triple.isOSWindows())
            return "windows";

        if (triple.isOSLinux())
            return "linux";

        if (triple.isOSDarwin())
            return "macos";

        return triple.getOSName().str();
    }

    inline std::string arch_name(const llvm::Triple& triple)
    {
        if (triple.getArch() == llvm::Triple::x86_64)
            return "x64";

        if (triple.getArch() == llvm::Triple::aarch64)
            return "arm64";

        return triple.getArchName().str();
    }

    inline std::string platform_name(const llvm::Triple& triple)
    {
        return system_name(triple) + "-" + arch_name(triple);
    }

    inline std::unique_ptr<llvm::TargetMachine> make_machine(
        OptimizationLevel level = OptimizationLevel::None,
        const llvm::Triple& triple = host_triple(),
        const std::string& cpu_name = ""
    )
    {
        std::string error;
        const llvm::Target* target = llvm::TargetRegistry::lookupTarget(triple, error);
        if (!target)
            throw std::runtime_error("Target lookup failed: " + error);

        const Cpu cpu = resolve_cpu(cpu_name, triple, *target);
        llvm::TargetOptions options;
        options.UseInitArray = triple.isOSBinFormatELF();
        options.EmulatedTLS = triple.hasDefaultEmulatedTLS();

        if (triple.getArch() == llvm::Triple::riscv64)
            options.MCOptions.ABIName = RISCV_ABI;

        return std::unique_ptr<llvm::TargetMachine>(target->createTargetMachine(
            triple, cpu.name, cpu.features, options,
            llvm::Reloc::PIC_, llvm::CodeModel::Small, code_generator_level(level)));
    }

    inline std::unique_ptr<llvm::TargetMachine> clone_machine(const llvm::TargetMachine& base)
    {
        return std::unique_ptr<llvm::TargetMachine>(base.getTarget().createTargetMachine(
            base.getTargetTriple(), base.getTargetCPU(),
            base.getTargetFeatureString(), base.Options,
            base.getRelocationModel(), base.getCodeModel(), base.getOptLevel()));
    }

    inline void embed_target_options(llvm::Module& module, const llvm::TargetMachine& machine)
    {
        for (llvm::Function& function : module)
        {
            if (function.isDeclaration())
                continue;

            function.addFnAttr("target-cpu", machine.getTargetCPU());

            if (!machine.getTargetFeatureString().empty())
                function.addFnAttr("target-features", machine.getTargetFeatureString());
        }

        module.setPICLevel(llvm::PICLevel::BigPIC);

        const std::string& abi = machine.Options.MCOptions.ABIName;
        if (!abi.empty())
            module.addModuleFlag(llvm::Module::Error, "target-abi", llvm::MDString::get(module.getContext(), abi));
    }

    inline void emit_link_time_bitcode(
        llvm::Module& module,
        llvm::TargetMachine& machine,
        OptimizationLevel level,
        const std::filesystem::path& object
    )
    {
        std::error_code error_code;
        llvm::raw_fd_ostream destination(object.string(), error_code, llvm::sys::fs::OF_None);

        if (error_code)
            throw std::runtime_error("Could not open file: " + error_code.message());

        embed_target_options(module, machine);

        llvm::LoopAnalysisManager loop_analyses;
        llvm::FunctionAnalysisManager function_analyses;
        llvm::CGSCCAnalysisManager call_graph_analyses;
        llvm::ModuleAnalysisManager module_analyses;

        llvm::PassBuilder pass_builder(&machine);
        pass_builder.registerModuleAnalyses(module_analyses);
        pass_builder.registerCGSCCAnalyses(call_graph_analyses);
        pass_builder.registerFunctionAnalyses(function_analyses);
        pass_builder.registerLoopAnalyses(loop_analyses);
        pass_builder.crossRegisterProxies(loop_analyses, function_analyses, call_graph_analyses, module_analyses);

        auto optimization_level =
            level == OptimizationLevel::Aggressive ? llvm::OptimizationLevel::O3 : llvm::OptimizationLevel::O2;

        llvm::ModulePassManager passes = pass_builder.buildThinLTOPreLinkDefaultPipeline(optimization_level);
        passes.addPass(llvm::ThinLTOBitcodeWriterPass(destination, nullptr));
        passes.run(module, module_analyses);
        destination.flush();
    }

    inline void emit_object(llvm::Module& module, llvm::TargetMachine& machine, const std::filesystem::path& object)
    {
        std::error_code error_code;
        llvm::raw_fd_ostream destination(object.string(), error_code, llvm::sys::fs::OF_None);

        if (error_code)
            throw std::runtime_error("Could not open file: " + error_code.message());

        llvm::legacy::PassManager pass_manager;
        if (machine.addPassesToEmitFile(pass_manager, destination, nullptr, llvm::CodeGenFileType::ObjectFile))
            throw std::runtime_error("TargetMachine can't emit object file");

        pass_manager.run(module);
        destination.flush();
    }
}
