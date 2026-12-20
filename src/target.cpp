namespace target
{
    enum class OptLevel { None, Minimal, Aggressive };

    inline void init_llvm(void)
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

    inline llvm::CodeGenOptLevel code_gen_level(OptLevel level)
    {
        switch (level)
        {
            case OptLevel::None:       return llvm::CodeGenOptLevel::None;
            case OptLevel::Minimal:    return llvm::CodeGenOptLevel::Default;
            case OptLevel::Aggressive: return llvm::CodeGenOptLevel::Aggressive;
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
            throw std::runtime_error("Architecture '" + triple.getArchName().str() + "' is not supported (expected x64, arm64 or riscv64)");
        if (triple.isOSWindows() && arch == llvm::Triple::riscv64)
            throw std::runtime_error("Windows is only supported on x64 and arm64");
    }

    inline llvm::Triple resolve_triple(const std::string& os, const std::string& arch)
    {
        llvm::Triple triple;
        if (std::count(os.begin(), os.end(), '-') >= 2)
        {
            if (!arch.empty())
                throw std::runtime_error("--arch cannot be combined with a full LLVM triple in --target");
            triple = llvm::Triple(llvm::Triple::normalize(os));
        }
        else
        {
            triple = host_triple();
            if (os == "linux")
                triple = llvm::Triple(triple.getArchName().str() + "-pc-linux-gnu");
            else if (os == "windows")
                triple = llvm::Triple(triple.getArchName().str() + "-w64-windows-gnu");
            else if (!os.empty())
                throw std::runtime_error("Unknown target '" + os + "' (expected linux, windows or an LLVM triple)");
            if (!arch.empty())
                triple.setArch(parse_arch(arch));
        }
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

    inline Cpu resolve_cpu(const std::string& name, const llvm::Triple& triple, const llvm::Target& target)
    {
        if ((name.empty() || name == "generic") && triple.getArch() == llvm::Triple::riscv64)
            return {"generic-rv64", "+m,+a,+f,+d,+c,+zicsr,+zifencei"};
        if (name.empty() || name == "generic")
            return {};
        if (name == "native")
        {
            if (triple.getArch() != llvm::Triple(llvm::sys::getDefaultTargetTriple()).getArch())
                throw std::runtime_error("--cpu native needs --arch to match this machine");
            return {llvm::sys::getHostCPUName().str(), feature_string(llvm::sys::getHostCPUFeatures())};
        }
        std::unique_ptr<llvm::MCSubtargetInfo> info(target.createMCSubtargetInfo(triple, "", ""));
        if (!info || !info->isCPUStringValid(name))
            throw std::runtime_error("Unknown CPU '" + name + "' for " + triple.getArchName().str());
        return {name, triple.getArch() == llvm::Triple::riscv64 ? "+m,+a,+f,+d" : ""};
    }

    inline std::string platform_name(const llvm::Triple& triple)
    {
        std::string os = triple.getOSName().str();
        if (triple.isOSWindows())
            os = "windows";
        else if (triple.isOSLinux())
            os = "linux";
        else if (triple.isOSDarwin())
            os = "macos";
        std::string arch = triple.getArchName().str();
        if (triple.getArch() == llvm::Triple::x86_64)
            arch = "x64";
        else if (triple.getArch() == llvm::Triple::aarch64)
            arch = "arm64";
        return os + "-" + arch;
    }

    inline std::unique_ptr<llvm::TargetMachine> make_machine(
        OptLevel level = OptLevel::None,
        const llvm::Triple& triple = host_triple(),
        const std::string& cpu_name = ""
    )
    {
        std::string error;
        const llvm::Target* target = llvm::TargetRegistry::lookupTarget(triple, error);
        if (!target)
            throw std::runtime_error("Target lookup failed: " + error);

        const Cpu cpu = resolve_cpu(cpu_name, triple, *target);
        llvm::TargetOptions opt;
        opt.UseInitArray = triple.isOSBinFormatELF();
        if (triple.getArch() == llvm::Triple::riscv64)
            opt.MCOptions.ABIName = "lp64d";
        return std::unique_ptr<llvm::TargetMachine>(target->createTargetMachine(
            triple, cpu.name, cpu.features, opt,
            llvm::Reloc::PIC_, llvm::CodeModel::Small, code_gen_level(level)));
    }

    inline std::unique_ptr<llvm::TargetMachine> clone_machine(const llvm::TargetMachine& base)
    {
        return std::unique_ptr<llvm::TargetMachine>(base.getTarget().createTargetMachine(
            base.getTargetTriple(), base.getTargetCPU(),
            base.getTargetFeatureString(), base.Options,
            base.getRelocationModel(), base.getCodeModel(), base.getOptLevel()));
    }

    inline void optimize(llvm::Module& mod, llvm::TargetMachine& machine, OptLevel level)
    {
        if (level == OptLevel::None)
            return;

        llvm::LoopAnalysisManager lam;
        llvm::FunctionAnalysisManager fam;
        llvm::CGSCCAnalysisManager cgam;
        llvm::ModuleAnalysisManager mam;

        llvm::PassBuilder pb(&machine);
        pb.registerModuleAnalyses(mam);
        pb.registerCGSCCAnalyses(cgam);
        pb.registerFunctionAnalyses(fam);
        pb.registerLoopAnalyses(lam);
        pb.crossRegisterProxies(lam, fam, cgam, mam);

        auto ol = level == OptLevel::Aggressive ? llvm::OptimizationLevel::O3 : llvm::OptimizationLevel::O2;
        pb.buildPerModuleDefaultPipeline(ol).run(mod, mam);
    }

    inline void emit_object(llvm::Module& mod, llvm::TargetMachine& machine, const std::filesystem::path& obj)
    {
        std::error_code ec;
        llvm::raw_fd_ostream dest(obj.string(), ec, llvm::sys::fs::OF_None);
        if (ec)
            throw std::runtime_error("Could not open file: " + ec.message());
        llvm::legacy::PassManager pm;
        if (machine.addPassesToEmitFile(pm, dest, nullptr, llvm::CodeGenFileType::ObjectFile))
            throw std::runtime_error("TargetMachine can't emit object file");
        pm.run(mod);
        dest.flush();
    }
}
