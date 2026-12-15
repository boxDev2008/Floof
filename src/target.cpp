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

    inline llvm::Triple resolve_triple(const std::string& name)
    {
        if (name.empty())
            return host_triple();
        if (name == "linux")
            return llvm::Triple("x86_64-pc-linux-gnu");
        if (name == "windows")
            return llvm::Triple("x86_64-w64-windows-gnu");
        if (std::count(name.begin(), name.end(), '-') >= 2)
            return llvm::Triple(llvm::Triple::normalize(name));
        throw std::runtime_error("Unknown target '" + name + "' (expected linux, windows or an LLVM triple)");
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

    inline std::unique_ptr<llvm::TargetMachine> make_machine(OptLevel level = OptLevel::None, const llvm::Triple& triple = host_triple())
    {
        std::string error;
        const llvm::Target* target = llvm::TargetRegistry::lookupTarget(triple, error);
        if (!target)
            throw std::runtime_error("Target lookup failed: " + error);

        llvm::TargetOptions opt;
        opt.UseInitArray = triple.isOSBinFormatELF();
        return std::unique_ptr<llvm::TargetMachine>(target->createTargetMachine(
            triple, "generic", "", opt,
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
