namespace cli
{
    namespace fs = std::filesystem;

    struct Options
    {
        std::vector<fs::path> inputs;
        std::vector<fs::path> link_inputs;
        std::vector<std::string> library_paths;
        std::vector<std::string> libraries;
        std::set<std::string> flags;
        fs::path output;
        std::string target;
        std::string arch;
        std::string cpu;
        bool debug = false;
        target::OptLevel opt = target::OptLevel::None;
    };

    inline target::OptLevel parse_opt_level(const std::string& name)
    {
        if (name == "none")
            return target::OptLevel::None;
        if (name == "minimal")
            return target::OptLevel::Minimal;
        if (name == "aggressive")
            return target::OptLevel::Aggressive;
        throw std::runtime_error("Unknown optimization level '" + name + "' (expected none, minimal or aggressive)");
    }

    inline bool long_option(int argc, char** argv, int& i, const std::string& name, std::string& out)
    {
        const std::string arg = argv[i];
        if (arg.rfind(name + "=", 0) == 0)
        {
            out = arg.substr(name.size() + 1);
            return true;
        }
        if (arg != name)
            return false;
        if (i + 1 >= argc)
            throw std::runtime_error("Missing value after " + name);
        out = argv[++i];
        return true;
    }

    inline void print_usage(std::ostream& out)
    {
        using namespace console;
        out << BOLD << "Usage: " << RESET << "floof [options] <file.floof | dir>...\n"
            << "       floof lsp\n\n"
            << BOLD << "Inputs:\n" << RESET
            << "  file.floof      Compile this file\n"
            << "  dir             Compile every .floof file under dir\n"
            << "  file.o, .a, ... Any other file is passed to the linker\n\n"
            << BOLD << "Options:\n" << RESET
            << CYAN << "  -o <file>" << RESET << "       Output executable (default: name of the first input)\n"
            << CYAN << "  -D <flag>" << RESET << "       Define a @feat flag\n"
            << CYAN << "  -L <dir>" << RESET  << "        Add a library search path\n"
            << CYAN << "  -l <lib>" << RESET  << "        Link a library\n"
            << CYAN << "  -g" << RESET        << "              Debug build (also defines DEBUG)\n"
            << CYAN << "  -O <level>" << RESET << "      Optimization: none (default), minimal or aggressive\n"
            << CYAN << "  --target <os>" << RESET << "   Build for linux, windows or an LLVM triple (default: this machine)\n"
            << CYAN << "  --arch <arch>" << RESET << "   Build for x64, arm64 or riscv64 (default: this machine)\n"
            << CYAN << "  --cpu <cpu>" << RESET << "     Tune for generic (default), native or a CPU name like znver4\n"
            << CYAN << "  -h, --help" << RESET << "      Show this help\n";
    }

    inline Options parse(int argc, char** argv)
    {
        Options opt;
        for (int i = 1; i < argc; ++i)
        {
            std::string arg = argv[i];
            auto value = [&](const char* flag) -> std::string
            {
                if (arg.size() > 2)
                    return arg.substr(2);
                if (i + 1 >= argc)
                    throw std::runtime_error(std::string("Missing value after ") + flag);
                return argv[++i];
            };

            if (long_option(argc, argv, i, "--target", opt.target) || long_option(argc, argv, i, "--arch", opt.arch) ||
                long_option(argc, argv, i, "--cpu", opt.cpu))
                continue;
            if (arg == "-g")
                opt.debug = true;
            else if (arg.rfind("-O", 0) == 0)
                opt.opt = parse_opt_level(value("-O"));
            else if (arg.rfind("-o", 0) == 0)
                opt.output = value("-o");
            else if (arg.rfind("-D", 0) == 0)
                opt.flags.insert(value("-D"));
            else if (arg.rfind("-L", 0) == 0)
                opt.library_paths.push_back(value("-L"));
            else if (arg.rfind("-l", 0) == 0)
                opt.libraries.push_back(value("-l"));
            else if (arg.size() > 1 && arg[0] == '-')
                throw std::runtime_error("Unknown option '" + arg + "'");
            else if (fs::is_directory(arg) || fs::path(arg).extension() == ".floof")
                opt.inputs.push_back(arg);
            else if (!fs::exists(arg))
                throw std::runtime_error("No such file or directory: " + arg);
            else
                opt.link_inputs.push_back(arg);
        }
        if (opt.inputs.empty())
            throw std::runtime_error("No input files (try 'floof --help')");
        return opt;
    }
}
