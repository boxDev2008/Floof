namespace cli
{
    namespace fs = std::filesystem;

    constexpr size_t SHORT_OPTION_LENGTH = 2;

    struct Options
    {
        fs::path input;
        std::vector<fs::path> link_inputs;
        std::vector<std::string> library_paths;
        std::vector<std::string> libraries;
        std::set<std::string> flags;
        fs::path output;
        std::string target;
        std::string arch;
        std::string cpu;
        bool debug = false;
        bool object_only = false;
        target::OptimizationLevel optimization = target::OptimizationLevel::None;
        target::Subsystem subsystem = target::Subsystem::Console;
    };

    inline target::OptimizationLevel parse_optimization_level(const std::string& name)
    {
        if (name == "none")
            return target::OptimizationLevel::None;

        if (name == "minimal")
            return target::OptimizationLevel::Minimal;

        if (name == "aggressive")
            return target::OptimizationLevel::Aggressive;

        throw std::runtime_error("Unknown optimization level '" + name + "' (expected none, minimal or aggressive)");
    }

    inline target::Subsystem parse_subsystem(const std::string& name)
    {
        if (name == "console")
            return target::Subsystem::Console;

        if (name == "windows")
            return target::Subsystem::Windows;

        throw std::runtime_error("Unknown subsystem '" + name + "' (expected console or windows)");
    }

    inline bool long_option(int argc, char** argv, int& i, const std::string& name, std::string& out)
    {
        const std::string argument = argv[i];
        if (argument.rfind(name + "=", 0) == 0)
        {
            out = argument.substr(name.size() + 1);
            return true;
        }

        if (argument != name)
            return false;

        if (i + 1 >= argc)
            throw std::runtime_error("Missing value after " + name);

        out = argv[++i];

        return true;
    }

    inline void print_usage(std::ostream& out)
    {
        using namespace console;
        out << BOLD << "Usage: " << RESET << "floof [options] <file.floof | dir> [file.o | file.a]...\n"
            << "       floof lsp\n\n"
            << BOLD << "Input (one file or one directory):\n" << RESET
            << "  file.floof      Compile this file\n"
            << "  dir             Compile every .floof file under dir\n"
            << "  file.o, .a, ... Any other file is passed to the linker\n\n"
            << BOLD << "Options:\n" << RESET
            << CYAN << "  -o <file>" << RESET << "       Output executable (default: name of the input)\n"
            << CYAN << "  -c" << RESET        << "              Write one object file (.o) for another linker instead of an executable\n"
            << CYAN << "  -D <flag>" << RESET << "       Define a @feat flag\n"
            << CYAN << "  -L <dir>" << RESET  << "        Add a library search path\n"
            << CYAN << "  -l <lib>" << RESET  << "        Link a library\n"
            << CYAN << "  -g" << RESET        << "              Debug build (also defines DEBUG)\n"
            << CYAN << "  -O <level>" << RESET << "      Optimization: none (default), minimal or aggressive\n"
            << CYAN << "  --subsystem <name>" << RESET << "  Windows only: console (default), or windows to open no terminal\n"
            << CYAN << "  --target <os>" << RESET << "   Build for linux, windows or an LLVM triple (default: this machine)\n"
            << CYAN << "  --arch <arch>" << RESET << "   Build for x64, arm64 or riscv64 (default: this machine)\n"
            << CYAN << "  --cpu <cpu>" << RESET << "     Tune for generic (default), native or a CPU name like znver4\n"
            << CYAN << "  -h, --help" << RESET << "      Show this help\n";
    }

    inline std::string short_option_value(int argc, char** argv, int& i)
    {
        const std::string argument = argv[i];
        if (argument.size() > SHORT_OPTION_LENGTH)
            return argument.substr(SHORT_OPTION_LENGTH);

        if (i + 1 >= argc)
            throw std::runtime_error("Missing value after " + argument);

        return argv[++i];
    }

    inline bool parse_long_option(int argc, char** argv, int& i, Options& options)
    {
        std::string subsystem;
        if (long_option(argc, argv, i, "--subsystem", subsystem))
        {
            options.subsystem = parse_subsystem(subsystem);
            return true;
        }

        return long_option(argc, argv, i, "--target", options.target) ||
            long_option(argc, argv, i, "--arch", options.arch) ||
            long_option(argc, argv, i, "--cpu", options.cpu);
    }

    inline bool parse_short_option(int argc, char** argv, int& i, Options& options)
    {
        const std::string argument = argv[i];
        const std::string flag = argument.substr(0, SHORT_OPTION_LENGTH);

        if (argument == "-g")
            options.debug = true;
        else if (argument == "-c")
            options.object_only = true;
        else if (flag == "-O")
            options.optimization = parse_optimization_level(short_option_value(argc, argv, i));
        else if (flag == "-o")
            options.output = short_option_value(argc, argv, i);
        else if (flag == "-D")
            options.flags.insert(short_option_value(argc, argv, i));
        else if (flag == "-L")
            options.library_paths.push_back(short_option_value(argc, argv, i));
        else if (flag == "-l")
            options.libraries.push_back(short_option_value(argc, argv, i));
        else
            return false;

        return true;
    }

    inline void add_input(const std::string& argument, Options& options)
    {
        if (argument.size() > 1 && argument[0] == '-')
            throw std::runtime_error("Unknown option '" + argument + "'");

        const bool is_source = fs::is_directory(argument) || fs::path(argument).extension() == ".floof";
        if (is_source)
        {
            if (!options.input.empty())
                throw std::runtime_error(
                    "Only one file or directory can be compiled, got '" + options.input.string() + "' and '" + argument +
                    "' (put the files in one directory and pass that)"
                );

            options.input = argument;
        }
        else if (fs::exists(argument))
            options.link_inputs.push_back(argument);
        else
            throw std::runtime_error("No such file or directory: " + argument);
    }

    inline Options parse(int argc, char** argv)
    {
        Options options;

        for (int i = 1; i < argc; i++)
        {
            if (parse_long_option(argc, argv, i, options) || parse_short_option(argc, argv, i, options))
                continue;

            add_input(argv[i], options);
        }

        if (options.input.empty())
            throw std::runtime_error("No input file or directory (try 'floof --help')");

        if (options.object_only && !options.libraries.empty())
            throw std::runtime_error("-l has no effect with -c: pass the libraries to the final link instead");

        return options;
    }
}
