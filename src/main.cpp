#include "Parser.h"
#include "CodeGenerator.h"
#include "Lsp.h"
#include "Stdlib.h"
#include "Linker.h"

#include <iostream>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <map>
#include <thread>
#include <mutex>
#include <atomic>
#include <chrono>
#include <random>

#include <llvm/Passes/PassBuilder.h>

#ifdef _WIN32
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
using Seconds = std::chrono::duration<double>;

static void enable_console_features(void)
{
#ifdef _WIN32
    HANDLE out_handle = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    GetConsoleMode(out_handle, &mode);
    SetConsoleMode(out_handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    SetConsoleOutputCP(CP_UTF8);
#endif
}

namespace C
{
    constexpr const char* RESET   = "\033[0m";
    constexpr const char* BOLD    = "\033[1m";
    constexpr const char* DIM     = "\033[2m";
    constexpr const char* RED     = "\033[31m";
    constexpr const char* CYAN    = "\033[36m";
    constexpr const char* BGREEN  = "\033[92m";
    constexpr const char* BCYAN   = "\033[96m";
    constexpr const char* BYELLOW = "\033[93m";
}

static std::string fmt_seconds(double s)
{
    std::ostringstream o;
    o << std::fixed << std::setprecision(6) << s << "s";
    return o.str();
}

static void step(const std::string& msg)
{
    std::cout << C::DIM << "  └─ " << C::RESET << msg << "\n";
}

enum class OptLevel { None, Minimal, Aggressive };

static OptLevel parse_opt_level(const std::string& name)
{
    if (name == "none")
        return OptLevel::None;
    if (name == "minimal")
        return OptLevel::Minimal;
    if (name == "aggressive")
        return OptLevel::Aggressive;
    throw std::runtime_error("Unknown optimization level '" + name + "' (expected none, minimal or aggressive)");
}

struct Options
{
    std::vector<fs::path> inputs;
    std::vector<fs::path> link_inputs;
    std::vector<std::string> library_paths;
    std::vector<std::string> libraries;
    std::set<std::string> flags;
    fs::path output;
    bool debug = false;
    OptLevel opt = OptLevel::None;
};

static void init_llvm(void)
{
    llvm::InitializeAllTargetInfos();
    llvm::InitializeAllTargets();
    llvm::InitializeAllTargetMCs();
    llvm::InitializeAllAsmParsers();
    llvm::InitializeAllAsmPrinters();
}

static void add_target_flags(std::set<std::string>& flags, const llvm::Triple& triple)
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

static llvm::CodeGenOptLevel code_gen_level(OptLevel level)
{
    switch (level)
    {
        case OptLevel::None:       return llvm::CodeGenOptLevel::None;
        case OptLevel::Minimal:    return llvm::CodeGenOptLevel::Default;
        case OptLevel::Aggressive: return llvm::CodeGenOptLevel::Aggressive;
    }
    return llvm::CodeGenOptLevel::None;
}

static llvm::TargetMachine* make_target_machine(OptLevel level = OptLevel::None)
{
    std::string triple = llvm::sys::getDefaultTargetTriple();
    std::string error;
    const llvm::Target* target = llvm::TargetRegistry::lookupTarget(llvm::Triple(triple), error);
    if (!target)
        throw std::runtime_error("Target lookup failed: " + error);

    llvm::TargetOptions opt;
    opt.UseInitArray = true;
    return target->createTargetMachine(
        llvm::Triple(triple), "generic", "", opt,
        llvm::Reloc::PIC_, llvm::CodeModel::Small, code_gen_level(level));
}

using ModuleMap = std::map<std::string, std::unique_ptr<ModuleAST>>;

using SourceList = std::vector<std::pair<std::string, fs::path>>;

static std::string unit_key(const fs::path& file, const fs::path& base)
{
    auto rel = fs::relative(file, base).replace_extension("").generic_string();
    std::replace(rel.begin(), rel.end(), '/', '.');
    return rel;
}

static void collect_dir(const fs::path& dir, const fs::path& base, SourceList& out)
{
    std::vector<fs::path> found;
    for (const auto& entry : fs::recursive_directory_iterator(dir))
        if (entry.is_regular_file() && entry.path().extension() == ".floof")
            found.push_back(entry.path());
    std::sort(found.begin(), found.end());
    for (const auto& path : found)
        out.emplace_back(unit_key(path, base), path);
}

static SourceList collect_inputs(const std::vector<fs::path>& inputs)
{
    SourceList out;
    for (const auto& input : inputs)
    {
        if (fs::is_directory(input))
            collect_dir(input, input, out);
        else if (fs::is_regular_file(input))
            out.emplace_back(input.stem().string(), input);
        else
            throw std::runtime_error("No such file or directory: " + input.string());
    }
    return out;
}

static std::string read_file(const fs::path& path)
{
    std::ifstream file(path, std::ios::binary);
    std::stringstream buf;
    buf << file.rdbuf();
    return buf.str();
}

static std::string declared_module(const std::string& text)
{
    Lexer lexer(text);
    Token first = lexer.next();
    if (first.type != TokenType_Identifier || first.value != "module")
        return {};
    Token name = lexer.next();
    return name.type == TokenType_Identifier ? name.value : std::string();
}

static ModuleMap parse_source_files(SourceList& files, const SourceList& library, const AttributeFilter& filter)
{
    ModuleMap modules;

    {
        static const std::string builtin_name = BUILTIN_MODULE_NAME;
        Lexer lexer(BUILTIN_MODULE_SOURCE);
        Parser parser(lexer, builtin_name);
        modules.emplace(builtin_name, parser.parse_module());
    }

    std::set<fs::path> seen;
    SourceList parsed;
    std::vector<std::string> wanted;

    auto parse = [&](const std::string& key, const fs::path& path, const std::string& text)
    {
        std::string name = key;
        for (int n = 2; modules.count(name); ++n)
            name = key + "~" + std::to_string(n);

        auto slot = modules.emplace(name, nullptr).first;
        Lexer lexer(text);
        Parser parser(lexer, slot->first);
        slot->second = parser.parse_module();
        parsed.emplace_back(name, path);

        wanted.push_back(slot->second->scope->path);
        for (const auto& use : slot->second->usings)
            wanted.push_back(use->name);
    };

    for (const auto& use : modules.at(BUILTIN_MODULE_NAME)->usings)
        wanted.push_back(use->name);

    for (auto& [key, path] : files)
        if (seen.insert(fs::weakly_canonical(path)).second)
            parse(key, path, read_file(path));

    struct LibraryFile { std::string key; fs::path path; std::string text; };
    std::map<std::string, std::vector<LibraryFile>> by_module;
    for (const auto& [key, path] : library)
    {
        if (!seen.insert(fs::weakly_canonical(path)).second)
            continue;
        std::string text = read_file(path);
        std::string module = declared_module(text);
        by_module[module].push_back({key, path, std::move(text)});
    }

    std::set<std::string> loaded;
    while (!wanted.empty())
    {
        std::string module = std::move(wanted.back());
        wanted.pop_back();
        if (!loaded.insert(module).second)
            continue;
        auto it = by_module.find(module);
        if (it == by_module.end())
            continue;
        for (auto& file : it->second)
            parse(file.key, file.path, file.text);
    }

    if (auto it = by_module.find(""); it != by_module.end())
        for (auto& file : it->second)
            parse(file.key, file.path, file.text);

    files = std::move(parsed);

    ModuleResolver(modules, BUILTIN_MODULE_NAME).resolve_all();
    AttributeResolver(modules, BUILTIN_MODULE_NAME).resolve_all();
    for (auto& [name, module] : modules)
        filter.filter_module(*module);
    ModuleResolver::check_duplicates(modules);

    return modules;
}

static std::set<std::string> collect_required_libraries(const ModuleMap& modules, const std::vector<std::string>& used)
{
    std::set<std::string> libs;

    for (const auto& name : used)
        for (const auto& req : modules.at(name)->requires_)
            libs.insert(req->library);

    return libs;
}

struct ModuleOutput
{
    std::set<std::string> used;
    std::set<uint64_t> reflected;
};

static void optimize_module(llvm::Module& mod, llvm::TargetMachine& tm, OptLevel level)
{
    if (level == OptLevel::None)
        return;

    llvm::LoopAnalysisManager lam;
    llvm::FunctionAnalysisManager fam;
    llvm::CGSCCAnalysisManager cgam;
    llvm::ModuleAnalysisManager mam;

    llvm::PassBuilder pb(&tm);
    pb.registerModuleAnalyses(mam);
    pb.registerCGSCCAnalyses(cgam);
    pb.registerFunctionAnalyses(fam);
    pb.registerLoopAnalyses(lam);
    pb.crossRegisterProxies(lam, fam, cgam, mam);

    auto ol = level == OptLevel::Aggressive ? llvm::OptimizationLevel::O3 : llvm::OptimizationLevel::O2;
    pb.buildPerModuleDefaultPipeline(ol).run(mod, mam);
}

static void emit_object(llvm::Module& mod, llvm::TargetMachine& tm, const fs::path& obj)
{
    std::error_code ec;
    llvm::raw_fd_ostream dest(obj.string(), ec, llvm::sys::fs::OF_None);
    if (ec)
        throw std::runtime_error("Could not open file: " + ec.message());
    llvm::legacy::PassManager pm;
    if (tm.addPassesToEmitFile(pm, dest, nullptr, llvm::CodeGenFileType::ObjectFile))
        throw std::runtime_error("TargetMachine can't emit object file");
    pm.run(mod);
    dest.flush();
}

static ModuleOutput compile_module(
    const std::string& name,
    const ModuleAST& ast,
    const ModuleMap& all_modules,
    const fs::path& obj,
    const llvm::TargetMachine& base_tm,
    OptLevel level
)
{
    llvm::LLVMContext ctx;

    std::unique_ptr<llvm::TargetMachine> tm(
        base_tm.getTarget().createTargetMachine(
            base_tm.getTargetTriple(), base_tm.getTargetCPU(),
            base_tm.getTargetFeatureString(), base_tm.Options,
            base_tm.getRelocationModel(), base_tm.getCodeModel(), base_tm.getOptLevel()));

    CodeGenerator cg(ctx,
        const_cast<ModuleAST&>(ast), name,
        const_cast<ModuleMap&>(all_modules),
        tm->getTargetTriple(), tm->createDataLayout());

    ModuleOutput out{cg.used_modules(), cg.reflected_types()};
    auto mod = cg.get_module();
    optimize_module(*mod, *tm, level);
    emit_object(*mod, *tm, obj);
    return out;
}

struct CompileTask
{
    std::string name;
    fs::path obj;
};

static std::set<std::string> compile_all(
    const std::vector<CompileTask>& tasks,
    const ModuleMap& modules,
    llvm::TargetMachine* base_tm,
    OptLevel level,
    std::set<uint64_t>& reflected
)
{
    std::set<std::string> used;
    if (tasks.empty())
        return used;
    const size_t thread_count = std::max<size_t>(1, std::min<size_t>(std::thread::hardware_concurrency(), tasks.size()));

    std::atomic<size_t> next{0};
    std::mutex print_mx, error_mx;
    std::exception_ptr first_err;

    auto worker = [&]()
    {
        while (true)
        {
            size_t i = next.fetch_add(1, std::memory_order_relaxed);
            if (i >= tasks.size())
                break;

            const auto& task = tasks[i];
            auto t0 = Clock::now();
            try
            {
                auto out = compile_module(task.name, *modules.at(task.name), modules, task.obj, *base_tm, level);
                std::lock_guard lk(error_mx);
                used.insert(out.used.begin(), out.used.end());
                reflected.insert(out.reflected.begin(), out.reflected.end());
            }
            catch (...) { std::lock_guard lk(error_mx); if (!first_err) first_err = std::current_exception(); }
            double elapsed = Seconds(Clock::now() - t0).count();

            if (task.name == BUILTIN_MODULE_NAME)
                continue;

            std::lock_guard lk(print_mx);
            step("Compiled " + std::string(C::CYAN) + task.name + ".floof" +
                 C::RESET + C::DIM + " (" + fmt_seconds(elapsed) + ")" + C::RESET);
        }
    };

    std::vector<std::thread> threads;
    for (size_t i = 0; i < thread_count; ++i)
        threads.emplace_back(worker);
    for (auto& t : threads)
        t.join();

    if (first_err)
        std::rethrow_exception(first_err);
    return used;
}

static std::vector<CompileTask> compile_reachable(
    const std::vector<std::string>& roots,
    const ModuleMap& modules,
    std::set<uint64_t>& reflected,
    const fs::path& obj_dir,
    llvm::TargetMachine* tm,
    OptLevel level
)
{
    auto t0 = Clock::now();
    std::vector<CompileTask> all;
    std::set<std::string> scheduled;
    std::vector<std::string> wave = roots;

    while (!wave.empty())
    {
        std::vector<CompileTask> tasks;
        for (const auto& name : wave)
            if (scheduled.insert(name).second)
                tasks.push_back({name, obj_dir / (name + ".o")});

        auto used = compile_all(tasks, modules, tm, level, reflected);
        all.insert(all.end(), tasks.begin(), tasks.end());

        wave.clear();
        for (const auto& name : used)
            if (!scheduled.count(name) && modules.count(name))
                wave.push_back(name);
    }

    const size_t user_module_count = std::count_if(all.begin(), all.end(),
        [](const CompileTask& t) { return t.name != BUILTIN_MODULE_NAME; });
    step(std::string("Compiled ") + C::BGREEN + std::to_string(user_module_count) + C::RESET + " module(s)" +
         C::DIM + " (" + fmt_seconds(Seconds(Clock::now() - t0).count()) + ")" + C::RESET);
    return all;
}

static void link(
    const std::vector<fs::path>& objects,
    const Options& opt,
    const std::set<std::string>& required_libraries,
    const llvm::Triple& triple
)
{
    linker::Job job;
    job.triple = triple;
    job.output = opt.output;
    job.debug = opt.debug;
    job.runtime_dir = stdlib::root() / "build" / "runtime";
    job.inputs = objects;
    job.inputs.insert(job.inputs.end(), opt.link_inputs.begin(), opt.link_inputs.end());
    job.library_paths = opt.library_paths;
    if (fs::path third_party = stdlib::root() / "build" / "third_party"; fs::is_directory(third_party))
        job.library_paths.push_back(third_party.string());
    job.libraries.assign(required_libraries.begin(), required_libraries.end());
    job.libraries.insert(job.libraries.end(), opt.libraries.begin(), opt.libraries.end());

    std::cout << C::DIM << "  └─ " << C::RESET << "Linking..." << std::flush;
    auto t0 = Clock::now();
    std::string warnings;
    try { warnings = linker::link(job); }
    catch (...) { std::cout << "\n"; throw; }
    double elapsed = Seconds(Clock::now() - t0).count();

    std::cout << C::DIM << " (" << fmt_seconds(elapsed) << ")" << C::RESET << "\n";
    if (!warnings.empty())
        std::cout << C::BYELLOW << warnings << C::RESET << "\n";
}

static fs::path make_temp_dir(void)
{
    std::random_device rd;
    for (int attempt = 0; attempt < 16; ++attempt)
    {
        fs::path dir = fs::temp_directory_path() / ("floof-" + std::to_string(rd()));
        if (fs::create_directory(dir))
            return dir;
    }
    throw std::runtime_error("Could not create a temporary directory");
}

struct TempDir
{
    fs::path path = make_temp_dir();
    ~TempDir() { std::error_code ec; fs::remove_all(path, ec); }
};

static void compile(Options opt)
{
    if (opt.output.empty())
    {
        fs::path first = fs::absolute(opt.inputs.front()).lexically_normal();
        if (!first.has_filename())
            first = first.parent_path();
        opt.output = fs::is_directory(first) ? first.filename() : first.stem();
#ifdef _WIN32
        opt.output += ".exe";
#endif
    }

    std::cout << C::BCYAN << "Building " << C::BOLD << opt.output.string() << C::RESET << "...\n\n";
    auto t0 = Clock::now();

    if (opt.debug)
        opt.flags.insert("DEBUG");
    auto tm = std::unique_ptr<llvm::TargetMachine>(make_target_machine(opt.opt));
    add_target_flags(opt.flags, tm->getTargetTriple());

    if (stdlib::root().empty())
        throw std::runtime_error("Could not find the standard library: put lib/ next to the floof executable or set FLOOF_HOME");

    SourceList files = collect_inputs(opt.inputs);
    const size_t user_count = files.size();
    if (user_count == 0)
        throw std::runtime_error("No .floof source files found");
    SourceList library;
    for (const auto& lib : stdlib::libraries())
        collect_dir(stdlib::root() / lib.name, stdlib::root(), library);

    std::set<fs::path> user_paths;
    for (size_t i = 0; i < user_count; ++i)
        user_paths.insert(fs::weakly_canonical(files[i].second));

    auto modules = parse_source_files(files, library, AttributeFilter(opt.flags));

    std::vector<std::string> entry = {BUILTIN_MODULE_NAME};
    for (const auto& [name, path] : files)
        if (user_paths.count(fs::weakly_canonical(path)))
            entry.push_back(name);

    TempDir obj_dir;
    std::set<uint64_t> reflected;
    auto tasks = compile_reachable(entry, modules, reflected, obj_dir.path, tm.get(), opt.opt);

    std::vector<fs::path> objects;
    std::vector<std::string> used;
    for (const auto& t : tasks)
    {
        objects.push_back(t.obj);
        used.push_back(t.name);
    }
    {
        llvm::LLVMContext ctx;
        auto registry = CodeGenerator::build_type_registry(ctx, reflected, tm->getTargetTriple(), tm->createDataLayout());
        objects.push_back(obj_dir.path / "__floof_types.o");
        emit_object(*registry, *tm, objects.back());
    }
    if (!opt.output.parent_path().empty())
        fs::create_directories(opt.output.parent_path());
    link(objects, opt, collect_required_libraries(modules, used), tm->getTargetTriple());

    double total = Seconds(Clock::now() - t0).count();
    std::cout << "\n" << C::BGREEN << "✓ " << C::BOLD << "Build completed successfully! " << C::DIM << '(' << fmt_seconds(total) << ")\n\n" << C::RESET;
}

static void print_usage(std::ostream& out)
{
    out << C::BOLD << "Usage: " << C::RESET << "floof [options] <file.floof | dir>...\n"
        << "       floof lsp\n\n"
        << C::BOLD << "Inputs:\n" << C::RESET
        << "  file.floof      Compile this file\n"
        << "  dir             Compile every .floof file under dir\n"
        << "  file.o, .a, ... Any other file is passed to the linker\n\n"
        << C::BOLD << "Options:\n" << C::RESET
        << C::CYAN << "  -o <file>" << C::RESET << "       Output executable (default: name of the first input)\n"
        << C::CYAN << "  -D <flag>" << C::RESET << "       Define a @feat flag\n"
        << C::CYAN << "  -L <dir>" << C::RESET  << "        Add a library search path\n"
        << C::CYAN << "  -l <lib>" << C::RESET  << "        Link a library\n"
        << C::CYAN << "  -g" << C::RESET        << "              Debug build (also defines DEBUG)\n"
        << C::CYAN << "  -O <level>" << C::RESET << "      Optimization: none (default), minimal or aggressive\n"
        << C::CYAN << "  -h, --help" << C::RESET << "      Show this help\n";
}

static Options parse_args(int argc, char** argv)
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

int main(int argc, char** argv)
{
    try
    {
        enable_console_features();

        if (argc >= 2 && std::string(argv[1]) == "lsp")
        {
            init_llvm();
            std::unique_ptr<llvm::TargetMachine> tm(make_target_machine());
            std::set<std::string> target_flags;
            add_target_flags(target_flags, tm->getTargetTriple());
            return lsp::Server(tm.get(), target_flags).run();
        }

        if (argc < 2 || std::string(argv[1]) == "-h" || std::string(argv[1]) == "--help")
        {
            print_usage(argc < 2 ? std::cerr : std::cout);
            return argc < 2 ? 1 : 0;
        }

        init_llvm();
        compile(parse_args(argc, argv));
    }
    catch (const std::exception& e)
    {
        std::cerr << C::RED << "✗ Error: " << C::RESET << e.what() << "\n";
        return 1;
    }

    return 0;
}