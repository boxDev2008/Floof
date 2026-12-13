#pragma once

#include "Parser.h"
#include "CodeGenerator.h"
#include "Diagnostic.h"
#include "Stdlib.h"
#include "Linker.h"
#include "Console.h"
#include "Target.h"
#include "CommandLine.h"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <map>
#include <set>
#include <thread>
#include <mutex>
#include <atomic>
#include <chrono>
#include <random>

namespace driver
{
    namespace fs = std::filesystem;

    class TempDir
    {
    public:
        TempDir(void) : m_path(create()) {}
        ~TempDir()
        {
            std::error_code ec;
            fs::remove_all(m_path, ec);
        }

        TempDir(const TempDir&) = delete;
        TempDir& operator=(const TempDir&) = delete;

        const fs::path& path(void) const { return m_path; }

    private:
        static fs::path create(void)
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

        fs::path m_path;
    };

    class Driver
    {
    public:
        explicit Driver(cli::Options options) : m_options(std::move(options)) {}

        int run(void)
        {
            try
            {
                build();
                return 0;
            }
            catch (const diag::Error& e)
            {
                std::cout.flush();
                std::cerr << "\n" << diag::render(e, m_sources, console::stderr_has_color()) << "\n";
                return 1;
            }
        }

    private:
        using Clock = std::chrono::steady_clock;
        using Seconds = std::chrono::duration<double>;
        using ModuleMap = std::map<std::string, std::unique_ptr<ModuleAST>>;
        using SourceList = std::vector<std::pair<std::string, fs::path>>;

        struct LibraryFile
        {
            std::string key;
            fs::path path;
            std::string text;
        };

        struct CompileTask
        {
            std::string name;
            fs::path obj;
        };

        struct ModuleOutput
        {
            std::set<std::string> used;
            std::set<uint64_t> reflected;
        };

        void build(void)
        {
            resolve_output_path();

            std::cout << console::BCYAN << "Building " << console::BOLD << m_options.output.string() << console::RESET << "...\n\n";
            auto t0 = Clock::now();

            if (m_options.debug)
                m_options.flags.insert("DEBUG");
            m_machine = target::make_machine(m_options.opt);
            target::add_flags(m_options.flags, m_machine->getTargetTriple());

            if (stdlib::root().empty())
                throw std::runtime_error("Could not find the standard library: put lib/ next to the floof executable or set FLOOF_HOME");

            SourceList files = collect_inputs(m_options.inputs);
            const size_t user_count = files.size();
            if (user_count == 0)
                throw std::runtime_error("No .floof source files found");
            SourceList library;
            for (const auto& lib : stdlib::libraries())
                collect_dir(stdlib::root() / lib.name, stdlib::root(), library);

            std::set<fs::path> user_paths;
            for (size_t i = 0; i < user_count; ++i)
                user_paths.insert(fs::weakly_canonical(files[i].second));

            parse_sources(files, library);

            std::vector<std::string> entry = {BUILTIN_MODULE_NAME};
            for (const auto& [name, path] : files)
                if (user_paths.count(fs::weakly_canonical(path)))
                    entry.push_back(name);

            TempDir obj_dir;
            auto tasks = compile_reachable(entry, obj_dir.path());

            std::vector<fs::path> objects;
            std::vector<std::string> used;
            for (const auto& t : tasks)
            {
                objects.push_back(t.obj);
                used.push_back(t.name);
            }
            objects.push_back(emit_type_registry(obj_dir.path()));

            if (!m_options.output.parent_path().empty())
                fs::create_directories(m_options.output.parent_path());
            link(objects, required_libraries(used));

            double total = Seconds(Clock::now() - t0).count();
            std::cout << "\n" << console::BGREEN << "✓ " << console::BOLD << "Build completed successfully! "
                      << console::DIM << '(' << console::seconds(total) << ")\n\n" << console::RESET;
        }

        void resolve_output_path(void)
        {
            if (!m_options.output.empty())
                return;
            fs::path first = fs::absolute(m_options.inputs.front()).lexically_normal();
            if (!first.has_filename())
                first = first.parent_path();
            m_options.output = fs::is_directory(first) ? first.filename() : first.stem();
#ifdef _WIN32
            m_options.output += ".exe";
#endif
        }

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

        static std::string display_path(const fs::path& path)
        {
            std::error_code ec;
            fs::path rel = fs::relative(path, fs::current_path(ec), ec);
            if (!ec && !rel.empty() && rel.native()[0] != '.')
                return rel.generic_string();
            return path.generic_string();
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

        void parse_unit(const std::string& name, const std::string& display, const std::string& text)
        {
            auto slot = m_modules.emplace(name, nullptr).first;
            m_sources.add(name, display, text);
            Lexer lexer(text);
            Parser parser(lexer, slot->first);
            slot->second = parser.parse_module();
        }

        void parse_sources(SourceList& files, const SourceList& library)
        {
            parse_unit(BUILTIN_MODULE_NAME, "<builtin>", BUILTIN_MODULE_SOURCE);

            std::set<fs::path> seen;
            SourceList parsed;
            std::vector<std::string> wanted;

            auto parse = [&](const std::string& key, const fs::path& path, const std::string& text)
            {
                std::string name = key;
                for (int n = 2; m_modules.count(name); ++n)
                    name = key + "~" + std::to_string(n);

                parse_unit(name, display_path(path), text);
                parsed.emplace_back(name, path);

                const ModuleAST& ast = *m_modules.at(name);
                wanted.push_back(ast.scope->path);
                for (const auto& use : ast.usings)
                    wanted.push_back(use->name);
            };

            for (const auto& use : m_modules.at(BUILTIN_MODULE_NAME)->usings)
                wanted.push_back(use->name);

            for (auto& [key, path] : files)
                if (seen.insert(fs::weakly_canonical(path)).second)
                    parse(key, path, read_file(path));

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

            std::set<std::string> available;
            for (const auto& [module, module_files] : by_module)
                if (!module.empty())
                    available.insert(module);

            ModuleResolver(m_modules, BUILTIN_MODULE_NAME, std::move(available)).resolve_all();
            AttributeResolver(m_modules, BUILTIN_MODULE_NAME).resolve_all();
            AttributeFilter filter(m_options.flags);
            for (auto& [name, module] : m_modules)
                filter.filter_module(*module);
            ModuleResolver::check_duplicates(m_modules);
        }

        std::set<std::string> required_libraries(const std::vector<std::string>& used) const
        {
            std::set<std::string> libs;
            for (const auto& name : used)
                for (const auto& req : m_modules.at(name)->requires_)
                    libs.insert(req->library);
            return libs;
        }

        ModuleOutput compile_module(const std::string& name, const fs::path& obj) const
        {
            llvm::LLVMContext ctx;
            auto machine = target::clone_machine(*m_machine);

            CodeGenerator cg(
                ctx,
                *m_modules.at(name), name,
                const_cast<ModuleMap&>(m_modules),
                machine->getTargetTriple(), machine->createDataLayout());

            ModuleOutput out{cg.used_modules(), cg.reflected_types()};
            auto mod = cg.get_module();
            target::optimize(*mod, *machine, m_options.opt);
            target::emit_object(*mod, *machine, obj);
            return out;
        }

        std::set<std::string> compile_all(const std::vector<CompileTask>& tasks)
        {
            std::set<std::string> used;
            if (tasks.empty())
                return used;
            const size_t thread_count = std::max<size_t>(1, std::min<size_t>(std::thread::hardware_concurrency(), tasks.size()));

            std::atomic<size_t> next{0};
            std::mutex print_mx, result_mx;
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
                        auto out = compile_module(task.name, task.obj);
                        std::lock_guard lk(result_mx);
                        used.insert(out.used.begin(), out.used.end());
                        m_reflected.insert(out.reflected.begin(), out.reflected.end());
                    }
                    catch (...)
                    {
                        std::lock_guard lk(result_mx);
                        if (!first_err)
                            first_err = std::current_exception();
                    }
                    double elapsed = Seconds(Clock::now() - t0).count();

                    if (task.name == BUILTIN_MODULE_NAME)
                        continue;

                    std::lock_guard lk(print_mx);
                    console::step("Compiled " + std::string(console::CYAN) + task.name + ".floof" +
                                  console::RESET + console::DIM + " (" + console::seconds(elapsed) + ")" + console::RESET);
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

        std::vector<CompileTask> compile_reachable(const std::vector<std::string>& roots, const fs::path& obj_dir)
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

                auto used = compile_all(tasks);
                all.insert(all.end(), tasks.begin(), tasks.end());

                wave.clear();
                for (const auto& name : used)
                    if (!scheduled.count(name) && m_modules.count(name))
                        wave.push_back(name);
            }

            const size_t user_module_count = std::count_if(all.begin(), all.end(),
                [](const CompileTask& t) { return t.name != BUILTIN_MODULE_NAME; });
            console::step(std::string("Compiled ") + console::BGREEN + std::to_string(user_module_count) + console::RESET +
                          " module(s)" + console::DIM + " (" + console::seconds(Seconds(Clock::now() - t0).count()) + ")" +
                          console::RESET);
            return all;
        }

        fs::path emit_type_registry(const fs::path& obj_dir)
        {
            llvm::LLVMContext ctx;
            auto registry = CodeGenerator::build_type_registry(
                ctx, m_reflected, m_machine->getTargetTriple(), m_machine->createDataLayout());
            fs::path obj = obj_dir / "__floof_types.o";
            target::emit_object(*registry, *m_machine, obj);
            return obj;
        }

        void link(const std::vector<fs::path>& objects, const std::set<std::string>& required)
        {
            linker::Job job;
            job.triple = m_machine->getTargetTriple();
            job.output = m_options.output;
            job.debug = m_options.debug;
            job.runtime_dir = stdlib::root() / "build" / "runtime";
            job.inputs = objects;
            job.inputs.insert(job.inputs.end(), m_options.link_inputs.begin(), m_options.link_inputs.end());
            job.library_paths = m_options.library_paths;
            if (fs::path third_party = stdlib::root() / "build" / "third_party"; fs::is_directory(third_party))
                job.library_paths.push_back(third_party.string());
            job.libraries.assign(required.begin(), required.end());
            job.libraries.insert(job.libraries.end(), m_options.libraries.begin(), m_options.libraries.end());

            std::cout << console::DIM << "  └─ " << console::RESET << "Linking..." << std::flush;
            auto t0 = Clock::now();
            std::string warnings;
            try
            {
                warnings = linker::link(job);
            }
            catch (...)
            {
                std::cout << "\n";
                throw;
            }
            double elapsed = Seconds(Clock::now() - t0).count();

            std::cout << console::DIM << " (" << console::seconds(elapsed) << ")" << console::RESET << "\n";
            if (!warnings.empty())
                std::cout << console::BYELLOW << warnings << console::RESET << "\n";
        }

        cli::Options m_options;
        diag::SourceMap m_sources;
        std::unique_ptr<llvm::TargetMachine> m_machine;
        ModuleMap m_modules;
        std::set<uint64_t> m_reflected;
    };
}
