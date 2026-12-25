namespace driver
{
    namespace fs = std::filesystem;

    class TemporaryDirectory
    {
    public:
        TemporaryDirectory(void) : m_path(create()) {}
        ~TemporaryDirectory()
        {
            std::error_code error_code;
            fs::remove_all(m_path, error_code);
        }

        TemporaryDirectory(const TemporaryDirectory&) = delete;
        TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;

        const fs::path& path(void) const { return m_path; }

    private:
        static constexpr int MAX_CREATE_ATTEMPTS = 16;

        static fs::path create(void)
        {
            std::random_device random_device;

            for (int attempt = 0; attempt < MAX_CREATE_ATTEMPTS; attempt++)
            {
                fs::path directory = fs::temp_directory_path() / ("floof-" + std::to_string(random_device()));
                if (fs::create_directory(directory))
                    return directory;
            }

            throw std::runtime_error("Could not create a temporary directory");
        }

        fs::path m_path;
    };

    constexpr const char* DEFAULT_ENTRY_POINT = "main";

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
            catch (const diag::Error& error)
            {
                std::cout.flush();
                std::cerr << diag::render(error, m_sources, console::stderr_has_color()) << "\n";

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
            fs::path object;
        };

        struct ModuleOutput
        {
            std::set<std::string> used;
            std::set<uint64_t> reflected;
        };

        void build(void)
        {
            const llvm::Triple triple = target::resolve_triple(m_options.target, m_options.arch);
            resolve_output_path(triple);

            std::cout << console::BCYAN << "Building " << console::BOLD << m_options.output.string() << console::RESET << "...\n\n";
            const auto start_time = Clock::now();

            prepare_target(triple);

            if (stdlib::root().empty())
                throw std::runtime_error(
                    "Could not find the standard library: put lib/ next to the floof executable or set FLOOF_HOME"
                );

            const SourceList inputs = collect_inputs(m_options.inputs);
            if (inputs.empty())
                throw std::runtime_error("No .floof source files found");

            const SourceList files = parse_sources(inputs, collect_library());
            const std::vector<std::string> roots = entry_modules(files, inputs);
            mark_entry_point(roots);

            TemporaryDirectory object_directory;
            const auto tasks = compile_reachable(roots, object_directory.path());
            std::vector<fs::path> objects;

            for (const auto& task : tasks)
                objects.push_back(task.object);

            objects.push_back(emit_type_registry(object_directory.path()));

            if (!m_options.output.parent_path().empty())
                fs::create_directories(m_options.output.parent_path());

            link(objects, required_libraries(tasks));

            std::cout << "\n" << console::BGREEN << "✓ " << console::BOLD << "Build completed successfully! "
                << console::DIM << '(' << console::seconds(seconds_since(start_time)) << ")\n\n" << console::RESET;
        }

        static double seconds_since(Clock::time_point start_time)
        {
            return Seconds(Clock::now() - start_time).count();
        }

        void prepare_target(const llvm::Triple& triple)
        {
            if (m_options.debug)
                m_options.flags.insert("DEBUG");

            m_machine = target::make_machine(m_options.optimization, triple, m_options.cpu);
            target::add_flags(m_options.flags, m_machine->getTargetTriple());
        }

        static SourceList collect_library(void)
        {
            SourceList library;

            for (const auto& name : stdlib::libraries())
                collect_directory(stdlib::root() / name.name, stdlib::root(), library);

            return library;
        }

        static std::vector<std::string> entry_modules(const SourceList& files, const SourceList& inputs)
        {
            std::set<fs::path> input_paths;

            for (const auto& [name, path] : inputs)
                input_paths.insert(fs::weakly_canonical(path));

            std::vector<std::string> entry = {BUILTIN_MODULE_NAME};

            for (const auto& [name, path] : files)
                if (input_paths.count(fs::weakly_canonical(path)))
                    entry.push_back(name);

            return entry;
        }

        void mark_entry_point(const std::vector<std::string>& modules)
        {
            if (m_options.entry_point.empty())
            {
                mark_default_entry_points();
                return;
            }

            const std::vector<ProcedureDeclaration*> matches = find_entry_points(modules);
            if (matches.empty())
                throw std::runtime_error(
                    "No function '" + m_options.entry_point + "' to use as the entry point in the input files"
                );

            if (matches.size() > 1)
                throw_ambiguous_entry_point(matches);

            ProcedureDeclaration* procedure = matches.front();
            if (procedure->is_extern || !procedure->generic_parameters.empty())
                throw diag::Error(
                    "'" + procedure->name + "' cannot be the entry point: it is " + (procedure->is_extern ? "extern" : "generic"),
                    *procedure, procedure->module_scope->path
                );

            procedure->is_entry_point = true;
        }

        void mark_default_entry_points(void)
        {
            for (auto& [name, module] : m_modules)
                for (auto& procedure : module->procedures)
                    if (procedure->name == DEFAULT_ENTRY_POINT && procedure->generic_parameters.empty())
                        procedure->is_entry_point = true;
        }

        std::vector<ProcedureDeclaration*> find_entry_points(const std::vector<std::string>& modules) const
        {
            std::vector<ProcedureDeclaration*> matches;

            for (const auto& name : modules)
            {
                if (name == BUILTIN_MODULE_NAME)
                    continue;

                for (const auto& procedure : m_modules.at(name)->procedures)
                {
                    const std::string qualified_name = qualify_name(procedure->module_scope, procedure->name);
                    if (procedure->name == m_options.entry_point || qualified_name == m_options.entry_point)
                        matches.push_back(procedure.get());
                }
            }

            return matches;
        }

        [[noreturn]] void throw_ambiguous_entry_point(const std::vector<ProcedureDeclaration*>& matches) const
        {
            const ProcedureDeclaration* first = matches.front();
            diag::Error error(
                "More than one function matches the entry point '" + m_options.entry_point + "'",
                *first, first->module_scope->path
            );

            std::set<std::string> names;

            for (const ProcedureDeclaration* procedure : matches)
                names.insert(qualify_name(procedure->module_scope, procedure->name));

            for (size_t i = 1; i < matches.size(); i++)
            {
                SourceLocation location = *matches[i];
                location.unit = &matches[i]->module_scope->path;
                error.with_note("also declared here", location);
            }

            if (names.size() > 1)
                error.with_help("include the module name, like '--entry " + *names.begin() + "'");
            else
                error.with_help("the entry point cannot be overloaded; rename the others");

            throw error;
        }

        void resolve_output_path(const llvm::Triple& triple)
        {
            if (m_options.output.empty())
            {
                fs::path first = fs::absolute(m_options.inputs.front()).lexically_normal();
                if (!first.has_filename())
                    first = first.parent_path();

                m_options.output = fs::is_directory(first) ? first.filename() : first.stem();
            }

            if (m_options.object_only && !m_options.output.has_extension())
                m_options.output += ".o";
            else if (triple.isOSWindows() && !m_options.output.has_extension())
                m_options.output += ".exe";
        }

        static std::string unit_key(const fs::path& file, const fs::path& base)
        {
            auto relative_path = fs::relative(file, base).replace_extension("").generic_string();
            std::replace(relative_path.begin(), relative_path.end(), '/', '.');

            return relative_path;
        }

        static void collect_directory(const fs::path& directory, const fs::path& base, SourceList& out)
        {
            std::vector<fs::path> found;

            for (const auto& entry : fs::recursive_directory_iterator(directory))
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
                    collect_directory(input, input, out);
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
            std::stringstream buffer;
            buffer << file.rdbuf();

            return buffer.str();
        }

        static std::string display_path(const fs::path& path)
        {
            std::error_code error_code;
            fs::path relative_path = fs::relative(path, fs::current_path(error_code), error_code);
            if (!error_code && !relative_path.empty() && relative_path.native()[0] != '.')
                return relative_path.generic_string();

            return path.generic_string();
        }

        void parse_unit(const std::string& name, const std::string& display, const std::string& text)
        {
            auto slot = m_modules.emplace(name, nullptr).first;
            m_sources.add(name, display, text);
            Lexer lexer(text);
            Parser parser(lexer, slot->first);
            slot->second = parser.parse_module();
        }

        struct ParseQueue
        {
            SourceList parsed;
            std::vector<std::string> wanted;
        };

        void request_imports(const std::string& name, ParseQueue& queue)
        {
            for (const auto& use : m_modules.at(name)->usings)
                queue.wanted.push_back(use->name);
        }

        void parse_file(const std::string& name, const fs::path& path, ParseQueue& queue)
        {
            if (m_modules.count(name))
            {
                auto same = std::find_if(queue.parsed.begin(), queue.parsed.end(),
                    [&](const auto& file) { return file.first == name; });

                const std::string other = same != queue.parsed.end() ? " and " + display_path(same->second) : "";
                throw std::runtime_error("Two files are the module '" + name + "': " + display_path(path) + other);
            }

            parse_unit(name, display_path(path), read_file(path));
            queue.parsed.emplace_back(name, path);
            request_imports(name, queue);
        }

        void parse_wanted_modules(const std::map<std::string, fs::path>& available, ParseQueue& queue)
        {
            std::set<std::string> loaded;

            while (!queue.wanted.empty())
            {
                const std::string module = std::move(queue.wanted.back());
                queue.wanted.pop_back();

                if (!loaded.insert(module).second || m_modules.count(module))
                    continue;

                if (auto found = available.find(module); found != available.end())
                    parse_file(found->first, found->second, queue);
            }
        }

        void resolve_modules(const std::map<std::string, fs::path>& available)
        {
            std::set<std::string> names;

            for (const auto& [module, path] : available)
                names.insert(module);

            ModuleResolver(m_modules, BUILTIN_MODULE_NAME, std::move(names)).resolve_all();
            AttributeResolver(m_modules, BUILTIN_MODULE_NAME).resolve_all();
            AttributeFilter filter(m_options.flags);

            for (auto& [name, module] : m_modules)
                filter.filter_module(*module);

            ModuleResolver::check_duplicates(m_modules);
        }

        SourceList parse_sources(const SourceList& inputs, const SourceList& library)
        {
            ParseQueue queue;
            parse_unit(BUILTIN_MODULE_NAME, "<builtin>", BUILTIN_MODULE_SOURCE);
            request_imports(BUILTIN_MODULE_NAME, queue);

            std::set<fs::path> seen;

            for (const auto& [name, path] : inputs)
                if (seen.insert(fs::weakly_canonical(path)).second)
                    parse_file(name, path, queue);

            std::map<std::string, fs::path> available;

            for (const auto& [name, path] : library)
                if (seen.insert(fs::weakly_canonical(path)).second)
                    available.emplace(name, path);

            parse_wanted_modules(available, queue);
            resolve_modules(available);

            return std::move(queue.parsed);
        }

        std::set<std::string> required_libraries(const std::vector<CompileTask>& tasks) const
        {
            std::set<std::string> libraries;

            for (const auto& task : tasks)
                for (const auto& request : m_modules.at(task.name)->requirements)
                    libraries.insert(request->library);

            return libraries;
        }

        ModuleOutput compile_module(
            const std::string& name,
            const fs::path& object,
            const DeclarationIndex& index
        ) const
        {
            llvm::LLVMContext context;
            auto machine = target::clone_machine(*m_machine);

            CodeGenerator generator(
                context,
                *m_modules.at(name), name,
                index,
                machine->getTargetTriple(), machine->createDataLayout());

            ModuleOutput out{generator.used_modules(), generator.reflected_types()};
            auto module = generator.get_module();

            if (m_options.optimization == target::OptimizationLevel::None)
                target::emit_object(*module, *machine, object);
            else
                target::emit_link_time_bitcode(*module, *machine, m_options.optimization, object);

            return out;
        }

        struct CompileBatch
        {
            const std::vector<CompileTask>& tasks;
            const DeclarationIndex& index;
            std::atomic<size_t> next{0};
            std::mutex print_mutex;
            std::mutex result_mutex;
            std::set<std::string> used;
            std::exception_ptr first_error;
        };

        void run_task(const CompileTask& task, CompileBatch& batch)
        {
            try
            {
                const ModuleOutput output = compile_module(task.name, task.object, batch.index);
                std::lock_guard lock(batch.result_mutex);
                batch.used.insert(output.used.begin(), output.used.end());
                m_reflected.insert(output.reflected.begin(), output.reflected.end());
            }
            catch (...)
            {
                std::lock_guard lock(batch.result_mutex);

                if (!batch.first_error)
                    batch.first_error = std::current_exception();
            }
        }

        void run_batch_worker(CompileBatch& batch)
        {
            while (true)
            {
                const size_t index = batch.next.fetch_add(1, std::memory_order_relaxed);
                if (index >= batch.tasks.size())
                    return;

                const CompileTask& task = batch.tasks[index];
                const auto start_time = Clock::now();
                run_task(task, batch);
                const std::string elapsed = console::seconds(seconds_since(start_time));

                if (task.name == BUILTIN_MODULE_NAME)
                    continue;

                std::lock_guard lock(batch.print_mutex);
                console::step(
                    "Compiled " + std::string(console::CYAN) + task.name + ".floof" + console::RESET +
                    console::DIM + " (" + elapsed + ")" + console::RESET
                );
            }
        }

        std::set<std::string> compile_all(const std::vector<CompileTask>& tasks, const DeclarationIndex& index)
        {
            CompileBatch batch{tasks, index};

            if (tasks.empty())
                return {};

            const size_t core_count = std::max<size_t>(1, std::thread::hardware_concurrency());
            std::vector<std::thread> threads;

            for (size_t i = 0; i < std::min(core_count, tasks.size()); i++)
                threads.emplace_back([&] { run_batch_worker(batch); });

            for (auto& thread : threads)
                thread.join();

            if (batch.first_error)
                std::rethrow_exception(batch.first_error);

            return std::move(batch.used);
        }

        std::vector<CompileTask> compile_reachable(const std::vector<std::string>& roots, const fs::path& object_directory)
        {
            auto start_time = Clock::now();
            const DeclarationIndex index(m_modules);
            std::vector<CompileTask> all;
            std::set<std::string> scheduled;
            std::vector<std::string> wave = roots;

            while (!wave.empty())
            {
                std::vector<CompileTask> tasks;

                for (const auto& name : wave)
                    if (scheduled.insert(name).second)
                        tasks.push_back({name, object_directory / (name + ".o")});

                auto used = compile_all(tasks, index);
                all.insert(all.end(), tasks.begin(), tasks.end());

                wave.clear();

                for (const auto& name : used)
                    if (!scheduled.count(name) && m_modules.count(name))
                        wave.push_back(name);
            }

            const size_t user_module_count = std::count_if(all.begin(), all.end(),
                [](const CompileTask& task) { return task.name != BUILTIN_MODULE_NAME; });

            console::step(
                std::string("Compiled ") + console::BGREEN + std::to_string(user_module_count) + console::RESET + " module(s)" +
                console::DIM + " (" + console::seconds(Seconds(Clock::now() - start_time).count()) + ")" + console::RESET
            );

            return all;
        }

        fs::path emit_type_registry(const fs::path& object_directory)
        {
            llvm::LLVMContext context;
            auto registry = CodeGenerator::build_type_registry(
                context, m_reflected, m_machine->getTargetTriple(), m_machine->createDataLayout());

            fs::path object = object_directory / "__floof_types.o";
            target::emit_object(*registry, *m_machine, object);

            return object;
        }

        linker::Job make_link_job(const std::vector<fs::path>& objects, const std::set<std::string>& required) const
        {
            linker::Job job;
            job.triple = m_machine->getTargetTriple();
            job.output = m_options.output;
            job.debug = m_options.debug;
            job.object_only = m_options.object_only;
            job.optimization = m_options.optimization;
            job.cpu_features = m_machine->getTargetFeatureString().str();
            job.platform_directory = stdlib::root() / "build" / target::platform_name(job.triple);

            job.inputs = objects;
            job.inputs.insert(job.inputs.end(), m_options.link_inputs.begin(), m_options.link_inputs.end());

            job.library_paths = m_options.library_paths;
            if (fs::path third_party = job.platform_directory / "third_party"; fs::is_directory(third_party))
                job.library_paths.push_back(third_party.string());

            job.libraries.assign(required.begin(), required.end());
            job.libraries.insert(job.libraries.end(), m_options.libraries.begin(), m_options.libraries.end());

            return job;
        }

        void link(const std::vector<fs::path>& objects, const std::set<std::string>& required)
        {
            const linker::Job job = make_link_job(objects, required);
            std::cout << console::DIM << "  └─ " << console::RESET << "Linking..." << std::flush;
            const auto start_time = Clock::now();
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

            std::cout << console::DIM << " (" << console::seconds(seconds_since(start_time)) << ")" << console::RESET << "\n";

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
