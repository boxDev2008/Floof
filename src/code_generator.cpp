using namespace llvm;

class DeclarationIndex
{
public:
    using ModuleMap = std::map<std::string, std::unique_ptr<ModuleAST>>;

    enum class Kind { Struct, Enum, Alias, Global, Procedure };

    struct Entry
    {
        const std::string* key;
        const std::string* unit;
        const ASTNode* declaration;
        const std::string* module;
        Kind kind;
        bool is_pub;
    };

    explicit DeclarationIndex(const ModuleMap& modules)
    {
        for (const auto& [name, module] : modules)
        {
            add_all(name, module->structs, Kind::Struct);
            add_all(name, module->enums, Kind::Enum);
            add_all(name, module->aliases, Kind::Alias);
            add_all(name, module->globals, Kind::Global);
            add_all(name, module->procedures, Kind::Procedure);
        }
    }

    const std::vector<Entry>& find(std::string_view key) const
    {
        static const std::vector<Entry> no_entries;

        auto found = m_entries.find(key);
        return found == m_entries.end() ? no_entries : found->second;
    }

    const NameMap<std::vector<Entry>>& entries(void) const { return m_entries; }

private:
    template <typename Declarations>
    void add_all(const std::string& unit, const Declarations& declarations, Kind kind)
    {
        for (const auto& declaration : declarations)
        {
            const ModuleScope* scope = declaration->module_scope;
            auto slot = m_entries.try_emplace(qualify_name(scope, declaration->name)).first;
            slot->second.push_back({&slot->first, &unit, declaration.get(), &scope->path, kind, declaration->is_pub});
        }
    }

    NameMap<std::vector<Entry>> m_entries;
};

class CodeGenerator
{
    static constexpr AtomicOrdering ATOMIC_ORDERING = AtomicOrdering::SequentiallyConsistent;
    static constexpr size_t MAX_LISTED_FIELDS = 8;

    struct FunctionInfo;
    struct FunctionState;
    struct TypeInfo
    {
        Type* llvm_type;
        Type* pointee_type;
        bool is_unsigned;
        bool is_const;
        bool base_const = false;
        bool is_volatile = false;
        PointerLevels pointer_const;
        PointerLevels pointee_volatile;

        std::shared_ptr<FunctionInfo> function_info;
        std::string enum_name;
        std::optional<int64_t> generic_value;

        TypeInfo() : llvm_type(nullptr), is_unsigned(false), is_const(false), pointee_type(nullptr) {}
        TypeInfo(
            Type* type,
            bool unsigned_type,
            bool const_type = false,
            Type* pointee = nullptr,
            std::shared_ptr<FunctionInfo> function = nullptr,
            PointerLevels pointer_const = {}
        )
            : llvm_type(type),
                is_unsigned(unsigned_type),
                is_const(const_type),
                pointee_type(pointee),
                function_info(function),
                pointer_const(pointer_const)
        {
        }

        bool operator==(const TypeInfo& other) const
        {
            return llvm_type == other.llvm_type &&
                is_unsigned == other.is_unsigned &&
                is_const == other.is_const &&
                pointee_type == other.pointee_type &&
                pointer_const == other.pointer_const &&
                generic_value == other.generic_value;
        }

        bool operator!=(const TypeInfo& other) const
        {
            return !(*this == other);
        }

        bool copies_into(const TypeInfo& target) const
        {
            if (llvm_type != target.llvm_type ||
                is_unsigned != target.is_unsigned ||
                pointee_type != target.pointee_type ||
                pointer_const != target.pointer_const)
                return false;

            return !pointee_type || !base_const || target.base_const;
        }
    };

    struct TypedValue
    {
        Value* value;
        TypeInfo type;

        TypedValue() = default;
        TypedValue(Value* typed_value, const TypeInfo& value_type) : value(typed_value), type(value_type) {}
    };

    struct Variable
    {
        TypeInfo type;
        Value* storage;
        bool is_const;
        bool by_pointer = false;
        GlobalVariable* shared_address = nullptr;
        SourceLocation declaration;

        Variable() = default;
        Variable(const TypeInfo& variable_type, Value* variable_storage, bool const_variable)
            : type(variable_type), storage(variable_storage), is_const(const_variable)
        {
        }
    };

    struct StructInfo
    {
        StructType* type;
        NameMap<unsigned> field_indices;
        std::vector<unsigned> field_order;
        NameMap<TypeInfo> field_types;
        NameMap<ExpressionNode*> field_defaults;
        const ModuleScope* module_scope = nullptr;

        const StructDeclaration* declaration = nullptr;
        const StructDeclaration* generic_declaration = nullptr;
        std::vector<TypeInfo> generic_arguments;

        bool is_pack = false;
        TypeInfo pack_element;
    };

    struct EnumVariant
    {
        std::vector<TypeInfo> fields;
        StructType* payload = nullptr;
    };

    struct EnumInfo
    {
        std::string name;
        std::string short_name;
        TypeInfo base_type;
        NameMap<int> values;

        StructType* tagged_type = nullptr;
        unsigned tag_index = 1;
        unsigned payload_index = 0;
        std::vector<std::string> order;
        NameMap<EnumVariant> variants;
        const EnumDeclaration* declaration = nullptr;
        const EnumDeclaration* generic_declaration = nullptr;
        std::vector<TypeInfo> generic_arguments;
    };

    struct FunctionInfo
    {
        Function* function;
        std::vector<TypeInfo> parameter_types;
        std::vector<ExpressionNode*> default_values;
        TypeInfo return_type;
        bool is_variadic;
        bool is_extern = false;
        bool has_pack = false;
        TypeInfo pack_element;
        std::string source_name;
        std::shared_ptr<const cabi::FunctionAbi> abi;
        const ModuleScope* module_scope = nullptr;
        const ProcedureDeclaration* declaration = nullptr;

        FunctionInfo() : function(nullptr), is_variadic(false) {}

        FunctionInfo(
            Function* function,
            const std::vector<TypeInfo>& parameters,
            const TypeInfo& return_value,
            bool variadic = false,
            std::vector<ExpressionNode*> defaults = {},
            std::string source_name = "",
            bool extern_function = false
        )
            : function(function), parameter_types(parameters), return_type(return_value), is_variadic(variadic),
            is_extern(extern_function), default_values(std::move(defaults)), source_name(std::move(source_name)) {}
    };

    struct OverloadCandidate
    {
        FunctionInfo info;
        const ProcedureDeclaration* generic_declaration = nullptr;
        std::vector<TypeInfo> type_arguments;
    };

    struct PendingInstance
    {
        const ProcedureDeclaration* declaration;
        std::vector<TypeInfo> type_arguments;
        FunctionInfo info;
    };

    struct LoopContext
    {
        BasicBlock* continue_target;
        BasicBlock* break_target;

        LoopContext() : continue_target(nullptr), break_target(nullptr) {}
        LoopContext(BasicBlock* continue_block, BasicBlock* break_block)
            : continue_target(continue_block), break_target(break_block) {}
    };

public:
    CodeGenerator(
        LLVMContext& context,
        const ModuleAST& ast,
        const std::string& module_name,
        const DeclarationIndex& declaration_index,
        const Triple& triple,
        const DataLayout& data_layout
    )
        : m_context(context), m_builder(context), m_declaration_index(declaration_index)
    {
        m_module = std::make_unique<Module>(module_name, context);
        m_module->setTargetTriple(triple);
        m_module->setDataLayout(data_layout);
        m_module_scope = ast.scope.get();
        m_unit_scope = m_module_scope;

        register_builtin_types();
        index_own_constants(ast);
        register_aliases(ast);
        register_enums(ast);
        register_structs(ast);
        declare_user_functions(ast);
        declare_global_variables(ast);
        check_static_asserts(ast);
        define_user_function_bodies(ast);
        define_global_initializer();
        define_generic_instance_bodies();
    }

    std::unique_ptr<Module> get_module() { return std::move(m_module); }

    std::set<std::string> used_modules() const
    {
        std::set<std::string> used;

        for (const auto& [value, owners] : m_imports.owners)
            if (!value->use_empty())
                used.insert(owners.begin(), owners.end());

        return used;
    }

    const std::set<uint64_t>& reflected_types() const { return m_reflect.defined; }

    static std::unique_ptr<Module> build_type_registry(
        LLVMContext& context,
        const std::set<uint64_t>& ids,
        const Triple& triple,
        const DataLayout& data_layout
    )
    {
        auto module = std::make_unique<Module>("__floof_types", context);
        module->setTargetTriple(triple);
        module->setDataLayout(data_layout);
        IRBuilder<> builder(context);

        auto* lookup = Function::Create(FunctionType::get(builder.getPtrTy(), {builder.getInt64Ty()}, false),
            GlobalValue::ExternalLinkage, "__floof.typeinfo", *module);

        auto* entry = BasicBlock::Create(context, "entry", lookup);
        auto* miss = BasicBlock::Create(context, "miss", lookup);
        builder.SetInsertPoint(miss);
        builder.CreateRet(ConstantPointerNull::get(builder.getPtrTy()));

        builder.SetInsertPoint(entry);
        SwitchInst* table = builder.CreateSwitch(lookup->getArg(0), miss, (unsigned)ids.size());

        for (uint64_t id : ids)
        {
            auto* info = new GlobalVariable(*module, builder.getInt8Ty(), true, GlobalValue::ExternalLinkage,
                nullptr, type_info_symbol(id));

            auto* hit = BasicBlock::Create(context, "hit", lookup);
            builder.SetInsertPoint(hit);
            builder.CreateRet(info);
            table->addCase(builder.getInt64(id), hit);
        }

        return module;
    }

private:
    using SymbolKey = llvm::SmallString<128>;

    struct Scope
    {
        int32_t parent;
        uint32_t id;
    };

    using ImportableDeclaration = DeclarationIndex::Entry;
    using DeclarationKind = DeclarationIndex::Kind;

    bool is_from_other_module(const ImportableDeclaration& entry) const
    {
        return entry.module != &m_unit_scope->path;
    }

    bool is_visible(std::string_view module, bool is_pub) const
    {
        if (!module.empty() && module == m_module_scope->path)
            return true;

        return is_pub;
    }

    void import_indexed(std::string_view key, DeclarationKind kind)
    {
        for (const auto& entry : m_declaration_index.find(key))
        {
            const bool is_pending = entry.kind == kind && is_from_other_module(entry) &&
                !m_imports.declarations.contains(entry.declaration);

            if (is_pending && is_visible(*entry.module, entry.is_pub))
                import_declaration(entry);
        }
    }

    template <typename Table, typename GenericTable, typename Declaration, typename Register>
    void import_type(
        Table& table,
        GenericTable& generic_table,
        const Declaration* declaration,
        const ImportableDeclaration& entry,
        const Register& register_type
    )
    {
        reject_duplicate(table, entry);
        reject_duplicate(generic_table, entry);

        if (declaration->generic_parameters.empty())
            register_type(*entry.key);
        else
            generic_table[*entry.key] = declaration;
    }

    void import_alias(const AliasDeclaration* declaration, const ImportableDeclaration& entry)
    {
        reject_duplicate(m_types.aliases, entry);
        m_types.aliases[*entry.key] = const_cast<AliasDeclaration*>(declaration);
    }

    void import_enum(const EnumDeclaration* declaration, const ImportableDeclaration& entry)
    {
        import_type(m_types.enums, m_generics.enums, declaration, entry,
            [&](const std::string&) { register_enum(declaration); });
    }

    void import_struct(const StructDeclaration* declaration, const ImportableDeclaration& entry)
    {
        const bool only_declare = m_types.defer_struct_bodies || m_struct_depth > 0;

        import_type(m_types.structs, m_generics.structs, declaration, entry, [&](const std::string& name)
        {
            if (only_declare)
                declare_struct(declaration, name);
            else
                register_struct(declaration, name);
        });
    }

    void import_global_variable(const GlobalVariableDeclaration* declaration, const ImportableDeclaration& entry)
    {
        reject_duplicate(m_globals.variables, entry);
        m_imports.owners[import_global(declaration)].insert(*entry.unit);
    }

    void import_procedure(const ProcedureDeclaration* procedure, const ImportableDeclaration& entry)
    {
        if (!procedure->generic_parameters.empty())
        {
            m_generics.procedures[*entry.key].push_back(procedure);
            return;
        }

        const FunctionInfo info = declare_function(procedure, GlobalValue::ExternalLinkage);
        m_imports.owners[info.function].insert(*entry.unit);
    }

    void record_imported_key(const ImportableDeclaration& entry)
    {
        const std::string& key = *entry.key;

        if (entry.is_pub)
            m_imports.private_keys.erase(key);
        else if (!m_imports.keys.count(key))
            m_imports.private_keys[key] = *entry.module;

        m_imports.keys.insert(key);
    }

    void import_declaration(const ImportableDeclaration& entry)
    {
        if (!m_imports.declarations.insert(entry.declaration).second)
            return;

        record_imported_key(entry);

        switch (entry.kind)
        {
            case DeclarationKind::Alias:
                return import_alias(static_cast<const AliasDeclaration*>(entry.declaration), entry);
            case DeclarationKind::Enum:
                return import_enum(static_cast<const EnumDeclaration*>(entry.declaration), entry);
            case DeclarationKind::Struct:
                return import_struct(static_cast<const StructDeclaration*>(entry.declaration), entry);
            case DeclarationKind::Global:
                return import_global_variable(static_cast<const GlobalVariableDeclaration*>(entry.declaration), entry);
            case DeclarationKind::Procedure:
                return import_procedure(static_cast<const ProcedureDeclaration*>(entry.declaration), entry);
        }
    }

    template <typename Table>
    void reject_duplicate(
        const Table& table,
        const ImportableDeclaration& entry
    )
    {
        if (table.contains(*entry.key))
            error("'" + *entry.key + "' is declared more than once (also in module '" + *entry.unit + "')", *entry.declaration);
    }

    GlobalValue* import_global(const GlobalVariableDeclaration* declaration)
    {
        ScopeGuard guard(*this, declaration->module_scope);
        std::string name = qualify_name(declaration->module_scope, declaration->name);
        TypeInfo type = resolve_type(declaration->type.get());
        auto* global_variable = new GlobalVariable(
            *m_module, type.llvm_type, is_top_level_const(declaration->type.get()),
            GlobalValue::ExternalLinkage, nullptr, declaration->is_extern ? declaration->name : name
        );

        if (const AttributeNode* align = find_attribute(declaration->attributes, "align"))
            global_variable->setAlignment(Align(AttributeResolver::align_value(*align)));

        if (find_attribute(declaration->attributes, "thread_local"))
            global_variable->setThreadLocal(true);

        if (is_top_level_const(declaration->type.get()) && declaration->initializer &&
            !find_attribute(declaration->attributes, "thread_local"))
        {
            try
            {
                bool runtime = false;
                Constant* initializer = global_initializer(declaration, type, runtime);

                if (!runtime)
                {
                    global_variable->setInitializer(initializer);
                    global_variable->setLinkage(GlobalValue::AvailableExternallyLinkage);
                }
            }
            catch (const std::runtime_error&) {}
        }

        m_globals.variables[name] = {type, global_variable, is_top_level_const(declaration->type.get())};

        return global_variable;
    }

    void index_own_constants(const ModuleAST& ast)
    {
        for (const auto& declaration : ast.globals)
            if (declaration->type && is_top_level_const(declaration->type.get()))
                m_globals.pending_constants[qualify_name(declaration->module_scope, declaration->name)] = declaration.get();
    }

    void declare_pending_constant(std::string_view name)
    {
        auto found = m_globals.pending_constants.find(name);
        if (found == m_globals.pending_constants.end())
            return;

        const std::string key = found->first;
        const GlobalVariableDeclaration* declaration = found->second;
        m_globals.pending_constants.erase(found);
        m_globals.declaring.insert(key);
        declare_global(declaration);
        m_globals.declaring.erase(key);
    }

    struct ScopeGuard
    {
        CodeGenerator& generator;
        const ModuleScope* saved;
        ScopeGuard(CodeGenerator& code_generator, const ModuleScope* module_scope)
            : generator(code_generator), saved(code_generator.m_module_scope)
        {
            if (module_scope)
                generator.m_module_scope = module_scope;
        }
        ~ScopeGuard() { generator.m_module_scope = saved; }
    };

    DeclarationKind kind_of_table(const void* table) const
    {
        if (table == &m_types.structs || table == &m_generics.structs)
            return DeclarationKind::Struct;

        if (table == &m_types.enums || table == &m_generics.enums)
            return DeclarationKind::Enum;

        if (table == &m_types.aliases)
            return DeclarationKind::Alias;

        if (table == &m_globals.variables)
            return DeclarationKind::Global;

        return DeclarationKind::Procedure;
    }

    static SymbolKey join_name(std::string_view module, std::string_view name)
    {
        SymbolKey key(module);
        key += '.';
        key += name;

        return key;
    }

    template <typename Table>
    typename Table::mapped_type* find_exact_symbol(Table& table, std::string_view key, std::string* out_key)
    {
        const DeclarationKind kind = kind_of_table(&table);
        import_indexed(key, kind);

        if (kind == DeclarationKind::Global)
            declare_pending_constant(key);

        auto found = table.find(key);
        if (found == table.end())
            return nullptr;

        auto private_key = m_imports.private_keys.find(key);
        const bool is_private = private_key != m_imports.private_keys.end();
        if (is_private && private_key->second != m_module_scope->path)
            return nullptr;

        if (out_key)
            *out_key = key;

        return &found->second;
    }

    template <typename Table>
    typename Table::mapped_type* find_qualified_symbol(
        Table& table,
        std::string_view name,
        size_t dot,
        std::string* out_key
    )
    {
        const std::string_view module = m_module_scope->module_called(name.substr(0, dot));
        if (!module.empty())
            if (auto* entry = find_exact_symbol(table, join_name(module, name.substr(dot + 1)).str(), out_key))
                return entry;

        return find_exact_symbol(table, name, out_key);
    }

    template <typename Evaluate>
    static auto locate_errors(const SourceLocation& location, const Evaluate& evaluate)
    {
        try
        {
            return evaluate();
        }
        catch (diag::Error& error)
        {
            if (error.location.line == 0)
                error.location = location;

            throw;
        }
    }

    [[noreturn]] void fail_ambiguous_import(std::string_view name, std::string_view first_key, std::string_view second_key)
    {
        const std::string first(first_key);
        const std::string second(second_key);

        throw make_error("'" + std::string(name) + "' is ambiguous between '" + first + "' and '" + second + "'")
            .with_help("write the full name, such as '" + first + "'");
    }

    template <typename Table>
    typename Table::mapped_type* find_opened_symbol(
        Table& table,
        std::string_view name,
        const std::vector<std::string>& opened_modules,
        std::string* out_key
    )
    {
        typename Table::mapped_type* found = nullptr;
        SymbolKey found_key;

        for (const auto& module : opened_modules)
        {
            const SymbolKey key = join_name(module, name);
            auto* entry = find_exact_symbol(table, key.str(), out_key);
            if (!entry)
                continue;

            if (found && entry != found)
                fail_ambiguous_import(name, found_key.str(), key.str());

            found = entry;
            found_key = key;
        }

        if (found && out_key)
            *out_key = std::string(found_key);

        return found;
    }

    template <typename Table>
    typename Table::mapped_type* find_symbol(Table& table, std::string_view name, std::string* out_key = nullptr)
    {
        const size_t dot = name.substr(0, name.find('<')).rfind('.');
        if (dot != std::string::npos)
            return find_qualified_symbol(table, name, dot, out_key);

        if (!m_module_scope->path.empty())
            if (auto* entry = find_exact_symbol(table, join_name(m_module_scope->path, name).str(), out_key))
                return entry;

        for (const auto* opened_modules : {&m_module_scope->usings, &m_module_scope->inherited_usings})
            if (auto* entry = find_opened_symbol(table, name, *opened_modules, out_key))
                return entry;

        return find_exact_symbol(table, name, out_key);
    }

    std::vector<std::string> spellings_of(const std::string& key) const
    {
        std::vector<std::string> out;

        size_t dot = key.rfind('.');
        if (dot == std::string::npos)
        {
            out.push_back(key);
            return out;
        }

        std::string module = key.substr(0, dot);
        std::string name = key.substr(dot + 1);

        if (module == m_module_scope->path || m_module_scope->opens(module))
            out.push_back(name);

        for (const auto& [alias, target] : m_module_scope->all_aliases())
            if (target == module)
                out.push_back(alias + "." + name);

        if (out.empty())
            out.push_back(key);

        return out;
    }

    void add_spellings(const std::string& key, std::vector<std::string>& out) const
    {
        const bool is_instance = key.find('<') != std::string::npos;
        if (is_instance)
            return;

        for (auto& spelled : spellings_of(key))
            out.push_back(spelled);
    }

    template <typename Table>
    void add_table_names(const Table& table, std::vector<std::string>& out) const
    {
        for (const auto& [key, entry] : table)
            add_spellings(key, out);
    }

    void add_type_names(std::vector<std::string>& out) const
    {
        out.insert(out.end(), {
            "void", "bool", "char", "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64",
            "usize", "ssize", "f32", "f64", "any", "typeid"
        });

        add_table_names(m_types.structs, out);
        add_table_names(m_types.enums, out);
        add_table_names(m_types.aliases, out);
        add_table_names(m_generics.structs, out);
        add_table_names(m_generics.enums, out);

        for (const auto& [name, binding] : m_generics.type_bindings)
            out.push_back(name);
    }

    void add_local_names(std::vector<std::string>& out) const
    {
        const auto& scopes = m_function_state.scopes;
        int32_t index = scopes.empty() ? -1 : (int32_t)m_function_state.current_scope;
        for (; index >= 0; index = scopes[index].parent)
        {
            const std::string suffix = "." + std::to_string(scopes[index].id);

            for (const auto& [key, entry] : m_function_state.locals)
                if (key.size() > suffix.size() && key.ends_with(suffix))
                    out.push_back(key.substr(0, key.size() - suffix.size()));
        }
    }

    void add_importable_names(bool want_types, std::vector<std::string>& out) const
    {
        auto is_candidate = [&](const ImportableDeclaration& entry)
        {
            const bool is_type = entry.kind == DeclarationKind::Struct || entry.kind == DeclarationKind::Enum ||
                entry.kind == DeclarationKind::Alias;

            const bool is_accessible = entry.is_pub || *entry.module == m_module_scope->path;

            return is_from_other_module(entry) && is_type == want_types && is_accessible;
        };

        for (const auto& [key, entries] : m_declaration_index.entries())
            if (std::any_of(entries.begin(), entries.end(), is_candidate))
                add_spellings(key, out);
    }

    std::vector<std::string> candidate_names(bool want_types) const
    {
        std::vector<std::string> out;

        if (want_types)
            add_type_names(out);
        else
        {
            add_local_names(out);
            add_table_names(m_globals.variables, out);
            add_table_names(m_functions.overloads, out);
            add_table_names(m_generics.procedures, out);
        }

        add_importable_names(want_types, out);

        return out;
    }

    std::string lookup_hint(const std::string& name, bool want_types) const
    {
        std::string hint = module_hint(name);
        if (!hint.empty())
            return hint;

        return diag::did_you_mean(name, candidate_names(want_types));
    }

    std::string module_hint(const std::string& name) const
    {
        const size_t dot = name.rfind('.');
        if (dot != std::string::npos)
        {
            const std::string module(m_module_scope->module_called(name.substr(0, dot)));
            const std::string member = name.substr(dot + 1);

            for (const auto& entry : m_declaration_index.find(join_name(module, member).str()))
                if (is_from_other_module(entry) && !entry.is_pub)
                    return "'" + member + "' is not pub in module '" + module + "'; mark it 'pub' to use it here";

            return "";
        }

        for (const auto& [use, target] : m_module_scope->all_aliases())
            for (const auto& entry : m_declaration_index.find(join_name(target, name).str()))
                if (is_from_other_module(entry) && entry.is_pub)
                    return "did you mean '" + use + "." + name + "'?";

        return "";
    }

    template <typename Table>
    bool has_symbol(Table& table, std::string_view name) { return find_symbol(table, name) != nullptr; }

    void declare_user_functions(const ModuleAST& ast)
    {
        for (const auto& procedure : ast.procedures)
        {
            if (!procedure->generic_parameters.empty())
            {
                m_generics.procedures[qualify_name(procedure->module_scope, procedure->name)].push_back(procedure.get());
                continue;
            }

            auto linkage = (procedure->is_pub || procedure->is_extern || !procedure->module_scope->path.empty())
                ? Function::ExternalLinkage
                : Function::InternalLinkage;

            m_functions.by_declaration[procedure.get()] = declare_function(procedure.get(), linkage);
        }
    }

    void define_user_function_bodies(const ModuleAST& ast)
    {
        for (const auto& procedure : ast.procedures)
        {
            if (!procedure->is_extern && procedure->generic_parameters.empty())
            {
                auto found = m_functions.by_declaration.find(procedure.get());
                if (found == m_functions.by_declaration.end())
                    error("Function not declared: " + procedure->name, *procedure);

                define_function_body(procedure.get(), found->second);
            }
        }
    }

    void register_enums(const ModuleAST& ast)
    {
        for (const auto& declaration : ast.enums)
            if (!declaration->generic_parameters.empty())
                m_generics.enums[qualify_name(declaration->module_scope, declaration->name)] = declaration.get();

        for (const auto& declaration : ast.enums)
            if (declaration->generic_parameters.empty())
                register_enum(declaration.get());
    }

    void register_structs(const ModuleAST& ast)
    {
        for (const auto& declaration : ast.structs)
            if (!declaration->generic_parameters.empty())
                m_generics.structs[qualify_name(declaration->module_scope, declaration->name)] = declaration.get();

        for (const auto& declaration : ast.structs)
            if (declaration->generic_parameters.empty())
                declare_struct(declaration.get(), qualify_name(declaration->module_scope, declaration->name));

        define_pending_structs();

        m_types.structs_registered = true;
        while (!m_types.pending_enum_bodies.empty())
            define_pending_enum(m_types.pending_enum_bodies.begin()->first);
    }

    void register_aliases(const ModuleAST& ast)
    {
        for (const auto& declaration : ast.aliases)
            m_types.aliases[qualify_name(declaration->module_scope, declaration->name)] = declaration.get();
    }

    void register_enum(const EnumDeclaration* declaration, const std::string& instance_name = "")
    {
        ScopeGuard guard(*this, declaration->module_scope);
        EnumInfo info = {
            .name = instance_name.empty() ? qualify_name(declaration->module_scope, declaration->name) : instance_name,
            .short_name = declaration->name,
            .declaration = declaration
        };

        TypeInfo base_type = declaration->base_type
            ? resolve_type(declaration->base_type.get())
            : TypeInfo(m_builder.getInt32Ty(), false);

        info.base_type = base_type;

        int64_t next_value = 0;

        for (const auto& value : declaration->values)
        {
            int64_t resolved;

            if (value.expression)
            {
                TypedValue result = evaluate_constant_expression(value.expression.get());
                auto* const_int = llvm::dyn_cast<llvm::ConstantInt>(result.value);
                if (!const_int)
                    error("Enum value '" + value.name + "' must be a constant integer expression", *value.expression);

                resolved = (int64_t)const_int->getSExtValue();
                next_value = resolved + 1;
            }
            else
                resolved = next_value++;

            info.values[value.name] = resolved;
            info.order.push_back(value.name);
        }

        if (declaration->is_tagged())
        {
            info.tagged_type = StructType::create(m_context, info.name);
            m_types.tagged_enums[info.tagged_type] = info.name;
            m_types.pending_enum_bodies[info.name] = declaration;
        }

        std::string name = info.name;
        m_types.enums[name] = std::move(info);

        if (m_types.structs_registered || !instance_name.empty())
            define_pending_enum(name);
    }

    void define_pending_enum(std::string name)
    {
        auto found = m_types.pending_enum_bodies.find(name);
        if (found == m_types.pending_enum_bodies.end())
            return;

        const EnumDeclaration* declaration = found->second;
        m_types.pending_enum_bodies.erase(found);
        define_enum_body(declaration, name);
    }

    void define_enum_body(const EnumDeclaration* declaration, const std::string& name)
    {
        ScopeGuard guard(*this, declaration->module_scope);
        EnumInfo& info = m_types.enums[name];
        const DataLayout& data_layout = m_module->getDataLayout();

        uint64_t size = 0;
        uint64_t align = 1;

        for (const auto& value : declaration->values)
        {
            EnumVariant variant;
            std::vector<Type*> types;

            for (const auto& type_node : value.payload)
            {
                TypeInfo field = resolve_type(type_node.get());
                if (field.llvm_type->isVoidTy())
                    error("Enum value '" + declaration->name + "." + value.name + "' cannot hold void", *declaration);

                ensure_struct_body(field.llvm_type, declaration->name, *declaration);
                variant.fields.push_back(field);
                types.push_back(field.llvm_type);
            }

            variant.payload = StructType::get(m_context, types);
            size = std::max<uint64_t>(size, data_layout.getTypeAllocSize(variant.payload));
            align = std::max<uint64_t>(align, data_layout.getABITypeAlign(variant.payload).value());
            info.variants[value.name] = std::move(variant);
        }

        const uint64_t unit = std::min<uint64_t>(align, 8);
        std::vector<Type*> members;

        if (align > unit)
            members.push_back(ArrayType::get(FixedVectorType::get(m_builder.getInt8Ty(), (unsigned)align), 0));

        info.payload_index = (unsigned)members.size();
        members.push_back(ArrayType::get(m_builder.getIntNTy((unsigned)unit * 8), alignTo(size, unit) / unit));
        info.tag_index = (unsigned)members.size();
        members.push_back(info.base_type.llvm_type);
        info.tagged_type->setBody(members);
    }

    void declare_struct(const StructDeclaration* declaration, const std::string& name)
    {
        StructInfo& info = m_types.structs[name];
        info.type = StructType::create(m_context, name);
        info.module_scope = declaration->module_scope;
        m_types.pending_struct_bodies[name] = declaration;
    }

    void define_pending_struct(std::string name)
    {
        auto found = m_types.pending_struct_bodies.find(name);
        if (found == m_types.pending_struct_bodies.end())
            return;

        const StructDeclaration* declaration = found->second;
        m_types.pending_struct_bodies.erase(found);
        m_struct_depth++;
        define_struct_body(declaration, name);

        m_struct_depth--;
        if (m_struct_depth == 0 && !m_types.defer_struct_bodies)
            define_pending_structs();
    }

    void define_pending_structs(void)
    {
        while (!m_types.pending_struct_bodies.empty())
            define_pending_struct(m_types.pending_struct_bodies.begin()->first);
    }

    void register_struct(const StructDeclaration* declaration, const std::string& name)
    {
        declare_struct(declaration, name);
        define_pending_struct(name);
    }

    void ensure_struct_body(Type* type, const std::string& owner, const SourceLocation& line)
    {
        while (type->isArrayTy())
            type = type->getArrayElementType();

        auto* struct_type = dyn_cast<StructType>(type);
        if (!struct_type || !struct_type->isOpaque())
            return;

        std::string dependency = struct_name_for(struct_type);

        const bool is_enum = m_types.tagged_enums.count(struct_type) != 0;
        if (!(is_enum ? m_types.pending_enum_bodies.count(dependency) : m_types.pending_struct_bodies.count(dependency)))
            error("'" + owner + "' contains '" + dependency + "' by value, which contains '"
                + owner + "' again; use a pointer", line);

        if (is_enum)
            define_pending_enum(dependency);
        else
            define_pending_struct(dependency);
    }

    struct StructBody
    {
        std::vector<Type*> member_types;
        uint64_t size = 0;
        uint64_t max_align = 1;
        bool is_packed = false;
        bool has_explicit_align = false;
    };

    Type* padding_type(uint64_t size, uint64_t align)
    {
        return ArrayType::get(FixedVectorType::get(m_builder.getInt8Ty(), (unsigned)align), size);
    }

    TypeInfo resolve_field_type(const StructDeclaration* declaration, const StructField& field)
    {
        const bool is_last = &field == declaration->fields.back().get();
        m_flexible_field = is_last ? field.type.get() : nullptr;
        TypeInfo type = resolve_type(field.type.get());
        m_flexible_field = nullptr;
        ensure_struct_body(type.llvm_type, declaration->name, *declaration);

        return type;
    }

    void add_struct_member(
        StructBody& body,
        const StructDeclaration* declaration,
        const StructField& field,
        Type* type
    )
    {
        const DataLayout& data_layout = m_module->getDataLayout();
        const uint64_t natural_align = body.is_packed ? 1 : data_layout.getABITypeAlign(type).value();
        uint64_t align = natural_align;
        if (const AttributeNode* attribute = find_attribute(field.attributes, "align"))
        {
            if (body.is_packed)
                error("'@align' cannot be used on fields of '@packed' struct '" + declaration->name + "'", *attribute);

            align = std::max(natural_align, AttributeResolver::align_value(*attribute));
            body.has_explicit_align = true;
        }

        const uint64_t offset = alignTo(body.size, align);
        if (offset != alignTo(body.size, natural_align))
            body.member_types.push_back(padding_type(offset - body.size, 1));

        body.member_types.push_back(type);
        body.size = offset + data_layout.getTypeAllocSize(type);
        body.max_align = std::max(body.max_align, align);
    }

    void finish_struct_body(StructBody& body, const StructDeclaration* declaration)
    {
        if (const AttributeNode* attribute = find_attribute(declaration->attributes, "align"))
        {
            if (body.is_packed)
                error("'@align' cannot be combined with '@packed' on struct '" + declaration->name + "'", *declaration);

            body.max_align = std::max(body.max_align, AttributeResolver::align_value(*attribute));
            body.has_explicit_align = true;
        }

        if (body.has_explicit_align && body.max_align > 1)
            body.member_types.push_back(padding_type(0, body.max_align));
    }

    void define_struct_body(const StructDeclaration* declaration, const std::string& name)
    {
        ScopeGuard guard(*this, declaration->module_scope);
        StructType* struct_type = m_types.structs[name].type;
        StructInfo info;
        StructBody body;
        body.is_packed = has_attribute(declaration->attributes, "packed");

        for (const auto& field : declaration->fields)
        {
            TypeInfo field_type = resolve_field_type(declaration, *field);
            add_struct_member(body, declaration, *field, field_type.llvm_type);

            const unsigned index = (unsigned)body.member_types.size() - 1;
            info.field_indices[field->name] = index;
            info.field_order.push_back(index);
            info.field_types[field->name] = field_type;
            info.field_defaults[field->name] = field->default_value.get();
        }

        finish_struct_body(body, declaration);
        struct_type->setBody(body.member_types, body.is_packed);

        StructInfo& stored = m_types.structs[name];
        stored.field_indices = std::move(info.field_indices);
        stored.field_order = std::move(info.field_order);
        stored.field_types = std::move(info.field_types);
        stored.field_defaults = std::move(info.field_defaults);
        stored.declaration = declaration;
    }

    static std::vector<std::string> field_names(const StructInfo& info)
    {
        std::vector<std::pair<unsigned, std::string>> ordered;

        for (const auto& [name, index] : info.field_indices)
            ordered.push_back({index, name});

        std::sort(ordered.begin(), ordered.end());
        std::vector<std::string> names;

        for (auto& [index, name] : ordered)
            names.push_back(name);

        return names;
    }

    static std::string list_field_names(const std::vector<std::string>& names)
    {
        const size_t listed_count = std::min(names.size(), MAX_LISTED_FIELDS);
        std::string list;

        for (size_t i = 0; i < listed_count; i++)
        {
            if (i > 0)
                list += ", ";

            list += "'" + names[i] + "'";
        }

        if (names.size() > listed_count)
            list += ", ...";

        return list;
    }

    diag::Error unknown_field_error(
        const StructInfo& info,
        const std::string& field,
        const SourceLocation& location,
        const std::string& what
    )
    {
        const std::string owner = pretty_struct(info.type);
        const std::vector<std::string> names = field_names(info);

        std::string message = what + " '" + field + "'";
        if (!owner.empty())
            message += " in '" + owner + "'";

        auto error = make_error(message, location).with_label("unknown field");

        const std::string hint = diag::did_you_mean(field, names);
        if (!hint.empty())
            error.with_help(hint);
        else if (!names.empty())
            error.with_help("available fields: " + list_field_names(names));

        if (info.declaration)
            error.with_note("'" + owner + "' is declared here", *info.declaration);

        return error;
    }

    unsigned resolve_field_index(
        const StructInfo& info,
        const FieldInitializer& field_initializer,
        unsigned positional_index,
        const SourceLocation& line
    )
    {
        if (!field_initializer.name.empty())
        {
            auto found = info.field_indices.find(field_initializer.name);
            if (found == info.field_indices.end())
                throw unknown_field_error(
                    info, field_initializer.name, field_initializer.location.line > 0 ? field_initializer.location : line,
                    "No field"
                );

            return found->second;
        }

        if (info.field_order.empty())
            return positional_index;

        if (positional_index >= info.field_order.size())
            throw make_error(
                "Too many fields in struct initializer", field_initializer.value ? SourceLocation(*field_initializer.value) : line
            )
                .with_label(
                    "'" + struct_name_for(info.type) + "' has only " + std::to_string(info.field_order.size()) + " field" +
                    (info.field_order.size() == 1 ? "" : "s")
                );

        return info.field_order[positional_index];
    }

    void declare_global_variables(const ModuleAST& ast)
    {
        for (const auto& declaration : ast.globals)
        {
            const std::string name = qualify_name(declaration->module_scope, declaration->name);
            if (m_globals.variables.count(name))
                continue;

            if (m_globals.pending_constants.count(name))
                declare_pending_constant(name);
            else
                declare_global(declaration.get());
        }
    }

    TypeInfo resolve_global_type(const GlobalVariableDeclaration* declaration)
    {
        if (!declaration->type)
            error("Global variable '" + declaration->name + "' must have a type", *declaration);

        if (!has_inferred_dimension(declaration->type.get()))
            return resolve_type(declaration->type.get());

        auto* array_initializer = as_array_literal(declaration->initializer.get(), nullptr);
        if (!array_initializer)
            error("Array size can only be inferred from an array literal initializer", *declaration);

        return resolve_type_with_inferred_size(declaration->type.get(), array_initializer->fields.size());
    }

    Constant* default_global_initializer(const GlobalVariableDeclaration* declaration, const TypeInfo& type)
    {
        if (!type.llvm_type->isStructTy() || !find_struct_info(type.llvm_type))
            return Constant::getNullValue(type.llvm_type);

        StructInitializer empty_initializer;
        empty_initializer.type_name = struct_name_for(type.llvm_type);
        static_cast<SourceLocation&>(empty_initializer) = *declaration;

        return cast<Constant>(evaluate_constant_expression(&empty_initializer, &type).value);
    }

    void apply_global_attributes(
        GlobalVariable* global,
        const GlobalVariableDeclaration* declaration,
        bool has_runtime_initializer
    )
    {
        if (const AttributeNode* align = find_attribute(declaration->attributes, "align"))
            global->setAlignment(Align(AttributeResolver::align_value(*align)));

        if (!find_attribute(declaration->attributes, "thread_local"))
            return;

        if (has_runtime_initializer)
            error("A '@thread_local' global must have a constant initializer", *declaration);

        global->setThreadLocal(true);
    }

    void declare_global(const GlobalVariableDeclaration* declaration)
    {
        if (declaration->is_extern)
        {
            import_global(declaration);
            return;
        }

        ScopeGuard guard(*this, declaration->module_scope);
        const std::string name = qualify_name(declaration->module_scope, declaration->name);
        const TypeInfo type = resolve_global_type(declaration);
        bool has_runtime_initializer = false;
        Constant* initializer = declaration->initializer
            ? global_initializer(declaration, type, has_runtime_initializer)
            : default_global_initializer(declaration, type);

        const bool is_visible = declaration->is_pub || !declaration->module_scope->path.empty();
        const auto linkage = is_visible ? GlobalValue::ExternalLinkage : GlobalValue::InternalLinkage;
        const bool is_const = is_top_level_const(declaration->type.get());
        auto* global = new GlobalVariable(*m_module, type.llvm_type, is_const, linkage, initializer, name);
        apply_global_attributes(global, declaration, has_runtime_initializer);

        m_globals.variables[name] = {type, global, is_const};

        if (has_runtime_initializer)
        {
            global->setConstant(false);
            m_globals.runtime_initializers.push_back({declaration, global, type});
        }
    }

    static bool dotted_name(ExpressionNode* node, std::string& out)
    {
        if (auto* id = dynamic_cast<Identifier*>(node))
        {
            if (!id->generic_arguments.empty())
                return false;

            out = id->name;

            return true;
        }

        if (auto* member = dynamic_cast<MemberAccess*>(node))
        {
            if (!member->generic_arguments.empty() || !dotted_name(member->object.get(), out))
                return false;

            out += "." + member->member;

            return true;
        }

        return false;
    }

    TypedValue convert_constant(const TypedValue& value, const TypeInfo* expected_type, const SourceLocation& line)
    {
        if (!expected_type || !(value.type != *expected_type))
            return value;

        return TypedValue(constant_cast(cast<Constant>(value.value), value.type, *expected_type, line), *expected_type);
    }

    void require_constant_initializer(const std::string& name, GlobalVariable* global, const SourceLocation& line)
    {
        for (const auto& pending : m_globals.runtime_initializers)
        {
            if (pending.global != global)
                continue;

            if (m_globals.allow_runtime_initializer)
                throw NeedsRuntimeInitializer{};

            error("'" + name + "' is set when the program starts, so it is not a constant", line);
        }
    }

    TypedValue evaluate_constant_global(const std::string& name, const Variable& variable, const SourceLocation& line)
    {
        GlobalVariable* global = cast<GlobalVariable>(variable.storage);
        require_constant_initializer(name, global, line);

        if (global->hasInitializer())
            return TypedValue(global->getInitializer(), variable.type);

        return TypedValue(global, variable.type);
    }

    void reject_self_reference(const Identifier& id)
    {
        const std::string suffix = "." + id.name;

        for (const auto& key : m_globals.declaring)
        {
            const bool ends_with_name = key.size() >= suffix.size() &&
                key.compare(key.size() - suffix.size(), std::string::npos, suffix) == 0;

            if (key == id.name || ends_with_name)
                error("'" + id.name + "' depends on its own value", id);
        }
    }

    TypedValue evaluate_constant_identifier(Identifier* id, const TypeInfo* expected_type)
    {
        if (!id->generic_arguments.empty())
            return make_function_value(instantiate_generic_function_value(id, expected_type), expected_type, *id);

        if (const TypeInfo* bound = generic_value_binding(id->name))
            return convert_constant(generic_value_constant(*bound), expected_type, *id);

        if (const FunctionInfo* chosen = pick_function_value_overload(id->name, expected_type, *id))
            return make_function_value(*chosen, expected_type, *id);

        if (const Variable* global = find_symbol(m_globals.variables, id->name))
            return evaluate_constant_global(id->name, *global, *id);

        if (auto type_id = try_type_name_as_value(id))
            return *type_id;

        reject_self_reference(*id);
        error("Cannot use variable in constant expression: " + id->name, *id);
    }

    TypedValue evaluate_constant_typeinfo(TypeinfoExpression* expression)
    {
        std::optional<TypeInfo> type = static_typeinfo_operand(expression, true);
        if (!type)
            error("typeinfo in a constant expression must name a type", *expression);

        return TypedValue(type_info_global(*type), type_info_pointer_type());
    }

    TypedValue evaluate_constant_typeof(TypeofExpression* expression)
    {
        if (!typeof_names_type(expression))
            error("typeof in a constant expression must name a type", *expression);

        return type_id_value(resolve_type(expression->type.get()));
    }

    TypedValue evaluate_constant_string(const ::StringLiteral* literal)
    {
        auto* global = m_builder.CreateGlobalString(literal->value, ".str", 0, m_module.get());
        std::vector<Constant*> indices = { m_builder.getInt64(0), m_builder.getInt64(0) };
        auto* pointer = ConstantExpr::getInBoundsGetElementPtr(global->getValueType(), global, indices);

        return TypedValue(pointer, TypeInfo(m_builder.getPtrTy(), false, true, m_builder.getInt8Ty()));
    }

    TypedValue evaluate_char_literal(const CharLiteral* literal)
    {
        if (literal->value.empty())
            error("Empty character literal", *literal);

        const uint8_t character = static_cast<uint8_t>(literal->value[0]);

        return TypedValue(m_builder.getInt8(character), TypeInfo(m_builder.getInt8Ty(), false));
    }

    TypedValue bool_value(Value* value)
    {
        return TypedValue(value, TypeInfo(m_builder.getInt1Ty(), false));
    }

    TypedValue evaluate_constant_null(const TypeInfo* expected_type)
    {
        TypedValue result = null_value();

        if (expected_type && expected_type->llvm_type->isPointerTy())
            return TypedValue(result.value, *expected_type);

        return result;
    }

    TypedValue evaluate_constant_cast(CastExpression* expression)
    {
        TypedValue operand = evaluate_constant_expression(expression->operand.get());
        TypeInfo target_type = resolve_type(expression->target_type.get());
        Constant* constant = cast<Constant>(operand.value);
        Type* operand_type = operand.type.llvm_type;

        const bool makes_function_pointer =
            target_type.function_info && !operand.type.function_info && target_type.llvm_type->isPointerTy();

        if (makes_function_pointer && operand_type->isPointerTy())
            return TypedValue(constant, target_type);

        if (makes_function_pointer && operand_type->isIntegerTy() && !operand_type->isIntegerTy(1))
            return TypedValue(ConstantExpr::getIntToPtr(constant, target_type.llvm_type), target_type);

        return TypedValue(constant_cast(constant, operand.type, target_type, *expression), target_type);
    }

    TypedValue evaluate_constant_ternary(TernaryExpression* ternary)
    {
        TypedValue condition = evaluate_constant_expression(ternary->condition.get());
        TypedValue then_value = evaluate_constant_expression(ternary->then_expression.get());
        TypedValue else_value = evaluate_constant_expression(ternary->else_expression.get());

        const TypeInfo type = ternary_type(then_value, else_value);
        then_value = convert_constant(then_value, &type, *ternary->then_expression);
        else_value = convert_constant(else_value, &type, *ternary->else_expression);

        Constant* result = llvm::ConstantFoldSelectInstruction(
            cast<Constant>(condition.value), cast<Constant>(then_value.value), cast<Constant>(else_value.value)
        );

        if (!result)
            error("Could not constant-fold ternary expression", *ternary);

        return TypedValue(result, type);
    }

    TypedValue evaluate_constant_negation(UnaryExpression* unary, const TypeInfo* expected_type)
    {
        TypedValue operand = evaluate_constant_expression(unary->operand.get());
        Constant* constant = cast<Constant>(operand.value);

        Constant* result = nullptr;

        if (operand.type.llvm_type->isFloatingPointTy())
            result = llvm::ConstantFoldUnaryInstruction(Instruction::FNeg, constant);
        else
            result = llvm::ConstantFoldBinaryInstruction(
                Instruction::Sub, Constant::getNullValue(constant->getType()), constant
            );

        return convert_constant(TypedValue(result, operand.type), expected_type, *unary);
    }

    TypedValue evaluate_constant_complement(UnaryExpression* unary, const TypeInfo* expected_type)
    {
        TypedValue operand = evaluate_constant_expression(unary->operand.get(), expected_type);
        Type* operand_type = operand.type.llvm_type;
        if (!operand_type->isIntegerTy() || operand_type->isIntegerTy(1))
            error("'~' needs an integer", *unary);

        Constant* constant = cast<Constant>(operand.value);
        Constant* result = llvm::ConstantFoldBinaryInstruction(
            Instruction::Xor, constant, Constant::getAllOnesValue(constant->getType())
        );

        return convert_constant(TypedValue(result, operand.type), expected_type, *unary);
    }

    TypedValue evaluate_constant_address(UnaryExpression* unary)
    {
        auto* id = dynamic_cast<Identifier*>(unary->operand.get());
        Variable* global = id && id->generic_arguments.empty() ? find_symbol(m_globals.variables, id->name) : nullptr;
        if (global && isa<GlobalVariable>(global->storage))
            return TypedValue(global->storage, address_of_type(global->type));

        if (m_globals.allow_runtime_initializer)
            throw NeedsRuntimeInitializer{};

        error("Only the address of a global variable is a constant", *unary);
    }

    TypedValue evaluate_constant_unary(UnaryExpression* unary, const TypeInfo* expected_type)
    {
        switch (unary->operation)
        {
            case '-': return evaluate_constant_negation(unary, expected_type);
            case '~': return evaluate_constant_complement(unary, expected_type);
            case '&': return evaluate_constant_address(unary);
            case '!':
            {
                TypedValue operand = evaluate_constant_expression(unary->operand.get());
                return bool_value(m_builder.getInt1(cast<Constant>(operand.value)->isNullValue()));
            }
            default: error("Unsupported unary operator in constant expression", *unary);
        }
    }

    TypeInfo infer_constant_element_type(const StructInitializer* initializer)
    {
        if (initializer->fields.empty())
            error("Cannot infer array type from empty initializer", *initializer);

        TypeInfo element_type = evaluate_constant_expression(initializer->fields[0].value.get()).type;

        for (size_t i = 1; i < initializer->fields.size(); i++)
        {
            TypeInfo next_type = evaluate_constant_expression(initializer->fields[i].value.get()).type;
            element_type = promote_to_common_type(element_type, next_type);
        }

        return element_type;
    }

    TypedValue evaluate_constant_array(const StructInitializer* initializer, const TypeInfo* expected_type)
    {
        TypeInfo element_type;
        size_t array_size = initializer->fields.size();

        if (expected_type && expected_type->llvm_type->isArrayTy())
        {
            auto* expected_array = cast<ArrayType>(expected_type->llvm_type);
            element_type = TypeInfo(expected_array->getElementType(), expected_type->is_unsigned);
            array_size = expected_array->getNumElements();
        }
        else
            element_type = infer_constant_element_type(initializer);

        std::vector<Constant*> elements;

        for (size_t i = 0; i < array_size; i++)
        {
            if (i >= initializer->fields.size())
            {
                elements.push_back(Constant::getNullValue(element_type.llvm_type));
                continue;
            }

            TypedValue element = evaluate_constant_expression(initializer->fields[i].value.get(), &element_type);
            elements.push_back(cast<Constant>(element.value));
        }

        auto* array_type = ArrayType::get(element_type.llvm_type, array_size);

        return TypedValue(ConstantArray::get(array_type, elements), TypeInfo(array_type, element_type.is_unsigned));
    }

    static ExpressionNode* find_field_default(const StructInfo& info, const std::string& field_name)
    {
        auto found = info.field_defaults.find(field_name);
        return found == info.field_defaults.end() ? nullptr : found->second;
    }

    const StructInfo& initialized_struct(StructInitializer* initializer, const TypeInfo* expected_type)
    {
        if (is_anonymous_struct_initializer(initializer))
            return inferred_struct(*initializer, expected_type);

        const std::string struct_name = resolve_struct_initializer_name(initializer);
        auto found = m_types.structs.find(struct_name);
        if (found == m_types.structs.end())
            error("Unknown struct: " + struct_name, *initializer);

        return found->second;
    }

    void evaluate_given_constant_fields(
        const StructInfo& info,
        const StructInitializer& initializer,
        std::vector<Constant*>& field_values
    )
    {
        for (unsigned i = 0; i < initializer.fields.size(); i++)
        {
            const FieldInitializer& field = initializer.fields[i];
            const unsigned field_index = resolve_field_index(info, field, i, initializer);
            if (field_index >= field_values.size())
                error("Field index out of range in struct initializer", initializer);

            const TypeInfo* field_type = find_field_type_at_index(info, field_index);
            TypedValue value = evaluate_constant_expression(field.value.get(), field_type);
            field_values[field_index] = cast<Constant>(value.value);
        }
    }

    void evaluate_default_constant_fields(const StructInfo& info, std::vector<Constant*>& field_values)
    {
        for (const auto& [name, index] : info.field_indices)
        {
            ExpressionNode* default_expression = find_field_default(info, name);
            if (field_values[index] || !default_expression)
                continue;

            ScopeGuard guard(*this, info.module_scope);
            TypedValue value = evaluate_constant_expression(default_expression, find_field_type_at_index(info, index));
            field_values[index] = cast<Constant>(value.value);
        }
    }

    TypedValue evaluate_constant_struct(StructInitializer* initializer, const TypeInfo* expected_type)
    {
        const StructInfo& info = initialized_struct(initializer, expected_type);
        std::vector<Constant*> field_values(info.type->getNumElements(), nullptr);

        evaluate_given_constant_fields(info, *initializer, field_values);
        evaluate_default_constant_fields(info, field_values);

        for (unsigned i = 0; i < field_values.size(); i++)
            if (!field_values[i])
                field_values[i] = Constant::getNullValue(info.type->getElementType(i));

        return TypedValue(ConstantStruct::get(info.type, field_values), TypeInfo(info.type, false));
    }

    std::optional<TypedValue> try_qualified_enum_value(MemberAccess* member, const TypeInfo* expected_type)
    {
        std::string owner;
        if (!dynamic_cast<MemberAccess*>(member->object.get()) || !dotted_name(member->object.get(), owner))
            return std::nullopt;

        auto type_name = std::make_unique<Identifier>();
        type_name->name = owner;
        static_cast<SourceLocation&>(*type_name) = *member;

        MemberAccess qualified;
        qualified.member = member->member;
        qualified.object = std::move(type_name);
        static_cast<SourceLocation&>(qualified) = *member;

        return try_enum_value(&qualified, expected_type);
    }

    TypedValue evaluate_constant_member(MemberAccess* member, const TypeInfo* expected_type)
    {
        if (auto enum_value = try_enum_value(member, expected_type))
            return *enum_value;

        if (auto enum_value = try_qualified_enum_value(member, expected_type))
            return *enum_value;

        std::string dotted;
        const bool names_global = member->generic_arguments.empty() && dotted_name(member, dotted) &&
            find_symbol(m_globals.variables, dotted);

        if (!names_global)
            error("Expected constant expression", *member);

        Identifier qualified;
        qualified.name = dotted;
        static_cast<SourceLocation&>(qualified) = *member;

        return evaluate_constant_expression(&qualified, expected_type);
    }

    struct ComparisonPredicates
    {
        CmpInst::Predicate for_float;
        CmpInst::Predicate for_signed;
        CmpInst::Predicate for_unsigned;

        CmpInst::Predicate select(const TypeInfo& type) const
        {
            if (type.llvm_type->isFloatingPointTy())
                return for_float;

            return type.is_unsigned ? for_unsigned : for_signed;
        }
    };

    static std::optional<ComparisonPredicates> comparison_predicates(int operation)
    {
        switch (operation)
        {
            case TokenType_EqualEqual:
                return ComparisonPredicates{CmpInst::FCMP_OEQ, CmpInst::ICMP_EQ, CmpInst::ICMP_EQ};
            case TokenType_NotEqual:
                return ComparisonPredicates{CmpInst::FCMP_UNE, CmpInst::ICMP_NE, CmpInst::ICMP_NE};
            case '<':
                return ComparisonPredicates{CmpInst::FCMP_OLT, CmpInst::ICMP_SLT, CmpInst::ICMP_ULT};
            case TokenType_LessEqual:
                return ComparisonPredicates{CmpInst::FCMP_OLE, CmpInst::ICMP_SLE, CmpInst::ICMP_ULE};
            case '>':
                return ComparisonPredicates{CmpInst::FCMP_OGT, CmpInst::ICMP_SGT, CmpInst::ICMP_UGT};
            case TokenType_GreaterEqual:
                return ComparisonPredicates{CmpInst::FCMP_OGE, CmpInst::ICMP_SGE, CmpInst::ICMP_UGE};
            default:
                return std::nullopt;
        }
    }

    static std::optional<Instruction::BinaryOps> constant_instruction(int operation, const TypeInfo& type)
    {
        const bool is_float = type.llvm_type->isFloatingPointTy();
        const bool is_unsigned = type.is_unsigned;

        switch (operation)
        {
            case '+': return is_float ? Instruction::FAdd : Instruction::Add;
            case '-': return is_float ? Instruction::FSub : Instruction::Sub;
            case '*': return is_float ? Instruction::FMul : Instruction::Mul;
            case '/':
                if (is_float)
                    return Instruction::FDiv;

                return is_unsigned ? Instruction::UDiv : Instruction::SDiv;
            case '%':
                if (is_float)
                    return Instruction::FRem;

                return is_unsigned ? Instruction::URem : Instruction::SRem;
            case '|': return Instruction::Or;
            case '&': return Instruction::And;
            case '^': return Instruction::Xor;
            case TokenType_LeftShift:  return Instruction::Shl;
            case TokenType_RightShift: return is_unsigned ? Instruction::LShr : Instruction::AShr;
            default: return std::nullopt;
        }
    }

    TypedValue fold_constant_binary(BinaryExpression* binary, Constant* left, Constant* right, const TypeInfo& type)
    {
        const int operation = binary->operation;
        const bool is_division = operation == '/' || operation == '%';
        if (is_division && !type.llvm_type->isFloatingPointTy() && right->isNullValue())
            error("Division by zero in constant expression", *binary);

        if (auto predicates = comparison_predicates(operation))
        {
            Constant* comparison = llvm::ConstantFoldCompareInstruction(predicates->select(type), left, right);
            if (!comparison)
                error("Could not fold comparison in constant expression", *binary);

            return bool_value(comparison);
        }

        if (operation == TokenType_AndAnd)
            return bool_value(m_builder.getInt1(!left->isNullValue() && !right->isNullValue()));

        if (operation == TokenType_OrOr)
            return bool_value(m_builder.getInt1(!left->isNullValue() || !right->isNullValue()));

        auto instruction = constant_instruction(operation, type);
        if (!instruction)
            error("Unsupported binary operator in constant expression", *binary);

        Constant* result = llvm::ConstantFoldBinaryInstruction(*instruction, left, right);
        if (!result)
            error("Could not fold constant expression", *binary);

        return TypedValue(result, type);
    }

    static bool is_logical_result(int operation)
    {
        return comparison_predicates(operation) || operation == TokenType_AndAnd || operation == TokenType_OrOr;
    }

    void reject_type_operand(BinaryExpression* binary, ExpressionNode* operand)
    {
        auto* id = dynamic_cast<Identifier*>(operand);
        if (!id || is_value_name(id->name) || !is_type_name(id->name))
            return;

        const std::string symbol = operator_text(binary->operation);
        throw make_error("Cannot apply '" + symbol + "' to the type '" + id->name + "'", *id)
            .with_label("this is a type, not a value")
            .with_help("to cast, put the operand in parentheses: '(" + id->name + ") (value)'");
    }

    void reject_type_arithmetic(BinaryExpression* binary)
    {
        if (is_logical_result(binary->operation))
            return;

        reject_type_operand(binary, binary->left.get());
        reject_type_operand(binary, binary->right.get());
    }

    TypedValue evaluate_constant_binary(BinaryExpression* binary, const TypeInfo* expected_type)
    {
        reject_type_arithmetic(binary);

        TypedValue left = evaluate_constant_expression(binary->left.get());
        TypedValue right = evaluate_constant_expression(binary->right.get());

        TypeInfo common_type = promote_to_common_type(left.type, right.type);
        Constant* left_constant = constant_cast(cast<Constant>(left.value), left.type, common_type, *binary);
        Constant* right_constant = constant_cast(cast<Constant>(right.value), right.type, common_type, *binary);

        TypedValue result = fold_constant_binary(binary, left_constant, right_constant, common_type);
        const bool expects_number = expected_type &&
            (expected_type->llvm_type->isIntegerTy() || expected_type->llvm_type->isFloatingPointTy());

        if (is_logical_result(binary->operation) || !expects_number)
            return result;

        return convert_constant(result, expected_type, *binary);
    }

    void reject_constant_enum_call(CallExpression* call)
    {
        auto* access = dynamic_cast<MemberAccess*>(call->callee.get());
        if (!access || !names_enum(access))
            return;

        if (m_globals.allow_runtime_initializer)
            throw NeedsRuntimeInitializer{};

        error("'" + enum_value_name(access) + "(...)' is not a constant here", *call);
    }

    TypedValue evaluate_constant_expression(ExpressionNode* node, const TypeInfo* expected_type = nullptr)
    {
        if (auto* id = dynamic_cast<Identifier*>(node))
            return locate_errors(*id, [&] { return evaluate_constant_identifier(id, expected_type); });

        if (auto* typeinfo_expression = dynamic_cast<TypeinfoExpression*>(node))
            return evaluate_constant_typeinfo(typeinfo_expression);

        if (auto* typeof_expression = dynamic_cast<TypeofExpression*>(node))
            return evaluate_constant_typeof(typeof_expression);

        if (auto* number = dynamic_cast<NumberLiteral*>(node))
            return convert_constant(evaluate_number_literal(number), expected_type, *node);

        if (auto* string = dynamic_cast<::StringLiteral*>(node))
            return evaluate_constant_string(string);

        if (auto* char_literal = dynamic_cast<CharLiteral*>(node))
            return evaluate_char_literal(char_literal);

        if (auto* bool_literal = dynamic_cast<BoolLiteral*>(node))
            return convert_constant(bool_value(m_builder.getInt1(bool_literal->value)), expected_type, *node);

        if (dynamic_cast<NullLiteral*>(node))
            return evaluate_constant_null(expected_type);

        if (auto* cast_expression = dynamic_cast<CastExpression*>(node))
            return evaluate_constant_cast(cast_expression);

        if (auto* ternary = dynamic_cast<TernaryExpression*>(node))
            return evaluate_constant_ternary(ternary);

        if (auto* unary = dynamic_cast<UnaryExpression*>(node))
            return evaluate_constant_unary(unary, expected_type);

        if (auto* array_initializer = as_array_literal(node, expected_type))
            return evaluate_constant_array(array_initializer, expected_type);

        if (auto* struct_initializer = dynamic_cast<StructInitializer*>(node))
            return evaluate_constant_struct(struct_initializer, expected_type);

        if (auto* member = dynamic_cast<MemberAccess*>(node))
            return evaluate_constant_member(member, expected_type);

        if (auto* sizeof_expression = dynamic_cast<SizeofExpression*>(node))
            return sizeof_value(sizeof_expression);

        if (auto* binary = dynamic_cast<BinaryExpression*>(node))
            return evaluate_constant_binary(binary, expected_type);

        if (auto* call = dynamic_cast<CallExpression*>(node))
            reject_constant_enum_call(call);

        error("Invalid constant expression for global variable", *node);
    }

    void check_static_assert(StaticAssertStatement* check)
    {
        ScopeGuard guard(*this, check->module_scope);
        TypedValue value = evaluate_constant_expression(check->condition.get());
        auto* result = llvm::dyn_cast<ConstantInt>(value.value);
        if (!result)
            error("static_assert needs a constant condition", *check);

        if (result->isZero())
            error(check->message.empty() ? "static_assert failed" : "static_assert failed: " + check->message, *check);
    }

    void check_static_asserts(const ModuleAST& ast)
    {
        for (const auto& check : ast.static_asserts)
            check_static_assert(check.get());
    }

    struct NeedsRuntimeInitializer {};

    struct RuntimeGlobalInitializer
    {
        const GlobalVariableDeclaration* declaration;
        GlobalVariable* global;
        TypeInfo type;
    };

    Constant* global_initializer(const GlobalVariableDeclaration* declaration, const TypeInfo& type, bool& runtime)
    {
        const bool saved = m_globals.allow_runtime_initializer;
        m_globals.allow_runtime_initializer = true;

        try
        {
            TypedValue value = evaluate_constant_expression(declaration->initializer.get(), &type);
            m_globals.allow_runtime_initializer = saved;
            Constant* result = cast<Constant>(value.value);

            if (value.type.llvm_type != type.llvm_type)
                result = constant_cast(result, value.type, type, *declaration);

            return result;
        }
        catch (const NeedsRuntimeInitializer&)
        {
            m_globals.allow_runtime_initializer = saved;
            runtime = true;

            return Constant::getNullValue(type.llvm_type);
        }
        catch (...)
        {
            m_globals.allow_runtime_initializer = saved;
            throw;
        }
    }

    void define_global_initializer(void)
    {
        if (m_globals.runtime_initializers.empty())
            return;

        auto* function_type = FunctionType::get(m_builder.getVoidTy(), false);
        auto* function = Function::Create(
            function_type, GlobalValue::InternalLinkage, "floof.global_init." + m_module->getName().str(), m_module.get()
        );

        m_function_state = {.scopes = {Scope{-1, 0}}};
        m_builder.SetInsertPoint(BasicBlock::Create(m_context, "entry", function));

        for (const RuntimeGlobalInitializer& initializer : m_globals.runtime_initializers)
        {
            ScopeGuard guard(*this, initializer.declaration->module_scope);
            TypedValue value = evaluate_r_value(initializer.declaration->initializer.get(), &initializer.type);
            value = convert(value, initializer.type, *initializer.declaration->initializer);
            m_builder.CreateStore(value.value, initializer.global);
        }

        m_builder.CreateRetVoid();
        appendToGlobalCtors(*m_module, function, 0);
        define_generic_instance_bodies();
    }

    static Constant* fold_cast(Instruction::CastOps operation, Constant* value, Type* type)
    {
        if (Constant* folded = llvm::ConstantFoldCastInstruction(operation, value, type))
            return folded;

        return ConstantExpr::getCast(operation, value, type);
    }

    Constant* resize_constant_integer(Constant* value, const TypeInfo& from_type, Type* to_type)
    {
        const unsigned from_bits = from_type.llvm_type->getIntegerBitWidth();

        const unsigned to_bits = to_type->getIntegerBitWidth();
        if (from_bits > to_bits)
            return fold_cast(Instruction::Trunc, value, to_type);

        if (from_bits == to_bits)
            return value;

        return fold_cast(extends_with_zero(from_type) ? Instruction::ZExt : Instruction::SExt, value, to_type);
    }

    Constant* resize_constant_float(Constant* value, Type* to_type)
    {
        const unsigned from_bits = value->getType()->getPrimitiveSizeInBits();

        const unsigned to_bits = to_type->getPrimitiveSizeInBits();
        if (from_bits == to_bits)
            return value;

        return fold_cast(from_bits < to_bits ? Instruction::FPExt : Instruction::FPTrunc, value, to_type);
    }

    Constant* constant_integer_to_pointer(Constant* value, const TypeInfo& from_type, Type* to_type)
    {
        Type* address_type = m_module->getDataLayout().getIntPtrType(to_type);
        if (from_type.llvm_type->getIntegerBitWidth() < address_type->getIntegerBitWidth())
            value = resize_constant_integer(value, from_type, address_type);

        return fold_cast(Instruction::IntToPtr, value, to_type);
    }

    Constant* constant_cast(
        Constant* value,
        const TypeInfo& from_type,
        const TypeInfo& to_type,
        const SourceLocation& line = {}
    )
    {
        if (from_type == to_type)
            return value;

        if (to_type.function_info && !from_type.function_info)
            error("Cannot assign non-function pointer to function pointer", line);

        Type* from = from_type.llvm_type;
        Type* to = to_type.llvm_type;

        if (from->isPointerTy() && to->isPointerTy())
            return from_type.pointee_type == to_type.pointee_type ? value : fold_cast(Instruction::BitCast, value, to);

        if (from->isIntegerTy() && to->isIntegerTy())
            return resize_constant_integer(value, from_type, to);

        if (from->isFloatingPointTy() && to->isFloatingPointTy())
            return resize_constant_float(value, to);

        if (from->isIntegerTy() && to->isFloatingPointTy())
            return fold_cast(extends_with_zero(from_type) ? Instruction::UIToFP : Instruction::SIToFP, value, to);

        if (from->isFloatingPointTy() && to->isIntegerTy())
            return fold_cast(to_type.is_unsigned ? Instruction::FPToUI : Instruction::FPToSI, value, to);

        if (from->isIntegerTy() && to->isPointerTy())
            return constant_integer_to_pointer(value, from_type, to);

        if (from->isPointerTy() && to->isIntegerTy())
            return fold_cast(Instruction::PtrToInt, value, to);

        const std::string from_name = "'" + type_display_name(from_type) + "'";
        const std::string to_name = "'" + type_display_name(to_type) + "'";
        throw make_error("Cannot convert " + from_name + " to " + to_name + " in a constant expression", line)
            .with_label("this is " + from_name);
    }

    void register_builtin_types(void)
    {
        m_types.any_type = StructType::create(m_context, {m_builder.getInt64Ty(), m_builder.getPtrTy()}, "any");

        StructInfo& info = m_types.structs["any"];
        info.type = m_types.any_type;
        info.field_indices = {{"type", 0}, {"data", 1}};

        info.field_types = {
            {"type", type_id_type()},
            {"data", TypeInfo(m_builder.getPtrTy(), false, false, m_builder.getInt8Ty(), nullptr, {false})}
        };
    }

    TypeInfo type_id_type(void) { return TypeInfo(m_builder.getInt64Ty(), true); }

    bool is_any_type(const TypeInfo& type) const { return type.llvm_type == m_types.any_type; }

    const StructInfo* find_pack_info(const TypeInfo& type) const
    {
        if (!type.llvm_type->isStructTy())
            return nullptr;

        const StructInfo* info = find_struct_info(type.llvm_type);

        return info && info->is_pack ? info : nullptr;
    }

    TypeInfo get_pack_type(const TypeInfo& element)
    {
        std::string name = ".." + mangle_type_suffix(element);
        auto found = m_types.structs.find(name);
        if (found != m_types.structs.end())
            return TypeInfo(found->second.type, false);

        StructInfo& info = m_types.structs[name];
        info.type = StructType::create(m_context, {m_builder.getPtrTy(), m_builder.getInt64Ty()}, name);
        info.field_indices = {{"data", 0}, {"len", 1}};

        info.field_types = {
            {"data", TypeInfo(m_builder.getPtrTy(), false, false, element.llvm_type, nullptr, {false})},
            {"len", TypeInfo(m_builder.getInt64Ty(), true)}
        };

        info.is_pack = true;
        info.pack_element = element;
        info.pack_element.is_const = false;

        return TypeInfo(info.type, false);
    }

    uint64_t type_id_of(const TypeInfo& type) const
    {
        std::string key = mangle_type_suffix(type);

        if (!type.enum_name.empty())
            key += "#e" + type.enum_name;

        if (is_multi_level_pointer(type))
            key += "#d" + std::to_string(type.pointer_const.size());

        uint64_t hash = 14695981039346656037ull;

        for (char character : key)
        {
            hash ^= (uint8_t)character;
            hash *= 1099511628211ull;
        }

        hash &= ~(1ull << 63);

        if (type.llvm_type->isPointerTy())
            hash |= 1ull << 63;

        return hash;
    }

    const TypeInfo* generic_value_binding(const std::string& name) const
    {
        auto found = m_generics.type_bindings.find(name);
        return found != m_generics.type_bindings.end() && found->second.generic_value ? &found->second : nullptr;
    }

    TypedValue generic_value_constant(const TypeInfo& bound)
    {
        TypeInfo type = bound;
        type.generic_value.reset();

        return TypedValue(ConstantInt::get(type.llvm_type, (uint64_t)*bound.generic_value, !type.is_unsigned), type);
    }

    std::string generic_value_text(const TypeInfo& type) const
    {
        const int64_t value = *type.generic_value;

        if (type.llvm_type->isIntegerTy(1))
            return value ? "true" : "false";

        if (auto found = m_types.enums.find(type.enum_name); found != m_types.enums.end())
            for (const auto& [variant, number] : found->second.values)
                if (number == value)
                    return variant;

        return type.is_unsigned ? std::to_string((uint64_t)value) : std::to_string(value);
    }

    bool is_value_name(const std::string& name)
    {
        return is_local_variable(name) || generic_value_binding(name) || has_symbol(m_globals.variables, name) ||
            has_symbol(m_functions.overloads, name) || has_symbol(m_generics.procedures, name);
    }

    bool is_type_name(const std::string& name)
    {
        bool is_unsigned;
        return get_builtin_type(name, is_unsigned) || (m_generics.type_bindings.count(name) && !generic_value_binding(name)) ||
            has_symbol(m_types.structs, name) ||
            has_symbol(m_types.enums, name) || has_symbol(m_types.aliases, name) || has_symbol(m_generics.structs, name) ||
            has_symbol(m_generics.enums, name);
    }

    std::optional<TypedValue> try_type_name_as_value(Identifier* id)
    {
        if (!id->generic_arguments.empty() || is_value_name(id->name) || !is_type_name(id->name))
            return std::nullopt;

        TypeNode node;
        node.name = id->name;
        static_cast<SourceLocation&>(node) = *id;

        return type_id_value(resolve_type(&node));
    }

    TypedValue type_id_value(const TypeInfo& type)
    {
        type_info_global(type);
        return TypedValue(m_builder.getInt64(type_id_of(type)), type_id_type());
    }

    bool typeof_names_type(TypeofExpression* expression)
    {
        if (!expression->type)
            return false;

        return !expression->operand || (!is_value_name(expression->type->name) && is_type_name(expression->type->name));
    }

    TypedValue evaluate_typeof(TypeofExpression* expression)
    {
        if (typeof_names_type(expression))
            return type_id_value(resolve_type(expression->type.get()));

        TypeInfo static_type = infer_expression_type(expression->operand.get());
        if (is_any_type(static_type))
        {
            TypedValue boxed = evaluate_r_value(expression->operand.get());
            return TypedValue(m_builder.CreateExtractValue(boxed.value, 0), type_id_type());
        }

        return type_id_value(static_type);
    }

    Value* create_entry_alloca(Type* type, const std::string& name)
    {
        Function* function = m_builder.GetInsertBlock()->getParent();
        IRBuilder<> entry(&function->getEntryBlock(), function->getEntryBlock().begin());

        return entry.CreateAlloca(type, nullptr, name);
    }

    TypedValue box_any(const TypedValue& value, const SourceLocation& line)
    {
        if (value.type.llvm_type->isVoidTy())
            error("Cannot convert a value of type void to 'any'", line);

        Value* slot = create_entry_alloca(value.type.llvm_type, "any.value");
        m_builder.CreateStore(value.value, slot);

        Value* boxed = PoisonValue::get(m_types.any_type);
        type_info_global(value.type);
        boxed = m_builder.CreateInsertValue(boxed, m_builder.getInt64(type_id_of(value.type)), 0);
        boxed = m_builder.CreateInsertValue(boxed, slot, 1);

        return TypedValue(boxed, TypeInfo(m_types.any_type, false));
    }

    static std::string type_info_symbol(uint64_t id)
    {
        char buffer[32];
        snprintf(buffer, sizeof(buffer), "__floof.ti.%016llx", (unsigned long long)id);

        return buffer;
    }

    StructInfo& builtin_struct(const std::string& name)
    {
        import_indexed(name, DeclarationKind::Struct);

        auto found = m_types.structs.find(name);
        if (found == m_types.structs.end())
            error("The builtin type '" + name + "' is missing");

        if (found->second.type->isOpaque())
            define_pending_struct(name);

        return found->second;
    }

    EnumInfo& builtin_enum(const std::string& name)
    {
        import_indexed(name, DeclarationKind::Enum);

        auto found = m_types.enums.find(name);
        if (found == m_types.enums.end())
            error("The builtin type '" + name + "' is missing");

        define_pending_enum(name);

        return found->second;
    }

    TypeInfo type_info_pointer_type(void)
    {
        return TypeInfo(m_builder.getPtrTy(), false, false, builtin_struct("TypeInfo").type, nullptr, {false});
    }

    Constant* reflect_string(const std::string& text)
    {
        GlobalVariable*& slot = m_reflect.strings[text];
        if (!slot)
        {
            Constant* data = ConstantDataArray::getString(m_context, text);
            slot = new GlobalVariable(*m_module, data->getType(), true, GlobalValue::PrivateLinkage, data, ".ti.str");
            slot->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
            slot->setAlignment(Align(1));
        }

        return slot;
    }

    Constant* reflect_array(Type* element_type, const std::vector<Constant*>& elements)
    {
        if (elements.empty())
            return ConstantPointerNull::get(m_builder.getPtrTy());

        auto* type = ArrayType::get(element_type, elements.size());
        auto* global = new GlobalVariable(*m_module, type, true, GlobalValue::PrivateLinkage,
            ConstantArray::get(type, elements), ".ti.data");

        global->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);

        return global;
    }

    Constant* struct_constant(const StructInfo& info, const std::vector<std::pair<std::string, Constant*>>& values)
    {
        std::vector<Constant*> elements;

        for (unsigned i = 0; i < info.type->getNumElements(); i++)
            elements.push_back(Constant::getNullValue(info.type->getElementType(i)));

        for (const auto& [name, value] : values)
            elements[info.field_indices.at(name)] = value;

        return ConstantStruct::get(info.type, elements);
    }

    Constant* layout_constant(std::vector<std::pair<uint64_t, Constant*>> parts, uint64_t size)
    {
        const DataLayout& data_layout = m_module->getDataLayout();

        std::stable_sort(parts.begin(), parts.end(), [](const auto& left, const auto& right) {
            return left.first < right.first;
        });

        std::vector<Constant*> elements;
        uint64_t position = 0;

        auto pad = [&](uint64_t bytes)
        {
            if (bytes)
                elements.push_back(ConstantAggregateZero::get(ArrayType::get(m_builder.getInt8Ty(), bytes)));
        };

        for (const auto& [offset, value] : parts)
        {
            pad(offset - position);
            elements.push_back(value);
            position = offset + data_layout.getTypeAllocSize(value->getType());
        }

        pad(size - position);

        return ConstantStruct::getAnon(m_context, elements, true);
    }

    std::optional<TypeInfo> pointer_element(const TypeInfo& type)
    {
        if (is_multi_level_pointer(type))
            return peel_pointer_level(type);

        if (!type.pointee_type)
            return std::nullopt;

        return TypeInfo(type.pointee_type, type.is_unsigned);
    }

    TypeInfo array_element(const TypeInfo& type)
    {
        return TypeInfo(type.llvm_type->getArrayElementType(), type.is_unsigned, false, type.pointee_type,
            type.function_info, type.pointer_const);
    }

    std::string reflect_generic_name(const std::string& name, const std::vector<TypeInfo>& arguments)
    {
        if (arguments.empty())
            return name;

        std::string text = name + "<";

        for (size_t i = 0; i < arguments.size(); i++)
            text += (i ? ", " : "") + reflect_name(arguments[i]);

        return text + ">";
    }

    std::string reflect_function_name(const FunctionInfo& function)
    {
        std::string text = reflect_name(function.return_type) + " (";

        for (size_t i = 0; i < function.parameter_types.size(); i++)
            text += (i ? ", " : "") + reflect_name(function.parameter_types[i]);

        return text + ")";
    }

    std::string reflect_scalar_name(const TypeInfo& type)
    {
        const Type* llvm_type = type.llvm_type;
        if (llvm_type->isVoidTy())
            return "void";

        if (llvm_type->isIntegerTy(1))
            return "bool";

        if (llvm_type->isIntegerTy(8) && !type.is_unsigned)
            return "char";

        if (llvm_type->isIntegerTy())
            return (type.is_unsigned ? "u" : "i") + std::to_string(llvm_type->getIntegerBitWidth());

        if (llvm_type->isFloatTy())
            return "f32";

        if (llvm_type->isDoubleTy())
            return "f64";

        return "";
    }

    std::string reflect_aggregate_name(const TypeInfo& type)
    {
        if (is_any_type(type))
            return "any";

        if (const StructInfo* pack = find_pack_info(type))
            return ".." + reflect_name(pack->pack_element);

        if (EnumInfo* tagged = tagged_enum_of(type.llvm_type))
            return reflect_generic_name(tagged->short_name, tagged->generic_arguments);

        const StructInfo* info = find_struct_info(type.llvm_type);
        if (!info)
            return "?";

        if (info->generic_declaration)
            return reflect_generic_name(info->generic_declaration->name, info->generic_arguments);

        if (info->declaration)
            return reflect_generic_name(info->declaration->name, info->generic_arguments);

        return reflect_generic_name(struct_name_for(type.llvm_type), info->generic_arguments);
    }

    std::string reflect_name(const TypeInfo& type)
    {
        if (type.generic_value)
            return generic_value_text(type);

        if (!type.enum_name.empty())
            if (auto found = m_types.enums.find(type.enum_name); found != m_types.enums.end())
                return reflect_generic_name(found->second.short_name, found->second.generic_arguments);

        if (const std::string scalar = reflect_scalar_name(type); !scalar.empty())
            return scalar;

        const Type* llvm_type = type.llvm_type;
        if (llvm_type->isPointerTy() && type.function_info)
            return reflect_function_name(*type.function_info);

        if (llvm_type->isPointerTy())
        {
            const std::optional<TypeInfo> element = pointer_element(type);
            return (element ? reflect_name(*element) : "void") + "*";
        }

        if (llvm_type->isArrayTy())
            return reflect_name(array_element(type)) + "[" + std::to_string(llvm_type->getArrayNumElements()) + "]";

        return reflect_aggregate_name(type);
    }

    Constant* reflect_enum_value(
        const StructInfo& value_info,
        const std::string& name,
        int64_t tag,
        const std::vector<Constant*>& fields,
        Type* field_type
    )
    {
        return struct_constant(value_info, {
            {"name", reflect_string(name)},
            {"tag", m_builder.getInt64(tag)},
            {"fields", reflect_array(field_type, fields)},
            {"count", m_builder.getInt64(fields.size())},
        });
    }

    struct ReflectedKind
    {
        std::string variant;
        std::vector<Constant*> payload;
    };

    ReflectedKind reflect_plain_enum(const EnumInfo& info)
    {
        const StructInfo& value_struct = builtin_struct("EnumValue");
        Type* field_type = builtin_struct("StructField").type;

        std::vector<Constant*> values;

        for (const auto& name : info.order)
            values.push_back(reflect_enum_value(value_struct, name, info.values.at(name), {}, field_type));

        return {"Enum", {
            type_info_global(info.base_type),
            reflect_array(value_struct.type, values),
            m_builder.getInt64(values.size()),
            m_builder.getInt64(0),
        }};
    }

    Constant* reflect_field(const std::string& name, const TypeInfo& type, uint64_t offset)
    {
        return struct_constant(builtin_struct("StructField"), {
            {"name", reflect_string(name)},
            {"type", type_info_global(type)},
            {"offset", m_builder.getInt64(offset)},
        });
    }

    std::vector<Constant*> reflect_variant_fields(const EnumInfo& info, size_t variant_index, uint64_t payload_offset)
    {
        const EnumVariant& variant = info.variants.at(info.order[variant_index]);
        const std::vector<std::string>& names = info.declaration->values[variant_index].payload_names;
        const StructLayout* layout = m_module->getDataLayout().getStructLayout(variant.payload);

        std::vector<Constant*> fields;
        for (size_t i = 0; i < variant.fields.size(); i++)
        {
            const std::string name = i < names.size() ? names[i] : "";
            fields.push_back(reflect_field(name, variant.fields[i], payload_offset + layout->getElementOffset((unsigned)i)));
        }

        return fields;
    }

    ReflectedKind reflect_tagged_enum(const EnumInfo& info)
    {
        const StructInfo& value_struct = builtin_struct("EnumValue");
        Type* field_type = builtin_struct("StructField").type;
        const StructLayout* layout = m_module->getDataLayout().getStructLayout(info.tagged_type);
        const uint64_t payload_offset = layout->getElementOffset(info.payload_index);
        const uint64_t tag_offset = layout->getElementOffset(info.tag_index);

        std::vector<Constant*> values;

        for (size_t i = 0; i < info.order.size(); i++)
        {
            const std::string& name = info.order[i];
            const std::vector<Constant*> fields = reflect_variant_fields(info, i, payload_offset);
            values.push_back(reflect_enum_value(value_struct, name, info.values.at(name), fields, field_type));
        }

        return {"Enum", {
            type_info_global(info.base_type),
            reflect_array(value_struct.type, values),
            m_builder.getInt64(values.size()),
            m_builder.getInt64(tag_offset),
        }};
    }

    ReflectedKind reflect_function(const FunctionInfo& info)
    {
        std::vector<Constant*> parameters;

        for (const auto& parameter : info.parameter_types)
            parameters.push_back(type_info_global(parameter));

        return {"Function", {
            type_info_global(info.return_type),
            reflect_array(m_builder.getPtrTy(), parameters),
            m_builder.getInt64(parameters.size()),
        }};
    }

    ReflectedKind reflect_struct(const StructInfo& info)
    {
        std::vector<Constant*> fields;
        bool is_packed = false;

        if (info.declaration && has_known_size(info.type))
        {
            const StructLayout* layout = m_module->getDataLayout().getStructLayout(info.type);
            is_packed = has_attribute(info.declaration->attributes, "packed");

            for (const auto& field : info.declaration->fields)
            {
                const uint64_t offset = layout->getElementOffset(info.field_indices.at(field->name));
                fields.push_back(reflect_field(field->name, info.field_types.at(field->name), offset));
            }
        }

        return {"Struct", {
            reflect_array(builtin_struct("StructField").type, fields),
            m_builder.getInt64(fields.size()),
            m_builder.getInt1(is_packed),
        }};
    }

    ReflectedKind reflect_pointer(const TypeInfo& type)
    {
        std::optional<TypeInfo> element = pointer_element(type);
        if (element)
            return {"Pointer", {type_info_global(*element)}};

        return {"Pointer", {ConstantPointerNull::get(m_builder.getPtrTy())}};
    }

    ReflectedKind reflect_kind(const TypeInfo& type)
    {
        if (auto found = m_types.enums.find(type.enum_name); !type.enum_name.empty() && found != m_types.enums.end())
            return reflect_plain_enum(found->second);

        Type* llvm_type = type.llvm_type;
        if (llvm_type->isIntegerTy(1))
            return {"Bool", {}};

        if (llvm_type->isIntegerTy())
            return {"Integer", {m_builder.getInt1(!type.is_unsigned)}};

        if (llvm_type->isFloatingPointTy())
            return {"Float", {}};

        if (llvm_type->isPointerTy())
            return type.function_info ? reflect_function(*type.function_info) : reflect_pointer(type);

        if (llvm_type->isArrayTy())
            return {"Array", {type_info_global(array_element(type)), m_builder.getInt64(llvm_type->getArrayNumElements())}};

        if (is_any_type(type))
            return {"Any", {}};

        if (const StructInfo* pack = find_pack_info(type))
            return {"Pack", {type_info_global(pack->pack_element)}};

        if (const EnumInfo* tagged = tagged_enum_of(llvm_type))
            return reflect_tagged_enum(*tagged);

        if (const StructInfo* info = find_struct_info(llvm_type))
            return reflect_struct(*info);

        return {"Void", {}};
    }

    static bool has_known_size(Type* type)
    {
        auto* struct_type = dyn_cast<StructType>(type);
        return type->isSized() && !(struct_type && struct_type->isOpaque());
    }

    Constant* type_info_initializer(const TypeInfo& type, uint64_t id)
    {
        const ReflectedKind kind = reflect_kind(type);
        const StructInfo& info_struct = builtin_struct("TypeInfo");
        const EnumInfo& kind_enum = builtin_enum("TypeKind");
        const DataLayout& data_layout = m_module->getDataLayout();
        const StructLayout* info_layout = data_layout.getStructLayout(info_struct.type);
        const StructLayout* kind_layout = data_layout.getStructLayout(kind_enum.tagged_type);

        const bool is_sized = has_known_size(type.llvm_type);
        const uint64_t size = is_sized ? data_layout.getTypeAllocSize(type.llvm_type) : 0;
        const uint64_t align = is_sized ? data_layout.getABITypeAlign(type.llvm_type).value() : 1;

        auto field_offset = [&](const char* field)
        {
            return info_layout->getElementOffset(info_struct.field_indices.at(field));
        };

        const uint64_t payload_offset = field_offset("kind") + kind_layout->getElementOffset(kind_enum.payload_index);
        const uint64_t tag_offset = field_offset("kind") + kind_layout->getElementOffset(kind_enum.tag_index);
        StructType* payload_type = kind_enum.variants.at(kind.variant).payload;

        return layout_constant({
            {field_offset("id"), m_builder.getInt64(id)},
            {field_offset("name"), reflect_string(reflect_name(type))},
            {field_offset("size"), m_builder.getInt64(size)},
            {field_offset("align"), m_builder.getInt64(align)},
            {payload_offset, ConstantStruct::get(payload_type, kind.payload)},
            {tag_offset, enum_tag(kind_enum, kind.variant)},
        }, data_layout.getTypeAllocSize(info_struct.type));
    }

    GlobalVariable* create_type_info_placeholder(const std::string& symbol)
    {
        return new GlobalVariable(
            *m_module, m_builder.getInt8Ty(), true, GlobalValue::ExternalLinkage, nullptr, symbol + ".pending"
        );
    }

    GlobalVariable* define_type_info(Constant* initializer, GlobalVariable* placeholder, const std::string& symbol)
    {
        auto* global =
            new GlobalVariable(*m_module, initializer->getType(), true, GlobalValue::WeakODRLinkage, initializer, "");

        global->setAlignment(m_module->getDataLayout().getABITypeAlign(builtin_struct("TypeInfo").type));

        placeholder->replaceAllUsesWith(global);
        placeholder->eraseFromParent();
        global->setName(symbol);

        if (!m_module->getTargetTriple().isOSBinFormatMachO())
            global->setComdat(m_module->getOrInsertComdat(symbol));

        return global;
    }

    Constant* type_info_global(const TypeInfo& type)
    {
        TypeInfo reflected_type = type;
        reflected_type.is_const = false;
        const uint64_t id = type_id_of(reflected_type);
        if (auto found = m_reflect.globals.find(id); found != m_reflect.globals.end())
            return found->second;

        const std::string symbol = type_info_symbol(id);
        GlobalVariable* placeholder = create_type_info_placeholder(symbol);
        m_reflect.globals[id] = placeholder;

        Constant* initializer = type_info_initializer(reflected_type, id);
        GlobalVariable* global = define_type_info(initializer, placeholder, symbol);
        m_reflect.globals[id] = global;
        m_reflect.defined.insert(id);

        return global;
    }

    Value* lookup_type_info(Value* id)
    {
        Function* lookup = m_module->getFunction("__floof.typeinfo");
        if (!lookup)
            lookup = Function::Create(FunctionType::get(m_builder.getPtrTy(), {m_builder.getInt64Ty()}, false),
                GlobalValue::ExternalLinkage, "__floof.typeinfo", *m_module);

        return m_builder.CreateCall(lookup, {id});
    }

    std::optional<TypeInfo> static_typeinfo_operand(TypeinfoExpression* expression, bool constant)
    {
        if (typeof_names_type(expression))
            return resolve_type(expression->type.get());

        auto* inner = dynamic_cast<TypeofExpression*>(expression->operand.get());
        if (!inner || dynamic_cast<TypeinfoExpression*>(inner))
            return std::nullopt;

        if (typeof_names_type(inner))
            return resolve_type(inner->type.get());

        if (constant)
            return std::nullopt;

        TypeInfo type = infer_expression_type(inner->operand.get());
        if (is_any_type(type))
            return std::nullopt;

        return type;
    }

    TypedValue evaluate_typeinfo(TypeinfoExpression* expression)
    {
        TypeInfo result = type_info_pointer_type();

        if (std::optional<TypeInfo> type = static_typeinfo_operand(expression, false))
            return TypedValue(type_info_global(*type), result);

        TypedValue value = evaluate_r_value(expression->operand.get());
        if (is_any_type(value.type))
            value = TypedValue(m_builder.CreateExtractValue(value.value, 0), type_id_type());
        else if (!value.type.llvm_type->isIntegerTy(64))
            error("typeinfo takes a type, a typeid or an any; for the type of a value, write typeinfo(typeof(x))",
                *expression);

        return TypedValue(lookup_type_info(value.value), result);
    }

    TypedValue build_pack(const FunctionInfo& function_info, const std::vector<TypedValue>& values, const SourceLocation& line)
    {
        const TypeInfo& pack_type = function_info.parameter_types.back();
        Value* data = ConstantPointerNull::get(m_builder.getPtrTy());

        if (!values.empty())
        {
            auto* array_type = ArrayType::get(function_info.pack_element.llvm_type, values.size());
            data = create_entry_alloca(array_type, "pack");

            for (size_t i = 0; i < values.size(); i++)
            {
                TypedValue element = cast_if_needed(values[i], function_info.pack_element, line);
                m_builder.CreateStore(element.value, m_builder.CreateConstInBoundsGEP2_64(array_type, data, 0, i));
            }
        }

        Value* pack = PoisonValue::get(pack_type.llvm_type);
        pack = m_builder.CreateInsertValue(pack, data, 0);
        pack = m_builder.CreateInsertValue(pack, m_builder.getInt64(values.size()), 1);

        return TypedValue(pack, pack_type);
    }

    std::string mangle_function_suffix(const FunctionInfo& function) const
    {
        std::string text = "fn";

        for (const auto& parameter : function.parameter_types)
            text += "_" + mangle_type_suffix(parameter);

        return text + "_r" + mangle_type_suffix(function.return_type);
    }

    std::string mangle_struct_suffix(Type* type) const
    {
        const std::string name = struct_name_for(type);
        return "s_" + (name == "<unknown>" ? type->getStructName().str() : name);
    }

    std::string mangle_type_suffix(const TypeInfo& type) const
    {
        if (type.generic_value)
            return generic_value_text(type);

        Type* llvm_type = type.llvm_type;
        if (llvm_type->isPointerTy() && type.function_info)
            return mangle_function_suffix(*type.function_info);

        if (llvm_type->isIntegerTy())
            return (type.is_unsigned ? "u" : "i") + std::to_string(llvm_type->getIntegerBitWidth());

        if (llvm_type->isFloatTy())
            return "f32";

        if (llvm_type->isDoubleTy())
            return "f64";

        if (llvm_type->isVoidTy())
            return "void";

        if (llvm_type->isPointerTy() && type.pointee_type)
            return "ptr_" + mangle_type_suffix(TypeInfo(type.pointee_type, type.is_unsigned));

        if (llvm_type->isPointerTy())
            return "ptr";

        if (llvm_type->isArrayTy())
            return "arr" + std::to_string(llvm_type->getArrayNumElements()) + "_" +
                mangle_type_suffix(TypeInfo(llvm_type->getArrayElementType(), type.is_unsigned));

        if (llvm_type->isStructTy())
            return mangle_struct_suffix(llvm_type);

        return "t";
    }

    std::string mangle_overload_name(const std::string& base_name, const std::vector<TypeInfo>& parameter_types) const
    {
        std::string mangled = base_name;

        for (const auto& parameter : parameter_types)
            mangled += "__" + mangle_type_suffix(parameter);

        return mangled;
    }

    bool signatures_conflict(const std::vector<TypeInfo>& left, const std::vector<TypeInfo>& right) const
    {
        if (left.size() != right.size())
            return false;

        for (size_t i = 0; i < left.size(); i++)
            if (left[i] != right[i])
                return false;

        return true;
    }

    const FunctionInfo* find_matching_extern(
        const std::vector<FunctionInfo>& overloads,
        const ProcedureDeclaration* procedure,
        const std::vector<TypeInfo>& parameter_types
    )
    {
        if (!procedure->is_extern)
            return nullptr;

        for (const auto& existing : overloads)
            if (existing.is_extern && signatures_conflict(existing.parameter_types, parameter_types))
                return &existing;

        return nullptr;
    }

    void reject_conflicting_overload(
        const std::vector<FunctionInfo>& overloads,
        const ProcedureDeclaration* procedure,
        const std::vector<TypeInfo>& parameter_types
    )
    {
        for (const auto& existing : overloads)
            if (signatures_conflict(existing.parameter_types, parameter_types))
                error(
                    "Function '" + procedure->name + "' is already declared with this exact "
                    "parameter list; overloads must differ in parameter types",
                    *procedure
                );

        for (const auto& existing : overloads)
            if (existing.is_extern || procedure->is_extern)
                error("Extern function '" + procedure->name + "' cannot be overloaded", *procedure);
    }

    Function* create_function(
        const ProcedureDeclaration* procedure,
        FunctionType* type,
        GlobalValue::LinkageTypes linkage,
        const std::vector<TypeInfo>& parameter_types
    )
    {
        const bool keeps_name = procedure->is_extern || procedure->name == "main";
        const std::string symbol_name = keeps_name
            ? procedure->name
            : mangle_overload_name(qualify_name(procedure->module_scope, procedure->name), parameter_types);

        Function* existing = procedure->is_extern ? m_module->getFunction(symbol_name) : nullptr;
        if (!existing)
            return Function::Create(type, linkage, symbol_name, m_module.get());

        if (existing->getFunctionType() != type)
            error("Extern function '" + procedure->name + "' is declared elsewhere with a different signature", *procedure);

        return existing;
    }

    static void name_function_arguments(Function* function, const ProcedureDeclaration* procedure)
    {
        unsigned index = 0;

        for (auto& argument : function->args())
            argument.setName(procedure->parameters[index++].name);
    }

    FunctionInfo declare_function(const ProcedureDeclaration* procedure, GlobalValue::LinkageTypes linkage)
    {
        ScopeGuard guard(*this, procedure->module_scope);
        std::vector<Type*> parameter_llvm_types;
        std::vector<TypeInfo> parameter_types;
        std::vector<ExpressionNode*> default_values;

        for (const auto& parameter : procedure->parameters)
        {
            TypeInfo parameter_type = resolve_parameter_type(parameter);
            parameter_llvm_types.push_back(parameter_type.llvm_type);
            parameter_types.push_back(parameter_type);
            default_values.push_back(parameter.default_value.get());
        }

        TypeInfo return_type = resolve_return_type(procedure->return_type.get());

        auto& overloads = m_functions.overloads[qualify_name(procedure->module_scope, procedure->name)];
        if (const FunctionInfo* existing = find_matching_extern(overloads, procedure, parameter_types))
            return *existing;

        reject_conflicting_overload(overloads, procedure, parameter_types);

        auto* function_type = FunctionType::get(return_type.llvm_type, parameter_llvm_types, procedure->is_variadic_call);
        std::shared_ptr<cabi::FunctionAbi> abi;

        if (procedure->is_c_abi)
        {
            abi = std::make_shared<cabi::FunctionAbi>(lower_extern_signature(procedure, return_type, parameter_types));
            function_type = abi->lowered_type;
        }

        Function* function = create_function(procedure, function_type, linkage, parameter_types);
        apply_procedure_attributes(function, procedure, return_type.llvm_type);

        if (abi)
            apply_abi_attributes(function, *abi);
        else
            name_function_arguments(function, procedure);

        FunctionInfo info(
            function, parameter_types, return_type, procedure->is_variadic_call, std::move(default_values), procedure->name,
            procedure->is_extern
        );

        info.abi = abi;
        info.module_scope = procedure->module_scope;
        info.declaration = procedure;
        set_pack_info(info, procedure);
        overloads.push_back(info);

        return info;
    }

    static CallingConv::ID resolve_call_convention(const std::string& name)
    {
        if (name == "stdcall")
            return CallingConv::X86_StdCall;

        if (name == "fastcall")
            return CallingConv::X86_FastCall;

        if (name == "vectorcall")
            return CallingConv::X86_VectorCall;

        if (name == "thiscall")
            return CallingConv::X86_ThisCall;

        if (name == "win64")
            return CallingConv::Win64;

        if (name == "sysv")
            return CallingConv::X86_64_SysV;

        return CallingConv::C;
    }

    CallingConv::ID procedure_call_convention(const ProcedureDeclaration* procedure)
    {
        const AttributeNode* convention = find_attribute(procedure->attributes, "callconv");
        if (!convention || !m_module->getTargetTriple().isX86())
            return CallingConv::C;

        return resolve_call_convention(convention->arguments[0].value);
    }

    cabi::FunctionAbi lower_extern_signature(
        const ProcedureDeclaration* procedure,
        const TypeInfo& return_type,
        const std::vector<TypeInfo>& parameter_types
    )
    {
        const Triple& triple = m_module->getTargetTriple();
        cabi::Flavor flavor = cabi::flavor_for(triple, procedure_call_convention(procedure));

        std::vector<cabi::ParameterType> parameters;

        for (const auto& parameter : parameter_types)
            parameters.push_back({parameter.llvm_type, parameter.is_unsigned});

        return cabi::lower(
            flavor,
            m_module->getDataLayout(),
            m_context,
            {return_type.llvm_type, return_type.is_unsigned},
            parameters,
            procedure->is_variadic_call
        );
    }

    static void add_extension_attribute(AttrBuilder& builder, cabi::Extension extension)
    {
        if (extension == cabi::Extension::ZExtension)
            builder.addAttribute(llvm::Attribute::ZExt);

        if (extension == cabi::Extension::SExtension)
            builder.addAttribute(llvm::Attribute::SExt);
    }

    llvm::AttributeList add_return_attributes(const cabi::ArgumentInfo& return_value, llvm::AttributeList attributes)
    {
        AttrBuilder builder(m_context);
        add_extension_attribute(builder, return_value.extension);

        return builder.hasAttributes() ? attributes.addRetAttributes(m_context, builder) : attributes;
    }

    AttrBuilder struct_return_attributes(const cabi::ArgumentInfo& return_value)
    {
        AttrBuilder builder(m_context);
        builder.addStructRetAttr(return_value.type);
        builder.addAttribute(llvm::Attribute::NoAlias);
        builder.addAlignmentAttr(Align(return_value.align));

        return builder;
    }

    AttrBuilder parameter_attributes(const cabi::ArgumentInfo& parameter)
    {
        AttrBuilder builder(m_context);

        if (parameter.kind == cabi::ArgumentKind::Direct)
            add_extension_attribute(builder, parameter.extension);

        if (parameter.kind == cabi::ArgumentKind::Indirect && parameter.by_value)
        {
            builder.addByValAttr(parameter.type);
            builder.addAlignmentAttr(Align(parameter.align));
        }

        return builder;
    }

    static unsigned lowered_argument_count(const cabi::ArgumentInfo& parameter)
    {
        if (parameter.kind == cabi::ArgumentKind::Ignore)
            return 0;

        if (parameter.kind == cabi::ArgumentKind::Coerce)
            if (auto* struct_type = dyn_cast<StructType>(parameter.coerce_type))
                return struct_type->getNumElements();

        return 1;
    }

    llvm::AttributeList build_abi_attributes(const cabi::FunctionAbi& abi, llvm::AttributeList base)
    {
        llvm::AttributeList attributes = add_return_attributes(abi.return_value, base);
        unsigned argument_number = 0;

        if (abi.return_value.kind == cabi::ArgumentKind::Indirect)
        {
            const AttrBuilder builder = struct_return_attributes(abi.return_value);
            attributes = attributes.addParamAttributes(m_context, argument_number++, builder);
        }

        for (const auto& parameter : abi.parameters)
        {
            const AttrBuilder builder = parameter_attributes(parameter);
            if (builder.hasAttributes())
                attributes = attributes.addParamAttributes(m_context, argument_number, builder);

            argument_number += lowered_argument_count(parameter);
        }

        return attributes;
    }

    void apply_abi_attributes(Function* function, const cabi::FunctionAbi& abi)
    {
        function->setAttributes(build_abi_attributes(abi, function->getAttributes()));
    }

    AllocaInst* create_coerce_slot(Type* type, Type* coerce_type, const std::string& name)
    {
        const DataLayout& data_layout = m_module->getDataLayout();
        Type* slot_type = data_layout.getTypeAllocSize(coerce_type) > data_layout.getTypeAllocSize(type) ? coerce_type : type;
        auto* slot = cast<AllocaInst>(create_entry_alloca(slot_type, name));
        slot->setAlignment(std::max(data_layout.getABITypeAlign(type), data_layout.getABITypeAlign(coerce_type)));

        return slot;
    }

    void apply_procedure_attributes(Function* function, const ProcedureDeclaration* procedure, Type* return_type)
    {
        if (has_attribute(procedure->attributes, "inline"))
        {
            if (procedure->is_extern)
                error("'@inline' cannot be applied to extern function '" + procedure->name + "'", *procedure);

            function->addFnAttr(llvm::Attribute::AlwaysInline);
        }

        if (has_attribute(procedure->attributes, "noreturn"))
        {
            if (!return_type->isVoidTy())
                error("'@noreturn' function '" + procedure->name + "' must not have a return type", *procedure);

            function->addFnAttr(llvm::Attribute::NoReturn);
        }

        if (const AttributeNode* align = find_attribute(procedure->attributes, "align"))
            function->setAlignment(Align(AttributeResolver::align_value(*align)));

        if (const AttributeNode* convention = find_attribute(procedure->attributes, "callconv"))
            function->setCallingConv(resolve_call_convention(convention->arguments[0].value));
    }

    Value* lower_indirect_argument(const cabi::ArgumentInfo& parameter, Value* argument)
    {
        auto* copy = cast<AllocaInst>(create_entry_alloca(parameter.type, "arg.copy"));
        copy->setAlignment(Align(parameter.align));
        m_builder.CreateStore(argument, copy);

        return copy;
    }

    void lower_coerced_argument(const cabi::ArgumentInfo& parameter, Value* argument, std::vector<Value*>& lowered)
    {
        AllocaInst* slot = create_coerce_slot(parameter.type, parameter.coerce_type, "arg.coerce");
        m_builder.CreateStore(argument, slot);

        auto* struct_type = dyn_cast<StructType>(parameter.coerce_type);
        if (!struct_type)
        {
            lowered.push_back(m_builder.CreateLoad(parameter.coerce_type, slot));
            return;
        }

        for (unsigned i = 0; i < struct_type->getNumElements(); i++)
        {
            Value* part = m_builder.CreateStructGEP(struct_type, slot, i);
            lowered.push_back(m_builder.CreateLoad(struct_type->getElementType(i), part));
        }
    }

    void lower_argument(const cabi::ArgumentInfo& parameter, Value* argument, std::vector<Value*>& lowered)
    {
        switch (parameter.kind)
        {
            case cabi::ArgumentKind::Direct:
                lowered.push_back(argument);
                break;
            case cabi::ArgumentKind::Ignore:
                break;
            case cabi::ArgumentKind::Indirect:
                lowered.push_back(lower_indirect_argument(parameter, argument));
                break;
            case cabi::ArgumentKind::Coerce:
                lower_coerced_argument(parameter, argument, lowered);
                break;
        }
    }

    Value* raise_return_value(const cabi::ArgumentInfo& return_value, CallInst* call, AllocaInst* struct_return_slot)
    {
        switch (return_value.kind)
        {
            case cabi::ArgumentKind::Indirect:
                return m_builder.CreateLoad(return_value.type, struct_return_slot);
            case cabi::ArgumentKind::Coerce:
            {
                AllocaInst* slot = create_coerce_slot(return_value.type, return_value.coerce_type, "ret.coerce");
                m_builder.CreateStore(call, slot);

                return m_builder.CreateLoad(return_value.type, slot);
            }
            case cabi::ArgumentKind::Ignore:
                return Constant::getNullValue(return_value.type);
            default:
                return call;
        }
    }

    CallInst* create_matching_call(Function* function, ArrayRef<Value*> arguments)
    {
        CallInst* call = m_builder.CreateCall(function->getFunctionType(), function, arguments);
        call->setCallingConv(function->getCallingConv());
        call->setAttributes(function->getAttributes());

        if (function->doesNotReturn())
            call->setDoesNotReturn();

        return call;
    }

    Value* create_direct_call(const FunctionInfo& info, ArrayRef<Value*> arguments)
    {
        const cabi::FunctionAbi* abi = info.abi.get();
        if (!abi)
            return create_matching_call(info.function, arguments);

        std::vector<Value*> lowered;
        AllocaInst* struct_return_slot = nullptr;

        if (abi->return_value.kind == cabi::ArgumentKind::Indirect)
        {
            struct_return_slot = cast<AllocaInst>(create_entry_alloca(abi->return_value.type, "sret.tmp"));
            struct_return_slot->setAlignment(Align(abi->return_value.align));
            lowered.push_back(struct_return_slot);
        }

        for (size_t i = 0; i < arguments.size(); i++)
        {
            if (i < abi->parameters.size())
                lower_argument(abi->parameters[i], arguments[i], lowered);
            else
                lowered.push_back(arguments[i]);
        }

        CallInst* call = create_matching_call(info.function, lowered);

        return raise_return_value(abi->return_value, call, struct_return_slot);
    }

    TypeInfo adjust_parameter_type(TypeInfo type)
    {
        return type.llvm_type->isArrayTy() ? decayed_array_type(type) : type;
    }

    TypeInfo resolve_parameter_type(const Parameter& parameter)
    {
        TypeInfo type = resolve_type(parameter.type.get());
        return parameter.is_variadic ? get_pack_type(type) : adjust_parameter_type(type);
    }

    TypeInfo resolve_return_type(TypeNode* node)
    {
        if (!node)
            return TypeInfo(Type::getVoidTy(m_context), false);

        TypeInfo type = resolve_type(node);
        if (type.llvm_type->isArrayTy())
            throw make_error("Functions cannot return arrays", *node)
                .with_help("return a struct that holds the array, or write into a pointer parameter");

        return type;
    }

    void set_pack_info(FunctionInfo& info, const ProcedureDeclaration* procedure)
    {
        info.has_pack = procedure->has_variadic_parameter();
        if (info.has_pack)
            info.pack_element = find_pack_info(info.parameter_types.back())->pack_element;
    }

    static bool same_type_ignoring_const(TypeInfo left, const TypeInfo& right)
    {
        left.is_const = right.is_const;
        return left == right;
    }

    int score_argument_match(const TypeInfo& argument_type, const TypeInfo& parameter_type) const
    {
        const bool is_copied = !argument_type.llvm_type->isPointerTy();
        if (argument_type == parameter_type || (is_copied && same_type_ignoring_const(argument_type, parameter_type)))
            return 0;

        if (is_any_type(parameter_type))
            return is_any_type(argument_type) ? 0 : 2;

        Type* argument = argument_type.llvm_type;
        Type* parameter = parameter_type.llvm_type;

        bool a_numeric = argument->isIntegerTy() || argument->isFloatingPointTy();

        bool p_numeric = parameter->isIntegerTy() || parameter->isFloatingPointTy();
        if (a_numeric && p_numeric)
            return 1;

        if (argument->isPointerTy() && parameter->isPointerTy())
            return 1;

        return -1;
    }

    const FunctionInfo* pick_function_value_overload(
        const std::string& name,
        const TypeInfo* expected_type,
        const SourceLocation& line
    )
    {
        auto* overloads = find_symbol(m_functions.overloads, name);
        if (!overloads)
            return nullptr;

        const auto& candidates = *overloads;
        if (candidates.size() == 1)
            return &candidates[0];

        if (expected_type && expected_type->function_info)
        {
            const FunctionInfo& wanted = *expected_type->function_info;

            for (const auto& candidate : candidates)
                if (signatures_conflict(candidate.parameter_types, wanted.parameter_types))
                    return &candidate;

            error("No overload of '" + name + "' matches the expected function type", line);
        }

        error("'" + name + "' is overloaded; an explicit target type is needed to select "
            "which overload to use as a value", line);
    }

    int score_candidate(const FunctionInfo& candidate, const std::vector<TypeInfo>& argument_types, int spread_index) const
    {
        size_t fixed_count = candidate.parameter_types.size() - (candidate.has_pack ? 1 : 0);
        size_t positional = spread_index >= 0 ? (size_t)spread_index : argument_types.size();

        size_t min_required = fixed_count;

        for (size_t i = 0; i < fixed_count && i < candidate.default_values.size(); i++)
            if (candidate.default_values[i])
            {
                min_required = i;
                break;
            }

        if (spread_index >= 0 && (!candidate.has_pack || positional > fixed_count))
            return -1;

        bool arity_ok = (candidate.is_variadic || candidate.has_pack)
            ? positional >= min_required
            : (positional >= min_required && positional <= fixed_count);

        if (!arity_ok)
            return -1;

        int total_score = 0;

        for (size_t i = 0; i < positional; i++)
        {
            if (i >= fixed_count && !candidate.has_pack)
                break;

            int argument_score =
                score_argument_match(argument_types[i], i < fixed_count ? candidate.parameter_types[i] : candidate.pack_element);

            if (argument_score < 0)
                return -1;

            total_score += argument_score;
        }

        if (spread_index >= 0 && argument_types[spread_index] != candidate.parameter_types.back())
            return -1;

        return total_score;
    }

    std::string signature_of(const std::string& name, const OverloadCandidate& candidate) const
    {
        const ProcedureDeclaration* declaration =
            candidate.generic_declaration ? candidate.generic_declaration : candidate.info.declaration;

        std::string out = name;

        if (candidate.generic_declaration)
        {
            out += "<";

            for (size_t i = 0; i < declaration->generic_parameters.size(); i++)
                out += (i ? ", " : "") +
                    (declaration->generic_value_types[i] ? type_node_text(declaration->generic_value_types[i].get()) + " " : "") +
                    declaration->generic_parameters[i];

            out += ">";
        }

        out += "(";

        for (size_t i = 0; i < candidate.info.parameter_types.size(); i++)
        {
            out += i ? ", " : "";

            if (candidate.info.has_pack && i + 1 == candidate.info.parameter_types.size())
                out += "..";

            out += type_display_name(candidate.info.parameter_types[i]);

            if (declaration && i < declaration->parameters.size())
                out += " " + declaration->parameters[i].name;
        }

        if (candidate.info.is_variadic)
            out += candidate.info.parameter_types.empty() ? "..." : ", ...";

        return out + ")";
    }

    bool in_generic_instance() const
    {
        return m_function_state.declaration && !m_function_state.declaration->generic_parameters.empty();
    }

    bool accepts_template(
        const ProcedureDeclaration* procedure,
        const std::vector<TypeInfo>& argument_types,
        int spread_index
    )
    {
        ScopeGuard guard(*this, procedure->module_scope);

        std::vector<TypeInfo> type_arguments;
        if (!infer_type_arguments(procedure, argument_types, spread_index, type_arguments))
            return false;

        const std::string mismatch = coerce_generic_arguments(
            procedure->name, procedure->generic_parameters, procedure->generic_value_types, procedure->module_scope,
            type_arguments
        );

        if (!mismatch.empty())
            return false;

        const std::string violation = check_generic_constraints(
            procedure->name, procedure->generic_parameters, procedure->generic_constraints, type_arguments
        );

        return violation.empty();
    }

    bool accepts(
        const std::vector<OverloadCandidate>& candidates,
        const std::vector<const ProcedureDeclaration*>& templates,
        const std::vector<TypeInfo>& argument_types,
        int spread_index
    )
    {
        for (const auto& candidate : candidates)
            if (score_candidate(candidate.info, argument_types, spread_index) >= 0)
                return true;

        for (const ProcedureDeclaration* procedure : templates)
            if (accepts_template(procedure, argument_types, spread_index))
                return true;

        return false;
    }

    std::string module_of_type(const TypeInfo& type)
    {
        std::string name = type.enum_name;
        if (name.empty())
        {
            const TypeInfo* base = &type;
            Type* value = base->llvm_type->isPointerTy() && base->pointee_type ? base->pointee_type : base->llvm_type;
            if (EnumInfo* tagged = tagged_enum_of(value))
                name = tagged->name;
            else if (value->isStructTy())
                name = struct_name_for(value);
        }

        name = name.substr(0, name.find('<'));
        const size_t dot = name.rfind('.');

        return dot == std::string::npos ? std::string() : name.substr(0, dot);
    }

    void add_argument_overloads(
        const std::string& name,
        const std::vector<TypeInfo>& argument_types,
        std::vector<OverloadCandidate>& candidates,
        std::vector<const ProcedureDeclaration*>& templates
    )
    {
        const std::string plain = name.substr(name.rfind('.') + 1);
        std::set<std::string> modules = {m_unit_scope->path};

        for (const auto& module : m_unit_scope->all_usings())
            modules.insert(module);

        for (const auto& type : argument_types)
            modules.insert(module_of_type(type));

        modules.erase(m_module_scope->path);

        for (const auto& module : modules)
        {
            const std::string key = module.empty() ? plain : module + "." + plain;

            for (const auto& entry : m_declaration_index.find(key))
                if (is_from_other_module(entry) && entry.kind == DeclarationKind::Procedure && entry.is_pub)
                    import_declaration(entry);

            if (auto found = m_functions.overloads.find(key); found != m_functions.overloads.end())
                for (const auto& function : found->second)
                    candidates.push_back({function});

            if (auto found = m_generics.procedures.find(key); found != m_generics.procedures.end())
                templates.insert(templates.end(), found->second.begin(), found->second.end());
        }
    }

    struct OverloadSearch
    {
        Identifier* callee;
        const std::vector<TypeInfo>& argument_types;
        int spread_index;
        const SourceLocation& line;

        std::vector<OverloadCandidate> candidates;
        std::vector<const ProcedureDeclaration*> templates;
        std::vector<std::string> constraint_notes;
    };

    static SourceLocation candidate_location(const OverloadCandidate& candidate)
    {
        if (candidate.generic_declaration)
            return *candidate.generic_declaration;

        if (candidate.info.declaration)
            return *candidate.info.declaration;

        return {};
    }

    diag::Error no_overload_error(const OverloadSearch& search, const std::string& message)
    {
        std::string called;

        for (const auto& type : search.argument_types)
            called += (called.empty() ? "" : ", ") + type_display_name(type);

        auto error = make_error(message, search.line);
        error.with_label("called with (" + called + ")");

        for (const auto& note : search.constraint_notes)
            error.with_note(note);

        for (const auto& candidate : search.candidates)
            error.with_note("candidate: " + signature_of(search.callee->name, candidate), candidate_location(candidate));

        return error;
    }

    void collect_overloads(OverloadSearch& search)
    {
        const std::string& name = search.callee->name;
        const bool has_explicit_arguments = !search.callee->generic_arguments.empty();

        if (!has_explicit_arguments)
            if (auto* overloads = find_symbol(m_functions.overloads, name))
                for (const auto& function : *overloads)
                    search.candidates.push_back({function});

        auto* generic_set = find_symbol(m_generics.procedures, name);
        if (generic_set)
            search.templates = *generic_set;
        else if (has_explicit_arguments)
            error("'" + name + "' is not a generic function", search.line);

        if (in_generic_instance() && !has_explicit_arguments &&
            !accepts(search.candidates, search.templates, search.argument_types, search.spread_index))
            add_argument_overloads(name, search.argument_types, search.candidates, search.templates);
    }

    std::string check_type_arguments(
        const std::string& name,
        const ProcedureDeclaration* declaration,
        std::vector<TypeInfo>& type_arguments
    )
    {
        std::string failure = coerce_generic_arguments(
            name, declaration->generic_parameters, declaration->generic_value_types, declaration->module_scope, type_arguments
        );

        if (!failure.empty())
            return failure;

        return check_generic_constraints(
            name, declaration->generic_parameters, declaration->generic_constraints, type_arguments
        );
    }

    void add_template_candidates(OverloadSearch& search)
    {
        const bool has_explicit_arguments = !search.callee->generic_arguments.empty();
        const std::vector<TypeInfo> explicit_arguments = resolve_generic_arguments(search.callee->generic_arguments);

        for (const ProcedureDeclaration* declaration : search.templates)
        {
            ScopeGuard guard(*this, declaration->module_scope);
            std::vector<TypeInfo> type_arguments = explicit_arguments;
            const bool is_applicable = has_explicit_arguments
                ? explicit_arguments.size() == declaration->generic_parameters.size()
                : infer_type_arguments(declaration, search.argument_types, search.spread_index, type_arguments);

            if (!is_applicable)
                continue;

            std::string failure = check_type_arguments(search.callee->name, declaration, type_arguments);
            if (!failure.empty())
            {
                search.constraint_notes.push_back(failure);
                continue;
            }

            FunctionInfo signature = resolve_generic_signature(declaration, type_arguments);
            search.candidates.push_back({signature, declaration, std::move(type_arguments)});
        }
    }

    [[noreturn]] void fail_without_candidates(const OverloadSearch& search)
    {
        const std::string& name = search.callee->name;
        const size_t explicit_count = search.callee->generic_arguments.size();

        if (!search.constraint_notes.empty())
            throw no_overload_error(search, "No overload of '" + name + "' accepts these type arguments");

        if (explicit_count > 0)
            error(
                "No overload of generic function '" + name + "' takes " + std::to_string(explicit_count) +
                " generic argument(s)",
                search.line
            );

        throw make_error("Cannot infer type arguments for generic function '" + name + "'", search.line)
            .with_help("specify them explicitly, e.g. '" + name + "<i32>(...)'");
    }

    const OverloadCandidate& pick_best_candidate(const OverloadSearch& search)
    {
        const std::string& name = search.callee->name;

        const bool is_only_choice = search.candidates.size() == 1 && search.constraint_notes.empty();
        if (is_only_choice)
            return search.candidates[0];

        const OverloadCandidate* best = nullptr;
        int best_score = std::numeric_limits<int>::max();
        bool is_ambiguous = false;

        for (const auto& candidate : search.candidates)
        {
            int score = score_candidate(candidate.info, search.argument_types, search.spread_index);
            if (score < 0)
                continue;

            score = score * 2 + (candidate.generic_declaration ? 1 : 0);
            if (score == best_score)
                is_ambiguous = true;

            if (score >= best_score)
                continue;

            best_score = score;
            best = &candidate;
            is_ambiguous = false;
        }

        if (!best)
            throw no_overload_error(search, "No matching overload for function '" + name + "' with the given argument types");

        if (is_ambiguous)
            throw no_overload_error(search, "Ambiguous call to overloaded function '" + name + "'")
                .with_help("cast the arguments to the exact parameter types to pick one");

        return *best;
    }

    FunctionInfo resolve_call(
        Identifier* callee,
        const std::vector<TypeInfo>& argument_types,
        int spread_index,
        const SourceLocation& line
    )
    {
        OverloadSearch search{callee, argument_types, spread_index, line};
        collect_overloads(search);

        if (!search.templates.empty())
            add_template_candidates(search);

        if (search.candidates.empty())
            fail_without_candidates(search);

        const OverloadCandidate& best = pick_best_candidate(search);
        if (best.generic_declaration)
            return instantiate_generic_procedure(best.generic_declaration, best.type_arguments);

        return best.info;
    }

    TypedValue make_function_value(const FunctionInfo& info, const TypeInfo* expected_type, const SourceLocation& line = {})
    {
        Function* function = info.function;
        if (function->getCallingConv() != CallingConv::C)
            error("Function '" + info.source_name + "' has a '@callconv' and cannot be used as a function value", line);

        if (info.abi && info.abi->changes_type)
            error("Extern function '" + info.source_name + "' passes or returns a struct by value and cannot be "
                "used as a function value; wrap it in a Floof function instead", line);

        if (expected_type && expected_type->function_info)
        {
            TypeInfo type = *expected_type;
            type.function_info->function = function;

            return TypedValue(function, type);
        }

        return TypedValue(
            function,
            TypeInfo(
                function->getType(),
                false,
                false,
                function->getFunctionType(),
                std::make_shared<FunctionInfo>(info)
            )
        );
    }

    std::string mangle_type_arguments(const std::vector<TypeInfo>& type_arguments) const
    {
        std::string mangled;

        for (size_t i = 0; i < type_arguments.size(); i++)
            mangled += (i ? "," : "") + mangle_type_suffix(type_arguments[i]);

        return mangled;
    }

    NameMap<TypeInfo> bind_type_parameters(
        const std::vector<std::string>& parameters,
        const std::vector<TypeInfo>& type_arguments
    ) const
    {
        NameMap<TypeInfo> bindings;

        for (size_t i = 0; i < parameters.size(); i++)
        {
            TypeInfo bound = type_arguments[i];
            bound.is_const = false;
            bindings[parameters[i]] = bound;
        }

        return bindings;
    }

    std::vector<TypeInfo> resolve_generic_arguments(const std::vector<std::unique_ptr<TypeNode>>& argument_nodes)
    {
        std::vector<TypeInfo> arguments;

        for (const auto& argument : argument_nodes)
            arguments.push_back(resolve_generic_argument(argument.get()));

        return arguments;
    }

    bool names_generic_value(const TypeNode* argument)
    {
        if (!argument->value)
            return false;

        if (argument->name.empty() || generic_value_binding(argument->name))
            return true;

        if (is_type_name(argument->name))
            return false;

        return is_value_name(argument->name) || argument->name.find('.') != std::string::npos;
    }

    TypeInfo resolve_generic_argument(TypeNode* argument)
    {
        if (!names_generic_value(argument))
            return resolve_type(argument);

        TypedValue value = evaluate_constant_expression(argument->value.get());
        auto* constant = dyn_cast<ConstantInt>(value.value);
        if (!constant || constant->getBitWidth() > 64)
            error("A generic value must be an integer, bool or enum constant", *argument);

        TypeInfo out = value.type;
        out.is_const = false;
        out.generic_value = value.type.is_unsigned ? (int64_t)constant->getZExtValue() : constant->getSExtValue();

        return out;
    }

    static bool generic_value_fits(const TypeInfo& value, const TypeInfo& target)
    {
        const __int128 number = value.is_unsigned ? (__int128)(uint64_t)*value.generic_value : (__int128)*value.generic_value;
        const unsigned bits = target.llvm_type->getIntegerBitWidth();
        const __int128 max = target.is_unsigned ? ((__int128)1 << bits) - 1 : ((__int128)1 << (bits - 1)) - 1;
        const __int128 min = target.is_unsigned ? 0 : -((__int128)1 << (bits - 1));

        return number >= min && number <= max;
    }

    TypeInfo resolve_value_parameter_type(const std::string& parameter, const TypeNode* node, const ModuleScope* module_scope)
    {
        ScopeGuard guard(*this, module_scope);
        auto saved_bindings = std::move(m_generics.type_bindings);
        m_generics.type_bindings.clear();
        TypeInfo type;

        try
        {
            type = resolve_type(const_cast<TypeNode*>(node));
        }
        catch (...)
        {
            m_generics.type_bindings = std::move(saved_bindings);
            throw;
        }

        m_generics.type_bindings = std::move(saved_bindings);

        if (!type.llvm_type->isIntegerTy() || type.function_info || node->pointer_depth > 0)
            error(
                "Value parameter '" + parameter + "' must be an integer, bool or enum, not '" + type_display_name(type) + "'",
                *node
            );

        type.is_const = false;

        return type;
    }

    std::string coerce_generic_arguments(
        const std::string& name,
        const std::vector<std::string>& parameters,
        const std::vector<std::unique_ptr<TypeNode>>& value_types,
        const ModuleScope* module_scope,
        std::vector<TypeInfo>& arguments
    )
    {
        for (size_t i = 0; i < parameters.size() && i < arguments.size(); i++)
        {
            TypeInfo& argument = arguments[i];

            if (!value_types[i])
            {
                if (argument.generic_value)
                    return "'" + name + "' expects a type for " + parameters[i] + ", got the value " +
                        generic_value_text(argument);

                continue;
            }

            TypeInfo parameter = resolve_value_parameter_type(parameters[i], value_types[i].get(), module_scope);
            const std::string parameter_type = type_node_text(value_types[i].get());
            const std::string parameter_text = parameter_type + " " + parameters[i];

            if (!argument.generic_value)
                return "'" + name + "' expects a value for " + parameter_text + ", got the type " + type_display_name(argument);

            const bool parameter_bool = parameter.llvm_type->isIntegerTy(1);
            const bool argument_bool = argument.llvm_type->isIntegerTy(1);
            bool matches = !argument_bool && argument.enum_name.empty();

            if (parameter_bool)
                matches = argument_bool;
            else if (!parameter.enum_name.empty())
                matches = argument.enum_name == parameter.enum_name;

            if (!matches)
            {
                TypeInfo argument_type = argument;
                argument_type.generic_value.reset();
                std::string argument_text =
                    argument.enum_name.empty() ? type_display_name(argument_type) : strip_own_module(argument.enum_name);

                return "'" + name + "' expects " + parameter_text + ", got " + generic_value_text(argument) + " of type " +
                    argument_text;
            }

            if (!parameter_bool && parameter.enum_name.empty() && !generic_value_fits(argument, parameter))
                return "'" + name + "' expects " + parameter_text + ", but " + generic_value_text(argument) +
                    " does not fit in " + parameter_type;

            parameter.generic_value = argument.generic_value;
            argument = parameter;
        }

        return "";
    }

    std::string instantiate_generic_struct(
        const std::string& name,
        const std::vector<std::unique_ptr<TypeNode>>& argument_nodes,
        const SourceLocation& line
    )
    {
        std::string key;
        auto* found = find_symbol(m_generics.structs, name, &key);
        if (!found)
            error("Type '" + name + "' is not a generic struct", line);

        const StructDeclaration* declaration = *found;
        if (argument_nodes.size() != declaration->generic_parameters.size())
            error("Generic struct '" + name + "' expects " + std::to_string(declaration->generic_parameters.size())
                + " generic argument(s), got " + std::to_string(argument_nodes.size()), line);

        std::vector<TypeInfo> type_arguments = resolve_generic_arguments(argument_nodes);
        const std::string mismatch = coerce_generic_arguments(
            name, declaration->generic_parameters, declaration->generic_value_types, declaration->module_scope, type_arguments
        );

        if (!mismatch.empty())
            error(mismatch, line);

        std::string instance_name = key + "<" + mangle_type_arguments(type_arguments) + ">";
        if (m_types.structs.find(instance_name) != m_types.structs.end())
            return instance_name;

        std::string failure;
        {
            ScopeGuard guard(*this, declaration->module_scope);
            failure = check_generic_constraints(
                name, declaration->generic_parameters, declaration->generic_constraints, type_arguments
            );
        }

        if (!failure.empty())
            error(failure, line);

        auto saved_bindings = std::move(m_generics.type_bindings);
        m_generics.type_bindings = bind_type_parameters(declaration->generic_parameters, type_arguments);

        register_struct(declaration, instance_name);
        StructInfo& info = m_types.structs[instance_name];
        info.generic_declaration = declaration;
        info.generic_arguments = type_arguments;

        m_generics.type_bindings = std::move(saved_bindings);

        return instance_name;
    }

    std::string instantiate_generic_enum(
        const std::string& name,
        const std::vector<std::unique_ptr<TypeNode>>& argument_nodes,
        const SourceLocation& line
    )
    {
        std::string key;
        auto* found = find_symbol(m_generics.enums, name, &key);
        if (!found)
            error("Type '" + name + "' is not a generic enum", line);

        const EnumDeclaration* declaration = *found;
        if (argument_nodes.size() != declaration->generic_parameters.size())
            error("Generic enum '" + name + "' expects " + std::to_string(declaration->generic_parameters.size())
                + " generic argument(s), got " + std::to_string(argument_nodes.size()), line);

        std::vector<TypeInfo> type_arguments = resolve_generic_arguments(argument_nodes);
        const std::string mismatch = coerce_generic_arguments(
            name, declaration->generic_parameters, declaration->generic_value_types, declaration->module_scope, type_arguments
        );

        if (!mismatch.empty())
            error(mismatch, line);

        std::string instance_name = key + "<" + mangle_type_arguments(type_arguments) + ">";
        if (m_types.enums.find(instance_name) != m_types.enums.end())
            return instance_name;

        std::string failure;
        {
            ScopeGuard guard(*this, declaration->module_scope);
            failure = check_generic_constraints(
                name, declaration->generic_parameters, declaration->generic_constraints, type_arguments
            );
        }

        if (!failure.empty())
            error(failure, line);

        auto saved_bindings = std::move(m_generics.type_bindings);
        m_generics.type_bindings = bind_type_parameters(declaration->generic_parameters, type_arguments);
        register_enum(declaration, instance_name);
        m_generics.type_bindings = std::move(saved_bindings);

        EnumInfo& info = m_types.enums[instance_name];
        info.generic_declaration = declaration;
        info.generic_arguments = type_arguments;

        return instance_name;
    }

    std::string raw_type_name(const TypeInfo& type) const
    {
        if (type.generic_value)
            return generic_value_text(type);

        Type* llvm_type = type.llvm_type;
        if (llvm_type->isStructTy())
            return struct_name_for(llvm_type);

        if (llvm_type->isIntegerTy(1))
            return "bool";

        if (llvm_type->isPointerTy() && type.function_info)
        {
            const FunctionInfo& function = *type.function_info;
            std::string out = raw_type_name(function.return_type) + " (";

            for (size_t i = 0; i < function.parameter_types.size(); i++)
                out += (i ? ", " : "") + raw_type_name(function.parameter_types[i]);

            if (function.is_variadic)
                out += function.parameter_types.empty() ? "..." : ", ...";

            return out + ")";
        }

        if (llvm_type->isPointerTy() && type.pointee_type)
        {
            std::string base =
                type.pointee_type->isIntegerTy(8) ? "char" : raw_type_name(TypeInfo(type.pointee_type, type.is_unsigned));

            size_t depth = std::max<size_t>(1, type.pointer_const.size());

            return (type.base_const ? "const " : "") + base + std::string(depth, '*');
        }

        if (llvm_type->isPointerTy())
            return "void*";

        if (llvm_type->isArrayTy())
        {
            TypeInfo element = type;
            element.llvm_type = llvm_type->getArrayElementType();
            element.is_const = false;

            return raw_type_name(element) + "[" + std::to_string(llvm_type->getArrayNumElements()) + "]";
        }

        return mangle_type_suffix(type);
    }

    static std::string operator_text(int token_type)
    {
        switch (token_type)
        {
            case TokenType_EqualEqual: return "==";
            case TokenType_NotEqual: return "!=";
            case TokenType_LessEqual: return "<=";
            case TokenType_GreaterEqual: return ">=";
            case TokenType_LeftShift: return "<<";
            case TokenType_RightShift: return ">>";
            case TokenType_AndAnd: return "&&";
            case TokenType_OrOr: return "||";
            case TokenType_Is: return "is";
            default: return token_type < 256 ? std::string(1, (char)token_type) : "?";
        }
    }

    std::string type_node_text(const TypeNode* node) const
    {
        if (node->is_function_type)
            return "function type";

        if (node->name.empty())
            return "value";

        std::string text = (node->is_const ? "const " : "") + node->name;

        if (!node->generic_arguments.empty())
        {
            text += "<";

            for (size_t i = 0; i < node->generic_arguments.size(); i++)
                text += (i ? ", " : "") + type_node_text(node->generic_arguments[i].get());

            text += ">";
        }

        text += std::string(node->pointer_depth, '*');

        for (int dimension : node->array_dimensions)
            text += dimension_text(dimension);

        return text;
    }

    static std::string dimension_text(int dimension)
    {
        if (dimension == INFERRED_DIMENSION)
            return "[]";

        if (dimension == EXPRESSION_DIMENSION)
            return "[size]";

        return "[" + std::to_string(dimension) + "]";
    }

    bool matches_constraint_option(const TypeNode* option, const TypeInfo& argument)
    {
        bool plain_name = !option->is_function_type && option->pointer_depth == 0 &&
            option->array_dimensions.empty() && option->generic_arguments.empty();

        if (plain_name && !is_type_name(option->name))
        {
            Type* type = argument.llvm_type;
            bool integer = type->isIntegerTy() && !type->isIntegerTy(1);
            const std::string& group = option->name;

            if (group == "integer")
                return integer;

            if (group == "signed")
                return integer && !argument.is_unsigned;

            if (group == "unsigned")
                return integer && argument.is_unsigned;

            if (group == "float")
                return type->isFloatingPointTy();

            if (group == "numeric")
                return integer || type->isFloatingPointTy();

            if (group == "pointer")
                return type->isPointerTy();

            error("Unknown type or constraint '" + group + "' (constraint groups are integer, signed, "
                "unsigned, float, numeric and pointer)", *option);
        }

        return type_id_of(resolve_type(const_cast<TypeNode*>(option))) == type_id_of(argument);
    }

    std::string check_generic_constraints(
        const std::string& name,
        const std::vector<std::string>& parameters,
        const std::vector<GenericConstraint>& constraints,
        const std::vector<TypeInfo>& type_arguments
    )
    {
        auto saved_bindings = std::move(m_generics.type_bindings);
        m_generics.type_bindings = bind_type_parameters(parameters, type_arguments);

        std::string failure;
        for (size_t i = 0; i < constraints.size() && failure.empty(); i++)
        {
            const GenericConstraint& constraint = constraints[i];
            if (constraint.empty())
                continue;

            bool satisfied = false;
            std::string allowed;

            for (const auto& option : constraint)
            {
                satisfied = satisfied || matches_constraint_option(option.get(), type_arguments[i]);
                allowed += (allowed.empty() ? "" : " | ") + type_node_text(option.get());
            }

            if (!satisfied)
                failure = "'" + name + "' requires " + parameters[i] + ": " + allowed + ", but "
                    + parameters[i] + " = " + type_display_name(type_arguments[i]);
        }

        m_generics.type_bindings = std::move(saved_bindings);

        return failure;
    }

    const StructInfo& inferred_struct(const StructInitializer& initializer, const TypeInfo* expected_type)
    {
        const bool has_struct_type = expected_type && expected_type->llvm_type->isStructTy();
        const StructInfo* info = has_struct_type ? find_struct_info(expected_type->llvm_type) : nullptr;
        if (!info)
            error("Cannot tell which struct '{ ... }' is here; write its type, e.g. 'Foo{ ... }'", initializer);

        return *info;
    }

    static bool is_anonymous_struct_initializer(ExpressionNode* node)
    {
        auto* initializer = dynamic_cast<StructInitializer*>(node);
        return initializer && initializer->type_name.empty();
    }

    static StructInitializer* as_array_literal(ExpressionNode* node, const TypeInfo* expected_type)
    {
        auto* initializer = dynamic_cast<StructInitializer*>(node);
        if (!initializer || !initializer->type_name.empty() || !initializer->type_arguments.empty())
            return nullptr;

        if (expected_type && !expected_type->llvm_type->isArrayTy())
            return nullptr;

        for (const FieldInitializer& field : initializer->fields)
            if (!field.name.empty())
                return nullptr;

        return initializer;
    }

    std::string resolve_struct_initializer_name(StructInitializer* initializer)
    {
        if (!initializer->type_arguments.empty())
            return instantiate_generic_struct(initializer->type_name, initializer->type_arguments, *initializer);

        auto binding_it = m_generics.type_bindings.find(initializer->type_name);
        if (binding_it != m_generics.type_bindings.end() && binding_it->second.llvm_type->isStructTy())
            return struct_name_for(binding_it->second.llvm_type);

        std::string key;
        if (find_symbol(m_types.structs, initializer->type_name, &key))
            return key;

        if (AliasDeclaration** alias = find_symbol(m_types.aliases, initializer->type_name))
        {
            ScopeGuard guard(*this, (*alias)->module_scope);

            TypeInfo aliased = resolve_type((*alias)->target.get());
            if (aliased.llvm_type->isStructTy())
                return struct_name_for(aliased.llvm_type);
        }

        return initializer->type_name;
    }

    const std::vector<TypeInfo>* matching_instance_arguments(const TypeNode& parameter, const TypeInfo& argument)
    {
        if (has_symbol(m_generics.enums, parameter.name))
        {
            const EnumInfo* info = tagged_enum_of(argument.llvm_type);
            const EnumDeclaration* declaration = *find_symbol(m_generics.enums, parameter.name);

            return info && info->generic_declaration == declaration ? &info->generic_arguments : nullptr;
        }

        const StructInfo* info = argument.llvm_type->isStructTy() ? find_struct_info(argument.llvm_type) : nullptr;
        if (!info || !info->generic_declaration)
            return nullptr;

        const StructDeclaration** declaration = find_symbol(m_generics.structs, parameter.name);

        return declaration && *declaration == info->generic_declaration ? &info->generic_arguments : nullptr;
    }

    bool unify_generic_arguments(
        const TypeNode& parameter,
        const TypeInfo& argument,
        const std::vector<std::string>& type_parameters,
        NameMap<TypeInfo>& inferred
    )
    {
        const std::vector<TypeInfo>* arguments = matching_instance_arguments(parameter, argument);
        if (!arguments || arguments->size() != parameter.generic_arguments.size())
            return true;

        for (size_t i = 0; i < arguments->size(); i++)
            if (!unify_type_parameter(parameter.generic_arguments[i].get(), (*arguments)[i], type_parameters, inferred))
                return false;

        return true;
    }

    static bool is_number_type(const Type* type)
    {
        return type->isIntegerTy() || type->isFloatingPointTy();
    }

    bool merge_inferred_type(TypeInfo& inferred, const TypeInfo& argument)
    {
        if (inferred == argument)
            return true;

        if (inferred.generic_value || argument.generic_value)
            return false;

        if (is_number_type(inferred.llvm_type) && is_number_type(argument.llvm_type))
        {
            inferred = promote_to_common_type(inferred, argument);
            return true;
        }

        const bool are_pointers = inferred.llvm_type->isPointerTy() && argument.llvm_type->isPointerTy();
        if (!are_pointers || inferred.pointee_type != argument.pointee_type)
            return false;

        if (inferred.pointer_const.empty())
            inferred = argument;

        return true;
    }

    bool unify_type_parameter(
        const TypeNode* parameter,
        TypeInfo argument,
        const std::vector<std::string>& type_parameters,
        NameMap<TypeInfo>& inferred
    )
    {
        if (parameter->is_function_type || !parameter->array_dimensions.empty() || parameter->pointer_depth > 1)
            return true;

        if (parameter->pointer_depth == 1)
        {
            if (!argument.llvm_type->isPointerTy() || !argument.pointee_type)
                return true;

            argument = TypeInfo(argument.pointee_type, argument.is_unsigned);
        }

        if (!parameter->generic_arguments.empty())
            return unify_generic_arguments(*parameter, argument, type_parameters, inferred);

        if (std::find(type_parameters.begin(), type_parameters.end(), parameter->name) == type_parameters.end())
            return true;

        argument.is_const = false;
        auto [found, is_first_use] = inferred.emplace(parameter->name, argument);

        return is_first_use || merge_inferred_type(found->second, argument);
    }

    bool infer_type_arguments(
        const ProcedureDeclaration* procedure,
        const std::vector<TypeInfo>& argument_types,
        int spread_index,
        std::vector<TypeInfo>& out_type_arguments
    )
    {
        NameMap<TypeInfo> inferred;
        const bool has_pack = procedure->has_variadic_parameter();
        size_t fixed_count = procedure->parameters.size() - (has_pack ? 1 : 0);
        size_t positional = spread_index >= 0 ? (size_t)spread_index : argument_types.size();

        for (size_t i = 0; i < fixed_count && i < positional; i++)
        {
            const TypeNode* parameter_type = procedure->parameters[i].type.get();
            if (!unify_type_parameter(parameter_type, argument_types[i], procedure->generic_parameters, inferred))
                return false;
        }

        if (has_pack)
        {
            const TypeNode* element_node = procedure->parameters.back().type.get();

            if (spread_index >= 0)
            {
                const StructInfo* pack = find_pack_info(argument_types[spread_index]);
                if (!pack || !unify_type_parameter(element_node, pack->pack_element, procedure->generic_parameters, inferred))
                    return false;
            }

            for (size_t i = fixed_count; i < positional; i++)
                if (!unify_type_parameter(element_node, argument_types[i], procedure->generic_parameters, inferred))
                    return false;
        }

        for (const auto& name : procedure->generic_parameters)
        {
            auto found = inferred.find(name);
            if (found == inferred.end())
                return false;

            out_type_arguments.push_back(found->second);
        }

        return true;
    }

    FunctionInfo resolve_generic_signature(const ProcedureDeclaration* procedure, const std::vector<TypeInfo>& type_arguments)
    {
        ScopeGuard guard(*this, procedure->module_scope);
        auto saved_bindings = std::move(m_generics.type_bindings);
        m_generics.type_bindings = bind_type_parameters(procedure->generic_parameters, type_arguments);

        FunctionInfo info;
        info.is_variadic = procedure->is_variadic_call;
        info.source_name = procedure->name;
        info.module_scope = procedure->module_scope;
        info.declaration = procedure;

        for (const auto& parameter : procedure->parameters)
        {
            info.parameter_types.push_back(resolve_parameter_type(parameter));
            info.default_values.push_back(parameter.default_value.get());
        }

        info.return_type = resolve_return_type(procedure->return_type.get());
        set_pack_info(info, procedure);

        m_generics.type_bindings = std::move(saved_bindings);

        return info;
    }

    FunctionInfo instantiate_generic_procedure(const ProcedureDeclaration* procedure, const std::vector<TypeInfo>& type_arguments)
    {
        std::string argument_key = mangle_type_arguments(type_arguments);
        auto key = std::make_pair(procedure, argument_key);

        auto found = m_generics.instances.find(key);
        if (found != m_generics.instances.end())
            return found->second;

        FunctionInfo info = resolve_generic_signature(procedure, type_arguments);

        std::vector<Type*> parameter_llvm_types;

        for (const auto& parameter : info.parameter_types)
            parameter_llvm_types.push_back(parameter.llvm_type);

        auto* function_type = FunctionType::get(info.return_type.llvm_type, parameter_llvm_types, procedure->is_variadic_call);
        std::string symbol_name = mangle_overload_name(
            qualify_name(procedure->module_scope, procedure->name) + "<" + argument_key + ">", info.parameter_types
        );

        info.function = Function::Create(function_type, Function::InternalLinkage, symbol_name, m_module.get());
        apply_procedure_attributes(info.function, procedure, info.return_type.llvm_type);

        unsigned index = 0;

        for (auto& argument : info.function->args())
            argument.setName(procedure->parameters[index++].name);

        m_generics.instances.emplace(key, info);
        m_generics.pending_instances.push_back({procedure, type_arguments, info});

        return info;
    }

    bool matches_expected_signature(
        const ProcedureDeclaration* procedure,
        const std::vector<TypeInfo>& type_arguments,
        const TypeInfo* expected_type
    )
    {
        if (!expected_type || !expected_type->function_info)
            return true;

        const FunctionInfo signature = resolve_generic_signature(procedure, type_arguments);

        return signatures_conflict(signature.parameter_types, expected_type->function_info->parameter_types);
    }

    void require_generic_constraints(
        const Identifier* id,
        const ProcedureDeclaration* procedure,
        const std::vector<TypeInfo>& type_arguments
    )
    {
        std::string failure;
        {
            ScopeGuard guard(*this, procedure->module_scope);
            failure = check_generic_constraints(
                id->name, procedure->generic_parameters, procedure->generic_constraints, type_arguments
            );
        }

        if (!failure.empty())
            error(failure, *id);
    }

    FunctionInfo instantiate_generic_function_value(Identifier* id, const TypeInfo* expected_type)
    {
        auto* generic_set = find_symbol(m_generics.procedures, id->name);
        if (!generic_set)
            error("'" + id->name + "' is not a generic function", *id);

        const std::vector<const ProcedureDeclaration*> templates = *generic_set;
        const std::vector<TypeInfo> explicit_arguments = resolve_generic_arguments(id->generic_arguments);
        std::vector<TypeInfo> type_arguments;
        const ProcedureDeclaration* chosen = nullptr;

        for (const ProcedureDeclaration* procedure : templates)
        {
            if (procedure->generic_parameters.size() != explicit_arguments.size())
                continue;

            std::vector<TypeInfo> coerced = explicit_arguments;
            const std::string mismatch = coerce_generic_arguments(
                id->name, procedure->generic_parameters, procedure->generic_value_types, procedure->module_scope, coerced
            );

            if (!mismatch.empty() || !matches_expected_signature(procedure, coerced, expected_type))
                continue;

            if (chosen)
                error(
                    "'" + id->name + "' is overloaded; an explicit target type is needed to select "
                    "which overload to use as a value",
                    *id
                );

            chosen = procedure;
            type_arguments = std::move(coerced);
        }

        if (!chosen)
            error("No overload of generic function '" + id->name + "' matches the given type arguments", *id);

        require_generic_constraints(id, chosen, type_arguments);

        return instantiate_generic_procedure(chosen, type_arguments);
    }

    void define_generic_instance_bodies(void)
    {
        while (!m_generics.pending_instances.empty())
        {
            PendingInstance instance = std::move(m_generics.pending_instances.back());
            m_generics.pending_instances.pop_back();

            m_generics.type_bindings = bind_type_parameters(instance.declaration->generic_parameters, instance.type_arguments);

            try
            {
                define_function_body(instance.declaration, instance.info);
            }
            catch (diag::Error& error)
            {
                std::string arguments;

                for (size_t i = 0; i < instance.type_arguments.size(); i++)
                    arguments += (i ? ", " : "") + type_display_name(instance.type_arguments[i]);

                error.with_note("while instantiating '" + instance.declaration->name + "<" + arguments + ">'");
                throw;
            }

            m_generics.type_bindings.clear();
        }
    }

    void define_function_body(
        const ProcedureDeclaration* procedure,
        const FunctionInfo& function_info,
        FunctionState* enclosing = nullptr
    )
    {
        ScopeGuard guard(*this, procedure->module_scope);
        m_function_state = {
            .scopes = {Scope{-1, 0}},
            .declaration = procedure,
            .enclosing = enclosing
        };

        auto* entry = BasicBlock::Create(m_context, "entry", function_info.function);
        m_builder.SetInsertPoint(entry);

        unsigned index = 0;

        for (auto& argument : function_info.function->args())
        {
            const Parameter &parameter = procedure->parameters[index];
            TypeInfo parameter_type = function_info.parameter_types[index++];
            std::string name = argument.getName().str() + ".0";
            auto* alloca = m_builder.CreateAlloca(parameter_type.llvm_type, nullptr, name);
            m_builder.CreateStore(&argument, alloca);
            m_function_state.locals[name] = Variable(parameter_type, alloca, is_top_level_const(parameter.type.get()));
            m_function_state.locals[name].declaration = parameter.location;
        }

        hoist_allocations(procedure->body.get());

        m_function_state.current_scope = 0;
        m_function_state.scope_count = 0;
        generate_block(procedure->body.get(), function_info.return_type);

        if (!m_builder.GetInsertBlock()->hasTerminator())
        {
            if (function_info.return_type.llvm_type->isVoidTy())
                m_builder.CreateRetVoid();
            else
                throw make_error("Function '" + procedure->name + "' must return a value", *procedure)
                    .with_label("returns '" + type_display_name(function_info.return_type) + "'")
                    .with_help("add a 'return' at the end of '" + procedure->name + "', or make it return 'void'");
        }

        restore_shared_addresses(function_info.function);
    }

    bool is_local_variable(const std::string& name)
    {
        return is_variable_accessible_in_current_scope(name);
    }

    static Variable* find_local(FunctionState& state, const std::string& name)
    {
        int32_t scope_index = state.scopes.empty() ? -1 : (int32_t)state.current_scope;
        while (scope_index >= 0)
        {
            const Scope& scope = state.scopes[scope_index];
            auto found = state.locals.find(name + '.' + std::to_string(scope.id));
            if (found != state.locals.end())
                return &found->second;

            scope_index = scope.parent;
        }

        return nullptr;
    }

    bool is_variable_accessible_in_current_scope(const std::string& name)
    {
        for (FunctionState* state = &m_function_state; state; state = state->enclosing)
            if (find_local(*state, name))
                return true;

        return false;
    }

    Value* load_shared_address(FunctionState& owner, Variable& variable)
    {
        Type* pointer_type = m_builder.getPtrTy();

        if (!variable.shared_address)
        {
            auto* storage = cast<AllocaInst>(variable.storage);
            variable.shared_address = new GlobalVariable(
                *m_module, pointer_type, false, GlobalValue::InternalLinkage, Constant::getNullValue(pointer_type),
                storage->getName() + ".shared", nullptr, GlobalValue::GeneralDynamicTLSModel
            );

            IRBuilder<> owner_entry(storage->getParent(), std::next(storage->getIterator()));
            owner.previous_addresses.push_back(owner_entry.CreateLoad(pointer_type, variable.shared_address));
            owner_entry.CreateStore(storage, variable.shared_address);
        }

        BasicBlock& entry_block = m_builder.GetInsertBlock()->getParent()->getEntryBlock();
        IRBuilder<> entry(&entry_block, entry_block.begin());

        return entry.CreateLoad(pointer_type, variable.shared_address);
    }

    void restore_shared_addresses(Function* function)
    {
        for (BasicBlock& block : *function)
            if (auto* return_instruction = dyn_cast_or_null<ReturnInst>(block.getTerminatorOrNull()))
                for (LoadInst* previous : m_function_state.previous_addresses)
                    IRBuilder<>(return_instruction).CreateStore(previous, previous->getPointerOperand());
    }

    bool has_inferred_dimension(TypeNode* node)
    {
        for (int dimension : node->array_dimensions)
            if (dimension == INFERRED_DIMENSION)
                return true;

        return false;
    }

    TypeInfo resolve_type_with_inferred_size(TypeNode* node, size_t inferred_size)
    {
        if (node->array_dimensions.size() != 1)
            error("Array size inference only supports a single dimension", *node);

        if (node->array_dimensions[0] != INFERRED_DIMENSION)
            error("Array size inference requested but dimension is not inferred", *node);

        if (node->is_function_type)
        {
            TypeInfo return_type = resolve_return_type(node->return_type.get());

            FunctionInfo function_info;
            function_info.is_variadic = false;
            function_info.function = nullptr;
            function_info.return_type = return_type;

            std::vector<Type*> parameter_llvm_types;

            for (const auto& parameter_type : node->parameter_types)
            {
                TypeInfo parameter_info = adjust_parameter_type(resolve_type(parameter_type.get()));
                function_info.parameter_types.push_back(parameter_info);
                parameter_llvm_types.push_back(parameter_info.llvm_type);
            }

            auto* function_type = FunctionType::get(return_type.llvm_type, parameter_llvm_types, false);
            Type* array_type = ArrayType::get(m_builder.getPtrTy(), inferred_size);

            return TypeInfo(array_type, false, node->is_const, function_type, std::make_shared<FunctionInfo>(function_info));
        }

        TypeInfo base_type = resolve_simple_type(node);
        Type* array_type = ArrayType::get(base_type.llvm_type, inferred_size);

        return TypeInfo(
            array_type, base_type.is_unsigned, false, base_type.pointee_type, base_type.function_info, base_type.pointer_const
        );
    }

    TypeInfo infer_expression_type(ExpressionNode* expression, bool storage = false)
    {
        Function* function = m_builder.GetInsertBlock()->getParent();
        auto saved_insert_point = m_builder.saveIP();
        size_t block_count = function->size();

        BasicBlock* scratch = BasicBlock::Create(m_context, "infer", function);
        m_builder.SetInsertPoint(scratch);
        TypeInfo type = storage ? evaluate_l_value(expression).type : evaluate_r_value(expression).type;
        m_builder.restoreIP(saved_insert_point);

        std::vector<BasicBlock*> generated;
        auto found = function->begin();
        std::advance(found, block_count);

        for (; found != function->end(); ++found)
            generated.push_back(&*found);

        for (BasicBlock* block : generated)
            block->dropAllReferences();

        for (BasicBlock* block : generated)
            block->eraseFromParent();

        return type;
    }

    TypeInfo infer_expression_type_anywhere(ExpressionNode* expression, bool storage)
    {
        if (m_builder.GetInsertBlock() && m_builder.GetInsertBlock()->getParent())
            return infer_expression_type(expression, storage);

        auto saved_insert_point = m_builder.saveIP();
        Function* temporary = Function::Create(FunctionType::get(m_builder.getVoidTy(), false),
            Function::InternalLinkage, "__floof.infer", m_module.get());

        m_builder.SetInsertPoint(BasicBlock::Create(m_context, "entry", temporary));
        FunctionState saved_function = std::move(m_function_state);
        m_function_state = {.scopes = {Scope{-1, 0}}};

        auto restore = [&]()
        {
            m_function_state = std::move(saved_function);
            temporary->eraseFromParent();
            m_builder.restoreIP(saved_insert_point);
        };

        TypeInfo type;

        try
        {
            type = infer_expression_type(expression, storage);
        }
        catch (...)
        {
            restore();
            throw;
        }

        restore();

        return type;
    }

    TypedValue sizeof_value(SizeofExpression* expression)
    {
        TypeInfo type;
        if (expression->type &&
            (!expression->operand || (!is_value_name(expression->type->name) && is_type_name(expression->type->name))))
            type = resolve_type(expression->type.get());
        else
            type = infer_expression_type_anywhere(expression->operand.get(), is_l_value_node(expression->operand.get()));

        if (type.llvm_type->isVoidTy())
            error("sizeof of a value with no type", *expression);

        uint64_t size = m_module->getDataLayout().getTypeAllocSize(type.llvm_type);

        return TypedValue(m_builder.getInt64(size), TypeInfo(m_builder.getInt64Ty(), true));
    }

    [[noreturn]] void fail_redeclared(const VariableDeclaration* declaration)
    {
        auto error = make_error("'" + declaration->name + "' is already declared in this scope", *declaration)
            .with_label("redeclared here");

        auto previous = m_function_state.locals.find(scoped_name_of(declaration));
        if (previous != m_function_state.locals.end() && previous->second.declaration.line > 0)
            error.with_note("previous declaration is here", previous->second.declaration);

        throw error.with_help("pick a different name, or assign to the existing variable without the type");
    }

    std::string scoped_name_of(const VariableDeclaration* declaration) const
    {
        return declaration->name + '.' + std::to_string(m_function_state.current_scope);
    }

    TypeInfo resolve_variable_type(VariableDeclaration* declaration)
    {
        if (!declaration->type)
            error("Variable '" + declaration->name + "' must have a type", *declaration);

        if (!has_inferred_dimension(declaration->type.get()))
            return resolve_type(declaration->type.get());

        auto* array_initializer = as_array_literal(declaration->initializer.get(), nullptr);
        if (!array_initializer)
            error("Array size can only be inferred from an array literal initializer", *declaration);

        return resolve_type_with_inferred_size(declaration->type.get(), array_initializer->fields.size());
    }

    void hoist_variable(VariableDeclaration* declaration)
    {
        if (is_variable_accessible_in_current_scope(declaration->name))
            fail_redeclared(declaration);

        const TypeInfo type = resolve_variable_type(declaration);
        const std::string scoped_name = scoped_name_of(declaration);
        auto* storage = m_builder.CreateAlloca(type.llvm_type, nullptr, scoped_name);
        Variable variable(type, storage, is_top_level_const(declaration->type.get()));
        variable.declaration = *declaration;
        m_function_state.locals[scoped_name] = variable;
    }

    void open_child_scope(uint32_t parent)
    {
        const uint32_t id = ++m_function_state.scope_count;
        m_function_state.scopes.push_back(Scope{(int32_t)parent, id});
        m_function_state.current_scope = id;
    }

    void hoist_child_block(BlockStatement* block)
    {
        const uint32_t parent = m_function_state.current_scope;
        open_child_scope(parent);
        hoist_allocations(block);
        m_function_state.current_scope = parent;
    }

    void hoist_for(ForStatement* statement)
    {
        const uint32_t parent = m_function_state.current_scope;
        open_child_scope(parent);

        if (statement->initializer_declaration)
            hoist_variable(statement->initializer_declaration.get());

        hoist_allocations(statement->body.get());
        m_function_state.current_scope = parent;
    }

    void hoist_allocations(BlockStatement* block)
    {
        ScopeGuard guard(*this, block->scope.get());

        for (const auto& statement : block->statements)
        {
            if (auto* declaration = dynamic_cast<VariableDeclaration*>(statement.get()))
                hoist_variable(declaration);
            else if (auto* if_statement = dynamic_cast<IfStatement*>(statement.get()))
            {
                hoist_child_block(if_statement->then_branch.get());

                if (if_statement->else_branch)
                    hoist_child_block(if_statement->else_branch.get());
            }
            else if (auto* while_statement = dynamic_cast<WhileStatement*>(statement.get()))
                hoist_child_block(while_statement->then_branch.get());
            else if (auto* do_while_statement = dynamic_cast<DoWhileStatement*>(statement.get()))
                hoist_child_block(do_while_statement->then_branch.get());
            else if (auto* for_statement = dynamic_cast<ForStatement*>(statement.get()))
                hoist_for(for_statement);
            else if (auto* match_statement = dynamic_cast<MatchStatement*>(statement.get()))
                for (auto& match_case : match_statement->cases)
                    hoist_child_block(match_case->body.get());
            else if (auto* child_block = dynamic_cast<BlockStatement*>(statement.get()))
                hoist_child_block(child_block);
        }
    }

    template <typename Generate>
    void generate_in_child_scope(const Generate& generate)
    {
        const uint32_t parent = m_function_state.current_scope;
        m_function_state.current_scope = ++m_function_state.scope_count;
        generate();
        m_function_state.current_scope = parent;
    }

    bool generate_control_flow(StatementNode* statement, const TypeInfo& return_type)
    {
        if (auto* if_statement = dynamic_cast<IfStatement*>(statement))
            generate_in_child_scope([&] { generate_if(if_statement, return_type); });
        else if (auto* while_statement = dynamic_cast<WhileStatement*>(statement))
            generate_in_child_scope([&] { generate_while(while_statement, return_type); });
        else if (auto* do_while_statement = dynamic_cast<DoWhileStatement*>(statement))
            generate_in_child_scope([&] { generate_do_while(do_while_statement, return_type); });
        else if (auto* for_statement = dynamic_cast<ForStatement*>(statement))
            generate_in_child_scope([&] { generate_for(for_statement, return_type); });
        else if (auto* child_block = dynamic_cast<BlockStatement*>(statement))
            generate_in_child_scope([&] { generate_block(child_block, return_type); });
        else if (auto* match_statement = dynamic_cast<MatchStatement*>(statement))
        {
            const uint32_t parent = m_function_state.current_scope;
            generate_match(match_statement, return_type);
            m_function_state.current_scope = parent;
        }
        else
            return false;

        return true;
    }

    void generate_statement(StatementNode* statement, const TypeInfo& return_type)
    {
        if (generate_control_flow(statement, return_type))
            return;

        if (auto* variable_declaration = dynamic_cast<VariableDeclaration*>(statement))
            generate_variable_declaration(variable_declaration);
        else if (auto* expression_statement = dynamic_cast<ExpressionStatement*>(statement))
            generate_expression_statement(expression_statement);
        else if (auto* return_statement = dynamic_cast<ReturnStatement*>(statement))
            generate_return(return_statement, return_type);
        else if (auto* static_assert_statement = dynamic_cast<StaticAssertStatement*>(statement))
            check_static_assert(static_assert_statement);
        else if (auto* break_statement = dynamic_cast<BreakStatement*>(statement))
            generate_break(break_statement);
        else if (auto* continue_statement = dynamic_cast<ContinueStatement*>(statement))
            generate_continue(continue_statement);
        else if (auto* free_statement = dynamic_cast<FreeStatement*>(statement))
            generate_free(free_statement);
    }

    void generate_block(BlockStatement* block, const TypeInfo& return_type)
    {
        ScopeGuard guard(*this, block->scope.get());

        for (const auto& statement : block->statements)
        {
            if (m_builder.GetInsertBlock()->hasTerminator())
                break;

            generate_statement(statement.get(), return_type);
        }
    }

    void generate_default_value(const VariableDeclaration* declaration, const Variable& variable)
    {
        Type* type = variable.type.llvm_type;
        if (!type->isStructTy() || !find_struct_info(type))
            return;

        StructInitializer empty_initializer;
        empty_initializer.type_name = struct_name_for(type);
        static_cast<SourceLocation&>(empty_initializer) = *declaration;
        initialize_struct_in_place(variable.storage, variable.type, &empty_initializer);
    }

    bool initialize_variable_in_place(ExpressionNode* initializer, const Variable& variable)
    {
        if (variable.type.llvm_type->isArrayTy())
            if (auto* array_initializer = as_array_literal(initializer, &variable.type))
            {
                initialize_array_in_place(variable.storage, variable.type, array_initializer);
                return true;
            }

        auto* struct_initializer = dynamic_cast<StructInitializer*>(initializer);
        if (!struct_initializer || !variable.type.llvm_type->isStructTy())
            return false;

        initialize_struct_in_place(variable.storage, variable.type, struct_initializer);

        return true;
    }

    TypedValue convert_initializer(
        const VariableDeclaration* declaration,
        const TypedValue& value,
        const TypeInfo& variable_type
    )
    {
        try
        {
            return convert(value, variable_type, *declaration->initializer);
        }
        catch (diag::Error& error)
        {
            const std::string note =
                "'" + declaration->name + "' is declared as '" + type_display_name(variable_type) + "'";

            if (declaration->type)
                error.with_note(note, *declaration->type);

            throw;
        }
    }

    void generate_variable_declaration(VariableDeclaration* declaration)
    {
        const Variable& variable = m_function_state.locals[scoped_name_of(declaration)];

        ExpressionNode* initializer = declaration->initializer.get();
        if (!initializer)
            return generate_default_value(declaration, variable);

        if (initialize_variable_in_place(initializer, variable))
            return;

        const TypedValue value = evaluate_r_value(initializer, &variable.type);
        const TypedValue converted = convert_initializer(declaration, value, variable.type);
        m_builder.CreateStore(converted.value, variable.storage, variable.type.is_volatile);
    }

    TypeInfo array_literal_element_type(const TypeInfo& array_type)
    {
        Type* llvm_type = array_type.llvm_type->getArrayElementType();
        TypeInfo element_type(llvm_type, array_type.is_unsigned);

        if (llvm_type->isArrayTy() || array_type.function_info)
        {
            element_type.pointee_type = array_type.pointee_type;
            element_type.function_info = array_type.function_info;
        }

        return element_type;
    }

    void store_array_element(Type* array_type, Value* array_pointer, size_t index, Value* value)
    {
        auto* element_pointer = m_builder.CreateInBoundsGEP(
            array_type, array_pointer, {m_builder.getInt64(0), m_builder.getInt64(index)}
        );

        m_builder.CreateStore(value, element_pointer);
    }

    void initialize_array_in_place(Value* array_pointer, const TypeInfo& array_type, StructInitializer* initializer)
    {
        Type* llvm_type = array_type.llvm_type;
        const size_t array_size = llvm_type->getArrayNumElements();
        const TypeInfo element_type = array_literal_element_type(array_type);

        const bool is_partial = initializer->fields.size() < array_size;
        if (is_partial)
        {
            const uint64_t array_bytes = m_module->getDataLayout().getTypeAllocSize(llvm_type);
            m_builder.CreateMemSet(array_pointer, m_builder.getInt8(0), array_bytes, MaybeAlign());
        }

        const size_t count = std::min(initializer->fields.size(), array_size);
        for (size_t i = 0; i < count; i++)
        {
            ExpressionNode& field = *initializer->fields[i].value;
            const TypedValue value = evaluate_r_value(&field, &element_type);
            const TypedValue converted = is_partial
                ? convert(value, element_type, field)
                : cast_if_needed(value, element_type, field);

            store_array_element(llvm_type, array_pointer, i, converted.value);
        }
    }

    void store_given_fields(
        Value* struct_pointer,
        const StructInfo& info,
        const StructInitializer& initializer,
        std::vector<bool>& field_set
    )
    {
        for (unsigned i = 0; i < initializer.fields.size(); i++)
        {
            const FieldInitializer& field = initializer.fields[i];
            const unsigned field_index = resolve_field_index(info, field, i, initializer);
            const TypeInfo* field_type = find_field_type_at_index(info, field_index);
            if (!field_type)
                error("Field type not found", initializer);

            TypedValue value = convert(evaluate_r_value(field.value.get(), field_type), *field_type, *field.value);
            m_builder.CreateStore(value.value, m_builder.CreateStructGEP(info.type, struct_pointer, field_index));
            field_set[field_index] = true;
        }
    }

    Value* evaluate_field_default(const StructInfo& info, ExpressionNode* expression, const TypeInfo& field_type)
    {
        TypedValue value;
        {
            ScopeGuard guard(*this, info.module_scope);
            value = evaluate_r_value(expression, &field_type);
        }

        return convert(value, field_type, 0).value;
    }

    void store_default_fields(Value* struct_pointer, const StructInfo& info, const std::vector<bool>& field_set)
    {
        for (const auto& [name, index] : info.field_indices)
        {
            if (field_set[index])
                continue;

            const TypeInfo& field_type = *find_field_type_at_index(info, index);
            ExpressionNode* default_expression = find_field_default(info, name);
            Value* field_pointer = m_builder.CreateStructGEP(info.type, struct_pointer, index);
            Value* value = default_expression
                ? evaluate_field_default(info, default_expression, field_type)
                : create_zero_value(field_type.llvm_type);

            m_builder.CreateStore(value, field_pointer);
        }
    }

    void initialize_struct_in_place(Value* struct_pointer, const TypeInfo& struct_type, StructInitializer* initializer)
    {
        const StructInfo& info = initialized_struct(initializer, &struct_type);
        if (info.type != struct_type.llvm_type)
            error(
                "Cannot initialize variable of type '" + struct_name_for(struct_type.llvm_type) +
                "' with an initializer of type '" + resolve_struct_initializer_name(initializer) + "'",
                *initializer
            );

        if (initializer->fields.size() > info.field_indices.size())
            error("Too many fields in struct initializer", *initializer);

        std::vector<bool> field_set(info.type->getNumElements(), false);
        store_given_fields(struct_pointer, info, *initializer, field_set);
        store_default_fields(struct_pointer, info, field_set);
    }

    FunctionCallee get_c_runtime_function(const char* name, Type* return_type, ArrayRef<Type*> parameter_types)
    {
        return m_module->getOrInsertFunction(name, FunctionType::get(return_type, parameter_types, false));
    }

    Value* evaluate_new_count(ExpressionNode* node)
    {
        TypedValue count = evaluate_r_value(node);
        if (!count.type.llvm_type->isIntegerTy())
            error("Array size in 'new' must be an integer", *node);

        return m_builder.CreateIntCast(count.value, m_builder.getInt64Ty(), !count.type.is_unsigned);
    }

    Value* allocate_zeroed(Value* size)
    {
        FunctionCallee malloc = get_c_runtime_function("malloc", m_builder.getPtrTy(), {m_builder.getInt64Ty()});
        Value* memory = m_builder.CreateCall(malloc, {size});
        m_builder.CreateMemSet(memory, m_builder.getInt8(0), size, MaybeAlign());

        return memory;
    }

    bool has_field_defaults(const TypeInfo& type)
    {
        const StructInfo* info = type.llvm_type->isStructTy() ? find_struct_info(type.llvm_type) : nullptr;
        return info && std::any_of(info->field_defaults.begin(), info->field_defaults.end(),
            [](const auto& entry) { return entry.second != nullptr; });
    }

    void initialize_new_elements(Value* memory, Value* count, const TypeInfo& element_type, StructInitializer* initializer)
    {
        Function* function = m_builder.GetInsertBlock()->getParent();
        BasicBlock* entry_block = m_builder.GetInsertBlock();
        BasicBlock* condition_block = BasicBlock::Create(m_context, "new.cond", function);
        BasicBlock* body_block = BasicBlock::Create(m_context, "new.body", function);
        BasicBlock* end_block = BasicBlock::Create(m_context, "new.end", function);

        m_builder.CreateBr(condition_block);
        m_builder.SetInsertPoint(condition_block);
        PHINode* index = m_builder.CreatePHI(m_builder.getInt64Ty(), 2, "new.i");
        index->addIncoming(m_builder.getInt64(0), entry_block);
        m_builder.CreateCondBr(m_builder.CreateICmpULT(index, count), body_block, end_block);

        m_builder.SetInsertPoint(body_block);
        Value* element = m_builder.CreateInBoundsGEP(element_type.llvm_type, memory, index);
        initialize_struct_in_place(element, element_type, initializer);
        Value* next_index = m_builder.CreateAdd(index, m_builder.getInt64(1));
        index->addIncoming(next_index, m_builder.GetInsertBlock());
        m_builder.CreateBr(condition_block);

        m_builder.SetInsertPoint(end_block);
    }

    TypedValue evaluate_new(NewExpression* expression)
    {
        if (expression->type->is_function_type)
            error("'new' cannot allocate a function type", *expression);

        TypeInfo element_type = resolve_type(expression->type.get());
        if (element_type.llvm_type->isVoidTy())
            error("'new' cannot allocate void", *expression);

        TypeInfo pointer_type = address_of_type(element_type);
        Value* size = m_builder.getInt64(m_module->getDataLayout().getTypeAllocSize(element_type.llvm_type));

        Value* count = nullptr;
        if (expression->count)
        {
            count = evaluate_new_count(expression->count.get());
            size = m_builder.CreateMul(count, size);
        }

        Value* memory = allocate_zeroed(size);

        if (!has_field_defaults(element_type))
            return TypedValue(memory, pointer_type);

        StructInitializer empty_initializer;
        empty_initializer.type_name = struct_name_for(element_type.llvm_type);
        static_cast<SourceLocation&>(empty_initializer) = *expression;

        if (count)
            initialize_new_elements(memory, count, element_type, &empty_initializer);
        else
            initialize_struct_in_place(memory, element_type, &empty_initializer);

        return TypedValue(memory, pointer_type);
    }

    void generate_free(FreeStatement* statement)
    {
        TypedValue value = evaluate_r_value(statement->value.get());
        if (!value.type.llvm_type->isPointerTy())
            error("'free' expects a pointer", *statement);

        FunctionCallee free = get_c_runtime_function("free", m_builder.getVoidTy(), {m_builder.getPtrTy()});
        m_builder.CreateCall(free, {value.value});
    }

    void generate_expression_statement(ExpressionStatement* statement)
    {
        TypedValue result = evaluate_r_value(statement->expression.get());

        if (auto* call = dyn_cast_or_null<CallInst>(result.value))
            if (call->doesNotReturn() && !m_builder.GetInsertBlock()->hasTerminator())
                m_builder.CreateUnreachable();
    }

    void generate_return(ReturnStatement* statement, const TypeInfo& return_type)
    {
        if (statement->value)
        {
            TypedValue return_value = evaluate_r_value(statement->value.get(), &return_type);

            try
            {
                return_value = convert(return_value, return_type, *statement->value);
            }
            catch (diag::Error& error)
            {
                if (const ProcedureDeclaration* procedure = m_function_state.declaration)
                {
                    const TypeNode* type = procedure->return_type.get();
                    const SourceLocation location = type ? SourceLocation(*type) : SourceLocation(*procedure);
                    error.with_note("'" + procedure->name + "' returns '" + type_display_name(return_type) + "'", location);
                }

                throw;
            }

            m_builder.CreateRet(return_value.value);
        }
        else
        {
            m_builder.CreateRetVoid();
        }
    }

    void generate_if(IfStatement* statement, const TypeInfo& return_type)
    {
        allow_condition_patterns(statement->condition.get());
        TypedValue condition = evaluate_r_value(statement->condition.get());
        condition = ensure_boolean_type(condition, *statement->condition);

        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* then_block = BasicBlock::Create(m_context, "if.then", function);
        auto* else_block = statement->else_branch ? BasicBlock::Create(m_context, "if.else", function) : nullptr;
        auto* merge_block = BasicBlock::Create(m_context, "if.end", function);

        m_builder.CreateCondBr(condition.value, then_block, else_block ? else_block : merge_block);

        m_builder.SetInsertPoint(then_block);
        generate_block(statement->then_branch.get(), return_type);

        if (!m_builder.GetInsertBlock()->hasTerminator())
            m_builder.CreateBr(merge_block);

        if (else_block)
        {
            m_builder.SetInsertPoint(else_block);
            m_function_state.current_scope = ++m_function_state.scope_count;
            generate_block(statement->else_branch.get(), return_type);

            if (!m_builder.GetInsertBlock()->hasTerminator())
                m_builder.CreateBr(merge_block);
        }

        m_builder.SetInsertPoint(merge_block);
    }

    void generate_while(WhileStatement* statement, const TypeInfo& return_type)
    {
        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* condition_block = BasicBlock::Create(m_context, "while.cond", function);
        auto* body_block = BasicBlock::Create(m_context, "while.body", function);
        auto* end_block = BasicBlock::Create(m_context, "while.end", function);

        LoopContext loop_context = push_loop(condition_block, end_block);

        m_builder.CreateBr(condition_block);

        m_builder.SetInsertPoint(condition_block);
        allow_condition_patterns(statement->condition.get());
        TypedValue condition = evaluate_r_value(statement->condition.get());
        condition = ensure_boolean_type(condition, *statement->condition);
        m_builder.CreateCondBr(condition.value, body_block, end_block);

        m_builder.SetInsertPoint(body_block);
        generate_block(statement->then_branch.get(), return_type);

        if (!m_builder.GetInsertBlock()->hasTerminator())
            m_builder.CreateBr(condition_block);

        pop_loop(loop_context);
        m_builder.SetInsertPoint(end_block);
    }

    void generate_do_while(DoWhileStatement* statement, const TypeInfo& return_type)
    {
        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* body_block = BasicBlock::Create(m_context, "dowhile.body", function);
        auto* condition_block = BasicBlock::Create(m_context, "dowhile.cond", function);
        auto* end_block  = BasicBlock::Create(m_context, "dowhile.end",  function);

        LoopContext loop_context = push_loop(condition_block, end_block);

        m_builder.CreateBr(body_block);

        m_builder.SetInsertPoint(body_block);
        generate_block(statement->then_branch.get(), return_type);

        if (!m_builder.GetInsertBlock()->hasTerminator())
            m_builder.CreateBr(condition_block);

        m_builder.SetInsertPoint(condition_block);
        TypedValue condition = evaluate_r_value(statement->condition.get());
        condition = ensure_boolean_type(condition, *statement->condition);
        m_builder.CreateCondBr(condition.value, body_block, end_block);

        pop_loop(loop_context);
        m_builder.SetInsertPoint(end_block);
    }

    void generate_for_initializer(ForStatement* statement)
    {
        const VariableDeclaration* declaration = statement->initializer_declaration.get();
        if (!declaration)
        {
            if (statement->initializer_expression)
                evaluate_r_value(statement->initializer_expression.get());

            return;
        }

        ExpressionNode* initializer = declaration->initializer.get();
        if (!initializer)
            return;

        const Variable variable = m_function_state.locals[scoped_name_of(declaration)];
        const TypedValue value = evaluate_r_value(initializer, &variable.type);
        const TypedValue converted = convert(value, variable.type, *initializer);
        m_builder.CreateStore(converted.value, variable.storage);
    }

    void generate_for_condition(ExpressionNode* condition, BasicBlock* body_block, BasicBlock* end_block)
    {
        if (!condition)
        {
            m_builder.CreateBr(body_block);
            return;
        }

        allow_condition_patterns(condition);
        const TypedValue value = ensure_boolean_type(evaluate_r_value(condition), *condition);
        m_builder.CreateCondBr(value.value, body_block, end_block);
    }

    void generate_for(ForStatement* statement, const TypeInfo& return_type)
    {
        auto* function = m_builder.GetInsertBlock()->getParent();
        generate_for_initializer(statement);

        auto* condition_block = BasicBlock::Create(m_context, "for.cond", function);
        auto* body_block = BasicBlock::Create(m_context, "for.body", function);
        auto* increment_block = BasicBlock::Create(m_context, "for.inc", function);
        auto* end_block = BasicBlock::Create(m_context, "for.end", function);
        LoopContext loop_context = push_loop(increment_block, end_block);
        m_builder.CreateBr(condition_block);

        m_builder.SetInsertPoint(condition_block);
        generate_for_condition(statement->condition.get(), body_block, end_block);

        m_builder.SetInsertPoint(body_block);
        generate_block(statement->body.get(), return_type);

        if (!m_builder.GetInsertBlock()->hasTerminator())
            m_builder.CreateBr(increment_block);

        m_builder.SetInsertPoint(increment_block);

        if (statement->increment)
            evaluate_r_value(statement->increment.get());

        m_builder.CreateBr(condition_block);

        pop_loop(loop_context);
        m_builder.SetInsertPoint(end_block);
    }

    void allow_condition_patterns(ExpressionNode* condition)
    {
        auto* binary_expression = dynamic_cast<BinaryExpression*>(condition);
        if (!binary_expression)
            return;

        if (binary_expression->operation == TokenType_AndAnd)
        {
            allow_condition_patterns(binary_expression->left.get());
            allow_condition_patterns(binary_expression->right.get());
        }
        else if (binary_expression->operation == TokenType_Is)
            m_function_state.condition_patterns.insert(binary_expression);
    }

    void generate_break(BreakStatement* statement)
    {
        if (!m_function_state.loop.break_target)
            error("'break' outside of a loop", *statement, "'break' can only be used inside 'while', 'do' or 'for'");

        m_builder.CreateBr(m_function_state.loop.break_target);
        create_unreachable_block();
    }

    void generate_continue(ContinueStatement* statement)
    {
        if (!m_function_state.loop.continue_target)
            error("'continue' outside of a loop", *statement, "'continue' can only be used inside 'while', 'do' or 'for'");

        m_builder.CreateBr(m_function_state.loop.continue_target);
        create_unreachable_block();
    }

    struct MatchContext
    {
        MatchStatement* statement;
        const TypeInfo& return_type;
        TypedValue value;

        EnumInfo* tagged = nullptr;
        Value* payload = nullptr;
        bool in_place = false;

        BasicBlock* else_block = nullptr;
        BasicBlock* end_block = nullptr;

        std::set<std::string> handled_names;
        std::set<int64_t> handled_constants;
    };

    void read_matched_tag(MatchContext& context)
    {
        context.tagged = tagged_enum_of(context.value.type.llvm_type);
        if (!context.tagged)
        {
            context.tagged = tagged_enum_behind(context.value.type);
            context.in_place = context.tagged != nullptr;
        }

        if (!context.tagged)
            return;

        const EnumInfo& info = *context.tagged;
        Value* slot = context.in_place ? context.value.value : spill_to_temporary(context.value.value, info.tagged_type);
        context.payload = m_builder.CreateStructGEP(info.tagged_type, slot, info.payload_index);
        Value* tag_address = m_builder.CreateStructGEP(info.tagged_type, slot, info.tag_index);
        context.value = TypedValue(m_builder.CreateLoad(info.base_type.llvm_type, tag_address), info.base_type);
    }

    void branch_if_open(BasicBlock* target)
    {
        if (!m_builder.GetInsertBlock()->hasTerminator())
            m_builder.CreateBr(target);
    }

    const EnumVariant& resolve_matched_variant(MatchContext& context, const MatchCase& match_case, ExpressionNode* node)
    {
        const EnumInfo& info = *context.tagged;
        auto* access = dynamic_cast<MemberAccess*>(node);
        TypeInfo tagged_type(info.tagged_type, false);

        if (!access || !names_enum(access) || find_enum_of(access, &tagged_type) != &info)
            error(
                "A case of a match on '" + info.short_name + "' must be one of its values, like '" +
                info.short_name + "." + info.order[0] + "'",
                *node
            );

        if (!context.handled_names.insert(access->member).second)
            error("'" + enum_value_name(access) + "' is handled twice in this match", *node);

        const EnumVariant& variant = info.variants.at(access->member);
        if (match_case.has_bindings && match_case.bindings.size() != variant.fields.size())
            error(
                "'" + enum_value_name(access) + "' holds " + std::to_string(variant.fields.size()) +
                " value(s) but the pattern names " + std::to_string(match_case.bindings.size()),
                *node
            );

        return variant;
    }

    Value* evaluate_match_value(MatchContext& context, const MatchCase& match_case, ExpressionNode* node)
    {
        if (match_case.has_bindings)
            error(
                "Only a value of an enum whose values hold data can be matched with a pattern like "
                "'Shape.Circle(radius)'",
                *node
            );

        TypedValue value = cast_if_needed(evaluate_r_value(node), context.value.type, *node);
        auto* id = dynamic_cast<Identifier*>(node);
        const bool names_type = id && is_type_name(id->name);

        auto* constant = dyn_cast<ConstantInt>(value.value);
        if (constant && !names_type && !context.handled_constants.insert(constant->getValue().getSExtValue()).second)
            error("This value is handled twice in this match", *node);

        return value.value;
    }

    const EnumVariant* generate_case_test(
        MatchContext& context,
        const MatchCase& match_case,
        BasicBlock* case_block,
        BasicBlock* next_block
    )
    {
        const EnumVariant* variant = nullptr;
        Value* condition = nullptr;

        for (const auto& node : match_case.values)
        {
            Value* case_value = nullptr;

            if (context.tagged)
            {
                variant = &resolve_matched_variant(context, match_case, node.get());
                case_value = enum_tag(*context.tagged, static_cast<MemberAccess*>(node.get())->member);
            }
            else
                case_value = evaluate_match_value(context, match_case, node.get());

            Value* is_same = m_builder.CreateICmpEQ(context.value.value, case_value);
            condition = condition ? m_builder.CreateOr(condition, is_same) : is_same;
        }

        m_builder.CreateCondBr(condition, case_block, next_block);

        return variant;
    }

    BasicBlock* create_next_case_block(const MatchContext& context, size_t case_index)
    {
        const auto& cases = context.statement->cases;

        const size_t next_index = case_index + 1;
        if (next_index < cases.size() && !cases[next_index]->is_else)
            return BasicBlock::Create(m_context, "match.next", m_builder.GetInsertBlock()->getParent());

        return context.else_block ? context.else_block : context.end_block;
    }

    void generate_match_cases(MatchContext& context)
    {
        Function* function = m_builder.GetInsertBlock()->getParent();
        BasicBlock* next_block = nullptr;

        for (size_t i = 0; i < context.statement->cases.size(); i++)
        {
            MatchCase& match_case = *context.statement->cases[i];
            m_function_state.current_scope = ++m_function_state.scope_count;

            if (match_case.is_else)
            {
                m_builder.SetInsertPoint(context.else_block);
                generate_block(match_case.body.get(), context.return_type);
                branch_if_open(context.end_block);
                continue;
            }

            if (next_block && next_block != context.else_block && next_block != context.end_block)
                m_builder.SetInsertPoint(next_block);

            auto* case_block = BasicBlock::Create(m_context, "match.case", function);
            next_block = create_next_case_block(context, i);
            const EnumVariant* variant = generate_case_test(context, match_case, case_block, next_block);

            m_builder.SetInsertPoint(case_block);

            if (variant)
                bind_pattern_values(&match_case, *variant, context.payload, context.in_place);

            generate_block(match_case.body.get(), context.return_type);
            branch_if_open(context.end_block);
        }
    }

    void reject_unhandled_values(const MatchContext& context)
    {
        if (!context.tagged || context.else_block)
            return;

        std::string missing;

        for (const auto& value : context.tagged->order)
            if (!context.handled_names.count(value))
                missing += (missing.empty() ? "" : ", ") + context.tagged->short_name + "." + value;

        if (!missing.empty())
            error(
                "match on '" + context.tagged->short_name + "' does not handle " + missing +
                "; add the case or an 'else'",
                *context.statement
            );
    }

    void generate_match(MatchStatement* statement, const TypeInfo& return_type)
    {
        MatchContext context{statement, return_type, evaluate_r_value(statement->value.get())};
        read_matched_tag(context);

        Function* function = m_builder.GetInsertBlock()->getParent();
        context.end_block = BasicBlock::Create(m_context, "match.end", function);

        if (statement->cases.empty())
        {
            m_builder.CreateBr(context.end_block);
            m_builder.SetInsertPoint(context.end_block);

            return;
        }

        const bool has_else = std::any_of(statement->cases.begin(), statement->cases.end(),
            [](const auto& match_case) { return match_case->is_else; });

        if (has_else)
            context.else_block = BasicBlock::Create(m_context, "match.else", function);

        if (statement->cases[0]->is_else)
            m_builder.CreateBr(context.else_block);

        generate_match_cases(context);
        reject_unhandled_values(context);
        m_builder.SetInsertPoint(context.end_block);
    }

    enum class PatternArgument { Compare, Bind, Skip };

    struct EnumTest
    {
        BinaryExpression* binary = nullptr;
        ExpressionNode* value_node = nullptr;
        CallExpression* call = nullptr;
        MemberAccess* access = nullptr;

        EnumInfo* info = nullptr;
        std::optional<TypedValue> value;
        std::vector<PatternArgument> arguments;

        bool is_pattern() const
        {
            return binary->operation == TokenType_Is;
        }
    };

    std::optional<EnumTest> match_enum_side(BinaryExpression* binary, ExpressionNode* side, ExpressionNode* other)
    {
        EnumTest test;
        test.binary = binary;
        test.value_node = other;
        test.call = dynamic_cast<CallExpression*>(side);
        test.access = dynamic_cast<MemberAccess*>(test.call ? test.call->callee.get() : side);
        if (!test.access || !names_enum(test.access))
            return std::nullopt;

        auto* id = static_cast<Identifier*>(test.access->object.get());
        const bool needs_inference = id->generic_arguments.empty() && has_symbol(m_generics.enums, id->name);
        if (needs_inference)
        {
            test.value = evaluate_r_value(other);
            TypeInfo hint = test.value->type;
            if (EnumInfo* behind = tagged_enum_behind(hint))
                hint = TypeInfo(behind->tagged_type, false);

            test.info = find_enum_of(test.access, &hint);
        }
        else
            test.info = find_enum_of(test.access);

        if (!test.info || !test.info->tagged_type)
            return std::nullopt;

        return test;
    }

    std::optional<EnumTest> find_enum_test(BinaryExpression* binary)
    {
        if (auto test = match_enum_side(binary, binary->right.get(), binary->left.get()))
            return test;

        if (binary->operation != TokenType_Is)
            return match_enum_side(binary, binary->left.get(), binary->right.get());

        error("'is' tests a value of an enum whose values hold data, like 'shape is Shape.Circle(radius)'", *binary);
    }

    bool names_nothing(const std::string& name)
    {
        return !is_variable_accessible_in_current_scope(name) && !find_symbol(m_globals.variables, name) &&
            !has_symbol(m_functions.overloads, name) && !has_symbol(m_generics.procedures, name);
    }

    PatternArgument classify_pattern_argument(const EnumTest& test, ExpressionNode* argument)
    {
        auto* plain = dynamic_cast<Identifier*>(argument);
        if (plain && plain->name == "_")
            return PatternArgument::Skip;

        const std::string enum_name = enum_value_name(test.access);
        bool by_reference = false;
        const Identifier* id = pattern_binding(argument, &by_reference);

        if (!test.is_pattern())
        {
            if (plain && id && names_nothing(id->name))
                error(
                    "'" + id->name + "' does not exist; '==' compares values, use 'is' to fill in names, "
                    "like 'value is " + enum_name + "(" + id->name + ")'",
                    *id
                );

            return PatternArgument::Compare;
        }

        if (id && by_reference)
            error(
                "Write '&' before the tested value instead, like '&value is " + enum_name + "(" + id->name +
                ")'; then every name refers to the data in place",
                *id
            );

        if (!id)
            error("'is' fills in names, like '" + enum_name + "(value)'; use '==' to compare against values", *argument);

        if (is_variable_accessible_in_current_scope(id->name))
            error("'" + id->name + "' already exists; pick a new name", *id);

        return PatternArgument::Bind;
    }

    void classify_pattern_arguments(EnumTest& test)
    {
        const std::string name = enum_value_name(test.access);
        const EnumVariant& variant = test.info->variants.at(test.access->member);

        if (!test.call)
            return;

        if (variant.fields.empty())
            error("'" + name + "' holds no values, so it is written without '()'", *test.call);

        if (test.call->arguments.size() != variant.fields.size())
            error(
                "'" + name + "' holds " + std::to_string(variant.fields.size()) + " value(s) but " +
                std::to_string(test.call->arguments.size()) + " were given; write '" + name +
                "' without '()' to accept any values",
                *test.call
            );

        for (const auto& argument : test.call->arguments)
            test.arguments.push_back(classify_pattern_argument(test, argument.get()));

        const bool has_binding =
            std::find(test.arguments.begin(), test.arguments.end(), PatternArgument::Bind) != test.arguments.end();

        if (has_binding && !m_function_state.condition_patterns.count(test.binary))
            error(
                "A test that fills in names like '" + name + "(...)' can only be an if, while or for "
                "condition, or part of one joined by '&&'",
                *test.binary
            );
    }

    Value* compare_pattern_field(const EnumTest& test, size_t index, const TypeInfo& field, Value* address)
    {
        ExpressionNode* argument = test.call->arguments[index].get();

        if (field.llvm_type->isStructTy() || field.llvm_type->isArrayTy())
            error(
                "'" + enum_value_name(test.access) + "' holds a " + type_display_name(field) + " here, which cannot be "
                "compared; write '_' to accept any value",
                *argument
            );

        TypedValue expected = evaluate_r_value(argument, &field);
        expected = cast_if_needed(expected, field, *argument);
        Value* stored = m_builder.CreateLoad(field.llvm_type, address);

        return create_equality(stored, expected.value, field.llvm_type->isFloatingPointTy(), true);
    }

    Value* test_pattern_fields(const EnumTest& test, Value* slot, bool in_place)
    {
        const EnumVariant& variant = test.info->variants.at(test.access->member);
        Value* payload = m_builder.CreateStructGEP(test.info->tagged_type, slot, test.info->payload_index);
        Value* fields_match = m_builder.getTrue();

        for (size_t i = 0; i < test.arguments.size(); i++)
        {
            if (test.arguments[i] == PatternArgument::Skip)
                continue;

            const TypeInfo& field = variant.fields[i];
            Value* address = m_builder.CreateStructGEP(variant.payload, payload, (unsigned)i);

            if (test.arguments[i] == PatternArgument::Compare)
                fields_match = m_builder.CreateAnd(fields_match, compare_pattern_field(test, i, field, address));
            else
                bind_pattern_name(pattern_binding(test.call->arguments[i].get())->name, field, address, in_place);
        }

        return fields_match;
    }

    std::optional<TypedValue> try_enum_test(BinaryExpression* binary)
    {
        std::optional<EnumTest> test = find_enum_test(binary);
        if (!test)
            return std::nullopt;

        classify_pattern_arguments(*test);

        EnumInfo* info = test->info;
        TypedValue value = test->value ? *test->value : evaluate_r_value(test->value_node);
        const bool is_enum = value.type.llvm_type == info->tagged_type;
        const bool in_place = !is_enum && tagged_enum_behind(value.type) == info;
        if (!is_enum && !in_place)
        {
            const std::string action = test->is_pattern() ? "Cannot test '" : "Cannot compare '";
            error(action + type_display_name(value.type) + "' with '" + enum_value_name(test->access) + "'", *binary);
        }

        Value* slot = in_place ? value.value : spill_to_temporary(value.value, info->tagged_type);
        Value* tag_address = m_builder.CreateStructGEP(info->tagged_type, slot, info->tag_index);
        Value* tag = m_builder.CreateLoad(info->base_type.llvm_type, tag_address);
        Value* matched = m_builder.CreateICmpEQ(tag, enum_tag(*info, test->access->member));

        if (test->call)
        {
            Value* fields_match = test_pattern_fields(*test, slot, in_place);
            matched = m_builder.CreateSelect(matched, fields_match, m_builder.getFalse());
        }

        return bool_value(binary->operation == TokenType_NotEqual ? m_builder.CreateNot(matched) : matched);
    }

    void bind_pattern_values(MatchCase* case_statement, const EnumVariant& variant, Value* payload, bool in_place)
    {
        for (size_t i = 0; i < case_statement->bindings.size(); i++)
        {
            const std::string& name = case_statement->bindings[i];
            if (name == "_")
                continue;

            std::string scoped_name = name + '.' + std::to_string(m_function_state.current_scope);
            if (m_function_state.locals.count(scoped_name))
                error("'" + name + "' is declared twice in this match case", *case_statement->values[0]);

            bind_pattern_name(
                name,
                variant.fields[i],
                m_builder.CreateStructGEP(variant.payload, payload, (unsigned)i),
                in_place
            );
        }
    }

    TypedValue evaluate_variable_place(Identifier* id)
    {
        if (!is_local_variable(id->name) && generic_value_binding(id->name))
            error("'" + id->name + "' is a generic value: it cannot be assigned or have its address taken", *id);

        Variable variable = lookup_variable(id->name, *id);
        TypeInfo type = variable.type;
        type.is_const = variable.is_const;

        return TypedValue(variable.storage, type);
    }

    TypedValue evaluate_dereferenced_pointer(UnaryExpression* unary)
    {
        const TypedValue pointer = evaluate_r_value(unary->operand.get());
        const bool can_dereference = pointer.type.llvm_type->isPointerTy() && pointer.type.pointee_type;
        if (!can_dereference)
            throw make_error("Cannot dereference a value of type '" + type_display_name(pointer.type) + "'", *unary)
                .with_label("not a pointer");

        return pointer;
    }

    TypedValue evaluate_dereference(UnaryExpression* unary)
    {
        const TypedValue pointer = evaluate_dereferenced_pointer(unary);
        if (is_multi_level_pointer(pointer.type))
            return TypedValue(pointer.value, peel_pointer_level(pointer.type));

        const PointerLevels& levels = pointer.type.pointer_const;
        TypeInfo pointee(pointer.type.pointee_type, pointer.type.is_unsigned, pointer.type.base_const);

        if (levels.size() > 1)
        {
            pointee.is_const = levels[0];
            pointee.pointer_const.assign(levels.begin() + 1, levels.end());
        }

        apply_dereference_volatility(pointee, pointer.type);

        return TypedValue(pointer.value, pointee);
    }

    TypedValue evaluate_cast_place(CastExpression* expression)
    {
        TypedValue operand = evaluate_l_value(expression->operand.get());
        TypeInfo target_type = resolve_type(expression->target_type.get());

        return TypedValue(m_builder.CreateBitCast(operand.value, m_builder.getPtrTy()), target_type);
    }

    TypedValue evaluate_l_value(ExpressionNode* node)
    {
        if (auto* id = dynamic_cast<Identifier*>(node))
            return locate_errors(*id, [&] { return evaluate_variable_place(id); });

        if (auto* unary = dynamic_cast<UnaryExpression*>(node); unary && unary->operation == '*')
            return evaluate_dereference(unary);

        if (auto* array = dynamic_cast<ArrayAccess*>(node))
            return evaluate_array_access(array);

        if (auto* member = dynamic_cast<MemberAccess*>(node))
            return evaluate_member_access(member);

        if (auto* cast_expression = dynamic_cast<CastExpression*>(node))
            return evaluate_cast_place(cast_expression);

        error("Expression is not an lvalue", *node);
    }

    TypeInfo decayed_array_type(const TypeInfo& array)
    {
        auto* array_type = cast<ArrayType>(array.llvm_type);
        bool pointer_elements = array_type->getElementType()->isPointerTy() && array.pointee_type &&
            !array.function_info && !array.pointer_const.empty();

        PointerLevels levels = pointer_elements ? array.pointer_const : PointerLevels{};
        levels.push_back(false);
        TypeInfo pointer_type(
            m_builder.getPtrTy(), array.is_unsigned, false,
            pointer_elements ? array.pointee_type : array_type->getElementType(), nullptr, levels
        );

        pointer_type.base_const = pointer_elements ? array.base_const : array.is_const;
        apply_address_volatility(pointer_type, array);

        return pointer_type;
    }

    TypedValue decay_array(TypedValue place)
    {
        Value* first = m_builder.CreateInBoundsGEP(
            place.type.llvm_type, place.value,
            {m_builder.getInt64(0), m_builder.getInt64(0)}
        );

        return TypedValue(first, decayed_array_type(place.type));
    }

    TypedValue load_place(TypedValue place)
    {
        if (place.type.llvm_type->isArrayTy())
            return decay_array(place);

        return TypedValue(m_builder.CreateLoad(place.type.llvm_type, place.value, place.type.is_volatile), place.type);
    }

    TypedValue evaluate_identifier(Identifier* id, const TypeInfo* expected_type)
    {
        if (!id->generic_arguments.empty())
            return make_function_value(instantiate_generic_function_value(id, expected_type), expected_type, *id);

        if (!is_local_variable(id->name))
        {
            if (const TypeInfo* bound = generic_value_binding(id->name))
                return generic_value_constant(*bound);

            if (const FunctionInfo* chosen = pick_function_value_overload(id->name, expected_type, *id))
                return make_function_value(*chosen, expected_type, *id);
        }

        if (auto type_id = try_type_name_as_value(id))
            return *type_id;

        Variable variable = lookup_variable(id->name, *id);
        if (variable.type.llvm_type->isArrayTy())
            return decay_array(TypedValue(variable.storage, variable.type));

        Value* loaded = m_builder.CreateLoad(variable.type.llvm_type, variable.storage, variable.type.is_volatile);

        return TypedValue(loaded, variable.type);
    }

    TypedValue evaluate_member_value(MemberAccess* member, const TypeInfo* expected_type)
    {
        if (auto enum_value = try_enum_value(member, expected_type))
            return *enum_value;

        return load_place(evaluate_l_value(member));
    }

    TypedValue evaluate_anonymous_function(const ProcedureDeclaration& procedure, const TypeInfo* expected_type)
    {
        if (!expected_type || !expected_type->function_info || !expected_type->llvm_type->isPointerTy())
            error("An anonymous function can only be used where a single function type is expected", procedure);

        const TypeInfo type = *expected_type;
        FunctionInfo info = *type.function_info;
        std::vector<TypeInfo> parameter_types;

        for (const auto& parameter : procedure.parameters)
            parameter_types.push_back(resolve_parameter_type(parameter));

        if (!signatures_conflict(parameter_types, info.parameter_types))
            error("The parameters of this anonymous function do not match '" + type_display_name(type) + "'", procedure);

        auto* function_type = cast<FunctionType>(type.pointee_type);
        info.function = Function::Create(function_type, Function::InternalLinkage, "anonymous", m_module.get());
        name_function_arguments(info.function, &procedure);

        IRBuilderBase::InsertPointGuard insert_point(m_builder);
        FunctionState enclosing = std::move(m_function_state);
        define_function_body(&procedure, info, &enclosing);
        m_function_state = std::move(enclosing);

        return TypedValue(info.function, type);
    }

    static bool is_empty_function(ExpressionNode* node, const TypeInfo* expected_type)
    {
        const bool expects_function =
            expected_type && expected_type->function_info && expected_type->llvm_type->isPointerTy();

        return expects_function && is_anonymous_struct_initializer(node) &&
            static_cast<StructInitializer*>(node)->fields.empty();
    }

    TypedValue evaluate_empty_function(const SourceLocation& location, const TypeInfo* expected_type)
    {
        ProcedureDeclaration procedure;
        static_cast<SourceLocation&>(procedure) = location;
        procedure.name = "anonymous function";
        procedure.body = std::make_unique<BlockStatement>();

        return evaluate_anonymous_function(procedure, expected_type);
    }

    TypedValue evaluate_call(CallExpression* call, const TypeInfo* expected_type)
    {
        if (auto value = try_enum_construct(call, expected_type))
            return *value;

        return evaluate_function_call(call);
    }

    TypedValue evaluate_r_value(ExpressionNode* node, const TypeInfo* expected_type = nullptr)
    {
        if (auto* id = dynamic_cast<Identifier*>(node))
            return locate_errors(*id, [&] { return evaluate_identifier(id, expected_type); });

        if (auto* number = dynamic_cast<NumberLiteral*>(node))
            return evaluate_number_literal(number);

        if (auto* string = dynamic_cast<::StringLiteral*>(node))
            return evaluate_string_literal(string);

        if (auto* char_literal = dynamic_cast<CharLiteral*>(node))
            return evaluate_char_literal(char_literal);

        if (auto* bool_literal = dynamic_cast<BoolLiteral*>(node))
            return bool_value(m_builder.getInt1(bool_literal->value));

        if (dynamic_cast<NullLiteral*>(node))
            return null_value();

        if (auto* array = dynamic_cast<ArrayAccess*>(node))
            return load_place(evaluate_l_value(array));

        if (auto* member = dynamic_cast<MemberAccess*>(node))
            return locate_errors(*member->object, [&] { return evaluate_member_value(member, expected_type); });

        if (auto* sizeof_expression = dynamic_cast<SizeofExpression*>(node))
            return sizeof_value(sizeof_expression);

        if (auto* cast_expression = dynamic_cast<CastExpression*>(node))
            return evaluate_cast(cast_expression);

        if (auto* call = dynamic_cast<CallExpression*>(node))
            return locate_errors(*call->callee, [&] { return evaluate_call(call, expected_type); });

        if (auto* function = dynamic_cast<AnonymousFunction*>(node))
            return evaluate_anonymous_function(function->procedure, expected_type);

        if (is_empty_function(node, expected_type))
            return evaluate_empty_function(*node, expected_type);

        if (auto* array_initializer = as_array_literal(node, expected_type))
            return evaluate_array_initializer(array_initializer, expected_type);

        if (auto* struct_initializer = dynamic_cast<StructInitializer*>(node))
            return locate_errors(
                *struct_initializer,
                [&] { return evaluate_struct_initializer(struct_initializer, expected_type); }
            );

        if (auto* unary = dynamic_cast<UnaryExpression*>(node))
            return evaluate_unary_expression(unary);

        if (auto* increment_decrement = dynamic_cast<IncrementDecrementExpression*>(node))
            return evaluate_increment_decrement_expression(increment_decrement);

        if (auto* binary = dynamic_cast<BinaryExpression*>(node))
            return evaluate_binary_expression(binary);

        if (auto* ternary = dynamic_cast<TernaryExpression*>(node))
            return evaluate_ternary(ternary, expected_type);

        if (auto* typeinfo_expression = dynamic_cast<TypeinfoExpression*>(node))
            return evaluate_typeinfo(typeinfo_expression);

        if (auto* typeof_expression = dynamic_cast<TypeofExpression*>(node))
            return evaluate_typeof(typeof_expression);

        if (auto* new_expression = dynamic_cast<NewExpression*>(node))
            return evaluate_new(new_expression);

        if (dynamic_cast<SpreadExpression*>(node))
            error("'..' can only be used on the last argument of a call", *node);

        error("Invalid rvalue expression", *node);
    }

    TypedValue evaluate_number_literal(NumberLiteral* literal)
    {
        switch (literal->type)
        {
            case NumberType::I32:
            {
                int64_t int_value = (int64_t)std::stoull(literal->numeric_part, nullptr, 0);
                auto* value = m_builder.getInt32((int32_t)int_value);

                return TypedValue(value, TypeInfo(m_builder.getInt32Ty(), false));
            }
            case NumberType::U32:
            {
                int64_t int_value = (int64_t)std::stoull(literal->numeric_part, nullptr, 0);
                auto* value = m_builder.getInt32((int32_t)int_value);

                return TypedValue(value, TypeInfo(m_builder.getInt32Ty(), true));
            }
            case NumberType::I64:
            {
                int64_t int_value = (int64_t)std::stoull(literal->numeric_part, nullptr, 0);
                auto* value = m_builder.getInt64(int_value);

                return TypedValue(value, TypeInfo(m_builder.getInt64Ty(), false));
            }
            case NumberType::U64:
            {
                int64_t int_value = (int64_t)std::stoull(literal->numeric_part, nullptr, 0);
                auto* value = m_builder.getInt64(int_value);

                return TypedValue(value, TypeInfo(m_builder.getInt64Ty(), true));
            }
            case NumberType::F32:
            {
                double double_value = std::stod(literal->numeric_part);
                auto* value = ConstantFP::get(m_builder.getFloatTy(), (float)double_value);

                return TypedValue(value, TypeInfo(m_builder.getFloatTy(), false));
            }
            case NumberType::F64:
            {
                double double_value = std::stod(literal->numeric_part);
                auto* value = ConstantFP::get(m_builder.getDoubleTy(), double_value);

                return TypedValue(value, TypeInfo(m_builder.getDoubleTy(), false));
            }
        }

        error("Unknown number literal type", *literal);
    }

    TypedValue evaluate_string_literal(::StringLiteral* literal)
    {
        auto* string = m_builder.CreateGlobalString(literal->value, ".str");
        TypeInfo type(m_builder.getPtrTy(), false, false, m_builder.getInt8Ty(), nullptr, {false});
        type.base_const = true;

        return TypedValue(string, type);
    }

    TypedValue evaluate_cast(CastExpression *cast)
    {
        TypeInfo target_type = resolve_type(cast->target_type.get());

        auto* member = dynamic_cast<MemberAccess*>(cast->operand.get());

        auto* element = dynamic_cast<ArrayAccess*>(cast->operand.get());
        if (target_type.llvm_type->isPointerTy() && (element || (member && !names_enum(member))))
        {
            TypedValue place = evaluate_l_value(cast->operand.get());
            if (place.type.llvm_type->isArrayTy())
            {
                Value* first = m_builder.CreateInBoundsGEP(place.type.llvm_type, place.value,
                    {m_builder.getInt64(0), m_builder.getInt64(0)});

                return TypedValue(first, target_type);
            }

            TypedValue loaded(m_builder.CreateLoad(place.type.llvm_type, place.value, place.type.is_volatile), place.type);

            return cast_value(loaded, target_type, *cast);
        }

        TypedValue operand = evaluate_r_value(cast->operand.get());

        if (is_any_type(operand.type) && !is_any_type(target_type))
        {
            if (target_type.llvm_type->isVoidTy())
                error("Cannot cast 'any' to void", *cast);

            Value* data = m_builder.CreateExtractValue(operand.value, 1);

            return TypedValue(m_builder.CreateLoad(target_type.llvm_type, data), target_type);
        }

        if (target_type.function_info && !operand.type.function_info && target_type.llvm_type->isPointerTy())
        {
            if (operand.type.llvm_type->isPointerTy())
                return TypedValue(operand.value, target_type);

            if (operand.type.llvm_type->isIntegerTy() && !operand.type.llvm_type->isIntegerTy(1))
                return TypedValue(m_builder.CreateIntToPtr(operand.value, target_type.llvm_type), target_type);
        }

        return cast_value(operand, target_type, *cast);
    }

    Value* promote_variadic_argument(const TypedValue& argument)
    {
        Type* type = argument.value->getType();
        if (type->isFloatTy())
            return m_builder.CreateFPExt(argument.value, m_builder.getDoubleTy());

        if (type->isIntegerTy() && type->getIntegerBitWidth() < 32)
        {
            if (argument.type.is_unsigned || type->isIntegerTy(1))
                return m_builder.CreateZExt(argument.value, m_builder.getInt32Ty());

            return m_builder.CreateSExt(argument.value, m_builder.getInt32Ty());
        }

        return argument.value;
    }

    struct CallArguments
    {
        const std::vector<std::unique_ptr<ExpressionNode>>& nodes;
        const SourceLocation& line;
        std::vector<TypedValue> values;
        int spread_index = -1;

        bool has_spread() const
        {
            return spread_index >= 0;
        }

        size_t positional_count() const
        {
            return has_spread() ? (size_t)spread_index : values.size();
        }
    };

    static size_t fixed_parameter_count(const FunctionInfo& function)
    {
        return function.parameter_types.size() - (function.has_pack ? 1 : 0);
    }

    static size_t required_parameter_count(const FunctionInfo& function)
    {
        const size_t fixed_count = fixed_parameter_count(function);
        for (size_t i = 0; i < fixed_count && i < function.default_values.size(); i++)
            if (function.default_values[i])
                return i;

        return fixed_count;
    }

    static std::string callee_name(const FunctionInfo& function)
    {
        return function.source_name.empty() ? "this function" : "'" + function.source_name + "'";
    }

    static std::string count_text(size_t count)
    {
        return std::to_string(count) + (count == 1 ? " argument" : " arguments");
    }

    static std::string given_text(size_t count)
    {
        return std::to_string(count) + (count == 1 ? " was" : " were") + " given";
    }

    diag::Error argument_count_error(const FunctionInfo& function, const std::string& message, const SourceLocation& location)
    {
        auto error = make_error(message, location);

        if (function.declaration)
            error.with_note(callee_name(function) + " is declared here", *function.declaration);

        return error;
    }

    void reject_missing_arguments(const FunctionInfo& function, const CallArguments& call)
    {
        const size_t given = call.positional_count();

        const size_t required = required_parameter_count(function);
        if (given >= required)
            return;

        const bool is_exact = required == fixed_parameter_count(function) && !function.is_variadic && !function.has_pack;
        const std::string takes = callee_name(function) + " takes " + (is_exact ? "" : "at least ") + count_text(required);
        auto error = argument_count_error(function, takes + " but " + given_text(given), call.line);

        if (function.declaration && given < function.declaration->parameters.size())
        {
            const auto& parameters = function.declaration->parameters;
            std::string missing;

            for (size_t i = given; i < required && i < parameters.size(); i++)
                missing += (missing.empty() ? "'" : ", '") + parameters[i].name + "'";

            error.with_label("missing " + missing);
        }

        throw error;
    }

    void reject_extra_arguments(const FunctionInfo& function, const CallArguments& call)
    {
        const size_t given = call.positional_count();

        const size_t fixed_count = fixed_parameter_count(function);
        if (given <= fixed_count)
            return;

        const std::string name = callee_name(function);

        if (call.has_spread())
            throw argument_count_error(function, "Too many arguments before '..': " + name + " takes at most " +
                count_text(fixed_count), call.line);

        if (function.is_variadic || function.has_pack)
            return;

        SourceLocation extra = call.line;

        if (fixed_count < call.nodes.size())
        {
            extra = *call.nodes[fixed_count];
            extra.end_line = call.nodes.back()->end_line;
            extra.end_column = call.nodes.back()->end_column;
        }

        const bool is_single = given - fixed_count == 1;
        throw argument_count_error(function, name + " takes " + count_text(fixed_count) + " but " + given_text(given), extra)
            .with_label(is_single ? "unexpected argument" : "unexpected arguments")
            .with_help(is_single ? "remove this argument" : "remove these arguments");
    }

    TypedValue evaluate_default_argument(const FunctionInfo& function, size_t index, const SourceLocation& line)
    {
        if (index >= function.default_values.size() || !function.default_values[index])
            error("Missing argument " + std::to_string(index + 1) + " and no default value available", line);

        ScopeGuard guard(*this, function.module_scope);

        return evaluate_r_value(function.default_values[index], &function.parameter_types[index]);
    }

    Value* build_fixed_argument(const FunctionInfo& function, const CallArguments& call, size_t index)
    {
        const bool is_given = index < call.positional_count();
        TypedValue argument = is_given ? call.values[index] : evaluate_default_argument(function, index, call.line);
        const SourceLocation location = is_given && index < call.nodes.size() ? *call.nodes[index] : call.line;

        try
        {
            return convert(argument, function.parameter_types[index], location).value;
        }
        catch (diag::Error& error)
        {
            if (function.declaration && index < function.declaration->parameters.size())
            {
                const Parameter& parameter = function.declaration->parameters[index];
                if (parameter.location.line > 0)
                    error.with_note("parameter '" + parameter.name + "' of " + callee_name(function) + " is declared here",
                        parameter.location);
            }

            throw;
        }
    }

    Value* build_pack_argument(const FunctionInfo& function, const CallArguments& call)
    {
        if (!call.has_spread())
        {
            const size_t first = std::min(fixed_parameter_count(function), call.positional_count());
            const std::vector<TypedValue> rest(call.values.begin() + first, call.values.end());

            return build_pack(function, rest, call.line).value;
        }

        const TypedValue& spread = call.values[call.spread_index];
        if (spread.type != function.parameter_types.back())
            error(
                "Cannot spread a pack of '" + mangle_type_suffix(find_pack_info(spread.type)->pack_element) +
                "' into a parameter of '.." + mangle_type_suffix(function.pack_element) + "'",
                call.line
            );

        return spread.value;
    }

    std::vector<Value*> build_call_arguments(const FunctionInfo& function, const CallArguments& call)
    {
        if (call.has_spread() && !function.has_pack)
            error("'..' can only spread into a variadic parameter", call.line);

        reject_missing_arguments(function, call);
        reject_extra_arguments(function, call);

        const size_t fixed_count = fixed_parameter_count(function);
        std::vector<Value*> arguments;

        for (size_t i = 0; i < fixed_count; i++)
            arguments.push_back(build_fixed_argument(function, call, i));

        if (function.has_pack)
        {
            arguments.push_back(build_pack_argument(function, call));
            return arguments;
        }

        for (size_t i = fixed_count; i < call.positional_count(); i++)
            arguments.push_back(promote_variadic_argument(call.values[i]));

        return arguments;
    }

    TypedValue evaluate_spread_argument(SpreadExpression* spread, bool is_last)
    {
        if (!is_last)
            error("A '..' spread must be the last argument", *spread);

        TypedValue pack = evaluate_r_value(spread->operand.get());
        if (!find_pack_info(pack.type))
            error("Only a variadic parameter can be spread with '..'", *spread);

        return pack;
    }

    TypedValue evaluate_argument(ExpressionNode* node, const TypeInfo* expected)
    {
        if (expected && find_pack_info(*expected))
            expected = nullptr;

        if (!expected && is_anonymous_struct_initializer(node) && !as_array_literal(node, nullptr))
            error(
                "Cannot tell which struct '{ ... }' is here because the function is overloaded, generic "
                "or variadic; write its type, e.g. 'Foo{ ... }'",
                *node
            );

        return evaluate_r_value(node, expected);
    }

    CallArguments evaluate_call_arguments(const CallExpression& call, const std::vector<TypeInfo>* parameters)
    {
        CallArguments result{call.arguments, call};
        result.values.reserve(call.arguments.size());

        for (size_t i = 0; i < call.arguments.size(); i++)
        {
            ExpressionNode* node = call.arguments[i].get();
            if (auto* spread = dynamic_cast<SpreadExpression*>(node))
            {
                result.values.push_back(evaluate_spread_argument(spread, i + 1 == call.arguments.size()));
                result.spread_index = (int)i;
                continue;
            }

            const TypeInfo* expected = parameters && i < parameters->size() ? &(*parameters)[i] : nullptr;
            result.values.push_back(evaluate_argument(node, expected));
        }

        return result;
    }

    const ProcedureDeclaration* find_only_template(const Identifier& callee)
    {
        auto* generic_set = find_symbol(m_generics.procedures, callee.name);
        if (!generic_set)
            return nullptr;

        const ProcedureDeclaration* only = nullptr;

        for (const ProcedureDeclaration* declaration : *generic_set)
        {
            if (declaration->generic_parameters.size() != callee.generic_arguments.size())
                continue;

            if (only)
                return nullptr;

            only = declaration;
        }

        return only;
    }

    std::optional<std::vector<TypeInfo>> known_parameter_types(const Identifier& callee)
    {
        if (callee.generic_arguments.empty())
        {
            auto* overloads = find_symbol(m_functions.overloads, callee.name);
            if (has_symbol(m_generics.procedures, callee.name) || !overloads || overloads->size() != 1)
                return std::nullopt;

            return overloads->front().parameter_types;
        }

        const ProcedureDeclaration* declaration = find_only_template(callee);
        if (!declaration)
            return std::nullopt;

        std::vector<TypeInfo> type_arguments = resolve_generic_arguments(callee.generic_arguments);
        ScopeGuard guard(*this, declaration->module_scope);
        const std::string failure = coerce_generic_arguments(
            callee.name, declaration->generic_parameters, declaration->generic_value_types, declaration->module_scope,
            type_arguments
        );

        if (!failure.empty())
            return std::nullopt;

        return resolve_generic_signature(declaration, type_arguments).parameter_types;
    }

    TypedValue call_named_function(CallExpression* call, Identifier* callee)
    {
        const std::optional<std::vector<TypeInfo>> parameters = known_parameter_types(*callee);
        const CallArguments evaluated = evaluate_call_arguments(*call, parameters ? &*parameters : nullptr);

        std::vector<TypeInfo> argument_types;
        argument_types.reserve(evaluated.values.size());

        for (const auto& argument : evaluated.values)
            argument_types.push_back(argument.type);

        FunctionInfo function = resolve_call(callee, argument_types, evaluated.spread_index, *call);
        Value* result = create_direct_call(function, build_call_arguments(function, evaluated));

        return TypedValue(result, function.return_type);
    }

    TypedValue call_function_variable(CallExpression* call, Identifier* callee)
    {
        Variable variable = lookup_variable(callee->name, *callee);
        if (!variable.type.function_info)
        {
            const std::string note = variable.declaration.line > 0 ? "'" + callee->name + "' is declared here" : "";
            throw make_error("'" + callee->name + "' is not a function", *call->callee)
                .with_label("this is '" + type_display_name(variable.type) + "'")
                .with_note(note, variable.declaration);
        }

        const FunctionInfo& function = *variable.type.function_info;
        const CallArguments evaluated = evaluate_call_arguments(*call, &function.parameter_types);
        const std::vector<Value*> arguments = build_call_arguments(function, evaluated);
        Value* pointer = m_builder.CreateLoad(variable.type.llvm_type, variable.storage);
        Value* result = m_builder.CreateCall(cast<FunctionType>(variable.type.pointee_type), pointer, arguments);

        return TypedValue(result, function.return_type);
    }

    TypedValue call_function_value(CallExpression* call)
    {
        TypedValue callee = evaluate_r_value(call->callee.get());
        if (!callee.type.function_info)
            throw make_error("Cannot call a value of type '" + type_display_name(callee.type) + "'", *call->callee)
                .with_label("not a function");

        const FunctionInfo& function = *callee.type.function_info;
        const CallArguments evaluated = evaluate_call_arguments(*call, &function.parameter_types);
        const std::vector<Value*> arguments = build_call_arguments(function, evaluated);
        Value* result = m_builder.CreateCall(cast<FunctionType>(callee.type.pointee_type), callee.value, arguments);

        return TypedValue(result, function.return_type);
    }

    TypedValue evaluate_function_call(CallExpression* call)
    {
        auto* callee = dynamic_cast<Identifier*>(call->callee.get());
        if (!callee)
            return call_function_value(call);

        const bool has_generic_arguments = !callee->generic_arguments.empty();
        const bool names_function =
            has_symbol(m_functions.overloads, callee->name) || has_symbol(m_generics.procedures, callee->name);

        if (!has_generic_arguments && !names_function && is_atomic_intrinsic(callee->name))
            return evaluate_atomic_intrinsic(callee->name, call);

        if (has_generic_arguments || (names_function && !is_local_variable(callee->name)))
            return call_named_function(call, callee);

        return call_function_variable(call, callee);
    }

    bool is_multi_level_pointer(const TypeInfo& type) const
    {
        return type.llvm_type->isPointerTy() && type.pointer_const.size() > 1 && !type.function_info;
    }

    static bool is_atomic_intrinsic(const std::string& name)
    {
        static const std::set<std::string> names = {
            "atomic_load", "atomic_store", "atomic_exchange", "atomic_compare_exchange",
            "atomic_add", "atomic_sub", "atomic_and", "atomic_or", "atomic_xor", "atomic_fence"};

        return names.count(name) != 0;
    }

    struct AtomicTarget
    {
        Value* pointer;
        TypeInfo value_type;
        Align align;
    };

    static size_t atomic_argument_count(const std::string& name)
    {
        if (name == "atomic_fence")
            return 0;

        if (name == "atomic_load")
            return 1;

        return name == "atomic_compare_exchange" ? 3 : 2;
    }

    static bool is_atomic_integer(Type* type)
    {
        return type->isIntegerTy() && type->getIntegerBitWidth() >= 8 && llvm::isPowerOf2_32(type->getIntegerBitWidth());
    }

    AtomicTarget evaluate_atomic_target(const std::string& name, CallExpression* call)
    {
        TypedValue pointer = evaluate_r_value(call->arguments[0].get());
        if (!pointer.type.llvm_type->isPointerTy() || !pointer.type.pointee_type)
            error("The first argument of '" + name + "' must be a pointer", *call);

        TypeInfo element = is_multi_level_pointer(pointer.type)
            ? peel_pointer_level(pointer.type)
            : TypeInfo(pointer.type.pointee_type, pointer.type.is_unsigned, pointer.type.base_const);

        if (!is_atomic_integer(element.llvm_type) && !element.llvm_type->isPointerTy())
            error("'" + name + "' works on integers (not bool) and pointers only", *call);

        if (name != "atomic_load" && element.is_const)
            error("'" + name + "' cannot write through a pointer to const", *call);

        element.is_const = false;

        return {pointer.value, element, Align(m_module->getDataLayout().getTypeStoreSize(element.llvm_type))};
    }

    Value* evaluate_atomic_operand(ExpressionNode* node, const TypeInfo& type)
    {
        return cast_if_needed(evaluate_r_value(node, &type), type, *node).value;
    }

    TypedValue evaluate_atomic_load(const AtomicTarget& target)
    {
        LoadInst* load = m_builder.CreateLoad(target.value_type.llvm_type, target.pointer);
        load->setAtomic(ATOMIC_ORDERING);
        load->setAlignment(target.align);

        return TypedValue(load, target.value_type);
    }

    TypedValue evaluate_atomic_store(const AtomicTarget& target, CallExpression* call)
    {
        Value* value = evaluate_atomic_operand(call->arguments[1].get(), target.value_type);
        StoreInst* store = m_builder.CreateStore(value, target.pointer);
        store->setAtomic(ATOMIC_ORDERING);
        store->setAlignment(target.align);

        return TypedValue(nullptr, TypeInfo(m_builder.getVoidTy(), false));
    }

    TypedValue evaluate_atomic_compare_exchange(const AtomicTarget& target, CallExpression* call)
    {
        Value* expected = evaluate_atomic_operand(call->arguments[1].get(), target.value_type);
        Value* desired = evaluate_atomic_operand(call->arguments[2].get(), target.value_type);
        Value* pair = m_builder.CreateAtomicCmpXchg(
            target.pointer, expected, desired, target.align, ATOMIC_ORDERING, ATOMIC_ORDERING
        );

        return bool_value(m_builder.CreateExtractValue(pair, 1));
    }

    static AtomicRMWInst::BinOp atomic_operation(const std::string& name)
    {
        static const NameMap<AtomicRMWInst::BinOp> operations = {
            {"atomic_add", AtomicRMWInst::Add},
            {"atomic_sub", AtomicRMWInst::Sub},
            {"atomic_and", AtomicRMWInst::And},
            {"atomic_or", AtomicRMWInst::Or},
            {"atomic_xor", AtomicRMWInst::Xor},
        };

        auto found = operations.find(name);

        return found == operations.end() ? AtomicRMWInst::Xchg : found->second;
    }

    TypedValue evaluate_atomic_update(const std::string& name, const AtomicTarget& target, CallExpression* call)
    {
        const AtomicRMWInst::BinOp operation = atomic_operation(name);
        if (operation != AtomicRMWInst::Xchg && !is_atomic_integer(target.value_type.llvm_type))
            error("'" + name + "' works on integers only", *call);

        Value* operand = evaluate_atomic_operand(call->arguments[1].get(), target.value_type);
        Value* previous = m_builder.CreateAtomicRMW(operation, target.pointer, operand, target.align, ATOMIC_ORDERING);

        return TypedValue(previous, target.value_type);
    }

    TypedValue evaluate_atomic_intrinsic(const std::string& name, CallExpression* call)
    {
        const size_t argument_count = atomic_argument_count(name);
        if (call->arguments.size() != argument_count)
            error("'" + name + "' takes " + count_text(argument_count), *call);

        if (name == "atomic_fence")
        {
            m_builder.CreateFence(ATOMIC_ORDERING);
            return TypedValue(nullptr, TypeInfo(m_builder.getVoidTy(), false));
        }

        const AtomicTarget target = evaluate_atomic_target(name, call);

        if (name == "atomic_load")
            return evaluate_atomic_load(target);

        if (name == "atomic_store")
            return evaluate_atomic_store(target, call);

        if (name == "atomic_compare_exchange")
            return evaluate_atomic_compare_exchange(target, call);

        return evaluate_atomic_update(name, target, call);
    }

    TypeInfo peel_pointer_level(const TypeInfo& type)
    {
        PointerLevels rest(type.pointer_const.begin(), type.pointer_const.end() - 1);
        TypeInfo inner(m_builder.getPtrTy(), type.is_unsigned, rest.back(), type.pointee_type, nullptr, rest);
        inner.base_const = type.base_const;
        apply_dereference_volatility(inner, type);

        return inner;
    }

    TypedValue index_pack(const TypedValue& base, const StructInfo& pack, Value* index)
    {
        Value* data_address = m_builder.CreateStructGEP(base.type.llvm_type, base.value, 0);
        Value* data = m_builder.CreateLoad(m_builder.getPtrTy(), data_address);

        return TypedValue(m_builder.CreateInBoundsGEP(pack.pack_element.llvm_type, data, index), pack.pack_element);
    }

    TypedValue index_array(const TypedValue& base, Value* index)
    {
        Type* array_type = base.type.llvm_type;
        Type* element_type = array_type->getArrayElementType();
        Value* address = m_builder.CreateInBoundsGEP(array_type, base.value, {m_builder.getInt64(0), index});

        TypeInfo element(element_type, base.type.is_unsigned, base.type.is_const);
        element.is_volatile = base.type.is_volatile;
        element.pointee_volatile = base.type.pointee_volatile;

        if (element_type->isArrayTy() || element_type->isPointerTy())
        {
            element.pointee_type = base.type.pointee_type;
            element.function_info = base.type.function_info;
            element.pointer_const = base.type.pointer_const;
            element.base_const = base.type.base_const;
        }

        return TypedValue(address, element);
    }

    TypedValue index_pointer(const TypedValue& base, Value* index, const ArrayAccess& access)
    {
        if (!base.type.pointee_type)
            error("Cannot index pointer without pointee type", access);

        Value* pointer = m_builder.CreateLoad(base.type.llvm_type, base.value, base.type.is_volatile);

        if (is_multi_level_pointer(base.type))
        {
            Value* slot = m_builder.CreateInBoundsGEP(m_builder.getPtrTy(), pointer, index);
            return TypedValue(slot, peel_pointer_level(base.type));
        }

        Type* element_type = base.type.pointee_type;
        Value* address = m_builder.CreateInBoundsGEP(element_type, pointer, index);
        TypeInfo element(element_type, base.type.is_unsigned, base.type.base_const);
        apply_dereference_volatility(element, base.type);

        const auto& function_info = base.type.function_info;
        if (function_info && element_type->isArrayTy())
        {
            element.pointee_type = element_type;
            element.function_info = function_info;
        }
        else if (function_info && element_type->isPointerTy())
        {
            element.pointee_type = function_info->function->getFunctionType();
            element.function_info = function_info;
        }

        return TypedValue(address, element);
    }

    TypedValue evaluate_array_access(ArrayAccess* access)
    {
        TypedValue index = evaluate_r_value(access->index.get());
        if (!index.type.llvm_type->isIntegerTy(64))
            index = cast_value(index, TypeInfo(m_builder.getInt64Ty(), false), *access->index);

        TypedValue base = evaluate_l_value(access->array.get());
        if (const StructInfo* pack = find_pack_info(base.type))
            return index_pack(base, *pack, index.value);

        if (base.type.llvm_type->isArrayTy())
            return index_array(base, index.value);

        if (base.type.llvm_type->isPointerTy())
            return index_pointer(base, index.value, *access);

        throw make_error("Cannot index a value of type '" + type_display_name(base.type) + "'", *access->array)
            .with_label("not an array or pointer");
    }

    EnumInfo* find_enum_of(MemberAccess* access, const TypeInfo* hint = nullptr)
    {
        auto* id = dynamic_cast<Identifier*>(access->object.get());
        if (!id || is_value_name(id->name))
            return nullptr;

        EnumInfo* info = nullptr;

        if (const EnumDeclaration** generic = find_symbol(m_generics.enums, id->name))
        {
            if (!id->generic_arguments.empty())
                info = &m_types.enums[instantiate_generic_enum(id->name, id->generic_arguments, *access)];
            else
            {
                info = hint ? tagged_enum_of(hint->llvm_type) : nullptr;
                if (info && info->generic_declaration != *generic)
                    error(
                        "'" + id->name + "." + access->member + "' is not a '" + type_display_name(*hint) + "'",
                        *access
                    );

                if (!info)
                    error(
                        "Cannot tell which '" + id->name + "' is meant by '" + id->name + "." + access->member +
                        "'; use it where its type is known, or write '" + id->name + "<...>." + access->member + "'",
                        *access
                    );
            }
        }
        else if (id->generic_arguments.empty())
            info = find_symbol(m_types.enums, id->name);

        if (info && !info->values.count(access->member))
        {
            std::vector<std::string> names;

            for (const auto& [name, value] : info->values)
                names.push_back(name);

            throw make_error("'" + id->name + "' has no value '" + access->member + "'", *access)
                .with_label("unknown enum value")
                .with_help(diag::did_you_mean(access->member, names));
        }

        return info;
    }

    std::string enum_value_name(MemberAccess* access) const
    {
        return static_cast<Identifier*>(access->object.get())->name + "." + access->member;
    }

    ConstantInt* enum_tag(const EnumInfo& info, const std::string& value) const
    {
        return ConstantInt::get(cast<IntegerType>(info.base_type.llvm_type), info.values.at(value), !info.base_type.is_unsigned);
    }

    EnumInfo* tagged_enum_of(Type* type)
    {
        auto found = m_types.tagged_enums.find(type);
        return found == m_types.tagged_enums.end() ? nullptr : &m_types.enums[found->second];
    }

    EnumInfo* tagged_enum_behind(const TypeInfo& type)
    {
        if (!type.llvm_type->isPointerTy() || !type.pointee_type || type.function_info || is_multi_level_pointer(type))
            return nullptr;

        return tagged_enum_of(type.pointee_type);
    }

    void bind_pattern_name(const std::string& name, const TypeInfo& field, Value* address, bool in_place)
    {
        Function* function = m_builder.GetInsertBlock()->getParent();
        IRBuilder<> entry(&function->getEntryBlock(), function->getEntryBlock().begin());
        std::string scoped_name = name + '.' + std::to_string(m_function_state.current_scope);

        if (in_place)
        {
            AllocaInst* slot = entry.CreateAlloca(m_builder.getPtrTy(), nullptr, scoped_name + ".addr");
            m_builder.CreateStore(address, slot);
            Variable variable(field, slot, false);
            variable.by_pointer = true;
            m_function_state.locals[scoped_name] = variable;

            return;
        }

        AllocaInst* storage = entry.CreateAlloca(field.llvm_type, nullptr, scoped_name);
        m_builder.CreateStore(m_builder.CreateLoad(field.llvm_type, address), storage);
        m_function_state.locals[scoped_name] = Variable(field, storage, false);
    }

    bool names_enum(MemberAccess* access)
    {
        auto* id = dynamic_cast<Identifier*>(access->object.get());
        if (!id || is_value_name(id->name))
            return false;

        if (has_symbol(m_generics.enums, id->name))
            return true;

        return id->generic_arguments.empty() && has_symbol(m_types.enums, id->name);
    }

    std::optional<TypedValue> try_enum_value(MemberAccess* access, const TypeInfo* hint = nullptr)
    {
        EnumInfo* info = find_enum_of(access, hint);
        if (!info)
            return std::nullopt;

        if (!info->tagged_type)
        {
            TypeInfo type = info->base_type;
            type.enum_name = info->name;

            return TypedValue(enum_tag(*info, access->member), type);
        }

        const EnumVariant& variant = info->variants.at(access->member);
        if (!variant.fields.empty())
            error(
                "'" + enum_value_name(access) + "' holds " + std::to_string(variant.fields.size()) +
                " value(s); write '" + enum_value_name(access) + "(...)'",
                *access
            );

        std::vector<Constant*> elements;

        for (unsigned i = 0; i < info->tagged_type->getNumElements(); i++)
        {
            Constant* zero = Constant::getNullValue(info->tagged_type->getElementType(i));
            elements.push_back(i == info->tag_index ? enum_tag(*info, access->member) : zero);
        }

        return TypedValue(ConstantStruct::get(info->tagged_type, elements), TypeInfo(info->tagged_type, false));
    }

    std::optional<TypedValue> try_enum_construct(CallExpression* call, const TypeInfo* hint = nullptr)
    {
        auto* access = dynamic_cast<MemberAccess*>(call->callee.get());
        if (!access)
            return std::nullopt;

        EnumInfo* info = find_enum_of(access, hint);
        if (!info)
            return std::nullopt;

        const EnumVariant* variant = info->tagged_type ? &info->variants.at(access->member) : nullptr;
        if (!variant || variant->fields.empty())
            error("'" + enum_value_name(access) + "' holds no values, so it is written without '()'", *call);

        if (call->arguments.size() != variant->fields.size())
            error(
                "'" + enum_value_name(access) + "' holds " + std::to_string(variant->fields.size()) +
                " value(s) but " + std::to_string(call->arguments.size()) + " were given",
                *call
            );

        StructType* type = info->tagged_type;
        Value* slot = spill_to_temporary(Constant::getNullValue(type), type);
        m_builder.CreateStore(enum_tag(*info, access->member), m_builder.CreateStructGEP(type, slot, info->tag_index));
        Value* payload = m_builder.CreateStructGEP(type, slot, info->payload_index);

        for (size_t i = 0; i < call->arguments.size(); i++)
        {
            const TypeInfo& field = variant->fields[i];
            TypedValue argument = evaluate_r_value(call->arguments[i].get(), &field);
            argument = convert(argument, field, *call->arguments[i]);
            m_builder.CreateStore(argument.value, m_builder.CreateStructGEP(variant->payload, payload, (unsigned)i));
        }

        return TypedValue(m_builder.CreateLoad(type, slot), TypeInfo(type, false));
    }

    TypedValue evaluate_member_access(MemberAccess* access)
    {
        if (names_enum(access))
            error("Cannot assign to or take the address of enum value " + access->member, *access);

        bool in_place = is_l_value_node(access->object.get());
        TypedValue object = in_place
            ? evaluate_l_value(access->object.get())
            : evaluate_r_value(access->object.get());

        if (!in_place && object.type.llvm_type->isStructTy())
            object.value = spill_to_temporary(object.value, object.type.llvm_type);

        if (object.type.llvm_type->isStructTy())
        {
            TypedValue field =
                struct_field_pointer(object.value, object.type.llvm_type, object.type.is_const, access->member, *access);

            field.type.is_volatile = field.type.is_volatile || object.type.is_volatile;

            return field;
        }

        if (is_struct_pointer(object.type))
        {
            if (is_l_value_node(access->object.get()))
                object.value = m_builder.CreateLoad(object.type.llvm_type, object.value, object.type.is_volatile);

            TypedValue field =
                struct_field_pointer(object.value, object.type.pointee_type, object.type.base_const, access->member, *access);

            field.type.is_volatile =
                field.type.is_volatile || (!object.type.pointee_volatile.empty() && object.type.pointee_volatile[0]);

            return field;
        }

        throw make_error("Cannot access '." + access->member + "' on a value of type '" + type_display_name(object.type) + "'",
            *access).with_label("'" + type_display_name(object.type) + "' has no fields");
    }

    Value* spill_to_temporary(Value* value, Type* type)
    {
        Function* function = m_builder.GetInsertBlock()->getParent();
        IRBuilder<> entry(&function->getEntryBlock(), function->getEntryBlock().begin());
        AllocaInst* slot = entry.CreateAlloca(type, nullptr, "temp");
        m_builder.CreateStore(value, slot);

        return slot;
    }

    bool is_l_value_node(ExpressionNode* node) const
    {
        if (auto* unary = dynamic_cast<UnaryExpression*>(node))
            return unary->operation == '*';

        return dynamic_cast<Identifier*>(node) || dynamic_cast<ArrayAccess*>(node) ||
            dynamic_cast<MemberAccess*>(node) || dynamic_cast<CastExpression*>(node);
    }

    bool is_struct_pointer(const TypeInfo& type) const
    {
        return type.llvm_type->isPointerTy() && type.pointee_type && type.pointee_type->isStructTy() &&
            type.pointer_const.size() <= 1 && !type.function_info;
    }

    TypedValue struct_field_pointer(
        Value* struct_pointer,
        Type* struct_type,
        bool is_const,
        const std::string& member,
        const SourceLocation& line
    )
    {
        const StructInfo* struct_info = find_struct_info(struct_type);
        if (!struct_info)
            error("Unknown struct type", line);

        auto found = struct_info->field_indices.find(member);
        if (found == struct_info->field_indices.end())
            throw unknown_field_error(*struct_info, member, line, "No field");

        TypeInfo field_type = struct_info->field_types.at(member);
        field_type.is_const = is_const || field_type.is_const;

        auto* field_pointer = m_builder.CreateStructGEP(struct_type, struct_pointer, found->second);

        return TypedValue(field_pointer, field_type);
    }

    TypeInfo array_element_value_type(ExpressionNode* node)
    {
        TypeInfo type = evaluate_r_value(node).type;

        auto* id = dynamic_cast<Identifier*>(node);
        if (!id || is_local_variable(id->name))
            return type;

        const FunctionInfo* chosen = pick_function_value_overload(id->name, nullptr, *id);
        if (!chosen)
            return type;

        Function* function = chosen->function;

        return TypeInfo(
            function->getType(), false, false, function->getFunctionType(), std::make_shared<FunctionInfo>(*chosen)
        );
    }

    TypeInfo infer_element_type(const StructInitializer& initializer)
    {
        if (initializer.fields.empty())
            error("Cannot infer array type from empty initializer", initializer);

        TypeInfo element_type = array_element_value_type(initializer.fields[0].value.get());

        for (size_t i = 1; i < initializer.fields.size(); i++)
        {
            TypeInfo next_type = array_element_value_type(initializer.fields[i].value.get());
            element_type = promote_to_common_type(element_type, next_type);
        }

        return element_type;
    }

    static TypeInfo expected_element_type(const TypeInfo& array_type)
    {
        TypeInfo element_type(array_type.llvm_type->getArrayElementType(), array_type.is_unsigned);

        if (array_type.function_info)
        {
            element_type.pointee_type = array_type.pointee_type;
            element_type.function_info = array_type.function_info;
        }

        return element_type;
    }

    TypedValue evaluate_array_initializer(StructInitializer* initializer, const TypeInfo* expected_type)
    {
        const bool has_expected_array = expected_type && expected_type->llvm_type->isArrayTy();
        const size_t array_size =
            has_expected_array ? expected_type->llvm_type->getArrayNumElements() : initializer->fields.size();

        const TypeInfo element_type =
            has_expected_array ? expected_element_type(*expected_type) : infer_element_type(*initializer);

        auto* llvm_type = ArrayType::get(element_type.llvm_type, array_size);
        TypeInfo array_type(llvm_type, element_type.is_unsigned);
        array_type.pointee_type = element_type.pointee_type;
        array_type.function_info = element_type.function_info;

        Value* storage = create_entry_alloca(llvm_type, "array_tmp");
        initialize_array_in_place(storage, array_type, initializer);

        return TypedValue(m_builder.CreateLoad(llvm_type, storage), array_type);
    }

    TypedValue evaluate_struct_initializer(StructInitializer* initializer, const TypeInfo* expected_type = nullptr)
    {
        const StructInfo& info = initialized_struct(initializer, expected_type);
        Value* alloca = create_entry_alloca(info.type, "struct_tmp");

        initialize_struct_in_place(alloca, TypeInfo(info.type, false), initializer);

        auto* struct_value = m_builder.CreateLoad(info.type, alloca);

        return TypedValue(struct_value, TypeInfo(info.type, false));
    }

    static bool is_constant_that_fits(const TypedValue& value, const TypeInfo& type)
    {
        auto* integer = dyn_cast<ConstantInt>(value.value);
        if (!integer || !type.llvm_type->isIntegerTy())
            return isa<Constant>(value.value) && type.llvm_type->isFloatingPointTy();

        const unsigned bits = type.llvm_type->getIntegerBitWidth();
        return type.is_unsigned ? integer->getValue().isIntN(bits) : integer->getValue().isSignedIntN(bits);
    }

    TypeInfo ternary_type(const TypedValue& then_value, const TypedValue& else_value)
    {
        Type* then_type = then_value.type.llvm_type;
        Type* else_type = else_value.type.llvm_type;
        const bool has_bool = then_type->isIntegerTy(1) || else_type->isIntegerTy(1);
        const bool has_numbers =
            (then_type->isIntegerTy() || then_type->isFloatingPointTy()) &&
            (else_type->isIntegerTy() || else_type->isFloatingPointTy());

        if (has_bool || !has_numbers || is_constant_that_fits(else_value, then_value.type))
            return then_value.type;

        const TypeInfo common_type = promote_to_common_type(then_value.type, else_value.type);
        return common_type.llvm_type == then_type ? then_value.type : common_type;
    }

    TypedValue evaluate_ternary(TernaryExpression* ternary, const TypeInfo* expected_type = nullptr)
    {
        TypedValue condition = evaluate_r_value(ternary->condition.get());
        condition = ensure_boolean_type(condition, *ternary->condition);
        const TypeInfo* hint = expected_type && tagged_enum_of(expected_type->llvm_type) ? expected_type : nullptr;

        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* then_block = BasicBlock::Create(m_context, "tern.then", function);
        auto* else_block = BasicBlock::Create(m_context, "tern.else", function);
        auto* end_block = BasicBlock::Create(m_context, "tern.end", function);
        m_builder.CreateCondBr(condition.value, then_block, else_block);

        m_builder.SetInsertPoint(then_block);
        TypedValue then_value = evaluate_r_value(ternary->then_expression.get(), hint);
        then_block = m_builder.GetInsertBlock();

        m_builder.SetInsertPoint(else_block);

        TypedValue else_value = evaluate_r_value(ternary->else_expression.get(), hint);
        if (else_value.type.base_const)
            then_value.type.base_const = true;

        const TypeInfo type = ternary_type(then_value, else_value);
        else_value = convert(else_value, type, *ternary->else_expression);
        else_block = m_builder.GetInsertBlock();
        m_builder.CreateBr(end_block);

        m_builder.SetInsertPoint(then_block);
        then_value = cast_if_needed(then_value, type, *ternary->then_expression);
        m_builder.CreateBr(end_block);

        m_builder.SetInsertPoint(end_block);
        auto* phi = m_builder.CreatePHI(then_value.value->getType(), 2, "tern");
        phi->addIncoming(then_value.value, then_block);
        phi->addIncoming(else_value.value, else_block);

        return TypedValue(phi, type);
    }

    TypedValue evaluate_increment_decrement_expression(IncrementDecrementExpression* increment_decrement)
    {
        const char* operator_name = increment_decrement->is_increment ? "increment" : "decrement";

        if (!is_l_value_node(increment_decrement->operand.get()))
            error(std::string("Cannot ") + operator_name + " a non-lvalue expression", *increment_decrement);

        TypedValue left = evaluate_l_value(increment_decrement->operand.get());
        if (left.type.is_const)
            error(std::string("Cannot ") + operator_name + " a constant", *increment_decrement);

        Type* type = left.type.llvm_type;
        Value* old_value = m_builder.CreateLoad(type, left.value, left.type.is_volatile);
        Value* new_value = nullptr;

        if (type->isPointerTy())
        {
            new_value = m_builder.CreateGEP(pointer_step_type(left.type, *increment_decrement), old_value,
                m_builder.getInt64(increment_decrement->is_increment ? 1 : -1));
        }
        else if (type->isFloatingPointTy())
        {
            Value* one = llvm::ConstantFP::get(type, 1.0);
            new_value =
                increment_decrement->is_increment ? m_builder.CreateFAdd(old_value, one) : m_builder.CreateFSub(old_value, one);
        }
        else if (type->isIntegerTy() && !type->isIntegerTy(1))
        {
            Value* one = llvm::ConstantInt::get(type, 1);
            new_value =
                increment_decrement->is_increment ? m_builder.CreateAdd(old_value, one) : m_builder.CreateSub(old_value, one);
        }
        else
            error(std::string("Cannot ") + operator_name + " a value of this type", *increment_decrement);

        m_builder.CreateStore(new_value, left.value, left.type.is_volatile);
        TypeInfo result_type = left.type;
        result_type.is_const = false;

        return TypedValue(increment_decrement->is_prefix ? new_value : old_value, result_type);
    }

    static bool tracks_pointer_levels(const TypeInfo& type)
    {
        return type.llvm_type->isPointerTy() && type.pointee_type && !type.function_info && !type.pointer_const.empty();
    }

    TypeInfo address_of_type(const TypeInfo& type)
    {
        const bool adds_level = tracks_pointer_levels(type);
        Type* pointee_type = adds_level ? type.pointee_type : type.llvm_type;
        PointerLevels levels = adds_level ? type.pointer_const : PointerLevels{};

        if (adds_level)
            levels.back() = type.is_const;

        levels.push_back(false);

        TypeInfo pointer(m_builder.getPtrTy(), type.is_unsigned, false, pointee_type, nullptr, levels);
        pointer.base_const = adds_level ? type.base_const : type.is_const;
        apply_address_volatility(pointer, type);

        return pointer;
    }

    TypedValue load_dereferenced(UnaryExpression* unary)
    {
        const TypedValue pointer = evaluate_dereferenced_pointer(unary);
        if (is_multi_level_pointer(pointer.type))
        {
            const TypeInfo inner = peel_pointer_level(pointer.type);
            return TypedValue(m_builder.CreateLoad(inner.llvm_type, pointer.value, inner.is_volatile), inner);
        }

        TypeInfo pointee(pointer.type.pointee_type, pointer.type.is_unsigned, pointer.type.base_const);
        apply_dereference_volatility(pointee, pointer.type);

        return load_place(TypedValue(pointer.value, pointee));
    }

    TypedValue negate(const TypedValue& operand)
    {
        Value* result = operand.type.llvm_type->isFloatingPointTy()
            ? m_builder.CreateFNeg(operand.value)
            : m_builder.CreateNeg(operand.value);

        return TypedValue(result, operand.type);
    }

    TypedValue invert_bits(const TypedValue& operand, const UnaryExpression& unary)
    {
        const Type* llvm_type = operand.type.llvm_type;
        if (!llvm_type->isIntegerTy() || llvm_type->isIntegerTy(1))
            error("'~' needs an integer", unary);

        TypeInfo type = operand.type;
        type.is_const = false;

        return TypedValue(m_builder.CreateNot(operand.value), type);
    }

    TypedValue evaluate_unary_expression(UnaryExpression* unary)
    {
        ExpressionNode* operand = unary->operand.get();

        switch (unary->operation)
        {
            case '&':
            {
                const TypedValue place = evaluate_l_value(operand);
                return TypedValue(place.value, address_of_type(place.type));
            }
            case '*':
                return load_dereferenced(unary);
            case '-':
                return negate(evaluate_r_value(operand));
            case '!':
            {
                const TypedValue condition = ensure_boolean_type(evaluate_r_value(operand), *unary);
                return TypedValue(m_builder.CreateNot(condition.value), TypeInfo(m_builder.getInt1Ty(), false));
            }
            case '~':
                return invert_bits(evaluate_r_value(operand), *unary);
            default:
                error("Unknown unary operator", *unary);
        }
    }

    diag::Error const_assign_error(const Identifier* id, const BinaryExpression& assign)
    {
        auto error = make_error("Cannot assign to '" + id->name + "' because it is const", assign)
            .with_label("assignment to a const variable");

        SourceLocation declaration = find_local_declaration(id->name);
        if (declaration.line > 0)
            error.with_note("'" + id->name + "' is declared const here", declaration)
                .with_help("remove 'const' from its declaration to make it mutable");

        return error;
    }

    SourceLocation find_local_declaration(const std::string& name) const
    {
        const auto& scopes = m_function_state.scopes;
        int32_t index = scopes.empty() ? -1 : (int32_t)m_function_state.current_scope;
        for (; index >= 0; index = scopes[index].parent)
        {
            auto found = m_function_state.locals.find(name + '.' + std::to_string(scopes[index].id));
            if (found != m_function_state.locals.end())
                return found->second.declaration;
        }

        return {};
    }

    void reject_const_target(ExpressionNode* target, BinaryExpression* binary)
    {
        if (auto* id = dynamic_cast<Identifier*>(target))
            throw const_assign_error(id, *binary);

        if (auto* member = dynamic_cast<MemberAccess*>(target))
            error("Cannot assign to constant member '" + member->member + "'", *binary);

        if (dynamic_cast<ArrayAccess*>(target))
            error("Cannot assign to constant array element", *binary);

        auto* unary = dynamic_cast<UnaryExpression*>(target);
        if (!unary)
            error("Cannot assign to constant expression", *binary);

        if (binary->operation != '=')
            error("Cannot assign to constant through pointer dereference", *binary);

        if (unary->operation == '*')
            error("Cannot assign to const-qualified pointee", *binary);
    }

    bool is_aggregate_r_value(ExpressionNode* node)
    {
        if (auto* member = dynamic_cast<MemberAccess*>(node))
            return names_enum(member);

        return dynamic_cast<StructInitializer*>(node) || dynamic_cast<CallExpression*>(node) ||
            dynamic_cast<TernaryExpression*>(node);
    }

    TypedValue assign_aggregate(BinaryExpression* binary, const TypedValue& target)
    {
        ExpressionNode* source_node = binary->right.get();
        const bool is_r_value = is_aggregate_r_value(source_node);
        TypedValue source = is_r_value ? evaluate_r_value(source_node, &target.type) : evaluate_l_value(source_node);
        check_aggregate_copy(source.type, target.type, *binary);

        if (is_r_value)
        {
            Value* temporary = create_entry_alloca(source.type.llvm_type, "temp_aggregate");
            m_builder.CreateStore(source.value, temporary);
            source.value = temporary;
        }

        const uint64_t size = m_module->getDataLayout().getTypeAllocSize(target.type.llvm_type);
        const bool is_volatile = target.type.is_volatile || source.type.is_volatile;
        m_builder.CreateMemCpy(target.value, MaybeAlign(), source.value, MaybeAlign(), size, is_volatile);

        return source;
    }

    TypedValue evaluate_assignment(BinaryExpression* binary)
    {
        TypedValue target = evaluate_l_value(binary->left.get());
        if (target.type.is_const)
            reject_const_target(binary->left.get(), binary);

        Type* target_type = target.type.llvm_type;
        if (target_type->isArrayTy() && !dynamic_cast<StructInitializer*>(binary->right.get()))
            throw make_error("Arrays cannot be assigned", *binary)
                .with_help("copy the elements one by one or with memcpy, or wrap the array in a struct");

        if (target_type->isArrayTy() || target_type->isStructTy())
            return assign_aggregate(binary, target);

        TypedValue value = evaluate_r_value(binary->right.get(), &target.type);
        value = convert(value, target.type, *binary->right);
        m_builder.CreateStore(value.value, target.value, target.type.is_volatile);

        return value;
    }

    static std::optional<int> compound_assignment_operator(int operation)
    {
        switch (operation)
        {
            case TokenType_PlusEqual:       return '+';
            case TokenType_MinusEqual:      return '-';
            case TokenType_StarEqual:       return '*';
            case TokenType_SlashEqual:      return '/';
            case TokenType_PercentEqual:    return '%';
            case TokenType_AndEqual:        return '&';
            case TokenType_OrEqual:         return '|';
            case TokenType_XorEqual:        return '^';
            case TokenType_LeftShiftEqual:  return TokenType_LeftShift;
            case TokenType_RightShiftEqual: return TokenType_RightShift;
            default: return std::nullopt;
        }
    }

    static bool is_bitwise_operator(int operation)
    {
        return operation == '&' || operation == '|' || operation == '^' || operation == TokenType_LeftShift ||
            operation == TokenType_RightShift;
    }

    Value* create_arithmetic(int operation, Value* left, Value* right, const TypeInfo& type)
    {
        const bool is_float = type.llvm_type->isFloatingPointTy();

        switch (operation)
        {
            case '+': return is_float ? m_builder.CreateFAdd(left, right) : m_builder.CreateAdd(left, right);
            case '-': return is_float ? m_builder.CreateFSub(left, right) : m_builder.CreateSub(left, right);
            case '*': return is_float ? m_builder.CreateFMul(left, right) : m_builder.CreateMul(left, right);
            case '/': return create_division(left, right, is_float, type.is_unsigned);
            case '%': return create_remainder(left, right, is_float, type.is_unsigned);
            case '&': return m_builder.CreateAnd(left, right);
            case '|': return m_builder.CreateOr(left, right);
            case '^': return m_builder.CreateXor(left, right);
            case TokenType_LeftShift: return m_builder.CreateShl(left, right);
            case TokenType_RightShift:
                return type.is_unsigned ? m_builder.CreateLShr(left, right) : m_builder.CreateAShr(left, right);
            default: return nullptr;
        }
    }

    TypedValue evaluate_compound_assignment(BinaryExpression* binary, int operation)
    {
        TypedValue target = evaluate_l_value(binary->left.get());
        if (target.type.is_const)
            reject_const_target(binary->left.get(), binary);

        const bool is_volatile = target.type.is_volatile;
        TypedValue current(m_builder.CreateLoad(target.type.llvm_type, target.value, is_volatile), target.type);
        TypedValue operand = evaluate_r_value(binary->right.get());

        if ((operation == '+' || operation == '-') && current.type.llvm_type->isPointerTy())
        {
            if (auto moved = try_pointer_arithmetic(operation, current, operand, *binary))
            {
                m_builder.CreateStore(moved->value, target.value, is_volatile);
                return *moved;
            }
        }

        TypeInfo common_type = promote_to_common_type(current.type, operand.type);
        current = cast_if_needed(current, common_type, *binary);
        operand = cast_if_needed(operand, common_type, *binary);

        if (is_bitwise_operator(operation) && common_type.llvm_type->isFloatingPointTy())
            error("Bitwise compound assignment needs integer operands", *binary);

        TypedValue result(create_arithmetic(operation, current.value, operand.value, common_type), common_type);
        result = convert(result, target.type, *binary);
        m_builder.CreateStore(result.value, target.value, is_volatile);

        return result;
    }

    void convert_operands(BinaryExpression* binary, TypedValue& left, TypedValue& right, const TypeInfo& common_type)
    {
        try
        {
            left = cast_if_needed(left, common_type, *binary->left);
            right = cast_if_needed(right, common_type, *binary->right);
        }
        catch (const diag::Error&)
        {
            const std::string symbol = operator_text(binary->operation);
            const std::string left_name = "'" + type_display_name(left.type) + "'";
            const std::string right_name = "'" + type_display_name(right.type) + "'";
            throw make_error("Cannot apply '" + symbol + "' to " + left_name + " and " + right_name, *binary)
                .with_label(left_name + " " + symbol + " " + right_name);
        }
    }

    void reject_float_bitwise(BinaryExpression* binary, const TypeInfo& type)
    {
        if (!type.llvm_type->isFloatingPointTy() || !is_bitwise_operator(binary->operation))
            return;

        std::string operation_name;

        switch (binary->operation)
        {
            case '&': operation_name = "Bitwise AND"; break;
            case '|': operation_name = "Bitwise OR"; break;
            case '^': operation_name = "Bitwise XOR"; break;
            case TokenType_LeftShift: operation_name = "Left shift"; break;
            default: operation_name = "Right shift"; break;
        }

        error(operation_name + " not supported on floating-point types", *binary);
    }

    Value* create_relation(int operation, Value* left, Value* right, const TypeInfo& type)
    {
        const bool is_float = type.llvm_type->isFloatingPointTy();

        if (operation == TokenType_EqualEqual || operation == TokenType_NotEqual)
            return create_equality(left, right, is_float, operation == TokenType_EqualEqual);

        const ComparisonPredicates predicates = *comparison_predicates(operation);

        return create_comparison(
            left, right, is_float, type.is_unsigned, predicates.for_signed, predicates.for_unsigned, predicates.for_float
        );
    }

    TypedValue evaluate_operands(BinaryExpression* binary)
    {
        reject_type_arithmetic(binary);

        const int operation = binary->operation;
        TypedValue left = evaluate_r_value(binary->left.get());
        TypedValue right = evaluate_r_value(binary->right.get());

        if (operation == '+' || operation == '-')
            if (auto moved = try_pointer_arithmetic(operation, left, right, *binary))
                return *moved;

        TypeInfo common_type = promote_to_common_type(left.type, right.type);
        convert_operands(binary, left, right, common_type);

        if (comparison_predicates(operation))
            return bool_value(create_relation(operation, left.value, right.value, common_type));

        reject_float_bitwise(binary, common_type);

        Value* result = create_arithmetic(operation, left.value, right.value, common_type);
        if (!result)
            error("Unknown binary operator", *binary);

        return TypedValue(result, common_type);
    }

    TypedValue evaluate_binary_expression(BinaryExpression* binary)
    {
        const int operation = binary->operation;
        if (operation == '=')
            return evaluate_assignment(binary);

        if (auto compound_operator = compound_assignment_operator(operation))
            return evaluate_compound_assignment(binary, *compound_operator);

        if (operation == TokenType_AndAnd || operation == TokenType_OrOr)
            return evaluate_logical_expression(binary);

        const bool may_test_enum =
            operation == TokenType_EqualEqual || operation == TokenType_NotEqual || operation == TokenType_Is;

        if (may_test_enum)
            if (auto result = try_enum_test(binary))
                return *result;

        return evaluate_operands(binary);
    }

    TypedValue evaluate_logical_expression(BinaryExpression* binary)
    {
        const bool is_and = binary->operation == TokenType_AndAnd;

        TypedValue left = ensure_boolean_type(evaluate_r_value(binary->left.get()), *binary);

        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* left_block = m_builder.GetInsertBlock();
        auto* right_block = BasicBlock::Create(m_context, is_and ? "and.rhs" : "or.rhs", function);
        auto* end_block = BasicBlock::Create(m_context, is_and ? "and.end" : "or.end", function);

        if (is_and)
            m_builder.CreateCondBr(left.value, right_block, end_block);
        else
            m_builder.CreateCondBr(left.value, end_block, right_block);

        m_builder.SetInsertPoint(right_block);
        TypedValue right = ensure_boolean_type(evaluate_r_value(binary->right.get()), *binary);
        right_block = m_builder.GetInsertBlock();
        m_builder.CreateBr(end_block);

        m_builder.SetInsertPoint(end_block);
        auto* phi = m_builder.CreatePHI(m_builder.getInt1Ty(), 2, is_and ? "and" : "or");
        phi->addIncoming(m_builder.getInt1(!is_and), left_block);
        phi->addIncoming(right.value, right_block);

        return TypedValue(phi, TypeInfo(m_builder.getInt1Ty(), false));
    }

    Type* pointer_step_type(const TypeInfo& type, const SourceLocation& line)
    {
        if (type.function_info || (type.pointee_type && type.pointee_type->isFunctionTy()))
            error("Cannot do arithmetic on a function pointer", line);

        if (is_multi_level_pointer(type))
            return m_builder.getPtrTy();

        if (!type.pointee_type || type.pointee_type->isVoidTy())
            return m_builder.getInt8Ty();

        if (!type.pointee_type->isSized())
            error("Cannot do arithmetic on a pointer to an incomplete type", line);

        return type.pointee_type;
    }

    std::optional<TypedValue> try_pointer_arithmetic(
        char operation,
        TypedValue& left,
        TypedValue& right,
        const SourceLocation& line
    )
    {
        if (left.type.llvm_type->isPointerTy() && right.type.llvm_type->isIntegerTy() && (operation == '+' || operation == '-'))
        {
            right = cast_if_needed(right, TypeInfo(m_builder.getInt64Ty(), false));
            Value* offset = (operation == '+') ? right.value : m_builder.CreateNeg(right.value);
            Value* result = m_builder.CreateGEP(pointer_step_type(left.type, line), left.value, offset);

            return TypedValue(result, left.type);
        }

        if (left.type.llvm_type->isIntegerTy() && right.type.llvm_type->isPointerTy() && operation == '+')
        {
            left = cast_if_needed(left, TypeInfo(m_builder.getInt64Ty(), false));
            Value* result = m_builder.CreateGEP(pointer_step_type(right.type, line), right.value, left.value);

            return TypedValue(result, right.type);
        }

        if (left.type.llvm_type->isPointerTy() && right.type.llvm_type->isPointerTy() && operation == '-')
        {
            Type* left_step = pointer_step_type(left.type, line);

            Type* right_step = pointer_step_type(right.type, line);
            if (m_module->getDataLayout().getTypeAllocSize(left_step) != m_module->getDataLayout().getTypeAllocSize(right_step))
                error("Cannot subtract pointers to types of different sizes", line);

            Value* diff = m_builder.CreatePtrDiff(left_step, left.value, right.value);

            return TypedValue(diff, TypeInfo(m_builder.getInt64Ty(), false));
        }

        return std::nullopt;
    }

    uint64_t evaluate_array_size(ExpressionNode* expression, const TypeNode& node)
    {
        TypedValue size = evaluate_constant_expression(expression);
        auto* constant = llvm::dyn_cast<ConstantInt>(size.value);
        if (!constant)
            error("Array size must be a constant integer", node);

        int64_t value = size.type.is_unsigned ? (int64_t)constant->getZExtValue() : constant->getSExtValue();
        if (value < 0 || value > INT32_MAX)
            error("Array size must be between 0 and " + std::to_string(INT32_MAX) + ", got " + std::to_string(value), node);

        return (uint64_t)value;
    }

    TypeInfo resolve_type(TypeNode* node)
    {
        TypeInfo type = resolve_type_base(node);
        bool mentions_volatile = node->is_volatile;

        for (bool level_volatile : node->pointer_volatile)
            mentions_volatile = mentions_volatile || level_volatile;

        if (!mentions_volatile || node->is_function_type)
            return type;

        PointerLevels levels;
        levels.push_back(node->is_volatile);

        for (int i = 0; i < node->pointer_depth; i++)
            levels.push_back(i < (int)node->pointer_volatile.size() && node->pointer_volatile[i]);

        type.is_volatile = levels.back();
        type.pointee_volatile.assign(levels.rbegin() + 1, levels.rend());

        return type;
    }

    static void apply_dereference_volatility(TypeInfo& target, const TypeInfo& pointer)
    {
        target.is_volatile = !pointer.pointee_volatile.empty() && pointer.pointee_volatile[0];

        if (pointer.pointee_volatile.size() > 1)
            target.pointee_volatile.assign(pointer.pointee_volatile.begin() + 1, pointer.pointee_volatile.end());
        else
            target.pointee_volatile.clear();
    }

    static void apply_address_volatility(TypeInfo& pointer, const TypeInfo& target)
    {
        pointer.is_volatile = false;
        pointer.pointee_volatile.clear();

        if (!target.is_volatile &&
            std::find(target.pointee_volatile.begin(), target.pointee_volatile.end(), true) == target.pointee_volatile.end())
            return;

        pointer.pointee_volatile.push_back(target.is_volatile);
        pointer.pointee_volatile.insert(
            pointer.pointee_volatile.end(), target.pointee_volatile.begin(), target.pointee_volatile.end()
        );
    }

    std::vector<uint64_t> array_dimensions(TypeNode* node)
    {
        std::vector<uint64_t> dimensions;

        for (size_t i = 0; i < node->array_dimensions.size(); i++)
        {
            int dimension = node->array_dimensions[i];
            if (dimension == EXPRESSION_DIMENSION)
            {
                dimensions.push_back(evaluate_array_size(node->dimension_expressions[i].get(), *node));
                continue;
            }

            if (dimension == INFERRED_DIMENSION)
            {
                if (node != m_flexible_field || i + 1 != node->array_dimensions.size())
                    error("Array size is missing: '[]' needs an array literal initializer, or must be the last "
                        "field of a struct", *node);

                dimension = 0;
            }

            dimensions.push_back((uint64_t)dimension);
        }

        return dimensions;
    }

    Type* wrap_in_arrays(Type* type, TypeNode* node)
    {
        for (uint64_t dimension : array_dimensions(node))
            type = ArrayType::get(type, dimension);

        return type;
    }

    TypeInfo resolve_function_type(TypeNode* node)
    {
        const TypeInfo return_type = resolve_return_type(node->return_type.get());
        FunctionInfo function_info;
        function_info.is_variadic = false;
        function_info.function = nullptr;
        function_info.return_type = return_type;

        std::vector<Type*> parameter_llvm_types;

        for (const auto& parameter_type : node->parameter_types)
        {
            const TypeInfo parameter_info = adjust_parameter_type(resolve_type(parameter_type.get()));
            function_info.parameter_types.push_back(parameter_info);
            parameter_llvm_types.push_back(parameter_info.llvm_type);
        }

        auto* function_type = FunctionType::get(return_type.llvm_type, parameter_llvm_types, false);
        Type* type = wrap_in_arrays(m_builder.getPtrTy(), node);

        return TypeInfo(type, false, node->is_const, function_type, std::make_shared<FunctionInfo>(function_info));
    }

    TypeInfo resolve_type_base(TypeNode* node)
    {
        if (node->is_function_type)
            return resolve_function_type(node);

        const TypeInfo base_type = locate_errors(*node, [&] { return resolve_simple_type(node); });

        if (node->array_dimensions.empty())
            return base_type;

        Type* type = wrap_in_arrays(base_type.llvm_type, node);
        TypeInfo array(
            type, base_type.is_unsigned, false, base_type.pointee_type, base_type.function_info, base_type.pointer_const
        );
        array.base_const = base_type.base_const;

        return array;
    }

    static bool is_top_level_const(const TypeNode* type)
    {
        if (!type)
            return false;

        if (type->pointer_depth > 0)
            return !type->pointer_const.empty() && type->pointer_const.back();

        return type->is_const;
    }

    Type* pointee_of(const TypeInfo& base)
    {
        if (tracks_pointer_levels(base))
            return base.pointee_type;

        return base.llvm_type->isVoidTy() ? m_builder.getInt8Ty() : base.llvm_type;
    }

    TypeInfo apply_pointer_depth(TypeInfo base, TypeNode* node)
    {
        if (node->pointer_depth <= 0)
            return base;

        const bool adds_level = tracks_pointer_levels(base);
        PointerLevels pointer_const = adds_level ? base.pointer_const : PointerLevels{};
        pointer_const.insert(pointer_const.end(), node->pointer_const.begin(), node->pointer_const.end());
        const bool is_const = !pointer_const.empty() && pointer_const.back();

        TypeInfo pointer(m_builder.getPtrTy(), base.is_unsigned, is_const, pointee_of(base), nullptr, pointer_const);
        pointer.base_const = adds_level ? base.base_const : base.is_const;

        return pointer;
    }

    TypeInfo resolve_aliased_type(TypeNode* use_node, AliasDeclaration* alias)
    {
        if (std::find(m_types.alias_resolution_stack.begin(), m_types.alias_resolution_stack.end(), alias->name) !=
            m_types.alias_resolution_stack.end())
        {
            std::string cycle;

            for (const auto& alias_name : m_types.alias_resolution_stack)
                cycle += alias_name + " -> ";

            cycle += alias->name;
            error("Circular type alias detected: " + cycle, *use_node);
        }

        m_types.alias_resolution_stack.push_back(alias->name);
        TypeInfo resolved;

        try
        {
            ScopeGuard guard(*this, alias->module_scope);
            resolved = resolve_type(alias->target.get());
        }
        catch (...)
        {
            m_types.alias_resolution_stack.pop_back();
            throw;
        }

        m_types.alias_resolution_stack.pop_back();

        resolved = apply_pointer_depth(resolved, use_node);

        if (use_node->is_const)
            resolved.is_const = true;

        return resolved;
    }

    TypeInfo resolve_bound_type(TypeNode* node, const TypeInfo& binding)
    {
        if (binding.generic_value)
            error("'" + node->name + "' is a value parameter, not a type", *node);

        TypeInfo bound = apply_pointer_depth(binding, node);

        if (node->is_const)
            bound.is_const = true;

        return bound;
    }

    Type* instantiate_named_type(TypeNode* node)
    {
        if (has_symbol(m_generics.enums, node->name))
            return m_types.enums[instantiate_generic_enum(node->name, node->generic_arguments, *node)].tagged_type;

        return m_types.structs[instantiate_generic_struct(node->name, node->generic_arguments, *node)].type;
    }

    [[noreturn]] void fail_unknown_type(const TypeNode& node)
    {
        if (has_symbol(m_generics.structs, node.name))
            error("Generic struct '" + node.name + "' requires type arguments", node);

        if (has_symbol(m_generics.enums, node.name))
            error("Generic enum '" + node.name + "' requires type arguments", node);

        throw make_error("Unknown type '" + node.name + "'", node).with_label("not found")
            .with_help(lookup_hint(node.name, true));
    }

    TypeInfo apply_type_qualifiers(const TypeNode& node, Type* base_type, bool is_unsigned)
    {
        if (node.pointer_depth == 0)
            return TypeInfo(base_type, is_unsigned, node.is_const);

        Type* pointee_type = base_type->isVoidTy() ? m_builder.getInt8Ty() : base_type;
        const bool is_const = !node.pointer_const.empty() && node.pointer_const.back();
        TypeInfo pointer(m_builder.getPtrTy(), is_unsigned, is_const, pointee_type, nullptr, node.pointer_const);
        pointer.base_const = node.is_const;

        return pointer;
    }

    TypeInfo resolve_enum_type(const TypeNode& node, const EnumInfo& info)
    {
        if (info.tagged_type)
            return apply_type_qualifiers(node, info.tagged_type, false);

        TypeInfo type = apply_type_qualifiers(node, info.base_type.llvm_type, info.base_type.is_unsigned);

        if (node.pointer_depth == 0)
            type.enum_name = info.name;

        return type;
    }

    TypeInfo resolve_simple_type(TypeNode* node)
    {
        if (!node->generic_arguments.empty())
            if (Type* instance = instantiate_named_type(node))
                return apply_type_qualifiers(*node, instance, false);

        if (node->generic_arguments.empty())
        {
            auto binding = m_generics.type_bindings.find(node->name);
            if (binding != m_generics.type_bindings.end())
                return resolve_bound_type(node, binding->second);

            bool is_unsigned = false;
            if (Type* builtin = get_builtin_type(node->name, is_unsigned))
                return apply_type_qualifiers(*node, builtin, is_unsigned);
        }

        if (const StructInfo* info = find_symbol(m_types.structs, node->name))
            return apply_type_qualifiers(*node, info->type, false);

        if (const EnumInfo* info = find_symbol(m_types.enums, node->name))
            return resolve_enum_type(*node, *info);

        if (AliasDeclaration** alias = find_symbol(m_types.aliases, node->name))
            return resolve_aliased_type(node, *alias);

        fail_unknown_type(*node);
    }

    Type* get_builtin_type(const std::string& name, bool& out_is_unsigned)
    {
        static const std::unordered_map<std::string, std::function<Type*(IRBuilder<>&)>> type_map = {
            {"void", [](auto& builder) { return builder.getVoidTy(); }},
            {"bool", [](auto& builder) { return builder.getInt1Ty(); }},
            {"char", [](auto& builder) { return builder.getInt8Ty(); }},
            {"i8", [](auto& builder) { return builder.getInt8Ty(); }},
            {"i16", [](auto& builder) { return builder.getInt16Ty(); }},
            {"i32", [](auto& builder) { return builder.getInt32Ty(); }},
            {"i64", [](auto& builder) { return builder.getInt64Ty(); }},
            {"u8", [](auto& builder) { return builder.getInt8Ty(); }},
            {"u16", [](auto& builder) { return builder.getInt16Ty(); }},
            {"u32", [](auto& builder) { return builder.getInt32Ty(); }},
            {"u64", [](auto& builder) { return builder.getInt64Ty(); }},
            {"usize", [](auto& builder) { return builder.getInt64Ty(); }},
            {"ssize", [](auto& builder) { return builder.getInt64Ty(); }},
            {"f32", [](auto& builder) { return builder.getFloatTy(); }},
            {"f64", [](auto& builder) { return builder.getDoubleTy(); }},
            {"typeid", [](auto& builder) { return builder.getInt64Ty(); }}
        };

        auto found = type_map.find(name);
        if (found != type_map.end())
        {
            out_is_unsigned = (name[0] == 'u' && name != "void") || name == "typeid";
            return found->second(m_builder);
        }

        out_is_unsigned = false;

        return nullptr;
    }

    TypedValue null_value()
    {
        return TypedValue(ConstantPointerNull::get(m_builder.getPtrTy()),
            TypeInfo(m_builder.getPtrTy(), false, false, m_builder.getInt8Ty(), nullptr, {false}));
    }

    static bool extends_with_zero(const TypeInfo& type)
    {
        return type.is_unsigned || type.llvm_type->isIntegerTy(1);
    }

    Value* resize_integer(const TypedValue& value, Type* to_type)
    {
        const unsigned from_bits = value.type.llvm_type->getIntegerBitWidth();

        const unsigned to_bits = to_type->getIntegerBitWidth();
        if (from_bits > to_bits)
            return m_builder.CreateTrunc(value.value, to_type);

        if (from_bits == to_bits)
            return value.value;

        if (extends_with_zero(value.type))
            return m_builder.CreateZExt(value.value, to_type);

        return m_builder.CreateSExt(value.value, to_type);
    }

    Value* resize_float(const TypedValue& value, Type* to_type)
    {
        const unsigned from_bits = value.type.llvm_type->getPrimitiveSizeInBits();

        const unsigned to_bits = to_type->getPrimitiveSizeInBits();
        if (from_bits < to_bits)
            return m_builder.CreateFPExt(value.value, to_type);

        if (from_bits > to_bits)
            return m_builder.CreateFPTrunc(value.value, to_type);

        return value.value;
    }

    Value* integer_to_pointer(const TypedValue& value, Type* to_type)
    {
        Type* address_type = m_module->getDataLayout().getIntPtrType(to_type);
        Value* address = extends_with_zero(value.type)
            ? m_builder.CreateZExtOrTrunc(value.value, address_type)
            : m_builder.CreateSExtOrTrunc(value.value, address_type);

        return m_builder.CreateIntToPtr(address, to_type);
    }

    Value* cast_scalar(const TypedValue& value, const TypeInfo& target_type)
    {
        Type* from_type = value.type.llvm_type;
        Type* to_type = target_type.llvm_type;

        if (from_type->isPointerTy() && to_type->isPointerTy())
            return m_builder.CreateBitCast(value.value, to_type);

        if (from_type->isIntegerTy() && to_type->isIntegerTy())
            return resize_integer(value, to_type);

        if (from_type->isFloatingPointTy() && to_type->isFloatingPointTy())
            return resize_float(value, to_type);

        if (from_type->isIntegerTy() && to_type->isFloatingPointTy())
            return extends_with_zero(value.type)
                ? m_builder.CreateUIToFP(value.value, to_type)
                : m_builder.CreateSIToFP(value.value, to_type);

        if (from_type->isFloatingPointTy() && to_type->isIntegerTy())
            return target_type.is_unsigned
                ? m_builder.CreateFPToUI(value.value, to_type)
                : m_builder.CreateFPToSI(value.value, to_type);

        if (from_type->isIntegerTy() && to_type->isPointerTy())
            return integer_to_pointer(value, to_type);

        if (from_type->isPointerTy() && to_type->isIntegerTy())
            return m_builder.CreatePtrToInt(value.value, to_type);

        return nullptr;
    }

    TypedValue cast_value(TypedValue value, TypeInfo target_type, const SourceLocation& line = {})
    {
        if (value.type == target_type)
            return TypedValue(value.value, target_type);

        if (is_any_type(target_type))
            return is_any_type(value.type) ? TypedValue(value.value, target_type) : box_any(value, line);

        if (target_type.function_info && !value.type.function_info)
        {
            if (isa<ConstantPointerNull>(value.value))
                return TypedValue(value.value, target_type);

            error("Cannot assign non-function pointer to function pointer", line);
        }

        Type* from_type = value.type.llvm_type;
        const bool is_aggregate = from_type->isStructTy() || from_type->isArrayTy();
        if (is_aggregate && from_type == target_type.llvm_type)
            return TypedValue(value.value, target_type);

        Value* result = cast_scalar(value, target_type);
        if (!result)
            throw mismatch_error(value.type, target_type, line);

        return TypedValue(result, target_type);
    }

    std::string pretty_struct(Type* type) const
    {
        return strip_own_module(struct_name_for(type));
    }

    std::string type_display_name(const TypeInfo& type) const
    {
        return strip_own_module(raw_type_name(type));
    }

    std::string strip_own_module(const std::string& name) const
    {
        if (m_module_scope->path.empty())
            return name;

        const std::string prefix = m_module_scope->path + ".";
        std::string out;

        for (size_t i = 0; i < name.size();)
        {
            bool boundary = i == 0 || !(std::isalnum((unsigned char)name[i - 1]) || name[i - 1] == '_' || name[i - 1] == '.');
            if (boundary && name.compare(i, prefix.size(), prefix) == 0)
            {
                i += prefix.size();
                continue;
            }

            out += name[i++];
        }

        return out;
    }

    diag::Error mismatch_error(const TypeInfo& found, const TypeInfo& expected, const SourceLocation& location) const
    {
        std::string found_name = type_display_name(found);
        std::string expected_name = type_display_name(expected);
        auto error = make_error("Mismatched types: expected '" + expected_name + "', found '" + found_name + "'", location)
            .with_label("this is '" + found_name + "'");

        Type* found_type = found.llvm_type;
        Type* expected_type = expected.llvm_type;

        if (found_type->isVoidTy())
            error.with_help("this expression does not produce a value");
        else if (found_type->isStructTy() && expected_type->isPointerTy() && expected.pointee_type == found_type)
            error.with_help("take its address with '&'");
        else if (found_type->isPointerTy() && expected_type->isStructTy() && found.pointee_type == expected_type)
            error.with_help("dereference it with '*'");
        else if (
            found_type->isPointerTy() && expected_type->isArrayTy() && found.pointee_type == expected_type->getArrayElementType()
        )
            error.with_help("arrays are not copied; copy the elements, or wrap the array in a struct");

        return error;
    }

    TypeInfo promote_to_common_type(const TypeInfo& left, const TypeInfo& right)
    {
        Type* left_type = left.llvm_type;
        Type* right_type = right.llvm_type;

        if (left_type->isFloatingPointTy() || right_type->isFloatingPointTy())
        {
            if (left_type->isFloatingPointTy() && right_type->isFloatingPointTy())
            {
                return (left_type->getPrimitiveSizeInBits() >= right_type->getPrimitiveSizeInBits())
                    ? left : right;
            }

            return left_type->isFloatingPointTy() ? left : right;
        }

        if (left_type->isIntegerTy() && right_type->isIntegerTy())
        {
            unsigned left_bits = left_type->getIntegerBitWidth();
            unsigned right_bits = right_type->getIntegerBitWidth();

            if (left_bits == right_bits)
                return (left.is_unsigned != right.is_unsigned && left.is_unsigned) ? left : right;

            return (left_bits > right_bits) ? left : right;
        }

        if (left_type->isPointerTy() && right_type->isIntegerTy())
            return left;

        if (left_type->isIntegerTy() && right_type->isPointerTy())
            return right;

        return left;
    }

    void check_const_conversion(const TypeInfo& from, const TypeInfo& to, const SourceLocation& line)
    {
        if (!from.llvm_type->isPointerTy() || !to.llvm_type->isPointerTy() || from.function_info || to.function_info)
            return;

        PointerLevels from_levels = pointee_const_levels(from);

        PointerLevels to_levels = pointee_const_levels(to);
        if (from_levels.back() && !to_levels.back())
            throw make_error("A pointer to const cannot become a pointer to non-const", line)
                .with_label("this is '" + type_display_name(from) + "'")
                .with_help("declare the target as 'const " + type_display_name(to) + "', or use an explicit cast");

        if (from_levels.size() == to_levels.size())
            for (size_t i = 0; i + 1 < from_levels.size(); i++)
                if (from_levels[i] != to_levels[i])
                    throw make_error("Pointer types differ in 'const' below the first level", line)
                        .with_label("'" + type_display_name(from) + "' vs '" + type_display_name(to) + "'")
                        .with_note("like 'char**' and 'const char**', C does not allow this conversion")
                        .with_help("use an explicit cast");
    }

    static PointerLevels pointee_const_levels(const TypeInfo& pointer)
    {
        PointerLevels levels{pointer.base_const};

        if (!pointer.pointer_const.empty())
            levels.insert(levels.end(), pointer.pointer_const.begin(), pointer.pointer_const.end() - 1);

        return levels;
    }

    void check_aggregate_copy(const TypeInfo& from, const TypeInfo& to, const SourceLocation& line)
    {
        if (from.copies_into(to))
            return;

        throw make_error("Cannot copy '" + type_display_name(from) + "' into '" + type_display_name(to) + "'", line)
            .with_label("the types differ");
    }

    TypedValue convert(TypedValue value, const TypeInfo& target_type, const SourceLocation& line)
    {
        Type* from_type = value.type.llvm_type;
        if ((from_type->isStructTy() || from_type->isArrayTy()) && from_type == target_type.llvm_type)
            check_aggregate_copy(value.type, target_type, line);

        check_const_conversion(value.type, target_type, line);

        return cast_if_needed(value, target_type, line);
    }

    TypedValue cast_if_needed(TypedValue value, const TypeInfo& target_type, const SourceLocation& line = {})
    {
        return (value.type != target_type) ? cast_value(value, target_type, line) : value;
    }

    TypedValue ensure_boolean_type(TypedValue value, const SourceLocation& line = {})
    {
        Type* type = value.type.llvm_type;

        if (type->isIntegerTy(1))
            return value;

        if (type->isIntegerTy())
        {
            Value* comparison = m_builder.CreateICmpNE(value.value, ConstantInt::get(type, 0));
            return TypedValue(comparison, TypeInfo(m_builder.getInt1Ty(), false));
        }

        if (type->isFloatingPointTy())
        {
            Value* comparison = m_builder.CreateFCmpUNE(value.value, ConstantFP::get(type, 0.0));
            return TypedValue(comparison, TypeInfo(m_builder.getInt1Ty(), false));
        }

        if (type->isPointerTy())
        {
            Value* comparison = m_builder.CreateICmpNE(
                value.value, ConstantPointerNull::get(cast<PointerType>(type)));

            return TypedValue(comparison, TypeInfo(m_builder.getInt1Ty(), false));
        }

        throw make_error("Expected a condition, found '" + type_display_name(value.type) + "'", line)
            .with_label("cannot be used as bool")
            .with_help("only bool, numbers and pointers can be tested; compare explicitly instead");
    }

    Variable lookup_variable(const std::string& name, const SourceLocation& line = {})
    {
        for (FunctionState* state = &m_function_state; state; state = state->enclosing)
        {
            Variable* local = find_local(*state, name);
            if (!local)
                continue;

            Variable variable = *local;
            if (state != &m_function_state)
                variable.storage = load_shared_address(*state, *local);

            if (variable.by_pointer)
            {
                variable.storage = m_builder.CreateLoad(m_builder.getPtrTy(), variable.storage, name + ".addr");
                variable.by_pointer = false;
            }

            return variable;
        }

        if (Variable* global = find_symbol(m_globals.variables, name))
            return *global;

        throw make_error("Unknown name '" + name + "'", line).with_label("not found in this scope")
            .with_help(lookup_hint(name, false));
    }

    const StructInfo* find_struct_info(Type* struct_type) const
    {
        for (const auto& [name, info] : m_types.structs)
        {
            if (info.type == struct_type)
                return &info;
        }

        return nullptr;
    }

    std::string struct_name_for(Type* struct_type) const
    {
        for (const auto& [name, info] : m_types.structs)
            if (info.type == struct_type)
                return name;

        if (auto found = m_types.tagged_enums.find(struct_type); found != m_types.tagged_enums.end())
            return found->second;

        return "<unknown>";
    }

    const TypeInfo* find_field_type_at_index(const StructInfo& info, unsigned index) const
    {
        for (const auto& [name, field_index] : info.field_indices)
        {
            if (field_index == index)
                return &info.field_types.at(name);
        }

        return nullptr;
    }

    LoopContext push_loop(BasicBlock* continue_target, BasicBlock* break_target)
    {
        LoopContext previous = m_function_state.loop;
        m_function_state.loop = {continue_target, break_target};

        return previous;
    }

    void pop_loop(const LoopContext& previous)
    {
        m_function_state.loop = previous;
    }

    void create_unreachable_block()
    {
        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* unreachable_block = BasicBlock::Create(m_context, "unreachable", function);
        m_builder.SetInsertPoint(unreachable_block);
    }

    Value* create_zero_value(Type* type)
    {
        if (type->isIntegerTy())
            return ConstantInt::get(type, 0);

        if (type->isFloatingPointTy())
            return ConstantFP::get(type, 0.0);

        if (type->isPointerTy())
            return ConstantPointerNull::get(cast<PointerType>(type));

        return ConstantAggregateZero::get(type);
    }

    Value* create_division(Value* left, Value* right, bool is_float, bool is_unsigned)
    {
        if (is_float)
            return m_builder.CreateFDiv(left, right);

        return is_unsigned ? m_builder.CreateUDiv(left, right) : m_builder.CreateSDiv(left, right);
    }

    Value* create_remainder(Value* left, Value* right, bool is_float, bool is_unsigned)
    {
        if (is_float)
            return m_builder.CreateFRem(left, right);

        return is_unsigned ? m_builder.CreateURem(left, right) : m_builder.CreateSRem(left, right);
    }

    Value* create_equality(Value* left, Value* right, bool is_float, bool equals)
    {
        if (is_float)
            return equals ? m_builder.CreateFCmpOEQ(left, right) : m_builder.CreateFCmpONE(left, right);

        return equals ? m_builder.CreateICmpEQ(left, right) : m_builder.CreateICmpNE(left, right);
    }

    Value* create_comparison(
        Value* left,
        Value* right,
        bool is_float,
        bool is_unsigned,
        CmpInst::Predicate signed_predicate,
        CmpInst::Predicate unsigned_predicate,
        CmpInst::Predicate float_predicate
    )
    {
        if (is_float)
            return m_builder.CreateFCmp(float_predicate, left, right);

        return is_unsigned
            ? m_builder.CreateICmp(unsigned_predicate, left, right)
            : m_builder.CreateICmp(signed_predicate, left, right);
    }

    [[noreturn]] void error(const std::string& message, const SourceLocation& location = {}, const std::string& help = {})
    {
        throw diag::Error(message, location, m_module->getName().str()).with_help(help);
    }

    diag::Error make_error(const std::string& message, const SourceLocation& location = {}) const
    {
        return diag::Error(message, location, m_module->getName().str());
    }

    struct Imports
    {
        std::unordered_set<const ASTNode*> declarations;
        NameSet keys;
        NameMap<std::string> private_keys;
        std::map<GlobalValue*, std::set<std::string>> owners;
    };

    struct TypeTables
    {
        NameMap<StructInfo> structs;
        std::map<std::string, const StructDeclaration*> pending_struct_bodies;
        bool defer_struct_bodies = false;
        bool structs_registered = false;
        NameMap<EnumInfo> enums;
        std::map<std::string, const EnumDeclaration*> pending_enum_bodies;
        std::unordered_map<Type*, std::string> tagged_enums;
        NameMap<AliasDeclaration*> aliases;
        std::vector<std::string> alias_resolution_stack;
        StructType* any_type = nullptr;
    };

    struct Reflection
    {
        std::unordered_map<uint64_t, GlobalVariable*> globals;
        NameMap<GlobalVariable*> strings;
        std::set<uint64_t> defined;
    };

    struct Generics
    {
        NameMap<const StructDeclaration*> structs;
        NameMap<const EnumDeclaration*> enums;
        NameMap<std::vector<const ProcedureDeclaration*>> procedures;
        std::map<std::pair<const ProcedureDeclaration*, std::string>, FunctionInfo> instances;
        std::vector<PendingInstance> pending_instances;
        NameMap<TypeInfo> type_bindings;
    };

    struct Functions
    {
        NameMap<std::vector<FunctionInfo>> overloads;
        std::unordered_map<const ProcedureDeclaration*, FunctionInfo> by_declaration;
    };

    struct Globals
    {
        NameMap<Variable> variables;
        std::vector<RuntimeGlobalInitializer> runtime_initializers;
        NameMap<const GlobalVariableDeclaration*> pending_constants;
        std::set<std::string> declaring;
        bool allow_runtime_initializer = false;
    };

    struct FunctionState
    {
        NameMap<Variable> locals;
        std::vector<Scope> scopes;
        uint32_t current_scope = 0;
        uint32_t scope_count = 0;
        LoopContext loop;
        std::unordered_set<const BinaryExpression*> condition_patterns;
        const ProcedureDeclaration* declaration = nullptr;
        FunctionState* enclosing = nullptr;
        std::vector<LoadInst*> previous_addresses;
    };

    LLVMContext& m_context;
    IRBuilder<> m_builder;
    std::unique_ptr<Module> m_module;
    const ModuleScope* m_module_scope = nullptr;
    const ModuleScope* m_unit_scope = nullptr;

    const DeclarationIndex& m_declaration_index;
    Imports m_imports;
    TypeTables m_types;
    Reflection m_reflect;
    Generics m_generics;
    Functions m_functions;
    Globals m_globals;
    FunctionState m_function_state;
    const TypeNode* m_flexible_field = nullptr;
    int m_struct_depth = 0;
};