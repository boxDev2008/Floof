using namespace llvm;

class CodeGenerator
{
    struct FunctionInfo;
    struct TypeInfo
    {
        Type* llvm_type;
        Type* pointee_type;
        bool is_unsigned;
        bool is_const;
        std::vector<bool> pointer_const;
        bool base_const = false;
        bool is_volatile = false;
        std::vector<bool> pointee_volatile;
        
        std::shared_ptr<FunctionInfo> function_info;
        std::string enum_name;
        std::optional<int64_t> generic_value;

        TypeInfo() : llvm_type(nullptr), is_unsigned(false), is_const(false), pointee_type(nullptr) {}
        TypeInfo(
            Type* t,
            bool u,
            bool c = false,
            Type* pt = nullptr,
            std::shared_ptr<FunctionInfo> fi = nullptr,
            std::vector<bool> ptr_const = {}
        )
        : llvm_type(t), is_unsigned(u), is_const(c), pointee_type(pt), function_info(fi), pointer_const(ptr_const) {}

        bool operator==(const TypeInfo& other) const {
            return llvm_type == other.llvm_type &&
                is_unsigned == other.is_unsigned &&
                is_const == other.is_const &&
                pointee_type == other.pointee_type &&
                pointer_const == other.pointer_const &&
                generic_value == other.generic_value;
        }
        
        bool operator!=(const TypeInfo& other) const {
            return !(*this == other);
        }

        bool copies_into(const TypeInfo& target) const {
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
        TypedValue(Value* v, const TypeInfo& t) : value(v), type(t) {}
    };

    struct Variable
    {
        TypeInfo type;
        Value* storage;
        bool is_const;
        bool by_pointer = false;
        SrcLoc decl;

        Variable() = default;
        Variable(const TypeInfo& t, Value* s, bool c) : type(t), storage(s), is_const(c) {}
    };

    struct StructInfo
    {
        StructType* type;
        std::unordered_map<std::string, unsigned> field_indices;
        std::vector<unsigned> field_order;
        std::unordered_map<std::string, TypeInfo> field_types;
        std::unordered_map<std::string, ExprNode*> field_defaults;
        const ModuleScope* ns = nullptr;

        const StructDecl* decl = nullptr;
        const StructDecl* generic_decl = nullptr;
        std::vector<TypeInfo> generic_args;

        bool is_pack = false;
        TypeInfo pack_elem;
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
        std::unordered_map<std::string, int> values;

        StructType* tagged_type = nullptr;
        unsigned tag_index = 1;
        unsigned payload_index = 0;
        std::vector<std::string> order;
        std::unordered_map<std::string, EnumVariant> variants;
        const EnumDecl* decl = nullptr;
        const EnumDecl* generic_decl = nullptr;
        std::vector<TypeInfo> generic_args;
    };

    struct FunctionInfo
    {
        Function* function;
        std::vector<TypeInfo> param_types;
        std::vector<ExprNode*> default_values;
        TypeInfo return_type;
        bool is_var_arg;
        bool is_extern = false;
        bool has_pack = false;
        TypeInfo pack_elem;
        std::string source_name;
        std::shared_ptr<const cabi::FunctionAbi> abi;
        const ModuleScope* ns = nullptr;
        const ProcDecl* decl = nullptr;

        FunctionInfo() : function(nullptr), is_var_arg(false) {}
        
        FunctionInfo(
            Function* fn,
            const std::vector<TypeInfo>& params,
            const TypeInfo& ret,
            bool var_arg = false,
            std::vector<ExprNode*> defaults = {},
            std::string src_name = "",
            bool extern_fn = false
        )
            : function(fn), param_types(params), return_type(ret), is_var_arg(var_arg),
            is_extern(extern_fn), default_values(std::move(defaults)), source_name(std::move(src_name)) {}
    };

    struct OverloadCandidate
    {
        FunctionInfo info;
        const ProcDecl* generic_decl = nullptr;
        std::vector<TypeInfo> type_args;
    };

    struct PendingInstance
    {
        const ProcDecl* decl;
        std::vector<TypeInfo> type_args;
        FunctionInfo info;
    };

    struct LoopContext
    {
        BasicBlock* continue_target;
        BasicBlock* break_target;

        LoopContext() : continue_target(nullptr), break_target(nullptr) {}
        LoopContext(BasicBlock* cont, BasicBlock* brk) 
            : continue_target(cont), break_target(brk) {}
    };

public:
    CodeGenerator(
        LLVMContext& ctx,
        const ModuleAST& ast,
        const std::string& module_name,
        std::map<std::string, std::unique_ptr<ModuleAST>>& module_table,
        const Triple& triple,
        const DataLayout& data_layout
    )
        : m_context(ctx), m_builder(ctx)
    {
        m_module = std::make_unique<Module>(module_name, ctx);
        m_module->setTargetTriple(triple);
        m_module->setDataLayout(data_layout);
        m_ns = ast.scope.get();
        m_unit_scope = m_ns;

        register_builtin_types();
        index_decls(module_name, module_table);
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
        LLVMContext& ctx,
        const std::set<uint64_t>& ids,
        const Triple& triple,
        const DataLayout& data_layout
    )
    {
        auto module = std::make_unique<Module>("__floof_types", ctx);
        module->setTargetTriple(triple);
        module->setDataLayout(data_layout);
        IRBuilder<> builder(ctx);

        auto* lookup = Function::Create(FunctionType::get(builder.getPtrTy(), {builder.getInt64Ty()}, false),
            GlobalValue::ExternalLinkage, "__floof.typeinfo", *module);
        auto* entry = BasicBlock::Create(ctx, "entry", lookup);
        auto* miss = BasicBlock::Create(ctx, "miss", lookup);
        builder.SetInsertPoint(miss);
        builder.CreateRet(ConstantPointerNull::get(builder.getPtrTy()));

        builder.SetInsertPoint(entry);
        SwitchInst* table = builder.CreateSwitch(lookup->getArg(0), miss, (unsigned)ids.size());
        for (uint64_t id : ids)
        {
            auto* info = new GlobalVariable(*module, builder.getInt8Ty(), true, GlobalValue::ExternalLinkage,
                nullptr, type_info_symbol(id));
            auto* hit = BasicBlock::Create(ctx, "hit", lookup);
            builder.SetInsertPoint(hit);
            builder.CreateRet(info);
            table->addCase(builder.getInt64(id), hit);
        }
        return module;
    }

private:
    struct Scope
    {
        int32_t parent;
        uint32_t id;
    };

    enum class DeclKind { Struct, Enum, Alias, Global, Proc };

    struct ImportableDecl
    {
        const std::string* unit;
        const ASTNode* decl;
        DeclKind kind;
        const std::string* module;
        bool is_pub;
    };

    void index_decls(const std::string& self_name, const std::map<std::string, std::unique_ptr<ModuleAST>>& module_table)
    {
        for (const auto& [name, module] : module_table)
        {
            if (name == self_name)
                continue;

            auto add = [&](const auto& decl, DeclKind kind) {
                m_imports.decl_index[qualify_name(decl->ns, decl->name)].push_back(
                    {&name, decl.get(), kind, &decl->ns->path, decl->is_pub});
            };
            for (const auto& decl : module->structs)
                add(decl, DeclKind::Struct);
            for (const auto& decl : module->enums)
                add(decl, DeclKind::Enum);
            for (const auto& decl : module->aliases)
                add(decl, DeclKind::Alias);
            for (const auto& decl : module->globals)
                add(decl, DeclKind::Global);
            for (const auto& decl : module->procs)
                add(decl, DeclKind::Proc);
        }
    }

    bool is_visible(const std::string& module, bool is_pub) const
    {
        if (!module.empty() && module == m_ns->path)
            return true;
        return is_pub && (module.empty() || m_ns->imports(module));
    }

    void import_indexed(const std::string& key, DeclKind kind)
    {
        auto it = m_imports.decl_index.find(key);
        if (it == m_imports.decl_index.end())
            return;
        for (const auto& entry : it->second)
            if (entry.kind == kind && is_visible(*entry.module, entry.is_pub))
                import_decl(entry);
    }

    void import_decl(const ImportableDecl& entry)
    {
        if (!m_imports.decls.insert(entry.decl).second)
            return;

        if (entry.is_pub)
            m_imports.private_keys.erase(key_of(entry));
        else if (!m_imports.keys.count(key_of(entry)))
            m_imports.private_keys[key_of(entry)] = *entry.module;
        m_imports.keys.insert(key_of(entry));

        switch (entry.kind)
        {
            case DeclKind::Alias:
            {
                auto* decl = static_cast<const AliasDecl*>(entry.decl);
                reject_duplicate(m_types.aliases, decl->ns, decl->name, entry);
                m_types.aliases[qualify_name(decl->ns, decl->name)] = const_cast<AliasDecl*>(decl);
                break;
            }
            case DeclKind::Enum:
            {
                auto* decl = static_cast<const EnumDecl*>(entry.decl);
                reject_duplicate(m_types.enums, decl->ns, decl->name, entry);
                reject_duplicate(m_generics.enums, decl->ns, decl->name, entry);
                if (!decl->generic_params.empty())
                    m_generics.enums[qualify_name(decl->ns, decl->name)] = decl;
                else
                    register_enum(decl);
                break;
            }
            case DeclKind::Struct:
            {
                auto* decl = static_cast<const StructDecl*>(entry.decl);
                reject_duplicate(m_types.structs, decl->ns, decl->name, entry);
                reject_duplicate(m_generics.structs, decl->ns, decl->name, entry);
                if (!decl->generic_params.empty())
                    m_generics.structs[qualify_name(decl->ns, decl->name)] = decl;
                else if (m_types.defer_struct_bodies || m_struct_depth > 0)
                    declare_struct(decl, qualify_name(decl->ns, decl->name));
                else
                    register_struct(decl, qualify_name(decl->ns, decl->name));
                break;
            }
            case DeclKind::Global:
            {
                auto* decl = static_cast<const GlobalVarDecl*>(entry.decl);
                reject_duplicate(m_globals.vars, decl->ns, decl->name, entry);
                m_imports.owners[import_global(decl)].insert(*entry.unit);
                break;
            }
            case DeclKind::Proc:
            {
                auto* proc = static_cast<const ProcDecl*>(entry.decl);
                if (proc->generic_params.empty())
                    m_imports.owners[declare_function(proc, GlobalValue::ExternalLinkage).function].insert(*entry.unit);
                else
                    m_generics.procs[qualify_name(proc->ns, proc->name)].push_back(proc);
                break;
            }
        }
    }

    static std::string key_of(const ImportableDecl& entry)
    {
        switch (entry.kind)
        {
            case DeclKind::Alias:  { auto* d = static_cast<const AliasDecl*>(entry.decl);     return qualify_name(d->ns, d->name); }
            case DeclKind::Enum:   { auto* d = static_cast<const EnumDecl*>(entry.decl);      return qualify_name(d->ns, d->name); }
            case DeclKind::Struct: { auto* d = static_cast<const StructDecl*>(entry.decl);    return qualify_name(d->ns, d->name); }
            case DeclKind::Global: { auto* d = static_cast<const GlobalVarDecl*>(entry.decl); return qualify_name(d->ns, d->name); }
            case DeclKind::Proc:   { auto* d = static_cast<const ProcDecl*>(entry.decl);      return qualify_name(d->ns, d->name); }
        }
        return "";
    }

    template <typename Table>
    void reject_duplicate(const Table& table, const ModuleScope* ns, const std::string& name, const ImportableDecl& entry)
    {
        std::string key = qualify_name(ns, name);
        if (table.count(key))
            error("'" + key + "' is declared more than once (also in module '" + *entry.unit + "')", *entry.decl);
    }

    GlobalValue* import_global(const GlobalVarDecl* decl)
    {
        ScopeGuard guard(*this, decl->ns);
        std::string name = qualify_name(decl->ns, decl->name);
        TypeInfo type = resolve_type(decl->type.get());
        auto* global_var = new GlobalVariable(
            *m_module, type.llvm_type, is_top_level_const(decl->type.get()),
            GlobalValue::ExternalLinkage, nullptr, decl->is_extern ? decl->name : name
        );
        if (const AttributeNode* align = find_attribute(decl->attributes, "align"))
            global_var->setAlignment(Align(AttributeResolver::align_value(*align)));
        if (find_attribute(decl->attributes, "thread_local"))
            global_var->setThreadLocal(true);
        if (is_top_level_const(decl->type.get()) && decl->init && !find_attribute(decl->attributes, "thread_local"))
        {
            try
            {
                bool runtime = false;
                Constant* initializer = global_initializer(decl, type, runtime);
                if (!runtime)
                {
                    global_var->setInitializer(initializer);
                    global_var->setLinkage(GlobalValue::AvailableExternallyLinkage);
                }
            }
            catch (const std::runtime_error&) {}
        }
        m_globals.vars[name] = {type, global_var, is_top_level_const(decl->type.get())};
        return global_var;
    }

    void index_own_constants(const ModuleAST& ast)
    {
        for (const auto& decl : ast.globals)
            if (decl->type && is_top_level_const(decl->type.get()))
                m_globals.pending_constants[qualify_name(decl->ns, decl->name)] = decl.get();
    }

    void declare_pending_constant(const std::string& key)
    {
        auto it = m_globals.pending_constants.find(key);
        if (it == m_globals.pending_constants.end())
            return;
        const GlobalVarDecl* decl = it->second;
        m_globals.pending_constants.erase(it);
        m_globals.declaring.insert(key);
        declare_global(decl);
        m_globals.declaring.erase(key);
    }

    struct ScopeGuard
    {
        CodeGenerator& gen;
        const ModuleScope* saved;
        ScopeGuard(CodeGenerator& g, const ModuleScope* ns) : gen(g), saved(g.m_ns) { if (ns) gen.m_ns = ns; }
        ~ScopeGuard() { gen.m_ns = saved; }
    };

    DeclKind kind_of_table(const void* table) const
    {
        if (table == &m_types.structs || table == &m_generics.structs)
            return DeclKind::Struct;
        if (table == &m_types.enums || table == &m_generics.enums)
            return DeclKind::Enum;
        if (table == &m_types.aliases)
            return DeclKind::Alias;
        if (table == &m_globals.vars)
            return DeclKind::Global;
        return DeclKind::Proc;
    }

    template <typename Table>
    typename Table::mapped_type* find_symbol(Table& table, const std::string& name, std::string* out_key = nullptr)
    {
        using Entry = typename Table::mapped_type;
        const DeclKind kind = kind_of_table(&table);

        auto probe = [&](const std::string& key) -> Entry* {
            import_indexed(key, kind);
            if (kind == DeclKind::Global)
                declare_pending_constant(key);
            auto it = table.find(key);
            if (it == table.end())
                return nullptr;
            if (auto priv = m_imports.private_keys.find(key); priv != m_imports.private_keys.end() && priv->second != m_ns->path)
                return nullptr;
            if (out_key)
                *out_key = key;
            return &it->second;
        };

        if (size_t dot = name.substr(0, name.find('<')).rfind('.'); dot != std::string::npos)
        {
            const std::string module = m_ns->module_called(name.substr(0, dot));
            if (!module.empty())
                if (Entry* entry = probe(module + name.substr(dot)))
                    return entry;
            return probe(name);
        }

        if (!m_ns->path.empty())
            if (Entry* entry = probe(m_ns->path + "." + name))
                return entry;

        for (const auto* usings : {&m_ns->usings, &m_ns->inherited_usings})
        {
            Entry* hit = nullptr;
            std::string hit_key;
            for (const auto& use : *usings)
            {
                std::string key = use + "." + name;
                Entry* entry = probe(key);
                if (entry && hit && entry != hit)
                    error("'" + name + "' is ambiguous between '" + hit_key + "' and '" + key + "'");
                if (entry)
                {
                    hit = entry;
                    hit_key = key;
                }
            }
            if (hit)
            {
                if (out_key)
                    *out_key = hit_key;
                return hit;
            }
        }

        return probe(name);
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
        if (module == m_ns->path || m_ns->opens(module))
            out.push_back(name);
        for (const auto& [alias, target] : m_ns->all_aliases())
            if (target == module)
                out.push_back(alias + "." + name);
        return out;
    }

    std::vector<std::string> candidate_names(bool want_types) const
    {
        std::vector<std::string> out;
        auto add_key = [&](const std::string& key) {
            if (key.find('<') != std::string::npos)
                return;
            for (auto& spelled : spellings_of(key))
                out.push_back(spelled);
        };

        if (want_types)
        {
            for (const char* builtin : {"void", "bool", "char", "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64",
                                        "usize", "ssize", "f32", "f64", "any", "typeid"})
                out.push_back(builtin);
            for (const auto& [key, v] : m_types.structs)
                add_key(key);
            for (const auto& [key, v] : m_types.enums)
                add_key(key);
            for (const auto& [key, v] : m_types.aliases)
                add_key(key);
            for (const auto& [key, v] : m_generics.structs)
                add_key(key);
            for (const auto& [key, v] : m_generics.enums)
                add_key(key);
            for (const auto& [name, binding] : m_generics.type_bindings)
                out.push_back(name);
        }
        else
        {
            for (int32_t idx = m_fn.scopes.empty() ? -1 : (int32_t)m_fn.current_scope; idx >= 0; idx = m_fn.scopes[idx].parent)
            {
                std::string suffix = "." + std::to_string(m_fn.scopes[idx].id);
                for (const auto& [key, v] : m_fn.locals)
                    if (key.size() > suffix.size() && key.compare(key.size() - suffix.size(), suffix.size(), suffix) == 0)
                        out.push_back(key.substr(0, key.size() - suffix.size()));
            }
            for (const auto& [key, v] : m_globals.vars)
                add_key(key);
            for (const auto& [key, v] : m_functions.overloads)
                add_key(key);
            for (const auto& [key, v] : m_generics.procs)
                add_key(key);
        }

        for (const auto& [key, entries] : m_imports.decl_index)
            for (const auto& entry : entries)
            {
                bool is_type = entry.kind == DeclKind::Struct || entry.kind == DeclKind::Enum || entry.kind == DeclKind::Alias;
                if (is_type == want_types && (entry.is_pub || *entry.module == m_ns->path))
                {
                    add_key(key);
                    break;
                }
            }
        return out;
    }

    std::string lookup_hint(const std::string& name, bool want_types) const
    {
        std::string hint = import_hint(name);
        if (!hint.empty())
            return hint;
        return diag::did_you_mean(name, candidate_names(want_types));
    }

    std::string import_hint(const std::string& name) const
    {
        size_t dot = name.rfind('.');
        std::string prefix = dot == std::string::npos ? name : name.substr(0, dot);
        std::string member = dot == std::string::npos ? "" : name.substr(dot + 1);
        const std::string known = m_ns->module_called(prefix);
        const std::string module = known.empty() ? prefix : known;

        const bool imported = m_ns->imports(module);
        for (const auto& [key, entries] : m_imports.decl_index)
            for (const auto& entry : entries)
            {
                if (*entry.module != module)
                    continue;
                if (!imported)
                    return "add 'import " + module + ";' at the top of the file";
                if (!member.empty() && key == module + "." + member && !entry.is_pub)
                    return "'" + member + "' is not pub in module '" + module + "'; mark it 'pub' to use it here";
            }

        if (known.empty() && prefix.find('.') != std::string::npos)
            return "add 'import " + prefix + ";' at the top of the file";

        if (dot == std::string::npos)
            for (const auto& [use, target] : m_ns->all_aliases())
                if (auto it = m_imports.decl_index.find(target + "." + name); it != m_imports.decl_index.end())
                    for (const auto& entry : it->second)
                        if (entry.is_pub)
                            return "did you mean '" + use + "." + name + "'? Write 'import " + target +
                                   " as *;' to use it without the prefix";
        return "";
    }

    template <typename Table>
    bool has_symbol(Table& table, const std::string& name) { return find_symbol(table, name) != nullptr; }

    void declare_user_functions(const ModuleAST& ast)
    {
        for (const auto& proc : ast.procs)
        {
            if (!proc->generic_params.empty())
            {
                m_generics.procs[qualify_name(proc->ns, proc->name)].push_back(proc.get());
                continue;
            }

            auto linkage = (proc->is_pub || proc->is_extern || !proc->ns->path.empty())
                ? Function::ExternalLinkage
                : Function::InternalLinkage;
            m_functions.by_decl[proc.get()] = declare_function(proc.get(), linkage);
        }
    }

    void define_user_function_bodies(const ModuleAST& ast)
    {
        for (const auto& proc : ast.procs)
        {
            if (!proc->is_extern && proc->generic_params.empty())
            {
                auto it = m_functions.by_decl.find(proc.get());
                if (it == m_functions.by_decl.end())
                    error("Function not declared: " + proc->name, *proc);
                
                define_function_body(proc.get(), it->second);
            }
        }
    }

    void register_enums(const ModuleAST& ast)
    {
        for (const auto& decl : ast.enums)
            if (!decl->generic_params.empty())
                m_generics.enums[qualify_name(decl->ns, decl->name)] = decl.get();
        for (const auto& decl : ast.enums)
            if (decl->generic_params.empty())
                register_enum(decl.get());
    }

    void register_structs(const ModuleAST& ast)
    {
        for (const auto& decl : ast.structs)
            if (!decl->generic_params.empty())
                m_generics.structs[qualify_name(decl->ns, decl->name)] = decl.get();

        for (const auto& decl : ast.structs)
            if (decl->generic_params.empty())
                declare_struct(decl.get(), qualify_name(decl->ns, decl->name));
        define_pending_structs();

        m_types.structs_registered = true;
        while (!m_types.pending_enum_bodies.empty())
            define_pending_enum(m_types.pending_enum_bodies.begin()->first);
    }

    void register_aliases(const ModuleAST& ast)
    {
        for (const auto& decl : ast.aliases)
            m_types.aliases[qualify_name(decl->ns, decl->name)] = decl.get();
    }

    void register_enum(const EnumDecl* decl, const std::string& instance_name = "")
    {
        ScopeGuard guard(*this, decl->ns);
        EnumInfo info;
        info.name = instance_name.empty() ? qualify_name(decl->ns, decl->name) : instance_name;
        info.short_name = decl->name;
        info.decl = decl;

        TypeInfo base_type = decl->base_type
            ? resolve_type(decl->base_type.get())
            : TypeInfo(m_builder.getInt32Ty(), false);
        info.base_type = base_type;

        int64_t next_value = 0;
        for (const auto& val : decl->values)
        {
            int64_t resolved;
            if (val.expr)
            {
                TypedValue result = evaluate_constant_expr(val.expr.get());
                auto* const_int = llvm::dyn_cast<llvm::ConstantInt>(result.value);
                if (!const_int)
                    error("Enum value '" + val.name + "' must be a constant integer expression", *val.expr);
                resolved = (int64_t)const_int->getSExtValue();
                next_value = resolved + 1;
            }
            else
                resolved = next_value++;

            info.values[val.name] = resolved;
            info.order.push_back(val.name);
        }

        if (decl->is_tagged())
        {
            info.tagged_type = StructType::create(m_context, info.name);
            m_types.tagged_enums[info.tagged_type] = info.name;
            m_types.pending_enum_bodies[info.name] = decl;
        }

        std::string name = info.name;
        m_types.enums[name] = std::move(info);
        if (m_types.structs_registered || !instance_name.empty())
            define_pending_enum(name);
    }

    void define_pending_enum(std::string name)
    {
        auto it = m_types.pending_enum_bodies.find(name);
        if (it == m_types.pending_enum_bodies.end())
            return;
        const EnumDecl* decl = it->second;
        m_types.pending_enum_bodies.erase(it);
        define_enum_body(decl, name);
    }

    void define_enum_body(const EnumDecl* decl, const std::string& name)
    {
        ScopeGuard guard(*this, decl->ns);
        EnumInfo& info = m_types.enums[name];
        const DataLayout& dl = m_module->getDataLayout();

        uint64_t size = 0;
        uint64_t align = 1;
        for (const auto& val : decl->values)
        {
            EnumVariant variant;
            std::vector<Type*> types;
            for (const auto& type_node : val.payload)
            {
                TypeInfo field = resolve_type(type_node.get());
                if (field.llvm_type->isVoidTy())
                    error("Enum value '" + decl->name + "." + val.name + "' cannot hold void", *decl);
                ensure_struct_body(field.llvm_type, decl->name, *decl);
                variant.fields.push_back(field);
                types.push_back(field.llvm_type);
            }
            variant.payload = StructType::get(m_context, types);
            size = std::max<uint64_t>(size, dl.getTypeAllocSize(variant.payload));
            align = std::max<uint64_t>(align, dl.getABITypeAlign(variant.payload).value());
            info.variants[val.name] = std::move(variant);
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

    void declare_struct(const StructDecl* decl, const std::string& name)
    {
        StructInfo& info = m_types.structs[name];
        info.type = StructType::create(m_context, name);
        info.ns = decl->ns;
        m_types.pending_struct_bodies[name] = decl;
    }

    void define_pending_struct(std::string name)
    {
        auto it = m_types.pending_struct_bodies.find(name);
        if (it == m_types.pending_struct_bodies.end())
            return;
        const StructDecl* decl = it->second;
        m_types.pending_struct_bodies.erase(it);
        m_struct_depth++;
        define_struct_body(decl, name);
        m_struct_depth--;
        if (m_struct_depth == 0 && !m_types.defer_struct_bodies)
            define_pending_structs();
    }

    void define_pending_structs(void)
    {
        while (!m_types.pending_struct_bodies.empty())
            define_pending_struct(m_types.pending_struct_bodies.begin()->first);
    }

    void register_struct(const StructDecl* decl, const std::string& name)
    {
        declare_struct(decl, name);
        define_pending_struct(name);
    }

    void ensure_struct_body(Type* type, const std::string& owner, const SrcLoc& line)
    {
        while (type->isArrayTy())
            type = type->getArrayElementType();
        auto* st = dyn_cast<StructType>(type);
        if (!st || !st->isOpaque())
            return;
        std::string dep = struct_name_for(st);
        const bool is_enum = m_types.tagged_enums.count(st) != 0;
        if (!(is_enum ? m_types.pending_enum_bodies.count(dep) : m_types.pending_struct_bodies.count(dep)))
            error("'" + owner + "' contains '" + dep + "' by value, which contains '"
                + owner + "' again; use a pointer", line);
        if (is_enum)
            define_pending_enum(dep);
        else
            define_pending_struct(dep);
    }

    void define_struct_body(const StructDecl* decl, const std::string& name)
    {
        ScopeGuard guard(*this, decl->ns);
        StructType* struct_type = m_types.structs[name].type;

        StructInfo info;
        info.type = struct_type;
        info.ns = decl->ns;

        const DataLayout& dl = m_module->getDataLayout();
        std::vector<Type*> member_types;
        uint64_t offset = 0;
        uint64_t max_align = 1;
        bool explicit_align = false;
        const bool packed = has_attribute(decl->attributes, "packed");

        for (const auto& field : decl->fields)
        {
            m_flexible_field = field == decl->fields.back() ? field->type.get() : nullptr;
            TypeInfo field_type = resolve_type(field->type.get());
            m_flexible_field = nullptr;
            ensure_struct_body(field_type.llvm_type, decl->name, *decl);
            uint64_t natural = packed ? 1 : dl.getABITypeAlign(field_type.llvm_type).value();
            uint64_t wanted = natural;

            if (const AttributeNode* align = find_attribute(field->attributes, "align"))
            {
                if (packed)
                    error("'@align' cannot be used on fields of '@packed' struct '" + decl->name + "'", *align);
                wanted = std::max(natural, AttributeResolver::align_value(*align));
                explicit_align = true;
            }

            uint64_t target = alignTo(offset, wanted);
            if (target != alignTo(offset, natural))
                member_types.push_back(ArrayType::get(FixedVectorType::get(m_builder.getInt8Ty(), 1), target - offset));
            offset = target + dl.getTypeAllocSize(field_type.llvm_type);
            max_align = std::max(max_align, wanted);

            info.field_indices[field->name] = (unsigned)member_types.size();
            info.field_order.push_back((unsigned)member_types.size());
            info.field_types[field->name] = field_type;
            info.field_defaults[field->name] = field->default_value.get();
            member_types.push_back(field_type.llvm_type);
        }

        if (const AttributeNode* align = find_attribute(decl->attributes, "align"))
        {
            if (packed)
                error("'@align' cannot be combined with '@packed' on struct '" + decl->name + "'", *decl);
            max_align = std::max(max_align, AttributeResolver::align_value(*align));
            explicit_align = true;
        }

        if (explicit_align && max_align > 1)
            member_types.push_back(ArrayType::get(FixedVectorType::get(m_builder.getInt8Ty(), (unsigned)max_align), 0));

        struct_type->setBody(member_types, packed);

        StructInfo& stored = m_types.structs[name];
        stored.field_indices = std::move(info.field_indices);
        stored.field_order = std::move(info.field_order);
        stored.field_types = std::move(info.field_types);
        stored.field_defaults = std::move(info.field_defaults);
        stored.decl = decl;
    }

    static std::vector<std::string> field_names(const StructInfo& info)
    {
        std::vector<std::pair<unsigned, std::string>> ordered;
        for (const auto& [name, idx] : info.field_indices)
            ordered.push_back({idx, name});
        std::sort(ordered.begin(), ordered.end());
        std::vector<std::string> names;
        for (auto& [idx, name] : ordered)
            names.push_back(name);
        return names;
    }

    diag::Error unknown_field_error(const StructInfo& info, const std::string& field, const SrcLoc& at, const std::string& what)
    {
        std::string owner = pretty_struct(info.type);
        auto names = field_names(info);
        auto e = make_error(what + " '" + field + "'" + (owner.empty() ? "" : " in '" + owner + "'"), at)
            .with_label("unknown field");
        std::string hint = diag::did_you_mean(field, names);
        if (!hint.empty())
            e.with_help(hint);
        else if (!names.empty())
        {
            std::string list;
            for (size_t i = 0; i < names.size() && i < 8; i++)
                list += (i ? ", '" : "'") + names[i] + "'";
            if (names.size() > 8)
                list += ", ...";
            e.with_help("available fields: " + list);
        }
        if (info.decl)
            e.with_note("'" + owner + "' is declared here", *info.decl);
        return e;
    }

    unsigned resolve_field_index(const StructInfo& info, const FieldInit& fi, unsigned positional_index, const SrcLoc& line)
    {
        if (!fi.name.empty())
        {
            auto it = info.field_indices.find(fi.name);
            if (it == info.field_indices.end())
                throw unknown_field_error(info, fi.name, fi.loc.line > 0 ? fi.loc : line, "No field");
            return it->second;
        }
        if (info.field_order.empty())
            return positional_index;
        if (positional_index >= info.field_order.size())
            throw make_error("Too many fields in struct initializer", fi.value ? SrcLoc(*fi.value) : line)
                .with_label("'" + struct_name_for(info.type) + "' has only " + std::to_string(info.field_order.size()) +
                            " field" + (info.field_order.size() == 1 ? "" : "s"));
        return info.field_order[positional_index];
    }
    
    void declare_global_variables(const ModuleAST& ast)
    {
        for (const auto& decl : ast.globals)
        {
            const std::string name = qualify_name(decl->ns, decl->name);
            if (m_globals.vars.count(name))
                continue;
            if (m_globals.pending_constants.count(name))
                declare_pending_constant(name);
            else
                declare_global(decl.get());
        }
    }

    void declare_global(const GlobalVarDecl* decl)
    {
        if (decl->is_extern)
        {
            import_global(decl);
            return;
        }
        {
            ScopeGuard guard(*this, decl->ns);
            const std::string name = qualify_name(decl->ns, decl->name);
            TypeInfo type;
            Constant* initializer = nullptr;
            bool runtime_init = false;
            
            if (decl->type && has_inferred_dimension(decl->type.get()))
            {
                auto* arr_init = as_array_literal(decl->init.get(), nullptr);
                if (!arr_init)
                    error("Array size can only be inferred from an array literal initializer", *decl);

                type = resolve_type_with_inferred_size(decl->type.get(), arr_init->fields.size());
                initializer = global_initializer(decl, type, runtime_init);
            }
            else if (decl->type)
            {
                type = resolve_type(decl->type.get());
                if (decl->init)
                    initializer = global_initializer(decl, type, runtime_init);
                else if (type.llvm_type->isStructTy() && find_struct_info(type.llvm_type))
                {
                    StructInit empty_init;
                    empty_init.type_name = struct_name_for(type.llvm_type);
                    static_cast<SrcLoc&>(empty_init) = *decl;
                    TypedValue init_value = evaluate_constant_expr(&empty_init, &type);
                    initializer = cast<Constant>(init_value.value);
                }
                else
                    initializer = Constant::getNullValue(type.llvm_type);
            }
            else
                error("Global variable '" + decl->name + "' must have a type", *decl);
            
            auto linkage = (decl->is_pub || !decl->ns->path.empty()) ? GlobalValue::ExternalLinkage : GlobalValue::InternalLinkage;
            auto* global_var = new GlobalVariable(
                *m_module, type.llvm_type, is_top_level_const(decl->type.get()), 
                linkage, initializer, name
            );
            if (const AttributeNode* align = find_attribute(decl->attributes, "align"))
                global_var->setAlignment(Align(AttributeResolver::align_value(*align)));
            if (find_attribute(decl->attributes, "thread_local"))
            {
                if (runtime_init)
                    error("A '@thread_local' global must have a constant initializer", *decl);
                global_var->setThreadLocal(true);
            }
            m_globals.vars[name] = {type, global_var, is_top_level_const(decl->type.get())};
            if (runtime_init)
            {
                global_var->setConstant(false);
                m_globals.runtime_inits.push_back({decl, global_var, type});
            }
        }
    }

    static bool dotted_name(ExprNode* node, std::string& out)
    {
        if (auto* id = dynamic_cast<Identifier*>(node))
        {
            if (!id->generic_args.empty())
                return false;
            out = id->name;
            return true;
        }
        if (auto* member = dynamic_cast<MemberAccess*>(node))
        {
            if (!member->generic_args.empty() || !dotted_name(member->object.get(), out))
                return false;
            out += "." + member->member;
            return true;
        }
        return false;
    }

    TypedValue evaluate_constant_expr(ExprNode* node, const TypeInfo* expected_type = nullptr)
    {
        if (auto* id = dynamic_cast<Identifier*>(node))
        {
            if (!id->generic_args.empty())
                return make_function_value(instantiate_generic_function_value(id, expected_type), expected_type, *id);

            if (const TypeInfo* bound = generic_value_binding(id->name))
            {
                TypedValue result = generic_value_constant(*bound);
                if (expected_type && result.type != *expected_type)
                    return TypedValue(constant_cast(llvm::cast<Constant>(result.value), result.type, *expected_type, *id),
                                      *expected_type);
                return result;
            }

            if (const FunctionInfo* chosen = pick_function_value_overload(id->name, expected_type, *id))
                return make_function_value(*chosen, expected_type, *id);

            if (Variable* global = find_symbol(m_globals.vars, id->name))
            {
                GlobalVariable* global_var = cast<GlobalVariable>(global->storage);
                for (const auto& pending : m_globals.runtime_inits)
                    if (pending.global == global_var)
                    {
                        if (m_globals.allow_runtime_init)
                            throw NeedsRuntimeInit{};
                        error("'" + id->name + "' is set when the program starts, so it is not a constant", *id);
                    }
                if (global_var->hasInitializer())
                    return TypedValue(global_var->getInitializer(), global->type);
                else
                    return TypedValue(global_var, global->type);
            }

            if (auto type_id = try_type_name_as_value(id))
                return *type_id;
            
            for (const auto& key : m_globals.declaring)
                if (key == id->name || (key.size() > id->name.size() && key.compare(key.size() - id->name.size() - 1, std::string::npos, "." + id->name) == 0))
                    error("'" + id->name + "' depends on its own value", *id);
            error("Cannot use variable in constant expression: " + id->name, *id);
        }

        if (auto* info_expr = dynamic_cast<TypeinfoExpr*>(node))
        {
            std::optional<TypeInfo> type = static_typeinfo_operand(info_expr, true);
            if (!type)
                error("typeinfo in a constant expression must name a type", *info_expr);
            return TypedValue(type_info_global(*type), type_info_pointer_type());
        }

        if (auto* typeof_expr = dynamic_cast<TypeofExpr*>(node))
        {
            if (!typeof_names_type(typeof_expr))
                error("typeof in a constant expression must name a type", *typeof_expr);
            return type_id_value(resolve_type(typeof_expr->type.get()));
        }
    
        if (auto* num = dynamic_cast<NumberLiteral*>(node))
        {
            TypedValue result = evaluate_number_literal(num);
            if (expected_type && result.type != *expected_type)
            {
                Constant* const_value = llvm::cast<Constant>(result.value);
                return TypedValue(constant_cast(const_value, result.type, *expected_type, *node), *expected_type);
            }
            return result;
        }
        
        if (auto* str = dynamic_cast<::StringLiteral*>(node))
        {
            auto* str_global = m_builder.CreateGlobalString(str->value, ".str", 0, m_module.get());
            std::vector<Constant*> indices = {
                m_builder.getInt64(0),
                m_builder.getInt64(0)
            };
            auto* str_ptr = ConstantExpr::getInBoundsGetElementPtr(
                str_global->getValueType(),
                str_global,
                indices
            );
            return TypedValue(str_ptr, TypeInfo(llvm::PointerType::getUnqual(m_builder.getContext()), false, true, m_builder.getInt8Ty()));
        }

        if (auto* ch = dynamic_cast<CharLiteral*>(node))
        {
            if (ch->value.empty())
                error("Empty character literal", *ch);
            
            uint8_t char_value = static_cast<uint8_t>(ch->value[0]);
            auto* val = m_builder.getInt8(char_value);
            return TypedValue(val, TypeInfo(m_builder.getInt8Ty(), false));
        }

        if (auto* bool_lit = dynamic_cast<BoolLiteral*>(node))
        {
            auto* val = m_builder.getInt1(bool_lit->value);
            TypedValue result(val, TypeInfo(m_builder.getInt1Ty(), false));
            if (expected_type && result.type != *expected_type)
                return TypedValue(constant_cast(llvm::cast<Constant>(val), result.type, *expected_type, *node), *expected_type);
            return result;
        }

        if (dynamic_cast<NullLiteral*>(node))
        {
            TypedValue result = null_value();
            if (expected_type && expected_type->llvm_type->isPointerTy())
                return TypedValue(result.value, *expected_type);
            return result;
        }
        
        if (auto* cast = dynamic_cast<CastExpr*>(node))
        {
            TypedValue operand = evaluate_constant_expr(cast->operand.get());
            TypeInfo target_type = resolve_type(cast->target_type.get());
            
            Constant* const_operand = llvm::cast<Constant>(operand.value);
            if (target_type.function_info && !operand.type.function_info && target_type.llvm_type->isPointerTy())
            {
                if (operand.type.llvm_type->isPointerTy())
                    return TypedValue(const_operand, target_type);
                if (operand.type.llvm_type->isIntegerTy() && !operand.type.llvm_type->isIntegerTy(1))
                    return TypedValue(ConstantExpr::getIntToPtr(const_operand, target_type.llvm_type), target_type);
            }
            Constant* result = constant_cast(const_operand, operand.type, target_type, *cast);
            
            return TypedValue(result, target_type);
        }

        if (auto* ternary = dynamic_cast<TernaryExpr*>(node))
        {
            TypedValue cond = evaluate_constant_expr(ternary->condition.get());
            TypedValue then_val = evaluate_constant_expr(ternary->then_expr.get());
            TypedValue else_val = evaluate_constant_expr(ternary->else_expr.get());
            if (else_val.type != then_val.type)
                else_val = TypedValue(constant_cast(llvm::cast<Constant>(else_val.value), else_val.type, then_val.type, *ternary->else_expr), then_val.type);
            auto* result = llvm::ConstantFoldSelectInstruction(
                llvm::cast<Constant>(cond.value),
                llvm::cast<Constant>(then_val.value),
                llvm::cast<Constant>(else_val.value));
            if (!result)
                error("Could not constant-fold ternary expression", *ternary);
            return TypedValue(result, then_val.type);
        }

        if (auto* unary = dynamic_cast<UnaryExpr*>(node))
        {
            if (unary->op == '-')
            {
                TypedValue operand = evaluate_constant_expr(unary->operand.get());
                Constant* const_operand = llvm::cast<Constant>(operand.value);
                
                Constant* result = operand.type.llvm_type->isFloatingPointTy()
                    ? llvm::ConstantFoldUnaryInstruction(llvm::Instruction::FNeg, const_operand)
                    : llvm::ConstantFoldBinaryInstruction(llvm::Instruction::Sub,
                          llvm::Constant::getNullValue(const_operand->getType()), const_operand);
                
                TypedValue negated(result, operand.type);
                
                if (expected_type && negated.type != *expected_type)
                {
                    result = constant_cast(result, operand.type, *expected_type, *unary);
                    return TypedValue(result, *expected_type);
                }
                
                return negated;
            }
            if (unary->op == '!')
            {
                TypedValue operand = evaluate_constant_expr(unary->operand.get());
                bool value = llvm::cast<Constant>(operand.value)->isNullValue();
                return TypedValue(m_builder.getInt1(value), TypeInfo(m_builder.getInt1Ty(), false));
            }
            if (unary->op == '&')
            {
                auto* id = dynamic_cast<Identifier*>(unary->operand.get());
                Variable* global = id && id->generic_args.empty() ? find_symbol(m_globals.vars, id->name) : nullptr;
                if (global && isa<GlobalVariable>(global->storage))
                    return TypedValue(global->storage, address_of_type(global->type));
                if (m_globals.allow_runtime_init)
                    throw NeedsRuntimeInit{};
                error("Only the address of a global variable is a constant", *unary);
            }
            if (unary->op == '~')
            {
                TypedValue operand = evaluate_constant_expr(unary->operand.get(), expected_type);
                if (!operand.type.llvm_type->isIntegerTy() || operand.type.llvm_type->isIntegerTy(1))
                    error("'~' needs an integer", *unary);
                Constant* const_operand = llvm::cast<Constant>(operand.value);
                Constant* result = llvm::ConstantFoldBinaryInstruction(llvm::Instruction::Xor,
                    const_operand, llvm::Constant::getAllOnesValue(const_operand->getType()));
                if (expected_type && operand.type != *expected_type)
                {
                    result = constant_cast(result, operand.type, *expected_type, *unary);
                    return TypedValue(result, *expected_type);
                }
                return TypedValue(result, operand.type);
            }
            error("Unsupported unary operator in constant expression", *unary);
        }
        
        if (auto* arr_init = as_array_literal(node, expected_type))
        {
            TypeInfo elem_type;
            size_t array_size;
            
            if (expected_type && expected_type->llvm_type->isArrayTy())
            {
                auto* array_type = cast<ArrayType>(expected_type->llvm_type);
                elem_type = TypeInfo(array_type->getElementType(), expected_type->is_unsigned);
                array_size = array_type->getNumElements();
            }
            else
            {
                if (arr_init->fields.empty())
                    error("Cannot infer array type from empty initializer", *arr_init);
                
                elem_type = evaluate_constant_expr(arr_init->fields[0].value.get()).type;
                
                for (size_t i = 1; i < arr_init->fields.size(); i++)
                    elem_type = promote_to_common_type(elem_type, evaluate_constant_expr(arr_init->fields[i].value.get()).type);
                
                array_size = arr_init->fields.size();
            }
            
            auto* array_type = ArrayType::get(elem_type.llvm_type, array_size);
            std::vector<Constant*> elements;
            for (size_t i = 0; i < array_size; i++)
            {
                if (i < arr_init->fields.size())
                {
                    auto const_val = evaluate_constant_expr(arr_init->fields[i].value.get(), &elem_type);
                    elements.push_back(llvm::cast<Constant>(const_val.value));
                }
                else
                {
                    elements.push_back(Constant::getNullValue(elem_type.llvm_type));
                }
            }
            
            return TypedValue(ConstantArray::get(array_type, elements), TypeInfo(array_type, elem_type.is_unsigned));
        }
        
        if (auto* struct_init = dynamic_cast<StructInit*>(node))
        {
            auto inferred = infer_struct_init_type(struct_init, expected_type);
            std::string struct_name = resolve_struct_init_name(struct_init);
            auto it = m_types.structs.find(struct_name);
            if (it == m_types.structs.end())
                error("Unknown struct: " + struct_name, *struct_init);

            const StructInfo& info = it->second;
            std::vector<Constant*> field_values(info.type->getNumElements(), nullptr);

            for (unsigned i = 0; i < struct_init->fields.size(); i++)
            {
                const FieldInit& fi = struct_init->fields[i];
                unsigned field_idx = resolve_field_index(info, fi, i, *struct_init);
                if (field_idx >= field_values.size())
                    error("Field index out of range in struct initializer", *struct_init);
                const TypeInfo* field_type = find_field_type_at_index(info, field_idx);
                auto const_val = evaluate_constant_expr(fi.value.get(), field_type);
                field_values[field_idx] = llvm::cast<Constant>(const_val.value);
            }

            for (const auto& [name, idx] : info.field_indices)
            {
                if (field_values[idx])
                    continue;

                const TypeInfo* ft = find_field_type_at_index(info, idx);

                ExprNode* default_expr = nullptr;
                auto def_it = info.field_defaults.find(name);
                if (def_it != info.field_defaults.end())
                    default_expr = def_it->second;

                if (default_expr)
                {
                    ScopeGuard guard(*this, info.ns);
                    TypedValue def_val = evaluate_constant_expr(default_expr, ft);
                    field_values[idx] = llvm::cast<Constant>(def_val.value);
                }
                else
                    field_values[idx] = Constant::getNullValue(ft->llvm_type);
            }

            for (unsigned i = 0; i < field_values.size(); i++)
                if (!field_values[i])
                    field_values[i] = Constant::getNullValue(info.type->getElementType(i));
            return TypedValue(ConstantStruct::get(info.type, field_values), TypeInfo(info.type, false));
        }

        if (auto* member = dynamic_cast<MemberAccess*>(node))
        {
            if (auto enum_value = try_enum_value(member, expected_type))
                return *enum_value;
            std::string owner;
            if (dynamic_cast<MemberAccess*>(member->object.get()) && dotted_name(member->object.get(), owner))
            {
                auto type_name = std::make_unique<Identifier>();
                type_name->name = owner;
                static_cast<SrcLoc&>(*type_name) = *member;
                MemberAccess qualified;
                qualified.member = member->member;
                qualified.object = std::move(type_name);
                static_cast<SrcLoc&>(qualified) = *member;
                if (auto enum_value = try_enum_value(&qualified, expected_type))
                    return *enum_value;
            }
            std::string dotted;
            if (member->generic_args.empty() && dotted_name(member, dotted) && find_symbol(m_globals.vars, dotted))
            {
                Identifier qualified;
                qualified.name = dotted;
                static_cast<SrcLoc&>(qualified) = *member;
                return evaluate_constant_expr(&qualified, expected_type);
            }
            error("Expected constant expression", *member);
        }

        if (auto* sizeof_expr = dynamic_cast<SizeofExpr*>(node))
            return sizeof_value(sizeof_expr);

        if (auto* binary = dynamic_cast<BinaryExpr*>(node))
        {
            TypedValue lhs = evaluate_constant_expr(binary->left.get());
            TypedValue rhs = evaluate_constant_expr(binary->right.get());
            
            auto* lhs_const = llvm::cast<Constant>(lhs.value);
            auto* rhs_const = llvm::cast<Constant>(rhs.value);
            
            TypeInfo common_type = promote_to_common_type(lhs.type, rhs.type);
            lhs_const = constant_cast(lhs_const, lhs.type, common_type, *binary);
            rhs_const = constant_cast(rhs_const, rhs.type, common_type, *binary);
            
            const bool is_float = common_type.llvm_type->isFloatingPointTy();
            const bool is_signed = !common_type.is_unsigned;
            auto fold = [&](llvm::Instruction::BinaryOps op) {
                return llvm::ConstantFoldBinaryInstruction(op, lhs_const, rhs_const);
            };
            auto compare = [&](CmpInst::Predicate fp, CmpInst::Predicate si, CmpInst::Predicate ui) {
                Constant* c = llvm::ConstantFoldCompareInstruction(is_float ? fp : (is_signed ? si : ui), lhs_const, rhs_const);
                if (!c)
                    error("Could not fold comparison in constant expression", *binary);
                return TypedValue(c, TypeInfo(m_builder.getInt1Ty(), false));
            };
            if (!is_float && (binary->op == '/' || binary->op == '%') && rhs_const->isNullValue())
                error("Division by zero in constant expression", *binary);

            Constant* result = nullptr;
            switch (binary->op)
            {
                case '+': result = fold(is_float ? Instruction::FAdd : Instruction::Add); break;
                case '-': result = fold(is_float ? Instruction::FSub : Instruction::Sub); break;
                case '*': result = fold(is_float ? Instruction::FMul : Instruction::Mul); break;
                case '/': result = fold(is_float ? Instruction::FDiv : (is_signed ? Instruction::SDiv : Instruction::UDiv)); break;
                case '%': result = fold(is_float ? Instruction::FRem : (is_signed ? Instruction::SRem : Instruction::URem)); break;
                case '|': result = fold(Instruction::Or); break;
                case '&': result = fold(Instruction::And); break;
                case '^': result = fold(Instruction::Xor); break;
                case TokenType_LeftShift:  result = fold(Instruction::Shl); break;
                case TokenType_RightShift: result = fold(is_signed ? Instruction::AShr : Instruction::LShr); break;
                case TokenType_EqualEqual:   return compare(CmpInst::FCMP_OEQ, CmpInst::ICMP_EQ, CmpInst::ICMP_EQ);
                case TokenType_NotEqual:     return compare(CmpInst::FCMP_UNE, CmpInst::ICMP_NE, CmpInst::ICMP_NE);
                case '<':                    return compare(CmpInst::FCMP_OLT, CmpInst::ICMP_SLT, CmpInst::ICMP_ULT);
                case TokenType_LessEqual:    return compare(CmpInst::FCMP_OLE, CmpInst::ICMP_SLE, CmpInst::ICMP_ULE);
                case '>':                    return compare(CmpInst::FCMP_OGT, CmpInst::ICMP_SGT, CmpInst::ICMP_UGT);
                case TokenType_GreaterEqual: return compare(CmpInst::FCMP_OGE, CmpInst::ICMP_SGE, CmpInst::ICMP_UGE);
                case TokenType_AndAnd:
                case TokenType_OrOr:
                {
                    bool l = !lhs_const->isNullValue(), r = !rhs_const->isNullValue();
                    bool v = binary->op == TokenType_AndAnd ? (l && r) : (l || r);
                    return TypedValue(m_builder.getInt1(v), TypeInfo(m_builder.getInt1Ty(), false));
                }
                default: error("Unsupported binary operator in constant expression", *binary);
            }
            if (!result)
                error("Could not fold constant expression", *binary);
            if (expected_type && *expected_type != common_type &&
                (expected_type->llvm_type->isIntegerTy() || expected_type->llvm_type->isFloatingPointTy()))
                return TypedValue(constant_cast(result, common_type, *expected_type, *binary), *expected_type);
            return TypedValue(result, common_type);
        }
        
        if (auto* call = dynamic_cast<CallExpr*>(node))
        {
            auto* access = dynamic_cast<MemberAccess*>(call->callee.get());
            if (access && names_enum(access))
            {
                if (m_globals.allow_runtime_init)
                    throw NeedsRuntimeInit{};
                error("'" + enum_value_name(access) + "(...)' is not a constant here", *call);
            }
        }

        error("Invalid constant expression for global variable", *node);
    }

    void check_static_assert(StaticAssertStmt* check)
    {
        ScopeGuard guard(*this, check->ns);
        TypedValue value = evaluate_constant_expr(check->condition.get());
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

    // Thrown while folding a global's initializer that can only be computed at run time.
    struct NeedsRuntimeInit {};

    struct RuntimeGlobalInit
    {
        const GlobalVarDecl* decl;
        GlobalVariable* global;
        TypeInfo type;
    };

    // Fold a global's initializer, or zero it and queue it for the startup initializer when it can't be folded.
    Constant* global_initializer(const GlobalVarDecl* decl, const TypeInfo& type, bool& runtime)
    {
        const bool saved = m_globals.allow_runtime_init;
        m_globals.allow_runtime_init = true;
        try
        {
            TypedValue value = evaluate_constant_expr(decl->init.get(), &type);
            m_globals.allow_runtime_init = saved;
            Constant* result = cast<Constant>(value.value);
            if (value.type.llvm_type != type.llvm_type)
                result = constant_cast(result, value.type, type, *decl);
            return result;
        }
        catch (const NeedsRuntimeInit&)
        {
            m_globals.allow_runtime_init = saved;
            runtime = true;
            return Constant::getNullValue(type.llvm_type);
        }
        catch (...)
        {
            m_globals.allow_runtime_init = saved;
            throw;
        }
    }

    // Globals whose values need code (like enum values that hold data) are set by a function that runs before main.
    void define_global_initializer(void)
    {
        if (m_globals.runtime_inits.empty())
            return;

        auto* fn_type = FunctionType::get(m_builder.getVoidTy(), false);
        auto* fn = Function::Create(fn_type, GlobalValue::InternalLinkage, "floof.global_init." + m_module->getName().str(), m_module.get());
        m_fn = {};
        m_fn.scopes.push_back(Scope{ -1, 0 });
        m_builder.SetInsertPoint(BasicBlock::Create(m_context, "entry", fn));

        for (const RuntimeGlobalInit& init : m_globals.runtime_inits)
        {
            ScopeGuard guard(*this, init.decl->ns);
            TypedValue value = evaluate_r_value(init.decl->init.get(), &init.type);
            value = convert(value, init.type, *init.decl->init);
            m_builder.CreateStore(value.value, init.global);
        }
        m_builder.CreateRetVoid();
        appendToGlobalCtors(*m_module, fn, 0);
        define_generic_instance_bodies();
    }

    static Constant* fold_cast(Instruction::CastOps op, Constant* value, Type* type)
    {
        if (Constant* folded = llvm::ConstantFoldCastInstruction(op, value, type))
            return folded;
        return ConstantExpr::getCast(op, value, type);
    }

    Constant* constant_cast(Constant* value, const TypeInfo& from_type, const TypeInfo& to_type, const SrcLoc& line = {})
    {
        if (from_type == to_type)
            return value;
        
        Type* from_llvm_type = from_type.llvm_type;
        Type* to_llvm_type = to_type.llvm_type;

        if ((to_type.function_info && !from_type.function_info))
            error("Cannot assign non-function pointer to function pointer", line);
        
        if (from_llvm_type->isPointerTy() && to_llvm_type->isPointerTy())
        {
            if (from_type.pointee_type == to_type.pointee_type)
                return value;
            return fold_cast(llvm::Instruction::BitCast, value, to_llvm_type);
        }
        
        if (from_llvm_type->isIntegerTy() && to_llvm_type->isIntegerTy())
        {
            unsigned from_bits = from_llvm_type->getIntegerBitWidth();
            unsigned to_bits = to_llvm_type->getIntegerBitWidth();
            
            if (from_bits < to_bits)
            {
                return (from_bits == 1 || from_type.is_unsigned)
                    ? fold_cast(llvm::Instruction::ZExt, value, to_llvm_type)
                    : fold_cast(llvm::Instruction::SExt, value, to_llvm_type);
            }
            else if (from_bits > to_bits)
            {
                return fold_cast(llvm::Instruction::Trunc, value, to_llvm_type);
            }
            return value;
        }
        
        if (from_llvm_type->isFloatingPointTy() && to_llvm_type->isFloatingPointTy())
        {
            unsigned from_bits = from_llvm_type->getPrimitiveSizeInBits();
            unsigned to_bits = to_llvm_type->getPrimitiveSizeInBits();
            
            if (from_bits < to_bits)
                return fold_cast(llvm::Instruction::FPExt, value, to_llvm_type);
            else if (from_bits > to_bits)
                return fold_cast(llvm::Instruction::FPTrunc, value, to_llvm_type);
            return value;
        }
        
        if (from_llvm_type->isIntegerTy() && to_llvm_type->isFloatingPointTy())
        {
            return (from_llvm_type->isIntegerTy(1) || from_type.is_unsigned)
                ? fold_cast(llvm::Instruction::UIToFP, value, to_llvm_type)
                : fold_cast(llvm::Instruction::SIToFP, value, to_llvm_type);
        }
        
        if (from_llvm_type->isFloatingPointTy() && to_llvm_type->isIntegerTy())
        {
            return to_type.is_unsigned
                ? fold_cast(llvm::Instruction::FPToUI, value, to_llvm_type)
                : fold_cast(llvm::Instruction::FPToSI, value, to_llvm_type);
        }

        if (from_llvm_type->isIntegerTy() && to_llvm_type->isPointerTy())
        {
            Type* int_ptr = m_module->getDataLayout().getIntPtrType(to_llvm_type);
            unsigned bits = from_llvm_type->getIntegerBitWidth();
            if (bits < int_ptr->getIntegerBitWidth())
                value = fold_cast(from_type.is_unsigned || bits == 1 ? Instruction::ZExt : Instruction::SExt, value, int_ptr);
            return fold_cast(Instruction::IntToPtr, value, to_llvm_type);
        }

        if (from_llvm_type->isPointerTy() && to_llvm_type->isIntegerTy())
            return fold_cast(llvm::Instruction::PtrToInt, value, to_llvm_type);
        
        throw make_error("Cannot convert '" + type_display_name(from_type) + "' to '" + type_display_name(to_type) +
            "' in a constant expression", line).with_label("this is '" + type_display_name(from_type) + "'");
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

    TypeInfo get_pack_type(const TypeInfo& elem)
    {
        std::string name = ".." + mangle_type_suffix(elem);
        auto it = m_types.structs.find(name);
        if (it != m_types.structs.end())
            return TypeInfo(it->second.type, false);

        StructInfo& info = m_types.structs[name];
        info.type = StructType::create(m_context, {m_builder.getPtrTy(), m_builder.getInt64Ty()}, name);
        info.field_indices = {{"data", 0}, {"len", 1}};
        info.field_types = {
            {"data", TypeInfo(m_builder.getPtrTy(), false, false, elem.llvm_type, nullptr, {false})},
            {"len", TypeInfo(m_builder.getInt64Ty(), true)}
        };
        info.is_pack = true;
        info.pack_elem = elem;
        info.pack_elem.is_const = false;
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
        for (char c : key)
        {
            hash ^= (uint8_t)c;
            hash *= 1099511628211ull;
        }
        hash &= ~(1ull << 63);
        if (type.llvm_type->isPointerTy())
            hash |= 1ull << 63;
        return hash;
    }

    const TypeInfo* generic_value_binding(const std::string& name) const
    {
        auto it = m_generics.type_bindings.find(name);
        return it != m_generics.type_bindings.end() && it->second.generic_value ? &it->second : nullptr;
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
        if (auto it = m_types.enums.find(type.enum_name); it != m_types.enums.end())
            for (const auto& [variant, number] : it->second.values)
                if (number == value)
                    return variant;
        return type.is_unsigned ? std::to_string((uint64_t)value) : std::to_string(value);
    }

    bool is_value_name(const std::string& name)
    {
        return is_local_variable(name) || generic_value_binding(name) ||
            has_symbol(m_globals.vars, name) || has_symbol(m_functions.overloads, name) || has_symbol(m_generics.procs, name);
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
        if (!id->generic_args.empty() || is_value_name(id->name) || !is_type_name(id->name))
            return std::nullopt;

        TypeNode node;
        node.name = id->name;
        static_cast<SrcLoc&>(node) = *id;
        return type_id_value(resolve_type(&node));
    }

    TypedValue type_id_value(const TypeInfo& type)
    {
        type_info_global(type);
        return TypedValue(m_builder.getInt64(type_id_of(type)), type_id_type());
    }

    bool typeof_names_type(TypeofExpr* expr)
    {
        if (!expr->type)
            return false;
        return !expr->operand || (!is_value_name(expr->type->name) && is_type_name(expr->type->name));
    }

    TypedValue evaluate_typeof(TypeofExpr* expr)
    {
        if (typeof_names_type(expr))
            return type_id_value(resolve_type(expr->type.get()));

        TypeInfo static_type = infer_expr_type(expr->operand.get());
        if (is_any_type(static_type))
        {
            TypedValue boxed = evaluate_r_value(expr->operand.get());
            return TypedValue(m_builder.CreateExtractValue(boxed.value, 0), type_id_type());
        }
        return type_id_value(static_type);
    }

    Value* create_entry_alloca(Type* type, const std::string& name)
    {
        Function* func = m_builder.GetInsertBlock()->getParent();
        IRBuilder<> entry(&func->getEntryBlock(), func->getEntryBlock().begin());
        return entry.CreateAlloca(type, nullptr, name);
    }

    TypedValue box_any(const TypedValue& value, const SrcLoc& line)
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
        char buf[32];
        snprintf(buf, sizeof(buf), "__floof.ti.%016llx", (unsigned long long)id);
        return buf;
    }

    StructInfo& builtin_struct(const std::string& name)
    {
        import_indexed(name, DeclKind::Struct);
        auto it = m_types.structs.find(name);
        if (it == m_types.structs.end())
            error("The builtin type '" + name + "' is missing");
        if (it->second.type->isOpaque())
            define_pending_struct(name);
        return it->second;
    }

    EnumInfo& builtin_enum(const std::string& name)
    {
        import_indexed(name, DeclKind::Enum);
        auto it = m_types.enums.find(name);
        if (it == m_types.enums.end())
            error("The builtin type '" + name + "' is missing");
        define_pending_enum(name);
        return it->second;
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

    Constant* reflect_array(Type* elem_type, const std::vector<Constant*>& elems)
    {
        if (elems.empty())
            return ConstantPointerNull::get(m_builder.getPtrTy());
        auto* type = ArrayType::get(elem_type, elems.size());
        auto* gv = new GlobalVariable(*m_module, type, true, GlobalValue::PrivateLinkage,
            ConstantArray::get(type, elems), ".ti.data");
        gv->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
        return gv;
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
        const DataLayout& dl = m_module->getDataLayout();
        std::stable_sort(parts.begin(), parts.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
        std::vector<Constant*> elements;
        uint64_t at = 0;
        auto pad = [&](uint64_t bytes) {
            if (bytes)
                elements.push_back(ConstantAggregateZero::get(ArrayType::get(m_builder.getInt8Ty(), bytes)));
        };
        for (const auto& [offset, value] : parts)
        {
            pad(offset - at);
            elements.push_back(value);
            at = offset + dl.getTypeAllocSize(value->getType());
        }
        pad(size - at);
        return ConstantStruct::getAnon(m_context, elements, true);
    }

    std::optional<TypeInfo> pointer_elem(const TypeInfo& type)
    {
        if (is_multi_level_pointer(type))
            return peel_pointer_level(type);
        if (!type.pointee_type)
            return std::nullopt;
        return TypeInfo(type.pointee_type, type.is_unsigned);
    }

    TypeInfo array_elem(const TypeInfo& type)
    {
        return TypeInfo(type.llvm_type->getArrayElementType(), type.is_unsigned, false, type.pointee_type,
            type.function_info, type.pointer_const);
    }

    std::string reflect_generic_name(const std::string& name, const std::vector<TypeInfo>& args)
    {
        if (args.empty())
            return name;
        std::string text = name + "<";
        for (size_t i = 0; i < args.size(); i++)
            text += (i ? ", " : "") + reflect_name(args[i]);
        return text + ">";
    }

    std::string reflect_name(const TypeInfo& type)
    {
        if (type.generic_value)
            return generic_value_text(type);
        Type* t = type.llvm_type;
        if (!type.enum_name.empty())
            if (auto it = m_types.enums.find(type.enum_name); it != m_types.enums.end())
                return reflect_generic_name(it->second.short_name, it->second.generic_args);
        if (t->isVoidTy())
            return "void";
        if (t->isIntegerTy(1))
            return "bool";
        if (t->isIntegerTy(8) && !type.is_unsigned)
            return "char";
        if (t->isIntegerTy())
            return (type.is_unsigned ? "u" : "i") + std::to_string(t->getIntegerBitWidth());
        if (t->isFloatTy())
            return "f32";
        if (t->isDoubleTy())
            return "f64";
        if (t->isPointerTy() && type.function_info)
        {
            std::string text = reflect_name(type.function_info->return_type) + " (";
            for (size_t i = 0; i < type.function_info->param_types.size(); i++)
                text += (i ? ", " : "") + reflect_name(type.function_info->param_types[i]);
            return text + ")";
        }
        if (t->isPointerTy())
        {
            std::optional<TypeInfo> elem = pointer_elem(type);
            return (elem ? reflect_name(*elem) : "void") + "*";
        }
        if (t->isArrayTy())
            return reflect_name(array_elem(type)) + "[" + std::to_string(t->getArrayNumElements()) + "]";
        if (is_any_type(type))
            return "any";
        if (const StructInfo* pack = find_pack_info(type))
            return ".." + reflect_name(pack->pack_elem);
        if (EnumInfo* tagged = tagged_enum_of(t))
            return reflect_generic_name(tagged->short_name, tagged->generic_args);
        if (const StructInfo* info = find_struct_info(t))
            return reflect_generic_name(info->generic_decl ? info->generic_decl->name : info->decl ? info->decl->name
                : struct_name_for(t), info->generic_args);
        return "?";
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

    Constant* type_info_global(const TypeInfo& type)
    {
        TypeInfo t = type;
        t.is_const = false;
        const uint64_t id = type_id_of(t);
        if (auto it = m_reflect.globals.find(id); it != m_reflect.globals.end())
            return it->second;

        const std::string symbol = type_info_symbol(id);
        auto* placeholder = new GlobalVariable(*m_module, m_builder.getInt8Ty(), true, GlobalValue::ExternalLinkage,
            nullptr, symbol + ".pending");
        m_reflect.globals[id] = placeholder;

        StructInfo& info_struct = builtin_struct("TypeInfo");
        StructInfo& field_struct = builtin_struct("StructField");
        StructInfo& value_struct = builtin_struct("EnumValue");
        EnumInfo& kind_enum = builtin_enum("TypeKind");
        const DataLayout& dl = m_module->getDataLayout();

        Type* ty = t.llvm_type;
        const bool sized = ty->isSized() && !(isa<StructType>(ty) && cast<StructType>(ty)->isOpaque());
        const uint64_t size = sized ? dl.getTypeAllocSize(ty) : 0;
        const uint64_t align = sized ? dl.getABITypeAlign(ty).value() : 1;
        Constant* null = ConstantPointerNull::get(m_builder.getPtrTy());
        auto flag = [&](bool b) -> Constant* { return ConstantInt::get(m_builder.getInt1Ty(), b); };
        auto count = [&](uint64_t n) -> Constant* { return m_builder.getInt64(n); };

        std::string variant = "Void";
        std::vector<Constant*> payload;
        EnumInfo* plain_enum = nullptr;
        if (!t.enum_name.empty())
            if (auto it = m_types.enums.find(t.enum_name); it != m_types.enums.end())
                plain_enum = &it->second;

        if (plain_enum)
        {
            std::vector<Constant*> values;
            for (const auto& name : plain_enum->order)
                values.push_back(reflect_enum_value(value_struct, name, plain_enum->values.at(name), {}, field_struct.type));
            variant = "Enum";
            payload = {type_info_global(plain_enum->base_type), reflect_array(value_struct.type, values), count(values.size()),
                count(0)};
        }
        else if (ty->isIntegerTy(1))
            variant = "Bool";
        else if (ty->isIntegerTy())
        {
            variant = "Integer";
            payload = {flag(!t.is_unsigned)};
        }
        else if (ty->isFloatingPointTy())
            variant = "Float";
        else if (ty->isPointerTy() && t.function_info)
        {
            std::vector<Constant*> params;
            for (const auto& param : t.function_info->param_types)
                params.push_back(type_info_global(param));
            variant = "Function";
            payload = {type_info_global(t.function_info->return_type), reflect_array(m_builder.getPtrTy(), params),
                count(params.size())};
        }
        else if (ty->isPointerTy())
        {
            std::optional<TypeInfo> elem = pointer_elem(t);
            variant = "Pointer";
            payload = {elem ? type_info_global(*elem) : null};
        }
        else if (ty->isArrayTy())
        {
            variant = "Array";
            payload = {type_info_global(array_elem(t)), count(ty->getArrayNumElements())};
        }
        else if (is_any_type(t))
            variant = "Any";
        else if (const StructInfo* pack = find_pack_info(t))
        {
            variant = "Pack";
            payload = {type_info_global(pack->pack_elem)};
        }
        else if (EnumInfo* tagged = tagged_enum_of(ty))
        {
            const StructLayout* layout = dl.getStructLayout(tagged->tagged_type);
            const uint64_t payload_offset = layout->getElementOffset(tagged->payload_index);
            std::vector<Constant*> values;
            for (size_t k = 0; k < tagged->order.size(); k++)
            {
                const std::string& name = tagged->order[k];
                const EnumVariant& value = tagged->variants.at(name);
                const StructLayout* value_layout = dl.getStructLayout(value.payload);
                std::vector<Constant*> fields;
                for (size_t i = 0; i < value.fields.size(); i++)
                {
                    const auto& names = tagged->decl->values[k].payload_names;
                    fields.push_back(struct_constant(field_struct, {
                        {"name", reflect_string(i < names.size() ? names[i] : "")},
                        {"type", type_info_global(value.fields[i])},
                        {"offset", count(payload_offset + value_layout->getElementOffset((unsigned)i))},
                    }));
                }
                values.push_back(reflect_enum_value(value_struct, name, tagged->values.at(name), fields, field_struct.type));
            }
            variant = "Enum";
            payload = {type_info_global(tagged->base_type), reflect_array(value_struct.type, values), count(values.size()),
                count(layout->getElementOffset(tagged->tag_index))};
        }
        else if (const StructInfo* info = find_struct_info(ty))
        {
            std::vector<Constant*> fields;
            bool packed = false;
            if (info->decl && sized)
            {
                const StructLayout* layout = dl.getStructLayout(info->type);
                packed = has_attribute(info->decl->attributes, "packed");
                for (const auto& field : info->decl->fields)
                {
                    const AttributeNode* tag = find_attribute(field->attributes, "tag");
                    fields.push_back(struct_constant(field_struct, {
                        {"name", reflect_string(field->name)},
                        {"type", type_info_global(info->field_types.at(field->name))},
                        {"offset", count(layout->getElementOffset(info->field_indices.at(field->name)))},
                        {"tag", tag ? reflect_string(tag->args[0].value) : null},
                    }));
                }
            }
            variant = "Struct";
            payload = {reflect_array(field_struct.type, fields), count(fields.size()), flag(packed)};
        }

        const StructLayout* info_layout = dl.getStructLayout(info_struct.type);
        const StructLayout* kind_layout = dl.getStructLayout(kind_enum.tagged_type);
        auto at = [&](const char* field) { return info_layout->getElementOffset(info_struct.field_indices.at(field)); };
        const uint64_t kind_offset = at("kind");
        Constant* init = layout_constant({
            {at("id"), m_builder.getInt64(id)},
            {at("name"), reflect_string(reflect_name(t))},
            {at("size"), count(size)},
            {at("align"), count(align)},
            {kind_offset + kind_layout->getElementOffset(kind_enum.payload_index),
                ConstantStruct::get(kind_enum.variants.at(variant).payload, payload)},
            {kind_offset + kind_layout->getElementOffset(kind_enum.tag_index), enum_tag(kind_enum, variant)},
        }, dl.getTypeAllocSize(info_struct.type));

        auto* global = new GlobalVariable(*m_module, init->getType(), true, GlobalValue::WeakODRLinkage, init, "");
        global->setAlignment(dl.getABITypeAlign(info_struct.type));
        placeholder->replaceAllUsesWith(global);
        placeholder->eraseFromParent();
        global->setName(symbol);
        if (!m_module->getTargetTriple().isOSBinFormatMachO())
            global->setComdat(m_module->getOrInsertComdat(symbol));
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

    std::optional<TypeInfo> static_typeinfo_operand(TypeinfoExpr* expr, bool constant)
    {
        if (typeof_names_type(expr))
            return resolve_type(expr->type.get());
        auto* inner = dynamic_cast<TypeofExpr*>(expr->operand.get());
        if (!inner || dynamic_cast<TypeinfoExpr*>(inner))
            return std::nullopt;
        if (typeof_names_type(inner))
            return resolve_type(inner->type.get());
        if (constant)
            return std::nullopt;
        TypeInfo type = infer_expr_type(inner->operand.get());
        if (is_any_type(type))
            return std::nullopt;
        return type;
    }

    TypedValue evaluate_typeinfo(TypeinfoExpr* expr)
    {
        TypeInfo result = type_info_pointer_type();
        if (std::optional<TypeInfo> type = static_typeinfo_operand(expr, false))
            return TypedValue(type_info_global(*type), result);

        TypedValue value = evaluate_r_value(expr->operand.get());
        if (is_any_type(value.type))
            value = TypedValue(m_builder.CreateExtractValue(value.value, 0), type_id_type());
        else if (!value.type.llvm_type->isIntegerTy(64))
            error("typeinfo takes a type, a typeid or an any; for the type of a value, write typeinfo(typeof(x))",
                *expr);
        return TypedValue(lookup_type_info(value.value), result);
    }

    TypedValue build_pack(const FunctionInfo& func_info, const std::vector<TypedValue>& values, const SrcLoc& line)
    {
        const TypeInfo& pack_type = func_info.param_types.back();
        Value* data = ConstantPointerNull::get(m_builder.getPtrTy());

        if (!values.empty())
        {
            auto* array_type = ArrayType::get(func_info.pack_elem.llvm_type, values.size());
            data = create_entry_alloca(array_type, "pack");
            for (size_t i = 0; i < values.size(); i++)
            {
                TypedValue elem = cast_if_needed(values[i], func_info.pack_elem, line);
                m_builder.CreateStore(elem.value, m_builder.CreateConstInBoundsGEP2_64(array_type, data, 0, i));
            }
        }

        Value* pack = PoisonValue::get(pack_type.llvm_type);
        pack = m_builder.CreateInsertValue(pack, data, 0);
        pack = m_builder.CreateInsertValue(pack, m_builder.getInt64(values.size()), 1);
        return TypedValue(pack, pack_type);
    }

    std::string mangle_type_suffix(const TypeInfo& type) const
    {
        if (type.generic_value)
            return generic_value_text(type);

        std::string base;
        Type* t = type.llvm_type;

        if (t->isPointerTy() && type.function_info)
        {
            base = "fn";
            for (const auto& p : type.function_info->param_types)
                base += "_" + mangle_type_suffix(p);
            base += "_r" + mangle_type_suffix(type.function_info->return_type);
        }
        else if (t->isIntegerTy())
        {
            base = (type.is_unsigned ? "u" : "i") + std::to_string(t->getIntegerBitWidth());
        }
        else if (t->isFloatTy())
            base = "f32";
        else if (t->isDoubleTy())
            base = "f64";
        else if (t->isVoidTy())
            base = "void";
        else if (t->isPointerTy())
        {
            base = type.pointee_type ? "ptr_" + mangle_type_suffix(TypeInfo(type.pointee_type, type.is_unsigned)) : "ptr";
        }
        else if (t->isArrayTy())
        {
            base = "arr" + std::to_string(t->getArrayNumElements()) + "_" +
                   mangle_type_suffix(TypeInfo(t->getArrayElementType(), type.is_unsigned));
        }
        else if (t->isStructTy())
        {
            std::string name = struct_name_for(t);
            base = "s_" + (name == "<unknown>" ? t->getStructName().str() : name);
        }
        else
        {
            base = "t";
        }

        return base;
    }

    std::string mangle_overload_name(const std::string& base_name, const std::vector<TypeInfo>& param_types) const
    {
        std::string mangled = base_name;
        for (const auto& p : param_types)
            mangled += "__" + mangle_type_suffix(p);
        return mangled;
    }

    bool signatures_conflict(const std::vector<TypeInfo>& a, const std::vector<TypeInfo>& b) const
    {
        if (a.size() != b.size())
            return false;
        for (size_t i = 0; i < a.size(); i++)
            if (a[i] != b[i])
                return false;
        return true;
    }

    FunctionInfo declare_function(const ProcDecl* proc, GlobalValue::LinkageTypes linkage)
    {
        ScopeGuard guard(*this, proc->ns);
        const std::string qualified_name = qualify_name(proc->ns, proc->name);
        std::vector<Type*> param_llvm_types;
        std::vector<TypeInfo> param_types;
        std::vector<ExprNode*> default_values;

        for (const auto& param : proc->params)
        {
            TypeInfo param_type = resolve_param_type(param);
            param_llvm_types.push_back(param_type.llvm_type);
            param_types.push_back(param_type);
            default_values.push_back(param.default_value.get());
        }

        TypeInfo return_type = resolve_return_type(proc->return_type.get());

        auto& overloads = m_functions.overloads[qualified_name];

        if (proc->is_extern)
            for (const auto& existing : overloads)
                if (existing.is_extern && signatures_conflict(existing.param_types, param_types))
                    return existing;

        for (const auto& existing : overloads)
            if (signatures_conflict(existing.param_types, param_types))
                error("Function '" + proc->name + "' is already declared with this exact "
                    "parameter list; overloads must differ in parameter types", *proc);

        if (!overloads.empty())
            for (const auto& existing : overloads)
                if (existing.is_extern || proc->is_extern)
                    error("Extern function '" + proc->name + "' cannot be overloaded", *proc);

        std::string symbol_name = (proc->is_extern || proc->name == "main")
            ? proc->name
            : mangle_overload_name(qualified_name, param_types);

        auto* func_type = FunctionType::get(return_type.llvm_type, param_llvm_types, proc->is_vararg);

        std::shared_ptr<cabi::FunctionAbi> abi;
        if (proc->is_c_abi)
        {
            abi = std::make_shared<cabi::FunctionAbi>(lower_extern_signature(proc, return_type, param_types));
            func_type = abi->lowered_type;
        }

        Function* func = proc->is_extern ? m_module->getFunction(symbol_name) : nullptr;
        if (func && func->getFunctionType() != func_type)
            error("Extern function '" + proc->name + "' is declared elsewhere with a different signature", *proc);
        if (!func)
            func = Function::Create(func_type, linkage, symbol_name, m_module.get());
        apply_proc_attributes(func, proc, return_type.llvm_type);

        if (abi)
            apply_abi_attributes(func, *abi);
        else
        {
            unsigned idx = 0;
            for (auto& arg : func->args())
                arg.setName(proc->params[idx++].name);
        }

        FunctionInfo info(func, param_types, return_type, proc->is_vararg, std::move(default_values), proc->name, proc->is_extern);
        info.abi = abi;
        info.ns = proc->ns;
        info.decl = proc;
        set_pack_info(info, proc);
        overloads.push_back(info);
        return info;
    }

    static CallingConv::ID resolve_call_conv(const std::string& name)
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

    CallingConv::ID proc_call_conv(const ProcDecl* proc)
    {
        const AttributeNode* cc = find_attribute(proc->attributes, "callconv");
        if (!cc || !m_module->getTargetTriple().isX86())
            return CallingConv::C;
        return resolve_call_conv(cc->args[0].value);
    }

    cabi::FunctionAbi lower_extern_signature(
        const ProcDecl* proc,
        const TypeInfo& return_type,
        const std::vector<TypeInfo>& param_types
    )
    {
        const Triple& triple = m_module->getTargetTriple();
        cabi::Flavor flavor = cabi::flavor_for(triple, proc_call_conv(proc));

        std::vector<cabi::ParamType> params;
        for (const auto& p : param_types)
            params.push_back({p.llvm_type, p.is_unsigned});

        return cabi::lower(flavor, m_module->getDataLayout(), m_context,
                           {return_type.llvm_type, return_type.is_unsigned}, params, proc->is_vararg);
    }

    static void add_ext_attr(AttrBuilder& b, cabi::Ext ext)
    {
        if (ext == cabi::Ext::ZExt)
            b.addAttribute(llvm::Attribute::ZExt);
        if (ext == cabi::Ext::SExt)
            b.addAttribute(llvm::Attribute::SExt);
    }

    llvm::AttributeList build_abi_attributes(const cabi::FunctionAbi& abi, llvm::AttributeList base)
    {
        llvm::AttributeList attrs = base;
        unsigned arg_no = 0;

        AttrBuilder ret_attrs(m_context);
        add_ext_attr(ret_attrs, abi.ret.ext);
        if (ret_attrs.hasAttributes())
            attrs = attrs.addRetAttributes(m_context, ret_attrs);

        if (abi.ret.kind == cabi::ArgKind::Indirect)
        {
            AttrBuilder b(m_context);
            b.addStructRetAttr(abi.ret.type);
            b.addAttribute(llvm::Attribute::NoAlias);
            b.addAlignmentAttr(Align(abi.ret.align));
            attrs = attrs.addParamAttributes(m_context, arg_no++, b);
        }

        for (const auto& p : abi.params)
        {
            AttrBuilder b(m_context);
            switch (p.kind)
            {
                case cabi::ArgKind::Direct:
                    add_ext_attr(b, p.ext);
                    break;
                case cabi::ArgKind::Indirect:
                    if (p.byval)
                    {
                        b.addByValAttr(p.type);
                        b.addAlignmentAttr(Align(p.align));
                    }
                    break;
                case cabi::ArgKind::Coerce:
                    if (auto* st = dyn_cast<StructType>(p.coerce_type))
                    {
                        arg_no += st->getNumElements();
                        continue;
                    }
                    break;
                case cabi::ArgKind::Ignore:
                    continue;
            }
            if (b.hasAttributes())
                attrs = attrs.addParamAttributes(m_context, arg_no, b);
            arg_no++;
        }
        return attrs;
    }

    void apply_abi_attributes(Function* func, const cabi::FunctionAbi& abi)
    {
        func->setAttributes(build_abi_attributes(abi, func->getAttributes()));
    }

    AllocaInst* create_coerce_slot(Type* type, Type* coerce_type, const std::string& name)
    {
        const DataLayout& dl = m_module->getDataLayout();
        Type* slot_type = dl.getTypeAllocSize(coerce_type) > dl.getTypeAllocSize(type) ? coerce_type : type;
        auto* slot = cast<AllocaInst>(create_entry_alloca(slot_type, name));
        slot->setAlignment(std::max(dl.getABITypeAlign(type), dl.getABITypeAlign(coerce_type)));
        return slot;
    }

    void apply_proc_attributes(Function* func, const ProcDecl* proc, Type* return_type)
    {
        if (has_attribute(proc->attributes, "inline"))
        {
            if (proc->is_extern)
                error("'@inline' cannot be applied to extern function '" + proc->name + "'", *proc);
            func->addFnAttr(llvm::Attribute::AlwaysInline);
        }

        if (has_attribute(proc->attributes, "noreturn"))
        {
            if (!return_type->isVoidTy())
                error("'@noreturn' function '" + proc->name + "' must not have a return type", *proc);
            func->addFnAttr(llvm::Attribute::NoReturn);
        }

        if (const AttributeNode* align = find_attribute(proc->attributes, "align"))
            func->setAlignment(Align(AttributeResolver::align_value(*align)));

        if (const AttributeNode* cc = find_attribute(proc->attributes, "callconv"))
            func->setCallingConv(resolve_call_conv(cc->args[0].value));
    }

    Value* create_direct_call(const FunctionInfo& info, ArrayRef<Value*> args)
    {
        Function* func = info.function;
        const cabi::FunctionAbi* abi = info.abi.get();

        std::vector<Value*> lowered;
        AllocaInst* sret_slot = nullptr;

        if (abi && abi->ret.kind == cabi::ArgKind::Indirect)
        {
            sret_slot = cast<AllocaInst>(create_entry_alloca(abi->ret.type, "sret.tmp"));
            sret_slot->setAlignment(Align(abi->ret.align));
            lowered.push_back(sret_slot);
        }

        for (size_t i = 0; i < args.size(); i++)
        {
            if (!abi || i >= abi->params.size())
            {
                lowered.push_back(args[i]);
                continue;
            }

            const cabi::ArgInfo& p = abi->params[i];
            switch (p.kind)
            {
                case cabi::ArgKind::Direct:
                    lowered.push_back(args[i]);
                    break;
                case cabi::ArgKind::Ignore:
                    break;
                case cabi::ArgKind::Indirect:
                {
                    auto* copy = cast<AllocaInst>(create_entry_alloca(p.type, "arg.copy"));
                    copy->setAlignment(Align(p.align));
                    m_builder.CreateStore(args[i], copy);
                    lowered.push_back(copy);
                    break;
                }
                case cabi::ArgKind::Coerce:
                {
                    AllocaInst* slot = create_coerce_slot(p.type, p.coerce_type, "arg.coerce");
                    m_builder.CreateStore(args[i], slot);
                    if (auto* st = dyn_cast<StructType>(p.coerce_type))
                    {
                        for (unsigned j = 0; j < st->getNumElements(); j++)
                        {
                            Value* part = m_builder.CreateStructGEP(st, slot, j);
                            lowered.push_back(m_builder.CreateLoad(st->getElementType(j), part));
                        }
                    }
                    else
                        lowered.push_back(m_builder.CreateLoad(p.coerce_type, slot));
                    break;
                }
            }
        }

        CallInst* call = m_builder.CreateCall(func->getFunctionType(), func, lowered);
        call->setCallingConv(func->getCallingConv());
        call->setAttributes(func->getAttributes());
        if (func->doesNotReturn())
            call->setDoesNotReturn();

        if (!abi)
            return call;

        switch (abi->ret.kind)
        {
            case cabi::ArgKind::Indirect:
                return m_builder.CreateLoad(abi->ret.type, sret_slot);
            case cabi::ArgKind::Coerce:
            {
                AllocaInst* slot = create_coerce_slot(abi->ret.type, abi->ret.coerce_type, "ret.coerce");
                m_builder.CreateStore(call, slot);
                return m_builder.CreateLoad(abi->ret.type, slot);
            }
            case cabi::ArgKind::Ignore:
                return Constant::getNullValue(abi->ret.type);
            default:
                return call;
        }
    }

    TypeInfo adjust_param_type(TypeInfo type)
    {
        return type.llvm_type->isArrayTy() ? decayed_array_type(type) : type;
    }

    TypeInfo resolve_param_type(const Parameter& param)
    {
        TypeInfo type = resolve_type(param.type.get());
        return param.is_variadic ? get_pack_type(type) : adjust_param_type(type);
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

    void set_pack_info(FunctionInfo& info, const ProcDecl* proc)
    {
        info.has_pack = proc->has_variadic_param();
        if (info.has_pack)
            info.pack_elem = find_pack_info(info.param_types.back())->pack_elem;
    }

    int score_arg_match(const TypeInfo& arg_type, const TypeInfo& param_type) const
    {
        if (arg_type == param_type)
            return 0;

        if (is_any_type(param_type))
            return is_any_type(arg_type) ? 0 : 2;

        Type* a = arg_type.llvm_type;
        Type* p = param_type.llvm_type;

        bool a_numeric = a->isIntegerTy() || a->isFloatingPointTy();
        bool p_numeric = p->isIntegerTy() || p->isFloatingPointTy();
        if (a_numeric && p_numeric)
            return 1;

        if (a->isPointerTy() && p->isPointerTy())
            return 1;

        return -1;
    }

    const FunctionInfo* pick_function_value_overload(
        const std::string& name,
        const TypeInfo* expected_type,
        const SrcLoc& line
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
            const FunctionInfo& want = *expected_type->function_info;
            for (const auto& cand : candidates)
                if (signatures_conflict(cand.param_types, want.param_types))
                    return &cand;
            error("No overload of '" + name + "' matches the expected function type", line);
        }

        error("'" + name + "' is overloaded; an explicit target type is needed to select "
            "which overload to use as a value", line);
    }

    int score_candidate(const FunctionInfo& cand, const std::vector<TypeInfo>& arg_types, int spread_index) const
    {
        size_t fixed_count = cand.param_types.size() - (cand.has_pack ? 1 : 0);
        size_t positional = spread_index >= 0 ? (size_t)spread_index : arg_types.size();

        size_t min_required = fixed_count;
        for (size_t i = 0; i < fixed_count && i < cand.default_values.size(); i++)
            if (cand.default_values[i])
            {
                min_required = i;
                break;
            }

        if (spread_index >= 0 && (!cand.has_pack || positional > fixed_count))
            return -1;

        bool arity_ok = (cand.is_var_arg || cand.has_pack)
            ? positional >= min_required
            : (positional >= min_required && positional <= fixed_count);
        if (!arity_ok)
            return -1;

        int total_score = 0;
        for (size_t i = 0; i < positional; i++)
        {
            if (i >= fixed_count && !cand.has_pack)
                break;
            int s = score_arg_match(arg_types[i], i < fixed_count ? cand.param_types[i] : cand.pack_elem);
            if (s < 0)
                return -1;
            total_score += s;
        }

        if (spread_index >= 0 && arg_types[spread_index] != cand.param_types.back())
            return -1;
        return total_score;
    }

    std::string signature_of(const std::string& name, const OverloadCandidate& cand) const
    {
        const ProcDecl* decl = cand.generic_decl ? cand.generic_decl : cand.info.decl;
        std::string out = name;
        if (cand.generic_decl)
        {
            out += "<";
            for (size_t i = 0; i < decl->generic_params.size(); i++)
                out += (i ? ", " : "") + (decl->generic_value_types[i] ? type_node_text(decl->generic_value_types[i].get()) + " " : "")
                    + decl->generic_params[i];
            out += ">";
        }
        out += "(";
        for (size_t i = 0; i < cand.info.param_types.size(); i++)
        {
            out += i ? ", " : "";
            if (cand.info.has_pack && i + 1 == cand.info.param_types.size())
                out += "..";
            out += type_display_name(cand.info.param_types[i]);
            if (decl && i < decl->params.size())
                out += " " + decl->params[i].name;
        }
        if (cand.info.is_var_arg)
            out += cand.info.param_types.empty() ? "..." : ", ...";
        return out + ")";
    }

    bool in_generic_instance() const
    {
        return m_fn.decl && !m_fn.decl->generic_params.empty();
    }

    bool accepts(
        const std::vector<OverloadCandidate>& candidates,
        const std::vector<const ProcDecl*>& templates,
        const std::vector<TypeInfo>& arg_types,
        int spread_index
    )
    {
        for (const auto& cand : candidates)
            if (score_candidate(cand.info, arg_types, spread_index) >= 0)
                return true;
        for (const ProcDecl* tmpl : templates)
        {
            ScopeGuard guard(*this, tmpl->ns);
            std::vector<TypeInfo> type_args;
            if (infer_type_arguments(tmpl, arg_types, spread_index, type_args) &&
                coerce_generic_args(tmpl->name, tmpl->generic_params, tmpl->generic_value_types, tmpl->ns, type_args).empty() &&
                check_generic_constraints(tmpl->name, tmpl->generic_params, tmpl->generic_constraints, type_args).empty())
                return true;
        }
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
        const std::vector<TypeInfo>& arg_types,
        std::vector<OverloadCandidate>& candidates,
        std::vector<const ProcDecl*>& templates
    )
    {
        const std::string plain = name.substr(name.rfind('.') + 1);
        std::set<std::string> modules = {m_unit_scope->path};
        for (const auto& module : m_unit_scope->all_usings())
            modules.insert(module);
        for (const auto& type : arg_types)
            modules.insert(module_of_type(type));
        modules.erase(m_ns->path);

        for (const auto& module : modules)
        {
            const std::string key = module.empty() ? plain : module + "." + plain;
            if (auto it = m_imports.decl_index.find(key); it != m_imports.decl_index.end())
                for (const auto& entry : it->second)
                    if (entry.kind == DeclKind::Proc && entry.is_pub)
                        import_decl(entry);
            if (auto it = m_functions.overloads.find(key); it != m_functions.overloads.end())
                for (const auto& f : it->second)
                    candidates.push_back({f});
            if (auto it = m_generics.procs.find(key); it != m_generics.procs.end())
                templates.insert(templates.end(), it->second.begin(), it->second.end());
        }
    }

    FunctionInfo resolve_call(Identifier* callee, const std::vector<TypeInfo>& arg_types, int spread_index, const SrcLoc& line)
    {
        const std::string& name = callee->name;
        std::vector<OverloadCandidate> candidates;

        if (callee->generic_args.empty())
            if (auto* overloads = find_symbol(m_functions.overloads, name))
                for (const auto& f : *overloads)
                    candidates.push_back({f});

        auto* generic_set = find_symbol(m_generics.procs, name);
        if (!generic_set && !callee->generic_args.empty())
            error("'" + name + "' is not a generic function", line);

        std::vector<const ProcDecl*> templates;
        if (generic_set)
            templates = *generic_set;
        if (in_generic_instance() && callee->generic_args.empty() && !accepts(candidates, templates, arg_types, spread_index))
            add_argument_overloads(name, arg_types, candidates, templates);

        std::vector<std::string> constraint_notes;
        auto no_match = [&](const std::string& msg) {
            auto e = make_error(msg, line);
            std::string called = "(";
            for (size_t i = 0; i < arg_types.size(); i++)
                called += (i ? ", " : "") + type_display_name(arg_types[i]);
            e.with_label("called with " + called + ")");
            for (const auto& n : constraint_notes)
                e.with_note(n);
            for (const auto& cand : candidates)
                e.with_note("candidate: " + signature_of(name, cand), cand.generic_decl ? SrcLoc(*cand.generic_decl)
                    : cand.info.decl ? SrcLoc(*cand.info.decl) : SrcLoc());
            return e;
        };

        if (!templates.empty())
        {
            std::vector<TypeInfo> explicit_args = resolve_generic_args(callee->generic_args);

            for (const ProcDecl* tmpl : templates)
            {
                ScopeGuard guard(*this, tmpl->ns);
                std::vector<TypeInfo> type_args;
                if (!callee->generic_args.empty())
                {
                    if (explicit_args.size() != tmpl->generic_params.size())
                        continue;
                    type_args = explicit_args;
                }
                else if (!infer_type_arguments(tmpl, arg_types, spread_index, type_args))
                    continue;

                if (std::string failure = coerce_generic_args(name, tmpl->generic_params, tmpl->generic_value_types, tmpl->ns, type_args);
                    !failure.empty())
                {
                    constraint_notes.push_back(failure);
                    continue;
                }

                std::string failure = check_generic_constraints(name, tmpl->generic_params, tmpl->generic_constraints, type_args);
                if (!failure.empty())
                {
                    constraint_notes.push_back(failure);
                    continue;
                }

                candidates.push_back({resolve_generic_signature(tmpl, type_args), tmpl, std::move(type_args)});
            }
        }

        if (candidates.empty())
        {
            if (!constraint_notes.empty())
                throw no_match("No overload of '" + name + "' accepts these type arguments");
            if (!callee->generic_args.empty())
                error("No overload of generic function '" + name + "' takes "
                    + std::to_string(callee->generic_args.size()) + " generic argument(s)", line);
            throw make_error("Cannot infer type arguments for generic function '" + name + "'", line)
                .with_help("specify them explicitly, e.g. '" + name + "<i32>(...)'");
        }

        const OverloadCandidate* best = &candidates[0];
        if (candidates.size() == 1 && !constraint_notes.empty() && score_candidate(best->info, arg_types, spread_index) < 0)
            throw no_match("No matching overload for function '" + name + "' with the given argument types");
        if (candidates.size() > 1)
        {
            best = nullptr;
            int best_score = std::numeric_limits<int>::max();
            bool ambiguous = false;

            for (const auto& cand : candidates)
            {
                int score = score_candidate(cand.info, arg_types, spread_index);
                if (score < 0)
                    continue;
                score = score * 2 + (cand.generic_decl ? 1 : 0);

                if (score < best_score)
                {
                    best_score = score;
                    best = &cand;
                    ambiguous = false;
                }
                else if (score == best_score)
                    ambiguous = true;
            }

            if (!best)
                throw no_match("No matching overload for function '" + name + "' with the given argument types");
            if (ambiguous)
                throw no_match("Ambiguous call to overloaded function '" + name + "'")
                    .with_help("cast the arguments to the exact parameter types to pick one");
        }

        if (best->generic_decl)
            return instantiate_generic_proc(best->generic_decl, best->type_args);
        return best->info;
    }

    TypedValue make_function_value(const FunctionInfo& info, const TypeInfo* expected_type, const SrcLoc& line = {})
    {
        Function* func = info.function;
        if (func->getCallingConv() != CallingConv::C)
            error("Function '" + info.source_name + "' has a '@callconv' and cannot be used as a function value", line);
        if (info.abi && info.abi->changes_type)
            error("Extern function '" + info.source_name + "' passes or returns a struct by value and cannot be "
                "used as a function value; wrap it in a Floof function instead", line);
        if (expected_type && expected_type->function_info)
        {
            TypeInfo type = *expected_type;
            type.function_info->function = func;
            return TypedValue(func, type);
        }
        return TypedValue(
            func,
            TypeInfo(
                func->getType(),
                false,
                false,
                func->getFunctionType(),
                std::make_shared<FunctionInfo>(info)
            )
        );
    }

    std::string mangle_type_args(const std::vector<TypeInfo>& type_args) const
    {
        std::string mangled;
        for (size_t i = 0; i < type_args.size(); i++)
            mangled += (i ? "," : "") + mangle_type_suffix(type_args[i]);
        return mangled;
    }

    std::unordered_map<std::string, TypeInfo> bind_type_params(
        const std::vector<std::string>& params,
        const std::vector<TypeInfo>& type_args
    ) const
    {
        std::unordered_map<std::string, TypeInfo> bindings;
        for (size_t i = 0; i < params.size(); i++)
        {
            TypeInfo bound = type_args[i];
            bound.is_const = false;
            bindings[params[i]] = bound;
        }
        return bindings;
    }

    std::vector<TypeInfo> resolve_generic_args(const std::vector<std::unique_ptr<TypeNode>>& arg_nodes)
    {
        std::vector<TypeInfo> args;
        for (const auto& arg : arg_nodes)
            args.push_back(resolve_generic_arg(arg.get()));
        return args;
    }

    bool names_generic_value(const TypeNode* arg)
    {
        if (!arg->value)
            return false;
        if (arg->name.empty() || generic_value_binding(arg->name))
            return true;
        if (is_type_name(arg->name))
            return false;
        return is_value_name(arg->name) || arg->name.find('.') != std::string::npos;
    }

    TypeInfo resolve_generic_arg(TypeNode* arg)
    {
        if (!names_generic_value(arg))
            return resolve_type(arg);

        TypedValue value = evaluate_constant_expr(arg->value.get());
        auto* constant = dyn_cast<ConstantInt>(value.value);
        if (!constant || constant->getBitWidth() > 64)
            error("A generic value must be an integer, bool or enum constant", *arg);
        TypeInfo out = value.type;
        out.is_const = false;
        out.generic_value = value.type.is_unsigned ? (int64_t)constant->getZExtValue() : constant->getSExtValue();
        return out;
    }

    static bool generic_value_fits(const TypeInfo& value, const TypeInfo& target)
    {
        const __int128 v = value.is_unsigned ? (__int128)(uint64_t)*value.generic_value : (__int128)*value.generic_value;
        const unsigned bits = target.llvm_type->getIntegerBitWidth();
        const __int128 max = target.is_unsigned ? ((__int128)1 << bits) - 1 : ((__int128)1 << (bits - 1)) - 1;
        const __int128 min = target.is_unsigned ? 0 : -((__int128)1 << (bits - 1));
        return v >= min && v <= max;
    }

    TypeInfo resolve_value_param_type(const std::string& param, const TypeNode* node, const ModuleScope* ns)
    {
        ScopeGuard guard(*this, ns);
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
            error("Value parameter '" + param + "' must be an integer, bool or enum, not '" + type_display_name(type) + "'", *node);
        type.is_const = false;
        return type;
    }

    std::string coerce_generic_args(
        const std::string& name,
        const std::vector<std::string>& params,
        const std::vector<std::unique_ptr<TypeNode>>& value_types,
        const ModuleScope* ns,
        std::vector<TypeInfo>& args
    )
    {
        for (size_t i = 0; i < params.size() && i < args.size(); i++)
        {
            TypeInfo& arg = args[i];
            if (!value_types[i])
            {
                if (arg.generic_value)
                    return "'" + name + "' expects a type for " + params[i] + ", got the value " + generic_value_text(arg);
                continue;
            }

            TypeInfo param = resolve_value_param_type(params[i], value_types[i].get(), ns);
            const std::string param_type = type_node_text(value_types[i].get());
            const std::string param_text = param_type + " " + params[i];
            if (!arg.generic_value)
                return "'" + name + "' expects a value for " + param_text + ", got the type " + type_display_name(arg);

            const bool param_bool = param.llvm_type->isIntegerTy(1);
            const bool arg_bool = arg.llvm_type->isIntegerTy(1);
            bool matches = param_bool ? arg_bool : !param.enum_name.empty() ? arg.enum_name == param.enum_name
                                                                        : !arg_bool && arg.enum_name.empty();
            if (!matches)
            {
                TypeInfo arg_type = arg;
                arg_type.generic_value.reset();
                std::string arg_text = arg.enum_name.empty() ? type_display_name(arg_type) : strip_own_module(arg.enum_name);
                return "'" + name + "' expects " + param_text + ", got " + generic_value_text(arg) + " of type " + arg_text;
            }
            if (!param_bool && param.enum_name.empty() && !generic_value_fits(arg, param))
                return "'" + name + "' expects " + param_text + ", but " + generic_value_text(arg) + " does not fit in " + param_type;

            param.generic_value = arg.generic_value;
            arg = param;
        }
        return "";
    }

    std::string instantiate_generic_struct(
        const std::string& name,
        const std::vector<std::unique_ptr<TypeNode>>& arg_nodes,
        const SrcLoc& line
    )
    {
        std::string key;
        auto* found = find_symbol(m_generics.structs, name, &key);
        if (!found)
            error("Type '" + name + "' is not a generic struct", line);

        const StructDecl* decl = *found;
        if (arg_nodes.size() != decl->generic_params.size())
            error("Generic struct '" + name + "' expects " + std::to_string(decl->generic_params.size())
                + " generic argument(s), got " + std::to_string(arg_nodes.size()), line);

        std::vector<TypeInfo> type_args = resolve_generic_args(arg_nodes);
        if (std::string failure = coerce_generic_args(name, decl->generic_params, decl->generic_value_types, decl->ns, type_args);
            !failure.empty())
            error(failure, line);

        std::string instance_name = key + "<" + mangle_type_args(type_args) + ">";
        if (m_types.structs.find(instance_name) != m_types.structs.end())
            return instance_name;

        std::string failure;
        {
            ScopeGuard guard(*this, decl->ns);
            failure = check_generic_constraints(name, decl->generic_params, decl->generic_constraints, type_args);
        }
        if (!failure.empty())
            error(failure, line);

        auto saved_bindings = std::move(m_generics.type_bindings);
        m_generics.type_bindings = bind_type_params(decl->generic_params, type_args);

        register_struct(decl, instance_name);
        StructInfo& info = m_types.structs[instance_name];
        info.generic_decl = decl;
        info.generic_args = type_args;

        m_generics.type_bindings = std::move(saved_bindings);
        return instance_name;
    }

    std::string instantiate_generic_enum(
        const std::string& name,
        const std::vector<std::unique_ptr<TypeNode>>& arg_nodes,
        const SrcLoc& line
    )
    {
        std::string key;
        auto* found = find_symbol(m_generics.enums, name, &key);
        if (!found)
            error("Type '" + name + "' is not a generic enum", line);

        const EnumDecl* decl = *found;
        if (arg_nodes.size() != decl->generic_params.size())
            error("Generic enum '" + name + "' expects " + std::to_string(decl->generic_params.size())
                + " generic argument(s), got " + std::to_string(arg_nodes.size()), line);

        std::vector<TypeInfo> type_args = resolve_generic_args(arg_nodes);
        if (std::string failure = coerce_generic_args(name, decl->generic_params, decl->generic_value_types, decl->ns, type_args);
            !failure.empty())
            error(failure, line);

        std::string instance_name = key + "<" + mangle_type_args(type_args) + ">";
        if (m_types.enums.find(instance_name) != m_types.enums.end())
            return instance_name;

        std::string failure;
        {
            ScopeGuard guard(*this, decl->ns);
            failure = check_generic_constraints(name, decl->generic_params, decl->generic_constraints, type_args);
        }
        if (!failure.empty())
            error(failure, line);

        auto saved_bindings = std::move(m_generics.type_bindings);
        m_generics.type_bindings = bind_type_params(decl->generic_params, type_args);
        register_enum(decl, instance_name);
        m_generics.type_bindings = std::move(saved_bindings);

        EnumInfo& info = m_types.enums[instance_name];
        info.generic_decl = decl;
        info.generic_args = type_args;
        return instance_name;
    }

    std::string raw_type_name(const TypeInfo& type) const
    {
        if (type.generic_value)
            return generic_value_text(type);
        Type* t = type.llvm_type;
        if (t->isStructTy())
            return struct_name_for(t);
        if (t->isIntegerTy(1))
            return "bool";
        if (t->isPointerTy() && type.function_info)
        {
            const FunctionInfo& fn = *type.function_info;
            std::string out = raw_type_name(fn.return_type) + " (";
            for (size_t i = 0; i < fn.param_types.size(); i++)
                out += (i ? ", " : "") + raw_type_name(fn.param_types[i]);
            if (fn.is_var_arg)
                out += fn.param_types.empty() ? "..." : ", ...";
            return out + ")";
        }
        if (t->isPointerTy() && type.pointee_type)
        {
            std::string base = type.pointee_type->isIntegerTy(8) ? "char" : raw_type_name(TypeInfo(type.pointee_type, type.is_unsigned));
            size_t depth = std::max<size_t>(1, type.pointer_const.size());
            return (type.base_const ? "const " : "") + base + std::string(depth, '*');
        }
        if (t->isPointerTy())
            return "void*";
        if (t->isArrayTy())
        {
            TypeInfo element = type;
            element.llvm_type = t->getArrayElementType();
            element.is_const = false;
            return raw_type_name(element) + "[" + std::to_string(t->getArrayNumElements()) + "]";
        }
        return mangle_type_suffix(type);
    }

    static std::string operator_text(int op)
    {
        switch (op)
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
            default: return op < 256 ? std::string(1, (char)op) : "?";
        }
    }

    std::string type_node_text(const TypeNode* node) const
    {
        if (node->is_function_type)
            return "function type";
        if (node->name.empty())
            return "value";

        std::string text = (node->is_const ? "const " : "") + node->name;
        if (!node->generic_args.empty())
        {
            text += "<";
            for (size_t i = 0; i < node->generic_args.size(); i++)
                text += (i ? ", " : "") + type_node_text(node->generic_args[i].get());
            text += ">";
        }
        text += std::string(node->pointer_depth, '*');
        for (int dim : node->array_dimensions)
            text += dim == -1 ? "[]" : dim == -2 ? "[size]" : "[" + std::to_string(dim) + "]";
        return text;
    }

    bool matches_constraint_option(const TypeNode* option, const TypeInfo& arg)
    {
        bool plain_name = !option->is_function_type && option->pointer_depth == 0 &&
            option->array_dimensions.empty() && option->generic_args.empty();

        if (plain_name && !is_type_name(option->name))
        {
            Type* t = arg.llvm_type;
            bool integer = t->isIntegerTy() && !t->isIntegerTy(1);
            const std::string& group = option->name;

            if (group == "integer")
                return integer;
            if (group == "signed")
                return integer && !arg.is_unsigned;
            if (group == "unsigned")
                return integer && arg.is_unsigned;
            if (group == "float")
                return t->isFloatingPointTy();
            if (group == "numeric")
                return integer || t->isFloatingPointTy();
            if (group == "pointer")
                return t->isPointerTy();
            error("Unknown type or constraint '" + group + "' (constraint groups are integer, signed, "
                "unsigned, float, numeric and pointer)", *option);
        }

        return type_id_of(resolve_type(const_cast<TypeNode*>(option))) == type_id_of(arg);
    }

    std::string check_generic_constraints(
        const std::string& name,
        const std::vector<std::string>& params,
        const std::vector<GenericConstraint>& constraints,
        const std::vector<TypeInfo>& type_args
    )
    {
        auto saved_bindings = std::move(m_generics.type_bindings);
        m_generics.type_bindings = bind_type_params(params, type_args);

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
                satisfied = satisfied || matches_constraint_option(option.get(), type_args[i]);
                allowed += (allowed.empty() ? "" : " | ") + type_node_text(option.get());
            }

            if (!satisfied)
                failure = "'" + name + "' requires " + params[i] + ": " + allowed + ", but "
                    + params[i] + " = " + type_display_name(type_args[i]);
        }

        m_generics.type_bindings = std::move(saved_bindings);
        return failure;
    }

    struct InferredStructName
    {
        StructInit* init = nullptr;
        ~InferredStructName() { if (init) init->type_name.clear(); }
    };

    [[nodiscard]] InferredStructName infer_struct_init_type(StructInit* init, const TypeInfo* expected_type)
    {
        if (!init->type_name.empty())
            return {};
        if (!expected_type || !expected_type->llvm_type->isStructTy() || !find_struct_info(expected_type->llvm_type))
            error("Cannot tell which struct '{ ... }' is here; write its type, e.g. 'Foo{ ... }'", *init);
        init->type_name = struct_name_for(expected_type->llvm_type);
        return {init};
    }

    static bool is_anonymous_struct_init(ExprNode* node)
    {
        auto* init = dynamic_cast<StructInit*>(node);
        return init && init->type_name.empty();
    }

    static StructInit* as_array_literal(ExprNode* node, const TypeInfo* expected_type)
    {
        auto* init = dynamic_cast<StructInit*>(node);
        if (!init || !init->type_name.empty() || !init->type_args.empty())
            return nullptr;
        if (expected_type && !expected_type->llvm_type->isArrayTy())
            return nullptr;
        for (const FieldInit& field : init->fields)
            if (!field.name.empty())
                return nullptr;
        return init;
    }

    std::string resolve_struct_init_name(StructInit* init)
    {
        if (!init->type_args.empty())
            return instantiate_generic_struct(init->type_name, init->type_args, *init);

        auto binding_it = m_generics.type_bindings.find(init->type_name);
        if (binding_it != m_generics.type_bindings.end() && binding_it->second.llvm_type->isStructTy())
            return struct_name_for(binding_it->second.llvm_type);

        std::string key;
        if (find_symbol(m_types.structs, init->type_name, &key))
            return key;

        if (AliasDecl** alias = find_symbol(m_types.aliases, init->type_name))
        {
            ScopeGuard guard(*this, (*alias)->ns);
            TypeInfo aliased = resolve_type((*alias)->target.get());
            if (aliased.llvm_type->isStructTy())
                return struct_name_for(aliased.llvm_type);
        }

        return init->type_name;
    }

    bool unify_type_param(
        const TypeNode* param,
        TypeInfo arg,
        const std::vector<std::string>& type_params,
        std::unordered_map<std::string, TypeInfo>& inferred
    )
    {
        if (param->is_function_type || !param->array_dimensions.empty() || param->pointer_depth > 1)
            return true;

        if (param->pointer_depth == 1)
        {
            if (!arg.llvm_type->isPointerTy() || !arg.pointee_type)
                return true;
            arg = TypeInfo(arg.pointee_type, arg.is_unsigned);
        }

        if (!param->generic_args.empty() && has_symbol(m_generics.enums, param->name))
        {
            const EnumInfo* info = tagged_enum_of(arg.llvm_type);
            const EnumDecl** decl = find_symbol(m_generics.enums, param->name);
            if (!info || !info->generic_decl || *decl != info->generic_decl || info->generic_args.size() != param->generic_args.size())
                return true;

            for (size_t i = 0; i < param->generic_args.size(); i++)
                if (!unify_type_param(param->generic_args[i].get(), info->generic_args[i], type_params, inferred))
                    return false;
            return true;
        }

        if (!param->generic_args.empty())
        {
            const StructInfo* info = arg.llvm_type->isStructTy() ? find_struct_info(arg.llvm_type) : nullptr;
            const StructDecl** decl = info && info->generic_decl ? find_symbol(m_generics.structs, param->name) : nullptr;
            if (!decl || *decl != info->generic_decl || info->generic_args.size() != param->generic_args.size())
                return true;

            for (size_t i = 0; i < param->generic_args.size(); i++)
                if (!unify_type_param(param->generic_args[i].get(), info->generic_args[i], type_params, inferred))
                    return false;
            return true;
        }

        if (std::find(type_params.begin(), type_params.end(), param->name) == type_params.end())
            return true;

        arg.is_const = false;
        auto it = inferred.find(param->name);
        if (it == inferred.end())
        {
            inferred[param->name] = arg;
            return true;
        }

        if (it->second == arg)
            return true;
        if (it->second.generic_value || arg.generic_value)
            return false;

        Type* a = it->second.llvm_type;
        Type* b = arg.llvm_type;
        if ((a->isIntegerTy() || a->isFloatingPointTy()) && (b->isIntegerTy() || b->isFloatingPointTy()))
        {
            it->second = promote_to_common_type(it->second, arg);
            return true;
        }

        if (a->isPointerTy() && b->isPointerTy() && it->second.pointee_type == arg.pointee_type)
        {
            if (it->second.pointer_const.empty())
                it->second = arg;
            return true;
        }

        return false;
    }

    bool infer_type_arguments(
        const ProcDecl* proc,
        const std::vector<TypeInfo>& arg_types,
        int spread_index,
        std::vector<TypeInfo>& out_type_args
    )
    {
        std::unordered_map<std::string, TypeInfo> inferred;
        const bool has_pack = proc->has_variadic_param();
        size_t fixed_count = proc->params.size() - (has_pack ? 1 : 0);
        size_t positional = spread_index >= 0 ? (size_t)spread_index : arg_types.size();

        for (size_t i = 0; i < fixed_count && i < positional; i++)
            if (!unify_type_param(proc->params[i].type.get(), arg_types[i], proc->generic_params, inferred))
                return false;

        if (has_pack)
        {
            const TypeNode* elem_node = proc->params.back().type.get();
            if (spread_index >= 0)
            {
                const StructInfo* pack = find_pack_info(arg_types[spread_index]);
                if (!pack || !unify_type_param(elem_node, pack->pack_elem, proc->generic_params, inferred))
                    return false;
            }
            for (size_t i = fixed_count; i < positional; i++)
                if (!unify_type_param(elem_node, arg_types[i], proc->generic_params, inferred))
                    return false;
        }

        for (const auto& name : proc->generic_params)
        {
            auto it = inferred.find(name);
            if (it == inferred.end())
                return false;
            out_type_args.push_back(it->second);
        }
        return true;
    }

    FunctionInfo resolve_generic_signature(const ProcDecl* proc, const std::vector<TypeInfo>& type_args)
    {
        ScopeGuard guard(*this, proc->ns);
        auto saved_bindings = std::move(m_generics.type_bindings);
        m_generics.type_bindings = bind_type_params(proc->generic_params, type_args);

        FunctionInfo info;
        info.is_var_arg = proc->is_vararg;
        info.source_name = proc->name;
        info.ns = proc->ns;
        info.decl = proc;
        for (const auto& param : proc->params)
        {
            info.param_types.push_back(resolve_param_type(param));
            info.default_values.push_back(param.default_value.get());
        }
        info.return_type = resolve_return_type(proc->return_type.get());
        set_pack_info(info, proc);

        m_generics.type_bindings = std::move(saved_bindings);
        return info;
    }

    FunctionInfo instantiate_generic_proc(const ProcDecl* proc, const std::vector<TypeInfo>& type_args)
    {
        std::string arg_key = mangle_type_args(type_args);
        auto key = std::make_pair(proc, arg_key);

        auto it = m_generics.instances.find(key);
        if (it != m_generics.instances.end())
            return it->second;

        FunctionInfo info = resolve_generic_signature(proc, type_args);

        std::vector<Type*> param_llvm_types;
        for (const auto& p : info.param_types)
            param_llvm_types.push_back(p.llvm_type);

        auto* func_type = FunctionType::get(info.return_type.llvm_type, param_llvm_types, proc->is_vararg);
        std::string symbol_name = mangle_overload_name(qualify_name(proc->ns, proc->name) + "<" + arg_key + ">", info.param_types);
        info.function = Function::Create(func_type, Function::InternalLinkage, symbol_name, m_module.get());
        apply_proc_attributes(info.function, proc, info.return_type.llvm_type);

        unsigned idx = 0;
        for (auto& arg : info.function->args())
            arg.setName(proc->params[idx++].name);

        m_generics.instances.emplace(key, info);
        m_generics.pending_instances.push_back({proc, type_args, info});
        return info;
    }

    FunctionInfo instantiate_generic_function_value(Identifier* id, const TypeInfo* expected_type)
    {
        auto* generic_set = find_symbol(m_generics.procs, id->name);
        if (!generic_set)
            error("'" + id->name + "' is not a generic function", *id);
        const std::vector<const ProcDecl*> templates = *generic_set;

        const std::vector<TypeInfo> explicit_args = resolve_generic_args(id->generic_args);
        std::vector<TypeInfo> type_args;

        const ProcDecl* chosen = nullptr;
        for (const ProcDecl* tmpl : templates)
        {
            if (tmpl->generic_params.size() != explicit_args.size())
                continue;
            std::vector<TypeInfo> coerced = explicit_args;
            if (!coerce_generic_args(id->name, tmpl->generic_params, tmpl->generic_value_types, tmpl->ns, coerced).empty())
                continue;

            if (expected_type && expected_type->function_info &&
                !signatures_conflict(resolve_generic_signature(tmpl, coerced).param_types,
                                    expected_type->function_info->param_types))
                continue;

            if (chosen)
                error("'" + id->name + "' is overloaded; an explicit target type is needed to select "
                    "which overload to use as a value", *id);
            chosen = tmpl;
            type_args = std::move(coerced);
        }

        if (!chosen)
            error("No overload of generic function '" + id->name + "' matches the given type arguments", *id);

        std::string failure;
        {
            ScopeGuard guard(*this, chosen->ns);
            failure = check_generic_constraints(id->name, chosen->generic_params, chosen->generic_constraints, type_args);
        }
        if (!failure.empty())
            error(failure, *id);

        return instantiate_generic_proc(chosen, type_args);
    }

    void define_generic_instance_bodies(void)
    {
        while (!m_generics.pending_instances.empty())
        {
            PendingInstance inst = std::move(m_generics.pending_instances.back());
            m_generics.pending_instances.pop_back();

            m_generics.type_bindings = bind_type_params(inst.decl->generic_params, inst.type_args);
            try
            {
                define_function_body(inst.decl, inst.info);
            }
            catch (diag::Error& e)
            {
                std::string args;
                for (size_t i = 0; i < inst.type_args.size(); i++)
                    args += (i ? ", " : "") + type_display_name(inst.type_args[i]);
                e.with_note("while instantiating '" + inst.decl->name + "<" + args + ">'");
                throw;
            }
            m_generics.type_bindings.clear();
        }
    }

    void define_function_body(const ProcDecl* proc, const FunctionInfo& func_info)
    {
        ScopeGuard guard(*this, proc->ns);
        m_fn = {};
        m_fn.decl = proc;
        m_fn.scopes.push_back(Scope{ -1, 0 });
        auto* entry = BasicBlock::Create(m_context, "entry", func_info.function);
        m_builder.SetInsertPoint(entry);
        
        unsigned idx = 0;
        for (auto& arg : func_info.function->args())
        {
            const Parameter &param = proc->params[idx];
            TypeInfo param_type = func_info.param_types[idx++];
            std::string name = arg.getName().str() + ".0";
            auto* alloca = m_builder.CreateAlloca(param_type.llvm_type, nullptr, name);
            m_builder.CreateStore(&arg, alloca);
            m_fn.locals[name] = Variable(param_type, alloca, is_top_level_const(param.type.get()));
            m_fn.locals[name].decl = param.loc;
        }
        
        generate_hosting_allocs(proc->body.get());

        m_fn.current_scope = 0;
        m_fn.scope_count = 0;
        generate_block(proc->body.get(), func_info.return_type);
        
        if (!m_builder.GetInsertBlock()->hasTerminator())
        {
            if (func_info.return_type.llvm_type->isVoidTy())
                m_builder.CreateRetVoid();
            else
                throw make_error("Function '" + proc->name + "' must return a value", *proc)
                    .with_label("returns '" + type_display_name(func_info.return_type) + "'")
                    .with_help("add a 'return' at the end of '" + proc->name + "', or make it return 'void'");
        }
    }

    bool is_local_variable(const std::string& name)
    {
        return !m_fn.scopes.empty() && is_variable_accessible_in_current_scope(name);
    }

    bool is_variable_accessible_in_current_scope(const std::string& name)
    {
        int32_t scope_idx = m_fn.current_scope;
        while (scope_idx >= 0)
        {
            Scope& scope = m_fn.scopes[scope_idx];
            if (m_fn.locals.find(name + '.' + std::to_string(scope.id)) != m_fn.locals.end())
                return true;
            scope_idx = scope.parent;
        }
        return false;
    }

    bool has_inferred_dimension(TypeNode* node)
    {
        for (int dim : node->array_dimensions)
            if (dim == -1)
                return true;
        return false;
    }

    TypeInfo resolve_type_with_inferred_size(TypeNode* node, size_t inferred_size)
    {
        if (node->array_dimensions.size() != 1)
            error("Array size inference only supports a single dimension", *node);

        if (node->array_dimensions[0] != -1)
            error("Array size inference requested but dimension is not inferred", *node);

        if (node->is_function_type)
        {
            TypeInfo return_type = resolve_return_type(node->return_type.get());

            FunctionInfo func_info;
            func_info.is_var_arg = false;
            func_info.function = nullptr;
            func_info.return_type = return_type;

            std::vector<Type*> param_llvm_types;
            for (const auto& param_type : node->param_types)
            {
                TypeInfo param_info = adjust_param_type(resolve_type(param_type.get()));
                func_info.param_types.push_back(param_info);
                param_llvm_types.push_back(param_info.llvm_type);
            }

            auto* func_type = FunctionType::get(return_type.llvm_type, param_llvm_types, false);
            Type* array_type = ArrayType::get(m_builder.getPtrTy(), inferred_size);
            return TypeInfo(array_type, false, node->is_const, func_type, std::make_shared<FunctionInfo>(func_info));
        }

        TypeInfo base_type = resolve_simple_type(node);
        Type* array_type = ArrayType::get(base_type.llvm_type, inferred_size);
        return TypeInfo(array_type, base_type.is_unsigned, false, base_type.pointee_type, nullptr, base_type.pointer_const);
    }

    TypeInfo infer_expr_type(ExprNode* expr, bool storage = false)
    {
        Function* func = m_builder.GetInsertBlock()->getParent();
        auto saved_ip = m_builder.saveIP();
        size_t block_count = func->size();

        BasicBlock* scratch = BasicBlock::Create(m_context, "infer", func);
        m_builder.SetInsertPoint(scratch);
        TypeInfo type = storage ? evaluate_l_value(expr).type : evaluate_r_value(expr).type;
        m_builder.restoreIP(saved_ip);

        std::vector<BasicBlock*> generated;
        auto it = func->begin();
        std::advance(it, block_count);
        for (; it != func->end(); ++it)
            generated.push_back(&*it);

        for (BasicBlock* bb : generated)
            bb->dropAllReferences();
        for (BasicBlock* bb : generated)
            bb->eraseFromParent();

        return type;
    }

    TypeInfo infer_expr_type_anywhere(ExprNode* expr, bool storage)
    {
        if (m_builder.GetInsertBlock() && m_builder.GetInsertBlock()->getParent())
            return infer_expr_type(expr, storage);

        auto saved_ip = m_builder.saveIP();
        Function* temp = Function::Create(FunctionType::get(m_builder.getVoidTy(), false),
            Function::InternalLinkage, "__floof.infer", m_module.get());
        m_builder.SetInsertPoint(BasicBlock::Create(m_context, "entry", temp));
        FunctionState saved_fn = std::move(m_fn);
        m_fn = {};
        m_fn.scopes.push_back(Scope{ -1, 0 });
        auto restore = [&]() {
            m_fn = std::move(saved_fn);
            temp->eraseFromParent();
            m_builder.restoreIP(saved_ip);
        };
        TypeInfo type;
        try
        {
            type = infer_expr_type(expr, storage);
        }
        catch (...)
        {
            restore();
            throw;
        }
        restore();
        return type;
    }

    TypedValue sizeof_value(SizeofExpr* expr)
    {
        TypeInfo type;
        if (expr->type && (!expr->operand || (!is_value_name(expr->type->name) && is_type_name(expr->type->name))))
            type = resolve_type(expr->type.get());
        else
            type = infer_expr_type_anywhere(expr->operand.get(), is_l_value_node(expr->operand.get()));
        if (type.llvm_type->isVoidTy())
            error("sizeof of a value with no type", *expr);
        uint64_t size = m_module->getDataLayout().getTypeAllocSize(type.llvm_type);
        return TypedValue(m_builder.getInt64(size), TypeInfo(m_builder.getInt64Ty(), true));
    }

    void generate_var_decl_hosing_alloc(VarDecl *decl)
    {
        if (is_variable_accessible_in_current_scope(decl->name))
        {
            auto e = make_error("'" + decl->name + "' is already declared in this scope", *decl).with_label("redeclared here");
            auto prev = m_fn.locals.find(decl->name + '.' + std::to_string(m_fn.current_scope));
            if (prev != m_fn.locals.end() && prev->second.decl.line > 0)
                e.with_note("previous declaration is here", prev->second.decl);
            throw e.with_help("pick a different name, or assign to the existing variable without the type");
        }

        TypeInfo type;
        
        if (decl->type && has_inferred_dimension(decl->type.get()))
        {
            auto* arr_init = as_array_literal(decl->init.get(), nullptr);
            if (!arr_init)
                error("Array size can only be inferred from an array literal initializer", *decl);

            type = resolve_type_with_inferred_size(decl->type.get(), arr_init->fields.size());
        }
        else if (decl->type)
        {
            type = resolve_type(decl->type.get());
        }
        else
            error("Variable '" + decl->name + "' must have a type", *decl);

        std::string scoped_name = decl->name + '.' + std::to_string(m_fn.current_scope);
        auto* alloca = m_builder.CreateAlloca(type.llvm_type, nullptr, scoped_name);
        m_fn.locals[scoped_name] = Variable(type, alloca, is_top_level_const(decl->type.get()));
        m_fn.locals[scoped_name].decl = *decl;
    }

    void generate_hosting_allocs(BlockStmt* block)
    {
        ScopeGuard guard(*this, nullptr);
        uint32_t scope_id = m_fn.current_scope;
        for (const auto& stmt : block->statements)
        {
            if (auto* decl = dynamic_cast<VarDecl*>(stmt.get()))
                generate_var_decl_hosing_alloc(decl);
            else if (auto* s = dynamic_cast<IfStmt*>(stmt.get()))
            {
                m_fn.scopes.push_back(Scope{ (int32_t)scope_id, ++m_fn.scope_count });
                m_fn.current_scope = m_fn.scope_count;
                generate_hosting_allocs(s->then_branch.get());
                if (s->else_branch)
                {
                    m_fn.scopes.push_back(Scope{ (int32_t)scope_id, ++m_fn.scope_count });
                    m_fn.current_scope = m_fn.scope_count;
                    generate_hosting_allocs(s->else_branch.get());
                }
                m_fn.current_scope = scope_id;
            }
            else if (auto* s = dynamic_cast<WhileStmt*>(stmt.get()))
            {
                m_fn.scopes.push_back(Scope{ (int32_t)scope_id, ++m_fn.scope_count });
                m_fn.current_scope = m_fn.scope_count;
                generate_hosting_allocs(s->then_branch.get());
                m_fn.current_scope = scope_id;
            }
            else if (auto* s = dynamic_cast<DoWhileStmt*>(stmt.get()))
            {
                m_fn.scopes.push_back(Scope{ (int32_t)scope_id, ++m_fn.scope_count });
                m_fn.current_scope = m_fn.scope_count;
                generate_hosting_allocs(s->then_branch.get());
                m_fn.current_scope = scope_id;
            }
            else if (auto* s = dynamic_cast<ForStmt*>(stmt.get()))
            {
                m_fn.scopes.push_back(Scope{ (int32_t)scope_id, ++m_fn.scope_count });
                m_fn.current_scope = m_fn.scope_count;
                if (s->init_decl)
                    generate_var_decl_hosing_alloc(s->init_decl.get());
                generate_hosting_allocs(s->body.get());
                m_fn.current_scope = scope_id;
            }
            else if (auto* s = dynamic_cast<MatchStmt*>(stmt.get()))
            {
                for (auto &c : s->cases)
                {
                    m_fn.scopes.push_back(Scope{ (int32_t)scope_id, ++m_fn.scope_count });
                    m_fn.current_scope = m_fn.scope_count;
                    generate_hosting_allocs(c->body.get());
                }
                m_fn.current_scope = scope_id;
            }
        }
    }
    
    void generate_block(BlockStmt* block, const TypeInfo& return_type)
    {
        ScopeGuard guard(*this, nullptr);
        uint32_t scope_id = m_fn.current_scope;
        for (const auto& stmt : block->statements)
        {
            if (m_builder.GetInsertBlock()->hasTerminator())
                break;

            if (auto* s = dynamic_cast<VarDecl*>(stmt.get()))
                generate_var_decl(s);
            else if (auto* s = dynamic_cast<ExprStmt*>(stmt.get()))
                generate_expr_stmt(s);
            else if (auto* s = dynamic_cast<ReturnStmt*>(stmt.get()))
                generate_return(s, return_type);
            else if (auto* s = dynamic_cast<StaticAssertStmt*>(stmt.get()))
                check_static_assert(s);
            else if (auto* s = dynamic_cast<IfStmt*>(stmt.get()))
            {
                m_fn.current_scope = ++m_fn.scope_count;
                generate_if(s, return_type);
                m_fn.current_scope = scope_id;
            }
            else if (auto* s = dynamic_cast<WhileStmt*>(stmt.get()))
            {
                m_fn.current_scope = ++m_fn.scope_count;
                generate_while(s, return_type);
                m_fn.current_scope = scope_id;
            }
            else if (auto* s = dynamic_cast<DoWhileStmt*>(stmt.get()))
            {
                m_fn.current_scope = ++m_fn.scope_count;
                generate_do_while(s, return_type);
                m_fn.current_scope = scope_id;
            }
            else if (auto* s = dynamic_cast<ForStmt*>(stmt.get()))
            {
                m_fn.current_scope = ++m_fn.scope_count;
                generate_for(s, return_type);
                m_fn.current_scope = scope_id;
            }
            else if (auto* s = dynamic_cast<BreakStmt*>(stmt.get()))
                generate_break(s);
            else if (auto* s = dynamic_cast<ContinueStmt*>(stmt.get()))
                generate_continue(s);
            else if (auto* s = dynamic_cast<FreeStmt*>(stmt.get()))
                generate_free(s);
            else if (auto* s = dynamic_cast<MatchStmt*>(stmt.get()))
            {
                generate_match(s, return_type);
                m_fn.current_scope = scope_id;
            }
        }
    }

    void generate_var_decl(VarDecl* decl)
    {
        std::string scoped_name = decl->name + '.' + std::to_string(m_fn.current_scope);
        Variable& variable = m_fn.locals[scoped_name];
        
        if (!decl->init)
        {
            if (variable.type.llvm_type->isStructTy())
            {
                const StructInfo* info = find_struct_info(variable.type.llvm_type);
                if (info)
                {
                    StructInit empty_init;
                    empty_init.type_name = struct_name_for(variable.type.llvm_type);
                    static_cast<SrcLoc&>(empty_init) = *decl;
                    initialize_struct_in_place(variable.storage, variable.type, &empty_init);
                }
            }
            return;
        }
        
        if (variable.type.llvm_type->isArrayTy())
            if (auto* arr_init = as_array_literal(decl->init.get(), &variable.type))
            {
                initialize_array_in_place(variable.storage, variable.type, arr_init);
                return;
            }
        
        if (auto* struct_init = dynamic_cast<StructInit*>(decl->init.get()))
            if (variable.type.llvm_type->isStructTy())
            {
                initialize_struct_in_place(variable.storage, variable.type, struct_init);
                return;
            }
        
        TypedValue init_value = evaluate_r_value(decl->init.get(), &variable.type);
        try
        {
            init_value = convert(init_value, variable.type, *decl->init);
        }
        catch (diag::Error& e)
        {
            if (decl->type)
                e.with_note("'" + decl->name + "' is declared as '" + type_display_name(variable.type) + "'", *decl->type);
            throw;
        }
        m_builder.CreateStore(init_value.value, variable.storage, variable.type.is_volatile);
    }

    void initialize_array_in_place(Value* array_ptr, const TypeInfo& array_type_info, StructInit* init)
    {
        auto* array_type = cast<ArrayType>(array_type_info.llvm_type);
        size_t array_size = array_type->getNumElements();
        Type* elem_llvm_type = array_type->getElementType();
        
        TypeInfo element_type(elem_llvm_type, array_type_info.is_unsigned);
        
        if (elem_llvm_type->isArrayTy())
        {
            element_type.pointee_type = array_type_info.pointee_type;
            element_type.function_info = array_type_info.function_info;
        }
        else if (array_type_info.function_info)
        {
            element_type.pointee_type = array_type_info.pointee_type;
            element_type.function_info = array_type_info.function_info;
        }
        
        if (init->fields.size() < array_size) {
            uint64_t array_bytes = m_module->getDataLayout().getTypeAllocSize(array_type);
            m_builder.CreateMemSet(
                array_ptr,
                m_builder.getInt8(0),
                array_bytes,
                MaybeAlign()
            );
            
            for (size_t i = 0; i < init->fields.size(); i++)
            {
                TypedValue elem_value = evaluate_r_value(init->fields[i].value.get(), &element_type);
                elem_value = convert(elem_value, element_type, *init->fields[i].value);
                
                auto* elem_ptr = m_builder.CreateInBoundsGEP(
                    array_type, array_ptr,
                    {m_builder.getInt64(0), m_builder.getInt64(i)}
                );
                m_builder.CreateStore(elem_value.value, elem_ptr);
            }
        } else {
            for (size_t i = 0; i < array_size; i++)
            {
                Value* elem_value = (i < init->fields.size())
                    ? cast_if_needed(evaluate_r_value(init->fields[i].value.get(), &element_type), element_type, *init->fields[i].value).value
                    : create_zero_value(element_type.llvm_type);
                
                auto* elem_ptr = m_builder.CreateInBoundsGEP(
                    array_type, array_ptr,
                    {m_builder.getInt64(0), m_builder.getInt64(i)}
                );
                m_builder.CreateStore(elem_value, elem_ptr);
            }
        }
    }

    void initialize_struct_in_place(Value* struct_ptr, const TypeInfo& struct_type_info, StructInit* init)
    {
        auto inferred = infer_struct_init_type(init, &struct_type_info);
        std::string struct_name = resolve_struct_init_name(init);
        auto it = m_types.structs.find(struct_name);
        if (it == m_types.structs.end())
            error("Unknown struct: " + struct_name, *init);

        const StructInfo& info = it->second;

        if (info.type != struct_type_info.llvm_type)
            error("Cannot initialize variable of type '" + struct_name_for(struct_type_info.llvm_type) +
                  "' with an initializer of type '" + struct_name + "'", *init);

        if (init->fields.size() > info.field_indices.size())
            error("Too many fields in struct initializer", *init);

        std::vector<bool> field_set(info.type->getNumElements(), false);

        for (unsigned i = 0; i < init->fields.size(); i++)
        {
            const FieldInit& fi = init->fields[i];
            unsigned field_idx = resolve_field_index(info, fi, i, *init);
            const TypeInfo* field_type = find_field_type_at_index(info, field_idx);
            if (!field_type)
                error("Field type not found", *init);

            TypedValue field_value = evaluate_r_value(fi.value.get(), field_type);
            field_value = convert(field_value, *field_type, *fi.value);

            auto* field_ptr = m_builder.CreateStructGEP(info.type, struct_ptr, field_idx);
            m_builder.CreateStore(field_value.value, field_ptr);
            field_set[field_idx] = true;
        }

        for (const auto& [name, idx] : info.field_indices)
        {
            if (field_set[idx])
                continue;

            const TypeInfo* field_type = find_field_type_at_index(info, idx);
            auto* field_ptr = m_builder.CreateStructGEP(info.type, struct_ptr, idx);

            ExprNode* default_expr = nullptr;
            auto def_it = info.field_defaults.find(name);
            if (def_it != info.field_defaults.end())
                default_expr = def_it->second;

            if (default_expr)
            {
                TypedValue def_value;
                {
                    ScopeGuard guard(*this, info.ns);
                    def_value = evaluate_r_value(default_expr, field_type);
                }
                def_value = convert(def_value, *field_type, 0);
                m_builder.CreateStore(def_value.value, field_ptr);
            }
            else
                m_builder.CreateStore(create_zero_value(field_type->llvm_type), field_ptr);
        }
    }

    FunctionCallee get_c_runtime_function(const char* name, Type* return_type, ArrayRef<Type*> param_types)
    {
        return m_module->getOrInsertFunction(name, FunctionType::get(return_type, param_types, false));
    }

    TypeInfo pointer_to_type(TypeNode* node)
    {
        node->pointer_depth++;
        node->pointer_const.push_back(false);
        TypeInfo type = resolve_type(node);
        node->pointer_depth--;
        node->pointer_const.pop_back();
        return type;
    }

    TypedValue evaluate_new(NewExpr* expr)
    {
        if (expr->type->is_function_type)
            error("'new' cannot allocate a function type", *expr);

        TypeInfo elem_type = resolve_type(expr->type.get());
        if (elem_type.llvm_type->isVoidTy())
            error("'new' cannot allocate void", *expr);

        TypeInfo ptr_type = pointer_to_type(expr->type.get());
        uint64_t elem_size = m_module->getDataLayout().getTypeAllocSize(elem_type.llvm_type);

        Value* count = nullptr;
        Value* bytes = m_builder.getInt64(elem_size);
        if (expr->count)
        {
            TypedValue count_value = evaluate_r_value(expr->count.get());
            if (!count_value.type.llvm_type->isIntegerTy())
                error("Array size in 'new' must be an integer", *expr->count);
            count = m_builder.CreateIntCast(count_value.value, m_builder.getInt64Ty(), !count_value.type.is_unsigned);
            bytes = m_builder.CreateMul(count, bytes);
        }

        FunctionCallee malloc = get_c_runtime_function("malloc", m_builder.getPtrTy(), {m_builder.getInt64Ty()});
        Value* memory = m_builder.CreateCall(malloc, {bytes});
        m_builder.CreateMemSet(memory, m_builder.getInt8(0), bytes, MaybeAlign());

        const StructInfo* info = elem_type.llvm_type->isStructTy() ? find_struct_info(elem_type.llvm_type) : nullptr;
        bool has_defaults = info && std::any_of(info->field_defaults.begin(), info->field_defaults.end(),
            [](const auto& entry) { return entry.second != nullptr; });
        if (!has_defaults)
            return TypedValue(memory, ptr_type);

        StructInit empty_init;
        empty_init.type_name = struct_name_for(elem_type.llvm_type);
        static_cast<SrcLoc&>(empty_init) = *expr;

        if (!count)
        {
            initialize_struct_in_place(memory, elem_type, &empty_init);
            return TypedValue(memory, ptr_type);
        }

        Function* func = m_builder.GetInsertBlock()->getParent();
        BasicBlock* entry_bb = m_builder.GetInsertBlock();
        BasicBlock* cond_bb = BasicBlock::Create(m_context, "new.cond", func);
        BasicBlock* body_bb = BasicBlock::Create(m_context, "new.body", func);
        BasicBlock* end_bb = BasicBlock::Create(m_context, "new.end", func);

        m_builder.CreateBr(cond_bb);
        m_builder.SetInsertPoint(cond_bb);
        PHINode* index = m_builder.CreatePHI(m_builder.getInt64Ty(), 2, "new.i");
        index->addIncoming(m_builder.getInt64(0), entry_bb);
        m_builder.CreateCondBr(m_builder.CreateICmpULT(index, count), body_bb, end_bb);

        m_builder.SetInsertPoint(body_bb);
        Value* elem_ptr = m_builder.CreateInBoundsGEP(elem_type.llvm_type, memory, index);
        initialize_struct_in_place(elem_ptr, elem_type, &empty_init);
        index->addIncoming(m_builder.CreateAdd(index, m_builder.getInt64(1)), m_builder.GetInsertBlock());
        m_builder.CreateBr(cond_bb);

        m_builder.SetInsertPoint(end_bb);
        return TypedValue(memory, ptr_type);
    }

    void generate_free(FreeStmt* stmt)
    {
        TypedValue value = evaluate_r_value(stmt->value.get());
        if (!value.type.llvm_type->isPointerTy())
            error("'free' expects a pointer", *stmt);

        FunctionCallee free = get_c_runtime_function("free", m_builder.getVoidTy(), {m_builder.getPtrTy()});
        m_builder.CreateCall(free, {value.value});
    }

    void generate_expr_stmt(ExprStmt* stmt)
    {
        TypedValue result = evaluate_r_value(stmt->expr.get());

        if (auto* call = dyn_cast_or_null<CallInst>(result.value))
            if (call->doesNotReturn() && !m_builder.GetInsertBlock()->hasTerminator())
                m_builder.CreateUnreachable();
    }

    void generate_return(ReturnStmt* stmt, const TypeInfo& return_type)
    {
        if (stmt->value)
        {
            TypedValue ret_value = evaluate_r_value(stmt->value.get(), &return_type);
            try
            {
                ret_value = convert(ret_value, return_type, *stmt->value);
            }
            catch (diag::Error& e)
            {
                if (m_fn.decl)
                    e.with_note("'" + m_fn.decl->name + "' returns '" + type_display_name(return_type) + "'",
                                m_fn.decl->return_type ? SrcLoc(*m_fn.decl->return_type) : SrcLoc(*m_fn.decl));
                throw;
            }
            m_builder.CreateRet(ret_value.value);
        }
        else
        {
            m_builder.CreateRetVoid();
        }
    }

    void generate_if(IfStmt* stmt, const TypeInfo& return_type)
    {
        allow_condition_patterns(stmt->condition.get());
        TypedValue condition = evaluate_r_value(stmt->condition.get());
        condition = ensure_boolean_type(condition, *stmt->condition);
        
        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* then_bb = BasicBlock::Create(m_context, "if.then", function);
        auto* else_bb = stmt->else_branch ? BasicBlock::Create(m_context, "if.else", function) : nullptr;
        auto* merge_bb = BasicBlock::Create(m_context, "if.end", function);
        
        m_builder.CreateCondBr(condition.value, then_bb, else_bb ? else_bb : merge_bb);
        
        m_builder.SetInsertPoint(then_bb);
        generate_block(stmt->then_branch.get(), return_type);
        if (!m_builder.GetInsertBlock()->hasTerminator())
            m_builder.CreateBr(merge_bb);
        
        if (else_bb)
        {
            m_builder.SetInsertPoint(else_bb);
            m_fn.current_scope = ++m_fn.scope_count;
            generate_block(stmt->else_branch.get(), return_type);
            if (!m_builder.GetInsertBlock()->hasTerminator())
                m_builder.CreateBr(merge_bb);
        }
        
        m_builder.SetInsertPoint(merge_bb);
    }

    void generate_while(WhileStmt* stmt, const TypeInfo& return_type)
    {
        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* cond_bb = BasicBlock::Create(m_context, "while.cond", function);
        auto* body_bb = BasicBlock::Create(m_context, "while.body", function);
        auto* end_bb = BasicBlock::Create(m_context, "while.end", function);
        
        LoopContext loop_ctx = push_loop(cond_bb, end_bb);
        
        m_builder.CreateBr(cond_bb);
        
        m_builder.SetInsertPoint(cond_bb);
        allow_condition_patterns(stmt->condition.get());
        TypedValue condition = evaluate_r_value(stmt->condition.get());
        condition = ensure_boolean_type(condition, *stmt->condition);
        m_builder.CreateCondBr(condition.value, body_bb, end_bb);
        
        m_builder.SetInsertPoint(body_bb);
        generate_block(stmt->then_branch.get(), return_type);
        if (!m_builder.GetInsertBlock()->hasTerminator())
            m_builder.CreateBr(cond_bb);
        
        pop_loop(loop_ctx);
        m_builder.SetInsertPoint(end_bb);
    }

    void generate_do_while(DoWhileStmt* stmt, const TypeInfo& return_type)
    {
        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* body_bb = BasicBlock::Create(m_context, "dowhile.body", function);
        auto* cond_bb = BasicBlock::Create(m_context, "dowhile.cond", function);
        auto* end_bb  = BasicBlock::Create(m_context, "dowhile.end",  function);

        LoopContext loop_ctx = push_loop(cond_bb, end_bb);

        m_builder.CreateBr(body_bb);

        m_builder.SetInsertPoint(body_bb);
        generate_block(stmt->then_branch.get(), return_type);
        if (!m_builder.GetInsertBlock()->hasTerminator())
            m_builder.CreateBr(cond_bb);

        m_builder.SetInsertPoint(cond_bb);
        TypedValue condition = evaluate_r_value(stmt->condition.get());
        condition = ensure_boolean_type(condition, *stmt->condition);
        m_builder.CreateCondBr(condition.value, body_bb, end_bb);

        pop_loop(loop_ctx);
        m_builder.SetInsertPoint(end_bb);
    }

    void generate_for(ForStmt* stmt, const TypeInfo& return_type)
    {
        auto* function = m_builder.GetInsertBlock()->getParent();

        if (stmt->init_decl)
        {
            Variable variable = m_fn.locals[stmt->init_decl->name + '.' + std::to_string(m_fn.current_scope)];
            if (stmt->init_decl->init)
            {
                TypedValue init_value = evaluate_r_value(stmt->init_decl->init.get(), &variable.type);
                init_value = convert(init_value, variable.type, *stmt->init_decl->init);
                m_builder.CreateStore(init_value.value, variable.storage);
            }
        }
        else if (stmt->init_expr)
            evaluate_r_value(stmt->init_expr.get());

        auto* cond_bb = BasicBlock::Create(m_context, "for.cond", function);
        auto* body_bb = BasicBlock::Create(m_context, "for.body", function);
        auto* inc_bb  = BasicBlock::Create(m_context, "for.inc",  function);
        auto* end_bb  = BasicBlock::Create(m_context, "for.end",  function);

        LoopContext loop_ctx = push_loop(inc_bb, end_bb);
        m_builder.CreateBr(cond_bb);

        m_builder.SetInsertPoint(cond_bb);
        if (stmt->condition)
        {
            allow_condition_patterns(stmt->condition.get());
            TypedValue condition = evaluate_r_value(stmt->condition.get());
            condition = ensure_boolean_type(condition, *stmt->condition);
            m_builder.CreateCondBr(condition.value, body_bb, end_bb);
        }
        else
            m_builder.CreateBr(body_bb);

        m_builder.SetInsertPoint(body_bb);
        generate_block(stmt->body.get(), return_type);
        if (!m_builder.GetInsertBlock()->hasTerminator())
            m_builder.CreateBr(inc_bb);

        m_builder.SetInsertPoint(inc_bb);
        if (stmt->increment)
            evaluate_r_value(stmt->increment.get());
        m_builder.CreateBr(cond_bb);

        pop_loop(loop_ctx);
        m_builder.SetInsertPoint(end_bb);
    }

    void allow_condition_patterns(ExprNode* cond)
    {
        auto* b = dynamic_cast<BinaryExpr*>(cond);
        if (!b)
            return;
        if (b->op == TokenType_AndAnd)
        {
            allow_condition_patterns(b->left.get());
            allow_condition_patterns(b->right.get());
        }
        else if (b->op == TokenType_Is)
            m_fn.condition_patterns.insert(b);
    }

    void generate_break(BreakStmt* stmt)
    {
        if (!m_fn.loop.break_target)
            error("'break' outside of a loop", *stmt, "'break' can only be used inside 'while', 'do' or 'for'");
        
        m_builder.CreateBr(m_fn.loop.break_target);
        create_unreachable_block();
    }

    void generate_continue(ContinueStmt* stmt)
    {
        if (!m_fn.loop.continue_target)
            error("'continue' outside of a loop", *stmt, "'continue' can only be used inside 'while', 'do' or 'for'");
        
        m_builder.CreateBr(m_fn.loop.continue_target);
        create_unreachable_block();
    }

    void generate_match(MatchStmt* stmt, const TypeInfo& return_type)
    {
        TypedValue match_value = evaluate_r_value(stmt->value.get());

        EnumInfo* tagged = tagged_enum_of(match_value.type.llvm_type);
        const bool in_place = !tagged && (tagged = tagged_enum_behind(match_value.type));
        Value* payload = nullptr;
        if (tagged)
        {
            Value* slot = in_place ? match_value.value : spill_to_temporary(match_value.value, tagged->tagged_type);
            payload = m_builder.CreateStructGEP(tagged->tagged_type, slot, tagged->payload_index);
            match_value = TypedValue(
                m_builder.CreateLoad(tagged->base_type.llvm_type, m_builder.CreateStructGEP(tagged->tagged_type, slot, tagged->tag_index)),
                tagged->base_type);
        }
        std::set<std::string> handled;
        std::set<int64_t> handled_constants;
        
        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* end_bb = BasicBlock::Create(m_context, "match.end", function);
        
        if (stmt->cases.empty())
        {
            m_builder.CreateBr(end_bb);
            m_builder.SetInsertPoint(end_bb);
            return;
        }
        
        BasicBlock* else_bb = nullptr;
        
        for (const auto& case_stmt : stmt->cases)
        {
            if (case_stmt->is_else)
            {
                else_bb = BasicBlock::Create(m_context, "match.else", function);
                break;
            }
        }
        
        if (stmt->cases[0]->is_else)
            m_builder.CreateBr(else_bb);
        
        BasicBlock* next_case_bb = nullptr;
        
        for (size_t i = 0; i < stmt->cases.size(); i++)
        {
            const auto& case_stmt = stmt->cases[i];
            
            m_fn.current_scope = ++m_fn.scope_count;
            
            if (case_stmt->is_else)
            {
                m_builder.SetInsertPoint(else_bb);
                generate_block(case_stmt->body.get(), return_type);
                if (!m_builder.GetInsertBlock()->hasTerminator())
                    m_builder.CreateBr(end_bb);
                continue;
            }
            
            if (i > 0 && next_case_bb && next_case_bb != else_bb && next_case_bb != end_bb)
                m_builder.SetInsertPoint(next_case_bb);
            
            auto* case_bb = BasicBlock::Create(m_context, "match.case", function);
            next_case_bb = (i + 1 < stmt->cases.size() && !stmt->cases[i+1]->is_else)
                ? BasicBlock::Create(m_context, "match.next", function)
                : (else_bb ? else_bb : end_bb);
            
            const EnumVariant* variant = nullptr;
            Value* cond = nullptr;
            for (const auto& value_node : case_stmt->values)
            {
                TypedValue case_value;
                if (tagged)
                {
                    auto* access = dynamic_cast<MemberAccess*>(value_node.get());
                    TypeInfo tagged_type(tagged->tagged_type, false);
                    if (!access || !names_enum(access) || find_enum_of(access, &tagged_type) != tagged)
                        error("A case of a match on '" + tagged->short_name + "' must be one of its values, like '" +
                              tagged->short_name + "." + tagged->order[0] + "'", *value_node);
                    if (!handled.insert(access->member).second)
                        error("'" + enum_value_name(access) + "' is handled twice in this match", *value_node);
                    variant = &tagged->variants.at(access->member);
                    if (case_stmt->has_bindings && case_stmt->bindings.size() != variant->fields.size())
                        error("'" + enum_value_name(access) + "' holds " + std::to_string(variant->fields.size()) +
                              " value(s) but the pattern names " + std::to_string(case_stmt->bindings.size()),
                              *value_node);
                    case_value = TypedValue(enum_tag(*tagged, access->member), tagged->base_type);
                }
                else
                {
                    if (case_stmt->has_bindings)
                        error("Only a value of an enum whose values hold data can be matched with a pattern like "
                              "'Shape.Circle(radius)'", *value_node);
                    case_value = evaluate_r_value(value_node.get());
                    case_value = cast_if_needed(case_value, match_value.type, *value_node);
                    auto* type_name = dynamic_cast<Identifier*>(value_node.get());
                    auto* constant = dyn_cast<ConstantInt>(case_value.value);
                    if (constant && !(type_name && is_type_name(type_name->name)))
                        if (!handled_constants.insert(constant->getValue().getSExtValue()).second)
                            error("This value is handled twice in this match", *value_node);
                }

                auto* same = m_builder.CreateICmpEQ(match_value.value, case_value.value);
                cond = cond ? m_builder.CreateOr(cond, same) : same;
            }
            m_builder.CreateCondBr(cond, case_bb, next_case_bb);
            
            m_builder.SetInsertPoint(case_bb);
            if (variant)
                bind_pattern_values(case_stmt.get(), *variant, payload, in_place);
            generate_block(case_stmt->body.get(), return_type);
            if (!m_builder.GetInsertBlock()->hasTerminator())
                m_builder.CreateBr(end_bb);
        }

        if (tagged && !else_bb)
        {
            std::string missing;
            for (const auto& value : tagged->order)
                if (!handled.count(value))
                    missing += (missing.empty() ? "" : ", ") + tagged->short_name + "." + value;
            if (!missing.empty())
                error("match on '" + tagged->short_name + "' does not handle " + missing + "; add the case or an 'else'",
                      *stmt);
        }
        
        m_builder.SetInsertPoint(end_bb);
    }
    
    std::optional<TypedValue> try_enum_test(BinaryExpr* binary)
    {
        const bool is_test = binary->op == TokenType_Is;
        std::optional<TypedValue> pre_evaluated;
        ExprNode* value_node = nullptr;
        CallExpr* call = nullptr;
        MemberAccess* access = nullptr;
        EnumInfo* info = nullptr;

        std::vector<std::pair<ExprNode*, ExprNode*>> sides = { { binary->right.get(), binary->left.get() } };
        if (!is_test)
            sides.push_back({ binary->left.get(), binary->right.get() });

        for (auto [side, other] : sides)
        {
            call = dynamic_cast<CallExpr*>(side);
            access = dynamic_cast<MemberAccess*>(call ? call->callee.get() : side);
            if (!access || !names_enum(access))
                continue;
            auto* id = static_cast<Identifier*>(access->object.get());
            if (id->generic_args.empty() && has_symbol(m_generics.enums, id->name))
            {
                pre_evaluated = evaluate_r_value(other);
                TypeInfo hint = pre_evaluated->type;
                if (EnumInfo* behind = tagged_enum_behind(hint))
                    hint = TypeInfo(behind->tagged_type, false);
                info = find_enum_of(access, &hint);
            }
            else
                info = find_enum_of(access);
            if (info && info->tagged_type)
            {
                value_node = other;
                break;
            }
            pre_evaluated.reset();
        }
        if (!info || !info->tagged_type)
        {
            if (is_test)
                error("'is' tests a value of an enum whose values hold data, like 'shape is Shape.Circle(radius)'",
                      *binary);
            return std::nullopt;
        }

        const std::string name = enum_value_name(access);
        const EnumVariant& variant = info->variants.at(access->member);

        enum class Arg { Compare, Bind, Skip };
        std::vector<Arg> args;
        bool binds = false;
        if (call)
        {
            if (variant.fields.empty())
                error("'" + name + "' holds no values, so it is written without '()'", *call);
            if (call->args.size() != variant.fields.size())
                error("'" + name + "' holds " + std::to_string(variant.fields.size()) + " value(s) but " +
                      std::to_string(call->args.size()) + " were given; write '" + name +
                      "' without '()' to accept any values", *call);
            for (size_t i = 0; i < call->args.size(); i++)
            {
                auto* plain = dynamic_cast<Identifier*>(call->args[i].get());
                if (plain && plain->name == "_")
                {
                    args.push_back(Arg::Skip);
                    continue;
                }
                bool by_ref = false;
                const Identifier* id = pattern_binding(call->args[i].get(), &by_ref);
                if (!is_test)
                {
                    if (plain && id && !is_variable_accessible_in_current_scope(id->name) &&
                        !find_symbol(m_globals.vars, id->name) && !has_symbol(m_functions.overloads, id->name) &&
                        !has_symbol(m_generics.procs, id->name))
                        error("'" + id->name + "' does not exist; '==' compares values, use 'is' to fill in names, "
                              "like 'value is " + name + "(" + id->name + ")'", *id);
                    args.push_back(Arg::Compare);
                    continue;
                }
                if (id && by_ref)
                    error("Write '&' before the tested value instead, like '&value is " + name + "(" + id->name +
                          ")'; then every name refers to the data in place", *id);
                if (!id)
                    error("'is' fills in names, like '" + name + "(value)'; use '==' to compare against values",
                          *call->args[i]);
                if (is_variable_accessible_in_current_scope(id->name))
                    error("'" + id->name + "' already exists; pick a new name", *id);
                args.push_back(Arg::Bind);
                binds = true;
            }
        }

        if (binds && !m_fn.condition_patterns.count(binary))
            error("A test that fills in names like '" + name + "(...)' can only be an if, while or for "
                  "condition, or part of one joined by '&&'", *binary);

        TypedValue value = pre_evaluated ? *pre_evaluated : evaluate_r_value(value_node);
        const bool behind = value.type.llvm_type != info->tagged_type && tagged_enum_behind(value.type) == info;
        if (value.type.llvm_type != info->tagged_type && !behind)
            error(std::string(is_test ? "Cannot test '" : "Cannot compare '") + type_display_name(value.type) +
                  "' with '" + name + "'", *binary);

        Value* slot = behind ? value.value : spill_to_temporary(value.value, info->tagged_type);
        Value* tag = m_builder.CreateLoad(info->base_type.llvm_type,
            m_builder.CreateStructGEP(info->tagged_type, slot, info->tag_index));
        Value* matched = m_builder.CreateICmpEQ(tag, enum_tag(*info, access->member));

        if (call)
        {
            Value* payload = m_builder.CreateStructGEP(info->tagged_type, slot, info->payload_index);
            Value* fields_match = m_builder.getTrue();
            for (size_t i = 0; i < call->args.size(); i++)
            {
                if (args[i] == Arg::Skip)
                    continue;
                const TypeInfo& field = variant.fields[i];
                Value* address = m_builder.CreateStructGEP(variant.payload, payload, (unsigned)i);

                if (args[i] == Arg::Compare)
                {
                    if (field.llvm_type->isStructTy() || field.llvm_type->isArrayTy())
                        error("'" + name + "' holds a " + type_display_name(field) + " here, which cannot be "
                              "compared; write '_' to accept any value", *call->args[i]);
                    TypedValue expected = evaluate_r_value(call->args[i].get(), &field);
                    expected = cast_if_needed(expected, field, *call->args[i]);
                    Value* stored = m_builder.CreateLoad(field.llvm_type, address);
                    Value* same = create_equality(stored, expected.value, field.llvm_type->isFloatingPointTy(), true);
                    fields_match = m_builder.CreateAnd(fields_match, same);
                    continue;
                }

                const std::string& local = pattern_binding(call->args[i].get())->name;
                bind_pattern_name(local, field, address, behind);
            }
            matched = m_builder.CreateSelect(matched, fields_match, m_builder.getFalse());
        }

        Value* result = binary->op == TokenType_NotEqual ? m_builder.CreateNot(matched) : matched;
        return TypedValue(result, TypeInfo(m_builder.getInt1Ty(), false));
    }

    void bind_pattern_values(MatchCase* case_stmt, const EnumVariant& variant, Value* payload, bool in_place)
    {
        for (size_t i = 0; i < case_stmt->bindings.size(); i++)
        {
            const std::string& name = case_stmt->bindings[i];
            if (name == "_")
                continue;

            std::string scoped_name = name + '.' + std::to_string(m_fn.current_scope);
            if (m_fn.locals.count(scoped_name))
                error("'" + name + "' is declared twice in this match case", *case_stmt->values[0]);

            bind_pattern_name(name, variant.fields[i], m_builder.CreateStructGEP(variant.payload, payload, (unsigned)i),
                            in_place);
        }
    }

    TypedValue evaluate_l_value(ExprNode* node)
    {
        if (auto* id = dynamic_cast<Identifier*>(node))
        {
            if (!is_local_variable(id->name) && generic_value_binding(id->name))
                error("'" + id->name + "' is a generic value: it cannot be assigned or have its address taken", *id);
            Variable var = lookup_variable(id->name, *id);
            TypeInfo type = var.type;
            type.is_const = var.is_const;
            return TypedValue(var.storage, type);
        }
        
        if (auto* unary = dynamic_cast<UnaryExpr*>(node))
        {
            if (unary->op == '*')
            {
                TypedValue ptr = evaluate_r_value(unary->operand.get());
                if (!ptr.type.llvm_type->isPointerTy() || !ptr.type.pointee_type)
                    throw make_error("Cannot dereference a value of type '" + type_display_name(ptr.type) + "'", *unary)
                        .with_label("not a pointer");

                if (is_multi_level_pointer(ptr.type))
                    return TypedValue(ptr.value, peel_pointer_level(ptr.type));

                bool pointee_is_const = false;
                std::vector<bool> new_pointer_const;
                
                if (ptr.type.pointer_const.size() > 1)
                {
                    pointee_is_const = ptr.type.pointer_const[0];
                    new_pointer_const = std::vector<bool>(
                        ptr.type.pointer_const.begin() + 1, 
                        ptr.type.pointer_const.end()
                    );
                }
                else
                    pointee_is_const = ptr.type.base_const;
                
                TypeInfo deref_type(
                    ptr.type.pointee_type, 
                    ptr.type.is_unsigned, 
                    pointee_is_const,
                    nullptr,
                    nullptr,
                    new_pointer_const
                );
                apply_deref_volatility(deref_type, ptr.type);
                
                return TypedValue(ptr.value, deref_type);
            }
        }
        
        if (auto* arr = dynamic_cast<ArrayAccess*>(node))
            return evaluate_array_access(arr);
        
        if (auto* member = dynamic_cast<MemberAccess*>(node))
            return evaluate_member_access(member);

        if (auto* cast = dynamic_cast<CastExpr*>(node))
        {
            TypedValue operand = evaluate_l_value(cast->operand.get());
            TypeInfo target_type = resolve_type(cast->target_type.get());
            return TypedValue(m_builder.CreateBitCast(operand.value, m_builder.getPtrTy()), target_type);
        }
        
        error("Expression is not an lvalue", *node);
    }

    TypeInfo decayed_array_type(const TypeInfo& array)
    {
        auto* array_type = cast<ArrayType>(array.llvm_type);
        bool pointer_elements = array_type->getElementType()->isPointerTy() && array.pointee_type &&
            !array.function_info && !array.pointer_const.empty();
        std::vector<bool> levels = pointer_elements ? array.pointer_const : std::vector<bool>{};
        levels.push_back(false);
        TypeInfo ptr_type(
            m_builder.getPtrTy(), array.is_unsigned, false,
            pointer_elements ? array.pointee_type : array_type->getElementType(), nullptr, levels
        );
        ptr_type.base_const = pointer_elements ? array.base_const : array.is_const;
        apply_address_volatility(ptr_type, array);
        return ptr_type;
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

    TypedValue evaluate_r_value(ExprNode* node, const TypeInfo* expected_type = nullptr)
    {
        if (auto* id = dynamic_cast<Identifier*>(node))
        {
            if (!id->generic_args.empty())
                return make_function_value(instantiate_generic_function_value(id, expected_type), expected_type, *id);

            bool is_local = is_local_variable(id->name);
            if (!is_local)
                if (const TypeInfo* bound = generic_value_binding(id->name))
                    return generic_value_constant(*bound);
            if (!is_local)
                if (const FunctionInfo* chosen = pick_function_value_overload(id->name, expected_type, *id))
                    return make_function_value(*chosen, expected_type, *id);

            if (auto type_id = try_type_name_as_value(id))
                return *type_id;
            
            Variable var = lookup_variable(id->name, *id);

            if (var.type.llvm_type->isArrayTy())
                return decay_array(TypedValue(var.storage, var.type));

            return TypedValue(m_builder.CreateLoad(var.type.llvm_type, var.storage, var.type.is_volatile), var.type);
        }
        
        if (auto* num = dynamic_cast<NumberLiteral*>(node))
            return evaluate_number_literal(num);
        
        if (auto* str = dynamic_cast<::StringLiteral*>(node))
            return evaluate_string_literal(str);
        
        if (auto* ch = dynamic_cast<CharLiteral*>(node))
        {
            if (ch->value.empty())
                error("Empty character literal", *ch);
            
            uint8_t char_value = static_cast<uint8_t>(ch->value[0]);
            auto* val = m_builder.getInt8(char_value);
            return TypedValue(val, TypeInfo(m_builder.getInt8Ty(), false));
        }

        if (auto* bool_lit = dynamic_cast<BoolLiteral*>(node))
        {
            auto* val = m_builder.getInt1(bool_lit->value);
            return TypedValue(val, TypeInfo(m_builder.getInt1Ty(), false));
        }

        if (dynamic_cast<NullLiteral*>(node))
            return null_value();

        if (auto* arr = dynamic_cast<ArrayAccess*>(node))
            return load_place(evaluate_l_value(arr));
        
        if (auto* member = dynamic_cast<MemberAccess*>(node))
        {
            if (auto enum_value = try_enum_value(member, expected_type))
                return *enum_value;
            return load_place(evaluate_l_value(member));
        }

        if (auto* sizeof_expr = dynamic_cast<SizeofExpr*>(node))
            return sizeof_value(sizeof_expr);
        
        if (auto* cast = dynamic_cast<CastExpr*>(node))
            return evaluate_cast(cast);
        
        if (auto* call = dynamic_cast<CallExpr*>(node))
        {
            if (auto value = try_enum_construct(call, expected_type))
                return *value;
            return evaluate_function_call(call);
        }
        
        if (auto* arr_init = as_array_literal(node, expected_type))
            return evaluate_array_init(arr_init, expected_type);
        
        if (auto* struct_init = dynamic_cast<StructInit*>(node))
            return evaluate_struct_init(struct_init, expected_type);
        
        if (auto* unary = dynamic_cast<UnaryExpr*>(node))
            return evaluate_unary_expr(unary);

        if (auto* inc_dec = dynamic_cast<IncDecExpr*>(node))
            return evaluate_inc_dec_expr(inc_dec);
        
        if (auto* binary = dynamic_cast<BinaryExpr*>(node))
            return evaluate_binary_expr(binary);

        if (auto* ternary = dynamic_cast<TernaryExpr*>(node))
            return evaluate_ternary(ternary, expected_type);

        if (auto* info_expr = dynamic_cast<TypeinfoExpr*>(node))
            return evaluate_typeinfo(info_expr);

        if (auto* typeof_expr = dynamic_cast<TypeofExpr*>(node))
            return evaluate_typeof(typeof_expr);

        if (auto* new_expr = dynamic_cast<NewExpr*>(node))
            return evaluate_new(new_expr);

        if (dynamic_cast<SpreadExpr*>(node))
            error("'..' can only be used on the last argument of a call", *node);

        error("Invalid rvalue expression", *node);
    }

    TypedValue evaluate_number_literal(NumberLiteral* lit)
    {
        switch (lit->type)
        {
            case NumberType::I32:
            {
                int64_t int_value = (int64_t)std::stoull(lit->numeric_part, nullptr, 0);
                auto* val = m_builder.getInt32((int32_t)int_value);
                return TypedValue(val, TypeInfo(m_builder.getInt32Ty(), false));
            }
            case NumberType::U32:
            {
                int64_t int_value = (int64_t)std::stoull(lit->numeric_part, nullptr, 0);
                auto* val = m_builder.getInt32((int32_t)int_value);
                return TypedValue(val, TypeInfo(m_builder.getInt32Ty(), true));
            }
            case NumberType::I64:
            {
                int64_t int_value = (int64_t)std::stoull(lit->numeric_part, nullptr, 0);
                auto* val = m_builder.getInt64(int_value);
                return TypedValue(val, TypeInfo(m_builder.getInt64Ty(), false));
            }
            case NumberType::U64:
            {
                int64_t int_value = (int64_t)std::stoull(lit->numeric_part, nullptr, 0);
                auto* val = m_builder.getInt64(int_value);
                return TypedValue(val, TypeInfo(m_builder.getInt64Ty(), true));
            }
            case NumberType::F32:
            {
                double double_value = std::stod(lit->numeric_part);
                auto* val = ConstantFP::get(m_builder.getFloatTy(), (float)double_value);
                return TypedValue(val, TypeInfo(m_builder.getFloatTy(), false));
            }
            case NumberType::F64:
            {
                double double_value = std::stod(lit->numeric_part);
                auto* val = ConstantFP::get(m_builder.getDoubleTy(), double_value);
                return TypedValue(val, TypeInfo(m_builder.getDoubleTy(), false));
            }
        }
        error("Unknown number literal type", *lit);
    }

    TypedValue evaluate_string_literal(::StringLiteral* lit)
    {
        auto* str = m_builder.CreateGlobalString(lit->value, ".str");
        TypeInfo type(m_builder.getPtrTy(), false, false, m_builder.getInt8Ty(), nullptr, {false});
        type.base_const = true;
        return TypedValue(str, type);
    }

    TypedValue evaluate_cast(CastExpr *cast)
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

    Value* promote_var_arg(const TypedValue& arg)
    {
        Type* type = arg.value->getType();
        if (type->isFloatTy())
            return m_builder.CreateFPExt(arg.value, m_builder.getDoubleTy());
        if (type->isIntegerTy() && type->getIntegerBitWidth() < 32)
        {
            if (arg.type.is_unsigned || type->isIntegerTy(1))
                return m_builder.CreateZExt(arg.value, m_builder.getInt32Ty());
            return m_builder.CreateSExt(arg.value, m_builder.getInt32Ty());
        }
        return arg.value;
    }

    std::vector<Value*> build_call_args(
        const FunctionInfo& func_info,
        const std::vector<TypedValue>& evaluated,
        int spread_index,
        const SrcLoc& line,
        const std::vector<std::unique_ptr<ExprNode>>* arg_nodes = nullptr
    )
    {
        size_t fixed_count = func_info.param_types.size() - (func_info.has_pack ? 1 : 0);
        size_t positional = spread_index >= 0 ? (size_t)spread_index : evaluated.size();
        const std::string fn_name = func_info.source_name.empty() ? std::string("this function") : "'" + func_info.source_name + "'";
        auto count_error = [&](const std::string& msg, const SrcLoc& at) {
            auto e = make_error(msg, at);
            if (func_info.decl)
                e.with_note(fn_name + " is declared here", *func_info.decl);
            return e;
        };
        auto plural = [](size_t n) { return std::to_string(n) + (n == 1 ? " argument" : " arguments"); };

        if (spread_index >= 0 && !func_info.has_pack)
            error("'..' can only spread into a variadic parameter", line);

        size_t required = fixed_count;
        for (size_t i = 0; i < fixed_count && i < func_info.default_values.size(); i++)
            if (func_info.default_values[i])
            {
                required = i;
                break;
            }

        if (positional < required)
        {
            auto e = count_error(fn_name + " takes " + std::string(required == fixed_count && !func_info.is_var_arg &&
                !func_info.has_pack ? "" : "at least ") + plural(required) + " but " +
                std::to_string(positional) + (positional == 1 ? " was" : " were") + " given", line);
            if (func_info.decl && positional < func_info.decl->params.size())
            {
                std::string missing;
                for (size_t i = positional; i < required && i < func_info.decl->params.size(); i++)
                    missing += (missing.empty() ? "'" : ", '") + func_info.decl->params[i].name + "'";
                e.with_label("missing " + missing);
            }
            throw e;
        }
        if (positional > fixed_count && !func_info.is_var_arg && !func_info.has_pack)
        {
            SrcLoc extra = line;
            if (arg_nodes && fixed_count < arg_nodes->size())
            {
                extra = *(*arg_nodes)[fixed_count];
                extra.end_line = arg_nodes->back()->end_line;
                extra.end_col = arg_nodes->back()->end_col;
            }
            throw count_error(fn_name + " takes " + plural(fixed_count) + " but " +
                std::to_string(positional) + (positional == 1 ? " was" : " were") + " given", extra)
                .with_label(positional - fixed_count == 1 ? "unexpected argument" : "unexpected arguments")
                .with_help(positional - fixed_count == 1 ? "remove this argument" : "remove these arguments");
        }
        if (spread_index >= 0 && positional > fixed_count)
            throw count_error("Too many arguments before '..': " + fn_name + " takes at most " + plural(fixed_count), line);

        std::vector<Value*> args;
        for (size_t i = 0; i < fixed_count; i++)
        {
            TypedValue arg;
            if (i < positional)
                arg = evaluated[i];
            else
            {
                if (i >= func_info.default_values.size() || !func_info.default_values[i])
                    error("Missing argument " + std::to_string(i + 1)
                        + " and no default value available", line);
                ScopeGuard guard(*this, func_info.ns);
                arg = evaluate_r_value(func_info.default_values[i]);
            }
            SrcLoc at = arg_nodes && i < positional && i < arg_nodes->size() ? SrcLoc(*(*arg_nodes)[i]) : line;
            try
            {
                arg = convert(arg, func_info.param_types[i], at);
            }
            catch (diag::Error& e)
            {
                if (func_info.decl && i < func_info.decl->params.size() && func_info.decl->params[i].loc.line > 0)
                    e.with_note("parameter '" + func_info.decl->params[i].name + "' of " + fn_name + " is declared here",
                                func_info.decl->params[i].loc);
                throw;
            }
            args.push_back(arg.value);
        }

        if (func_info.has_pack)
        {
            if (spread_index >= 0)
            {
                const TypedValue& spread = evaluated[spread_index];
                if (spread.type != func_info.param_types.back())
                    error("Cannot spread a pack of '" + mangle_type_suffix(find_pack_info(spread.type)->pack_elem)
                        + "' into a parameter of '.." + mangle_type_suffix(func_info.pack_elem) + "'", line);
                args.push_back(spread.value);
            }
            else
            {
                std::vector<TypedValue> rest(evaluated.begin() + std::min(fixed_count, positional), evaluated.end());
                args.push_back(build_pack(func_info, rest, line).value);
            }
        }
        else
        {
            for (size_t i = fixed_count; i < positional; i++)
                args.push_back(promote_var_arg(evaluated[i]));
        }

        return args;
    }

    TypedValue evaluate_function_call(CallExpr *call)
    {
        int spread_index = -1;
        auto evaluate_args = [&](const std::vector<TypeInfo>* params) -> std::vector<TypedValue>
        {
            std::vector<TypedValue> vals;
            vals.reserve(call->args.size());
            for (size_t i = 0; i < call->args.size(); i++)
            {
                auto* spread = dynamic_cast<SpreadExpr*>(call->args[i].get());
                if (!spread)
                {
                    const TypeInfo* expected = params && i < params->size() ? &(*params)[i] : nullptr;
                    if (expected && find_pack_info(*expected))
                        expected = nullptr;
                    if (is_anonymous_struct_init(call->args[i].get()) && !as_array_literal(call->args[i].get(), nullptr) && !expected)
                        error("Cannot tell which struct '{ ... }' is here because the function is overloaded, generic "
                              "or variadic; write its type, e.g. 'Foo{ ... }'", *call->args[i]);
                    vals.push_back(evaluate_r_value(call->args[i].get(), expected));
                    continue;
                }

                if (i + 1 != call->args.size())
                    error("A '..' spread must be the last argument", *spread);
                TypedValue pack = evaluate_r_value(spread->operand.get());
                if (!find_pack_info(pack.type))
                    error("Only a variadic parameter can be spread with '..'", *spread);
                spread_index = (int)i;
                vals.push_back(pack);
            }
            return vals;
        };

        if (auto* ident = dynamic_cast<Identifier*>(call->callee.get()))
        {
            if (ident->generic_args.empty() && is_atomic_intrinsic(ident->name) &&
                !has_symbol(m_functions.overloads, ident->name) && !has_symbol(m_generics.procs, ident->name))
                return evaluate_atomic_intrinsic(ident->name, call);

            bool is_local = is_local_variable(ident->name);
            if (!ident->generic_args.empty() || (!is_local &&
                (has_symbol(m_functions.overloads, ident->name) || has_symbol(m_generics.procs, ident->name))))
            {
                const std::vector<TypeInfo>* params = nullptr;
                std::vector<TypeInfo> explicit_params;
                if (ident->generic_args.empty() && !has_symbol(m_generics.procs, ident->name))
                {
                    if (auto* overloads = find_symbol(m_functions.overloads, ident->name); overloads && overloads->size() == 1)
                        params = &overloads->front().param_types;
                }
                else if (!ident->generic_args.empty())
                {
                    if (auto* generic_set = find_symbol(m_generics.procs, ident->name))
                    {
                        const ProcDecl* only = nullptr;
                        int matches = 0;
                        for (const ProcDecl* tmpl : *generic_set)
                            if (tmpl->generic_params.size() == ident->generic_args.size())
                            {
                                only = tmpl;
                                matches++;
                            }
                        if (matches == 1)
                        {
                            std::vector<TypeInfo> type_args = resolve_generic_args(ident->generic_args);
                            ScopeGuard guard(*this, only->ns);
                            if (coerce_generic_args(ident->name, only->generic_params, only->generic_value_types, only->ns, type_args).empty())
                            {
                                explicit_params = resolve_generic_signature(only, type_args).param_types;
                                params = &explicit_params;
                            }
                        }
                    }
                }
                auto evaluated = evaluate_args(params);
                std::vector<TypeInfo> arg_types;
                arg_types.reserve(evaluated.size());
                for (auto& v : evaluated)
                    arg_types.push_back(v.type);

                FunctionInfo func = resolve_call(ident, arg_types, spread_index, *call);
                auto args = build_call_args(func, evaluated, spread_index, *call, &call->args);
                Value* result = create_direct_call(func, args);
                return TypedValue(result, func.return_type);
            }

            Variable var = lookup_variable(ident->name, *ident);
            if (!var.type.function_info)
                throw make_error("'" + ident->name + "' is not a function", *call->callee)
                    .with_label("this is '" + type_display_name(var.type) + "'")
                    .with_note(var.decl.line > 0 ? "'" + ident->name + "' is declared here" : "", var.decl);

            const FunctionInfo& func_info = *var.type.function_info;
            auto evaluated = evaluate_args(&func_info.param_types);
            auto args = build_call_args(func_info, evaluated, spread_index, *call, &call->args);
            Value* func_ptr = m_builder.CreateLoad(var.type.llvm_type, var.storage);
            FunctionType* func_type = cast<FunctionType>(var.type.pointee_type);
            auto* result = m_builder.CreateCall(func_type, func_ptr, args);
            return TypedValue(result, func_info.return_type);
        }

        TypedValue callee_value = evaluate_r_value(call->callee.get());
        if (!callee_value.type.function_info)
            throw make_error("Cannot call a value of type '" + type_display_name(callee_value.type) + "'", *call->callee)
                .with_label("not a function");

        const FunctionInfo& func_info = *callee_value.type.function_info;
        auto evaluated = evaluate_args(&func_info.param_types);
        auto args = build_call_args(func_info, evaluated, spread_index, *call, &call->args);
        FunctionType* func_type = cast<FunctionType>(callee_value.type.pointee_type);
        auto* result = m_builder.CreateCall(func_type, callee_value.value, args);
        return TypedValue(result, func_info.return_type);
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

    // Sequentially consistent atomics on integers and pointers: atomic_load(p), atomic_store(p, v),
    // atomic_exchange(p, v) and atomic_add/sub/and/or/xor(p, v) return the old value,
    // atomic_compare_exchange(p, expected, desired) returns whether it swapped, atomic_fence().
    TypedValue evaluate_atomic_intrinsic(const std::string& name, CallExpr* call)
    {
        const auto ordering = AtomicOrdering::SequentiallyConsistent;
        TypeInfo void_type(m_builder.getVoidTy(), false);

        auto expect_args = [&](size_t n)
        {
            if (call->args.size() != n)
                error("'" + name + "' takes " + std::to_string(n) + " argument" + (n == 1 ? "" : "s"), *call);
        };

        if (name == "atomic_fence")
        {
            expect_args(0);
            m_builder.CreateFence(ordering);
            return TypedValue(nullptr, void_type);
        }

        size_t arg_count = name == "atomic_load" ? 1 : name == "atomic_compare_exchange" ? 3 : 2;
        expect_args(arg_count);

        TypedValue ptr = evaluate_r_value(call->args[0].get());
        if (!ptr.type.llvm_type->isPointerTy() || !ptr.type.pointee_type)
            error("The first argument of '" + name + "' must be a pointer", *call);

        TypeInfo elem = is_multi_level_pointer(ptr.type)
            ? peel_pointer_level(ptr.type)
            : TypeInfo(ptr.type.pointee_type, ptr.type.is_unsigned, ptr.type.base_const);
        Type* elem_type = elem.llvm_type;
        bool is_int = elem_type->isIntegerTy() && elem_type->getIntegerBitWidth() >= 8 &&
                     llvm::isPowerOf2_32(elem_type->getIntegerBitWidth());
        if (!is_int && !elem_type->isPointerTy())
            error("'" + name + "' works on integers (not bool) and pointers only", *call);
        if (name != "atomic_load" && elem.is_const)
            error("'" + name + "' cannot write through a pointer to const", *call);

        Align align(m_module->getDataLayout().getTypeStoreSize(elem_type));
        TypeInfo value_type = elem;
        value_type.is_const = false;
        auto operand = [&](size_t i)
        {
            return cast_if_needed(evaluate_r_value(call->args[i].get(), &value_type), value_type, *call->args[i]).value;
        };

        if (name == "atomic_load")
        {
            LoadInst* load = m_builder.CreateLoad(elem_type, ptr.value);
            load->setAtomic(ordering);
            load->setAlignment(align);
            return TypedValue(load, value_type);
        }
        if (name == "atomic_store")
        {
            StoreInst* store = m_builder.CreateStore(operand(1), ptr.value);
            store->setAtomic(ordering);
            store->setAlignment(align);
            return TypedValue(nullptr, void_type);
        }
        if (name == "atomic_compare_exchange")
        {
            Value* expected = operand(1);
            Value* desired = operand(2);
            Value* pair = m_builder.CreateAtomicCmpXchg(ptr.value, expected, desired, align, ordering, ordering);
            return TypedValue(m_builder.CreateExtractValue(pair, 1), TypeInfo(m_builder.getInt1Ty(), false));
        }

        AtomicRMWInst::BinOp op = AtomicRMWInst::Xchg;
        if (name == "atomic_add")
            op = AtomicRMWInst::Add;
        else if (name == "atomic_sub")
            op = AtomicRMWInst::Sub;
        else if (name == "atomic_and")
            op = AtomicRMWInst::And;
        else if (name == "atomic_or")
            op = AtomicRMWInst::Or;
        else if (name == "atomic_xor")
            op = AtomicRMWInst::Xor;
        if (op != AtomicRMWInst::Xchg && !is_int)
            error("'" + name + "' works on integers only", *call);
        Value* old = m_builder.CreateAtomicRMW(op, ptr.value, operand(1), align, ordering);
        return TypedValue(old, value_type);
    }

    TypeInfo peel_pointer_level(const TypeInfo& type)
    {
        std::vector<bool> rest(type.pointer_const.begin(), type.pointer_const.end() - 1);
        TypeInfo inner(m_builder.getPtrTy(), type.is_unsigned, rest.back(), type.pointee_type, nullptr, rest);
        inner.base_const = type.base_const;
        apply_deref_volatility(inner, type);
        return inner;
    }

    TypedValue evaluate_array_access(ArrayAccess* access)
    {
        TypedValue index = evaluate_r_value(access->index.get());
        
        if (!index.type.llvm_type->isIntegerTy(64))
            index = cast_value(index, TypeInfo(m_builder.getInt64Ty(), false), *access->index);
        
        TypedValue base = evaluate_l_value(access->array.get());
        Type* base_type = base.type.llvm_type;

        if (const StructInfo* pack = find_pack_info(base.type))
        {
            Value* data = m_builder.CreateLoad(m_builder.getPtrTy(), m_builder.CreateStructGEP(base_type, base.value, 0));
            Value* gep = m_builder.CreateInBoundsGEP(pack->pack_elem.llvm_type, data, index.value);
            return TypedValue(gep, pack->pack_elem);
        }
        
        if (base_type->isArrayTy())
        {
            Type* element_type = base_type->getArrayElementType();
            Value* gep = m_builder.CreateInBoundsGEP(
                base_type, base.value,
                {m_builder.getInt64(0), index.value}
            );
            
            TypeInfo elem_type_info(element_type, base.type.is_unsigned, base.type.is_const);
            elem_type_info.is_volatile = base.type.is_volatile;
            elem_type_info.pointee_volatile = base.type.pointee_volatile;
            
            if (element_type->isArrayTy() || element_type->isPointerTy())
            {
                elem_type_info.pointee_type = base.type.pointee_type;
                elem_type_info.function_info = base.type.function_info;
                elem_type_info.pointer_const = base.type.pointer_const;
                elem_type_info.base_const = base.type.base_const;
            }
            
            return TypedValue(gep, elem_type_info);
        }
        
        if (base_type->isPointerTy())
        {
            if (!base.type.pointee_type)
                error("Cannot index pointer without pointee type", *access);

            if (is_multi_level_pointer(base.type))
            {
                Value* outer = m_builder.CreateLoad(base_type, base.value, base.type.is_volatile);
                Value* slot = m_builder.CreateInBoundsGEP(m_builder.getPtrTy(), outer, index.value);
                return TypedValue(slot, peel_pointer_level(base.type));
            }

            Value* ptr = m_builder.CreateLoad(base_type, base.value, base.type.is_volatile);
            Value* gep = m_builder.CreateInBoundsGEP(
                base.type.pointee_type, ptr, index.value
            );
            
            TypeInfo elem_type_info(base.type.pointee_type, base.type.is_unsigned, base.type.base_const);
            apply_deref_volatility(elem_type_info, base.type);
            
            if (base.type.pointee_type->isArrayTy() && base.type.function_info)
            {
                elem_type_info.pointee_type = base.type.pointee_type;
                elem_type_info.function_info = base.type.function_info;
            }
            else if (base.type.pointee_type->isPointerTy() && base.type.function_info)
            {
                elem_type_info.pointee_type = base.type.function_info->function->getFunctionType();
                elem_type_info.function_info = base.type.function_info;
            }
            
            return TypedValue(gep, elem_type_info);
        }
        
        throw make_error("Cannot index a value of type '" + type_display_name(base.type) + "'", *access->array)
            .with_label("not an array or pointer");
    }

    EnumInfo* find_enum_of(MemberAccess* access, const TypeInfo* hint = nullptr)
    {
        auto* id = dynamic_cast<Identifier*>(access->object.get());
        if (!id || is_value_name(id->name))
            return nullptr;

        EnumInfo* info = nullptr;
        if (const EnumDecl** generic = find_symbol(m_generics.enums, id->name))
        {
            if (!id->generic_args.empty())
                info = &m_types.enums[instantiate_generic_enum(id->name, id->generic_args, *access)];
            else
            {
                info = hint ? tagged_enum_of(hint->llvm_type) : nullptr;
                if (info && info->generic_decl != *generic)
                    error("'" + id->name + "." + access->member + "' is not a '" + type_display_name(*hint) + "'",
                          *access);
                if (!info)
                    error("Cannot tell which '" + id->name + "' is meant by '" + id->name + "." + access->member +
                          "'; use it where its type is known, or write '" + id->name + "<...>." + access->member + "'",
                          *access);
            }
        }
        else if (id->generic_args.empty())
            info = find_symbol(m_types.enums, id->name);
        if (info && !info->values.count(access->member))
        {
            std::vector<std::string> names;
            for (const auto& [name, v] : info->values)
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
        auto it = m_types.tagged_enums.find(type);
        return it == m_types.tagged_enums.end() ? nullptr : &m_types.enums[it->second];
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
        std::string scoped_name = name + '.' + std::to_string(m_fn.current_scope);
        if (in_place)
        {
            AllocaInst* slot = entry.CreateAlloca(m_builder.getPtrTy(), nullptr, scoped_name + ".addr");
            m_builder.CreateStore(address, slot);
            Variable var(field, slot, false);
            var.by_pointer = true;
            m_fn.locals[scoped_name] = var;
            return;
        }
        AllocaInst* storage = entry.CreateAlloca(field.llvm_type, nullptr, scoped_name);
        m_builder.CreateStore(m_builder.CreateLoad(field.llvm_type, address), storage);
        m_fn.locals[scoped_name] = Variable(field, storage, false);
    }

    bool names_enum(MemberAccess* access)
    {
        auto* id = dynamic_cast<Identifier*>(access->object.get());
        if (!id || is_value_name(id->name))
            return false;
        if (has_symbol(m_generics.enums, id->name))
            return true;
        return id->generic_args.empty() && has_symbol(m_types.enums, id->name);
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
            error("'" + enum_value_name(access) + "' holds " + std::to_string(variant.fields.size()) +
                  " value(s); write '" + enum_value_name(access) + "(...)'", *access);

        std::vector<Constant*> elements;
        for (unsigned i = 0; i < info->tagged_type->getNumElements(); i++)
            elements.push_back(i == info->tag_index ? enum_tag(*info, access->member)
                                      : Constant::getNullValue(info->tagged_type->getElementType(i)));
        return TypedValue(ConstantStruct::get(info->tagged_type, elements), TypeInfo(info->tagged_type, false));
    }

    std::optional<TypedValue> try_enum_construct(CallExpr* call, const TypeInfo* hint = nullptr)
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
        if (call->args.size() != variant->fields.size())
            error("'" + enum_value_name(access) + "' holds " + std::to_string(variant->fields.size()) +
                  " value(s) but " + std::to_string(call->args.size()) + " were given", *call);

        StructType* type = info->tagged_type;
        Value* slot = spill_to_temporary(Constant::getNullValue(type), type);
        m_builder.CreateStore(enum_tag(*info, access->member), m_builder.CreateStructGEP(type, slot, info->tag_index));
        Value* payload = m_builder.CreateStructGEP(type, slot, info->payload_index);
        for (size_t i = 0; i < call->args.size(); i++)
        {
            const TypeInfo& field = variant->fields[i];
            TypedValue arg = evaluate_r_value(call->args[i].get(), &field);
            arg = convert(arg, field, *call->args[i]);
            m_builder.CreateStore(arg.value, m_builder.CreateStructGEP(variant->payload, payload, (unsigned)i));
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
            TypedValue field = struct_field_pointer(object.value, object.type.llvm_type, object.type.is_const, access->member, *access);
            field.type.is_volatile = field.type.is_volatile || object.type.is_volatile;
            return field;
        }

        if (is_struct_pointer(object.type))
        {
            if (is_l_value_node(access->object.get()))
                object.value = m_builder.CreateLoad(object.type.llvm_type, object.value, object.type.is_volatile);
            TypedValue field = struct_field_pointer(object.value, object.type.pointee_type, object.type.base_const, access->member, *access);
            field.type.is_volatile = field.type.is_volatile || (!object.type.pointee_volatile.empty() && object.type.pointee_volatile[0]);
            return field;
        }

        throw make_error("Cannot access '." + access->member + "' on a value of type '" + type_display_name(object.type) + "'",
            *access).with_label("'" + type_display_name(object.type) + "' has no fields");
    }

    Value* spill_to_temporary(Value* value, Type* type)
    {
        Function* func = m_builder.GetInsertBlock()->getParent();
        IRBuilder<> entry(&func->getEntryBlock(), func->getEntryBlock().begin());
        AllocaInst* slot = entry.CreateAlloca(type, nullptr, "temp");
        m_builder.CreateStore(value, slot);
        return slot;
    }

    bool is_l_value_node(ExprNode* node) const
    {
        if (auto* unary = dynamic_cast<UnaryExpr*>(node))
            return unary->op == '*';
        return dynamic_cast<Identifier*>(node) || dynamic_cast<ArrayAccess*>(node) ||
               dynamic_cast<MemberAccess*>(node) || dynamic_cast<CastExpr*>(node);
    }

    bool is_struct_pointer(const TypeInfo& type) const
    {
        return type.llvm_type->isPointerTy() && type.pointee_type && type.pointee_type->isStructTy() &&
               type.pointer_const.size() <= 1 && !type.function_info;
    }

    TypedValue struct_field_pointer(Value* struct_ptr, Type* struct_type, bool is_const, const std::string& member, const SrcLoc& line)
    {
        const StructInfo* struct_info = find_struct_info(struct_type);
        if (!struct_info)
            error("Unknown struct type", line);
        
        auto it = struct_info->field_indices.find(member);
        if (it == struct_info->field_indices.end())
            throw unknown_field_error(*struct_info, member, line, "No field");
        
        TypeInfo field_type = struct_info->field_types.at(member);
        field_type.is_const = is_const || field_type.is_const;

        auto* field_ptr = m_builder.CreateStructGEP(struct_type, struct_ptr, it->second);
        return TypedValue(field_ptr, field_type);
    }

    TypedValue evaluate_array_init(StructInit* init, const TypeInfo* expected_type)
    {
        size_t array_size;
        TypeInfo element_type;
        
        if (expected_type && expected_type->llvm_type->isArrayTy())
        {
            auto* array_type = cast<ArrayType>(expected_type->llvm_type);
            array_size = array_type->getNumElements();
            
            Type* elem_llvm_type = array_type->getElementType();
            element_type = TypeInfo(elem_llvm_type, expected_type->is_unsigned);
            
            if (expected_type->function_info)
            {
                element_type.pointee_type = expected_type->pointee_type;
                element_type.function_info = expected_type->function_info;
            }
        }
        else
        {
            if (init->fields.empty())
                error("Cannot infer array type from empty initializer", *init);
            
            array_size = init->fields.size();
            
            element_type = evaluate_r_value(init->fields[0].value.get()).type;
            
            if (auto* first_ident = dynamic_cast<Identifier*>(init->fields[0].value.get()))
            {
                if (const FunctionInfo* chosen = is_local_variable(first_ident->name) ? nullptr
                    : pick_function_value_overload(first_ident->name, nullptr, *first_ident))
                {
                    Function* func = chosen->function;
                    element_type = TypeInfo(
                        func->getType(),
                        false,
                        false,
                        func->getFunctionType(),
                        std::make_shared<FunctionInfo>(*chosen)
                    );
                }
            }
            
            for (size_t i = 1; i < init->fields.size(); i++)
            {
                TypeInfo elem_type = evaluate_r_value(init->fields[i].value.get()).type;
                
                if (auto* ident = dynamic_cast<Identifier*>(init->fields[i].value.get()))
                {
                    if (const FunctionInfo* chosen = is_local_variable(ident->name) ? nullptr
                    : pick_function_value_overload(ident->name, nullptr, *ident))
                    {
                        Function* func = chosen->function;
                        elem_type = TypeInfo(
                            func->getType(),
                            false,
                            false,
                            func->getFunctionType(),
                            std::make_shared<FunctionInfo>(*chosen)
                        );
                    }
                }
                
                element_type = promote_to_common_type(element_type, elem_type);
            }
        }
        
        auto* array_type = ArrayType::get(element_type.llvm_type, array_size);
        auto* alloca = m_builder.CreateAlloca(array_type, nullptr, "array_tmp");
        
        TypeInfo array_type_info(array_type, element_type.is_unsigned);
        array_type_info.pointee_type = element_type.pointee_type;
        array_type_info.function_info = element_type.function_info;
        
        initialize_array_in_place(alloca, array_type_info, init);
        
        auto* array_value = m_builder.CreateLoad(array_type, alloca);
        return TypedValue(array_value, array_type_info);
    }

    TypedValue evaluate_struct_init(StructInit* init, const TypeInfo* expected_type = nullptr)
    {
        auto inferred = infer_struct_init_type(init, expected_type);
        std::string struct_name = resolve_struct_init_name(init);
        auto it = m_types.structs.find(struct_name);
        if (it == m_types.structs.end())
            error("Unknown struct: " + struct_name, *init);
        
        const StructInfo& info = it->second;
        auto* alloca = m_builder.CreateAlloca(info.type, nullptr, "struct_tmp");
        
        initialize_struct_in_place(alloca, TypeInfo(info.type, false), init);
        
        auto* struct_value = m_builder.CreateLoad(info.type, alloca);
        return TypedValue(struct_value, TypeInfo(info.type, false));
    }

    TypedValue evaluate_ternary(TernaryExpr* ternary, const TypeInfo* expected_type = nullptr)
    {
        TypedValue cond = evaluate_r_value(ternary->condition.get());
        cond = ensure_boolean_type(cond, *ternary->condition);
        const TypeInfo* hint = expected_type && tagged_enum_of(expected_type->llvm_type) ? expected_type : nullptr;

        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* then_bb = BasicBlock::Create(m_context, "tern.then", function);
        auto* else_bb = BasicBlock::Create(m_context, "tern.else", function);
        auto* end_bb = BasicBlock::Create(m_context, "tern.end", function);
        m_builder.CreateCondBr(cond.value, then_bb, else_bb);

        m_builder.SetInsertPoint(then_bb);
        TypedValue then_val = evaluate_r_value(ternary->then_expr.get(), hint);
        then_bb = m_builder.GetInsertBlock();

        m_builder.SetInsertPoint(else_bb);
        TypedValue else_val = evaluate_r_value(ternary->else_expr.get(), hint);
        if (else_val.type.base_const)
            then_val.type.base_const = true;
        else_val = convert(else_val, then_val.type, *ternary->else_expr);
        else_bb = m_builder.GetInsertBlock();
        m_builder.CreateBr(end_bb);

        m_builder.SetInsertPoint(then_bb);
        m_builder.CreateBr(end_bb);

        m_builder.SetInsertPoint(end_bb);
        auto* phi = m_builder.CreatePHI(then_val.value->getType(), 2, "tern");
        phi->addIncoming(then_val.value, then_bb);
        phi->addIncoming(else_val.value, else_bb);
        return TypedValue(phi, then_val.type);
    }

    TypedValue evaluate_inc_dec_expr(IncDecExpr* inc_dec)
    {
        const char* op_name = inc_dec->is_increment ? "increment" : "decrement";

        if (!is_l_value_node(inc_dec->operand.get()))
            error(std::string("Cannot ") + op_name + " a non-lvalue expression", *inc_dec);

        TypedValue lhs = evaluate_l_value(inc_dec->operand.get());
        if (lhs.type.is_const)
            error(std::string("Cannot ") + op_name + " a constant", *inc_dec);

        Type* type = lhs.type.llvm_type;
        Value* old_value = m_builder.CreateLoad(type, lhs.value, lhs.type.is_volatile);
        Value* new_value = nullptr;

        if (type->isPointerTy())
        {
            new_value = m_builder.CreateGEP(pointer_step_type(lhs.type, *inc_dec), old_value,
                m_builder.getInt64(inc_dec->is_increment ? 1 : -1));
        }
        else if (type->isFloatingPointTy())
        {
            Value* one = llvm::ConstantFP::get(type, 1.0);
            new_value = inc_dec->is_increment ? m_builder.CreateFAdd(old_value, one) : m_builder.CreateFSub(old_value, one);
        }
        else if (type->isIntegerTy() && !type->isIntegerTy(1))
        {
            Value* one = llvm::ConstantInt::get(type, 1);
            new_value = inc_dec->is_increment ? m_builder.CreateAdd(old_value, one) : m_builder.CreateSub(old_value, one);
        }
        else
            error(std::string("Cannot ") + op_name + " a value of this type", *inc_dec);

        m_builder.CreateStore(new_value, lhs.value, lhs.type.is_volatile);
        TypeInfo result_type = lhs.type;
        result_type.is_const = false;
        return TypedValue(inc_dec->is_prefix ? new_value : old_value, result_type);
    }

    TypeInfo address_of_type(const TypeInfo& type)
    {
        bool stacks = type.llvm_type->isPointerTy() && type.pointee_type && !type.function_info && !type.pointer_const.empty();
        std::vector<bool> levels = stacks ? type.pointer_const : std::vector<bool>{};
        if (stacks)
            levels.back() = type.is_const;
        levels.push_back(false);
        TypeInfo pointer(m_builder.getPtrTy(), type.is_unsigned, false, stacks ? type.pointee_type : type.llvm_type, nullptr, levels);
        pointer.base_const = stacks ? type.base_const : type.is_const;
        apply_address_volatility(pointer, type);
        return pointer;
    }

    TypedValue evaluate_unary_expr(UnaryExpr* unary)
    {
        if (unary->op == '&')
        {
            TypedValue lval = evaluate_l_value(unary->operand.get());
            return TypedValue(lval.value, address_of_type(lval.type));
        }
        
        if (unary->op == '*')
        {
            TypedValue ptr = evaluate_r_value(unary->operand.get());
            if (!ptr.type.llvm_type->isPointerTy() || !ptr.type.pointee_type)
                throw make_error("Cannot dereference a value of type '" + type_display_name(ptr.type) + "'", *unary)
                    .with_label("not a pointer");

            if (is_multi_level_pointer(ptr.type))
            {
                TypeInfo inner = peel_pointer_level(ptr.type);
                return TypedValue(m_builder.CreateLoad(inner.llvm_type, ptr.value, inner.is_volatile), inner);
            }

            TypeInfo pointee(ptr.type.pointee_type, ptr.type.is_unsigned, ptr.type.base_const);
            apply_deref_volatility(pointee, ptr.type);
            return load_place(TypedValue(ptr.value, pointee));
        }
        
        if (unary->op == '-')
        {
            TypedValue operand = evaluate_r_value(unary->operand.get());
            Value* result = operand.type.llvm_type->isFloatingPointTy()
                ? m_builder.CreateFNeg(operand.value)
                : m_builder.CreateNeg(operand.value);
            return TypedValue(result, operand.type);
        }

        if (unary->op == '!')
        {
            TypedValue cond = ensure_boolean_type(evaluate_r_value(unary->operand.get()), *unary);
            Value* result = m_builder.CreateNot(cond.value);
            return TypedValue(result, TypeInfo(m_builder.getInt1Ty(), false));
        }

        if (unary->op == '~')
        {
            TypedValue operand = evaluate_r_value(unary->operand.get());
            if (!operand.type.llvm_type->isIntegerTy() || operand.type.llvm_type->isIntegerTy(1))
                error("'~' needs an integer", *unary);
            TypeInfo type = operand.type;
            type.is_const = false;
            return TypedValue(m_builder.CreateNot(operand.value), type);
        }
        
        error("Unknown unary operator", *unary);
    }

    diag::Error const_assign_error(const Identifier* id, const BinaryExpr& assign)
    {
        auto e = make_error("Cannot assign to '" + id->name + "' because it is const", assign)
            .with_label("assignment to a const variable");
        SrcLoc decl = find_local_decl(id->name);
        if (decl.line > 0)
            e.with_note("'" + id->name + "' is declared const here", decl)
             .with_help("remove 'const' from its declaration to make it mutable");
        return e;
    }

    SrcLoc find_local_decl(const std::string& name) const
    {
        for (int32_t idx = m_fn.scopes.empty() ? -1 : (int32_t)m_fn.current_scope; idx >= 0; idx = m_fn.scopes[idx].parent)
        {
            auto it = m_fn.locals.find(name + '.' + std::to_string(m_fn.scopes[idx].id));
            if (it != m_fn.locals.end())
                return it->second.decl;
        }
        return {};
    }

    TypedValue evaluate_binary_expr(BinaryExpr* binary)
    {
        if (binary->op == '=')
        {
            TypedValue lhs = evaluate_l_value(binary->left.get());

            if (lhs.type.is_const)
            {
                if (auto* id = dynamic_cast<Identifier*>(binary->left.get()))
                    throw const_assign_error(id, *binary);
                else if (auto* unary = dynamic_cast<UnaryExpr*>(binary->left.get()))
                {
                    if (unary->op == '*')
                        error("Cannot assign to const-qualified pointee", *binary);
                }
                else if (auto* member = dynamic_cast<MemberAccess*>(binary->left.get()))
                    error("Cannot assign to constant member '" + member->member + "'", *binary);
                else if (dynamic_cast<ArrayAccess*>(binary->left.get()))
                    error("Cannot assign to constant array element", *binary);
                else
                    error("Cannot assign to constant expression", *binary);
            }
            if (lhs.type.llvm_type->isArrayTy() && !dynamic_cast<StructInit*>(binary->right.get()))
                throw make_error("Arrays cannot be assigned", *binary)
                    .with_help("copy the elements one by one or with memcpy, or wrap the array in a struct");
            if (lhs.type.llvm_type->isArrayTy() || lhs.type.llvm_type->isStructTy())
            {
                bool rhs_is_aggregate_r_value = dynamic_cast<StructInit*>(binary->right.get()) != nullptr ||
                                            dynamic_cast<CallExpr*>(binary->right.get()) != nullptr ||
                                            dynamic_cast<TernaryExpr*>(binary->right.get()) != nullptr;
                if (auto* member = dynamic_cast<MemberAccess*>(binary->right.get()))
                    rhs_is_aggregate_r_value |= names_enum(member);

                TypedValue rhs = rhs_is_aggregate_r_value 
                    ? evaluate_r_value(binary->right.get(), &lhs.type)
                    : evaluate_l_value(binary->right.get());
                
                check_aggregate_copy(rhs.type, lhs.type, *binary);
                
                if (rhs_is_aggregate_r_value) {
                    auto* temp_alloca = m_builder.CreateAlloca(rhs.type.llvm_type, nullptr, "temp_aggregate");
                    m_builder.CreateStore(rhs.value, temp_alloca);
                    rhs.value = temp_alloca;
                }
                
                uint64_t size = m_module->getDataLayout().getTypeAllocSize(lhs.type.llvm_type);
                m_builder.CreateMemCpy(lhs.value, MaybeAlign(), rhs.value, MaybeAlign(), size, lhs.type.is_volatile || rhs.type.is_volatile);
                
                return rhs;
            }

            TypedValue rhs = evaluate_r_value(binary->right.get());
            
            rhs = convert(rhs, lhs.type, *binary->right);
            m_builder.CreateStore(rhs.value, lhs.value, lhs.type.is_volatile);
            return rhs;
        }

        if (binary->op == TokenType_PlusEqual || binary->op == TokenType_MinusEqual ||
            binary->op == TokenType_StarEqual || binary->op == TokenType_SlashEqual ||
            binary->op == TokenType_PercentEqual || binary->op == TokenType_AndEqual ||
            binary->op == TokenType_OrEqual || binary->op == TokenType_XorEqual ||
            binary->op == TokenType_LeftShiftEqual || binary->op == TokenType_RightShiftEqual)
        {
            TypedValue lhs = evaluate_l_value(binary->left.get());
            
            if (lhs.type.is_const)
            {
                if (auto* id = dynamic_cast<Identifier*>(binary->left.get()))
                    throw const_assign_error(id, *binary);
                else if (auto* member = dynamic_cast<MemberAccess*>(binary->left.get()))
                    error("Cannot assign to constant member '" + member->member + "'", *binary);
                else if (dynamic_cast<ArrayAccess*>(binary->left.get()))
                    error("Cannot assign to constant array element", *binary);
                else if (dynamic_cast<UnaryExpr*>(binary->left.get()))
                    error("Cannot assign to constant through pointer dereference", *binary);
                else
                    error("Cannot assign to constant expression", *binary);
            }
            
            TypedValue current_value(m_builder.CreateLoad(lhs.type.llvm_type, lhs.value, lhs.type.is_volatile), lhs.type);
            TypedValue rhs = evaluate_r_value(binary->right.get());
            
            char op_char;
            switch (binary->op)
            {
                case TokenType_PlusEqual:    op_char = '+'; break;
                case TokenType_MinusEqual:   op_char = '-'; break;
                case TokenType_StarEqual:    op_char = '*'; break;
                case TokenType_SlashEqual:   op_char = '/'; break;
                case TokenType_PercentEqual: op_char = '%'; break;
                case TokenType_AndEqual:     op_char = '&'; break;
                case TokenType_OrEqual:      op_char = '|'; break;
                case TokenType_XorEqual:     op_char = '^'; break;
                case TokenType_LeftShiftEqual:  op_char = '<'; break;
                case TokenType_RightShiftEqual: op_char = '>'; break;
                default: error("Unknown compound assignment operator", *binary);
            }
            
            if ((binary->op == TokenType_PlusEqual || binary->op == TokenType_MinusEqual) &&
                current_value.type.llvm_type->isPointerTy())
            {
                if (auto result = try_pointer_arithmetic(op_char, current_value, rhs, *binary))
                {
                    m_builder.CreateStore(result->value, lhs.value, lhs.type.is_volatile);
                    return *result;
                }
            }
            
            TypeInfo common_type = promote_to_common_type(current_value.type, rhs.type);
            current_value = cast_if_needed(current_value, common_type, *binary);
            rhs = cast_if_needed(rhs, common_type, *binary);
            
            const bool is_float = common_type.llvm_type->isFloatingPointTy();
            const bool is_unsigned = common_type.is_unsigned;
            
            Value* result = nullptr;
            switch (op_char)
            {
                case '+': result = is_float ? m_builder.CreateFAdd(current_value.value, rhs.value) : m_builder.CreateAdd(current_value.value, rhs.value); break;
                case '-': result = is_float ? m_builder.CreateFSub(current_value.value, rhs.value) : m_builder.CreateSub(current_value.value, rhs.value); break;
                case '*': result = is_float ? m_builder.CreateFMul(current_value.value, rhs.value) : m_builder.CreateMul(current_value.value, rhs.value); break;
                case '/': result = create_division(current_value.value, rhs.value, is_float, is_unsigned); break;
                case '%': result = create_remainder(current_value.value, rhs.value, is_float, is_unsigned); break;
                case '&': case '|': case '^': case '<': case '>':
                    if (is_float)
                        error("Bitwise compound assignment needs integer operands", *binary);
                    if (op_char == '&')
                        result = m_builder.CreateAnd(current_value.value, rhs.value);
                    else if (op_char == '|')
                        result = m_builder.CreateOr(current_value.value, rhs.value);
                    else if (op_char == '^')
                        result = m_builder.CreateXor(current_value.value, rhs.value);
                    else if (op_char == '<')
                        result = m_builder.CreateShl(current_value.value, rhs.value);
                    else
                        result = is_unsigned ? m_builder.CreateLShr(current_value.value, rhs.value) : m_builder.CreateAShr(current_value.value, rhs.value);
                    break;
                default: error("Unknown binary operator in compound assignment", *binary);
            }
            
            TypedValue result_value(result, common_type);
            
            result_value = convert(result_value, lhs.type, *binary);
            
            m_builder.CreateStore(result_value.value, lhs.value, lhs.type.is_volatile);
            return result_value;
        }

        if (binary->op == TokenType_AndAnd || binary->op == TokenType_OrOr)
            return evaluate_logical_expr(binary);

        if (binary->op == TokenType_EqualEqual || binary->op == TokenType_NotEqual || binary->op == TokenType_Is)
            if (auto result = try_enum_test(binary))
                return *result;

        TypedValue lhs = evaluate_r_value(binary->left.get());
        TypedValue rhs = evaluate_r_value(binary->right.get());

        if (binary->op == '+' || binary->op == '-')
        {
            if (auto result = try_pointer_arithmetic(binary->op, lhs, rhs, *binary))
                return *result;
        }

        TypeInfo common_type = promote_to_common_type(lhs.type, rhs.type);
        try
        {
            lhs = cast_if_needed(lhs, common_type, *binary->left);
            rhs = cast_if_needed(rhs, common_type, *binary->right);
        }
        catch (const diag::Error&)
        {
            throw make_error("Cannot apply '" + operator_text(binary->op) + "' to '" + type_display_name(lhs.type) +
                "' and '" + type_display_name(rhs.type) + "'", *binary)
                .with_label("'" + type_display_name(lhs.type) + "' " + operator_text(binary->op) + " '" +
                            type_display_name(rhs.type) + "'");
        }
        
        const bool is_float = common_type.llvm_type->isFloatingPointTy();
        const bool is_unsigned = common_type.is_unsigned;
        
        Value* result = nullptr;
        TypeInfo result_type = common_type;
        
        switch (binary->op)
        {
            case '+': result = is_float ? m_builder.CreateFAdd(lhs.value, rhs.value) : m_builder.CreateAdd(lhs.value, rhs.value); break;
            case '-': result = is_float ? m_builder.CreateFSub(lhs.value, rhs.value) : m_builder.CreateSub(lhs.value, rhs.value); break;
            case '*': result = is_float ? m_builder.CreateFMul(lhs.value, rhs.value) : m_builder.CreateMul(lhs.value, rhs.value); break;
            case '/': result = create_division(lhs.value, rhs.value, is_float, is_unsigned); break;
            case '%': result = create_remainder(lhs.value, rhs.value, is_float, is_unsigned); break;
            case '&': 
                if (is_float)
                    error("Bitwise AND not supported on floating-point types", *binary);
                result = m_builder.CreateAnd(lhs.value, rhs.value); 
                break;
            case '|': 
                if (is_float)
                    error("Bitwise OR not supported on floating-point types", *binary);
                result = m_builder.CreateOr(lhs.value, rhs.value); 
                break;
            case '^': 
                if (is_float)
                    error("Bitwise XOR not supported on floating-point types", *binary);
                result = m_builder.CreateXor(lhs.value, rhs.value); 
                break;
            case TokenType_LeftShift:
                if (is_float)
                    error("Left shift not supported on floating-point types", *binary);
                result = m_builder.CreateShl(lhs.value, rhs.value); 
                break;
            case TokenType_RightShift:
                if (is_float)
                    error("Right shift not supported on floating-point types", *binary);
                result = is_unsigned ? m_builder.CreateLShr(lhs.value, rhs.value) : m_builder.CreateAShr(lhs.value, rhs.value);
                break;
            case TokenType_EqualEqual: result = create_equality(lhs.value, rhs.value, is_float, true); result_type = TypeInfo(m_builder.getInt1Ty(), false); break;
            case TokenType_NotEqual: result = create_equality(lhs.value, rhs.value, is_float, false); result_type = TypeInfo(m_builder.getInt1Ty(), false); break;
            case '<': result = create_comparison(lhs.value, rhs.value, is_float, is_unsigned, CmpInst::ICMP_SLT, CmpInst::ICMP_ULT, CmpInst::FCMP_OLT); result_type = TypeInfo(m_builder.getInt1Ty(), false); break;
            case TokenType_LessEqual: result = create_comparison(lhs.value, rhs.value, is_float, is_unsigned, CmpInst::ICMP_SLE, CmpInst::ICMP_ULE, CmpInst::FCMP_OLE); result_type = TypeInfo(m_builder.getInt1Ty(), false); break;
            case '>': result = create_comparison(lhs.value, rhs.value, is_float, is_unsigned, CmpInst::ICMP_SGT, CmpInst::ICMP_UGT, CmpInst::FCMP_OGT); result_type = TypeInfo(m_builder.getInt1Ty(), false); break;
            case TokenType_GreaterEqual: result = create_comparison(lhs.value, rhs.value, is_float, is_unsigned, CmpInst::ICMP_SGE, CmpInst::ICMP_UGE, CmpInst::FCMP_OGE); result_type = TypeInfo(m_builder.getInt1Ty(), false); break;
            default: error("Unknown binary operator", *binary);
        }
        
        return TypedValue(result, result_type);
    }

    TypedValue evaluate_logical_expr(BinaryExpr* binary)
    {
        const bool is_and = binary->op == TokenType_AndAnd;

        TypedValue lhs = ensure_boolean_type(evaluate_r_value(binary->left.get()), *binary);

        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* lhs_bb = m_builder.GetInsertBlock();
        auto* rhs_bb = BasicBlock::Create(m_context, is_and ? "and.rhs" : "or.rhs", function);
        auto* end_bb = BasicBlock::Create(m_context, is_and ? "and.end" : "or.end", function);

        if (is_and)
            m_builder.CreateCondBr(lhs.value, rhs_bb, end_bb);
        else
            m_builder.CreateCondBr(lhs.value, end_bb, rhs_bb);

        m_builder.SetInsertPoint(rhs_bb);
        TypedValue rhs = ensure_boolean_type(evaluate_r_value(binary->right.get()), *binary);
        rhs_bb = m_builder.GetInsertBlock();
        m_builder.CreateBr(end_bb);

        m_builder.SetInsertPoint(end_bb);
        auto* phi = m_builder.CreatePHI(m_builder.getInt1Ty(), 2, is_and ? "and" : "or");
        phi->addIncoming(m_builder.getInt1(!is_and), lhs_bb);
        phi->addIncoming(rhs.value, rhs_bb);

        return TypedValue(phi, TypeInfo(m_builder.getInt1Ty(), false));
    }

    Type* pointer_step_type(const TypeInfo& type, const SrcLoc& line)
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

    std::optional<TypedValue> try_pointer_arithmetic(char op, TypedValue& lhs, TypedValue& rhs, const SrcLoc& line)
    {
        if (lhs.type.llvm_type->isPointerTy() && rhs.type.llvm_type->isIntegerTy() && (op == '+' || op == '-'))
        {
            rhs = cast_if_needed(rhs, TypeInfo(m_builder.getInt64Ty(), false));
            Value* offset = (op == '+') ? rhs.value : m_builder.CreateNeg(rhs.value);
            Value* result = m_builder.CreateGEP(pointer_step_type(lhs.type, line), lhs.value, offset);
            return TypedValue(result, lhs.type);
        }

        if (lhs.type.llvm_type->isIntegerTy() && rhs.type.llvm_type->isPointerTy() && op == '+')
        {
            lhs = cast_if_needed(lhs, TypeInfo(m_builder.getInt64Ty(), false));
            Value* result = m_builder.CreateGEP(pointer_step_type(rhs.type, line), rhs.value, lhs.value);
            return TypedValue(result, rhs.type);
        }

        if (lhs.type.llvm_type->isPointerTy() && rhs.type.llvm_type->isPointerTy() && op == '-')
        {
            Type* lhs_step = pointer_step_type(lhs.type, line);
            Type* rhs_step = pointer_step_type(rhs.type, line);
            if (m_module->getDataLayout().getTypeAllocSize(lhs_step) != m_module->getDataLayout().getTypeAllocSize(rhs_step))
                error("Cannot subtract pointers to types of different sizes", line);
            Value* diff = m_builder.CreatePtrDiff(lhs_step, lhs.value, rhs.value);
            return TypedValue(diff, TypeInfo(m_builder.getInt64Ty(), false));
        }

        return std::nullopt;
    }

    uint64_t evaluate_array_size(ExprNode* expr, const TypeNode& node)
    {
        TypedValue size = evaluate_constant_expr(expr);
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
        for (bool v : node->pointer_volatile)
            mentions_volatile = mentions_volatile || v;
        if (!mentions_volatile || node->is_function_type)
            return type;

        std::vector<bool> levels;
        levels.push_back(node->is_volatile);
        for (int i = 0; i < node->pointer_depth; i++)
            levels.push_back(i < (int)node->pointer_volatile.size() && node->pointer_volatile[i]);
        type.is_volatile = levels.back();
        type.pointee_volatile.assign(levels.rbegin() + 1, levels.rend());
        return type;
    }

    static void apply_deref_volatility(TypeInfo& target, const TypeInfo& pointer)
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
        if (!target.is_volatile && std::find(target.pointee_volatile.begin(), target.pointee_volatile.end(), true) == target.pointee_volatile.end())
            return;
        pointer.pointee_volatile.push_back(target.is_volatile);
        pointer.pointee_volatile.insert(pointer.pointee_volatile.end(), target.pointee_volatile.begin(), target.pointee_volatile.end());
    }

    std::vector<uint64_t> array_dims(TypeNode* node)
    {
        std::vector<uint64_t> dims;
        for (size_t i = 0; i < node->array_dimensions.size(); i++)
        {
            int dim = node->array_dimensions[i];
            if (dim == -2)
            {
                dims.push_back(evaluate_array_size(node->dimension_exprs[i].get(), *node));
                continue;
            }
            if (dim == -1)
            {
                if (node != m_flexible_field || i + 1 != node->array_dimensions.size())
                    error("Array size is missing: '[]' needs an array literal initializer, or must be the last "
                        "field of a struct", *node);
                dim = 0;
            }
            dims.push_back((uint64_t)dim);
        }
        return dims;
    }

    TypeInfo resolve_type_base(TypeNode* node)
    {
        if (node->is_function_type)
        {
            TypeInfo return_type = resolve_return_type(node->return_type.get());
            
            FunctionInfo func_info;
            func_info.is_var_arg = false;
            func_info.function = nullptr;

            std::vector<Type*> param_llvm_types;
            for (const auto& param_type : node->param_types)
            {
                TypeInfo param_info = adjust_param_type(resolve_type(param_type.get()));
                func_info.param_types.push_back(param_info);
                param_llvm_types.push_back(param_info.llvm_type);
            }

            func_info.return_type = return_type;
            
            auto* func_type = FunctionType::get(return_type.llvm_type, param_llvm_types, false);
            auto* func_ptr_type = m_builder.getPtrTy();

            if (!node->array_dimensions.empty())
            {
                Type* array_type = func_ptr_type;
                for (uint64_t dim : array_dims(node))
                    array_type = ArrayType::get(array_type, dim);
                return TypeInfo(array_type, false, node->is_const, func_type, std::make_shared<FunctionInfo>(func_info));
            }

            return TypeInfo(func_ptr_type, false, node->is_const, func_type, std::make_shared<FunctionInfo>(func_info));
        }
        
        if (!node->array_dimensions.empty())
        {
            TypeInfo base_type = resolve_simple_type(node);
            Type* type = base_type.llvm_type;
            for (uint64_t dim : array_dims(node))
                type = ArrayType::get(type, dim);
            TypeInfo array(type, base_type.is_unsigned, false, base_type.pointee_type, nullptr, base_type.pointer_const);
            array.base_const = base_type.base_const;
            return array;
        }
        
        return resolve_simple_type(node);
    }

    // Whether the variable itself is read-only: `const i32 x` or `char* const p`, but not `const char* s`.
    static bool is_top_level_const(const TypeNode* t)
    {
        if (!t)
            return false;
        if (t->pointer_depth > 0)
            return !t->pointer_const.empty() && t->pointer_const.back();
        return t->is_const;
    }

    TypeInfo apply_pointer_depth(TypeInfo base, TypeNode* node)
    {
        if (node->pointer_depth <= 0)
            return base;

        bool stacks = base.llvm_type->isPointerTy() && base.pointee_type && !base.function_info && !base.pointer_const.empty();
        Type* pointee_type = stacks ? base.pointee_type : base.llvm_type->isVoidTy() ? m_builder.getInt8Ty() : base.llvm_type;

        std::vector<bool> ptr_const = stacks ? base.pointer_const : std::vector<bool>{};
        ptr_const.insert(ptr_const.end(), node->pointer_const.begin(), node->pointer_const.end());
        bool top_level_const = !ptr_const.empty() ? ptr_const.back() : false;

        TypeInfo pointer(m_builder.getPtrTy(), base.is_unsigned, top_level_const, pointee_type, nullptr, ptr_const);
        pointer.base_const = stacks ? base.base_const : base.is_const;
        return pointer;
    }

    TypeInfo resolve_aliased_type(TypeNode* use_node, AliasDecl* alias)
    {
        if (std::find(m_types.alias_resolution_stack.begin(), m_types.alias_resolution_stack.end(), alias->name) != m_types.alias_resolution_stack.end())
        {
            std::string cycle;
            for (const auto& n : m_types.alias_resolution_stack)
                cycle += n + " -> ";
            cycle += alias->name;
            error("Circular type alias detected: " + cycle, *use_node);
        }

        m_types.alias_resolution_stack.push_back(alias->name);
        TypeInfo resolved;
        try
        {
            ScopeGuard guard(*this, alias->ns);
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

    TypeInfo resolve_simple_type(TypeNode* node)
    {
        Type* base_type = nullptr;
        bool is_unsigned = false;

        if (size_t dot = node->name.rfind('.'); dot != std::string::npos)
            if (const std::string module = node->name.substr(0, dot); m_ns->module_called(module).empty())
                throw make_error("Unknown type '" + node->name + "'", *node).with_label("module '" + module + "' is not imported")
                    .with_help("add 'import " + module + ";' at the top of the file");

        if (node->generic_args.empty())
        {
            auto binding_it = m_generics.type_bindings.find(node->name);
            if (binding_it != m_generics.type_bindings.end())
            {
                if (binding_it->second.generic_value)
                    error("'" + node->name + "' is a value parameter, not a type", *node);
                TypeInfo bound = apply_pointer_depth(binding_it->second, node);
                if (node->is_const)
                    bound.is_const = true;
                return bound;
            }

            base_type = get_builtin_type(node->name, is_unsigned);
        }
        else if (has_symbol(m_generics.enums, node->name))
            base_type = m_types.enums[instantiate_generic_enum(node->name, node->generic_args, *node)].tagged_type;
        else
            base_type = m_types.structs[instantiate_generic_struct(node->name, node->generic_args, *node)].type;
        
        if (!base_type)
        {
            if (StructInfo* info = find_symbol(m_types.structs, node->name))
                base_type = info->type;
        }
        
        if (!base_type)
        {
            if (EnumInfo* info = find_symbol(m_types.enums, node->name))
            {
                base_type = info->tagged_type ? info->tagged_type : info->base_type.llvm_type;
                is_unsigned = info->tagged_type ? false : info->base_type.is_unsigned;
                if (!info->tagged_type && node->pointer_depth == 0)
                {
                    TypeInfo type(base_type, is_unsigned, node->is_const, nullptr, nullptr, {});
                    type.enum_name = info->name;
                    return type;
                }
            }
        }

        if (!base_type)
        {
            if (AliasDecl** alias = find_symbol(m_types.aliases, node->name))
                return resolve_aliased_type(node, *alias);
        }

        if (!base_type && has_symbol(m_generics.structs, node->name))
            error("Generic struct '" + node->name + "' requires type arguments", *node);

        if (!base_type && has_symbol(m_generics.enums, node->name))
            error("Generic enum '" + node->name + "' requires type arguments", *node);

        if (!base_type)
            throw make_error("Unknown type '" + node->name + "'", *node).with_label("not found")
                .with_help(lookup_hint(node->name, true));
        
        if (node->pointer_depth > 0)
        {
            Type* pointee_type = base_type->isVoidTy() ? m_builder.getInt8Ty() : base_type;
            
            std::vector<bool> ptr_const = node->pointer_const;
            bool top_level_const = !ptr_const.empty() ? ptr_const.back() : false;

            TypeInfo pointer(m_builder.getPtrTy(), is_unsigned, top_level_const, pointee_type, nullptr, ptr_const);
            pointer.base_const = node->is_const;
            return pointer;
        }
        
        return TypeInfo(base_type, is_unsigned, node->is_const, nullptr, nullptr, {});
    }

    Type* get_builtin_type(const std::string& name, bool& out_is_unsigned)
    {
        static const std::unordered_map<std::string, std::function<Type*(IRBuilder<>&)>> type_map = {
            {"void", [](auto& b) { return b.getVoidTy(); }},
            {"bool", [](auto& b) { return b.getInt1Ty(); }},
            {"char", [](auto& b) { return b.getInt8Ty(); }},
            {"i8", [](auto& b) { return b.getInt8Ty(); }},
            {"i16", [](auto& b) { return b.getInt16Ty(); }},
            {"i32", [](auto& b) { return b.getInt32Ty(); }},
            {"i64", [](auto& b) { return b.getInt64Ty(); }},
            {"u8", [](auto& b) { return b.getInt8Ty(); }},
            {"u16", [](auto& b) { return b.getInt16Ty(); }},
            {"u32", [](auto& b) { return b.getInt32Ty(); }},
            {"u64", [](auto& b) { return b.getInt64Ty(); }},
            {"usize", [](auto& b) { return b.getInt64Ty(); }},
            {"ssize", [](auto& b) { return b.getInt64Ty(); }},
            {"f32", [](auto& b) { return b.getFloatTy(); }},
            {"f64", [](auto& b) { return b.getDoubleTy(); }},
            {"typeid", [](auto& b) { return b.getInt64Ty(); }}
        };
        
        auto it = type_map.find(name);
        if (it != type_map.end())
        {
            out_is_unsigned = (name[0] == 'u' && name != "void") || name == "typeid";
            return it->second(m_builder);
        }
        
        out_is_unsigned = false;
        return nullptr;
    }
    
    TypedValue null_value()
    {
        return TypedValue(ConstantPointerNull::get(m_builder.getPtrTy()),
            TypeInfo(m_builder.getPtrTy(), false, false, m_builder.getInt8Ty(), nullptr, {false}));
    }

    TypedValue cast_value(TypedValue value, TypeInfo target_type, const SrcLoc& line = {})
    {
        if (value.type == target_type)
            return TypedValue(value.value, target_type);

        if (is_any_type(target_type))
            return is_any_type(value.type) ? TypedValue(value.value, target_type) : box_any(value, line);
        
        Type* from_type = value.type.llvm_type;
        Type* to_type = target_type.llvm_type;

        if (target_type.function_info && !value.type.function_info)
        {
            if (isa<ConstantPointerNull>(value.value))
                return TypedValue(value.value, target_type);
            error("Cannot assign non-function pointer to function pointer", line);
        }

        if ((from_type->isStructTy() || from_type->isArrayTy()) && from_type == to_type)
            return TypedValue(value.value, target_type);

        if (from_type->isPointerTy() && to_type->isPointerTy())
        {
            if (value.type.pointee_type == target_type.pointee_type)
                return TypedValue(value.value, target_type);
            return TypedValue(m_builder.CreateBitCast(value.value, to_type), target_type);
        }
        
        if (from_type->isIntegerTy() && to_type->isIntegerTy())
        {
            unsigned from_bits = from_type->getIntegerBitWidth();
            unsigned to_bits = to_type->getIntegerBitWidth();
            
            if (from_bits < to_bits)
            {
                Value* result = (from_bits == 1 || value.type.is_unsigned)
                    ? m_builder.CreateZExt(value.value, to_type)
                    : m_builder.CreateSExt(value.value, to_type);
                return TypedValue(result, target_type);
            }
            else if (from_bits > to_bits)
            {
                return TypedValue(m_builder.CreateTrunc(value.value, to_type), target_type);
            }
            return TypedValue(value.value, target_type);
        }
        
        if (from_type->isFloatingPointTy() && to_type->isFloatingPointTy())
        {
            unsigned from_bits = from_type->getPrimitiveSizeInBits();
            unsigned to_bits = to_type->getPrimitiveSizeInBits();
            
            Value* result = (from_bits < to_bits)
                ? m_builder.CreateFPExt(value.value, to_type)
                : (from_bits > to_bits)
                    ? m_builder.CreateFPTrunc(value.value, to_type)
                    : value.value;
            return TypedValue(result, target_type);
        }
        
        if (from_type->isIntegerTy() && to_type->isFloatingPointTy())
        {
            Value* result = (from_type->isIntegerTy(1) || value.type.is_unsigned)
                ? m_builder.CreateUIToFP(value.value, to_type)
                : m_builder.CreateSIToFP(value.value, to_type);
            return TypedValue(result, target_type);
        }
        
        if (from_type->isFloatingPointTy() && to_type->isIntegerTy())
        {
            Value* result = target_type.is_unsigned
                ? m_builder.CreateFPToUI(value.value, to_type)
                : m_builder.CreateFPToSI(value.value, to_type);
            return TypedValue(result, target_type);
        }

        if (from_type->isIntegerTy() && to_type->isPointerTy())
        {
            Type* int_ptr = m_module->getDataLayout().getIntPtrType(to_type);
            Value* wide = value.type.is_unsigned || from_type->isIntegerTy(1)
                ? m_builder.CreateZExtOrTrunc(value.value, int_ptr)
                : m_builder.CreateSExtOrTrunc(value.value, int_ptr);
            return TypedValue(m_builder.CreateIntToPtr(wide, to_type), target_type);
        }

        if (from_type->isPointerTy() && to_type->isIntegerTy())
            return TypedValue(m_builder.CreatePtrToInt(value.value, to_type), target_type);
        
        throw mismatch_error(value.type, target_type, line);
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
        if (m_ns->path.empty())
            return name;
        const std::string prefix = m_ns->path + ".";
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

    diag::Error mismatch_error(const TypeInfo& found, const TypeInfo& expected, const SrcLoc& at) const
    {
        std::string from = type_display_name(found);
        std::string to = type_display_name(expected);
        auto e = make_error("Mismatched types: expected '" + to + "', found '" + from + "'", at)
            .with_label("this is '" + from + "'");
        Type* f = found.llvm_type;
        Type* t = expected.llvm_type;
        if (f->isVoidTy())
            e.with_help("this expression does not produce a value");
        else if (f->isStructTy() && t->isPointerTy() && expected.pointee_type == f)
            e.with_help("take its address with '&'");
        else if (f->isPointerTy() && t->isStructTy() && found.pointee_type == t)
            e.with_help("dereference it with '*'");
        else if (f->isPointerTy() && t->isArrayTy() && found.pointee_type == t->getArrayElementType())
            e.with_help("arrays are not copied; copy the elements, or wrap the array in a struct");
        return e;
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

    void check_const_conversion(const TypeInfo& from, const TypeInfo& to, const SrcLoc& line)
    {
        if (!from.llvm_type->isPointerTy() || !to.llvm_type->isPointerTy() || from.function_info || to.function_info)
            return;
        std::vector<bool> from_levels = pointee_const_levels(from);
        std::vector<bool> to_levels = pointee_const_levels(to);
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

    static std::vector<bool> pointee_const_levels(const TypeInfo& pointer)
    {
        std::vector<bool> levels{pointer.base_const};
        if (!pointer.pointer_const.empty())
            levels.insert(levels.end(), pointer.pointer_const.begin(), pointer.pointer_const.end() - 1);
        return levels;
    }

    void check_aggregate_copy(const TypeInfo& from, const TypeInfo& to, const SrcLoc& line)
    {
        if (from.copies_into(to))
            return;
        throw make_error("Cannot copy '" + type_display_name(from) + "' into '" + type_display_name(to) + "'", line)
            .with_label("the types differ");
    }

    TypedValue convert(TypedValue value, const TypeInfo& target_type, const SrcLoc& line)
    {
        Type* from_type = value.type.llvm_type;
        if ((from_type->isStructTy() || from_type->isArrayTy()) && from_type == target_type.llvm_type)
            check_aggregate_copy(value.type, target_type, line);
        check_const_conversion(value.type, target_type, line);
        return cast_if_needed(value, target_type, line);
    }

    TypedValue cast_if_needed(TypedValue value, const TypeInfo& target_type, const SrcLoc& line = {})
    {
        return (value.type != target_type) ? cast_value(value, target_type, line) : value;
    }

    TypedValue ensure_boolean_type(TypedValue value, const SrcLoc& line = {})
    {
        Type* type = value.type.llvm_type;

        if (type->isIntegerTy(1))
            return value;

        if (type->isIntegerTy())
        {
            Value* cmp = m_builder.CreateICmpNE(value.value, ConstantInt::get(type, 0));
            return TypedValue(cmp, TypeInfo(m_builder.getInt1Ty(), false));
        }

        if (type->isFloatingPointTy())
        {
            Value* cmp = m_builder.CreateFCmpUNE(value.value, ConstantFP::get(type, 0.0));
            return TypedValue(cmp, TypeInfo(m_builder.getInt1Ty(), false));
        }

        if (type->isPointerTy())
        {
            Value* cmp = m_builder.CreateICmpNE(
                value.value, ConstantPointerNull::get(cast<PointerType>(type)));
            return TypedValue(cmp, TypeInfo(m_builder.getInt1Ty(), false));
        }

        throw make_error("Expected a condition, found '" + type_display_name(value.type) + "'", line)
            .with_label("cannot be used as bool")
            .with_help("only bool, numbers and pointers can be tested; compare explicitly instead");
    }
    
    Variable lookup_variable(const std::string& name, const SrcLoc& line = {})
    {
        int32_t scope_idx = m_fn.current_scope;
        while (scope_idx >= 0)
        {
            Scope& scope = m_fn.scopes[scope_idx];
            std::string scoped_name = name + '.' + std::to_string(scope.id);
            if (m_fn.locals.find(scoped_name) != m_fn.locals.end())
            {
                Variable var = m_fn.locals[scoped_name];
                if (var.by_pointer)
                {
                    var.storage = m_builder.CreateLoad(m_builder.getPtrTy(), var.storage, name + ".addr");
                    var.by_pointer = false;
                }
                return var;
            }
            scope_idx = scope.parent;
        }
        
        if (Variable* global = find_symbol(m_globals.vars, name))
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
        if (auto it = m_types.tagged_enums.find(struct_type); it != m_types.tagged_enums.end())
            return it->second;
        return "<unknown>";
    }

    const TypeInfo* find_field_type_at_index(const StructInfo& info, unsigned index) const
    {
        for (const auto& [name, idx] : info.field_indices)
        {
            if (idx == index)
                return &info.field_types.at(name);
        }
        return nullptr;
    }

    LoopContext push_loop(BasicBlock* continue_target, BasicBlock* break_target)
    {
        LoopContext prev = m_fn.loop;
        m_fn.loop = {continue_target, break_target};
        return prev;
    }

    void pop_loop(const LoopContext& prev)
    {
        m_fn.loop = prev;
    }

    void create_unreachable_block()
    {
        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* unreachable_bb = BasicBlock::Create(m_context, "unreachable", function);
        m_builder.SetInsertPoint(unreachable_bb);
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

    Value* create_division(Value* lhs, Value* rhs, bool is_float, bool is_unsigned)
    {
        if (is_float)
            return m_builder.CreateFDiv(lhs, rhs);
        return is_unsigned ? m_builder.CreateUDiv(lhs, rhs) : m_builder.CreateSDiv(lhs, rhs);
    }

    Value* create_remainder(Value* lhs, Value* rhs, bool is_float, bool is_unsigned)
    {
        if (is_float)
            return m_builder.CreateFRem(lhs, rhs);
        return is_unsigned ? m_builder.CreateURem(lhs, rhs) : m_builder.CreateSRem(lhs, rhs);
    }

    Value* create_equality(Value* lhs, Value* rhs, bool is_float, bool equals)
    {
        if (is_float)
            return equals ? m_builder.CreateFCmpOEQ(lhs, rhs) : m_builder.CreateFCmpONE(lhs, rhs);
        return equals ? m_builder.CreateICmpEQ(lhs, rhs) : m_builder.CreateICmpNE(lhs, rhs);
    }

    Value* create_comparison(
        Value* lhs,
        Value* rhs,
        bool is_float,
        bool is_unsigned,
        CmpInst::Predicate signed_pred,
        CmpInst::Predicate unsigned_pred,
        CmpInst::Predicate float_pred
    )
    {
        if (is_float)
            return m_builder.CreateFCmp(float_pred, lhs, rhs);
        return is_unsigned 
            ? m_builder.CreateICmp(unsigned_pred, lhs, rhs)
            : m_builder.CreateICmp(signed_pred, lhs, rhs);
    }

    [[noreturn]] void error(const std::string& msg, const SrcLoc& at = {}, const std::string& help = {})
    {
        throw diag::Error(msg, at, m_module->getName().str()).with_help(help);
    }

    diag::Error make_error(const std::string& msg, const SrcLoc& at = {}) const
    {
        return diag::Error(msg, at, m_module->getName().str());
    }
    
    struct Imports
    {
        std::unordered_map<std::string, std::vector<ImportableDecl>> decl_index;
        std::unordered_set<const ASTNode*> decls;
        std::unordered_set<std::string> keys;
        std::unordered_map<std::string, std::string> private_keys;
        std::map<GlobalValue*, std::set<std::string>> owners;
    };

    struct TypeTables
    {
        std::unordered_map<std::string, StructInfo> structs;
        std::map<std::string, const StructDecl*> pending_struct_bodies;
        bool defer_struct_bodies = false;
        bool structs_registered = false;
        std::unordered_map<std::string, EnumInfo> enums;
        std::map<std::string, const EnumDecl*> pending_enum_bodies;
        std::unordered_map<Type*, std::string> tagged_enums;
        std::unordered_map<std::string, AliasDecl*> aliases;
        std::vector<std::string> alias_resolution_stack;
        StructType* any_type = nullptr;
    };

    struct Reflection
    {
        std::unordered_map<uint64_t, GlobalVariable*> globals;
        std::unordered_map<std::string, GlobalVariable*> strings;
        std::set<uint64_t> defined;
    };

    struct Generics
    {
        std::unordered_map<std::string, const StructDecl*> structs;
        std::unordered_map<std::string, const EnumDecl*> enums;
        std::unordered_map<std::string, std::vector<const ProcDecl*>> procs;
        std::map<std::pair<const ProcDecl*, std::string>, FunctionInfo> instances;
        std::vector<PendingInstance> pending_instances;
        std::unordered_map<std::string, TypeInfo> type_bindings;
    };

    struct Functions
    {
        std::unordered_map<std::string, std::vector<FunctionInfo>> overloads;
        std::unordered_map<const ProcDecl*, FunctionInfo> by_decl;
    };

    struct Globals
    {
        std::unordered_map<std::string, Variable> vars;
        std::vector<RuntimeGlobalInit> runtime_inits;
        std::unordered_map<std::string, const GlobalVarDecl*> pending_constants;
        std::set<std::string> declaring;
        bool allow_runtime_init = false;
    };

    struct FunctionState
    {
        std::unordered_map<std::string, Variable> locals;
        std::vector<Scope> scopes;
        uint32_t current_scope = 0;
        uint32_t scope_count = 0;
        LoopContext loop;
        std::unordered_set<const BinaryExpr*> condition_patterns;
        const ProcDecl* decl = nullptr;
    };

    LLVMContext& m_context;
    IRBuilder<> m_builder;
    std::unique_ptr<Module> m_module;
    const ModuleScope* m_ns = nullptr;
    const ModuleScope* m_unit_scope = nullptr;

    Imports m_imports;
    TypeTables m_types;
    Reflection m_reflect;
    Generics m_generics;
    Functions m_functions;
    Globals m_globals;
    FunctionState m_fn;
    const TypeNode* m_flexible_field = nullptr;
    int m_struct_depth = 0;
};