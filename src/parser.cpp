struct ASTNode : SrcLoc {
    virtual ~ASTNode() = default;
};

struct ModuleScope {
    std::string path;
    std::vector<std::string> usings;
    std::map<std::string, std::string> aliases;
    std::vector<std::string> inherited_usings;
    std::map<std::string, std::string> inherited_aliases;

    bool imports(const std::string& module) const
    {
        if (module == path || opens(module))
            return true;
        for (const auto* names : {&aliases, &inherited_aliases})
            for (const auto& [alias, target] : *names)
                if (target == module)
                    return true;
        return false;
    }

    bool opens(const std::string& module) const
    {
        return std::find(usings.begin(), usings.end(), module) != usings.end() ||
            std::find(inherited_usings.begin(), inherited_usings.end(), module) != inherited_usings.end();
    }

    std::vector<std::string> all_usings(void) const
    {
        std::vector<std::string> all = usings;
        all.insert(all.end(), inherited_usings.begin(), inherited_usings.end());
        return all;
    }

    std::map<std::string, std::string> all_aliases(void) const
    {
        std::map<std::string, std::string> all = aliases;
        all.insert(inherited_aliases.begin(), inherited_aliases.end());
        return all;
    }

    std::string module_called(const std::string& name) const
    {
        for (const auto* names : {&aliases, &inherited_aliases})
            if (auto alias = names->find(name); alias != names->end())
                return alias->second;
        return !name.empty() && imports(name) ? name : std::string();
    }
};

inline std::string qualify_name(const ModuleScope* ns, const std::string& name)
{
    return (!ns || ns->path.empty()) ? name : ns->path + "." + name;
}

struct AttributeNode : SrcLoc {
    std::string name;
    std::vector<Token> args;
};

typedef std::vector<AttributeNode> AttributeList;

inline const AttributeNode* find_attribute(const AttributeList& list, const std::string& name)
{
    for (const auto& attr : list)
        if (attr.name == name)
            return &attr;
    return nullptr;
}

inline bool has_attribute(const AttributeList& list, const std::string& name)
{
    return find_attribute(list, name) != nullptr;
}

struct ExprNode;

struct TypeNode : ASTNode {
    std::string name;
    std::vector<int> array_dimensions;
    std::vector<std::unique_ptr<ExprNode>> dimension_exprs;
    
    std::unique_ptr<TypeNode> return_type;
    std::vector<std::unique_ptr<TypeNode>> param_types;
    std::vector<std::unique_ptr<TypeNode>> generic_args;
    std::unique_ptr<ExprNode> value;
    std::vector<bool> pointer_const;
    std::vector<bool> pointer_volatile;
    int pointer_depth = 0;
    bool is_const = false;
    bool is_volatile = false;
    bool is_function_type = false;
};

struct ExprNode : ASTNode {
    virtual ~ExprNode() = default;
    bool parenthesized = false;
};

struct BinaryExpr : ExprNode {
    std::unique_ptr<ExprNode> left, right;
    uint16_t op;
};

struct UnaryExpr : ExprNode {
    std::unique_ptr<ExprNode> operand;
    char op;
    bool is_prefix;
};

struct IncDecExpr : ExprNode {
    std::unique_ptr<ExprNode> operand;
    bool is_increment;
    bool is_prefix;
};

enum class NumberType {
    I32,
    I64,
    U32,
    U64,
    F32,
    F64
};

struct NumberLiteral : ExprNode {
    std::string value;
    std::string numeric_part;
    NumberType type;
};

struct StringLiteral : ExprNode {
    std::string value;
};

struct CharLiteral : ExprNode {
    std::string value;
};

struct BoolLiteral : ExprNode {
    bool value;
};

struct NullLiteral : ExprNode { };

struct Identifier : ExprNode {
    std::string name;
    std::vector<std::unique_ptr<TypeNode>> generic_args;
};

struct CallExpr : ExprNode {
    std::unique_ptr<ExprNode> callee;
    std::vector<std::unique_ptr<ExprNode>> args;
};

struct ArrayAccess : ExprNode {
    std::unique_ptr<ExprNode> array;
    std::unique_ptr<ExprNode> index;
};

struct MemberAccess : ExprNode {
    std::unique_ptr<ExprNode> object;
    std::string member;
    std::vector<std::unique_ptr<TypeNode>> generic_args;
};

struct FieldInit {
    SrcLoc loc;
    std::string name;
    std::unique_ptr<ExprNode> value;
};

struct StructInit : ExprNode {
    std::string type_name;
    std::vector<std::unique_ptr<TypeNode>> type_args;
    std::vector<FieldInit> fields;
};

struct SizeofExpr : ExprNode {
    std::unique_ptr<TypeNode> type;
    std::unique_ptr<ExprNode> operand;
};

struct NewExpr : ExprNode {
    std::unique_ptr<TypeNode> type;
    std::unique_ptr<ExprNode> count;
};

struct StmtNode : ASTNode {
    virtual ~StmtNode() = default;
};

struct VarDecl : StmtNode {
    std::string name;
    std::unique_ptr<TypeNode> type;
    std::unique_ptr<ExprNode> init;
};

struct GlobalVarDecl : StmtNode {
    std::string name;
    std::unique_ptr<TypeNode> type;
    std::unique_ptr<ExprNode> init;
    AttributeList attributes;
    const ModuleScope* ns = nullptr;
    bool is_pub = false;
    bool is_extern = false;
};

struct StaticAssertStmt : StmtNode {
    std::unique_ptr<ExprNode> condition;
    std::string message;
    AttributeList attributes;
    const ModuleScope* ns = nullptr;
};

struct ExprStmt : StmtNode {
    std::unique_ptr<ExprNode> expr;
};

struct CastExpr : ExprNode {
    std::unique_ptr<TypeNode> target_type;
    std::unique_ptr<ExprNode> operand;
};

struct ReturnStmt : StmtNode {
    std::unique_ptr<ExprNode> value;
};

struct TypeofExpr : ExprNode {
    std::unique_ptr<ExprNode> operand;
    std::unique_ptr<TypeNode> type;
};

struct TypeinfoExpr : TypeofExpr {};

struct SpreadExpr : ExprNode {
    std::unique_ptr<ExprNode> operand;
};

struct TernaryExpr : ExprNode {
    std::unique_ptr<ExprNode> condition;
    std::unique_ptr<ExprNode> then_expr;
    std::unique_ptr<ExprNode> else_expr;
};

struct FreeStmt : StmtNode {
    std::unique_ptr<ExprNode> value;
};

struct BreakStmt : StmtNode { };

struct ContinueStmt : StmtNode { };

struct BlockStmt : StmtNode {
    std::vector<std::unique_ptr<StmtNode>> statements;
};

struct IfStmt : StmtNode {
    std::unique_ptr<ExprNode> condition;
    std::unique_ptr<BlockStmt> then_branch, else_branch;
};

struct WhileStmt : StmtNode {
    std::unique_ptr<ExprNode> condition;
    std::unique_ptr<BlockStmt> then_branch;
};

struct DoWhileStmt : StmtNode {
    std::unique_ptr<ExprNode> condition;
    std::unique_ptr<BlockStmt> then_branch;
};

struct ForStmt : StmtNode {
    std::unique_ptr<VarDecl> init_decl;
    std::unique_ptr<ExprNode> init_expr;
    std::unique_ptr<ExprNode> condition;
    std::unique_ptr<ExprNode> increment;
    std::unique_ptr<BlockStmt> body;
};

typedef std::vector<std::unique_ptr<TypeNode>> GenericConstraint;

struct StructField {
    SrcLoc loc;
    std::string name;
    std::unique_ptr<TypeNode> type;
    std::unique_ptr<ExprNode> default_value;
    AttributeList attributes;
};

struct StructDecl : ASTNode {
    std::string name;
    std::vector<std::string> generic_params;
    std::vector<GenericConstraint> generic_constraints;
    std::vector<std::unique_ptr<TypeNode>> generic_value_types;
    std::vector<std::unique_ptr<StructField>> fields;
    AttributeList attributes;
    const ModuleScope* ns = nullptr;
    bool is_pub = false;
};

struct EnumValue
{
    SrcLoc loc;
    std::string name;
    std::unique_ptr<ExprNode> expr;
    std::vector<std::unique_ptr<TypeNode>> payload;
    std::vector<std::string> payload_names;
};

struct EnumDecl : ASTNode
{
    std::string name;
    std::vector<std::string> generic_params;
    std::vector<GenericConstraint> generic_constraints;
    std::vector<std::unique_ptr<TypeNode>> generic_value_types;
    std::vector<EnumValue> values;
    std::unique_ptr<TypeNode> base_type;
    AttributeList attributes;
    const ModuleScope* ns = nullptr;
    bool is_pub = false;

    bool is_tagged() const
    {
        for (const auto& v : values)
            if (!v.payload.empty())
                return true;
        return false;
    }
};

struct MatchCase
{
    std::vector<std::unique_ptr<ExprNode>> values;
    std::unique_ptr<BlockStmt> body;
    std::vector<std::string> bindings;
    bool has_bindings = false;
    bool is_else = false;
};

struct MatchStmt : StmtNode {
    std::unique_ptr<ExprNode> value;
    std::vector<std::unique_ptr<MatchCase>> cases;
};

inline void find_condition_patterns(const ExprNode* cond, std::vector<const CallExpr*>& out)
{
    auto* b = dynamic_cast<const BinaryExpr*>(cond);
    if (!b)
        return;
    if (b->op == TokenType_AndAnd)
    {
        find_condition_patterns(b->left.get(), out);
        find_condition_patterns(b->right.get(), out);
        return;
    }
    if (b->op != TokenType_Is)
        return;
    auto* call = dynamic_cast<const CallExpr*>(b->right.get());
    if (call && dynamic_cast<const MemberAccess*>(call->callee.get()))
        out.push_back(call);
}

inline const Identifier* pattern_binding(const ExprNode* arg, bool* by_ref = nullptr)
{
    bool ref = false;
    if (auto* u = dynamic_cast<const UnaryExpr*>(arg); u && u->op == '&' && u->is_prefix)
    {
        ref = true;
        arg = u->operand.get();
    }
    auto* id = dynamic_cast<const Identifier*>(arg);
    if (!id || id->parenthesized || !id->generic_args.empty() || id->name.find('.') != std::string::npos)
        return nullptr;
    if (by_ref)
        *by_ref = ref;
    return id;
}

struct Parameter {
    SrcLoc loc;
    std::string name;
    std::unique_ptr<TypeNode> type;
    std::unique_ptr<ExprNode> default_value;
    bool is_variadic = false;
};

struct ProcDecl : ASTNode {
    std::string name;
    std::vector<std::string> generic_params;
    std::vector<GenericConstraint> generic_constraints;
    std::vector<std::unique_ptr<TypeNode>> generic_value_types;
    std::vector<Parameter> params;
    std::unique_ptr<TypeNode> return_type;
    std::unique_ptr<BlockStmt> body;
    AttributeList attributes;
    const ModuleScope* ns = nullptr;
    bool is_pub = false;
    bool is_extern = false;
    bool is_c_abi = false;
    bool is_vararg = false;

    bool has_variadic_param() const { return !params.empty() && params.back().is_variadic; }
};

struct UsingDecl : ASTNode {
    std::string name;
    std::string alias;
    bool is_pub = false;
};

struct RequireDecl : ASTNode {
    std::string library;
    AttributeList attributes;
};

struct AliasDecl : ASTNode {
    std::string name;
    std::unique_ptr<TypeNode> target;
    AttributeList attributes;
    const ModuleScope* ns = nullptr;
    bool is_pub = false;
};

struct AttrDef : ASTNode {
    std::string name;
    std::vector<std::string> params;
    AttributeList attributes;
    bool is_pub = false;
};

struct ModuleAST : ASTNode {
    std::unique_ptr<ModuleScope> scope;
    std::vector<std::unique_ptr<UsingDecl>> usings;
    std::vector<std::unique_ptr<StructDecl>> structs;
    std::vector<std::unique_ptr<EnumDecl>> enums;
    std::vector<std::unique_ptr<AliasDecl>> aliases;
    std::vector<std::unique_ptr<GlobalVarDecl>> globals;
    std::vector<std::unique_ptr<ProcDecl>> procs;
    std::vector<std::unique_ptr<RequireDecl>> requires_;
    std::vector<std::unique_ptr<StaticAssertStmt>> static_asserts;
    std::vector<std::unique_ptr<AttrDef>> attrdefs;
    AttributeList attributes;
};

template <typename Lookup, typename Conflict>
void inherit_usings(ModuleAST& module, const Lookup& find_module, const Conflict& on_conflict)
{
    ModuleScope& scope = *module.scope;
    scope.inherited_usings.clear();
    scope.inherited_aliases.clear();

    std::set<std::string> visited = {scope.path};
    for (const auto& own : module.usings)
    {
        std::vector<std::string> pending = {own->name};
        while (!pending.empty())
        {
            const std::string path = std::move(pending.back());
            pending.pop_back();
            const ModuleAST* from = visited.insert(path).second ? find_module(path) : nullptr;
            if (!from)
                continue;
            for (const auto& use : from->usings)
            {
                if (!use->is_pub)
                    continue;
                pending.push_back(use->name);
                if (use->alias == "*")
                {
                    if (use->name != scope.path && !scope.opens(use->name))
                        scope.inherited_usings.push_back(use->name);
                }
                else if (!scope.aliases.count(use->alias))
                {
                    auto [it, inserted] = scope.inherited_aliases.emplace(use->alias, use->name);
                    if (!inserted && it->second != use->name)
                        on_conflict(*own, use->alias, it->second, use->name);
                }
            }
        }
    }
}

class AttributeResolver
{
public:
    enum DeclKind { Decl_Proc, Decl_Struct, Decl_Enum, Decl_Global, Decl_Require, Decl_Field, Decl_Module };

    static bool is_builtin(const std::string& name)
    {
        return name == "align" || name == "callconv" || name == "feat" ||
               name == "noreturn" || name == "inline" || name == "thread_local" || name == "packed" || name == "tag";
    }

    static bool is_known_call_conv(const std::string& name)
    {
        static const std::set<std::string> names = {
            "c", "cdecl", "stdcall", "fastcall", "vectorcall", "thiscall", "win64", "sysv"
        };
        return names.count(name) > 0;
    }

    static uint64_t align_value(const AttributeNode& attr)
    {
        return std::stoull(attr.args[0].value, nullptr, 0);
    }

    AttributeResolver(std::map<std::string, std::unique_ptr<ModuleAST>>& modules, const std::string& builtin_module)
        : m_modules(modules), m_builtin_module(builtin_module) {}

    void resolve_all(void)
    {
        for (auto& [name, module] : m_modules)
            for (const auto& def : module->attrdefs)
            {
                if (is_builtin(def->name))
                    fail("Cannot redefine builtin attribute '@" + def->name + "'", *def, name);
                m_def_module[def.get()] = name;
            }

        for (auto& [name, module] : m_modules)
            m_scopes[name] = collect_visible(name);

        for (auto& [name, module] : m_modules)
        {
            resolve(module->attributes, Decl_Module, name);
            for (auto& d : module->procs)
                resolve(d->attributes, Decl_Proc, name);
            for (auto& d : module->structs)
            {
                resolve(d->attributes, Decl_Struct, name);
                for (auto& f : d->fields)
                    resolve(f->attributes, Decl_Field, name);
            }
            for (auto& d : module->enums)
                resolve(d->attributes, Decl_Enum, name);
            for (auto& d : module->globals)
                resolve(d->attributes, Decl_Global, name);
            for (auto& d : module->requires_)
                resolve(d->attributes, Decl_Require, name);
            for (auto& d : module->static_asserts)
                resolve(d->attributes, Decl_Require, name);

            for (auto& def : module->attrdefs)
                if (def->params.empty())
                {
                    AttributeList out;
                    std::vector<const AttrDef*> stack;
                    AttributeNode use;
                    static_cast<SrcLoc&>(use) = *def;
                    use.name = def->name;
                    expand(use, m_scopes[name], stack, name, out);
                }
        }
    }

private:
    using DefMap = std::unordered_map<std::string, const AttrDef*>;

    std::map<std::string, std::unique_ptr<ModuleAST>>& m_modules;
    std::string m_builtin_module;
    std::unordered_map<const AttrDef*, std::string> m_def_module;
    std::unordered_map<std::string, DefMap> m_scopes;

    [[noreturn]] static void fail(
        const std::string& msg,
        const SrcLoc& at,
        const std::string& module,
        const std::string& help = {}
    )
    {
        throw diag::Error(msg, at, module).with_help(help);
    }

    static void add_def(DefMap& map, const AttrDef* def, const SrcLoc& at, const std::string& module)
    {
        auto [it, inserted] = map.emplace(def->name, def);
        if (!inserted && it->second != def)
            throw diag::Error("Attribute '@" + def->name + "' is defined in more than one visible module", at, module)
                .with_note("one definition is here", *it->second)
                .with_note("another is here", *def);
    }

    DefMap collect_visible(const std::string& unit_name)
    {
        DefMap map;
        const ModuleScope& self = *m_modules.at(unit_name)->scope;
        for (const auto& [name, unit] : m_modules)
        {
            const std::string& module = unit->scope->path;
            const bool same_module = name == unit_name || (!module.empty() && module == self.path);
            if (!same_module && name != m_builtin_module && !self.imports(module))
                continue;
            for (const auto& def : unit->attrdefs)
                if (same_module || def->is_pub)
                    add_def(map, def.get(), *def, unit_name);
        }
        return map;
    }

    static void validate_builtin(const AttributeNode& attr, const std::string& module)
    {
        auto expect_args = [&](size_t n) {
            if (attr.args.size() != n)
                fail("Attribute '@" + attr.name + "' expects " + std::to_string(n) + " argument(s)", attr, module);
        };

        if (attr.name == "noreturn" || attr.name == "inline" || attr.name == "thread_local" || attr.name == "packed")
            expect_args(0);
        else if (attr.name == "tag")
        {
            expect_args(1);
            if (attr.args[0].type != TokenType_String)
                fail("'@tag' expects a string, got '" + attr.args[0].value + "'", attr, module);
        }
        else if (attr.name == "align")
        {
            expect_args(1);
            uint64_t value = 0;
            if (attr.args[0].type == TokenType_Number)
            {
                try { value = align_value(attr); } catch (...) { value = 0; }
            }
            if (value == 0 || (value & (value - 1)) != 0)
                fail("'@align' expects a power-of-two integer, got '" + attr.args[0].value + "'", attr, module);
        }
        else if (attr.name == "callconv")
        {
            expect_args(1);
            const Token& arg = attr.args[0];
            if ((arg.type != TokenType_String && arg.type != TokenType_Identifier) || !is_known_call_conv(arg.value))
                fail("Unknown calling convention '" + arg.value + "'", attr, module,
                     "expected one of: c, cdecl, stdcall, fastcall, vectorcall, thiscall, win64, sysv");
        }
        else if (attr.name == "feat")
        {
            if (attr.args.empty())
                fail("'@feat' expects at least one feature name", attr, module);
            for (const auto& arg : attr.args)
                if (arg.type != TokenType_Identifier && arg.type != TokenType_String)
                    fail("'@feat' arguments must be feature names, got '" + arg.value + "'", attr, module);
        }
    }

    void expand(
        const AttributeNode& attr,
        const DefMap& scope,
        std::vector<const AttrDef*>& stack,
        const std::string& module,
        AttributeList& out
    )
    {
        if (is_builtin(attr.name))
        {
            validate_builtin(attr, module);
            out.push_back(attr);
            return;
        }

        auto it = scope.find(attr.name);
        if (it == scope.end())
        {
            std::vector<std::string> known = {"align", "callconv", "feat", "noreturn", "inline", "thread_local", "packed", "tag"};
            for (const auto& [name, d] : scope)
                known.push_back(name);
            std::string best = diag::closest(attr.name, known);
            fail("Unknown attribute '@" + attr.name + "'", attr, module,
                 best.empty() ? "define it with 'attrdef @" + attr.name + " = ...;'" : "did you mean '@" + best + "'?");
        }

        const AttrDef* def = it->second;
        if (std::find(stack.begin(), stack.end(), def) != stack.end())
            fail("Attribute '@" + attr.name + "' is defined in terms of itself", attr, module);
        if (attr.args.size() != def->params.size())
            fail("Attribute '@" + attr.name + "' expects " + std::to_string(def->params.size()) +
                 " argument(s), got " + std::to_string(attr.args.size()), attr, module);

        stack.push_back(def);
        const DefMap& def_scope = m_scopes.at(m_def_module.at(def));
        for (const auto& inner : def->attributes)
        {
            AttributeNode copy = inner;
            static_cast<SrcLoc&>(copy) = attr;
            for (auto& arg : copy.args)
            {
                if (arg.type != TokenType_Identifier)
                    continue;
                auto p = std::find(def->params.begin(), def->params.end(), arg.value);
                if (p != def->params.end())
                    arg = attr.args[p - def->params.begin()];
            }
            expand(copy, def_scope, stack, module, out);
        }
        stack.pop_back();
    }

    void resolve(AttributeList& attributes, DeclKind kind, const std::string& module)
    {
        if (attributes.empty())
            return;

        AttributeList out;
        for (const auto& attr : attributes)
        {
            std::vector<const AttrDef*> stack;
            expand(attr, m_scopes.at(module), stack, module, out);
        }

        static const char* kind_names[] = { "functions", "structs", "enums", "global variables", "require declarations", "struct fields", "module declarations" };
        for (size_t i = 0; i < out.size(); i++)
        {
            const AttributeNode& attr = out[i];
            bool allowed = (attr.name == "feat" && kind != Decl_Field) ||
                (attr.name == "align" && (kind == Decl_Proc || kind == Decl_Struct || kind == Decl_Global || kind == Decl_Field)) ||
                (attr.name == "thread_local" && kind == Decl_Global) ||
                (attr.name == "packed" && kind == Decl_Struct) ||
                (attr.name == "tag" && kind == Decl_Field) ||
                (kind == Decl_Proc && (attr.name == "callconv" || attr.name == "noreturn" || attr.name == "inline"));
            if (!allowed)
                fail("Attribute '@" + attr.name + "' cannot be applied to " + kind_names[kind], attr, module);

            if (attr.name != "feat")
                for (size_t j = 0; j < i; j++)
                    if (out[j].name == attr.name)
                        fail("Duplicate attribute '@" + attr.name + "'", attr, module);
        }

        attributes = std::move(out);
    }
};

class AttributeFilter
{
public:
    AttributeFilter(const std::set<std::string>& flags)
        : m_flags(flags) {}

    void filter_module(ModuleAST& module) const
    {
        if (!should_keep_item(module.attributes))
        {
            module.structs.clear();
            module.enums.clear();
            module.procs.clear();
            module.requires_.clear();
            module.static_asserts.clear();
            module.globals.clear();
            module.aliases.clear();
            return;
        }
        filter_items(module.structs);
        filter_items(module.enums);
        filter_items(module.procs);
        filter_items(module.requires_);
        filter_items(module.static_asserts);
        filter_items(module.globals);
        filter_items(module.aliases);
    }

private:
    const std::set<std::string> &m_flags;

    bool should_keep_item(const AttributeList& attributes) const
    {
        for (const auto& attr : attributes)
        {
            if (attr.name != "feat")
                continue;
            for (const auto& flag : attr.args)
                if (m_flags.find(flag.value) == m_flags.end())
                    return false;
        }

        return true;
    }

    template <typename T>
    void filter_items(std::vector<std::unique_ptr<T>>& items) const
    {
        items.erase(
            std::remove_if(items.begin(), items.end(),
                [&](const std::unique_ptr<T>& item)
                {
                    return !should_keep_item(item->attributes);
                }),
            items.end());
    }
};

class ModuleResolver
{
public:
    ModuleResolver(
        std::map<std::string, std::unique_ptr<ModuleAST>>& modules,
        const std::string& builtin_module,
        std::set<std::string> available = {}
    )
        : m_modules(modules), m_builtin_module(builtin_module), m_available(std::move(available)) {}

    void resolve_all(void)
    {
        std::set<std::string> known;
        for (auto& [name, module] : m_modules)
        {
            m_unit_name = &name;
            known.insert(module->scope->path);
            for (const auto& decl : module->globals)
                m_globals[module->scope->path][decl->name] |= decl->is_pub;
        }
        m_available.insert(known.begin(), known.end());

        for (auto& [name, module] : m_modules)
        {
            m_unit_name = &name;
            m_scope = module->scope.get();

            for (const auto& use : module->usings)
                if (!known.count(use->name))
                {
                    throw diag::Error("Unknown module '" + use->name + "'", *use, name).with_label("not found")
                        .with_help(unknown_module_help(use->name));
                }

            inherit_usings(*module, [&](const std::string& path) -> const ModuleAST* {
                auto it = m_modules.find(path);
                return it == m_modules.end() ? nullptr : it->second.get();
            }, [&](const UsingDecl& use, const std::string& alias, const std::string& a, const std::string& b) {
                throw diag::Error("'" + alias + "' could be module '" + a + "' or '" + b + "'", use, name)
                    .with_label("brings in another '" + alias + "'")
                    .with_help("choose one with 'import " + a + " as " + alias + ";' in this file");
            });

            for (auto& decl : module->globals)
                rewrite_expr(decl->init);
            for (auto& decl : module->structs)
                for (auto& field : decl->fields)
                    rewrite_expr(field->default_value);
            for (auto& decl : module->enums)
                for (auto& value : decl->values)
                    rewrite_expr(value.expr);
            for (auto& proc : module->procs)
            {
                for (auto& param : proc->params)
                    rewrite_expr(param.default_value);
                if (!proc->body)
                    continue;

                m_locals.emplace_back();
                for (const auto& param : proc->params)
                    m_locals.back().insert(param.name);
                rewrite_block(proc->body.get());
                m_locals.pop_back();
            }
        }
    }

    static void check_duplicates(const std::map<std::string, std::unique_ptr<ModuleAST>>& modules)
    {
        struct Seen { const std::string* unit; SrcLoc at; bool is_proc; };
        std::unordered_map<std::string, Seen> seen;

        for (const auto& [name, module] : modules)
        {
            auto add = [&](const auto& decl, bool is_proc) {
                std::string key = qualify_name(decl->ns, decl->name);
                auto [it, inserted] = seen.emplace(key, Seen{&name, *decl, is_proc});
                if (inserted || (is_proc && it->second.is_proc))
                    return;
                SrcLoc prev = it->second.at;
                if (!prev.unit)
                    prev.unit = it->second.unit;
                throw diag::Error("'" + decl->name + "' is already declared", *decl, name)
                    .with_label("redeclared here")
                    .with_note("'" + decl->name + "' was first declared here", prev)
                    .with_help(is_proc ? "functions can share a name only when their parameter types differ"
                                       : "rename one of them");
            };
            for (const auto& decl : module->structs)
                add(decl, false);
            for (const auto& decl : module->enums)
                add(decl, false);
            for (const auto& decl : module->aliases)
                add(decl, false);
            for (const auto& decl : module->globals)
                add(decl, false);
            for (const auto& decl : module->procs)
                add(decl, true);
        }
    }

private:
    std::map<std::string, std::unique_ptr<ModuleAST>>& m_modules;
    std::string m_builtin_module;
    std::set<std::string> m_available;
    std::vector<std::set<std::string>> m_locals;
    const ModuleScope* m_scope = nullptr;
    std::map<std::string, std::map<std::string, bool>> m_globals;
    const std::string* m_unit_name = nullptr;

    [[noreturn]] void fail(const std::string& msg, const SrcLoc& at) const
    {
        throw diag::Error(msg, at, *m_unit_name);
    }

    bool is_local(const std::string& name) const
    {
        for (const auto& scope : m_locals)
            if (scope.count(name))
                return true;
        return false;
    }

    [[noreturn]] void fail_not_imported(const std::string& module, const SrcLoc& at) const
    {
        throw diag::Error("Module '" + module + "' is not imported", at, *m_unit_name)
            .with_help(m_available.count(module) ? "add 'import " + module + ";' at the top of the file"
                                                 : unknown_module_help(module));
    }

    std::string unknown_module_help(const std::string& name) const
    {
        for (const auto& module : m_available)
            if (module.size() > name.size() && module.compare(module.size() - name.size() - 1, std::string::npos, "." + name) == 0)
                return "did you mean 'import " + module + ";'?";
        for (const auto& module : m_available)
            if (module.rfind(name + ".", 0) == 0)
                return "'" + name + "' is a folder; name a module in it, such as 'import " + module + ";'";
        std::string hint = diag::did_you_mean(name, m_available);
        std::string path = name;
        std::replace(path.begin(), path.end(), '.', '/');
        return hint.empty() ? "a module is named by its file: no '" + path + ".floof' was given to the compiler" : hint;
    }

    bool is_global(const std::string& name) const
    {
        auto declares = [&](const std::string& module, bool only_pub) {
            auto globals = m_globals.find(module);
            if (globals == m_globals.end())
                return false;
            auto global = globals->second.find(name);
            return global != globals->second.end() && (global->second || !only_pub);
        };
        if (declares(m_scope->path, false))
            return true;
        for (const auto& module : m_scope->all_usings())
            if (declares(module, true))
                return true;
        return false;
    }

    void collapse_qualified_name(std::unique_ptr<ExprNode>& expr)
    {
        std::vector<MemberAccess*> chain;
        ExprNode* node = expr.get();
        while (auto* member = dynamic_cast<MemberAccess*>(node))
        {
            chain.push_back(member);
            node = member->object.get();
        }
        std::reverse(chain.begin(), chain.end());

        auto* root = dynamic_cast<Identifier*>(node);
        if (!root || !root->generic_args.empty() || is_local(root->name))
            return;

        std::vector<std::string> prefixes = {root->name};
        for (size_t i = 0; i + 1 < chain.size() && chain[i]->generic_args.empty(); i++)
            prefixes.push_back(prefixes.back() + "." + chain[i]->member);

        const bool hidden = is_global(root->name);
        size_t found = prefixes.size();
        while (found > 0)
        {
            const std::string& prefix = prefixes[found - 1];
            if (m_scope->aliases.count(prefix) || (!hidden && !m_scope->module_called(prefix).empty()))
                break;
            found--;
        }
        if (found == 0)
        {
            if (!hidden)
                for (size_t i = prefixes.size(); i-- > 1;)
                    if (m_available.count(prefixes[i]))
                        fail_not_imported(prefixes[i], *chain[i]);
            return;
        }

        MemberAccess* target = chain[found - 1];
        auto qualified = std::make_unique<Identifier>();
        static_cast<SrcLoc&>(*qualified) = *target;
        qualified->name = prefixes[found - 1] + "." + target->member;
        qualified->generic_args = std::move(target->generic_args);

        if (chain.size() > found)
            chain[found]->object = std::move(qualified);
        else
            expr = std::move(qualified);
    }

    void rewrite_expr(std::unique_ptr<ExprNode>& expr)
    {
        if (!expr)
            return;

        if (dynamic_cast<MemberAccess*>(expr.get()))
            collapse_qualified_name(expr);

        ExprNode* node = expr.get();
        if (auto* e = dynamic_cast<MemberAccess*>(node))
        {
            if (!e->generic_args.empty())
                fail("Type arguments can only be given to a function, but '" + e->member + "' is a member", *e);
            rewrite_expr(e->object);
        }
        else if (auto* e = dynamic_cast<BinaryExpr*>(node))
        {
            rewrite_expr(e->left);
            rewrite_expr(e->right);
        }
        else if (auto* e = dynamic_cast<UnaryExpr*>(node))
            rewrite_expr(e->operand);
        else if (auto* e = dynamic_cast<IncDecExpr*>(node))
            rewrite_expr(e->operand);
        else if (auto* e = dynamic_cast<CallExpr*>(node))
        {
            rewrite_expr(e->callee);
            for (auto& arg : e->args)
                rewrite_expr(arg);
        }
        else if (auto* e = dynamic_cast<ArrayAccess*>(node))
        {
            rewrite_expr(e->array);
            rewrite_expr(e->index);
        }
        else if (auto* e = dynamic_cast<StructInit*>(node))
        {
            if (size_t dot = e->type_name.rfind('.'); dot != std::string::npos)
                if (const std::string module = e->type_name.substr(0, dot); m_scope->module_called(module).empty())
                    fail_not_imported(module, *e);
            for (auto& field : e->fields)
                rewrite_expr(field.value);
        }
        else if (auto* e = dynamic_cast<NewExpr*>(node))
            rewrite_expr(e->count);
        else if (auto* e = dynamic_cast<CastExpr*>(node))
            rewrite_expr(e->operand);
        else if (auto* e = dynamic_cast<TypeofExpr*>(node))
            rewrite_expr(e->operand);
        else if (auto* e = dynamic_cast<SizeofExpr*>(node))
            rewrite_expr(e->operand);
        else if (auto* e = dynamic_cast<SpreadExpr*>(node))
            rewrite_expr(e->operand);
        else if (auto* e = dynamic_cast<TernaryExpr*>(node))
        {
            rewrite_expr(e->condition);
            rewrite_expr(e->then_expr);
            rewrite_expr(e->else_expr);
        }
    }

    static std::set<std::string> condition_names(const ExprNode* cond)
    {
        std::vector<const CallExpr*> patterns;
        find_condition_patterns(cond, patterns);
        std::set<std::string> names;
        for (const auto* call : patterns)
            for (const auto& arg : call->args)
                if (auto* id = pattern_binding(arg.get()))
                    names.insert(id->name);
        return names;
    }

    void rewrite_block(BlockStmt* block)
    {
        if (!block)
            return;
        m_locals.emplace_back();
        for (auto& stmt : block->statements)
            rewrite_stmt(stmt.get());
        m_locals.pop_back();
    }

    void rewrite_var_decl(VarDecl* decl)
    {
        rewrite_expr(decl->init);
        m_locals.back().insert(decl->name);
    }

    void rewrite_stmt(StmtNode* stmt)
    {
        if (auto* s = dynamic_cast<VarDecl*>(stmt))
            rewrite_var_decl(s);
        else if (auto* s = dynamic_cast<ExprStmt*>(stmt))
            rewrite_expr(s->expr);
        else if (auto* s = dynamic_cast<ReturnStmt*>(stmt))
            rewrite_expr(s->value);
        else if (auto* s = dynamic_cast<StaticAssertStmt*>(stmt))
            rewrite_expr(s->condition);
        else if (auto* s = dynamic_cast<FreeStmt*>(stmt))
            rewrite_expr(s->value);
        else if (auto* s = dynamic_cast<BlockStmt*>(stmt))
            rewrite_block(s);
        else if (auto* s = dynamic_cast<IfStmt*>(stmt))
        {
            rewrite_expr(s->condition);
            m_locals.push_back(condition_names(s->condition.get()));
            rewrite_block(s->then_branch.get());
            m_locals.pop_back();
            rewrite_block(s->else_branch.get());
        }
        else if (auto* s = dynamic_cast<WhileStmt*>(stmt))
        {
            rewrite_expr(s->condition);
            m_locals.push_back(condition_names(s->condition.get()));
            rewrite_block(s->then_branch.get());
            m_locals.pop_back();
        }
        else if (auto* s = dynamic_cast<DoWhileStmt*>(stmt))
        {
            rewrite_block(s->then_branch.get());
            rewrite_expr(s->condition);
        }
        else if (auto* s = dynamic_cast<ForStmt*>(stmt))
        {
            m_locals.emplace_back();
            if (s->init_decl)
                rewrite_var_decl(s->init_decl.get());
            rewrite_expr(s->init_expr);
            rewrite_expr(s->condition);
            for (const auto& name : condition_names(s->condition.get()))
                m_locals.back().insert(name);
            rewrite_expr(s->increment);
            rewrite_block(s->body.get());
            m_locals.pop_back();
        }
        else if (auto* s = dynamic_cast<MatchStmt*>(stmt))
        {
            rewrite_expr(s->value);
            for (auto& c : s->cases)
            {
                for (auto& value : c->values)
                    rewrite_expr(value);
                m_locals.emplace_back(c->bindings.begin(), c->bindings.end());
                rewrite_block(c->body.get());
                m_locals.pop_back();
            }
        }
    }
};

class Parser {
public:
    Parser(Lexer& lex, const std::string &module_name) : m_lexer(lex), m_module_name(module_name)
    {
        advance();
    }

    AttributeList parse_attribute_list(void)
    {
        AttributeList attributes;

        while (check('@'))
        {
            AttributeNode attr;
            Token at_tok = m_current;
            advance();
            expect(TokenType_Identifier, "Expected attribute name after '@'");
            mark(attr, at_tok);
            finish(attr);
            attr.name = m_last.value;

            if (match('('))
            {
                if (!check(')'))
                {
                    do {
                        if (!match(TokenType_Identifier) && !match(TokenType_Number) && !match(TokenType_String))
                            fail_unexpected("Expected identifier, number or string as argument of '@" + attr.name + "'");
                        attr.args.push_back(m_last);
                    } while (match(','));
                }
                expect(')', "Expected ')' after attribute arguments");
            }

            attributes.push_back(std::move(attr));

            if (check(',') && peek_is('@'))
                fail_here("Attributes are separated by spaces, not commas",
                    "remove the ',' and write '@" + attributes.back().name + " @...'");
        }

        return attributes;
    }

    std::unique_ptr<AttrDef> parse_attr_def(void)
    {
        auto def = std::make_unique<AttrDef>();
        expect('@', "Expected '@' after 'attrdef'");
        expect(TokenType_Identifier, "Expected attribute name after '@'");
        mark(*def, m_last);
        def->name = m_last.value;

        if (match('('))
        {
            if (!check(')'))
            {
                do {
                    expect(TokenType_Identifier, "Expected parameter name in attrdef");
                    if (std::find(def->params.begin(), def->params.end(), m_last.value) != def->params.end())
                        fail("Duplicate attrdef parameter '" + m_last.value + "'", m_last);
                    def->params.push_back(m_last.value);
                } while (match(','));
            }
            expect(')', "Expected ')' after attrdef parameters");
        }

        expect('=', "Expected '=' after attrdef name");
        def->attributes = parse_attribute_list();
        if (def->attributes.empty())
            fail("attrdef '@" + def->name + "' must contain at least one attribute", *def);
        expect(';', "Expected ';' after attrdef");
        return def;
    }

    std::unique_ptr<ModuleAST> parse_module(void)
    {
        std::unique_ptr<ModuleAST> module = std::make_unique<ModuleAST>();
        module->scope = std::make_unique<ModuleScope>();
        m_ns = module->scope.get();
        if (m_module_name != BUILTIN_MODULE_NAME)
            m_ns->path = m_module_name;

        while (m_current.type != TokenType_EOF)
            parse_top_level(*module);

        return module;
    }

    std::string parse_module_name(void)
    {
        expect(TokenType_Identifier, "Expected module name after 'import'");
        std::string name = m_last.value;
        while (match('.'))
        {
            expect(TokenType_Identifier, "Expected a name after '" + name + ".'");
            name += "." + m_last.value;
        }
        return name;
    }

    bool is_empty(const ModuleAST& module) const
    {
        return module.usings.empty() && module.structs.empty() && module.enums.empty() && module.aliases.empty() &&
            module.globals.empty() && module.procs.empty() && module.attrdefs.empty() && module.requires_.empty() &&
            module.static_asserts.empty() && module.attributes.empty();
    }

    void parse_file_attributes(ModuleAST& module)
    {
        if (!is_empty(module))
            fail_here("Attributes for the whole file go on its first line", "move this to the top of the file");
        module.attributes = parse_attribute_list();
        expect(';', "Expected ';' after the attributes of the file");
    }

    void parse_using(ModuleAST& module, const Token& line)
    {
        auto use = std::make_unique<UsingDecl>();
        mark(*use, line);
        if (check(TokenType_Identifier) && m_current.value == "namespace" && peek_is(TokenType_Identifier))
            fail("Namespaces were replaced by modules: write 'import m;' to use a module as 'm.name', "
                 "or 'import m as *;' to use its names directly", line);
        use->name = parse_module_name();
        mark(*use, m_last);

        if (match("as"))
        {
            if (match('*'))
                use->alias = "*";
            else
            {
                expect(TokenType_Identifier, "Expected a name or '*' after 'as'");
                use->alias = m_last.value;
            }
        }
        else
            use->alias = use->name;
        expect(';', "Expected ';' after import declaration");

        if (use->alias == "*")
        {
            if (std::find(m_ns->usings.begin(), m_ns->usings.end(), use->name) == m_ns->usings.end())
                m_ns->usings.push_back(use->name);
        }
        else
        {
            auto [it, inserted] = m_ns->aliases.emplace(use->alias, use->name);
            if (!inserted && it->second != use->name)
                fail("'" + use->alias + "' already refers to module '" + it->second + "'; pick another name with 'import " +
                     use->name + " as name;'", line);
        }
        module.usings.push_back(std::move(use));
    }

    void reject_using(void)
    {
        if (check(TokenType_Identifier) && m_current.value == "using" && peek_is(TokenType_Identifier))
            fail_here("'using' was renamed to 'import'", "write 'import' in its place, e.g. 'import core.string;'");
    }

    void parse_top_level(ModuleAST& module_ref)
    {
        ModuleAST* module = &module_ref;
        if (check(TokenType_Identifier) && m_current.value == "module" && peek_is(TokenType_Identifier))
        {
            fail_here("A file's module is named by its path, not declared",
                "remove this line; 'game/shop.floof' is the module 'game.shop'");
        }
        if (check('@'))
        {
            parse_file_attributes(module_ref);
            return;
        }
        if (check(TokenType_Identifier) && m_current.value == "namespace" && peek_is(TokenType_Identifier))
            fail("Namespaces were replaced by modules: a file is the module named by its path", m_current);

        if (check('@'))
            fail_here("Attributes go after the declaration",
                "write them after the name, e.g. 'foo() @inline { }' or 'struct Foo @align(16) { }'");

        if (check(TokenType_Identifier) || check('('))
        {
            Token decl_line = m_current;
            const bool is_pub = match("pub");
            reject_using();
            const bool is_extern = match("extern");
            bool is_c_abi = false;
            if (is_extern && match(TokenType_String))
            {
                if (m_last.value != "C")
                    throw diag::Error("Unknown extern ABI \"" + m_last.value + "\"", loc_of(m_last), m_module_name)
                        .with_help("only \"C\" is supported: write 'extern \"C\"'");
                is_c_abi = true;
            }

            if (match("struct"))
            {
                std::unique_ptr<StructDecl> decl = parse_struct_decl();
                decl->is_pub = is_pub;
                decl->ns = m_ns;
                module->structs.push_back(std::move(decl));
            }
            else if (match("enum"))
            {
                std::unique_ptr<EnumDecl> decl = parse_enum_decl();
                decl->is_pub = is_pub;
                decl->ns = m_ns;
                module->enums.push_back(std::move(decl));
            }
            else if (match("attrdef"))
            {
                auto def = parse_attr_def();
                def->is_pub = is_pub;
                module->attrdefs.push_back(std::move(def));
            }
            else if (match("import"))
            {
                parse_using(*module, decl_line);
                module->usings.back()->is_pub = is_pub;
            }
            else if (check(TokenType_Identifier) && m_current.value == "static_assert" && peek_is('('))
            {
                if (is_pub)
                    fail("'static_assert' cannot be 'pub'", decl_line);
                advance();
                auto check = parse_static_assert(decl_line);
                check->attributes = parse_attribute_list();
                check->ns = m_ns;
                expect(';', "Expected ';' after static_assert");
                module->static_asserts.push_back(std::move(check));
            }
            else if (match("require"))
            {
                auto require_decl = std::make_unique<RequireDecl>();
                mark(*require_decl, m_last);
                expect(TokenType_String, "Expected library name string after 'require'");
                require_decl->library = m_last.value;
                require_decl->attributes = parse_attribute_list();
                expect(';', "Expected ';' after require declaration");
                module->requires_.push_back(std::move(require_decl));
            }
            else if (match("typename"))
            {
                std::unique_ptr<AliasDecl> alias = std::make_unique<AliasDecl>();
                alias->is_pub = is_pub;
                alias->ns = m_ns;
                expect(TokenType_Identifier, "Expected alias name after 'typename'");
                mark(*alias, m_last);
                alias->name = m_last.value;
                alias->attributes = parse_attribute_list();
                expect('=', "Expected '=' after type in alias declaration");
                alias->target = parse_type();
                expect(';', "Expected ';' after type alias declaration");
                module->aliases.push_back(std::move(alias));
            }
            else
            {
                std::unique_ptr<TypeNode> type = try_parse_decl_type(true);

                if (check(TokenType_Identifier) && (peek_is('(') || peek_is('<')))
                {
                    if (!type)
                        throw diag::Error("Proc '" + m_current.value + "' is missing a return type", loc_of(m_current), m_module_name)
                            .with_help("write the return type before the name, e.g. 'void " + m_current.value + "()'");
                    std::unique_ptr<ProcDecl> proc = parse_proc_decl(is_extern, std::move(type));
                    proc->is_c_abi = is_c_abi;
                    proc->is_pub = is_pub;
                    proc->ns = m_ns;
                    module->procs.push_back(std::move(proc));
                }
                else if (type)
                {
                    auto var = std::make_unique<GlobalVarDecl>();
                    var->type = std::move(type);
                    expect(TokenType_Identifier, "Expected global variable name");
                    mark(*var, m_last);
                    var->name = m_last.value;
                    var->is_pub = is_pub;
                    var->is_extern = is_extern;
                    var->ns = m_ns;
                    var->attributes = parse_attribute_list();

                    if (match('='))
                    {
                        if (is_extern)
                            throw diag::Error("An 'extern' variable is defined in C and cannot have an initializer",
                                loc_of(m_last), m_module_name).with_help("remove the '= ...' initializer");
                        var->init = parse_expr();
                    }

                    expect(';', "Expected ';' after global variable declaration");
                    module->globals.push_back(std::move(var));
                }
                else
                {
                    throw diag::Error("Unexpected " + describe(m_current) + " at top level", loc_of(m_current), m_module_name)
                        .with_help("declarations are written 'type name', e.g. 'i32 count = 0;' or 'i32 main()'");
                }
            }
        }
        else
        {
            fail_here("Unexpected " + describe(m_current) + " at module level");
        }
    }

    std::unique_ptr<TypeNode> parse_type(bool allow_array_dims = true)
    {
        std::unique_ptr<TypeNode> type = std::make_unique<TypeNode>();
        mark(*type, m_current);
        
        while (true)
        {
            if (match("const"))
                type->is_const = true;
            else if (match("volatile"))
                type->is_volatile = true;
            else
                break;
        }

        if (check('('))
            fail_here("Function types are written with the return type first",
                "write e.g. 'void (i32, i32)' or 'i32 (i32 a, i32 b)'");

        expect(TokenType_Identifier, "Expected type name");
        type->name = m_last.value;

        while (check('.') && peek_is(TokenType_Identifier))
        {
            advance();
            expect(TokenType_Identifier, "Expected type name after '.'");
            type->name += '.' + m_last.value;
        }

        if (match('<'))
        {
            do {
                type->generic_args.push_back(parse_generic_arg());
            } while (match(','));
            expect_close_angle("Expected '>' after generic arguments");
        }
        
        while (match('*'))
        {
            type->pointer_depth++;
            bool is_const = false;
            bool is_volatile = false;
            while (true)
            {
                if (match("const"))
                    is_const = true;
                else if (match("volatile"))
                    is_volatile = true;
                else
                    break;
            }
            type->pointer_const.push_back(is_const);
            type->pointer_volatile.push_back(is_volatile);
        }
        
        while (check('('))
        {
            advance();
            auto function = std::make_unique<TypeNode>();
            start_from(*function, *type);
            function->is_function_type = true;

            if (!check(')'))
            {
                do {
                    function->param_types.push_back(parse_type());
                    match(TokenType_Identifier);
                } while (match(','));
            }
            expect(')', "Expected ')' after function type parameters");

            const bool returns_void = type->name == "void" && type->pointer_depth == 0 && !type->is_const &&
                type->generic_args.empty() && !type->is_function_type;
            if (!returns_void)
                function->return_type = std::move(type);
            type = std::move(function);
        }

        while (allow_array_dims && match('['))
        {
            if (match(']'))
            {
                type->array_dimensions.push_back(-1);
                type->dimension_exprs.push_back(nullptr);
            }
            else if (check(TokenType_Number) && peek_is(']'))
            {
                match(TokenType_Number);
                std::string numeric;
                if (classify_number_literal(m_last.value, numeric) != NumberType::I32 || std::stoll(numeric, nullptr, 0) < 0)
                    fail("Array size must be a non-negative integer", m_last);
                type->array_dimensions.push_back((int)std::stoll(numeric, nullptr, 0));
                type->dimension_exprs.push_back(nullptr);
                expect(']', "Expected ']'");
            }
            else
            {
                type->array_dimensions.push_back(-2);
                type->dimension_exprs.push_back(parse_ternary());
                expect(']', "Expected ']'");
            }
        }
        
        return type;
    }

    std::unique_ptr<ExprNode> parse_expr(void)
    {
        const bool in_generic_arg = m_in_generic_arg;
        m_in_generic_arg = false;
        auto expr = parse_assignment();
        m_in_generic_arg = in_generic_arg;
        return expr;
    }

    std::unique_ptr<ExprNode> parse_assignment(void)
    {
        auto expr = parse_ternary();

        if (match('='))
        {
            auto binary = std::make_unique<BinaryExpr>();
            start_from(*binary, *expr);
            binary->left = std::move(expr);
            binary->op = '=';
            binary->right = parse_assignment();
            finish(*binary);
            return binary;
        }

        if (match(TokenType_PlusEqual) || match(TokenType_MinusEqual) || 
            match(TokenType_StarEqual) || match(TokenType_SlashEqual) || 
            match(TokenType_PercentEqual) || is_bitwise_assign())
        {
            auto binary = std::make_unique<BinaryExpr>();
            start_from(*binary, *expr);
            binary->left = std::move(expr);
            binary->op = m_last.type;
            binary->right = parse_assignment();
            finish(*binary);
            return binary;
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_ternary(void)
    {
        auto expr = parse_logical_or();

        if (match('?'))
        {
            auto ternary = std::make_unique<TernaryExpr>();
            start_from(*ternary, *expr);
            ternary->condition = std::move(expr);
            ternary->then_expr = parse_expr();
            expect(':', "Expected ':' in ternary expression");
            ternary->else_expr = parse_ternary();
            finish(*ternary);
            return ternary;
        }

        return expr;
    }

    std::unique_ptr<ExprNode> parse_logical_or(void)
    {
        auto expr = parse_logical_and();

        while (true)
        {
            if (!match(TokenType_OrOr))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            start_from(*binary, *expr);
            binary->left = std::move(expr);
            binary->op = TokenType_OrOr;
            binary->right = parse_logical_and();
            finish(*binary);
            expr = std::move(binary);
        }

        return expr;
    }

    std::unique_ptr<ExprNode> parse_logical_and(void)
    {
        auto expr = parse_comparison();

        while (true)
        {
            if (!match(TokenType_AndAnd))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            start_from(*binary, *expr);
            binary->left = std::move(expr);
            binary->op = TokenType_AndAnd;
            binary->right = parse_comparison();
            finish(*binary);
            expr = std::move(binary);
        }

        return expr;
    }

    std::unique_ptr<ExprNode> parse_bitwise_or(void)
    {
        auto expr = parse_bitwise_xor();
        
        while (true)
        {
            if (!match('|'))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            start_from(*binary, *expr);
            binary->left = std::move(expr);
            binary->op = '|';
            binary->right = parse_bitwise_xor();
            finish(*binary);
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_bitwise_xor(void)
    {
        auto expr = parse_bitwise_and();
        
        while (true)
        {
            if (!match('^'))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            start_from(*binary, *expr);
            binary->left = std::move(expr);
            binary->op = '^';
            binary->right = parse_bitwise_and();
            finish(*binary);
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_bitwise_and(void)
    {
        auto expr = parse_shift();
        
        while (true)
        {
            if (!match('&'))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            start_from(*binary, *expr);
            binary->left = std::move(expr);
            binary->op = '&';
            binary->right = parse_shift();
            finish(*binary);
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_comparison(void)
    {
        auto expr = parse_bitwise_or();
        
        while (true)
        {
            if (m_in_generic_arg && (check('>') || check(TokenType_GreaterEqual)))
                break;
            if (!match(TokenType_EqualEqual) && !match(TokenType_NotEqual) &&
                !match('<') && !match(TokenType_LessEqual) &&
                !match('>') && !match(TokenType_GreaterEqual) && !match("is"))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            start_from(*binary, *expr);
            binary->left = std::move(expr);
            
            if (m_last.type == TokenType_EqualEqual)
                binary->op = TokenType_EqualEqual;
            else if (m_last.type == TokenType_NotEqual)
                binary->op = TokenType_NotEqual;
            else if (m_last.type == TokenType_LessEqual)
                binary->op = TokenType_LessEqual;
            else if (m_last.type == TokenType_GreaterEqual)
                binary->op = TokenType_GreaterEqual;
            else if (m_last.type == TokenType_Identifier)
                binary->op = TokenType_Is;
            else
                binary->op = m_last.value[0];
            
            binary->right = parse_bitwise_or();
            finish(*binary);
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_shift(void)
    {
        auto expr = parse_additive();
        
        while (true)
        {
            if (m_in_generic_arg && check(TokenType_RightShift))
                break;
            if (!match(TokenType_LeftShift) && !match(TokenType_RightShift))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            start_from(*binary, *expr);
            binary->left = std::move(expr);
            binary->op = (m_last.type == TokenType_LeftShift) ? TokenType_LeftShift : TokenType_RightShift;
            binary->right = parse_additive();
            finish(*binary);
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_additive(void)
    {
        auto expr = parse_multiplicative();
        
        while (true)
        {
            if (!match('+') && !match('-'))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            start_from(*binary, *expr);
            binary->left = std::move(expr);
            binary->op = m_last.value[0];
            binary->right = parse_multiplicative();
            finish(*binary);
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_multiplicative(void)
    {
        auto expr = parse_unary();
        
        while (true)
        {
            if (!match('*') && !match('/') && !match('%'))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            start_from(*binary, *expr);
            binary->left = std::move(expr);
            binary->op = m_last.value[0];
            binary->right = parse_unary();
            finish(*binary);
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_unary(void)
    {
        if (match(TokenType_PlusPlus) || match(TokenType_MinusMinus))
        {
            auto inc_dec = std::make_unique<IncDecExpr>();
            mark(*inc_dec, m_last);
            inc_dec->is_increment = m_last.type == TokenType_PlusPlus;
            inc_dec->is_prefix = true;
            inc_dec->operand = parse_unary();
            finish(*inc_dec);
            return inc_dec;
        }

        if (match('-') || match('!') || match('&') || match('*') || match('~'))
        {
            auto unary = std::make_unique<UnaryExpr>();
            mark(*unary, m_last);
            unary->op = m_last.value[0];
            unary->is_prefix = true;
            unary->operand = parse_unary();
            finish(*unary);
            return unary;
        }
        
        return parse_postfix();
    }

    std::unique_ptr<ExprNode> parse_postfix(void)
    {
        Token start = m_current;
        auto expr = parse_primary();
        if (expr && !expr->unit)
            mark(*expr, start);
        if (expr)
            finish(*expr);
        return parse_postfix_ops(std::move(expr));
    }

    std::unique_ptr<ExprNode> parse_postfix_ops(std::unique_ptr<ExprNode> expr)
    {
        while (true)
        {
            if (match('['))
            {
                auto access = std::make_unique<ArrayAccess>();
                start_from(*access, *expr);
                access->array = std::move(expr);
                access->index = parse_expr();
                expect(']', "Expected ']'");
                finish(*access);
                expr = std::move(access);
            }
            else if (match('.'))
            {
                auto member = std::make_unique<MemberAccess>();
                start_from(*member, *expr);
                member->object = std::move(expr);
                expect(TokenType_Identifier, "Expected member name");
                member->member = m_last.value;
                try_parse_generic_args(member->generic_args);
                finish(*member);

                std::string path;
                if (!m_parsing_statement && check('{') && dotted_path(member->object.get(), path))
                {
                    auto init = std::make_unique<StructInit>();
                    start_from(*init, *member);
                    init->type_name = path + "." + member->member;
                    init->type_args = std::move(member->generic_args);
                    advance();
                    parse_struct_init_fields(*init);
                    finish(*init);
                    expr = std::move(init);
                    continue;
                }

                expr = std::move(member);
            }
            else if (match('('))
            {
                auto call = std::make_unique<CallExpr>();
                start_from(*call, *expr);
                call->callee = std::move(expr);
                
                parse_call_args(call->args);
                finish(*call);
                expr = std::move(call);
            }
            else if (match(TokenType_PlusPlus) || match(TokenType_MinusMinus))
            {
                auto inc_dec = std::make_unique<IncDecExpr>();
                start_from(*inc_dec, *expr);
                inc_dec->is_increment = m_last.type == TokenType_PlusPlus;
                inc_dec->is_prefix = false;
                inc_dec->operand = std::move(expr);
                finish(*inc_dec);
                expr = std::move(inc_dec);
            }
            else
                break;
        }
        
        return expr;
    }

    static bool dotted_path(const ExprNode* expr, std::string& out)
    {
        if (auto* id = dynamic_cast<const Identifier*>(expr))
        {
            if (!id->generic_args.empty())
                return false;
            out = id->name;
            return true;
        }
        if (auto* member = dynamic_cast<const MemberAccess*>(expr))
        {
            if (!member->generic_args.empty() || !dotted_path(member->object.get(), out))
                return false;
            out += "." + member->member;
            return true;
        }
        return false;
    }

    void parse_struct_init_fields(StructInit& init)
    {
        if (!check('}'))
        {
            do {
                if (check('}'))
                    break;
                FieldInit fi;
                if (check(TokenType_Identifier) && peek_is(':'))
                {
                    fi.loc = loc_of(m_current);
                    fi.name = m_current.value;
                    advance();
                    advance();
                }
                fi.value = parse_expr();
                init.fields.push_back(std::move(fi));
            } while (match(','));
        }

        expect('}', "Expected '}'");
    }

    NumberType classify_number_literal(const std::string& value, std::string& out_numeric_part)
    {
        bool is_hex = value.size() >= 2 && value[0] == '0' &&
                    (value[1] == 'x' || value[1] == 'X');

        bool is_floating_point = !is_hex && (
            value.find('.') != std::string::npos ||
            value.find('e') != std::string::npos ||
            value.find('E') != std::string::npos
        );

        if (!is_floating_point)
        {
            bool is_unsigned = false;
            bool is_long = false;

            size_t pos = value.size();
            while (pos > 0 && (std::tolower((unsigned char)value[pos - 1]) == 'u' || std::tolower((unsigned char)value[pos - 1]) == 'l'))
            {
                char c = std::tolower((unsigned char)value[pos - 1]);
                if (c == 'u')
                    is_unsigned = true;
                else if (c == 'l')
                    is_long = true;
                pos--;
            }

            out_numeric_part = value.substr(0, pos);
            int64_t int_value = (int64_t)std::stoull(out_numeric_part, nullptr, 0);

            bool needs_long = is_long || int_value > INT32_MAX || int_value < INT32_MIN;

            if (needs_long)
                return is_unsigned ? NumberType::U64 : NumberType::I64;
            else
                return is_unsigned ? NumberType::U32 : NumberType::I32;
        }
        else
        {
            bool is_float = false;

            size_t pos = value.size();
            if (pos > 0 && std::tolower((unsigned char)value[pos - 1]) == 'f')
            {
                is_float = true;
                pos--;
            }

            out_numeric_part = value.substr(0, pos);
            return is_float ? NumberType::F32 : NumberType::F64;
        }
    }

    std::unique_ptr<ExprNode> parse_primary(void)
    {
        Token primary_tok = m_current;

        if (match(TokenType_Number))
        {
            auto num = std::make_unique<NumberLiteral>();
            mark(*num, primary_tok);
            num->value = m_last.value;
            num->type = classify_number_literal(m_last.value, num->numeric_part);
            return num;
        }
        
        if (match(TokenType_String))
        {
            auto str = std::make_unique<::StringLiteral>();
            mark(*str, primary_tok);
            str->value = m_last.value;
            while (match(TokenType_String))
                str->value += m_last.value;
            return str;
        }

        if (match(TokenType_Char))
        {
            auto chr = std::make_unique<CharLiteral>();
            mark(*chr, primary_tok);
            chr->value = m_last.value;
            return chr;
        }
        
        if (match('('))
        {
            auto expr = parse_expr();
            expect(')', "Expected ')'");
            expr->parenthesized = true;
            return expr;
        }
        
        if (match('{'))
        {
            auto init = std::make_unique<StructInit>();
            mark(*init, primary_tok);
            parse_struct_init_fields(*init);
            return init;
        }

        if (check('['))
            fail_here("Array literals are written with braces", "write e.g. '{ 1, 2, 3 }'");
        
        if (match(TokenType_Identifier))
        {
            std::string name = m_last.value;

            if (name == "true" || name == "false")
            {
                auto bool_lit = std::make_unique<BoolLiteral>();
                mark(*bool_lit, primary_tok);
                bool_lit->value = (name == "true");
                return bool_lit;
            }

            if (name == "null")
            {
                auto null_lit = std::make_unique<NullLiteral>();
                mark(*null_lit, primary_tok);
                return null_lit;
            }

            if (name == "sizeof" && match('('))
            {
                auto sizeof_expr = std::make_unique<SizeofExpr>();
                mark(*sizeof_expr, primary_tok);
                auto operand = parse_typeof_operand(false);
                sizeof_expr->type = std::move(operand->type);
                sizeof_expr->operand = std::move(operand->operand);
                expect(')', "Expected ')' after sizeof operand");
                return sizeof_expr;
            }
            
            if (name == "cast" && match('('))
            {
                auto cast = std::make_unique<CastExpr>();
                mark(*cast, primary_tok);
                cast->target_type = parse_type();
                expect(')', "Expected ')' after cast type");
                cast->operand = parse_unary();
                return cast;
            }

            if (name == "new" && check(TokenType_Identifier))
            {
                auto new_expr = std::make_unique<NewExpr>();
                mark(*new_expr, primary_tok);
                new_expr->type = parse_type(false);
                if (match('['))
                {
                    new_expr->count = parse_expr();
                    expect(']', "Expected ']' after 'new' array size");
                }
                return new_expr;
            }

            if ((name == "typeof" || name == "typeinfo") && match('('))
            {
                auto typeof_expr = parse_typeof_operand(name == "typeinfo");
                mark(*typeof_expr, primary_tok);
                expect(')', "Expected ')' after " + name + " operand");
                return typeof_expr;
            }

            std::vector<std::unique_ptr<TypeNode>> generic_args;
            try_parse_generic_args(generic_args);

            if (!m_parsing_statement && match('{'))
            {
                auto init = std::make_unique<StructInit>();
                mark(*init, primary_tok);
                init->type_name = name;
                init->type_args = std::move(generic_args);
                parse_struct_init_fields(*init);
                return init;
            }
            
            auto ident = std::make_unique<Identifier>();
            mark(*ident, primary_tok);
            ident->name = name;
            ident->generic_args = std::move(generic_args);
            return ident;
        }
        
        fail_unexpected("Expected expression");
    }

    std::unique_ptr<VarDecl> parse_var_decl(std::unique_ptr<TypeNode> type)
    {
        auto var = std::make_unique<VarDecl>();
        var->type = std::move(type);

        expect(TokenType_Identifier, "Expected variable name");
        mark(*var, m_last);
        var->name = m_last.value;

        if (match('='))
            var->init = parse_expr();

        expect(';', "Expected ';' after variable declaration");
        return var;
    }

    std::unique_ptr<StaticAssertStmt> parse_static_assert(const Token& line)
    {
        auto check = std::make_unique<StaticAssertStmt>();
        mark(*check, line);
        expect('(', "Expected '(' after static_assert");
        check->condition = parse_expr();
        if (match(','))
        {
            expect(TokenType_String, "Expected a message string in static_assert");
            check->message = m_last.value;
            while (match(TokenType_String))
                check->message += m_last.value;
        }
        expect(')', "Expected ')' after static_assert");
        finish(*check);
        return check;
    }

    std::unique_ptr<StmtNode> parse_stmt(void)
    {
        auto stmt = parse_stmt_node();
        if (stmt && stmt->unit && stmt->end_line <= stmt->line && !dynamic_cast<VarDecl*>(stmt.get()))
            finish(*stmt);
        return stmt;
    }

    std::unique_ptr<StmtNode> parse_stmt_node(void)
    {
        Token stmt_line = m_current;

        if (check(TokenType_Identifier) && m_current.value == "import" && peek_is(TokenType_Identifier))
            fail("'import' goes at the top of the file", stmt_line);
        reject_using();

        if (check(TokenType_Identifier) && m_current.value == "static_assert" && peek_is('('))
        {
            advance();
            auto check = parse_static_assert(stmt_line);
            expect(';', "Expected ';' after static_assert");
            return check;
        }

        if (match("return"))
        {
            auto ret = std::make_unique<ReturnStmt>();
            mark(*ret, stmt_line);
            if (!match(';'))
            {
                ret->value = parse_expr();
                expect(';', "Expected ';'");
            }
            return ret;
        }

        if (match("break"))
        {
            auto break_stmt = std::make_unique<BreakStmt>();
            mark(*break_stmt, stmt_line);
            expect(';', "Expected ';' after 'break'");
            return break_stmt;
        }

        if (match("continue"))
        {
            auto continue_stmt = std::make_unique<ContinueStmt>();
            mark(*continue_stmt, stmt_line);
            expect(';', "Expected ';' after 'continue'");
            return continue_stmt;
        }

        if (match("if"))
        {
            auto statement = std::make_unique<IfStmt>();
            mark(*statement, stmt_line);
            m_parsing_statement = true;
            statement->condition = parse_expr();
            m_parsing_statement = false;
            statement->then_branch = parse_block();
            if (match("else"))
            {
                if (check(TokenType_Identifier) && m_current.value == "if")
                {
                    auto block = std::make_unique<BlockStmt>();
                    mark(*block, m_current);
                    block->statements.push_back(parse_stmt());
                    statement->else_branch = std::move(block);
                }
                else
                    statement->else_branch = parse_block();
            }
            return statement;
        }
        
        if (match("while"))
        {
            auto statement = std::make_unique<WhileStmt>();
            mark(*statement, stmt_line);
            m_parsing_statement = true;
            statement->condition = parse_expr();
            m_parsing_statement = false;
            statement->then_branch = parse_block();
            return statement;
        }
        
        if (match("do"))
        {
            auto statement = std::make_unique<DoWhileStmt>();
            mark(*statement, stmt_line);
            statement->then_branch = parse_block();
            if (!match("while"))
                fail_unexpected("Expected 'while' after 'do' block");
            m_parsing_statement = true;
            statement->condition = parse_expr();
            m_parsing_statement = false;
            expect(';', "Expected ';' after do-while condition");
            return statement;
        }
        
        if (match("for"))
        {
            auto stmt = parse_for_stmt();
            mark(*stmt, stmt_line);
            return stmt;
        }

        if (check(TokenType_Identifier) && m_current.value == "free" && !peek_is('=') && match("free"))
        {
            auto free_stmt = std::make_unique<FreeStmt>();
            mark(*free_stmt, stmt_line);
            free_stmt->value = parse_expr();
            expect(';', "Expected ';' after 'free'");
            return free_stmt;
        }

        if (match("match"))
        {
            auto stmt = parse_match_stmt();
            mark(*stmt, stmt_line);
            return stmt;
        }
        
        if (check('{'))
        {
            return parse_block();
        }
        
        if (auto type = try_parse_decl_type(false))
        {
            return parse_var_decl(std::move(type));
        }

        if (check(TokenType_Identifier) && peek_is(':'))
            throw diag::Error("Variables are declared C-style with an explicit type", loc_of(m_current), m_module_name)
                .with_label("'name: type' and 'name := value' are not supported")
                .with_help("write the type first, e.g. 'i32 " + m_current.value + " = 0;'");

        if (check(TokenType_Identifier))
        {
            std::string ident_name = m_current.value;
            Token ident_line = m_current;
            advance();

            {
                auto ident = std::make_unique<Identifier>();
                ident->name = ident_name;
                mark(*ident, ident_line);
                try_parse_generic_args(ident->generic_args);
                finish(*ident);
                
                std::unique_ptr<ExprNode> expr = parse_postfix_ops(std::move(ident));
                
                if (match('=') || match(TokenType_PlusEqual) || match(TokenType_MinusEqual) ||
                    match(TokenType_StarEqual) || match(TokenType_SlashEqual) || match(TokenType_PercentEqual) || is_bitwise_assign())
                {
                    auto binary = std::make_unique<BinaryExpr>();
                    start_from(*binary, *expr);
                    binary->left = std::move(expr);
                    binary->op = m_last.type;
                    binary->right = parse_assignment();
                    finish(*binary);
                    expr = std::move(binary);
                }
                
                auto stmt = std::make_unique<ExprStmt>();
                mark(*stmt, stmt_line);
                stmt->expr = std::move(expr);
                expect(';', "Expected ';'");
                return stmt;
            }
        }
        
        auto stmt = std::make_unique<ExprStmt>();
        mark(*stmt, stmt_line);
        stmt->expr = parse_expr();
        expect(';', "Expected ';' after expression");
        return stmt;
    }

    std::unique_ptr<BlockStmt> parse_block(void)
    {
        Token block_line = m_current;
        expect('{', "Expected '{'");
        
        auto block = std::make_unique<BlockStmt>();
        mark(*block, block_line);
        
        while (!check('}') && m_current.type != TokenType_EOF)
        {
            block->statements.push_back(parse_stmt());
        }

        if (m_current.type == TokenType_EOF)
            throw diag::Error("Unexpected end of file: this '{' is never closed", loc_of(block_line), m_module_name)
                .with_label("unclosed '{'")
                .with_help("add the missing '}'");
        expect('}', "Expected '}'");
        return block;
    }

    std::unique_ptr<EnumDecl> parse_enum_decl(void)
    {
        auto enum_decl = std::make_unique<EnumDecl>();
        
        expect(TokenType_Identifier, "Expected enum name");
        enum_decl->name = m_last.value;
        mark(*enum_decl, m_last);
        enum_decl->generic_params = parse_generic_params(enum_decl->generic_constraints, enum_decl->generic_value_types);

        if (match(':'))
            enum_decl->base_type = parse_type();

        enum_decl->attributes = parse_attribute_list();
        expect('{', "Expected '{'");
        
        while (!check('}'))
        {
            expect(TokenType_Identifier, "Expected enum value name");
            EnumValue val;
            val.loc = loc_of(m_last);
            val.name = m_last.value;

            if (match('('))
            {
                while (!check(')'))
                {
                    val.payload.push_back(parse_type());
                    if (match(TokenType_Identifier))
                        val.payload_names.push_back(m_last.value);
                    else
                        val.payload_names.emplace_back();
                    if (!check(')'))
                        expect(',', "Expected ',' or ')'");
                }
                expect(')', "Expected ')'");
                if (val.payload.empty())
                    throw diag::Error("Enum value '" + val.name + "' has empty '()'", loc_of(m_last), m_module_name)
                        .with_help("leave the parentheses out: '" + val.name + "'");
            }
            
            if (match('='))
                val.expr = parse_expr();
            
            enum_decl->values.push_back(std::move(val));
            
            if (!check('}'))
                match(',');
        }
        
        expect('}', "Expected '}'");
        if (!enum_decl->generic_params.empty() && !enum_decl->is_tagged())
            fail("Generic enum '" + enum_decl->name + "' must have a value that holds data", *enum_decl);
        return enum_decl;
    }

    std::unique_ptr<ForStmt> parse_for_stmt(void)
    {
        auto statement = std::make_unique<ForStmt>();

        if (!check(';'))
        {
            if (auto type = try_parse_decl_type(false))
            {
                statement->init_decl = parse_var_decl(std::move(type));
            }
            else
            {
                m_parsing_statement = true;
                statement->init_expr = parse_expr();
                m_parsing_statement = false;
                expect(';', "Expected ';' after for-init expression");
            }
        }
        else
            advance();

        if (!check(';'))
        {
            m_parsing_statement = true;
            statement->condition = parse_expr();
            m_parsing_statement = false;
        }
        expect(';', "Expected ';' after for-condition");

        if (!check('{'))
        {
            m_parsing_statement = true;
            statement->increment = parse_expr();
            m_parsing_statement = false;
        }

        statement->body = parse_block();
        return statement;
    }

    std::unique_ptr<MatchStmt> parse_match_stmt(void)
    {
        auto match_stmt = std::make_unique<MatchStmt>();
        
        m_parsing_statement = true;
        match_stmt->value = parse_expr();
        m_parsing_statement = false;
        
        expect('{', "Expected '{'");

        while (!check('}'))
        {
            auto case_stmt = std::make_unique<MatchCase>();
            
            if (match("else"))
                case_stmt->is_else = true;
            else
            {
                m_parsing_statement = true;
                do
                    case_stmt->values.push_back(parse_expr());
                while (match(','));
                m_parsing_statement = false;

                for (const auto& value : case_stmt->values)
                {
                    auto* call = dynamic_cast<CallExpr*>(value.get());
                    if (case_stmt->values.size() > 1 && call && dynamic_cast<MemberAccess*>(call->callee.get()))
                        fail("A case with several values cannot name what they hold; give it a case of its own", *value);
                }

                auto* call = dynamic_cast<CallExpr*>(case_stmt->values[0].get());
                if (call && dynamic_cast<MemberAccess*>(call->callee.get()))
                {
                    for (const auto& arg : call->args)
                    {
                        auto* id = dynamic_cast<Identifier*>(arg.get());
                        if (!id || !id->generic_args.empty() || id->name.find('.') != std::string::npos)
                            fail("A match pattern binds plain names, like 'Shape.Circle(radius)'", *arg);
                        case_stmt->bindings.push_back(id->name);
                    }
                    case_stmt->has_bindings = true;
                    case_stmt->values[0] = std::move(call->callee);
                }
            }
            
            case_stmt->body = parse_block();
            match_stmt->cases.push_back(std::move(case_stmt));
            
            if (!check('}'))
                match(',');
        }
        
        expect('}', "Expected '}'");
        return match_stmt;
    }

    std::unique_ptr<StructDecl> parse_struct_decl(void)
    {
        std::unique_ptr<StructDecl> struct_decl = std::make_unique<StructDecl>();

        expect(TokenType_Identifier, "Expected struct name");
        struct_decl->name = m_last.value;
        mark(*struct_decl, m_last);
        struct_decl->generic_params = parse_generic_params(struct_decl->generic_constraints, struct_decl->generic_value_types);
        struct_decl->attributes = parse_attribute_list();
            
        expect('{', "Expected '{'");

        while (!check('}'))
        {
            std::unique_ptr<StructField> field = std::make_unique<StructField>();
            field->type = parse_type();

            expect(TokenType_Identifier, "Expected field name after field type");
            field->loc = loc_of(m_last);
            field->name = m_last.value;
            field->attributes = parse_attribute_list();

            if (match('='))
                field->default_value = parse_expr();

            struct_decl->fields.push_back(std::move(field));

            if (check(','))
                throw diag::Error("Struct fields end with ';', not ','", loc_of(m_current), m_module_name)
                    .with_help("replace this ',' with ';'");
            expect(';', "Expected ';' after struct field");
        }

        expect('}', "Expected '}'");

        return struct_decl;
    }

    std::unique_ptr<ProcDecl> parse_proc_decl(bool is_extern, std::unique_ptr<TypeNode> return_type)
    {
        expect(TokenType_Identifier, "Expected proc name");
        std::unique_ptr<ProcDecl> proc = std::make_unique<ProcDecl>();
        proc->name = m_last.value;
        proc->return_type = std::move(return_type);
        mark(*proc, m_last);
        proc->is_extern = is_extern;
        proc->generic_params = parse_generic_params(proc->generic_constraints, proc->generic_value_types);

        if (is_extern && !proc->generic_params.empty())
            fail("Extern proc '" + proc->name + "' cannot be generic", *proc);

        expect('(', "Expected '(' after proc name");
        bool has_default = false;
        while (!match(')'))
        {
            Parameter param;
            param.is_variadic = check('.') && peek_is('.');
            if (param.is_variadic)
            {
                advance();
                advance();
                if (match('.'))
                {
                    if (!is_extern)
                        throw diag::Error("C-style '...' is only allowed on extern procs", loc_of(m_last), m_module_name)
                            .with_help("use a typed variadic parameter instead, like '..any args'");
                    proc->is_vararg = true;
                    expect(')', "Expected ')' after '...'");
                    break;
                }
            }

            param.type = parse_type();
            expect(TokenType_Identifier, "Expected parameter name after parameter type");
            param.loc = loc_of(m_last);
            param.name = m_last.value;

            if (param.is_variadic)
            {
                if (!check(')'))
                    fail("Variadic parameter '" + param.name + "' must be the last parameter", param.loc);
            }
            else if (match('='))
            {
                param.default_value = parse_expr();
                has_default = true;
            }
            else if (has_default)
            {
                throw diag::Error("Required parameter '" + param.name + "' cannot follow a parameter with a default value",
                    param.loc, m_module_name).with_help("give '" + param.name + "' a default value or move it before the defaulted ones");
            }

            proc->params.push_back(std::move(param));

            if (!check(')'))
                expect(',', "Expected ',' or ')' after parameter");
        }

        if (check(TokenType_Arrow))
            throw diag::Error("The return type of '" + proc->name + "' goes before its name", loc_of(m_current), m_module_name)
                .with_help("write it C-style, e.g. 'i32 " + proc->name + "(...)'");

        proc->attributes = parse_attribute_list();

        if (is_extern)
            expect(';', "Expected ';' after extern proc declaration");
        else
            proc->body = parse_block();

        return proc;
    }

private:

    uint32_t current_line() const { return (uint32_t)m_current.line; }

    SrcLoc loc_of(const Token& t) const
    {
        SrcLoc l;
        l.unit = &m_module_name;
        l.line = (uint32_t)t.line;
        l.col = (uint32_t)t.col + 1;
        l.end_line = l.line;
        l.end_col = l.col + (uint32_t)std::max(1, t.len);
        return l;
    }

    SrcLoc after(const Token& t) const
    {
        SrcLoc l = loc_of(t);
        l.col = l.end_col;
        l.end_col = l.col + 1;
        return l;
    }

    void mark(SrcLoc& node, const Token& t) const
    {
        node = loc_of(t);
    }

    void start_from(SrcLoc& node, const SrcLoc& from) const
    {
        node = from;
        if (!node.unit)
            node.unit = &m_module_name;
    }

    void finish(SrcLoc& node) const
    {
        if (m_prev.line <= 0)
            return;
        SrcLoc end = loc_of(m_prev);
        if (end.line < node.line || (end.line == node.line && end.end_col <= node.col))
            return;
        node.end_line = end.end_line;
        node.end_col = end.end_col;
    }

    static std::string describe(const Token& t)
    {
        switch (t.type)
        {
        case TokenType_EOF: return "end of file";
        case TokenType_String: return "string \"" + t.value + "\"";
        case TokenType_Char: return "character '" + t.value + "'";
        case TokenType_Number: return "number '" + t.value + "'";
        default: return "'" + t.value + "'";
        }
    }

    [[noreturn]] void fail(const std::string& msg, const SrcLoc& at) const
    {
        throw diag::Error(msg, at, m_module_name);
    }

    [[noreturn]] void fail(const std::string& msg, const Token& t) const
    {
        throw diag::Error(msg, loc_of(t), m_module_name);
    }

    [[noreturn]] void fail_here(const std::string& msg, const std::string& help = {}) const
    {
        throw diag::Error(msg, loc_of(m_current), m_module_name).with_help(help);
    }

    [[noreturn]] void fail_unexpected(const std::string& msg) const
    {
        bool gap = m_prev.line > 0 && (m_current.type == TokenType_EOF || m_current.line > m_prev.line);
        if (gap)
            throw diag::Error(msg, after(m_prev), m_module_name).with_label("expected here");
        throw diag::Error(msg, loc_of(m_current), m_module_name).with_label("found " + describe(m_current));
    }

    static bool is_reserved_word(const std::string& word)
    {
        static const std::set<std::string> words = {
            "return", "break", "continue", "if", "else", "while", "do", "for", "match", "is", "static_assert",
            "new", "cast", "sizeof", "typeof", "typeinfo", "true", "false", "null", "import", "struct",
            "enum", "pub", "extern", "typename", "attrdef", "require"
        };
        return words.count(word) > 0;
    }

    std::unique_ptr<TypeNode> try_parse_decl_type(bool top_level)
    {
        if (!(check(TokenType_Identifier) && !is_reserved_word(m_current.value)))
            return nullptr;

        State state = save_state();
        try
        {
            auto type = parse_type();
            if (check(TokenType_Identifier) && !is_reserved_word(m_current.value))
            {
                int next = peek_next().type;
                if (next == '=' || next == ';' || (top_level && (next == '(' || next == '<' || next == '@')))
                    return type;
            }
        }
        catch (const std::runtime_error&) {}

        restore_state(state);
        return nullptr;
    }

    std::vector<std::string> parse_generic_params(
        std::vector<GenericConstraint>& out_constraints,
        std::vector<std::unique_ptr<TypeNode>>& out_value_types
    )
    {
        std::vector<std::string> params;
        if (!match('<'))
            return params;

        do {
            std::unique_ptr<TypeNode> value_type;
            if (check(TokenType_Identifier) && (peek_is(TokenType_Identifier) || peek_is('.')))
                value_type = parse_type(false);

            expect(TokenType_Identifier, value_type ? "Expected a name for the value parameter"
                                                    : "Expected type parameter name");
            if (std::find(params.begin(), params.end(), m_last.value) != params.end())
                fail("Duplicate generic parameter '" + m_last.value + "'", m_last);
            params.push_back(m_last.value);

            GenericConstraint constraint;
            if (match(':'))
            {
                if (value_type)
                    fail("A value parameter cannot have a constraint", m_last);
                do {
                    constraint.push_back(parse_type());
                } while (match('|'));
            }
            out_constraints.push_back(std::move(constraint));
            out_value_types.push_back(std::move(value_type));
        } while (match(','));

        expect_close_angle("Expected '>' after generic parameters");
        return params;
    }

    bool at_generic_arg_end(void)
    {
        return check(',') || check('>') || check(TokenType_RightShift) || check(TokenType_GreaterEqual);
    }

    std::unique_ptr<TypeNode> parse_generic_arg(void)
    {
        State start = save_state();
        if (check(TokenType_Identifier) && !is_reserved_word(m_current.value))
        {
            try
            {
                auto type = parse_type();
                if (at_generic_arg_end())
                {
                    const bool plain_name = !type->is_const && !type->is_volatile && !type->is_function_type &&
                        type->pointer_depth == 0 && type->generic_args.empty() && type->array_dimensions.empty();
                    if (plain_name)
                    {
                        State end = save_state();
                        restore_state(start);
                        try
                        {
                            type->value = parse_generic_value();
                        }
                        catch (const std::runtime_error&) {}
                        if (m_current.offset != end.current.offset)
                            type->value = nullptr;
                        restore_state(end);
                    }
                    return type;
                }
            }
            catch (const std::runtime_error&) {}
            restore_state(start);
        }

        auto arg = std::make_unique<TypeNode>();
        mark(*arg, m_current);
        arg->value = parse_generic_value();
        if (!at_generic_arg_end())
            fail_here("Expected ',' or '>' after a generic argument",
                "put a value argument that uses '>' or '>>' in parentheses");
        return arg;
    }

    std::unique_ptr<ExprNode> parse_generic_value(void)
    {
        const bool in_generic_arg = m_in_generic_arg;
        m_in_generic_arg = true;
        std::unique_ptr<ExprNode> value;
        try
        {
            value = parse_ternary();
        }
        catch (...)
        {
            m_in_generic_arg = in_generic_arg;
            throw;
        }
        m_in_generic_arg = in_generic_arg;
        return value;
    }

    void expect_close_angle(const std::string& msg)
    {
        if (match('>'))
            return;

        if (check(TokenType_RightShift) || check(TokenType_GreaterEqual))
        {
            Token rest = m_current;
            rest.col += 1;
            rest.len = 1;
            rest.offset += 1;
            m_last = m_current;
            m_last.type = (TokenType)'>';
            m_last.value = ">";
            m_last.len = 1;
            m_prev = m_last;
            rest.type = m_current.type == TokenType_RightShift ? (TokenType)'>' : (TokenType)'=';
            rest.value = m_current.type == TokenType_RightShift ? ">" : "=";
            m_current = rest;
            return;
        }

        expect('>', msg);
    }

    bool try_parse_generic_args(std::vector<std::unique_ptr<TypeNode>>& out)
    {
        if (!check('<') || !(peek_is(TokenType_Identifier) || peek_is(TokenType_Number) || peek_is(TokenType_Char) ||
                             peek_is('(') || peek_is('-')))
            return false;

        State state = save_state();

        try
        {
            advance();
            std::vector<std::unique_ptr<TypeNode>> args;
            do {
                args.push_back(parse_generic_arg());
            } while (match(','));
            expect_close_angle("Expected '>' after generic arguments");

            if (check('(') || check(')') || check(',') || check(';') || check('.') || (check('{') && !m_parsing_statement))
            {
                out = std::move(args);
                return true;
            }
        }
        catch (const std::runtime_error&) {}

        restore_state(state);
        return false;
    }

    std::unique_ptr<TypeofExpr> parse_typeof_operand(bool info)
    {
        std::unique_ptr<TypeofExpr> typeof_expr = info ? std::make_unique<TypeinfoExpr>() : std::make_unique<TypeofExpr>();
        State start = save_state();

        try
        {
            auto type = parse_type();
            if (check(')'))
                typeof_expr->type = std::move(type);
        }
        catch (const std::runtime_error&) {}

        const TypeNode* type = typeof_expr->type.get();
        auto certainly_type = [](const TypeNode* t) {
            static const std::set<std::string> builtins = {"void", "bool", "char", "i8", "i16", "i32", "i64", "u8", "u16",
                "u32", "u64", "usize", "ssize", "f32", "f64", "any", "typeid"};
            return t->pointer_depth > 0 || t->is_const || !t->generic_args.empty() || builtins.count(t->name) > 0;
        };
        if (type && type->is_function_type && (!type->return_type || certainly_type(type->return_type.get())))
            return typeof_expr;
        if (type && !type->is_function_type && (type->pointer_depth > 0 || type->is_const || !type->generic_args.empty()))
            return typeof_expr;

        if (!type)
        {
            restore_state(start);
            typeof_expr->operand = parse_expr();
            return typeof_expr;
        }

        State after_type = save_state();
        restore_state(start);
        try
        {
            auto operand = parse_expr();
            if (check(')'))
            {
                typeof_expr->operand = std::move(operand);
                return typeof_expr;
            }
        }
        catch (const std::runtime_error&) {}

        restore_state(after_type);
        return typeof_expr;
    }

    void parse_call_args(std::vector<std::unique_ptr<ExprNode>>& args)
    {
        if (!check(')'))
        {
            do {
                if (check('.') && peek_is('.'))
                {
                    auto spread = std::make_unique<SpreadExpr>();
                    mark(*spread, m_current);
                    advance();
                    advance();
                    spread->operand = parse_expr();
                    finish(*spread);
                    args.push_back(std::move(spread));
                }
                else
                    args.push_back(parse_expr());
            } while (match(','));
        }

        expect(')', "Expected ')'");
    }

    struct State
    {
        Lexer::State lexer;
        Token current, last, next, prev;
        bool has_next;
    };

    State save_state(void) const { return {m_lexer.save_state(), m_current, m_last, m_next, m_prev, m_has_next}; }

    void restore_state(const State& state)
    {
        m_lexer.restore_state(state.lexer);
        m_current = state.current;
        m_last = state.last;
        m_next = state.next;
        m_prev = state.prev;
        m_has_next = state.has_next;
    }

    void advance(void)
    {
        if (m_current.type != TokenType_EOF || m_current.line > 0)
            m_prev = m_current;
        if (m_has_next)
        {
            m_current = m_next;
            m_has_next = false;
        }
        else
            m_current = m_lexer.next();
    }

    const Token &peek_next(void)
    {
        if (!m_has_next)
        {
            m_next = m_lexer.next();
            m_has_next = true;
        }
        return m_next;
    }

    bool peek_is(int type)
    {
        return peek_next().type == type;
    }

    bool check(int type)
    {
        return m_current.type == type && m_current.type != TokenType_EOF;
    }

    bool match(int type)
    {
        if (check(type))
        {
            m_last = m_current;
            advance();
            return true;
        }
        return false;
    }

    bool is_bitwise_assign(void)
    {
        return match(TokenType_AndEqual) || match(TokenType_OrEqual) || match(TokenType_XorEqual) ||
               match(TokenType_LeftShiftEqual) || match(TokenType_RightShiftEqual);
    }

    bool match(const char *name)
    {
        if (check(TokenType_Identifier) && m_current.value == name)
        {
            m_last = m_current;
            advance();
            return true;
        }
        return false;
    }

    void expect(int type, const std::string& msg)
    {
        if (!match(type))
            fail_unexpected(msg);
    }

    const std::string &m_module_name;
    Lexer &m_lexer;
    Token m_current;
    Token m_last;
    Token m_next;
    Token m_prev{TokenType_EOF, "", 0};
    bool m_has_next = false;
    bool m_parsing_statement = false;
    bool m_in_generic_arg = false;
    ModuleScope* m_ns = nullptr;

};