#pragma once

#include <vector>
#include <set>
#include <memory>
#include <stdexcept>
#include <cstdint>
#include <algorithm>
#include <map>
#include <unordered_map>

#include "Lexer.h"

struct ASTNode {
    virtual ~ASTNode() = default;
    uint32_t line = 0;
};

struct ModuleScope {
    std::string path;
    std::vector<std::string> usings;
    std::map<std::string, std::string> aliases;

    bool imports(const std::string& module) const
    {
        if (module == path || std::find(usings.begin(), usings.end(), module) != usings.end())
            return true;
        for (const auto& [alias, target] : aliases)
            if (target == module)
                return true;
        return false;
    }
};

inline std::string qualify_name(const ModuleScope* ns, const std::string& name)
{
    return (!ns || ns->path.empty()) ? name : ns->path + "." + name;
}

struct AttributeNode {
    std::string name;
    std::vector<Token> args;
    uint32_t line = 0;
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
    std::string name;
    std::unique_ptr<TypeNode> type;
    std::unique_ptr<ExprNode> default_value;
    AttributeList attributes;
};

struct StructDecl : ASTNode {
    std::string name;
    std::vector<std::string> generic_params;
    std::vector<GenericConstraint> generic_constraints;
    std::vector<std::unique_ptr<StructField>> fields;
    AttributeList attributes;
    const ModuleScope* ns = nullptr;
    bool is_pub = false;
};

struct EnumValue
{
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
    std::unique_ptr<ExprNode> value;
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
    std::string name;
    std::unique_ptr<TypeNode> type;
    std::unique_ptr<ExprNode> default_value;
    bool is_variadic = false;
};

struct ProcDecl : ASTNode {
    std::string name;
    std::vector<std::string> generic_params;
    std::vector<GenericConstraint> generic_constraints;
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
                    fail("Cannot redefine builtin attribute '@" + def->name + "'", def->line, name);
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
                    AttributeNode use{def->name, {}, def->line};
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

    [[noreturn]] static void fail(const std::string& msg, uint32_t line, const std::string& module)
    {
        throw std::runtime_error(msg + " on line " + std::to_string(line) + " in module " + module);
    }

    static void add_def(DefMap& map, const AttrDef* def, uint32_t line, const std::string& module)
    {
        auto [it, inserted] = map.emplace(def->name, def);
        if (!inserted && it->second != def)
            fail("Attribute '@" + def->name + "' is defined in more than one visible module", line, module);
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
                    add_def(map, def.get(), def->line, unit_name);
        }
        return map;
    }

    static void validate_builtin(const AttributeNode& attr, const std::string& module)
    {
        auto expect_args = [&](size_t n) {
            if (attr.args.size() != n)
                fail("Attribute '@" + attr.name + "' expects " + std::to_string(n) + " argument(s)", attr.line, module);
        };

        if (attr.name == "noreturn" || attr.name == "inline" || attr.name == "thread_local" || attr.name == "packed")
            expect_args(0);
        else if (attr.name == "tag")
        {
            expect_args(1);
            if (attr.args[0].type != TokenType_String)
                fail("'@tag' expects a string, got '" + attr.args[0].value + "'", attr.line, module);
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
                fail("'@align' expects a power-of-two integer, got '" + attr.args[0].value + "'", attr.line, module);
        }
        else if (attr.name == "callconv")
        {
            expect_args(1);
            const Token& arg = attr.args[0];
            if ((arg.type != TokenType_String && arg.type != TokenType_Identifier) || !is_known_call_conv(arg.value))
                fail("Unknown calling convention '" + arg.value + "' (expected one of: c, cdecl, stdcall, "
                     "fastcall, vectorcall, thiscall, win64, sysv)", attr.line, module);
        }
        else if (attr.name == "feat")
        {
            if (attr.args.empty())
                fail("'@feat' expects at least one feature name", attr.line, module);
            for (const auto& arg : attr.args)
                if (arg.type != TokenType_Identifier && arg.type != TokenType_String)
                    fail("'@feat' arguments must be feature names, got '" + arg.value + "'", attr.line, module);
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
            fail("Unknown attribute '@" + attr.name + "'", attr.line, module);

        const AttrDef* def = it->second;
        if (std::find(stack.begin(), stack.end(), def) != stack.end())
            fail("Attribute '@" + attr.name + "' is defined in terms of itself", attr.line, module);
        if (attr.args.size() != def->params.size())
            fail("Attribute '@" + attr.name + "' expects " + std::to_string(def->params.size()) +
                 " argument(s), got " + std::to_string(attr.args.size()), attr.line, module);

        stack.push_back(def);
        const DefMap& def_scope = m_scopes.at(m_def_module.at(def));
        for (const auto& inner : def->attributes)
        {
            AttributeNode copy = inner;
            copy.line = attr.line;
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
                fail("Attribute '@" + attr.name + "' cannot be applied to " + kind_names[kind], attr.line, module);

            if (attr.name != "feat")
                for (size_t j = 0; j < i; j++)
                    if (out[j].name == attr.name)
                        fail("Duplicate attribute '@" + attr.name + "'", attr.line, module);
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
    ModuleResolver(std::map<std::string, std::unique_ptr<ModuleAST>>& modules, const std::string& builtin_module)
        : m_modules(modules), m_builtin_module(builtin_module) {}

    void resolve_all(void)
    {
        std::set<std::string> known;
        for (auto& [name, module] : m_modules)
        {
            m_unit_name = &name;
            if (name != m_builtin_module && module->scope->path.empty())
                fail("A file must start with its module declaration, e.g. 'module game;'", 1);
            known.insert(module->scope->path);
        }

        for (auto& [name, module] : m_modules)
        {
            m_unit_name = &name;
            m_scope = module->scope.get();

            for (const auto& use : module->usings)
                if (!known.count(use->name))
                    fail("Unknown module '" + use->name + "'", use->line);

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
        struct Seen { const std::string* unit; uint32_t line; bool is_proc; };
        std::unordered_map<std::string, Seen> seen;

        for (const auto& [name, module] : modules)
        {
            auto add = [&](const auto& decl, bool is_proc) {
                std::string key = qualify_name(decl->ns, decl->name);
                auto [it, inserted] = seen.emplace(key, Seen{&name, decl->line, is_proc});
                if (inserted || (is_proc && it->second.is_proc))
                    return;
                std::string where = *it->second.unit == name ? "" : " in module " + *it->second.unit;
                throw std::runtime_error("'" + decl->name + "' is already declared on line " +
                    std::to_string(it->second.line) + where + ", on line " + std::to_string(decl->line) +
                    " in module " + name);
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
    std::vector<std::set<std::string>> m_locals;
    const ModuleScope* m_scope = nullptr;
    const std::string* m_unit_name = nullptr;

    [[noreturn]] void fail(const std::string& msg, uint32_t line) const
    {
        throw std::runtime_error(msg + " on line " + std::to_string(line) + " in module " + *m_unit_name);
    }

    bool is_local(const std::string& name) const
    {
        for (const auto& scope : m_locals)
            if (scope.count(name))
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

        if (!m_scope->aliases.count(root->name) && !m_scope->imports(root->name))
            return;

        MemberAccess* target = chain[0];
        auto qualified = std::make_unique<Identifier>();
        qualified->line = target->line;
        qualified->name = root->name + "." + target->member;
        qualified->generic_args = std::move(target->generic_args);

        if (chain.size() > 1)
            chain[1]->object = std::move(qualified);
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
                fail("Type arguments can only be given to a function, but '" + e->member + "' is a member", e->line);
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
                rewrite_expr(c->value);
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
            attr.line = current_line();
            advance();
            expect(TokenType_Identifier, "Expected attribute name after '@'");
            attr.name = m_last.value;

            if (match('('))
            {
                if (!check(')'))
                {
                    do {
                        if (!match(TokenType_Identifier) && !match(TokenType_Number) && !match(TokenType_String))
                            throw std::runtime_error("Expected identifier, number or string as argument of '@"
                                + attr.name + "' on line " + std::to_string(current_line()) + " in module " + m_module_name);
                        attr.args.push_back(m_last);
                    } while (match(','));
                }
                expect(')', "Expected ')' after attribute arguments");
            }

            attributes.push_back(std::move(attr));

            if (check(',') && peek_is('@'))
                throw std::runtime_error("Attributes are separated by spaces, not commas (write '@" + attributes.back().name
                    + " @...'), on line " + std::to_string(current_line()) + " in module " + m_module_name);
        }

        return attributes;
    }

    std::unique_ptr<AttrDef> parse_attr_def(void)
    {
        auto def = std::make_unique<AttrDef>();
        def->line = current_line();
        expect('@', "Expected '@' after 'attrdef'");
        expect(TokenType_Identifier, "Expected attribute name after '@'");
        def->name = m_last.value;

        if (match('('))
        {
            if (!check(')'))
            {
                do {
                    expect(TokenType_Identifier, "Expected parameter name in attrdef");
                    if (std::find(def->params.begin(), def->params.end(), m_last.value) != def->params.end())
                        throw std::runtime_error("Duplicate attrdef parameter '" + m_last.value + "' on line "
                            + std::to_string(current_line()) + " in module " + m_module_name);
                    def->params.push_back(m_last.value);
                } while (match(','));
            }
            expect(')', "Expected ')' after attrdef parameters");
        }

        expect('=', "Expected '=' after attrdef name");
        def->attributes = parse_attribute_list();
        if (def->attributes.empty())
            throw std::runtime_error("attrdef '@" + def->name + "' must contain at least one attribute on line "
                + std::to_string(def->line) + " in module " + m_module_name);
        expect(';', "Expected ';' after attrdef");
        return def;
    }

    std::unique_ptr<ModuleAST> parse_module(void)
    {
        std::unique_ptr<ModuleAST> module = std::make_unique<ModuleAST>();
        module->scope = std::make_unique<ModuleScope>();
        m_ns = module->scope.get();

        while (m_current.type != TokenType_EOF)
            parse_top_level(*module);

        return module;
    }

    [[noreturn]] void fail(const std::string& msg, uint32_t line) const
    {
        throw std::runtime_error(msg + " on line " + std::to_string(line) + " in module " + m_module_name);
    }

    std::string parse_module_name(const char* what)
    {
        expect(TokenType_Identifier, std::string("Expected module name after '") + what + "'");
        std::string name = m_last.value;
        if (check('.'))
            fail("Module names can't contain '.'; use one name such as '" + name + "_" +
                 (peek_is(TokenType_Identifier) ? m_next.value : std::string("name")) + "'", current_line());
        return name;
    }

    void parse_module_decl(ModuleAST& module)
    {
        uint32_t line = current_line();
        advance();
        if (!m_ns->path.empty())
            fail("A file can only belong to one module", line);
        if (!module.usings.empty() || !module.structs.empty() || !module.enums.empty() || !module.aliases.empty() ||
            !module.globals.empty() || !module.procs.empty() || !module.attrdefs.empty() || !module.requires_.empty() ||
            !module.static_asserts.empty())
            fail("The module declaration must come first in the file", line);
        m_ns->path = parse_module_name("module");
        module.attributes = parse_attribute_list();
        expect(';', "Expected ';' after module declaration");
    }

    void parse_using(ModuleAST& module, uint32_t line)
    {
        auto use = std::make_unique<UsingDecl>();
        use->line = line;
        if (check(TokenType_Identifier) && m_current.value == "namespace" && peek_is(TokenType_Identifier))
            fail("Namespaces were replaced by modules: write 'using m;' to use a module as 'm.name', "
                 "or 'using m as *;' to use its names directly", line);
        use->name = parse_module_name("using");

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
        expect(';', "Expected ';' after using declaration");

        if (use->alias == "*")
        {
            if (std::find(m_ns->usings.begin(), m_ns->usings.end(), use->name) == m_ns->usings.end())
                m_ns->usings.push_back(use->name);
        }
        else
        {
            auto [it, inserted] = m_ns->aliases.emplace(use->alias, use->name);
            if (!inserted && it->second != use->name)
                fail("'" + use->alias + "' already refers to module '" + it->second + "'; pick another name with 'using " +
                     use->name + " as name;'", line);
        }
        module.usings.push_back(std::move(use));
    }

    void parse_top_level(ModuleAST& module_ref)
    {
        ModuleAST* module = &module_ref;
        if (check(TokenType_Identifier) && m_current.value == "module" && peek_is(TokenType_Identifier))
        {
            parse_module_decl(module_ref);
            return;
        }
        if (check(TokenType_Identifier) && m_current.value == "namespace" && peek_is(TokenType_Identifier))
            fail("Namespaces were replaced by modules: start the file with 'module name;' instead", current_line());

        if (check('@'))
            throw std::runtime_error("Attributes go after the declaration, e.g. 'foo() @inline { }' or "
                "'struct Foo @align(16) { }', on line " + std::to_string(current_line()) + " in module " + m_module_name);

        if (check(TokenType_Identifier) || check('('))
        {
            uint32_t decl_line = current_line();
            const bool is_pub = match("pub");
            const bool is_extern = match("extern");
            bool is_c_abi = false;
            if (is_extern && match(TokenType_String))
            {
                if (m_last.value != "C")
                    throw std::runtime_error("Unknown extern ABI \"" + m_last.value + "\" (only \"C\" is supported) on line "
                        + std::to_string(decl_line) + " in module " + m_module_name);
                is_c_abi = true;
            }

            if (match("struct"))
            {
                std::unique_ptr<StructDecl> decl = parse_struct_decl();
                decl->is_pub = is_pub;
                decl->line = decl_line;
                decl->ns = m_ns;
                module->structs.push_back(std::move(decl));
            }
            else if (match("enum"))
            {
                std::unique_ptr<EnumDecl> decl = parse_enum_decl();
                decl->is_pub = is_pub;
                decl->line = decl_line;
                decl->ns = m_ns;
                module->enums.push_back(std::move(decl));
            }
            else if (match("attrdef"))
            {
                auto def = parse_attr_def();
                def->is_pub = is_pub;
                module->attrdefs.push_back(std::move(def));
            }
            else if (match("using"))
            {
                if (is_pub)
                    fail("'using' cannot be 'pub'", decl_line);
                parse_using(*module, decl_line);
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
                require_decl->line = decl_line;
                expect(TokenType_String, "Expected library name string after 'require'");
                require_decl->library = m_last.value;
                require_decl->attributes = parse_attribute_list();
                expect(';', "Expected ';' after require declaration");
                module->requires_.push_back(std::move(require_decl));
            }
            else if (match("typename"))
            {
                std::unique_ptr<AliasDecl> alias = std::make_unique<AliasDecl>();
                alias->line = decl_line;
                alias->is_pub = is_pub;
                alias->ns = m_ns;
                expect(TokenType_Identifier, "Expected alias name after '='");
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
                    std::unique_ptr<ProcDecl> proc = parse_proc_decl(is_extern, std::move(type));
                    proc->is_c_abi = is_c_abi;
                    proc->is_pub = is_pub;
                    proc->line = decl_line;
                    proc->ns = m_ns;
                    module->procs.push_back(std::move(proc));
                }
                else if (type)
                {
                    auto var = std::make_unique<GlobalVarDecl>();
                    var->type = std::move(type);
                    var->line = current_line();
                    expect(TokenType_Identifier, "Expected global variable name");
                    var->name = m_last.value;
                    var->is_pub = is_pub;
                    var->is_extern = is_extern;
                    var->ns = m_ns;
                    var->attributes = parse_attribute_list();

                    if (match('='))
                    {
                        if (is_extern)
                            fail("An 'extern' variable is defined in C and cannot have an initializer", var->line);
                        var->init = parse_expr();
                    }

                    expect(';', "Expected ';' after global variable declaration");
                    module->globals.push_back(std::move(var));
                }
                else
                {
                    std::string name = check(TokenType_Identifier) ? m_current.value : std::string(1, (char)m_current.type);
                    throw std::runtime_error("Unexpected token at top level: " + name + " (declarations are written "
                        "'type name', e.g. 'i32 count = 0;' or 'i32 main()') on line " + std::to_string(current_line())
                        + " in module " + m_module_name);
                }
            }
        }
        else
        {
            std::string msg = "Unexpected token at module level: ";
            if (m_current.type == TokenType_Identifier)
                msg += m_current.value;
            else if (m_current.type < 256)
                msg += std::string(1, (char)m_current.type);
            else
                msg += "token type " + std::to_string(m_current.type);
            throw std::runtime_error(msg + " on line " + std::to_string(current_line()) + " in module " + m_module_name);
        }
    }

    std::unique_ptr<TypeNode> parse_type(bool allow_array_dims = true)
    {
        std::unique_ptr<TypeNode> type = std::make_unique<TypeNode>();
        type->line = current_line();
        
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
            throw std::runtime_error("Function types are written with the return type first, e.g. 'void (i32, i32)' or "
                "'i32 (i32 a, i32 b)', on line " + std::to_string(current_line()) + " in module " + m_module_name);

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
                type->generic_args.push_back(parse_type());
            } while (match(','));
            expect_close_angle("Expected '>' after type arguments");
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
            function->line = type->line;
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
                    throw std::runtime_error("Array size must be a non-negative integer on line " +
                        std::to_string(m_last.line) + " in module " + m_module_name);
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
        return parse_assignment();
    }

    std::unique_ptr<ExprNode> parse_assignment(void)
    {
        auto expr = parse_ternary();
        
        uint32_t op_line = current_line();

        if (match('='))
        {
            auto binary = std::make_unique<BinaryExpr>();
            binary->line = op_line;
            binary->left = std::move(expr);
            binary->op = '=';
            binary->right = parse_assignment();
            return binary;
        }

        if (match(TokenType_PlusEqual) || match(TokenType_MinusEqual) || 
            match(TokenType_StarEqual) || match(TokenType_SlashEqual) || 
            match(TokenType_PercentEqual) || is_bitwise_assign())
        {
            auto binary = std::make_unique<BinaryExpr>();
            binary->line = op_line;
            binary->left = std::move(expr);
            binary->op = m_last.type;
            binary->right = parse_assignment();
            return binary;
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_ternary(void)
    {
        auto expr = parse_logical_or();

        if (match('?'))
        {
            uint32_t op_line = current_line();
            auto ternary = std::make_unique<TernaryExpr>();
            ternary->line = op_line;
            ternary->condition = std::move(expr);
            ternary->then_expr = parse_expr();
            expect(':', "Expected ':' in ternary expression");
            ternary->else_expr = parse_ternary();
            return ternary;
        }

        return expr;
    }

    std::unique_ptr<ExprNode> parse_logical_or(void)
    {
        auto expr = parse_logical_and();

        while (true)
        {
            uint32_t op_line = current_line();
            if (!match(TokenType_OrOr))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = op_line;
            binary->left = std::move(expr);
            binary->op = TokenType_OrOr;
            binary->right = parse_logical_and();
            expr = std::move(binary);
        }

        return expr;
    }

    std::unique_ptr<ExprNode> parse_logical_and(void)
    {
        auto expr = parse_comparison();

        while (true)
        {
            uint32_t op_line = current_line();
            if (!match(TokenType_AndAnd))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = op_line;
            binary->left = std::move(expr);
            binary->op = TokenType_AndAnd;
            binary->right = parse_comparison();
            expr = std::move(binary);
        }

        return expr;
    }

    std::unique_ptr<ExprNode> parse_bitwise_or(void)
    {
        auto expr = parse_bitwise_xor();
        
        while (true)
        {
            uint32_t op_line = current_line();
            if (!match('|'))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = op_line;
            binary->left = std::move(expr);
            binary->op = '|';
            binary->right = parse_bitwise_xor();
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_bitwise_xor(void)
    {
        auto expr = parse_bitwise_and();
        
        while (true)
        {
            uint32_t op_line = current_line();
            if (!match('^'))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = op_line;
            binary->left = std::move(expr);
            binary->op = '^';
            binary->right = parse_bitwise_and();
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_bitwise_and(void)
    {
        auto expr = parse_shift();
        
        while (true)
        {
            uint32_t op_line = current_line();
            if (!match('&'))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = op_line;
            binary->left = std::move(expr);
            binary->op = '&';
            binary->right = parse_shift();
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_comparison(void)
    {
        auto expr = parse_bitwise_or();
        
        while (true)
        {
            uint32_t op_line = current_line();
            if (!match(TokenType_EqualEqual) && !match(TokenType_NotEqual) &&
                !match('<') && !match(TokenType_LessEqual) &&
                !match('>') && !match(TokenType_GreaterEqual) && !match("is"))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = op_line;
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
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_shift(void)
    {
        auto expr = parse_additive();
        
        while (true)
        {
            uint32_t op_line = current_line();
            if (!match(TokenType_LeftShift) && !match(TokenType_RightShift))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = op_line;
            binary->left = std::move(expr);
            binary->op = (m_last.type == TokenType_LeftShift) ? TokenType_LeftShift : TokenType_RightShift;
            binary->right = parse_additive();
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_additive(void)
    {
        auto expr = parse_multiplicative();
        
        while (true)
        {
            uint32_t op_line = current_line();
            if (!match('+') && !match('-'))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = op_line;
            binary->left = std::move(expr);
            binary->op = m_last.value[0];
            binary->right = parse_multiplicative();
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_multiplicative(void)
    {
        auto expr = parse_unary();
        
        while (true)
        {
            uint32_t op_line = current_line();
            if (!match('*') && !match('/') && !match('%'))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = op_line;
            binary->left = std::move(expr);
            binary->op = m_last.value[0];
            binary->right = parse_unary();
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> parse_unary(void)
    {
        uint32_t op_line = current_line();
        if (match(TokenType_PlusPlus) || match(TokenType_MinusMinus))
        {
            auto inc_dec = std::make_unique<IncDecExpr>();
            inc_dec->line = op_line;
            inc_dec->is_increment = m_last.type == TokenType_PlusPlus;
            inc_dec->is_prefix = true;
            inc_dec->operand = parse_unary();
            return inc_dec;
        }

        if (match('-') || match('!') || match('&') || match('*') || match('~'))
        {
            auto unary = std::make_unique<UnaryExpr>();
            unary->line = op_line;
            unary->op = m_last.value[0];
            unary->is_prefix = true;
            unary->operand = parse_unary();
            return unary;
        }
        
        return parse_postfix();
    }

    std::unique_ptr<ExprNode> parse_postfix(void)
    {
        return parse_postfix_ops(parse_primary());
    }

    std::unique_ptr<ExprNode> parse_postfix_ops(std::unique_ptr<ExprNode> expr)
    {
        while (true)
        {
            uint32_t op_line = current_line();
            if (match('['))
            {
                auto access = std::make_unique<ArrayAccess>();
                access->line = op_line;
                access->array = std::move(expr);
                access->index = parse_expr();
                expect(']', "Expected ']'");
                expr = std::move(access);
            }
            else if (match('.'))
            {
                auto member = std::make_unique<MemberAccess>();
                member->line = op_line;
                member->object = std::move(expr);
                expect(TokenType_Identifier, "Expected member name");
                member->member = m_last.value;
                try_parse_generic_args(member->generic_args);

                std::string path;
                if (!m_parsing_statement && check('{') && dotted_path(member->object.get(), path))
                {
                    auto init = std::make_unique<StructInit>();
                    init->line = op_line;
                    init->type_name = path + "." + member->member;
                    init->type_args = std::move(member->generic_args);
                    advance();
                    parse_struct_init_fields(*init);
                    expr = std::move(init);
                    continue;
                }

                expr = std::move(member);
            }
            else if (match('('))
            {
                auto call = std::make_unique<CallExpr>();
                call->line = op_line;
                call->callee = std::move(expr);
                
                parse_call_args(call->args);
                expr = std::move(call);
            }
            else if (match(TokenType_PlusPlus) || match(TokenType_MinusMinus))
            {
                auto inc_dec = std::make_unique<IncDecExpr>();
                inc_dec->line = op_line;
                inc_dec->is_increment = m_last.type == TokenType_PlusPlus;
                inc_dec->is_prefix = false;
                inc_dec->operand = std::move(expr);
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
        uint32_t primary_line = current_line();

        if (match(TokenType_Number))
        {
            auto num = std::make_unique<NumberLiteral>();
            num->line = primary_line;
            num->value = m_last.value;
            num->type = classify_number_literal(m_last.value, num->numeric_part);
            return num;
        }
        
        if (match(TokenType_String))
        {
            auto str = std::make_unique<::StringLiteral>();
            str->line = primary_line;
            str->value = m_last.value;
            while (match(TokenType_String))
                str->value += m_last.value;
            return str;
        }

        if (match(TokenType_Char))
        {
            auto chr = std::make_unique<CharLiteral>();
            chr->line = primary_line;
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
            init->line = primary_line;
            parse_struct_init_fields(*init);
            return init;
        }

        if (check('['))
            throw std::runtime_error("Array literals are written with braces, e.g. '{ 1, 2, 3 }', on line " +
                                     std::to_string(primary_line) + " in module " + m_module_name);
        
        if (match(TokenType_Identifier))
        {
            std::string name = m_last.value;

            if (name == "true" || name == "false")
            {
                auto bool_lit = std::make_unique<BoolLiteral>();
                bool_lit->line = primary_line;
                bool_lit->value = (name == "true");
                return bool_lit;
            }

            if (name == "null")
            {
                auto null_lit = std::make_unique<NullLiteral>();
                null_lit->line = primary_line;
                return null_lit;
            }

            if (name == "sizeof" && match('('))
            {
                auto sizeof_expr = std::make_unique<SizeofExpr>();
                sizeof_expr->line = primary_line;
                auto operand = parse_typeof_operand(false);
                sizeof_expr->type = std::move(operand->type);
                sizeof_expr->operand = std::move(operand->operand);
                expect(')', "Expected ')' after sizeof operand");
                return sizeof_expr;
            }
            
            if (name == "cast" && match('('))
            {
                auto cast = std::make_unique<CastExpr>();
                cast->line = primary_line;
                cast->target_type = parse_type();
                expect(')', "Expected ')' after cast type");
                cast->operand = parse_unary();
                return cast;
            }

            if (name == "new" && check(TokenType_Identifier))
            {
                auto new_expr = std::make_unique<NewExpr>();
                new_expr->line = primary_line;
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
                typeof_expr->line = primary_line;
                expect(')', "Expected ')' after " + name + " operand");
                return typeof_expr;
            }

            std::vector<std::unique_ptr<TypeNode>> generic_args;
            try_parse_generic_args(generic_args);

            if (!m_parsing_statement && match('{'))
            {
                auto init = std::make_unique<StructInit>();
                init->line = primary_line;
                init->type_name = name;
                init->type_args = std::move(generic_args);
                parse_struct_init_fields(*init);
                return init;
            }
            
            auto ident = std::make_unique<Identifier>();
            ident->line = primary_line;
            ident->name = name;
            ident->generic_args = std::move(generic_args);
            return ident;
        }
        
        throw std::runtime_error("Expected expression on line " + std::to_string(primary_line) + " in module " + m_module_name);
    }

    std::unique_ptr<VarDecl> parse_var_decl(std::unique_ptr<TypeNode> type)
    {
        auto var = std::make_unique<VarDecl>();
        var->type = std::move(type);
        var->line = current_line();

        expect(TokenType_Identifier, "Expected variable name");
        var->name = m_last.value;

        if (match('='))
            var->init = parse_expr();

        expect(';', "Expected ';' after variable declaration");
        return var;
    }

    std::unique_ptr<StaticAssertStmt> parse_static_assert(uint32_t line)
    {
        auto check = std::make_unique<StaticAssertStmt>();
        check->line = line;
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
        return check;
    }

    std::unique_ptr<StmtNode> parse_stmt(void)
    {
        uint32_t stmt_line = current_line();

        if (check(TokenType_Identifier) && m_current.value == "using" && peek_is(TokenType_Identifier))
            fail("'using' goes at the top of the file, after the module declaration", stmt_line);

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
            ret->line = stmt_line;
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
            break_stmt->line = stmt_line;
            expect(';', "Expected ';' after 'break'");
            return break_stmt;
        }

        if (match("continue"))
        {
            auto continue_stmt = std::make_unique<ContinueStmt>();
            continue_stmt->line = stmt_line;
            expect(';', "Expected ';' after 'continue'");
            return continue_stmt;
        }

        if (match("if"))
        {
            auto statement = std::make_unique<IfStmt>();
            statement->line = stmt_line;
            m_parsing_statement = true;
            statement->condition = parse_expr();
            m_parsing_statement = false;
            statement->then_branch = parse_block();
            if (match("else"))
            {
                if (check(TokenType_Identifier) && m_current.value == "if")
                {
                    auto block = std::make_unique<BlockStmt>();
                    block->line = current_line();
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
            statement->line = stmt_line;
            m_parsing_statement = true;
            statement->condition = parse_expr();
            m_parsing_statement = false;
            statement->then_branch = parse_block();
            return statement;
        }
        
        if (match("do"))
        {
            auto statement = std::make_unique<DoWhileStmt>();
            statement->line = stmt_line;
            statement->then_branch = parse_block();
            if (!match("while"))
                throw std::runtime_error(std::string("Expected 'while' after 'do' block on line ") + std::to_string(m_lexer.get_current_line()) + " in module " + m_module_name);
            m_parsing_statement = true;
            statement->condition = parse_expr();
            m_parsing_statement = false;
            expect(';', "Expected ';' after do-while condition");
            return statement;
        }
        
        if (match("for"))
        {
            auto stmt = parse_for_stmt();
            stmt->line = stmt_line;
            return stmt;
        }

        if (check(TokenType_Identifier) && m_current.value == "free" && !peek_is('=') && match("free"))
        {
            auto free_stmt = std::make_unique<FreeStmt>();
            free_stmt->line = stmt_line;
            free_stmt->value = parse_expr();
            expect(';', "Expected ';' after 'free'");
            return free_stmt;
        }

        if (match("match"))
        {
            auto stmt = parse_match_stmt();
            stmt->line = stmt_line;
            return stmt;
        }
        
        if (check('{'))
        {
            return parse_block();
        }
        
        if (auto type = try_parse_decl_type(false))
        {
            auto var = parse_var_decl(std::move(type));
            var->line = stmt_line;
            return var;
        }

        if (check(TokenType_Identifier) && peek_is(':'))
            throw std::runtime_error("Variables are declared C-style with an explicit type, e.g. 'i32 " + m_current.value
                + " = 0;' ('name: type' and 'name := value' are not supported) on line "
                + std::to_string(stmt_line) + " in module " + m_module_name);

        if (check(TokenType_Identifier))
        {
            std::string ident_name = m_current.value;
            uint32_t ident_line = current_line();
            advance();

            {
                auto ident = std::make_unique<Identifier>();
                ident->name = ident_name;
                ident->line = ident_line;
                try_parse_generic_args(ident->generic_args);
                
                std::unique_ptr<ExprNode> expr = parse_postfix_ops(std::move(ident));
                
                uint32_t assign_line = current_line();
                if (match('=') || match(TokenType_PlusEqual) || match(TokenType_MinusEqual) ||
                    match(TokenType_StarEqual) || match(TokenType_SlashEqual) || match(TokenType_PercentEqual) || is_bitwise_assign())
                {
                    auto binary = std::make_unique<BinaryExpr>();
                    binary->line = assign_line;
                    binary->left = std::move(expr);
                    binary->op = m_last.type;
                    binary->right = parse_assignment();
                    expr = std::move(binary);
                }
                
                auto stmt = std::make_unique<ExprStmt>();
                stmt->line = stmt_line;
                stmt->expr = std::move(expr);
                expect(';', "Expected ';'");
                return stmt;
            }
        }
        
        auto stmt = std::make_unique<ExprStmt>();
        stmt->line = stmt_line;
        stmt->expr = parse_expr();
        expect(';', "Expected ';' after expression");
        return stmt;
    }

    std::unique_ptr<BlockStmt> parse_block(void)
    {
        uint32_t block_line = current_line();
        expect('{', "Expected '{'");
        
        auto block = std::make_unique<BlockStmt>();
        block->line = block_line;
        
        while (!check('}') && !check(TokenType_EOF))
        {
            block->statements.push_back(parse_stmt());
        }
        
        expect('}', "Expected '}'");
        return block;
    }

    std::unique_ptr<EnumDecl> parse_enum_decl(void)
    {
        auto enum_decl = std::make_unique<EnumDecl>();
        
        expect(TokenType_Identifier, "Expected enum name");
        enum_decl->name = m_last.value;
        enum_decl->line = m_lexer.get_current_line();
        enum_decl->generic_params = parse_generic_params(enum_decl->generic_constraints);

        if (match(':'))
            enum_decl->base_type = parse_type();

        enum_decl->attributes = parse_attribute_list();
        expect('{', "Expected '{'");
        
        while (!check('}'))
        {
            expect(TokenType_Identifier, "Expected enum value name");
            EnumValue val;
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
                    fail("Enum value '" + val.name + "' has empty '()'; leave the parentheses out", current_line());
            }
            
            if (match('='))
                val.expr = parse_expr();
            
            enum_decl->values.push_back(std::move(val));
            
            if (!check('}'))
                match(',');
        }
        
        expect('}', "Expected '}'");
        if (!enum_decl->generic_params.empty() && !enum_decl->is_tagged())
            fail("Generic enum '" + enum_decl->name + "' must have a value that holds data", enum_decl->line);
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
        match_stmt->line = current_line();
        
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
                case_stmt->value = parse_expr();
                m_parsing_statement = false;

                auto* call = dynamic_cast<CallExpr*>(case_stmt->value.get());
                if (call && dynamic_cast<MemberAccess*>(call->callee.get()))
                {
                    for (const auto& arg : call->args)
                    {
                        auto* id = dynamic_cast<Identifier*>(arg.get());
                        if (!id || !id->generic_args.empty() || id->name.find('.') != std::string::npos)
                            fail("A match pattern binds plain names, like 'Shape.Circle(radius)'", arg->line);
                        case_stmt->bindings.push_back(id->name);
                    }
                    case_stmt->has_bindings = true;
                    case_stmt->value = std::move(call->callee);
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
        struct_decl->line = m_lexer.get_current_line();
        struct_decl->generic_params = parse_generic_params(struct_decl->generic_constraints);
        struct_decl->attributes = parse_attribute_list();
            
        expect('{', "Expected '{'");

        while (!check('}'))
        {
            std::unique_ptr<StructField> field = std::make_unique<StructField>();
            field->type = parse_type();

            expect(TokenType_Identifier, "Expected field name after field type");
            field->name = m_last.value;
            field->attributes = parse_attribute_list();

            if (match('='))
                field->default_value = parse_expr();

            struct_decl->fields.push_back(std::move(field));

            if (check(','))
                throw std::runtime_error("Struct fields end with ';', not ',', on line " + std::to_string(current_line())
                    + " in module " + m_module_name);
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
        proc->line = m_lexer.get_current_line();
        proc->is_extern = is_extern;
        proc->generic_params = parse_generic_params(proc->generic_constraints);

        if (is_extern && !proc->generic_params.empty())
            throw std::runtime_error("Extern proc '" + proc->name + "' cannot be generic on line "
                + std::to_string(m_lexer.get_current_line()) + " in module " + m_module_name);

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
                        throw std::runtime_error("C-style '...' is only allowed on extern procs; use a typed"
                            " variadic parameter like '..any args' instead on line "
                            + std::to_string(m_lexer.get_current_line()) + " in module " + m_module_name);
                    proc->is_vararg = true;
                    expect(')', "Expected ')' after '...'");
                    break;
                }
            }

            param.type = parse_type();
            expect(TokenType_Identifier, "Expected parameter name after parameter type");
            param.name = m_last.value;

            if (param.is_variadic)
            {
                if (!check(')'))
                    throw std::runtime_error("Variadic parameter '" + param.name + "' must be the last"
                        " parameter on line " + std::to_string(m_lexer.get_current_line()) + " in module " + m_module_name);
            }
            else if (match('='))
            {
                param.default_value = parse_expr();
                has_default = true;
            }
            else if (has_default)
            {
                throw std::runtime_error(
                    "Required parameter '" + param.name + "' cannot follow a parameter"
                    " with a default value on line " + std::to_string(m_lexer.get_current_line())
                    + " in module " + m_module_name);
            }

            proc->params.push_back(std::move(param));

            if (!check(')'))
                expect(',', "Expected ',' or ')' after parameter");
        }

        if (check(TokenType_Arrow))
            throw std::runtime_error("The return type of '" + proc->name + "' goes before its name, e.g. 'i32 "
                + proc->name + "(...)', on line " + std::to_string(current_line()) + " in module " + m_module_name);

        proc->attributes = parse_attribute_list();

        if (is_extern)
            expect(';', "Expected ';' after extern proc declaration");
        else
            proc->body = parse_block();

        return proc;
    }

private:

    uint32_t current_line() const { return m_lexer.get_current_line(); }

    static bool is_reserved_word(const std::string& word)
    {
        static const std::set<std::string> words = {
            "return", "break", "continue", "if", "else", "while", "do", "for", "match", "is", "static_assert",
            "new", "cast", "sizeof", "typeof", "typeinfo", "true", "false", "null", "using", "struct",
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

    std::vector<std::string> parse_generic_params(std::vector<GenericConstraint>& out_constraints)
    {
        std::vector<std::string> params;
        if (!match('<'))
            return params;

        do {
            expect(TokenType_Identifier, "Expected type parameter name");
            if (std::find(params.begin(), params.end(), m_last.value) != params.end())
                throw std::runtime_error("Duplicate type parameter '" + m_last.value + "' on line "
                    + std::to_string(m_lexer.get_current_line()) + " in module " + m_module_name);
            params.push_back(m_last.value);

            GenericConstraint constraint;
            if (match(':'))
            {
                do {
                    constraint.push_back(parse_type());
                } while (match('|'));
            }
            out_constraints.push_back(std::move(constraint));
        } while (match(','));

        expect_close_angle("Expected '>' after type parameters");
        return params;
    }

    void expect_close_angle(const std::string& msg)
    {
        if (match('>'))
            return;

        if (check(TokenType_RightShift) || check(TokenType_GreaterEqual))
        {
            const int line = m_current.line;
            m_last = {(TokenType)'>', ">", line};
            m_current = (m_current.type == TokenType_RightShift)
                ? Token{(TokenType)'>', ">", line}
                : Token{(TokenType)'=', "=", line};
            return;
        }

        expect('>', msg);
    }

    bool try_parse_generic_args(std::vector<std::unique_ptr<TypeNode>>& out)
    {
        if (!check('<') || !peek_is(TokenType_Identifier))
            return false;

        State state = save_state();

        try
        {
            advance();
            std::vector<std::unique_ptr<TypeNode>> args;
            do {
                args.push_back(parse_type());
            } while (match(','));
            expect_close_angle("Expected '>' after type arguments");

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
                    spread->line = current_line();
                    advance();
                    advance();
                    spread->operand = parse_expr();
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
        Token current, last, next;
        bool has_next;
    };

    State save_state(void) const { return {m_lexer.save_state(), m_current, m_last, m_next, m_has_next}; }

    void restore_state(const State& state)
    {
        m_lexer.restore_state(state.lexer);
        m_current = state.current;
        m_last = state.last;
        m_next = state.next;
        m_has_next = state.has_next;
    }

    void advance(void)
    {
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
            throw std::runtime_error(msg + " on line " + std::to_string(m_lexer.get_current_line()) + " in module " + m_module_name);
    }

    const std::string &m_module_name;
    Lexer &m_lexer;
    Token m_current;
    Token m_last;
    Token m_next;
    bool m_has_next = false;
    bool m_parsing_statement = false;
    ModuleScope* m_ns = nullptr;

};