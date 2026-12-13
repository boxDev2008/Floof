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

    bool Imports(const std::string& module) const
    {
        if (module == path || std::find(usings.begin(), usings.end(), module) != usings.end())
            return true;
        for (const auto& [alias, target] : aliases)
            if (target == module)
                return true;
        return false;
    }
};

inline std::string QualifyName(const ModuleScope* ns, const std::string& name)
{
    return (!ns || ns->path.empty()) ? name : ns->path + "." + name;
}

struct AttributeNode {
    std::string name;
    std::vector<Token> args;
    uint32_t line = 0;
};

typedef std::vector<AttributeNode> AttributeList;

inline const AttributeNode* FindAttribute(const AttributeList& list, const std::string& name)
{
    for (const auto& attr : list)
        if (attr.name == name)
            return &attr;
    return nullptr;
}

inline bool HasAttribute(const AttributeList& list, const std::string& name)
{
    return FindAttribute(list, name) != nullptr;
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

    bool IsTagged() const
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

inline void FindConditionPatterns(const ExprNode* cond, std::vector<const CallExpr*>& out)
{
    auto* b = dynamic_cast<const BinaryExpr*>(cond);
    if (!b)
        return;
    if (b->op == TokenType_AndAnd)
    {
        FindConditionPatterns(b->left.get(), out);
        FindConditionPatterns(b->right.get(), out);
        return;
    }
    if (b->op != TokenType_Is)
        return;
    auto* call = dynamic_cast<const CallExpr*>(b->right.get());
    if (call && dynamic_cast<const MemberAccess*>(call->callee.get()))
        out.push_back(call);
}

inline const Identifier* PatternBinding(const ExprNode* arg, bool* byRef = nullptr)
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
    if (byRef)
        *byRef = ref;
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

    bool HasVariadicParam() const { return !params.empty() && params.back().is_variadic; }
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

    static bool IsBuiltin(const std::string& name)
    {
        return name == "align" || name == "callconv" || name == "feat" ||
               name == "noreturn" || name == "inline" || name == "thread_local" || name == "packed" || name == "tag";
    }

    static bool IsKnownCallConv(const std::string& name)
    {
        static const std::set<std::string> names = {
            "c", "cdecl", "stdcall", "fastcall", "vectorcall", "thiscall", "win64", "sysv"
        };
        return names.count(name) > 0;
    }

    static uint64_t AlignValue(const AttributeNode& attr)
    {
        return std::stoull(attr.args[0].value, nullptr, 0);
    }

    AttributeResolver(std::map<std::string, std::unique_ptr<ModuleAST>>& modules, const std::string& builtinModule)
        : m_modules(modules), m_builtinModule(builtinModule) {}

    void ResolveAll(void)
    {
        for (auto& [name, module] : m_modules)
            for (const auto& def : module->attrdefs)
            {
                if (IsBuiltin(def->name))
                    Fail("Cannot redefine builtin attribute '@" + def->name + "'", def->line, name);
                m_defModule[def.get()] = name;
            }

        for (auto& [name, module] : m_modules)
            m_scopes[name] = CollectVisible(name);

        for (auto& [name, module] : m_modules)
        {
            Resolve(module->attributes, Decl_Module, name);
            for (auto& d : module->procs)
                Resolve(d->attributes, Decl_Proc, name);
            for (auto& d : module->structs)
            {
                Resolve(d->attributes, Decl_Struct, name);
                for (auto& f : d->fields)
                    Resolve(f->attributes, Decl_Field, name);
            }
            for (auto& d : module->enums)
                Resolve(d->attributes, Decl_Enum, name);
            for (auto& d : module->globals)
                Resolve(d->attributes, Decl_Global, name);
            for (auto& d : module->requires_)
                Resolve(d->attributes, Decl_Require, name);
            for (auto& d : module->static_asserts)
                Resolve(d->attributes, Decl_Require, name);

            for (auto& def : module->attrdefs)
                if (def->params.empty())
                {
                    AttributeList out;
                    std::vector<const AttrDef*> stack;
                    AttributeNode use{def->name, {}, def->line};
                    Expand(use, m_scopes[name], stack, name, out);
                }
        }
    }

private:
    using DefMap = std::unordered_map<std::string, const AttrDef*>;

    std::map<std::string, std::unique_ptr<ModuleAST>>& m_modules;
    std::string m_builtinModule;
    std::unordered_map<const AttrDef*, std::string> m_defModule;
    std::unordered_map<std::string, DefMap> m_scopes;

    [[noreturn]] static void Fail(const std::string& msg, uint32_t line, const std::string& module)
    {
        throw std::runtime_error(msg + " on line " + std::to_string(line) + " in module " + module);
    }

    static void AddDef(DefMap& map, const AttrDef* def, uint32_t line, const std::string& module)
    {
        auto [it, inserted] = map.emplace(def->name, def);
        if (!inserted && it->second != def)
            Fail("Attribute '@" + def->name + "' is defined in more than one visible module", line, module);
    }

    DefMap CollectVisible(const std::string& unitName)
    {
        DefMap map;
        const ModuleScope& self = *m_modules.at(unitName)->scope;
        for (const auto& [name, unit] : m_modules)
        {
            const std::string& module = unit->scope->path;
            const bool sameModule = name == unitName || (!module.empty() && module == self.path);
            if (!sameModule && name != m_builtinModule && !self.Imports(module))
                continue;
            for (const auto& def : unit->attrdefs)
                if (sameModule || def->is_pub)
                    AddDef(map, def.get(), def->line, unitName);
        }
        return map;
    }

    static void ValidateBuiltin(const AttributeNode& attr, const std::string& module)
    {
        auto expectArgs = [&](size_t n) {
            if (attr.args.size() != n)
                Fail("Attribute '@" + attr.name + "' expects " + std::to_string(n) + " argument(s)", attr.line, module);
        };

        if (attr.name == "noreturn" || attr.name == "inline" || attr.name == "thread_local" || attr.name == "packed")
            expectArgs(0);
        else if (attr.name == "tag")
        {
            expectArgs(1);
            if (attr.args[0].type != TokenType_String)
                Fail("'@tag' expects a string, got '" + attr.args[0].value + "'", attr.line, module);
        }
        else if (attr.name == "align")
        {
            expectArgs(1);
            uint64_t value = 0;
            if (attr.args[0].type == TokenType_Number)
            {
                try { value = AlignValue(attr); } catch (...) { value = 0; }
            }
            if (value == 0 || (value & (value - 1)) != 0)
                Fail("'@align' expects a power-of-two integer, got '" + attr.args[0].value + "'", attr.line, module);
        }
        else if (attr.name == "callconv")
        {
            expectArgs(1);
            const Token& arg = attr.args[0];
            if ((arg.type != TokenType_String && arg.type != TokenType_Identifier) || !IsKnownCallConv(arg.value))
                Fail("Unknown calling convention '" + arg.value + "' (expected one of: c, cdecl, stdcall, "
                     "fastcall, vectorcall, thiscall, win64, sysv)", attr.line, module);
        }
        else if (attr.name == "feat")
        {
            if (attr.args.empty())
                Fail("'@feat' expects at least one feature name", attr.line, module);
            for (const auto& arg : attr.args)
                if (arg.type != TokenType_Identifier && arg.type != TokenType_String)
                    Fail("'@feat' arguments must be feature names, got '" + arg.value + "'", attr.line, module);
        }
    }

    void Expand(
        const AttributeNode& attr,
        const DefMap& scope,
        std::vector<const AttrDef*>& stack,
        const std::string& module,
        AttributeList& out
    )
    {
        if (IsBuiltin(attr.name))
        {
            ValidateBuiltin(attr, module);
            out.push_back(attr);
            return;
        }

        auto it = scope.find(attr.name);
        if (it == scope.end())
            Fail("Unknown attribute '@" + attr.name + "'", attr.line, module);

        const AttrDef* def = it->second;
        if (std::find(stack.begin(), stack.end(), def) != stack.end())
            Fail("Attribute '@" + attr.name + "' is defined in terms of itself", attr.line, module);
        if (attr.args.size() != def->params.size())
            Fail("Attribute '@" + attr.name + "' expects " + std::to_string(def->params.size()) +
                 " argument(s), got " + std::to_string(attr.args.size()), attr.line, module);

        stack.push_back(def);
        const DefMap& defScope = m_scopes.at(m_defModule.at(def));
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
            Expand(copy, defScope, stack, module, out);
        }
        stack.pop_back();
    }

    void Resolve(AttributeList& attributes, DeclKind kind, const std::string& module)
    {
        if (attributes.empty())
            return;

        AttributeList out;
        for (const auto& attr : attributes)
        {
            std::vector<const AttrDef*> stack;
            Expand(attr, m_scopes.at(module), stack, module, out);
        }

        static const char* kindNames[] = { "functions", "structs", "enums", "global variables", "require declarations", "struct fields", "module declarations" };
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
                Fail("Attribute '@" + attr.name + "' cannot be applied to " + kindNames[kind], attr.line, module);

            if (attr.name != "feat")
                for (size_t j = 0; j < i; j++)
                    if (out[j].name == attr.name)
                        Fail("Duplicate attribute '@" + attr.name + "'", attr.line, module);
        }

        attributes = std::move(out);
    }
};

class AttributeFilter
{
public:
    AttributeFilter(const std::set<std::string>& flags)
        : m_flags(flags) {}

    void FilterModule(ModuleAST& module) const
    {
        if (!ShouldKeepItem(module.attributes))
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
        FilterItems(module.structs);
        FilterItems(module.enums);
        FilterItems(module.procs);
        FilterItems(module.requires_);
        FilterItems(module.static_asserts);
        FilterItems(module.globals);
        FilterItems(module.aliases);
    }

private:
    const std::set<std::string> &m_flags;

    bool ShouldKeepItem(const AttributeList& attributes) const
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
    void FilterItems(std::vector<std::unique_ptr<T>>& items) const
    {
        items.erase(
            std::remove_if(items.begin(), items.end(),
                [&](const std::unique_ptr<T>& item)
                {
                    return !ShouldKeepItem(item->attributes);
                }),
            items.end());
    }
};

class ModuleResolver
{
public:
    ModuleResolver(std::map<std::string, std::unique_ptr<ModuleAST>>& modules, const std::string& builtinModule)
        : m_modules(modules), m_builtinModule(builtinModule) {}

    void ResolveAll(void)
    {
        std::set<std::string> known;
        for (auto& [name, module] : m_modules)
        {
            m_unitName = &name;
            if (name != m_builtinModule && module->scope->path.empty())
                Fail("A file must start with its module declaration, e.g. 'module game;'", 1);
            known.insert(module->scope->path);
        }

        for (auto& [name, module] : m_modules)
        {
            m_unitName = &name;
            m_scope = module->scope.get();

            for (const auto& use : module->usings)
                if (!known.count(use->name))
                    Fail("Unknown module '" + use->name + "'", use->line);

            for (auto& decl : module->globals)
                RewriteExpr(decl->init);
            for (auto& decl : module->structs)
                for (auto& field : decl->fields)
                    RewriteExpr(field->default_value);
            for (auto& decl : module->enums)
                for (auto& value : decl->values)
                    RewriteExpr(value.expr);
            for (auto& proc : module->procs)
            {
                for (auto& param : proc->params)
                    RewriteExpr(param.default_value);
                if (!proc->body)
                    continue;

                m_locals.emplace_back();
                for (const auto& param : proc->params)
                    m_locals.back().insert(param.name);
                RewriteBlock(proc->body.get());
                m_locals.pop_back();
            }
        }
    }

    static void CheckDuplicates(const std::map<std::string, std::unique_ptr<ModuleAST>>& modules)
    {
        struct Seen { const std::string* unit; uint32_t line; bool isProc; };
        std::unordered_map<std::string, Seen> seen;

        for (const auto& [name, module] : modules)
        {
            auto add = [&](const auto& decl, bool isProc) {
                std::string key = QualifyName(decl->ns, decl->name);
                auto [it, inserted] = seen.emplace(key, Seen{&name, decl->line, isProc});
                if (inserted || (isProc && it->second.isProc))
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
    std::string m_builtinModule;
    std::vector<std::set<std::string>> m_locals;
    const ModuleScope* m_scope = nullptr;
    const std::string* m_unitName = nullptr;

    [[noreturn]] void Fail(const std::string& msg, uint32_t line) const
    {
        throw std::runtime_error(msg + " on line " + std::to_string(line) + " in module " + *m_unitName);
    }

    bool IsLocal(const std::string& name) const
    {
        for (const auto& scope : m_locals)
            if (scope.count(name))
                return true;
        return false;
    }

    void CollapseQualifiedName(std::unique_ptr<ExprNode>& expr)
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
        if (!root || !root->generic_args.empty() || IsLocal(root->name))
            return;

        if (!m_scope->aliases.count(root->name) && !m_scope->Imports(root->name))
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

    void RewriteExpr(std::unique_ptr<ExprNode>& expr)
    {
        if (!expr)
            return;

        if (dynamic_cast<MemberAccess*>(expr.get()))
            CollapseQualifiedName(expr);

        ExprNode* node = expr.get();
        if (auto* e = dynamic_cast<MemberAccess*>(node))
        {
            if (!e->generic_args.empty())
                Fail("Type arguments can only be given to a function, but '" + e->member + "' is a member", e->line);
            RewriteExpr(e->object);
        }
        else if (auto* e = dynamic_cast<BinaryExpr*>(node))
        {
            RewriteExpr(e->left);
            RewriteExpr(e->right);
        }
        else if (auto* e = dynamic_cast<UnaryExpr*>(node))
            RewriteExpr(e->operand);
        else if (auto* e = dynamic_cast<IncDecExpr*>(node))
            RewriteExpr(e->operand);
        else if (auto* e = dynamic_cast<CallExpr*>(node))
        {
            RewriteExpr(e->callee);
            for (auto& arg : e->args)
                RewriteExpr(arg);
        }
        else if (auto* e = dynamic_cast<ArrayAccess*>(node))
        {
            RewriteExpr(e->array);
            RewriteExpr(e->index);
        }
        else if (auto* e = dynamic_cast<StructInit*>(node))
        {
            for (auto& field : e->fields)
                RewriteExpr(field.value);
        }
        else if (auto* e = dynamic_cast<NewExpr*>(node))
            RewriteExpr(e->count);
        else if (auto* e = dynamic_cast<CastExpr*>(node))
            RewriteExpr(e->operand);
        else if (auto* e = dynamic_cast<TypeofExpr*>(node))
            RewriteExpr(e->operand);
        else if (auto* e = dynamic_cast<SizeofExpr*>(node))
            RewriteExpr(e->operand);
        else if (auto* e = dynamic_cast<SpreadExpr*>(node))
            RewriteExpr(e->operand);
        else if (auto* e = dynamic_cast<TernaryExpr*>(node))
        {
            RewriteExpr(e->condition);
            RewriteExpr(e->then_expr);
            RewriteExpr(e->else_expr);
        }
    }

    static std::set<std::string> ConditionNames(const ExprNode* cond)
    {
        std::vector<const CallExpr*> patterns;
        FindConditionPatterns(cond, patterns);
        std::set<std::string> names;
        for (const auto* call : patterns)
            for (const auto& arg : call->args)
                if (auto* id = PatternBinding(arg.get()))
                    names.insert(id->name);
        return names;
    }

    void RewriteBlock(BlockStmt* block)
    {
        if (!block)
            return;
        m_locals.emplace_back();
        for (auto& stmt : block->statements)
            RewriteStmt(stmt.get());
        m_locals.pop_back();
    }

    void RewriteVarDecl(VarDecl* decl)
    {
        RewriteExpr(decl->init);
        m_locals.back().insert(decl->name);
    }

    void RewriteStmt(StmtNode* stmt)
    {
        if (auto* s = dynamic_cast<VarDecl*>(stmt))
            RewriteVarDecl(s);
        else if (auto* s = dynamic_cast<ExprStmt*>(stmt))
            RewriteExpr(s->expr);
        else if (auto* s = dynamic_cast<ReturnStmt*>(stmt))
            RewriteExpr(s->value);
        else if (auto* s = dynamic_cast<StaticAssertStmt*>(stmt))
            RewriteExpr(s->condition);
        else if (auto* s = dynamic_cast<FreeStmt*>(stmt))
            RewriteExpr(s->value);
        else if (auto* s = dynamic_cast<BlockStmt*>(stmt))
            RewriteBlock(s);
        else if (auto* s = dynamic_cast<IfStmt*>(stmt))
        {
            RewriteExpr(s->condition);
            m_locals.push_back(ConditionNames(s->condition.get()));
            RewriteBlock(s->then_branch.get());
            m_locals.pop_back();
            RewriteBlock(s->else_branch.get());
        }
        else if (auto* s = dynamic_cast<WhileStmt*>(stmt))
        {
            RewriteExpr(s->condition);
            m_locals.push_back(ConditionNames(s->condition.get()));
            RewriteBlock(s->then_branch.get());
            m_locals.pop_back();
        }
        else if (auto* s = dynamic_cast<DoWhileStmt*>(stmt))
        {
            RewriteBlock(s->then_branch.get());
            RewriteExpr(s->condition);
        }
        else if (auto* s = dynamic_cast<ForStmt*>(stmt))
        {
            m_locals.emplace_back();
            if (s->init_decl)
                RewriteVarDecl(s->init_decl.get());
            RewriteExpr(s->init_expr);
            RewriteExpr(s->condition);
            for (const auto& name : ConditionNames(s->condition.get()))
                m_locals.back().insert(name);
            RewriteExpr(s->increment);
            RewriteBlock(s->body.get());
            m_locals.pop_back();
        }
        else if (auto* s = dynamic_cast<MatchStmt*>(stmt))
        {
            RewriteExpr(s->value);
            for (auto& c : s->cases)
            {
                RewriteExpr(c->value);
                m_locals.emplace_back(c->bindings.begin(), c->bindings.end());
                RewriteBlock(c->body.get());
                m_locals.pop_back();
            }
        }
    }
};

class Parser {
public:
    Parser(Lexer& lex, const std::string &moduleName) : m_lexer(lex), m_moduleName(moduleName)
    {
        Advance();
    }

    AttributeList ParseAttributeList(void)
    {
        AttributeList attributes;

        while (Check('@'))
        {
            AttributeNode attr;
            attr.line = CurrentLine();
            Advance();
            Expect(TokenType_Identifier, "Expected attribute name after '@'");
            attr.name = m_last.value;

            if (Match('('))
            {
                if (!Check(')'))
                {
                    do {
                        if (!Match(TokenType_Identifier) && !Match(TokenType_Number) && !Match(TokenType_String))
                            throw std::runtime_error("Expected identifier, number or string as argument of '@"
                                + attr.name + "' on line " + std::to_string(CurrentLine()) + " in module " + m_moduleName);
                        attr.args.push_back(m_last);
                    } while (Match(','));
                }
                Expect(')', "Expected ')' after attribute arguments");
            }

            attributes.push_back(std::move(attr));

            if (Check(',') && PeekIs('@'))
                throw std::runtime_error("Attributes are separated by spaces, not commas (write '@" + attributes.back().name
                    + " @...'), on line " + std::to_string(CurrentLine()) + " in module " + m_moduleName);
        }

        return attributes;
    }

    std::unique_ptr<AttrDef> ParseAttrDef(void)
    {
        auto def = std::make_unique<AttrDef>();
        def->line = CurrentLine();
        Expect('@', "Expected '@' after 'attrdef'");
        Expect(TokenType_Identifier, "Expected attribute name after '@'");
        def->name = m_last.value;

        if (Match('('))
        {
            if (!Check(')'))
            {
                do {
                    Expect(TokenType_Identifier, "Expected parameter name in attrdef");
                    if (std::find(def->params.begin(), def->params.end(), m_last.value) != def->params.end())
                        throw std::runtime_error("Duplicate attrdef parameter '" + m_last.value + "' on line "
                            + std::to_string(CurrentLine()) + " in module " + m_moduleName);
                    def->params.push_back(m_last.value);
                } while (Match(','));
            }
            Expect(')', "Expected ')' after attrdef parameters");
        }

        Expect('=', "Expected '=' after attrdef name");
        def->attributes = ParseAttributeList();
        if (def->attributes.empty())
            throw std::runtime_error("attrdef '@" + def->name + "' must contain at least one attribute on line "
                + std::to_string(def->line) + " in module " + m_moduleName);
        Expect(';', "Expected ';' after attrdef");
        return def;
    }

    std::unique_ptr<ModuleAST> ParseModule(void)
    {
        std::unique_ptr<ModuleAST> module = std::make_unique<ModuleAST>();
        module->scope = std::make_unique<ModuleScope>();
        m_ns = module->scope.get();

        while (m_current.type != TokenType_EOF)
            ParseTopLevel(*module);

        return module;
    }

    [[noreturn]] void Fail(const std::string& msg, uint32_t line) const
    {
        throw std::runtime_error(msg + " on line " + std::to_string(line) + " in module " + m_moduleName);
    }

    std::string ParseModuleName(const char* what)
    {
        Expect(TokenType_Identifier, std::string("Expected module name after '") + what + "'");
        std::string name = m_last.value;
        if (Check('.'))
            Fail("Module names can't contain '.'; use one name such as '" + name + "_" +
                 (PeekIs(TokenType_Identifier) ? m_next.value : std::string("name")) + "'", CurrentLine());
        return name;
    }

    void ParseModuleDecl(ModuleAST& module)
    {
        uint32_t line = CurrentLine();
        Advance();
        if (!m_ns->path.empty())
            Fail("A file can only belong to one module", line);
        if (!module.usings.empty() || !module.structs.empty() || !module.enums.empty() || !module.aliases.empty() ||
            !module.globals.empty() || !module.procs.empty() || !module.attrdefs.empty() || !module.requires_.empty() ||
            !module.static_asserts.empty())
            Fail("The module declaration must come first in the file", line);
        m_ns->path = ParseModuleName("module");
        module.attributes = ParseAttributeList();
        Expect(';', "Expected ';' after module declaration");
    }

    void ParseUsing(ModuleAST& module, uint32_t line)
    {
        auto use = std::make_unique<UsingDecl>();
        use->line = line;
        if (Check(TokenType_Identifier) && m_current.value == "namespace" && PeekIs(TokenType_Identifier))
            Fail("Namespaces were replaced by modules: write 'using m;' to use a module as 'm.name', "
                 "or 'using m as *;' to use its names directly", line);
        use->name = ParseModuleName("using");

        if (Match("as"))
        {
            if (Match('*'))
                use->alias = "*";
            else
            {
                Expect(TokenType_Identifier, "Expected a name or '*' after 'as'");
                use->alias = m_last.value;
            }
        }
        else
            use->alias = use->name;
        Expect(';', "Expected ';' after using declaration");

        if (use->alias == "*")
        {
            if (std::find(m_ns->usings.begin(), m_ns->usings.end(), use->name) == m_ns->usings.end())
                m_ns->usings.push_back(use->name);
        }
        else
        {
            auto [it, inserted] = m_ns->aliases.emplace(use->alias, use->name);
            if (!inserted && it->second != use->name)
                Fail("'" + use->alias + "' already refers to module '" + it->second + "'; pick another name with 'using " +
                     use->name + " as name;'", line);
        }
        module.usings.push_back(std::move(use));
    }

    void ParseTopLevel(ModuleAST& moduleRef)
    {
        ModuleAST* module = &moduleRef;
        if (Check(TokenType_Identifier) && m_current.value == "module" && PeekIs(TokenType_Identifier))
        {
            ParseModuleDecl(moduleRef);
            return;
        }
        if (Check(TokenType_Identifier) && m_current.value == "namespace" && PeekIs(TokenType_Identifier))
            Fail("Namespaces were replaced by modules: start the file with 'module name;' instead", CurrentLine());

        if (Check('@'))
            throw std::runtime_error("Attributes go after the declaration, e.g. 'foo() @inline { }' or "
                "'struct Foo @align(16) { }', on line " + std::to_string(CurrentLine()) + " in module " + m_moduleName);

        if (Check(TokenType_Identifier) || Check('('))
        {
            uint32_t declLine = CurrentLine();
            const bool is_pub = Match("pub");
            const bool is_extern = Match("extern");
            bool is_c_abi = false;
            if (is_extern && Match(TokenType_String))
            {
                if (m_last.value != "C")
                    throw std::runtime_error("Unknown extern ABI \"" + m_last.value + "\" (only \"C\" is supported) on line "
                        + std::to_string(declLine) + " in module " + m_moduleName);
                is_c_abi = true;
            }

            if (Match("struct"))
            {
                std::unique_ptr<StructDecl> decl = ParseStructDecl();
                decl->is_pub = is_pub;
                decl->line = declLine;
                decl->ns = m_ns;
                module->structs.push_back(std::move(decl));
            }
            else if (Match("enum"))
            {
                std::unique_ptr<EnumDecl> decl = ParseEnumDecl();
                decl->is_pub = is_pub;
                decl->line = declLine;
                decl->ns = m_ns;
                module->enums.push_back(std::move(decl));
            }
            else if (Match("attrdef"))
            {
                auto def = ParseAttrDef();
                def->is_pub = is_pub;
                module->attrdefs.push_back(std::move(def));
            }
            else if (Match("using"))
            {
                if (is_pub)
                    Fail("'using' cannot be 'pub'", declLine);
                ParseUsing(*module, declLine);
            }
            else if (Check(TokenType_Identifier) && m_current.value == "static_assert" && PeekIs('('))
            {
                if (is_pub)
                    Fail("'static_assert' cannot be 'pub'", declLine);
                Advance();
                auto check = ParseStaticAssert(declLine);
                check->attributes = ParseAttributeList();
                check->ns = m_ns;
                Expect(';', "Expected ';' after static_assert");
                module->static_asserts.push_back(std::move(check));
            }
            else if (Match("require"))
            {
                auto require_decl = std::make_unique<RequireDecl>();
                require_decl->line = declLine;
                Expect(TokenType_String, "Expected library name string after 'require'");
                require_decl->library = m_last.value;
                require_decl->attributes = ParseAttributeList();
                Expect(';', "Expected ';' after require declaration");
                module->requires_.push_back(std::move(require_decl));
            }
            else if (Match("typename"))
            {
                std::unique_ptr<AliasDecl> alias = std::make_unique<AliasDecl>();
                alias->line = declLine;
                alias->is_pub = is_pub;
                alias->ns = m_ns;
                Expect(TokenType_Identifier, "Expected alias name after '='");
                alias->name = m_last.value;
                alias->attributes = ParseAttributeList();
                Expect('=', "Expected '=' after type in alias declaration");
                alias->target = ParseType();
                Expect(';', "Expected ';' after type alias declaration");
                module->aliases.push_back(std::move(alias));
            }
            else
            {
                std::unique_ptr<TypeNode> type = TryParseDeclType(true);

                if (Check(TokenType_Identifier) && (PeekIs('(') || PeekIs('<')))
                {
                    std::unique_ptr<ProcDecl> proc = ParseProcDecl(is_extern, std::move(type));
                    proc->is_c_abi = is_c_abi;
                    proc->is_pub = is_pub;
                    proc->line = declLine;
                    proc->ns = m_ns;
                    module->procs.push_back(std::move(proc));
                }
                else if (type)
                {
                    auto var = std::make_unique<GlobalVarDecl>();
                    var->type = std::move(type);
                    var->line = CurrentLine();
                    Expect(TokenType_Identifier, "Expected global variable name");
                    var->name = m_last.value;
                    var->is_pub = is_pub;
                    var->ns = m_ns;
                    var->attributes = ParseAttributeList();

                    if (Match('='))
                        var->init = ParseExpr();

                    Expect(';', "Expected ';' after global variable declaration");
                    module->globals.push_back(std::move(var));
                }
                else
                {
                    std::string name = Check(TokenType_Identifier) ? m_current.value : std::string(1, (char)m_current.type);
                    throw std::runtime_error("Unexpected token at top level: " + name + " (declarations are written "
                        "'type name', e.g. 'i32 count = 0;' or 'i32 main()') on line " + std::to_string(CurrentLine())
                        + " in module " + m_moduleName);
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
            throw std::runtime_error(msg + " on line " + std::to_string(CurrentLine()) + " in module " + m_moduleName);
        }
    }

    std::unique_ptr<TypeNode> ParseType(bool allowArrayDims = true)
    {
        std::unique_ptr<TypeNode> type = std::make_unique<TypeNode>();
        type->line = CurrentLine();
        
        while (true)
        {
            if (Match("const"))
                type->is_const = true;
            else if (Match("volatile"))
                type->is_volatile = true;
            else
                break;
        }

        if (Check('('))
            throw std::runtime_error("Function types are written with the return type first, e.g. 'void (i32, i32)' or "
                "'i32 (i32 a, i32 b)', on line " + std::to_string(CurrentLine()) + " in module " + m_moduleName);

        Expect(TokenType_Identifier, "Expected type name");
        type->name = m_last.value;

        while (Check('.') && PeekIs(TokenType_Identifier))
        {
            Advance();
            Expect(TokenType_Identifier, "Expected type name after '.'");
            type->name += '.' + m_last.value;
        }

        if (Match('<'))
        {
            do {
                type->generic_args.push_back(ParseType());
            } while (Match(','));
            ExpectCloseAngle("Expected '>' after type arguments");
        }
        
        while (Match('*'))
        {
            type->pointer_depth++;
            bool isConst = false;
            bool isVolatile = false;
            while (true)
            {
                if (Match("const"))
                    isConst = true;
                else if (Match("volatile"))
                    isVolatile = true;
                else
                    break;
            }
            type->pointer_const.push_back(isConst);
            type->pointer_volatile.push_back(isVolatile);
        }
        
        while (Check('('))
        {
            Advance();
            auto function = std::make_unique<TypeNode>();
            function->line = type->line;
            function->is_function_type = true;

            if (!Check(')'))
            {
                do {
                    function->param_types.push_back(ParseType());
                    Match(TokenType_Identifier);
                } while (Match(','));
            }
            Expect(')', "Expected ')' after function type parameters");

            const bool returnsVoid = type->name == "void" && type->pointer_depth == 0 && !type->is_const &&
                type->generic_args.empty() && !type->is_function_type;
            if (!returnsVoid)
                function->return_type = std::move(type);
            type = std::move(function);
        }

        while (allowArrayDims && Match('['))
        {
            if (Match(']'))
            {
                type->array_dimensions.push_back(-1);
                type->dimension_exprs.push_back(nullptr);
            }
            else if (Check(TokenType_Number) && PeekIs(']'))
            {
                Match(TokenType_Number);
                std::string numeric;
                if (ClassifyNumberLiteral(m_last.value, numeric) != NumberType::I32 || std::stoll(numeric, nullptr, 0) < 0)
                    throw std::runtime_error("Array size must be a non-negative integer on line " +
                        std::to_string(m_last.line) + " in module " + m_moduleName);
                type->array_dimensions.push_back((int)std::stoll(numeric, nullptr, 0));
                type->dimension_exprs.push_back(nullptr);
                Expect(']', "Expected ']'");
            }
            else
            {
                type->array_dimensions.push_back(-2);
                type->dimension_exprs.push_back(ParseTernary());
                Expect(']', "Expected ']'");
            }
        }
        
        return type;
    }

    std::unique_ptr<ExprNode> ParseExpr(void)
    {
        return ParseAssignment();
    }

    std::unique_ptr<ExprNode> ParseAssignment(void)
    {
        auto expr = ParseTernary();
        
        uint32_t opLine = CurrentLine();

        if (Match('='))
        {
            auto binary = std::make_unique<BinaryExpr>();
            binary->line = opLine;
            binary->left = std::move(expr);
            binary->op = '=';
            binary->right = ParseAssignment();
            return binary;
        }

        if (Match(TokenType_PlusEqual) || Match(TokenType_MinusEqual) || 
            Match(TokenType_StarEqual) || Match(TokenType_SlashEqual) || 
            Match(TokenType_PercentEqual) || IsBitwiseAssign())
        {
            auto binary = std::make_unique<BinaryExpr>();
            binary->line = opLine;
            binary->left = std::move(expr);
            binary->op = m_last.type;
            binary->right = ParseAssignment();
            return binary;
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> ParseTernary(void)
    {
        auto expr = ParseLogicalOr();

        if (Match('?'))
        {
            uint32_t opLine = CurrentLine();
            auto ternary = std::make_unique<TernaryExpr>();
            ternary->line = opLine;
            ternary->condition = std::move(expr);
            ternary->then_expr = ParseExpr();
            Expect(':', "Expected ':' in ternary expression");
            ternary->else_expr = ParseTernary();
            return ternary;
        }

        return expr;
    }

    std::unique_ptr<ExprNode> ParseLogicalOr(void)
    {
        auto expr = ParseLogicalAnd();

        while (true)
        {
            uint32_t opLine = CurrentLine();
            if (!Match(TokenType_OrOr))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = opLine;
            binary->left = std::move(expr);
            binary->op = TokenType_OrOr;
            binary->right = ParseLogicalAnd();
            expr = std::move(binary);
        }

        return expr;
    }

    std::unique_ptr<ExprNode> ParseLogicalAnd(void)
    {
        auto expr = ParseComparison();

        while (true)
        {
            uint32_t opLine = CurrentLine();
            if (!Match(TokenType_AndAnd))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = opLine;
            binary->left = std::move(expr);
            binary->op = TokenType_AndAnd;
            binary->right = ParseComparison();
            expr = std::move(binary);
        }

        return expr;
    }

    std::unique_ptr<ExprNode> ParseBitwiseOr(void)
    {
        auto expr = ParseBitwiseXor();
        
        while (true)
        {
            uint32_t opLine = CurrentLine();
            if (!Match('|'))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = opLine;
            binary->left = std::move(expr);
            binary->op = '|';
            binary->right = ParseBitwiseXor();
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> ParseBitwiseXor(void)
    {
        auto expr = ParseBitwiseAnd();
        
        while (true)
        {
            uint32_t opLine = CurrentLine();
            if (!Match('^'))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = opLine;
            binary->left = std::move(expr);
            binary->op = '^';
            binary->right = ParseBitwiseAnd();
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> ParseBitwiseAnd(void)
    {
        auto expr = ParseShift();
        
        while (true)
        {
            uint32_t opLine = CurrentLine();
            if (!Match('&'))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = opLine;
            binary->left = std::move(expr);
            binary->op = '&';
            binary->right = ParseShift();
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> ParseComparison(void)
    {
        auto expr = ParseBitwiseOr();
        
        while (true)
        {
            uint32_t opLine = CurrentLine();
            if (!Match(TokenType_EqualEqual) && !Match(TokenType_NotEqual) &&
                !Match('<') && !Match(TokenType_LessEqual) &&
                !Match('>') && !Match(TokenType_GreaterEqual) && !Match("is"))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = opLine;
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
            
            binary->right = ParseBitwiseOr();
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> ParseShift(void)
    {
        auto expr = ParseAdditive();
        
        while (true)
        {
            uint32_t opLine = CurrentLine();
            if (!Match(TokenType_LeftShift) && !Match(TokenType_RightShift))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = opLine;
            binary->left = std::move(expr);
            binary->op = (m_last.type == TokenType_LeftShift) ? TokenType_LeftShift : TokenType_RightShift;
            binary->right = ParseAdditive();
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> ParseAdditive(void)
    {
        auto expr = ParseMultiplicative();
        
        while (true)
        {
            uint32_t opLine = CurrentLine();
            if (!Match('+') && !Match('-'))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = opLine;
            binary->left = std::move(expr);
            binary->op = m_last.value[0];
            binary->right = ParseMultiplicative();
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> ParseMultiplicative(void)
    {
        auto expr = ParseUnary();
        
        while (true)
        {
            uint32_t opLine = CurrentLine();
            if (!Match('*') && !Match('/') && !Match('%'))
                break;

            auto binary = std::make_unique<BinaryExpr>();
            binary->line = opLine;
            binary->left = std::move(expr);
            binary->op = m_last.value[0];
            binary->right = ParseUnary();
            expr = std::move(binary);
        }
        
        return expr;
    }

    std::unique_ptr<ExprNode> ParseUnary(void)
    {
        uint32_t opLine = CurrentLine();
        if (Match(TokenType_PlusPlus) || Match(TokenType_MinusMinus))
        {
            auto incDec = std::make_unique<IncDecExpr>();
            incDec->line = opLine;
            incDec->is_increment = m_last.type == TokenType_PlusPlus;
            incDec->is_prefix = true;
            incDec->operand = ParseUnary();
            return incDec;
        }

        if (Match('-') || Match('!') || Match('&') || Match('*') || Match('~'))
        {
            auto unary = std::make_unique<UnaryExpr>();
            unary->line = opLine;
            unary->op = m_last.value[0];
            unary->is_prefix = true;
            unary->operand = ParseUnary();
            return unary;
        }
        
        return ParsePostfix();
    }

    std::unique_ptr<ExprNode> ParsePostfix(void)
    {
        return ParsePostfixOps(ParsePrimary());
    }

    std::unique_ptr<ExprNode> ParsePostfixOps(std::unique_ptr<ExprNode> expr)
    {
        while (true)
        {
            uint32_t opLine = CurrentLine();
            if (Match('['))
            {
                auto access = std::make_unique<ArrayAccess>();
                access->line = opLine;
                access->array = std::move(expr);
                access->index = ParseExpr();
                Expect(']', "Expected ']'");
                expr = std::move(access);
            }
            else if (Match('.'))
            {
                auto member = std::make_unique<MemberAccess>();
                member->line = opLine;
                member->object = std::move(expr);
                Expect(TokenType_Identifier, "Expected member name");
                member->member = m_last.value;
                TryParseGenericArgs(member->generic_args);

                std::string path;
                if (!m_parsingStatement && Check('{') && DottedPath(member->object.get(), path))
                {
                    auto init = std::make_unique<StructInit>();
                    init->line = opLine;
                    init->type_name = path + "." + member->member;
                    init->type_args = std::move(member->generic_args);
                    Advance();
                    ParseStructInitFields(*init);
                    expr = std::move(init);
                    continue;
                }

                expr = std::move(member);
            }
            else if (Match('('))
            {
                auto call = std::make_unique<CallExpr>();
                call->line = opLine;
                call->callee = std::move(expr);
                
                ParseCallArgs(call->args);
                expr = std::move(call);
            }
            else if (Match(TokenType_PlusPlus) || Match(TokenType_MinusMinus))
            {
                auto incDec = std::make_unique<IncDecExpr>();
                incDec->line = opLine;
                incDec->is_increment = m_last.type == TokenType_PlusPlus;
                incDec->is_prefix = false;
                incDec->operand = std::move(expr);
                expr = std::move(incDec);
            }
            else
                break;
        }
        
        return expr;
    }

    static bool DottedPath(const ExprNode* expr, std::string& out)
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
            if (!member->generic_args.empty() || !DottedPath(member->object.get(), out))
                return false;
            out += "." + member->member;
            return true;
        }
        return false;
    }

    void ParseStructInitFields(StructInit& init)
    {
        if (!Check('}'))
        {
            do {
                if (Check('}'))
                    break;
                FieldInit fi;
                if (Check(TokenType_Identifier) && PeekIs(':'))
                {
                    fi.name = m_current.value;
                    Advance();
                    Advance();
                }
                fi.value = ParseExpr();
                init.fields.push_back(std::move(fi));
            } while (Match(','));
        }

        Expect('}', "Expected '}'");
    }

    NumberType ClassifyNumberLiteral(const std::string& value, std::string& outNumericPart)
    {
        bool isHex = value.size() >= 2 && value[0] == '0' &&
                    (value[1] == 'x' || value[1] == 'X');

        bool isFloatingPoint = !isHex && (
            value.find('.') != std::string::npos ||
            value.find('e') != std::string::npos ||
            value.find('E') != std::string::npos
        );

        if (!isFloatingPoint)
        {
            bool isUnsigned = false;
            bool isLong = false;

            size_t pos = value.size();
            while (pos > 0 && (std::tolower((unsigned char)value[pos - 1]) == 'u' || std::tolower((unsigned char)value[pos - 1]) == 'l'))
            {
                char c = std::tolower((unsigned char)value[pos - 1]);
                if (c == 'u')
                    isUnsigned = true;
                else if (c == 'l')
                    isLong = true;
                pos--;
            }

            outNumericPart = value.substr(0, pos);
            int64_t intValue = (int64_t)std::stoull(outNumericPart, nullptr, 0);

            bool needsLong = isLong || intValue > INT32_MAX || intValue < INT32_MIN;

            if (needsLong)
                return isUnsigned ? NumberType::U64 : NumberType::I64;
            else
                return isUnsigned ? NumberType::U32 : NumberType::I32;
        }
        else
        {
            bool isFloat = false;

            size_t pos = value.size();
            if (pos > 0 && std::tolower((unsigned char)value[pos - 1]) == 'f')
            {
                isFloat = true;
                pos--;
            }

            outNumericPart = value.substr(0, pos);
            return isFloat ? NumberType::F32 : NumberType::F64;
        }
    }

    std::unique_ptr<ExprNode> ParsePrimary(void)
    {
        uint32_t primaryLine = CurrentLine();

        if (Match(TokenType_Number))
        {
            auto num = std::make_unique<NumberLiteral>();
            num->line = primaryLine;
            num->value = m_last.value;
            num->type = ClassifyNumberLiteral(m_last.value, num->numeric_part);
            return num;
        }
        
        if (Match(TokenType_String))
        {
            auto str = std::make_unique<::StringLiteral>();
            str->line = primaryLine;
            str->value = m_last.value;
            while (Match(TokenType_String))
                str->value += m_last.value;
            return str;
        }

        if (Match(TokenType_Char))
        {
            auto chr = std::make_unique<CharLiteral>();
            chr->line = primaryLine;
            chr->value = m_last.value;
            return chr;
        }
        
        if (Match('('))
        {
            auto expr = ParseExpr();
            Expect(')', "Expected ')'");
            expr->parenthesized = true;
            return expr;
        }
        
        if (Match('{'))
        {
            auto init = std::make_unique<StructInit>();
            init->line = primaryLine;
            ParseStructInitFields(*init);
            return init;
        }

        if (Check('['))
            throw std::runtime_error("Array literals are written with braces, e.g. '{ 1, 2, 3 }', on line " +
                                     std::to_string(primaryLine) + " in module " + m_moduleName);
        
        if (Match(TokenType_Identifier))
        {
            std::string name = m_last.value;

            if (name == "true" || name == "false")
            {
                auto boolLit = std::make_unique<BoolLiteral>();
                boolLit->line = primaryLine;
                boolLit->value = (name == "true");
                return boolLit;
            }

            if (name == "null")
            {
                auto nullLit = std::make_unique<NullLiteral>();
                nullLit->line = primaryLine;
                return nullLit;
            }

            if (name == "sizeof" && Match('('))
            {
                auto sizeofExpr = std::make_unique<SizeofExpr>();
                sizeofExpr->line = primaryLine;
                auto operand = ParseTypeofOperand(false);
                sizeofExpr->type = std::move(operand->type);
                sizeofExpr->operand = std::move(operand->operand);
                Expect(')', "Expected ')' after sizeof operand");
                return sizeofExpr;
            }
            
            if (name == "cast" && Match('('))
            {
                auto cast = std::make_unique<CastExpr>();
                cast->line = primaryLine;
                cast->target_type = ParseType();
                Expect(')', "Expected ')' after cast type");
                cast->operand = ParseUnary();
                return cast;
            }

            if (name == "new" && Check(TokenType_Identifier))
            {
                auto newExpr = std::make_unique<NewExpr>();
                newExpr->line = primaryLine;
                newExpr->type = ParseType(false);
                if (Match('['))
                {
                    newExpr->count = ParseExpr();
                    Expect(']', "Expected ']' after 'new' array size");
                }
                return newExpr;
            }

            if ((name == "typeof" || name == "typeinfo") && Match('('))
            {
                auto typeofExpr = ParseTypeofOperand(name == "typeinfo");
                typeofExpr->line = primaryLine;
                Expect(')', "Expected ')' after " + name + " operand");
                return typeofExpr;
            }

            std::vector<std::unique_ptr<TypeNode>> genericArgs;
            TryParseGenericArgs(genericArgs);

            if (!m_parsingStatement && Match('{'))
            {
                auto init = std::make_unique<StructInit>();
                init->line = primaryLine;
                init->type_name = name;
                init->type_args = std::move(genericArgs);
                ParseStructInitFields(*init);
                return init;
            }
            
            auto ident = std::make_unique<Identifier>();
            ident->line = primaryLine;
            ident->name = name;
            ident->generic_args = std::move(genericArgs);
            return ident;
        }
        
        throw std::runtime_error("Expected expression on line " + std::to_string(primaryLine) + " in module " + m_moduleName);
    }

    std::unique_ptr<VarDecl> ParseVarDecl(std::unique_ptr<TypeNode> type)
    {
        auto var = std::make_unique<VarDecl>();
        var->type = std::move(type);
        var->line = CurrentLine();

        Expect(TokenType_Identifier, "Expected variable name");
        var->name = m_last.value;

        if (Match('='))
            var->init = ParseExpr();

        Expect(';', "Expected ';' after variable declaration");
        return var;
    }

    std::unique_ptr<StaticAssertStmt> ParseStaticAssert(uint32_t line)
    {
        auto check = std::make_unique<StaticAssertStmt>();
        check->line = line;
        Expect('(', "Expected '(' after static_assert");
        check->condition = ParseExpr();
        if (Match(','))
        {
            Expect(TokenType_String, "Expected a message string in static_assert");
            check->message = m_last.value;
            while (Match(TokenType_String))
                check->message += m_last.value;
        }
        Expect(')', "Expected ')' after static_assert");
        return check;
    }

    std::unique_ptr<StmtNode> ParseStmt(void)
    {
        uint32_t stmtLine = CurrentLine();

        if (Check(TokenType_Identifier) && m_current.value == "using" && PeekIs(TokenType_Identifier))
            Fail("'using' goes at the top of the file, after the module declaration", stmtLine);

        if (Check(TokenType_Identifier) && m_current.value == "static_assert" && PeekIs('('))
        {
            Advance();
            auto check = ParseStaticAssert(stmtLine);
            Expect(';', "Expected ';' after static_assert");
            return check;
        }

        if (Match("return"))
        {
            auto ret = std::make_unique<ReturnStmt>();
            ret->line = stmtLine;
            if (!Match(';'))
            {
                ret->value = ParseExpr();
                Expect(';', "Expected ';'");
            }
            return ret;
        }

        if (Match("break"))
        {
            auto breakStmt = std::make_unique<BreakStmt>();
            breakStmt->line = stmtLine;
            Expect(';', "Expected ';' after 'break'");
            return breakStmt;
        }

        if (Match("continue"))
        {
            auto continueStmt = std::make_unique<ContinueStmt>();
            continueStmt->line = stmtLine;
            Expect(';', "Expected ';' after 'continue'");
            return continueStmt;
        }

        if (Match("if"))
        {
            auto statement = std::make_unique<IfStmt>();
            statement->line = stmtLine;
            m_parsingStatement = true;
            statement->condition = ParseExpr();
            m_parsingStatement = false;
            statement->then_branch = ParseBlock();
            if (Match("else"))
            {
                if (Check(TokenType_Identifier) && m_current.value == "if")
                {
                    auto block = std::make_unique<BlockStmt>();
                    block->line = CurrentLine();
                    block->statements.push_back(ParseStmt());
                    statement->else_branch = std::move(block);
                }
                else
                    statement->else_branch = ParseBlock();
            }
            return statement;
        }
        
        if (Match("while"))
        {
            auto statement = std::make_unique<WhileStmt>();
            statement->line = stmtLine;
            m_parsingStatement = true;
            statement->condition = ParseExpr();
            m_parsingStatement = false;
            statement->then_branch = ParseBlock();
            return statement;
        }
        
        if (Match("do"))
        {
            auto statement = std::make_unique<DoWhileStmt>();
            statement->line = stmtLine;
            statement->then_branch = ParseBlock();
            if (!Match("while"))
                throw std::runtime_error(std::string("Expected 'while' after 'do' block on line ") + std::to_string(m_lexer.GetCurrentLine()) + " in module " + m_moduleName);
            m_parsingStatement = true;
            statement->condition = ParseExpr();
            m_parsingStatement = false;
            Expect(';', "Expected ';' after do-while condition");
            return statement;
        }
        
        if (Match("for"))
        {
            auto stmt = ParseForStmt();
            stmt->line = stmtLine;
            return stmt;
        }

        if (Check(TokenType_Identifier) && m_current.value == "free" && !PeekIs('=') && Match("free"))
        {
            auto freeStmt = std::make_unique<FreeStmt>();
            freeStmt->line = stmtLine;
            freeStmt->value = ParseExpr();
            Expect(';', "Expected ';' after 'free'");
            return freeStmt;
        }

        if (Match("match"))
        {
            auto stmt = ParseMatchStmt();
            stmt->line = stmtLine;
            return stmt;
        }
        
        if (Check('{'))
        {
            return ParseBlock();
        }
        
        if (auto type = TryParseDeclType(false))
        {
            auto var = ParseVarDecl(std::move(type));
            var->line = stmtLine;
            return var;
        }

        if (Check(TokenType_Identifier) && PeekIs(':'))
            throw std::runtime_error("Variables are declared C-style with an explicit type, e.g. 'i32 " + m_current.value
                + " = 0;' ('name: type' and 'name := value' are not supported) on line "
                + std::to_string(stmtLine) + " in module " + m_moduleName);

        if (Check(TokenType_Identifier))
        {
            std::string ident_name = m_current.value;
            uint32_t identLine = CurrentLine();
            Advance();

            {
                auto ident = std::make_unique<Identifier>();
                ident->name = ident_name;
                ident->line = identLine;
                TryParseGenericArgs(ident->generic_args);
                
                std::unique_ptr<ExprNode> expr = ParsePostfixOps(std::move(ident));
                
                uint32_t assignLine = CurrentLine();
                if (Match('=') || Match(TokenType_PlusEqual) || Match(TokenType_MinusEqual) ||
                    Match(TokenType_StarEqual) || Match(TokenType_SlashEqual) || Match(TokenType_PercentEqual) || IsBitwiseAssign())
                {
                    auto binary = std::make_unique<BinaryExpr>();
                    binary->line = assignLine;
                    binary->left = std::move(expr);
                    binary->op = m_last.type;
                    binary->right = ParseAssignment();
                    expr = std::move(binary);
                }
                
                auto stmt = std::make_unique<ExprStmt>();
                stmt->line = stmtLine;
                stmt->expr = std::move(expr);
                Expect(';', "Expected ';'");
                return stmt;
            }
        }
        
        auto stmt = std::make_unique<ExprStmt>();
        stmt->line = stmtLine;
        stmt->expr = ParseExpr();
        Expect(';', "Expected ';' after expression");
        return stmt;
    }

    std::unique_ptr<BlockStmt> ParseBlock(void)
    {
        uint32_t blockLine = CurrentLine();
        Expect('{', "Expected '{'");
        
        auto block = std::make_unique<BlockStmt>();
        block->line = blockLine;
        
        while (!Check('}') && !Check(TokenType_EOF))
        {
            block->statements.push_back(ParseStmt());
        }
        
        Expect('}', "Expected '}'");
        return block;
    }

    std::unique_ptr<EnumDecl> ParseEnumDecl(void)
    {
        auto enum_decl = std::make_unique<EnumDecl>();
        
        Expect(TokenType_Identifier, "Expected enum name");
        enum_decl->name = m_last.value;
        enum_decl->line = m_lexer.GetCurrentLine();
        enum_decl->generic_params = ParseGenericParams(enum_decl->generic_constraints);

        if (Match(':'))
            enum_decl->base_type = ParseType();

        enum_decl->attributes = ParseAttributeList();
        Expect('{', "Expected '{'");
        
        while (!Check('}'))
        {
            Expect(TokenType_Identifier, "Expected enum value name");
            EnumValue val;
            val.name = m_last.value;

            if (Match('('))
            {
                while (!Check(')'))
                {
                    val.payload.push_back(ParseType());
                    if (Match(TokenType_Identifier))
                        val.payload_names.push_back(m_last.value);
                    else
                        val.payload_names.emplace_back();
                    if (!Check(')'))
                        Expect(',', "Expected ',' or ')'");
                }
                Expect(')', "Expected ')'");
                if (val.payload.empty())
                    Fail("Enum value '" + val.name + "' has empty '()'; leave the parentheses out", CurrentLine());
            }
            
            if (Match('='))
                val.expr = ParseExpr();
            
            enum_decl->values.push_back(std::move(val));
            
            if (!Check('}'))
                Match(',');
        }
        
        Expect('}', "Expected '}'");
        if (!enum_decl->generic_params.empty() && !enum_decl->IsTagged())
            Fail("Generic enum '" + enum_decl->name + "' must have a value that holds data", enum_decl->line);
        return enum_decl;
    }

    std::unique_ptr<ForStmt> ParseForStmt(void)
    {
        auto statement = std::make_unique<ForStmt>();

        if (!Check(';'))
        {
            if (auto type = TryParseDeclType(false))
            {
                statement->init_decl = ParseVarDecl(std::move(type));
            }
            else
            {
                m_parsingStatement = true;
                statement->init_expr = ParseExpr();
                m_parsingStatement = false;
                Expect(';', "Expected ';' after for-init expression");
            }
        }
        else
            Advance();

        if (!Check(';'))
        {
            m_parsingStatement = true;
            statement->condition = ParseExpr();
            m_parsingStatement = false;
        }
        Expect(';', "Expected ';' after for-condition");

        if (!Check('{'))
        {
            m_parsingStatement = true;
            statement->increment = ParseExpr();
            m_parsingStatement = false;
        }

        statement->body = ParseBlock();
        return statement;
    }

    std::unique_ptr<MatchStmt> ParseMatchStmt(void)
    {
        auto match = std::make_unique<MatchStmt>();
        match->line = CurrentLine();
        
        m_parsingStatement = true;
        match->value = ParseExpr();
        m_parsingStatement = false;
        
        Expect('{', "Expected '{'");

        while (!Check('}'))
        {
            auto case_stmt = std::make_unique<MatchCase>();
            
            if (Match("else"))
                case_stmt->is_else = true;
            else
            {
                m_parsingStatement = true;
                case_stmt->value = ParseExpr();
                m_parsingStatement = false;

                auto* call = dynamic_cast<CallExpr*>(case_stmt->value.get());
                if (call && dynamic_cast<MemberAccess*>(call->callee.get()))
                {
                    for (const auto& arg : call->args)
                    {
                        auto* id = dynamic_cast<Identifier*>(arg.get());
                        if (!id || !id->generic_args.empty() || id->name.find('.') != std::string::npos)
                            Fail("A match pattern binds plain names, like 'Shape.Circle(radius)'", arg->line);
                        case_stmt->bindings.push_back(id->name);
                    }
                    case_stmt->has_bindings = true;
                    case_stmt->value = std::move(call->callee);
                }
            }
            
            case_stmt->body = ParseBlock();
            match->cases.push_back(std::move(case_stmt));
            
            if (!Check('}'))
                Match(',');
        }
        
        Expect('}', "Expected '}'");
        return match;
    }

    std::unique_ptr<StructDecl> ParseStructDecl(void)
    {
        std::unique_ptr<StructDecl> struct_decl = std::make_unique<StructDecl>();

        Expect(TokenType_Identifier, "Expected struct name");
        struct_decl->name = m_last.value;
        struct_decl->line = m_lexer.GetCurrentLine();
        struct_decl->generic_params = ParseGenericParams(struct_decl->generic_constraints);
        struct_decl->attributes = ParseAttributeList();
            
        Expect('{', "Expected '{'");

        while (!Check('}'))
        {
            std::unique_ptr<StructField> field = std::make_unique<StructField>();
            field->type = ParseType();

            Expect(TokenType_Identifier, "Expected field name after field type");
            field->name = m_last.value;
            field->attributes = ParseAttributeList();

            if (Match('='))
                field->default_value = ParseExpr();

            struct_decl->fields.push_back(std::move(field));

            if (Check(','))
                throw std::runtime_error("Struct fields end with ';', not ',', on line " + std::to_string(CurrentLine())
                    + " in module " + m_moduleName);
            Expect(';', "Expected ';' after struct field");
        }

        Expect('}', "Expected '}'");

        return struct_decl;
    }

    std::unique_ptr<ProcDecl> ParseProcDecl(bool is_extern, std::unique_ptr<TypeNode> returnType)
    {
        Expect(TokenType_Identifier, "Expected proc name");
        std::unique_ptr<ProcDecl> proc = std::make_unique<ProcDecl>();
        proc->name = m_last.value;
        proc->return_type = std::move(returnType);
        proc->line = m_lexer.GetCurrentLine();
        proc->is_extern = is_extern;
        proc->generic_params = ParseGenericParams(proc->generic_constraints);

        if (is_extern && !proc->generic_params.empty())
            throw std::runtime_error("Extern proc '" + proc->name + "' cannot be generic on line "
                + std::to_string(m_lexer.GetCurrentLine()) + " in module " + m_moduleName);

        Expect('(', "Expected '(' after proc name");
        bool hasDefault = false;
        while (!Match(')'))
        {
            Parameter param;
            param.is_variadic = Check('.') && PeekIs('.');
            if (param.is_variadic)
            {
                Advance();
                Advance();
                if (Match('.'))
                {
                    if (!is_extern)
                        throw std::runtime_error("C-style '...' is only allowed on extern procs; use a typed"
                            " variadic parameter like '..any args' instead on line "
                            + std::to_string(m_lexer.GetCurrentLine()) + " in module " + m_moduleName);
                    proc->is_vararg = true;
                    Expect(')', "Expected ')' after '...'");
                    break;
                }
            }

            param.type = ParseType();
            Expect(TokenType_Identifier, "Expected parameter name after parameter type");
            param.name = m_last.value;

            if (param.is_variadic)
            {
                if (!Check(')'))
                    throw std::runtime_error("Variadic parameter '" + param.name + "' must be the last"
                        " parameter on line " + std::to_string(m_lexer.GetCurrentLine()) + " in module " + m_moduleName);
            }
            else if (Match('='))
            {
                param.default_value = ParseExpr();
                hasDefault = true;
            }
            else if (hasDefault)
            {
                throw std::runtime_error(
                    "Required parameter '" + param.name + "' cannot follow a parameter"
                    " with a default value on line " + std::to_string(m_lexer.GetCurrentLine())
                    + " in module " + m_moduleName);
            }

            proc->params.push_back(std::move(param));

            if (!Check(')'))
                Expect(',', "Expected ',' or ')' after parameter");
        }

        if (Check(TokenType_Arrow))
            throw std::runtime_error("The return type of '" + proc->name + "' goes before its name, e.g. 'i32 "
                + proc->name + "(...)', on line " + std::to_string(CurrentLine()) + " in module " + m_moduleName);

        proc->attributes = ParseAttributeList();

        if (is_extern)
            Expect(';', "Expected ';' after extern proc declaration");
        else
            proc->body = ParseBlock();

        return proc;
    }

private:

    uint32_t CurrentLine() const { return m_lexer.GetCurrentLine(); }

    static bool IsReservedWord(const std::string& word)
    {
        static const std::set<std::string> words = {
            "return", "break", "continue", "if", "else", "while", "do", "for", "match", "is", "static_assert",
            "new", "cast", "sizeof", "typeof", "typeinfo", "true", "false", "null", "using", "struct",
            "enum", "pub", "extern", "typename", "attrdef", "require"
        };
        return words.count(word) > 0;
    }

    std::unique_ptr<TypeNode> TryParseDeclType(bool topLevel)
    {
        if (!(Check(TokenType_Identifier) && !IsReservedWord(m_current.value)))
            return nullptr;

        State state = SaveState();
        try
        {
            auto type = ParseType();
            if (Check(TokenType_Identifier) && !IsReservedWord(m_current.value))
            {
                int next = PeekNext().type;
                if (next == '=' || next == ';' || (topLevel && (next == '(' || next == '<' || next == '@')))
                    return type;
            }
        }
        catch (const std::runtime_error&) {}

        RestoreState(state);
        return nullptr;
    }

    std::vector<std::string> ParseGenericParams(std::vector<GenericConstraint>& outConstraints)
    {
        std::vector<std::string> params;
        if (!Match('<'))
            return params;

        do {
            Expect(TokenType_Identifier, "Expected type parameter name");
            if (std::find(params.begin(), params.end(), m_last.value) != params.end())
                throw std::runtime_error("Duplicate type parameter '" + m_last.value + "' on line "
                    + std::to_string(m_lexer.GetCurrentLine()) + " in module " + m_moduleName);
            params.push_back(m_last.value);

            GenericConstraint constraint;
            if (Match(':'))
            {
                do {
                    constraint.push_back(ParseType());
                } while (Match('|'));
            }
            outConstraints.push_back(std::move(constraint));
        } while (Match(','));

        ExpectCloseAngle("Expected '>' after type parameters");
        return params;
    }

    void ExpectCloseAngle(const std::string& msg)
    {
        if (Match('>'))
            return;

        if (Check(TokenType_RightShift) || Check(TokenType_GreaterEqual))
        {
            const int line = m_current.line;
            m_last = {(TokenType)'>', ">", line};
            m_current = (m_current.type == TokenType_RightShift)
                ? Token{(TokenType)'>', ">", line}
                : Token{(TokenType)'=', "=", line};
            return;
        }

        Expect('>', msg);
    }

    bool TryParseGenericArgs(std::vector<std::unique_ptr<TypeNode>>& out)
    {
        if (!Check('<') || !PeekIs(TokenType_Identifier))
            return false;

        State state = SaveState();

        try
        {
            Advance();
            std::vector<std::unique_ptr<TypeNode>> args;
            do {
                args.push_back(ParseType());
            } while (Match(','));
            ExpectCloseAngle("Expected '>' after type arguments");

            if (Check('(') || Check(')') || Check(',') || Check(';') || Check('.') || (Check('{') && !m_parsingStatement))
            {
                out = std::move(args);
                return true;
            }
        }
        catch (const std::runtime_error&) {}

        RestoreState(state);
        return false;
    }

    std::unique_ptr<TypeofExpr> ParseTypeofOperand(bool info)
    {
        std::unique_ptr<TypeofExpr> typeofExpr = info ? std::make_unique<TypeinfoExpr>() : std::make_unique<TypeofExpr>();
        State start = SaveState();

        try
        {
            auto type = ParseType();
            if (Check(')'))
                typeofExpr->type = std::move(type);
        }
        catch (const std::runtime_error&) {}

        const TypeNode* type = typeofExpr->type.get();
        auto certainlyType = [](const TypeNode* t) {
            static const std::set<std::string> builtins = {"void", "bool", "char", "i8", "i16", "i32", "i64", "u8", "u16",
                "u32", "u64", "usize", "ssize", "f32", "f64", "any", "typeid"};
            return t->pointer_depth > 0 || t->is_const || !t->generic_args.empty() || builtins.count(t->name) > 0;
        };
        if (type && type->is_function_type && (!type->return_type || certainlyType(type->return_type.get())))
            return typeofExpr;
        if (type && !type->is_function_type && (type->pointer_depth > 0 || type->is_const || !type->generic_args.empty()))
            return typeofExpr;

        if (!type)
        {
            RestoreState(start);
            typeofExpr->operand = ParseExpr();
            return typeofExpr;
        }

        State afterType = SaveState();
        RestoreState(start);
        try
        {
            auto operand = ParseExpr();
            if (Check(')'))
            {
                typeofExpr->operand = std::move(operand);
                return typeofExpr;
            }
        }
        catch (const std::runtime_error&) {}

        RestoreState(afterType);
        return typeofExpr;
    }

    void ParseCallArgs(std::vector<std::unique_ptr<ExprNode>>& args)
    {
        if (!Check(')'))
        {
            do {
                if (Check('.') && PeekIs('.'))
                {
                    auto spread = std::make_unique<SpreadExpr>();
                    spread->line = CurrentLine();
                    Advance();
                    Advance();
                    spread->operand = ParseExpr();
                    args.push_back(std::move(spread));
                }
                else
                    args.push_back(ParseExpr());
            } while (Match(','));
        }

        Expect(')', "Expected ')'");
    }

    struct State
    {
        Lexer::State lexer;
        Token current, last, next;
        bool hasNext;
    };

    State SaveState(void) const { return {m_lexer.SaveState(), m_current, m_last, m_next, m_hasNext}; }

    void RestoreState(const State& state)
    {
        m_lexer.RestoreState(state.lexer);
        m_current = state.current;
        m_last = state.last;
        m_next = state.next;
        m_hasNext = state.hasNext;
    }

    void Advance(void)
    {
        if (m_hasNext)
        {
            m_current = m_next;
            m_hasNext = false;
        }
        else
            m_current = m_lexer.Next();
    }

    const Token &PeekNext(void)
    {
        if (!m_hasNext)
        {
            m_next = m_lexer.Next();
            m_hasNext = true;
        }
        return m_next;
    }

    bool PeekIs(int type)
    {
        return PeekNext().type == type;
    }

    bool Check(int type)
    {
        return m_current.type == type && m_current.type != TokenType_EOF;
    }

    bool Match(int type)
    {
        if (Check(type))
        {
            m_last = m_current;
            Advance();
            return true;
        }
        return false;
    }

    bool IsBitwiseAssign(void)
    {
        return Match(TokenType_AndEqual) || Match(TokenType_OrEqual) || Match(TokenType_XorEqual) ||
               Match(TokenType_LeftShiftEqual) || Match(TokenType_RightShiftEqual);
    }

    bool Match(const char *name)
    {
        if (Check(TokenType_Identifier) && m_current.value == name)
        {
            m_last = m_current;
            Advance();
            return true;
        }
        return false;
    }

    void Expect(int type, const std::string& msg)
    {
        if (!Match(type))
            throw std::runtime_error(msg + " on line " + std::to_string(m_lexer.GetCurrentLine()) + " in module " + m_moduleName);
    }

    const std::string &m_moduleName;
    Lexer &m_lexer;
    Token m_current;
    Token m_last;
    Token m_next;
    bool m_hasNext = false;
    bool m_parsingStatement = false;
    ModuleScope* m_ns = nullptr;

};