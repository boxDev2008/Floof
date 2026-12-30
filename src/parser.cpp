struct ASTNode : SourceLocation
{
    virtual ~ASTNode() = default;
};

struct StringHash
{
    using is_transparent = void;

    size_t operator()(std::string_view text) const { return std::hash<std::string_view>{}(text); }
};

template <typename Value>
using NameMap = std::unordered_map<std::string, Value, StringHash, std::equal_to<>>;
using NameSet = std::unordered_set<std::string, StringHash, std::equal_to<>>;
using AliasMap = std::map<std::string, std::string, std::less<>>;

struct ModuleScope
{
    std::string path;
    std::vector<std::string> usings;
    AliasMap aliases;
    std::vector<std::string> inherited_usings;
    AliasMap inherited_aliases;

    bool uses(std::string_view module) const
    {
        if (module == path || opens(module))
            return true;

        for (const auto* names : {&aliases, &inherited_aliases})
            for (const auto& [alias, target] : *names)
                if (target == module)
                    return true;

        return false;
    }

    bool opens(std::string_view module) const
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

    AliasMap all_aliases(void) const
    {
        AliasMap all = aliases;
        all.insert(inherited_aliases.begin(), inherited_aliases.end());

        return all;
    }

    const std::string* bring_in(const std::string& module, const std::string& alias)
    {
        if (alias.empty())
        {
            if (std::find(usings.begin(), usings.end(), module) == usings.end())
                usings.push_back(module);

            return nullptr;
        }

        auto [found, inserted] = aliases.emplace(alias, module);
        const bool is_taken = !inserted && found->second != module;

        return is_taken ? &found->second : nullptr;
    }

    std::string_view module_called(std::string_view name) const
    {
        for (const auto* names : {&aliases, &inherited_aliases})
            if (auto alias = names->find(name); alias != names->end())
                return alias->second;

        return name;
    }
};

inline std::string qualify_name(const ModuleScope* module_scope, const std::string& name)
{
    return (!module_scope || module_scope->path.empty()) ? name : module_scope->path + "." + name;
}

struct AttributeArgument
{
    TokenType type;
    std::string value;
};

struct AttributeNode : SourceLocation
{
    std::string name;
    std::vector<AttributeArgument> arguments;
};

typedef std::vector<AttributeNode> AttributeList;

inline const AttributeNode* find_attribute(const AttributeList& list, std::string_view name)
{
    for (const auto& attribute : list)
        if (attribute.name == name)
            return &attribute;

    return nullptr;
}

inline bool has_attribute(const AttributeList& list, std::string_view name)
{
    return find_attribute(list, name) != nullptr;
}

struct ExpressionNode;

using PointerLevels = llvm::SmallVector<bool, 4>;

constexpr int INFERRED_DIMENSION = -1;
constexpr int EXPRESSION_DIMENSION = -2;

struct TypeNode : ASTNode
{
    std::string name;
    std::vector<int> array_dimensions;
    std::vector<std::unique_ptr<ExpressionNode>> dimension_expressions;

    std::unique_ptr<TypeNode> return_type;
    std::vector<std::unique_ptr<TypeNode>> parameter_types;
    std::vector<std::unique_ptr<TypeNode>> generic_arguments;
    std::unique_ptr<ExpressionNode> value;
    PointerLevels pointer_const;
    PointerLevels pointer_volatile;
    int pointer_depth = 0;
    bool is_const = false;
    bool is_volatile = false;
    bool is_function_type = false;
};

struct ExpressionNode : ASTNode
{
    virtual ~ExpressionNode() = default;
    bool parenthesized = false;
};

struct BinaryExpression : ExpressionNode
{
    std::unique_ptr<ExpressionNode> left, right;
    uint16_t operation;
};

struct UnaryExpression : ExpressionNode
{
    std::unique_ptr<ExpressionNode> operand;
    char operation;
    bool is_prefix;
};

struct IncrementDecrementExpression : ExpressionNode
{
    std::unique_ptr<ExpressionNode> operand;
    bool is_increment;
    bool is_prefix;
};

enum class NumberType
{
    I32,
    I64,
    U32,
    U64,
    F32,
    F64
};

struct NumberLiteral : ExpressionNode
{
    std::string value;
    std::string numeric_part;
    NumberType type;
};

struct StringLiteral : ExpressionNode
{
    std::string value;
};

struct CharLiteral : ExpressionNode
{
    std::string value;
};

struct BoolLiteral : ExpressionNode
{
    bool value;
};

struct NullLiteral : ExpressionNode { };

struct Identifier : ExpressionNode
{
    std::string name;
    std::vector<std::unique_ptr<TypeNode>> generic_arguments;
};

struct CallExpression : ExpressionNode
{
    std::unique_ptr<ExpressionNode> callee;
    std::vector<std::unique_ptr<ExpressionNode>> arguments;
};

struct ArrayAccess : ExpressionNode
{
    std::unique_ptr<ExpressionNode> array;
    std::unique_ptr<ExpressionNode> index;
};

struct MemberAccess : ExpressionNode
{
    std::unique_ptr<ExpressionNode> object;
    std::string member;
    std::vector<std::unique_ptr<TypeNode>> generic_arguments;
};

struct FieldInitializer
{
    SourceLocation location;
    std::string name;
    std::unique_ptr<ExpressionNode> value;
};

struct StructInitializer : ExpressionNode
{
    std::string type_name;
    std::vector<std::unique_ptr<TypeNode>> type_arguments;
    std::vector<FieldInitializer> fields;
};

struct SizeofExpression : ExpressionNode
{
    std::unique_ptr<TypeNode> type;
    std::unique_ptr<ExpressionNode> operand;
};

struct NewExpression : ExpressionNode
{
    std::unique_ptr<TypeNode> type;
    std::unique_ptr<ExpressionNode> count;
};

struct StatementNode : ASTNode
{
    virtual ~StatementNode() = default;
};

struct VariableDeclaration : StatementNode
{
    std::string name;
    std::unique_ptr<TypeNode> type;
    std::unique_ptr<ExpressionNode> initializer;
};

struct GlobalVariableDeclaration : StatementNode
{
    std::string name;
    std::unique_ptr<TypeNode> type;
    std::unique_ptr<ExpressionNode> initializer;
    AttributeList attributes;
    const ModuleScope* module_scope = nullptr;
    bool is_pub = false;
    bool is_extern = false;
};

struct StaticAssertStatement : StatementNode
{
    std::unique_ptr<ExpressionNode> condition;
    std::string message;
    AttributeList attributes;
    const ModuleScope* module_scope = nullptr;
};

struct ExpressionStatement : StatementNode
{
    std::unique_ptr<ExpressionNode> expression;
};

struct CastExpression : ExpressionNode
{
    std::unique_ptr<TypeNode> target_type;
    std::unique_ptr<ExpressionNode> operand;
};

struct ReturnStatement : StatementNode
{
    std::unique_ptr<ExpressionNode> value;
};

struct TypeofExpression : ExpressionNode
{
    std::unique_ptr<ExpressionNode> operand;
    std::unique_ptr<TypeNode> type;
};

struct TypeinfoExpression : TypeofExpression {};

struct SpreadExpression : ExpressionNode
{
    std::unique_ptr<ExpressionNode> operand;
};

struct TernaryExpression : ExpressionNode
{
    std::unique_ptr<ExpressionNode> condition;
    std::unique_ptr<ExpressionNode> then_expression;
    std::unique_ptr<ExpressionNode> else_expression;
};

struct FreeStatement : StatementNode
{
    std::unique_ptr<ExpressionNode> value;
};

struct BreakStatement : StatementNode { };

struct ContinueStatement : StatementNode { };

struct UsingDeclaration : ASTNode
{
    std::string name;
    std::string alias;
    bool is_pub = false;

    bool opens_module() const { return alias.empty(); }
};

using UsingList = std::vector<std::unique_ptr<UsingDeclaration>>;

struct BlockStatement : StatementNode
{
    UsingList usings;
    std::unique_ptr<ModuleScope> scope;
    std::vector<std::unique_ptr<StatementNode>> statements;
};

struct IfStatement : StatementNode
{
    std::unique_ptr<ExpressionNode> condition;
    std::unique_ptr<BlockStatement> then_branch, else_branch;
};

struct WhileStatement : StatementNode
{
    std::unique_ptr<ExpressionNode> condition;
    std::unique_ptr<BlockStatement> then_branch;
};

struct DoWhileStatement : StatementNode
{
    std::unique_ptr<ExpressionNode> condition;
    std::unique_ptr<BlockStatement> then_branch;
};

struct ForStatement : StatementNode
{
    std::unique_ptr<VariableDeclaration> initializer_declaration;
    std::unique_ptr<ExpressionNode> initializer_expression;
    std::unique_ptr<ExpressionNode> condition;
    std::unique_ptr<ExpressionNode> increment;
    std::unique_ptr<BlockStatement> body;
};

typedef std::vector<std::unique_ptr<TypeNode>> GenericConstraint;

struct StructField
{
    SourceLocation location;
    std::string name;
    std::unique_ptr<TypeNode> type;
    std::unique_ptr<ExpressionNode> default_value;
    AttributeList attributes;
};

struct StructDeclaration : ASTNode
{
    std::string name;
    std::vector<std::string> generic_parameters;
    std::vector<GenericConstraint> generic_constraints;
    std::vector<std::unique_ptr<TypeNode>> generic_value_types;
    std::vector<std::unique_ptr<StructField>> fields;
    AttributeList attributes;
    const ModuleScope* module_scope = nullptr;
    bool is_pub = false;
};

struct EnumValue
{
    SourceLocation location;
    std::string name;
    std::unique_ptr<ExpressionNode> expression;
    std::vector<std::unique_ptr<TypeNode>> payload;
    std::vector<std::string> payload_names;
};

struct EnumDeclaration : ASTNode
{
    std::string name;
    std::vector<std::string> generic_parameters;
    std::vector<GenericConstraint> generic_constraints;
    std::vector<std::unique_ptr<TypeNode>> generic_value_types;
    std::vector<EnumValue> values;
    std::unique_ptr<TypeNode> base_type;
    AttributeList attributes;
    const ModuleScope* module_scope = nullptr;
    bool is_pub = false;

    bool is_tagged() const
    {
        for (const auto& value : values)
            if (!value.payload.empty())
                return true;

        return false;
    }
};

struct MatchCase
{
    std::vector<std::unique_ptr<ExpressionNode>> values;
    std::unique_ptr<BlockStatement> body;
    std::vector<std::string> bindings;
    bool has_bindings = false;
    bool is_else = false;
};

struct MatchStatement : StatementNode
{
    std::unique_ptr<ExpressionNode> value;
    std::vector<std::unique_ptr<MatchCase>> cases;
};

inline void find_condition_patterns(const ExpressionNode* condition, std::vector<const CallExpression*>& out)
{
    auto* binary_expression = dynamic_cast<const BinaryExpression*>(condition);
    if (!binary_expression)
        return;

    if (binary_expression->operation == TokenType_AndAnd)
    {
        find_condition_patterns(binary_expression->left.get(), out);
        find_condition_patterns(binary_expression->right.get(), out);

        return;
    }

    if (binary_expression->operation != TokenType_Is)
        return;

    auto* call = dynamic_cast<const CallExpression*>(binary_expression->right.get());
    if (call && dynamic_cast<const MemberAccess*>(call->callee.get()))
        out.push_back(call);
}

inline const Identifier* pattern_binding(const ExpressionNode* argument, bool* by_ref = nullptr)
{
    bool ref = false;

    if (auto* unary_expression = dynamic_cast<const UnaryExpression*>(argument);
        unary_expression && unary_expression->operation == '&' && unary_expression->is_prefix)
    {
        ref = true;
        argument = unary_expression->operand.get();
    }

    auto* id = dynamic_cast<const Identifier*>(argument);
    if (!id || id->parenthesized || !id->generic_arguments.empty() || id->name.find('.') != std::string::npos)
        return nullptr;

    if (by_ref)
        *by_ref = ref;

    return id;
}

struct Parameter
{
    SourceLocation location;
    std::string name;
    std::unique_ptr<TypeNode> type;
    std::unique_ptr<ExpressionNode> default_value;
    bool is_variadic = false;
};

struct ProcedureDeclaration : ASTNode
{
    std::string name;
    std::vector<std::string> generic_parameters;
    std::vector<GenericConstraint> generic_constraints;
    std::vector<std::unique_ptr<TypeNode>> generic_value_types;
    std::vector<Parameter> parameters;
    std::unique_ptr<TypeNode> return_type;
    std::unique_ptr<BlockStatement> body;
    AttributeList attributes;
    const ModuleScope* module_scope = nullptr;
    bool is_pub = false;
    bool is_extern = false;
    bool is_c_abi = false;
    bool is_variadic_call = false;

    bool has_variadic_parameter() const { return !parameters.empty() && parameters.back().is_variadic; }
};

struct AnonymousFunction : ExpressionNode
{
    ProcedureDeclaration procedure;
};

struct RequireDeclaration : ASTNode
{
    std::string library;
    AttributeList attributes;
};

struct AliasDeclaration : ASTNode
{
    std::string name;
    std::unique_ptr<TypeNode> target;
    AttributeList attributes;
    const ModuleScope* module_scope = nullptr;
    bool is_pub = false;
};

struct AttributeDefinition : ASTNode
{
    std::string name;
    std::vector<std::string> parameters;
    AttributeList attributes;
    bool is_pub = false;
};

struct ModuleAST : ASTNode
{
    std::unique_ptr<ModuleScope> scope;
    UsingList usings;
    std::set<std::string> paths;
    std::vector<std::unique_ptr<StructDeclaration>> structs;
    std::vector<std::unique_ptr<EnumDeclaration>> enums;
    std::vector<std::unique_ptr<AliasDeclaration>> aliases;
    std::vector<std::unique_ptr<GlobalVariableDeclaration>> globals;
    std::vector<std::unique_ptr<ProcedureDeclaration>> procedures;
    std::vector<std::unique_ptr<RequireDeclaration>> requirements;
    std::vector<std::unique_ptr<StaticAssertStatement>> static_asserts;
    std::vector<std::unique_ptr<AttributeDefinition>> attribute_definitions;
    AttributeList attributes;
};

template <typename Lookup, typename Conflict>
void inherit_usings(ModuleScope& scope, const UsingList& usings, const Lookup& find_module, const Conflict& on_conflict)
{
    std::set<std::string> visited = {scope.path};

    for (const auto& own : usings)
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

                if (use->opens_module())
                {
                    if (use->name != scope.path && !scope.opens(use->name))
                        scope.inherited_usings.push_back(use->name);
                }
                else if (!scope.aliases.count(use->alias))
                {
                    auto [found, inserted] = scope.inherited_aliases.emplace(use->alias, use->name);
                    if (!inserted && found->second != use->name)
                        on_conflict(*own, use->alias, found->second, use->name);
                }
            }
        }
    }
}

template <typename Lookup, typename Conflict>
void inherit_module_usings(ModuleAST& module, const Lookup& find_module, const Conflict& on_conflict)
{
    module.scope->inherited_usings.clear();
    module.scope->inherited_aliases.clear();
    inherit_usings(*module.scope, module.usings, find_module, on_conflict);
}

inline std::string alias_conflict_message(const UsingDeclaration& use, const std::string& taken_by)
{
    return "'" + use.alias + "' already refers to module '" + taken_by + "'; pick another name with 'using name = " +
        use.name + ";'";
}

class AttributeResolver
{
public:
    enum DeclarationKind
    {
        Declaration_Procedure,
        Declaration_Struct,
        Declaration_Enum,
        Declaration_Global,
        Declaration_Require,
        Declaration_Field,
        Declaration_Module
    };

    static const std::vector<std::string>& builtin_names(void)
    {
        static const std::vector<std::string> names = {
            "align", "callconv", "feat", "noreturn", "inline", "thread_local", "packed"
        };

        return names;
    }

    static bool is_builtin(const std::string& name)
    {
        return std::find(builtin_names().begin(), builtin_names().end(), name) != builtin_names().end();
    }

    static bool is_known_call_convention(const std::string& name)
    {
        static const std::set<std::string> names = {
            "c", "cdecl", "stdcall", "fastcall", "vectorcall", "thiscall", "win64", "sysv"
        };

        return names.count(name) > 0;
    }

    static uint64_t align_value(const AttributeNode& attribute)
    {
        return std::stoull(attribute.arguments[0].value, nullptr, 0);
    }

    AttributeResolver(std::map<std::string, std::unique_ptr<ModuleAST>>& modules, const std::string& builtin_module)
        : m_modules(modules), m_builtin_module(builtin_module) {}

    void resolve_all(void)
    {
        for (auto& [name, module] : m_modules)
            register_definitions(*module, name);

        for (auto& [name, module] : m_modules)
            m_scopes[name] = collect_visible(name);

        for (auto& [name, module] : m_modules)
        {
            resolve_module(*module, name);
            check_definitions(*module, name);
        }
    }

private:
    using DefinitionMap = std::unordered_map<std::string, const AttributeDefinition*>;

    std::map<std::string, std::unique_ptr<ModuleAST>>& m_modules;
    std::string m_builtin_module;
    std::unordered_map<const AttributeDefinition*, std::string> m_definition_module;
    std::unordered_map<std::string, DefinitionMap> m_scopes;

    void register_definitions(const ModuleAST& module, const std::string& name)
    {
        for (const auto& definition : module.attribute_definitions)
        {
            if (is_builtin(definition->name))
                fail("Cannot redefine builtin attribute '@" + definition->name + "'", *definition, name);

            m_definition_module[definition.get()] = name;
        }
    }

    void resolve_module(ModuleAST& module, const std::string& name)
    {
        resolve(module.attributes, Declaration_Module, name);

        for (auto& declaration : module.procedures)
            resolve(declaration->attributes, Declaration_Procedure, name);

        for (auto& declaration : module.structs)
        {
            resolve(declaration->attributes, Declaration_Struct, name);

            for (auto& field : declaration->fields)
                resolve(field->attributes, Declaration_Field, name);
        }

        for (auto& declaration : module.enums)
            resolve(declaration->attributes, Declaration_Enum, name);

        for (auto& declaration : module.globals)
            resolve(declaration->attributes, Declaration_Global, name);

        for (auto& declaration : module.requirements)
            resolve(declaration->attributes, Declaration_Require, name);

        for (auto& static_assert_statement : module.static_asserts)
            resolve(static_assert_statement->attributes, Declaration_Require, name);
    }

    void check_definitions(const ModuleAST& module, const std::string& name)
    {
        for (const auto& definition : module.attribute_definitions)
        {
            if (!definition->parameters.empty())
                continue;

            AttributeNode use;
            static_cast<SourceLocation&>(use) = *definition;
            use.name = definition->name;

            AttributeList expanded;
            std::vector<const AttributeDefinition*> stack;
            expand(use, m_scopes[name], stack, name, expanded);
        }
    }

    [[noreturn]] static void fail(
        const std::string& message,
        const SourceLocation& location,
        const std::string& module,
        const std::string& help = {}
    )
    {
        throw diag::Error(message, location, module).with_help(help);
    }

    static void add_definition(
        DefinitionMap& map,
        const AttributeDefinition* definition,
        const SourceLocation& location,
        const std::string& module
    )
    {
        auto [found, inserted] = map.emplace(definition->name, definition);
        if (!inserted && found->second != definition)
            throw diag::Error(
                "Attribute '@" + definition->name + "' is defined in more than one visible module", location, module
            )
                .with_note("one definition is here", *found->second)
                .with_note("another is here", *definition);
    }

    DefinitionMap collect_visible(const std::string& unit_name)
    {
        DefinitionMap map;
        const ModuleScope& self = *m_modules.at(unit_name)->scope;

        for (const auto& [name, unit] : m_modules)
        {
            const std::string& module = unit->scope->path;
            const bool same_module = name == unit_name || (!module.empty() && module == self.path);
            if (!same_module && name != m_builtin_module && !self.uses(module))
                continue;

            for (const auto& definition : unit->attribute_definitions)
                if (same_module || definition->is_pub)
                    add_definition(map, definition.get(), *definition, unit_name);
        }

        return map;
    }

    static void validate_builtin(const AttributeNode& attribute, const std::string& module)
    {
        auto expect_arguments = [&](size_t count)
        {
            if (attribute.arguments.size() != count)
                fail("Attribute '@" + attribute.name + "' expects " + std::to_string(count) + " argument(s)", attribute, module);
        };

        if (attribute.name == "noreturn" || attribute.name == "inline" || attribute.name == "thread_local" ||
            attribute.name == "packed")
            expect_arguments(0);
        else if (attribute.name == "align")
        {
            expect_arguments(1);
            uint64_t value = 0;

            if (attribute.arguments[0].type == TokenType_Number)
            {
                try { value = align_value(attribute); } catch (...) { value = 0; }
            }

            if (value == 0 || (value & (value - 1)) != 0)
                fail("'@align' expects a power-of-two integer, got '" + attribute.arguments[0].value + "'", attribute, module);
        }
        else if (attribute.name == "callconv")
        {
            expect_arguments(1);

            const AttributeArgument& argument = attribute.arguments[0];
            if ((argument.type != TokenType_String && argument.type != TokenType_Identifier) ||
                !is_known_call_convention(argument.value))
                fail(
                    "Unknown calling convention '" + argument.value + "'",
                    attribute,
                    module,
                    "expected one of: c, cdecl, stdcall, fastcall, vectorcall, thiscall, win64, sysv"
                );
        }
        else if (attribute.name == "feat")
        {
            if (attribute.arguments.empty())
                fail("'@feat' expects at least one feature name", attribute, module);

            for (const auto& argument : attribute.arguments)
                if (argument.type != TokenType_Identifier && argument.type != TokenType_String)
                    fail("'@feat' arguments must be feature names, got '" + argument.value + "'", attribute, module);
        }
    }

    [[noreturn]] static void fail_unknown(
        const AttributeNode& attribute,
        const DefinitionMap& scope,
        const std::string& module
    )
    {
        std::vector<std::string> known = builtin_names();

        for (const auto& [name, definition] : scope)
            known.push_back(name);

        const std::string best = diag::closest(attribute.name, known);
        const std::string hint = best.empty()
            ? "define it with 'attrdef @" + attribute.name + " = ...;'"
            : "did you mean '@" + best + "'?";

        fail("Unknown attribute '@" + attribute.name + "'", attribute, module, hint);
    }

    static AttributeNode substitute_arguments(
        const AttributeNode& inner,
        const AttributeNode& use,
        const std::vector<std::string>& parameters
    )
    {
        AttributeNode copy = inner;
        static_cast<SourceLocation&>(copy) = use;

        for (auto& argument : copy.arguments)
        {
            if (argument.type != TokenType_Identifier)
                continue;

            auto parameter = std::find(parameters.begin(), parameters.end(), argument.value);
            if (parameter != parameters.end())
                argument = use.arguments[parameter - parameters.begin()];
        }

        return copy;
    }

    void expand(
        const AttributeNode& attribute,
        const DefinitionMap& scope,
        std::vector<const AttributeDefinition*>& stack,
        const std::string& module,
        AttributeList& out
    )
    {
        if (is_builtin(attribute.name))
        {
            validate_builtin(attribute, module);
            out.push_back(attribute);

            return;
        }

        auto found = scope.find(attribute.name);
        if (found == scope.end())
            fail_unknown(attribute, scope, module);

        const AttributeDefinition* definition = found->second;
        const size_t expected_count = definition->parameters.size();

        if (std::find(stack.begin(), stack.end(), definition) != stack.end())
            fail("Attribute '@" + attribute.name + "' is defined in terms of itself", attribute, module);

        if (attribute.arguments.size() != expected_count)
            fail(
                "Attribute '@" + attribute.name + "' expects " + std::to_string(expected_count) +
                " argument(s), got " + std::to_string(attribute.arguments.size()),
                attribute,
                module
            );

        stack.push_back(definition);
        const DefinitionMap& definition_scope = m_scopes.at(m_definition_module.at(definition));

        for (const auto& inner : definition->attributes)
            expand(substitute_arguments(inner, attribute, definition->parameters), definition_scope, stack, module, out);

        stack.pop_back();
    }

    static bool can_apply(const std::string& name, DeclarationKind kind)
    {
        const bool is_procedure = kind == Declaration_Procedure;

        if (name == "feat")
            return kind != Declaration_Field;

        if (name == "align")
            return is_procedure || kind == Declaration_Struct || kind == Declaration_Global || kind == Declaration_Field;

        if (name == "thread_local")
            return kind == Declaration_Global;

        if (name == "packed")
            return kind == Declaration_Struct;

        return is_procedure && (name == "callconv" || name == "noreturn" || name == "inline");
    }

    void resolve(AttributeList& attributes, DeclarationKind kind, const std::string& module)
    {
        if (attributes.empty())
            return;

        AttributeList out;

        for (const auto& attribute : attributes)
        {
            std::vector<const AttributeDefinition*> stack;
            expand(attribute, m_scopes.at(module), stack, module, out);
        }

        static const char* kind_names[] = {
            "functions", "structs", "enums", "global variables", "require declarations", "struct fields", "module declarations"
        };

        for (size_t i = 0; i < out.size(); i++)
        {
            const AttributeNode& attribute = out[i];
            if (!can_apply(attribute.name, kind))
                fail("Attribute '@" + attribute.name + "' cannot be applied to " + kind_names[kind], attribute, module);

            if (attribute.name != "feat")
                for (size_t other_index = 0; other_index < i; other_index++)
                    if (out[other_index].name == attribute.name)
                        fail("Duplicate attribute '@" + attribute.name + "'", attribute, module);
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
            module.procedures.clear();
            module.requirements.clear();
            module.static_asserts.clear();
            module.globals.clear();
            module.aliases.clear();

            return;
        }

        filter_items(module.structs);
        filter_items(module.enums);
        filter_items(module.procedures);
        filter_items(module.requirements);
        filter_items(module.static_asserts);
        filter_items(module.globals);
        filter_items(module.aliases);
    }

private:
    const std::set<std::string> &m_flags;

    bool should_keep_item(const AttributeList& attributes) const
    {
        for (const auto& attribute : attributes)
        {
            if (attribute.name != "feat")
                continue;

            for (const auto& flag : attribute.arguments)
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
        collect_known_modules();
        m_available.insert(m_known.begin(), m_known.end());

        for (auto& [name, module] : m_modules)
        {
            m_unit_name = &name;
            m_scope = module->scope.get();
            check_usings(module->usings);
            inherit_known_usings(*module->scope, module->usings);
            rewrite_module(*module);
        }
    }

    static void check_duplicates(const std::map<std::string, std::unique_ptr<ModuleAST>>& modules)
    {
        struct Seen { const std::string* unit; SourceLocation location; bool is_procedure; };
        std::unordered_map<std::string, Seen> seen;

        for (const auto& [name, module] : modules)
        {
            auto add = [&](const auto& declaration, bool is_procedure)
            {
                std::string key = qualify_name(declaration->module_scope, declaration->name);
                auto [found, inserted] = seen.emplace(key, Seen{&name, *declaration, is_procedure});
                if (inserted || (is_procedure && found->second.is_procedure))
                    return;

                SourceLocation previous = found->second.location;
                if (!previous.unit)
                    previous.unit = found->second.unit;

                const std::string help = is_procedure
                    ? "functions can share a name only when their parameter types differ"
                    : "rename one of them";

                throw diag::Error("'" + declaration->name + "' is already declared", *declaration, name)
                    .with_label("redeclared here")
                    .with_note("'" + declaration->name + "' was first declared here", previous)
                    .with_help(help);
            };

            for (const auto& declaration : module->structs)
                add(declaration, false);

            for (const auto& declaration : module->enums)
                add(declaration, false);

            for (const auto& declaration : module->aliases)
                add(declaration, false);

            for (const auto& declaration : module->globals)
                add(declaration, false);

            for (const auto& declaration : module->procedures)
                add(declaration, true);
        }
    }

private:
    std::map<std::string, std::unique_ptr<ModuleAST>>& m_modules;
    std::string m_builtin_module;
    std::set<std::string> m_known;
    std::set<std::string> m_available;
    std::vector<std::set<std::string>> m_locals;
    const ModuleScope* m_scope = nullptr;
    std::map<std::string, std::map<std::string, bool>> m_declared;
    const std::string* m_unit_name = nullptr;

    [[noreturn]] void fail(const std::string& message, const SourceLocation& location) const
    {
        throw diag::Error(message, location, *m_unit_name);
    }

    bool is_local(const std::string& name) const
    {
        for (const auto& scope : m_locals)
            if (scope.count(name))
                return true;

        return false;
    }

    [[noreturn]] void fail_unknown_module(const std::string& name, const SourceLocation& location) const
    {
        throw diag::Error("Unknown module '" + name + "'", location, *m_unit_name)
            .with_label("not found")
            .with_help(unknown_module_help(name));
    }

    bool is_folder(const std::string& name) const
    {
        return std::any_of(m_available.begin(), m_available.end(), [&](const std::string& module)
        {
            return module.starts_with(name + ".");
        });
    }

    std::string unknown_module_help(const std::string& name) const
    {
        for (const auto& module : m_available)
            if (module.size() > name.size() &&
                module.compare(module.size() - name.size() - 1, std::string::npos, "." + name) == 0)
                return "did you mean 'using " + module + ";'?";

        for (const auto& module : m_available)
            if (module.rfind(name + ".", 0) == 0)
                return "'" + name + "' is a folder; name a module in it, such as 'using " + module + ";'";

        std::string hint = diag::did_you_mean(name, m_available);
        std::string path = name;
        std::replace(path.begin(), path.end(), '.', '/');

        return hint.empty() ? "a module is named by its file: no '" + path + ".floof' was given to the compiler" : hint;
    }

    bool is_declared(const std::string& name) const
    {
        auto declares = [&](const std::string& module, bool only_pub)
        {
            auto globals = m_declared.find(module);
            if (globals == m_declared.end())
                return false;

            auto global = globals->second.find(name);

            return global != globals->second.end() && (global->second || !only_pub);
        };

        if (declares(m_scope->path, false))
            return true;

        for (const auto* modules : {&m_scope->usings, &m_scope->inherited_usings})
            for (const auto& module : *modules)
                if (declares(module, true))
                    return true;

        return false;
    }

    void collect_known_modules(void)
    {
        for (auto& [name, module] : m_modules)
        {
            m_unit_name = &name;
            const std::string& path = module->scope->path;
            m_known.insert(path);

            for (const auto& declaration : module->globals)
                m_declared[path][declaration->name] |= declaration->is_pub;

            for (const auto& declaration : module->structs)
                m_declared[path][declaration->name] |= declaration->is_pub;

            for (const auto& declaration : module->enums)
                m_declared[path][declaration->name] |= declaration->is_pub;

            for (const auto& declaration : module->aliases)
                m_declared[path][declaration->name] |= declaration->is_pub;
        }
    }

    void check_usings(const UsingList& usings) const
    {
        for (const auto& use : usings)
            if (!m_known.count(use->name))
                fail_unknown_module(use->name, *use);
    }

    void inherit_known_usings(ModuleScope& scope, const UsingList& usings)
    {
        auto find_module = [&](const std::string& path) -> const ModuleAST*
        {
            auto found = m_modules.find(path);
            return found == m_modules.end() ? nullptr : found->second.get();
        };

        auto fail_conflict = [&](
            const UsingDeclaration& use,
            const std::string& alias,
            const std::string& first_module,
            const std::string& second_module
        )
        {
            const std::string message =
                "'" + alias + "' could be module '" + first_module + "' or '" + second_module + "'";

            throw diag::Error(message, use, *m_unit_name)
                .with_label("brings in another '" + alias + "'")
                .with_help("choose one with 'using " + alias + " = " + first_module + ";' in this file");
        };

        inherit_usings(scope, usings, find_module, fail_conflict);
    }

    void rewrite_module(ModuleAST& module)
    {
        for (auto& declaration : module.globals)
            rewrite_expression(declaration->initializer);

        for (auto& declaration : module.structs)
            for (auto& field : declaration->fields)
                rewrite_expression(field->default_value);

        for (auto& declaration : module.enums)
            for (auto& value : declaration->values)
                rewrite_expression(value.expression);

        for (auto& procedure : module.procedures)
            rewrite_procedure(*procedure);
    }

    void rewrite_procedure(ProcedureDeclaration& procedure)
    {
        for (auto& parameter : procedure.parameters)
            rewrite_expression(parameter.default_value);

        if (!procedure.body)
            return;

        std::set<std::string> names;

        for (const auto& parameter : procedure.parameters)
            names.insert(parameter.name);

        rewrite_block_with(std::move(names), procedure.body.get());
    }

    size_t module_prefix_length(const std::vector<std::string>& prefixes, bool is_hidden) const
    {
        for (size_t length = prefixes.size(); length > 0; length--)
        {
            const std::string& prefix = prefixes[length - 1];
            const bool is_module = m_known.count(std::string(m_scope->module_called(prefix))) > 0;
            if (m_scope->aliases.count(prefix) || (!is_hidden && is_module))
                return length;
        }

        return 0;
    }

    void collapse_qualified_name(std::unique_ptr<ExpressionNode>& expression)
    {
        std::vector<MemberAccess*> chain;

        ExpressionNode* node = expression.get();
        while (auto* member = dynamic_cast<MemberAccess*>(node))
        {
            chain.push_back(member);
            node = member->object.get();
        }

        std::reverse(chain.begin(), chain.end());

        auto* root = dynamic_cast<Identifier*>(node);
        if (!root || !root->generic_arguments.empty() || is_local(root->name))
            return;

        std::vector<std::string> prefixes = {root->name};

        for (size_t i = 0; i + 1 < chain.size() && chain[i]->generic_arguments.empty(); i++)
            prefixes.push_back(prefixes.back() + "." + chain[i]->member);

        const bool is_hidden = is_declared(root->name);
        const size_t length = module_prefix_length(prefixes, is_hidden);
        if (length == 0)
        {
            if (!is_hidden && is_folder(root->name))
                fail_unknown_module(prefixes.back(), *chain[prefixes.size() - 1]->object);

            return;
        }

        MemberAccess* target = chain[length - 1];
        auto qualified = std::make_unique<Identifier>();
        static_cast<SourceLocation&>(*qualified) = *target;
        qualified->name = prefixes[length - 1] + "." + target->member;
        qualified->generic_arguments = std::move(target->generic_arguments);

        if (chain.size() > length)
            chain[length]->object = std::move(qualified);
        else
            expression = std::move(qualified);
    }

    void rewrite_member_access(MemberAccess* access)
    {
        if (!access->generic_arguments.empty())
            fail("Type arguments can only be given to a function, but '" + access->member + "' is a member", *access);

        rewrite_expression(access->object);
    }

    void rewrite_struct_initializer(StructInitializer* initializer)
    {
        for (auto& field : initializer->fields)
            rewrite_expression(field.value);
    }

    bool rewrite_operator(ExpressionNode* node)
    {
        if (auto* binary = dynamic_cast<BinaryExpression*>(node))
        {
            rewrite_expression(binary->left);
            rewrite_expression(binary->right);
        }
        else if (auto* ternary = dynamic_cast<TernaryExpression*>(node))
        {
            rewrite_expression(ternary->condition);
            rewrite_expression(ternary->then_expression);
            rewrite_expression(ternary->else_expression);
        }
        else if (auto* unary = dynamic_cast<UnaryExpression*>(node))
            rewrite_expression(unary->operand);
        else if (auto* increment = dynamic_cast<IncrementDecrementExpression*>(node))
            rewrite_expression(increment->operand);
        else if (auto* cast_expression = dynamic_cast<CastExpression*>(node))
            rewrite_expression(cast_expression->operand);
        else if (auto* typeof_expression = dynamic_cast<TypeofExpression*>(node))
            rewrite_expression(typeof_expression->operand);
        else if (auto* sizeof_expression = dynamic_cast<SizeofExpression*>(node))
            rewrite_expression(sizeof_expression->operand);
        else if (auto* spread = dynamic_cast<SpreadExpression*>(node))
            rewrite_expression(spread->operand);
        else
            return false;

        return true;
    }

    void rewrite_expression(std::unique_ptr<ExpressionNode>& expression)
    {
        if (!expression)
            return;

        if (dynamic_cast<MemberAccess*>(expression.get()))
            collapse_qualified_name(expression);

        ExpressionNode* node = expression.get();
        if (rewrite_operator(node))
            return;

        if (auto* access = dynamic_cast<MemberAccess*>(node))
            rewrite_member_access(access);
        else if (auto* call = dynamic_cast<CallExpression*>(node))
        {
            rewrite_expression(call->callee);

            for (auto& argument : call->arguments)
                rewrite_expression(argument);
        }
        else if (auto* access = dynamic_cast<ArrayAccess*>(node))
        {
            rewrite_expression(access->array);
            rewrite_expression(access->index);
        }
        else if (auto* initializer = dynamic_cast<StructInitializer*>(node))
            rewrite_struct_initializer(initializer);
        else if (auto* function = dynamic_cast<AnonymousFunction*>(node))
            rewrite_procedure(function->procedure);
        else if (auto* new_expression = dynamic_cast<NewExpression*>(node))
            rewrite_expression(new_expression->count);
    }

    static std::set<std::string> condition_names(const ExpressionNode* condition)
    {
        std::vector<const CallExpression*> patterns;
        find_condition_patterns(condition, patterns);
        std::set<std::string> names;

        for (const auto* call : patterns)
            for (const auto& argument : call->arguments)
                if (auto* id = pattern_binding(argument.get()))
                    names.insert(id->name);

        return names;
    }

    void open_block_usings(BlockStatement& block)
    {
        if (block.usings.empty())
            return;

        check_usings(block.usings);
        block.scope = std::make_unique<ModuleScope>(*m_scope);

        for (const auto& use : block.usings)
            if (const std::string* taken_by = block.scope->bring_in(use->name, use->alias))
                fail(alias_conflict_message(*use, *taken_by), *use);

        inherit_known_usings(*block.scope, block.usings);
        m_scope = block.scope.get();
    }

    void rewrite_block(BlockStatement* block)
    {
        if (!block)
            return;

        const ModuleScope* outer_scope = m_scope;
        open_block_usings(*block);
        m_locals.emplace_back();

        for (auto& statement : block->statements)
            rewrite_statement(statement.get());

        m_locals.pop_back();
        m_scope = outer_scope;
    }

    void rewrite_variable_declaration(VariableDeclaration* declaration)
    {
        rewrite_expression(declaration->initializer);
        m_locals.back().insert(declaration->name);
    }

    void rewrite_block_with(std::set<std::string> names, BlockStatement* block)
    {
        m_locals.push_back(std::move(names));
        rewrite_block(block);
        m_locals.pop_back();
    }

    void rewrite_for(ForStatement* statement)
    {
        m_locals.emplace_back();

        if (statement->initializer_declaration)
            rewrite_variable_declaration(statement->initializer_declaration.get());

        rewrite_expression(statement->initializer_expression);
        rewrite_expression(statement->condition);

        for (const auto& name : condition_names(statement->condition.get()))
            m_locals.back().insert(name);

        rewrite_expression(statement->increment);
        rewrite_block(statement->body.get());
        m_locals.pop_back();
    }

    void rewrite_match(MatchStatement* statement)
    {
        rewrite_expression(statement->value);

        for (auto& match_case : statement->cases)
        {
            for (auto& value : match_case->values)
                rewrite_expression(value);

            rewrite_block_with({match_case->bindings.begin(), match_case->bindings.end()}, match_case->body.get());
        }
    }

    bool rewrite_control_flow(StatementNode* statement)
    {
        if (auto* if_statement = dynamic_cast<IfStatement*>(statement))
        {
            rewrite_expression(if_statement->condition);
            rewrite_block_with(condition_names(if_statement->condition.get()), if_statement->then_branch.get());
            rewrite_block(if_statement->else_branch.get());
        }
        else if (auto* while_statement = dynamic_cast<WhileStatement*>(statement))
        {
            rewrite_expression(while_statement->condition);
            rewrite_block_with(condition_names(while_statement->condition.get()), while_statement->then_branch.get());
        }
        else if (auto* do_while_statement = dynamic_cast<DoWhileStatement*>(statement))
        {
            rewrite_block(do_while_statement->then_branch.get());
            rewrite_expression(do_while_statement->condition);
        }
        else if (auto* for_statement = dynamic_cast<ForStatement*>(statement))
            rewrite_for(for_statement);
        else if (auto* match_statement = dynamic_cast<MatchStatement*>(statement))
            rewrite_match(match_statement);
        else
            return false;

        return true;
    }

    void rewrite_statement(StatementNode* statement)
    {
        if (rewrite_control_flow(statement))
            return;

        if (auto* variable_declaration = dynamic_cast<VariableDeclaration*>(statement))
            rewrite_variable_declaration(variable_declaration);
        else if (auto* expression_statement = dynamic_cast<ExpressionStatement*>(statement))
            rewrite_expression(expression_statement->expression);
        else if (auto* return_statement = dynamic_cast<ReturnStatement*>(statement))
            rewrite_expression(return_statement->value);
        else if (auto* static_assert_statement = dynamic_cast<StaticAssertStatement*>(statement))
            rewrite_expression(static_assert_statement->condition);
        else if (auto* free_statement = dynamic_cast<FreeStatement*>(statement))
            rewrite_expression(free_statement->value);
        else if (auto* block_statement = dynamic_cast<BlockStatement*>(statement))
            rewrite_block(block_statement);
    }
};

class Parser
{
public:
    Parser(Lexer& lexer, const std::string &module_name) : m_lexer(lexer), m_module_name(module_name)
    {
        advance();
    }

    std::vector<AttributeArgument> parse_attribute_arguments(const std::string& attribute_name)
    {
        std::vector<AttributeArgument> arguments;

        if (!match('('))
            return arguments;

        if (!check(')'))
        {
            do
            {
                if (!match(TokenType_Identifier) && !match(TokenType_Number) && !match(TokenType_String))
                    fail_unexpected("Expected identifier, number or string as argument of '@" + attribute_name + "'");

                arguments.push_back({m_last.type, std::string(m_last.value)});
            } while (match(','));
        }

        expect(')', "Expected ')' after attribute arguments");

        return arguments;
    }

    AttributeList parse_attribute_list(void)
    {
        AttributeList attributes;

        while (check('@'))
        {
            AttributeNode attribute;
            const Token at_token = m_current;
            advance();
            expect(TokenType_Identifier, "Expected attribute name after '@'");
            mark(attribute, at_token);
            finish(attribute);
            attribute.name = m_last.value;
            attribute.arguments = parse_attribute_arguments(attribute.name);
            attributes.push_back(std::move(attribute));

            if (check(',') && peek_is('@'))
                fail_here("Attributes are separated by spaces, not commas",
                    "remove the ',' and write '@" + attributes.back().name + " @...'");
        }

        return attributes;
    }

    std::vector<std::string> parse_attribute_parameters(void)
    {
        std::vector<std::string> parameters;

        if (!match('('))
            return parameters;

        if (!check(')'))
        {
            do
            {
                expect(TokenType_Identifier, "Expected parameter name in attrdef");

                if (std::find(parameters.begin(), parameters.end(), m_last.value) != parameters.end())
                    fail("Duplicate attrdef parameter '" + std::string(m_last.value) + "'", m_last);

                parameters.emplace_back(m_last.value);
            } while (match(','));
        }

        expect(')', "Expected ')' after attrdef parameters");

        return parameters;
    }

    std::unique_ptr<AttributeDefinition> parse_attribute_definition(void)
    {
        auto definition = std::make_unique<AttributeDefinition>();
        expect('@', "Expected '@' after 'attrdef'");
        expect(TokenType_Identifier, "Expected attribute name after '@'");
        mark(*definition, m_last);
        definition->name = m_last.value;
        definition->parameters = parse_attribute_parameters();

        expect('=', "Expected '=' after attrdef name");

        definition->attributes = parse_attribute_list();
        if (definition->attributes.empty())
            fail("attrdef '@" + definition->name + "' must contain at least one attribute", *definition);

        expect(';', "Expected ';' after attrdef");

        return definition;
    }

    std::unique_ptr<ModuleAST> parse_module(void)
    {
        std::unique_ptr<ModuleAST> module = std::make_unique<ModuleAST>();
        module->scope = std::make_unique<ModuleScope>();
        m_module_scope = module->scope.get();

        if (m_module_name != BUILTIN_MODULE_NAME)
            m_module_scope->path = m_module_name;

        while (m_current.type != TokenType_EOF)
            parse_top_level(*module);

        module->paths = std::move(m_paths);

        return module;
    }

    std::string parse_module_name(void)
    {
        expect(TokenType_Identifier, "Expected module name after 'using'");
        std::string name(m_last.value);

        while (match('.'))
        {
            expect(TokenType_Identifier, "Expected a name after '" + name + ".'");
            name += '.';
            name += m_last.value;
        }

        return name;
    }

    bool is_empty(const ModuleAST& module) const
    {
        return module.usings.empty() && module.structs.empty() && module.enums.empty() && module.aliases.empty() &&
            module.globals.empty() && module.procedures.empty() && module.attribute_definitions.empty() &&
            module.requirements.empty() && module.static_asserts.empty() && module.attributes.empty();
    }

    void parse_file_attributes(ModuleAST& module)
    {
        if (!is_empty(module))
            fail_here("Attributes for the whole file go on its first line", "move this to the top of the file");

        module.attributes = parse_attribute_list();
        expect(';', "Expected ';' after the attributes of the file");
    }

    std::string parse_using_alias(void)
    {
        if (!check(TokenType_Identifier) || !peek_is('='))
            return {};

        std::string alias(m_current.value);
        advance();
        expect('=', "Expected '=' after the alias");

        return alias;
    }

    void reject_trailing_alias(const std::string& module)
    {
        if (!at_word("as"))
            return;

        const std::string alias = peek_is(TokenType_Identifier) ? std::string(peek_next().value) : "name";
        fail_here("The alias goes before the module", "write 'using " + alias + " = " + module + ";'");
    }

    std::unique_ptr<UsingDeclaration> parse_using(void)
    {
        auto use = std::make_unique<UsingDeclaration>();

        use->alias = parse_using_alias();
        use->name = parse_module_name();
        mark(*use, m_last);
        reject_trailing_alias(use->name);
        expect(';', "Expected ';' after using declaration");

        return use;
    }

    void parse_module_using(ModuleAST& module, const Token& line, bool is_pub)
    {
        auto use = parse_using();
        use->is_pub = is_pub;

        if (const std::string* taken_by = m_module_scope->bring_in(use->name, use->alias))
            fail(alias_conflict_message(*use, *taken_by), line);

        module.usings.push_back(std::move(use));
    }

    bool at_using(void)
    {
        return at_word("using") && peek_is(TokenType_Identifier);
    }

    void parse_block_usings(BlockStatement& block)
    {
        while (at_using())
        {
            advance();
            block.usings.push_back(parse_using());
            m_paths.insert(block.usings.back()->name);
        }
    }

    bool match_c_abi(void)
    {
        if (!match(TokenType_String))
            return false;

        if (m_last.value != "C")
            throw diag::Error("Unknown extern ABI \"" + std::string(m_last.value) + "\"", location_of(m_last), m_module_name)
                .with_help("only \"C\" is supported: write 'extern \"C\"'");

        return true;
    }

    std::unique_ptr<StaticAssertStatement> parse_top_level_static_assert(const Token& start, bool is_pub)
    {
        if (is_pub)
            fail("'static_assert' cannot be 'pub'", start);

        advance();
        auto check = parse_static_assert(start);
        check->attributes = parse_attribute_list();
        check->module_scope = m_module_scope;
        expect(';', "Expected ';' after static_assert");

        return check;
    }

    std::unique_ptr<RequireDeclaration> parse_require(void)
    {
        auto require_declaration = std::make_unique<RequireDeclaration>();
        mark(*require_declaration, m_last);
        expect(TokenType_String, "Expected library name string after 'require'");
        require_declaration->library = m_last.value;
        require_declaration->attributes = parse_attribute_list();
        expect(';', "Expected ';' after require declaration");

        return require_declaration;
    }

    std::unique_ptr<AliasDeclaration> parse_type_alias(void)
    {
        auto alias = std::make_unique<AliasDeclaration>();
        expect(TokenType_Identifier, "Expected alias name after 'typename'");
        mark(*alias, m_last);
        alias->name = m_last.value;
        alias->attributes = parse_attribute_list();
        expect('=', "Expected '=' after type in alias declaration");
        alias->target = parse_type();
        expect(';', "Expected ';' after type alias declaration");

        return alias;
    }

    std::unique_ptr<GlobalVariableDeclaration> parse_global_variable(bool is_extern, std::unique_ptr<TypeNode> type)
    {
        auto variable = std::make_unique<GlobalVariableDeclaration>();
        variable->type = std::move(type);
        expect(TokenType_Identifier, "Expected global variable name");
        mark(*variable, m_last);
        variable->name = m_last.value;
        variable->is_extern = is_extern;
        variable->attributes = parse_attribute_list();

        if (match('='))
        {
            if (is_extern)
                throw diag::Error("An 'extern' variable is defined in C and cannot have an initializer",
                    location_of(m_last), m_module_name).with_help("remove the '= ...' initializer");

            variable->initializer = parse_expression();
        }

        expect(';', "Expected ';' after global variable declaration");

        return variable;
    }

    template <typename Declaration>
    void add_declaration(
        std::vector<std::unique_ptr<Declaration>>& declarations,
        std::unique_ptr<Declaration> declaration,
        bool is_pub
    )
    {
        declaration->is_pub = is_pub;
        declaration->module_scope = m_module_scope;
        declarations.push_back(std::move(declaration));
    }

    void parse_typed_declaration(ModuleAST& module, bool is_pub, bool is_extern, bool is_c_abi)
    {
        std::unique_ptr<TypeNode> type = try_parse_declaration_type(true);

        const bool names_procedure = check(TokenType_Identifier) && (peek_is('(') || peek_is('<'));
        if (names_procedure)
        {
            if (!type)
                throw diag::Error(
                    "Proc '" + std::string(m_current.value) + "' is missing a return type", location_of(m_current), m_module_name
                )
                    .with_help("write the return type before the name, e.g. 'void " + std::string(m_current.value) + "()'");

            auto procedure = parse_procedure_declaration(is_extern, std::move(type));
            procedure->is_c_abi = is_c_abi;
            add_declaration(module.procedures, std::move(procedure), is_pub);

            return;
        }

        if (!type)
            throw diag::Error("Unexpected " + describe(m_current) + " at top level", location_of(m_current), m_module_name)
                .with_help("declarations are written 'type name', e.g. 'i32 count = 0;' or 'i32 main()'");

        add_declaration(module.globals, parse_global_variable(is_extern, std::move(type)), is_pub);
    }

    void parse_declaration(ModuleAST& module)
    {
        m_type_parameters.clear();

        const Token start = m_current;
        const bool is_pub = match("pub");
        const bool is_extern = match("extern");
        const bool is_c_abi = is_extern && match_c_abi();

        if (match("struct"))
            add_declaration(module.structs, parse_struct_declaration(), is_pub);
        else if (match("enum"))
            add_declaration(module.enums, parse_enum_declaration(), is_pub);
        else if (match("attrdef"))
        {
            module.attribute_definitions.push_back(parse_attribute_definition());
            module.attribute_definitions.back()->is_pub = is_pub;
        }
        else if (match("using"))
            parse_module_using(module, start, is_pub);
        else if (at_word("static_assert") && peek_is('('))
            module.static_asserts.push_back(parse_top_level_static_assert(start, is_pub));
        else if (match("require"))
            module.requirements.push_back(parse_require());
        else if (match("typename"))
            add_declaration(module.aliases, parse_type_alias(), is_pub);
        else
            parse_typed_declaration(module, is_pub, is_extern, is_c_abi);
    }

    void parse_top_level(ModuleAST& module)
    {
        if (check('@'))
        {
            parse_file_attributes(module);
            return;
        }

        if (!check(TokenType_Identifier) && !check('('))
            fail_here("Unexpected " + describe(m_current) + " at module level");

        parse_declaration(module);
    }

    struct Qualifiers
    {
        bool is_const = false;
        bool is_volatile = false;
    };

    Qualifiers parse_qualifiers(void)
    {
        Qualifiers qualifiers;

        while (true)
        {
            if (match("const"))
                qualifiers.is_const = true;
            else if (match("volatile"))
                qualifiers.is_volatile = true;
            else
                return qualifiers;
        }
    }

    std::string parse_type_name(void)
    {
        expect(TokenType_Identifier, "Expected type name");
        std::string name(m_last.value);

        while (check('.') && peek_is(TokenType_Identifier))
        {
            advance();
            expect(TokenType_Identifier, "Expected type name after '.'");
            name += '.';
            name += m_last.value;
        }

        return name;
    }

    std::vector<std::unique_ptr<TypeNode>> parse_generic_argument_list(void)
    {
        std::vector<std::unique_ptr<TypeNode>> arguments;

        do
        {
            arguments.push_back(parse_generic_argument());
        } while (match(','));
        expect_close_angle("Expected '>' after generic arguments");
        return arguments;
    }

    std::unique_ptr<TypeNode> parse_function_type(std::unique_ptr<TypeNode> return_type)
    {
        auto function = std::make_unique<TypeNode>();
        start_from(*function, *return_type);
        function->is_function_type = true;

        if (!check(')'))
        {
            do
            {
                function->parameter_types.push_back(parse_type());
                match(TokenType_Identifier);
            } while (match(','));
        }

        expect(')', "Expected ')' after function type parameters");

        const bool returns_void = return_type->name == "void" && return_type->pointer_depth == 0 && !return_type->is_const &&
            return_type->generic_arguments.empty() && !return_type->is_function_type;

        if (!returns_void)
            function->return_type = std::move(return_type);

        return function;
    }

    int parse_literal_dimension(void)
    {
        match(TokenType_Number);
        std::string numeric;
        const bool is_size = classify_number_literal(m_last.value, numeric) == NumberType::I32 &&
            std::stoll(numeric, nullptr, 0) >= 0;

        if (!is_size)
            fail("Array size must be a non-negative integer", m_last);

        return (int)std::stoll(numeric, nullptr, 0);
    }

    void parse_array_dimension(TypeNode& type)
    {
        int dimension = INFERRED_DIMENSION;
        std::unique_ptr<ExpressionNode> expression;

        if (!match(']'))
        {
            if (check(TokenType_Number) && peek_is(']'))
                dimension = parse_literal_dimension();
            else
            {
                dimension = EXPRESSION_DIMENSION;
                expression = parse_ternary();
            }

            expect(']', "Expected ']'");
        }

        type.array_dimensions.push_back(dimension);
        type.dimension_expressions.push_back(std::move(expression));
    }

    std::unique_ptr<TypeNode> parse_type(bool allow_array_dimensions = true)
    {
        std::unique_ptr<TypeNode> type = std::make_unique<TypeNode>();
        mark(*type, m_current);

        const Qualifiers qualifiers = parse_qualifiers();
        type->is_const = qualifiers.is_const;
        type->is_volatile = qualifiers.is_volatile;

        if (check('('))
            fail_here("Function types are written with the return type first",
                "write e.g. 'void (i32, i32)' or 'i32 (i32 a, i32 b)'");

        type->name = parse_type_name();

        if (match('<'))
            type->generic_arguments = parse_generic_argument_list();

        while (match('*'))
        {
            const Qualifiers pointer_qualifiers = parse_qualifiers();
            type->pointer_depth++;
            type->pointer_const.push_back(pointer_qualifiers.is_const);
            type->pointer_volatile.push_back(pointer_qualifiers.is_volatile);
        }

        while (match('('))
            type = parse_function_type(std::move(type));

        while (allow_array_dimensions && match('['))
            parse_array_dimension(*type);

        return type;
    }

    std::unique_ptr<ExpressionNode> parse_expression(void)
    {
        const bool in_generic_argument = m_in_generic_argument;
        m_in_generic_argument = false;
        auto expression = parse_assignment();
        m_in_generic_argument = in_generic_argument;

        return expression;
    }

    std::unique_ptr<ExpressionNode> make_binary(
        std::unique_ptr<ExpressionNode> left,
        uint16_t operation,
        std::unique_ptr<ExpressionNode> right
    )
    {
        auto binary = std::make_unique<BinaryExpression>();
        start_from(*binary, *left);
        binary->left = std::move(left);
        binary->operation = operation;
        binary->right = std::move(right);
        finish(*binary);

        return binary;
    }

    std::unique_ptr<ExpressionNode> parse_assignment_tail(std::unique_ptr<ExpressionNode> target)
    {
        if (!match_assignment_operator())
            return target;

        const uint16_t operation = m_last.type;

        return make_binary(std::move(target), operation, parse_assignment());
    }

    std::unique_ptr<ExpressionNode> parse_assignment(void)
    {
        return parse_assignment_tail(parse_ternary());
    }

    std::unique_ptr<ExpressionNode> parse_ternary(void)
    {
        auto expression = parse_logical_or();

        if (!match('?'))
            return expression;

        auto ternary = std::make_unique<TernaryExpression>();
        start_from(*ternary, *expression);
        ternary->condition = std::move(expression);
        ternary->then_expression = parse_expression();
        expect(':', "Expected ':' in ternary expression");
        ternary->else_expression = parse_ternary();
        finish(*ternary);

        return ternary;
    }

    std::unique_ptr<ExpressionNode> parse_logical_or(void)
    {
        auto expression = parse_logical_and();

        while (match(TokenType_OrOr))
            expression = make_binary(std::move(expression), TokenType_OrOr, parse_logical_and());

        return expression;
    }

    std::unique_ptr<ExpressionNode> parse_logical_and(void)
    {
        auto expression = parse_comparison();

        while (match(TokenType_AndAnd))
            expression = make_binary(std::move(expression), TokenType_AndAnd, parse_comparison());

        return expression;
    }

    std::unique_ptr<ExpressionNode> parse_bitwise_or(void)
    {
        auto expression = parse_bitwise_xor();

        while (match('|'))
            expression = make_binary(std::move(expression), '|', parse_bitwise_xor());

        return expression;
    }

    std::unique_ptr<ExpressionNode> parse_bitwise_xor(void)
    {
        auto expression = parse_bitwise_and();

        while (match('^'))
            expression = make_binary(std::move(expression), '^', parse_bitwise_and());

        return expression;
    }

    std::unique_ptr<ExpressionNode> parse_bitwise_and(void)
    {
        auto expression = parse_shift();

        while (match('&'))
            expression = make_binary(std::move(expression), '&', parse_shift());

        return expression;
    }

    bool match_comparison_operator(void)
    {
        return match(TokenType_EqualEqual) || match(TokenType_NotEqual) || match('<') || match(TokenType_LessEqual) ||
            match('>') || match(TokenType_GreaterEqual) || match("is");
    }

    std::unique_ptr<ExpressionNode> parse_comparison(void)
    {
        auto expression = parse_bitwise_or();

        while (true)
        {
            const bool closes_generic_argument = m_in_generic_argument && (check('>') || check(TokenType_GreaterEqual));
            if (closes_generic_argument || !match_comparison_operator())
                return expression;

            const uint16_t operation = m_last.type == TokenType_Identifier ? TokenType_Is : m_last.type;
            expression = make_binary(std::move(expression), operation, parse_bitwise_or());
        }
    }

    std::unique_ptr<ExpressionNode> parse_shift(void)
    {
        auto expression = parse_additive();

        while (true)
        {
            const bool closes_generic_argument = m_in_generic_argument && check(TokenType_RightShift);
            if (closes_generic_argument || !(match(TokenType_LeftShift) || match(TokenType_RightShift)))
                return expression;

            const uint16_t operation = m_last.type;
            expression = make_binary(std::move(expression), operation, parse_additive());
        }
    }

    std::unique_ptr<ExpressionNode> parse_additive(void)
    {
        auto expression = parse_multiplicative();

        while (match('+') || match('-'))
        {
            const uint16_t operation = m_last.type;
            expression = make_binary(std::move(expression), operation, parse_multiplicative());
        }

        return expression;
    }

    std::unique_ptr<ExpressionNode> parse_multiplicative(void)
    {
        auto expression = parse_unary();

        while (match('*') || match('/') || match('%'))
        {
            const uint16_t operation = m_last.type;
            expression = make_binary(std::move(expression), operation, parse_unary());
        }

        return expression;
    }

    std::unique_ptr<ExpressionNode> parse_unary(void)
    {
        if (match(TokenType_PlusPlus) || match(TokenType_MinusMinus))
        {
            auto increment_decrement = std::make_unique<IncrementDecrementExpression>();
            mark(*increment_decrement, m_last);
            increment_decrement->is_increment = m_last.type == TokenType_PlusPlus;
            increment_decrement->is_prefix = true;
            increment_decrement->operand = parse_unary();
            finish(*increment_decrement);

            return increment_decrement;
        }

        if (match('-') || match('!') || match('&') || match('*') || match('~'))
        {
            auto unary = std::make_unique<UnaryExpression>();
            mark(*unary, m_last);
            unary->operation = m_last.value[0];
            unary->is_prefix = true;
            unary->operand = parse_unary();
            finish(*unary);

            return unary;
        }

        return parse_postfix();
    }

    std::unique_ptr<ExpressionNode> parse_postfix(void)
    {
        Token start = m_current;

        auto expression = parse_primary();
        if (expression && !expression->unit)
            mark(*expression, start);

        if (expression)
            finish(*expression);

        return parse_postfix_operators(std::move(expression));
    }

    std::unique_ptr<ExpressionNode> parse_array_access(std::unique_ptr<ExpressionNode> array)
    {
        auto access = std::make_unique<ArrayAccess>();
        start_from(*access, *array);
        access->array = std::move(array);
        access->index = parse_expression();
        expect(']', "Expected ']'");
        finish(*access);

        return access;
    }

    std::unique_ptr<ExpressionNode> parse_member_access(std::unique_ptr<ExpressionNode> object)
    {
        auto member = std::make_unique<MemberAccess>();
        start_from(*member, *object);
        member->object = std::move(object);
        expect(TokenType_Identifier, "Expected member name");
        member->member = m_last.value;
        try_parse_generic_arguments(member->generic_arguments);
        finish(*member);

        std::string path;
        const bool names_struct = !m_parsing_statement && check('{') && dotted_path(member->object.get(), path);
        if (!names_struct)
            return member;

        auto initializer = std::make_unique<StructInitializer>();
        start_from(*initializer, *member);
        initializer->type_name = path + "." + member->member;
        initializer->type_arguments = std::move(member->generic_arguments);
        advance();
        parse_struct_initializer_fields(*initializer);
        finish(*initializer);

        return initializer;
    }

    std::unique_ptr<ExpressionNode> parse_call(std::unique_ptr<ExpressionNode> callee)
    {
        auto call = std::make_unique<CallExpression>();
        start_from(*call, *callee);
        call->callee = std::move(callee);
        parse_call_arguments(call->arguments);
        finish(*call);

        return call;
    }

    std::unique_ptr<ExpressionNode> parse_postfix_increment(std::unique_ptr<ExpressionNode> operand)
    {
        auto increment_decrement = std::make_unique<IncrementDecrementExpression>();
        start_from(*increment_decrement, *operand);
        increment_decrement->is_increment = m_last.type == TokenType_PlusPlus;
        increment_decrement->is_prefix = false;
        increment_decrement->operand = std::move(operand);
        finish(*increment_decrement);

        return increment_decrement;
    }

    std::unique_ptr<ExpressionNode> parse_postfix_operators(std::unique_ptr<ExpressionNode> expression)
    {
        while (true)
        {
            if (match('['))
                expression = parse_array_access(std::move(expression));
            else if (match('.'))
                expression = parse_member_access(std::move(expression));
            else if (match('('))
                expression = parse_call(std::move(expression));
            else if (match(TokenType_PlusPlus) || match(TokenType_MinusMinus))
                expression = parse_postfix_increment(std::move(expression));
            else
                return expression;
        }
    }

    static bool dotted_path(const ExpressionNode* expression, std::string& out)
    {
        if (auto* id = dynamic_cast<const Identifier*>(expression))
        {
            if (!id->generic_arguments.empty())
                return false;

            out = id->name;

            return true;
        }

        if (auto* member = dynamic_cast<const MemberAccess*>(expression))
        {
            if (!member->generic_arguments.empty() || !dotted_path(member->object.get(), out))
                return false;

            out += "." + member->member;

            return true;
        }

        return false;
    }

    FieldInitializer parse_field_initializer(void)
    {
        FieldInitializer field_initializer;

        if (check(TokenType_Identifier) && peek_is(':'))
        {
            field_initializer.location = location_of(m_current);
            field_initializer.name = m_current.value;
            advance();
            advance();
        }

        field_initializer.value = parse_expression();

        return field_initializer;
    }

    void parse_struct_initializer_fields(StructInitializer& initializer)
    {
        while (!check('}'))
        {
            initializer.fields.push_back(parse_field_initializer());

            if (!match(','))
                break;
        }

        expect('}', "Expected '}'");
    }

    static NumberType classify_float_literal(std::string_view value, std::string& out_numeric_part)
    {
        const bool is_f32 = std::tolower((unsigned char)value.back()) == 'f';
        out_numeric_part = value.substr(0, is_f32 ? value.size() - 1 : value.size());

        return is_f32 ? NumberType::F32 : NumberType::F64;
    }

    static NumberType classify_integer_literal(std::string_view value, std::string& out_numeric_part)
    {
        bool is_unsigned = false;
        bool is_long = false;

        size_t length = value.size();
        for (; length > 0; length--)
        {
            const char suffix = std::tolower((unsigned char)value[length - 1]);
            if (suffix == 'u')
                is_unsigned = true;
            else if (suffix == 'l')
                is_long = true;
            else
                break;
        }

        out_numeric_part = value.substr(0, length);
        const int64_t int_value = (int64_t)std::stoull(out_numeric_part, nullptr, 0);

        if (is_long || int_value > INT32_MAX || int_value < INT32_MIN)
            return is_unsigned ? NumberType::U64 : NumberType::I64;

        return is_unsigned ? NumberType::U32 : NumberType::I32;
    }

    static NumberType classify_number_literal(std::string_view value, std::string& out_numeric_part)
    {
        const bool is_hexadecimal = value.size() >= 2 && value[0] == '0' && (value[1] == 'x' || value[1] == 'X');
        const bool is_floating_point = !is_hexadecimal && value.find_first_of(".eE") != std::string::npos;

        if (is_floating_point)
            return classify_float_literal(value, out_numeric_part);

        return classify_integer_literal(value, out_numeric_part);
    }

    std::unique_ptr<ExpressionNode> parse_number_literal(const Token& start)
    {
        auto number = std::make_unique<NumberLiteral>();
        mark(*number, start);
        number->value = m_last.value;
        number->type = classify_number_literal(m_last.value, number->numeric_part);

        return number;
    }

    std::string parse_adjacent_strings(void)
    {
        std::string text(m_last.value);

        while (match(TokenType_String))
            text += m_last.value;

        return text;
    }

    std::unique_ptr<ExpressionNode> parse_string_literal(const Token& start)
    {
        auto string = std::make_unique<::StringLiteral>();
        mark(*string, start);
        string->value = parse_adjacent_strings();

        return string;
    }

    std::unique_ptr<ExpressionNode> parse_char_literal(const Token& start)
    {
        auto character = std::make_unique<CharLiteral>();
        mark(*character, start);
        character->value = m_last.value;

        return character;
    }

    std::unique_ptr<ExpressionNode> parse_parenthesized(void)
    {
        auto expression = parse_expression();
        expect(')', "Expected ')'");
        expression->parenthesized = true;

        return expression;
    }

    std::unique_ptr<ExpressionNode> parse_struct_initializer(
        const Token& start,
        const std::string& type_name = {},
        std::vector<std::unique_ptr<TypeNode>> type_arguments = {}
    )
    {
        auto initializer = std::make_unique<StructInitializer>();
        mark(*initializer, start);
        initializer->type_name = type_name;
        initializer->type_arguments = std::move(type_arguments);
        parse_struct_initializer_fields(*initializer);

        return initializer;
    }

    std::unique_ptr<ExpressionNode> parse_sizeof(const Token& start)
    {
        auto sizeof_expression = std::make_unique<SizeofExpression>();
        mark(*sizeof_expression, start);
        auto operand = parse_typeof_operand(false);
        sizeof_expression->type = std::move(operand->type);
        sizeof_expression->operand = std::move(operand->operand);
        expect(')', "Expected ')' after sizeof operand");

        return sizeof_expression;
    }

    std::unique_ptr<ExpressionNode> parse_cast(const Token& start, std::unique_ptr<TypeNode> target_type)
    {
        auto cast = std::make_unique<CastExpression>();
        mark(*cast, start);
        cast->target_type = std::move(target_type);
        cast->operand = parse_unary();

        return cast;
    }

    std::unique_ptr<ExpressionNode> parse_new(const Token& start)
    {
        auto new_expression = std::make_unique<NewExpression>();
        mark(*new_expression, start);
        new_expression->type = parse_type(false);

        if (match('['))
        {
            new_expression->count = parse_expression();
            expect(']', "Expected ']' after 'new' array size");
        }

        return new_expression;
    }

    std::unique_ptr<ExpressionNode> parse_typeof(const Token& start)
    {
        const std::string_view name = start.value;
        auto typeof_expression = parse_typeof_operand(name == "typeinfo");
        mark(*typeof_expression, start);
        expect(')', "Expected ')' after " + std::string(name) + " operand");

        return typeof_expression;
    }

    std::unique_ptr<ExpressionNode> parse_keyword_expression(const Token& start)
    {
        const std::string_view name = start.value;

        if (name == "true" || name == "false")
        {
            auto bool_literal = std::make_unique<BoolLiteral>();
            mark(*bool_literal, start);
            bool_literal->value = name == "true";

            return bool_literal;
        }

        if (name == "null")
        {
            auto null_literal = std::make_unique<NullLiteral>();
            mark(*null_literal, start);

            return null_literal;
        }

        if (name == "sizeof" && match('('))
            return parse_sizeof(start);

        if (name == "new" && check(TokenType_Identifier))
            return parse_new(start);

        if ((name == "typeof" || name == "typeinfo") && match('('))
            return parse_typeof(start);

        return nullptr;
    }

    std::unique_ptr<ExpressionNode> parse_name(const Token& start)
    {
        std::vector<std::unique_ptr<TypeNode>> generic_arguments;
        try_parse_generic_arguments(generic_arguments);

        if (!m_parsing_statement && match('{'))
            return parse_struct_initializer(start, std::string(start.value), std::move(generic_arguments));

        auto identifier = std::make_unique<Identifier>();
        mark(*identifier, start);
        identifier->name = start.value;
        identifier->generic_arguments = std::move(generic_arguments);

        return identifier;
    }

    int nesting_change(void)
    {
        const bool opens = check('(') || check('{') || check('[');
        const bool closes = check(')') || check('}') || check(']');

        return opens - closes;
    }

    bool at_function_parameters(void)
    {
        const State start = save_state();

        for (int depth = 0; m_current.type != TokenType_EOF && (depth > 0 || !check(')')); advance())
            depth += nesting_change();

        const bool has_body = match(')') && check('{') && !m_parsing_statement;
        restore_state(start);

        return has_body;
    }

    bool at_function_body(void)
    {
        if (!check('{'))
            return false;

        const State start = save_state();
        bool may_be_generic = false;
        int depth = 0;
        advance();

        while (m_current.type != TokenType_EOF)
        {
            const bool ends_value = check('}') || check(';') || (check(',') && !may_be_generic);
            if (depth == 0 && ends_value)
                break;

            may_be_generic = may_be_generic || (depth == 0 && check('<'));
            depth += nesting_change();
            advance();
        }

        const bool has_statement = check(';');
        restore_state(start);

        return has_statement;
    }

    std::unique_ptr<ExpressionNode> parse_anonymous_function(const Token& start)
    {
        auto function = std::make_unique<AnonymousFunction>();
        mark(*function, start);
        mark(function->procedure, start);
        function->procedure.name = "anonymous function";

        if (start.type == '(')
            parse_parameters(function->procedure);

        const bool in_header = m_parsing_statement;
        m_parsing_statement = false;
        function->procedure.body = parse_block();
        m_parsing_statement = in_header;

        return function;
    }

    std::unique_ptr<ExpressionNode> parse_primary(void)
    {
        const Token start = m_current;

        if (match(TokenType_Number))
            return parse_number_literal(start);

        if (match(TokenType_String))
            return parse_string_literal(start);

        if (match(TokenType_Char))
            return parse_char_literal(start);

        if (match('('))
        {
            if (auto target_type = try_parse_cast_type())
                return parse_cast(start, std::move(target_type));

            if (at_function_parameters())
                return parse_anonymous_function(start);

            return parse_parenthesized();
        }

        if (at_function_body())
            return parse_anonymous_function(start);

        if (match('{'))
            return parse_struct_initializer(start);

        if (check('['))
            fail_here("Array literals are written with braces", "write e.g. '{ 1, 2, 3 }'");

        if (!match(TokenType_Identifier))
            fail_unexpected("Expected expression");

        if (auto expression = parse_keyword_expression(start))
            return expression;

        return parse_name(start);
    }

    std::unique_ptr<VariableDeclaration> parse_variable_declaration(std::unique_ptr<TypeNode> type)
    {
        auto variable = std::make_unique<VariableDeclaration>();
        variable->type = std::move(type);

        expect(TokenType_Identifier, "Expected variable name");
        mark(*variable, m_last);
        variable->name = m_last.value;

        if (match('='))
            variable->initializer = parse_expression();

        expect(';', "Expected ';' after variable declaration");

        return variable;
    }

    std::unique_ptr<StaticAssertStatement> parse_static_assert(const Token& line)
    {
        auto check = std::make_unique<StaticAssertStatement>();
        mark(*check, line);
        expect('(', "Expected '(' after static_assert");
        check->condition = parse_expression();

        if (match(','))
        {
            expect(TokenType_String, "Expected a message string in static_assert");
            check->message = parse_adjacent_strings();
        }

        expect(')', "Expected ')' after static_assert");
        finish(*check);

        return check;
    }

    std::unique_ptr<StatementNode> parse_statement(void)
    {
        auto statement = parse_statement_node();
        if (statement && statement->unit && statement->end_line <= statement->line &&
            !dynamic_cast<VariableDeclaration*>(statement.get()))
            finish(*statement);

        return statement;
    }

    bool at_word(const char* word)
    {
        return check(TokenType_Identifier) && m_current.value == word;
    }

    std::unique_ptr<ExpressionNode> parse_header_expression(void)
    {
        m_parsing_statement = true;
        auto expression = parse_expression();
        m_parsing_statement = false;

        return expression;
    }

    std::unique_ptr<StatementNode> parse_return_statement(const Token& start)
    {
        auto statement = std::make_unique<ReturnStatement>();
        mark(*statement, start);

        if (match(';'))
            return statement;

        statement->value = parse_expression();
        expect(';', "Expected ';'");

        return statement;
    }

    std::unique_ptr<BlockStatement> parse_else_branch(void)
    {
        if (!at_word("if"))
            return parse_block();

        auto block = std::make_unique<BlockStatement>();
        mark(*block, m_current);
        block->statements.push_back(parse_statement());

        return block;
    }

    std::unique_ptr<StatementNode> parse_if_statement(const Token& start)
    {
        auto statement = std::make_unique<IfStatement>();
        mark(*statement, start);
        statement->condition = parse_header_expression();
        statement->then_branch = parse_block();

        if (match("else"))
            statement->else_branch = parse_else_branch();

        return statement;
    }

    std::unique_ptr<StatementNode> parse_while_statement(const Token& start)
    {
        auto statement = std::make_unique<WhileStatement>();
        mark(*statement, start);
        statement->condition = parse_header_expression();
        statement->then_branch = parse_block();

        return statement;
    }

    std::unique_ptr<StatementNode> parse_do_while_statement(const Token& start)
    {
        auto statement = std::make_unique<DoWhileStatement>();
        mark(*statement, start);
        statement->then_branch = parse_block();

        if (!match("while"))
            fail_unexpected("Expected 'while' after 'do' block");

        statement->condition = parse_header_expression();
        expect(';', "Expected ';' after do-while condition");

        return statement;
    }

    std::unique_ptr<StatementNode> parse_free_statement(const Token& start)
    {
        auto statement = std::make_unique<FreeStatement>();
        mark(*statement, start);
        statement->value = parse_expression();
        expect(';', "Expected ';' after 'free'");

        return statement;
    }

    template <typename Statement>
    std::unique_ptr<StatementNode> parse_jump_statement(const Token& start)
    {
        auto statement = std::make_unique<Statement>();
        mark(*statement, start);
        expect(';', "Expected ';' after '" + std::string(start.value) + "'");

        return statement;
    }

    std::unique_ptr<StatementNode> parse_keyword_statement(const Token& start)
    {
        if (match("return"))
            return parse_return_statement(start);

        if (match("break"))
            return parse_jump_statement<BreakStatement>(start);

        if (match("continue"))
            return parse_jump_statement<ContinueStatement>(start);

        if (match("if"))
            return parse_if_statement(start);

        if (match("while"))
            return parse_while_statement(start);

        if (match("do"))
            return parse_do_while_statement(start);

        if (match("for"))
            return parse_for_statement(start);

        if (at_word("free") && !peek_is('=') && match("free"))
            return parse_free_statement(start);

        if (match("match"))
            return parse_match_statement(start);

        return nullptr;
    }

    std::unique_ptr<StatementNode> parse_expression_statement(const Token& start)
    {
        auto statement = std::make_unique<ExpressionStatement>();
        mark(*statement, start);
        statement->expression = parse_expression();
        expect(';', "Expected ';' after expression");

        return statement;
    }

    std::unique_ptr<StatementNode> parse_name_statement(const Token& start)
    {
        advance();
        auto identifier = std::make_unique<Identifier>();
        identifier->name = start.value;
        mark(*identifier, start);
        try_parse_generic_arguments(identifier->generic_arguments);
        finish(*identifier);

        auto expression = parse_assignment_tail(parse_postfix_operators(std::move(identifier)));

        auto statement = std::make_unique<ExpressionStatement>();
        mark(*statement, start);
        statement->expression = std::move(expression);
        expect(';', "Expected ';'");

        return statement;
    }

    std::unique_ptr<StatementNode> parse_statement_node(void)
    {
        const Token start = m_current;

        if (at_word("pub") && peek_next().value == "using")
            fail_here("'using' inside a block cannot be 'pub'", "remove 'pub', or move the line to the top of the file");

        if (at_using())
            fail("'using' goes at the top of the file or of a '{ }' block, before other statements", start);

        if (at_word("static_assert") && peek_is('('))
        {
            advance();
            auto check = parse_static_assert(start);
            expect(';', "Expected ';' after static_assert");

            return check;
        }

        if (auto statement = parse_keyword_statement(start))
            return statement;

        if (check('{'))
            return parse_block();

        if (auto type = try_parse_declaration_type(false))
            return parse_variable_declaration(std::move(type));

        if (check(TokenType_Identifier) && peek_is(':'))
            throw diag::Error("Variables are declared C-style with an explicit type", location_of(m_current), m_module_name)
                .with_label("'name: type' and 'name := value' are not supported")
                .with_help("write the type first, e.g. 'i32 " + std::string(m_current.value) + " = 0;'");

        if (check(TokenType_Identifier))
            return parse_name_statement(start);

        return parse_expression_statement(start);
    }

    std::unique_ptr<BlockStatement> parse_block(void)
    {
        Token block_line = m_current;
        expect('{', "Expected '{'");

        auto block = std::make_unique<BlockStatement>();
        mark(*block, block_line);
        parse_block_usings(*block);

        while (!check('}') && m_current.type != TokenType_EOF)
        {
            block->statements.push_back(parse_statement());
        }

        if (m_current.type == TokenType_EOF)
            throw diag::Error("Unexpected end of file: this '{' is never closed", location_of(block_line), m_module_name)
                .with_label("unclosed '{'")
                .with_help("add the missing '}'");

        expect('}', "Expected '}'");

        return block;
    }

    void parse_enum_payload(EnumValue& value)
    {
        while (!check(')'))
        {
            value.payload.push_back(parse_type());
            value.payload_names.emplace_back(match(TokenType_Identifier) ? m_last.value : "");

            if (!check(')'))
                expect(',', "Expected ',' or ')'");
        }

        expect(')', "Expected ')'");

        if (value.payload.empty())
            throw diag::Error("Enum value '" + value.name + "' has empty '()'", location_of(m_last), m_module_name)
                .with_help("leave the parentheses out: '" + value.name + "'");
    }

    EnumValue parse_enum_value(void)
    {
        expect(TokenType_Identifier, "Expected enum value name");
        EnumValue value;
        value.location = location_of(m_last);
        value.name = m_last.value;

        if (match('('))
            parse_enum_payload(value);

        if (match('='))
            value.expression = parse_expression();

        return value;
    }

    std::unique_ptr<EnumDeclaration> parse_enum_declaration(void)
    {
        auto enum_declaration = std::make_unique<EnumDeclaration>();

        expect(TokenType_Identifier, "Expected enum name");
        enum_declaration->name = m_last.value;
        mark(*enum_declaration, m_last);
        enum_declaration->generic_parameters =
            parse_generic_parameters(enum_declaration->generic_constraints, enum_declaration->generic_value_types);

        if (match(':'))
            enum_declaration->base_type = parse_type();

        enum_declaration->attributes = parse_attribute_list();

        expect('{', "Expected '{'");

        while (!check('}'))
        {
            enum_declaration->values.push_back(parse_enum_value());
            match(',');
        }

        expect('}', "Expected '}'");

        if (!enum_declaration->generic_parameters.empty() && !enum_declaration->is_tagged())
            fail("Generic enum '" + enum_declaration->name + "' must have a value that holds data", *enum_declaration);

        return enum_declaration;
    }

    void parse_for_initializer(ForStatement& statement)
    {
        if (match(';'))
            return;

        if (auto type = try_parse_declaration_type(false))
        {
            statement.initializer_declaration = parse_variable_declaration(std::move(type));
            return;
        }

        statement.initializer_expression = parse_header_expression();
        expect(';', "Expected ';' after for-init expression");
    }

    std::unique_ptr<StatementNode> parse_for_statement(const Token& start)
    {
        auto statement = std::make_unique<ForStatement>();
        mark(*statement, start);

        parse_for_initializer(*statement);

        if (!check(';'))
            statement->condition = parse_header_expression();

        expect(';', "Expected ';' after for-condition");

        if (!check('{'))
            statement->increment = parse_header_expression();

        statement->body = parse_block();

        return statement;
    }

    static CallExpression* as_pattern_call(ExpressionNode* value)
    {
        auto* call = dynamic_cast<CallExpression*>(value);
        return call && dynamic_cast<MemberAccess*>(call->callee.get()) ? call : nullptr;
    }

    void reject_shared_bindings(const MatchCase& match_case) const
    {
        if (match_case.values.size() <= 1)
            return;

        for (const auto& value : match_case.values)
            if (as_pattern_call(value.get()))
                fail("A case with several values cannot name what they hold; give it a case of its own", *value);
    }

    void take_case_bindings(MatchCase& match_case) const
    {
        CallExpression* call = as_pattern_call(match_case.values[0].get());
        if (!call)
            return;

        for (const auto& argument : call->arguments)
        {
            auto* id = dynamic_cast<Identifier*>(argument.get());
            if (!id || !id->generic_arguments.empty() || id->name.find('.') != std::string::npos)
                fail("A match pattern binds plain names, like 'Shape.Circle(radius)'", *argument);

            match_case.bindings.push_back(id->name);
        }

        match_case.has_bindings = true;
        match_case.values[0] = std::move(call->callee);
    }

    std::unique_ptr<MatchCase> parse_match_case(void)
    {
        auto match_case = std::make_unique<MatchCase>();

        if (match("else"))
            match_case->is_else = true;
        else
        {
            do
            {
                match_case->values.push_back(parse_header_expression());
            } while (match(','));

            reject_shared_bindings(*match_case);
            take_case_bindings(*match_case);
        }

        match_case->body = parse_block();

        return match_case;
    }

    std::unique_ptr<StatementNode> parse_match_statement(const Token& start)
    {
        auto match_statement = std::make_unique<MatchStatement>();
        mark(*match_statement, start);
        match_statement->value = parse_header_expression();

        expect('{', "Expected '{'");

        while (!check('}'))
        {
            match_statement->cases.push_back(parse_match_case());
            match(',');
        }

        expect('}', "Expected '}'");

        return match_statement;
    }

    std::unique_ptr<StructField> parse_struct_field(void)
    {
        auto field = std::make_unique<StructField>();
        field->type = parse_type();

        expect(TokenType_Identifier, "Expected field name after field type");
        field->location = location_of(m_last);
        field->name = m_last.value;
        field->attributes = parse_attribute_list();

        if (match('='))
            field->default_value = parse_expression();

        if (check(','))
            throw diag::Error("Struct fields end with ';', not ','", location_of(m_current), m_module_name)
                .with_help("replace this ',' with ';'");

        expect(';', "Expected ';' after struct field");

        return field;
    }

    std::unique_ptr<StructDeclaration> parse_struct_declaration(void)
    {
        auto struct_declaration = std::make_unique<StructDeclaration>();

        expect(TokenType_Identifier, "Expected struct name");
        struct_declaration->name = m_last.value;
        mark(*struct_declaration, m_last);
        struct_declaration->generic_parameters =
            parse_generic_parameters(struct_declaration->generic_constraints, struct_declaration->generic_value_types);

        struct_declaration->attributes = parse_attribute_list();

        expect('{', "Expected '{'");

        while (!check('}'))
            struct_declaration->fields.push_back(parse_struct_field());

        expect('}', "Expected '}'");

        return struct_declaration;
    }

    bool match_ellipsis(void)
    {
        if (!check('.') || !peek_is('.'))
            return false;

        advance();
        advance();

        return true;
    }

    void parse_c_variadic(bool is_extern)
    {
        if (!is_extern)
            throw diag::Error("C-style '...' is only allowed on extern procs", location_of(m_last), m_module_name)
                .with_help("use a typed variadic parameter instead, like '..any args'");

        expect(')', "Expected ')' after '...'");
    }

    Parameter parse_parameter(bool is_variadic, bool follows_default)
    {
        Parameter parameter;
        parameter.is_variadic = is_variadic;
        parameter.type = parse_type();
        expect(TokenType_Identifier, "Expected parameter name after parameter type");
        parameter.location = location_of(m_last);
        parameter.name = m_last.value;

        if (is_variadic)
        {
            if (!check(')'))
                fail("Variadic parameter '" + parameter.name + "' must be the last parameter", parameter.location);
        }
        else if (match('='))
            parameter.default_value = parse_expression();
        else if (follows_default)
            throw diag::Error("Required parameter '" + parameter.name + "' cannot follow a parameter with a default value",
                parameter.location, m_module_name)
                .with_help("give '" + parameter.name + "' a default value or move it before the defaulted ones");

        return parameter;
    }

    void parse_parameters(ProcedureDeclaration& procedure)
    {
        bool has_default = false;

        while (!match(')'))
        {
            const bool is_variadic = match_ellipsis();
            if (is_variadic && match('.'))
            {
                parse_c_variadic(procedure.is_extern);
                procedure.is_variadic_call = true;

                return;
            }

            procedure.parameters.push_back(parse_parameter(is_variadic, has_default));
            has_default = has_default || procedure.parameters.back().default_value;

            if (!check(')'))
                expect(',', "Expected ',' or ')' after parameter");
        }
    }

    std::unique_ptr<ProcedureDeclaration> parse_procedure_declaration(bool is_extern, std::unique_ptr<TypeNode> return_type)
    {
        expect(TokenType_Identifier, "Expected proc name");
        auto procedure = std::make_unique<ProcedureDeclaration>();
        procedure->name = m_last.value;
        procedure->return_type = std::move(return_type);
        mark(*procedure, m_last);
        procedure->is_extern = is_extern;
        procedure->generic_parameters = parse_generic_parameters(procedure->generic_constraints, procedure->generic_value_types);
        if (is_extern && !procedure->generic_parameters.empty())
            fail("Extern proc '" + procedure->name + "' cannot be generic", *procedure);

        expect('(', "Expected '(' after proc name");
        parse_parameters(*procedure);

        if (check(TokenType_Arrow))
            throw diag::Error("The return type of '" + procedure->name + "' goes before its name", location_of(m_current),
                m_module_name)
                .with_help("write it C-style, e.g. 'i32 " + procedure->name + "(...)'");

        procedure->attributes = parse_attribute_list();

        if (is_extern)
            expect(';', "Expected ';' after extern proc declaration");
        else
            procedure->body = parse_block();

        return procedure;
    }

private:
    struct State
    {
        Lexer::State lexer;
        Token current, last, next, previous;
        bool has_next;
    };

    uint32_t current_line() const { return (uint32_t)m_current.line; }

    SourceLocation location_of(const Token& token) const
    {
        SourceLocation location;
        location.unit = &m_module_name;
        location.line = (uint32_t)token.line;
        location.column = (uint32_t)token.column + 1;
        location.end_line = location.line;
        location.end_column = location.column + (uint32_t)std::max(1, token.length);

        return location;
    }

    SourceLocation after(const Token& token) const
    {
        SourceLocation location = location_of(token);
        location.column = location.end_column;
        location.end_column = location.column + 1;

        return location;
    }

    void mark(SourceLocation& node, const Token& token) const
    {
        node = location_of(token);
    }

    void start_from(SourceLocation& node, const SourceLocation& from) const
    {
        node = from;
        if (!node.unit)
            node.unit = &m_module_name;
    }

    void finish(SourceLocation& node) const
    {
        if (m_previous.line <= 0)
            return;

        SourceLocation end = location_of(m_previous);
        if (end.line < node.line || (end.line == node.line && end.end_column <= node.column))
            return;

        node.end_line = end.end_line;
        node.end_column = end.end_column;
    }

    static std::string describe(const Token& token)
    {
        switch (token.type)
        {
        case TokenType_EOF: return "end of file";
        case TokenType_String: return "string \"" + std::string(token.value) + "\"";
        case TokenType_Char: return "character '" + std::string(token.value) + "'";
        case TokenType_Number: return "number '" + std::string(token.value) + "'";
        default: return "'" + std::string(token.value) + "'";
        }
    }

    [[noreturn]] void fail(const std::string& message, const SourceLocation& location) const
    {
        throw diag::Error(message, location, m_module_name);
    }

    [[noreturn]] void fail(const std::string& message, const Token& token) const
    {
        throw diag::Error(message, location_of(token), m_module_name);
    }

    [[noreturn]] void fail_here(const std::string& message, const std::string& help = {}) const
    {
        throw diag::Error(message, location_of(m_current), m_module_name).with_help(help);
    }

    [[noreturn]] void fail_unexpected(const std::string& message) const
    {
        bool gap = m_previous.line > 0 && (m_current.type == TokenType_EOF || m_current.line > m_previous.line);
        if (gap)
            throw diag::Error(message, after(m_previous), m_module_name).with_label("expected here");

        throw diag::Error(message, location_of(m_current), m_module_name).with_label("found " + describe(m_current));
    }

    static bool is_reserved_word(std::string_view word)
    {
        static const std::unordered_set<std::string_view> words = {
            "return", "break", "continue", "if", "else", "while", "do", "for", "match", "is", "static_assert",
            "new", "sizeof", "typeof", "typeinfo", "true", "false", "null", "using", "struct",
            "enum", "pub", "extern", "typename", "attrdef", "require"
        };

        return words.count(word) > 0;
    }

    std::unique_ptr<TypeNode> try_parse_declaration_type(bool top_level)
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

    GenericConstraint parse_generic_constraint(bool is_value)
    {
        GenericConstraint constraint;

        if (!match(':'))
            return constraint;

        if (is_value)
            fail("A value parameter cannot have a constraint", m_last);

        do
        {
            constraint.push_back(parse_type());
        } while (match('|'));
        return constraint;
    }

    std::vector<std::string> parse_generic_parameters(
        std::vector<GenericConstraint>& out_constraints,
        std::vector<std::unique_ptr<TypeNode>>& out_value_types
    )
    {
        std::vector<std::string> parameters;

        if (!match('<'))
            return parameters;

        do
        {
            std::unique_ptr<TypeNode> value_type;

            if (check(TokenType_Identifier) && (peek_is(TokenType_Identifier) || peek_is('.')))
                value_type = parse_type(false);

            expect(TokenType_Identifier, value_type ? "Expected a name for the value parameter" : "Expected type parameter name");

            if (std::find(parameters.begin(), parameters.end(), m_last.value) != parameters.end())
                fail("Duplicate generic parameter '" + std::string(m_last.value) + "'", m_last);

            parameters.emplace_back(m_last.value);

            if (!value_type)
                m_type_parameters.insert(parameters.back());

            out_constraints.push_back(parse_generic_constraint(value_type != nullptr));
            out_value_types.push_back(std::move(value_type));
        } while (match(','));

        expect_close_angle("Expected '>' after generic parameters");
        return parameters;
    }

    bool at_generic_argument_end(void)
    {
        return check(',') || check('>') || check(TokenType_RightShift) || check(TokenType_GreaterEqual);
    }

    static bool is_plain_name(const TypeNode& type)
    {
        return !type.is_const && !type.is_volatile && !type.is_function_type && type.pointer_depth == 0 &&
            type.generic_arguments.empty() && type.array_dimensions.empty();
    }

    void parse_name_as_value(TypeNode& type, const State& start)
    {
        const State end = save_state();
        restore_state(start);

        try
        {
            type.value = parse_generic_value();
        }
        catch (const std::runtime_error&) {}

        if (m_current.offset != end.current.offset)
            type.value = nullptr;

        restore_state(end);
    }

    std::unique_ptr<TypeNode> try_parse_generic_type_argument(void)
    {
        if (!check(TokenType_Identifier) || is_reserved_word(m_current.value))
            return nullptr;

        const State start = save_state();

        try
        {
            auto type = parse_type();

            if (at_generic_argument_end())
            {
                if (is_plain_name(*type))
                    parse_name_as_value(*type, start);

                return type;
            }
        }
        catch (const std::runtime_error&) {}

        restore_state(start);

        return nullptr;
    }

    std::unique_ptr<TypeNode> parse_generic_argument(void)
    {
        if (auto type = try_parse_generic_type_argument())
            return type;

        auto argument = std::make_unique<TypeNode>();
        mark(*argument, m_current);
        argument->value = parse_generic_value();

        if (!at_generic_argument_end())
            fail_here("Expected ',' or '>' after a generic argument",
                "put a value argument that uses '>' or '>>' in parentheses");

        return argument;
    }

    std::unique_ptr<ExpressionNode> parse_generic_value(void)
    {
        const bool in_generic_argument = m_in_generic_argument;
        m_in_generic_argument = true;
        std::unique_ptr<ExpressionNode> value;

        try
        {
            value = parse_ternary();
        }
        catch (...)
        {
            m_in_generic_argument = in_generic_argument;
            throw;
        }

        m_in_generic_argument = in_generic_argument;

        return value;
    }

    void expect_close_angle(std::string_view message)
    {
        if (match('>'))
            return;

        if (check(TokenType_RightShift) || check(TokenType_GreaterEqual))
        {
            Token rest = m_current;
            rest.column += 1;
            rest.length = 1;
            rest.offset += 1;
            m_last = m_current;
            m_last.type = (TokenType)'>';
            m_last.value = ">";
            m_last.length = 1;
            m_previous = m_last;
            rest.type = m_current.type == TokenType_RightShift ? (TokenType)'>' : (TokenType)'=';
            rest.value = m_current.type == TokenType_RightShift ? ">" : "=";
            m_current = rest;

            return;
        }

        expect('>', message);
    }

    bool can_start_generic_arguments(void)
    {
        return check('<') && (peek_is(TokenType_Identifier) || peek_is(TokenType_Number) || peek_is(TokenType_Char) ||
            peek_is('(') || peek_is('-'));
    }

    bool at_certain_cast(void)
    {
        const State start = save_state();

        advance();
        const auto type = try_parse_cast_type();
        const bool is_cast = type && (cannot_be_value(*type) || !check('('));
        restore_state(start);

        return is_cast;
    }

    bool can_follow_generic_arguments(void)
    {
        if (check('('))
            return !at_certain_cast();

        return check(')') || check(',') || check(';') || check('.') || (check('{') && !m_parsing_statement);
    }

    bool try_parse_generic_arguments(std::vector<std::unique_ptr<TypeNode>>& out)
    {
        if (!can_start_generic_arguments())
            return false;

        const State state = save_state();

        try
        {
            advance();
            auto arguments = parse_generic_argument_list();

            if (can_follow_generic_arguments())
            {
                out = std::move(arguments);
                return true;
            }
        }
        catch (const std::runtime_error&) {}

        restore_state(state);

        return false;
    }

    static bool is_builtin_type(std::string_view name)
    {
        static const std::unordered_set<std::string_view> builtins = {
            "void", "bool", "char", "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64", "usize", "ssize", "f32", "f64",
            "any", "typeid"
        };

        return builtins.count(name) > 0;
    }

    static bool is_certainly_type(const TypeNode& type)
    {
        return type.pointer_depth > 0 || type.is_const || !type.generic_arguments.empty() || is_builtin_type(type.name);
    }

    static bool can_only_be_type(const TypeNode& type)
    {
        if (type.is_function_type)
            return !type.return_type || is_certainly_type(*type.return_type);

        return type.pointer_depth > 0 || type.is_const || !type.generic_arguments.empty();
    }

    bool mentions_known_type(const TypeNode& type) const
    {
        if (!type.is_function_type)
            return type.is_const || type.is_volatile || is_builtin_type(type.name) || m_type_parameters.count(type.name) > 0;

        if (!type.return_type || mentions_known_type(*type.return_type))
            return true;

        return std::any_of(type.parameter_types.begin(), type.parameter_types.end(), [&](const auto& parameter)
        {
            return mentions_known_type(*parameter);
        });
    }

    bool cannot_be_value(const TypeNode& type) const
    {
        const bool is_pointer = !type.is_function_type && type.pointer_depth > 0;

        return is_pointer || mentions_known_type(type);
    }

    bool at_cast_operand(const TypeNode& type)
    {
        if (check(TokenType_Identifier))
            return !at_word("is");

        if (check('{'))
            return !m_parsing_statement;

        if (check(TokenType_Number) || check(TokenType_String) || check(TokenType_Char) || check('!') || check('~'))
            return true;

        if (check('('))
            return cannot_be_value(type) || !type.is_function_type;

        const bool at_prefix_operator = check('-') || check('&') || check('*') || check(TokenType_PlusPlus) ||
            check(TokenType_MinusMinus);

        return at_prefix_operator && cannot_be_value(type);
    }

    enum class TypeShape
    {
        Matches,
        Differs,
        Unknown
    };

    TypeShape skip_parameter_types(void)
    {
        if (match(')'))
            return TypeShape::Matches;

        do
        {
            const TypeShape shape = skip_type();
            if (shape != TypeShape::Matches)
                return shape;

            match(TokenType_Identifier);
        } while (match(','));

        return match(')') ? TypeShape::Matches : TypeShape::Differs;
    }

    TypeShape skip_type(void)
    {
        parse_qualifiers();

        do
        {
            if (!match(TokenType_Identifier))
                return TypeShape::Differs;
        } while (match('.'));

        if (check('<'))
            return TypeShape::Unknown;

        while (match('*'))
            parse_qualifiers();

        while (match('('))
        {
            const TypeShape shape = skip_parameter_types();
            if (shape != TypeShape::Matches)
                return shape;
        }

        return check('[') ? TypeShape::Unknown : TypeShape::Matches;
    }

    bool may_hold_type(void)
    {
        const State start = save_state();

        const TypeShape shape = skip_type();
        const bool is_closed = check(')');
        restore_state(start);

        return shape == TypeShape::Unknown || (shape == TypeShape::Matches && is_closed);
    }

    std::unique_ptr<TypeNode> try_parse_cast_type(void)
    {
        if (!check(TokenType_Identifier) || is_reserved_word(m_current.value) || !may_hold_type())
            return nullptr;

        const State start = save_state();

        auto type = try_parse_operand_type(false);
        if (type && match(')') && at_cast_operand(*type))
            return type;

        restore_state(start);

        return nullptr;
    }

    std::unique_ptr<TypeNode> try_parse_operand_type(bool allow_array_dimensions = true)
    {
        try
        {
            auto type = parse_type(allow_array_dimensions);

            if (check(')'))
                return type;
        }
        catch (const std::runtime_error&) {}

        return nullptr;
    }

    std::unique_ptr<ExpressionNode> try_parse_operand_expression(void)
    {
        try
        {
            auto operand = parse_expression();

            if (check(')'))
                return operand;
        }
        catch (const std::runtime_error&) {}

        return nullptr;
    }

    std::unique_ptr<TypeofExpression> parse_typeof_operand(bool info)
    {
        std::unique_ptr<TypeofExpression> typeof_expression =
            info ? std::make_unique<TypeinfoExpression>() : std::make_unique<TypeofExpression>();

        const State start = save_state();

        typeof_expression->type = try_parse_operand_type();
        if (!typeof_expression->type)
        {
            restore_state(start);
            typeof_expression->operand = parse_expression();

            return typeof_expression;
        }

        if (can_only_be_type(*typeof_expression->type))
            return typeof_expression;

        const State after_type = save_state();
        restore_state(start);

        typeof_expression->operand = try_parse_operand_expression();
        if (!typeof_expression->operand)
            restore_state(after_type);

        return typeof_expression;
    }

    std::unique_ptr<ExpressionNode> parse_call_argument(void)
    {
        const Token start = m_current;

        if (!match_ellipsis())
            return parse_expression();

        auto spread = std::make_unique<SpreadExpression>();
        mark(*spread, start);
        spread->operand = parse_expression();
        finish(*spread);

        return spread;
    }

    void parse_call_arguments(std::vector<std::unique_ptr<ExpressionNode>>& arguments)
    {
        const bool in_header = m_parsing_statement;
        m_parsing_statement = false;

        if (!check(')'))
        {
            do
            {
                arguments.push_back(parse_call_argument());
            } while (match(','));
        }

        m_parsing_statement = in_header;
        expect(')', "Expected ')'");
    }

    State save_state(void) const { return {m_lexer.save_state(), m_current, m_last, m_next, m_previous, m_has_next}; }

    void restore_state(const State& state)
    {
        m_lexer.restore_state(state.lexer);
        m_current = state.current;
        m_last = state.last;
        m_next = state.next;
        m_previous = state.previous;
        m_has_next = state.has_next;
    }

    void advance(void)
    {
        if (m_current.type != TokenType_EOF || m_current.line > 0)
            m_previous = m_current;

        if (m_has_next)
        {
            m_current = m_next;
            m_has_next = false;
        }
        else
            m_current = m_lexer.next();

        record_path();
    }

    void record_path(void)
    {
        if (m_current.type == '.')
            return;

        const bool continues_path = m_previous.type == '.' && !m_path.empty();
        if (!continues_path)
            m_path.clear();

        if (m_current.type != TokenType_Identifier)
            return;

        if (continues_path)
            m_path += '.';

        m_path += m_current.value;

        if (continues_path)
            m_paths.insert(m_path);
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

    bool match_assignment_operator(void)
    {
        return match('=') || match(TokenType_PlusEqual) || match(TokenType_MinusEqual) || match(TokenType_StarEqual) ||
            match(TokenType_SlashEqual) || match(TokenType_PercentEqual) || match(TokenType_AndEqual) ||
            match(TokenType_OrEqual) || match(TokenType_XorEqual) || match(TokenType_LeftShiftEqual) ||
            match(TokenType_RightShiftEqual);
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

    void expect(int type, std::string_view message)
    {
        if (!match(type))
            fail_unexpected(std::string(message));
    }

    const std::string &m_module_name;
    Lexer &m_lexer;
    Token m_current;
    Token m_last;
    Token m_next;
    Token m_previous{TokenType_EOF, "", 0};
    std::string m_path;
    std::set<std::string> m_paths;
    std::set<std::string> m_type_parameters;
    bool m_has_next = false;
    bool m_parsing_statement = false;
    bool m_in_generic_argument = false;
    ModuleScope* m_module_scope = nullptr;

};