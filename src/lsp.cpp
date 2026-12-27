namespace lsp
{
namespace fs = std::filesystem;

constexpr const char* HEX_DIGITS = "0123456789ABCDEF";
constexpr size_t DRIVE_COLON_LIMIT = 12;
constexpr int FIRST_NAMED_TOKEN = 256;
constexpr int MAX_EXPRESSION_DEPTH = 6;
constexpr int MAX_ALIAS_DEPTH = 8;
constexpr int MAX_PARSE_ATTEMPTS = 12;
constexpr size_t MAX_HOVER_DECLARATIONS = 4;
constexpr size_t MAX_WORKSPACE_SYMBOLS = 500;
constexpr size_t INPUT_BUFFER_SIZE = 65536;
constexpr int DEBOUNCE_MILLISECONDS = 300;

constexpr int ERROR_PARSE = -32700;
constexpr int ERROR_METHOD_NOT_FOUND = -32601;
constexpr int ERROR_INTERNAL = -32603;
constexpr int ERROR_REQUEST_FAILED = -32803;
constexpr int LOG_MESSAGE_TYPE = 4;
constexpr int DIAGNOSTIC_SEVERITY_ERROR = 1;
constexpr int INLAY_HINT_PARAMETER = 2;
constexpr int HIGHLIGHT_READ = 2;
constexpr int HIGHLIGHT_WRITE = 3;

constexpr int RANK_HIDDEN = 1;
constexpr int RANK_VISIBLE = 2;
constexpr int RANK_OWN = 3;

enum CompletionKind
{
    CompletionKind_Text = 1,
    CompletionKind_Function = 3,
    CompletionKind_Field = 5,
    CompletionKind_Variable = 6,
    CompletionKind_Module = 9,
    CompletionKind_Enum = 13,
    CompletionKind_Keyword = 14,
    CompletionKind_EnumMember = 20,
    CompletionKind_Constant = 21,
    CompletionKind_Struct = 22,
    CompletionKind_TypeParameter = 25
};

enum SymbolKind
{
    SymbolKind_Property = 7,
    SymbolKind_Field = 8,
    SymbolKind_Enum = 10,
    SymbolKind_Function = 12,
    SymbolKind_Variable = 13,
    SymbolKind_EnumMember = 22,
    SymbolKind_Struct = 23,
    SymbolKind_TypeParameter = 26
};

template <typename Range, typename Text>
std::string join(const Range& items, const std::string& separator, Text text_of)
{
    std::string text;
    bool is_first = true;

    for (const auto& item : items)
    {
        text += is_first ? "" : separator;
        text += text_of(item);
        is_first = false;
    }

    return text;
}

inline bool is_identifier_char(char character) { return std::isalnum((unsigned char)character) || character == '_'; }

inline int utf8_length(unsigned char lead)
{
    if ((lead >> 5) == 0x6)
        return 2;

    if ((lead >> 4) == 0xE)
        return 3;

    if ((lead >> 3) == 0x1E)
        return 4;

    return 1;
}

inline int utf16_length(int utf8_byte_count)
{
    return utf8_byte_count == 4 ? 2 : 1;
}

inline int byte_to_utf16(const std::string& line, int byte_column)
{
    const int end = std::min(byte_column, (int)line.size());
    int units = 0;

    for (int i = 0; i < end;)
    {
        const int length = utf8_length(line[i]);
        units += utf16_length(length);
        i += length;
    }

    return units;
}

inline int utf16_to_byte(const std::string& line, int units)
{
    int byte_column = 0;

    int seen = 0;
    while (byte_column < (int)line.size() && seen < units)
    {
        const int length = utf8_length(line[byte_column]);
        seen += utf16_length(length);
        byte_column += length;
    }

    return std::min(byte_column, (int)line.size());
}

inline std::string uri_to_path(const std::string& uri)
{
    std::string text = uri;
    if (text.rfind("file://", 0) == 0)
        text = text.substr(7);

    std::string out;

    for (size_t i = 0; i < text.size(); i++)
    {
        if (text[i] == '%' && i + 2 < text.size())
        {
            out += (char)std::stoi(text.substr(i + 1, 2), nullptr, 16);
            i += 2;
        }
        else
            out += text[i];
    }
#ifdef _WIN32

    if (out.size() > 2 && out[0] == '/' && out[2] == ':')
        out = out.substr(1);
#endif

    return fs::path(out).lexically_normal().string();
}

inline std::string path_to_uri(const std::string& path)
{
    std::string text = fs::path(path).generic_string();
    std::string out = "file://";
#ifdef _WIN32

    out += "/";
#endif

    for (unsigned char character : text)
    {
        const bool is_drive_colon = character == ':' && out.size() < DRIVE_COLON_LIMIT;
        if (std::isalnum(character) || std::strchr("/-_.~", character) || is_drive_colon)
            out += (char)character;
        else
        {
            out += '%';
            out += HEX_DIGITS[character >> 4];
            out += HEX_DIGITS[character & 15];
        }
    }

    return out;
}

inline std::string token_text(const Token& token)
{
    if (token.type == TokenType_EOF)
        return "";

    if (token.type < FIRST_NAMED_TOKEN)
        return std::string(1, (char)token.type);

    return std::string(token.value);
}

inline std::string operator_to_string(uint16_t token_type)
{
    static const std::unordered_map<uint16_t, std::string> names = {
        {TokenType_Arrow, "->"}, {TokenType_EqualEqual, "=="}, {TokenType_NotEqual, "!="},
        {TokenType_LessEqual, "<="}, {TokenType_GreaterEqual, ">="}, {TokenType_LeftShift, "<<"},
        {TokenType_RightShift, ">>"}, {TokenType_PlusEqual, "+="}, {TokenType_MinusEqual, "-="},
        {TokenType_StarEqual, "*="}, {TokenType_SlashEqual, "/="}, {TokenType_PercentEqual, "%="},
        {TokenType_AndEqual, "&="}, {TokenType_OrEqual, "|="}, {TokenType_XorEqual, "^="},
        {TokenType_LeftShiftEqual, "<<="}, {TokenType_RightShiftEqual, ">>="}, {TokenType_AndAnd, "&&"},
        {TokenType_OrOr, "||"}, {TokenType_PlusPlus, "++"}, {TokenType_MinusMinus, "--"}, {TokenType_Is, "is"}
    };

    if (token_type < FIRST_NAMED_TOKEN)
        return std::string(1, (char)token_type);

    auto found = names.find(token_type);

    return found == names.end() ? "?" : found->second;
}

inline std::string type_to_string(const TypeNode* type);

inline std::string payload_to_string(const EnumValue& value)
{
    if (value.payload.empty())
        return "";

    std::string text;

    for (size_t i = 0; i < value.payload.size(); i++)
    {
        text += (i ? ", " : "") + type_to_string(value.payload[i].get());

        if (!value.payload_names[i].empty())
            text += " " + value.payload_names[i];
    }

    return "(" + text + ")";
}

inline std::string expression_to_string(const ExpressionNode* expression, int depth);

inline std::string dimension_text(const TypeNode* type, size_t i)
{
    int dimension = type->array_dimensions[i];
    if (dimension == EXPRESSION_DIMENSION && i < type->dimension_expressions.size() && type->dimension_expressions[i])
        return "[" + expression_to_string(type->dimension_expressions[i].get(), 0) + "]";

    return dimension < 0 ? "[]" : "[" + std::to_string(dimension) + "]";
}

inline std::string types_to_string(const std::vector<std::unique_ptr<TypeNode>>& types)
{
    return join(types, ", ", [](const auto& type) { return type_to_string(type.get()); });
}

inline std::string type_arguments_to_string(const std::vector<std::unique_ptr<TypeNode>>& arguments)
{
    return arguments.empty() ? "" : "<" + types_to_string(arguments) + ">";
}

inline std::string dimensions_to_string(const TypeNode* type)
{
    std::string text;

    for (size_t i = 0; i < type->array_dimensions.size(); i++)
        text += dimension_text(type, i);

    return text;
}

inline std::string pointers_to_string(const TypeNode* type)
{
    std::string text;

    for (size_t i = 0; i < (size_t)type->pointer_depth; i++)
    {
        text += "*";

        if (i < type->pointer_const.size() && type->pointer_const[i])
            text += " const";

        if (i < type->pointer_volatile.size() && type->pointer_volatile[i])
            text += " volatile";
    }

    return text;
}

inline std::string type_to_string(const TypeNode* type)
{
    if (!type)
        return "void";

    if (!type->is_function_type && type->name.empty() && type->value)
        return expression_to_string(type->value.get(), 0);

    std::string text;

    if (type->is_const)
        text += "const ";

    if (type->is_volatile)
        text += "volatile ";

    if (type->is_function_type)
        return text + type_to_string(type->return_type.get()) + " (" + types_to_string(type->parameter_types) + ")" +
            dimensions_to_string(type);

    return text + type->name + type_arguments_to_string(type->generic_arguments) + pointers_to_string(type) +
        dimensions_to_string(type);
}

inline std::string string_literal_to_string(const std::string& value)
{
    std::string text = "\"";

    for (char character : value)
    {
        switch (character)
        {
            case '\n': text += "\\n"; break;
            case '\t': text += "\\t"; break;
            case '"': text += "\\\""; break;
            case '\\': text += "\\\\"; break;
            default: text += character; break;
        }
    }

    return text + "\"";
}

inline std::string char_literal_to_string(const std::string& value)
{
    if (value == "\n")
        return "'\\n'";

    if (value == "\t")
        return "'\\t'";

    if (value == std::string(1, '\0'))
        return "'\\0'";

    return "'" + value + "'";
}

inline std::string literal_to_string(const ExpressionNode* expression)
{
    if (auto* string = dynamic_cast<const ::StringLiteral*>(expression))
        return string_literal_to_string(string->value);

    if (auto* character = dynamic_cast<const CharLiteral*>(expression))
        return char_literal_to_string(character->value);

    if (auto* boolean = dynamic_cast<const BoolLiteral*>(expression))
        return boolean->value ? "true" : "false";

    if (dynamic_cast<const NullLiteral*>(expression))
        return "null";

    return "";
}

inline std::string affix_to_string(const std::string& symbol, bool is_prefix, const std::string& operand)
{
    return is_prefix ? symbol + operand : operand + symbol;
}

inline std::string operand_to_string(const TypeNode* type, const ExpressionNode* operand, int depth)
{
    return "(" + (type ? type_to_string(type) : expression_to_string(operand, depth)) + ")";
}

inline std::string struct_initializer_to_string(const StructInitializer* initializer, int depth)
{
    const std::string fields = join(initializer->fields, ", ", [&](const FieldInitializer& field)
    {
        const std::string label = field.name.empty() ? "" : field.name + ": ";
        return label + expression_to_string(field.value.get(), depth);
    });

    return initializer->type_name + type_arguments_to_string(initializer->type_arguments) + "{" + fields + "}";
}

inline std::string operation_to_string(const ExpressionNode* expression, int depth)
{
    auto text_of = [&](const std::unique_ptr<ExpressionNode>& nested) { return expression_to_string(nested.get(), depth); };

    if (auto* unary = dynamic_cast<const UnaryExpression*>(expression))
        return affix_to_string(std::string(1, unary->operation), unary->is_prefix, text_of(unary->operand));

    if (auto* increment = dynamic_cast<const IncrementDecrementExpression*>(expression))
        return affix_to_string(increment->is_increment ? "++" : "--", increment->is_prefix, text_of(increment->operand));

    if (auto* binary = dynamic_cast<const BinaryExpression*>(expression))
        return text_of(binary->left) + " " + operator_to_string(binary->operation) + " " + text_of(binary->right);

    if (auto* ternary = dynamic_cast<const TernaryExpression*>(expression))
        return text_of(ternary->condition) + " ? " + text_of(ternary->then_expression) + " : " +
            text_of(ternary->else_expression);

    if (auto* spread = dynamic_cast<const SpreadExpression*>(expression))
        return ".." + text_of(spread->operand);

    return "";
}

inline std::string type_expression_to_string(const ExpressionNode* expression, int depth)
{
    if (auto* cast_expression = dynamic_cast<const CastExpression*>(expression))
        return "(" + type_to_string(cast_expression->target_type.get()) + ") " +
            expression_to_string(cast_expression->operand.get(), depth);

    if (auto* sizeof_expression = dynamic_cast<const SizeofExpression*>(expression))
        return "sizeof" + operand_to_string(sizeof_expression->type.get(), sizeof_expression->operand.get(), depth);

    if (auto* typeinfo_expression = dynamic_cast<const TypeinfoExpression*>(expression))
        return "typeinfo" + operand_to_string(typeinfo_expression->type.get(), typeinfo_expression->operand.get(), depth);

    if (auto* typeof_expression = dynamic_cast<const TypeofExpression*>(expression))
        return "typeof" + operand_to_string(typeof_expression->type.get(), typeof_expression->operand.get(), depth);

    if (auto* new_expression = dynamic_cast<const NewExpression*>(expression))
    {
        const ExpressionNode* count = new_expression->count.get();
        const std::string count_text = count ? "[" + expression_to_string(count, depth) + "]" : "";

        return "new " + type_to_string(new_expression->type.get()) + count_text;
    }

    return "";
}

inline std::string expression_to_string(const ExpressionNode* expression, int depth = 0)
{
    if (!expression)
        return "";

    if (depth > MAX_EXPRESSION_DEPTH)
        return "…";

    const int nested_depth = depth + 1;

    auto text_of = [&](const std::unique_ptr<ExpressionNode>& nested)
    {
        return expression_to_string(nested.get(), nested_depth);
    };

    if (auto* number = dynamic_cast<const NumberLiteral*>(expression))
        return number->value;

    if (std::string literal = literal_to_string(expression); !literal.empty())
        return literal;

    if (auto* id = dynamic_cast<const Identifier*>(expression))
        return id->name + type_arguments_to_string(id->generic_arguments);

    if (auto* access = dynamic_cast<const MemberAccess*>(expression))
        return text_of(access->object) + "." + access->member + type_arguments_to_string(access->generic_arguments);

    if (auto* call = dynamic_cast<const CallExpression*>(expression))
        return text_of(call->callee) + "(" + join(call->arguments, ", ", text_of) + ")";

    if (auto* access = dynamic_cast<const ArrayAccess*>(expression))
        return text_of(access->array) + "[" + text_of(access->index) + "]";

    if (auto* initializer = dynamic_cast<const StructInitializer*>(expression))
        return struct_initializer_to_string(initializer, nested_depth);

    if (std::string operation = operation_to_string(expression, nested_depth); !operation.empty())
        return operation;

    if (std::string type_expression = type_expression_to_string(expression, nested_depth); !type_expression.empty())
        return type_expression;

    return "…";
}

inline std::string attributes_to_string(const ::AttributeList& attributes)
{
    auto argument_text = [](const AttributeArgument& argument)
    {
        return argument.type == TokenType_String ? "\"" + argument.value + "\"" : argument.value;
    };

    std::string text;

    for (const auto& attribute : attributes)
    {
        text += " @" + attribute.name;

        if (!attribute.arguments.empty())
            text += "(" + join(attribute.arguments, ", ", argument_text) + ")";
    }

    return text;
}

template <typename GenericDeclaration>
inline std::string generic_parameters_to_string(const GenericDeclaration& declaration)
{
    const auto& parameters = declaration.generic_parameters;
    const auto& constraints = declaration.generic_constraints;
    const auto& value_types = declaration.generic_value_types;

    if (parameters.empty())
        return "";

    auto type_text = [](const auto& type) { return type_to_string(type.get()); };
    std::string text;

    for (size_t i = 0; i < parameters.size(); i++)
    {
        text += i ? ", " : "";

        if (i < value_types.size() && value_types[i])
            text += type_text(value_types[i]) + " ";

        text += parameters[i];

        if (i < constraints.size() && !constraints[i].empty())
            text += ": " + join(constraints[i], " | ", type_text);
    }

    return "<" + text + ">";
}

inline std::string parameter_to_string(const Parameter& parameter)
{
    std::string text = (parameter.is_variadic ? ".." : "") + type_to_string(parameter.type.get()) + " " + parameter.name;

    if (parameter.default_value)
        text += " = " + expression_to_string(parameter.default_value.get());

    return text;
}

inline std::string procedure_qualifiers(const ProcedureDeclaration* procedure)
{
    std::string text = procedure->is_pub ? "pub " : "";

    if (procedure->is_extern)
        text += procedure->is_c_abi ? "extern \"C\" " : "extern ";

    return text;
}

inline std::string procedure_signature(
    const ProcedureDeclaration* procedure,
    std::vector<std::pair<int, int>>* parameter_ranges = nullptr,
    bool with_qualifiers = true
)
{
    std::vector<std::string> parameters;
    for (const auto& parameter : procedure->parameters)
        parameters.push_back(parameter_to_string(parameter));

    if (procedure->is_variadic_call)
        parameters.push_back("...");

    std::string text = with_qualifiers ? procedure_qualifiers(procedure) : "";

    if (procedure->return_type)
        text += type_to_string(procedure->return_type.get()) + " ";

    text += qualify_name(procedure->module_scope, procedure->name) + generic_parameters_to_string(*procedure) + "(";

    for (size_t i = 0; i < parameters.size(); i++)
    {
        text += i ? ", " : "";
        const int start = (int)text.size();
        text += parameters[i];

        if (parameter_ranges)
            parameter_ranges->push_back({start, (int)text.size()});
    }

    return text + ")" + (with_qualifiers ? attributes_to_string(procedure->attributes) : "");
}

struct SourceFile;

struct Declaration
{
    enum Kind { Procedure, Struct, Enum, Global, Alias, AttributeDefinition, Field, EnumValue, Parameter, Local };

    Kind kind = Procedure;
    bool is_pub = false;
    std::string name;
    std::string qualified;
    std::string module_path;

    const SourceFile* file = nullptr;
    int line = 0;
    int column = 0;
    int end_line = 0;
    int end_column = 0;

    const ProcedureDeclaration* procedure = nullptr;
    const StructDeclaration* struct_declaration = nullptr;
    const EnumDeclaration* enum_declaration = nullptr;
    const GlobalVariableDeclaration* global = nullptr;
    const AliasDeclaration* alias = nullptr;
    const ::AttributeDefinition* attribute_definition = nullptr;
    const StructField* field = nullptr;
    const ::EnumValue* value = nullptr;
    const ::Parameter* parameter = nullptr;
    const VariableDeclaration* variable = nullptr;
    const TypeNode* type = nullptr;

    const MemberAccess* pattern = nullptr;
    size_t pattern_index = 0;
    int parent = -1;
    int scope = -1;

    bool same_as(const Declaration& other) const
    {
        return file == other.file && line == other.line && column == other.column && name == other.name;
    }
};

struct ProcedureScope
{
    int declaration_index;
    int start_line;
    int end_line;
    std::vector<Declaration> locals;
};

struct BlockUsings
{
    size_t start_offset;
    size_t end_offset;
    UsingList usings;
};

struct TokenizedText
{
    std::string text;
    Lexer lexer;

    explicit TokenizedText(std::string source) : text(std::move(source)), lexer(text) {}
};

struct SourceFile
{
    std::string path;
    std::string module;
    std::string text;
    bool open = false;
    bool on_disk = true;
    fs::file_time_type modified_time{};
    uint64_t generation = 1;

    uint64_t indexed_generation = 0;
    std::unique_ptr<TokenizedText> tokenized;
    std::vector<Token> tokens;
    std::vector<size_t> line_starts;
    std::unique_ptr<ModuleAST> ast;
    std::string last_good_text;
    std::vector<Declaration> declarations;
    std::vector<ProcedureScope> procedures;
    std::vector<BlockUsings> block_usings;

    std::string line(int line_number) const
    {
        if (line_number < 1 || line_number > (int)line_starts.size())
            return "";

        size_t start = line_starts[line_number - 1];
        size_t end = text.find('\n', start);
        if (end == std::string::npos)
            end = text.size();

        if (end > start && text[end - 1] == '\r')
            end--;

        return text.substr(start, end - start);
    }

    size_t token_at_line(int line_number) const
    {
        auto found = std::lower_bound(tokens.begin(), tokens.end(), line_number,
            [](const Token& token, int line) { return token.line < line; });

        return found - tokens.begin();
    }

    size_t offset(int line_number, int byte_column) const
    {
        if (line_starts.empty())
            return 0;

        line_number = std::clamp(line_number, 1, (int)line_starts.size());

        return std::min(text.size(), line_starts[line_number - 1] + (size_t)byte_column);
    }
};

struct SourceRoot
{
    fs::path directory;
    fs::path base;
};

struct Project
{
    fs::path root;
    fs::path source;
    bool is_workspace = false;
    bool is_stdlib = false;
    std::vector<SourceRoot> roots;
    std::set<std::string> flags;
    std::map<std::string, std::unique_ptr<SourceFile>> files;
    std::set<std::string> published_paths;
};

struct ParsedNote
{
    std::string message;
    std::string module;
    SourceLocation location;
};

struct ParsedError
{
    std::string message;
    std::string module;
    int line = 0;
    SourceLocation location;
    std::vector<ParsedNote> notes;
};

inline std::string strip_quotes(std::string text)
{
    if (!text.empty() && text.front() == '\'')
        text.erase(0, 1);

    if (!text.empty() && text.back() == '\'')
        text.pop_back();

    return text;
}

inline void take_module_name(ParsedError& parsed)
{
    static const std::string marker = " in module ";
    const size_t start = parsed.message.rfind(marker);
    if (start == std::string::npos)
        return;

    parsed.module = strip_quotes(parsed.message.substr(start + marker.size()));
    parsed.message.resize(start);
}

inline bool take_line_number(ParsedError& parsed, const std::string& marker)
{
    const size_t start = parsed.message.rfind(marker);
    if (start == std::string::npos)
        return false;

    const std::string digits = parsed.message.substr(start + marker.size());
    if (digits.empty() || digits.find_first_not_of("0123456789") != std::string::npos)
        return false;

    parsed.line = std::stoi(digits);
    parsed.message.resize(start);

    return true;
}

inline ParsedError parse_error_message(const std::string& what)
{
    ParsedError parsed;
    parsed.message = what;
    take_module_name(parsed);

    if (!take_line_number(parsed, " on line "))
        take_line_number(parsed, " at line ");

    while (!parsed.message.empty() && (parsed.message.back() == ',' || parsed.message.back() == ' '))
        parsed.message.pop_back();

    return parsed;
}

inline ParsedError parse_error(const std::exception& exception)
{
    auto* error = dynamic_cast<const diag::Error*>(&exception);
    if (!error)
        return parse_error_message(exception.what());

    ParsedError parsed;
    parsed.module = error->unit;
    parsed.line = (int)error->location.line;
    parsed.location = error->location;
    parsed.location.unit = nullptr;
    parsed.message = error->message;

    if (!error->label.empty())
        parsed.message += " (" + error->label + ")";

    for (const auto& note : error->notes)
    {
        if (note.location.line > 0)
        {
            ParsedNote parsed_note{note.text, note.location.unit ? *note.location.unit : error->unit, note.location};
            parsed_note.location.unit = nullptr;
            parsed.notes.push_back(parsed_note);
        }
        else
            parsed.message += "\nnote: " + note.text;
    }

    for (const auto& help_line : error->help)
        parsed.message += "\nhelp: " + help_line;

    return parsed;
}

struct TypeRef
{
    std::string name;
    std::vector<TypeRef> arguments;
    int pointer = 0;
    int dimensions = 0;
    bool valid = false;

    std::string to_string() const
    {
        if (!valid)
            return "?";

        if (name == "..")
            return ".." + (arguments.empty() ? std::string("?") : arguments[0].to_string());

        std::string text = name;

        if (!arguments.empty())
            text += "<" + join(arguments, ", ", [](const TypeRef& argument) { return argument.to_string(); }) + ">";

        text += std::string(pointer, '*');

        for (int i = 0; i < dimensions; i++)
            text += "[]";

        return text;
    }
};

using Bindings = std::map<std::string, TypeRef>;

inline TypeRef named_type(const std::string& name)
{
    return {.name = name, .valid = true};
}

inline TypeRef from_node(const TypeNode* node, const Bindings& bindings = {})
{
    if (!node || node->name.empty())
        return {};

    if (node->is_function_type)
        return named_type("fn");

    TypeRef type;

    if (auto found = bindings.find(node->name); found != bindings.end())
        type = found->second;
    else
    {
        type = named_type(node->name);

        for (const auto& argument : node->generic_arguments)
            type.arguments.push_back(from_node(argument.get(), bindings));
    }

    type.pointer += node->pointer_depth;
    type.dimensions += (int)node->array_dimensions.size();

    return type;
}

struct Thing
{
    enum Kind { None, Value, Module, EnumType };

    Kind kind = None;
    TypeRef type;
    std::string module;
    const Declaration* declaration = nullptr;

    static Thing of_type(const TypeRef& type)
    {
        return {.kind = Value, .type = type};
    }
};

struct Request
{
    Json id;
    std::string method;
    Json parameters;
};

class Server
{
public:
    Server(llvm::TargetMachine* target_machine, std::set<std::string> target_flags)
        : m_target_machine(target_machine), m_target_flags(std::move(target_flags))
    {
        m_builtin = std::make_unique<SourceFile>();
        m_builtin->module = BUILTIN_MODULE_NAME;
        m_builtin->text = BUILTIN_MODULE_SOURCE;

        try
        {
            fs::path directory = fs::temp_directory_path() / "floof-lsp";
            fs::create_directories(directory);
            fs::path file = directory / "__builtin.floof";
            std::ofstream(file, std::ios::binary) << BUILTIN_MODULE_SOURCE;
            m_builtin->path = file.string();
        }
        catch (...) {}
    }

    int run(void)
    {
#ifdef _WIN32
        _setmode(_fileno(stdin), _O_BINARY);
        _setmode(_fileno(stdout), _O_BINARY);
#endif

        while (true)
        {
            if (!m_dirty.empty() && !wait_for_input(DEBOUNCE_MILLISECONDS))
            {
                run_pending_diagnostics();
                continue;
            }

            std::string body;
            if (!read_message(body))
                return exit_code();

            const std::optional<Request> request = parse_request(body);
            if (!request || request->method.empty())
                continue;

            if (request->method == "exit")
                return exit_code();

            handle(*request);
        }
    }

private:
    llvm::TargetMachine* m_target_machine;
    std::set<std::string> m_target_flags;
    std::vector<fs::path> m_workspace_folders;
    std::map<std::string, std::unique_ptr<Project>> m_projects;
    std::unique_ptr<SourceFile> m_builtin;
    std::set<Project*> m_dirty;
    bool m_shutdown = false;
    std::string m_input_buffer;

    int exit_code(void) const
    {
        return m_shutdown ? 0 : 1;
    }

    std::optional<Request> parse_request(const std::string& body)
    {
        try
        {
            const Json message = Json::parse(body);
            return Request{message["id"], message["method"].as_string(), message["params"]};
        }
        catch (const std::exception& exception)
        {
            send_error(Json(), ERROR_PARSE, std::string("Parse error: ") + exception.what());
            return std::nullopt;
        }
    }

    void handle(const Request& request)
    {
        try
        {
            dispatch(request);
        }
        catch (const std::exception& exception)
        {
            if (request.id.is_null())
                log("Error handling " + request.method + ": " + exception.what());
            else
                send_error(request.id, ERROR_INTERNAL, exception.what());
        }
    }

    bool wait_for_input(int milliseconds)
    {
        if (!m_input_buffer.empty())
            return true;
#ifdef _WIN32

        HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);

        while (true)
        {
            DWORD available = 0;
            if (!PeekNamedPipe(input, nullptr, 0, nullptr, &available, nullptr))
                return true;

            if (available > 0)
                return true;

            if (std::chrono::steady_clock::now() >= until)
                return false;

            Sleep(10);
        }
#else

        pollfd poll_descriptor{0, POLLIN, 0};

        return poll(&poll_descriptor, 1, milliseconds) != 0;
#endif
    }

    bool fill_buffer(void)
    {
        char buffer[INPUT_BUFFER_SIZE];
#ifdef _WIN32

        DWORD bytes_read = 0;
        if (!::ReadFile(GetStdHandle(STD_INPUT_HANDLE), buffer, sizeof(buffer), &bytes_read, nullptr) || bytes_read == 0)
            return false;
#else

        ssize_t bytes_read = read(0, buffer, sizeof(buffer));
        if (bytes_read <= 0)
            return false;
#endif

        m_input_buffer.append(buffer, (size_t)bytes_read);

        return true;
    }

    static std::string to_lower(std::string text)
    {
        std::transform(text.begin(), text.end(), text.begin(), ::tolower);
        return text;
    }

    static size_t content_length(const std::string& headers)
    {
        static const std::string name = "content-length:";
        size_t length = 0;
        std::istringstream header_stream(headers);

        std::string line;
        while (std::getline(header_stream, line))
            if (to_lower(line).rfind(name, 0) == 0)
                length = std::stoul(line.substr(name.size()));

        return length;
    }

    bool read_message(std::string& body)
    {
        static const std::string header_terminator = "\r\n\r\n";

        size_t header_end;
        while ((header_end = m_input_buffer.find(header_terminator)) == std::string::npos)
            if (!fill_buffer())
                return false;

        const size_t length = content_length(m_input_buffer.substr(0, header_end));
        m_input_buffer.erase(0, header_end + header_terminator.size());

        while (m_input_buffer.size() < length)
            if (!fill_buffer())
                return false;

        body = m_input_buffer.substr(0, length);
        m_input_buffer.erase(0, length);

        return true;
    }

    void send(const Json& message)
    {
        std::string body = message.dump();
        std::string header = "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n";
        fwrite(header.data(), 1, header.size(), stdout);
        fwrite(body.data(), 1, body.size(), stdout);
        fflush(stdout);
    }

    void reply(const Json& id, Json result)
    {
        Json message;
        message.set("jsonrpc", "2.0").set("id", id).set("result", std::move(result));
        send(message);
    }

    void send_error(const Json& id, int code, const std::string& text)
    {
        Json error;
        error.set("code", code).set("message", text);
        Json message;
        message.set("jsonrpc", "2.0").set("id", id).set("error", error);
        send(message);
    }

    void notify(const std::string& method, Json parameters)
    {
        Json message;
        message.set("jsonrpc", "2.0").set("method", method).set("params", std::move(parameters));
        send(message);
    }

    void log(const std::string& text)
    {
        Json parameters;
        parameters.set("type", LOG_MESSAGE_TYPE).set("message", text);
        notify("window/logMessage", parameters);
    }

    using NotificationHandler = void (Server::*)(const Json&);
    using QueryHandler = Json (Server::*)(const Json&);

    static const std::unordered_map<std::string, NotificationHandler>& notification_handlers(void)
    {
        static const std::unordered_map<std::string, NotificationHandler> handlers = {
            {"textDocument/didOpen", &Server::did_open},
            {"textDocument/didChange", &Server::did_change},
            {"textDocument/didClose", &Server::did_close},
            {"textDocument/didSave", &Server::did_save},
            {"workspace/didChangeWatchedFiles", &Server::did_change_watched_files},
        };

        return handlers;
    }

    static const std::unordered_map<std::string, QueryHandler>& query_handlers(void)
    {
        static const std::unordered_map<std::string, QueryHandler> handlers = {
            {"initialize", &Server::initialize},
            {"shutdown", &Server::shutdown},
            {"textDocument/hover", &Server::hover},
            {"textDocument/definition", &Server::definition},
            {"textDocument/references", &Server::references},
            {"textDocument/documentHighlight", &Server::document_highlight},
            {"textDocument/prepareRename", &Server::prepare_rename},
            {"textDocument/completion", &Server::completion},
            {"textDocument/signatureHelp", &Server::signature_help},
            {"textDocument/documentSymbol", &Server::document_symbols},
            {"textDocument/inlayHint", &Server::inlay_hints},
            {"workspace/symbol", &Server::workspace_symbols},
        };

        return handlers;
    }

    void dispatch(const Request& request)
    {
        const std::string& method = request.method;
        if (method == "initialized")
            return;

        if (method == "textDocument/rename")
            return rename(request.id, request.parameters);

        if (auto found = notification_handlers().find(method); found != notification_handlers().end())
            return (this->*found->second)(request.parameters);

        if (auto found = query_handlers().find(method); found != query_handlers().end())
            return reply(request.id, (this->*found->second)(request.parameters));

        if (!request.id.is_null())
            send_error(request.id, ERROR_METHOD_NOT_FOUND, "Method not found: " + method);
    }

    Json shutdown(const Json&)
    {
        m_shutdown = true;
        return Json();
    }

    static Json server_capabilities(void)
    {
        Json sync;
        sync.set("openClose", true).set("change", 1).set("save", Json::object().set("includeText", false));

        Json completion;
        completion.set("triggerCharacters", Json(Json::ArrayType{".", "@"}));

        Json signature;
        signature.set("triggerCharacters", Json(Json::ArrayType{"(", ","}));
        signature.set("retriggerCharacters", Json(Json::ArrayType{","}));

        Json capabilities;
        capabilities.set("textDocumentSync", sync)
            .set("hoverProvider", true)
            .set("definitionProvider", true)
            .set("referencesProvider", true)
            .set("documentHighlightProvider", true)
            .set("renameProvider", Json::object().set("prepareProvider", true))
            .set("completionProvider", completion)
            .set("signatureHelpProvider", signature)
            .set("documentSymbolProvider", true)
            .set("workspaceSymbolProvider", true)
            .set("inlayHintProvider", true);

        return capabilities;
    }

    void add_workspace_folder(const Json& uri)
    {
        m_workspace_folders.push_back(fs::path(uri_to_path(uri.as_string())).lexically_normal());
    }

    Json initialize(const Json& parameters)
    {
        for (const auto& folder : parameters["workspaceFolders"].items())
            add_workspace_folder(folder["uri"]);

        if (m_workspace_folders.empty() && parameters["rootUri"].is_string())
            add_workspace_folder(parameters["rootUri"]);

        for (const auto& flag : parameters["initializationOptions"]["defines"].items())
            if (flag.is_string())
                m_target_flags.insert(flag.as_string());

        Json info;
        info.set("name", "floof-lsp").set("version", "0.1.0");
        Json result;
        result.set("capabilities", server_capabilities()).set("serverInfo", info);

        return result;
    }

    static std::string read_file(const fs::path& path)
    {
        std::ifstream stream(path, std::ios::binary);
        std::stringstream contents;
        contents << stream.rdbuf();

        return contents.str();
    }

    static std::string module_name_for(const fs::path& source, const fs::path& file)
    {
        std::string relative_path = fs::relative(file, source).replace_extension("").generic_string();
        std::replace(relative_path.begin(), relative_path.end(), '/', '.');

        return relative_path;
    }

    static std::string module_name_in(const Project& project, const fs::path& file)
    {
        for (const auto& root : project.roots)
            if (stdlib::contains(root.directory, file))
                return module_name_for(root.base, file);

        return module_name_for(project.source, file);
    }

    static bool in_project(const Project& project, const fs::path& file)
    {
        for (const auto& root : project.roots)
            if (stdlib::contains(root.directory, file))
                return true;

        return stdlib::contains(project.source, file);
    }

    Project* stdlib_project_for(const std::string& path)
    {
        for (auto& [key, project] : m_projects)
            if (!project->is_stdlib && project->files.count(path))
                return project.get();

        const fs::path root = stdlib::root();
        const std::string key = "stdlib:" + root.lexically_normal().string();
        if (Project* existing = find_project(key))
            return existing;

        auto project = std::make_unique<Project>();
        project->root = root;
        project->source = root;
        project->is_stdlib = true;

        return add_project(key, std::move(project));
    }

    Project* find_project(const std::string& key) const
    {
        auto found = m_projects.find(key);
        return found == m_projects.end() ? nullptr : found->second.get();
    }

    Project* add_project(const std::string& key, std::unique_ptr<Project> project)
    {
        Project* added = project.get();
        m_projects[key] = std::move(project);
        load_config(*added);
        rescan(*added);

        return added;
    }

    fs::path workspace_folder_of(const fs::path& file) const
    {
        fs::path deepest;

        for (const auto& folder : m_workspace_folders)
            if (stdlib::contains(folder, file) && folder.string().size() > deepest.string().size())
                deepest = folder;

        return deepest;
    }

    static fs::path nearest_program_root(const fs::path& workspace, const fs::path& file)
    {
        fs::path directory = file.parent_path();
        while (directory != workspace && stdlib::contains(workspace, directory))
        {
            if (fs::exists(directory / "main.floof"))
                return directory;

            directory = directory.parent_path();
        }

        return workspace;
    }

    Project* project_for(const std::string& path)
    {
        const fs::path file = fs::path(path).lexically_normal();
        if (stdlib::contains(stdlib::root(), file))
            return stdlib_project_for(file.string());

        const fs::path workspace = workspace_folder_of(file);
        const bool is_workspace = !workspace.empty();
        const fs::path root = is_workspace ? nearest_program_root(workspace, file) : file.parent_path();
        const std::string key = (is_workspace ? "" : "loose:") + root.string();
        if (Project* existing = find_project(key))
            return existing;

        auto project = std::make_unique<Project>();
        project->root = root;
        project->source = root;
        project->is_workspace = is_workspace;

        return add_project(key, std::move(project));
    }

    void load_config(Project& project)
    {
        project.flags = m_target_flags;
        project.roots.clear();

        if (project.is_workspace)
            project.roots.push_back({project.source, project.source});

        const fs::path root = stdlib::root();
        if (root.empty())
            return;

        for (const auto& library : stdlib::libraries())
            project.roots.push_back({root / library.name, root});
    }

    void rescan(Project& project)
    {
        std::set<std::string> seen;

        for (const auto& root : project.roots)
            scan_root(project, root, seen);

        for (auto found = project.files.begin(); found != project.files.end();)
        {
            if (!seen.count(found->first) && !found->second->open)
                found = project.files.erase(found);
            else
            {
                if (!seen.count(found->first))
                    found->second->on_disk = false;

                ++found;
            }
        }
    }

    static void refresh_from_disk(SourceFile& file, const fs::path& path)
    {
        std::error_code error_code;
        const auto modified_time = fs::last_write_time(path, error_code);
        if (modified_time == file.modified_time)
            return;

        std::string text = read_file(path);
        if (text != file.text)
        {
            file.text = std::move(text);
            file.generation++;
        }

        file.modified_time = modified_time;
    }

    static void scan_file(Project& project, const SourceRoot& root, const fs::path& path, std::set<std::string>& seen)
    {
        const std::string normal_path = path.lexically_normal().string();
        seen.insert(normal_path);

        auto& slot = project.files[normal_path];
        if (!slot)
        {
            slot = std::make_unique<SourceFile>();
            slot->path = normal_path;
            slot->module = module_name_for(root.base, path);
        }

        slot->on_disk = true;
        if (!slot->open)
            refresh_from_disk(*slot, path);
    }

    void scan_root(Project& project, const SourceRoot& root, std::set<std::string>& seen)
    {
        const fs::path library_root = stdlib::root();
        const bool skip_library = !library_root.empty() && root.directory != library_root &&
            !stdlib::contains(library_root, root.directory);

        std::error_code error_code;
        const auto options = fs::directory_options::skip_permission_denied;
        fs::recursive_directory_iterator entry(root.directory, options, error_code);

        for (; !error_code && entry != fs::recursive_directory_iterator(); entry.increment(error_code))
        {
            const fs::path& path = entry->path();

            if (entry->is_directory())
            {
                const bool is_library = skip_library && path.lexically_normal() == library_root;
                if (is_library || fs::exists(path / "main.floof"))
                    entry.disable_recursion_pending();
            }
            else if (entry->is_regular_file() && path.extension() == ".floof")
                scan_file(project, root, path, seen);
        }
    }

    SourceFile* file_for(const std::string& uri, Project** out_project = nullptr)
    {
        std::string path = uri_to_path(uri);
        if (!m_builtin->path.empty() && fs::path(path) == fs::path(m_builtin->path))
        {
            if (out_project)
                *out_project = nullptr;

            return m_builtin.get();
        }

        Project* project = project_for(path);

        if (out_project)
            *out_project = project;

        auto found = project->files.find(path);
        if (found != project->files.end())
            return found->second.get();

        auto file = std::make_unique<SourceFile>();
        file->path = path;
        file->module = module_name_in(*project, fs::path(path));
        file->text = read_file(path);
        file->on_disk = fs::exists(path);
        SourceFile* raw = file.get();
        project->files[path] = std::move(file);

        return raw;
    }

    void did_open(const Json& parameters)
    {
        const Json& doc = parameters["textDocument"];
        Project* project;
        SourceFile* file = file_for(doc["uri"].as_string(), &project);
        if (file == m_builtin.get())
            return;

        file->open = true;
        if (file->text != doc["text"].as_string())
        {
            file->text = doc["text"].as_string();
            file->generation++;
        }

        m_dirty.insert(project);
    }

    void did_change(const Json& parameters)
    {
        Project* project;
        SourceFile* file = file_for(parameters["textDocument"]["uri"].as_string(), &project);
        if (file == m_builtin.get())
            return;

        for (const auto& change : parameters["contentChanges"].items())
        {
            if (change.has("range"))
            {
                ensure_lines(*file);
                size_t start = position_to_offset(*file, change["range"]["start"]);
                size_t end = position_to_offset(*file, change["range"]["end"]);
                file->text.replace(start, end - start, change["text"].as_string());
            }
            else
                file->text = change["text"].as_string();

            file->generation++;
            file->line_starts.clear();
        }

        m_dirty.insert(project);
    }

    void did_close(const Json& parameters)
    {
        Project* project;
        SourceFile* file = file_for(parameters["textDocument"]["uri"].as_string(), &project);
        if (file == m_builtin.get())
            return;

        file->open = false;
        if ((project->is_workspace || project->is_stdlib) && file->on_disk)
        {
            file->modified_time = {};
            rescan(*project);
        }
        else
        {
            if (project->published_paths.erase(file->path))
                publish_diagnostics(file->path, Json::array());

            project->files.erase(file->path);
        }

        m_dirty.insert(project);
    }

    void did_save(const Json& parameters)
    {
        Project* project;
        file_for(parameters["textDocument"]["uri"].as_string(), &project);

        if (!project)
            return;

        rescan(*project);
        m_dirty.insert(project);
    }

    void did_change_watched_files(const Json& parameters)
    {
        for (const auto& change : parameters["changes"].items())
        {
            std::string path = uri_to_path(change["uri"].as_string());

            for (auto& [key, project] : m_projects)
            {
                if (!in_project(*project, path))
                    continue;

                rescan(*project);
                m_dirty.insert(project.get());
            }
        }
    }

    static void ensure_lines(SourceFile& file)
    {
        if (!file.line_starts.empty())
            return;

        file.line_starts.push_back(0);

        for (size_t i = 0; i < file.text.size(); i++)
            if (file.text[i] == '\n')
                file.line_starts.push_back(i + 1);
    }

    static size_t position_to_offset(SourceFile& file, const Json& position)
    {
        ensure_lines(file);

        int line = position["line"].as_int();
        if (line >= (int)file.line_starts.size())
            return file.text.size();

        int column = utf16_to_byte(file.line(line + 1), position["character"].as_int());

        return file.offset(line + 1, column);
    }

    static Json make_position(const SourceFile& file, int line_number, int byte_column)
    {
        Json position;
        position.set("line", std::max(0, line_number - 1)).set("character", byte_to_utf16(file.line(line_number), byte_column));

        return position;
    }

    static Json make_range(const SourceFile& file, int line_number, int column, int end_line_number, int end_column)
    {
        Json range;
        range.set("start", make_position(file, line_number, column)).set("end", make_position(file, end_line_number, end_column));

        return range;
    }

    static Json name_range(const Declaration& declaration)
    {
        return make_range(
            *declaration.file, declaration.line, declaration.column, declaration.line,
            declaration.column + (int)declaration.name.size()
        );
    }

    static Json declaration_location(const Declaration& declaration)
    {
        Json location;
        location.set("uri", path_to_uri(declaration.file->path)).set("range", name_range(declaration));

        return location;
    }

    static bool blank_line(std::string& text, int line)
    {
        size_t start = 0;

        for (int current_line = 1; current_line < line; current_line++)
        {
            start = text.find('\n', start);
            if (start == std::string::npos)
                return false;

            start++;
        }

        const size_t end = std::min(text.find('\n', start), text.size());
        std::fill(text.begin() + start, text.begin() + end, ' ');

        return true;
    }

    static std::unique_ptr<ModuleAST> parse_recovering(const std::string& text, const std::string& module, bool& clean)
    {
        clean = false;
        std::string remaining = text;
        std::set<int> blanked;

        for (int attempt = 0; attempt < MAX_PARSE_ATTEMPTS; attempt++)
        {
            try
            {
                Lexer lexer(remaining);
                Parser parser(lexer, module);
                auto ast = parser.parse_module();
                clean = attempt == 0;

                return ast;
            }
            catch (const std::exception& exception)
            {
                int line = parse_error(exception).line;
                while (line > 1 && blanked.count(line))
                    line--;

                if (line <= 0 || !blanked.insert(line).second || !blank_line(remaining, line))
                    return nullptr;
            }
        }

        return nullptr;
    }

    void ensure_indexed(SourceFile& file)
    {
        if (file.indexed_generation == file.generation)
            return;

        file.indexed_generation = file.generation;

        file.line_starts.clear();
        ensure_lines(file);

        file.tokens.clear();
        file.tokenized = std::make_unique<TokenizedText>(file.text);

        while (true)
        {
            Token token = file.tokenized->lexer.next();
            if (token.type == TokenType_EOF)
                break;

            file.tokens.push_back(token);
        }

        bool clean = false;
        auto ast = parse_recovering(file.text, file.module, clean);

        if (clean)
            file.last_good_text = file.text;

        if (!ast && !file.last_good_text.empty())
            ast = parse_recovering(file.last_good_text, file.module, clean);

        file.ast = std::move(ast);

        build_declarations(file);
        find_block_usings(file);
    }

    static bool is_word(const SourceFile& file, int token, std::string_view word)
    {
        return token_type(file, token) == TokenType_Identifier && file.tokens[token].value == word;
    }

    static std::unique_ptr<UsingDeclaration> read_using(const SourceFile& file, int& cursor)
    {
        if (!is_word(file, cursor, "using") || token_type(file, cursor + 1) != TokenType_Identifier)
            return nullptr;

        auto use = std::make_unique<UsingDeclaration>();
        cursor++;

        if (token_type(file, cursor + 1) == '=' && token_type(file, cursor + 2) == TokenType_Identifier)
        {
            use->alias = file.tokens[cursor].value;
            cursor += 2;
        }

        use->name = file.tokens[cursor].value;
        cursor++;

        while (token_type(file, cursor) == '.' && token_type(file, cursor + 1) == TokenType_Identifier)
        {
            use->name += '.';
            use->name += file.tokens[cursor + 1].value;
            cursor += 2;
        }

        if (token_type(file, cursor) == ';')
            cursor++;

        return use;
    }

    static void find_block_usings(SourceFile& file)
    {
        file.block_usings.clear();

        for (int open = 0; open < (int)file.tokens.size(); open++)
        {
            if (file.tokens[open].type != '{' || !is_word(file, open + 1, "using"))
                continue;

            BlockUsings block = {
                .start_offset = file.tokens[open].offset,
                .end_offset = file.tokens[match_forward(file, open)].offset
            };

            int cursor = open + 1;
            while (auto use = read_using(file, cursor))
                block.usings.push_back(std::move(use));

            file.block_usings.push_back(std::move(block));
        }
    }

    static int find_identifier(
        const SourceFile& file,
        size_t from,
        const std::string& name,
        const std::function<bool(size_t)>& accepts = nullptr
    )
    {
        for (size_t i = from; i < file.tokens.size(); i++)
            if (file.tokens[i].type == TokenType_Identifier && file.tokens[i].value == name && (!accepts || accepts(i)))
                return (int)i;

        return -1;
    }

    static int token_type(const SourceFile& file, int i)
    {
        return i >= 0 && i < (int)file.tokens.size() ? (int)file.tokens[i].type : -1;
    }

    static bool is_opening(int type)
    {
        return type == '(' || type == '[' || type == '{';
    }

    static bool is_closing(int type)
    {
        return type == ')' || type == ']' || type == '}';
    }

    static size_t last_token(const SourceFile& file)
    {
        return file.tokens.empty() ? 0 : file.tokens.size() - 1;
    }

    static size_t match_forward(const SourceFile& file, size_t open)
    {
        int depth = 0;

        for (size_t i = open; i < file.tokens.size(); i++)
        {
            const int type = file.tokens[i].type;
            if (is_opening(type))
                depth++;
            else if (is_closing(type) && --depth == 0)
                return i;
        }

        return last_token(file);
    }

    static int match_backward(const SourceFile& file, int close, int open_type, std::initializer_list<int> stops = {})
    {
        const int close_type = file.tokens[close].type;
        int depth = 0;

        for (int i = close; i >= 0; i--)
        {
            const int type = file.tokens[i].type;
            if (type == close_type)
                depth++;
            else if (type == open_type && --depth == 0)
                return i;
            else if (std::find(stops.begin(), stops.end(), type) != stops.end())
                return -1;
        }

        return -1;
    }

    static int enclosing_opening(const SourceFile& file, int before)
    {
        int depth = 0;

        for (int i = before; i >= 0; i--)
        {
            const int type = file.tokens[i].type;
            if (is_closing(type))
                depth++;
            else if (is_opening(type) && depth-- == 0)
                return i;
        }

        return -1;
    }

    static size_t declaration_end(const SourceFile& file, size_t from)
    {
        int depth = 0;

        for (size_t i = from; i < file.tokens.size(); i++)
        {
            const int type = file.tokens[i].type;
            if (type == '(' || type == '[')
                depth++;
            else if (type == ')' || type == ']')
                depth--;
            else if (depth == 0 && type == '{')
                return match_forward(file, i);
            else if (depth == 0 && type == ';')
                return i;
        }

        return last_token(file);
    }

    static int find_word(const std::string& text, const std::string& word)
    {
        size_t offset = 0;
        while ((offset = text.find(word, offset)) != std::string::npos)
        {
            const size_t end = offset + word.size();
            const bool starts_word = offset == 0 || !is_identifier_char(text[offset - 1]);

            const bool ends_word = end >= text.size() || !is_identifier_char(text[end]);
            if (starts_word && ends_word)
                return (int)offset;

            offset++;
        }

        return 0;
    }

    static void set_position(const SourceFile& file, Declaration& declaration, int token, int fallback_line)
    {
        if (token >= 0)
        {
            declaration.line = file.tokens[token].line;
            declaration.column = file.tokens[token].column;
        }
        else
        {
            declaration.line = std::max(1, fallback_line);
            declaration.column = find_word(file.line(declaration.line), declaration.name);
        }

        declaration.end_line = declaration.line;
        declaration.end_column = declaration.column + (int)declaration.name.size();
    }

    static void extend_to_body(const SourceFile& file, Declaration& declaration, int name_token)
    {
        if (name_token < 0)
            return;

        const size_t end = declaration_end(file, name_token);
        if (end >= file.tokens.size())
            return;

        declaration.end_line = file.tokens[end].line;
        declaration.end_column = file.tokens[end].column + 1;
    }

    using TokenFilter = std::function<bool(size_t)>;

    static TokenFilter followed_by(const SourceFile& file, std::vector<int> types)
    {
        return [&file, types](size_t i)
        {
            const int next = i + 1 < file.tokens.size() ? (int)file.tokens[i + 1].type : -1;
            return std::find(types.begin(), types.end(), next) != types.end();
        };
    }

    static TokenFilter preceded_by_word(const SourceFile& file, const std::string& word)
    {
        return [&file, word](size_t i)
        {
            return i > 0 && file.tokens[i - 1].type == TokenType_Identifier && file.tokens[i - 1].value == word;
        };
    }

    static TokenFilter preceded_by_at(const SourceFile& file)
    {
        return [&file](size_t i) { return i > 0 && file.tokens[i - 1].type == '@'; };
    }

    template <typename Node>
    static Declaration& add_top_level(
        SourceFile& file,
        Declaration::Kind kind,
        const Node& node,
        const ModuleScope* module_scope,
        const TokenFilter& accepts
    )
    {
        Declaration declaration = {
            .kind = kind,
            .is_pub = node.is_pub,
            .name = node.name,
            .qualified = qualify_name(module_scope, node.name),
            .module_path = module_scope ? module_scope->path : "",
            .file = &file
        };

        const int token = find_identifier(file, file.token_at_line(node.line), node.name, accepts);
        set_position(file, declaration, token, node.line);
        extend_to_body(file, declaration, token);
        file.declarations.push_back(std::move(declaration));

        return file.declarations.back();
    }

    static void build_type_declarations(SourceFile& file)
    {
        for (const auto& node : file.ast->structs)
        {
            const TokenFilter accepts = preceded_by_word(file, "struct");
            Declaration& declaration = add_top_level(file, Declaration::Struct, *node, node->module_scope, accepts);
            declaration.struct_declaration = node.get();
        }

        for (const auto& node : file.ast->enums)
        {
            const TokenFilter accepts = preceded_by_word(file, "enum");
            Declaration& declaration = add_top_level(file, Declaration::Enum, *node, node->module_scope, accepts);
            declaration.enum_declaration = node.get();
            declaration.type = node->base_type.get();
        }

        for (const auto& node : file.ast->aliases)
        {
            const TokenFilter accepts = preceded_by_word(file, "typename");
            Declaration& declaration = add_top_level(file, Declaration::Alias, *node, node->module_scope, accepts);
            declaration.alias = node.get();
            declaration.type = node->target.get();
        }
    }

    static void build_value_declarations(SourceFile& file)
    {
        for (const auto& node : file.ast->globals)
        {
            const TokenFilter accepts = followed_by(file, {'=', ';', '@'});
            Declaration& declaration = add_top_level(file, Declaration::Global, *node, node->module_scope, accepts);
            declaration.global = node.get();
            declaration.type = node->type.get();
        }

        for (const auto& node : file.ast->attribute_definitions)
        {
            const TokenFilter accepts = preceded_by_at(file);
            Declaration& declaration = add_top_level(file, Declaration::AttributeDefinition, *node, nullptr, accepts);
            declaration.attribute_definition = node.get();
        }

        for (const auto& node : file.ast->procedures)
        {
            const TokenFilter accepts = followed_by(file, {'(', '<'});
            Declaration& declaration = add_top_level(file, Declaration::Procedure, *node, node->module_scope, accepts);
            declaration.procedure = node.get();
            declaration.type = node->return_type.get();
        }
    }

    static size_t token_after_name(const SourceFile& file, const Declaration& declaration)
    {
        const size_t line_start = file.token_at_line(declaration.line);
        const int name_token = find_identifier(file, line_start, declaration.name);

        return name_token >= 0 ? name_token + 1 : line_start;
    }

    static size_t body_start(const SourceFile& file, const Declaration& declaration)
    {
        size_t cursor = token_after_name(file, declaration);
        while (cursor < file.tokens.size() && file.tokens[cursor].type != '{')
            cursor++;

        return cursor;
    }

    static Declaration& add_member(
        SourceFile& file,
        int owner_index,
        Declaration::Kind kind,
        const std::string& name,
        size_t& cursor,
        const TokenFilter& accepts
    )
    {
        const Declaration& owner = file.declarations[owner_index];
        Declaration declaration = {
            .kind = kind,
            .is_pub = owner.is_pub,
            .name = name,
            .qualified = owner.qualified + "." + name,
            .module_path = owner.module_path,
            .file = &file,
            .parent = owner_index
        };

        const int token = find_identifier(file, cursor, name, accepts);
        set_position(file, declaration, token, owner.line);

        if (token >= 0)
            cursor = token + 1;

        file.declarations.push_back(std::move(declaration));

        return file.declarations.back();
    }

    static void build_members(SourceFile& file, int owner_index)
    {
        const StructDeclaration* struct_declaration = file.declarations[owner_index].struct_declaration;
        const EnumDeclaration* enum_declaration = file.declarations[owner_index].enum_declaration;
        size_t cursor = body_start(file, file.declarations[owner_index]);

        if (struct_declaration)
        {
            const TokenFilter accepts = followed_by(file, {';', '=', '@'});

            for (const auto& field : struct_declaration->fields)
            {
                Declaration& declaration =
                    add_member(file, owner_index, Declaration::Field, field->name, cursor, accepts);

                declaration.field = field.get();
                declaration.type = field->type.get();
            }
        }

        if (enum_declaration)
        {
            const TokenFilter accepts = followed_by(file, {',', '}', '=', '('});

            for (const auto& value : enum_declaration->values)
                add_member(file, owner_index, Declaration::EnumValue, value.name, cursor, accepts).value = &value;
        }
    }

    void build_procedure_scope(SourceFile& file, int owner_index)
    {
        const Declaration& owner = file.declarations[owner_index];
        const int scope_index = (int)file.procedures.size();

        ProcedureScope scope = {
            .declaration_index = owner_index,
            .start_line = std::min((int)owner.procedure->line, owner.line),
            .end_line = owner.end_line
        };

        const TokenFilter accepts = followed_by(file, {',', ')', '='});
        size_t cursor = token_after_name(file, owner);

        for (const auto& parameter : owner.procedure->parameters)
        {
            Declaration declaration = {
                .kind = Declaration::Parameter,
                .name = parameter.name,
                .file = &file,
                .parameter = &parameter,
                .type = parameter.type.get(),
                .scope = scope_index
            };

            const int token = find_identifier(file, cursor, parameter.name, accepts);
            set_position(file, declaration, token, owner.line);

            if (token >= 0)
                cursor = token + 1;

            scope.locals.push_back(std::move(declaration));
        }

        if (owner.procedure->body)
            collect_locals(file, owner.procedure->body.get(), scope, scope_index);

        file.procedures.push_back(std::move(scope));
    }

    void build_declarations(SourceFile& file)
    {
        file.declarations.clear();
        file.procedures.clear();

        if (!file.ast)
            return;

        build_type_declarations(file);
        build_value_declarations(file);

        const int top_level_count = (int)file.declarations.size();
        for (int i = 0; i < top_level_count; i++)
            build_members(file, i);

        for (int i = 0; i < top_level_count; i++)
            if (file.declarations[i].kind == Declaration::Procedure)
                build_procedure_scope(file, i);
    }

    void add_local(SourceFile& file, const VariableDeclaration* variable, ProcedureScope& scope, int scope_index)
    {
        Declaration declaration = {
            .kind = Declaration::Local,
            .name = variable->name,
            .file = &file,
            .variable = variable,
            .type = variable->type.get(),
            .scope = scope_index
        };

        const size_t from = file.token_at_line((int)variable->line - 1);
        const int token = find_identifier(file, from, variable->name, followed_by(file, {'=', ';'}));
        set_position(file, declaration, token, variable->line);
        scope.locals.push_back(std::move(declaration));
    }

    void collect_locals(SourceFile& file, const StatementNode* statement, ProcedureScope& scope, int scope_index)
    {
        auto collect = [&](const auto& child) { collect_locals(file, child.get(), scope, scope_index); };

        auto add_condition = [&](const auto& condition)
        {
            add_condition_bindings(file, condition.get(), scope, scope_index);
        };

        if (auto* block_statement = dynamic_cast<const BlockStatement*>(statement))
        {
            for (const auto& child : block_statement->statements)
                collect(child);
        }
        else if (auto* variable_declaration = dynamic_cast<const VariableDeclaration*>(statement))
            add_local(file, variable_declaration, scope, scope_index);
        else if (auto* if_statement = dynamic_cast<const IfStatement*>(statement))
        {
            add_condition(if_statement->condition);
            collect(if_statement->then_branch);
            collect(if_statement->else_branch);
        }
        else if (auto* while_statement = dynamic_cast<const WhileStatement*>(statement))
        {
            add_condition(while_statement->condition);
            collect(while_statement->then_branch);
        }
        else if (auto* do_while_statement = dynamic_cast<const DoWhileStatement*>(statement))
            collect(do_while_statement->then_branch);
        else if (auto* for_statement = dynamic_cast<const ForStatement*>(statement))
        {
            if (for_statement->initializer_declaration)
                add_local(file, for_statement->initializer_declaration.get(), scope, scope_index);

            add_condition(for_statement->condition);
            collect(for_statement->body);
        }
        else if (auto* match_statement = dynamic_cast<const MatchStatement*>(statement))
        {
            for (const auto& match_case : match_statement->cases)
            {
                add_match_bindings(file, *match_case, scope, scope_index);
                collect(match_case->body);
            }
        }
    }

    void add_match_bindings(SourceFile& file, const MatchCase& match_case, ProcedureScope& scope, int scope_index)
    {
        auto* access = match_case.values.empty() ? nullptr : dynamic_cast<const MemberAccess*>(match_case.values[0].get());
        if (match_case.has_bindings && access)
            add_bindings(file, access, match_case.bindings, scope, scope_index);
    }

    void add_condition_bindings(SourceFile& file, const ExpressionNode* condition, ProcedureScope& scope, int scope_index)
    {
        std::vector<const CallExpression*> patterns;
        find_condition_patterns(condition, patterns);

        for (const auto* call : patterns)
        {
            std::vector<std::string> names;

            for (const auto& argument : call->arguments)
            {
                auto* id = pattern_binding(argument.get());
                names.push_back(id ? id->name : "");
            }

            add_bindings(file, static_cast<const MemberAccess*>(call->callee.get()), names, scope, scope_index);
        }
    }

    static const ::EnumValue* find_enum_value(
        const SourceFile& file,
        const std::string& enum_name,
        const std::string& value_name
    )
    {
        if (!file.ast)
            return nullptr;

        for (const auto& enum_declaration : file.ast->enums)
        {
            if (enum_declaration->name != enum_name)
                continue;

            for (const auto& value : enum_declaration->values)
                if (value.name == value_name)
                    return &value;
        }

        return nullptr;
    }

    const ::EnumValue* find_enum_value_declaration(const SourceFile& current_file, const MemberAccess* access) const
    {
        auto* id = dynamic_cast<const Identifier*>(access->object.get());
        if (!id)
            return nullptr;

        const std::string enum_name = id->name.substr(id->name.rfind('.') + 1);
        if (const ::EnumValue* value = find_enum_value(current_file, enum_name, access->member))
            return value;

        for (const auto& [key, project] : m_projects)
            for (const auto& [path, file] : project->files)
                if (const ::EnumValue* value = find_enum_value(*file, enum_name, access->member))
                    return value;

        return nullptr;
    }

    static const TypeNode* payload_type(const ::EnumValue* value, size_t index)
    {
        return value && index < value->payload.size() ? value->payload[index].get() : nullptr;
    }

    const TypeNode* local_type(const Declaration& declaration) const
    {
        if (declaration.type || !declaration.pattern)
            return declaration.type;

        const ::EnumValue* value = find_enum_value_declaration(*declaration.file, declaration.pattern);

        return payload_type(value, declaration.pattern_index);
    }

    static bool is_pattern_name(const SourceFile& file, size_t token_index)
    {
        auto type_at = [&](size_t i) { return i < file.tokens.size() ? (int)file.tokens[i].type : -1; };
        const int next = type_at(token_index + 1);

        int previous = token_index > 0 ? type_at(token_index - 1) : -1;
        if (previous == '&' && token_index > 1)
            previous = type_at(token_index - 2);

        return (previous == '(' || previous == ',') && (next == ',' || next == ')');
    }

    void add_bindings(
        SourceFile& file,
        const MemberAccess* access,
        const std::vector<std::string>& bindings,
        ProcedureScope& scope,
        int scope_index
    )
    {
        const ::EnumValue* value = find_enum_value_declaration(file, access);
        size_t cursor = file.token_at_line((int)access->line - 1);

        for (size_t i = 0; i < bindings.size(); i++)
        {
            if (bindings[i].empty())
                continue;

            Declaration declaration = {
                .kind = Declaration::Local,
                .name = bindings[i],
                .file = &file,
                .type = payload_type(value, i),
                .pattern = access,
                .pattern_index = i,
                .scope = scope_index
            };

            const int token = find_identifier(file, cursor, declaration.name,
                [&file](size_t token_index) { return is_pattern_name(file, token_index); });

            set_position(file, declaration, token, access->line);

            if (token >= 0)
                cursor = token + 1;

            if (declaration.name != "_")
                scope.locals.push_back(std::move(declaration));
        }
    }

    static int block_end_line(const SourceFile& file, int line, int fallback)
    {
        int depth = 0;

        for (int i = (int)file.token_at_line(line) - 1; i >= 0; i--)
        {
            int token_type = file.tokens[i].type;
            if (token_type == '}')
                depth++;
            else if (token_type == '{' && depth-- == 0)
                return file.tokens[match_forward(file, i)].line;
        }

        return fallback;
    }

    std::vector<SourceFile*> all_files(Project* project)
    {
        std::vector<SourceFile*> out;
        ensure_indexed(*m_builtin);
        out.push_back(m_builtin.get());

        if (project)
            for (auto& [path, file] : project->files)
            {
                ensure_indexed(*file);
                out.push_back(file.get());
            }

        return out;
    }

    static const ModuleScope& scope_of(const SourceFile& file)
    {
        static const ModuleScope empty;
        return file.ast && file.ast->scope ? *file.ast->scope : empty;
    }

    const ModuleAST* find_module(const std::vector<SourceFile*>& files, const std::string& path)
    {
        for (SourceFile* file : files)
        {
            if (file->module != path)
                continue;

            ensure_indexed(*file);

            return file->ast.get();
        }

        return nullptr;
    }

    const ModuleScope& full_scope(const std::vector<SourceFile*>& files, SourceFile& file)
    {
        if (!file.ast || !file.ast->scope)
            return scope_of(file);

        auto find = [&](const std::string& path) { return find_module(files, path); };
        auto ignore_conflict = [](const auto&...) {};
        inherit_module_usings(*file.ast, find, ignore_conflict);

        return scope_of(file);
    }

    struct Context
    {
        Project* project = nullptr;
        SourceFile* file = nullptr;
        std::vector<SourceFile*> files;
        const ModuleScope* file_scope = nullptr;
        std::shared_ptr<ModuleScope> block_scope;
        const ModuleScope* scope = nullptr;
        int line = 0;
        size_t offset = 0;
    };

    void enter_file(Context& context, SourceFile& file)
    {
        context.file = &file;
        context.file_scope = &full_scope(context.files, file);
        context.scope = context.file_scope;
    }

    void enter_blocks_at(Context& context, size_t offset)
    {
        context.scope = context.file_scope;

        auto find = [&](const std::string& path) { return find_module(context.files, path); };
        auto ignore_conflict = [](const auto&...) {};

        for (const auto& block : context.file->block_usings)
        {
            if (offset <= block.start_offset || offset > block.end_offset)
                continue;

            auto scope = std::make_shared<ModuleScope>(*context.scope);

            for (const auto& use : block.usings)
                scope->bring_in(use->name, use->alias);

            inherit_usings(*scope, block.usings, find, ignore_conflict);
            context.block_scope = std::move(scope);
            context.scope = context.block_scope.get();
        }
    }

    Context make_context(const Json& parameters)
    {
        Context context;
        context.file = file_for(parameters["textDocument"]["uri"].as_string(), &context.project);
        context.files = all_files(context.project);
        ensure_indexed(*context.file);
        enter_file(context, *context.file);

        if (parameters.has("position"))
        {
            context.offset = position_to_offset(*context.file, parameters["position"]);
            context.line = parameters["position"]["line"].as_int() + 1;
            enter_blocks_at(context, context.offset);
        }

        return context;
    }

    int rank(const Context& context, const Declaration& declaration) const
    {
        const bool is_same_module =
            !declaration.module_path.empty() && declaration.module_path == context.scope->path;

        if (declaration.file == context.file || is_same_module)
            return RANK_OWN;

        if (!declaration.is_pub)
            return RANK_HIDDEN;

        const bool is_open = declaration.module_path.empty() || context.scope->opens(declaration.module_path);

        return is_open ? RANK_VISIBLE : RANK_HIDDEN;
    }

    std::vector<const Declaration*> find_top_level(
        const Context& context,
        const std::string& name,
        const std::function<bool(const Declaration&)>& filter = nullptr
    )
    {
        std::string module;
        std::string plain = name;

        if (size_t dot = name.rfind('.'); dot != std::string::npos)
        {
            module = context.scope->module_called(name.substr(0, dot));

            plain = name.substr(dot + 1);
        }

        return find_in_module(context, module, plain, filter);
    }

    std::vector<const Declaration*> find_in_module(
        const Context& context,
        const std::string& module,
        const std::string& plain,
        const std::function<bool(const Declaration&)>& filter = nullptr
    )
    {
        std::vector<std::pair<int, const Declaration*>> hits;

        for (SourceFile* file : context.files)
            for (const auto& declaration : file->declarations)
            {
                if (declaration.parent >= 0 || declaration.name != plain)
                    continue;

                if (filter && !filter(declaration))
                    continue;

                if (!module.empty() && declaration.module_path != module)
                    continue;

                const int score = module.empty() ? rank(context, declaration) : RANK_OWN;
                hits.push_back({score, &declaration});
            }

        std::stable_sort(hits.begin(), hits.end(), [](auto& left, auto& right) { return left.first > right.first; });
        std::vector<const Declaration*> out;

        for (auto& [rank, declaration] : hits)
            if (rank == hits.front().first)
                out.push_back(declaration);

        return out;
    }

    const ProcedureScope* enclosing_procedure(const SourceFile& file, int line) const
    {
        const ProcedureScope* best = nullptr;

        for (const auto& scope : file.procedures)
            if (scope.start_line <= line && line <= scope.end_line && (!best || scope.start_line >= best->start_line))
                best = &scope;

        return best;
    }

    const Declaration* find_local(const SourceFile& file, int line, int column, const std::string& name) const
    {
        const ProcedureScope* scope = enclosing_procedure(file, line);
        if (!scope)
            return nullptr;

        const Declaration* best = nullptr;

        for (const auto& declaration : scope->locals)
        {
            bool before = declaration.kind == Declaration::Parameter || declaration.line < line ||
                (declaration.line == line && declaration.column <= column);

            if (declaration.name == name && before)
                best = &declaration;
        }

        return best;
    }

    static std::vector<const Declaration*> members(const Declaration& owner)
    {
        std::vector<const Declaration*> out;
        const SourceFile* file = owner.file;
        int index = (int)(&owner - file->declarations.data());

        for (const auto& declaration : file->declarations)
            if (declaration.parent == index)
                out.push_back(&declaration);

        return out;
    }

    static bool is_type_declaration(const Declaration& declaration)
    {
        return declaration.kind == Declaration::Struct || declaration.kind == Declaration::Enum ||
            declaration.kind == Declaration::Alias;
    }

    const Declaration* resolve_type_declaration(const Context& context, TypeRef& type, int depth = 0)
    {
        if (!type.valid || type.name == ".." || type.name == "fn" || depth > MAX_ALIAS_DEPTH)
            return nullptr;

        const auto hits = find_top_level(context, type.name, is_type_declaration);
        if (hits.empty())
            return nullptr;

        const Declaration* declaration = hits.front();
        if (declaration->kind != Declaration::Alias)
            return declaration;

        TypeRef target = from_node(declaration->type);
        target.pointer += type.pointer;
        target.dimensions += type.dimensions;
        type = target;

        return resolve_type_declaration(context, type, depth + 1);
    }

    static Bindings bindings_for(const Declaration& candidate, const TypeRef& type)
    {
        Bindings bindings;

        if (!candidate.struct_declaration)
            return bindings;

        for (size_t i = 0; i < candidate.struct_declaration->generic_parameters.size() && i < type.arguments.size(); i++)
            bindings[candidate.struct_declaration->generic_parameters[i]] = type.arguments[i];

        return bindings;
    }

    TypeRef value_type(const Declaration& declaration, const Bindings& bindings = {})
    {
        if (declaration.kind == Declaration::EnumValue)
            return named_type(declaration.file->declarations[declaration.parent].qualified);

        const bool is_variadic = declaration.kind == Declaration::Parameter && declaration.parameter &&
            declaration.parameter->is_variadic;

        if (!is_variadic)
            return from_node(local_type(declaration), bindings);

        TypeRef slice = named_type("..");
        slice.arguments.push_back(from_node(declaration.type, bindings));

        return slice;
    }

    struct Segment
    {
        enum Kind { Name, Call, Index } kind;
        int token = -1;
        std::string name;
    };

    static int skip_type_arguments_back(const SourceFile& file, int cursor)
    {
        if (cursor < 0 || file.tokens[cursor].type != '>')
            return cursor;

        const int open_angle = match_backward(file, cursor, '<', {';', '{', '}'});

        return open_angle > 0 ? open_angle - 1 : cursor;
    }

    static bool read_bracket_segment(const SourceFile& file, int& cursor, std::vector<Segment>& segments)
    {
        const bool is_index = file.tokens[cursor].type == ']';
        const int open = match_backward(file, cursor, is_index ? '[' : '(');
        if (open < 0)
            return false;

        segments.push_back({is_index ? Segment::Index : Segment::Call, open, ""});
        cursor = is_index ? open - 1 : skip_type_arguments_back(file, open - 1);

        return true;
    }

    static bool skip_dot_back(const SourceFile& file, int& cursor)
    {
        if (cursor < 1 || file.tokens[cursor].type != '.' || file.tokens[cursor - 1].type == '.')
            return false;

        cursor--;

        return true;
    }

    std::vector<Segment> read_chain(const SourceFile& file, int end)
    {
        std::vector<Segment> segments;

        int cursor = end - 1;
        while (cursor >= 0)
        {
            const Token& token = file.tokens[cursor];
            if (token.type == ']' || token.type == ')')
            {
                if (!read_bracket_segment(file, cursor, segments))
                    break;

                continue;
            }

            if (token.type != TokenType_Identifier)
                break;

            segments.push_back({Segment::Name, cursor, std::string(token.value)});

            cursor--;
            if (!skip_dot_back(file, cursor))
                break;
        }

        std::reverse(segments.begin(), segments.end());

        while (!segments.empty() && segments.front().kind != Segment::Name)
            segments.erase(segments.begin());

        return segments;
    }

    static std::string chain_name(const std::vector<Segment>& segments)
    {
        std::string name;

        for (const auto& segment : segments)
            if (segment.kind == Segment::Name)
                name += (name.empty() ? "" : ".") + segment.name;

        return name;
    }

    static Thing procedure_result(const std::vector<const Declaration*>& procedures)
    {
        for (const Declaration* declaration : procedures)
            if (declaration->kind == Declaration::Procedure && declaration->type)
                return Thing::of_type(from_node(declaration->type));

        return {};
    }

    Thing describe(const std::vector<const Declaration*>& hits, bool called)
    {
        if (hits.empty())
            return {};

        const Declaration* declaration = hits.front();
        if (declaration->kind == Declaration::Global)
            return Thing::of_type(value_type(*declaration));

        if (declaration->kind == Declaration::Procedure && called)
            return procedure_result(hits);

        if (declaration->kind != Declaration::Enum)
            return {};

        return {.kind = Thing::EnumType, .declaration = declaration};
    }

    static const Declaration* find_member(const Declaration& owner, const std::string& name)
    {
        for (const Declaration* declaration : members(owner))
            if (declaration->name == name)
                return declaration;

        return nullptr;
    }

    static Thing slice_member(const TypeRef& slice, const std::string& name)
    {
        if (name == "len")
            return Thing::of_type(named_type("usize"));

        Thing result;
        result.type.valid = true;

        if (name != "data" || slice.arguments.empty())
            return result;

        result = Thing::of_type(slice.arguments[0]);
        result.type.pointer++;

        return result;
    }

    Thing member(
        const Context& context,
        const Thing& thing,
        const std::string& name,
        bool called,
        std::vector<const Declaration*>& out_declarations
    )
    {
        if (thing.kind == Thing::None)
            return {};

        if (thing.kind == Thing::Module)
        {
            out_declarations = find_in_module(context, thing.module, name);
            return describe(out_declarations, called);
        }

        if (thing.kind == Thing::Value && thing.type.name == "..")
            return slice_member(thing.type, name);

        TypeRef type = thing.type;
        const Declaration* owner = thing.declaration;

        if (thing.kind == Thing::Value)
            owner = resolve_type_declaration(context, type);

        if (!owner || (thing.kind == Thing::Value && owner->kind != Declaration::Struct))
            return {};

        const Declaration* declaration = find_member(*owner, name);
        if (!declaration)
            return {};

        out_declarations = {declaration};

        return Thing::of_type(value_type(*declaration, bindings_for(*owner, type)));
    }

    Thing head(
        const Context& context,
        const SourceFile& file,
        const Segment& segment,
        bool called,
        std::vector<const Declaration*>& out_declarations
    )
    {
        const Token& token = file.tokens[segment.token];
        const Declaration* local = called ? nullptr : find_local(file, token.line, token.column, segment.name);
        if (local)
        {
            out_declarations = {local};
            return Thing::of_type(value_type(*local));
        }

        out_declarations = find_top_level(context, segment.name);

        return describe(out_declarations, called);
    }

    size_t module_prefix(const Context& context, const SourceFile& file, const std::vector<Segment>& segments, Thing& out)
    {
        if (segments.empty() || segments[0].kind != Segment::Name)
            return 0;

        const Token& root = file.tokens[segments[0].token];
        if (find_local(file, root.line, root.column, segments[0].name))
            return 0;

        const auto hits = find_top_level(context, segments[0].name);

        const bool is_hidden = std::any_of(hits.begin(), hits.end(), [&](const Declaration* declaration)
        {
            return declaration->kind != Declaration::Procedure && rank(context, *declaration) >= RANK_VISIBLE;
        });

        size_t prefix_length = 0;
        std::string path;

        for (size_t i = 0; i < segments.size() && segments[i].kind == Segment::Name; i++)
        {
            path += (i ? "." : "") + segments[i].name;
            const std::string module(context.scope->module_called(path));
            if (!context.scope->aliases.count(path) && (is_hidden || !is_module(context, module)))
                continue;

            prefix_length = i + 1;
            out.kind = Thing::Module;
            out.module = module;
        }

        return prefix_length;
    }

    static bool is_module(const Context& context, const std::string& path)
    {
        return std::any_of(context.files.begin(), context.files.end(), [&](const SourceFile* file)
        {
            return file->module == path;
        });
    }

    static bool index_type(TypeRef& type)
    {
        if (type.name == ".." && !type.arguments.empty())
            type = TypeRef(type.arguments[0]);
        else if (type.dimensions > 0)
            type.dimensions--;
        else if (type.pointer > 0)
            type.pointer--;
        else
            return false;

        return true;
    }

    Thing evaluate(
        const Context& context,
        const SourceFile& file,
        const std::vector<Segment>& segments,
        std::vector<const Declaration*>& last_declarations
    )
    {
        Thing current;
        const size_t first = module_prefix(context, file, segments, current);
        for (size_t i = first; i < segments.size(); i++)
        {
            const Segment& segment = segments[i];
            if (segment.kind == Segment::Call)
                return {};

            if (segment.kind == Segment::Index)
            {
                if (current.kind != Thing::Value || !index_type(current.type))
                    return {};

                continue;
            }

            const bool called = i + 1 < segments.size() && segments[i + 1].kind == Segment::Call;
            last_declarations.clear();
            current = i == 0
                ? head(context, file, segment, called, last_declarations)
                : member(context, current, segment.name, called, last_declarations);

            if (called)
                i++;

            if (current.kind == Thing::None && i + 1 < segments.size())
                return {};
        }

        return current;
    }

    static const Declaration* find_declaration_at(const SourceFile& file, const Token& token)
    {
        auto is_here = [&](const Declaration& declaration)
        {
            return declaration.line == token.line && declaration.column == token.column;
        };

        for (const auto& declaration : file.declarations)
            if (is_here(declaration))
                return &declaration;

        for (const auto& scope : file.procedures)
            for (const auto& declaration : scope.locals)
                if (is_here(declaration))
                    return &declaration;

        return nullptr;
    }

    const Declaration* resolve_field_label(const Context& context, const SourceFile& file, int token_index)
    {
        const int previous = token_type(file, token_index - 1);
        const bool is_label = token_type(file, token_index + 1) == ':' && (previous == '{' || previous == ',');
        const int open = is_label ? enclosing_opening(file, token_index - 1) : -1;
        if (open <= 0 || file.tokens[open].type != '{')
            return nullptr;

        const bool has_type_arguments = file.tokens[open - 1].type == '>';
        const int name_end = has_type_arguments ? match_backward(file, open - 1, '<') : open;
        TypeRef type = named_type(chain_name(read_chain(file, name_end)));
        if (type.name.empty())
            return nullptr;

        const Declaration* owner = resolve_type_declaration(context, type);

        return owner ? find_member(*owner, std::string(file.tokens[token_index].value)) : nullptr;
    }

    std::vector<const Declaration*> resolve_token(const Context& context, SourceFile& file, int token_index)
    {
        if (token_type(file, token_index) != TokenType_Identifier)
            return {};

        const Token& token = file.tokens[token_index];
        if (const Declaration* declaration = find_declaration_at(file, token))
            return {declaration};

        if (const Declaration* field = resolve_field_label(context, file, token_index))
            return {field};

        if (token_type(file, token_index - 1) == '@')
            return find_top_level(context, std::string(token.value),
                [](const Declaration& declaration) { return declaration.kind == Declaration::AttributeDefinition; });

        std::vector<const Declaration*> declarations;
        evaluate(context, file, read_chain(file, token_index + 1), declarations);

        return declarations;
    }

    int token_at(const SourceFile& file, size_t offset) const
    {
        for (size_t i = 0; i < file.tokens.size(); i++)
        {
            const Token& token = file.tokens[i];
            if (token.offset > offset)
                break;

            if (token.type == TokenType_Identifier && offset <= token.offset + token.value.size())
                return (int)i;
        }

        return -1;
    }

    static const ASTNode* top_level_node(const Declaration& declaration)
    {
        switch (declaration.kind)
        {
            case Declaration::Procedure: return declaration.procedure;
            case Declaration::Struct: return declaration.struct_declaration;
            case Declaration::Enum: return declaration.enum_declaration;
            case Declaration::Global: return declaration.global;
            case Declaration::Alias: return declaration.alias;
            default: return nullptr;
        }
    }

    static std::optional<std::string> comment_text(const std::string& line)
    {
        const size_t start = line.find_first_not_of(" \t");
        if (start == std::string::npos || line.compare(start, 2, "//") != 0)
            return std::nullopt;

        std::string body = line.substr(start + 2);
        if (!body.empty() && body[0] == '/')
            body.erase(0, 1);

        if (!body.empty() && body[0] == ' ')
            body.erase(0, 1);

        return body;
    }

    static std::string doc_comment(const Declaration& declaration)
    {
        const ASTNode* node = top_level_node(declaration);
        int first_line = declaration.line;

        if (node && node->line > 0)
            first_line = std::min(first_line, (int)node->line);

        std::string text;

        for (int line = first_line - 1; line >= 1; line--)
        {
            const std::optional<std::string> comment = comment_text(declaration.file->line(line));
            if (!comment)
                break;

            text.insert(0, *comment + "\n");
        }

        return text;
    }

    static std::string default_to_string(const std::unique_ptr<ExpressionNode>& expression)
    {
        return expression ? " = " + expression_to_string(expression.get()) : "";
    }

    static std::string body_to_string(const std::vector<std::string>& lines)
    {
        std::string text = "\n{\n";

        for (size_t i = 0; i < lines.size(); i++)
            text += "    " + lines[i] + (i + 1 < lines.size() ? ",\n" : "\n");

        return text + "}";
    }

    static std::string struct_signature(const Declaration& declaration)
    {
        const StructDeclaration& node = *declaration.struct_declaration;

        std::vector<std::string> fields;
        for (const auto& field : node.fields)
        {
            const std::string name = type_to_string(field->type.get()) + " " + field->name;
            fields.push_back(name + attributes_to_string(field->attributes) + default_to_string(field->default_value));
        }

        return "struct " + declaration.qualified + generic_parameters_to_string(node) + attributes_to_string(node.attributes) +
            body_to_string(fields);
    }

    static std::string enum_signature(const Declaration& declaration)
    {
        const EnumDeclaration& node = *declaration.enum_declaration;

        std::vector<std::string> values;
        for (const auto& value : node.values)
            values.push_back(value.name + payload_to_string(value) + default_to_string(value.expression));

        const std::string base = node.base_type ? " : " + type_to_string(node.base_type.get()) : "";

        return "enum " + declaration.qualified + generic_parameters_to_string(node) + base +
            attributes_to_string(node.attributes) + body_to_string(values);
    }

    static std::string attribute_definition_signature(const Declaration& declaration)
    {
        const ::AttributeDefinition& node = *declaration.attribute_definition;
        std::string text = "attrdef @" + declaration.name;

        if (!node.parameters.empty())
            text += "(" + join(node.parameters, ", ", [](const std::string& parameter) { return parameter; }) + ")";

        return text + " =" + attributes_to_string(node.attributes);
    }

    std::string local_signature(const Declaration& declaration) const
    {
        if (declaration.variable)
            return "(local) " + type_to_string(declaration.type) + " " + declaration.name +
                default_to_string(declaration.variable->initializer);

        const TypeNode* type = local_type(declaration);

        return "(match binding) " + (type ? type_to_string(type) + " " : "") + declaration.name;
    }

    std::string declaration_signature(const Declaration& declaration) const
    {
        const std::string pub = declaration.is_pub ? "pub " : "";
        const std::string type = type_to_string(declaration.type);

        switch (declaration.kind)
        {
            case Declaration::Procedure:
                return procedure_signature(declaration.procedure);
            case Declaration::Struct:
                return pub + struct_signature(declaration);
            case Declaration::Enum:
                return pub + enum_signature(declaration);
            case Declaration::Global:
                return pub + type + " " + declaration.qualified + attributes_to_string(declaration.global->attributes) +
                    default_to_string(declaration.global->initializer);
            case Declaration::Alias:
                return pub + "typename " + declaration.qualified + " = " + type;
            case Declaration::AttributeDefinition:
                return pub + attribute_definition_signature(declaration);
            case Declaration::Field:
                return type + " " + declaration.qualified + attributes_to_string(declaration.field->attributes) +
                    default_to_string(declaration.field->default_value);
            case Declaration::EnumValue:
                return declaration.qualified + payload_to_string(*declaration.value) +
                    default_to_string(declaration.value->expression);
            case Declaration::Parameter:
                return "(parameter) " + parameter_to_string(*declaration.parameter);
            case Declaration::Local:
                return local_signature(declaration);
        }

        return declaration.name;
    }

    std::string hover_text(const Declaration& declaration) const
    {
        std::string markdown = code_block(declaration_signature(declaration));

        const std::string documentation = doc_comment(declaration);
        if (!documentation.empty())
            markdown += "\n" + documentation;

        const bool is_builtin = declaration.file->module == BUILTIN_MODULE_NAME;
        const std::string& module = scope_of(*declaration.file).path;

        if (is_builtin)
            markdown += "\n*builtin*";
        else if (declaration.scope < 0 && !module.empty())
            markdown += "\n*module* `" + module + "`";

        return markdown;
    }

    static std::string code_block(const std::string& code)
    {
        return "```flooflang\n" + code + "\n```\n";
    }

    static const std::set<std::string>& builtin_types(void)
    {
        static const std::set<std::string> types = {
            "void", "bool", "char", "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64",
            "usize", "ssize", "f32", "f64", "typeid", "any"
        };

        return types;
    }

    static const std::vector<std::string>& keywords(void)
    {
        static const std::vector<std::string> words = {
            "return", "break", "continue", "if", "else", "while", "do", "for", "match", "is", "new", "free",
            "sizeof", "typeof", "typeinfo", "true", "false", "null", "using", "struct", "enum", "pub",
            "extern", "typename", "attrdef", "require", "const", "volatile",
            "atomic_load", "atomic_store", "atomic_exchange", "atomic_compare_exchange", "atomic_add", "atomic_sub",
            "atomic_and", "atomic_or", "atomic_xor", "atomic_fence"
        };

        return words;
    }

    static const std::map<std::string, std::string>& builtin_attributes(void)
    {
        static const std::map<std::string, std::string> attributes = {
            {"align", "@align(N): align a declaration or field to N bytes"},
            {"callconv", "@callconv(name): calling convention (c, cdecl, stdcall, fastcall, vectorcall, thiscall, win64, sysv)"},
            {"feat", "@feat(FLAG): only compile the declaration when FLAG is set"},
            {"noreturn", "@noreturn: the function never returns"},
            {"inline", "@inline: always inline the function"},
            {"thread_local", "@thread_local: every thread gets its own copy of the global"},
            {"packed", "@packed: lay out the struct's fields with no padding"},
        };

        return attributes;
    }

    static Json make_token_range(const SourceFile& file, const Token& token)
    {
        return make_range(file, token.line, token.column, token.line, token.column + (int)token.value.size());
    }

    std::string declarations_hover(const std::vector<const Declaration*>& declarations) const
    {
        std::string markdown;

        for (size_t i = 0; i < declarations.size() && i < MAX_HOVER_DECLARATIONS; i++)
            markdown += (i ? "\n\n---\n\n" : "") + hover_text(*declarations[i]);

        if (declarations.size() > MAX_HOVER_DECLARATIONS)
            markdown += "\n\n*+" + std::to_string(declarations.size() - MAX_HOVER_DECLARATIONS) + " more overloads*";

        return markdown;
    }

    std::string slice_member_hover(const Context& context, const SourceFile& file, int token_index)
    {
        const std::string name(file.tokens[token_index].value);
        if (token_type(file, token_index - 1) != '.' || (name != "len" && name != "data"))
            return "";

        std::vector<const Declaration*> declarations;
        const Thing owner = evaluate(context, file, read_chain(file, token_index - 1), declarations);
        if (owner.kind != Thing::Value || owner.type.name != "..")
            return "";

        const Thing field = slice_member(owner.type, name);

        return code_block(field.type.to_string() + " " + name) + "variadic slice member";
    }

    std::string token_hover(const Context& context, SourceFile& file, int token_index)
    {
        const std::string name(file.tokens[token_index].value);

        const auto declarations = resolve_token(context, file, token_index);
        if (!declarations.empty())
            return declarations_hover(declarations);

        if (token_type(file, token_index - 1) == '@' && builtin_attributes().count(name))
            return code_block("@" + name) + builtin_attributes().at(name);

        if (builtin_types().count(name))
            return code_block(name) + "builtin type";

        return slice_member_hover(context, file, token_index);
    }

    Json hover(const Json& parameters)
    {
        Context context = make_context(parameters);
        SourceFile& file = *context.file;
        const int token_index = token_at(file, context.offset);
        const std::string markdown = token_index < 0 ? "" : token_hover(context, file, token_index);
        if (markdown.empty())
            return Json();

        Json result;
        result.set("contents", markdown_content(markdown)).set("range", make_token_range(file, file.tokens[token_index]));

        return result;
    }

    static Json markdown_content(const std::string& markdown)
    {
        Json content;
        content.set("kind", "markdown").set("value", markdown);

        return content;
    }

    static bool precedes_using_path(const SourceFile& file, int token)
    {
        if (is_word(file, token, "using"))
            return true;

        return token_type(file, token) == '=' && token_type(file, token - 1) == TokenType_Identifier &&
            is_word(file, token - 2, "using");
    }

    static std::string used_module_at(const SourceFile& file, int token_index)
    {
        auto follows_name_and_dot = [&](int token)
        {
            return token_type(file, token - 1) == '.' && token_type(file, token - 2) == TokenType_Identifier;
        };

        int path_start = token_index;
        while (follows_name_and_dot(path_start))
            path_start -= 2;

        if (!precedes_using_path(file, path_start - 1))
            return "";

        const bool is_alias = token_type(file, path_start + 1) == '=';
        if (is_alias)
            path_start += 2;

        std::string module;

        for (size_t i = path_start; i < file.tokens.size(); i++)
        {
            if (file.tokens[i].type == ';')
                break;

            module += token_text(file.tokens[i]);
        }

        return module;
    }

    Json module_locations(Project& project, const std::string& module)
    {
        Json out = Json::array();

        for (auto& [path, file] : project.files)
        {
            ensure_indexed(*file);

            if (scope_of(*file).path != module)
                continue;

            Json location;
            location.set("uri", path_to_uri(path)).set("range", make_range(*file, 1, 0, 1, 0));
            out.push(location);
        }

        return out;
    }

    Json definition(const Json& parameters)
    {
        Context context = make_context(parameters);
        SourceFile& file = *context.file;
        const int token_index = token_at(file, context.offset);

        const std::string module = token_index < 0 ? "" : used_module_at(file, token_index);
        if (!module.empty() && context.project)
        {
            Json locations = module_locations(*context.project, module);
            if (locations.size() > 0)
                return locations;
        }

        Json out = Json::array();

        for (const Declaration* declaration : resolve_token(context, file, token_index))
            if (!declaration->file->path.empty())
                out.push(declaration_location(*declaration));

        return out;
    }

    static std::vector<SourceFile*> files_to_search(
        const Context& context,
        const Declaration& target,
        SourceFile* only_file
    )
    {
        if (target.kind == Declaration::Parameter || target.kind == Declaration::Local)
            return {const_cast<SourceFile*>(target.file)};

        if (only_file)
            return {only_file};

        return context.files;
    }

    bool refers_to(const Context& context, SourceFile& file, int token_index, const Declaration& target)
    {
        const auto declarations = resolve_token(context, file, token_index);

        return std::any_of(declarations.begin(), declarations.end(),
            [&](const Declaration* declaration) { return declaration->same_as(target); });
    }

    std::vector<std::pair<SourceFile*, int>> find_references(
        Context& context,
        const Declaration& target,
        SourceFile* only_file = nullptr
    )
    {
        std::vector<std::pair<SourceFile*, int>> out;

        for (SourceFile* file : files_to_search(context, target, only_file))
        {
            if (file->path.empty())
                continue;

            Context file_context = context;
            enter_file(file_context, *file);

            int start_token = 0;
            int end_token = (int)file->tokens.size();

            if (target.scope >= 0)
            {
                const ProcedureScope& scope = file->procedures[target.scope];
                start_token = (int)file->token_at_line(scope.start_line);
                end_token = (int)file->token_at_line(scope.end_line + 1);
            }

            for (int i = start_token; i < end_token; i++)
            {
                if (!is_word(*file, i, target.name))
                    continue;

                enter_blocks_at(file_context, file->tokens[i].offset);

                if (refers_to(file_context, *file, i, target))
                    out.push_back({file, i});
            }
        }

        return out;
    }

    static bool is_declared_at(const Declaration& declaration, const SourceFile* file, const Token& token)
    {
        return file == declaration.file && token.line == declaration.line && token.column == declaration.column;
    }

    Json references(const Json& parameters)
    {
        Context context = make_context(parameters);
        const int token_index = token_at(*context.file, context.offset);
        const auto declarations = resolve_token(context, *context.file, token_index);
        Json out = Json::array();

        if (declarations.empty())
            return out;

        const bool include_declaration = parameters["context"]["includeDeclaration"].as_bool(true);

        const Declaration& target = *declarations.front();
        for (auto& [file, i] : find_references(context, target))
        {
            const Token& token = file->tokens[i];
            if (!include_declaration && is_declared_at(target, file, token))
                continue;

            Json location;
            location.set("uri", path_to_uri(file->path)).set("range", make_token_range(*file, token));
            out.push(location);
        }

        return out;
    }

    Json document_highlight(const Json& parameters)
    {
        Context context = make_context(parameters);
        SourceFile& file = *context.file;
        const auto declarations = resolve_token(context, file, token_at(file, context.offset));
        Json out = Json::array();

        if (declarations.empty())
            return out;

        const Declaration& target = *declarations.front();
        for (auto& [other, i] : find_references(context, target, &file))
        {
            if (other != &file)
                continue;

            const Token& token = file.tokens[i];
            Json highlight;
            highlight.set("range", make_token_range(file, token))
                .set("kind", is_declared_at(target, other, token) ? HIGHLIGHT_WRITE : HIGHLIGHT_READ);

            out.push(highlight);
        }

        return out;
    }

    Json prepare_rename(const Json& parameters)
    {
        Context context = make_context(parameters);
        SourceFile& file = *context.file;
        const int token_index = token_at(file, context.offset);
        const auto declarations = resolve_token(context, file, token_index);
        if (declarations.empty())
            return Json();

        const SourceFile& owner = *declarations.front()->file;
        if (owner.module == BUILTIN_MODULE_NAME || owner.path.empty())
            return Json();

        const Token& token = file.tokens[token_index];
        Json result;
        result.set("range", make_token_range(file, token)).set("placeholder", std::string(token.value));

        return result;
    }

    static bool is_identifier(const std::string& name)
    {
        return !name.empty() && !std::isdigit((unsigned char)name[0]) &&
            std::all_of(name.begin(), name.end(), is_identifier_char);
    }

    Json make_rename_changes(Context& context, const Declaration& target, const std::string& new_name)
    {
        std::map<std::string, Json> edits;

        for (auto& [file, i] : find_references(context, target))
        {
            Json edit;
            edit.set("range", make_token_range(*file, file->tokens[i])).set("newText", new_name);
            edits[path_to_uri(file->path)].push(edit);
        }

        Json changes = Json::object();

        for (auto& [uri, list] : edits)
            changes.set(uri, list);

        return changes;
    }

    void rename(const Json& id, const Json& parameters)
    {
        Context context = make_context(parameters);
        SourceFile& file = *context.file;
        const auto declarations = resolve_token(context, file, token_at(file, context.offset));
        const std::string new_name = parameters["newName"].as_string();

        if (declarations.empty())
            return send_error(id, ERROR_REQUEST_FAILED, "Nothing to rename here");

        if (declarations.front()->file->module == BUILTIN_MODULE_NAME)
            return send_error(id, ERROR_REQUEST_FAILED, "Builtin declarations cannot be renamed");

        if (!is_identifier(new_name))
            return send_error(id, ERROR_REQUEST_FAILED, "'" + new_name + "' is not a valid identifier");

        Json result;
        result.set("changes", make_rename_changes(context, *declarations.front(), new_name));
        reply(id, result);
    }

    static CompletionKind completion_kind(const Declaration& declaration)
    {
        switch (declaration.kind)
        {
            case Declaration::Procedure: return CompletionKind_Function;
            case Declaration::Struct: return CompletionKind_Struct;
            case Declaration::Enum: return CompletionKind_Enum;
            case Declaration::Alias: return CompletionKind_TypeParameter;
            case Declaration::AttributeDefinition: return CompletionKind_Keyword;
            case Declaration::Field: return CompletionKind_Field;
            case Declaration::EnumValue: return CompletionKind_EnumMember;
            case Declaration::Global:
            case Declaration::Parameter:
            case Declaration::Local: return CompletionKind_Variable;
        }

        return CompletionKind_Text;
    }

    static std::string completion_detail(const Declaration& declaration)
    {
        switch (declaration.kind)
        {
            case Declaration::Procedure: return procedure_signature(declaration.procedure, nullptr, false);
            case Declaration::Struct: return "struct " + declaration.qualified;
            case Declaration::Enum: return "enum " + declaration.qualified;
            case Declaration::Alias: return "typename = " + type_to_string(declaration.type);
            case Declaration::EnumValue: return declaration.qualified;
            case Declaration::AttributeDefinition: return "attrdef";
            default: return type_to_string(declaration.type);
        }
    }

    static Json make_completion(const std::string& label, CompletionKind kind, const std::string& detail)
    {
        Json item;
        item.set("label", label).set("kind", kind).set("detail", detail);

        return item;
    }

    static Json completion_for(const Declaration& declaration, const std::string& sort_prefix)
    {
        Json item = make_completion(declaration.name, completion_kind(declaration), completion_detail(declaration));
        item.set("sortText", sort_prefix + declaration.name);

        const std::string documentation = doc_comment(declaration);
        if (!documentation.empty())
            item.set("documentation", markdown_content(documentation));

        return item;
    }

    struct CompletionList
    {
        Json items = Json::array();
        std::set<std::string> seen;

        void add(Json item)
        {
            const std::string kind = std::to_string(item["kind"].as_int());
            const std::string key = item["label"].as_string() + "\x1f" + kind + "\x1f" + item["detail"].as_string();
            if (seen.insert(key).second)
                items.push(std::move(item));
        }
    };

    static bool in_string_or_comment(const Context& context)
    {
        const SourceFile& file = *context.file;
        const std::string line = file.line(context.line);
        const int column = (int)(context.offset - file.offset(context.line, 0));
        const int end = std::min(column, (int)line.size()) - 1;

        bool in_string = false;

        for (int i = 0; i < end; i++)
        {
            if (line[i] == '"' && (i == 0 || line[i - 1] != '\\'))
                in_string = !in_string;

            if (!in_string && line[i] == '/' && line[i + 1] == '/')
                return true;
        }

        return in_string;
    }

    static int tokens_before(const SourceFile& file, size_t offset)
    {
        int count = 0;
        while (count < (int)file.tokens.size() && file.tokens[count].offset < offset)
            count++;

        return count;
    }

    static int completed_tokens_before(const SourceFile& file, size_t offset)
    {
        const int count = tokens_before(file, offset);
        if (count == 0 || file.tokens[count - 1].type != TokenType_Identifier)
            return count;

        const Token& last = file.tokens[count - 1];
        const bool is_being_typed = last.offset + last.value.size() >= offset;

        return is_being_typed ? count - 1 : count;
    }

    static std::optional<std::string> typed_using_path(const SourceFile& file, int end)
    {
        int cursor = end - 1;
        while (cursor >= 1 && file.tokens[cursor].type == '.' && file.tokens[cursor - 1].type == TokenType_Identifier)
            cursor -= 2;

        if (!precedes_using_path(file, cursor))
            return std::nullopt;

        std::string typed;

        for (int i = cursor + 1; i < end; i++)
            typed += token_text(file.tokens[i]);

        return typed;
    }

    void complete_using(const Context& context, const std::string& typed, CompletionList& list) const
    {
        std::set<std::string> modules;

        for (const SourceFile* file : context.files)
            modules.insert(scope_of(*file).path);

        modules.erase("");
        modules.erase(context.scope->path);

        for (const auto& module : modules)
            if (module.rfind(typed, 0) == 0)
                list.add(make_completion(module.substr(typed.size()), CompletionKind_Module, "module " + module));
    }

    static void complete_module_parts(const Context& context, const std::string& path, CompletionList& list)
    {
        std::set<std::string> parts;

        auto add_part = [&](const std::string& module)
        {
            if (module.rfind(path, 0) == 0 && module.size() > path.size())
                parts.insert(module.substr(path.size(), module.find('.', path.size()) - path.size()));
        };

        for (const auto& [name, module] : context.scope->all_aliases())
            add_part(name);

        for (const SourceFile* file : context.files)
            add_part(file->module);

        for (const auto& part : parts)
            list.add(make_completion(part, CompletionKind_Module, "module " + path + part));
    }

    static void complete_module_members(const Context& context, const std::string& module, CompletionList& list)
    {
        const bool sees_private = module == context.scope->path;

        for (const SourceFile* file : context.files)
            for (const auto& declaration : file->declarations)
                if (declaration.parent < 0 && declaration.module_path == module && (declaration.is_pub || sees_private))
                    list.add(completion_for(declaration, "1"));
    }

    void complete_value_members(const Context& context, TypeRef type, CompletionList& list)
    {
        if (type.name == "..")
        {
            TypeRef data = type.arguments.empty() ? TypeRef{} : type.arguments[0];
            data.pointer++;
            list.add(make_completion("len", CompletionKind_Field, "usize"));
            list.add(make_completion("data", CompletionKind_Field, data.to_string()));

            return;
        }

        const Declaration* owner = resolve_type_declaration(context, type);
        if (!owner || owner->kind != Declaration::Struct)
            return;

        const Bindings bindings = bindings_for(*owner, type);

        for (const Declaration* declaration : members(*owner))
        {
            Json item = completion_for(*declaration, "1");
            item.set("detail", value_type(*declaration, bindings).to_string());
            list.add(item);
        }
    }

    void complete_after_dot(const Context& context, int dot, CompletionList& list)
    {
        const SourceFile& file = *context.file;
        const auto segments = read_chain(file, dot);
        std::vector<const Declaration*> declarations;
        const Thing thing = evaluate(context, file, segments, declarations);

        std::string path;

        for (const auto& segment : segments)
            path += segment.kind == Segment::Name ? segment.name + "." : "(";

        if (thing.kind != Thing::Value)
            complete_module_parts(context, path, list);

        if (thing.kind == Thing::Module)
            complete_module_members(context, thing.module, list);
        else if (thing.kind == Thing::Value)
            complete_value_members(context, thing.type, list);
        else if (thing.kind == Thing::EnumType)
            for (const Declaration* declaration : members(*thing.declaration))
                list.add(completion_for(*declaration, "1"));
    }

    static void complete_attributes(const Context& context, CompletionList& list)
    {
        for (const auto& [name, documentation] : builtin_attributes())
        {
            Json item = make_completion(name, CompletionKind_Keyword, "builtin attribute");
            item.set("documentation", documentation);
            list.add(item);
        }

        for (const SourceFile* file : context.files)
            for (const auto& declaration : file->declarations)
                if (declaration.kind == Declaration::AttributeDefinition)
                    list.add(completion_for(declaration, "1"));
    }

    void complete_locals(const Context& context, CompletionList& list) const
    {
        const SourceFile& file = *context.file;
        const ProcedureScope* scope = enclosing_procedure(file, context.line);
        if (!scope)
            return;

        std::set<std::string> shadowed;

        for (auto declaration = scope->locals.rbegin(); declaration != scope->locals.rend(); ++declaration)
        {
            const bool is_declared = declaration->kind == Declaration::Parameter ||
                file.offset(declaration->line, declaration->column) < context.offset;

            if (is_declared && shadowed.insert(declaration->name).second)
                list.add(completion_for(*declaration, "0"));
        }

        const ProcedureDeclaration& procedure = *file.declarations[scope->declaration_index].procedure;
        for (size_t i = 0; i < procedure.generic_parameters.size(); i++)
        {
            const std::string& name = procedure.generic_parameters[i];
            const TypeNode* value_type = procedure.generic_value_types[i].get();
            Json item = value_type
                ? make_completion(name, CompletionKind_Constant, type_to_string(value_type) + " value parameter")
                : make_completion(name, CompletionKind_TypeParameter, "type parameter");

            item.set("sortText", "0" + name);
            list.add(item);
        }
    }

    void complete_top_level(const Context& context, CompletionList& list) const
    {
        for (const SourceFile* file : context.files)
            for (const auto& declaration : file->declarations)
            {
                if (declaration.parent >= 0 || declaration.kind == Declaration::AttributeDefinition)
                    continue;

                const int score = rank(context, declaration);
                if (score >= RANK_VISIBLE)
                    list.add(completion_for(declaration, score == RANK_OWN ? "1" : "2"));
            }

        std::map<std::string, std::string> roots;

        for (const auto& [alias, module] : context.scope->all_aliases())
            roots.emplace(alias, module);

        for (const SourceFile* file : context.files)
            roots.emplace(file->module.substr(0, file->module.find('.')), file->module);

        for (const auto& [alias, module] : roots)
            list.add(make_completion(alias, CompletionKind_Module, "module " + module).set("sortText", "3" + alias));
    }

    static void complete_words(CompletionList& list)
    {
        for (const auto& name : builtin_types())
            list.add(make_completion(name, CompletionKind_TypeParameter, "builtin type").set("sortText", "4" + name));

        for (const auto& keyword : keywords())
            list.add(Json::object().set("label", keyword).set("kind", CompletionKind_Keyword).set("sortText", "5" + keyword));
    }

    Json completion(const Json& parameters)
    {
        const Context context = make_context(parameters);
        const SourceFile& file = *context.file;
        CompletionList list;

        if (in_string_or_comment(context))
            return list.items;

        const int end = completed_tokens_before(file, context.offset);
        const int previous = token_type(file, end - 1);
        const bool is_range = previous == '.' && token_type(file, end - 2) == '.';

        if (const auto typed = typed_using_path(file, end))
            complete_using(context, *typed, list);
        else if (previous == '.' && !is_range)
            complete_after_dot(context, end - 1, list);
        else if (previous == '@')
            complete_attributes(context, list);
        else
        {
            complete_locals(context, list);
            complete_top_level(context, list);
            complete_words(list);
        }

        return list.items;
    }

    static std::vector<int> split_arguments(const SourceFile& file, int open)
    {
        const int close = (int)match_forward(file, open);
        if (close <= open + 1)
            return {};

        std::vector<int> starts = {open + 1};
        int depth = 0;

        for (int i = open + 1; i < close; i++)
        {
            const int type = file.tokens[i].type;
            if (is_opening(type))
                depth++;
            else if (is_closing(type))
                depth--;
            else if (type == ',' && depth == 0 && i + 1 < close)
                starts.push_back(i + 1);
        }

        return starts;
    }

    int callee_end(const SourceFile& file, int open) const
    {
        if (token_type(file, open - 1) != '>')
            return open;

        return match_backward(file, open - 1, '<', {';', '{', '}', '(', ')'});
    }

    struct HintRequest
    {
        const Context& context;
        const SourceFile& file;
        int from_line;
        int to_line;
        Json hints = Json::array();

        bool shows(int token) const
        {
            return file.tokens[token].line >= from_line && file.tokens[token].line <= to_line;
        }

        void add(int token, const std::string& name)
        {
            Json item;
            item.set("position", make_position(file, file.tokens[token].line, file.tokens[token].column))
                .set("label", name + ":")
                .set("kind", INLAY_HINT_PARAMETER)
                .set("paddingRight", true);

            hints.push(item);
        }
    };

    struct CallSite
    {
        int name_token;
        int close;
        std::vector<Segment> segments;
        std::vector<int> arguments;

        int argument_end(size_t index) const
        {
            return index + 1 < arguments.size() ? arguments[index + 1] - 1 : close;
        }
    };

    static bool ends_with_name(const SourceFile& file, int start, int end, const std::string& name)
    {
        const int last = end - 1;
        if (last < start || (last - start) % 2 != 0)
            return false;

        if (file.tokens[last].type != TokenType_Identifier || file.tokens[last].value != name)
            return false;

        for (int i = start; i < last; i++)
        {
            const int expected = (i - start) % 2 == 0 ? (int)TokenType_Identifier : (int)'.';
            if (file.tokens[i].type != expected)
                return false;
        }

        return true;
    }

    std::optional<CallSite> read_call_site(const SourceFile& file, int open)
    {
        const int end = callee_end(file, open);
        if (end <= 0 || file.tokens[end - 1].type != TokenType_Identifier)
            return std::nullopt;

        CallSite site{end - 1, (int)match_forward(file, open), read_chain(file, end), split_arguments(file, open)};

        if (site.segments.empty() || site.arguments.empty())
            return std::nullopt;

        const int before = site.segments.front().token - 1;
        const std::string word(token_type(file, before) == TokenType_Identifier ? file.tokens[before].value : "");
        const bool is_declaration = word == "struct" || word == "enum" || word == "attrdef";

        return is_declaration ? std::nullopt : std::optional(site);
    }

    void add_field_hints(HintRequest& request, const CallSite& site)
    {
        const SourceFile& file = request.file;
        TypeRef type = named_type(chain_name(site.segments));
        const Declaration* owner = resolve_type_declaration(request.context, type);
        if (!owner || owner->kind != Declaration::Struct)
            return;

        const auto fields = members(*owner);
        for (size_t i = 0; i < site.arguments.size() && i < fields.size(); i++)
        {
            const int argument = site.arguments[i];
            const bool is_labelled =
                token_type(file, argument) == TokenType_Identifier && token_type(file, argument + 1) == ':';

            if (is_labelled)
                return;

            if (request.shows(argument) && !ends_with_name(file, argument, site.argument_end(i), fields[i]->name))
                request.add(argument, fields[i]->name);
        }
    }

    static bool accepts_count(const ProcedureDeclaration& procedure, size_t count)
    {
        const size_t required = std::count_if(procedure.parameters.begin(), procedure.parameters.end(),
            [](const Parameter& parameter) { return !parameter.default_value && !parameter.is_variadic; });

        const bool is_variadic = procedure.is_variadic_call || procedure.has_variadic_parameter();

        return count >= required && (is_variadic || count <= procedure.parameters.size());
    }

    const ProcedureDeclaration* find_called_procedure(const HintRequest& request, const CallSite& site)
    {
        std::vector<const Declaration*> declarations;
        evaluate(request.context, request.file, site.segments, declarations);

        const Token& name_token = request.file.tokens[site.name_token];
        const ProcedureDeclaration* first = nullptr;
        const ProcedureDeclaration* best = nullptr;

        for (const Declaration* declaration : declarations)
        {
            if (declaration->kind != Declaration::Procedure)
                continue;

            if (is_declared_at(*declaration, &request.file, name_token))
                return nullptr;

            if (!first)
                first = declaration->procedure;

            if (!best && accepts_count(*declaration->procedure, site.arguments.size()))
                best = declaration->procedure;
        }

        return best ? best : first;
    }

    bool needs_parameter_hint(const SourceFile& file, const CallSite& site, size_t index, const std::string& name) const
    {
        const int start = site.arguments[index];
        const int end = site.argument_end(index);
        const int type = token_type(file, start);
        const int next_type = token_type(file, start + 1);
        const bool is_spread = type == '.' && next_type == '.';
        const bool is_address_of_name = type == '&' && next_type == TokenType_Identifier && end == start + 2 &&
            file.tokens[start + 1].value == name;

        return !is_spread && !is_address_of_name && !ends_with_name(file, start, end, name);
    }

    void add_parameter_hints(HintRequest& request, const CallSite& site)
    {
        const ProcedureDeclaration* procedure = find_called_procedure(request, site);
        if (!procedure)
            return;

        for (size_t i = 0; i < site.arguments.size() && i < procedure->parameters.size(); i++)
        {
            const Parameter& parameter = procedure->parameters[i];
            if (parameter.is_variadic)
                return;

            if (request.shows(site.arguments[i]) && needs_parameter_hint(request.file, site, i, parameter.name))
                request.add(site.arguments[i], parameter.name);
        }
    }

    Json inlay_hints(const Json& parameters)
    {
        Context context = make_context(parameters);
        const SourceFile& file = *context.file;
        const Json& range = parameters["range"];
        const int from_line = range["start"]["line"].as_int() + 1;
        const int to_line = parameters.has("range") ? range["end"]["line"].as_int() + 1 : std::numeric_limits<int>::max();
        HintRequest request{context, file, from_line, to_line};

        for (int open = 1; open < (int)file.tokens.size(); open++)
        {
            const int bracket = file.tokens[open].type;
            if (bracket != '(' && bracket != '{')
                continue;

            if (file.tokens[open].line > to_line)
                break;

            const std::optional<CallSite> site = read_call_site(file, open);
            if (!site)
                continue;

            enter_blocks_at(context, file.tokens[open].offset);

            if (bracket == '{')
                add_field_hints(request, *site);
            else
                add_parameter_hints(request, *site);
        }

        return request.hints;
    }

    struct ActiveCall
    {
        int open = -1;
        int comma_count = 0;
    };

    static std::optional<ActiveCall> find_active_call(const SourceFile& file, int end)
    {
        ActiveCall call;
        int depth = 0;

        for (int i = end - 1; i >= 0; i--)
        {
            const int type = file.tokens[i].type;
            if (is_closing(type))
                depth++;
            else if (is_opening(type) && depth > 0)
                depth--;
            else if (is_opening(type))
            {
                call.open = i;
                return type == '(' && i > 0 ? std::optional(call) : std::nullopt;
            }
            else if (type == ';' && depth == 0)
                return std::nullopt;
            else if (type == ',' && depth == 0)
                call.comma_count++;
        }

        return std::nullopt;
    }

    static Json make_signature(const Declaration& declaration, int comma_count)
    {
        const ProcedureDeclaration& procedure = *declaration.procedure;
        std::vector<std::pair<int, int>> ranges;
        const std::string label = procedure_signature(&procedure, &ranges, false);
        Json parameters = Json::array();

        for (auto [start, end] : ranges)
            parameters.push(Json::object().set("label", Json(Json::ArrayType{start, end})));

        const bool is_variadic = procedure.has_variadic_parameter() || procedure.is_variadic_call;
        int active_parameter = comma_count;

        if (!procedure.parameters.empty() && is_variadic)
            active_parameter = std::min(active_parameter, (int)ranges.size() - 1);

        Json signature;
        signature.set("label", label).set("parameters", parameters).set("activeParameter", active_parameter);

        const std::string documentation = doc_comment(declaration);
        if (!documentation.empty())
            signature.set("documentation", markdown_content(documentation));

        return signature;
    }

    static int pick_active_signature(const Json& signatures, int comma_count)
    {
        for (size_t i = 0; i < signatures.size(); i++)
            if ((int)signatures.items()[i]["parameters"].size() > comma_count)
                return (int)i;

        return 0;
    }

    Json signature_help(const Json& parameters)
    {
        const Context context = make_context(parameters);
        const SourceFile& file = *context.file;
        const std::optional<ActiveCall> call = find_active_call(file, tokens_before(file, context.offset));
        if (!call)
            return Json();

        const bool has_type_arguments = file.tokens[call->open - 1].type == '>';
        const int name_end = has_type_arguments ? match_backward(file, call->open - 1, '<') : call->open;
        if (token_type(file, name_end - 1) != TokenType_Identifier)
            return Json();

        std::vector<Segment> segments = read_chain(file, name_end);
        segments.push_back({Segment::Call, call->open, ""});
        std::vector<const Declaration*> declarations;
        evaluate(context, file, segments, declarations);

        Json signatures = Json::array();

        for (const Declaration* declaration : declarations)
            if (declaration->kind == Declaration::Procedure)
                signatures.push(make_signature(*declaration, call->comma_count));

        if (signatures.size() == 0)
            return Json();

        Json result;
        result.set("signatures", signatures)
            .set("activeSignature", pick_active_signature(signatures, call->comma_count))
            .set("activeParameter", call->comma_count);

        return result;
    }

    static SymbolKind symbol_kind(const Declaration& declaration)
    {
        switch (declaration.kind)
        {
            case Declaration::Procedure: return SymbolKind_Function;
            case Declaration::Struct: return SymbolKind_Struct;
            case Declaration::Enum: return SymbolKind_Enum;
            case Declaration::Alias: return SymbolKind_TypeParameter;
            case Declaration::AttributeDefinition: return SymbolKind_Property;
            case Declaration::Field: return SymbolKind_Field;
            case Declaration::EnumValue: return SymbolKind_EnumMember;
            default: return SymbolKind_Variable;
        }
    }

    static Json symbol_range(const Declaration& declaration)
    {
        const SourceFile& file = *declaration.file;
        const bool is_multiline = declaration.end_line > declaration.line;
        const int end_line = is_multiline ? declaration.end_line : declaration.line;
        const int end_column = is_multiline ? declaration.end_column : (int)file.line(declaration.line).size();

        return make_range(file, declaration.line, 0, end_line, end_column);
    }

    static std::string symbol_detail(const Declaration& declaration)
    {
        std::string detail;

        if (declaration.kind == Declaration::Procedure)
            detail = procedure_signature(declaration.procedure, nullptr, false);
        else if (declaration.type)
            detail = type_to_string(declaration.type);

        if (declaration.module_path.empty())
            return detail;

        return declaration.module_path + (detail.empty() ? "" : "  " + detail);
    }

    static Json make_child_symbol(const Declaration& declaration)
    {
        Json symbol;
        symbol.set("name", declaration.name)
            .set("kind", symbol_kind(declaration))
            .set("detail", declaration.type ? type_to_string(declaration.type) : "")
            .set("range", name_range(declaration))
            .set("selectionRange", name_range(declaration));

        return symbol;
    }

    static Json make_symbol(const Declaration& declaration)
    {
        Json symbol;
        symbol.set("name", declaration.name)
            .set("kind", symbol_kind(declaration))
            .set("detail", symbol_detail(declaration))
            .set("range", symbol_range(declaration))
            .set("selectionRange", name_range(declaration));

        Json children = Json::array();

        for (const Declaration* child : members(declaration))
            children.push(make_child_symbol(*child));

        if (children.size() > 0)
            symbol.set("children", children);

        return symbol;
    }

    Json document_symbols(const Json& parameters)
    {
        const Context context = make_context(parameters);
        std::vector<const Declaration*> top_level;

        for (const auto& declaration : context.file->declarations)
            if (declaration.parent < 0)
                top_level.push_back(&declaration);

        std::sort(top_level.begin(), top_level.end(),
            [](const Declaration* left, const Declaration* right) { return left->line < right->line; });

        Json out = Json::array();

        for (const Declaration* declaration : top_level)
            out.push(make_symbol(*declaration));

        return out;
    }

    static Json make_workspace_symbol(const Declaration& declaration)
    {
        const std::string& container = declaration.parent >= 0
            ? declaration.file->declarations[declaration.parent].qualified
            : declaration.module_path;

        Json symbol;
        symbol.set("name", declaration.name)
            .set("kind", symbol_kind(declaration))
            .set("location", declaration_location(declaration));

        if (!container.empty())
            symbol.set("containerName", container);

        return symbol;
    }

    Json workspace_symbols(const Json& parameters)
    {
        const std::string query = to_lower(parameters["query"].as_string());
        Json out = Json::array();

        for (auto& [key, project] : m_projects)
            for (const SourceFile* file : all_files(project.get()))
            {
                if (file == m_builtin.get())
                    continue;

                for (const auto& declaration : file->declarations)
                {
                    if (to_lower(declaration.qualified).find(query) == std::string::npos)
                        continue;

                    out.push(make_workspace_symbol(declaration));

                    if (out.size() >= MAX_WORKSPACE_SYMBOLS)
                        return out;
                }
            }

        return out;
    }

    void publish_diagnostics(const std::string& path, Json diagnostics)
    {
        Json parameters;
        parameters.set("uri", path_to_uri(path)).set("diagnostics", std::move(diagnostics));
        notify("textDocument/publishDiagnostics", parameters);
    }

    void run_pending_diagnostics(void)
    {
        std::set<Project*> dirty;
        dirty.swap(m_dirty);

        for (Project* project : dirty)
        {
            try
            {
                analyze(*project);
            }
            catch (const std::exception& exception)
            {
                log(std::string("Analysis failed: ") + exception.what());
            }
        }
    }

    struct Analysis
    {
        std::map<std::string, SourceFile*> files;
        std::vector<std::unique_ptr<std::string>> names;
        std::map<std::string, std::unique_ptr<ModuleAST>> modules;
        std::set<std::string> broken_modules;
        std::vector<ParsedError> errors;

        void parse(const std::string& module, const std::string& text)
        {
            names.push_back(std::make_unique<std::string>(module));
            Lexer lexer(text);
            Parser parser(lexer, *names.back());
            modules.emplace(module, parser.parse_module());
        }

        void add_error(ParsedError error, const std::string& module)
        {
            error.module = module;
            errors.push_back(std::move(error));
        }
    };

    static void parse_project_file(const SourceFile& file, Analysis& analysis)
    {
        if (file.module == BUILTIN_MODULE_NAME)
        {
            ParsedError error;
            error.line = 1;
            error.message = "Module name '" + file.module + "' is reserved for the builtin module";
            analysis.add_error(error, file.module);

            return;
        }

        try
        {
            analysis.parse(file.module, file.text);
            return;
        }
        catch (const std::exception& exception)
        {
            analysis.add_error(parse_error(exception), file.module);
            analysis.broken_modules.insert(file.module);
        }

        if (file.last_good_text.empty())
            return;

        try
        {
            analysis.parse(file.module, file.last_good_text);
        }
        catch (...) {}
    }

    static bool resolve_project(const Project& project, Analysis& analysis)
    {
        try
        {
            ModuleResolver(analysis.modules, BUILTIN_MODULE_NAME).resolve_all();
            AttributeResolver(analysis.modules, BUILTIN_MODULE_NAME).resolve_all();
            AttributeFilter filter(project.flags);

            for (auto& [name, module] : analysis.modules)
                filter.filter_module(*module);

            ModuleResolver::check_duplicates(analysis.modules);

            return true;
        }
        catch (const std::exception& exception)
        {
            const ParsedError error = parse_error(exception);
            if (!analysis.broken_modules.count(error.module))
                analysis.errors.push_back(error);

            return false;
        }
    }

    void generate_project(Analysis& analysis) const
    {
        const DeclarationIndex index(analysis.modules);

        for (auto& [name, ast] : analysis.modules)
        {
            if (name == BUILTIN_MODULE_NAME || analysis.broken_modules.count(name))
                continue;

            try
            {
                llvm::LLVMContext context;
                CodeGenerator generator(
                    context, *ast, name, index, m_target_machine->getTargetTriple(),
                    m_target_machine->createDataLayout()
                );
            }
            catch (const std::exception& exception)
            {
                const ParsedError error = parse_error(exception);
                analysis.add_error(error, error.module.empty() ? name : error.module);
            }
        }
    }

    static Json line_range(const SourceFile& file, int line)
    {
        const std::string text = file.line(line);
        const size_t first = text.find_first_not_of(" \t");
        const int start = first == std::string::npos ? 0 : (int)first;

        return make_range(file, line, start, line, (int)text.size());
    }

    static Json location_range(const SourceFile& file, const SourceLocation& location)
    {
        const int line = (int)location.line;
        const int last_line = (int)file.line_starts.size();
        int end_line = std::clamp((int)std::max(location.end_line, location.line), line, last_line);

        int end_column = location.end_column > 0 ? (int)location.end_column - 1 : (int)location.column;
        if (end_line > line && end_column <= 0)
        {
            end_line = line;
            end_column = (int)file.line(line).size();
        }

        return make_range(file, line, (int)location.column - 1, end_line, end_column);
    }

    static const Token* last_token_before_line(const SourceFile& file, int line)
    {
        const size_t first = file.token_at_line(line);
        return first > 0 ? &file.tokens[first - 1] : nullptr;
    }

    Json error_range(SourceFile& file, const ParsedError& error)
    {
        const int line = std::clamp(error.line, 1, (int)file.line_starts.size());
        if (error.location.has_column() && error.location.line == (uint32_t)line)
            return location_range(file, error.location);

        if (error.message.rfind("Expected", 0) != 0)
            return line_range(file, line);

        ensure_indexed(file);

        const Token* previous = last_token_before_line(file, line);
        if (!previous)
            return line_range(file, line);

        const bool is_word = previous->type == TokenType_Identifier || previous->type == TokenType_Number;
        const int length = is_word ? (int)previous->value.size() : 1;

        return make_range(file, previous->line, previous->column, previous->line, previous->column + length);
    }

    static Json make_related_information(SourceFile& file, const ParsedNote& note)
    {
        ensure_lines(file);
        const SourceLocation& location = note.location;
        const int line = std::clamp((int)location.line, 1, (int)file.line_starts.size());
        const int start = location.column > 0 ? (int)location.column - 1 : 0;
        const bool has_end = location.end_line == location.line && location.end_column > location.column;
        const int end = has_end ? (int)location.end_column - 1 : (int)file.line(line).size();

        Json place;
        place.set("uri", path_to_uri(file.path)).set("range", make_range(file, line, start, line, end));
        Json information;
        information.set("location", place).set("message", note.message);

        return information;
    }

    Json make_diagnostic(const Analysis& analysis, SourceFile& file, const ParsedError& error)
    {
        ensure_lines(file);
        Json item;
        item.set("range", error_range(file, error))
            .set("severity", DIAGNOSTIC_SEVERITY_ERROR)
            .set("source", "floof")
            .set("message", error.message);

        Json related = Json::array();

        for (const auto& note : error.notes)
            if (auto found = analysis.files.find(note.module); found != analysis.files.end())
                related.push(make_related_information(*found->second, note));

        if (related.size() > 0)
            item.set("relatedInformation", related);

        return item;
    }

    void publish_errors(Project& project, const Analysis& analysis)
    {
        std::map<std::string, Json> diagnostics;

        for (const auto& error : analysis.errors)
            if (auto found = analysis.files.find(error.module); found != analysis.files.end())
                diagnostics[found->second->path].push(make_diagnostic(analysis, *found->second, error));

        std::set<std::string> published;

        for (auto& [path, list] : diagnostics)
        {
            publish_diagnostics(path, list);
            published.insert(path);
        }

        for (const auto& path : project.published_paths)
            if (!published.count(path))
                publish_diagnostics(path, Json::array());

        project.published_paths = published;
    }

    void analyze(Project& project)
    {
        Analysis analysis;

        for (auto& [path, file] : project.files)
            analysis.files[file->module] = file.get();

        analysis.parse(BUILTIN_MODULE_NAME, BUILTIN_MODULE_SOURCE);

        for (auto& [path, file] : project.files)
            parse_project_file(*file, analysis);

        if (resolve_project(project, analysis) && m_target_machine)
            generate_project(analysis);

        publish_errors(project, analysis);
    }
};

}
