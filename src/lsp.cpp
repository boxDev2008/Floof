namespace lsp
{
namespace fs = std::filesystem;

inline bool is_ident_char(char c) { return std::isalnum((unsigned char)c) || c == '_'; }

inline int byte_to_utf16(const std::string& line, int byte_col)
{
    int units = 0;
    for (int i = 0; i < byte_col && i < (int)line.size();)
    {
        unsigned char c = line[i];
        int len = c < 0x80 ? 1 : (c >> 5) == 0x6 ? 2 : (c >> 4) == 0xE ? 3 : (c >> 3) == 0x1E ? 4 : 1;
        units += len == 4 ? 2 : 1;
        i += len;
    }
    return units;
}

inline int utf16_to_byte(const std::string& line, int units)
{
    int i = 0, seen = 0;
    while (i < (int)line.size() && seen < units)
    {
        unsigned char c = line[i];
        int len = c < 0x80 ? 1 : (c >> 5) == 0x6 ? 2 : (c >> 4) == 0xE ? 3 : (c >> 3) == 0x1E ? 4 : 1;
        seen += len == 4 ? 2 : 1;
        i += len;
    }
    return std::min(i, (int)line.size());
}

inline std::string uri_to_path(const std::string& uri)
{
    std::string s = uri;
    if (s.rfind("file://", 0) == 0)
        s = s.substr(7);
    std::string out;
    for (size_t i = 0; i < s.size(); i++)
    {
        if (s[i] == '%' && i + 2 < s.size())
        {
            out += (char)std::stoi(s.substr(i + 1, 2), nullptr, 16);
            i += 2;
        }
        else
            out += s[i];
    }
#ifdef _WIN32
    if (out.size() > 2 && out[0] == '/' && out[2] == ':')
        out = out.substr(1);
#endif
    return fs::path(out).lexically_normal().string();
}

inline std::string path_to_uri(const std::string& path)
{
    std::string p = fs::path(path).generic_string();
    std::string out = "file://";
#ifdef _WIN32
    out += "/";
#endif
    static const char* hex = "0123456789ABCDEF";
    for (unsigned char c : p)
    {
        if (std::isalnum(c) || c == '/' || c == '-' || c == '_' || c == '.' || c == '~' || (c == ':' && out.size() < 12))
            out += (char)c;
        else
        {
            out += '%';
            out += hex[c >> 4];
            out += hex[c & 15];
        }
    }
    return out;
}

inline std::string token_text(const Token& t)
{
    if (t.type == TokenType_EOF)
        return "";
    if (t.type < 256)
        return std::string(1, (char)t.type);
    return t.value;
}

inline std::string op_to_string(uint16_t op)
{
    if (op < 256)
        return std::string(1, (char)op);
    for (const auto& [text, type] : std::unordered_map<std::string, enum TokenType>{
             {"->", TokenType_Arrow}, {"==", TokenType_EqualEqual}, {"!=", TokenType_NotEqual},
             {"<=", TokenType_LessEqual}, {">=", TokenType_GreaterEqual}, {"<<", TokenType_LeftShift},
             {">>", TokenType_RightShift}, {"+=", TokenType_PlusEqual}, {"-=", TokenType_MinusEqual},
             {"*=", TokenType_StarEqual}, {"/=", TokenType_SlashEqual}, {"%=", TokenType_PercentEqual},
             {"&=", TokenType_AndEqual}, {"|=", TokenType_OrEqual}, {"^=", TokenType_XorEqual},
             {"<<=", TokenType_LeftShiftEqual}, {">>=", TokenType_RightShiftEqual},
             {"&&", TokenType_AndAnd}, {"||", TokenType_OrOr}, {"++", TokenType_PlusPlus},
             {"--", TokenType_MinusMinus}, {"is", TokenType_Is}})
        if (type == op)
            return text;
    return "?";
}

inline std::string type_to_string(const TypeNode* t);

inline std::string payload_to_string(const EnumValue& v)
{
    if (v.payload.empty())
        return "";
    std::string s = "(";
    for (size_t i = 0; i < v.payload.size(); i++)
    {
        if (i)
            s += ", ";
        s += type_to_string(v.payload[i].get());
        if (!v.payload_names[i].empty())
            s += " " + v.payload_names[i];
    }
    return s + ")";
}

inline std::string expr_to_string(const ExprNode* e, int depth);

inline std::string dimension_text(const TypeNode* t, size_t i)
{
    int d = t->array_dimensions[i];
    if (d == -2 && i < t->dimension_exprs.size() && t->dimension_exprs[i])
        return "[" + expr_to_string(t->dimension_exprs[i].get(), 0) + "]";
    return d < 0 ? "[]" : "[" + std::to_string(d) + "]";
}

inline std::string type_to_string(const TypeNode* t)
{
    if (!t)
        return "void";
    std::string s;
    if (t->is_const)
        s += "const ";
    if (t->is_volatile)
        s += "volatile ";
    if (t->is_function_type)
    {
        s += (t->return_type ? type_to_string(t->return_type.get()) : "void") + " (";
        for (size_t i = 0; i < t->param_types.size(); i++)
            s += (i ? ", " : "") + type_to_string(t->param_types[i].get());
        s += ")";
        for (size_t i = 0; i < t->array_dimensions.size(); i++)
            s += dimension_text(t, i);
        return s;
    }
    if (t->name.empty() && t->value)
        return expr_to_string(t->value.get(), 0);
    s += t->name;
    if (!t->generic_args.empty())
    {
        s += "<";
        for (size_t i = 0; i < t->generic_args.size(); i++)
            s += (i ? ", " : "") + type_to_string(t->generic_args[i].get());
        s += ">";
    }
    for (int i = 0; i < t->pointer_depth; i++)
    {
        s += "*";
        if (i < (int)t->pointer_const.size() && t->pointer_const[i])
            s += " const";
        if (i < (int)t->pointer_volatile.size() && t->pointer_volatile[i])
            s += " volatile";
    }
    for (size_t i = 0; i < t->array_dimensions.size(); i++)
        s += dimension_text(t, i);
    return s;
}

inline std::string expr_to_string(const ExprNode* e, int depth = 0)
{
    if (!e)
        return "";
    if (depth > 6)
        return "…";
    auto sub = [&](const ExprNode* x) { return expr_to_string(x, depth + 1); };
    auto type_args = [](const std::vector<std::unique_ptr<TypeNode>>& args) {
        if (args.empty())
            return std::string();
        std::string s = "<";
        for (size_t i = 0; i < args.size(); i++)
            s += (i ? ", " : "") + type_to_string(args[i].get());
        return s + ">";
    };

    if (auto* n = dynamic_cast<const NumberLiteral*>(e))
        return n->value;
    if (auto* s = dynamic_cast<const ::StringLiteral*>(e))
    {
        std::string out = "\"";
        for (char c : s->value)
        {
            if (c == '\n')
                out += "\\n";
            else if (c == '\t')
                out += "\\t";
            else if (c == '"')
                out += "\\\"";
            else if (c == '\\')
                out += "\\\\";
            else
                out += c;
        }
        return out + "\"";
    }
    if (auto* c = dynamic_cast<const CharLiteral*>(e))
    {
        if (c->value == "\n")
            return "'\\n'";
        if (c->value == "\t")
            return "'\\t'";
        if (c->value.size() == 1 && c->value[0] == '\0')
            return "'\\0'";
        return "'" + c->value + "'";
    }
    if (auto* b = dynamic_cast<const BoolLiteral*>(e))
        return b->value ? "true" : "false";
    if (dynamic_cast<const NullLiteral*>(e))
        return "null";
    if (auto* id = dynamic_cast<const Identifier*>(e))
        return id->name + type_args(id->generic_args);
    if (auto* m = dynamic_cast<const MemberAccess*>(e))
        return sub(m->object.get()) + "." + m->member + type_args(m->generic_args);
    if (auto* call = dynamic_cast<const CallExpr*>(e))
    {
        std::string s = sub(call->callee.get()) + "(";
        for (size_t i = 0; i < call->args.size(); i++)
            s += (i ? ", " : "") + sub(call->args[i].get());
        return s + ")";
    }
    if (auto* a = dynamic_cast<const ArrayAccess*>(e))
        return sub(a->array.get()) + "[" + sub(a->index.get()) + "]";
    if (auto* u = dynamic_cast<const UnaryExpr*>(e))
        return u->is_prefix ? std::string(1, u->op) + sub(u->operand.get()) : sub(u->operand.get()) + std::string(1, u->op);
    if (auto* inc = dynamic_cast<const IncDecExpr*>(e))
    {
        std::string op = inc->is_increment ? "++" : "--";
        return inc->is_prefix ? op + sub(inc->operand.get()) : sub(inc->operand.get()) + op;
    }
    if (auto* bin = dynamic_cast<const BinaryExpr*>(e))
        return sub(bin->left.get()) + " " + op_to_string(bin->op) + " " + sub(bin->right.get());
    if (auto* c = dynamic_cast<const CastExpr*>(e))
        return "cast(" + type_to_string(c->target_type.get()) + ") " + sub(c->operand.get());
    if (auto* so = dynamic_cast<const SizeofExpr*>(e))
        return "sizeof(" + (so->type ? type_to_string(so->type.get()) : sub(so->operand.get())) + ")";
    if (auto* t = dynamic_cast<const TernaryExpr*>(e))
        return sub(t->condition.get()) + " ? " + sub(t->then_expr.get()) + " : " + sub(t->else_expr.get());
    if (auto* si = dynamic_cast<const StructInit*>(e))
    {
        std::string s = si->type_name + type_args(si->type_args) + "{";
        for (size_t i = 0; i < si->fields.size(); i++)
        {
            s += i ? ", " : "";
            if (!si->fields[i].name.empty())
                s += si->fields[i].name + ": ";
            s += sub(si->fields[i].value.get());
        }
        return s + "}";
    }
    if (auto* sp = dynamic_cast<const SpreadExpr*>(e))
        return ".." + sub(sp->operand.get());
    if (auto* to = dynamic_cast<const TypeofExpr*>(e))
        return std::string(dynamic_cast<const TypeinfoExpr*>(e) ? "typeinfo(" : "typeof(") +
            (to->type ? type_to_string(to->type.get()) : sub(to->operand.get())) + ")";
    if (auto* n = dynamic_cast<const NewExpr*>(e))
        return "new " + type_to_string(n->type.get()) + (n->count ? "[" + sub(n->count.get()) + "]" : "");
    return "…";
}

inline std::string attributes_to_string(const ::AttributeList& attrs)
{
    std::string s;
    for (const auto& a : attrs)
    {
        s += " @" + a.name;
        if (!a.args.empty())
        {
            s += "(";
            for (size_t i = 0; i < a.args.size(); i++)
                s += (i ? ", " : "") + (a.args[i].type == TokenType_String ? "\"" + a.args[i].value + "\"" : a.args[i].value);
            s += ")";
        }
    }
    return s;
}

template <typename GenericDecl>
inline std::string generic_params_to_string(const GenericDecl& decl)
{
    const auto& params = decl.generic_params;
    const auto& constraints = decl.generic_constraints;
    const auto& value_types = decl.generic_value_types;
    if (params.empty())
        return "";
    std::string s = "<";
    for (size_t i = 0; i < params.size(); i++)
    {
        s += i ? ", " : "";
        if (i < value_types.size() && value_types[i])
            s += type_to_string(value_types[i].get()) + " ";
        s += params[i];
        if (i < constraints.size() && !constraints[i].empty())
        {
            s += ": ";
            for (size_t j = 0; j < constraints[i].size(); j++)
                s += (j ? " | " : "") + type_to_string(constraints[i][j].get());
        }
    }
    return s + ">";
}

inline std::string param_to_string(const Parameter& p)
{
    std::string s = (p.is_variadic ? ".." : "") + type_to_string(p.type.get()) + " " + p.name;
    if (p.default_value)
        s += " = " + expr_to_string(p.default_value.get());
    return s;
}

inline std::string proc_signature(const ProcDecl* p, std::vector<std::pair<int, int>>* param_ranges = nullptr, bool with_qualifiers = true)
{
    std::string s;
    if (with_qualifiers)
    {
        if (p->is_pub)
            s += "pub ";
        if (p->is_extern)
            s += p->is_c_abi ? "extern \"C\" " : "extern ";
    }
    if (p->return_type)
        s += type_to_string(p->return_type.get()) + " ";
    s += qualify_name(p->ns, p->name) + generic_params_to_string(*p) + "(";
    for (size_t i = 0; i < p->params.size(); i++)
    {
        if (i)
            s += ", ";
        int start = (int)s.size();
        s += param_to_string(p->params[i]);
        if (param_ranges)
            param_ranges->push_back({start, (int)s.size()});
    }
    if (p->is_vararg)
    {
        if (!p->params.empty())
            s += ", ";
        int start = (int)s.size();
        s += "...";
        if (param_ranges)
            param_ranges->push_back({start, (int)s.size()});
    }
    s += ")";
    if (with_qualifiers)
        s += attributes_to_string(p->attributes);
    return s;
}

struct SourceFile;

struct Decl
{
    enum Kind { Proc, Struct, Enum, Global, Alias, AttrDef, Field, EnumValue, Param, Local };

    Kind kind = Proc;
    std::string name;
    std::string qualified;
    std::string module_path;
    const SourceFile* file = nullptr;
    int line = 0;
    int col = 0;
    int end_line = 0;
    int end_col = 0;
    bool is_pub = false;

    const ProcDecl* proc = nullptr;
    const StructDecl* st = nullptr;
    const EnumDecl* en = nullptr;
    const GlobalVarDecl* global = nullptr;
    const AliasDecl* alias = nullptr;
    const ::AttrDef* attrdef = nullptr;
    const StructField* field = nullptr;
    const ::EnumValue* value = nullptr;
    const Parameter* param = nullptr;
    const VarDecl* var = nullptr;
    const TypeNode* type = nullptr;
    const MemberAccess* pattern = nullptr;
    size_t pattern_index = 0;
    int parent = -1;
    int scope = -1;

    bool same_as(const Decl& o) const { return file == o.file && line == o.line && col == o.col && name == o.name; }
};

struct ProcScope
{
    int decl_index;
    int start_line, end_line;
    std::vector<Decl> locals;
};

struct SourceFile
{
    std::string path;
    std::string module;
    std::string text;
    bool open = false;
    bool on_disk = true;
    fs::file_time_type mtime{};
    uint64_t gen = 1;

    uint64_t indexed_gen = 0;
    std::vector<Token> tokens;
    std::vector<size_t> line_starts;
    std::unique_ptr<ModuleAST> ast;
    std::string last_good_text;
    std::vector<Decl> decls;
    std::vector<ProcScope> procs;

    std::string line(int line1) const
    {
        if (line1 < 1 || line1 > (int)line_starts.size())
            return "";
        size_t start = line_starts[line1 - 1];
        size_t end = text.find('\n', start);
        if (end == std::string::npos)
            end = text.size();
        if (end > start && text[end - 1] == '\r')
            end--;
        return text.substr(start, end - start);
    }

    size_t token_at_line(int line1) const
    {
        auto it = std::lower_bound(tokens.begin(), tokens.end(), line1,
            [](const Token& t, int l) { return t.line < l; });
        return it - tokens.begin();
    }

    size_t offset(int line1, int byte_col) const
    {
        if (line_starts.empty())
            return 0;
        line1 = std::clamp(line1, 1, (int)line_starts.size());
        return std::min(text.size(), line_starts[line1 - 1] + (size_t)byte_col);
    }
};

struct SourceRoot
{
    fs::path dir;
    fs::path base;
};

struct Project
{
    fs::path root;
    fs::path src;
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
    SrcLoc at;
};

struct ParsedError
{
    std::string message;
    std::string module;
    int line = 0;
    SrcLoc at;
    std::vector<ParsedNote> notes;
};

inline ParsedError parse_error_message(const std::string& what)
{
    ParsedError e;
    e.message = what;

    size_t mod_pos = what.rfind(" in module ");
    if (mod_pos != std::string::npos)
    {
        std::string mod = what.substr(mod_pos + 11);
        if (!mod.empty() && mod.front() == '\'')
            mod = mod.substr(1);
        if (!mod.empty() && mod.back() == '\'')
            mod.pop_back();
        e.module = mod;
        e.message = what.substr(0, mod_pos);
    }

    for (const char* marker : {" on line ", " at line "})
    {
        size_t p = e.message.rfind(marker);
        if (p == std::string::npos)
            continue;
        size_t digits = p + strlen(marker);
        size_t end = digits;
        while (end < e.message.size() && std::isdigit((unsigned char)e.message[end]))
            end++;
        if (end == digits || end != e.message.size())
            continue;
        e.line = std::stoi(e.message.substr(digits, end - digits));
        e.message = e.message.substr(0, p);
        break;
    }

    while (!e.message.empty() && (e.message.back() == ',' || e.message.back() == ' '))
        e.message.pop_back();
    return e;
}

inline ParsedError parse_error(const std::exception& ex)
{
    auto* de = dynamic_cast<const diag::Error*>(&ex);
    if (!de)
        return parse_error_message(ex.what());

    ParsedError e;
    e.module = de->unit;
    e.line = (int)de->at.line;
    e.at = de->at;
    e.at.unit = nullptr;
    e.message = de->message;
    if (!de->label.empty())
        e.message += " (" + de->label + ")";
    for (const auto& n : de->notes)
    {
        if (n.at.line > 0)
        {
            ParsedNote note{n.text, n.at.unit ? *n.at.unit : de->unit, n.at};
            note.at.unit = nullptr;
            e.notes.push_back(note);
        }
        else
            e.message += "\nnote: " + n.text;
    }
    for (const auto& h : de->help)
        e.message += "\nhelp: " + h;
    return e;
}

struct TypeRef
{
    std::string name;
    std::vector<TypeRef> args;
    int ptr = 0;
    int dims = 0;
    bool valid = false;

    std::string to_string() const
    {
        if (!valid)
            return "?";
        if (name == "..")
            return ".." + (args.empty() ? std::string("?") : args[0].to_string());
        std::string s = name;
        if (!args.empty())
        {
            s += "<";
            for (size_t i = 0; i < args.size(); i++)
                s += (i ? ", " : "") + args[i].to_string();
            s += ">";
        }
        s += std::string(ptr, '*');
        for (int i = 0; i < dims; i++)
            s += "[]";
        return s;
    }
};

using Bindings = std::map<std::string, TypeRef>;

inline TypeRef from_node(const TypeNode* n, const Bindings& b = {})
{
    TypeRef t;
    if (!n || n->name.empty())
        return t;
    if (n->is_function_type)
    {
        t.name = "fn";
        t.valid = true;
        return t;
    }
    auto it = b.find(n->name);
    if (it != b.end())
        t = it->second;
    else
    {
        t.name = n->name;
        t.valid = true;
        for (const auto& a : n->generic_args)
            t.args.push_back(from_node(a.get(), b));
    }
    t.ptr += n->pointer_depth;
    t.dims += (int)n->array_dimensions.size();
    return t;
}

struct Thing
{
    enum Kind { None, Value, Module, EnumType };
    Kind kind = None;
    TypeRef type;
    std::string module;
    const Decl* decl = nullptr;
};

struct Request
{
    Json id;
    std::string method;
    Json params;
};

class Server
{
public:
    Server(llvm::TargetMachine* tm, std::set<std::string> target_flags)
        : m_tm(tm), m_target_flags(std::move(target_flags))
    {
        m_builtin = std::make_unique<SourceFile>();
        m_builtin->module = BUILTIN_MODULE_NAME;
        m_builtin->text = BUILTIN_MODULE_SOURCE;
        try
        {
            fs::path dir = fs::temp_directory_path() / "floof-lsp";
            fs::create_directories(dir);
            fs::path file = dir / "__builtin.floof";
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
            if (!m_dirty.empty() && !wait_for_input(m_debounce_ms))
            {
                run_pending_diagnostics();
                continue;
            }

            std::string body;
            if (!read_message(body))
                return m_shutdown ? 0 : 1;

            Json msg;
            try { msg = Json::parse(body); }
            catch (const std::exception& e)
            {
                send_error(Json(), -32700, std::string("Parse error: ") + e.what());
                continue;
            }

            Request req{msg["id"], msg["method"].as_string(), msg["params"]};
            if (req.method.empty())
                continue;

            if (req.method == "exit")
                return m_shutdown ? 0 : 1;

            try { dispatch(req); }
            catch (const std::exception& e)
            {
                if (!req.id.is_null())
                    send_error(req.id, -32603, e.what());
                else
                    log(std::string("Error handling ") + req.method + ": " + e.what());
            }
        }
    }

private:
    llvm::TargetMachine* m_tm;
    std::set<std::string> m_target_flags;
    std::vector<fs::path> m_workspace_folders;
    std::map<std::string, std::unique_ptr<Project>> m_projects;
    std::unique_ptr<SourceFile> m_builtin;
    std::set<Project*> m_dirty;
    bool m_shutdown = false;
    int m_debounce_ms = 300;
    std::string m_in_buf;

    bool wait_for_input(int ms)
    {
        if (!m_in_buf.empty())
            return true;
#ifdef _WIN32
        HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
        auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (true)
        {
            DWORD avail = 0;
            if (!PeekNamedPipe(h, nullptr, 0, nullptr, &avail, nullptr))
                return true;
            if (avail > 0)
                return true;
            if (std::chrono::steady_clock::now() >= until)
                return false;
            Sleep(10);
        }
#else
        pollfd pfd{0, POLLIN, 0};
        return poll(&pfd, 1, ms) != 0;
#endif
    }

    bool fill_buffer(void)
    {
        char buf[65536];
#ifdef _WIN32
        DWORD n = 0;
        if (!::ReadFile(GetStdHandle(STD_INPUT_HANDLE), buf, sizeof(buf), &n, nullptr) || n == 0)
            return false;
#else
        ssize_t n = read(0, buf, sizeof(buf));
        if (n <= 0)
            return false;
#endif
        m_in_buf.append(buf, (size_t)n);
        return true;
    }

    bool read_message(std::string& body)
    {
        size_t header_end;
        while ((header_end = m_in_buf.find("\r\n\r\n")) == std::string::npos)
            if (!fill_buffer())
                return false;

        size_t length = 0;
        std::string headers = m_in_buf.substr(0, header_end);
        std::istringstream hs(headers);
        std::string line;
        while (std::getline(hs, line))
        {
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            std::string lower = line;
            std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
            if (lower.rfind("content-length:", 0) == 0)
                length = std::stoul(line.substr(15));
        }

        m_in_buf.erase(0, header_end + 4);
        while (m_in_buf.size() < length)
            if (!fill_buffer())
                return false;

        body = m_in_buf.substr(0, length);
        m_in_buf.erase(0, length);
        return true;
    }

    void send(const Json& msg)
    {
        std::string body = msg.dump();
        std::string header = "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n";
        fwrite(header.data(), 1, header.size(), stdout);
        fwrite(body.data(), 1, body.size(), stdout);
        fflush(stdout);
    }

    void reply(const Json& id, Json result)
    {
        Json msg;
        msg.set("jsonrpc", "2.0").set("id", id).set("result", std::move(result));
        send(msg);
    }

    void send_error(const Json& id, int code, const std::string& message)
    {
        Json err;
        err.set("code", code).set("message", message);
        Json msg;
        msg.set("jsonrpc", "2.0").set("id", id).set("error", err);
        send(msg);
    }

    void notify(const std::string& method, Json params)
    {
        Json msg;
        msg.set("jsonrpc", "2.0").set("method", method).set("params", std::move(params));
        send(msg);
    }

    void log(const std::string& text)
    {
        Json p;
        p.set("type", 4).set("message", text);
        notify("window/logMessage", p);
    }

    void dispatch(const Request& r)
    {
        const Json& p = r.params;
        const std::string& m = r.method;

        if (m == "initialize")
            reply(r.id, initialize(p));
        else if (m == "initialized")
        {
        }
        else if (m == "shutdown")
        {
            m_shutdown = true;
            reply(r.id, Json());
        }
        else if (m == "textDocument/didOpen")
            did_open(p);
        else if (m == "textDocument/didChange")
            did_change(p);
        else if (m == "textDocument/didClose")
            did_close(p);
        else if (m == "textDocument/didSave")
            did_save(p);
        else if (m == "workspace/didChangeWatchedFiles")
            did_change_watched_files(p);
        else if (m == "textDocument/hover")
            reply(r.id, hover(p));
        else if (m == "textDocument/definition")
            reply(r.id, definition(p));
        else if (m == "textDocument/references")
            reply(r.id, references(p));
        else if (m == "textDocument/documentHighlight")
            reply(r.id, document_highlight(p));
        else if (m == "textDocument/prepareRename")
            reply(r.id, prepare_rename(p));
        else if (m == "textDocument/rename")
            rename(r.id, p);
        else if (m == "textDocument/completion")
            reply(r.id, completion(p));
        else if (m == "textDocument/signatureHelp")
            reply(r.id, signature_help(p));
        else if (m == "textDocument/documentSymbol")
            reply(r.id, document_symbols(p));
        else if (m == "textDocument/inlayHint")
            reply(r.id, inlay_hints(p));
        else if (m == "workspace/symbol")
            reply(r.id, workspace_symbols(p));
        else if (!r.id.is_null())
            send_error(r.id, -32601, "Method not found: " + m);
    }

    Json initialize(const Json& params)
    {
        for (const auto& folder : params["workspaceFolders"].items())
            m_workspace_folders.push_back(fs::path(uri_to_path(folder["uri"].as_string())).lexically_normal());
        if (m_workspace_folders.empty() && params["rootUri"].is_string())
            m_workspace_folders.push_back(fs::path(uri_to_path(params["rootUri"].as_string())).lexically_normal());
        for (const auto& flag : params["initializationOptions"]["defines"].items())
            if (flag.is_string())
                m_target_flags.insert(flag.as_string());

        Json sync;
        sync.set("openClose", true).set("change", 1).set("save", Json::object().set("includeText", false));

        Json completion;
        completion.set("triggerCharacters", Json(Json::ArrayT{".", "@"}));

        Json sig;
        sig.set("triggerCharacters", Json(Json::ArrayT{"(", ","}));
        sig.set("retriggerCharacters", Json(Json::ArrayT{","}));

        Json caps;
        caps.set("textDocumentSync", sync)
            .set("hoverProvider", true)
            .set("definitionProvider", true)
            .set("referencesProvider", true)
            .set("documentHighlightProvider", true)
            .set("renameProvider", Json::object().set("prepareProvider", true))
            .set("completionProvider", completion)
            .set("signatureHelpProvider", sig)
            .set("documentSymbolProvider", true)
            .set("workspaceSymbolProvider", true)
            .set("inlayHintProvider", true);

        Json info;
        info.set("name", "floof-lsp").set("version", "0.1.0");

        Json result;
        result.set("capabilities", caps).set("serverInfo", info);
        return result;
    }

    static std::string read_file(const fs::path& p)
    {
        std::ifstream f(p, std::ios::binary);
        std::stringstream ss;
        ss << f.rdbuf();
        return ss.str();
    }

    static std::string module_name_for(const fs::path& src, const fs::path& file)
    {
        std::string rel = fs::relative(file, src).replace_extension("").generic_string();
        std::replace(rel.begin(), rel.end(), '/', '.');
        return rel;
    }

    static std::string module_name_in(const Project& p, const fs::path& file)
    {
        for (const auto& r : p.roots)
            if (stdlib::contains(r.dir, file))
                return module_name_for(r.base, file);
        return module_name_for(p.src, file);
    }

    static bool in_project(const Project& p, const fs::path& file)
    {
        for (const auto& r : p.roots)
            if (stdlib::contains(r.dir, file))
                return true;
        return stdlib::contains(p.src, file);
    }

    Project* stdlib_project_for(const std::string& path)
    {
        for (auto& [key, proj] : m_projects)
            if (!proj->is_stdlib && proj->files.count(path))
                return proj.get();

        const fs::path root = stdlib::root();
        std::string key = "stdlib:" + root.lexically_normal().string();
        auto it = m_projects.find(key);
        if (it != m_projects.end())
            return it->second.get();

        auto proj = std::make_unique<Project>();
        proj->root = root;
        proj->src = root;
        proj->is_stdlib = true;
        Project* p = proj.get();
        m_projects[key] = std::move(proj);
        load_config(*p);
        rescan(*p);
        return p;
    }

    Project* project_for(const std::string& path)
    {
        fs::path file = fs::path(path).lexically_normal();

        if (stdlib::contains(stdlib::root(), file))
            return stdlib_project_for(file.string());

        fs::path root;
        for (const auto& folder : m_workspace_folders)
            if (stdlib::contains(folder, file) && folder.string().size() > root.string().size())
                root = folder;
        bool is_workspace = !root.empty();
        if (is_workspace)
            for (fs::path dir = file.parent_path(); dir != root && stdlib::contains(root, dir); dir = dir.parent_path())
                if (fs::exists(dir / "main.floof"))
                {
                    root = dir;
                    break;
                }
        if (!is_workspace)
            root = file.parent_path();

        std::string key = (is_workspace ? "" : "loose:") + root.string();
        auto it = m_projects.find(key);
        if (it != m_projects.end())
            return it->second.get();

        auto proj = std::make_unique<Project>();
        proj->root = root;
        proj->src = root;
        proj->is_workspace = is_workspace;
        Project* p = proj.get();
        m_projects[key] = std::move(proj);
        load_config(*p);
        rescan(*p);
        return p;
    }

    void load_config(Project& p)
    {
        p.flags = m_target_flags;
        p.roots.clear();

        if (p.is_workspace)
            p.roots.push_back({p.src, p.src});

        const fs::path root = stdlib::root();
        if (root.empty())
            return;
        for (const auto& lib : stdlib::libraries())
            p.roots.push_back({root / lib.name, root});
    }

    void rescan(Project& p)
    {
        std::set<std::string> seen;
        for (const auto& root : p.roots)
            scan_root(p, root, seen);

        for (auto it = p.files.begin(); it != p.files.end();)
        {
            if (!seen.count(it->first) && !it->second->open)
                it = p.files.erase(it);
            else
            {
                if (!seen.count(it->first))
                    it->second->on_disk = false;
                ++it;
            }
        }
    }

    void scan_root(Project& p, const SourceRoot& root, std::set<std::string>& seen)
    {
        std::error_code ec;
        const fs::path std_root = stdlib::root();
        const bool skip_stdlib = !std_root.empty() && !stdlib::contains(std_root, root.dir) && root.dir != std_root;
        for (auto it = fs::recursive_directory_iterator(root.dir, fs::directory_options::skip_permission_denied, ec);
             !ec && it != fs::recursive_directory_iterator(); it.increment(ec))
        {
            if (skip_stdlib && it->is_directory() && it->path().lexically_normal() == std_root)
            {
                it.disable_recursion_pending();
                continue;
            }
            if (it->is_directory() && fs::exists(it->path() / "main.floof"))
            {
                it.disable_recursion_pending();
                continue;
            }
            if (!it->is_regular_file() || it->path().extension() != ".floof")
                continue;
            std::string path = it->path().lexically_normal().string();
            seen.insert(path);

            auto& slot = p.files[path];
            if (!slot)
            {
                slot = std::make_unique<SourceFile>();
                slot->path = path;
                slot->module = module_name_for(root.base, it->path());
            }
            slot->on_disk = true;
            if (slot->open)
                continue;

            std::error_code time_err;
            auto mtime = fs::last_write_time(it->path(), time_err);
            if (mtime != slot->mtime)
            {
                std::string text = read_file(it->path());
                if (text != slot->text)
                {
                    slot->text = std::move(text);
                    slot->gen++;
                }
                slot->mtime = mtime;
            }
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

        Project* p = project_for(path);
        if (out_project)
            *out_project = p;
        auto it = p->files.find(path);
        if (it != p->files.end())
            return it->second.get();

        auto f = std::make_unique<SourceFile>();
        f->path = path;
        f->module = module_name_in(*p, fs::path(path));
        f->text = read_file(path);
        f->on_disk = fs::exists(path);
        SourceFile* raw = f.get();
        p->files[path] = std::move(f);
        return raw;
    }

    void did_open(const Json& p)
    {
        const Json& doc = p["textDocument"];
        Project* proj;
        SourceFile* f = file_for(doc["uri"].as_string(), &proj);
        if (f == m_builtin.get())
            return;
        f->open = true;
        if (f->text != doc["text"].as_string())
        {
            f->text = doc["text"].as_string();
            f->gen++;
        }
        m_dirty.insert(proj);
    }

    void did_change(const Json& p)
    {
        Project* proj;
        SourceFile* f = file_for(p["textDocument"]["uri"].as_string(), &proj);
        if (f == m_builtin.get())
            return;
        for (const auto& change : p["contentChanges"].items())
        {
            if (change.has("range"))
            {
                ensure_lines(*f);
                size_t a = position_to_offset(*f, change["range"]["start"]);
                size_t b = position_to_offset(*f, change["range"]["end"]);
                f->text.replace(a, b - a, change["text"].as_string());
            }
            else
                f->text = change["text"].as_string();
            f->gen++;
            f->line_starts.clear();
        }
        m_dirty.insert(proj);
    }

    void did_close(const Json& p)
    {
        Project* proj;
        SourceFile* f = file_for(p["textDocument"]["uri"].as_string(), &proj);
        if (f == m_builtin.get())
            return;
        f->open = false;
        if ((proj->is_workspace || proj->is_stdlib) && f->on_disk)
        {
            f->mtime = {};
            rescan(*proj);
        }
        else
        {
            if (proj->published_paths.erase(f->path))
                publish_diagnostics(f->path, Json::array());
            proj->files.erase(f->path);
        }
        m_dirty.insert(proj);
    }

    void did_save(const Json& p)
    {
        Project* proj;
        file_for(p["textDocument"]["uri"].as_string(), &proj);
        if (!proj)
            return;
        rescan(*proj);
        m_dirty.insert(proj);
    }

    void did_change_watched_files(const Json& p)
    {
        for (const auto& change : p["changes"].items())
        {
            std::string path = uri_to_path(change["uri"].as_string());
            for (auto& [key, proj] : m_projects)
            {
                if (!in_project(*proj, path))
                    continue;
                rescan(*proj);
                m_dirty.insert(proj.get());
            }
        }
    }

    static void ensure_lines(SourceFile& f)
    {
        if (!f.line_starts.empty())
            return;
        f.line_starts.push_back(0);
        for (size_t i = 0; i < f.text.size(); i++)
            if (f.text[i] == '\n')
                f.line_starts.push_back(i + 1);
    }

    static size_t position_to_offset(SourceFile& f, const Json& pos)
    {
        ensure_lines(f);
        int line = pos["line"].as_int();
        if (line >= (int)f.line_starts.size())
            return f.text.size();
        int col = utf16_to_byte(f.line(line + 1), pos["character"].as_int());
        return f.offset(line + 1, col);
    }

    static Json make_position(const SourceFile& f, int line1, int byte_col)
    {
        Json p;
        p.set("line", std::max(0, line1 - 1)).set("character", byte_to_utf16(f.line(line1), byte_col));
        return p;
    }

    static Json make_range(const SourceFile& f, int line1, int col, int end_line1, int end_col)
    {
        Json r;
        r.set("start", make_position(f, line1, col)).set("end", make_position(f, end_line1, end_col));
        return r;
    }

    static Json name_range(const Decl& d)
    {
        return make_range(*d.file, d.line, d.col, d.line, d.col + (int)d.name.size());
    }

    static Json decl_location(const Decl& d)
    {
        Json loc;
        loc.set("uri", path_to_uri(d.file->path)).set("range", name_range(d));
        return loc;
    }

    static std::unique_ptr<ModuleAST> parse_recovering(const std::string& text, const std::string& module, bool& clean)
    {
        clean = false;
        std::string work = text;
        std::set<int> blanked;
        for (int attempt = 0; attempt < 12; attempt++)
        {
            try
            {
                Lexer lexer(work);
                Parser parser(lexer, module);
                auto ast = parser.parse_module();
                clean = attempt == 0;
                return ast;
            }
            catch (const std::exception& e)
            {
                int line = parse_error(e).line;
                if (line <= 0)
                    return nullptr;
                while (line > 1 && blanked.count(line))
                    line--;
                if (blanked.count(line))
                    return nullptr;
                blanked.insert(line);

                size_t start = 0;
                for (int l = 1; l < line && start != std::string::npos; l++)
                {
                    start = work.find('\n', start);
                    if (start != std::string::npos)
                        start++;
                }
                if (start == std::string::npos)
                    return nullptr;
                size_t end = work.find('\n', start);
                if (end == std::string::npos)
                    end = work.size();
                for (size_t i = start; i < end; i++)
                    work[i] = ' ';
            }
        }
        return nullptr;
    }

    void ensure_indexed(SourceFile& f)
    {
        if (f.indexed_gen == f.gen)
            return;
        f.indexed_gen = f.gen;

        f.line_starts.clear();
        ensure_lines(f);

        f.tokens.clear();
        Lexer lexer(f.text);
        while (true)
        {
            Token t = lexer.next();
            if (t.type == TokenType_EOF)
                break;
            f.tokens.push_back(std::move(t));
        }

        bool clean = false;
        auto ast = parse_recovering(f.text, f.module, clean);
        if (clean)
            f.last_good_text = f.text;
        if (!ast && !f.last_good_text.empty())
            ast = parse_recovering(f.last_good_text, f.module, clean);
        f.ast = std::move(ast);

        build_decls(f);
    }

    static int find_ident(
        const SourceFile& f,
        size_t from,
        const std::string& name,
        const std::function<bool(size_t)>& ok = nullptr
    )
    {
        for (size_t i = from; i < f.tokens.size(); i++)
            if (f.tokens[i].type == TokenType_Identifier && f.tokens[i].value == name && (!ok || ok(i)))
                return (int)i;
        return -1;
    }

    int tok_type(const SourceFile& f, int i) const
    {
        return i >= 0 && i < (int)f.tokens.size() ? (int)f.tokens[i].type : -1;
    }

    static size_t match_forward(const SourceFile& f, size_t open)
    {
        int depth = 0;
        for (size_t i = open; i < f.tokens.size(); i++)
        {
            int t = f.tokens[i].type;
            if (t == '{' || t == '(' || t == '[')
                depth++;
            else if (t == '}' || t == ')' || t == ']')
                if (--depth == 0)
                    return i;
        }
        return f.tokens.empty() ? 0 : f.tokens.size() - 1;
    }

    static size_t decl_end(const SourceFile& f, size_t from)
    {
        int depth = 0;
        for (size_t i = from; i < f.tokens.size(); i++)
        {
            int t = f.tokens[i].type;
            if (t == '(' || t == '[')
                depth++;
            else if (t == ')' || t == ']')
                depth--;
            else if (depth == 0 && t == '{')
                return match_forward(f, i);
            else if (depth == 0 && t == ';')
                return i;
        }
        return f.tokens.empty() ? 0 : f.tokens.size() - 1;
    }

    void set_pos(SourceFile& f, Decl& d, int tok, int fallback_line)
    {
        if (tok >= 0)
        {
            d.line = f.tokens[tok].line;
            d.col = f.tokens[tok].col;
        }
        else
        {
            d.line = std::max(1, fallback_line);
            std::string text = f.line(d.line);
            size_t p = 0;
            while ((p = text.find(d.name, p)) != std::string::npos)
            {
                bool start_ok = p == 0 || !is_ident_char(text[p - 1]);
                bool end_ok = p + d.name.size() >= text.size() || !is_ident_char(text[p + d.name.size()]);
                if (start_ok && end_ok)
                    break;
                p++;
            }
            d.col = p == std::string::npos ? 0 : (int)p;
        }
    }

    void set_extent(SourceFile& f, Decl& d, int name_tok)
    {
        d.end_line = d.line;
        d.end_col = d.col + (int)d.name.size();
        if (name_tok < 0)
            return;
        size_t end = decl_end(f, name_tok);
        if (end < f.tokens.size())
        {
            d.end_line = f.tokens[end].line;
            d.end_col = f.tokens[end].col + 1;
        }
    }

    void build_decls(SourceFile& f)
    {
        f.decls.clear();
        f.procs.clear();
        if (!f.ast)
            return;
        const ModuleAST& ast = *f.ast;

        auto top = [&](Decl::Kind kind, const auto& node, const ModuleScope* ns, bool is_pub,
                       const std::function<bool(size_t)>& ok) -> Decl& {
            Decl d;
            d.kind = kind;
            d.name = node->name;
            d.module_path = ns ? ns->path : "";
            d.qualified = qualify_name(ns, node->name);
            d.file = &f;
            d.is_pub = is_pub;
            int tok = find_ident(f, f.token_at_line(node->line), node->name, ok);
            set_pos(f, d, tok, node->line);
            set_extent(f, d, tok);
            f.decls.push_back(std::move(d));
            return f.decls.back();
        };

        auto prev_is = [&](const char* word) {
            return [&f, word](size_t i) { return i > 0 && f.tokens[i - 1].type == TokenType_Identifier && f.tokens[i - 1].value == word; };
        };

        for (const auto& s : ast.structs)
            top(Decl::Struct, s, s->ns, s->is_pub, prev_is("struct")).st = s.get();
        for (const auto& e : ast.enums)
        {
            Decl& d = top(Decl::Enum, e, e->ns, e->is_pub, prev_is("enum"));
            d.en = e.get();
            d.type = e->base_type.get();
        }
        for (const auto& a : ast.aliases)
        {
            Decl& d = top(Decl::Alias, a, a->ns, a->is_pub, prev_is("typename"));
            d.alias = a.get();
            d.type = a->target.get();
        }
        for (const auto& g : ast.globals)
        {
            Decl& d = top(Decl::Global, g, g->ns, g->is_pub, [&f](size_t i) {
                int n = i + 1 < f.tokens.size() ? (int)f.tokens[i + 1].type : -1;
                return n == '=' || n == ';' || n == '@';
            });
            d.global = g.get();
            d.type = g->type.get();
        }
        for (const auto& a : ast.attrdefs)
        {
            Decl& d = top(Decl::AttrDef, a, nullptr, a->is_pub, [&f](size_t i) { return i > 0 && f.tokens[i - 1].type == '@'; });
            d.attrdef = a.get();
        }
        for (const auto& p : ast.procs)
        {
            Decl& d = top(Decl::Proc, p, p->ns, p->is_pub, [&f](size_t i) {
                int n = i + 1 < f.tokens.size() ? (int)f.tokens[i + 1].type : -1;
                return n == '(' || n == '<';
            });
            d.proc = p.get();
            d.type = p->return_type.get();
        }

        size_t top_count = f.decls.size();
        for (size_t di = 0; di < top_count; di++)
        {
            Decl owner = f.decls[di];
            size_t from = f.token_at_line(owner.line);
            int name_tok = find_ident(f, from, owner.name);
            size_t cursor = name_tok >= 0 ? name_tok + 1 : from;
            while (cursor < f.tokens.size() && f.tokens[cursor].type != '{')
                cursor++;

            auto member = [&](Decl::Kind kind, const std::string& name, const std::function<bool(size_t)>& ok) -> Decl& {
                Decl d;
                d.kind = kind;
                d.name = name;
                d.file = &f;
                d.parent = (int)di;
                d.module_path = owner.module_path;
                d.qualified = owner.qualified + "." + name;
                int tok = find_ident(f, cursor, name, ok);
                set_pos(f, d, tok, owner.line);
                d.end_line = d.line;
                d.end_col = d.col + (int)name.size();
                if (tok >= 0)
                    cursor = tok + 1;
                f.decls.push_back(std::move(d));
                return f.decls.back();
            };

            if (owner.kind == Decl::Struct)
            {
                for (const auto& field : owner.st->fields)
                {
                    Decl& d = member(Decl::Field, field->name, [&f](size_t i) {
                        int n = i + 1 < f.tokens.size() ? (int)f.tokens[i + 1].type : -1;
                        return n == ',' || n == '}' || n == '=' || n == '@';
                    });
                    d.field = field.get();
                    d.type = field->type.get();
                    d.is_pub = owner.is_pub;
                }
            }
            else if (owner.kind == Decl::Enum)
            {
                for (const auto& v : owner.en->values)
                {
                    Decl& d = member(Decl::EnumValue, v.name, [&f](size_t i) {
                        int n = i + 1 < f.tokens.size() ? (int)f.tokens[i + 1].type : -1;
                        return n == ',' || n == '}' || n == '=' || n == '(';
                    });
                    d.value = &v;
                    d.is_pub = owner.is_pub;
                }
            }
        }

        for (size_t di = 0; di < top_count; di++)
        {
            const Decl& owner = f.decls[di];
            if (owner.kind != Decl::Proc)
                continue;

            ProcScope scope;
            scope.decl_index = (int)di;
            scope.start_line = std::min((int)owner.proc->line, owner.line);
            scope.end_line = owner.end_line;

            int name_tok = find_ident(f, f.token_at_line(owner.line), owner.name);
            size_t cursor = name_tok >= 0 ? name_tok + 1 : f.token_at_line(owner.line);

            for (const auto& param : owner.proc->params)
            {
                Decl d;
                d.kind = Decl::Param;
                d.name = param.name;
                d.file = &f;
                d.param = &param;
                d.type = param.type.get();
                d.scope = (int)f.procs.size();
                int tok = find_ident(f, cursor, param.name, [&f](size_t i) {
                    int n = i + 1 < f.tokens.size() ? (int)f.tokens[i + 1].type : -1;
                    return n == ',' || n == ')' || n == '=';
                });
                set_pos(f, d, tok, owner.line);
                d.end_line = d.line;
                d.end_col = d.col + (int)d.name.size();
                if (tok >= 0)
                    cursor = tok + 1;
                scope.locals.push_back(std::move(d));
            }

            if (owner.proc->body)
                collect_locals(f, owner.proc->body.get(), scope, (int)f.procs.size());
            f.procs.push_back(std::move(scope));
        }
    }

    void add_local(SourceFile& f, const VarDecl* var, ProcScope& scope, int scope_index)
    {
        Decl d;
        d.kind = Decl::Local;
        d.name = var->name;
        d.file = &f;
        d.var = var;
        d.type = var->type.get();
        d.scope = scope_index;
        int tok = find_ident(f, f.token_at_line((int)var->line - 1), var->name, [&f](size_t i) {
            int n = i + 1 < f.tokens.size() ? (int)f.tokens[i + 1].type : -1;
            return n == '=' || n == ';';
        });
        set_pos(f, d, tok, var->line);
        d.end_line = d.line;
        d.end_col = d.col + (int)d.name.size();
        scope.locals.push_back(std::move(d));
    }

    void collect_locals(SourceFile& f, const StmtNode* s, ProcScope& scope, int scope_index)
    {
        if (!s)
            return;
        if (auto* b = dynamic_cast<const BlockStmt*>(s))
            for (const auto& st : b->statements)
                collect_locals(f, st.get(), scope, scope_index);
        else if (auto* v = dynamic_cast<const VarDecl*>(s))
            add_local(f, v, scope, scope_index);
        else if (auto* i = dynamic_cast<const IfStmt*>(s))
        {
            add_condition_bindings(f, i->condition.get(), scope, scope_index);
            collect_locals(f, i->then_branch.get(), scope, scope_index);
            collect_locals(f, i->else_branch.get(), scope, scope_index);
        }
        else if (auto* w = dynamic_cast<const WhileStmt*>(s))
        {
            add_condition_bindings(f, w->condition.get(), scope, scope_index);
            collect_locals(f, w->then_branch.get(), scope, scope_index);
        }
        else if (auto* d = dynamic_cast<const DoWhileStmt*>(s))
            collect_locals(f, d->then_branch.get(), scope, scope_index);
        else if (auto* fo = dynamic_cast<const ForStmt*>(s))
        {
            if (fo->init_decl)
                add_local(f, fo->init_decl.get(), scope, scope_index);
            add_condition_bindings(f, fo->condition.get(), scope, scope_index);
            collect_locals(f, fo->body.get(), scope, scope_index);
        }
        else if (auto* m = dynamic_cast<const MatchStmt*>(s))
            for (const auto& c : m->cases)
            {
                add_bindings(f, *c, scope, scope_index);
                collect_locals(f, c->body.get(), scope, scope_index);
            }
    }

    void add_bindings(SourceFile& f, const MatchCase& c, ProcScope& scope, int scope_index)
    {
        auto* access = c.values.empty() ? nullptr : dynamic_cast<const MemberAccess*>(c.values[0].get());
        if (c.has_bindings && access)
            add_bindings(f, access, c.bindings, scope, scope_index);
    }

    void add_condition_bindings(SourceFile& f, const ExprNode* cond, ProcScope& scope, int scope_index)
    {
        std::vector<const CallExpr*> patterns;
        find_condition_patterns(cond, patterns);
        for (const auto* call : patterns)
        {
            std::vector<std::string> names;
            for (const auto& arg : call->args)
            {
                auto* id = pattern_binding(arg.get());
                names.push_back(id ? id->name : "");
            }
            add_bindings(f, static_cast<const MemberAccess*>(call->callee.get()), names, scope, scope_index);
        }
    }

    const ::EnumValue* find_enum_value_decl(const SourceFile& f, const MemberAccess* access) const
    {
        auto* id = dynamic_cast<const Identifier*>(access->object.get());
        if (!id)
            return nullptr;
        const std::string enum_name = id->name.substr(id->name.rfind('.') + 1);
        const ::EnumValue* value = nullptr;
        auto search = [&](const SourceFile& file) {
            if (!value && file.ast)
                for (const auto& e : file.ast->enums)
                    if (e->name == enum_name)
                        for (const auto& v : e->values)
                            if (v.name == access->member)
                                value = &v;
        };
        search(f);
        for (const auto& [key, proj] : m_projects)
            for (const auto& [path, file] : proj->files)
                search(*file);
        return value;
    }

    const TypeNode* local_type(const Decl& d) const
    {
        if (d.type || !d.pattern)
            return d.type;
        const ::EnumValue* value = find_enum_value_decl(*d.file, d.pattern);
        return value && d.pattern_index < value->payload.size() ? value->payload[d.pattern_index].get() : nullptr;
    }

    void add_bindings(
        SourceFile& f,
        const MemberAccess* access,
        const std::vector<std::string>& bindings,
        ProcScope& scope,
        int scope_index
    )
    {
        const ::EnumValue* value = find_enum_value_decl(f, access);
        size_t cursor = f.token_at_line((int)access->line - 1);
        for (size_t i = 0; i < bindings.size(); i++)
        {
            if (bindings[i].empty())
                continue;
            Decl d;
            d.kind = Decl::Local;
            d.name = bindings[i];
            d.file = &f;
            d.type = value && i < value->payload.size() ? value->payload[i].get() : nullptr;
            d.pattern = access;
            d.pattern_index = i;
            d.scope = scope_index;
            int tok = find_ident(f, cursor, d.name, [&f](size_t k) {
                int prev = k > 0 ? (int)f.tokens[k - 1].type : -1;
                if (prev == '&' && k > 1)
                    prev = (int)f.tokens[k - 2].type;
                int next = k + 1 < f.tokens.size() ? (int)f.tokens[k + 1].type : -1;
                return (prev == '(' || prev == ',') && (next == ',' || next == ')');
            });
            set_pos(f, d, tok, access->line);
            d.end_line = d.line;
            d.end_col = d.col + (int)d.name.size();
            if (tok >= 0)
                cursor = tok + 1;
            if (d.name != "_")
                scope.locals.push_back(std::move(d));
        }
    }

    static int block_end_line(const SourceFile& f, int line, int fallback)
    {
        int depth = 0;
        for (int i = (int)f.token_at_line(line) - 1; i >= 0; i--)
        {
            int t = f.tokens[i].type;
            if (t == '}')
                depth++;
            else if (t == '{' && depth-- == 0)
                return f.tokens[match_forward(f, i)].line;
        }
        return fallback;
    }

    std::vector<SourceFile*> all_files(Project* p)
    {
        std::vector<SourceFile*> out;
        ensure_indexed(*m_builtin);
        out.push_back(m_builtin.get());
        if (p)
            for (auto& [path, f] : p->files)
            {
                ensure_indexed(*f);
                out.push_back(f.get());
            }
        return out;
    }

    static const ModuleScope& scope_of(const SourceFile& file)
    {
        static const ModuleScope empty;
        return file.ast && file.ast->scope ? *file.ast->scope : empty;
    }

    const ModuleScope& full_scope(const std::vector<SourceFile*>& files, SourceFile& file)
    {
        if (file.ast && file.ast->scope)
            inherit_usings(*file.ast, [&](const std::string& path) -> const ModuleAST* {
                for (SourceFile* f : files)
                    if (f->module == path)
                    {
                        ensure_indexed(*f);
                        return f->ast.get();
                    }
                return nullptr;
            }, [](const auto&...) {});
        return scope_of(file);
    }

    struct Context
    {
        Project* project = nullptr;
        SourceFile* file = nullptr;
        std::vector<SourceFile*> files;
        const ModuleScope* scope = nullptr;
        int line = 0;
        size_t offset = 0;
    };

    Context make_context(const Json& params)
    {
        Context c;
        c.file = file_for(params["textDocument"]["uri"].as_string(), &c.project);
        c.files = all_files(c.project);
        ensure_indexed(*c.file);
        c.scope = &full_scope(c.files, *c.file);
        if (params.has("position"))
        {
            c.offset = position_to_offset(*c.file, params["position"]);
            c.line = params["position"]["line"].as_int() + 1;
        }
        return c;
    }

    int rank(const Context& c, const Decl& d) const
    {
        if (d.file == c.file || (!d.module_path.empty() && d.module_path == c.scope->path))
            return 3;
        if (!d.is_pub)
            return 1;
        if (d.module_path.empty())
            return 2;
        return c.scope->opens(d.module_path) ? 2 : 1;
    }

    std::vector<const Decl*> find_top_level(
        const Context& c,
        const std::string& name,
        const std::function<bool(const Decl&)>& filter = nullptr
    )
    {
        std::string module, plain = name;
        if (size_t dot = name.rfind('.'); dot != std::string::npos)
        {
            module = c.scope->module_called(name.substr(0, dot));
            if (module.empty())
                module = name.substr(0, dot);
            plain = name.substr(dot + 1);
        }
        return find_in_module(c, module, plain, filter);
    }

    std::vector<const Decl*> find_in_module(
        const Context& c,
        const std::string& module,
        const std::string& plain,
        const std::function<bool(const Decl&)>& filter = nullptr
    )
    {
        std::vector<std::pair<int, const Decl*>> hits;
        for (SourceFile* f : c.files)
            for (const auto& d : f->decls)
            {
                if (d.parent >= 0 || d.name != plain)
                    continue;
                if (filter && !filter(d))
                    continue;
                if (!module.empty() && d.module_path != module)
                    continue;
                int score = module.empty() ? rank(c, d) : 3;
                hits.push_back({score, &d});
            }

        std::stable_sort(hits.begin(), hits.end(), [](auto& a, auto& b) { return a.first > b.first; });
        std::vector<const Decl*> out;
        for (auto& [rank, d] : hits)
            if (rank == hits.front().first)
                out.push_back(d);
        return out;
    }

    const ProcScope* enclosing_proc(const SourceFile& f, int line) const
    {
        const ProcScope* best = nullptr;
        for (const auto& s : f.procs)
            if (s.start_line <= line && line <= s.end_line && (!best || s.start_line >= best->start_line))
                best = &s;
        return best;
    }

    const Decl* find_local(const SourceFile& f, int line, int col, const std::string& name) const
    {
        const ProcScope* scope = enclosing_proc(f, line);
        if (!scope)
            return nullptr;
        const Decl* best = nullptr;
        for (const auto& d : scope->locals)
        {
            bool before = d.kind == Decl::Param || d.line < line || (d.line == line && d.col <= col);
            if (d.name == name && before)
                best = &d;
        }
        return best;
    }

    static std::vector<const Decl*> members(const Decl& owner)
    {
        std::vector<const Decl*> out;
        const SourceFile* f = owner.file;
        int idx = (int)(&owner - f->decls.data());
        for (const auto& d : f->decls)
            if (d.parent == idx)
                out.push_back(&d);
        return out;
    }

    const Decl* resolve_type_decl(const Context& c, TypeRef& t, int depth = 0)
    {
        if (!t.valid || t.name == ".." || t.name == "fn" || depth > 8)
            return nullptr;
        auto hits = find_top_level(c, t.name, [](const Decl& d) {
            return d.kind == Decl::Struct || d.kind == Decl::Enum || d.kind == Decl::Alias;
        });
        if (hits.empty())
            return nullptr;
        const Decl* d = hits.front();
        if (d->kind == Decl::Alias)
        {
            TypeRef target = from_node(d->type);
            target.ptr += t.ptr;
            target.dims += t.dims;
            t = target;
            return resolve_type_decl(c, t, depth + 1);
        }
        return d;
    }

    static Bindings bindings_for(const Decl& st, const TypeRef& t)
    {
        Bindings b;
        if (!st.st)
            return b;
        for (size_t i = 0; i < st.st->generic_params.size() && i < t.args.size(); i++)
            b[st.st->generic_params[i]] = t.args[i];
        return b;
    }

    TypeRef value_type(const Decl& d, const Bindings& b = {})
    {
        if (d.kind == Decl::Param && d.param && d.param->is_variadic)
        {
            TypeRef slice;
            slice.name = "..";
            slice.valid = true;
            slice.args.push_back(from_node(d.type, b));
            return slice;
        }
        if (d.kind == Decl::EnumValue)
        {
            TypeRef t;
            t.name = d.file->decls[d.parent].qualified;
            t.valid = true;
            return t;
        }
        return from_node(local_type(d), b);
    }

    struct Segment
    {
        enum Kind { Name, Call, Index } kind;
        std::string name;
        int tok = -1;
    };

    std::vector<Segment> read_chain(const SourceFile& f, int end)
    {
        std::vector<Segment> segs;
        int j = end - 1;
        while (j >= 0)
        {
            int t = f.tokens[j].type;
            if (t == ']' || t == ')')
            {
                int open = t == ']' ? '[' : '(';
                int depth = 0;
                int k = j;
                for (; k >= 0; k--)
                {
                    int tk = f.tokens[k].type;
                    if (tk == t)
                        depth++;
                    else if (tk == open && --depth == 0)
                        break;
                }
                if (k < 0)
                    break;
                segs.push_back({t == ']' ? Segment::Index : Segment::Call, "", k});
                j = k - 1;
                if (t == ')' && j >= 0 && f.tokens[j].type == '>')
                {
                    int d = 0, k2 = j;
                    for (; k2 >= 0; k2--)
                    {
                        int tk = f.tokens[k2].type;
                        if (tk == '>')
                            d++;
                        else if (tk == '<' && --d == 0)
                            break;
                        else if (tk == ';' || tk == '{' || tk == '}')
                        {
                            k2 = -1;
                            break;
                        }
                    }
                    if (k2 > 0)
                        j = k2 - 1;
                }
                continue;
            }
            if (t == TokenType_Identifier)
            {
                segs.push_back({Segment::Name, f.tokens[j].value, j});
                j--;
                if (j >= 1 && f.tokens[j].type == '.' && f.tokens[j - 1].type != '.')
                {
                    j--;
                    continue;
                }
            }
            break;
        }
        std::reverse(segs.begin(), segs.end());
        while (!segs.empty() && segs.front().kind != Segment::Name)
            segs.erase(segs.begin());
        return segs;
    }

    Thing proc_result(const std::vector<const Decl*>& procs)
    {
        Thing t;
        for (const Decl* d : procs)
            if (d->kind == Decl::Proc && d->type)
            {
                t.kind = Thing::Value;
                t.type = from_node(d->type);
                break;
            }
        return t;
    }

    Thing member(
        const Context& c,
        const Thing& thing,
        const std::string& name,
        bool called,
        std::vector<const Decl*>* out_decls
    )
    {
        Thing r;
        if (thing.kind == Thing::Module)
        {
            auto hits = find_in_module(c, thing.module, name);
            if (!hits.empty())
            {
                if (out_decls)
                    *out_decls = hits;
                const Decl* d = hits.front();
                if (d->kind == Decl::Enum)
                {
                    r.kind = Thing::EnumType;
                    r.decl = d;
                }
                else if (d->kind == Decl::Proc)
                    r = called ? proc_result(hits) : Thing{};
                else if (d->kind == Decl::Global)
                {
                    r.kind = Thing::Value;
                    r.type = value_type(*d);
                }
                return r;
            }
            return r;
        }
        if (thing.kind == Thing::EnumType)
        {
            for (const Decl* m : members(*thing.decl))
                if (m->name == name)
                {
                    if (out_decls)
                        *out_decls = {m};
                    r.kind = Thing::Value;
                    r.type = value_type(*m);
                    return r;
                }
            return r;
        }
        if (thing.kind == Thing::Value)
        {
            TypeRef t = thing.type;
            if (t.name == "..")
            {
                r.kind = Thing::Value;
                r.type.valid = true;
                if (name == "len")
                    r.type.name = "usize";
                else if (name == "data" && !t.args.empty())
                {
                    r.type = t.args[0];
                    r.type.ptr++;
                }
                else
                    r.kind = Thing::None;
                return r;
            }
            const Decl* st = resolve_type_decl(c, t);
            if (!st || st->kind != Decl::Struct)
                return r;
            Bindings b = bindings_for(*st, t);
            for (const Decl* m : members(*st))
                if (m->name == name)
                {
                    if (out_decls)
                        *out_decls = {m};
                    r.kind = Thing::Value;
                    r.type = value_type(*m, b);
                    return r;
                }
        }
        return r;
    }

    Thing head(const Context& c, const SourceFile& f, const Segment& s, bool called, std::vector<const Decl*>* out_decls)
    {
        Thing r;
        const Token& tok = f.tokens[s.tok];
        if (!called)
            if (const Decl* local = find_local(f, tok.line, tok.col, s.name))
            {
                if (out_decls)
                    *out_decls = {local};
                r.kind = Thing::Value;
                r.type = value_type(*local);
                return r;
            }

        auto hits = find_top_level(c, s.name);
        if (!hits.empty())
        {
            if (out_decls)
                *out_decls = hits;
            const Decl* d = hits.front();
            if (d->kind == Decl::Enum)
            {
                r.kind = Thing::EnumType;
                r.decl = d;
            }
            else if (d->kind == Decl::Proc)
                r = called ? proc_result(hits) : Thing{};
            else if (d->kind == Decl::Global)
            {
                r.kind = Thing::Value;
                r.type = value_type(*d);
            }
            return r;
        }

        return r;
    }

    size_t module_prefix(const Context& c, const SourceFile& f, const std::vector<Segment>& segs, Thing& out)
    {
        if (segs.empty() || segs[0].kind != Segment::Name)
            return 0;
        const Token& root = f.tokens[segs[0].tok];
        if (find_local(f, root.line, root.col, segs[0].name))
            return 0;
        bool hidden = false;
        for (const Decl* d : find_top_level(c, segs[0].name))
            hidden = hidden || (d->kind == Decl::Global && rank(c, *d) >= 2);

        size_t found = 0;
        std::string path;
        for (size_t i = 0; i < segs.size() && segs[i].kind == Segment::Name; i++)
        {
            path += (i ? "." : "") + segs[i].name;
            if (c.scope->aliases.count(path) || (!hidden && !c.scope->module_called(path).empty()))
            {
                found = i + 1;
                out.kind = Thing::Module;
                out.module = c.scope->module_called(path);
            }
        }
        return found;
    }

    Thing evaluate(
        const Context& c,
        const SourceFile& f,
        const std::vector<Segment>& segs,
        std::vector<const Decl*>* last_decls = nullptr
    )
    {
        Thing cur;
        size_t first = 0;
        if (size_t count = module_prefix(c, f, segs, cur))
        {
            if (last_decls)
                last_decls->clear();
            first = count;
        }
        for (size_t i = first; i < segs.size(); i++)
        {
            const Segment& s = segs[i];
            bool called = i + 1 < segs.size() && segs[i + 1].kind == Segment::Call;
            if (s.kind == Segment::Name)
            {
                std::vector<const Decl*> decls;
                cur = i == 0 ? head(c, f, s, called, &decls) : member(c, cur, s.name, called, &decls);
                if (last_decls)
                    *last_decls = decls;
                if (called)
                    i++;
            }
            else if (s.kind == Segment::Index)
            {
                if (cur.kind != Thing::Value)
                    return {};
                TypeRef& t = cur.type;
                if (t.name == ".." && !t.args.empty())
                    t = t.args[0];
                else if (t.dims > 0)
                    t.dims--;
                else if (t.ptr > 0)
                    t.ptr--;
                else
                    return {};
            }
            else
                return {};
            if (cur.kind == Thing::None && i + 1 < segs.size())
                return {};
        }
        return cur;
    }

    std::vector<const Decl*> resolve_token(const Context& c, SourceFile& f, int ti)
    {
        std::vector<const Decl*> out;
        if (ti < 0 || ti >= (int)f.tokens.size() || f.tokens[ti].type != TokenType_Identifier)
            return out;
        const Token& tok = f.tokens[ti];

        for (const auto& d : f.decls)
            if (d.line == tok.line && d.col == tok.col)
                return {&d};
        for (const auto& s : f.procs)
            for (const auto& d : s.locals)
                if (d.line == tok.line && d.col == tok.col)
                    return {&d};

        if (tok_type(f, ti + 1) == ':' && (tok_type(f, ti - 1) == '{' || tok_type(f, ti - 1) == ','))
        {
            int depth = 0, k = ti - 1;
            for (; k >= 0; k--)
            {
                int t = f.tokens[k].type;
                if (t == '}' || t == ')' || t == ']')
                    depth++;
                else if (t == '(' || t == '[')
                {
                    if (depth == 0)
                        break;
                    depth--;
                }
                else if (t == '{')
                {
                    if (depth == 0)
                        break;
                    depth--;
                }
            }
            if (k > 0 && f.tokens[k].type == '{')
            {
                int name_end = k;
                if (tok_type(f, k - 1) == '>')
                {
                    int d = 0, k2 = k - 1;
                    for (; k2 >= 0; k2--)
                    {
                        int tt = f.tokens[k2].type;
                        if (tt == '>')
                            d++;
                        else if (tt == '<' && --d == 0)
                            break;
                    }
                    name_end = k2;
                }
                auto segs = read_chain(f, name_end);
                std::string type_name;
                for (const auto& s : segs)
                    if (s.kind == Segment::Name)
                        type_name += (type_name.empty() ? "" : ".") + s.name;
                if (!type_name.empty())
                {
                    TypeRef t;
                    t.name = type_name;
                    t.valid = true;
                    if (const Decl* st = resolve_type_decl(c, t))
                        for (const Decl* m : members(*st))
                            if (m->name == tok.value)
                                return {m};
                }
            }
        }

        if (tok_type(f, ti - 1) == '@')
            return find_top_level(c, tok.value, [](const Decl& d) { return d.kind == Decl::AttrDef; });

        auto segs = read_chain(f, ti + 1);
        if (segs.empty())
            return out;
        evaluate(c, f, segs, &out);
        return out;
    }

    int token_at(const SourceFile& f, size_t offset) const
    {
        for (size_t i = 0; i < f.tokens.size(); i++)
        {
            const Token& t = f.tokens[i];
            if (t.offset > offset)
                break;
            if (t.type == TokenType_Identifier && offset <= t.offset + t.value.size())
                return (int)i;
        }
        return -1;
    }

    static std::string doc_comment(const Decl& d)
    {
        std::vector<std::string> lines;
        const SourceFile& f = *d.file;
        int first = d.line;
        if (d.parent < 0 && d.scope < 0)
        {
            const ASTNode* node = d.proc ? (const ASTNode*)d.proc : d.st ? (const ASTNode*)d.st : d.en ? (const ASTNode*)d.en
                : d.global ? (const ASTNode*)d.global : d.alias ? (const ASTNode*)d.alias : nullptr;
            if (node && node->line > 0)
                first = std::min(first, (int)node->line);
        }
        for (int l = first - 1; l >= 1; l--)
        {
            std::string text = f.line(l);
            size_t s = text.find_first_not_of(" \t");
            if (s == std::string::npos || text.compare(s, 2, "//") != 0)
                break;
            std::string body = text.substr(s + 2);
            if (!body.empty() && body[0] == '/')
                body = body.substr(1);
            if (!body.empty() && body[0] == ' ')
                body = body.substr(1);
            lines.push_back(body);
        }
        std::reverse(lines.begin(), lines.end());
        std::string out;
        for (const auto& l : lines)
            out += l + "\n";
        return out;
    }

    std::string decl_signature(const Decl& d)
    {
        const std::string pub = d.is_pub ? "pub " : "";
        switch (d.kind)
        {
        case Decl::Proc: return proc_signature(d.proc);
        case Decl::Struct:
        {
            std::string s = pub + "struct " + d.qualified +
                generic_params_to_string(*d.st) + attributes_to_string(d.st->attributes) + "\n{\n";
            for (size_t i = 0; i < d.st->fields.size(); i++)
            {
                const auto& fld = d.st->fields[i];
                s += "    " + type_to_string(fld->type.get()) + " " + fld->name + attributes_to_string(fld->attributes);
                if (fld->default_value)
                    s += " = " + expr_to_string(fld->default_value.get());
                s += i + 1 < d.st->fields.size() ? ",\n" : "\n";
            }
            return s + "}";
        }
        case Decl::Enum:
        {
            std::string s = pub + "enum " + d.qualified + generic_params_to_string(*d.en);
            if (d.en->base_type)
                s += " : " + type_to_string(d.en->base_type.get());
            s += attributes_to_string(d.en->attributes) + "\n{\n";
            for (size_t i = 0; i < d.en->values.size(); i++)
            {
                s += "    " + d.en->values[i].name + payload_to_string(d.en->values[i]);
                if (d.en->values[i].expr)
                    s += " = " + expr_to_string(d.en->values[i].expr.get());
                s += i + 1 < d.en->values.size() ? ",\n" : "\n";
            }
            return s + "}";
        }
        case Decl::Global:
        {
            std::string s = pub + type_to_string(d.type) + " " + d.qualified + attributes_to_string(d.global->attributes);
            if (d.global->init)
                s += " = " + expr_to_string(d.global->init.get());
            return s;
        }
        case Decl::Alias: return pub + "typename " + d.qualified + " = " + type_to_string(d.type);
        case Decl::AttrDef:
        {
            std::string s = pub + "attrdef @" + d.name;
            if (!d.attrdef->params.empty())
            {
                s += "(";
                for (size_t i = 0; i < d.attrdef->params.size(); i++)
                    s += (i ? ", " : "") + d.attrdef->params[i];
                s += ")";
            }
            std::string attrs = attributes_to_string(d.attrdef->attributes);
            for (size_t i = 2; i < attrs.size(); i++)
                if (attrs[i] == ' ' && attrs[i + 1] == '@')
                    attrs.insert(i, ",");
            return s + " =" + attrs;
        }
        case Decl::Field:
        {
            const Decl& owner = d.file->decls[d.parent];
            std::string s = type_to_string(d.type) + " " + owner.qualified + "." + d.name + attributes_to_string(d.field->attributes);
            if (d.field->default_value)
                s += " = " + expr_to_string(d.field->default_value.get());
            return s;
        }
        case Decl::EnumValue:
        {
            const Decl& owner = d.file->decls[d.parent];
            std::string s = owner.qualified + "." + d.name + payload_to_string(*d.value);
            if (d.value->expr)
                s += " = " + expr_to_string(d.value->expr.get());
            return s;
        }
        case Decl::Param: return "(parameter) " + param_to_string(*d.param);
        case Decl::Local:
        {
            if (!d.var)
            {
                const TypeNode* type = local_type(d);
                return "(match binding) " + (type ? type_to_string(type) + " " : "") + d.name;
            }
            std::string s = "(local) " + type_to_string(d.type) + " " + d.name;
            if (d.var->init)
                s += " = " + expr_to_string(d.var->init.get());
            return s;
        }
        }
        return d.name;
    }

    std::string hover_text(const Decl& d)
    {
        std::string md = "```flooflang\n" + decl_signature(d) + "\n```\n";
        std::string doc = doc_comment(d);
        if (!doc.empty())
            md += "\n" + doc;
        if (d.scope < 0 && d.file->module != BUILTIN_MODULE_NAME && !scope_of(*d.file).path.empty())
            md += "\n*module* `" + scope_of(*d.file).path + "`";
        else if (d.file->module == BUILTIN_MODULE_NAME)
            md += "\n*builtin*";
        return md;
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
            "cast", "sizeof", "typeof", "typeinfo", "true", "false", "null", "import", "as", "struct", "enum", "pub",
            "extern", "typename", "attrdef", "require", "const", "volatile",
            "atomic_load", "atomic_store", "atomic_exchange", "atomic_compare_exchange", "atomic_add", "atomic_sub",
            "atomic_and", "atomic_or", "atomic_xor", "atomic_fence"
        };
        return words;
    }

    static const std::map<std::string, std::string>& builtin_attributes(void)
    {
        static const std::map<std::string, std::string> attrs = {
            {"align", "@align(N): align a declaration or field to N bytes"},
            {"callconv", "@callconv(name): calling convention (c, cdecl, stdcall, fastcall, vectorcall, thiscall, win64, sysv)"},
            {"feat", "@feat(FLAG): only compile the declaration when FLAG is set"},
            {"noreturn", "@noreturn: the function never returns"},
            {"inline", "@inline: always inline the function"},
            {"thread_local", "@thread_local: every thread gets its own copy of the global"},
            {"packed", "@packed: lay out the struct's fields with no padding"},
        };
        return attrs;
    }

    Json hover(const Json& p)
    {
        Context c = make_context(p);
        SourceFile& f = *c.file;
        int ti = token_at(f, c.offset);
        if (ti < 0)
            return Json();
        const Token& tok = f.tokens[ti];

        std::string md;
        auto decls = resolve_token(c, f, ti);
        if (!decls.empty())
        {
            for (size_t i = 0; i < decls.size() && i < 4; i++)
                md += (i ? "\n\n---\n\n" : "") + hover_text(*decls[i]);
            if (decls.size() > 4)
                md += "\n\n*+" + std::to_string(decls.size() - 4) + " more overloads*";
        }
        else if (tok_type(f, ti - 1) == '@' && builtin_attributes().count(tok.value))
            md = "```flooflang\n@" + tok.value + "\n```\n" + builtin_attributes().at(tok.value);
        else if (builtin_types().count(tok.value))
            md = "```flooflang\n" + tok.value + "\n```\nbuiltin type";
        else
        {
            if (tok_type(f, ti - 1) == '.')
            {
                auto segs = read_chain(f, ti - 1);
                Thing owner = evaluate(c, f, segs);
                if (owner.kind == Thing::Value && owner.type.name == ".." && (tok.value == "len" || tok.value == "data"))
                {
                    Thing m = member(c, owner, tok.value, false, nullptr);
                    md = "```flooflang\n" + m.type.to_string() + " " + tok.value + "\n```\nvariadic slice member";
                }
            }
            if (md.empty())
                return Json();
        }

        Json contents;
        contents.set("kind", "markdown").set("value", md);
        Json r;
        r.set("contents", contents)
         .set("range", make_range(f, tok.line, tok.col, tok.line, tok.col + (int)tok.value.size()));
        return r;
    }

    Json definition(const Json& p)
    {
        Context c = make_context(p);
        SourceFile& f = *c.file;
        int ti = token_at(f, c.offset);

        if (ti >= 0)
        {
            int k = ti;
            while (k >= 2 && f.tokens[k - 1].type == '.' && f.tokens[k - 2].type == TokenType_Identifier)
                k -= 2;
            if (k >= 1 && f.tokens[k - 1].type == TokenType_Identifier && f.tokens[k - 1].value == "import" && c.project)
            {
                std::string mod;
                for (int i = k; i < (int)f.tokens.size() && f.tokens[i].type != ';' && f.tokens[i].value != "as"; i++)
                    mod += token_text(f.tokens[i]);
                Json out = Json::array();
                for (auto& [path, sf] : c.project->files)
                {
                    ensure_indexed(*sf);
                    if (scope_of(*sf).path == mod)
                    {
                        Json loc;
                        loc.set("uri", path_to_uri(path)).set("range", make_range(*sf, 1, 0, 1, 0));
                        out.push(loc);
                    }
                }
                if (out.size() > 0)
                    return out;
            }
        }

        Json out = Json::array();
        for (const Decl* d : resolve_token(c, f, ti))
            if (!d->file->path.empty())
                out.push(decl_location(*d));
        return out;
    }

    std::vector<std::pair<SourceFile*, int>> find_references(Context& c, const Decl& target, SourceFile* only_file = nullptr)
    {
        std::vector<std::pair<SourceFile*, int>> out;
        std::vector<SourceFile*> files;
        if (target.kind == Decl::Param || target.kind == Decl::Local)
            files = {const_cast<SourceFile*>(target.file)};
        else if (only_file)
            files = {only_file};
        else
            files = c.files;

        for (SourceFile* f : files)
        {
            if (f->path.empty())
                continue;
            Context fc = c;
            fc.file = f;
            fc.scope = &full_scope(c.files, *f);

            int from = 0, to = (int)f->tokens.size();
            if (target.scope >= 0)
            {
                const ProcScope& s = f->procs[target.scope];
                from = (int)f->token_at_line(s.start_line);
                to = (int)f->token_at_line(s.end_line + 1);
            }
            for (int i = from; i < to; i++)
            {
                if (f->tokens[i].type != TokenType_Identifier || f->tokens[i].value != target.name)
                    continue;
                for (const Decl* d : resolve_token(fc, *f, i))
                    if (d->same_as(target))
                    {
                        out.push_back({f, i});
                        break;
                    }
            }
        }
        return out;
    }

    Json references(const Json& p)
    {
        Context c = make_context(p);
        int ti = token_at(*c.file, c.offset);
        auto decls = resolve_token(c, *c.file, ti);
        Json out = Json::array();
        if (decls.empty())
            return out;

        bool include_decl = p["context"]["includeDeclaration"].as_bool(true);
        const Decl& target = *decls.front();
        for (auto& [f, i] : find_references(c, target))
        {
            const Token& t = f->tokens[i];
            if (!include_decl && f == target.file && t.line == target.line && t.col == target.col)
                continue;
            Json loc;
            loc.set("uri", path_to_uri(f->path)).set("range", make_range(*f, t.line, t.col, t.line, t.col + (int)t.value.size()));
            out.push(loc);
        }
        return out;
    }

    Json document_highlight(const Json& p)
    {
        Context c = make_context(p);
        SourceFile& f = *c.file;
        int ti = token_at(f, c.offset);
        auto decls = resolve_token(c, f, ti);
        Json out = Json::array();
        if (decls.empty())
            return out;

        const Decl& target = *decls.front();
        for (auto& [file, i] : find_references(c, target, &f))
        {
            if (file != &f)
                continue;
            const Token& t = f.tokens[i];
            Json h;
            h.set("range", make_range(f, t.line, t.col, t.line, t.col + (int)t.value.size()));
            h.set("kind", t.line == target.line && t.col == target.col && file == target.file ? 3 : 2);
            out.push(h);
        }
        return out;
    }

    Json prepare_rename(const Json& p)
    {
        Context c = make_context(p);
        SourceFile& f = *c.file;
        int ti = token_at(f, c.offset);
        auto decls = resolve_token(c, f, ti);
        if (decls.empty() || decls.front()->file->module == BUILTIN_MODULE_NAME || decls.front()->file->path.empty())
            return Json();
        const Token& t = f.tokens[ti];
        Json r;
        r.set("range", make_range(f, t.line, t.col, t.line, t.col + (int)t.value.size())).set("placeholder", t.value);
        return r;
    }

    void rename(const Json& id, const Json& p)
    {
        Context c = make_context(p);
        SourceFile& f = *c.file;
        int ti = token_at(f, c.offset);
        auto decls = resolve_token(c, f, ti);
        std::string new_name = p["newName"].as_string();

        if (decls.empty())
            return send_error(id, -32803, "Nothing to rename here");
        if (decls.front()->file->module == BUILTIN_MODULE_NAME)
            return send_error(id, -32803, "Builtin declarations cannot be renamed");
        bool valid = !new_name.empty() && (std::isalpha((unsigned char)new_name[0]) || new_name[0] == '_') &&
            std::all_of(new_name.begin(), new_name.end(), is_ident_char);
        if (!valid)
            return send_error(id, -32803, "'" + new_name + "' is not a valid identifier");

        std::map<std::string, Json> edits;
        for (auto& [file, i] : find_references(c, *decls.front()))
        {
            const Token& t = file->tokens[i];
            Json e;
            e.set("range", make_range(*file, t.line, t.col, t.line, t.col + (int)t.value.size())).set("newText", new_name);
            edits[path_to_uri(file->path)].push(e);
        }
        Json changes = Json::object();
        for (auto& [uri, list] : edits)
            changes.set(uri, list);
        Json r;
        r.set("changes", changes);
        reply(id, r);
    }

    static int completion_kind(const Decl& d)
    {
        switch (d.kind)
        {
        case Decl::Proc: return 3;
        case Decl::Struct: return 22;
        case Decl::Enum: return 13;
        case Decl::Global: return 6;
        case Decl::Alias: return 25;
        case Decl::AttrDef: return 14;
        case Decl::Field: return 5;
        case Decl::EnumValue: return 20;
        case Decl::Param: return 6;
        case Decl::Local: return 6;
        }
        return 1;
    }

    Json completion_for(const Decl& d, const std::string& sort_prefix)
    {
        Json item;
        item.set("label", d.name).set("kind", completion_kind(d)).set("sortText", sort_prefix + d.name);
        std::string detail;
        switch (d.kind)
        {
        case Decl::Proc:
        {
            detail = proc_signature(d.proc, nullptr, false);
            break;
        }
        case Decl::Struct: detail = "struct " + d.qualified; break;
        case Decl::Enum: detail = "enum " + d.qualified; break;
        case Decl::Alias: detail = "typename = " + type_to_string(d.type); break;
        case Decl::EnumValue: detail = d.file->decls[d.parent].qualified + "." + d.name; break;
        case Decl::AttrDef: detail = "attrdef"; break;
        default: detail = type_to_string(d.type); break;
        }
        item.set("detail", detail);
        std::string doc = doc_comment(d);
        if (!doc.empty())
            item.set("documentation", Json::object().set("kind", "markdown").set("value", doc));
        return item;
    }

    Json completion(const Json& p)
    {
        Context c = make_context(p);
        SourceFile& f = *c.file;
        Json items = Json::array();
        std::set<std::string> seen;
        auto add = [&](Json item) {
            std::string key = item["label"].as_string() + "\x1f" + std::to_string(item["kind"].as_int()) + "\x1f" + item["detail"].as_string();
            if (seen.insert(key).second)
                items.push(std::move(item));
        };

        {
            std::string line = f.line(c.line);
            int col = (int)(c.offset - f.line_starts[std::clamp(c.line, 1, (int)f.line_starts.size()) - 1]);
            bool in_string = false;
            for (int i = 0; i + 1 < col && i + 1 < (int)line.size(); i++)
            {
                if (line[i] == '"' && (i == 0 || line[i - 1] != '\\'))
                    in_string = !in_string;
                if (!in_string && line[i] == '/' && line[i + 1] == '/')
                    return items;
            }
            if (in_string)
                return items;
        }

        int end = 0;
        while (end < (int)f.tokens.size() && f.tokens[end].offset < c.offset)
            end++;
        if (end > 0 && f.tokens[end - 1].type == TokenType_Identifier &&
            f.tokens[end - 1].offset + f.tokens[end - 1].value.size() >= c.offset)
            end--;

        int prev = end > 0 ? (int)f.tokens[end - 1].type : -1;

        int k = end - 1;
        while (k >= 1 && f.tokens[k].type == '.' && f.tokens[k - 1].type == TokenType_Identifier)
            k -= 2;
        if (k >= 0 && f.tokens[k].type == TokenType_Identifier && f.tokens[k].value == "import")
        {
            std::string typed;
            for (int i = k + 1; i < end; i++)
                typed += token_text(f.tokens[i]);
            std::set<std::string> names;
            for (SourceFile* sf : c.files)
                if (!scope_of(*sf).path.empty() && scope_of(*sf).path != c.scope->path)
                    names.insert(scope_of(*sf).path);
            for (const auto& n : names)
            {
                if (n.rfind(typed, 0) != 0)
                    continue;
                add(Json::object().set("label", n.substr(typed.size())).set("kind", 9).set("detail", "module " + n));
            }
            return items;
        }

        if (prev == '.' && !(end >= 2 && f.tokens[end - 2].type == '.'))
        {
            auto segs = read_chain(f, end - 1);
            Thing t = evaluate(c, f, segs);
            std::string path;
            for (const auto& s : segs)
                path += s.kind == Segment::Name ? s.name + "." : "(";
            std::set<std::string> next;
            auto add_part = [&](const std::string& module) {
                if (module.rfind(path, 0) == 0 && module.size() > path.size())
                    next.insert(module.substr(path.size(), module.find('.', path.size()) - path.size()));
            };
            if (t.kind != Thing::Value)
            {
                for (const auto& [name, module] : c.scope->all_aliases())
                    add_part(name);
                for (const auto& module : c.scope->all_usings())
                    add_part(module);
            }
            for (const auto& part : next)
                add(Json::object().set("label", part).set("kind", 9).set("detail", "module " + path + part));
            if (t.kind == Thing::Module)
            {
                for (SourceFile* sf : c.files)
                    for (const auto& d : sf->decls)
                        if (d.parent < 0 && d.module_path == t.module && (d.is_pub || t.module == c.scope->path))
                            add(completion_for(d, "1"));
            }
            else if (t.kind == Thing::EnumType)
            {
                for (const Decl* m : members(*t.decl))
                    add(completion_for(*m, "1"));
            }
            else if (t.kind == Thing::Value)
            {
                if (t.type.name == "..")
                {
                    add(Json::object().set("label", "len").set("kind", 5).set("detail", "usize"));
                    TypeRef data = t.type.args.empty() ? TypeRef{} : t.type.args[0];
                    data.ptr++;
                    add(Json::object().set("label", "data").set("kind", 5).set("detail", data.to_string()));
                }
                else
                {
                    TypeRef type = t.type;
                    if (const Decl* st = resolve_type_decl(c, type); st && st->kind == Decl::Struct)
                    {
                        Bindings b = bindings_for(*st, type);
                        for (const Decl* m : members(*st))
                        {
                            Json item = completion_for(*m, "1");
                            item.set("detail", value_type(*m, b).to_string());
                            add(item);
                        }
                    }
                }
            }
            return items;
        }

        if (prev == '@')
        {
            for (const auto& [name, doc] : builtin_attributes())
                add(Json::object().set("label", name).set("kind", 14).set("detail", "builtin attribute")
                    .set("documentation", doc));
            for (SourceFile* sf : c.files)
                for (const auto& d : sf->decls)
                    if (d.kind == Decl::AttrDef)
                        add(completion_for(d, "1"));
            return items;
        }

        if (const ProcScope* scope = enclosing_proc(f, c.line))
        {
            std::set<std::string> shadowed;
            for (auto it = scope->locals.rbegin(); it != scope->locals.rend(); ++it)
            {
                const Decl& d = *it;
                bool before = d.kind == Decl::Param || f.offset(d.line, d.col) < c.offset;
                if (before && shadowed.insert(d.name).second)
                    add(completion_for(d, "0"));
            }
            const Decl& owner = f.decls[scope->decl_index];
            for (size_t i = 0; i < owner.proc->generic_params.size(); i++)
            {
                const std::string& g = owner.proc->generic_params[i];
                const TypeNode* value_type = owner.proc->generic_value_types[i].get();
                add(Json::object().set("label", g).set("kind", value_type ? 21 : 25)
                    .set("detail", value_type ? type_to_string(value_type) + " value parameter" : "type parameter")
                    .set("sortText", "0" + g));
            }
        }

        for (SourceFile* sf : c.files)
            for (const auto& d : sf->decls)
            {
                if (d.parent >= 0 || d.kind == Decl::AttrDef)
                    continue;
                int score = rank(c, d);
                if (score >= 2)
                    add(completion_for(d, score == 3 ? "1" : "2"));
            }
        std::map<std::string, std::string> roots;
        for (const auto& [alias, module] : c.scope->all_aliases())
            roots.emplace(alias.substr(0, alias.find('.')), module);
        for (const auto& [alias, module] : roots)
            add(Json::object().set("label", alias).set("kind", 9).set("detail", "module " + module).set("sortText", "3" + alias));
        for (const auto& t : builtin_types())
            add(Json::object().set("label", t).set("kind", 25).set("detail", "builtin type").set("sortText", "4" + t));
        for (const auto& w : keywords())
            add(Json::object().set("label", w).set("kind", 14).set("sortText", "5" + w));
        return items;
    }

    static std::vector<int> split_args(const SourceFile& f, int open)
    {
        std::vector<int> starts;
        int close = (int)match_forward(f, open);
        if (close <= open + 1)
            return starts;
        starts.push_back(open + 1);
        int depth = 0;
        for (int i = open + 1; i < close; i++)
        {
            int t = f.tokens[i].type;
            if (t == '(' || t == '[' || t == '{')
                depth++;
            else if (t == ')' || t == ']' || t == '}')
                depth--;
            else if (t == ',' && depth == 0 && i + 1 < close)
                starts.push_back(i + 1);
        }
        return starts;
    }

    int callee_end(const SourceFile& f, int open) const
    {
        if (tok_type(f, open - 1) != '>')
            return open;
        int d = 0, k = open - 1;
        for (; k >= 0; k--)
        {
            int t = f.tokens[k].type;
            if (t == '>')
                d++;
            else if (t == '<' && --d == 0)
                break;
            else if (t == ';' || t == '{' || t == '}' || t == '(' || t == ')')
                return -1;
        }
        return k;
    }

    Json inlay_hints(const Json& p)
    {
        Context c = make_context(p);
        SourceFile& f = *c.file;
        Json out = Json::array();

        int from_line = p["range"]["start"]["line"].as_int(0) + 1;
        int to_line = p.has("range") ? p["range"]["end"]["line"].as_int() + 1 : INT32_MAX;

        auto hint = [&](int tok, const std::string& name) {
            const Token& t = f.tokens[tok];
            Json h;
            h.set("position", make_position(f, t.line, t.col))
             .set("label", name + ":")
             .set("kind", 2)
             .set("paddingRight", true);
            out.push(h);
        };

        auto same_name = [&](int start, int next, const std::string& name) {
            int last = next - 1;
            if (last < start || f.tokens[last].type != TokenType_Identifier || f.tokens[last].value != name)
                return false;
            for (int i = start; i < last; i++)
            {
                bool ident = (i - start) % 2 == 0;
                if (f.tokens[i].type != (ident ? TokenType_Identifier : '.'))
                    return false;
            }
            return (last - start) % 2 == 0;
        };

        for (int open = 1; open < (int)f.tokens.size(); open++)
        {
            int bracket = f.tokens[open].type;
            if (bracket != '(' && bracket != '{')
                continue;
            if (f.tokens[open].line > to_line)
                break;

            int end = callee_end(f, open);
            if (end <= 0 || f.tokens[end - 1].type != TokenType_Identifier)
                continue;

            auto segs = read_chain(f, end);
            if (segs.empty())
                continue;
            int chain_start = segs.front().tok;
            const Token* before = chain_start > 0 ? &f.tokens[chain_start - 1] : nullptr;
            if (before && before->type == TokenType_Identifier &&
                (before->value == "struct" || before->value == "enum" || before->value == "attrdef"))
                continue;

            std::vector<int> args = split_args(f, open);
            if (args.empty())
                continue;
            int close = (int)match_forward(f, open);
            auto arg_end = [&](size_t i) { return i + 1 < args.size() ? args[i + 1] - 1 : close; };

            if (bracket == '{')
            {
                std::string type_name;
                for (const auto& s : segs)
                    if (s.kind == Segment::Name)
                        type_name += (type_name.empty() ? "" : ".") + s.name;
                TypeRef t;
                t.name = type_name;
                t.valid = true;
                const Decl* st = resolve_type_decl(c, t);
                if (!st || st->kind != Decl::Struct)
                    continue;
                auto fields = members(*st);
                for (size_t i = 0; i < args.size() && i < fields.size(); i++)
                {
                    int a = args[i];
                    if (tok_type(f, a) == TokenType_Identifier && tok_type(f, a + 1) == ':')
                        break;
                    if (f.tokens[a].line < from_line || f.tokens[a].line > to_line)
                        continue;
                    if (same_name(a, arg_end(i), fields[i]->name))
                        continue;
                    hint(a, fields[i]->name);
                }
                continue;
            }

            std::vector<const Decl*> decls;
            evaluate(c, f, segs, &decls);
            const Token& name_tok = f.tokens[end - 1];
            std::vector<const Decl*> procs;
            bool is_decl = false;
            for (const Decl* d : decls)
            {
                if (d->kind != Decl::Proc)
                    continue;
                if (d->file == &f && d->line == name_tok.line && d->col == name_tok.col)
                    is_decl = true;
                procs.push_back(d);
            }
            if (procs.empty() || is_decl)
                continue;

            const ProcDecl* proc = procs.front()->proc;
            for (const Decl* d : procs)
            {
                const auto& ps = d->proc->params;
                size_t required = 0;
                for (const auto& prm : ps)
                    if (!prm.default_value && !prm.is_variadic)
                        required++;
                bool variadic = d->proc->is_vararg || d->proc->has_variadic_param();
                if (args.size() >= required && (variadic || args.size() <= ps.size()))
                {
                    proc = d->proc;
                    break;
                }
            }

            for (size_t i = 0; i < args.size() && i < proc->params.size(); i++)
            {
                const Parameter& prm = proc->params[i];
                if (prm.is_variadic)
                    break;
                int a = args[i];
                if (f.tokens[a].line < from_line || f.tokens[a].line > to_line)
                    continue;
                if (tok_type(f, a) == '.' && tok_type(f, a + 1) == '.')
                    continue;
                if (same_name(a, arg_end(i), prm.name))
                    continue;
                if (tok_type(f, a) == '&' && tok_type(f, a + 1) == TokenType_Identifier &&
                    f.tokens[a + 1].value == prm.name && arg_end(i) == a + 2)
                    continue;
                hint(a, prm.name);
            }
        }
        return out;
    }

    Json signature_help(const Json& p)
    {
        Context c = make_context(p);
        SourceFile& f = *c.file;

        int end = 0;
        while (end < (int)f.tokens.size() && f.tokens[end].offset < c.offset)
            end++;

        int depth = 0, commas = 0, open = -1;
        for (int i = end - 1; i >= 0; i--)
        {
            int t = f.tokens[i].type;
            if (t == ')' || t == ']' || t == '}')
                depth++;
            else if (t == '[' || t == '{')
            {
                if (depth == 0)
                    return Json();
                depth--;
            }
            else if (t == '(')
            {
                if (depth == 0)
                {
                    open = i;
                    break;
                }
                depth--;
            }
            else if (t == ',' && depth == 0)
                commas++;
            else if (t == ';' && depth == 0)
                return Json();
        }
        if (open <= 0)
            return Json();

        int callee_end = open;
        if (tok_type(f, open - 1) == '>')
        {
            int d = 0, k = open - 1;
            for (; k >= 0; k--)
            {
                int t = f.tokens[k].type;
                if (t == '>')
                    d++;
                else if (t == '<' && --d == 0)
                    break;
            }
            callee_end = k;
        }
        if (callee_end <= 0 || f.tokens[callee_end - 1].type != TokenType_Identifier)
            return Json();

        auto segs = read_chain(f, callee_end);
        if (segs.empty())
            return Json();
        segs.push_back({Segment::Call, "", open});
        std::vector<const Decl*> decls;
        evaluate(c, f, segs, &decls);

        Json sigs = Json::array();
        int active = 0;
        for (const Decl* d : decls)
        {
            if (d->kind != Decl::Proc)
                continue;
            std::vector<std::pair<int, int>> ranges;
            std::string label = proc_signature(d->proc, &ranges, false);
            Json params = Json::array();
            for (auto [a, b] : ranges)
                params.push(Json::object().set("label", Json(Json::ArrayT{a, b})));
            Json sig;
            sig.set("label", label).set("parameters", params);
            std::string doc = doc_comment(*d);
            if (!doc.empty())
                sig.set("documentation", Json::object().set("kind", "markdown").set("value", doc));

            int param_index = commas;
            if (!d->proc->params.empty() && (d->proc->has_variadic_param() || d->proc->is_vararg))
                param_index = std::min(param_index, (int)ranges.size() - 1);
            sig.set("activeParameter", param_index);
            sigs.push(sig);
        }
        if (sigs.size() == 0)
            return Json();

        for (size_t i = 0; i < sigs.size(); i++)
            if ((int)sigs.items()[i]["parameters"].size() > commas)
            {
                active = (int)i;
                break;
            }

        Json r;
        r.set("signatures", sigs).set("activeSignature", active).set("activeParameter", commas);
        return r;
    }

    static int symbol_kind(const Decl& d)
    {
        switch (d.kind)
        {
        case Decl::Proc: return 12;
        case Decl::Struct: return 23;
        case Decl::Enum: return 10;
        case Decl::Global: return 13;
        case Decl::Alias: return 26;
        case Decl::AttrDef: return 7;
        case Decl::Field: return 8;
        case Decl::EnumValue: return 22;
        default: return 13;
        }
    }

    Json document_symbols(const Json& p)
    {
        Context c = make_context(p);
        SourceFile& f = *c.file;
        Json out = Json::array();

        std::vector<const Decl*> top;
        for (const auto& d : f.decls)
            if (d.parent < 0)
                top.push_back(&d);
        std::sort(top.begin(), top.end(), [](const Decl* a, const Decl* b) { return a->line < b->line; });

        for (const Decl* d : top)
        {
            Json sym;
            std::string detail;
            if (d->kind == Decl::Proc)
                detail = proc_signature(d->proc, nullptr, false);
            else if (d->type)
                detail = type_to_string(d->type);
            if (!d->module_path.empty())
                detail = d->module_path + (detail.empty() ? "" : "  " + detail);
            sym.set("name", d->name).set("kind", symbol_kind(*d)).set("detail", detail)
               .set("range", make_range(f, d->line, 0, std::max(d->line, d->end_line), d->end_line > d->line ? d->end_col : (int)f.line(d->line).size()))
               .set("selectionRange", name_range(*d));

            Json children = Json::array();
            for (const Decl* m : members(*d))
            {
                Json ch;
                ch.set("name", m->name).set("kind", symbol_kind(*m)).set("detail", m->type ? type_to_string(m->type) : "")
                  .set("range", name_range(*m)).set("selectionRange", name_range(*m));
                children.push(ch);
            }
            if (children.size())
                sym.set("children", children);
            out.push(sym);
        }
        return out;
    }

    Json workspace_symbols(const Json& p)
    {
        std::string query = p["query"].as_string();
        std::transform(query.begin(), query.end(), query.begin(), ::tolower);
        Json out = Json::array();

        for (auto& [key, proj] : m_projects)
            for (SourceFile* f : all_files(proj.get()))
            {
                if (f == m_builtin.get())
                    continue;
                for (const auto& d : f->decls)
                {
                    std::string name = d.qualified;
                    std::transform(name.begin(), name.end(), name.begin(), ::tolower);
                    if (!query.empty() && name.find(query) == std::string::npos)
                        continue;
                    Json sym;
                    sym.set("name", d.name).set("kind", symbol_kind(d)).set("location", decl_location(d));
                    std::string container = d.parent >= 0 ? f->decls[d.parent].qualified : d.module_path;
                    if (!container.empty())
                        sym.set("containerName", container);
                    out.push(sym);
                    if (out.size() >= 500)
                        return out;
                }
            }
        return out;
    }

    void publish_diagnostics(const std::string& path, Json diags)
    {
        Json p;
        p.set("uri", path_to_uri(path)).set("diagnostics", std::move(diags));
        notify("textDocument/publishDiagnostics", p);
    }

    void run_pending_diagnostics(void)
    {
        std::set<Project*> dirty;
        dirty.swap(m_dirty);
        for (Project* p : dirty)
        {
            try { analyze(*p); }
            catch (const std::exception& e) { log(std::string("Analysis failed: ") + e.what()); }
        }
    }

    void analyze(Project& p)
    {
        struct Error { std::string module; int line; std::string message; SrcLoc at = {}; std::vector<ParsedNote> notes = {}; };
        std::vector<Error> errors;
        std::map<std::string, SourceFile*> by_module;
        for (auto& [path, f] : p.files)
            by_module[f->module] = f.get();

        std::vector<std::unique_ptr<std::string>> names;
        std::map<std::string, std::unique_ptr<ModuleAST>> modules;
        std::set<std::string> broken_modules;

        {
            names.push_back(std::make_unique<std::string>(BUILTIN_MODULE_NAME));
            Lexer lexer(BUILTIN_MODULE_SOURCE);
            Parser parser(lexer, *names.back());
            modules.emplace(BUILTIN_MODULE_NAME, parser.parse_module());
        }

        for (auto& [path, f] : p.files)
        {
            if (f->module == BUILTIN_MODULE_NAME)
            {
                errors.push_back({f->module, 1, "Module name '" + f->module + "' is reserved for the builtin module"});
                continue;
            }
            names.push_back(std::make_unique<std::string>(f->module));
            try
            {
                Lexer lexer(f->text);
                Parser parser(lexer, *names.back());
                modules.emplace(f->module, parser.parse_module());
            }
            catch (const std::exception& e)
            {
                ParsedError pe = parse_error(e);
                errors.push_back({f->module, pe.line, pe.message, pe.at, pe.notes});
                broken_modules.insert(f->module);
                if (!f->last_good_text.empty())
                {
                    try
                    {
                        Lexer lexer(f->last_good_text);
                        Parser parser(lexer, *names.back());
                        modules.emplace(f->module, parser.parse_module());
                    }
                    catch (...) {}
                }
            }
        }

        bool resolved = false;
        try
        {
            ModuleResolver(modules, BUILTIN_MODULE_NAME).resolve_all();
            AttributeResolver(modules, BUILTIN_MODULE_NAME).resolve_all();
            AttributeFilter filter(p.flags);
            for (auto& [name, module] : modules)
                filter.filter_module(*module);
            ModuleResolver::check_duplicates(modules);
            resolved = true;
        }
        catch (const std::exception& e)
        {
            ParsedError pe = parse_error(e);
            if (!broken_modules.count(pe.module))
                errors.push_back({pe.module, pe.line, pe.message, pe.at, pe.notes});
        }

        if (resolved && m_tm)
        {
            for (auto& [name, ast] : modules)
            {
                if (name == BUILTIN_MODULE_NAME || broken_modules.count(name))
                    continue;
                try
                {
                    llvm::LLVMContext ctx;
                    CodeGenerator cg(ctx, *ast, name, modules, m_tm->getTargetTriple(), m_tm->createDataLayout());
                }
                catch (const std::exception& e)
                {
                    ParsedError pe = parse_error(e);
                    errors.push_back({pe.module.empty() ? name : pe.module, pe.line, pe.message, pe.at, pe.notes});
                }
            }
        }

        std::map<std::string, Json> per_file;
        for (const auto& err : errors)
        {
            auto it = by_module.find(err.module);
            if (it == by_module.end())
                continue;
            SourceFile& f = *it->second;
            ensure_lines(f);

            int line = err.line;
            line = std::clamp(line, 1, (int)f.line_starts.size());
            std::string text = f.line(line);
            int start = (int)std::min(text.find_first_not_of(" \t"), text.size());
            int end = (int)text.size();
            if (start >= end)
            {
                start = 0;
                end = (int)text.size();
            }
            Json range = make_range(f, line, start, line, end);

            if (err.at.has_col() && err.at.line == (uint32_t)line)
            {
                int end_line = std::clamp((int)std::max(err.at.end_line, err.at.line), line, (int)f.line_starts.size());
                int end_col = err.at.end_col > 0 ? (int)err.at.end_col - 1 : (int)err.at.col;
                if (end_line > line && end_col <= 0)
                {
                    end_line = line;
                    end_col = (int)text.size();
                }
                range = make_range(f, line, (int)err.at.col - 1, end_line, end_col);
            }
            else if (err.message.rfind("Expected", 0) == 0 && err.module == f.module)
            {
                ensure_indexed(f);
                size_t first = f.token_at_line(line);
                if (first > 0 && first <= f.tokens.size() && f.tokens[first - 1].line < line)
                {
                    const Token& prev = f.tokens[first - 1];
                    int len = prev.type == TokenType_Identifier || prev.type == TokenType_Number ? (int)prev.value.size() : 1;
                    if (prev.type == TokenType_String || prev.type == TokenType_Char)
                        len = 1;
                    range = make_range(f, prev.line, prev.col, prev.line, prev.col + len);
                }
            }

            Json d;
            d.set("range", range)
             .set("severity", 1)
             .set("source", "floof")
             .set("message", err.message);

            Json related = Json::array();
            for (const auto& note : err.notes)
            {
                auto nit = by_module.find(note.module);
                if (nit == by_module.end())
                    continue;
                SourceFile& nf = *nit->second;
                ensure_lines(nf);
                int nline = std::clamp((int)note.at.line, 1, (int)nf.line_starts.size());
                int ncol = note.at.col > 0 ? (int)note.at.col - 1 : 0;
                int nend = note.at.end_line == note.at.line && note.at.end_col > note.at.col ? (int)note.at.end_col - 1
                                                                                             : (int)nf.line(nline).size();
                Json loc;
                loc.set("uri", path_to_uri(nf.path)).set("range", make_range(nf, nline, ncol, nline, nend));
                Json info;
                info.set("location", loc).set("message", note.message);
                related.push(info);
            }
            if (related.size() > 0)
                d.set("relatedInformation", related);
            per_file[f.path].push(d);
        }

        std::set<std::string> now_published;
        for (auto& [path, list] : per_file)
        {
            publish_diagnostics(path, list);
            now_published.insert(path);
        }
        for (const auto& path : p.published_paths)
            if (!now_published.count(path))
                publish_diagnostics(path, Json::array());
        p.published_paths = now_published;
    }
};

}
