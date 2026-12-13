#pragma once

#include "Parser.h"
#include "CodeGenerator.h"
#include "Json.h"
#include "Stdlib.h"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <functional>
#include <cstdio>
#include <cstring>
#include <chrono>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <io.h>
#include <fcntl.h>
#else
#include <poll.h>
#include <unistd.h>
#endif

namespace lsp
{
namespace fs = std::filesystem;

inline bool IsIdentChar(char c) { return std::isalnum((unsigned char)c) || c == '_'; }

inline int ByteToUtf16(const std::string& line, int byteCol)
{
    int units = 0;
    for (int i = 0; i < byteCol && i < (int)line.size();)
    {
        unsigned char c = line[i];
        int len = c < 0x80 ? 1 : (c >> 5) == 0x6 ? 2 : (c >> 4) == 0xE ? 3 : (c >> 3) == 0x1E ? 4 : 1;
        units += len == 4 ? 2 : 1;
        i += len;
    }
    return units;
}

inline int Utf16ToByte(const std::string& line, int units)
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

inline std::string UriToPath(const std::string& uri)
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

inline std::string PathToUri(const std::string& path)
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

inline std::string TokenText(const Token& t)
{
    if (t.type == TokenType_EOF)
        return "";
    if (t.type < 256)
        return std::string(1, (char)t.type);
    return t.value;
}

inline std::string OpToString(uint16_t op)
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

inline std::string TypeToString(const TypeNode* t);

inline std::string PayloadToString(const EnumValue& v)
{
    if (v.payload.empty())
        return "";
    std::string s = "(";
    for (size_t i = 0; i < v.payload.size(); i++)
    {
        if (i)
            s += ", ";
        s += TypeToString(v.payload[i].get());
        if (!v.payload_names[i].empty())
            s += " " + v.payload_names[i];
    }
    return s + ")";
}

inline std::string ExprToString(const ExprNode* e, int depth);

inline std::string DimensionText(const TypeNode* t, size_t i)
{
    int d = t->array_dimensions[i];
    if (d == -2 && i < t->dimension_exprs.size() && t->dimension_exprs[i])
        return "[" + ExprToString(t->dimension_exprs[i].get(), 0) + "]";
    return d < 0 ? "[]" : "[" + std::to_string(d) + "]";
}

inline std::string TypeToString(const TypeNode* t)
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
        s += (t->return_type ? TypeToString(t->return_type.get()) : "void") + " (";
        for (size_t i = 0; i < t->param_types.size(); i++)
            s += (i ? ", " : "") + TypeToString(t->param_types[i].get());
        s += ")";
        for (size_t i = 0; i < t->array_dimensions.size(); i++)
            s += DimensionText(t, i);
        return s;
    }
    s += t->name;
    if (!t->generic_args.empty())
    {
        s += "<";
        for (size_t i = 0; i < t->generic_args.size(); i++)
            s += (i ? ", " : "") + TypeToString(t->generic_args[i].get());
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
        s += DimensionText(t, i);
    return s;
}

inline std::string ExprToString(const ExprNode* e, int depth = 0)
{
    if (!e)
        return "";
    if (depth > 6)
        return "…";
    auto sub = [&](const ExprNode* x) { return ExprToString(x, depth + 1); };
    auto typeArgs = [](const std::vector<std::unique_ptr<TypeNode>>& args) {
        if (args.empty())
            return std::string();
        std::string s = "<";
        for (size_t i = 0; i < args.size(); i++)
            s += (i ? ", " : "") + TypeToString(args[i].get());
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
        return id->name + typeArgs(id->generic_args);
    if (auto* m = dynamic_cast<const MemberAccess*>(e))
        return sub(m->object.get()) + "." + m->member + typeArgs(m->generic_args);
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
        return sub(bin->left.get()) + " " + OpToString(bin->op) + " " + sub(bin->right.get());
    if (auto* c = dynamic_cast<const CastExpr*>(e))
        return "cast(" + TypeToString(c->target_type.get()) + ") " + sub(c->operand.get());
    if (auto* so = dynamic_cast<const SizeofExpr*>(e))
        return "sizeof(" + (so->type ? TypeToString(so->type.get()) : sub(so->operand.get())) + ")";
    if (auto* t = dynamic_cast<const TernaryExpr*>(e))
        return sub(t->condition.get()) + " ? " + sub(t->then_expr.get()) + " : " + sub(t->else_expr.get());
    if (auto* si = dynamic_cast<const StructInit*>(e))
    {
        std::string s = si->type_name + typeArgs(si->type_args) + "{";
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
            (to->type ? TypeToString(to->type.get()) : sub(to->operand.get())) + ")";
    if (auto* n = dynamic_cast<const NewExpr*>(e))
        return "new " + TypeToString(n->type.get()) + (n->count ? "[" + sub(n->count.get()) + "]" : "");
    return "…";
}

inline std::string AttributesToString(const ::AttributeList& attrs)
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

inline std::string GenericParamsToString(const std::vector<std::string>& params, const std::vector<GenericConstraint>& constraints)
{
    if (params.empty())
        return "";
    std::string s = "<";
    for (size_t i = 0; i < params.size(); i++)
    {
        s += (i ? ", " : "") + params[i];
        if (i < constraints.size() && !constraints[i].empty())
        {
            s += ": ";
            for (size_t j = 0; j < constraints[i].size(); j++)
                s += (j ? " | " : "") + TypeToString(constraints[i][j].get());
        }
    }
    return s + ">";
}

inline std::string ParamToString(const Parameter& p)
{
    std::string s = (p.is_variadic ? ".." : "") + TypeToString(p.type.get()) + " " + p.name;
    if (p.default_value)
        s += " = " + ExprToString(p.default_value.get());
    return s;
}

inline std::string ProcSignature(const ProcDecl* p, std::vector<std::pair<int, int>>* paramRanges = nullptr, bool withQualifiers = true)
{
    std::string s;
    if (withQualifiers)
    {
        if (p->is_pub)
            s += "pub ";
        if (p->is_extern)
            s += p->is_c_abi ? "extern \"C\" " : "extern ";
    }
    if (p->return_type)
        s += TypeToString(p->return_type.get()) + " ";
    s += QualifyName(p->ns, p->name) + GenericParamsToString(p->generic_params, p->generic_constraints) + "(";
    for (size_t i = 0; i < p->params.size(); i++)
    {
        if (i)
            s += ", ";
        int start = (int)s.size();
        s += ParamToString(p->params[i]);
        if (paramRanges)
            paramRanges->push_back({start, (int)s.size()});
    }
    if (p->is_vararg)
    {
        if (!p->params.empty())
            s += ", ";
        int start = (int)s.size();
        s += "...";
        if (paramRanges)
            paramRanges->push_back({start, (int)s.size()});
    }
    s += ")";
    if (withQualifiers)
        s += AttributesToString(p->attributes);
    return s;
}

struct SourceFile;

struct Decl
{
    enum Kind { Proc, Struct, Enum, Global, Alias, AttrDef, Field, EnumValue, Param, Local };

    Kind kind = Proc;
    std::string name;
    std::string qualified;
    std::string modulePath;
    const SourceFile* file = nullptr;
    int line = 0;
    int col = 0;
    int endLine = 0;
    int endCol = 0;
    bool isPub = false;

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
    size_t patternIndex = 0;
    int parent = -1;
    int scope = -1;

    bool SameAs(const Decl& o) const { return file == o.file && line == o.line && col == o.col && name == o.name; }
};

struct ProcScope
{
    int declIndex;
    int startLine, endLine;
    std::vector<Decl> locals;
};

struct SourceFile
{
    std::string path;
    std::string module;
    std::string text;
    bool open = false;
    bool onDisk = true;
    fs::file_time_type mtime{};
    uint64_t gen = 1;

    uint64_t indexedGen = 0;
    std::vector<Token> tokens;
    std::vector<size_t> lineStarts;
    std::unique_ptr<ModuleAST> ast;
    std::string lastGoodText;
    std::vector<Decl> decls;
    std::vector<ProcScope> procs;

    std::string Line(int line1) const
    {
        if (line1 < 1 || line1 > (int)lineStarts.size())
            return "";
        size_t start = lineStarts[line1 - 1];
        size_t end = text.find('\n', start);
        if (end == std::string::npos)
            end = text.size();
        if (end > start && text[end - 1] == '\r')
            end--;
        return text.substr(start, end - start);
    }

    size_t TokenAtLine(int line1) const
    {
        auto it = std::lower_bound(tokens.begin(), tokens.end(), line1,
            [](const Token& t, int l) { return t.line < l; });
        return it - tokens.begin();
    }

    size_t Offset(int line1, int byteCol) const
    {
        if (lineStarts.empty())
            return 0;
        line1 = std::clamp(line1, 1, (int)lineStarts.size());
        return std::min(text.size(), lineStarts[line1 - 1] + (size_t)byteCol);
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
    bool isWorkspace = false;
    bool isStdlib = false;
    std::vector<SourceRoot> roots;
    std::set<std::string> flags;
    std::map<std::string, std::unique_ptr<SourceFile>> files;
    std::set<std::string> publishedPaths;
};

struct ParsedError
{
    std::string message;
    std::string module;
    int line = 0;
};

inline ParsedError ParseErrorMessage(const std::string& what)
{
    ParsedError e;
    e.message = what;

    size_t modPos = what.rfind(" in module ");
    if (modPos != std::string::npos)
    {
        std::string mod = what.substr(modPos + 11);
        if (!mod.empty() && mod.front() == '\'')
            mod = mod.substr(1);
        if (!mod.empty() && mod.back() == '\'')
            mod.pop_back();
        e.module = mod;
        e.message = what.substr(0, modPos);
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

struct TypeRef
{
    std::string name;
    std::vector<TypeRef> args;
    int ptr = 0;
    int dims = 0;
    bool valid = false;

    std::string ToString() const
    {
        if (!valid)
            return "?";
        if (name == "..")
            return ".." + (args.empty() ? std::string("?") : args[0].ToString());
        std::string s = name;
        if (!args.empty())
        {
            s += "<";
            for (size_t i = 0; i < args.size(); i++)
                s += (i ? ", " : "") + args[i].ToString();
            s += ">";
        }
        s += std::string(ptr, '*');
        for (int i = 0; i < dims; i++)
            s += "[]";
        return s;
    }
};

using Bindings = std::map<std::string, TypeRef>;

inline TypeRef FromNode(const TypeNode* n, const Bindings& b = {})
{
    TypeRef t;
    if (!n)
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
            t.args.push_back(FromNode(a.get(), b));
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
    Server(llvm::TargetMachine* tm, std::set<std::string> targetFlags)
        : m_tm(tm), m_targetFlags(std::move(targetFlags))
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

    int Run(void)
    {
#ifdef _WIN32
        _setmode(_fileno(stdin), _O_BINARY);
        _setmode(_fileno(stdout), _O_BINARY);
#endif
        while (true)
        {
            if (!m_dirty.empty() && !WaitForInput(m_debounceMs))
            {
                RunPendingDiagnostics();
                continue;
            }

            std::string body;
            if (!ReadMessage(body))
                return m_shutdown ? 0 : 1;

            Json msg;
            try { msg = Json::parse(body); }
            catch (const std::exception& e)
            {
                SendError(Json(), -32700, std::string("Parse error: ") + e.what());
                continue;
            }

            Request req{msg["id"], msg["method"].asString(), msg["params"]};
            if (req.method.empty())
                continue;

            if (req.method == "exit")
                return m_shutdown ? 0 : 1;

            try { Dispatch(req); }
            catch (const std::exception& e)
            {
                if (!req.id.isNull())
                    SendError(req.id, -32603, e.what());
                else
                    Log(std::string("Error handling ") + req.method + ": " + e.what());
            }
        }
    }

private:
    llvm::TargetMachine* m_tm;
    std::set<std::string> m_targetFlags;
    std::vector<fs::path> m_workspaceFolders;
    std::map<std::string, std::unique_ptr<Project>> m_projects;
    std::unique_ptr<SourceFile> m_builtin;
    std::set<Project*> m_dirty;
    bool m_shutdown = false;
    int m_debounceMs = 300;
    std::string m_inBuf;

    bool WaitForInput(int ms)
    {
        if (!m_inBuf.empty())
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

    bool FillBuffer(void)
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
        m_inBuf.append(buf, (size_t)n);
        return true;
    }

    bool ReadMessage(std::string& body)
    {
        size_t headerEnd;
        while ((headerEnd = m_inBuf.find("\r\n\r\n")) == std::string::npos)
            if (!FillBuffer())
                return false;

        size_t length = 0;
        std::string headers = m_inBuf.substr(0, headerEnd);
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

        m_inBuf.erase(0, headerEnd + 4);
        while (m_inBuf.size() < length)
            if (!FillBuffer())
                return false;

        body = m_inBuf.substr(0, length);
        m_inBuf.erase(0, length);
        return true;
    }

    void Send(const Json& msg)
    {
        std::string body = msg.dump();
        std::string header = "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n";
        fwrite(header.data(), 1, header.size(), stdout);
        fwrite(body.data(), 1, body.size(), stdout);
        fflush(stdout);
    }

    void Reply(const Json& id, Json result)
    {
        Json msg;
        msg.set("jsonrpc", "2.0").set("id", id).set("result", std::move(result));
        Send(msg);
    }

    void SendError(const Json& id, int code, const std::string& message)
    {
        Json err;
        err.set("code", code).set("message", message);
        Json msg;
        msg.set("jsonrpc", "2.0").set("id", id).set("error", err);
        Send(msg);
    }

    void Notify(const std::string& method, Json params)
    {
        Json msg;
        msg.set("jsonrpc", "2.0").set("method", method).set("params", std::move(params));
        Send(msg);
    }

    void Log(const std::string& text)
    {
        Json p;
        p.set("type", 4).set("message", text);
        Notify("window/logMessage", p);
    }

    void Dispatch(const Request& r)
    {
        const Json& p = r.params;
        const std::string& m = r.method;

        if (m == "initialize")
            Reply(r.id, Initialize(p));
        else if (m == "initialized")
        {
        }
        else if (m == "shutdown")
        {
            m_shutdown = true;
            Reply(r.id, Json());
        }
        else if (m == "textDocument/didOpen")
            DidOpen(p);
        else if (m == "textDocument/didChange")
            DidChange(p);
        else if (m == "textDocument/didClose")
            DidClose(p);
        else if (m == "textDocument/didSave")
            DidSave(p);
        else if (m == "workspace/didChangeWatchedFiles")
            DidChangeWatchedFiles(p);
        else if (m == "textDocument/hover")
            Reply(r.id, Hover(p));
        else if (m == "textDocument/definition")
            Reply(r.id, Definition(p));
        else if (m == "textDocument/references")
            Reply(r.id, References(p));
        else if (m == "textDocument/documentHighlight")
            Reply(r.id, DocumentHighlight(p));
        else if (m == "textDocument/prepareRename")
            Reply(r.id, PrepareRename(p));
        else if (m == "textDocument/rename")
            Rename(r.id, p);
        else if (m == "textDocument/completion")
            Reply(r.id, Completion(p));
        else if (m == "textDocument/signatureHelp")
            Reply(r.id, SignatureHelp(p));
        else if (m == "textDocument/documentSymbol")
            Reply(r.id, DocumentSymbols(p));
        else if (m == "textDocument/inlayHint")
            Reply(r.id, InlayHints(p));
        else if (m == "workspace/symbol")
            Reply(r.id, WorkspaceSymbols(p));
        else if (!r.id.isNull())
            SendError(r.id, -32601, "Method not found: " + m);
    }

    Json Initialize(const Json& params)
    {
        for (const auto& folder : params["workspaceFolders"].items())
            m_workspaceFolders.push_back(fs::path(UriToPath(folder["uri"].asString())).lexically_normal());
        if (m_workspaceFolders.empty() && params["rootUri"].isString())
            m_workspaceFolders.push_back(fs::path(UriToPath(params["rootUri"].asString())).lexically_normal());
        for (const auto& flag : params["initializationOptions"]["defines"].items())
            if (flag.isString())
                m_targetFlags.insert(flag.asString());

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

    static std::string ReadFile(const fs::path& p)
    {
        std::ifstream f(p, std::ios::binary);
        std::stringstream ss;
        ss << f.rdbuf();
        return ss.str();
    }

    static std::string ModuleNameFor(const fs::path& src, const fs::path& file)
    {
        std::string rel = fs::relative(file, src).replace_extension("").generic_string();
        std::replace(rel.begin(), rel.end(), '/', '.');
        return rel;
    }

    static std::string ModuleNameIn(const Project& p, const fs::path& file)
    {
        for (const auto& r : p.roots)
            if (stdlib::Contains(r.dir, file))
                return ModuleNameFor(r.base, file);
        return ModuleNameFor(p.src, file);
    }

    static bool InProject(const Project& p, const fs::path& file)
    {
        for (const auto& r : p.roots)
            if (stdlib::Contains(r.dir, file))
                return true;
        return stdlib::Contains(p.src, file);
    }

    Project* StdlibProjectFor(const std::string& path)
    {
        for (auto& [key, proj] : m_projects)
            if (!proj->isStdlib && proj->files.count(path))
                return proj.get();

        const fs::path root = stdlib::Root();
        std::string key = "stdlib:" + root.lexically_normal().string();
        auto it = m_projects.find(key);
        if (it != m_projects.end())
            return it->second.get();

        auto proj = std::make_unique<Project>();
        proj->root = root;
        proj->src = root;
        proj->isStdlib = true;
        Project* p = proj.get();
        m_projects[key] = std::move(proj);
        LoadConfig(*p);
        Rescan(*p);
        return p;
    }

    Project* ProjectFor(const std::string& path)
    {
        fs::path file = fs::path(path).lexically_normal();

        if (stdlib::Contains(stdlib::Root(), file))
            return StdlibProjectFor(file.string());

        fs::path root;
        for (const auto& folder : m_workspaceFolders)
            if (stdlib::Contains(folder, file) && folder.string().size() > root.string().size())
                root = folder;
        bool isWorkspace = !root.empty();
        if (!isWorkspace)
            root = file.parent_path();

        std::string key = (isWorkspace ? "" : "loose:") + root.string();
        auto it = m_projects.find(key);
        if (it != m_projects.end())
            return it->second.get();

        auto proj = std::make_unique<Project>();
        proj->root = root;
        proj->src = root;
        proj->isWorkspace = isWorkspace;
        Project* p = proj.get();
        m_projects[key] = std::move(proj);
        LoadConfig(*p);
        Rescan(*p);
        return p;
    }

    void LoadConfig(Project& p)
    {
        p.flags = m_targetFlags;
        p.roots.clear();

        if (p.isWorkspace)
            p.roots.push_back({p.src, p.src});

        const fs::path root = stdlib::Root();
        if (root.empty())
            return;
        for (const auto& lib : stdlib::Libraries())
            p.roots.push_back({root / lib.name, root});
    }

    void Rescan(Project& p)
    {
        std::set<std::string> seen;
        for (const auto& root : p.roots)
            ScanRoot(p, root, seen);

        for (auto it = p.files.begin(); it != p.files.end();)
        {
            if (!seen.count(it->first) && !it->second->open)
                it = p.files.erase(it);
            else
            {
                if (!seen.count(it->first))
                    it->second->onDisk = false;
                ++it;
            }
        }
    }

    void ScanRoot(Project& p, const SourceRoot& root, std::set<std::string>& seen)
    {
        std::error_code ec;
        const fs::path stdRoot = stdlib::Root();
        const bool skipStdlib = !stdRoot.empty() && !stdlib::Contains(stdRoot, root.dir) && root.dir != stdRoot;
        for (auto it = fs::recursive_directory_iterator(root.dir, fs::directory_options::skip_permission_denied, ec);
             !ec && it != fs::recursive_directory_iterator(); it.increment(ec))
        {
            if (skipStdlib && it->is_directory() && it->path().lexically_normal() == stdRoot)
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
                slot->module = ModuleNameFor(root.base, it->path());
            }
            slot->onDisk = true;
            if (slot->open)
                continue;

            std::error_code timeErr;
            auto mtime = fs::last_write_time(it->path(), timeErr);
            if (mtime != slot->mtime)
            {
                std::string text = ReadFile(it->path());
                if (text != slot->text)
                {
                    slot->text = std::move(text);
                    slot->gen++;
                }
                slot->mtime = mtime;
            }
        }
    }

    SourceFile* FileFor(const std::string& uri, Project** outProject = nullptr)
    {
        std::string path = UriToPath(uri);
        if (!m_builtin->path.empty() && fs::path(path) == fs::path(m_builtin->path))
        {
            if (outProject)
                *outProject = nullptr;
            return m_builtin.get();
        }

        Project* p = ProjectFor(path);
        if (outProject)
            *outProject = p;
        auto it = p->files.find(path);
        if (it != p->files.end())
            return it->second.get();

        auto f = std::make_unique<SourceFile>();
        f->path = path;
        f->module = ModuleNameIn(*p, fs::path(path));
        f->text = ReadFile(path);
        f->onDisk = fs::exists(path);
        SourceFile* raw = f.get();
        p->files[path] = std::move(f);
        return raw;
    }

    void DidOpen(const Json& p)
    {
        const Json& doc = p["textDocument"];
        Project* proj;
        SourceFile* f = FileFor(doc["uri"].asString(), &proj);
        if (f == m_builtin.get())
            return;
        f->open = true;
        if (f->text != doc["text"].asString())
        {
            f->text = doc["text"].asString();
            f->gen++;
        }
        m_dirty.insert(proj);
    }

    void DidChange(const Json& p)
    {
        Project* proj;
        SourceFile* f = FileFor(p["textDocument"]["uri"].asString(), &proj);
        if (f == m_builtin.get())
            return;
        for (const auto& change : p["contentChanges"].items())
        {
            if (change.has("range"))
            {
                EnsureLines(*f);
                size_t a = PositionToOffset(*f, change["range"]["start"]);
                size_t b = PositionToOffset(*f, change["range"]["end"]);
                f->text.replace(a, b - a, change["text"].asString());
            }
            else
                f->text = change["text"].asString();
            f->gen++;
            f->lineStarts.clear();
        }
        m_dirty.insert(proj);
    }

    void DidClose(const Json& p)
    {
        Project* proj;
        SourceFile* f = FileFor(p["textDocument"]["uri"].asString(), &proj);
        if (f == m_builtin.get())
            return;
        f->open = false;
        if ((proj->isWorkspace || proj->isStdlib) && f->onDisk)
        {
            f->mtime = {};
            Rescan(*proj);
        }
        else
        {
            if (proj->publishedPaths.erase(f->path))
                PublishDiagnostics(f->path, Json::array());
            proj->files.erase(f->path);
        }
        m_dirty.insert(proj);
    }

    void DidSave(const Json& p)
    {
        Project* proj;
        FileFor(p["textDocument"]["uri"].asString(), &proj);
        if (!proj)
            return;
        Rescan(*proj);
        m_dirty.insert(proj);
    }

    void DidChangeWatchedFiles(const Json& p)
    {
        for (const auto& change : p["changes"].items())
        {
            std::string path = UriToPath(change["uri"].asString());
            for (auto& [key, proj] : m_projects)
            {
                if (!InProject(*proj, path))
                    continue;
                Rescan(*proj);
                m_dirty.insert(proj.get());
            }
        }
    }

    static void EnsureLines(SourceFile& f)
    {
        if (!f.lineStarts.empty())
            return;
        f.lineStarts.push_back(0);
        for (size_t i = 0; i < f.text.size(); i++)
            if (f.text[i] == '\n')
                f.lineStarts.push_back(i + 1);
    }

    static size_t PositionToOffset(SourceFile& f, const Json& pos)
    {
        EnsureLines(f);
        int line = pos["line"].asInt();
        if (line >= (int)f.lineStarts.size())
            return f.text.size();
        int col = Utf16ToByte(f.Line(line + 1), pos["character"].asInt());
        return f.Offset(line + 1, col);
    }

    static Json MakePosition(const SourceFile& f, int line1, int byteCol)
    {
        Json p;
        p.set("line", std::max(0, line1 - 1)).set("character", ByteToUtf16(f.Line(line1), byteCol));
        return p;
    }

    static Json MakeRange(const SourceFile& f, int line1, int col, int endLine1, int endCol)
    {
        Json r;
        r.set("start", MakePosition(f, line1, col)).set("end", MakePosition(f, endLine1, endCol));
        return r;
    }

    static Json NameRange(const Decl& d)
    {
        return MakeRange(*d.file, d.line, d.col, d.line, d.col + (int)d.name.size());
    }

    static Json DeclLocation(const Decl& d)
    {
        Json loc;
        loc.set("uri", PathToUri(d.file->path)).set("range", NameRange(d));
        return loc;
    }

    static std::unique_ptr<ModuleAST> ParseRecovering(const std::string& text, const std::string& module, bool& clean)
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
                auto ast = parser.ParseModule();
                clean = attempt == 0;
                return ast;
            }
            catch (const std::exception& e)
            {
                int line = ParseErrorMessage(e.what()).line;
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

    void EnsureIndexed(SourceFile& f)
    {
        if (f.indexedGen == f.gen)
            return;
        f.indexedGen = f.gen;

        f.lineStarts.clear();
        EnsureLines(f);

        f.tokens.clear();
        Lexer lexer(f.text);
        while (true)
        {
            Token t = lexer.Next();
            if (t.type == TokenType_EOF)
                break;
            f.tokens.push_back(std::move(t));
        }

        bool clean = false;
        auto ast = ParseRecovering(f.text, f.module, clean);
        if (clean)
            f.lastGoodText = f.text;
        if (!ast && !f.lastGoodText.empty())
            ast = ParseRecovering(f.lastGoodText, f.module, clean);
        f.ast = std::move(ast);

        BuildDecls(f);
    }

    static int FindIdent(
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

    int TokType(const SourceFile& f, int i) const
    {
        return i >= 0 && i < (int)f.tokens.size() ? (int)f.tokens[i].type : -1;
    }

    static size_t MatchForward(const SourceFile& f, size_t open)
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

    static size_t DeclEnd(const SourceFile& f, size_t from)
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
                return MatchForward(f, i);
            else if (depth == 0 && t == ';')
                return i;
        }
        return f.tokens.empty() ? 0 : f.tokens.size() - 1;
    }

    void SetPos(SourceFile& f, Decl& d, int tok, int fallbackLine)
    {
        if (tok >= 0)
        {
            d.line = f.tokens[tok].line;
            d.col = f.tokens[tok].col;
        }
        else
        {
            d.line = std::max(1, fallbackLine);
            std::string text = f.Line(d.line);
            size_t p = 0;
            while ((p = text.find(d.name, p)) != std::string::npos)
            {
                bool startOk = p == 0 || !IsIdentChar(text[p - 1]);
                bool endOk = p + d.name.size() >= text.size() || !IsIdentChar(text[p + d.name.size()]);
                if (startOk && endOk)
                    break;
                p++;
            }
            d.col = p == std::string::npos ? 0 : (int)p;
        }
    }

    void SetExtent(SourceFile& f, Decl& d, int nameTok)
    {
        d.endLine = d.line;
        d.endCol = d.col + (int)d.name.size();
        if (nameTok < 0)
            return;
        size_t end = DeclEnd(f, nameTok);
        if (end < f.tokens.size())
        {
            d.endLine = f.tokens[end].line;
            d.endCol = f.tokens[end].col + 1;
        }
    }

    void BuildDecls(SourceFile& f)
    {
        f.decls.clear();
        f.procs.clear();
        if (!f.ast)
            return;
        const ModuleAST& ast = *f.ast;

        auto top = [&](Decl::Kind kind, const auto& node, const ModuleScope* ns, bool isPub,
                       const std::function<bool(size_t)>& ok) -> Decl& {
            Decl d;
            d.kind = kind;
            d.name = node->name;
            d.modulePath = ns ? ns->path : "";
            d.qualified = QualifyName(ns, node->name);
            d.file = &f;
            d.isPub = isPub;
            int tok = FindIdent(f, f.TokenAtLine(node->line), node->name, ok);
            SetPos(f, d, tok, node->line);
            SetExtent(f, d, tok);
            f.decls.push_back(std::move(d));
            return f.decls.back();
        };

        auto prevIs = [&](const char* word) {
            return [&f, word](size_t i) { return i > 0 && f.tokens[i - 1].type == TokenType_Identifier && f.tokens[i - 1].value == word; };
        };

        for (const auto& s : ast.structs)
            top(Decl::Struct, s, s->ns, s->is_pub, prevIs("struct")).st = s.get();
        for (const auto& e : ast.enums)
        {
            Decl& d = top(Decl::Enum, e, e->ns, e->is_pub, prevIs("enum"));
            d.en = e.get();
            d.type = e->base_type.get();
        }
        for (const auto& a : ast.aliases)
        {
            Decl& d = top(Decl::Alias, a, a->ns, a->is_pub, prevIs("typename"));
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

        size_t topCount = f.decls.size();
        for (size_t di = 0; di < topCount; di++)
        {
            Decl owner = f.decls[di];
            size_t from = f.TokenAtLine(owner.line);
            int nameTok = FindIdent(f, from, owner.name);
            size_t cursor = nameTok >= 0 ? nameTok + 1 : from;
            while (cursor < f.tokens.size() && f.tokens[cursor].type != '{')
                cursor++;

            auto member = [&](Decl::Kind kind, const std::string& name, const std::function<bool(size_t)>& ok) -> Decl& {
                Decl d;
                d.kind = kind;
                d.name = name;
                d.file = &f;
                d.parent = (int)di;
                d.modulePath = owner.modulePath;
                d.qualified = owner.qualified + "." + name;
                int tok = FindIdent(f, cursor, name, ok);
                SetPos(f, d, tok, owner.line);
                d.endLine = d.line;
                d.endCol = d.col + (int)name.size();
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
                    d.isPub = owner.isPub;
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
                    d.isPub = owner.isPub;
                }
            }
        }

        for (size_t di = 0; di < topCount; di++)
        {
            const Decl& owner = f.decls[di];
            if (owner.kind != Decl::Proc)
                continue;

            ProcScope scope;
            scope.declIndex = (int)di;
            scope.startLine = std::min((int)owner.proc->line, owner.line);
            scope.endLine = owner.endLine;

            int nameTok = FindIdent(f, f.TokenAtLine(owner.line), owner.name);
            size_t cursor = nameTok >= 0 ? nameTok + 1 : f.TokenAtLine(owner.line);

            for (const auto& param : owner.proc->params)
            {
                Decl d;
                d.kind = Decl::Param;
                d.name = param.name;
                d.file = &f;
                d.param = &param;
                d.type = param.type.get();
                d.scope = (int)f.procs.size();
                int tok = FindIdent(f, cursor, param.name, [&f](size_t i) {
                    int n = i + 1 < f.tokens.size() ? (int)f.tokens[i + 1].type : -1;
                    return n == ',' || n == ')' || n == '=';
                });
                SetPos(f, d, tok, owner.line);
                d.endLine = d.line;
                d.endCol = d.col + (int)d.name.size();
                if (tok >= 0)
                    cursor = tok + 1;
                scope.locals.push_back(std::move(d));
            }

            if (owner.proc->body)
                CollectLocals(f, owner.proc->body.get(), scope, (int)f.procs.size());
            f.procs.push_back(std::move(scope));
        }
    }

    void AddLocal(SourceFile& f, const VarDecl* var, ProcScope& scope, int scopeIndex)
    {
        Decl d;
        d.kind = Decl::Local;
        d.name = var->name;
        d.file = &f;
        d.var = var;
        d.type = var->type.get();
        d.scope = scopeIndex;
        int tok = FindIdent(f, f.TokenAtLine((int)var->line - 1), var->name, [&f](size_t i) {
            int n = i + 1 < f.tokens.size() ? (int)f.tokens[i + 1].type : -1;
            return n == '=' || n == ';';
        });
        SetPos(f, d, tok, var->line);
        d.endLine = d.line;
        d.endCol = d.col + (int)d.name.size();
        scope.locals.push_back(std::move(d));
    }

    void CollectLocals(SourceFile& f, const StmtNode* s, ProcScope& scope, int scopeIndex)
    {
        if (!s)
            return;
        if (auto* b = dynamic_cast<const BlockStmt*>(s))
            for (const auto& st : b->statements)
                CollectLocals(f, st.get(), scope, scopeIndex);
        else if (auto* v = dynamic_cast<const VarDecl*>(s))
            AddLocal(f, v, scope, scopeIndex);
        else if (auto* i = dynamic_cast<const IfStmt*>(s))
        {
            AddConditionBindings(f, i->condition.get(), scope, scopeIndex);
            CollectLocals(f, i->then_branch.get(), scope, scopeIndex);
            CollectLocals(f, i->else_branch.get(), scope, scopeIndex);
        }
        else if (auto* w = dynamic_cast<const WhileStmt*>(s))
        {
            AddConditionBindings(f, w->condition.get(), scope, scopeIndex);
            CollectLocals(f, w->then_branch.get(), scope, scopeIndex);
        }
        else if (auto* d = dynamic_cast<const DoWhileStmt*>(s))
            CollectLocals(f, d->then_branch.get(), scope, scopeIndex);
        else if (auto* fo = dynamic_cast<const ForStmt*>(s))
        {
            if (fo->init_decl)
                AddLocal(f, fo->init_decl.get(), scope, scopeIndex);
            AddConditionBindings(f, fo->condition.get(), scope, scopeIndex);
            CollectLocals(f, fo->body.get(), scope, scopeIndex);
        }
        else if (auto* m = dynamic_cast<const MatchStmt*>(s))
            for (const auto& c : m->cases)
            {
                AddBindings(f, *c, scope, scopeIndex);
                CollectLocals(f, c->body.get(), scope, scopeIndex);
            }
    }

    void AddBindings(SourceFile& f, const MatchCase& c, ProcScope& scope, int scopeIndex)
    {
        auto* access = dynamic_cast<const MemberAccess*>(c.value.get());
        if (c.has_bindings && access)
            AddBindings(f, access, c.bindings, scope, scopeIndex);
    }

    void AddConditionBindings(SourceFile& f, const ExprNode* cond, ProcScope& scope, int scopeIndex)
    {
        std::vector<const CallExpr*> patterns;
        FindConditionPatterns(cond, patterns);
        for (const auto* call : patterns)
        {
            std::vector<std::string> names;
            for (const auto& arg : call->args)
            {
                auto* id = PatternBinding(arg.get());
                names.push_back(id ? id->name : "");
            }
            AddBindings(f, static_cast<const MemberAccess*>(call->callee.get()), names, scope, scopeIndex);
        }
    }

    const ::EnumValue* FindEnumValueDecl(const SourceFile& f, const MemberAccess* access) const
    {
        auto* id = dynamic_cast<const Identifier*>(access->object.get());
        if (!id)
            return nullptr;
        const std::string enumName = id->name.substr(id->name.rfind('.') + 1);
        const ::EnumValue* value = nullptr;
        auto search = [&](const SourceFile& file) {
            if (!value && file.ast)
                for (const auto& e : file.ast->enums)
                    if (e->name == enumName)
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

    const TypeNode* LocalType(const Decl& d) const
    {
        if (d.type || !d.pattern)
            return d.type;
        const ::EnumValue* value = FindEnumValueDecl(*d.file, d.pattern);
        return value && d.patternIndex < value->payload.size() ? value->payload[d.patternIndex].get() : nullptr;
    }

    void AddBindings(
        SourceFile& f,
        const MemberAccess* access,
        const std::vector<std::string>& bindings,
        ProcScope& scope,
        int scopeIndex
    )
    {
        const ::EnumValue* value = FindEnumValueDecl(f, access);
        size_t cursor = f.TokenAtLine((int)access->line - 1);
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
            d.patternIndex = i;
            d.scope = scopeIndex;
            int tok = FindIdent(f, cursor, d.name, [&f](size_t k) {
                int prev = k > 0 ? (int)f.tokens[k - 1].type : -1;
                if (prev == '&' && k > 1)
                    prev = (int)f.tokens[k - 2].type;
                int next = k + 1 < f.tokens.size() ? (int)f.tokens[k + 1].type : -1;
                return (prev == '(' || prev == ',') && (next == ',' || next == ')');
            });
            SetPos(f, d, tok, access->line);
            d.endLine = d.line;
            d.endCol = d.col + (int)d.name.size();
            if (tok >= 0)
                cursor = tok + 1;
            if (d.name != "_")
                scope.locals.push_back(std::move(d));
        }
    }

    static int BlockEndLine(const SourceFile& f, int line, int fallback)
    {
        int depth = 0;
        for (int i = (int)f.TokenAtLine(line) - 1; i >= 0; i--)
        {
            int t = f.tokens[i].type;
            if (t == '}')
                depth++;
            else if (t == '{' && depth-- == 0)
                return f.tokens[MatchForward(f, i)].line;
        }
        return fallback;
    }

    std::vector<SourceFile*> AllFiles(Project* p)
    {
        std::vector<SourceFile*> out;
        EnsureIndexed(*m_builtin);
        out.push_back(m_builtin.get());
        if (p)
            for (auto& [path, f] : p->files)
            {
                EnsureIndexed(*f);
                out.push_back(f.get());
            }
        return out;
    }

    static const ModuleScope& ScopeOf(const SourceFile& file)
    {
        static const ModuleScope empty;
        return file.ast && file.ast->scope ? *file.ast->scope : empty;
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

    Context MakeContext(const Json& params)
    {
        Context c;
        c.file = FileFor(params["textDocument"]["uri"].asString(), &c.project);
        c.files = AllFiles(c.project);
        EnsureIndexed(*c.file);
        c.scope = &ScopeOf(*c.file);
        if (params.has("position"))
        {
            c.offset = PositionToOffset(*c.file, params["position"]);
            c.line = params["position"]["line"].asInt() + 1;
        }
        return c;
    }

    int Rank(const Context& c, const Decl& d) const
    {
        if (d.file == c.file || (!d.modulePath.empty() && d.modulePath == c.scope->path))
            return 3;
        if (!d.isPub)
            return 1;
        if (d.modulePath.empty())
            return 2;
        const auto& stars = c.scope->usings;
        return std::find(stars.begin(), stars.end(), d.modulePath) != stars.end() ? 2 : 1;
    }

    std::vector<const Decl*> FindTopLevel(
        const Context& c,
        const std::string& name,
        const std::function<bool(const Decl&)>& filter = nullptr
    )
    {
        std::string module, plain = name;
        if (size_t dot = name.find('.'); dot != std::string::npos)
        {
            auto alias = c.scope->aliases.find(name.substr(0, dot));
            module = alias != c.scope->aliases.end() ? alias->second : name.substr(0, dot);
            plain = name.substr(dot + 1);
        }
        return FindInModule(c, module, plain, filter);
    }

    std::vector<const Decl*> FindInModule(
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
                if (!module.empty() && d.modulePath != module)
                    continue;
                int rank = module.empty() ? Rank(c, d) : 3;
                hits.push_back({rank, &d});
            }

        std::stable_sort(hits.begin(), hits.end(), [](auto& a, auto& b) { return a.first > b.first; });
        std::vector<const Decl*> out;
        for (auto& [rank, d] : hits)
            if (rank == hits.front().first)
                out.push_back(d);
        return out;
    }

    const ProcScope* EnclosingProc(const SourceFile& f, int line) const
    {
        const ProcScope* best = nullptr;
        for (const auto& s : f.procs)
            if (s.startLine <= line && line <= s.endLine && (!best || s.startLine >= best->startLine))
                best = &s;
        return best;
    }

    const Decl* FindLocal(const SourceFile& f, int line, int col, const std::string& name) const
    {
        const ProcScope* scope = EnclosingProc(f, line);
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

    static std::vector<const Decl*> Members(const Decl& owner)
    {
        std::vector<const Decl*> out;
        const SourceFile* f = owner.file;
        int idx = (int)(&owner - f->decls.data());
        for (const auto& d : f->decls)
            if (d.parent == idx)
                out.push_back(&d);
        return out;
    }

    const Decl* ResolveTypeDecl(const Context& c, TypeRef& t, int depth = 0)
    {
        if (!t.valid || t.name == ".." || t.name == "fn" || depth > 8)
            return nullptr;
        auto hits = FindTopLevel(c, t.name, [](const Decl& d) {
            return d.kind == Decl::Struct || d.kind == Decl::Enum || d.kind == Decl::Alias;
        });
        if (hits.empty())
            return nullptr;
        const Decl* d = hits.front();
        if (d->kind == Decl::Alias)
        {
            TypeRef target = FromNode(d->type);
            target.ptr += t.ptr;
            target.dims += t.dims;
            t = target;
            return ResolveTypeDecl(c, t, depth + 1);
        }
        return d;
    }

    static Bindings BindingsFor(const Decl& st, const TypeRef& t)
    {
        Bindings b;
        if (!st.st)
            return b;
        for (size_t i = 0; i < st.st->generic_params.size() && i < t.args.size(); i++)
            b[st.st->generic_params[i]] = t.args[i];
        return b;
    }

    TypeRef ValueType(const Decl& d, const Bindings& b = {})
    {
        if (d.kind == Decl::Param && d.param && d.param->is_variadic)
        {
            TypeRef slice;
            slice.name = "..";
            slice.valid = true;
            slice.args.push_back(FromNode(d.type, b));
            return slice;
        }
        if (d.kind == Decl::EnumValue)
        {
            TypeRef t;
            t.name = d.file->decls[d.parent].qualified;
            t.valid = true;
            return t;
        }
        return FromNode(LocalType(d), b);
    }

    struct Segment
    {
        enum Kind { Name, Call, Index } kind;
        std::string name;
        int tok = -1;
    };

    std::vector<Segment> ReadChain(const SourceFile& f, int end)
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

    Thing ProcResult(const std::vector<const Decl*>& procs)
    {
        Thing t;
        for (const Decl* d : procs)
            if (d->kind == Decl::Proc && d->type)
            {
                t.kind = Thing::Value;
                t.type = FromNode(d->type);
                break;
            }
        return t;
    }

    Thing Member(
        const Context& c,
        const Thing& thing,
        const std::string& name,
        bool called,
        std::vector<const Decl*>* outDecls
    )
    {
        Thing r;
        if (thing.kind == Thing::Module)
        {
            auto hits = FindInModule(c, thing.module, name);
            if (!hits.empty())
            {
                if (outDecls)
                    *outDecls = hits;
                const Decl* d = hits.front();
                if (d->kind == Decl::Enum)
                {
                    r.kind = Thing::EnumType;
                    r.decl = d;
                }
                else if (d->kind == Decl::Proc)
                    r = called ? ProcResult(hits) : Thing{};
                else if (d->kind == Decl::Global)
                {
                    r.kind = Thing::Value;
                    r.type = ValueType(*d);
                }
                return r;
            }
            return r;
        }
        if (thing.kind == Thing::EnumType)
        {
            for (const Decl* m : Members(*thing.decl))
                if (m->name == name)
                {
                    if (outDecls)
                        *outDecls = {m};
                    r.kind = Thing::Value;
                    r.type = ValueType(*m);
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
            const Decl* st = ResolveTypeDecl(c, t);
            if (!st || st->kind != Decl::Struct)
                return r;
            Bindings b = BindingsFor(*st, t);
            for (const Decl* m : Members(*st))
                if (m->name == name)
                {
                    if (outDecls)
                        *outDecls = {m};
                    r.kind = Thing::Value;
                    r.type = ValueType(*m, b);
                    return r;
                }
        }
        return r;
    }

    Thing Head(const Context& c, const SourceFile& f, const Segment& s, bool called, std::vector<const Decl*>* outDecls)
    {
        Thing r;
        const Token& tok = f.tokens[s.tok];
        if (!called)
            if (const Decl* local = FindLocal(f, tok.line, tok.col, s.name))
            {
                if (outDecls)
                    *outDecls = {local};
                r.kind = Thing::Value;
                r.type = ValueType(*local);
                return r;
            }

        auto hits = FindTopLevel(c, s.name);
        if (!hits.empty())
        {
            if (outDecls)
                *outDecls = hits;
            const Decl* d = hits.front();
            if (d->kind == Decl::Enum)
            {
                r.kind = Thing::EnumType;
                r.decl = d;
            }
            else if (d->kind == Decl::Proc)
                r = called ? ProcResult(hits) : Thing{};
            else if (d->kind == Decl::Global)
            {
                r.kind = Thing::Value;
                r.type = ValueType(*d);
            }
            return r;
        }

        if (auto alias = c.scope->aliases.find(s.name); alias != c.scope->aliases.end())
        {
            r.kind = Thing::Module;
            r.module = alias->second;
        }
        return r;
    }

    Thing Evaluate(
        const Context& c,
        const SourceFile& f,
        const std::vector<Segment>& segs,
        std::vector<const Decl*>* lastDecls = nullptr
    )
    {
        Thing cur;
        for (size_t i = 0; i < segs.size(); i++)
        {
            const Segment& s = segs[i];
            bool called = i + 1 < segs.size() && segs[i + 1].kind == Segment::Call;
            if (s.kind == Segment::Name)
            {
                std::vector<const Decl*> decls;
                cur = i == 0 ? Head(c, f, s, called, &decls) : Member(c, cur, s.name, called, &decls);
                if (lastDecls)
                    *lastDecls = decls;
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

    std::vector<const Decl*> ResolveToken(const Context& c, SourceFile& f, int ti)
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

        if (TokType(f, ti + 1) == ':' && (TokType(f, ti - 1) == '{' || TokType(f, ti - 1) == ','))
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
                int nameEnd = k;
                if (TokType(f, k - 1) == '>')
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
                    nameEnd = k2;
                }
                auto segs = ReadChain(f, nameEnd);
                std::string typeName;
                for (const auto& s : segs)
                    if (s.kind == Segment::Name)
                        typeName += (typeName.empty() ? "" : ".") + s.name;
                if (!typeName.empty())
                {
                    TypeRef t;
                    t.name = typeName;
                    t.valid = true;
                    if (const Decl* st = ResolveTypeDecl(c, t))
                        for (const Decl* m : Members(*st))
                            if (m->name == tok.value)
                                return {m};
                }
            }
        }

        if (TokType(f, ti - 1) == '@')
            return FindTopLevel(c, tok.value, [](const Decl& d) { return d.kind == Decl::AttrDef; });

        auto segs = ReadChain(f, ti + 1);
        if (segs.empty())
            return out;
        Evaluate(c, f, segs, &out);
        return out;
    }

    int TokenAt(const SourceFile& f, size_t offset) const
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

    static std::string DocComment(const Decl& d)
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
            std::string text = f.Line(l);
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

    std::string DeclSignature(const Decl& d)
    {
        const std::string pub = d.isPub ? "pub " : "";
        switch (d.kind)
        {
        case Decl::Proc: return ProcSignature(d.proc);
        case Decl::Struct:
        {
            std::string s = pub + "struct " + d.qualified +
                GenericParamsToString(d.st->generic_params, d.st->generic_constraints) + AttributesToString(d.st->attributes) + "\n{\n";
            for (size_t i = 0; i < d.st->fields.size(); i++)
            {
                const auto& fld = d.st->fields[i];
                s += "    " + TypeToString(fld->type.get()) + " " + fld->name + AttributesToString(fld->attributes);
                if (fld->default_value)
                    s += " = " + ExprToString(fld->default_value.get());
                s += i + 1 < d.st->fields.size() ? ",\n" : "\n";
            }
            return s + "}";
        }
        case Decl::Enum:
        {
            std::string s = pub + "enum " + d.qualified + GenericParamsToString(d.en->generic_params, d.en->generic_constraints);
            if (d.en->base_type)
                s += " : " + TypeToString(d.en->base_type.get());
            s += AttributesToString(d.en->attributes) + "\n{\n";
            for (size_t i = 0; i < d.en->values.size(); i++)
            {
                s += "    " + d.en->values[i].name + PayloadToString(d.en->values[i]);
                if (d.en->values[i].expr)
                    s += " = " + ExprToString(d.en->values[i].expr.get());
                s += i + 1 < d.en->values.size() ? ",\n" : "\n";
            }
            return s + "}";
        }
        case Decl::Global:
        {
            std::string s = pub + TypeToString(d.type) + " " + d.qualified + AttributesToString(d.global->attributes);
            if (d.global->init)
                s += " = " + ExprToString(d.global->init.get());
            return s;
        }
        case Decl::Alias: return pub + "typename " + d.qualified + " = " + TypeToString(d.type);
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
            std::string attrs = AttributesToString(d.attrdef->attributes);
            for (size_t i = 2; i < attrs.size(); i++)
                if (attrs[i] == ' ' && attrs[i + 1] == '@')
                    attrs.insert(i, ",");
            return s + " =" + attrs;
        }
        case Decl::Field:
        {
            const Decl& owner = d.file->decls[d.parent];
            std::string s = TypeToString(d.type) + " " + owner.qualified + "." + d.name + AttributesToString(d.field->attributes);
            if (d.field->default_value)
                s += " = " + ExprToString(d.field->default_value.get());
            return s;
        }
        case Decl::EnumValue:
        {
            const Decl& owner = d.file->decls[d.parent];
            std::string s = owner.qualified + "." + d.name + PayloadToString(*d.value);
            if (d.value->expr)
                s += " = " + ExprToString(d.value->expr.get());
            return s;
        }
        case Decl::Param: return "(parameter) " + ParamToString(*d.param);
        case Decl::Local:
        {
            if (!d.var)
            {
                const TypeNode* type = LocalType(d);
                return "(match binding) " + (type ? TypeToString(type) + " " : "") + d.name;
            }
            std::string s = "(local) " + TypeToString(d.type) + " " + d.name;
            if (d.var->init)
                s += " = " + ExprToString(d.var->init.get());
            return s;
        }
        }
        return d.name;
    }

    std::string HoverText(const Decl& d)
    {
        std::string md = "```flooflang\n" + DeclSignature(d) + "\n```\n";
        std::string doc = DocComment(d);
        if (!doc.empty())
            md += "\n" + doc;
        if (d.scope < 0 && d.file->module != BUILTIN_MODULE_NAME && !ScopeOf(*d.file).path.empty())
            md += "\n*module* `" + ScopeOf(*d.file).path + "`";
        else if (d.file->module == BUILTIN_MODULE_NAME)
            md += "\n*builtin*";
        return md;
    }

    static const std::set<std::string>& BuiltinTypes(void)
    {
        static const std::set<std::string> types = {
            "void", "bool", "char", "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64",
            "usize", "ssize", "f32", "f64", "typeid", "any"
        };
        return types;
    }

    static const std::vector<std::string>& Keywords(void)
    {
        static const std::vector<std::string> words = {
            "return", "break", "continue", "if", "else", "while", "do", "for", "match", "is", "new", "free",
            "cast", "sizeof", "typeof", "typeinfo", "true", "false", "null", "module", "using", "as", "struct", "enum", "pub",
            "extern", "typename", "attrdef", "require", "const", "volatile",
            "atomic_load", "atomic_store", "atomic_exchange", "atomic_compare_exchange", "atomic_add", "atomic_sub",
            "atomic_and", "atomic_or", "atomic_xor", "atomic_fence"
        };
        return words;
    }

    static const std::map<std::string, std::string>& BuiltinAttributes(void)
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

    Json Hover(const Json& p)
    {
        Context c = MakeContext(p);
        SourceFile& f = *c.file;
        int ti = TokenAt(f, c.offset);
        if (ti < 0)
            return Json();
        const Token& tok = f.tokens[ti];

        std::string md;
        auto decls = ResolveToken(c, f, ti);
        if (!decls.empty())
        {
            for (size_t i = 0; i < decls.size() && i < 4; i++)
                md += (i ? "\n\n---\n\n" : "") + HoverText(*decls[i]);
            if (decls.size() > 4)
                md += "\n\n*+" + std::to_string(decls.size() - 4) + " more overloads*";
        }
        else if (TokType(f, ti - 1) == '@' && BuiltinAttributes().count(tok.value))
            md = "```flooflang\n@" + tok.value + "\n```\n" + BuiltinAttributes().at(tok.value);
        else if (BuiltinTypes().count(tok.value))
            md = "```flooflang\n" + tok.value + "\n```\nbuiltin type";
        else
        {
            if (TokType(f, ti - 1) == '.')
            {
                auto segs = ReadChain(f, ti - 1);
                Thing owner = Evaluate(c, f, segs);
                if (owner.kind == Thing::Value && owner.type.name == ".." && (tok.value == "len" || tok.value == "data"))
                {
                    Thing m = Member(c, owner, tok.value, false, nullptr);
                    md = "```flooflang\n" + m.type.ToString() + " " + tok.value + "\n```\nvariadic slice member";
                }
            }
            if (md.empty())
                return Json();
        }

        Json contents;
        contents.set("kind", "markdown").set("value", md);
        Json r;
        r.set("contents", contents)
         .set("range", MakeRange(f, tok.line, tok.col, tok.line, tok.col + (int)tok.value.size()));
        return r;
    }

    Json Definition(const Json& p)
    {
        Context c = MakeContext(p);
        SourceFile& f = *c.file;
        int ti = TokenAt(f, c.offset);

        if (ti >= 0)
        {
            int k = ti;
            while (k >= 2 && f.tokens[k - 1].type == '.' && f.tokens[k - 2].type == TokenType_Identifier)
                k -= 2;
            if (k >= 1 && f.tokens[k - 1].type == TokenType_Identifier && f.tokens[k - 1].value == "using" && c.project)
            {
                std::string mod;
                for (int i = k; i < (int)f.tokens.size() && f.tokens[i].type != ';' && f.tokens[i].value != "as"; i++)
                    mod += TokenText(f.tokens[i]);
                Json out = Json::array();
                for (auto& [path, sf] : c.project->files)
                {
                    EnsureIndexed(*sf);
                    if (ScopeOf(*sf).path == mod)
                    {
                        Json loc;
                        loc.set("uri", PathToUri(path)).set("range", MakeRange(*sf, 1, 0, 1, 0));
                        out.push(loc);
                    }
                }
                if (out.size() > 0)
                    return out;
            }
        }

        Json out = Json::array();
        for (const Decl* d : ResolveToken(c, f, ti))
            if (!d->file->path.empty())
                out.push(DeclLocation(*d));
        return out;
    }

    std::vector<std::pair<SourceFile*, int>> FindReferences(Context& c, const Decl& target, SourceFile* onlyFile = nullptr)
    {
        std::vector<std::pair<SourceFile*, int>> out;
        std::vector<SourceFile*> files;
        if (target.kind == Decl::Param || target.kind == Decl::Local)
            files = {const_cast<SourceFile*>(target.file)};
        else if (onlyFile)
            files = {onlyFile};
        else
            files = c.files;

        for (SourceFile* f : files)
        {
            if (f->path.empty())
                continue;
            Context fc = c;
            fc.file = f;
            fc.scope = &ScopeOf(*f);

            int from = 0, to = (int)f->tokens.size();
            if (target.scope >= 0)
            {
                const ProcScope& s = f->procs[target.scope];
                from = (int)f->TokenAtLine(s.startLine);
                to = (int)f->TokenAtLine(s.endLine + 1);
            }
            for (int i = from; i < to; i++)
            {
                if (f->tokens[i].type != TokenType_Identifier || f->tokens[i].value != target.name)
                    continue;
                for (const Decl* d : ResolveToken(fc, *f, i))
                    if (d->SameAs(target))
                    {
                        out.push_back({f, i});
                        break;
                    }
            }
        }
        return out;
    }

    Json References(const Json& p)
    {
        Context c = MakeContext(p);
        int ti = TokenAt(*c.file, c.offset);
        auto decls = ResolveToken(c, *c.file, ti);
        Json out = Json::array();
        if (decls.empty())
            return out;

        bool includeDecl = p["context"]["includeDeclaration"].asBool(true);
        const Decl& target = *decls.front();
        for (auto& [f, i] : FindReferences(c, target))
        {
            const Token& t = f->tokens[i];
            if (!includeDecl && f == target.file && t.line == target.line && t.col == target.col)
                continue;
            Json loc;
            loc.set("uri", PathToUri(f->path)).set("range", MakeRange(*f, t.line, t.col, t.line, t.col + (int)t.value.size()));
            out.push(loc);
        }
        return out;
    }

    Json DocumentHighlight(const Json& p)
    {
        Context c = MakeContext(p);
        SourceFile& f = *c.file;
        int ti = TokenAt(f, c.offset);
        auto decls = ResolveToken(c, f, ti);
        Json out = Json::array();
        if (decls.empty())
            return out;

        const Decl& target = *decls.front();
        for (auto& [file, i] : FindReferences(c, target, &f))
        {
            if (file != &f)
                continue;
            const Token& t = f.tokens[i];
            Json h;
            h.set("range", MakeRange(f, t.line, t.col, t.line, t.col + (int)t.value.size()));
            h.set("kind", t.line == target.line && t.col == target.col && file == target.file ? 3 : 2);
            out.push(h);
        }
        return out;
    }

    Json PrepareRename(const Json& p)
    {
        Context c = MakeContext(p);
        SourceFile& f = *c.file;
        int ti = TokenAt(f, c.offset);
        auto decls = ResolveToken(c, f, ti);
        if (decls.empty() || decls.front()->file->module == BUILTIN_MODULE_NAME || decls.front()->file->path.empty())
            return Json();
        const Token& t = f.tokens[ti];
        Json r;
        r.set("range", MakeRange(f, t.line, t.col, t.line, t.col + (int)t.value.size())).set("placeholder", t.value);
        return r;
    }

    void Rename(const Json& id, const Json& p)
    {
        Context c = MakeContext(p);
        SourceFile& f = *c.file;
        int ti = TokenAt(f, c.offset);
        auto decls = ResolveToken(c, f, ti);
        std::string newName = p["newName"].asString();

        if (decls.empty())
            return SendError(id, -32803, "Nothing to rename here");
        if (decls.front()->file->module == BUILTIN_MODULE_NAME)
            return SendError(id, -32803, "Builtin declarations cannot be renamed");
        bool valid = !newName.empty() && (std::isalpha((unsigned char)newName[0]) || newName[0] == '_') &&
            std::all_of(newName.begin(), newName.end(), IsIdentChar);
        if (!valid)
            return SendError(id, -32803, "'" + newName + "' is not a valid identifier");

        std::map<std::string, Json> edits;
        for (auto& [file, i] : FindReferences(c, *decls.front()))
        {
            const Token& t = file->tokens[i];
            Json e;
            e.set("range", MakeRange(*file, t.line, t.col, t.line, t.col + (int)t.value.size())).set("newText", newName);
            edits[PathToUri(file->path)].push(e);
        }
        Json changes = Json::object();
        for (auto& [uri, list] : edits)
            changes.set(uri, list);
        Json r;
        r.set("changes", changes);
        Reply(id, r);
    }

    static int CompletionKind(const Decl& d)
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

    Json CompletionFor(const Decl& d, const std::string& sortPrefix)
    {
        Json item;
        item.set("label", d.name).set("kind", CompletionKind(d)).set("sortText", sortPrefix + d.name);
        std::string detail;
        switch (d.kind)
        {
        case Decl::Proc:
        {
            detail = ProcSignature(d.proc, nullptr, false);
            break;
        }
        case Decl::Struct: detail = "struct " + d.qualified; break;
        case Decl::Enum: detail = "enum " + d.qualified; break;
        case Decl::Alias: detail = "typename = " + TypeToString(d.type); break;
        case Decl::EnumValue: detail = d.file->decls[d.parent].qualified + "." + d.name; break;
        case Decl::AttrDef: detail = "attrdef"; break;
        default: detail = TypeToString(d.type); break;
        }
        item.set("detail", detail);
        std::string doc = DocComment(d);
        if (!doc.empty())
            item.set("documentation", Json::object().set("kind", "markdown").set("value", doc));
        return item;
    }

    Json Completion(const Json& p)
    {
        Context c = MakeContext(p);
        SourceFile& f = *c.file;
        Json items = Json::array();
        std::set<std::string> seen;
        auto add = [&](Json item) {
            std::string key = item["label"].asString() + "\x1f" + std::to_string(item["kind"].asInt()) + "\x1f" + item["detail"].asString();
            if (seen.insert(key).second)
                items.push(std::move(item));
        };

        {
            std::string line = f.Line(c.line);
            int col = (int)(c.offset - f.lineStarts[std::clamp(c.line, 1, (int)f.lineStarts.size()) - 1]);
            bool inString = false;
            for (int i = 0; i + 1 < col && i + 1 < (int)line.size(); i++)
            {
                if (line[i] == '"' && (i == 0 || line[i - 1] != '\\'))
                    inString = !inString;
                if (!inString && line[i] == '/' && line[i + 1] == '/')
                    return items;
            }
            if (inString)
                return items;
        }

        int end = 0;
        while (end < (int)f.tokens.size() && f.tokens[end].offset < c.offset)
            end++;
        if (end > 0 && f.tokens[end - 1].type == TokenType_Identifier &&
            f.tokens[end - 1].offset + f.tokens[end - 1].value.size() >= c.offset)
            end--;

        int prev = end > 0 ? (int)f.tokens[end - 1].type : -1;

        if (prev == '.' && !(end >= 2 && f.tokens[end - 2].type == '.'))
        {
            auto segs = ReadChain(f, end - 1);
            Thing t = Evaluate(c, f, segs);
            if (t.kind == Thing::Module)
            {
                for (SourceFile* sf : c.files)
                    for (const auto& d : sf->decls)
                        if (d.parent < 0 && d.modulePath == t.module && (d.isPub || t.module == c.scope->path))
                            add(CompletionFor(d, "1"));
            }
            else if (t.kind == Thing::EnumType)
            {
                for (const Decl* m : Members(*t.decl))
                    add(CompletionFor(*m, "1"));
            }
            else if (t.kind == Thing::Value)
            {
                if (t.type.name == "..")
                {
                    add(Json::object().set("label", "len").set("kind", 5).set("detail", "usize"));
                    TypeRef data = t.type.args.empty() ? TypeRef{} : t.type.args[0];
                    data.ptr++;
                    add(Json::object().set("label", "data").set("kind", 5).set("detail", data.ToString()));
                }
                else
                {
                    TypeRef type = t.type;
                    if (const Decl* st = ResolveTypeDecl(c, type); st && st->kind == Decl::Struct)
                    {
                        Bindings b = BindingsFor(*st, type);
                        for (const Decl* m : Members(*st))
                        {
                            Json item = CompletionFor(*m, "1");
                            item.set("detail", ValueType(*m, b).ToString());
                            add(item);
                        }
                    }
                }
            }
            return items;
        }

        if (prev == '@')
        {
            for (const auto& [name, doc] : BuiltinAttributes())
                add(Json::object().set("label", name).set("kind", 14).set("detail", "builtin attribute")
                    .set("documentation", doc));
            for (SourceFile* sf : c.files)
                for (const auto& d : sf->decls)
                    if (d.kind == Decl::AttrDef)
                        add(CompletionFor(d, "1"));
            return items;
        }

        int k = end - 1;
        while (k >= 1 && f.tokens[k].type == '.' && f.tokens[k - 1].type == TokenType_Identifier)
            k -= 2;
        if (k >= 0 && f.tokens[k].type == TokenType_Identifier && (f.tokens[k].value == "using" || f.tokens[k].value == "module"))
        {
            std::string typed;
            for (int i = k + 1; i < end; i++)
                typed += TokenText(f.tokens[i]);
            std::set<std::string> names;
            for (SourceFile* sf : c.files)
                if (!ScopeOf(*sf).path.empty() && ScopeOf(*sf).path != c.scope->path)
                    names.insert(ScopeOf(*sf).path);
            for (const auto& n : names)
            {
                if (n.rfind(typed, 0) != 0)
                    continue;
                add(Json::object().set("label", n.substr(typed.size())).set("kind", 9).set("detail", "module " + n));
            }
            return items;
        }

        if (const ProcScope* scope = EnclosingProc(f, c.line))
        {
            std::set<std::string> shadowed;
            for (auto it = scope->locals.rbegin(); it != scope->locals.rend(); ++it)
            {
                const Decl& d = *it;
                bool before = d.kind == Decl::Param || f.Offset(d.line, d.col) < c.offset;
                if (before && shadowed.insert(d.name).second)
                    add(CompletionFor(d, "0"));
            }
            const Decl& owner = f.decls[scope->declIndex];
            for (const auto& g : owner.proc->generic_params)
                add(Json::object().set("label", g).set("kind", 25).set("detail", "type parameter").set("sortText", "0" + g));
        }

        for (SourceFile* sf : c.files)
            for (const auto& d : sf->decls)
            {
                if (d.parent >= 0 || d.kind == Decl::AttrDef)
                    continue;
                int rank = Rank(c, d);
                if (rank >= 2)
                    add(CompletionFor(d, rank == 3 ? "1" : "2"));
            }
        for (const auto& [alias, module] : c.scope->aliases)
            add(Json::object().set("label", alias).set("kind", 9).set("detail", "module " + module).set("sortText", "3" + alias));
        for (const auto& t : BuiltinTypes())
            add(Json::object().set("label", t).set("kind", 25).set("detail", "builtin type").set("sortText", "4" + t));
        for (const auto& w : Keywords())
            add(Json::object().set("label", w).set("kind", 14).set("sortText", "5" + w));
        return items;
    }

    static std::vector<int> SplitArgs(const SourceFile& f, int open)
    {
        std::vector<int> starts;
        int close = (int)MatchForward(f, open);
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

    int CalleeEnd(const SourceFile& f, int open) const
    {
        if (TokType(f, open - 1) != '>')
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

    Json InlayHints(const Json& p)
    {
        Context c = MakeContext(p);
        SourceFile& f = *c.file;
        Json out = Json::array();

        int fromLine = p["range"]["start"]["line"].asInt(0) + 1;
        int toLine = p.has("range") ? p["range"]["end"]["line"].asInt() + 1 : INT32_MAX;

        auto hint = [&](int tok, const std::string& name) {
            const Token& t = f.tokens[tok];
            Json h;
            h.set("position", MakePosition(f, t.line, t.col))
             .set("label", name + ":")
             .set("kind", 2)
             .set("paddingRight", true);
            out.push(h);
        };

        auto sameName = [&](int start, int next, const std::string& name) {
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
            if (f.tokens[open].line > toLine)
                break;

            int end = CalleeEnd(f, open);
            if (end <= 0 || f.tokens[end - 1].type != TokenType_Identifier)
                continue;

            auto segs = ReadChain(f, end);
            if (segs.empty())
                continue;
            int chainStart = segs.front().tok;
            const Token* before = chainStart > 0 ? &f.tokens[chainStart - 1] : nullptr;
            if (before && before->type == TokenType_Identifier &&
                (before->value == "struct" || before->value == "enum" || before->value == "attrdef"))
                continue;

            std::vector<int> args = SplitArgs(f, open);
            if (args.empty())
                continue;
            int close = (int)MatchForward(f, open);
            auto argEnd = [&](size_t i) { return i + 1 < args.size() ? args[i + 1] - 1 : close; };

            if (bracket == '{')
            {
                std::string typeName;
                for (const auto& s : segs)
                    if (s.kind == Segment::Name)
                        typeName += (typeName.empty() ? "" : ".") + s.name;
                TypeRef t;
                t.name = typeName;
                t.valid = true;
                const Decl* st = ResolveTypeDecl(c, t);
                if (!st || st->kind != Decl::Struct)
                    continue;
                auto fields = Members(*st);
                for (size_t i = 0; i < args.size() && i < fields.size(); i++)
                {
                    int a = args[i];
                    if (TokType(f, a) == TokenType_Identifier && TokType(f, a + 1) == ':')
                        break;
                    if (f.tokens[a].line < fromLine || f.tokens[a].line > toLine)
                        continue;
                    if (sameName(a, argEnd(i), fields[i]->name))
                        continue;
                    hint(a, fields[i]->name);
                }
                continue;
            }

            std::vector<const Decl*> decls;
            Evaluate(c, f, segs, &decls);
            const Token& nameTok = f.tokens[end - 1];
            std::vector<const Decl*> procs;
            bool isDecl = false;
            for (const Decl* d : decls)
            {
                if (d->kind != Decl::Proc)
                    continue;
                if (d->file == &f && d->line == nameTok.line && d->col == nameTok.col)
                    isDecl = true;
                procs.push_back(d);
            }
            if (procs.empty() || isDecl)
                continue;

            const ProcDecl* proc = procs.front()->proc;
            for (const Decl* d : procs)
            {
                const auto& ps = d->proc->params;
                size_t required = 0;
                for (const auto& prm : ps)
                    if (!prm.default_value && !prm.is_variadic)
                        required++;
                bool variadic = d->proc->is_vararg || d->proc->HasVariadicParam();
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
                if (f.tokens[a].line < fromLine || f.tokens[a].line > toLine)
                    continue;
                if (TokType(f, a) == '.' && TokType(f, a + 1) == '.')
                    continue;
                if (sameName(a, argEnd(i), prm.name))
                    continue;
                if (TokType(f, a) == '&' && TokType(f, a + 1) == TokenType_Identifier &&
                    f.tokens[a + 1].value == prm.name && argEnd(i) == a + 2)
                    continue;
                hint(a, prm.name);
            }
        }
        return out;
    }

    Json SignatureHelp(const Json& p)
    {
        Context c = MakeContext(p);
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

        int calleeEnd = open;
        if (TokType(f, open - 1) == '>')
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
            calleeEnd = k;
        }
        if (calleeEnd <= 0 || f.tokens[calleeEnd - 1].type != TokenType_Identifier)
            return Json();

        auto segs = ReadChain(f, calleeEnd);
        if (segs.empty())
            return Json();
        segs.push_back({Segment::Call, "", open});
        std::vector<const Decl*> decls;
        Evaluate(c, f, segs, &decls);

        Json sigs = Json::array();
        int active = 0;
        for (const Decl* d : decls)
        {
            if (d->kind != Decl::Proc)
                continue;
            std::vector<std::pair<int, int>> ranges;
            std::string label = ProcSignature(d->proc, &ranges, false);
            Json params = Json::array();
            for (auto [a, b] : ranges)
                params.push(Json::object().set("label", Json(Json::ArrayT{a, b})));
            Json sig;
            sig.set("label", label).set("parameters", params);
            std::string doc = DocComment(*d);
            if (!doc.empty())
                sig.set("documentation", Json::object().set("kind", "markdown").set("value", doc));

            int paramIndex = commas;
            if (!d->proc->params.empty() && (d->proc->HasVariadicParam() || d->proc->is_vararg))
                paramIndex = std::min(paramIndex, (int)ranges.size() - 1);
            sig.set("activeParameter", paramIndex);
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

    static int SymbolKind(const Decl& d)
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

    Json DocumentSymbols(const Json& p)
    {
        Context c = MakeContext(p);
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
                detail = ProcSignature(d->proc, nullptr, false);
            else if (d->type)
                detail = TypeToString(d->type);
            if (!d->modulePath.empty())
                detail = d->modulePath + (detail.empty() ? "" : "  " + detail);
            sym.set("name", d->name).set("kind", SymbolKind(*d)).set("detail", detail)
               .set("range", MakeRange(f, d->line, 0, std::max(d->line, d->endLine), d->endLine > d->line ? d->endCol : (int)f.Line(d->line).size()))
               .set("selectionRange", NameRange(*d));

            Json children = Json::array();
            for (const Decl* m : Members(*d))
            {
                Json ch;
                ch.set("name", m->name).set("kind", SymbolKind(*m)).set("detail", m->type ? TypeToString(m->type) : "")
                  .set("range", NameRange(*m)).set("selectionRange", NameRange(*m));
                children.push(ch);
            }
            if (children.size())
                sym.set("children", children);
            out.push(sym);
        }
        return out;
    }

    Json WorkspaceSymbols(const Json& p)
    {
        std::string query = p["query"].asString();
        std::transform(query.begin(), query.end(), query.begin(), ::tolower);
        Json out = Json::array();

        for (auto& [key, proj] : m_projects)
            for (SourceFile* f : AllFiles(proj.get()))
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
                    sym.set("name", d.name).set("kind", SymbolKind(d)).set("location", DeclLocation(d));
                    std::string container = d.parent >= 0 ? f->decls[d.parent].qualified : d.modulePath;
                    if (!container.empty())
                        sym.set("containerName", container);
                    out.push(sym);
                    if (out.size() >= 500)
                        return out;
                }
            }
        return out;
    }

    void PublishDiagnostics(const std::string& path, Json diags)
    {
        Json p;
        p.set("uri", PathToUri(path)).set("diagnostics", std::move(diags));
        Notify("textDocument/publishDiagnostics", p);
    }

    void RunPendingDiagnostics(void)
    {
        std::set<Project*> dirty;
        dirty.swap(m_dirty);
        for (Project* p : dirty)
        {
            try { Analyze(*p); }
            catch (const std::exception& e) { Log(std::string("Analysis failed: ") + e.what()); }
        }
    }

    void Analyze(Project& p)
    {
        struct Error { std::string module; int line; std::string message; };
        std::vector<Error> errors;
        std::map<std::string, SourceFile*> byModule;
        for (auto& [path, f] : p.files)
            byModule[f->module] = f.get();

        std::vector<std::unique_ptr<std::string>> names;
        std::map<std::string, std::unique_ptr<ModuleAST>> modules;
        std::set<std::string> brokenModules;

        {
            names.push_back(std::make_unique<std::string>(BUILTIN_MODULE_NAME));
            Lexer lexer(BUILTIN_MODULE_SOURCE);
            Parser parser(lexer, *names.back());
            modules.emplace(BUILTIN_MODULE_NAME, parser.ParseModule());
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
                modules.emplace(f->module, parser.ParseModule());
            }
            catch (const std::exception& e)
            {
                ParsedError pe = ParseErrorMessage(e.what());
                errors.push_back({f->module, pe.line, pe.message});
                brokenModules.insert(f->module);
                if (!f->lastGoodText.empty())
                {
                    try
                    {
                        Lexer lexer(f->lastGoodText);
                        Parser parser(lexer, *names.back());
                        modules.emplace(f->module, parser.ParseModule());
                    }
                    catch (...) {}
                }
            }
        }

        bool resolved = false;
        try
        {
            ModuleResolver(modules, BUILTIN_MODULE_NAME).ResolveAll();
            AttributeResolver(modules, BUILTIN_MODULE_NAME).ResolveAll();
            AttributeFilter filter(p.flags);
            for (auto& [name, module] : modules)
                filter.FilterModule(*module);
            ModuleResolver::CheckDuplicates(modules);
            resolved = true;
        }
        catch (const std::exception& e)
        {
            ParsedError pe = ParseErrorMessage(e.what());
            if (!brokenModules.count(pe.module))
                errors.push_back({pe.module, pe.line, pe.message});
        }

        if (resolved && m_tm)
        {
            for (auto& [name, ast] : modules)
            {
                if (name == BUILTIN_MODULE_NAME || brokenModules.count(name))
                    continue;
                try
                {
                    llvm::LLVMContext ctx;
                    CodeGenerator cg(ctx, *ast, name, modules, m_tm->getTargetTriple(), m_tm->createDataLayout());
                }
                catch (const std::exception& e)
                {
                    ParsedError pe = ParseErrorMessage(e.what());
                    errors.push_back({name, pe.line, pe.message});
                }
            }
        }

        std::map<std::string, Json> perFile;
        for (const auto& err : errors)
        {
            auto it = byModule.find(err.module);
            if (it == byModule.end())
                continue;
            SourceFile& f = *it->second;
            EnsureLines(f);

            int line = err.line;
            line = std::clamp(line, 1, (int)f.lineStarts.size());
            std::string text = f.Line(line);
            int start = (int)std::min(text.find_first_not_of(" \t"), text.size());
            int end = (int)text.size();
            if (start >= end)
            {
                start = 0;
                end = (int)text.size();
            }
            Json range = MakeRange(f, line, start, line, end);

            if (err.message.rfind("Expected", 0) == 0 && err.module == f.module)
            {
                EnsureIndexed(f);
                size_t first = f.TokenAtLine(line);
                if (first > 0 && first <= f.tokens.size() && f.tokens[first - 1].line < line)
                {
                    const Token& prev = f.tokens[first - 1];
                    int len = prev.type == TokenType_Identifier || prev.type == TokenType_Number ? (int)prev.value.size() : 1;
                    if (prev.type == TokenType_String || prev.type == TokenType_Char)
                        len = 1;
                    range = MakeRange(f, prev.line, prev.col, prev.line, prev.col + len);
                }
            }

            Json d;
            d.set("range", range)
             .set("severity", 1)
             .set("source", "floof")
             .set("message", err.message);
            perFile[f.path].push(d);
        }

        std::set<std::string> nowPublished;
        for (auto& [path, list] : perFile)
        {
            PublishDiagnostics(path, list);
            nowPublished.insert(path);
        }
        for (const auto& path : p.publishedPaths)
            if (!nowPublished.count(path))
                PublishDiagnostics(path, Json::array());
        p.publishedPaths = nowPublished;
    }
};

}
