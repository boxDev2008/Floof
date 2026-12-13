#pragma once

#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
#include <cstdint>
#include <cstdio>
#include <cctype>

class Json
{
public:
    enum Kind { Null, Bool, Number, String, Array, Object };

    using ArrayT = std::vector<Json>;
    using ObjectT = std::map<std::string, Json>;

    Json() = default;
    Json(std::nullptr_t) {}
    Json(bool b) : m_kind(Bool), m_bool(b) {}
    Json(int n) : m_kind(Number), m_number(n) {}
    Json(int64_t n) : m_kind(Number), m_number((double)n) {}
    Json(size_t n) : m_kind(Number), m_number((double)n) {}
    Json(double n) : m_kind(Number), m_number(n) {}
    Json(const char* s) : m_kind(String), m_string(s) {}
    Json(std::string s) : m_kind(String), m_string(std::move(s)) {}
    Json(ArrayT a) : m_kind(Array), m_array(std::make_shared<ArrayT>(std::move(a))) {}
    Json(ObjectT o) : m_kind(Object), m_object(std::make_shared<ObjectT>(std::move(o))) {}

    static Json array() { return Json(ArrayT{}); }
    static Json object() { return Json(ObjectT{}); }

    Kind kind() const { return m_kind; }
    bool is_null() const { return m_kind == Null; }
    bool is_string() const { return m_kind == String; }
    bool is_number() const { return m_kind == Number; }
    bool is_object() const { return m_kind == Object; }
    bool is_array() const { return m_kind == Array; }

    bool as_bool(bool def = false) const { return m_kind == Bool ? m_bool : def; }
    double as_number(double def = 0) const { return m_kind == Number ? m_number : def; }
    int as_int(int def = 0) const { return m_kind == Number ? (int)m_number : def; }
    const std::string& as_string() const { static const std::string empty; return m_kind == String ? m_string : empty; }

    const ArrayT& items() const { static const ArrayT empty; return m_kind == Array ? *m_array : empty; }
    const ObjectT& members() const { static const ObjectT empty; return m_kind == Object ? *m_object : empty; }

    const Json& operator[](const std::string& key) const
    {
        static const Json null;
        if (m_kind != Object)
            return null;
        auto it = m_object->find(key);
        return it == m_object->end() ? null : it->second;
    }

    bool has(const std::string& key) const { return m_kind == Object && m_object->count(key) > 0; }

    Json& set(const std::string& key, Json value)
    {
        if (m_kind != Object)
        {
            m_kind = Object;
            m_object = std::make_shared<ObjectT>();
        }
        (*m_object)[key] = std::move(value);
        return *this;
    }

    Json& push(Json value)
    {
        if (m_kind != Array)
        {
            m_kind = Array;
            m_array = std::make_shared<ArrayT>();
        }
        m_array->push_back(std::move(value));
        return *this;
    }

    size_t size() const
    {
        if (m_kind == Array)
            return m_array->size();
        if (m_kind == Object)
            return m_object->size();
        return 0;
    }

    std::string dump() const
    {
        std::string out;
        dump_to(out);
        return out;
    }

    static Json parse(const std::string& text)
    {
        size_t pos = 0;
        Json value = parse_value(text, pos);
        skip_ws(text, pos);
        if (pos != text.size())
            throw std::runtime_error("Trailing characters in JSON");
        return value;
    }

private:
    Kind m_kind = Null;
    bool m_bool = false;
    double m_number = 0;
    std::string m_string;
    std::shared_ptr<ArrayT> m_array;
    std::shared_ptr<ObjectT> m_object;

    static void escape_to(std::string& out, const std::string& s)
    {
        out += '"';
        for (unsigned char c : s)
        {
            switch (c)
            {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            default:
                if (c < 0x20)
                {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                }
                else
                    out += (char)c;
            }
        }
        out += '"';
    }

    void dump_to(std::string& out) const
    {
        switch (m_kind)
        {
        case Null: out += "null"; break;
        case Bool: out += m_bool ? "true" : "false"; break;
        case Number:
        {
            if (m_number == (double)(int64_t)m_number)
                out += std::to_string((int64_t)m_number);
            else
            {
                char buf[32];
                std::snprintf(buf, sizeof(buf), "%.17g", m_number);
                out += buf;
            }
            break;
        }
        case String: escape_to(out, m_string); break;
        case Array:
        {
            out += '[';
            bool first = true;
            for (const auto& v : *m_array)
            {
                if (!first)
                    out += ',';
                first = false;
                v.dump_to(out);
            }
            out += ']';
            break;
        }
        case Object:
        {
            out += '{';
            bool first = true;
            for (const auto& [k, v] : *m_object)
            {
                if (!first)
                    out += ',';
                first = false;
                escape_to(out, k);
                out += ':';
                v.dump_to(out);
            }
            out += '}';
            break;
        }
        }
    }

    static void skip_ws(const std::string& s, size_t& pos)
    {
        while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\n' || s[pos] == '\r'))
            pos++;
    }

    static void append_utf8(std::string& out, uint32_t cp)
    {
        if (cp < 0x80)
            out += (char)cp;
        else if (cp < 0x800)
        {
            out += (char)(0xC0 | (cp >> 6));
            out += (char)(0x80 | (cp & 0x3F));
        }
        else if (cp < 0x10000)
        {
            out += (char)(0xE0 | (cp >> 12));
            out += (char)(0x80 | ((cp >> 6) & 0x3F));
            out += (char)(0x80 | (cp & 0x3F));
        }
        else
        {
            out += (char)(0xF0 | (cp >> 18));
            out += (char)(0x80 | ((cp >> 12) & 0x3F));
            out += (char)(0x80 | ((cp >> 6) & 0x3F));
            out += (char)(0x80 | (cp & 0x3F));
        }
    }

    static uint32_t parse_hex4(const std::string& s, size_t& pos)
    {
        if (pos + 4 > s.size())
            throw std::runtime_error("Bad \\u escape in JSON");
        uint32_t v = (uint32_t)std::stoul(s.substr(pos, 4), nullptr, 16);
        pos += 4;
        return v;
    }

    static std::string parse_string(const std::string& s, size_t& pos)
    {
        std::string out;
        pos++;
        while (pos < s.size() && s[pos] != '"')
        {
            char c = s[pos++];
            if (c != '\\')
            {
                out += c;
                continue;
            }
            if (pos >= s.size())
                break;
            char e = s[pos++];
            switch (e)
            {
            case 'n': out += '\n'; break;
            case 't': out += '\t'; break;
            case 'r': out += '\r'; break;
            case 'b': out += '\b'; break;
            case 'f': out += '\f'; break;
            case 'u':
            {
                uint32_t cp = parse_hex4(s, pos);
                if (cp >= 0xD800 && cp <= 0xDBFF && pos + 1 < s.size() && s[pos] == '\\' && s[pos + 1] == 'u')
                {
                    pos += 2;
                    uint32_t lo = parse_hex4(s, pos);
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                }
                append_utf8(out, cp);
                break;
            }
            default: out += e; break;
            }
        }
        if (pos >= s.size())
            throw std::runtime_error("Unterminated JSON string");
        pos++;
        return out;
    }

    static Json parse_value(const std::string& s, size_t& pos)
    {
        skip_ws(s, pos);
        if (pos >= s.size())
            throw std::runtime_error("Unexpected end of JSON");

        char c = s[pos];
        if (c == '"')
            return Json(parse_string(s, pos));
        if (c == '{')
        {
            Json obj = Json::object();
            pos++;
            skip_ws(s, pos);
            if (pos < s.size() && s[pos] == '}')
            {
                pos++;
                return obj;
            }
            while (true)
            {
                skip_ws(s, pos);
                if (pos >= s.size() || s[pos] != '"')
                    throw std::runtime_error("Expected key in JSON object");
                std::string key = parse_string(s, pos);
                skip_ws(s, pos);
                if (pos >= s.size() || s[pos] != ':')
                    throw std::runtime_error("Expected ':' in JSON object");
                pos++;
                obj.set(key, parse_value(s, pos));
                skip_ws(s, pos);
                if (pos < s.size() && s[pos] == ',')
                {
                    pos++;
                    continue;
                }
                if (pos < s.size() && s[pos] == '}')
                {
                    pos++;
                    return obj;
                }
                throw std::runtime_error("Expected ',' or '}' in JSON object");
            }
        }
        if (c == '[')
        {
            Json arr = Json::array();
            pos++;
            skip_ws(s, pos);
            if (pos < s.size() && s[pos] == ']')
            {
                pos++;
                return arr;
            }
            while (true)
            {
                arr.push(parse_value(s, pos));
                skip_ws(s, pos);
                if (pos < s.size() && s[pos] == ',')
                {
                    pos++;
                    continue;
                }
                if (pos < s.size() && s[pos] == ']')
                {
                    pos++;
                    return arr;
                }
                throw std::runtime_error("Expected ',' or ']' in JSON array");
            }
        }
        if (s.compare(pos, 4, "true") == 0)
        {
            pos += 4;
            return Json(true);
        }
        if (s.compare(pos, 5, "false") == 0)
        {
            pos += 5;
            return Json(false);
        }
        if (s.compare(pos, 4, "null") == 0)
        {
            pos += 4;
            return Json();
        }

        size_t start = pos;
        while (pos < s.size() && (std::isdigit((unsigned char)s[pos]) || s[pos] == '-' || s[pos] == '+' ||
                                  s[pos] == '.' || s[pos] == 'e' || s[pos] == 'E'))
            pos++;
        if (start == pos)
            throw std::runtime_error("Unexpected character in JSON");
        return Json(std::stod(s.substr(start, pos - start)));
    }
};
