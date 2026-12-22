class Json
{
public:
    enum Kind { Null, Bool, Number, String, Array, Object };

    using ArrayType = std::vector<Json>;
    using ObjectType = std::map<std::string, Json>;

    Json() = default;
    Json(std::nullptr_t) {}
    Json(bool value) : m_kind(Bool), m_bool(value) {}
    Json(int value) : m_kind(Number), m_number(value) {}
    Json(int64_t value) : m_kind(Number), m_number((double)value) {}
    Json(size_t value) : m_kind(Number), m_number((double)value) {}
    Json(double value) : m_kind(Number), m_number(value) {}
    Json(const char* value) : m_kind(String), m_string(value) {}
    Json(std::string value) : m_kind(String), m_string(std::move(value)) {}
    Json(ArrayType value) : m_kind(Array), m_array(std::make_shared<ArrayType>(std::move(value))) {}
    Json(ObjectType value) : m_kind(Object), m_object(std::make_shared<ObjectType>(std::move(value))) {}

    static Json array() { return Json(ArrayType{}); }
    static Json object() { return Json(ObjectType{}); }

    Kind kind() const { return m_kind; }
    bool is_null() const { return m_kind == Null; }
    bool is_string() const { return m_kind == String; }
    bool is_number() const { return m_kind == Number; }
    bool is_object() const { return m_kind == Object; }
    bool is_array() const { return m_kind == Array; }

    bool as_bool(bool fallback = false) const { return m_kind == Bool ? m_bool : fallback; }
    double as_number(double fallback = 0) const { return m_kind == Number ? m_number : fallback; }
    int as_int(int fallback = 0) const { return m_kind == Number ? (int)m_number : fallback; }
    const std::string& as_string() const
    {
        static const std::string empty;
        return m_kind == String ? m_string : empty;
    }

    const ArrayType& items() const
    {
        static const ArrayType empty;
        return m_kind == Array ? *m_array : empty;
    }

    const ObjectType& members() const
    {
        static const ObjectType empty;
        return m_kind == Object ? *m_object : empty;
    }

    const Json& operator[](const std::string& key) const
    {
        static const Json null;
        if (m_kind != Object)
            return null;
        auto found = m_object->find(key);
        return found == m_object->end() ? null : found->second;
    }

    bool has(const std::string& key) const { return m_kind == Object && m_object->count(key) > 0; }

    Json& set(const std::string& key, Json value)
    {
        if (m_kind != Object)
        {
            m_kind = Object;
            m_object = std::make_shared<ObjectType>();
        }
        (*m_object)[key] = std::move(value);
        return *this;
    }

    Json& push(Json value)
    {
        if (m_kind != Array)
        {
            m_kind = Array;
            m_array = std::make_shared<ArrayType>();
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
        size_t position = 0;
        Json value = parse_value(text, position);
        skip_whitespace(text, position);
        if (position != text.size())
            throw std::runtime_error("Trailing characters in JSON");
        return value;
    }

private:
    static constexpr unsigned char FIRST_PRINTABLE = 0x20;
    static constexpr size_t ESCAPE_TEXT_SIZE = 8;
    static constexpr size_t NUMBER_TEXT_SIZE = 32;
    static constexpr uint32_t HIGH_SURROGATE_START = 0xD800;
    static constexpr uint32_t LOW_SURROGATE_START = 0xDC00;
    static constexpr uint32_t SUPPLEMENTARY_START = 0x10000;

    Kind m_kind = Null;
    bool m_bool = false;
    double m_number = 0;
    std::string m_string;
    std::shared_ptr<ArrayType> m_array;
    std::shared_ptr<ObjectType> m_object;

    static std::string escape_character(unsigned char character)
    {
        switch (character)
        {
            case '"':  return "\\\"";
            case '\\': return "\\\\";
            case '\n': return "\\n";
            case '\r': return "\\r";
            case '\t': return "\\t";
            case '\b': return "\\b";
            case '\f': return "\\f";
        }
        if (character >= FIRST_PRINTABLE)
            return std::string(1, (char)character);

        char buffer[ESCAPE_TEXT_SIZE];
        std::snprintf(buffer, sizeof(buffer), "\\u%04x", character);
        return buffer;
    }

    static void escape_to(std::string& out, const std::string& text)
    {
        out += '"';
        for (unsigned char character : text)
            out += escape_character(character);
        out += '"';
    }

    static std::string number_text(double number)
    {
        if (number == (double)(int64_t)number)
            return std::to_string((int64_t)number);

        char buffer[NUMBER_TEXT_SIZE];
        std::snprintf(buffer, sizeof(buffer), "%.17g", number);
        return buffer;
    }

    void dump_array_to(std::string& out) const
    {
        const char* separator = "";
        out += '[';
        for (const auto& value : *m_array)
        {
            out += separator;
            separator = ",";
            value.dump_to(out);
        }
        out += ']';
    }

    void dump_object_to(std::string& out) const
    {
        const char* separator = "";
        out += '{';
        for (const auto& [key, value] : *m_object)
        {
            out += separator;
            separator = ",";
            escape_to(out, key);
            out += ':';
            value.dump_to(out);
        }
        out += '}';
    }

    void dump_to(std::string& out) const
    {
        switch (m_kind)
        {
            case Null: out += "null"; break;
            case Bool: out += m_bool ? "true" : "false"; break;
            case Number: out += number_text(m_number); break;
            case String: escape_to(out, m_string); break;
            case Array: dump_array_to(out); break;
            case Object: dump_object_to(out); break;
        }
    }

    static void skip_whitespace(const std::string& text, size_t& position)
    {
        while (position < text.size() &&
               (text[position] == ' ' || text[position] == '\t' || text[position] == '\n' || text[position] == '\r'))
            position++;
    }

    static void append_utf8(std::string& out, uint32_t code_point)
    {
        if (code_point < 0x80)
            out += (char)code_point;
        else if (code_point < 0x800)
        {
            out += (char)(0xC0 | (code_point >> 6));
            out += (char)(0x80 | (code_point & 0x3F));
        }
        else if (code_point < 0x10000)
        {
            out += (char)(0xE0 | (code_point >> 12));
            out += (char)(0x80 | ((code_point >> 6) & 0x3F));
            out += (char)(0x80 | (code_point & 0x3F));
        }
        else
        {
            out += (char)(0xF0 | (code_point >> 18));
            out += (char)(0x80 | ((code_point >> 12) & 0x3F));
            out += (char)(0x80 | ((code_point >> 6) & 0x3F));
            out += (char)(0x80 | (code_point & 0x3F));
        }
    }

    static uint32_t parse_hex4(const std::string& text, size_t& position)
    {
        if (position + 4 > text.size())
            throw std::runtime_error("Bad \\u escape in JSON");
        uint32_t value = (uint32_t)std::stoul(text.substr(position, 4), nullptr, 16);
        position += 4;
        return value;
    }

    static uint32_t parse_unicode_escape(const std::string& text, size_t& position)
    {
        const uint32_t code_point = parse_hex4(text, position);
        const bool is_high_surrogate = code_point >= HIGH_SURROGATE_START && code_point < LOW_SURROGATE_START;
        if (!is_high_surrogate || text.compare(position, 2, "\\u") != 0)
            return code_point;

        position += 2;
        const uint32_t low_surrogate = parse_hex4(text, position);
        return SUPPLEMENTARY_START + ((code_point - HIGH_SURROGATE_START) << 10) + (low_surrogate - LOW_SURROGATE_START);
    }

    static void parse_escape(std::string& out, const std::string& text, size_t& position)
    {
        const char escape = text[position++];
        switch (escape)
        {
            case 'n': out += '\n'; break;
            case 't': out += '\t'; break;
            case 'r': out += '\r'; break;
            case 'b': out += '\b'; break;
            case 'f': out += '\f'; break;
            case 'u': append_utf8(out, parse_unicode_escape(text, position)); break;
            default: out += escape; break;
        }
    }

    static std::string parse_string(const std::string& text, size_t& position)
    {
        std::string out;
        position++;
        while (position < text.size() && text[position] != '"')
        {
            const char character = text[position++];
            if (character != '\\')
                out += character;
            else if (position < text.size())
                parse_escape(out, text, position);
        }

        if (position >= text.size())
            throw std::runtime_error("Unterminated JSON string");
        position++;
        return out;
    }

    static bool match(const std::string& text, size_t& position, const std::string& expected)
    {
        if (text.compare(position, expected.size(), expected) != 0)
            return false;
        position += expected.size();
        return true;
    }

    static void parse_member(Json& object, const std::string& text, size_t& position)
    {
        skip_whitespace(text, position);
        if (position >= text.size() || text[position] != '"')
            throw std::runtime_error("Expected key in JSON object");
        const std::string key = parse_string(text, position);

        skip_whitespace(text, position);
        if (!match(text, position, ":"))
            throw std::runtime_error("Expected ':' in JSON object");
        object.set(key, parse_value(text, position));
    }

    static Json parse_object(const std::string& text, size_t& position)
    {
        Json object = Json::object();
        skip_whitespace(text, position);
        if (match(text, position, "}"))
            return object;

        while (true)
        {
            parse_member(object, text, position);
            skip_whitespace(text, position);
            if (match(text, position, "}"))
                return object;
            if (!match(text, position, ","))
                throw std::runtime_error("Expected ',' or '}' in JSON object");
        }
    }

    static Json parse_array(const std::string& text, size_t& position)
    {
        Json array = Json::array();
        skip_whitespace(text, position);
        if (match(text, position, "]"))
            return array;

        while (true)
        {
            array.push(parse_value(text, position));
            skip_whitespace(text, position);
            if (match(text, position, "]"))
                return array;
            if (!match(text, position, ","))
                throw std::runtime_error("Expected ',' or ']' in JSON array");
        }
    }

    static Json parse_number(const std::string& text, size_t& position)
    {
        const size_t end = std::min(text.find_first_not_of("0123456789-+.eE", position), text.size());
        if (end == position)
            throw std::runtime_error("Unexpected character in JSON");

        const std::string digits = text.substr(position, end - position);
        position = end;
        return Json(std::stod(digits));
    }

    static Json parse_value(const std::string& text, size_t& position)
    {
        skip_whitespace(text, position);
        if (position >= text.size())
            throw std::runtime_error("Unexpected end of JSON");

        if (text[position] == '"')
            return Json(parse_string(text, position));
        if (match(text, position, "{"))
            return parse_object(text, position);
        if (match(text, position, "["))
            return parse_array(text, position);
        if (match(text, position, "true"))
            return Json(true);
        if (match(text, position, "false"))
            return Json(false);
        if (match(text, position, "null"))
            return Json();
        return parse_number(text, position);
    }
};
