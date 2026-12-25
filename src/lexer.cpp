enum TokenType
{
    TokenType_Identifier = 256,
    TokenType_Number,
    TokenType_String,
    TokenType_Char,
    TokenType_Arrow,
    TokenType_EqualEqual,
    TokenType_NotEqual,
    TokenType_LessEqual,
    TokenType_GreaterEqual,
    TokenType_LeftShift,
    TokenType_RightShift,
    TokenType_PlusEqual,
    TokenType_MinusEqual,
    TokenType_StarEqual,
    TokenType_SlashEqual,
    TokenType_PercentEqual,
    TokenType_AndEqual,
    TokenType_OrEqual,
    TokenType_XorEqual,
    TokenType_LeftShiftEqual,
    TokenType_RightShiftEqual,
    TokenType_AndAnd,
    TokenType_OrOr,
    TokenType_PlusPlus,
    TokenType_MinusMinus,
    TokenType_Is,
    TokenType_EOF
};

struct Token
{
    TokenType type = TokenType_EOF;
    std::string_view value;
    int line = 0;
    int column = 0;
    size_t offset = 0;
    int length = 0;
    bool space_before = false;
};

class Lexer
{
private:
    static constexpr int BASE_PREFIX_LENGTH = 2;
    static constexpr int SHIFT_ASSIGNMENT_LENGTH = 3;
    static constexpr int BYTE_ESCAPE_DIGITS = 2;
    static constexpr int UNICODE_ESCAPE_DIGITS = 4;
    static constexpr size_t FLOAT_TEXT_SIZE = 64;

    std::string_view code;
    std::deque<std::string> decoded_texts;
    size_t position;
    char current;
    int line;
    size_t line_start = 0;
    size_t token_start = 0;

    static const std::unordered_map<std::string_view, TokenType> two_character_operators;

    void advance()
    {
        if (current == '\n')
        {
            line++;
            line_start = position + 1;
        }

        position++;
        current = (position < code.length()) ? code[position] : '\0';
    }

    char peek(int offset = 1) const
    {
        size_t peek_position = position + offset;
        return (peek_position < code.length()) ? code[peek_position] : '\0';
    }

    std::string_view text_since(size_t start) const
    {
        return code.substr(start, position - start);
    }

    std::string_view keep_text(std::string text)
    {
        return decoded_texts.emplace_back(std::move(text));
    }

    void skip_whitespace()
    {
        while (current && std::isspace(current))
            advance();
    }

    void skip_line_comment()
    {
        advance();
        advance();

        while (current && current != '\n')
            advance();
    }

    void skip_block_comment()
    {
        advance();
        advance();

        while (current)
        {
            if (current == '*' && peek() == '/')
            {
                advance();
                advance();
                break;
            }

            advance();
        }
    }

    Token read_identifier()
    {
        const int token_line = line;
        const size_t start = position;

        while (current && (std::isalnum(current) || current == '_'))
            advance();

        return {TokenType_Identifier, text_since(start), token_line};
    }

    template <typename Predicate>
    void read_digits(std::string& value, Predicate is_digit)
    {
        while (current && (is_digit(current) || (current == '_' && is_digit(peek()))))
        {
            if (current != '_')
                value += current;

            advance();
        }
    }

    static std::string format_float(double value)
    {
        char buffer[FLOAT_TEXT_SIZE];
        snprintf(buffer, sizeof(buffer), "%.17g", value);

        std::string out = buffer;
        if (out.find_first_of(".eEni") == std::string::npos)
            out += ".0";

        return out;
    }

    static bool is_binary_digit(char character)
    {
        return character == '0' || character == '1';
    }

    static bool is_octal_digit(char character)
    {
        return character >= '0' && character <= '7';
    }

    static bool is_decimal_digit(char character)
    {
        return std::isdigit((unsigned char)character) != 0;
    }

    static bool is_hex_digit(char character)
    {
        return std::isxdigit((unsigned char)character) != 0;
    }

    void take(std::string& value)
    {
        value += current;
        advance();
    }

    void skip(int count)
    {
        for (int i = 0; i < count; i++)
            advance();
    }

    void read_exponent(std::string& value)
    {
        if (current == '+' || current == '-')
            take(value);

        read_digits(value, is_decimal_digit);
    }

    std::string read_hex_number()
    {
        skip(BASE_PREFIX_LENGTH);
        std::string digits;
        read_digits(digits, is_hex_digit);

        std::string fraction;

        const bool has_fraction = current == '.' && is_hex_digit(peek());
        if (has_fraction)
        {
            take(fraction);
            read_digits(fraction, is_hex_digit);
        }

        std::string exponent = "p0";

        const bool has_exponent = current == 'p' || current == 'P';
        if (has_exponent)
        {
            exponent = "p";
            advance();
            read_exponent(exponent);
        }

        const std::string mantissa = "0x" + digits + fraction;

        if (!has_fraction && !has_exponent)
            return mantissa;

        return format_float(std::strtod((mantissa + exponent).c_str(), nullptr));
    }

    std::string read_binary_number()
    {
        skip(BASE_PREFIX_LENGTH);
        std::string digits;
        read_digits(digits, is_binary_digit);

        return std::to_string(std::stoull(digits, nullptr, 2));
    }

    std::string read_octal_number(int prefix_length)
    {
        skip(prefix_length);
        std::string value = "0";
        read_digits(value, is_octal_digit);

        return value;
    }

    std::string read_decimal_number()
    {
        std::string value;
        read_digits(value, is_decimal_digit);

        if (current == '.' && peek() != '.')
        {
            take(value);
            read_digits(value, is_decimal_digit);
        }

        if (current == 'e' || current == 'E')
        {
            take(value);
            read_exponent(value);
        }

        return value;
    }

    std::string read_number_value()
    {
        if (current != '0')
            return read_decimal_number();

        const char base = (char)std::tolower((unsigned char)peek());
        if (base == 'x')
            return read_hex_number();

        if (base == 'b' && is_binary_digit(peek(BASE_PREFIX_LENGTH)))
            return read_binary_number();

        if (base == 'o' && is_octal_digit(peek(BASE_PREFIX_LENGTH)))
            return read_octal_number(BASE_PREFIX_LENGTH);

        if (is_decimal_digit(base))
            return read_octal_number(1);

        return read_decimal_number();
    }

    bool at_number_suffix() const
    {
        const int letter = std::tolower(current);
        return letter == 'u' || letter == 'l' || letter == 'f';
    }

    Token read_number()
    {
        const int token_line = line;
        const size_t start = position;
        std::string value = read_number_value();

        while (at_number_suffix())
            take(value);

        const std::string_view source_text = text_since(start);
        const std::string_view text = value == source_text ? source_text : keep_text(std::move(value));

        return {TokenType_Number, text, token_line};
    }

    static int hex_value(char character)
    {
        if (character >= '0' && character <= '9')
            return character - '0';

        if (character >= 'a' && character <= 'f')
            return character - 'a' + 10;

        if (character >= 'A' && character <= 'F')
            return character - 'A' + 10;

        return -1;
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

    uint32_t read_hex_escape(int max_digits)
    {
        uint32_t value = 0;

        for (int i = 0; i < max_digits && hex_value(peek()) >= 0; i++)
        {
            advance();
            value = value * 16 + hex_value(current);
        }

        return value;
    }

    uint32_t read_unicode_escape()
    {
        if (peek() != '{')
            return read_hex_escape(UNICODE_ESCAPE_DIGITS);

        advance();
        const uint32_t code_point = read_hex_escape(std::numeric_limits<int>::max());

        if (peek() == '}')
            advance();

        return code_point;
    }

    void read_escape(std::string& out)
    {
        switch (current)
        {
            case 'n': out += '\n'; break;
            case 't': out += '\t'; break;
            case 'r': out += '\r'; break;
            case '0': out += '\0'; break;
            case 'a': out += '\a'; break;
            case 'b': out += '\b'; break;
            case 'f': out += '\f'; break;
            case 'v': out += '\v'; break;
            case 'e': out += '\x1b'; break;
            case 'x': out += (char)read_hex_escape(BYTE_ESCAPE_DIGITS); break;
            case 'u': append_utf8(out, read_unicode_escape()); break;
            default: out += current; break;
        }
    }

    std::string_view read_string_text(char quote)
    {
        const size_t start = position;

        while (current && current != quote && current != '\\')
            advance();

        if (current != '\\')
            return text_since(start);

        std::string value(text_since(start));

        while (current && current != quote)
        {
            if (current == '\\' && peek())
            {
                advance();
                read_escape(value);
            }
            else
                value += current;

            advance();
        }

        return keep_text(std::move(value));
    }

    Token read_string()
    {
        const int token_line = line;
        const char quote = current;
        advance();
        const std::string_view value = read_string_text(quote);

        if (current == quote)
            advance();

        return {TokenType_String, value, token_line};
    }

    Token read_char()
    {
        const int token_line = line;
        std::string_view value;
        advance();

        if (current == '\\' && peek())
        {
            std::string escaped;
            advance();
            read_escape(escaped);
            advance();
            value = keep_text(std::move(escaped));
        }
        else if (current && current != '\'')
        {
            const size_t start = position;
            advance();
            value = text_since(start);
        }

        if (current == '\'')
            advance();

        return {TokenType_Char, value, token_line};
    }

    bool skip_blank()
    {
        if (std::isspace(current))
            skip_whitespace();
        else if (current == '/' && peek() == '/')
            skip_line_comment();
        else if (current == '/' && peek() == '*')
            skip_block_comment();
        else
            return false;

        return true;
    }

    static bool ends_two_character_operator(char character)
    {
        switch (character)
        {
            case '=':
            case '<':
            case '>':
            case '&':
            case '|':
            case '+':
            case '-':
                return true;
            default:
                return false;
        }
    }

    Token read_operator()
    {
        const int token_line = line;
        const size_t start = position;
        const bool is_shift_assignment =
            (current == '<' || current == '>') && peek() == current && peek(2) == '=';

        if (is_shift_assignment)
        {
            const TokenType type = current == '<' ? TokenType_LeftShiftEqual : TokenType_RightShiftEqual;
            skip(SHIFT_ASSIGNMENT_LENGTH);

            return {type, text_since(start), token_line};
        }

        if (ends_two_character_operator(peek()))
        {
            const std::string_view two_characters = code.substr(position, 2);
            if (auto found = two_character_operators.find(two_characters); found != two_character_operators.end())
            {
                skip((int)two_characters.size());
                return {found->second, two_characters, token_line};
            }
        }

        const char character = current;
        advance();

        return {(TokenType)character, text_since(start), token_line};
    }

    Token next_token(bool& skipped)
    {
        while (current && skip_blank())
            skipped = true;

        token_start = position;

        if (!current)
            return {TokenType_EOF, "", line};

        if (std::isalpha(current) || current == '_')
            return read_identifier();

        if (std::isdigit(current))
            return read_number();

        if (current == '"')
            return read_string();

        if (current == '\'')
            return read_char();

        return read_operator();
    }

public:
    explicit Lexer(std::string_view code) : code(code), position(0), line(1)
    {
        current = code.empty() ? '\0' : code[0];
    }

    Token next(void)
    {
        bool skipped = false;
        Token token = next_token(skipped);
        token.space_before = skipped;
        token.offset = token_start;
        token.column = (int)(token_start - std::min(token_start, line_start));
        token.length = (int)(position - std::min(position, token_start));

        return token;
    }

    int get_current_line(void) const { return line; }

    struct State
    {
        size_t position;
        char current;
        int line;
        size_t line_start;
    };

    State save_state(void) const { return {position, current, line, line_start}; }

    void restore_state(const State& state)
    {
        position = state.position;
        current = state.current;
        line = state.line;
        line_start = state.line_start;
    }
};

const std::unordered_map<std::string_view, TokenType> Lexer::two_character_operators = {
    {"->", TokenType_Arrow},
    {"==", TokenType_EqualEqual},
    {"!=", TokenType_NotEqual},
    {"<=", TokenType_LessEqual},
    {">=", TokenType_GreaterEqual},
    {"<<", TokenType_LeftShift},
    {">>", TokenType_RightShift},
    {"+=", TokenType_PlusEqual},
    {"-=", TokenType_MinusEqual},
    {"*=", TokenType_StarEqual},
    {"/=", TokenType_SlashEqual},
    {"%=", TokenType_PercentEqual},
    {"&=", TokenType_AndEqual},
    {"|=", TokenType_OrEqual},
    {"^=", TokenType_XorEqual},
    {"&&", TokenType_AndAnd},
    {"||", TokenType_OrOr},
    {"++", TokenType_PlusPlus},
    {"--", TokenType_MinusMinus}
};
