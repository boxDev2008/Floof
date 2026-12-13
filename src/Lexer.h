#pragma once

#include <string>
#include <cctype>
#include <unordered_map>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>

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
    TokenType type;
    std::string value;
    int line;
    bool space_before = false;
    int col = 0;
    size_t offset = 0;
    int len = 0;
};

class Lexer
{
private:
    std::string code;
    size_t pos;
    char current;
    int line;
    size_t line_start = 0;
    size_t token_start = 0;

    static const std::unordered_map<std::string, TokenType> two_char_ops;

    void advance()
    {
        if (current == '\n')
        {
            line++;
            line_start = pos + 1;
        }
        
        pos++;
        current = (pos < code.length()) ? code[pos] : '\0';
    }

    char peek(int offset = 1) const
    {
        size_t peek_pos = pos + offset;
        return (peek_pos < code.length()) ? code[peek_pos] : '\0';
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
        int token_line = line;
        std::string value;
        value.reserve(32);
        
        while (current && (std::isalnum(current) || current == '_'))
        {
            value += current;
            advance();
        }
        
        return {TokenType_Identifier, value, token_line};
    }

    template <typename Pred>
    void read_digits(std::string& value, Pred is_digit)
    {
        while (current && (is_digit(current) || (current == '_' && is_digit(peek()))))
        {
            if (current != '_')
                value += current;
            advance();
        }
    }

    static std::string format_float(double d)
    {
        char buf[64];
        snprintf(buf, sizeof(buf), "%.17g", d);
        std::string out = buf;
        if (out.find_first_of(".eEni") == std::string::npos)
            out += ".0";
        return out;
    }

    Token read_number()
    {
        int token_line = line;
        std::string value;
        value.reserve(16);
        auto is_dec = [](char c) { return std::isdigit((unsigned char)c) != 0; };
        auto is_hex = [](char c) { return std::isxdigit((unsigned char)c) != 0; };

        char base = current == '0' ? (char)std::tolower((unsigned char)peek()) : 0;
        if (base == 'x')
        {
            advance();
            advance();
            std::string digits;
            read_digits(digits, is_hex);
            std::string fraction;
            bool is_float = false;
            if (current == '.' && is_hex(peek()))
            {
                is_float = true;
                advance();
                read_digits(fraction, is_hex);
            }
            if (current == 'p' || current == 'P')
            {
                is_float = true;
                std::string exponent = "p";
                advance();
                if (current == '+' || current == '-')
                {
                    exponent += current;
                    advance();
                }
                read_digits(exponent, is_dec);
                fraction = (fraction.empty() ? "" : "." + fraction) + exponent;
            }
            else if (is_float)
                fraction = "." + fraction + "p0";
            if (is_float)
                value = format_float(std::strtod(("0x" + digits + fraction).c_str(), nullptr));
            else
                value = "0x" + digits;
        }
        else if (base == 'b' && (peek(2) == '0' || peek(2) == '1'))
        {
            advance();
            advance();
            std::string digits;
            read_digits(digits, [](char c) { return c == '0' || c == '1'; });
            value = std::to_string(std::stoull(digits, nullptr, 2));
        }
        else if (base == 'o' && peek(2) >= '0' && peek(2) <= '7')
        {
            advance();
            advance();
            value = "0";
            read_digits(value, [](char c) { return c >= '0' && c <= '7'; });
        }
        else if (current == '0' && std::isdigit((unsigned char)peek()))
        {
            value += current;
            advance();
            read_digits(value, [](char c) { return c >= '0' && c <= '7'; });
        }
        else
        {
            read_digits(value, is_dec);

            if (current == '.' && peek() != '.')
            {
                value += current;
                advance();
                read_digits(value, is_dec);
            }

            if (current == 'e' || current == 'E')
            {
                value += current;
                advance();

                if (current == '+' || current == '-')
                {
                    value += current;
                    advance();
                }

                read_digits(value, is_dec);
            }
        }

        while (current && (std::tolower(current) == 'u' ||
                        std::tolower(current) == 'l' ||
                        std::tolower(current) == 'f'))
        {
            value += current;
            advance();
        }

        return {TokenType_Number, value, token_line};
    }

    static int hex_value(char c)
    {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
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

    // Called with `current` on the character after the backslash; leaves `current` on the escape's last character.
    void read_escape(std::string& out)
    {
        switch (current)
        {
        case 'n': out += '\n'; return;
        case 't': out += '\t'; return;
        case 'r': out += '\r'; return;
        case '0': out += '\0'; return;
        case 'a': out += '\a'; return;
        case 'b': out += '\b'; return;
        case 'f': out += '\f'; return;
        case 'v': out += '\v'; return;
        case 'e': out += '\x1b'; return;
        case 'x':
        {
            int value = 0, digits = 0;
            while (digits < 2 && hex_value(peek()) >= 0)
            {
                advance();
                value = value * 16 + hex_value(current);
                digits++;
            }
            out += (char)value;
            return;
        }
        case 'u':
        {
            uint32_t cp = 0;
            if (peek() == '{')
            {
                advance();
                while (hex_value(peek()) >= 0)
                {
                    advance();
                    cp = cp * 16 + hex_value(current);
                }
                if (peek() == '}')
                    advance();
            }
            else
            {
                for (int i = 0; i < 4 && hex_value(peek()) >= 0; i++)
                {
                    advance();
                    cp = cp * 16 + hex_value(current);
                }
            }
            append_utf8(out, cp);
            return;
        }
        default: out += current; return;
        }
    }

    Token read_string()
    {
        int token_line = line;
        char quote = current;
        std::string value;
        value.reserve(64);
        advance();

        while (current && current != quote)
        {
            if (current == '\\' && peek())
            {
                advance();
                read_escape(value);
            }
            else
            {
                value += current;
            }
            advance();
        }

        if (current == quote)
            advance();

        return {TokenType_String, value, token_line};
    }

    Token read_char()
    {
        int token_line = line;
        std::string value;
        advance();

        if (current == '\\' && peek())
        {
            advance();
            read_escape(value);
            advance();
        }
        else if (current && current != '\'')
        {
            value = std::string(1, current);
            advance();
        }

        if (current == '\'')
            advance();

        return {TokenType_Char, value, token_line};
    }

public:
    Lexer(const std::string &code) : code(code), pos(0), line(1)
    {
        current = code.empty() ? '\0' : code[0];
    }

    Token next(void)
    {
        bool skipped = false;
        Token token = next_token(skipped);
        token.space_before = skipped;
        token.offset = token_start;
        token.col = (int)(token_start - std::min(token_start, line_start));
        token.len = (int)(pos - std::min(pos, token_start));
        return token;
    }

    int get_current_line(void) const { return line; }

private:
    Token next_token(bool& skipped)
    {
        while (current)
        {
            if (std::isspace(current))
            {
                skip_whitespace();
                skipped = true;
                continue;
            }

            if (current == '/' && peek() == '/')
            {
                skip_line_comment();
                skipped = true;
                continue;
            }
            if (current == '/' && peek() == '*')
            {
                skip_block_comment();
                skipped = true;
                continue;
            }

            int token_line = line;
            token_start = pos;

            if (std::isalpha(current) || current == '_')
                return read_identifier();

            if (std::isdigit(current))
                return read_number();

            if (current == '"')
                return read_string();

            if (current == '\'')
                return read_char();

            if ((current == '<' || current == '>') && peek() == current && peek(2) == '=')
            {
                TokenType t = current == '<' ? TokenType_LeftShiftEqual : TokenType_RightShiftEqual;
                std::string text = current == '<' ? "<<=" : ">>=";
                advance(); advance(); advance();
                return {t, text, token_line};
            }

            std::string two_char;
            two_char += current;
            two_char += peek();
            
            auto it = two_char_ops.find(two_char);
            if (it != two_char_ops.end())
            {
                advance();
                advance();
                return {it->second, two_char, token_line};
            }

            char ch = current;
            advance();
            return {(TokenType)ch, std::string(1, ch), token_line};
        }

        token_start = pos;
        return {TokenType_EOF, "", line};
    }

public:

    struct State
    {
        size_t pos;
        char current;
        int line;
        size_t line_start;
    };

    State save_state(void) const { return {pos, current, line, line_start}; }

    void restore_state(const State& state)
    {
        pos = state.pos;
        current = state.current;
        line = state.line;
        line_start = state.line_start;
    }
};

const std::unordered_map<std::string, TokenType> Lexer::two_char_ops = {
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