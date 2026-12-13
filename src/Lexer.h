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
};

class Lexer
{
private:
    std::string code;
    size_t pos;
    char current;
    int line;
    size_t lineStart = 0;
    size_t tokenStart = 0;

    static const std::unordered_map<std::string, TokenType> two_char_ops;

    void advance()
    {
        if (current == '\n')
        {
            line++;
            lineStart = pos + 1;
        }
        
        pos++;
        current = (pos < code.length()) ? code[pos] : '\0';
    }

    char peek(int offset = 1) const
    {
        size_t peek_pos = pos + offset;
        return (peek_pos < code.length()) ? code[peek_pos] : '\0';
    }

    void skipWhitespace()
    {
        while (current && std::isspace(current))
            advance();
    }

    void skipLineComment()
    {
        advance();
        advance();
        while (current && current != '\n')
            advance();
    }

    void skipBlockComment()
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

    Token readIdentifier()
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
    void readDigits(std::string& value, Pred isDigit)
    {
        while (current && (isDigit(current) || (current == '_' && isDigit(peek()))))
        {
            if (current != '_')
                value += current;
            advance();
        }
    }

    static std::string formatFloat(double d)
    {
        char buf[64];
        snprintf(buf, sizeof(buf), "%.17g", d);
        std::string out = buf;
        if (out.find_first_of(".eEni") == std::string::npos)
            out += ".0";
        return out;
    }

    Token readNumber()
    {
        int token_line = line;
        std::string value;
        value.reserve(16);
        auto isDec = [](char c) { return std::isdigit((unsigned char)c) != 0; };
        auto isHex = [](char c) { return std::isxdigit((unsigned char)c) != 0; };

        char base = current == '0' ? (char)std::tolower((unsigned char)peek()) : 0;
        if (base == 'x')
        {
            advance();
            advance();
            std::string digits;
            readDigits(digits, isHex);
            std::string fraction;
            bool isFloat = false;
            if (current == '.' && isHex(peek()))
            {
                isFloat = true;
                advance();
                readDigits(fraction, isHex);
            }
            if (current == 'p' || current == 'P')
            {
                isFloat = true;
                std::string exponent = "p";
                advance();
                if (current == '+' || current == '-')
                {
                    exponent += current;
                    advance();
                }
                readDigits(exponent, isDec);
                fraction = (fraction.empty() ? "" : "." + fraction) + exponent;
            }
            else if (isFloat)
                fraction = "." + fraction + "p0";
            if (isFloat)
                value = formatFloat(std::strtod(("0x" + digits + fraction).c_str(), nullptr));
            else
                value = "0x" + digits;
        }
        else if (base == 'b' && (peek(2) == '0' || peek(2) == '1'))
        {
            advance();
            advance();
            std::string digits;
            readDigits(digits, [](char c) { return c == '0' || c == '1'; });
            value = std::to_string(std::stoull(digits, nullptr, 2));
        }
        else if (base == 'o' && peek(2) >= '0' && peek(2) <= '7')
        {
            advance();
            advance();
            value = "0";
            readDigits(value, [](char c) { return c >= '0' && c <= '7'; });
        }
        else if (current == '0' && std::isdigit((unsigned char)peek()))
        {
            value += current;
            advance();
            readDigits(value, [](char c) { return c >= '0' && c <= '7'; });
        }
        else
        {
            readDigits(value, isDec);

            if (current == '.' && peek() != '.')
            {
                value += current;
                advance();
                readDigits(value, isDec);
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

                readDigits(value, isDec);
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

    static int hexValue(char c)
    {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    }

    static void appendUtf8(std::string& out, uint32_t cp)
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
    void readEscape(std::string& out)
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
            while (digits < 2 && hexValue(peek()) >= 0)
            {
                advance();
                value = value * 16 + hexValue(current);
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
                while (hexValue(peek()) >= 0)
                {
                    advance();
                    cp = cp * 16 + hexValue(current);
                }
                if (peek() == '}')
                    advance();
            }
            else
            {
                for (int i = 0; i < 4 && hexValue(peek()) >= 0; i++)
                {
                    advance();
                    cp = cp * 16 + hexValue(current);
                }
            }
            appendUtf8(out, cp);
            return;
        }
        default: out += current; return;
        }
    }

    Token readString()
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
                readEscape(value);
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

    Token readChar()
    {
        int token_line = line;
        std::string value;
        advance();

        if (current == '\\' && peek())
        {
            advance();
            readEscape(value);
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

    Token Next(void)
    {
        bool skipped = false;
        Token token = NextToken(skipped);
        token.space_before = skipped;
        token.offset = tokenStart;
        token.col = (int)(tokenStart - std::min(tokenStart, lineStart));
        return token;
    }

    int GetCurrentLine(void) const { return line; }

private:
    Token NextToken(bool& skipped)
    {
        while (current)
        {
            if (std::isspace(current))
            {
                skipWhitespace();
                skipped = true;
                continue;
            }

            if (current == '/' && peek() == '/')
            {
                skipLineComment();
                skipped = true;
                continue;
            }
            if (current == '/' && peek() == '*')
            {
                skipBlockComment();
                skipped = true;
                continue;
            }

            int token_line = line;
            tokenStart = pos;

            if (std::isalpha(current) || current == '_')
                return readIdentifier();

            if (std::isdigit(current))
                return readNumber();

            if (current == '"')
                return readString();

            if (current == '\'')
                return readChar();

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

        tokenStart = pos;
        return {TokenType_EOF, "", line};
    }

public:

    struct State
    {
        size_t pos;
        char current;
        int line;
        size_t lineStart;
    };

    State SaveState(void) const { return {pos, current, line, lineStart}; }

    void RestoreState(const State& state)
    {
        pos = state.pos;
        current = state.current;
        line = state.line;
        lineStart = state.lineStart;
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