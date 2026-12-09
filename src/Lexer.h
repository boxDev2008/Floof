#pragma once

#include <string>
#include <cctype>
#include <unordered_map>
#include <algorithm>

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
    TokenType_AndAnd,
    TokenType_OrOr,
    TokenType_PlusPlus,
    TokenType_MinusMinus,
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

    Token readNumber()
    {
        int token_line = line;
        std::string value;
        value.reserve(16);
        
        if (current == '0' && (peek() == 'x' || peek() == 'X'))
        {
            value += current;
            advance();
            value += current;
            advance();
            
            while (current && std::isxdigit(current))
            {
                value += current;
                advance();
            }
        }
        else if (current == '0' && std::isdigit(peek()))
        {
            value += current;
            advance();
            
            while (current && (current >= '0' && current <= '7'))
            {
                value += current;
                advance();
            }
        }
        else
        {
            while (current && std::isdigit(current))
            {
                value += current;
                advance();
            }
            
            if (current == '.')
            {
                value += current;
                advance();
                
                while (current && std::isdigit(current))
                {
                    value += current;
                    advance();
                }
            }
            
            if (current && (current == 'e' || current == 'E'))
            {
                value += current;
                advance();
                
                if (current && (current == '+' || current == '-'))
                {
                    value += current;
                    advance();
                }
                
                while (current && std::isdigit(current))
                {
                    value += current;
                    advance();
                }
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
                switch (current)
                {
                case 'n': value += '\n'; break;
                case 't': value += '\t'; break;
                case 'r': value += '\r'; break;
                case '\\': value += '\\'; break;
                case '"': value += '"'; break;
                case '\'': value += '\''; break;
                default: value += current; break;
                }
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
            switch (current)
            {
            case 'n': value = "\n"; break;
            case 't': value = "\t"; break;
            case 'r': value = "\r"; break;
            case '\\': value = "\\"; break;
            case '0': value =  std::string(1, '\0');; break;
            case '\'': value = "'"; break;
            case '"': value = "\""; break;
            default: value = std::string(1, current); break;
            }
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
    {"&&", TokenType_AndAnd},
    {"||", TokenType_OrOr},
    {"++", TokenType_PlusPlus},
    {"--", TokenType_MinusMinus}
};