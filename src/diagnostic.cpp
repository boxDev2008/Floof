struct SourceLocation
{
    const std::string* unit = nullptr;
    uint32_t line = 0;
    uint32_t column = 0;
    uint32_t end_line = 0;
    uint32_t end_column = 0;

    SourceLocation() = default;
    SourceLocation(uint32_t line_number) : line(line_number) {}

    bool has_column() const { return line > 0 && column > 0; }
};

namespace diag
{

struct Note
{
    std::string text;
    SourceLocation location;
};

class Error : public std::runtime_error
{
public:
    Error(const std::string& message, const SourceLocation& location, const std::string& unit = {})
        : std::runtime_error(message), message(message), location(location), unit(location.unit ? *location.unit : unit)
    {
    }

    Error& with_label(const std::string& text)
    {
        label = text;
        return *this;
    }

    Error& with_note(const std::string& text, const SourceLocation& where = {})
    {
        if (!text.empty())
            notes.push_back({text, where});

        return *this;
    }

    Error& with_help(const std::string& text)
    {
        if (!text.empty())
            help.push_back(text);

        return *this;
    }

    const char* what() const noexcept override
    {
        m_what = unit;

        if (location.line > 0)
        {
            m_what += (m_what.empty() ? "line " : ":") + std::to_string(location.line);

            if (location.column > 0)
                m_what += ":" + std::to_string(location.column);
        }

        if (!m_what.empty())
            m_what += ": ";

        m_what += message;

        for (const auto& note : notes)
            m_what += "\n  note: " + note.text;

        for (const auto& help_line : help)
            m_what += "\n  help: " + help_line;

        return m_what.c_str();
    }

    std::string message;
    SourceLocation location;
    std::string unit;
    std::string label;
    std::vector<Note> notes;
    std::vector<std::string> help;

private:
    mutable std::string m_what;
};

[[noreturn]] inline void raise(const std::string& message, const SourceLocation& location, const std::string& help = {})
{
    throw Error(message, location).with_help(help);
}

inline bool same_letter(char first, char second)
{
    return std::tolower((unsigned char)first) == std::tolower((unsigned char)second);
}

inline size_t edit_distance(const std::string& first, const std::string& second)
{
    std::vector<size_t> previous(second.size() + 1);
    std::vector<size_t> current(second.size() + 1);
    std::iota(previous.begin(), previous.end(), 0);

    for (size_t row = 1; row <= first.size(); row++)
    {
        current[0] = row;

        for (size_t column = 1; column <= second.size(); column++)
        {
            const size_t replace_cost = same_letter(first[row - 1], second[column - 1]) ? 0 : 1;
            const size_t replaced = previous[column - 1] + replace_cost;
            current[column] = std::min({previous[column] + 1, current[column - 1] + 1, replaced});
        }

        std::swap(previous, current);
    }

    return previous[second.size()];
}

template <typename Range>
std::string closest(const std::string& name, const Range& candidates)
{
    std::string best;
    size_t best_distance = std::max<size_t>(1, (name.size() + 2) / 3) + 1;

    for (const auto& candidate : candidates)
    {
        const std::string& candidate_name = candidate;
        if (candidate_name == name || candidate_name.empty() || candidate_name.rfind("__", 0) == 0)
            continue;

        size_t distance = edit_distance(name, candidate_name);
        if (distance < best_distance)
        {
            best_distance = distance;
            best = candidate_name;
        }
    }

    return best;
}

template <typename Range>
std::string did_you_mean(const std::string& name, const Range& candidates)
{
    std::string best = closest(name, candidates);
    return best.empty() ? std::string() : "did you mean '" + best + "'?";
}

struct Source
{
    std::string path;
    std::string text;
};

class SourceMap
{
public:
    void add(const std::string& unit, const std::string& path, const std::string& text)
    {
        m_sources[unit] = {path, text};
    }

    const Source* find(const std::string& unit) const
    {
        auto found = m_sources.find(unit);
        return found == m_sources.end() ? nullptr : &found->second;
    }

private:
    std::map<std::string, Source> m_sources;
};

namespace detail
{
    constexpr size_t TAB_WIDTH = 4;

    struct Style
    {
        bool color;
        const char* color_code(const char* code) const { return color ? code : ""; }
        const char* reset() const { return color_code("\033[0m"); }
        const char* bold() const { return color_code("\033[1m"); }
        const char* red() const { return color_code("\033[1;31m"); }
        const char* blue() const { return color_code("\033[1;34m"); }
        const char* cyan() const { return color_code("\033[1;36m"); }
        const char* green() const { return color_code("\033[1;32m"); }
    };

    inline std::string line_text(const std::string& text, uint32_t line)
    {
        size_t start = 0;

        for (uint32_t current_line = 1; current_line < line; current_line++)
        {
            start = text.find('\n', start);
            if (start == std::string::npos)
                return {};

            start++;
        }

        size_t end = text.find('\n', start);
        std::string source_line = text.substr(start, end == std::string::npos ? std::string::npos : end - start);
        if (!source_line.empty() && source_line.back() == '\r')
            source_line.pop_back();

        return source_line;
    }

    inline std::string expand_tabs(const std::string& text, std::vector<size_t>& column_map)
    {
        std::string out;
        column_map.assign(text.size() + 2, 0);

        for (size_t i = 0; i < text.size(); i++)
        {
            column_map[i] = out.size();

            if (text[i] == '\t')
                out.append(TAB_WIDTH - out.size() % TAB_WIDTH, ' ');
            else
                out += text[i];
        }

        column_map[text.size()] = out.size();
        column_map[text.size() + 1] = out.size() + 1;

        return out;
    }

    struct Span
    {
        size_t begin;
        size_t end;
    };

    inline Span marked_span(const std::string& text, const SourceLocation& location)
    {
        const size_t first = text.find_first_not_of(" \t");
        const bool is_blank = first == std::string::npos;
        const size_t text_begin = is_blank ? 0 : first;
        const size_t text_end = is_blank ? 1 : text.find_last_not_of(" \t") + 1;

        if (location.column == 0)
            return {text_begin, text_end};

        const size_t begin = std::min<size_t>(location.column - 1, text.size());
        size_t end = begin + 1;

        if (location.end_line == location.line && location.end_column > location.column)
            end = std::min<size_t>(location.end_column - 1, text.size());
        else if (location.end_line > location.line)
            end = text_end;

        return {begin, std::max(end, begin + 1)};
    }

    inline Span visible_span(const Span& span, const std::vector<size_t>& column_map)
    {
        const size_t last_column = column_map.size() - 1;
        const size_t begin = column_map[std::min(span.begin, last_column)];
        const size_t end = column_map[std::min(span.end, last_column)];

        return {begin, std::max(end, begin + 1)};
    }

    inline std::string position_text(const Source* source, const SourceLocation& location)
    {
        std::string text = location.unit ? *location.unit : "<unknown>";

        if (source)
            text = source->path;

        if (location.line > 0)
            text += ":" + std::to_string(location.line);

        if (location.line > 0 && location.column > 0)
            text += ":" + std::to_string(location.column);

        return text;
    }

    inline void snippet(
        std::string& out,
        const Style& style,
        const Source* source,
        const SourceLocation& location,
        const std::string& label,
        const char* mark_color,
        char mark,
        size_t width
    )
    {
        std::string line_number = std::to_string(location.line);
        line_number.insert(0, width - std::min(width, line_number.size()), ' ');
        const std::string pad(line_number.size(), ' ');
        const std::string blue = style.blue();
        const std::string reset = style.reset();

        out += pad + blue + "--> " + reset + position_text(source, location) + "\n";

        if (!source || location.line == 0)
            return;

        const std::string raw = line_text(source->text, location.line);
        std::vector<size_t> column_map;
        const std::string shown = expand_tabs(raw, column_map);
        const Span span = visible_span(marked_span(raw, location), column_map);
        const std::string indent(span.begin, ' ');
        const std::string underline(span.end - span.begin, mark);

        out += pad + " " + blue + "|" + reset + "\n";
        out += blue + line_number + " | " + reset + shown + "\n";
        out += pad + " " + blue + "| " + reset + indent + mark_color + underline;

        if (!label.empty())
            out += " " + label;

        out += reset + "\n";
    }

    inline void append_snippet(
        std::string& out,
        const Style& style,
        const SourceMap& sources,
        SourceLocation location,
        const std::string& unit,
        const std::string& label,
        const char* mark_color,
        char mark,
        size_t width
    )
    {
        const std::string& source_unit = location.unit ? *location.unit : unit;
        const Source* source = source_unit.empty() ? nullptr : sources.find(source_unit);
        if (!location.unit && !source && !unit.empty())
            location.unit = &unit;

        snippet(out, style, source, location, label, mark_color, mark, width);
    }

    inline size_t line_number_width(const Error& error)
    {
        size_t width = std::to_string(error.location.line).size();

        for (const auto& note : error.notes)
            width = std::max(width, std::to_string(note.location.line).size());

        return width;
    }

    inline std::string headline(const Style& style, const char* color, const std::string& kind, const std::string& text)
    {
        return color + kind + style.reset() + style.bold() + ": " + text + style.reset() + "\n";
    }

    inline std::string remark(const Style& style, const char* color, const std::string& kind, const std::string& text)
    {
        return std::string(style.blue()) + "= " + style.reset() + color + kind + style.reset() + ": " + text + "\n";
    }
}

inline std::string render(const Error& error, const SourceMap& sources, bool color)
{
    const detail::Style style{color};
    const size_t width = detail::line_number_width(error);
    const std::string pad(width + 1, ' ');

    std::string out = detail::headline(style, style.red(), "error", error.message);

    if (error.location.line > 0 || !error.unit.empty())
        detail::append_snippet(out, style, sources, error.location, error.unit, error.label, style.red(), '^', width);

    for (const auto& note : error.notes)
        if (note.location.line == 0)
            out += pad + detail::remark(style, style.bold(), "note", note.text);

    for (const auto& help_line : error.help)
        out += pad + detail::remark(style, style.cyan(), "help", help_line);

    for (const auto& note : error.notes)
    {
        if (note.location.line == 0)
            continue;

        out += detail::headline(style, style.green(), "note", note.text);
        detail::append_snippet(out, style, sources, note.location, error.unit, "", style.green(), '-', width);
    }

    return out;
}

}
