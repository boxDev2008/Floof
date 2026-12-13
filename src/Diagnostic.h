#pragma once

#include <string>
#include <vector>
#include <stdexcept>
#include <algorithm>
#include <map>
#include <cstdint>

struct SrcLoc
{
    const std::string* unit = nullptr;
    uint32_t line = 0;
    uint32_t col = 0;
    uint32_t end_line = 0;
    uint32_t end_col = 0;

    SrcLoc() = default;
    SrcLoc(uint32_t l) : line(l) {}

    bool has_col() const { return line > 0 && col > 0; }
};

namespace diag
{

struct Note
{
    std::string text;
    SrcLoc at;
};

class Error : public std::runtime_error
{
public:
    Error(const std::string& message, const SrcLoc& at, const std::string& unit = {})
        : std::runtime_error(message), message(message), at(at), unit(at.unit ? *at.unit : unit)
    {
    }

    Error& with_label(const std::string& text)
    {
        label = text;
        return *this;
    }

    Error& with_note(const std::string& text, const SrcLoc& where = {})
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
        if (at.line > 0)
        {
            m_what += (m_what.empty() ? "line " : ":") + std::to_string(at.line);
            if (at.col > 0)
                m_what += ":" + std::to_string(at.col);
        }
        if (!m_what.empty())
            m_what += ": ";
        m_what += message;
        for (const auto& n : notes)
            m_what += "\n  note: " + n.text;
        for (const auto& h : help)
            m_what += "\n  help: " + h;
        return m_what.c_str();
    }

    std::string message;
    SrcLoc at;
    std::string unit;
    std::string label;
    std::vector<Note> notes;
    std::vector<std::string> help;

private:
    mutable std::string m_what;
};

[[noreturn]] inline void raise(const std::string& message, const SrcLoc& at, const std::string& help = {})
{
    throw Error(message, at).with_help(help);
}

inline size_t edit_distance(const std::string& a, const std::string& b)
{
    std::vector<size_t> prev(b.size() + 1), cur(b.size() + 1);
    for (size_t j = 0; j <= b.size(); j++)
        prev[j] = j;
    for (size_t i = 1; i <= a.size(); i++)
    {
        cur[0] = i;
        for (size_t j = 1; j <= b.size(); j++)
        {
            size_t cost = std::tolower((unsigned char)a[i - 1]) == std::tolower((unsigned char)b[j - 1]) ? 0 : 1;
            cur[j] = std::min({prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost});
        }
        std::swap(prev, cur);
    }
    return prev[b.size()];
}

template <typename Range>
std::string closest(const std::string& name, const Range& candidates)
{
    std::string best;
    size_t best_dist = std::max<size_t>(1, (name.size() + 2) / 3) + 1;
    for (const auto& c : candidates)
    {
        const std::string& s = c;
        if (s == name || s.empty() || s.rfind("__", 0) == 0)
            continue;
        size_t d = edit_distance(name, s);
        if (d < best_dist)
        {
            best_dist = d;
            best = s;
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
        auto it = m_sources.find(unit);
        return it == m_sources.end() ? nullptr : &it->second;
    }

private:
    std::map<std::string, Source> m_sources;
};

namespace detail
{
    struct Style
    {
        bool color;
        const char* c(const char* code) const { return color ? code : ""; }
        const char* reset() const { return c("\033[0m"); }
        const char* bold() const { return c("\033[1m"); }
        const char* red() const { return c("\033[1;31m"); }
        const char* blue() const { return c("\033[1;34m"); }
        const char* cyan() const { return c("\033[1;36m"); }
        const char* green() const { return c("\033[1;32m"); }
    };

    inline std::string line_text(const std::string& text, uint32_t line)
    {
        size_t start = 0;
        for (uint32_t l = 1; l < line; l++)
        {
            start = text.find('\n', start);
            if (start == std::string::npos)
                return {};
            start++;
        }
        size_t end = text.find('\n', start);
        std::string s = text.substr(start, end == std::string::npos ? std::string::npos : end - start);
        if (!s.empty() && s.back() == '\r')
            s.pop_back();
        return s;
    }

    inline std::string expand_tabs(const std::string& s, std::vector<size_t>& col_map)
    {
        std::string out;
        col_map.assign(s.size() + 2, 0);
        for (size_t i = 0; i < s.size(); i++)
        {
            col_map[i] = out.size();
            if (s[i] == '\t')
                out.append(4 - out.size() % 4, ' ');
            else
                out += s[i];
        }
        col_map[s.size()] = out.size();
        col_map[s.size() + 1] = out.size() + 1;
        return out;
    }

    inline void snippet(
        std::string& out,
        const Style& st,
        const Source* src,
        const SrcLoc& at,
        const std::string& label,
        const char* mark_color,
        char mark,
        size_t width
    )
    {
        std::string path = src ? src->path : (at.unit ? *at.unit : std::string("<unknown>"));
        std::string gutter_num = std::to_string(at.line);
        gutter_num.insert(0, width > gutter_num.size() ? width - gutter_num.size() : 0, ' ');
        std::string pad(gutter_num.size(), ' ');

        out += pad + st.blue() + "--> " + st.reset() + path;
        if (at.line > 0)
        {
            out += ":" + std::to_string(at.line);
            if (at.col > 0)
                out += ":" + std::to_string(at.col);
        }
        out += "\n";

        if (!src || at.line == 0)
            return;
        std::string raw = line_text(src->text, at.line);
        std::vector<size_t> col_map;
        std::string shown = expand_tabs(raw, col_map);

        size_t first = raw.find_first_not_of(" \t");
        size_t last = raw.find_last_not_of(" \t");
        if (first == std::string::npos)
        {
            first = 0;
            last = 0;
        }

        size_t begin, end;
        if (at.col > 0)
        {
            begin = std::min<size_t>(at.col - 1, raw.size());
            if (at.end_line == at.line && at.end_col > at.col)
                end = std::min<size_t>(at.end_col - 1, raw.size());
            else if (at.end_line > at.line)
                end = std::max(begin, last + 1);
            else
                end = begin + 1;
            if (end <= begin)
                end = begin + 1;
        }
        else
        {
            begin = first;
            end = last + 1;
        }

        size_t vis_begin = col_map[std::min(begin, raw.size() + 1)];
        size_t vis_end = col_map[std::min(end, raw.size() + 1)];
        if (vis_end <= vis_begin)
            vis_end = vis_begin + 1;

        out += pad + " " + st.blue() + "|" + st.reset() + "\n";
        out += std::string(st.blue()) + gutter_num + " | " + st.reset() + shown + "\n";
        out += pad + " " + st.blue() + "| " + st.reset() + std::string(vis_begin, ' ') + mark_color +
               std::string(vis_end - vis_begin, mark);
        if (!label.empty())
            out += " " + label;
        out += std::string(st.reset()) + "\n";
    }
}

inline std::string render(const Error& e, const SourceMap& sources, bool color)
{
    detail::Style st{color};
    std::string out;
    out += std::string(st.red()) + "error" + st.reset() + st.bold() + ": " + e.message + st.reset() + "\n";

    auto find = [&](const SrcLoc& at, const std::string& fallback) -> const Source* {
        std::string unit = at.unit ? *at.unit : fallback;
        return unit.empty() ? nullptr : sources.find(unit);
    };

    size_t width = std::to_string(e.at.line).size();
    for (const auto& n : e.notes)
        width = std::max(width, std::to_string(n.at.line).size());
    std::string pad(width + 1, ' ');

    if (e.at.line > 0 || !e.unit.empty())
    {
        SrcLoc at = e.at;
        const Source* src = find(at, e.unit);
        if (!at.unit && !src && !e.unit.empty())
            at.unit = &e.unit;
        detail::snippet(out, st, src, at, e.label, st.red(), '^', width);
    }

    for (const auto& n : e.notes)
        if (n.at.line == 0)
            out += pad + st.blue() + "= " + st.reset() + st.bold() + "note" + st.reset() + ": " + n.text + "\n";
    for (const auto& h : e.help)
        out += pad + st.blue() + "= " + st.reset() + st.cyan() + "help" + st.reset() + ": " + h + "\n";

    for (const auto& n : e.notes)
    {
        if (n.at.line == 0)
            continue;
        SrcLoc at = n.at;
        const Source* src = find(at, e.unit);
        if (!at.unit && !src && !e.unit.empty())
            at.unit = &e.unit;
        out += std::string(st.green()) + "note" + st.reset() + st.bold() + ": " + n.text + st.reset() + "\n";
        detail::snippet(out, st, src, at, "", st.green(), '-', width);
    }
    return out;
}

}
