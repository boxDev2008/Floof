namespace console
{
    constexpr const char* RESET   = "\033[0m";
    constexpr const char* BOLD    = "\033[1m";
    constexpr const char* DIM     = "\033[2m";
    constexpr const char* RED     = "\033[31m";
    constexpr const char* CYAN    = "\033[36m";
    constexpr const char* BGREEN  = "\033[92m";
    constexpr const char* BCYAN   = "\033[96m";
    constexpr const char* BYELLOW = "\033[93m";

    inline void enable_features(void)
    {
#ifdef _WIN32
        for (DWORD handle_id : {STD_OUTPUT_HANDLE, STD_ERROR_HANDLE})
        {
            HANDLE handle = GetStdHandle(handle_id);
            DWORD mode = 0;
            GetConsoleMode(handle, &mode);
            SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }

        SetConsoleOutputCP(CP_UTF8);
#endif
    }

    inline bool stderr_has_color(void)
    {
        if (std::getenv("NO_COLOR"))
            return false;
#ifdef _WIN32

        return _isatty(_fileno(stderr));
#else

        return isatty(fileno(stderr));
#endif
    }

    inline std::string seconds(double duration)
    {
        std::ostringstream stream;
        stream << std::fixed << std::setprecision(6) << duration << "s";

        return stream.str();
    }

    inline void step(const std::string& message)
    {
        std::cout << DIM << "  └─ " << RESET << message << "\n";
    }

    inline void error(const std::string& message)
    {
        std::cerr << RED << "✗ Error: " << RESET << message << "\n";
    }
}
