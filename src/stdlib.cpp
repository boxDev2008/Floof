namespace stdlib
{
    namespace fs = std::filesystem;

    struct Library
    {
        const char* name;
    };

    inline const std::vector<Library>& libraries(void)
    {
        static const std::vector<Library> libraries = {{"libc"}, {"core"}, {"vendor"}};
        return libraries;
    }

    inline fs::path executable_path(void)
    {
        std::error_code error_code;
#ifdef _WIN32

        std::wstring buffer(MAX_PATH, L'\0');

        while (true)
        {
            DWORD length = GetModuleFileNameW(nullptr, buffer.data(), (DWORD)buffer.size());
            if (length == 0)
                return {};

            if (length < buffer.size())
            {
                buffer.resize(length);
                break;
            }

            buffer.resize(buffer.size() * 2);
        }

        return fs::path(buffer);
#else

        fs::path path = fs::read_symlink("/proc/self/exe", error_code);

        return error_code ? fs::path() : path;
#endif
    }

    static bool looks_like_root(const fs::path& directory)
    {
        std::error_code error_code;

        for (const auto& library : libraries())
            if (fs::is_directory(directory / library.name, error_code))
                return true;

        return false;
    }

    inline fs::path environment_root(void)
    {
        const char* home = std::getenv("FLOOF_HOME");
        if (!home || !*home)
            return {};

        const fs::path directory = fs::path(home) / "lib";

        return looks_like_root(directory) ? fs::weakly_canonical(directory) : fs::path();
    }

    inline fs::path executable_root(void)
    {
        fs::path directory = executable_path().parent_path();
        while (!directory.empty())
        {
            if (looks_like_root(directory / "lib"))
                return fs::weakly_canonical(directory / "lib");

            if (directory == directory.parent_path())
                break;

            directory = directory.parent_path();
        }

        return {};
    }

    inline fs::path find_root(void)
    {
        const fs::path from_environment = environment_root();
        return from_environment.empty() ? executable_root() : from_environment;
    }

    inline fs::path root(void)
    {
        static const fs::path root = find_root();
        return root;
    }

    inline bool contains(const fs::path& directory, const fs::path& file)
    {
        if (directory.empty())
            return false;

        const std::string relative_path = fs::relative(file, directory).generic_string();

        return !relative_path.empty() && relative_path.rfind("..", 0) != 0;
    }
}
