static int run_lsp(void)
{
    target::initialize_llvm();
    auto machine = target::make_machine();
    std::set<std::string> flags;
    target::add_flags(flags, machine->getTargetTriple());

    return lsp::Server(machine.get(), flags).run();
}

int main(int argc, char** argv)
{
    try
    {
        console::enable_features();

        if (argc < 2)
        {
            cli::print_usage(std::cerr);
            return 1;
        }

        const std::string command = argv[1];
        if (command == "lsp")
            return run_lsp();

        if (command == "-h" || command == "--help")
        {
            cli::print_usage(std::cout);
            return 0;
        }

        target::initialize_llvm();

        return driver::Driver(cli::parse(argc, argv)).run();
    }
    catch (const std::exception& exception)
    {
        console::error(exception.what());
        return 1;
    }
}
