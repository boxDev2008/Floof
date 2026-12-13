#include "Console.h"
#include "Target.h"
#include "CommandLine.h"
#include "Driver.h"
#include "Lsp.h"

#include <iostream>
#include <memory>
#include <set>
#include <string>

static int run_lsp(void)
{
    target::init_llvm();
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

        if (argc >= 2 && std::string(argv[1]) == "lsp")
            return run_lsp();

        if (argc < 2 || std::string(argv[1]) == "-h" || std::string(argv[1]) == "--help")
        {
            cli::print_usage(argc < 2 ? std::cerr : std::cout);
            return argc < 2 ? 1 : 0;
        }

        target::init_llvm();
        return driver::Driver(cli::parse(argc, argv)).run();
    }
    catch (const std::exception& e)
    {
        console::error(e.what());
        return 1;
    }
}
