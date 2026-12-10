#include <llvm/Plugins/PassPlugin.h>

// The official LLVM release links Polly into LTO, which floof never runs; this stands in for the Polly libraries
llvm::PassPluginLibraryInfo getPollyPluginInfo()
{
    return {LLVM_PLUGIN_API_VERSION, "Polly", "stub", [](llvm::PassBuilder&) {}};
}
