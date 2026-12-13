#pragma once

#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Verifier.h>
#include <llvm/ExecutionEngine/ExecutionEngine.h>
#include <llvm/ExecutionEngine/GenericValue.h>
#include <llvm/Support/TargetSelect.h>
#include <llvm/IR/LegacyPassManager.h>
#include <llvm/Support/FileSystem.h>
#include <llvm/Support/MathExtras.h>
#include <llvm/TargetParser/Host.h>
#include <llvm/Target/TargetMachine.h>
#include <llvm/Target/TargetOptions.h>
#include <llvm/MC/TargetRegistry.h>
#include <llvm/IR/ConstantFold.h>
#include <llvm/Transforms/Utils/ModuleUtils.h>
#include <unordered_set>
#include <limits>

#include "Builtin.h"
#include "CAbi.h"

using namespace llvm;

class CodeGenerator
{
    struct FunctionInfo;
    struct TypeInfo
    {
        Type* llvmType;
        Type* pointeeType;
        bool isUnsigned;
        bool isConst;
        std::vector<bool> pointerConst;
        bool isVolatile = false;
        std::vector<bool> pointeeVolatile;
        
        std::shared_ptr<FunctionInfo> functionInfo;
        std::string enumName;

        TypeInfo() : llvmType(nullptr), isUnsigned(false), isConst(false), pointeeType(nullptr) {}
        TypeInfo(
            Type* t,
            bool u,
            bool c = false,
            Type* pt = nullptr,
            std::shared_ptr<FunctionInfo> fi = nullptr,
            std::vector<bool> ptrConst = {}
        )
        : llvmType(t), isUnsigned(u), isConst(c), pointeeType(pt), functionInfo(fi), pointerConst(ptrConst) {}

        bool operator==(const TypeInfo& other) const {
            return llvmType == other.llvmType &&
                isUnsigned == other.isUnsigned &&
                isConst == other.isConst &&
                pointeeType == other.pointeeType &&
                pointerConst == other.pointerConst;
        }
        
        bool operator!=(const TypeInfo& other) const {
            return !(*this == other);
        }
    };

    struct TypedValue
    {
        Value* value;
        TypeInfo type;

        TypedValue() = default;
        TypedValue(Value* v, const TypeInfo& t) : value(v), type(t) {}
    };

    struct Variable
    {
        TypeInfo type;
        Value* storage;
        bool isConst;
        bool byPointer = false;

        Variable() = default;
        Variable(const TypeInfo& t, Value* s, bool c) : type(t), storage(s), isConst(c) {}
    };

    struct StructInfo
    {
        StructType* type;
        std::unordered_map<std::string, unsigned> fieldIndices;
        std::vector<unsigned> fieldOrder;
        std::unordered_map<std::string, TypeInfo> fieldTypes;
        std::unordered_map<std::string, ExprNode*> fieldDefaults;
        const ModuleScope* ns = nullptr;

        const StructDecl* decl = nullptr;
        const StructDecl* genericDecl = nullptr;
        std::vector<TypeInfo> genericArgs;

        bool isPack = false;
        TypeInfo packElem;
    };

    struct EnumVariant
    {
        std::vector<TypeInfo> fields;
        StructType* payload = nullptr;
    };

    struct EnumInfo
    {
        std::string name;
        std::string shortName;
        TypeInfo baseType;
        std::unordered_map<std::string, int> values;

        StructType* taggedType = nullptr;
        unsigned tagIndex = 1;
        unsigned payloadIndex = 0;
        std::vector<std::string> order;
        std::unordered_map<std::string, EnumVariant> variants;
        const EnumDecl* decl = nullptr;
        const EnumDecl* genericDecl = nullptr;
        std::vector<TypeInfo> genericArgs;
    };

    struct FunctionInfo
    {
        Function* function;
        std::vector<TypeInfo> paramTypes;
        std::vector<ExprNode*> defaultValues;
        TypeInfo returnType;
        bool isVarArg;
        bool isExtern = false;
        bool hasPack = false;
        TypeInfo packElem;
        std::string sourceName;
        std::shared_ptr<const cabi::FunctionAbi> abi;
        const ModuleScope* ns = nullptr;

        FunctionInfo() : function(nullptr), isVarArg(false) {}
        
        FunctionInfo(
            Function* fn,
            const std::vector<TypeInfo>& params,
            const TypeInfo& ret,
            bool varArg = false,
            std::vector<ExprNode*> defaults = {},
            std::string srcName = "",
            bool externFn = false
        )
            : function(fn), paramTypes(params), returnType(ret), isVarArg(varArg),
            isExtern(externFn), defaultValues(std::move(defaults)), sourceName(std::move(srcName)) {}
    };

    struct OverloadCandidate
    {
        FunctionInfo info;
        const ProcDecl* genericDecl = nullptr;
        std::vector<TypeInfo> typeArgs;
    };

    struct PendingInstance
    {
        const ProcDecl* decl;
        std::vector<TypeInfo> typeArgs;
        FunctionInfo info;
    };

    struct LoopContext
    {
        BasicBlock* continueTarget;
        BasicBlock* breakTarget;

        LoopContext() : continueTarget(nullptr), breakTarget(nullptr) {}
        LoopContext(BasicBlock* cont, BasicBlock* brk) 
            : continueTarget(cont), breakTarget(brk) {}
    };

public:
    CodeGenerator(
        LLVMContext& ctx,
        const ModuleAST& ast,
        const std::string& moduleName,
        std::map<std::string, std::unique_ptr<ModuleAST>>& moduleTable,
        const Triple& triple,
        const DataLayout& dataLayout
    )
        : m_context(ctx), m_builder(ctx)
    {
        m_module = std::make_unique<Module>(moduleName, ctx);
        m_module->setTargetTriple(triple);
        m_module->setDataLayout(dataLayout);
        m_ns = ast.scope.get();

        RegisterBuiltinTypes();
        IndexDecls(moduleName, moduleTable);
        IndexOwnConstants(ast);
        RegisterAliases(ast);
        RegisterEnums(ast);
        RegisterStructs(ast);
        DeclareUserFunctions(ast);
        DeclareGlobalVariables(ast);
        CheckStaticAsserts(ast);
        DefineUserFunctionBodies(ast);
        DefineGlobalInitializer();
        DefineGenericInstanceBodies();
    }

    std::unique_ptr<Module> GetModule() { return std::move(m_module); }

    std::set<std::string> UsedModules() const
    {
        std::set<std::string> used;
        for (const auto& [value, owners] : m_imports.owners)
            if (!value->use_empty())
                used.insert(owners.begin(), owners.end());
        return used;
    }

    const std::set<uint64_t>& ReflectedTypes() const { return m_reflect.defined; }

    static std::unique_ptr<Module> BuildTypeRegistry(
        LLVMContext& ctx,
        const std::set<uint64_t>& ids,
        const Triple& triple,
        const DataLayout& dataLayout
    )
    {
        auto module = std::make_unique<Module>("__floof_types", ctx);
        module->setTargetTriple(triple);
        module->setDataLayout(dataLayout);
        IRBuilder<> builder(ctx);

        auto* lookup = Function::Create(FunctionType::get(builder.getPtrTy(), {builder.getInt64Ty()}, false),
            GlobalValue::ExternalLinkage, "__floof.typeinfo", *module);
        auto* entry = BasicBlock::Create(ctx, "entry", lookup);
        auto* miss = BasicBlock::Create(ctx, "miss", lookup);
        builder.SetInsertPoint(miss);
        builder.CreateRet(ConstantPointerNull::get(builder.getPtrTy()));

        builder.SetInsertPoint(entry);
        SwitchInst* table = builder.CreateSwitch(lookup->getArg(0), miss, (unsigned)ids.size());
        for (uint64_t id : ids)
        {
            auto* info = new GlobalVariable(*module, builder.getInt8Ty(), true, GlobalValue::ExternalLinkage,
                nullptr, TypeInfoSymbol(id));
            auto* hit = BasicBlock::Create(ctx, "hit", lookup);
            builder.SetInsertPoint(hit);
            builder.CreateRet(info);
            table->addCase(builder.getInt64(id), hit);
        }
        return module;
    }

private:
    struct Scope
    {
        int32_t parent;
        uint32_t id;
    };

    enum class DeclKind { Struct, Enum, Alias, Global, Proc };

    struct ImportableDecl
    {
        const std::string* unit;
        const ASTNode* decl;
        DeclKind kind;
        const std::string* module;
        bool isPub;
    };

    void IndexDecls(const std::string& selfName, const std::map<std::string, std::unique_ptr<ModuleAST>>& moduleTable)
    {
        for (const auto& [name, module] : moduleTable)
        {
            if (name == selfName)
                continue;

            auto add = [&](const auto& decl, DeclKind kind) {
                m_imports.declIndex[QualifyName(decl->ns, decl->name)].push_back(
                    {&name, decl.get(), kind, &decl->ns->path, decl->is_pub});
            };
            for (const auto& decl : module->structs)
                add(decl, DeclKind::Struct);
            for (const auto& decl : module->enums)
                add(decl, DeclKind::Enum);
            for (const auto& decl : module->aliases)
                add(decl, DeclKind::Alias);
            for (const auto& decl : module->globals)
                add(decl, DeclKind::Global);
            for (const auto& decl : module->procs)
                add(decl, DeclKind::Proc);
        }
    }

    bool IsVisible(const std::string& module, bool isPub) const
    {
        if (!module.empty() && module == m_ns->path)
            return true;
        return isPub && (module.empty() || m_ns->Imports(module));
    }

    void ImportIndexed(const std::string& key, DeclKind kind)
    {
        auto it = m_imports.declIndex.find(key);
        if (it == m_imports.declIndex.end())
            return;
        for (const auto& entry : it->second)
            if (entry.kind == kind && IsVisible(*entry.module, entry.isPub))
                ImportDecl(entry);
    }

    void ImportDecl(const ImportableDecl& entry)
    {
        if (!m_imports.decls.insert(entry.decl).second)
            return;

        if (entry.isPub)
            m_imports.privateKeys.erase(KeyOf(entry));
        else if (!m_imports.keys.count(KeyOf(entry)))
            m_imports.privateKeys[KeyOf(entry)] = *entry.module;
        m_imports.keys.insert(KeyOf(entry));

        switch (entry.kind)
        {
            case DeclKind::Alias:
            {
                auto* decl = static_cast<const AliasDecl*>(entry.decl);
                RejectDuplicate(m_types.aliases, decl->ns, decl->name, entry);
                m_types.aliases[QualifyName(decl->ns, decl->name)] = const_cast<AliasDecl*>(decl);
                break;
            }
            case DeclKind::Enum:
            {
                auto* decl = static_cast<const EnumDecl*>(entry.decl);
                RejectDuplicate(m_types.enums, decl->ns, decl->name, entry);
                RejectDuplicate(m_generics.enums, decl->ns, decl->name, entry);
                if (!decl->generic_params.empty())
                    m_generics.enums[QualifyName(decl->ns, decl->name)] = decl;
                else
                    RegisterEnum(decl);
                break;
            }
            case DeclKind::Struct:
            {
                auto* decl = static_cast<const StructDecl*>(entry.decl);
                RejectDuplicate(m_types.structs, decl->ns, decl->name, entry);
                RejectDuplicate(m_generics.structs, decl->ns, decl->name, entry);
                if (!decl->generic_params.empty())
                    m_generics.structs[QualifyName(decl->ns, decl->name)] = decl;
                else if (m_types.deferStructBodies)
                    DeclareStruct(decl, QualifyName(decl->ns, decl->name));
                else
                    RegisterStruct(decl, QualifyName(decl->ns, decl->name));
                break;
            }
            case DeclKind::Global:
            {
                auto* decl = static_cast<const GlobalVarDecl*>(entry.decl);
                RejectDuplicate(m_globals.vars, decl->ns, decl->name, entry);
                m_imports.owners[ImportGlobal(decl)].insert(*entry.unit);
                break;
            }
            case DeclKind::Proc:
            {
                auto* proc = static_cast<const ProcDecl*>(entry.decl);
                if (proc->generic_params.empty())
                    m_imports.owners[DeclareFunction(proc, GlobalValue::ExternalLinkage).function].insert(*entry.unit);
                else
                    m_generics.procs[QualifyName(proc->ns, proc->name)].push_back(proc);
                break;
            }
        }
    }

    static std::string KeyOf(const ImportableDecl& entry)
    {
        switch (entry.kind)
        {
            case DeclKind::Alias:  { auto* d = static_cast<const AliasDecl*>(entry.decl);     return QualifyName(d->ns, d->name); }
            case DeclKind::Enum:   { auto* d = static_cast<const EnumDecl*>(entry.decl);      return QualifyName(d->ns, d->name); }
            case DeclKind::Struct: { auto* d = static_cast<const StructDecl*>(entry.decl);    return QualifyName(d->ns, d->name); }
            case DeclKind::Global: { auto* d = static_cast<const GlobalVarDecl*>(entry.decl); return QualifyName(d->ns, d->name); }
            case DeclKind::Proc:   { auto* d = static_cast<const ProcDecl*>(entry.decl);      return QualifyName(d->ns, d->name); }
        }
        return "";
    }

    template <typename Table>
    void RejectDuplicate(const Table& table, const ModuleScope* ns, const std::string& name, const ImportableDecl& entry)
    {
        std::string key = QualifyName(ns, name);
        if (table.count(key))
            Error("'" + key + "' is declared more than once (also in module '" + *entry.unit + "')", entry.decl->line);
    }

    GlobalValue* ImportGlobal(const GlobalVarDecl* decl)
    {
        ScopeGuard guard(*this, decl->ns);
        std::string name = QualifyName(decl->ns, decl->name);
        TypeInfo type = ResolveType(decl->type.get());
        auto* globalVar = new GlobalVariable(
            *m_module, type.llvmType, IsTopLevelConst(decl->type.get()),
            GlobalValue::ExternalLinkage, nullptr, name
        );
        if (const AttributeNode* align = FindAttribute(decl->attributes, "align"))
            globalVar->setAlignment(Align(AttributeResolver::AlignValue(*align)));
        if (FindAttribute(decl->attributes, "thread_local"))
            globalVar->setThreadLocal(true);
        if (IsTopLevelConst(decl->type.get()) && decl->init && !FindAttribute(decl->attributes, "thread_local"))
        {
            try
            {
                bool runtime = false;
                Constant* initializer = GlobalInitializer(decl, type, runtime);
                if (!runtime)
                {
                    globalVar->setInitializer(initializer);
                    globalVar->setLinkage(GlobalValue::AvailableExternallyLinkage);
                }
            }
            catch (const std::runtime_error&) {}
        }
        m_globals.vars[name] = {type, globalVar, IsTopLevelConst(decl->type.get())};
        return globalVar;
    }

    void IndexOwnConstants(const ModuleAST& ast)
    {
        for (const auto& decl : ast.globals)
            if (decl->type && IsTopLevelConst(decl->type.get()))
                m_globals.pendingConstants[QualifyName(decl->ns, decl->name)] = decl.get();
    }

    void DeclarePendingConstant(const std::string& key)
    {
        auto it = m_globals.pendingConstants.find(key);
        if (it == m_globals.pendingConstants.end())
            return;
        const GlobalVarDecl* decl = it->second;
        m_globals.pendingConstants.erase(it);
        m_globals.declaring.insert(key);
        DeclareGlobal(decl);
        m_globals.declaring.erase(key);
    }

    struct ScopeGuard
    {
        CodeGenerator& gen;
        const ModuleScope* saved;
        ScopeGuard(CodeGenerator& g, const ModuleScope* ns) : gen(g), saved(g.m_ns) { if (ns) gen.m_ns = ns; }
        ~ScopeGuard() { gen.m_ns = saved; }
    };

    DeclKind KindOfTable(const void* table) const
    {
        if (table == &m_types.structs || table == &m_generics.structs)
            return DeclKind::Struct;
        if (table == &m_types.enums || table == &m_generics.enums)
            return DeclKind::Enum;
        if (table == &m_types.aliases)
            return DeclKind::Alias;
        if (table == &m_globals.vars)
            return DeclKind::Global;
        return DeclKind::Proc;
    }

    template <typename Table>
    typename Table::mapped_type* FindSymbol(Table& table, const std::string& name, std::string* outKey = nullptr)
    {
        using Entry = typename Table::mapped_type;
        const DeclKind kind = KindOfTable(&table);

        auto probe = [&](const std::string& key) -> Entry* {
            ImportIndexed(key, kind);
            if (kind == DeclKind::Global)
                DeclarePendingConstant(key);
            auto it = table.find(key);
            if (it == table.end())
                return nullptr;
            if (auto priv = m_imports.privateKeys.find(key); priv != m_imports.privateKeys.end() && priv->second != m_ns->path)
                return nullptr;
            if (outKey)
                *outKey = key;
            return &it->second;
        };

        if (size_t dot = name.find('.'); dot != std::string::npos)
            if (auto alias = m_ns->aliases.find(name.substr(0, dot)); alias != m_ns->aliases.end())
                if (Entry* entry = probe(alias->second + name.substr(dot)))
                    return entry;

        if (!m_ns->path.empty())
            if (Entry* entry = probe(m_ns->path + "." + name))
                return entry;

        Entry* hit = nullptr;
        std::string hitKey;
        for (const auto& use : m_ns->usings)
        {
            std::string key = use + "." + name;
            Entry* entry = probe(key);
            if (entry && hit && entry != hit)
                Error("'" + name + "' is ambiguous between '" + hitKey + "' and '" + key + "'");
            if (entry)
            {
                hit = entry;
                hitKey = key;
            }
        }
        if (hit)
        {
            if (outKey)
                *outKey = hitKey;
            return hit;
        }

        return probe(name);
    }

    std::string LookupHint(const std::string& name) const
    {
        size_t dot = name.rfind('.');
        std::string prefix = dot == std::string::npos ? name : name.substr(0, dot);
        std::string member = dot == std::string::npos ? "" : name.substr(dot + 1);
        auto alias = m_ns->aliases.find(prefix);
        const std::string module = alias != m_ns->aliases.end() ? alias->second : prefix;

        const bool imported = m_ns->Imports(module);
        for (const auto& [key, entries] : m_imports.declIndex)
            for (const auto& entry : entries)
            {
                if (*entry.module != module)
                    continue;
                if (!imported)
                    return " (add 'using " + module + ";' at the top of the file)";
                if (!member.empty() && key == module + "." + member && !entry.isPub)
                    return " ('" + member + "' is not pub in module '" + module + "')";
            }

        if (dot == std::string::npos)
            for (const auto& [use, target] : m_ns->aliases)
                if (auto it = m_imports.declIndex.find(target + "." + name); it != m_imports.declIndex.end())
                    for (const auto& entry : it->second)
                        if (entry.isPub)
                            return " (did you mean '" + use + "." + name + "'? Write 'using " + target +
                                   " as *;' to use it without the prefix)";
        return "";
    }

    template <typename Table>
    bool HasSymbol(Table& table, const std::string& name) { return FindSymbol(table, name) != nullptr; }

    void DeclareUserFunctions(const ModuleAST& ast)
    {
        for (const auto& proc : ast.procs)
        {
            if (!proc->generic_params.empty())
            {
                m_generics.procs[QualifyName(proc->ns, proc->name)].push_back(proc.get());
                continue;
            }

            auto linkage = (proc->is_pub || proc->is_extern || !proc->ns->path.empty())
                ? Function::ExternalLinkage
                : Function::InternalLinkage;
            m_functions.byDecl[proc.get()] = DeclareFunction(proc.get(), linkage);
        }
    }

    void DefineUserFunctionBodies(const ModuleAST& ast)
    {
        for (const auto& proc : ast.procs)
        {
            if (!proc->is_extern && proc->generic_params.empty())
            {
                auto it = m_functions.byDecl.find(proc.get());
                if (it == m_functions.byDecl.end())
                    Error("Function not declared: " + proc->name, proc->line);
                
                DefineFunctionBody(proc.get(), it->second);
            }
        }
    }

    void RegisterEnums(const ModuleAST& ast)
    {
        for (const auto& decl : ast.enums)
            if (!decl->generic_params.empty())
                m_generics.enums[QualifyName(decl->ns, decl->name)] = decl.get();
        for (const auto& decl : ast.enums)
            if (decl->generic_params.empty())
                RegisterEnum(decl.get());
    }

    void RegisterStructs(const ModuleAST& ast)
    {
        for (const auto& decl : ast.structs)
            if (!decl->generic_params.empty())
                m_generics.structs[QualifyName(decl->ns, decl->name)] = decl.get();

        for (const auto& decl : ast.structs)
            if (decl->generic_params.empty())
                DeclareStruct(decl.get(), QualifyName(decl->ns, decl->name));
        DefinePendingStructs();

        m_types.structsRegistered = true;
        while (!m_types.pendingEnumBodies.empty())
            DefinePendingEnum(m_types.pendingEnumBodies.begin()->first);
    }

    void RegisterAliases(const ModuleAST& ast)
    {
        for (const auto& decl : ast.aliases)
            m_types.aliases[QualifyName(decl->ns, decl->name)] = decl.get();
    }

    void RegisterEnum(const EnumDecl* decl, const std::string& instanceName = "")
    {
        ScopeGuard guard(*this, decl->ns);
        EnumInfo info;
        info.name = instanceName.empty() ? QualifyName(decl->ns, decl->name) : instanceName;
        info.shortName = decl->name;
        info.decl = decl;

        TypeInfo baseType = decl->base_type
            ? ResolveType(decl->base_type.get())
            : TypeInfo(m_builder.getInt32Ty(), false);
        info.baseType = baseType;

        int64_t next_value = 0;
        for (const auto& val : decl->values)
        {
            int64_t resolved;
            if (val.expr)
            {
                TypedValue result = EvaluateConstantExpr(val.expr.get());
                auto* constInt = llvm::dyn_cast<llvm::ConstantInt>(result.value);
                if (!constInt)
                    Error("Enum value '" + val.name + "' must be a constant integer expression", val.expr->line);
                resolved = (int64_t)constInt->getSExtValue();
                next_value = resolved + 1;
            }
            else
                resolved = next_value++;

            info.values[val.name] = resolved;
            info.order.push_back(val.name);
        }

        if (decl->IsTagged())
        {
            info.taggedType = StructType::create(m_context, info.name);
            m_types.taggedEnums[info.taggedType] = info.name;
            m_types.pendingEnumBodies[info.name] = decl;
        }

        std::string name = info.name;
        m_types.enums[name] = std::move(info);
        if (m_types.structsRegistered || !instanceName.empty())
            DefinePendingEnum(name);
    }

    void DefinePendingEnum(std::string name)
    {
        auto it = m_types.pendingEnumBodies.find(name);
        if (it == m_types.pendingEnumBodies.end())
            return;
        const EnumDecl* decl = it->second;
        m_types.pendingEnumBodies.erase(it);
        DefineEnumBody(decl, name);
    }

    void DefineEnumBody(const EnumDecl* decl, const std::string& name)
    {
        ScopeGuard guard(*this, decl->ns);
        EnumInfo& info = m_types.enums[name];
        const DataLayout& dl = m_module->getDataLayout();

        uint64_t size = 0;
        uint64_t align = 1;
        for (const auto& val : decl->values)
        {
            EnumVariant variant;
            std::vector<Type*> types;
            for (const auto& typeNode : val.payload)
            {
                TypeInfo field = ResolveType(typeNode.get());
                if (field.llvmType->isVoidTy())
                    Error("Enum value '" + decl->name + "." + val.name + "' cannot hold void", decl->line);
                EnsureStructBody(field.llvmType, decl->name, decl->line);
                variant.fields.push_back(field);
                types.push_back(field.llvmType);
            }
            variant.payload = StructType::get(m_context, types);
            size = std::max<uint64_t>(size, dl.getTypeAllocSize(variant.payload));
            align = std::max<uint64_t>(align, dl.getABITypeAlign(variant.payload).value());
            info.variants[val.name] = std::move(variant);
        }

        const uint64_t unit = std::min<uint64_t>(align, 8);
        std::vector<Type*> members;
        if (align > unit)
            members.push_back(ArrayType::get(FixedVectorType::get(m_builder.getInt8Ty(), (unsigned)align), 0));
        info.payloadIndex = (unsigned)members.size();
        members.push_back(ArrayType::get(m_builder.getIntNTy((unsigned)unit * 8), alignTo(size, unit) / unit));
        info.tagIndex = (unsigned)members.size();
        members.push_back(info.baseType.llvmType);
        info.taggedType->setBody(members);
    }

    void DeclareStruct(const StructDecl* decl, const std::string& name)
    {
        StructInfo& info = m_types.structs[name];
        info.type = StructType::create(m_context, name);
        info.ns = decl->ns;
        m_types.pendingStructBodies[name] = decl;
    }

    void DefinePendingStruct(std::string name)
    {
        auto it = m_types.pendingStructBodies.find(name);
        if (it == m_types.pendingStructBodies.end())
            return;
        const StructDecl* decl = it->second;
        m_types.pendingStructBodies.erase(it);
        DefineStructBody(decl, name);
    }

    void DefinePendingStructs(void)
    {
        while (!m_types.pendingStructBodies.empty())
            DefinePendingStruct(m_types.pendingStructBodies.begin()->first);
    }

    void RegisterStruct(const StructDecl* decl, const std::string& name)
    {
        DeclareStruct(decl, name);
        DefinePendingStruct(name);
    }

    void EnsureStructBody(Type* type, const std::string& owner, uint32_t line)
    {
        while (type->isArrayTy())
            type = type->getArrayElementType();
        auto* st = dyn_cast<StructType>(type);
        if (!st || !st->isOpaque())
            return;
        std::string dep = StructNameFor(st);
        const bool isEnum = m_types.taggedEnums.count(st) != 0;
        if (!(isEnum ? m_types.pendingEnumBodies.count(dep) : m_types.pendingStructBodies.count(dep)))
            Error("'" + owner + "' contains '" + dep + "' by value, which contains '"
                + owner + "' again; use a pointer", line);
        if (isEnum)
            DefinePendingEnum(dep);
        else
            DefinePendingStruct(dep);
    }

    void DefineStructBody(const StructDecl* decl, const std::string& name)
    {
        ScopeGuard guard(*this, decl->ns);
        StructType* structType = m_types.structs[name].type;

        StructInfo info;
        info.type = structType;
        info.ns = decl->ns;

        const DataLayout& dl = m_module->getDataLayout();
        std::vector<Type*> memberTypes;
        uint64_t offset = 0;
        uint64_t maxAlign = 1;
        bool explicitAlign = false;
        const bool packed = HasAttribute(decl->attributes, "packed");

        for (const auto& field : decl->fields)
        {
            TypeInfo fieldType = ResolveType(field->type.get());
            EnsureStructBody(fieldType.llvmType, decl->name, decl->line);
            uint64_t natural = packed ? 1 : dl.getABITypeAlign(fieldType.llvmType).value();
            uint64_t wanted = natural;

            if (const AttributeNode* align = FindAttribute(field->attributes, "align"))
            {
                if (packed)
                    Error("'@align' cannot be used on fields of '@packed' struct '" + decl->name + "'", align->line);
                wanted = std::max(natural, AttributeResolver::AlignValue(*align));
                explicitAlign = true;
            }

            uint64_t target = alignTo(offset, wanted);
            if (target != alignTo(offset, natural))
                memberTypes.push_back(ArrayType::get(FixedVectorType::get(m_builder.getInt8Ty(), 1), target - offset));
            offset = target + dl.getTypeAllocSize(fieldType.llvmType);
            maxAlign = std::max(maxAlign, wanted);

            info.fieldIndices[field->name] = (unsigned)memberTypes.size();
            info.fieldOrder.push_back((unsigned)memberTypes.size());
            info.fieldTypes[field->name] = fieldType;
            info.fieldDefaults[field->name] = field->default_value.get();
            memberTypes.push_back(fieldType.llvmType);
        }

        if (const AttributeNode* align = FindAttribute(decl->attributes, "align"))
        {
            if (packed)
                Error("'@align' cannot be combined with '@packed' on struct '" + decl->name + "'", decl->line);
            maxAlign = std::max(maxAlign, AttributeResolver::AlignValue(*align));
            explicitAlign = true;
        }

        if (explicitAlign && maxAlign > 1)
            memberTypes.push_back(ArrayType::get(FixedVectorType::get(m_builder.getInt8Ty(), (unsigned)maxAlign), 0));

        structType->setBody(memberTypes, packed);

        StructInfo& stored = m_types.structs[name];
        stored.fieldIndices = std::move(info.fieldIndices);
        stored.fieldOrder = std::move(info.fieldOrder);
        stored.fieldTypes = std::move(info.fieldTypes);
        stored.fieldDefaults = std::move(info.fieldDefaults);
        stored.decl = decl;
    }

    unsigned ResolveFieldIndex(const StructInfo& info, const FieldInit& fi, unsigned positionalIndex, uint32_t line)
    {
        if (!fi.name.empty())
        {
            auto it = info.fieldIndices.find(fi.name);
            if (it == info.fieldIndices.end())
                Error("Unknown field name '" + fi.name + "' in struct initializer", line);
            return it->second;
        }
        if (info.fieldOrder.empty())
            return positionalIndex;
        if (positionalIndex >= info.fieldOrder.size())
            Error("Too many fields in struct initializer", line);
        return info.fieldOrder[positionalIndex];
    }
    
    void DeclareGlobalVariables(const ModuleAST& ast)
    {
        for (const auto& decl : ast.globals)
        {
            const std::string name = QualifyName(decl->ns, decl->name);
            if (m_globals.vars.count(name))
                continue;
            if (m_globals.pendingConstants.count(name))
                DeclarePendingConstant(name);
            else
                DeclareGlobal(decl.get());
        }
    }

    void DeclareGlobal(const GlobalVarDecl* decl)
    {
        {
            ScopeGuard guard(*this, decl->ns);
            const std::string name = QualifyName(decl->ns, decl->name);
            TypeInfo type;
            Constant* initializer = nullptr;
            bool runtimeInit = false;
            
            if (decl->type && HasInferredDimension(decl->type.get()))
            {
                auto* arrInit = AsArrayLiteral(decl->init.get(), nullptr);
                if (!arrInit)
                    Error("Array size can only be inferred from an array literal initializer", decl->line);

                type = ResolveTypeWithInferredSize(decl->type.get(), arrInit->fields.size());
                initializer = GlobalInitializer(decl, type, runtimeInit);
            }
            else if (decl->type)
            {
                type = ResolveType(decl->type.get());
                if (decl->init)
                    initializer = GlobalInitializer(decl, type, runtimeInit);
                else if (type.llvmType->isStructTy() && FindStructInfo(type.llvmType))
                {
                    StructInit emptyInit;
                    emptyInit.type_name = StructNameFor(type.llvmType);
                    emptyInit.line = decl->line;
                    TypedValue initValue = EvaluateConstantExpr(&emptyInit, &type);
                    initializer = cast<Constant>(initValue.value);
                }
                else
                    initializer = Constant::getNullValue(type.llvmType);
            }
            else
                Error("Global variable '" + decl->name + "' must have a type", decl->line);
            
            auto linkage = (decl->is_pub || !decl->ns->path.empty()) ? GlobalValue::ExternalLinkage : GlobalValue::InternalLinkage;
            auto* globalVar = new GlobalVariable(
                *m_module, type.llvmType, IsTopLevelConst(decl->type.get()), 
                linkage, initializer, name
            );
            if (const AttributeNode* align = FindAttribute(decl->attributes, "align"))
                globalVar->setAlignment(Align(AttributeResolver::AlignValue(*align)));
            if (FindAttribute(decl->attributes, "thread_local"))
            {
                if (runtimeInit)
                    Error("A '@thread_local' global must have a constant initializer", decl->line);
                globalVar->setThreadLocal(true);
            }
            m_globals.vars[name] = {type, globalVar, IsTopLevelConst(decl->type.get())};
            if (runtimeInit)
            {
                globalVar->setConstant(false);
                m_globals.runtimeInits.push_back({decl, globalVar, type});
            }
        }
    }

    static bool DottedName(ExprNode* node, std::string& out)
    {
        if (auto* id = dynamic_cast<Identifier*>(node))
        {
            if (!id->generic_args.empty())
                return false;
            out = id->name;
            return true;
        }
        if (auto* member = dynamic_cast<MemberAccess*>(node))
        {
            if (!member->generic_args.empty() || !DottedName(member->object.get(), out))
                return false;
            out += "." + member->member;
            return true;
        }
        return false;
    }

    TypedValue EvaluateConstantExpr(ExprNode* node, const TypeInfo* expectedType = nullptr)
    {
        if (auto* id = dynamic_cast<Identifier*>(node))
        {
            if (!id->generic_args.empty())
                return MakeFunctionValue(InstantiateGenericFunctionValue(id, expectedType), expectedType, id->line);

            if (const FunctionInfo* chosen = PickFunctionValueOverload(id->name, expectedType, id->line))
                return MakeFunctionValue(*chosen, expectedType, id->line);

            if (Variable* global = FindSymbol(m_globals.vars, id->name))
            {
                GlobalVariable* globalVar = cast<GlobalVariable>(global->storage);
                for (const auto& pending : m_globals.runtimeInits)
                    if (pending.global == globalVar)
                    {
                        if (m_globals.allowRuntimeInit)
                            throw NeedsRuntimeInit{};
                        Error("'" + id->name + "' is set when the program starts, so it is not a constant", id->line);
                    }
                if (globalVar->hasInitializer())
                    return TypedValue(globalVar->getInitializer(), global->type);
                else
                    return TypedValue(globalVar, global->type);
            }

            if (auto typeId = TryTypeNameAsValue(id))
                return *typeId;
            
            for (const auto& key : m_globals.declaring)
                if (key == id->name || (key.size() > id->name.size() && key.compare(key.size() - id->name.size() - 1, std::string::npos, "." + id->name) == 0))
                    Error("'" + id->name + "' depends on its own value", id->line);
            Error("Cannot use variable in constant expression: " + id->name, id->line);
        }

        if (auto* infoExpr = dynamic_cast<TypeinfoExpr*>(node))
        {
            std::optional<TypeInfo> type = StaticTypeinfoOperand(infoExpr, true);
            if (!type)
                Error("typeinfo in a constant expression must name a type", infoExpr->line);
            return TypedValue(TypeInfoGlobal(*type), TypeInfoPointerType());
        }

        if (auto* typeofExpr = dynamic_cast<TypeofExpr*>(node))
        {
            if (!TypeofNamesType(typeofExpr))
                Error("typeof in a constant expression must name a type", typeofExpr->line);
            return TypeIdValue(ResolveType(typeofExpr->type.get()));
        }
    
        if (auto* num = dynamic_cast<NumberLiteral*>(node))
        {
            TypedValue result = EvaluateNumberLiteral(num);
            if (expectedType && result.type != *expectedType)
            {
                Constant* constValue = llvm::cast<Constant>(result.value);
                return TypedValue(ConstantCast(constValue, result.type, *expectedType, node->line), *expectedType);
            }
            return result;
        }
        
        if (auto* str = dynamic_cast<::StringLiteral*>(node))
        {
            auto* strGlobal = m_builder.CreateGlobalString(str->value, ".str", 0, m_module.get());
            std::vector<Constant*> indices = {
                m_builder.getInt64(0),
                m_builder.getInt64(0)
            };
            auto* strPtr = ConstantExpr::getInBoundsGetElementPtr(
                strGlobal->getValueType(),
                strGlobal,
                indices
            );
            return TypedValue(strPtr, TypeInfo(llvm::PointerType::getUnqual(m_builder.getContext()), false, true, m_builder.getInt8Ty()));
        }

        if (auto* ch = dynamic_cast<CharLiteral*>(node))
        {
            if (ch->value.empty())
                Error("Empty character literal", ch->line);
            
            uint8_t charValue = static_cast<uint8_t>(ch->value[0]);
            auto* val = m_builder.getInt8(charValue);
            return TypedValue(val, TypeInfo(m_builder.getInt8Ty(), false));
        }

        if (auto* boolLit = dynamic_cast<BoolLiteral*>(node))
        {
            auto* val = m_builder.getInt1(boolLit->value);
            TypedValue result(val, TypeInfo(m_builder.getInt1Ty(), false));
            if (expectedType && result.type != *expectedType)
                return TypedValue(ConstantCast(llvm::cast<Constant>(val), result.type, *expectedType, node->line), *expectedType);
            return result;
        }

        if (dynamic_cast<NullLiteral*>(node))
        {
            TypedValue result = NullValue();
            if (expectedType && expectedType->llvmType->isPointerTy())
                return TypedValue(result.value, *expectedType);
            return result;
        }
        
        if (auto* cast = dynamic_cast<CastExpr*>(node))
        {
            TypedValue operand = EvaluateConstantExpr(cast->operand.get());
            TypeInfo targetType = ResolveType(cast->target_type.get());
            
            Constant* constOperand = llvm::cast<Constant>(operand.value);
            if (targetType.functionInfo && !operand.type.functionInfo && targetType.llvmType->isPointerTy())
            {
                if (operand.type.llvmType->isPointerTy())
                    return TypedValue(constOperand, targetType);
                if (operand.type.llvmType->isIntegerTy() && !operand.type.llvmType->isIntegerTy(1))
                    return TypedValue(ConstantExpr::getIntToPtr(constOperand, targetType.llvmType), targetType);
            }
            Constant* result = ConstantCast(constOperand, operand.type, targetType, cast->line);
            
            return TypedValue(result, targetType);
        }

        if (auto* ternary = dynamic_cast<TernaryExpr*>(node))
        {
            TypedValue cond = EvaluateConstantExpr(ternary->condition.get());
            TypedValue thenVal = EvaluateConstantExpr(ternary->then_expr.get());
            TypedValue elseVal = EvaluateConstantExpr(ternary->else_expr.get());
            if (elseVal.type != thenVal.type)
                elseVal = TypedValue(ConstantCast(llvm::cast<Constant>(elseVal.value), elseVal.type, thenVal.type, ternary->else_expr->line), thenVal.type);
            auto* result = llvm::ConstantFoldSelectInstruction(
                llvm::cast<Constant>(cond.value),
                llvm::cast<Constant>(thenVal.value),
                llvm::cast<Constant>(elseVal.value));
            if (!result)
                Error("Could not constant-fold ternary expression", ternary->line);
            return TypedValue(result, thenVal.type);
        }

        if (auto* unary = dynamic_cast<UnaryExpr*>(node))
        {
            if (unary->op == '-')
            {
                TypedValue operand = EvaluateConstantExpr(unary->operand.get());
                Constant* constOperand = llvm::cast<Constant>(operand.value);
                
                Constant* result = operand.type.llvmType->isFloatingPointTy()
                    ? llvm::ConstantFoldUnaryInstruction(llvm::Instruction::FNeg, constOperand)
                    : llvm::ConstantFoldBinaryInstruction(llvm::Instruction::Sub,
                          llvm::Constant::getNullValue(constOperand->getType()), constOperand);
                
                TypedValue negated(result, operand.type);
                
                if (expectedType && negated.type != *expectedType)
                {
                    result = ConstantCast(result, operand.type, *expectedType, unary->line);
                    return TypedValue(result, *expectedType);
                }
                
                return negated;
            }
            if (unary->op == '!')
            {
                TypedValue operand = EvaluateConstantExpr(unary->operand.get());
                bool value = llvm::cast<Constant>(operand.value)->isNullValue();
                return TypedValue(m_builder.getInt1(value), TypeInfo(m_builder.getInt1Ty(), false));
            }
            if (unary->op == '&')
            {
                auto* id = dynamic_cast<Identifier*>(unary->operand.get());
                Variable* global = id && id->generic_args.empty() ? FindSymbol(m_globals.vars, id->name) : nullptr;
                if (global && isa<GlobalVariable>(global->storage))
                    return TypedValue(global->storage, AddressOfType(global->type));
                if (m_globals.allowRuntimeInit)
                    throw NeedsRuntimeInit{};
                Error("Only the address of a global variable is a constant", unary->line);
            }
            if (unary->op == '~')
            {
                TypedValue operand = EvaluateConstantExpr(unary->operand.get(), expectedType);
                if (!operand.type.llvmType->isIntegerTy() || operand.type.llvmType->isIntegerTy(1))
                    Error("'~' needs an integer", unary->line);
                Constant* constOperand = llvm::cast<Constant>(operand.value);
                Constant* result = llvm::ConstantFoldBinaryInstruction(llvm::Instruction::Xor,
                    constOperand, llvm::Constant::getAllOnesValue(constOperand->getType()));
                if (expectedType && operand.type != *expectedType)
                {
                    result = ConstantCast(result, operand.type, *expectedType, unary->line);
                    return TypedValue(result, *expectedType);
                }
                return TypedValue(result, operand.type);
            }
            Error("Unsupported unary operator in constant expression", unary->line);
        }
        
        if (auto* arrInit = AsArrayLiteral(node, expectedType))
        {
            TypeInfo elemType;
            size_t arraySize;
            
            if (expectedType && expectedType->llvmType->isArrayTy())
            {
                auto* arrayType = cast<ArrayType>(expectedType->llvmType);
                elemType = TypeInfo(arrayType->getElementType(), expectedType->isUnsigned);
                arraySize = arrayType->getNumElements();
            }
            else
            {
                if (arrInit->fields.empty())
                    Error("Cannot infer array type from empty initializer", arrInit->line);
                
                elemType = EvaluateConstantExpr(arrInit->fields[0].value.get()).type;
                
                for (size_t i = 1; i < arrInit->fields.size(); i++)
                    elemType = PromoteToCommonType(elemType, EvaluateConstantExpr(arrInit->fields[i].value.get()).type);
                
                arraySize = arrInit->fields.size();
            }
            
            auto* arrayType = ArrayType::get(elemType.llvmType, arraySize);
            std::vector<Constant*> elements;
            for (size_t i = 0; i < arraySize; i++)
            {
                if (i < arrInit->fields.size())
                {
                    auto constVal = EvaluateConstantExpr(arrInit->fields[i].value.get(), &elemType);
                    elements.push_back(llvm::cast<Constant>(constVal.value));
                }
                else
                {
                    elements.push_back(Constant::getNullValue(elemType.llvmType));
                }
            }
            
            return TypedValue(ConstantArray::get(arrayType, elements), TypeInfo(arrayType, elemType.isUnsigned));
        }
        
        if (auto* structInit = dynamic_cast<StructInit*>(node))
        {
            auto inferred = InferStructInitType(structInit, expectedType);
            std::string structName = ResolveStructInitName(structInit);
            auto it = m_types.structs.find(structName);
            if (it == m_types.structs.end())
                Error("Unknown struct: " + structName, structInit->line);

            const StructInfo& info = it->second;
            std::vector<Constant*> fieldValues(info.type->getNumElements(), nullptr);

            for (unsigned i = 0; i < structInit->fields.size(); i++)
            {
                const FieldInit& fi = structInit->fields[i];
                unsigned fieldIdx = ResolveFieldIndex(info, fi, i, structInit->line);
                if (fieldIdx >= fieldValues.size())
                    Error("Field index out of range in struct initializer", structInit->line);
                const TypeInfo* fieldType = FindFieldTypeAtIndex(info, fieldIdx);
                auto constVal = EvaluateConstantExpr(fi.value.get(), fieldType);
                fieldValues[fieldIdx] = llvm::cast<Constant>(constVal.value);
            }

            for (const auto& [name, idx] : info.fieldIndices)
            {
                if (fieldValues[idx])
                    continue;

                const TypeInfo* ft = FindFieldTypeAtIndex(info, idx);

                ExprNode* defaultExpr = nullptr;
                auto defIt = info.fieldDefaults.find(name);
                if (defIt != info.fieldDefaults.end())
                    defaultExpr = defIt->second;

                if (defaultExpr)
                {
                    ScopeGuard guard(*this, info.ns);
                    TypedValue defVal = EvaluateConstantExpr(defaultExpr, ft);
                    fieldValues[idx] = llvm::cast<Constant>(defVal.value);
                }
                else
                    fieldValues[idx] = Constant::getNullValue(ft->llvmType);
            }

            for (unsigned i = 0; i < fieldValues.size(); i++)
                if (!fieldValues[i])
                    fieldValues[i] = Constant::getNullValue(info.type->getElementType(i));
            return TypedValue(ConstantStruct::get(info.type, fieldValues), TypeInfo(info.type, false));
        }

        if (auto* member = dynamic_cast<MemberAccess*>(node))
        {
            if (auto enumValue = TryEnumValue(member, expectedType))
                return *enumValue;
            std::string dotted;
            if (member->generic_args.empty() && DottedName(member, dotted) && FindSymbol(m_globals.vars, dotted))
            {
                Identifier qualified;
                qualified.name = dotted;
                qualified.line = member->line;
                return EvaluateConstantExpr(&qualified, expectedType);
            }
            Error("Expected constant expression", member->line);
        }

        if (auto* sizeofExpr = dynamic_cast<SizeofExpr*>(node))
            return SizeofValue(sizeofExpr);

        if (auto* binary = dynamic_cast<BinaryExpr*>(node))
        {
            TypedValue lhs = EvaluateConstantExpr(binary->left.get());
            TypedValue rhs = EvaluateConstantExpr(binary->right.get());
            
            auto* lhsConst = llvm::cast<Constant>(lhs.value);
            auto* rhsConst = llvm::cast<Constant>(rhs.value);
            
            TypeInfo commonType = PromoteToCommonType(lhs.type, rhs.type);
            lhsConst = ConstantCast(lhsConst, lhs.type, commonType, binary->line);
            rhsConst = ConstantCast(rhsConst, rhs.type, commonType, binary->line);
            
            const bool isFloat = commonType.llvmType->isFloatingPointTy();
            const bool isSigned = !commonType.isUnsigned;
            auto fold = [&](llvm::Instruction::BinaryOps op) {
                return llvm::ConstantFoldBinaryInstruction(op, lhsConst, rhsConst);
            };
            auto compare = [&](CmpInst::Predicate fp, CmpInst::Predicate si, CmpInst::Predicate ui) {
                Constant* c = llvm::ConstantFoldCompareInstruction(isFloat ? fp : (isSigned ? si : ui), lhsConst, rhsConst);
                if (!c)
                    Error("Could not fold comparison in constant expression", binary->line);
                return TypedValue(c, TypeInfo(m_builder.getInt1Ty(), false));
            };
            if (!isFloat && (binary->op == '/' || binary->op == '%') && rhsConst->isNullValue())
                Error("Division by zero in constant expression", binary->line);

            Constant* result = nullptr;
            switch (binary->op)
            {
                case '+': result = fold(isFloat ? Instruction::FAdd : Instruction::Add); break;
                case '-': result = fold(isFloat ? Instruction::FSub : Instruction::Sub); break;
                case '*': result = fold(isFloat ? Instruction::FMul : Instruction::Mul); break;
                case '/': result = fold(isFloat ? Instruction::FDiv : (isSigned ? Instruction::SDiv : Instruction::UDiv)); break;
                case '%': result = fold(isFloat ? Instruction::FRem : (isSigned ? Instruction::SRem : Instruction::URem)); break;
                case '|': result = fold(Instruction::Or); break;
                case '&': result = fold(Instruction::And); break;
                case '^': result = fold(Instruction::Xor); break;
                case TokenType_LeftShift:  result = fold(Instruction::Shl); break;
                case TokenType_RightShift: result = fold(isSigned ? Instruction::AShr : Instruction::LShr); break;
                case TokenType_EqualEqual:   return compare(CmpInst::FCMP_OEQ, CmpInst::ICMP_EQ, CmpInst::ICMP_EQ);
                case TokenType_NotEqual:     return compare(CmpInst::FCMP_UNE, CmpInst::ICMP_NE, CmpInst::ICMP_NE);
                case '<':                    return compare(CmpInst::FCMP_OLT, CmpInst::ICMP_SLT, CmpInst::ICMP_ULT);
                case TokenType_LessEqual:    return compare(CmpInst::FCMP_OLE, CmpInst::ICMP_SLE, CmpInst::ICMP_ULE);
                case '>':                    return compare(CmpInst::FCMP_OGT, CmpInst::ICMP_SGT, CmpInst::ICMP_UGT);
                case TokenType_GreaterEqual: return compare(CmpInst::FCMP_OGE, CmpInst::ICMP_SGE, CmpInst::ICMP_UGE);
                case TokenType_AndAnd:
                case TokenType_OrOr:
                {
                    bool l = !lhsConst->isNullValue(), r = !rhsConst->isNullValue();
                    bool v = binary->op == TokenType_AndAnd ? (l && r) : (l || r);
                    return TypedValue(m_builder.getInt1(v), TypeInfo(m_builder.getInt1Ty(), false));
                }
                default: Error("Unsupported binary operator in constant expression", binary->line);
            }
            if (!result)
                Error("Could not fold constant expression", binary->line);
            if (expectedType && *expectedType != commonType &&
                (expectedType->llvmType->isIntegerTy() || expectedType->llvmType->isFloatingPointTy()))
                return TypedValue(ConstantCast(result, commonType, *expectedType, binary->line), *expectedType);
            return TypedValue(result, commonType);
        }
        
        if (auto* call = dynamic_cast<CallExpr*>(node))
        {
            auto* access = dynamic_cast<MemberAccess*>(call->callee.get());
            if (access && NamesEnum(access))
            {
                if (m_globals.allowRuntimeInit)
                    throw NeedsRuntimeInit{};
                Error("'" + EnumValueName(access) + "(...)' is not a constant here", call->line);
            }
        }

        Error("Invalid constant expression for global variable", node->line);
    }

    void CheckStaticAssert(StaticAssertStmt* check)
    {
        ScopeGuard guard(*this, check->ns);
        TypedValue value = EvaluateConstantExpr(check->condition.get());
        auto* result = llvm::dyn_cast<ConstantInt>(value.value);
        if (!result)
            Error("static_assert needs a constant condition", check->line);
        if (result->isZero())
            Error(check->message.empty() ? "static_assert failed" : "static_assert failed: " + check->message, check->line);
    }

    void CheckStaticAsserts(const ModuleAST& ast)
    {
        for (const auto& check : ast.static_asserts)
            CheckStaticAssert(check.get());
    }

    // Thrown while folding a global's initializer that can only be computed at run time.
    struct NeedsRuntimeInit {};

    struct RuntimeGlobalInit
    {
        const GlobalVarDecl* decl;
        GlobalVariable* global;
        TypeInfo type;
    };

    // Fold a global's initializer, or zero it and queue it for the startup initializer when it can't be folded.
    Constant* GlobalInitializer(const GlobalVarDecl* decl, const TypeInfo& type, bool& runtime)
    {
        const bool saved = m_globals.allowRuntimeInit;
        m_globals.allowRuntimeInit = true;
        try
        {
            TypedValue value = EvaluateConstantExpr(decl->init.get(), &type);
            m_globals.allowRuntimeInit = saved;
            Constant* result = cast<Constant>(value.value);
            if (value.type.llvmType != type.llvmType)
                result = ConstantCast(result, value.type, type, decl->line);
            return result;
        }
        catch (const NeedsRuntimeInit&)
        {
            m_globals.allowRuntimeInit = saved;
            runtime = true;
            return Constant::getNullValue(type.llvmType);
        }
        catch (...)
        {
            m_globals.allowRuntimeInit = saved;
            throw;
        }
    }

    // Globals whose values need code (like enum values that hold data) are set by a function that runs before main.
    void DefineGlobalInitializer(void)
    {
        if (m_globals.runtimeInits.empty())
            return;

        auto* fnType = FunctionType::get(m_builder.getVoidTy(), false);
        auto* fn = Function::Create(fnType, GlobalValue::InternalLinkage, "floof.global_init." + m_module->getName().str(), m_module.get());
        m_fn = {};
        m_fn.scopes.push_back(Scope{ -1, 0 });
        m_builder.SetInsertPoint(BasicBlock::Create(m_context, "entry", fn));

        for (const RuntimeGlobalInit& init : m_globals.runtimeInits)
        {
            ScopeGuard guard(*this, init.decl->ns);
            TypedValue value = EvaluateRValue(init.decl->init.get(), &init.type);
            if (value.type != init.type)
                value = CastValue(value, init.type, init.decl->line);
            m_builder.CreateStore(value.value, init.global);
        }
        m_builder.CreateRetVoid();
        appendToGlobalCtors(*m_module, fn, 0);
        DefineGenericInstanceBodies();
    }

    static Constant* FoldCast(Instruction::CastOps op, Constant* value, Type* type)
    {
        if (Constant* folded = llvm::ConstantFoldCastInstruction(op, value, type))
            return folded;
        return ConstantExpr::getCast(op, value, type);
    }

    Constant* ConstantCast(Constant* value, const TypeInfo& fromType, const TypeInfo& toType, uint32_t line = 0)
    {
        if (fromType == toType)
            return value;
        
        Type* fromLLVMType = fromType.llvmType;
        Type* toLLVMType = toType.llvmType;

        if ((toType.functionInfo && !fromType.functionInfo))
            Error("Cannot assign non-function pointer to function pointer", line);
        
        if (fromLLVMType->isPointerTy() && toLLVMType->isPointerTy())
        {
            if (fromType.pointeeType == toType.pointeeType)
                return value;
            return FoldCast(llvm::Instruction::BitCast, value, toLLVMType);
        }
        
        if (fromLLVMType->isIntegerTy() && toLLVMType->isIntegerTy())
        {
            unsigned fromBits = fromLLVMType->getIntegerBitWidth();
            unsigned toBits = toLLVMType->getIntegerBitWidth();
            
            if (fromBits < toBits)
            {
                return (fromBits == 1 || fromType.isUnsigned)
                    ? FoldCast(llvm::Instruction::ZExt, value, toLLVMType)
                    : FoldCast(llvm::Instruction::SExt, value, toLLVMType);
            }
            else if (fromBits > toBits)
            {
                return FoldCast(llvm::Instruction::Trunc, value, toLLVMType);
            }
            return value;
        }
        
        if (fromLLVMType->isFloatingPointTy() && toLLVMType->isFloatingPointTy())
        {
            unsigned fromBits = fromLLVMType->getPrimitiveSizeInBits();
            unsigned toBits = toLLVMType->getPrimitiveSizeInBits();
            
            if (fromBits < toBits)
                return FoldCast(llvm::Instruction::FPExt, value, toLLVMType);
            else if (fromBits > toBits)
                return FoldCast(llvm::Instruction::FPTrunc, value, toLLVMType);
            return value;
        }
        
        if (fromLLVMType->isIntegerTy() && toLLVMType->isFloatingPointTy())
        {
            return (fromLLVMType->isIntegerTy(1) || fromType.isUnsigned)
                ? FoldCast(llvm::Instruction::UIToFP, value, toLLVMType)
                : FoldCast(llvm::Instruction::SIToFP, value, toLLVMType);
        }
        
        if (fromLLVMType->isFloatingPointTy() && toLLVMType->isIntegerTy())
        {
            return toType.isUnsigned
                ? FoldCast(llvm::Instruction::FPToUI, value, toLLVMType)
                : FoldCast(llvm::Instruction::FPToSI, value, toLLVMType);
        }

        if (fromLLVMType->isIntegerTy() && toLLVMType->isPointerTy())
        {
            Type* intPtr = m_module->getDataLayout().getIntPtrType(toLLVMType);
            unsigned bits = fromLLVMType->getIntegerBitWidth();
            if (bits < intPtr->getIntegerBitWidth())
                value = FoldCast(fromType.isUnsigned || bits == 1 ? Instruction::ZExt : Instruction::SExt, value, intPtr);
            return FoldCast(Instruction::IntToPtr, value, toLLVMType);
        }

        if (fromLLVMType->isPointerTy() && toLLVMType->isIntegerTy())
            return FoldCast(llvm::Instruction::PtrToInt, value, toLLVMType);
        
        Error("Cannot cast between incompatible types in constant expression", line);
    }
    
    void RegisterBuiltinTypes(void)
    {
        m_types.anyType = StructType::create(m_context, {m_builder.getInt64Ty(), m_builder.getPtrTy()}, "any");

        StructInfo& info = m_types.structs["any"];
        info.type = m_types.anyType;
        info.fieldIndices = {{"type", 0}, {"data", 1}};
        info.fieldTypes = {
            {"type", TypeIdType()},
            {"data", TypeInfo(m_builder.getPtrTy(), false, false, m_builder.getInt8Ty(), nullptr, {false})}
        };
    }

    TypeInfo TypeIdType(void) { return TypeInfo(m_builder.getInt64Ty(), true); }

    bool IsAnyType(const TypeInfo& type) const { return type.llvmType == m_types.anyType; }

    const StructInfo* FindPackInfo(const TypeInfo& type) const
    {
        if (!type.llvmType->isStructTy())
            return nullptr;
        const StructInfo* info = FindStructInfo(type.llvmType);
        return info && info->isPack ? info : nullptr;
    }

    TypeInfo GetPackType(const TypeInfo& elem)
    {
        std::string name = ".." + MangleTypeSuffix(elem);
        auto it = m_types.structs.find(name);
        if (it != m_types.structs.end())
            return TypeInfo(it->second.type, false);

        StructInfo& info = m_types.structs[name];
        info.type = StructType::create(m_context, {m_builder.getPtrTy(), m_builder.getInt64Ty()}, name);
        info.fieldIndices = {{"data", 0}, {"len", 1}};
        info.fieldTypes = {
            {"data", TypeInfo(m_builder.getPtrTy(), false, false, elem.llvmType, nullptr, {false})},
            {"len", TypeInfo(m_builder.getInt64Ty(), true)}
        };
        info.isPack = true;
        info.packElem = elem;
        info.packElem.isConst = false;
        return TypeInfo(info.type, false);
    }

    uint64_t TypeIdOf(const TypeInfo& type) const
    {
        std::string key = MangleTypeSuffix(type);
        if (!type.enumName.empty())
            key += "#e" + type.enumName;
        if (IsMultiLevelPointer(type))
            key += "#d" + std::to_string(type.pointerConst.size());
        uint64_t hash = 14695981039346656037ull;
        for (char c : key)
        {
            hash ^= (uint8_t)c;
            hash *= 1099511628211ull;
        }
        hash &= ~(1ull << 63);
        if (type.llvmType->isPointerTy())
            hash |= 1ull << 63;
        return hash;
    }

    bool IsValueName(const std::string& name)
    {
        return (!m_fn.scopes.empty() && IsVariableAccessibleInCurrentScope(name)) ||
            HasSymbol(m_globals.vars, name) || HasSymbol(m_functions.overloads, name) || HasSymbol(m_generics.procs, name);
    }

    bool IsTypeName(const std::string& name)
    {
        bool isUnsigned;
        return GetBuiltinType(name, isUnsigned) || m_generics.typeBindings.count(name) || HasSymbol(m_types.structs, name) ||
            HasSymbol(m_types.enums, name) || HasSymbol(m_types.aliases, name) || HasSymbol(m_generics.structs, name) ||
            HasSymbol(m_generics.enums, name);
    }

    std::optional<TypedValue> TryTypeNameAsValue(Identifier* id)
    {
        if (!id->generic_args.empty() || IsValueName(id->name) || !IsTypeName(id->name))
            return std::nullopt;

        TypeNode node;
        node.name = id->name;
        node.line = id->line;
        return TypeIdValue(ResolveType(&node));
    }

    TypedValue TypeIdValue(const TypeInfo& type)
    {
        TypeInfoGlobal(type);
        return TypedValue(m_builder.getInt64(TypeIdOf(type)), TypeIdType());
    }

    bool TypeofNamesType(TypeofExpr* expr)
    {
        if (!expr->type)
            return false;
        return !expr->operand || (!IsValueName(expr->type->name) && IsTypeName(expr->type->name));
    }

    TypedValue EvaluateTypeof(TypeofExpr* expr)
    {
        if (TypeofNamesType(expr))
            return TypeIdValue(ResolveType(expr->type.get()));

        TypeInfo staticType = InferExprType(expr->operand.get());
        if (IsAnyType(staticType))
        {
            TypedValue boxed = EvaluateRValue(expr->operand.get());
            return TypedValue(m_builder.CreateExtractValue(boxed.value, 0), TypeIdType());
        }
        return TypeIdValue(staticType);
    }

    Value* CreateEntryAlloca(Type* type, const std::string& name)
    {
        Function* func = m_builder.GetInsertBlock()->getParent();
        IRBuilder<> entry(&func->getEntryBlock(), func->getEntryBlock().begin());
        return entry.CreateAlloca(type, nullptr, name);
    }

    TypedValue BoxAny(const TypedValue& value, uint32_t line)
    {
        if (value.type.llvmType->isVoidTy())
            Error("Cannot convert a value of type void to 'any'", line);

        Value* slot = CreateEntryAlloca(value.type.llvmType, "any.value");
        m_builder.CreateStore(value.value, slot);

        Value* boxed = PoisonValue::get(m_types.anyType);
        TypeInfoGlobal(value.type);
        boxed = m_builder.CreateInsertValue(boxed, m_builder.getInt64(TypeIdOf(value.type)), 0);
        boxed = m_builder.CreateInsertValue(boxed, slot, 1);
        return TypedValue(boxed, TypeInfo(m_types.anyType, false));
    }

    static std::string TypeInfoSymbol(uint64_t id)
    {
        char buf[32];
        snprintf(buf, sizeof(buf), "__floof.ti.%016llx", (unsigned long long)id);
        return buf;
    }

    StructInfo& BuiltinStruct(const std::string& name)
    {
        ImportIndexed(name, DeclKind::Struct);
        auto it = m_types.structs.find(name);
        if (it == m_types.structs.end())
            Error("The builtin type '" + name + "' is missing");
        if (it->second.type->isOpaque())
            DefinePendingStruct(name);
        return it->second;
    }

    EnumInfo& BuiltinEnum(const std::string& name)
    {
        ImportIndexed(name, DeclKind::Enum);
        auto it = m_types.enums.find(name);
        if (it == m_types.enums.end())
            Error("The builtin type '" + name + "' is missing");
        DefinePendingEnum(name);
        return it->second;
    }

    TypeInfo TypeInfoPointerType(void)
    {
        return TypeInfo(m_builder.getPtrTy(), false, false, BuiltinStruct("TypeInfo").type, nullptr, {false});
    }

    Constant* ReflectString(const std::string& text)
    {
        GlobalVariable*& slot = m_reflect.strings[text];
        if (!slot)
        {
            Constant* data = ConstantDataArray::getString(m_context, text);
            slot = new GlobalVariable(*m_module, data->getType(), true, GlobalValue::PrivateLinkage, data, ".ti.str");
            slot->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
            slot->setAlignment(Align(1));
        }
        return slot;
    }

    Constant* ReflectArray(Type* elemType, const std::vector<Constant*>& elems)
    {
        if (elems.empty())
            return ConstantPointerNull::get(m_builder.getPtrTy());
        auto* type = ArrayType::get(elemType, elems.size());
        auto* gv = new GlobalVariable(*m_module, type, true, GlobalValue::PrivateLinkage,
            ConstantArray::get(type, elems), ".ti.data");
        gv->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);
        return gv;
    }

    Constant* StructConstant(const StructInfo& info, const std::vector<std::pair<std::string, Constant*>>& values)
    {
        std::vector<Constant*> elements;
        for (unsigned i = 0; i < info.type->getNumElements(); i++)
            elements.push_back(Constant::getNullValue(info.type->getElementType(i)));
        for (const auto& [name, value] : values)
            elements[info.fieldIndices.at(name)] = value;
        return ConstantStruct::get(info.type, elements);
    }

    Constant* LayoutConstant(std::vector<std::pair<uint64_t, Constant*>> parts, uint64_t size)
    {
        const DataLayout& dl = m_module->getDataLayout();
        std::stable_sort(parts.begin(), parts.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
        std::vector<Constant*> elements;
        uint64_t at = 0;
        auto pad = [&](uint64_t bytes) {
            if (bytes)
                elements.push_back(ConstantAggregateZero::get(ArrayType::get(m_builder.getInt8Ty(), bytes)));
        };
        for (const auto& [offset, value] : parts)
        {
            pad(offset - at);
            elements.push_back(value);
            at = offset + dl.getTypeAllocSize(value->getType());
        }
        pad(size - at);
        return ConstantStruct::getAnon(m_context, elements, true);
    }

    std::optional<TypeInfo> PointerElem(const TypeInfo& type)
    {
        if (IsMultiLevelPointer(type))
            return PeelPointerLevel(type);
        if (!type.pointeeType)
            return std::nullopt;
        return TypeInfo(type.pointeeType, type.isUnsigned);
    }

    TypeInfo ArrayElem(const TypeInfo& type)
    {
        return TypeInfo(type.llvmType->getArrayElementType(), type.isUnsigned, false, type.pointeeType,
            type.functionInfo, type.pointerConst);
    }

    std::string ReflectGenericName(const std::string& name, const std::vector<TypeInfo>& args)
    {
        if (args.empty())
            return name;
        std::string text = name + "<";
        for (size_t i = 0; i < args.size(); i++)
            text += (i ? ", " : "") + ReflectName(args[i]);
        return text + ">";
    }

    std::string ReflectName(const TypeInfo& type)
    {
        Type* t = type.llvmType;
        if (!type.enumName.empty())
            if (auto it = m_types.enums.find(type.enumName); it != m_types.enums.end())
                return ReflectGenericName(it->second.shortName, it->second.genericArgs);
        if (t->isVoidTy())
            return "void";
        if (t->isIntegerTy(1))
            return "bool";
        if (t->isIntegerTy(8) && !type.isUnsigned)
            return "char";
        if (t->isIntegerTy())
            return (type.isUnsigned ? "u" : "i") + std::to_string(t->getIntegerBitWidth());
        if (t->isFloatTy())
            return "f32";
        if (t->isDoubleTy())
            return "f64";
        if (t->isPointerTy() && type.functionInfo)
        {
            std::string text = ReflectName(type.functionInfo->returnType) + " (";
            for (size_t i = 0; i < type.functionInfo->paramTypes.size(); i++)
                text += (i ? ", " : "") + ReflectName(type.functionInfo->paramTypes[i]);
            return text + ")";
        }
        if (t->isPointerTy())
        {
            std::optional<TypeInfo> elem = PointerElem(type);
            return (elem ? ReflectName(*elem) : "void") + "*";
        }
        if (t->isArrayTy())
            return ReflectName(ArrayElem(type)) + "[" + std::to_string(t->getArrayNumElements()) + "]";
        if (IsAnyType(type))
            return "any";
        if (const StructInfo* pack = FindPackInfo(type))
            return ".." + ReflectName(pack->packElem);
        if (EnumInfo* tagged = TaggedEnumOf(t))
            return ReflectGenericName(tagged->shortName, tagged->genericArgs);
        if (const StructInfo* info = FindStructInfo(t))
            return ReflectGenericName(info->genericDecl ? info->genericDecl->name : info->decl ? info->decl->name
                : StructNameFor(t), info->genericArgs);
        return "?";
    }

    Constant* ReflectEnumValue(
        const StructInfo& valueInfo,
        const std::string& name,
        int64_t tag,
        const std::vector<Constant*>& fields,
        Type* fieldType
    )
    {
        return StructConstant(valueInfo, {
            {"name", ReflectString(name)},
            {"tag", m_builder.getInt64(tag)},
            {"fields", ReflectArray(fieldType, fields)},
            {"count", m_builder.getInt64(fields.size())},
        });
    }

    Constant* TypeInfoGlobal(const TypeInfo& type)
    {
        TypeInfo t = type;
        t.isConst = false;
        const uint64_t id = TypeIdOf(t);
        if (auto it = m_reflect.globals.find(id); it != m_reflect.globals.end())
            return it->second;

        const std::string symbol = TypeInfoSymbol(id);
        auto* placeholder = new GlobalVariable(*m_module, m_builder.getInt8Ty(), true, GlobalValue::ExternalLinkage,
            nullptr, symbol + ".pending");
        m_reflect.globals[id] = placeholder;

        StructInfo& infoStruct = BuiltinStruct("TypeInfo");
        StructInfo& fieldStruct = BuiltinStruct("StructField");
        StructInfo& valueStruct = BuiltinStruct("EnumValue");
        EnumInfo& kindEnum = BuiltinEnum("TypeKind");
        const DataLayout& dl = m_module->getDataLayout();

        Type* ty = t.llvmType;
        const bool sized = ty->isSized() && !(isa<StructType>(ty) && cast<StructType>(ty)->isOpaque());
        const uint64_t size = sized ? dl.getTypeAllocSize(ty) : 0;
        const uint64_t align = sized ? dl.getABITypeAlign(ty).value() : 1;
        Constant* null = ConstantPointerNull::get(m_builder.getPtrTy());
        auto flag = [&](bool b) -> Constant* { return ConstantInt::get(m_builder.getInt1Ty(), b); };
        auto count = [&](uint64_t n) -> Constant* { return m_builder.getInt64(n); };

        std::string variant = "Void";
        std::vector<Constant*> payload;
        EnumInfo* plainEnum = nullptr;
        if (!t.enumName.empty())
            if (auto it = m_types.enums.find(t.enumName); it != m_types.enums.end())
                plainEnum = &it->second;

        if (plainEnum)
        {
            std::vector<Constant*> values;
            for (const auto& name : plainEnum->order)
                values.push_back(ReflectEnumValue(valueStruct, name, plainEnum->values.at(name), {}, fieldStruct.type));
            variant = "Enum";
            payload = {TypeInfoGlobal(plainEnum->baseType), ReflectArray(valueStruct.type, values), count(values.size()),
                count(0)};
        }
        else if (ty->isIntegerTy(1))
            variant = "Bool";
        else if (ty->isIntegerTy())
        {
            variant = "Integer";
            payload = {flag(!t.isUnsigned)};
        }
        else if (ty->isFloatingPointTy())
            variant = "Float";
        else if (ty->isPointerTy() && t.functionInfo)
        {
            std::vector<Constant*> params;
            for (const auto& param : t.functionInfo->paramTypes)
                params.push_back(TypeInfoGlobal(param));
            variant = "Function";
            payload = {TypeInfoGlobal(t.functionInfo->returnType), ReflectArray(m_builder.getPtrTy(), params),
                count(params.size())};
        }
        else if (ty->isPointerTy())
        {
            std::optional<TypeInfo> elem = PointerElem(t);
            variant = "Pointer";
            payload = {elem ? TypeInfoGlobal(*elem) : null};
        }
        else if (ty->isArrayTy())
        {
            variant = "Array";
            payload = {TypeInfoGlobal(ArrayElem(t)), count(ty->getArrayNumElements())};
        }
        else if (IsAnyType(t))
            variant = "Any";
        else if (const StructInfo* pack = FindPackInfo(t))
        {
            variant = "Pack";
            payload = {TypeInfoGlobal(pack->packElem)};
        }
        else if (EnumInfo* tagged = TaggedEnumOf(ty))
        {
            const StructLayout* layout = dl.getStructLayout(tagged->taggedType);
            const uint64_t payloadOffset = layout->getElementOffset(tagged->payloadIndex);
            std::vector<Constant*> values;
            for (size_t k = 0; k < tagged->order.size(); k++)
            {
                const std::string& name = tagged->order[k];
                const EnumVariant& value = tagged->variants.at(name);
                const StructLayout* valueLayout = dl.getStructLayout(value.payload);
                std::vector<Constant*> fields;
                for (size_t i = 0; i < value.fields.size(); i++)
                {
                    const auto& names = tagged->decl->values[k].payload_names;
                    fields.push_back(StructConstant(fieldStruct, {
                        {"name", ReflectString(i < names.size() ? names[i] : "")},
                        {"type", TypeInfoGlobal(value.fields[i])},
                        {"offset", count(payloadOffset + valueLayout->getElementOffset((unsigned)i))},
                    }));
                }
                values.push_back(ReflectEnumValue(valueStruct, name, tagged->values.at(name), fields, fieldStruct.type));
            }
            variant = "Enum";
            payload = {TypeInfoGlobal(tagged->baseType), ReflectArray(valueStruct.type, values), count(values.size()),
                count(layout->getElementOffset(tagged->tagIndex))};
        }
        else if (const StructInfo* info = FindStructInfo(ty))
        {
            std::vector<Constant*> fields;
            bool packed = false;
            if (info->decl && sized)
            {
                const StructLayout* layout = dl.getStructLayout(info->type);
                packed = HasAttribute(info->decl->attributes, "packed");
                for (const auto& field : info->decl->fields)
                {
                    const AttributeNode* tag = FindAttribute(field->attributes, "tag");
                    fields.push_back(StructConstant(fieldStruct, {
                        {"name", ReflectString(field->name)},
                        {"type", TypeInfoGlobal(info->fieldTypes.at(field->name))},
                        {"offset", count(layout->getElementOffset(info->fieldIndices.at(field->name)))},
                        {"tag", tag ? ReflectString(tag->args[0].value) : null},
                    }));
                }
            }
            variant = "Struct";
            payload = {ReflectArray(fieldStruct.type, fields), count(fields.size()), flag(packed)};
        }

        const StructLayout* infoLayout = dl.getStructLayout(infoStruct.type);
        const StructLayout* kindLayout = dl.getStructLayout(kindEnum.taggedType);
        auto at = [&](const char* field) { return infoLayout->getElementOffset(infoStruct.fieldIndices.at(field)); };
        const uint64_t kindOffset = at("kind");
        Constant* init = LayoutConstant({
            {at("id"), m_builder.getInt64(id)},
            {at("name"), ReflectString(ReflectName(t))},
            {at("size"), count(size)},
            {at("align"), count(align)},
            {kindOffset + kindLayout->getElementOffset(kindEnum.payloadIndex),
                ConstantStruct::get(kindEnum.variants.at(variant).payload, payload)},
            {kindOffset + kindLayout->getElementOffset(kindEnum.tagIndex), EnumTag(kindEnum, variant)},
        }, dl.getTypeAllocSize(infoStruct.type));

        auto* global = new GlobalVariable(*m_module, init->getType(), true, GlobalValue::WeakODRLinkage, init, "");
        global->setAlignment(dl.getABITypeAlign(infoStruct.type));
        placeholder->replaceAllUsesWith(global);
        placeholder->eraseFromParent();
        global->setName(symbol);
        if (!m_module->getTargetTriple().isOSBinFormatMachO())
            global->setComdat(m_module->getOrInsertComdat(symbol));
        m_reflect.globals[id] = global;
        m_reflect.defined.insert(id);
        return global;
    }

    Value* LookupTypeInfo(Value* id)
    {
        Function* lookup = m_module->getFunction("__floof.typeinfo");
        if (!lookup)
            lookup = Function::Create(FunctionType::get(m_builder.getPtrTy(), {m_builder.getInt64Ty()}, false),
                GlobalValue::ExternalLinkage, "__floof.typeinfo", *m_module);
        return m_builder.CreateCall(lookup, {id});
    }

    std::optional<TypeInfo> StaticTypeinfoOperand(TypeinfoExpr* expr, bool constant)
    {
        if (TypeofNamesType(expr))
            return ResolveType(expr->type.get());
        auto* inner = dynamic_cast<TypeofExpr*>(expr->operand.get());
        if (!inner || dynamic_cast<TypeinfoExpr*>(inner))
            return std::nullopt;
        if (TypeofNamesType(inner))
            return ResolveType(inner->type.get());
        if (constant)
            return std::nullopt;
        TypeInfo type = InferExprType(inner->operand.get());
        if (IsAnyType(type))
            return std::nullopt;
        return type;
    }

    TypedValue EvaluateTypeinfo(TypeinfoExpr* expr)
    {
        TypeInfo result = TypeInfoPointerType();
        if (std::optional<TypeInfo> type = StaticTypeinfoOperand(expr, false))
            return TypedValue(TypeInfoGlobal(*type), result);

        TypedValue value = EvaluateRValue(expr->operand.get());
        if (IsAnyType(value.type))
            value = TypedValue(m_builder.CreateExtractValue(value.value, 0), TypeIdType());
        else if (!value.type.llvmType->isIntegerTy(64))
            Error("typeinfo takes a type, a typeid or an any; for the type of a value, write typeinfo(typeof(x))",
                expr->line);
        return TypedValue(LookupTypeInfo(value.value), result);
    }

    TypedValue BuildPack(const FunctionInfo& funcInfo, const std::vector<TypedValue>& values, uint32_t line)
    {
        const TypeInfo& packType = funcInfo.paramTypes.back();
        Value* data = ConstantPointerNull::get(m_builder.getPtrTy());

        if (!values.empty())
        {
            auto* arrayType = ArrayType::get(funcInfo.packElem.llvmType, values.size());
            data = CreateEntryAlloca(arrayType, "pack");
            for (size_t i = 0; i < values.size(); i++)
            {
                TypedValue elem = CastIfNeeded(values[i], funcInfo.packElem, line);
                m_builder.CreateStore(elem.value, m_builder.CreateConstInBoundsGEP2_64(arrayType, data, 0, i));
            }
        }

        Value* pack = PoisonValue::get(packType.llvmType);
        pack = m_builder.CreateInsertValue(pack, data, 0);
        pack = m_builder.CreateInsertValue(pack, m_builder.getInt64(values.size()), 1);
        return TypedValue(pack, packType);
    }

    std::string MangleTypeSuffix(const TypeInfo& type) const
    {
        std::string base;
        Type* t = type.llvmType;

        if (t->isPointerTy() && type.functionInfo)
        {
            base = "fn";
            for (const auto& p : type.functionInfo->paramTypes)
                base += "_" + MangleTypeSuffix(p);
            base += "_r" + MangleTypeSuffix(type.functionInfo->returnType);
        }
        else if (t->isIntegerTy())
        {
            base = (type.isUnsigned ? "u" : "i") + std::to_string(t->getIntegerBitWidth());
        }
        else if (t->isFloatTy())
            base = "f32";
        else if (t->isDoubleTy())
            base = "f64";
        else if (t->isVoidTy())
            base = "void";
        else if (t->isPointerTy())
        {
            base = type.pointeeType ? "ptr_" + MangleTypeSuffix(TypeInfo(type.pointeeType, type.isUnsigned)) : "ptr";
        }
        else if (t->isArrayTy())
        {
            base = "arr" + std::to_string(t->getArrayNumElements()) + "_" +
                   MangleTypeSuffix(TypeInfo(t->getArrayElementType(), type.isUnsigned));
        }
        else if (t->isStructTy())
        {
            std::string name = StructNameFor(t);
            base = "s_" + (name == "<unknown>" ? t->getStructName().str() : name);
        }
        else
        {
            base = "t";
        }

        return base;
    }

    std::string MangleOverloadName(const std::string& baseName, const std::vector<TypeInfo>& paramTypes) const
    {
        std::string mangled = baseName;
        for (const auto& p : paramTypes)
            mangled += "__" + MangleTypeSuffix(p);
        return mangled;
    }

    bool SignaturesConflict(const std::vector<TypeInfo>& a, const std::vector<TypeInfo>& b) const
    {
        if (a.size() != b.size())
            return false;
        for (size_t i = 0; i < a.size(); i++)
            if (a[i] != b[i])
                return false;
        return true;
    }

    FunctionInfo DeclareFunction(const ProcDecl* proc, GlobalValue::LinkageTypes linkage)
    {
        ScopeGuard guard(*this, proc->ns);
        const std::string qualifiedName = QualifyName(proc->ns, proc->name);
        std::vector<Type*> paramLLVMTypes;
        std::vector<TypeInfo> paramTypes;
        std::vector<ExprNode*> defaultValues;

        for (const auto& param : proc->params)
        {
            TypeInfo paramType = ResolveParamType(param);
            paramLLVMTypes.push_back(paramType.llvmType);
            paramTypes.push_back(paramType);
            defaultValues.push_back(param.default_value.get());
        }

        TypeInfo returnType = proc->return_type
            ? ResolveType(proc->return_type.get())
            : TypeInfo(Type::getVoidTy(m_context), false);

        auto& overloads = m_functions.overloads[qualifiedName];

        if (proc->is_extern)
            for (const auto& existing : overloads)
                if (existing.isExtern && SignaturesConflict(existing.paramTypes, paramTypes))
                    return existing;

        for (const auto& existing : overloads)
            if (SignaturesConflict(existing.paramTypes, paramTypes))
                Error("Function '" + proc->name + "' is already declared with this exact "
                    "parameter list; overloads must differ in parameter types", proc->line);

        if (!overloads.empty())
            for (const auto& existing : overloads)
                if (existing.isExtern || proc->is_extern)
                    Error("Extern function '" + proc->name + "' cannot be overloaded", proc->line);

        std::string symbolName = (proc->is_extern || proc->name == "main")
            ? proc->name
            : MangleOverloadName(qualifiedName, paramTypes);

        auto* funcType = FunctionType::get(returnType.llvmType, paramLLVMTypes, proc->is_vararg);

        std::shared_ptr<cabi::FunctionAbi> abi;
        if (proc->is_c_abi)
        {
            abi = std::make_shared<cabi::FunctionAbi>(LowerExternSignature(proc, returnType, paramTypes));
            funcType = abi->loweredType;
        }

        Function* func = proc->is_extern ? m_module->getFunction(symbolName) : nullptr;
        if (func && func->getFunctionType() != funcType)
            Error("Extern function '" + proc->name + "' is declared elsewhere with a different signature", proc->line);
        if (!func)
            func = Function::Create(funcType, linkage, symbolName, m_module.get());
        ApplyProcAttributes(func, proc, returnType.llvmType);

        if (abi)
            ApplyAbiAttributes(func, *abi);
        else
        {
            unsigned idx = 0;
            for (auto& arg : func->args())
                arg.setName(proc->params[idx++].name);
        }

        FunctionInfo info(func, paramTypes, returnType, proc->is_vararg, std::move(defaultValues), proc->name, proc->is_extern);
        info.abi = abi;
        info.ns = proc->ns;
        SetPackInfo(info, proc);
        overloads.push_back(info);
        return info;
    }

    static CallingConv::ID ResolveCallConv(const std::string& name)
    {
        if (name == "stdcall")
            return CallingConv::X86_StdCall;
        if (name == "fastcall")
            return CallingConv::X86_FastCall;
        if (name == "vectorcall")
            return CallingConv::X86_VectorCall;
        if (name == "thiscall")
            return CallingConv::X86_ThisCall;
        if (name == "win64")
            return CallingConv::Win64;
        if (name == "sysv")
            return CallingConv::X86_64_SysV;
        return CallingConv::C;
    }

    CallingConv::ID ProcCallConv(const ProcDecl* proc)
    {
        const AttributeNode* cc = FindAttribute(proc->attributes, "callconv");
        return cc ? ResolveCallConv(cc->args[0].value) : CallingConv::C;
    }

    cabi::FunctionAbi LowerExternSignature(
        const ProcDecl* proc,
        const TypeInfo& returnType,
        const std::vector<TypeInfo>& paramTypes
    )
    {
        const Triple& triple = m_module->getTargetTriple();
        cabi::Flavor flavor = cabi::FlavorFor(triple, ProcCallConv(proc));

        std::vector<cabi::ParamType> params;
        for (const auto& p : paramTypes)
            params.push_back({p.llvmType, p.isUnsigned});

        return cabi::Lower(flavor, m_module->getDataLayout(), m_context,
                           {returnType.llvmType, returnType.isUnsigned}, params, proc->is_vararg);
    }

    static void AddExtAttr(AttrBuilder& b, cabi::Ext ext)
    {
        if (ext == cabi::Ext::ZExt)
            b.addAttribute(llvm::Attribute::ZExt);
        if (ext == cabi::Ext::SExt)
            b.addAttribute(llvm::Attribute::SExt);
    }

    llvm::AttributeList BuildAbiAttributes(const cabi::FunctionAbi& abi, llvm::AttributeList base)
    {
        llvm::AttributeList attrs = base;
        unsigned argNo = 0;

        AttrBuilder retAttrs(m_context);
        AddExtAttr(retAttrs, abi.ret.ext);
        if (retAttrs.hasAttributes())
            attrs = attrs.addRetAttributes(m_context, retAttrs);

        if (abi.ret.kind == cabi::ArgKind::Indirect)
        {
            AttrBuilder b(m_context);
            b.addStructRetAttr(abi.ret.type);
            b.addAttribute(llvm::Attribute::NoAlias);
            b.addAlignmentAttr(Align(abi.ret.align));
            attrs = attrs.addParamAttributes(m_context, argNo++, b);
        }

        for (const auto& p : abi.params)
        {
            AttrBuilder b(m_context);
            switch (p.kind)
            {
                case cabi::ArgKind::Direct:
                    AddExtAttr(b, p.ext);
                    break;
                case cabi::ArgKind::Indirect:
                    if (p.byval)
                    {
                        b.addByValAttr(p.type);
                        b.addAlignmentAttr(Align(p.align));
                    }
                    break;
                case cabi::ArgKind::Coerce:
                    if (auto* st = dyn_cast<StructType>(p.coerceType))
                    {
                        argNo += st->getNumElements();
                        continue;
                    }
                    break;
                case cabi::ArgKind::Ignore:
                    continue;
            }
            if (b.hasAttributes())
                attrs = attrs.addParamAttributes(m_context, argNo, b);
            argNo++;
        }
        return attrs;
    }

    void ApplyAbiAttributes(Function* func, const cabi::FunctionAbi& abi)
    {
        func->setAttributes(BuildAbiAttributes(abi, func->getAttributes()));
    }

    AllocaInst* CreateCoerceSlot(Type* type, Type* coerceType, const std::string& name)
    {
        const DataLayout& dl = m_module->getDataLayout();
        Type* slotType = dl.getTypeAllocSize(coerceType) > dl.getTypeAllocSize(type) ? coerceType : type;
        auto* slot = cast<AllocaInst>(CreateEntryAlloca(slotType, name));
        slot->setAlignment(std::max(dl.getABITypeAlign(type), dl.getABITypeAlign(coerceType)));
        return slot;
    }

    void ApplyProcAttributes(Function* func, const ProcDecl* proc, Type* returnType)
    {
        if (HasAttribute(proc->attributes, "inline"))
        {
            if (proc->is_extern)
                Error("'@inline' cannot be applied to extern function '" + proc->name + "'", proc->line);
            func->addFnAttr(llvm::Attribute::AlwaysInline);
        }

        if (HasAttribute(proc->attributes, "noreturn"))
        {
            if (!returnType->isVoidTy())
                Error("'@noreturn' function '" + proc->name + "' must not have a return type", proc->line);
            func->addFnAttr(llvm::Attribute::NoReturn);
        }

        if (const AttributeNode* align = FindAttribute(proc->attributes, "align"))
            func->setAlignment(Align(AttributeResolver::AlignValue(*align)));

        if (const AttributeNode* cc = FindAttribute(proc->attributes, "callconv"))
            func->setCallingConv(ResolveCallConv(cc->args[0].value));
    }

    Value* CreateDirectCall(const FunctionInfo& info, ArrayRef<Value*> args)
    {
        Function* func = info.function;
        const cabi::FunctionAbi* abi = info.abi.get();

        std::vector<Value*> lowered;
        AllocaInst* sretSlot = nullptr;

        if (abi && abi->ret.kind == cabi::ArgKind::Indirect)
        {
            sretSlot = cast<AllocaInst>(CreateEntryAlloca(abi->ret.type, "sret.tmp"));
            sretSlot->setAlignment(Align(abi->ret.align));
            lowered.push_back(sretSlot);
        }

        for (size_t i = 0; i < args.size(); i++)
        {
            if (!abi || i >= abi->params.size())
            {
                lowered.push_back(args[i]);
                continue;
            }

            const cabi::ArgInfo& p = abi->params[i];
            switch (p.kind)
            {
                case cabi::ArgKind::Direct:
                    lowered.push_back(args[i]);
                    break;
                case cabi::ArgKind::Ignore:
                    break;
                case cabi::ArgKind::Indirect:
                {
                    auto* copy = cast<AllocaInst>(CreateEntryAlloca(p.type, "arg.copy"));
                    copy->setAlignment(Align(p.align));
                    m_builder.CreateStore(args[i], copy);
                    lowered.push_back(copy);
                    break;
                }
                case cabi::ArgKind::Coerce:
                {
                    AllocaInst* slot = CreateCoerceSlot(p.type, p.coerceType, "arg.coerce");
                    m_builder.CreateStore(args[i], slot);
                    if (auto* st = dyn_cast<StructType>(p.coerceType))
                    {
                        for (unsigned j = 0; j < st->getNumElements(); j++)
                        {
                            Value* part = m_builder.CreateStructGEP(st, slot, j);
                            lowered.push_back(m_builder.CreateLoad(st->getElementType(j), part));
                        }
                    }
                    else
                        lowered.push_back(m_builder.CreateLoad(p.coerceType, slot));
                    break;
                }
            }
        }

        CallInst* call = m_builder.CreateCall(func->getFunctionType(), func, lowered);
        call->setCallingConv(func->getCallingConv());
        call->setAttributes(func->getAttributes());
        if (func->doesNotReturn())
            call->setDoesNotReturn();

        if (!abi)
            return call;

        switch (abi->ret.kind)
        {
            case cabi::ArgKind::Indirect:
                return m_builder.CreateLoad(abi->ret.type, sretSlot);
            case cabi::ArgKind::Coerce:
            {
                AllocaInst* slot = CreateCoerceSlot(abi->ret.type, abi->ret.coerceType, "ret.coerce");
                m_builder.CreateStore(call, slot);
                return m_builder.CreateLoad(abi->ret.type, slot);
            }
            case cabi::ArgKind::Ignore:
                return Constant::getNullValue(abi->ret.type);
            default:
                return call;
        }
    }

    TypeInfo ResolveParamType(const Parameter& param)
    {
        TypeInfo type = ResolveType(param.type.get());
        return param.is_variadic ? GetPackType(type) : type;
    }

    void SetPackInfo(FunctionInfo& info, const ProcDecl* proc)
    {
        info.hasPack = proc->HasVariadicParam();
        if (info.hasPack)
            info.packElem = FindPackInfo(info.paramTypes.back())->packElem;
    }

    int ScoreArgMatch(const TypeInfo& argType, const TypeInfo& paramType) const
    {
        if (argType == paramType)
            return 0;

        if (IsAnyType(paramType))
            return IsAnyType(argType) ? 0 : 2;

        Type* a = argType.llvmType;
        Type* p = paramType.llvmType;

        bool aNumeric = a->isIntegerTy() || a->isFloatingPointTy();
        bool pNumeric = p->isIntegerTy() || p->isFloatingPointTy();
        if (aNumeric && pNumeric)
            return 1;

        if (a->isPointerTy() && p->isPointerTy())
            return 1;

        return -1;
    }

    const FunctionInfo* PickFunctionValueOverload(
        const std::string& name,
        const TypeInfo* expectedType,
        uint32_t line
    )
    {
        auto* overloads = FindSymbol(m_functions.overloads, name);
        if (!overloads)
            return nullptr;

        const auto& candidates = *overloads;
        if (candidates.size() == 1)
            return &candidates[0];

        if (expectedType && expectedType->functionInfo)
        {
            const FunctionInfo& want = *expectedType->functionInfo;
            for (const auto& cand : candidates)
                if (SignaturesConflict(cand.paramTypes, want.paramTypes))
                    return &cand;
            Error("No overload of '" + name + "' matches the expected function type", line);
        }

        Error("'" + name + "' is overloaded; an explicit target type is needed to select "
            "which overload to use as a value", line);
    }

    int ScoreCandidate(const FunctionInfo& cand, const std::vector<TypeInfo>& argTypes, int spreadIndex) const
    {
        size_t fixedCount = cand.paramTypes.size() - (cand.hasPack ? 1 : 0);
        size_t positional = spreadIndex >= 0 ? (size_t)spreadIndex : argTypes.size();

        size_t minRequired = fixedCount;
        for (size_t i = 0; i < fixedCount && i < cand.defaultValues.size(); i++)
            if (cand.defaultValues[i])
            {
                minRequired = i;
                break;
            }

        if (spreadIndex >= 0 && (!cand.hasPack || positional > fixedCount))
            return -1;

        bool arityOk = (cand.isVarArg || cand.hasPack)
            ? positional >= minRequired
            : (positional >= minRequired && positional <= fixedCount);
        if (!arityOk)
            return -1;

        int totalScore = 0;
        for (size_t i = 0; i < positional; i++)
        {
            if (i >= fixedCount && !cand.hasPack)
                break;
            int s = ScoreArgMatch(argTypes[i], i < fixedCount ? cand.paramTypes[i] : cand.packElem);
            if (s < 0)
                return -1;
            totalScore += s;
        }

        if (spreadIndex >= 0 && argTypes[spreadIndex] != cand.paramTypes.back())
            return -1;
        return totalScore;
    }

    FunctionInfo ResolveCall(Identifier* callee, const std::vector<TypeInfo>& argTypes, int spreadIndex, uint32_t line)
    {
        const std::string& name = callee->name;
        std::vector<OverloadCandidate> candidates;

        if (callee->generic_args.empty())
            if (auto* overloads = FindSymbol(m_functions.overloads, name))
                for (const auto& f : *overloads)
                    candidates.push_back({f});

        auto* genericSet = FindSymbol(m_generics.procs, name);
        if (!genericSet && !callee->generic_args.empty())
            Error("'" + name + "' is not a generic function", line);

        std::string constraintNotes;

        if (genericSet)
        {
            const std::vector<const ProcDecl*> templates = *genericSet;
            std::vector<TypeInfo> explicitArgs;
            for (const auto& arg : callee->generic_args)
                explicitArgs.push_back(ResolveType(arg.get()));

            for (const ProcDecl* tmpl : templates)
            {
                ScopeGuard guard(*this, tmpl->ns);
                std::vector<TypeInfo> typeArgs;
                if (!callee->generic_args.empty())
                {
                    if (explicitArgs.size() != tmpl->generic_params.size())
                        continue;
                    typeArgs = explicitArgs;
                }
                else if (!InferTypeArguments(tmpl, argTypes, spreadIndex, typeArgs))
                    continue;

                std::string failure = CheckGenericConstraints(name, tmpl->generic_params, tmpl->generic_constraints, typeArgs);
                if (!failure.empty())
                {
                    constraintNotes += "\n  note: " + failure;
                    continue;
                }

                candidates.push_back({ResolveGenericSignature(tmpl, typeArgs), tmpl, std::move(typeArgs)});
            }
        }

        if (candidates.empty())
        {
            if (!constraintNotes.empty())
                Error("No overload of '" + name + "' accepts these type arguments" + constraintNotes, line);
            if (!callee->generic_args.empty())
                Error("No overload of generic function '" + name + "' takes "
                    + std::to_string(callee->generic_args.size()) + " type argument(s)", line);
            Error("Cannot infer type arguments for generic function '" + name
                + "'; specify them explicitly, e.g. " + name + "<i32>(...)", line);
        }

        const OverloadCandidate* best = &candidates[0];
        if (candidates.size() == 1 && !constraintNotes.empty() && ScoreCandidate(best->info, argTypes, spreadIndex) < 0)
            Error("No matching overload for function '" + name + "' with the given argument types" + constraintNotes, line);
        if (candidates.size() > 1)
        {
            best = nullptr;
            int bestScore = std::numeric_limits<int>::max();
            bool ambiguous = false;

            for (const auto& cand : candidates)
            {
                int score = ScoreCandidate(cand.info, argTypes, spreadIndex);
                if (score < 0)
                    continue;
                score = score * 2 + (cand.genericDecl ? 1 : 0);

                if (score < bestScore)
                {
                    bestScore = score;
                    best = &cand;
                    ambiguous = false;
                }
                else if (score == bestScore)
                    ambiguous = true;
            }

            if (!best)
                Error("No matching overload for function '" + name + "' with the given argument types" + constraintNotes, line);
            if (ambiguous)
                Error("Ambiguous call to overloaded function '" + name + "'", line);
        }

        if (best->genericDecl)
            return InstantiateGenericProc(best->genericDecl, best->typeArgs);
        return best->info;
    }

    TypedValue MakeFunctionValue(const FunctionInfo& info, const TypeInfo* expectedType, uint32_t line = 0)
    {
        Function* func = info.function;
        if (func->getCallingConv() != CallingConv::C)
            Error("Function '" + info.sourceName + "' has a '@callconv' and cannot be used as a function value", line);
        if (info.abi && info.abi->changesType)
            Error("Extern function '" + info.sourceName + "' passes or returns a struct by value and cannot be "
                "used as a function value; wrap it in a Floof function instead", line);
        if (expectedType && expectedType->functionInfo)
        {
            TypeInfo type = *expectedType;
            type.functionInfo->function = func;
            return TypedValue(func, type);
        }
        return TypedValue(
            func,
            TypeInfo(
                func->getType(),
                false,
                false,
                func->getFunctionType(),
                std::make_shared<FunctionInfo>(info)
            )
        );
    }

    std::string MangleTypeArgs(const std::vector<TypeInfo>& typeArgs) const
    {
        std::string mangled;
        for (size_t i = 0; i < typeArgs.size(); i++)
            mangled += (i ? "," : "") + MangleTypeSuffix(typeArgs[i]);
        return mangled;
    }

    std::unordered_map<std::string, TypeInfo> BindTypeParams(
        const std::vector<std::string>& params,
        const std::vector<TypeInfo>& typeArgs
    ) const
    {
        std::unordered_map<std::string, TypeInfo> bindings;
        for (size_t i = 0; i < params.size(); i++)
        {
            TypeInfo bound = typeArgs[i];
            bound.isConst = false;
            bindings[params[i]] = bound;
        }
        return bindings;
    }

    std::string InstantiateGenericStruct(
        const std::string& name,
        const std::vector<std::unique_ptr<TypeNode>>& argNodes,
        uint32_t line
    )
    {
        std::string key;
        auto* found = FindSymbol(m_generics.structs, name, &key);
        if (!found)
            Error("Type '" + name + "' is not a generic struct", line);

        const StructDecl* decl = *found;
        if (argNodes.size() != decl->generic_params.size())
            Error("Generic struct '" + name + "' expects " + std::to_string(decl->generic_params.size())
                + " type argument(s), got " + std::to_string(argNodes.size()), line);

        std::vector<TypeInfo> typeArgs;
        for (const auto& arg : argNodes)
            typeArgs.push_back(ResolveType(arg.get()));

        std::string instanceName = key + "<" + MangleTypeArgs(typeArgs) + ">";
        if (m_types.structs.find(instanceName) != m_types.structs.end())
            return instanceName;

        std::string failure;
        {
            ScopeGuard guard(*this, decl->ns);
            failure = CheckGenericConstraints(name, decl->generic_params, decl->generic_constraints, typeArgs);
        }
        if (!failure.empty())
            Error(failure, line);

        auto savedBindings = std::move(m_generics.typeBindings);
        m_generics.typeBindings = BindTypeParams(decl->generic_params, typeArgs);

        RegisterStruct(decl, instanceName);
        StructInfo& info = m_types.structs[instanceName];
        info.genericDecl = decl;
        info.genericArgs = typeArgs;

        m_generics.typeBindings = std::move(savedBindings);
        return instanceName;
    }

    std::string InstantiateGenericEnum(
        const std::string& name,
        const std::vector<std::unique_ptr<TypeNode>>& argNodes,
        uint32_t line
    )
    {
        std::string key;
        auto* found = FindSymbol(m_generics.enums, name, &key);
        if (!found)
            Error("Type '" + name + "' is not a generic enum", line);

        const EnumDecl* decl = *found;
        if (argNodes.size() != decl->generic_params.size())
            Error("Generic enum '" + name + "' expects " + std::to_string(decl->generic_params.size())
                + " type argument(s), got " + std::to_string(argNodes.size()), line);

        std::vector<TypeInfo> typeArgs;
        for (const auto& arg : argNodes)
            typeArgs.push_back(ResolveType(arg.get()));

        std::string instanceName = key + "<" + MangleTypeArgs(typeArgs) + ">";
        if (m_types.enums.find(instanceName) != m_types.enums.end())
            return instanceName;

        std::string failure;
        {
            ScopeGuard guard(*this, decl->ns);
            failure = CheckGenericConstraints(name, decl->generic_params, decl->generic_constraints, typeArgs);
        }
        if (!failure.empty())
            Error(failure, line);

        auto savedBindings = std::move(m_generics.typeBindings);
        m_generics.typeBindings = BindTypeParams(decl->generic_params, typeArgs);
        RegisterEnum(decl, instanceName);
        m_generics.typeBindings = std::move(savedBindings);

        EnumInfo& info = m_types.enums[instanceName];
        info.genericDecl = decl;
        info.genericArgs = typeArgs;
        return instanceName;
    }

    std::string TypeDisplayName(const TypeInfo& type) const
    {
        if (type.llvmType->isStructTy())
            return StructNameFor(type.llvmType);
        if (type.llvmType->isPointerTy() && type.pointeeType && !type.functionInfo)
            return type.pointeeType->isIntegerTy(8)
                ? "char*"
                : TypeDisplayName(TypeInfo(type.pointeeType, type.isUnsigned)) + "*";
        if (type.llvmType->isIntegerTy(1))
            return "bool";
        return MangleTypeSuffix(type);
    }

    std::string TypeNodeText(const TypeNode* node) const
    {
        if (node->is_function_type)
            return "function type";

        std::string text = (node->is_const ? "const " : "") + node->name;
        if (!node->generic_args.empty())
        {
            text += "<";
            for (size_t i = 0; i < node->generic_args.size(); i++)
                text += (i ? ", " : "") + TypeNodeText(node->generic_args[i].get());
            text += ">";
        }
        text += std::string(node->pointer_depth, '*');
        for (int dim : node->array_dimensions)
            text += dim < 0 ? "[]" : "[" + std::to_string(dim) + "]";
        return text;
    }

    bool MatchesConstraintOption(const TypeNode* option, const TypeInfo& arg)
    {
        bool plainName = !option->is_function_type && option->pointer_depth == 0 &&
            option->array_dimensions.empty() && option->generic_args.empty();

        if (plainName && !IsTypeName(option->name))
        {
            Type* t = arg.llvmType;
            bool integer = t->isIntegerTy() && !t->isIntegerTy(1);
            const std::string& group = option->name;

            if (group == "integer")
                return integer;
            if (group == "signed")
                return integer && !arg.isUnsigned;
            if (group == "unsigned")
                return integer && arg.isUnsigned;
            if (group == "float")
                return t->isFloatingPointTy();
            if (group == "numeric")
                return integer || t->isFloatingPointTy();
            if (group == "pointer")
                return t->isPointerTy();
            Error("Unknown type or constraint '" + group + "' (constraint groups are integer, signed, "
                "unsigned, float, numeric and pointer)", option->line);
        }

        return TypeIdOf(ResolveType(const_cast<TypeNode*>(option))) == TypeIdOf(arg);
    }

    std::string CheckGenericConstraints(
        const std::string& name,
        const std::vector<std::string>& params,
        const std::vector<GenericConstraint>& constraints,
        const std::vector<TypeInfo>& typeArgs
    )
    {
        auto savedBindings = std::move(m_generics.typeBindings);
        m_generics.typeBindings = BindTypeParams(params, typeArgs);

        std::string failure;
        for (size_t i = 0; i < constraints.size() && failure.empty(); i++)
        {
            const GenericConstraint& constraint = constraints[i];
            if (constraint.empty())
                continue;

            bool satisfied = false;
            std::string allowed;
            for (const auto& option : constraint)
            {
                satisfied = satisfied || MatchesConstraintOption(option.get(), typeArgs[i]);
                allowed += (allowed.empty() ? "" : " | ") + TypeNodeText(option.get());
            }

            if (!satisfied)
                failure = "'" + name + "' requires " + params[i] + ": " + allowed + ", but "
                    + params[i] + " = " + TypeDisplayName(typeArgs[i]);
        }

        m_generics.typeBindings = std::move(savedBindings);
        return failure;
    }

    struct InferredStructName
    {
        StructInit* init = nullptr;
        ~InferredStructName() { if (init) init->type_name.clear(); }
    };

    [[nodiscard]] InferredStructName InferStructInitType(StructInit* init, const TypeInfo* expectedType)
    {
        if (!init->type_name.empty())
            return {};
        if (!expectedType || !expectedType->llvmType->isStructTy() || !FindStructInfo(expectedType->llvmType))
            Error("Cannot tell which struct '{ ... }' is here; write its type, e.g. 'Foo{ ... }'", init->line);
        init->type_name = StructNameFor(expectedType->llvmType);
        return {init};
    }

    static bool IsAnonymousStructInit(ExprNode* node)
    {
        auto* init = dynamic_cast<StructInit*>(node);
        return init && init->type_name.empty();
    }

    static StructInit* AsArrayLiteral(ExprNode* node, const TypeInfo* expectedType)
    {
        auto* init = dynamic_cast<StructInit*>(node);
        if (!init || !init->type_name.empty() || !init->type_args.empty())
            return nullptr;
        if (expectedType && !expectedType->llvmType->isArrayTy())
            return nullptr;
        for (const FieldInit& field : init->fields)
            if (!field.name.empty())
                return nullptr;
        return init;
    }

    std::string ResolveStructInitName(StructInit* init)
    {
        if (!init->type_args.empty())
            return InstantiateGenericStruct(init->type_name, init->type_args, init->line);

        auto bindingIt = m_generics.typeBindings.find(init->type_name);
        if (bindingIt != m_generics.typeBindings.end() && bindingIt->second.llvmType->isStructTy())
            return StructNameFor(bindingIt->second.llvmType);

        std::string key;
        if (FindSymbol(m_types.structs, init->type_name, &key))
            return key;

        if (AliasDecl** alias = FindSymbol(m_types.aliases, init->type_name))
        {
            ScopeGuard guard(*this, (*alias)->ns);
            TypeInfo aliased = ResolveType((*alias)->target.get());
            if (aliased.llvmType->isStructTy())
                return StructNameFor(aliased.llvmType);
        }

        return init->type_name;
    }

    bool UnifyTypeParam(
        const TypeNode* param,
        TypeInfo arg,
        const std::vector<std::string>& typeParams,
        std::unordered_map<std::string, TypeInfo>& inferred
    )
    {
        if (param->is_function_type || !param->array_dimensions.empty() || param->pointer_depth > 1)
            return true;

        if (param->pointer_depth == 1)
        {
            if (!arg.llvmType->isPointerTy() || !arg.pointeeType)
                return true;
            arg = TypeInfo(arg.pointeeType, arg.isUnsigned);
        }

        if (!param->generic_args.empty() && HasSymbol(m_generics.enums, param->name))
        {
            const EnumInfo* info = TaggedEnumOf(arg.llvmType);
            const EnumDecl** decl = FindSymbol(m_generics.enums, param->name);
            if (!info || !info->genericDecl || *decl != info->genericDecl || info->genericArgs.size() != param->generic_args.size())
                return true;

            for (size_t i = 0; i < param->generic_args.size(); i++)
                if (!UnifyTypeParam(param->generic_args[i].get(), info->genericArgs[i], typeParams, inferred))
                    return false;
            return true;
        }

        if (!param->generic_args.empty())
        {
            const StructInfo* info = arg.llvmType->isStructTy() ? FindStructInfo(arg.llvmType) : nullptr;
            const StructDecl** decl = info && info->genericDecl ? FindSymbol(m_generics.structs, param->name) : nullptr;
            if (!decl || *decl != info->genericDecl || info->genericArgs.size() != param->generic_args.size())
                return true;

            for (size_t i = 0; i < param->generic_args.size(); i++)
                if (!UnifyTypeParam(param->generic_args[i].get(), info->genericArgs[i], typeParams, inferred))
                    return false;
            return true;
        }

        if (std::find(typeParams.begin(), typeParams.end(), param->name) == typeParams.end())
            return true;

        arg.isConst = false;
        auto it = inferred.find(param->name);
        if (it == inferred.end())
        {
            inferred[param->name] = arg;
            return true;
        }

        if (it->second == arg)
            return true;

        Type* a = it->second.llvmType;
        Type* b = arg.llvmType;
        if ((a->isIntegerTy() || a->isFloatingPointTy()) && (b->isIntegerTy() || b->isFloatingPointTy()))
        {
            it->second = PromoteToCommonType(it->second, arg);
            return true;
        }

        if (a->isPointerTy() && b->isPointerTy() && it->second.pointeeType == arg.pointeeType)
        {
            if (it->second.pointerConst.empty())
                it->second = arg;
            return true;
        }

        return false;
    }

    bool InferTypeArguments(
        const ProcDecl* proc,
        const std::vector<TypeInfo>& argTypes,
        int spreadIndex,
        std::vector<TypeInfo>& outTypeArgs
    )
    {
        std::unordered_map<std::string, TypeInfo> inferred;
        const bool hasPack = proc->HasVariadicParam();
        size_t fixedCount = proc->params.size() - (hasPack ? 1 : 0);
        size_t positional = spreadIndex >= 0 ? (size_t)spreadIndex : argTypes.size();

        for (size_t i = 0; i < fixedCount && i < positional; i++)
            if (!UnifyTypeParam(proc->params[i].type.get(), argTypes[i], proc->generic_params, inferred))
                return false;

        if (hasPack)
        {
            const TypeNode* elemNode = proc->params.back().type.get();
            if (spreadIndex >= 0)
            {
                const StructInfo* pack = FindPackInfo(argTypes[spreadIndex]);
                if (!pack || !UnifyTypeParam(elemNode, pack->packElem, proc->generic_params, inferred))
                    return false;
            }
            for (size_t i = fixedCount; i < positional; i++)
                if (!UnifyTypeParam(elemNode, argTypes[i], proc->generic_params, inferred))
                    return false;
        }

        for (const auto& name : proc->generic_params)
        {
            auto it = inferred.find(name);
            if (it == inferred.end())
                return false;
            outTypeArgs.push_back(it->second);
        }
        return true;
    }

    FunctionInfo ResolveGenericSignature(const ProcDecl* proc, const std::vector<TypeInfo>& typeArgs)
    {
        ScopeGuard guard(*this, proc->ns);
        auto savedBindings = std::move(m_generics.typeBindings);
        m_generics.typeBindings = BindTypeParams(proc->generic_params, typeArgs);

        FunctionInfo info;
        info.isVarArg = proc->is_vararg;
        info.sourceName = proc->name;
        info.ns = proc->ns;
        for (const auto& param : proc->params)
        {
            info.paramTypes.push_back(ResolveParamType(param));
            info.defaultValues.push_back(param.default_value.get());
        }
        info.returnType = proc->return_type
            ? ResolveType(proc->return_type.get())
            : TypeInfo(Type::getVoidTy(m_context), false);
        SetPackInfo(info, proc);

        m_generics.typeBindings = std::move(savedBindings);
        return info;
    }

    FunctionInfo InstantiateGenericProc(const ProcDecl* proc, const std::vector<TypeInfo>& typeArgs)
    {
        std::string argKey = MangleTypeArgs(typeArgs);
        auto key = std::make_pair(proc, argKey);

        auto it = m_generics.instances.find(key);
        if (it != m_generics.instances.end())
            return it->second;

        FunctionInfo info = ResolveGenericSignature(proc, typeArgs);

        std::vector<Type*> paramLLVMTypes;
        for (const auto& p : info.paramTypes)
            paramLLVMTypes.push_back(p.llvmType);

        auto* funcType = FunctionType::get(info.returnType.llvmType, paramLLVMTypes, proc->is_vararg);
        std::string symbolName = MangleOverloadName(QualifyName(proc->ns, proc->name) + "<" + argKey + ">", info.paramTypes);
        info.function = Function::Create(funcType, Function::InternalLinkage, symbolName, m_module.get());
        ApplyProcAttributes(info.function, proc, info.returnType.llvmType);

        unsigned idx = 0;
        for (auto& arg : info.function->args())
            arg.setName(proc->params[idx++].name);

        m_generics.instances.emplace(key, info);
        m_generics.pendingInstances.push_back({proc, typeArgs, info});
        return info;
    }

    FunctionInfo InstantiateGenericFunctionValue(Identifier* id, const TypeInfo* expectedType)
    {
        auto* genericSet = FindSymbol(m_generics.procs, id->name);
        if (!genericSet)
            Error("'" + id->name + "' is not a generic function", id->line);
        const std::vector<const ProcDecl*> templates = *genericSet;

        std::vector<TypeInfo> typeArgs;
        for (const auto& arg : id->generic_args)
            typeArgs.push_back(ResolveType(arg.get()));

        const ProcDecl* chosen = nullptr;
        for (const ProcDecl* tmpl : templates)
        {
            if (tmpl->generic_params.size() != typeArgs.size())
                continue;

            if (expectedType && expectedType->functionInfo &&
                !SignaturesConflict(ResolveGenericSignature(tmpl, typeArgs).paramTypes,
                                    expectedType->functionInfo->paramTypes))
                continue;

            if (chosen)
                Error("'" + id->name + "' is overloaded; an explicit target type is needed to select "
                    "which overload to use as a value", id->line);
            chosen = tmpl;
        }

        if (!chosen)
            Error("No overload of generic function '" + id->name + "' matches the given type arguments", id->line);

        std::string failure;
        {
            ScopeGuard guard(*this, chosen->ns);
            failure = CheckGenericConstraints(id->name, chosen->generic_params, chosen->generic_constraints, typeArgs);
        }
        if (!failure.empty())
            Error(failure, id->line);

        return InstantiateGenericProc(chosen, typeArgs);
    }

    void DefineGenericInstanceBodies(void)
    {
        while (!m_generics.pendingInstances.empty())
        {
            PendingInstance inst = std::move(m_generics.pendingInstances.back());
            m_generics.pendingInstances.pop_back();

            m_generics.typeBindings = BindTypeParams(inst.decl->generic_params, inst.typeArgs);
            try
            {
                DefineFunctionBody(inst.decl, inst.info);
            }
            catch (const std::runtime_error& e)
            {
                throw std::runtime_error(std::string(e.what()) + "\n  (while instantiating '"
                    + inst.decl->name + "<" + MangleTypeArgs(inst.typeArgs) + ">')");
            }
            m_generics.typeBindings.clear();
        }
    }

    void DefineFunctionBody(const ProcDecl* proc, const FunctionInfo& funcInfo)
    {
        ScopeGuard guard(*this, proc->ns);
        m_fn = {};
        m_fn.scopes.push_back(Scope{ -1, 0 });
        auto* entry = BasicBlock::Create(m_context, "entry", funcInfo.function);
        m_builder.SetInsertPoint(entry);
        
        unsigned idx = 0;
        for (auto& arg : funcInfo.function->args())
        {
            const Parameter &param = proc->params[idx];
            TypeInfo paramType = funcInfo.paramTypes[idx++];
            std::string name = arg.getName().str() + ".0";
            auto* alloca = m_builder.CreateAlloca(paramType.llvmType, nullptr, name);
            m_builder.CreateStore(&arg, alloca);
            m_fn.locals[name] = Variable(paramType, alloca, IsTopLevelConst(param.type.get()));
        }
        
        GenerateHostingAllocs(proc->body.get());

        m_fn.currentScope = 0;
        m_fn.scopeCount = 0;
        GenerateBlock(proc->body.get(), funcInfo.returnType);
        
        if (!m_builder.GetInsertBlock()->hasTerminator())
        {
            if (funcInfo.returnType.llvmType->isVoidTy())
                m_builder.CreateRetVoid();
            else
                Error("Non-void function '" + proc->name + "' must return a value", proc->line);
        }
    }

    bool IsVariableAccessibleInCurrentScope(const std::string& name)
    {
        int32_t scopeIdx = m_fn.currentScope;
        while (scopeIdx >= 0)
        {
            Scope& scope = m_fn.scopes[scopeIdx];
            if (m_fn.locals.find(name + '.' + std::to_string(scope.id)) != m_fn.locals.end())
                return true;
            scopeIdx = scope.parent;
        }
        return false;
    }

    bool HasInferredDimension(TypeNode* node)
    {
        for (int dim : node->array_dimensions)
            if (dim == -1)
                return true;
        return false;
    }

    TypeInfo ResolveTypeWithInferredSize(TypeNode* node, size_t inferredSize)
    {
        if (node->array_dimensions.size() != 1)
            Error("Array size inference only supports a single dimension", node->line);

        if (node->array_dimensions[0] != -1)
            Error("Array size inference requested but dimension is not inferred", node->line);

        if (node->is_function_type)
        {
            TypeInfo returnType = node->return_type ?
                ResolveType(node->return_type.get()) :
                TypeInfo(Type::getVoidTy(m_context), false);

            FunctionInfo funcInfo;
            funcInfo.isVarArg = false;
            funcInfo.function = nullptr;
            funcInfo.returnType = returnType;

            std::vector<Type*> paramLLVMTypes;
            for (const auto& paramType : node->param_types)
            {
                TypeInfo paramInfo = ResolveType(paramType.get());
                funcInfo.paramTypes.push_back(paramInfo);
                paramLLVMTypes.push_back(paramInfo.llvmType);
            }

            auto* funcType = FunctionType::get(returnType.llvmType, paramLLVMTypes, false);
            Type* arrayType = ArrayType::get(m_builder.getPtrTy(), inferredSize);
            return TypeInfo(arrayType, false, node->is_const, funcType, std::make_shared<FunctionInfo>(funcInfo));
        }

        TypeInfo baseType = ResolveSimpleType(node);
        Type* arrayType = ArrayType::get(baseType.llvmType, inferredSize);
        return TypeInfo(arrayType, baseType.isUnsigned, false, baseType.pointeeType, nullptr, baseType.pointerConst);
    }

    TypeInfo InferExprType(ExprNode* expr, bool storage = false)
    {
        Function* func = m_builder.GetInsertBlock()->getParent();
        auto savedIP = m_builder.saveIP();
        size_t blockCount = func->size();

        BasicBlock* scratch = BasicBlock::Create(m_context, "infer", func);
        m_builder.SetInsertPoint(scratch);
        TypeInfo type = storage ? EvaluateLValue(expr).type : EvaluateRValue(expr).type;
        m_builder.restoreIP(savedIP);

        std::vector<BasicBlock*> generated;
        auto it = func->begin();
        std::advance(it, blockCount);
        for (; it != func->end(); ++it)
            generated.push_back(&*it);

        for (BasicBlock* bb : generated)
            bb->dropAllReferences();
        for (BasicBlock* bb : generated)
            bb->eraseFromParent();

        return type;
    }

    TypeInfo InferExprTypeAnywhere(ExprNode* expr, bool storage)
    {
        if (m_builder.GetInsertBlock() && m_builder.GetInsertBlock()->getParent())
            return InferExprType(expr, storage);

        auto savedIP = m_builder.saveIP();
        Function* temp = Function::Create(FunctionType::get(m_builder.getVoidTy(), false),
            Function::InternalLinkage, "__floof.infer", m_module.get());
        m_builder.SetInsertPoint(BasicBlock::Create(m_context, "entry", temp));
        FunctionState savedFn = std::move(m_fn);
        m_fn = {};
        m_fn.scopes.push_back(Scope{ -1, 0 });
        auto restore = [&]() {
            m_fn = std::move(savedFn);
            temp->eraseFromParent();
            m_builder.restoreIP(savedIP);
        };
        TypeInfo type;
        try
        {
            type = InferExprType(expr, storage);
        }
        catch (...)
        {
            restore();
            throw;
        }
        restore();
        return type;
    }

    TypedValue SizeofValue(SizeofExpr* expr)
    {
        TypeInfo type;
        if (expr->type && (!expr->operand || (!IsValueName(expr->type->name) && IsTypeName(expr->type->name))))
            type = ResolveType(expr->type.get());
        else
            type = InferExprTypeAnywhere(expr->operand.get(), IsLValueNode(expr->operand.get()));
        if (type.llvmType->isVoidTy())
            Error("sizeof of a value with no type", expr->line);
        uint64_t size = m_module->getDataLayout().getTypeAllocSize(type.llvmType);
        return TypedValue(m_builder.getInt64(size), TypeInfo(m_builder.getInt64Ty(), true));
    }

    void GenerateVarDeclHosingAlloc(VarDecl *decl)
    {
        if (IsVariableAccessibleInCurrentScope(decl->name))
            Error("Variable already declared in this scope: " + decl->name, decl->line);

        TypeInfo type;
        
        if (decl->type && HasInferredDimension(decl->type.get()))
        {
            auto* arrInit = AsArrayLiteral(decl->init.get(), nullptr);
            if (!arrInit)
                Error("Array size can only be inferred from an array literal initializer", decl->line);

            type = ResolveTypeWithInferredSize(decl->type.get(), arrInit->fields.size());
        }
        else if (decl->type)
        {
            type = ResolveType(decl->type.get());
        }
        else
            Error("Variable '" + decl->name + "' must have a type", decl->line);

        std::string scopedName = decl->name + '.' + std::to_string(m_fn.currentScope);
        auto* alloca = m_builder.CreateAlloca(type.llvmType, nullptr, scopedName);
        m_fn.locals[scopedName] = Variable(type, alloca, IsTopLevelConst(decl->type.get()));
    }

    void GenerateHostingAllocs(BlockStmt* block)
    {
        ScopeGuard guard(*this, nullptr);
        uint32_t scopeId = m_fn.currentScope;
        for (const auto& stmt : block->statements)
        {
            if (auto* decl = dynamic_cast<VarDecl*>(stmt.get()))
                GenerateVarDeclHosingAlloc(decl);
            else if (auto* s = dynamic_cast<IfStmt*>(stmt.get()))
            {
                m_fn.scopes.push_back(Scope{ (int32_t)scopeId, ++m_fn.scopeCount });
                m_fn.currentScope = m_fn.scopeCount;
                GenerateHostingAllocs(s->then_branch.get());
                if (s->else_branch)
                {
                    m_fn.scopes.push_back(Scope{ (int32_t)scopeId, ++m_fn.scopeCount });
                    m_fn.currentScope = m_fn.scopeCount;
                    GenerateHostingAllocs(s->else_branch.get());
                }
                m_fn.currentScope = scopeId;
            }
            else if (auto* s = dynamic_cast<WhileStmt*>(stmt.get()))
            {
                m_fn.scopes.push_back(Scope{ (int32_t)scopeId, ++m_fn.scopeCount });
                m_fn.currentScope = m_fn.scopeCount;
                GenerateHostingAllocs(s->then_branch.get());
                m_fn.currentScope = scopeId;
            }
            else if (auto* s = dynamic_cast<DoWhileStmt*>(stmt.get()))
            {
                m_fn.scopes.push_back(Scope{ (int32_t)scopeId, ++m_fn.scopeCount });
                m_fn.currentScope = m_fn.scopeCount;
                GenerateHostingAllocs(s->then_branch.get());
                m_fn.currentScope = scopeId;
            }
            else if (auto* s = dynamic_cast<ForStmt*>(stmt.get()))
            {
                m_fn.scopes.push_back(Scope{ (int32_t)scopeId, ++m_fn.scopeCount });
                m_fn.currentScope = m_fn.scopeCount;
                if (s->init_decl)
                    GenerateVarDeclHosingAlloc(s->init_decl.get());
                GenerateHostingAllocs(s->body.get());
                m_fn.currentScope = scopeId;
            }
            else if (auto* s = dynamic_cast<MatchStmt*>(stmt.get()))
            {
                for (auto &c : s->cases)
                {
                    m_fn.scopes.push_back(Scope{ (int32_t)scopeId, ++m_fn.scopeCount });
                    m_fn.currentScope = m_fn.scopeCount;
                    GenerateHostingAllocs(c->body.get());
                }
                m_fn.currentScope = scopeId;
            }
        }
    }
    
    void GenerateBlock(BlockStmt* block, const TypeInfo& returnType)
    {
        ScopeGuard guard(*this, nullptr);
        uint32_t scopeId = m_fn.currentScope;
        for (const auto& stmt : block->statements)
        {
            if (m_builder.GetInsertBlock()->hasTerminator())
                break;

            if (auto* s = dynamic_cast<VarDecl*>(stmt.get()))
                GenerateVarDecl(s);
            else if (auto* s = dynamic_cast<ExprStmt*>(stmt.get()))
                GenerateExprStmt(s);
            else if (auto* s = dynamic_cast<ReturnStmt*>(stmt.get()))
                GenerateReturn(s, returnType);
            else if (auto* s = dynamic_cast<StaticAssertStmt*>(stmt.get()))
                CheckStaticAssert(s);
            else if (auto* s = dynamic_cast<IfStmt*>(stmt.get()))
            {
                m_fn.currentScope = ++m_fn.scopeCount;
                GenerateIf(s, returnType);
                m_fn.currentScope = scopeId;
            }
            else if (auto* s = dynamic_cast<WhileStmt*>(stmt.get()))
            {
                m_fn.currentScope = ++m_fn.scopeCount;
                GenerateWhile(s, returnType);
                m_fn.currentScope = scopeId;
            }
            else if (auto* s = dynamic_cast<DoWhileStmt*>(stmt.get()))
            {
                m_fn.currentScope = ++m_fn.scopeCount;
                GenerateDoWhile(s, returnType);
                m_fn.currentScope = scopeId;
            }
            else if (auto* s = dynamic_cast<ForStmt*>(stmt.get()))
            {
                m_fn.currentScope = ++m_fn.scopeCount;
                GenerateFor(s, returnType);
                m_fn.currentScope = scopeId;
            }
            else if (auto* s = dynamic_cast<BreakStmt*>(stmt.get()))
                GenerateBreak(s);
            else if (auto* s = dynamic_cast<ContinueStmt*>(stmt.get()))
                GenerateContinue(s);
            else if (auto* s = dynamic_cast<FreeStmt*>(stmt.get()))
                GenerateFree(s);
            else if (auto* s = dynamic_cast<MatchStmt*>(stmt.get()))
            {
                GenerateMatch(s, returnType);
                m_fn.currentScope = scopeId;
            }
        }
    }

    void GenerateVarDecl(VarDecl* decl)
    {
        std::string scopedName = decl->name + '.' + std::to_string(m_fn.currentScope);
        Variable& variable = m_fn.locals[scopedName];
        
        if (!decl->init)
        {
            if (variable.type.llvmType->isStructTy())
            {
                const StructInfo* info = FindStructInfo(variable.type.llvmType);
                if (info)
                {
                    StructInit emptyInit;
                    emptyInit.type_name = StructNameFor(variable.type.llvmType);
                    emptyInit.line = decl->line;
                    InitializeStructInPlace(variable.storage, variable.type, &emptyInit);
                }
            }
            return;
        }
        
        if (variable.type.llvmType->isArrayTy())
            if (auto* arrInit = AsArrayLiteral(decl->init.get(), &variable.type))
            {
                InitializeArrayInPlace(variable.storage, variable.type, arrInit);
                return;
            }
        
        if (auto* structInit = dynamic_cast<StructInit*>(decl->init.get()))
            if (variable.type.llvmType->isStructTy())
            {
                InitializeStructInPlace(variable.storage, variable.type, structInit);
                return;
            }
        
        TypedValue initValue = EvaluateRValue(decl->init.get(), &variable.type);
        if (initValue.type != variable.type)
            initValue = CastValue(initValue, variable.type, decl->line);
        m_builder.CreateStore(initValue.value, variable.storage, variable.type.isVolatile);
    }

    void InitializeArrayInPlace(Value* arrayPtr, const TypeInfo& arrayTypeInfo, StructInit* init)
    {
        auto* arrayType = cast<ArrayType>(arrayTypeInfo.llvmType);
        size_t arraySize = arrayType->getNumElements();
        Type* elemLLVMType = arrayType->getElementType();
        
        TypeInfo elementType(elemLLVMType, arrayTypeInfo.isUnsigned);
        
        if (elemLLVMType->isArrayTy())
        {
            elementType.pointeeType = arrayTypeInfo.pointeeType;
            elementType.functionInfo = arrayTypeInfo.functionInfo;
        }
        else if (arrayTypeInfo.functionInfo)
        {
            elementType.pointeeType = arrayTypeInfo.pointeeType;
            elementType.functionInfo = arrayTypeInfo.functionInfo;
        }
        
        if (init->fields.size() < arraySize) {
            uint64_t arrayBytes = m_module->getDataLayout().getTypeAllocSize(arrayType);
            m_builder.CreateMemSet(
                arrayPtr,
                m_builder.getInt8(0),
                arrayBytes,
                MaybeAlign()
            );
            
            for (size_t i = 0; i < init->fields.size(); i++)
            {
                TypedValue elemValue = EvaluateRValue(init->fields[i].value.get(), &elementType);
                if (elemValue.type != elementType)
                    elemValue = CastValue(elemValue, elementType, init->fields[i].value->line);
                
                auto* elemPtr = m_builder.CreateInBoundsGEP(
                    arrayType, arrayPtr,
                    {m_builder.getInt64(0), m_builder.getInt64(i)}
                );
                m_builder.CreateStore(elemValue.value, elemPtr);
            }
        } else {
            for (size_t i = 0; i < arraySize; i++)
            {
                Value* elemValue = (i < init->fields.size())
                    ? CastIfNeeded(EvaluateRValue(init->fields[i].value.get(), &elementType), elementType, init->fields[i].value->line).value
                    : CreateZeroValue(elementType.llvmType);
                
                auto* elemPtr = m_builder.CreateInBoundsGEP(
                    arrayType, arrayPtr,
                    {m_builder.getInt64(0), m_builder.getInt64(i)}
                );
                m_builder.CreateStore(elemValue, elemPtr);
            }
        }
    }

    void InitializeStructInPlace(Value* structPtr, const TypeInfo& structTypeInfo, StructInit* init)
    {
        auto inferred = InferStructInitType(init, &structTypeInfo);
        std::string structName = ResolveStructInitName(init);
        auto it = m_types.structs.find(structName);
        if (it == m_types.structs.end())
            Error("Unknown struct: " + structName, init->line);

        const StructInfo& info = it->second;

        if (info.type != structTypeInfo.llvmType)
            Error("Cannot initialize variable of type '" + StructNameFor(structTypeInfo.llvmType) +
                  "' with an initializer of type '" + structName + "'", init->line);

        if (init->fields.size() > info.fieldIndices.size())
            Error("Too many fields in struct initializer", init->line);

        std::vector<bool> fieldSet(info.type->getNumElements(), false);

        for (unsigned i = 0; i < init->fields.size(); i++)
        {
            const FieldInit& fi = init->fields[i];
            unsigned fieldIdx = ResolveFieldIndex(info, fi, i, init->line);
            const TypeInfo* fieldType = FindFieldTypeAtIndex(info, fieldIdx);
            if (!fieldType)
                Error("Field type not found", init->line);

            TypedValue fieldValue = EvaluateRValue(fi.value.get(), fieldType);
            if (fieldValue.type != *fieldType)
                fieldValue = CastValue(fieldValue, *fieldType, fi.value->line);

            auto* fieldPtr = m_builder.CreateStructGEP(info.type, structPtr, fieldIdx);
            m_builder.CreateStore(fieldValue.value, fieldPtr);
            fieldSet[fieldIdx] = true;
        }

        for (const auto& [name, idx] : info.fieldIndices)
        {
            if (fieldSet[idx])
                continue;

            const TypeInfo* fieldType = FindFieldTypeAtIndex(info, idx);
            auto* fieldPtr = m_builder.CreateStructGEP(info.type, structPtr, idx);

            ExprNode* defaultExpr = nullptr;
            auto defIt = info.fieldDefaults.find(name);
            if (defIt != info.fieldDefaults.end())
                defaultExpr = defIt->second;

            if (defaultExpr)
            {
                TypedValue defValue;
                {
                    ScopeGuard guard(*this, info.ns);
                    defValue = EvaluateRValue(defaultExpr, fieldType);
                }
                if (defValue.type != *fieldType)
                    defValue = CastValue(defValue, *fieldType, 0);
                m_builder.CreateStore(defValue.value, fieldPtr);
            }
            else
                m_builder.CreateStore(CreateZeroValue(fieldType->llvmType), fieldPtr);
        }
    }

    FunctionCallee GetCRuntimeFunction(const char* name, Type* returnType, ArrayRef<Type*> paramTypes)
    {
        return m_module->getOrInsertFunction(name, FunctionType::get(returnType, paramTypes, false));
    }

    TypeInfo PointerToType(TypeNode* node)
    {
        node->pointer_depth++;
        node->pointer_const.push_back(false);
        TypeInfo type = ResolveType(node);
        node->pointer_depth--;
        node->pointer_const.pop_back();
        return type;
    }

    TypedValue EvaluateNew(NewExpr* expr)
    {
        if (expr->type->is_function_type)
            Error("'new' cannot allocate a function type", expr->line);

        TypeInfo elemType = ResolveType(expr->type.get());
        if (elemType.llvmType->isVoidTy())
            Error("'new' cannot allocate void", expr->line);

        TypeInfo ptrType = PointerToType(expr->type.get());
        uint64_t elemSize = m_module->getDataLayout().getTypeAllocSize(elemType.llvmType);

        Value* count = nullptr;
        Value* bytes = m_builder.getInt64(elemSize);
        if (expr->count)
        {
            TypedValue countValue = EvaluateRValue(expr->count.get());
            if (!countValue.type.llvmType->isIntegerTy())
                Error("Array size in 'new' must be an integer", expr->count->line);
            count = m_builder.CreateIntCast(countValue.value, m_builder.getInt64Ty(), !countValue.type.isUnsigned);
            bytes = m_builder.CreateMul(count, bytes);
        }

        FunctionCallee malloc = GetCRuntimeFunction("malloc", m_builder.getPtrTy(), {m_builder.getInt64Ty()});
        Value* memory = m_builder.CreateCall(malloc, {bytes});
        m_builder.CreateMemSet(memory, m_builder.getInt8(0), bytes, MaybeAlign());

        const StructInfo* info = elemType.llvmType->isStructTy() ? FindStructInfo(elemType.llvmType) : nullptr;
        bool hasDefaults = info && std::any_of(info->fieldDefaults.begin(), info->fieldDefaults.end(),
            [](const auto& entry) { return entry.second != nullptr; });
        if (!hasDefaults)
            return TypedValue(memory, ptrType);

        StructInit emptyInit;
        emptyInit.type_name = StructNameFor(elemType.llvmType);
        emptyInit.line = expr->line;

        if (!count)
        {
            InitializeStructInPlace(memory, elemType, &emptyInit);
            return TypedValue(memory, ptrType);
        }

        Function* func = m_builder.GetInsertBlock()->getParent();
        BasicBlock* entryBB = m_builder.GetInsertBlock();
        BasicBlock* condBB = BasicBlock::Create(m_context, "new.cond", func);
        BasicBlock* bodyBB = BasicBlock::Create(m_context, "new.body", func);
        BasicBlock* endBB = BasicBlock::Create(m_context, "new.end", func);

        m_builder.CreateBr(condBB);
        m_builder.SetInsertPoint(condBB);
        PHINode* index = m_builder.CreatePHI(m_builder.getInt64Ty(), 2, "new.i");
        index->addIncoming(m_builder.getInt64(0), entryBB);
        m_builder.CreateCondBr(m_builder.CreateICmpULT(index, count), bodyBB, endBB);

        m_builder.SetInsertPoint(bodyBB);
        Value* elemPtr = m_builder.CreateInBoundsGEP(elemType.llvmType, memory, index);
        InitializeStructInPlace(elemPtr, elemType, &emptyInit);
        index->addIncoming(m_builder.CreateAdd(index, m_builder.getInt64(1)), m_builder.GetInsertBlock());
        m_builder.CreateBr(condBB);

        m_builder.SetInsertPoint(endBB);
        return TypedValue(memory, ptrType);
    }

    void GenerateFree(FreeStmt* stmt)
    {
        TypedValue value = EvaluateRValue(stmt->value.get());
        if (!value.type.llvmType->isPointerTy())
            Error("'free' expects a pointer", stmt->line);

        FunctionCallee free = GetCRuntimeFunction("free", m_builder.getVoidTy(), {m_builder.getPtrTy()});
        m_builder.CreateCall(free, {value.value});
    }

    void GenerateExprStmt(ExprStmt* stmt)
    {
        TypedValue result = EvaluateRValue(stmt->expr.get());

        if (auto* call = dyn_cast_or_null<CallInst>(result.value))
            if (call->doesNotReturn() && !m_builder.GetInsertBlock()->hasTerminator())
                m_builder.CreateUnreachable();
    }

    void GenerateReturn(ReturnStmt* stmt, const TypeInfo& returnType)
    {
        if (stmt->value)
        {
            TypedValue retValue = EvaluateRValue(stmt->value.get(), &returnType);
            if (retValue.type != returnType)
                retValue = CastValue(retValue, returnType, stmt->line);
            m_builder.CreateRet(retValue.value);
        }
        else
        {
            m_builder.CreateRetVoid();
        }
    }

    void GenerateIf(IfStmt* stmt, const TypeInfo& returnType)
    {
        AllowConditionPatterns(stmt->condition.get());
        TypedValue condition = EvaluateRValue(stmt->condition.get());
        condition = EnsureBooleanType(condition, stmt->condition->line);
        
        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* thenBB = BasicBlock::Create(m_context, "if.then", function);
        auto* elseBB = stmt->else_branch ? BasicBlock::Create(m_context, "if.else", function) : nullptr;
        auto* mergeBB = BasicBlock::Create(m_context, "if.end", function);
        
        m_builder.CreateCondBr(condition.value, thenBB, elseBB ? elseBB : mergeBB);
        
        m_builder.SetInsertPoint(thenBB);
        GenerateBlock(stmt->then_branch.get(), returnType);
        if (!m_builder.GetInsertBlock()->hasTerminator())
            m_builder.CreateBr(mergeBB);
        
        if (elseBB)
        {
            m_builder.SetInsertPoint(elseBB);
            m_fn.currentScope = ++m_fn.scopeCount;
            GenerateBlock(stmt->else_branch.get(), returnType);
            if (!m_builder.GetInsertBlock()->hasTerminator())
                m_builder.CreateBr(mergeBB);
        }
        
        m_builder.SetInsertPoint(mergeBB);
    }

    void GenerateWhile(WhileStmt* stmt, const TypeInfo& returnType)
    {
        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* condBB = BasicBlock::Create(m_context, "while.cond", function);
        auto* bodyBB = BasicBlock::Create(m_context, "while.body", function);
        auto* endBB = BasicBlock::Create(m_context, "while.end", function);
        
        LoopContext loopCtx = PushLoop(condBB, endBB);
        
        m_builder.CreateBr(condBB);
        
        m_builder.SetInsertPoint(condBB);
        AllowConditionPatterns(stmt->condition.get());
        TypedValue condition = EvaluateRValue(stmt->condition.get());
        condition = EnsureBooleanType(condition, stmt->condition->line);
        m_builder.CreateCondBr(condition.value, bodyBB, endBB);
        
        m_builder.SetInsertPoint(bodyBB);
        GenerateBlock(stmt->then_branch.get(), returnType);
        if (!m_builder.GetInsertBlock()->hasTerminator())
            m_builder.CreateBr(condBB);
        
        PopLoop(loopCtx);
        m_builder.SetInsertPoint(endBB);
    }

    void GenerateDoWhile(DoWhileStmt* stmt, const TypeInfo& returnType)
    {
        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* bodyBB = BasicBlock::Create(m_context, "dowhile.body", function);
        auto* condBB = BasicBlock::Create(m_context, "dowhile.cond", function);
        auto* endBB  = BasicBlock::Create(m_context, "dowhile.end",  function);

        LoopContext loopCtx = PushLoop(condBB, endBB);

        m_builder.CreateBr(bodyBB);

        m_builder.SetInsertPoint(bodyBB);
        GenerateBlock(stmt->then_branch.get(), returnType);
        if (!m_builder.GetInsertBlock()->hasTerminator())
            m_builder.CreateBr(condBB);

        m_builder.SetInsertPoint(condBB);
        TypedValue condition = EvaluateRValue(stmt->condition.get());
        condition = EnsureBooleanType(condition, stmt->condition->line);
        m_builder.CreateCondBr(condition.value, bodyBB, endBB);

        PopLoop(loopCtx);
        m_builder.SetInsertPoint(endBB);
    }

    void GenerateFor(ForStmt* stmt, const TypeInfo& returnType)
    {
        auto* function = m_builder.GetInsertBlock()->getParent();

        if (stmt->init_decl)
        {
            Variable variable = m_fn.locals[stmt->init_decl->name + '.' + std::to_string(m_fn.currentScope)];
            if (stmt->init_decl->init)
            {
                TypedValue initValue = EvaluateRValue(stmt->init_decl->init.get(), &variable.type);
                if (initValue.type != variable.type)
                    initValue = CastValue(initValue, variable.type, stmt->init_decl->line);
                m_builder.CreateStore(initValue.value, variable.storage);
            }
        }
        else if (stmt->init_expr)
            EvaluateRValue(stmt->init_expr.get());

        auto* condBB = BasicBlock::Create(m_context, "for.cond", function);
        auto* bodyBB = BasicBlock::Create(m_context, "for.body", function);
        auto* incBB  = BasicBlock::Create(m_context, "for.inc",  function);
        auto* endBB  = BasicBlock::Create(m_context, "for.end",  function);

        LoopContext loopCtx = PushLoop(incBB, endBB);
        m_builder.CreateBr(condBB);

        m_builder.SetInsertPoint(condBB);
        if (stmt->condition)
        {
            AllowConditionPatterns(stmt->condition.get());
            TypedValue condition = EvaluateRValue(stmt->condition.get());
            condition = EnsureBooleanType(condition, stmt->condition->line);
            m_builder.CreateCondBr(condition.value, bodyBB, endBB);
        }
        else
            m_builder.CreateBr(bodyBB);

        m_builder.SetInsertPoint(bodyBB);
        GenerateBlock(stmt->body.get(), returnType);
        if (!m_builder.GetInsertBlock()->hasTerminator())
            m_builder.CreateBr(incBB);

        m_builder.SetInsertPoint(incBB);
        if (stmt->increment)
            EvaluateRValue(stmt->increment.get());
        m_builder.CreateBr(condBB);

        PopLoop(loopCtx);
        m_builder.SetInsertPoint(endBB);
    }

    void AllowConditionPatterns(ExprNode* cond)
    {
        auto* b = dynamic_cast<BinaryExpr*>(cond);
        if (!b)
            return;
        if (b->op == TokenType_AndAnd)
        {
            AllowConditionPatterns(b->left.get());
            AllowConditionPatterns(b->right.get());
        }
        else if (b->op == TokenType_Is)
            m_fn.conditionPatterns.insert(b);
    }

    void GenerateBreak(BreakStmt* stmt)
    {
        if (!m_fn.loop.breakTarget)
            Error("'break' outside of loop", stmt->line);
        
        m_builder.CreateBr(m_fn.loop.breakTarget);
        CreateUnreachableBlock();
    }

    void GenerateContinue(ContinueStmt* stmt)
    {
        if (!m_fn.loop.continueTarget)
            Error("'continue' outside of loop", stmt->line);
        
        m_builder.CreateBr(m_fn.loop.continueTarget);
        CreateUnreachableBlock();
    }

    void GenerateMatch(MatchStmt* stmt, const TypeInfo& returnType)
    {
        TypedValue matchValue = EvaluateRValue(stmt->value.get());

        EnumInfo* tagged = TaggedEnumOf(matchValue.type.llvmType);
        const bool inPlace = !tagged && (tagged = TaggedEnumBehind(matchValue.type));
        Value* payload = nullptr;
        if (tagged)
        {
            Value* slot = inPlace ? matchValue.value : SpillToTemporary(matchValue.value, tagged->taggedType);
            payload = m_builder.CreateStructGEP(tagged->taggedType, slot, tagged->payloadIndex);
            matchValue = TypedValue(
                m_builder.CreateLoad(tagged->baseType.llvmType, m_builder.CreateStructGEP(tagged->taggedType, slot, tagged->tagIndex)),
                tagged->baseType);
        }
        std::set<std::string> handled;
        
        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* endBB = BasicBlock::Create(m_context, "match.end", function);
        
        if (stmt->cases.empty())
        {
            m_builder.CreateBr(endBB);
            m_builder.SetInsertPoint(endBB);
            return;
        }
        
        BasicBlock* elseBB = nullptr;
        
        for (const auto& case_stmt : stmt->cases)
        {
            if (case_stmt->is_else)
            {
                elseBB = BasicBlock::Create(m_context, "match.else", function);
                break;
            }
        }
        
        if (stmt->cases[0]->is_else)
            m_builder.CreateBr(elseBB);
        
        BasicBlock* nextCaseBB = nullptr;
        
        for (size_t i = 0; i < stmt->cases.size(); i++)
        {
            const auto& case_stmt = stmt->cases[i];
            
            m_fn.currentScope = ++m_fn.scopeCount;
            
            if (case_stmt->is_else)
            {
                m_builder.SetInsertPoint(elseBB);
                GenerateBlock(case_stmt->body.get(), returnType);
                if (!m_builder.GetInsertBlock()->hasTerminator())
                    m_builder.CreateBr(endBB);
                continue;
            }
            
            if (i > 0 && nextCaseBB && nextCaseBB != elseBB && nextCaseBB != endBB)
                m_builder.SetInsertPoint(nextCaseBB);
            
            auto* caseBB = BasicBlock::Create(m_context, "match.case", function);
            nextCaseBB = (i + 1 < stmt->cases.size() && !stmt->cases[i+1]->is_else)
                ? BasicBlock::Create(m_context, "match.next", function)
                : (elseBB ? elseBB : endBB);
            
            const EnumVariant* variant = nullptr;
            TypedValue caseValue;
            if (tagged)
            {
                auto* access = dynamic_cast<MemberAccess*>(case_stmt->value.get());
                TypeInfo taggedType(tagged->taggedType, false);
                if (!access || !NamesEnum(access) || FindEnumOf(access, &taggedType) != tagged)
                    Error("A case of a match on '" + tagged->shortName + "' must be one of its values, like '" +
                          tagged->shortName + "." + tagged->order[0] + "'", case_stmt->value->line);
                if (!handled.insert(access->member).second)
                    Error("'" + EnumValueName(access) + "' is handled twice in this match", case_stmt->value->line);
                variant = &tagged->variants.at(access->member);
                if (case_stmt->has_bindings && case_stmt->bindings.size() != variant->fields.size())
                    Error("'" + EnumValueName(access) + "' holds " + std::to_string(variant->fields.size()) +
                          " value(s) but the pattern names " + std::to_string(case_stmt->bindings.size()),
                          case_stmt->value->line);
                caseValue = TypedValue(EnumTag(*tagged, access->member), tagged->baseType);
            }
            else
            {
                if (case_stmt->has_bindings)
                    Error("Only a value of an enum whose values hold data can be matched with a pattern like "
                          "'Shape.Circle(radius)'", case_stmt->value->line);
                caseValue = EvaluateRValue(case_stmt->value.get());
                if (caseValue.type != matchValue.type)
                    caseValue = CastValue(caseValue, matchValue.type, case_stmt->value->line);
            }
            
            auto* cond = m_builder.CreateICmpEQ(matchValue.value, caseValue.value);
            m_builder.CreateCondBr(cond, caseBB, nextCaseBB);
            
            m_builder.SetInsertPoint(caseBB);
            if (variant)
                BindPatternValues(case_stmt.get(), *variant, payload, inPlace);
            GenerateBlock(case_stmt->body.get(), returnType);
            if (!m_builder.GetInsertBlock()->hasTerminator())
                m_builder.CreateBr(endBB);
        }

        if (tagged && !elseBB)
        {
            std::string missing;
            for (const auto& value : tagged->order)
                if (!handled.count(value))
                    missing += (missing.empty() ? "" : ", ") + tagged->shortName + "." + value;
            if (!missing.empty())
                Error("match on '" + tagged->shortName + "' does not handle " + missing + "; add the case or an 'else'",
                      stmt->line);
        }
        
        m_builder.SetInsertPoint(endBB);
    }
    
    std::optional<TypedValue> TryEnumTest(BinaryExpr* binary)
    {
        const bool isTest = binary->op == TokenType_Is;
        std::optional<TypedValue> preEvaluated;
        ExprNode* valueNode = nullptr;
        CallExpr* call = nullptr;
        MemberAccess* access = nullptr;
        EnumInfo* info = nullptr;

        std::vector<std::pair<ExprNode*, ExprNode*>> sides = { { binary->right.get(), binary->left.get() } };
        if (!isTest)
            sides.push_back({ binary->left.get(), binary->right.get() });

        for (auto [side, other] : sides)
        {
            call = dynamic_cast<CallExpr*>(side);
            access = dynamic_cast<MemberAccess*>(call ? call->callee.get() : side);
            if (!access || !NamesEnum(access))
                continue;
            auto* id = static_cast<Identifier*>(access->object.get());
            if (id->generic_args.empty() && HasSymbol(m_generics.enums, id->name))
            {
                preEvaluated = EvaluateRValue(other);
                TypeInfo hint = preEvaluated->type;
                if (EnumInfo* behind = TaggedEnumBehind(hint))
                    hint = TypeInfo(behind->taggedType, false);
                info = FindEnumOf(access, &hint);
            }
            else
                info = FindEnumOf(access);
            if (info && info->taggedType)
            {
                valueNode = other;
                break;
            }
            preEvaluated.reset();
        }
        if (!info || !info->taggedType)
        {
            if (isTest)
                Error("'is' tests a value of an enum whose values hold data, like 'shape is Shape.Circle(radius)'",
                      binary->line);
            return std::nullopt;
        }

        const std::string name = EnumValueName(access);
        const EnumVariant& variant = info->variants.at(access->member);

        enum class Arg { Compare, Bind, Skip };
        std::vector<Arg> args;
        bool binds = false;
        if (call)
        {
            if (variant.fields.empty())
                Error("'" + name + "' holds no values, so it is written without '()'", call->line);
            if (call->args.size() != variant.fields.size())
                Error("'" + name + "' holds " + std::to_string(variant.fields.size()) + " value(s) but " +
                      std::to_string(call->args.size()) + " were given; write '" + name +
                      "' without '()' to accept any values", call->line);
            for (size_t i = 0; i < call->args.size(); i++)
            {
                auto* plain = dynamic_cast<Identifier*>(call->args[i].get());
                if (plain && plain->name == "_")
                {
                    args.push_back(Arg::Skip);
                    continue;
                }
                bool byRef = false;
                const Identifier* id = PatternBinding(call->args[i].get(), &byRef);
                if (!isTest)
                {
                    if (plain && id && !IsVariableAccessibleInCurrentScope(id->name) &&
                        !FindSymbol(m_globals.vars, id->name) && !HasSymbol(m_functions.overloads, id->name) &&
                        !HasSymbol(m_generics.procs, id->name))
                        Error("'" + id->name + "' does not exist; '==' compares values, use 'is' to fill in names, "
                              "like 'value is " + name + "(" + id->name + ")'", id->line);
                    args.push_back(Arg::Compare);
                    continue;
                }
                if (id && byRef)
                    Error("Write '&' before the tested value instead, like '&value is " + name + "(" + id->name +
                          ")'; then every name refers to the data in place", id->line);
                if (!id)
                    Error("'is' fills in names, like '" + name + "(value)'; use '==' to compare against values",
                          call->args[i]->line);
                if (IsVariableAccessibleInCurrentScope(id->name))
                    Error("'" + id->name + "' already exists; pick a new name", id->line);
                args.push_back(Arg::Bind);
                binds = true;
            }
        }

        if (binds && !m_fn.conditionPatterns.count(binary))
            Error("A test that fills in names like '" + name + "(...)' can only be an if, while or for "
                  "condition, or part of one joined by '&&'", binary->line);

        TypedValue value = preEvaluated ? *preEvaluated : EvaluateRValue(valueNode);
        const bool behind = value.type.llvmType != info->taggedType && TaggedEnumBehind(value.type) == info;
        if (value.type.llvmType != info->taggedType && !behind)
            Error(std::string(isTest ? "Cannot test '" : "Cannot compare '") + TypeDisplayName(value.type) +
                  "' with '" + name + "'", binary->line);

        Value* slot = behind ? value.value : SpillToTemporary(value.value, info->taggedType);
        Value* tag = m_builder.CreateLoad(info->baseType.llvmType,
            m_builder.CreateStructGEP(info->taggedType, slot, info->tagIndex));
        Value* matched = m_builder.CreateICmpEQ(tag, EnumTag(*info, access->member));

        if (call)
        {
            Value* payload = m_builder.CreateStructGEP(info->taggedType, slot, info->payloadIndex);
            Value* fieldsMatch = m_builder.getTrue();
            for (size_t i = 0; i < call->args.size(); i++)
            {
                if (args[i] == Arg::Skip)
                    continue;
                const TypeInfo& field = variant.fields[i];
                Value* address = m_builder.CreateStructGEP(variant.payload, payload, (unsigned)i);

                if (args[i] == Arg::Compare)
                {
                    if (field.llvmType->isStructTy() || field.llvmType->isArrayTy())
                        Error("'" + name + "' holds a " + TypeDisplayName(field) + " here, which cannot be "
                              "compared; write '_' to accept any value", call->args[i]->line);
                    TypedValue expected = EvaluateRValue(call->args[i].get(), &field);
                    if (expected.type != field)
                        expected = CastValue(expected, field, call->args[i]->line);
                    Value* stored = m_builder.CreateLoad(field.llvmType, address);
                    Value* same = CreateEquality(stored, expected.value, field.llvmType->isFloatingPointTy(), true);
                    fieldsMatch = m_builder.CreateAnd(fieldsMatch, same);
                    continue;
                }

                const std::string& local = PatternBinding(call->args[i].get())->name;
                BindPatternName(local, field, address, behind);
            }
            matched = m_builder.CreateSelect(matched, fieldsMatch, m_builder.getFalse());
        }

        Value* result = binary->op == TokenType_NotEqual ? m_builder.CreateNot(matched) : matched;
        return TypedValue(result, TypeInfo(m_builder.getInt1Ty(), false));
    }

    void BindPatternValues(MatchCase* case_stmt, const EnumVariant& variant, Value* payload, bool inPlace)
    {
        for (size_t i = 0; i < case_stmt->bindings.size(); i++)
        {
            const std::string& name = case_stmt->bindings[i];
            if (name == "_")
                continue;

            std::string scopedName = name + '.' + std::to_string(m_fn.currentScope);
            if (m_fn.locals.count(scopedName))
                Error("'" + name + "' is declared twice in this match case", case_stmt->value->line);

            BindPatternName(name, variant.fields[i], m_builder.CreateStructGEP(variant.payload, payload, (unsigned)i),
                            inPlace);
        }
    }

    TypedValue EvaluateLValue(ExprNode* node)
    {
        if (auto* id = dynamic_cast<Identifier*>(node))
        {
            Variable var = LookupVariable(id->name, id->line);
            TypeInfo type = var.type;
            type.isConst = var.isConst;
            return TypedValue(var.storage, type);
        }
        
        if (auto* unary = dynamic_cast<UnaryExpr*>(node))
        {
            if (unary->op == '*')
            {
                TypedValue ptr = EvaluateRValue(unary->operand.get());
                if (!ptr.type.llvmType->isPointerTy() || !ptr.type.pointeeType)
                    Error("Cannot dereference non-pointer", unary->line);

                if (IsMultiLevelPointer(ptr.type))
                    return TypedValue(ptr.value, PeelPointerLevel(ptr.type));

                bool pointeeIsConst = false;
                std::vector<bool> newPointerConst;
                
                if (ptr.type.pointerConst.size() > 1)
                {
                    pointeeIsConst = ptr.type.pointerConst[0];
                    newPointerConst = std::vector<bool>(
                        ptr.type.pointerConst.begin() + 1, 
                        ptr.type.pointerConst.end()
                    );
                }
                else if (ptr.type.pointerConst.size() == 1)
                    pointeeIsConst = ptr.type.isConst;
                
                TypeInfo derefType(
                    ptr.type.pointeeType, 
                    ptr.type.isUnsigned, 
                    pointeeIsConst,
                    nullptr,
                    nullptr,
                    newPointerConst
                );
                ApplyDerefVolatility(derefType, ptr.type);
                
                return TypedValue(ptr.value, derefType);
            }
        }
        
        if (auto* arr = dynamic_cast<ArrayAccess*>(node))
            return EvaluateArrayAccess(arr);
        
        if (auto* member = dynamic_cast<MemberAccess*>(node))
            return EvaluateMemberAccess(member);

        if (auto* cast = dynamic_cast<CastExpr*>(node))
        {
            TypedValue operand = EvaluateLValue(cast->operand.get());
            TypeInfo targetType = ResolveType(cast->target_type.get());
            return TypedValue(m_builder.CreateBitCast(operand.value, m_builder.getPtrTy()), targetType);
        }
        
        Error("Expression is not an lvalue", node->line);
    }

    TypedValue EvaluateRValue(ExprNode* node, const TypeInfo* expectedType = nullptr)
    {
        if (auto* id = dynamic_cast<Identifier*>(node))
        {
            if (!id->generic_args.empty())
                return MakeFunctionValue(InstantiateGenericFunctionValue(id, expectedType), expectedType, id->line);

            if (const FunctionInfo* chosen = PickFunctionValueOverload(id->name, expectedType, id->line))
                return MakeFunctionValue(*chosen, expectedType, id->line);

            if (auto typeId = TryTypeNameAsValue(id))
                return *typeId;
            
            Variable var = LookupVariable(id->name, id->line);

            // A fixed array decays to a pointer to its first element, unless an array of the same type is expected:
            // then it is copied whole, so arrays can be passed to and returned from functions by value.
            if (var.type.llvmType->isArrayTy() && !(expectedType && expectedType->llvmType == var.type.llvmType))
            {
                auto* arrayType = cast<ArrayType>(var.type.llvmType);
                Value* decayed = m_builder.CreateInBoundsGEP(
                    arrayType, var.storage,
                    {m_builder.getInt64(0), m_builder.getInt64(0)}
                );
                TypeInfo ptrType(
                    m_builder.getPtrTy(), var.type.isUnsigned, var.type.isConst,
                    arrayType->getElementType(), nullptr, {var.type.isConst}
                );
                ApplyAddressVolatility(ptrType, var.type);
                return TypedValue(decayed, ptrType);
            }

            return TypedValue(m_builder.CreateLoad(var.type.llvmType, var.storage, var.type.isVolatile), var.type);
        }
        
        if (auto* num = dynamic_cast<NumberLiteral*>(node))
            return EvaluateNumberLiteral(num);
        
        if (auto* str = dynamic_cast<::StringLiteral*>(node))
            return EvaluateStringLiteral(str);
        
        if (auto* ch = dynamic_cast<CharLiteral*>(node))
        {
            if (ch->value.empty())
                Error("Empty character literal", ch->line);
            
            uint8_t charValue = static_cast<uint8_t>(ch->value[0]);
            auto* val = m_builder.getInt8(charValue);
            return TypedValue(val, TypeInfo(m_builder.getInt8Ty(), false));
        }

        if (auto* boolLit = dynamic_cast<BoolLiteral*>(node))
        {
            auto* val = m_builder.getInt1(boolLit->value);
            return TypedValue(val, TypeInfo(m_builder.getInt1Ty(), false));
        }

        if (dynamic_cast<NullLiteral*>(node))
            return NullValue();

        if (auto* arr = dynamic_cast<ArrayAccess*>(node))
        {
            TypedValue ptr = EvaluateLValue(arr);
            return TypedValue(m_builder.CreateLoad(ptr.type.llvmType, ptr.value, ptr.type.isVolatile), ptr.type);
        }
        
        if (auto* member = dynamic_cast<MemberAccess*>(node))
        {
            if (auto enumValue = TryEnumValue(member, expectedType))
                return *enumValue;
            TypedValue ptr = EvaluateLValue(member);
            return TypedValue(m_builder.CreateLoad(ptr.type.llvmType, ptr.value, ptr.type.isVolatile), ptr.type);
        }

        if (auto* sizeofExpr = dynamic_cast<SizeofExpr*>(node))
            return SizeofValue(sizeofExpr);
        
        if (auto* cast = dynamic_cast<CastExpr*>(node))
            return EvaluateCast(cast);
        
        if (auto* call = dynamic_cast<CallExpr*>(node))
        {
            if (auto value = TryEnumConstruct(call, expectedType))
                return *value;
            return EvaluateFunctionCall(call);
        }
        
        if (auto* arrInit = AsArrayLiteral(node, expectedType))
            return EvaluateArrayInit(arrInit, expectedType);
        
        if (auto* structInit = dynamic_cast<StructInit*>(node))
            return EvaluateStructInit(structInit, expectedType);
        
        if (auto* unary = dynamic_cast<UnaryExpr*>(node))
            return EvaluateUnaryExpr(unary);

        if (auto* incDec = dynamic_cast<IncDecExpr*>(node))
            return EvaluateIncDecExpr(incDec);
        
        if (auto* binary = dynamic_cast<BinaryExpr*>(node))
            return EvaluateBinaryExpr(binary);

        if (auto* ternary = dynamic_cast<TernaryExpr*>(node))
            return EvaluateTernary(ternary, expectedType);

        if (auto* infoExpr = dynamic_cast<TypeinfoExpr*>(node))
            return EvaluateTypeinfo(infoExpr);

        if (auto* typeofExpr = dynamic_cast<TypeofExpr*>(node))
            return EvaluateTypeof(typeofExpr);

        if (auto* newExpr = dynamic_cast<NewExpr*>(node))
            return EvaluateNew(newExpr);

        if (dynamic_cast<SpreadExpr*>(node))
            Error("'..' can only be used on the last argument of a call", node->line);

        Error("Invalid rvalue expression", node->line);
    }

    TypedValue EvaluateNumberLiteral(NumberLiteral* lit)
    {
        switch (lit->type)
        {
            case NumberType::I32:
            {
                int64_t intValue = (int64_t)std::stoull(lit->numeric_part, nullptr, 0);
                auto* val = m_builder.getInt32((int32_t)intValue);
                return TypedValue(val, TypeInfo(m_builder.getInt32Ty(), false));
            }
            case NumberType::U32:
            {
                int64_t intValue = (int64_t)std::stoull(lit->numeric_part, nullptr, 0);
                auto* val = m_builder.getInt32((int32_t)intValue);
                return TypedValue(val, TypeInfo(m_builder.getInt32Ty(), true));
            }
            case NumberType::I64:
            {
                int64_t intValue = (int64_t)std::stoull(lit->numeric_part, nullptr, 0);
                auto* val = m_builder.getInt64(intValue);
                return TypedValue(val, TypeInfo(m_builder.getInt64Ty(), false));
            }
            case NumberType::U64:
            {
                int64_t intValue = (int64_t)std::stoull(lit->numeric_part, nullptr, 0);
                auto* val = m_builder.getInt64(intValue);
                return TypedValue(val, TypeInfo(m_builder.getInt64Ty(), true));
            }
            case NumberType::F32:
            {
                double doubleValue = std::stod(lit->numeric_part);
                auto* val = ConstantFP::get(m_builder.getFloatTy(), (float)doubleValue);
                return TypedValue(val, TypeInfo(m_builder.getFloatTy(), false));
            }
            case NumberType::F64:
            {
                double doubleValue = std::stod(lit->numeric_part);
                auto* val = ConstantFP::get(m_builder.getDoubleTy(), doubleValue);
                return TypedValue(val, TypeInfo(m_builder.getDoubleTy(), false));
            }
        }
        Error("Unknown number literal type", lit->line);
    }

    TypedValue EvaluateStringLiteral(::StringLiteral* lit)
    {
        auto* str = m_builder.CreateGlobalString(lit->value, ".str");
        return TypedValue(str, TypeInfo(llvm::PointerType::getUnqual(m_builder.getContext()), false, true, m_builder.getInt8Ty()));
    }

    TypedValue EvaluateCast(CastExpr *cast)
    {
        TypeInfo targetType = ResolveType(cast->target_type.get());

        auto* member = dynamic_cast<MemberAccess*>(cast->operand.get());
        auto* element = dynamic_cast<ArrayAccess*>(cast->operand.get());
        if (targetType.llvmType->isPointerTy() && (element || (member && !NamesEnum(member))))
        {
            TypedValue place = EvaluateLValue(cast->operand.get());
            if (place.type.llvmType->isArrayTy())
            {
                Value* first = m_builder.CreateInBoundsGEP(place.type.llvmType, place.value,
                    {m_builder.getInt64(0), m_builder.getInt64(0)});
                return TypedValue(first, targetType);
            }
            TypedValue loaded(m_builder.CreateLoad(place.type.llvmType, place.value, place.type.isVolatile), place.type);
            return CastValue(loaded, targetType, cast->line);
        }

        TypedValue operand = EvaluateRValue(cast->operand.get());

        if (IsAnyType(operand.type) && !IsAnyType(targetType))
        {
            if (targetType.llvmType->isVoidTy())
                Error("Cannot cast 'any' to void", cast->line);
            Value* data = m_builder.CreateExtractValue(operand.value, 1);
            return TypedValue(m_builder.CreateLoad(targetType.llvmType, data), targetType);
        }

        if (targetType.functionInfo && !operand.type.functionInfo && targetType.llvmType->isPointerTy())
        {
            if (operand.type.llvmType->isPointerTy())
                return TypedValue(operand.value, targetType);
            if (operand.type.llvmType->isIntegerTy() && !operand.type.llvmType->isIntegerTy(1))
                return TypedValue(m_builder.CreateIntToPtr(operand.value, targetType.llvmType), targetType);
        }

        return CastValue(operand, targetType, cast->line);
    }

    Value* PromoteVarArg(const TypedValue& arg)
    {
        Type* type = arg.value->getType();
        if (type->isFloatTy())
            return m_builder.CreateFPExt(arg.value, m_builder.getDoubleTy());
        if (type->isIntegerTy() && type->getIntegerBitWidth() < 32)
        {
            if (arg.type.isUnsigned || type->isIntegerTy(1))
                return m_builder.CreateZExt(arg.value, m_builder.getInt32Ty());
            return m_builder.CreateSExt(arg.value, m_builder.getInt32Ty());
        }
        return arg.value;
    }

    std::vector<Value*> BuildCallArgs(
        const FunctionInfo& funcInfo,
        const std::vector<TypedValue>& evaluated,
        int spreadIndex,
        uint32_t line
    )
    {
        size_t fixedCount = funcInfo.paramTypes.size() - (funcInfo.hasPack ? 1 : 0);
        size_t positional = spreadIndex >= 0 ? (size_t)spreadIndex : evaluated.size();

        if (spreadIndex >= 0 && !funcInfo.hasPack)
            Error("'..' can only spread into a variadic parameter", line);

        size_t required = fixedCount;
        for (size_t i = 0; i < fixedCount && i < funcInfo.defaultValues.size(); i++)
            if (funcInfo.defaultValues[i])
            {
                required = i;
                break;
            }

        if (positional < required)
            Error("Too few arguments: expected at least "
                + std::to_string(required) + ", got "
                + std::to_string(positional), line);
        if (positional > fixedCount && !funcInfo.isVarArg && !funcInfo.hasPack)
            Error("Too many arguments: expected "
                + std::to_string(fixedCount) + ", got "
                + std::to_string(positional), line);
        if (spreadIndex >= 0 && positional > fixedCount)
            Error("Too many arguments before '..': expected at most "
                + std::to_string(fixedCount), line);

        std::vector<Value*> args;
        for (size_t i = 0; i < fixedCount; i++)
        {
            TypedValue arg;
            if (i < positional)
                arg = evaluated[i];
            else
            {
                if (i >= funcInfo.defaultValues.size() || !funcInfo.defaultValues[i])
                    Error("Missing argument " + std::to_string(i + 1)
                        + " and no default value available", line);
                ScopeGuard guard(*this, funcInfo.ns);
                arg = EvaluateRValue(funcInfo.defaultValues[i]);
            }
            if (arg.type != funcInfo.paramTypes[i])
                arg = CastValue(arg, funcInfo.paramTypes[i], line);
            args.push_back(arg.value);
        }

        if (funcInfo.hasPack)
        {
            if (spreadIndex >= 0)
            {
                const TypedValue& spread = evaluated[spreadIndex];
                if (spread.type != funcInfo.paramTypes.back())
                    Error("Cannot spread a pack of '" + MangleTypeSuffix(FindPackInfo(spread.type)->packElem)
                        + "' into a parameter of '.." + MangleTypeSuffix(funcInfo.packElem) + "'", line);
                args.push_back(spread.value);
            }
            else
            {
                std::vector<TypedValue> rest(evaluated.begin() + std::min(fixedCount, positional), evaluated.end());
                args.push_back(BuildPack(funcInfo, rest, line).value);
            }
        }
        else
        {
            for (size_t i = fixedCount; i < positional; i++)
                args.push_back(PromoteVarArg(evaluated[i]));
        }

        return args;
    }

    TypedValue EvaluateFunctionCall(CallExpr *call)
    {
        int spreadIndex = -1;
        auto evaluateArgs = [&](const std::vector<TypeInfo>* params) -> std::vector<TypedValue>
        {
            std::vector<TypedValue> vals;
            vals.reserve(call->args.size());
            for (size_t i = 0; i < call->args.size(); i++)
            {
                auto* spread = dynamic_cast<SpreadExpr*>(call->args[i].get());
                if (!spread)
                {
                    const TypeInfo* expected = params && i < params->size() ? &(*params)[i] : nullptr;
                    if (expected && FindPackInfo(*expected))
                        expected = nullptr;
                    if (IsAnonymousStructInit(call->args[i].get()) && !AsArrayLiteral(call->args[i].get(), nullptr) && !expected)
                        Error("Cannot tell which struct '{ ... }' is here because the function is overloaded, generic "
                              "or variadic; write its type, e.g. 'Foo{ ... }'", call->args[i]->line);
                    vals.push_back(EvaluateRValue(call->args[i].get(), expected));
                    continue;
                }

                if (i + 1 != call->args.size())
                    Error("A '..' spread must be the last argument", spread->line);
                TypedValue pack = EvaluateRValue(spread->operand.get());
                if (!FindPackInfo(pack.type))
                    Error("Only a variadic parameter can be spread with '..'", spread->line);
                spreadIndex = (int)i;
                vals.push_back(pack);
            }
            return vals;
        };

        if (auto* ident = dynamic_cast<Identifier*>(call->callee.get()))
        {
            if (ident->generic_args.empty() && IsAtomicIntrinsic(ident->name) &&
                !HasSymbol(m_functions.overloads, ident->name) && !HasSymbol(m_generics.procs, ident->name))
                return EvaluateAtomicIntrinsic(ident->name, call);

            if (!ident->generic_args.empty() ||
                HasSymbol(m_functions.overloads, ident->name) || HasSymbol(m_generics.procs, ident->name))
            {
                const std::vector<TypeInfo>* params = nullptr;
                std::vector<TypeInfo> explicitParams;
                if (ident->generic_args.empty() && !HasSymbol(m_generics.procs, ident->name))
                {
                    if (auto* overloads = FindSymbol(m_functions.overloads, ident->name); overloads && overloads->size() == 1)
                        params = &overloads->front().paramTypes;
                }
                else if (!ident->generic_args.empty())
                {
                    if (auto* genericSet = FindSymbol(m_generics.procs, ident->name))
                    {
                        const ProcDecl* only = nullptr;
                        int matches = 0;
                        for (const ProcDecl* tmpl : *genericSet)
                            if (tmpl->generic_params.size() == ident->generic_args.size())
                            {
                                only = tmpl;
                                matches++;
                            }
                        if (matches == 1)
                        {
                            std::vector<TypeInfo> typeArgs;
                            for (const auto& arg : ident->generic_args)
                                typeArgs.push_back(ResolveType(arg.get()));
                            ScopeGuard guard(*this, only->ns);
                            explicitParams = ResolveGenericSignature(only, typeArgs).paramTypes;
                            params = &explicitParams;
                        }
                    }
                }
                auto evaluated = evaluateArgs(params);
                std::vector<TypeInfo> argTypes;
                argTypes.reserve(evaluated.size());
                for (auto& v : evaluated)
                    argTypes.push_back(v.type);

                FunctionInfo func = ResolveCall(ident, argTypes, spreadIndex, call->line);
                auto args = BuildCallArgs(func, evaluated, spreadIndex, call->line);
                Value* result = CreateDirectCall(func, args);
                return TypedValue(result, func.returnType);
            }

            Variable var = LookupVariable(ident->name, ident->line);
            if (!var.type.functionInfo)
                Error("Variable '" + ident->name + "' is not callable", call->line);

            const FunctionInfo& funcInfo = *var.type.functionInfo;
            auto evaluated = evaluateArgs(&funcInfo.paramTypes);
            auto args = BuildCallArgs(funcInfo, evaluated, spreadIndex, call->line);
            Value* funcPtr = m_builder.CreateLoad(var.type.llvmType, var.storage);
            FunctionType* funcType = cast<FunctionType>(var.type.pointeeType);
            auto* result = m_builder.CreateCall(funcType, funcPtr, args);
            return TypedValue(result, funcInfo.returnType);
        }

        TypedValue calleeValue = EvaluateRValue(call->callee.get());
        if (!calleeValue.type.functionInfo)
            Error("Expression is not callable", call->line);

        const FunctionInfo& funcInfo = *calleeValue.type.functionInfo;
        auto evaluated = evaluateArgs(&funcInfo.paramTypes);
        auto args = BuildCallArgs(funcInfo, evaluated, spreadIndex, call->line);
        FunctionType* funcType = cast<FunctionType>(calleeValue.type.pointeeType);
        auto* result = m_builder.CreateCall(funcType, calleeValue.value, args);
        return TypedValue(result, funcInfo.returnType);
    }

    bool IsMultiLevelPointer(const TypeInfo& type) const
    {
        return type.llvmType->isPointerTy() && type.pointerConst.size() > 1 && !type.functionInfo;
    }

    static bool IsAtomicIntrinsic(const std::string& name)
    {
        static const std::set<std::string> names = {
            "atomic_load", "atomic_store", "atomic_exchange", "atomic_compare_exchange",
            "atomic_add", "atomic_sub", "atomic_and", "atomic_or", "atomic_xor", "atomic_fence"};
        return names.count(name) != 0;
    }

    // Sequentially consistent atomics on integers and pointers: atomic_load(p), atomic_store(p, v),
    // atomic_exchange(p, v) and atomic_add/sub/and/or/xor(p, v) return the old value,
    // atomic_compare_exchange(p, expected, desired) returns whether it swapped, atomic_fence().
    TypedValue EvaluateAtomicIntrinsic(const std::string& name, CallExpr* call)
    {
        const auto ordering = AtomicOrdering::SequentiallyConsistent;
        TypeInfo voidType(m_builder.getVoidTy(), false);

        auto expectArgs = [&](size_t n)
        {
            if (call->args.size() != n)
                Error("'" + name + "' takes " + std::to_string(n) + " argument" + (n == 1 ? "" : "s"), call->line);
        };

        if (name == "atomic_fence")
        {
            expectArgs(0);
            m_builder.CreateFence(ordering);
            return TypedValue(nullptr, voidType);
        }

        size_t argCount = name == "atomic_load" ? 1 : name == "atomic_compare_exchange" ? 3 : 2;
        expectArgs(argCount);

        TypedValue ptr = EvaluateRValue(call->args[0].get());
        if (!ptr.type.llvmType->isPointerTy() || !ptr.type.pointeeType)
            Error("The first argument of '" + name + "' must be a pointer", call->line);

        TypeInfo elem = IsMultiLevelPointer(ptr.type)
            ? PeelPointerLevel(ptr.type)
            : TypeInfo(ptr.type.pointeeType, ptr.type.isUnsigned, !ptr.type.pointerConst.empty() && ptr.type.isConst);
        Type* elemType = elem.llvmType;
        bool isInt = elemType->isIntegerTy() && elemType->getIntegerBitWidth() >= 8 &&
                     llvm::isPowerOf2_32(elemType->getIntegerBitWidth());
        if (!isInt && !elemType->isPointerTy())
            Error("'" + name + "' works on integers (not bool) and pointers only", call->line);
        if (name != "atomic_load" && elem.isConst)
            Error("'" + name + "' cannot write through a pointer to const", call->line);

        Align align(m_module->getDataLayout().getTypeStoreSize(elemType));
        TypeInfo valueType = elem;
        valueType.isConst = false;
        auto operand = [&](size_t i)
        {
            return CastIfNeeded(EvaluateRValue(call->args[i].get(), &valueType), valueType, call->args[i]->line).value;
        };

        if (name == "atomic_load")
        {
            LoadInst* load = m_builder.CreateLoad(elemType, ptr.value);
            load->setAtomic(ordering);
            load->setAlignment(align);
            return TypedValue(load, valueType);
        }
        if (name == "atomic_store")
        {
            StoreInst* store = m_builder.CreateStore(operand(1), ptr.value);
            store->setAtomic(ordering);
            store->setAlignment(align);
            return TypedValue(nullptr, voidType);
        }
        if (name == "atomic_compare_exchange")
        {
            Value* expected = operand(1);
            Value* desired = operand(2);
            Value* pair = m_builder.CreateAtomicCmpXchg(ptr.value, expected, desired, align, ordering, ordering);
            return TypedValue(m_builder.CreateExtractValue(pair, 1), TypeInfo(m_builder.getInt1Ty(), false));
        }

        AtomicRMWInst::BinOp op = AtomicRMWInst::Xchg;
        if (name == "atomic_add")
            op = AtomicRMWInst::Add;
        else if (name == "atomic_sub")
            op = AtomicRMWInst::Sub;
        else if (name == "atomic_and")
            op = AtomicRMWInst::And;
        else if (name == "atomic_or")
            op = AtomicRMWInst::Or;
        else if (name == "atomic_xor")
            op = AtomicRMWInst::Xor;
        if (op != AtomicRMWInst::Xchg && !isInt)
            Error("'" + name + "' works on integers only", call->line);
        Value* old = m_builder.CreateAtomicRMW(op, ptr.value, operand(1), align, ordering);
        return TypedValue(old, valueType);
    }

    TypeInfo PeelPointerLevel(const TypeInfo& type)
    {
        std::vector<bool> rest(type.pointerConst.begin(), type.pointerConst.end() - 1);
        TypeInfo inner(m_builder.getPtrTy(), type.isUnsigned, rest.back(), type.pointeeType, nullptr, rest);
        ApplyDerefVolatility(inner, type);
        return inner;
    }

    TypedValue EvaluateArrayAccess(ArrayAccess* access)
    {
        TypedValue index = EvaluateRValue(access->index.get());
        
        if (!index.type.llvmType->isIntegerTy(64))
            index = CastValue(index, TypeInfo(m_builder.getInt64Ty(), false), access->index->line);
        
        TypedValue base = EvaluateLValue(access->array.get());
        Type* baseType = base.type.llvmType;

        if (const StructInfo* pack = FindPackInfo(base.type))
        {
            Value* data = m_builder.CreateLoad(m_builder.getPtrTy(), m_builder.CreateStructGEP(baseType, base.value, 0));
            Value* gep = m_builder.CreateInBoundsGEP(pack->packElem.llvmType, data, index.value);
            return TypedValue(gep, pack->packElem);
        }
        
        if (baseType->isArrayTy())
        {
            Type* elementType = baseType->getArrayElementType();
            Value* gep = m_builder.CreateInBoundsGEP(
                baseType, base.value,
                {m_builder.getInt64(0), index.value}
            );
            
            TypeInfo elemTypeInfo(elementType, base.type.isUnsigned, base.type.isConst);
            elemTypeInfo.isVolatile = base.type.isVolatile;
            elemTypeInfo.pointeeVolatile = base.type.pointeeVolatile;
            
            if (elementType->isArrayTy() || elementType->isPointerTy())
            {
                elemTypeInfo.pointeeType = base.type.pointeeType;
                elemTypeInfo.functionInfo = base.type.functionInfo;
                elemTypeInfo.pointerConst = base.type.pointerConst;
            }
            
            return TypedValue(gep, elemTypeInfo);
        }
        
        if (baseType->isPointerTy())
        {
            if (!base.type.pointeeType)
                Error("Cannot index pointer without pointee type", access->line);

            if (IsMultiLevelPointer(base.type))
            {
                Value* outer = m_builder.CreateLoad(baseType, base.value, base.type.isVolatile);
                Value* slot = m_builder.CreateInBoundsGEP(m_builder.getPtrTy(), outer, index.value);
                return TypedValue(slot, PeelPointerLevel(base.type));
            }

            Value* ptr = m_builder.CreateLoad(baseType, base.value, base.type.isVolatile);
            Value* gep = m_builder.CreateInBoundsGEP(
                base.type.pointeeType, ptr, index.value
            );
            
            TypeInfo elemTypeInfo(base.type.pointeeType, base.type.isUnsigned, base.type.isConst);
            ApplyDerefVolatility(elemTypeInfo, base.type);
            
            if (base.type.pointeeType->isArrayTy() && base.type.functionInfo)
            {
                elemTypeInfo.pointeeType = base.type.pointeeType;
                elemTypeInfo.functionInfo = base.type.functionInfo;
            }
            else if (base.type.pointeeType->isPointerTy() && base.type.functionInfo)
            {
                elemTypeInfo.pointeeType = base.type.functionInfo->function->getFunctionType();
                elemTypeInfo.functionInfo = base.type.functionInfo;
            }
            
            return TypedValue(gep, elemTypeInfo);
        }
        
        Error("Cannot index non-array/non-pointer type", access->line);
    }

    EnumInfo* FindEnumOf(MemberAccess* access, const TypeInfo* hint = nullptr)
    {
        auto* id = dynamic_cast<Identifier*>(access->object.get());
        if (!id || IsValueName(id->name))
            return nullptr;

        EnumInfo* info = nullptr;
        if (const EnumDecl** generic = FindSymbol(m_generics.enums, id->name))
        {
            if (!id->generic_args.empty())
                info = &m_types.enums[InstantiateGenericEnum(id->name, id->generic_args, access->line)];
            else
            {
                info = hint ? TaggedEnumOf(hint->llvmType) : nullptr;
                if (info && info->genericDecl != *generic)
                    Error("'" + id->name + "." + access->member + "' is not a '" + TypeDisplayName(*hint) + "'",
                          access->line);
                if (!info)
                    Error("Cannot tell which '" + id->name + "' is meant by '" + id->name + "." + access->member +
                          "'; use it where its type is known, or write '" + id->name + "<...>." + access->member + "'",
                          access->line);
            }
        }
        else if (id->generic_args.empty())
            info = FindSymbol(m_types.enums, id->name);
        if (info && !info->values.count(access->member))
            Error("Unknown enum value: " + id->name + "." + access->member, access->line);
        return info;
    }

    std::string EnumValueName(MemberAccess* access) const
    {
        return static_cast<Identifier*>(access->object.get())->name + "." + access->member;
    }

    ConstantInt* EnumTag(const EnumInfo& info, const std::string& value) const
    {
        return ConstantInt::get(cast<IntegerType>(info.baseType.llvmType), info.values.at(value), !info.baseType.isUnsigned);
    }

    EnumInfo* TaggedEnumOf(Type* type)
    {
        auto it = m_types.taggedEnums.find(type);
        return it == m_types.taggedEnums.end() ? nullptr : &m_types.enums[it->second];
    }

    EnumInfo* TaggedEnumBehind(const TypeInfo& type)
    {
        if (!type.llvmType->isPointerTy() || !type.pointeeType || type.functionInfo || IsMultiLevelPointer(type))
            return nullptr;
        return TaggedEnumOf(type.pointeeType);
    }

    void BindPatternName(const std::string& name, const TypeInfo& field, Value* address, bool inPlace)
    {
        Function* function = m_builder.GetInsertBlock()->getParent();
        IRBuilder<> entry(&function->getEntryBlock(), function->getEntryBlock().begin());
        std::string scopedName = name + '.' + std::to_string(m_fn.currentScope);
        if (inPlace)
        {
            AllocaInst* slot = entry.CreateAlloca(m_builder.getPtrTy(), nullptr, scopedName + ".addr");
            m_builder.CreateStore(address, slot);
            Variable var(field, slot, false);
            var.byPointer = true;
            m_fn.locals[scopedName] = var;
            return;
        }
        AllocaInst* storage = entry.CreateAlloca(field.llvmType, nullptr, scopedName);
        m_builder.CreateStore(m_builder.CreateLoad(field.llvmType, address), storage);
        m_fn.locals[scopedName] = Variable(field, storage, false);
    }

    bool NamesEnum(MemberAccess* access)
    {
        auto* id = dynamic_cast<Identifier*>(access->object.get());
        if (!id || IsValueName(id->name))
            return false;
        if (HasSymbol(m_generics.enums, id->name))
            return true;
        return id->generic_args.empty() && HasSymbol(m_types.enums, id->name);
    }

    std::optional<TypedValue> TryEnumValue(MemberAccess* access, const TypeInfo* hint = nullptr)
    {
        EnumInfo* info = FindEnumOf(access, hint);
        if (!info)
            return std::nullopt;

        if (!info->taggedType)
        {
            TypeInfo type = info->baseType;
            type.enumName = info->name;
            return TypedValue(EnumTag(*info, access->member), type);
        }

        const EnumVariant& variant = info->variants.at(access->member);
        if (!variant.fields.empty())
            Error("'" + EnumValueName(access) + "' holds " + std::to_string(variant.fields.size()) +
                  " value(s); write '" + EnumValueName(access) + "(...)'", access->line);

        std::vector<Constant*> elements;
        for (unsigned i = 0; i < info->taggedType->getNumElements(); i++)
            elements.push_back(i == info->tagIndex ? EnumTag(*info, access->member)
                                      : Constant::getNullValue(info->taggedType->getElementType(i)));
        return TypedValue(ConstantStruct::get(info->taggedType, elements), TypeInfo(info->taggedType, false));
    }

    std::optional<TypedValue> TryEnumConstruct(CallExpr* call, const TypeInfo* hint = nullptr)
    {
        auto* access = dynamic_cast<MemberAccess*>(call->callee.get());
        if (!access)
            return std::nullopt;
        EnumInfo* info = FindEnumOf(access, hint);
        if (!info)
            return std::nullopt;

        const EnumVariant* variant = info->taggedType ? &info->variants.at(access->member) : nullptr;
        if (!variant || variant->fields.empty())
            Error("'" + EnumValueName(access) + "' holds no values, so it is written without '()'", call->line);
        if (call->args.size() != variant->fields.size())
            Error("'" + EnumValueName(access) + "' holds " + std::to_string(variant->fields.size()) +
                  " value(s) but " + std::to_string(call->args.size()) + " were given", call->line);

        StructType* type = info->taggedType;
        Value* slot = SpillToTemporary(Constant::getNullValue(type), type);
        m_builder.CreateStore(EnumTag(*info, access->member), m_builder.CreateStructGEP(type, slot, info->tagIndex));
        Value* payload = m_builder.CreateStructGEP(type, slot, info->payloadIndex);
        for (size_t i = 0; i < call->args.size(); i++)
        {
            const TypeInfo& field = variant->fields[i];
            TypedValue arg = EvaluateRValue(call->args[i].get(), &field);
            if (arg.type != field)
                arg = CastValue(arg, field, call->args[i]->line);
            m_builder.CreateStore(arg.value, m_builder.CreateStructGEP(variant->payload, payload, (unsigned)i));
        }
        return TypedValue(m_builder.CreateLoad(type, slot), TypeInfo(type, false));
    }

    TypedValue EvaluateMemberAccess(MemberAccess* access)
    {
        if (NamesEnum(access))
            Error("Cannot assign to or take the address of enum value " + access->member, access->line);

        bool inPlace = IsLValueNode(access->object.get());
        TypedValue object = inPlace
            ? EvaluateLValue(access->object.get())
            : EvaluateRValue(access->object.get());

        if (!inPlace && object.type.llvmType->isStructTy())
            object.value = SpillToTemporary(object.value, object.type.llvmType);

        if (object.type.llvmType->isStructTy())
        {
            TypedValue field = StructFieldPointer(object.value, object.type.llvmType, object.type.isConst, access->member, access->line);
            field.type.isVolatile = field.type.isVolatile || object.type.isVolatile;
            return field;
        }

        if (IsStructPointer(object.type))
        {
            if (IsLValueNode(access->object.get()))
                object.value = m_builder.CreateLoad(object.type.llvmType, object.value, object.type.isVolatile);
            TypedValue field = StructFieldPointer(object.value, object.type.pointeeType, object.type.isConst, access->member, access->line);
            field.type.isVolatile = field.type.isVolatile || (!object.type.pointeeVolatile.empty() && object.type.pointeeVolatile[0]);
            return field;
        }

        Error("Member access on non-struct type", access->line);
    }

    Value* SpillToTemporary(Value* value, Type* type)
    {
        Function* func = m_builder.GetInsertBlock()->getParent();
        IRBuilder<> entry(&func->getEntryBlock(), func->getEntryBlock().begin());
        AllocaInst* slot = entry.CreateAlloca(type, nullptr, "temp");
        m_builder.CreateStore(value, slot);
        return slot;
    }

    bool IsLValueNode(ExprNode* node) const
    {
        if (auto* unary = dynamic_cast<UnaryExpr*>(node))
            return unary->op == '*';
        return dynamic_cast<Identifier*>(node) || dynamic_cast<ArrayAccess*>(node) ||
               dynamic_cast<MemberAccess*>(node) || dynamic_cast<CastExpr*>(node);
    }

    bool IsStructPointer(const TypeInfo& type) const
    {
        return type.llvmType->isPointerTy() && type.pointeeType && type.pointeeType->isStructTy() &&
               type.pointerConst.size() <= 1 && !type.functionInfo;
    }

    TypedValue StructFieldPointer(Value* structPtr, Type* structType, bool isConst, const std::string& member, uint32_t line)
    {
        const StructInfo* structInfo = FindStructInfo(structType);
        if (!structInfo)
            Error("Unknown struct type", line);
        
        auto it = structInfo->fieldIndices.find(member);
        if (it == structInfo->fieldIndices.end())
            Error("Unknown member: " + member, line);
        
        TypeInfo fieldType = structInfo->fieldTypes.at(member);
        fieldType.isConst = isConst || fieldType.isConst;

        auto* fieldPtr = m_builder.CreateStructGEP(structType, structPtr, it->second);
        return TypedValue(fieldPtr, fieldType);
    }

    TypedValue EvaluateArrayInit(StructInit* init, const TypeInfo* expectedType)
    {
        size_t arraySize;
        TypeInfo elementType;
        
        if (expectedType && expectedType->llvmType->isArrayTy())
        {
            auto* arrayType = cast<ArrayType>(expectedType->llvmType);
            arraySize = arrayType->getNumElements();
            
            Type* elemLLVMType = arrayType->getElementType();
            elementType = TypeInfo(elemLLVMType, expectedType->isUnsigned);
            
            if (expectedType->functionInfo)
            {
                elementType.pointeeType = expectedType->pointeeType;
                elementType.functionInfo = expectedType->functionInfo;
            }
        }
        else
        {
            if (init->fields.empty())
                Error("Cannot infer array type from empty initializer", init->line);
            
            arraySize = init->fields.size();
            
            elementType = EvaluateRValue(init->fields[0].value.get()).type;
            
            if (auto* firstIdent = dynamic_cast<Identifier*>(init->fields[0].value.get()))
            {
                if (const FunctionInfo* chosen = PickFunctionValueOverload(firstIdent->name, nullptr, firstIdent->line))
                {
                    Function* func = chosen->function;
                    elementType = TypeInfo(
                        func->getType(),
                        false,
                        false,
                        func->getFunctionType(),
                        std::make_shared<FunctionInfo>(*chosen)
                    );
                }
            }
            
            for (size_t i = 1; i < init->fields.size(); i++)
            {
                TypeInfo elemType = EvaluateRValue(init->fields[i].value.get()).type;
                
                if (auto* ident = dynamic_cast<Identifier*>(init->fields[i].value.get()))
                {
                    if (const FunctionInfo* chosen = PickFunctionValueOverload(ident->name, nullptr, ident->line))
                    {
                        Function* func = chosen->function;
                        elemType = TypeInfo(
                            func->getType(),
                            false,
                            false,
                            func->getFunctionType(),
                            std::make_shared<FunctionInfo>(*chosen)
                        );
                    }
                }
                
                elementType = PromoteToCommonType(elementType, elemType);
            }
        }
        
        auto* arrayType = ArrayType::get(elementType.llvmType, arraySize);
        auto* alloca = m_builder.CreateAlloca(arrayType, nullptr, "array_tmp");
        
        TypeInfo arrayTypeInfo(arrayType, elementType.isUnsigned);
        arrayTypeInfo.pointeeType = elementType.pointeeType;
        arrayTypeInfo.functionInfo = elementType.functionInfo;
        
        InitializeArrayInPlace(alloca, arrayTypeInfo, init);
        
        auto* arrayValue = m_builder.CreateLoad(arrayType, alloca);
        return TypedValue(arrayValue, arrayTypeInfo);
    }

    TypedValue EvaluateStructInit(StructInit* init, const TypeInfo* expectedType = nullptr)
    {
        auto inferred = InferStructInitType(init, expectedType);
        std::string structName = ResolveStructInitName(init);
        auto it = m_types.structs.find(structName);
        if (it == m_types.structs.end())
            Error("Unknown struct: " + structName, init->line);
        
        const StructInfo& info = it->second;
        auto* alloca = m_builder.CreateAlloca(info.type, nullptr, "struct_tmp");
        
        InitializeStructInPlace(alloca, TypeInfo(info.type, false), init);
        
        auto* structValue = m_builder.CreateLoad(info.type, alloca);
        return TypedValue(structValue, TypeInfo(info.type, false));
    }

    TypedValue EvaluateTernary(TernaryExpr* ternary, const TypeInfo* expectedType = nullptr)
    {
        TypedValue cond = EvaluateRValue(ternary->condition.get());
        cond = EnsureBooleanType(cond, ternary->condition->line);
        const TypeInfo* hint = expectedType && TaggedEnumOf(expectedType->llvmType) ? expectedType : nullptr;

        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* thenBB = BasicBlock::Create(m_context, "tern.then", function);
        auto* elseBB = BasicBlock::Create(m_context, "tern.else", function);
        auto* endBB = BasicBlock::Create(m_context, "tern.end", function);
        m_builder.CreateCondBr(cond.value, thenBB, elseBB);

        m_builder.SetInsertPoint(thenBB);
        TypedValue thenVal = EvaluateRValue(ternary->then_expr.get(), hint);
        thenBB = m_builder.GetInsertBlock();

        m_builder.SetInsertPoint(elseBB);
        TypedValue elseVal = EvaluateRValue(ternary->else_expr.get(), hint);
        if (elseVal.type != thenVal.type)
            elseVal = CastValue(elseVal, thenVal.type, ternary->else_expr->line);
        elseBB = m_builder.GetInsertBlock();
        m_builder.CreateBr(endBB);

        m_builder.SetInsertPoint(thenBB);
        m_builder.CreateBr(endBB);

        m_builder.SetInsertPoint(endBB);
        auto* phi = m_builder.CreatePHI(thenVal.value->getType(), 2, "tern");
        phi->addIncoming(thenVal.value, thenBB);
        phi->addIncoming(elseVal.value, elseBB);
        return TypedValue(phi, thenVal.type);
    }

    TypedValue EvaluateIncDecExpr(IncDecExpr* incDec)
    {
        const char* opName = incDec->is_increment ? "increment" : "decrement";

        if (!IsLValueNode(incDec->operand.get()))
            Error(std::string("Cannot ") + opName + " a non-lvalue expression", incDec->line);

        TypedValue lhs = EvaluateLValue(incDec->operand.get());
        if (lhs.type.isConst)
            Error(std::string("Cannot ") + opName + " a constant", incDec->line);

        Type* type = lhs.type.llvmType;
        Value* oldValue = m_builder.CreateLoad(type, lhs.value, lhs.type.isVolatile);
        Value* newValue = nullptr;

        if (type->isPointerTy())
        {
            if (!lhs.type.pointeeType)
                Error(std::string("Cannot ") + opName + " an untyped pointer", incDec->line);
            newValue = m_builder.CreateGEP(lhs.type.pointeeType, oldValue,
                m_builder.getInt64(incDec->is_increment ? 1 : -1));
        }
        else if (type->isFloatingPointTy())
        {
            Value* one = llvm::ConstantFP::get(type, 1.0);
            newValue = incDec->is_increment ? m_builder.CreateFAdd(oldValue, one) : m_builder.CreateFSub(oldValue, one);
        }
        else if (type->isIntegerTy() && !type->isIntegerTy(1))
        {
            Value* one = llvm::ConstantInt::get(type, 1);
            newValue = incDec->is_increment ? m_builder.CreateAdd(oldValue, one) : m_builder.CreateSub(oldValue, one);
        }
        else
            Error(std::string("Cannot ") + opName + " a value of this type", incDec->line);

        m_builder.CreateStore(newValue, lhs.value, lhs.type.isVolatile);
        TypeInfo resultType = lhs.type;
        resultType.isConst = false;
        return TypedValue(incDec->is_prefix ? newValue : oldValue, resultType);
    }

    TypeInfo AddressOfType(const TypeInfo& type)
    {
        TypeInfo pointer(m_builder.getPtrTy(), type.isUnsigned, false, type.llvmType, nullptr, {false});
        ApplyAddressVolatility(pointer, type);
        return pointer;
    }

    TypedValue EvaluateUnaryExpr(UnaryExpr* unary)
    {
        if (unary->op == '&')
        {
            TypedValue lval = EvaluateLValue(unary->operand.get());
            return TypedValue(lval.value, AddressOfType(lval.type));
        }
        
        if (unary->op == '*')
        {
            TypedValue ptr = EvaluateRValue(unary->operand.get());
            if (!ptr.type.llvmType->isPointerTy() || !ptr.type.pointeeType)
                Error("Cannot dereference non-pointer", unary->line);

            if (IsMultiLevelPointer(ptr.type))
            {
                TypeInfo inner = PeelPointerLevel(ptr.type);
                return TypedValue(m_builder.CreateLoad(inner.llvmType, ptr.value, inner.isVolatile), inner);
            }

            bool pointeeIsConst = false;
            if (!ptr.type.pointerConst.empty())
                pointeeIsConst = ptr.type.isConst;
            
            TypeInfo pointee(ptr.type.pointeeType, ptr.type.isUnsigned, pointeeIsConst);
            ApplyDerefVolatility(pointee, ptr.type);
            auto* loaded = m_builder.CreateLoad(ptr.type.pointeeType, ptr.value, pointee.isVolatile);
            return TypedValue(loaded, pointee);
        }
        
        if (unary->op == '-')
        {
            TypedValue operand = EvaluateRValue(unary->operand.get());
            Value* result = operand.type.llvmType->isFloatingPointTy()
                ? m_builder.CreateFNeg(operand.value)
                : m_builder.CreateNeg(operand.value);
            return TypedValue(result, operand.type);
        }

        if (unary->op == '!')
        {
            TypedValue cond = EnsureBooleanType(EvaluateRValue(unary->operand.get()), unary->line);
            Value* result = m_builder.CreateNot(cond.value);
            return TypedValue(result, TypeInfo(m_builder.getInt1Ty(), false));
        }

        if (unary->op == '~')
        {
            TypedValue operand = EvaluateRValue(unary->operand.get());
            if (!operand.type.llvmType->isIntegerTy() || operand.type.llvmType->isIntegerTy(1))
                Error("'~' needs an integer", unary->line);
            TypeInfo type = operand.type;
            type.isConst = false;
            return TypedValue(m_builder.CreateNot(operand.value), type);
        }
        
        Error("Unknown unary operator", unary->line);
    }

    TypedValue EvaluateBinaryExpr(BinaryExpr* binary)
    {
        if (binary->op == '=')
        {
            TypedValue lhs = EvaluateLValue(binary->left.get());

            if (lhs.type.isConst)
            {
                if (auto* id = dynamic_cast<Identifier*>(binary->left.get()))
                    Error("Cannot assign to constant variable '" + id->name + "'", binary->line);
                else if (auto* unary = dynamic_cast<UnaryExpr*>(binary->left.get()))
                {
                    if (unary->op == '*')
                        Error("Cannot assign to const-qualified pointee", binary->line);
                }
                else if (auto* member = dynamic_cast<MemberAccess*>(binary->left.get()))
                    Error("Cannot assign to constant member '" + member->member + "'", binary->line);
                else if (dynamic_cast<ArrayAccess*>(binary->left.get()))
                    Error("Cannot assign to constant array element", binary->line);
                else
                    Error("Cannot assign to constant expression", binary->line);
            }
            if (lhs.type.llvmType->isArrayTy() || lhs.type.llvmType->isStructTy())
            {
                bool rhsIsAggregateRValue = dynamic_cast<StructInit*>(binary->right.get()) != nullptr ||
                                            dynamic_cast<CallExpr*>(binary->right.get()) != nullptr ||
                                            dynamic_cast<TernaryExpr*>(binary->right.get()) != nullptr;
                if (auto* member = dynamic_cast<MemberAccess*>(binary->right.get()))
                    rhsIsAggregateRValue |= NamesEnum(member);

                TypedValue rhs = rhsIsAggregateRValue 
                    ? EvaluateRValue(binary->right.get(), &lhs.type)
                    : EvaluateLValue(binary->right.get());
                
                if (rhs.type != lhs.type)
                    Error("Type mismatch in aggregate assignment", binary->line);
                
                if (rhsIsAggregateRValue) {
                    auto* tempAlloca = m_builder.CreateAlloca(rhs.type.llvmType, nullptr, "temp_aggregate");
                    m_builder.CreateStore(rhs.value, tempAlloca);
                    rhs.value = tempAlloca;
                }
                
                uint64_t size = m_module->getDataLayout().getTypeAllocSize(lhs.type.llvmType);
                m_builder.CreateMemCpy(lhs.value, MaybeAlign(), rhs.value, MaybeAlign(), size, lhs.type.isVolatile || rhs.type.isVolatile);
                
                return rhs;
            }

            TypedValue rhs = EvaluateRValue(binary->right.get());
            
            if (rhs.type != lhs.type)
                rhs = CastValue(rhs, lhs.type, binary->line);
            m_builder.CreateStore(rhs.value, lhs.value, lhs.type.isVolatile);
            return rhs;
        }

        if (binary->op == TokenType_PlusEqual || binary->op == TokenType_MinusEqual ||
            binary->op == TokenType_StarEqual || binary->op == TokenType_SlashEqual ||
            binary->op == TokenType_PercentEqual || binary->op == TokenType_AndEqual ||
            binary->op == TokenType_OrEqual || binary->op == TokenType_XorEqual ||
            binary->op == TokenType_LeftShiftEqual || binary->op == TokenType_RightShiftEqual)
        {
            TypedValue lhs = EvaluateLValue(binary->left.get());
            
            if (lhs.type.isConst)
            {
                if (auto* id = dynamic_cast<Identifier*>(binary->left.get()))
                    Error("Cannot assign to constant variable '" + id->name + "'", binary->line);
                else if (auto* member = dynamic_cast<MemberAccess*>(binary->left.get()))
                    Error("Cannot assign to constant member '" + member->member + "'", binary->line);
                else if (dynamic_cast<ArrayAccess*>(binary->left.get()))
                    Error("Cannot assign to constant array element", binary->line);
                else if (dynamic_cast<UnaryExpr*>(binary->left.get()))
                    Error("Cannot assign to constant through pointer dereference", binary->line);
                else
                    Error("Cannot assign to constant expression", binary->line);
            }
            
            TypedValue currentValue(m_builder.CreateLoad(lhs.type.llvmType, lhs.value, lhs.type.isVolatile), lhs.type);
            TypedValue rhs = EvaluateRValue(binary->right.get());
            
            char opChar;
            switch (binary->op)
            {
                case TokenType_PlusEqual:    opChar = '+'; break;
                case TokenType_MinusEqual:   opChar = '-'; break;
                case TokenType_StarEqual:    opChar = '*'; break;
                case TokenType_SlashEqual:   opChar = '/'; break;
                case TokenType_PercentEqual: opChar = '%'; break;
                case TokenType_AndEqual:     opChar = '&'; break;
                case TokenType_OrEqual:      opChar = '|'; break;
                case TokenType_XorEqual:     opChar = '^'; break;
                case TokenType_LeftShiftEqual:  opChar = '<'; break;
                case TokenType_RightShiftEqual: opChar = '>'; break;
                default: Error("Unknown compound assignment operator", binary->line);
            }
            
            if ((binary->op == TokenType_PlusEqual || binary->op == TokenType_MinusEqual) &&
                currentValue.type.llvmType->isPointerTy())
            {
                if (auto result = TryPointerArithmetic(opChar, currentValue, rhs))
                {
                    m_builder.CreateStore(result->value, lhs.value, lhs.type.isVolatile);
                    return *result;
                }
            }
            
            TypeInfo commonType = PromoteToCommonType(currentValue.type, rhs.type);
            currentValue = CastIfNeeded(currentValue, commonType, binary->line);
            rhs = CastIfNeeded(rhs, commonType, binary->line);
            
            const bool isFloat = commonType.llvmType->isFloatingPointTy();
            const bool isUnsigned = commonType.isUnsigned;
            
            Value* result = nullptr;
            switch (opChar)
            {
                case '+': result = isFloat ? m_builder.CreateFAdd(currentValue.value, rhs.value) : m_builder.CreateAdd(currentValue.value, rhs.value); break;
                case '-': result = isFloat ? m_builder.CreateFSub(currentValue.value, rhs.value) : m_builder.CreateSub(currentValue.value, rhs.value); break;
                case '*': result = isFloat ? m_builder.CreateFMul(currentValue.value, rhs.value) : m_builder.CreateMul(currentValue.value, rhs.value); break;
                case '/': result = CreateDivision(currentValue.value, rhs.value, isFloat, isUnsigned); break;
                case '%': result = CreateRemainder(currentValue.value, rhs.value, isFloat, isUnsigned); break;
                case '&': case '|': case '^': case '<': case '>':
                    if (isFloat)
                        Error("Bitwise compound assignment needs integer operands", binary->line);
                    if (opChar == '&')
                        result = m_builder.CreateAnd(currentValue.value, rhs.value);
                    else if (opChar == '|')
                        result = m_builder.CreateOr(currentValue.value, rhs.value);
                    else if (opChar == '^')
                        result = m_builder.CreateXor(currentValue.value, rhs.value);
                    else if (opChar == '<')
                        result = m_builder.CreateShl(currentValue.value, rhs.value);
                    else
                        result = isUnsigned ? m_builder.CreateLShr(currentValue.value, rhs.value) : m_builder.CreateAShr(currentValue.value, rhs.value);
                    break;
                default: Error("Unknown binary operator in compound assignment", binary->line);
            }
            
            TypedValue resultValue(result, commonType);
            
            if (resultValue.type != lhs.type)
                resultValue = CastValue(resultValue, lhs.type, binary->line);
            
            m_builder.CreateStore(resultValue.value, lhs.value, lhs.type.isVolatile);
            return resultValue;
        }

        if (binary->op == TokenType_AndAnd || binary->op == TokenType_OrOr)
            return EvaluateLogicalExpr(binary);

        if (binary->op == TokenType_EqualEqual || binary->op == TokenType_NotEqual || binary->op == TokenType_Is)
            if (auto result = TryEnumTest(binary))
                return *result;

        TypedValue lhs = EvaluateRValue(binary->left.get());
        TypedValue rhs = EvaluateRValue(binary->right.get());

        if (binary->op == '+' || binary->op == '-')
        {
            if (auto result = TryPointerArithmetic(binary->op, lhs, rhs))
                return *result;
        }

        TypeInfo commonType = PromoteToCommonType(lhs.type, rhs.type);
        lhs = CastIfNeeded(lhs, commonType, binary->line);
        rhs = CastIfNeeded(rhs, commonType, binary->line);
        
        const bool isFloat = commonType.llvmType->isFloatingPointTy();
        const bool isUnsigned = commonType.isUnsigned;
        
        Value* result = nullptr;
        TypeInfo resultType = commonType;
        
        switch (binary->op)
        {
            case '+': result = isFloat ? m_builder.CreateFAdd(lhs.value, rhs.value) : m_builder.CreateAdd(lhs.value, rhs.value); break;
            case '-': result = isFloat ? m_builder.CreateFSub(lhs.value, rhs.value) : m_builder.CreateSub(lhs.value, rhs.value); break;
            case '*': result = isFloat ? m_builder.CreateFMul(lhs.value, rhs.value) : m_builder.CreateMul(lhs.value, rhs.value); break;
            case '/': result = CreateDivision(lhs.value, rhs.value, isFloat, isUnsigned); break;
            case '%': result = CreateRemainder(lhs.value, rhs.value, isFloat, isUnsigned); break;
            case '&': 
                if (isFloat)
                    Error("Bitwise AND not supported on floating-point types", binary->line);
                result = m_builder.CreateAnd(lhs.value, rhs.value); 
                break;
            case '|': 
                if (isFloat)
                    Error("Bitwise OR not supported on floating-point types", binary->line);
                result = m_builder.CreateOr(lhs.value, rhs.value); 
                break;
            case '^': 
                if (isFloat)
                    Error("Bitwise XOR not supported on floating-point types", binary->line);
                result = m_builder.CreateXor(lhs.value, rhs.value); 
                break;
            case TokenType_LeftShift:
                if (isFloat)
                    Error("Left shift not supported on floating-point types", binary->line);
                result = m_builder.CreateShl(lhs.value, rhs.value); 
                break;
            case TokenType_RightShift:
                if (isFloat)
                    Error("Right shift not supported on floating-point types", binary->line);
                result = isUnsigned ? m_builder.CreateLShr(lhs.value, rhs.value) : m_builder.CreateAShr(lhs.value, rhs.value);
                break;
            case TokenType_EqualEqual: result = CreateEquality(lhs.value, rhs.value, isFloat, true); resultType = TypeInfo(m_builder.getInt1Ty(), false); break;
            case TokenType_NotEqual: result = CreateEquality(lhs.value, rhs.value, isFloat, false); resultType = TypeInfo(m_builder.getInt1Ty(), false); break;
            case '<': result = CreateComparison(lhs.value, rhs.value, isFloat, isUnsigned, CmpInst::ICMP_SLT, CmpInst::ICMP_ULT, CmpInst::FCMP_OLT); resultType = TypeInfo(m_builder.getInt1Ty(), false); break;
            case TokenType_LessEqual: result = CreateComparison(lhs.value, rhs.value, isFloat, isUnsigned, CmpInst::ICMP_SLE, CmpInst::ICMP_ULE, CmpInst::FCMP_OLE); resultType = TypeInfo(m_builder.getInt1Ty(), false); break;
            case '>': result = CreateComparison(lhs.value, rhs.value, isFloat, isUnsigned, CmpInst::ICMP_SGT, CmpInst::ICMP_UGT, CmpInst::FCMP_OGT); resultType = TypeInfo(m_builder.getInt1Ty(), false); break;
            case TokenType_GreaterEqual: result = CreateComparison(lhs.value, rhs.value, isFloat, isUnsigned, CmpInst::ICMP_SGE, CmpInst::ICMP_UGE, CmpInst::FCMP_OGE); resultType = TypeInfo(m_builder.getInt1Ty(), false); break;
            default: Error("Unknown binary operator", binary->line);
        }
        
        return TypedValue(result, resultType);
    }

    TypedValue EvaluateLogicalExpr(BinaryExpr* binary)
    {
        const bool isAnd = binary->op == TokenType_AndAnd;

        TypedValue lhs = EnsureBooleanType(EvaluateRValue(binary->left.get()), binary->line);

        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* lhsBB = m_builder.GetInsertBlock();
        auto* rhsBB = BasicBlock::Create(m_context, isAnd ? "and.rhs" : "or.rhs", function);
        auto* endBB = BasicBlock::Create(m_context, isAnd ? "and.end" : "or.end", function);

        if (isAnd)
            m_builder.CreateCondBr(lhs.value, rhsBB, endBB);
        else
            m_builder.CreateCondBr(lhs.value, endBB, rhsBB);

        m_builder.SetInsertPoint(rhsBB);
        TypedValue rhs = EnsureBooleanType(EvaluateRValue(binary->right.get()), binary->line);
        rhsBB = m_builder.GetInsertBlock();
        m_builder.CreateBr(endBB);

        m_builder.SetInsertPoint(endBB);
        auto* phi = m_builder.CreatePHI(m_builder.getInt1Ty(), 2, isAnd ? "and" : "or");
        phi->addIncoming(m_builder.getInt1(!isAnd), lhsBB);
        phi->addIncoming(rhs.value, rhsBB);

        return TypedValue(phi, TypeInfo(m_builder.getInt1Ty(), false));
    }

    std::optional<TypedValue> TryPointerArithmetic(char op, TypedValue& lhs, TypedValue& rhs)
    {
        if (lhs.type.llvmType->isPointerTy() && rhs.type.llvmType->isIntegerTy())
        {
            rhs = CastIfNeeded(rhs, TypeInfo(m_builder.getInt64Ty(), false));
            Value* offset = (op == '+') ? rhs.value : m_builder.CreateNeg(rhs.value);
            Value* result = m_builder.CreateGEP(lhs.type.pointeeType, lhs.value, offset);
            return TypedValue(result, lhs.type);
        }
        
        if (lhs.type.llvmType->isIntegerTy() && rhs.type.llvmType->isPointerTy() && op == '+')
        {
            lhs = CastIfNeeded(lhs, TypeInfo(m_builder.getInt64Ty(), false));
            Value* result = m_builder.CreateGEP(rhs.type.pointeeType, rhs.value, lhs.value);
            return TypedValue(result, rhs.type);
        }
        
        if (lhs.type.llvmType->isPointerTy() && rhs.type.llvmType->isPointerTy() && op == '-')
        {
            Value* lhsInt = m_builder.CreatePtrToInt(lhs.value, m_builder.getInt64Ty());
            Value* rhsInt = m_builder.CreatePtrToInt(rhs.value, m_builder.getInt64Ty());
            Value* diff = m_builder.CreateSub(lhsInt, rhsInt);
            return TypedValue(diff, TypeInfo(m_builder.getInt64Ty(), false));
        }
        
        return std::nullopt;
    }
    
    void ResolveArrayDims(TypeNode* node)
    {
        for (size_t i = 0; i < node->array_dimensions.size(); i++)
        {
            if (node->array_dimensions[i] != -2)
                continue;
            TypedValue size = EvaluateConstantExpr(node->dimension_exprs[i].get());
            auto* constant = llvm::dyn_cast<ConstantInt>(size.value);
            if (!constant)
                Error("Array size must be a constant integer", node->line);
            int64_t value = size.type.isUnsigned ? (int64_t)constant->getZExtValue() : constant->getSExtValue();
            if (value < 0 || value > INT32_MAX)
                Error("Array size must be between 0 and " + std::to_string(INT32_MAX) + ", got " + std::to_string(value), node->line);
            node->array_dimensions[i] = (int)value;
        }
    }

    TypeInfo ResolveType(TypeNode* node)
    {
        TypeInfo type = ResolveTypeBase(node);
        bool mentionsVolatile = node->is_volatile;
        for (bool v : node->pointer_volatile)
            mentionsVolatile = mentionsVolatile || v;
        if (!mentionsVolatile || node->is_function_type)
            return type;

        std::vector<bool> levels;
        levels.push_back(node->is_volatile);
        for (int i = 0; i < node->pointer_depth; i++)
            levels.push_back(i < (int)node->pointer_volatile.size() && node->pointer_volatile[i]);
        type.isVolatile = levels.back();
        type.pointeeVolatile.assign(levels.rbegin() + 1, levels.rend());
        return type;
    }

    static void ApplyDerefVolatility(TypeInfo& target, const TypeInfo& pointer)
    {
        target.isVolatile = !pointer.pointeeVolatile.empty() && pointer.pointeeVolatile[0];
        if (pointer.pointeeVolatile.size() > 1)
            target.pointeeVolatile.assign(pointer.pointeeVolatile.begin() + 1, pointer.pointeeVolatile.end());
        else
            target.pointeeVolatile.clear();
    }

    static void ApplyAddressVolatility(TypeInfo& pointer, const TypeInfo& target)
    {
        pointer.isVolatile = false;
        pointer.pointeeVolatile.clear();
        if (!target.isVolatile && std::find(target.pointeeVolatile.begin(), target.pointeeVolatile.end(), true) == target.pointeeVolatile.end())
            return;
        pointer.pointeeVolatile.push_back(target.isVolatile);
        pointer.pointeeVolatile.insert(pointer.pointeeVolatile.end(), target.pointeeVolatile.begin(), target.pointeeVolatile.end());
    }

    TypeInfo ResolveTypeBase(TypeNode* node)
    {
        ResolveArrayDims(node);
        if (node->is_function_type)
        {
            TypeInfo returnType = node->return_type ?
                ResolveType(node->return_type.get()) :
                TypeInfo(Type::getVoidTy(m_context), false);
            
            FunctionInfo funcInfo;
            funcInfo.isVarArg = false;
            funcInfo.function = nullptr;

            std::vector<Type*> paramLLVMTypes;
            for (const auto& paramType : node->param_types)
            {
                TypeInfo paramInfo = ResolveType(paramType.get());
                funcInfo.paramTypes.push_back(paramInfo);
                paramLLVMTypes.push_back(paramInfo.llvmType);
            }

            funcInfo.returnType = returnType;
            
            auto* funcType = FunctionType::get(returnType.llvmType, paramLLVMTypes, false);
            auto* funcPtrType = m_builder.getPtrTy();

            if (!node->array_dimensions.empty())
            {
                Type* arrayType = funcPtrType;
                for (size_t dim : node->array_dimensions)
                    arrayType = ArrayType::get(arrayType, dim);
                return TypeInfo(arrayType, false, node->is_const, funcType, std::make_shared<FunctionInfo>(funcInfo));
            }

            return TypeInfo(funcPtrType, false, node->is_const, funcType, std::make_shared<FunctionInfo>(funcInfo));
        }
        
        if (!node->array_dimensions.empty())
        {
            TypeInfo baseType = ResolveSimpleType(node);
            Type* type = baseType.llvmType;
            for (size_t dim : node->array_dimensions)
                type = ArrayType::get(type, dim);
            return TypeInfo(type, baseType.isUnsigned, false, baseType.pointeeType, nullptr, baseType.pointerConst);
        }
        
        return ResolveSimpleType(node);
    }

    // Whether the variable itself is read-only: `const i32 x` or `char* const p`, but not `const char* s`.
    static bool IsTopLevelConst(const TypeNode* t)
    {
        if (!t)
            return false;
        if (t->pointer_depth > 0)
            return !t->pointer_const.empty() && t->pointer_const.back();
        return t->is_const;
    }

    TypeInfo ApplyPointerDepth(TypeInfo base, TypeNode* node)
    {
        if (node->pointer_depth <= 0)
            return base;

        Type* pointeeType = base.llvmType->isVoidTy() ? m_builder.getInt8Ty() : base.llvmType;

        std::vector<bool> ptrConst = node->pointer_const;
        bool topLevelConst = !ptrConst.empty() ? ptrConst.back() : false;

        return TypeInfo(m_builder.getPtrTy(), base.isUnsigned, topLevelConst, pointeeType, nullptr, ptrConst);
    }

    TypeInfo ResolveAliasedType(TypeNode* useNode, AliasDecl* alias)
    {
        if (std::find(m_types.aliasResolutionStack.begin(), m_types.aliasResolutionStack.end(), alias->name) != m_types.aliasResolutionStack.end())
        {
            std::string cycle;
            for (const auto& n : m_types.aliasResolutionStack)
                cycle += n + " -> ";
            cycle += alias->name;
            Error("Circular type alias detected: " + cycle, useNode->line);
        }

        m_types.aliasResolutionStack.push_back(alias->name);
        TypeInfo resolved;
        try
        {
            ScopeGuard guard(*this, alias->ns);
            resolved = ResolveType(alias->target.get());
        }
        catch (...)
        {
            m_types.aliasResolutionStack.pop_back();
            throw;
        }
        m_types.aliasResolutionStack.pop_back();

        resolved = ApplyPointerDepth(resolved, useNode);

        if (useNode->is_const)
            resolved.isConst = true;

        return resolved;
    }

    TypeInfo ResolveSimpleType(TypeNode* node)
    {
        Type* baseType = nullptr;
        bool isUnsigned = false;

        if (node->generic_args.empty())
        {
            auto bindingIt = m_generics.typeBindings.find(node->name);
            if (bindingIt != m_generics.typeBindings.end())
            {
                TypeInfo bound = ApplyPointerDepth(bindingIt->second, node);
                if (node->is_const)
                    bound.isConst = true;
                return bound;
            }

            baseType = GetBuiltinType(node->name, isUnsigned);
        }
        else if (HasSymbol(m_generics.enums, node->name))
            baseType = m_types.enums[InstantiateGenericEnum(node->name, node->generic_args, node->line)].taggedType;
        else
            baseType = m_types.structs[InstantiateGenericStruct(node->name, node->generic_args, node->line)].type;
        
        if (!baseType)
        {
            if (StructInfo* info = FindSymbol(m_types.structs, node->name))
                baseType = info->type;
        }
        
        if (!baseType)
        {
            if (EnumInfo* info = FindSymbol(m_types.enums, node->name))
            {
                baseType = info->taggedType ? info->taggedType : info->baseType.llvmType;
                isUnsigned = info->taggedType ? false : info->baseType.isUnsigned;
                if (!info->taggedType && node->pointer_depth == 0)
                {
                    TypeInfo type(baseType, isUnsigned, node->is_const, nullptr, nullptr, {});
                    type.enumName = info->name;
                    return type;
                }
            }
        }

        if (!baseType)
        {
            if (AliasDecl** alias = FindSymbol(m_types.aliases, node->name))
                return ResolveAliasedType(node, *alias);
        }

        if (!baseType && HasSymbol(m_generics.structs, node->name))
            Error("Generic struct '" + node->name + "' requires type arguments", node->line);

        if (!baseType && HasSymbol(m_generics.enums, node->name))
            Error("Generic enum '" + node->name + "' requires type arguments", node->line);

        if (!baseType)
            Error("Unknown type: " + node->name + LookupHint(node->name), node->line);
        
        if (node->pointer_depth > 0)
        {
            Type* pointeeType = baseType->isVoidTy() ? m_builder.getInt8Ty() : baseType;
            
            std::vector<bool> ptrConst = node->pointer_const;
            bool topLevelConst = !ptrConst.empty() ? ptrConst.back() : false;
            
            return TypeInfo(m_builder.getPtrTy(), isUnsigned, topLevelConst, pointeeType, nullptr, ptrConst);
        }
        
        return TypeInfo(baseType, isUnsigned, node->is_const, nullptr, nullptr, {});
    }

    Type* GetBuiltinType(const std::string& name, bool& outIsUnsigned)
    {
        static const std::unordered_map<std::string, std::function<Type*(IRBuilder<>&)>> typeMap = {
            {"void", [](auto& b) { return b.getVoidTy(); }},
            {"bool", [](auto& b) { return b.getInt1Ty(); }},
            {"char", [](auto& b) { return b.getInt8Ty(); }},
            {"i8", [](auto& b) { return b.getInt8Ty(); }},
            {"i16", [](auto& b) { return b.getInt16Ty(); }},
            {"i32", [](auto& b) { return b.getInt32Ty(); }},
            {"i64", [](auto& b) { return b.getInt64Ty(); }},
            {"u8", [](auto& b) { return b.getInt8Ty(); }},
            {"u16", [](auto& b) { return b.getInt16Ty(); }},
            {"u32", [](auto& b) { return b.getInt32Ty(); }},
            {"u64", [](auto& b) { return b.getInt64Ty(); }},
            {"usize", [](auto& b) { return b.getInt64Ty(); }},
            {"ssize", [](auto& b) { return b.getInt64Ty(); }},
            {"f32", [](auto& b) { return b.getFloatTy(); }},
            {"f64", [](auto& b) { return b.getDoubleTy(); }},
            {"typeid", [](auto& b) { return b.getInt64Ty(); }}
        };
        
        auto it = typeMap.find(name);
        if (it != typeMap.end())
        {
            outIsUnsigned = (name[0] == 'u' && name != "void") || name == "typeid";
            return it->second(m_builder);
        }
        
        outIsUnsigned = false;
        return nullptr;
    }
    
    TypedValue NullValue()
    {
        return TypedValue(ConstantPointerNull::get(m_builder.getPtrTy()),
            TypeInfo(m_builder.getPtrTy(), false, false, m_builder.getInt8Ty(), nullptr, {false}));
    }

    TypedValue CastValue(TypedValue value, TypeInfo targetType, uint32_t line = 0)
    {
        if (value.type == targetType)
            return TypedValue(value.value, targetType);

        if (IsAnyType(targetType))
            return IsAnyType(value.type) ? TypedValue(value.value, targetType) : BoxAny(value, line);
        
        Type* fromType = value.type.llvmType;
        Type* toType = targetType.llvmType;

        if (targetType.functionInfo && !value.type.functionInfo)
        {
            if (isa<ConstantPointerNull>(value.value))
                return TypedValue(value.value, targetType);
            Error("Cannot assign non-function pointer to function pointer", line);
        }

        if ((fromType->isStructTy() || fromType->isArrayTy()) && fromType == toType)
            return TypedValue(value.value, targetType);

        if (fromType->isPointerTy() && toType->isPointerTy())
        {
            if (value.type.pointeeType == targetType.pointeeType)
                return TypedValue(value.value, targetType);
            return TypedValue(m_builder.CreateBitCast(value.value, toType), targetType);
        }
        
        if (fromType->isIntegerTy() && toType->isIntegerTy())
        {
            unsigned fromBits = fromType->getIntegerBitWidth();
            unsigned toBits = toType->getIntegerBitWidth();
            
            if (fromBits < toBits)
            {
                Value* result = (fromBits == 1 || value.type.isUnsigned)
                    ? m_builder.CreateZExt(value.value, toType)
                    : m_builder.CreateSExt(value.value, toType);
                return TypedValue(result, targetType);
            }
            else if (fromBits > toBits)
            {
                return TypedValue(m_builder.CreateTrunc(value.value, toType), targetType);
            }
            return TypedValue(value.value, targetType);
        }
        
        if (fromType->isFloatingPointTy() && toType->isFloatingPointTy())
        {
            unsigned fromBits = fromType->getPrimitiveSizeInBits();
            unsigned toBits = toType->getPrimitiveSizeInBits();
            
            Value* result = (fromBits < toBits)
                ? m_builder.CreateFPExt(value.value, toType)
                : (fromBits > toBits)
                    ? m_builder.CreateFPTrunc(value.value, toType)
                    : value.value;
            return TypedValue(result, targetType);
        }
        
        if (fromType->isIntegerTy() && toType->isFloatingPointTy())
        {
            Value* result = (fromType->isIntegerTy(1) || value.type.isUnsigned)
                ? m_builder.CreateUIToFP(value.value, toType)
                : m_builder.CreateSIToFP(value.value, toType);
            return TypedValue(result, targetType);
        }
        
        if (fromType->isFloatingPointTy() && toType->isIntegerTy())
        {
            Value* result = targetType.isUnsigned
                ? m_builder.CreateFPToUI(value.value, toType)
                : m_builder.CreateFPToSI(value.value, toType);
            return TypedValue(result, targetType);
        }

        if (fromType->isIntegerTy() && toType->isPointerTy())
        {
            Type* intPtr = m_module->getDataLayout().getIntPtrType(toType);
            Value* wide = value.type.isUnsigned || fromType->isIntegerTy(1)
                ? m_builder.CreateZExtOrTrunc(value.value, intPtr)
                : m_builder.CreateSExtOrTrunc(value.value, intPtr);
            return TypedValue(m_builder.CreateIntToPtr(wide, toType), targetType);
        }

        if (fromType->isPointerTy() && toType->isIntegerTy())
            return TypedValue(m_builder.CreatePtrToInt(value.value, toType), targetType);
        
        Error("Cannot cast between incompatible types", line);
    }
    
    TypeInfo PromoteToCommonType(const TypeInfo& left, const TypeInfo& right)
    {
        Type* leftType = left.llvmType;
        Type* rightType = right.llvmType;
        
        if (leftType->isFloatingPointTy() || rightType->isFloatingPointTy())
        {
            if (leftType->isFloatingPointTy() && rightType->isFloatingPointTy())
            {
                return (leftType->getPrimitiveSizeInBits() >= rightType->getPrimitiveSizeInBits())
                    ? left : right;
            }
            return leftType->isFloatingPointTy() ? left : right;
        }
        
        if (leftType->isIntegerTy() && rightType->isIntegerTy())
        {
            unsigned leftBits = leftType->getIntegerBitWidth();
            unsigned rightBits = rightType->getIntegerBitWidth();
            
            if (leftBits == rightBits)
                return (left.isUnsigned != right.isUnsigned && left.isUnsigned) ? left : right;
            
            return (leftBits > rightBits) ? left : right;
        }

        if (leftType->isPointerTy() && rightType->isIntegerTy())
            return left;
        if (leftType->isIntegerTy() && rightType->isPointerTy())
            return right;
        
        return left;
    }

    TypedValue CastIfNeeded(TypedValue value, const TypeInfo& targetType, uint32_t line = 0)
    {
        return (value.type != targetType) ? CastValue(value, targetType, line) : value;
    }

    TypedValue EnsureBooleanType(TypedValue value, uint32_t line = 0)
    {
        Type* type = value.type.llvmType;

        if (type->isIntegerTy(1))
            return value;

        if (type->isIntegerTy())
        {
            Value* cmp = m_builder.CreateICmpNE(value.value, ConstantInt::get(type, 0));
            return TypedValue(cmp, TypeInfo(m_builder.getInt1Ty(), false));
        }

        if (type->isFloatingPointTy())
        {
            Value* cmp = m_builder.CreateFCmpUNE(value.value, ConstantFP::get(type, 0.0));
            return TypedValue(cmp, TypeInfo(m_builder.getInt1Ty(), false));
        }

        if (type->isPointerTy())
        {
            Value* cmp = m_builder.CreateICmpNE(
                value.value, ConstantPointerNull::get(cast<PointerType>(type)));
            return TypedValue(cmp, TypeInfo(m_builder.getInt1Ty(), false));
        }

        Error("Cannot convert type to boolean", line);
    }
    
    Variable LookupVariable(const std::string& name, uint32_t line = 0)
    {
        int32_t scopeIdx = m_fn.currentScope;
        while (scopeIdx >= 0)
        {
            Scope& scope = m_fn.scopes[scopeIdx];
            std::string scopedName = name + '.' + std::to_string(scope.id);
            if (m_fn.locals.find(scopedName) != m_fn.locals.end())
            {
                Variable var = m_fn.locals[scopedName];
                if (var.byPointer)
                {
                    var.storage = m_builder.CreateLoad(m_builder.getPtrTy(), var.storage, name + ".addr");
                    var.byPointer = false;
                }
                return var;
            }
            scopeIdx = scope.parent;
        }
        
        if (Variable* global = FindSymbol(m_globals.vars, name))
            return *global;
        
        Error("Unknown variable: " + name + LookupHint(name), line);
    }

    const StructInfo* FindStructInfo(Type* structType) const
    {
        for (const auto& [name, info] : m_types.structs)
        {
            if (info.type == structType)
                return &info;
        }
        return nullptr;
    }

    std::string StructNameFor(Type* structType) const
    {
        for (const auto& [name, info] : m_types.structs)
            if (info.type == structType)
                return name;
        if (auto it = m_types.taggedEnums.find(structType); it != m_types.taggedEnums.end())
            return it->second;
        return "<unknown>";
    }

    const TypeInfo* FindFieldTypeAtIndex(const StructInfo& info, unsigned index) const
    {
        for (const auto& [name, idx] : info.fieldIndices)
        {
            if (idx == index)
                return &info.fieldTypes.at(name);
        }
        return nullptr;
    }

    LoopContext PushLoop(BasicBlock* continueTarget, BasicBlock* breakTarget)
    {
        LoopContext prev = m_fn.loop;
        m_fn.loop = {continueTarget, breakTarget};
        return prev;
    }

    void PopLoop(const LoopContext& prev)
    {
        m_fn.loop = prev;
    }

    void CreateUnreachableBlock()
    {
        auto* function = m_builder.GetInsertBlock()->getParent();
        auto* unreachableBB = BasicBlock::Create(m_context, "unreachable", function);
        m_builder.SetInsertPoint(unreachableBB);
    }

    Value* CreateZeroValue(Type* type)
    {
        if (type->isIntegerTy())
            return ConstantInt::get(type, 0);
        if (type->isFloatingPointTy())
            return ConstantFP::get(type, 0.0);
        if (type->isPointerTy())
            return ConstantPointerNull::get(cast<PointerType>(type));
        return ConstantAggregateZero::get(type);
    }

    Value* CreateDivision(Value* lhs, Value* rhs, bool isFloat, bool isUnsigned)
    {
        if (isFloat)
            return m_builder.CreateFDiv(lhs, rhs);
        return isUnsigned ? m_builder.CreateUDiv(lhs, rhs) : m_builder.CreateSDiv(lhs, rhs);
    }

    Value* CreateRemainder(Value* lhs, Value* rhs, bool isFloat, bool isUnsigned)
    {
        if (isFloat)
            return m_builder.CreateFRem(lhs, rhs);
        return isUnsigned ? m_builder.CreateURem(lhs, rhs) : m_builder.CreateSRem(lhs, rhs);
    }

    Value* CreateEquality(Value* lhs, Value* rhs, bool isFloat, bool equals)
    {
        if (isFloat)
            return equals ? m_builder.CreateFCmpOEQ(lhs, rhs) : m_builder.CreateFCmpONE(lhs, rhs);
        return equals ? m_builder.CreateICmpEQ(lhs, rhs) : m_builder.CreateICmpNE(lhs, rhs);
    }

    Value* CreateComparison(
        Value* lhs,
        Value* rhs,
        bool isFloat,
        bool isUnsigned,
        CmpInst::Predicate signedPred,
        CmpInst::Predicate unsignedPred,
        CmpInst::Predicate floatPred
    )
    {
        if (isFloat)
            return m_builder.CreateFCmp(floatPred, lhs, rhs);
        return isUnsigned 
            ? m_builder.CreateICmp(unsignedPred, lhs, rhs)
            : m_builder.CreateICmp(signedPred, lhs, rhs);
    }

    [[noreturn]] void Error(const std::string& msg, uint32_t line = 0)
    {
        std::string location = " in module '" + m_module->getName().str() + "'";
        if (line > 0)
            location = " at line " + std::to_string(line) + location;
        throw std::runtime_error(msg + location);
    }
    
    struct Imports
    {
        std::unordered_map<std::string, std::vector<ImportableDecl>> declIndex;
        std::unordered_set<const ASTNode*> decls;
        std::unordered_set<std::string> keys;
        std::unordered_map<std::string, std::string> privateKeys;
        std::map<GlobalValue*, std::set<std::string>> owners;
    };

    struct TypeTables
    {
        std::unordered_map<std::string, StructInfo> structs;
        std::map<std::string, const StructDecl*> pendingStructBodies;
        bool deferStructBodies = false;
        bool structsRegistered = false;
        std::unordered_map<std::string, EnumInfo> enums;
        std::map<std::string, const EnumDecl*> pendingEnumBodies;
        std::unordered_map<Type*, std::string> taggedEnums;
        std::unordered_map<std::string, AliasDecl*> aliases;
        std::vector<std::string> aliasResolutionStack;
        StructType* anyType = nullptr;
    };

    struct Reflection
    {
        std::unordered_map<uint64_t, GlobalVariable*> globals;
        std::unordered_map<std::string, GlobalVariable*> strings;
        std::set<uint64_t> defined;
    };

    struct Generics
    {
        std::unordered_map<std::string, const StructDecl*> structs;
        std::unordered_map<std::string, const EnumDecl*> enums;
        std::unordered_map<std::string, std::vector<const ProcDecl*>> procs;
        std::map<std::pair<const ProcDecl*, std::string>, FunctionInfo> instances;
        std::vector<PendingInstance> pendingInstances;
        std::unordered_map<std::string, TypeInfo> typeBindings;
    };

    struct Functions
    {
        std::unordered_map<std::string, std::vector<FunctionInfo>> overloads;
        std::unordered_map<const ProcDecl*, FunctionInfo> byDecl;
    };

    struct Globals
    {
        std::unordered_map<std::string, Variable> vars;
        std::vector<RuntimeGlobalInit> runtimeInits;
        std::unordered_map<std::string, const GlobalVarDecl*> pendingConstants;
        std::set<std::string> declaring;
        bool allowRuntimeInit = false;
    };

    struct FunctionState
    {
        std::unordered_map<std::string, Variable> locals;
        std::vector<Scope> scopes;
        uint32_t currentScope = 0;
        uint32_t scopeCount = 0;
        LoopContext loop;
        std::unordered_set<const BinaryExpr*> conditionPatterns;
    };

    LLVMContext& m_context;
    IRBuilder<> m_builder;
    std::unique_ptr<Module> m_module;
    const ModuleScope* m_ns = nullptr;

    Imports m_imports;
    TypeTables m_types;
    Reflection m_reflect;
    Generics m_generics;
    Functions m_functions;
    Globals m_globals;
    FunctionState m_fn;
};