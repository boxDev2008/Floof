namespace cabi
{

enum class Flavor { None, SysV, Win64, Aapcs64, Aapcs64Win, RiscV64 };

enum class ArgKind
{
    Direct,
    Coerce,
    Indirect,
    Ignore,
};

enum class Ext { None, ZExt, SExt };

struct ArgInfo
{
    ArgKind kind = ArgKind::Direct;
    llvm::Type* type = nullptr;
    llvm::Type* coerce_type = nullptr;
    bool byval = false;
    uint64_t align = 0;
    Ext ext = Ext::None;
};

struct FunctionAbi
{
    ArgInfo ret;
    std::vector<ArgInfo> params;
    llvm::FunctionType* lowered_type = nullptr;
    bool changes_type = false;
};

struct ParamType
{
    llvm::Type* type;
    bool is_unsigned;
};

inline Flavor flavor_for(const llvm::Triple& triple, llvm::CallingConv::ID cc)
{
    if (cc == llvm::CallingConv::Win64)
        return Flavor::Win64;
    if (cc == llvm::CallingConv::X86_64_SysV)
        return Flavor::SysV;
    if (triple.getArch() == llvm::Triple::aarch64)
        return triple.isOSWindows() ? Flavor::Aapcs64Win : Flavor::Aapcs64;
    if (triple.getArch() == llvm::Triple::riscv64)
        return Flavor::RiscV64;
    if (triple.getArch() != llvm::Triple::x86_64)
        return Flavor::None;
    return triple.isOSWindows() ? Flavor::Win64 : Flavor::SysV;
}

namespace detail
{

enum Class { NoClass, Integer, SSE, Memory };

inline Class merge(Class a, Class b)
{
    if (a == b)
        return a;
    if (a == NoClass)
        return b;
    if (b == NoClass)
        return a;
    if (a == Memory || b == Memory)
        return Memory;
    if (a == Integer || b == Integer)
        return Integer;
    return SSE;
}

struct Eightbytes
{
    Class cls[2] = { NoClass, NoClass };
    bool has_double[2] = { false, false };
    bool upper_half[2] = { false, false };
};

inline bool classify(llvm::Type* t, uint64_t offset, Eightbytes& eb, const llvm::DataLayout& dl)
{
    uint64_t size = dl.getTypeAllocSize(t);
    if (size == 0)
        return true;

    if (auto* st = llvm::dyn_cast<llvm::StructType>(t))
    {
        const llvm::StructLayout* layout = dl.getStructLayout(st);
        for (unsigned i = 0; i < st->getNumElements(); i++)
        {
            llvm::Type* elem = st->getElementType(i);
            if (dl.getTypeAllocSize(elem) == 0)
                continue;
            uint64_t off = offset + layout->getElementOffset(i);
            if (off % dl.getABITypeAlign(elem).value() != 0)
                return false;
            if (!classify(elem, off, eb, dl))
                return false;
        }
        return true;
    }

    if (auto* at = llvm::dyn_cast<llvm::ArrayType>(t))
    {
        if (at->getElementType()->isVectorTy())
            return true;
        uint64_t elem_size = dl.getTypeAllocSize(at->getElementType());
        for (uint64_t i = 0; i < at->getNumElements(); i++)
            if (!classify(at->getElementType(), offset + i * elem_size, eb, dl))
                return false;
        return true;
    }

    Class c;
    if (t->isIntegerTy() || t->isPointerTy())
        c = Integer;
    else if (t->isFloatTy() || t->isDoubleTy() || t->isHalfTy() || t->isBFloatTy())
        c = SSE;
    else
        return false;

    for (uint64_t b = offset; b < offset + size; b += 8)
    {
        unsigned idx = (unsigned)(b / 8);
        if (idx > 1)
            return false;
        eb.cls[idx] = merge(eb.cls[idx], c);
    }

    unsigned idx = (unsigned)(offset / 8);
    if (t->isDoubleTy())
        eb.has_double[idx] = true;
    if (offset % 8 + size > 4)
        eb.upper_half[idx] = true;
    return true;
}

inline llvm::Type* eightbyte_type(const Eightbytes& eb, unsigned idx, uint64_t bytes, llvm::LLVMContext& ctx)
{
    if (eb.cls[idx] == Integer)
        return llvm::IntegerType::get(ctx, (unsigned)(bytes * 8));

    if (eb.has_double[idx])
        return llvm::Type::getDoubleTy(ctx);
    if (eb.upper_half[idx])
        return llvm::FixedVectorType::get(llvm::Type::getFloatTy(ctx), 2);
    return llvm::Type::getFloatTy(ctx);
}

inline bool is_aggregate(llvm::Type* t)
{
    return t->isStructTy() || t->isArrayTy();
}

inline Ext ext_for(llvm::Type* t, bool is_unsigned)
{
    if (!t->isIntegerTy() || t->getIntegerBitWidth() >= 32)
        return Ext::None;
    return (is_unsigned || t->isIntegerTy(1)) ? Ext::ZExt : Ext::SExt;
}

inline Ext ext_for_riscv64(llvm::Type* t, bool is_unsigned)
{
    if (t->isIntegerTy(32))
        return Ext::SExt;
    return ext_for(t, is_unsigned);
}

struct RegisterBudget
{
    int ints = 6;
    int sse = 8;
};

inline ArgInfo classify_sys_v(
    llvm::Type* t,
    bool is_unsigned,
    bool is_return,
    RegisterBudget& regs,
    const llvm::DataLayout& dl,
    llvm::LLVMContext& ctx
)
{
    ArgInfo info;
    info.type = t;

    if (t->isVoidTy())
        return info;

    if (!is_aggregate(t))
    {
        info.ext = ext_for(t, is_unsigned);
        if (!is_return)
        {
            if (t->isFloatingPointTy())
            {
                if (regs.sse > 0)
                    regs.sse--;
            }
            else if (regs.ints > 0)
                regs.ints--;
        }
        return info;
    }

    uint64_t size = dl.getTypeAllocSize(t);
    info.align = dl.getABITypeAlign(t).value();

    if (size == 0)
    {
        info.kind = ArgKind::Ignore;
        return info;
    }

    Eightbytes eb;
    bool in_regs = size <= 16 && classify(t, 0, eb, dl) &&
                  eb.cls[0] != Memory && eb.cls[1] != Memory;

    if (in_regs)
    {
        int need_int = 0, need_sse = 0;
        unsigned count = size > 8 ? 2 : 1;
        for (unsigned i = 0; i < count; i++)
        {
            if (eb.cls[i] == NoClass)
                eb.cls[i] = SSE;
            (eb.cls[i] == Integer ? need_int : need_sse)++;
        }

        if (is_return || (need_int <= regs.ints && need_sse <= regs.sse))
        {
            if (!is_return)
            {
                regs.ints -= need_int;
                regs.sse -= need_sse;
            }

            std::vector<llvm::Type*> parts;
            for (unsigned i = 0; i < count; i++)
                parts.push_back(eightbyte_type(eb, i, std::min<uint64_t>(8, size - i * 8), ctx));

            info.kind = ArgKind::Coerce;
            info.coerce_type = parts.size() == 1 ? parts[0] : llvm::StructType::get(ctx, parts);
            return info;
        }
    }

    info.kind = ArgKind::Indirect;
    info.byval = !is_return;
    if (is_return && regs.ints > 0)
        regs.ints--;
    return info;
}

inline ArgInfo classify_win64(
    llvm::Type* t,
    bool is_unsigned,
    bool is_return,
    const llvm::DataLayout& dl,
    llvm::LLVMContext& ctx
)
{
    ArgInfo info;
    info.type = t;

    if (t->isVoidTy())
        return info;

    if (!is_aggregate(t))
    {
        info.ext = ext_for(t, is_unsigned);
        return info;
    }

    uint64_t size = dl.getTypeAllocSize(t);
    info.align = dl.getABITypeAlign(t).value();

    if (size == 1 || size == 2 || size == 4 || size == 8)
    {
        info.kind = ArgKind::Coerce;
        info.coerce_type = llvm::IntegerType::get(ctx, (unsigned)(size * 8));
        return info;
    }

    info.kind = ArgKind::Indirect;
    return info;
}

struct Homogeneous
{
    llvm::Type* base = nullptr;
    uint64_t count = 0;
};

inline bool is_homogeneous_base(llvm::Type* t, const llvm::DataLayout& dl)
{
    if (t->isFloatTy() || t->isDoubleTy() || t->isHalfTy() || t->isBFloatTy() || t->isFP128Ty())
        return true;
    if (auto* vt = llvm::dyn_cast<llvm::FixedVectorType>(t))
    {
        uint64_t size = dl.getTypeAllocSize(vt);
        return size == 8 || size == 16;
    }
    return false;
}

inline bool find_homogeneous(llvm::Type* t, Homogeneous& h, const llvm::DataLayout& dl)
{
    if (auto* st = llvm::dyn_cast<llvm::StructType>(t))
    {
        for (llvm::Type* elem : st->elements())
            if (dl.getTypeAllocSize(elem) != 0 && !find_homogeneous(elem, h, dl))
                return false;
        return true;
    }

    if (auto* at = llvm::dyn_cast<llvm::ArrayType>(t))
    {
        Homogeneous elem;
        if (at->getNumElements() == 0)
            return true;
        if (!find_homogeneous(at->getElementType(), elem, dl) || elem.count == 0)
            return false;
        if (h.base && h.base != elem.base)
            return false;
        h.base = elem.base;
        h.count += elem.count * at->getNumElements();
        return true;
    }

    if (!is_homogeneous_base(t, dl))
        return false;
    if (h.base && dl.getTypeAllocSize(h.base) != dl.getTypeAllocSize(t))
        return false;
    if (h.base && h.base->isVectorTy() != t->isVectorTy())
        return false;
    if (h.base && !t->isVectorTy() && h.base != t)
        return false;
    if (!h.base)
        h.base = t;
    h.count++;
    return true;
}

inline ArgInfo classify_aapcs64(
    llvm::Type* t,
    bool is_unsigned,
    bool is_return,
    bool allow_homogeneous,
    const llvm::DataLayout& dl,
    llvm::LLVMContext& ctx
)
{
    ArgInfo info;
    info.type = t;

    if (t->isVoidTy())
        return info;

    if (!is_aggregate(t))
    {
        info.ext = ext_for(t, is_unsigned);
        return info;
    }

    uint64_t size = dl.getTypeAllocSize(t);
    info.align = dl.getABITypeAlign(t).value();

    if (size == 0)
    {
        info.kind = ArgKind::Ignore;
        return info;
    }

    Homogeneous h;
    if (allow_homogeneous && find_homogeneous(t, h, dl) && h.count >= 1 && h.count <= 4 &&
        dl.getTypeAllocSize(h.base) * h.count == size)
    {
        info.kind = ArgKind::Coerce;
        info.coerce_type = llvm::ArrayType::get(h.base, h.count);
        return info;
    }

    if (size > 16)
    {
        info.kind = ArgKind::Indirect;
        return info;
    }

    info.kind = ArgKind::Coerce;
    if (is_return && size <= 8)
        info.coerce_type = llvm::IntegerType::get(ctx, (unsigned)(size * 8));
    else if (info.align >= 16)
        info.coerce_type = llvm::IntegerType::get(ctx, 128);
    else if (size <= 8)
        info.coerce_type = llvm::Type::getInt64Ty(ctx);
    else
        info.coerce_type = llvm::ArrayType::get(llvm::Type::getInt64Ty(ctx), 2);
    return info;
}

struct Field
{
    llvm::Type* type;
    uint64_t offset;
};

inline bool flatten_fields(llvm::Type* t, uint64_t offset, std::vector<Field>& fields, const llvm::DataLayout& dl)
{
    if (dl.getTypeAllocSize(t) == 0)
        return true;

    if (auto* st = llvm::dyn_cast<llvm::StructType>(t))
    {
        const llvm::StructLayout* layout = dl.getStructLayout(st);
        for (unsigned i = 0; i < st->getNumElements(); i++)
            if (!flatten_fields(st->getElementType(i), offset + layout->getElementOffset(i), fields, dl))
                return false;
        return true;
    }

    if (auto* at = llvm::dyn_cast<llvm::ArrayType>(t))
    {
        uint64_t elem_size = dl.getTypeAllocSize(at->getElementType());
        for (uint64_t i = 0; i < at->getNumElements(); i++)
            if (!flatten_fields(at->getElementType(), offset + i * elem_size, fields, dl))
                return false;
        return true;
    }

    if (fields.size() == 2)
        return false;
    fields.push_back({t, offset});
    return true;
}

inline bool is_riscv_fp_field(llvm::Type* t)
{
    return t->isFloatTy() || t->isDoubleTy();
}

inline bool is_riscv_int_field(llvm::Type* t)
{
    return t->isIntegerTy() && t->getIntegerBitWidth() <= 64;
}

inline llvm::Type* riscv_fp_coerce_type(llvm::Type* t, int& need_int, int& need_fp, const llvm::DataLayout& dl, llvm::LLVMContext& ctx)
{
    std::vector<Field> fields;
    if (!flatten_fields(t, 0, fields, dl) || fields.empty() || fields[0].offset != 0)
        return nullptr;

    need_int = need_fp = 0;
    for (const Field& f : fields)
    {
        if (is_riscv_fp_field(f.type))
            need_fp++;
        else if (is_riscv_int_field(f.type))
            need_int++;
        else
            return nullptr;
    }
    if (need_fp == 0)
        return nullptr;

    if (fields.size() == 1)
        return fields[0].type;

    llvm::StructType* pair = llvm::StructType::get(ctx, {fields[0].type, fields[1].type});
    if (dl.getStructLayout(pair)->getElementOffset(1) != fields[1].offset)
        return nullptr;
    return pair;
}

inline ArgInfo classify_riscv64(
    llvm::Type* t,
    bool is_unsigned,
    bool is_return,
    RegisterBudget& regs,
    const llvm::DataLayout& dl,
    llvm::LLVMContext& ctx
)
{
    ArgInfo info;
    info.type = t;

    if (t->isVoidTy())
        return info;

    if (!is_aggregate(t))
    {
        info.ext = ext_for_riscv64(t, is_unsigned);
        if (is_return)
            return info;
        if (t->isFloatingPointTy() && regs.sse > 0)
            regs.sse--;
        else
            regs.ints -= std::min<int>(regs.ints, dl.getTypeAllocSize(t) > 8 ? 2 : 1);
        return info;
    }

    uint64_t size = dl.getTypeAllocSize(t);
    info.align = dl.getABITypeAlign(t).value();

    if (size == 0)
    {
        info.kind = ArgKind::Ignore;
        return info;
    }

    if (size > 16)
    {
        info.kind = ArgKind::Indirect;
        if (regs.ints > 0)
            regs.ints--;
        return info;
    }

    int need_int = 0, need_fp = 0;
    llvm::Type* fp_type = riscv_fp_coerce_type(t, need_int, need_fp, dl, ctx);
    if (fp_type && (is_return || (need_int <= regs.ints && need_fp <= regs.sse)))
    {
        if (!is_return)
        {
            regs.ints -= need_int;
            regs.sse -= need_fp;
        }
        info.kind = ArgKind::Coerce;
        info.coerce_type = fp_type;
        return info;
    }

    info.kind = ArgKind::Coerce;
    if (size <= 8)
        info.coerce_type = llvm::Type::getInt64Ty(ctx);
    else if (info.align >= 16)
        info.coerce_type = llvm::IntegerType::get(ctx, 128);
    else
        info.coerce_type = llvm::ArrayType::get(llvm::Type::getInt64Ty(ctx), 2);
    if (!is_return)
        regs.ints -= std::min<int>(regs.ints, size > 8 ? 2 : 1);
    return info;
}

} // namespace detail

inline FunctionAbi lower(
    Flavor flavor,
    const llvm::DataLayout& dl,
    llvm::LLVMContext& ctx,
    ParamType ret,
    const std::vector<ParamType>& params,
    bool is_var_arg
)
{
    using namespace detail;

    FunctionAbi abi;
    RegisterBudget regs;
    if (flavor == Flavor::RiscV64)
        regs.ints = 8;

    auto classify = [&](ParamType p, bool is_return) -> ArgInfo
    {
        switch (flavor)
        {
            case Flavor::SysV:  return classify_sys_v(p.type, p.is_unsigned, is_return, regs, dl, ctx);
            case Flavor::Win64: return classify_win64(p.type, p.is_unsigned, is_return, dl, ctx);
            case Flavor::Aapcs64: return classify_aapcs64(p.type, p.is_unsigned, is_return, true, dl, ctx);
            case Flavor::Aapcs64Win:
                return classify_aapcs64(p.type, p.is_unsigned, is_return, is_return || !is_var_arg, dl, ctx);
            case Flavor::RiscV64: return classify_riscv64(p.type, p.is_unsigned, is_return, regs, dl, ctx);
            default:
            {
                ArgInfo info;
                info.type = p.type;
                info.ext = is_aggregate(p.type) || p.type->isVoidTy() ? Ext::None : ext_for(p.type, p.is_unsigned);
                return info;
            }
        }
    };

    abi.ret = classify(ret, true);

    std::vector<llvm::Type*> lowered_params;
    if (abi.ret.kind == ArgKind::Indirect)
        lowered_params.push_back(llvm::PointerType::getUnqual(ctx));

    for (const auto& p : params)
    {
        ArgInfo info = classify(p, false);
        switch (info.kind)
        {
            case ArgKind::Direct:
                lowered_params.push_back(p.type);
                break;
            case ArgKind::Coerce:
                if (auto* st = llvm::dyn_cast<llvm::StructType>(info.coerce_type))
                    for (llvm::Type* elem : st->elements())
                        lowered_params.push_back(elem);
                else
                    lowered_params.push_back(info.coerce_type);
                break;
            case ArgKind::Indirect:
                lowered_params.push_back(llvm::PointerType::getUnqual(ctx));
                break;
            case ArgKind::Ignore:
                break;
        }
        if (info.kind != ArgKind::Direct)
            abi.changes_type = true;
        abi.params.push_back(info);
    }

    llvm::Type* lowered_ret = ret.type;
    if (abi.ret.kind == ArgKind::Coerce)
        lowered_ret = abi.ret.coerce_type;
    else if (abi.ret.kind == ArgKind::Indirect || abi.ret.kind == ArgKind::Ignore)
        lowered_ret = llvm::Type::getVoidTy(ctx);

    if (abi.ret.kind != ArgKind::Direct)
        abi.changes_type = true;

    abi.lowered_type = llvm::FunctionType::get(lowered_ret, lowered_params, is_var_arg);
    return abi;
}

} // namespace cabi
