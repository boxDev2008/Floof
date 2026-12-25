namespace cabi
{

enum class Flavor { None, SysV, Win64, Aapcs64, Aapcs64Win, RiscV64 };

enum class ArgumentKind
{
    Direct,
    Coerce,
    Indirect,
    Ignore,
};

enum class Extension { None, ZExtension, SExtension };

struct ArgumentInfo
{
    ArgumentKind kind = ArgumentKind::Direct;
    Extension extension = Extension::None;
    llvm::Type* type = nullptr;
    llvm::Type* coerce_type = nullptr;
    uint64_t align = 0;
    bool by_value = false;
};

struct FunctionAbi
{
    ArgumentInfo return_value;
    std::vector<ArgumentInfo> parameters;
    llvm::FunctionType* lowered_type = nullptr;
    bool changes_type = false;
};

struct ParameterType
{
    llvm::Type* type;
    bool is_unsigned;
};

inline Flavor flavor_for(const llvm::Triple& triple, llvm::CallingConv::ID convention)
{
    if (convention == llvm::CallingConv::Win64)
        return Flavor::Win64;

    if (convention == llvm::CallingConv::X86_64_SysV)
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

constexpr uint64_t EIGHTBYTE_SIZE = 8;
constexpr uint64_t MAX_EIGHTBYTES = 2;
constexpr uint64_t MAX_REGISTER_AGGREGATE_SIZE = EIGHTBYTE_SIZE * MAX_EIGHTBYTES;
constexpr uint64_t MAX_HOMOGENEOUS_MEMBERS = 4;
constexpr int SYSV_INTEGER_REGISTERS = 6;
constexpr int RISCV_INTEGER_REGISTERS = 8;
constexpr int FLOAT_REGISTERS = 8;

enum Class { NoClass, Integer, SSE, Memory };

inline Class merge(Class left, Class right)
{
    if (left == right)
        return left;

    if (left == NoClass)
        return right;

    if (right == NoClass)
        return left;

    if (left == Memory || right == Memory)
        return Memory;

    if (left == Integer || right == Integer)
        return Integer;

    return SSE;
}

struct Eightbytes
{
    Class classes[MAX_EIGHTBYTES] = { NoClass, NoClass };
    bool has_double[MAX_EIGHTBYTES] = { false, false };
    bool upper_half[MAX_EIGHTBYTES] = { false, false };
};

bool classify(llvm::Type* type, uint64_t offset, Eightbytes& eightbytes, const llvm::DataLayout& data_layout);

inline bool classify_struct(
    llvm::StructType* type,
    uint64_t offset,
    Eightbytes& eightbytes,
    const llvm::DataLayout& data_layout
)
{
    const llvm::StructLayout* layout = data_layout.getStructLayout(type);

    for (unsigned i = 0; i < type->getNumElements(); i++)
    {
        llvm::Type* element = type->getElementType(i);
        if (data_layout.getTypeAllocSize(element) == 0)
            continue;

        const uint64_t element_offset = offset + layout->getElementOffset(i);
        const bool is_aligned = element_offset % data_layout.getABITypeAlign(element).value() == 0;
        if (!is_aligned || !classify(element, element_offset, eightbytes, data_layout))
            return false;
    }

    return true;
}

inline bool classify_array(
    llvm::ArrayType* type,
    uint64_t offset,
    Eightbytes& eightbytes,
    const llvm::DataLayout& data_layout
)
{
    llvm::Type* element = type->getElementType();
    if (element->isVectorTy())
        return true;

    const uint64_t element_size = data_layout.getTypeAllocSize(element);

    for (uint64_t i = 0; i < type->getNumElements(); i++)
        if (!classify(element, offset + i * element_size, eightbytes, data_layout))
            return false;

    return true;
}

inline Class scalar_class(llvm::Type* type)
{
    if (type->isIntegerTy() || type->isPointerTy())
        return Integer;

    if (type->isFloatTy() || type->isDoubleTy() || type->isHalfTy() || type->isBFloatTy())
        return SSE;

    return NoClass;
}

inline bool classify_scalar(llvm::Type* type, uint64_t offset, uint64_t size, Eightbytes& eightbytes)
{
    const Class type_class = scalar_class(type);
    if (type_class == NoClass)
        return false;

    for (uint64_t byte = offset; byte < offset + size; byte += EIGHTBYTE_SIZE)
    {
        const uint64_t index = byte / EIGHTBYTE_SIZE;
        if (index >= MAX_EIGHTBYTES)
            return false;

        eightbytes.classes[index] = merge(eightbytes.classes[index], type_class);
    }

    const uint64_t index = offset / EIGHTBYTE_SIZE;

    if (type->isDoubleTy())
        eightbytes.has_double[index] = true;

    if (offset % EIGHTBYTE_SIZE + size > EIGHTBYTE_SIZE / 2)
        eightbytes.upper_half[index] = true;

    return true;
}

inline bool classify(llvm::Type* type, uint64_t offset, Eightbytes& eightbytes, const llvm::DataLayout& data_layout)
{
    const uint64_t size = data_layout.getTypeAllocSize(type);
    if (size == 0)
        return true;

    if (auto* struct_type = llvm::dyn_cast<llvm::StructType>(type))
        return classify_struct(struct_type, offset, eightbytes, data_layout);

    if (auto* array_type = llvm::dyn_cast<llvm::ArrayType>(type))
        return classify_array(array_type, offset, eightbytes, data_layout);

    return classify_scalar(type, offset, size, eightbytes);
}

inline llvm::Type* eightbyte_type(const Eightbytes& eightbytes, unsigned index, uint64_t bytes, llvm::LLVMContext& context)
{
    if (eightbytes.classes[index] == Integer)
        return llvm::IntegerType::get(context, (unsigned)(bytes * 8));

    if (eightbytes.has_double[index])
        return llvm::Type::getDoubleTy(context);

    if (eightbytes.upper_half[index])
        return llvm::FixedVectorType::get(llvm::Type::getFloatTy(context), 2);

    return llvm::Type::getFloatTy(context);
}

inline bool is_aggregate(llvm::Type* type)
{
    return type->isStructTy() || type->isArrayTy();
}

inline Extension extension_for(llvm::Type* type, bool is_unsigned)
{
    if (!type->isIntegerTy() || type->getIntegerBitWidth() >= 32)
        return Extension::None;

    return (is_unsigned || type->isIntegerTy(1)) ? Extension::ZExtension : Extension::SExtension;
}

inline Extension extension_for_riscv64(llvm::Type* type, bool is_unsigned)
{
    if (type->isIntegerTy(32))
        return Extension::SExtension;

    return extension_for(type, is_unsigned);
}

struct RegisterBudget
{
    int integers = SYSV_INTEGER_REGISTERS;
    int floats = FLOAT_REGISTERS;

    bool can_fit(const RegisterBudget& needed) const
    {
        return needed.integers <= integers && needed.floats <= floats;
    }

    void take(const RegisterBudget& needed)
    {
        integers -= std::min(integers, needed.integers);
        floats -= std::min(floats, needed.floats);
    }
};

inline ArgumentInfo describe_argument(llvm::Type* type, Extension extension, const llvm::DataLayout& data_layout)
{
    ArgumentInfo info;
    info.type = type;
    if (type->isVoidTy())
        return info;

    if (!is_aggregate(type))
    {
        info.extension = extension;
        return info;
    }

    info.align = data_layout.getABITypeAlign(type).value();

    if (data_layout.getTypeAllocSize(type) == 0)
        info.kind = ArgumentKind::Ignore;

    return info;
}

inline ArgumentInfo coerce_to(ArgumentInfo info, llvm::Type* type)
{
    info.kind = ArgumentKind::Coerce;
    info.coerce_type = type;

    return info;
}

inline llvm::Type* integer_coerce_type(uint64_t size, uint64_t align, llvm::LLVMContext& context)
{
    llvm::Type* register_type = llvm::Type::getInt64Ty(context);

    if (align >= MAX_REGISTER_AGGREGATE_SIZE)
        return llvm::IntegerType::get(context, 128);

    if (size <= EIGHTBYTE_SIZE)
        return register_type;

    return llvm::ArrayType::get(register_type, 2);
}

inline RegisterBudget count_eightbyte_registers(Eightbytes& eightbytes, unsigned count)
{
    RegisterBudget needed{0, 0};

    for (unsigned i = 0; i < count; i++)
    {
        if (eightbytes.classes[i] == NoClass)
            eightbytes.classes[i] = SSE;

        if (eightbytes.classes[i] == Integer)
            needed.integers++;
        else
            needed.floats++;
    }

    return needed;
}

inline llvm::Type* eightbytes_type(
    const Eightbytes& eightbytes,
    unsigned count,
    uint64_t size,
    llvm::LLVMContext& context
)
{
    std::vector<llvm::Type*> parts;

    for (unsigned i = 0; i < count; i++)
    {
        const uint64_t part_size = std::min(EIGHTBYTE_SIZE, size - i * EIGHTBYTE_SIZE);
        parts.push_back(eightbyte_type(eightbytes, i, part_size, context));
    }

    return parts.size() == 1 ? parts[0] : llvm::StructType::get(context, parts);
}

inline ArgumentInfo classify_sys_v(
    llvm::Type* type,
    bool is_unsigned,
    bool is_return,
    RegisterBudget& registers,
    const llvm::DataLayout& data_layout,
    llvm::LLVMContext& context
)
{
    ArgumentInfo info = describe_argument(type, extension_for(type, is_unsigned), data_layout);
    if (type->isVoidTy() || info.kind == ArgumentKind::Ignore)
        return info;

    if (!is_aggregate(type))
    {
        if (!is_return)
            registers.take(type->isFloatingPointTy() ? RegisterBudget{0, 1} : RegisterBudget{1, 0});

        return info;
    }

    const uint64_t size = data_layout.getTypeAllocSize(type);
    Eightbytes eightbytes;
    const bool is_small = size <= MAX_REGISTER_AGGREGATE_SIZE && classify(type, 0, eightbytes, data_layout) &&
        eightbytes.classes[0] != Memory && eightbytes.classes[1] != Memory;

    if (is_small)
    {
        const unsigned count = size > EIGHTBYTE_SIZE ? 2 : 1;
        const RegisterBudget needed = count_eightbyte_registers(eightbytes, count);
        const bool fits = is_return || registers.can_fit(needed);
        if (fits && !is_return)
            registers.take(needed);

        if (fits)
            return coerce_to(info, eightbytes_type(eightbytes, count, size, context));
    }

    info.kind = ArgumentKind::Indirect;
    info.by_value = !is_return;

    if (is_return)
        registers.take({1, 0});

    return info;
}

inline ArgumentInfo classify_win64(
    llvm::Type* type,
    bool is_unsigned,
    const llvm::DataLayout& data_layout,
    llvm::LLVMContext& context
)
{
    ArgumentInfo info = describe_argument(type, extension_for(type, is_unsigned), data_layout);

    if (type->isVoidTy() || !is_aggregate(type))
        return info;

    const uint64_t size = data_layout.getTypeAllocSize(type);
    if (llvm::isPowerOf2_64(size) && size <= EIGHTBYTE_SIZE)
        return coerce_to(info, llvm::IntegerType::get(context, (unsigned)(size * 8)));

    info.kind = ArgumentKind::Indirect;

    return info;
}

struct Homogeneous
{
    llvm::Type* base = nullptr;
    uint64_t count = 0;
};

bool find_homogeneous(llvm::Type* type, Homogeneous& homogeneous, const llvm::DataLayout& data_layout);

inline bool is_homogeneous_base(llvm::Type* type, const llvm::DataLayout& data_layout)
{
    if (type->isFloatTy() || type->isDoubleTy() || type->isHalfTy() || type->isBFloatTy() || type->isFP128Ty())
        return true;

    if (auto* vector_type = llvm::dyn_cast<llvm::FixedVectorType>(type))
    {
        uint64_t size = data_layout.getTypeAllocSize(vector_type);
        return size == 8 || size == 16;
    }

    return false;
}

inline bool find_homogeneous_array(
    llvm::ArrayType* type,
    Homogeneous& homogeneous,
    const llvm::DataLayout& data_layout
)
{
    if (type->getNumElements() == 0)
        return true;

    Homogeneous element;
    if (!find_homogeneous(type->getElementType(), element, data_layout) || element.count == 0)
        return false;

    if (homogeneous.base && homogeneous.base != element.base)
        return false;

    homogeneous.base = element.base;
    homogeneous.count += element.count * type->getNumElements();

    return true;
}

inline bool are_homogeneous(llvm::Type* base, llvm::Type* type, const llvm::DataLayout& data_layout)
{
    if (data_layout.getTypeAllocSize(base) != data_layout.getTypeAllocSize(type))
        return false;

    if (base->isVectorTy() != type->isVectorTy())
        return false;

    return type->isVectorTy() || base == type;
}

inline bool find_homogeneous(llvm::Type* type, Homogeneous& homogeneous, const llvm::DataLayout& data_layout)
{
    if (auto* struct_type = llvm::dyn_cast<llvm::StructType>(type))
    {
        for (llvm::Type* element : struct_type->elements())
            if (data_layout.getTypeAllocSize(element) != 0 && !find_homogeneous(element, homogeneous, data_layout))
                return false;

        return true;
    }

    if (auto* array_type = llvm::dyn_cast<llvm::ArrayType>(type))
        return find_homogeneous_array(array_type, homogeneous, data_layout);

    if (!is_homogeneous_base(type, data_layout))
        return false;

    if (homogeneous.base && !are_homogeneous(homogeneous.base, type, data_layout))
        return false;

    if (!homogeneous.base)
        homogeneous.base = type;

    homogeneous.count++;

    return true;
}

inline llvm::Type* homogeneous_coerce_type(llvm::Type* type, const llvm::DataLayout& data_layout)
{
    Homogeneous homogeneous;
    if (!find_homogeneous(type, homogeneous, data_layout))
        return nullptr;

    if (homogeneous.count == 0 || homogeneous.count > MAX_HOMOGENEOUS_MEMBERS)
        return nullptr;

    const uint64_t members_size = data_layout.getTypeAllocSize(homogeneous.base) * homogeneous.count;
    if (members_size != data_layout.getTypeAllocSize(type))
        return nullptr;

    return llvm::ArrayType::get(homogeneous.base, homogeneous.count);
}

inline ArgumentInfo classify_aapcs64(
    llvm::Type* type,
    bool is_unsigned,
    bool is_return,
    bool allow_homogeneous,
    const llvm::DataLayout& data_layout,
    llvm::LLVMContext& context
)
{
    ArgumentInfo info = describe_argument(type, extension_for(type, is_unsigned), data_layout);
    if (type->isVoidTy() || !is_aggregate(type) || info.kind == ArgumentKind::Ignore)
        return info;

    if (allow_homogeneous)
        if (llvm::Type* homogeneous_type = homogeneous_coerce_type(type, data_layout))
            return coerce_to(info, homogeneous_type);

    const uint64_t size = data_layout.getTypeAllocSize(type);
    if (size > MAX_REGISTER_AGGREGATE_SIZE)
    {
        info.kind = ArgumentKind::Indirect;
        return info;
    }

    if (is_return && size <= EIGHTBYTE_SIZE)
        return coerce_to(info, llvm::IntegerType::get(context, (unsigned)(size * 8)));

    return coerce_to(info, integer_coerce_type(size, info.align, context));
}

struct Field
{
    llvm::Type* type;
    uint64_t offset;
};

inline bool flatten_fields(llvm::Type* type, uint64_t offset, std::vector<Field>& fields, const llvm::DataLayout& data_layout)
{
    if (data_layout.getTypeAllocSize(type) == 0)
        return true;

    if (auto* struct_type = llvm::dyn_cast<llvm::StructType>(type))
    {
        const llvm::StructLayout* layout = data_layout.getStructLayout(struct_type);

        for (unsigned i = 0; i < struct_type->getNumElements(); i++)
            if (!flatten_fields(struct_type->getElementType(i), offset + layout->getElementOffset(i), fields, data_layout))
                return false;

        return true;
    }

    if (auto* array_type = llvm::dyn_cast<llvm::ArrayType>(type))
    {
        uint64_t element_size = data_layout.getTypeAllocSize(array_type->getElementType());

        for (uint64_t i = 0; i < array_type->getNumElements(); i++)
            if (!flatten_fields(array_type->getElementType(), offset + i * element_size, fields, data_layout))
                return false;

        return true;
    }

    if (fields.size() == 2)
        return false;

    fields.push_back({type, offset});

    return true;
}

inline bool is_riscv_float_field(llvm::Type* type)
{
    return type->isFloatTy() || type->isDoubleTy();
}

inline bool is_riscv_int_field(llvm::Type* type)
{
    return type->isIntegerTy() && type->getIntegerBitWidth() <= 64;
}

inline llvm::Type* riscv_float_coerce_type(
    llvm::Type* type,
    RegisterBudget& needed,
    const llvm::DataLayout& data_layout,
    llvm::LLVMContext& context
)
{
    std::vector<Field> fields;
    if (!flatten_fields(type, 0, fields, data_layout) || fields.empty() || fields[0].offset != 0)
        return nullptr;

    needed = {0, 0};

    for (const Field& field : fields)
    {
        if (is_riscv_float_field(field.type))
            needed.floats++;
        else if (is_riscv_int_field(field.type))
            needed.integers++;
        else
            return nullptr;
    }

    if (needed.floats == 0)
        return nullptr;

    if (fields.size() == 1)
        return fields[0].type;

    llvm::StructType* pair = llvm::StructType::get(context, {fields[0].type, fields[1].type});
    const bool keeps_offset = data_layout.getStructLayout(pair)->getElementOffset(1) == fields[1].offset;

    return keeps_offset ? pair : nullptr;
}

inline ArgumentInfo classify_riscv64(
    llvm::Type* type,
    bool is_unsigned,
    bool is_return,
    RegisterBudget& registers,
    const llvm::DataLayout& data_layout,
    llvm::LLVMContext& context
)
{
    ArgumentInfo info = describe_argument(type, extension_for_riscv64(type, is_unsigned), data_layout);
    if (type->isVoidTy() || info.kind == ArgumentKind::Ignore)
        return info;

    const uint64_t size = data_layout.getTypeAllocSize(type);
    const RegisterBudget integers_needed{size > EIGHTBYTE_SIZE ? 2 : 1, 0};

    if (!is_aggregate(type))
    {
        const bool uses_float_register = type->isFloatingPointTy() && registers.floats > 0;

        if (!is_return)
            registers.take(uses_float_register ? RegisterBudget{0, 1} : integers_needed);

        return info;
    }

    if (size > MAX_REGISTER_AGGREGATE_SIZE)
    {
        info.kind = ArgumentKind::Indirect;
        registers.take({1, 0});

        return info;
    }

    RegisterBudget floats_needed{0, 0};
    llvm::Type* float_type = riscv_float_coerce_type(type, floats_needed, data_layout, context);
    const bool uses_floats = float_type && (is_return || registers.can_fit(floats_needed));

    if (!is_return)
        registers.take(uses_floats ? floats_needed : integers_needed);

    if (uses_floats)
        return coerce_to(info, float_type);

    const uint64_t riscv_align = size > EIGHTBYTE_SIZE ? info.align : 1;

    return coerce_to(info, integer_coerce_type(size, riscv_align, context));
}

inline ArgumentInfo classify_argument(
    Flavor flavor,
    ParameterType parameter,
    bool is_return,
    bool is_variadic,
    RegisterBudget& registers,
    const llvm::DataLayout& data_layout,
    llvm::LLVMContext& context
)
{
    llvm::Type* type = parameter.type;
    const bool is_unsigned = parameter.is_unsigned;

    switch (flavor)
    {
        case Flavor::SysV:
            return classify_sys_v(type, is_unsigned, is_return, registers, data_layout, context);
        case Flavor::Win64:
            return classify_win64(type, is_unsigned, data_layout, context);
        case Flavor::Aapcs64:
            return classify_aapcs64(type, is_unsigned, is_return, true, data_layout, context);
        case Flavor::Aapcs64Win:
            return classify_aapcs64(type, is_unsigned, is_return, is_return || !is_variadic, data_layout, context);
        case Flavor::RiscV64:
            return classify_riscv64(type, is_unsigned, is_return, registers, data_layout, context);
        case Flavor::None:
            break;
    }

    ArgumentInfo info;
    info.type = type;
    info.extension = extension_for(type, is_unsigned);

    return info;
}

inline void append_lowered_types(
    const ArgumentInfo& info,
    std::vector<llvm::Type*>& lowered,
    llvm::LLVMContext& context
)
{
    switch (info.kind)
    {
        case ArgumentKind::Direct:
            lowered.push_back(info.type);
            break;
        case ArgumentKind::Coerce:
            if (auto* struct_type = llvm::dyn_cast<llvm::StructType>(info.coerce_type))
                lowered.insert(lowered.end(), struct_type->element_begin(), struct_type->element_end());
            else
                lowered.push_back(info.coerce_type);

            break;
        case ArgumentKind::Indirect:
            lowered.push_back(llvm::PointerType::getUnqual(context));
            break;
        case ArgumentKind::Ignore:
            break;
    }
}

inline llvm::Type* lowered_return_type(const ArgumentInfo& info, llvm::LLVMContext& context)
{
    if (info.kind == ArgumentKind::Direct)
        return info.type;

    if (info.kind == ArgumentKind::Coerce)
        return info.coerce_type;

    return llvm::Type::getVoidTy(context);
}

}

inline FunctionAbi lower(
    Flavor flavor,
    const llvm::DataLayout& data_layout,
    llvm::LLVMContext& context,
    ParameterType return_value,
    const std::vector<ParameterType>& parameters,
    bool is_variadic
)
{
    using namespace detail;

    RegisterBudget registers;

    if (flavor == Flavor::RiscV64)
        registers.integers = RISCV_INTEGER_REGISTERS;

    FunctionAbi abi;
    abi.return_value = classify_argument(flavor, return_value, true, is_variadic, registers, data_layout, context);
    abi.changes_type = abi.return_value.kind != ArgumentKind::Direct;

    std::vector<llvm::Type*> lowered_parameters;

    if (abi.return_value.kind == ArgumentKind::Indirect)
        lowered_parameters.push_back(llvm::PointerType::getUnqual(context));

    for (const auto& parameter : parameters)
    {
        ArgumentInfo info = classify_argument(flavor, parameter, false, is_variadic, registers, data_layout, context);
        append_lowered_types(info, lowered_parameters, context);
        abi.changes_type = abi.changes_type || info.kind != ArgumentKind::Direct;
        abi.parameters.push_back(info);
    }

    llvm::Type* return_type = lowered_return_type(abi.return_value, context);
    abi.lowered_type = llvm::FunctionType::get(return_type, lowered_parameters, is_variadic);

    return abi;
}

}
