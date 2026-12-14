constexpr const char* BUILTIN_MODULE_NAME = "__builtin";

constexpr const char* BUILTIN_MODULE_SOURCE = R"floof(
extern i32 printf(const char* fmt, ...);
extern i32 putchar(i32 c);
extern i32 snprintf(char* buf, usize size, const char* fmt, ...);
extern f64 strtod(const char* str, char** end);

pub enum TypeKind
{
    Void,
    Bool,
    Integer(bool signed),
    Float,
    Pointer(TypeInfo* elem),
    Array(TypeInfo* elem, usize count),
    Pack(TypeInfo* elem),
    Struct(StructField* fields, usize count, bool packed),
    Enum(TypeInfo* base, EnumValue* values, usize count, usize tag_offset),
    Function(TypeInfo* ret, TypeInfo** params, usize count),
    Any,
}

pub struct TypeInfo
{
    typeid id;
    const char* name;
    usize size;
    usize align;
    TypeKind kind;
}

pub struct StructField
{
    const char* name;
    TypeInfo* type;
    usize offset;
    const char* tag;
}

pub struct EnumValue
{
    const char* name;
    i64 tag;
    StructField* fields;
    usize count;
}

void write_float(f64 value, bool is_f32)
{
    char[32] buf;
    f64 mag = value < 0.0 ? -value : value;
    i32 precision = 1;
    while precision < 17 && mag >= 10.0
    {
        mag = mag / 10.0;
        precision += 1;
    }
    while precision <= 17
    {
        snprintf(buf, 32, "%.*g", precision, value);
        f64 parsed = strtod(buf, cast(char**) 0);
        if is_f32
        {
            if cast(f32) parsed == cast(f32) value { break; }
        }
        else
        {
            if parsed == value { break; }
        }
        precision += 1;
    }
    printf("%s", buf);
}

void write_text(const char* text, usize len)
{
    if len > 0
    {
        printf("%.*s", cast(i32) len, text);
    }
}

i64 read_int(u8* p, usize size, bool signed)
{
    i64 v = 0;
    match size
    {
        1 { v = cast(i64) *cast(i8*) p; if !signed { v = v & 255; } }
        2 { v = cast(i64) *cast(i16*) p; if !signed { v = v & 65535; } }
        4 { v = cast(i64) *cast(i32*) p; if !signed { v = v & ((cast(i64) 1 << 32) - 1); } }
        else { v = *cast(i64*) p; }
    }
    return v;
}

any field_any(any value, StructField* field)
{
    return any{ field.type.id, value.data + field.offset };
}

void write_items(u8* data, TypeInfo* elem, usize count)
{
    putchar('[');
    for usize i = 0; i < count; i++
    {
        if i > 0 { printf(", "); }
        write_value(any{ elem.id, data + i * elem.size }, true);
    }
    putchar(']');
}

void write_enum(any arg, TypeInfo* info, TypeInfo* base, EnumValue* values, usize count, usize tag_offset)
{
    bool signed = false;
    if base.kind is TypeKind.Integer(s) { signed = s; }
    i64 tag = read_int(arg.data + tag_offset, base.size, signed);
    for usize i = 0; i < count; i++
    {
        EnumValue* value = &values[i];
        if value.tag == tag
        {
            printf("%s.%s", info.name, value.name);
            if value.count > 0
            {
                putchar('(');
                for usize j = 0; j < value.count; j++
                {
                    if j > 0 { printf(", "); }
                    write_value(field_any(arg, &value.fields[j]), true);
                }
                putchar(')');
            }
            return;
        }
    }
    printf("%s(%lld)", info.name, tag);
}

void write_reflected(any arg)
{
    TypeInfo* info = typeinfo(arg);
    if info == null
    {
        printf("{?}");
        return;
    }
    match info.kind
    {
        TypeKind.Struct(fields, count, _)
        {
            printf("%s{", info.name);
            for usize i = 0; i < count; i++
            {
                printf(i == 0 ? " %s: " : ", %s: ", fields[i].name);
                write_value(field_any(arg, &fields[i]), true);
            }
            printf(count == 0 ? "}" : " }");
        }
        TypeKind.Enum(base, values, count, tag_offset) { write_enum(arg, info, base, values, count, tag_offset); }
        TypeKind.Array(elem, count) { write_items(arg.data, elem, count); }
        TypeKind.Pack(elem) { write_items(*cast(u8**) arg.data, elem, *cast(usize*) (arg.data + 8)); }
        TypeKind.Any { write_value(*cast(any*) arg.data, true); }
        else { printf("{?}"); }
    }
}

void write_value(any arg, bool nested = false)
{
    match typeof(arg)
    {
        bool
        {
            if cast(bool) arg { printf("true"); }
            else { printf("false"); }
        }
        char
        {
            if nested { printf("'%c'", cast(char) arg); }
            else { putchar(cast(char) arg); }
        }
        i16 { printf("%d", cast(i16) arg); }
        i32 { printf("%d", cast(i32) arg); }
        i64 { printf("%lld", cast(i64) arg); }
        u8 { printf("%u", cast(u8) arg); }
        u16 { printf("%u", cast(u16) arg); }
        u32 { printf("%u", cast(u32) arg); }
        u64 { printf("%llu", cast(u64) arg); }
        f32 { write_float(cast(f32) arg, true); }
        f64 { write_float(cast(f64) arg, false); }
        typeof(char*)
        {
            char* text = cast(char*) arg;
            if text == null { printf("null"); }
            else if nested { printf("\"%s\"", text); }
            else { printf("%s", text); }
        }
        else
        {
            if typeof(arg) >> 63 == 1
            {
                void* p = cast(void*) arg;
                if p == null { printf("null"); }
                else { printf("%p", p); }
            }
            else { write_reflected(arg); }
        }
    }
}

pub void print(const char* fmt, ..any args)
{
    usize i = 0;
    usize run = 0;
    usize next = 0;
    while fmt[i] != '\0'
    {
        char c = fmt[i];
        if (c == '{' && fmt[i + 1] == '{') || (c == '}' && fmt[i + 1] == '}')
        {
            write_text(fmt + run, i - run + 1);
            i += 2;
            run = i;
            continue;
        }
        if c == '{' && fmt[i + 1] == '}'
        {
            write_text(fmt + run, i - run);
            if next < args.len { write_value(args[next]); }
            else { printf("{}"); }
            next += 1;
            i += 2;
            run = i;
            continue;
        }
        i += 1;
    }
    write_text(fmt + run, i - run);
}

pub void println(const char* fmt, ..any args)
{
    print(fmt, ..args);
    putchar('\n');
}
)floof";
