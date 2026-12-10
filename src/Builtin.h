#pragma once

constexpr const char* BUILTIN_MODULE_NAME = "__builtin";

constexpr const char* BUILTIN_MODULE_SOURCE = R"floof(
extern i32 printf(const char* fmt, ...);
extern i32 putchar(i32 c);
extern i32 snprintf(char* buf, usize size, const char* fmt, ...);
extern f64 strtod(const char* str, char** end);

write_float(f64 value, bool is_f32)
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

write_text(const char* text, usize len)
{
    if len > 0
    {
        printf("%.*s", cast(i32) len, text);
    }
}

write_value(any arg)
{
    match typeof(arg)
    {
        bool
        {
            if cast(bool) arg { printf("true"); }
            else { printf("false"); }
        }
        char { putchar(cast(char) arg); }
        i16 { printf("%d", cast(i16) arg); }
        i32 { printf("%d", cast(i32) arg); }
        i64 { printf("%lld", cast(i64) arg); }
        u8 { printf("%u", cast(u8) arg); }
        u16 { printf("%u", cast(u16) arg); }
        u32 { printf("%u", cast(u32) arg); }
        u64 { printf("%llu", cast(u64) arg); }
        f32 { write_float(cast(f32) arg, true); }
        f64 { write_float(cast(f64) arg, false); }
        typeof(char*) { printf("%s", cast(char*) arg); }
        else
        {
            if typeof(arg) >> 63 == 1 { printf("%p", cast(void*) arg); }
            else { printf("{?}"); }
        }
    }
}

pub print(const char* fmt, ..any args)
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

pub println(const char* fmt, ..any args)
{
    print(fmt, ..args);
    putchar('\n');
}
)floof";
