#!/usr/bin/env python3
"""Generates the Floof Vulkan binding from the Vulkan registry (vk.xml).

    python3 genvk.py --xml /usr/share/vulkan/registry/vk.xml --out vulkan.floof

Includes core Vulkan, every extension without a platform, and the Win32 / Xlib / XCB / Wayland
surface extensions. Extensions needing types outside Vulkan (Android, Metal, video codec headers, ...)
are left out. Commands the loader exports become externs; every command also gets a PFN_ type for
loading it through vkGetInstanceProcAddr / vkGetDeviceProcAddr.
"""
import argparse, re
import xml.etree.ElementTree as ET

ap = argparse.ArgumentParser()
ap.add_argument("--xml", default="/usr/share/vulkan/registry/vk.xml")
ap.add_argument("--out", required=True)
ap.add_argument("--sizes", help="also write <prefix>.c and <prefix>.floof that print every struct's size")
args = ap.parse_args()

root = ET.parse(args.xml).getroot()

PLATFORM_FEAT = {None: None, "win32": "WIN32", "xlib": "LINUX", "xcb": "LINUX", "wayland": "LINUX"}
LOADER_EXTENSIONS = {
    "VK_KHR_surface", "VK_KHR_swapchain", "VK_KHR_display", "VK_KHR_display_swapchain",
    "VK_KHR_xlib_surface", "VK_KHR_xcb_surface", "VK_KHR_wayland_surface", "VK_KHR_win32_surface",
    "VK_EXT_headless_surface", "VK_KHR_get_surface_capabilities2", "VK_KHR_get_display_properties2",
}
C_TYPES = {
    "void": "void", "char": "char", "float": "f32", "double": "f64", "int8_t": "i8", "uint8_t": "u8",
    "int16_t": "i16", "uint16_t": "u16", "int32_t": "i32", "uint32_t": "u32", "int64_t": "i64",
    "uint64_t": "u64", "size_t": "usize", "int": "i32",
}
EXTERNAL = {
    "Display": "opaque", "VisualID": "u64", "Window": "u64",
    "xcb_connection_t": "opaque", "xcb_visualid_t": "u32", "xcb_window_t": "u32",
    "wl_display": "opaque", "wl_surface": "opaque",
    "HINSTANCE": "void*", "HWND": "void*", "HMONITOR": "void*", "HANDLE": "void*",
    "SECURITY_ATTRIBUTES": "opaque", "DWORD": "u32", "LPCWSTR": "const u16*",
}
SIZES = {"void": (0, 1), "char": (1, 1), "f32": (4, 4), "f64": (8, 8), "i8": (1, 1), "u8": (1, 1),
         "i16": (2, 2), "u16": (2, 2), "i32": (4, 4), "u32": (4, 4), "i64": (8, 8), "u64": (8, 8), "usize": (8, 8)}
RESERVED = {"return", "break", "continue", "if", "else", "while", "do", "for", "match", "new", "cast", "sizeof",
            "typeof", "true", "false", "null", "using", "struct", "enum", "pub", "extern", "packed",
            "typename", "attrdef", "require", "const", "free", "any", "typeid"}


def for_vulkan(e):
    api = e.get("api")
    return api is None or "vulkan" in api.split(",")


def ident(name):
    return name + "_" if name in RESERVED else name


def lit(v):
    if isinstance(v, int) and v >= 2**63:
        return f"((cast(u64) {v >> 32} << 32) | {v & 0xFFFFFFFF})"
    return str(v)


def feat(f):
    return f" @feat({f})" if f else ""


types = {}
for t in root.find("types"):
    if t.tag != "type" or not for_vulkan(t):
        continue
    name = t.get("name")
    if name is None and t.find("name") is not None:
        name = t.find("name").text
    if name is None and t.find("proto/name") is not None:
        name = t.find("proto/name").text
    if name:
        types[name] = t

commands = {}
for c in root.find("commands"):
    if for_vulkan(c):
        commands[c.get("name") if c.get("alias") else c.find("proto/name").text] = c

enum_blocks = {e.get("name"): e for e in root.findall("enums") if e.get("name") != "API Constants"}


def eval_c_int(text, ctype):
    t = re.sub(r"(?<=\d)(ULL|UL|U|LL|L)\b", "", text.strip().replace("(", "").replace(")", ""))
    neg = t.startswith("~")
    t = t.lstrip("~")
    m = re.match(r"^(\d+)\s*-\s*(\d+)$", t)
    v = int(m.group(1)) - int(m.group(2)) if m else int(t, 0)
    if neg:
        v = ~v & ((1 << (64 if ctype == "uint64_t" else 32)) - 1)
    return v


api_constants = {}
for e in root.findall("enums"):
    if e.get("name") != "API Constants":
        continue
    pending = []
    for v in e.findall("enum"):
        if v.get("alias"):
            pending.append(v)
        elif v.get("type") == "float":
            api_constants[v.get("name")] = ("f32", v.get("value").rstrip("Ff"))
        else:
            api_constants[v.get("name")] = (C_TYPES[v.get("type")], eval_c_int(v.get("value"), v.get("type")))
    for v in pending:
        api_constants[v.get("name")] = api_constants[v.get("alias")]


def array_dim(token):
    token = token.strip()
    return int(token) if token.isdigit() else api_constants[token][1]


def parse_decl(elem):
    """(C type name, pointer depth, const base, array dims, bitfield width) of a <member> or <param>."""
    type_el, name_el = elem.find("type"), elem.find("name")
    depth = (type_el.tail or "").count("*")
    const_base = "const" in (elem.text or "")
    after = (name_el.tail or "") if name_el is not None else ""
    dims = []
    if elem.find("enum") is not None:
        dims.append(array_dim(elem.find("enum").text))
    dims += [array_dim(d) for d in re.findall(r"\[(\w+)\]", after)]
    bits = re.match(r"^\s*:\s*(\d+)", after)
    return type_el.text, depth, const_base, dims, int(bits.group(1)) if bits else None


def floof_base(name):
    if name in C_TYPES:
        return C_TYPES[name]
    if name in EXTERNAL:
        return name if EXTERNAL[name] == "opaque" else EXTERNAL[name]
    return name


def floof_decl(elem):
    tname, depth, const_base, dims, bits = parse_decl(elem)
    base = floof_base(tname)
    if base.endswith("*"):
        const_base = const_base or base.startswith("const ")
        depth += base.count("*")
        base = base.replace("const ", "").rstrip("*")
    return ("const " if const_base and depth else "") + base + "*" * depth, dims, bits, tname, depth


def type_deps(name):
    t = types.get(name)
    if t is None:
        return set()
    if t.get("alias"):
        return {t.get("alias")}
    cat, deps = t.get("category"), set()
    if cat in ("struct", "union"):
        deps = {m.find("type").text for m in t.findall("member") if for_vulkan(m)}
    elif cat == "funcpointer":
        deps = {x.text for x in t.iter("type") if x is not t and x.text}
    elif cat == "bitmask":
        deps = {t.get(a) for a in ("requires", "bitvalues") if t.get(a)}
        if t.find("type") is not None:
            deps.add(t.find("type").text)
    elif cat in ("basetype", "handle") and t.find("type") is not None and t.find("type").text:
        deps = {t.find("type").text}
    return deps


def closure(type_names, command_names):
    tset, cset = set(), set()
    todo_c, todo_t = list(command_names), list(type_names)
    while todo_c:
        n = todo_c.pop()
        if n in cset or n not in commands:
            continue
        cset.add(n)
        c = commands[n]
        if c.get("alias"):
            todo_c.append(c.get("alias"))
            continue
        todo_t.append(c.find("proto/type").text)
        todo_t += [p.find("type").text for p in c.findall("param") if for_vulkan(p)]
    while todo_t:
        n = todo_t.pop()
        if n not in tset:
            tset.add(n)
            todo_t += type_deps(n)
    return tset, cset


def resolvable(tset):
    for n in tset:
        if n in C_TYPES or n in EXTERNAL:
            continue
        t = types.get(n)
        if t is None or (t.get("category") is None and t.get("requires")):
            return False
    return True


blocks = [(f.get("name"), None, f, None) for f in root.findall("feature") if "vulkan" in f.get("api").split(",")]
for x in root.find("extensions"):
    if "vulkan" in (x.get("supported") or "").split(",") and x.get("platform") in PLATFORM_FEAT \
            and x.get("provisional") != "true":
        blocks.append((x.get("name"), PLATFORM_FEAT[x.get("platform")], x, int(x.get("number"))))

included, type_feat, command_feat, exported = [], {}, {}, set()
for name, platform, block, number in blocks:
    reqs = [r for r in block.findall("require") if for_vulkan(r)]
    tnames = [t.get("name") for r in reqs for t in r.findall("type")]
    cnames = [c.get("name") for r in reqs for c in r.findall("command")]
    tset, cset = closure(tnames, cnames)
    if not resolvable(tset):
        continue
    included.append((name, platform, reqs, number))
    for t in tset:
        if t not in type_feat or (type_feat[t] and platform is None):
            type_feat[t] = platform
    for c in cset:
        if c not in command_feat or (command_feat[c] and platform is None):
            command_feat[c] = platform
    if number is None or name in LOADER_EXTENSIONS:
        exported |= {c for c in cnames if c in commands and not commands[c].get("alias")}

enum_values, extra_consts, string_consts = {}, {}, {}
for bname, block in enum_blocks.items():
    for e in block.findall("enum"):
        if not for_vulkan(e):
            continue
        if e.get("alias"):
            v = ("alias", e.get("alias"))
        elif e.get("bitpos") is not None:
            v = 1 << int(e.get("bitpos"))
        else:
            v = int(e.get("value"), 0)
        enum_values.setdefault(bname, []).append((e.get("name"), v))

for name, platform, reqs, number in included:
    for r in reqs:
        for e in r.findall("enum"):
            if not for_vulkan(e):
                continue
            ext, en = e.get("extends"), e.get("name")
            if ext is None:
                value = e.get("value")
                if value and value.startswith('"'):
                    string_consts.setdefault(en, (value.strip('"'), platform))
                elif value and re.match(r"^-?\d+$", value):
                    extra_consts.setdefault(en, (int(value), platform))
                continue
            if e.get("alias"):
                v = ("alias", e.get("alias"))
            elif e.get("offset") is not None:
                v = 1000000000 + (int(e.get("extnumber") or number) - 1) * 1000 + int(e.get("offset"))
                v = -v if e.get("dir") == "-" else v
            elif e.get("bitpos") is not None:
                v = 1 << int(e.get("bitpos"))
            else:
                v = int(e.get("value"), 0)
            enum_values.setdefault(ext, []).append((en, v))


def enum_width(name):
    if enum_blocks.get(name) is not None and enum_blocks[name].get("bitwidth") == "64":
        return 64
    for t in types.values():
        if t.get("category") == "bitmask" and t.get("bitvalues") == name and t.find("type") is not None \
                and t.find("type").text == "VkFlags64":
            return 64
    return 32


layout_cache = {}


def layout(tname):
    if tname in layout_cache:
        return layout_cache[tname]
    f = floof_base(tname)
    t = types.get(tname)
    if f.endswith("*") or (t is not None and t.get("category") in ("handle", "funcpointer")):
        r = (8, 8)
    elif f in SIZES:
        r = SIZES[f]
    elif t.get("alias"):
        r = layout(t.get("alias"))
    elif t.get("category") == "enum":
        r = (8, 8) if enum_width(tname) == 64 else (4, 4)
    elif t.get("category") in ("basetype", "bitmask"):
        r = layout(t.find("type").text)
    else:
        r = record_layout(t)
    layout_cache[tname] = r
    return r


def members_of(t):
    """(type, dims, name, size, align, default) per field, with C bitfields packed into whole integers."""
    out, group = [], None
    for m in t.findall("member"):
        if not for_vulkan(m):
            continue
        ftype, dims, bits, tname, depth = floof_decl(m)
        name = m.find("name").text
        if bits is not None:
            unit = SIZES.get(floof_base(tname), (4, 4))[0] * 8
            if group is not None and group["used"] + bits <= group["unit"]:
                group["names"].append(name)
                group["used"] += bits
            else:
                group = {"names": [name], "used": bits, "unit": unit}
                out.append(group)
            continue
        group = None
        size, align = (8, 8) if depth else layout(tname)
        for d in dims:
            size *= d
        out.append((ftype, dims, name, size, align, m.get("values")))
    return [(f"u{g['unit']}", [], "_".join(g["names"]), g["unit"] // 8, g["unit"] // 8, None)
            if isinstance(g, dict) else g for g in out]


def record_layout(t):
    members = members_of(t)
    if t.get("category") == "union":
        size, align = max(m[3] for m in members), max(m[4] for m in members)
    else:
        size, align = 0, 1
        for m in members:
            size = (size + m[4] - 1) // m[4] * m[4] + m[3]
            align = max(align, m[4])
    return (size + align - 1) // align * align, align


header_version = next(int(re.search(r"(\d+)\s*$", "".join(t.itertext()).strip()).group(1))
                      for t in root.find("types")
                      if t.get("category") == "define" and t.find("name") is not None
                      and t.find("name").text == "VK_HEADER_VERSION")

out = ["module vulkan;", "", 'require "vulkan" @feat(POSIX);', 'require "vulkan-1" @feat(WIN32);', ""]
HEADER_LINES = len(out)
emit = out.append

emit(f"    pub const u32 VK_HEADER_VERSION = {header_version};")
for minor in range(5):
    emit(f"    pub const u32 VK_API_VERSION_1_{minor} = {(1 << 22) | (minor << 12)};")
emit(f"    pub const u32 VK_HEADER_VERSION_COMPLETE = {(1 << 22) | (4 << 12) | header_version};")
for name, (ft, v) in api_constants.items():
    emit(f"    pub const {ft} {name} = {lit(v)};")
for name, (v, platform) in sorted(extra_consts.items()):
    emit(f"    pub const u32 {name}{feat(platform)} = {v};")
for name, (v, platform) in string_consts.items():
    emit(f'    pub const char* {name}{feat(platform)} = "{v}";')
emit("")
emit("""    pub u32 VK_MAKE_API_VERSION(u32 variant, u32 major, u32 minor, u32 patch)
    {
        return (variant << 29) | (major << 22) | (minor << 12) | patch;
    }

    pub u32 VK_MAKE_VERSION(u32 major, u32 minor, u32 patch)
    {
        return (major << 22) | (minor << 12) | patch;
    }

    pub u32 VK_API_VERSION_VARIANT(u32 version)
    {
        return version >> 29;
    }

    pub u32 VK_API_VERSION_MAJOR(u32 version)
    {
        return (version >> 22) & 127;
    }

    pub u32 VK_API_VERSION_MINOR(u32 version)
    {
        return (version >> 12) & 1023;
    }

    pub u32 VK_API_VERSION_PATCH(u32 version)
    {
        return version & 4095;
    }
""")

for name, kind in EXTERNAL.items():
    if name in type_feat:
        if kind == "opaque":
            emit(f"    pub struct {name}{feat(type_feat[name])} {{ }}")
        else:
            emit(f"    pub typename {name} = {kind};")
emit("")

order = [n for n in types if n in type_feat]
struct_names = []

for n in order:
    t, platform = types[n], type_feat[n]
    cat = t.get("category")
    if t.get("alias"):
        emit(f"    pub typename {n} = {t.get('alias')};")
    elif cat == "basetype":
        if t.find("type") is None:
            emit(f"    pub struct {n}{feat(platform)} {{ }}")
        else:
            emit(f"    pub typename {n} = {floof_base(t.find('type').text)}{'*' * (t.find('type').tail or '').count('*')};")
    elif cat == "handle":
        emit(f"    pub typename {n} = void*;")
    elif cat == "bitmask":
        emit(f"    pub typename {n} = {t.find('type').text};")
    elif cat == "enum":
        is_bitmask = enum_blocks.get(n) is not None and enum_blocks[n].get("type") == "bitmask"
        base = "u64" if enum_width(n) == 64 else ("u32" if is_bitmask else "i32")
        emit(f"    pub typename {n} = {base};")
        values = enum_values.get(n, [])
        direct = {en: v for en, v in values if not isinstance(v, tuple)}
        aliases = {en: v[1] for en, v in values if isinstance(v, tuple)}
        seen = set()
        for en, v in values:
            if en in seen:
                continue
            seen.add(en)
            target = en
            while target in aliases:
                target = aliases[target]
            if target not in direct:
                continue
            v = direct[target]
            if base == "i32" and v >= 2**31:
                v -= 2**32
            emit(f"    pub const {n} {en}{feat(platform)} = {lit(v)};")
emit("")

for n in order:
    t = types[n]
    if t.get("alias") or t.get("category") != "funcpointer":
        continue
    proto = t.find("proto")
    ret = floof_base(proto.find("type").text) + "*" * (proto.find("type").tail or "").count("*")
    params = []
    for p in t.findall("param"):
        ftype, dims, _, _, _ = floof_decl(p)
        params.append(ftype + ("*" if dims else ""))
    emit(f"    pub typename {n} = {ret} ({', '.join(params)});")
emit("")

for n in order:
    t = types[n]
    if t.get("alias") or t.get("category") not in ("struct", "union"):
        continue
    struct_names.append((n, type_feat[n]))
    members = members_of(t)
    if t.get("category") == "union":
        members = [max(members, key=lambda m: (m[3], m[4]))]
    lines = []
    for ftype, dims, name, size, align, default in members:
        line = f"        {ftype}{''.join(f'[{d}]' for d in dims)} {ident(name)}"
        if default and name == "sType":
            line += f" = {default}"
        lines.append(line)
    out += [f"    pub struct {n}{feat(type_feat[n])}", "    {", "\n".join(l + ";" for l in lines), "    }", ""]

pfns, externs = [], []
command_order = list(commands)
for n in sorted(command_feat, key=command_order.index):
    c = commands[n]
    if c.get("alias"):
        pfns.append(f"    pub typename PFN_{n} = PFN_{c.get('alias')};")
        continue
    proto = c.find("proto")
    ret = floof_base(proto.find("type").text) + "*" * (proto.find("type").tail or "").count("*")
    params = []
    for p in c.findall("param"):
        if for_vulkan(p):
            ftype, dims, _, _, _ = floof_decl(p)
            params.append(f"{ftype}{'*' if dims else ''} {ident(p.find('name').text)}")
    plist = ", ".join(params)
    pfns.append(f"    pub typename PFN_{n} = {ret} ({plist});")
    if n in exported:
        externs.append(f"    pub extern \"C\" {'' if ret == 'void' else ret + ' '}{n}({plist}){feat(command_feat[n])};")

out += pfns + [""] + externs
body = "\n".join(out[HEADER_LINES:]).split("\n")
out = out[:HEADER_LINES] + [l[4:] if l.startswith("    ") else l for l in body]
open(args.out, "w").write("\n".join(out) + "\n")

if args.sizes:
    plain = [n for n, platform in struct_names if platform is None]
    c = ["#include <stdio.h>", "#include <vulkan/vulkan.h>", "int main(void) {"]
    c += [f'  printf("{n} %zu\\n", sizeof({n}));' for n in plain]
    open(args.sizes + ".c", "w").write("\n".join(c + ["  return 0; }"]) + "\n")
    fl = ["module main;", "", "using vulkan as *;", "", "pub i32 main()", "{"] \
        + [f'    println("{n} {{}}", sizeof({n}));' for n in plain]
    open(args.sizes + ".floof", "w").write("\n".join(fl + ["    return 0;", "}"]) + "\n")

print(f"{args.out}: {len(struct_names)} structs/unions, {len(externs)} externs, {len(pfns)} PFN types, "
      f"{len(included)} features/extensions")
