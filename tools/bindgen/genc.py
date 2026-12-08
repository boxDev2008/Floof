#!/usr/bin/env python3
"""Generates Floof bindings from a C header, using clang's JSON AST for declarations and
compiled C probes for the values and types of #define constants.

    python3 genc.py /usr/include/raylib.h --namespace Raylib --out raylib.floof --require 'require "raylib";'
"""
import argparse, json, os, re, shutil, subprocess, sys, tempfile

ap = argparse.ArgumentParser()
ap.add_argument("header")
ap.add_argument("--namespace", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--require", action="append", default=[], help="a require line, e.g. 'require \"raylib\";'")
ap.add_argument("--define", action="append", default=[], help="preprocessor define used when reading the header")
ap.add_argument("--map", action="append", default=[], help="C type to Floof type, e.g. 'VkInstance=void*'")
ap.add_argument("--macro-skip", default="", help="comma separated #defines to leave out")
ap.add_argument("--sizes", help="also write <prefix>.c and <prefix>.floof that print every struct's size")
args = ap.parse_args()

HEADER = os.path.realpath(args.header)
DEFINES = [f"-D{d}" for d in args.define]

RESERVED = {"return", "break", "continue", "if", "else", "while", "do", "for", "match", "new", "cast", "sizeof",
            "typeof", "true", "false", "null", "using", "namespace", "struct", "enum", "pub", "extern", "packed",
            "typename", "attrdef", "require", "const", "free", "any", "typeid"}

C_TYPES = {
    "void": "void", "_Bool": "bool", "bool": "bool", "char": "char", "signed char": "i8", "unsigned char": "u8",
    "short": "i16", "unsigned short": "u16", "int": "i32", "unsigned int": "u32", "unsigned": "u32",
    "long": "@LONG@", "unsigned long": "@ULONG@", "long long": "i64", "unsigned long long": "u64",
    "float": "f32", "double": "f64", "size_t": "usize", "int8_t": "i8", "uint8_t": "u8", "int16_t": "i16",
    "uint16_t": "u16", "int32_t": "i32", "uint32_t": "u32", "int64_t": "i64", "uint64_t": "u64",
    "uintptr_t": "usize", "intptr_t": "ssize", "va_list": "void*", "__builtin_va_list": "void*",
    "__va_list_tag": "void",
}
for m in args.map:
    k, v = m.split("=", 1)
    C_TYPES[k] = v


def ident(name):
    return name + "_" if name in RESERVED else name


def floof_type(qual):
    """Converts a C type spelling such as 'const char *const *' or 'float[4]' to Floof."""
    qual = qual.strip()
    if "(*)" in qual:
        raise ValueError("inline function pointer type: " + qual)
    dims = re.findall(r"\[(\d+)\]", qual)
    tokens = re.findall(r"\*|[A-Za-z_]\w*", qual.split("[")[0])
    const_base, words, depth = False, [], 0
    for t in tokens:
        if t == "*":
            depth += 1
        elif t == "const":
            const_base = const_base or depth == 0
        elif t in ("struct", "enum", "union", "volatile", "restrict", "__restrict"):
            continue
        elif depth == 0:
            words.append(t)
    base = C_TYPES.get(" ".join(words), " ".join(words))
    if base.endswith("*"):
        depth += base.count("*")
        base = base.rstrip("*")
    return ("const " if const_base and depth else "") + base + "*" * depth + "".join(f"[{d}]" for d in dims)


def function_type(node):
    """Floof function type for a node whose type is (a pointer to) a C function prototype."""
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            if n.get("kind") == "FunctionProtoType":
                parts = n["inner"]
                ret = floof_type(parts[0]["type"]["qualType"])
                params = ", ".join(floof_type(p["type"]["qualType"]) for p in parts[1:])
                return f"({params})" + ("" if ret == "void" else f" -> {ret}")
            stack += n.get("inner", [])
    raise ValueError("no function prototype under node")


def any_type(node):
    qual = node["type"]["qualType"]
    return function_type(node) if "(*)" in qual else floof_type(qual)


def ids_under(node, key):
    found = []
    if isinstance(node, dict):
        if isinstance(node.get(key), dict) and "id" in node[key]:
            found.append(node[key]["id"])
        for v in node.values():
            found += ids_under(v, key)
    elif isinstance(node, list):
        for v in node:
            found += ids_under(v, key)
    return found


ast = json.loads(subprocess.run(
    ["clang", "-Xclang", "-ast-dump=json", "-fsyntax-only", "-x", "c", "-std=c11"] + DEFINES + [HEADER],
    capture_output=True, text=True, check=True).stdout)

current_file = [None]


def from_header(node):
    loc = node.get("loc", {})
    f = loc.get("file") or loc.get("expansionLoc", {}).get("file") or loc.get("spellingLoc", {}).get("file")
    if f:
        current_file[0] = os.path.realpath(f)
    return current_file[0] == HEADER


decls = [n for n in ast["inner"] if from_header(n)]
records = {n["id"]: n for n in decls if n["kind"] == "RecordDecl" and n.get("completeDefinition")}
enums = {n["id"]: n for n in decls if n["kind"] == "EnumDecl"}
typedef_name = {}
for n in decls:
    if n["kind"] == "TypedefDecl":
        for i in ids_under(n, "decl") + ids_under(n, "ownedTagDecl"):
            if i in records or i in enums:
                typedef_name.setdefault(i, n["name"])


def tag_name(node):
    return typedef_name.get(node["id"]) or node.get("name")


body, struct_names, opaque, emitted = [], [], set(), set()
functions = []

for n in decls:
    kind = n["kind"]
    if kind == "RecordDecl" and n.get("completeDefinition"):
        name = tag_name(n)
        if not name or name in emitted:
            continue
        emitted.add(name)
        struct_names.append(name)
        fields = []
        for f in n.get("inner", []):
            if f["kind"] != "FieldDecl":
                continue
            if f.get("isBitfield"):
                sys.exit(f"bitfield in {name}: not supported")
            t = any_type(f)
            m = re.match(r"^(.*?)((\[\d+\])*)$", t)
            fields.append(f"        {m.group(1)}{m.group(2)} {ident(f['name'])}")
        body += [f"    pub struct {name}", "    {", ",\n".join(fields), "    }", ""]
    elif kind == "EnumDecl":
        name = tag_name(n)
        values, prev = [], -1
        for c in n.get("inner", []):
            if c["kind"] != "EnumConstantDecl":
                continue
            explicit = [int(s["value"]) for s in c.get("inner", []) if "value" in s]
            prev = explicit[0] if explicit else prev + 1
            values.append((c["name"], prev))
        if name and name not in emitted:
            emitted.add(name)
            body += [f"    pub enum {name} : i32", "    {", ",\n".join(f"        {k} = {v}" for k, v in values), "    }", ""]
        elif not name:
            body += [f"    pub const i32 {k} = {v};" for k, v in values] + [""]
    elif kind == "TypedefDecl":
        name = n["name"]
        if name in emitted:
            continue
        qual = n["type"]["qualType"]
        target = next((i for i in ids_under(n, "decl") + ids_under(n, "ownedTagDecl") if i in records or i in enums), None)
        if target is not None and "*" not in qual:
            tname = tag_name(records.get(target) or enums[target])
            if tname != name:
                body += [f"    pub typename {name} = {tname};", ""]
            continue
        if "(*)" in qual:
            body += [f"    pub typename {name} = {function_type(n)};", ""]
            continue
        m = re.match(r"^struct (\w+)$", qual)
        if m:
            sname = m.group(1)
            if sname not in emitted:
                emitted.add(sname)
                opaque.add(sname)
                body += [f"    pub struct {sname} {{ }}", ""]
            if sname != name:
                body += [f"    pub typename {name} = {sname};", ""]
            continue
        emitted.add(name)
        body += [f"    pub typename {name} = {floof_type(qual)};", ""]
    elif kind == "FunctionDecl":
        functions.append(n)

header_text = open(HEADER).read()
skip = set(filter(None, args.macro_skip.split(",")))
macros = list(dict.fromkeys(
    m.group(1) for m in re.finditer(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z]\w*)[ \t]+\S", header_text, re.M)
    if m.group(1) not in skip))

KIND_INT, KIND_UINT, KIND_F32, KIND_F64, KIND_STR, KIND_STRUCT = 1, 2, 5, 6, 7, 100


def kind_probe(names):
    assoc = ("int: 1, unsigned int: 2, long: 1, unsigned long: 2, long long: 1, unsigned long long: 2, "
             "float: 5, double: 6, char*: 7, const char*: 7"
             + "".join(f", {s}: {KIND_STRUCT + i}" for i, s in enumerate(struct_names) if s not in opaque))
    lines = ["#include <stdio.h>", f'#include "{HEADER}"', f"#define KIND(x) _Generic((x), {assoc}, default: 0)",
             "int main(void) {"]
    lines += [f'  printf("%s %d\\n", "{n}", KIND({n}));' for n in names]
    return "\n".join(lines + ["  return 0; }"])


def value_probe(items):
    lines = ["#include <stdio.h>", f'#include "{HEADER}"', "int main(void) {"]
    for n, k in items:
        if k == KIND_INT:
            lines.append(f'  printf("%s %d %lld\\n", "{n}", {k}, (long long)({n}));')
        elif k == KIND_UINT:
            lines.append(f'  printf("%s %d %llu\\n", "{n}", {k}, (unsigned long long)({n}));')
        elif k in (KIND_F32, KIND_F64):
            lines.append(f'  printf("%s %d %.17g\\n", "{n}", {k}, (double)({n}));')
        elif k == KIND_STR:
            lines.append(f'  printf("%s %d %s\\n", "{n}", {k}, (const char*)({n}));')
        else:
            lines.append(f'  {{ __typeof__({n}) v = {n}; const unsigned char* p = (const unsigned char*)&v;'
                         f' printf("%s %d", "{n}", {k}); for (size_t i = 0; i < sizeof(v); i++) printf(" %u", p[i]);'
                         f' printf("\\n"); }}')
    return "\n".join(lines + ["  return 0; }"])


def compile_and_run(make, items, name_of):
    tmp = tempfile.mkdtemp()
    src, exe = os.path.join(tmp, "probe.c"), os.path.join(tmp, "probe")
    try:
        for _ in range(200):
            open(src, "w").write(make(items))
            r = subprocess.run(["clang", "-std=c11", "-w"] + DEFINES + [src, "-o", exe], capture_output=True, text=True)
            if r.returncode == 0:
                return subprocess.run([exe], capture_output=True, text=True, check=True).stdout
            lines = open(src).read().split("\n")
            bad = set()
            for e in re.finditer(r"probe\.c:(\d+):\d+: error", r.stderr):
                m = re.search(r'"(\w+)"', lines[int(e.group(1)) - 1])
                if m:
                    bad.add(m.group(1))
            if not bad:
                sys.exit("cannot isolate a failing #define:\n" + r.stderr[:2000])
            items = [i for i in items if name_of(i) not in bad]
        sys.exit("too many failing #defines")
    finally:
        shutil.rmtree(tmp)


kinds = []
for line in compile_and_run(kind_probe, macros, lambda n: n).split("\n"):
    if line.strip():
        n, k = line.split()
        if int(k) and n not in emitted:
            kinds.append((n, int(k)))

consts = []
for line in compile_and_run(value_probe, kinds, lambda nk: nk[0]).split("\n"):
    if not line.strip():
        continue
    name, k, rest = (line.split(" ", 2) + [""])[:3]
    k = int(k)
    if k == KIND_INT:
        v = int(rest)
        consts.append(f"    pub const {'i32' if -2**31 <= v < 2**31 else 'i64'} {name} = {v};")
    elif k == KIND_UINT:
        v = int(rest)
        consts.append(f"    pub const {'u32' if v < 2**32 else 'u64'} {name} = {v};")
    elif k in (KIND_F32, KIND_F64):
        consts.append(f"    pub const {'f32' if k == KIND_F32 else 'f64'} {name} = {float(rest)!r};")
    elif k == KIND_STR:
        consts.append(f'    pub const char* {name} = "' + rest.replace("\\", "\\\\").replace('"', '\\"') + '";')
    else:
        sname = struct_names[k - KIND_STRUCT]
        rec = next(r for r in records.values() if tag_name(r) == sname)
        fields = [f for f in rec["inner"] if f["kind"] == "FieldDecl"]
        raw = [int(b) for b in rest.split()]
        if len(fields) == len(raw) and all(floof_type(f["type"]["qualType"]) == "u8" for f in fields):
            consts.append(f"    pub const {sname} {name} = {sname}{{{', '.join(map(str, raw))}}};")

externs = []
for f in functions:
    qual = f["type"]["qualType"]
    ret = floof_type(qual[:qual.index("(")])
    params = [f"{any_type(p)} {ident(p.get('name', f'arg{i}'))}"
              for i, p in enumerate(x for x in f.get("inner", []) if x["kind"] == "ParmVarDecl")]
    if f.get("variadic"):
        params.append("...")
    line = f"    pub extern \"C\" {'' if ret == 'void' else ret + ' '}{f['name']}({', '.join(params)})"
    if "@LONG@" in line or "@ULONG@" in line:
        externs.append(line.replace("@LONG@", "i64").replace("@ULONG@", "u64") + " @feat(POSIX);")
        externs.append(line.replace("@LONG@", "i32").replace("@ULONG@", "u32") + " @feat(WIN32);")
    else:
        externs.append(line + ";")

out = list(args.require) + ([""] if args.require else []) + [f"namespace {args.namespace}", "{"]
content = (consts + [""] if consts else []) + body + externs
while content and content[-1] == "":
    content.pop()
out += content + ["}"]
text = "\n".join(out) + "\n"
if "@LONG@" in text or "@ULONG@" in text:
    sys.exit("C 'long' appears outside a function declaration; it has no fixed size across platforms")
open(args.out, "w").write(text)

if args.sizes:
    complete = [s for s in struct_names if s not in opaque]
    c = ["#include <stdio.h>"] + [f"#define {d[2:].replace('=', ' ')}" for d in DEFINES] + [f'#include "{HEADER}"',
                                                                                          "int main(void) {"]
    c += [f'  printf("{s} %zu\\n", sizeof({s}));' for s in complete]
    open(args.sizes + ".c", "w").write("\n".join(c + ["  return 0; }"]) + "\n")
    fl = ["pub i32 main()", "{"] + [f'    println("{s} {{}}", sizeof({args.namespace}.{s}));' for s in complete]
    open(args.sizes + ".floof", "w").write("\n".join(fl + ["    return 0;", "}"]) + "\n")

print(f"{args.out}: {len(struct_names)} structs, {len(externs)} functions, {len(consts)} constants")
