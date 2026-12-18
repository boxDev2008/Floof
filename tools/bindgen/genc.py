#!/usr/bin/env python3
"""Generates Floof bindings from C headers.

The headers are read twice through clang's JSON AST, once for Linux and once for Windows
(x86_64-w64-windows-gnu, using the mingw headers). Declarations that come out the same are emitted
once; the rest get a @feat(POSIX) and a @feat(WIN32) version. Struct layouts are checked against
offsets and sizes measured by compiling a probe for each target: unions become their largest member,
bitfields are packed into whole integers, and a struct whose layout cannot be reproduced becomes an
opaque block of the right size and alignment. #define constants are evaluated by a compiled probe.

    python3 genc.py /usr/include/raylib.h --out raylib.floof --require 'require "raylib";'
"""
import argparse, json, os, re, shutil, struct, subprocess, sys, tempfile

ap = argparse.ArgumentParser()
ap.add_argument("headers", nargs="+")
ap.add_argument("--out", required=True)
ap.add_argument("--require", action="append", default=[], help="a require line, e.g. 'require \"raylib\";'")
ap.add_argument("--define", action="append", default=[], help="preprocessor define used when reading the headers")
ap.add_argument("--include", action="append", default=[], help="extra include directory")
ap.add_argument("--accept", action="append", default=[],
                help="file or directory whose declarations are emitted (default: the headers given)")
ap.add_argument("--map", action="append", default=[], help="C type to Floof type, e.g. 'VkInstance=void*'")
ap.add_argument("--macro-skip", default="", help="comma separated #defines to leave out")
ap.add_argument("--skip", default="", help="regex of declaration names to leave out")
ap.add_argument("--enum-style", choices=["enum", "const"], default="enum",
                help="'enum': Floof enums; 'const': a typename plus C-style constants")
ap.add_argument("--extra", help="Floof source appended to the module")
ap.add_argument("--targets", default="posix,win32")
ap.add_argument("--pascal-types", action="store_true",
                help="rename the declared structs and typenames to PascalCase (mgfx_init_info -> MgfxInitInfo)")
ap.add_argument("--sizes", help="also write <prefix>.c and <prefix>.floof that print every struct's size")
args = ap.parse_args()

HEADERS = [os.path.realpath(h) for h in args.headers]
ACCEPT = [os.path.realpath(a) for a in (args.accept or args.headers)]
DEFINES = [f"-D{d}" for d in args.define]
INCLUDES = [f"-I{os.path.realpath(i)}" for i in args.include]
SKIP = re.compile(args.skip) if args.skip else None

TARGETS = {
    "posix": {"triple": None, "feat": "POSIX", "long": "i64", "ulong": "u64", "wchar": "i32"},
    "win32": {"triple": "x86_64-w64-windows-gnu", "feat": "WIN32", "long": "i32", "ulong": "u32", "wchar": "u16"},
}

RESERVED = {"return", "break", "continue", "if", "else", "while", "do", "for", "match", "new", "cast", "sizeof",
            "typeof", "true", "false", "null", "import", "struct", "enum", "pub", "extern",
            "typename", "attrdef", "require", "const", "free", "any", "typeid"}
FLOOF_BUILTINS = {"void", "bool", "char", "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64", "usize", "ssize",
                  "f32", "f64", "typeid", "any"}

BASE_TYPES = {
    "void": "void", "_Bool": "bool", "bool": "bool", "char": "char", "signed char": "i8", "unsigned char": "u8",
    "short": "i16", "unsigned short": "u16", "int": "i32", "unsigned int": "u32", "unsigned": "u32",
    "long long": "i64", "unsigned long long": "u64", "float": "f32", "double": "f64",
    "size_t": "usize", "int8_t": "i8", "uint8_t": "u8", "int16_t": "i16", "uint16_t": "u16",
    "int32_t": "i32", "uint32_t": "u32", "int64_t": "i64", "uint64_t": "u64", "uintptr_t": "usize",
    "intptr_t": "ssize", "ptrdiff_t": "ssize", "va_list": "void*", "__builtin_va_list": "void*",
    "__va_list_tag": "void", "__gnuc_va_list": "void*", "char16_t": "u16", "char32_t": "u32",
    "signed": "i32", "signed int": "i32", "short int": "i16", "signed short": "i16", "unsigned short int": "u16",
    "long long int": "i64", "unsigned long long int": "u64", "long unsigned int": "u64",
}
USER_MAP = dict(m.split("=", 1) for m in args.map)


def ident(name):
    return name + "_" if name in RESERVED else name


def feat_attr(feat):
    return f" @feat({feat})" if feat else ""


class Unsupported(Exception):
    pass


def wrapper_source():
    return "".join(f'#include "{h}"\n' for h in HEADERS)


def clang_cmd(target):
    t = TARGETS[target]
    cmd = ["clang", "-x", "c", "-std=c11", "-w"] + DEFINES + INCLUDES
    if t["triple"]:
        cmd += [f"--target={t['triple']}", "-idirafter", "/usr/include"]
    return cmd


def probe_numbers(target, exprs):
    """Values of integer constant expressions for a target, read from a compiled object."""
    if not exprs:
        return []
    tmp = tempfile.mkdtemp()
    try:
        src = os.path.join(tmp, "probe.c")
        obj = os.path.join(tmp, "probe.o")
        body = ",\n".join(f"(unsigned long long)({e})" for e in exprs)
        open(src, "w").write(wrapper_source() + "#include <stddef.h>\n"
                             "__attribute__((used, section(\".fprobe\"))) const unsigned long long fprobe[] = {\n"
                             + body + "\n};\n")
        r = subprocess.run(clang_cmd(target) + ["-c", src, "-o", obj], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"probe failed for {target}:\n{r.stderr[:3000]}")
        out = os.path.join(tmp, "probe.bin")
        subprocess.run(["llvm-objcopy", f"--dump-section=.fprobe={out}", obj], check=True)
        data = open(out, "rb").read()
        return list(struct.unpack(f"<{len(exprs)}Q", data[:8 * len(exprs)]))
    finally:
        shutil.rmtree(tmp)


class Target:
    def __init__(self, name):
        self.name = name
        self.cfg = TARGETS[name]
        src_dir = tempfile.mkdtemp()
        src = os.path.join(src_dir, "wrapper.c")
        open(src, "w").write(wrapper_source())
        r = subprocess.run(clang_cmd(name) + ["-Xclang", "-ast-dump=json", "-fsyntax-only", src],
                           capture_output=True, text=True)
        shutil.rmtree(src_dir)
        if r.returncode != 0:
            sys.exit(f"clang failed for {name}:\n{r.stderr[:3000]}")
        self.ast = json.loads(r.stdout)
        self.collect()

    def accepted(self, path):
        return any(path == a or path.startswith(a.rstrip("/") + "/") for a in ACCEPT)

    def collect(self):
        current = [None]
        self.decls = []
        self.by_id = {}

        def index(n):
            if isinstance(n, dict):
                if "id" in n and n.get("kind") in ("RecordDecl", "EnumDecl"):
                    self.by_id[n["id"]] = n
                for v in n.get("inner", []):
                    index(v)

        for n in self.ast["inner"]:
            loc = n.get("loc", {})
            f = loc.get("file") or loc.get("expansionLoc", {}).get("file") or loc.get("spellingLoc", {}).get("file")
            if f:
                current[0] = os.path.realpath(f)
            index(n)
            if current[0] and self.accepted(current[0]):
                self.decls.append(n)

        self.typedef_name = {}
        for n in self.decls:
            if n["kind"] == "TypedefDecl":
                for i in self.ids_under(n):
                    if i in self.by_id and self.by_id[i].get("kind") in ("RecordDecl", "EnumDecl"):
                        self.typedef_name.setdefault(i, n["name"])
        self.complete_records = {}
        for n in self.decls:
            if n["kind"] == "RecordDecl" and n.get("completeDefinition"):
                name = self.tag_name(n)
                if name:
                    self.complete_records[name] = n
        self.tag_rename = {}
        for n in self.decls:
            if n["kind"] in ("RecordDecl", "EnumDecl") and n.get("name") and self.typedef_name.get(n["id"]) \
                    and self.typedef_name[n["id"]] != n["name"]:
                self.tag_rename[n["name"]] = self.typedef_name[n["id"]]

    @staticmethod
    def ids_under(node):
        found = []
        stack = [node]
        while stack:
            n = stack.pop()
            if isinstance(n, dict):
                for key in ("decl", "ownedTagDecl"):
                    if isinstance(n.get(key), dict) and "id" in n[key]:
                        found.append(n[key]["id"])
                stack += [v for v in n.values() if isinstance(v, (dict, list))]
            elif isinstance(n, list):
                stack += n
        return found

    def tag_name(self, node):
        return self.typedef_name.get(node["id"]) or node.get("name")

    def base_type(self, words):
        name = " ".join(words)
        if name in USER_MAP:
            return USER_MAP[name]
        if name == "long" or name == "long int":
            return self.cfg["long"]
        if name in ("unsigned long", "unsigned long int", "long unsigned int"):
            return self.cfg["ulong"]
        if name == "wchar_t":
            return self.cfg["wchar"]
        if name in BASE_TYPES:
            return BASE_TYPES[name]
        return self.tag_rename.get(name, name)

    def floof_type(self, qual, desugared=None):
        qual = qual.strip()
        if "(*)" in qual:
            return self.function_pointer(qual)
        if "(^" in qual or "(**)" in qual:
            raise Unsupported("unsupported function type: " + qual)
        if "(unnamed" in qual or "(anonymous" in qual:
            raise Unsupported("anonymous type: " + qual)
        dims = re.findall(r"\[(\d*)\]", qual)
        if any(d == "" for d in dims):
            raise Unsupported("flexible array: " + qual)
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
        base = self.base_type(words)
        if base in self.fn_typedefs and depth > 0:
            depth -= 1
        known = base in FLOOF_BUILTINS or base.endswith("*") or base in self.known_names
        if not known and desugared and desugared != qual:
            return self.floof_type(desugared)
        if not known and depth == 0:
            raise Unsupported("unknown type by value: " + qual)
        if not known:
            self.foreign_opaque.add(base)
        if base.endswith("*"):
            const_base = const_base or base.startswith("const ")
            depth += base.count("*")
            base = base.replace("const ", "").rstrip("*")
        return ("const " if const_base and depth else "") + base + "*" * depth + "".join(f"[{d}]" for d in dims)

    def function_pointer(self, qual):
        """Floof type for a C function pointer spelling such as 'int (*)(void *, char **)'."""
        if qual in USER_MAP:
            return USER_MAP[qual]
        array_pointer = re.fullmatch(r"([^()]*)\(\*\)(?:\[\d+\])+", qual.strip())
        if array_pointer:
            return self.floof_type(array_pointer.group(1) + "*")
        depth = 0
        for i, ch in enumerate(qual):
            if qual.startswith("(*)", i) and depth == 0:
                ret, rest = qual[:i].strip(), qual[i + 3:].strip()
                break
            depth += {"(": 1, ")": -1}.get(ch, 0)
        else:
            raise Unsupported("cannot read function pointer: " + qual)
        if not (rest.startswith("(") and rest.endswith(")")):
            raise Unsupported("function pointer with array or qualifier: " + qual)
        inner, params, depth, cur = rest[1:-1], [], 0, ""
        for ch in inner:
            if ch == "," and depth == 0:
                params.append(cur.strip())
                cur = ""
                continue
            depth += {"(": 1, ")": -1}.get(ch, 0)
            cur += ch
        if cur.strip():
            params.append(cur.strip())
        if params == ["void"]:
            params = []
        if "..." in params:
            raise Unsupported("variadic function pointer: " + qual)
        ptypes = ", ".join(self.floof_type(x) for x in params)
        rtype = self.floof_type(ret)
        return f"{rtype} ({ptypes})"

    def function_type(self, node):
        stack = [node]
        while stack:
            n = stack.pop()
            if isinstance(n, dict):
                if n.get("kind") == "FunctionProtoType":
                    parts = n["inner"]
                    ret = self.type_of(parts[0])
                    params = ", ".join(self.type_of(p) for p in parts[1:])
                    variadic = ", ..." if n.get("variadic") else ""
                    if variadic:
                        raise Unsupported("variadic function pointer")
                    return f"{ret} ({params})"
                if n.get("kind") == "FunctionNoProtoType":
                    raise Unsupported("function pointer without prototype")
                stack += n.get("inner", [])
        raise Unsupported("no function prototype")

    def type_of(self, node):
        t = node.get("type", {})
        qual = t.get("qualType", "")
        if "(*)" in qual:
            try:
                return self.function_type(node)
            except Unsupported:
                return self.function_pointer(qual)
        return self.floof_type(qual, t.get("desugaredQualType"))


def record_fields(rec):
    return [f for f in rec.get("inner", []) if f["kind"] == "FieldDecl"]


def anon_record_of(t, field, rec):
    """The RecordDecl an anonymous or unnamed-type field refers to."""
    for i in Target.ids_under(field):
        if i in t.by_id and t.by_id[i].get("kind") == "RecordDecl":
            return t.by_id[i]
    inner = rec.get("inner", [])
    idx = inner.index(field)
    for j in range(idx - 1, -1, -1):
        if inner[j]["kind"] == "RecordDecl":
            return inner[j]
    raise Unsupported("cannot find anonymous record")


def is_anonymous_type(field):
    q = field.get("type", {}).get("qualType", "")
    return "(unnamed" in q or "(anonymous" in q


class RecordPlan:
    """How one record is emitted for a target: a list of fields, or an opaque block of the right size."""

    def __init__(self, t, rec, name, root_ctype, path):
        self.t, self.rec, self.name, self.root_ctype, self.path = t, rec, name, root_ctype, path
        self.nested = []
        self.opaque_forced = False
        self.lines = []
        try:
            self.items = self.plan_members(rec)
        except Unsupported:
            self.items = None

    def member_path(self, name):
        return f"{self.path}.{name}" if self.path else name

    def plan_members(self, rec):
        fields = record_fields(rec)
        if rec.get("tagUsed") == "union":
            choices = [f for f in fields if f.get("name") and not f.get("isBitfield")]
            if not choices:
                raise Unsupported("union without named members")
            types = {}
            for f in choices:
                if is_anonymous_type(f):
                    if re.search(r"\[\d+\]$", f["type"]["qualType"]):
                        raise Unsupported("union member array of anonymous type")
                    sub = anon_record_of(self.t, f, rec)
                    nested = RecordPlan(self.t, sub, f"{self.name}_{f['name']}", self.root_ctype,
                                        self.member_path(f["name"]))
                    self.nested.append(nested)
                    types[f["name"]] = nested.name
            return [("union", choices, types)]
        items = []
        group = None
        for f in fields:
            name = f.get("name")
            if f.get("isBitfield"):
                width = int(next((s.get("value") for s in f.get("inner", []) if "value" in s), "0"))
                unit = BITFIELD_UNITS.get(f["type"]["qualType"].replace("const ", ""), 32)
                if group is not None and group["used"] + width <= group["unit"] and group["unit"] == unit:
                    group["names"].append(name or "pad")
                    group["used"] += width
                else:
                    group = {"names": [name or "pad"], "used": width, "unit": unit}
                    items.append(("bits", group))
                continue
            group = None
            if not name:
                items += self.plan_members(anon_record_of(self.t, f, rec))
                continue
            if is_anonymous_type(f):
                sub = anon_record_of(self.t, f, rec)
                dims = re.findall(r"\[(\d+)\]", f["type"]["qualType"].split(")")[-1])
                element = self.member_path(name) + "[0]" * len(dims)
                nested = RecordPlan(self.t, sub, f"{self.name}_{name}", self.root_ctype, element)
                self.nested.append(nested)
                items.append(("field", nested.name + "".join(f"[{d}]" for d in dims), name))
                continue
            items.append(("field", self.t.type_of(f), name))
        return items


BITFIELD_UNITS = {"char": 8, "unsigned char": 8, "uint8_t": 8, "short": 16, "unsigned short": 16, "uint16_t": 16,
                  "long long": 64, "unsigned long long": 64, "uint64_t": 64, "int64_t": 64}


def plan_record(t, rec, name):
    if name in t.typedef_name.values():
        root = name
    else:
        root = f"{rec.get('tagUsed', 'struct')} {rec.get('name', name)}"
    return RecordPlan(t, rec, name, root, "")


def plan_probes(plan):
    """Expressions measuring the record and every member the plan uses."""
    exprs = []
    root = plan.root_ctype
    full = plan.path

    def mem(p):
        return f"(({root}*)0)->{p}"

    if full:
        exprs += [f"sizeof({mem(full)})", f"_Alignof(__typeof__({mem(full)}))", f"offsetof({root}, {full})"]
    else:
        exprs += [f"sizeof({root})", f"_Alignof({root})"]
    if plan.items:
        for item in plan.items:
            if item[0] == "field":
                p = f"{full}.{item[2]}" if full else item[2]
                exprs += [f"offsetof({root}, {p})", f"sizeof({mem(p)})", f"_Alignof(__typeof__({mem(p)}))"]
            elif item[0] == "union":
                for c in item[1]:
                    p = f"{full}.{c['name']}" if full else c["name"]
                    exprs += [f"sizeof({mem(p)})", f"_Alignof(__typeof__({mem(p)}))"]
    for n in plan.nested:
        exprs += plan_probes(n)
    return exprs


def resolve_plan(plan, values):
    """Consumes probe values in the order plan_probes produced them and decides the final layout."""
    it = iter(values)
    plan.size, plan.align = next(it), next(it)
    base = next(it) if plan.path else 0
    lines = []
    ok = plan.items is not None
    computed = 0
    max_align = 1
    if plan.items:
        for item in plan.items:
            if item[0] == "field":
                off, size, align = next(it), next(it), next(it)
                off -= base
                computed = (computed + align - 1) // align * align
                if computed != off:
                    ok = False
                computed = off + size
                max_align = max(max_align, align)
                ftype = item[1]
                lines.append(f"{ftype} {ident(item[2])}")
            elif item[0] == "union":
                sizes = [(next(it), next(it), c) for c in item[1]]
                size, align, chosen = max(sizes, key=lambda s: (s[0], s[2]["name"] not in item[2], s[1]))
                try:
                    ftype = item[2].get(chosen["name"]) or plan.t.type_of(chosen)
                except Unsupported:
                    ok = False
                    continue
                computed = (computed + align - 1) // align * align + size
                max_align = max(max_align, align)
                lines.append(f"{ftype} {ident(chosen['name'])}")
            else:
                g = item[1]
                ub = g["unit"] // 8
                computed = (computed + ub - 1) // ub * ub + ub
                max_align = max(max_align, ub)
                lines.append(f"u{g['unit']} {'_'.join(g['names'])}")
    for n in plan.nested:
        consumed = len(plan_probes(n))
        resolve_plan(n, [next(it) for _ in range(consumed)])
    plan.extra_align = 0
    if lines and max_align < plan.align:
        plan.extra_align = plan.align
        max_align = plan.align
    computed = (computed + max_align - 1) // max_align * max_align if computed else 0
    if not lines or computed != plan.size or max_align != plan.align:
        ok = False
    if not ok and os.environ.get("FLOOF_BINDGEN_DEBUG"):
        print(f"  [{plan.t.name}] {plan.name}: computed size {computed} align {max_align}, "
              f"C size {plan.size} align {plan.align}, items {'unsupported' if plan.items is None else len(plan.items)}",
              file=sys.stderr)
    plan.lines = lines
    plan.opaque_forced = not ok
    return plan


def render_plan(plan, feat):
    out = []
    for n in plan.nested:
        out += render_plan(n, feat)
    if plan.opaque_forced:
        unit = {1: "u8", 2: "u16", 4: "u32", 8: "u64"}.get(min(plan.align, 8), "u8")
        ub = int(unit[1:]) // 8
        attrs = f" @align({plan.align})" if plan.align > 8 else ""
        count = max(plan.size // ub, 1)
        return out + [f"    pub struct {plan.name}{attrs}{feat_attr(feat)}", "    {", f"        {unit}[{count}] opaque;", "    }", ""]
    align_attr = f" @align({plan.extra_align})" if plan.extra_align else ""
    return out + [f"    pub struct {plan.name}{align_attr}{feat_attr(feat)}", "    {",
                  "\n".join("        " + l + ";" for l in plan.lines), "    }", ""]


def enum_base(values, node):
    fixed = node.get("fixedUnderlyingType", {}).get("qualType")
    if fixed:
        return BASE_TYPES.get(fixed, "i32")
    lo, hi = min(values, default=0), max(values, default=0)
    if lo >= -2**31 and hi < 2**31:
        return "i32"
    if lo >= 0 and hi < 2**32:
        return "u32"
    return "i64"


def generate(t):
    """Ordered (key, renderer) items for one target."""
    items = []
    skipped = []
    t.known_names = set(USER_MAP)
    t.foreign_opaque = set()
    t.fn_typedefs = {n["name"] for n in t.decls if n["kind"] == "TypedefDecl"
                     and "(*)" not in n["type"]["qualType"] and "(" in n["type"]["qualType"]
                     and "(unnamed" not in n["type"]["qualType"] and "(anonymous" not in n["type"]["qualType"]}
    for n in t.decls:
        if n["kind"] in ("RecordDecl", "TypedefDecl", "EnumDecl") and (n.get("name") or n["kind"] != "TypedefDecl"):
            name = t.tag_name(n) if n["kind"] != "TypedefDecl" else n["name"]
            if name:
                t.known_names.add(name)
    t.known_names |= set(t.complete_records)
    for n in t.decls:
        if n["kind"] == "RecordDecl" and not n.get("completeDefinition") and n.get("name"):
            t.known_names.add(t.tag_rename.get(n["name"], n["name"]))

    plans = []
    emitted = set()

    def want(name):
        return name and name not in emitted and not (SKIP and SKIP.search(name)) and name not in FLOOF_BUILTINS

    for n in t.decls:
        kind = n["kind"]
        if kind == "RecordDecl" and n.get("completeDefinition"):
            name = t.tag_name(n)
            if not want(name):
                continue
            emitted.add(name)
            plan = plan_record(t, n, name)
            plans.append(plan)
            items.append((("struct", name), plan))
        elif kind == "EnumDecl":
            name = t.tag_name(n)
            values, prev = [], -1
            for c in n.get("inner", []):
                if c["kind"] != "EnumConstantDecl":
                    continue
                explicit = [int(s["value"]) for s in c.get("inner", []) if "value" in s]
                prev = explicit[0] if explicit else prev + 1
                values.append((c["name"], prev))
            base = enum_base([v for _, v in values], n)
            if name and want(name):
                emitted.add(name)
                if args.enum_style == "enum":
                    body = ",\n".join(f"        {k} = {v}" for k, v in values)
                    items.append((("enum", name), lambda f, name=name, base=base, body=body:
                                  [f"    pub enum {name} : {base}{feat_attr(f)}", "    {", body, "    }", ""]))
                    continue
                items.append((("typename", name), lambda f, name=name, base=base:
                              [f"    pub typename {name}{feat_attr(f)} = {base};"]))
                for k, v in values:
                    items.append((("const", k), lambda f, k=k, v=v, name=name:
                                  [f"    pub const {name} {k}{feat_attr(f)} = {v};"]))
            elif not name:
                for k, v in values:
                    if want(k):
                        items.append((("const", k), lambda f, k=k, v=v, base=base:
                                      [f"    pub const {base} {k}{feat_attr(f)} = {v};"]))
        elif kind == "TypedefDecl":
            name = n["name"]
            if not want(name):
                continue
            qual = n["type"]["qualType"]
            target = next((i for i in t.ids_under(n) if i in t.by_id), None)
            if target is not None and "*" not in qual and "(*)" not in qual:
                tnode = t.by_id[target]
                tname = t.tag_name(tnode)
                foreign = tnode.get("kind") == "RecordDecl" and tnode.get("completeDefinition") \
                    and tnode["id"] not in {d["id"] for d in t.decls}
                if foreign:
                    emitted.add(name)
                    plan = RecordPlan(t, tnode, name, name, "")
                    plan.items = None
                    plan.nested = []
                    plans.append(plan)
                    items.append((("struct", name), plan))
                    continue
                if tnode.get("kind") == "RecordDecl" and not tnode.get("completeDefinition") \
                        and tname not in t.complete_records and want(tname):
                    emitted.add(tname)
                    items.append((("struct", tname), lambda f, tname=tname: [f"    pub struct {tname}{feat_attr(f)} {{ }}", ""]))
                if tname != name and tname:
                    emitted.add(name)
                    items.append((("typename", name), lambda f, name=name, tname=tname:
                                  [f"    pub typename {name}{feat_attr(f)} = {tname};"]))
                continue
            try:
                if "(*)" in qual or name in t.fn_typedefs:
                    ftype = t.function_type(n)
                else:
                    ftype = t.floof_type(qual, n["type"].get("desugaredQualType"))
            except Unsupported as e:
                skipped.append(f"typedef {name}: {e}")
                continue
            emitted.add(name)
            items.append((("typename", name), lambda f, name=name, ftype=ftype:
                          [f"    pub typename {name}{feat_attr(f)} = {ftype};"]))
        elif kind == "FunctionDecl":
            name = n["name"]
            if not want(name) or n.get("storageClass") == "static" or n.get("inline"):
                continue
            try:
                qual = n["type"]["qualType"]
                ret_node = {"type": {"qualType": qual[:qual.index("(")].strip()}}
                ret = t.floof_type(ret_node["type"]["qualType"]) if "(*)" not in qual[:qual.index("(")] else None
                if ret is None:
                    raise Unsupported("returns an inline function pointer")
                params = []
                for i, p in enumerate(x for x in n.get("inner", []) if x["kind"] == "ParmVarDecl"):
                    params.append(f"{t.type_of(p)} {ident(p.get('name', f'arg{i}'))}")
                if n.get("variadic"):
                    params.append("...")
            except Unsupported as e:
                skipped.append(f"function {name}: {e}")
                continue
            emitted.add(name)
            line = f"    pub extern \"C\" {ret} {name}({', '.join(params)})"
            items.append((("extern", name), lambda f, line=line: [line + feat_attr(f) + ";"]))

    exprs = []
    spans = []
    for plan in plans:
        e = plan_probes(plan)
        spans.append((plan, len(exprs), len(e)))
        exprs += e
    values = probe_numbers(t.name, exprs)
    for plan, start, count in spans:
        resolve_plan(plan, values[start:start + count])

    for name in sorted(t.foreign_opaque - emitted):
        items.append((("struct", name), lambda f, name=name: [f"    pub struct {name}{feat_attr(f)} {{ }}", ""]))
    return items, skipped, plans


def render(r, feat):
    if isinstance(r, RecordPlan):
        return render_plan(r, feat)
    return r(feat)


targets = [Target(name) for name in args.targets.split(",")]
results = {}
for t in targets:
    results[t.name] = generate(t)

merged = []
order = []
per_target = {}
for t in targets:
    items, skipped, _ = results[t.name]
    per_target[t.name] = {k: it for k, it in items}
    for k, _ in items:
        if k not in order:
            order.append(k)

for key in order:
    present = [t for t in targets if key in per_target[t.name]]
    texts = {t.name: render(per_target[t.name][key], None) for t in present}
    if len(present) == len(targets) and len(set("\n".join(v) for v in texts.values())) == 1:
        merged += texts[present[0].name]
    else:
        for t in present:
            merged += render(per_target[t.name][key], t.cfg["feat"])

primary = targets[0]
macro_files = list(HEADERS)
for a in ACCEPT:
    if os.path.isdir(a):
        macro_files += sorted(os.path.join(a, f) for f in os.listdir(a) if f.endswith(".h"))
    elif a not in macro_files:
        macro_files.append(a)
header_text = "".join(open(f).read() for f in dict.fromkeys(macro_files))
skipped_macros = set(filter(None, args.macro_skip.split(",")))
emitted_names = {k[1] for k in order}


def defined_macros():
    """Names still #defined after the headers are read, which leaves out implementation-only macros."""
    tmp = tempfile.mkdtemp()
    try:
        src = os.path.join(tmp, "defines.c")
        open(src, "w").write(wrapper_source())
        r = subprocess.run(clang_cmd(primary.name) + ["-E", "-dM", src], capture_output=True, text=True, check=True)
        return {m.group(1) for m in re.finditer(r"^#define (\w+)", r.stdout, re.M)}
    finally:
        shutil.rmtree(tmp)


still_defined = defined_macros()
macros = list(dict.fromkeys(
    m.group(1) for m in re.finditer(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z]\w*)[ \t]+\S", header_text, re.M)
    if m.group(1) not in skipped_macros and m.group(1) not in emitted_names and m.group(1) in still_defined))

record_names = [p.name for p in results[primary.name][2] if not p.opaque_forced and p.lines
                and all(l.startswith("u8 ") for l in p.lines)]


def run_probe(make, items, name_of):
    tmp = tempfile.mkdtemp()
    src, exe = os.path.join(tmp, "macro.c"), os.path.join(tmp, "macro")
    try:
        for _ in range(400):
            open(src, "w").write(make(items))
            r = subprocess.run(["clang", "-std=c11", "-w", "-ferror-limit=0"] + DEFINES + INCLUDES + [src, "-o", exe],
                               capture_output=True, text=True)
            if r.returncode == 0:
                return subprocess.run([exe], capture_output=True, text=True, check=True).stdout
            lines = open(src).read().split("\n")
            bad = set()
            for e in re.finditer(r"macro\.c:(\d+):\d+: error", r.stderr):
                m = re.search(r'"(\w+)"', lines[int(e.group(1)) - 1])
                if m:
                    bad.add(m.group(1))
            if not bad:
                sys.exit("cannot isolate a failing #define:\n" + r.stderr[:2000])
            items = [i for i in items if name_of(i) not in bad]
        sys.exit("too many failing #defines")
    finally:
        shutil.rmtree(tmp)


def kind_probe(names):
    assoc = ("int: 1, unsigned int: 2, long: 1, unsigned long: 2, long long: 1, unsigned long long: 2, "
             "float: 5, double: 6, char*: 7, const char*: 7"
             + "".join(f", {s}: {100 + i}" for i, s in enumerate(record_names)))
    lines = ["#include <stdio.h>", wrapper_source(), f"#define FLOOF_KIND(x) _Generic((x), {assoc}, default: 0)",
             "int main(void) {"]
    lines += [f'  printf("%s %d\\n", "{n}", FLOOF_KIND({n}));' for n in names]
    return "\n".join(lines + ["  return 0; }"])


def value_probe(items):
    lines = ["#include <stdio.h>", wrapper_source()]
    for i, (n, k) in enumerate(items):
        if k in (1, 2):
            lines.append(f'static const long long floof_check_{i} = (long long)({n}); /* "{n}" */')
        elif k in (5, 6):
            lines.append(f'static const double floof_check_{i} = (double)({n}); /* "{n}" */')
    lines.append("int main(void) {")
    for n, k in items:
        if k == 1:
            lines.append(f'  printf("%s 1 %lld\\n", "{n}", (long long)({n}));')
        elif k == 2:
            lines.append(f'  printf("%s 2 %llu\\n", "{n}", (unsigned long long)({n}));')
        elif k in (5, 6):
            lines.append(f'  printf("%s {k} %.17g\\n", "{n}", (double)({n}));')
        elif k == 7:
            lines.append(f'  printf("%s 7 %s\\n", "{n}", (const char*)({n}));')
        else:
            lines.append(f'  {{ __typeof__({n}) v = {n}; const unsigned char* p = (const unsigned char*)&v;'
                         f' printf("%s {k}", "{n}"); for (size_t i = 0; i < sizeof(v); i++) printf(" %u", p[i]);'
                         f' printf("\\n"); }}')
    return "\n".join(lines + ["  return 0; }"])


consts = []
if macros:
    kinds = []
    for line in run_probe(kind_probe, macros, lambda n: n).split("\n"):
        if line.strip():
            n, k = line.split()
            if int(k):
                kinds.append((n, int(k)))
    for line in run_probe(value_probe, kinds, lambda nk: nk[0]).split("\n"):
        if not line.strip():
            continue
        name, k, rest = (line.split(" ", 2) + [""])[:3]
        k = int(k)
        if k == 1:
            v = int(rest)
            text = "(-9223372036854775807 - 1)" if v == -2**63 else str(v)
            consts.append(f"    pub const {'i32' if -2**31 <= v < 2**31 else 'i64'} {name} = {text};")
        elif k == 2:
            v = int(rest)
            if v >= 2**63:
                consts.append(f"    pub const u64 {name} = ((cast(u64) {v >> 32} << 32) | {v & 0xFFFFFFFF});")
            else:
                consts.append(f"    pub const {'u32' if v < 2**32 else 'u64'} {name} = {v};")
        elif k in (5, 6):
            fv = float(rest)
            if fv != fv or fv in (float("inf"), float("-inf")):
                continue
            consts.append(f"    pub const {'f32' if k == 5 else 'f64'} {name} = {fv!r};")
        elif k == 7:
            consts.append(f'    pub const char* {name} = "' + rest.replace("\\", "\\\\").replace('"', '\\"') + '";')
        else:
            sname = record_names[k - 100]
            raw = rest.split()
            consts.append(f"    pub const {sname} {name} = {sname}{{{', '.join(raw)}}};")

content = (consts + [""] if consts else []) + merged
if args.extra:
    content += [""] + ["    " + l if l.strip() else "" for l in open(args.extra).read().rstrip().split("\n")]
while content and content[-1] == "":
    content.pop()
out = list(args.require) + ([""] if args.require else [])
out += [l[4:] if l.startswith("    ") else l for l in "\n".join(content).split("\n")]


def pascal(name):
    return "".join(p[:1].upper() + p[1:] for p in name.split("_") if p)


renames = {}
if args.pascal_types:
    text = "\n".join(out)
    declared = set(re.findall(r"^pub (?:struct|typename|enum) (\w+)", text, re.M))
    renames = {n: pascal(n) for n in declared if pascal(n) != n}
    others = set(re.findall(r"\b\w+\b", text)) - declared
    clash = [n for n in renames.values() if n in others or list(renames.values()).count(n) > 1]
    if clash:
        sys.exit("--pascal-types: names clash: " + ", ".join(sorted(set(clash))))
    if renames:
        pattern = re.compile(r"\b(" + "|".join(map(re.escape, sorted(renames, key=len, reverse=True))) + r")\b")
        out = [pattern.sub(lambda m: renames[m.group(1)], l) for l in out]
open(args.out, "w").write("\n".join(out) + "\n")

all_skipped = sorted(set(s for t in targets for s in results[t.name][1]))
opaque = sorted(set(p.name for t in targets for p in results[t.name][2] if p.opaque_forced))

def module_path(path):
    parts = path.removesuffix(".floof").split("/")
    return ".".join(parts[parts.index("vendor"):]) if "vendor" in parts else parts[-1]


if args.sizes:
    for t in targets:
        suffix = "" if t is primary else f"_{t.name}"
        plans = [p for p in results[t.name][2]]
        c = ["#include <stdio.h>", "#include <stddef.h>"] + [f"#define {d[2:].replace('=', ' ', 1)}" for d in DEFINES] \
            + [wrapper_source(), "int main(void) {"]
        c += [f'  printf("{p.name} %zu\\n", sizeof({p.root_ctype}));' for p in plans]
        open(args.sizes + suffix + ".c", "w").write("\n".join(c + ["  return 0; }"]) + "\n")
        fl = [f"import {module_path(args.out)} as *;", "", "pub i32 main()", "{"] \
            + [f'    println("{p.name} {{}}", sizeof({renames.get(p.name, p.name)}));' for p in plans]
        open(args.sizes + suffix + ".floof", "w").write("\n".join(fl + ["    return 0;", "}"]) + "\n")

print(f"{args.out}: {sum(1 for k in order if k[0] == 'struct')} structs ({len(opaque)} opaque), "
      f"{sum(1 for k in order if k[0] == 'extern')} functions, {len(consts)} constants")
if opaque:
    print("  opaque: " + ", ".join(opaque[:12]) + (" ..." if len(opaque) > 12 else ""))
if all_skipped:
    print(f"  skipped {len(all_skipped)}: " + "; ".join(all_skipped[:6]) + (" ..." if len(all_skipped) > 6 else ""))
