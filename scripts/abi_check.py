"""ABI contract snapshot and comparison for the scomm native library.

snapshot ROOT... --out DIR   write the contract of one or more repo roots
exports LIB --out FILE       write the exported scomm_* symbols of a built library
diff BASE NEW                compare two snapshot directories (exit 1 on any difference)

The contract: Rust extern "C" signatures (with const), the same signatures as
declared in the C headers and in the Dart bindings, header bytes, the error
code tables, and cross-checks between the three sources. Stdlib only.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

RUST_BASE = {
    "u8": "u8", "i8": "i8", "u16": "u16", "i16": "i16", "u32": "u32", "i32": "i32",
    "u64": "u64", "i64": "i64", "usize": "usize", "isize": "isize", "bool": "bool",
    "c_char": "i8", "c_void": "void", "()": "void", "f32": "f32", "f64": "f64",
}
C_BASE = {
    "uint8_t": "u8", "int8_t": "i8", "uint16_t": "u16", "int16_t": "i16",
    "uint32_t": "u32", "int32_t": "i32", "uint64_t": "u64", "int64_t": "i64",
    "size_t": "usize", "intptr_t": "isize", "char": "i8", "void": "void",
    "int": "i32", "bool": "bool", "float": "f32", "double": "f64",
}
DART_BASE = {
    "Uint8": "u8", "Int8": "i8", "Uint16": "u16", "Int16": "i16", "Uint32": "u32",
    "Int32": "i32", "Uint64": "u64", "Int64": "i64", "Size": "usize",
    "IntPtr": "isize", "Char": "i8", "Void": "void", "Bool": "bool",
    "Float": "f32", "Double": "f64", "Opaque": "void",
}


def split_top(s: str) -> list[str]:
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return [p.strip() for p in out if p.strip()]


# Canonical type: base, then one "*" or "c*" per pointer level, outermost last.
# "c*" means pointer to const. Unknown (opaque) bases become "void".

def rust_type(t: str) -> str:
    t = " ".join(t.split())
    if t.startswith("*const "):
        return rust_type(t[7:]) + " c*"
    if t.startswith("*mut "):
        return rust_type(t[5:]) + " *"
    t = t.split("::")[-1]
    return RUST_BASE.get(t, "void")


def c_type(t: str) -> str:
    t = " ".join(t.replace("*", " * ").split())
    toks = t.split()
    base_const = False
    stars: list[str] = []
    base = None
    for tok in toks:
        if tok == "const":
            if base is None or not stars:
                base_const = True
            else:
                pass  # const pointer itself: not part of the ABI
        elif tok == "*":
            stars.append("c*" if (base_const and not stars) else "*")
        elif tok in ("struct", "enum", "unsigned", "signed"):
            continue
        else:
            base = tok
    canon = C_BASE.get(base or "void", "void")
    return " ".join([canon] + stars)


def dart_type(t: str) -> str:
    t = t.replace("ffi.", "").strip()
    m = re.fullmatch(r"Pointer<(.+)>", t)
    if m:
        return dart_type(m.group(1)) + " *"
    return DART_BASE.get(t, "void")


def strip_const(sig: str) -> str:
    return sig.replace("c*", "*")


def rust_sigs(files: list[Path]) -> dict[str, str]:
    pat = re.compile(
        r'pub\s+(?:unsafe\s+)?extern\s+"C"\s+fn\s+(\w+)\s*\((.*?)\)\s*(?:->\s*([^{]+?))?\s*\{',
        re.S,
    )
    sigs: dict[str, str] = {}
    for f in files:
        text = f.read_text(encoding="utf-8")
        for name, params, ret in pat.findall(text):
            if not name.startswith("scomm_"):
                continue
            args = [rust_type(p.split(":", 1)[1]) for p in split_top(params)]
            sigs[name] = f"{rust_type(ret or '()')} {name}({', '.join(args)})"
    return sigs


def header_sigs(files: list[Path]) -> dict[str, str]:
    sigs: dict[str, str] = {}
    for f in files:
        text = f.read_text(encoding="utf-8")
        text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
        text = re.sub(r"//[^\n]*", " ", text)
        text = re.sub(r"^\s*#[^\n]*", " ", text, flags=re.M)
        for ret, name, params in re.findall(r"([A-Za-z_][\w\s\*]*?)\s*\b(scomm_\w+)\s*\(([^)]*)\)\s*;", text):
            args = []
            for p in split_top(params):
                if p.strip() == "void":
                    continue
                p = re.sub(r"\b[A-Za-z_]\w*\s*$", "", p) if re.search(r"[\w\*]\s+[A-Za-z_]\w*$|\*[A-Za-z_]\w*$", p) else p
                args.append(c_type(p))
            sigs[name] = f"{c_type(ret)} {name}({', '.join(args)})"
    return sigs


def match_angle(text: str, start: int) -> tuple[str, int]:
    depth, i = 0, start
    while i < len(text):
        if text[i] == "<":
            depth += 1
        elif text[i] == ">":
            depth -= 1
            if depth == 0:
                return text[start + 1 : i], i + 1
        i += 1
    raise ValueError("unbalanced <>")


def dart_native_fn(t: str, typedefs: dict[str, str]) -> str | None:
    t = " ".join(t.split())
    seen = 0
    while re.fullmatch(r"\w+", t) and t in typedefs and seen < 5:
        t = " ".join(typedefs[t].split())
        seen += 1
    m = re.fullmatch(r"(?:ffi\.)?NativeFunction<(.*)>", t)
    if m:
        t = m.group(1).strip()
    m = re.fullmatch(r"(.+?)\s+Function\((.*)\)", t)
    if not m:
        return None
    ret, params = m.groups()
    args = [dart_type(re.sub(r"\s+\w+$", "", p) if " " in p.strip() and not p.strip().endswith(">") else p) for p in split_top(params)]
    return f"{dart_type(ret)} %s({', '.join(args)})"


def dart_sigs(files: list[Path]) -> tuple[dict[str, str], list[str]]:
    texts = {f: f.read_text(encoding="utf-8") for f in files}
    sigs: dict[str, str] = {}
    unresolved: list[str] = []

    def record(name: str, sig: str | None, where: str) -> None:
        if sig is None:
            unresolved.append(f"{name} ({where}): binding type not parsed")
            return
        sig = sig % name
        if name in sigs and sigs[name] != sig:
            unresolved.append(f"{name}: two different Dart bindings: {sigs[name]} | {sig}")
        sigs[name] = sig

    for f, text in texts.items():
        # Typedefs are library-private (leading _), so resolve per file.
        typedefs = dict(re.findall(r"typedef\s+(\w+)\s*=\s*(.*?);", text, flags=re.S))
        helpers: dict[str, str | None] = {}
        for m in re.finditer(r"\.(lookupFunction|lookup)\s*<", text):
            generic, end = match_angle(text, m.end() - 1)
            sig = dart_native_fn(split_top(generic)[0], typedefs)
            name_m = re.match(r"\s*\(\s*'(scomm_\w+)'", text[end:])
            if name_m:
                record(name_m.group(1), sig, f.name)
                continue
            # lookupFunction<...>(symbol) inside `T _helper(String symbol, ...)`.
            var_m = re.match(r"\s*\(\s*(\w+)\s*\)", text[end:])
            if var_m:
                encl = list(re.finditer(r"\n[\w<>?, ]*?\b(_?\w+)\s*\(\s*String\s+" + var_m.group(1) + r"\b", text[: m.start()]))
                if encl:
                    helpers[encl[-1].group(1)] = sig
        for helper, sig in helpers.items():
            for name in re.findall(r"\b" + re.escape(helper) + r"\(\s*'(scomm_\w+)'", text):
                record(name, sig, f.name)
        # @Native<T>(symbol: 'name'): resolved process-wide, not via DynamicLibrary.
        for m in re.finditer(r"@Native\s*<", text):
            generic, end = match_angle(text, m.end() - 1)
            name_m = re.match(r"\s*\(\s*symbol:\s*'(scomm_\w+)'", text[end:])
            if name_m:
                record(name_m.group(1), dart_native_fn(generic, typedefs), f.name)
        # Symbols named only as strings (looked up through a helper).
        for name in re.findall(r"'(scomm_\w+)'", text):
            if name not in sigs and not any(name in u for u in unresolved):
                unresolved.append(f"{name} ({f.name}): name only, no typed lookup found")
    unresolved = [u for u in unresolved if u.split(" ")[0].rstrip(":") not in sigs or "two different" in u]
    return sigs, sorted(set(unresolved))


def error_codes(files: list[Path]) -> list[str]:
    rows = []
    for f in files:
        text = f.read_text(encoding="utf-8")
        enum = re.search(r"impl\s+(\w+)\s*\{\s*pub fn code", text)
        family = enum.group(1) if enum else f.parent.parent.name
        body = re.search(r"fn code\(&self\)\s*->\s*i32\s*\{(.*?)\n    \}", text, re.S)
        for variants, code in re.findall(r"((?:Self::\w+[^=]*?))=>\s*(-?\d+)", body.group(1) if body else ""):
            for v in re.findall(r"Self::(\w+)", variants):
                rows.append(f"{family}\t{v}\t{code}")
    return rows


def lf(data: bytes) -> bytes:
    """Line endings as git stores them, so Windows (autocrlf) and Linux agree."""
    return data.replace(b"\r\n", b"\n")


def write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")


def files(roots: list[Path], pattern: str) -> list[Path]:
    out: list[Path] = []
    for r in roots:
        out += sorted(p for p in r.glob(pattern) if "target" not in p.parts and ".dart_tool" not in p.parts)
    return out


def snapshot(roots: list[Path], out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    rust = rust_sigs(files(roots, "crates/*-ffi/src/**/*.rs"))
    heads = files(roots, "include/*.h")
    hdr = header_sigs(heads)
    dart, unresolved = dart_sigs(files(roots, "dart/*/lib/**/*.dart"))
    errs = error_codes(files(roots, "crates/*-core/src/error.rs"))

    write(out / "signatures.txt", "".join(f"{rust[k]}\n" for k in sorted(rust)))
    write(out / "header-signatures.txt", "".join(f"{hdr[k]}\n" for k in sorted(hdr)))
    write(out / "dart-bindings.txt", "".join(f"{dart[k]}\n" for k in sorted(dart)))
    write(out / "error-codes.tsv", "".join(f"{r}\n" for r in errs))
    hdir = out / "headers"
    hdir.mkdir(exist_ok=True)
    for h in heads:
        (hdir / h.name).write_bytes(lf(h.read_bytes()))
    write(out / "headers.sha256",
          "".join(f"{hashlib.sha256(lf(h.read_bytes())).hexdigest()}  {h.name}\n" for h in sorted(heads, key=lambda p: p.name)))

    lines = []
    lines.append(f"rust exports: {len(rust)}; in headers: {len(hdr)}; bound in Dart: {len(dart)}")
    for k in sorted(rust):
        if k not in hdr:
            lines.append(f"NOT IN HEADER: {k}")
        elif hdr[k] != rust[k]:
            lines.append(f"HEADER MISMATCH: {k}\n  rust:   {rust[k]}\n  header: {hdr[k]}")
    for k in sorted(hdr):
        if k not in rust:
            lines.append(f"HEADER ONLY (no Rust export): {k}")
    for k in sorted(dart):
        if k not in rust:
            lines.append(f"DART BINDS MISSING SYMBOL: {k}")
        elif strip_const(rust[k]) != dart[k]:
            lines.append(f"DART MISMATCH: {k}\n  rust: {strip_const(rust[k])}\n  dart: {dart[k]}")
    for k in sorted(rust):
        if k not in dart:
            lines.append(f"not bound in Dart: {k}")
    for u in unresolved:
        lines.append(f"DART UNRESOLVED: {u}")
    write(out / "crosscheck.txt", "\n".join(lines) + "\n")
    print("\n".join(lines[:1] + [l for l in lines[1:] if l.isupper() or l.split(":")[0].isupper()]))


def find_dumpbin() -> str | None:
    found = shutil.which("dumpbin")
    if found:
        return found
    vswhere = Path(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe")
    if vswhere.exists():
        res = subprocess.run(
            [str(vswhere), "-latest", "-products", "*", "-find", r"VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe"],
            capture_output=True, text=True,
        )
        lines = [l.strip() for l in res.stdout.splitlines() if l.strip()]
        if lines:
            return lines[0]
    return None


def exports(lib: Path, out: Path) -> None:
    if lib.suffix.lower() == ".dll":
        tool = find_dumpbin()
        if not tool:
            raise SystemExit("dumpbin not found")
        text = subprocess.run([tool, "/exports", str(lib)], capture_output=True, text=True, check=True).stdout
        names = re.findall(r"^\s+\d+\s+[0-9A-F]+\s+[0-9A-F]{8}\s+(\S+)", text, flags=re.M)
    else:
        args = ["nm", "-gU", str(lib)] if lib.suffix == ".dylib" else ["nm", "-D", "--defined-only", str(lib)]
        text = subprocess.run(args, capture_output=True, text=True, check=True).stdout
        names = [l.split()[-1].lstrip("_") if lib.suffix == ".dylib" else l.split()[-1] for l in text.splitlines() if l.strip()]
    names = sorted({n for n in names if n.startswith("scomm_")})
    out.parent.mkdir(parents=True, exist_ok=True)
    write(out, "".join(f"{n}\n" for n in names))
    print(f"{len(names)} scomm_* exports -> {out}")


def diff(base: Path, new: Path) -> int:
    bad = 0
    for f in sorted(p for p in base.rglob("*") if p.is_file() and p.name != "README.md"):
        rel = f.relative_to(base)
        g = new / rel
        if not g.exists():
            print(f"MISSING in new: {rel}")
            bad += 1
        elif lf(f.read_bytes()) != lf(g.read_bytes()):
            print(f"DIFFERENT: {rel}")
            bad += 1
    for g in sorted(p for p in new.rglob("*") if p.is_file() and p.name != "README.md"):
        if not (base / g.relative_to(new)).exists():
            print(f"EXTRA in new: {g.relative_to(new)}")
            bad += 1
    print("identical" if bad == 0 else f"{bad} difference(s)")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("snapshot")
    s.add_argument("roots", nargs="+", type=Path)
    s.add_argument("--out", type=Path, required=True)
    e = sub.add_parser("exports")
    e.add_argument("lib", type=Path)
    e.add_argument("--out", type=Path, required=True)
    d = sub.add_parser("diff")
    d.add_argument("base", type=Path)
    d.add_argument("new", type=Path)
    a = ap.parse_args()
    if a.cmd == "snapshot":
        snapshot(a.roots, a.out)
    elif a.cmd == "exports":
        exports(a.lib, a.out)
    else:
        return diff(a.base, a.new)
    return 0


if __name__ == "__main__":
    sys.exit(main())
