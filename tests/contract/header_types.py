"""Compile include/scomm_crypto.h against the frozen signatures.

  header_types.py [--cc cc]

Writes a C file that assigns every function the headers declare to a pointer
of the type in abi/signatures.txt, and compiles it with incompatible pointer
types as errors. Functions the headers do not declare are listed in
abi/crosscheck.txt and skipped here.
"""
import argparse
import os
import subprocess
import sys
import tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
C_TYPE = {"u32": "uint32_t", "i32": "int32_t", "i64": "int64_t", "u64": "uint64_t", "usize": "size_t",
          "void": "void", "u64 *": "uint64_t *",
          "u8 c*": "const uint8_t *", "u8 *": "uint8_t *", "void *": "void *",
          "void c*": "const void *",
          "u8 * *": "uint8_t **", "usize *": "size_t *", "i32 *": "int32_t *"}


def parse(path):
    out = {}
    for line in open(path, encoding="utf-8"):
        ret, rest = line.strip().split(" scomm_", 1)
        name, args = rest.split("(", 1)
        args = [a.strip() for a in args.rstrip(")").split(",") if a.strip()]
        out["scomm_" + name] = (ret, args)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cc", default="cc")
    o = ap.parse_args()
    frozen = parse(os.path.join(ROOT, "abi", "signatures.txt"))
    declared = parse(os.path.join(ROOT, "abi", "header-signatures.txt"))
    lines = ['#include "scomm_crypto.h"', ""]
    for name in sorted(declared):
        ret, args = frozen[name]
        params = ", ".join(C_TYPE[a] for a in args) or "void"
        lines.append(f"{C_TYPE[ret]} (*const p_{name})({params}) = {name};")
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "header_types.c")
        open(src, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        cmd = [o.cc, "-std=c11", "-Wall", "-Werror", "-Werror=incompatible-pointer-types",
               "-I", os.path.join(ROOT, "include"), "-c", src, "-o", os.path.join(tmp, "header_types.o")]
        res = subprocess.run(cmd)
    print(f"{len(declared)} header prototypes {'match' if res.returncode == 0 else 'DO NOT match'} abi/signatures.txt")
    sys.exit(res.returncode)


if __name__ == "__main__":
    main()
