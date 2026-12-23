"""Differential ABI contract check: load the baseline and the new native
library in one process and compare behaviour, not just symbols.

  contract_check.py BASE_LIB NEW_LIB [--sigs abi/signatures.txt] [--out report.txt]

BASE_LIB is a library built from an earlier commit or the last published
prebuilt (for example the scomm_openpgp baseline of the migration), NEW_LIB
the one under test.

Checks (each line of the report is PASS/FAIL <check>):
  * version and readiness functions return the same values
  * deterministic primitives give the same bytes, return code and last error
  * every export taking only byte buffers, ints and outputs gives the same
    return code and last error for empty and garbage inputs (error contract)
  * every returned buffer is freed with its own family's buffer_free
Prototypes come from the ABI snapshot (abi_check.py), so they cannot drift.
Stdlib only.
"""
import argparse
import ctypes as C
import os
import re
import subprocess
import sys

T = {"u32": C.c_uint32, "i32": C.c_int32, "i64": C.c_int64, "usize": C.c_size_t,
     "void": None, "u8 c*": C.c_void_p, "u8 *": C.c_void_p, "void *": C.c_void_p,
     "u8 * *": C.POINTER(C.c_void_p), "usize *": C.POINTER(C.c_size_t),
     "i32 *": C.POINTER(C.c_int32)}
# Pre-existing aborts, probed in a child process instead (both libraries must
# behave the same). label -> (export, inputs).
#  recipients-count: Vec::with_capacity(count) on an unchecked u32 count ->
#             allocation failure abort (both families' parse_recipients).
GARBAGE = b"\x00garbage\xff" * 4
KNOWN_ABORTS = {
    "recipients-count-openpgp": ("scomm_openpgp_encrypt", (b"m", b"\xff\xff\xff\xff", 0)),
    "recipients-count-smime": ("scomm_smime_encrypt", (b"m", b"\xff\xff\xff\xff", 0)),
}
OUT = object()      # an output buffer pair (u8 **, usize *)
NULL = object()     # a NULL input pair


def load_sigs(path):
    sigs = {}
    for line in open(path, encoding="utf-8"):
        m = re.match(r"(.+?) (scomm_\w+)\((.*)\)$", line.strip())
        if m:
            args = [a.strip() for a in m.group(3).split(",")] if m.group(3) else []
            sigs[m.group(2)] = (m.group(1), args)
    return sigs


class Lib:
    def __init__(self, path, sigs):
        self.d = C.CDLL(path)
        self.sigs = sigs
        for name, (ret, args) in sigs.items():
            f = getattr(self.d, name)
            f.restype = T[ret]
            f.argtypes = [T[a] for a in args]
        self.d.scomm_openpgp_buffer_free.argtypes = [C.c_void_p, C.c_size_t]
        self.d.scomm_smime_buffer_free.argtypes = [C.c_void_p, C.c_size_t]

    def free(self, name, ptr, n):
        if ptr:
            fam = "smime" if name.startswith("scomm_smime") else "openpgp"
            getattr(self.d, f"scomm_{fam}_buffer_free")(ptr, n)

    def call(self, name, *args):
        """bytes -> (ptr, len); OUT -> (u8**, usize*); NULL -> (NULL, 0);
        int -> as is. Returns (rc, [outputs as bytes or None])."""
        cargs, outs, keep = [], [], []
        for a in args:
            if a is OUT:
                p, n = C.c_void_p(), C.c_size_t()
                outs.append((p, n))
                cargs += [C.byref(p), C.byref(n)]
            elif a is NULL:
                cargs += [None, 0]
            elif isinstance(a, (bytes, bytearray)):
                buf = C.create_string_buffer(bytes(a), max(len(a), 1))
                keep.append(buf)
                cargs += [C.cast(buf, C.c_void_p), len(a)]
            else:
                cargs.append(a)
        if os.environ.get("CONTRACT_TRACE"):
            print("call", name, [len(a) if isinstance(a, (bytes, bytearray)) else a for a in args
                                 if a is not OUT], file=sys.stderr, flush=True)
        rc = getattr(self.d, name)(*cargs)
        res = []
        for p, n in outs:
            res.append(C.string_at(p, n.value) if p.value else None)
            self.free(name, p.value, n.value)
        return rc, res

    def err(self, fam):
        rc, (msg,) = self.call(f"scomm_{fam}_last_error", OUT)
        # OpenSSL reports a failed openssl.cnf open with the build-time
        # OPENSSLDIR, which differs per build folder: compare without it.
        return re.sub(rb"fopen\([^)]*\)", b"fopen(<build path>)", msg) if msg else msg


class Report:
    def __init__(self):
        self.lines, self.failed = [], 0

    def check(self, name, ok, detail=""):
        self.lines.append(f"{'PASS' if ok else 'FAIL'} {name}{'  ' + detail if detail and not ok else ''}")
        self.failed += not ok

    def same(self, name, a, b):
        self.check(name, a == b, f"base={a!r:.200} new={b!r:.200}")


def fam(name):
    return "smime" if name.startswith("scomm_smime") else "openpgp"


def both(r, base, new, name, *args, label=None, shape=False):
    """shape: when both succeed, compare only which outputs were returned
    (for random outputs such as freshly generated keys)."""
    a = (*base.call(name, *args), base.err(fam(name)))
    b = (*new.call(name, *args), new.err(fam(name)))
    if shape and a[0] == b[0] == 0:
        a, b = [(x[0], [o is not None for o in x[1]], x[2]) for x in (a, b)]
    r.same(label or name, a, b)
    return a


def scalars(r, base, new):
    for name in ("scomm_openpgp_abi_version", "scomm_smime_abi_version",
                 "scomm_openpgp_rfc9980_ready", "scomm_smime_pqc_ready",
                 "scomm_smime_max_plaintext_len"):
        r.same(name, getattr(base.d, name)(), getattr(new.d, name)())
    both(r, base, new, "scomm_openpgp_openssl_version", OUT)


def primitives(r, base, new):
    k32, n12, msg = bytes(range(32)), bytes(range(12)), b"contract check message"
    for alg in range(0, 7):
        both(r, base, new, "scomm_prims_digest", alg, msg, OUT, label=f"digest alg={alg}")
        both(r, base, new, "scomm_prims_hmac", alg, k32, msg, OUT, label=f"hmac alg={alg}")
        both(r, base, new, "scomm_prims_pbkdf2", alg, b"pw", b"saltsalt", 1000, 32, OUT, label=f"pbkdf2 alg={alg}")
    for name in ("scomm_prims_sha256", "scomm_prims_sha512", "scomm_prims_ed25519_public"):
        both(r, base, new, name, k32, OUT)
    both(r, base, new, "scomm_prims_hmac_sha256", k32, msg, OUT)
    both(r, base, new, "scomm_prims_pbkdf2_hmac_sha256", b"pw", b"saltsalt", 1000, 32, OUT)
    both(r, base, new, "scomm_prims_argon2id", b"pw", b"saltsaltsaltsalt", 2, 1, 1024, 32, OUT)  # iterations, lanes, KiB
    both(r, base, new, "scomm_prims_argon2id", b"pw", b"short", 0, 0, 0, 32, OUT, label="argon2id bad params")
    sig = bytes(64)
    _, (pub,) = base.call("scomm_prims_ed25519_public", k32, OUT)
    both(r, base, new, "scomm_prims_ed25519_verify", pub, msg, sig)
    both(r, base, new, "scomm_prims_ed25519_verify", pub, msg + b"x", sig, label="ed25519_verify tampered")
    both(r, base, new, "scomm_prims_aes256gcm_encrypt", k32, n12, b"aad", msg, OUT, OUT)
    _, (ct, tag) = base.call("scomm_prims_aes256gcm_encrypt", k32, n12, b"aad", msg, OUT, OUT)
    both(r, base, new, "scomm_prims_aes256gcm_decrypt", k32, n12, b"aad", ct, tag, OUT)
    both(r, base, new, "scomm_prims_aes256gcm_decrypt", k32, n12, b"aaX", ct, tag, OUT, label="aes256gcm_decrypt bad aad")
    both(r, base, new, "scomm_prims_aes_cbc_encrypt", k32, bytes(16), msg, OUT)
    _, (cbc,) = base.call("scomm_prims_aes_cbc_encrypt", k32, bytes(16), msg, OUT)
    both(r, base, new, "scomm_prims_aes_cbc_decrypt", k32, bytes(16), cbc, OUT)
    for lib, tag_ in ((base, "base"), (new, "new")):
        rc, (rnd,) = lib.call("scomm_prims_random", 48, OUT)
        r.check(f"random length {tag_}", rc == 0 and rnd is not None and len(rnd) == 48)
    digests = []
    for lib in (base, new):
        h, out = lib.d.scomm_prims_sha256_new(), C.create_string_buffer(32)
        lib.d.scomm_prims_sha256_update(h, C.cast(C.c_char_p(msg), C.c_void_p), len(msg))
        rc = lib.d.scomm_prims_sha256_final(h, C.cast(out, C.c_void_p))
        lib.d.scomm_prims_sha256_free(h)
        digests.append((rc, out.raw))
    r.same("sha256 streaming", *digests)


def error_contract(r, base, new, sigs):
    """Every export with only buffer/int/out parameters, fed empty, NULL and
    garbage inputs: same return code and last error."""
    skip = {"scomm_openpgp_last_error", "scomm_smime_last_error", "scomm_prims_random"}
    for name, (ret, args) in sorted(sigs.items()):
        if name in skip or ret != "i32" or not args:
            continue
        for fill, label in ((b"", "empty"), (NULL, "null"), (b"\x00garbage\xff" * 4, "garbage")):
            call, i, ok = [], 0, True
            while i < len(args):
                a = args[i]
                if a == "u8 c*" and i + 1 < len(args) and args[i + 1] == "usize":
                    call.append(fill); i += 2
                elif a == "u8 * *" and i + 1 < len(args) and args[i + 1] == "usize *":
                    call.append(OUT); i += 2
                elif a in ("i32", "u32", "usize", "i64"):
                    call.append(0); i += 1
                elif a == "usize *":
                    call.append(C.byref(C.c_size_t())); i += 1
                elif a == "i32 *":
                    call.append(C.byref(C.c_int32())); i += 1
                else:
                    ok = False; break
            if ok:
                both(r, base, new, name, *call, label=f"errors {name} {label}", shape=True)


def crash_probes(r, o):
    """Run each known abort in a child process; base and new must agree."""
    for label in sorted(KNOWN_ABORTS):
        codes = []
        for lib in (o.base, o.new):
            p = subprocess.run([sys.executable, "-I", __file__, lib, lib, "--sigs", o.sigs,
                                "--probe", label], capture_output=True, text=True,
                               env={k: v for k, v in os.environ.items() if k != "CONTRACT_TRACE"})
            first = p.stderr.strip().splitlines()[0] if p.stderr.strip() else ""
            codes.append((p.returncode, re.sub(r"\(\d+\)|\s+at\s.*", "", first)[:60]))
        r.same(f"abort probe {label} (exit code, first stderr line)", *codes)
        r.lines.append(f"NOTE abort {label}: exit={codes[0][0]} {codes[0][1]} (pre-existing)")


def probe(lib, label):
    name, args = KNOWN_ABORTS[label]
    lib.call(name, *args, OUT)
    sys.exit(0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("new")
    ap.add_argument("--sigs", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                   "..", "..", "abi", "signatures.txt"))
    ap.add_argument("--out")
    ap.add_argument("--probe", help=argparse.SUPPRESS)
    o = ap.parse_args()
    sigs = load_sigs(o.sigs)
    if o.probe:
        probe(Lib(o.base, sigs), o.probe)
    base, new = Lib(o.base, sigs), Lib(o.new, sigs)
    r = Report()
    crash_probes(r, o)
    scalars(r, base, new)
    primitives(r, base, new)
    error_contract(r, base, new, sigs)
    checks = [l for l in r.lines if not l.startswith("NOTE")]
    summary = f"{len(checks) - r.failed} passed, {r.failed} failed"
    text = "\n".join(r.lines + [summary]) + "\n"
    if o.out:
        open(o.out, "w", encoding="utf-8", newline="\n").write(text)
    print(summary)
    for line in r.lines:
        if line.startswith("FAIL"):
            print(line)
    sys.exit(1 if r.failed else 0)


if __name__ == "__main__":
    main()
