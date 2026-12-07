"""Speed and peak memory of one native library, for before/after comparison.

  bench.py LIB [--runs N] [--sigs abi/signatures.txt]

Prints one TSV row per operation: median milliseconds over N runs. The last
row is the process's peak memory (working set on Windows, max RSS on Linux)
in KiB. Run each library in its own process so the peaks are separate.
"""
import argparse
import ctypes as C
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from contract_check import OUT, Lib, framed, load_sigs  # noqa: E402


def peak_kib():
    if sys.platform == "win32":
        class PMC(C.Structure):
            _fields_ = [("cb", C.c_uint32), ("PageFaultCount", C.c_uint32)] + \
                       [(n, C.c_size_t) for n in ("PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
                                                  "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage",
                                                  "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]
        k32 = C.windll.kernel32
        k32.GetCurrentProcess.restype = C.c_void_p
        k32.K32GetProcessMemoryInfo.argtypes = [C.c_void_p, C.POINTER(PMC), C.c_uint32]
        pmc = PMC(cb=C.sizeof(PMC))
        if not k32.K32GetProcessMemoryInfo(k32.GetCurrentProcess(), C.byref(pmc), pmc.cb):
            raise OSError("GetProcessMemoryInfo failed")
        return pmc.PeakWorkingSetSize // 1024
    import resource
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss


def timed(runs, fn):
    times = []
    for _ in range(runs):
        t = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t) * 1000)
    return statistics.median(times)


def must(rc_out):
    rc, outs = rc_out
    assert rc == 0, rc
    return outs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("lib")
    ap.add_argument("--runs", type=int, default=15)
    ap.add_argument("--sigs", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                   "..", "..", "abi", "signatures.txt"))
    o = ap.parse_args()
    lib = Lib(o.lib, load_sigs(o.sigs))
    msg, pp, uid = os.urandom(64 * 1024), b"bench-pass", b"Bench <b@example.org>"
    rows = []
    for fam, profiles in (("openpgp", (0, 1, 2, 3)), ("smime", (0, 1, 4))):
        for p in profiles:
            tag = f"{fam} p{p}"
            rows.append((f"{tag} generate", timed(o.runs, lambda: must(lib.call(f"scomm_{fam}_generate", uid, pp, p, OUT, OUT, OUT)))))
            pub, sec, _ = must(lib.call(f"scomm_{fam}_generate", uid, pp, p, OUT, OUT, OUT))
            ct = must(lib.call(f"scomm_{fam}_encrypt", msg, framed(pub), 0, OUT))[0]
            rows.append((f"{tag} encrypt 64K", timed(o.runs, lambda: must(lib.call(f"scomm_{fam}_encrypt", msg, framed(pub), 0, OUT)))))
            rows.append((f"{tag} decrypt 64K", timed(o.runs, lambda: must(lib.call(f"scomm_{fam}_decrypt", ct, sec, pp, OUT)))))
            if fam == "openpgp":
                sig = must(lib.call("scomm_openpgp_sign", msg, sec, pp, 0, 1, OUT))[0]
                valid = C.c_int32()
                rows.append((f"{tag} sign 64K", timed(o.runs, lambda: must(lib.call("scomm_openpgp_sign", msg, sec, pp, 0, 1, OUT)))))
                rows.append((f"{tag} verify 64K", timed(o.runs, lambda: must(lib.call("scomm_openpgp_verify", msg, sig, pub, C.byref(valid))))))
    k32, n12 = bytes(range(32)), bytes(range(12))
    rows.append(("argon2id t2 p1 m64M", timed(5, lambda: must(lib.call("scomm_prims_argon2id", b"pw", b"saltsaltsaltsalt", 2, 1, 65536, 32, OUT)))))
    rows.append(("aes256gcm encrypt 1M", timed(o.runs, lambda: must(lib.call("scomm_prims_aes256gcm_encrypt", k32, n12, b"", msg * 16, OUT, OUT)))))
    for name, ms in rows:
        print(f"{name}\t{ms:.3f}")
    print(f"peak memory KiB\t{peak_kib()}")


if __name__ == "__main__":
    main()
