#!/usr/bin/env python3
"""Prepare and check one GitHub Release of the built libraries.

    prebuilt_release.py stage --fresh DIR --out DIR --tag TAG
        Put the complete set into --out under its Release names, and write the
        hashes to prebuilt/libraries.sha256 and Package.swift. A target that is
        not in --fresh is taken, unchanged, from the Release that
        libraries.sha256 names now.

    prebuilt_release.py verify
        Download every file libraries.sha256 names and compare its hash. CI runs
        it before it commits the hashes, so no commit names a missing file.
"""
import argparse
import hashlib
import os
import re
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HASHES = ROOT / "prebuilt/libraries.sha256"
PACKAGE_SWIFT = ROOT / "dart/scomm_crypto/ios/scomm_crypto/Package.swift"
RELEASES = "https://github.com/scomm-ai/scomm-crypto/releases/download"

IOS = "ios-xcframework"
LIBRARIES = {
    "x86_64-pc-windows-msvc": "scomm_crypto.dll",
    "i686-pc-windows-msvc": "scomm_crypto.dll",
    "aarch64-pc-windows-msvc": "scomm_crypto.dll",
    "x86_64-unknown-linux-gnu": "libscomm_crypto.so",
    "i686-unknown-linux-gnu": "libscomm_crypto.so",
    "aarch64-unknown-linux-gnu": "libscomm_crypto.so",
    "x86_64-apple-darwin": "libscomm_crypto.dylib",
    "aarch64-apple-darwin": "libscomm_crypto.dylib",
    "x86_64-linux-android": "libscomm_crypto.so",
    "i686-linux-android": "libscomm_crypto.so",
    "aarch64-linux-android": "libscomm_crypto.so",
    "armv7-linux-androideabi": "libscomm_crypto.so",
    IOS: "libscomm_crypto.xcframework.zip",
}

HEADER = """\
# SHA-256 of the libraries in the GitHub Release named below. Written by CI
# (.github/workflows/prebuilt.yml); do not edit by hand. App builds download the
# library for their target and refuse one with another hash.
"""


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_hashes():
    """(release tag, {target: hash}), or (None, {}) before the first Release."""
    if not HASHES.is_file():
        return None, {}
    tag, hashes = None, {}
    for line in HASHES.read_text(encoding="utf-8").splitlines():
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        if words[0] == "release":
            tag = words[1]
        else:
            hashes[words[1]] = words[0]
    return tag, hashes


def download(tag, target, expected):
    base = os.environ.get("SCOMM_CRYPTO_RELEASE_URL") or RELEASES
    url = f"{base}/{tag}/{target}-{LIBRARIES[target]}"
    for attempt in range(1, 4):
        try:
            with urllib.request.urlopen(url, timeout=120) as response:
                data = response.read()
            break
        except OSError as error:
            if attempt == 3:
                sys.exit(f"{url}: {error}")
            time.sleep(attempt * 2)
    if sha256(data) != expected:
        sys.exit(f"{url}: SHA-256 is {sha256(data)}, expected {expected}")
    return data


def zip_xcframework(source, dest):
    """The xcframework as SwiftPM wants it: one folder at the top of the zip."""
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(p for p in source.rglob("*") if p.is_file()):
            name = f"libscomm_crypto.xcframework/{path.relative_to(source).as_posix()}"
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix, so the mode below is used
            mode = 0o755 if path.name == "libscomm_crypto" else 0o644
            info.external_attr = (0o100000 | mode) << 16
            archive.writestr(info, path.read_bytes())


def find_fresh(fresh, target):
    """The built library of [target], or None when this run did not build it."""
    folder = fresh / target
    if not folder.exists():
        return None
    if target == IOS:
        plists = [p.parent for p in folder.rglob("Info.plist") if (p.parent / "ios-arm64").is_dir()]
        found = plists
    else:
        found = list(folder.rglob(LIBRARIES[target]))
    if len(found) != 1:
        sys.exit(f"{folder} holds {len(found)} libraries, expected one")
    return found[0]


def write_package_swift(tag, checksum):
    text = PACKAGE_SWIFT.read_text(encoding="utf-8")
    url = f"{RELEASES}/{tag}/{IOS}-{LIBRARIES[IOS]}"
    text, urls = re.subn(r'(?m)^(\s*url: )"[^"]*"', rf'\g<1>"{url}"', text)
    text, sums = re.subn(r'(?m)^(\s*checksum: )"[^"]*"', rf'\g<1>"{checksum}"', text)
    if (urls, sums) != (1, 1):
        sys.exit(f"{PACKAGE_SWIFT}: expected one url and one checksum")
    PACKAGE_SWIFT.write_text(text, encoding="utf-8", newline="\n")


def stage(fresh, out, tag):
    old_tag, old_hashes = read_hashes()
    out.mkdir(parents=True)  # must be new: a left-over file would be uploaded
    lines = [f"release {tag}"]
    for target, library in LIBRARIES.items():
        dest = out / f"{target}-{library}"
        built = find_fresh(fresh, target)
        if built and target == IOS:
            zip_xcframework(built, dest)
        elif built:
            dest.write_bytes(built.read_bytes())
        elif target in old_hashes:
            dest.write_bytes(download(old_tag, target, old_hashes[target]))
        else:
            sys.exit(f"{target} was not built, and no earlier Release has it")
        digest = sha256(dest.read_bytes())
        lines.append(f"{digest}  {target}  {library}")
        print("built" if built else f"from {old_tag}", target, digest)
        if target == IOS:
            write_package_swift(tag, digest)
    HASHES.write_text(HEADER + "\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def verify():
    tag, hashes = read_hashes()
    if set(hashes) != set(LIBRARIES):
        sys.exit(f"{HASHES} is incomplete: {sorted(set(LIBRARIES) ^ set(hashes))}")
    for target, expected in hashes.items():
        download(tag, target, expected)
        print("ok", target)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    stage_args = commands.add_parser("stage")
    stage_args.add_argument("--fresh", type=Path, required=True)
    stage_args.add_argument("--out", type=Path, required=True)
    stage_args.add_argument("--tag", required=True)
    commands.add_parser("verify")
    args = parser.parse_args()
    if args.command == "stage":
        stage(args.fresh, args.out, args.tag)
    else:
        verify()


if __name__ == "__main__":
    main()
