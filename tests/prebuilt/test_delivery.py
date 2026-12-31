#!/usr/bin/env python3
"""The way a built library reaches an app build: scripts/prebuilt_release.py,
cmake/prebuilt_library.cmake and android/prebuilt_libraries.gradle, against a
local server with small stand-in files.

    python3 tests/prebuilt/test_delivery.py

The CMake and Gradle tests are skipped when the tool is missing, unless
SCOMM_INTEROP_REQUIRE_TOOLS=1. GRADLE names a gradle that is not on PATH.
"""
import functools
import hashlib
import http.server
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import prebuilt_release  # noqa: E402

LIBRARIES = prebuilt_release.LIBRARIES
IOS = prebuilt_release.IOS
CMAKE = shutil.which("cmake")
GRADLE = os.environ.get("GRADLE") or shutil.which("gradle")
REQUIRE = os.environ.get("SCOMM_INTEROP_REQUIRE_TOOLS") == "1"
COPIED = [
    "prebuilt/README.md",
    "scripts/prebuilt_release.py",
    "dart/scomm_crypto/ios/scomm_crypto/Package.swift",
    "dart/scomm_crypto/cmake/prebuilt_library.cmake",
    "dart/scomm_crypto/android/prebuilt_libraries.gradle",
]


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


class DeliveryTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="scomm delivery ")  # with a space
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name).resolve()
        self.repo = self.tmp / "repo"
        for name in COPIED:
            write(self.repo / name, (ROOT / name).read_bytes())
        self.server_root = self.tmp / "server"
        self.server_root.mkdir()
        server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0),
            functools.partial(QuietHandler, directory=str(self.server_root)))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_port}"
        self.hashes = self.repo / "prebuilt/libraries.sha256"

    def run_tool(self, *command, url=None, cwd=None):
        env = dict(os.environ, SCOMM_CRYPTO_RELEASE_URL=url or self.url)
        done = subprocess.run([str(c) for c in command], env=env, cwd=cwd or self.repo,
                              capture_output=True, text=True, errors="replace")
        return done.returncode, done.stdout + done.stderr

    def script(self, *args):
        return self.run_tool(sys.executable, self.repo / "scripts/prebuilt_release.py", *args)

    def fresh(self, name, targets, content):
        """A folder like the one CI fills from the build artifacts."""
        folder = self.tmp / name
        for target in targets:
            if target == IOS:
                base = folder / IOS
                write(base / "Info.plist", content)
                for part in ("ios-arm64", "ios-arm64-simulator"):
                    framework = base / part / "libscomm_crypto.framework"
                    write(framework / "libscomm_crypto", content)
                    write(framework / "Info.plist", content)
            else:
                write(folder / target / LIBRARIES[target], content + target.encode())
        return folder

    def publish(self, tag, targets=LIBRARIES, content=b"one "):
        code, output = self.script(
            "stage", "--fresh", self.fresh(f"fresh-{tag}", targets, content),
            "--out", self.server_root / tag, "--tag", tag)
        self.assertEqual(code, 0, output)

    # Publishing

    def test_complete_set(self):
        self.publish("t1")
        code, output = self.script("verify")
        self.assertEqual(code, 0, output)
        self.assertEqual(len(list((self.server_root / "t1").iterdir())), len(LIBRARIES))
        archive = self.server_root / "t1" / f"{IOS}-{LIBRARIES[IOS]}"
        with zipfile.ZipFile(archive) as z:
            self.assertIn("libscomm_crypto.xcframework/Info.plist", z.namelist())
            self.assertIn("libscomm_crypto.xcframework/ios-arm64/libscomm_crypto.framework/libscomm_crypto", z.namelist())
        package = (self.repo / COPIED[2]).read_text(encoding="utf-8")
        self.assertIn(f"/t1/{archive.name}\"", package)
        self.assertIn(hashlib.sha256(archive.read_bytes()).hexdigest(), package)

    def test_partial_run_keeps_the_other_libraries(self):
        self.publish("t1")
        before = prebuilt_release_hashes(self.hashes)
        target = "x86_64-unknown-linux-gnu"
        self.publish("t2", [target], b"two ")
        after = prebuilt_release_hashes(self.hashes)
        self.assertEqual({t for t in after if after[t] != before[t]}, {target})
        self.assertEqual(self.script("verify")[0], 0)

    def test_first_release_needs_every_target(self):
        folder = self.fresh("few", ["x86_64-pc-windows-msvc"], b"x")
        code, output = self.script("stage", "--fresh", folder, "--out", self.server_root / "t", "--tag", "t")
        self.assertNotEqual(code, 0)
        self.assertIn("was not built", output)
        self.assertFalse(self.hashes.exists())

    def test_verify_refuses_a_changed_or_missing_file(self):
        self.publish("t1")
        file = self.server_root / "t1" / "x86_64-pc-windows-msvc-scomm_crypto.dll"
        file.write_bytes(b"changed")
        self.assertNotEqual(self.script("verify")[0], 0)
        file.unlink()
        self.assertNotEqual(self.script("verify")[0], 0)

    # App builds. Both tools have to pass the same cases.

    def check_downloads(self, build, triple):
        library = self.repo / "prebuilt" / triple / LIBRARIES[triple]
        remote = self.server_root / "t1" / f"{triple}-{LIBRARIES[triple]}"

        code, output = build()
        self.assertNotEqual(code, 0, "no hash file")
        self.assertIn("libraries.sha256", output)

        self.publish("t1")
        good = remote.read_bytes()
        code, output = build()
        self.assertEqual(code, 0, output)
        self.assertEqual(library.read_bytes(), good)

        code, output = build(url="http://127.0.0.1:9")
        self.assertEqual(code, 0, "a right library needs no network: " + output)

        library.write_bytes(b"left over from another ref")
        code, output = build()
        self.assertEqual(code, 0, output)
        self.assertEqual(library.read_bytes(), good)

        library.write_bytes(b"left over from another ref")
        code, output = build(url="http://127.0.0.1:9")
        self.assertNotEqual(code, 0, "no network and the wrong library")
        self.assertIn("cannot download", output)

        remote.write_bytes(b"replaced on the server")
        code, output = build()
        self.assertNotEqual(code, 0, "replaced file")
        self.assertIn(hashlib.sha256(good).hexdigest(), output.replace("\n", "").replace(" ", ""))

        remote.unlink()
        code, output = build()
        self.assertNotEqual(code, 0, "missing file")
        self.assertIn("cannot download", output)
        self.assertEqual(list(library.parent.glob("*.part")), [], "no partial file stays")

    @unittest.skipUnless(CMAKE or REQUIRE, "cmake not found")
    def test_cmake(self):
        triple = "x86_64-pc-windows-msvc"
        project = self.repo / "app/CMakeLists.txt"
        write(project, f"""
cmake_minimum_required(VERSION 3.14)
project(app NONE)
set(SCOMM_CRYPTO_ROOT "${{CMAKE_CURRENT_SOURCE_DIR}}/..")
set(SCOMM_CRYPTO_TRIPLE "{triple}")
set(SCOMM_CRYPTO_LIB_FILENAME "{LIBRARIES[triple]}")
include("${{SCOMM_CRYPTO_ROOT}}/dart/scomm_crypto/cmake/prebuilt_library.cmake")
""".encode())
        generator = ["-G", "Ninja"] if shutil.which("ninja") else []
        self.check_downloads(
            lambda url=None: self.run_tool(CMAKE, *generator, "-S", project.parent, "-B", self.tmp / "build", url=url),
            triple)

    @unittest.skipUnless(GRADLE or REQUIRE, "gradle not found")
    def test_gradle(self):
        android = self.repo / "dart/scomm_crypto/android"
        write(android / "settings.gradle", b"rootProject.name = 'delivery'\n")
        write(android / "build.gradle", b"apply from: 'prebuilt_libraries.gradle'\n")

        def build(url=None, platforms="android-arm64"):
            return self.run_tool(GRADLE, "--no-daemon", "--console=plain", "copyCryptoJniLibs",
                                 f"-Ptarget-platform={platforms}", url=url, cwd=android)

        self.check_downloads(build, "aarch64-linux-android")

        copied = android / "build/generated/jniLibs"
        self.publish("t3", content=b"three ")
        code, output = build(platforms="android-arm,android-arm64,android-x64")
        self.assertEqual(code, 0, output)
        self.assertEqual({p.name for p in copied.iterdir()}, {"armeabi-v7a", "arm64-v8a", "x86_64"})
        self.assertEqual((copied / "arm64-v8a/libscomm_crypto.so").read_bytes(), b"three aarch64-linux-android")
        self.assertFalse((self.repo / "prebuilt/i686-linux-android").exists())
        code, output = build()
        self.assertEqual(code, 0, output)
        self.assertEqual({p.name for p in copied.iterdir()}, {"arm64-v8a"})


def prebuilt_release_hashes(path):
    lines = [l.split() for l in path.read_text(encoding="utf-8").splitlines()]
    return {l[1]: l[0] for l in lines if len(l) == 3 and len(l[0]) == 64}


if __name__ == "__main__":
    unittest.main(verbosity=2)
