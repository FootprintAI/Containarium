"""Tests for the pieces scripts/build-macos11.sh is made of.

The real build needs two Go toolchains and runs in release-assets.yml's
macos11-client job. These run anywhere: they cover the three places the
script has to recognise the shape of Go's sources or of its own output, and
that each one refuses, with a message, what it does not recognise.
"""
import contextlib
import io
import pathlib
import struct
import subprocess
import tempfile
import unittest
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import macho_build_version as mbv  # noqa: E402
import macos11_patch_x509 as px  # noqa: E402

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "build-macos11.sh"


def macho(commands, cputype=0x0100000C, magic=mbv.MH_MAGIC_64):
    body = b"".join(struct.pack("<2I", cmd, 8 + len(data)) + data for cmd, data in commands)
    header = struct.pack("<8I", magic, cputype, 0, 2, len(commands), len(body), 0, 0)
    return header + body + b"\0" * 64


def build_version(major, minor=0, patch=0, platform=1, sdk=(26, 2, 0)):
    v = lambda t: t[0] << 16 | t[1] << 8 | t[2]  # noqa: E731
    return (mbv.LC_BUILD_VERSION, struct.pack("<4I", platform, v((major, minor, patch)), v(sdk), 0))


SEGMENT = (0x19, b"\0" * 64)


class MachOBuildVersionTest(unittest.TestCase):

    def test_reads_platform_minos_and_sdk(self):
        info = mbv.build_version(macho([SEGMENT, build_version(11), SEGMENT]))
        self.assertEqual(info, {"cpu": "arm64", "platform": "macos", "minos": "11.0.0", "sdk": "26.2.0"})

    def test_reads_the_older_version_min_command(self):
        data = macho([(mbv.LC_VERSION_MIN_MACOSX, struct.pack("<2I", 10 << 16 | 15 << 8, 11 << 16))], cputype=0x01000007)
        self.assertEqual(mbv.build_version(data)["minos"], "10.15.0")
        self.assertEqual(mbv.build_version(data)["cpu"], "amd64")

    def run_cli(self, data, *args):
        with tempfile.NamedTemporaryFile() as f:
            f.write(data)
            f.flush()
            err = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                return mbv.main([f.name, *args]), err.getvalue()

    def test_require_minos_accepts_exactly_that_version(self):
        self.assertEqual(self.run_cli(macho([build_version(11)]), "--require-minos", "11.0.0")[0], 0)
        self.assertEqual(self.run_cli(macho([build_version(11)]), "--require-minos", "11")[0], 0)

    def test_require_minos_rejects_what_stock_go_writes(self):
        for major in (12, 13):
            with self.subTest(minos=major):
                rc, err = self.run_cli(macho([build_version(major)]), "--require-minos", "11.0.0")
                self.assertEqual(rc, 1)
                self.assertIn(f"minimum OS version is {major}.0.0, want 11.0.0", err)

    def test_require_minos_rejects_a_point_release_and_another_platform(self):
        self.assertEqual(self.run_cli(macho([build_version(11, 1)]), "--require-minos", "11.0.0")[0], 1)
        rc, err = self.run_cli(macho([build_version(11, platform=2)]), "--require-minos", "11.0.0")
        self.assertEqual(rc, 1)
        self.assertIn("platform is ios", err)

    def test_refuses_files_it_cannot_vouch_for(self):
        cases = {
            "no version command": macho([SEGMENT]),
            "two version commands": macho([build_version(11), build_version(13)]),
            "not mach-o": b"\x7fELF" + b"\0" * 60,
            "fat binary": macho([build_version(11)], magic=0xBEBAFECA),
            "truncated": macho([build_version(11)])[:40],
            "empty": b"",
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(mbv.MachOError):
                    mbv.build_version(data)
                self.assertEqual(self.run_cli(data, "--require-minos", "11.0.0")[0], 1)


def go_func(name, body="\treturn 0, nil\n"):
    return (f'//go:cgo_import_dynamic x509_{name} {name} "/System/Library/Frameworks/Security.framework/Versions/A/Security"\n\n'
            f"func {name}(trustObj CFRef) (CFRef, error) {{\n{body}}}\n"
            f"func x509_{name}_trampoline()\n")


def asm(name):
    return f"TEXT ·x509_{name}_trampoline(SB),NOSPLIT,$0-0\n\tJMP x509_{name}(SB)\n"


ROOT_DARWIN = ("package x509\n\nfunc (c *Certificate) systemVerify() {\n\tevaluate()\n\n"
               + px.NEW_LOOP
               + "\t\tcert, err := exportCertificate(certRef)\n\t}\n\n"
               "\tif containsDistrustedSPKIHash(chain[0]) {\n\t\treturn nil, err\n\t}\n}\n")
SECURITY_GO = "package macos\n\n" + go_func("SecCertificateCopyData") + "\n" + go_func("SecTrustCopyCertificateChain")
SECURITY_S = '#include "textflag.h"\n\n' + asm("SecCertificateCopyData") + asm("SecTrustCopyCertificateChain")
OLD_SECURITY_GO = ("package macOS\n\n" + go_func("SecTrustGetCertificateCount") + "\n"
                   + go_func("SecTrustGetCertificateAtIndex") + "\n" + go_func("SecCertificateCopyData"))
OLD_SECURITY_S = asm("SecTrustGetCertificateCount") + asm("SecTrustGetCertificateAtIndex") + asm("SecCertificateCopyData")


class PatchX509Test(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.new = pathlib.Path(self.tmp.name) / "new"
        self.old = pathlib.Path(self.tmp.name) / "old"
        self.write(self.new, ROOT_DARWIN, SECURITY_GO, SECURITY_S)
        self.write(self.old, "package x509\n", OLD_SECURITY_GO, OLD_SECURITY_S)

    def write(self, root, root_darwin, security_go, security_s):
        d = root / "src" / "crypto" / "x509" / "internal" / "macos"
        d.mkdir(parents=True, exist_ok=True)
        (d.parent.parent / "root_darwin.go").write_text(root_darwin)
        (d / "security.go").write_text(security_go)
        (d / "security.s").write_text(security_s)

    def read(self):
        d = self.new / "src" / "crypto" / "x509"
        return ((d / "root_darwin.go").read_text(), (d / "internal" / "macos" / "security.go").read_text(),
                (d / "internal" / "macos" / "security.s").read_text())

    def test_swaps_the_chain_loop_and_the_functions_behind_it(self):
        px.patch_goroot(self.new, self.old)
        root_darwin, security_go, security_s = self.read()
        self.assertIn(px.OLD_LOOP, root_darwin)
        for text in (root_darwin, security_go, security_s):
            self.assertNotIn("SecTrustCopyCertificateChain", text)
        for name in px.ADD:
            self.assertEqual(security_go.count(f"func {name}("), 1)
            self.assertEqual(security_go.count(f"//go:cgo_import_dynamic x509_{name} {name} "), 1)
            self.assertEqual(security_s.count(f"JMP x509_{name}(SB)"), 1)

    def test_leaves_the_rest_of_the_toolchains_own_code_alone(self):
        px.patch_goroot(self.new, self.old)
        root_darwin, security_go, security_s = self.read()
        self.assertEqual(root_darwin, ROOT_DARWIN.replace(px.NEW_LOOP, px.OLD_LOOP))
        self.assertIn("containsDistrustedSPKIHash(chain[0])", root_darwin)
        self.assertEqual(security_go.count("func SecCertificateCopyData("), 1)
        self.assertTrue(security_go.startswith("package macos\n"))
        self.assertEqual(security_s.count("JMP x509_SecCertificateCopyData(SB)"), 1)

    def assert_refused(self, message):
        before = self.read()
        with self.assertRaises(px.PatchError) as raised:
            px.patch_goroot(self.new, self.old)
        self.assertIn(message, str(raised.exception))
        self.assertEqual(self.read(), before, "a refused patch must not leave a file half-edited")

    def test_refuses_a_chain_loop_it_does_not_recognise(self):
        self.write(self.new, ROOT_DARWIN.replace("macos.CFArrayGetCount(chainRef)", "n"), SECURITY_GO, SECURITY_S)
        self.assert_refused("root_darwin.go")

    def test_refuses_when_the_new_call_is_used_a_second_time(self):
        self.write(self.new, ROOT_DARWIN + "\nvar _ = macos.SecTrustCopyCertificateChain\n", SECURITY_GO, SECURITY_S)
        self.assert_refused("still mentions SecTrustCopyCertificateChain")

    def test_refuses_when_the_function_to_remove_is_not_there(self):
        self.write(self.new, ROOT_DARWIN, "package macos\n\n" + go_func("SecCertificateCopyData"), SECURITY_S)
        self.assert_refused("SecTrustCopyCertificateChain in internal/macos/security.go")

    def test_refuses_when_go_1_24_lacks_the_functions_to_copy(self):
        self.write(self.old, "package x509\n", "package macOS\n", OLD_SECURITY_S)
        self.assert_refused("SecTrustGetCertificateCount in the Go 1.24")

    def test_cli_says_what_to_do_and_exits_1(self):
        self.write(self.new, "package x509\n", SECURITY_GO, SECURITY_S)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            rc = px.main(["macos11_patch_x509.py", str(self.new), str(self.old)])
        self.assertEqual(rc, 1)
        self.assertIn("re-derive the patch", err.getvalue())


FLAG_MAIN = 'func Main() {\n\tflag.Var(&macOS, "macos", "mac OS version to write in build info")\n}\n'
CONSTANT_MACHO = "\t\t\t\tversion = 12<<16 | 0<<8 | 0<<0 // 12.0.0\n"


class LinkerStrategyTest(unittest.TestCase):

    def strategy(self, main_go, macho_go):
        with tempfile.TemporaryDirectory() as root:
            ld = pathlib.Path(root) / "src" / "cmd" / "link" / "internal" / "ld"
            ld.mkdir(parents=True)
            if main_go is not None:
                (ld / "main.go").write_text(main_go)
                (ld / "macho.go").write_text(macho_go)
            return subprocess.run(["bash", str(SCRIPT), "--linker-strategy", root], capture_output=True, text=True)

    def test_go_1_27_takes_the_version_as_a_linker_flag(self):
        result = self.strategy(FLAG_MAIN, "var macOS = macVersionFlag{13, 0, 0}\n")
        self.assertEqual((result.returncode, result.stdout), (0, "flag\n"))

    def test_go_1_26_has_the_constant_to_patch(self):
        result = self.strategy("func Main() {}\n", CONSTANT_MACHO)
        self.assertEqual((result.returncode, result.stdout), (0, "patch\n"))

    def test_a_linker_with_neither_is_refused_with_instructions(self):
        result = self.strategy("func Main() {}\n", "\t\t\t\tversion = 14<<16 | 0<<8 | 0<<0 // 14.0.0\n")
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertIn("cannot set the minimum macOS version", result.stderr)
        self.assertIn("update scripts/build-macos11.sh", result.stderr)

    def test_a_goroot_without_linker_sources_is_refused(self):
        result = self.strategy(None, None)
        self.assertEqual((result.returncode, result.stdout), (1, ""))
        self.assertIn("no linker sources", result.stderr)


if __name__ == "__main__":
    unittest.main()
