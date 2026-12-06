#!/usr/bin/env python3
"""Make a private copy of Go's crypto/x509 verify certificates on macOS 11.

Go >= 1.25 reads the verified chain with SecTrustCopyCertificateChain, which
exists from macOS 12. A binary that imports it does not start on macOS 11
("symbol not found"). Go 1.24 read the chain one certificate at a time with
SecTrustGetCertificateCount / SecTrustGetCertificateAtIndex, which macOS 11
has.

  macos11_patch_x509.py <goroot-to-patch> <go1.24-goroot>

changes exactly that and nothing else in <goroot-to-patch>:

  * crypto/x509/root_darwin.go: the loop over the chain goes back to the
    count/at-index form. The rest of the file stays the toolchain's own, so
    whatever it checks after building the chain is still checked.
  * crypto/x509/internal/macos: the two functions (and their assembly
    trampolines) are copied in from the Go 1.24 sources, and
    SecTrustCopyCertificateChain is removed so nothing can link against it.

It replaced copying Go 1.24's whole root_darwin.go and internal/macos over
the new ones, which stopped compiling with Go 1.27 and, while it compiled,
discarded every change Go had made to those files since 1.24.

Every edit must apply exactly as written here. If the sources have changed
shape the script says which piece it could not find and exits 1, and nothing
is built.
"""
import pathlib
import re
import sys

NEW_LOOP = """\tchainRef, err := macos.SecTrustCopyCertificateChain(trustObj)
\tif err != nil {
\t\treturn nil, err
\t}
\tdefer macos.CFRelease(chainRef)
\tfor i := 0; i < macos.CFArrayGetCount(chainRef); i++ {
\t\tcertRef := macos.CFArrayGetValueAtIndex(chainRef, i)
"""

OLD_LOOP = """\tnumCerts := macos.SecTrustGetCertificateCount(trustObj)
\tfor i := 0; i < numCerts; i++ {
\t\tcertRef, err := macos.SecTrustGetCertificateAtIndex(trustObj, i)
\t\tif err != nil {
\t\t\treturn nil, err
\t\t}
"""

ADD = ("SecTrustGetCertificateCount", "SecTrustGetCertificateAtIndex")
REMOVE = "SecTrustCopyCertificateChain"


class PatchError(Exception):
    pass


def go_block(name):
    """The import directive, the function and its trampoline declaration."""
    return re.compile(
        r"//go:cgo_import_dynamic x509_%s %s \"[^\"\n]+\"\n\n"
        r"func %s\(.*?\n}\n"
        r"func x509_%s_trampoline\(\)\n" % (name, name, name, name), re.S)


def asm_block(name):
    return re.compile(
        r"TEXT ·x509_%s_trampoline\(SB\),NOSPLIT,\$0-0\n\tJMP x509_%s\(SB\)\n" % (name, name))


def one(pattern, text, what):
    found = pattern.findall(text)
    if len(found) != 1:
        raise PatchError(f"expected exactly one {what}, found {len(found)}")
    return pattern.search(text)


def patch_root_darwin(text):
    if text.count(NEW_LOOP) != 1:
        raise PatchError(
            "crypto/x509/root_darwin.go: the loop that reads the chain with "
            "SecTrustCopyCertificateChain is not there in the form this script replaces")
    text = text.replace(NEW_LOOP, OLD_LOOP)
    if REMOVE in text:
        raise PatchError(f"crypto/x509/root_darwin.go still mentions {REMOVE} after the patch")
    return text


def patch_security_go(text, old_text):
    m = one(go_block(REMOVE), text, f"{REMOVE} in internal/macos/security.go")
    text = text[:m.start()] + text[m.end():]
    for name in ADD:
        if re.search(r"^func %s\(" % name, text, re.M):
            raise PatchError(f"internal/macos/security.go already defines {name}")
        block = one(go_block(name), old_text, f"{name} in the Go 1.24 internal/macos/security.go").group(0)
        text = text.rstrip("\n") + "\n\n" + block
    if REMOVE in text:
        raise PatchError(f"internal/macos/security.go still mentions {REMOVE} after the patch")
    return text


def patch_security_s(text, old_text):
    m = one(asm_block(REMOVE), text, f"{REMOVE} trampoline in internal/macos/security.s")
    text = text[:m.start()] + text[m.end():]
    for name in ADD:
        block = one(asm_block(name), old_text, f"{name} trampoline in the Go 1.24 internal/macos/security.s").group(0)
        text = text.rstrip("\n") + "\n" + block
    return text


def patch_goroot(goroot, old_goroot):
    x509 = pathlib.Path(goroot) / "src" / "crypto" / "x509"
    old = pathlib.Path(old_goroot) / "src" / "crypto" / "x509" / "internal" / "macos"
    files = {
        x509 / "root_darwin.go": lambda t: patch_root_darwin(t),
        x509 / "internal" / "macos" / "security.go": lambda t: patch_security_go(t, (old / "security.go").read_text()),
        x509 / "internal" / "macos" / "security.s": lambda t: patch_security_s(t, (old / "security.s").read_text()),
    }
    # Work everything out first, then write: a refused patch leaves no file
    # half-edited.
    results = {path: edit(path.read_text()) for path, edit in files.items()}
    for path, text in results.items():
        path.write_text(text)


def main(argv):
    if len(argv) != 3:
        print(f"usage: {argv[0]} <goroot-to-patch> <go1.24-goroot>", file=sys.stderr)
        return 2
    try:
        patch_goroot(argv[1], argv[2])
    except (OSError, PatchError) as e:
        print(f"macos11_patch_x509: {e}", file=sys.stderr)
        print("macos11_patch_x509: Go's crypto/x509 changed shape; re-derive the patch in "
              "scripts/release/macos11_patch_x509.py before building the macOS 11 client.", file=sys.stderr)
        return 1
    print("crypto/x509: chain read with SecTrustGetCertificateCount/AtIndex; SecTrustCopyCertificateChain removed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
