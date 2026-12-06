#!/usr/bin/env python3
"""Read the platform, minimum OS and SDK versions a Mach-O file declares.

scripts/build-macos11.sh uses this to check what it built: the macOS 11
client is only a macOS 11 client if its LC_BUILD_VERSION load command says
so, and nothing else in the release build looks. No macOS tool is needed, so
it runs on the Linux release runner.

  macho_build_version.py FILE                 print what FILE declares
  macho_build_version.py FILE --require-minos 11.0.0
                                              also fail unless FILE is a
                                              macOS binary with exactly that
                                              minimum OS version

Handles thin 64-bit Mach-O files, which is what the Go linker writes.
"""
import argparse
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
LC_VERSION_MIN_MACOSX = 0x24
LC_BUILD_VERSION = 0x32
PLATFORM_MACOS = 1
PLATFORMS = {1: "macos", 2: "ios", 3: "tvos", 4: "watchos", 6: "maccatalyst", 7: "iossimulator"}
CPUS = {0x01000007: "amd64", 0x0100000C: "arm64"}


class MachOError(Exception):
    pass


def version_string(v):
    return f"{v >> 16}.{(v >> 8) & 0xFF}.{v & 0xFF}"


def build_version(data):
    """Return {"cpu", "platform", "minos", "sdk"} for a thin 64-bit Mach-O."""
    if len(data) < 32:
        raise MachOError("too short to be a Mach-O file")
    (magic,) = struct.unpack_from("<I", data, 0)
    if magic != MH_MAGIC_64:
        raise MachOError(f"not a thin little-endian 64-bit Mach-O file (magic {magic:#010x})")
    _, cputype, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<8I", data, 0)
    if 32 + sizeofcmds > len(data):
        raise MachOError("load commands run past the end of the file")
    found = []
    offset = 32
    for _ in range(ncmds):
        if offset + 8 > 32 + sizeofcmds:
            raise MachOError("load command table is truncated")
        cmd, cmdsize = struct.unpack_from("<2I", data, offset)
        if cmdsize < 8 or offset + cmdsize > 32 + sizeofcmds:
            raise MachOError(f"load command at offset {offset} has a bad size ({cmdsize})")
        if cmd == LC_BUILD_VERSION:
            if cmdsize < 24:
                raise MachOError("LC_BUILD_VERSION is too short")
            platform, minos, sdk = struct.unpack_from("<3I", data, offset + 8)
            found.append((platform, minos, sdk))
        elif cmd == LC_VERSION_MIN_MACOSX:
            if cmdsize < 16:
                raise MachOError("LC_VERSION_MIN_MACOSX is too short")
            minos, sdk = struct.unpack_from("<2I", data, offset + 8)
            found.append((PLATFORM_MACOS, minos, sdk))
        offset += cmdsize
    if not found:
        raise MachOError("no LC_BUILD_VERSION or LC_VERSION_MIN_MACOSX load command")
    if len(found) > 1:
        raise MachOError(f"{len(found)} version load commands; expected exactly one")
    platform, minos, sdk = found[0]
    return {
        "cpu": CPUS.get(cputype, f"cpu {cputype:#x}"),
        "platform": PLATFORMS.get(platform, f"platform {platform}"),
        "minos": version_string(minos),
        "sdk": version_string(sdk),
    }


def normalize(version):
    parts = version.split(".")
    if not 1 <= len(parts) <= 3 or not all(p.isdigit() for p in parts):
        raise MachOError(f"not a version: {version!r}")
    return ".".join((parts + ["0", "0"])[:3])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("file")
    parser.add_argument("--require-minos", metavar="VERSION")
    args = parser.parse_args(argv)
    try:
        with open(args.file, "rb") as f:
            info = build_version(f.read())
        print(f"{args.file}: {info['cpu']} {info['platform']} minos {info['minos']} sdk {info['sdk']}")
        if args.require_minos is not None:
            want = normalize(args.require_minos)
            if info["platform"] != "macos":
                raise MachOError(f"platform is {info['platform']}, want macos")
            if info["minos"] != want:
                raise MachOError(f"minimum OS version is {info['minos']}, want {want}")
    except (OSError, MachOError) as e:
        print(f"macho_build_version: {args.file}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
