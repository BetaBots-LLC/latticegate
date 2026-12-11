#!/usr/bin/env python3
"""Assembles the npm packages of the command-line tool from the release archives.

    python3 scripts/assemble-npm-cli.py ARCHIVES OUT
    python3 scripts/assemble-npm-cli.py --allow-dev ARCHIVES OUT          # archives of a rehearsal, named latticegate-dev-<target>
    python3 scripts/assemble-npm-cli.py --targets aarch64-apple-darwin ARCHIVES OUT   # some targets only, to test a local build

ARCHIVES holds the archives the release workflow builds and attaches to the
GitHub release, `latticegate-<version>-<target>.tar.gz` (`.zip` for
Windows). OUT must not exist or be empty. The script writes one directory
and one tarball (`npm pack`) per package into OUT:

    latticegate-cli-<platform>-<arch>    the binary of one target, with `os` and `cpu` set
    latticegate-cli                      packages/cli as it is in the repository

The binary in each platform package is the file from the archive, byte for
byte; the archive's name must carry the version of packages/cli/package.json.
Before a binary goes into a package the script checks that it is an
executable for that target's operating system and processor, and that a
Linux binary is statically linked (needs no C library from the system, so
that it runs on any distribution, Alpine included). It never runs one.

Used by .github/workflows/release.yml, and by hand for the first release of
these packages, on archives downloaded from the GitHub release after
`gh attestation verify` (docs/releasing.md). scripts/publish-npm-cli.sh
publishes what this writes. Standard library only.
"""

import argparse
import hashlib
import json
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCE = ROOT / "packages" / "cli"
REPOSITORY = {
    "type": "git",
    "url": "git+https://github.com/BetaBots-LLC/latticegate.git",
    "directory": "packages/cli",
}

# Rust target -> npm package suffix, Node.js `process.platform` and
# `process.arch`, a label, and the executable format the binary must have.
TARGETS = {
    "x86_64-unknown-linux-musl": ("linux-x64", "linux", "x64", "Linux x86-64", ("elf", 62)),
    "aarch64-unknown-linux-musl": ("linux-arm64", "linux", "arm64", "Linux arm64", ("elf", 183)),
    "aarch64-apple-darwin": ("darwin-arm64", "darwin", "arm64", "macOS arm64", ("macho", 0x0100000C)),
    "x86_64-apple-darwin": ("darwin-x64", "darwin", "x64", "macOS x86-64", ("macho", 0x01000007)),
    "x86_64-pc-windows-msvc": ("win32-x64", "win32", "x64", "Windows x86-64", ("pe", 0x8664)),
}

FORMATS = {"elf": "ELF", "macho": "Mach-O", "pe": "PE"}


class Refused(Exception):
    """Something about the inputs is wrong; the message says what to do."""


def binary_format(data: bytes) -> tuple[str, int, bool]:
    """(format, machine, needs a dynamic loader) of an executable."""
    if data[:4] == b"\x7fELF":
        if data[4] != 2 or data[5] != 1:
            raise Refused("not a 64-bit little-endian ELF file")
        machine = struct.unpack_from("<H", data, 18)[0]
        phoff = struct.unpack_from("<Q", data, 32)[0]
        phentsize, phnum = struct.unpack_from("<HH", data, 54)
        interp = any(struct.unpack_from("<I", data, phoff + i * phentsize)[0] == 3 for i in range(phnum))
        return "elf", machine, interp
    if data[:4] == b"\xcf\xfa\xed\xfe":
        return "macho", struct.unpack_from("<I", data, 4)[0], False
    if data[:2] == b"MZ":
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe : pe + 4] != b"PE\0\0":
            raise Refused("an MZ header without a PE header")
        return "pe", struct.unpack_from("<H", data, pe + 4)[0], False
    raise Refused("not an ELF, Mach-O (64-bit, one architecture) or PE executable")


def find_archive(archives: pathlib.Path, target: str, version: str, allow_dev: bool) -> tuple[pathlib.Path, str]:
    extension = "zip" if target.endswith("windows-msvc") else "tar.gz"
    pattern = re.compile(rf"latticegate-(.+)-{re.escape(target)}\.{re.escape(extension)}")
    found = [(p, m.group(1)) for p in sorted(archives.iterdir()) if (m := pattern.fullmatch(p.name))]
    if len(found) != 1:
        names = ", ".join(p.name for p, _ in found) or "none"
        raise Refused(
            f"expected one archive latticegate-{version}-{target}.{extension} in {archives}, found {names}; "
            "download the release's archives into an empty directory (docs/releasing.md)"
        )
    path, archive_version = found[0]
    if archive_version != version and not (allow_dev and archive_version == "dev"):
        raise Refused(
            f"{path.name} is version {archive_version}, but packages/cli/package.json is {version}; "
            f"use the archives of the release v{version}, or check out the commit that was tagged v{archive_version}"
        )
    return path, archive_version


def read_binary(path: pathlib.Path, target: str, archive_version: str) -> bytes:
    name = "latticegate.exe" if target.endswith("windows-msvc") else "latticegate"
    member = f"latticegate-{archive_version}-{target}/{name}"
    try:
        if path.name.endswith(".zip"):
            with zipfile.ZipFile(path) as archive:
                info = archive.getinfo(member)
                if info.is_dir():
                    raise KeyError(member)
                return archive.read(info)
        with tarfile.open(path, "r:gz") as archive:
            info = archive.getmember(member)
            if not info.isfile():
                raise Refused(f"{member} in {path.name} is not a regular file; rebuild the archive")
            handle = archive.extractfile(info)
            assert handle is not None
            return handle.read()
    except KeyError:
        raise Refused(f"{path.name} has no {member}; it is not an archive the release workflow built") from None


def check_binary(data: bytes, target: str, origin: str) -> None:
    expected_format, expected_machine = TARGETS[target][4]
    try:
        fmt, machine, dynamic = binary_format(data)
    except Refused as problem:
        raise Refused(f"{origin}: {problem}; it is not a binary for {target}") from None
    if (fmt, machine) != (expected_format, expected_machine):
        raise Refused(
            f"{origin}: holds a {FORMATS[fmt]} binary for machine {machine:#x}, not one for {target}; check which archive is which"
        )
    if fmt == "elf" and dynamic:
        raise Refused(
            f"{origin}: dynamically linked (it names a program interpreter), so it would not start on every "
            "Linux distribution; build it for the musl target as release.yml does (decision record 0008)"
        )


def pack(directory: pathlib.Path, out: pathlib.Path) -> pathlib.Path:
    npm = shutil.which("npm")
    if npm is None:
        raise Refused("npm is not on the PATH; install Node.js 20 or later")
    result = subprocess.run(
        [npm, "pack", "--json", "--ignore-scripts", "--pack-destination", str(out)],
        cwd=directory,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise Refused(
            f"npm pack failed in {directory} (exit status {result.returncode}): "
            f"{result.stderr.strip() or result.stdout.strip()}; fix what npm reports and run this script again"
        )
    return out / json.loads(result.stdout)[0]["filename"]


def check_tarball(tarball: pathlib.Path, files: dict[str, bool]) -> None:
    """The tarball holds exactly these files; True marks one that must be executable."""
    with tarfile.open(tarball, "r:gz") as archive:
        members = {m.name.removeprefix("package/"): m for m in archive.getmembers() if m.isfile()}
    if sorted(members) != sorted(files):
        raise Refused(f"{tarball.name} holds {sorted(members)}, expected {sorted(files)}; check `files` in package.json")
    for name, executable in files.items():
        if executable and not members[name].mode & 0o111:
            raise Refused(f"{tarball.name}: {name} is not executable in the tarball (mode {members[name].mode:o})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("archives", type=pathlib.Path)
    parser.add_argument("out", type=pathlib.Path)
    parser.add_argument("--allow-dev", action="store_true", help="accept archives named latticegate-dev-<target>")
    parser.add_argument("--targets", help="comma-separated Rust targets; default: all five")
    options = parser.parse_args()

    launcher = json.loads((SOURCE / "package.json").read_text(encoding="utf-8"))
    version = launcher["version"]
    expected = {f"latticegate-cli-{spec[0]}": version for spec in TARGETS.values()}
    if launcher.get("optionalDependencies") != expected:
        raise Refused(
            f"packages/cli/package.json: optionalDependencies must be exactly {json.dumps(expected)}; "
            "scripts/check-release-version.py checks the versions"
        )
    targets = list(TARGETS) if options.targets is None else options.targets.split(",")
    for target in targets:
        if target not in TARGETS:
            raise Refused(f"unknown target {target}; the targets are {', '.join(TARGETS)}")

    # Absolute: `npm pack` runs inside each package's directory, where a
    # relative destination would name a directory that does not exist.
    out = options.out.resolve()
    if out.exists() and any(out.iterdir()):
        raise Refused(f"{out} is not empty; give a new directory, so that nothing old is published")
    out.mkdir(parents=True, exist_ok=True)
    licences = {name: (ROOT / name).read_bytes() for name in ("LICENSE-APACHE", "LICENSE-MIT")}

    tarballs = []
    for target in targets:
        suffix, os_name, cpu, label, _ = TARGETS[target]
        archive, archive_version = find_archive(options.archives, target, version, options.allow_dev)
        data = read_binary(archive, target, archive_version)
        check_binary(data, target, archive.name)

        name = f"latticegate-cli-{suffix}"
        binary = "latticegate.exe" if os_name == "win32" else "latticegate"
        directory = out / name
        (directory / "bin").mkdir(parents=True)
        (directory / "bin" / binary).write_bytes(data)
        (directory / "bin" / binary).chmod(0o755)
        for licence, text in licences.items():
            (directory / licence).write_bytes(text)
        manifest = {
            "name": name,
            "version": version,
            "description": f"The latticegate command-line binary for {label}, run by the package latticegate-cli: install that one, not this. Experimental and unaudited.",
            "license": "MIT OR Apache-2.0",
            "repository": REPOSITORY,
            "homepage": "https://latticegate.dev/docs/reference/cli",
            "bugs": "https://github.com/BetaBots-LLC/latticegate/issues",
            "os": [os_name],
            "cpu": [cpu],
            "files": [f"bin/{binary}", "LICENSE-MIT", "LICENSE-APACHE"],
            # Yarn's Plug'n'Play keeps packages in zip files; a binary must be unpacked to run.
            "preferUnplugged": True,
            "publishConfig": {"access": "public"},
        }
        (directory / "package.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        (directory / "README.md").write_text(
            f"# {name}\n\n"
            f"The `latticegate` binary ({target}) for {label}, from the GitHub release archive "
            f"`{archive.name}`. It is run by the package "
            "[latticegate-cli](https://www.npmjs.com/package/latticegate-cli), which lists it as an optional "
            "dependency: install that one.\n\n"
            "Experimental and unaudited; not FIPS 140-3 validated. "
            "See https://latticegate.dev/docs/concepts/compliance.\n",
            encoding="utf-8",
        )
        tarball = pack(directory, out)
        check_tarball(tarball, {f"bin/{binary}": True, "LICENSE-APACHE": False, "LICENSE-MIT": False, "README.md": False, "package.json": False})
        tarballs.append((tarball, f"{target}, sha256 {hashlib.sha256(data).hexdigest()}"))

    directory = out / "latticegate-cli"
    (directory / "bin").mkdir(parents=True)
    shutil.copyfile(SOURCE / "bin" / "latticegate.js", directory / "bin" / "latticegate.js")
    for name in ("package.json", "README.md"):
        shutil.copyfile(SOURCE / name, directory / name)
    for licence, text in licences.items():
        (directory / licence).write_bytes(text)
    tarball = pack(directory, out)
    check_tarball(tarball, {"bin/latticegate.js": False, "LICENSE-APACHE": False, "LICENSE-MIT": False, "README.md": False, "package.json": False})
    tarballs.append((tarball, "the launcher"))

    for tarball, note in tarballs:
        print(f"{tarball.name:45} {tarball.stat().st_size:>9} bytes  {note}")
    print(f"assemble-npm-cli: {len(tarballs)} packages at version {version} in {out}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Refused as problem:
        print(f"assemble-npm-cli: {problem}", file=sys.stderr)
        sys.exit(1)
