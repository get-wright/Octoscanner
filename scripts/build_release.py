#!/usr/bin/env python3
"""Builds the release for Linux on x86_64 and packs it. Publishes nothing.

  scripts/build_release.py

Writes dist/octoscanner-<version>-x86_64-unknown-linux-gnu.tar.gz and dist/SHA256SUMS. It needs
cargo, git and objdump, and a clean checkout of a branch or a tag. It sets the flags of the
compilers itself, so that the same commit and tools give the same bytes.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
PLATFORM = "x86_64-unknown-linux-gnu"
# The oldest glibc the binary may ask for: Debian 12 and Ubuntu 22.04 have a newer one.
NEWEST_GLIBC = (2, 34)
# Files of a crate that hold terms to hand on, wherever they lie in it: a crate can bring C code
# or tables under other terms than its own.
LICENSE_NAME = re.compile(r"(?i)(license|licence|copying|copyright|notice|unlicense)")
# What the archive holds besides the binary and the collected texts. Nothing else gets in, so no
# rule file does.
OWN_FILES = ("README.md", "LICENSE", "NOTICE")


def run(*command: str, **options) -> str:
    return subprocess.run(command, check=True, capture_output=True, text=True, cwd=ROOT, **options).stdout


def fail(message: str):
    raise SystemExit(f"error: {message}")


def linked_crates(metadata: dict, root: str = "octo-cli") -> list[dict]:
    """The packages of other projects whose code is in the binary of `root`.

    Build dependencies and macros run while compiling, and with them what only they use.
    """
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}

    def is_macro(package_id):
        return any("proc-macro" in target["kind"] for target in packages[package_id]["targets"])

    start = next(package_id for package_id, package in packages.items() if package["name"] == root)
    seen, todo = {start}, [start]
    while todo:
        for dependency in nodes[todo.pop()]["deps"]:
            found = dependency["pkg"]
            is_normal = any(kind["kind"] is None for kind in dependency["dep_kinds"])
            if is_normal and found not in seen and not is_macro(found):
                seen.add(found)
                todo.append(found)
    others = [packages[package_id] for package_id in seen if packages[package_id]["source"]]
    return sorted(others, key=lambda package: (package["name"], package["version"]))


def license_files(folder: Path) -> list[Path]:
    return sorted(path for path in folder.rglob("*")
                  if path.is_file() and LICENSE_NAME.match(path.name) and path.suffix not in (".rs", ".py"))


def license_texts(crates: list[dict], extra: Path) -> str:
    """The license texts of the crates. `extra` holds those of crates that ship none."""
    parts = ["License texts of the code of other projects in octoscanner.\n"
             "Those of the Rust standard library are in RUST-STD-LICENSES.html.\n"]
    for crate in crates:
        folder = Path(crate["manifest_path"]).parent
        files = license_files(folder)
        if not files:
            folder = extra / f"{crate['name']}-{crate['version']}"
            files = license_files(folder)
        if not files:
            fail(f"{crate['name']} {crate['version']} ships no license file; "
                 f"check its terms and put the text into {folder}")
        parts.append(f"\n{'=' * 80}\n{crate['name']} {crate['version']} ({crate['license']})\n"
                     f"{crate.get('repository') or ''}\n")
        for path in files:
            text = path.read_text(encoding="utf-8", errors="replace").rstrip("\n")
            parts.append(f"\n---- {path.relative_to(folder).as_posix()}\n\n{text}\n")
    return "".join(parts)


def newest_glibc(symbols: str) -> tuple[int, ...]:
    """The newest glibc version among the symbols that `objdump -T` lists."""
    versions = re.findall(r"GLIBC_(\d+(?:\.\d+)+)", symbols)
    return max((tuple(map(int, version.split("."))) for version in versions), default=(0,))


def pack(target: Path, folder: str, members: list[tuple[str, bytes, int]], mtime: int) -> None:
    """Writes a .tar.gz that depends on nothing but its arguments."""
    with target.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as packed:
        with tarfile.open(mode="w", fileobj=packed, format=tarfile.USTAR_FORMAT) as archive:
            for name, data, mode in [("", b"", 0o755), *members]:
                entry = tarfile.TarInfo(f"{folder}/{name}".rstrip("/"))
                entry.type = tarfile.REGTYPE if name else tarfile.DIRTYPE
                entry.size, entry.mode, entry.mtime = len(data), mode, mtime
                entry.uid = entry.gid = 0
                entry.uname = entry.gname = ""
                archive.addfile(entry, io.BytesIO(data) if name else None)


def build(target_dir: Path) -> tuple[Path, list[str]]:
    """Builds the binary. Returns it, and the folders of this machine that it must not name."""
    cargo_home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
    # Where one folder lies in another, the compilers take the last that fits: the inner one.
    renamed = [(ROOT, "/octoscanner"), (target_dir, "/target"), (cargo_home / "registry" / "src", "/cargo")]
    if spaced := [str(old) for old, _ in renamed if re.search(r"\s", str(old))]:
        fail(f"the C compiler cannot rename a folder with a space in its path: {', '.join(spaced)}")
    environment = dict(os.environ)
    environment.pop("RUSTFLAGS", None)
    environment["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(f"--remap-path-prefix={old}={new}" for old, new in renamed)
    # The C code of the grammars and of the allocator names its files too.
    environment["CFLAGS"] = " ".join(f"-ffile-prefix-map={old}={new}" for old, new in renamed)
    subprocess.run(["cargo", "build", "--release", "--locked", "--target", PLATFORM, "-p", "octo-cli"],
                   check=True, cwd=ROOT, env=environment)
    local = [str(Path.home()), *(str(old) for old, _ in renamed)]
    return target_dir / PLATFORM / "release" / "octoscanner", local


def main() -> int:
    if sys.argv[1:]:
        print(__doc__)
        return 2
    if changed := run("git", "status", "--porcelain"):
        fail(f"the checkout has changes, so the binary would not be that of its commit:\n{changed}")
    commit = run("git", "rev-parse", "--short=7", "HEAD").strip()
    commit_time = int(run("git", "log", "-1", "--format=%ct").strip())
    metadata = json.loads(run("cargo", "metadata", "--format-version", "1", "--locked",
                              "--filter-platform", PLATFORM))
    version = next(package["version"] for package in metadata["packages"] if package["name"] == "octo-cli")
    wrong = [tag for tag in run("git", "tag", "--points-at", "HEAD").split()
             if re.fullmatch(r"v\d+\.\d+\.\d+.*", tag) and tag != f"v{version}"]
    if wrong:
        fail(f"the commit is tagged {', '.join(wrong)}, but the version in Cargo.toml is {version}")

    subprocess.run([sys.executable, str(ROOT / "scripts" / "check_dependency_licenses.py")], check=True, cwd=ROOT)
    crates = linked_crates(metadata)
    texts = license_texts(crates, ROOT / "scripts" / "licenses")
    standard = Path(run("rustc", "--print", "sysroot").strip()) / "share/doc/rust/COPYRIGHT-library.html"
    if not standard.is_file():
        fail(f"the toolchain has no notices of the standard library: {standard}")

    binary, local = build(Path(metadata["target_directory"]))
    program = binary.read_bytes()
    if named := [folder for folder in local if folder.encode() in program]:
        fail(f"the binary names folders of this machine: {', '.join(named)}")
    needed = newest_glibc(run("objdump", "-T", str(binary)))
    if needed > NEWEST_GLIBC:
        fail(f"the binary needs glibc {'.'.join(map(str, needed))}, newer than "
             f"{'.'.join(map(str, NEWEST_GLIBC))}; build on an older system")
    said = run(str(binary), "--version").strip()
    if said != f"octoscanner {version} ({commit})":
        fail(f"the binary says {said!r}, not version {version} of commit {commit}")

    name = f"octoscanner-{version}-{PLATFORM}"
    members = [("octoscanner", program, 0o755)]
    members += [(file, (ROOT / file).read_bytes(), 0o644) for file in OWN_FILES]
    members += [("THIRD-PARTY-LICENSES.txt", texts.encode(), 0o644),
                ("RUST-STD-LICENSES.html", standard.read_bytes(), 0o644)]
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    archive = dist / f"{name}.tar.gz"
    pack(archive, name, members, commit_time)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (dist / "SHA256SUMS").write_text(f"{digest}  {archive.name}\n")

    print(f"\n{said}; needs glibc {'.'.join(map(str, needed))} or newer; "
          f"license texts of {len(crates)} crates")
    print(f"packed into {archive.relative_to(ROOT)} ({archive.stat().st_size} bytes):")
    for member, data, _ in members:
        print(f"  {len(data):>10}  {name}/{member}")
    print(f"dist/SHA256SUMS: {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
