#!/usr/bin/env python3
"""Build instrumentation in a disposable directory from preserved scanner source."""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
SNAPSHOT = ROOT / "docs/research/evidence/engine-comparison-2026-10-04/repo-snapshot"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--with-control", action="store_true")
    parser.add_argument("--measured-probe", action="store_true", help="Use the exact archived timer module from the measurements")
    parser.add_argument("--allow-network", action="store_true", help="Allow Cargo to fetch missing dependencies")
    args = parser.parse_args()
    directory = args.directory.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    crate = directory / "crate"
    shutil.copytree(SNAPSHOT / "src", crate / "src")
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(SNAPSHOT / name, crate / name)
    subprocess.run(["patch", "-p1", "-i", str(HERE / "instrumentation.patch")], cwd=crate, check=True)
    probe = (SNAPSHOT.parent / "measured-profile.rs") if args.measured_probe else (HERE / "profile.rs")
    shutil.copy2(probe, crate / "src/profile.rs")
    if args.with_control:
        subprocess.run(["patch", "-p1", "-i", str(HERE / "diagnostic-control.patch")], cwd=crate, check=True)
    source_hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                     for p in sorted((crate / "src").glob("*.rs"))}
    if args.measured_probe:
        variant = "control" if args.with_control else "timers"
        expected = json.loads((SNAPSHOT.parent / f"instrumentation-{variant}-sources.json").read_text())
        if source_hashes != expected:
            raise SystemExit("Applied probe source differs from the recorded measured variant")
    env = dict(os.environ, CARGO_TARGET_DIR=str(directory / "target"))
    subprocess.run(["cargo", "build", "--release", "--locked",
                    *([] if args.allow_network else ["--offline"]),
                    "--manifest-path", str(crate / "Cargo.toml")], env=env, check=True)
    binary = directory / "target/release/sast-python-prototype"
    metadata = {
        "rustc": subprocess.check_output(["rustc", "--version"], text=True).strip(),
        "cargo": subprocess.check_output(["cargo", "--version"], text=True).strip(),
        "with_control": args.with_control,
        "measured_probe": args.measured_probe,
        "source_hashes": source_hashes,
        "lockfile_sha256": hashlib.sha256((crate / "Cargo.lock").read_bytes()).hexdigest(),
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
    }
    (directory / "build.json").write_text(json.dumps(metadata, indent=2) + "\n")
    print(binary)


if __name__ == "__main__":
    main()
