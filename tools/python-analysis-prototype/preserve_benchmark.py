#!/usr/bin/env python3
"""Archive the original comparison without importing or executing scanned code."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PINS = {
    "django": "5a4511adb247a44a1cada11fe4763abba0a42663",
    "pygoat": "19d17cc8874861142b330636d068bbde54e86b85",
    "starlette": "63c5760d8a672cee96e1e523d84bfa1c77d9ee4c",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def preserve(scratch, destination):
    if destination.exists():
        raise SystemExit(f"Refusing to overwrite {destination}")
    destination.mkdir(parents=True)
    artifacts = []

    def retain(source, relative, compress=False):
        data = source.read_bytes()
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(gzip.compress(data, mtime=0) if compress else data)
        artifacts.append({"path": relative, "source_sha256": sha(data),
                          "stored_sha256": sha(target.read_bytes()),
                          "source_bytes": len(data), "gzip": compress})

    for name in ("bench.py", "django-files.txt"):
        retain(scratch / name, f"original/{name}")
    for source in sorted((scratch / "out").rglob("*")):
        if source.is_file() and "codeql" not in source.relative_to(scratch / "out").parts:
            retain(source, f"original/out/{source.relative_to(scratch / 'out')}.gz", True)
    for name, commit in PINS.items():
        retain(scratch / f"{name}.tar.gz", f"inputs/{name}.tar.gz")
        directory = scratch / f"{name}-{commit}"
        files = []
        for source in sorted(directory.rglob("*.py")):
            if source.is_file():
                data = source.read_bytes()
                files.append({"path": source.relative_to(directory).as_posix(),
                              "sha256": sha(data), "bytes": len(data),
                              "lines": len(data.splitlines())})
        manifest = {"commit": commit, "files": files,
                    "file_count": len(files), "lines": sum(f["lines"] for f in files)}
        path = destination / f"inputs/{name}-manifest.json"
        path.write_text(json.dumps(manifest, indent=2) + "\n")
        for source in sorted(directory.glob("*LICENSE*")):
            if source.is_file():
                retain(source, f"licenses/{name}/{source.name}")
    for directory in ("tests/conformance/reference", "tests/fixtures/python/oss",
                      "tools/python-analysis-prototype/evidence/starlette-smoke"):
        for source in sorted((ROOT / directory).rglob("*")):
            if source.is_file() and source.suffix in (".yaml", ".json", ".py", ".md", ".txt"):
                compress = source.stat().st_size > 100_000
                relative = f"repo-snapshot/{source.relative_to(ROOT)}" + (".gz" if compress else "")
                retain(source, relative, compress)
    retain(ROOT / "tools/python-analysis-prototype/Cargo.lock", "repo-snapshot/Cargo.lock")
    retain(ROOT / "tools/python-analysis-prototype/Cargo.toml", "repo-snapshot/Cargo.toml")
    for source in sorted((ROOT / "tools/python-analysis-prototype/src").glob("*.rs")):
        retain(source, f"repo-snapshot/src/{source.name}")
    binaries = {}
    for name, source in {"prototype": scratch / "target/release/sast-python-prototype",
                         "opengrep": scratch / "opengrep"}.items():
        if source.exists():
            binaries[name] = {"sha256": sha(source.read_bytes()), "bytes": source.stat().st_size}
    (destination / "preservation.json").write_text(json.dumps({
        "source": str(scratch), "artifacts": artifacts, "binaries_not_vendored": binaries,
        "excluded": ["tool binaries/venvs", "CodeQL outputs/queries/databases/bundle (excluded at user request)", "session logs",
                     "unrelated language research", "tool settings and home directories"],
    }, indent=2) + "\n")
    print(f"Preserved {len(artifacts)} artifacts in {destination}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    preserve(args.scratch.resolve(), args.destination.resolve())
