#!/usr/bin/env python3
"""Verify retained artifact/input hashes and unchanged full prototype reports offline."""
import gzip
import hashlib
import json
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BUNDLE = ROOT / "docs/research/evidence/engine-comparison-2026-10-04"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    inventory = json.loads((BUNDLE / "integrity.json").read_text())
    paths = {p.relative_to(BUNDLE).as_posix() for p in BUNDLE.rglob("*") if p.is_file() and p.name != "integrity.json"}
    assert paths == set(inventory), "Bundle inventory changed"
    for name, record in inventory.items():
        data = (BUNDLE / name).read_bytes()
        assert len(data) == record["bytes"] and sha(data) == record["sha256"], name
    preserved = json.loads((BUNDLE / "preservation.json").read_text())
    for artifact in preserved["artifacts"]:
        data = (BUNDLE / artifact["path"]).read_bytes()
        assert sha(data) == artifact["stored_sha256"], artifact["path"]
        original = gzip.decompress(data) if artifact["gzip"] else data
        assert sha(original) == artifact["source_sha256"], artifact["path"]
        assert len(original) == artifact["source_bytes"], artifact["path"]
    for name in ("django", "pygoat", "starlette"):
        manifest = json.loads((BUNDLE / f"inputs/{name}-manifest.json").read_text())
        expected = {f["path"]: f for f in manifest["files"]}
        seen = set()
        with tarfile.open(BUNDLE / f"inputs/{name}.tar.gz") as archive:
            prefix = f"{name}-{manifest['commit']}/"
            for member in archive:
                if not member.isfile() or not member.name.endswith(".py"):
                    continue
                assert member.name.startswith(prefix), member.name
                path = member.name[len(prefix):]
                data = archive.extractfile(member).read()
                record = expected[path]
                assert sha(data) == record["sha256"], path
                assert len(data) == record["bytes"] and len(data.splitlines()) == record["lines"], path
                seen.add(path)
        assert seen == set(expected), name
        assert len(seen) == manifest["file_count"], name
    original_raw = gzip.decompress((BUNDLE / "original/out/proto-django.json.gz").read_bytes())
    original = json.loads(original_raw)
    assert not original["complete"] and len(original["diagnostics"]) == 140169 and not original["findings"]
    checked = 0
    for summary_path in sorted(BUNDLE.glob("django-*/summary.json")):
        summary = json.loads(summary_path.read_text())
        for name, trials in summary["runs"].items():
            for trial in trials:
                data = gzip.decompress((summary_path.parent / trial["report_path"]).read_bytes())
                assert sha(data) == trial["stdout_sha256"], summary_path
                report = json.loads(data)
                if name == "prototype":
                    assert report == original, summary_path
                    assert trial["exit"] == 3, summary_path
                    checked += 1
                else:
                    assert report["version"] == ("1.178.0" if name == "semgrep" else "1.30.0"), summary_path
                    assert not report["results"] and not report["errors"], summary_path
                    assert len(report["paths"]["scanned"]) == 2932, summary_path
        if summary_path.parent.name == "django-baseline":
            assert summary["prototype_to_semgrep_ratio"] > 2, "Baseline must reproduce the slowdown"
    print(f"PASS: {len(inventory)} stored files, three pinned input archives, {checked} identical full prototype reports")


if __name__ == "__main__":
    main()
