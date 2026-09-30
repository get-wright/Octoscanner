#!/usr/bin/env python3
"""Reproduce one pinned, source-only repository smoke scan; never run Starlette.

The initial repository was randomly selected from a documented five-repo pool.
Reproduction deliberately uses that SAME immutable revision, not another draw.
Requires an already-built native prototype; does not install upstream software.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile
import time
import urllib.request
from collections import Counter

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE / "evidence/starlette-smoke"
REPOSITORY = "Kludex/starlette"
COMMIT = "63c5760d8a672cee96e1e523d84bfa1c77d9ee4c"
ARCHIVE_SHA256 = "f64059efba2be1268bf5ff67e3bd58d17a49d98d6fd2b44220c7a0604a48d3a0"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--checkout", type=Path, help="Existing unmodified pinned checkout; otherwise fetch the pinned archive")
    parser.add_argument("--output", required=True, type=Path, help="New observation directory outside source inputs and retained evidence")
    args = parser.parse_args()
    binary = args.binary.resolve()
    output = args.output.resolve()
    if output.exists():
        raise ValueError("Choose a new output directory; retained observations are never overwritten")
    with tempfile.TemporaryDirectory(prefix="sast-starlette-smoke-") as directory:
        if args.checkout:
            checkout = args.checkout.resolve()
        else:
            url = f"https://codeload.github.com/{REPOSITORY}/tar.gz/{COMMIT}"
            req = urllib.request.Request(url, headers={"User-Agent": "sast-prototype-repo-smoke"})
            with urllib.request.urlopen(req, timeout=60) as response:
                archive = response.read()
            if hashlib.sha256(archive).hexdigest() != ARCHIVE_SHA256:
                raise ValueError("Pinned archive bytes differ from the retained observation")
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
                tar.extractall(directory, filter="data")
            checkout = Path(directory) / f"starlette-{COMMIT}"
        if output.is_relative_to(checkout) or output.is_relative_to(EVIDENCE):
            raise ValueError("Output must be outside the source checkout and retained evidence")
        expected = json.loads((EVIDENCE / "summary.json").read_text())
        inputs = sorted(p.relative_to(checkout).as_posix() for p in checkout.rglob("*.py") if p.is_file())
        actual = {name: hashlib.sha256((checkout / name).read_bytes()).hexdigest() for name in inputs}
        if actual != {name: info["sha256"] for name, info in expected["inputs"].items()}:
            raise ValueError("Input paths/hashes differ from the pinned repository snapshot")
        license_hash = hashlib.sha256((checkout / "LICENSE.md").read_bytes()).hexdigest()
        if license_hash != expected["license_sha256"]:
            raise ValueError("Upstream license differs from the pinned snapshot")
        rules = EVIDENCE / "rules.yaml"
        if hashlib.sha256(rules.read_bytes()).hexdigest() != expected["rules_sha256"]:
            raise ValueError("Smoke rule pack differs from the retained scan")
        command = [str(binary), "scan", "--config", str(rules), "--json", *inputs]
        start = time.perf_counter()
        process = subprocess.run(command, cwd=checkout, capture_output=True, text=True, timeout=180)
        elapsed = time.perf_counter() - start
        if process.returncode not in (0, 1, 3):
            raise ValueError(f"Native scan failed: {process.returncode}: {process.stderr}")
        report = json.loads(process.stdout)
        if report["files"] != inputs:
            raise ValueError("Not every selected Python input was included")
        codes = Counter(d["code"] for d in report["diagnostics"])
        observation = {
            "repository": REPOSITORY, "commit": COMMIT, "python_files": len(inputs),
            "elapsed_seconds": elapsed, "exit_code": process.returncode,
            "complete": report["complete"], "findings": len(report["findings"]),
            "diagnostics": len(report["diagnostics"]), "diagnostic_counts": dict(codes),
            "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "rules_sha256": expected["rules_sha256"], "input_sha256": actual,
            "platform": platform.platform(), "command": command,
            "claim": "Smoke scan only; no vulnerability oracle or comparative speed claim.",
        }
        output.mkdir(parents=True)
        (output / "scan.json").write_text(process.stdout)
        (output / "stderr.txt").write_text(process.stderr)
        (output / "summary.json").write_text(json.dumps(observation, indent=2) + "\n")
        print(json.dumps({key: observation[key] for key in ["repository", "commit", "python_files", "elapsed_seconds", "exit_code", "complete", "findings", "diagnostics"]}, indent=2))
        # Success reproduces a source scan, NOT a clean security verdict. The
        # native incomplete exit code is retained above, not silently waived.
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
