"""Tests for the reference checker; fixture programs are never imported."""

from collections import Counter
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import check_rule_conformance as checker


class ExpectedFindingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.suite = self.root / "suite"
        self.suite.mkdir()
        self.source = self.suite / "sample.py"
        self.source.write_text('call("é", payload)\n', encoding="utf-8")
        self.manifest = {
            "inputs": ["sample.py"], "rules": ["rule"],
            "findings": [{"rule": "rule", "file": "sample.py", "anchor": 'call("é", payload)', "focus": "payload"}],
        }
        for name, value in [("ROOT", self.root), ("SUITE", self.suite)]:
            patcher = patch.object(checker, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_focus_uses_utf8_byte_offsets(self):
        self.assertEqual(checker.expected_findings(self.manifest), Counter({("rule", "suite/sample.py", 11, 18): 1}))

    def test_explicit_suite_does_not_use_the_default_directory(self):
        alternate = self.root / "alternate"
        alternate.mkdir()
        (alternate / "sample.py").write_text('call("é", payload)\n')
        self.source.unlink()
        self.assertEqual(checker.expected_findings(self.manifest, suite=alternate), Counter({("rule", "alternate/sample.py", 11, 18): 1}))

    def test_suite_outside_repository_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "inside the repository"):
            checker.check("semgrep", "semgrep", suite=self.root.parent)

    def test_ambiguous_anchor_is_rejected(self):
        self.source.write_text('call("é", payload)\ncall("é", payload)\n')
        with self.assertRaisesRegex(ValueError, "exactly once"):
            checker.expected_findings(self.manifest)

    def test_focus_must_be_inside_anchor(self):
        self.manifest["findings"][0]["focus"] = "not_present"
        with self.assertRaisesRegex(ValueError, "Focus must"):
            checker.expected_findings(self.manifest)

    def test_duplicate_expected_findings_are_rejected(self):
        self.manifest["findings"] *= 2
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            checker.expected_findings(self.manifest)

    def test_unknown_expected_rule_is_rejected(self):
        self.manifest["findings"][0]["rule"] = "unknown"
        with self.assertRaisesRegex(ValueError, "Unknown expected rule"):
            checker.expected_findings(self.manifest)

    def test_duplicate_reference_results_are_not_silently_deduplicated(self):
        result = {"check_id": "rule", "path": "suite/sample.py", "start": {"offset": 11}, "end": {"offset": 18}}
        self.assertEqual(checker.normalize_results({"results": [result, result]}, self.manifest), Counter({("rule", "suite/sample.py", 11, 18): 2}))

    def test_invalid_reference_span_is_rejected(self):
        result = {"check_id": "rule", "path": "suite/sample.py", "start": {"offset": 11}, "end": {"offset": 1000}}
        with self.assertRaisesRegex(ValueError, "Invalid reference result span"):
            checker.normalize_results({"results": [result]}, self.manifest)

    def test_unknown_reference_rule_is_rejected(self):
        result = {"check_id": "unknown", "path": "suite/sample.py", "start": {"offset": 11}, "end": {"offset": 18}}
        with self.assertRaisesRegex(ValueError, "Unexpected rule ID"):
            checker.normalize_results({"results": [result]}, self.manifest)


class VersionPinTests(unittest.TestCase):
    def test_wrong_version_stops_before_scan(self):
        with patch.object(checker.shutil, "which", return_value="/fake/semgrep"), patch.object(checker.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stdout="0.0.0\n", stderr="")
            with self.assertRaisesRegex(ValueError, "Expected semgrep"):
                checker.check("semgrep", "semgrep")
            self.assertEqual(run.call_count, 1)
            arguments, kwargs = run.call_args
            self.assertEqual(arguments[0], ["/fake/semgrep", "--version"])
            self.assertTrue(kwargs["env"]["PATH"].startswith("/fake"))
            self.assertEqual(kwargs["env"]["SEMGREP_SEND_METRICS"], "off")


if __name__ == "__main__":
    unittest.main()
