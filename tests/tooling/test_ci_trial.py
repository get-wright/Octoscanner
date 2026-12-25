"""Tests for the CI trial script; they need neither a cgroup nor a large project."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import run_ci_trial as trial


class TemporaryFolderTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def write(self, name, text):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path


class ReportTests(TemporaryFolderTests):
    def digest(self, name, format, content):
        return trial.read_report(self.write(name, content), format)

    def test_json_reports_that_differ_only_in_tool_versions_are_the_same(self):
        def report(version, grammar, line):
            return json.dumps({"header": {"tool_version": version, "grammar_versions": {"python": grammar}},
                               "findings": [{"rule": "r", "start_line": line}]})

        old = self.digest("old", "json", report("0.1.0", 15, 1))
        self.assertEqual(old, self.digest("new", "json", report("0.2.0", 16, 1)))
        self.assertNotEqual(old, self.digest("other", "json", report("0.1.0", 15, 2)))
        self.assertEqual(old[1], 1)

    def test_sarif_reports_that_differ_only_in_the_tool_version_are_the_same(self):
        def report(version):
            driver = {"name": "octoscanner", "version": version}
            return json.dumps({"runs": [{"tool": {"driver": driver}, "results": [{}, {}]}]})

        self.assertEqual(self.digest("a", "sarif", report("0.1.0")), self.digest("b", "sarif", report("0.2.0")))
        self.assertEqual(self.digest("a", "sarif", report("0.1.0"))[1], 2)

    def test_only_finding_lines_are_counted_in_a_text_report(self):
        text = (
            "a.py:2:5 [WARNING] rule-one — a call\n"
            "    source at a.py:1:1 — x\n"
            "b.py:3:1 [ERROR] rule-two — a call\n"
            "\nIncomplete analysis:\n"
            "    [analysis_degradation] SYNTAX_PARSE_ERROR c.py (6..6)\n"
        )
        self.assertEqual(self.digest("a", "text", text)[1], 2)

REPORT = json.dumps({"header": {"tool_version": "1", "grammar_versions": {}}, "findings": [{}]})


class RunTests(TemporaryFolderTests):
    """A small program stands in for the scanner."""

    def run_scanner(self, body):
        scanner = self.write("scanner.py", "import os, signal, sys\nfrom pathlib import Path\n" + body)
        report = self.root / "report"
        return trial.run_once([sys.executable, str(scanner), str(report)], report, "json", None, False)

    def test_findings_are_a_valid_result(self):
        run = self.run_scanner(f"Path(sys.argv[1]).write_text({REPORT!r}); sys.exit(1)")
        self.assertIsNone(run["failure"])
        self.assertEqual((run["exit"], run["findings"], run["report"]), (1, 1, len(REPORT)))
        self.assertGreater(run["process_peak"], 1 << 20)
        self.assertGreater(run["time"], 0)
        self.assertFalse((self.root / "report").exists())

    def test_a_scanner_error_is_a_failed_run(self):
        run = self.run_scanner("print('error: bad rule', file=sys.stderr); sys.exit(2)")
        self.assertEqual(run["failure"], "exit 2: error: bad rule")

    def test_a_kill_signal_alone_is_not_called_a_memory_kill(self):
        run = self.run_scanner("os.kill(os.getpid(), signal.SIGKILL)")
        self.assertEqual(run["failure"], "killed by signal 9 (cause unknown without a cgroup)")

    def test_a_scan_without_a_report_is_a_failed_run(self):
        run = self.run_scanner("sys.exit(1)")
        self.assertEqual(run["failure"], "exit 1 without a report")

    def test_a_group_that_could_not_be_made_is_not_a_scan_with_findings(self):
        def refused(command, memory_max, errors):
            code = "import sys; print('bad limit', file=sys.stderr); sys.exit(1)"
            return subprocess.Popen([sys.executable, "-c", code], stderr=errors), None

        with patch.object(trial, "start_in_group", refused):
            run = trial.run_once(["unused"], self.root / "report", "json", "much", True)
        self.assertEqual(run["failure"], "no cgroup to read, exit 1: bad limit")

    def test_memory_kills_are_read_from_the_count_of_the_system(self):
        self.assertEqual(trial.why_failed(-9, 1, ""), "killed for lack of memory")
        self.assertEqual(trial.why_failed(1, 1, ""), "killed for lack of memory")
        self.assertEqual(trial.why_failed(137, 0, ""), "exit 137")
        self.assertEqual(trial.why_failed(-9, 0, ""), "killed by signal 9, no memory kill counted")
        self.assertIsNone(trial.why_failed(3, 0, ""))


class GroupTests(TemporaryFolderTests):
    def test_peaks_stay_at_their_worst_and_survive_a_vanished_group(self):
        def group(anon, peak):
            self.write("memory.peak", f"{peak}\n")
            self.write("memory.stat", f"anon {anon}\nfile 7\n")
            self.write("memory.events", "oom 1\noom_kill 1\n")
            return self.root

        numbers = {}
        self.assertTrue(trial.sample_group(group(50, 80), numbers))
        self.assertTrue(trial.sample_group(group(20, 90), numbers))
        self.assertFalse(trial.sample_group(self.root / "gone", numbers))
        self.assertEqual(numbers, {"group_peak": 90, "anon": 50, "file": 7, "oom_kills": 1})

def measured(**changes):
    run = {"failure": None, "exit": 1, "files": 3, "findings": 2, "digest": "x", "time": 1.0,
           "group_peak": 10, "anon": 8, "file": 1, "process_peak": 9, "report": 5, "oom_kills": 0}
    return run | changes


class SettingTests(unittest.TestCase):
    def test_the_worst_peaks_and_the_median_time_are_shown(self):
        row = trial.combine([measured(time=5.0, anon=1), measured(time=1.0, group_peak=30), measured(time=2.0)])
        self.assertEqual((row["time"], row["group_peak"], row["anon"], row["failure"]), (2.0, 30, 8, None))

    def test_one_killed_run_fails_the_setting_and_leaves_no_peaks(self):
        row = trial.combine([measured(), measured(failure="killed for lack of memory", oom_kills=1)])
        self.assertEqual(row, {"failure": "killed for lack of memory (1 of 2 runs)", "oom_kills": 1})

    def test_repeats_with_different_reports_fail_the_setting(self):
        row = trial.combine([measured(), measured(digest="y")])
        self.assertEqual(row["failure"], "the repeats do not agree")

    def test_settings_must_agree_on_exit_codes_files_findings_and_reports(self):
        self.assertEqual(trial.disagreements(["json", "json"], [measured(), measured(time=9.0)]), [])
        self.assertEqual(
            trial.disagreements(["json", "json"], [measured(), measured(exit=0, files=4, findings=1, digest="y")]),
            ["the exit codes differ", "the file counts differ", "the finding counts differ",
             "the json reports differ"])

    def test_reports_of_different_formats_and_failed_settings_are_not_compared(self):
        rows = [measured(), measured(digest="y"), {"failure": "killed for lack of memory"}]
        self.assertEqual(trial.disagreements(["json", "sarif", "json"], rows), [])


class CommandTests(TemporaryFolderTests):
    """The whole script, as on a machine without cgroups."""

    def scanner(self, name, findings):
        report = json.dumps({"header": {"tool_version": name, "grammar_versions": {}}, "findings": findings})
        path = self.write(name, f"""#!{sys.executable}
import sys
from pathlib import Path
if sys.argv[1] == "--version":
    print("{name} 1.0")
else:
    Path(sys.argv[sys.argv.index("--output") + 1]).write_text({report!r})
    sys.exit(1)
""")
        path.chmod(0o755)
        return path

    def compare(self, *binaries, extra=()):
        self.write("a.py", "call()\n")
        rules = self.write("rules.yaml", "rules: []\n")
        argv = [str(self.root), "--rules", str(rules), "--repeat", "1", "--work-dir", str(self.root), *extra]
        for binary in binaries:
            argv += ["--binary", str(binary)]
        output = io.StringIO()
        with patch.object(trial, "cgroup_available", return_value=False), redirect_stdout(output):
            code = trial.main(argv)
        return code, output.getvalue()

    def test_two_binaries_make_one_table_that_says_there_is_no_cgroup(self):
        code, output = self.compare(self.scanner("old", [{}]), self.scanner("new", [{}]))
        self.assertEqual(code, 0, output)
        self.assertIn("NO CGROUP", output)
        self.assertIn("old 1.0", output)
        self.assertIn("CPUs: ", output)
        self.assertIn("| old | default | json | exit 1 | - | - | - |", output)
        self.assertIn("| new | default | json | exit 1 | - | - | - |", output)

    def test_binaries_that_disagree_get_no_table(self):
        code, output = self.compare(self.scanner("old", [{}]), self.scanner("new", [{}, {}]))
        self.assertEqual(code, 1)
        self.assertIn("NOT COMPARABLE: the finding counts differ; the json reports differ", output)
        self.assertNotIn("| binary |", output)

    def test_a_memory_limit_without_a_cgroup_is_refused(self):
        with self.assertRaisesRegex(SystemExit, "needs a cgroup"):
            self.compare(self.scanner("old", [{}]), extra=("--memory-max", "1G"))


if __name__ == "__main__":
    unittest.main()
