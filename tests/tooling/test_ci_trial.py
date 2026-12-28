"""Tests for the CI trial script; they need neither a cgroup nor a large project.

A small program stands in for the scanner, and a folder with three files for the cgroup.
"""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from scripts import run_ci_trial as trial

MIB = 1 << 20


def json_report(findings=1, degradation=None, version="1", grammar=15):
    return json.dumps({"header": {"tool_version": version, "grammar_versions": {"python": grammar}},
                       "findings": [{}] * findings,
                       "completeness": {"summary": {"degradation": degradation or {}}}})


def sarif_report(results=2, notifications=(), version="1"):
    listed = [{"descriptor": {"id": code}, "level": level} for code, level in notifications]
    return json.dumps({"runs": [{"tool": {"driver": {"version": version}}, "results": [{}] * results,
                                 "invocations": [{"toolExecutionNotifications": listed}]}]})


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
    def read(self, format, content):
        return trial.read_report(self.write("report", content), format)

    def test_json_reports_that_differ_only_in_tool_versions_are_the_same(self):
        old = self.read("json", json_report())
        self.assertEqual(old, self.read("json", json_report(version="2", grammar=16)))
        self.assertNotEqual(old["digest"], self.read("json", json_report(findings=2))["digest"])
        self.assertEqual(old["findings"], 1)

    def test_sarif_reports_that_differ_only_in_the_tool_version_are_the_same(self):
        old = self.read("sarif", sarif_report())
        self.assertEqual(old, self.read("sarif", sarif_report(version="2")))
        self.assertEqual(old["findings"], 2)

    def test_only_finding_lines_are_counted_in_a_text_report(self):
        text = (
            "a.py:2:5 [WARNING] rule-one — a call\n"
            "    source at a.py:1:1 — x\n"
            "b.py:3:1 [ERROR] rule-two — a call\n"
            "\nIncomplete analysis:\n"
            "    [analysis_degradation] SYNTAX_PARSE_ERROR c.py (6..6)\n"
        )
        self.assertEqual(self.read("text", text)["findings"], 2)

    def test_findings_in_paths_with_leading_blanks_are_told_from_trace_steps(self):
        # As the scanner writes them. A step shows source text, which may look like a finding.
        text = (
            " one.py:3:5 [ERROR] flows — input reaches a call\n"
            "  trace:\n"
            "    source at 2:9 — input()\n"
            '    sink at 3:5 — eval("x.py:1:2 [ERROR] flows — quoted")\n'
            "    four.py:4:5 [ERROR] flows — input reaches a call\n"
            "  trace:\n"
            '    call at     four.py:5:5 — run("x.py:1:2 [ERROR] flows — quoted")\n'
            "a — b.py:1:1 [WARNING] flows — input reaches a call\n"
        )
        self.assertEqual(self.read("text", text)["findings"], 3)

    def reports_with(self, code):
        text = ("Incomplete analysis:\n"
                f"  Analysis degradation: 2\n    - {code}: 2 (x)\n"
                "  Precision-tier gap: 7\n    - DYNAMIC_DISPATCH_OR_REFLECTION: 7 (x)\n")
        notifications = [(code, "warning"), (code, "error"), ("PRECISION_TIER_GAP_SUMMARY", "note")]
        return [("json", json_report(degradation={code: 2})),
                ("sarif", sarif_report(notifications=notifications)), ("text", text)]

    def test_every_format_states_the_degradations(self):
        for format, content in self.reports_with("MATCH_STATE_BUDGET_EXCEEDED"):
            report = self.read(format, content)
            self.assertEqual((report["degradations"], report["timeout"]), (2, None), format)
        self.assertEqual(self.read("text", "a.py:1:1 [ERROR] r — m\n")["degradations"], 0)

    def test_every_format_names_a_timeout(self):
        for format, content in self.reports_with("FILE_TIMEOUT_EXCEEDED"):
            self.assertEqual(self.read(format, content)["timeout"], "FILE_TIMEOUT_EXCEEDED", format)


class RunTests(TemporaryFolderTests):
    def run_scanner(self, body):
        scanner = self.write("scanner.py", "import os, signal, sys\nfrom pathlib import Path\n" + body)
        report = self.root / "report"
        return trial.run_once([sys.executable, str(scanner), str(report)], report, "json", None, False)

    def reporting(self, content, then=""):
        return self.run_scanner(f"Path(sys.argv[1]).write_text({content!r})\n{then}\nsys.exit(1)")

    def test_findings_are_a_valid_result(self):
        run = self.reporting(json_report())
        self.assertIsNone(run["failure"])
        self.assertEqual((run["exit"], run["findings"], run["report"]), (1, 1, len(json_report())))
        self.assertGreater(run["time"], 0)
        self.assertFalse((self.root / "report").exists())

    def test_the_process_peak_is_in_bytes(self):
        run = self.reporting(json_report(), then="b = bytearray(100 << 20); b[::4096] = bytes(len(b[::4096]))")
        self.assertGreater(run["process_peak"], 100 * MIB)
        self.assertLess(run["process_peak"], 500 * MIB)

    def test_a_scanner_error_is_a_failed_run(self):
        run = self.run_scanner("print('error: bad rule', file=sys.stderr); sys.exit(2)")
        self.assertEqual(run["failure"], "exit 2: error: bad rule")

    def test_a_kill_signal_alone_is_not_called_a_memory_kill(self):
        run = self.run_scanner("os.kill(os.getpid(), signal.SIGKILL)")
        self.assertEqual(run["failure"], "killed by signal 9, cause unknown without a cgroup")

    def test_a_scan_without_a_report_is_a_failed_run(self):
        self.assertEqual(self.run_scanner("sys.exit(1)")["failure"], "exit 1 without a report")

    def test_a_report_that_cannot_be_read_is_a_failed_run(self):
        for content in [json_report()[:20], '{"header": {}}']:
            self.assertIn("the report cannot be read", self.reporting(content)["failure"])

    def test_a_scan_that_a_timeout_cut_is_a_failed_run(self):
        run = self.reporting(json_report(degradation={"FILE_TIMEOUT_EXCEEDED": 1}))
        self.assertIn("FILE_TIMEOUT_EXCEEDED", run["failure"])

    def test_what_counts_as_a_memory_kill(self):
        def why(exit_code, **numbers):
            return trial.why_failed({"exit": exit_code, "digest": "x", "timeout": None} | numbers, True, "")

        self.assertEqual(why(-9, oom_kills=1), "killed for lack of memory, 1 memory kill(s) counted")
        self.assertEqual(why(1, oom_kills=2), "killed for lack of memory, 2 memory kill(s) counted")
        self.assertEqual(why(137, oom_kills=0), "exit 137")
        self.assertEqual(why(-9, oom_kills=0), "killed by signal 9, no memory kill counted")
        self.assertIsNone(why(3, oom_kills=0))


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

    def systemd_run_arguments(self, memory_max):
        with patch.object(trial.subprocess, "Popen") as popen:
            popen.return_value.stdout = io.BytesIO(b"0::/user.slice/run-1.scope\n")
            _, group = trial.start_in_group(["scanner"], memory_max, subprocess.DEVNULL)
        self.assertEqual(group, trial.CGROUP_ROOT / "user.slice/run-1.scope")
        return popen.call_args.args[0]

    def test_the_scope_has_the_limit_no_swap_and_outlives_a_memory_kill(self):
        arguments = self.systemd_run_arguments("512M")
        self.assertEqual(arguments[:3], ["systemd-run", "--user", "--scope"])
        for setting in ["MemorySwapMax=0", "OOMPolicy=continue", "MemoryMax=512M"]:
            self.assertEqual(arguments[arguments.index(setting) - 1], "-p")
        self.assertEqual(arguments[-1], "scanner")
        self.assertNotIn("MemoryMax", " ".join(self.systemd_run_arguments(None)))

    def test_the_first_process_names_the_group_waits_becomes_the_scanner_and_leaves_a_holder(self):
        command = [sys.executable, "-c", "import sys; print('not ours'); sys.exit(int(sys.argv[1]))", "7"]
        process = subprocess.Popen(["sh", "-c", trial.GROUP_ENTRY, "sh", *command],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
        with process:
            named = process.stdout.readline().decode()
            with self.assertRaises(subprocess.TimeoutExpired):
                process.wait(0.5)  # not before it is told to
            process.stdin.write(b"\n")
            self.assertEqual(process.wait(), 7)
            # Only a process that is still there can be written to.
            process.stdin.write(b"x")
            process.stdin.close()
            self.assertEqual(process.stdout.read(), b"")
        self.assertEqual(named, Path("/proc/self/cgroup").read_text())

    def refused(self, command, memory_max, errors):
        code = "import sys; print('Failed to connect to bus', file=sys.stderr); sys.exit(1)"
        process = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stderr=errors, bufsize=0)
        # Dead, so nobody is left to read what is written to it, but not yet collected.
        os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
        return process, None

    def test_a_group_that_is_gone_is_not_a_scan_with_findings(self):
        with patch.object(trial, "start_in_group", self.refused):
            run = trial.run_once(["unused"], self.root / "report", "json", None, True)
        self.assertEqual(run["failure"],
                         "the group was gone before its numbers could be read: Failed to connect to bus")

    def test_what_systemd_run_said_explains_a_missing_cgroup(self):
        with patch.object(trial, "start_in_group", self.refused):
            self.assertEqual(trial.why_no_cgroup(), "Failed to connect to bus")


class ClockTests(TemporaryFolderTests):
    def timed(self, seconds, observer_delay=0.0):
        """The time shown for a scanner that runs so long, started by the real first process."""
        self.write("memory.peak", "1\n")
        self.write("memory.stat", "anon 1\nfile 1\n")
        self.write("memory.events", "oom_kill 0\n")

        def start(command, memory_max, errors):
            process = subprocess.Popen(["sh", "-c", trial.GROUP_ENTRY, "sh", *command], stderr=errors,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
            process.stdout.readline()
            time.sleep(observer_delay)
            return process, self.root

        with patch.object(trial, "start_in_group", start):
            run = trial.run_once(["sleep", str(seconds)], self.root / "report", "json", None, True)
        self.assertEqual(run["exit"], 0)
        return run["time"]

    def test_the_scanner_does_not_start_before_the_clock(self):
        self.assertGreaterEqual(self.timed(0.3, observer_delay=0.6), 0.3)

    def test_the_end_of_the_scan_does_not_wait_for_a_sample(self):
        with patch.object(trial, "SAMPLE_SECONDS", 5):
            self.assertLess(self.timed(0.2), 3)


def measured(**changes):
    run = {"failure": None, "exit": 1, "findings": 2, "degradations": 0, "digest": "x", "time": 1.0,
           "group_peak": 10, "anon": 8, "file": 1, "process_peak": 9, "report": 5, "oom_kills": 0}
    return run | changes


class SettingTests(unittest.TestCase):
    def test_the_worst_peaks_and_the_median_time_are_shown(self):
        row = trial.combine([measured(time=5.0, anon=1), measured(time=1.0, group_peak=30), measured(time=2.0)])
        self.assertEqual((row["time"], row["group_peak"], row["anon"], row["failure"]), (2.0, 30, 8, None))

    def test_one_killed_run_fails_the_setting_and_leaves_no_peaks(self):
        row = trial.combine([measured(), measured(failure="killed for lack of memory")])
        self.assertEqual(row, {"failure": "killed for lack of memory (1 of 2 runs)"})

    def test_repeats_with_different_reports_fail_the_setting(self):
        row = trial.combine([measured(), measured(digest="y")])
        self.assertEqual(row["failure"], "the repeats do not agree")

    def test_settings_must_agree_on_exit_codes_counts_and_reports(self):
        self.assertEqual(trial.disagreements(["json", "json"], [measured(), measured(time=9.0)]), [])
        other = measured(exit=0, findings=1, degradations=3, digest="y")
        self.assertEqual(
            trial.disagreements(["json", "json"], [measured(), other]),
            ["the exit codes differ", "the finding counts differ", "the degradation counts differ",
             "the json reports differ"])

    def test_reports_of_different_formats_and_failed_settings_are_not_compared(self):
        rows = [measured(), measured(digest="y"), {"failure": "killed for lack of memory"}]
        self.assertEqual(trial.disagreements(["json", "sarif", "json"], rows), [])


class CommandTests(TemporaryFolderTests):
    """The whole script."""

    def scanner(self, name, report=None, code=1, body=""):
        report = json_report() if report is None else report
        path = self.write(name, f"""#!{sys.executable}
import json, os, sys, time
from pathlib import Path
if sys.argv[1] == "--version":
    print("{name} 1.0")
    sys.exit()
with open({str(self.root / "started")!r}, "a") as log:
    log.write(json.dumps(sys.argv) + "\\n")
{body}
Path(sys.argv[sys.argv.index("--output") + 1]).write_text({report!r})
sys.exit({code})
""")
        path.chmod(0o755)
        return path

    def started(self):
        return [json.loads(line) for line in (self.root / "started").read_text().splitlines()]

    def trial(self, *binaries, options=(), after=(), no_cgroup="no user bus"):
        self.write("a.py", "call()\n")
        rules = self.write("rules.yaml", "rules: []\n")
        argv = [str(self.root), "--rules", str(rules), "--work-dir", str(self.root), "--repeat", "1", *options]
        for binary in binaries:
            argv += ["--binary", str(binary)]
        output = io.StringIO()
        with patch.object(trial, "why_no_cgroup", return_value=no_cgroup), redirect_stdout(output):
            code = trial.main([*argv, "--", *after] if after else argv)
        return code, output.getvalue()

    def test_two_binaries_make_one_table_that_says_why_there_is_no_cgroup(self):
        old, new = self.scanner("old"), self.scanner("new")
        code, output = self.trial(old, new)
        self.assertEqual(code, 0, output)
        self.assertIn("NO CGROUP (no user bus)", output)
        self.assertIn("(1 source files)", output)
        self.assertIn("old 1.0", output)
        for binary in [old, new]:
            self.assertIn(f"| {binary} | default | json | exit 1 | - | - | - |", output)

    def test_several_sources_make_one_table_with_a_row_each(self):
        small, large = self.root / "small", self.root / "large"
        small.mkdir(), large.mkdir()
        for path in [small / "a.py", large / "a.py", large / "b.go"]:
            path.write_text("call()\n")
        rules = self.write("rules.yaml", "rules: []\n")
        old = self.scanner("old")
        argv = [str(small), "--rules", str(rules), "--work-dir", str(self.root), "--repeat", "1",
                "--binary", str(old), "--jobs", "1,2", str(large)]
        output = io.StringIO()
        with patch.object(trial, "why_no_cgroup", return_value="no user bus"), redirect_stdout(output):
            code = trial.main(argv)
        said = output.getvalue()
        self.assertEqual(code, 0, said)
        self.assertEqual(said.count("| sources | files | binary | jobs |"), 1, said)
        for source, files in [(small, 1), (large, 2)]:
            for jobs in ["1", "2"]:
                self.assertIn(f"| {source} | {files} | {old} | {jobs} | json | exit 1 |", said)
        # Each source is scanned by itself.
        self.assertEqual({argv[-1] for argv in self.started()}, {str(small), str(large)})

    def test_binaries_that_disagree_get_no_table(self):
        code, output = self.trial(self.scanner("old"), self.scanner("new", json_report(findings=2)))
        self.assertEqual(code, 1)
        self.assertIn("NOT COMPARABLE: the finding counts differ; the json reports differ", output)
        self.assertNotIn("| binary |", output)

    def test_a_setting_that_fails_sets_the_exit_code_and_leaves_the_others(self):
        half_with_two_jobs = f"""
if "--jobs" in sys.argv:
    Path(sys.argv[sys.argv.index("--output") + 1]).write_text({json_report()[:20]!r})
    sys.exit(1)
"""
        code, output = self.trial(self.scanner("old", body=half_with_two_jobs), options=("--jobs", "default,2"))
        self.assertEqual(code, 1)
        self.assertIn("| default | json | exit 1 |", output)
        self.assertIn("| 2 | json | the report cannot be read", output)

    def test_jobs_and_flags_after_two_dashes_reach_the_scanner(self):
        self.trial(self.scanner("old"), options=("--jobs", "default,2"), after=("--no-gitignore",))
        default, default_measured, two = self.started()
        self.assertNotIn("--jobs", default_measured)
        self.assertEqual(two[two.index("--jobs") + 1], "2")
        self.assertIn("--no-gitignore", two)

    def test_each_binary_is_started_once_more_than_it_is_measured(self):
        old, new = self.scanner("old"), self.scanner("new")
        self.trial(old, new, options=("--jobs", "1,2", "--repeat", "2"))
        started = [argv[0] for argv in self.started()]
        self.assertEqual((started.count(str(old)), started.count(str(new))), (5, 5))
        self.assertEqual(started[:2], [str(old), str(new)])  # the warm-up of both comes first

    def test_a_failed_warm_up_fails_its_binary_and_leaves_the_others(self):
        dies_once = f"""
if not Path({str(self.root / "warmed")!r}).exists():
    Path({str(self.root / "warmed")!r}).touch()
    print("died half way", file=sys.stderr)
    sys.exit(2)
"""
        good, half = self.scanner("good"), self.scanner("half", body=dies_once)
        code, output = self.trial(good, half)
        self.assertEqual(code, 1, output)
        self.assertIn(f"| {good} | default | json | exit 1 |", output)
        self.assertIn(f"| {half} | default | json | the warm-up failed: exit 2: died half way |", output)
        self.assertEqual([argv[0] for argv in self.started()].count(str(half)), 1)

    def test_no_run_at_all_is_refused(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as refused:
            self.trial(self.scanner("old"), options=("--repeat", "0"))
        self.assertEqual(refused.exception.code, 2)

    def test_a_memory_limit_without_a_cgroup_is_refused(self):
        with self.assertRaisesRegex(SystemExit, "needs a cgroup.*no user bus"):
            self.trial(self.scanner("old"), options=("--memory-max", "1G"))

    def in_a_group(self, kills):
        """A trial in a folder that stands for the cgroup; `kills` are counted under a limit."""
        limits = []
        self.write("memory.peak", f"{300 * MIB}\n")
        self.write("memory.stat", "anon 0\nfile 0\n")

        def start(command, memory_max, errors):
            limits.append(memory_max)
            self.write("memory.events", f"oom_kill {kills if memory_max else 0}\n")
            process = subprocess.Popen(command, stderr=errors, bufsize=0,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            return process, self.root

        # The anonymous memory is high only while the scanner runs.
        body = f"""
def show(anon):
    Path({str(self.root / "new.stat")!r}).write_text(f"anon {{anon}}\\nfile {MIB}\\n")
    os.replace({str(self.root / "new.stat")!r}, {str(self.root / "memory.stat")!r})
show({80 * MIB}); time.sleep(0.3); show({10 * MIB})
"""
        with patch.object(trial, "start_in_group", start):
            code, output = self.trial(self.scanner("old", json_report(degradation={"X": 4}), body=body),
                                      options=("--memory-max", "512M"), no_cgroup=None)
        self.assertEqual(limits, [None, "512M"])  # the warm-up, then the measured run
        return code, output

    def test_the_numbers_of_the_group_are_shown_in_mib(self):
        code, output = self.in_a_group(kills=0)
        self.assertEqual(code, 0, output)
        self.assertIn("| exit 1 | 300 | 80 | 1 |", output)
        self.assertIn("| 1 | 4 |", output)  # findings and degradations
        self.assertNotIn("NO CGROUP", output)

    def test_a_counted_memory_kill_fails_the_trial(self):
        code, output = self.in_a_group(kills=1)
        self.assertEqual(code, 1)
        self.assertIn("killed for lack of memory, 1 memory kill(s) counted (1 of 1 runs)", output)


if __name__ == "__main__":
    unittest.main()
