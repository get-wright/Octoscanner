//! End-to-end Python cross-file taint acceptance tests (Ticket 06 / Issue #7).

use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_octoscanner")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "octoscanner_py_xfile_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const CORE_RULES: &str = r#"
rules:
  - id: cmd-injection
    languages: [python]
    mode: taint
    message: Untrusted input reaches command execution
    severity: ERROR
    pattern-sources:
      - pattern: get_user_input(...)
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: subprocess.Popen($CMD, shell=True, ...)
          - focus-metavariable: $CMD
      - patterns:
          - pattern: os.system($CMD)
          - focus-metavariable: $CMD
    pattern-sanitizers:
      - pattern: shlex.quote(...)
        exact: true

  - id: sql-injection
    languages: [python]
    mode: taint
    message: Untrusted input reaches SQL query
    severity: ERROR
    pattern-sources:
      - pattern: get_user_input(...)
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: cursor.execute($QUERY, ...)
          - focus-metavariable: $QUERY
    pattern-sanitizers:
      - pattern: escape_sql(...)
        exact: true

  - id: path-traversal
    languages: [python]
    mode: taint
    message: Untrusted input reaches file open
    severity: ERROR
    pattern-sources:
      - pattern: get_user_input(...)
        exact: true
    pattern-sinks:
      - patterns:
          - pattern: open($PATH, ...)
          - focus-metavariable: $PATH
    pattern-sanitizers:
      - pattern: os.path.basename(...)
        exact: true
"#;

fn scan_json(rules: &Path, target: &Path, extra: &[&str]) -> (Option<i32>, Value) {
    let mut cmd = Command::new(bin());
    cmd.args(["scan", "--rules"])
        .arg(rules)
        .args(["--format", "json"])
        .args(extra)
        .arg(target);
    let out = cmd.output().unwrap();
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    (out.status.code(), val)
}

#[test]
fn three_file_aliased_chain_stitches_text_json_and_sarif_traces() {
    let dir = TempDir::new("three_file_alias");
    let rules = dir.write("rules.yaml", CORE_RULES);
    dir.write(
        "app/sink_mod.py",
        r#"
import os
def run_cmd(cmd):
    os.system(cmd)
"#,
    );
    dir.write(
        "app/service.py",
        r#"
from app.sink_mod import run_cmd as exec_shell
def relay(data):
    return exec_shell(data)
"#,
    );
    dir.write(
        "app/entry.py",
        r#"
import app.service as svc
def handle():
    user = get_user_input()
    svc.relay(user)
"#,
    );

    let (code, val) = scan_json(&rules, &dir.0, &[]);
    assert_eq!(code, Some(1));
    let findings = val["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["rule"], "cmd-injection");
    assert_eq!(findings[0]["file"], "app/sink_mod.py");

    let trace_files: BTreeSet<&str> = findings[0]["trace"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["file"].as_str().unwrap())
        .collect();
    assert_eq!(
        trace_files,
        BTreeSet::from(["app/entry.py", "app/service.py", "app/sink_mod.py"])
    );

    // Collapsed text output renders cross-file filenames cleanly without raw byte offsets.
    let txt_out = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .arg(&dir.0)
        .output()
        .unwrap();
    assert_eq!(txt_out.status.code(), Some(1));
    let text = String::from_utf8(txt_out.stdout).unwrap();
    assert!(text.contains("app/entry.py:"));
    assert!(text.contains("app/service.py:"));
    assert!(text.contains("app/sink_mod.py:"));
    assert!(!text.contains("bytes ["));

    // SARIF codeFlows carry all 3 file hops.
    let sarif_out = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(&rules)
        .args(["--format", "sarif"])
        .arg(&dir.0)
        .output()
        .unwrap();
    assert_eq!(sarif_out.status.code(), Some(1));
    let sarif: Value = serde_json::from_slice(&sarif_out.stdout).unwrap();
    let locs = sarif["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    let uris: BTreeSet<&str> = locs
        .iter()
        .map(|l| {
            l["location"]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert_eq!(
        uris,
        BTreeSet::from(["app/entry.py", "app/service.py", "app/sink_mod.py"])
    );
}

#[test]
fn init_reexports_static_all_wildcard_and_explicit_python_root() {
    let dir = TempDir::new("init_all_root");
    let rules = dir.write("rules.yaml", CORE_RULES);
    let proj = dir.0.join("proj");
    fs::create_dir_all(&proj).unwrap();

    dir.write(
        "proj/custom_src/pkg/impl.py",
        r#"
import os
__all__ = ["exported_exec"]

def exported_exec(cmd):
    os.system(cmd)

def hidden_exec(cmd):
    os.system(cmd)
"#,
    );
    dir.write(
        "proj/custom_src/pkg/__init__.py",
        r#"
from .impl import *
"#,
    );
    dir.write(
        "proj/custom_src/main.py",
        r#"
from pkg import *
def run_all():
    x = get_user_input()
    exported_exec(x)   # finding: exported in __all__
    hidden_exec(x)     # NOT resolved via `from pkg import *`
"#,
    );

    let (code, val) = scan_json(&rules, &proj, &["--python-root", "custom_src"]);
    assert_eq!(code, Some(1));
    let findings = val["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["file"], "custom_src/pkg/impl.py");
    assert_eq!(findings[0]["start_line"], 6);
}

#[test]
fn static_c3_mro_dispatches_across_files_and_constructor_fields() {
    let dir = TempDir::new("c3_mro");
    let rules = dir.write("rules.yaml", CORE_RULES);
    dir.write(
        "base.py",
        r#"
class Base:
    def exec_cmd(self, cmd):
        return "safe"
"#,
    );
    dir.write(
        "mixins.py",
        r#"
import os
from base import Base

class UnsafeMixin(Base):
    def exec_cmd(self, cmd):
        os.system(cmd)

class SafeMixin(Base):
    pass
"#,
    );
    dir.write(
        "main.py",
        r#"
from mixins import UnsafeMixin, SafeMixin

class Child(UnsafeMixin, SafeMixin):
    pass

class SafeChild(SafeMixin, UnsafeMixin):
    # C3 MRO is [SafeChild, SafeMixin, UnsafeMixin, Base] -> UnsafeMixin.exec_cmd wins!
    pass

class Holder:
    def __init__(self, data):
        self.data = data
    def get(self):
        return self.data

def run():
    u = get_user_input()
    c = Child()
    c.exec_cmd(u)
    h = Holder(u)
    c2 = SafeChild()
    c2.exec_cmd(h.get())
"#,
    );

    let (code, val) = scan_json(&rules, &dir.0, &[]);
    assert_eq!(code, Some(1));
    let findings = val["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["file"], "mixins.py");
    assert_eq!(findings[0]["rule"], "cmd-injection");
    // Both `c.exec_cmd(u)` and `c2.exec_cmd(h.get())` reach the same sink from the same source `u`.
    assert!(
        findings[0]["trace"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["file"] == "main.py")
    );
}

#[test]
fn direct_and_mutual_recursion_converge_and_bound_exhaustion_degrades() {
    let dir = TempDir::new("recursion");
    let rules = dir.write("rules.yaml", CORE_RULES);
    dir.write(
        "mod_a.py",
        r#"
from mod_b import pong
def ping(x, n):
    if n == 0:
        return x
    return pong(x, n - 1)
"#,
    );
    dir.write(
        "mod_b.py",
        r#"
import os
from mod_a import ping
def pong(x, n):
    if n == 0:
        os.system(x)
        return
    return ping(x, n - 1)

def direct_rec(x, n):
    if n == 0:
        return x
    return direct_rec(x, n - 1)

def entry(n):
    u = get_user_input()
    d = direct_rec(u, n)
    ping(d, n)
"#,
    );

    let (code, val) = scan_json(&rules, &dir.0, &[]);
    assert_eq!(code, Some(1));
    assert_eq!(val["completeness"]["has_degradation"], false);
    assert_eq!(val["findings"].as_array().unwrap().len(), 1);
    assert_eq!(val["findings"][0]["file"], "mod_b.py");

    // Forced `--max-scc-rounds 1` emits SCC_FIXPOINT_BUDGET_EXCEEDED.
    let (code_b, val_b) = scan_json(&rules, &dir.0, &["--max-scc-rounds", "1"]);
    assert!(code_b == Some(1) || code_b == Some(3));
    assert_eq!(val_b["completeness"]["has_degradation"], true);
    assert!(
        val_b["completeness"]["summary"]["degradation"]["SCC_FIXPOINT_BUDGET_EXCEEDED"]
            .as_u64()
            .unwrap()
            >= 1
    );
}

#[test]
fn negative_context_field_sanitizer_and_no_method_spraying() {
    let dir = TempDir::new("negatives");
    let rules = dir.write("rules.yaml", CORE_RULES);
    dir.write(
        "helpers.py",
        r#"
import shlex
def identity(x):
    return x
def get_safe(req):
    return req.safe
def clean_cmd(x):
    return shlex.quote(x)
"#,
    );
    dir.write(
        "other.py",
        r#"
import os
class Evil:
    def process(self, cmd):
        os.system(cmd)
"#,
    );
    dir.write(
        "views.py",
        r#"
import os
from helpers import identity, get_safe, clean_cmd

def caller(req, unknown_obj):
    u = get_user_input()
    _ = identity(u)                 # tainted call must NOT poison clean call below
    clean = identity("safe")
    os.system(clean)                # NEGATIVE: context sensitivity

    req.body = u
    req.safe = "constant"
    os.system(get_safe(req))        # NEGATIVE: field sensitivity across files

    sanitized = clean_cmd(u)
    os.system(sanitized)            # NEGATIVE: cross-file sanitizer

    unknown_obj.process(u)          # NEGATIVE: NO repo-wide name-only method spraying!
"#,
    );

    let (code, val) = scan_json(&rules, &dir.0, &[]);
    assert_eq!(code, Some(0));
    assert!(val["findings"].as_array().unwrap().is_empty());
    assert_eq!(val["completeness"]["has_degradation"], false);
    assert!(
        val["completeness"]["summary"]["precision_gap"]["DYNAMIC_DISPATCH_OR_REFLECTION"]
            .as_u64()
            .unwrap()
            >= 1
    );
}

#[test]
fn paired_vulnerable_and_safe_cmd_sql_and_path_traversal_cross_file() {
    let dir = TempDir::new("paired_vulns");
    let rules = dir.write("rules.yaml", CORE_RULES);
    dir.write(
        "sources.py",
        r#"
def read_param():
    return get_user_input()
"#,
    );
    dir.write(
        "sinks.py",
        r#"
import subprocess
import shlex

def run_cmd_vuln(cmd):
    subprocess.Popen(cmd, shell=True)

def run_cmd_safe(cmd):
    subprocess.Popen(shlex.quote(cmd), shell=True)

def run_sql_vuln(cursor, q):
    cursor.execute(q)

def run_sql_safe(cursor, val):
    cursor.execute("SELECT * FROM users WHERE name = %s", (val,))

def read_file_vuln(p):
    return open(p)

def read_file_safe(p):
    import os
    return open(os.path.basename(p))
"#,
    );
    dir.write(
        "routes.py",
        r#"
from sources import read_param
from sinks import (
    run_cmd_vuln, run_cmd_safe,
    run_sql_vuln, run_sql_safe,
    read_file_vuln, read_file_safe,
)

def dispatch(cursor):
    u = read_param()
    run_cmd_vuln(u)
    run_cmd_safe(u)
    run_sql_vuln(cursor, "SELECT * FROM users WHERE name = '" + u + "'")
    run_sql_safe(cursor, u)
    read_file_vuln("/data/" + u)
    read_file_safe(u)
"#,
    );

    let (code, val) = scan_json(&rules, &dir.0, &[]);
    assert_eq!(code, Some(1));
    let findings = val["findings"].as_array().unwrap();
    let hit_rules: Vec<&str> = findings
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    assert_eq!(
        hit_rules,
        vec!["cmd-injection", "sql-injection", "path-traversal"]
    );
    assert!(findings.iter().all(|f| f["file"] == "sinks.py"));
}

#[test]
fn precision_tier_gaps_for_decorators_getattr_importlib_and_strict_complete() {
    let dir = TempDir::new("precision_gaps");
    let rules = dir.write("rules.yaml", CORE_RULES);
    dir.write(
        "decorated.py",
        r#"
import os
import importlib
from importlib import import_module as dyn_load

def wrap(fn):
    return fn

@wrap
def view():
    u = get_user_input()
    os.system(u)

def dyn_helpers(obj):
    getattr(obj, "do")(1)
    importlib.import_module("plugin")
    dyn_load("other")
"#,
    );

    let (code, val) = scan_json(&rules, &dir.0, &[]);
    // Finding inside decorated function body IS detected conservatively!
    assert_eq!(code, Some(1));
    assert_eq!(val["findings"].as_array().unwrap().len(), 1);
    assert_eq!(val["completeness"]["has_degradation"], false);
    assert!(
        val["completeness"]["summary"]["precision_gap"]["DECORATOR_INDIRECTION"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(
        val["completeness"]["summary"]["precision_gap"]["DYNAMIC_DISPATCH_OR_REFLECTION"]
            .as_u64()
            .unwrap()
            >= 3
    );

    // File with ONLY decorator + zero findings: exit 0 by default, exit 3 with --strict-complete.
    let dir_clean = TempDir::new("decorator_only");
    dir_clean.write(
        "dec.py",
        r#"
@wrap
def safe():
    return 1
"#,
    );
    let (c_default, _) = scan_json(&rules, &dir_clean.0, &[]);
    assert_eq!(c_default, Some(0));
    let (c_strict, _) = scan_json(&rules, &dir_clean.0, &["--strict-complete"]);
    assert_eq!(c_strict, Some(3));
}

#[test]
fn cross_file_json_and_sarif_are_deterministic_across_worker_counts() {
    let dir = TempDir::new("det");
    let rules = dir.write("rules.yaml", CORE_RULES);
    dir.write("a.py", "def src(): return get_user_input()\n");
    dir.write(
        "b.py",
        "from a import src\nfrom c import go\ndef mid(): go(src())\n",
    );
    dir.write("c.py", "import os\ndef go(x): os.system(x)\n");

    for fmt in ["json", "sarif"] {
        let j1 = Command::new(bin())
            .args(["scan", "--rules"])
            .arg(&rules)
            .args(["--format", fmt, "--jobs", "1"])
            .arg(&dir.0)
            .output()
            .unwrap();
        let j4 = Command::new(bin())
            .args(["scan", "--rules"])
            .arg(&rules)
            .args(["--format", fmt, "--jobs", "4"])
            .arg(&dir.0)
            .output()
            .unwrap();
        assert_eq!(j1.status.code(), Some(1));
        assert_eq!(j4.status.code(), Some(1));
        assert_eq!(j1.stdout, j4.stdout);
    }
}

#[test]
fn keyword_arguments_and_pass_through_field_sensitivity_cross_file() {
    let dir = TempDir::new("kwargs_fields");
    let rules = dir.write("rules.yaml", CORE_RULES);
    dir.write(
        "helpers.py",
        r#"
import os
def passthrough(obj):
    return obj

def run_cmd(other, cmd):
    os.system(cmd)
"#,
    );
    dir.write(
        "caller.py",
        r#"
import os
from helpers import passthrough, run_cmd

def handle(req):
    u = get_user_input()
    req.body = u
    req.safe = "clean"
    out = passthrough(req)
    os.system(out.safe)              # NEGATIVE: field sensitivity preserved across pass-through
    run_cmd(cmd="safe", other=u)     # NEGATIVE: tainted arg bound to unused kwarg `other`
    run_cmd(other="ok", cmd=out.body) # POSITIVE: tainted field bound to kwarg `cmd`
"#,
    );

    let (code, val) = scan_json(&rules, &dir.0, &[]);
    assert_eq!(code, Some(1));
    let findings = val["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["file"], "helpers.py");
    assert_eq!(findings[0]["rule"], "cmd-injection");
}

/// What is assigned to `Class.name` elsewhere is not followed. A lambda and `classmethod(f)` of the
/// body are, and a call through the class may still run something else: it keeps its note, and what
/// it is given.
#[test]
fn a_call_through_the_class_of_a_value_may_run_something_else() {
    let dir = TempDir::new("class_value");
    let rules = dir.write("rules.yaml", CORE_RULES);
    dir.write(
        "a.py",
        r#"
def k(cls, v):
    return "k"

class A:
    show = lambda v: "k"
    step = classmethod(k)

def same(v):
    return v

def main():
    A.show = A.step = same
    os.system(A.show(get_user_input()))
    os.system(A.step(get_user_input()))
    x = A.show(get_user_input())
"#,
    );

    let (_, val) = scan_json(&rules, &dir.0, &["--report-lost-taint"]);
    assert_eq!(val["findings"].as_array().unwrap().len(), 2);
    assert_eq!(
        val["completeness"]["summary"]["precision_gap"]["DYNAMIC_DISPATCH_OR_REFLECTION"],
        1
    );
}

/// Over the limit on targets the method of the class itself is still followed, and the report
/// says that others are not.
#[test]
fn more_overrides_than_the_limit_keep_the_method_of_the_class() {
    let dir = TempDir::new("many_overrides");
    let rules = dir.write("rules.yaml", CORE_RULES);
    // The file of the base class sorts after all the others.
    dir.write(
        "src/z.py",
        "class Base:\n    def handle(self, v):\n        os.system(v)\n    def show(self):\n        self.handle(get_user_input())\n",
    );
    let subclasses: String = (0..40)
        .map(|n| format!("class A{n}(Base):\n    def handle(self, v):\n        pass\n"))
        .collect();
    dir.write("src/a.py", &format!("from z import Base\n{subclasses}"));
    let (_, report) = scan_json(&rules, &dir.0.join("src"), &[]);
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    let diagnostics = report["completeness"]["diagnostics"].to_string();
    assert!(
        diagnostics.contains("POLYMORPHIC_TARGET_BUDGET_EXCEEDED"),
        "{diagnostics}"
    );
}
