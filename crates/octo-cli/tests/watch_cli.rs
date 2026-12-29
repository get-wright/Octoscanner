//! End-to-end integration tests for `octoscanner watch` and the OSI-permissive file watchers
//! (Ticket 08 / Issue #9).

mod memory_workspace;

use memory_workspace::InMemoryWatchAdapter;
use octo_cli::engine::{CacheConfig, EngineConfig, WatchEvent, WorkspaceEngine};
use octo_cli::watcher::{OsWatchAdapter, PollingWatcher, RawFileWatcher, RawWatchEvent};
use octo_match::RuleSource;
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_octoscanner")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "octoscanner_watch_test_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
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

fn spawn_line_reader<R: Read + Send + 'static>(stream: R) -> Receiver<String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let reader = BufReader::new(stream);
        for line in reader.lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

fn recv_line_timeout(rx: &Receiver<String>, timeout: Duration, label: &str) -> String {
    rx.recv_timeout(timeout)
        .unwrap_or_else(|e| panic!("timed out waiting for {label}: {e}"))
}

fn recv_json_matching(
    rx: &Receiver<String>,
    timeout: Duration,
    label: &str,
    mut pred: impl FnMut(&Value) -> bool,
) -> (String, Value) {
    let deadline = Instant::now() + timeout;
    let mut seen = Vec::new();
    loop {
        let now = Instant::now();
        if now >= deadline {
            panic!(
                "timed out waiting for JSON matching `{label}`. Seen lines:\n{}",
                seen.join("\n")
            );
        }
        let rem = deadline - now;
        match rx.recv_timeout(rem) {
            Ok(line) => {
                let parsed: Value = serde_json::from_str(&line).unwrap_or_else(|e| {
                    panic!("invalid NDJSON line: {e}\nline={line:?}");
                });
                if pred(&parsed) {
                    return (line, parsed);
                }
                seen.push(line);
            }
            Err(_) => {
                panic!(
                    "channel closed/timed out waiting for JSON matching `{label}`. Seen lines:\n{}",
                    seen.join("\n")
                );
            }
        }
    }
}

fn recv_text_block(
    rx: &Receiver<String>,
    timeout: Duration,
    label: &str,
    mut pred: impl FnMut(&str) -> bool,
) -> String {
    let deadline = Instant::now() + timeout;
    let mut all = String::new();
    let mut current = String::new();
    let mut in_block = false;
    loop {
        let now = Instant::now();
        if now >= deadline {
            panic!("timed out waiting for text block `{label}`. Output so far:\n{all}");
        }
        match rx.recv_timeout(deadline - now) {
            Ok(line) => {
                all.push_str(&line);
                all.push('\n');
                if line.starts_with("=== octoscanner watch cycle ") {
                    in_block = true;
                    current.clear();
                }
                if in_block {
                    current.push_str(&line);
                    current.push('\n');
                    if line.starts_with("=== end cycle ") {
                        in_block = false;
                        if pred(&current) {
                            return current;
                        }
                    }
                }
            }
            Err(_) => {
                panic!("channel closed/timed out waiting for text block `{label}`. Output:\n{all}");
            }
        }
    }
}

fn wait_for_stderr_contains(rx: &Receiver<String>, needle: &str, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    let mut collected = String::new();
    loop {
        let now = Instant::now();
        if now >= deadline {
            panic!("timed out waiting for stderr containing {needle:?}. Saw:\n{collected}");
        }
        match rx.recv_timeout(deadline - now) {
            Ok(line) => {
                collected.push_str(&line);
                collected.push('\n');
                if line.contains(needle) {
                    return collected;
                }
            }
            Err(_) => {
                panic!("stderr closed before seeing {needle:?}. Saw:\n{collected}");
            }
        }
    }
}

fn send_sigterm_and_wait(child: &mut Child) -> std::process::ExitStatus {
    let pid = child.id().to_string();
    let status = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("kill -TERM");
    assert!(status.success(), "kill -TERM failed");

    let start = Instant::now();
    loop {
        if let Some(exit) = child.try_wait().expect("try_wait") {
            return exit;
        }
        if start.elapsed() > Duration::from_secs(10) {
            let _ = child.kill();
            panic!("octoscanner watch did not exit promptly after SIGTERM");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

const EVAL_RULE: &str = r#"rules:
  - id: py-eval
    languages: [python]
    severity: ERROR
    message: avoid eval
    pattern: eval($X)
"#;

const EXEC_RULE: &str = r#"rules:
  - id: py-exec
    languages: [python]
    severity: ERROR
    message: avoid exec
    pattern: exec($X)
"#;

#[test]
fn watch_fails_closed_exit_2_on_invalid_initial_rules_and_flags() {
    let dir = TempDir::new("fail_closed");
    let src = dir.write("src/app.py", "eval(x)\n");
    let bad_rules = dir.write("bad.yaml", "rules: [not a valid rule\n");

    // Invalid initial rules -> exit 2 before watching.
    let out = Command::new(bin())
        .args(["watch", "--rules"])
        .arg(&bad_rules)
        .arg(src.parent().unwrap())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());

    // Invalid CLI flag (`--jobs 0`) -> exit 2.
    let good_rules = dir.write("good.yaml", EVAL_RULE);
    let out2 = Command::new(bin())
        .args(["watch", "--rules"])
        .arg(&good_rules)
        .args(["--jobs", "0"])
        .arg(src.parent().unwrap())
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(2));
    assert!(out2.stdout.is_empty());
}

#[test]
fn watch_text_initial_edit_rename_and_sigterm() {
    let dir = TempDir::new("text_rename");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let app = dir.write("src/app.py", "safe()\n");

    let mut child = Command::new(bin())
        .args(["watch", "--rules"])
        .arg(&rules)
        .args(["--format", "text", "--debounce-ms", "60"])
        .arg(&src_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout_rx = spawn_line_reader(child.stdout.take().unwrap());
    let stderr_rx = spawn_line_reader(child.stderr.take().unwrap());

    // Cycle 0: clean initial scan with delimited header/footer.
    let block0 = recv_text_block(&stdout_rx, Duration::from_secs(5), "cycle 0", |b| {
        b.contains("cycle 0") && b.contains("changed: initial scan") && b.contains("findings: 0")
    });
    assert!(block0.contains("degradation: 0"));
    let _ = wait_for_stderr_contains(&stderr_rx, "watching ", Duration::from_secs(5));

    // Edit file to introduce finding.
    fs::write(&app, "x = 1\neval(x)\n").unwrap();
    let block1 = recv_text_block(
        &stdout_rx,
        Duration::from_secs(5),
        "finding after edit",
        |b| b.contains("app.py:2:1") && b.contains("py-eval") && b.contains("findings: 1"),
    );
    assert!(block1.contains("changed: app.py"));

    // Atomic rename updates reported file path cleanly.
    let renamed = src_dir.join("renamed.py");
    fs::rename(&app, &renamed).unwrap();
    let block2 = recv_text_block(
        &stdout_rx,
        Duration::from_secs(5),
        "finding after rename",
        |b| b.contains("renamed.py:2:1") && !b.contains("app.py:2:1") && b.contains("findings: 1"),
    );
    assert!(block2.contains("findings: 1"));

    let exit = send_sigterm_and_wait(&mut child);
    assert_eq!(exit.code(), Some(130));
}

#[test]
fn watch_json_ndjson_edit_rule_reload_and_broken_rule_recovery() {
    let dir = TempDir::new("json_rules");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    dir.write("src/app.py", "eval(a)\nexec(b)\n");

    let mut child = Command::new(bin())
        .args(["watch", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--debounce-ms", "60"])
        .arg(&src_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout_rx = spawn_line_reader(child.stdout.take().unwrap());
    let stderr_rx = spawn_line_reader(child.stderr.take().unwrap());

    // Initial NDJSON line: single-line JSON with `py-eval`.
    let line0 = recv_line_timeout(&stdout_rx, Duration::from_secs(5), "initial NDJSON");
    let json0: Value = serde_json::from_str(&line0).expect("valid single-line JSON");
    assert_eq!(json0["schema_version"], "1.0");
    assert_eq!(json0["findings"].as_array().unwrap().len(), 1);
    assert_eq!(json0["findings"][0]["rule"], "py-eval");
    assert_eq!(json0["findings"][0]["start_byte"], 0);
    assert_eq!(json0["findings"][0]["end_byte"], 7);

    let _ = wait_for_stderr_contains(&stderr_rx, "watching ", Duration::from_secs(5));

    // Mid-watch valid rule reload: switch to `py-exec`.
    fs::write(&rules, EXEC_RULE).unwrap();
    let (_, json1) =
        recv_json_matching(&stdout_rx, Duration::from_secs(5), "py-exec reload", |v| {
            v["findings"]
                .as_array()
                .is_some_and(|a| a.len() == 1 && a[0]["rule"] == "py-exec")
        });
    assert_eq!(json1["findings"][0]["start_line"], 2);

    // Mid-watch broken rule edit: must log error strictly on stderr without exiting!
    fs::write(
        &rules,
        "rules: [\n  - id: broken\n    pattern-invalid: foo\n",
    )
    .unwrap();
    let _ = wait_for_stderr_contains(&stderr_rx, "error", Duration::from_secs(5));
    assert!(
        child.try_wait().unwrap().is_none(),
        "watcher must stay alive after broken mid-watch rule edit"
    );

    // Recovery on next valid save: restore `py-eval` via atomic temp-file rename.
    let tmp_rules = dir.path().join("rules.yaml.tmp");
    fs::write(&tmp_rules, EVAL_RULE).unwrap();
    fs::rename(&tmp_rules, &rules).unwrap();
    let _ = recv_json_matching(
        &stdout_rx,
        Duration::from_secs(5),
        "py-eval recovery",
        |v| {
            v["findings"]
                .as_array()
                .is_some_and(|a| a.len() == 1 && a[0]["rule"] == "py-eval")
        },
    );

    // SIGTERM cleanly stops the watcher; verify zero truncated JSON lines on stdout.
    let exit = send_sigterm_and_wait(&mut child);
    assert_eq!(exit.code(), Some(130));
    while let Ok(extra) = stdout_rx.try_recv() {
        let _: Value = serde_json::from_str(&extra)
            .unwrap_or_else(|e| panic!("truncated NDJSON line on SIGTERM: {e}: {extra:?}"));
    }
}

#[test]
fn watch_sarif_ndjson_and_atomic_output_overwrite() {
    // Part A: SARIF NDJSON on stdout.
    let dir = TempDir::new("sarif_ndjson");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let app = dir.write("src/app.py", "clean()\n");

    let mut child = Command::new(bin())
        .args(["watch", "--rules"])
        .arg(&rules)
        .args(["--format", "sarif", "--debounce-ms", "60"])
        .arg(&src_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout_rx = spawn_line_reader(child.stdout.take().unwrap());
    let stderr_rx = spawn_line_reader(child.stderr.take().unwrap());

    let line0 = recv_line_timeout(&stdout_rx, Duration::from_secs(5), "initial SARIF NDJSON");
    let sarif0: Value = serde_json::from_str(&line0).expect("valid single-line SARIF");
    assert_eq!(sarif0["version"], "2.1.0");
    assert_eq!(sarif0["runs"][0]["results"].as_array().unwrap().len(), 0);
    let _ = wait_for_stderr_contains(&stderr_rx, "watching ", Duration::from_secs(5));

    fs::write(&app, "eval(user_input)\n").unwrap();
    let (_, sarif1) =
        recv_json_matching(&stdout_rx, Duration::from_secs(5), "SARIF finding", |v| {
            v["runs"][0]["results"]
                .as_array()
                .is_some_and(|r| r.len() == 1 && r[0]["ruleId"] == "py-eval")
        });
    assert_eq!(sarif1["version"], "2.1.0");
    assert_eq!(
        sarif1["runs"][0]["invocations"][0]["executionSuccessful"],
        true
    );

    let exit = send_sigterm_and_wait(&mut child);
    assert_eq!(exit.code(), Some(130));

    // Part B: `--output <path>` inside the watched directory atomically overwrites with zero loop.
    let out_file = src_dir.join("report.json");
    let mut child2 = Command::new(bin())
        .args(["watch", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--debounce-ms", "60", "--output"])
        .arg(&out_file)
        .arg(&src_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(text) = fs::read_to_string(&out_file)
            && let Ok(v) = serde_json::from_str::<Value>(&text)
            && v["findings"].as_array().is_some_and(|a| a.len() == 1)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for initial --output file"
        );
        thread::sleep(Duration::from_millis(25));
    }

    // Mutate source -> `--output` must atomically update to 2 findings.
    fs::write(&app, "eval(a)\neval(b)\n").unwrap();
    let deadline2 = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(text) = fs::read_to_string(&out_file)
            && let Ok(v) = serde_json::from_str::<Value>(&text)
            && v["findings"].as_array().is_some_and(|a| a.len() == 2)
        {
            break;
        }
        assert!(
            Instant::now() < deadline2,
            "timed out waiting for updated --output file"
        );
        thread::sleep(Duration::from_millis(25));
    }

    let exit2 = send_sigterm_and_wait(&mut child2);
    assert_eq!(exit2.code(), Some(130));
    let final_json: Value = serde_json::from_str(&fs::read_to_string(&out_file).unwrap()).unwrap();
    assert_eq!(final_json["findings"].as_array().unwrap().len(), 2);
}

#[test]
fn watch_polling_fallback_detects_edit_and_rename() {
    let dir = TempDir::new("poll_cli");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let app = dir.write("src/app.py", "clean()\n");

    let mut child = Command::new(bin())
        .env("OCTOSCANNER_WATCH_POLL", "1")
        .args(["watch", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--debounce-ms", "50"])
        .arg(&src_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout_rx = spawn_line_reader(child.stdout.take().unwrap());
    let stderr_rx = spawn_line_reader(child.stderr.take().unwrap());

    let line0 = recv_line_timeout(&stdout_rx, Duration::from_secs(5), "poll initial");
    let j0: Value = serde_json::from_str(&line0).unwrap();
    assert_eq!(j0["findings"].as_array().unwrap().len(), 0);
    let _ = wait_for_stderr_contains(&stderr_rx, "backend: poll", Duration::from_secs(5));

    // Modify file -> detected by polling backend.
    fs::write(&app, "eval(x)\n").unwrap();
    let _ = recv_json_matching(&stdout_rx, Duration::from_secs(5), "poll edit", |v| {
        v["findings"]
            .as_array()
            .is_some_and(|a| a.len() == 1 && a[0]["file"] == "app.py")
    });

    // Rename file -> detected by polling backend as Delete + Create in same cycle.
    fs::rename(&app, src_dir.join("moved.py")).unwrap();
    let _ = recv_json_matching(&stdout_rx, Duration::from_secs(5), "poll rename", |v| {
        v["findings"]
            .as_array()
            .is_some_and(|a| a.len() == 1 && a[0]["file"] == "moved.py")
    });

    let exit = send_sigterm_and_wait(&mut child);
    assert_eq!(exit.code(), Some(130));
}

#[test]
fn watch_gitignore_and_metadata_error_recovery() {
    let dir = TempDir::new("meta_gitignore");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    dir.write("src/app.py", "eval(a)\n");
    dir.write("src/skip.py", "eval(b)\n");
    let cc = dir.write("src/compile_commands.json", "[]\n");

    let mut child = Command::new(bin())
        .args(["watch", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--debounce-ms", "60"])
        .arg(&src_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout_rx = spawn_line_reader(child.stdout.take().unwrap());
    let stderr_rx = spawn_line_reader(child.stderr.take().unwrap());

    let line0 = recv_line_timeout(&stdout_rx, Duration::from_secs(5), "initial");
    let j0: Value = serde_json::from_str(&line0).unwrap();
    assert_eq!(j0["findings"].as_array().unwrap().len(), 2);
    let _ = wait_for_stderr_contains(&stderr_rx, "watching ", Duration::from_secs(5));

    // Adding `.gitignore` removes ignored file from findings dynamically.
    dir.write("src/.gitignore", "skip.py\n");
    let _ = recv_json_matching(&stdout_rx, Duration::from_secs(5), "gitignore drop", |v| {
        v["findings"]
            .as_array()
            .is_some_and(|a| a.len() == 1 && a[0]["file"] == "app.py")
    });

    // Corrupt `compile_commands.json` logs error strictly on stderr without crashing watcher.
    fs::write(&cc, "{not valid json").unwrap();
    let _ = wait_for_stderr_contains(&stderr_rx, "error:", Duration::from_secs(5));
    assert!(
        child.try_wait().unwrap().is_none(),
        "watcher must stay alive on corrupt compile_commands.json"
    );

    // Fix `compile_commands.json` -> recovers cleanly on next save.
    fs::write(&cc, "[]\n").unwrap();
    let _ = recv_json_matching(
        &stdout_rx,
        Duration::from_secs(5),
        "metadata recovery",
        |v| v["findings"].as_array().is_some_and(|a| a.len() == 1),
    );

    let exit = send_sigterm_and_wait(&mut child);
    assert_eq!(exit.code(), Some(130));
}

#[test]
fn polling_watcher_detects_same_size_content_change_and_overflow_rescans() {
    let dir = TempDir::new("unit_poll");
    let a = dir.write("a.py", "foo()\n");
    let mut poller = PollingWatcher::new(&[dir.path().to_path_buf()], Duration::from_millis(20));
    let cancel = AtomicBool::new(false);

    // Same byte length (`foo()` -> `bar()`): content hash catches change reliably.
    fs::write(&a, "bar()\n").unwrap();
    let evs = poller.wait_for_events(Duration::from_millis(500), &cancel);
    assert!(
        evs.iter()
            .any(|e| matches!(e, RawWatchEvent::Modified(p) if p.ends_with("a.py"))),
        "expected Modified event for same-size edit, got {evs:?}"
    );

    // Newly created file and deletion.
    let b = dir.write("b.py", "eval(x)\n");
    let evs2 = poller.poll_now();
    assert!(
        evs2.iter()
            .any(|e| matches!(e, RawWatchEvent::Created(p) if p.ends_with("b.py"))),
        "expected Created event, got {evs2:?}"
    );
    fs::remove_file(&b).unwrap();
    let evs3 = poller.poll_now();
    assert!(
        evs3.iter()
            .any(|e| matches!(e, RawWatchEvent::Deleted(p) if p.ends_with("b.py"))),
        "expected Deleted event, got {evs3:?}"
    );

    // `WatchEvent::Overflow` forces full reconciliation in `WorkspaceEngine`.
    let mut mem = InMemoryWatchAdapter::from_files([("a.py", "safe()\n")]);
    let mut engine = WorkspaceEngine::initialize(
        EngineConfig {
            cache: CacheConfig::default(),
            ..EngineConfig::default()
        },
        &[RuleSource {
            file: "rules.yaml",
            content: EVAL_RULE,
        }],
        &mem,
    )
    .unwrap();
    assert_eq!(engine.last_result().report.findings.len(), 0);

    // Mutate underlying store silently, then deliver only `WatchEvent::Overflow`.
    mem.write("a.py", "eval(1)\n");
    mem.write("c.py", "eval(2)\n");
    let _ = mem.drain_events();
    let res = engine.apply_events(&[WatchEvent::Overflow], &mem);
    assert_eq!(res.report.findings.len(), 2);
}

#[test]
fn watch_respects_preexisting_gitignore_on_midwatch_create_edit_and_rename() {
    let dir = TempDir::new("preexisting_gitignore");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    dir.write("src/.gitignore", "ignored.py\nignored_dir/\n");
    let app = dir.write("src/app.py", "eval(a)\n");

    let mut child = Command::new(bin())
        .args(["watch", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--debounce-ms", "50"])
        .arg(&src_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout_rx = spawn_line_reader(child.stdout.take().unwrap());
    let stderr_rx = spawn_line_reader(child.stderr.take().unwrap());

    let line0 = recv_line_timeout(&stdout_rx, Duration::from_secs(5), "initial");
    let j0: Value = serde_json::from_str(&line0).unwrap();
    assert_eq!(j0["findings"].as_array().unwrap().len(), 1);
    assert_eq!(j0["findings"][0]["file"], "app.py");
    let _ = wait_for_stderr_contains(&stderr_rx, "watching ", Duration::from_secs(5));

    // Create and modify ignored files mid-watch, plus a file under an ignored dir.
    let ignored = dir.write("src/ignored.py", "eval(b)\n");
    fs::write(&ignored, "eval(b)\neval(c)\n").unwrap();
    dir.write("src/ignored_dir/secret.py", "eval(secret)\n");

    // Create a non-ignored file, then rename it onto `ignored.py` after settling.
    let other = dir.write("src/other.py", "eval(o)\n");
    let _ = recv_json_matching(&stdout_rx, Duration::from_secs(5), "other.py added", |v| {
        v["findings"]
            .as_array()
            .is_some_and(|a| a.len() == 2 && a.iter().all(|f| f["file"] != "ignored.py"))
    });
    fs::rename(&other, &ignored).unwrap();
    let _ = recv_json_matching(
        &stdout_rx,
        Duration::from_secs(5),
        "other.py renamed to ignored.py",
        |v| {
            v["findings"]
                .as_array()
                .is_some_and(|a| a.len() == 1 && a[0]["file"] == "app.py")
        },
    );

    // Trigger a visible cycle via `app.py` and confirm ZERO ignored-file findings leaked.
    fs::write(&app, "eval(a)\neval(d)\n").unwrap();
    let (_, j_final) = recv_json_matching(&stdout_rx, Duration::from_secs(5), "app.py edit", |v| {
        v["findings"]
            .as_array()
            .is_some_and(|a| a.len() == 2 && a.iter().all(|f| f["file"] == "app.py"))
    });
    assert!(
        j_final["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["file"] == "app.py")
    );

    let exit = send_sigterm_and_wait(&mut child);
    assert_eq!(exit.code(), Some(130));
}

#[test]
fn watch_go_work_compile_flags_recovery_and_metadata_rename_away() {
    let dir = TempDir::new("meta_validation");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    dir.write("src/app.py", "eval(a)\n");
    let go_work = dir.write("src/go.work", "go 1.22\n");
    let compile_flags = dir.write("src/compile_flags.txt", "-DFOO=1\n");
    let cc = dir.write("src/compile_commands.json", "[]\n");

    let mut child = Command::new(bin())
        .args(["watch", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--debounce-ms", "50"])
        .arg(&src_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout_rx = spawn_line_reader(child.stdout.take().unwrap());
    let stderr_rx = spawn_line_reader(child.stderr.take().unwrap());

    let line0 = recv_line_timeout(&stdout_rx, Duration::from_secs(5), "initial");
    let j0: Value = serde_json::from_str(&line0).unwrap();
    assert_eq!(j0["findings"].as_array().unwrap().len(), 1);
    let _ = wait_for_stderr_contains(&stderr_rx, "watching ", Duration::from_secs(5));

    // Malformed `go.work` logs error on stderr without exiting, then recovers.
    fs::write(&go_work, "use (\n").unwrap();
    let _ = wait_for_stderr_contains(&stderr_rx, "invalid go.work", Duration::from_secs(5));
    assert!(child.try_wait().unwrap().is_none());
    fs::write(&go_work, "go 1.22\n").unwrap();
    let _ = recv_json_matching(
        &stdout_rx,
        Duration::from_secs(5),
        "go.work recovery",
        |v| v["findings"].as_array().is_some_and(|a| a.len() == 1),
    );

    // Malformed `compile_flags.txt` logs error on stderr without exiting, then recovers.
    fs::write(&compile_flags, "-D\n").unwrap();
    let _ = wait_for_stderr_contains(
        &stderr_rx,
        "invalid compile_flags.txt",
        Duration::from_secs(5),
    );
    assert!(child.try_wait().unwrap().is_none());
    fs::write(&compile_flags, "-DBAR=2\n").unwrap();
    let _ = recv_json_matching(
        &stdout_rx,
        Duration::from_secs(5),
        "compile_flags recovery",
        |v| v["findings"].as_array().is_some_and(|a| a.len() == 1),
    );

    // Rename `compile_commands.json` away to a non-metadata file `notes.txt` with non-JSON text:
    // must NOT misvalidate `notes.txt` as `compile_commands.json`.
    let notes = src_dir.join("notes.txt");
    fs::rename(&cc, &notes).unwrap();
    let _ = recv_json_matching(
        &stdout_rx,
        Duration::from_secs(5),
        "metadata renamed away",
        |v| v["findings"].as_array().is_some_and(|a| a.len() == 1),
    );
    fs::write(&notes, "this is plain text, not json").unwrap();
    thread::sleep(Duration::from_millis(120));

    let exit = send_sigterm_and_wait(&mut child);
    assert_eq!(exit.code(), Some(130));
    while let Ok(line) = stderr_rx.try_recv() {
        assert!(
            !line.contains("notes.txt"),
            "unexpected metadata error mentioning notes.txt: {line}"
        );
    }
}

#[test]
fn os_watch_adapter_reports_a_changed_file() {
    let dir = TempDir::new("os_adapter");
    let a = dir.write("sub/a.py", "foo()\n");
    let poller = PollingWatcher::new(&[dir.path().to_path_buf()], Duration::from_millis(15));
    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    let mut adapter = OsWatchAdapter::new(
        Box::new(poller),
        vec![dir.path().to_path_buf()],
        Duration::from_millis(15),
        cancel,
    );
    fs::write(&a, "bar()\n").unwrap();
    let evs = adapter.wait_raw(Duration::from_millis(200));
    assert!(
        evs.iter()
            .any(|e| matches!(e, RawWatchEvent::Modified(p) if p.ends_with("sub/a.py"))),
        "expected Modified(sub/a.py), got {evs:?}"
    );
}

#[test]
fn watch_ignored_dir_whitelist_matches_cold_scan() {
    let dir = TempDir::new("ignored_dir_whitelist");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();
    dir.write("src/.gitignore", "build/\n!build/keep.py\n");
    let kept_in_ignored_dir = dir.write("src/build/keep.py", "clean()\n");
    let app = dir.write("src/app.py", "clean()\n");

    let mut child = Command::new(bin())
        .args(["watch", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--debounce-ms", "60"])
        .arg(&src_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout_rx = spawn_line_reader(child.stdout.take().unwrap());
    let stderr_rx = spawn_line_reader(child.stderr.take().unwrap());

    let line0 = recv_line_timeout(&stdout_rx, Duration::from_secs(5), "initial NDJSON");
    let json0: Value = serde_json::from_str(&line0).unwrap();
    assert_eq!(json0["findings"].as_array().unwrap().len(), 0);
    let _ = wait_for_stderr_contains(&stderr_rx, "watching ", Duration::from_secs(5));

    // Edit whitelisted file inside ignored `build/` dir, then edit tracked `app.py`.
    // When `app.py` triggers a watch cycle, `build/keep.py` MUST still be absent from findings.
    fs::write(&kept_in_ignored_dir, "eval(user_input)\n").unwrap();
    thread::sleep(Duration::from_millis(120));
    fs::write(&app, "eval(real_input)\n").unwrap();

    let (_, json1) = recv_json_matching(&stdout_rx, Duration::from_secs(5), "app.py eval", |v| {
        v["findings"].as_array().is_some_and(|a| !a.is_empty())
    });
    let files: Vec<&str> = json1["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert_eq!(
        files,
        vec!["app.py"],
        "build/keep.py inside ignored build/ must stay ignored"
    );

    let exit = send_sigterm_and_wait(&mut child);
    assert_eq!(exit.code(), Some(130));
}

#[test]
fn watch_ancestor_gitignore_matching_probe_root_does_not_ignore_watched_files() {
    let dir = TempDir::new("ancestor_gitignore_root");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    dir.write(".gitignore", "watched_root/\n");
    let src_dir = dir.path().join("watched_root");
    fs::create_dir_all(&src_dir).unwrap();
    let app = dir.write("watched_root/app.py", "clean()\n");

    let mut child = Command::new(bin())
        .args(["watch", "--rules"])
        .arg(&rules)
        .args(["--format", "json", "--debounce-ms", "60"])
        .arg(&src_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout_rx = spawn_line_reader(child.stdout.take().unwrap());
    let stderr_rx = spawn_line_reader(child.stderr.take().unwrap());

    let line0 = recv_line_timeout(&stdout_rx, Duration::from_secs(5), "initial NDJSON");
    let json0: Value = serde_json::from_str(&line0).unwrap();
    assert_eq!(json0["findings"].as_array().unwrap().len(), 0);
    let _ = wait_for_stderr_contains(&stderr_rx, "watching ", Duration::from_secs(5));

    // Even though `../.gitignore` ignores `watched_root/`, files inside the explicitly
    // watched `probe_root` MUST still be scanned and emit findings.
    fs::write(&app, "eval(user_input)\n").unwrap();
    let (_, json1) = recv_json_matching(
        &stdout_rx,
        Duration::from_secs(5),
        "watched_root app.py",
        |v| {
            v["findings"]
                .as_array()
                .is_some_and(|a| a.len() == 1 && a[0]["file"] == "app.py")
        },
    );
    assert_eq!(json1["findings"][0]["rule"], "py-eval");

    let exit = send_sigterm_and_wait(&mut child);
    assert_eq!(exit.code(), Some(130));
}

// =============================================================================
// Watch must equal a cold scan (PR #17 review)
// =============================================================================

fn cold_scan_json(rules: &Path, src: &Path, extra: &[&str]) -> (Option<i32>, Value) {
    let out = Command::new(bin())
        .args(["scan", "--rules"])
        .arg(rules)
        .args(["--format", "json"])
        .args(extra)
        .arg(src)
        .output()
        .unwrap();
    let json = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "cold scan produced invalid JSON: {e}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code(), json)
}

struct Watch {
    child: Child,
    stdout: Receiver<String>,
    stderr: Receiver<String>,
}

impl Watch {
    fn spawn(rules: &Path, src: &Path, extra: &[&str], envs: &[(&str, &str)]) -> (Self, Value) {
        let mut child = Command::new(bin())
            .envs(envs.iter().copied())
            .args(["watch", "--rules"])
            .arg(rules)
            .args(["--format", "json", "--debounce-ms", "50"])
            .args(extra)
            .arg(src)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = spawn_line_reader(child.stdout.take().unwrap());
        let stderr = spawn_line_reader(child.stderr.take().unwrap());
        // Only for a watch that hangs: one that crashes closes its output, which ends the wait.
        let line = recv_line_timeout(&stdout, Duration::from_secs(120), "initial cycle");
        let initial = serde_json::from_str(&line).unwrap();
        wait_for_stderr_contains(&stderr, "watching ", Duration::from_secs(5));
        (
            Self {
                child,
                stdout,
                stderr,
            },
            initial,
        )
    }

    /// Waits for a cycle whose findings and completeness equal the given cold scan.
    fn expect(&self, label: &str, cold: &Value) -> Value {
        let (_, json) = recv_json_matching(&self.stdout, Duration::from_secs(8), label, |v| {
            v["findings"] == cold["findings"]
                && v["completeness"] == cold["completeness"]
                && v["vocab"] == cold["vocab"]
        });
        json
    }

    /// Drains every cycle emitted within `window`.
    fn drain(&self, window: Duration) -> Vec<Value> {
        let deadline = Instant::now() + window;
        let mut out = Vec::new();
        while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
            let Ok(line) = self.stdout.recv_timeout(rem) else {
                break;
            };
            out.push(serde_json::from_str(&line).unwrap());
        }
        out
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn finding_count(v: &Value) -> usize {
    v["findings"].as_array().map_or(0, Vec::len)
}

/// Restores owner permissions on drop so a failing test can still clean up.
#[cfg(unix)]
struct Unreadable(PathBuf);

#[cfg(unix)]
impl Unreadable {
    fn new(path: PathBuf) -> Option<Self> {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        let guard = Self(path);
        // Privileged users read anything; the scenario cannot be set up for them.
        let readable = if guard.0.is_dir() {
            fs::read_dir(&guard.0).is_ok()
        } else {
            fs::File::open(&guard.0).is_ok()
        };
        if readable {
            eprintln!("skipped: this user can read files without permission");
        }
        (!readable).then_some(guard)
    }
}

#[cfg(unix)]
impl Drop for Unreadable {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let mode = if self.0.is_dir() { 0o755 } else { 0o644 };
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(mode));
    }
}

#[cfg(unix)]
fn assert_discovery_error_is_not_a_deletion(envs: &[(&str, &str)]) {
    let dir = TempDir::new("discovery_error");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    dir.write("src/a.py", "eval(x)\n");
    dir.write("src/sub/b.py", "eval(y)\n");
    let src = dir.path().join("src");
    let (watch, initial) = Watch::spawn(&rules, &src, &[], envs);
    assert_eq!(finding_count(&initial), 2);

    let Some(guard) = Unreadable::new(src.join("sub")) else {
        return;
    };
    fs::write(src.join(".gitignore"), "nothing-here\n").unwrap();
    wait_for_stderr_contains(&watch.stderr, "error: ", Duration::from_secs(8));
    for cycle in watch.drain(Duration::from_millis(600)) {
        assert_eq!(finding_count(&cycle), 2, "findings lost: {cycle}");
    }

    // Once the tree is readable again the watcher reconciles with it.
    drop(guard);
    fs::write(src.join("a.py"), "eval(x)\neval(z)\n").unwrap();
    let (code, cold) = cold_scan_json(&rules, &src, &[]);
    assert_eq!(code, Some(1));
    assert_eq!(finding_count(&cold), 3);
    watch.expect("readable again", &cold);
}

#[cfg(unix)]
#[test]
fn watch_surfaces_discovery_error_instead_of_reporting_deletions() {
    assert_discovery_error_is_not_a_deletion(&[]);
}

#[cfg(unix)]
#[test]
fn polling_watch_surfaces_discovery_error_instead_of_reporting_deletions() {
    assert_discovery_error_is_not_a_deletion(&[("OCTOSCANNER_WATCH_POLL", "1")]);
}

#[cfg(unix)]
#[test]
fn polling_watch_keeps_the_findings_of_a_project_in_an_unreadable_folder() {
    let dir = TempDir::new("unreadable_parent");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    dir.write("parent/project/a.py", "eval(x)\n");
    dir.write("parent/project/sub/b.py", "eval(y)\n");
    let project = dir.path().join("parent/project");
    let (watch, initial) = Watch::spawn(&rules, &project, &[], &[("OCTOSCANNER_WATCH_POLL", "1")]);
    assert_eq!(finding_count(&initial), 2);

    let Some(guard) = Unreadable::new(dir.path().join("parent")) else {
        return;
    };
    for cycle in watch.drain(Duration::from_millis(600)) {
        assert_eq!(finding_count(&cycle), 2, "findings lost: {cycle}");
    }
    wait_for_stderr_contains(
        &watch.stderr,
        "error: failed to access target path",
        Duration::from_secs(8),
    );

    // The report is right again without a restart and without an edit.
    drop(guard);
    watch.expect("readable again", &initial);

    // A project that is really gone still counts as deleted.
    fs::rename(dir.path().join("parent"), dir.path().join("elsewhere")).unwrap();
    recv_json_matching(&watch.stdout, Duration::from_secs(8), "deleted", |v| {
        finding_count(v) == 0
    });
}

/// Watches `one/a.py` and `two/b.py` with polling, and removes `one` in the way that `remove`
/// does. Its finding must go, edits in `two` must still count, and the finding must be back when
/// `one` is.
fn assert_a_missing_path_does_not_stop_the_others(remove: impl FnOnce(&Path, &Watch) -> bool) {
    let dir = TempDir::new("missing_path");
    let rules = dir.write("rules/eval.yaml", EVAL_RULE);
    // A path that is named is scanned although it is ignored, also when it is back.
    dir.write(".gitignore", "one/\n");
    dir.write("parent/one/a.py", "eval(x)\n");
    dir.write("two/b.py", "eval(x)\n");
    let one = dir.path().join("parent/one");
    let two = dir.path().join("two");
    let extra = [one.to_str().unwrap()];
    let (watch, initial) = Watch::spawn(
        rules.parent().unwrap(),
        &two,
        &extra,
        &[("OCTOSCANNER_WATCH_POLL", "1")],
    );
    assert_eq!(finding_count(&initial), 2);

    if !remove(dir.path(), &watch) {
        return;
    }
    dir.write("two/b.py", "eval(x)\neval(y)\n");
    recv_json_matching(&watch.stdout, Duration::from_secs(8), "edit", |v| {
        let findings = v["findings"].as_array().unwrap();
        findings.len() == 2 && findings.iter().all(|f| f["file"] == "two/b.py")
    });

    dir.write("parent/one/a.py", "eval(x)\n");
    dir.write("two/b.py", "eval(x)\neval(y)\neval(z)\n");
    let (_, cold) = cold_scan_json(rules.parent().unwrap(), &two, &extra);
    assert_eq!(finding_count(&cold), 4);
    watch.expect("path is back", &cold);
}

/// The paths in a report are relative to the folder that all scanned paths have in common, and a
/// link can move that folder.
#[cfg(unix)]
#[test]
fn watch_names_files_like_scan_after_a_scanned_link_leads_elsewhere() {
    let dir = TempDir::new("link_leads_elsewhere");
    let rules = dir.write("rules/eval.yaml", EVAL_RULE);
    dir.write("near/one/a.py", "eval(x)\n");
    dir.write("near/two/b.py", "eval(x)\n");
    dir.write("far/c.py", "eval(x)\n");
    let link = dir.path().join("near/link");
    let point_to = |target: &str| {
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(dir.path().join(target), &link).unwrap();
    };
    point_to("near/one");
    let two = dir.path().join("near/two");
    let extra = [link.to_str().unwrap()];
    let (watch, _) = Watch::spawn(&rules, &two, &extra, &[]);

    point_to("far");
    // An ignore file leads to a full listing.
    dir.write("near/two/.gitignore", "nothing-here\n");
    let (_, cold) = cold_scan_json(&rules, &two, &extra);
    assert_eq!(finding_count(&cold), 2);
    watch.expect("link leads elsewhere", &cold);
}

/// The ignore files say what is left out below a path that is named, but not the path itself.
fn assert_edits_in_a_named_path_that_is_ignored_match_cold(envs: &[(&str, &str)]) {
    let dir = TempDir::new("named_and_ignored");
    let rules = dir.write("rules/eval.yaml", EVAL_RULE);
    dir.write(".gitignore", "one/\nfile.py\nleft_out.py\n");
    dir.write("one/a.py", "eval(x)\n");
    dir.write("two/file.py", "eval(x)\n");
    let one = dir.path().join("one");
    let file = dir.path().join("two/file.py");
    let extra = [one.to_str().unwrap()];
    let (watch, initial) = Watch::spawn(&rules, &file, &extra, envs);
    assert_eq!(finding_count(&initial), 2);

    dir.write("one/left_out.py", "eval(x)\n");
    for (edited, count) in [("one/a.py", 3), ("one/new.py", 5), ("two/file.py", 6)] {
        dir.write(edited, "eval(x)\neval(y)\n");
        let (_, cold) = cold_scan_json(&rules, &file, &extra);
        assert_eq!(finding_count(&cold), count);
        watch.expect(edited, &cold);
    }
}

#[test]
fn watch_sees_edits_in_a_named_path_that_is_ignored() {
    assert_edits_in_a_named_path_that_is_ignored_match_cold(&[]);
}

#[test]
fn polling_watch_sees_edits_in_a_named_path_that_is_ignored() {
    assert_edits_in_a_named_path_that_is_ignored_match_cold(&[("OCTOSCANNER_WATCH_POLL", "1")]);
}

#[test]
fn polling_watch_sees_edits_in_a_path_that_is_back() {
    let dir = TempDir::new("path_is_back");
    let rules = dir.write("rules/eval.yaml", EVAL_RULE);
    dir.write("project/a.py", "eval(x)\n");
    let (project, away) = (dir.path().join("project"), dir.path().join("away/project"));
    fs::create_dir(dir.path().join("away")).unwrap();
    let (watch, initial) = Watch::spawn(&rules, &project, &[], &[("OCTOSCANNER_WATCH_POLL", "1")]);
    assert_eq!(finding_count(&initial), 1);

    let wait = |label: &str, count: usize| {
        recv_json_matching(&watch.stdout, Duration::from_secs(8), label, |v| {
            finding_count(v) == count
        });
    };
    fs::rename(&project, &away).unwrap();
    wait("away", 0);
    fs::rename(&away, &project).unwrap();
    wait("back", 1);
    dir.write("project/a.py", "eval(x)\neval(y)\n");
    wait("edit", 2);
}

#[test]
fn polling_watch_sees_edits_in_a_file_that_is_back_as_a_folder() {
    let dir = TempDir::new("file_is_a_folder");
    let rules = dir.write("rules/eval.yaml", EVAL_RULE);
    let target = dir.write("src/target.py", "eval(x)\n");
    let (watch, _) = Watch::spawn(&rules, &target, &[], &[("OCTOSCANNER_WATCH_POLL", "1")]);

    let wait = |label: &str, count: usize| {
        recv_json_matching(&watch.stdout, Duration::from_secs(8), label, |v| {
            finding_count(v) == count
        });
    };
    fs::remove_file(&target).unwrap();
    wait("missing", 0);
    dir.write("src/target.py/a.py", "eval(x)\n");
    wait("a folder", 1);
    dir.write("src/target.py/a.py", "eval(x)\neval(y)\n");
    wait("edit", 2);
}

fn remove_first_path(dir: &Path, watch: &Watch) -> bool {
    fs::rename(dir.join("parent/one"), dir.join("elsewhere")).unwrap();
    wait_for_stderr_contains(
        &watch.stderr,
        "parent/one` is missing",
        Duration::from_secs(8),
    );
    true
}

#[test]
fn polling_watch_goes_on_without_a_path_that_is_missing() {
    assert_a_missing_path_does_not_stop_the_others(remove_first_path);
}

#[cfg(unix)]
#[test]
fn polling_watch_goes_on_without_a_path_that_was_unreadable_before() {
    assert_a_missing_path_does_not_stop_the_others(|dir, watch| {
        let Some(mut guard) = Unreadable::new(dir.join("parent")) else {
            return false;
        };
        wait_for_stderr_contains(&watch.stderr, "Permission denied", Duration::from_secs(8));
        fs::rename(dir.join("parent"), dir.join("elsewhere")).unwrap();
        guard.0 = dir.join("elsewhere");
        wait_for_stderr_contains(
            &watch.stderr,
            "parent/one` is missing",
            Duration::from_secs(8),
        );
        true
    });
}

#[cfg(unix)]
#[test]
fn polling_watch_goes_on_without_a_missing_path_after_the_rules_were_unreadable() {
    assert_a_missing_path_does_not_stop_the_others(|dir, watch| {
        remove_first_path(dir, watch);
        recv_json_matching(&watch.stdout, Duration::from_secs(8), "removed", |v| {
            finding_count(v) == 1
        });
        let Some(_guard) = Unreadable::new(dir.join("rules")) else {
            return false;
        };
        wait_for_stderr_contains(&watch.stderr, "Permission denied", Duration::from_secs(8));
        true
    });
}

#[test]
fn polling_watcher_reports_a_root_below_a_file_as_deleted() {
    let dir = TempDir::new("root_below_file");
    let file = dir.write("parent/project/a.py", "eval(x)\n");
    let parent = dir.path().join("parent");
    let mut poller = PollingWatcher::new(&[parent.join("project")], Duration::from_millis(20));

    fs::rename(&parent, dir.path().join("elsewhere")).unwrap();
    fs::write(&parent, "now a file\n").unwrap();
    let file = fs::canonicalize(dir.path())
        .unwrap()
        .join(file.strip_prefix(dir.path()).unwrap());
    assert_eq!(poller.poll_now(), [RawWatchEvent::Deleted(file)]);
}

/// The entries of a folder that may be listed but not entered are known and cannot be read.
#[cfg(unix)]
#[test]
fn polling_watcher_reports_a_deletion_beside_unreadable_entries() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("unreadable_entries");
    let kept = dir.write("src/kept.py", "eval(x)\n");
    dir.write("src/sub/kept.py", "eval(y)\n");
    let deleted = dir.write("src/deleted.py", "eval(z)\n");
    let src = dir.path().join("src");
    let mut poller = PollingWatcher::new(std::slice::from_ref(&src), Duration::from_millis(20));

    let deleted = fs::canonicalize(deleted).unwrap();
    fs::remove_file(&deleted).unwrap();
    let _guard = Unreadable(src.clone());
    fs::set_permissions(&src, fs::Permissions::from_mode(0o444)).unwrap();
    if fs::metadata(&kept).is_ok() {
        eprintln!("skipped: this user can read files without permission");
        return;
    }
    assert_eq!(
        poller.poll_now(),
        [RawWatchEvent::Overflow, RawWatchEvent::Deleted(deleted)]
    );
}

/// Polling does not follow symbolic links, so this needs the events of `inotify`.
#[cfg(target_os = "linux")]
#[test]
fn watch_reports_an_inaccessible_metadata_file_but_not_a_deleted_one() {
    let dir = TempDir::new("inaccessible_metadata");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    dir.write("src/a.py", "eval(x)\n");
    dir.write("src/module/go.mod", "module example.com/m\n");
    dir.write("locked/go.mod", "module example.com/m\n");
    let src = dir.path().join("src");
    let (watch, _) = Watch::spawn(&rules, &src, &[], &[]);

    // The folder of a deleted file can be a file by now.
    fs::remove_file(src.join("module/go.mod")).unwrap();
    fs::remove_dir(src.join("module")).unwrap();
    fs::write(src.join("module"), "now a file\n").unwrap();
    recv_line_timeout(&watch.stdout, Duration::from_secs(8), "deleted go.mod");

    let Some(_guard) = Unreadable::new(dir.path().join("locked")) else {
        return;
    };
    std::os::unix::fs::symlink(dir.path().join("locked/go.mod"), src.join("go.mod")).unwrap();
    let errors = wait_for_stderr_contains(&watch.stderr, "/src/go.mod`: ", Duration::from_secs(8));
    assert_eq!(errors.matches("error: ").count(), 1, "{errors}");
}

#[test]
fn watch_keeps_watching_a_renamed_directory_and_drops_one_moved_away() {
    let dir = TempDir::new("dir_rename");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    dir.write("src/a/x.py", "eval(x)\n");
    let src = dir.path().join("src");
    let (watch, initial) = Watch::spawn(&rules, &src, &[], &[]);
    assert_eq!(finding_count(&initial), 1);

    fs::rename(src.join("a"), src.join("b")).unwrap();
    let (_, cold) = cold_scan_json(&rules, &src, &[]);
    watch.expect("renamed directory", &cold);
    // Let the rename settle so the edit below is its own batch.
    watch.drain(Duration::from_millis(600));

    fs::write(src.join("b/x.py"), "eval(x)\neval(y)\n").unwrap();
    let (_, cold) = cold_scan_json(&rules, &src, &[]);
    assert_eq!(finding_count(&cold), 2);
    watch.expect("edit inside renamed directory", &cold);

    // A directory created where the old one was is watched as well.
    dir.write("src/a/y.py", "eval(z)\n");
    let (_, cold) = cold_scan_json(&rules, &src, &[]);
    watch.expect("reused directory name", &cold);
    watch.drain(Duration::from_millis(600));

    fs::rename(src.join("b"), dir.path().join("outside")).unwrap();
    let (_, cold) = cold_scan_json(&rules, &src, &[]);
    assert_eq!(finding_count(&cold), 1);
    watch.expect("directory moved out", &cold);

    // Edits under the moved directory are no longer part of the workspace.
    watch.drain(Duration::from_millis(600));
    fs::write(dir.path().join("outside/x.py"), "eval(q)\n").unwrap();
    assert!(watch.drain(Duration::from_millis(600)).is_empty());
}

const C_SYSTEM_TAINT: &str = r#"rules:
  - id: c-env-to-system
    languages: [c]
    mode: taint
    severity: ERROR
    message: environment reaches system
    pattern-sources:
      - pattern: getenv(...)
    pattern-sinks:
      - pattern: system(...)
"#;

fn assert_included_file_edits_match_cold(label: &str, gitignore: &str, include: &str) {
    let dir = TempDir::new(label);
    let rules = dir.write("rules.yaml", C_SYSTEM_TAINT);
    if !gitignore.is_empty() {
        dir.write("src/.gitignore", gitignore);
    }
    dir.write(
        "src/main.c",
        &format!(
            "#include \"{include}\"\nchar *getenv(const char *);\nint main(void) {{\n    RUN(getenv(\"X\"));\n    return 0;\n}}\n"
        ),
    );
    let src = dir.path().join("src");
    let header = src.join(include);
    fs::create_dir_all(header.parent().unwrap()).unwrap();

    // The include is missing at first, then appears, changes, and disappears.
    let (watch, _) = Watch::spawn(&rules, &src, &[], &[]);
    for (step, content, findings) in [
        ("created", Some("#define RUN(x) system(x)\n"), 1),
        ("edited", Some("#define RUN(x) puts(x)\n"), 0),
        ("edited back", Some("#define RUN(x) system(x)\n"), 1),
        ("deleted", None, 0),
    ] {
        match content {
            Some(content) => fs::write(&header, content).unwrap(),
            None => fs::remove_file(&header).unwrap(),
        }
        let (_, cold) = cold_scan_json(&rules, &src, &[]);
        assert_eq!(finding_count(&cold), findings, "{step}: {cold}");
        watch.expect(step, &cold);
        watch.drain(Duration::from_millis(300));
    }
}

#[test]
fn watch_follows_edits_to_an_included_file_with_an_unusual_extension() {
    assert_included_file_edits_match_cold("inc_ext", "", "helper.inc");
}

#[test]
fn watch_follows_edits_to_a_gitignored_header() {
    assert_included_file_edits_match_cold("inc_ignored", "gen/\n", "gen/config.h");
}

#[test]
fn watch_rereads_an_edited_external_include_header() {
    let dir = TempDir::new("external_header");
    let rules = dir.write("rules.yaml", C_SYSTEM_TAINT);
    let header = dir.write(
        "inc/run.h",
        "static void run(char *c) {\n    system(c);\n}\n",
    );
    dir.write(
        "src/main.c",
        "#include <run.h>\nchar *getenv(const char *);\nint main(void) {\n    run(getenv(\"X\"));\n    return 0;\n}\n",
    );
    let src = dir.path().join("src");
    let inc = dir.path().join("inc");
    let include_args = ["-I", inc.to_str().unwrap()];
    let (watch, initial) = Watch::spawn(&rules, &src, &include_args, &[]);
    assert_eq!(finding_count(&initial), 1);

    fs::write(
        &header,
        "/* moved down */\n\nstatic void run(char *command) {\n    system(command);\n}\n",
    )
    .unwrap();
    let (_, cold) = cold_scan_json(&rules, &src, &include_args);
    assert_eq!(finding_count(&cold), 1);
    watch.expect("shifted header", &cold);
}

#[test]
fn watch_initial_cycle_reports_the_skipped_scope_of_a_cold_scan() {
    let dir = TempDir::new("skipped_scope");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    dir.write("src/a.py", "clean()\n");
    dir.write("src/vendor/v.py", "eval(v)\n");
    dir.write("src/pkg/site-packages/s.py", "eval(s)\n");
    let src = dir.path().join("src");
    let (_, cold) = cold_scan_json(&rules, &src, &[]);
    assert_eq!(
        cold["completeness"]["summary"]["skipped_scope"]["EXCLUDED_BY_IGNORE_OR_VENDOR"],
        2
    );

    let (watch, initial) = Watch::spawn(&rules, &src, &[], &[]);
    assert_eq!(initial["completeness"], cold["completeness"]);

    fs::write(src.join("a.py"), "eval(x)\n").unwrap();
    let (_, cold) = cold_scan_json(&rules, &src, &[]);
    watch.expect("edit", &cold);

    fs::remove_dir_all(src.join("vendor")).unwrap();
    let (_, cold) = cold_scan_json(&rules, &src, &[]);
    watch.expect("vendor removed", &cold);
}

#[test]
fn watch_gives_octoscannerignore_precedence_over_a_nested_gitignore() {
    let dir = TempDir::new("ignore_precedence");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    dir.write("src/.octoscannerignore", "!s/a.py\n");
    dir.write("src/s/.gitignore", "a.py\n");
    dir.write("src/s/a.py", "eval(x)\n");
    let src = dir.path().join("src");
    let (watch, initial) = Watch::spawn(&rules, &src, &[], &[]);
    assert_eq!(finding_count(&initial), 1);

    fs::write(src.join("s/a.py"), "eval(x)\neval(y)\n").unwrap();
    let (_, cold) = cold_scan_json(&rules, &src, &[]);
    assert_eq!(finding_count(&cold), 2);
    watch.expect("edit", &cold);
}

#[cfg(unix)]
#[test]
fn watch_uses_the_ignore_files_that_scan_uses() {
    let dir = TempDir::new("ignore_like_scan");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    dir.write("src/a.py", "eval(x)\n");
    dir.write("src/nested/a.py", "eval(x)\n");
    dir.write("src/nested/.git/info/exclude", "a.py\n");
    let src = dir.path().join("src");
    let pipe = src.join(".octoscannerignore");
    assert!(
        Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success()
    );
    let (watch, initial) = Watch::spawn(&rules, &src, &[], &[]);
    assert_eq!(finding_count(&initial), 1);

    fs::write(src.join("nested/a.py"), "eval(x)\neval(y)\n").unwrap();
    fs::write(src.join("a.py"), "eval(x)\neval(y)\n").unwrap();
    let (_, cold) = cold_scan_json(&rules, &src, &[]);
    assert_eq!(finding_count(&cold), 2);
    watch.expect("edits", &cold);
}

const NESTED_RANGES_TAINT: &str = r#"rules:
  - id: inner-in-outer
    languages: [python]
    message: inner
    severity: ERROR
    mode: taint
    pattern-sources:
      - pattern: src(...)
    pattern-sinks:
      - patterns:
          - pattern: outer(...)
          - pattern: inner(...)
      - patterns:
          - pattern: "later(lambda: call($X))"
          - focus-metavariable: $X
"#;

#[test]
fn watch_finds_sinks_inside_other_patterns_like_a_cold_scan() {
    let dir = TempDir::new("nested_ranges");
    let rules = dir.write("rules.yaml", NESTED_RANGES_TAINT);
    dir.write("src/b.py", "from a import run\nrun(src())\n");
    dir.write("src/a.py", "def run(x):\n    outer(inner(1), x)\n");
    let src = dir.path().join("src");
    let (watch, first) = Watch::spawn(&rules, &src, &[], &[]);
    assert_eq!(finding_count(&first), 0);
    for (body, findings) in [
        ("outer(inner(x))", 1),
        ("inner(x)", 0),
        ("outer(g(inner(x)))", 1),
        ("later(lambda: call(1))", 0),
        ("later(lambda: call(x))", 1),
        ("now(lambda: call(x))", 0),
    ] {
        dir.write("src/a.py", &format!("def run(x):\n    {body}\n"));
        let (_, cold) = cold_scan_json(&rules, &src, &[]);
        assert_eq!(finding_count(&cold), findings, "{body}");
        watch.expect(body, &cold);
    }
}

const SRC_TO_SINK: &str = r#"rules:
  - id: source-to-sink
    languages: [python]
    message: taint
    severity: ERROR
    mode: taint
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink(...)
"#;

/// What the body of a class binds decides what a call in another file runs.
#[test]
fn watch_follows_what_a_class_body_binds_like_a_cold_scan() {
    let dir = TempDir::new("class_body");
    let rules = dir.write("rules.yaml", SRC_TO_SINK);
    let base = "class Base:\n    def show(self, v):\n        sink(v)\n";
    let class = |body: &str| format!("{base}class A(Base):\n    {body}\n");
    dir.write("src/a.py", "from b import A\nA().show(src())\n");
    dir.write("src/b.py", &class("pass"));
    let src = dir.path().join("src");
    let (watch, first) = Watch::spawn(&rules, &src, &[], &[]);
    assert_eq!(finding_count(&first), 1);
    for (body, findings) in [
        ("show = None", 0),
        ("if flag:\n        show = None", 1),
        ("show = lambda self, v: None", 0),
        ("show = lambda self, v: sink(v)", 1),
        ("def show(self, v):\n        pass", 0),
        ("show = same(Base.show)", 1),
    ] {
        dir.write("src/b.py", &class(body));
        let (_, cold) = cold_scan_json(&rules, &src, &[]);
        assert_eq!(finding_count(&cold), findings, "{body}");
        watch.expect(body, &cold);
    }
}

/// Whether a class body hides the name of a base class depends on what any file writes on an object
/// or a class.
#[test]
fn watch_follows_a_name_that_another_file_writes_like_a_cold_scan() {
    let dir = TempDir::new("written_name");
    let rules = dir.write("rules.yaml", SRC_TO_SINK);
    dir.write("src/a.py", "from b import A\nA().show(src())\n");
    dir.write(
        "src/b.py",
        "class Base:\n    def show(self, v):\n        sink(v)\nclass A(Base):\n    show = None\n",
    );
    let function = |body: &str| format!("def fill(thing, value):\n    {body}\n");
    dir.write("src/c.py", &function("pass"));
    let src = dir.path().join("src");
    let (watch, first) = Watch::spawn(&rules, &src, &[], &[]);
    assert_eq!(finding_count(&first), 0);
    for (body, findings) in [
        ("thing.show = value", 1),
        ("thing.show[0] = value", 0),
        ("setattr(thing, \"show\", value)", 1),
        ("thing.hide = value", 0),
        ("delattr(thing, \"show\")", 1),
        ("delattr(thing, \"hide\")", 0),
    ] {
        dir.write("src/c.py", &function(body));
        let (_, cold) = cold_scan_json(&rules, &src, &[]);
        assert_eq!(finding_count(&cold), findings, "{body}");
        watch.expect(body, &cold);
    }
}

/// A call of `self.handle` in one file runs what the subclasses of other files have.
#[test]
fn watch_follows_an_override_in_another_file_like_a_cold_scan() {
    let dir = TempDir::new("override");
    let rules = dir.write("rules.yaml", SRC_TO_SINK);
    dir.write(
        "src/base.py",
        "class Base:\n    def handle(self, v):\n        pass\n    def show(self, v):\n        self.handle(v)\n",
    );
    dir.write("src/use.py", "from base import Base\nBase().show(src())\n");
    let src = dir.path().join("src");
    let (watch, first) = Watch::spawn(&rules, &src, &[], &[]);
    assert_eq!(finding_count(&first), 0);
    // A file that sorts before the others gives the functions of those new numbers.
    let subclass = |body: &str| {
        format!("from base import Base\nclass A(Base):\n    def handle(self, v):\n        {body}\n")
    };
    for (body, findings) in [("sink(v)", 1), ("pass", 0), ("sink(v)", 1)] {
        dir.write("src/a.py", &subclass(body));
        let (_, cold) = cold_scan_json(&rules, &src, &[]);
        assert_eq!(finding_count(&cold), findings, "{body}");
        watch.expect(body, &cold);
    }
    std::fs::remove_file(dir.path().join("src/a.py")).expect("remove the subclass");
    let (_, cold) = cold_scan_json(&rules, &src, &[]);
    assert_eq!(finding_count(&cold), 0);
    watch.expect("removed", &cold);
}

/// What a name in `pattern-not-inside` stands for can change with another file.
#[test]
fn watch_follows_pattern_not_inside_like_a_cold_scan() {
    let dir = TempDir::new("not_inside");
    let sink = "      - patterns:\n          - pattern: run(...)\n          - pattern-not-inside: lib.guard(...)\n";
    let rules = dir.write(
        "rules.yaml",
        &format!(
            "rules:\n  - id: r\n    languages: [python]\n    mode: taint\n    message: m\n    severity: ERROR\n    \
             pattern-sources: [{{pattern: src(...)}}]\n    pattern-sinks:\n{sink}"
        ),
    );
    dir.write("src/a.py", "from names import guard\nguard(run(src()))\n");
    dir.write("src/names.py", "from lib import guard\n");
    let src = dir.path().join("src");
    let (watch, first) = Watch::spawn(&rules, &src, &[], &[]);
    assert_eq!(finding_count(&first), 0);
    for (file, code, findings) in [
        ("src/names.py", "from other import guard\n", 1),
        ("src/names.py", "from lib import guard\n", 0),
        ("src/a.py", "from names import guard\nrun(src())\n", 1),
        (
            "src/a.py",
            "from names import guard\nguard(g(run(src())))\n",
            0,
        ),
    ] {
        dir.write(file, code);
        let (_, cold) = cold_scan_json(&rules, &src, &[]);
        assert_eq!(finding_count(&cold), findings, "{code}");
        watch.expect(code, &cold);
    }
}

/// The text of a metavariable can come from an import that changes in another file, and the
/// expression from a rule that changes.
#[test]
fn watch_follows_metavariable_regex_like_a_cold_scan() {
    let dir = TempDir::new("metavariable_regex");
    let rules_with = |regex: &str| {
        format!(
            "rules:\n  - id: r\n    languages: [python]\n    mode: taint\n    message: m\n    severity: ERROR\n    \
             pattern-sources: [{{pattern: src(...)}}]\n    pattern-sinks:\n      - patterns:\n          \
             - pattern: $M.run(...)\n          - metavariable-regex: {{metavariable: $M, regex: '{regex}'}}\n"
        )
    };
    let rules = dir.write("rules.yaml", &rules_with("^lib$"));
    dir.write("src/a.py", "from names import run\nrun(src())\n");
    dir.write("src/names.py", "from lib import run\n");
    let src = dir.path().join("src");
    let (watch, first) = Watch::spawn(&rules, &src, &[], &[]);
    assert_eq!(finding_count(&first), 1);
    let other = rules_with("^other$");
    for (file, content, findings) in [
        ("src/names.py", "from other import run\n", 0),
        ("src/names.py", "from lib import run\n", 1),
        ("rules.yaml", other.as_str(), 0),
        ("src/names.py", "from other import run\n", 1),
    ] {
        dir.write(file, content);
        let (_, cold) = cold_scan_json(&rules, &src, &[]);
        assert_eq!(finding_count(&cold), findings, "{content}");
        watch.expect(content, &cold);
    }
}

#[test]
fn watch_reports_malformed_go_metadata_like_scan() {
    let dir = TempDir::new("go_metadata_error");
    let rules = dir.write(
        "rules.yaml",
        "rules:\n  - id: go-exec\n    languages: [go]\n    severity: ERROR\n    message: exec\n    pattern: exec.Command(...)\n",
    );
    dir.write("src/main.go", "package main\n\nfunc main() {}\n");
    dir.write("src/go.mod", "modul example.com/m\n");
    let src = dir.path().join("src");
    let (_, cold) = cold_scan_json(&rules, &src, &[]);
    assert_eq!(cold["completeness"]["has_degradation"], true);
    let (watch, initial) = Watch::spawn(&rules, &src, &[], &[]);
    assert_eq!(initial["completeness"], cold["completeness"]);

    fs::write(src.join("go.mod"), "module example.com/m\n").unwrap();
    let (_, cold) = cold_scan_json(&rules, &src, &[]);
    assert_eq!(cold["completeness"]["has_degradation"], false);
    watch.expect("fixed go.mod", &cold);
}

/// A header beside the including file takes precedence over the `-I` one already resolved,
/// whatever its extension or ignore status.
fn assert_a_shadowing_header_matches_cold(label: &str, gitignore: &str, include: &str) {
    let dir = TempDir::new(label);
    let rules = dir.write("rules.yaml", C_SYSTEM_TAINT);
    if !gitignore.is_empty() {
        dir.write("src/.gitignore", gitignore);
    }
    dir.write(&format!("src/inc/{include}"), "#define RUN(x) system(x)\n");
    dir.write(
        "src/main.c",
        &format!(
            "#include \"{include}\"\nchar *getenv(const char *);\nint main(void) {{\n    RUN(getenv(\"X\"));\n    return 0;\n}}\n"
        ),
    );
    let src = dir.path().join("src");
    let header = src.join(include);
    let inc = src.join("inc");
    let include_args = ["-I", inc.to_str().unwrap()];

    let (watch, initial) = Watch::spawn(&rules, &src, &include_args, &[]);
    assert_eq!(finding_count(&initial), 1);
    for (step, content, findings) in [
        ("shadowed", Some("#define RUN(x) puts(x)\n"), 0),
        ("unshadowed", None, 1),
        ("shadowed again", Some("#define RUN(x) puts(x)\n"), 0),
    ] {
        match content {
            Some(content) => fs::write(&header, content).unwrap(),
            None => fs::remove_file(&header).unwrap(),
        }
        let (_, cold) = cold_scan_json(&rules, &src, &include_args);
        assert_eq!(finding_count(&cold), findings, "{step}: {cold}");
        watch.expect(step, &cold);
        watch.drain(Duration::from_millis(300));
    }
}

#[test]
fn watch_sees_a_new_file_that_shadows_an_included_one() {
    assert_a_shadowing_header_matches_cold("shadow_ext", "", "x.inc");
}

#[test]
fn watch_sees_a_gitignored_header_that_shadows_an_included_one() {
    assert_a_shadowing_header_matches_cold("shadow_ignored", "/x.h\n", "x.h");
}

#[test]
fn watch_says_that_fixes_are_not_applied_once_a_rule_has_one() {
    let dir = TempDir::new("fix_added");
    let rules = dir.write("rules.yaml", EVAL_RULE);
    dir.write("src/a.py", "eval(a)\n");
    let src = dir.path().join("src");
    let (watch, first) = Watch::spawn(&rules, &src, &[], &[]);
    assert!(first["header"].get("rules_with_unapplied_fix").is_none());

    fs::write(&rules, format!("{}\n    fix: ok()\n", EVAL_RULE.trim_end())).unwrap();
    let (_, cold) = cold_scan_json(&rules, &src, &[]);
    assert_eq!(cold["header"]["rules_with_unapplied_fix"], 1);
    recv_json_matching(&watch.stdout, Duration::from_secs(8), "fix", |v| {
        v["header"] == cold["header"] && v["findings"] == cold["findings"]
    });
}

/// Go functions in several files, each returning what the next one returns, so that `sink` in front
/// of the first gets `src()` from the last. The function `CUT` can stop calling the next one.
struct ChainOfCalls;

impl ChainOfCalls {
    /// Enough that a walk of the calls which called itself for each one runs out of stack.
    const LENGTH: usize = 24_000;
    const PER_FILE: usize = 2_000;
    const CUT: usize = Self::LENGTH / 2;

    fn file(file: usize, is_cut: bool) -> (String, String) {
        let mut code = String::from("package a\n");
        for i in file * Self::PER_FILE..(file + 1) * Self::PER_FILE {
            let returned = if i + 1 == Self::LENGTH {
                "src()".to_string()
            } else if is_cut && i == Self::CUT {
                "\"\"".to_string()
            } else {
                format!("f{}()", i + 1)
            };
            code += &format!("func f{i}() string {{ return {returned} }}\n");
        }
        if file == 0 {
            code += "func main() { sink(f0()) }\n";
        }
        (format!("src/m{file}.go"), code)
    }
}

/// A scan and a watch follow a chain as long as the project, and see one call of it go and come
/// back. The walks of calls and of base classes have tests of their own, on a small stack.
#[test]
fn a_chain_of_calls_as_long_as_the_project_is_followed() {
    let dir = TempDir::new("long_chain");
    let rules = dir.write(
        "rules.yaml",
        "rules:\n  - {id: r, languages: [go], mode: taint, message: m, severity: ERROR, \
         pattern-sources: [{pattern: src()}], pattern-sinks: [{pattern: sink(...)}]}\n",
    );
    for file in 0..ChainOfCalls::LENGTH / ChainOfCalls::PER_FILE {
        let (name, code) = ChainOfCalls::file(file, false);
        dir.write(&name, &code);
    }
    let src = dir.path().join("src");
    // What is checked is the stack, so a slow machine must not reach the limit on time.
    let options = ["--jobs", "2", "--file-timeout", "600"];
    let (_, whole) = cold_scan_json(&rules, &src, &options);
    assert_eq!(finding_count(&whole), 1);
    let (watch, initial) = Watch::spawn(&rules, &src, &options, &[]);
    assert_eq!(initial["findings"], whole["findings"]);

    let next_cycle = |label: &str, expected: &Value| {
        recv_json_matching(&watch.stdout, Duration::from_secs(120), label, |v| {
            v["findings"] == expected["findings"] && v["completeness"] == expected["completeness"]
        });
    };
    let (name, code) = ChainOfCalls::file(ChainOfCalls::CUT / ChainOfCalls::PER_FILE, true);
    dir.write(&name, &code);
    let (_, cut) = cold_scan_json(&rules, &src, &options);
    assert_eq!(finding_count(&cut), 0);
    next_cycle("one call cut", &cut);

    let (name, code) = ChainOfCalls::file(ChainOfCalls::CUT / ChainOfCalls::PER_FILE, false);
    dir.write(&name, &code);
    next_cycle("the call restored", &initial);
}

/// What an entry of `--vocab` says follows the imports: after an edit of them, `watch` finds and
/// notes what a new scan does.
#[test]
fn watch_equals_a_scan_after_an_edit_changes_what_a_vocab_entry_describes() {
    let dir = TempDir::new("vocab_imports");
    let rules = dir.write(
        "rules.yaml",
        r#"rules:
  - id: flow
    languages: [python]
    severity: ERROR
    message: flow
    mode: taint
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink($X)
"#,
    );
    dir.write(
        "vocab/python/a.yaml",
        "version: 1\nmodels:\n  - {package: customlib, function: count, flows: []}\n",
    );
    let described = "from customlib import count\n\ncount(src())\nsink(count(src()))\n";
    let other = "from otherlib import count\n\ncount(src())\nsink(count(src()))\n";
    let app = dir.write("src/app.py", described);
    let src = app.parent().unwrap();
    let vocab = dir.path().join("vocab");
    for flags in [&[][..], &["--report-lost-taint"]] {
        fs::write(&app, described).unwrap();
        let args = [
            flags,
            &["--vocab", vocab.to_str().unwrap(), "--list-unused-vocab"],
        ]
        .concat();
        let (watch, first) = Watch::spawn(&rules, src, &args, &[]);
        assert_eq!(finding_count(&first), 0, "{first}");
        for text in [other, described] {
            fs::write(&app, text).unwrap();
            let (_, cold) = cold_scan_json(&rules, src, &args);
            assert_eq!(finding_count(&cold), usize::from(text == other), "{cold}");
            watch.expect("the edited imports", &cold);
        }
    }
}

/// A module of the project with the name of the package of an entry takes its place. `watch`
/// sees one that comes or goes, also if no call leads to another function for it.
#[test]
fn watch_equals_a_scan_after_the_module_of_a_vocab_entry_comes_or_goes() {
    let dir = TempDir::new("vocab_module");
    let rules = dir.write(
        "rules.yaml",
        r#"rules:
  - id: flow
    languages: [python]
    severity: ERROR
    message: flow
    mode: taint
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink($X)
"#,
    );
    dir.write(
        "vocab/python/a.yaml",
        "version: 1\nmodels:\n  - {package: customlib, function: count, flows: []}\n",
    );
    let using = "from customlib import count\n\ndef f(x):\n    return count(x)\n\nsink(f(src()))\n";
    dir.write("src/svc/__init__.py", "");
    let app = dir.write("src/svc/app.py", using);
    let src = app.parent().unwrap().parent().unwrap();
    let vocab = dir.path().join("vocab");
    // A module that every file sees, and one that only the files of its folder see.
    let modules = [src.join("customlib.py"), src.join("svc/customlib.py")];
    for (module, flags) in modules
        .iter()
        .flat_map(|module| [&[][..], &["--report-lost-taint"]].map(|flags| (module, flags)))
    {
        let args = [
            flags,
            &["--vocab", vocab.to_str().unwrap(), "--list-unused-vocab"],
        ]
        .concat();
        let (watch, first) = Watch::spawn(&rules, src, &args, &[]);
        assert_eq!(finding_count(&first), 0, "{first}");
        fs::write(module, "count = make()\n").unwrap();
        let (_, cold) = cold_scan_json(&rules, src, &args);
        assert_eq!(finding_count(&cold), 1, "{cold}");
        watch.expect("the new module", &cold);
        fs::remove_file(module).unwrap();
        let (_, cold) = cold_scan_json(&rules, src, &args);
        assert_eq!(finding_count(&cold), 0, "{cold}");
        watch.expect("the module that is gone", &cold);
    }
}

#[test]
fn watch_counts_unused_vocab_after_the_last_taint_rule_is_removed() {
    let dir = TempDir::new("vocab_rules");
    let search = "rules:
  - id: search
    languages: [python, go]
    severity: ERROR
    message: search
    pattern: sink($X)
";
    let rules = dir.write(
        "rules.yaml",
        &format!(
            "{search}  - id: flow
    languages: [python, go]
    severity: ERROR
    message: flow
    mode: taint
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink($X)
"
        ),
    );
    for language in ["python", "go"] {
        dir.write(
            &format!("vocab/{language}/a.yaml"),
            "version: 1\nmodels:\n  - {package: lib, function: Count, flows: []}\n",
        );
    }
    dir.write("src/app.py", "import lib\nsink(lib.Count(src()))\n");
    dir.write(
        "src/app.go",
        "package app\nimport \"lib\"\nfunc f() { sink(lib.Count(src())) }\n",
    );
    let src = dir.path().join("src");
    let vocab = dir.path().join("vocab");
    let args = ["--vocab", vocab.to_str().unwrap(), "--list-unused-vocab"];
    let (watch, first) = Watch::spawn(&rules, &src, &args, &[]);
    assert_eq!(first["vocab"]["unused_count"], 0);
    fs::write(&rules, search).unwrap();
    let (_, cold) = cold_scan_json(&rules, &src, &args);
    assert_eq!(cold["vocab"]["unused_count"], 2);
    watch.expect("after removing the last taint rule", &cold);
}

#[test]
fn watch_rechecks_library_methods_when_the_receiver_changes_type() {
    let dir = TempDir::new("vocab_method");
    let rules = dir.write(
        "rules.yaml",
        "rules:
  - id: flow
    languages: [python]
    severity: ERROR
    message: flow
    mode: taint
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink($X)
",
    );
    dir.write(
        "vocab/python/a.yaml",
        "version: 1
models:
  - {package: lib, type: Box, function: put, flows: [{from: arg0, to: receiver}]}
  - {package: lib, type: Box, function: get, flows: [{from: receiver, to: result}]}
",
    );
    let described = "from lib import Box\nbox = Box()\nbox.put(src())\nsink(box.get())\n";
    let other = described.replace("from lib", "from other");
    let app = dir.write("src/app.py", described);
    let src = app.parent().unwrap();
    let vocab = dir.path().join("vocab");
    let args = ["--vocab", vocab.to_str().unwrap(), "--report-lost-taint"];
    let (watch, first) = Watch::spawn(&rules, src, &args, &[]);
    assert_eq!(finding_count(&first), 1, "{first}");
    for text in [other.as_str(), described] {
        fs::write(&app, text).unwrap();
        let (_, cold) = cold_scan_json(&rules, src, &args);
        assert_eq!(
            finding_count(&cold),
            usize::from(text == described),
            "{cold}"
        );
        watch.expect("the receiver's new type", &cold);
    }
}

const VOCAB_RULES: &str = r#"rules:
  - id: flow
    languages: [python, go]
    severity: ERROR
    message: flow
    mode: taint
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - pattern: sink($X)
"#;

#[test]
fn watch_follows_edits_to_a_vocab_file() {
    let dir = TempDir::new("vocab_edit");
    let rules = dir.write("rules.yaml", VOCAB_RULES);
    let app = dir.write(
        "src/app.py",
        "from lib import count\nsink(count(src()))\nsink(src())\n",
    );
    let src = app.parent().unwrap();
    let vocab = dir.path().join("vocab");
    let args = ["--vocab", vocab.to_str().unwrap(), "--report-lost-taint"];
    let clean = "version: 1\nmodels:\n  - {package: lib, function: count, flows: []}\n";
    let file = dir.write("vocab/python/a.yaml", clean);
    let (watch, first) = Watch::spawn(&rules, src, &args, &[]);
    assert_eq!(finding_count(&first), 1, "{first}");
    for (content, expected) in [(clean.replace("count", "other"), 2), (clean.to_owned(), 1)] {
        fs::write(&file, content).unwrap();
        let (_, cold) = cold_scan_json(&rules, src, &args);
        assert_eq!(finding_count(&cold), expected, "{cold}");
        watch.expect("an edited vocab file", &cold);
    }
    dir.write(
        "replacement/python/a.yaml",
        &clean.replace("count", "other"),
    );
    fs::rename(&vocab, dir.path().join("old")).unwrap();
    fs::rename(dir.path().join("replacement"), &vocab).unwrap();
    let (_, replaced) = cold_scan_json(&rules, src, &args);
    watch.expect("the replaced folder", &replaced);
    fs::write(file, clean).unwrap();
    watch.expect("an edit in the replacement folder", &first);
}

#[test]
fn watch_follows_a_vocab_folder_that_appears_and_disappears() {
    for envs in [&[][..], &[("OCTOSCANNER_WATCH_POLL", "1")]] {
        let dir = TempDir::new("vocab_folder");
        let rules = dir.write("rules.yaml", VOCAB_RULES);
        dir.write("src/go.mod", "module example.com/app\n\ngo 1.22\n");
        let app = dir.write(
            "src/main.go",
            "package app\nimport \"lib\"\nfunc main(){sink(lib.Count(src())); sink(src())}\n",
        );
        let src = app.parent().unwrap();
        let vocab = dir.path().join("external/later/vocab");
        fs::create_dir_all(vocab.parent().unwrap()).unwrap();
        let empty = dir.path().join("empty");
        fs::create_dir(&empty).unwrap();
        let args = [
            "--vocab",
            vocab.to_str().unwrap(),
            "--vocab",
            empty.to_str().unwrap(),
        ];
        let (watch, first) = Watch::spawn(&rules, src, &args, envs);
        let (_, no_models) = cold_scan_json(&rules, src, &[]);
        assert_eq!(first["findings"], no_models["findings"]);
        // The closest existing parent can disappear before the first file is saved.
        fs::remove_dir(vocab.parent().unwrap()).unwrap();
        for _ in 0..2 {
            let file = dir.write(
                "external/later/vocab/go/a.yaml",
                "version: 1\nmodels:\n  - {package: lib, function: Count, flows: []}\n",
            );
            let (_, cold) = cold_scan_json(&rules, src, &args[..2]);
            assert_eq!(finding_count(&cold), 1, "{cold}");
            watch.expect("a new vocab folder", &cold);
            fs::remove_file(file).unwrap();
            watch.expect("the last vocab file deleted", &no_models);
            fs::remove_dir_all(&vocab).unwrap();
        }
        let clean = "version: 1\nmodels:\n  - {package: lib, function: Count, flows: []}\n";
        dir.write("external/later/vocab/go/a.yaml", clean);
        let (_, cold) = cold_scan_json(&rules, src, &args[..2]);
        watch.expect("the folder restored", &cold);
        dir.write("replacement/go/a.yaml", &clean.replace("Count", "Other"));
        fs::rename(&vocab, dir.path().join("old")).unwrap();
        fs::rename(dir.path().join("replacement"), &vocab).unwrap();
        let (_, replaced) = cold_scan_json(&rules, src, &args[..2]);
        watch.expect("the replaced folder", &replaced);
        fs::write(vocab.join("go/a.yaml"), clean).unwrap();
        watch.expect("an edit in the replacement folder", &cold);
    }
}

#[test]
fn watch_keeps_the_last_good_vocab_until_the_next_valid_save() {
    let dir = TempDir::new("vocab_recovery");
    let rules = dir.write("rules.yaml", VOCAB_RULES);
    let app = dir.write(
        "src/app.py",
        "from lib import count\nsink(count(src()))\nsink(src())\n",
    );
    let src = app.parent().unwrap();
    let vocab = dir.path().join("vocab");
    let args = ["--vocab", vocab.to_str().unwrap(), "--report-lost-taint"];
    let clean = "version: 1\nmodels:\n  - {package: lib, function: count, flows: []}\n";
    let file = dir.write("vocab/python/a.yaml", clean);
    let (watch, _) = Watch::spawn(&rules, src, &args, &[]);
    let renamed = file.with_file_name("b.yml");
    fs::rename(&file, &renamed).unwrap();
    let (_, cold) = cold_scan_json(&rules, src, &args);
    watch.expect("renamed vocab", &cold);

    fs::write(
        &renamed,
        "version: 1\nmodels:\n  - {package: lib, function: count}\n",
    )
    .unwrap();
    let error = wait_for_stderr_contains(
        &watch.stderr,
        "b.yml:3:5: missing `flows`",
        Duration::from_secs(8),
    );
    assert!(error.contains(renamed.to_str().unwrap()), "{error}");
    dir.write("vocab/python/c.yaml", "version: 1\nmodels: []\n");
    // A project directory move asks the watcher to reconcile all inputs.
    dir.write("fresh/helper.py", "sink(src())\n");
    fs::rename(dir.path().join("fresh"), src.join("pkg")).unwrap();
    let backup = dir.write("backup/python/a.yaml", clean);
    let folders = [
        "--vocab",
        backup.parent().unwrap().parent().unwrap().to_str().unwrap(),
        "--report-lost-taint",
    ];
    let (_, last_good) = cold_scan_json(&rules, src, &folders);
    watch.expect("source edits using the last good vocab", &last_good);
    fs::write(&renamed, clean.replace("count", "other")).unwrap();
    let (_, cold) = cold_scan_json(&rules, src, &args);
    watch.expect("the corrected vocab", &cold);
    let errors: Vec<_> = watch.stderr.try_iter().collect();
    assert!(
        errors.iter().all(|s| !s.contains("missing `flows`")),
        "{errors:?}"
    );
}

#[test]
fn watch_limits_sources_to_the_selected_folders_beside_a_vocab() {
    let dir = TempDir::new("vocab_scope");
    let rules = dir.write("rules.yaml", VOCAB_RULES);
    let app = dir.write("app/main.py", "from lib import count\nsink(count(src()))\n");
    let tests = dir.write("tests/test.py", "sink(src())\n");
    let vocab = dir.path().join("vocab");
    let model = dir.write("vocab/python/a.yaml", "version: 1\nmodels: []\n");
    let src = app.parent().unwrap();
    let args = [
        "--vocab",
        vocab.to_str().unwrap(),
        tests.parent().unwrap().to_str().unwrap(),
    ];
    let (watch, _) = Watch::spawn(&rules, src, &args, &[]);
    dir.write("vocab/.git/ignored.yaml", "not valid YAML [");
    dir.write("vocab/python/example.py", "sink(src())\n");
    assert!(watch.drain(Duration::from_millis(500)).is_empty());
    assert!(watch.stderr.try_iter().next().is_none());
    fs::write(
        model,
        "version: 1\nmodels:\n  - {package: lib, function: count, flows: []}\n",
    )
    .unwrap();
    let (_, cold) = cold_scan_json(&rules, src, &args);
    watch.expect("only selected targets", &cold);
}

#[test]
fn watch_follows_replacement_of_a_vocab_ancestor() {
    let dir = TempDir::new("vocab_ancestor");
    let rules = dir.write("rules/rules.yaml", VOCAB_RULES);
    let app = dir.write("src/main.py", "from lib import count\nsink(count(src()))\n");
    let src = app.parent().unwrap();
    let vocab = dir.path().join("parent/vocab");
    let args = ["--vocab", vocab.to_str().unwrap()];
    let clean = "version: 1\nmodels:\n  - {package: lib, function: count, flows: []}\n";
    dir.write("parent/vocab/python/a.yaml", clean);
    dir.write(
        "replacement/vocab/python/a.yaml",
        &clean.replace("count", "other"),
    );
    let (watch, first) = Watch::spawn(&rules, src, &args, &[]);
    fs::rename(dir.path().join("parent"), dir.path().join("old")).unwrap();
    fs::rename(dir.path().join("replacement"), dir.path().join("parent")).unwrap();
    let (_, cold) = cold_scan_json(&rules, src, &args);
    watch.expect("replaced ancestor", &cold);
    fs::write(vocab.join("python/a.yaml"), clean).unwrap();
    watch.expect("edit after replacing ancestor", &first);
}

#[cfg(unix)]
#[test]
fn watch_follows_edits_to_a_linked_vocab_language_folder() {
    let dir = TempDir::new("vocab_symlink");
    let rules = dir.write("rules.yaml", VOCAB_RULES);
    let app = dir.write("src/main.py", "from lib import count\nsink(count(src()))\n");
    let src = app.parent().unwrap();
    let vocab = dir.path().join("vocab");
    let args = ["--vocab", vocab.to_str().unwrap()];
    let clean = "version: 1\nmodels:\n  - {package: lib, function: count, flows: []}\n";
    let model = dir.write("external/a.yaml", clean);
    fs::create_dir(&vocab).unwrap();
    std::os::unix::fs::symlink(model.parent().unwrap(), vocab.join("python")).unwrap();
    for envs in [&[][..], &[("OCTOSCANNER_WATCH_POLL", "1")]] {
        fs::write(&model, clean).unwrap();
        let (watch, _) = Watch::spawn(&rules, src, &args, envs);
        fs::write(&model, clean.replace("count", "other")).unwrap();
        let (_, cold) = cold_scan_json(&rules, src, &args);
        watch.expect("edit in linked folder", &cold);
    }
}
