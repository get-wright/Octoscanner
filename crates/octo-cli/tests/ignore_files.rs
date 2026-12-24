//! Which files `.gitignore`, `.octoscannerignore` and `.git/info/exclude` leave out of a scan.
#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const RULE: &str =
    "rules: [{id: r, languages: [python], severity: ERROR, message: m, pattern: hit()}]";

fn fresh_dir(name: &str) -> PathBuf {
    let name = format!("octo_ignore_{name}_{}", std::process::id());
    let dir = fs::canonicalize(std::env::temp_dir()).unwrap().join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("rules.yaml"), RULE).unwrap();
    dir
}

fn write(path: PathBuf, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// The files with a finding, the exit code and the messages. Memory is limited, so that reading
/// without an end fails and does not take the machine down.
fn scan(dir: &Path, target: &str) -> (Vec<String>, Option<i32>, String) {
    let mut child = Command::new("sh")
        .args(["-c", "ulimit -v 4000000; exec \"$@\"", "sh"])
        .args([env!("CARGO_BIN_EXE_octoscanner"), "scan", "--jobs", "2"])
        .args(["--format", "json", "--rules"])
        .arg(dir.join("rules.yaml"))
        .arg(dir.join(target))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed().as_secs() > 20 {
            child.kill().unwrap();
            panic!("still running");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let json: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{stderr}"));
    let files = (json["findings"].as_array().unwrap().iter())
        .map(|f| f["file"].as_str().unwrap().to_string())
        .collect();
    (files, output.status.code(), stderr)
}

/// The scanned project decides what is found under the name of an ignore file.
#[test]
fn ignore_files_that_are_not_ordinary_files_are_not_used() {
    for kind in ["pipe", "endless", "huge"] {
        for name in [
            "p/.gitignore",
            "p/.octoscannerignore",
            "p/sub/.gitignore",
            ".octoscannerignore",
            "p/.git/info/exclude",
            "p/.git",
        ] {
            let dir = fresh_dir("odd");
            write(dir.join("p/sub/a.py"), "hit()\n");
            let odd = dir.join(name);
            fs::create_dir_all(odd.parent().unwrap()).unwrap();
            match kind {
                "pipe" => assert!(Command::new("mkfifo").arg(&odd).status().unwrap().success()),
                "endless" => std::os::unix::fs::symlink("/dev/zero", &odd).unwrap(),
                // Takes no room on the disk.
                _ => fs::File::create(&odd).unwrap().set_len(1 << 32).unwrap(),
            }
            let (files, code, stderr) = scan(&dir, "p");
            assert_eq!(files, ["sub/a.py"], "{kind} {name}: {stderr}");
            assert_eq!(code, Some(1), "{kind} {name}: {stderr}");
            let odd = odd.display().to_string();
            assert!(stderr.contains(&odd), "{kind} {name}: {stderr}");
            fs::remove_dir_all(&dir).unwrap();
        }
    }
}

#[test]
fn a_link_to_an_ordinary_ignore_file_is_followed() {
    let dir = fresh_dir("link");
    write(dir.join("shared"), "a.py\n");
    write(dir.join("p/a.py"), "hit()\n");
    write(dir.join("p/b.py"), "hit()\n");
    std::os::unix::fs::symlink("../shared", dir.join("p/.gitignore")).unwrap();
    std::os::unix::fs::symlink("nowhere", dir.join("p/.octoscannerignore")).unwrap();
    let (files, _, stderr) = scan(&dir, "p");
    assert_eq!(files, ["b.py"]);
    assert_eq!(stderr, "");
    fs::remove_dir_all(&dir).unwrap();
}

/// `info/exclude` counts below its repository, wherever git keeps the repository's own files.
#[test]
fn excludes_of_nested_repositories_and_linked_worktrees_are_used() {
    let dir = fresh_dir("exclude");
    for folder in ["p", "p/nested", "p/linked", "p/module"] {
        for name in ["a.py", "b.py"] {
            write(dir.join(folder).join(name), "hit()\n");
        }
    }
    write(dir.join("p/nested/.git/info/exclude"), "a.py\n");
    write(dir.join("main/.git/info/exclude"), "b.py\n");
    write(dir.join("main/.git/worktrees/w/commondir"), "../..\n");
    let git_dir = dir.join("main/.git/worktrees/w");
    write(
        dir.join("p/linked/.git"),
        &format!("gitdir: {}\n", git_dir.display()),
    );
    // A submodule names its folder relative to itself.
    write(dir.join("modules/m/info/exclude"), "a.py\n");
    write(dir.join("p/module/.git"), "gitdir: ../../modules/m\n");
    let (files, _, _) = scan(&dir, "p");
    assert_eq!(
        files,
        ["a.py", "b.py", "linked/a.py", "module/b.py", "nested/b.py"]
    );
    fs::remove_dir_all(&dir).unwrap();
}
