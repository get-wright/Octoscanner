//! `--vocab <folder>`: the descriptions a user gives of library functions.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

const RULES: &str = "rules:
  - id: flow
    languages: [python, go]
    severity: ERROR
    message: flow
    mode: taint
    pattern-sources:
      - pattern: src()
    pattern-sinks:
      - patterns:
          - pattern: sink($X)
          - focus-metavariable: $X
";

/// A folder with rules, the project in `src/` and vocab folders.
struct Project {
    root: PathBuf,
}

impl Project {
    fn new() -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!("octoscanner_vocab_{}_{seq}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        let project = Self { root };
        project.write("rules.yaml", RULES);
        project
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// Runs `octoscanner` in the folder of the project.
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_octoscanner"))
            .args(args)
            .current_dir(&self.root)
            .output()
            .expect("failed to execute octoscanner")
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// A vocab file with these entries, the first of which is on line 3.
fn models(entries: &str) -> String {
    format!("version: 1\nmodels:\n{entries}")
}

/// A scan with the vocab folders of `files` ends with exit code 2 and writes no report.
fn assert_refused(files: &[(&str, &str)], folders: &[&str], message: &str) {
    let project = Project::new();
    project.write("src/a.py", "sink(src())\n");
    for (path, text) in files {
        project.write(path, text);
    }
    let mut args = vec!["scan", "--rules", "rules.yaml", "--output", "report", "src"];
    for folder in folders {
        args.extend(["--vocab", folder]);
    }
    let out = project.run(&args);
    let errors = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{files:?}: {errors}");
    assert!(errors.contains(message), "{files:?}: {errors}");
    assert!(!project.root.join("report").exists(), "{files:?}");
}

/// Each mistake in a file is named with the file, the line and the column.
#[test]
fn a_mistake_in_a_file_ends_the_scan() {
    let good = "  - {package: p, function: f, flows: []}\n";
    let cases = [
        ("version: 1\nmodels: [\n".to_string(), "3:1: not valid YAML"),
        (format!("models:\n{good}"), "1:1: missing `version`"),
        (
            format!("version: 2\nmodels:\n{good}"),
            "1:10: `version` must be 1",
        ),
        (
            "version: 1\nsources: []\n".to_string(),
            "2:1: unknown key `sources`",
        ),
        (
            models("  - {package: p, function: f, flows: [], sanitizer: true}\n"),
            "3:42: unknown key `sanitizer`",
        ),
        (
            models("  - {package: p, function: f}\n"),
            "3:5: missing `flows`",
        ),
        (
            models("  - {function: f, flows: []}\n"),
            "3:5: missing `package`",
        ),
        (
            models("  - {package: p, function: f, flows: [{from: arg0, to: out}]}\n"),
            "3:56: unknown place `out`",
        ),
        (
            models("  - {package: p, function: f, flows: [{from: receiver, to: result}]}\n"),
            "3:28: `receiver` is for a method",
        ),
        (
            models("  - {package: p, function: f, flows: [{from: arg0, to: arg1}]}\n"),
            "3:56: a flow to anything but `result` is not supported yet",
        ),
        (
            models("  - {package: p, function: f, flows: unknown}\n"),
            "3:38: `flows: unknown` is for the shipped files only",
        ),
        (
            models("  - {package: p, function: f, flows: [], fills: [{to: arg0}]}\n"),
            "3:49: `fills` is for the shipped files only",
        ),
        (
            models("  - {package: p, function: f, flows: [], unknown_receiver: true}\n"),
            "3:60: `unknown_receiver` is for the shipped files only",
        ),
        (
            models("  - {type: T, function: f, flows: []}\n"),
            "3:12: `type` is not supported yet",
        ),
        (
            models(
                "  - package: p\n    function: f\n    arguments: 1\n    flows:\n      \
                 - {from: arg5, to: result}\n",
            ),
            "7:16: the function has no argument at `arg5`",
        ),
        (
            models(
                "  - {package: p, function: f, arguments: 0..2, flows: [{from: arg2.., to: \
                 result}]}\n",
            ),
            "3:63: the function has no argument at `arg2..`",
        ),
        (
            models(&format!("{good}{good}")),
            "4:28: the function `p.f` has an entry already",
        ),
    ];
    for (text, message) in cases {
        for language in ["python", "go"] {
            let path = format!("vocab/{language}/a.yaml");
            assert_refused(&[(&path, &text)], &["vocab"], &format!("{path}:{message}"));
        }
    }
}

#[test]
fn a_second_entry_in_another_file_or_folder_ends_the_scan() {
    let entry = models("  - {package: p, function: f, flows: []}\n");
    let message = "b.yaml:3:28: the function `p.f` has an entry already";
    let files = [
        ("vocab/python/a.yaml", entry.as_str()),
        ("vocab/python/b.yaml", entry.as_str()),
    ];
    assert_refused(&files, &["vocab"], message);
    let files = [
        ("a/python/a.yaml", entry.as_str()),
        ("b/python/b.yaml", entry.as_str()),
    ];
    assert_refused(&files, &["a", "b"], message);
}

#[test]
fn a_folder_that_cannot_be_a_vocab_ends_the_scan() {
    let entry = models("  - {package: p, function: f, flows: []}\n");
    let good = ("vocab/python/a.yaml", entry.as_str());
    let other = |path| [good, (path, entry.as_str())];
    for language in ["c", "cpp"] {
        let path = format!("vocab/{language}/a.yaml");
        let files = [good, (path.as_str(), entry.as_str())];
        let message = format!("vocab/{language}`: vocab files for C and C++ are not supported yet");
        assert_refused(&files, &["vocab"], &message);
    }
    assert_refused(
        &other("vocab/java/a.yaml"),
        &["vocab"],
        "vocab/java`: the folder of a language is `python` or `go`",
    );
    assert_refused(
        &other("vocab/a.yml"),
        &["vocab"],
        "vocab/a.yml`: a vocab file belongs in `python/` or `go/`",
    );
    assert_refused(
        &[good],
        &["vocab", "missing"],
        "failed to access `--vocab` folder `missing`",
    );
    assert_refused(
        &[good],
        &["rules.yaml"],
        "`--vocab` path `rules.yaml` is not a folder",
    );
    assert_refused(
        &[good, ("empty/python/README.md", "")],
        &["vocab", "empty"],
        "no vocab file (.yaml/.yml) in `--vocab` folder `empty`",
    );
}

/// What is no vocab file is left alone, as is a hidden folder, such as `.git`.
#[test]
fn other_files_in_a_vocab_folder_are_ignored() {
    let project = Project::new();
    project.write("src/a.py", "x = 1\n");
    project.write("vocab/README.md", "none");
    project.write("vocab/.git/config.yaml", "none");
    let entry = models("  - {package: p, function: f, flows: []}\n");
    project.write("vocab/go/more/a.yml", &entry);
    let out = project.run(&["scan", "--rules", "rules.yaml", "--vocab", "vocab", "src"]);
    let errors = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{errors}");
}

/// Like a rule file, a vocab file that cannot be read is an error, not one to leave out.
#[cfg(unix)]
#[test]
fn a_link_to_nothing_ends_the_scan() {
    let project = Project::new();
    fs::create_dir_all(project.root.join("vocab/python")).unwrap();
    std::os::unix::fs::symlink("gone.yaml", project.root.join("vocab/python/a.yaml")).unwrap();
    let out = project.run(&["scan", "--rules", "rules.yaml", "--vocab", "vocab", "src"]);
    let errors = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{errors}");
    assert!(errors.contains("vocab/python/a.yaml"), "{errors}");
}

/// `watch` reads the folders when it starts.
#[test]
fn watch_refuses_a_mistake_at_its_start() {
    let project = Project::new();
    project.write(
        "vocab/python/a.yaml",
        &models("  - {package: p, function: f}\n"),
    );
    let args = [
        "watch",
        "--rules",
        "rules.yaml",
        "--vocab",
        "vocab",
        "--timeout",
        "1",
        "src",
    ];
    let out = project.run(&args);
    let errors = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{errors}");
    assert!(errors.contains("a.yaml:3:5: missing `flows`"), "{errors}");
    assert!(out.stdout.is_empty());
}
