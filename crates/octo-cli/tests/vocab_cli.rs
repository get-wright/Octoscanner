//! `--vocab <folder>`: the descriptions a user gives of library functions.

use std::collections::BTreeSet;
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

impl Project {
    /// Each place with a finding in `src/`, as `file:line`, with these vocab folders.
    fn reported(&self, folders: &[&str]) -> BTreeSet<String> {
        let mut args = vec!["scan", "--rules", "rules.yaml", "--format", "json", "src"];
        for folder in folders {
            args.extend(["--vocab", folder]);
        }
        let out = self.run(&args);
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
            panic!("{err}: {}", String::from_utf8_lossy(&out.stderr));
        });
        let findings = report["findings"].as_array().unwrap().iter();
        let place = |finding: &serde_json::Value| {
            let file = finding["file"].as_str().unwrap();
            format!("{file}:{}", finding["start_line"])
        };
        findings.map(place).collect()
    }
}

/// Scans `files` with the entries of `models_yaml` for `language`. Without them every line with a
/// sink is reported. With them, only those that end in `still`.
fn assert_described(language: &str, models_yaml: &str, files: &[(&str, &str)]) {
    let project = Project::new();
    project.write(&format!("vocab/{language}/a.yaml"), &models(models_yaml));
    let (mut sinks, mut still) = (BTreeSet::new(), BTreeSet::new());
    for (path, text) in files {
        project.write(&format!("src/{path}"), text);
        for (number, line) in text.lines().enumerate() {
            let place = format!("{path}:{}", number + 1);
            if line.contains("sink(") {
                sinks.insert(place.clone());
            }
            if line.ends_with("still") {
                still.insert(place);
            }
        }
    }
    assert_eq!(project.reported(&[]), sinks, "without the vocab");
    assert_eq!(project.reported(&["vocab"]), still, "with the vocab");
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

const GO_MOD: (&str, &str) = ("go.mod", "module example.com/app\n\ngo 1.22\n");

/// An entry names a function by the import path, whatever the file calls the package.
#[test]
fn a_go_entry_holds_under_each_import_form() {
    let entries = "  - {package: example.com/customlib, function: Count, flows: []}
  - {package: gopkg.in/yaml.v3, function: Count, flows: []}
  - {package: example.com/go-sizes, function: Count, flows: []}
";
    let plain = "package app
import (
	\"example.com/customlib\"
	\"gopkg.in/yaml.v3\"
	\"example.com/go-sizes\"
	other \"example.com/otherlib\"
)
func forms() {
	sink(customlib.Count(src()))
	sink(yaml.Count(src()))
	sink(sizes.Count(src()))
	sink(other.Count(src())) // still
}
";
    let alias = "package app
import c \"example.com/customlib\"
func alias() {
	sink(c.Count(src()))
}
";
    let files = [GO_MOD, ("plain.go", plain), ("alias.go", alias)];
    assert_described("go", entries, &files);
}

/// A method, a function of the project or a variable with the name of a described function is not
/// that function.
#[test]
fn a_go_entry_does_not_touch_another_function_of_the_name() {
    let entries = "  - {package: example.com/customlib, function: Count, flows: []}
  - {package: example.com/app/own, function: Count, flows: []}
";
    let own = "package own
func Count(x string) string { return x }
";
    let others = "package app
import (
	c \"example.com/customlib\"
	\"example.com/app/own\"
)
type box struct{}
func (box) Count(x string) string { return x }
func Count(x string) string { return x }
func others(b box, keep func(string) string) {
	sink(b.Count(src())) // still
	sink(Count(src())) // still
	sink(own.Count(src())) // still
	sink(keep(src())) // still
	Count := keep
	sink(Count(src())) // still
}
func hidden(c box) {
	sink(c.Count(src())) // still
}
func described() {
	sink(c.Count(src()))
}
";
    let files = [GO_MOD, ("others.go", others), ("own/own.go", own)];
    assert_described("go", entries, &files);
}

/// A flow names the arguments whose data the result gets.
#[test]
fn a_go_entry_names_the_arguments_that_reach_the_result() {
    let entries = "  - {package: p, function: Second, flows: [{from: arg1, to: result}]}
  - {package: p, function: Rest, flows: [{from: arg1.., to: result}]}
";
    let main = "package app
import \"p\"
func main() {
	sink(p.Second(src(), 1))
	sink(p.Second(1, src())) // still
	sink(p.Second(1, 2, src()))
	sink(p.Rest(src(), 1))
	sink(p.Rest(1, 2, src())) // still
	sink(p.Rest(1, src())) // still
}
";
    assert_described("go", entries, &[GO_MOD, ("main.go", main)]);
}

/// Without an entry a function is taken to fill what it gets the address of. One that says what the
/// guess says of the result is believed, and fills nothing.
#[test]
fn a_go_entry_that_says_the_same_as_the_guess_is_believed() {
    let entries = "  - {package: p, function: Load, flows: [{from: arg0.., to: result}]}\n";
    let main = "package app
import \"p\"
func main() {
	var out string
	p.Load(src(), &out)
	sink(out)
	sink(p.Load(src(), &out)) // still
}
";
    assert_described("go", entries, &[GO_MOD, ("main.go", main)]);
}

#[test]
fn an_entry_of_a_user_replaces_the_shipped_one() {
    let project = Project::new();
    let entry = "  - {package: unsafe, function: Sizeof, flows: [{from: arg0, to: result}]}\n";
    project.write("vocab/go/a.yaml", &models(entry));
    let main = "package app
import \"unsafe\"
func main() {
	sink(unsafe.Sizeof(src()))
}
";
    project.write("src/main.go", main);
    assert!(project.reported(&[]).is_empty());
    assert_eq!(
        project.reported(&["vocab"]),
        BTreeSet::from(["main.go:4".to_string()])
    );
}

#[test]
fn several_folders_count_together_and_jobs_change_nothing() {
    let project = Project::new();
    for (folder, package) in [("first", "a"), ("second", "b")] {
        let entry = format!("  - {{package: {package}, function: Count, flows: []}}\n");
        project.write(&format!("{folder}/go/a.yaml"), &models(&entry));
    }
    for name in ["x", "y", "z", "w"] {
        let text = format!(
            "package app
import (
	\"a\"
	\"b\"
	\"c\"
)
func {name}() {{
	sink(a.Count(src()))
	sink(b.Count(src()))
	sink(c.Count(src()))
}}
"
        );
        project.write(&format!("src/{name}.go"), &text);
    }
    let report = |jobs| {
        let args = [
            "scan",
            "--rules",
            "rules.yaml",
            "--format",
            "json",
            "--report-lost-taint",
            "--jobs",
            jobs,
            "--vocab",
            "first",
            "--vocab",
            "second",
            "src",
        ];
        String::from_utf8(project.run(&args).stdout).unwrap()
    };
    let one = report("1");
    assert_eq!(one, report("8"));
    let found = project.reported(&["first", "second"]);
    let expected = ["w.go:10", "x.go:10", "y.go:10", "z.go:10"].map(String::from);
    assert_eq!(found, BTreeSet::from(expected));
}

/// A vocab folder in the scanned project counts only if it is named.
#[test]
fn a_vocab_folder_in_the_project_is_ignored_unless_named() {
    let project = Project::new();
    let entry = "  - {package: p, function: Count, flows: []}\n";
    project.write("src/vocab/go/a.yaml", &models(entry));
    project.write(
        "src/main.go",
        "package app\nimport \"p\"\nfunc main() {\n\tsink(p.Count(src()))\n}\n",
    );
    let found = BTreeSet::from(["main.go:4".to_string()]);
    assert_eq!(project.reported(&[]), found);
    assert!(project.reported(&["src/vocab"]).is_empty());
}

/// `watch` scans with the entries it read at its start.
#[test]
fn watch_uses_the_entries() {
    let project = Project::new();
    let entry = "  - {package: p, function: Count, flows: []}\n";
    project.write("vocab/go/a.yaml", &models(entry));
    project.write(
        "src/main.go",
        "package app\nimport \"p\"\nfunc main() {\n\tsink(p.Count(src()))\n\tsink(src())\n}\n",
    );
    let args = [
        "watch",
        "--rules",
        "rules.yaml",
        "--vocab",
        "vocab",
        "--format",
        "json",
        "--timeout",
        "2",
        "src",
    ];
    let out = project.run(&args);
    let first = String::from_utf8(out.stdout).unwrap();
    let report: serde_json::Value = serde_json::Deserializer::from_str(&first)
        .into_iter()
        .next()
        .unwrap()
        .unwrap();
    let lines: Vec<_> = report["findings"].as_array().unwrap().iter().collect();
    assert_eq!(lines.len(), 1, "{first}");
    assert_eq!(lines[0]["start_line"], 5, "{first}");
}
