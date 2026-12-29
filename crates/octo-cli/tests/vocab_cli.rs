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

impl Project {
    /// The incomplete places of a scan of `src/`, each with the text there.
    fn notes(&self, args: &[&str]) -> BTreeSet<String> {
        let mut all = vec!["scan", "--rules", "rules.yaml", "--format", "json", "src"];
        all.extend(args);
        let report: serde_json::Value = serde_json::from_slice(&self.run(&all).stdout).unwrap();
        let notes = report["completeness"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter();
        let written = |note: &serde_json::Value| {
            let file = note["file"].as_str().unwrap();
            let text = fs::read_to_string(self.root.join("src").join(file)).unwrap();
            let at = |key: &str| note[key].as_u64().unwrap() as usize;
            format!("{file}: {}", &text[at("start_byte")..at("end_byte")])
        };
        notes.map(written).collect()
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
            "2:1: unknown key `sources`: the keys are `version`, `models`",
        ),
        (
            models("  - {package: p, function: f, flows: [], sanitizer: true}\n"),
            "3:42: unknown key `sanitizer`: the keys are `package`, `type`, `function`, `returns`, `override`, `flows`",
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
            "3:56: unknown place `out`: a place is `receiver`, `argN`, `argN..` or `result`",
        ),
        (
            models("  - {package: p, function: f, flows: [{from: receiver, to: result}]}\n"),
            "3:28: `receiver` is for a method, which has a `type`",
        ),
        (
            models("  - {package: p, function: f, flows: [{from: arg0, to: receiver}]}\n"),
            "3:28: `receiver` is for a method, which has a `type`",
        ),
        (
            models("  - {package: p, function: f, flows: [{from: arg0, to: arg1}]}\n"),
            "3:56: a flow to an argument is not supported yet",
        ),
        (
            models("  - {package: p, function: f, flows: unknown}\n"),
            "3:38: `flows: unknown` is for the shipped files only",
        ),
        (
            models("  - {package: p, function: f, override: 1, flows: []}\n"),
            "3:41: `override` must be true or false",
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
            "3:5: missing `package`",
        ),
        (
            models("  - {package: p, type: p.T, function: f, flows: []}\n"),
            "3:24: `type` must be a name without a package",
        ),
        (
            models("  - {package: p, function: f, returns: .Box, flows: []}\n"),
            "3:40: expected the name of a package",
        ),
        (
            models("  - {package: p, function: f, returns: p., flows: []}\n"),
            "3:40: expected the name of a type",
        ),
        (
            models(
                "  - {package: p, type: T, function: f, flows: [{from: arg0, to: receiver, write: replace}]}\n",
            ),
            "3:82: `write: replace` cannot write to `receiver`",
        ),
        (
            models(
                "  - {package: p, type: T, function: f, flows: []}\n  - {package: p, type: T, function: f, flows: []}\n",
            ),
            "4:37: the method `p.T.f` has an entry already at",
        ),
        (
            models("  - {package: p, function: f, arguments: 1, flows: []}\n"),
            "3:42: `arguments` is for the shipped files only",
        ),
        (
            models(
                "  - {package: p, function: f, flows: [{from: arg0, to: result, write: replace}]}\n",
            ),
            "3:71: `write: replace` cannot write to `result`",
        ),
        (
            models("  - {package: p, function: \"f()\", flows: []}\n"),
            "3:28: `function` is a name of letters, digits and `_`",
        ),
        (
            models("  - {package: p, function: \"f \", flows: []}\n"),
            "3:28: `function` is a name of letters, digits and `_`",
        ),
        (
            models("  - {package: p, function: \"*\", flows: []}\n"),
            "3:28: `function` is a name of letters, digits and `_`",
        ),
        (
            models("  - {package: p, function: f-all, flows: []}\n"),
            "3:28: `function` is a name of letters, digits and `_`",
        ),
        (
            models("  - {package: p, function: 1f, flows: []}\n"),
            "3:28: `function` is a name of letters, digits and `_`",
        ),
        (
            models("  - {package: \"a b\", function: f, flows: []}\n"),
            "3:15: expected the name of a package",
        ),
        (
            models("  - {package: .a, function: f, flows: []}\n"),
            "3:15: expected the name of a package",
        ),
        (
            models("  - {package: a., function: f, flows: []}\n"),
            "3:15: expected the name of a package",
        ),
        (
            models("  - {package: a/, function: f, flows: []}\n"),
            "3:15: expected the name of a package",
        ),
        (
            models("  - {package: \"a@v2\", function: f, flows: []}\n"),
            "3:15: expected the name of a package",
        ),
        (
            models("  - {package: \"https://a\", function: f, flows: []}\n"),
            "3:15: expected the name of a package",
        ),
        ("---\n".to_string(), "1:1: the vocab file is empty"),
        (
            models(&format!("{good}{good}")),
            "4:28: the function `p.f` has an entry already at",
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
    let first = models("  - {package: p, function: f, flows: []}\n");
    let second = models("  - {package: p, function: f, override: true, flows: []}\n");
    for language in ["python", "go"] {
        let project = Project::new();
        let a = format!("a/{language}/a.yaml");
        let b = format!("b/{language}/b.yaml");
        project.write(&a, &first);
        project.write(&b, &second);
        let scan = |left: &str, right: &str| {
            let out = project.run(&[
                "scan",
                "--rules",
                "rules.yaml",
                "--vocab",
                left,
                "--vocab",
                right,
                "src",
            ]);
            assert_eq!(out.status.code(), Some(2));
            String::from_utf8(out.stderr).unwrap()
        };
        let error = scan("a", "b");
        assert_eq!(error, scan("b", "a"));
        assert!(error.contains(&format!("{a}:3:28")), "{error}");
        assert!(error.contains(&format!("{b}:3:28")), "{error}");
        assert!(
            error.contains("the function `p.f` has an entry already"),
            "{error}"
        );
        let same_folder = format!("a/{language}/b.yaml");
        let files = [(&*same_folder, second.as_str()), (&*a, first.as_str())];
        let message =
            format!("{same_folder}:3:28: the function `p.f` has an entry already at {a}:3:28");
        assert_refused(&files, &["a"], &message);
        assert_refused(&[files[1], files[0]], &["a"], &message);
    }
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
        "vocab/a.yml` must be in the folder `python` or `go` of the folder given with `--vocab`",
    );
    assert_refused(
        &[good],
        &["vocab/python"],
        "vocab/python/a.yaml` must be in the folder `python` or `go`",
    );
    let slash = models("  - {package: a/b, function: f, flows: []}\n");
    assert_refused(
        &[("vocab/python/a.yaml", &slash)],
        &["vocab"],
        "3:15: expected the name of a package with dots, as `os.path`",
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

/// What is no vocab file is left alone, as is all that is hidden at the top, such as `.git`.
#[test]
fn other_files_in_a_vocab_folder_are_ignored() {
    let project = Project::new();
    project.write("src/a.py", "x = 1\n");
    project.write("vocab/README.md", "none");
    project.write("vocab/.git/config.yaml", "none");
    project.write("vocab/.pre-commit-config.yaml", "none");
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

/// An entry is about the result. What a function gets the address of is filled as without it.
#[test]
fn a_go_entry_leaves_what_is_filled_to_the_guess() {
    let entries = "  - {package: p, function: Unmarshal, flows: []}\n";
    let main = "package app
import \"p\"
type T struct{ Name string }
func main() {
	var c T
	err := p.Unmarshal(src(), &c)
	sink(c.Name) // still
	sink(err)
}
";
    assert_described("go", entries, &[GO_MOD, ("main.go", main)]);
}

#[test]
fn a_shared_vocab_counts_entries_for_languages_absent_from_the_scan() {
    let project = Project::new();
    for language in ["python", "go"] {
        project.write(
            &format!("vocab/{language}/a.yaml"),
            &models("  - {package: lib, function: Count, flows: []}\n"),
        );
    }
    project.write("src/main.py", "import lib\nsink(lib.Count(src()))\n");
    let out = project.run(&[
        "scan",
        "src",
        "--rules",
        "rules.yaml",
        "--vocab",
        "vocab",
        "--format",
        "json",
        "--list-unused-vocab",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["vocab"]["unused_count"], 1);
    assert_eq!(json["vocab"]["unused"][0]["language"], "go");
}

#[test]
fn unimported_packages_shadow_vocab_even_with_only_structural_rules() {
    let project = Project::new();
    project.write("src/go.mod", GO_MOD.1);
    project.write(
        "src/codec/codec.go",
        "package codec\nfunc Count(x string) string { return x }\n",
    );
    project.write("src/src/codec/__init__.py", "def count(x): return x\n");
    project.write("src/vendor/lib/p.go", "package lib\n");
    project.write("vocab/go/a.yaml", &models("  - {package: example.com/app/codec, function: Count, flows: []}\n  - {package: example.com/app/vendor/lib, function: Count, flows: []}\n"));
    project.write(
        "vocab/python/a.yaml",
        &models("  - {package: codec, function: count, flows: []}\n"),
    );
    project.write("search.yaml", "rules:\n  - id: search\n    languages: [python, go]\n    message: hit\n    severity: ERROR\n    pattern: sink($X)\n");
    for rules in ["rules.yaml", "search.yaml"] {
        let out = project.run(&[
            "scan",
            "src",
            "--rules",
            rules,
            "--vocab",
            "vocab",
            "--format",
            "json",
            "--list-unused-vocab",
        ]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let entries = json["vocab"]["unused"].as_array().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0]["shadowed_by"], "codec");
        assert!(entries[1].get("shadowed_by").is_none());
        assert_eq!(entries[2]["shadowed_by"], "src/codec");
        let warnings = String::from_utf8(out.stderr).unwrap();
        assert!(
            warnings.contains("example.com/app/codec.Count") && warnings.contains("codec.count"),
            "{warnings}"
        );
        assert!(!warnings.contains("vendor/lib.Count"), "{warnings}");
    }
}

#[test]
fn source_wins_over_an_ordinary_entry_and_the_warning_names_both_places() {
    let project = Project::new();
    project.write("src/go.mod", GO_MOD.1);
    project.write("src/codec.py", "def pick(a, b):\n    return a\n");
    project.write(
        "src/codec/codec.go",
        "package codec\nfunc Pick(a, b string) string { return a }\n",
    );
    project.write(
        "src/main.py",
        "import codec\nsink(codec.pick(src(), ''))\nsink(codec.pick('', src()))\n",
    );
    project.write("src/main.go", "package app\nimport \"example.com/app/codec\"\nfunc check() {\n    sink(codec.Pick(src(), \"\"))\n    sink(codec.Pick(\"\", src()))\n}\n");
    for (language, package, function) in [
        ("python", "codec", "pick"),
        ("go", "example.com/app/codec", "Pick"),
    ] {
        let entry = format!(
            "  - {{package: {package}, function: {function}, override: false, flows: [{{from: arg1, to: result}}]}}\n"
        );
        project.write(&format!("vocab/{language}/a.yaml"), &models(&entry));
    }
    assert_eq!(
        project.reported(&["vocab"]),
        BTreeSet::from(["main.py:2".to_owned(), "main.go:4".to_owned()])
    );
    let out = project.run(&[
        "scan",
        "src",
        "--rules",
        "rules.yaml",
        "--vocab",
        "vocab",
        "--format",
        "json",
        "--list-unused-vocab",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let errors = String::from_utf8(out.stderr).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["vocab"]["unused_count"], 2);
    for (language, function, path) in [
        ("python", "codec.pick", "codec.py"),
        ("go", "example.com/app/codec.Pick", "codec"),
    ] {
        let warning = errors
            .lines()
            .find(|line| line.contains(function))
            .unwrap_or_else(|| panic!("{errors}"));
        assert!(
            warning.contains("warning:")
                && warning.contains(&format!("vocab/{language}/a.yaml:3:"))
                && warning.contains(path),
            "{warning}"
        );
        let unused = json["vocab"]["unused"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["language"] == language)
            .unwrap();
        assert_eq!(unused["shadowed_by"], path);
    }
}

#[test]
fn overrides_replace_the_whole_project_summary_but_leave_findings_inside() {
    let project = Project::new();
    project.write("src/go.mod", GO_MOD.1);
    project.write(
        "src/codec.py",
        "def pick(a, b):\n    sink(src())\n    return a\n",
    );
    project.write(
        "src/codec/codec.go",
        "package codec\nfunc Pick(a, b string) string {\n    sink(src())\n    return a\n}\n",
    );
    project.write(
        "src/main.py",
        "from codec import pick as select\nsink(select(src(), ''))\nsink(select('', src()))\n",
    );
    project.write("src/main.go", "package app\nimport c \"example.com/app/codec\"\nfunc check() {\n    sink(c.Pick(src(), \"\"))\n    sink(c.Pick(\"\", src()))\n}\n");
    let places = |py, go| {
        BTreeSet::from([
            "codec.py:2".to_string(),
            "codec/codec.go:3".to_string(),
            format!("main.py:{py}"),
            format!("main.go:{go}"),
        ])
    };
    assert_eq!(project.reported(&[]), places(2, 4));
    for (language, package, function) in [
        ("python", "codec", "pick"),
        ("go", "example.com/app/codec", "Pick"),
    ] {
        let entry = format!(
            "  - {{package: {package}, function: {function}, override: true, flows: [{{from: arg1, to: result}}]}}\n"
        );
        project.write(&format!("vocab/{language}/a.yaml"), &models(&entry));
    }
    assert_eq!(project.reported(&["vocab"]), places(3, 5));
    let out = project.run(&[
        "scan",
        "src",
        "--rules",
        "rules.yaml",
        "--vocab",
        "vocab",
        "--format",
        "json",
    ]);
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["vocab"]["unused_count"], 0);
}

#[test]
fn a_typed_python_entry_replaces_the_shipped_method_as_a_whole() {
    let project = Project::new();
    project.write(
        "vocab/python/a.yaml",
        &models(
            "  - {package: lib, type: Box, function: append, flows: [{from: arg0, to: result}]}\n",
        ),
    );
    project.write("src/main.py", "from lib import Box\ndef check(other):\n    box = Box()\n    sink(box.append(src()))\n    sink(box)\n    other.append(src())\n    sink(other)\n");
    assert_eq!(
        project.reported(&[]),
        BTreeSet::from(["main.py:5".to_owned(), "main.py:7".to_owned()])
    );
    assert_eq!(
        project.reported(&["vocab"]),
        BTreeSet::from(["main.py:4".to_owned(), "main.py:7".to_owned()])
    );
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
	sink(unsafe.Sizeof(0))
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
        "--list-unused-vocab",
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
    let cold = project.run(&[
        "scan",
        "--rules",
        "rules.yaml",
        "--vocab",
        "vocab",
        "--list-unused-vocab",
        "--format",
        "json",
        "src",
    ]);
    let cold: serde_json::Value = serde_json::from_slice(&cold.stdout).unwrap();
    assert_eq!(report["vocab"]["unused_count"], 0);
    assert_eq!(report["vocab"], cold["vocab"]);
}

/// A Python call gets the full name of what is imported, however it is imported.
#[test]
fn a_python_entry_holds_under_each_import_form() {
    let entries = "  - {package: customlib, function: count, flows: []}
  - {package: a.b, function: count, flows: []}
";
    let forms = "import a.b
import customlib
import customlib as c
import otherlib
from a import b
from customlib import count as n

def forms():
    sink(customlib.count(src()))
    sink(c.count(src()))
    sink(n(src()))
    sink(a.b.count(src()))
    sink(b.count(src()))
    sink(otherlib.count(src()))  # still

def inside():
    from customlib import count
    sink(count(src()))

def inside_module():
    import customlib as late
    sink(late.count(src()))
";
    assert_described("python", entries, &[("forms.py", forms)]);
}

/// `import a.b` binds `a` as `import a` does, so the name stays sure with both.
#[test]
fn a_python_entry_holds_beside_an_import_of_a_module_in_it() {
    let entries = "  - {package: customlib, function: count, flows: []}
  - {package: customlib.sub, function: count, flows: []}
";
    let main = "import customlib
import customlib.sub

sink(customlib.count(src()))
sink(customlib.sub.count(src()))
";
    assert_described("python", entries, &[("main.py", main)]);
}

/// A method, a function of the project, a variable, or a name that may be something else with the
/// name of a described function is not that function.
#[test]
fn a_python_entry_does_not_touch_another_function_of_the_name() {
    let entries = "  - {package: customlib, function: count, flows: []}
  - {package: own, function: count, flows: []}
";
    let others = "import customlib
import otherlib
import own
from customlib import count

class Box:
    def count(self, x):
        return x

def others(box):
    sink(otherlib.count(src()))  # still
    sink(box.count(src()))  # still
    sink(Box().count(src()))  # still
    sink(own.count(src()))  # still

def parameter(count):
    sink(count(src()))  # still

def variable():
    count = pick()
    sink(count(src()))  # still

def described():
    sink(customlib.count(src()))
    sink(count(src()))
";
    let defined = "from customlib import count

def count(x):
    return x

sink(count(src()))  # still
";
    let branches = "try:
    from fastlib import count
except ImportError:
    from customlib import count

sink(count(src()))  # still
";
    let star = "from customlib import *

sink(count(src()))  # still
";
    let files = [
        ("others.py", others),
        ("own.py", "def count(x):\n    return x\n"),
        ("defined.py", defined),
        ("branches.py", branches),
        ("star.py", star),
    ];
    assert_described("python", entries, &files);
}

/// A gap: a module of the project that passes a described function on hides its full name, so the
/// entry does not count in the module that gets it from there.
#[test]
fn a_python_entry_is_not_found_through_a_module_that_passes_the_function_on() {
    let entries = "  - {package: customlib, function: count, flows: []}\n";
    let passing = "from customlib import count\n\nsink(count(src()))\n";
    let using = "from passing import count\n\nsink(count(src()))  # still\n";
    let files = [("passing.py", passing), ("using.py", using)];
    assert_described("python", entries, &files);
}

/// The entry counts only where the call surely leaves the project. Here the name is imported, and
/// the project has a lambda under it that may or may not be what runs.
#[test]
fn source_in_the_scan_wins_over_an_entry_also_for_a_guess() {
    let entries = "  - {package: util, function: count, flows: []}\n";
    let util = "from other import make

count = lambda x: 1
if make:
    count = make()
";
    let using = "from util import count\n\nsink(count(src()))  # still\n";
    assert_described("python", entries, &[("util.py", util), ("using.py", using)]);
}

/// A keyword argument has no position: it may be any that is not passed by position. Where
/// arguments are unpacked, any of them may be at a position.
#[test]
fn a_python_entry_names_the_arguments_that_reach_the_result() {
    let entries = "  - {package: p, function: second, flows: [{from: arg1, to: result}]}
  - {package: p, function: rest, flows: [{from: arg1.., to: result}]}
";
    let main = "import p

def main():
    sink(p.second(src(), 1))
    sink(p.second(1, src()))  # still
    sink(p.second(1, 2, src()))
    sink(p.second(b=src()))  # still
    sink(p.second(1, b=src()))  # still
    sink(p.second(1, 2, key=src()))
    sink(p.second(*src()))  # still
    sink(p.second(**src()))  # still
    sink(p.second(*src(), 1))  # still
    sink(p.rest(src(), 1))
    sink(p.rest(1, 2, src()))  # still
    sink(p.rest(1, key=src()))  # still
";
    assert_described("python", entries, &[("main.py", main)]);
}

/// `xs...` in Go also holds the arguments after it.
#[test]
fn a_go_entry_names_arguments_that_are_passed_as_one() {
    let entries = "  - {package: p, function: Third, flows: [{from: arg2, to: result}]}\n";
    let main = "package app
import \"p\"
func main() {
	sink(p.Third(src(), rest...))
	sink(p.Third(1, src()...)) // still
	sink(p.Third(1, 2, src())) // still
}
";
    assert_described("go", entries, &[GO_MOD, ("main.go", main)]);
}

/// After a dot import the name alone means the function of that package, if only one is imported
/// that way.
#[test]
fn a_go_entry_holds_after_a_dot_import() {
    let entries = "  - {package: example.com/customlib, function: Count, flows: []}\n";
    let one = "package app
import . \"example.com/customlib\"
func one(Sum func(string) string) {
	sink(Count(src()))
	sink(Other(src())) // still
	Count := Sum
	sink(Count(src())) // still
}
";
    let two = "package app
import (
	. \"example.com/customlib\"
	. \"example.com/otherlib\"
)
func two() {
	sink(Count(src())) // still
}
";
    assert_described("go", entries, &[GO_MOD, ("one.go", one), ("two.go", two)]);
}

/// A call with an entry is explained: no note says that it could not be resolved, with and without
/// `--report-lost-taint`. A call without one has its notes.
#[test]
fn a_described_call_has_no_note() {
    let project = Project::new();
    let entry = "  - {package: customlib, function: count, flows: []}\n";
    project.write("vocab/python/a.yaml", &models(entry));
    let entry = "  - {package: example.com/customlib, function: Count, flows: []}\n";
    project.write("vocab/go/a.yaml", &models(entry));
    project.write(
        "src/a.py",
        "import customlib as c
from customlib import count

def main():
    count(src())
    sink(c.count(src()))
",
    );
    project.write("src/go.mod", GO_MOD.1);
    project.write(
        "src/a.go",
        "package app
import . \"example.com/customlib\"
func main() {
	x := src()
	Count(x)
	sink(Count(x))
}
",
    );
    for flags in [&[][..], &["--report-lost-taint"]] {
        assert!(!project.notes(flags).is_empty(), "{flags:?}");
        let described = [flags, &["--vocab", "vocab"]].concat();
        assert_eq!(project.notes(&described), BTreeSet::new(), "{flags:?}");
    }
    project.write("src/b.py", "from customlib import total\n\ntotal(src())\n");
    let left = BTreeSet::from(["b.py: total(src())".to_string()]);
    assert_eq!(project.notes(&["--vocab", "vocab"]), left);
}

impl Project {
    /// The lines of `src/` with an incomplete place, as `file:line`.
    fn noted(&self, args: &[&str]) -> BTreeSet<String> {
        let mut all = vec!["scan", "--rules", "rules.yaml", "--format", "json", "src"];
        all.extend(args);
        let report: serde_json::Value = serde_json::from_slice(&self.run(&all).stdout).unwrap();
        let notes = report["completeness"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter();
        let line = |note: &serde_json::Value| {
            let file = note["file"].as_str().unwrap();
            let start = note["start_byte"].as_u64()? as usize;
            let text = fs::read_to_string(self.root.join("src").join(file)).ok()?;
            (start > 0).then(|| format!("{file}:{}", text[..start].matches('\n').count() + 1))
        };
        notes.filter_map(line).collect()
    }
}

/// Scans `file` with the entries for `language` and each of `runs`. Without them every line that
/// ends in `noted` or `explained` has a note, with them only those that end in `noted`.
fn assert_noted(
    language: &str,
    models_yaml: &str,
    path: &str,
    text: &str,
    runs: &[&[&str]],
) -> Project {
    let project = Project::new();
    project.write(&format!("vocab/{language}/a.yaml"), &models(models_yaml));
    project.write("src/go.mod", GO_MOD.1);
    project.write(&format!("src/{path}"), text);
    let lines = |end: &str| {
        let lines = text.lines().enumerate();
        let lines = lines.filter(|(_, line)| line.ends_with(end));
        lines
            .map(|(number, _)| format!("{path}:{}", number + 1))
            .collect::<BTreeSet<_>>()
    };
    let (noted, explained) = (lines("noted"), lines("explained"));
    let both: BTreeSet<String> = noted.union(&explained).cloned().collect();
    for &flags in runs {
        assert_eq!(project.noted(flags), both, "{flags:?}");
        let described = [flags, &["--vocab", "vocab"]].concat();
        assert_eq!(project.noted(&described), noted, "{flags:?}");
    }
    project
}

/// With a second argument that is not written out, data could be written to it or handed to it,
/// which no entry says yet: the note stays.
#[test]
fn a_python_call_keeps_its_note_if_two_arguments_are_not_literals() {
    let entries = "  - {package: customlib, function: count, flows: []}
  - {package: customlib, function: apply, flows: []}
  - {package: customlib, function: decode, flows: []}
  - {package: customlib, function: fill, flows: []}
";
    let text = "import customlib
from customlib import apply, count, fill

def cb(x):
    sink(x)

def one(x):
    count(x)  # explained
    count(src())  # explained
    count(x, \"a\")  # explained
    count(\"a\", \"b\")  # explained
    customlib.count(x)  # explained
    count([x])  # explained
    count({\"a\": x})  # explained
    count({x: \"a\"})  # explained
    count((\"a\", [x, \"b\"]))  # explained

def two(base, obj, x, xs, kw):
    fill([obj, src()])  # noted
    apply({\"cb\": cb, \"x\": src()})  # noted
    apply((cb, src()))  # noted
    apply({cb: True}, x)  # noted
    count({base, x})  # noted
    count([[base], {\"k\": x}])  # noted
    count([*xs, x])  # noted
    apply(cb, src())  # noted
    customlib.apply(lambda y: sink(y), src())  # noted
    customlib.decode(src(), obj)  # noted
    count(base, src())  # noted
    count(x, key=base)  # noted
    count(*xs)  # noted
    count(**kw)  # noted
";
    let runs: &[&[&str]] = &[&[], &["--report-lost-taint"]];
    assert_noted("python", entries, "a.py", text, runs);
    let overridden = entries.replace("flows:", "override: true, flows:");
    assert_noted("python", &overridden, "a.py", text, runs);
}

/// In Go a call as the only argument may pass several results.
#[test]
fn a_go_call_keeps_its_note_if_it_may_pass_two_values_that_are_not_literals() {
    let entries = "  - {package: example.com/customlib, function: Count, flows: []}
  - {package: example.com/customlib, function: Apply, flows: []}
  - {package: example.com/customlib, function: Decode, flows: []}
  - {package: example.com/customlib, function: Fill, flows: []}
";
    let text = "package app
import \"example.com/customlib\"
type T struct{ Name string }
type R struct {
\tOut *string
\tIn  string
}
func cb(x string) { sink(x) }
func pair() (func(string), string) { return cb, src() }
func main() {
	one(src())
	two(src(), src(), &T{}, []string{src()})
}
func one(x string) {
	customlib.Count(x) // explained
	customlib.Count(x, \"a\") // explained
	customlib.Count(T{Name: x}) // explained
	customlib.Count(&T{Name: x}) // explained
	customlib.Count([]string{\"a\", x}) // explained
	customlib.Count(map[string]any{\"a\": x}) // explained
	go customlib.Count(x) // noted
	defer customlib.Count(x) // noted
}
func two(x string, base string, p *T, xs []string) {
	customlib.Count(src()) // noted
	sink(customlib.Count(src())) // noted
	customlib.Apply(pair()) // noted
	customlib.Apply(cb, src()) // noted
	customlib.Apply(func(y string) { sink(y) }, src()) // noted
	customlib.Decode(src(), p) // noted
	var c T
	customlib.Decode(src(), &c) // noted
	customlib.Count(base, x) // noted
	customlib.Count(xs...) // noted
	var o string
	customlib.Fill(&R{Out: &o, In: src()}) // noted
	customlib.Apply([]any{cb, src()}) // noted
	customlib.Fill(map[*string]string{&o: src()}) // noted
	customlib.Count(map[string]any{\"a\": x, \"b\": base}) // noted
	customlib.Count([]T{{Name: x}, {Name: base}}) // noted
}
";
    let project = assert_noted("go", entries, "a.go", text, &[&["--report-lost-taint"]]);
    let overridden = entries.replace("flows:", "override: true, flows:");
    assert_noted("go", &overridden, "a.go", text, &[&["--report-lost-taint"]]);
    // Without it, only the `go` statement is noted, with and without the entries.
    assert_eq!(project.noted(&[]), project.noted(&["--vocab", "vocab"]));
    // The result follows the entry all the same.
    let reported = project.reported(&["vocab"]);
    let followed = text
        .lines()
        .position(|line| line == "\tsink(customlib.Count(src())) // noted")
        .unwrap();
    let followed = format!("a.go:{}", followed + 1);
    assert!(!reported.contains(&followed), "{reported:?}");
}

/// An entry that says no more than the guess keeps the finding and still explains the call.
#[test]
fn a_python_entry_that_says_the_same_as_the_guess_explains_the_call() {
    let project = Project::new();
    let entry = "  - {package: customlib, function: same, flows: [{from: arg0.., to: result}]}\n";
    project.write("vocab/python/a.yaml", &models(entry));
    project.write(
        "src/a.py",
        "from customlib import same\n\nsame(src())\nsink(same(src()))\n",
    );
    let found = BTreeSet::from(["a.py:4".to_string()]);
    assert_eq!(project.reported(&[]), found);
    assert_eq!(project.reported(&["vocab"]), found);
    for flags in [&[][..], &["--report-lost-taint"]] {
        assert!(!project.notes(flags).is_empty(), "{flags:?}");
        let described = [flags, &["--vocab", "vocab"]].concat();
        assert_eq!(project.notes(&described), BTreeSet::new(), "{flags:?}");
    }
}

/// A call on an imported name gets no entry of a method. An entry of a function that has the name
/// of one, such as `append`, is found by the full name first, also for what the call stores.
#[test]
fn a_python_entry_with_the_name_of_a_method_holds_for_a_call_on_a_module() {
    let entries = "  - {package: customlib, function: append, flows: []}
  - {package: pkg.customlib, function: append, flows: []}
";
    let module = "import customlib

sink(customlib.append(src()))
";
    let imported = "from pkg import customlib

sink(customlib.append(src()))

customlib.append(src())
sink(customlib)
";
    let files = [("module.py", module), ("imported.py", imported)];
    assert_described("python", entries, &files);
}

/// Where the module of an entry is in the scan, its source says what it does, whatever it holds.
#[test]
fn a_python_module_of_the_project_wins_over_an_entry() {
    let entries = "  - {package: customlib, function: count, flows: []}
  - {package: customlib.sub, function: count, flows: []}
";
    let using = "import customlib
import customlib.sub
from customlib import count

sink(customlib.count(src()))  # still
sink(customlib.sub.count(src()))  # still
sink(count(src()))  # still
";
    let made = "count = make()\n";
    let modules: [&[(&str, &str)]; 5] = [
        &[("customlib.py", made)],
        &[("customlib.py", "class count(str):\n    pass\n")],
        &[(
            "customlib.py",
            "def __getattr__(name):\n    return make(name)\n",
        )],
        &[("customlib/__init__.py", "from fakelib import count\n")],
        &[("src/customlib/__init__.py", made)],
    ];
    for module in modules {
        let files = [module, &[("a.py", using)]].concat();
        assert_described("python", entries, &files);
    }
    // A module with a name that is like that of the entry is another one.
    let using = "from customlib import count\n\nsink(count(src()))\n";
    let other = ("mycustomlib/customlib_too.py", made);
    assert_described("python", entries, &[other, ("a.py", using)]);
}

/// A program takes what is beside its file, also where the folder is a package and the module
/// has a longer name in the project.
#[test]
fn a_file_or_folder_beside_a_python_file_wins_over_an_entry_there() {
    let entries = "  - {package: customlib, function: count, flows: []}
  - {package: customlib.sub, function: count, flows: []}
";
    let using = "from customlib import count
import customlib.sub

sink(count(src()))  # still
sink(customlib.sub.count(src()))  # still
";
    let away = "from customlib import count\n\nsink(count(src()))\n";
    let files = [
        ("svc/__init__.py", ""),
        ("svc/customlib.py", "def count(x): return x\n"),
        ("svc/main.py", using),
        ("pkg/__init__.py", ""),
        ("pkg/customlib/other.py", ""),
        ("pkg/main.py", using),
        ("pkg/deep/__init__.py", ""),
        ("pkg/deep/main.py", away),
        ("away.py", away),
    ];
    assert_described("python", entries, &files);

    let project = Project::new();
    project.write("vocab/python/a.yaml", &models(entries));
    for (path, text) in files {
        project.write(&format!("src/{path}"), text);
    }
    let noted = project.notes(&["--report-lost-taint", "--vocab", "vocab"]);
    assert!(noted.contains("svc/main.py: count(src())"), "{noted:?}");
    assert!(!noted.contains("away.py: count(src())"), "{noted:?}");
    let out = project.run(&[
        "scan",
        "--rules",
        "rules.yaml",
        "--vocab",
        "vocab",
        "--list-unused-vocab",
        "--format",
        "json",
        "src",
    ]);
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["vocab"]["unused_count"], 1);
    assert_eq!(
        report["vocab"]["unused"][0]["function"],
        "customlib.sub.count"
    );
    assert_eq!(report["vocab"]["unused"][0]["shadowed_by"], "pkg/customlib");
    let warnings = String::from_utf8(out.stderr).unwrap();
    assert!(warnings.contains("customlib.count"), "{warnings}");
    assert!(warnings.contains("customlib.sub.count"), "{warnings}");
}

/// The path of a package of Go has dots that mean nothing: only the same path is that package.
#[test]
fn a_go_package_of_the_project_does_not_hold_one_whose_path_goes_on_after_a_dot() {
    let entries = "  - {package: example.com/app/codec, function: Count, flows: []}
  - {package: example.com/app/codec.v2, function: Count, flows: []}
";
    let using = "package app
import (
\t\"example.com/app/codec\"
\textra \"example.com/app/codec.v2\"
)
func using() {
\tsink(codec.Count(src())) // still
\tsink(extra.Count(src()))
}
";
    let codec = "package codec\nfunc Count(x string) string { return x }\n";
    let files = [GO_MOD, ("using.go", using), ("codec/c.go", codec)];
    assert_described("go", entries, &files);
}

/// The same for the packages of Go.
#[test]
fn a_go_package_of_the_project_wins_over_an_entry() {
    let entries = "  - {package: example.com/app/vars, function: Count, flows: []}
  - {package: example.com/app/types, function: Count, flows: []}
  - {package: example.com/app/tags, function: Count, flows: []}
";
    let using = "package app
import (
	\"example.com/app/tags\"
	\"example.com/app/types\"
	\"example.com/app/vars\"
)
func using() {
	sink(vars.Count(src())) // still
	sink(types.Count(src())) // still
	sink(tags.Count(src())) // still
}
";
    let dot = "package app
import . \"example.com/app/vars\"
func dot() {
	sink(Count(src())) // still
}
";
    let files = [
        GO_MOD,
        ("using.go", using),
        ("dot.go", dot),
        ("vars/v.go", "package vars\nvar Count = mk()\n"),
        ("types/t.go", "package types\ntype Count string\n"),
        ("tags/a.go", "package tags\n"),
        (
            "tags/b.go",
            "//go:build plan9\n\npackage tags\nfunc Count(x string) string { return x }\n",
        ),
    ];
    assert_described("go", entries, &files);
}

/// A `vendor/` folder is not scanned, so what is in it is code outside the scan.
#[test]
fn a_go_entry_holds_for_a_package_in_vendor() {
    let entries = "  - {package: example.com/vendored, function: Count, flows: []}\n";
    let using = "package app
import \"example.com/vendored\"
func using() {
	sink(vendored.Count(src()))
}
";
    let vendored = "package vendored\nfunc Count(x string) string { return x }\n";
    let files = [
        GO_MOD,
        ("using.go", using),
        ("vendor/example.com/vendored/v.go", vendored),
    ];
    assert_described("go", entries, &files);
}

/// A package whose only file is left out by a build tag is not analyzed: the entry counts, and the
/// report says that the file was left out.
#[test]
fn a_go_entry_holds_for_a_package_that_a_build_tag_leaves_out() {
    let entries = "  - {package: example.com/app/tags, function: Count, flows: []}\n";
    let using = "package app
import \"example.com/app/tags\"
func using() {
	sink(tags.Count(src()))
}
";
    let tags = "//go:build plan9

package tags
func Count(x string) string { return x }
";
    let files = [GO_MOD, ("using.go", using), ("tags/t.go", tags)];
    assert_described("go", entries, &files);
    let project = Project::new();
    project.write("vocab/go/a.yaml", &models(entries));
    for (path, text) in files {
        project.write(&format!("src/{path}"), text);
    }
    let strict = [
        "scan",
        "--rules",
        "rules.yaml",
        "--vocab",
        "vocab",
        "--strict-complete",
        "src",
    ];
    assert_eq!(project.run(&strict).status.code(), Some(3));
}

/// A name that something else may bind, in any state it can have where it is used, is not surely
/// the described function.
#[test]
fn a_python_entry_needs_a_name_that_nothing_else_may_bind() {
    let entries = "  - {package: customlib, function: count, flows: []}\n";
    let star_after = "from customlib import count
from otherlib import *

sink(count(src()))  # still
";
    let late_module = "class P:
    def count(self, x):
        return x

c = P()

def f():
    sink(c.count(src()))  # still

f()
import customlib as c
f()
";
    let late_name = "from fakelib import count

def f():
    sink(count(src()))  # still

f()
from customlib import count
f()
";
    let star_before = "from otherlib import *
from customlib import count

sink(count(src()))
";
    let files = [
        ("star_after.py", star_after),
        ("late_module.py", late_module),
        ("late_name.py", late_name),
        ("star_before.py", star_before),
    ];
    assert_described("python", entries, &files);
}

/// `f(g())` passes every result of `g`, so a call as the only argument may be at any position.
#[test]
fn a_go_entry_takes_a_lone_call_for_all_arguments_from_there() {
    let entries = "  - {package: p, function: Second, flows: [{from: arg1, to: result}]}
  - {package: p, function: Rest, flows: [{from: arg1.., to: result}]}
";
    let main = "package app
import \"p\"
func pair() (string, string) { return \"k\", src() }
func main() {
	sink(p.Second(pair())) // still
	sink(p.Rest(pair())) // still
	sink(p.Second(src(), 1))
}
";
    assert_described("go", entries, &[GO_MOD, ("main.go", main)]);
}

/// A name that an import writes wins over one that is guessed from a path, and two guesses of one
/// name say nothing.
#[test]
fn a_go_entry_needs_a_name_that_one_import_surely_has() {
    let entries = "  - {package: example.com/customlib, function: Count, flows: []}\n";
    let using = |imports: &str| {
        format!(
            "package app\nimport (\n{imports})\nfunc f() {{\n\tsink(customlib.Count(src())) // still\n}}\n"
        )
    };
    let written = using("\tcustomlib \"example.com/other\"\n\t\"example.com/customlib\"\n");
    let written_last = using("\t\"example.com/customlib\"\n\tcustomlib \"example.com/other\"\n");
    let guessed = using("\t\"example.com/go-customlib\"\n\t\"example.com/customlib\"\n");
    let guessed_last = using("\t\"example.com/customlib\"\n\t\"example.com/go-customlib\"\n");
    let files = [
        GO_MOD,
        ("written.go", &written),
        ("written_last.go", &written_last),
        ("guessed.go", &guessed),
        ("guessed_last.go", &guessed_last),
    ];
    assert_described("go", entries, &files);
}

/// The language is that of the folder, also for a file that is in both.
#[cfg(unix)]
#[test]
fn a_file_that_is_linked_in_both_folders_counts_for_both() {
    let project = Project::new();
    let entry = models("  - {package: p, function: Count, flows: []}\n");
    project.write("vocab/python/a.yaml", &entry);
    fs::create_dir_all(project.root.join("vocab/go")).unwrap();
    let link = project.root.join("vocab/go/a.yaml");
    std::os::unix::fs::symlink("../python/a.yaml", link).unwrap();
    project.write("src/a.py", "from p import Count\n\nsink(Count(src()))\n");
    let main = "package app\nimport \"p\"\nfunc main() {\n\tsink(p.Count(src()))\n}\n";
    project.write("src/a.go", main);
    assert_eq!(project.reported(&[]).len(), 2);
    assert_eq!(project.reported(&["vocab"]), BTreeSet::new());
}

/// Scans `files` with the entries of `models_yaml` for `language`: the lines that end in `found`
/// are reported, and no other.
fn assert_found(language: &str, models_yaml: &str, files: &[(&str, &str)]) {
    let project = Project::new();
    project.write(&format!("vocab/{language}/a.yaml"), &models(models_yaml));
    let mut found = BTreeSet::new();
    for (path, text) in files {
        project.write(&format!("src/{path}"), text);
        let lines = text.lines().enumerate();
        let marked = lines.filter(|(_, line)| line.ends_with("found"));
        found.extend(marked.map(|(number, _)| format!("{path}:{}", number + 1)));
    }
    assert_eq!(project.reported(&["vocab"]), found);
}

const BOX_MODELS: &str =
    "  - {package: customlib, function: Make, returns: customlib.Box, flows: []}
  - {package: customlib, type: Box, function: Put, flows: [{from: arg0, to: receiver}]}
  - {package: customlib, type: Box, function: Get, flows: [{from: receiver, to: result}]}
  - {package: customlib, type: Box, function: Size, flows: []}
";

#[test]
fn python_methods_use_the_type_of_the_constructed_or_returned_object() {
    let code = "from customlib import Box as B
import customlib as lib

def f():
    a = B()
    b = lib.Make()
    a.Put(src())
    sink(a.Get())  # found
    sink(a.Size())
    sink(b.Get())
    b.Put(src())
    sink(b.Get())  # found
    sink(b.Size())
";
    assert_found("python", BOX_MODELS, &[("a.py", code)]);
}

#[test]
fn go_method_entries_follow_imported_parameter_types() {
    let entries = "  - {package: example.com/customlib, type: Box, function: Count, flows: []}
";
    let go = "package app
import (
	lib \"example.com/customlib\"
	other \"example.com/other\"
)
func check(a, b *lib.Box, c lib.Box, d other.Box, e lib.Other, f any) {
	sink(a.Count(src()))
	sink(b.Count(src()))
	sink(c.Count(src()))
	sink(d.Count(src())) // still
	sink(e.Count(src())) // still
	sink(f.Count(src())) // still
	sink(lib.Count(src())) // still
}
";
    assert_described("go", entries, &[GO_MOD, ("main.go", go)]);
}

#[test]
fn go_methods_keep_boxes_apart() {
    let go = "package app
import lib \"customlib\"
func check(a, b *lib.Box) {
	a.Put(src())
	sink(a.Get()) // found
	sink(a.Size())
	sink(b.Get())
}
func local() {
	var a lib.Box
	var b *lib.Box = nil
	a.Put(src())
	sink(a.Get()) // found
	sink(b.Get())
}
func allocated() {
	a := &lib.Box{}
	b := new(lib.Box)
	a.Put(src())
	sink(a.Get()) // found
	sink(b.Get())
	b.Put(src())
	sink(b.Get()) // found
	sink(b.Size())
}
";
    assert_found("go", BOX_MODELS, &[GO_MOD, ("main.go", go)]);
}

#[test]
fn go_methods_follow_dot_imports_and_declared_fields() {
    let go = "package app
import . \"customlib\"
type Holder struct {
	Left, Right *Box
}
func check(h Holder) {
	h.Left.Put(src())
	sink(h.Left.Get()) // found
	sink(h.Right.Get())
}
func local() {
	a := Box{}
	b := Box{}
	a.Put(src())
	sink(a.Get()) // found
	sink(b.Get())
}
";
    assert_found("go", BOX_MODELS, &[GO_MOD, ("main.go", go)]);
}

#[test]
fn go_method_entries_yield_to_project_types() {
    let entries = "  - {package: example.com/app/codec, type: Box, function: Count, flows: []}
  - {package: customlib, type: Box, function: Count, flows: []}
";
    let using = "package app
import (
	\"example.com/app/codec\"
	\"customlib\"
)
func check(a *codec.Box, b *customlib.Box) {
	sink(a.Count(src())) // still
	sink(b.Count(src()))
}
";
    let codec = "package codec
type Box struct{}
func (b *Box) Count(x string) string { return x }
";
    let files = [GO_MOD, ("main.go", using), ("codec/box.go", codec)];
    assert_described("go", entries, &files);
}

#[test]
fn methods_follow_fields_and_calls_to_project_functions() {
    let py = "import customlib as lib

def fill(box: lib.Box):
    box.Put(src())

def check(h):
    h.left = lib.Make()
    h.right = lib.Box()
    fill(h.left)
    sink(h.left.Get())  # found
    sink(h.left.Size())
    sink(h.right.Get())
";
    let go = "package app
import lib \"customlib\"
type Holder struct { Left, Right *lib.Box }
func fill(box *lib.Box) {
    box.Put(src())
}
func check(h Holder) {
    h.Left = lib.Make()
    h.Right = &lib.Box{}
    fill(h.Left)
    sink(h.Left.Get()) // found
    sink(h.Left.Size())
    sink(h.Right.Get())
}
";
    assert_found("python", BOX_MODELS, &[("main.py", py)]);
    assert_found("go", BOX_MODELS, &[GO_MOD, ("main.go", go)]);
}

#[test]
fn go_methods_use_returned_types_and_keep_instances_separate() {
    let go = "package app
import lib \"customlib\"
func check() {
    a := lib.Make()
    b := lib.Make()
    a.Put(src())
    sink(a.Get()) // found
    sink(a.Size())
    sink(b.Get())
}
";
    assert_found("go", BOX_MODELS, &[GO_MOD, ("main.go", go)]);
}

#[test]
fn a_rebound_or_ambiguous_receiver_keeps_the_default_behavior() {
    let py = "import customlib as lib
import other

def check(flag):
    box = lib.Box()
    if flag:
        box = other.Box()
    sink(box.Size(src()))  # still
    box = lib.Make()
    sink(box.Size(src()))
    box = other.Box()
    sink(box.Size(src()))  # still
";
    let go = "package app
import lib \"customlib\"
import \"other\"
func check(flag bool) {
    var box interface{ Size(string) int }
    box = lib.Make()
    if flag { box = other.Make() }
    sink(box.Size(src())) // still
    box = lib.Make()
    sink(box.Size(src()))
    box = other.Make()
    sink(box.Size(src())) // still
}
";
    assert_described("python", BOX_MODELS, &[("main.py", py)]);
    assert_described("go", BOX_MODELS, &[GO_MOD, ("main.go", go)]);
}

#[test]
fn python_methods_follow_imported_parameter_types() {
    let code = "import customlib as lib
from customlib import Box as Crate
from otherlib import Box

def check(a: lib.Box, b: Crate, c: Box, d, e: lib.Other):
    a.Put(src())
    sink(a.Get())  # found
    sink(a.Size())
    sink(b.Get())
    b.Put(src())
    sink(b.Get())  # found
    sink(c.Size(src()))  # found
    b = get()
    sink(b.Size(src()))  # found
    sink(d.Size(src()))  # found
    sink(e.Size(src()))  # found
";
    assert_found("python", BOX_MODELS, &[("main.py", code)]);
}

#[test]
fn python_methods_follow_local_annotations() {
    let code = "from customlib import Box
from otherlib import Box as Other

def check(holder):
    a: Box = get()
    b: Box
    b = get()
    c: Other = get()
    holder.box: Box = get()
    holder.box.Put(src())
    sink(holder.box.Get())  # found
    sink(holder.box.Size())
    a.Put(src())
    sink(a.Get())  # found
    sink(a.Size())
    b.Put(src())
    sink(b.Get())  # found
    sink(b.Size())
    sink(c.Size(src()))  # found
    b = get()
    sink(b.Size(src()))  # found
";
    assert_found("python", BOX_MODELS, &[("main.py", code)]);
}

#[test]
fn a_project_factory_does_not_give_its_result_a_library_type() {
    let entries = "  - {package: factory, function: Make, returns: customlib.Box, flows: []}
  - {package: external, function: Make, returns: customlib.Box, flows: []}
  - {package: customlib, type: Box, function: Size, flows: []}
";
    let py = "import factory
import external

def check():
    a = factory.Make()
    b = external.Make()
    sink(a.Size(src()))  # still
    sink(b.Size(src()))
";
    let factory = "def Make():\n    return unknown()\n";
    assert_described(
        "python",
        entries,
        &[("main.py", py), ("factory.py", factory)],
    );
    let go = "package app
import \"example.com/app/factory\"
import \"external\"
func check() {
    a := factory.Make()
    b := external.Make()
    sink(a.Size(src())) // still
    sink(b.Size(src()))
}
";
    let factory = "package factory\nfunc Make() Thing { return unknown() }\n";
    let entries = entries.replace("package: factory", "package: example.com/app/factory");
    assert_described(
        "go",
        &entries,
        &[GO_MOD, ("main.go", go), ("factory/lib.go", factory)],
    );
}

#[test]
fn a_method_can_return_another_library_type_in_a_two_pass_scan() {
    let entries = format!(
        "{BOX_MODELS}  - {{package: customlib, type: Store, function: Open, returns: Box, flows: []}}\n"
    );
    let py = "from customlib import Store

def check(store: Store):
    box = store.Open()
    box.Put(src())
    sink(box.Get())
    sink(box.Size())
";
    let go = "package app
import \"customlib\"
func check(store *customlib.Store) {
    box := store.Open()
    box.Put(src())
    sink(box.Get())
    sink(box.Size())
}
";
    let project = Project::new();
    for language in ["python", "go"] {
        project.write(&format!("vocab/{language}/a.yaml"), &models(&entries));
    }
    project.write("src/go.mod", GO_MOD.1);
    project.write("src/main.py", py);
    project.write("src/main.go", go);
    let expected = BTreeSet::from(["main.go:6".to_owned(), "main.py:6".to_owned()]);
    assert_eq!(project.reported(&["vocab"]), expected);
    for n in 0..octo_cli::scan::TWO_PASS_CFG_THRESHOLD {
        project.write(&format!("src/helper{n}.py"), "x = 1\n");
        project.write(&format!("src/helper{n}.go"), "package app\n");
    }
    assert_eq!(project.reported(&["vocab"]), expected);
}

/// These programs need a vocab, so they run here instead of in the coverage corpus. The type
/// of a field is currently lost across Python methods and across Go source files (#18, #279).
#[test]
fn gaps_where_another_method_or_file_gives_a_field_its_type() {
    let py = "import customlib

class Holder:
    def __init__(self):
        self.left = customlib.Box()
        self.right = customlib.Box()

    def check(self):
        self.left.Put(src())
        sink(self.left.Get())  #~ report, gap #18
        sink(self.right.Get())
";
    let go = "package app
func check(h Holder) {
    h.Left.Put(src())
    sink(h.Left.Get()) //~ report, gap #18
    sink(h.Right.Get())
}
";
    let holder = "package app
import \"customlib\"
type Holder struct { Left, Right *customlib.Box }
";
    assert_found("python", BOX_MODELS, &[("main.py", py)]);
    assert_found(
        "go",
        BOX_MODELS,
        &[GO_MOD, ("main.go", go), ("holder.go", holder)],
    );
}

#[test]
fn python_field_types_do_not_survive_mutation_through_another_name() {
    let code = "import customlib
import other

def replace(h):
    h.box = other.Box()

def check(h):
    h.box = customlib.Box()
    alias = h
    sink(h.box.Size(src()))
    alias.box = other.Box()
    sink(h.box.Size(src()))  # still
    h.box = customlib.Box()
    replace(h)
    sink(h.box.Size(src()))  # still
";
    assert_described("python", BOX_MODELS, &[("app.py", code)]);
}

#[test]
fn python_unpacking_does_not_give_each_element_the_container_type() {
    let code = "import customlib

def check():
    a, b = customlib.Make()
    sink(a.Size(src()))  # found
    sink(b.Size(src()))  # found
    a, b = customlib.Box(), customlib.Box()
    a.Put(src())
    sink(a.Get())  # found
    sink(b.Get())
";
    assert_found("python", BOX_MODELS, &[("app.py", code)]);
}

#[test]
fn methods_follow_the_same_type_returned_by_different_factories() {
    let entries = format!(
        "{BOX_MODELS}  - {{package: other, function: Make, returns: customlib.Box, flows: []}}\n"
    );
    let py = "import customlib
import other

def check(flag):
    if flag:
        x = customlib.Make()
    else:
        x = other.Make()
    x.Put(src())
    sink(x.Get())  # found
    sink(x.Size())
";
    let go = "package app
import \"customlib\"
import \"other\"
func check(flag bool) {
    x := customlib.Make()
    if flag { x = other.Make() }
    x.Put(src())
    sink(x.Get()) // found
    sink(x.Size())
}
";
    assert_found("python", &entries, &[("app.py", py)]);
    assert_found("go", &entries, &[GO_MOD, ("app.go", go)]);
}

#[test]
fn python_annotations_apply_to_each_initialization_and_to_imported_objects() {
    let py = "from customlib import Box, client
client: Box
sink(client.Size(src()))

def check(flag):
    x: Box
    if flag:
        x = get_left()
    else:
        x = get_right()
    x.Put(src())
    sink(x.Get())  # found
    sink(x.Size())
    x = unknown()
    sink(x.Size(src()))  # found
";
    assert_found("python", BOX_MODELS, &[("app.py", py)]);
}

#[test]
fn go_methods_follow_pointers_and_the_first_result_of_a_factory() {
    let go = "package app
import \"customlib\"
func check() {
    box, err := customlib.Make()
    box.Put(src())
    sink(box.Get()) // found
    sink(box.Size())
    sink(err.Size(src())) // found
    var local, other customlib.Box
    p := &local
    p.Put(src())
    sink(local.Get()) // found
    sink(other.Get())
}
";
    assert_found("go", BOX_MODELS, &[GO_MOD, ("app.go", go)]);
}

#[test]
fn python_default_arguments_keep_their_declared_type() {
    let py = "from customlib import Box

def check(box: Box = Box()):
    box.Put(src())
    sink(box.Get())  # found
    sink(box.Size())
";
    assert_found("python", BOX_MODELS, &[("app.py", py)]);
}

#[test]
fn python_finally_does_not_apply_one_exits_type_to_another() {
    let py = "from customlib import Box
import other

def check(flag):
    box = other.Box()
    try:
        if flag:
            return
        box = Box()
    finally:
        sink(box.Size(src()))  # found

def same(flag):
    box = Box()
    try:
        if flag:
            return
    finally:
        sink(box.Size(src()))
";
    assert_found("python", BOX_MODELS, &[("app.py", py)]);
}

/// A typo in a shared folder is a note, even if the scan is otherwise clean.
#[test]
fn unused_vocab_is_counted_and_listed_only_on_request() {
    for (language, file, code) in [
        ("python", "a.py", "import lib\nsink(lib.Count(src()))\n"),
        (
            "go",
            "a.go",
            "package a\nimport \"lib\"\nfunc F() { sink(lib.Count(src())) }\n",
        ),
    ] {
        let project = Project::new();
        project.write(&format!("src/{file}"), code);
        let path = format!("vocab/{language}/lib.yaml");
        project.write(&path, &models(
            "  - {package: lib, function: Count, flows: []}\n  - {package: lib, function: Coutn, flows: []}\n"
        ));
        let scan = |format, list| {
            let mut args = vec![
                "scan",
                "src",
                "--rules",
                "rules.yaml",
                "--vocab",
                "vocab",
                "--format",
                format,
            ];
            if list {
                args.push("--list-unused-vocab");
            }
            let out = project.run(&args);
            assert_eq!(
                out.status.code(),
                Some(0),
                "{language}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap()
        };
        for list in [false, true] {
            let text = scan("text", list);
            assert_eq!(text.matches("Unused vocab entries: 1").count(), 1, "{text}");
            let sarif: serde_json::Value = serde_json::from_str(&scan("sarif", list)).unwrap();
            let invocation = &sarif["runs"][0]["invocations"][0];
            assert_eq!(invocation["executionSuccessful"], true);
            let notes = invocation["toolExecutionNotifications"].as_array().unwrap();
            let messages = notes
                .iter()
                .filter(|note| note["level"] == "note")
                .map(|note| note["message"]["text"].as_str().unwrap())
                .collect::<Vec<_>>()
                .join("\n");
            assert_eq!(
                messages.matches("Unused vocab entries: 1").count(),
                1,
                "{messages}"
            );
            for output in [&text, &messages] {
                assert_eq!(output.contains("lib.Coutn"), list, "{output}");
                assert_eq!(output.contains(&format!("{path}:4")), list, "{output}");
                assert!(!output.contains("lib.Count"), "{output}");
            }
            let json: serde_json::Value = serde_json::from_str(&scan("json", list)).unwrap();
            let vocab = &json["vocab"];
            assert_eq!(vocab["unused_count"], 1, "{language}: {json}");
            if list {
                assert_eq!(
                    vocab["unused"],
                    serde_json::json!([{
                        "language": language, "function": "lib.Coutn", "file": path, "line": 4
                    }])
                );
            } else {
                assert!(vocab.get("unused").is_none());
            }
        }
    }
}

/// An override of a method can only apply if the receiver type itself is known.
#[test]
fn only_overridden_project_factories_supply_their_declared_return_type() {
    let entries =
        "  - {package: factory, function: Make, override: true, returns: customlib.Box, flows: []}
  - {package: factory, function: Other, returns: customlib.Box, flows: []}
  - {package: customlib, type: Box, function: Size, override: true, flows: []}
";
    let py = "import factory
def check():
    a = factory.Make()
    b = factory.Other()
    sink(a.Size(src()))
    sink(b.Size(src()))  # found
";
    let factory = "def Make(): return unknown()\ndef Other(): return unknown()\n";
    assert_found(
        "python",
        entries,
        &[("main.py", py), ("factory.py", factory)],
    );
    let go = "package app
import \"example.com/app/factory\"
func check() {
    a := factory.Make()
    b := factory.Other()
    sink(a.Size(src()))
    sink(b.Size(src())) // found
}
";
    let factory = "package factory\nfunc Make() Thing { return unknown() }\nfunc Other() Thing { return unknown() }\n";
    let entries = entries.replace("package: factory", "package: example.com/app/factory");
    assert_found(
        "go",
        &entries,
        &[GO_MOD, ("main.go", go), ("factory/lib.go", factory)],
    );
}

#[test]
fn overriding_a_go_method_keeps_the_note_for_undescribed_writes() {
    let project = Project::new();
    project.write(
        "src/app.go",
        "package app\nimport \"lib\"\nfunc f(b *lib.Box, x string) {\n b.Put(x)\n b.Get()\n}\n",
    );
    let entries = "  - {package: lib, type: Box, function: Put, flows: []}
  - {package: lib, type: Box, function: Get, flows: []}
";
    for flag in [false, true] {
        let entries = entries.replace("flows:", &format!("override: {flag}, flows:"));
        project.write("vocab/go/a.yaml", &models(&entries));
        assert_eq!(
            project.noted(&["--vocab", "vocab"]),
            BTreeSet::from(["app.go:4".into()]),
            "override: {flag}"
        );
    }
}

#[test]
fn overrides_keep_caller_fed_sinks_but_replace_returns_and_writes() {
    let project = Project::new();
    project.write("src/go.mod", GO_MOD.1);
    project.write(
        "src/codec.py",
        "def record(box, value, other):
    sink(value)
    sink(other)
    box.data = value
    return value
",
    );
    project.write(
        "src/codec/codec.go",
        "package codec
func Record(box *Box, value, other string) string {
    sink(value)
    sink(other)
    box.data = value
    return value
}
",
    );
    project.write(
        "src/main.py",
        "import codec
def check(box):
    sink(codec.record(box, src(), ''))
    sink(box.data)
",
    );
    project.write(
        "src/main.go",
        "package app
import \"example.com/app/codec\"
func check(box *codec.Box) {
    sink(codec.Record(box, src(), \"\"))
    sink(box.data)
}
",
    );
    let inside = BTreeSet::from(["codec.py:2".to_owned(), "codec/codec.go:3".to_owned()]);
    let mut all = inside.clone();
    all.extend(["main.py:3", "main.py:4", "main.go:4", "main.go:5"].map(str::to_owned));
    assert_eq!(project.reported(&[]), all);
    for (language, package, function) in [
        ("python", "codec", "record"),
        ("go", "example.com/app/codec", "Record"),
    ] {
        let entry = format!(
            "  - {{package: {package}, function: {function}, override: true, flows: []}}\n"
        );
        project.write(&format!("vocab/{language}/a.yaml"), &models(&entry));
    }
    assert_eq!(project.reported(&["vocab"]), inside);
}

#[test]
fn go_dot_import_overrides_respect_bindings_in_other_files_and_partial_effects() {
    let project = Project::new();
    project.write("src/go.mod", GO_MOD.1);
    project.write(
        "src/other.go",
        "package app\nfunc Count(s string) string { return s }\n",
    );
    project.write(
        "src/app.go",
        "package app
import . \"example.com/lib\"
func f(x string, y string) {
    sink(Count(src()))
    sink(Count(\"\"))
    Combine(x, y)
    Combine(x, \"\")
}
",
    );
    let entries = "  - {package: example.com/lib, function: Count, flows: []}
  - {package: example.com/lib, function: Combine, flows: []}
";
    for flag in [false, true] {
        let entries = entries.replace("flows:", &format!("override: {flag}, flows:"));
        project.write("vocab/go/a.yaml", &models(&entries));
        assert_eq!(
            project.reported(&["vocab"]),
            BTreeSet::from(["app.go:4".into()]),
            "override: {flag}"
        );
        assert_eq!(
            project.noted(&["--vocab", "vocab"]),
            BTreeSet::from(["app.go:6".into()]),
            "override: {flag}"
        );
    }
}
