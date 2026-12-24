//! Scans the small programs in `tests/coverage/` through the `octoscanner` binary and compares the
//! reported lines with the right answers stored beside them. `tests/coverage/README.md` describes
//! the format, the known gaps, and how to run a selection.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Runs only the programs with a gap of this issue number, or with this text in their name.
const SELECT: &str = "OCTOSCANNER_COVERAGE";
/// Runs another build of the scanner.
const BINARY: &str = "OCTOSCANNER_COVERAGE_BIN";

const LANGUAGES: [&str; 4] = ["python", "go", "c", "cpp"];

/// The rule of a program that has none of its own.
const TAINT_RULE: &str = "\
mode: taint
pattern-sources: [{pattern: src(...)}, {pattern: nsrc(...)}]
pattern-sinks: [{pattern: sink(...)}]
";

/// File and line inside one program.
type Place = (String, u64);

/// The right answer for a line that the scanner reports, or has to report.
#[derive(Debug, PartialEq)]
struct Answer {
    must_be_reported: bool,
    /// Why the scanner gets the line wrong today, as written in the marker.
    gap: Option<String>,
}

#[derive(Debug, Default)]
struct Program {
    name: String,
    /// Where the program starts, for messages.
    at: String,
    files: Vec<(String, String)>,
    rule: Option<String>,
    /// Lines without an answer must not be reported.
    answers: BTreeMap<Place, Answer>,
}

impl Program {
    fn gaps(&self) -> impl Iterator<Item = &str> {
        self.answers.values().filter_map(|a| a.gap.as_deref())
    }

    fn is_selected(&self, selection: &str) -> bool {
        match selection.parse::<u32>() {
            Ok(issue) => self.gaps().any(|gap| issues(gap).contains(&issue)),
            Err(_) => self.name.contains(selection),
        }
    }
}

/// The issue numbers in a gap such as `#25 #30`.
fn issues(gap: &str) -> Vec<u32> {
    let numbers = gap.split(' ').map_while(|word| word.strip_prefix('#'));
    numbers.filter_map(|number| number.parse().ok()).collect()
}

/// Reads a marker: `report`, `report, gap <why>` or `clean, gap <why>`.
fn parse_answer(marker: &str) -> Result<Answer, String> {
    let (answer, gap) = match marker.split_once(", gap ") {
        Some((answer, gap)) => (answer, Some(gap.trim())),
        None => (marker, None),
    };
    let must_be_reported = match (answer, gap) {
        ("report", _) => true,
        ("clean", Some(_)) => false,
        _ => return Err(format!("`{marker}` is not an answer")),
    };
    if let Some(gap) = gap {
        let has_reason = ["not-planned: ", "no-issue: "]
            .iter()
            .any(|kind| gap.strip_prefix(kind).is_some_and(|why| !why.is_empty()));
        if !has_reason && issues(gap).len() != gap.split(' ').count() {
            return Err(format!("`{gap}` names no issue and gives no reason"));
        }
    }
    Ok(Answer {
        must_be_reported,
        gap: gap.map(str::to_string),
    })
}

/// Reads the programs of one text file. `text` starts with a description of its theme.
fn parse(language: &str, path: &str, text: &str) -> Vec<Program> {
    let (marker, main_file) = match language {
        "python" => ("#~", "a.py"),
        "go" => ("//~", "a.go"),
        "c" => ("//~", "a.c"),
        _ => ("//~", "a.cc"),
    };
    let mut programs: Vec<Program> = Vec::new();
    let mut file = main_file;
    for (index, line) in text.lines().enumerate() {
        let at = format!("{path}:{}", index + 1);
        if let Some(name) = line.strip_prefix("=== ") {
            file = main_file;
            programs.push(Program {
                name: format!("{language}/{name}"),
                at,
                ..Program::default()
            });
            continue;
        }
        let Some(program) = programs.last_mut() else {
            continue;
        };
        if let Some(name) = line.strip_prefix("--- ") {
            file = name;
            if file != "rule" {
                program.files.push((file.to_string(), String::new()));
            }
            continue;
        }
        if file == "rule" {
            let rule = program.rule.get_or_insert_default();
            rule.push_str(line);
            rule.push('\n');
            continue;
        }
        if program.files.is_empty() {
            program.files.push((file.to_string(), String::new()));
        }
        let (name, content) = program.files.last_mut().unwrap();
        let (code, answer) = match line.split_once(marker) {
            Some((code, answer)) => (code.trim_end(), Some(answer.trim())),
            None => (line, None),
        };
        content.push_str(code);
        content.push('\n');
        if let Some(answer) = answer {
            let answer = parse_answer(answer).unwrap_or_else(|e| panic!("{at}: {e}"));
            let place = (name.clone(), content.lines().count() as u64);
            program.answers.insert(place, answer);
        }
    }
    programs
}

fn programs(language: &str) -> Vec<Program> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let folder = Path::new("tests/coverage").join(language);
    let entries = fs::read_dir(root.join(&folder)).unwrap();
    let mut names: Vec<_> = entries.map(|entry| entry.unwrap().file_name()).collect();
    names.sort();
    let mut all = Vec::new();
    for name in names {
        let path = folder.join(name);
        let text = fs::read_to_string(root.join(&path)).unwrap();
        all.extend(parse(language, path.to_str().unwrap(), &text));
    }
    let mut seen = BTreeSet::new();
    for program in &all {
        assert!(
            seen.insert(&program.name),
            "{}: {} exists twice",
            program.at,
            program.name
        );
    }
    all
}

/// The reported lines, or why the scanner refused the rule.
fn scan(language: &str, program: &Program, dir: &Path) -> Result<BTreeSet<Place>, String> {
    let source = dir.join("source");
    for (name, content) in &program.files {
        let path = source.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
    let rule = program.rule.as_deref().unwrap_or(TAINT_RULE);
    let body: String = rule.lines().map(|line| format!("    {line}\n")).collect();
    let rules = dir.join("rules.yaml");
    let head = "rules:\n  - id: coverage\n    message: found\n    severity: ERROR\n";
    fs::write(&rules, format!("{head}    languages: [{language}]\n{body}")).unwrap();

    let binary = std::env::var_os(BINARY).unwrap_or(env!("CARGO_BIN_EXE_octoscanner").into());
    let output = Command::new(binary)
        .args(["scan", "--format", "json", "--jobs", "1", "--timeout", "60"])
        .args(["--no-gitignore", "--include-tests"])
        .args(["--goos", "linux", "--goarch", "amd64", "--rules"])
        .arg(&rules)
        .arg(&source)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    match output.status.code() {
        Some(0 | 1 | 3) => {}
        Some(2) => return Err(stderr.trim().to_string()),
        _ => panic!("{}: {}: {stderr}", program.at, output.status),
    }
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let findings = report["findings"].as_array().unwrap().iter();
    Ok(findings
        .map(|finding| {
            let file = Path::new(finding["file"].as_str().unwrap());
            let file = file.strip_prefix(&source).unwrap_or(file);
            let line = finding["start_line"].as_u64().unwrap();
            (file.to_str().unwrap().to_string(), line)
        })
        .collect())
}

/// What is wrong with the result, one entry for each line of the program.
fn compare(program: &Program, result: Result<BTreeSet<Place>, String>) -> Vec<String> {
    let mut problems = Vec::new();
    let reported = result.unwrap_or_else(|refusal| {
        // A rule that uses a missing feature finds nothing, which has to be a known gap.
        if program.gaps().next().is_none() {
            problems.push(format!("the rule was refused: {refusal}"));
        }
        BTreeSet::new()
    });
    let places: BTreeSet<&Place> = reported.iter().chain(program.answers.keys()).collect();
    for place in places {
        let is_reported = reported.contains(place);
        let answer = program.answers.get(place);
        let must_be_reported = answer.is_some_and(|a| a.must_be_reported);
        let gap = answer.and_then(|a| a.gap.as_deref());
        let problem = match (must_be_reported, gap, is_reported) {
            (true, None, false) => "must be reported, and is not".to_string(),
            (false, None, true) => "must not be reported, and is".to_string(),
            (true, Some(gap), true) => {
                format!("is now reported. Remove `, gap {gap}` from the marker of this line")
            }
            (false, Some(gap), false) => {
                format!("is no longer reported. Remove the marker `clean, gap {gap}`")
            }
            _ => continue,
        };
        problems.push(format!("{} line {} {problem}", place.0, place.1));
    }
    let title = |problem| format!("{} ({}): {problem}", program.name, program.at);
    problems.into_iter().map(title).collect()
}

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Each program gets a scan of its own, so that none can influence another.
fn check(language: &str) {
    let selection = std::env::var(SELECT).unwrap_or_default();
    let selected = |language| {
        let mut programs = programs(language);
        programs.retain(|program| program.is_selected(&selection));
        programs
    };
    let programs = selected(language);
    assert!(
        !programs.is_empty() || LANGUAGES.iter().any(|other| !selected(other).is_empty()),
        "{SELECT}={selection} selects no program"
    );

    let name = format!("octoscanner_coverage_{language}_{}", std::process::id());
    let temp = TempDir(std::env::temp_dir().join(name));
    let mut problems = Vec::new();
    for (index, program) in programs.iter().enumerate() {
        let result = scan(language, program, &temp.0.join(index.to_string()));
        problems.extend(compare(program, result));
    }

    let gaps = programs.iter().filter(|p| p.gaps().next().is_some());
    println!(
        "{language}: {} programs, {} with a known gap",
        programs.len(),
        gaps.count()
    );
    assert!(
        problems.is_empty(),
        "{} results differ from the answers in tests/coverage:\n{}",
        problems.len(),
        problems.join("\n")
    );
}

/// A limit cuts the syntax tree off somewhere, and every place in the scanner has to cope with what is
/// left.
#[test]
fn no_syntax_limit_breaks_a_scan() {
    let name = format!("octoscanner_coverage_limits_{}", std::process::id());
    let temp = TempDir(std::env::temp_dir().join(name));
    let rules = temp.0.join("rules.yaml");
    for (index, program) in programs("c").iter().chain(&programs("cpp")).enumerate() {
        for (name, content) in &program.files {
            let path = temp.0.join("source").join(index.to_string()).join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }
    }
    let rule: String = TAINT_RULE
        .lines()
        .map(|line| format!("    {line}\n"))
        .collect();
    let head = "rules:\n  - id: coverage\n    message: found\n    severity: ERROR\n";
    fs::write(&rules, format!("{head}    languages: [c, cpp]\n{rule}")).unwrap();
    for depth in 1..=10 {
        let output = Command::new(env!("CARGO_BIN_EXE_octoscanner"))
            .args(["scan", "--max-syntax-depth", &depth.to_string(), "--rules"])
            .arg(&rules)
            .arg(temp.0.join("source"))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            matches!(output.status.code(), Some(0 | 1 | 3)) && !stderr.contains("panicked"),
            "depth {depth}: {}: {stderr}",
            output.status
        );
    }
}

#[test]
fn python() {
    check("python");
}

#[test]
fn go() {
    check("go");
}

#[test]
fn c() {
    check("c");
}

#[test]
fn cpp() {
    check("cpp");
}
