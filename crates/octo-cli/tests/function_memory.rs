//! A function that needs too much memory ends early and is reported. Everything else is analysed
//! in full, and the report is the same on every run.

use serde_json::Value;
use std::fmt::Write;
use std::fs;
use std::process::Command;

/// Adds `sources` sources to one variable, which then holds all of them at once.
fn function(name: &str, sources: usize) -> String {
    let mut code = format!("def {name}(x):\n    a = src()\n    sink(a)\n");
    for _ in 0..sources {
        writeln!(code, "    if x:\n        a = a + src()").unwrap();
    }
    code + "    sink(a)\n"
}

fn scan(dir: &std::path::Path, args: &[&str]) -> (Option<i32>, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_octoscanner"))
        .args(["scan", "--format", "json", "--rules"])
        .arg(dir.join("rules.yaml"))
        .args(args)
        .arg(dir.join("code"))
        .output()
        .unwrap();
    let report = serde_json::from_slice(&output.stdout).unwrap();
    (output.status.code(), report)
}

#[test]
fn a_function_that_needs_too_much_memory_ends_early_and_is_reported() {
    let dir = std::env::temp_dir().join(format!("octoscanner_memory_{}", std::process::id()));
    fs::create_dir_all(dir.join("code")).unwrap();
    fs::write(
        dir.join("rules.yaml"),
        "rules: [{id: r, languages: [python], severity: ERROR, message: m, mode: taint, \
         pattern-sources: [{pattern: src()}], pattern-sinks: [{pattern: sink(...)}]}]",
    )
    .unwrap();
    let large = function("large", 1800);
    let last_line = large.lines().count() as u64;
    fs::write(dir.join("code/large.py"), &large).unwrap();
    fs::write(dir.join("code/other.py"), function("other", 300)).unwrap();

    let (exit, report) = scan(&dir, &["--jobs", "1"]);
    let places: Vec<(&str, u64)> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            let file = finding["file"].as_str().unwrap();
            let name = file.rsplit('/').next().unwrap();
            (name, finding["start_line"].as_u64().unwrap())
        })
        .collect();
    // The sink before the end is found, the one after it is lost.
    assert!(places.contains(&("large.py", 3)), "{places:?}");
    assert!(!places.contains(&("large.py", last_line)), "{places:?}");
    assert!(places.contains(&("other.py", 3)), "{places:?}");
    assert!(places.contains(&("other.py", 604)), "{places:?}");
    let notes = report["completeness"]["diagnostics"].as_array().unwrap();
    let ended: Vec<&str> = notes
        .iter()
        .filter(|note| note["code"] == "LOCAL_FIXPOINT_BUDGET_EXCEEDED")
        .map(|note| note["file"].as_str().unwrap())
        .collect();
    assert_eq!(ended.len(), 1, "{notes:?}");
    assert!(ended[0].ends_with("large.py"));
    assert_eq!(exit, Some(1));

    assert_eq!(scan(&dir, &["--jobs", "4"]), (exit, report));
    fs::remove_dir_all(&dir).unwrap();
}
