//! Tells the program which commit it was built from, for `--version`.

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    let text = String::from_utf8(output.stdout).ok()?;
    (output.status.success() && !text.trim().is_empty()).then(|| text.trim().to_string())
}

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let mut version = env!("CARGO_PKG_VERSION").to_string();
    // A source archive has no commit. It can lie in the repository of another project, which then
    // does not track this file, or not at this place.
    let this_file = git(&["ls-files", "--full-name", "build.rs"]);
    if this_file.as_deref() == Some("crates/octo-cli/build.rs") {
        // Every commit, checkout and merge adds a line to this file.
        if let Some(log) = git(&["rev-parse", "--git-path", "logs/HEAD"]) {
            println!("cargo::rerun-if-changed={log}");
        }
        if let Some(commit) = git(&["rev-parse", "--short=7", "HEAD"]) {
            version += &format!(" ({commit})");
        }
    }
    println!("cargo::rustc-env=OCTOSCANNER_VERSION={version}");
}
