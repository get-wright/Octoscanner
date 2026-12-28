//! What is left of a report file when writing the new report fails.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

const OLD_REPORT: &str = "the report of the run before\n";

/// A project with one finding per call, and a folder that holds only the old report.
struct Project {
    root: PathBuf,
}

impl Project {
    fn with_findings(count: usize) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "octoscanner_report_output_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("out")).unwrap();
        fs::write(
            root.join("rules.yaml"),
            "rules:\n- id: call\n  languages: [python]\n  severity: ERROR\n  message: m\n  pattern: boom()\n",
        )
        .unwrap();
        fs::write(root.join("src/a.py"), "boom()\n".repeat(count)).unwrap();
        fs::write(root.join("out/report"), OLD_REPORT).unwrap();
        Self { root }
    }

    fn report(&self) -> PathBuf {
        self.root.join("out/report")
    }

    /// Runs `command` with a limit on the size of the files that it writes, which stands for a
    /// full disk: the write that crosses the limit fails.
    fn run_with_small_disk(&self, command: &str, format: &str, blocks: u32) -> Output {
        Command::new("sh")
            .arg("-c")
            // The signal that the limit sends would end the process before the write fails.
            .arg(format!("trap '' XFSZ; ulimit -f {blocks}; exec \"$@\""))
            .arg("sh")
            .arg(env!("CARGO_BIN_EXE_octoscanner"))
            .args([command, "--format", format, "--rules"])
            .arg(self.root.join("rules.yaml"))
            .arg("--output")
            .arg(self.report())
            .arg(self.root.join("src"))
            .output()
            .unwrap()
    }

    fn assert_old_report_is_all_there_is(&self, context: &str) {
        let names: Vec<_> = fs::read_dir(self.root.join("out"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["report"], "{context}");
        assert_eq!(
            fs::read_to_string(self.report()).unwrap(),
            OLD_REPORT,
            "{context}"
        );
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn assert_write_failed(output: &Output, command: &str, context: &str) {
    assert_eq!(output.status.code(), Some(2), "{context}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!("error: failed to write {command} output: File too large (os error 27)\n"),
        "{context}"
    );
}

/// `count` findings make a report that is written in `blocks`, the last one of which fails.
fn check_a_full_disk(count: usize, blocks: u32) {
    let project = Project::with_findings(count);
    for command in ["scan", "watch"] {
        for format in ["text", "json", "sarif"] {
            let context = format!("{command}, {format}");
            let output = project.run_with_small_disk(command, format, blocks);
            assert_write_failed(&output, command, &context);
            project.assert_old_report_is_all_there_is(&context);
        }
    }
}

/// The report is far larger than the buffer it goes through, and than the limit.
#[test]
fn the_old_report_stays_when_the_disk_fills_during_the_report() {
    check_a_full_disk(2000, 32);
}

/// The report is smaller than the buffer it goes through, so the only write is the last one.
#[test]
fn the_old_report_stays_when_the_last_write_fails() {
    check_a_full_disk(8, 0);
}

#[test]
fn a_special_file_that_is_full_is_reported() {
    if !Path::new("/dev/full").exists() {
        return;
    }
    let project = Project::with_findings(8);
    let output = Command::new(env!("CARGO_BIN_EXE_octoscanner"))
        .args(["scan", "--output", "/dev/full", "--rules"])
        .arg(project.root.join("rules.yaml"))
        .arg(project.root.join("src"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: failed to write scan output: No space left on device (os error 28)\n"
    );
}
