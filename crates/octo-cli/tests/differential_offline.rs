use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_octoscanner")
}

/// The folder that Cargo keeps for the files of these tests. Unlike the temporary folder of the
/// system, it is not shared with other users.
fn scratch_folder() -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
}

#[test]
fn offline_differential_manifest_rules_and_buckets_pass() {
    let root = repo_root();
    let out = Command::new("python3")
        .current_dir(&root)
        .args([
            "scripts/run_three_way_differential.py",
            "--octoscanner-only",
            "--octoscanner-bin",
            bin_path(),
        ])
        .output()
        .expect("run scripts/run_three_way_differential.py --octoscanner-only");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "offline differential harness failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

/// A finding or degradation that `expectations.json` does not list must fail the harness, on
/// scans that expect no parity with the reference engines too.
#[test]
fn unlisted_findings_and_degradation_fail_the_offline_harness() {
    let broken = BrokenFile::new("unlisted");
    let (code, stderr) = harness_with("unlisted", |expectations| {
        listed(expectations, "exploit-me-track2", "documented_octo_extra").clear();
        broken.add_scan(expectations, json!([]));
    });
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("[exploit-me-track2] unlisted extra findings"),
        "{stderr}"
    );
    assert!(
        stderr.contains("[broken-file] unlisted analysis degradation"),
        "{stderr}"
    );
}

/// A folder with one Python file that does not parse. No target of the harness degrades by itself.
struct BrokenFile(PathBuf);

impl BrokenFile {
    fn new(label: &str) -> Self {
        let name = format!("octoscanner_{label}_{}_broken", std::process::id());
        let folder = scratch_folder().join(name);
        fs::create_dir_all(&folder).expect("create folder");
        let text = "import os\nos.system(request.GET.get('c'))\ndef broken(:\n";
        fs::write(folder.join("broken.py"), text).expect("write broken.py");
        Self(folder)
    }

    /// Adds a scan of the folder that lists these degradations.
    fn add_scan(&self, expectations: &mut Value, expected_degradation: Value) {
        let scans = expectations["scans"].as_array_mut().expect("scans");
        scans.push(json!({
            "id": "broken-file",
            "bucket": "C",
            "track": "track2_shared",
            "rules": "tests/differential/rules/track2_shared/python.yaml",
            "target": self.0,
            "expected_degradation": expected_degradation,
        }));
    }
}

impl Drop for BrokenFile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs the offline harness on an edited copy of `expectations.json`.
fn harness_with(label: &str, edit: impl FnOnce(&mut Value)) -> (Option<i32>, String) {
    let root = repo_root();
    let text = fs::read_to_string(root.join("tests/differential/expectations.json"))
        .expect("read expectations.json");
    let mut expectations: Value = serde_json::from_str(&text).expect("parse expectations.json");
    edit(&mut expectations);
    let path = scratch_folder().join(format!(
        "octoscanner_{label}_{}_expectations.json",
        std::process::id()
    ));
    fs::write(&path, expectations.to_string()).expect("write expectations copy");
    let out = Command::new("python3")
        .current_dir(&root)
        .args([
            "scripts/run_three_way_differential.py",
            "--octoscanner-only",
            "--octoscanner-bin",
            bin_path(),
            "--expectations",
        ])
        .arg(&path)
        .output()
        .expect("run scripts/run_three_way_differential.py --octoscanner-only");
    let _ = fs::remove_file(&path);
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn listed<'a>(expectations: &'a mut Value, id: &str, key: &str) -> &'a mut Vec<Value> {
    let scans = expectations["scans"].as_array_mut().expect("scans");
    let scan = scans.iter_mut().find(|s| s["id"] == id).expect(id);
    scan[key]
        .as_array_mut()
        .unwrap_or_else(|| panic!("{id} lists no {key}"))
}

/// A listed entry that no longer occurs would hide its return, so it fails the harness.
#[test]
fn listed_entries_that_no_longer_occur_fail_the_offline_harness() {
    let broken = BrokenFile::new("stale");
    let (code, stderr) = harness_with("stale", |expectations| {
        for (id, key) in [
            ("exploit-me-track2", "documented_octo_extra"),
            ("castle-c250-track2", "known_false_positives"),
        ] {
            listed(expectations, id, key)[0]["rule"] = "no-such-rule".into();
        }
        let stale = json!({"code": "NO_SUCH_CODE", "file": "broken.py", "reason": "a test"});
        broken.add_scan(expectations, json!([stale]));
    });
    assert_eq!(code, Some(1), "{stderr}");
    for stale in [
        "[exploit-me-track2] listed documented_octo_extra no longer reported",
        "[castle-c250-track2] listed known_false_positives no longer reported",
        "[broken-file] listed expected_degradation no longer reported",
    ] {
        assert!(stderr.contains(stale), "{stale}: {stderr}");
    }
}

#[test]
fn a_documented_extra_without_a_reason_fails_the_offline_harness() {
    let (code, stderr) = harness_with("reason", |expectations| {
        let entry = &mut listed(expectations, "exploit-me-track2", "documented_octo_extra")[0];
        entry.as_object_mut().expect("entry").remove("reason");
    });
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("every documented_octo_extra entry needs a reason"),
        "{stderr}"
    );
}
