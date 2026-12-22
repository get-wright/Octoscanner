use serde_json::Value;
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

#[test]
fn track1_out_of_subset_rules_fail_closed_with_e_unsupported_operator() {
    let root = repo_root();
    let exp_path = root.join("tests/differential/expectations.json");
    let expectations: Value =
        serde_json::from_str(&fs::read_to_string(&exp_path).expect("read expectations.json"))
            .expect("parse expectations.json");
    let probes = expectations["out_of_subset_probes"]
        .as_array()
        .expect("out_of_subset_probes array");
    assert!(
        !probes.is_empty(),
        "expected at least one out-of-subset probe"
    );

    for probe in probes {
        let rel = probe["rule_file"].as_str().expect("rule_file");
        let expected_exit = probe["expected_exit_code"]
            .as_i64()
            .expect("expected_exit_code") as i32;
        let expected_err = probe["expected_error_code"]
            .as_str()
            .expect("expected_error_code");
        let op = probe["operator"].as_str().expect("operator");

        let out = Command::new(bin_path())
            .current_dir(&root)
            .args(["validate-rules", "--rules", rel])
            .output()
            .expect("run octoscanner validate-rules");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(expected_exit),
            "expected exit {expected_exit} for {rel}, stderr: {stderr}"
        );
        assert!(
            stderr.contains(expected_err),
            "expected {expected_err} for {rel}, stderr: {stderr}"
        );
        assert!(
            stderr.contains(op),
            "expected offending operator `{op}` in stderr for {rel}, stderr: {stderr}"
        );
    }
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
    let root = repo_root();
    let text = fs::read_to_string(root.join("tests/differential/expectations.json"))
        .expect("read expectations.json");
    let mut expectations: Value = serde_json::from_str(&text).expect("parse expectations.json");
    let scan = |expectations: &mut Value, id: &str, key: &str| -> Vec<Value> {
        let scans = expectations["scans"].as_array_mut().expect("scans");
        let scan = scans.iter_mut().find(|s| s["id"] == id).expect(id);
        let removed = scan.as_object_mut().expect(id).remove(key);
        removed
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_else(|| panic!("{id} lists no {key}"))
    };
    scan(
        &mut expectations,
        "exploit-me-track2",
        "documented_octo_extra",
    );
    scan(
        &mut expectations,
        "juliet-track1-gets",
        "expected_degradation",
    );

    let path = std::env::temp_dir().join(format!(
        "octoscanner_unlisted_{}_expectations.json",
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

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("[exploit-me-track2] unlisted extra findings"),
        "{stderr}"
    );
    assert!(
        stderr.contains("[juliet-track1-gets] unlisted analysis degradation"),
        "{stderr}"
    );
}

/// Runs the offline harness on an edited copy of `expectations.json`.
fn harness_with(label: &str, edit: impl FnOnce(&mut Value)) -> (Option<i32>, String) {
    let root = repo_root();
    let text = fs::read_to_string(root.join("tests/differential/expectations.json"))
        .expect("read expectations.json");
    let mut expectations: Value = serde_json::from_str(&text).expect("parse expectations.json");
    edit(&mut expectations);
    let path = std::env::temp_dir().join(format!(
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
    let (code, stderr) = harness_with("stale", |expectations| {
        for (id, key) in [
            ("exploit-me-track2", "documented_octo_extra"),
            ("castle-c250-track2", "known_false_positives"),
        ] {
            listed(expectations, id, key)[0]["rule"] = "no-such-rule".into();
        }
        listed(expectations, "juliet-track1-gets", "expected_degradation")[0]["code"] =
            "NO_SUCH_CODE".into();
    });
    assert_eq!(code, Some(1), "{stderr}");
    for stale in [
        "[exploit-me-track2] listed documented_octo_extra no longer reported",
        "[castle-c250-track2] listed known_false_positives no longer reported",
        "[juliet-track1-gets] listed expected_degradation no longer reported",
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
