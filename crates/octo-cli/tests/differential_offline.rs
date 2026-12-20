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
