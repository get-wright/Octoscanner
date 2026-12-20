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
    let probes = [
        (
            "tests/differential/rules/track1_out_of_subset/insecure-use-printf-fn.yaml",
            "metavariable-comparison",
        ),
        (
            "tests/differential/rules/track1_out_of_subset/avoid-mark-safe.yaml",
            "pattern-not-inside",
        ),
        (
            "tests/differential/rules/track1_out_of_subset/tainted-sql-string.yaml",
            "metavariable-regex",
        ),
    ];

    for (rel, op) in probes {
        let out = Command::new(bin_path())
            .current_dir(&root)
            .args(["validate-rules", "--rules", rel])
            .output()
            .expect("run octoscanner validate-rules");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {rel}, stderr: {stderr}"
        );
        assert!(
            stderr.contains("E_UNSUPPORTED_OPERATOR"),
            "expected E_UNSUPPORTED_OPERATOR for {rel}, stderr: {stderr}"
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
            "--octoscanner",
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
