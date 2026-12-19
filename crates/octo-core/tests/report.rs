use octo_core::{
    ByteSpan, ExitCode, FileId, IncompleteClass, IncompleteCode, IncompleteCollector,
    IncompleteSiteKey, JSON_SCHEMA_VERSION, RawFinding, ReportHeader, RuleId, Severity,
    build_scan_report, classify_exit_code, render_human, render_json,
};
use rustc_hash::FxHashMap;
use std::collections::BTreeMap;

fn sample_header() -> ReportHeader {
    let mut grammars = BTreeMap::new();
    grammars.insert("python".to_string(), 15);
    ReportHeader {
        tool_version: "0.1.0".to_string(),
        grammar_versions: grammars,
        rule_count: 2,
    }
}

struct ReportMaps {
    file_paths: FxHashMap<FileId, String>,
    file_texts: FxHashMap<FileId, &'static str>,
    rule_names: FxHashMap<RuleId, String>,
}

fn maps() -> ReportMaps {
    let mut file_paths = FxHashMap::default();
    file_paths.insert(FileId(0), "a.py".to_string());
    file_paths.insert(FileId(1), "b.py".to_string());

    let mut file_texts = FxHashMap::default();
    file_texts.insert(FileId(0), "first()\nsecond()\n");
    file_texts.insert(FileId(1), "third()\n");

    let mut rule_names = FxHashMap::default();
    rule_names.insert(RuleId(0), "r-alpha".to_string());
    rule_names.insert(RuleId(1), "r-beta".to_string());

    ReportMaps {
        file_paths,
        file_texts,
        rule_names,
    }
}

#[test]
fn deduplicates_and_sorts_deterministically_independent_of_arrival_order() {
    let ReportMaps {
        file_paths,
        file_texts,
        rule_names,
    } = maps();

    let f_b = RawFinding {
        rule_id: RuleId(0),
        rule_name: "r-alpha".to_string(),
        severity: Severity::Info,
        message: "m".to_string(),
        file: FileId(1),
        rel_path: "b.py".to_string(),
        span: ByteSpan::new(0, 7),
    };
    let f_a1 = RawFinding {
        rule_id: RuleId(1),
        rule_name: "r-beta".to_string(),
        severity: Severity::Warning,
        message: "m".to_string(),
        file: FileId(0),
        rel_path: "a.py".to_string(),
        span: ByteSpan::new(8, 16),
    };
    let f_a0 = RawFinding {
        rule_id: RuleId(0),
        rule_name: "r-alpha".to_string(),
        severity: Severity::Error,
        message: "m".to_string(),
        file: FileId(0),
        rel_path: "a.py".to_string(),
        span: ByteSpan::new(0, 7),
    };

    let mut c1 = IncompleteCollector::new();
    let k_gap = IncompleteSiteKey::new(
        FileId(1),
        ByteSpan::new(0, 7),
        IncompleteCode::UnsupportedLanguageConstruct,
        None,
    );
    let k_deg = IncompleteSiteKey::new(
        FileId(0),
        ByteSpan::new(8, 12),
        IncompleteCode::SyntaxParseError,
        None,
    );
    let k_skip = IncompleteSiteKey::new(
        FileId(1),
        ByteSpan::new(0, 0),
        IncompleteCode::ExcludedByIgnoreOrVendor,
        None,
    );
    c1.record(k_gap);
    c1.record(k_gap); // duplicate site
    c1.record(k_skip);

    let mut c2 = IncompleteCollector::new();
    c2.record(k_deg);
    c2.record(k_gap); // duplicate across workers

    let r1 = build_scan_report(
        sample_header(),
        vec![f_b.clone(), f_a1.clone(), f_a0.clone(), f_a0.clone()],
        vec![c1.clone(), c2.clone()],
        &file_paths,
        &file_texts,
        &rule_names,
    );
    let r2 = build_scan_report(
        sample_header(),
        vec![f_a0, f_b, f_a1],
        vec![c2, c1],
        &file_paths,
        &file_texts,
        &rule_names,
    );

    let mut j1 = Vec::new();
    let mut j2 = Vec::new();
    render_json(&r1, &mut j1).unwrap();
    render_json(&r2, &mut j2).unwrap();
    assert_eq!(j1, j2);

    assert_eq!(r1.schema_version, JSON_SCHEMA_VERSION);
    assert_eq!(r1.findings.len(), 3);
    assert_eq!(r1.findings[0].file, "a.py");
    assert_eq!(r1.findings[0].start_line, 1);
    assert_eq!(r1.findings[0].start_col, 1);
    assert_eq!(r1.findings[1].start_line, 2);
    assert_eq!(r1.findings[2].file, "b.py");

    assert!(!r1.completeness.complete);
    assert!(r1.completeness.has_degradation);
    assert_eq!(
        r1.completeness.summary.degradation,
        BTreeMap::from([("SYNTAX_PARSE_ERROR".to_string(), 1)])
    );
    assert_eq!(
        r1.completeness.summary.precision_gap,
        BTreeMap::from([("UNSUPPORTED_LANGUAGE_CONSTRUCT".to_string(), 1)])
    );
    assert_eq!(
        r1.completeness.summary.skipped_scope,
        BTreeMap::from([("EXCLUDED_BY_IGNORE_OR_VENDOR".to_string(), 1)])
    );
    assert_eq!(r1.completeness.summary.degradation_total(), 1);
    assert_eq!(r1.completeness.summary.precision_gap_total(), 1);
    assert_eq!(r1.completeness.summary.skipped_scope_total(), 1);
    assert_eq!(
        r1.completeness.diagnostics[0].class,
        IncompleteClass::AnalysisDegradation
    );
    assert_eq!(
        r1.completeness.diagnostics[1].class,
        IncompleteClass::PrecisionTierGap
    );

    let mut compact = Vec::new();
    render_human(&r1, false, &mut compact).unwrap();
    let compact_str = String::from_utf8(compact).unwrap();
    assert!(compact_str.contains("Analysis degradation: 1"));
    assert!(compact_str.contains("Precision-tier gap: 1"));
    assert!(!compact_str.contains("(8..12)"));

    let mut verbose = Vec::new();
    render_human(&r1, true, &mut verbose).unwrap();
    let verbose_str = String::from_utf8(verbose).unwrap();
    assert!(verbose_str.contains("(8..12)"));
    assert!(verbose_str.contains("(0..7)"));
}

#[test]
fn exit_codes_honor_adr_0003() {
    let ReportMaps {
        file_paths,
        file_texts,
        rule_names,
    } = maps();

    // Clean scan.
    let clean = build_scan_report(
        sample_header(),
        vec![],
        vec![],
        &file_paths,
        &file_texts,
        &rule_names,
    );
    assert_eq!(classify_exit_code(&clean, false), ExitCode::Clean);
    assert_eq!(classify_exit_code(&clean, true), ExitCode::Clean);

    // Routine precision-tier gap only.
    let mut gap_col = IncompleteCollector::new();
    gap_col.record(IncompleteSiteKey::new(
        FileId(0),
        ByteSpan::new(0, 4),
        IncompleteCode::UnsupportedLanguageConstruct,
        None,
    ));
    let gap_only = build_scan_report(
        sample_header(),
        vec![],
        vec![gap_col],
        &file_paths,
        &file_texts,
        &rule_names,
    );
    assert_eq!(classify_exit_code(&gap_only, false), ExitCode::Clean);
    assert_eq!(
        classify_exit_code(&gap_only, true),
        ExitCode::AnalysisDegradation
    );

    // Analysis degradation with zero findings -> exit 3.
    let mut deg_col = IncompleteCollector::new();
    deg_col.record(IncompleteSiteKey::new(
        FileId(0),
        ByteSpan::new(0, 4),
        IncompleteCode::MatchStateBudgetExceeded,
        Some(RuleId(0)),
    ));
    let deg_only = build_scan_report(
        sample_header(),
        vec![],
        vec![deg_col.clone()],
        &file_paths,
        &file_texts,
        &rule_names,
    );
    assert_eq!(
        classify_exit_code(&deg_only, false),
        ExitCode::AnalysisDegradation
    );

    // Findings take precedence over Analysis degradation -> exit 1.
    let with_finding = build_scan_report(
        sample_header(),
        vec![RawFinding {
            rule_id: RuleId(0),
            rule_name: "r-alpha".to_string(),
            severity: Severity::Error,
            message: "m".to_string(),
            file: FileId(0),
            rel_path: "a.py".to_string(),
            span: ByteSpan::new(0, 7),
        }],
        vec![deg_col],
        &file_paths,
        &file_texts,
        &rule_names,
    );
    assert_eq!(classify_exit_code(&with_finding, false), ExitCode::Findings);
    assert_eq!(classify_exit_code(&with_finding, true), ExitCode::Findings);
}
