use octo_core::{
    ByteSpan, ExitCode, FileId, IncompleteClass, IncompleteCode, IncompleteCollector,
    IncompleteSiteKey, JSON_SCHEMA_VERSION, RawFinding, RawTraceStep, ReportHeader, RuleDescriptor,
    RuleId, SARIF_SCHEMA_URI, Severity, TraceStepKind, build_scan_report, classify_exit_code,
    render_human, render_json, render_sarif,
};
use rustc_hash::FxHashMap;
use serde_json::Value;
use std::collections::BTreeMap;

fn sample_header() -> ReportHeader {
    let mut grammars = BTreeMap::new();
    grammars.insert("python".to_string(), 15);
    ReportHeader {
        tool_version: "0.1.0".to_string(),
        grammar_versions: grammars,
        rule_count: 2,
        rules_with_unapplied_fix: 0,
        rules: vec![
            RuleDescriptor {
                id: "r-beta".to_string(),
                short_description: "Beta rule".to_string(),
                default_level: Severity::Warning,
            },
            RuleDescriptor {
                id: "r-alpha".to_string(),
                short_description: "Alpha rule".to_string(),
                default_level: Severity::High,
            },
        ],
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
        trace: Vec::new(),
    };
    let f_a1 = RawFinding {
        rule_id: RuleId(1),
        rule_name: "r-beta".to_string(),
        severity: Severity::Warning,
        message: "m".to_string(),
        file: FileId(0),
        rel_path: "a.py".to_string(),
        span: ByteSpan::new(8, 16),
        trace: Vec::new(),
    };
    let f_a0 = RawFinding {
        rule_id: RuleId(0),
        rule_name: "r-alpha".to_string(),
        severity: Severity::Error,
        message: "m".to_string(),
        file: FileId(0),
        rel_path: "a.py".to_string(),
        span: ByteSpan::new(0, 7),
        trace: Vec::new(),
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
            trace: Vec::new(),
        }],
        vec![deg_col],
        &file_paths,
        &file_texts,
        &rule_names,
    );
    assert_eq!(classify_exit_code(&with_finding, false), ExitCode::Findings);
    assert_eq!(classify_exit_code(&with_finding, true), ExitCode::Findings);
}

#[test]
fn sarif_2_1_0_maps_rules_results_codeflows_and_completeness_notifications() {
    let ReportMaps {
        file_paths,
        file_texts,
        rule_names,
    } = maps();

    let f_with_trace = RawFinding {
        rule_id: RuleId(0),
        rule_name: "r-alpha".to_string(),
        severity: Severity::Critical,
        message: "Tainted flow".to_string(),
        file: FileId(1),
        rel_path: "b.py".to_string(),
        span: ByteSpan::new(0, 7),
        trace: vec![
            RawTraceStep {
                kind: TraceStepKind::Source,
                file: FileId(0),
                rel_path: "a.py".to_string(),
                span: ByteSpan::new(0, 7),
                message: "Untrusted source".to_string(),
            },
            RawTraceStep {
                kind: TraceStepKind::Sink,
                file: FileId(1),
                rel_path: "b.py".to_string(),
                span: ByteSpan::new(0, 7),
                message: "Dangerous sink".to_string(),
            },
        ],
    };
    let f_structural = RawFinding {
        rule_id: RuleId(1),
        rule_name: "r-beta".to_string(),
        severity: Severity::Low,
        message: "Structural hit".to_string(),
        file: FileId(0),
        rel_path: "a.py".to_string(),
        span: ByteSpan::new(8, 16),
        trace: Vec::new(),
    };

    let mut collector = IncompleteCollector::new();
    collector.record(IncompleteSiteKey::new(
        FileId(0),
        ByteSpan::new(2, 5),
        IncompleteCode::SyntaxParseError,
        None,
    ));
    collector.record(IncompleteSiteKey::new(
        FileId(0),
        ByteSpan::new(0, 7),
        IncompleteCode::SourceReadError,
        None,
    ));
    collector.record(IncompleteSiteKey::new(
        FileId(1),
        ByteSpan::new(0, 4),
        IncompleteCode::UnsupportedLanguageConstruct,
        None,
    ));
    collector.record(IncompleteSiteKey::new(
        FileId(1),
        ByteSpan::new(4, 7),
        IncompleteCode::UnsupportedLanguageConstruct,
        None,
    ));
    collector.record(IncompleteSiteKey::new(
        FileId(1),
        ByteSpan::new(0, 0),
        IncompleteCode::ExcludedByIgnoreOrVendor,
        None,
    ));

    let report = build_scan_report(
        sample_header(),
        vec![f_with_trace, f_structural],
        vec![collector],
        &file_paths,
        &file_texts,
        &rule_names,
    );

    let mut compact_bytes = Vec::new();
    render_sarif(&report, false, &mut compact_bytes).unwrap();
    let sarif: Value = serde_json::from_slice(&compact_bytes).unwrap();

    assert_eq!(sarif["$schema"], SARIF_SCHEMA_URI);
    assert_eq!(sarif["version"], "2.1.0");

    let run = &sarif["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "octoscanner");
    assert_eq!(run["tool"]["driver"]["version"], "0.1.0");

    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 2);
    // Rules must be sorted deterministically by id.
    assert_eq!(rules[0]["id"], "r-alpha");
    assert_eq!(rules[0]["shortDescription"]["text"], "Alpha rule");
    assert_eq!(rules[0]["defaultConfiguration"]["level"], "error");
    assert_eq!(rules[1]["id"], "r-beta");
    assert_eq!(rules[1]["shortDescription"]["text"], "Beta rule");
    assert_eq!(rules[1]["defaultConfiguration"]["level"], "warning");

    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);

    // First sorted result is a.py (structural, no codeFlows, LOW -> "note").
    assert_eq!(results[0]["ruleId"], "r-beta");
    assert_eq!(results[0]["level"], "note");
    assert_eq!(results[0]["message"]["text"], "Structural hit");
    assert!(results[0].get("codeFlows").is_none());
    let r0_region = &results[0]["locations"][0]["physicalLocation"]["region"];
    assert_eq!(r0_region["startLine"], 2);
    assert_eq!(r0_region["startColumn"], 1);
    assert_eq!(r0_region["endLine"], 2);
    assert_eq!(r0_region["endColumn"], 9);
    assert_eq!(r0_region["byteOffset"], 8);
    assert_eq!(r0_region["byteLength"], 8);

    // Second sorted result is b.py (with trace -> codeFlows, CRITICAL -> "error").
    assert_eq!(results[1]["ruleId"], "r-alpha");
    assert_eq!(results[1]["level"], "error");
    let tf_locs = results[1]["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    assert_eq!(tf_locs.len(), 2);
    assert_eq!(tf_locs[0]["kinds"][0], "source");
    assert_eq!(
        tf_locs[0]["location"]["physicalLocation"]["artifactLocation"]["uri"],
        "a.py"
    );
    assert_eq!(
        tf_locs[0]["location"]["message"]["text"],
        "Untrusted source"
    );
    assert_eq!(tf_locs[1]["kinds"][0], "sink");
    assert_eq!(
        tf_locs[1]["location"]["physicalLocation"]["artifactLocation"]["uri"],
        "b.py"
    );

    // Invocations: 2 individual degradations + 1 precision-gap summary + 1 skipped-scope summary.
    let inv = &run["invocations"][0];
    assert_eq!(inv["executionSuccessful"], false);
    let notifs = inv["toolExecutionNotifications"].as_array().unwrap();
    assert_eq!(notifs.len(), 4);
    assert_eq!(notifs[0]["descriptor"]["id"], "SOURCE_READ_ERROR");
    assert_eq!(notifs[0]["level"], "error");
    assert_eq!(
        notifs[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "a.py"
    );
    assert_eq!(notifs[1]["descriptor"]["id"], "SYNTAX_PARSE_ERROR");
    assert_eq!(notifs[1]["level"], "warning");
    assert_eq!(notifs[2]["descriptor"]["id"], "PRECISION_TIER_GAP_SUMMARY");
    assert_eq!(notifs[2]["level"], "note");
    assert!(
        notifs[2]["message"]["text"]
            .as_str()
            .unwrap()
            .contains("UNSUPPORTED_LANGUAGE_CONSTRUCT=2")
    );
    assert!(
        !notifs[2]["message"]["text"]
            .as_str()
            .unwrap()
            .contains("EXCLUDED_BY_IGNORE_OR_VENDOR")
    );
    assert_eq!(notifs[3]["descriptor"]["id"], "SKIPPED_SCOPE_SUMMARY");
    assert_eq!(notifs[3]["level"], "note");
    assert!(
        notifs[3]["message"]["text"]
            .as_str()
            .unwrap()
            .contains("EXCLUDED_BY_IGNORE_OR_VENDOR=1")
    );

    // JSON v1.0 header must NOT include SARIF-only `rules` field.
    let mut json_bytes = Vec::new();
    render_json(&report, &mut json_bytes).unwrap();
    let json_val: Value = serde_json::from_slice(&json_bytes).unwrap();
    assert!(json_val["header"].get("rules").is_none());

    // Pure SkippedScope must NOT emit PRECISION_TIER_GAP_SUMMARY.
    let mut skip_only_col = IncompleteCollector::new();
    skip_only_col.record(IncompleteSiteKey::new(
        FileId(1),
        ByteSpan::new(0, 0),
        IncompleteCode::ExcludedByIgnoreOrVendor,
        None,
    ));
    let skip_only_report = build_scan_report(
        sample_header(),
        vec![],
        vec![skip_only_col],
        &file_paths,
        &file_texts,
        &rule_names,
    );
    let mut skip_sarif_bytes = Vec::new();
    render_sarif(&skip_only_report, false, &mut skip_sarif_bytes).unwrap();
    let skip_sarif: Value = serde_json::from_slice(&skip_sarif_bytes).unwrap();
    let skip_notifs = skip_sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    assert_eq!(skip_notifs.len(), 1);
    assert_eq!(skip_notifs[0]["descriptor"]["id"], "SKIPPED_SCOPE_SUMMARY");

    // Synthetic `<file:N>` degradation path omits `locations` rather than emitting an invalid URI.
    let mut synth_col = IncompleteCollector::new();
    synth_col.record(IncompleteSiteKey::new(
        FileId(99),
        ByteSpan::new(0, 0),
        IncompleteCode::ScanTimeoutExceeded,
        None,
    ));
    let synth_report = build_scan_report(
        sample_header(),
        vec![],
        vec![synth_col],
        &file_paths,
        &file_texts,
        &rule_names,
    );
    let mut synth_bytes = Vec::new();
    render_sarif(&synth_report, false, &mut synth_bytes).unwrap();
    let synth_sarif: Value = serde_json::from_slice(&synth_bytes).unwrap();
    let synth_notif = &synth_sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"][0];
    assert!(synth_notif.get("locations").is_none());

    // Verbose mode expands individual precision-tier gap notifications.
    let mut verbose_bytes = Vec::new();
    render_sarif(&report, true, &mut verbose_bytes).unwrap();
    let verbose: Value = serde_json::from_slice(&verbose_bytes).unwrap();
    let vnotifs = verbose["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    // 2 degradation + 2 individual precision gaps + 1 skipped-scope summary.
    assert_eq!(vnotifs.len(), 5);
    assert_eq!(
        vnotifs[2]["descriptor"]["id"],
        "UNSUPPORTED_LANGUAGE_CONSTRUCT"
    );
    assert_eq!(vnotifs[2]["level"], "note");
    assert_eq!(
        vnotifs[3]["descriptor"]["id"],
        "UNSUPPORTED_LANGUAGE_CONSTRUCT"
    );
    assert_eq!(vnotifs[4]["descriptor"]["id"], "SKIPPED_SCOPE_SUMMARY");

    // Clean report reports executionSuccessful: true and zero notifications.
    let clean = build_scan_report(
        sample_header(),
        vec![],
        vec![],
        &file_paths,
        &file_texts,
        &rule_names,
    );
    let mut clean_bytes = Vec::new();
    render_sarif(&clean, false, &mut clean_bytes).unwrap();
    let clean_sarif: Value = serde_json::from_slice(&clean_bytes).unwrap();
    assert_eq!(
        clean_sarif["runs"][0]["invocations"][0]["executionSuccessful"],
        true
    );
    assert_eq!(
        clean_sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn cross_file_dedup_is_arrival_order_independent_and_preserves_distinct_sources() {
    let ReportMaps {
        file_paths,
        file_texts,
        rule_names,
    } = maps();

    let s1_long = RawFinding {
        rule_id: RuleId(0),
        rule_name: "r-alpha".to_string(),
        severity: Severity::Error,
        message: "m".to_string(),
        file: FileId(1),
        rel_path: "b.py".to_string(),
        span: ByteSpan::new(0, 5),
        trace: vec![
            RawTraceStep {
                kind: TraceStepKind::Source,
                file: FileId(0),
                rel_path: "a.py".to_string(),
                span: ByteSpan::new(0, 5),
                message: "src1".to_string(),
            },
            RawTraceStep {
                kind: TraceStepKind::Call,
                file: FileId(0),
                rel_path: "a.py".to_string(),
                span: ByteSpan::new(6, 12),
                message: "mid".to_string(),
            },
            RawTraceStep {
                kind: TraceStepKind::Sink,
                file: FileId(1),
                rel_path: "b.py".to_string(),
                span: ByteSpan::new(0, 5),
                message: "sink".to_string(),
            },
        ],
    };
    let s1_short = RawFinding {
        trace: vec![
            RawTraceStep {
                kind: TraceStepKind::Source,
                file: FileId(0),
                rel_path: "a.py".to_string(),
                span: ByteSpan::new(0, 5),
                message: "src1".to_string(),
            },
            RawTraceStep {
                kind: TraceStepKind::Sink,
                file: FileId(1),
                rel_path: "b.py".to_string(),
                span: ByteSpan::new(0, 5),
                message: "sink".to_string(),
            },
        ],
        ..s1_long.clone()
    };
    let s2 = RawFinding {
        trace: vec![
            RawTraceStep {
                kind: TraceStepKind::Source,
                file: FileId(0),
                rel_path: "a.py".to_string(),
                span: ByteSpan::new(8, 14),
                message: "src2".to_string(),
            },
            RawTraceStep {
                kind: TraceStepKind::Call,
                file: FileId(0),
                rel_path: "a.py".to_string(),
                span: ByteSpan::new(8, 14),
                message: "hop2".to_string(),
            },
            RawTraceStep {
                kind: TraceStepKind::Sink,
                file: FileId(1),
                rel_path: "b.py".to_string(),
                span: ByteSpan::new(0, 5),
                message: "sink".to_string(),
            },
        ],
        ..s1_long.clone()
    };

    let r1 = build_scan_report(
        sample_header(),
        vec![s2.clone(), s1_long.clone(), s1_short.clone()],
        vec![],
        &file_paths,
        &file_texts,
        &rule_names,
    );
    let r2 = build_scan_report(
        sample_header(),
        vec![s1_short, s1_long, s2],
        vec![],
        &file_paths,
        &file_texts,
        &rule_names,
    );
    assert_eq!(r1, r2);
    // Two distinct `(rule, source_site, sink_site)` pairs remain distinct findings.
    assert_eq!(r1.findings.len(), 2);
    // Duplicate `(r-alpha, a.py:0..5, b.py:0..5)` retained the shortest trace (2 hops).
    assert_eq!(r1.findings[0].trace.len(), 2);
    // Second source retains its intermediate `hop2` step.
    assert_eq!(r1.findings[1].trace.len(), 3);
}

fn step(kind: TraceStepKind, file: &str, at: u32) -> RawTraceStep {
    RawTraceStep {
        kind,
        file: FileId(u32::from(file != "a.py")),
        rel_path: file.to_string(),
        span: ByteSpan::new(at, at + 1),
        message: String::new(),
    }
}

/// The trace of the one finding that flows into one sink of `a.py` are merged into, as
/// `(kind, file, start)`.
fn merged_trace(flows: Vec<Vec<RawTraceStep>>) -> Vec<(TraceStepKind, String, u32)> {
    let flows = flows.into_iter().map(|trace| RawFinding {
        rule_id: RuleId(0),
        rule_name: "r-alpha".to_string(),
        severity: Severity::Error,
        message: "m".to_string(),
        file: FileId(0),
        rel_path: "a.py".to_string(),
        span: ByteSpan::new(0, 1),
        trace,
    });
    let report = build_scan_report(
        sample_header(),
        flows.collect(),
        vec![],
        &FxHashMap::default(),
        &FxHashMap::default(),
        &FxHashMap::default(),
    );
    assert_eq!(report.findings.len(), 1);
    let steps = report.findings[0].trace.iter();
    steps
        .map(|s| (s.kind, s.file.clone(), s.start_byte))
        .collect()
}

#[test]
fn flows_that_share_a_sink_keep_every_step_once() {
    use TraceStepKind::{Propagation, Sink, Source};
    // Each flow has a source of its own, and shares a step with each of its neighbors.
    let flows = (0..100).map(|i| {
        vec![
            step(Source, "a.py", 1000 + i),
            step(Propagation, "a.py", 2000 + i),
            step(Propagation, "a.py", 2001 + i),
            step(Sink, "a.py", 0),
        ]
    });

    let sources = (1000..1100).map(|at| (Source, "a.py".to_string(), at));
    let between = (2000..2101).map(|at| (Propagation, "a.py".to_string(), at));
    let expected: Vec<_> = sources
        .chain(between)
        .chain([(Sink, "a.py".to_string(), 0)])
        .collect();
    assert_eq!(merged_trace(flows.collect()), expected);
}

#[test]
fn flows_keep_the_steps_that_two_files_have_at_the_same_bytes() {
    use TraceStepKind::{Propagation, Sink};
    // Without a source, flows are merged by their sink although they cross files.
    let flows = (1..=40).map(|i| {
        vec![
            step(Propagation, "a.py", 500),
            step(Propagation, "b.py", 500),
            step(Propagation, "a.py", 500 + i),
            step(Propagation, "b.py", 500 + i),
            step(Sink, "a.py", 0),
        ]
    });

    let in_file = |file: &str| {
        let file = file.to_string();
        (500..=540).map(move |at| (Propagation, file.clone(), at))
    };
    let expected: Vec<_> = in_file("a.py")
        .chain(in_file("b.py"))
        .chain([(Sink, "a.py".to_string(), 0)])
        .collect();
    assert_eq!(merged_trace(flows.collect()), expected);
}
