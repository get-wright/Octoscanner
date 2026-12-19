use crate::completeness::{IncompleteClass, IncompleteCode, IncompleteCollector};
use crate::ids::{FileId, RuleId};
use crate::rule::Severity;
use crate::span::{ByteSpan, LineIndex};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Write};

/// Current JSON report schema version.
pub const JSON_SCHEMA_VERSION: &str = "1.0";

/// Process exit codes per ADR 0003.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum ExitCode {
    Clean = 0,
    Findings = 1,
    ConfigOrFatal = 2,
    AnalysisDegradation = 3,
}

/// Raw unformatted structural finding emitted by `octo-match`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct RawFinding {
    pub rule_id: RuleId,
    pub rule_name: String,
    pub severity: Severity,
    pub message: String,
    pub file: FileId,
    pub rel_path: String,
    pub span: ByteSpan,
}

/// Canonical finding stored in [`ScanReport`] and emitted in JSON output.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub severity: Severity,
    pub message: String,
    pub file: String,
    pub start_byte: u32,
    pub end_byte: u32,
    pub start_line: u32,
    pub start_col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

/// Site-deduplicated incomplete-analysis diagnostic entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IncompleteDiagnostic {
    pub class: IncompleteClass,
    pub code: IncompleteCode,
    pub file: String,
    pub start_byte: u32,
    pub end_byte: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

/// Grouped per-code counts separating hard **Analysis degradation** from routine **Precision-tier gap**s.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompletenessSummary {
    pub degradation: BTreeMap<String, usize>,
    pub precision_gap: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub skipped_scope: BTreeMap<String, usize>,
}

impl CompletenessSummary {
    /// Total number of deduplicated **Analysis degradation** sites.
    pub fn degradation_total(&self) -> usize {
        self.degradation.values().sum()
    }

    /// Total number of deduplicated **Precision-tier gap** sites.
    pub fn precision_gap_total(&self) -> usize {
        self.precision_gap.values().sum()
    }

    /// Total number of skipped-scope sites.
    pub fn skipped_scope_total(&self) -> usize {
        self.skipped_scope.values().sum()
    }
}

/// Structured completeness payload included in [`ScanReport`] and JSON output.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompletenessReport {
    pub complete: bool,
    pub has_degradation: bool,
    pub summary: CompletenessSummary,
    pub diagnostics: Vec<IncompleteDiagnostic>,
}

/// Metadata header emitted in versioned JSON reports.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ReportHeader {
    pub tool_version: String,
    pub grammar_versions: BTreeMap<String, usize>,
    pub rule_count: usize,
}

/// Deterministic, worker-count-independent scan report.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub header: ReportHeader,
    pub findings: Vec<Finding>,
    pub completeness: CompletenessReport,
}

/// Builds a canonical, deduplicated, deterministically sorted [`ScanReport`].
///
/// Output ordering is strictly independent of worker scheduling and input arrival order.
pub fn build_scan_report(
    header: ReportHeader,
    raw_findings: Vec<RawFinding>,
    incomplete_collectors: Vec<IncompleteCollector>,
    file_paths: &FxHashMap<FileId, String>,
    file_texts: &FxHashMap<FileId, &str>,
    rule_names: &FxHashMap<RuleId, String>,
) -> ScanReport {
    // Cache line indexes lazily only for files that actually have findings.
    let mut line_indexes: FxHashMap<FileId, LineIndex> = FxHashMap::default();
    let mut seen_findings: FxHashSet<(RuleId, FileId, ByteSpan)> = FxHashSet::default();
    let mut findings: Vec<Finding> = Vec::with_capacity(raw_findings.len());

    for raw in raw_findings {
        if !seen_findings.insert((raw.rule_id, raw.file, raw.span)) {
            continue;
        }
        let (start_line, start_col, end_line, end_col) = match file_texts.get(&raw.file) {
            Some(&text) => {
                let idx = line_indexes
                    .entry(raw.file)
                    .or_insert_with(|| LineIndex::new(text));
                let (sl, sc) = idx.line_col(text, raw.span.start);
                let (el, ec) = idx.line_col(text, raw.span.end);
                (sl, sc, el, ec)
            }
            None => (1, 1, 1, 1),
        };
        findings.push(Finding {
            rule: raw.rule_name,
            severity: raw.severity,
            message: raw.message,
            file: raw.rel_path,
            start_byte: raw.span.start,
            end_byte: raw.span.end,
            start_line,
            start_col,
            end_line,
            end_col,
        });
    }

    findings.sort_unstable_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.start_byte.cmp(&b.start_byte))
            .then_with(|| a.end_byte.cmp(&b.end_byte))
            .then_with(|| a.rule.cmp(&b.rule))
    });

    // Merge worker-local O(1) collectors and convert to canonical sorted diagnostics.
    let mut merged = IncompleteCollector::new();
    for collector in incomplete_collectors {
        merged.merge(collector);
    }

    let mut summary = CompletenessSummary::default();
    let mut diagnostics = Vec::new();

    for key in merged.into_sorted_vec() {
        let class = key.code.class();
        let code_key = key.code.as_str().to_string();
        match class {
            IncompleteClass::AnalysisDegradation => {
                *summary.degradation.entry(code_key).or_insert(0) += 1;
            }
            IncompleteClass::PrecisionTierGap => {
                *summary.precision_gap.entry(code_key).or_insert(0) += 1;
            }
            IncompleteClass::SkippedScope => {
                *summary.skipped_scope.entry(code_key).or_insert(0) += 1;
                continue;
            }
        }
        let file = file_paths
            .get(&key.file)
            .cloned()
            .unwrap_or_else(|| format!("<file:{}>", key.file.0));
        let rule = key.rule.and_then(|rid| rule_names.get(&rid).cloned());
        diagnostics.push(IncompleteDiagnostic {
            class,
            code: key.code,
            file,
            start_byte: key.span.start,
            end_byte: key.span.end,
            rule,
        });
    }

    diagnostics.sort_unstable_by(|a, b| {
        a.class
            .cmp(&b.class)
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.start_byte.cmp(&b.start_byte))
            .then_with(|| a.end_byte.cmp(&b.end_byte))
            .then_with(|| a.rule.cmp(&b.rule))
    });

    let deg_total = summary.degradation_total();
    let gap_total = summary.precision_gap_total();
    let has_degradation = deg_total > 0;
    let complete = deg_total == 0 && gap_total == 0;

    ScanReport {
        schema_version: JSON_SCHEMA_VERSION.to_string(),
        header,
        findings,
        completeness: CompletenessReport {
            complete,
            has_degradation,
            summary,
            diagnostics,
        },
    }
}

/// Renders human-readable terminal output omitting raw byte offsets in default mode.
pub fn render_human(
    report: &ScanReport,
    verbose_incomplete: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    for f in &report.findings {
        writeln!(
            out,
            "{}:{}:{} [{}] {} — {}",
            f.file, f.start_line, f.start_col, f.severity, f.rule, f.message
        )?;
    }

    let deg = report.completeness.summary.degradation_total();
    let gap = report.completeness.summary.precision_gap_total();
    if deg > 0 || gap > 0 {
        if !report.findings.is_empty() {
            writeln!(out)?;
        }
        writeln!(out, "Incomplete analysis:")?;
        if deg > 0 {
            writeln!(out, "  Analysis degradation: {deg}")?;
            write_code_counts(
                &report.completeness.diagnostics,
                IncompleteClass::AnalysisDegradation,
                out,
            )?;
        }
        if gap > 0 {
            writeln!(out, "  Precision-tier gap: {gap}")?;
            write_code_counts(
                &report.completeness.diagnostics,
                IncompleteClass::PrecisionTierGap,
                out,
            )?;
        }
        if verbose_incomplete {
            for d in &report.completeness.diagnostics {
                match &d.rule {
                    Some(rule) => writeln!(
                        out,
                        "    [{}] {} {} ({}..{}, rule {})",
                        d.class, d.code, d.file, d.start_byte, d.end_byte, rule
                    )?,
                    None => writeln!(
                        out,
                        "    [{}] {} {} ({}..{})",
                        d.class, d.code, d.file, d.start_byte, d.end_byte
                    )?,
                }
            }
        }
    }

    Ok(())
}

fn write_code_counts(
    diagnostics: &[IncompleteDiagnostic],
    class: IncompleteClass,
    out: &mut dyn Write,
) -> io::Result<()> {
    let mut counts: BTreeMap<IncompleteCode, usize> = BTreeMap::new();
    for d in diagnostics {
        if d.class == class {
            *counts.entry(d.code).or_insert(0) += 1;
        }
    }
    for (code, count) in counts {
        writeln!(out, "    - {}: {count} ({})", code, code.description())?;
    }
    Ok(())
}

/// Renders deterministic, pretty-printed JSON (`schema_version: "1.0"`).
pub fn render_json(report: &ScanReport, out: &mut dyn Write) -> io::Result<()> {
    serde_json::to_writer_pretty(&mut *out, report).map_err(io::Error::other)?;
    writeln!(out)
}

/// Classifies the process exit code strictly per ADR 0003.
///
/// - `1` (Findings) takes precedence over `3`.
/// - `3` on `has_degradation` with zero findings, OR `!complete` when `strict_complete` is true.
/// - `0` otherwise (routine **Precision-tier gap**s exit `0` by default).
pub fn classify_exit_code(report: &ScanReport, strict_complete: bool) -> ExitCode {
    if !report.findings.is_empty() {
        return ExitCode::Findings;
    }
    if report.completeness.has_degradation {
        return ExitCode::AnalysisDegradation;
    }
    if strict_complete && !report.completeness.complete {
        return ExitCode::AnalysisDegradation;
    }
    ExitCode::Clean
}
