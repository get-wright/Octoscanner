use crate::completeness::{IncompleteClass, IncompleteCode, IncompleteCollector};
use crate::ids::{FileId, RuleId};
use crate::rule::Severity;
use crate::span::{ByteSpan, LineIndex};
use rustc_hash::FxHashMap;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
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

/// Executed rule metadata emitted in SARIF `runs[0].tool.driver.rules`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleDescriptor {
    pub id: String,
    pub short_description: String,
    pub default_level: Severity,
}

/// Typed hop classification in a stitched **Taint trace**.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TraceStepKind {
    Source,
    Call,
    Parameter,
    Propagation,
    Return,
    Sink,
}

impl TraceStepKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Call => "call",
            Self::Parameter => "parameter",
            Self::Propagation => "propagation",
            Self::Return => "return",
            Self::Sink => "sink",
        }
    }
}

/// Single step in a stitched **Taint trace** (emitted as SARIF `codeFlows` when non-empty).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TraceStep {
    pub kind: TraceStepKind,
    pub file: String,
    pub start_byte: u32,
    pub end_byte: u32,
    pub start_line: u32,
    pub start_col: u32,
    pub end_line: u32,
    pub end_col: u32,
    pub message: String,
}

/// Raw unformatted structural or taint finding emitted by `octo-match` / `octo-taint`.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct RawFinding {
    pub rule_id: RuleId,
    pub rule_name: String,
    pub severity: Severity,
    pub message: String,
    pub file: FileId,
    pub rel_path: String,
    pub span: ByteSpan,
    pub trace: Vec<RawTraceStep>,
}

/// Unformatted trace hop attached to a [`RawFinding`] (ready for taint traces).
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct RawTraceStep {
    pub kind: TraceStepKind,
    pub file: FileId,
    pub rel_path: String,
    pub span: ByteSpan,
    pub message: String,
}

/// Canonical finding stored in [`ScanReport`] and emitted in JSON/SARIF output.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trace: Vec<TraceStep>,
}

/// Site-deduplicated incomplete-analysis diagnostic entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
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
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CompletenessSummary {
    pub degradation: BTreeMap<String, usize>,
    pub precision_gap: BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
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
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CompletenessReport {
    pub complete: bool,
    pub has_degradation: bool,
    pub summary: CompletenessSummary,
    pub diagnostics: Vec<IncompleteDiagnostic>,
    /// Set when the lost-taint pass would have run but was not asked for. This is a note, not an
    /// incomplete event: `complete` then says only that the checks that ran recorded nothing, and
    /// no exit code changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lost_taint_not_checked: Option<LostTaintNotChecked>,
}

/// Names the flag that runs the lost-taint pass a report was made without.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LostTaintNotChecked {
    pub flag: String,
}

/// The command-line flag that runs the lost-taint pass.
pub const LOST_TAINT_FLAG: &str = "--report-lost-taint";

fn lost_taint_note(flag: &str) -> String {
    format!(
        "lost taint was not checked. Pass {flag} to report where tainted data leaves the \
         analyzed code."
    )
}

impl CompletenessReport {
    /// Records that the lost-taint pass was skipped, if `skipped`.
    pub fn note_lost_taint_skipped(&mut self, skipped: bool) {
        self.lost_taint_not_checked = skipped.then(|| LostTaintNotChecked {
            flag: LOST_TAINT_FLAG.to_string(),
        });
    }
}

/// What a report says that is neither a finding nor an incomplete event, as an id and a text.
fn notes(report: &ScanReport) -> Vec<(&'static str, String)> {
    let mut notes = Vec::new();
    let fixes = report.header.rules_with_unapplied_fix;
    if fixes > 0 {
        notes.push(("FIXES_NOT_APPLIED", fixes_note(fixes)));
    }
    if let Some(skipped) = &report.completeness.lost_taint_not_checked {
        notes.push(("LOST_TAINT_NOT_CHECKED", lost_taint_note(&skipped.flag)));
    }
    if let Some(vocab) = &report.vocab {
        notes.push((
            "UNUSED_VOCAB_SUMMARY",
            format!("Unused vocab entries: {}", vocab.unused_count),
        ));
        for entry in vocab.unused.iter().flatten() {
            let mut text = format!(
                "{}:{} — unused {} entry `{}`",
                entry.file, entry.line, entry.language, entry.function
            );
            if let Some(path) = &entry.shadowed_by {
                text.push_str(&format!(" (the scan includes `{path}`)"));
            }
            notes.push(("UNUSED_VOCAB_ENTRY", text));
        }
    }
    notes
}

/// Says that the fixes of `rules` rules are not applied.
pub fn fixes_note(rules: usize) -> String {
    format!("fixes are not applied. {rules} rule(s) have a `fix` or `fix-regex`.")
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

/// Metadata header emitted in versioned JSON reports (with SARIF rule descriptors excluded from JSON v1.0).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReportHeader {
    pub tool_version: String,
    pub grammar_versions: BTreeMap<String, usize>,
    pub rule_count: usize,
    /// How many of the rules have a `fix` or `fix-regex`. This is a note: fixes are not applied,
    /// and nothing else in the report depends on it.
    #[serde(skip_serializing_if = "is_zero")]
    pub rules_with_unapplied_fix: usize,
    #[serde(skip)]
    pub rules: Vec<RuleDescriptor>,
}

/// A user entry which did not describe any call in this scan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct UnusedVocabEntry {
    pub language: String,
    pub function: String,
    pub file: String,
    pub line: usize,
    /// The source in the scan that took precedence, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadowed_by: Option<String>,
}

/// Unused entries are information about a shared vocab, independent of completeness.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct VocabReport {
    pub unused_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unused: Option<Vec<UnusedVocabEntry>>,
}

impl VocabReport {
    pub fn new(unused: Vec<UnusedVocabEntry>, list: bool) -> Self {
        Self {
            unused_count: unused.len(),
            unused: list.then_some(unused),
        }
    }
}

/// Deterministic, worker-count-independent scan report.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub header: ReportHeader,
    pub findings: Vec<Finding>,
    pub completeness: CompletenessReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vocab: Option<VocabReport>,
}

/// Up to this many steps, comparing a new one with each is cheaper than an index.
const SHORT_TRACE: usize = 16;

fn is_same_step(a: &TraceStep, b: &TraceStep) -> bool {
    // The file last: comparing names is the slow part.
    (a.kind, a.start_byte, a.end_byte) == (b.kind, b.start_byte, b.end_byte) && a.file == b.file
}

/// Tells whether a long merged trace has a step, without comparing it with all the others.
/// It is about one finding at a time, so it holds no more than the steps of one trace.
#[derive(Default)]
struct StepIndex {
    finding: usize,
    /// How many steps of its trace are in `first_at`.
    indexed: usize,
    first_at: FxHashMap<(TraceStepKind, u32, u32), usize>,
}

impl StepIndex {
    /// `trace` is that of the finding at `finding`, and between two calls it only grows.
    fn has(&mut self, finding: usize, trace: &[TraceStep], step: &TraceStep) -> bool {
        let is_in_trace = || trace.iter().any(|s| is_same_step(s, step));
        if trace.len() <= SHORT_TRACE {
            return is_in_trace();
        }
        if self.finding != finding {
            self.finding = finding;
            self.indexed = 0;
            self.first_at.clear();
        }
        for (at, s) in trace.iter().enumerate().skip(self.indexed) {
            let place = (s.kind, s.start_byte, s.end_byte);
            self.first_at.entry(place).or_insert(at);
        }
        self.indexed = trace.len();
        match self
            .first_at
            .get(&(step.kind, step.start_byte, step.end_byte))
        {
            // A trace that crosses files can have the same bytes of two of them.
            Some(&at) => is_same_step(&trace[at], step) || is_in_trace(),
            None => false,
        }
    }
}

/// Builds a canonical, deduplicated, deterministically sorted [`ScanReport`].
///
/// Output ordering is strictly independent of worker scheduling and input arrival order.
pub fn build_scan_report(
    mut header: ReportHeader,
    mut raw_findings: Vec<RawFinding>,
    incomplete_collectors: Vec<IncompleteCollector>,
    file_paths: &FxHashMap<FileId, String>,
    file_texts: &FxHashMap<FileId, &str>,
    rule_names: &FxHashMap<RuleId, String>,
) -> ScanReport {
    header.rules.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    header.rules.dedup_by(|a, b| a.id == b.id);

    // Sort canonically BEFORE deduplication so dedup and tie-breaking are strictly
    // independent of worker count and input arrival order.
    fn raw_src_key(r: &RawFinding) -> Option<(&str, u32, u32)> {
        r.trace
            .iter()
            .find(|s| s.kind == TraceStepKind::Source)
            .map(|s| (s.rel_path.as_str(), s.span.start, s.span.end))
    }
    raw_findings.sort_unstable_by(|a, b| {
        a.rule_name
            .cmp(&b.rule_name)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
            .then_with(|| a.span.cmp(&b.span))
            .then_with(|| raw_src_key(a).cmp(&raw_src_key(b)))
            .then_with(|| a.trace.len().cmp(&b.trace.len()))
            .then_with(|| {
                let mut ai = a.trace.iter();
                let mut bi = b.trace.iter();
                loop {
                    match (ai.next(), bi.next()) {
                        (Some(x), Some(y)) => {
                            let c = x
                                .kind
                                .cmp(&y.kind)
                                .then_with(|| x.rel_path.cmp(&y.rel_path))
                                .then_with(|| x.span.cmp(&y.span))
                                .then_with(|| x.message.cmp(&y.message));
                            if c != std::cmp::Ordering::Equal {
                                break c;
                            }
                        }
                        (None, Some(_)) => break std::cmp::Ordering::Less,
                        (Some(_), None) => break std::cmp::Ordering::Greater,
                        (None, None) => break std::cmp::Ordering::Equal,
                    }
                }
            })
    });

    // Cache line indexes lazily only for files that actually have findings.
    let mut line_indexes: FxHashMap<FileId, LineIndex> = FxHashMap::default();
    let mut seen_same_file: FxHashMap<(RuleId, FileId, ByteSpan), usize> = FxHashMap::default();
    let mut seen_cross_file: FxHashMap<(RuleId, FileId, ByteSpan, FileId, ByteSpan), usize> =
        FxHashMap::default();
    let mut findings: Vec<Finding> = Vec::with_capacity(raw_findings.len());
    // The findings that got steps of others, whose traces are sorted when all are there.
    let mut to_sort: BTreeSet<usize> = BTreeSet::new();
    let mut steps_of = StepIndex::default();

    let resolve_span = |file: FileId,
                        span: ByteSpan,
                        line_indexes: &mut FxHashMap<FileId, LineIndex>|
     -> (u32, u32, u32, u32) {
        match file_texts.get(&file) {
            Some(&text) => {
                let idx = line_indexes
                    .entry(file)
                    .or_insert_with(|| LineIndex::new(text));
                let (sl, sc) = idx.line_col(text, span.start);
                let (el, ec) = idx.line_col(text, span.end);
                (sl, sc, el, ec)
            }
            None => (1, 1, 1, 1),
        }
    };

    for raw in raw_findings {
        let is_cross_file = raw.trace.iter().any(|s| s.file != raw.file);
        let source_site = raw
            .trace
            .iter()
            .find(|s| s.kind == TraceStepKind::Source)
            .map(|s| (s.file, s.span));

        let trace: Vec<TraceStep> = raw
            .trace
            .into_iter()
            .map(|step| {
                let (sl, sc, el, ec) = resolve_span(step.file, step.span, &mut line_indexes);
                TraceStep {
                    kind: step.kind,
                    file: step.rel_path,
                    start_byte: step.span.start,
                    end_byte: step.span.end,
                    start_line: sl,
                    start_col: sc,
                    end_line: el,
                    end_col: ec,
                    message: step.message,
                }
            })
            .collect();

        if is_cross_file && let Some((src_file, src_span)) = source_site {
            let xkey = (raw.rule_id, src_file, src_span, raw.file, raw.span);
            if let Some(&existing_idx) = seen_cross_file.get(&xkey) {
                let existing = &mut findings[existing_idx];
                if trace.len() < existing.trace.len() {
                    existing.trace = trace;
                }
                continue;
            }
            seen_cross_file.insert(xkey, findings.len());
        } else {
            let key = (raw.rule_id, raw.file, raw.span);
            if let Some(&existing_idx) = seen_same_file.get(&key) {
                let existing = &mut findings[existing_idx];
                // For same-file findings (e.g., pygoat_sql.py multi-source concat),
                // keep one canonical finding and preserve distinct source/propagation origins.
                if !trace.is_empty() {
                    for step in trace {
                        if matches!(
                            step.kind,
                            TraceStepKind::Source | TraceStepKind::Propagation
                        ) && !steps_of.has(existing_idx, &existing.trace, &step)
                        {
                            existing.trace.push(step);
                        }
                    }
                    to_sort.insert(existing_idx);
                }
                continue;
            }
            seen_same_file.insert(key, findings.len());
        }

        let (start_line, start_col, end_line, end_col) =
            resolve_span(raw.file, raw.span, &mut line_indexes);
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
            trace,
        });
    }
    for idx in to_sort {
        sort_trace_steps(&mut findings[idx].trace);
    }

    fn finding_src_key(f: &Finding) -> Option<(&str, u32, u32)> {
        f.trace
            .iter()
            .find(|s| s.kind == TraceStepKind::Source)
            .map(|s| (s.file.as_str(), s.start_byte, s.end_byte))
    }
    findings.sort_unstable_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.start_byte.cmp(&b.start_byte))
            .then_with(|| a.end_byte.cmp(&b.end_byte))
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| finding_src_key(a).cmp(&finding_src_key(b)))
    });

    // Merge worker-local O(1) collectors and convert to canonical sorted diagnostics.
    let mut merged = IncompleteCollector::new();
    for collector in incomplete_collectors {
        merged.merge(collector);
    }

    let mut summary = CompletenessSummary::default();
    let mut deg_counts: FxHashMap<IncompleteCode, usize> = FxHashMap::default();
    let mut gap_counts: FxHashMap<IncompleteCode, usize> = FxHashMap::default();
    let mut skip_counts: FxHashMap<IncompleteCode, usize> = FxHashMap::default();
    let mut diagnostics = Vec::with_capacity(merged.len());

    for &key in merged.iter() {
        let class = key.code.class();
        match class {
            IncompleteClass::AnalysisDegradation => {
                *deg_counts.entry(key.code).or_insert(0) += 1;
            }
            IncompleteClass::PrecisionTierGap => {
                *gap_counts.entry(key.code).or_insert(0) += 1;
            }
            IncompleteClass::SkippedScope => {
                *skip_counts.entry(key.code).or_insert(0) += 1;
                // Build-constrained files are named; ignored and vendored ones are only
                // counted, so that a dependency tree does not flood the report.
                if key.code != IncompleteCode::ExcludedByBuildConstraint {
                    continue;
                }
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
    for (code, count) in deg_counts {
        summary.degradation.insert(code.as_str().to_string(), count);
    }
    for (code, count) in gap_counts {
        summary
            .precision_gap
            .insert(code.as_str().to_string(), count);
    }
    for (code, count) in skip_counts {
        summary
            .skipped_scope
            .insert(code.as_str().to_string(), count);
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
        vocab: None,
        completeness: CompletenessReport {
            complete,
            has_degradation,
            summary,
            diagnostics,
            lost_taint_not_checked: None,
        },
    }
}

fn sort_trace_steps(steps: &mut [TraceStep]) {
    steps.sort_unstable_by(|a, b| {
        let rank = |k: TraceStepKind| -> u8 {
            match k {
                TraceStepKind::Source => 0,
                TraceStepKind::Call
                | TraceStepKind::Parameter
                | TraceStepKind::Propagation
                | TraceStepKind::Return => 1,
                TraceStepKind::Sink => 2,
            }
        };
        rank(a.kind)
            .cmp(&rank(b.kind))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.start_byte.cmp(&b.start_byte))
            .then_with(|| a.end_byte.cmp(&b.end_byte))
            .then_with(|| a.message.cmp(&b.message))
    });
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
        if !f.trace.is_empty() {
            let is_cross_file = f.trace.iter().any(|s| s.file != f.file);
            writeln!(out, "  trace:")?;
            for step in &f.trace {
                if is_cross_file {
                    writeln!(
                        out,
                        "    {} at {}:{}:{} — {}",
                        step.kind.as_str(),
                        step.file,
                        step.start_line,
                        step.start_col,
                        step.message
                    )?;
                } else {
                    writeln!(
                        out,
                        "    {} at {}:{} — {}",
                        step.kind.as_str(),
                        step.start_line,
                        step.start_col,
                        step.message
                    )?;
                }
            }
        }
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
                if d.class == IncompleteClass::SkippedScope {
                    continue;
                }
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

    if verbose_incomplete {
        for d in &report.completeness.diagnostics {
            if d.class == IncompleteClass::SkippedScope {
                writeln!(out, "[{}] {} {}", d.class, d.code, d.file)?;
            }
        }
    }

    let notes = notes(report);
    if !notes.is_empty() && (!report.findings.is_empty() || deg > 0 || gap > 0) {
        writeln!(out)?;
    }
    for (_, text) in notes {
        writeln!(out, "Note: {text}")?;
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

/// Renders deterministic compact single-line JSON (`schema_version: "1.0"`) for NDJSON streaming.
pub fn render_json_compact(report: &ScanReport, out: &mut dyn Write) -> io::Result<()> {
    serde_json::to_writer(&mut *out, report).map_err(io::Error::other)?;
    writeln!(out)
}

/// Official OASIS SARIF 2.1.0 schema URI.
pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";

#[derive(Serialize)]
struct SarifLog<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun<'a>>,
}

#[derive(Serialize)]
struct SarifRun<'a> {
    tool: SarifTool<'a>,
    results: Vec<SarifResult<'a>>,
    invocations: Vec<SarifInvocation<'a>>,
}

#[derive(Serialize)]
struct SarifTool<'a> {
    driver: SarifDriver<'a>,
}

#[derive(Serialize)]
struct SarifDriver<'a> {
    name: &'static str,
    version: &'a str,
    rules: Vec<SarifRuleDescriptor<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRuleDescriptor<'a> {
    id: &'a str,
    short_description: SarifMessage<'a>,
    default_configuration: SarifReportingConfig,
}

#[derive(Serialize)]
struct SarifReportingConfig {
    level: &'static str,
}

#[derive(Serialize)]
struct SarifMessage<'a> {
    text: &'a str,
}

#[derive(Serialize)]
struct SarifOwnedMessage {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult<'a> {
    rule_id: &'a str,
    level: &'static str,
    message: SarifMessage<'a>,
    locations: Vec<SarifLocation<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    code_flows: Vec<SarifCodeFlow<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    #[serde(skip_serializing_if = "Option::is_none")]
    start_line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_column: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_column: Option<u32>,
    byte_offset: u32,
    byte_length: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifCodeFlow<'a> {
    thread_flows: Vec<SarifThreadFlow<'a>>,
}

#[derive(Serialize)]
struct SarifThreadFlow<'a> {
    locations: Vec<SarifThreadFlowLocation<'a>>,
}

#[derive(Serialize)]
struct SarifThreadFlowLocation<'a> {
    location: SarifLocation<'a>,
    kinds: Vec<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifInvocation<'a> {
    execution_successful: bool,
    tool_execution_notifications: Vec<SarifNotification<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifNotification<'a> {
    descriptor: SarifDescriptorRef<'a>,
    level: &'static str,
    message: SarifOwnedMessage,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    locations: Vec<SarifLocation<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    associated_rule: Option<SarifDescriptorRef<'a>>,
}

#[derive(Serialize)]
struct SarifDescriptorRef<'a> {
    id: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation<'a> {
    physical_location: SarifPhysicalLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<SarifMessage<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

/// RFC 3986 percent-encodes a relative artifact path for `artifactLocation.uri`,
/// preserving `/` separators and unreserved characters (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`).
fn encode_sarif_uri(path: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(path.len());
    for &b in path.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn is_synthetic_file_label(path: &str) -> bool {
    path.is_empty() || (path.starts_with("<file:") && path.ends_with('>'))
}

/// The place of a finding, a trace step or a diagnostic. `lines` is the start and the end, each as
/// (line, column); a diagnostic knows only its bytes.
fn sarif_location<'a>(
    file: &str,
    start_byte: u32,
    end_byte: u32,
    lines: Option<[(u32, u32); 2]>,
) -> SarifLocation<'a> {
    let start = lines.map(|[start, _]| start);
    let end = lines.map(|[_, end]| end);
    SarifLocation {
        physical_location: SarifPhysicalLocation {
            artifact_location: SarifArtifactLocation {
                uri: encode_sarif_uri(file),
            },
            region: SarifRegion {
                start_line: start.map(|(line, _)| line),
                start_column: start.map(|(_, column)| column),
                end_line: end.map(|(line, _)| line),
                end_column: end.map(|(_, column)| column),
                byte_offset: start_byte,
                byte_length: end_byte.saturating_sub(start_byte),
            },
        },
        message: None,
    }
}

fn sarif_diagnostic_notification<'a>(
    diag: &'a IncompleteDiagnostic,
    level: &'static str,
) -> SarifNotification<'a> {
    let message = match &diag.rule {
        Some(rule) => format!("{} (rule `{rule}`)", diag.code.description()),
        None => diag.code.description().to_string(),
    };
    let locations = if is_synthetic_file_label(&diag.file) {
        Vec::new()
    } else {
        vec![sarif_location(
            &diag.file,
            diag.start_byte,
            diag.end_byte,
            None,
        )]
    };
    SarifNotification {
        descriptor: SarifDescriptorRef {
            id: diag.code.as_str(),
        },
        level,
        message: SarifOwnedMessage { text: message },
        locations,
        associated_rule: diag.rule.as_deref().map(|id| SarifDescriptorRef { id }),
    }
}

fn format_category_counts(counts: &BTreeMap<String, usize>) -> String {
    counts
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A note about the scan as a whole: it has no place in a file and belongs to no rule.
fn sarif_summary_notification(id: &'static str, text: String) -> SarifNotification<'static> {
    SarifNotification {
        descriptor: SarifDescriptorRef { id },
        level: "note",
        message: SarifOwnedMessage { text },
        locations: Vec::new(),
        associated_rule: None,
    }
}

fn sarif_notifications<'a>(
    report: &'a ScanReport,
    verbose_incomplete: bool,
) -> Vec<SarifNotification<'a>> {
    let mut notifications = Vec::new();
    for diag in &report.completeness.diagnostics {
        if diag.class == IncompleteClass::AnalysisDegradation {
            let level = match diag.code {
                IncompleteCode::SourceReadError => "error",
                _ => "warning",
            };
            notifications.push(sarif_diagnostic_notification(diag, level));
        }
    }

    let gap_total = report.completeness.summary.precision_gap_total();
    let skipped_total = report.completeness.summary.skipped_scope_total();

    if verbose_incomplete {
        for diag in &report.completeness.diagnostics {
            if diag.class == IncompleteClass::PrecisionTierGap {
                notifications.push(sarif_diagnostic_notification(diag, "note"));
            }
        }
    } else if gap_total > 0 {
        let text = format!(
            "Precision-tier gaps ({gap_total}): {}",
            format_category_counts(&report.completeness.summary.precision_gap)
        );
        notifications.push(sarif_summary_notification(
            "PRECISION_TIER_GAP_SUMMARY",
            text,
        ));
    }

    for diag in &report.completeness.diagnostics {
        if diag.class == IncompleteClass::SkippedScope {
            notifications.push(sarif_diagnostic_notification(diag, "note"));
        }
    }

    if skipped_total > 0 {
        let text = format!(
            "Skipped scope ({skipped_total}): {}",
            format_category_counts(&report.completeness.summary.skipped_scope)
        );
        notifications.push(sarif_summary_notification("SKIPPED_SCOPE_SUMMARY", text));
    }

    for (id, text) in notes(report) {
        notifications.push(sarif_summary_notification(id, text));
    }
    notifications
}

fn build_sarif_log<'a>(report: &'a ScanReport, verbose_incomplete: bool) -> SarifLog<'a> {
    let mut rules: Vec<SarifRuleDescriptor<'a>> = report
        .header
        .rules
        .iter()
        .map(|r| SarifRuleDescriptor {
            id: &r.id,
            short_description: SarifMessage {
                text: &r.short_description,
            },
            default_configuration: SarifReportingConfig {
                level: r.default_level.sarif_level(),
            },
        })
        .collect();
    rules.sort_unstable_by(|a, b| a.id.cmp(b.id));
    rules.dedup_by(|a, b| a.id == b.id);

    let results: Vec<SarifResult<'_>> = report
        .findings
        .iter()
        .map(|f| {
            let code_flows = if f.trace.is_empty() {
                Vec::new()
            } else {
                let locations = f
                    .trace
                    .iter()
                    .map(|step| SarifThreadFlowLocation {
                        location: SarifLocation {
                            message: Some(SarifMessage {
                                text: &step.message,
                            }),
                            ..sarif_location(
                                &step.file,
                                step.start_byte,
                                step.end_byte,
                                Some([
                                    (step.start_line, step.start_col),
                                    (step.end_line, step.end_col),
                                ]),
                            )
                        },
                        kinds: vec![step.kind.as_str()],
                    })
                    .collect();
                vec![SarifCodeFlow {
                    thread_flows: vec![SarifThreadFlow { locations }],
                }]
            };

            SarifResult {
                rule_id: &f.rule,
                level: f.severity.sarif_level(),
                message: SarifMessage { text: &f.message },
                locations: vec![sarif_location(
                    &f.file,
                    f.start_byte,
                    f.end_byte,
                    Some([(f.start_line, f.start_col), (f.end_line, f.end_col)]),
                )],
                code_flows,
            }
        })
        .collect();

    SarifLog {
        schema: SARIF_SCHEMA_URI,
        version: "2.1.0",
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "octoscanner",
                    version: &report.header.tool_version,
                    rules,
                },
            },
            results,
            invocations: vec![SarifInvocation {
                execution_successful: !report.completeness.has_degradation,
                tool_execution_notifications: sarif_notifications(report, verbose_incomplete),
            }],
        }],
    }
}

/// Renders deterministic, worker-count-independent OASIS SARIF 2.1.0 output.
///
/// Maps executed rules to `runs[0].tool.driver.rules`, findings to `runs[0].results`
/// (including `codeFlows` when a finding carries a **Taint trace**), and completeness
/// to `runs[0].invocations[0]` (`executionSuccessful: false` on **Analysis degradation**).
pub fn render_sarif(
    report: &ScanReport,
    verbose_incomplete: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let log = build_sarif_log(report, verbose_incomplete);
    serde_json::to_writer_pretty(&mut *out, &log).map_err(io::Error::other)?;
    writeln!(out)
}

/// Renders deterministic compact single-line OASIS SARIF 2.1.0 output for NDJSON streaming.
pub fn render_sarif_compact(
    report: &ScanReport,
    verbose_incomplete: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let log = build_sarif_log(report, verbose_incomplete);
    serde_json::to_writer(&mut *out, &log).map_err(io::Error::other)?;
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
