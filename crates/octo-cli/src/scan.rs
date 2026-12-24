use crate::follow::{follow_project, match_again, rules_to_run_again};
use crate::headers::{
    CFile, CFileFacts, c_family_languages, c_file_facts, is_c_family, is_shared_header,
};
use crate::ignore_files::IgnoreRules;
use clap::ValueEnum;
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use octo_core::{
    ByteSpan, CallableId, FileCfgs, FileId, FuncId, FunctionCfg, IlNodeId, IncompleteCode,
    IncompleteCollector, IncompleteSiteKey, IndirectSinkHint, LanguageId, NormalizedAst,
    ProgramModel, RawFinding, RawSpecMatch, RawTraceStep, ReportHeader, RuleDescriptor, RuleId,
    RuleMode, TaintClauseKind, TraceStepKind, build_scan_report, classify_exit_code, render_human,
    render_json, render_sarif,
};
use octo_lang::{
    CFileIndexSummary, CIndexConfig, CppFileIndexSummary, CppIndexConfig, FileIndexSummary,
    FsPathProbe, GoFileIndexSummary, GoIndexConfig, GoTargetConfig, GoWorkspaceMetadata,
    ImportFacts, IndexedFileSummary, LanguageRegistry, ParseLimits, ProgramIndex,
    PythonIndexConfig, eval_go_file_build_constraint, extract_c_file_index_summary,
    extract_cpp_known_types, extract_file_index_summary, extract_go_file_summary,
    load_c_build_metadata, lower_cpp_file_and_extract_summary, lower_file_to_cfgs,
    normalize_rel_path, parse_and_lower_file_with_limits, parse_define_flag, parse_go_mod,
    parse_go_work, preprocess_and_lower_c_file, preprocess_and_lower_cpp_file, read_build_file,
    resolve_include_dir,
};
use octo_match::{
    CompiledRuleMeta, CompiledRuleSet, MatchLimits, StructuralMatch, match_file_with_mode,
};
use octo_taint::{
    BoundTaintSpecs, InterprocFinding, InterprocOutput, LibraryModelCatalog, LostTaintPass,
    TaintLimits, bind_taint_specs, bind_taint_specs_resolved, callee_first_file_batches,
    compute_lost_scope, compute_relevant_funcs, solve_taint_flows, solve_taint_rule,
    solve_taint_rule_with_bound_specs, unanalyzed_matches, unanalyzed_matches_by_role,
};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Debug)]
pub struct ScanConfig {
    pub paths: Vec<PathBuf>,
    pub format: OutputFormat,
    pub output: Option<PathBuf>,
    pub jobs: usize,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub no_gitignore: bool,
    pub include_tests: bool,
    pub verbose_incomplete: bool,
    pub strict_complete: bool,
    /// Run the lost-taint pass, as `strict_complete` also does.
    pub report_lost_taint: bool,
    pub max_file_bytes: u64,
    pub max_syntax_depth: u32,
    pub max_syntax_nodes: u32,
    pub max_match_states: u64,
    pub max_cfg_iters: u32,
    pub python_roots: Vec<PathBuf>,
    pub goos: Option<String>,
    pub goarch: Option<String>,
    pub compile_commands: Option<PathBuf>,
    pub include_dirs: Vec<PathBuf>,
    pub defines: Vec<String>,
    pub max_scc_rounds: u32,
    pub max_shape_depth: u32,
    pub max_polymorphic_targets: u32,
    pub max_trace_hops: u32,
    pub file_timeout: f64,
    pub timeout: Option<f64>,
}

#[derive(Clone, Debug)]
pub(crate) struct TargetFile {
    file_id: FileId,
    pub(crate) abs_path: PathBuf,
    pub(crate) rel_path: String,
    language: LanguageId,
}

pub(crate) struct DiscoveryOutput {
    pub(crate) targets: Vec<TargetFile>,
    pub(crate) skipped_paths: Vec<String>,
    /// With the reason. What such a file would leave out is scanned.
    pub(crate) unused_ignore_files: BTreeSet<String>,
    pub(crate) probe_root: PathBuf,
    header_base_dir: Option<PathBuf>,
}

/// Minimum target-file count for a taint-active language before `run_scan` drops
/// `FileCfgs` in Pass 1 and re-lowers only call-graph-relevant files in Pass 2. Also the
/// number of files Pass 2 holds at a time to find lost taint.
pub const TWO_PASS_CFG_THRESHOLD: usize = 128;

fn collect_rule_endpoints(
    file_cfgs: &FileCfgs,
    raw_specs: &[RawSpecMatch],
) -> Vec<(RuleId, CallableId, bool, bool)> {
    if raw_specs.is_empty() {
        return Vec::new();
    }
    let mut rule_ids: BTreeSet<RuleId> = BTreeSet::new();
    for spec in raw_specs {
        rule_ids.insert(spec.rule_id);
    }
    let mut endpoints = Vec::new();
    for rule_id in rule_ids {
        for cfg in &file_cfgs.cfgs {
            let bound = bind_taint_specs(cfg, raw_specs, rule_id);
            let has_src = bound.has_source();
            let has_sink = bound.has_sink();
            if has_src || has_sink {
                endpoints.push((rule_id, cfg.callable, has_src, has_sink));
            }
        }
    }
    endpoints
}

/// The functions of one rule that hold a source or a sink.
#[derive(Default)]
struct RuleEndpoints {
    sources: BTreeSet<FuncId>,
    sinks: BTreeSet<FuncId>,
}

fn endpoints_by_rule<'a>(
    model: &ProgramModel,
    endpoint_sets: impl Iterator<Item = (FileId, &'a [(RuleId, CallableId, bool, bool)])>,
) -> BTreeMap<RuleId, RuleEndpoints> {
    let mut by_rule: BTreeMap<RuleId, RuleEndpoints> = BTreeMap::new();
    for (file_id, endpoints) in endpoint_sets {
        for &(rule_id, callable, has_src, has_sink) in endpoints {
            if let Some(fid) = model.func_id(file_id, callable) {
                let rule = by_rule.entry(rule_id).or_default();
                if has_src {
                    rule.sources.insert(fid);
                }
                if has_sink {
                    rule.sinks.insert(fid);
                }
            }
        }
    }
    by_rule
}

struct Pass2RelowerResult {
    cfgs: FxHashMap<FileId, FileCfgs>,
    incomplete: Vec<IncompleteSiteKey>,
    cancelled: bool,
}

#[allow(clippy::too_many_arguments)]
fn relower_relevant_cfgs(
    pool: &rayon::ThreadPool,
    relevant_files: &BTreeSet<FileId>,
    lang: LanguageId,
    file_abs_paths: &FxHashMap<FileId, PathBuf>,
    config: &ScanConfig,
    file_timeout: Duration,
    scan_deadline: Option<Instant>,
    cancel: &AtomicBool,
) -> Pass2RelowerResult {
    if relevant_files.is_empty() {
        return Pass2RelowerResult {
            cfgs: FxHashMap::default(),
            incomplete: Vec::new(),
            cancelled: false,
        };
    }
    struct Pass2FileOutcome {
        pair: Option<(FileId, FileCfgs)>,
        incomplete: Vec<IncompleteSiteKey>,
        cancelled: bool,
    }
    let files: Vec<FileId> = relevant_files.iter().copied().collect();
    let per_file: Vec<Pass2FileOutcome> = pool.install(|| {
        files
            .par_iter()
            .map(|&fid| {
                if cancel.load(Ordering::Relaxed) {
                    return Pass2FileOutcome {
                        pair: None,
                        incomplete: Vec::new(),
                        cancelled: true,
                    };
                }
                if scan_deadline.is_some_and(|d| Instant::now() >= d) {
                    return Pass2FileOutcome {
                        pair: None,
                        incomplete: vec![IncompleteSiteKey::new(
                            fid,
                            ByteSpan::new(0, 0),
                            IncompleteCode::ScanTimeoutExceeded,
                            None,
                        )],
                        cancelled: false,
                    };
                }
                let Some(abs) = file_abs_paths.get(&fid) else {
                    return Pass2FileOutcome {
                        pair: None,
                        incomplete: vec![IncompleteSiteKey::new(
                            fid,
                            ByteSpan::new(0, 0),
                            IncompleteCode::SourceReadError,
                            None,
                        )],
                        cancelled: false,
                    };
                };
                let content = match read_bounded_utf8(abs, config.max_file_bytes) {
                    Ok(Some(c)) => c,
                    Ok(None) => {
                        return Pass2FileOutcome {
                            pair: None,
                            incomplete: vec![IncompleteSiteKey::new(
                                fid,
                                ByteSpan::new(0, 0),
                                IncompleteCode::FileSizeLimitExceeded,
                                None,
                            )],
                            cancelled: false,
                        };
                    }
                    Err(_) => {
                        return Pass2FileOutcome {
                            pair: None,
                            incomplete: vec![IncompleteSiteKey::new(
                                fid,
                                ByteSpan::new(0, 0),
                                IncompleteCode::SourceReadError,
                                None,
                            )],
                            cancelled: false,
                        };
                    }
                };
                let text = Arc::<str>::from(content);
                let own_deadline = Instant::now().checked_add(file_timeout);
                let (effective_deadline, bounded_by_scan) = match (scan_deadline, own_deadline) {
                    (Some(sd), Some(od)) if sd <= od => (Some(sd), true),
                    (Some(sd), None) => (Some(sd), true),
                    (_, od) => (od, false),
                };
                let parse_limits = ParseLimits {
                    max_syntax_depth: config.max_syntax_depth,
                    max_syntax_nodes: config.max_syntax_nodes,
                    deadline: effective_deadline,
                    cancel: Some(cancel),
                };
                let lowered = parse_and_lower_file_with_limits(fid, lang, text, &parse_limits);
                if lowered.cancelled || cancel.load(Ordering::Relaxed) {
                    return Pass2FileOutcome {
                        pair: None,
                        incomplete: Vec::new(),
                        cancelled: true,
                    };
                }
                if lowered.timed_out {
                    let mut incs = Vec::new();
                    for mut inc in lowered.incomplete {
                        if bounded_by_scan && inc.code == IncompleteCode::FileTimeoutExceeded {
                            inc.code = IncompleteCode::ScanTimeoutExceeded;
                        }
                        incs.push(inc);
                    }
                    return Pass2FileOutcome {
                        pair: None,
                        incomplete: incs,
                        cancelled: false,
                    };
                }
                let mut cfgs = lower_file_to_cfgs(&lowered.ast, fid);
                cfgs.drop_symbols();
                drop(lowered.ast);
                Pass2FileOutcome {
                    pair: Some((fid, cfgs)),
                    incomplete: Vec::new(),
                    cancelled: false,
                }
            })
            .collect()
    });

    let mut cfgs = FxHashMap::default();
    let mut incomplete = Vec::new();
    let mut cancelled = false;
    for out in per_file {
        if out.cancelled {
            cancelled = true;
        }
        incomplete.extend(out.incomplete);
        if let Some((fid, fc)) = out.pair {
            cfgs.insert(fid, fc);
        }
    }
    Pass2RelowerResult {
        cfgs,
        incomplete,
        cancelled,
    }
}

struct TaintFileData {
    file_id: FileId,
    cfgs: Option<FileCfgs>,
    summary: FileIndexSummary,
    raw_specs: Vec<RawSpecMatch>,
    rule_endpoints: Vec<(RuleId, CallableId, bool, bool)>,
}

struct CTaintFileData {
    file_id: FileId,
    cfgs: FileCfgs,
    summary: CFileIndexSummary,
    bound_specs: TuSpecs,
    rule_ids: BTreeSet<RuleId>,
    local_header_rels: FxHashMap<FileId, String>,
}

struct CppTaintFileData {
    file_id: FileId,
    cfgs: FileCfgs,
    summary: CppFileIndexSummary,
    bound_specs: TuSpecs,
    rule_ids: BTreeSet<RuleId>,
    local_header_rels: FxHashMap<FileId, String>,
}

struct HeaderIncomplete {
    rel_path: String,
    span: ByteSpan,
    code: IncompleteCode,
    rule: Option<RuleId>,
}

struct GoTaintFileData {
    file_id: FileId,
    cfgs: Option<FileCfgs>,
    summary: GoFileIndexSummary,
    raw_specs: Vec<RawSpecMatch>,
    rule_endpoints: Vec<(RuleId, CallableId, bool, bool)>,
}

struct WorkerResult {
    findings: Vec<RawFinding>,
    imports: Vec<(FileId, ImportFacts)>,
    incomplete: IncompleteCollector,
    header_incomplete: Vec<HeaderIncomplete>,
    header_abs_paths: Vec<(String, PathBuf)>,
    finding_texts: Vec<(FileId, Arc<str>)>,
    taint_files: Vec<TaintFileData>,
    go_taint_files: Vec<GoTaintFileData>,
    c_taint_files: Vec<CTaintFileData>,
    cpp_taint_files: Vec<CppTaintFileData>,
    cancelled: bool,
}

impl WorkerResult {
    fn new() -> Self {
        Self {
            findings: Vec::new(),
            imports: Vec::new(),
            incomplete: IncompleteCollector::new(),
            header_incomplete: Vec::new(),
            header_abs_paths: Vec::new(),
            finding_texts: Vec::new(),
            taint_files: Vec::new(),
            go_taint_files: Vec::new(),
            c_taint_files: Vec::new(),
            cpp_taint_files: Vec::new(),
            cancelled: false,
        }
    }

    fn merge(mut self, other: Self) -> Self {
        self.findings.extend(other.findings);
        self.imports.extend(other.imports);
        self.incomplete.merge(other.incomplete);
        self.header_incomplete.extend(other.header_incomplete);
        self.header_abs_paths.extend(other.header_abs_paths);
        self.finding_texts.extend(other.finding_texts);
        self.taint_files.extend(other.taint_files);
        self.go_taint_files.extend(other.go_taint_files);
        self.c_taint_files.extend(other.c_taint_files);
        self.cpp_taint_files.extend(other.cpp_taint_files);
        self.cancelled |= other.cancelled;
        self
    }
}

fn structural_finding(
    meta: &CompiledRuleMeta,
    found: &StructuralMatch,
    rel_path: &str,
) -> RawFinding {
    RawFinding {
        rule_id: found.rule_id,
        rule_name: meta.rule_id.clone(),
        severity: meta.severity,
        message: meta.message.clone(),
        file: found.file,
        rel_path: rel_path.to_string(),
        span: found.span,
        trace: Vec::new(),
    }
}

fn parse_positive_timeout(secs: f64, flag: &str) -> Result<Duration, String> {
    if !secs.is_finite() || secs <= 0.0 {
        return Err(format!(
            "{flag} must be a positive finite number of seconds"
        ));
    }
    let dur = Duration::try_from_secs_f64(secs)
        .map_err(|err| format!("invalid value for {flag}: {err}"))?;
    if Instant::now().checked_add(dur).is_none() {
        return Err(format!("{flag} value {secs} overflows platform clock"));
    }
    Ok(dur)
}

fn validate_output_path(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("--output path must not be empty".to_string());
    }
    if let Ok(meta) = fs::metadata(path)
        && meta.is_dir()
    {
        return Err(format!("--output path `{}` is a directory", path.display()));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent_meta = fs::metadata(parent).map_err(|err| {
        format!(
            "--output parent directory `{}` is not accessible: {err}",
            parent.display()
        )
    })?;
    if !parent_meta.is_dir() {
        return Err(format!(
            "--output parent `{}` is not a directory",
            parent.display()
        ));
    }
    Ok(())
}

pub(crate) enum OutputWriteError {
    Cancelled,
    Io(io::Error),
}

impl From<io::Error> for OutputWriteError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

pub(crate) enum DiscoveryError {
    Cancelled,
    ScanTimedOut,
    Fatal(String),
}

impl From<String> for DiscoveryError {
    fn from(msg: String) -> Self {
        Self::Fatal(msg)
    }
}

pub(crate) fn record_incomplete(
    acc: &mut IncompleteCollector,
    sites: impl IntoIterator<Item = IncompleteSiteKey>,
    bounded_by_scan: bool,
) {
    for mut site in sites {
        if bounded_by_scan && site.code == IncompleteCode::FileTimeoutExceeded {
            site.code = IncompleteCode::ScanTimeoutExceeded;
        }
        acc.record(site);
    }
}

fn record_incomplete_with_headers(
    acc: &mut WorkerResult,
    sites: impl IntoIterator<Item = IncompleteSiteKey>,
    tu_file_id: FileId,
    header_rels: &FxHashMap<FileId, String>,
    bounded_by_scan: bool,
) {
    for mut site in sites {
        if bounded_by_scan && site.code == IncompleteCode::FileTimeoutExceeded {
            site.code = IncompleteCode::ScanTimeoutExceeded;
        }
        if site.file != tu_file_id
            && let Some(hrel) = header_rels.get(&site.file)
        {
            acc.header_incomplete.push(HeaderIncomplete {
                rel_path: hrel.clone(),
                span: site.span,
                code: site.code,
                rule: site.rule,
            });
        } else {
            acc.incomplete.record(site);
        }
    }
}

/// Sets each C-family target to the language it is analyzed in, dropping those no loaded rule
/// applies to. A header analyzed in both languages appears twice under one `FileId`.
fn assign_c_family_languages(
    pool: &rayon::ThreadPool,
    targets: &mut Vec<TargetFile>,
    active: &[LanguageId],
    max_file_bytes: u64,
) {
    let has_headers = targets.iter().any(|t| is_shared_header(&t.rel_path));
    let facts: Vec<Option<CFileFacts>> = pool.install(|| {
        targets
            .par_iter()
            .map(|t| {
                if !has_headers || !is_c_family(t.language) {
                    return None;
                }
                let text = read_bounded_utf8(&t.abs_path, max_file_bytes);
                Some(c_file_facts(&text.ok()??))
            })
            .collect()
    });
    let members: Vec<usize> = (0..targets.len())
        .filter(|&i| is_c_family(targets[i].language))
        .collect();
    let files: Vec<CFile<'_>> = members
        .iter()
        .map(|&i| CFile {
            rel_path: &targets[i].rel_path,
            language: targets[i].language,
            facts: facts[i].as_ref(),
        })
        .collect();
    let mut languages: FxHashMap<usize, Vec<LanguageId>> = members
        .iter()
        .copied()
        .zip(c_family_languages(&files, active))
        .collect();

    let mut kept = Vec::with_capacity(targets.len());
    let mut second_views = Vec::new();
    for (idx, mut target) in std::mem::take(targets).into_iter().enumerate() {
        let views = languages.remove(&idx);
        if views.as_ref().is_some_and(Vec::is_empty) {
            continue;
        }
        target.file_id = FileId(kept.len() as u32);
        if let Some(views) = views {
            target.language = views[0];
            if let Some(&second) = views.get(1) {
                second_views.push(TargetFile {
                    language: second,
                    ..target.clone()
                });
            }
        }
        kept.push(target);
    }
    kept.append(&mut second_views);
    *targets = kept;
}

pub(crate) fn is_active_target_language(lang: LanguageId, active_langs: &[LanguageId]) -> bool {
    active_langs.contains(&lang)
}

/// The rule matches of one C or C++ translation unit.
#[derive(Clone, Default)]
pub(crate) struct TuSpecs {
    pub(crate) bound: BTreeMap<(CallableId, RuleId), BoundTaintSpecs>,
    pub(crate) unanalyzed: Vec<(TaintClauseKind, IncompleteSiteKey)>,
}

pub(crate) fn bind_tu_taint_specs(
    file_cfgs: &FileCfgs,
    ast: &NormalizedAst,
    raw_taint_specs: &[RawSpecMatch],
    indirect_sink_hints: &[IndirectSinkHint],
    matched_indirect_sites: &mut FxHashSet<(CallableId, IlNodeId)>,
) -> (TuSpecs, BTreeSet<RuleId>) {
    let mut rule_ids: BTreeSet<RuleId> = BTreeSet::new();
    for spec in raw_taint_specs {
        rule_ids.insert(spec.rule_id);
    }
    for hint in indirect_sink_hints {
        rule_ids.insert(hint.rule_id);
    }
    let mut bound_specs: BTreeMap<(CallableId, RuleId), BoundTaintSpecs> = BTreeMap::new();
    for &rid in &rule_ids {
        for cfg in &file_cfgs.cfgs {
            let bound =
                bind_taint_specs_resolved(cfg, ast, raw_taint_specs, rid, indirect_sink_hints);
            if !bound.is_empty() {
                for &site in &bound.sink_matches {
                    matched_indirect_sites.insert((cfg.callable, site));
                }
                for &site in bound.sources.keys() {
                    matched_indirect_sites.insert((cfg.callable, site));
                }
                for &site in &bound.sanitizers {
                    matched_indirect_sites.insert((cfg.callable, site));
                }
                bound_specs.insert((cfg.callable, rid), bound);
            }
        }
    }
    let specs = TuSpecs {
        bound: bound_specs,
        unanalyzed: unanalyzed_matches_by_role(file_cfgs, ast, raw_taint_specs),
    };
    (specs, rule_ids)
}

/// The matches that no translation unit takes up. A header is analyzed once for each file that
/// includes it, and can hold code that makes sense in only some of them. All matches in the body of
/// a macro are at the place of its call, so a unit settles a place only if it loses none there.
pub(crate) fn unanalyzed_in_all<'a>(
    units: impl Iterator<Item = &'a TuSpecs> + Clone,
) -> impl Iterator<Item = IncompleteSiteKey> {
    let lost_in = |unit: &TuSpecs| -> FxHashSet<(TaintClauseKind, IncompleteSiteKey)> {
        unit.unanalyzed.iter().copied().collect()
    };
    let mut lost: FxHashSet<_> = units.clone().flat_map(lost_in).collect();
    if !lost.is_empty() {
        for unit in units {
            let lost_here = lost_in(unit);
            for (&(_, rule), bound) in &unit.bound {
                for (role, file, span) in bound.places() {
                    let code = IncompleteCode::UnsupportedLanguageConstruct;
                    let place = (role, IncompleteSiteKey::new(file, span, code, Some(rule)));
                    if !lost_here.contains(&place) {
                        lost.remove(&place);
                    }
                }
            }
        }
    }
    lost.into_iter().map(|(_, site)| site)
}

pub(crate) fn remap_tu_headers(
    local_header_rels: &FxHashMap<FileId, String>,
    cfgs: &mut FileCfgs,
    remap_summary: impl FnOnce(&dyn Fn(FileId) -> FileId),
    specs: &mut TuSpecs,
    resolve_fid: &dyn Fn(&str, FileId) -> FileId,
) {
    if local_header_rels.is_empty() {
        return;
    }
    let map_file = |fid: FileId| -> FileId {
        local_header_rels
            .get(&fid)
            .map(|rel| resolve_fid(rel, fid))
            .unwrap_or(fid)
    };
    for cfg in &mut cfgs.cfgs {
        cfg.remap_origin_files(map_file);
    }
    remap_summary(&map_file);
    for bound in specs.bound.values_mut() {
        bound.remap_files(map_file);
    }
    for (_, site) in &mut specs.unanalyzed {
        site.file = map_file(site.file);
    }
}

type PreboundFileRef<'a> = (FileId, &'a FileCfgs, &'a TuSpecs, &'a BTreeSet<RuleId>);

#[allow(clippy::too_many_arguments)]
fn solve_and_materialize_prebound(
    pool: &rayon::ThreadPool,
    program_model: &ProgramModel,
    files: &[PreboundFileRef<'_>],
    models: &LibraryModelCatalog,
    taint_limits: &TaintLimits<'_>,
    rule_meta_map: &FxHashMap<RuleId, CompiledRuleMeta>,
    file_paths: &FxHashMap<FileId, String>,
    file_abs_paths: &FxHashMap<FileId, PathBuf>,
    max_file_bytes: u64,
    interproc_acc: &mut InterprocAccum<'_>,
) {
    record_incomplete(
        interproc_acc.all_incomplete,
        program_model.incomplete.clone(),
        false,
    );
    record_incomplete(
        interproc_acc.all_incomplete,
        unanalyzed_in_all(files.iter().map(|&(_, _, specs, _)| specs)),
        false,
    );

    let mut cfg_map: BTreeMap<FuncId, &FunctionCfg> = BTreeMap::new();
    let empty_raw_specs: BTreeMap<FileId, &[RawSpecMatch]> = BTreeMap::new();
    let mut rule_ids_set: BTreeSet<RuleId> = BTreeSet::new();
    let mut bound_by_rule: BTreeMap<RuleId, BTreeMap<FuncId, &BoundTaintSpecs>> = BTreeMap::new();

    for &(file_id, cfgs, specs, rids) in files {
        for &rid in rids {
            rule_ids_set.insert(rid);
        }
        for cfg in &cfgs.cfgs {
            if let Some(fid) = program_model.func_id(file_id, cfg.callable) {
                cfg_map.insert(fid, cfg);
                for (&(cid, rid), bs) in &specs.bound {
                    if cid == cfg.callable {
                        bound_by_rule.entry(rid).or_default().insert(fid, bs);
                    }
                }
            }
        }
    }

    let rule_ids: Vec<RuleId> = rule_ids_set.into_iter().collect();
    let empty_bound: BTreeMap<FuncId, &BoundTaintSpecs> = BTreeMap::new();
    let outputs: Vec<_> = pool.install(|| {
        rule_ids
            .par_iter()
            .map(|&rule_id| {
                let prebound = bound_by_rule.get(&rule_id).unwrap_or(&empty_bound);
                solve_taint_rule_with_bound_specs(
                    program_model,
                    &cfg_map,
                    prebound,
                    &empty_raw_specs,
                    rule_id,
                    models,
                    taint_limits,
                )
            })
            .collect()
    });

    *interproc_acc.lost_taint_skipped |= outputs.iter().any(|o| o.lost_taint_skipped);
    materialize_interproc_findings(
        outputs,
        interproc_acc.all_incomplete,
        rule_meta_map,
        file_paths,
        file_abs_paths,
        interproc_acc.text_store,
        max_file_bytes,
        interproc_acc.all_findings,
    );
}

#[allow(clippy::too_many_arguments)]
fn materialize_interproc_findings(
    outputs: Vec<InterprocOutput>,
    all_incomplete: &mut IncompleteCollector,
    rule_meta_map: &FxHashMap<RuleId, CompiledRuleMeta>,
    file_paths: &FxHashMap<FileId, String>,
    file_abs_paths: &FxHashMap<FileId, PathBuf>,
    text_store: &mut FxHashMap<FileId, Arc<str>>,
    max_file_bytes: u64,
    all_findings: &mut Vec<RawFinding>,
) {
    let mut pending_findings: Vec<RawFinding> = Vec::new();
    for tout in outputs {
        record_incomplete(all_incomplete, tout.incomplete, false);
        for tf in tout.findings {
            if let Some(meta) = rule_meta_map.get(&tf.rule_id) {
                let path_of = |file| file_paths.get(&file).cloned().unwrap_or_default();
                pending_findings.push(raw_taint_finding(tf, meta, path_of));
            }
        }
    }
    let needed_files: BTreeSet<FileId> = pending_findings
        .iter()
        .flat_map(|f| f.trace.iter().map(|step| step.file).chain([f.file]))
        .collect();

    // Load source text on demand ONLY for files referenced by taint findings or traces (ADR 0005).
    for fid in needed_files {
        if !text_store.contains_key(&fid)
            && let Some(abs) = file_abs_paths.get(&fid)
            && let Ok(Some(content)) = read_bounded_utf8(abs, max_file_bytes)
        {
            text_store.insert(fid, Arc::<str>::from(content));
        }
    }
    hydrate_trace_snippets(&mut pending_findings, text_store);
    all_findings.extend(pending_findings);
}

pub(crate) fn compute_header_rel_path(
    header_path: &Path,
    header_base_dir: Option<&Path>,
    tu_dir: Option<&Path>,
) -> String {
    let canon = fs::canonicalize(header_path).unwrap_or_else(|_| header_path.to_path_buf());
    if let Some(base) = header_base_dir
        && let Ok(rel) = canon.strip_prefix(base)
    {
        return normalize_slashes(rel);
    }
    if let Some(base) = header_base_dir
        && let Ok(rel) = header_path.strip_prefix(base)
    {
        return normalize_slashes(rel);
    }
    if let Some(dir) = tu_dir
        && let Ok(rel) = header_path.strip_prefix(dir)
    {
        return normalize_slashes(rel);
    }
    normalize_slashes(&canon)
}

pub(crate) fn install_cancel_handler() -> Arc<AtomicBool> {
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_cb = Arc::clone(&cancel);
    if let Err(err) = ctrlc::set_handler(move || {
        cancel_cb.store(true, Ordering::Relaxed);
    }) {
        eprintln!("warning: failed to install signal cancellation handler: {err}");
    }
    cancel
}

pub(crate) fn read_bounded_utf8(path: &Path, max_bytes: u64) -> Result<Option<String>, io::Error> {
    let meta = fs::metadata(path)?;
    if meta.len() > max_bytes {
        return Ok(None);
    }
    let file = fs::File::open(path)?;
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Ok(None);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

pub(crate) fn write_output_atomic(
    path: &Path,
    data: &[u8],
    cancel: &AtomicBool,
) -> Result<(), OutputWriteError> {
    // Write directly to existing special non-regular files (e.g. /dev/null or FIFOs)
    // instead of attempting to create a sibling temp file in e.g. /dev/.
    if let Ok(meta) = fs::metadata(path)
        && !meta.file_type().is_file()
    {
        if cancel.load(Ordering::Relaxed) {
            return Err(OutputWriteError::Cancelled);
        }
        let mut file = OpenOptions::new().write(true).open(path)?;
        file.write_all(data)?;
        file.flush()?;
        return Ok(());
    }

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "report".to_string());
    let pid = std::process::id();

    let (tmp_path, mut tmp_file) = loop {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.octoscanner-{pid}-{seq}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(OutputWriteError::Io(err)),
        }
    };

    let write_res = tmp_file.write_all(data).and_then(|()| tmp_file.flush());
    // Close the file handle explicitly before any unlink or rename.
    drop(tmp_file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(OutputWriteError::Io(err));
    }
    if cancel.load(Ordering::Relaxed) {
        let _ = fs::remove_file(&tmp_path);
        return Err(OutputWriteError::Cancelled);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(OutputWriteError::Io(err));
    }
    Ok(())
}

pub(crate) struct ValidatedScanConfig {
    pub(crate) file_timeout: Duration,
    pub(crate) scan_deadline: Option<Instant>,
    pub(crate) include_set: Option<GlobSet>,
    pub(crate) exclude_set: Option<GlobSet>,
    pub(crate) parsed_c_defines: Vec<(String, Option<String>)>,
}

pub(crate) fn validate_scan_config(config: &ScanConfig) -> Result<ValidatedScanConfig, String> {
    for (flag, is_zero) in [
        ("--jobs", config.jobs == 0),
        ("--max-file-bytes", config.max_file_bytes == 0),
        ("--max-syntax-depth", config.max_syntax_depth == 0),
        ("--max-syntax-nodes", config.max_syntax_nodes == 0),
        ("--max-match-states", config.max_match_states == 0),
        ("--max-cfg-iters", config.max_cfg_iters == 0),
        ("--max-scc-rounds", config.max_scc_rounds == 0),
        ("--max-shape-depth", config.max_shape_depth == 0),
        (
            "--max-polymorphic-targets",
            config.max_polymorphic_targets == 0,
        ),
        ("--max-trace-hops", config.max_trace_hops == 0),
    ] {
        if is_zero {
            return Err(format!("{flag} must be at least 1"));
        }
    }
    let file_timeout = parse_positive_timeout(config.file_timeout, "--file-timeout")?;
    let scan_deadline = match config.timeout {
        Some(secs) => {
            let d = parse_positive_timeout(secs, "--timeout")?;
            let deadline = Instant::now()
                .checked_add(d)
                .ok_or_else(|| format!("--timeout value {secs} overflows platform clock"))?;
            Some(deadline)
        }
        None => None,
    };
    if let Some(out_path) = &config.output {
        validate_output_path(out_path)?;
    }
    let include_set = build_glob_set(&config.include, "--include")?;
    let exclude_set = build_glob_set(&config.exclude, "--exclude")?;
    let mut parsed_c_defines: Vec<(String, Option<String>)> =
        Vec::with_capacity(config.defines.len());
    for raw_def in &config.defines {
        parsed_c_defines.push(parse_define_flag(raw_def)?);
    }
    Ok(ValidatedScanConfig {
        file_timeout,
        scan_deadline,
        include_set,
        exclude_set,
        parsed_c_defines,
    })
}

pub fn run_scan(
    config: ScanConfig,
    compiled: CompiledRuleSet,
    host: &LanguageRegistry,
) -> ExitCode {
    run_scan_with_cfg_threshold(config, compiled, host, TWO_PASS_CFG_THRESHOLD)
}

/// Runs a batch scan with an explicit two-pass CFG lowering file-count threshold.
/// Exposed so integration tests can assert byte-for-byte parity between single-pass and two-pass.
pub fn run_scan_with_cfg_threshold(
    config: ScanConfig,
    compiled: CompiledRuleSet,
    host: &LanguageRegistry,
    two_pass_threshold: usize,
) -> ExitCode {
    let ValidatedScanConfig {
        file_timeout,
        scan_deadline,
        include_set,
        exclude_set,
        parsed_c_defines,
    } = match validate_scan_config(&config) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    let cancel = install_cancel_handler();

    let discovery_opts = DiscoveryOptions {
        include_set: include_set.as_ref(),
        exclude_set: exclude_set.as_ref(),
        no_gitignore: config.no_gitignore,
        include_tests: config.include_tests,
        scan_deadline,
        cancel: cancel.as_ref(),
    };

    let (mut discovery, discovery_timed_out) =
        match discover_checked_targets(&config, compiled.active_languages(), &discovery_opts) {
            Ok(d) => (d, false),
            Err(DiscoveryError::Cancelled) => {
                eprintln!("cancelled: scan interrupted by signal");
                return ExitCode::from(130);
            }
            Err(DiscoveryError::ScanTimedOut) => (
                DiscoveryOutput {
                    targets: Vec::new(),
                    skipped_paths: Vec::new(),
                    unused_ignore_files: BTreeSet::new(),
                    probe_root: PathBuf::from("."),
                    header_base_dir: None,
                },
                true,
            ),
            Err(DiscoveryError::Fatal(msg)) => {
                eprintln!("error: {msg}");
                return ExitCode::from(2);
            }
        };

    if cancel.load(Ordering::Relaxed) {
        eprintln!("cancelled: scan interrupted by signal");
        return ExitCode::from(130);
    }
    warn_of_unused_ignore_files(&discovery.unused_ignore_files);
    if discovery.targets.is_empty() && !discovery_timed_out {
        eprintln!(
            "warning: no file was scanned: none fits the paths, the filters and the languages of the rules"
        );
    }

    let pool = match rayon::ThreadPoolBuilder::new()
        .num_threads(config.jobs)
        .build()
    {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: failed to create worker pool: {err}");
            return ExitCode::from(2);
        }
    };

    assign_c_family_languages(
        &pool,
        &mut discovery.targets,
        compiled.active_languages(),
        config.max_file_bytes,
    );

    let rule_meta: Vec<_> = compiled.rules().to_vec();
    let has_taint_rules = rule_meta.iter().any(|r| r.mode == RuleMode::Taint);
    let has_c_search_rules = rule_meta
        .iter()
        .any(|r| r.mode == RuleMode::Search && r.languages.contains(&LanguageId::C));
    let has_c_taint_rules = rule_meta
        .iter()
        .any(|r| r.mode == RuleMode::Taint && r.languages.contains(&LanguageId::C));
    let has_c_targets = discovery
        .targets
        .iter()
        .any(|t| t.language == LanguageId::C);
    let has_cpp_search_rules = rule_meta
        .iter()
        .any(|r| r.mode == RuleMode::Search && r.languages.contains(&LanguageId::Cpp));
    let has_cpp_taint_rules = rule_meta
        .iter()
        .any(|r| r.mode == RuleMode::Taint && r.languages.contains(&LanguageId::Cpp));
    let has_cpp_targets = discovery
        .targets
        .iter()
        .any(|t| t.language == LanguageId::Cpp);
    let c_build_metadata = if config.compile_commands.is_some()
        || (has_c_taint_rules && has_c_targets)
        || (has_cpp_taint_rules && has_cpp_targets)
    {
        let mut meta_probe = FsPathProbe::new(discovery.probe_root.clone());
        load_c_build_metadata(
            &discovery.probe_root,
            config.compile_commands.as_deref(),
            &config.include_dirs,
            &parsed_c_defines,
            &mut meta_probe,
        )
    } else {
        octo_lang::CBuildMetadata::fallback(discovery.probe_root.clone())
    };
    let is_database_unmatched = c_build_metadata.is_database_unmatched(
        (discovery.targets.iter())
            .filter(|t| is_c_family(t.language))
            .map(|t| t.abs_path.as_path()),
    );
    let rule_descriptors: Vec<RuleDescriptor> = rule_meta
        .iter()
        .map(|r| RuleDescriptor {
            id: r.rule_id.clone(),
            short_description: r.message.clone(),
            default_level: r.severity,
        })
        .collect();
    let rule_names: FxHashMap<RuleId, String> = rule_meta
        .iter()
        .map(|r| (r.id, r.rule_id.clone()))
        .collect();
    let rule_meta_map: FxHashMap<RuleId, _> = rule_meta.into_iter().map(|r| (r.id, r)).collect();

    let match_limits = MatchLimits {
        max_states: config.max_match_states,
    };
    let taint_limits = TaintLimits {
        find_lost_taint: config.report_lost_taint || config.strict_complete,
        max_cfg_iters: config.max_cfg_iters,
        max_scc_rounds: config.max_scc_rounds,
        max_shape_depth: config.max_shape_depth,
        max_polymorphic_targets: config.max_polymorphic_targets,
        max_trace_hops: config.max_trace_hops,
        deadline: scan_deadline,
        cancel: Some(cancel.as_ref()),
    };
    let library_models = LibraryModelCatalog::default_python();
    let c_models = LibraryModelCatalog::default_c();
    let go_models = LibraryModelCatalog::default_go();
    let probe_root = discovery.probe_root.clone();
    let explicit_python_roots = resolve_explicit_python_roots(&config.python_roots, &probe_root);
    let has_go_rules = compiled.active_languages().contains(&LanguageId::Go);
    let mut go_target = GoTargetConfig::host_default();
    if let Some(os) = &config.goos {
        go_target.goos = os.clone();
    }
    if let Some(arch) = &config.goarch {
        go_target.goarch = arch.clone();
    }
    go_target.include_tests = config.include_tests;
    let go_load = if has_go_rules {
        discover_go_metadata(&probe_root, config.include_tests)
    } else {
        GoMetadataLoad::default()
    };
    let go_metadata = go_load.metadata;

    let mut file_paths: FxHashMap<FileId, String> = discovery
        .targets
        .iter()
        .map(|t| (t.file_id, t.rel_path.clone()))
        .collect();
    let mut file_abs_paths: FxHashMap<FileId, PathBuf> = discovery
        .targets
        .iter()
        .map(|t| (t.file_id, t.abs_path.clone()))
        .collect();
    let target_id_by_rel: FxHashMap<String, FileId> = discovery
        .targets
        .iter()
        .map(|t| (t.rel_path.clone(), t.file_id))
        .collect();

    // Record default vendor/site-packages/testdata/system-header exclusions as SkippedScope.
    let mut skipped_collector = IncompleteCollector::new();
    let base_skipped_id = discovery.targets.len() as u32;
    if discovery_timed_out {
        let fid = FileId(base_skipped_id);
        skipped_collector.record(IncompleteSiteKey::new(
            fid,
            ByteSpan::new(0, 0),
            IncompleteCode::ScanTimeoutExceeded,
            None,
        ));
    }
    let skipped_offset = base_skipped_id + u32::from(discovery_timed_out);
    let skipped_count = discovery.skipped_paths.len() as u32;
    for (idx, rel) in discovery.skipped_paths.into_iter().enumerate() {
        let fid = FileId(skipped_offset + idx as u32);
        file_paths.insert(fid, rel);
        skipped_collector.record(IncompleteSiteKey::new(
            fid,
            ByteSpan::new(0, 0),
            IncompleteCode::ExcludedByIgnoreOrVendor,
            None,
        ));
    }
    let next_header_id_base = skipped_offset + skipped_count;
    let header_base_dir = discovery.header_base_dir.clone();

    let py_target_count = discovery
        .targets
        .iter()
        .filter(|t| t.language == LanguageId::Python)
        .count();
    let go_target_count = discovery
        .targets
        .iter()
        .filter(|t| t.language == LanguageId::Go)
        .count();
    let py_two_pass = has_taint_rules && py_target_count >= two_pass_threshold;
    let go_two_pass = has_taint_rules && go_target_count >= two_pass_threshold;

    let mut worker_result = pool.install(|| {
        discovery
            .targets
            .par_iter()
            .fold(WorkerResult::new, |mut acc, target| {
                if cancel.load(Ordering::Relaxed) {
                    acc.cancelled = true;
                    return acc;
                }
                if scan_deadline.is_some_and(|d| Instant::now() >= d) {
                    acc.incomplete.record(IncompleteSiteKey::new(
                        target.file_id,
                        ByteSpan::new(0, 0),
                        IncompleteCode::ScanTimeoutExceeded,
                        None,
                    ));
                    return acc;
                }

                let content = match read_bounded_utf8(&target.abs_path, config.max_file_bytes) {
                    Ok(Some(content)) => content,
                    Ok(None) => {
                        acc.incomplete.record(IncompleteSiteKey::new(
                            target.file_id,
                            ByteSpan::new(0, 0),
                            IncompleteCode::FileSizeLimitExceeded,
                            None,
                        ));
                        return acc;
                    }
                    Err(_err) => {
                        acc.incomplete.record(IncompleteSiteKey::new(
                            target.file_id,
                            ByteSpan::new(0, 0),
                            IncompleteCode::SourceReadError,
                            None,
                        ));
                        return acc;
                    }
                };
                let text = Arc::<str>::from(content);

                // Filter inactive Go platform files (`_GOOS`, `_GOARCH`, `//go:build`, `// +build`)
                // before parsing, matching, or taint solving.
                if target.language == LanguageId::Go {
                    let build_eval =
                        eval_go_file_build_constraint(&target.rel_path, &text, &go_target);
                    if let Some(code) = build_eval.diagnostic {
                        acc.incomplete.record(IncompleteSiteKey::new(
                            target.file_id,
                            ByteSpan::new(0, 0),
                            code,
                            None,
                        ));
                    }
                    if !build_eval.active {
                        return acc;
                    }
                }

                let own_deadline = Instant::now().checked_add(file_timeout);
                let (effective_deadline, bounded_by_scan) = match (scan_deadline, own_deadline) {
                    (Some(sd), Some(od)) if sd <= od => (Some(sd), true),
                    (Some(sd), None) => (Some(sd), true),
                    (_, od) => (od, false),
                };

                let parse_limits = ParseLimits {
                    max_syntax_depth: config.max_syntax_depth,
                    max_syntax_nodes: config.max_syntax_nodes,
                    deadline: effective_deadline,
                    cancel: Some(cancel.as_ref()),
                };

                let mut search_findings = Vec::new();
                let mut taint_data: Option<TaintFileData> = None;
                let mut go_taint_data: Option<GoTaintFileData> = None;
                let mut c_taint_data: Option<CTaintFileData> = None;
                let mut cpp_taint_data: Option<CppTaintFileData> = None;

                if target.language == LanguageId::C || target.language == LanguageId::Cpp {
                    let is_cpp = target.language == LanguageId::Cpp;
                    let has_lang_search = if is_cpp {
                        has_cpp_search_rules
                    } else {
                        has_c_search_rules
                    };
                    let has_lang_taint = if is_cpp {
                        has_cpp_taint_rules
                    } else {
                        has_c_taint_rules
                    };
                    // ADR 0002 & ADR 0004 Strict Dual-View Matching:
                    // 1. ONLY `mode: search` rules run on the ORIGINAL unpreprocessed NormalizedAst.
                    if has_lang_search {
                        let lowered_orig = parse_and_lower_file_with_limits(
                            target.file_id,
                            target.language,
                            Arc::clone(&text),
                            &parse_limits,
                        );
                        if lowered_orig.cancelled || cancel.load(Ordering::Relaxed) {
                            acc.cancelled = true;
                            return acc;
                        }
                        record_incomplete(
                            &mut acc.incomplete,
                            lowered_orig.incomplete,
                            bounded_by_scan,
                        );
                        if lowered_orig.timed_out {
                            return acc;
                        }
                        let orig_match = match_file_with_mode(
                            &compiled,
                            &lowered_orig.ast,
                            target.file_id,
                            &match_limits,
                            Some(RuleMode::Search),
                            effective_deadline,
                            Some(cancel.as_ref()),
                        );
                        if orig_match.cancelled || cancel.load(Ordering::Relaxed) {
                            acc.cancelled = true;
                            return acc;
                        }
                        record_incomplete(
                            &mut acc.incomplete,
                            orig_match.incomplete,
                            bounded_by_scan,
                        );
                        search_findings = orig_match.findings;
                        drop(lowered_orig.ast);
                    }

                    // 2. ONLY `mode: taint` rules run on the bounded expanded view, keeping true
                    // OriginSpan provenance for both the TU file and any `#include`d headers
                    // (`.h` headers are preprocessed and parsed in each including TU's language).
                    if has_lang_taint {
                        let tu_preproc_cfg = c_build_metadata.preproc_config_for(&target.abs_path);
                        let lowered_exp = if is_cpp {
                            preprocess_and_lower_cpp_file(
                                target.file_id,
                                Some(&target.abs_path),
                                Arc::clone(&text),
                                &tu_preproc_cfg,
                                &parse_limits,
                            )
                        } else {
                            preprocess_and_lower_c_file(
                                target.file_id,
                                Some(&target.abs_path),
                                Arc::clone(&text),
                                &tu_preproc_cfg,
                                &parse_limits,
                            )
                        };
                        if lowered_exp.cancelled || cancel.load(Ordering::Relaxed) {
                            acc.cancelled = true;
                            return acc;
                        }
                        let mut local_header_rels: FxHashMap<FileId, String> = FxHashMap::default();
                        for hdr in lowered_exp.included_headers {
                            let rel = compute_header_rel_path(
                                &hdr.path,
                                header_base_dir.as_deref(),
                                target.abs_path.parent(),
                            );
                            // Retain only header path (not text) so clean headers are dropped
                            // immediately; text is reloaded on demand for findings/diagnostics (ADR 0005).
                            acc.header_abs_paths.push((rel.clone(), hdr.path));
                            local_header_rels.insert(hdr.file_id, rel);
                        }
                        record_incomplete_with_headers(
                            &mut acc,
                            lowered_exp.incomplete,
                            target.file_id,
                            &local_header_rels,
                            bounded_by_scan,
                        );
                        // A timeout here keeps the findings the search view already made.
                        if !lowered_exp.timed_out {
                            let exp_match = match_file_with_mode(
                                &compiled,
                                &lowered_exp.ast,
                                target.file_id,
                                &match_limits,
                                Some(RuleMode::Taint),
                                effective_deadline,
                                Some(cancel.as_ref()),
                            );
                            if exp_match.cancelled || cancel.load(Ordering::Relaxed) {
                                acc.cancelled = true;
                                return acc;
                            }
                            let mapped_match_incomplete =
                                exp_match.incomplete.into_iter().map(|mut key| {
                                    let orig = lowered_exp.ast.resolve_origin(key.span);
                                    key.file = orig.file;
                                    key.span = orig.range;
                                    key
                                });
                            record_incomplete_with_headers(
                                &mut acc,
                                mapped_match_incomplete,
                                target.file_id,
                                &local_header_rels,
                                bounded_by_scan,
                            );
                            if is_cpp {
                                // ADR 0005 batch memory discipline: the bounded preprocessor already
                                // expanded local `#include`s into `lowered_exp.ast`, so every class
                                // and destructor visible to this TU is present locally. Lower CFGs,
                                // extract summary, bind specs, and DROP `lowered_exp.ast` immediately.
                                let local_types = extract_cpp_known_types(&lowered_exp.ast);
                                let (mut file_cfgs, mut summary) =
                                    lower_cpp_file_and_extract_summary(
                                        target.file_id,
                                        &target.rel_path,
                                        &lowered_exp.ast,
                                        &local_types,
                                        &lowered_exp.include_facts,
                                    );
                                let (bound_specs, cpp_rule_ids) = bind_tu_taint_specs(
                                    &file_cfgs,
                                    &lowered_exp.ast,
                                    &exp_match.raw_taint_specs,
                                    &exp_match.indirect_sink_hints,
                                    &mut summary.matched_indirect_sites,
                                );
                                file_cfgs.drop_symbols();
                                cpp_taint_data = Some(CppTaintFileData {
                                    file_id: target.file_id,
                                    cfgs: file_cfgs,
                                    summary,
                                    bound_specs,
                                    rule_ids: cpp_rule_ids,
                                    local_header_rels,
                                });
                                drop(lowered_exp.ast);
                            } else {
                                let mut file_cfgs =
                                    lower_file_to_cfgs(&lowered_exp.ast, target.file_id);
                                let mut summary = extract_c_file_index_summary(
                                    target.file_id,
                                    &target.rel_path,
                                    &lowered_exp.ast,
                                    &file_cfgs,
                                    &lowered_exp.include_facts,
                                );
                                let (bound_specs, c_rule_ids) = bind_tu_taint_specs(
                                    &file_cfgs,
                                    &lowered_exp.ast,
                                    &exp_match.raw_taint_specs,
                                    &exp_match.indirect_sink_hints,
                                    &mut summary.matched_indirect_sites,
                                );
                                file_cfgs.drop_symbols();
                                c_taint_data = Some(CTaintFileData {
                                    file_id: target.file_id,
                                    cfgs: file_cfgs,
                                    summary,
                                    bound_specs,
                                    rule_ids: c_rule_ids,
                                    local_header_rels,
                                });
                                // Drop lowered expanded AST immediately after CFG, summary, and spec binding (ADR 0005).
                                drop(lowered_exp.ast);
                            }
                        }
                    }
                } else {
                    let mut lowered = parse_and_lower_file_with_limits(
                        target.file_id,
                        target.language,
                        Arc::clone(&text),
                        &parse_limits,
                    );
                    if lowered.cancelled || cancel.load(Ordering::Relaxed) {
                        acc.cancelled = true;
                        return acc;
                    }
                    let incomplete = std::mem::take(&mut lowered.incomplete);
                    record_incomplete(&mut acc.incomplete, incomplete, bounded_by_scan);
                    if lowered.timed_out {
                        return acc;
                    }

                    let match_out = match_file_with_mode(
                        &compiled,
                        &lowered.ast,
                        target.file_id,
                        &match_limits,
                        None,
                        effective_deadline,
                        Some(cancel.as_ref()),
                    );
                    if match_out.cancelled || cancel.load(Ordering::Relaxed) {
                        acc.cancelled = true;
                        return acc;
                    }
                    record_incomplete(&mut acc.incomplete, match_out.incomplete, bounded_by_scan);
                    search_findings = match_out.findings;

                    if has_taint_rules {
                        let mut file_cfgs = lower_file_to_cfgs(&lowered.ast, target.file_id);
                        let lost = unanalyzed_matches(
                            &file_cfgs,
                            &lowered.ast,
                            &match_out.raw_taint_specs,
                        );
                        record_incomplete(&mut acc.incomplete, lost, false);
                        if target.language == LanguageId::Python {
                            let summary = extract_file_index_summary(
                                target.file_id,
                                &target.rel_path,
                                &lowered,
                                &file_cfgs,
                            );
                            file_cfgs.drop_symbols();
                            let (cfgs, rule_endpoints) = if py_two_pass {
                                let eps =
                                    collect_rule_endpoints(&file_cfgs, &match_out.raw_taint_specs);
                                drop(file_cfgs);
                                (None, eps)
                            } else {
                                (Some(file_cfgs), Vec::new())
                            };
                            taint_data = Some(TaintFileData {
                                file_id: target.file_id,
                                cfgs,
                                summary,
                                raw_specs: match_out.raw_taint_specs,
                                rule_endpoints,
                            });
                        } else if target.language == LanguageId::Go {
                            let summary = extract_go_file_summary(
                                target.file_id,
                                &target.rel_path,
                                &lowered.ast,
                                &file_cfgs,
                                &go_target,
                            );
                            file_cfgs.drop_symbols();
                            let (cfgs, rule_endpoints) = if go_two_pass {
                                let eps =
                                    collect_rule_endpoints(&file_cfgs, &match_out.raw_taint_specs);
                                drop(file_cfgs);
                                (None, eps)
                            } else {
                                (Some(file_cfgs), Vec::new())
                            };
                            go_taint_data = Some(GoTaintFileData {
                                file_id: target.file_id,
                                cfgs,
                                summary,
                                raw_specs: match_out.raw_taint_specs,
                                rule_endpoints,
                            });
                        }
                    }

                    let imports = lowered.imports.map(|facts| (target.file_id, facts));
                    acc.imports.extend(imports);
                    // Drop lowered AST immediately after matching, CFG lowering, and summary extraction
                    // to bound batch RSS (ADR 0005).
                    drop(lowered.ast);
                }

                if !search_findings.is_empty() {
                    let mut pushed_tu_text = false;
                    let mut ensure_tu_text = |acc: &mut WorkerResult| {
                        if !pushed_tu_text {
                            acc.finding_texts.push((target.file_id, Arc::clone(&text)));
                            pushed_tu_text = true;
                        }
                    };
                    for m in search_findings {
                        if let Some(meta) = rule_meta_map.get(&m.rule_id) {
                            ensure_tu_text(&mut acc);
                            acc.findings
                                .push(structural_finding(meta, &m, &target.rel_path));
                        }
                    }
                } else {
                    // Release source buffer immediately for files without structural findings (ADR 0005);
                    // cross-file taint findings reload text on demand only for referenced files.
                    drop(text);
                }
                if let Some(td) = taint_data {
                    acc.taint_files.push(td);
                }
                if let Some(gd) = go_taint_data {
                    acc.go_taint_files.push(gd);
                }
                if let Some(ctd) = c_taint_data {
                    acc.c_taint_files.push(ctd);
                }
                if let Some(cpptd) = cpp_taint_data {
                    acc.cpp_taint_files.push(cpptd);
                }

                acc
            })
            .reduce(WorkerResult::new, WorkerResult::merge)
    });

    if worker_result.cancelled || cancel.load(Ordering::Relaxed) {
        eprintln!("cancelled: scan interrupted by signal");
        return ExitCode::from(130);
    }

    let imports = std::mem::take(&mut worker_result.imports);
    let followed = follow_project(
        imports
            .iter()
            .map(|(file, facts)| (*file, file_paths[file].as_str(), facts)),
        &explicit_python_roots,
        &go_metadata,
        &mut FsPathProbe::new(probe_root.clone()),
        &compiled,
        Some(&pool),
    );
    drop(imports);
    for &file in &followed.exceeded {
        worker_result.incomplete.record(IncompleteSiteKey::new(
            file,
            ByteSpan::new(0, 0),
            IncompleteCode::ImportedNameBudgetExceeded,
            None,
        ));
    }
    if !followed.files.is_empty() {
        let rules = rules_to_run_again(&compiled, followed.files.values());
        let match_file_again = |target: &TargetFile| {
            let file = target.file_id;
            let names = followed.files.get(&file)?;
            let text = read_bounded_utf8(&target.abs_path, config.max_file_bytes).ok()??;
            let text = Arc::<str>::from(text);
            let own_deadline = Instant::now().checked_add(file_timeout);
            let bounded_by_scan =
                scan_deadline.is_some_and(|scan| own_deadline.is_none_or(|own| scan <= own));
            let limits = ParseLimits {
                max_syntax_depth: config.max_syntax_depth,
                max_syntax_nodes: config.max_syntax_nodes,
                deadline: if bounded_by_scan {
                    scan_deadline
                } else {
                    own_deadline
                },
                cancel: Some(cancel.as_ref()),
            };
            let (cfgs, output) = match_again(
                file,
                target.language,
                Arc::clone(&text),
                names,
                &rules,
                &limits,
                &match_limits,
            );
            let two_pass = match target.language {
                LanguageId::Python => py_two_pass,
                _ => go_two_pass,
            };
            let cfgs = cfgs.filter(|_| two_pass);
            let endpoints = cfgs.map_or_else(Vec::new, |cfgs| {
                collect_rule_endpoints(&cfgs, &output.raw_taint_specs)
            });
            Some((file, text, output, endpoints, bounded_by_scan))
        };
        let again: Vec<_> = pool.install(|| {
            let targets = discovery.targets.par_iter();
            targets.filter_map(match_file_again).collect()
        });
        if cancel.load(Ordering::Relaxed) {
            eprintln!("cancelled: scan interrupted by signal");
            return ExitCode::from(130);
        }
        let replaced = |file: FileId, rule: RuleId| {
            let names = followed.files.get(&file);
            names.is_some_and(|names| names.rules.binary_search(&rule).is_ok())
        };
        worker_result
            .findings
            .retain(|found| !replaced(found.file, found.rule_id));
        worker_result
            .incomplete
            .retain(|site| !site.rule.is_some_and(|rule| replaced(site.file, rule)));
        let mut specs: FxHashMap<FileId, (Vec<RawSpecMatch>, Vec<_>)> = FxHashMap::default();
        for (file, text, output, endpoints, bounded_by_scan) in again {
            record_incomplete(
                &mut worker_result.incomplete,
                output.incomplete,
                bounded_by_scan,
            );
            for found in &output.findings {
                if let Some(meta) = rule_meta_map.get(&found.rule_id) {
                    let finding = structural_finding(meta, found, &file_paths[&file]);
                    worker_result.findings.push(finding);
                }
            }
            if !output.findings.is_empty() {
                worker_result.finding_texts.push((file, text));
            }
            specs.insert(file, (output.raw_taint_specs, endpoints));
        }
        let python = worker_result.taint_files.iter_mut();
        let python = python.map(|d| (d.file_id, &mut d.raw_specs, &mut d.rule_endpoints));
        let go = worker_result.go_taint_files.iter_mut();
        let go = go.map(|d| (d.file_id, &mut d.raw_specs, &mut d.rule_endpoints));
        for (file, raw_specs, endpoints) in python.chain(go) {
            raw_specs.retain(|spec| !replaced(file, spec.rule_id));
            endpoints.retain(|&(rule, ..)| !replaced(file, rule));
            if let Some((new_specs, new_endpoints)) = specs.remove(&file) {
                raw_specs.extend(new_specs);
                endpoints.extend(new_endpoints);
            }
        }
    }

    // Deterministically assign canonical `FileId`s to any `#include`d headers or build metadata
    // files referenced by findings, trace steps, or incomplete diagnostics (reusing matching target FileIds).
    let mut extra_paths: BTreeSet<String> = BTreeSet::new();
    for f in &worker_result.findings {
        if !target_id_by_rel.contains_key(&f.rel_path) {
            extra_paths.insert(f.rel_path.clone());
        }
        for step in &f.trace {
            if !target_id_by_rel.contains_key(&step.rel_path) {
                extra_paths.insert(step.rel_path.clone());
            }
        }
    }
    for hi in &worker_result.header_incomplete {
        if !target_id_by_rel.contains_key(&hi.rel_path) {
            extra_paths.insert(hi.rel_path.clone());
        }
    }
    for ctd in &worker_result.c_taint_files {
        for rel in ctd.local_header_rels.values() {
            if !target_id_by_rel.contains_key(rel) {
                extra_paths.insert(rel.clone());
            }
        }
    }
    for cpptd in &worker_result.cpp_taint_files {
        for rel in cpptd.local_header_rels.values() {
            if !target_id_by_rel.contains_key(rel) {
                extra_paths.insert(rel.clone());
            }
        }
    }
    let mut metadata_error_rels: Vec<String> = Vec::new();
    for (err_path, err_msg) in c_build_metadata
        .metadata_errors
        .iter()
        .chain(&c_build_metadata.unmatched_error(is_database_unmatched))
        .chain(&go_load.errors)
    {
        eprintln!("warning: {err_msg}");
        let rel = compute_header_rel_path(err_path, header_base_dir.as_deref(), Some(&probe_root));
        if !target_id_by_rel.contains_key(&rel) {
            extra_paths.insert(rel.clone());
        }
        metadata_error_rels.push(rel);
    }
    let mut canonical_extra_ids: FxHashMap<String, FileId> = FxHashMap::default();
    for (idx, rel) in extra_paths.into_iter().enumerate() {
        let fid = FileId(next_header_id_base + idx as u32);
        file_paths.insert(fid, rel.clone());
        canonical_extra_ids.insert(rel, fid);
    }
    let resolve_fid = |rel: &str, fallback: FileId| -> FileId {
        target_id_by_rel
            .get(rel)
            .copied()
            .or_else(|| canonical_extra_ids.get(rel).copied())
            .unwrap_or(fallback)
    };

    for (hrel, habs) in worker_result.header_abs_paths {
        if let Some(fid) = target_id_by_rel
            .get(&hrel)
            .copied()
            .or_else(|| canonical_extra_ids.get(&hrel).copied())
        {
            file_abs_paths.entry(fid).or_insert(habs);
        }
    }

    let mut all_incomplete = worker_result.incomplete;
    for hi in worker_result.header_incomplete {
        let fid = resolve_fid(&hi.rel_path, FileId(0));
        all_incomplete.record(IncompleteSiteKey::new(fid, hi.span, hi.code, hi.rule));
    }
    for rel in metadata_error_rels {
        let fid = resolve_fid(&rel, FileId(0));
        all_incomplete.record(IncompleteSiteKey::new(
            fid,
            ByteSpan::new(0, 0),
            IncompleteCode::BuildMetadataError,
            None,
        ));
    }

    let mut text_store: FxHashMap<FileId, Arc<str>> =
        worker_result.finding_texts.into_iter().collect();

    let mut all_findings: Vec<RawFinding> = worker_result
        .findings
        .into_iter()
        .map(|mut f| {
            f.file = resolve_fid(&f.rel_path, f.file);
            for step in &mut f.trace {
                step.file = resolve_fid(&step.rel_path, step.file);
            }
            f
        })
        .collect();

    let mut lost_taint_skipped = false;
    let interproc_ctx = InterprocRunCtx {
        pool: &pool,
        taint_limits: &taint_limits,
        rule_meta_map: &rule_meta_map,
        file_paths: &file_paths,
        file_abs_paths: &file_abs_paths,
        max_file_bytes: config.max_file_bytes,
    };
    let mut interproc_acc = InterprocAccum {
        text_store: &mut text_store,
        all_findings: &mut all_findings,
        all_incomplete: &mut all_incomplete,
        lost_taint_skipped: &mut lost_taint_skipped,
    };

    if has_taint_rules && !worker_result.taint_files.is_empty() {
        let mut taint_files = worker_result.taint_files;
        taint_files.sort_unstable_by_key(|f| f.file_id);

        let summaries: Vec<IndexedFileSummary> = taint_files
            .iter()
            .map(|f| IndexedFileSummary::Python(f.summary.clone()))
            .collect();
        let has_explicit_roots = !explicit_python_roots.is_empty();
        let py_config = PythonIndexConfig {
            explicit_roots: explicit_python_roots,
            max_polymorphic_targets: config.max_polymorphic_targets,
        };
        let mut probe = FsPathProbe::new(probe_root.clone());
        let program_model = pool.install(|| {
            ProgramIndex::python_only(py_config).build_program_model(
                LanguageId::Python,
                &summaries,
                &mut probe,
            )
        });
        if !has_explicit_roots && program_model.resolved_roots.iter().any(|r| !r.is_empty()) {
            let labels: Vec<&str> = program_model
                .resolved_roots
                .iter()
                .map(|r| if r.is_empty() { "." } else { r.as_str() })
                .collect();
            eprintln!("info: inferred Python import roots: {}", labels.join(", "));
        }
        let all_raw_specs: Vec<(FileId, &[RawSpecMatch])> = taint_files
            .iter()
            .map(|tf| (tf.file_id, tf.raw_specs.as_slice()))
            .collect();
        if py_two_pass {
            let two_pass_files: Vec<TwoPassFile<'_>> = taint_files
                .iter()
                .map(|tf| TwoPassFile {
                    file_id: tf.file_id,
                    raw_specs: tf.raw_specs.as_slice(),
                    rule_endpoints: tf.rule_endpoints.as_slice(),
                })
                .collect();
            let relower = Relower {
                lang: LanguageId::Python,
                config: &config,
                file_timeout,
                scan_deadline,
                cancel: cancel.as_ref(),
            };
            if !solve_and_collect_two_pass(
                &interproc_ctx,
                &program_model,
                &two_pass_files,
                &relower,
                two_pass_threshold.max(1),
                &library_models,
                &mut interproc_acc,
            ) {
                eprintln!("cancelled: scan interrupted by signal");
                return ExitCode::from(130);
            }
        } else {
            let entries: Vec<(FileId, &FileCfgs, &[RawSpecMatch])> = taint_files
                .iter()
                .filter_map(|tf| {
                    tf.cfgs
                        .as_ref()
                        .map(|cfgs| (tf.file_id, cfgs, tf.raw_specs.as_slice()))
                })
                .collect();
            solve_and_collect_interproc_with_all_specs(
                &interproc_ctx,
                &program_model,
                &entries,
                &all_raw_specs,
                &library_models,
                LostTaint::FoundBySolve,
                &mut interproc_acc,
            );
        }
    }

    if has_taint_rules && !worker_result.go_taint_files.is_empty() {
        let mut go_files = worker_result.go_taint_files;
        go_files.sort_unstable_by_key(|f| f.file_id);

        let summaries: Vec<IndexedFileSummary> = go_files
            .iter()
            .map(|f| IndexedFileSummary::Go(f.summary.clone()))
            .collect();
        let go_config = GoIndexConfig {
            metadata: go_metadata,
            max_polymorphic_targets: config.max_polymorphic_targets,
        };
        let mut probe = FsPathProbe::new(probe_root.clone());
        let program_model = pool.install(|| {
            ProgramIndex::go_only(go_config).build_program_model(
                LanguageId::Go,
                &summaries,
                &mut probe,
            )
        });
        let all_raw_specs: Vec<(FileId, &[RawSpecMatch])> = go_files
            .iter()
            .map(|gf| (gf.file_id, gf.raw_specs.as_slice()))
            .collect();
        if go_two_pass {
            let two_pass_files: Vec<TwoPassFile<'_>> = go_files
                .iter()
                .map(|gf| TwoPassFile {
                    file_id: gf.file_id,
                    raw_specs: gf.raw_specs.as_slice(),
                    rule_endpoints: gf.rule_endpoints.as_slice(),
                })
                .collect();
            let relower = Relower {
                lang: LanguageId::Go,
                config: &config,
                file_timeout,
                scan_deadline,
                cancel: cancel.as_ref(),
            };
            if !solve_and_collect_two_pass(
                &interproc_ctx,
                &program_model,
                &two_pass_files,
                &relower,
                two_pass_threshold.max(1),
                &go_models,
                &mut interproc_acc,
            ) {
                eprintln!("cancelled: scan interrupted by signal");
                return ExitCode::from(130);
            }
        } else {
            let entries: Vec<(FileId, &FileCfgs, &[RawSpecMatch])> = go_files
                .iter()
                .filter_map(|gf| {
                    gf.cfgs
                        .as_ref()
                        .map(|cfgs| (gf.file_id, cfgs, gf.raw_specs.as_slice()))
                })
                .collect();
            solve_and_collect_interproc_with_all_specs(
                &interproc_ctx,
                &program_model,
                &entries,
                &all_raw_specs,
                &go_models,
                LostTaint::FoundBySolve,
                &mut interproc_acc,
            );
        }
    }

    if has_c_taint_rules && !worker_result.c_taint_files.is_empty() {
        let mut c_taint_files = worker_result.c_taint_files;
        c_taint_files.sort_unstable_by_key(|f| f.file_id);

        for ctd in &mut c_taint_files {
            remap_tu_headers(
                &ctd.local_header_rels,
                &mut ctd.cfgs,
                |f| ctd.summary.remap_files(f),
                &mut ctd.bound_specs,
                &resolve_fid,
            );
        }

        let c_summaries: Vec<IndexedFileSummary> = c_taint_files
            .iter()
            .map(|f| IndexedFileSummary::C(f.summary.clone()))
            .collect();
        let c_index_config = CIndexConfig {
            max_polymorphic_targets: config.max_polymorphic_targets,
            has_build_metadata_or_overrides: c_build_metadata.has_options(is_database_unmatched),
            probed_missing_paths: c_build_metadata.probed_missing_paths.clone(),
        };
        let mut c_probe = FsPathProbe::new(probe_root.clone());
        let c_program_model = ProgramIndex::c_only(c_index_config).build_program_model(
            LanguageId::C,
            &c_summaries,
            &mut c_probe,
        );
        let prebound_files: Vec<_> = c_taint_files
            .iter()
            .map(|f| (f.file_id, &f.cfgs, &f.bound_specs, &f.rule_ids))
            .collect();
        solve_and_materialize_prebound(
            &pool,
            &c_program_model,
            &prebound_files,
            &c_models,
            &taint_limits,
            &rule_meta_map,
            &file_paths,
            &file_abs_paths,
            config.max_file_bytes,
            &mut interproc_acc,
        );
    }

    if has_cpp_taint_rules && !worker_result.cpp_taint_files.is_empty() {
        let mut cpp_taint_files = worker_result.cpp_taint_files;
        cpp_taint_files.sort_unstable_by_key(|f| f.file_id);

        for cpptd in &mut cpp_taint_files {
            remap_tu_headers(
                &cpptd.local_header_rels,
                &mut cpptd.cfgs,
                |f| cpptd.summary.remap_files(f),
                &mut cpptd.bound_specs,
                &resolve_fid,
            );
        }

        let cpp_summaries: Vec<IndexedFileSummary> = cpp_taint_files
            .iter()
            .map(|f| IndexedFileSummary::Cpp(f.summary.clone()))
            .collect();
        let cpp_index_config = CppIndexConfig {
            max_polymorphic_targets: config.max_polymorphic_targets,
            has_build_metadata_or_overrides: c_build_metadata.has_options(is_database_unmatched),
            probed_missing_paths: c_build_metadata.probed_missing_paths.clone(),
        };
        let mut cpp_probe = FsPathProbe::new(probe_root);
        let cpp_program_model = ProgramIndex::cpp_only(cpp_index_config).build_program_model(
            LanguageId::Cpp,
            &cpp_summaries,
            &mut cpp_probe,
        );
        let prebound_files: Vec<_> = cpp_taint_files
            .iter()
            .map(|f| (f.file_id, &f.cfgs, &f.bound_specs, &f.rule_ids))
            .collect();
        solve_and_materialize_prebound(
            &pool,
            &cpp_program_model,
            &prebound_files,
            &c_models,
            &taint_limits,
            &rule_meta_map,
            &file_paths,
            &file_abs_paths,
            config.max_file_bytes,
            &mut interproc_acc,
        );
    }

    let mut grammar_versions = BTreeMap::new();
    for &lang in compiled.active_languages() {
        grammar_versions.insert(lang.as_tag().to_string(), host.grammar_abi_version(lang));
    }

    let header = ReportHeader {
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        grammar_versions,
        rule_count: compiled.rule_count(),
        rules: rule_descriptors,
    };

    let text_refs: FxHashMap<FileId, &str> = text_store
        .iter()
        .map(|(&fid, s)| (fid, s.as_ref()))
        .collect();

    let mut report = build_scan_report(
        header,
        all_findings,
        vec![all_incomplete, skipped_collector],
        &file_paths,
        &text_refs,
        &rule_names,
    );

    report
        .completeness
        .note_lost_taint_skipped(lost_taint_skipped);

    let mut rendered = Vec::new();
    let render_res = match config.format {
        OutputFormat::Text => render_human(&report, config.verbose_incomplete, &mut rendered),
        OutputFormat::Json => render_json(&report, &mut rendered),
        OutputFormat::Sarif => render_sarif(&report, config.verbose_incomplete, &mut rendered),
    };
    if let Err(err) = render_res {
        eprintln!("error: failed to render scan output: {err}");
        return ExitCode::from(2);
    }

    if cancel.load(Ordering::Relaxed) {
        eprintln!("cancelled: scan interrupted by signal");
        return ExitCode::from(130);
    }

    let write_res = match &config.output {
        Some(path) => write_output_atomic(path, &rendered, cancel.as_ref()),
        None => {
            let stdout = io::stdout();
            let mut handle = stdout.lock();
            handle
                .write_all(&rendered)
                .and_then(|()| handle.flush())
                .map_err(OutputWriteError::Io)
        }
    };

    match write_res {
        Ok(()) => ExitCode::from(classify_exit_code(&report, config.strict_complete) as u8),
        Err(OutputWriteError::Cancelled) => {
            eprintln!("cancelled: scan interrupted by signal");
            ExitCode::from(130)
        }
        Err(OutputWriteError::Io(err)) => {
            eprintln!("error: failed to write scan output: {err}");
            ExitCode::from(2)
        }
    }
}

pub(crate) fn build_glob_set(patterns: &[String], flag: &str) -> Result<Option<GlobSet>, String> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = Glob::new(pat)
            .map_err(|err| format!("invalid glob `{pat}` passed to {flag}: {err}"))?;
        builder.add(glob);
    }
    let set = builder
        .build()
        .map_err(|err| format!("failed to compile globs for {flag}: {err}"))?;
    Ok(Some(set))
}

struct TargetRegistry<'a> {
    active_set: BTreeSet<LanguageId>,
    include_set: Option<&'a GlobSet>,
    exclude_set: Option<&'a GlobSet>,
    common_root: Option<PathBuf>,
    by_canon: BTreeMap<PathBuf, (PathBuf, String, LanguageId)>,
    skipped: BTreeSet<String>,
}

impl<'a> TargetRegistry<'a> {
    fn register_file(
        &mut self,
        path: &Path,
        canon: PathBuf,
        single_root: Option<&Path>,
    ) -> Result<(), String> {
        let Some(lang) = language_for_path(path) else {
            return Ok(());
        };
        // Every C-family file is kept while C or C++ rules are loaded: a header's language
        // depends on its includers, whichever rules they are analyzed by.
        let family_active = is_c_family(lang) && self.active_set.iter().copied().any(is_c_family);
        if !self.active_set.contains(&lang) && !family_active {
            return Ok(());
        }
        let rel_path = compute_rel_path(path, &canon, single_root, self.common_root.as_deref());
        if let Some(inc) = self.include_set
            && !inc.is_match(&rel_path)
        {
            return Ok(());
        }
        if let Some(exc) = self.exclude_set
            && exc.is_match(&rel_path)
        {
            return Ok(());
        }
        self.by_canon
            .entry(canon)
            .or_insert_with(|| (path.to_path_buf(), rel_path, lang));
        Ok(())
    }

    fn record_skipped(&mut self, path: &Path, single_root: Option<&Path>) {
        let rel = if let Some(root) = single_root {
            path.strip_prefix(root)
                .map(normalize_slashes)
                .unwrap_or_else(|_| normalize_slashes(path))
        } else if let Some(common) = self.common_root.as_deref() {
            fs::canonicalize(path)
                .ok()
                .and_then(|c| c.strip_prefix(common).ok().map(normalize_slashes))
                .unwrap_or_else(|| normalize_slashes(path))
        } else {
            normalize_slashes(path)
        };
        self.skipped.insert(rel);
    }
}

pub(crate) struct DiscoveryOptions<'a> {
    pub(crate) include_set: Option<&'a GlobSet>,
    pub(crate) exclude_set: Option<&'a GlobSet>,
    pub(crate) no_gitignore: bool,
    pub(crate) include_tests: bool,
    pub(crate) scan_deadline: Option<Instant>,
    pub(crate) cancel: &'a AtomicBool,
}

/// [`discover_targets`] for paths and folders as the user named them: one that cannot have an
/// effect is an error, so that a typing error does not look like a clean scan.
pub(crate) fn discover_checked_targets(
    config: &ScanConfig,
    active_langs: &[LanguageId],
    opts: &DiscoveryOptions<'_>,
) -> Result<DiscoveryOutput, DiscoveryError> {
    let roots = resolve_roots(&config.paths, opts.cancel)?;
    let root = &roots.probe_root;
    for path in &config.paths {
        if path.is_file() && language_for_path(path).is_none() {
            return Err(DiscoveryError::Fatal(format!(
                "target file `{}` is not in a supported language, judging by its file ending",
                path.display()
            )));
        }
    }
    let include_dirs = config
        .include_dirs
        .iter()
        .map(|dir| ("--include-dir", dir, resolve_include_dir(dir, root)));
    let python_roots = config
        .python_roots
        .iter()
        .map(|dir| ("--python-root", dir, root.join(dir)));
    for (flag, given, resolved) in include_dirs.chain(python_roots) {
        if !resolved.is_dir() {
            return Err(DiscoveryError::Fatal(format!(
                "`{}` passed to {flag} is not a folder (looked for `{}`)",
                given.display(),
                resolved.display()
            )));
        }
    }
    walk_roots(roots, active_langs, opts)
}

/// The paths to scan, checked but not searched yet.
struct ResolvedRoots {
    /// Each path as given, its real path, and whether it is a folder.
    roots: Vec<(PathBuf, PathBuf, bool)>,
    common_root: Option<PathBuf>,
    probe_root: PathBuf,
}

pub(crate) fn discover_targets(
    roots: &[PathBuf],
    active_langs: &[LanguageId],
    opts: &DiscoveryOptions<'_>,
) -> Result<DiscoveryOutput, DiscoveryError> {
    walk_roots(resolve_roots(roots, opts.cancel)?, active_langs, opts)
}

pub(crate) fn warn_of_unused_ignore_files(files: &BTreeSet<String>) {
    for file in files {
        eprintln!("warning: ignore file not used, so more files may be scanned: {file}");
    }
}

fn resolve_roots(roots: &[PathBuf], cancel: &AtomicBool) -> Result<ResolvedRoots, DiscoveryError> {
    // Validate & canonicalize all roots up front to compute a collision-free common ancestor for multi-root scans.
    let mut resolved_roots: Vec<(PathBuf, PathBuf, bool)> = Vec::with_capacity(roots.len());
    for root in roots {
        if cancel.load(Ordering::Relaxed) {
            return Err(DiscoveryError::Cancelled);
        }
        let meta = fs::metadata(root)
            .map_err(|err| format!("failed to access target path `{}`: {err}", root.display()))?;
        if !meta.is_file() && !meta.is_dir() {
            return Err(DiscoveryError::Fatal(format!(
                "target path `{}` is neither a regular file nor a directory",
                root.display()
            )));
        }
        let canon = fs::canonicalize(root).map_err(|err| {
            format!(
                "failed to canonicalize target path `{}`: {err}",
                root.display()
            )
        })?;
        resolved_roots.push((root.clone(), canon, meta.is_dir()));
    }

    let common_root = if resolved_roots.len() > 1 {
        let anchor_dirs: Vec<&Path> = resolved_roots
            .iter()
            .map(|(_, canon, is_dir)| {
                if *is_dir {
                    canon.as_path()
                } else {
                    canon.parent().unwrap_or(canon.as_path())
                }
            })
            .collect();
        longest_common_ancestor(&anchor_dirs)
    } else {
        None
    };

    let probe_root = if resolved_roots.len() == 1 {
        let (_, canon, is_dir) = &resolved_roots[0];
        if *is_dir {
            canon.clone()
        } else {
            canon.parent().unwrap_or(canon.as_path()).to_path_buf()
        }
    } else {
        common_root.clone().unwrap_or_else(|| PathBuf::from("."))
    };
    Ok(ResolvedRoots {
        roots: resolved_roots,
        common_root,
        probe_root,
    })
}

fn walk_roots(
    resolved: ResolvedRoots,
    active_langs: &[LanguageId],
    opts: &DiscoveryOptions<'_>,
) -> Result<DiscoveryOutput, DiscoveryError> {
    let DiscoveryOptions {
        include_set,
        exclude_set,
        no_gitignore,
        include_tests,
        scan_deadline,
        cancel,
    } = *opts;
    let ResolvedRoots {
        roots: resolved_roots,
        common_root,
        probe_root,
    } = resolved;

    let mut registry = TargetRegistry {
        active_set: active_langs.iter().copied().collect(),
        include_set,
        exclude_set,
        common_root,
        by_canon: BTreeMap::new(),
        skipped: BTreeSet::new(),
    };

    let single_mode = resolved_roots.len() == 1;
    let mut unused_ignore_files = BTreeSet::new();

    let check_may_go_on = || {
        if cancel.load(Ordering::Relaxed) {
            return Err(DiscoveryError::Cancelled);
        }
        if scan_deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(DiscoveryError::ScanTimedOut);
        }
        Ok(())
    };

    for (root, canon_root, is_dir) in &resolved_roots {
        check_may_go_on()?;
        let single_root = if single_mode {
            Some(root.as_path())
        } else {
            None
        };

        if !*is_dir {
            registry.register_file(root, canon_root.clone(), single_root)?;
            continue;
        }

        let mut builder = WalkBuilder::new(root);
        builder.standard_filters(false);

        let ignore_rules = Arc::new(Mutex::new(IgnoreRules::new(canon_root, no_gitignore)));
        let ignore_rules_cb = Arc::clone(&ignore_rules);
        let canon_root = canon_root.clone();
        let root_clone = root.clone();
        let skipped_dirs: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
        let skipped_dirs_cb = Arc::clone(&skipped_dirs);
        builder.filter_entry(move |entry| {
            let path = entry.path();
            let Ok(below_root) = path.strip_prefix(&root_clone) else {
                return true;
            };
            if below_root.as_os_str().is_empty() {
                return true;
            }
            let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
            let canon = canon_root.join(below_root);
            let Ok(mut ignore_rules) = ignore_rules_cb.lock() else {
                return true;
            };
            if ignore_rules.is_ignored(&canon, is_dir) {
                return false;
            }
            if !is_dir {
                return true;
            }
            if let Some(is_git) = classify_excluded_dir(path, include_tests) {
                if !is_git && let Ok(mut guard) = skipped_dirs_cb.lock() {
                    guard.push(path.to_path_buf());
                }
                return false;
            }
            ignore_rules.add_folder(&canon);
            true
        });

        for entry_res in builder.build() {
            check_may_go_on()?;
            let entry = entry_res.map_err(|err| {
                format!(
                    "failed to traverse target directory `{}`: {err}",
                    root.display()
                )
            })?;
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            let path = entry.path();
            if is_default_excluded_file(path, include_tests) {
                registry.record_skipped(path, single_root);
                continue;
            }
            let canon = fs::canonicalize(path).map_err(|err| {
                format!(
                    "failed to canonicalize target file `{}`: {err}",
                    path.display()
                )
            })?;
            registry.register_file(path, canon, single_root)?;
        }

        if let Ok(guard) = skipped_dirs.lock() {
            for dir in guard.iter() {
                registry.record_skipped(dir, single_root);
            }
        }
        if let Ok(mut rules) = ignore_rules.lock() {
            unused_ignore_files.extend(rules.take_unused());
        }
    }

    let mut entries: Vec<(PathBuf, String, LanguageId)> = registry.by_canon.into_values().collect();
    // Deterministic ordering by relative path, tie-breaking on absolute path.
    entries.sort_unstable_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));

    let targets = entries
        .into_iter()
        .enumerate()
        .map(|(idx, (abs_path, rel_path, language))| TargetFile {
            file_id: FileId(idx as u32),
            abs_path,
            rel_path,
            language,
        })
        .collect();

    let header_base_dir = if let Some(ref common) = registry.common_root {
        Some(common.clone())
    } else if resolved_roots.len() == 1 {
        let (_, canon, is_dir) = &resolved_roots[0];
        Some(if *is_dir {
            canon.clone()
        } else {
            canon.parent().unwrap_or(canon.as_path()).to_path_buf()
        })
    } else {
        None
    };

    Ok(DiscoveryOutput {
        targets,
        skipped_paths: registry.skipped.into_iter().collect(),
        unused_ignore_files,
        probe_root,
        header_base_dir,
    })
}

/// The report's form of a taint finding. Its texts are filled in by [`hydrate_trace_snippets`].
pub(crate) fn raw_taint_finding(
    finding: InterprocFinding,
    meta: &CompiledRuleMeta,
    path_of: impl Fn(FileId) -> String,
) -> RawFinding {
    let trace = finding.trace.into_iter().map(|step| RawTraceStep {
        kind: step.kind,
        file: step.file,
        rel_path: path_of(step.file),
        span: step.span,
        message: step.message,
    });
    RawFinding {
        rule_id: finding.rule_id,
        rule_name: meta.rule_id.clone(),
        severity: meta.severity,
        message: meta.message.clone(),
        file: finding.sink_file,
        rel_path: path_of(finding.sink_file),
        span: finding.sink_span,
        trace: trace.collect(),
    }
}

pub(crate) fn hydrate_trace_snippets(
    findings: &mut [RawFinding],
    text_store: &FxHashMap<FileId, Arc<str>>,
) {
    for finding in findings {
        for step in &mut finding.trace {
            let needs_snippet = step.message.is_empty()
                || (step.kind == TraceStepKind::Return && step.message == "return ");
            if needs_snippet
                && let Some(text) = text_store.get(&step.file)
                && let Some(snip) = collapsed_snippet(text, step.span)
            {
                if step.kind == TraceStepKind::Return {
                    step.message = format!("return {snip}");
                } else {
                    step.message = snip;
                }
            }
        }
    }
}

fn collapsed_snippet(text: &str, span: ByteSpan) -> Option<String> {
    let s = span.start as usize;
    let e = span.end as usize;
    if s > e || e > text.len() {
        return None;
    }
    let collapsed: String = text[s..e].split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.len() > 80 {
        let mut end = 77;
        while end > 0 && !collapsed.is_char_boundary(end) {
            end -= 1;
        }
        Some(format!("{}...", &collapsed[..end]))
    } else {
        Some(collapsed)
    }
}

pub(crate) fn resolve_explicit_python_roots(roots: &[PathBuf], probe_root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for r in roots {
        let norm = if r.is_absolute() {
            let canon = fs::canonicalize(r).unwrap_or_else(|_| r.clone());
            canon
                .strip_prefix(probe_root)
                .map(|rel| normalize_rel_path(&normalize_slashes(rel)))
                .unwrap_or_else(|_| normalize_rel_path(&normalize_slashes(&canon)))
        } else {
            normalize_rel_path(&normalize_slashes(r))
        };
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

fn compute_rel_path(
    path: &Path,
    canon: &Path,
    single_root: Option<&Path>,
    common_root: Option<&Path>,
) -> String {
    if let Some(root) = single_root {
        if path == root {
            if path.is_relative() {
                normalize_slashes(path)
            } else {
                path.file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| normalize_slashes(path))
            }
        } else {
            path.strip_prefix(root)
                .map(normalize_slashes)
                .unwrap_or_else(|_| normalize_slashes(path))
        }
    } else if let Some(common) = common_root {
        canon
            .strip_prefix(common)
            .map(normalize_slashes)
            .unwrap_or_else(|_| normalize_slashes(canon))
    } else {
        normalize_slashes(canon)
    }
}

fn longest_common_ancestor(dirs: &[&Path]) -> Option<PathBuf> {
    let first = dirs.first()?;
    let mut prefix: Vec<Component<'_>> = first.components().collect();
    for &dir in &dirs[1..] {
        let comps: Vec<Component<'_>> = dir.components().collect();
        let common_len = prefix
            .iter()
            .zip(comps.iter())
            .take_while(|(a, b)| a == b)
            .count();
        prefix.truncate(common_len);
        if prefix.is_empty() {
            return None;
        }
    }
    let mut out = PathBuf::new();
    for comp in prefix {
        out.push(comp);
    }
    Some(out)
}

/// Returns `Some(true)` for `.git` (silent skip), `Some(false)` for vendor/site-packages/testdata/system headers
/// (recorded as `SkippedScope`), or `None` if the directory should be scanned.
pub(crate) fn classify_excluded_dir(path: &Path, include_tests: bool) -> Option<bool> {
    let name = path.file_name().and_then(|s| s.to_str())?;
    if name == ".git" {
        return Some(true);
    }
    if matches!(name, "site-packages" | "vendor") {
        return Some(false);
    }
    if !include_tests && name == "testdata" {
        return Some(false);
    }
    if is_system_header_path(path) {
        return Some(false);
    }
    None
}

pub(crate) fn is_default_excluded_file(path: &Path, include_tests: bool) -> bool {
    if is_system_header_path(path) {
        return true;
    }
    if !include_tests
        && let Some(name) = path.file_name().and_then(|s| s.to_str())
        && name.ends_with("_test.go")
    {
        return true;
    }
    false
}

fn is_system_header_path(path: &Path) -> bool {
    let mut comps = path.components().filter_map(|c| match c {
        Component::Normal(s) => s.to_str(),
        _ => None,
    });
    match (comps.next(), comps.next()) {
        (Some("usr"), Some("include")) => true,
        (Some("usr"), Some("local")) => matches!(comps.next(), Some("include")),
        _ => false,
    }
}

pub(crate) fn language_for_path(path: &Path) -> Option<LanguageId> {
    let ext = path.extension().and_then(|s| s.to_str())?;
    match ext {
        "py" | "pyi" => Some(LanguageId::Python),
        "go" => Some(LanguageId::Go),
        "c" | "h" => Some(LanguageId::C),
        "C" | "cc" | "cp" | "cpp" | "CPP" | "cxx" | "c++" | "H" | "hh" | "hp" | "hpp" | "HPP"
        | "hxx" | "h++" | "tcc" | "cppm" | "ixx" | "ipp" | "inl" | "tpp" => Some(LanguageId::Cpp),
        _ => None,
    }
}

pub(crate) fn normalize_slashes(path: &Path) -> String {
    let s = path.to_string_lossy();
    if std::path::MAIN_SEPARATOR == '\\' {
        s.replace('\\', "/")
    } else {
        s.into_owned()
    }
}

struct InterprocRunCtx<'a> {
    pool: &'a rayon::ThreadPool,
    taint_limits: &'a TaintLimits<'a>,
    rule_meta_map: &'a FxHashMap<RuleId, CompiledRuleMeta>,
    file_paths: &'a FxHashMap<FileId, String>,
    file_abs_paths: &'a FxHashMap<FileId, PathBuf>,
    max_file_bytes: u64,
}

struct InterprocAccum<'a> {
    text_store: &'a mut FxHashMap<FileId, Arc<str>>,
    /// Set when some rule's lost-taint pass was skipped because it was not asked for.
    lost_taint_skipped: &'a mut bool,
    all_findings: &'a mut Vec<RawFinding>,
    all_incomplete: &'a mut IncompleteCollector,
}

/// Suppresses call-resolution precision-tier gaps at sites already explicitly matched by a
/// rule source, sink, or sanitizer (e.g. `r.URL.Query().Get(...)`, `os.system(...)`).
pub(crate) fn filter_spec_covered_incomplete<'a>(
    sites: impl IntoIterator<Item = IncompleteSiteKey> + 'a,
    spec_spans_by_file: &'a FxHashMap<FileId, Vec<ByteSpan>>,
) -> impl Iterator<Item = IncompleteSiteKey> + 'a {
    sites.into_iter().filter(move |site| {
        if !matches!(
            site.code,
            IncompleteCode::DynamicDispatchOrReflection
                | IncompleteCode::UnsupportedLanguageConstruct
        ) {
            return true;
        }
        let Some(spans) = spec_spans_by_file.get(&site.file) else {
            return true;
        };
        !spans
            .iter()
            .any(|sp| sp.start <= site.span.start && site.span.end <= sp.end)
    })
}

/// A file of a two-pass scan: what pass 1 kept of it once its CFGs were dropped.
struct TwoPassFile<'a> {
    file_id: FileId,
    raw_specs: &'a [RawSpecMatch],
    rule_endpoints: &'a [(RuleId, CallableId, bool, bool)],
}

/// What it takes to lower a file again.
struct Relower<'a> {
    lang: LanguageId,
    config: &'a ScanConfig,
    file_timeout: Duration,
    scan_deadline: Option<Instant>,
    cancel: &'a AtomicBool,
}

impl Relower<'_> {
    /// Lowers `files`, recording what could not be; `None` when the scan was cancelled.
    fn run(
        &self,
        ctx: &InterprocRunCtx<'_>,
        files: &BTreeSet<FileId>,
        all_incomplete: &mut IncompleteCollector,
    ) -> Option<FxHashMap<FileId, FileCfgs>> {
        let pass2 = relower_relevant_cfgs(
            ctx.pool,
            files,
            self.lang,
            ctx.file_abs_paths,
            self.config,
            self.file_timeout,
            self.scan_deadline,
            self.cancel,
        );
        if pass2.cancelled || self.cancel.load(Ordering::Relaxed) {
            return None;
        }
        record_incomplete(all_incomplete, pass2.incomplete, false);
        Some(pass2.cfgs)
    }
}

/// Solves taint for a language whose CFGs were dropped after pass 1. Summaries need the CFGs of
/// the source-to-sink flows at once. Lost taint needs every function a source can reach, which
/// can be most of the project, so those files are lowered and dropped a batch at a time.
/// Returns `false` when the scan was cancelled.
fn solve_and_collect_two_pass(
    ctx: &InterprocRunCtx<'_>,
    program_model: &ProgramModel,
    files: &[TwoPassFile<'_>],
    relower: &Relower<'_>,
    batch_files: usize,
    library_models: &LibraryModelCatalog,
    acc: &mut InterprocAccum<'_>,
) -> bool {
    let endpoints = endpoints_by_rule(
        program_model,
        files.iter().map(|f| (f.file_id, f.rule_endpoints)),
    );
    let flow_files: BTreeSet<FileId> = endpoints
        .values()
        .flat_map(|e| compute_relevant_funcs(program_model, &e.sources, &e.sinks))
        .map(|fid| program_model.func(fid).file)
        .collect();
    let Some(flow_cfgs) = relower.run(ctx, &flow_files, acc.all_incomplete) else {
        return false;
    };
    let entries: Vec<(FileId, &FileCfgs, &[RawSpecMatch])> = files
        .iter()
        .filter_map(|f| {
            flow_cfgs
                .get(&f.file_id)
                .map(|cfgs| (f.file_id, cfgs, f.raw_specs))
        })
        .collect();
    let all_raw_specs: Vec<(FileId, &[RawSpecMatch])> =
        files.iter().map(|f| (f.file_id, f.raw_specs)).collect();
    solve_and_collect_interproc_with_all_specs(
        ctx,
        program_model,
        &entries,
        &all_raw_specs,
        library_models,
        LostTaint::FoundByCaller,
        acc,
    );

    if !ctx.taint_limits.find_lost_taint {
        *acc.lost_taint_skipped |= endpoints
            .values()
            .any(|e| !e.sources.is_empty() && !e.sinks.is_empty());
        return true;
    }
    let mut passes: Vec<(RuleId, LostTaintPass<'_>)> = endpoints
        .iter()
        .filter_map(|(&rule_id, e)| {
            let scope = compute_lost_scope(program_model, &e.sources, &e.sinks);
            (!scope.is_empty()).then(|| {
                let limits = *ctx.taint_limits;
                let pass = LostTaintPass::new(program_model, library_models, scope, limits);
                (rule_id, pass)
            })
        })
        .collect();
    let scope: BTreeSet<FuncId> = passes
        .iter()
        .flat_map(|(_, pass)| pass.scope().iter().copied())
        .collect();
    let raw_specs: FxHashMap<FileId, &[RawSpecMatch]> = all_raw_specs.iter().copied().collect();
    // Each batch is lowered while the one before it is analyzed.
    let mut batches = callee_first_file_batches(program_model, &scope, batch_files).into_iter();
    let mut lower = |batch: Option<Vec<FileId>>| {
        let batch = batch?;
        let missing: BTreeSet<FileId> = batch
            .iter()
            .copied()
            .filter(|fid| !flow_cfgs.contains_key(fid))
            .collect();
        Some((batch, relower.run(ctx, &missing, acc.all_incomplete)))
    };
    let cancelled = ctx.pool.install(|| {
        let mut current = lower(batches.next());
        while let Some((batch, lowered)) = current {
            let Some(lowered) = lowered else {
                return true;
            };
            let next = batches.next();
            (current, ()) = rayon::join(
                || lower(next),
                || {
                    let files = batch.iter().filter_map(|&fid| {
                        let cfgs = flow_cfgs.get(&fid).or_else(|| lowered.get(&fid))?;
                        Some((fid, cfgs))
                    });
                    visit_lost_batch(
                        &mut passes,
                        program_model,
                        files,
                        &raw_specs,
                        Some(ctx.pool),
                    );
                },
            );
        }
        false
    });
    if cancelled {
        return false;
    }
    for (_, pass) in passes {
        record_incomplete(acc.all_incomplete, pass.finish(), false);
    }
    true
}

/// Feeds the CFGs of one batch of files to the lost-taint pass of each rule, on `pool` if any.
pub(crate) fn visit_lost_batch<'a>(
    passes: &mut [(RuleId, LostTaintPass<'_>)],
    program_model: &ProgramModel,
    files: impl Iterator<Item = (FileId, &'a FileCfgs)>,
    raw_specs: &FxHashMap<FileId, &[RawSpecMatch]>,
    pool: Option<&rayon::ThreadPool>,
) {
    let mut cfg_map: BTreeMap<FuncId, &FunctionCfg> = BTreeMap::new();
    for (file_id, cfgs) in files {
        for cfg in &cfgs.cfgs {
            if let Some(fid) = program_model.func_id(file_id, cfg.callable) {
                cfg_map.insert(fid, cfg);
            }
        }
    }
    let visit = |(rule_id, pass): &mut (RuleId, LostTaintPass<'_>)| {
        let bound: BTreeMap<FuncId, BoundTaintSpecs> = cfg_map
            .iter()
            .filter(|(fid, _)| pass.scope().contains(fid))
            .filter_map(|(&fid, cfg)| {
                let specs = raw_specs.get(&cfg.file)?;
                specs
                    .iter()
                    .any(|s| s.rule_id == *rule_id)
                    .then(|| (fid, bind_taint_specs(cfg, specs, *rule_id)))
            })
            .collect();
        let bound = bound.iter().map(|(&fid, b)| (fid, b)).collect();
        pass.visit(&cfg_map, &bound);
    };
    match pool {
        Some(pool) => pool.install(|| passes.par_iter_mut().for_each(visit)),
        None => passes.iter_mut().for_each(visit),
    }
}

/// Who runs the lost-taint pass of a solve.
#[derive(Copy, Clone)]
enum LostTaint {
    /// The solve, over the CFGs it is given.
    FoundBySolve,
    /// The caller, because those are only the CFGs of the source-to-sink flows.
    FoundByCaller,
}

fn solve_and_collect_interproc_with_all_specs(
    ctx: &InterprocRunCtx<'_>,
    program_model: &ProgramModel,
    entries: &[(FileId, &FileCfgs, &[RawSpecMatch])],
    all_raw_specs: &[(FileId, &[RawSpecMatch])],
    library_models: &LibraryModelCatalog,
    lost: LostTaint,
    acc: &mut InterprocAccum<'_>,
) {
    let spec_spans_by_file: FxHashMap<FileId, Vec<ByteSpan>> = all_raw_specs
        .iter()
        .map(|&(fid, specs)| (fid, specs.iter().map(|s| s.match_span).collect()))
        .collect();
    let filtered_incomplete = filter_spec_covered_incomplete(
        program_model.incomplete.iter().copied(),
        &spec_spans_by_file,
    );
    record_incomplete(acc.all_incomplete, filtered_incomplete, false);

    let mut cfg_map: BTreeMap<FuncId, &FunctionCfg> = BTreeMap::new();
    let mut raw_specs_by_file: BTreeMap<FileId, &[RawSpecMatch]> = BTreeMap::new();
    let mut rule_ids_set: BTreeSet<RuleId> = BTreeSet::new();

    for &(file_id, raw_specs) in all_raw_specs {
        raw_specs_by_file.insert(file_id, raw_specs);
    }
    for &(file_id, cfgs, raw_specs) in entries {
        for spec in raw_specs {
            rule_ids_set.insert(spec.rule_id);
        }
        for cfg in &cfgs.cfgs {
            if let Some(fid) = program_model.func_id(file_id, cfg.callable) {
                cfg_map.insert(fid, cfg);
            }
        }
    }

    let rule_ids: Vec<RuleId> = rule_ids_set.into_iter().collect();
    let taint_outputs: Vec<_> = ctx.pool.install(|| {
        rule_ids
            .par_iter()
            .map(|&rule_id| {
                let solve = match lost {
                    LostTaint::FoundBySolve => solve_taint_rule,
                    LostTaint::FoundByCaller => solve_taint_flows,
                };
                solve(
                    program_model,
                    &cfg_map,
                    &raw_specs_by_file,
                    rule_id,
                    library_models,
                    ctx.taint_limits,
                )
            })
            .collect()
    });

    *acc.lost_taint_skipped |= taint_outputs.iter().any(|o| o.lost_taint_skipped);
    materialize_interproc_findings(
        taint_outputs,
        acc.all_incomplete,
        ctx.rule_meta_map,
        ctx.file_paths,
        ctx.file_abs_paths,
        acc.text_store,
        ctx.max_file_bytes,
        acc.all_findings,
    );
}

fn strip_go_line_comment(raw_line: &str) -> &str {
    let bytes = raw_line.as_bytes();
    let mut in_quote = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && in_quote {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            in_quote = !in_quote;
        } else if !in_quote && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return &raw_line[..i];
        }
        i += 1;
    }
    raw_line
}

fn validate_go_directives(content: &str, allowed_keywords: &[&str]) -> Result<(), String> {
    let mut depth = 0usize;
    for (line_no, raw_line) in content.lines().enumerate() {
        let line = strip_go_line_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if depth == 0 {
            let kw = line.split_whitespace().next().unwrap_or("");
            if !allowed_keywords.contains(&kw) {
                return Err(format!(
                    "line {}: unrecognized directive `{kw}`",
                    line_no + 1
                ));
            }
        }
        let mut in_q = false;
        let mut esc = false;
        for ch in line.chars() {
            if esc {
                esc = false;
                continue;
            }
            if in_q {
                if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    in_q = false;
                }
                continue;
            }
            match ch {
                '"' => in_q = true,
                '(' => depth += 1,
                ')' => {
                    if depth == 0 {
                        return Err(format!("line {}: unexpected `)`", line_no + 1));
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
        if in_q {
            return Err(format!("line {}: unterminated string literal", line_no + 1));
        }
    }
    if depth != 0 {
        return Err("unclosed `(` block".to_string());
    }
    Ok(())
}

/// Rejects a `go.mod` or `go.work` that would be silently misread. An empty file is allowed:
/// an empty `go.mod` is how a directory is carved out of its parent module.
pub(crate) fn check_go_metadata(name: &str, content: &str) -> Result<(), String> {
    if content.trim().is_empty() {
        return Ok(());
    }
    if name == "go.work" {
        return validate_go_directives(content, &["go", "use", "replace", "toolchain", "godebug"]);
    }
    validate_go_directives(
        content,
        &[
            "module",
            "go",
            "require",
            "replace",
            "exclude",
            "retract",
            "toolchain",
            "godebug",
            "tool",
            "ignore",
        ],
    )?;
    match parse_go_mod("", content) {
        Some(_) => Ok(()),
        None => Err("missing valid `module` directive".to_string()),
    }
}

/// Go module metadata of a workspace, with the files and directories that could not be read.
#[derive(Default)]
pub(crate) struct GoMetadataLoad {
    pub(crate) metadata: GoWorkspaceMetadata,
    pub(crate) errors: Vec<(PathBuf, String)>,
    module_dirs: BTreeSet<String>,
}

impl GoMetadataLoad {
    /// Adds the `go.mod` or `go.work` found at `path`, in directory `rel_dir` of the workspace.
    pub(crate) fn add(&mut self, path: PathBuf, rel_dir: &str, content: Result<&str, String>) {
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some("go.work") => "go.work",
            _ => "go.mod",
        };
        let content = match content {
            Ok(content) => content,
            Err(err) => {
                let msg = format!("failed to read `{}`: {err}", path.display());
                self.errors.push((path, msg));
                return;
            }
        };
        if let Err(msg) = check_go_metadata(name, content) {
            let msg = format!("invalid {name} metadata in `{}`: {msg}", path.display());
            self.errors.push((path, msg));
            return;
        }
        if name == "go.work" {
            self.metadata
                .workspaces
                .push(parse_go_work(rel_dir, content));
        } else if let Some(module) = parse_go_mod(rel_dir, content) {
            self.module_dirs.insert(module.dir.clone());
            self.metadata.modules.push(module);
        }
    }

    /// Member directories named by `go.work` `use` directives whose `go.mod` was not found.
    pub(crate) fn unloaded_members(&self) -> Vec<String> {
        let members: BTreeSet<&String> = self
            .metadata
            .workspaces
            .iter()
            .flat_map(|ws| &ws.uses)
            .filter(|dir| !self.module_dirs.contains(*dir))
            .collect();
        members.into_iter().cloned().collect()
    }
}

fn walk_error_path(err: &ignore::Error) -> Option<&Path> {
    match err {
        ignore::Error::WithPath { path, .. } => Some(path),
        ignore::Error::WithDepth { err, .. } | ignore::Error::WithLineNumber { err, .. } => {
            walk_error_path(err)
        }
        _ => None,
    }
}

pub(crate) fn discover_go_metadata(probe_root: &Path, include_tests: bool) -> GoMetadataLoad {
    let mut load = GoMetadataLoad::default();
    if !probe_root.is_dir() {
        return load;
    }
    let mut builder = WalkBuilder::new(probe_root);
    builder
        .standard_filters(false)
        .hidden(false)
        .ignore(false)
        .parents(false)
        .git_ignore(false)
        .require_git(false);
    let root_clone = probe_root.to_path_buf();
    builder.filter_entry(move |entry| {
        let path = entry.path();
        if path == root_clone {
            return true;
        }
        if entry.file_type().is_some_and(|ft| ft.is_dir())
            && classify_excluded_dir(path, include_tests).is_some()
        {
            return false;
        }
        true
    });

    let mut found_files: Vec<PathBuf> = Vec::new();
    for entry in builder.build() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                let path = walk_error_path(&err).unwrap_or(probe_root).to_path_buf();
                let msg = format!("failed to search for Go module files: {err}");
                load.errors.push((path, msg));
                continue;
            }
        };
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        if name == "go.mod" || name == "go.work" {
            found_files.push(entry.into_path());
        }
    }
    found_files.sort();

    for path in found_files {
        let rel_dir = path
            .parent()
            .and_then(|p| p.strip_prefix(probe_root).ok())
            .map(|p| normalize_rel_path(&normalize_slashes(p)))
            .unwrap_or_default();
        let content = read_build_file(&path).map_err(|err| err.to_string());
        load.add(path, &rel_dir, content.as_deref().map_err(String::clone));
    }

    // Load any member module `go.mod` files referenced by `go.work` `use` directives that were
    // outside the walked tree (e.g., sibling `../mod` or excluded subtrees).
    for use_dir in load.unloaded_members() {
        let mod_path = if use_dir.is_empty() {
            probe_root.join("go.mod")
        } else {
            probe_root.join(&use_dir).join("go.mod")
        };
        // A member that was walked but rejected is already reported.
        if load.errors.iter().any(|(path, _)| *path == mod_path) {
            continue;
        }
        let content = read_build_file(&mod_path).map_err(|err| err.to_string());
        load.add(
            mod_path,
            &use_dir,
            content.as_deref().map_err(String::clone),
        );
    }

    load.errors.sort();
    load
}
