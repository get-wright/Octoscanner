use clap::ValueEnum;
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use octo_core::{
    ByteSpan, CallableId, FileCfgs, FileId, FuncId, FunctionCfg, IncompleteCode,
    IncompleteCollector, IncompleteSiteKey, LanguageId, RawFinding, RawSpecMatch, RawTraceStep,
    ReportHeader, RuleDescriptor, RuleId, RuleMode, TraceStepKind, build_scan_report,
    classify_exit_code, render_human, render_json, render_sarif,
};
use octo_lang::{
    CFileIndexSummary, CIndexConfig, FileIndexSummary, FsPathProbe, LanguageFileSummary,
    LanguageRegistry, ParseLimits, ProgramIndex, PythonIndexConfig, extract_c_file_index_summary,
    extract_file_index_summary, load_c_build_metadata, lower_file_to_cfgs, normalize_rel_path,
    parse_and_lower_file_with_limits, parse_define_flag, preprocess_and_lower_c_file,
};
use octo_match::{CompiledRuleSet, MatchLimits, match_file_with_mode};
use octo_taint::{
    BoundTaintSpecs, LibraryModelCatalog, TaintLimits, analyze_local_taint_with_hints,
    bind_taint_specs_resolved, remap_cfg_origin_files, solve_taint_rule,
    solve_taint_rule_with_bound_specs,
};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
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
    pub max_file_bytes: u64,
    pub max_syntax_depth: u32,
    pub max_syntax_nodes: u32,
    pub max_match_states: u64,
    pub max_cfg_iters: u32,
    pub python_roots: Vec<PathBuf>,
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
struct TargetFile {
    file_id: FileId,
    abs_path: PathBuf,
    rel_path: String,
    language: LanguageId,
}

struct DiscoveryOutput {
    targets: Vec<TargetFile>,
    skipped_paths: Vec<String>,
    probe_root: PathBuf,
    header_base_dir: Option<PathBuf>,
}

struct TaintFileData {
    file_id: FileId,
    cfgs: FileCfgs,
    summary: FileIndexSummary,
    raw_specs: Vec<RawSpecMatch>,
}

struct CTaintFileData {
    file_id: FileId,
    cfgs: FileCfgs,
    summary: CFileIndexSummary,
    bound_specs: BTreeMap<(CallableId, RuleId), BoundTaintSpecs>,
    rule_ids: BTreeSet<RuleId>,
    local_header_rels: FxHashMap<FileId, String>,
}

struct HeaderIncomplete {
    rel_path: String,
    span: ByteSpan,
    code: IncompleteCode,
    rule: Option<RuleId>,
}

struct WorkerResult {
    findings: Vec<RawFinding>,
    incomplete: IncompleteCollector,
    header_incomplete: Vec<HeaderIncomplete>,
    header_texts: Vec<(String, Arc<str>)>,
    finding_texts: Vec<(FileId, Arc<str>)>,
    taint_files: Vec<TaintFileData>,
    c_taint_files: Vec<CTaintFileData>,
    cancelled: bool,
}

impl WorkerResult {
    fn new() -> Self {
        Self {
            findings: Vec::new(),
            incomplete: IncompleteCollector::new(),
            header_incomplete: Vec::new(),
            header_texts: Vec::new(),
            finding_texts: Vec::new(),
            taint_files: Vec::new(),
            c_taint_files: Vec::new(),
            cancelled: false,
        }
    }

    fn merge(mut self, other: Self) -> Self {
        self.findings.extend(other.findings);
        self.incomplete.merge(other.incomplete);
        self.header_incomplete.extend(other.header_incomplete);
        self.header_texts.extend(other.header_texts);
        self.finding_texts.extend(other.finding_texts);
        self.taint_files.extend(other.taint_files);
        self.c_taint_files.extend(other.c_taint_files);
        self.cancelled |= other.cancelled;
        self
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

enum OutputWriteError {
    Cancelled,
    Io(io::Error),
}

impl From<io::Error> for OutputWriteError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

enum DiscoveryError {
    Cancelled,
    ScanTimedOut,
    Fatal(String),
}

impl From<String> for DiscoveryError {
    fn from(msg: String) -> Self {
        Self::Fatal(msg)
    }
}

fn record_incomplete(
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
    header_map: &FxHashMap<FileId, (String, Arc<str>)>,
    bounded_by_scan: bool,
) {
    for mut site in sites {
        if bounded_by_scan && site.code == IncompleteCode::FileTimeoutExceeded {
            site.code = IncompleteCode::ScanTimeoutExceeded;
        }
        if site.file != tu_file_id
            && let Some((hrel, _)) = header_map.get(&site.file)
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

fn compute_header_rel_path(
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

fn install_cancel_handler() -> Arc<AtomicBool> {
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_cb = Arc::clone(&cancel);
    if let Err(err) = ctrlc::set_handler(move || {
        cancel_cb.store(true, Ordering::Relaxed);
    }) {
        eprintln!("warning: failed to install signal cancellation handler: {err}");
    }
    cancel
}

fn read_bounded_utf8(path: &Path, max_bytes: u64) -> Result<Option<String>, io::Error> {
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

fn write_output_atomic(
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

pub fn run_scan(
    config: ScanConfig,
    compiled: CompiledRuleSet,
    host: &LanguageRegistry,
) -> ExitCode {
    if config.jobs == 0 {
        eprintln!("error: --jobs must be at least 1");
        return ExitCode::from(2);
    }
    if config.max_syntax_nodes == 0 {
        eprintln!("error: --max-syntax-nodes must be at least 1");
        return ExitCode::from(2);
    }
    if config.max_cfg_iters == 0 {
        eprintln!("error: --max-cfg-iters must be at least 1");
        return ExitCode::from(2);
    }
    if config.max_scc_rounds == 0 {
        eprintln!("error: --max-scc-rounds must be at least 1");
        return ExitCode::from(2);
    }
    if config.max_shape_depth == 0 {
        eprintln!("error: --max-shape-depth must be at least 1");
        return ExitCode::from(2);
    }
    if config.max_polymorphic_targets == 0 {
        eprintln!("error: --max-polymorphic-targets must be at least 1");
        return ExitCode::from(2);
    }
    if config.max_trace_hops == 0 {
        eprintln!("error: --max-trace-hops must be at least 1");
        return ExitCode::from(2);
    }
    let file_timeout = match parse_positive_timeout(config.file_timeout, "--file-timeout") {
        Ok(d) => d,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };
    let scan_deadline = match config.timeout {
        Some(secs) => match parse_positive_timeout(secs, "--timeout") {
            Ok(d) => match Instant::now().checked_add(d) {
                Some(deadline) => Some(deadline),
                None => {
                    eprintln!("error: --timeout value {secs} overflows platform clock");
                    return ExitCode::from(2);
                }
            },
            Err(msg) => {
                eprintln!("error: {msg}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    if let Some(out_path) = &config.output
        && let Err(msg) = validate_output_path(out_path)
    {
        eprintln!("error: {msg}");
        return ExitCode::from(2);
    }

    let include_set = match build_glob_set(&config.include, "--include") {
        Ok(set) => set,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };
    let exclude_set = match build_glob_set(&config.exclude, "--exclude") {
        Ok(set) => set,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };
    let mut parsed_c_defines: Vec<(String, Option<String>)> =
        Vec::with_capacity(config.defines.len());
    for raw_def in &config.defines {
        match parse_define_flag(raw_def) {
            Ok(pair) => parsed_c_defines.push(pair),
            Err(msg) => {
                eprintln!("error: {msg}");
                return ExitCode::from(2);
            }
        }
    }

    let cancel = install_cancel_handler();

    let discovery_opts = DiscoveryOptions {
        include_set: include_set.as_ref(),
        exclude_set: exclude_set.as_ref(),
        no_gitignore: config.no_gitignore,
        include_tests: config.include_tests,
        scan_deadline,
        cancel: cancel.as_ref(),
    };

    let (discovery, discovery_timed_out) =
        match discover_targets(&config.paths, compiled.active_languages(), &discovery_opts) {
            Ok(d) => (d, false),
            Err(DiscoveryError::Cancelled) => {
                eprintln!("cancelled: scan interrupted by signal");
                return ExitCode::from(130);
            }
            Err(DiscoveryError::ScanTimedOut) => (
                DiscoveryOutput {
                    targets: Vec::new(),
                    skipped_paths: Vec::new(),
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
    let c_build_metadata =
        if config.compile_commands.is_some() || (has_c_taint_rules && has_c_targets) {
            let mut meta_probe = FsPathProbe::new(discovery.probe_root.clone());
            match load_c_build_metadata(
                &discovery.probe_root,
                config.compile_commands.as_deref(),
                &config.include_dirs,
                &parsed_c_defines,
                &mut meta_probe,
            ) {
                Ok(meta) => meta,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::from(2);
                }
            }
        } else {
            octo_lang::CBuildMetadata::fallback(discovery.probe_root.clone())
        };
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
        max_cfg_iters: config.max_cfg_iters,
        max_scc_rounds: config.max_scc_rounds,
        max_shape_depth: config.max_shape_depth,
        max_polymorphic_targets: config.max_polymorphic_targets,
        max_trace_hops: config.max_trace_hops,
    };
    let library_models = LibraryModelCatalog::default_python();
    let c_models = LibraryModelCatalog::default_c();
    let default_library_models = LibraryModelCatalog::empty();
    let probe_root = discovery.probe_root.clone();
    let explicit_python_roots = resolve_explicit_python_roots(&config.python_roots, &probe_root);

    let mut file_paths: FxHashMap<FileId, String> = discovery
        .targets
        .iter()
        .map(|t| (t.file_id, t.rel_path.clone()))
        .collect();
    let file_abs_paths: FxHashMap<FileId, PathBuf> = discovery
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

    let worker_result = pool.install(|| {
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
                let mut taint_findings = Vec::new();
                let mut taint_data: Option<TaintFileData> = None;
                let mut c_taint_data: Option<CTaintFileData> = None;
                let mut local_header_map: FxHashMap<FileId, (String, Arc<str>)> =
                    FxHashMap::default();

                if target.language == LanguageId::C {
                    // ADR 0002 & ADR 0004 Strict Dual-View Matching:
                    // 1. ONLY `mode: search` rules run on the ORIGINAL unpreprocessed NormalizedAst.
                    if has_c_search_rules {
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
                    // OriginSpan provenance for both the TU file and any `#include`d headers.
                    if has_c_taint_rules {
                        let tu_preproc_cfg = c_build_metadata.preproc_config_for(&target.abs_path);
                        let lowered_exp = preprocess_and_lower_c_file(
                            target.file_id,
                            Some(&target.abs_path),
                            Arc::clone(&text),
                            &tu_preproc_cfg,
                            &parse_limits,
                        );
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
                            acc.header_texts.push((rel.clone(), Arc::clone(&hdr.text)));
                            local_header_rels.insert(hdr.file_id, rel.clone());
                            local_header_map.insert(hdr.file_id, (rel, hdr.text));
                        }
                        record_incomplete_with_headers(
                            &mut acc,
                            lowered_exp.incomplete,
                            target.file_id,
                            &local_header_map,
                            bounded_by_scan,
                        );
                        if lowered_exp.timed_out {
                            return acc;
                        }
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
                            &local_header_map,
                            bounded_by_scan,
                        );
                        let file_cfgs = lower_file_to_cfgs(&lowered_exp.ast, target.file_id);
                        let summary = extract_c_file_index_summary(
                            target.file_id,
                            &target.rel_path,
                            &lowered_exp.ast,
                            &file_cfgs,
                        );
                        let mut c_rule_ids: BTreeSet<RuleId> = BTreeSet::new();
                        for spec in &exp_match.raw_taint_specs {
                            c_rule_ids.insert(spec.rule_id);
                        }
                        for hint in &exp_match.indirect_sink_hints {
                            c_rule_ids.insert(hint.rule_id);
                        }
                        let mut bound_specs: BTreeMap<(CallableId, RuleId), BoundTaintSpecs> =
                            BTreeMap::new();
                        for &rid in &c_rule_ids {
                            for cfg in &file_cfgs.cfgs {
                                let bound = bind_taint_specs_resolved(
                                    cfg,
                                    &lowered_exp.ast,
                                    &exp_match.raw_taint_specs,
                                    rid,
                                    &exp_match.indirect_sink_hints,
                                );
                                if !bound.sources.is_empty()
                                    || !bound.exact_rval_sources.is_empty()
                                    || !bound.nonexact_source_spans.is_empty()
                                    || !bound.sinks.is_empty()
                                    || !bound.term_sinks.is_empty()
                                    || !bound.sanitizers.is_empty()
                                    || !bound.exact_rval_sanitizers.is_empty()
                                    || !bound.nonexact_sanitizer_spans.is_empty()
                                {
                                    bound_specs.insert((cfg.callable, rid), bound);
                                }
                            }
                        }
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
                } else {
                    let lowered = parse_and_lower_file_with_limits(
                        target.file_id,
                        target.language,
                        Arc::clone(&text),
                        &parse_limits,
                    );
                    if lowered.cancelled || cancel.load(Ordering::Relaxed) {
                        acc.cancelled = true;
                        return acc;
                    }
                    record_incomplete(&mut acc.incomplete, lowered.incomplete, bounded_by_scan);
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
                        let file_cfgs = lower_file_to_cfgs(&lowered.ast, target.file_id);
                        if target.language == LanguageId::Python {
                            let summary = extract_file_index_summary(
                                target.file_id,
                                &target.rel_path,
                                &lowered.ast,
                                &file_cfgs,
                            );
                            taint_data = Some(TaintFileData {
                                file_id: target.file_id,
                                cfgs: file_cfgs,
                                summary,
                                raw_specs: match_out.raw_taint_specs,
                            });
                        } else {
                            let taint_out = analyze_local_taint_with_hints(
                                &file_cfgs,
                                &lowered.ast,
                                &match_out.raw_taint_specs,
                                &[],
                                &default_library_models,
                                &taint_limits,
                            );
                            record_incomplete(
                                &mut acc.incomplete,
                                taint_out.incomplete,
                                bounded_by_scan,
                            );
                            taint_findings = taint_out.findings;
                        }
                    }

                    // Drop lowered AST immediately after matching, CFG lowering, and summary extraction
                    // to bound batch RSS (ADR 0005).
                    drop(lowered.ast);
                }

                if !search_findings.is_empty() || !taint_findings.is_empty() {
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
                            acc.findings.push(RawFinding {
                                rule_id: m.rule_id,
                                rule_name: meta.rule_id.clone(),
                                severity: meta.severity,
                                message: meta.message.clone(),
                                file: m.file,
                                rel_path: target.rel_path.clone(),
                                span: m.span,
                                trace: Vec::new(),
                            });
                        }
                    }
                    for tf in taint_findings {
                        if let Some(meta) = rule_meta_map.get(&tf.rule_id) {
                            let (sink_file, sink_rel) = if tf.file == target.file_id {
                                ensure_tu_text(&mut acc);
                                (target.file_id, target.rel_path.clone())
                            } else if let Some((hrel, htext)) = local_header_map.get(&tf.file) {
                                acc.header_texts.push((hrel.clone(), Arc::clone(htext)));
                                (tf.file, hrel.clone())
                            } else {
                                ensure_tu_text(&mut acc);
                                (target.file_id, target.rel_path.clone())
                            };
                            let trace = tf
                                .trace
                                .into_iter()
                                .map(|step| {
                                    let (sfile, srel) = if step.file == target.file_id {
                                        ensure_tu_text(&mut acc);
                                        (target.file_id, target.rel_path.clone())
                                    } else if let Some((hrel, htext)) =
                                        local_header_map.get(&step.file)
                                    {
                                        acc.header_texts.push((hrel.clone(), Arc::clone(htext)));
                                        (step.file, hrel.clone())
                                    } else {
                                        ensure_tu_text(&mut acc);
                                        (target.file_id, target.rel_path.clone())
                                    };
                                    RawTraceStep {
                                        kind: step.kind,
                                        file: sfile,
                                        rel_path: srel,
                                        span: step.span,
                                        message: step.message,
                                    }
                                })
                                .collect();
                            acc.findings.push(RawFinding {
                                rule_id: tf.rule_id,
                                rule_name: meta.rule_id.clone(),
                                severity: meta.severity,
                                message: meta.message.clone(),
                                file: sink_file,
                                rel_path: sink_rel,
                                span: tf.sink_span,
                                trace,
                            });
                        }
                    }
                } else {
                    // Release source buffer immediately for files without structural/local findings (ADR 0005);
                    // cross-file taint findings reload text on demand only for referenced files.
                    drop(text);
                }
                if let Some(td) = taint_data {
                    acc.taint_files.push(td);
                }
                if let Some(ctd) = c_taint_data {
                    acc.c_taint_files.push(ctd);
                }

                acc
            })
            .reduce(WorkerResult::new, WorkerResult::merge)
    });

    if worker_result.cancelled || cancel.load(Ordering::Relaxed) {
        eprintln!("cancelled: scan interrupted by signal");
        return ExitCode::from(130);
    }

    // Deterministically assign canonical `FileId`s to any `#include`d headers referenced by
    // findings, trace steps, or incomplete diagnostics (reusing matching target FileIds).
    let mut header_paths: BTreeSet<String> = BTreeSet::new();
    for f in &worker_result.findings {
        if !target_id_by_rel.contains_key(&f.rel_path) {
            header_paths.insert(f.rel_path.clone());
        }
        for step in &f.trace {
            if !target_id_by_rel.contains_key(&step.rel_path) {
                header_paths.insert(step.rel_path.clone());
            }
        }
    }
    for hi in &worker_result.header_incomplete {
        if !target_id_by_rel.contains_key(&hi.rel_path) {
            header_paths.insert(hi.rel_path.clone());
        }
    }
    for ctd in &worker_result.c_taint_files {
        for rel in ctd.local_header_rels.values() {
            if !target_id_by_rel.contains_key(rel) {
                header_paths.insert(rel.clone());
            }
        }
    }
    let mut canonical_header_ids: FxHashMap<String, FileId> = FxHashMap::default();
    for (idx, rel) in header_paths.into_iter().enumerate() {
        let fid = FileId(next_header_id_base + idx as u32);
        file_paths.insert(fid, rel.clone());
        canonical_header_ids.insert(rel, fid);
    }
    let resolve_fid = |rel: &str, fallback: FileId| -> FileId {
        target_id_by_rel
            .get(rel)
            .copied()
            .or_else(|| canonical_header_ids.get(rel).copied())
            .unwrap_or(fallback)
    };

    let mut all_incomplete = worker_result.incomplete;
    for hi in worker_result.header_incomplete {
        let fid = resolve_fid(&hi.rel_path, FileId(0));
        all_incomplete.record(IncompleteSiteKey::new(fid, hi.span, hi.code, hi.rule));
    }

    let mut text_store: FxHashMap<FileId, Arc<str>> =
        worker_result.finding_texts.into_iter().collect();
    for (hrel, htext) in worker_result.header_texts {
        if let Some(fid) = target_id_by_rel
            .get(&hrel)
            .copied()
            .or_else(|| canonical_header_ids.get(&hrel).copied())
        {
            text_store.entry(fid).or_insert(htext);
        }
    }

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

    if has_taint_rules && !worker_result.taint_files.is_empty() {
        let mut taint_files = worker_result.taint_files;
        taint_files.sort_unstable_by_key(|f| f.file_id);

        let summaries: Vec<FileIndexSummary> =
            taint_files.iter().map(|f| f.summary.clone()).collect();
        let has_explicit_roots = !explicit_python_roots.is_empty();
        let py_config = PythonIndexConfig {
            explicit_roots: explicit_python_roots,
            max_polymorphic_targets: config.max_polymorphic_targets,
        };
        let mut probe = FsPathProbe::new(probe_root.clone());
        let program_index = ProgramIndex::python_only(py_config);
        let program_model =
            program_index.build_program_model(LanguageId::Python, &summaries, &mut probe);
        if !has_explicit_roots && program_model.resolved_roots.iter().any(|r| !r.is_empty()) {
            let labels: Vec<&str> = program_model
                .resolved_roots
                .iter()
                .map(|r| if r.is_empty() { "." } else { r.as_str() })
                .collect();
            eprintln!("info: inferred Python import roots: {}", labels.join(", "));
        }
        record_incomplete(&mut all_incomplete, program_model.incomplete.clone(), false);

        let mut cfg_map: BTreeMap<FuncId, &FunctionCfg> = BTreeMap::new();
        let mut raw_specs_by_file: BTreeMap<FileId, &[RawSpecMatch]> = BTreeMap::new();
        let file_texts_map: BTreeMap<FileId, &str> = BTreeMap::new();
        let mut rule_ids_set: BTreeSet<RuleId> = BTreeSet::new();

        for tf in &taint_files {
            raw_specs_by_file.insert(tf.file_id, tf.raw_specs.as_slice());
            for spec in &tf.raw_specs {
                rule_ids_set.insert(spec.rule_id);
            }
            for cfg in &tf.cfgs.cfgs {
                if let Some(fid) = program_model.func_id(tf.file_id, cfg.callable) {
                    cfg_map.insert(fid, cfg);
                }
            }
        }

        let rule_ids: Vec<RuleId> = rule_ids_set.into_iter().collect();
        let taint_outputs: Vec<_> = pool.install(|| {
            rule_ids
                .par_iter()
                .map(|&rule_id| {
                    solve_taint_rule(
                        &program_model,
                        &cfg_map,
                        &raw_specs_by_file,
                        &file_texts_map,
                        rule_id,
                        &library_models,
                        &taint_limits,
                    )
                })
                .collect()
        });

        let mut needed_files: BTreeSet<FileId> = BTreeSet::new();
        let mut pending_taint_findings: Vec<RawFinding> = Vec::new();
        for tout in taint_outputs {
            record_incomplete(&mut all_incomplete, tout.incomplete, false);
            for tf in tout.findings {
                let Some(meta) = rule_meta_map.get(&tf.rule_id) else {
                    continue;
                };
                needed_files.insert(tf.sink_file);
                let rel_path = file_paths.get(&tf.sink_file).cloned().unwrap_or_default();
                let trace = tf
                    .trace
                    .into_iter()
                    .map(|step| {
                        needed_files.insert(step.file);
                        let step_rel = file_paths.get(&step.file).cloned().unwrap_or_default();
                        RawTraceStep {
                            kind: step.kind,
                            file: step.file,
                            rel_path: step_rel,
                            span: step.span,
                            message: step.message,
                        }
                    })
                    .collect();
                pending_taint_findings.push(RawFinding {
                    rule_id: tf.rule_id,
                    rule_name: meta.rule_id.clone(),
                    severity: meta.severity,
                    message: meta.message.clone(),
                    file: tf.sink_file,
                    rel_path,
                    span: tf.sink_span,
                    trace,
                });
            }
        }

        // Load source text on demand ONLY for files referenced by taint findings or traces (ADR 0005).
        for fid in needed_files {
            if !text_store.contains_key(&fid)
                && let Some(abs) = file_abs_paths.get(&fid)
                && let Ok(Some(content)) = read_bounded_utf8(abs, config.max_file_bytes)
            {
                text_store.insert(fid, Arc::<str>::from(content));
            }
        }
        // Populate collapsed source snippets into trace steps from loaded texts.
        for finding in &mut pending_taint_findings {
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
        all_findings.extend(pending_taint_findings);
    }

    if has_c_taint_rules && !worker_result.c_taint_files.is_empty() {
        let mut c_taint_files = worker_result.c_taint_files;
        c_taint_files.sort_unstable_by_key(|f| f.file_id);

        // Remap worker-local header FileIds into canonical project-wide FileIds before indexing.
        for ctd in &mut c_taint_files {
            if ctd.local_header_rels.is_empty() {
                continue;
            }
            let local_rels = &ctd.local_header_rels;
            let map_file = |fid: FileId| -> FileId {
                local_rels
                    .get(&fid)
                    .map(|rel| resolve_fid(rel, fid))
                    .unwrap_or(fid)
            };
            for cfg in &mut ctd.cfgs.cfgs {
                remap_cfg_origin_files(cfg, map_file);
            }
            ctd.summary.remap_files(map_file);
            for bound in ctd.bound_specs.values_mut() {
                bound.remap_files(map_file);
            }
        }

        let c_summaries: Vec<LanguageFileSummary> = c_taint_files
            .iter()
            .map(|f| LanguageFileSummary::C(f.summary.clone()))
            .collect();
        let c_index_config = CIndexConfig {
            max_polymorphic_targets: config.max_polymorphic_targets,
            has_build_metadata_or_overrides: c_build_metadata.has_metadata_or_overrides,
            probe_build_metadata: false,
            probed_missing_paths: c_build_metadata.probed_missing_paths.clone(),
        };
        let mut c_probe = FsPathProbe::new(probe_root.clone());
        let c_program_index = ProgramIndex::c_only(c_index_config);
        let c_program_model =
            c_program_index.build_model(LanguageId::C, &c_summaries, &mut c_probe);
        record_incomplete(
            &mut all_incomplete,
            c_program_model.incomplete.clone(),
            false,
        );

        let mut cfg_map: BTreeMap<FuncId, &FunctionCfg> = BTreeMap::new();
        let empty_raw_specs: BTreeMap<FileId, &[RawSpecMatch]> = BTreeMap::new();
        let file_texts_map: BTreeMap<FileId, &str> = BTreeMap::new();
        let mut rule_ids_set: BTreeSet<RuleId> = BTreeSet::new();
        let mut bound_by_rule: BTreeMap<RuleId, BTreeMap<FuncId, &BoundTaintSpecs>> =
            BTreeMap::new();

        for ctd in &c_taint_files {
            for &rid in &ctd.rule_ids {
                rule_ids_set.insert(rid);
            }
            for cfg in &ctd.cfgs.cfgs {
                if let Some(fid) = c_program_model.func_id(ctd.file_id, cfg.callable) {
                    cfg_map.insert(fid, cfg);
                    for (&(cid, rid), bs) in &ctd.bound_specs {
                        if cid == cfg.callable {
                            bound_by_rule.entry(rid).or_default().insert(fid, bs);
                        }
                    }
                }
            }
        }

        let rule_ids: Vec<RuleId> = rule_ids_set.into_iter().collect();
        let empty_bound: BTreeMap<FuncId, &BoundTaintSpecs> = BTreeMap::new();
        let c_taint_outputs: Vec<_> = pool.install(|| {
            rule_ids
                .par_iter()
                .map(|&rule_id| {
                    let prebound = bound_by_rule.get(&rule_id).unwrap_or(&empty_bound);
                    solve_taint_rule_with_bound_specs(
                        &c_program_model,
                        &cfg_map,
                        prebound,
                        &empty_raw_specs,
                        &file_texts_map,
                        rule_id,
                        &c_models,
                        &taint_limits,
                    )
                })
                .collect()
        });

        let mut needed_files: BTreeSet<FileId> = BTreeSet::new();
        let mut pending_c_findings: Vec<RawFinding> = Vec::new();
        for tout in c_taint_outputs {
            record_incomplete(&mut all_incomplete, tout.incomplete, false);
            for tf in tout.findings {
                let Some(meta) = rule_meta_map.get(&tf.rule_id) else {
                    continue;
                };
                needed_files.insert(tf.sink_file);
                let rel_path = file_paths.get(&tf.sink_file).cloned().unwrap_or_default();
                let trace = tf
                    .trace
                    .into_iter()
                    .map(|step| {
                        needed_files.insert(step.file);
                        let step_rel = file_paths.get(&step.file).cloned().unwrap_or_default();
                        RawTraceStep {
                            kind: step.kind,
                            file: step.file,
                            rel_path: step_rel,
                            span: step.span,
                            message: step.message,
                        }
                    })
                    .collect();
                pending_c_findings.push(RawFinding {
                    rule_id: tf.rule_id,
                    rule_name: meta.rule_id.clone(),
                    severity: meta.severity,
                    message: meta.message.clone(),
                    file: tf.sink_file,
                    rel_path,
                    span: tf.sink_span,
                    trace,
                });
            }
        }

        for fid in needed_files {
            if !text_store.contains_key(&fid)
                && let Some(abs) = file_abs_paths.get(&fid)
                && let Ok(Some(content)) = read_bounded_utf8(abs, config.max_file_bytes)
            {
                text_store.insert(fid, Arc::<str>::from(content));
            }
        }
        for finding in &mut pending_c_findings {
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
        all_findings.extend(pending_c_findings);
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

    let report = build_scan_report(
        header,
        all_findings,
        vec![all_incomplete, skipped_collector],
        &file_paths,
        &text_refs,
        &rule_names,
    );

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

fn build_glob_set(patterns: &[String], flag: &str) -> Result<Option<GlobSet>, String> {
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
        if !self.active_set.contains(&lang) {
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

struct DiscoveryOptions<'a> {
    include_set: Option<&'a GlobSet>,
    exclude_set: Option<&'a GlobSet>,
    no_gitignore: bool,
    include_tests: bool,
    scan_deadline: Option<Instant>,
    cancel: &'a AtomicBool,
}

fn discover_targets(
    roots: &[PathBuf],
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
    // Validate & canonicalize all roots up front to compute a collision-free common ancestor for multi-root scans.
    let mut resolved_roots: Vec<(PathBuf, PathBuf, bool)> = Vec::with_capacity(roots.len());
    for root in roots {
        if cancel.load(Ordering::Relaxed) {
            return Err(DiscoveryError::Cancelled);
        }
        if scan_deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(DiscoveryError::ScanTimedOut);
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

    let mut registry = TargetRegistry {
        active_set: active_langs.iter().copied().collect(),
        include_set,
        exclude_set,
        common_root,
        by_canon: BTreeMap::new(),
        skipped: BTreeSet::new(),
    };

    let single_mode = resolved_roots.len() == 1;

    for (root, canon_root, is_dir) in &resolved_roots {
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
        builder
            .standard_filters(false)
            .hidden(false)
            .ignore(false)
            .parents(true)
            .add_custom_ignore_filename(".octoscannerignore")
            .git_ignore(!no_gitignore)
            .git_global(!no_gitignore)
            .git_exclude(!no_gitignore)
            .require_git(false);

        let root_clone = root.clone();
        let skipped_dirs: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
        let skipped_dirs_cb = Arc::clone(&skipped_dirs);
        builder.filter_entry(move |entry| {
            let path = entry.path();
            if path == root_clone {
                return true;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir())
                && let Some(is_git) = classify_excluded_dir(path, include_tests)
            {
                if !is_git && let Ok(mut guard) = skipped_dirs_cb.lock() {
                    guard.push(path.to_path_buf());
                }
                return false;
            }
            true
        });

        for entry_res in builder.build() {
            if cancel.load(Ordering::Relaxed) {
                return Err(DiscoveryError::Cancelled);
            }
            if scan_deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(DiscoveryError::ScanTimedOut);
            }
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

    let probe_root = if resolved_roots.len() == 1 {
        let (_, canon, is_dir) = &resolved_roots[0];
        if *is_dir {
            canon.clone()
        } else {
            canon.parent().unwrap_or(canon.as_path()).to_path_buf()
        }
    } else {
        registry
            .common_root
            .clone()
            .unwrap_or_else(|| PathBuf::from("."))
    };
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
        probe_root,
        header_base_dir,
    })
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

fn resolve_explicit_python_roots(roots: &[PathBuf], probe_root: &Path) -> Vec<String> {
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
fn classify_excluded_dir(path: &Path, include_tests: bool) -> Option<bool> {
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

fn is_default_excluded_file(path: &Path, include_tests: bool) -> bool {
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

fn language_for_path(path: &Path) -> Option<LanguageId> {
    let ext = path.extension().and_then(|s| s.to_str())?;
    match ext {
        "py" | "pyi" => Some(LanguageId::Python),
        "go" => Some(LanguageId::Go),
        "c" | "h" => Some(LanguageId::C),
        "cc" | "cpp" | "cxx" | "hpp" | "hxx" | "hh" => Some(LanguageId::Cpp),
        _ => None,
    }
}

fn normalize_slashes(path: &Path) -> String {
    let s = path.to_string_lossy();
    if std::path::MAIN_SEPARATOR == '\\' {
        s.replace('\\', "/")
    } else {
        s.into_owned()
    }
}
