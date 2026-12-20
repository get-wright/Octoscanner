//! Persistent `octoscanner watch` subcommand backed by [`WorkspaceEngine`] and a
//! strictly OSI-permissive OS file watcher ([`crate::watcher`]).

use crate::engine::{
    CacheConfig, EngineConfig, EngineUpdateError, RevisionResult, WatchEvent, WorkspaceEngine,
    WorkspaceSource,
};
use crate::scan::{
    DiscoveryError, DiscoveryOptions, OutputFormat, OutputWriteError, build_glob_set,
    discover_targets, install_cancel_handler, language_for_path, normalize_slashes,
    parse_positive_timeout, read_bounded_utf8, resolve_explicit_python_roots, validate_output_path,
    write_output_atomic,
};
use crate::watcher::{OsWatchAdapter, RawWatchEvent, open_os_watcher};
use globset::GlobSet;
use ignore::WalkBuilder;
use octo_core::{
    LanguageId, ScanReport, render_human, render_json, render_json_compact, render_sarif,
    render_sarif_compact,
};
use octo_lang::{
    FsPathProbe, load_c_build_metadata, normalize_rel_path, parse_define_flag, parse_go_mod,
    parse_go_work,
};
use octo_match::RuleSource;
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ALL_LANGUAGES: [LanguageId; 4] = [
    LanguageId::Python,
    LanguageId::Go,
    LanguageId::C,
    LanguageId::Cpp,
];

/// Configuration for `octoscanner watch`.
#[derive(Debug)]
pub struct WatchConfig {
    pub rules: Vec<PathBuf>,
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
    pub debounce_ms: u64,
}

// =============================================================================
// Rule discovery / reading helpers (shared with `main.rs`)
// =============================================================================

/// Discovers and deterministically orders all YAML rule files under `paths`.
pub fn discover_rule_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    // Key by canonical path so relative and absolute references to the same file deduplicate cleanly.
    let mut unique: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    for path in paths {
        let meta = fs::metadata(path).map_err(|err| {
            format!(
                "failed to access `--rules` path `{}`: {err}",
                path.display()
            )
        })?;
        if meta.is_file() {
            let canon = fs::canonicalize(path).map_err(|err| {
                format!(
                    "failed to canonicalize `--rules` path `{}`: {err}",
                    path.display()
                )
            })?;
            unique.entry(canon).or_insert_with(|| path.clone());
        } else if meta.is_dir() {
            collect_yaml_files(path, &mut unique)?;
        } else {
            return Err(format!(
                "`--rules` path `{}` is neither a regular file nor a directory",
                path.display()
            ));
        }
    }
    Ok(unique.into_values().collect())
}

fn collect_yaml_files(dir: &Path, out: &mut BTreeMap<PathBuf, PathBuf>) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|err| format!("failed to read rules directory `{}`: {err}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| {
            format!(
                "failed to iterate rules directory `{}`: {err}",
                dir.display()
            )
        })?
        .into_iter()
        .map(|e| e.path())
        .collect();
    entries.sort();

    for entry in entries {
        let meta = fs::metadata(&entry)
            .map_err(|err| format!("failed to access `{}`: {err}", entry.display()))?;
        if meta.is_dir() {
            collect_yaml_files(&entry, out)?;
        } else if meta.is_file() && is_yaml_file(&entry) {
            let canon = fs::canonicalize(&entry)
                .map_err(|err| format!("failed to canonicalize `{}`: {err}", entry.display()))?;
            out.entry(canon).or_insert(entry);
        }
    }
    Ok(())
}

pub fn is_yaml_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|s| s.to_str()),
        Some("yaml" | "yml" | "YAML" | "YML")
    )
}

fn read_rule_files(paths: &[PathBuf]) -> Result<Vec<(String, String)>, Vec<String>> {
    let files = discover_rule_files(paths).map_err(|e| vec![format!("error: {e}")])?;
    if files.is_empty() {
        return Err(vec![
            "error: no YAML rule files (.yaml/.yml) found in supplied --rules paths".to_string(),
        ]);
    }
    let mut loaded = Vec::with_capacity(files.len());
    for path in &files {
        match fs::read_to_string(path) {
            Ok(content) => loaded.push((path.display().to_string(), content)),
            Err(err) => {
                return Err(vec![format!(
                    "error: failed to read rule file `{}`: {err}",
                    path.display()
                )]);
            }
        }
    }
    Ok(loaded)
}

// =============================================================================
// Filesystem-backed `WorkspaceSource` reusing `scan.rs` discovery & ignore rules
// =============================================================================

struct FsWorkspaceSource {
    roots: Vec<PathBuf>,
    probe_root: PathBuf,
    include_set: Option<GlobSet>,
    exclude_set: Option<GlobSet>,
    no_gitignore: bool,
    include_tests: bool,
    rel_to_abs: Mutex<FxHashMap<String, PathBuf>>,
    abs_to_rel: Mutex<FxHashMap<PathBuf, String>>,
    single_file_roots: BTreeSet<PathBuf>,
    cancel: std::sync::Arc<AtomicBool>,
}

impl FsWorkspaceSource {
    fn new(
        roots: Vec<PathBuf>,
        probe_root: PathBuf,
        include_set: Option<GlobSet>,
        exclude_set: Option<GlobSet>,
        no_gitignore: bool,
        include_tests: bool,
        cancel: std::sync::Arc<AtomicBool>,
    ) -> Self {
        let mut single_file_roots = BTreeSet::new();
        for r in &roots {
            if let Ok(meta) = fs::metadata(r)
                && meta.is_file()
            {
                let canon = fs::canonicalize(r).unwrap_or_else(|_| r.clone());
                single_file_roots.insert(canon);
            }
        }
        Self {
            roots,
            probe_root,
            include_set,
            exclude_set,
            no_gitignore,
            include_tests,
            rel_to_abs: Mutex::new(FxHashMap::default()),
            abs_to_rel: Mutex::new(FxHashMap::default()),
            single_file_roots,
            cancel,
        }
    }

    fn discover_all(&self) -> Result<Vec<String>, String> {
        let opts = DiscoveryOptions {
            include_set: self.include_set.as_ref(),
            exclude_set: self.exclude_set.as_ref(),
            no_gitignore: self.no_gitignore,
            include_tests: self.include_tests,
            scan_deadline: None,
            cancel: self.cancel.as_ref(),
        };
        let discovery =
            discover_targets(&self.roots, &ALL_LANGUAGES, &opts).map_err(|err| match err {
                DiscoveryError::Cancelled => "cancelled".to_string(),
                DiscoveryError::ScanTimedOut => "timed out".to_string(),
                DiscoveryError::Fatal(msg) => msg,
            })?;

        let mut new_r2a = FxHashMap::default();
        let mut new_a2r = FxHashMap::default();
        let mut list = Vec::with_capacity(discovery.targets.len());
        for t in discovery.targets {
            let canon = fs::canonicalize(&t.abs_path).unwrap_or_else(|_| t.abs_path.clone());
            new_r2a.insert(t.rel_path.clone(), canon.clone());
            new_a2r.insert(canon, t.rel_path.clone());
            list.push(t.rel_path);
        }
        if let Ok(mut guard) = self.rel_to_abs.lock() {
            *guard = new_r2a;
        }
        if let Ok(mut guard) = self.abs_to_rel.lock() {
            *guard = new_a2r;
        }
        Ok(list)
    }

    fn rel_for_abs(&self, abs: &Path) -> Option<String> {
        let canon = fs::canonicalize(abs).unwrap_or_else(|_| abs.to_path_buf());
        if !self.single_file_roots.is_empty() && !self.single_file_roots.contains(&canon) {
            // If all roots are explicit single files, ignore sibling files in the same dir.
            if self
                .roots
                .iter()
                .all(|r| fs::metadata(r).is_ok_and(|m| m.is_file()))
            {
                return None;
            }
        }
        if let Ok(guard) = self.abs_to_rel.lock()
            && let Some(rel) = guard.get(&canon)
        {
            return Some(rel.clone());
        }
        if let Ok(rel) = canon.strip_prefix(&self.probe_root) {
            let norm = normalize_rel_path(&normalize_slashes(rel));
            if !norm.is_empty() {
                if let Ok(mut guard) = self.rel_to_abs.lock() {
                    guard.insert(norm.clone(), canon.clone());
                }
                if let Ok(mut guard) = self.abs_to_rel.lock() {
                    guard.insert(canon, norm.clone());
                }
                return Some(norm);
            }
        }
        None
    }

    fn abs_for_rel(&self, rel: &str) -> PathBuf {
        let norm = normalize_rel_path(rel);
        if let Ok(guard) = self.rel_to_abs.lock()
            && let Some(abs) = guard.get(&norm)
        {
            return abs.clone();
        }
        self.probe_root.join(&norm)
    }

    /// Returns `true` if `abs_path` is ignored by `.gitignore` or `.octoscannerignore`
    /// under the active discovery configuration.
    fn is_ignored_by_ignore_files(&self, abs_path: &Path) -> bool {
        if !abs_path.exists() {
            return false;
        }
        let mut builder = WalkBuilder::new(abs_path);
        builder
            .standard_filters(false)
            .hidden(false)
            .ignore(false)
            .parents(true)
            .add_custom_ignore_filename(".octoscannerignore")
            .git_ignore(!self.no_gitignore)
            .git_global(!self.no_gitignore)
            .git_exclude(!self.no_gitignore)
            .require_git(false);
        builder.build().next().is_none()
    }
}

impl WorkspaceSource for FsWorkspaceSource {
    fn read_file(&self, rel_path: &str, max_bytes: u64) -> Result<Option<Arc<str>>, String> {
        let abs = self.abs_for_rel(rel_path);
        read_bounded_utf8(&abs, max_bytes)
            .map(|opt| opt.map(Arc::<str>::from))
            .map_err(|err| format!("failed to read `{}`: {err}", abs.display()))
    }

    fn list_files(&self) -> Vec<String> {
        self.discover_all().unwrap_or_default()
    }

    fn path_exists(&self, rel_path: &str) -> bool {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return true;
        }
        self.abs_for_rel(&norm).exists()
    }
}

// =============================================================================
// Path classification (rules, ignore files, metadata, self-output)
// =============================================================================

struct WatchClassifier {
    rule_files: BTreeSet<PathBuf>,
    rule_dirs: Vec<PathBuf>,
    explicit_compile_commands: Option<PathBuf>,
    output_file: Option<(PathBuf, String)>,
}

impl WatchClassifier {
    fn new(config: &WatchConfig) -> Self {
        let mut rule_files = BTreeSet::new();
        let mut rule_dirs = Vec::new();
        for p in &config.rules {
            let canon = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
            if fs::metadata(&canon).is_ok_and(|m| m.is_dir()) {
                rule_dirs.push(canon);
            } else {
                rule_files.insert(canon);
            }
        }
        let explicit_compile_commands = config
            .compile_commands
            .as_ref()
            .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()));
        let output_file = config.output.as_ref().map(|p| {
            let abs = if p.is_absolute() {
                p.clone()
            } else {
                std::env::current_dir()
                    .map(|cwd| cwd.join(p))
                    .unwrap_or_else(|_| p.clone())
            };
            let parent = abs
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .map(|d| fs::canonicalize(d).unwrap_or_else(|_| d.to_path_buf()))
                .unwrap_or_else(|| PathBuf::from("."));
            let name = abs
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            (parent, name)
        });
        Self {
            rule_files,
            rule_dirs,
            explicit_compile_commands,
            output_file,
        }
    }

    fn is_self_output(&self, path: &Path) -> bool {
        let Some((ref out_dir, ref out_name)) = self.output_file else {
            return false;
        };
        let Some(parent) = path.parent() else {
            return false;
        };
        let canon_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        if canon_parent != *out_dir {
            return false;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            return false;
        };
        if name == out_name {
            return true;
        }
        // Ignore atomic temp files created by `scan::write_output_atomic`.
        let prefix = format!(".{out_name}.octoscanner-");
        name.starts_with(&prefix) && name.ends_with(".tmp")
    }

    fn is_rule_path(&self, path: &Path) -> bool {
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if self.rule_files.contains(&canon) {
            return true;
        }
        for dir in &self.rule_dirs {
            if canon == *dir || (canon.starts_with(dir) && is_yaml_file(&canon)) {
                return true;
            }
        }
        false
    }

    fn is_ignore_file(&self, path: &Path) -> bool {
        matches!(
            path.file_name().and_then(|s| s.to_str()),
            Some(".gitignore" | ".octoscannerignore")
        )
    }

    fn is_metadata_file(&self, path: &Path) -> bool {
        if let Some(ref explicit) = self.explicit_compile_commands {
            let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
            if canon == *explicit {
                return true;
            }
        }
        matches!(
            path.file_name().and_then(|s| s.to_str()),
            Some("go.mod" | "go.work" | "compile_commands.json" | "compile_flags.txt")
        )
    }
}

fn collect_watch_roots(config: &WatchConfig, probe_root: &Path) -> Vec<PathBuf> {
    let mut roots: BTreeSet<PathBuf> = BTreeSet::new();
    for p in &config.paths {
        roots.insert(p.clone());
    }
    for p in &config.rules {
        roots.insert(p.clone());
    }
    if let Some(ref cc) = config.compile_commands {
        roots.insert(cc.clone());
    }
    // Watch any ancestor `.gitignore`/`.octoscannerignore` files discovered via `parents(true)`.
    for anc in probe_root.ancestors() {
        if !config.no_gitignore {
            let gi = anc.join(".gitignore");
            if gi.is_file() {
                roots.insert(gi);
            }
        }
        let oi = anc.join(".octoscannerignore");
        if oi.is_file() {
            roots.insert(oi);
        }
        if anc.join(".git").exists() {
            break;
        }
    }
    roots.into_iter().collect()
}

/// Validates edited language metadata files without crashing the watcher.
/// Returns `true` if all inspected metadata files are valid (or deleted cleanly).
fn validate_metadata_files(
    paths: &BTreeSet<PathBuf>,
    probe_root: &Path,
    config: &WatchConfig,
    parsed_defines: &[(String, Option<String>)],
) -> bool {
    let mut all_ok = true;
    for path in paths {
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if !path.exists() {
            continue;
        }
        match name {
            "go.mod" => match fs::read_to_string(path) {
                Ok(content) => {
                    if !content.trim().is_empty() && parse_go_mod("", &content).is_none() {
                        eprintln!(
                            "error: invalid go.mod metadata in `{}`: missing valid `module` directive",
                            path.display()
                        );
                        all_ok = false;
                    }
                }
                Err(err) => {
                    eprintln!("error: failed to read `{}`: {err}", path.display());
                    all_ok = false;
                }
            },
            "go.work" => match fs::read_to_string(path) {
                Ok(content) => {
                    let _ = parse_go_work("", &content);
                }
                Err(err) => {
                    eprintln!("error: failed to read `{}`: {err}", path.display());
                    all_ok = false;
                }
            },
            "compile_flags.txt" => {
                if let Err(err) = fs::read_to_string(path) {
                    eprintln!("error: failed to read `{}`: {err}", path.display());
                    all_ok = false;
                }
            }
            _ => {
                // `compile_commands.json` or explicit `--compile-commands` path.
                let is_explicit = config.compile_commands.as_ref().is_some_and(|p| {
                    fs::canonicalize(p).unwrap_or_else(|_| p.clone())
                        == fs::canonicalize(path).unwrap_or_else(|_| path.clone())
                });
                let explicit_opt = if is_explicit || name == "compile_commands.json" {
                    Some(path.as_path())
                } else {
                    config.compile_commands.as_deref()
                };
                let mut probe = FsPathProbe::new(probe_root.to_path_buf());
                let meta = load_c_build_metadata(
                    probe_root,
                    explicit_opt,
                    &config.include_dirs,
                    parsed_defines,
                    &mut probe,
                );
                if !meta.metadata_errors.is_empty() {
                    for (_, msg) in &meta.metadata_errors {
                        eprintln!("error: {msg}");
                    }
                    all_ok = false;
                }
            }
        }
    }
    all_ok
}

// =============================================================================
// Output framing per watch cycle
// =============================================================================

fn format_changed_summary(changed: &[String]) -> String {
    if changed.is_empty() {
        return "none".to_string();
    }
    if changed.len() <= 8 {
        changed.join(", ")
    } else {
        format!(
            "{}, ... (+{} more)",
            changed[..8].join(", "),
            changed.len() - 8
        )
    }
}

fn emit_cycle_output(
    cycle: usize,
    changed: &[String],
    report: &ScanReport,
    elapsed: Duration,
    config: &WatchConfig,
    cancel: &AtomicBool,
) -> Result<(), OutputWriteError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(OutputWriteError::Cancelled);
    }

    let mut buf = Vec::new();
    match (config.format, config.output.is_some()) {
        (OutputFormat::Text, _) => {
            let elapsed_ms = elapsed.as_millis();
            let deg = report.completeness.summary.degradation_total();
            let gap = report.completeness.summary.precision_gap_total();
            let res = (|| -> io::Result<()> {
                writeln!(
                    buf,
                    "=== octoscanner watch cycle {cycle} ({elapsed_ms} ms) ==="
                )?;
                writeln!(buf, "changed: {}", format_changed_summary(changed))?;
                render_human(report, config.verbose_incomplete, &mut buf)?;
                writeln!(
                    buf,
                    "findings: {} | degradation: {deg} | precision-tier gaps: {gap}",
                    report.findings.len()
                )?;
                writeln!(buf, "=== end cycle {cycle} ===")
            })();
            res?;
        }
        (OutputFormat::Json, false) => {
            render_json_compact(report, &mut buf)?;
        }
        (OutputFormat::Json, true) => {
            render_json(report, &mut buf)?;
        }
        (OutputFormat::Sarif, false) => {
            render_sarif_compact(report, config.verbose_incomplete, &mut buf)?;
        }
        (OutputFormat::Sarif, true) => {
            render_sarif(report, config.verbose_incomplete, &mut buf)?;
        }
    }

    if cancel.load(Ordering::Relaxed) {
        return Err(OutputWriteError::Cancelled);
    }

    match &config.output {
        Some(path) => write_output_atomic(path, &buf, cancel),
        None => {
            let stdout = io::stdout();
            let mut handle = stdout.lock();
            handle
                .write_all(&buf)
                .and_then(|()| handle.flush())
                .map_err(OutputWriteError::Io)
        }
    }
}

// =============================================================================
// Main watch loop
// =============================================================================

struct PendingBatch {
    source_events: Vec<WatchEvent>,
    changed_labels: BTreeSet<String>,
    rules_dirty: bool,
    ignore_dirty: bool,
    metadata_paths: BTreeSet<PathBuf>,
    overflow: bool,
}

impl PendingBatch {
    fn new() -> Self {
        Self {
            source_events: Vec::new(),
            changed_labels: BTreeSet::new(),
            rules_dirty: false,
            ignore_dirty: false,
            metadata_paths: BTreeSet::new(),
            overflow: false,
        }
    }

    fn is_empty(&self) -> bool {
        self.source_events.is_empty()
            && !self.rules_dirty
            && !self.ignore_dirty
            && self.metadata_paths.is_empty()
            && !self.overflow
    }

    fn absorb(
        &mut self,
        events: Vec<RawWatchEvent>,
        classifier: &WatchClassifier,
        fs_source: &FsWorkspaceSource,
    ) {
        for ev in events {
            match ev {
                RawWatchEvent::Overflow => {
                    self.overflow = true;
                    self.rules_dirty = true;
                    self.ignore_dirty = true;
                    self.changed_labels.insert("full rescan".to_string());
                }
                RawWatchEvent::Created(p) => {
                    self.classify_single(&p, Kind::Created, classifier, fs_source)
                }
                RawWatchEvent::Modified(p) => {
                    self.classify_single(&p, Kind::Modified, classifier, fs_source)
                }
                RawWatchEvent::Deleted(p) => {
                    self.classify_single(&p, Kind::Deleted, classifier, fs_source)
                }
                RawWatchEvent::Renamed { from, to } => {
                    if classifier.is_self_output(&from) && classifier.is_self_output(&to) {
                        continue;
                    }
                    if classifier.is_rule_path(&from) || classifier.is_rule_path(&to) {
                        self.rules_dirty = true;
                        self.changed_labels.insert("rules".to_string());
                        continue;
                    }
                    if classifier.is_ignore_file(&from) || classifier.is_ignore_file(&to) {
                        self.ignore_dirty = true;
                        self.changed_labels.insert(
                            to.file_name()
                                .or_else(|| from.file_name())
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| ".gitignore".to_string()),
                        );
                        continue;
                    }
                    if classifier.is_metadata_file(&from) || classifier.is_metadata_file(&to) {
                        self.metadata_paths.insert(to.clone());
                        if let Some(n) = to.file_name().and_then(|s| s.to_str()) {
                            self.changed_labels.insert(n.to_string());
                        }
                        continue;
                    }
                    let from_rel = if classifier.is_self_output(&from) {
                        None
                    } else {
                        fs_source.rel_for_abs(&from)
                    };
                    let to_rel = if classifier.is_self_output(&to) {
                        None
                    } else {
                        fs_source.rel_for_abs(&to)
                    };
                    match (from_rel, to_rel) {
                        (Some(f), Some(t)) => {
                            let f_is_src = language_for_path(Path::new(&f)).is_some();
                            let t_is_src = language_for_path(Path::new(&t)).is_some();
                            if f_is_src || t_is_src {
                                if t_is_src && !fs_source.is_ignored_by_ignore_files(&to) {
                                    self.changed_labels.insert(f.clone());
                                    self.changed_labels.insert(t.clone());
                                    self.source_events
                                        .push(WatchEvent::Renamed { from: f, to: t });
                                } else if f_is_src {
                                    self.changed_labels.insert(f.clone());
                                    self.source_events.push(WatchEvent::Deleted(f));
                                }
                            }
                        }
                        (Some(f), None) => {
                            if language_for_path(Path::new(&f)).is_some() {
                                self.changed_labels.insert(f.clone());
                                self.source_events.push(WatchEvent::Deleted(f));
                            }
                        }
                        (None, Some(t)) => {
                            if language_for_path(Path::new(&t)).is_some()
                                && !fs_source.is_ignored_by_ignore_files(&to)
                            {
                                self.changed_labels.insert(t.clone());
                                self.source_events.push(WatchEvent::Created(t));
                            }
                        }
                        (None, None) => {}
                    }
                }
            }
        }
    }

    fn classify_single(
        &mut self,
        path: &Path,
        kind: Kind,
        classifier: &WatchClassifier,
        fs_source: &FsWorkspaceSource,
    ) {
        if classifier.is_self_output(path) {
            return;
        }
        if classifier.is_rule_path(path) {
            self.rules_dirty = true;
            self.changed_labels.insert("rules".to_string());
            return;
        }
        if classifier.is_ignore_file(path) {
            self.ignore_dirty = true;
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| ".gitignore".to_string());
            self.changed_labels.insert(name);
            return;
        }
        if classifier.is_metadata_file(path) {
            self.metadata_paths.insert(path.to_path_buf());
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "metadata".to_string());
            self.changed_labels.insert(name);
            return;
        }
        let Some(rel) = fs_source.rel_for_abs(path) else {
            return;
        };
        if language_for_path(Path::new(&rel)).is_none() {
            return;
        }
        match kind {
            Kind::Created => {
                if !fs_source.is_ignored_by_ignore_files(path) {
                    self.changed_labels.insert(rel.clone());
                    self.source_events.push(WatchEvent::Created(rel));
                }
            }
            Kind::Modified => {
                if !fs_source.is_ignored_by_ignore_files(path) {
                    self.changed_labels.insert(rel.clone());
                    self.source_events.push(WatchEvent::Modified(rel));
                }
            }
            Kind::Deleted => {
                self.changed_labels.insert(rel.clone());
                self.source_events.push(WatchEvent::Deleted(rel));
            }
        }
    }
}

#[derive(Copy, Clone)]
enum Kind {
    Created,
    Modified,
    Deleted,
}

/// Validates CLI arguments/rules, initializes `WorkspaceEngine` and the OSI-permissive OS
/// watcher, emits the initial scan cycle, and loops until `SIGINT`/`SIGTERM` (or `--timeout`).
pub fn run_watch(config: WatchConfig) -> ExitCode {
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
    if let Err(msg) = parse_positive_timeout(config.file_timeout, "--file-timeout") {
        eprintln!("error: {msg}");
        return ExitCode::from(2);
    }
    let watch_deadline = match config.timeout {
        Some(secs) => match parse_positive_timeout(secs, "--timeout") {
            Ok(d) => match Instant::now().checked_add(d) {
                Some(dl) => Some(dl),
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

    // Fail closed on invalid initial rules BEFORE starting the watcher.
    let initial_loaded = match read_rule_files(&config.rules) {
        Ok(loaded) => loaded,
        Err(errs) => {
            for e in errs {
                eprintln!("{e}");
            }
            return ExitCode::from(2);
        }
    };
    let initial_sources: Vec<RuleSource<'_>> = initial_loaded
        .iter()
        .map(|(file, content)| RuleSource { file, content })
        .collect();

    let cancel = install_cancel_handler();

    // Validate target paths and compute canonical probe_root via `scan.rs` discovery.
    let initial_opts = DiscoveryOptions {
        include_set: include_set.as_ref(),
        exclude_set: exclude_set.as_ref(),
        no_gitignore: config.no_gitignore,
        include_tests: config.include_tests,
        scan_deadline: None,
        cancel: cancel.as_ref(),
    };
    let initial_discovery = match discover_targets(&config.paths, &ALL_LANGUAGES, &initial_opts) {
        Ok(d) => d,
        Err(DiscoveryError::Cancelled) => {
            eprintln!("cancelled: watch interrupted by signal");
            return ExitCode::from(130);
        }
        Err(DiscoveryError::ScanTimedOut) => {
            eprintln!("error: initial discovery timed out");
            return ExitCode::from(2);
        }
        Err(DiscoveryError::Fatal(msg)) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    let probe_root = initial_discovery.probe_root;
    let python_roots = resolve_explicit_python_roots(&config.python_roots, &probe_root);
    let engine_config = EngineConfig {
        include: config.include.clone(),
        exclude: config.exclude.clone(),
        include_tests: config.include_tests,
        strict_complete: config.strict_complete,
        jobs: config.jobs,
        max_file_bytes: config.max_file_bytes,
        max_syntax_depth: config.max_syntax_depth,
        max_syntax_nodes: config.max_syntax_nodes,
        max_match_states: config.max_match_states,
        max_cfg_iters: config.max_cfg_iters,
        max_scc_rounds: config.max_scc_rounds,
        max_shape_depth: config.max_shape_depth,
        max_polymorphic_targets: config.max_polymorphic_targets,
        max_trace_hops: config.max_trace_hops,
        python_roots,
        cache: CacheConfig::default(),
    };

    let fs_source = FsWorkspaceSource::new(
        config.paths.clone(),
        probe_root.clone(),
        include_set,
        exclude_set,
        config.no_gitignore,
        config.include_tests,
        Arc::clone(&cancel),
    );

    let init_start = Instant::now();
    let mut engine = match WorkspaceEngine::initialize(engine_config, &initial_sources, &fs_source)
    {
        Ok(e) => e,
        Err(EngineUpdateError::InvalidRules(errors)) => {
            for err in &errors {
                eprintln!("{err}");
            }
            return ExitCode::from(2);
        }
        Err(EngineUpdateError::InvalidMetadata(msg)) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    // Start OS watcher BEFORE emitting cycle 0 so downstream consumers that wait for cycle 0
    // before mutating files never race watcher registration!
    let watch_roots = collect_watch_roots(&config, &probe_root);
    let debounce = Duration::from_millis(config.debounce_ms);
    let poll_interval = Duration::from_millis(config.debounce_ms.clamp(20, 100));
    let force_polling = std::env::var_os("OCTOSCANNER_WATCH_POLL").is_some_and(|v| v == "1");
    let raw_watcher = open_os_watcher(&watch_roots, poll_interval, force_polling);
    let backend = raw_watcher.backend_name();
    let mut os_adapter = OsWatchAdapter::new(
        raw_watcher,
        watch_roots,
        probe_root.clone(),
        poll_interval,
        Duration::from_millis(200),
        Arc::clone(&cancel),
    );
    let classifier = WatchClassifier::new(&config);

    // Emit initial cycle (cycle 0).
    let mut cycle = 0usize;
    let init_elapsed = init_start.elapsed();
    let init_changed = vec!["initial scan".to_string()];
    if let Err(err) = emit_cycle_output(
        cycle,
        &init_changed,
        &engine.last_result().report,
        init_elapsed,
        &config,
        cancel.as_ref(),
    ) {
        return match err {
            OutputWriteError::Cancelled => {
                eprintln!("cancelled: watch interrupted by signal");
                ExitCode::from(130)
            }
            OutputWriteError::Io(io_err) => {
                eprintln!("error: failed to write watch output: {io_err}");
                ExitCode::from(2)
            }
        };
    }

    eprintln!(
        "watching {} path(s) (backend: {backend}, debounce: {} ms)",
        config.paths.len(),
        config.debounce_ms
    );

    loop {
        if cancel.load(Ordering::Relaxed) {
            eprintln!("cancelled: watch interrupted by signal");
            return ExitCode::from(130);
        }
        if watch_deadline.is_some_and(|dl| Instant::now() >= dl) {
            return ExitCode::SUCCESS;
        }

        let initial_events = os_adapter.wait_raw(Duration::from_millis(200));
        if cancel.load(Ordering::Relaxed) {
            eprintln!("cancelled: watch interrupted by signal");
            return ExitCode::from(130);
        }
        if initial_events.is_empty() {
            continue;
        }

        let mut batch = PendingBatch::new();
        batch.absorb(initial_events, &classifier, &fs_source);

        // Coalesce burst filesystem events over the configured debounce window.
        let debounce_deadline = Instant::now() + debounce;
        while Instant::now() < debounce_deadline {
            if cancel.load(Ordering::Relaxed) {
                eprintln!("cancelled: watch interrupted by signal");
                return ExitCode::from(130);
            }
            let remaining = debounce_deadline.saturating_duration_since(Instant::now());
            let more = os_adapter.wait_raw(remaining.min(Duration::from_millis(50)));
            if !more.is_empty() {
                batch.absorb(more, &classifier, &fs_source);
            }
        }
        let flushed = os_adapter.flush_raw();
        if !flushed.is_empty() {
            batch.absorb(flushed, &classifier, &fs_source);
        }

        if batch.is_empty() {
            continue;
        }

        let cycle_start = Instant::now();
        let mut latest_result: Option<RevisionResult> = None;

        // 1. Validate metadata edits without exiting on corrupt metadata.
        let mut metadata_valid = true;
        if !batch.metadata_paths.is_empty() {
            metadata_valid = validate_metadata_files(
                &batch.metadata_paths,
                &probe_root,
                &config,
                &parsed_c_defines,
            );
        }

        // 2. Apply ignore / overflow / source events.
        let mut events_to_apply = batch.source_events;
        if batch.overflow
            || batch.ignore_dirty
            || (!batch.metadata_paths.is_empty() && metadata_valid)
        {
            events_to_apply.push(WatchEvent::Overflow);
        }
        if !events_to_apply.is_empty() {
            latest_result = Some(engine.apply_events(&events_to_apply, &fs_source));
        }

        // 3. Apply rule reloads without exiting on invalid mid-watch rule edits.
        if batch.rules_dirty {
            match read_rule_files(&config.rules) {
                Ok(loaded) => {
                    let sources: Vec<RuleSource<'_>> = loaded
                        .iter()
                        .map(|(file, content)| RuleSource { file, content })
                        .collect();
                    match engine.apply_rule_update(&sources, &fs_source) {
                        Ok(res) => {
                            latest_result = Some(res);
                        }
                        Err(EngineUpdateError::InvalidRules(errors)) => {
                            for err in &errors {
                                eprintln!("{err}");
                            }
                        }
                        Err(EngineUpdateError::InvalidMetadata(msg)) => {
                            eprintln!("error: {msg}");
                        }
                    }
                }
                Err(errs) => {
                    for err in errs {
                        eprintln!("{err}");
                    }
                }
            }
        }

        if let Some(res) = latest_result {
            cycle += 1;
            let changed: Vec<String> = batch.changed_labels.into_iter().collect();
            if let Err(err) = emit_cycle_output(
                cycle,
                &changed,
                &res.report,
                cycle_start.elapsed(),
                &config,
                cancel.as_ref(),
            ) {
                return match err {
                    OutputWriteError::Cancelled => {
                        eprintln!("cancelled: watch interrupted by signal");
                        ExitCode::from(130)
                    }
                    OutputWriteError::Io(io_err) => {
                        eprintln!("error: failed to write watch output: {io_err}");
                        ExitCode::from(2)
                    }
                };
            }
        }
    }
}
