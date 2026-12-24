//! Handwritten 5-stage incremental workspace engine (ADR 0005).
//!
//! Coordinates parsing/lowering, structural matching, program indexing, interprocedural
//! taint solving, and report rendering across incremental source, rule, and metadata
//! revisions while preserving exact equivalence with cold `octoscanner scan`.
//!
//! Uses zero `salsa` and zero OS-watcher dependencies (ADR 0004, ADR 0005); OS filesystem
//! watching plugs in behind [`FileWatchAdapter`] (Ticket 08 / `#9`).

use crate::follow::{follow_project, match_again, rules_to_run_again};
use crate::headers::{
    CFile, CFileFacts, c_family_languages, c_file_facts, is_c_family, is_shared_header,
};
use crate::scan::{
    GoMetadataLoad, TWO_PASS_CFG_THRESHOLD, bind_tu_taint_specs, build_glob_set,
    classify_excluded_dir, compute_header_rel_path, discover_go_metadata,
    filter_spec_covered_incomplete, hydrate_trace_snippets, is_active_target_language,
    is_default_excluded_file, language_for_path, normalize_slashes, record_incomplete,
    remap_tu_headers, visit_lost_batch,
};
use octo_core::{
    ByteSpan, CallableId, ExitCode, FileCfgs, FileId, FuncId, FunctionCfg, IncompleteCode,
    IncompleteCollector, IncompleteSiteKey, LanguageId, PathExistenceProbe, ProgramModel,
    RawFinding, RawSpecMatch, RawTraceStep, ReportHeader, RuleConfigError, RuleDescriptor, RuleId,
    RuleMode, ScanReport, build_scan_report, classify_exit_code,
};
use octo_lang::{
    CBuildMetadata, CFileIndexSummary, CIndexConfig, CppFileIndexSummary, CppIndexConfig,
    FileIndexSummary, FollowedFile, FsPathProbe, GoFileIndexSummary, GoIndexConfig, GoTargetConfig,
    GoWorkspaceMetadata, ImportFacts, ImportTargets, IndexedFileSummary, LanguageRegistry,
    ParseLimits, ProgramIndex, PythonIndexConfig, PythonIndexState,
    build_program_model_with_state_ext, eval_go_file_build_constraint,
    extract_c_file_index_summary, extract_cpp_known_types, extract_file_index_summary,
    extract_go_file_summary, file_name, load_c_build_metadata, lower_cpp_file_and_extract_summary,
    lower_file_to_cfgs, normalize_rel_path, parse_and_lower_file_in_project,
    parse_and_lower_file_with_limits, parse_define_flag, preprocess_and_lower_c_file,
    preprocess_and_lower_cpp_file,
};
use octo_match::{
    CompiledRuleMeta, CompiledRuleSet, MatchLimits, RuleSource, StructuralMatch, compile_rules,
    match_file_with_control, match_file_with_mode,
};
use octo_taint::{
    BoundTaintSpecs, FileSpanMap, IncrementalRuleCache, IncrementalSolveInput,
    IncrementalSolveStats, InterprocOutput, LibraryModelCatalog, LostTaintPass, TaintLimits,
    bind_taint_specs, callee_first_file_batches, compute_relevant_funcs,
    solve_taint_flows_incremental, solve_taint_rule, solve_taint_rule_with_bound_specs,
};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

// =============================================================================
// File-watch adapter seam (Ticket 08 plugs OS watcher behind this trait)
// =============================================================================

/// Normalized filesystem change event delivered by a [`FileWatchAdapter`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WatchEvent {
    Modified(String),
    Created(String),
    Deleted(String),
    /// Atomic rename executed as a single `(Delete(from), Add(to))` revision.
    Renamed {
        from: String,
        to: String,
    },
    /// Watcher queue overflow; triggers a full reconciliation against the source provider.
    Overflow,
}

/// Narrow seam decoupling [`WorkspaceEngine`] from OS-specific filesystem watchers.
pub trait FileWatchAdapter {
    /// Drains all pending watch events queued since the previous poll.
    fn drain_events(&mut self) -> Vec<WatchEvent>;
}

/// Deterministic in-memory [`FileWatchAdapter`] and source store used by tests and harnesses.
#[derive(Clone, Debug, Default)]
pub struct InMemoryWatchAdapter {
    files: BTreeMap<String, Arc<str>>,
    queue: VecDeque<WatchEvent>,
}

impl InMemoryWatchAdapter {
    /// Creates an empty in-memory watch adapter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an adapter seeded with initial `(rel_path, content)` files without emitting events.
    pub fn from_files(
        initial: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self {
        let mut files = BTreeMap::new();
        for (path, content) in initial {
            files.insert(normalize_rel_path(&path.into()), Arc::from(content.into()));
        }
        Self {
            files,
            queue: VecDeque::new(),
        }
    }

    /// Sets or updates a file and queues `Created` or `Modified`.
    pub fn write(&mut self, path: impl Into<String>, content: impl Into<String>) {
        let norm = normalize_rel_path(&path.into());
        let existed = self
            .files
            .insert(norm.clone(), Arc::from(content.into()))
            .is_some();
        self.queue.push_back(if existed {
            WatchEvent::Modified(norm)
        } else {
            WatchEvent::Created(norm)
        });
    }

    /// Deletes a file and queues `Deleted`.
    pub fn delete(&mut self, path: impl Into<String>) {
        let norm = normalize_rel_path(&path.into());
        self.files.remove(&norm);
        self.queue.push_back(WatchEvent::Deleted(norm));
    }

    /// Atomically renames `from` to `to` and queues `Renamed { from, to }`.
    pub fn rename(&mut self, from: impl Into<String>, to: impl Into<String>) {
        let from_norm = normalize_rel_path(&from.into());
        let to_norm = normalize_rel_path(&to.into());
        if let Some(content) = self.files.remove(&from_norm) {
            self.files.insert(to_norm.clone(), content);
        }
        self.queue.push_back(WatchEvent::Renamed {
            from: from_norm,
            to: to_norm,
        });
    }

    /// Queues an `Overflow` event to force full reconciliation.
    pub fn push_overflow(&mut self) {
        self.queue.push_back(WatchEvent::Overflow);
    }

    /// Reads the current in-memory contents of `rel_path`.
    pub fn read(&self, rel_path: &str) -> Option<Arc<str>> {
        self.files.get(&normalize_rel_path(rel_path)).cloned()
    }

    /// Lists all normalized paths currently present in the store.
    pub fn all_paths(&self) -> Vec<String> {
        self.files.keys().cloned().collect()
    }

    /// Borrows the current map of all files.
    pub fn files(&self) -> &BTreeMap<String, Arc<str>> {
        &self.files
    }
}

impl FileWatchAdapter for InMemoryWatchAdapter {
    fn drain_events(&mut self) -> Vec<WatchEvent> {
        self.queue.drain(..).collect()
    }
}

/// Source-reading callback abstraction allowing both in-memory and filesystem-backed engines.
pub trait WorkspaceSource {
    /// Reads the UTF-8 contents of `rel_path`, bounded by `max_bytes`.
    /// Returns `Ok(None)` if the file exceeds `max_bytes`, `Err(msg)` on read/missing error.
    fn read_file(&self, rel_path: &str, max_bytes: u64) -> Result<Option<Arc<str>>, String>;

    /// Lists all normalized relative paths currently in the workspace (used on `Overflow`).
    ///
    /// Returns `Err` when the listing is incomplete, so that files which could not be listed
    /// are never mistaken for deleted ones.
    fn list_files(&self) -> Result<Vec<String>, String>;

    /// Files and directories the last [`Self::list_files`] left out as default exclusions.
    /// Sources that list everything need not implement this: the engine filters them itself.
    fn skipped_paths(&self) -> Vec<String> {
        Vec::new()
    }

    /// Checks whether a normalized relative path exists for `ProgramIndex` probing.
    fn path_exists(&self, rel_path: &str) -> bool;

    /// Whether a changed file is scanned in its own right. Ignored files reach the engine
    /// only because another file includes them.
    fn is_target(&self, _rel_path: &str) -> bool {
        true
    }

    /// Returns the backing workspace directory on disk when this source is filesystem-backed.
    ///
    /// Pure in-memory sources return `None`, allowing `WorkspaceEngine` to mirror only
    /// C/C++ preprocessing and build metadata files when needed.
    fn root_dir(&self) -> Option<&Path> {
        None
    }

    /// Resolves a normalized relative path to its on-disk location for filesystem-backed sources.
    fn abs_path(&self, rel_path: &str) -> Option<PathBuf> {
        self.root_dir()
            .map(|d| d.join(normalize_rel_path(rel_path)))
    }
}

static SHADOW_DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Private scratch directory used only when an in-memory `WorkspaceSource` needs disk-backed
/// C/C++ `#include` preprocessing or `compile_commands.json` / `compile_flags.txt` loading.
struct ShadowWorkspaceDir {
    root: PathBuf,
    digests: BTreeMap<String, ContentDigest>,
}

fn is_safe_relative_path(rel: &str) -> bool {
    if rel.is_empty() || rel.contains('\0') || Path::new(rel).is_absolute() {
        return false;
    }
    Path::new(rel).components().all(|c| {
        !matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

impl ShadowWorkspaceDir {
    fn new() -> Result<Self, String> {
        let root = loop {
            let seq = SHADOW_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate =
                std::env::temp_dir().join(format!("octo_ws_shadow_{}_{seq}", std::process::id()));
            match fs::create_dir(&candidate) {
                Ok(()) => break candidate,
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(format!("failed to create shadow workspace dir: {err}"));
                }
            }
        };
        let canon = fs::canonicalize(&root).unwrap_or(root);
        Ok(Self {
            root: canon,
            digests: BTreeMap::new(),
        })
    }

    fn sync_from(&mut self, source: &dyn WorkspaceSource, max_file_bytes: u64) {
        let Ok(listed) = source.list_files() else {
            return;
        };
        let current: BTreeSet<String> = listed
            .into_iter()
            .map(|p| normalize_rel_path(&p))
            .filter(|rel| is_safe_relative_path(rel))
            .collect();
        let removed: Vec<String> = self
            .digests
            .keys()
            .filter(|k| !current.contains(*k))
            .cloned()
            .collect();
        for rel in removed {
            self.digests.remove(&rel);
            let _ = fs::remove_file(self.root.join(&rel));
        }
        let read_cap = max_file_bytes.max(16 * 1024 * 1024);
        for rel in current {
            let dest = self.root.join(&rel);
            let content = match source.read_file(&rel, read_cap) {
                Ok(Some(content)) => content,
                _ => {
                    // Unlink stale file on read failure or size-limit skip.
                    if self.digests.remove(&rel).is_some() {
                        let _ = fs::remove_file(&dest);
                    }
                    continue;
                }
            };
            let digest = ContentDigest::of_bytes(content.as_bytes());
            if self.digests.get(&rel) == Some(&digest) {
                continue;
            }
            if let Some(parent) = dest.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if fs::write(&dest, content.as_bytes()).is_ok() {
                self.digests.insert(rel, digest);
            }
        }
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for ShadowWorkspaceDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl WorkspaceSource for InMemoryWatchAdapter {
    fn read_file(&self, rel_path: &str, max_bytes: u64) -> Result<Option<Arc<str>>, String> {
        let norm = normalize_rel_path(rel_path);
        let Some(text) = self.files.get(&norm) else {
            return Err(format!("file not found: {norm}"));
        };
        if text.len() as u64 > max_bytes {
            return Ok(None);
        }
        Ok(Some(Arc::clone(text)))
    }

    fn list_files(&self) -> Result<Vec<String>, String> {
        Ok(self.all_paths())
    }

    fn path_exists(&self, rel_path: &str) -> bool {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return true;
        }
        if self.files.contains_key(&norm) {
            return true;
        }
        let prefix = format!("{norm}/");
        self.files.keys().any(|k| k.starts_with(&prefix))
    }
}

struct SourceProbe<'a> {
    source: &'a dyn WorkspaceSource,
}

impl PathExistenceProbe for SourceProbe<'_> {
    fn exists(&mut self, path: &str) -> bool {
        self.source.path_exists(path)
    }
}

// =============================================================================
// Byte-capped LRU cache for heavy artifacts (ADR 0005)
// =============================================================================

/// Memory budget configuration for [`WorkspaceEngine`]'s heavy-artifact LRU cache.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CacheConfig {
    /// Maximum total estimated bytes retained across heavy artifacts (`NormalizedAst`,
    /// `FileCfgs`, `RawSpecMatch`es, and cached source text). Set to `0` to force immediate
    /// eviction after every revision.
    pub max_bytes: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        // 256 MiB default leaves wide headroom under the 1 GiB peak RSS cap.
        Self {
            max_bytes: 256 * 1024 * 1024,
        }
    }
}

struct LruEntry<V> {
    value: V,
    bytes: usize,
    generation: u64,
}

/// Deterministic byte-capped LRU cache with O(log N) lookup, insert, and eviction.
struct ByteLruCache<K: Ord + Clone + Eq + std::hash::Hash, V> {
    max_bytes: usize,
    cur_bytes: usize,
    next_generation: u64,
    map: FxHashMap<K, LruEntry<V>>,
    order: BTreeMap<u64, K>,
    hits: usize,
    misses: usize,
    evictions: usize,
}

impl<K: Ord + Clone + Eq + std::hash::Hash, V> ByteLruCache<K, V> {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            cur_bytes: 0,
            next_generation: 1,
            map: FxHashMap::default(),
            order: BTreeMap::new(),
            hits: 0,
            misses: 0,
            evictions: 0,
        }
    }

    fn get(&mut self, key: &K) -> Option<&V> {
        if !self.map.contains_key(key) {
            self.misses += 1;
            return None;
        }
        self.hits += 1;
        let generation = self.next_generation;
        self.next_generation += 1;
        let entry = self.map.get_mut(key).expect("key present");
        let old_gen = entry.generation;
        entry.generation = generation;
        self.order.remove(&old_gen);
        self.order.insert(generation, key.clone());
        Some(&entry.value)
    }

    fn peek(&self, key: &K) -> Option<&V> {
        self.map.get(key).map(|e| &e.value)
    }

    fn insert(&mut self, key: K, value: V, bytes: usize) {
        if let Some(prev) = self.map.remove(&key) {
            self.order.remove(&prev.generation);
            self.cur_bytes = self.cur_bytes.saturating_sub(prev.bytes);
        }
        if self.max_bytes == 0 || bytes > self.max_bytes {
            self.evictions += 1;
            return;
        }
        while self.cur_bytes.saturating_add(bytes) > self.max_bytes {
            if !self.evict_oldest() {
                break;
            }
        }
        let generation = self.next_generation;
        self.next_generation += 1;
        self.cur_bytes = self.cur_bytes.saturating_add(bytes);
        self.order.insert(generation, key.clone());
        self.map.insert(
            key,
            LruEntry {
                value,
                bytes,
                generation,
            },
        );
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        let entry = self.map.remove(key)?;
        self.order.remove(&entry.generation);
        self.cur_bytes = self.cur_bytes.saturating_sub(entry.bytes);
        Some(entry.value)
    }

    fn evict_oldest(&mut self) -> bool {
        let Some((oldest_gen, oldest_key)) = self.order.pop_first() else {
            return false;
        };
        if let Some(removed) = self.map.remove(&oldest_key) {
            self.cur_bytes = self.cur_bytes.saturating_sub(removed.bytes);
            self.evictions += 1;
            let _ = oldest_gen;
            return true;
        }
        false
    }

    fn drain_stats(&mut self) -> (usize, usize, usize) {
        let out = (self.hits, self.misses, self.evictions);
        self.hits = 0;
        self.misses = 0;
        self.evictions = 0;
        out
    }

    fn current_bytes(&self) -> usize {
        self.cur_bytes
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    /// Mutates cached values in place, adjusts tracked byte estimates, and enforces `max_bytes`.
    fn mutate_values(&mut self, mut f: impl FnMut(&mut V) -> Option<usize>) {
        for entry in self.map.values_mut() {
            if let Some(new_bytes) = f(&mut entry.value) {
                self.cur_bytes = self
                    .cur_bytes
                    .saturating_sub(entry.bytes)
                    .saturating_add(new_bytes);
                entry.bytes = new_bytes;
            }
        }
        while self.cur_bytes > self.max_bytes {
            if !self.evict_oldest() {
                break;
            }
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
enum ArtifactKey {
    Text(FileId),
    Cfgs(FileId),
    RawSpecs(FileId),
    BoundSpecs(FileId),
}

type BoundSpecsMap = BTreeMap<(CallableId, RuleId), BoundTaintSpecs>;
impl ParsedFileUpdate {
    /// Adds what analyzing the same header in its second language found. CFGs and bound specs
    /// are keyed by file, so neither view's are kept: the solver rebuilds them per language.
    fn add_view(&mut self, other: ParsedFileUpdate) {
        self.parse_incomplete.extend(other.parse_incomplete);
        self.match_incomplete.extend(other.match_incomplete);
        self.header_incomplete.extend(other.header_incomplete);
        self.header_abs_paths.extend(other.header_abs_paths);
        self.included_headers.extend(other.included_headers);
        self.missing_includes.extend(other.missing_includes);
        let mut spare = u32::MAX;
        for (id, rel) in other.local_header_rels {
            // Only the paths matter here; keep both when the two views reuse an id.
            if self.local_header_rels.get(&id).is_some_and(|r| *r != rel) {
                self.local_header_rels.insert(FileId(spare), rel);
                spare -= 1;
            } else {
                self.local_header_rels.insert(id, rel);
            }
        }
        for (rule, hits) in other.structural_matches {
            self.structural_matches
                .entry(rule)
                .or_default()
                .extend(hits);
        }
        self.c_summary = self.c_summary.take().or(other.c_summary);
        self.cpp_summary = self.cpp_summary.take().or(other.cpp_summary);
        self.c_rule_ids.extend(other.c_rule_ids);
        self.cfgs = None;
        self.bound_specs = None;
    }
}

#[derive(Clone)]
struct FileToProcess {
    fid: FileId,
    rel_path: String,
    language: LanguageId,
    text: Arc<str>,
    digest: ContentDigest,
    /// Where a C or C++ file is on disk, for its `#include`s.
    tu_abs: Option<PathBuf>,
}

/// What a file's names mean in the project where that matters to a rule, as far as its results
/// already show it.
#[derive(Default)]
struct FollowedNames {
    targets: ImportTargets,
    /// The rules that were run with `targets`; the others cannot tell the difference.
    rules: BTreeSet<String>,
}

enum CachedArtifact {
    Text(Arc<str>),
    Cfgs(Arc<FileCfgs>),
    RawSpecs(Arc<BTreeMap<String, Vec<RawSpecMatch>>>),
    BoundSpecs(Arc<BoundSpecsMap>),
}

fn estimate_bound_specs_bytes(specs: &BTreeMap<(CallableId, RuleId), BoundTaintSpecs>) -> usize {
    let mut bytes = 64;
    for b in specs.values() {
        bytes += 64 + (b.sources.len() + b.sinks.len() + b.sanitizers.len()) * 32;
    }
    bytes
}

fn estimate_cfgs_bytes(cfgs: &FileCfgs) -> usize {
    cfgs.estimated_heap_bytes()
}

/// The rule specs matched in one file, by rule name.
type RuleSpecs = BTreeMap<String, Vec<RawSpecMatch>>;

/// What `rules` find in a file with the names it has in the project.
struct MatchedAgain {
    fid: FileId,
    rules: Vec<RuleId>,
    findings: Vec<StructuralMatch>,
    specs: RuleSpecs,
    endpoints: PyRuleEndpointsMap,
    /// To solve the file again, if it was solved before.
    cfgs: Option<FileCfgs>,
    incomplete: Vec<IncompleteSiteKey>,
}

type LoadedPyFile = (FileId, Option<Arc<FileCfgs>>, Option<Arc<RuleSpecs>>);

type SolvedRule = (
    String,
    RuleId,
    IncrementalRuleCache,
    InterprocOutput,
    IncrementalSolveStats,
);

type PyRuleEndpointsMap = BTreeMap<String, Vec<(CallableId, bool, bool)>>;

fn collect_py_rule_endpoints(
    file_cfgs: &FileCfgs,
    raw_specs_map: &BTreeMap<String, Vec<RawSpecMatch>>,
) -> PyRuleEndpointsMap {
    let mut out = BTreeMap::new();
    for (rule_name, specs) in raw_specs_map {
        let Some(first) = specs.first() else {
            continue;
        };
        let rule_id = first.rule_id;
        let mut entries = Vec::new();
        for cfg in &file_cfgs.cfgs {
            let bound = bind_taint_specs(cfg, specs, rule_id);
            let has_src = bound.has_source();
            let has_sink = bound.has_sink();
            if has_src || has_sink {
                entries.push((cfg.callable, has_src, has_sink));
            }
        }
        if !entries.is_empty() {
            out.insert(rule_name.clone(), entries);
        }
    }
    out
}

fn estimate_raw_specs_bytes(specs: &BTreeMap<String, Vec<RawSpecMatch>>) -> usize {
    let mut bytes = 64;
    for (k, v) in specs {
        bytes += 48 + k.len() + v.len() * std::mem::size_of::<RawSpecMatch>();
    }
    bytes
}

// =============================================================================
// Configuration, stats, and revision result types
// =============================================================================

/// Configuration controlling discovery, limits, Python roots, and caching in [`WorkspaceEngine`].
#[derive(Clone, Debug)]
pub struct EngineConfig {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub include_tests: bool,
    pub strict_complete: bool,
    /// Run the lost-taint pass, as `strict_complete` also does.
    pub report_lost_taint: bool,
    pub jobs: usize,
    pub max_file_bytes: u64,
    pub max_syntax_depth: u32,
    pub max_syntax_nodes: u32,
    pub max_match_states: u64,
    pub max_cfg_iters: u32,
    pub max_scc_rounds: u32,
    pub max_shape_depth: u32,
    pub max_polymorphic_targets: u32,
    pub max_trace_hops: u32,
    pub file_timeout: Option<std::time::Duration>,
    pub python_roots: Vec<String>,
    pub goos: Option<String>,
    pub goarch: Option<String>,
    pub compile_commands: Option<PathBuf>,
    pub include_dirs: Vec<PathBuf>,
    pub defines: Vec<String>,
    pub cache: CacheConfig,
    /// Set by the host to abandon the revision in progress (default none).
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            include: Vec::new(),
            exclude: Vec::new(),
            include_tests: false,
            strict_complete: false,
            report_lost_taint: false,
            jobs: std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get),
            max_file_bytes: 2_097_152,
            max_syntax_depth: 256,
            max_syntax_nodes: 250_000,
            max_match_states: 200_000,
            max_cfg_iters: 100,
            max_scc_rounds: 16,
            max_shape_depth: 8,
            max_polymorphic_targets: 32,
            max_trace_hops: 32,
            file_timeout: Some(std::time::Duration::from_secs(30)),
            python_roots: Vec::new(),
            goos: None,
            goarch: None,
            compile_commands: None,
            include_dirs: Vec::new(),
            defines: Vec::new(),
            cache: CacheConfig::default(),
            cancel: None,
        }
    }
}

/// Lightweight per-revision observability metrics (ADR 0005).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct EngineStats {
    pub files_reparsed: usize,
    pub files_rematched: usize,
    pub rules_rematched: usize,
    pub index_rebuilds: usize,
    pub early_cutoff_1_hits: usize,
    pub early_cutoff_2_hits: usize,
    pub scc_solves: usize,
    pub functions_solved: usize,
    pub spans_rematerialized: usize,
    pub shadowed_missing_path_invalidations: usize,
    pub cache_hits: usize,
    pub cache_misses: usize,
    pub cache_evictions: usize,
    pub cache_bytes: usize,
    pub cache_entries: usize,
    pub presentation_only_updates: usize,
    pub rules_recompiled: usize,
    pub invalid_rule_rejections: usize,
    pub invalid_metadata_rejections: usize,
}

/// Result of an initial cold load or incremental revision applied to [`WorkspaceEngine`].
#[derive(Clone, Debug)]
pub struct RevisionResult {
    pub report: ScanReport,
    pub exit_code: ExitCode,
    pub stats: EngineStats,
    /// Set when the revision was abandoned. `report` is then the last completed one and does
    /// not reflect the events that were applied.
    pub aborted: Option<RevisionAbort>,
}

/// Why a revision was abandoned without replacing the last completed report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RevisionAbort {
    /// The workspace could not be listed completely. The next revision reconciles again.
    Discovery(String),
    /// [`EngineConfig::cancel`] was set. The next revision redoes all derived state.
    Cancelled,
}

/// Structured error returned when a mid-watch rule or metadata edit fails validation.
/// Resident state inside [`WorkspaceEngine`] remains untouched and valid.
#[derive(Clone, Debug)]
pub enum EngineUpdateError {
    InvalidRules(Vec<RuleConfigError>),
    InvalidMetadata(String),
    /// The workspace could not be listed completely.
    Discovery(String),
    /// [`EngineConfig::cancel`] was set before the initial revision completed.
    Cancelled,
}

// =============================================================================
// Per-file resident metadata
// =============================================================================

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct ContentDigest {
    len: usize,
    h1: u64,
    h2: u64,
}

impl ContentDigest {
    fn of_bytes(bytes: &[u8]) -> Self {
        let mut h1: u64 = 0xcbf29ce484222325;
        for &b in bytes {
            h1 ^= b as u64;
            h1 = h1.wrapping_mul(0x100000001b3);
        }
        let mut h2: u64 = 0x84222325cbf29ce4;
        for &b in bytes.iter().rev() {
            h2 ^= b as u64;
            h2 = h2.wrapping_mul(0x100000001b3);
        }
        Self {
            len: bytes.len(),
            h1,
            h2,
        }
    }
}

fn is_c_header_rel(rel: &str) -> bool {
    matches!(
        Path::new(rel).extension().and_then(|s| s.to_str()),
        Some("h" | "hh" | "hpp" | "hxx" | "ipp" | "inl" | "tpp")
    )
}

fn is_go_metadata_rel(rel: &str) -> bool {
    matches!(
        Path::new(rel).file_name().and_then(|s| s.to_str()),
        Some("go.mod" | "go.work")
    )
}

fn is_c_metadata_rel(rel: &str, explicit_cc: Option<&Path>) -> bool {
    if let Some(exp) = explicit_cc {
        let exp_norm = normalize_rel_path(&normalize_slashes(exp));
        if exp_norm == rel
            || exp_norm
                .strip_suffix(rel)
                .is_some_and(|prefix| prefix.ends_with('/'))
        {
            return true;
        }
    }
    matches!(
        Path::new(rel).file_name().and_then(|s| s.to_str()),
        Some("compile_commands.json" | "compile_flags.txt")
    )
}

fn build_go_target(config: &EngineConfig) -> GoTargetConfig {
    let mut target = GoTargetConfig::host_default();
    if let Some(os) = &config.goos {
        target.goos = os.clone();
    }
    if let Some(arch) = &config.goarch {
        target.goarch = arch.clone();
    }
    target.include_tests = config.include_tests;
    target
}

fn discover_go_metadata_from_source(
    source: &dyn WorkspaceSource,
    include_tests: bool,
) -> GoMetadataLoad {
    if let Some(root) = source.root_dir() {
        return discover_go_metadata(root, include_tests);
    }
    let mut load = GoMetadataLoad::default();
    let listed = match source.list_files() {
        Ok(listed) => listed,
        Err(err) => {
            load.errors.push((PathBuf::from("go.mod"), err));
            return load;
        }
    };
    let mut found: Vec<String> = listed
        .into_iter()
        .map(|p| normalize_rel_path(&p))
        .filter(|rel| {
            let p = Path::new(rel);
            if let Some(parent) = p.parent() {
                for anc in parent.ancestors() {
                    if !anc.as_os_str().is_empty()
                        && classify_excluded_dir(anc, include_tests).is_some()
                    {
                        return false;
                    }
                }
            }
            is_go_metadata_rel(rel)
        })
        .collect();
    found.sort();
    let add = |load: &mut GoMetadataLoad, rel: &str, rel_dir: &str| {
        let content = match source.read_file(rel, 16 * 1024 * 1024) {
            Ok(Some(content)) => Ok(content),
            Ok(None) => Err("file is too large".to_string()),
            Err(err) => Err(err),
        };
        load.add(
            PathBuf::from(rel),
            rel_dir,
            content.as_deref().map_err(String::clone),
        );
    };
    for rel in found {
        let rel_dir = Path::new(&rel)
            .parent()
            .map(|p| normalize_rel_path(&normalize_slashes(p)))
            .unwrap_or_default();
        add(&mut load, &rel, &rel_dir);
    }
    // Load member module `go.mod` files referenced by `go.work` `use` directives (matches `scan.rs`).
    for use_dir in load.unloaded_members() {
        let mod_rel = if use_dir.is_empty() {
            "go.mod".to_string()
        } else {
            format!("{use_dir}/go.mod")
        };
        if load.errors.iter().any(|(p, _)| p == Path::new(&mod_rel)) {
            continue;
        }
        add(&mut load, &mod_rel, &use_dir);
    }
    load.errors.sort();
    load
}

struct HeaderIncompleteRecord {
    rel_path: String,
    span: ByteSpan,
    code: IncompleteCode,
    rule: Option<RuleId>,
}

struct FileRecord {
    rel_path: String,
    language: LanguageId,
    /// The language the file is analyzed in: for `.h` headers, that of its includers
    /// (matches `scan.rs`).
    effective_language: LanguageId,
    /// The other language of a header analyzed in both C and C++.
    secondary_language: Option<LanguageId>,
    /// A C-family file no loaded rule applies to, kept only for what it `#include`s.
    inactive: bool,
    /// What header classification needs to know about a C-family file.
    c_facts: Option<CFileFacts>,
    digest: Option<ContentDigest>,
    /// Whether this Go file is active under the configured `GOOS`/`GOARCH` build constraints.
    go_active: bool,
    /// Parse + match incomplete sites (independent of `ProgramIndex` and taint solving).
    parse_incomplete: Vec<IncompleteSiteKey>,
    match_incomplete: Vec<IncompleteSiteKey>,
    /// Header-origin incomplete diagnostics emitted while preprocessing/matching a C/C++ TU.
    header_incomplete: Vec<HeaderIncompleteRecord>,
    /// Header `(rel_path, abs_path)` pairs discovered while preprocessing a C/C++ TU.
    header_abs_paths: Vec<(String, PathBuf)>,
    /// Normalized relative paths of all `#include`d headers for header-edit invalidation.
    included_headers: BTreeSet<String>,
    /// File names of `#include`s that did not resolve, so that creating one is noticed.
    missing_includes: BTreeSet<String>,
    /// Mapping from TU-local preprocessor header `FileId` to normalized relative path.
    local_header_rels: FxHashMap<FileId, String>,
    /// Per-rule structural matches keyed by stable rule name.
    structural_matches: BTreeMap<String, Vec<StructuralMatch>>,
    /// Compact matched taint-spec spans per rule name so spec-covered precision-gap filtering
    /// stays identical to cold `octoscanner scan` even when `RawSpecs` are evicted from cache.
    spec_match_spans: BTreeMap<String, Vec<ByteSpan>>,
    /// What the file imports and passes on.
    imports: Option<ImportFacts>,
    followed: FollowedNames,
    /// An import leads to more names than are followed.
    too_many_names: bool,
    /// Lightweight per-file Python index summary (kept resident for incremental `ProgramIndex`).
    py_summary: Option<FileIndexSummary>,
    /// Lightweight per-file Go index summary.
    go_summary: Option<GoFileIndexSummary>,
    /// Lightweight per-file C index summary.
    c_summary: Option<CFileIndexSummary>,
    /// Lightweight per-file C++ index summary.
    cpp_summary: Option<CppFileIndexSummary>,
    /// Active taint rule IDs referenced by C/C++ bound specs for this TU.
    c_rule_ids: BTreeSet<RuleId>,
    /// Compact per-rule Python `(callable, has_source, has_sink)` endpoints captured at parse time
    /// so cold Stage 4 initialization can demand-load only call-graph-relevant `FileCfgs`.
    py_rule_endpoints: Option<PyRuleEndpointsMap>,
    /// Per-file span table for Early Cutoff #2 span materialization (ADR 0005).
    span_map: Option<FileSpanMap>,
}

impl FileRecord {
    fn analyzed_in(&self, language: LanguageId) -> bool {
        !self.inactive
            && (self.effective_language == language || self.secondary_language == Some(language))
    }
}

struct ParsedFileUpdate {
    fid: FileId,
    effective_language: LanguageId,
    digest: ContentDigest,
    go_active: bool,
    text: Arc<str>,
    parse_incomplete: Vec<IncompleteSiteKey>,
    match_incomplete: Vec<IncompleteSiteKey>,
    header_incomplete: Vec<HeaderIncompleteRecord>,
    header_abs_paths: Vec<(String, PathBuf)>,
    included_headers: BTreeSet<String>,
    missing_includes: BTreeSet<String>,
    local_header_rels: FxHashMap<FileId, String>,
    structural_matches: BTreeMap<String, Vec<StructuralMatch>>,
    raw_specs: Option<Arc<BTreeMap<String, Vec<RawSpecMatch>>>>,
    bound_specs: Option<Arc<BTreeMap<(CallableId, RuleId), BoundTaintSpecs>>>,
    c_rule_ids: BTreeSet<RuleId>,
    imports: Option<ImportFacts>,
    py_summary: Option<FileIndexSummary>,
    py_rule_endpoints: Option<PyRuleEndpointsMap>,
    go_summary: Option<GoFileIndexSummary>,
    c_summary: Option<CFileIndexSummary>,
    cpp_summary: Option<CppFileIndexSummary>,
    span_map: Option<FileSpanMap>,
    cfgs: Option<Arc<FileCfgs>>,
}

fn remap_incomplete_sites(
    sites: &mut Vec<IncompleteSiteKey>,
    old_to_new: &FxHashMap<RuleId, RuleId>,
) {
    sites.retain_mut(|inc| match inc.rule {
        None => true,
        Some(old_id) => match old_to_new.get(&old_id) {
            Some(&new_id) => {
                inc.rule = Some(new_id);
                true
            }
            None => false,
        },
    });
}

fn collect_interproc_raw_findings(
    outputs: Vec<InterprocOutput>,
    rule_meta_by_id: &FxHashMap<RuleId, &CompiledRuleMeta>,
    file_paths: &FxHashMap<FileId, String>,
) -> (Vec<RawFinding>, Vec<IncompleteSiteKey>) {
    let mut findings = Vec::new();
    let mut incomplete = Vec::new();
    for tout in outputs {
        incomplete.extend(tout.incomplete);
        for tf in tout.findings {
            let Some(meta) = rule_meta_by_id.get(&tf.rule_id) else {
                continue;
            };
            let rel_path = file_paths.get(&tf.sink_file).cloned().unwrap_or_default();
            let trace = tf
                .trace
                .into_iter()
                .map(|step| {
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
            findings.push(RawFinding {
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
    (findings, incomplete)
}

// =============================================================================
// WorkspaceEngine (5-stage handwritten incremental coordinator)
// =============================================================================

/// Resident in-memory 5-stage incremental scanner coordinator (ADR 0005).
pub struct WorkspaceEngine {
    config: EngineConfig,
    parsed_c_defines: Vec<(String, Option<String>)>,
    include_set: Option<globset::GlobSet>,
    exclude_set: Option<globset::GlobSet>,
    host: LanguageRegistry,
    compiled: CompiledRuleSet,
    rule_meta_by_name: BTreeMap<String, CompiledRuleMeta>,
    library_models_py: LibraryModelCatalog,
    library_models_c: LibraryModelCatalog,
    library_models_go: LibraryModelCatalog,
    next_file_id: u32,
    path_to_id: BTreeMap<String, FileId>,
    files: BTreeMap<FileId, FileRecord>,
    skipped_paths: BTreeSet<String>,
    artifacts: ByteLruCache<ArtifactKey, CachedArtifact>,
    shadow_dir: Option<ShadowWorkspaceDir>,
    program_model: ProgramModel,
    python_index_state: Option<PythonIndexState>,
    /// Files whose coming or going may change where imports lead.
    asked_for_imports: BTreeSet<String>,
    go_metadata: GoWorkspaceMetadata,
    go_metadata_errors: Vec<(PathBuf, String)>,
    go_metadata_dirty: bool,
    go_program_model: ProgramModel,
    go_dirty: bool,
    cached_go_findings: Vec<RawFinding>,
    cached_go_incomplete: Vec<IncompleteSiteKey>,
    c_build_metadata: Option<CBuildMetadata>,
    c_metadata_dirty: bool,
    c_program_model: ProgramModel,
    c_dirty: bool,
    cached_c_findings: Vec<RawFinding>,
    cached_c_incomplete: Vec<HeaderIncompleteRecord>,
    cpp_program_model: ProgramModel,
    cpp_dirty: bool,
    cached_cpp_findings: Vec<RawFinding>,
    cached_cpp_incomplete: Vec<HeaderIncompleteRecord>,
    /// The languages other than Python whose last solve skipped a lost-taint pass it was not
    /// asked for. Python reads it off `taint_caches`.
    lost_taint_skipped: BTreeSet<LanguageId>,
    taint_caches: BTreeMap<String, IncrementalRuleCache>,
    cached_taint_findings: BTreeMap<String, Vec<RawFinding>>,
    cached_taint_incomplete: BTreeMap<String, Vec<IncompleteSiteKey>>,
    last_result: Option<RevisionResult>,
    /// A full reconciliation against the source is still owed after a failed listing.
    reconcile_pending: bool,
    /// A file that had to be re-read during the current revision could not be.
    reread_failed: bool,
    /// A cancelled revision left derived state partly updated.
    stale: bool,
    /// Bounded Rayon thread pool owned by this engine when `config.jobs > 1`
    /// (`None` when `config.jobs <= 1` so `--jobs 1` never initializes Rayon's global pool).
    pool: Option<rayon::ThreadPool>,
}

impl WorkspaceEngine {
    /// Initializes a [`WorkspaceEngine`] from in-memory rule sources and a [`WorkspaceSource`].
    pub fn initialize(
        config: EngineConfig,
        rule_sources: &[RuleSource<'_>],
        source: &dyn WorkspaceSource,
    ) -> Result<Self, EngineUpdateError> {
        let host = LanguageRegistry::new();
        let compiled =
            compile_rules(rule_sources, &host).map_err(EngineUpdateError::InvalidRules)?;
        let include_set = build_glob_set(&config.include, "--include")
            .map_err(EngineUpdateError::InvalidMetadata)?;
        let exclude_set = build_glob_set(&config.exclude, "--exclude")
            .map_err(EngineUpdateError::InvalidMetadata)?;
        let mut parsed_c_defines = Vec::with_capacity(config.defines.len());
        for raw in &config.defines {
            parsed_c_defines
                .push(parse_define_flag(raw).map_err(EngineUpdateError::InvalidMetadata)?);
        }

        let rule_meta_by_name: BTreeMap<String, CompiledRuleMeta> = compiled
            .rules()
            .iter()
            .map(|r| (r.rule_id.clone(), r.clone()))
            .collect();
        let cache_cap = config.cache.max_bytes;
        let pool = (config.jobs > 1)
            .then(|| {
                rayon::ThreadPoolBuilder::new()
                    .num_threads(config.jobs)
                    .build()
                    .ok()
            })
            .flatten();

        let mut engine = Self {
            config,
            parsed_c_defines,
            include_set,
            exclude_set,
            host,
            compiled,
            rule_meta_by_name,
            library_models_py: LibraryModelCatalog::default_python(),
            library_models_c: LibraryModelCatalog::default_c(),
            library_models_go: LibraryModelCatalog::default_go(),
            next_file_id: 0,
            path_to_id: BTreeMap::new(),
            files: BTreeMap::new(),
            skipped_paths: BTreeSet::new(),
            artifacts: ByteLruCache::new(cache_cap),
            shadow_dir: None,
            program_model: ProgramModel::default(),
            python_index_state: None,
            asked_for_imports: BTreeSet::new(),
            go_metadata: GoWorkspaceMetadata::default(),
            go_metadata_errors: Vec::new(),
            go_metadata_dirty: true,
            go_program_model: ProgramModel::default(),
            go_dirty: true,
            cached_go_findings: Vec::new(),
            cached_go_incomplete: Vec::new(),
            c_build_metadata: None,
            c_metadata_dirty: true,
            c_program_model: ProgramModel::default(),
            c_dirty: true,
            cached_c_findings: Vec::new(),
            cached_c_incomplete: Vec::new(),
            cpp_program_model: ProgramModel::default(),
            cpp_dirty: true,
            cached_cpp_findings: Vec::new(),
            cached_cpp_incomplete: Vec::new(),
            lost_taint_skipped: BTreeSet::new(),
            taint_caches: BTreeMap::new(),
            cached_taint_findings: BTreeMap::new(),
            cached_taint_incomplete: BTreeMap::new(),
            last_result: None,
            reconcile_pending: false,
            reread_failed: false,
            stale: false,
            pool,
        };

        let mut stats = EngineStats::default();
        let all_paths = source.list_files().map_err(EngineUpdateError::Discovery)?;
        engine.skipped_paths = source.skipped_paths().into_iter().collect();
        let mut dirty_files = BTreeSet::new();
        for raw_path in all_paths {
            let rel = normalize_rel_path(&raw_path);
            if engine.should_skip_or_ignore(&rel) {
                continue;
            }
            let Some(lang) = language_for_path(Path::new(&rel)) else {
                continue;
            };
            if !engine.tracks_language(lang) {
                continue;
            }
            let fid = engine.intern_file_id(&rel);
            dirty_files.insert(fid);
        }
        engine.refresh_header_languages(&dirty_files, source);

        let need_shadow = source.root_dir().is_none()
            && (engine.config.compile_commands.is_some()
                || engine.compiled.rules().iter().any(|r| {
                    r.mode == RuleMode::Taint
                        && (r.languages.contains(&LanguageId::C)
                            || r.languages.contains(&LanguageId::Cpp))
                }));
        if need_shadow {
            engine.shadow_dir =
                Some(ShadowWorkspaceDir::new().map_err(EngineUpdateError::InvalidMetadata)?);
        }

        let res = engine
            .run_revision(dirty_files, None, true, source, &mut stats)
            .ok_or(EngineUpdateError::Cancelled)?;
        engine.last_result = Some(res);
        Ok(engine)
    }

    /// Returns the most recent [`RevisionResult`].
    pub fn last_result(&self) -> &RevisionResult {
        self.last_result
            .as_ref()
            .expect("WorkspaceEngine initialized")
    }

    /// Whether an earlier listing failed, so the next revision must reconcile with the source.
    pub fn reconcile_pending(&self) -> bool {
        self.reconcile_pending
    }

    /// Whether some translation unit includes `rel_path`, or has an include of that file name:
    /// one that has not resolved, or one that a new file could now resolve ahead of the header
    /// it found. Such a file matters whatever its extension or ignore status.
    pub fn is_dependency(&self, rel_path: &str) -> bool {
        let name = Path::new(rel_path).file_name().and_then(|s| s.to_str());
        self.files.values().any(|rec| {
            rec.included_headers.contains(rel_path)
                || name.is_some_and(|n| {
                    rec.missing_includes.contains(n)
                        || rec
                            .included_headers
                            .iter()
                            .any(|header| Path::new(header).file_name() == Some(n.as_ref()))
                })
        })
    }

    /// The last completed report, marked as abandoned for `reason`.
    fn abandoned(&self, reason: RevisionAbort) -> RevisionResult {
        let mut result = self.last_result().clone();
        result.stats = EngineStats::default();
        result.aborted = Some(reason);
        result
    }

    /// Returns the current resident [`ProgramModel`].
    pub fn program_model(&self) -> &ProgramModel {
        &self.program_model
    }

    /// Returns the current active [`CompiledRuleSet`].
    pub fn compiled_rules(&self) -> &CompiledRuleSet {
        &self.compiled
    }

    /// Drains events from `adapter` and applies them as a single atomic revision.
    pub fn poll_and_apply<A: FileWatchAdapter + WorkspaceSource>(
        &mut self,
        adapter: &mut A,
    ) -> RevisionResult {
        let events = adapter.drain_events();
        self.apply_events(&events, adapter)
    }

    /// Applies a batch of [`WatchEvent`]s atomically as a single revision.
    ///
    /// - `Renamed { from, to }` executes atomically as `(Delete(from), Add(to))`.
    /// - Newly created files shadowing `program_model.probed_missing_paths` automatically
    ///   force a `ProgramIndex` rebuild and invalidate dependent importers.
    /// - `Overflow` reconciles the full file list against `source`.
    pub fn apply_events(
        &mut self,
        events: &[WatchEvent],
        source: &dyn WorkspaceSource,
    ) -> RevisionResult {
        let mut stats = EngineStats::default();
        if events.is_empty() {
            let mut unchanged = self.last_result().clone();
            unchanged.stats = stats;
            return unchanged;
        }

        let mut dirty_files: BTreeSet<FileId> = BTreeSet::new();
        let mut structure_changed = false;
        let mut overflow = self.reconcile_pending;

        // Track net created/deleted/modified normalized paths across this revision.
        let mut added_paths: BTreeSet<String> = BTreeSet::new();
        let mut deleted_paths: BTreeSet<String> = BTreeSet::new();
        let mut modified_paths: BTreeSet<String> = BTreeSet::new();

        for event in events {
            match event {
                WatchEvent::Overflow => {
                    overflow = true;
                }
                WatchEvent::Created(p) => {
                    let rel = normalize_rel_path(p);
                    deleted_paths.remove(&rel);
                    added_paths.insert(rel);
                }
                WatchEvent::Modified(p) => {
                    let rel = normalize_rel_path(p);
                    if !added_paths.contains(&rel) && !deleted_paths.contains(&rel) {
                        modified_paths.insert(rel);
                    }
                }
                WatchEvent::Deleted(p) => {
                    let rel = normalize_rel_path(p);
                    added_paths.remove(&rel);
                    modified_paths.remove(&rel);
                    deleted_paths.insert(rel);
                }
                WatchEvent::Renamed { from, to } => {
                    // Atomic (Delete(from), Add(to)) within the same revision.
                    let from_rel = normalize_rel_path(from);
                    let to_rel = normalize_rel_path(to);
                    added_paths.remove(&from_rel);
                    modified_paths.remove(&from_rel);
                    deleted_paths.insert(from_rel);
                    deleted_paths.remove(&to_rel);
                    added_paths.insert(to_rel);
                }
            }
        }

        if overflow {
            let listed = match source.list_files() {
                Ok(listed) => listed,
                Err(err) => {
                    self.reconcile_pending = true;
                    return self.abandoned(RevisionAbort::Discovery(err));
                }
            };
            self.reconcile_pending = false;
            self.skipped_paths = source.skipped_paths().into_iter().collect();
            let current_paths: BTreeSet<String> =
                listed.into_iter().map(|p| normalize_rel_path(&p)).collect();
            let existing: BTreeSet<String> = self.path_to_id.keys().cloned().collect();
            // The listing is the truth. A path the same batch wrote and then moved away (its
            // directory was renamed) is gone, not unreadable.
            added_paths.retain(|p| current_paths.contains(p));
            modified_paths.retain(|p| current_paths.contains(p));
            for old in existing.difference(&current_paths) {
                deleted_paths.insert(old.clone());
            }
            for cur in &current_paths {
                if !existing.contains(cur) {
                    added_paths.insert(cur.clone());
                } else {
                    modified_paths.insert(cur.clone());
                }
            }
            structure_changed = true;
        }

        // Files that say where imports lead, such as `pyproject.toml`.
        let mut moved = added_paths.iter().chain(&deleted_paths);
        structure_changed |= moved.any(|path| self.asked_for_imports.contains(path));

        // Check negative-existence path tracking (`probed_missing_paths`) for created/renamed files.
        let mut go_meta_changed = overflow;
        let mut c_meta_changed = overflow;
        let mut header_structural_change = overflow;
        let mut modified_any: BTreeSet<String> = BTreeSet::new();

        for path in &added_paths {
            if self.program_model.probed_missing_paths.contains(path) {
                stats.shadowed_missing_path_invalidations += 1;
                structure_changed = true;
            }
            if self.go_program_model.probed_missing_paths.contains(path) {
                stats.shadowed_missing_path_invalidations += 1;
                self.go_dirty = true;
            }
            if self.c_program_model.probed_missing_paths.contains(path)
                || self.cpp_program_model.probed_missing_paths.contains(path)
                || self
                    .c_build_metadata
                    .as_ref()
                    .is_some_and(|m| m.probed_missing_paths.contains(path))
            {
                stats.shadowed_missing_path_invalidations += 1;
                c_meta_changed = true;
            }
            if is_go_metadata_rel(path) {
                go_meta_changed = true;
            }
            if is_c_metadata_rel(path, self.config.compile_commands.as_deref()) {
                c_meta_changed = true;
            }
            if is_c_header_rel(path) || self.is_dependency(path) {
                header_structural_change = true;
            }
        }
        for path in &modified_paths {
            if is_go_metadata_rel(path) {
                go_meta_changed = true;
            }
            if is_c_metadata_rel(path, self.config.compile_commands.as_deref()) {
                c_meta_changed = true;
            }
            modified_any.insert(path.clone());
        }
        for path in &deleted_paths {
            if is_go_metadata_rel(path) {
                go_meta_changed = true;
            }
            if is_c_metadata_rel(path, self.config.compile_commands.as_deref()) {
                c_meta_changed = true;
            }
            if is_c_header_rel(path) || self.is_dependency(path) {
                header_structural_change = true;
            }
        }

        // Apply deletions first (atomic with additions below).
        for rel in &deleted_paths {
            self.skipped_paths.remove(rel);
            if let Some(fid) = self.path_to_id.remove(rel) {
                if let Some(removed) = self.files.remove(&fid) {
                    // A header analyzed in both C and C++ is stale in both.
                    let both = removed.secondary_language.is_some();
                    self.c_dirty |= both;
                    self.cpp_dirty |= both;
                    match removed.effective_language {
                        LanguageId::Go => self.go_dirty = true,
                        LanguageId::C => self.c_dirty = true,
                        LanguageId::Cpp => self.cpp_dirty = true,
                        LanguageId::Python => {}
                    }
                }
                self.artifacts.remove(&ArtifactKey::Text(fid));
                self.artifacts.remove(&ArtifactKey::Cfgs(fid));
                self.artifacts.remove(&ArtifactKey::RawSpecs(fid));
                self.artifacts.remove(&ArtifactKey::BoundSpecs(fid));
                structure_changed = true;
            }
        }

        // Apply additions.
        for rel in &added_paths {
            if self.should_skip_or_ignore(rel) || !source.is_target(rel) {
                continue;
            }
            let Some(lang) = language_for_path(Path::new(rel)) else {
                // Non-code file (e.g. pyproject.toml / setup.py) may still shadow probed_missing_paths.
                continue;
            };
            if !self.tracks_language(lang) {
                continue;
            }
            let fid = self.intern_file_id(rel);
            dirty_files.insert(fid);
            match lang {
                LanguageId::Go => self.go_dirty = true,
                LanguageId::C => self.c_dirty = true,
                LanguageId::Cpp => self.cpp_dirty = true,
                LanguageId::Python => {}
            }
            structure_changed = true;
        }

        // Apply modifications (may include files that were previously skipped or newly active).
        for rel in &modified_paths {
            if self.should_skip_or_ignore(rel)
                || (!self.path_to_id.contains_key(rel) && !source.is_target(rel))
            {
                continue;
            }
            let Some(lang) = language_for_path(Path::new(rel)) else {
                continue;
            };
            if !self.tracks_language(lang) {
                continue;
            }
            let fid = self.intern_file_id(rel);
            dirty_files.insert(fid);
        }

        // Invalidate Go / C / C++ files affected by metadata, header-language mode, or `#include` edits.
        if go_meta_changed {
            self.go_metadata_dirty = true;
            self.go_dirty = true;
            for (&fid, rec) in &mut self.files {
                if rec.effective_language == LanguageId::Go {
                    rec.digest = None;
                    dirty_files.insert(fid);
                }
            }
        }
        if c_meta_changed {
            self.c_metadata_dirty = true;
            self.c_dirty = true;
            self.cpp_dirty = true;
            for (&fid, rec) in &mut self.files {
                if matches!(rec.effective_language, LanguageId::C | LanguageId::Cpp) {
                    rec.digest = None;
                    dirty_files.insert(fid);
                }
            }
        }
        if header_structural_change {
            self.c_dirty = true;
            self.cpp_dirty = true;
            for (&fid, rec) in &mut self.files {
                if matches!(rec.effective_language, LanguageId::C | LanguageId::Cpp) {
                    rec.digest = None;
                    dirty_files.insert(fid);
                }
            }
        } else if !modified_any.is_empty() {
            for (&fid, rec) in &mut self.files {
                if !matches!(rec.effective_language, LanguageId::C | LanguageId::Cpp) {
                    continue;
                }
                let has_missing_or_budget_inc = rec.parse_incomplete.iter().any(|inc| {
                    matches!(
                        inc.code,
                        IncompleteCode::MissingHeader | IncompleteCode::PreprocBudgetExceeded
                    )
                }) || rec.header_incomplete.iter().any(|inc| {
                    matches!(
                        inc.code,
                        IncompleteCode::MissingHeader | IncompleteCode::PreprocBudgetExceeded
                    )
                });
                let depends_on_modified = rec
                    .included_headers
                    .iter()
                    .any(|h| modified_any.contains(h))
                    || modified_any.contains(&rec.rel_path)
                    || (has_missing_or_budget_inc
                        && modified_any.iter().any(|p| is_c_header_rel(p)));
                if depends_on_modified {
                    rec.digest = None;
                    dirty_files.insert(fid);
                    self.c_dirty |= rec.analyzed_in(LanguageId::C);
                    self.cpp_dirty |= rec.analyzed_in(LanguageId::Cpp);
                }
            }
        }

        let reclassified = self.refresh_header_languages(&dirty_files, source);
        dirty_files.extend(reclassified);

        let outcome = self.run_revision(dirty_files, None, structure_changed, source, &mut stats);
        self.complete(outcome)
    }

    /// Atomically validates and applies a rule-set update.
    ///
    /// - Presentation-only edits (`message`, `severity`, `metadata`) update metadata without
    ///   re-parsing or re-matching any files.
    /// - Pattern/exactness edits recompile and re-match/re-solve **only** the changed rule(s).
    /// - Invalid rule edits return `Err(EngineUpdateError::InvalidRules(_))` without mutating
    ///   resident state; the next valid save recovers cleanly.
    pub fn apply_rule_update(
        &mut self,
        rule_sources: &[RuleSource<'_>],
        source: &dyn WorkspaceSource,
    ) -> Result<RevisionResult, EngineUpdateError> {
        let new_compiled = match compile_rules(rule_sources, &self.host) {
            Ok(c) => c,
            Err(errors) => {
                if let Some(last) = self.last_result.as_mut() {
                    last.stats.invalid_rule_rejections += 1;
                }
                return Err(EngineUpdateError::InvalidRules(errors));
            }
        };

        let mut stats = EngineStats::default();
        let diff = self.compiled.diff_against(&new_compiled);

        let old_active: BTreeSet<LanguageId> =
            self.compiled.active_languages().iter().copied().collect();
        let new_active: BTreeSet<LanguageId> =
            new_compiled.active_languages().iter().copied().collect();
        let newly_activated_langs: BTreeSet<LanguageId> =
            new_active.difference(&old_active).copied().collect();
        // List before installing anything, so a failed listing leaves the old rules in place.
        let listed_for_new_langs = if newly_activated_langs.is_empty() {
            Vec::new()
        } else {
            source.list_files().map_err(EngineUpdateError::Discovery)?
        };
        let had_taint_rules = self
            .compiled
            .rules()
            .iter()
            .any(|r| r.mode == RuleMode::Taint);
        let old_id_to_name: FxHashMap<RuleId, String> = self
            .compiled
            .rules()
            .iter()
            .map(|r| (r.id, r.rule_id.clone()))
            .collect();

        // Install the new compiled rule set atomically now that validation succeeded.
        self.compiled = new_compiled;
        self.rule_meta_by_name = self
            .compiled
            .rules()
            .iter()
            .map(|r| (r.rule_id.clone(), r.clone()))
            .collect();

        let now_has_taint_rules = self
            .compiled
            .rules()
            .iter()
            .any(|r| r.mode == RuleMode::Taint);
        let taint_newly_enabled = !had_taint_rules && now_has_taint_rules;

        let old_to_new_id: FxHashMap<RuleId, RuleId> = old_id_to_name
            .iter()
            .filter_map(|(&old_id, name)| {
                self.rule_meta_by_name
                    .get(name)
                    .map(|meta| (old_id, meta.id))
            })
            .collect();

        // Remap RuleIds and refresh presentation metadata across ALL cached structures
        // (including presentation-only reorders where `RuleId`s shift without logic edits).
        self.remap_and_refresh_cached_rules(&old_to_new_id, &diff.removed);

        if diff.is_presentation_only() {
            stats.presentation_only_updates = diff.presentation_only.len();
            self.reread_failed = false;
            let mut outcome = Some(self.materialize_report(source, stats));
            if self.reread_failed {
                let all_files = self.invalidate_all();
                outcome = self.run_revision(all_files, None, true, source, &mut stats);
            }
            return Ok(self.complete(outcome));
        }

        stats.rules_recompiled = diff.logic_changed.len() + diff.added.len();

        // Determine which rules need re-matching & re-solving.
        let mut affected_names: BTreeSet<String> = BTreeSet::new();
        affected_names.extend(diff.logic_changed.iter().cloned());
        affected_names.extend(diff.added.iter().cloned());

        let affected_ids: Vec<RuleId> = affected_names
            .iter()
            .filter_map(|name| self.rule_meta_by_name.get(name).map(|m| m.id))
            .collect();

        // If a new language became active, discover and parse those files too.
        let mut dirty_files = BTreeSet::new();
        let mut structure_changed = taint_newly_enabled;
        let deactivated_langs: BTreeSet<LanguageId> =
            old_active.difference(&new_active).copied().collect();
        if !deactivated_langs.is_empty() {
            let to_evict: Vec<(FileId, String)> = self
                .files
                .iter()
                .filter(|(_, r)| {
                    deactivated_langs.contains(&r.language) && !self.tracks_language(r.language)
                })
                .map(|(&fid, r)| (fid, r.rel_path.clone()))
                .collect();
            for (fid, rel) in to_evict {
                self.path_to_id.remove(&rel);
                self.files.remove(&fid);
                self.artifacts.remove(&ArtifactKey::Text(fid));
                self.artifacts.remove(&ArtifactKey::Cfgs(fid));
                self.artifacts.remove(&ArtifactKey::RawSpecs(fid));
                self.artifacts.remove(&ArtifactKey::BoundSpecs(fid));
                structure_changed = true;
            }
        }
        if !newly_activated_langs.is_empty() {
            for raw_path in listed_for_new_langs {
                let rel = normalize_rel_path(&raw_path);
                if self.should_skip_or_ignore(&rel) {
                    continue;
                }
                if let Some(lang) = language_for_path(Path::new(&rel))
                    && self.tracks_language(lang)
                    && !self.path_to_id.contains_key(&rel)
                {
                    let fid = self.intern_file_id(&rel);
                    dirty_files.insert(fid);
                    structure_changed = true;
                }
            }
        }
        let reclassified = self.refresh_header_languages(&dirty_files, source);
        structure_changed |= !reclassified.is_empty();
        dirty_files.extend(reclassified);

        // For Go/C/C++ rule logic changes (or newly enabled taint / removals), mark affected
        // language files dirty so dual-view matching / bound specs / ProgramIndex stay identical
        // to cold `octoscanner scan`.
        let affected_langs_from_rules: BTreeSet<LanguageId> = affected_names
            .iter()
            .filter_map(|n| self.rule_meta_by_name.get(n))
            .flat_map(|m| m.languages.iter().copied())
            .collect();
        if affected_langs_from_rules.contains(&LanguageId::Go)
            || newly_activated_langs.contains(&LanguageId::Go)
            || taint_newly_enabled
        {
            self.go_dirty = true;
            if taint_newly_enabled {
                for (&fid, rec) in &mut self.files {
                    if rec.effective_language == LanguageId::Go {
                        rec.digest = None;
                        dirty_files.insert(fid);
                    }
                }
            }
        }
        if affected_langs_from_rules.contains(&LanguageId::C)
            || newly_activated_langs.contains(&LanguageId::C)
            || taint_newly_enabled
            || !diff.removed.is_empty()
        {
            self.c_dirty = true;
            for (&fid, rec) in &mut self.files {
                if rec.analyzed_in(LanguageId::C) {
                    rec.digest = None;
                    dirty_files.insert(fid);
                }
            }
        }
        if affected_langs_from_rules.contains(&LanguageId::Cpp)
            || newly_activated_langs.contains(&LanguageId::Cpp)
            || taint_newly_enabled
            || !diff.removed.is_empty()
        {
            self.cpp_dirty = true;
            for (&fid, rec) in &mut self.files {
                if rec.analyzed_in(LanguageId::Cpp) {
                    rec.digest = None;
                    dirty_files.insert(fid);
                }
            }
        }
        if !diff.removed.is_empty() {
            self.go_dirty = true;
        }

        // Invalidate taint caches ONLY for the affected rules.
        for name in &affected_names {
            self.taint_caches.remove(name);
            self.cached_taint_findings.remove(name);
            self.cached_taint_incomplete.remove(name);
        }
        // Clear stale cold-init rule endpoints so edited/added rules never use old endpoint sets.
        for rec in self.files.values_mut() {
            rec.py_rule_endpoints = None;
        }

        let outcome = self.run_revision(
            dirty_files,
            Some((&affected_names, &affected_ids)),
            structure_changed,
            source,
            &mut stats,
        );
        Ok(self.complete(outcome))
    }

    /// Remaps shifted `RuleId`s by stable rule name, drops removed rules, and refreshes
    /// presentation metadata across all resident per-file and per-rule caches.
    fn remap_and_refresh_cached_rules(
        &mut self,
        old_to_new_id: &FxHashMap<RuleId, RuleId>,
        removed: &[String],
    ) {
        let removed_set: BTreeSet<&str> = removed.iter().map(String::as_str).collect();

        for rec in self.files.values_mut() {
            for r in removed {
                rec.structural_matches.remove(r);
                rec.spec_match_spans.remove(r);
            }
            rec.py_rule_endpoints = None;
            for (rule_name, hits) in &mut rec.structural_matches {
                if let Some(meta) = self.rule_meta_by_name.get(rule_name) {
                    for m in hits.iter_mut() {
                        m.rule_id = meta.id;
                    }
                }
            }
            remap_incomplete_sites(&mut rec.match_incomplete, old_to_new_id);
            rec.header_incomplete.retain_mut(|inc| match inc.rule {
                None => true,
                Some(old_id) => match old_to_new_id.get(&old_id) {
                    Some(&new_id) => {
                        inc.rule = Some(new_id);
                        true
                    }
                    None => false,
                },
            });
            rec.c_rule_ids = rec
                .c_rule_ids
                .iter()
                .filter_map(|old_id| old_to_new_id.get(old_id).copied())
                .collect();
        }

        let meta_by_name = &self.rule_meta_by_name;
        self.artifacts.mutate_values(|val| match val {
            CachedArtifact::RawSpecs(specs_arc) => {
                let map = Arc::make_mut(specs_arc);
                if !removed_set.is_empty() {
                    map.retain(|name, _| !removed_set.contains(name.as_str()));
                }
                for (rule_name, specs) in map.iter_mut() {
                    if let Some(meta) = meta_by_name.get(rule_name) {
                        for spec in specs.iter_mut() {
                            spec.rule_id = meta.id;
                        }
                    }
                }
                Some(estimate_raw_specs_bytes(map))
            }
            CachedArtifact::BoundSpecs(bound_arc) => {
                let map = Arc::make_mut(bound_arc);
                let mut rebuilt = BTreeMap::new();
                for ((cid, old_rid), val) in std::mem::take(map) {
                    if let Some(&new_rid) = old_to_new_id.get(&old_rid) {
                        rebuilt.insert((cid, new_rid), val);
                    }
                }
                *map = rebuilt;
                Some(estimate_bound_specs_bytes(map))
            }
            _ => None,
        });

        let refresh_findings = |findings: &mut Vec<RawFinding>| {
            findings.retain_mut(|rf| {
                let Some(meta) = meta_by_name.get(&rf.rule_name) else {
                    return false;
                };
                rf.rule_id = meta.id;
                rf.severity = meta.severity;
                rf.message = meta.message.clone();
                true
            });
        };
        let remap_header_incs = |incs: &mut Vec<HeaderIncompleteRecord>| {
            incs.retain_mut(|inc| match inc.rule {
                None => true,
                Some(old_id) => match old_to_new_id.get(&old_id) {
                    Some(&new_id) => {
                        inc.rule = Some(new_id);
                        true
                    }
                    None => false,
                },
            });
        };
        refresh_findings(&mut self.cached_go_findings);
        remap_incomplete_sites(&mut self.cached_go_incomplete, old_to_new_id);
        refresh_findings(&mut self.cached_c_findings);
        remap_header_incs(&mut self.cached_c_incomplete);
        refresh_findings(&mut self.cached_cpp_findings);
        remap_header_incs(&mut self.cached_cpp_incomplete);

        for r in removed {
            self.taint_caches.remove(r);
            self.cached_taint_findings.remove(r);
            self.cached_taint_incomplete.remove(r);
        }
        for (rule_name, findings) in &mut self.cached_taint_findings {
            if let Some(meta) = self.rule_meta_by_name.get(rule_name) {
                for rf in findings.iter_mut() {
                    rf.rule_id = meta.id;
                    rf.severity = meta.severity;
                    rf.message = meta.message.clone();
                }
            }
        }
        for incs in self.cached_taint_incomplete.values_mut() {
            remap_incomplete_sites(incs, old_to_new_id);
        }
    }

    /// Atomically updates language/indexing metadata (e.g. Python import roots) and re-indexes.
    ///
    /// Rejects invalid metadata (e.g. empty/nul root path or invalid glob) without corrupting
    /// resident state.
    pub fn apply_metadata_update(
        &mut self,
        python_roots: Vec<String>,
        source: &dyn WorkspaceSource,
    ) -> Result<RevisionResult, EngineUpdateError> {
        for root in &python_roots {
            if root.contains('\0') || root.split('/').any(|s| s == "..") {
                if let Some(last) = self.last_result.as_mut() {
                    last.stats.invalid_metadata_rejections += 1;
                }
                return Err(EngineUpdateError::InvalidMetadata(format!(
                    "invalid --python-root value `{root}`"
                )));
            }
        }
        let normalized: Vec<String> = python_roots
            .into_iter()
            .map(|r| normalize_rel_path(&r))
            .collect();
        if normalized == self.config.python_roots {
            let mut unchanged = self.last_result().clone();
            unchanged.stats = EngineStats::default();
            return Ok(unchanged);
        }
        self.config.python_roots = normalized;
        let mut stats = EngineStats::default();
        let outcome = self.run_revision(BTreeSet::new(), None, true, source, &mut stats);
        Ok(self.complete(outcome))
    }

    /// Forces re-analysis of all files belonging to `langs` (e.g., after a valid language
    /// metadata edit to `go.mod`, `go.work`, `compile_commands.json`, or `compile_flags.txt`)
    /// so files are not skipped by unchanged source content digests.
    pub fn invalidate_metadata(
        &mut self,
        langs: &[LanguageId],
        source: &dyn WorkspaceSource,
    ) -> RevisionResult {
        if langs.contains(&LanguageId::Go) {
            self.go_metadata_dirty = true;
            self.go_dirty = true;
        }
        if langs.contains(&LanguageId::C) || langs.contains(&LanguageId::Cpp) {
            self.c_metadata_dirty = true;
            self.c_dirty = true;
            self.cpp_dirty = true;
        }
        let mut dirty_files = BTreeSet::new();
        for (&fid, rec) in &mut self.files {
            if langs.contains(&rec.effective_language)
                || langs.contains(&rec.language)
                || rec.secondary_language.is_some_and(|l| langs.contains(&l))
            {
                rec.digest = None;
                dirty_files.insert(fid);
            }
        }
        let mut stats = EngineStats::default();
        let outcome = self.run_revision(dirty_files, None, true, source, &mut stats);
        self.complete(outcome)
    }

    /// Whether files of `language` are kept: an active rule language, or any C-family file
    /// while C or C++ rules are loaded (a header's language depends on its includers).
    fn tracks_language(&self, language: LanguageId) -> bool {
        let active = self.compiled.active_languages();
        is_active_target_language(language, active)
            || (is_c_family(language) && active.iter().copied().any(is_c_family))
    }

    /// Recomputes the languages of every C-family file, matching cold `scan.rs`. `changed`
    /// files are re-read. Returns the files whose languages changed.
    fn refresh_header_languages(
        &mut self,
        changed: &BTreeSet<FileId>,
        source: &dyn WorkspaceSource,
    ) -> BTreeSet<FileId> {
        let has_headers = self.files.values().any(|r| is_shared_header(&r.rel_path));
        for (fid, rec) in &mut self.files {
            if !is_c_family(rec.language) {
                continue;
            }
            if !has_headers {
                rec.c_facts = None;
            } else if rec.c_facts.is_none() || changed.contains(fid) {
                let text = source.read_file(&rec.rel_path, self.config.max_file_bytes);
                rec.c_facts = Some(match text {
                    Ok(Some(text)) => c_file_facts(&text),
                    _ => CFileFacts::default(),
                });
            }
        }

        let members: Vec<FileId> = self
            .files
            .iter()
            .filter(|(_, r)| is_c_family(r.language))
            .map(|(&fid, _)| fid)
            .collect();
        let files: Vec<CFile<'_>> = members
            .iter()
            .map(|fid| {
                let rec = &self.files[fid];
                CFile {
                    rel_path: &rec.rel_path,
                    language: rec.language,
                    facts: rec.c_facts.as_ref(),
                }
            })
            .collect();
        let languages = c_family_languages(&files, self.compiled.active_languages());

        let mut reclassified = BTreeSet::new();
        for (fid, views) in members.into_iter().zip(languages) {
            let Some(rec) = self.files.get_mut(&fid) else {
                continue;
            };
            let primary = views.first().copied().unwrap_or(rec.language);
            let secondary = views.get(1).copied();
            let inactive = views.is_empty();
            if (primary, secondary, inactive)
                == (rec.effective_language, rec.secondary_language, rec.inactive)
            {
                continue;
            }
            rec.effective_language = primary;
            rec.secondary_language = secondary;
            rec.inactive = inactive;
            self.clear_file(fid);
            self.c_dirty = true;
            self.cpp_dirty = true;
            reclassified.insert(fid);
        }
        reclassified
    }

    // -------------------------------------------------------------------------
    // Core 5-stage incremental pipeline
    // -------------------------------------------------------------------------

    fn reset_unreadable_file(&mut self, fid: FileId, code: IncompleteCode) {
        self.clear_file(fid);
        if let Some(rec) = self.files.get_mut(&fid) {
            rec.parse_incomplete =
                vec![IncompleteSiteKey::new(fid, ByteSpan::new(0, 0), code, None)];
        }
    }

    /// Drops everything derived from a file's contents.
    fn clear_file(&mut self, fid: FileId) {
        if let Some(rec_mut) = self.files.get_mut(&fid) {
            rec_mut.digest = None;
            rec_mut.parse_incomplete.clear();
            rec_mut.match_incomplete.clear();
            rec_mut.header_incomplete.clear();
            rec_mut.header_abs_paths.clear();
            rec_mut.included_headers.clear();
            rec_mut.missing_includes.clear();
            rec_mut.local_header_rels.clear();
            rec_mut.structural_matches.clear();
            rec_mut.spec_match_spans.clear();
            rec_mut.imports = None;
            rec_mut.followed = FollowedNames::default();
            rec_mut.py_summary = None;
            rec_mut.go_summary = None;
            rec_mut.c_summary = None;
            rec_mut.cpp_summary = None;
            rec_mut.c_rule_ids.clear();
            rec_mut.span_map = None;
        }
        self.artifacts.remove(&ArtifactKey::Text(fid));
        self.artifacts.remove(&ArtifactKey::Cfgs(fid));
        self.artifacts.remove(&ArtifactKey::RawSpecs(fid));
        self.artifacts.remove(&ArtifactKey::BoundSpecs(fid));
    }

    /// Drops every derived artifact and returns all files, so the next pass re-reads them.
    fn invalidate_all(&mut self) -> BTreeSet<FileId> {
        for rec in self.files.values_mut() {
            rec.digest = None;
            rec.py_rule_endpoints = None;
        }
        self.artifacts = ByteLruCache::new(self.config.cache.max_bytes);
        self.taint_caches.clear();
        self.cached_taint_findings.clear();
        self.cached_taint_incomplete.clear();
        self.program_model = ProgramModel::default();
        self.python_index_state = None;
        self.go_metadata_dirty = true;
        self.c_metadata_dirty = true;
        self.go_dirty = true;
        self.c_dirty = true;
        self.cpp_dirty = true;
        self.files.keys().copied().collect()
    }

    fn cancelled(&self) -> bool {
        self.config
            .cancel
            .as_deref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    }

    /// Installs a completed revision, or returns the last one marked as cancelled.
    fn complete(&mut self, outcome: Option<RevisionResult>) -> RevisionResult {
        match outcome {
            Some(result) => {
                self.last_result = Some(result.clone());
                result
            }
            None => self.abandoned(RevisionAbort::Cancelled),
        }
    }

    /// Runs one revision, returning `None` if it was cancelled. If a file the revision relied
    /// on can no longer be read, what was derived from it is stale: everything is redone, and
    /// the file is recorded as unread.
    fn run_revision(
        &mut self,
        mut candidate_dirty_files: BTreeSet<FileId>,
        mut rule_subset: Option<(&BTreeSet<String>, &[RuleId])>,
        mut force_index_rebuild: bool,
        source: &dyn WorkspaceSource,
        stats: &mut EngineStats,
    ) -> Option<RevisionResult> {
        if self.stale {
            candidate_dirty_files = self.invalidate_all();
            rule_subset = None;
            force_index_rebuild = true;
        }
        self.reread_failed = false;
        let mut result = self.run_revision_once(
            candidate_dirty_files,
            rule_subset,
            force_index_rebuild,
            source,
            stats,
        );
        if self.reread_failed && !self.cancelled() {
            let all_files = self.invalidate_all();
            result = self.run_revision_once(all_files, None, true, source, stats);
        }
        self.stale = self.cancelled();
        (!self.stale).then_some(result)
    }

    fn run_revision_once(
        &mut self,
        candidate_dirty_files: BTreeSet<FileId>,
        rule_subset: Option<(&BTreeSet<String>, &[RuleId])>,
        force_index_rebuild: bool,
        source: &dyn WorkspaceSource,
        stats: &mut EngineStats,
    ) -> RevisionResult {
        let file_timeout = self.config.file_timeout;
        let cancel_flag = self.config.cancel.clone();
        let cancel = cancel_flag.as_deref();
        let is_cancelled = || cancel.is_some_and(|c| c.load(Ordering::Relaxed));
        let parse_limits = ParseLimits {
            max_syntax_depth: self.config.max_syntax_depth,
            max_syntax_nodes: self.config.max_syntax_nodes,
            deadline: file_timeout.and_then(|d| std::time::Instant::now().checked_add(d)),
            cancel,
        };
        let match_limits = MatchLimits {
            max_states: self.config.max_match_states,
        };
        let taint_limits = TaintLimits {
            find_lost_taint: self.config.report_lost_taint || self.config.strict_complete,
            max_cfg_iters: self.config.max_cfg_iters,
            max_scc_rounds: self.config.max_scc_rounds,
            max_shape_depth: self.config.max_shape_depth,
            max_polymorphic_targets: self.config.max_polymorphic_targets,
            max_trace_hops: self.config.max_trace_hops,
            deadline: None,
            cancel,
        };
        let has_taint_rules = self
            .compiled
            .rules()
            .iter()
            .any(|r| r.mode == RuleMode::Taint);
        let has_go_rules = self.compiled.active_languages().contains(&LanguageId::Go);
        let has_c_search_rules = self
            .compiled
            .rules()
            .iter()
            .any(|r| r.mode == RuleMode::Search && r.languages.contains(&LanguageId::C));
        let has_c_taint_rules = self
            .compiled
            .rules()
            .iter()
            .any(|r| r.mode == RuleMode::Taint && r.languages.contains(&LanguageId::C));
        let has_cpp_search_rules = self
            .compiled
            .rules()
            .iter()
            .any(|r| r.mode == RuleMode::Search && r.languages.contains(&LanguageId::Cpp));
        let has_cpp_taint_rules = self
            .compiled
            .rules()
            .iter()
            .any(|r| r.mode == RuleMode::Taint && r.languages.contains(&LanguageId::Cpp));

        let go_target = build_go_target(&self.config);
        if has_go_rules && self.go_metadata_dirty {
            let load = discover_go_metadata_from_source(source, self.config.include_tests);
            self.go_metadata = load.metadata;
            self.go_metadata_errors = load.errors;
            self.go_metadata_dirty = false;
            self.go_dirty = true;
        } else if !has_go_rules {
            self.go_metadata = GoWorkspaceMetadata::default();
            self.go_metadata_errors.clear();
            self.go_metadata_dirty = true;
        }

        let has_c_targets = self.files.values().any(|r| r.analyzed_in(LanguageId::C));
        let has_cpp_targets = self.files.values().any(|r| r.analyzed_in(LanguageId::Cpp));
        let need_c_metadata = self.config.compile_commands.is_some()
            || (has_c_taint_rules && has_c_targets)
            || (has_cpp_taint_rules && has_cpp_targets);

        let need_shadow = source.root_dir().is_none()
            && (self.config.compile_commands.is_some()
                || (has_c_taint_rules && has_c_targets)
                || (has_cpp_taint_rules && has_cpp_targets));
        if need_shadow {
            if self.shadow_dir.is_none() {
                match ShadowWorkspaceDir::new() {
                    Ok(shadow) => self.shadow_dir = Some(shadow),
                    Err(err) => {
                        let mut meta = CBuildMetadata::fallback(PathBuf::from("."));
                        let err_path = self
                            .config
                            .compile_commands
                            .clone()
                            .unwrap_or_else(|| PathBuf::from("compile_commands.json"));
                        meta.metadata_errors.push((err_path, err));
                        self.c_build_metadata = Some(meta);
                        self.c_metadata_dirty = false;
                    }
                }
            }
            if let Some(shadow) = self.shadow_dir.as_mut() {
                shadow.sync_from(source, self.config.max_file_bytes);
            }
        }
        let disk_root: Option<PathBuf> = source
            .root_dir()
            .map(Path::to_path_buf)
            .or_else(|| self.shadow_dir.as_ref().map(|s| s.path().to_path_buf()));

        if need_c_metadata && (self.c_metadata_dirty || self.c_build_metadata.is_none()) {
            if let Some(ref root) = disk_root {
                let mut meta_probe = FsPathProbe::new(root.clone());
                self.c_build_metadata = Some(load_c_build_metadata(
                    root,
                    self.config.compile_commands.as_deref(),
                    &self.config.include_dirs,
                    &self.parsed_c_defines,
                    &mut meta_probe,
                ));
            } else if self.config.compile_commands.is_some() {
                let mut meta = CBuildMetadata::fallback(PathBuf::from("."));
                let cc = self.config.compile_commands.clone().expect("checked");
                meta.metadata_errors.push((
                    cc.clone(),
                    format!(
                        "cannot load `--compile-commands` `{}` without a backing workspace directory",
                        cc.display()
                    ),
                ));
                self.c_build_metadata = Some(meta);
            } else {
                self.c_build_metadata = Some(CBuildMetadata::fallback(PathBuf::from(".")));
            }
            self.c_metadata_dirty = false;
            self.c_dirty = true;
            self.cpp_dirty = true;
        } else if !need_c_metadata {
            self.c_build_metadata = None;
            self.c_metadata_dirty = true;
        }

        let mut actually_dirty_files: BTreeSet<FileId> = BTreeSet::new();
        let mut need_index_rebuild = force_index_rebuild;
        let mut pending_file_patches: Vec<FileId> = Vec::new();
        let mut changed_span_maps: BTreeMap<FileId, (FileSpanMap, FileSpanMap)> = BTreeMap::new();
        let mut fresh_cfgs: FxHashMap<FileId, Arc<FileCfgs>> = FxHashMap::default();
        let mut fresh_raw_specs: FxHashMap<FileId, Arc<BTreeMap<String, Vec<RawSpecMatch>>>> =
            FxHashMap::default();

        // Stage 1-2: Re-parse, re-match, re-lower CFG, extract FileIndexSummary for changed files.
        // Always compare content digest (NEVER rely on empty tree-sitter `changed_ranges`).
        let is_in_memory = source.root_dir().is_none();
        let disk_root_ref = disk_root.as_deref();
        let mut files_to_process: Vec<FileToProcess> = Vec::new();
        for fid in candidate_dirty_files {
            let Some(rec) = self.files.get(&fid) else {
                continue;
            };
            if rec.inactive {
                // Not analyzed on its own, but findings an includer reports in it quote it.
                self.artifacts.remove(&ArtifactKey::Text(fid));
                continue;
            }
            let rel_path = rec.rel_path.clone();
            let language = rec.effective_language;
            let both = rec.secondary_language.is_some();
            let prev_digest = rec.digest;

            match source.read_file(&rel_path, self.config.max_file_bytes) {
                Ok(Some(text)) => {
                    let digest = ContentDigest::of_bytes(text.as_bytes());
                    if prev_digest == Some(digest) {
                        // Content identical; skip re-parse/re-match entirely.
                        continue;
                    }
                    let tu_abs = if matches!(language, LanguageId::C | LanguageId::Cpp) {
                        if is_in_memory {
                            disk_root_ref.map(|d| d.join(&rel_path))
                        } else {
                            source
                                .abs_path(&rel_path)
                                .or_else(|| disk_root_ref.map(|d| d.join(&rel_path)))
                        }
                    } else {
                        None
                    };
                    files_to_process.push(FileToProcess {
                        fid,
                        rel_path,
                        language,
                        text,
                        digest,
                        tu_abs,
                    });
                }
                Ok(None) => {
                    self.reset_unreadable_file(fid, IncompleteCode::FileSizeLimitExceeded);
                    self.c_dirty |= both;
                    self.cpp_dirty |= both;
                    match language {
                        LanguageId::Go => self.go_dirty = true,
                        LanguageId::C => self.c_dirty = true,
                        LanguageId::Cpp => self.cpp_dirty = true,
                        LanguageId::Python => need_index_rebuild = true,
                    }
                    actually_dirty_files.insert(fid);
                }
                Err(_) => {
                    self.reset_unreadable_file(fid, IncompleteCode::SourceReadError);
                    self.c_dirty |= both;
                    self.cpp_dirty |= both;
                    match language {
                        LanguageId::Go => self.go_dirty = true,
                        LanguageId::C => self.c_dirty = true,
                        LanguageId::Cpp => self.cpp_dirty = true,
                        LanguageId::Python => need_index_rebuild = true,
                    }
                    actually_dirty_files.insert(fid);
                }
            }
        }

        let compiled_ref = &self.compiled;
        let rule_name_by_id: FxHashMap<RuleId, String> = compiled_ref
            .rules()
            .iter()
            .map(|r| (r.id, r.rule_id.clone()))
            .collect();
        let max_file_bytes = self.config.max_file_bytes;
        let c_meta_ref = self.c_build_metadata.as_ref();
        let go_target_ref = &go_target;

        // Compute cold-bulk-load flag BEFORE `parse_one` so Python drops `FileCfgs` immediately
        // inside each worker instead of accumulating all 2,791 `Arc<FileCfgs>` in `parsed_results`.
        let is_cold_bulk_load = rule_subset.is_none()
            && self.taint_caches.is_empty()
            && files_to_process.len() >= crate::scan::TWO_PASS_CFG_THRESHOLD;
        let parse_one = |input: FileToProcess| {
            let FileToProcess {
                fid,
                rel_path,
                language,
                text,
                digest,
                tu_abs,
            } = input;
            let file_limits = ParseLimits {
                max_syntax_depth: parse_limits.max_syntax_depth,
                max_syntax_nodes: parse_limits.max_syntax_nodes,
                deadline: file_timeout.and_then(|d| std::time::Instant::now().checked_add(d)),
                cancel,
            };

            if language == LanguageId::Go {
                let build_eval = eval_go_file_build_constraint(&rel_path, &text, go_target_ref);
                let mut parse_incomplete = Vec::new();
                if let Some(code) = build_eval.diagnostic {
                    parse_incomplete.push(IncompleteSiteKey::new(
                        fid,
                        ByteSpan::new(0, 0),
                        code,
                        None,
                    ));
                }
                if !build_eval.active {
                    return ParsedFileUpdate {
                        fid,
                        effective_language: language,
                        digest,
                        go_active: false,
                        text,
                        parse_incomplete,
                        match_incomplete: Vec::new(),
                        header_incomplete: Vec::new(),
                        header_abs_paths: Vec::new(),
                        included_headers: BTreeSet::new(),
                        missing_includes: BTreeSet::new(),
                        local_header_rels: FxHashMap::default(),
                        structural_matches: BTreeMap::new(),
                        raw_specs: None,
                        bound_specs: None,
                        c_rule_ids: BTreeSet::new(),
                        imports: None,
                        py_summary: None,
                        py_rule_endpoints: None,
                        go_summary: None,
                        c_summary: None,
                        cpp_summary: None,
                        span_map: None,
                        cfgs: None,
                    };
                }
                let lowered = parse_and_lower_file_with_limits(
                    fid,
                    language,
                    Arc::clone(&text),
                    &file_limits,
                );
                parse_incomplete.extend(lowered.incomplete);
                let match_out = match_file_with_control(
                    compiled_ref,
                    &lowered.ast,
                    fid,
                    &match_limits,
                    file_limits.deadline,
                    cancel,
                );
                let mut structural_matches: BTreeMap<String, Vec<StructuralMatch>> =
                    BTreeMap::new();
                for m in match_out.findings {
                    if let Some(name) = rule_name_by_id.get(&m.rule_id) {
                        structural_matches.entry(name.clone()).or_default().push(m);
                    }
                }
                let mut raw_specs_map: BTreeMap<String, Vec<RawSpecMatch>> = BTreeMap::new();
                let flat_specs = match_out.raw_taint_specs;
                for &s in &flat_specs {
                    if let Some(name) = rule_name_by_id.get(&s.rule_id) {
                        raw_specs_map.entry(name.clone()).or_default().push(s);
                    }
                }
                let (go_summary, cfgs_arc) = if has_taint_rules && !lowered.timed_out {
                    let mut cfgs = lower_file_to_cfgs(&lowered.ast, fid);
                    let summary =
                        extract_go_file_summary(fid, &rel_path, &lowered.ast, &cfgs, go_target_ref);
                    cfgs.drop_symbols();
                    (Some(summary), Some(Arc::new(cfgs)))
                } else {
                    (None, None)
                };
                drop(lowered.ast);
                return ParsedFileUpdate {
                    fid,
                    effective_language: language,
                    digest,
                    go_active: true,
                    text,
                    parse_incomplete,
                    match_incomplete: match_out.incomplete,
                    header_incomplete: Vec::new(),
                    header_abs_paths: Vec::new(),
                    included_headers: BTreeSet::new(),
                    missing_includes: BTreeSet::new(),
                    local_header_rels: FxHashMap::default(),
                    structural_matches,
                    raw_specs: if has_taint_rules {
                        Some(Arc::new(raw_specs_map))
                    } else {
                        None
                    },
                    bound_specs: None,
                    c_rule_ids: BTreeSet::new(),
                    imports: lowered.imports,
                    py_summary: None,
                    py_rule_endpoints: None,
                    go_summary,
                    c_summary: None,
                    cpp_summary: None,
                    span_map: None,
                    cfgs: cfgs_arc,
                };
            }

            if language == LanguageId::C || language == LanguageId::Cpp {
                let is_cpp = language == LanguageId::Cpp;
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
                let mut parse_incomplete = Vec::new();
                let mut match_incomplete = Vec::new();
                let mut header_incomplete = Vec::new();
                let mut header_abs_paths = Vec::new();
                let mut included_headers = BTreeSet::new();
                let mut missing_includes = BTreeSet::new();
                let mut local_header_rels = FxHashMap::default();
                let mut structural_matches: BTreeMap<String, Vec<StructuralMatch>> =
                    BTreeMap::new();
                let mut cfgs_arc = None;
                let mut bound_specs_arc = None;
                let mut c_rule_ids = BTreeSet::new();
                let mut c_summary = None;
                let mut cpp_summary = None;

                // Dual View 1: ONLY `mode: search` rules run on original unpreprocessed source.
                if has_lang_search {
                    let lowered_orig = parse_and_lower_file_with_limits(
                        fid,
                        language,
                        Arc::clone(&text),
                        &file_limits,
                    );
                    parse_incomplete.extend(lowered_orig.incomplete);
                    if !lowered_orig.timed_out {
                        let orig_match = match_file_with_mode(
                            compiled_ref,
                            &lowered_orig.ast,
                            fid,
                            &match_limits,
                            Some(RuleMode::Search),
                            file_limits.deadline,
                            cancel,
                        );
                        match_incomplete.extend(orig_match.incomplete);
                        for m in orig_match.findings {
                            if let Some(name) = rule_name_by_id.get(&m.rule_id) {
                                structural_matches.entry(name.clone()).or_default().push(m);
                            }
                        }
                    }
                    drop(lowered_orig.ast);
                }

                // Dual View 2: ONLY `mode: taint` rules run on bounded expanded view.
                if has_lang_taint {
                    let tu_preproc_cfg = match (c_meta_ref, tu_abs.as_deref()) {
                        (Some(meta), Some(abs)) => meta.preproc_config_for(abs),
                        (Some(meta), None) => meta.preproc_config_for(Path::new(&rel_path)),
                        _ => octo_lang::PreprocConfig::default(),
                    };
                    let lowered_exp = if is_cpp {
                        preprocess_and_lower_cpp_file(
                            fid,
                            tu_abs.as_deref(),
                            Arc::clone(&text),
                            &tu_preproc_cfg,
                            &file_limits,
                        )
                    } else {
                        preprocess_and_lower_c_file(
                            fid,
                            tu_abs.as_deref(),
                            Arc::clone(&text),
                            &tu_preproc_cfg,
                            &file_limits,
                        )
                    };
                    let tu_parent = tu_abs.as_deref().and_then(Path::parent);
                    missing_includes = lowered_exp
                        .include_facts
                        .unresolved
                        .iter()
                        .map(|include| file_name(&include.path).to_string())
                        .collect();
                    for hdr in lowered_exp.included_headers {
                        let hrel = compute_header_rel_path(&hdr.path, disk_root_ref, tu_parent);
                        included_headers.insert(hrel.clone());
                        header_abs_paths.push((hrel.clone(), hdr.path));
                        local_header_rels.insert(hdr.file_id, hrel);
                    }
                    for site in lowered_exp.incomplete {
                        if site.file != fid
                            && let Some(hrel) = local_header_rels.get(&site.file)
                        {
                            header_incomplete.push(HeaderIncompleteRecord {
                                rel_path: hrel.clone(),
                                span: site.span,
                                code: site.code,
                                rule: site.rule,
                            });
                        } else {
                            parse_incomplete.push(site);
                        }
                    }
                    if !lowered_exp.timed_out {
                        let exp_match = match_file_with_mode(
                            compiled_ref,
                            &lowered_exp.ast,
                            fid,
                            &match_limits,
                            Some(RuleMode::Taint),
                            file_limits.deadline,
                            cancel,
                        );
                        for mut key in exp_match.incomplete {
                            let orig = lowered_exp.ast.resolve_origin(key.span);
                            key.file = orig.file;
                            key.span = orig.range;
                            if key.file != fid
                                && let Some(hrel) = local_header_rels.get(&key.file)
                            {
                                header_incomplete.push(HeaderIncompleteRecord {
                                    rel_path: hrel.clone(),
                                    span: key.span,
                                    code: key.code,
                                    rule: key.rule,
                                });
                            } else {
                                match_incomplete.push(key);
                            }
                        }

                        if is_cpp {
                            let local_types = extract_cpp_known_types(&lowered_exp.ast);
                            let (mut file_cfgs, mut summary) = lower_cpp_file_and_extract_summary(
                                fid,
                                &rel_path,
                                &lowered_exp.ast,
                                &local_types,
                                &lowered_exp.include_facts,
                            );
                            let (bound_specs, rids) = bind_tu_taint_specs(
                                &file_cfgs,
                                &lowered_exp.ast,
                                &exp_match.raw_taint_specs,
                                &exp_match.indirect_sink_hints,
                                &mut summary.matched_indirect_sites,
                            );
                            file_cfgs.drop_symbols();
                            c_rule_ids = rids;
                            cpp_summary = Some(summary);
                            cfgs_arc = Some(Arc::new(file_cfgs));
                            bound_specs_arc = Some(Arc::new(bound_specs));
                        } else {
                            let mut file_cfgs = lower_file_to_cfgs(&lowered_exp.ast, fid);
                            let mut summary = extract_c_file_index_summary(
                                fid,
                                &rel_path,
                                &lowered_exp.ast,
                                &file_cfgs,
                                &lowered_exp.include_facts,
                            );
                            let (bound_specs, rids) = bind_tu_taint_specs(
                                &file_cfgs,
                                &lowered_exp.ast,
                                &exp_match.raw_taint_specs,
                                &exp_match.indirect_sink_hints,
                                &mut summary.matched_indirect_sites,
                            );
                            file_cfgs.drop_symbols();
                            c_rule_ids = rids;
                            c_summary = Some(summary);
                            cfgs_arc = Some(Arc::new(file_cfgs));
                            bound_specs_arc = Some(Arc::new(bound_specs));
                        }
                    }
                    drop(lowered_exp.ast);
                }

                return ParsedFileUpdate {
                    fid,
                    effective_language: language,
                    digest,
                    go_active: true,
                    text,
                    parse_incomplete,
                    match_incomplete,
                    header_incomplete,
                    header_abs_paths,
                    included_headers,
                    missing_includes,
                    local_header_rels,
                    structural_matches,
                    raw_specs: None,
                    bound_specs: bound_specs_arc,
                    c_rule_ids,
                    imports: None,
                    py_summary: None,
                    py_rule_endpoints: None,
                    go_summary: None,
                    c_summary,
                    cpp_summary,
                    span_map: None,
                    cfgs: cfgs_arc,
                };
            }

            // Python fast path (unchanged Early Cutoff #1/#2 incremental design).
            let lowered =
                parse_and_lower_file_with_limits(fid, language, Arc::clone(&text), &file_limits);
            let match_out = match_file_with_control(
                compiled_ref,
                &lowered.ast,
                fid,
                &match_limits,
                file_limits.deadline,
                cancel,
            );

            let mut structural_matches: BTreeMap<String, Vec<StructuralMatch>> = BTreeMap::new();
            for m in match_out.findings {
                if let Some(name) = rule_name_by_id.get(&m.rule_id) {
                    structural_matches.entry(name.clone()).or_default().push(m);
                }
            }
            let mut raw_specs_map: BTreeMap<String, Vec<RawSpecMatch>> = BTreeMap::new();
            for s in match_out.raw_taint_specs {
                if let Some(name) = rule_name_by_id.get(&s.rule_id) {
                    raw_specs_map.entry(name.clone()).or_default().push(s);
                }
            }

            let mut py_summary = None;
            let mut span_map = None;
            let mut cfgs_arc = None;
            let raw_specs = if has_taint_rules {
                Some(Arc::new(raw_specs_map))
            } else {
                None
            };

            let mut py_rule_endpoints = None;
            if has_taint_rules && !lowered.timed_out {
                let mut cfgs = lower_file_to_cfgs(&lowered.ast, fid);
                let summary = extract_file_index_summary(fid, &rel_path, &lowered.ast, &cfgs);
                cfgs.drop_symbols();
                if rule_subset.is_none()
                    && let Some(specs_map) = raw_specs.as_deref()
                {
                    py_rule_endpoints = Some(collect_py_rule_endpoints(&cfgs, specs_map));
                }
                span_map = Some(FileSpanMap::from_file_cfgs(&cfgs));
                py_summary = Some(summary);
                if is_cold_bulk_load && py_rule_endpoints.is_some() {
                    // Drop immediately during cold bulk init; Stage 4 re-lowers strictly relevant files.
                    drop(cfgs);
                } else {
                    cfgs_arc = Some(Arc::new(cfgs));
                }
            }

            // Drop NormalizedAst immediately after matching & lowering (ADR 0005).
            drop(lowered.ast);

            ParsedFileUpdate {
                fid,
                effective_language: language,
                digest,
                go_active: true,
                text,
                parse_incomplete: lowered.incomplete,
                match_incomplete: match_out.incomplete,
                header_incomplete: Vec::new(),
                header_abs_paths: Vec::new(),
                included_headers: BTreeSet::new(),
                missing_includes: BTreeSet::new(),
                local_header_rels: FxHashMap::default(),
                structural_matches,
                raw_specs,
                bound_specs: None,
                c_rule_ids: BTreeSet::new(),
                imports: lowered.imports,
                py_summary,
                py_rule_endpoints,
                go_summary: None,
                c_summary: None,
                cpp_summary: None,
                span_map,
                cfgs: cfgs_arc,
            }
        };

        let second_views: FxHashMap<FileId, LanguageId> = self
            .files
            .iter()
            .filter_map(|(&fid, r)| Some((fid, r.secondary_language?)))
            .collect();
        let parse_views = |input: FileToProcess| {
            if is_cancelled() {
                return None;
            }
            let Some(&second) = second_views.get(&input.fid) else {
                return Some(parse_one(input));
            };
            let mut second_input = input.clone();
            second_input.language = second;
            let mut parsed = parse_one(input);
            parsed.add_view(parse_one(second_input));
            Some(parsed)
        };

        let parsed_results: Vec<ParsedFileUpdate> = if files_to_process.len() > 1
            && let Some(pool) = self.pool.as_ref()
        {
            pool.install(|| {
                files_to_process
                    .into_par_iter()
                    .filter_map(parse_views)
                    .collect()
            })
        } else {
            files_to_process
                .into_iter()
                .filter_map(parse_views)
                .collect()
        };

        let mut fresh_bound_specs: FxHashMap<FileId, Arc<BoundSpecsMap>> = FxHashMap::default();
        for parsed in parsed_results {
            let fid = parsed.fid;
            stats.files_reparsed += 1;
            stats.files_rematched += 1;
            actually_dirty_files.insert(fid);

            let has_py_endpoints = parsed.py_rule_endpoints.is_some();
            if let Some(rec) = self.files.get_mut(&fid) {
                let both = rec.secondary_language.is_some();
                self.c_dirty |= both;
                self.cpp_dirty |= both;
                match parsed.effective_language {
                    LanguageId::Go => self.go_dirty = true,
                    LanguageId::C => self.c_dirty = true,
                    LanguageId::Cpp => self.cpp_dirty = true,
                    LanguageId::Python => {
                        // Early Cutoff #1: compare zero-offset export & callable structure (ADR 0005).
                        if !need_index_rebuild {
                            match (&rec.py_summary, &parsed.py_summary) {
                                (Some(old_sum), Some(new_sum))
                                    if self.python_index_state.is_some()
                                        && old_sum.callable_structure_eq(new_sum) =>
                                {
                                    pending_file_patches.push(fid);
                                }
                                _ => {
                                    need_index_rebuild = true;
                                }
                            }
                        }
                    }
                }

                if let (Some(old_sm), Some(new_sm)) = (rec.span_map.take(), parsed.span_map.clone())
                {
                    changed_span_maps.insert(fid, (old_sm, new_sm));
                }

                rec.digest = Some(parsed.digest);
                rec.go_active = parsed.go_active;
                rec.parse_incomplete = parsed.parse_incomplete;
                rec.match_incomplete = parsed.match_incomplete;
                rec.header_incomplete = parsed.header_incomplete;
                rec.header_abs_paths = parsed.header_abs_paths;
                rec.included_headers = parsed.included_headers;
                rec.missing_includes = parsed.missing_includes;
                rec.local_header_rels = parsed.local_header_rels;
                rec.structural_matches = parsed.structural_matches;
                rec.spec_match_spans = parsed
                    .raw_specs
                    .as_ref()
                    .map(|m| {
                        m.iter()
                            .map(|(k, v)| (k.clone(), v.iter().map(|s| s.match_span).collect()))
                            .collect()
                    })
                    .unwrap_or_default();
                rec.imports = parsed.imports;
                rec.followed = FollowedNames::default();
                rec.py_summary = parsed.py_summary;
                if parsed.py_rule_endpoints.is_some() || rule_subset.is_none() {
                    rec.py_rule_endpoints = parsed.py_rule_endpoints;
                } else {
                    rec.py_rule_endpoints = None;
                }
                rec.go_summary = parsed.go_summary;
                rec.c_summary = parsed.c_summary;
                rec.cpp_summary = parsed.cpp_summary;
                rec.c_rule_ids = parsed.c_rule_ids;
                rec.span_map = parsed.span_map;
            }

            let text_bytes = parsed.text.len();
            self.artifacts.insert(
                ArtifactKey::Text(fid),
                CachedArtifact::Text(parsed.text),
                text_bytes,
            );
            if let Some(cfgs) = parsed.cfgs {
                let cbytes = estimate_cfgs_bytes(&cfgs);
                if !(is_cold_bulk_load && has_py_endpoints) {
                    fresh_cfgs.insert(fid, Arc::clone(&cfgs));
                }
                self.artifacts
                    .insert(ArtifactKey::Cfgs(fid), CachedArtifact::Cfgs(cfgs), cbytes);
            } else {
                self.artifacts.remove(&ArtifactKey::Cfgs(fid));
            }
            if let Some(specs) = parsed.raw_specs {
                let sbytes = estimate_raw_specs_bytes(&specs);
                fresh_raw_specs.insert(fid, Arc::clone(&specs));
                self.artifacts.insert(
                    ArtifactKey::RawSpecs(fid),
                    CachedArtifact::RawSpecs(specs),
                    sbytes,
                );
            } else {
                self.artifacts.remove(&ArtifactKey::RawSpecs(fid));
            }
            if let Some(bspecs) = parsed.bound_specs {
                let bbytes = estimate_bound_specs_bytes(&bspecs);
                fresh_bound_specs.insert(fid, Arc::clone(&bspecs));
                self.artifacts.insert(
                    ArtifactKey::BoundSpecs(fid),
                    CachedArtifact::BoundSpecs(bspecs),
                    bbytes,
                );
            } else {
                self.artifacts.remove(&ArtifactKey::BoundSpecs(fid));
            }
        }

        // If this revision targets a specific rule subset (pattern/exactness edit on one or more
        // rules), re-match ONLY those affected rule(s) across untouched files.
        if let Some((affected_names, affected_ids)) = rule_subset
            && !affected_ids.is_empty()
        {
            let subset = self.compiled.subset_by_ids(affected_ids);
            let affected_langs: BTreeSet<LanguageId> =
                subset.active_languages().iter().copied().collect();
            let subset_has_taint = subset.rules().iter().any(|r| r.mode == RuleMode::Taint);
            let subset_covers_all_taint = self
                .compiled
                .rules()
                .iter()
                .filter(|r| r.mode == RuleMode::Taint)
                .all(|r| affected_names.contains(&r.rule_id));

            let unchanged_fids: Vec<FileId> = self
                .files
                .keys()
                .copied()
                .filter(|fid| !actually_dirty_files.contains(fid))
                .collect();

            for fid in unchanged_fids {
                if is_cancelled() {
                    break;
                }
                let (rel_path, language, go_active, needs_py_summary, needs_go_summary) = {
                    let rec = &self.files[&fid];
                    if !affected_langs.contains(&rec.effective_language) {
                        continue;
                    }
                    // C/C++ files affected by rule updates are already marked dirty in `apply_rule_update`.
                    if matches!(rec.effective_language, LanguageId::C | LanguageId::Cpp) {
                        continue;
                    }
                    if rec.effective_language == LanguageId::Go && !rec.go_active {
                        continue;
                    }
                    (
                        rec.rel_path.clone(),
                        rec.effective_language,
                        rec.go_active,
                        has_taint_rules
                            && rec.effective_language == LanguageId::Python
                            && rec.digest.is_some()
                            && rec.py_summary.is_none(),
                        has_taint_rules
                            && rec.effective_language == LanguageId::Go
                            && rec.go_active
                            && rec.digest.is_some()
                            && rec.go_summary.is_none(),
                    )
                };
                let _ = go_active;

                let text = self.load_text_cached(fid, &rel_path, source, max_file_bytes);
                let Some(text) = text else {
                    continue;
                };
                let own_limits = ParseLimits {
                    max_syntax_depth: self.config.max_syntax_depth,
                    max_syntax_nodes: self.config.max_syntax_nodes,
                    deadline: file_timeout.and_then(|d| std::time::Instant::now().checked_add(d)),
                    cancel,
                };
                let lowered =
                    parse_and_lower_file_with_limits(fid, language, Arc::clone(&text), &own_limits);
                let match_out = match_file_with_control(
                    &subset,
                    &lowered.ast,
                    fid,
                    &match_limits,
                    own_limits.deadline,
                    cancel,
                );

                stats.files_rematched += 1;
                stats.rules_rematched += affected_ids.len();

                let mut new_struct: BTreeMap<String, Vec<StructuralMatch>> = BTreeMap::new();
                for m in match_out.findings {
                    if let Some(name) = rule_name_by_id.get(&m.rule_id) {
                        new_struct.entry(name.clone()).or_default().push(m);
                    }
                }
                let mut new_specs: BTreeMap<String, Vec<RawSpecMatch>> = BTreeMap::new();
                for s in match_out.raw_taint_specs {
                    if let Some(name) = rule_name_by_id.get(&s.rule_id) {
                        new_specs.entry(name.clone()).or_default().push(s);
                    }
                }

                let mut extracted_py = None;
                let mut extracted_go = None;
                if needs_py_summary && !lowered.timed_out {
                    let mut cfgs = lower_file_to_cfgs(&lowered.ast, fid);
                    let summary = extract_file_index_summary(fid, &rel_path, &lowered.ast, &cfgs);
                    cfgs.drop_symbols();
                    let sm = FileSpanMap::from_file_cfgs(&cfgs);
                    extracted_py = Some((summary, sm, Arc::new(cfgs)));
                    need_index_rebuild = true;
                } else if needs_go_summary && !lowered.timed_out {
                    let mut cfgs = lower_file_to_cfgs(&lowered.ast, fid);
                    let summary =
                        extract_go_file_summary(fid, &rel_path, &lowered.ast, &cfgs, &go_target);
                    cfgs.drop_symbols();
                    extracted_go = Some((summary, Arc::new(cfgs)));
                    self.go_dirty = true;
                }
                drop(lowered.ast);

                if let Some((summary, sm, cfgs)) = extracted_py {
                    if let Some(rec) = self.files.get_mut(&fid) {
                        rec.py_summary = Some(summary);
                        rec.span_map = Some(sm);
                    }
                    let cbytes = estimate_cfgs_bytes(&cfgs);
                    fresh_cfgs.insert(fid, Arc::clone(&cfgs));
                    self.artifacts.insert(
                        ArtifactKey::Cfgs(fid),
                        CachedArtifact::Cfgs(cfgs),
                        cbytes,
                    );
                }
                if let Some((summary, cfgs)) = extracted_go {
                    if let Some(rec) = self.files.get_mut(&fid) {
                        rec.go_summary = Some(summary);
                    }
                    let cbytes = estimate_cfgs_bytes(&cfgs);
                    fresh_cfgs.insert(fid, Arc::clone(&cfgs));
                    self.artifacts.insert(
                        ArtifactKey::Cfgs(fid),
                        CachedArtifact::Cfgs(cfgs),
                        cbytes,
                    );
                }

                let new_spec_spans: BTreeMap<String, Vec<ByteSpan>> = new_specs
                    .iter()
                    .map(|(k, v)| (k.clone(), v.iter().map(|s| s.match_span).collect()))
                    .collect();

                // Update cached RawSpecs in place if present (or populate directly when the
                // subset covers all active taint rules, e.g. newly enabled taint).
                if has_taint_rules {
                    if let Some(CachedArtifact::RawSpecs(prev_arc)) =
                        self.artifacts.remove(&ArtifactKey::RawSpecs(fid))
                    {
                        let mut merged = (*prev_arc).clone();
                        for name in affected_names {
                            merged.remove(name);
                        }
                        for (name, hits) in new_specs {
                            merged.insert(name, hits);
                        }
                        let merged_arc = Arc::new(merged);
                        let sbytes = estimate_raw_specs_bytes(&merged_arc);
                        fresh_raw_specs.insert(fid, Arc::clone(&merged_arc));
                        self.artifacts.insert(
                            ArtifactKey::RawSpecs(fid),
                            CachedArtifact::RawSpecs(merged_arc),
                            sbytes,
                        );
                    } else if subset_covers_all_taint {
                        let specs_arc = Arc::new(new_specs);
                        let sbytes = estimate_raw_specs_bytes(&specs_arc);
                        fresh_raw_specs.insert(fid, Arc::clone(&specs_arc));
                        self.artifacts.insert(
                            ArtifactKey::RawSpecs(fid),
                            CachedArtifact::RawSpecs(specs_arc),
                            sbytes,
                        );
                    }
                }

                if let Some(rec) = self.files.get_mut(&fid) {
                    for name in affected_names {
                        rec.structural_matches.remove(name);
                        rec.spec_match_spans.remove(name);
                        rec.followed.rules.remove(name);
                    }
                    for (name, spans) in new_spec_spans {
                        rec.spec_match_spans.insert(name, spans);
                    }
                    for (name, hits) in new_struct {
                        rec.structural_matches.insert(name, hits);
                    }
                    // Replace match-incomplete entries strictly for the affected rules.
                    rec.match_incomplete.retain(|inc| {
                        let Some(rid) = inc.rule else { return true };
                        let Some(name) = rule_name_by_id.get(&rid) else {
                            return false;
                        };
                        !affected_names.contains(name)
                    });
                    rec.match_incomplete.extend(match_out.incomplete);
                    if subset_has_taint && language == LanguageId::Go {
                        self.go_dirty = true;
                    }
                }
            }
        }

        if force_index_rebuild || rule_subset.is_some() || !actually_dirty_files.is_empty() {
            let dirty = self.follow_project_imports(
                source,
                &rule_name_by_id,
                &match_limits,
                &mut fresh_cfgs,
                &mut fresh_raw_specs,
                stats,
            );
            actually_dirty_files.extend(dirty);
        }

        // If taint was newly enabled (e.g. a Go taint rule added while Python search files exist),
        // backfill any remaining Python files that have not yet extracted `py_summary`.
        if has_taint_rules {
            let missing_py_fids: Vec<(FileId, String)> = self
                .files
                .iter()
                .filter(|(_, r)| {
                    r.language == LanguageId::Python && r.digest.is_some() && r.py_summary.is_none()
                })
                .map(|(&fid, r)| (fid, r.rel_path.clone()))
                .collect();
            for (fid, rel_path) in missing_py_fids {
                if is_cancelled() {
                    break;
                }
                if let Some(text) = self.load_text_cached(fid, &rel_path, source, max_file_bytes) {
                    let own_limits = ParseLimits {
                        max_syntax_depth: self.config.max_syntax_depth,
                        max_syntax_nodes: self.config.max_syntax_nodes,
                        deadline: file_timeout
                            .and_then(|d| std::time::Instant::now().checked_add(d)),
                        cancel,
                    };
                    let lowered = parse_and_lower_file_with_limits(
                        fid,
                        LanguageId::Python,
                        Arc::clone(&text),
                        &own_limits,
                    );
                    if lowered.timed_out {
                        if let Some(rec) = self.files.get_mut(&fid) {
                            rec.parse_incomplete.extend(lowered.incomplete);
                        }
                    } else {
                        let mut cfgs = lower_file_to_cfgs(&lowered.ast, fid);
                        let summary =
                            extract_file_index_summary(fid, &rel_path, &lowered.ast, &cfgs);
                        cfgs.drop_symbols();
                        let sm = FileSpanMap::from_file_cfgs(&cfgs);
                        drop(lowered.ast);
                        let cfgs_arc = Arc::new(cfgs);
                        let cbytes = estimate_cfgs_bytes(&cfgs_arc);
                        fresh_cfgs.insert(fid, Arc::clone(&cfgs_arc));
                        self.artifacts.insert(
                            ArtifactKey::Cfgs(fid),
                            CachedArtifact::Cfgs(cfgs_arc),
                            cbytes,
                        );
                        if let Some(rec) = self.files.get_mut(&fid) {
                            rec.py_summary = Some(summary);
                            rec.py_rule_endpoints = None;
                            rec.span_map = Some(sm);
                        }
                        need_index_rebuild = true;
                    }
                }
            }
        }

        // Stage 3: ProgramIndex rebuild OR in-place Early Cutoff #1 single-file CallGraph patch.
        if has_taint_rules {
            if need_index_rebuild || self.python_index_state.is_none() {
                let summaries: Vec<&FileIndexSummary> = self
                    .files
                    .values()
                    .filter(|r| r.language == LanguageId::Python)
                    .filter_map(|r| r.py_summary.as_ref())
                    .collect();
                if summaries.is_empty() {
                    self.program_model = ProgramModel::default();
                    self.python_index_state = None;
                } else {
                    let py_config = PythonIndexConfig {
                        explicit_roots: self.config.python_roots.clone(),
                        max_polymorphic_targets: self.config.max_polymorphic_targets,
                    };
                    let mut probe = SourceProbe { source };
                    let (model, state) = build_program_model_with_state_ext(
                        &summaries,
                        &py_config,
                        &mut probe,
                        self.pool.as_ref(),
                    );
                    self.program_model = model;
                    self.python_index_state = Some(state);
                    stats.index_rebuilds += 1;
                }
            } else if let Some(state) = self.python_index_state.as_mut() {
                let mut probe = SourceProbe { source };
                for &fid in &pending_file_patches {
                    if let Some(new_sum) = self.files.get(&fid).and_then(|r| r.py_summary.as_ref())
                    {
                        state.patch_file_in_model(&mut self.program_model, new_sum, &mut probe);
                        stats.early_cutoff_1_hits += 1;
                    }
                }
            }
        } else {
            self.program_model = ProgramModel::default();
            self.python_index_state = None;
        }

        // Stage 4: Incremental interprocedural taint solving (Early Cutoff #2 + FileSpanMap).
        if has_taint_rules && !self.program_model.funcs.is_empty() {
            let taint_rule_names: Vec<String> = self
                .compiled
                .rules()
                .iter()
                .filter(|r| r.mode == RuleMode::Taint)
                .map(|r| r.rule_id.clone())
                .collect();

            let py_dirty = actually_dirty_files.iter().any(|fid| {
                self.files
                    .get(fid)
                    .is_some_and(|r| r.effective_language == LanguageId::Python)
            });

            // Determine which taint rules actually need solving this revision.
            let rules_to_solve: Vec<String> = taint_rule_names
                .iter()
                .filter(|name| {
                    if !self.taint_caches.contains_key(*name) {
                        return true;
                    }
                    if let Some((affected_names, _)) = rule_subset {
                        affected_names.contains(*name) || need_index_rebuild || py_dirty
                    } else {
                        need_index_rebuild || py_dirty
                    }
                })
                .cloned()
                .collect();

            if !rules_to_solve.is_empty() {
                // Determine the minimal set of Python files whose `FileCfgs` and `RawSpecMatch`es
                // may be needed by Stage 4:
                // - If any rule cache is uninitialized (cold load or newly edited/added rule),
                //   all Python files are scanned once to index source/sink presence.
                // - Otherwise (incremental file edits, including cross-file index rebuilds),
                //   each rule cache updates source/sink presence strictly for `actually_dirty_files`
                //   and plans only files participating in source-to-sink relevant call graphs.
                let any_rule_fresh = rules_to_solve
                    .iter()
                    .any(|n| !self.taint_caches.contains_key(n));
                let all_py_have_endpoints = self
                    .files
                    .values()
                    .filter(|r| r.language == LanguageId::Python && r.py_summary.is_some())
                    .all(|r| r.py_rule_endpoints.is_some());
                let mut needed_cfg_files: BTreeSet<FileId> = BTreeSet::new();
                let mut seeded_fresh_rules: BTreeSet<String> = BTreeSet::new();
                if any_rule_fresh && (!all_py_have_endpoints || rule_subset.is_some()) {
                    for (&fid, rec) in &self.files {
                        if rec.language == LanguageId::Python {
                            needed_cfg_files.insert(fid);
                        }
                    }
                } else {
                    if any_rule_fresh {
                        for rule_name in &rules_to_solve {
                            if self.taint_caches.contains_key(rule_name) {
                                continue;
                            }
                            let mut spec_files: BTreeSet<FileId> = BTreeSet::new();
                            let mut has_source: BTreeSet<(FileId, CallableId)> = BTreeSet::new();
                            let mut has_sink: BTreeSet<(FileId, CallableId)> = BTreeSet::new();
                            let mut src_funcs: BTreeSet<FuncId> = BTreeSet::new();
                            let mut sink_funcs: BTreeSet<FuncId> = BTreeSet::new();
                            for (&fid, rec) in &self.files {
                                if rec.language != LanguageId::Python {
                                    continue;
                                }
                                if rec.spec_match_spans.contains_key(rule_name) {
                                    spec_files.insert(fid);
                                }
                                if let Some(eps) = rec
                                    .py_rule_endpoints
                                    .as_ref()
                                    .and_then(|m| m.get(rule_name))
                                {
                                    for &(cid, has_src, has_snk) in eps {
                                        if let Some(func_id) = self.program_model.func_id(fid, cid)
                                        {
                                            if has_src {
                                                has_source.insert((fid, cid));
                                                src_funcs.insert(func_id);
                                            }
                                            if has_snk {
                                                has_sink.insert((fid, cid));
                                                sink_funcs.insert(func_id);
                                            }
                                        }
                                    }
                                }
                            }
                            let mut cache = IncrementalRuleCache::default();
                            cache.seed_endpoints(spec_files, has_source, has_sink);
                            self.taint_caches.insert(rule_name.clone(), cache);
                            seeded_fresh_rules.insert(rule_name.clone());
                            for func_id in
                                compute_relevant_funcs(&self.program_model, &src_funcs, &sink_funcs)
                            {
                                needed_cfg_files.insert(self.program_model.func(func_id).file);
                            }
                        }
                        // All fresh Python rule caches are now seeded; release endpoint metadata.
                        for rec in self.files.values_mut() {
                            rec.py_rule_endpoints = None;
                        }
                    }
                    let mut dirty_cfg_map: BTreeMap<FuncId, &FunctionCfg> = BTreeMap::new();
                    for &fid in &actually_dirty_files {
                        if let Some(cfgs) = fresh_cfgs.get(&fid) {
                            for cfg in &cfgs.cfgs {
                                if let Some(func_id) = self.program_model.func_id(fid, cfg.callable)
                                {
                                    dirty_cfg_map.insert(func_id, cfg);
                                }
                            }
                        }
                    }
                    for rule_name in &rules_to_solve {
                        if seeded_fresh_rules.contains(rule_name) {
                            continue;
                        }
                        let Some(meta) = self.rule_meta_by_name.get(rule_name) else {
                            continue;
                        };
                        let mut dirty_specs: BTreeMap<FileId, &[RawSpecMatch]> = BTreeMap::new();
                        for &fid in &actually_dirty_files {
                            if let Some(smap) = fresh_raw_specs.get(&fid)
                                && let Some(specs) = smap.get(rule_name)
                            {
                                dirty_specs.insert(fid, specs.as_slice());
                            }
                        }
                        if let Some(cache) = self.taint_caches.get_mut(rule_name) {
                            let planned = cache.plan_needed_files(
                                &self.program_model,
                                &actually_dirty_files,
                                &dirty_cfg_map,
                                &dirty_specs,
                                meta.id,
                            );
                            needed_cfg_files.extend(planned);
                        }
                    }
                }
                let mut transient_cfgs: FxHashMap<FileId, Arc<FileCfgs>> = FxHashMap::default();
                let mut transient_raw_specs: FxHashMap<
                    FileId,
                    Arc<BTreeMap<String, Vec<RawSpecMatch>>>,
                > = FxHashMap::default();

                let loaded = self.load_py_files(
                    &needed_cfg_files,
                    &fresh_cfgs,
                    &fresh_raw_specs,
                    source,
                    &rule_name_by_id,
                    &match_limits,
                    cancel,
                    true,
                );
                for (fid, cfgs, specs) in loaded {
                    if let Some(cfgs) = cfgs {
                        transient_cfgs.insert(fid, cfgs);
                    }
                    if let Some(specs) = specs {
                        transient_raw_specs.insert(fid, specs);
                    }
                }

                let mut cfg_map: BTreeMap<FuncId, &FunctionCfg> = BTreeMap::new();
                for (&fid, cfgs) in &transient_cfgs {
                    for cfg in &cfgs.cfgs {
                        if let Some(func_id) = self.program_model.func_id(fid, cfg.callable) {
                            cfg_map.insert(func_id, cfg);
                        }
                    }
                }

                let file_texts_map: BTreeMap<FileId, &str> = BTreeMap::new();
                let changed_span_refs: BTreeMap<FileId, (&FileSpanMap, &FileSpanMap)> =
                    changed_span_maps
                        .iter()
                        .map(|(&fid, (old_sm, new_sm))| (fid, (old_sm, new_sm)))
                        .collect();

                // Parallelize Stage 4 Python rule solving across rules via Rayon and merge
                // deterministically sorted by `RuleId`.
                // Also skip re-running `plan_needed_files` on rules we just seeded from `py_rule_endpoints`.
                let empty_dirty: BTreeSet<FileId> = BTreeSet::new();
                struct RuleSolveJob {
                    rule_name: String,
                    rule_id: RuleId,
                    rule_is_fresh: bool,
                    rule_is_seeded: bool,
                    cache: IncrementalRuleCache,
                }
                let mut jobs: Vec<RuleSolveJob> = Vec::with_capacity(rules_to_solve.len());
                for rule_name in rules_to_solve {
                    let Some(meta) = self.rule_meta_by_name.get(&rule_name) else {
                        continue;
                    };
                    let rule_is_seeded = seeded_fresh_rules.contains(&rule_name);
                    let rule_is_fresh =
                        !rule_is_seeded && !self.taint_caches.contains_key(&rule_name);
                    let cache = self.taint_caches.remove(&rule_name).unwrap_or_default();
                    jobs.push(RuleSolveJob {
                        rule_name,
                        rule_id: meta.id,
                        rule_is_fresh,
                        rule_is_seeded,
                        cache,
                    });
                }
                jobs.sort_unstable_by_key(|j| j.rule_id);
                let all_file_ids: BTreeSet<FileId> = self.files.keys().copied().collect();
                let solve_one = |mut job: RuleSolveJob| {
                    let mut raw_specs_by_file: BTreeMap<FileId, &[RawSpecMatch]> = BTreeMap::new();
                    for (&fid, specs_map) in &transient_raw_specs {
                        if let Some(specs) = specs_map.get(&job.rule_name) {
                            raw_specs_by_file.insert(fid, specs.as_slice());
                        }
                    }
                    let dirty_for_rule = if job.rule_is_seeded {
                        &empty_dirty
                    } else if job.rule_is_fresh {
                        &all_file_ids
                    } else {
                        &actually_dirty_files
                    };
                    let solve_input = IncrementalSolveInput {
                        model: &self.program_model,
                        cfgs: &cfg_map,
                        raw_specs_by_file: &raw_specs_by_file,
                        file_texts: &file_texts_map,
                        rule_id: job.rule_id,
                        library_models: &self.library_models_py,
                        limits: &taint_limits,
                        dirty_files: dirty_for_rule,
                        changed_span_maps: &changed_span_refs,
                    };
                    let (tout, sstats) =
                        solve_taint_flows_incremental(&solve_input, &mut job.cache);
                    (job.rule_name, job.rule_id, job.cache, tout, sstats)
                };
                let mut solved_rules = if jobs.len() > 1
                    && let Some(pool) = self.pool.as_ref()
                {
                    pool.install(|| jobs.into_par_iter().map(solve_one).collect::<Vec<_>>())
                } else {
                    jobs.into_iter().map(solve_one).collect::<Vec<_>>()
                };

                drop(transient_cfgs);
                drop(transient_raw_specs);
                if taint_limits.find_lost_taint {
                    self.find_py_lost_taint(
                        &mut solved_rules,
                        &actually_dirty_files,
                        &fresh_cfgs,
                        &fresh_raw_specs,
                        source,
                        &rule_name_by_id,
                        &match_limits,
                        &taint_limits,
                    );
                }

                for (rule_name, rule_id, cache, tout, sstats) in solved_rules {
                    let Some(meta) = self.rule_meta_by_name.get(&rule_name) else {
                        continue;
                    };
                    self.taint_caches.insert(rule_name.clone(), cache);
                    stats.scc_solves += sstats.scc_solves;
                    stats.functions_solved += sstats.functions_solved;
                    stats.early_cutoff_2_hits += sstats.early_cutoffs;
                    stats.spans_rematerialized += sstats.spans_rematerialized;

                    let mut rule_findings = Vec::with_capacity(tout.findings.len());
                    for tf in tout.findings {
                        let rel_path = self
                            .files
                            .get(&tf.sink_file)
                            .map(|r| r.rel_path.clone())
                            .unwrap_or_default();
                        let trace = tf
                            .trace
                            .into_iter()
                            .map(|step| {
                                let step_rel = self
                                    .files
                                    .get(&step.file)
                                    .map(|r| r.rel_path.clone())
                                    .unwrap_or_default();
                                RawTraceStep {
                                    kind: step.kind,
                                    file: step.file,
                                    rel_path: step_rel,
                                    span: step.span,
                                    message: step.message,
                                }
                            })
                            .collect();
                        rule_findings.push(RawFinding {
                            rule_id,
                            rule_name: meta.rule_id.clone(),
                            severity: meta.severity,
                            message: meta.message.clone(),
                            file: tf.sink_file,
                            rel_path,
                            span: tf.sink_span,
                            trace,
                        });
                    }
                    self.cached_taint_findings
                        .insert(rule_name.clone(), rule_findings);
                    self.cached_taint_incomplete
                        .insert(rule_name, tout.incomplete);
                }
            }
        } else if !has_taint_rules {
            self.taint_caches.clear();
            self.cached_taint_findings.clear();
            self.cached_taint_incomplete.clear();
        } else {
            self.cached_taint_findings.clear();
            self.cached_taint_incomplete.clear();
        }

        // Stage 3-4 (Go): build Go ProgramModel and solve Go taint rules whenever Go state is dirty.
        if has_taint_rules && self.go_dirty {
            self.go_dirty = false;
            self.cached_go_findings.clear();
            self.cached_go_incomplete.clear();
            self.lost_taint_skipped.remove(&LanguageId::Go);
            let go_fids: Vec<FileId> = self
                .files
                .iter()
                .filter(|(_, r)| {
                    r.effective_language == LanguageId::Go && r.go_active && r.go_summary.is_some()
                })
                .map(|(&fid, _)| fid)
                .collect();
            if go_fids.is_empty() {
                self.go_program_model = ProgramModel::default();
            } else {
                let mut transient_cfgs: FxHashMap<FileId, Arc<FileCfgs>> = FxHashMap::default();
                let mut transient_specs: FxHashMap<
                    FileId,
                    Arc<BTreeMap<String, Vec<RawSpecMatch>>>,
                > = FxHashMap::default();
                for &fid in &go_fids {
                    if is_cancelled() {
                        break;
                    }
                    let mut cfgs_opt = fresh_cfgs.get(&fid).cloned().or_else(|| {
                        match self.artifacts.get(&ArtifactKey::Cfgs(fid)) {
                            Some(CachedArtifact::Cfgs(c)) => Some(Arc::clone(c)),
                            _ => None,
                        }
                    });
                    let mut specs_opt = fresh_raw_specs.get(&fid).cloned().or_else(|| {
                        match self.artifacts.get(&ArtifactKey::RawSpecs(fid)) {
                            Some(CachedArtifact::RawSpecs(s)) => Some(Arc::clone(s)),
                            _ => None,
                        }
                    });
                    if cfgs_opt.is_none() || specs_opt.is_none() {
                        let rel_path = self.files[&fid].rel_path.clone();
                        if let Some(text) =
                            self.load_text_cached(fid, &rel_path, source, max_file_bytes)
                        {
                            let own_limits = ParseLimits {
                                max_syntax_depth: self.config.max_syntax_depth,
                                max_syntax_nodes: self.config.max_syntax_nodes,
                                deadline: file_timeout
                                    .and_then(|d| std::time::Instant::now().checked_add(d)),
                                cancel,
                            };
                            let lowered = parse_and_lower_file_in_project(
                                fid,
                                LanguageId::Go,
                                Arc::clone(&text),
                                &self.files[&fid].followed.targets,
                                &own_limits,
                            );
                            if lowered.timed_out {
                                self.cached_go_incomplete.extend(lowered.incomplete);
                            } else {
                                if cfgs_opt.is_none() {
                                    let mut raw_cfgs = lower_file_to_cfgs(&lowered.ast, fid);
                                    raw_cfgs.drop_symbols();
                                    let cfgs = Arc::new(raw_cfgs);
                                    let cbytes = estimate_cfgs_bytes(&cfgs);
                                    self.artifacts.insert(
                                        ArtifactKey::Cfgs(fid),
                                        CachedArtifact::Cfgs(Arc::clone(&cfgs)),
                                        cbytes,
                                    );
                                    cfgs_opt = Some(cfgs);
                                }
                                if specs_opt.is_none() {
                                    let match_out = match_file_with_control(
                                        &self.compiled,
                                        &lowered.ast,
                                        fid,
                                        &match_limits,
                                        own_limits.deadline,
                                        cancel,
                                    );
                                    let mut grouped: BTreeMap<String, Vec<RawSpecMatch>> =
                                        BTreeMap::new();
                                    for s in match_out.raw_taint_specs {
                                        if let Some(name) = rule_name_by_id.get(&s.rule_id) {
                                            grouped.entry(name.clone()).or_default().push(s);
                                        }
                                    }
                                    let specs = Arc::new(grouped);
                                    let sbytes = estimate_raw_specs_bytes(&specs);
                                    self.artifacts.insert(
                                        ArtifactKey::RawSpecs(fid),
                                        CachedArtifact::RawSpecs(Arc::clone(&specs)),
                                        sbytes,
                                    );
                                    specs_opt = Some(specs);
                                }
                            }
                            drop(lowered.ast);
                        }
                    }
                    if let Some(c) = cfgs_opt {
                        transient_cfgs.insert(fid, c);
                    }
                    if let Some(s) = specs_opt {
                        transient_specs.insert(fid, s);
                    }
                }

                let summaries: Vec<IndexedFileSummary> = go_fids
                    .iter()
                    .filter_map(|fid| {
                        self.files[fid]
                            .go_summary
                            .as_ref()
                            .map(|s| IndexedFileSummary::Go(s.clone()))
                    })
                    .collect();
                let go_config = GoIndexConfig {
                    target: go_target.clone(),
                    metadata: self.go_metadata.clone(),
                    max_polymorphic_targets: self.config.max_polymorphic_targets,
                };
                let mut probe = SourceProbe { source };
                self.go_program_model = ProgramIndex::go_only(go_config).build_program_model(
                    LanguageId::Go,
                    &summaries,
                    &mut probe,
                );
                stats.index_rebuilds += 1;
                let mut go_model = std::mem::take(&mut self.go_program_model);
                self.attribute_project_gap(&mut go_model, &go_fids);
                self.go_program_model = go_model;

                let go_file_paths: FxHashMap<FileId, String> = go_fids
                    .iter()
                    .map(|&fid| (fid, self.files[&fid].rel_path.clone()))
                    .collect();
                let rule_meta_by_id: FxHashMap<RuleId, &CompiledRuleMeta> =
                    self.rule_meta_by_name.values().map(|m| (m.id, m)).collect();
                let mut flat_specs_store: BTreeMap<FileId, Vec<RawSpecMatch>> = BTreeMap::new();
                let mut spec_spans_by_file: FxHashMap<FileId, Vec<ByteSpan>> = FxHashMap::default();
                let mut rule_ids_set: BTreeSet<RuleId> = BTreeSet::new();
                for &fid in &go_fids {
                    if let Some(smap) = transient_specs.get(&fid) {
                        let flat: Vec<RawSpecMatch> =
                            smap.values().flat_map(|v| v.iter().copied()).collect();
                        for s in &flat {
                            rule_ids_set.insert(s.rule_id);
                        }
                        spec_spans_by_file.insert(fid, flat.iter().map(|s| s.match_span).collect());
                        flat_specs_store.insert(fid, flat);
                    } else {
                        flat_specs_store.insert(fid, Vec::new());
                    }
                }
                self.cached_go_incomplete
                    .extend(filter_spec_covered_incomplete(
                        self.go_program_model.incomplete.iter().copied(),
                        &spec_spans_by_file,
                    ));
                let mut cfg_map: BTreeMap<FuncId, &FunctionCfg> = BTreeMap::new();
                for (&fid, cfgs) in &transient_cfgs {
                    for cfg in &cfgs.cfgs {
                        if let Some(func_id) = self.go_program_model.func_id(fid, cfg.callable) {
                            cfg_map.insert(func_id, cfg);
                        }
                    }
                }
                let raw_specs_by_file: BTreeMap<FileId, &[RawSpecMatch]> = flat_specs_store
                    .iter()
                    .map(|(&fid, v)| (fid, v.as_slice()))
                    .collect();
                let file_texts_map: BTreeMap<FileId, &str> = BTreeMap::new();
                let outputs: Vec<InterprocOutput> = rule_ids_set
                    .into_iter()
                    .map(|rid| {
                        solve_taint_rule(
                            &self.go_program_model,
                            &cfg_map,
                            &raw_specs_by_file,
                            &file_texts_map,
                            rid,
                            &self.library_models_go,
                            &taint_limits,
                        )
                    })
                    .collect();
                if outputs.iter().any(|o| o.lost_taint_skipped) {
                    self.lost_taint_skipped.insert(LanguageId::Go);
                }
                let (gf, gi) =
                    collect_interproc_raw_findings(outputs, &rule_meta_by_id, &go_file_paths);
                self.cached_go_findings = gf;
                self.cached_go_incomplete.extend(gi);
            }
        } else if !has_taint_rules {
            self.go_program_model = ProgramModel::default();
            self.cached_go_findings.clear();
            self.cached_go_incomplete.clear();
            self.lost_taint_skipped.remove(&LanguageId::Go);
            self.go_dirty = true;
        }

        // Stage 3-4 (C & C++): shared parameterized solver storing rel_path-keyed records
        // so cached header/metadata diagnostics never bake ephemeral FileIds.
        let mut extra_paths_for_c: BTreeSet<String> = BTreeSet::new();
        for rec in self.files.values() {
            if matches!(rec.effective_language, LanguageId::C | LanguageId::Cpp) {
                for rel in rec.local_header_rels.values() {
                    if !self.path_to_id.contains_key(rel) {
                        extra_paths_for_c.insert(rel.clone());
                    }
                }
                for hi in &rec.header_incomplete {
                    if !self.path_to_id.contains_key(&hi.rel_path) {
                        extra_paths_for_c.insert(hi.rel_path.clone());
                    }
                }
            }
        }
        let mut solve_extra_ids: FxHashMap<String, FileId> = FxHashMap::default();
        let solve_extra_base = self.next_file_id;
        for (idx, rel) in extra_paths_for_c.iter().enumerate() {
            solve_extra_ids.insert(rel.clone(), FileId(solve_extra_base + idx as u32));
        }

        if has_c_taint_rules && self.c_dirty {
            self.c_dirty = false;
            self.solve_c_family_taint(
                LanguageId::C,
                &fresh_cfgs,
                &fresh_bound_specs,
                &solve_extra_ids,
                disk_root_ref,
                is_in_memory,
                &taint_limits,
                &match_limits,
                source,
                stats,
            );
        } else if !has_c_taint_rules {
            self.c_program_model = ProgramModel::default();
            self.cached_c_findings.clear();
            self.cached_c_incomplete.clear();
            self.lost_taint_skipped.remove(&LanguageId::C);
            self.c_dirty = true;
        }

        if has_cpp_taint_rules && self.cpp_dirty {
            self.cpp_dirty = false;
            self.solve_c_family_taint(
                LanguageId::Cpp,
                &fresh_cfgs,
                &fresh_bound_specs,
                &solve_extra_ids,
                disk_root_ref,
                is_in_memory,
                &taint_limits,
                &match_limits,
                source,
                stats,
            );
        } else if !has_cpp_taint_rules {
            self.cpp_program_model = ProgramModel::default();
            self.cached_cpp_findings.clear();
            self.cached_cpp_incomplete.clear();
            self.lost_taint_skipped.remove(&LanguageId::Cpp);
            self.cpp_dirty = true;
        }

        // Stage 5: Materialize canonical report, snippets, line/col, and ADR 0003 exit code.
        self.materialize_report(source, *stats)
    }

    /// Runs rules again that can tell what a file's names mean in the project from what they
    /// meant when the rules were run. Returns the files with new results for a taint rule, with
    /// what solving those again needs in `fresh_cfgs` and `fresh_raw_specs`.
    fn follow_project_imports(
        &mut self,
        source: &dyn WorkspaceSource,
        rule_name_by_id: &FxHashMap<RuleId, String>,
        match_limits: &MatchLimits,
        fresh_cfgs: &mut FxHashMap<FileId, Arc<FileCfgs>>,
        fresh_raw_specs: &mut FxHashMap<FileId, Arc<RuleSpecs>>,
        stats: &mut EngineStats,
    ) -> Vec<FileId> {
        let files = self.files.iter();
        let mut project = follow_project(
            files.filter_map(|(&file, rec)| {
                Some((file, rec.rel_path.as_str(), rec.imports.as_ref()?))
            }),
            &self.config.python_roots,
            &self.go_metadata,
            &mut SourceProbe { source },
            &self.compiled,
            self.pool.as_ref(),
        );
        self.asked_for_imports = std::mem::take(&mut project.asked);

        let rules = self.compiled.rules().iter();
        let taint_rules: BTreeSet<RuleId> = rules
            .filter(|rule| rule.mode == RuleMode::Taint)
            .map(|rule| rule.id)
            .collect();
        let mut again: Vec<(FileId, LanguageId, FollowedFile)> = Vec::new();
        for (&fid, rec) in &mut self.files {
            rec.too_many_names = project.exceeded.contains(&fid);
            let now = project.files.remove(&fid).unwrap_or_default();
            let rules: BTreeSet<String> = now
                .rules
                .iter()
                .filter_map(|id| rule_name_by_id.get(id).cloned())
                .collect();
            // A rule that no longer can tell the difference finds the same with either names.
            let names: Vec<&String> = if now.targets == rec.followed.targets {
                rec.followed.rules.symmetric_difference(&rules).collect()
            } else {
                rec.followed.rules.union(&rules).collect()
            };
            let ids = names
                .into_iter()
                .filter_map(|name| Some(self.rule_meta_by_name.get(name)?.id));
            let mut ids: BTreeSet<RuleId> = ids.collect();
            let key = ArtifactKey::RawSpecs(fid);
            if !ids.is_disjoint(&taint_rules)
                && !fresh_raw_specs.contains_key(&fid)
                && self.artifacts.get(&key).is_none()
            {
                // The specs of the other rules were not kept, and solving needs all of them.
                ids.extend(&taint_rules);
            }
            if !ids.is_empty() {
                let run = FollowedFile {
                    targets: now.targets.clone(),
                    rules: ids.into_iter().collect(),
                };
                again.push((fid, rec.language, run));
            }
            rec.followed = FollowedNames {
                targets: now.targets,
                rules,
            };
        }
        if again.is_empty() {
            return Vec::new();
        }

        let compiled = rules_to_run_again(
            &self.compiled,
            again.iter().map(|(_, _, run)| run.rules.as_slice()),
        );
        let max_file_bytes = self.config.max_file_bytes;
        let mut inputs = Vec::with_capacity(again.len());
        for (fid, language, run) in again {
            let rel_path = self.files[&fid].rel_path.clone();
            if let Some(text) = self.load_text_cached(fid, &rel_path, source, max_file_bytes) {
                inputs.push((fid, language, run, text));
            }
        }
        let cancel = self.config.cancel.clone();
        let file_timeout = self.config.file_timeout;
        let limits = || ParseLimits {
            max_syntax_depth: self.config.max_syntax_depth,
            max_syntax_nodes: self.config.max_syntax_nodes,
            deadline: file_timeout.and_then(|d| std::time::Instant::now().checked_add(d)),
            cancel: cancel.as_deref(),
        };
        let run = |(fid, language, run, text): (FileId, LanguageId, FollowedFile, Arc<str>)| {
            let limits = limits();
            let has_taint = run.rules.iter().any(|rule| taint_rules.contains(rule));
            // The first solve finds its way by the endpoints alone; later ones compare CFGs.
            let keeps_cfgs =
                has_taint && !self.taint_caches.is_empty() && !fresh_cfgs.contains_key(&fid);
            let (ast, found) = match_again(
                fid,
                language,
                text,
                &run,
                &compiled,
                &limits,
                match_limits,
                keeps_cfgs,
            );
            let mut specs = RuleSpecs::new();
            for spec in found.raw_taint_specs {
                if let Some(name) = rule_name_by_id.get(&spec.rule_id) {
                    specs.entry(name.clone()).or_default().push(spec);
                }
            }
            let has_endpoints = self.files[&fid].py_rule_endpoints.is_some();
            let ast = ast.filter(|_| keeps_cfgs || (has_endpoints && !specs.is_empty()));
            let cfgs = ast.map(|ast| {
                let mut cfgs = lower_file_to_cfgs(&ast, fid);
                cfgs.drop_symbols();
                cfgs
            });
            let endpoints = cfgs
                .as_ref()
                .map(|cfgs| collect_py_rule_endpoints(cfgs, &specs));
            let endpoints = endpoints.unwrap_or_default();
            let cfgs = cfgs.filter(|_| keeps_cfgs);
            MatchedAgain {
                fid,
                rules: run.rules,
                findings: found.findings,
                specs,
                endpoints,
                cfgs,
                incomplete: found.incomplete,
            }
        };
        let results: Vec<_> = match self.pool.as_ref() {
            Some(pool) => pool.install(|| inputs.into_par_iter().map(run).collect()),
            None => inputs.into_iter().map(run).collect(),
        };

        let mut dirty = Vec::new();
        for again in results {
            let MatchedAgain {
                fid,
                rules,
                findings,
                specs,
                endpoints,
                cfgs,
                incomplete,
            } = again;
            stats.files_rematched += 1;
            stats.rules_rematched += rules.len();
            let Some(rec) = self.files.get_mut(&fid) else {
                continue;
            };
            rec.match_incomplete
                .retain(|site| site.rule.is_none_or(|rule| !rules.contains(&rule)));
            rec.match_incomplete.extend(incomplete);
            let names = || rules.iter().filter_map(|rule| rule_name_by_id.get(rule));
            for name in names() {
                rec.structural_matches.remove(name);
                rec.spec_match_spans.remove(name);
                if let Some(known) = &mut rec.py_rule_endpoints {
                    known.remove(name);
                }
            }
            for found in findings {
                if let Some(name) = rule_name_by_id.get(&found.rule_id) {
                    let of_rule = rec.structural_matches.entry(name.clone()).or_default();
                    of_rule.push(found);
                }
            }
            for (name, specs) in &specs {
                let spans = specs.iter().map(|spec| spec.match_span).collect();
                rec.spec_match_spans.insert(name.clone(), spans);
            }
            if let Some(known) = &mut rec.py_rule_endpoints {
                known.extend(endpoints);
            }
            if rules.iter().all(|rule| !taint_rules.contains(rule)) {
                continue;
            }
            self.go_dirty |= rec.language == LanguageId::Go;
            dirty.push(fid);
            fresh_cfgs.extend(cfgs.map(|cfgs| (fid, Arc::new(cfgs))));
            let key = ArtifactKey::RawSpecs(fid);
            let mut known = match (fresh_raw_specs.remove(&fid), self.artifacts.remove(&key)) {
                (Some(known), _) | (None, Some(CachedArtifact::RawSpecs(known))) => {
                    Arc::unwrap_or_clone(known)
                }
                _ => RuleSpecs::new(),
            };
            for name in names() {
                known.remove(name);
            }
            known.extend(specs);
            let known = Arc::new(known);
            let bytes = estimate_raw_specs_bytes(&known);
            fresh_raw_specs.insert(fid, Arc::clone(&known));
            let artifact = CachedArtifact::RawSpecs(known);
            self.artifacts.insert(key, artifact, bytes);
        }
        dirty
    }

    /// The CFGs and rule specs of Python `files`: fresh or cached ones, else lowered and
    /// matched again in parallel. `keep` caches what had to be lowered.
    #[allow(clippy::too_many_arguments)]
    fn load_py_files(
        &mut self,
        files: &BTreeSet<FileId>,
        fresh_cfgs: &FxHashMap<FileId, Arc<FileCfgs>>,
        fresh_raw_specs: &FxHashMap<FileId, Arc<RuleSpecs>>,
        source: &dyn WorkspaceSource,
        rule_name_by_id: &FxHashMap<RuleId, String>,
        match_limits: &MatchLimits,
        cancel: Option<&AtomicBool>,
        keep: bool,
    ) -> Vec<LoadedPyFile> {
        let is_cancelled = || cancel.is_some_and(|c| c.load(Ordering::Relaxed));
        let max_file_bytes = self.config.max_file_bytes;
        let mut loaded: Vec<LoadedPyFile> = Vec::with_capacity(files.len());
        let mut to_lower: Vec<(usize, LanguageId, Arc<str>)> = Vec::new();
        for &fid in files {
            if is_cancelled() {
                break;
            }
            let cfgs = fresh_cfgs.get(&fid).cloned().or_else(|| {
                match self.artifacts.get(&ArtifactKey::Cfgs(fid)) {
                    Some(CachedArtifact::Cfgs(c)) => Some(Arc::clone(c)),
                    _ => None,
                }
            });
            let specs = fresh_raw_specs.get(&fid).cloned().or_else(|| {
                match self.artifacts.get(&ArtifactKey::RawSpecs(fid)) {
                    Some(CachedArtifact::RawSpecs(s)) => Some(Arc::clone(s)),
                    _ => None,
                }
            });
            if cfgs.is_none() || specs.is_none() {
                let Some(rec) = self.files.get(&fid) else {
                    continue;
                };
                let rel_path = rec.rel_path.clone();
                let lang = rec.language;
                if let Some(text) = self.load_text_cached(fid, &rel_path, source, max_file_bytes) {
                    to_lower.push((loaded.len(), lang, text));
                }
            }
            loaded.push((fid, cfgs, specs));
        }

        let lower = |(index, lang, text): (usize, LanguageId, Arc<str>)| {
            let (fid, ref cfgs, ref specs) = loaded[index];
            let limits = ParseLimits {
                max_syntax_depth: self.config.max_syntax_depth,
                max_syntax_nodes: self.config.max_syntax_nodes,
                deadline: self
                    .config
                    .file_timeout
                    .and_then(|d| std::time::Instant::now().checked_add(d)),
                cancel,
            };
            let targets = &self.files[&fid].followed.targets;
            let lowered = parse_and_lower_file_in_project(fid, lang, text, targets, &limits);
            if lowered.timed_out {
                return (index, Err(lowered.incomplete));
            }
            let new_cfgs = cfgs.is_none().then(|| {
                let mut raw = lower_file_to_cfgs(&lowered.ast, fid);
                raw.drop_symbols();
                Arc::new(raw)
            });
            let new_specs = specs.is_none().then(|| {
                let match_out = match_file_with_control(
                    &self.compiled,
                    &lowered.ast,
                    fid,
                    match_limits,
                    None,
                    cancel,
                );
                let mut grouped = RuleSpecs::new();
                for s in match_out.raw_taint_specs {
                    if let Some(name) = rule_name_by_id.get(&s.rule_id) {
                        grouped.entry(name.clone()).or_default().push(s);
                    }
                }
                Arc::new(grouped)
            });
            (index, Ok((new_cfgs, new_specs)))
        };
        let lowered: Vec<_> = match self.pool.as_ref() {
            Some(pool) => pool.install(|| to_lower.into_par_iter().map(lower).collect()),
            None => to_lower.into_iter().map(lower).collect(),
        };

        for (index, outcome) in lowered {
            let (fid, cfgs, specs) = &mut loaded[index];
            let fid = *fid;
            match outcome {
                Err(incomplete) => {
                    if let Some(rec) = self.files.get_mut(&fid) {
                        rec.parse_incomplete.extend(incomplete);
                    }
                }
                Ok((new_cfgs, new_specs)) => {
                    if let Some(new_cfgs) = new_cfgs {
                        if keep {
                            let bytes = estimate_cfgs_bytes(&new_cfgs);
                            self.artifacts.insert(
                                ArtifactKey::Cfgs(fid),
                                CachedArtifact::Cfgs(Arc::clone(&new_cfgs)),
                                bytes,
                            );
                        }
                        *cfgs = Some(new_cfgs);
                    }
                    if let Some(new_specs) = new_specs {
                        if keep {
                            let bytes = estimate_raw_specs_bytes(&new_specs);
                            self.artifacts.insert(
                                ArtifactKey::RawSpecs(fid),
                                CachedArtifact::RawSpecs(Arc::clone(&new_specs)),
                                bytes,
                            );
                        }
                        *specs = Some(new_specs);
                    }
                }
            }
        }
        loaded
    }

    /// Adds lost taint to the solved Python rules. Each rule's cache remembers what the functions
    /// passed on, so only the files an edit can have changed are loaded, a batch at a time.
    #[allow(clippy::too_many_arguments)]
    fn find_py_lost_taint(
        &mut self,
        solved: &mut [SolvedRule],
        dirty_files: &BTreeSet<FileId>,
        fresh_cfgs: &FxHashMap<FileId, Arc<FileCfgs>>,
        fresh_raw_specs: &FxHashMap<FileId, Arc<RuleSpecs>>,
        source: &dyn WorkspaceSource,
        rule_name_by_id: &FxHashMap<RuleId, String>,
        match_limits: &MatchLimits,
        limits: &TaintLimits<'_>,
    ) {
        // Set aside while loading files borrows the engine.
        let model = std::mem::take(&mut self.program_model);
        let library_models =
            std::mem::replace(&mut self.library_models_py, LibraryModelCatalog::empty());
        let mut passes: Vec<(RuleId, LostTaintPass<'_>)> = solved
            .iter_mut()
            .map(|(_, rule_id, cache, ..)| {
                let pass = cache.lost_taint_pass(&model, &library_models, *limits, dirty_files);
                (*rule_id, pass)
            })
            .collect();
        let scope: BTreeSet<FuncId> = passes
            .iter()
            .flat_map(|(_, pass)| pass.scope().iter().copied())
            .collect();
        for batch in callee_first_file_batches(&model, &scope, TWO_PASS_CFG_THRESHOLD) {
            loop {
                let files: BTreeSet<FileId> = passes
                    .iter()
                    .flat_map(|(_, pass)| pass.files_to_visit(&batch))
                    .collect();
                if files.is_empty() || limits.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    break;
                }
                let loaded = self.load_py_files(
                    &files,
                    fresh_cfgs,
                    fresh_raw_specs,
                    source,
                    rule_name_by_id,
                    match_limits,
                    limits.cancel,
                    false,
                );
                let raw_specs: FxHashMap<FileId, Vec<RawSpecMatch>> = loaded
                    .iter()
                    .filter_map(|(fid, _, specs)| {
                        let flat = specs.as_ref()?.values().flatten().copied().collect();
                        Some((*fid, flat))
                    })
                    .collect();
                let raw_specs = raw_specs.iter().map(|(&f, s)| (f, s.as_slice())).collect();
                let cfgs = loaded
                    .iter()
                    .filter_map(|(fid, cfgs, _)| Some((*fid, cfgs.as_deref()?)));
                visit_lost_batch(&mut passes, &model, cfgs, &raw_specs, self.pool.as_ref());
                for (_, pass) in &mut passes {
                    pass.skip(&files);
                }
            }
        }
        for ((_, _, cache, output, _), (_, pass)) in solved.iter_mut().zip(passes) {
            output.incomplete.extend(cache.keep_lost_taint(pass));
        }
        self.program_model = model;
        self.library_models_py = library_models;
    }

    /// The index files a project-wide missing-metadata gap under its lowest `FileId`. A cold
    /// scan numbers files in path order, which resident ids do not follow: use the first path.
    fn attribute_project_gap(&self, model: &mut ProgramModel, fids: &[FileId]) {
        let Some(&first) = fids.iter().min_by_key(|fid| &self.files[*fid].rel_path) else {
            return;
        };
        for site in &mut model.incomplete {
            if site.code == IncompleteCode::MissingBuildMetadata {
                site.file = first;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn solve_c_family_taint(
        &mut self,
        lang: LanguageId,
        fresh_cfgs: &FxHashMap<FileId, Arc<FileCfgs>>,
        fresh_bound_specs: &FxHashMap<FileId, Arc<BoundSpecsMap>>,
        solve_extra_ids: &FxHashMap<String, FileId>,
        disk_root_ref: Option<&Path>,
        is_in_memory: bool,
        taint_limits: &TaintLimits<'_>,
        match_limits: &MatchLimits,
        source: &dyn WorkspaceSource,
        stats: &mut EngineStats,
    ) {
        let is_cpp = lang == LanguageId::Cpp;
        self.lost_taint_skipped.remove(&lang);
        let max_file_bytes = self.config.max_file_bytes;
        let file_timeout = self.config.file_timeout;
        let cancel = taint_limits.cancel;
        let fids: Vec<FileId> = self
            .files
            .iter()
            .filter(|(_, r)| {
                r.analyzed_in(lang)
                    && if is_cpp {
                        r.cpp_summary.is_some()
                    } else {
                        r.c_summary.is_some()
                    }
            })
            .map(|(&fid, _)| fid)
            .collect();

        if is_cpp {
            self.cached_cpp_findings.clear();
            self.cached_cpp_incomplete.clear();
        } else {
            self.cached_c_findings.clear();
            self.cached_c_incomplete.clear();
        }
        if fids.is_empty() {
            if is_cpp {
                self.cpp_program_model = ProgramModel::default();
            } else {
                self.c_program_model = ProgramModel::default();
            }
            return;
        }

        let mut transient_cfgs: FxHashMap<FileId, FileCfgs> = FxHashMap::default();
        let mut transient_bound: FxHashMap<FileId, BoundSpecsMap> = FxHashMap::default();
        let mut transient_summaries: Vec<IndexedFileSummary> = Vec::new();
        let mut rule_ids_set: BTreeSet<RuleId> = BTreeSet::new();
        let mut out_incomplete: Vec<HeaderIncompleteRecord> = Vec::new();

        for &fid in &fids {
            if self.cancelled() {
                break;
            }
            // A header analyzed in both languages has no cached CFGs: the cache is per file.
            let two_views = self.files[&fid].secondary_language.is_some();
            let mut cfgs_opt = fresh_cfgs.get(&fid).cloned().or_else(|| {
                match self.artifacts.get(&ArtifactKey::Cfgs(fid)) {
                    Some(CachedArtifact::Cfgs(c)) => Some(Arc::clone(c)),
                    _ => None,
                }
            });
            let mut bound_opt = fresh_bound_specs.get(&fid).cloned().or_else(|| {
                match self.artifacts.get(&ArtifactKey::BoundSpecs(fid)) {
                    Some(CachedArtifact::BoundSpecs(b)) => Some(Arc::clone(b)),
                    _ => None,
                }
            });
            let rel_path = self.files[&fid].rel_path.clone();
            let mut local_header_rels = self.files[&fid].local_header_rels.clone();
            let mut rule_ids = self.files[&fid].c_rule_ids.clone();
            let mut summary_opt = if is_cpp {
                self.files[&fid]
                    .cpp_summary
                    .clone()
                    .map(IndexedFileSummary::Cpp)
            } else {
                self.files[&fid]
                    .c_summary
                    .clone()
                    .map(IndexedFileSummary::C)
            };

            if (cfgs_opt.is_none() || bound_opt.is_none())
                && let Some(text) = self.load_text_cached(fid, &rel_path, source, max_file_bytes)
            {
                let tu_abs = if is_in_memory {
                    disk_root_ref.map(|d| d.join(&rel_path))
                } else {
                    source
                        .abs_path(&rel_path)
                        .or_else(|| disk_root_ref.map(|d| d.join(&rel_path)))
                };
                let tu_preproc_cfg = match (self.c_build_metadata.as_ref(), tu_abs.as_deref()) {
                    (Some(meta), Some(abs)) => meta.preproc_config_for(abs),
                    (Some(meta), None) => meta.preproc_config_for(Path::new(&rel_path)),
                    _ => octo_lang::PreprocConfig::default(),
                };
                let own_limits = ParseLimits {
                    max_syntax_depth: self.config.max_syntax_depth,
                    max_syntax_nodes: self.config.max_syntax_nodes,
                    deadline: file_timeout.and_then(|d| std::time::Instant::now().checked_add(d)),
                    cancel,
                };
                let lowered_exp = if is_cpp {
                    preprocess_and_lower_cpp_file(
                        fid,
                        tu_abs.as_deref(),
                        Arc::clone(&text),
                        &tu_preproc_cfg,
                        &own_limits,
                    )
                } else {
                    preprocess_and_lower_c_file(
                        fid,
                        tu_abs.as_deref(),
                        Arc::clone(&text),
                        &tu_preproc_cfg,
                        &own_limits,
                    )
                };
                if lowered_exp.timed_out {
                    for site in lowered_exp.incomplete {
                        out_incomplete.push(HeaderIncompleteRecord {
                            rel_path: rel_path.clone(),
                            span: site.span,
                            code: site.code,
                            rule: site.rule,
                        });
                    }
                } else {
                    let tu_parent = tu_abs.as_deref().and_then(Path::parent);
                    local_header_rels.clear();
                    for hdr in lowered_exp.included_headers {
                        let hrel = compute_header_rel_path(&hdr.path, disk_root_ref, tu_parent);
                        local_header_rels.insert(hdr.file_id, hrel);
                    }
                    let exp_match = match_file_with_mode(
                        &self.compiled,
                        &lowered_exp.ast,
                        fid,
                        match_limits,
                        Some(RuleMode::Taint),
                        own_limits.deadline,
                        cancel,
                    );
                    let (mut file_cfgs, bmap) = if is_cpp {
                        let local_types = extract_cpp_known_types(&lowered_exp.ast);
                        let (file_cfgs, mut new_summary) = lower_cpp_file_and_extract_summary(
                            fid,
                            &rel_path,
                            &lowered_exp.ast,
                            &local_types,
                            &lowered_exp.include_facts,
                        );
                        let (bmap, rids) = bind_tu_taint_specs(
                            &file_cfgs,
                            &lowered_exp.ast,
                            &exp_match.raw_taint_specs,
                            &exp_match.indirect_sink_hints,
                            &mut new_summary.matched_indirect_sites,
                        );
                        rule_ids = rids;
                        summary_opt = Some(IndexedFileSummary::Cpp(new_summary));
                        (file_cfgs, bmap)
                    } else {
                        let file_cfgs = lower_file_to_cfgs(&lowered_exp.ast, fid);
                        let mut new_summary = extract_c_file_index_summary(
                            fid,
                            &rel_path,
                            &lowered_exp.ast,
                            &file_cfgs,
                            &lowered_exp.include_facts,
                        );
                        let (bmap, rids) = bind_tu_taint_specs(
                            &file_cfgs,
                            &lowered_exp.ast,
                            &exp_match.raw_taint_specs,
                            &exp_match.indirect_sink_hints,
                            &mut new_summary.matched_indirect_sites,
                        );
                        rule_ids = rids;
                        summary_opt = Some(IndexedFileSummary::C(new_summary));
                        (file_cfgs, bmap)
                    };
                    file_cfgs.drop_symbols();
                    let cfgs_arc = Arc::new(file_cfgs);
                    let b_arc = Arc::new(bmap);
                    let cbytes = estimate_cfgs_bytes(&cfgs_arc);
                    let bbytes = estimate_bound_specs_bytes(&b_arc);
                    if !two_views {
                        self.artifacts.insert(
                            ArtifactKey::Cfgs(fid),
                            CachedArtifact::Cfgs(Arc::clone(&cfgs_arc)),
                            cbytes,
                        );
                        self.artifacts.insert(
                            ArtifactKey::BoundSpecs(fid),
                            CachedArtifact::BoundSpecs(Arc::clone(&b_arc)),
                            bbytes,
                        );
                    }
                    cfgs_opt = Some(cfgs_arc);
                    bound_opt = Some(b_arc);
                }
                drop(lowered_exp.ast);
            }

            if let (Some(cfgs_arc), Some(bound_arc), Some(mut summary)) =
                (cfgs_opt, bound_opt, summary_opt)
            {
                let mut cfgs_owned = (*cfgs_arc).clone();
                let mut bound_owned = (*bound_arc).clone();
                let resolve_fid = |rel: &str, fallback: FileId| -> FileId {
                    self.path_to_id
                        .get(rel)
                        .copied()
                        .or_else(|| solve_extra_ids.get(rel).copied())
                        .unwrap_or(fallback)
                };
                remap_tu_headers(
                    &local_header_rels,
                    &mut cfgs_owned,
                    |f| match &mut summary {
                        IndexedFileSummary::C(s) => s.remap_files(f),
                        IndexedFileSummary::Cpp(s) => s.remap_files(f),
                        _ => {}
                    },
                    &mut bound_owned,
                    &resolve_fid,
                );
                rule_ids_set.extend(rule_ids);
                transient_cfgs.insert(fid, cfgs_owned);
                transient_bound.insert(fid, bound_owned);
                transient_summaries.push(summary);
            }
        }

        let (has_meta, probed_missing) = self
            .c_build_metadata
            .as_ref()
            .map(|m| (m.has_metadata_or_overrides, m.probed_missing_paths.clone()))
            .unwrap_or((false, BTreeSet::new()));
        let mut probe = SourceProbe { source };
        let model = if is_cpp {
            let cfg = CppIndexConfig {
                max_polymorphic_targets: self.config.max_polymorphic_targets,
                has_build_metadata_or_overrides: has_meta,
                probe_build_metadata: false,
                probed_missing_paths: probed_missing,
            };
            ProgramIndex::cpp_only(cfg).build_program_model(
                LanguageId::Cpp,
                &transient_summaries,
                &mut probe,
            )
        } else {
            let cfg = CIndexConfig {
                max_polymorphic_targets: self.config.max_polymorphic_targets,
                has_build_metadata_or_overrides: has_meta,
                probe_build_metadata: false,
                probed_missing_paths: probed_missing,
            };
            ProgramIndex::c_only(cfg).build_program_model(
                LanguageId::C,
                &transient_summaries,
                &mut probe,
            )
        };
        stats.index_rebuilds += 1;
        let mut model = model;
        self.attribute_project_gap(&mut model, &fids);

        let mut file_paths_all: FxHashMap<FileId, String> = self
            .files
            .iter()
            .map(|(&fid, r)| (fid, r.rel_path.clone()))
            .collect();
        for (rel, &fid) in solve_extra_ids {
            file_paths_all.insert(fid, rel.clone());
        }

        for site in &model.incomplete {
            let rel_path = file_paths_all.get(&site.file).cloned().unwrap_or_default();
            out_incomplete.push(HeaderIncompleteRecord {
                rel_path,
                span: site.span,
                code: site.code,
                rule: site.rule,
            });
        }

        let mut cfg_map: BTreeMap<FuncId, &FunctionCfg> = BTreeMap::new();
        let mut bound_by_rule: BTreeMap<RuleId, BTreeMap<FuncId, &BoundTaintSpecs>> =
            BTreeMap::new();
        for &fid in &fids {
            if let (Some(cfgs), Some(bmap)) = (transient_cfgs.get(&fid), transient_bound.get(&fid))
            {
                for cfg in &cfgs.cfgs {
                    if let Some(func_id) = model.func_id(fid, cfg.callable) {
                        cfg_map.insert(func_id, cfg);
                        for (&(cid, rid), bs) in bmap {
                            if cid == cfg.callable {
                                bound_by_rule.entry(rid).or_default().insert(func_id, bs);
                            }
                        }
                    }
                }
            }
        }
        let rule_meta_by_id: FxHashMap<RuleId, &CompiledRuleMeta> =
            self.rule_meta_by_name.values().map(|m| (m.id, m)).collect();
        let empty_raw_specs: BTreeMap<FileId, &[RawSpecMatch]> = BTreeMap::new();
        let file_texts_map: BTreeMap<FileId, &str> = BTreeMap::new();
        let empty_bound: BTreeMap<FuncId, &BoundTaintSpecs> = BTreeMap::new();
        let outputs: Vec<InterprocOutput> = rule_ids_set
            .into_iter()
            .map(|rid| {
                let prebound = bound_by_rule.get(&rid).unwrap_or(&empty_bound);
                solve_taint_rule_with_bound_specs(
                    &model,
                    &cfg_map,
                    prebound,
                    &empty_raw_specs,
                    &file_texts_map,
                    rid,
                    &self.library_models_c,
                    taint_limits,
                )
            })
            .collect();
        if outputs.iter().any(|o| o.lost_taint_skipped) {
            self.lost_taint_skipped.insert(lang);
        }
        let (findings, incs) =
            collect_interproc_raw_findings(outputs, &rule_meta_by_id, &file_paths_all);
        for site in incs {
            let rel_path = file_paths_all.get(&site.file).cloned().unwrap_or_default();
            out_incomplete.push(HeaderIncompleteRecord {
                rel_path,
                span: site.span,
                code: site.code,
                rule: site.rule,
            });
        }

        if is_cpp {
            self.cpp_program_model = model;
            self.cached_cpp_findings = findings;
            self.cached_cpp_incomplete = out_incomplete;
        } else {
            self.c_program_model = model;
            self.cached_c_findings = findings;
            self.cached_c_incomplete = out_incomplete;
        }
    }

    fn load_text_cached(
        &mut self,
        fid: FileId,
        rel_path: &str,
        source: &dyn WorkspaceSource,
        max_bytes: u64,
    ) -> Option<Arc<str>> {
        if let Some(CachedArtifact::Text(t)) = self.artifacts.get(&ArtifactKey::Text(fid)) {
            return Some(Arc::clone(t));
        }
        let Ok(Some(text)) = source.read_file(rel_path, max_bytes) else {
            self.reread_failed = true;
            return None;
        };
        let bytes = text.len();
        self.artifacts.insert(
            ArtifactKey::Text(fid),
            CachedArtifact::Text(Arc::clone(&text)),
            bytes,
        );
        Some(text)
    }

    fn materialize_report(
        &mut self,
        source: &dyn WorkspaceSource,
        mut stats: EngineStats,
    ) -> RevisionResult {
        let mut all_findings: Vec<RawFinding> = Vec::new();
        let mut all_incomplete = IncompleteCollector::new();
        let mut file_paths: FxHashMap<FileId, String> = FxHashMap::default();
        let mut header_abs_by_id: FxHashMap<FileId, PathBuf> = FxHashMap::default();
        let mut needed_texts: BTreeSet<FileId> = BTreeSet::new();

        // Assign canonical FileIds for any `#include`d headers or build metadata error files
        // not already tracked as target files (matches `scan.rs`).
        let mut extra_paths: BTreeSet<String> = BTreeSet::new();
        let disk_root = source
            .root_dir()
            .or_else(|| self.shadow_dir.as_ref().map(ShadowWorkspaceDir::path));
        for rec in self.files.values() {
            for rel in rec.local_header_rels.values() {
                if !self.path_to_id.contains_key(rel) {
                    extra_paths.insert(rel.clone());
                }
            }
            for hi in &rec.header_incomplete {
                if !self.path_to_id.contains_key(&hi.rel_path) {
                    extra_paths.insert(hi.rel_path.clone());
                }
            }
        }
        let mut metadata_error_rels: Vec<String> = Vec::new();
        let c_errors = self
            .c_build_metadata
            .iter()
            .flat_map(|meta| &meta.metadata_errors);
        for (err_path, _err_msg) in c_errors.chain(&self.go_metadata_errors) {
            let rel = compute_header_rel_path(err_path, disk_root, disk_root);
            if !self.path_to_id.contains_key(&rel) {
                extra_paths.insert(rel.clone());
            }
            metadata_error_rels.push(rel);
        }
        let extra_id_base = self.next_file_id + self.skipped_paths.len() as u32;
        let mut canonical_extra_ids: FxHashMap<String, FileId> = FxHashMap::default();
        for (idx, rel) in extra_paths.into_iter().enumerate() {
            let fid = FileId(extra_id_base + idx as u32);
            file_paths.insert(fid, rel.clone());
            canonical_extra_ids.insert(rel, fid);
        }
        let resolve_fid = |rel: &str, fallback: FileId| -> FileId {
            self.path_to_id
                .get(rel)
                .copied()
                .or_else(|| canonical_extra_ids.get(rel).copied())
                .unwrap_or(fallback)
        };

        for (&fid, rec) in &self.files {
            file_paths.insert(fid, rec.rel_path.clone());
            for (hrel, habs) in &rec.header_abs_paths {
                let hfid = resolve_fid(hrel, fid);
                header_abs_by_id.entry(hfid).or_insert_with(|| habs.clone());
            }
            record_incomplete(
                &mut all_incomplete,
                rec.parse_incomplete.iter().copied(),
                false,
            );
            record_incomplete(
                &mut all_incomplete,
                rec.match_incomplete.iter().copied(),
                false,
            );
            if rec.too_many_names {
                all_incomplete.record(IncompleteSiteKey::new(
                    fid,
                    ByteSpan::new(0, 0),
                    IncompleteCode::ImportedNameBudgetExceeded,
                    None,
                ));
            }
            for hi in &rec.header_incomplete {
                let hfid = resolve_fid(&hi.rel_path, fid);
                all_incomplete.record(IncompleteSiteKey::new(hfid, hi.span, hi.code, hi.rule));
            }

            for (rule_name, hits) in &rec.structural_matches {
                if let Some(meta) = self.rule_meta_by_name.get(rule_name) {
                    for m in hits {
                        needed_texts.insert(m.file);
                        all_findings.push(RawFinding {
                            rule_id: meta.id,
                            rule_name: meta.rule_id.clone(),
                            severity: meta.severity,
                            message: meta.message.clone(),
                            file: m.file,
                            rel_path: rec.rel_path.clone(),
                            span: m.span,
                            trace: Vec::new(),
                        });
                    }
                }
            }
        }
        for rel in metadata_error_rels {
            let mfid = resolve_fid(&rel, FileId(0));
            all_incomplete.record(IncompleteSiteKey::new(
                mfid,
                ByteSpan::new(0, 0),
                IncompleteCode::BuildMetadataError,
                None,
            ));
        }

        let spec_spans_by_file: FxHashMap<FileId, Vec<ByteSpan>> = self
            .files
            .iter()
            .filter_map(|(&fid, rec)| {
                if rec.effective_language != LanguageId::Python {
                    return None;
                }
                let spans: Vec<ByteSpan> = rec
                    .spec_match_spans
                    .values()
                    .flat_map(|v| v.iter().copied())
                    .collect();
                if spans.is_empty() {
                    None
                } else {
                    Some((fid, spans))
                }
            })
            .collect();
        record_incomplete(
            &mut all_incomplete,
            filter_spec_covered_incomplete(
                self.program_model.incomplete.iter().copied(),
                &spec_spans_by_file,
            ),
            false,
        );

        for incs in self.cached_taint_incomplete.values() {
            record_incomplete(&mut all_incomplete, incs.iter().copied(), false);
        }
        record_incomplete(
            &mut all_incomplete,
            self.cached_go_incomplete.iter().copied(),
            false,
        );
        for rec in self
            .cached_c_incomplete
            .iter()
            .chain(self.cached_cpp_incomplete.iter())
        {
            let fid = resolve_fid(&rec.rel_path, FileId(0));
            all_incomplete.record(IncompleteSiteKey::new(fid, rec.span, rec.code, rec.rule));
        }
        for findings in self
            .cached_taint_findings
            .values()
            .map(Vec::as_slice)
            .chain(std::iter::once(self.cached_go_findings.as_slice()))
        {
            for f in findings {
                needed_texts.insert(f.file);
                for step in &f.trace {
                    needed_texts.insert(step.file);
                }
                all_findings.push(f.clone());
            }
        }
        for f in self
            .cached_c_findings
            .iter()
            .chain(self.cached_cpp_findings.iter())
        {
            let mut resolved = f.clone();
            resolved.file = resolve_fid(&resolved.rel_path, resolved.file);
            needed_texts.insert(resolved.file);
            for step in &mut resolved.trace {
                step.file = resolve_fid(&step.rel_path, step.file);
                needed_texts.insert(step.file);
            }
            all_findings.push(resolved);
        }

        // Load source text on demand only for files referenced by findings or traces (ADR 0005).
        let mut text_store: FxHashMap<FileId, Arc<str>> = FxHashMap::default();
        let max_bytes = self.config.max_file_bytes;
        for fid in needed_texts {
            let Some(rel_path) = file_paths.get(&fid).cloned() else {
                continue;
            };
            // Only scan targets are re-read when they change, and the ids of other files are
            // reassigned each revision: never cache the text of an included non-target.
            if !self.files.contains_key(&fid) {
                let text = match header_abs_by_id.get(&fid) {
                    Some(abs) => crate::scan::read_bounded_utf8(abs, max_bytes)
                        .ok()
                        .flatten()
                        .map(Arc::<str>::from),
                    None => source.read_file(&rel_path, max_bytes).ok().flatten(),
                };
                match text {
                    Some(text) => {
                        text_store.insert(fid, text);
                    }
                    None => self.reread_failed = true,
                }
                continue;
            }
            if let Some(CachedArtifact::Text(t)) = self.artifacts.peek(&ArtifactKey::Text(fid)) {
                text_store.insert(fid, Arc::clone(t));
                continue;
            }
            if let Some(text) = self.load_text_cached(fid, &rel_path, source, max_bytes) {
                text_store.insert(fid, text);
            }
        }

        // Populate collapsed trace snippets matching cold `scan.rs`.
        hydrate_trace_snippets(&mut all_findings, &text_store);

        // Record skipped vendor/site-packages/testdata/system-header exclusions as SkippedScope.
        let mut skipped_collector = IncompleteCollector::new();
        for (next_skip_id, rel) in (self.next_file_id..).zip(self.skipped_paths.iter()) {
            let sfid = FileId(next_skip_id);
            file_paths.insert(sfid, rel.clone());
            skipped_collector.record(IncompleteSiteKey::new(
                sfid,
                ByteSpan::new(0, 0),
                IncompleteCode::ExcludedByIgnoreOrVendor,
                None,
            ));
        }

        let rule_meta = self.compiled.rules();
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
        let mut grammar_versions = BTreeMap::new();
        for &lang in self.compiled.active_languages() {
            grammar_versions.insert(
                lang.as_tag().to_string(),
                self.host.grammar_abi_version(lang),
            );
        }
        let header = ReportHeader {
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            grammar_versions,
            rule_count: self.compiled.rule_count(),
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
        let python_skipped = !(self.config.report_lost_taint || self.config.strict_complete)
            && self
                .taint_caches
                .values()
                .any(|cache| cache.has_source_and_sink(&self.program_model));
        report
            .completeness
            .note_lost_taint_skipped(python_skipped || !self.lost_taint_skipped.is_empty());
        let exit_code = classify_exit_code(&report, self.config.strict_complete);

        let (hits, misses, evictions) = self.artifacts.drain_stats();
        stats.cache_hits += hits;
        stats.cache_misses += misses;
        stats.cache_evictions += evictions;
        stats.cache_bytes = self.artifacts.current_bytes();
        stats.cache_entries = self.artifacts.len();

        RevisionResult {
            report,
            exit_code,
            stats,
            aborted: None,
        }
    }

    fn intern_file_id(&mut self, rel_path: &str) -> FileId {
        if let Some(&fid) = self.path_to_id.get(rel_path) {
            return fid;
        }
        let fid = FileId(self.next_file_id);
        self.next_file_id += 1;
        let lang = language_for_path(Path::new(rel_path)).unwrap_or(LanguageId::Python);
        self.path_to_id.insert(rel_path.to_string(), fid);
        self.files.insert(
            fid,
            FileRecord {
                rel_path: rel_path.to_string(),
                language: lang,
                effective_language: lang,
                secondary_language: None,
                inactive: false,
                c_facts: None,
                digest: None,
                go_active: true,
                parse_incomplete: Vec::new(),
                match_incomplete: Vec::new(),
                header_incomplete: Vec::new(),
                header_abs_paths: Vec::new(),
                included_headers: BTreeSet::new(),
                missing_includes: BTreeSet::new(),
                local_header_rels: FxHashMap::default(),
                structural_matches: BTreeMap::new(),
                spec_match_spans: BTreeMap::new(),
                imports: None,
                followed: FollowedNames::default(),
                too_many_names: false,
                py_summary: None,
                py_rule_endpoints: None,
                go_summary: None,
                c_summary: None,
                cpp_summary: None,
                c_rule_ids: BTreeSet::new(),
                span_map: None,
            },
        );
        fid
    }

    fn should_skip_or_ignore(&mut self, rel_path: &str) -> bool {
        let p = Path::new(rel_path);
        if let Some(parent) = p.parent() {
            for ancestor in parent.ancestors() {
                if ancestor.as_os_str().is_empty() {
                    continue;
                }
                if let Some(is_git) = classify_excluded_dir(ancestor, self.config.include_tests) {
                    if !is_git {
                        self.skipped_paths.insert(normalize_slashes(ancestor));
                    }
                    return true;
                }
            }
        }
        if is_default_excluded_file(p, self.config.include_tests) {
            self.skipped_paths.insert(rel_path.to_string());
            return true;
        }
        if let Some(inc) = &self.include_set
            && !inc.is_match(rel_path)
        {
            return true;
        }
        if let Some(exc) = &self.exclude_set
            && exc.is_match(rel_path)
        {
            return true;
        }
        false
    }
}
