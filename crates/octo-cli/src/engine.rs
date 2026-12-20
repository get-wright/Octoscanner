//! Handwritten 5-stage incremental workspace engine (ADR 0005).
//!
//! Coordinates parsing/lowering, structural matching, program indexing, interprocedural
//! taint solving, and report rendering across incremental source, rule, and metadata
//! revisions while preserving exact equivalence with cold `octoscanner scan`.
//!
//! Uses zero `salsa` and zero OS-watcher dependencies (ADR 0004, ADR 0005); OS filesystem
//! watching plugs in behind [`FileWatchAdapter`] (Ticket 08 / `#9`).

use crate::scan::{
    build_glob_set, classify_excluded_dir, filter_spec_covered_incomplete, hydrate_trace_snippets,
    is_default_excluded_file, language_for_path, local_taint_finding_to_raw, normalize_slashes,
    record_incomplete,
};
use octo_core::{
    ByteSpan, ExitCode, FileCfgs, FileId, FuncId, FunctionCfg, IncompleteCode, IncompleteCollector,
    IncompleteSiteKey, LanguageId, PathExistenceProbe, ProgramModel, RawFinding, RawSpecMatch,
    RawTraceStep, ReportHeader, RuleConfigError, RuleDescriptor, RuleId, RuleMode, ScanReport,
    build_scan_report, classify_exit_code,
};
use octo_lang::{
    FileIndexSummary, LanguageRegistry, ParseLimits, PythonIndexConfig, PythonIndexState,
    build_program_model_with_state, extract_file_index_summary, lower_file_to_cfgs,
    normalize_rel_path, parse_and_lower_file_with_limits,
};
use octo_match::{
    CompiledRuleMeta, CompiledRuleSet, MatchLimits, RuleSource, StructuralMatch, compile_rules,
    match_file_with_control,
};
use octo_taint::{
    FileSpanMap, IncrementalRuleCache, IncrementalSolveInput, LibraryModelCatalog, TaintLimits,
    analyze_local_taint, solve_taint_rule_incremental,
};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;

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
    fn list_files(&self) -> Vec<String>;

    /// Checks whether a normalized relative path exists for `ProgramIndex` probing.
    fn path_exists(&self, rel_path: &str) -> bool;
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

    fn list_files(&self) -> Vec<String> {
        self.all_paths()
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

    /// Mutates cached values in place and adjusts tracked byte estimates via `size_fn`.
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
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
enum ArtifactKey {
    Text(FileId),
    Cfgs(FileId),
    RawSpecs(FileId),
}

enum CachedArtifact {
    Text(Arc<str>),
    Cfgs(Arc<FileCfgs>),
    RawSpecs(Arc<BTreeMap<String, Vec<RawSpecMatch>>>),
}

fn estimate_cfgs_bytes(cfgs: &FileCfgs) -> usize {
    let mut bytes = 64;
    for cfg in &cfgs.cfgs {
        bytes += 128 + cfg.params.len() * 8 + cfg.edges.len() * 16 + cfg.live_out.len() * 16;
        for bb in &cfg.blocks {
            bytes += 64 + bb.instrs.len() * 96;
        }
    }
    bytes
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
    pub cache: CacheConfig,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            include: Vec::new(),
            exclude: Vec::new(),
            include_tests: false,
            strict_complete: false,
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
            cache: CacheConfig::default(),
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
}

/// Structured error returned when a mid-watch rule or metadata edit fails validation.
/// Resident state inside [`WorkspaceEngine`] remains untouched and valid.
#[derive(Clone, Debug)]
pub enum EngineUpdateError {
    InvalidRules(Vec<RuleConfigError>),
    InvalidMetadata(String),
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

struct FileRecord {
    rel_path: String,
    language: LanguageId,
    digest: Option<ContentDigest>,
    /// Parse + match incomplete sites (independent of `ProgramIndex` and taint solving).
    parse_incomplete: Vec<IncompleteSiteKey>,
    match_incomplete: Vec<IncompleteSiteKey>,
    /// Per-rule structural matches keyed by stable rule name.
    structural_matches: BTreeMap<String, Vec<StructuralMatch>>,
    /// Compact matched taint-spec spans per rule name so spec-covered precision-gap filtering
    /// stays identical to cold `octoscanner scan` even when `RawSpecs` are evicted from cache.
    spec_match_spans: BTreeMap<String, Vec<ByteSpan>>,
    /// Lightweight per-file Python index summary (kept resident for incremental `ProgramIndex`).
    py_summary: Option<FileIndexSummary>,
    /// Per-file span table for Early Cutoff #2 span materialization (ADR 0005).
    span_map: Option<FileSpanMap>,
    /// Cached local taint results for non-Python files (e.g. Go) keyed by rule name.
    local_taint_findings: Vec<RawFinding>,
    local_taint_incomplete: Vec<IncompleteSiteKey>,
}

struct ParsedFileUpdate {
    fid: FileId,
    digest: ContentDigest,
    text: Arc<str>,
    parse_incomplete: Vec<IncompleteSiteKey>,
    match_incomplete: Vec<IncompleteSiteKey>,
    structural_matches: BTreeMap<String, Vec<StructuralMatch>>,
    raw_specs: Option<Arc<BTreeMap<String, Vec<RawSpecMatch>>>>,
    py_summary: Option<FileIndexSummary>,
    span_map: Option<FileSpanMap>,
    cfgs: Option<Arc<FileCfgs>>,
    local_taint_findings: Vec<RawFinding>,
    local_taint_incomplete: Vec<IncompleteSiteKey>,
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

// =============================================================================
// WorkspaceEngine (5-stage handwritten incremental coordinator)
// =============================================================================

/// Resident in-memory 5-stage incremental scanner coordinator (ADR 0005).
pub struct WorkspaceEngine {
    config: EngineConfig,
    include_set: Option<globset::GlobSet>,
    exclude_set: Option<globset::GlobSet>,
    host: LanguageRegistry,
    compiled: CompiledRuleSet,
    rule_meta_by_name: BTreeMap<String, CompiledRuleMeta>,
    library_models_py: LibraryModelCatalog,
    library_models_empty: LibraryModelCatalog,
    next_file_id: u32,
    path_to_id: BTreeMap<String, FileId>,
    files: BTreeMap<FileId, FileRecord>,
    skipped_paths: BTreeSet<String>,
    artifacts: ByteLruCache<ArtifactKey, CachedArtifact>,
    program_model: ProgramModel,
    python_index_state: Option<PythonIndexState>,
    taint_caches: BTreeMap<String, IncrementalRuleCache>,
    cached_taint_findings: BTreeMap<String, Vec<RawFinding>>,
    cached_taint_incomplete: BTreeMap<String, Vec<IncompleteSiteKey>>,
    last_result: Option<RevisionResult>,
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

        let rule_meta_by_name: BTreeMap<String, CompiledRuleMeta> = compiled
            .rules()
            .iter()
            .map(|r| (r.rule_id.clone(), r.clone()))
            .collect();
        let cache_cap = config.cache.max_bytes;

        let mut engine = Self {
            config,
            include_set,
            exclude_set,
            host,
            compiled,
            rule_meta_by_name,
            library_models_py: LibraryModelCatalog::default_python(),
            library_models_empty: LibraryModelCatalog::empty(),
            next_file_id: 0,
            path_to_id: BTreeMap::new(),
            files: BTreeMap::new(),
            skipped_paths: BTreeSet::new(),
            artifacts: ByteLruCache::new(cache_cap),
            program_model: ProgramModel::default(),
            python_index_state: None,
            taint_caches: BTreeMap::new(),
            cached_taint_findings: BTreeMap::new(),
            cached_taint_incomplete: BTreeMap::new(),
            last_result: None,
        };

        let mut stats = EngineStats::default();
        let all_paths = source.list_files();
        let mut dirty_files = BTreeSet::new();
        for raw_path in all_paths {
            let rel = normalize_rel_path(&raw_path);
            if engine.should_skip_or_ignore(&rel) {
                continue;
            }
            let Some(lang) = language_for_path(Path::new(&rel)) else {
                continue;
            };
            if !engine.compiled.active_languages().contains(&lang) {
                continue;
            }
            let fid = engine.intern_file_id(&rel);
            dirty_files.insert(fid);
        }

        let res = engine.run_revision(dirty_files, None, true, source, &mut stats);
        engine.last_result = Some(res);
        Ok(engine)
    }

    /// Returns the most recent [`RevisionResult`].
    pub fn last_result(&self) -> &RevisionResult {
        self.last_result
            .as_ref()
            .expect("WorkspaceEngine initialized")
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
        let mut overflow = false;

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
            let current_paths: BTreeSet<String> = source
                .list_files()
                .into_iter()
                .map(|p| normalize_rel_path(&p))
                .collect();
            let existing: BTreeSet<String> = self.path_to_id.keys().cloned().collect();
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

        // Check negative-existence path tracking (`probed_missing_paths`) for created/renamed files.
        for path in &added_paths {
            if self.program_model.probed_missing_paths.contains(path) {
                stats.shadowed_missing_path_invalidations += 1;
                structure_changed = true;
            }
        }

        // Apply deletions first (atomic with additions below).
        for rel in &deleted_paths {
            self.skipped_paths.remove(rel);
            if let Some(fid) = self.path_to_id.remove(rel) {
                self.files.remove(&fid);
                self.artifacts.remove(&ArtifactKey::Text(fid));
                self.artifacts.remove(&ArtifactKey::Cfgs(fid));
                self.artifacts.remove(&ArtifactKey::RawSpecs(fid));
                structure_changed = true;
            }
        }

        // Apply additions.
        for rel in &added_paths {
            if self.should_skip_or_ignore(rel) {
                continue;
            }
            let Some(lang) = language_for_path(Path::new(rel)) else {
                // Non-code file (e.g. pyproject.toml / setup.py) may still shadow probed_missing_paths.
                continue;
            };
            if !self.compiled.active_languages().contains(&lang) {
                continue;
            }
            let fid = self.intern_file_id(rel);
            dirty_files.insert(fid);
            structure_changed = true;
        }

        // Apply modifications (may include files that were previously skipped or newly active).
        for rel in &modified_paths {
            if self.should_skip_or_ignore(rel) {
                continue;
            }
            let Some(lang) = language_for_path(Path::new(rel)) else {
                continue;
            };
            if !self.compiled.active_languages().contains(&lang) {
                continue;
            }
            let fid = self.intern_file_id(rel);
            dirty_files.insert(fid);
        }

        let res = self.run_revision(dirty_files, None, structure_changed, source, &mut stats);
        self.last_result = Some(res.clone());
        res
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
            let res = self.materialize_report(source, stats);
            self.last_result = Some(res.clone());
            return Ok(res);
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
        if !newly_activated_langs.is_empty() {
            for raw_path in source.list_files() {
                let rel = normalize_rel_path(&raw_path);
                if self.should_skip_or_ignore(&rel) {
                    continue;
                }
                if let Some(lang) = language_for_path(Path::new(&rel))
                    && newly_activated_langs.contains(&lang)
                {
                    let fid = self.intern_file_id(&rel);
                    dirty_files.insert(fid);
                    structure_changed = true;
                }
            }
        }

        // Invalidate taint caches ONLY for the affected rules.
        for name in &affected_names {
            self.taint_caches.remove(name);
            self.cached_taint_findings.remove(name);
            self.cached_taint_incomplete.remove(name);
        }

        let res = self.run_revision(
            dirty_files,
            Some((&affected_names, &affected_ids)),
            structure_changed,
            source,
            &mut stats,
        );
        self.last_result = Some(res.clone());
        Ok(res)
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
            for (rule_name, hits) in &mut rec.structural_matches {
                if let Some(meta) = self.rule_meta_by_name.get(rule_name) {
                    for m in hits.iter_mut() {
                        m.rule_id = meta.id;
                    }
                }
            }
            remap_incomplete_sites(&mut rec.match_incomplete, old_to_new_id);
            remap_incomplete_sites(&mut rec.local_taint_incomplete, old_to_new_id);
            rec.local_taint_findings.retain_mut(|rf| {
                let Some(meta) = self.rule_meta_by_name.get(&rf.rule_name) else {
                    return false;
                };
                rf.rule_id = meta.id;
                rf.severity = meta.severity;
                rf.message = meta.message.clone();
                true
            });
        }

        let meta_by_name = &self.rule_meta_by_name;
        self.artifacts.mutate_values(|val| {
            if let CachedArtifact::RawSpecs(specs_arc) = val {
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
                return Some(estimate_raw_specs_bytes(map));
            }
            None
        });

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
        let res = self.run_revision(BTreeSet::new(), None, true, source, &mut stats);
        self.last_result = Some(res.clone());
        Ok(res)
    }

    /// Forces re-analysis of all files belonging to `langs` (e.g., after a valid language
    /// metadata edit to `go.mod`, `go.work`, `compile_commands.json`, or `compile_flags.txt`)
    /// so files are not skipped by unchanged source content digests.
    pub fn invalidate_metadata(
        &mut self,
        langs: &[LanguageId],
        source: &dyn WorkspaceSource,
    ) -> RevisionResult {
        let mut dirty_files = BTreeSet::new();
        for (&fid, rec) in &mut self.files {
            if langs.contains(&rec.language) {
                rec.digest = None;
                dirty_files.insert(fid);
            }
        }
        let mut stats = EngineStats::default();
        let res = self.run_revision(dirty_files, None, true, source, &mut stats);
        self.last_result = Some(res.clone());
        res
    }

    // -------------------------------------------------------------------------
    // Core 5-stage incremental pipeline
    // -------------------------------------------------------------------------

    fn reset_unreadable_file(&mut self, fid: FileId, code: IncompleteCode) {
        if let Some(rec_mut) = self.files.get_mut(&fid) {
            rec_mut.digest = None;
            rec_mut.parse_incomplete =
                vec![IncompleteSiteKey::new(fid, ByteSpan::new(0, 0), code, None)];
            rec_mut.match_incomplete.clear();
            rec_mut.structural_matches.clear();
            rec_mut.spec_match_spans.clear();
            rec_mut.py_summary = None;
            rec_mut.span_map = None;
            rec_mut.local_taint_findings.clear();
            rec_mut.local_taint_incomplete.clear();
        }
        self.artifacts.remove(&ArtifactKey::Text(fid));
        self.artifacts.remove(&ArtifactKey::Cfgs(fid));
        self.artifacts.remove(&ArtifactKey::RawSpecs(fid));
    }

    fn run_revision(
        &mut self,
        candidate_dirty_files: BTreeSet<FileId>,
        rule_subset: Option<(&BTreeSet<String>, &[RuleId])>,
        force_index_rebuild: bool,
        source: &dyn WorkspaceSource,
        stats: &mut EngineStats,
    ) -> RevisionResult {
        let file_timeout = self.config.file_timeout;
        let parse_limits = ParseLimits {
            max_syntax_depth: self.config.max_syntax_depth,
            max_syntax_nodes: self.config.max_syntax_nodes,
            deadline: file_timeout.and_then(|d| std::time::Instant::now().checked_add(d)),
            cancel: None,
        };
        let match_limits = MatchLimits {
            max_states: self.config.max_match_states,
        };
        let taint_limits = TaintLimits {
            max_cfg_iters: self.config.max_cfg_iters,
            max_scc_rounds: self.config.max_scc_rounds,
            max_shape_depth: self.config.max_shape_depth,
            max_polymorphic_targets: self.config.max_polymorphic_targets,
            max_trace_hops: self.config.max_trace_hops,
        };
        let has_taint_rules = self
            .compiled
            .rules()
            .iter()
            .any(|r| r.mode == RuleMode::Taint);

        let mut actually_dirty_files: BTreeSet<FileId> = BTreeSet::new();
        let mut need_index_rebuild = force_index_rebuild;
        let mut pending_file_patches: Vec<FileId> = Vec::new();
        let mut changed_span_maps: BTreeMap<FileId, (FileSpanMap, FileSpanMap)> = BTreeMap::new();
        let mut fresh_cfgs: FxHashMap<FileId, Arc<FileCfgs>> = FxHashMap::default();
        let mut fresh_raw_specs: FxHashMap<FileId, Arc<BTreeMap<String, Vec<RawSpecMatch>>>> =
            FxHashMap::default();

        // Stage 1-2: Re-parse, re-match, re-lower CFG, extract FileIndexSummary for changed files.
        // Always compare content digest (NEVER rely on empty tree-sitter `changed_ranges`).
        let mut files_to_process: Vec<(FileId, String, LanguageId, Arc<str>, ContentDigest)> =
            Vec::new();
        for fid in candidate_dirty_files {
            let Some(rec) = self.files.get(&fid) else {
                continue;
            };
            let rel_path = rec.rel_path.clone();
            let language = rec.language;
            let prev_digest = rec.digest;

            match source.read_file(&rel_path, self.config.max_file_bytes) {
                Ok(Some(text)) => {
                    let digest = ContentDigest::of_bytes(text.as_bytes());
                    if prev_digest == Some(digest) {
                        // Content identical; skip re-parse/re-match entirely.
                        continue;
                    }
                    files_to_process.push((fid, rel_path, language, text, digest));
                }
                Ok(None) => {
                    self.reset_unreadable_file(fid, IncompleteCode::FileSizeLimitExceeded);
                    need_index_rebuild = true;
                    actually_dirty_files.insert(fid);
                }
                Err(_) => {
                    self.reset_unreadable_file(fid, IncompleteCode::SourceReadError);
                    need_index_rebuild = true;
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
        let rule_meta_map = &self.rule_meta_by_name;
        let empty_models = &self.library_models_empty;
        let max_file_bytes = self.config.max_file_bytes;

        let parse_one = |(fid, rel_path, language, text, digest): (
            FileId,
            String,
            LanguageId,
            Arc<str>,
            ContentDigest,
        )| {
            let file_limits = ParseLimits {
                max_syntax_depth: parse_limits.max_syntax_depth,
                max_syntax_nodes: parse_limits.max_syntax_nodes,
                deadline: file_timeout.and_then(|d| std::time::Instant::now().checked_add(d)),
                cancel: None,
            };
            let lowered =
                parse_and_lower_file_with_limits(fid, language, Arc::clone(&text), &file_limits);
            let match_out = match_file_with_control(
                compiled_ref,
                &lowered.ast,
                fid,
                &match_limits,
                file_limits.deadline,
                None,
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
            let mut local_taint_findings = Vec::new();
            let mut local_taint_incomplete = Vec::new();
            let raw_specs = if has_taint_rules {
                Some(Arc::new(raw_specs_map))
            } else {
                None
            };

            if has_taint_rules && !lowered.timed_out {
                let cfgs = lower_file_to_cfgs(&lowered.ast, fid);
                if language == LanguageId::Python {
                    let summary = extract_file_index_summary(fid, &rel_path, &lowered.ast, &cfgs);
                    span_map = Some(FileSpanMap::from_file_cfgs(&cfgs));
                    py_summary = Some(summary);
                    cfgs_arc = Some(Arc::new(cfgs));
                } else {
                    let flat_specs: Vec<RawSpecMatch> = raw_specs
                        .as_deref()
                        .into_iter()
                        .flat_map(|m| m.values())
                        .flat_map(|v| v.iter().copied())
                        .collect();
                    let tout = analyze_local_taint(
                        &cfgs,
                        &lowered.ast,
                        &flat_specs,
                        empty_models,
                        &taint_limits,
                    );
                    local_taint_incomplete = tout.incomplete;
                    for tf in tout.findings {
                        if let Some(name) = rule_name_by_id.get(&tf.rule_id)
                            && let Some(meta) = rule_meta_map.get(name)
                        {
                            local_taint_findings
                                .push(local_taint_finding_to_raw(tf, meta, &rel_path));
                        }
                    }
                    cfgs_arc = Some(Arc::new(cfgs));
                }
            }

            // Drop NormalizedAst immediately after matching & lowering (ADR 0005).
            drop(lowered.ast);

            ParsedFileUpdate {
                fid,
                digest,
                text,
                parse_incomplete: lowered.incomplete,
                match_incomplete: match_out.incomplete,
                structural_matches,
                raw_specs,
                py_summary,
                span_map,
                cfgs: cfgs_arc,
                local_taint_findings,
                local_taint_incomplete,
            }
        };

        let parsed_results: Vec<ParsedFileUpdate> =
            if files_to_process.len() > 1 && self.config.jobs > 1 {
                files_to_process.into_par_iter().map(parse_one).collect()
            } else {
                files_to_process.into_iter().map(parse_one).collect()
            };

        for parsed in parsed_results {
            let fid = parsed.fid;
            stats.files_reparsed += 1;
            stats.files_rematched += 1;
            actually_dirty_files.insert(fid);

            if let Some(rec) = self.files.get_mut(&fid) {
                // Early Cutoff #1: compare zero-offset export & callable structure (ADR 0005).
                if !need_index_rebuild && rec.language == LanguageId::Python {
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

                if let (Some(old_sm), Some(new_sm)) = (rec.span_map.take(), parsed.span_map.clone())
                {
                    changed_span_maps.insert(fid, (old_sm, new_sm));
                }

                rec.digest = Some(parsed.digest);
                rec.parse_incomplete = parsed.parse_incomplete;
                rec.match_incomplete = parsed.match_incomplete;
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
                rec.py_summary = parsed.py_summary;
                rec.span_map = parsed.span_map;
                rec.local_taint_findings = parsed.local_taint_findings;
                rec.local_taint_incomplete = parsed.local_taint_incomplete;
            }

            let text_bytes = parsed.text.len();
            self.artifacts.insert(
                ArtifactKey::Text(fid),
                CachedArtifact::Text(parsed.text),
                text_bytes,
            );
            if let Some(cfgs) = parsed.cfgs {
                let cbytes = estimate_cfgs_bytes(&cfgs);
                fresh_cfgs.insert(fid, Arc::clone(&cfgs));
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
                let (rel_path, language, needs_py_summary) = {
                    let rec = &self.files[&fid];
                    if !affected_langs.contains(&rec.language) {
                        continue;
                    }
                    (
                        rec.rel_path.clone(),
                        rec.language,
                        has_taint_rules
                            && rec.language == LanguageId::Python
                            && rec.digest.is_some()
                            && rec.py_summary.is_none(),
                    )
                };

                let text = self.load_text_cached(fid, &rel_path, source, max_file_bytes);
                let Some(text) = text else {
                    continue;
                };
                let lowered = parse_and_lower_file_with_limits(
                    fid,
                    language,
                    Arc::clone(&text),
                    &parse_limits,
                );
                let match_out =
                    match_file_with_control(&subset, &lowered.ast, fid, &match_limits, None, None);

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
                if needs_py_summary && !lowered.timed_out {
                    let cfgs = lower_file_to_cfgs(&lowered.ast, fid);
                    let summary = extract_file_index_summary(fid, &rel_path, &lowered.ast, &cfgs);
                    let sm = FileSpanMap::from_file_cfgs(&cfgs);
                    extracted_py = Some((summary, sm, Arc::new(cfgs)));
                    need_index_rebuild = true;
                }

                let mut new_local_findings = Vec::new();
                let mut new_local_inc = Vec::new();
                if subset_has_taint && language != LanguageId::Python && !lowered.timed_out {
                    let cfgs = lower_file_to_cfgs(&lowered.ast, fid);
                    let flat_specs: Vec<RawSpecMatch> =
                        new_specs.values().flat_map(|v| v.iter().copied()).collect();
                    let tout = analyze_local_taint(
                        &cfgs,
                        &lowered.ast,
                        &flat_specs,
                        &self.library_models_empty,
                        &taint_limits,
                    );
                    new_local_inc = tout.incomplete;
                    for tf in tout.findings {
                        if let Some(name) = rule_name_by_id.get(&tf.rule_id)
                            && let Some(meta) = self.rule_meta_by_name.get(name)
                        {
                            new_local_findings
                                .push(local_taint_finding_to_raw(tf, meta, &rel_path));
                        }
                    }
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

                    if subset_has_taint && language != LanguageId::Python {
                        rec.local_taint_findings
                            .retain(|f| !affected_names.contains(&f.rule_name));
                        rec.local_taint_findings.extend(new_local_findings);
                        rec.local_taint_incomplete.retain(|inc| {
                            let Some(rid) = inc.rule else { return true };
                            let Some(name) = rule_name_by_id.get(&rid) else {
                                return false;
                            };
                            !affected_names.contains(name)
                        });
                        rec.local_taint_incomplete.extend(new_local_inc);
                    }
                }
            }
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
                if let Some(text) = self.load_text_cached(fid, &rel_path, source, max_file_bytes) {
                    let lowered = parse_and_lower_file_with_limits(
                        fid,
                        LanguageId::Python,
                        Arc::clone(&text),
                        &parse_limits,
                    );
                    if !lowered.timed_out {
                        let cfgs = lower_file_to_cfgs(&lowered.ast, fid);
                        let summary =
                            extract_file_index_summary(fid, &rel_path, &lowered.ast, &cfgs);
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
                let summaries: Vec<FileIndexSummary> = self
                    .files
                    .values()
                    .filter(|r| r.language == LanguageId::Python)
                    .filter_map(|r| r.py_summary.clone())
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
                    let (model, state) =
                        build_program_model_with_state(&summaries, &py_config, &mut probe);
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

            // Determine which taint rules actually need solving this revision.
            let rules_to_solve: Vec<String> = taint_rule_names
                .iter()
                .filter(|name| {
                    if !self.taint_caches.contains_key(*name) {
                        return true;
                    }
                    if let Some((affected_names, _)) = rule_subset {
                        affected_names.contains(*name)
                            || need_index_rebuild
                            || !actually_dirty_files.is_empty()
                    } else {
                        need_index_rebuild || !actually_dirty_files.is_empty()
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
                let mut needed_cfg_files: BTreeSet<FileId> = BTreeSet::new();
                if any_rule_fresh {
                    for (&fid, rec) in &self.files {
                        if rec.language == LanguageId::Python {
                            needed_cfg_files.insert(fid);
                        }
                    }
                } else {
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

                for fid in needed_cfg_files {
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
                        let Some(rec) = self.files.get(&fid) else {
                            continue;
                        };
                        let rel_path = rec.rel_path.clone();
                        let lang = rec.language;
                        if let Some(text) =
                            self.load_text_cached(fid, &rel_path, source, max_file_bytes)
                        {
                            let lowered = parse_and_lower_file_with_limits(
                                fid,
                                lang,
                                Arc::clone(&text),
                                &parse_limits,
                            );
                            if cfgs_opt.is_none() {
                                let cfgs = Arc::new(lower_file_to_cfgs(&lowered.ast, fid));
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
                                    None,
                                    None,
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
                            drop(lowered.ast);
                        }
                    }

                    if let Some(cfgs) = cfgs_opt {
                        transient_cfgs.insert(fid, cfgs);
                    }
                    if let Some(specs) = specs_opt {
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

                for rule_name in rules_to_solve {
                    let Some(meta) = self.rule_meta_by_name.get(&rule_name) else {
                        continue;
                    };
                    let rule_id = meta.id;

                    // Assemble per-file raw specs for this rule only from needed files.
                    let mut raw_specs_by_file: BTreeMap<FileId, &[RawSpecMatch]> = BTreeMap::new();
                    for (&fid, specs_map) in &transient_raw_specs {
                        if let Some(specs) = specs_map.get(&rule_name) {
                            raw_specs_by_file.insert(fid, specs.as_slice());
                        }
                    }

                    let rule_is_fresh = !self.taint_caches.contains_key(&rule_name);
                    let dirty_for_rule: BTreeSet<FileId> = if rule_is_fresh {
                        self.files.keys().copied().collect()
                    } else {
                        actually_dirty_files.clone()
                    };

                    let cache = self.taint_caches.entry(rule_name.clone()).or_default();
                    let solve_input = IncrementalSolveInput {
                        model: &self.program_model,
                        cfgs: &cfg_map,
                        raw_specs_by_file: &raw_specs_by_file,
                        file_texts: &file_texts_map,
                        rule_id,
                        library_models: &self.library_models_py,
                        limits: &taint_limits,
                        dirty_files: &dirty_for_rule,
                        changed_span_maps: &changed_span_refs,
                    };
                    let (tout, sstats) = solve_taint_rule_incremental(&solve_input, cache);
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

        // Stage 5: Materialize canonical report, snippets, line/col, and ADR 0003 exit code.
        self.materialize_report(source, *stats)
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
        let text = source.read_file(rel_path, max_bytes).ok().flatten()?;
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
        let mut needed_texts: BTreeSet<FileId> = BTreeSet::new();

        for (&fid, rec) in &self.files {
            file_paths.insert(fid, rec.rel_path.clone());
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
            record_incomplete(
                &mut all_incomplete,
                rec.local_taint_incomplete.iter().copied(),
                false,
            );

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
            for rf in &rec.local_taint_findings {
                needed_texts.insert(rf.file);
                for step in &rf.trace {
                    needed_texts.insert(step.file);
                }
                all_findings.push(rf.clone());
            }
        }

        let spec_spans_by_file: FxHashMap<FileId, Vec<ByteSpan>> = self
            .files
            .iter()
            .filter_map(|(&fid, rec)| {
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
        for findings in self.cached_taint_findings.values() {
            for f in findings {
                needed_texts.insert(f.file);
                for step in &f.trace {
                    needed_texts.insert(step.file);
                }
                all_findings.push(f.clone());
            }
        }

        // Load text on demand only for files referenced by findings or traces (ADR 0005).
        let mut text_store: FxHashMap<FileId, Arc<str>> = FxHashMap::default();
        let max_bytes = self.config.max_file_bytes;
        for fid in needed_texts {
            let Some(rel_path) = file_paths.get(&fid).cloned() else {
                continue;
            };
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

        let report = build_scan_report(
            header,
            all_findings,
            vec![all_incomplete, skipped_collector],
            &file_paths,
            &text_refs,
            &rule_names,
        );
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
                digest: None,
                parse_incomplete: Vec::new(),
                match_incomplete: Vec::new(),
                structural_matches: BTreeMap::new(),
                spec_match_spans: BTreeMap::new(),
                py_summary: None,
                span_map: None,
                local_taint_findings: Vec::new(),
                local_taint_incomplete: Vec::new(),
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
