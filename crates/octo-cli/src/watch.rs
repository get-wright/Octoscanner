//! Persistent `octoscanner watch` subcommand backed by [`WorkspaceEngine`] and a
//! strictly OSI-permissive OS file watcher ([`crate::watcher`]).

use crate::engine::{
    CacheConfig, EngineConfig, EngineUpdateError, RevisionAbort, RevisionResult, WatchEvent,
    WorkspaceEngine, WorkspaceSource,
};
use crate::scan::{
    DiscoveryError, DiscoveryOptions, OutputFormat, OutputWriteError, ScanConfig,
    ValidatedScanConfig, discover_targets, install_cancel_handler, language_for_path,
    normalize_slashes, read_bounded_utf8, resolve_explicit_python_roots, validate_scan_config,
    write_output_atomic,
};
use crate::watcher::{OsWatchAdapter, RawWatchEvent, open_os_watcher};
use globset::GlobSet;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use ignore::{Match, WalkBuilder};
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
    pub scan: ScanConfig,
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

struct CachedIgnoreMatcher {
    /// Canonicalized watch root; ignore evaluation walks top-down strictly below this path
    /// (`depth >= 1`) so ancestor rules matching `probe_root` itself never prune files inside it.
    probe_root: PathBuf,
    /// Per-directory `.octoscannerignore` matchers. As in `scan`, a match in any of them
    /// takes precedence over every `.gitignore`.
    octo_matchers: FxHashMap<PathBuf, Gitignore>,
    /// Per-directory `.gitignore` matchers (empty when gitignore handling is disabled).
    git_matchers: FxHashMap<PathBuf, Gitignore>,
    /// Repo-level `.git/info/exclude` matcher paired with its canonicalized repo root (when enabled).
    git_exclude: Option<(PathBuf, Gitignore)>,
    /// Global gitignore matcher (when enabled).
    git_global: Option<Gitignore>,
}

impl CachedIgnoreMatcher {
    fn build(probe_root: &Path, no_gitignore: bool) -> Self {
        let canon_root = fs::canonicalize(probe_root).unwrap_or_else(|_| probe_root.to_path_buf());
        let mut octo_matchers: FxHashMap<PathBuf, Gitignore> = FxHashMap::default();
        let mut git_matchers: FxHashMap<PathBuf, Gitignore> = FxHashMap::default();
        let mut index_dir = |dir: &Path| {
            if let Some(gi) = compile_ignore_file(dir, ".octoscannerignore") {
                octo_matchers.insert(dir.to_path_buf(), gi);
            }
            if !no_gitignore && let Some(gi) = compile_ignore_file(dir, ".gitignore") {
                git_matchers.insert(dir.to_path_buf(), gi);
            }
        };
        let mut git_exclude: Option<(PathBuf, Gitignore)> = None;

        // Index ignore files in `canon_root` and its enclosing repository ancestors so
        // repo-level rules apply to files inside `canon_root` (without testing `canon_root` itself).
        for ancestor in canon_root.ancestors() {
            let canon_anc = fs::canonicalize(ancestor).unwrap_or_else(|_| ancestor.to_path_buf());
            index_dir(&canon_anc);
            if !no_gitignore && git_exclude.is_none() {
                let exclude_file = canon_anc.join(".git").join("info").join("exclude");
                if exclude_file.is_file() {
                    let mut builder = GitignoreBuilder::new(&canon_anc);
                    let _ = builder.add(&exclude_file);
                    if let Ok(gi) = builder.build() {
                        git_exclude = Some((canon_anc, gi));
                    }
                }
            }
        }

        // Walk subdirectories under `canon_root` once to index nested `.gitignore` / `.octoscannerignore`.
        if canon_root.is_dir() {
            let mut builder = WalkBuilder::new(&canon_root);
            builder
                .standard_filters(false)
                .hidden(false)
                .ignore(false)
                .parents(false)
                .git_ignore(false)
                .git_global(false)
                .git_exclude(false)
                .require_git(false)
                .filter_entry(|entry| {
                    if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                        return entry.file_name() != ".git";
                    }
                    true
                });
            for entry in builder.build().flatten() {
                if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                    let dir = entry.path();
                    if dir != canon_root {
                        let canon_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
                        index_dir(&canon_dir);
                    }
                }
            }
        }

        let git_global = if no_gitignore {
            None
        } else {
            let (gi, _) = Gitignore::global();
            (!gi.is_empty()).then_some(gi)
        };

        Self {
            probe_root: canon_root,
            octo_matchers,
            git_matchers,
            git_exclude,
            git_global,
        }
    }

    fn is_ignored(&self, target: &Path, is_dir: bool) -> bool {
        // Walk top-down strictly below `probe_root` (`depth >= 1`) so:
        // 1. Ancestor ignore rules matching `probe_root` itself never prune watched files.
        // 2. An ignored intermediate directory (e.g. `build/\n!build/keep.py`) prunes descendants,
        //    matching `ignore::WalkBuilder` semantics.
        let Ok(rel) = target.strip_prefix(&self.probe_root) else {
            return self.match_single(target, is_dir).is_ignore();
        };
        let mut cur = self.probe_root.clone();
        let comps: Vec<_> = rel.components().collect();
        for (idx, comp) in comps.iter().enumerate() {
            cur.push(comp);
            let cur_is_dir = if idx + 1 < comps.len() { true } else { is_dir };
            match self.match_single(&cur, cur_is_dir) {
                Match::Ignore(_) => return true,
                Match::Whitelist(_) => {
                    if idx + 1 == comps.len() {
                        return false;
                    }
                }
                Match::None => {}
            }
        }
        false
    }

    fn match_single(&self, path: &Path, is_dir: bool) -> Match<&ignore::gitignore::Glob> {
        for matchers in [&self.octo_matchers, &self.git_matchers] {
            let mut cur = path.parent();
            while let Some(dir) = cur {
                if let Some(gi) = matchers.get(dir) {
                    let m = gi.matched(path, is_dir);
                    if !m.is_none() {
                        return m;
                    }
                }
                cur = dir.parent();
            }
        }
        if let Some((repo_root, gi)) = &self.git_exclude
            && path.starts_with(repo_root)
        {
            let m = gi.matched(path, is_dir);
            if !m.is_none() {
                return m;
            }
        }
        if let Some(gi) = &self.git_global {
            let m = gi.matched(path, is_dir);
            if !m.is_none() {
                return m;
            }
        }
        Match::None
    }
}

fn compile_ignore_file(dir: &Path, name: &str) -> Option<Gitignore> {
    let file = dir.join(name);
    if !file.is_file() {
        return None;
    }
    let mut builder = GitignoreBuilder::new(dir);
    let _ = builder.add(&file);
    builder.build().ok()
}

struct FsWorkspaceSource {
    roots: Vec<PathBuf>,
    probe_root: PathBuf,
    include_set: Option<GlobSet>,
    exclude_set: Option<GlobSet>,
    no_gitignore: bool,
    include_tests: bool,
    rel_to_abs: Mutex<FxHashMap<String, PathBuf>>,
    abs_to_rel: Mutex<FxHashMap<PathBuf, String>>,
    ignore_matcher: Mutex<Option<CachedIgnoreMatcher>>,
    single_file_roots: BTreeSet<PathBuf>,
    /// Default exclusions found by the last successful discovery.
    skipped: Mutex<Vec<String>>,
    cancel: Arc<AtomicBool>,
}

impl FsWorkspaceSource {
    fn new(
        roots: Vec<PathBuf>,
        probe_root: PathBuf,
        include_set: Option<GlobSet>,
        exclude_set: Option<GlobSet>,
        no_gitignore: bool,
        include_tests: bool,
        cancel: Arc<AtomicBool>,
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
            ignore_matcher: Mutex::new(None),
            single_file_roots,
            skipped: Mutex::new(Vec::new()),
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
        if let Ok(mut guard) = self.skipped.lock() {
            *guard = discovery.skipped_paths;
        }
        Ok(list)
    }

    fn rel_for_abs(&self, abs: &Path) -> Option<String> {
        let canon = fs::canonicalize(abs).unwrap_or_else(|_| abs.to_path_buf());
        if !self.single_file_roots.is_empty()
            && !self.single_file_roots.contains(&canon)
            && self
                .roots
                .iter()
                .all(|r| fs::metadata(r).is_ok_and(|m| m.is_file()))
        {
            return None;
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

    fn invalidate_ignore_cache(&self) {
        if let Ok(mut guard) = self.ignore_matcher.lock() {
            *guard = None;
        }
    }

    /// Returns `true` if `abs_path` is ignored by `.gitignore` or `.octoscannerignore`
    /// under the active discovery configuration using a cached compiled matcher hierarchy.
    fn is_ignored_by_ignore_files(&self, abs_path: &Path) -> bool {
        let meta = match fs::metadata(abs_path) {
            Ok(m) => m,
            Err(_) => return false,
        };
        let target = fs::canonicalize(abs_path).unwrap_or_else(|_| abs_path.to_path_buf());
        let is_dir = meta.is_dir();

        if let Ok(mut guard) = self.ignore_matcher.lock() {
            let matcher = guard.get_or_insert_with(|| {
                CachedIgnoreMatcher::build(&self.probe_root, self.no_gitignore)
            });
            return matcher.is_ignored(&target, is_dir);
        }
        false
    }
}

impl WorkspaceSource for FsWorkspaceSource {
    fn read_file(&self, rel_path: &str, max_bytes: u64) -> Result<Option<Arc<str>>, String> {
        let abs = self.abs_for_rel(rel_path);
        read_bounded_utf8(&abs, max_bytes)
            .map(|opt| opt.map(Arc::<str>::from))
            .map_err(|err| format!("failed to read `{}`: {err}", abs.display()))
    }

    fn list_files(&self) -> Result<Vec<String>, String> {
        self.discover_all()
    }

    fn skipped_paths(&self) -> Vec<String> {
        self.skipped.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn path_exists(&self, rel_path: &str) -> bool {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return true;
        }
        self.abs_for_rel(&norm).exists()
    }

    fn root_dir(&self) -> Option<&Path> {
        Some(&self.probe_root)
    }

    fn abs_path(&self, rel_path: &str) -> Option<PathBuf> {
        Some(self.abs_for_rel(rel_path))
    }

    fn is_target(&self, rel_path: &str) -> bool {
        !self.is_ignored_by_ignore_files(&self.abs_for_rel(rel_path))
    }
}

// =============================================================================
// Path classification (rules, ignore files, metadata, self-output)
// =============================================================================

struct WatchClassifier {
    rule_files: BTreeSet<PathBuf>,
    rule_dirs: Vec<PathBuf>,
    explicit_compile_commands: Option<PathBuf>,
    external_include_dirs: Vec<PathBuf>,
    output_file: Option<(PathBuf, String)>,
}

impl WatchClassifier {
    fn new(config: &WatchConfig, probe_root: &Path) -> Self {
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
            .scan
            .compile_commands
            .as_ref()
            .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()));
        let external_include_dirs = config
            .scan
            .include_dirs
            .iter()
            .filter_map(|inc| {
                let resolved = if inc.is_absolute() {
                    inc.clone()
                } else {
                    let rc = probe_root.join(inc);
                    if rc.exists() { rc } else { inc.clone() }
                };
                let canon = fs::canonicalize(&resolved).unwrap_or(resolved);
                if canon.starts_with(probe_root) {
                    None
                } else {
                    Some(canon)
                }
            })
            .collect();
        let output_file = config.scan.output.as_ref().map(|p| {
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
            external_include_dirs,
            output_file,
        }
    }

    fn is_external_include_path(&self, path: &Path) -> bool {
        if self.external_include_dirs.is_empty() {
            return false;
        }
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.external_include_dirs
            .iter()
            .any(|dir| canon.starts_with(dir))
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
    for p in &config.scan.paths {
        roots.insert(p.clone());
    }
    for p in &config.rules {
        roots.insert(p.clone());
    }
    if let Some(ref cc) = config.scan.compile_commands {
        roots.insert(cc.clone());
    }
    for inc in &config.scan.include_dirs {
        let resolved = if inc.is_absolute() {
            inc.clone()
        } else {
            let root_candidate = probe_root.join(inc);
            if root_candidate.exists() {
                root_candidate
            } else {
                inc.clone()
            }
        };
        if resolved.exists() {
            roots.insert(resolved);
        }
    }
    // Watch any ancestor `.gitignore`/`.octoscannerignore` files discovered via `parents(true)`.
    for anc in probe_root.ancestors() {
        if !config.scan.no_gitignore {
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

fn validate_compile_flags(content: &str) -> Result<(), String> {
    for (line_no, raw_line) in content.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("-D") {
            let def = rest.trim();
            if def.is_empty() {
                return Err(format!("line {}: empty `-D` macro definition", line_no + 1));
            }
            if let Err(msg) = parse_define_flag(def) {
                return Err(format!("line {}: {msg}", line_no + 1));
            }
        }
    }
    Ok(())
}

/// Validates edited language metadata files without crashing the watcher.
/// Returns `(all_ok, affected_languages)`.
fn validate_metadata_files(
    paths: &BTreeSet<PathBuf>,
    probe_root: &Path,
    config: &WatchConfig,
    parsed_defines: &[(String, Option<String>)],
) -> (bool, BTreeSet<LanguageId>) {
    let mut all_ok = true;
    let mut affected_langs = BTreeSet::new();
    for path in paths {
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        match name {
            "go.mod" | "go.work" => {
                affected_langs.insert(LanguageId::Go);
            }
            _ => {
                affected_langs.insert(LanguageId::C);
                affected_langs.insert(LanguageId::Cpp);
            }
        }
        if !path.exists() {
            continue;
        }
        match name {
            "go.mod" => match fs::read_to_string(path) {
                Ok(content) => {
                    if !content.trim().is_empty() {
                        if let Err(msg) = validate_go_directives(
                            &content,
                            &[
                                "module",
                                "go",
                                "require",
                                "replace",
                                "exclude",
                                "retract",
                                "toolchain",
                                "godebug",
                            ],
                        ) {
                            eprintln!(
                                "error: invalid go.mod metadata in `{}`: {msg}",
                                path.display()
                            );
                            all_ok = false;
                        } else if parse_go_mod("", &content).is_none() {
                            eprintln!(
                                "error: invalid go.mod metadata in `{}`: missing valid `module` directive",
                                path.display()
                            );
                            all_ok = false;
                        }
                    }
                }
                Err(err) => {
                    eprintln!("error: failed to read `{}`: {err}", path.display());
                    all_ok = false;
                }
            },
            "go.work" => match fs::read_to_string(path) {
                Ok(content) => {
                    if !content.trim().is_empty() {
                        if let Err(msg) = validate_go_directives(
                            &content,
                            &["go", "use", "replace", "toolchain", "godebug"],
                        ) {
                            eprintln!(
                                "error: invalid go.work metadata in `{}`: {msg}",
                                path.display()
                            );
                            all_ok = false;
                        } else {
                            let _ = parse_go_work("", &content);
                        }
                    }
                }
                Err(err) => {
                    eprintln!("error: failed to read `{}`: {err}", path.display());
                    all_ok = false;
                }
            },
            "compile_flags.txt" => match fs::read_to_string(path) {
                Ok(content) => {
                    if let Err(msg) = validate_compile_flags(&content) {
                        eprintln!(
                            "error: invalid compile_flags.txt metadata in `{}`: {msg}",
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
            _ => {
                // `compile_commands.json` or explicit `--compile-commands` path.
                let is_explicit = config.scan.compile_commands.as_ref().is_some_and(|p| {
                    fs::canonicalize(p).unwrap_or_else(|_| p.clone())
                        == fs::canonicalize(path).unwrap_or_else(|_| path.clone())
                });
                let explicit_opt = if is_explicit || name == "compile_commands.json" {
                    Some(path.as_path())
                } else {
                    config.scan.compile_commands.as_deref()
                };
                let mut probe = FsPathProbe::new(probe_root.to_path_buf());
                let meta = load_c_build_metadata(
                    probe_root,
                    explicit_opt,
                    &config.scan.include_dirs,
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
    (all_ok, affected_langs)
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
    match (config.scan.format, config.scan.output.is_some()) {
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
                render_human(report, config.scan.verbose_incomplete, &mut buf)?;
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
            render_sarif_compact(report, config.scan.verbose_incomplete, &mut buf)?;
        }
        (OutputFormat::Sarif, true) => {
            render_sarif(report, config.scan.verbose_incomplete, &mut buf)?;
        }
    }

    if cancel.load(Ordering::Relaxed) {
        return Err(OutputWriteError::Cancelled);
    }

    match &config.scan.output {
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
    external_include_dirty: bool,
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
            external_include_dirty: false,
            metadata_paths: BTreeSet::new(),
            overflow: false,
        }
    }

    fn is_empty(&self) -> bool {
        self.source_events.is_empty()
            && !self.rules_dirty
            && !self.ignore_dirty
            && !self.external_include_dirty
            && self.metadata_paths.is_empty()
            && !self.overflow
    }

    fn absorb(
        &mut self,
        events: Vec<RawWatchEvent>,
        classifier: &WatchClassifier,
        fs_source: &FsWorkspaceSource,
        engine: &WorkspaceEngine,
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
                    self.classify_single(&p, FileEventKind::Created, classifier, fs_source, engine);
                }
                RawWatchEvent::Modified(p) => {
                    self.classify_single(
                        &p,
                        FileEventKind::Modified,
                        classifier,
                        fs_source,
                        engine,
                    );
                }
                RawWatchEvent::Deleted(p) => {
                    self.classify_single(&p, FileEventKind::Deleted, classifier, fs_source, engine);
                }
                RawWatchEvent::Renamed { from, to } => {
                    let from_self = classifier.is_self_output(&from);
                    let to_self = classifier.is_self_output(&to);
                    if from_self && to_self {
                        continue;
                    }
                    let is_special = |path: &Path| {
                        classifier.is_rule_path(path)
                            || classifier.is_ignore_file(path)
                            || classifier.is_metadata_file(path)
                            || fs_source
                                .rel_for_abs(path)
                                .is_some_and(|rel| engine.is_dependency(&rel))
                    };
                    let from_special = !from_self && is_special(&from);
                    let to_special = !to_self && is_special(&to);
                    if from_special || to_special {
                        if !from_self {
                            self.classify_single(
                                &from,
                                FileEventKind::Deleted,
                                classifier,
                                fs_source,
                                engine,
                            );
                        }
                        if !to_self {
                            self.classify_single(
                                &to,
                                FileEventKind::Created,
                                classifier,
                                fs_source,
                                engine,
                            );
                        }
                        continue;
                    }
                    let from_rel = if from_self {
                        None
                    } else {
                        fs_source.rel_for_abs(&from)
                    };
                    let to_rel = if to_self {
                        None
                    } else {
                        fs_source.rel_for_abs(&to)
                    };
                    match (from_rel, to_rel) {
                        (Some(f), Some(t)) => {
                            let f_is_src = language_for_path(Path::new(&f)).is_some();
                            let t_is_src = language_for_path(Path::new(&t)).is_some();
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
        kind: FileEventKind,
        classifier: &WatchClassifier,
        fs_source: &FsWorkspaceSource,
        engine: &WorkspaceEngine,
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
            // Invalidate immediately so subsequent events in the same batch recompile ignore rules.
            fs_source.invalidate_ignore_cache();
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
            if classifier.is_external_include_path(path) {
                self.external_include_dirty = true;
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "include".to_string());
                self.changed_labels.insert(name);
            }
            return;
        };
        let is_pyproject = path.file_name().and_then(|s| s.to_str()) == Some("pyproject.toml");
        let is_dependency = engine.is_dependency(&rel);
        if !is_pyproject && !is_dependency && language_for_path(Path::new(&rel)).is_none() {
            return;
        }
        match kind {
            FileEventKind::Created => {
                if is_dependency || !fs_source.is_ignored_by_ignore_files(path) {
                    self.changed_labels.insert(rel.clone());
                    self.source_events.push(WatchEvent::Created(rel));
                }
            }
            FileEventKind::Modified => {
                if is_dependency || !fs_source.is_ignored_by_ignore_files(path) {
                    self.changed_labels.insert(rel.clone());
                    self.source_events.push(WatchEvent::Modified(rel));
                }
            }
            FileEventKind::Deleted => {
                self.changed_labels.insert(rel.clone());
                self.source_events.push(WatchEvent::Deleted(rel));
            }
        }
    }
}

#[derive(Copy, Clone)]
enum FileEventKind {
    Created,
    Modified,
    Deleted,
}

/// Validates CLI arguments/rules, initializes `WorkspaceEngine` and the OSI-permissive OS
/// watcher, emits the initial scan cycle, and loops until `SIGINT`/`SIGTERM` (or `--timeout`).
pub fn run_watch(config: WatchConfig) -> ExitCode {
    let ValidatedScanConfig {
        file_timeout,
        scan_deadline: watch_deadline,
        include_set,
        exclude_set,
        parsed_c_defines,
    } = match validate_scan_config(&config.scan) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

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
        no_gitignore: config.scan.no_gitignore,
        include_tests: config.scan.include_tests,
        scan_deadline: None,
        cancel: cancel.as_ref(),
    };
    let initial_discovery =
        match discover_targets(&config.scan.paths, &ALL_LANGUAGES, &initial_opts) {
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
    let python_roots = resolve_explicit_python_roots(&config.scan.python_roots, &probe_root);
    let engine_config = EngineConfig {
        include: config.scan.include.clone(),
        exclude: config.scan.exclude.clone(),
        include_tests: config.scan.include_tests,
        strict_complete: config.scan.strict_complete,
        jobs: config.scan.jobs,
        max_file_bytes: config.scan.max_file_bytes,
        max_syntax_depth: config.scan.max_syntax_depth,
        max_syntax_nodes: config.scan.max_syntax_nodes,
        max_match_states: config.scan.max_match_states,
        max_cfg_iters: config.scan.max_cfg_iters,
        max_scc_rounds: config.scan.max_scc_rounds,
        max_shape_depth: config.scan.max_shape_depth,
        max_polymorphic_targets: config.scan.max_polymorphic_targets,
        max_trace_hops: config.scan.max_trace_hops,
        file_timeout: Some(file_timeout),
        python_roots,
        goos: config.scan.goos.clone(),
        goarch: config.scan.goarch.clone(),
        compile_commands: config.scan.compile_commands.clone(),
        include_dirs: config.scan.include_dirs.clone(),
        defines: config.scan.defines.clone(),
        cache: CacheConfig::default(),
    };

    let fs_source = FsWorkspaceSource::new(
        config.scan.paths.clone(),
        probe_root.clone(),
        include_set,
        exclude_set,
        config.scan.no_gitignore,
        config.scan.include_tests,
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
        Err(EngineUpdateError::InvalidMetadata(msg) | EngineUpdateError::Discovery(msg)) => {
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
    let classifier = WatchClassifier::new(&config, &probe_root);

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
        config.scan.paths.len(),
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

        let mut initial_events = os_adapter.wait_raw(Duration::from_millis(200));
        if cancel.load(Ordering::Relaxed) {
            eprintln!("cancelled: watch interrupted by signal");
            return ExitCode::from(130);
        }
        if initial_events.is_empty() {
            // A move out of the watched tree reports only `from`; nothing else wakes us.
            initial_events = os_adapter.flush_raw();
        }
        if initial_events.is_empty() {
            continue;
        }

        let mut batch = PendingBatch::new();
        batch.absorb(initial_events, &classifier, &fs_source, &engine);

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
                batch.absorb(more, &classifier, &fs_source, &engine);
            }
        }
        let flushed = os_adapter.flush_raw();
        if !flushed.is_empty() {
            batch.absorb(flushed, &classifier, &fs_source, &engine);
        }

        if batch.is_empty() {
            continue;
        }

        let cycle_start = Instant::now();
        let mut latest_result: Option<RevisionResult> = None;

        // 1. Validate metadata edits without exiting on corrupt metadata.
        let (metadata_valid, metadata_langs) = if !batch.metadata_paths.is_empty() {
            validate_metadata_files(
                &batch.metadata_paths,
                &probe_root,
                &config,
                &parsed_c_defines,
            )
        } else {
            (false, BTreeSet::new())
        };

        // 2. Apply ignore / overflow / source events.
        if batch.ignore_dirty || batch.overflow {
            fs_source.invalidate_ignore_cache();
        }
        let mut events_to_apply = batch.source_events;
        if batch.overflow || batch.ignore_dirty || engine.reconcile_pending() {
            events_to_apply.push(WatchEvent::Overflow);
        }
        // An abandoned reconciliation leaves the report stale: keep applying rule and
        // metadata edits to the engine, but emit nothing until a revision completes.
        let mut abandoned = false;
        if !events_to_apply.is_empty() {
            let result = engine.apply_events(&events_to_apply, &fs_source);
            match &result.aborted {
                Some(RevisionAbort::Discovery(msg)) => {
                    eprintln!("error: {msg}");
                    abandoned = true;
                }
                None => latest_result = Some(result),
            }
        }

        // 3. On valid metadata changes (or external `-I` header edits), force re-analysis for
        // the affected languages so unchanged source digests do not short-circuit reload.
        let mut invalidate_langs: BTreeSet<LanguageId> = if metadata_valid {
            metadata_langs
        } else {
            BTreeSet::new()
        };
        if batch.external_include_dirty {
            invalidate_langs.insert(LanguageId::C);
            invalidate_langs.insert(LanguageId::Cpp);
        }
        if !invalidate_langs.is_empty() {
            let langs: Vec<LanguageId> = invalidate_langs.into_iter().collect();
            latest_result = Some(engine.invalidate_metadata(&langs, &fs_source));
        }

        // 4. Apply rule reloads without exiting on invalid mid-watch rule edits.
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
                        Err(
                            EngineUpdateError::InvalidMetadata(msg)
                            | EngineUpdateError::Discovery(msg),
                        ) => {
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

        if let Some(res) = latest_result.filter(|_| !abandoned) {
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
