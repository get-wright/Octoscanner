use clap::ValueEnum;
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use octo_core::{
    ByteSpan, FileId, IncompleteCode, IncompleteCollector, IncompleteSiteKey, LanguageId,
    RawFinding, ReportHeader, RuleId, build_scan_report, classify_exit_code, render_human,
    render_json,
};
use octo_lang::{LanguageRegistry, parse_and_lower_file};
use octo_match::{CompiledRuleSet, MatchLimits, match_file};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug)]
pub struct ScanConfig {
    pub paths: Vec<PathBuf>,
    pub format: OutputFormat,
    pub jobs: usize,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub no_gitignore: bool,
    pub include_tests: bool,
    pub verbose_incomplete: bool,
    pub strict_complete: bool,
    pub max_states: u64,
}

#[derive(Clone, Debug)]
struct TargetFile {
    file_id: FileId,
    abs_path: PathBuf,
    rel_path: String,
    language: LanguageId,
}

struct WorkerResult {
    findings: Vec<RawFinding>,
    incomplete: IncompleteCollector,
    finding_texts: Vec<(FileId, Arc<str>)>,
}

impl WorkerResult {
    fn new() -> Self {
        Self {
            findings: Vec::new(),
            incomplete: IncompleteCollector::new(),
            finding_texts: Vec::new(),
        }
    }

    fn merge(mut self, other: Self) -> Self {
        self.findings.extend(other.findings);
        self.incomplete.merge(other.incomplete);
        self.finding_texts.extend(other.finding_texts);
        self
    }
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

    let targets = match discover_targets(
        &config.paths,
        compiled.active_languages(),
        include_set.as_ref(),
        exclude_set.as_ref(),
        config.no_gitignore,
        config.include_tests,
    ) {
        Ok(t) => t,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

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
    let rule_names: FxHashMap<RuleId, String> = rule_meta
        .iter()
        .map(|r| (r.id, r.rule_id.clone()))
        .collect();
    let rule_meta_map: FxHashMap<RuleId, _> = rule_meta.into_iter().map(|r| (r.id, r)).collect();

    let limits = MatchLimits {
        max_states: config.max_states,
    };

    let file_paths: FxHashMap<FileId, String> = targets
        .iter()
        .map(|t| (t.file_id, t.rel_path.clone()))
        .collect();

    let worker_result = pool.install(|| {
        targets
            .par_iter()
            .fold(WorkerResult::new, |mut acc, target| {
                let text = match fs::read_to_string(&target.abs_path) {
                    Ok(content) => Arc::<str>::from(content),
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

                let lowered =
                    parse_and_lower_file(target.file_id, target.language, Arc::clone(&text));
                acc.incomplete.extend(lowered.incomplete);

                let match_out = match_file(&compiled, &lowered.ast, target.file_id, &limits);
                acc.incomplete.extend(match_out.incomplete);

                // Drop lowered AST immediately after matching to bound batch RSS.
                drop(lowered.ast);

                if !match_out.findings.is_empty() {
                    acc.finding_texts.push((target.file_id, text));
                    for m in match_out.findings {
                        if let Some(meta) = rule_meta_map.get(&m.rule_id) {
                            acc.findings.push(RawFinding {
                                rule_id: m.rule_id,
                                rule_name: meta.rule_id.clone(),
                                severity: meta.severity,
                                message: meta.message.clone(),
                                file: m.file,
                                rel_path: target.rel_path.clone(),
                                span: m.span,
                            });
                        }
                    }
                }

                acc
            })
            .reduce(WorkerResult::new, WorkerResult::merge)
    });

    let mut grammar_versions = BTreeMap::new();
    for &lang in compiled.active_languages() {
        grammar_versions.insert(lang.as_tag().to_string(), host.grammar_abi_version(lang));
    }

    let header = ReportHeader {
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        grammar_versions,
        rule_count: compiled.rule_count(),
    };

    let text_store: FxHashMap<FileId, Arc<str>> = worker_result.finding_texts.into_iter().collect();
    let text_refs: FxHashMap<FileId, &str> = text_store
        .iter()
        .map(|(&fid, s)| (fid, s.as_ref()))
        .collect();

    let report = build_scan_report(
        header,
        worker_result.findings,
        vec![worker_result.incomplete],
        &file_paths,
        &text_refs,
        &rule_names,
    );

    let stdout = io::stdout();
    let mut writer = BufWriter::new(stdout.lock());
    let write_res = match config.format {
        OutputFormat::Text => {
            let mut human_sources = BTreeMap::new();
            for (&fid, text) in &text_store {
                if let Some(path) = file_paths.get(&fid) {
                    human_sources.insert(path.clone(), text.to_string());
                }
            }
            render_human(
                &report,
                &human_sources,
                config.verbose_incomplete,
                &mut writer,
            )
        }
        OutputFormat::Json => render_json(&report, &mut writer),
    };

    if let Err(err) = write_res.and_then(|()| writer.flush()) {
        eprintln!("error: failed to write scan output: {err}");
        return ExitCode::from(2);
    }

    ExitCode::from(classify_exit_code(&report, config.strict_complete) as u8)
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

fn discover_targets(
    roots: &[PathBuf],
    active_langs: &[LanguageId],
    include_set: Option<&GlobSet>,
    exclude_set: Option<&GlobSet>,
    no_gitignore: bool,
    include_tests: bool,
) -> Result<Vec<TargetFile>, String> {
    let active_set: BTreeSet<LanguageId> = active_langs.iter().copied().collect();
    let mut by_canon: BTreeMap<PathBuf, (PathBuf, String, LanguageId)> = BTreeMap::new();

    for root in roots {
        let meta = fs::metadata(root)
            .map_err(|err| format!("failed to access target path `{}`: {err}", root.display()))?;

        if meta.is_file() {
            let Some(lang) = language_for_path(root) else {
                continue;
            };
            if !active_set.contains(&lang) {
                continue;
            }
            let rel = root
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| normalize_slashes(root));
            if let Some(inc) = include_set
                && !inc.is_match(&rel)
            {
                continue;
            }
            if let Some(exc) = exclude_set
                && exc.is_match(&rel)
            {
                continue;
            }
            let canon = fs::canonicalize(root).map_err(|err| {
                format!(
                    "failed to canonicalize target path `{}`: {err}",
                    root.display()
                )
            })?;
            by_canon
                .entry(canon)
                .or_insert_with(|| (root.clone(), rel, lang));
            continue;
        }

        if !meta.is_dir() {
            return Err(format!(
                "target path `{}` is neither a regular file nor a directory",
                root.display()
            ));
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
        builder.filter_entry(move |entry| {
            let path = entry.path();
            if path == root_clone {
                return true;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                return !is_default_excluded_dir(path, include_tests);
            }
            true
        });

        for entry_res in builder.build() {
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
                continue;
            }
            let Some(lang) = language_for_path(path) else {
                continue;
            };
            if !active_set.contains(&lang) {
                continue;
            }
            let rel_path = path
                .strip_prefix(root)
                .map(normalize_slashes)
                .unwrap_or_else(|_| normalize_slashes(path));

            if let Some(inc) = include_set
                && !inc.is_match(&rel_path)
            {
                continue;
            }
            if let Some(exc) = exclude_set
                && exc.is_match(&rel_path)
            {
                continue;
            }

            let canon = fs::canonicalize(path).map_err(|err| {
                format!(
                    "failed to canonicalize target file `{}`: {err}",
                    path.display()
                )
            })?;
            by_canon
                .entry(canon)
                .or_insert_with(|| (path.to_path_buf(), rel_path, lang));
        }
    }

    let mut entries: Vec<(PathBuf, String, LanguageId)> = by_canon.into_values().collect();
    entries.sort_unstable_by(|a, b| a.1.cmp(&b.1));

    Ok(entries
        .into_iter()
        .enumerate()
        .map(|(idx, (abs_path, rel_path, language))| TargetFile {
            file_id: FileId(idx as u32),
            abs_path,
            rel_path,
            language,
        })
        .collect())
}

fn is_default_excluded_dir(path: &Path, include_tests: bool) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if matches!(name, ".git" | "site-packages" | "vendor") {
        return true;
    }
    if !include_tests && name == "testdata" {
        return true;
    }
    is_system_header_path(path)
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
