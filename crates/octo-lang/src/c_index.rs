//! Standalone C `ProgramIndex` / `LanguageIndexAdapter`, `compile_commands.json` /
//! `compile_flags.txt` data ingestion, TU linkage resolution, and local function-pointer
//! cross-file binding per ADR 0002, ADR 0004, and ADR 0005.
//!
//! Never invokes an external compiler or preprocessor.

use crate::c_cfg::find_fn_declarator;
use crate::c_preproc::{
    ForcedInclude, ForcedIncludes, PreprocConfig, define_tokens, limit_variants,
};
use crate::cpp_cfg::{
    extract_declarator_ident, find_func_def_header, is_fn_proto, record_using_declaration,
    short_cpp_name, without_value,
};
use crate::header_lookup::{
    Fitting, Guess, HeaderLookup, IncludeFacts, LookupFile, UnresolvedInclude,
};
use octo_core::limits::MAX_BUILD_FILE_BYTES;
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, CallGraph, CallResolution, CallSiteKey,
    CallSiteMeta, CallTarget, CallableId, ContainerKind, FileCfgs, FileId, FuncId, FuncMeta,
    IlInstrKind, IlNodeId, IncompleteCode, IncompleteSiteKey, LanguageId, NormalizedAst,
    OriginSpan, PathExistenceProbe, ProgramModel, SelfArg, without_std_prefix,
};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::Deserialize;
use std::borrow::Cow;
use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Parsed C preprocessor flags (`-I`/`-isystem`/`-iquote`, `-D`, `-U`) resolved against a base dir.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CFlagSet {
    pub include_dirs: Vec<PathBuf>,
    pub defines: Vec<(String, Option<String>)>,
    pub undefines: Vec<String>,
    pub forced_includes: Vec<ForcedInclude>,
}

/// One parsed entry from a Clang JSON Compilation Database (`compile_commands.json`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompileCommandEntry {
    pub file: PathBuf,
    pub flags: CFlagSet,
}

/// Loaded C build metadata from `compile_commands.json` / `compile_flags.txt` and CLI overrides.
#[derive(Clone, Debug)]
pub struct CBuildMetadata {
    /// The options of the files with entries, by their real path.
    config_of_canon: BTreeMap<PathBuf, PreprocConfig>,
    /// The real path for each path as the entries have it.
    canon_of_norm: BTreeMap<String, PathBuf>,
    default_flags: CFlagSet,
    /// What headers without an entry borrow: from the entries in their folder or, if there are
    /// none, from all.
    config_of_dir: BTreeMap<PathBuf, PreprocConfig>,
    config_of_all: PreprocConfig,
    /// The compilation database that was read, and whether the user named it.
    database: Option<(PathBuf, bool)>,
    cli_include_dirs: Vec<PathBuf>,
    cli_defines: Vec<(String, Option<String>)>,
    fallback_root: PathBuf,
    /// True when `compile_commands.json` / `compile_flags.txt` was loaded or explicit `-I`/`-D` were supplied.
    has_metadata_or_overrides: bool,
    /// Metadata paths probed during auto-discovery that did not exist (ADR 0005).
    pub probed_missing_paths: BTreeSet<String>,
    /// Unreadable or malformed build metadata files recorded as ADR 0003 `AnalysisDegradation`.
    pub metadata_errors: Vec<(PathBuf, String)>,
}

impl CBuildMetadata {
    /// Creates an empty fallback metadata configuration rooted at `fallback_root`.
    pub fn fallback(fallback_root: PathBuf) -> Self {
        Self {
            config_of_canon: BTreeMap::new(),
            canon_of_norm: BTreeMap::new(),
            default_flags: CFlagSet::default(),
            config_of_dir: BTreeMap::new(),
            config_of_all: PreprocConfig::default(),
            database: None,
            cli_include_dirs: Vec::new(),
            cli_defines: Vec::new(),
            fallback_root,
            has_metadata_or_overrides: false,
            probed_missing_paths: BTreeSet::new(),
            metadata_errors: Vec::new(),
        }
    }

    /// The options of a C or C++ file: from its entries in the compilation database, borrowed if it
    /// is a header without one, or from `compile_flags.txt`.
    pub fn preproc_config_for(&self, file_abs: &Path) -> PreprocConfig {
        match self.lookup_entry(file_abs) {
            Some(config) => config.clone(),
            None if is_c_header_path(file_abs) && !self.config_of_canon.is_empty() => {
                let canon = fs::canonicalize(file_abs).unwrap_or_else(|_| file_abs.to_path_buf());
                let of_dir = canon.parent().and_then(|dir| self.config_of_dir.get(dir));
                PreprocConfig {
                    is_borrowed: true,
                    ..of_dir.unwrap_or(&self.config_of_all).clone()
                }
            }
            None => self.merge_builds(&[&self.default_flags]),
        }
    }

    /// The options of a file that is built with each of `builds`, in any order, and of what borrows
    /// from them. Those given by hand hold for all. What the builds do not agree on stays open.
    fn merge_builds(&self, builds: &[&CFlagSet]) -> PreprocConfig {
        // The scanned folder comes last.
        let root = Some(&self.fallback_root).filter(|root| !root.as_os_str().is_empty());
        let by_hand = &self.cli_include_dirs;
        let order_of_build: Vec<Vec<PathBuf>> = (builds.iter())
            .map(|build| unique_paths(by_hand.iter().chain(&build.include_dirs).chain(root)))
            .collect();
        let orders: BTreeSet<&Vec<PathBuf>> = order_of_build.iter().collect();
        let mut orders: Vec<&Vec<PathBuf>> = orders.into_iter().collect();
        orders.sort_by_key(|order| **order != order_of_build[0]);
        let mut forced: BTreeMap<&Vec<ForcedInclude>, BTreeSet<usize>> = BTreeMap::new();
        let place_of: BTreeMap<&Vec<PathBuf>, usize> = orders.iter().copied().zip(0..).collect();
        for (build, order) in builds.iter().zip(&order_of_build) {
            let of_files = forced.entry(&build.forced_includes).or_default();
            if orders.len() > 1 {
                of_files.insert(place_of[order]);
            }
        }
        let mut forced_includes: Vec<ForcedIncludes> = (forced.into_iter())
            .map(|(files, orders)| ForcedIncludes {
                files: files.clone(),
                orders: orders.into_iter().collect(),
            })
            .collect();
        forced_includes.sort_by_key(|list| list.files != builds[0].forced_includes);
        let include_dirs = unique_paths(orders.iter().copied().flatten());
        let include_orders = if orders.len() > 1 {
            orders.into_iter().cloned().collect()
        } else {
            Arc::default()
        };

        // What each build says about a macro: its value, or `None` for `-U`.
        let mut said: BTreeMap<&String, Vec<Option<&Option<String>>>> = BTreeMap::new();
        for build in builds {
            for (name, value) in &build.defines {
                said.entry(name).or_default().push(Some(value));
            }
            for name in &build.undefines {
                said.entry(name).or_default().push(None);
            }
        }
        // Of two values given by hand, the last counts.
        let by_hand: BTreeMap<String, Option<String>> = self.cli_defines.iter().cloned().collect();
        said.retain(|name, _| !by_hand.contains_key(*name));
        let mut defines = Vec::new();
        let mut partly_known = Vec::new();
        let mut undefines = Vec::new();
        for (name, answers) in said {
            let defined = answers.iter().flatten().count();
            // A build that leaves out what another defines does not have it: such a macro is made
            // for the project. What only `-U` names stays unknown, as the compiler may define it.
            if defined < builds.len() && (defined > 0 || answers.len() == builds.len()) {
                undefines.push(name.clone());
            }
            let mut values = BTreeMap::new();
            for value in answers.into_iter().flatten() {
                values.entry(define_tokens(value)).or_insert(value);
            }
            let mut values: Vec<_> = values.into_values().collect();
            // Where only one can be followed, it is that of the first build.
            let first = builds[0].defines.iter().find(|define| define.0 == *name);
            let first = first.map(|(_, value)| define_tokens(value));
            values.sort_by_key(|value| first.as_ref() != Some(&define_tokens(value)));
            if limit_variants(&mut values) {
                partly_known.push(name.clone());
            }
            defines.extend((values.into_iter()).map(|value| (name.clone(), value.clone())));
        }
        defines.extend(by_hand);

        PreprocConfig {
            include_dirs,
            include_orders,
            defines,
            partly_known,
            undefines,
            first_build: (builds.len() > 1).then(|| Arc::new(self.merge_builds(&builds[..1]))),
            forced_includes,
            ..PreprocConfig::default()
        }
    }

    /// Whether the compilation database has an entry for none of the scanned files `scanned`, as if
    /// it belonged to another project or folder. Headers do not count: they have no entries.
    pub fn is_database_unmatched<'a>(&self, scanned: impl Iterator<Item = &'a Path>) -> bool {
        let mut sources = scanned.filter(|path| !is_c_header_path(path)).peekable();
        self.database.is_some()
            && sources.peek().is_some()
            && sources.all(|path| self.lookup_entry(path).is_none())
    }

    /// Whether the files are analyzed with options from the build or the user, or the lack of
    /// them is already an error.
    pub fn has_options(&self, is_unmatched: bool) -> bool {
        match &self.database {
            Some((_, is_named)) if is_unmatched && !is_named => {
                !self.cli_include_dirs.is_empty() || !self.cli_defines.is_empty()
            }
            _ => self.has_metadata_or_overrides,
        }
    }

    /// The error of naming a database that fits no scanned file.
    pub fn unmatched_error(&self, is_unmatched: bool) -> Option<(PathBuf, String)> {
        let (path, _) = (self.database.as_ref()).filter(|(_, named)| is_unmatched && *named)?;
        let message = format!(
            "`--compile-commands` file `{}` has no entry for any scanned C or C++ file",
            path.display()
        );
        Some((path.clone(), message))
    }

    fn merge_groups<K: Ord>(
        &self,
        groups: BTreeMap<K, Vec<&CFlagSet>>,
    ) -> BTreeMap<K, PreprocConfig> {
        (groups.into_iter())
            .map(|(key, builds)| (key, self.merge_builds(&builds)))
            .collect()
    }

    fn lookup_entry(&self, file_abs: &Path) -> Option<&PreprocConfig> {
        let canon = fs::canonicalize(file_abs).unwrap_or_else(|_| file_abs.to_path_buf());
        let by_norm = |path: &Path| {
            let canon = self.canon_of_norm.get(&normalize_path_key(path))?;
            self.config_of_canon.get(canon)
        };
        (self.config_of_canon.get(&canon))
            .or_else(|| by_norm(file_abs))
            .or_else(|| by_norm(canon.strip_prefix(&self.fallback_root).ok()?))
    }
}

#[derive(Deserialize)]
struct RawCompileCommand {
    directory: String,
    file: String,
    #[serde(default)]
    arguments: Option<Vec<String>>,
    #[serde(default)]
    command: Option<String>,
}

/// Parses a `-D` / `--define` argument (`NAME` or `NAME=VALUE`) failing closed on invalid names.
pub fn parse_define_flag(spec: &str) -> Result<(String, Option<String>), String> {
    let (name, val) = match spec.split_once('=') {
        Some((k, v)) => (k.trim(), Some(v.to_string())),
        None => (spec.trim(), None),
    };
    if !is_valid_c_ident(name) {
        return Err(format!(
            "invalid macro definition `{spec}`: expected `NAME` or `NAME=VALUE` with a valid C identifier"
        ));
    }
    Ok((name.to_string(), val))
}

fn is_valid_c_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Splits a POSIX shell-escaped `command` string from `compile_commands.json` into argv tokens.
///
/// Handles single quotes `'...'`, double quotes `"..."` (with `\"`, `\\`, `\$`, `` \` `` escapes),
/// and backslash escaping outside quotes without invoking a shell.
pub fn split_shell_command(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut chars = cmd.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            ' ' | '\t' | '\n' | '\r' => {
                if in_token {
                    args.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            '\'' => {
                in_token = true;
                for c in chars.by_ref() {
                    if c == '\'' {
                        break;
                    }
                    cur.push(c);
                }
            }
            '"' => {
                in_token = true;
                while let Some(c) = chars.next() {
                    if c == '"' {
                        break;
                    }
                    if c == '\\' {
                        if let Some(&next) = chars.peek()
                            && matches!(next, '"' | '\\' | '$' | '`' | '\n')
                        {
                            chars.next();
                            if next != '\n' {
                                cur.push(next);
                            }
                            continue;
                        }
                        cur.push('\\');
                    } else {
                        cur.push(c);
                    }
                }
            }
            '\\' => {
                in_token = true;
                if let Some(next) = chars.next()
                    && next != '\n'
                {
                    cur.push(next);
                }
            }
            _ => {
                in_token = true;
                cur.push(ch);
            }
        }
    }

    if in_token {
        args.push(cur);
    }
    args
}

/// Extracts `-I`, `-isystem`, `-iquote`, `--include-directory`, `-D`, and `-U` flags from a
/// compiler argument vector, preserving left-to-right override order.
pub fn parse_c_compiler_flags(args: &[String], base_dir: &Path) -> CFlagSet {
    let mut include_dirs: Vec<PathBuf> = Vec::new();
    let mut defines_map: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut undefines_set: BTreeSet<String> = BTreeSet::new();
    let mut forced_includes: Vec<ForcedInclude> = Vec::new();
    // Clang's own way to pass the next argument on, which CMake uses for precompiled headers.
    let args: Vec<&String> = args.iter().filter(|arg| *arg != "-Xclang").collect();

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "-I" | "-isystem" | "-iquote" | "--include-directory") {
            if let Some(dir) = args.get(i + 1) {
                include_dirs.push(resolve_against(base_dir, dir));
                i += 2;
                continue;
            }
        } else if let Some(rest) = arg.strip_prefix("-I")
            && !rest.is_empty()
        {
            include_dirs.push(resolve_against(base_dir, rest));
            i += 1;
            continue;
        } else if let Some(rest) = arg.strip_prefix("-isystem")
            && !rest.is_empty()
        {
            include_dirs.push(resolve_against(base_dir, rest));
            i += 1;
            continue;
        } else if let Some(rest) = arg.strip_prefix("-iquote")
            && !rest.is_empty()
        {
            include_dirs.push(resolve_against(base_dir, rest));
            i += 1;
            continue;
        } else if let Some(rest) = arg.strip_prefix("--include-directory=")
            && !rest.is_empty()
        {
            include_dirs.push(resolve_against(base_dir, rest));
            i += 1;
            continue;
        } else if matches!(arg, "-include" | "-imacros") {
            if let Some(name) = args.get(i + 1) {
                forced_includes.push(ForcedInclude {
                    name: name.to_string(),
                    dir: base_dir.to_path_buf(),
                    only_macros: arg == "-imacros",
                });
                i += 2;
                continue;
            }
        } else if arg == "-D" {
            if let Some(spec) = args.get(i + 1)
                && let Ok((name, val)) = parse_define_flag(spec)
            {
                undefines_set.remove(&name);
                defines_map.insert(name, val);
                i += 2;
                continue;
            }
        } else if let Some(rest) = arg.strip_prefix("-D")
            && !rest.is_empty()
        {
            if let Ok((name, val)) = parse_define_flag(rest) {
                undefines_set.remove(&name);
                defines_map.insert(name, val);
            }
            i += 1;
            continue;
        } else if arg == "-U" {
            if let Some(name) = args.get(i + 1) {
                let n = name.trim();
                if is_valid_c_ident(n) {
                    defines_map.remove(n);
                    undefines_set.insert(n.to_string());
                }
                i += 2;
                continue;
            }
        } else if let Some(rest) = arg.strip_prefix("-U")
            && !rest.is_empty()
        {
            let n = rest.trim();
            if is_valid_c_ident(n) {
                defines_map.remove(n);
                undefines_set.insert(n.to_string());
            }
            i += 1;
            continue;
        }
        i += 1;
    }

    CFlagSet {
        include_dirs,
        defines: defines_map.into_iter().collect(),
        undefines: undefines_set.into_iter().collect(),
        forced_includes,
    }
}

/// Parses Clang's `compile_commands.json` directly as data (never invoking a compiler).
pub fn parse_compile_commands_json(content: &str) -> Result<Vec<CompileCommandEntry>, String> {
    let raw_entries: Vec<RawCompileCommand> = serde_json::from_str(content)
        .map_err(|err| format!("failed to parse compile_commands.json: {err}"))?;
    let mut out = Vec::with_capacity(raw_entries.len());

    for (idx, raw) in raw_entries.into_iter().enumerate() {
        let dir = PathBuf::from(&raw.directory);
        let args = if let Some(args) = raw.arguments {
            args
        } else if let Some(cmd) = raw.command {
            split_shell_command(&cmd)
        } else {
            return Err(format!(
                "compile_commands.json entry #{idx} for `{}` is missing both `arguments` and `command`",
                raw.file
            ));
        };
        let file = resolve_against(&dir, &raw.file);
        let flags = parse_c_compiler_flags(&args, &dir);
        out.push(CompileCommandEntry { file, flags });
    }
    Ok(out)
}

/// Parses `compile_flags.txt` (one flag per line, ignoring blank and `#` comment lines).
pub fn parse_compile_flags_txt(content: &str, base_dir: &Path) -> CFlagSet {
    let lines: Vec<String> = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect();
    parse_c_compiler_flags(&lines, base_dir)
}

/// Loads C build metadata from an explicit `--compile-commands` path or via auto-discovery
/// (`compile_commands.json`, `build/compile_commands.json`, `compile_flags.txt` at `probe_root`),
/// combined with repeatable CLI `-I` / `-D` overrides.
///
/// Per ADR 0002 & ADR 0003, missing/unreadable explicit `--compile-commands` and malformed
/// auto-discovered metadata files record an explicit `AnalysisDegradation` entry in
/// `metadata_errors` and fall back cleanly instead of aborting the scan.
pub fn load_c_build_metadata(
    probe_root: &Path,
    explicit_compile_commands: Option<&Path>,
    cli_include_dirs: &[PathBuf],
    cli_defines: &[(String, Option<String>)],
    probe: &mut dyn PathExistenceProbe,
) -> CBuildMetadata {
    let mut meta = CBuildMetadata::fallback(probe_root.to_path_buf());
    for inc in cli_include_dirs {
        meta.cli_include_dirs
            .push(resolve_include_dir(inc, probe_root));
    }
    meta.cli_defines = cli_defines.to_vec();

    if let Some(explicit_path) = explicit_compile_commands {
        match read_build_file(explicit_path) {
            Ok(content) => match parse_compile_commands_json(&content) {
                Ok(entries) => {
                    register_entries(&mut meta, &entries);
                    meta.database = Some((explicit_path.to_path_buf(), true));
                    meta.has_metadata_or_overrides = true;
                }
                Err(err) => {
                    meta.metadata_errors.push((
                        explicit_path.to_path_buf(),
                        format!(
                            "malformed `--compile-commands` file `{}`: {err}",
                            explicit_path.display()
                        ),
                    ));
                    // Degraded via BuildMetadataError; do not also emit routine MissingBuildMetadata.
                    meta.has_metadata_or_overrides = true;
                }
            },
            Err(err) => {
                meta.metadata_errors.push((
                    explicit_path.to_path_buf(),
                    format!(
                        "failed to read `--compile-commands` file `{}`: {err}",
                        explicit_path.display()
                    ),
                ));
                meta.has_metadata_or_overrides = true;
            }
        }
        return meta;
    }

    // Auto-discover standard build metadata files via `PathExistenceProbe` for ADR 0005 tracking.
    let candidates = [
        ("compile_commands.json", true),
        ("build/compile_commands.json", true),
        ("compile_flags.txt", false),
    ];
    let mut loaded_file = false;
    for (rel, is_json_db) in candidates {
        if probe.exists(rel) {
            let full = join_rel(probe_root, rel);
            match read_build_file(&full) {
                Ok(content) => {
                    if is_json_db {
                        match parse_compile_commands_json(&content) {
                            Ok(entries) => {
                                register_entries(&mut meta, &entries);
                                meta.database = Some((full, false));
                                loaded_file = true;
                                break;
                            }
                            Err(err) => {
                                meta.metadata_errors
                                    .push((full.clone(), format!("malformed `{rel}`: {err}")));
                            }
                        }
                    } else {
                        let base = full.parent().unwrap_or(probe_root);
                        meta.default_flags = parse_compile_flags_txt(&content, base);
                        loaded_file = true;
                        break;
                    }
                }
                Err(err) => {
                    meta.metadata_errors
                        .push((full.clone(), format!("failed to read `{rel}`: {err}")));
                }
            }
        } else {
            meta.probed_missing_paths.insert(rel.to_string());
        }
    }

    meta.has_metadata_or_overrides = loaded_file
        || !meta.metadata_errors.is_empty()
        || !meta.cli_include_dirs.is_empty()
        || !meta.cli_defines.is_empty();
    meta
}

/// Reads a build file, such as `compile_commands.json` or `go.mod`.
pub fn read_build_file(path: &Path) -> io::Result<String> {
    let bytes = read_regular_file(path, MAX_BUILD_FILE_BYTES)?;
    String::from_utf8(bytes).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Reads a file that is found by its name. The scanned project decides what that is, so this
/// neither waits for a pipe nor reads without an end.
pub fn read_regular_file(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let too_large = || io::Error::other(format!("larger than {max_bytes} bytes"));
    if meta.len() > max_bytes {
        return Err(too_large());
    }
    // The size can be wrong, as it is for files that the system makes up.
    let mut content = Vec::new();
    let mut file = fs::File::open(path)?.take(max_bytes.saturating_add(1));
    file.read_to_end(&mut content)?;
    if content.len() as u64 > max_bytes {
        return Err(too_large());
    }
    Ok(content)
}

/// The folder that a `-I` path means: relative to the current folder or, if there is no such folder
/// there, to the scanned one.
pub fn resolve_include_dir(dir: &Path, probe_root: &Path) -> PathBuf {
    let from_cwd = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    let from_root = probe_root.join(dir);
    if !from_cwd.is_dir() && from_root.is_dir() {
        from_root
    } else {
        from_cwd
    }
}

/// Whether the file ending is one that other C or C++ files include.
pub fn is_c_header_path(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|s| s.to_str()),
        Some(
            "h" | "H" | "hh" | "hp" | "hpp" | "HPP" | "hxx" | "h++" | "tcc" | "ipp" | "inl" | "tpp"
        )
    )
}

fn register_entries(meta: &mut CBuildMetadata, entries: &[CompileCommandEntry]) {
    let mut by_canon: BTreeMap<PathBuf, Vec<&CFlagSet>> = BTreeMap::new();
    let mut by_dir: BTreeMap<PathBuf, Vec<&CFlagSet>> = BTreeMap::new();
    for CompileCommandEntry { file, flags } in entries {
        let canon = fs::canonicalize(file).unwrap_or_else(|_| file.clone());
        if let Some(dir) = canon.parent() {
            by_dir.entry(dir.to_path_buf()).or_default().push(flags);
        }
        (meta.canon_of_norm).insert(normalize_path_key(file), canon.clone());
        by_canon.entry(canon).or_default().push(flags);
    }
    let all: Vec<&CFlagSet> = entries.iter().map(|entry| &entry.flags).collect();
    meta.config_of_canon = meta.merge_groups(by_canon);
    meta.config_of_dir = meta.merge_groups(by_dir);
    meta.config_of_all = meta.merge_builds(&all);
}

fn resolve_against(base_dir: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

fn join_rel(root: &Path, rel: &str) -> PathBuf {
    let mut full = root.to_path_buf();
    for seg in rel.split('/') {
        if !seg.is_empty() && seg != "." {
            full.push(seg);
        }
    }
    full
}

/// `paths` without repetitions, in the order of their first mention.
fn unique_paths<'a>(paths: impl Iterator<Item = &'a PathBuf>) -> Vec<PathBuf> {
    let mut seen: FxHashSet<&Path> = FxHashSet::default();
    paths
        .filter(|path| seen.insert(path.as_path()))
        .cloned()
        .collect()
}

fn normalize_path_key(path: &Path) -> String {
    let s = path.to_string_lossy();
    let s = if std::path::MAIN_SEPARATOR == '\\' {
        s.replace('\\', "/")
    } else {
        s.into_owned()
    };
    s.trim_start_matches("./").to_string()
}

// =============================================================================
// C FileIndexSummary and Indexing
// =============================================================================

/// Lightweight per-call hint extracted from a C `FunctionCfg`.
#[derive(Clone, Debug)]
pub struct CCallHint {
    pub instr: IlNodeId,
    /// Bare direct identifier name (e.g. `run_cmd`), `None` for field/dynamic calls.
    pub direct_name: Option<String>,
    /// Locally tracked direct/struct-field function-pointer targets from `c_cfg`.
    pub bound_fn_ptr_targets: Option<Vec<String>>,
    /// True when the call invokes an unbound local/parameter fn-ptr, unbound struct-field
    /// fn-ptr, unbound global fn-ptr variable, or arbitrary dynamic callee expression.
    pub is_opaque_indirect: bool,
    pub arg_count: usize,
    pub origin: OriginSpan,
}

/// Lightweight per-callable summary extracted from a C translation unit.
#[derive(Clone, Debug)]
pub struct CFuncSummary {
    pub callable: CallableId,
    pub name: Option<String>,
    pub param_count: usize,
    pub param_names: Vec<String>,
    /// How many arguments a call can pass: at least so many, and whether more. `None` when the
    /// definition does not say, as `f()` and old-style definitions do not.
    pub arity: Option<(usize, bool)>,
    /// True when the function has internal (`static`) linkage.
    pub is_static: bool,
    /// The function is only there under a condition nobody told us.
    pub is_conditional: bool,
    pub origin: OriginSpan,
    pub calls: Vec<CCallHint>,
}

/// Lightweight per-file C export & call-hint summary.
///
/// Extracted before dropping `NormalizedAst` to preserve ADR 0005 batch memory discipline.
#[derive(Clone, Debug)]
pub struct CFileIndexSummary {
    pub file_id: FileId,
    pub rel_path: String,
    pub funcs: Vec<CFuncSummary>,
    pub extern_decls: Vec<String>,
    /// The `#include`s that were not found.
    pub unresolved_includes: Vec<UnresolvedInclude>,
    /// Sorted names that the file gives to something other than a `static` function with a body.
    pub other_names: Vec<String>,
    /// Call instruction sites matched locally by a rule source/sink/sanitizer (e.g. `o.exec = system`).
    pub matched_indirect_sites: FxHashSet<(CallableId, IlNodeId)>,
    pub incomplete: Vec<IncompleteSiteKey>,
}

impl CFileIndexSummary {
    /// Remaps embedded header [`FileId`]s in `OriginSpan`s and incomplete diagnostics
    /// to canonical project-wide [`FileId`]s while keeping `self.file_id` as the TU ID.
    pub fn remap_files(&mut self, map_file: impl Fn(FileId) -> FileId) {
        for f in &mut self.funcs {
            f.origin.file = map_file(f.origin.file);
            for c in &mut f.calls {
                c.origin.file = map_file(c.origin.file);
            }
        }
        for site in &mut self.incomplete {
            site.file = map_file(site.file);
        }
    }
}

/// Extracts a lightweight [`CFileIndexSummary`] from a preprocessed C `NormalizedAst` + `FileCfgs`.
pub fn extract_c_file_index_summary(
    file_id: FileId,
    rel_path: &str,
    ast: &NormalizedAst,
    file_cfgs: &FileCfgs,
    includes: &IncludeFacts,
) -> CFileIndexSummary {
    // 1. Scan top-level declarations for `static` forward prototypes, external prototypes,
    //    and file-scope function-pointer variables (e.g. `void (*g_cb)(char *);`).
    let mut static_prototypes: FxHashSet<String> = FxHashSet::default();
    let mut extern_decls: BTreeSet<String> = BTreeSet::new();
    let mut global_fn_ptr_vars: FxHashSet<String> = FxHashSet::default();

    for &child_id in ast.child_ids(ast.root) {
        if ast.node(child_id).kind != AstNodeKind::Declaration {
            continue;
        }
        let is_static = has_static_specifier(ast, child_id);
        let non_op: Vec<AstNodeId> = ast
            .child_ids(child_id)
            .iter()
            .copied()
            .filter(|&c| ast.node(c).kind != AstNodeKind::Operator)
            .collect();
        if non_op.len() < 2 {
            continue;
        }
        for &item in &non_op[1..] {
            if is_fn_ptr_declarator(ast, item) {
                if let Some(name) = extract_decl_name(ast, item) {
                    global_fn_ptr_vars.insert(name);
                }
                continue;
            }
            if let Some(proto_name) = extract_fn_prototype_name(ast, item) {
                if is_static {
                    static_prototypes.insert(proto_name);
                } else {
                    extern_decls.insert(proto_name);
                }
            } else if let Some(var_name) = extract_decl_name(ast, item) {
                // Any non-prototype global variable (e.g. `cb_t g_cb;`) is not a function definition.
                global_fn_ptr_vars.insert(var_name);
            }
        }
    }

    // 2. Summarize each lowered `FunctionCfg` and its call sites.
    let mut funcs = Vec::with_capacity(file_cfgs.cfgs.len());
    for cfg in &file_cfgs.cfgs {
        let is_static = cfg
            .origin_ast
            .is_some_and(|fn_ast| has_static_specifier(ast, fn_ast))
            || cfg
                .name
                .as_ref()
                .is_some_and(|n| static_prototypes.contains(n));

        let param_names: Vec<String> = cfg
            .params
            .iter()
            .map(|sym| {
                file_cfgs
                    .symbols
                    .symbols
                    .get(sym.0 as usize)
                    .map(|s| s.name.clone())
                    .unwrap_or_default()
            })
            .collect();

        let mut calls = Vec::new();
        for bb in &cfg.blocks {
            for instr in &bb.instrs {
                let IlInstrKind::Call(call) = &instr.kind else {
                    continue;
                };
                let bound_fn_ptr_targets = cfg.indirect_call_targets.get(&instr.id).cloned();
                let (direct_name, is_opaque_indirect) = match &call.callee {
                    CallTarget::Direct {
                        name, origin_ast, ..
                    } => {
                        let is_field = name.contains('.') || name.contains("->");
                        if is_field {
                            (None, bound_fn_ptr_targets.is_none())
                        } else {
                            let is_local_var = origin_ast.is_some_and(|nid| {
                                file_cfgs
                                    .symbols
                                    .node_symbols
                                    .get(&nid)
                                    .and_then(|sid| file_cfgs.symbols.symbols.get(sid.0 as usize))
                                    .is_some_and(|info| !info.is_global)
                            });
                            let is_global_fp = global_fn_ptr_vars.contains(name.as_str());
                            let opaque =
                                bound_fn_ptr_targets.is_none() && (is_local_var || is_global_fp);
                            (Some(name.clone()), opaque)
                        }
                    }
                    CallTarget::Dynamic(_) => (None, bound_fn_ptr_targets.is_none()),
                    CallTarget::Inner { .. } => continue,
                };

                calls.push(CCallHint {
                    instr: instr.id,
                    direct_name,
                    bound_fn_ptr_targets,
                    is_opaque_indirect,
                    arg_count: call.args.len(),
                    origin: instr.origin,
                });
            }
        }

        funcs.push(CFuncSummary {
            callable: cfg.callable,
            name: cfg.name.clone(),
            param_count: cfg.params.len(),
            param_names,
            arity: cfg.origin_ast.and_then(|fn_ast| c_arity(ast, fn_ast)),
            is_static,
            is_conditional: cfg
                .origin_ast
                .is_some_and(|fn_ast| includes.is_conditional(ast.node(fn_ast).span)),
            origin: cfg.origin,
            calls,
        });
    }

    CFileIndexSummary {
        file_id,
        rel_path: rel_path.to_string(),
        funcs,
        extern_decls: extern_decls.into_iter().collect(),
        unresolved_includes: includes.unresolved.clone(),
        other_names: names_given_to_others(ast, includes),
        matched_indirect_sites: FxHashSet::default(),
        incomplete: file_cfgs.incomplete.clone(),
    }
}

/// The number of parameters of a C function definition, see [`CFuncSummary::arity`].
fn c_arity(ast: &NormalizedAst, fn_id: AstNodeId) -> Option<(usize, bool)> {
    let mut kids = ast.child_ids(fn_id).iter();
    let (_, parameters) = kids.find_map(|&kid| find_fn_declarator(ast, kid))?;
    let parameters = ast.child_ids(parameters?);
    if parameters.is_empty() {
        return None;
    }
    let mut count = 0;
    let mut takes_more = false;
    for &parameter in parameters {
        if ast.node(parameter).kind != AstNodeKind::Parameter {
            return None;
        }
        match ast.node_text(parameter).trim() {
            "..." => takes_more = true,
            "void" => {}
            _ => count += 1,
        }
    }
    Some((count, takes_more))
}

/// Sorted names that a C or C++ file gives to something other than a `static` function with a body
/// in it: a function with external linkage, a variable, a class, a `using` declaration or a macro.
///
/// A `static` prototype without a body counts too. A header that has the body leaves its includer
/// no reason to repeat the prototype, so the body is expected from somewhere else.
pub(crate) fn names_given_to_others(ast: &NormalizedAst, includes: &IncludeFacts) -> Vec<String> {
    let mut names: BTreeSet<&str> = includes.macros.iter().map(String::as_str).collect();
    let mut usings = Vec::new();
    let mut prototypes = Vec::new();
    let mut defined: FxHashSet<String> = FxHashSet::default();
    let mut pending = vec![(ast.root, false)];
    while let Some((id, in_function)) = pending.pop() {
        let node = ast.node(id);
        let kids = ast.child_ids(id);
        match node.kind {
            AstNodeKind::Declaration => {
                let is_static = has_static_specifier(ast, id);
                let declarators = kids
                    .iter()
                    .filter(|&&kid| ast.node(kid).kind != AstNodeKind::Operator)
                    .skip(1);
                for &declarator in declarators {
                    let Some(target) = without_value(ast, declarator) else {
                        continue;
                    };
                    let is_function =
                        is_fn_proto(ast, target) && !is_fn_ptr_declarator(ast, target);
                    let Some(name) = extract_declarator_ident(ast, target, false) else {
                        continue;
                    };
                    let name = short_cpp_name(ast.node_text(name).trim());
                    if is_function && is_static {
                        prototypes.push(name);
                    } else if is_function || !in_function {
                        // A local variable is nothing to other functions, a local prototype is.
                        names.insert(name);
                    }
                }
            }
            AstNodeKind::FunctionDef => {
                if let Some((Some(name), _, _)) = find_func_def_header(ast, id) {
                    defined.insert(short_cpp_name(&name).to_string());
                }
            }
            AstNodeKind::Import if !in_function => {
                record_using_declaration(ast, id, &mut Vec::new(), &mut usings);
            }
            // In C a struct tag cannot be confused with a function.
            AstNodeKind::ClassDef if !in_function && ast.language == LanguageId::Cpp => {
                let name = kids
                    .iter()
                    .find(|&&k| ast.node(k).kind == AstNodeKind::Identifier);
                names.extend(name.map(|&name| ast.node_text(name).trim()));
            }
            _ => {}
        }
        let in_function = in_function || node.kind == AstNodeKind::FunctionDef;
        pending.extend(kids.iter().map(|&kid| (kid, in_function)));
    }
    names.extend(prototypes.iter().filter(|name| !defined.contains(**name)));
    let mut names: BTreeSet<String> = names.into_iter().map(str::to_string).collect();
    names.extend(usings.iter().map(|name| short_cpp_name(name).to_string()));
    names.into_iter().collect()
}

pub(crate) fn has_static_specifier(ast: &NormalizedAst, node_id: AstNodeId) -> bool {
    ast.child_ids(node_id)
        .iter()
        .any(|&c| ast.node(c).kind == AstNodeKind::Operator && ast.node_text(c).trim() == "static")
}

/// Returns true when `id` is a function-pointer declarator (`(*name)(...)` or `(*name)(...) = ...`),
/// NOT an ordinary function prototype `int foo(char *)`.
fn is_fn_ptr_declarator(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let node = ast.node(id);
    if node.kind == AstNodeKind::Assign {
        return ast
            .child_ids(id)
            .first()
            .is_some_and(|&lhs| is_fn_ptr_declarator(ast, lhs));
    }
    if node.kind == AstNodeKind::Container
        && node.detail == AstNodeDetail::Container(ContainerKind::DeclFn)
    {
        return ast.child_ids(id).first().is_some_and(|&first| {
            let n = ast.node(first);
            n.kind == AstNodeKind::Container
                && n.detail == AstNodeDetail::Container(ContainerKind::DeclParen)
        });
    }
    if node.kind == AstNodeKind::Container
        && node.detail == AstNodeDetail::Container(ContainerKind::DeclPointer)
    {
        return ast
            .child_ids(id)
            .iter()
            .any(|&c| is_fn_ptr_declarator(ast, c));
    }
    false
}

fn extract_fn_prototype_name(ast: &NormalizedAst, id: AstNodeId) -> Option<String> {
    let node = ast.node(id);
    if node.kind == AstNodeKind::Container
        && node.detail == AstNodeDetail::Container(ContainerKind::DeclFn)
    {
        let first = ast.child_ids(id).first().copied()?;
        if ast.node(first).kind == AstNodeKind::Identifier {
            return Some(ast.node_text(first).to_string());
        }
        return None;
    }
    if node.kind == AstNodeKind::Container
        && matches!(
            node.detail,
            AstNodeDetail::Container(ContainerKind::DeclPointer | ContainerKind::DeclParen)
        )
    {
        for &c in ast.child_ids(id) {
            if let Some(found) = extract_fn_prototype_name(ast, c) {
                return Some(found);
            }
        }
    }
    None
}

fn extract_decl_name(ast: &NormalizedAst, id: AstNodeId) -> Option<String> {
    let node = ast.node(id);
    match node.kind {
        AstNodeKind::Identifier => Some(ast.node_text(id).to_string()),
        AstNodeKind::Assign => {
            let &lhs = ast.child_ids(id).first()?;
            extract_decl_name(ast, lhs)
        }
        AstNodeKind::Container => {
            if node.detail == AstNodeDetail::Container(ContainerKind::DeclFn)
                || node.detail == AstNodeDetail::Container(ContainerKind::DeclArray)
            {
                let &first = ast.child_ids(id).first()?;
                return extract_decl_name(ast, first);
            }
            for &c in ast.child_ids(id) {
                if ast.node(c).kind != AstNodeKind::Operator
                    && let Some(found) = extract_decl_name(ast, c)
                {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

/// Configuration options controlling C project indexing and build-metadata diagnostics.
#[derive(Clone, Debug)]
pub struct CIndexConfig {
    /// Maximum targets retained on a `PolymorphicMayTaint` call site.
    pub max_polymorphic_targets: u32,
    /// True when `compile_commands.json` / `compile_flags.txt` or CLI `-I`/`-D` were supplied.
    pub has_build_metadata_or_overrides: bool,
    /// Pre-recorded missing metadata paths (e.g. from `load_c_build_metadata`).
    pub probed_missing_paths: BTreeSet<String>,
}

impl Default for CIndexConfig {
    fn default() -> Self {
        Self {
            max_polymorphic_targets: octo_core::limits::MAX_POLYMORPHIC_TARGETS,
            has_build_metadata_or_overrides: false,
            probed_missing_paths: BTreeSet::new(),
        }
    }
}

/// Builds an immutable cross-file C [`ProgramModel`] honoring C linkage rules:
/// - `static` functions resolve strictly within their own translation unit (`FileId`). The text
///   of a header is part of it: when an `#include` was not found, a call that nothing else
///   resolves reaches the `static` functions of the scanned files the include may mean.
/// - External definitions match declarations across `.c` files.
/// - Duplicate external definitions across different translation units are flagged as
///   ambiguous (`PolymorphicMayTaint` + `IncompleteCode::AmbiguousExternalDefinition`)
///   rather than silently picking one.
/// - Locally bound direct & struct-field function pointers resolve to project callees
///   using the same linkage rules.
/// - Opaque callbacks / unbound indirect calls resolve to
///   `CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection)` and emit
///   a site-deduplicated **Precision-tier gap** diagnostic.
pub fn build_c_program_model_from_summaries(
    summaries: &[CFileIndexSummary],
    config: &CIndexConfig,
) -> ProgramModel {
    let mut sorted: Vec<&CFileIndexSummary> = summaries.iter().collect();
    sorted.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let probed_missing_paths = config.probed_missing_paths.clone();
    let mut incomplete_set: BTreeSet<IncompleteSiteKey> = BTreeSet::new();

    if !config.has_build_metadata_or_overrides
        && let Some(first) = sorted.first()
    {
        incomplete_set.insert(IncompleteSiteKey::new(
            first.file_id,
            ByteSpan::new(0, 0),
            IncompleteCode::MissingBuildMetadata,
            None,
        ));
    }

    // 1. Register every callable as a project-wide `FuncId` and index by linkage.
    let mut funcs: Vec<FuncMeta> = Vec::new();
    let mut local_to_func: BTreeMap<(FileId, CallableId), FuncId> = BTreeMap::new();
    let mut tu_static: BTreeMap<(FileId, String), Vec<FuncId>> = BTreeMap::new();
    let mut static_by_name: FxHashMap<&str, Vec<(FileId, FuncId, &CFuncSummary)>> =
        FxHashMap::default();
    let mut global_external: BTreeMap<String, Vec<(FileId, OriginSpan, FuncId)>> = BTreeMap::new();

    for summary in &sorted {
        for inc in &summary.incomplete {
            incomplete_set.insert(*inc);
        }
        for f in &summary.funcs {
            let fid = FuncId(funcs.len() as u32);
            let qualified = f.name.as_ref().map(|n| {
                if f.is_static {
                    format!("{}::static::{n}", summary.rel_path)
                } else {
                    format!("{}::{n}", summary.rel_path)
                }
            });
            funcs.push(FuncMeta {
                id: fid,
                file: summary.file_id,
                callable: f.callable,
                name: f.name.clone(),
                qualified_name: qualified,
                param_count: f.param_count,
                param_names: f.param_names.clone(),
                is_method: false,
                is_pointer_receiver: false,
                is_decorated: false,
                is_module: false,
                origin: f.origin,
            });
            local_to_func.insert((summary.file_id, f.callable), fid);

            if let Some(name) = &f.name {
                if f.is_static {
                    tu_static
                        .entry((summary.file_id, name.clone()))
                        .or_default()
                        .push(fid);
                    static_by_name.entry(name.as_str()).or_default().push((
                        summary.file_id,
                        fid,
                        f,
                    ));
                } else {
                    global_external.entry(name.clone()).or_default().push((
                        summary.file_id,
                        f.origin,
                        fid,
                    ));
                }
            }
        }
    }

    // 2. Detect true duplicate external definitions across distinct translation units
    //    (ignoring identical header-originated inline definitions at the same `(origin.file, origin.range)`
    //    and ignoring same-TU dual-branch `#ifdef` definitions which already emit `AmbiguousPreprocessorBranch`).
    let mut ambiguous_external_names: FxHashSet<String> = FxHashSet::default();
    for (name, defs) in &global_external {
        let mut distinct_origin_tus: BTreeMap<(FileId, ByteSpan), BTreeSet<FileId>> =
            BTreeMap::new();
        for &(tu_file, origin, _fid) in defs {
            distinct_origin_tus
                .entry((origin.file, origin.range))
                .or_default()
                .insert(tu_file);
        }
        if distinct_origin_tus.len() > 1 {
            // Check whether the distinct definitions come from more than one TU.
            let unique_tus: BTreeSet<FileId> = defs.iter().map(|&(tu, _, _)| tu).collect();
            if unique_tus.len() > 1 {
                ambiguous_external_names.insert(name.clone());
                for &(_tu, origin, _fid) in defs {
                    incomplete_set.insert(IncompleteSiteKey::new(
                        origin.file,
                        origin.range,
                        IncompleteCode::AmbiguousExternalDefinition,
                        None,
                    ));
                }
            }
        }
    }

    let mut all_extern_decls: FxHashSet<String> = FxHashSet::default();
    for summary in &sorted {
        for decl in &summary.extern_decls {
            all_extern_decls.insert(decl.clone());
        }
    }

    let max_poly = config.max_polymorphic_targets.max(1) as usize;
    let mut call_graph = CallGraph::new();

    let lookup_files = sorted.iter().map(|s| {
        let names = s.other_names.iter().map(String::as_str);
        let of_functions = names.filter(|name| static_by_name.contains_key(name));
        LookupFile {
            file: s.file_id,
            path: &s.rel_path,
            unresolved: &s.unresolved_includes,
            other_names: of_functions.map(Cow::from).collect(),
        }
    });
    let lookup = HeaderLookup::new(lookup_files.collect());

    // Helper closure to resolve a C function name from `tu_file` honoring C linkage.
    let resolve_c_name = |tu_file: FileId,
                          guess: &dyn Fn(&str) -> Option<Guess>,
                          name: &str,
                          call_origin: OriginSpan,
                          incomplete: &mut BTreeSet<IncompleteSiteKey>|
     -> Option<CallResolution> {
        // Step 1: Strictly TU-local `static` internal linkage (never visible across `.c` files!).
        if let Some(static_fids) = tu_static.get(&(tu_file, name.to_string())) {
            let mut targets = static_fids.clone();
            targets.sort_unstable();
            targets.dedup();
            return Some(if targets.len() == 1 {
                CallResolution::Resolved(targets)
            } else {
                CallResolution::PolymorphicMayTaint(targets)
            });
        }

        // Step 2: Project-wide external linkage.
        if let Some(ext_defs) = global_external.get(name) {
            // Deduplicate identical definitions sharing `(origin.file, origin.range)` (e.g. header
            // inline included in multiple TUs), preferring the caller's own TU instance if present.
            let mut by_origin: BTreeMap<(FileId, ByteSpan), FuncId> = BTreeMap::new();
            for &(def_tu, origin, fid) in ext_defs {
                let key = (origin.file, origin.range);
                match by_origin.entry(key) {
                    std::collections::btree_map::Entry::Vacant(v) => {
                        v.insert(fid);
                    }
                    std::collections::btree_map::Entry::Occupied(mut o) => {
                        if def_tu == tu_file {
                            o.insert(fid);
                        }
                    }
                }
            }

            let mut targets: Vec<FuncId> = by_origin.into_values().collect();
            targets.sort_unstable();
            targets.dedup();

            let is_ambiguous = ambiguous_external_names.contains(name);
            if is_ambiguous {
                incomplete.insert(IncompleteSiteKey::new(
                    call_origin.file,
                    call_origin.range,
                    IncompleteCode::AmbiguousExternalDefinition,
                    None,
                ));
            }
            // Neither the file nor a header of it defines this library function. The definition
            // may be a stub, or belong to another program of the scan.
            let is_of_unit = ext_defs.iter().any(|&(unit, ..)| unit == tu_file);
            return Some(if !is_of_unit && is_known_c_stdlib_fn(name) {
                CallResolution::Guessed {
                    targets,
                    certain: false,
                }
            } else if is_ambiguous || targets.len() > 1 {
                CallResolution::PolymorphicMayTaint(targets)
            } else {
                CallResolution::Resolved(targets)
            });
        }

        // Step 3: `static` functions of headers whose `#include` was not found.
        let mut found = guess(name)?;
        // The library function of that name may be meant as well.
        found.certain &= !is_known_c_stdlib_fn(name);
        Some(found.record(call_origin, incomplete))
    };

    // 3. Populate call graph edges across all translation units.
    for summary in &sorted {
        let text = LazyCell::new(|| lookup.text_of(summary.file_id));
        for f in &summary.funcs {
            let Some(&caller_fid) = local_to_func.get(&(summary.file_id, f.callable)) else {
                continue;
            };
            for call in &f.calls {
                let site_key = CallSiteKey::new(summary.file_id, f.callable, call.instr);
                let guess = |name: &str| {
                    let in_text = static_by_name
                        .get(name)?
                        .iter()
                        .filter(|(file, _, _)| lookup.may_include(&text, *file));
                    let by_file = in_text
                        .map(|&(file, func, f)| (file, func, f))
                        .collect::<Vec<_>>();
                    let candidates = by_file.chunk_by(|a, b| a.0 == b.0).map(|funcs| {
                        let fitting = funcs.iter().filter(|(_, _, f)| {
                            f.arity.is_none_or(|(least, more)| {
                                call.arg_count == least || (more && call.arg_count > least)
                            })
                        });
                        Fitting {
                            file: funcs[0].0,
                            always: funcs.iter().all(|(_, _, f)| !f.is_conditional),
                            funcs: fitting.map(|&(_, func, f)| (func, f.origin)).collect(),
                        }
                    });
                    lookup.guess(&text, &[name], max_poly, candidates)
                };

                // Case A: Locally tracked direct or struct-field function pointer (`fn = helper; fn(x)` / `o.exec = helper; o.exec(x)`).
                if let Some(bound_names) = &call.bound_fn_ptr_targets {
                    let mut all_targets: Vec<FuncId> = Vec::new();
                    let mut is_poly = bound_names.len() > 1;
                    let mut is_guessed = false;
                    let mut may_be_external = false;
                    for target_name in bound_names {
                        if let Some(res) = resolve_c_name(
                            summary.file_id,
                            &guess,
                            target_name,
                            call.origin,
                            &mut incomplete_set,
                        ) {
                            if matches!(res, CallResolution::PolymorphicMayTaint(_)) {
                                is_poly = true;
                            }
                            is_guessed |= matches!(res, CallResolution::Guessed { .. });
                            may_be_external |= res.may_be_external();
                            all_targets.extend_from_slice(res.targets());
                        } else {
                            may_be_external = true;
                        }
                    }
                    all_targets.sort_unstable();
                    all_targets.dedup();
                    if !all_targets.is_empty() {
                        if all_targets.len() > max_poly {
                            all_targets.truncate(max_poly);
                            may_be_external = true;
                            incomplete_set.insert(IncompleteSiteKey::new(
                                call.origin.file,
                                call.origin.range,
                                IncompleteCode::PolymorphicTargetBudgetExceeded,
                                None,
                            ));
                        }
                        let resolution = if is_guessed {
                            CallResolution::Guessed {
                                targets: all_targets,
                                certain: !may_be_external,
                            }
                        } else if all_targets.len() == 1 && !is_poly {
                            CallResolution::Resolved(all_targets)
                        } else {
                            CallResolution::PolymorphicMayTaint(all_targets)
                        };
                        call_graph.insert_site(
                            site_key,
                            CallSiteMeta {
                                caller: caller_fid,
                                resolution,
                                self_args: SelfArg::None.into(),
                            },
                        );
                    } else if !summary
                        .matched_indirect_sites
                        .contains(&(f.callable, call.instr))
                        && bound_names.iter().any(|name| {
                            !all_extern_decls.contains(name) && !is_known_c_stdlib_fn(name)
                        })
                    {
                        // Unresolved indirect target that is neither a project function, declared
                        // external prototype, known C stdlib function, nor matched local sink/source/sanitizer.
                        incomplete_set.insert(IncompleteSiteKey::new(
                            call.origin.file,
                            call.origin.range,
                            IncompleteCode::DynamicDispatchOrReflection,
                            None,
                        ));
                        call_graph.insert_site(
                            site_key,
                            CallSiteMeta {
                                caller: caller_fid,
                                resolution: CallResolution::Unresolved(
                                    IncompleteCode::DynamicDispatchOrReflection,
                                ),
                                self_args: SelfArg::None.into(),
                            },
                        );
                    }
                    continue;
                }

                // Case B: Opaque callback / unbound function pointer (`cb(x)`, `o.exec(x)`, `(*fp)(x)`).
                if call.is_opaque_indirect {
                    incomplete_set.insert(IncompleteSiteKey::new(
                        call.origin.file,
                        call.origin.range,
                        IncompleteCode::DynamicDispatchOrReflection,
                        None,
                    ));
                    call_graph.insert_site(
                        site_key,
                        CallSiteMeta {
                            caller: caller_fid,
                            resolution: CallResolution::Unresolved(
                                IncompleteCode::DynamicDispatchOrReflection,
                            ),
                            self_args: SelfArg::None.into(),
                        },
                    );
                    continue;
                }

                // Case C: Direct named function call (`run_cmd(x)`).
                if let Some(name) = &call.direct_name
                    && let Some(mut resolution) = resolve_c_name(
                        summary.file_id,
                        &guess,
                        name,
                        call.origin,
                        &mut incomplete_set,
                    )
                {
                    if let CallResolution::PolymorphicMayTaint(ref mut ts)
                    | CallResolution::Guessed {
                        targets: ref mut ts,
                        ..
                    } = resolution
                        && ts.len() > max_poly
                    {
                        ts.truncate(max_poly);
                        incomplete_set.insert(IncompleteSiteKey::new(
                            call.origin.file,
                            call.origin.range,
                            IncompleteCode::PolymorphicTargetBudgetExceeded,
                            None,
                        ));
                    }
                    call_graph.insert_site(
                        site_key,
                        CallSiteMeta {
                            caller: caller_fid,
                            resolution,
                            self_args: SelfArg::None.into(),
                        },
                    );
                }
            }
        }
    }

    // Record every remaining call: the solver reports the ones a tainted value reaches.
    for summary in &sorted {
        for f in &summary.funcs {
            let Some(&caller) = local_to_func.get(&(summary.file_id, f.callable)) else {
                continue;
            };
            for call in &f.calls {
                let site_key = CallSiteKey::new(summary.file_id, f.callable, call.instr);
                if call_graph.site(&site_key).is_some() {
                    continue;
                }
                let is_stdlib = call
                    .direct_name
                    .as_deref()
                    .is_some_and(is_known_c_stdlib_fn);
                call_graph.insert_site(
                    site_key,
                    CallSiteMeta {
                        caller,
                        resolution: unknown_callee_resolution(is_stdlib),
                        self_args: SelfArg::None.into(),
                    },
                );
            }
        }
    }

    ProgramModel {
        funcs,
        local_to_func,
        call_graph,
        probed_missing_paths,
        resolved_roots: Vec::new(),
        incomplete: incomplete_set.into_iter().collect(),
    }
}

/// Resolution of a call to code outside the project: a library function with known behaviour
/// resolves to nothing, anything else is unresolved.
pub(crate) fn unknown_callee_resolution(is_known_library_fn: bool) -> CallResolution {
    if is_known_library_fn {
        CallResolution::Resolved(Vec::new())
    } else {
        CallResolution::Unresolved(IncompleteCode::UnsupportedLanguageConstruct)
    }
}

/// Whether `callee`, if it is no function of the project, is a C library function whose effect is
/// known: what a library model says, or only a result that depends on its arguments.
pub(crate) fn is_known_c_stdlib_fn(callee: &str) -> bool {
    matches!(
        without_std_prefix(callee),
        "system"
            | "popen"
            | "pclose"
            | "puts"
            | "fputs"
            | "printf"
            | "fprintf"
            | "sprintf"
            | "snprintf"
            | "vprintf"
            | "vfprintf"
            | "vsprintf"
            | "vsnprintf"
            | "strcpy"
            | "strncpy"
            | "strcat"
            | "strncat"
            | "stpcpy"
            | "stpncpy"
            | "memcpy"
            | "memmove"
            | "memset"
            | "memcmp"
            | "strlen"
            | "strcmp"
            | "strncmp"
            | "strchr"
            | "strrchr"
            | "strstr"
            | "strdup"
            | "strndup"
            | "fopen"
            | "freopen"
            | "fclose"
            | "fread"
            | "fwrite"
            | "fgets"
            | "open"
            | "close"
            | "read"
            | "write"
            | "getenv"
            | "malloc"
            | "calloc"
            | "realloc"
            | "free"
            | "exit"
            | "_exit"
            | "abort"
            | "atoi"
            | "atol"
            | "strtol"
            | "strtoul"
            | "execl"
            | "execle"
            | "execlp"
            | "execv"
            | "execve"
            | "execvp"
    )
}
