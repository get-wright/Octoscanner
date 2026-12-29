//! Standalone Go `ProgramIndex` / `GoIndexAdapter` per ADR 0002, ADR 0004, and ADR 0005.
//!
//! Parses `go.mod`, `go.work`, filename suffixes (`_GOOS`, `_GOARCH`, `_GOOS_GOARCH`,
//! `_unix`, `_test`), `//go:build` boolean expressions, and legacy `// +build` lines
//! directly as data — NEVER invoking the `go` toolchain.
//!
//! Resolves same-package multi-file calls, cross-package module imports (including
//! `replace` and `go.work` workspaces), import aliases, dot-imports, struct & pointer
//! method sets with embedded-field promotion, direct pointer-receiver mutations,
//! bounded structural interface matching (`PolymorphicMayTaint`), and `go f(x)` as
//! `FireAndForget`, while emitting explicit **Incomplete analysis** diagnostics for
//! missing build metadata, inactive build-constraint files, external interfaces,
//! polymorphic target budget overflow, and cgo (`import "C"` / `C.*`) calls.

use crate::go_cfg::spelled_callee;
use crate::go_lower::is_other_or_punctuated_type;
use crate::go_names::package_name;
use crate::nesting::{InnerCall, inner_call_sites, inner_calls};
use crate::vocab;
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, CallResolution, CallSiteKey, CallSiteMeta,
    CallTarget, CallableId, ContainerKind, FileCfgs, FileId, FuncId, FuncMeta, IlInstrKind,
    IlNodeId, IncompleteCode, IncompleteSiteKey, NormalizedAst, OriginSpan, PathExistenceProbe,
    ProgramModel, RvalKind, SelfArg, Vocab,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

// =============================================================================
// Target configuration & build constraints
// =============================================================================

/// Deterministic Go target platform configuration (`cgo` defaults to `false`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoTargetConfig {
    pub goos: String,
    pub goarch: String,
    pub include_tests: bool,
}

impl Default for GoTargetConfig {
    fn default() -> Self {
        Self::host_default()
    }
}

impl GoTargetConfig {
    /// Returns the host platform mapped to canonical Go `GOOS`/`GOARCH` names with `cgo` off.
    pub fn host_default() -> Self {
        let goos = match std::env::consts::OS {
            "macos" => "darwin",
            "windows" => "windows",
            "linux" => "linux",
            "freebsd" => "freebsd",
            "openbsd" => "openbsd",
            "netbsd" => "netbsd",
            "dragonfly" => "dragonfly",
            "android" => "android",
            "ios" => "ios",
            "solaris" => "solaris",
            "illumos" => "illumos",
            "aix" => "aix",
            other => other,
        };
        let goarch = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            "x86" => "386",
            "arm" => "arm",
            "riscv64" => "riscv64",
            "powerpc64" => {
                if cfg!(target_endian = "little") {
                    "ppc64le"
                } else {
                    "ppc64"
                }
            }
            "s390x" => "s390x",
            "loongarch64" => "loong64",
            other => other,
        };
        Self {
            goos: goos.to_string(),
            goarch: goarch.to_string(),
            include_tests: false,
        }
    }

    pub fn new(goos: impl Into<String>, goarch: impl Into<String>) -> Self {
        Self {
            goos: goos.into(),
            goarch: goarch.into(),
            include_tests: false,
        }
    }
}

/// Configuration for the Go [`GoIndexAdapter`].
#[derive(Clone, Debug)]
pub struct GoIndexConfig {
    pub metadata: GoWorkspaceMetadata,
    pub max_polymorphic_targets: u32,
}

impl Default for GoIndexConfig {
    fn default() -> Self {
        Self {
            metadata: GoWorkspaceMetadata::default(),
            max_polymorphic_targets: octo_core::limits::MAX_POLYMORPHIC_TARGETS,
        }
    }
}

/// Result of evaluating Go filename suffixes and `//go:build` / `// +build` tags.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoBuildEval {
    /// Whether the file participates in the active target build.
    pub active: bool,
    /// Optional diagnostic code (`ExcludedByBuildConstraint` or `UnsupportedLanguageConstruct`).
    pub diagnostic: Option<IncompleteCode>,
}

const KNOWN_GOOS: &[&str] = &[
    "aix",
    "android",
    "darwin",
    "dragonfly",
    "freebsd",
    "illumos",
    "ios",
    "js",
    "linux",
    "netbsd",
    "openbsd",
    "plan9",
    "solaris",
    "wasip1",
    "windows",
];

const KNOWN_GOARCH: &[&str] = &[
    "386",
    "amd64",
    "amd64p32",
    "arm",
    "arm64",
    "arm64be",
    "armbe",
    "loong64",
    "mips",
    "mips64",
    "mips64le",
    "mips64p32",
    "mips64p32le",
    "mipsle",
    "ppc",
    "ppc64",
    "ppc64le",
    "riscv",
    "riscv64",
    "s390",
    "s390x",
    "sparc",
    "sparc64",
    "wasm",
];

fn is_known_goos(s: &str) -> bool {
    KNOWN_GOOS.contains(&s)
}

fn is_known_goarch(s: &str) -> bool {
    KNOWN_GOARCH.contains(&s)
}

fn is_unix_goos(goos: &str) -> bool {
    matches!(
        goos,
        "aix"
            | "android"
            | "darwin"
            | "dragonfly"
            | "freebsd"
            | "illumos"
            | "ios"
            | "linux"
            | "netbsd"
            | "openbsd"
            | "solaris"
    )
}

/// Evaluates whether a Go file name satisfies Go's implicit `_GOOS`, `_GOARCH`, `_GOOS_GOARCH`,
/// `_unix`, `_test`, and leading `_`/`.` rules for `target`.
pub fn matches_go_filename_constraints(rel_path: &str, target: &GoTargetConfig) -> bool {
    let norm = rel_path.replace('\\', "/");
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    if file_name.starts_with('_') || file_name.starts_with('.') {
        return false;
    }
    let Some(mut stem) = file_name.strip_suffix(".go") else {
        return true;
    };
    if let Some(stripped) = stem.strip_suffix("_test") {
        if !target.include_tests {
            return false;
        }
        stem = stripped;
    }
    let parts: Vec<&str> = stem.split('_').collect();
    if parts.len() >= 3 {
        let last = parts[parts.len() - 1];
        let prev = parts[parts.len() - 2];
        if is_known_goos(prev) && is_known_goarch(last) {
            return prev == target.goos && last == target.goarch;
        }
    }
    if parts.len() >= 2 {
        let last = parts[parts.len() - 1];
        if last == "unix" {
            return is_unix_goos(&target.goos);
        }
        if is_known_goos(last) {
            return last == target.goos;
        }
        if is_known_goarch(last) {
            return last == target.goarch;
        }
    }
    true
}

/// Evaluates a Go source file's header build constraints (`//go:build` or legacy `// +build`)
/// together with its filename suffix constraints for one deterministic `target`.
pub fn eval_go_file_build_constraint(
    rel_path: &str,
    source: &str,
    target: &GoTargetConfig,
) -> GoBuildEval {
    if !matches_go_filename_constraints(rel_path, target) {
        return GoBuildEval {
            active: false,
            diagnostic: Some(IncompleteCode::ExcludedByBuildConstraint),
        };
    }
    let (go_build_lines, plus_build_lines) = extract_build_comment_lines(source);
    if !go_build_lines.is_empty() {
        // Per Go spec, multiple //go:build lines are invalid; evaluate the first (and report if malformed/multiple).
        let expr = go_build_lines[0];
        let mut extra_diag = if go_build_lines.len() > 1 {
            Some(IncompleteCode::UnsupportedLanguageConstruct)
        } else {
            None
        };
        return match eval_go_build_expr(expr, target) {
            Some(true) => GoBuildEval {
                active: true,
                diagnostic: extra_diag,
            },
            Some(false) => GoBuildEval {
                active: false,
                diagnostic: Some(IncompleteCode::ExcludedByBuildConstraint),
            },
            None => {
                extra_diag = Some(IncompleteCode::UnsupportedLanguageConstruct);
                GoBuildEval {
                    active: true,
                    diagnostic: extra_diag,
                }
            }
        };
    }
    if !plus_build_lines.is_empty() {
        let mut all_ok = true;
        let mut malformed = false;
        for line in plus_build_lines {
            match eval_plus_build_line(line, target) {
                Some(ok) => all_ok &= ok,
                None => {
                    malformed = true;
                }
            }
        }
        if malformed {
            return GoBuildEval {
                active: true,
                diagnostic: Some(IncompleteCode::UnsupportedLanguageConstruct),
            };
        }
        return if all_ok {
            GoBuildEval {
                active: true,
                diagnostic: None,
            }
        } else {
            GoBuildEval {
                active: false,
                diagnostic: Some(IncompleteCode::ExcludedByBuildConstraint),
            }
        };
    }
    GoBuildEval {
        active: true,
        diagnostic: None,
    }
}

fn extract_build_comment_lines(source: &str) -> (Vec<&str>, Vec<&str>) {
    let mut go_build = Vec::new();
    let mut plus_build = Vec::new();
    let mut in_block_comment = false;

    for raw_line in source.lines() {
        let line = raw_line.trim();
        if in_block_comment {
            if let Some(idx) = line.find("*/") {
                in_block_comment = false;
                let rest = line[idx + 2..].trim();
                if rest.starts_with("package ") || rest == "package" {
                    break;
                }
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("//go:build") {
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                go_build.push(rest.trim());
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("// +build") {
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                plus_build.push(rest.trim());
            }
            continue;
        }
        if line.starts_with("//") {
            continue;
        }
        if line.starts_with("/*") {
            if !line.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        // First non-comment line (typically `package ...`) terminates the build-constraint header.
        break;
    }
    (go_build, plus_build)
}

fn eval_build_tag(tag: &str, target: &GoTargetConfig) -> bool {
    if tag == "ignore" {
        return false;
    }
    if tag == target.goos || tag == target.goarch {
        return true;
    }
    if tag == "unix" {
        return is_unix_goos(&target.goos);
    }
    if tag == "cgo" {
        return false;
    }
    if tag == "gc" {
        return true;
    }
    // Treat standard Go release tags `go1.N` (N <= 27) as satisfied.
    if let Some(rest) = tag.strip_prefix("go1.")
        && let Ok(minor) = rest.parse::<u32>()
        && minor <= 27
    {
        return true;
    }
    false
}

/// Evaluates a `//go:build` boolean expression (`&&`, `||`, `!`, parentheses, tags).
pub fn eval_go_build_expr(expr: &str, target: &GoTargetConfig) -> Option<bool> {
    let tokens = tokenize_build_expr(expr)?;
    let mut parser = BuildExprParser {
        tokens: &tokens,
        pos: 0,
        target,
    };
    let val = parser.parse_or()?;
    if parser.pos != parser.tokens.len() {
        return None;
    }
    Some(val)
}

#[derive(Debug, Eq, PartialEq)]
enum BuildTok<'a> {
    LParen,
    RParen,
    Not,
    And,
    Or,
    Tag(&'a str),
}

fn tokenize_build_expr(expr: &str) -> Option<Vec<BuildTok<'_>>> {
    let bytes = expr.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' => i += 1,
            b'(' => {
                toks.push(BuildTok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(BuildTok::RParen);
                i += 1;
            }
            b'!' => {
                toks.push(BuildTok::Not);
                i += 1;
            }
            b'&' if bytes.get(i + 1) == Some(&b'&') => {
                toks.push(BuildTok::And);
                i += 2;
            }
            b'|' if bytes.get(i + 1) == Some(&b'|') => {
                toks.push(BuildTok::Or);
                i += 2;
            }
            b if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
                {
                    i += 1;
                }
                toks.push(BuildTok::Tag(&expr[start..i]));
            }
            _ => return None,
        }
    }
    if toks.is_empty() {
        return None;
    }
    Some(toks)
}

struct BuildExprParser<'a> {
    tokens: &'a [BuildTok<'a>],
    pos: usize,
    target: &'a GoTargetConfig,
}

impl<'a> BuildExprParser<'a> {
    fn peek(&self) -> Option<&BuildTok<'a>> {
        self.tokens.get(self.pos)
    }

    fn parse_or(&mut self) -> Option<bool> {
        let mut lhs = self.parse_and()?;
        while self.peek() == Some(&BuildTok::Or) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            lhs = lhs || rhs;
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<bool> {
        let mut lhs = self.parse_unary()?;
        while self.peek() == Some(&BuildTok::And) {
            self.pos += 1;
            let rhs = self.parse_unary()?;
            lhs = lhs && rhs;
        }
        Some(lhs)
    }

    fn parse_unary(&mut self) -> Option<bool> {
        match self.peek()? {
            BuildTok::Not => {
                self.pos += 1;
                Some(!self.parse_unary()?)
            }
            BuildTok::LParen => {
                self.pos += 1;
                let v = self.parse_or()?;
                if self.peek() != Some(&BuildTok::RParen) {
                    return None;
                }
                self.pos += 1;
                Some(v)
            }
            BuildTok::Tag(tag) => {
                let v = eval_build_tag(tag, self.target);
                self.pos += 1;
                Some(v)
            }
            _ => None,
        }
    }
}

/// Evaluates a legacy `// +build` line: space-separated OR terms of comma-separated AND tags.
pub fn eval_plus_build_line(line: &str, target: &GoTargetConfig) -> Option<bool> {
    let line = line.trim();
    if line.is_empty() {
        return Some(false);
    }
    let mut line_val = false;
    for or_term in line.split_whitespace() {
        let mut term_val = true;
        for factor in or_term.split(',') {
            if factor.is_empty() {
                return None;
            }
            if let Some(neg) = factor.strip_prefix('!') {
                if neg.is_empty() || neg.starts_with('!') {
                    return None;
                }
                term_val &= !eval_build_tag(neg, target);
            } else {
                term_val &= eval_build_tag(factor, target);
            }
        }
        line_val |= term_val;
    }
    Some(line_val)
}

// =============================================================================
// go.mod & go.work parsing (pure data — NEVER invokes `go`)
// =============================================================================

/// A `replace` directive mapping a module path prefix to a replacement local directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoReplace {
    pub old_path: String,
    /// Normalized forward-slash directory path relative to scan root (when local).
    pub new_dir: String,
}

/// Parsed `go.mod` metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoModule {
    /// Directory containing this `go.mod` (normalized forward slashes; `""` for scan root).
    pub dir: String,
    /// Declared `module` import path prefix.
    pub module_path: String,
    /// Local filesystem `replace` directives.
    pub replaces: Vec<GoReplace>,
}

/// Parsed `go.work` metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoWorkspace {
    /// Directory containing this `go.work` (normalized forward slashes; `""` for scan root).
    pub dir: String,
    /// Member module directories from `use` directives (normalized relative to scan root).
    pub uses: Vec<String>,
    /// Workspace-level `replace` directives (override member `go.mod` replaces per Go spec).
    pub replaces: Vec<GoReplace>,
}

/// Aggregated `go.mod` and `go.work` metadata discovered for a scan.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GoWorkspaceMetadata {
    pub modules: Vec<GoModule>,
    pub workspaces: Vec<GoWorkspace>,
}

impl GoWorkspaceMetadata {
    /// A package's own module path, even if no file imports it. This is only for reporting
    /// source shadowing: an actual import also depends on the importing file and replacements.
    pub fn package_dir(&self, path: &str) -> Option<String> {
        let (module, suffix) = match_best_module(self.modules.iter(), path)?;
        let dir = join_and_normalize_dir(&module.dir, suffix);
        let nested = self
            .modules
            .iter()
            .any(|other| other.dir.len() > module.dir.len() && is_in_dir(&dir, &other.dir));
        (!nested).then_some(dir)
    }
    pub fn has_any(&self) -> bool {
        !self.modules.is_empty() || !self.workspaces.is_empty()
    }
}

/// Shared block/directive line parser for `go.mod` and `go.work` files.
fn parse_go_directive_lines(content: &str, mut on_directive: impl FnMut(&str, &str)) {
    let mut block: Option<String> = None;

    for raw in content.lines() {
        let stripped = strip_go_mod_comment(raw);
        let line = stripped.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(ref kind) = block {
            if line == ")" {
                block = None;
                continue;
            }
            let inner = line.strip_suffix(')').map(str::trim);
            let body = inner.unwrap_or(line);
            if !body.is_empty() {
                on_directive(kind, body);
            }
            if inner.is_some() {
                block = None;
            }
            continue;
        }

        let tokens = tokenize_go_mod_line(line);
        if tokens.is_empty() {
            continue;
        }
        let kw = tokens[0].as_str();
        if tokens.get(1).map(String::as_str) == Some("(") {
            if let Some(after_open) = line.find('(').map(|i| line[i + 1..].trim()) {
                if let Some(inner) = after_open.strip_suffix(')').map(str::trim) {
                    if !inner.is_empty() {
                        on_directive(kw, inner);
                    }
                } else {
                    if !after_open.is_empty() {
                        on_directive(kw, after_open);
                    }
                    block = Some(kw.to_string());
                }
            }
        } else if let Some(rest) = line.strip_prefix(kw) {
            let body = rest.trim();
            if !body.is_empty() {
                on_directive(kw, body);
            }
        }
    }
}

/// Parses a `go.mod` file located at directory `mod_dir` (normalized relative to scan root).
pub fn parse_go_mod(mod_dir: &str, content: &str) -> Option<GoModule> {
    let dir = normalize_rel_dir(mod_dir);
    let mut module_path: Option<String> = None;
    let mut replaces = Vec::new();

    parse_go_directive_lines(content, |kw, body| match kw {
        "module" => {
            if let Some(mp) = tokenize_go_mod_line(body).into_iter().next() {
                module_path = Some(mp);
            }
        }
        "replace" => {
            if let Some(rep) = parse_replace_spec(&dir, body) {
                replaces.push(rep);
            }
        }
        _ => {}
    });

    module_path.map(|mp| GoModule {
        dir,
        module_path: mp,
        replaces,
    })
}

/// Parses a `go.work` file located at directory `work_dir` (normalized relative to scan root).
pub fn parse_go_work(work_dir: &str, content: &str) -> GoWorkspace {
    let dir = normalize_rel_dir(work_dir);
    let mut uses = Vec::new();
    let mut replaces = Vec::new();

    parse_go_directive_lines(content, |kw, body| match kw {
        "use" => {
            if let Some(target) = tokenize_go_mod_line(body).into_iter().next() {
                uses.push(join_and_normalize_dir(&dir, &target));
            }
        }
        "replace" => {
            if let Some(rep) = parse_replace_spec(&dir, body) {
                replaces.push(rep);
            }
        }
        _ => {}
    });

    GoWorkspace {
        dir,
        uses,
        replaces,
    }
}

fn strip_go_mod_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_raw = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' if !in_raw => {
                if in_double && i > 0 && bytes[i - 1] == b'\\' {
                    // escaped quote
                } else {
                    in_double = !in_double;
                }
            }
            b'`' if !in_double => in_raw = !in_raw,
            b'/' if !in_double && !in_raw && bytes.get(i + 1) == Some(&b'/') => {
                return &line[..i];
            }
            _ => {}
        }
        i += 1;
    }
    line
}

fn tokenize_go_mod_line(line: &str) -> Vec<String> {
    let mut toks = Vec::new();
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        if chars[i] == '(' || chars[i] == ')' {
            toks.push(chars[i].to_string());
            i += 1;
            continue;
        }
        if chars[i] == '"' {
            i += 1;
            let mut s = String::new();
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                }
                s.push(chars[i]);
                i += 1;
            }
            if i < chars.len() {
                i += 1;
            }
            toks.push(s);
            continue;
        }
        if chars[i] == '`' {
            i += 1;
            let mut s = String::new();
            while i < chars.len() && chars[i] != '`' {
                s.push(chars[i]);
                i += 1;
            }
            if i < chars.len() {
                i += 1;
            }
            toks.push(s);
            continue;
        }
        let start = i;
        while i < chars.len() && !chars[i].is_whitespace() && chars[i] != '(' && chars[i] != ')' {
            i += 1;
        }
        toks.push(chars[start..i].iter().collect());
    }
    toks
}

fn parse_replace_spec(base_dir: &str, spec: &str) -> Option<GoReplace> {
    let tokens = tokenize_go_mod_line(spec);
    let arrow = tokens.iter().position(|t| t == "=>")?;
    if arrow == 0 || arrow + 1 >= tokens.len() {
        return None;
    }
    let old_path = tokens[0].clone();
    let new_target = &tokens[arrow + 1];
    // Only record local filesystem replacements (module replacement with version has 2 tokens on RHS).
    let is_local = new_target.starts_with("./")
        || new_target.starts_with("../")
        || new_target == "."
        || new_target == ".."
        || new_target.starts_with('/')
        || tokens.len() == arrow + 2;
    if !is_local {
        return None;
    }
    let new_dir = join_and_normalize_dir(base_dir, new_target);
    Some(GoReplace { old_path, new_dir })
}

fn normalize_rel_dir(path: &str) -> String {
    let s = path.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(&last) = parts.last()
                    && last != ".."
                {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn join_and_normalize_dir(base: &str, rel: &str) -> String {
    let rel_norm = rel.replace('\\', "/");
    if rel_norm.starts_with('/') {
        return normalize_rel_dir(&rel_norm);
    }
    if base.is_empty() {
        normalize_rel_dir(&rel_norm)
    } else {
        normalize_rel_dir(&format!("{base}/{rel_norm}"))
    }
}

fn parent_dir(rel_path: &str) -> String {
    let norm = rel_path.replace('\\', "/");
    match norm.rfind('/') {
        Some(idx) => normalize_rel_dir(&norm[..idx]),
        None => String::new(),
    }
}

/// Strips a Go major-version suffix (`/v2`, `/v3`, ...) from a module path when present.
pub(crate) fn strip_major_version_suffix(module_path: &str) -> Option<&str> {
    let idx = module_path.rfind("/v")?;
    let ver = &module_path[idx + 2..];
    if !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit()) {
        let n: u32 = ver.parse().ok()?;
        if n >= 2 {
            return Some(&module_path[..idx]);
        }
    }
    None
}

// =============================================================================
// Lightweight per-file summary & zero-offset export summary (ADR 0005)
// =============================================================================

/// Parsed reference to a Go type name (unqualified or `qualifier.Name`).
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct GoTypeRef {
    pub qualifier: Option<String>,
    pub name: String,
}

/// Parsed Go `import` entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoImport {
    pub path: String,
    pub alias: GoImportAlias,
    pub span: ByteSpan,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GoImportAlias {
    /// Default qualifier (imported package's declared `package` name).
    Default,
    /// Explicit local qualifier `import h "mod/pkg"`.
    Named(String),
    /// Dot-import `import . "mod/pkg"`.
    Dot,
    /// Blank import `import _ "mod/pkg"`.
    Blank,
}

/// Parsed Go type declaration summary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoTypeSummary {
    pub name: String,
    pub kind: GoTypeKindSummary,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GoTypeKindSummary {
    Struct {
        embeds: Vec<GoTypeRef>,
        fields: BTreeMap<String, GoTypeRef>,
    },
    Interface {
        embeds: Vec<GoTypeRef>,
        methods: Vec<(String, Option<usize>)>,
    },
    Other,
}

/// Simple local type-binding fact extracted from a Go CFG/AST (taint-independent).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GoBindingFact {
    /// Declared type on a parameter or `var x T`.
    DeclaredType { var: String, ty: GoTypeRef },
    /// Composite literal assignment `x := T{...}` or `x := &pkg.T{...}`.
    CompositeLit { var: String, ty: GoTypeRef },
    /// Type assertion `x := v.(T)` or `x := v.(*pkg.T)`.
    TypeAssert { var: String, ty: GoTypeRef },
    /// Simple call assignment `x := callee(...)` (uses callee return type).
    AssignCall {
        var: String,
        callee_qual: Option<String>,
        callee_name: String,
    },
    /// Simple variable copy `x := y` or `p := &y`.
    CopyVar { dst: String, src: String },
    /// Field copy `x := r.Field`.
    CopyField {
        dst: String,
        base: String,
        field: String,
    },
}

/// Call site extracted from a Go callable's CFG.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoCallHint {
    pub instr: IlNodeId,
    pub origin: OriginSpan,
    pub callee_name: Option<String>,
    pub is_dynamic: bool,
    /// The call is written as a conversion to a type, so it calls nothing.
    pub is_conversion: bool,
    /// The `T` of `(*T)(x)`, to be looked up: it is a conversion if `T` is a type.
    pub pointer_conversion: Option<String>,
    pub has_receiver: bool,
    /// What is called is a local variable.
    pub is_variable: bool,
    pub is_fire_and_forget: bool,
    /// When `callee_name` is `pkg.Func` or `recv.Method`, holds `(prefix, member)`.
    pub receiver_expr: Option<String>,
    pub member_name: Option<String>,
    /// The packages of the entries that explain the call. See
    /// [`Vocab::explaining_package`].
    pub explained_by: Option<Box<octo_core::library::LibraryPackages>>,
}

/// Callable summary extracted from one Go file.
#[derive(Clone, Debug)]
pub struct GoFuncSummary {
    pub callable: CallableId,
    pub name: Option<String>,
    /// For methods: `(receiver_param_name, receiver_type_name)`.
    pub receiver: Option<(Option<String>, String)>,
    /// True for pointer-receiver methods (`func (r *T) M(...)`), false for value receivers (`func (r T) M(...)`) and functions.
    pub is_pointer_receiver: bool,
    pub param_count: usize,
    pub param_names: Vec<String>,
    /// Parameter name -> declared named type ref (excluding receiver, which is in `receiver`).
    pub param_types: Vec<(String, GoTypeRef)>,
    /// First declared return type if it's a named type (for `x := NewStore()` inference).
    pub return_type: Option<GoTypeRef>,
    pub is_module: bool,
    pub origin: OriginSpan,
    pub bindings: Vec<GoBindingFact>,
    pub calls: Vec<GoCallHint>,
    /// For a function literal: the function or literal it is in.
    pub created_by: Option<CallableId>,
    /// The names of the variables it captures.
    pub captures: Vec<String>,
    pub inner_calls: Vec<InnerCall>,
}

/// Lightweight per-file Go summary extracted from `NormalizedAst` + `FileCfgs`.
#[derive(Clone, Debug)]
pub struct GoFileIndexSummary {
    pub file_id: FileId,
    pub rel_path: String,
    pub pkg_dir: String,
    pub package_name: String,
    pub imports: Vec<GoImport>,
    pub types: Vec<GoTypeSummary>,
    /// Top-level package variables with inferred/declared types.
    pub globals: Vec<(String, Option<GoTypeRef>)>,
    pub funcs: Vec<GoFuncSummary>,
    /// Pre-evaluated build constraint diagnostic (if excluded/malformed).
    pub build_eval: GoBuildEval,
    pub incomplete: Vec<IncompleteSiteKey>,
}

impl GoFileIndexSummary {}

/// Extracts a lightweight [`GoFileIndexSummary`] from a parsed Go file and its lowered CFGs.
pub fn extract_go_file_summary(
    file_id: FileId,
    rel_path: &str,
    ast: &NormalizedAst,
    cfgs: &FileCfgs,
    target: &GoTargetConfig,
    vocab: &Vocab,
) -> GoFileIndexSummary {
    let norm_rel = rel_path.replace('\\', "/");
    let pkg_dir = parent_dir(&norm_rel);
    let build_eval = eval_go_file_build_constraint(&norm_rel, &ast.text, target);

    let mut cfg_by_span: FxHashMap<ByteSpan, CallableId> = FxHashMap::default();
    let mut cfg_by_id: FxHashMap<CallableId, &octo_core::FunctionCfg> = FxHashMap::default();
    for cfg in &cfgs.cfgs {
        cfg_by_span.insert(cfg.origin.range, cfg.callable);
        cfg_by_id.insert(cfg.callable, cfg);
    }

    let mut package_name = String::new();
    let mut imports = Vec::new();
    let mut types = Vec::new();
    let mut globals = Vec::new();
    let mut funcs = Vec::new();
    let mut seen_funcs: FxHashSet<CallableId> = FxHashSet::default();
    let mut incomplete = cfgs.incomplete.clone();

    if let Some(code) = build_eval.diagnostic {
        incomplete.push(IncompleteSiteKey::new(
            file_id,
            ByteSpan::new(0, 0),
            code,
            None,
        ));
    }

    let root_children = ast.child_ids(ast.root).to_vec();
    for &kid in &root_children {
        let node = ast.node(kid);
        match node.kind {
            AstNodeKind::Declaration => {
                let text = ast.node_text(kid).trim_start();
                if text.starts_with("package ") || text == "package" {
                    if let Some(&name_id) = ast.child_ids(kid).first()
                        && ast.node(name_id).kind == AstNodeKind::Identifier
                    {
                        package_name = ast.node_text(name_id).to_string();
                    }
                } else if text.starts_with("type ") {
                    extract_type_decl(ast, kid, &mut types);
                } else if text.starts_with("var ") || text.starts_with("const ") {
                    extract_top_var_decl(ast, kid, &mut globals);
                }
            }
            AstNodeKind::Assign => {
                extract_top_assign(ast, kid, &mut globals);
            }
            AstNodeKind::Import => {
                extract_imports(ast, kid, &mut imports);
            }
            AstNodeKind::FunctionDef => {
                if let Some(&cid) = cfg_by_span.get(&node.span)
                    && let Some(&cfg) = cfg_by_id.get(&cid)
                {
                    seen_funcs.insert(cid);
                    funcs.push(extract_go_func_summary(ast, cfgs, kid, cfg, vocab));
                }
            }
            _ => {}
        }
    }

    // Include `<init>` and any nested closures/lambdas not walked at top level.
    for cfg in &cfgs.cfgs {
        if !seen_funcs.contains(&cfg.callable) {
            seen_funcs.insert(cfg.callable);
            if let Some(literal) = cfg.origin_ast
                && ast.node(literal).kind == AstNodeKind::Lambda
            {
                funcs.push(extract_go_func_summary(ast, cfgs, literal, cfg, vocab));
                continue;
            }
            let is_module = cfg.name.as_deref() == Some("<init>") || cfg.name.is_none();
            let calls = extract_go_cfg_calls(ast, cfg, vocab);
            let mut bindings = Vec::new();
            if is_module {
                for &kid in &root_children {
                    if ast.node(kid).kind == AstNodeKind::Declaration {
                        let text = ast.node_text(kid).trim_start();
                        if text.starts_with("var ") || text.starts_with("const ") {
                            for &spec in ast.child_ids(kid) {
                                collect_binding_facts_from_stmt(ast, spec, &mut bindings);
                            }
                        }
                    } else if ast.node(kid).kind == AstNodeKind::Assign {
                        collect_binding_facts_from_stmt(ast, kid, &mut bindings);
                    }
                }
            }
            funcs.push(GoFuncSummary {
                callable: cfg.callable,
                name: cfg.name.clone(),
                receiver: None,
                is_pointer_receiver: false,
                param_count: cfg.params.len(),
                param_names: cfg
                    .params
                    .iter()
                    .map(|&sid| cfgs.symbols.symbol(sid).name.clone())
                    .collect(),
                param_types: Vec::new(),
                return_type: None,
                is_module,
                origin: cfg.origin,
                bindings,
                calls,
                created_by: None,
                captures: Vec::new(),
                inner_calls: inner_calls(cfg, ast),
            });
        }
    }

    funcs.sort_unstable_by_key(|f| f.callable);
    GoFileIndexSummary {
        file_id,
        rel_path: norm_rel,
        pkg_dir,
        package_name,
        imports,
        types,
        globals,
        funcs,
        build_eval,
        incomplete,
    }
}

pub(crate) fn extract_imports(ast: &NormalizedAst, node_id: AstNodeId, out: &mut Vec<GoImport>) {
    let kids = ast.child_ids(node_id);
    // `import_declaration` or `import_spec_list`: recurse into children.
    if kids
        .iter()
        .any(|&c| ast.node(c).kind == AstNodeKind::Import && ast.node_text(c) != ".")
    {
        for &c in kids {
            extract_imports(ast, c, out);
        }
        return;
    }
    // Single `import_spec`: `[optional alias/dot, string_literal]`
    let mut alias = GoImportAlias::Default;
    let mut path_str: Option<String> = None;
    for &c in kids {
        let cn = ast.node(c);
        match cn.kind {
            AstNodeKind::Import if ast.node_text(c) == "." => {
                alias = GoImportAlias::Dot;
            }
            AstNodeKind::Identifier => {
                let name = ast.node_text(c);
                if name == "_" {
                    alias = GoImportAlias::Blank;
                } else {
                    alias = GoImportAlias::Named(name.to_string());
                }
            }
            AstNodeKind::Literal => {
                path_str = Some(unquote_go_string(ast.node_text(c)));
            }
            _ => {}
        }
    }
    if let Some(path) = path_str {
        out.push(GoImport {
            path,
            alias,
            span: ast.node(node_id).span,
        });
    }
}

/// The path of the package that `ast` imports with a dot, if there is just one. With several, a
/// name could be from any of them.
pub(crate) fn only_dot_import(ast: &NormalizedAst) -> Option<String> {
    let mut dotted = file_imports(ast)
        .into_iter()
        .filter(|import| matches!(import.alias, GoImportAlias::Dot));
    let first = dotted.next()?;
    dotted.next().is_none().then_some(first.path)
}

/// What the import statements of `ast` import.
fn file_imports(ast: &NormalizedAst) -> Vec<GoImport> {
    let mut imports = Vec::new();
    for &id in ast.child_ids(ast.root) {
        if ast.node(id).kind == AstNodeKind::Import {
            extract_imports(ast, id, &mut imports);
        }
    }
    imports
}

/// The path of each package `ast` imports, by the name it is used under. A name that is written
/// wins over one that is guessed from a path, and two guesses of one name say nothing.
pub(crate) fn named_imports(ast: &NormalizedAst) -> FxHashMap<String, String> {
    let (mut written, mut guessed) = (FxHashMap::default(), FxHashMap::default());
    for import in file_imports(ast) {
        match import.alias {
            GoImportAlias::Named(name) => {
                written.insert(name, import.path);
            }
            GoImportAlias::Default => {
                let name = default_import_qualifier(&import.path);
                let path = (!guessed.contains_key(&name)).then_some(import.path);
                guessed.insert(name, path);
            }
            GoImportAlias::Dot | GoImportAlias::Blank => {}
        }
    }
    let guessed = guessed.into_iter();
    let mut named: FxHashMap<_, _> = guessed
        .filter_map(|(name, path)| Some((name, path?)))
        .collect();
    named.extend(written);
    named
}

fn unquote_go_string(s: &str) -> String {
    let t = s.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        return inner.to_string();
    }
    if let Some(inner) = t.strip_prefix('`').and_then(|x| x.strip_suffix('`')) {
        return inner.to_string();
    }
    t.to_string()
}

pub(crate) fn extract_type_decl(
    ast: &NormalizedAst,
    decl_id: AstNodeId,
    out: &mut Vec<GoTypeSummary>,
) {
    for &spec_id in ast.child_ids(decl_id) {
        let spec_kids = ast.child_ids(spec_id);
        if spec_kids.len() < 2 {
            continue;
        }
        let name_node = spec_kids[0];
        if ast.node(name_node).kind != AstNodeKind::Identifier {
            continue;
        }
        let name = ast.node_text(name_node).to_string();
        // Skip optional type parameters `[T any]` to find the underlying type expression.
        let Some(&type_node) = spec_kids[1..].iter().find(|&&k| {
            let txt = ast.node_text(k).trim_start();
            !(txt.starts_with('[') && ast.node(k).kind == AstNodeKind::Container)
                || txt.starts_with("[]")
        }) else {
            continue;
        };
        let type_text = ast.node_text(type_node).trim_start();
        let kind = if type_text.starts_with("struct") {
            extract_struct_summary(ast, type_node)
        } else if type_text.starts_with("interface") {
            extract_interface_summary(ast, type_node)
        } else {
            GoTypeKindSummary::Other
        };
        out.push(GoTypeSummary { name, kind });
    }
}

fn extract_struct_summary(ast: &NormalizedAst, struct_node: AstNodeId) -> GoTypeKindSummary {
    let mut embeds = Vec::new();
    let mut fields = BTreeMap::new();
    // `struct_type` -> `[field_declaration_list]` -> `[field_declaration...]`
    let Some(&list_node) = ast.child_ids(struct_node).first() else {
        return GoTypeKindSummary::Struct { embeds, fields };
    };
    for &fd_id in ast.child_ids(list_node) {
        let fk = ast.child_ids(fd_id);
        // Strip trailing struct tag literal if present (e.g. `` `json:"x"` ``).
        let trimmed: &[AstNodeId] = match fk.last() {
            Some(&last) if ast.node(last).kind == AstNodeKind::Literal => &fk[..fk.len() - 1],
            _ => fk,
        };
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() == 1 {
            // Embedded field: `Inner`, `*Inner`, `pkg.Inner`, or `*pkg.Inner`.
            if let Some(ty) = extract_named_type_ref(ast, trimmed[0]) {
                embeds.push(ty);
            }
        } else {
            // Named field(s): `a, b *pkg.Type`.
            let ty_ref = extract_named_type_ref(ast, trimmed[trimmed.len() - 1]);
            if let Some(ty) = ty_ref {
                for &name_node in &trimmed[..trimmed.len() - 1] {
                    if ast.node(name_node).kind == AstNodeKind::Identifier {
                        fields.insert(ast.node_text(name_node).to_string(), ty.clone());
                    }
                }
            }
        }
    }
    GoTypeKindSummary::Struct { embeds, fields }
}

fn extract_interface_summary(ast: &NormalizedAst, iface_node: AstNodeId) -> GoTypeKindSummary {
    let mut embeds = Vec::new();
    let mut methods = Vec::new();
    for &elem_id in ast.child_ids(iface_node) {
        let ek = ast.child_ids(elem_id);
        let text = ast.node_text(elem_id).trim_start();
        if let Some(&first) = ek.first()
            && ast.node(first).kind == AstNodeKind::Identifier
            && ek
                .get(1)
                .is_some_and(|&second| ast.node(second).kind == AstNodeKind::Parameters)
        {
            // Method element: `Put(k, v string) error`
            let mname = ast.node_text(first).to_string();
            let param_count = count_go_params(ast, ek[1]);
            methods.push((mname, Some(param_count)));
        } else if !text.starts_with('~') && !text.contains('|') {
            // Embedded interface: `Reader` or `pkg.Reader`
            if let Some(ty) = extract_named_type_ref(ast, elem_id) {
                embeds.push(ty);
            }
        }
    }
    GoTypeKindSummary::Interface { embeds, methods }
}

pub(crate) fn extract_named_type_ref(ast: &NormalizedAst, node_id: AstNodeId) -> Option<GoTypeRef> {
    let node = ast.node(node_id);
    let text = ast.node_text(node_id).trim();
    match node.kind {
        AstNodeKind::Identifier => {
            if is_builtin_scalar_type(text) {
                None
            } else {
                Some(GoTypeRef {
                    qualifier: None,
                    name: text.to_string(),
                })
            }
        }
        AstNodeKind::Container => {
            // Unwrap pointer `*T` or parenthesized `(T)`.
            if text.starts_with('*') || text.starts_with('(') {
                let first = *ast.child_ids(node_id).first()?;
                return extract_named_type_ref(ast, first);
            }
            // Track inline `interface{}` / `interface { ... }` as external/empty interface `any`.
            if text.starts_with("interface") {
                return Some(GoTypeRef {
                    qualifier: None,
                    name: "any".to_string(),
                });
            }
            // Reject composite/builtin non-named types.
            if text.starts_with("[]")
                || text.starts_with('[')
                || text.starts_with("map[")
                || text.starts_with("chan ")
                || text.starts_with("<-chan ")
                || text.starts_with("func(")
                || text.starts_with("struct")
            {
                return None;
            }
            let kids = ast.child_ids(node_id);
            if kids.len() == 2
                && ast.node(kids[0]).kind == AstNodeKind::Identifier
                && ast.node(kids[1]).kind == AstNodeKind::Identifier
            {
                return Some(GoTypeRef {
                    qualifier: Some(ast.node_text(kids[0]).to_string()),
                    name: ast.node_text(kids[1]).to_string(),
                });
            }
            // Generic type `Box[T]`: extract base `Box`.
            if let Some(&first) = kids.first() {
                let first_text = ast.node_text(first).trim();
                if first_text.contains('.') || ast.node(first).kind == AstNodeKind::Identifier {
                    return extract_named_type_ref(ast, first);
                }
            }
            None
        }
        _ => None,
    }
}

fn is_builtin_scalar_type(name: &str) -> bool {
    matches!(
        name,
        "bool"
            | "byte"
            | "complex64"
            | "complex128"
            | "error"
            | "float32"
            | "float64"
            | "int"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "rune"
            | "string"
            | "uint"
            | "uint8"
            | "uint16"
            | "uint32"
            | "uint64"
            | "uintptr"
            | "comparable"
    )
}

fn count_go_params(ast: &NormalizedAst, params_node: AstNodeId) -> usize {
    let mut count = 0usize;
    for &p in ast.child_ids(params_node) {
        if ast.node(p).kind != AstNodeKind::Parameter {
            continue;
        }
        let pk = ast.child_ids(p);
        if pk.len() >= 2 {
            count += pk.len() - 1;
        } else if pk.len() == 1 {
            count += 1;
        }
    }
    count
}

fn extract_top_var_decl(
    ast: &NormalizedAst,
    decl_id: AstNodeId,
    globals: &mut Vec<(String, Option<GoTypeRef>)>,
) {
    for &spec_id in ast.child_ids(decl_id) {
        match ast.node(spec_id).kind {
            AstNodeKind::Declaration => {
                let kids = ast.child_ids(spec_id);
                if kids.len() >= 2 {
                    let ty = extract_named_type_ref(ast, kids[kids.len() - 1]);
                    for &n in &kids[..kids.len() - 1] {
                        if ast.node(n).kind == AstNodeKind::Identifier && ast.node_text(n) != "_" {
                            globals.push((ast.node_text(n).to_string(), ty.clone()));
                        }
                    }
                }
            }
            AstNodeKind::Assign => {
                extract_top_assign(ast, spec_id, globals);
            }
            _ => {}
        }
    }
}

fn extract_top_assign(
    ast: &NormalizedAst,
    assign_id: AstNodeId,
    globals: &mut Vec<(String, Option<GoTypeRef>)>,
) {
    let kids = ast.child_ids(assign_id);
    let &[lhs, .., rhs] = kids else {
        return;
    };
    let ty = infer_expr_type_ref(ast, rhs);
    if ast.node(lhs).kind == AstNodeKind::Identifier && ast.node_text(lhs) != "_" {
        globals.push((ast.node_text(lhs).to_string(), ty));
    } else if ast.node(lhs).kind == AstNodeKind::Container {
        for &n in ast.child_ids(lhs) {
            if ast.node(n).kind == AstNodeKind::Identifier && ast.node_text(n) != "_" {
                globals.push((ast.node_text(n).to_string(), None));
            }
        }
    }
}

fn extract_go_func_summary(
    ast: &NormalizedAst,
    cfgs: &FileCfgs,
    fn_id: AstNodeId,
    cfg: &octo_core::FunctionCfg,
    vocab: &Vocab,
) -> GoFuncSummary {
    let kids = ast.child_ids(fn_id);
    let is_method = ast.node(fn_id).kind == AstNodeKind::FunctionDef
        && kids
            .first()
            .is_some_and(|&c| ast.node(c).kind == AstNodeKind::Parameters);

    // The first name in a literal is its result type.
    let is_literal = cfg.name.is_none();
    let mut name = None;
    let mut recv_node = None;
    let mut params_node = None;
    let mut result_node = None;
    let mut body_node = None;
    let mut param_lists_seen = 0usize;

    for &kid in kids {
        match ast.node(kid).kind {
            AstNodeKind::Identifier if name.is_none() && !is_literal => {
                name = Some(ast.node_text(kid).to_string());
            }
            AstNodeKind::Parameters => {
                if is_method && param_lists_seen == 0 {
                    recv_node = Some(kid);
                } else if params_node.is_none() {
                    params_node = Some(kid);
                } else if result_node.is_none() {
                    result_node = Some(kid);
                }
                param_lists_seen += 1;
            }
            AstNodeKind::Block => {
                body_node = Some(kid);
            }
            _ => {}
        }
    }

    // Extract receiver `(r *Req)`, `(*Req)`, or value receiver `(r Req)`.
    let (receiver, is_pointer_receiver) = recv_node
        .and_then(|rn| {
            let first_param = ast
                .child_ids(rn)
                .iter()
                .copied()
                .find(|&c| ast.node(c).kind == AstNodeKind::Parameter)?;
            let pk = ast.child_ids(first_param);
            if pk.is_empty() {
                return None;
            }
            let recv_var = if pk.len() >= 2 && ast.node(pk[0]).kind == AstNodeKind::Identifier {
                let n = ast.node_text(pk[0]);
                if n == "_" { None } else { Some(n.to_string()) }
            } else {
                None
            };
            let ty_node = pk[pk.len() - 1];
            let is_ptr = ast.node_text(ty_node).trim_start().starts_with('*');
            let ty = extract_named_type_ref(ast, ty_node)?;
            Some((Some((recv_var, ty.name)), is_ptr))
        })
        .unwrap_or((None, false));

    // Extract formal parameter names & declared types (excluding receiver).
    let mut param_types = Vec::new();
    let mut param_count = 0usize;
    if let Some(pn) = params_node {
        for &p in ast.child_ids(pn) {
            if ast.node(p).kind != AstNodeKind::Parameter {
                continue;
            }
            let pk = ast.child_ids(p);
            if pk.len() >= 2 {
                let ty = extract_named_type_ref(ast, pk[pk.len() - 1]);
                for &n in &pk[..pk.len() - 1] {
                    if ast.node(n).kind == AstNodeKind::Identifier {
                        param_count += 1;
                        let pname = ast.node_text(n);
                        if pname != "_"
                            && let Some(ref t) = ty
                        {
                            param_types.push((pname.to_string(), t.clone()));
                        }
                    }
                }
            } else if pk.len() == 1 {
                param_count += 1;
            }
        }
    }

    // Extract first declared return type (single return or first element of multi-return).
    let return_type = result_node
        .and_then(|rn| {
            let first_p = ast
                .child_ids(rn)
                .iter()
                .copied()
                .find(|&c| ast.node(c).kind == AstNodeKind::Parameter)?;
            let pk = ast.child_ids(first_p);
            extract_named_type_ref(ast, *pk.last()?)
        })
        .or_else(|| {
            // Single unnamed return type sits directly between `params_node` and `body_node`.
            let p_idx = kids.iter().position(|&k| Some(k) == params_node)?;
            for &k in &kids[p_idx + 1..] {
                if ast.node(k).kind == AstNodeKind::Block {
                    break;
                }
                if let Some(ty) = extract_named_type_ref(ast, k) {
                    return Some(ty);
                }
            }
            None
        });

    let mut bindings = Vec::new();
    if let Some(b) = body_node {
        collect_binding_facts_recursive(ast, b, &mut bindings);
    }

    let calls = extract_go_cfg_calls(ast, cfg, vocab);

    GoFuncSummary {
        callable: cfg.callable,
        name,
        receiver,
        is_pointer_receiver,
        param_count,
        param_names: cfg
            .params
            .iter()
            .map(|&sid| cfgs.symbols.symbol(sid).name.clone())
            .collect(),
        param_types,
        return_type,
        is_module: false,
        origin: cfg.origin,
        bindings,
        calls,
        captures: cfg
            .nesting
            .captures
            .iter()
            .map(|var| var.name.clone())
            .collect(),
        created_by: enclosing_function(ast, fn_id)
            .and_then(|around| cfgs.cfgs.iter().find(|cfg| cfg.origin_ast == Some(around)))
            .map(|cfg| cfg.callable),
        inner_calls: inner_calls(cfg, ast),
    }
}

/// The function or function literal that the literal `node` is in.
fn enclosing_function(ast: &NormalizedAst, node: AstNodeId) -> Option<AstNodeId> {
    let parents = std::iter::successors(ast.node(node).parent, |&id| ast.node(id).parent);
    let is_function = |id: &AstNodeId| {
        matches!(
            ast.node(*id).kind,
            AstNodeKind::FunctionDef | AstNodeKind::Lambda
        )
    };
    parents.into_iter().find(is_function)
}

fn collect_binding_facts_recursive(
    ast: &NormalizedAst,
    node_id: AstNodeId,
    out: &mut Vec<GoBindingFact>,
) {
    let kind = ast.node(node_id).kind;
    if kind == AstNodeKind::Lambda {
        // Closures have their own CFG; don't mix their locals into enclosing func.
        return;
    }
    collect_binding_facts_from_stmt(ast, node_id, out);
    if matches!(kind, AstNodeKind::Assign | AstNodeKind::Declaration) {
        return;
    }
    for &c in ast.child_ids(node_id) {
        collect_binding_facts_recursive(ast, c, out);
    }
}

fn collect_binding_facts_from_stmt(
    ast: &NormalizedAst,
    node_id: AstNodeId,
    out: &mut Vec<GoBindingFact>,
) {
    let node = ast.node(node_id);
    match node.kind {
        AstNodeKind::Declaration => {
            let kids = ast.child_ids(node_id);
            if kids.len() >= 2 && ast.node(kids[0]).kind == AstNodeKind::Identifier {
                if let Some(ty) = extract_named_type_ref(ast, kids[kids.len() - 1]) {
                    for &n in &kids[..kids.len() - 1] {
                        if ast.node(n).kind == AstNodeKind::Identifier && ast.node_text(n) != "_" {
                            out.push(GoBindingFact::DeclaredType {
                                var: ast.node_text(n).to_string(),
                                ty: ty.clone(),
                            });
                        }
                    }
                }
            } else {
                for &c in kids {
                    collect_binding_facts_from_stmt(ast, c, out);
                }
            }
        }
        AstNodeKind::Assign => {
            let kids = ast.child_ids(node_id);
            let &[lhs, .., rhs] = kids else {
                return;
            };
            let lhs_items = if ast.node(lhs).kind == AstNodeKind::Container
                && ast.node(lhs).detail == AstNodeDetail::Container(ContainerKind::Tuple)
            {
                ast.child_ids(lhs)
            } else {
                &kids[0..1]
            };
            let rhs_items = if ast.node(rhs).kind == AstNodeKind::Container
                && ast.node(rhs).detail == AstNodeDetail::Container(ContainerKind::Tuple)
            {
                ast.child_ids(rhs)
            } else {
                &kids[kids.len() - 1..]
            };
            if let Some(&first_lhs) = lhs_items.first()
                && ast.node(first_lhs).kind == AstNodeKind::Identifier
                && ast.node_text(first_lhs) != "_"
                && let Some(&first_rhs) = rhs_items.first()
            {
                let var = ast.node_text(first_lhs).to_string();
                emit_rhs_binding_fact(ast, &var, first_rhs, out);
            }
        }
        _ => {}
    }
}

fn emit_rhs_binding_fact(
    ast: &NormalizedAst,
    var: &str,
    rhs: AstNodeId,
    out: &mut Vec<GoBindingFact>,
) {
    let rnode = ast.node(rhs);
    match rnode.kind {
        AstNodeKind::UnaryOp if ast.op_text(rhs) == "&" => {
            if let Some(&inner) = ast.child_ids(rhs).first() {
                emit_rhs_binding_fact(ast, var, inner, out);
            }
        }
        AstNodeKind::Container => {
            if rnode.detail == AstNodeDetail::Container(ContainerKind::TypeAssertion) {
                let kids = ast.child_ids(rhs);
                if kids.len() >= 2
                    && let Some(ty) = extract_named_type_ref(ast, kids[1])
                {
                    out.push(GoBindingFact::TypeAssert {
                        var: var.to_string(),
                        ty,
                    });
                }
            } else if rnode.detail == AstNodeDetail::Container(ContainerKind::List) {
                // `composite_literal`: `[type_node, literal_value]`
                if let Some(&type_node) = ast.child_ids(rhs).first()
                    && let Some(ty) = extract_named_type_ref(ast, type_node)
                {
                    out.push(GoBindingFact::CompositeLit {
                        var: var.to_string(),
                        ty,
                    });
                }
            }
        }
        AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast => {
            if let Some(&fn_node) = ast.child_ids(rhs).first() {
                match ast.node(fn_node).kind {
                    AstNodeKind::Identifier => {
                        out.push(GoBindingFact::AssignCall {
                            var: var.to_string(),
                            callee_qual: None,
                            callee_name: ast.node_text(fn_node).to_string(),
                        });
                    }
                    AstNodeKind::Attribute => {
                        let ak = ast.child_ids(fn_node);
                        if ak.len() >= 2 {
                            out.push(GoBindingFact::AssignCall {
                                var: var.to_string(),
                                callee_qual: Some(ast.node_text(ak[0]).to_string()),
                                callee_name: ast.node_text(ak[1]).to_string(),
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
        AstNodeKind::Identifier => {
            out.push(GoBindingFact::CopyVar {
                dst: var.to_string(),
                src: ast.node_text(rhs).to_string(),
            });
        }
        AstNodeKind::Attribute => {
            let ak = ast.child_ids(rhs);
            if ak.len() >= 2 {
                out.push(GoBindingFact::CopyField {
                    dst: var.to_string(),
                    base: ast.node_text(ak[0]).to_string(),
                    field: ast.node_text(ak[1]).to_string(),
                });
            }
        }
        _ => {}
    }
}

fn infer_expr_type_ref(ast: &NormalizedAst, rhs: AstNodeId) -> Option<GoTypeRef> {
    let rnode = ast.node(rhs);
    match rnode.kind {
        AstNodeKind::UnaryOp if ast.op_text(rhs) == "&" => ast
            .child_ids(rhs)
            .first()
            .and_then(|&inner| infer_expr_type_ref(ast, inner)),
        AstNodeKind::Container if rnode.detail == AstNodeDetail::Container(ContainerKind::List) => {
            ast.child_ids(rhs)
                .first()
                .and_then(|&t| extract_named_type_ref(ast, t))
        }
        AstNodeKind::Container
            if rnode.detail == AstNodeDetail::Container(ContainerKind::TypeAssertion) =>
        {
            ast.child_ids(rhs)
                .get(1)
                .and_then(|&t| extract_named_type_ref(ast, t))
        }
        _ => None,
    }
}

fn is_direct_spawn_call(ast: &NormalizedAst, origin_ast: Option<AstNodeId>) -> bool {
    let Some(node_id) = origin_ast else {
        return false;
    };
    let Some(parent) = ast.node(node_id).parent else {
        return false;
    };
    let p = ast.node(parent);
    matches!(p.kind, AstNodeKind::Opaque(_)) && p.detail == AstNodeDetail::Spawn
}

/// How a call whose callee is not a name can be a conversion.
enum GoConversion {
    /// The callee is written as a type (`[]byte(x)`, `map[string]int(x)`, `interface{}(x)`).
    Type,
    /// `(*T)(x)`, which converts if `T` names a type and calls through it otherwise.
    Pointer(String),
}

fn go_conversion(ast: &NormalizedAst, origin_ast: Option<AstNodeId>) -> Option<GoConversion> {
    let call_id = origin_ast?;
    if !matches!(
        ast.node(call_id).kind,
        AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast
    ) {
        return None;
    }
    let &fn_node = ast.child_ids(call_id).first()?;
    let mut txt = ast.node_text(fn_node).trim();
    while let Some(inner) = txt.strip_prefix('(').and_then(|t| t.strip_suffix(')')) {
        txt = inner.trim();
    }
    if let Some(name) = txt.strip_prefix('*') {
        return Some(GoConversion::Pointer(name.trim().to_string()));
    }
    // Indexing a literal (`[]func(){f}[0](x)`) and calling one (`func() {}()`) also start so.
    // A type lowers to a container of its form or `Other`, and a composite literal to a list.
    let is_type = is_other_or_punctuated_type(ast.node(fn_node).detail)
        && [
            "[",
            "map[",
            "chan ",
            "<-chan ",
            "func(",
            "interface{",
            "interface {",
            "struct{",
            "struct {",
        ]
        .iter()
        .any(|prefix| txt.starts_with(prefix));
    is_type.then_some(GoConversion::Type)
}

fn extract_go_cfg_calls(
    ast: &NormalizedAst,
    cfg: &octo_core::FunctionCfg,
    vocab: &Vocab,
) -> Vec<GoCallHint> {
    let mut calls = Vec::new();
    for bb in &cfg.blocks {
        for instr in &bb.instrs {
            let IlInstrKind::Call(call) = &instr.kind else {
                continue;
            };
            if cfg.nesting.runs.contains_key(&instr.id) {
                continue;
            }
            let callee = &call.callee;
            let receiver = &call.receiver;
            let is_variable = cfg.nesting.called.contains_key(&instr.id);
            let is_fire_and_forget = is_direct_spawn_call(ast, instr.origin_ast);
            let has_receiver = receiver
                .as_ref()
                .is_some_and(|rv| !matches!(rv.kind, RvalKind::Literal));
            match callee {
                CallTarget::Inner { .. } => {}
                CallTarget::Direct {
                    name, origin_ast, ..
                } => {
                    let name =
                        origin_ast.map_or_else(|| name.clone(), |id| spelled_callee(ast, id));
                    let (receiver_expr, member_name) = match name.rfind('.') {
                        Some(idx) => (
                            Some(name[..idx].to_string()),
                            Some(name[idx + 1..].to_string()),
                        ),
                        None => (None, Some(name.clone())),
                    };
                    calls.push(GoCallHint {
                        instr: instr.id,
                        origin: instr.origin,
                        callee_name: Some(name.clone()),
                        is_dynamic: false,
                        is_conversion: false,
                        pointer_conversion: None,
                        has_receiver,
                        is_variable,
                        is_fire_and_forget,
                        receiver_expr,
                        member_name,
                        explained_by: vocab.explaining_package(cfg, call),
                    });
                }
                CallTarget::Dynamic(_) => {
                    let conversion = go_conversion(ast, instr.origin_ast);
                    calls.push(GoCallHint {
                        instr: instr.id,
                        origin: instr.origin,
                        callee_name: None,
                        is_dynamic: true,
                        is_conversion: matches!(conversion, Some(GoConversion::Type)),
                        pointer_conversion: match conversion {
                            Some(GoConversion::Pointer(name)) => Some(name),
                            _ => None,
                        },
                        has_receiver,
                        is_variable,
                        is_fire_and_forget,
                        receiver_expr: None,
                        member_name: None,
                        explained_by: None,
                    });
                }
            }
        }
    }
    calls
}

// =============================================================================
// ProgramModel builder (cross-package, embedded promotion, structural interfaces)
// =============================================================================

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct GoTypeId(u32);

#[derive(Clone, Debug)]
struct IndexedType {
    id: GoTypeId,
    pkg_dir: String,
    file_id: Option<FileId>,
    kind: GoTypeKindSummary,
    methods: BTreeMap<String, (FuncId, usize)>,
}

#[derive(Clone, Debug, Default)]
struct IndexedPackage {
    package_name: String,
    funcs: BTreeMap<String, FuncId>,
    types: BTreeMap<String, GoTypeId>,
    globals: BTreeMap<String, Option<GoTypeRef>>,
}

#[derive(Clone, Debug)]
enum VarType {
    Concrete(BTreeSet<GoTypeId>),
    Interface(GoTypeId),
    /// External/imported or builtin interface / unresolved named type (e.g. `io.Writer`,
    /// `ext.Store`, `any`, `interface{}`).
    ExternalInterface,
}

/// Builds a [`ProgramModel`] from lightweight Go file summaries and `go.mod`/`go.work` metadata.
pub fn build_go_program_model_from_summaries(
    summaries: &[GoFileIndexSummary],
    config: &GoIndexConfig,
    probe: &mut dyn PathExistenceProbe,
) -> ProgramModel {
    let mut model = ProgramModel::default();
    let mut incomplete_set: BTreeSet<IncompleteSiteKey> = BTreeSet::new();

    // Separate active vs inactive files (deterministic order by rel_path).
    let mut ordered: Vec<&GoFileIndexSummary> = summaries.iter().collect();
    ordered.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let mut active: Vec<&GoFileIndexSummary> = Vec::new();
    for s in ordered {
        for &diag in &s.incomplete {
            incomplete_set.insert(diag);
        }
        if s.build_eval.active {
            active.push(s);
        } else {
            incomplete_set.insert(IncompleteSiteKey::new(
                s.file_id,
                ByteSpan::new(0, 0),
                IncompleteCode::ExcludedByBuildConstraint,
                None,
            ));
        }
    }

    if active.is_empty() {
        model.incomplete = incomplete_set.into_iter().collect();
        return model;
    }

    // Emit MissingBuildMetadata when neither go.mod nor go.work exists for a multi-file/module scan.
    let has_cross_pkg_import = active.iter().any(|s| {
        s.imports
            .iter()
            .any(|imp| imp.path.contains('.') || imp.path.split('/').count() >= 3)
    });
    if !config.metadata.has_any() && (active.len() > 1 || has_cross_pkg_import) {
        incomplete_set.insert(IncompleteSiteKey::new(
            active[0].file_id,
            ByteSpan::new(0, 0),
            IncompleteCode::MissingBuildMetadata,
            None,
        ));
    }

    // Record discovered module/workspace roots.
    for ws in &config.metadata.workspaces {
        model.resolved_roots.push(ws.dir.clone());
    }
    for m in &config.metadata.modules {
        if !model.resolved_roots.contains(&m.dir) {
            model.resolved_roots.push(m.dir.clone());
        }
    }

    // Pass 1: Allocate FuncId for every callable in active files, and index packages & types.
    let mut packages: BTreeMap<String, IndexedPackage> = BTreeMap::new();
    let mut all_types: Vec<IndexedType> = Vec::new();
    let mut file_imports_map: FxHashMap<FileId, FileImportEnv> = FxHashMap::default();
    let mut func_summaries: Vec<(&GoFileIndexSummary, &GoFuncSummary, FuncId)> = Vec::new();

    for s in &active {
        let pkg = packages
            .entry(s.pkg_dir.clone())
            .or_insert_with(|| IndexedPackage {
                package_name: s.package_name.clone(),
                ..IndexedPackage::default()
            });
        if pkg.package_name.is_empty() && !s.package_name.is_empty() {
            pkg.package_name = s.package_name.clone();
        }
        for (gname, gty) in &s.globals {
            pkg.globals
                .entry(gname.clone())
                .or_insert_with(|| gty.clone());
        }
        for t in &s.types {
            let tid = GoTypeId(all_types.len() as u32);
            all_types.push(IndexedType {
                id: tid,
                pkg_dir: s.pkg_dir.clone(),
                file_id: Some(s.file_id),
                kind: t.kind.clone(),
                methods: BTreeMap::new(),
            });
            pkg.types.insert(t.name.clone(), tid);
        }
        for f in &s.funcs {
            let fid = FuncId(model.funcs.len() as u32);
            let is_method = f.receiver.is_some();
            let class_name = f.receiver.as_ref().map(|(_, ty)| ty.clone());
            let qualified_name = match (&class_name, &f.name) {
                (Some(ty), Some(n)) => Some(format!("{}.{ty}.{n}", s.package_name)),
                (None, Some(n)) => Some(format!("{}.{n}", s.package_name)),
                _ => None,
            };
            model.funcs.push(FuncMeta {
                id: fid,
                file: s.file_id,
                callable: f.callable,
                name: f.name.clone(),
                qualified_name,
                param_count: f.param_count + usize::from(is_method),
                param_names: f.param_names.clone(),
                is_method,
                is_pointer_receiver: f.is_pointer_receiver,
                is_decorated: false,
                is_module: f.is_module,
                origin: f.origin,
            });
            model.local_to_func.insert((s.file_id, f.callable), fid);
            if !is_method
                && !f.is_module
                && let Some(ref fname) = f.name
            {
                pkg.funcs.insert(fname.clone(), fid);
            }
            func_summaries.push((s, f, fid));
        }
    }

    // Attach methods to their receiver types (synthesizing a stub type if method's type was declared in an unindexed file).
    for (s, f, fid) in &func_summaries {
        if let Some((_, ref recv_ty)) = f.receiver
            && let Some(ref mname) = f.name
            && let Some(pkg) = packages.get_mut(&s.pkg_dir)
        {
            let tid = if let Some(&existing) = pkg.types.get(recv_ty) {
                existing
            } else {
                let id = GoTypeId(all_types.len() as u32);
                all_types.push(IndexedType {
                    id,
                    pkg_dir: s.pkg_dir.clone(),
                    file_id: None,
                    kind: GoTypeKindSummary::Other,
                    methods: BTreeMap::new(),
                });
                pkg.types.insert(recv_ty.clone(), id);
                id
            };
            all_types[tid.0 as usize]
                .methods
                .insert(mname.clone(), (*fid, f.param_count));
        }
    }

    // Pass 2: Resolve import environments per file using go.work + go.mod + PathExistenceProbe.
    let mut probed_missing = BTreeSet::new();
    let pkg_names: BTreeMap<String, String> = packages
        .iter()
        .map(|(dir, p)| (dir.clone(), p.package_name.clone()))
        .collect();
    let pkg_dirs: BTreeSet<String> = packages.keys().cloned().collect();

    for s in &active {
        let mut env = FileImportEnv::default();
        for imp in &s.imports {
            if imp.path == "C" {
                let qual = match &imp.alias {
                    GoImportAlias::Named(a) => a.clone(),
                    GoImportAlias::Default => "C".to_string(),
                    GoImportAlias::Blank => continue,
                    GoImportAlias::Dot => "C".to_string(),
                };
                env.cgo_aliases.insert(qual);
                incomplete_set.insert(IncompleteSiteKey::new(
                    s.file_id,
                    imp.span,
                    IncompleteCode::UnsupportedLanguageConstruct,
                    None,
                ));
                continue;
            }
            if matches!(imp.alias, GoImportAlias::Blank) {
                continue;
            }
            match resolve_import_to_dir(
                &imp.path,
                &s.pkg_dir,
                &config.metadata,
                &pkg_dirs,
                probe,
                &mut probed_missing,
            ) {
                ImportResolveResult::Local(target_dir) => {
                    let own = Arc::make_mut(&mut model.own_packages);
                    own.names.entry(imp.path.clone()).or_insert_with(|| {
                        if target_dir.is_empty() {
                            ".".into()
                        } else {
                            target_dir.clone()
                        }
                    });
                    match &imp.alias {
                        GoImportAlias::Default => {
                            let qual = pkg_names
                                .get(&target_dir)
                                .filter(|n| !n.is_empty())
                                .cloned()
                                .unwrap_or_else(|| default_import_qualifier(&imp.path));
                            env.named.insert(qual, target_dir);
                        }
                        GoImportAlias::Named(a) => {
                            env.named.insert(a.clone(), target_dir);
                        }
                        GoImportAlias::Dot => {
                            env.dot.push(target_dir);
                        }
                        GoImportAlias::Blank => {}
                    }
                }
                ImportResolveResult::MissingLocal => match &imp.alias {
                    GoImportAlias::Default => {
                        env.missing_local_named
                            .insert(default_import_qualifier(&imp.path));
                    }
                    GoImportAlias::Named(a) => {
                        env.missing_local_named.insert(a.clone());
                    }
                    GoImportAlias::Dot => {
                        env.external_dot = true;
                    }
                    GoImportAlias::Blank => {}
                },
                ImportResolveResult::External => match &imp.alias {
                    GoImportAlias::Default => {
                        env.external_named
                            .insert(default_import_qualifier(&imp.path));
                    }
                    GoImportAlias::Named(a) => {
                        env.external_named.insert(a.clone());
                    }
                    GoImportAlias::Dot => {
                        env.external_dot = true;
                    }
                    GoImportAlias::Blank => {}
                },
            }
        }
        file_imports_map.insert(s.file_id, env);
    }

    // Build lookup for which file declared each package function (to resolve its return type in the right import env).
    let mut func_return_file: FxHashMap<FuncId, (FileId, GoTypeRef)> = FxHashMap::default();
    for (s, f, fid) in &func_summaries {
        if let Some(ref rt) = f.return_type {
            func_return_file.insert(*fid, (s.file_id, rt.clone()));
        }
    }

    // Build per-package merged import map for resolving cross-package embedded structs & fields.
    let mut pkg_imports: BTreeMap<String, FileImportEnv> = BTreeMap::new();
    for s in &active {
        if let Some(env) = file_imports_map.get(&s.file_id) {
            let entry = pkg_imports.entry(s.pkg_dir.clone()).or_default();
            for (k, v) in &env.named {
                entry.named.entry(k.clone()).or_insert_with(|| v.clone());
            }
            for d in &env.dot {
                if !entry.dot.contains(d) {
                    entry.dot.push(d.clone());
                }
            }
        }
    }

    let resolver = GoResolver {
        packages: &packages,
        types: &all_types,
        file_imports: &file_imports_map,
        pkg_imports: &pkg_imports,
        func_return_file: &func_return_file,
        max_poly: config.max_polymorphic_targets.max(1) as usize,
    };

    // Pass 3: Resolve call sites inside every active callable. A function comes before the
    // literals in it, which see the variables around them.
    let mut types_of: FxHashMap<(FileId, CallableId), BTreeMap<String, VarType>> =
        FxHashMap::default();
    let creators: FxHashSet<(FileId, CallableId)> = func_summaries
        .iter()
        .filter_map(|(s, f, _)| Some((s.file_id, f.created_by?)))
        .collect();
    for (s, f, caller_fid) in &func_summaries {
        let env = file_imports_map
            .get(&s.file_id)
            .cloned()
            .unwrap_or_default();
        let around = f.created_by.and_then(|id| types_of.get(&(s.file_id, id)));
        let var_types = resolver.infer_local_var_types(s, f, &env, around);
        let caller = (s.file_id, f.callable);
        for (key, site) in inner_call_sites(&model.local_to_func, caller, &f.inner_calls) {
            model.call_graph.insert_site(key, site);
        }

        for call in &f.calls {
            let site_key = CallSiteKey::new(s.file_id, f.callable, call.instr);
            if call.is_conversion
                || call
                    .pointer_conversion
                    .as_deref()
                    .is_some_and(|name| resolver.names_type(s, &env, name))
            {
                // Like a builtin: the value passes through and there is nothing to follow.
                model.call_graph.insert_site(
                    site_key,
                    CallSiteMeta {
                        caller: *caller_fid,
                        resolution: CallResolution::Resolved(Vec::new()),
                        self_args: SelfArg::None.into(),
                    },
                );
                continue;
            }
            if call.is_dynamic {
                incomplete_set.insert(IncompleteSiteKey::new(
                    s.file_id,
                    call.origin.range,
                    IncompleteCode::DynamicDispatchOrReflection,
                    None,
                ));
                model.call_graph.insert_site(
                    site_key,
                    CallSiteMeta {
                        caller: *caller_fid,
                        resolution: CallResolution::Unresolved(
                            IncompleteCode::DynamicDispatchOrReflection,
                        ),
                        self_args: SelfArg::None.into(),
                    },
                );
                continue;
            }

            let Some(ref full_name) = call.callee_name else {
                continue;
            };

            let (raw_resolution, receiver_binds_self, diag) =
                resolver.resolve_call(s, f, &env, &var_types, call, full_name);
            let overridden = call
                .explained_by
                .as_ref()
                .is_some_and(|entry| entry.overrides(&model.own_packages, s.file_id))
                && !resolver.same_package_binding(s, call, full_name);

            let own = &model.own_packages;
            let explained = call.explained_by.as_deref();
            let is_explained = explained
                .is_some_and(|package| package.all_external(own, s.file_id))
                && (overridden || matches!(raw_resolution, CallResolution::Unresolved(_)));
            if let Some(code) = diag.filter(|code| {
                !is_explained || *code == IncompleteCode::PolymorphicTargetBudgetExceeded
            }) {
                incomplete_set.insert(IncompleteSiteKey::new(
                    s.file_id,
                    call.origin.range,
                    code,
                    None,
                ));
            }

            let final_resolution = if overridden {
                let code = match raw_resolution {
                    CallResolution::Unresolved(code) => code,
                    _ => IncompleteCode::UnsupportedLanguageConstruct,
                };
                raw_resolution.with_override(code)
            } else if call.is_fire_and_forget {
                match raw_resolution {
                    CallResolution::Resolved(ts)
                    | CallResolution::PolymorphicMayTaint(ts)
                    | CallResolution::FireAndForget(ts) => {
                        if ts.is_empty() {
                            CallResolution::Unresolved(IncompleteCode::UnsupportedLanguageConstruct)
                        } else {
                            CallResolution::FireAndForget(ts)
                        }
                    }
                    other => other,
                }
            } else {
                raw_resolution
            };

            model.call_graph.insert_site(
                site_key,
                CallSiteMeta {
                    caller: *caller_fid,
                    resolution: final_resolution,
                    self_args: SelfArg::bound_if(receiver_binds_self).into(),
                },
            );
        }
        if creators.contains(&(s.file_id, f.callable)) {
            types_of.insert((s.file_id, f.callable), var_types);
        }
    }

    model.probed_missing_paths = probed_missing;
    model.incomplete = incomplete_set.into_iter().collect();
    model
}

/// A call on an external receiver can dispatch dynamically. A call through
/// an imported package or a chained expression gets no such diagnostic.
fn external_call(
    call: &GoCallHint,
    env: &FileImportEnv,
) -> (CallResolution, bool, Option<IncompleteCode>) {
    let dynamic = call.has_receiver
        && call
            .receiver_expr
            .as_ref()
            .is_some_and(|prefix| !prefix.contains('(') && !env.external_named.contains(prefix));
    let diag = dynamic.then_some(IncompleteCode::DynamicDispatchOrReflection);
    let code = diag.unwrap_or(IncompleteCode::UnsupportedLanguageConstruct);
    (CallResolution::Unresolved(code), call.has_receiver, diag)
}

#[derive(Clone, Debug, Default)]
struct FileImportEnv {
    named: BTreeMap<String, String>,
    missing_local_named: BTreeSet<String>,
    external_named: BTreeSet<String>,
    dot: Vec<String>,
    external_dot: bool,
    cgo_aliases: BTreeSet<String>,
}

pub(crate) enum ImportResolveResult {
    Local(String),
    MissingLocal,
    External,
}

/// The name a package is used by when its files are not known.
fn default_import_qualifier(import_path: &str) -> String {
    let base = strip_major_version_suffix(import_path).unwrap_or(import_path);
    let last = || base.rsplit('/').next().unwrap_or(base);
    package_name(import_path).unwrap_or_else(last).to_string()
}

fn is_in_dir(pkg_dir: &str, base_dir: &str) -> bool {
    base_dir.is_empty()
        || pkg_dir == base_dir
        || pkg_dir
            .strip_prefix(base_dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The module with the longest path that `import_path` is in. `None` if two modules of the
/// repository share that path, as copies of one example do: nothing says which is meant.
fn match_best_module<'a, 'b>(
    modules: impl Iterator<Item = &'a GoModule>,
    import_path: &'b str,
) -> Option<(&'a GoModule, &'b str)> {
    let mut best_mod: Option<(&GoModule, &str)> = None;
    let mut shared = false;
    for m in modules {
        let rest = if import_path == m.module_path {
            Some("")
        } else if let Some(r) = import_path
            .strip_prefix(&m.module_path)
            .and_then(|s| s.strip_prefix('/'))
        {
            Some(r)
        } else if let Some(base) = strip_major_version_suffix(&m.module_path) {
            if import_path == base {
                Some("")
            } else {
                import_path
                    .strip_prefix(base)
                    .and_then(|s| s.strip_prefix('/'))
            }
        } else {
            None
        };
        if let Some(suffix) = rest {
            match best_mod {
                None => best_mod = Some((m, suffix)),
                Some((prev, _)) if m.module_path.len() > prev.module_path.len() => {
                    best_mod = Some((m, suffix));
                    shared = false;
                }
                Some((prev, _)) => shared |= m.module_path == prev.module_path,
            }
        }
    }
    best_mod.filter(|_| !shared)
}

pub(crate) fn resolve_import_to_dir(
    import_path: &str,
    from_pkg_dir: &str,
    metadata: &GoWorkspaceMetadata,
    pkg_dirs: &BTreeSet<String>,
    probe: &mut dyn PathExistenceProbe,
    probed_missing: &mut BTreeSet<String>,
) -> ImportResolveResult {
    // Identify active go.work workspace(s) governing `from_pkg_dir` (via ws.dir or ws.uses).
    let active_workspaces: Vec<&GoWorkspace> = metadata
        .workspaces
        .iter()
        .filter(|ws| {
            is_in_dir(from_pkg_dir, &ws.dir) || ws.uses.iter().any(|u| is_in_dir(from_pkg_dir, u))
        })
        .collect();
    let active_use_dirs: BTreeSet<&str> = active_workspaces
        .iter()
        .flat_map(|ws| ws.uses.iter().map(String::as_str))
        .collect();

    // 1. Check active go.work replace directives first (override member go.mod replaces per Go spec).
    if let Some(dir) = match_best_replace(
        active_workspaces.iter().flat_map(|w| w.replaces.iter()),
        import_path,
    ) {
        if pkg_dirs.contains(&dir) {
            return ImportResolveResult::Local(dir);
        }
        probe_dir(&dir, probe, probed_missing);
        return ImportResolveResult::MissingLocal;
    }

    // 2. Check go.mod replace directives (prioritizing the module of the importing file, then
    //    modules listed in active go.work `use`).
    let home = metadata
        .modules
        .iter()
        .filter(|m| is_in_dir(from_pkg_dir, &m.dir))
        .max_by_key(|m| m.dir.len());
    if let Some(dir) = match_best_replace(home.iter().flat_map(|m| m.replaces.iter()), import_path)
    {
        if pkg_dirs.contains(&dir) {
            return ImportResolveResult::Local(dir);
        }
        probe_dir(&dir, probe, probed_missing);
        return ImportResolveResult::MissingLocal;
    }
    if !active_use_dirs.is_empty()
        && let Some(dir) = match_best_replace(
            metadata
                .modules
                .iter()
                .filter(|m| active_use_dirs.contains(m.dir.as_str()))
                .flat_map(|m| m.replaces.iter()),
            import_path,
        )
    {
        if pkg_dirs.contains(&dir) {
            return ImportResolveResult::Local(dir);
        }
        probe_dir(&dir, probe, probed_missing);
        return ImportResolveResult::MissingLocal;
    }
    if let Some(dir) = match_best_replace(
        metadata.modules.iter().flat_map(|m| m.replaces.iter()),
        import_path,
    ) {
        if pkg_dirs.contains(&dir) {
            return ImportResolveResult::Local(dir);
        }
        probe_dir(&dir, probe, probed_missing);
        return ImportResolveResult::MissingLocal;
    }

    // 3. Match longest module path prefix: the module of the importing file first, then active
    //    go.work `use` member modules, then all discovered go.mod modules.
    let best = match_best_module(metadata.modules.iter(), import_path);
    let own = match_best_module(home.into_iter(), import_path);
    // A module nested in this one has a longer path.
    let own = own.filter(|(home, _)| {
        best.is_none_or(|(best, _)| best.module_path.len() <= home.module_path.len())
    });
    let best_mod = if own.is_some() {
        own
    } else if !active_use_dirs.is_empty() {
        match_best_module(
            metadata
                .modules
                .iter()
                .filter(|m| active_use_dirs.contains(m.dir.as_str())),
            import_path,
        )
        .or(best)
    } else {
        best
    };

    if let Some((m, suffix)) = best_mod {
        let candidate = if suffix.is_empty() {
            m.dir.clone()
        } else {
            join_and_normalize_dir(&m.dir, suffix)
        };
        if pkg_dirs.contains(&candidate) {
            return ImportResolveResult::Local(candidate);
        }
        probe_dir(&candidate, probe, probed_missing);
        return ImportResolveResult::MissingLocal;
    }

    ImportResolveResult::External
}

fn match_best_replace<'a>(
    replaces: impl Iterator<Item = &'a GoReplace>,
    import_path: &str,
) -> Option<String> {
    let mut best: Option<(&GoReplace, &str)> = None;
    for rep in replaces {
        let suffix = if import_path == rep.old_path {
            Some("")
        } else {
            import_path
                .strip_prefix(&rep.old_path)
                .and_then(|s| s.strip_prefix('/'))
        };
        if let Some(suf) = suffix {
            match best {
                None => best = Some((rep, suf)),
                Some((prev, _)) if rep.old_path.len() > prev.old_path.len() => {
                    best = Some((rep, suf));
                }
                _ => {}
            }
        }
    }
    let (rep, suf) = best?;
    Some(if suf.is_empty() {
        rep.new_dir.clone()
    } else {
        join_and_normalize_dir(&rep.new_dir, suf)
    })
}

fn probe_dir(dir: &str, probe: &mut dyn PathExistenceProbe, missing: &mut BTreeSet<String>) {
    if !probe.exists(dir) {
        missing.insert(dir.to_string());
    }
}

struct GoResolver<'a> {
    packages: &'a BTreeMap<String, IndexedPackage>,
    types: &'a [IndexedType],
    file_imports: &'a FxHashMap<FileId, FileImportEnv>,
    pkg_imports: &'a BTreeMap<String, FileImportEnv>,
    func_return_file: &'a FxHashMap<FuncId, (FileId, GoTypeRef)>,
    max_poly: usize,
}

impl<'a> GoResolver<'a> {
    /// A single dot import gives an unqualified name only a provisional package
    /// until the declarations in the other files of this package are known.
    fn same_package_binding(
        &self,
        file: &GoFileIndexSummary,
        call: &GoCallHint,
        name: &str,
    ) -> bool {
        call.receiver_expr.is_none()
            && self
                .packages
                .get(&file.pkg_dir)
                .is_some_and(|pkg| pkg.funcs.contains_key(name) || pkg.types.contains_key(name))
    }

    fn env_for_type(&self, ty: &IndexedType) -> Option<&'a FileImportEnv> {
        ty.file_id
            .and_then(|fid| self.file_imports.get(&fid))
            .or_else(|| self.pkg_imports.get(&ty.pkg_dir))
    }

    fn resolve_type_ref(
        &self,
        pkg_dir: &str,
        env: &FileImportEnv,
        ty: &GoTypeRef,
    ) -> Option<GoTypeId> {
        if let Some(ref qual) = ty.qualifier {
            let target_dir = env.named.get(qual)?;
            return self.packages.get(target_dir)?.types.get(&ty.name).copied();
        }
        if let Some(&tid) = self
            .packages
            .get(pkg_dir)
            .and_then(|p| p.types.get(&ty.name))
        {
            return Some(tid);
        }
        for dot_dir in &env.dot {
            if let Some(&tid) = self
                .packages
                .get(dot_dir)
                .and_then(|p| p.types.get(&ty.name))
            {
                return Some(tid);
            }
        }
        None
    }

    fn type_ref_to_var_type(
        &self,
        pkg_dir: &str,
        env: &FileImportEnv,
        ty: &GoTypeRef,
    ) -> Option<VarType> {
        if ty.qualifier.is_none() && ty.name == "any" {
            return Some(VarType::ExternalInterface);
        }
        if let Some(tid) = self.resolve_type_ref(pkg_dir, env, ty) {
            return match self.types[tid.0 as usize].kind {
                GoTypeKindSummary::Interface { .. } => Some(VarType::Interface(tid)),
                _ => {
                    let mut set = BTreeSet::new();
                    set.insert(tid);
                    Some(VarType::Concrete(set))
                }
            };
        }
        // Preserve external / imported interface or unresolved named types (e.g. `io.Writer`,
        // `ext.Store`) instead of dropping them so method calls emit a Precision-tier gap.
        Some(VarType::ExternalInterface)
    }

    fn infer_local_var_types(
        &self,
        file: &GoFileIndexSummary,
        func: &GoFuncSummary,
        env: &FileImportEnv,
        around: Option<&BTreeMap<String, VarType>>,
    ) -> BTreeMap<String, VarType> {
        let mut vars: BTreeMap<String, VarType> = BTreeMap::new();
        let empty_env = FileImportEnv::default();

        // Seed package-level globals first (shadowed by params/locals below).
        if let Some(pkg) = self.packages.get(&file.pkg_dir) {
            for (gname, gty) in &pkg.globals {
                if let Some(ty) = gty
                    && let Some(vt) = self.type_ref_to_var_type(&file.pkg_dir, env, ty)
                {
                    vars.insert(gname.clone(), vt);
                }
            }
        }

        // Seed captured variables with what they are in the function around this literal.
        for name in &func.captures {
            match around.and_then(|around| around.get(name)) {
                Some(ty) => vars.insert(name.clone(), ty.clone()),
                None => vars.remove(name),
            };
        }

        // Seed receiver variable.
        if let Some((Some(ref recv_name), ref recv_ty_name)) = func.receiver
            && let Some(&tid) = self
                .packages
                .get(&file.pkg_dir)
                .and_then(|p| p.types.get(recv_ty_name))
        {
            let mut set = BTreeSet::new();
            set.insert(tid);
            vars.insert(recv_name.clone(), VarType::Concrete(set));
        }

        // Seed parameters.
        for (pname, pty) in &func.param_types {
            if let Some(vt) = self.type_ref_to_var_type(&file.pkg_dir, env, pty) {
                vars.insert(pname.clone(), vt);
            }
        }

        // Process simple local bindings.
        for b in &func.bindings {
            match b {
                GoBindingFact::DeclaredType { var, ty } => {
                    if let Some(vt) = self.type_ref_to_var_type(&file.pkg_dir, env, ty) {
                        vars.entry(var.clone()).or_insert(vt);
                    }
                }
                GoBindingFact::CompositeLit { var, ty } | GoBindingFact::TypeAssert { var, ty } => {
                    if let Some(vt) = self.type_ref_to_var_type(&file.pkg_dir, env, ty) {
                        merge_var_type(&mut vars, var, vt);
                    }
                }
                GoBindingFact::AssignCall {
                    var,
                    callee_qual,
                    callee_name,
                } => {
                    let target_fid = if let Some(qual) = callee_qual {
                        env.named
                            .get(qual)
                            .and_then(|dir| self.packages.get(dir)?.funcs.get(callee_name).copied())
                    } else {
                        self.packages
                            .get(&file.pkg_dir)
                            .and_then(|p| p.funcs.get(callee_name).copied())
                            .or_else(|| {
                                env.dot.iter().find_map(|dir| {
                                    self.packages.get(dir)?.funcs.get(callee_name).copied()
                                })
                            })
                    };
                    if let Some(fid) = target_fid
                        && let Some((ret_file, ret_ty)) = self.func_return_file.get(&fid)
                    {
                        let ret_env = self.file_imports.get(ret_file).unwrap_or(env);
                        let ret_pkg_dir = self
                            .packages
                            .iter()
                            .find(|(_, p)| p.funcs.values().any(|&id| id == fid))
                            .map(|(d, _)| d.as_str())
                            .unwrap_or(&file.pkg_dir);
                        if let Some(vt) = self.type_ref_to_var_type(ret_pkg_dir, ret_env, ret_ty) {
                            merge_var_type(&mut vars, var, vt);
                        }
                    }
                }
                GoBindingFact::CopyVar { dst, src } => {
                    if let Some(src_vt) = vars.get(src).cloned() {
                        merge_var_type(&mut vars, dst, src_vt);
                    }
                }
                GoBindingFact::CopyField { dst, base, field } => {
                    if let Some(VarType::Concrete(base_tids)) = vars.get(base).cloned() {
                        for tid in base_tids {
                            if let Some((owner_tid, ft)) = self.lookup_struct_field_type(tid, field)
                            {
                                let owner = &self.types[owner_tid.0 as usize];
                                let owner_env = self.env_for_type(owner).unwrap_or(&empty_env);
                                if let Some(vt) =
                                    self.type_ref_to_var_type(&owner.pkg_dir, owner_env, &ft)
                                {
                                    merge_var_type(&mut vars, dst, vt);
                                }
                            }
                        }
                    }
                }
            }
        }

        vars
    }

    /// Walks concrete type `tid` and its embedded struct graph in depth-layered BFS order,
    /// invoking `visit_level` with each depth layer. Stops early when `visit_level` returns `true`.
    fn bfs_embedded_levels(&self, tid: GoTypeId, mut visit_level: impl FnMut(&[GoTypeId]) -> bool) {
        let mut frontier = vec![tid];
        let mut visited = BTreeSet::new();
        visited.insert(tid);

        while !frontier.is_empty() {
            if visit_level(&frontier) {
                break;
            }
            let mut next_frontier = Vec::new();
            for cur in frontier {
                let ty = &self.types[cur.0 as usize];
                if let GoTypeKindSummary::Struct { embeds, .. } = &ty.kind {
                    for emb in embeds {
                        if let Some(next) = self.resolve_embedded_type(ty, emb)
                            && visited.insert(next)
                        {
                            next_frontier.push(next);
                        }
                    }
                }
            }
            frontier = next_frontier;
        }
    }

    fn lookup_struct_field_type(
        &self,
        tid: GoTypeId,
        field: &str,
    ) -> Option<(GoTypeId, GoTypeRef)> {
        let mut found = None;
        self.bfs_embedded_levels(tid, |level| {
            for &cur in level {
                if let GoTypeKindSummary::Struct { fields, .. } = &self.types[cur.0 as usize].kind
                    && let Some(f) = fields.get(field)
                {
                    found = Some((cur, f.clone()));
                    return true;
                }
            }
            false
        });
        found
    }

    /// Resolves a method on concrete type `tid`, honoring Go's BFS embedded-field promotion.
    fn lookup_method_with_promotion(&self, tid: GoTypeId, method: &str) -> Vec<FuncId> {
        let mut found = Vec::new();
        self.bfs_embedded_levels(tid, |level| {
            for &cur in level {
                if let Some(&(fid, _)) = self.types[cur.0 as usize].methods.get(method)
                    && !found.contains(&fid)
                {
                    found.push(fid);
                }
            }
            !found.is_empty()
        });
        found.sort_unstable();
        found
    }

    fn resolve_embedded_type(&self, ty: &IndexedType, emb: &GoTypeRef) -> Option<GoTypeId> {
        let env = self.env_for_type(ty);
        if let Some(ref qual) = emb.qualifier {
            // First check the defining file/package's actual imports (handles import aliases accurately!).
            if let Some(env) = env
                && let Some(target_dir) = env.named.get(qual)
                && let Some(&tid) = self
                    .packages
                    .get(target_dir)
                    .and_then(|p| p.types.get(&emb.name))
            {
                return Some(tid);
            }
            // Fallback: match declared package name or directory tail.
            for pkg in self.packages.values() {
                if pkg.package_name == *qual
                    && let Some(&tid) = pkg.types.get(&emb.name)
                {
                    return Some(tid);
                }
            }
            for (dir, pkg) in self.packages {
                let tail = dir.rsplit('/').next().unwrap_or(dir);
                if tail == *qual
                    && let Some(&tid) = pkg.types.get(&emb.name)
                {
                    return Some(tid);
                }
            }
            return None;
        }
        if let Some(&tid) = self
            .packages
            .get(&ty.pkg_dir)
            .and_then(|p| p.types.get(&emb.name))
        {
            return Some(tid);
        }
        if let Some(env) = env {
            for dot_dir in &env.dot {
                if let Some(&tid) = self
                    .packages
                    .get(dot_dir)
                    .and_then(|p| p.types.get(&emb.name))
                {
                    return Some(tid);
                }
            }
        }
        None
    }

    /// Computes a concrete type's effective method set (direct + promoted embedded methods).
    fn effective_method_set(&self, tid: GoTypeId) -> BTreeMap<String, (FuncId, usize)> {
        let mut methods: BTreeMap<String, (FuncId, usize)> = BTreeMap::new();
        self.bfs_embedded_levels(tid, |level| {
            for &cur in level {
                for (mname, &info) in &self.types[cur.0 as usize].methods {
                    methods.entry(mname.clone()).or_insert(info);
                }
            }
            false
        });
        methods
    }

    /// Expands all required `(method_name, optional_arity)` pairs for interface `iface_id`.
    ///
    /// Also reports whether any embedded interface could not be resolved locally (e.g. `io.Writer`).
    fn required_interface_methods(
        &self,
        iface_id: GoTypeId,
    ) -> (BTreeMap<String, Option<usize>>, bool) {
        let mut req: BTreeMap<String, Option<usize>> = BTreeMap::new();
        let mut has_unresolved_embed = false;
        let mut queue = VecDeque::new();
        let mut visited = BTreeSet::new();
        queue.push_back(iface_id);
        visited.insert(iface_id);

        while let Some(cur) = queue.pop_front() {
            let ty = &self.types[cur.0 as usize];
            if let GoTypeKindSummary::Interface { embeds, methods } = &ty.kind {
                for (mname, arity) in methods {
                    req.entry(mname.clone()).or_insert(*arity);
                }
                for emb in embeds {
                    match self.resolve_embedded_type(ty, emb) {
                        Some(next) => {
                            if visited.insert(next) {
                                queue.push_back(next);
                            }
                        }
                        None => {
                            has_unresolved_embed = true;
                        }
                    }
                }
            }
        }
        (req, has_unresolved_embed)
    }

    /// Bounded structural method-set matching for a Go interface call `s.M(...)`.
    fn resolve_interface_call(
        &self,
        iface_id: GoTypeId,
        method: &str,
    ) -> (CallResolution, Option<IncompleteCode>) {
        let (required, has_unresolved_embed) = self.required_interface_methods(iface_id);
        if required.is_empty() || (has_unresolved_embed && !required.contains_key(method)) {
            return (
                CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection),
                Some(IncompleteCode::DynamicDispatchOrReflection),
            );
        }

        let mut candidates: Vec<FuncId> = Vec::new();
        for ty in self.types {
            if matches!(ty.kind, GoTypeKindSummary::Interface { .. }) {
                continue;
            }
            let eff = self.effective_method_set(ty.id);
            let satisfies = required
                .iter()
                .all(|(mname, req_arity)| match eff.get(mname) {
                    Some(&(_, impl_arity)) => req_arity.is_none_or(|a| a == impl_arity),
                    None => false,
                });
            if satisfies
                && let Some(&(fid, _)) = eff.get(method)
                && !candidates.contains(&fid)
            {
                candidates.push(fid);
            }
        }

        candidates.sort_unstable();
        if candidates.is_empty() {
            return (
                CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection),
                Some(IncompleteCode::DynamicDispatchOrReflection),
            );
        }
        if candidates.len() > self.max_poly {
            candidates.truncate(self.max_poly);
            return (
                CallResolution::PolymorphicMayTaint(candidates),
                Some(IncompleteCode::PolymorphicTargetBudgetExceeded),
            );
        }
        let diag = has_unresolved_embed.then_some(IncompleteCode::DynamicDispatchOrReflection);
        (CallResolution::PolymorphicMayTaint(candidates), diag)
    }

    /// Whether `name` (`T` or `pkg.T`) is a type rather than a value. A member of a package
    /// outside the project is taken for one, since `(*pkg.Name)(x)` converts to it.
    fn names_type(&self, file: &GoFileIndexSummary, env: &FileImportEnv, name: &str) -> bool {
        if let Some((package, member)) = name.split_once('.') {
            return match env.named.get(package) {
                Some(dir) => self
                    .packages
                    .get(dir)
                    .is_some_and(|p| p.types.contains_key(member)),
                None => env.external_named.contains(package),
            };
        }
        is_builtin_scalar_type(name)
            || self
                .packages
                .get(&file.pkg_dir)
                .is_some_and(|p| p.types.contains_key(name))
    }

    fn resolve_call(
        &self,
        file: &GoFileIndexSummary,
        func: &GoFuncSummary,
        env: &FileImportEnv,
        var_types: &BTreeMap<String, VarType>,
        call: &GoCallHint,
        full_name: &str,
    ) -> (CallResolution, bool, Option<IncompleteCode>) {
        // Case 1: Qualified call `prefix.Member(...)`
        if let (Some(prefix), Some(member)) = (&call.receiver_expr, &call.member_name) {
            // A variable hides the package that is imported under its name.
            let may_be_package = !call.has_receiver;

            // 1a. cgo call `C.run(...)` or aliased cgo package -> explicit PrecisionTierGap!
            if may_be_package && env.cgo_aliases.contains(prefix) {
                return (
                    CallResolution::Unresolved(IncompleteCode::UnsupportedLanguageConstruct),
                    false,
                    Some(IncompleteCode::UnsupportedLanguageConstruct),
                );
            }

            // 1b. Cross-package call via import alias or default package name.
            if may_be_package && let Some(target_dir) = env.named.get(prefix) {
                if let Some(pkg) = self.packages.get(target_dir) {
                    if let Some(&fid) = pkg.funcs.get(member) {
                        return (CallResolution::Resolved(vec![fid]), false, None);
                    }
                    // Type conversion `pkg.MyType(x)` is not an unresolved call.
                    if pkg.types.contains_key(member) {
                        return (CallResolution::Resolved(Vec::new()), false, None);
                    }
                }
                return (
                    CallResolution::Unresolved(IncompleteCode::UnsupportedLanguageConstruct),
                    false,
                    Some(IncompleteCode::UnsupportedLanguageConstruct),
                );
            }

            // 1b2. Missing local workspace/module import (probed missing directory).
            if may_be_package && env.missing_local_named.contains(prefix) {
                return (
                    CallResolution::Unresolved(IncompleteCode::UnsupportedLanguageConstruct),
                    false,
                    Some(IncompleteCode::UnsupportedLanguageConstruct),
                );
            }

            // 1c. Method call on a typed variable (or dotted field chain like `outer.inner`).
            if let Some(vt) = self.resolve_expr_type(var_types, prefix) {
                match vt {
                    VarType::Concrete(tids) => {
                        let mut targets = Vec::new();
                        for tid in tids {
                            for fid in self.lookup_method_with_promotion(tid, member) {
                                if !targets.contains(&fid) {
                                    targets.push(fid);
                                }
                            }
                        }
                        targets.sort_unstable();
                        return match targets.len() {
                            0 => (
                                CallResolution::Unresolved(
                                    IncompleteCode::DynamicDispatchOrReflection,
                                ),
                                call.has_receiver,
                                Some(IncompleteCode::DynamicDispatchOrReflection),
                            ),
                            1 => (CallResolution::Resolved(targets), call.has_receiver, None),
                            _ => {
                                let diag = if targets.len() > self.max_poly {
                                    targets.truncate(self.max_poly);
                                    Some(IncompleteCode::PolymorphicTargetBudgetExceeded)
                                } else {
                                    None
                                };
                                (
                                    CallResolution::PolymorphicMayTaint(targets),
                                    call.has_receiver,
                                    diag,
                                )
                            }
                        };
                    }
                    VarType::Interface(iface_id) => {
                        let (res, diag) = self.resolve_interface_call(iface_id, member);
                        return (res, call.has_receiver, diag);
                    }
                    VarType::ExternalInterface => {
                        return (
                            CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection),
                            call.has_receiver,
                            Some(IncompleteCode::DynamicDispatchOrReflection),
                        );
                    }
                }
            }

            return external_call(call, env);
        }

        // Case 2: Unqualified call `fn(...)`
        // Same-package function (including multi-file same-package calls).
        if !call.is_variable
            && let Some(pkg) = self.packages.get(&file.pkg_dir)
        {
            if let Some(&fid) = pkg.funcs.get(full_name) {
                return (CallResolution::Resolved(vec![fid]), false, None);
            }
            // Local type conversion `MyType(x)`.
            if pkg.types.contains_key(full_name) {
                return (CallResolution::Resolved(Vec::new()), false, None);
            }
        }

        // Dot-imported package function (`import . "mod/pkg"`).
        for dot_dir in &env.dot {
            if let Some(pkg) = self.packages.get(dot_dir) {
                if let Some(&fid) = pkg.funcs.get(full_name) {
                    return (CallResolution::Resolved(vec![fid]), false, None);
                }
                if pkg.types.contains_key(full_name) {
                    return (CallResolution::Resolved(Vec::new()), false, None);
                }
            }
        }

        // A name of the package or the file hides the predeclared one.
        if vocab::go().function(full_name).is_some()
            || is_builtin_scalar_type(full_name)
            || full_name == "any"
        {
            return (CallResolution::Resolved(Vec::new()), false, None);
        }

        // Calling a function-valued parameter (`func run(cb func(string)) { cb(x) }`).
        if func.param_names.iter().any(|p| p == full_name) {
            return (
                CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection),
                false,
                Some(IncompleteCode::DynamicDispatchOrReflection),
            );
        }

        // Unresolved unqualified call when an external/missing dot-import is in scope.
        if env.external_dot {
            return (
                CallResolution::Unresolved(IncompleteCode::UnsupportedLanguageConstruct),
                false,
                Some(IncompleteCode::UnsupportedLanguageConstruct),
            );
        }

        (
            CallResolution::Unresolved(IncompleteCode::UnsupportedLanguageConstruct),
            false,
            None,
        )
    }

    fn resolve_expr_type(
        &self,
        var_types: &BTreeMap<String, VarType>,
        expr: &str,
    ) -> Option<VarType> {
        if let Some(vt) = var_types.get(expr) {
            return Some(vt.clone());
        }
        // Handle field chain `a.b` or `a.b.c`, resolving each field type in its defining
        // struct's package/file import environment rather than the caller's.
        let empty_env = FileImportEnv::default();
        let mut parts = expr.split('.');
        let root = parts.next()?;
        let mut cur = var_types.get(root)?.clone();
        for field in parts {
            match cur {
                VarType::Concrete(tids) => {
                    let mut next_set = BTreeSet::new();
                    let mut next_iface = None;
                    let mut next_ext = false;
                    for tid in tids {
                        if let Some((owner_tid, ft)) = self.lookup_struct_field_type(tid, field) {
                            let owner = &self.types[owner_tid.0 as usize];
                            let owner_env = self.env_for_type(owner).unwrap_or(&empty_env);
                            if let Some(vt) =
                                self.type_ref_to_var_type(&owner.pkg_dir, owner_env, &ft)
                            {
                                match vt {
                                    VarType::Concrete(ts) => next_set.extend(ts),
                                    VarType::Interface(id) => next_iface = Some(id),
                                    VarType::ExternalInterface => next_ext = true,
                                }
                            }
                        }
                    }
                    if !next_set.is_empty() {
                        cur = VarType::Concrete(next_set);
                    } else if let Some(id) = next_iface {
                        cur = VarType::Interface(id);
                    } else if next_ext {
                        cur = VarType::ExternalInterface;
                    } else {
                        return None;
                    }
                }
                VarType::Interface(_) => return None,
                VarType::ExternalInterface => {
                    cur = VarType::ExternalInterface;
                }
            }
        }
        Some(cur)
    }
}

fn merge_var_type(vars: &mut BTreeMap<String, VarType>, name: &str, next: VarType) {
    match (vars.get_mut(name), next) {
        (Some(VarType::Concrete(existing)), VarType::Concrete(added)) => {
            existing.extend(added);
        }
        (Some(VarType::Concrete(_)), VarType::ExternalInterface) => {}
        (_, other) => {
            vars.insert(name.to_string(), other);
        }
    }
}
