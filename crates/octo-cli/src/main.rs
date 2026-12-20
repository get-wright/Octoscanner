mod scan;

use clap::{Parser, Subcommand};
use octo_lang::LanguageRegistry;
use octo_match::{CompiledRuleSet, RuleSource, compile_rules};
use scan::{OutputFormat, ScanConfig, run_scan};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "octoscanner",
    about = "Offline structural and interprocedural taint SAST scanner"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Atomically validate one or more YAML rule files or directories without reading target source.
    ValidateRules {
        /// Path to a YAML rule file or directory containing `.yaml`/`.yml` files (repeatable).
        #[arg(long = "rules", required = true)]
        rules: Vec<PathBuf>,
    },
    /// Scan one or more source files or directories with structural rules.
    Scan(Box<ScanArgs>),
}

#[derive(clap::Args, Debug)]
struct ScanArgs {
    /// Path to a YAML rule file or directory containing `.yaml`/`.yml` files (repeatable).
    #[arg(long = "rules", required = true)]
    rules: Vec<PathBuf>,
    /// Target files or directories to scan (defaults to `.`).
    #[arg(default_value = ".")]
    paths: Vec<PathBuf>,
    /// Output format (`text`, `json`, or `sarif`).
    #[arg(long = "format", value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
    /// Write report output atomically to a file instead of stdout.
    #[arg(long = "output")]
    output: Option<PathBuf>,
    /// Number of parallel worker threads (defaults to logical CPU count).
    #[arg(long = "jobs")]
    jobs: Option<usize>,
    /// Include only paths matching the supplied glob (repeatable).
    #[arg(long = "include")]
    include: Vec<String>,
    /// Exclude paths matching the supplied glob (repeatable).
    #[arg(long = "exclude")]
    exclude: Vec<String>,
    /// Disable `.gitignore` filtering (still respects `.octoscannerignore`).
    #[arg(long = "no-gitignore")]
    no_gitignore: bool,
    /// Include test directories/files (`testdata`, `*_test.go`) excluded by default.
    #[arg(long = "include-tests")]
    include_tests: bool,
    /// Print full site-deduplicated incomplete-analysis details in text and SARIF output.
    #[arg(long = "verbose-incomplete")]
    verbose_incomplete: bool,
    /// Exit with code 3 on any incomplete-analysis event (including routine precision-tier gaps).
    #[arg(long = "strict-complete")]
    strict_complete: bool,
    /// Maximum source file size in bytes before skipping with `FILE_SIZE_LIMIT_EXCEEDED`.
    #[arg(long = "max-file-bytes", default_value_t = 2_097_152)]
    max_file_bytes: u64,
    /// Maximum AST nesting depth allowed during lowering.
    #[arg(long = "max-syntax-depth", default_value_t = 256)]
    max_syntax_depth: u32,
    /// Maximum lowered AST nodes allowed per file.
    #[arg(long = "max-syntax-nodes", default_value_t = 250_000)]
    max_syntax_nodes: u32,
    /// Maximum matcher backtracking states allowed per `(file, rule)`.
    #[arg(long = "max-match-states", default_value_t = 200_000)]
    max_match_states: u64,
    /// Maximum intraprocedural CFG fixpoint iterations per basic block.
    #[arg(long = "max-cfg-iters", default_value_t = 100)]
    max_cfg_iters: u32,
    /// Explicit Python import source root (repeatable).
    #[arg(long = "python-root")]
    python_roots: Vec<PathBuf>,
    /// Target Go operating system (`GOOS`) for build-constraint filtering (defaults to host OS).
    #[arg(long = "goos")]
    goos: Option<String>,
    /// Target Go architecture (`GOARCH`) for build-constraint filtering (defaults to host arch).
    #[arg(long = "goarch")]
    goarch: Option<String>,
    /// Optional path to a Clang JSON Compilation Database (`compile_commands.json`).
    #[arg(long = "compile-commands")]
    compile_commands: Option<PathBuf>,
    /// Additional C/C++ header include search directory (repeatable).
    #[arg(short = 'I', long = "include-dir")]
    include_dirs: Vec<PathBuf>,
    /// Predefined C/C++ preprocessor macro `NAME` or `NAME=VALUE` (repeatable).
    #[arg(short = 'D', long = "define")]
    defines: Vec<String>,
    /// Maximum fixed-point rounds for cyclic/mutually recursive SCCs.
    #[arg(long = "max-scc-rounds", default_value_t = 16)]
    max_scc_rounds: u32,
    /// Maximum recursive field/container taint shape depth.
    #[arg(long = "max-shape-depth", default_value_t = 8)]
    max_shape_depth: u32,
    /// Maximum targets joined at a polymorphic call site.
    #[arg(long = "max-polymorphic-targets", default_value_t = 32)]
    max_polymorphic_targets: u32,
    /// Maximum trace hops retained per taint origin.
    #[arg(long = "max-trace-hops", default_value_t = 32)]
    max_trace_hops: u32,
    /// Per-file soft timeout in seconds (supports fractional values).
    #[arg(long = "file-timeout", default_value_t = 30.0)]
    file_timeout: f64,
    /// Optional overall scan timeout in seconds (supports fractional values).
    #[arg(long = "timeout")]
    timeout: Option<f64>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::ValidateRules { rules } => run_validate_rules(&rules),
        Command::Scan(args) => {
            let ScanArgs {
                rules,
                paths,
                format,
                output,
                jobs,
                include,
                exclude,
                no_gitignore,
                include_tests,
                verbose_incomplete,
                strict_complete,
                max_file_bytes,
                max_syntax_depth,
                max_syntax_nodes,
                max_match_states,
                max_cfg_iters,
                python_roots,
                goos,
                goarch,
                compile_commands,
                include_dirs,
                defines,
                max_scc_rounds,
                max_shape_depth,
                max_polymorphic_targets,
                max_trace_hops,
                file_timeout,
                timeout,
            } = *args;
            let host = LanguageRegistry::new();
            // Fail closed: compile all rules atomically before discovering or reading any target source file.
            let compiled = match load_and_compile_rules(&rules, &host) {
                Ok((compiled, _)) => compiled,
                Err(code) => return code,
            };
            let default_jobs =
                std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
            let config = ScanConfig {
                paths,
                format,
                output,
                jobs: jobs.unwrap_or(default_jobs),
                include,
                exclude,
                no_gitignore,
                include_tests,
                verbose_incomplete,
                strict_complete,
                max_file_bytes,
                max_syntax_depth,
                max_syntax_nodes,
                max_match_states,
                max_cfg_iters,
                python_roots,
                goos,
                goarch,
                compile_commands,
                include_dirs,
                defines,
                max_scc_rounds,
                max_shape_depth,
                max_polymorphic_targets,
                max_trace_hops,
                file_timeout,
                timeout,
            };
            run_scan(config, compiled, &host)
        }
    }
}

fn load_and_compile_rules(
    paths: &[PathBuf],
    host: &LanguageRegistry,
) -> Result<(CompiledRuleSet, usize), ExitCode> {
    let files = match discover_rule_files(paths) {
        Ok(files) => files,
        Err(msg) => {
            eprintln!("error: {msg}");
            return Err(ExitCode::from(2));
        }
    };

    if files.is_empty() {
        eprintln!("error: no YAML rule files (.yaml/.yml) found in supplied --rules paths");
        return Err(ExitCode::from(2));
    }

    let mut loaded = Vec::with_capacity(files.len());
    for path in &files {
        match fs::read_to_string(path) {
            Ok(content) => loaded.push((path.display().to_string(), content)),
            Err(err) => {
                eprintln!(
                    "error: failed to read rule file `{}`: {err}",
                    path.display()
                );
                return Err(ExitCode::from(2));
            }
        }
    }

    let sources: Vec<RuleSource<'_>> = loaded
        .iter()
        .map(|(file, content)| RuleSource { file, content })
        .collect();

    match compile_rules(&sources, host) {
        Ok(compiled) => Ok((compiled, files.len())),
        Err(errors) => {
            for err in &errors {
                eprintln!("{err}");
            }
            Err(ExitCode::from(2))
        }
    }
}

fn run_validate_rules(paths: &[PathBuf]) -> ExitCode {
    let host = LanguageRegistry::new();
    match load_and_compile_rules(paths, &host) {
        Ok((compiled, file_count)) => {
            let langs: Vec<&str> = compiled
                .active_languages()
                .iter()
                .map(|l| l.as_tag())
                .collect();
            eprintln!(
                "Validated {} rule(s) across {} file(s) (languages: {})",
                compiled.rule_count(),
                file_count,
                langs.join(", ")
            );
            ExitCode::SUCCESS
        }
        Err(code) => code,
    }
}

fn discover_rule_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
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

fn is_yaml_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|s| s.to_str()),
        Some("yaml" | "yml" | "YAML" | "YML")
    )
}
