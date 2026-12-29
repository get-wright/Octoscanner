use clap::{Parser, Subcommand};
use octo_cli::scan::{OutputFormat, ScanConfig, run_scan};
use octo_cli::watch::{WatchConfig, read_rule_files, run_watch};
use octo_core::{fixes_note, limits};
use octo_lang::LanguageRegistry;
use octo_match::{CompiledRuleSet, RuleSource, compile_rules};
use std::path::PathBuf;
use std::process::ExitCode;

#[cfg(unix)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The settings that the allocator reads at the start. By default it has four areas per core, and
/// each keeps free memory for ten seconds, or until a thread uses it again. Watch then holds twice
/// what it needs. Four areas and one second cost no time, but giving memory back at once does.
#[cfg(unix)]
#[unsafe(export_name = "_rjem_malloc_conf")]
static ALLOCATOR_SETTINGS: Option<&std::ffi::c_char> =
    // SAFETY: the pointer comes from a string literal, which is never freed.
    Some(unsafe { &*c"narenas:4,dirty_decay_ms:1000".as_ptr() });

#[derive(Parser, Debug)]
#[command(
    name = "octoscanner",
    version = env!("OCTOSCANNER_VERSION"),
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
    /// Watch target source files, rules, ignore files, and metadata for incremental updates.
    Watch(Box<WatchArgs>),
}

// `watch` has no exit code for each report, so `--strict-complete` only does what `--report-lost-taint`
// does. It is accepted and not listed.
#[derive(clap::Args, Debug)]
#[command(
    mut_arg("strict_complete", |arg| arg.hide(true)),
    mut_arg("timeout", |arg| arg.help(WATCH_TIMEOUT)),
)]
struct WatchArgs {
    #[command(flatten)]
    scan: ScanArgs,
    /// Debounce window in milliseconds for coalescing burst filesystem events.
    #[arg(long = "debounce-ms", default_value_t = 100)]
    debounce_ms: u64,
}

const WATCH_TIMEOUT: &str = "Stop watching after this many seconds (supports fractional values). \
    Checked between reports: changes already noticed still get theirs. `--file-timeout` limits the \
    time for each file";

/// Help group for the limits that only the full help lists.
const ADVANCED_LIMITS: &str = "Advanced limits";

#[derive(clap::Args, Debug)]
struct ScanArgs {
    /// Path to a YAML rule file or directory containing `.yaml`/`.yml` files (repeatable).
    #[arg(long = "rules", required = true)]
    rules: Vec<PathBuf>,
    /// Folder with YAML files that say what library functions do, in `python/` and `go/`
    /// (repeatable). `watch` reloads them when they change.
    #[arg(long = "vocab")]
    vocab: Vec<PathBuf>,
    /// List unused user vocab entries with their file and line in the report.
    #[arg(long)]
    list_unused_vocab: bool,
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
    /// Print full site-deduplicated incomplete-analysis details in text and SARIF output. JSON
    /// always has them.
    #[arg(long = "verbose-incomplete")]
    verbose_incomplete: bool,
    /// Exit with code 3 if there are no findings and the analysis is incomplete in any way, even
    /// through routine precision-tier gaps. With findings the exit code is still 1; the report says
    /// whether it is complete. Implies `--report-lost-taint`.
    #[arg(long = "strict-complete")]
    strict_complete: bool,
    /// Also report where tainted data leaves the analyzed code (unresolved calls and unmodeled
    /// flows) as precision-tier gaps. Off by default: it can add half again to the time of a scan.
    #[arg(long = "report-lost-taint")]
    report_lost_taint: bool,
    /// Maximum source file size in bytes before skipping with `FILE_SIZE_LIMIT_EXCEEDED`.
    #[arg(long = "max-file-bytes", default_value_t = limits::MAX_FILE_BYTES)]
    max_file_bytes: u64,
    /// Maximum AST nesting depth allowed during lowering.
    #[arg(long = "max-syntax-depth", default_value_t = limits::MAX_SYNTAX_DEPTH, help_heading = ADVANCED_LIMITS, hide_short_help = true)]
    max_syntax_depth: u32,
    /// Maximum lowered AST nodes allowed per file.
    #[arg(long = "max-syntax-nodes", default_value_t = limits::MAX_SYNTAX_NODES, help_heading = ADVANCED_LIMITS, hide_short_help = true)]
    max_syntax_nodes: u32,
    /// Maximum matcher backtracking states allowed per `(file, rule)`.
    #[arg(long = "max-match-states", default_value_t = limits::MAX_MATCH_STATES, help_heading = ADVANCED_LIMITS, hide_short_help = true)]
    max_match_states: u64,
    /// Maximum intraprocedural CFG fixpoint iterations per basic block.
    #[arg(long = "max-cfg-iters", default_value_t = limits::MAX_CFG_ITERS, help_heading = ADVANCED_LIMITS, hide_short_help = true)]
    max_cfg_iters: u32,
    /// Explicit Python import source root, relative to the scanned folder (repeatable).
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
    /// Additional C/C++ header folder, relative to the current or the scanned one (repeatable).
    #[arg(short = 'I', long = "include-dir")]
    include_dirs: Vec<PathBuf>,
    /// Predefined C/C++ preprocessor macro `NAME` or `NAME=VALUE` (repeatable).
    #[arg(short = 'D', long = "define")]
    defines: Vec<String>,
    /// Maximum fixed-point rounds for cyclic/mutually recursive SCCs.
    #[arg(long = "max-scc-rounds", default_value_t = limits::MAX_SCC_ROUNDS, help_heading = ADVANCED_LIMITS, hide_short_help = true)]
    max_scc_rounds: u32,
    /// Maximum recursive field/container taint shape depth.
    #[arg(long = "max-shape-depth", default_value_t = limits::MAX_SHAPE_DEPTH, help_heading = ADVANCED_LIMITS, hide_short_help = true)]
    max_shape_depth: u32,
    /// Maximum targets joined at a polymorphic call site.
    #[arg(long = "max-polymorphic-targets", default_value_t = limits::MAX_POLYMORPHIC_TARGETS, help_heading = ADVANCED_LIMITS, hide_short_help = true)]
    max_polymorphic_targets: u32,
    /// Maximum trace hops retained per taint origin.
    #[arg(long = "max-trace-hops", default_value_t = limits::MAX_TRACE_HOPS, help_heading = ADVANCED_LIMITS, hide_short_help = true)]
    max_trace_hops: u32,
    /// Per-file soft timeout in seconds (supports fractional values).
    #[arg(long = "file-timeout", default_value_t = 30.0)]
    file_timeout: f64,
    /// Optional overall scan timeout in seconds (supports fractional values).
    #[arg(long = "timeout")]
    timeout: Option<f64>,
}

fn build_scan_config(args: ScanArgs) -> (Vec<PathBuf>, ScanConfig) {
    let default_jobs = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let rules = args.rules;
    // Keep duplicate diagnostics stable when several paths name the same file.
    let mut vocab = args.vocab;
    vocab.sort();
    vocab.dedup();
    let config = ScanConfig {
        paths: args.paths,
        vocab,
        list_unused_vocab: args.list_unused_vocab,
        format: args.format,
        output: args.output,
        jobs: args.jobs.unwrap_or(default_jobs),
        include: args.include,
        exclude: args.exclude,
        no_gitignore: args.no_gitignore,
        include_tests: args.include_tests,
        verbose_incomplete: args.verbose_incomplete,
        strict_complete: args.strict_complete,
        report_lost_taint: args.report_lost_taint,
        max_file_bytes: args.max_file_bytes,
        max_syntax_depth: args.max_syntax_depth,
        max_syntax_nodes: args.max_syntax_nodes,
        max_match_states: args.max_match_states,
        max_cfg_iters: args.max_cfg_iters,
        python_roots: args.python_roots,
        goos: args.goos,
        goarch: args.goarch,
        compile_commands: args.compile_commands,
        include_dirs: args.include_dirs,
        defines: args.defines,
        max_scc_rounds: args.max_scc_rounds,
        max_shape_depth: args.max_shape_depth,
        max_polymorphic_targets: args.max_polymorphic_targets,
        max_trace_hops: args.max_trace_hops,
        file_timeout: args.file_timeout,
        timeout: args.timeout,
    };
    (rules, config)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::ValidateRules { rules } => run_validate_rules(&rules),
        Command::Scan(args) => {
            let (rules, config) = build_scan_config(*args);
            let host = LanguageRegistry::new();
            // Fail closed: compile all rules atomically before discovering or reading any target source file.
            let compiled = match load_and_compile_rules(&rules, &host) {
                Ok((compiled, _)) => compiled,
                Err(code) => return code,
            };
            run_scan(config, compiled, &host)
        }
        Command::Watch(args) => {
            let WatchArgs { scan, debounce_ms } = *args;
            let (rules, scan_config) = build_scan_config(scan);
            run_watch(WatchConfig {
                rules,
                scan: scan_config,
                debounce_ms,
            })
        }
    }
}

fn load_and_compile_rules(
    paths: &[PathBuf],
    host: &LanguageRegistry,
) -> Result<(CompiledRuleSet, usize), ExitCode> {
    let loaded = match read_rule_files(paths) {
        Ok(loaded) => loaded,
        Err(msg) => {
            eprintln!("error: {msg}");
            return Err(ExitCode::from(2));
        }
    };

    let sources: Vec<RuleSource<'_>> = loaded
        .iter()
        .map(|(file, content)| RuleSource { file, content })
        .collect();

    match compile_rules(&sources, host) {
        Ok(compiled) => Ok((compiled, loaded.len())),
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
            if compiled.rules_with_fix() > 0 {
                eprintln!("Note: {}", fixes_note(compiled.rules_with_fix()));
            }
            ExitCode::SUCCESS
        }
        Err(code) => code,
    }
}
