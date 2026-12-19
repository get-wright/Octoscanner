use clap::{Parser, Subcommand};
use octo_lang::LanguageRegistry;
use octo_match::{RuleSource, compile_rules};
// Linked now to enforce the ADR 0004 5-crate workspace graph; consumed by `scan` in Ticket 04.
use octo_taint as _;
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
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::ValidateRules { rules } => run_validate_rules(&rules),
    }
}

fn run_validate_rules(paths: &[PathBuf]) -> ExitCode {
    let files = match discover_rule_files(paths) {
        Ok(files) => files,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    if files.is_empty() {
        eprintln!("error: no YAML rule files (.yaml/.yml) found in supplied --rules paths");
        return ExitCode::from(2);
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
                return ExitCode::from(2);
            }
        }
    }

    let sources: Vec<RuleSource<'_>> = loaded
        .iter()
        .map(|(file, content)| RuleSource { file, content })
        .collect();

    let host = LanguageRegistry::new();
    match compile_rules(&sources, &host) {
        Ok(compiled) => {
            let langs: Vec<&str> = compiled
                .active_languages()
                .iter()
                .map(|l| l.as_tag())
                .collect();
            eprintln!(
                "Validated {} rule(s) across {} file(s) (languages: {})",
                compiled.rule_count(),
                files.len(),
                langs.join(", ")
            );
            ExitCode::SUCCESS
        }
        Err(errors) => {
            for err in &errors {
                eprintln!("{err}");
            }
            ExitCode::from(2)
        }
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
