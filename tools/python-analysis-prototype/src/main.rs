//! THROWAWAY native CLI: scans text only, never invokes Python or a reference tool.
mod matcher;
mod rules;
mod syntax;
mod taint;
use std::{collections::BTreeMap, env, fs, path::PathBuf, process::ExitCode};
use taint::{Report, gap};

fn run() -> Result<u8, String> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    if args.is_empty() || args.iter().any(|s| s == "--help") {
        println!(
            "THROWAWAY Python SAST experiment — not a production scanner\n\nscan --config RULES [--json] [--state] [--loop-limit N] FILE...\nvalidate --config RULES [--json]\ndump FILE\ndemo [--json] [--state]\n\nExit 0: complete restricted analysis without findings; 1: complete with findings;\n2: configuration/I/O/CLI failure; 3: incomplete analysis (findings retained).\nColumns and offsets are UTF-8 bytes. No cross-file analysis or watch mode."
        );
        return Ok(0);
    }
    if args[0] == "dump" {
        if args.len() != 2 {
            return Err("dump requires one Python source path".into());
        }
        let text = fs::read_to_string(&args[1]).map_err(|e| e.to_string())?;
        let root = syntax::parse(&text, &BTreeMap::new())?;
        println!(
            "{}",
            serde_json::to_string_pretty(&root).map_err(|e| e.to_string())?
        );
        return Ok(0);
    }
    let mode = args[0].as_str();
    if !["scan", "validate", "demo"].contains(&mode) {
        return Err("use scan, validate, dump, or demo".into());
    }
    let mut config = None;
    let mut inputs = Vec::new();
    let mut json = false;
    let mut state = false;
    let mut loops = 100usize;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
                config = Some(args.get(i).ok_or("--config requires a path")?.clone());
            }
            "--json" => json = true,
            "--state" => state = true,
            "--loop-limit" => {
                i += 1;
                loops = args
                    .get(i)
                    .ok_or("--loop-limit requires an integer")?
                    .parse()
                    .map_err(|_| "invalid loop limit")?;
                if !(1..=1000).contains(&loops) {
                    return Err("loop limit must be 1..1000".into());
                }
            }
            a if a.starts_with('-') => return Err(format!("unknown option {a}")),
            a => inputs.push(a.to_string()),
        }
        i += 1;
    }
    if mode == "demo" {
        if config.is_some() || !inputs.is_empty() {
            return Err("demo only takes --json/--state/--loop-limit".into());
        }
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let suite = repo.join("tests/fixtures/python/oss");
        config = Some(suite.join("rules.yaml").to_string_lossy().into_owned());
        for name in [
            "pygoat_command.py",
            "pygoat_sql.py",
            "django_escape.py",
            "pygoat_command_reassigned.py",
            "django_parameterized_request.py",
            "django_escape_removed.py",
            "html_escape_is_not_shell_sanitization.py",
        ] {
            inputs.push(suite.join(name).to_string_lossy().into_owned());
        }
    }
    let config = config.ok_or("--config is required")?;
    let raw = fs::read_to_string(&config).map_err(|e| format!("{config}: {e}"))?;
    // Atomic configuration acceptance precedes every source read.
    let rules = match rules::compile(&raw, &config) {
        Ok(rules) => rules,
        Err(d) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"prototype":true,"complete":false,"files":[],"findings":[],"diagnostics":[d],"states":[]})
                );
            } else {
                println!(
                    "{} {}:{}:{} rule={} — {}",
                    d.code,
                    d.file,
                    d.line,
                    d.column,
                    d.rule.as_deref().unwrap_or("<document>"),
                    d.message
                );
            }
            return Ok(2);
        }
    };
    if mode == "validate" {
        if !inputs.is_empty() {
            return Err("validate does not accept source inputs".into());
        }
        if json {
            println!(
                "{}",
                serde_json::json!({"prototype":true,"valid":true,"rule_count":rules.len(),"diagnostics":[]})
            );
        } else {
            println!(
                "THROWAWAY: compiled {} rules; no source files read",
                rules.len()
            );
        }
        return Ok(0);
    }
    if inputs.is_empty() {
        return Err(
            "scan requires explicit source files; directory discovery is outside this experiment"
                .into(),
        );
    }
    inputs.sort();
    inputs.dedup();
    let mut report=Report { prototype:true,analysis:"flow-sensitive within-function; unknown arguments/receivers taint results; no call-body traversal; not Python-wide soundness".into(),complete:true,files:inputs.clone(),findings:vec![],diagnostics:vec![],states:vec![] };
    let mut snapshots = BTreeMap::new();
    for file in &inputs {
        if !file.ends_with(".py") {
            return Err(format!("unsupported source extension: {file}"));
        }
        let text = fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
        if !json {
            snapshots.insert(file.clone(), text.clone());
        }
        let root = match syntax::parse(&text, &BTreeMap::new()) {
            Ok(root) => root,
            Err(e) => {
                gap(
                    &mut report,
                    file,
                    &text,
                    syntax::Span { start: 0, end: 0 },
                    "W_SOURCE_PARSE",
                    &e,
                );
                continue;
            }
        };
        taint::syntax_gaps(&root, file, &text, &mut report);
        for rule in &rules {
            if let Err(message) =
                taint::analyze(rule, &root, file, &text, &mut report, loops, state)
            {
                gap(
                    &mut report,
                    file,
                    &text,
                    root.span,
                    "W_MATCH_BUDGET",
                    &message,
                );
            }
        }
    }
    taint::deduplicate(&mut report);
    let exit = if !report.complete {
        3
    } else if report.findings.is_empty() {
        0
    } else {
        1
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        println!("THROWAWAY Rust/tree-sitter Python analysis — no cross-file traversal\n");
        for f in &report.findings {
            println!(
                "{}:{}:{} [{}] {} — {}",
                f.file, f.line, f.column, f.severity, f.rule, f.message
            );
            for (i, trace) in f.traces.iter().enumerate() {
                println!("  trace {}:", i + 1);
                for step in trace {
                    let (line, column) = taint::position(&snapshots[&f.file], step.span.start);
                    println!(
                        "    {} at {}:{} bytes [{}..{}) {}",
                        step.kind,
                        line,
                        column,
                        step.span.start,
                        step.span.end,
                        step.text.split_whitespace().collect::<Vec<_>>().join(" ")
                    );
                }
            }
        }
        for d in &report.diagnostics {
            println!(
                "INCOMPLETE {}:{}:{} {} — {}",
                d.file, d.line, d.column, d.code, d.message
            );
        }
        if state {
            println!(
                "LOCAL STATE (rule, statement, iteration, taint-origin spans):\n{}",
                serde_json::to_string_pretty(&report.states).map_err(|e| e.to_string())?
            );
        }
        println!(
            "\n{} findings, {} diagnostics; analysis {} (prototype scope only)",
            report.findings.len(),
            report.diagnostics.len(),
            if report.complete {
                "complete"
            } else {
                "INCOMPLETE"
            }
        );
    }
    Ok(exit)
}
fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("Prototype failure: {e}");
            ExitCode::from(2)
        }
    }
}
