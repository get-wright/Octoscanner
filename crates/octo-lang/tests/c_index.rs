//! Behavior-level tests for `octo-lang`'s C `ProgramIndex`, `compile_commands.json` /
//! `compile_flags.txt` data ingestion, TU linkage rules, unknown `#ifdef` dual-branch
//! analysis, and zero-offset `CFileExportSummary` (ADR 0002, ADR 0004, ADR 0005).

use octo_core::{
    CallResolution, FileId, IncompleteClass, IncompleteCode, LanguageId, PathExistenceProbe,
};
use octo_lang::{
    CIndexAdapter, CIndexConfig, IndexedFileInput, LanguageFileSummary, ParseLimits, PreprocConfig,
    ProgramIndex, build_c_program_model, extract_c_file_index_summary, load_c_build_metadata,
    lower_file_to_cfgs, parse_compile_commands_json, parse_compile_flags_txt, parse_define_flag,
    preprocess_and_lower_c_file, split_shell_command,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "octo_lang_c_index_{label}_{}_{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct RecordingProbe {
    existing: BTreeSet<String>,
    missing: BTreeSet<String>,
}

impl RecordingProbe {
    fn new(existing: impl IntoIterator<Item = &'static str>) -> Self {
        Self {
            existing: existing.into_iter().map(str::to_string).collect(),
            missing: BTreeSet::new(),
        }
    }
}

impl PathExistenceProbe for RecordingProbe {
    fn exists(&mut self, path: &str) -> bool {
        if self.existing.contains(path) {
            true
        } else {
            self.missing.insert(path.to_string());
            false
        }
    }
}

#[test]
fn parses_compile_commands_arguments_and_shell_command_and_compile_flags() {
    let tokens = split_shell_command(
        r#"/usr/bin/cc -I"inc dir" -I'other' -DMSG="hello \"world\"" -DLEVEL=2 -ULEGACY -c src/main.c"#,
    );
    assert_eq!(
        tokens,
        vec![
            "/usr/bin/cc",
            "-Iinc dir",
            "-Iother",
            "-DMSG=hello \"world\"",
            "-DLEVEL=2",
            "-ULEGACY",
            "-c",
            "src/main.c",
        ]
    );

    let db_json = r#"[
      {
        "directory": "/repo/build",
        "file": "../src/a.c",
        "arguments": ["cc", "-I../include", "-isystem", "/sys/inc", "-iquote", "../local", "-DFOO", "-DBAR=42", "-UFOO", "-c", "../src/a.c"]
      },
      {
        "directory": "/repo/build",
        "file": "../src/b.c",
        "command": "cc -I '../inc b' -D USE_SAFE=1 -UOLD -DOLD=7 -c ../src/b.c"
      }
    ]"#;
    let entries = parse_compile_commands_json(db_json).expect("valid compile_commands.json");
    assert_eq!(entries.len(), 2);

    // Entry 0: `-DFOO` followed by `-UFOO` leaves `FOO` explicitly undefined; `BAR=42` defined.
    assert_eq!(entries[0].file, PathBuf::from("/repo/build/../src/a.c"));
    assert_eq!(
        entries[0].flags.include_dirs,
        vec![
            PathBuf::from("/repo/build/../include"),
            PathBuf::from("/sys/inc"),
            PathBuf::from("/repo/build/../local"),
        ]
    );
    assert_eq!(
        entries[0].flags.defines,
        vec![("BAR".to_string(), Some("42".to_string()))]
    );
    assert_eq!(entries[0].flags.undefines, vec!["FOO".to_string()]);

    // Entry 1: `-UOLD` followed by `-DOLD=7` leaves `OLD` defined; quoted include preserved.
    assert_eq!(
        entries[1].flags.include_dirs,
        vec![PathBuf::from("/repo/build/../inc b")]
    );
    assert_eq!(
        entries[1].flags.defines,
        vec![
            ("OLD".to_string(), Some("7".to_string())),
            ("USE_SAFE".to_string(), Some("1".to_string())),
        ]
    );
    assert!(entries[1].flags.undefines.is_empty());

    // `compile_flags.txt`: ignores blanks and `#` comments, handles both 1-line and 2-line flags.
    let flags_txt = "# project flags\n\n-I\ninclude\n-Iextra_inc\n-DMODE=3\n-UDEBUG\n";
    let parsed = parse_compile_flags_txt(flags_txt, Path::new("/proj"));
    assert_eq!(
        parsed.include_dirs,
        vec![
            PathBuf::from("/proj/include"),
            PathBuf::from("/proj/extra_inc")
        ]
    );
    assert_eq!(
        parsed.defines,
        vec![("MODE".to_string(), Some("3".to_string()))]
    );
    assert_eq!(parsed.undefines, vec!["DEBUG".to_string()]);

    assert!(parse_define_flag("VALID_1=ok").is_ok());
    assert!(parse_define_flag("=bad").is_err());
    assert!(parse_define_flag("1BAD").is_err());
}

#[test]
fn load_c_build_metadata_auto_discovers_and_records_probed_missing_paths() {
    let dir = make_temp_dir("meta_discover");
    let mut probe = RecordingProbe::new([]);
    let fallback = load_c_build_metadata(&dir, None, &[], &[], &mut probe);
    assert!(!fallback.has_metadata_or_overrides);
    assert!(fallback.metadata_errors.is_empty());
    assert!(
        fallback
            .probed_missing_paths
            .contains("compile_commands.json")
    );
    assert!(
        fallback
            .probed_missing_paths
            .contains("build/compile_commands.json")
    );
    assert!(fallback.probed_missing_paths.contains("compile_flags.txt"));

    // Explicit missing `--compile-commands` degrades gracefully with a `metadata_errors` entry.
    let mut probe2 = RecordingProbe::new([]);
    let missing_explicit = dir.join("nope.json");
    let degraded = load_c_build_metadata(&dir, Some(&missing_explicit), &[], &[], &mut probe2);
    assert_eq!(degraded.metadata_errors.len(), 1);
    assert_eq!(degraded.metadata_errors[0].0, missing_explicit);

    // Malformed auto-discovered `compile_commands.json` records a `metadata_errors` entry (never silent!).
    let corrupt_dir = make_temp_dir("meta_corrupt");
    fs::write(corrupt_dir.join("compile_commands.json"), "{ not json").unwrap();
    let mut probe_corrupt = RecordingProbe::new(["compile_commands.json"]);
    let corrupt = load_c_build_metadata(&corrupt_dir, None, &[], &[], &mut probe_corrupt);
    assert_eq!(corrupt.metadata_errors.len(), 1);
    assert_eq!(
        corrupt.metadata_errors[0].0,
        corrupt_dir.join("compile_commands.json")
    );
    let _ = fs::remove_dir_all(&corrupt_dir);

    // Auto-discovery picks `build/compile_commands.json` and records missing root `compile_commands.json`.
    fs::create_dir_all(dir.join("build")).unwrap();
    fs::create_dir_all(dir.join("cli_inc")).unwrap();
    let main_c = dir.join("main.c");
    let helper_h = dir.join("helper.h");
    fs::write(&main_c, "int main(void) { return 0; }\n").unwrap();
    fs::write(&helper_h, "int helper(void);\n").unwrap();
    let db = format!(
        r#"[{{"directory": "{}", "file": "main.c", "arguments": ["cc", "-Iinc", "-DFROM_DB", "-UOVERRIDE_ME", "-c", "main.c"]}}]"#,
        dir.display()
    );
    fs::write(dir.join("build/compile_commands.json"), db).unwrap();
    let mut probe3 = RecordingProbe::new(["build/compile_commands.json"]);
    let loaded = load_c_build_metadata(
        &dir,
        None,
        &[PathBuf::from("cli_inc")],
        &[("OVERRIDE_ME".to_string(), Some("1".to_string()))],
        &mut probe3,
    );
    assert!(loaded.has_metadata_or_overrides);
    assert!(loaded.metadata_errors.is_empty());
    assert!(
        loaded
            .probed_missing_paths
            .contains("compile_commands.json")
    );
    let cfg = loaded.preproc_config_for(&main_c);
    assert!(cfg.defines.iter().any(|(k, _)| k == "FROM_DB"));
    assert!(
        cfg.defines
            .iter()
            .any(|(k, v)| k == "OVERRIDE_ME" && v.as_deref() == Some("1")),
        "CLI -D must override DB -U: {:?}",
        cfg.defines
    );
    assert!(
        !cfg.undefines.contains(&"OVERRIDE_ME".to_string()),
        "CLI -D must clear DB -U"
    );
    assert_eq!(cfg.include_dirs[0], dir.join("cli_inc"));

    // Standalone `.h` with no direct DB entry inherits shared `-I` and consistent `-D` from DB.
    let hdr_cfg = loaded.preproc_config_for(&helper_h);
    assert!(
        hdr_cfg.include_dirs.contains(&dir.join("inc")),
        "standalone .h should inherit -Iinc: {:?}",
        hdr_cfg.include_dirs
    );
    assert!(
        hdr_cfg.defines.iter().any(|(k, _)| k == "FROM_DB"),
        "standalone .h should inherit -DFROM_DB: {:?}",
        hdr_cfg.defines
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn static_linkage_isolation_external_linking_and_duplicate_external_ambiguity() {
    let a_src = r#"
static int helper(const char *s) { return system(s); }
int shared_ext(const char *s) { return system(s); }
void call_a(const char *x) {
    helper(x);
}
"#;
    let b_src = r#"
static int helper(const char *s) { return puts(s); }
int shared_ext(const char *s) { return puts(s); }
int only_in_b(const char *s) { return system(s); }
void call_b(const char *x) {
    helper(x);
    shared_ext(x);
}
"#;
    let main_src = r#"
int only_in_b(const char *s);
int shared_ext(const char *s);
void entry(const char *x) {
    only_in_b(x);
    shared_ext(x);
}
"#;

    let pp = PreprocConfig::default();
    let lim = ParseLimits::default();
    let la = preprocess_and_lower_c_file(FileId(0), None, Arc::from(a_src), &pp, &lim);
    let lb = preprocess_and_lower_c_file(FileId(1), None, Arc::from(b_src), &pp, &lim);
    let lm = preprocess_and_lower_c_file(FileId(2), None, Arc::from(main_src), &pp, &lim);

    let ca = lower_file_to_cfgs(&la.ast, FileId(0));
    let cb = lower_file_to_cfgs(&lb.ast, FileId(1));
    let cm = lower_file_to_cfgs(&lm.ast, FileId(2));

    let inputs = vec![
        IndexedFileInput {
            file_id: FileId(0),
            rel_path: "a.c",
            language: LanguageId::C,
            ast: &la.ast,
            cfgs: &ca,
        },
        IndexedFileInput {
            file_id: FileId(1),
            rel_path: "b.c",
            language: LanguageId::C,
            ast: &lb.ast,
            cfgs: &cb,
        },
        IndexedFileInput {
            file_id: FileId(2),
            rel_path: "main.c",
            language: LanguageId::C,
            ast: &lm.ast,
            cfgs: &cm,
        },
    ];

    let mut probe = RecordingProbe::new([]);
    let model = build_c_program_model(&inputs, &CIndexConfig::default(), &mut probe);

    // Missing build metadata recorded + probed_missing_paths populated.
    assert!(
        model
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::MissingBuildMetadata
                && k.code.class() == IncompleteClass::PrecisionTierGap)
    );
    assert!(model.probed_missing_paths.contains("compile_commands.json"));

    let find_func = |file: FileId, name: &str| {
        model
            .funcs
            .iter()
            .find(|f| f.file == file && f.name.as_deref() == Some(name))
            .unwrap()
            .id
    };
    let a_helper = find_func(FileId(0), "helper");
    let b_helper = find_func(FileId(1), "helper");
    let a_shared = find_func(FileId(0), "shared_ext");
    let b_shared = find_func(FileId(1), "shared_ext");
    let b_only = find_func(FileId(1), "only_in_b");
    let call_a = find_func(FileId(0), "call_a");
    let call_b = find_func(FileId(1), "call_b");
    let entry = find_func(FileId(2), "entry");

    // 1. `static` linkage strictly isolated per TU.
    assert_eq!(model.call_graph.callees_of(call_a), &[a_helper]);
    assert!(!model.call_graph.callees_of(call_a).contains(&b_helper));
    assert!(model.call_graph.callees_of(call_b).contains(&b_helper));
    assert!(!model.call_graph.callees_of(call_b).contains(&a_helper));

    // 2. External `only_in_b` resolves cleanly from `main.c` -> `b.c`.
    let entry_sites: Vec<_> = model
        .call_graph
        .sites
        .values()
        .filter(|s| s.caller == entry)
        .collect();
    assert!(
        entry_sites
            .iter()
            .any(|s| s.resolution == CallResolution::Resolved(vec![b_only])),
        "expected external only_in_b resolved cleanly: {entry_sites:?}"
    );

    // 3. Duplicate external `shared_ext` is flagged as PolymorphicMayTaint + AmbiguousExternalDefinition!
    let mut expected_dup = vec![a_shared, b_shared];
    expected_dup.sort_unstable();
    assert!(
        entry_sites
            .iter()
            .any(|s| s.resolution == CallResolution::PolymorphicMayTaint(expected_dup.clone())),
        "expected duplicate external shared_ext as PolymorphicMayTaint: {entry_sites:?}"
    );
    assert!(
        model
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::AmbiguousExternalDefinition
                && k.code.class() == IncompleteClass::PrecisionTierGap),
        "expected AmbiguousExternalDefinition diagnostic: {:?}",
        model.incomplete
    );
}

#[test]
fn function_pointers_resolve_cross_file_and_opaque_callbacks_emit_gap() {
    let helper_src = "void exec_target(const char *s) { system(s); }\n";
    let main_src = r#"
struct Ops {
    void (*exec)(const char *);
};
void exec_target(const char *s);

void known_fp(const char *x) {
    struct Ops o;
    o.exec = exec_target;
    o.exec(x);
}

void opaque_cb(void (*cb)(const char *), const char *x) {
    cb(x);
}

void opaque_field(struct Ops *o, const char *x) {
    o->exec(x);
}
"#;

    let pp = PreprocConfig::default();
    let lim = ParseLimits::default();
    let lh = preprocess_and_lower_c_file(FileId(0), None, Arc::from(helper_src), &pp, &lim);
    let lm = preprocess_and_lower_c_file(FileId(1), None, Arc::from(main_src), &pp, &lim);
    let ch = lower_file_to_cfgs(&lh.ast, FileId(0));
    let cm = lower_file_to_cfgs(&lm.ast, FileId(1));

    let sh = extract_c_file_index_summary(FileId(0), "helper.c", &lh.ast, &ch, &lh.include_facts);
    let sm = extract_c_file_index_summary(FileId(1), "main.c", &lm.ast, &cm, &lm.include_facts);

    let cfg = CIndexConfig {
        has_build_metadata_or_overrides: true,
        probe_build_metadata: false,
        ..CIndexConfig::default()
    };
    let index = ProgramIndex::new(vec![Box::new(CIndexAdapter::new(cfg))]);
    let mut probe = RecordingProbe::new([]);
    let model = index.build_model(
        LanguageId::C,
        &[LanguageFileSummary::C(sh), LanguageFileSummary::C(sm)],
        &mut probe,
    );

    let exec_fid = model
        .funcs
        .iter()
        .find(|f| f.name.as_deref() == Some("exec_target"))
        .unwrap()
        .id;
    let known_fid = model
        .funcs
        .iter()
        .find(|f| f.name.as_deref() == Some("known_fp"))
        .unwrap()
        .id;
    let opaque_cb_fid = model
        .funcs
        .iter()
        .find(|f| f.name.as_deref() == Some("opaque_cb"))
        .unwrap()
        .id;
    let opaque_field_fid = model
        .funcs
        .iter()
        .find(|f| f.name.as_deref() == Some("opaque_field"))
        .unwrap()
        .id;

    assert_eq!(model.call_graph.callees_of(known_fid), &[exec_fid]);

    for caller in [opaque_cb_fid, opaque_field_fid] {
        let sites: Vec<_> = model
            .call_graph
            .sites
            .values()
            .filter(|s| s.caller == caller)
            .collect();
        assert!(
            sites.iter().any(|s| {
                s.resolution
                    == CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection)
            }),
            "expected opaque indirect call to be Unresolved(DynamicDispatchOrReflection): {sites:?}"
        );
    }
    let gap_count = model
        .incomplete
        .iter()
        .filter(|k| k.code == IncompleteCode::DynamicDispatchOrReflection)
        .count();
    assert_eq!(gap_count, 2, "expected 2 opaque callback diagnostics");
}

#[test]
fn c_file_export_summary_is_zero_offset_for_adr_0005_early_cutoff() {
    let v1 = "int run(const char *s) { return system(s); }\nstatic void helper(void) { }\n";
    let v2 = "\n\n// comment shifting offsets\nint run(const char *s) {\n    int y = 1;\n    return y;\n}\nstatic void helper(void) {\n    int z = 2;\n}\n";
    let v3 = "static int run(const char *s) { return system(s); }\nstatic void helper(void) { }\n";

    let pp = PreprocConfig::default();
    let lim = ParseLimits::default();
    let mk_export = |src: &str| {
        let l = preprocess_and_lower_c_file(FileId(0), None, Arc::from(src), &pp, &lim);
        let c = lower_file_to_cfgs(&l.ast, FileId(0));
        extract_c_file_index_summary(FileId(0), "a.c", &l.ast, &c, &l.include_facts)
            .export_summary()
    };

    assert_eq!(
        mk_export(v1),
        mk_export(v2),
        "in-body and whitespace edits must not alter zero-offset CFileExportSummary"
    );
    assert_ne!(
        mk_export(v1),
        mk_export(v3),
        "changing external -> static linkage must invalidate CFileExportSummary"
    );
}

#[test]
fn include_guard_and_concrete_if_do_not_emit_branch_ambiguity() {
    let src = r#"
#ifndef MY_HDR_H
#define MY_HDR_H
#if 0
int dead_fn(void) { return 0; }
#endif
#if 1
int live_fn(void) { return 1; }
#endif
#endif
"#;
    let res = preprocess_and_lower_c_file(
        FileId(0),
        None,
        Arc::from(src),
        &PreprocConfig::default(),
        &ParseLimits::default(),
    );
    assert!(res.ast.text.contains("live_fn"));
    assert!(!res.ast.text.contains("dead_fn"));
    assert!(
        !res.incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::AmbiguousPreprocessorBranch),
        "include guard and #if 0/#if 1 must not emit AmbiguousPreprocessorBranch: {:?}",
        res.incomplete
    );
}

#[test]
fn unbound_global_fn_ptr_copied_to_struct_field_emits_dynamic_dispatch_gap() {
    let src = r#"
struct Ops {
    void (*exec)(char *);
};
void (*g_cb)(char *);

void dispatch(char *u) {
    struct Ops o;
    o.exec = g_cb;
    o.exec(u);
}
"#;
    let pp = PreprocConfig::default();
    let lim = ParseLimits::default();
    let l = preprocess_and_lower_c_file(FileId(0), None, Arc::from(src), &pp, &lim);
    let c = lower_file_to_cfgs(&l.ast, FileId(0));
    let s = extract_c_file_index_summary(FileId(0), "main.c", &l.ast, &c, &l.include_facts);

    let cfg = CIndexConfig {
        has_build_metadata_or_overrides: true,
        probe_build_metadata: false,
        ..CIndexConfig::default()
    };
    let index = ProgramIndex::new(vec![Box::new(CIndexAdapter::new(cfg))]);
    let mut probe = RecordingProbe::new([]);
    let model = index.build_model(LanguageId::C, &[LanguageFileSummary::C(s)], &mut probe);

    let dispatch_fid = model
        .funcs
        .iter()
        .find(|f| f.name.as_deref() == Some("dispatch"))
        .unwrap()
        .id;
    let sites: Vec<_> = model
        .call_graph
        .sites
        .values()
        .filter(|site| site.caller == dispatch_fid)
        .collect();
    assert!(
        sites.iter().any(|site| {
            site.resolution
                == CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection)
        }),
        "unbound global fn-ptr copied into struct field must resolve as Unresolved(DynamicDispatchOrReflection): {sites:?}"
    );
    assert!(
        model
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::DynamicDispatchOrReflection),
        "expected DynamicDispatchOrReflection diagnostic: {:?}",
        model.incomplete
    );
}

#[test]
fn unknown_ifdef_macros_do_not_leak_and_conflicting_macros_expand_both_branches() {
    let src = r#"
#ifdef UNKNOWN_FLAG
#define RUN(x) system(x)
#define ONLY_IN_UNKNOWN 1
#else
#define RUN(x) puts(x)
#endif

void f(char *user) {
    RUN(user);
#ifdef ONLY_IN_UNKNOWN
    safe_branch(user);
#else
    other_branch(user);
#endif
}
"#;
    let res = preprocess_and_lower_c_file(
        FileId(0),
        None,
        Arc::from(src),
        &PreprocConfig::default(),
        &ParseLimits::default(),
    );
    assert!(
        res.ast.text.contains("system(user)"),
        "expected first branch macro expansion to be preserved: {}",
        res.ast.text
    );
    assert!(
        res.ast.text.contains("puts(user)"),
        "expected second branch macro expansion to be preserved: {}",
        res.ast.text
    );
    assert!(
        res.ast.text.contains("safe_branch(user)") && res.ast.text.contains("other_branch(user)"),
        "ONLY_IN_UNKNOWN must remain unknown (not leak as unconditionally defined): {}",
        res.ast.text
    );
    assert!(
        res.incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::AmbiguousPreprocessorBranch),
        "expected AmbiguousPreprocessorBranch diagnostic: {:?}",
        res.incomplete
    );
}
