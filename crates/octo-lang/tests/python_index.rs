//! Tests for `octo-lang`'s Python `ProgramIndex` & `PathExistenceProbe`.

use octo_core::{CallResolution, FileId, IncompleteCode, LanguageId, PathExistenceProbe};
use octo_lang::{
    PythonIndexConfig, build_program_model_from_summaries, extract_file_index_summary,
    lower_file_to_cfgs, parse_and_lower_file,
};
use std::collections::BTreeSet;
use std::sync::Arc;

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
fn records_probed_missing_paths_and_heuristic_src_root() {
    let f0_text: Arc<str> =
        Arc::from("from missing_pkg import helper\nfrom app.util import run\nrun()\nhelper()\n");
    let f1_text: Arc<str> = Arc::from("def run():\n    return 1\n");

    let l0 = parse_and_lower_file(FileId(0), LanguageId::Python, f0_text);
    let l1 = parse_and_lower_file(FileId(1), LanguageId::Python, f1_text);
    let c0 = lower_file_to_cfgs(&l0.ast, FileId(0));
    let c1 = lower_file_to_cfgs(&l1.ast, FileId(1));

    let inputs = vec![
        extract_file_index_summary(
            FileId(0),
            "src/app/main.py",
            &l0,
            &c0,
            octo_lang::vocab::python(),
        ),
        extract_file_index_summary(
            FileId(1),
            "src/app/util.py",
            &l1,
            &c1,
            octo_lang::vocab::python(),
        ),
    ];
    let mut probe = RecordingProbe::new(["pyproject.toml", "src"]);
    let model =
        build_program_model_from_summaries(&inputs, &PythonIndexConfig::default(), &mut probe);

    assert_eq!(model.resolved_roots, vec!["src", ""]);
    assert!(model.probed_missing_paths.contains("src/missing_pkg.py"));
    assert!(
        model
            .probed_missing_paths
            .contains("src/missing_pkg/__init__.py")
    );

    // Verify `run()` resolved to `app.util.run`.
    let run_fid = model
        .funcs
        .iter()
        .find(|f| f.name.as_deref() == Some("run"))
        .unwrap()
        .id;
    let resolved_to_run = model
        .call_graph
        .sites
        .values()
        .any(|m| matches!(&m.resolution, CallResolution::Resolved(ts) if ts == &[run_fid]));
    assert!(resolved_to_run);
}

#[test]
fn decorators_getattr_importlib_module_getattr_and_global_emit_precision_gaps() {
    let f0_text: Arc<str> = Arc::from(
        r#"
import importlib

@my_decorator
def view(x):
    def inner():
        global x
        x = 1
    inner()
    getattr(obj, "run")(x)
    importlib.import_module("dyn")
    return x
"#,
    );
    let f1_text: Arc<str> = Arc::from(
        r#"
def __getattr__(name):
    return None
"#,
    );
    let f2_text: Arc<str> = Arc::from(
        r#"
import dynmod
dynmod.magic()
"#,
    );

    let l0 = parse_and_lower_file(FileId(0), LanguageId::Python, f0_text);
    let l1 = parse_and_lower_file(FileId(1), LanguageId::Python, f1_text);
    let l2 = parse_and_lower_file(FileId(2), LanguageId::Python, f2_text);
    let c0 = lower_file_to_cfgs(&l0.ast, FileId(0));
    let c1 = lower_file_to_cfgs(&l1.ast, FileId(1));
    let c2 = lower_file_to_cfgs(&l2.ast, FileId(2));

    let inputs = vec![
        extract_file_index_summary(FileId(0), "views.py", &l0, &c0, octo_lang::vocab::python()),
        extract_file_index_summary(FileId(1), "dynmod.py", &l1, &c1, octo_lang::vocab::python()),
        extract_file_index_summary(FileId(2), "caller.py", &l2, &c2, octo_lang::vocab::python()),
    ];
    let mut probe = RecordingProbe::new([]);
    let model =
        build_program_model_from_summaries(&inputs, &PythonIndexConfig::default(), &mut probe);

    let codes: BTreeSet<IncompleteCode> = model.incomplete.iter().map(|i| i.code).collect();
    assert!(codes.contains(&IncompleteCode::DecoratorIndirection));
    assert!(codes.contains(&IncompleteCode::DynamicDispatchOrReflection));
    assert!(codes.contains(&IncompleteCode::UnsupportedLanguageConstruct));

    // Decorated function is still present and flagged `is_decorated`.
    assert!(
        model
            .funcs
            .iter()
            .any(|f| f.name.as_deref() == Some("view") && f.is_decorated)
    );
    // All unresolved sites carry PrecisionTierGap, zero AnalysisDegradation.
    assert!(
        model
            .incomplete
            .iter()
            .all(|i| i.code.class() == octo_core::IncompleteClass::PrecisionTierGap)
    );
}

#[test]
fn file_export_summary_is_zero_offset_for_adr_0005_early_cutoff() {
    let t1: Arc<str> = Arc::from("def greet(name):\n    return name\n");
    let t2: Arc<str> =
        Arc::from("\n\n\n# comment\n\ndef greet(name):\n    x = name\n    return x\n");
    let l1 = parse_and_lower_file(FileId(0), LanguageId::Python, t1);
    let l2 = parse_and_lower_file(FileId(0), LanguageId::Python, t2);
    let c1 = lower_file_to_cfgs(&l1.ast, FileId(0));
    let c2 = lower_file_to_cfgs(&l2.ast, FileId(0));
    let s1 = octo_lang::extract_file_index_summary(
        FileId(0),
        "a.py",
        &l1,
        &c1,
        octo_lang::vocab::python(),
    );
    let s2 = octo_lang::extract_file_index_summary(
        FileId(0),
        "a.py",
        &l2,
        &c2,
        octo_lang::vocab::python(),
    );
    assert_eq!(s1.export_summary(), s2.export_summary());
}

#[test]
fn imported_missing_symbol_and_global_statement_are_reported() {
    let f0: Arc<str> = Arc::from(
        r#"
from missing_mod import missing_fn
def caller(x):
    n = len(x)
    missing_fn(x)
    return n
"#,
    );
    let f1: Arc<str> = Arc::from(
        r#"
count = 0
class Mut:
    def bump(self):
        global count
        count = 1
def use_mut():
    m = Mut()
    m.bump()
"#,
    );
    let l0 = parse_and_lower_file(FileId(0), LanguageId::Python, f0);
    let l1 = parse_and_lower_file(FileId(1), LanguageId::Python, f1);
    let c0 = lower_file_to_cfgs(&l0.ast, FileId(0));
    let c1 = lower_file_to_cfgs(&l1.ast, FileId(1));
    let inputs = vec![
        extract_file_index_summary(
            FileId(0),
            "missing.py",
            &l0,
            &c0,
            octo_lang::vocab::python(),
        ),
        extract_file_index_summary(
            FileId(1),
            "mut_method.py",
            &l1,
            &c1,
            octo_lang::vocab::python(),
        ),
    ];
    let mut probe = RecordingProbe::new([]);
    let model =
        build_program_model_from_summaries(&inputs, &PythonIndexConfig::default(), &mut probe);

    // `missing_fn(x)` must emit UnsupportedLanguageConstruct, and so must `global count`.
    for file in [FileId(0), FileId(1)] {
        let mut sites = model.incomplete.iter().filter(|i| i.file == file);
        assert!(sites.any(|i| i.code == IncompleteCode::UnsupportedLanguageConstruct));
    }
    // `m.bump()` is entered although the method has a `global` statement.
    let bump_fid = model
        .funcs
        .iter()
        .find(|f| f.name.as_deref() == Some("bump"))
        .unwrap()
        .id;
    assert!(
        model.call_graph.sites.values().any(
            |m| matches!(&m.resolution, CallResolution::Resolved(ts) if ts.contains(&bump_fid))
        )
    );
}
