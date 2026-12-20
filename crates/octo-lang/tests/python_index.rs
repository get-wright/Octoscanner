//! Tests for `octo-lang`'s Python `ProgramIndex` & `PathExistenceProbe`.

use octo_core::{CallResolution, FileId, IncompleteCode, LanguageId, PathExistenceProbe};
use octo_lang::{
    IndexedFileInput, PythonIndexConfig, build_program_model, lower_file_to_cfgs,
    parse_and_lower_file,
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
        IndexedFileInput {
            file_id: FileId(0),
            rel_path: "src/app/main.py",
            language: LanguageId::Python,
            ast: &l0.ast,
            cfgs: &c0,
        },
        IndexedFileInput {
            file_id: FileId(1),
            rel_path: "src/app/util.py",
            language: LanguageId::Python,
            ast: &l1.ast,
            cfgs: &c1,
        },
    ];
    let mut probe = RecordingProbe::new(["pyproject.toml", "src"]);
    let model = build_program_model(&inputs, &PythonIndexConfig::default(), &mut probe);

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
fn decorators_getattr_importlib_module_getattr_and_nonlocal_emit_precision_gaps() {
    let f0_text: Arc<str> = Arc::from(
        r#"
import importlib

@my_decorator
def view(x):
    def inner():
        nonlocal x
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
        IndexedFileInput {
            file_id: FileId(0),
            rel_path: "views.py",
            language: LanguageId::Python,
            ast: &l0.ast,
            cfgs: &c0,
        },
        IndexedFileInput {
            file_id: FileId(1),
            rel_path: "dynmod.py",
            language: LanguageId::Python,
            ast: &l1.ast,
            cfgs: &c1,
        },
        IndexedFileInput {
            file_id: FileId(2),
            rel_path: "caller.py",
            language: LanguageId::Python,
            ast: &l2.ast,
            cfgs: &c2,
        },
    ];
    let mut probe = RecordingProbe::new([]);
    let model = build_program_model(&inputs, &PythonIndexConfig::default(), &mut probe);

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
