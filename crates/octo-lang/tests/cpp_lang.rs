use octo_core::{
    AstNodeKind, CallResolution, FileId, IlInstrKind, IncompleteCode, LanguageId,
    PathExistenceProbe, PatternHoleKind, PatternLanguageHost,
};
use octo_lang::{
    CppIndexConfig, CppProjectTypes, IndexedFileSummary, LanguageRegistry, ParseLimits,
    PreprocConfig, ProgramIndex, extract_cpp_known_types, lower_cpp_file_and_extract_summary,
    lower_file_to_cfgs, parse_and_lower_file, preprocess_and_lower_c_file,
    preprocess_and_lower_cpp_file,
};
use std::collections::BTreeSet;
use std::sync::Arc;

struct EmptyProbe;
impl PathExistenceProbe for EmptyProbe {
    fn exists(&mut self, _path: &str) -> bool {
        false
    }
}

#[test]
fn cpp_pattern_supports_qualified_templates_raw_strings_and_catch_all() {
    let host = LanguageRegistry::new();

    let p1 = host
        .parse_pattern(LanguageId::Cpp, "std::system($CMD)")
        .unwrap();
    assert_eq!(p1.bound_metavars, vec!["$CMD".to_string()]);

    let p2 = host
        .parse_pattern(LanguageId::Cpp, "pass_through<std::string>($ARG)")
        .unwrap();
    assert_eq!(p2.bound_metavars, vec!["$ARG".to_string()]);

    let p3 = host
        .parse_pattern(LanguageId::Cpp, r#"exec(R"(hello "world")", ...)"#)
        .unwrap();
    assert!(
        p3.holes
            .iter()
            .any(|h| h.kind == PatternHoleKind::ArgumentEllipsis)
    );

    let p4 = host
        .parse_pattern(LanguageId::Cpp, "try { ... } catch (...) { $HANDLER; }")
        .unwrap();
    assert_eq!(p4.bound_metavars, vec!["$HANDLER".to_string()]);

    let p5 = host
        .parse_pattern(LanguageId::Cpp, "void $CLS::run(const char *$S) { ... }")
        .unwrap();
    assert_eq!(
        p5.bound_metavars,
        vec!["$CLS".to_string(), "$S".to_string()]
    );

    let p6 = host
        .parse_pattern(
            LanguageId::Cpp,
            "void foo($X, const std::string& $Y) { ... }",
        )
        .unwrap();
    assert_eq!(p6.bound_metavars, vec!["$X".to_string(), "$Y".to_string()]);
}

#[test]
fn cpp_pattern_fails_closed_on_invalid_syntax() {
    let host = LanguageRegistry::new();
    for bad in [
        "",
        "   // comment only",
        "system($CMD",
        "void f( {",
        "foo($lowercase)",
        "foo($_ANON)",
        "std::",
        "foo(;;)",
    ] {
        let err = host.parse_pattern(LanguageId::Cpp, bad);
        assert!(err.is_err(), "expected pattern `{bad}` to fail closed");
    }
}

#[test]
fn cpp_20_modules_emit_precision_tier_gap_not_syntax_error() {
    let src = r#"
export module demo;
import <iostream>;

export int add(int a, int b) {
    return a + b;
}
"#;
    let lowered = parse_and_lower_file(FileId(1), LanguageId::Cpp, Arc::from(src));
    assert!(
        lowered
            .incomplete
            .iter()
            .any(|i| i.code == IncompleteCode::UnsupportedLanguageConstruct),
        "expected UnsupportedLanguageConstruct gap, got {:?}",
        lowered.incomplete
    );
    assert!(
        !lowered
            .incomplete
            .iter()
            .any(|i| i.code == IncompleteCode::SyntaxParseError),
        "C++20 module syntax must not be misclassified as SyntaxParseError: {:?}",
        lowered.incomplete
    );
}

#[test]
fn cpp_lowers_ambiguous_ctor_and_raii_lifo_destructors() {
    let src = r#"
class Guard {
    const char *cmd;
public:
    Guard(const char *s) : cmd(s) {}
    ~Guard() { system(cmd); }
};

void run(const char *src) {
    Guard first(src);
    Guard second("safe");
    return;
}
"#;
    let lowered = parse_and_lower_file(FileId(1), LanguageId::Cpp, Arc::from(src));
    assert!(
        lowered
            .ast
            .nodes
            .iter()
            .any(|n| n.kind == AstNodeKind::AmbiguousDeclOrCtor),
        "expected AmbiguousDeclOrCtor node for `Guard first(src);`"
    );

    let file_cfgs = lower_file_to_cfgs(&lowered.ast, FileId(1));
    let run_cfg = file_cfgs
        .cfgs
        .iter()
        .find(|c| c.name.as_deref() == Some("run"))
        .expect("run CFG");

    // Verify destructors are emitted in reverse LIFO order (`second` before `first`)!
    let mut calls = Vec::new();
    for bb in &run_cfg.blocks {
        for instr in &bb.instrs {
            if let IlInstrKind::Call(call) = &instr.kind
                && let octo_core::CallTarget::Direct { name, .. } = &call.callee
            {
                let receiver = &call.receiver;
                let recv_sym = receiver.as_ref().and_then(|rv| match &rv.kind {
                    octo_core::RvalKind::Var(lv) => match lv.base {
                        octo_core::VarBase::Local(sid) => {
                            Some(file_cfgs.symbols.symbol(sid).name.as_str())
                        }
                        _ => None,
                    },
                    _ => None,
                });
                calls.push((name.clone(), recv_sym.map(str::to_string)));
            }
        }
    }
    let dtors: Vec<_> = calls
        .iter()
        .filter(|(n, _)| n.contains("~Guard"))
        .map(|(_, r)| r.as_deref().unwrap_or(""))
        .collect();
    assert_eq!(
        dtors,
        vec!["second", "first"],
        "expected LIFO dtor order, got {calls:?}"
    );
}

#[test]
fn cpp_index_resolves_overloads_cha_and_templates_cleanly() {
    let src = r#"
class Base {
public:
    virtual void exec(const char *s) = 0;
};

class VulnDerived : public Base {
public:
    void exec(const char *s) override {
        system(s);
    }
};

class SafeDerived : public Base {
public:
    void exec(const char *s) override {
        (void)s;
    }
};

class Unrelated {
public:
    void exec(const char *s) {
        system(s);
    }
};

void dispatch_sink(const char *s) { system(s); }
void dispatch_sink(int n) { (void)n; }

template <typename T>
T id(T x) { return x; }

void caller(Base *b, const char *tainted) {
    dispatch_sink(tainted);
    dispatch_sink(42);
    const char *p = id<const char *>(tainted);
    b->exec(p);
}
"#;
    let lowered = preprocess_and_lower_cpp_file(
        FileId(1),
        None,
        Arc::from(src),
        &PreprocConfig::default(),
        &ParseLimits::default(),
    );
    let types = extract_cpp_known_types(&lowered.ast);
    let (_cfgs, summary) = lower_cpp_file_and_extract_summary(
        FileId(1),
        "test.cpp",
        &lowered.ast,
        &types,
        &lowered.include_facts,
    );

    let index = ProgramIndex::cpp_only(CppIndexConfig {
        has_build_metadata_or_overrides: true,
        ..CppIndexConfig::default()
    });
    let mut probe = EmptyProbe;
    let model = index.build_program_model(
        LanguageId::Cpp,
        &[IndexedFileSummary::Cpp(summary)],
        &mut probe,
    );

    // Check CHA on `b->exec(p)`: must include VulnDerived::exec & SafeDerived::exec, NEVER Unrelated::exec.
    let caller_fid = model
        .funcs
        .iter()
        .find(|f| f.name.as_deref() == Some("caller"))
        .unwrap()
        .id;
    let exec_site = model
        .call_graph
        .sites
        .values()
        .find(|site| {
            site.caller == caller_fid
                && site.resolution.targets().iter().any(|&tid| {
                    model.func(tid).qualified_name.as_deref() == Some("VulnDerived::exec")
                })
        })
        .expect("virtual exec call site");
    assert!(matches!(
        exec_site.resolution,
        CallResolution::PolymorphicMayTaint(_)
    ));
    let exec_names: BTreeSet<_> = exec_site
        .resolution
        .targets()
        .iter()
        .filter_map(|&tid| model.func(tid).qualified_name.as_deref())
        .collect();
    assert!(exec_names.contains("VulnDerived::exec"));
    assert!(exec_names.contains("SafeDerived::exec"));
    assert!(!exec_names.contains("Unrelated::exec"));

    // Check overload selection: `dispatch_sink(tainted)` resolves ONLY to `(const char*)`,
    // and `dispatch_sink(42)` resolves ONLY to `(int)`.
    let sink_sites: Vec<_> = model
        .call_graph
        .sites
        .values()
        .filter(|site| {
            site.caller == caller_fid
                && site
                    .resolution
                    .targets()
                    .iter()
                    .any(|&tid| model.func(tid).name.as_deref() == Some("dispatch_sink"))
        })
        .collect();
    assert_eq!(sink_sites.len(), 2, "expected 2 overload call sites");
    let mut distinct_targets = BTreeSet::new();
    for s in sink_sites {
        assert_eq!(
            s.resolution.targets().len(),
            1,
            "overload must resolve uniquely: {:?}",
            s.resolution
        );
        distinct_targets.insert(s.resolution.targets()[0]);
    }
    assert_eq!(
        distinct_targets.len(),
        2,
        "string and int overloads must resolve to distinct targets"
    );

    // Check template call `id<const char *>(tainted)` resolves to generic `id`.
    assert!(model.call_graph.sites.values().any(|site| {
        site.caller == caller_fid
            && site
                .resolution
                .targets()
                .iter()
                .any(|&tid| model.func(tid).name.as_deref() == Some("id"))
    }));
}

/// The arguments of the calls to `copy` that name a whole value, in the order of the source.
fn whole_arguments(language: LanguageId, body: &str) -> Vec<String> {
    let src = format!("struct S {{ char f[4]; }};\nvoid f(char *p, int n) {{ {body} }}\n");
    let src: Arc<str> = Arc::from(src.as_str());
    let (pp, limits) = (PreprocConfig::default(), ParseLimits::default());
    let ast = if language == LanguageId::C {
        preprocess_and_lower_c_file(FileId(0), None, src, &pp, &limits).ast
    } else {
        preprocess_and_lower_cpp_file(FileId(0), None, src, &pp, &limits).ast
    };
    let file = lower_file_to_cfgs(&ast, FileId(0));
    let mut nodes: Vec<_> = file.cfgs.iter().flat_map(|cfg| &cfg.whole_args).collect();
    nodes.sort_by_key(|&&id| ast.node(id).span.start);
    nodes
        .iter()
        .map(|&&id| ast.node_text(id).to_string())
        .collect()
}

#[test]
fn an_argument_names_a_whole_value_only_where_its_variable_cannot_have_moved() {
    for language in [LanguageId::C, LanguageId::Cpp] {
        for (body, whole) in [
            ("puts(p);", vec!["p"]),
            ("puts(*p); puts(&p); puts(p + n); puts((char *)p);", vec![]),
            ("puts(((struct S *)p)->f); puts(p[0]);", vec![]),
            ("puts(p); p += n; puts(p);", vec!["p"]),
            ("while (n--) { puts(p); p++; }", vec![]),
            ("char b[4]; other(b); puts(b);", vec!["b", "b"]),
            ("other(p); puts(p);", vec!["p"]),
            ("again: puts(p); p++; goto again;", vec![]),
        ] {
            assert_eq!(
                whole_arguments(language, body),
                whole,
                "{language:?}: {body}"
            );
        }
    }
}

#[test]
fn cpp_header_types_merge_across_files() {
    let hdr = "class Widget { const char *cmd; public: Widget(const char *s); void run(); };";
    let lowered = parse_and_lower_file(FileId(1), LanguageId::Cpp, Arc::from(hdr));
    let mut project = CppProjectTypes::default();
    project.merge(&extract_cpp_known_types(&lowered.ast));
    assert!(project.is_known_class("Widget"));
    assert!(project.fields_of("Widget").unwrap().contains("cmd"));
}

#[test]
fn a_qualified_name_after_an_unknown_macro_is_still_a_name() {
    let lowered = parse_and_lower_file(
        FileId(1),
        LanguageId::Cpp,
        Arc::from("EXPORT std::string first();\n"),
    );
    // Only the parse error is reported.
    let codes: BTreeSet<_> = lowered.incomplete.iter().map(|note| note.code).collect();
    assert_eq!(codes, BTreeSet::from([IncompleteCode::SyntaxParseError]));
}
