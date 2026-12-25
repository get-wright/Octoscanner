//! Standalone C++ `ProgramIndex` / `LanguageIndexAdapter` implementing:
//! - Declared-type & arity overload resolution in lexical, namespace, and `using` scope
//!   (stripping cv-qualifiers/`&`/`const`; NO implicit conversions or ADL per ADR 0002;
//!   unioning remaining ties as `PolymorphicMayTaint` + **Precision-tier gap**)
//! - Bounded project Class Hierarchy Analysis (CHA) for virtual method calls
//!   (honoring `max_polymorphic_targets`)
//! - Generic template summaries (ignoring template type args during call matching)
//! - Constructor & destructor resolution with a bound `self`
//! - Internal linkage isolation (`static` and anonymous `namespace { ... }`). The text of a header
//!   is part of the including file: when an `#include` was not found, a call that nothing else
//!   resolves reaches the internal functions of the scanned files the include may mean.
//!
//! Which function a call leads to is chosen in `cpp_resolve`; this file extracts the summaries and
//! builds the program model from them.

use crate::c_index::{names_given_to_others, unknown_callee_resolution};
use crate::cpp_cfg::{
    CppCallKind, CppFileCfgs, CppProjectTypes, as_namespace_def, extract_class_name,
    extract_declarator_ident, find_class_body, find_func_def_header, is_cpp_name_node, is_fn_proto,
    is_template_decl, lower_cpp_file_with_types, short_cpp_name, strip_template_args,
    without_value,
};
use crate::cpp_names::written_name;
use crate::cpp_resolve::{Classes, IndexedFunc, Resolver, is_known_library_call};
use crate::header_lookup::{HeaderLookup, IncludeFacts, LookupFile, UnresolvedInclude};
use crate::nesting::{InnerCall, inner_call_sites, inner_calls};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ByteSpan, CallGraph, CallSiteKey, CallSiteMeta,
    CallTarget, CallableId, ContainerKind, FileCfgs, FileId, FuncId, FuncMeta, IlInstrKind,
    IlNodeId, IncompleteCode, IncompleteSiteKey, NameUse, NormalizedAst, OriginSpan, ProgramModel,
    SelfArg,
};
use rustc_hash::FxHashSet;
use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};

/// Extracted class hierarchy metadata used by bounded project CHA.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CppClassSummary {
    pub qualified_name: String,
    pub short_name: String,
    pub bases: Vec<String>,
    pub virtual_methods: BTreeSet<String>,
    /// Names of the fields and methods the class itself declares, and where their body is, sorted.
    /// Each overload counts. `Base::f` stands for `using Base::f;`. `None` if this is only a declaration of
    /// the class.
    pub members: Option<Vec<(String, Body)>>,
}

/// Lightweight per-call hint extracted from a C++ `FunctionCfg`.
#[derive(Clone, Debug)]
pub struct CppCallHint {
    pub instr: IlNodeId,
    /// The names of the function called; several if a namespace passes it on from another. None if
    /// it is a value.
    pub callee_names: Vec<String>,
    pub is_ctor: bool,
    pub is_dtor: bool,
    pub is_method: bool,
    pub arg_types: Vec<Option<String>>,
    pub receiver_type: Option<String>,
    pub origin: OriginSpan,
}

/// Where the body of a member is.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Body {
    InClass,
    Elsewhere,
    /// It needs none: `= 0`, `= default` or `= delete`.
    Without,
}

/// Lightweight per-callable summary extracted from a C++ translation unit.
#[derive(Clone, Debug)]
pub struct CppFuncSummary {
    pub callable: CallableId,
    pub namespace: String,
    pub class_name: Option<String>,
    pub short_name: Option<String>,
    pub full_name: Option<String>,
    /// Explicit parameter count (EXCLUDING implicit `this` for methods/ctors/dtors).
    pub explicit_param_count: usize,
    /// Total parameter count (INCLUDING implicit `this` for methods/ctors/dtors).
    pub total_param_count: usize,
    pub param_names: Vec<String>,
    /// With a `&` at the end if the parameter is a reference to something that may change.
    pub param_types: Vec<String>,
    /// How many of the parameters have a default here. A declaration elsewhere may have more.
    pub default_count: usize,
    /// Whether the parameters end with `...` or a parameter pack.
    pub takes_more: bool,
    pub is_const: bool,
    pub is_method: bool,
    pub is_virtual: bool,
    pub is_override: bool,
    pub is_template: bool,
    pub is_internal: bool,
    /// The function is only there under a condition nobody told us.
    pub is_conditional: bool,
    pub using_namespaces: Vec<String>,
    pub using_decls: Vec<String>,
    pub origin: OriginSpan,
    pub calls: Vec<CppCallHint>,
    pub inner_calls: Vec<InnerCall>,
}

/// Lightweight per-file C++ export & call-hint summary.
#[derive(Clone, Debug)]
pub struct CppFileIndexSummary {
    pub file_id: FileId,
    pub rel_path: String,
    pub classes: Vec<CppClassSummary>,
    pub funcs: Vec<CppFuncSummary>,
    /// The `#include`s that were not found.
    pub unresolved_includes: Vec<UnresolvedInclude>,
    /// Sorted names that the file gives to something other than an internal function with a body
    /// in it.
    pub other_names: Vec<String>,
    /// Call instruction sites already matched locally by a rule source/sink/sanitizer.
    pub matched_indirect_sites: FxHashSet<(CallableId, IlNodeId)>,
    pub incomplete: Vec<IncompleteSiteKey>,
}

impl CppFileIndexSummary {
    /// Remaps embedded header [`FileId`]s in `OriginSpan`s and incomplete diagnostics
    /// to canonical project-wide [`FileId`]s.
    pub fn remap_files(&mut self, map_file: impl Fn(FileId) -> FileId) {
        for f in &mut self.funcs {
            f.origin.file = map_file(f.origin.file);
            for c in &mut f.calls {
                c.origin.file = map_file(c.origin.file);
            }
            for c in &mut f.inner_calls {
                c.origin.file = map_file(c.origin.file);
            }
        }
        for site in &mut self.incomplete {
            site.file = map_file(site.file);
        }
    }
}

/// Lowers a C++ `NormalizedAst` with project-wide known types and extracts both [`FileCfgs`]
/// and [`CppFileIndexSummary`] in a single pass.
pub fn lower_cpp_file_and_extract_summary(
    file_id: FileId,
    rel_path: &str,
    ast: &NormalizedAst,
    project_types: &CppProjectTypes,
    includes: &IncludeFacts,
) -> (FileCfgs, CppFileIndexSummary) {
    let lowered = lower_cpp_file_with_types(ast, file_id, project_types);
    let summary = extract_summary_from_lowered(file_id, rel_path, ast, &lowered, includes);
    (lowered.file_cfgs, summary)
}

/// The names of a function called as `name`: also those it is passed on from by a `using` or
/// another name of a namespace.
fn callee_names(ast: &NormalizedAst, callee: Option<AstNodeId>, name: &str) -> Vec<String> {
    // A name that starts with `::` may be the one of [`library_name`].
    let written = match callee.filter(|_| name.starts_with("::")) {
        Some(callee) => &written_name(ast, callee),
        None => name,
    };
    let recorded = callee.into_iter().flat_map(|callee| ast.names.of(callee));
    let found: Vec<NameUse> = recorded.filter(|name| name.certain).collect();
    let full = found.iter().map(|found| ast.names.text(found.name));
    let mut names: Vec<String> = full
        .map(|name| format!("::{}", name.replace('.', "::")))
        .collect();
    // No name is recorded for a function of the file's own global scope, nor for one that a
    // `using namespace` brings from another file.
    if !written.contains("::") || found.iter().all(|name| name.or_own) {
        // A `using` may bring what `::a::f` names, so only a found name is a full one.
        let path = written
            .strip_prefix("::")
            .filter(|path| path.contains("::"));
        names.push(path.unwrap_or(written).to_string());
    }
    names
}

fn extract_summary_from_lowered(
    file_id: FileId,
    rel_path: &str,
    ast: &NormalizedAst,
    lowered: &CppFileCfgs,
    includes: &IncludeFacts,
) -> CppFileIndexSummary {
    let mut classes = Vec::new();
    let mut ns_stack = Vec::new();
    collect_class_summaries(ast, ast.root, &mut ns_stack, &mut classes);

    let mut funcs = Vec::with_capacity(lowered.file_cfgs.cfgs.len());
    for (cfg, meta) in lowered
        .file_cfgs
        .cfgs
        .iter()
        .zip(lowered.callable_metas.iter())
    {
        let param_names: Vec<String> = cfg
            .params
            .iter()
            .map(|sym| {
                lowered
                    .file_cfgs
                    .symbols
                    .symbols
                    .get(sym.0 as usize)
                    .map(|s| s.name.clone())
                    .unwrap_or_default()
            })
            .collect();
        let is_internal = meta.is_static || meta.in_anon_namespace;
        let mut calls = Vec::new();
        for bb in &cfg.blocks {
            for instr in &bb.instrs {
                let IlInstrKind::Call(call) = &instr.kind else {
                    continue;
                };
                if cfg.nesting.runs.contains_key(&instr.id) {
                    continue;
                }
                let callee_names = match &call.callee {
                    CallTarget::Direct {
                        name, origin_ast, ..
                    } => callee_names(ast, *origin_ast, name),
                    CallTarget::Dynamic(_) => Vec::new(),
                    CallTarget::Inner { .. } => continue,
                };
                let kind = meta
                    .call_kind
                    .get(&instr.id)
                    .copied()
                    .unwrap_or(CppCallKind::FreeOrQualified);
                let is_ctor = kind == CppCallKind::Ctor;
                let is_dtor = kind == CppCallKind::Dtor;
                let is_method = matches!(kind, CppCallKind::Method);
                let arg_types = meta
                    .call_arg_types
                    .get(&instr.id)
                    .cloned()
                    .unwrap_or_else(|| vec![None; call.args.len()]);
                let receiver_type = meta.call_receiver_types.get(&instr.id).cloned();

                calls.push(CppCallHint {
                    instr: instr.id,
                    callee_names,
                    is_ctor,
                    is_dtor,
                    is_method,
                    arg_types,
                    receiver_type,
                    origin: instr.origin,
                });
            }
        }

        funcs.push(CppFuncSummary {
            callable: cfg.callable,
            namespace: meta.namespace.clone(),
            class_name: meta.class_name.clone(),
            short_name: meta.short_name.clone(),
            full_name: cfg.name.clone(),
            explicit_param_count: meta.param_types.len(),
            total_param_count: cfg.params.len(),
            param_names,
            param_types: meta.param_types.clone(),
            default_count: meta.default_count,
            takes_more: meta.takes_more,
            is_const: meta.is_const,
            is_method: meta.is_method,
            is_virtual: meta.is_virtual,
            is_override: meta.is_override,
            is_template: meta.is_template,
            is_internal,
            is_conditional: cfg
                .origin_ast
                .is_some_and(|fn_ast| includes.is_conditional(ast.node(fn_ast).span)),
            using_namespaces: meta.using_namespaces.clone(),
            using_decls: meta.using_decls.clone(),
            origin: cfg.origin,
            calls,
            inner_calls: inner_calls(cfg, ast),
        });
    }

    CppFileIndexSummary {
        file_id,
        rel_path: rel_path.to_string(),
        classes,
        funcs,
        unresolved_includes: includes.unresolved.clone(),
        other_names: names_given_to_others(ast, includes),
        matched_indirect_sites: FxHashSet::default(),
        incomplete: lowered.file_cfgs.incomplete.clone(),
    }
}

/// What the class with this `body` declares itself, see [`CppClassSummary::members`].
fn class_members(ast: &NormalizedAst, body: AstNodeId) -> Vec<(String, Body)> {
    let mut members = Vec::new();
    let mut pending = ast.child_ids(body).to_vec();
    while let Some(member) = pending.pop() {
        let kids = ast.child_ids(member);
        // The `0` of `= 0` stands alone in the declaration of a method.
        let end = kids.last().map_or("", |&last| ast.node_text(last).trim());
        let is_without = end.starts_with('=') || end == "0";
        if ast.node(member).kind == AstNodeKind::FunctionDef {
            if let Some((Some(name), _, _)) = find_func_def_header(ast, member) {
                let body = if is_without {
                    Body::Without
                } else {
                    Body::InClass
                };
                members.push((name, body));
            }
        } else if is_template_decl(ast, member) {
            pending.extend(kids);
        } else if ast.node(member).kind == AstNodeKind::Import {
            let names = kids.iter().filter(|&&kid| is_cpp_name_node(ast, kid));
            let names = names.map(|&name| ast.node_text(name).trim().to_string());
            members.extend(names.map(|name| (name, Body::Elsewhere)));
        } else {
            let declarators = kids
                .iter()
                .filter(|&&kid| ast.node(kid).kind != AstNodeKind::Operator)
                .skip(1);
            for &declarator in declarators {
                let Some(target) = without_value(ast, declarator) else {
                    continue;
                };
                let is_pure = is_without && is_fn_proto(ast, target);
                let body = if is_pure {
                    Body::Without
                } else {
                    Body::Elsewhere
                };
                if let Some(name) = extract_declarator_ident(ast, target, false) {
                    members.push((ast.node_text(name).trim().to_string(), body));
                }
            }
        }
    }
    members.sort_unstable();
    members.shrink_to_fit();
    members
}

fn collect_class_summaries(
    ast: &NormalizedAst,
    node_id: AstNodeId,
    ns_stack: &mut Vec<String>,
    out: &mut Vec<CppClassSummary>,
) {
    let node = ast.node(node_id);
    if node.kind == AstNodeKind::Container
        && node.detail == AstNodeDetail::Container(ContainerKind::Other)
        && let Some((ns_name, body_id)) = as_namespace_def(ast, node_id)
    {
        let pushed = if let Some(n) = ns_name {
            ns_stack.push(n);
            true
        } else {
            false
        };
        collect_class_summaries(ast, body_id, ns_stack, out);
        if pushed {
            ns_stack.pop();
        }
        return;
    }

    if node.kind == AstNodeKind::ClassDef {
        if let Some(short) = extract_class_name(ast, node_id) {
            let namespace = ns_stack.join("::");
            let qualified_name = if namespace.is_empty() {
                short.clone()
            } else {
                format!("{namespace}::{short}")
            };

            let mut bases = Vec::new();
            for &kid in ast.child_ids(node_id) {
                if ast.node(kid).kind == AstNodeKind::Container
                    && ast.node(kid).detail == AstNodeDetail::Container(ContainerKind::Other)
                    && ast.node_text(kid).trim_start().starts_with(':')
                {
                    for &bk in ast.child_ids(kid) {
                        if is_cpp_name_node(ast, bk) {
                            let bname = strip_template_args(ast.node_text(bk).trim()).to_string();
                            if !bname.is_empty() {
                                let full_base = if !namespace.is_empty() && !bname.contains("::") {
                                    format!("{namespace}::{bname}")
                                } else {
                                    bname
                                };
                                bases.push(full_base);
                            }
                        }
                    }
                }
            }

            let mut virtual_methods = BTreeSet::new();
            if let Some(body) = find_class_body(ast, node_id) {
                for &member in ast.child_ids(body) {
                    let mk = ast.node(member).kind;
                    if mk == AstNodeKind::FunctionDef {
                        let is_v = ast.child_ids(member).iter().any(|&c| {
                            ast.node(c).kind == AstNodeKind::Operator
                                && matches!(
                                    ast.node_text(c).trim(),
                                    "virtual" | "override" | "final"
                                )
                        });
                        if let Some((Some(nm), _, is_ovr)) = find_func_def_header(ast, member) {
                            let sn = strip_template_args(short_cpp_name(&nm));
                            if is_v || is_ovr {
                                virtual_methods.insert(sn.to_string());
                            }
                        }
                    } else if mk == AstNodeKind::Container
                        && ast.node(member).detail
                            == AstNodeDetail::Container(ContainerKind::StructField)
                    {
                        let is_v = ast.child_ids(member).iter().any(|&c| {
                            ast.node(c).kind == AstNodeKind::Operator
                                && matches!(
                                    ast.node_text(c).trim(),
                                    "virtual" | "override" | "final"
                                )
                        });
                        if is_v && let Some((Some(nm), _, _)) = find_func_def_header(ast, member) {
                            virtual_methods
                                .insert(strip_template_args(short_cpp_name(&nm)).to_string());
                        }
                        // Also check `override` / `final` inside `DeclFn`.
                        for &c in ast.child_ids(member) {
                            if ast.node(c).kind == AstNodeKind::Container
                                && ast.node(c).detail
                                    == AstNodeDetail::Container(ContainerKind::DeclFn)
                                && let Some(ident) = extract_declarator_ident(ast, c, false)
                            {
                                let has_ovr = ast.child_ids(c).iter().any(|&ck| {
                                    ast.node(ck).kind == AstNodeKind::Operator
                                        && matches!(ast.node_text(ck).trim(), "override" | "final")
                                });
                                if has_ovr {
                                    virtual_methods.insert(
                                        strip_template_args(short_cpp_name(ast.node_text(ident)))
                                            .to_string(),
                                    );
                                }
                            }
                        }
                    } else if mk == AstNodeKind::ClassDef
                        || (mk == AstNodeKind::Container && is_template_decl(ast, member))
                    {
                        collect_class_summaries(ast, member, ns_stack, out);
                    }
                }
            }

            out.push(CppClassSummary {
                qualified_name,
                short_name: short,
                bases,
                virtual_methods,
                members: find_class_body(ast, node_id).map(|body| class_members(ast, body)),
            });
        }
        return;
    }

    for &kid in ast.child_ids(node_id) {
        collect_class_summaries(ast, kid, ns_stack, out);
    }
}

/// Configuration options controlling C++ project indexing and build-metadata diagnostics.
#[derive(Clone, Debug)]
pub struct CppIndexConfig {
    /// Maximum targets retained on a `PolymorphicMayTaint` call site.
    pub max_polymorphic_targets: u32,
    /// True when `compile_commands.json` / `compile_flags.txt` or CLI `-I`/`-D` were supplied.
    pub has_build_metadata_or_overrides: bool,
    /// Pre-recorded missing metadata paths (e.g. from `load_c_build_metadata`).
    pub probed_missing_paths: BTreeSet<String>,
}

impl Default for CppIndexConfig {
    fn default() -> Self {
        Self {
            max_polymorphic_targets: octo_core::limits::MAX_POLYMORPHIC_TARGETS,
            has_build_metadata_or_overrides: false,
            probed_missing_paths: BTreeSet::new(),
        }
    }
}

/// Builds an immutable cross-file C++ [`ProgramModel`] with declared-type/arity overload
/// resolution, bounded project CHA virtual dispatch, generic template summaries,
/// constructor/destructor binding, and internal linkage isolation.
pub fn build_cpp_program_model_from_summaries(
    summaries: &[CppFileIndexSummary],
    config: &CppIndexConfig,
) -> ProgramModel {
    let mut sorted: Vec<&CppFileIndexSummary> = summaries.iter().collect();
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

    // 1. Build project Class Hierarchy (CHA) tables.
    let mut classes = Classes::default();
    for summary in &sorted {
        for cls in &summary.classes {
            classes.add(cls);
        }
    }

    // 2. Register every callable as a `FuncId` and index free functions + class methods.
    let mut funcs: Vec<FuncMeta> = Vec::new();
    let mut indexed_funcs: Vec<IndexedFunc<'_>> = Vec::new();
    let mut local_to_func: BTreeMap<(FileId, CallableId), FuncId> = BTreeMap::new();

    // Free functions indexed by `(namespace, short_name)` -> list of IndexedFunc indices.
    let mut free_by_ns_name: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    // Methods/ctors/dtors indexed by `(class_name, short_name)` -> list of IndexedFunc indices.
    let mut methods_by_class_name: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();

    for summary in &sorted {
        for inc in &summary.incomplete {
            incomplete_set.insert(*inc);
        }
        for f in &summary.funcs {
            let fid = FuncId(funcs.len() as u32);
            funcs.push(FuncMeta {
                id: fid,
                file: summary.file_id,
                callable: f.callable,
                name: f.short_name.clone(),
                qualified_name: f.full_name.clone(),
                param_count: f.total_param_count,
                param_names: f.param_names.clone(),
                is_method: f.is_method,
                is_pointer_receiver: f.is_method,
                is_decorated: false,
                is_module: false,
                origin: f.origin,
            });
            local_to_func.insert((summary.file_id, f.callable), fid);

            let idx = indexed_funcs.len();
            indexed_funcs.push(IndexedFunc {
                fid,
                file: summary.file_id,
                f,
            });

            if let Some(ref cls) = f.class_name {
                if let Some(ref sn) = f.short_name {
                    let clean_cls = strip_template_args(cls).to_string();
                    if f.is_virtual || f.is_override {
                        classes
                            .class_virtuals
                            .entry(clean_cls.clone())
                            .or_default()
                            .insert(sn.clone());
                    }
                    methods_by_class_name
                        .entry((clean_cls.clone(), sn.clone()))
                        .or_default()
                        .push(idx);
                    let cls_short = short_cpp_name(&clean_cls).to_string();
                    if cls_short != clean_cls {
                        methods_by_class_name
                            .entry((cls_short, sn.clone()))
                            .or_default()
                            .push(idx);
                    }
                }
            } else if let Some(ref sn) = f.short_name {
                free_by_ns_name
                    .entry((f.namespace.clone(), sn.clone()))
                    .or_default()
                    .push(idx);
            }
        }
    }

    let max_poly = config.max_polymorphic_targets.max(1) as usize;
    let mut call_graph = CallGraph::new();

    // 3. Populate call graph edges across all translation units.
    let internal = indexed_funcs.iter().filter(|cand| cand.f.is_internal);
    let functions: FxHashSet<&str> = internal
        .filter_map(|cand| cand.f.short_name.as_deref())
        .collect();
    let lookup_files = sorted.iter().map(|s| {
        let names = s.other_names.iter().map(String::as_str);
        let mut other_names: Vec<Cow<'_, str>> = names
            .filter(|&name| functions.contains(name))
            .map(Cow::from)
            .collect();
        // A member that the class only declares goes by `C::f`.
        for class in &s.classes {
            for (name, body) in class.members.iter().flatten() {
                if *body == Body::Elsewhere && functions.contains(name.as_str()) {
                    other_names.push(format!("{}::{name}", class.short_name).into());
                }
            }
        }
        LookupFile {
            file: s.file_id,
            path: &s.rel_path,
            unresolved: &s.unresolved_includes,
            other_names,
        }
    });
    let lookup = HeaderLookup::new(lookup_files.collect());
    let mut resolver = Resolver {
        indexed_funcs: &indexed_funcs,
        free_by_ns_name: &free_by_ns_name,
        methods_by_class_name: &methods_by_class_name,
        classes: &classes,
        lookup: &lookup,
        max_poly,
        incomplete: &mut incomplete_set,
    };
    for summary in &sorted {
        let text = OnceCell::new();
        for f in &summary.funcs {
            let Some(&caller_fid) = local_to_func.get(&(summary.file_id, f.callable)) else {
                continue;
            };
            let caller = (summary.file_id, f.callable);
            for (key, site) in inner_call_sites(&local_to_func, caller, &f.inner_calls) {
                call_graph.insert_site(key, site);
            }
            for call in &f.calls {
                let site_key = CallSiteKey::new(summary.file_id, f.callable, call.instr);
                let found = resolver.resolve(summary, &text, f, call);
                if let Some((resolution, self_arg)) = found {
                    call_graph.insert_site(
                        site_key,
                        CallSiteMeta {
                            caller: caller_fid,
                            resolution,
                            self_args: self_arg.into(),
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
                call_graph.insert_site(
                    site_key,
                    CallSiteMeta {
                        caller,
                        resolution: unknown_callee_resolution(is_known_library_call(call)),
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

/// Whether `word` is one of the keywords that name a built-in type, alone or together.
pub(crate) fn is_builtin_type_word(word: &str) -> bool {
    matches!(
        word,
        "bool"
            | "char"
            | "wchar_t"
            | "char8_t"
            | "char16_t"
            | "char32_t"
            | "short"
            | "int"
            | "long"
            | "signed"
            | "unsigned"
            | "float"
            | "double"
    )
}

/// Whether `word` is part of the name of a type of numbers that are no addresses.
pub(crate) fn is_number_type_word(word: &str) -> bool {
    let word = word.strip_prefix("std::").unwrap_or(word);
    let is_exact = |digits: &str| matches!(digits, "8_t" | "16_t" | "32_t" | "64_t");
    let sized = word.trim_start_matches('u').strip_prefix("int");
    is_builtin_type_word(word)
        || matches!(word, "size_t" | "ssize_t" | "ptrdiff_t")
        || sized.is_some_and(is_exact)
}
