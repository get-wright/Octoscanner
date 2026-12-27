//! C++ `FileSymbols` side-table overlay and `NormalizedAst -> FunctionCfg` lowering
//! (Public IR Seam #2 per ADR 0004).
//!
//! Models:
//! - Namespaces (`namespace a::b { ... }`, anonymous `namespace { ... }`, `using namespace ...`, `using ns::f;`)
//! - Classes & structs (inheritance bases, member fields, implicit `this` param 0 on methods/ctors/dtors,
//!   out-of-line definitions `void Widget::run(...)`, member initializer lists `: cmd(s)`)
//! - `AmbiguousDeclOrCtor` nodes (`Widget w(src);`) disambiguated by what the arguments can be
//! - RAII scope-exit destructors (`~T(&var)`) emitted in reverse LIFO order on block exit, `return`,
//!   `break`, `continue`, and `throw`
//! - `try` / `catch` control flow with catch parameter binding
//! - Templates (one generic callable summary per template definition)
//! - `switch` fallthrough, `goto`, loops, range-for, pointers/references, and explicit `Opaque` gaps.

use crate::c_family::{
    Condition, Pointees, alternatives, assigns, declaration_parts, declared_params, has_attribute,
    joined, partly_written, scope_items,
};
use crate::c_lower::type_property_inputs;
use crate::chain::{
    declared_name, names_in, not_followed, subtree, unfollowed_index, written_through,
};
use crate::cpp_index::{is_builtin_type_word, is_number_type_word};
use crate::cpp_names::library_name;
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, BasicBlock, BasicBlockId, ByteSpan, CallInstr,
    CallTarget, CallableId, ClauseKind, ContainerKind, EdgeKind, FileCfgs, FileId, FileSymbols,
    FunctionCfg, IlInstr, IlInstrKind, IlNodeId, IncompleteCode, IncompleteSiteKey, JumpKind,
    LoopKind, Lval, LvalOffset, Nesting, NormalizedAst, OriginSpan, Rval, RvalKind, ScopeId,
    ScopeInfo, SymbolId, SymbolInfo, TempId, Terminator, VarBase,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeMap;

/// Project-wide C++ class/type knowledge supplied before IL/CFG lowering to disambiguate
/// `AmbiguousDeclOrCtor` (`Widget w(src);`) and gate RAII scope-exit destructor emission.
#[derive(Clone, Debug, Default)]
pub struct CppProjectTypes {
    /// All known class/struct names (both short `Widget` and qualified `ns::Widget`).
    pub class_names: FxHashSet<String>,
    /// Class/struct names that actually declare a destructor `~T`.
    pub dtor_classes: FxHashSet<String>,
    /// Known member field names per class/struct name.
    pub class_fields: FxHashMap<String, FxHashSet<String>>,
    /// Known member method names per class/struct name (for implicit-`this` calls).
    pub class_methods: FxHashMap<String, FxHashSet<String>>,
    /// Direct base class names per class/struct name (for inherited fields/methods).
    pub class_bases: FxHashMap<String, Vec<String>>,
    /// Where the class with a short name is defined, or `None` if there are several or if a base
    /// depends on a template parameter.
    clear_classes: FxHashMap<String, Option<OriginSpan>>,
    /// What the operator `!` of a class returns, for the classes that declare one.
    not_results: FxHashMap<String, String>,
    /// The classes with an `operator bool`.
    bool_classes: FxHashSet<String>,
    /// Whether an operator `!` takes the object: it is then a friend or not a member.
    has_outside_not: bool,
}

impl CppProjectTypes {
    /// Merges another [`CppProjectTypes`] table into `self`.
    pub fn merge(&mut self, other: &CppProjectTypes) {
        self.class_names.extend(other.class_names.iter().cloned());
        self.dtor_classes.extend(other.dtor_classes.iter().cloned());
        for (cls, fields) in &other.class_fields {
            self.class_fields
                .entry(cls.clone())
                .or_default()
                .extend(fields.iter().cloned());
        }
        for (cls, methods) in &other.class_methods {
            self.class_methods
                .entry(cls.clone())
                .or_default()
                .extend(methods.iter().cloned());
        }
        for (cls, bases) in &other.class_bases {
            let entry = self.class_bases.entry(cls.clone()).or_default();
            for b in bases {
                if !entry.contains(b) {
                    entry.push(b.clone());
                }
            }
        }
        for (name, &definition) in &other.clear_classes {
            self.add_class(name, definition);
        }
        let results = other.not_results.iter();
        self.not_results
            .extend(results.map(|(class, result)| (class.clone(), result.clone())));
        self.bool_classes.extend(other.bool_classes.iter().cloned());
        self.has_outside_not |= other.has_outside_not;
    }

    /// Records what `member` of the class with these names says about `!x` for an `x` of it.
    fn add_member_for_not(&mut self, ast: &NormalizedAst, member: AstNodeId, names: [&str; 2]) {
        // The body of the member may mention either operator.
        let text = ast.node_text(member);
        let head = text.split(['{', ';']).next().unwrap_or(text);
        let Some((result, operator)) = head.rsplit_once("operator") else {
            return;
        };
        let takes_nothing =
            |after| inside_parentheses(after).is_some_and(|inside| inside.starts_with(')'));
        let operator = operator.trim_start();
        if operator.strip_prefix('!').is_some_and(takes_nothing) {
            let words = result.split_whitespace().filter(|&word| word != "virtual");
            let result = normalize_cpp_type(&words.collect::<Vec<_>>().join(" "));
            for name in names {
                self.not_results.insert(name.to_string(), result.clone());
            }
        } else if operator.strip_prefix("bool").is_some_and(takes_nothing) {
            self.bool_classes.extend(names.map(str::to_string));
        }
    }

    /// The type of `!x` for an `x` of the class `ty`, if the text says it.
    fn negated_type(&self, ty: &str) -> Option<String> {
        if ty.starts_with("std::") {
            return None;
        }
        let lineage = self.lineage(ty);
        // Another class of the same name, or a base that is not in the scan, may say otherwise.
        let is_clear =
            |class: &&str| matches!(self.clear_classes.get(short_cpp_name(class)), Some(Some(_)));
        if !lineage.iter().all(is_clear) {
            return None;
        }
        let mut declared = lineage
            .iter()
            .filter_map(|class| entry_of(&self.not_results, class));
        match declared.next() {
            // A type that is not known may stand for any, such as that of a template.
            Some(result) => {
                (is_scalar_type(result) || self.is_known_class(result)).then(|| result.clone())
            }
            // Without the operator, the object is turned into a `bool` and that is negated. A
            // friend or a function that takes the object comes first: which one is not looked up.
            None => (!self.has_outside_not
                && lineage
                    .iter()
                    .any(|&class| self.bool_classes.contains(class)))
            .then(|| "bool".to_string()),
        }
    }

    /// Records the class `name` at `definition`, which is `None` if a base is not known.
    fn add_class(&mut self, name: &str, definition: Option<OriginSpan>) {
        let known = self.clear_classes.entry(name.to_string());
        // The classes of a file may be recorded twice.
        let known = known.or_insert(definition);
        if *known != definition {
            *known = None;
        }
    }

    pub fn is_known_class(&self, ty: &str) -> bool {
        let norm_owned = normalize_cpp_type(ty);
        let norm = strip_template_args(&norm_owned);
        let base = strip_ptr(norm);
        if self.class_names.contains(base) {
            return true;
        }
        let short = short_cpp_name(base);
        self.class_names.contains(short)
    }

    /// Resolves whether `ty` names a known class visible from `(ns_stack, using_namespaces)`
    /// without blind global short-name matching across unrelated namespaces.
    pub(crate) fn is_known_class_in_scope(
        &self,
        ty: &str,
        ns_stack: &[String],
        using_namespaces: &[String],
    ) -> bool {
        let norm_owned = normalize_cpp_type(ty);
        let norm = strip_template_args(&norm_owned);
        let base = strip_ptr(norm).trim_start_matches("::");
        if base.contains("::") {
            if self.class_names.contains(base) {
                return true;
            }
            for i in (1..=ns_stack.len()).rev() {
                let candidate = format!("{}::{base}", ns_stack[..i].join("::"));
                if self.class_names.contains(&candidate) {
                    return true;
                }
            }
            return false;
        }
        // Unqualified type name: enclosing namespaces (innermost -> outermost), `using namespace`, global.
        for i in (1..=ns_stack.len()).rev() {
            let candidate = format!("{}::{base}", ns_stack[..i].join("::"));
            if self.class_names.contains(&candidate) {
                return true;
            }
        }
        for un in using_namespaces {
            let candidate = format!("{un}::{base}");
            if self.class_names.contains(&candidate) {
                return true;
            }
        }
        self.class_names.contains(base)
    }

    pub fn has_dtor(&self, ty: &str) -> bool {
        let norm_owned = normalize_cpp_type(ty);
        let norm = strip_template_args(&norm_owned);
        let base = strip_ptr(norm);
        if self.dtor_classes.contains(base) {
            return true;
        }
        let short = short_cpp_name(base);
        self.dtor_classes.contains(short)
    }

    pub fn has_dtor_in_ns(&self, ty: &str, ns_stack: &[String]) -> bool {
        if self.has_dtor(ty) {
            return true;
        }
        if !ns_stack.is_empty() {
            let norm_owned = normalize_cpp_type(ty);
            let norm = strip_template_args(&norm_owned);
            let base = strip_ptr(norm);
            if !base.contains("::") {
                let candidate = format!("{}::{base}", ns_stack.join("::"));
                if self.dtor_classes.contains(&candidate) {
                    return true;
                }
            }
        }
        false
    }

    pub fn fields_of(&self, class_name: &str) -> Option<&FxHashSet<String>> {
        entry_of(&self.class_fields, strip_template_args(class_name))
    }

    /// `class_name` and the classes it inherits from.
    fn lineage<'a>(&'a self, class_name: &'a str) -> Vec<&'a str> {
        let mut found = vec![strip_template_args(class_name)];
        let mut next = 0;
        while let Some(&class) = found.get(next) {
            for base in entry_of(&self.class_bases, class).into_iter().flatten() {
                if !found.contains(&base.as_str()) {
                    found.push(base);
                }
            }
            next += 1;
        }
        found
    }

    /// Collects all known member methods of `class_name` including inherited base class methods.
    pub(crate) fn methods_in_hierarchy(&self, class_name: &str) -> FxHashSet<String> {
        let lineage = self.lineage(class_name).into_iter();
        let methods = lineage.filter_map(|class| entry_of(&self.class_methods, class));
        methods.flatten().cloned().collect()
    }

    /// Whether `name` is certainly a field in `ty`. Which declaration hides which is not decided:
    /// if a class on the way is not clear or has a method `name`, it is not certain.
    fn is_surely_field(&self, ty: &str, name: &str) -> bool {
        let ty = normalize_cpp_type(ty);
        let lineage = self.lineage(strip_ptr(&ty));
        let declared = |members: &FxHashMap<String, FxHashSet<String>>| {
            let mut of_classes = lineage.iter().filter_map(|class| entry_of(members, class));
            of_classes.any(|names| names.contains(name))
        };
        let is_clear =
            |class| matches!(self.clear_classes.get(short_cpp_name(class)), Some(Some(_)));
        lineage.iter().all(|class| is_clear(class))
            && declared(&self.class_fields)
            && !declared(&self.class_methods)
    }
}

/// What follows the `(` of the parameter list that `text` starts with.
fn inside_parentheses(text: &str) -> Option<&str> {
    text.trim_start().strip_prefix('(').map(str::trim_start)
}

/// Whether `text` declares or calls an operator `!` with a parameter.
fn has_not_with_a_parameter(text: &str) -> bool {
    let mut operators = text.split("operator").skip(1);
    operators.any(|operator| {
        let after = operator.trim_start().strip_prefix('!');
        after
            .and_then(inside_parentheses)
            .is_some_and(|inside| !inside.starts_with(')'))
    })
}

/// The entry of `class`, which may be written without its namespace.
fn entry_of<'a, T>(table: &'a FxHashMap<String, T>, class: &str) -> Option<&'a T> {
    let entry = table.get(class);
    entry.or_else(|| table.get(short_cpp_name(class)))
}

/// Named output struct returned by [`CppCfgBuilder::finish`].
struct BuiltCppCfg {
    cfg: FunctionCfg,
    call_arg_types: FxHashMap<IlNodeId, Vec<Option<String>>>,
    call_receiver_types: FxHashMap<IlNodeId, String>,
    call_kind: FxHashMap<IlNodeId, CppCallKind>,
    local_using_ns: Vec<String>,
    local_using_decls: Vec<String>,
    lambdas: Vec<(FunctionCfg, CppCallableMeta)>,
    local_classes: Vec<AstNodeId>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CppCallableMeta {
    pub namespace: String,
    pub in_anon_namespace: bool,
    pub class_name: Option<String>,
    pub short_name: Option<String>,
    /// With a `&` at the end if the parameter is a reference to something that may change.
    pub param_types: Vec<String>,
    pub default_count: usize,
    pub takes_more: bool,
    pub is_const: bool,
    pub is_method: bool,
    pub is_virtual: bool,
    pub is_override: bool,
    pub is_template: bool,
    pub is_static: bool,
    pub using_namespaces: Vec<String>,
    pub using_decls: Vec<String>,
    pub call_arg_types: FxHashMap<IlNodeId, Vec<Option<String>>>,
    pub call_receiver_types: FxHashMap<IlNodeId, String>,
    pub call_kind: FxHashMap<IlNodeId, CppCallKind>,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum CppCallKind {
    FreeOrQualified,
    Method,
    Ctor,
    Dtor,
}

/// Output of C++ CFG lowering including private callable metadata used by `cpp_index`.
#[derive(Clone, Debug)]
pub(crate) struct CppFileCfgs {
    pub file_cfgs: FileCfgs,
    pub callable_metas: Vec<CppCallableMeta>,
}

/// Extracts known C++ class/struct names, destructor-bearing classes, and field sets
/// from a lowered C++ `NormalizedAst`.
pub fn extract_cpp_known_types(ast: &NormalizedAst) -> CppProjectTypes {
    let mut out = CppProjectTypes::default();
    let ns_stack: Vec<String> = Vec::new();
    let mut cur_ns = ns_stack;
    collect_known_types_walk(ast, ast.root, &mut cur_ns, &mut out);
    out.has_outside_not = has_not_with_a_parameter(ast.node_text(ast.root));
    out
}

fn collect_known_types_walk(
    ast: &NormalizedAst,
    node_id: AstNodeId,
    ns_stack: &mut Vec<String>,
    out: &mut CppProjectTypes,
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
        collect_known_types_walk(ast, body_id, ns_stack, out);
        if pushed {
            ns_stack.pop();
        }
        return;
    }

    if node.kind == AstNodeKind::ClassDef {
        if let Some(short) = extract_class_name(ast, node_id) {
            let qual = join_ns(ns_stack, &short);
            // Store qualified name (and bare short name when in the global namespace) so
            // namespace-scoped type disambiguation avoids cross-namespace collisions.
            out.class_names.insert(qual.clone());
            if ns_stack.is_empty() {
                out.class_names.insert(short.clone());
            }

            let mut bases = Vec::new();
            let mut bases_are_known = true;
            for &kid in ast.child_ids(node_id) {
                if ast.node(kid).kind == AstNodeKind::Container
                    && ast.node(kid).detail == AstNodeDetail::Container(ContainerKind::Other)
                    && ast.node_text(kid).trim_start().starts_with(':')
                {
                    for &bk in ast.child_ids(kid) {
                        if is_cpp_name_node(ast, bk) {
                            bases_are_known &= !names_template_parameter(ast, bk);
                            let bname = strip_template_args(ast.node_text(bk).trim()).to_string();
                            if !bname.is_empty() {
                                let full_base = if !ns_stack.is_empty() && !bname.contains("::") {
                                    join_ns(ns_stack, &bname)
                                } else {
                                    bname
                                };
                                bases.push(full_base);
                            }
                        }
                    }
                }
            }
            if find_class_body(ast, node_id).is_some() {
                let definition = bases_are_known.then(|| ast.origin_span(node_id));
                out.add_class(&short, definition);
            }
            if !bases.is_empty() {
                out.class_bases.insert(qual.clone(), bases.clone());
                if ns_stack.is_empty() {
                    out.class_bases.insert(short.clone(), bases);
                }
            }

            if let Some(body_id) = find_class_body(ast, node_id) {
                for &member in ast.child_ids(body_id) {
                    out.add_member_for_not(ast, member, [&qual, &short]);
                }
            }

            let fields = out.class_fields.entry(qual.clone()).or_default();
            let mut methods = FxHashSet::default();
            let mut has_dtor = false;
            if let Some(body_id) = find_class_body(ast, node_id) {
                for &member in ast.child_ids(body_id) {
                    let mk = ast.node(member).kind;
                    if mk == AstNodeKind::Container
                        && ast.node(member).detail
                            == AstNodeDetail::Container(ContainerKind::StructField)
                    {
                        for (name, is_method) in declared_members(ast, member) {
                            if name.starts_with('~') {
                                has_dtor = true;
                            } else if is_method {
                                methods.insert(name);
                            } else {
                                fields.insert(name);
                            }
                        }
                    } else if mk == AstNodeKind::FunctionDef {
                        if is_func_def_dtor(ast, member) {
                            has_dtor = true;
                        }
                        if let Some((Some(nm), _, _)) = find_func_def_header(ast, member) {
                            let sn = strip_template_args(short_cpp_name(&nm));
                            if sn != short && !sn.starts_with('~') {
                                methods.insert(sn.to_string());
                            }
                        }
                    } else if mk == AstNodeKind::Declaration && is_func_def_dtor(ast, member) {
                        // tree-sitter-cpp parses out-of-line `~ClassName();` declarations
                        // as `declaration` rather than `field_declaration`.
                        has_dtor = true;
                    }
                }
            }
            let fields_copy = fields.clone();
            out.class_fields
                .entry(short.clone())
                .or_default()
                .extend(fields_copy);
            if !methods.is_empty() {
                out.class_methods
                    .entry(qual.clone())
                    .or_default()
                    .extend(methods.iter().cloned());
                out.class_methods
                    .entry(short.clone())
                    .or_default()
                    .extend(methods);
            }
            if has_dtor {
                out.dtor_classes.insert(qual);
                if ns_stack.is_empty() {
                    out.dtor_classes.insert(short);
                }
            }
        }
        // Recurse into class body for nested classes.
        if let Some(body_id) = find_class_body(ast, node_id) {
            for &kid in ast.child_ids(body_id) {
                if ast.node(kid).kind == AstNodeKind::ClassDef
                    || ast.node(kid).kind == AstNodeKind::Container
                {
                    collect_known_types_walk(ast, kid, ns_stack, out);
                }
            }
        }
        return;
    }

    // Check out-of-line destructor definitions (`Guard::~Guard() { ... }`).
    if node.kind == AstNodeKind::FunctionDef
        && let Some((full_name, _, _)) = find_func_def_header(ast, node_id)
        && let Some(name) = full_name
        && let Some((scope, fn_short)) = name.rsplit_once("::")
        && fn_short.starts_with('~')
    {
        let cls = strip_template_args(scope);
        let cls_short = short_cpp_name(cls);
        out.dtor_classes.insert(cls.to_string());
        out.dtor_classes.insert(cls_short.to_string());
    }

    for &kid in ast.child_ids(node_id) {
        collect_known_types_walk(ast, kid, ns_stack, out);
    }
}

/// Public entry point lowering a C++ `NormalizedAst` using only types discovered inside the file.
pub fn lower_file_to_cfgs(ast: &NormalizedAst, file_id: FileId) -> FileCfgs {
    let local_types = extract_cpp_known_types(ast);
    lower_cpp_file_with_types(ast, file_id, &local_types).file_cfgs
}

/// Internal entry point returning both [`FileCfgs`] and private [`CppCallableMeta`]s.
pub(crate) fn lower_cpp_file_with_types(
    ast: &NormalizedAst,
    file_id: FileId,
    project_types: &CppProjectTypes,
) -> CppFileCfgs {
    let mut known_types = extract_cpp_known_types(ast);
    known_types.merge(project_types);

    let mut resolver = CppSymbolResolver::new(ast);
    let mod_scope = resolver.push_scope(None, true, None);
    let mut ctx = WalkCtx {
        ns_stack: Vec::new(),
        in_anon_ns: false,
        using_namespaces: Vec::new(),
        using_decls: Vec::new(),
        global_var_types: FxHashMap::default(),
        class_name: None,
        is_template: false,
        cfgs: Vec::new(),
        metas: Vec::new(),
        incomplete: Vec::new(),
    };

    lower_scope_items(
        ast,
        ast.root,
        file_id,
        mod_scope,
        &known_types,
        &mut resolver,
        &mut ctx,
    );

    crate::chain::record_cfg_facts(&mut ctx.cfgs, ast, &resolver.symbols);
    CppFileCfgs {
        file_cfgs: FileCfgs {
            symbols: resolver.symbols,
            cfgs: ctx.cfgs,
            incomplete: ctx.incomplete,
        },
        callable_metas: ctx.metas,
    }
}

struct WalkCtx {
    ns_stack: Vec<String>,
    in_anon_ns: bool,
    using_namespaces: Vec<String>,
    using_decls: Vec<String>,
    global_var_types: FxHashMap<String, String>,
    class_name: Option<String>,
    is_template: bool,
    cfgs: Vec<FunctionCfg>,
    metas: Vec<CppCallableMeta>,
    incomplete: Vec<IncompleteSiteKey>,
}

impl WalkCtx {
    fn add_lambdas(&mut self, lambdas: Vec<(FunctionCfg, CppCallableMeta)>) {
        for (cfg, mut meta) in lambdas {
            meta.in_anon_namespace = self.in_anon_ns;
            meta.using_decls.extend(self.using_decls.iter().cloned());
            self.cfgs.push(cfg);
            self.metas.push(meta);
        }
    }
}

fn lower_scope_items<'a>(
    ast: &'a NormalizedAst,
    container_id: AstNodeId,
    file_id: FileId,
    parent_scope: ScopeId,
    known_types: &CppProjectTypes,
    resolver: &mut CppSymbolResolver<'a>,
    ctx: &mut WalkCtx,
) {
    let saved_ns_len = ctx.using_namespaces.len();
    let saved_decl_len = ctx.using_decls.len();

    for kid in scope_items(ast, container_id) {
        let node = ast.node(kid);
        match node.kind {
            AstNodeKind::Import => {
                record_using_declaration(ast, kid, &mut ctx.using_namespaces, &mut ctx.using_decls);
            }
            AstNodeKind::Declaration => {
                collect_global_decl(ast, kid, parent_scope, resolver, &mut ctx.global_var_types);
            }
            AstNodeKind::ClassDef => {
                lower_class(ast, kid, file_id, parent_scope, known_types, resolver, ctx);
            }
            AstNodeKind::FunctionDef if !has_no_body(ast, kid) => {
                lower_cpp_function(ast, file_id, kid, parent_scope, known_types, resolver, ctx);
            }
            AstNodeKind::Container
                if node.detail == AstNodeDetail::Container(ContainerKind::Other) =>
            {
                if let Some((ns_name, body_id)) = as_namespace_def(ast, kid) {
                    let prev_anon = ctx.in_anon_ns;
                    let pushed = if let Some(n) = ns_name {
                        ctx.ns_stack.push(n);
                        true
                    } else {
                        ctx.in_anon_ns = true;
                        false
                    };
                    lower_scope_items(
                        ast,
                        body_id,
                        file_id,
                        parent_scope,
                        known_types,
                        resolver,
                        ctx,
                    );
                    if pushed {
                        ctx.ns_stack.pop();
                    }
                    ctx.in_anon_ns = prev_anon;
                } else if is_template_decl(ast, kid) {
                    let prev_tpl = ctx.is_template;
                    ctx.is_template = true;
                    lower_scope_items(ast, kid, file_id, parent_scope, known_types, resolver, ctx);
                    ctx.is_template = prev_tpl;
                }
            }
            AstNodeKind::Opaque(code) => {
                let origin = ast.origin_span(kid);
                ctx.incomplete.push(IncompleteSiteKey::new(
                    origin.file,
                    origin.range,
                    code,
                    None,
                ));
            }
            _ => {}
        }
        lower_outer_lambdas(ast, kid, file_id, parent_scope, known_types, resolver, ctx);
    }

    ctx.using_namespaces.truncate(saved_ns_len);
    ctx.using_decls.truncate(saved_decl_len);
}

fn lower_class<'a>(
    ast: &'a NormalizedAst,
    class: AstNodeId,
    file_id: FileId,
    parent_scope: ScopeId,
    known_types: &CppProjectTypes,
    resolver: &mut CppSymbolResolver<'a>,
    ctx: &mut WalkCtx,
) {
    let prev_class = ctx.class_name.take();
    let prev_tpl = ctx.is_template;
    if let Some(short) = extract_class_name(ast, class) {
        let qual = join_ns(&ctx.ns_stack, &short);
        ctx.class_name = Some(qual);
    }
    // Preserve `ctx.is_template` so methods/ctors declared inside a class template
    // (`template<typename T> class Box { T get(T x) { ... } };`) stay generic templates.
    if let Some(body) = find_class_body(ast, class) {
        lower_scope_items(ast, body, file_id, parent_scope, known_types, resolver, ctx);
    }
    ctx.class_name = prev_class;
    ctx.is_template = prev_tpl;
}

/// Lowers the lambdas of `item`, which is not in a function: those in the value of a variable or
/// member, and in the default value of a parameter that belongs to no body. They are put in a
/// function of their own, which nothing calls.
fn lower_outer_lambdas<'a>(
    ast: &'a NormalizedAst,
    item: AstNodeId,
    file_id: FileId,
    parent_scope: ScopeId,
    known_types: &CppProjectTypes,
    resolver: &mut CppSymbolResolver<'a>,
    ctx: &mut WalkCtx,
) {
    let node = ast.node(item);
    let holds_values = match node.kind {
        AstNodeKind::Declaration => true,
        AstNodeKind::FunctionDef => has_no_body(ast, item),
        _ => node.detail == AstNodeDetail::Container(ContainerKind::StructField),
    };
    let lambdas = if holds_values {
        outermost_lambdas(ast, item)
    } else {
        Vec::new()
    };
    if lambdas.is_empty() {
        return;
    }
    let callable = resolver.next_callable();
    let scope = resolver.push_scope(Some(parent_scope), false, Some(callable));
    let class_name = ctx.class_name.clone();
    let mut var_types = FxHashMap::default();
    let this_sym = class_name.as_ref().map(|class| {
        let this = resolver.define_synthetic(scope, "this");
        var_types.insert(this, format!("{class}*"));
        this
    });
    let class = class_name.as_deref().unwrap_or_default();
    let mut builder = CppCfgBuilder::new(
        CppCfgInit {
            ast,
            file_id,
            callable,
            name: None,
            origin: ast.origin_span(item),
            origin_ast: None,
            params: Vec::new(),
            cur_scope: scope,
            this_sym,
            class_fields: known_types.fields_of(class).cloned().unwrap_or_default(),
            class_methods: known_types.methods_in_hierarchy(class),
            class_name: class_name.clone(),
            ns_stack: &ctx.ns_stack,
            base_using_ns: &ctx.using_namespaces,
            var_types,
            global_var_types: &ctx.global_var_types,
            known_types,
            reference_params: Default::default(),
        },
        resolver,
        &mut ctx.incomplete,
    );
    for lambda in lambdas {
        let value = builder.lower_lambda(lambda);
        // `auto f = [] { ... };`
        let parent = ast.node(lambda).parent.map(|parent| ast.child_ids(parent));
        if let Some(&[declarator, _]) = parent
            && let Some(name) = extract_declarator_ident(ast, declarator, false)
            && let Some(variable) = builder.resolver.symbols.symbol_for_node(name)
        {
            let mut dst = Lval::local(variable, Some(name), value.origin);
            dst.base = VarBase::Global(variable);
            let origin = value.origin;
            let kind = IlInstrKind::Assign { dst, src: value };
            builder.push_instr_flags(None, origin, false, true, kind);
        }
    }
    let built = builder.finish();
    ctx.metas.push(CppCallableMeta {
        namespace: ctx.ns_stack.join("::"),
        class_name,
        using_namespaces: ctx.using_namespaces.clone(),
        using_decls: ctx.using_decls.clone(),
        call_arg_types: built.call_arg_types,
        call_receiver_types: built.call_receiver_types,
        call_kind: built.call_kind,
        ..CppCallableMeta::default()
    });
    ctx.cfgs.push(built.cfg);
    ctx.add_lambdas(built.lambdas);
    for class in built.local_classes {
        lower_class(
            ast,
            class,
            file_id,
            parent_scope,
            known_types,
            resolver,
            ctx,
        );
    }
}

/// The lambdas under `id` that are not in a function body, the initializers of a constructor or
/// another lambda.
fn outermost_lambdas(ast: &NormalizedAst, id: AstNodeId) -> Vec<AstNodeId> {
    let mut found = Vec::new();
    let mut pending = vec![id];
    while let Some(node) = pending.pop() {
        match ast.node(node).kind {
            AstNodeKind::Lambda => found.push(node),
            AstNodeKind::Block | AstNodeKind::ClassDef => {}
            AstNodeKind::Container if ast.node_text(node).starts_with(':') => {}
            _ => pending.extend(ast.child_ids(node).iter().rev()),
        }
    }
    found
}

/// Whether what is parsed as a function definition ends in `= delete`, `= default` or `= 0`, so
/// that there is no body to follow.
fn has_no_body(ast: &NormalizedAst, fn_id: AstNodeId) -> bool {
    ast.child_ids(fn_id).iter().any(|&kid| {
        ast.node(kid).kind == AstNodeKind::Container && ast.node_text(kid).starts_with('=')
    })
}

fn lower_cpp_function<'a>(
    ast: &'a NormalizedAst,
    file_id: FileId,
    fn_id: AstNodeId,
    mod_scope: ScopeId,
    known_types: &CppProjectTypes,
    resolver: &mut CppSymbolResolver<'a>,
    ctx: &mut WalkCtx,
) {
    let callable = resolver.next_callable();
    let fn_scope = resolver.push_scope(Some(mod_scope), false, Some(callable));
    let kids = ast.child_ids(fn_id);

    let mut raw_name: Option<String> = None;
    let mut params_node: Option<AstNodeId> = None;
    let mut body_node: Option<AstNodeId> = None;
    let mut init_list_node: Option<AstNodeId> = None;
    let mut return_type: Option<String> = None;
    let mut is_static = false;
    let mut is_virtual = false;
    let mut is_override = false;

    for &kid in kids {
        let kn = ast.node(kid);
        let text = ast.node_text(kid).trim();
        match kn.kind {
            AstNodeKind::Block => {
                body_node = Some(kid);
            }
            AstNodeKind::Operator => match text {
                "static" => is_static = true,
                "virtual" => is_virtual = true,
                "override" | "final" => is_override = true,
                _ => {}
            },
            AstNodeKind::Container
                if kn.detail == AstNodeDetail::Container(ContainerKind::Other)
                    && text.starts_with(':') =>
            {
                // `field_initializer_list`: `: cmd(s), len(n)`
                init_list_node = Some(kid);
            }
            _ => {
                if let Some((nm, pnode, ovr)) = find_fn_declarator_cpp(ast, kid) {
                    raw_name = nm;
                    params_node = pnode;
                    if ovr {
                        is_override = true;
                    }
                } else if kn.kind == AstNodeKind::Identifier
                    && raw_name.is_none()
                    && return_type.is_none()
                {
                    return_type = Some(normalize_cpp_type(text));
                }
            }
        }
    }

    // Determine namespace, class, short name, and whether this is a method/ctor/dtor.
    let current_ns = ctx.ns_stack.join("::");
    let mut class_name = ctx.class_name.clone();
    let mut short_name = raw_name.clone();
    let mut is_method = class_name.is_some() && !is_static;
    let mut is_ctor = false;

    if let Some(ref full) = raw_name
        && let Some((scope, fn_short)) = full.rsplit_once("::")
        && class_name.is_none()
    {
        let clean_scope = strip_template_args(scope);
        let full_cls = if !current_ns.is_empty() && !clean_scope.contains("::") {
            format!("{current_ns}::{clean_scope}")
        } else {
            clean_scope.to_string()
        };
        class_name = Some(full_cls);
        short_name = Some(strip_template_args(fn_short).to_string());
        is_method = true;
    } else if let Some(ref s) = short_name {
        short_name = Some(strip_template_args(s).to_string());
    }

    if let (Some(cls), Some(sn)) = (&class_name, &short_name) {
        let cls_short = short_cpp_name(cls);
        if sn == cls_short {
            is_ctor = true;
            is_method = true;
        } else if sn.starts_with('~') && &sn[1..] == cls_short {
            is_method = true;
        }
    }

    let cfg_name = match (&class_name, &short_name) {
        (Some(cls), Some(sn)) => Some(format!("{cls}::{sn}")),
        (None, Some(sn)) if !current_ns.is_empty() => Some(format!("{current_ns}::{sn}")),
        (None, Some(sn)) => Some(sn.clone()),
        _ => None,
    };

    // Build parameter list (with implicit `this` at param 0 for methods/ctors/dtors).
    let mut param_syms = Vec::new();
    let mut param_types = Vec::new();
    let mut default_count = 0;
    let mut var_types: FxHashMap<SymbolId, String> = FxHashMap::default();
    let mut reference_params = std::collections::BTreeSet::new();
    let mut this_sym = None;
    let mut class_fields: FxHashSet<String> = FxHashSet::default();

    if is_method {
        let this_id = resolver.define_synthetic(fn_scope, "this");
        param_syms.push(this_id);
        let cls_ref = class_name.clone().unwrap_or_default();
        var_types.insert(this_id, format!("{cls_ref}*"));
        this_sym = Some(this_id);
        if let Some(fields) = known_types.fields_of(&cls_ref) {
            class_fields = fields.clone();
        }
    }

    if let Some(pnode) = params_node {
        for (sym, p_ty, param) in resolver.define_params(fn_scope, pnode) {
            if let Some(ref ty) = p_ty {
                var_types.insert(sym, ty.clone());
            }
            let mut p_ty = p_ty.unwrap_or_default();
            let text = param.map_or("", |param| ast.node_text(param));
            default_count += usize::from(text.contains('='));
            if param.is_some_and(|param| is_reference_declarator(ast, param)) {
                reference_params.insert(sym);
                if !text.contains("const") && !text.contains("&&") {
                    p_ty.push('&');
                }
            }
            param_types.push(p_ty);
            param_syms.push(sym);
        }
    }

    resolver
        .symbols
        .callable_params
        .insert(callable, param_syms.clone());

    let class_methods = class_name
        .as_deref()
        .map(|cls| known_types.methods_in_hierarchy(cls))
        .unwrap_or_default();

    let mut builder = CppCfgBuilder::new(
        CppCfgInit {
            ast,
            file_id,
            callable,
            name: cfg_name,
            origin: ast.origin_span(fn_id),
            origin_ast: Some(fn_id),
            params: param_syms,
            cur_scope: fn_scope,
            this_sym,
            class_name: class_name.clone(),
            class_fields,
            class_methods,
            ns_stack: &ctx.ns_stack,
            base_using_ns: &ctx.using_namespaces,
            var_types,
            global_var_types: &ctx.global_var_types,
            known_types,
            reference_params,
        },
        resolver,
        &mut ctx.incomplete,
    );

    // Lower constructor member initializer list (`: cmd(s), len(n)`) as `this->field = expr;`.
    if is_ctor && let Some(ilist) = init_list_node {
        builder.lower_member_initializers(ilist);
    }

    if let Some(params) = params_node {
        builder.assign_defaults(params);
    }
    if let Some(body) = body_node {
        builder.lower_block_stmts(ast.child_ids(body), true);
    }

    let built = builder.finish();

    let mut using_namespaces = ctx.using_namespaces.clone();
    using_namespaces.extend(built.local_using_ns);
    let mut using_decls = ctx.using_decls.clone();
    using_decls.extend(built.local_using_decls);

    ctx.metas.push(CppCallableMeta {
        namespace: current_ns,
        in_anon_namespace: ctx.in_anon_ns,
        class_name,
        short_name,
        param_types,
        default_count,
        takes_more: params_node.is_some_and(|params| {
            let last = ast.node_text(params).rsplit(',').next();
            last.is_some_and(|last| last.contains("...") && !last.contains('='))
        }),
        is_const: params_node.is_some_and(|params| {
            let after = ast
                .node(params)
                .parent
                .map_or(&[][..], |id| ast.child_ids(id));
            after.iter().any(|&part| ast.node_text(part) == "const")
        }),
        is_method,
        is_virtual,
        is_override,
        is_template: ctx.is_template,
        is_static,
        using_namespaces,
        using_decls,
        call_arg_types: built.call_arg_types,
        call_receiver_types: built.call_receiver_types,
        call_kind: built.call_kind,
    });
    ctx.cfgs.push(built.cfg);
    ctx.add_lambdas(built.lambdas);
    for class in built.local_classes {
        lower_class(ast, class, file_id, mod_scope, known_types, resolver, ctx);
    }
}

// =============================================================================
// Symbol resolver
// =============================================================================

struct CppSymbolResolver<'a> {
    ast: &'a NormalizedAst,
    symbols: FileSymbols,
    scope_bindings: Vec<FxHashMap<String, SymbolId>>,
    /// The names that stand for a part of another variable, as `r` does in `[&r = t.v]`.
    aliases: FxHashMap<SymbolId, Lval>,
    /// The [`pointer_names`] of the last function they were asked for.
    pointers: Option<(AstNodeId, PointerNames<'a>)>,
    pointees: Pointees<'a>,
    /// The types of the variables of range-based loops. They only say which method a call means: as
    /// types of arguments they would rule out functions that need a conversion.
    element_types: FxHashMap<SymbolId, String>,
    next_sym: u32,
    next_callable: u32,
}

impl<'a> CppSymbolResolver<'a> {
    fn new(ast: &'a NormalizedAst) -> Self {
        Self {
            ast,
            symbols: FileSymbols::default(),
            scope_bindings: Vec::new(),
            aliases: FxHashMap::default(),
            pointers: None,
            pointees: Pointees::new(ast),
            element_types: FxHashMap::default(),
            next_sym: 0,
            next_callable: 0,
        }
    }

    fn next_callable(&mut self) -> CallableId {
        let id = CallableId(self.next_callable);
        self.next_callable += 1;
        id
    }

    fn push_scope(
        &mut self,
        parent: Option<ScopeId>,
        is_module: bool,
        callable: Option<CallableId>,
    ) -> ScopeId {
        let id = ScopeId(self.symbols.scopes.len() as u32);
        self.symbols.scopes.push(ScopeInfo {
            parent,
            is_module,
            callable,
        });
        self.scope_bindings.push(FxHashMap::default());
        id
    }

    fn define_local(&mut self, scope: ScopeId, ident_node: AstNodeId) -> SymbolId {
        let name = self.ast.node_text(ident_node).to_string();
        let is_global = self.symbols.scopes[scope.0 as usize].is_module;
        let sym = SymbolId(self.next_sym);
        self.next_sym += 1;
        self.symbols.symbols.push(SymbolInfo {
            name: name.clone(),
            scope,
            is_global,
            def_span: self.ast.node(ident_node).span,
        });
        self.scope_bindings[scope.0 as usize].insert(name, sym);
        self.symbols.node_symbols.insert(ident_node, sym);
        self.pointees.declare(sym, ident_node);
        sym
    }

    fn define_synthetic(&mut self, scope: ScopeId, name: &str) -> SymbolId {
        let is_global = self.symbols.scopes[scope.0 as usize].is_module;
        let sym = SymbolId(self.next_sym);
        self.next_sym += 1;
        self.symbols.symbols.push(SymbolInfo {
            name: name.to_string(),
            scope,
            is_global,
            def_span: ByteSpan::new(0, 0),
        });
        self.scope_bindings[scope.0 as usize].insert(name.to_string(), sym);
        sym
    }

    /// Defines the parameters listed in `params`: each with its type and its node, if it was
    /// understood.
    fn define_params(
        &mut self,
        scope: ScopeId,
        params: AstNodeId,
    ) -> Vec<(SymbolId, Option<String>, Option<AstNodeId>)> {
        let ast = self.ast;
        let params = declared_params(ast, params).into_iter();
        params
            .map(|p| {
                let name = p.and_then(|p| extract_declarator_ident(ast, p, true));
                let sym = match name {
                    Some(name) => self.define_local(scope, name),
                    None => self.define_synthetic(scope, "(unnamed)"),
                };
                let ty = p.and_then(|p| extract_param_type(ast, p));
                (sym, ty, p)
            })
            .collect()
    }

    fn lookup(&self, start_scope: ScopeId, name: &str) -> Option<SymbolId> {
        let mut cur = Some(start_scope);
        while let Some(s) = cur {
            if let Some(&sym) = self.scope_bindings[s.0 as usize].get(name) {
                return Some(sym);
            }
            cur = self.symbols.scopes[s.0 as usize].parent;
        }
        None
    }

    /// The local variable that `name` means in `scope`.
    fn local(&self, scope: ScopeId, name: &str) -> Option<SymbolId> {
        let sym = self.lookup(scope, name)?;
        (!self.symbols.symbol(sym).is_global).then_some(sym)
    }

    /// Lets `name` mean `sym` in `scope`.
    fn bind(&mut self, scope: ScopeId, name: &str, sym: SymbolId) {
        self.scope_bindings[scope.0 as usize].insert(name.to_string(), sym);
    }

    fn resolve_use(&mut self, scope: ScopeId, ident_node: AstNodeId) -> Option<SymbolId> {
        let name = self.ast.node_text(ident_node);
        if let Some(sym) = self.lookup(scope, name) {
            self.symbols.node_symbols.insert(ident_node, sym);
            return Some(sym);
        }
        None
    }
}

// =============================================================================
// CFG Builder
// =============================================================================

/// What happens when a scope is left, however that is.
#[derive(Clone)]
enum ScopeEnd {
    /// The destructor of a variable runs.
    Destroy(SymbolId, String),
    /// The element that a loop variable refers to has what was written to the variable.
    Store { to: Lval, from: Lval },
}

struct LoopTarget {
    continue_bb: BasicBlockId,
    break_bb: BasicBlockId,
    raii_depth: usize,
}

struct TryTarget {
    catch_bbs: Vec<BasicBlockId>,
    raii_depth: usize,
}

struct CppCfgInit<'a, 't> {
    ast: &'a NormalizedAst,
    file_id: FileId,
    callable: CallableId,
    name: Option<String>,
    origin: OriginSpan,
    origin_ast: Option<AstNodeId>,
    params: Vec<SymbolId>,
    cur_scope: ScopeId,
    this_sym: Option<SymbolId>,
    class_name: Option<String>,
    class_fields: FxHashSet<String>,
    class_methods: FxHashSet<String>,
    ns_stack: &'t [String],
    base_using_ns: &'t [String],
    var_types: FxHashMap<SymbolId, String>,
    global_var_types: &'t FxHashMap<String, String>,
    known_types: &'t CppProjectTypes,
    reference_params: std::collections::BTreeSet<SymbolId>,
}

struct CppCfgBuilder<'a, 'r, 'i, 't> {
    ast: &'a NormalizedAst,
    file_id: FileId,
    callable: CallableId,
    name: Option<String>,
    origin: OriginSpan,
    origin_ast: Option<AstNodeId>,
    params: Vec<SymbolId>,
    cur_scope: ScopeId,
    this_sym: Option<SymbolId>,
    class_name: Option<String>,
    class_fields: FxHashSet<String>,
    class_methods: FxHashSet<String>,
    ns_stack: &'t [String],
    base_using_ns: &'t [String],
    var_types: FxHashMap<SymbolId, String>,
    global_var_types: &'t FxHashMap<String, String>,
    known_types: &'t CppProjectTypes,
    resolver: &'r mut CppSymbolResolver<'a>,
    incomplete: &'i mut Vec<IncompleteSiteKey>,

    blocks: Vec<BasicBlock>,
    edges: Vec<(BasicBlockId, BasicBlockId, EdgeKind)>,
    terminated: Vec<bool>,
    cur_bb: BasicBlockId,
    next_instr: u32,
    next_temp: u32,

    /// Stack of lexical scopes holding `(local_var, class_type)` for LIFO RAII destructors.
    scope_ends: Vec<Vec<ScopeEnd>>,
    loop_stack: Vec<LoopTarget>,
    try_stack: Vec<TryTarget>,
    labels: BTreeMap<String, BasicBlockId>,
    pending_gotos: Vec<(BasicBlockId, String, OriginSpan)>,

    call_arg_types: FxHashMap<IlNodeId, Vec<Option<String>>>,
    call_receiver_types: FxHashMap<IlNodeId, String>,
    call_kind: FxHashMap<IlNodeId, CppCallKind>,
    local_using_ns: Vec<String>,
    local_using_decls: Vec<String>,
    written_through: std::collections::BTreeSet<SymbolId>,
    unreached: Vec<ByteSpan>,
    /// See [`Nesting::copied`].
    copied: BTreeMap<SymbolId, Lval>,
    /// See [`Nesting::parted`].
    parted: BTreeMap<SymbolId, ByteSpan>,
    /// The lambdas in the function, each after the one it is in.
    lambdas: Vec<(FunctionCfg, CppCallableMeta)>,
    /// The classes defined in the function or its lambdas. Their methods see no variable of it.
    local_classes: Vec<AstNodeId>,
}

/// What a lambda captures.
struct Captured {
    /// The `this` of the lambda.
    this_sym: Option<SymbolId>,
    /// Its [`Nesting::parted`].
    parted: BTreeMap<SymbolId, ByteSpan>,
}

impl<'a, 'r, 'i, 't> CppCfgBuilder<'a, 'r, 'i, 't> {
    fn new(
        init: CppCfgInit<'a, 't>,
        resolver: &'r mut CppSymbolResolver<'a>,
        incomplete: &'i mut Vec<IncompleteSiteKey>,
    ) -> Self {
        let entry = BasicBlock {
            id: BasicBlockId(0),
            instrs: Vec::new(),
            terminator: Terminator::Unreachable,
        };
        Self {
            ast: init.ast,
            file_id: init.file_id,
            callable: init.callable,
            name: init.name,
            origin: init.origin,
            origin_ast: init.origin_ast,
            params: init.params,
            cur_scope: init.cur_scope,
            this_sym: init.this_sym,
            class_name: init.class_name,
            class_fields: init.class_fields,
            class_methods: init.class_methods,
            ns_stack: init.ns_stack,
            base_using_ns: init.base_using_ns,
            var_types: init.var_types,
            global_var_types: init.global_var_types,
            known_types: init.known_types,
            resolver,
            incomplete,
            blocks: vec![entry],
            edges: Vec::new(),
            terminated: vec![false],
            cur_bb: BasicBlockId(0),
            next_instr: 0,
            next_temp: 0,
            scope_ends: Vec::new(),
            loop_stack: Vec::new(),
            try_stack: Vec::new(),
            labels: BTreeMap::new(),
            pending_gotos: Vec::new(),
            call_arg_types: FxHashMap::default(),
            call_receiver_types: FxHashMap::default(),
            call_kind: FxHashMap::default(),
            local_using_ns: Vec::new(),
            local_using_decls: Vec::new(),
            written_through: init.reference_params,
            unreached: Vec::new(),
            copied: BTreeMap::new(),
            parted: BTreeMap::new(),
            lambdas: Vec::new(),
            local_classes: Vec::new(),
        }
    }

    /// Gives the parameters that may be left out of a call their default values.
    fn assign_defaults(&mut self, params: AstNodeId) {
        let ast = self.ast;
        for &param in ast.child_ids(params) {
            let (Some(name), Some(default)) = (
                extract_declarator_ident(ast, param, true),
                declaration_parts(ast, param).last(),
            ) else {
                continue;
            };
            let is_default = ast.node(default).span.start >= ast.node(name).span.end;
            if !is_default || ast.node(default).kind == AstNodeKind::Literal {
                continue;
            }
            let origin = ast.origin_span(param);
            let assign = self.new_block();
            let rest = self.new_block();
            let is_left_out = Rval::new(None, origin, RvalKind::Literal);
            self.emit_branch(is_left_out, assign, rest);
            self.cur_bb = assign;
            let src = self.lower_expr(default);
            if let Some(dst) = self.lower_lval(name) {
                let kind = IlInstrKind::Assign { dst, src };
                self.push_instr_flags(None, origin, false, true, kind);
            }
            self.emit_jump(rest, EdgeKind::Normal);
            self.cur_bb = rest;
        }
    }

    /// Lowers a lambda and its creation, and returns its value.
    fn lower_lambda(&mut self, id: AstNodeId) -> Rval {
        let ast = self.ast;
        let origin = ast.origin_span(id);
        let kids = ast.child_ids(id);
        let &[_, .., body] = kids else {
            return Rval::new(Some(id), origin, RvalKind::Literal);
        };
        // The lambda sees its copies before the variables around it. They belong to this
        // function, which sets them when it creates the lambda.
        let copies = self.resolver.push_scope(Some(self.cur_scope), false, None);
        let mut types = self.var_types.clone();
        let captured = self.capture(id, copies, &mut types);

        let callable = self.resolver.next_callable();
        let scope = self
            .resolver
            .push_scope(Some(copies), false, Some(callable));
        let declarator = kids
            .iter()
            .find(|&&kid| ast.node(kid).detail == AstNodeDetail::Container(ContainerKind::DeclFn));
        let params = declarator.and_then(|&declarator| {
            let mut parts = ast.child_ids(declarator).iter().copied();
            parts.find(|&part| ast.node(part).kind == AstNodeKind::Parameters)
        });
        let list = params;
        let params = params.map(|params| self.resolver.define_params(scope, params));
        let params = params.unwrap_or_default();
        let mut reference_params = std::collections::BTreeSet::new();
        for (sym, ty, param) in &params {
            types.extend(ty.clone().map(|ty| (*sym, ty)));
            if param.is_some_and(|param| is_reference_declarator(ast, param)) {
                reference_params.insert(*sym);
            }
        }
        let using_namespaces = [self.base_using_ns, &self.local_using_ns].concat();
        let mut builder = CppCfgBuilder::new(
            CppCfgInit {
                ast,
                file_id: self.file_id,
                callable,
                name: None,
                origin,
                origin_ast: Some(id),
                params: params.iter().map(|&(sym, ..)| sym).collect(),
                cur_scope: scope,
                this_sym: captured.this_sym,
                class_name: self.class_name.clone(),
                class_fields: self.class_fields.clone(),
                class_methods: self.class_methods.clone(),
                ns_stack: self.ns_stack,
                base_using_ns: &using_namespaces,
                var_types: types,
                global_var_types: self.global_var_types,
                known_types: self.known_types,
                reference_params,
            },
            self.resolver,
            self.incomplete,
        );
        builder.parted = captured.parted;
        if let Some(list) = list {
            builder.assign_defaults(list);
        }
        builder.lower_block_stmts(ast.child_ids(body), true);
        let built = builder.finish();
        let meta = CppCallableMeta {
            namespace: self.ns_stack.join("::"),
            class_name: self.class_name.clone(),
            param_types: params
                .into_iter()
                .map(|(_, ty, _)| ty.unwrap_or_default())
                .collect(),
            using_namespaces: [using_namespaces, built.local_using_ns].concat(),
            using_decls: [self.local_using_decls.clone(), built.local_using_decls].concat(),
            call_arg_types: built.call_arg_types,
            call_receiver_types: built.call_receiver_types,
            call_kind: built.call_kind,
            ..CppCallableMeta::default()
        };
        self.lambdas.push((built.cfg, meta));
        self.lambdas.extend(built.lambdas);
        self.local_classes.extend(built.local_classes);

        let dst = Lval::temp(self.fresh_temp(), Some(id), origin);
        let kind = IlInstrKind::inner_function(dst.clone(), id, false);
        self.push_instr_flags(Some(id), origin, false, true, kind);
        Rval::new(Some(id), origin, RvalKind::Var(dst))
    }

    /// Lowers what `lambda` captures: binds each name in the scope `copies`, to the variable itself
    /// or to a copy of its value.
    fn capture(
        &mut self,
        lambda: AstNodeId,
        copies: ScopeId,
        types: &mut FxHashMap<SymbolId, String>,
    ) -> Captured {
        let ast = self.ast;
        let mut captured = Captured {
            this_sym: self.this_sym,
            parted: BTreeMap::new(),
        };
        let &[list, .., body] = ast.child_ids(lambda) else {
            return captured;
        };
        let mut by_value = false;
        for &item in ast.child_ids(list) {
            let origin = ast.origin_span(item);
            let mark = match ast.node(item).detail {
                AstNodeDetail::Container(ContainerKind::DeclPointer) => {
                    ast.node_text(item).chars().next()
                }
                _ => None,
            };
            let named = match (mark, ast.child_ids(item)) {
                (Some(_), &[named, ..]) => named,
                _ => item,
            };
            let text = ast.node_text(named).trim();
            match (ast.node(named).kind, ast.child_ids(named)) {
                (AstNodeKind::Identifier, _) if text == "this" => {
                    if let (Some('*'), Some(this)) = (mark, self.this_sym) {
                        let value =
                            Rval::new(None, origin, RvalKind::Var(Lval::local(this, None, origin)));
                        captured.this_sym = Some(self.copy_capture(copies, text, value, types));
                    }
                }
                (AstNodeKind::Identifier, _) => {
                    if self.resolver.local(self.cur_scope, text).is_some() {
                        let value = self.lower_expr(named);
                        let by_reference = mark == Some('&');
                        self.capture_value(
                            (lambda, copies),
                            text,
                            (named, value),
                            by_reference,
                            types,
                            &mut captured,
                        );
                    }
                }
                // `[y = value]`
                (_, &[name, node]) => {
                    let ty = self.infer_expr_type(node);
                    let value = self.lower_expr(node);
                    let name = ast.node_text(name).trim();
                    let by_reference = text.starts_with('&');
                    let sym = self.capture_value(
                        (lambda, copies),
                        name,
                        (node, value),
                        by_reference,
                        types,
                        &mut captured,
                    );
                    types.extend(ty.map(|ty| (sym, ty)));
                }
                _ => by_value |= text == "=",
            }
        }
        if by_value {
            let mut pending = vec![body];
            while let Some(node) = pending.pop() {
                pending.extend(ast.child_ids(node).iter().rev());
                let name = ast.node_text(node).trim();
                if ast.node(node).kind == AstNodeKind::Identifier
                    && !self.resolver.scope_bindings[copies.0 as usize].contains_key(name)
                    && let Some(sym) = self.resolver.local(self.cur_scope, name)
                {
                    let origin = ast.origin_span(list);
                    let value =
                        Rval::new(None, origin, RvalKind::Var(Lval::local(sym, None, origin)));
                    self.capture_value(
                        (lambda, copies),
                        name,
                        (node, value),
                        false,
                        types,
                        &mut captured,
                    );
                }
            }
        }
        captured
    }

    /// Binds `name` in the scope `copies` of `lambda` to `value`, which `node` stands for.
    ///
    /// A copy of a pointer points to the same object, so the lambda shares it with the function
    /// around it. If one of the two comes to point to something else, or if it is not known
    /// whether this is a pointer, each has its own variable. What is written to the object they
    /// may have in common is then followed out of a lambda that cannot change its copy, and
    /// reported as not followed otherwise.
    fn capture_value(
        &mut self,
        (lambda, copies): (AstNodeId, ScopeId),
        name: &str,
        (node, value): (AstNodeId, Rval),
        by_reference: bool,
        types: &mut FxHashMap<SymbolId, String>,
        captured: &mut Captured,
    ) -> SymbolId {
        let function = function_around(self.ast, lambda);
        let is_pointer = match by_reference {
            true => None,
            false => self.is_pointer_in(function, lambda, name, node),
        };
        let named = value.origin_ast.map(|node| self.ast.node_text(node).trim());
        let outer = named.unwrap_or(name);
        let place = match &value.kind {
            RvalKind::Var(lval) if matches!(lval.base, VarBase::Local(_)) => Some(lval.clone()),
            _ => None,
        };
        if let Some(place) = &place
            && (by_reference
                || is_pointer == Some(true)
                    && !parts_with_copy(self.ast, (function, outer), (lambda, name)))
        {
            if let (VarBase::Local(sym), []) = (place.base, &place.offsets[..]) {
                self.resolver.bind(copies, name, sym);
                return sym;
            }
            let alias = self.resolver.define_synthetic(copies, name);
            self.resolver.aliases.insert(alias, place.clone());
            return alias;
        }
        let may_point = is_pointer != Some(false);
        let origin = value.origin.range;
        let source = place.as_ref().and_then(|place| match place.base {
            VarBase::Local(sym) => Some(sym),
            _ => None,
        });
        let copy = self.copy_capture(copies, name, value, types);
        if may_point {
            match place {
                Some(place) if !by_reference && !is_mutable(self.ast, lambda) => {
                    self.copied.insert(copy, place);
                }
                _ => {
                    captured.parted.insert(copy, origin);
                }
            }
            if let Some(source) = source {
                self.parted.entry(source).or_insert(origin);
            }
        }
        copy
    }

    /// Whether `node`, which a lambda in `function` captures as `name`, is a pointer. `None` if
    /// that is not known: what has an operator `->` may be a smart pointer or an iterator, but
    /// also hold the object itself. With `auto` in place of a type, the use decides.
    fn is_pointer_in(
        &mut self,
        function: AstNodeId,
        lambda: AstNodeId,
        name: &str,
        node: AstNodeId,
    ) -> Option<bool> {
        let ast = self.ast;
        if self.resolver.pointers.as_ref().map(|(of, _)| *of) != Some(function) {
            self.resolver.pointers = Some((function, pointer_names(ast, function)));
        }
        let names = &self.resolver.pointers.as_ref().expect("set above").1;
        let source = ast.node_text(node).trim();
        if names.arrays.contains(name) || names.arrays.contains(source) {
            return Some(false);
        }
        // A lambda that is not `mutable` cannot change its own copies, only what they point to.
        if !is_mutable(ast, lambda) && writes_part_of(ast, lambda, name) {
            return Some(true);
        }
        let is_used = names.pointers.contains(name) || names.pointers.contains(source);
        match self.infer_expr_type(node).as_deref() {
            Some("auto") | None => is_used.then_some(true),
            Some(ty) => match self.is_value_type(ty) {
                // A class of the project may have an operator `->`.
                Some(true) if is_used => None,
                is_value => is_value.map(|is_value| !is_value),
            },
        }
    }

    /// Whether a copy of a `ty` is another object. A copy of a pointer is not. `None` if the type
    /// is not known.
    fn is_value_type(&self, ty: &str) -> Option<bool> {
        if ty.ends_with('*') {
            return Some(false);
        }
        (is_scalar_type(ty) || self.is_class_in_scope(ty)).then_some(true)
    }

    /// Whether `ty`, or what it points to, is a class of the project.
    fn is_class_in_scope(&self, ty: &str) -> bool {
        let using = [self.base_using_ns, &self.local_using_ns].concat();
        self.known_types
            .is_known_class_in_scope(ty, self.ns_stack, &using)
    }

    fn copy_capture(
        &mut self,
        copies: ScopeId,
        name: &str,
        value: Rval,
        types: &mut FxHashMap<SymbolId, String>,
    ) -> SymbolId {
        let copy = self.resolver.define_synthetic(copies, name);
        if let RvalKind::Var(Lval {
            base: VarBase::Local(sym),
            offsets,
            ..
        }) = &value.kind
            && offsets.is_empty()
            && let Some(ty) = types.get(sym).cloned()
        {
            types.insert(copy, ty);
        }
        let origin = value.origin;
        let dst = Lval::local(copy, None, origin);
        self.push_instr_flags(
            None,
            origin,
            false,
            true,
            IlInstrKind::Assign { dst, src: value },
        );
        copy
    }

    fn new_block(&mut self) -> BasicBlockId {
        let id = BasicBlockId(self.blocks.len() as u32);
        self.blocks.push(BasicBlock {
            id,
            instrs: Vec::new(),
            terminator: Terminator::Unreachable,
        });
        self.terminated.push(false);
        id
    }

    fn fresh_temp(&mut self) -> TempId {
        let id = TempId(self.next_temp);
        self.next_temp += 1;
        id
    }

    fn push_instr(
        &mut self,
        origin_ast: Option<AstNodeId>,
        origin: OriginSpan,
        kind: IlInstrKind,
    ) -> IlNodeId {
        self.push_instr_flags(origin_ast, origin, true, false, kind)
    }

    fn push_instr_flags(
        &mut self,
        origin_ast: Option<AstNodeId>,
        origin: OriginSpan,
        is_statement_step: bool,
        is_synthetic: bool,
        kind: IlInstrKind,
    ) -> IlNodeId {
        let id = IlNodeId(self.next_instr);
        self.next_instr += 1;
        self.blocks[self.cur_bb.0 as usize].instrs.push(IlInstr {
            id,
            origin_ast,
            origin,
            is_statement_step,
            is_synthetic,
            kind,
        });
        id
    }

    #[inline]
    fn bb_is_terminated(&self, bb: BasicBlockId) -> bool {
        self.terminated[bb.0 as usize]
    }

    fn emit_jump(&mut self, target: BasicBlockId, kind: EdgeKind) {
        let idx = self.cur_bb.0 as usize;
        if !self.terminated[idx] {
            self.blocks[idx].terminator = Terminator::Goto(target);
            self.edges.push((self.cur_bb, target, kind));
            self.terminated[idx] = true;
        }
    }

    fn emit_branch(&mut self, cond: Rval, then_bb: BasicBlockId, else_bb: BasicBlockId) {
        let idx = self.cur_bb.0 as usize;
        if !self.terminated[idx] {
            self.blocks[idx].terminator = Terminator::Branch {
                cond: Box::new(cond),
                then_bb,
                else_bb,
            };
            self.edges
                .push((self.cur_bb, then_bb, EdgeKind::BranchTrue));
            self.edges
                .push((self.cur_bb, else_bb, EdgeKind::BranchFalse));
            self.terminated[idx] = true;
        }
    }

    fn emit_return(&mut self, val: Option<Rval>) {
        let idx = self.cur_bb.0 as usize;
        if !self.terminated[idx] {
            self.blocks[idx].terminator = Terminator::Return(val.map(Box::new));
            self.terminated[idx] = true;
        }
    }

    fn emit_unreachable(&mut self) {
        let idx = self.cur_bb.0 as usize;
        self.blocks[idx].terminator = Terminator::Unreachable;
        self.terminated[idx] = true;
    }

    fn end_scopes_down_to(&mut self, target_depth: usize, origin: OriginSpan) {
        // In reverse order across the active scopes down to `target_depth`.
        let scopes = self.scope_ends.iter().skip(target_depth).rev();
        let ends: Vec<ScopeEnd> = scopes.flat_map(|s| s.iter().rev().cloned()).collect();
        for end in ends {
            let (sym, cls_ty) = match end {
                ScopeEnd::Destroy(sym, cls_ty) => (sym, cls_ty),
                ScopeEnd::Store { to, from } => {
                    let (origin_ast, origin) = (from.origin_ast, from.origin);
                    let src = Rval::new(origin_ast, origin, RvalKind::Var(from));
                    let store = IlInstrKind::Assign { dst: to, src };
                    self.push_instr_flags(None, origin, false, true, store);
                    continue;
                }
            };
            let short = short_cpp_name(&cls_ty);
            let dtor_name = format!("{cls_ty}::~{short}");
            let recv_lv = Lval::local(sym, None, origin);
            let recv_rv = Rval::new(None, origin, RvalKind::Var(recv_lv));
            let instr_id = self.push_instr_flags(
                None,
                origin,
                false,
                true,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: None,
                    callee: CallTarget::Direct {
                        name: dtor_name,
                        origin_ast: None,
                        origin,
                    },
                    receiver: Some(recv_rv),
                    args: Vec::new(),
                    kwargs: Vec::new(),
                })),
            );
            self.call_receiver_types.insert(instr_id, cls_ty);
            self.call_kind.insert(instr_id, CppCallKind::Dtor);
        }
    }

    fn lower_member_initializers(&mut self, init_list_id: AstNodeId) {
        let Some(this_sym) = self.this_sym else {
            return;
        };
        let kids = self.ast.child_ids(init_list_id).to_vec();
        for init in kids {
            let ik = self.ast.child_ids(init).to_vec();
            if ik.len() < 2 {
                continue;
            }
            let field_name = self.ast.node_text(ik[0]).trim().to_string();
            let val_rv = self.lower_expr(ik[1]);
            let origin = self.ast.origin_span(init);
            let mut lv = Lval::local(this_sym, Some(ik[0]), origin);
            lv.offsets.push(LvalOffset::Field(field_name));
            self.push_instr(
                Some(init),
                origin,
                IlInstrKind::Assign {
                    dst: lv,
                    src: val_rv,
                },
            );
        }
    }

    fn lower_block_stmts(&mut self, stmts: &[AstNodeId], push_scope: bool) {
        let prev_scope = self.cur_scope;
        let saved_depth = self.scope_ends.len();
        if push_scope {
            self.cur_scope = self
                .resolver
                .push_scope(Some(prev_scope), false, Some(self.callable));
            self.scope_ends.push(Vec::new());
        }
        for &stmt in stmts {
            if self.bb_is_terminated(self.cur_bb) {
                // Still allow labeled statements inside dead code to become reachable via goto.
                if self.ast.node(stmt).kind == AstNodeKind::Label {
                    self.lower_stmt(stmt);
                } else if !crate::c_cfg::contains_label(self.ast, stmt) {
                    self.unreached.push(self.ast.node(stmt).span);
                }
                continue;
            }
            self.lower_stmt(stmt);
        }
        if push_scope {
            if !self.bb_is_terminated(self.cur_bb) {
                self.end_scopes_down_to(saved_depth, self.origin);
            }
            self.scope_ends.pop();
            self.cur_scope = prev_scope;
        }
    }

    fn lower_stmt(&mut self, id: AstNodeId) {
        let node = self.ast.node(id);
        let origin = self.ast.origin_span(id);

        match node.kind {
            AstNodeKind::Block => {
                let stmts = self.ast.child_ids(id).to_vec();
                self.lower_block_stmts(&stmts, true);
            }
            AstNodeKind::ExprStmt => {
                let kids = self.ast.child_ids(id).to_vec();
                for k in kids {
                    let value = self.lower_expr(k);
                    self.lower_shift(k, value);
                }
            }
            AstNodeKind::Assign | AstNodeKind::AugAssign => {
                self.lower_assign_expr(id);
            }
            AstNodeKind::AmbiguousDeclOrCtor | AstNodeKind::Declaration => {
                self.lower_declaration(id);
            }
            AstNodeKind::Return => {
                let kids = self.ast.child_ids(id).to_vec();
                let val = kids.first().map(|&k| self.lower_expr(k));
                // Save return value in a temp before running RAII destructors so destructors
                // cannot interfere with the returned expression's evaluation order.
                let ret_val = val.map(|rv| {
                    let t = self.fresh_temp();
                    let lv = Lval::temp(t, Some(id), origin);
                    self.push_instr(
                        Some(id),
                        origin,
                        IlInstrKind::Assign {
                            dst: lv.clone(),
                            src: rv,
                        },
                    );
                    Rval::new(Some(id), origin, RvalKind::Var(lv))
                });
                self.end_scopes_down_to(0, origin);
                self.emit_return(ret_val);
            }
            AstNodeKind::Raise => {
                // C++ `throw expr;`
                let kids = self.ast.child_ids(id).to_vec();
                if let Some(&k) = kids.first() {
                    let thrown = self.lower_expr(k);
                    // Catch parameters are not bound: a thrown value leaves the analysis here.
                    self.push_instr_flags(
                        Some(id),
                        thrown.origin,
                        false,
                        true,
                        not_followed(thrown),
                    );
                }
                if let Some(try_tgt) = self.try_stack.last() {
                    let depth = try_tgt.raii_depth;
                    let first_catch = try_tgt.catch_bbs.first().copied();
                    self.end_scopes_down_to(depth, origin);
                    if let Some(cbb) = first_catch {
                        self.emit_jump(cbb, EdgeKind::Exception);
                    } else {
                        self.emit_unreachable();
                    }
                } else {
                    self.end_scopes_down_to(0, origin);
                    self.emit_return(None);
                }
            }
            AstNodeKind::Try => {
                self.lower_try_catch(id);
            }
            AstNodeKind::If => {
                self.in_new_scope(|this| this.lower_if(id));
            }
            AstNodeKind::Loop => {
                self.in_new_scope(|this| this.lower_loop(id));
            }
            AstNodeKind::Switch => {
                self.in_new_scope(|this| this.lower_switch(id));
            }
            AstNodeKind::ControlJump => match node.detail {
                AstNodeDetail::Jump(JumpKind::Break) => {
                    if let Some(lt) = self.loop_stack.last() {
                        let depth = lt.raii_depth;
                        let target = lt.break_bb;
                        self.end_scopes_down_to(depth, origin);
                        self.emit_jump(target, EdgeKind::Normal);
                    }
                }
                AstNodeDetail::Jump(JumpKind::Continue) => {
                    if let Some(lt) = self.loop_stack.last() {
                        let depth = lt.raii_depth;
                        let target = lt.continue_bb;
                        self.end_scopes_down_to(depth, origin);
                        self.emit_jump(target, EdgeKind::BackEdge);
                    }
                }
                _ => {}
            },
            AstNodeKind::Label => {
                let kids = self.ast.child_ids(id).to_vec();
                if let Some(&lbl_node) = kids.first() {
                    let lbl_name = self.ast.node_text(lbl_node).trim().to_string();
                    let bb = self.new_block();
                    if !self.bb_is_terminated(self.cur_bb) {
                        self.emit_jump(bb, EdgeKind::Normal);
                    }
                    self.cur_bb = bb;
                    self.labels.insert(lbl_name, bb);
                    for &rest in &kids[1..] {
                        self.lower_stmt(rest);
                    }
                }
            }
            AstNodeKind::Goto => {
                if let Some(&lbl_node) = self.ast.child_ids(id).first() {
                    let lbl_name = self.ast.node_text(lbl_node).trim().to_string();
                    let from_bb = self.cur_bb;
                    self.pending_gotos.push((from_bb, lbl_name, origin));
                    self.emit_unreachable();
                }
            }
            AstNodeKind::Opaque(code) => self.lower_opaque(id, code),
            AstNodeKind::Lambda => {
                self.lower_lambda(id);
            }
            AstNodeKind::ClassDef => self.local_classes.push(id),
            AstNodeKind::Import => {
                record_using_declaration(
                    self.ast,
                    id,
                    &mut self.local_using_ns,
                    &mut self.local_using_decls,
                );
            }
            _ => {
                let _ = self.lower_expr(id);
            }
        }

        // Inside an active `try` block, split a conservative exception edge after each
        // non-block statement so taint assigned BEFORE a throwing call reaches `catch`.
        if !matches!(
            node.kind,
            AstNodeKind::Block | AstNodeKind::Try | AstNodeKind::Import | AstNodeKind::Label
        ) && !self.bb_is_terminated(self.cur_bb)
            && let Some(first_catch) = self
                .try_stack
                .last()
                .and_then(|t| t.catch_bbs.first().copied())
        {
            let next_bb = self.new_block();
            self.emit_branch(
                Rval::new(None, origin, RvalKind::Literal),
                next_bb,
                first_catch,
            );
            self.cur_bb = next_bb;
        }
    }

    fn lower_try_catch(&mut self, try_id: AstNodeId) {
        let kids = self.ast.child_ids(try_id).to_vec();
        let mut try_body = None;
        let mut catches = Vec::new();
        for k in kids {
            match self.ast.node(k).kind {
                AstNodeKind::Block => try_body = Some(k),
                AstNodeKind::Except => catches.push(k),
                _ => {}
            }
        }

        let after_bb = self.new_block();
        let catch_bbs: Vec<BasicBlockId> = catches.iter().map(|_| self.new_block()).collect();

        // Conservative exception edge from try entry to every catch handler.
        if !catch_bbs.is_empty() {
            let try_bb = self.new_block();
            self.emit_branch(
                Rval::new(None, self.ast.origin_span(try_id), RvalKind::Literal),
                try_bb,
                catch_bbs[0],
            );
            self.cur_bb = try_bb;
        }

        self.try_stack.push(TryTarget {
            catch_bbs: catch_bbs.clone(),
            raii_depth: self.scope_ends.len(),
        });
        if let Some(body) = try_body {
            self.lower_block_stmts(self.ast.child_ids(body), true);
        }
        self.try_stack.pop();

        if !self.bb_is_terminated(self.cur_bb) {
            self.emit_jump(after_bb, EdgeKind::Normal);
        }

        // Chain catch handlers so multiple catch clauses remain conservatively reachable.
        for (idx, (&catch_id, &cbb)) in catches.iter().zip(catch_bbs.iter()).enumerate() {
            self.cur_bb = cbb;
            let prev_scope = self.cur_scope;
            let saved_depth = self.scope_ends.len();
            self.cur_scope = self
                .resolver
                .push_scope(Some(prev_scope), false, Some(self.callable));
            self.scope_ends.push(Vec::new());

            let ck = self.ast.child_ids(catch_id).to_vec();
            let mut cbody = None;
            for k in ck {
                match self.ast.node(k).kind {
                    AstNodeKind::Parameters => {
                        for &p in self.ast.child_ids(k) {
                            if self.ast.node(p).kind == AstNodeKind::Parameter
                                && let Some(ident) = extract_declarator_ident(self.ast, p, true)
                            {
                                let sym = self.resolver.define_local(self.cur_scope, ident);
                                if let Some(ty) = extract_param_type(self.ast, p) {
                                    self.var_types.insert(sym, ty);
                                }
                            }
                        }
                    }
                    AstNodeKind::Block => cbody = Some(k),
                    _ => {}
                }
            }
            if let Some(next_cbb) = catch_bbs.get(idx + 1).copied() {
                let body_bb = self.new_block();
                self.emit_branch(
                    Rval::new(None, self.ast.origin_span(catch_id), RvalKind::Literal),
                    body_bb,
                    next_cbb,
                );
                self.cur_bb = body_bb;
            }
            if let Some(body) = cbody {
                self.lower_block_stmts(self.ast.child_ids(body), false);
            }
            if !self.bb_is_terminated(self.cur_bb) {
                self.end_scopes_down_to(saved_depth, self.ast.origin_span(catch_id));
                self.emit_jump(after_bb, EdgeKind::Normal);
            }
            self.scope_ends.pop();
            self.cur_scope = prev_scope;
        }

        self.cur_bb = after_bb;
    }

    /// Lowers what the statement `a << b << c` or `a >> b >> c` with this `value` changes. Nothing
    /// uses the result, so the operator is one that writes to `a`, or from `a` to the others.
    fn lower_shift(&mut self, id: AstNodeId, value: Rval) {
        let ast = self.ast;
        let op = |id: AstNodeId| ast.op_text(id).trim();
        let mut first = id;
        let mut operands = Vec::new();
        while ast.node(first).kind == AstNodeKind::BinaryOp
            && op(first) == op(id)
            && let &[left, right] = ast.child_ids(first)
        {
            operands.push(right);
            first = left;
        }
        let (targets, src) = match op(id) {
            _ if operands.is_empty() => return,
            "<<" => (vec![first], value),
            ">>" => (operands, self.lower_expr(first)),
            _ => return,
        };
        for target in targets {
            if let Some(dst) = self.lower_lval(target) {
                let src = src.clone();
                let write = IlInstrKind::Assign { dst, src };
                self.push_instr(Some(id), ast.origin_span(id), write);
            }
        }
    }

    fn in_new_scope(&mut self, lower: impl FnOnce(&mut Self)) {
        let outer = self.cur_scope;
        self.cur_scope = self
            .resolver
            .push_scope(Some(outer), false, Some(self.callable));
        lower(self);
        self.cur_scope = outer;
    }

    /// Lowers the initialiser of a condition or a range-based `for`.
    fn lower_init(&mut self, init: &[AstNodeId]) {
        let ast = self.ast;
        for item in init {
            let stmts = match ast.node(*item).detail {
                AstNodeDetail::Container(ContainerKind::Other) => ast.child_ids(*item),
                _ => std::slice::from_ref(item),
            };
            stmts.iter().for_each(|&stmt| self.lower_stmt(stmt));
        }
    }

    /// Lowers what stands before the condition in `if (init; condition)`, and gives the condition.
    fn lower_condition_init(&mut self, id: AstNodeId) -> AstNodeId {
        let is_list = self.ast.node(id).detail == AstNodeDetail::Container(ContainerKind::Other);
        match self.ast.child_ids(id) {
            &[ref init @ .., value] if is_list => {
                self.lower_init(init);
                value
            }
            _ => id,
        }
    }

    /// Lowers the condition of a statement, with what it declares.
    fn lower_condition(&mut self, id: AstNodeId) -> Rval {
        let ast = self.ast;
        let value = self.lower_condition_init(id);
        if ast.node(value).kind != AstNodeKind::Declaration {
            return self.lower_expr(value);
        }
        // `if (T *p = f())` has the type, the declarator and the value side by side.
        let parts = ast.child_ids(value).iter().copied();
        let parts: Vec<_> = parts
            .filter(|&part| ast.node(part).kind != AstNodeKind::Operator)
            .collect();
        let &[ty, declarator, init] = &parts[..] else {
            return self.lower_expr(value);
        };
        let base_type = normalize_cpp_type(ast.node_text(ty));
        self.lower_initialized(value, &base_type, declarator, init);
        match self
            .lower_lval(extract_declarator_ident(ast, declarator, false).unwrap_or(declarator))
        {
            Some(place) => Rval::new(Some(value), place.origin, RvalKind::Var(place)),
            None => Rval::new(Some(value), ast.origin_span(value), RvalKind::Literal),
        }
    }

    fn lower_if(&mut self, if_id: AstNodeId) {
        let kids = self.ast.child_ids(if_id).to_vec();
        if kids.len() < 2 {
            return;
        }
        let then_bb = self.new_block();
        let has_else = kids.len() >= 3;
        let else_bb = self.new_block();
        let join_bb = if has_else { self.new_block() } else { else_bb };

        self.lower_branch(kids[0], then_bb, else_bb);

        self.cur_bb = then_bb;
        self.lower_stmt(kids[1]);
        if !self.bb_is_terminated(self.cur_bb) {
            self.emit_jump(join_bb, EdgeKind::Normal);
        }

        if has_else {
            self.cur_bb = else_bb;
            let else_node = kids[2];
            if self.ast.node(else_node).kind == AstNodeKind::Else {
                for &ek in self.ast.child_ids(else_node).to_vec().iter() {
                    self.lower_stmt(ek);
                }
            } else {
                self.lower_stmt(else_node);
            }
            if !self.bb_is_terminated(self.cur_bb) {
                self.emit_jump(join_bb, EdgeKind::Normal);
            }
        }

        self.cur_bb = join_bb;
    }

    fn lower_loop(&mut self, loop_id: AstNodeId) {
        let detail = self.ast.node(loop_id).detail;
        let kids = self.ast.child_ids(loop_id).to_vec();
        let saved_depth = self.scope_ends.len();

        match detail {
            AstNodeDetail::Loop(LoopKind::While) if kids.len() >= 2 => {
                let cond_bb = self.new_block();
                let body_bb = self.new_block();
                let exit_bb = self.new_block();
                self.emit_jump(cond_bb, EdgeKind::Normal);

                self.cur_bb = cond_bb;
                self.lower_branch(kids[0], body_bb, exit_bb);

                self.loop_stack.push(LoopTarget {
                    continue_bb: cond_bb,
                    break_bb: exit_bb,
                    raii_depth: saved_depth,
                });
                self.cur_bb = body_bb;
                self.lower_stmt(kids[1]);
                if !self.bb_is_terminated(self.cur_bb) {
                    self.emit_jump(cond_bb, EdgeKind::BackEdge);
                }
                self.loop_stack.pop();
                self.cur_bb = exit_bb;
            }
            AstNodeDetail::Loop(LoopKind::DoWhile) if kids.len() >= 2 => {
                let body_bb = self.new_block();
                let cond_bb = self.new_block();
                let exit_bb = self.new_block();
                self.emit_jump(body_bb, EdgeKind::Normal);

                self.loop_stack.push(LoopTarget {
                    continue_bb: cond_bb,
                    break_bb: exit_bb,
                    raii_depth: saved_depth,
                });
                self.cur_bb = body_bb;
                self.lower_stmt(kids[0]);
                if !self.bb_is_terminated(self.cur_bb) {
                    self.emit_jump(cond_bb, EdgeKind::Normal);
                }
                self.loop_stack.pop();

                self.cur_bb = cond_bb;
                self.lower_branch(kids[1], body_bb, exit_bb);
                self.cur_bb = exit_bb;
            }
            AstNodeDetail::Loop(LoopKind::For)
                if kids.len() == 4 && !is_range_loop(self.ast, &kids) =>
            {
                // Standard 4-slot C/C++ `for (init; cond; update) body`.
                if self.ast.node(kids[0]).kind != AstNodeKind::ControlJump {
                    self.lower_stmt(kids[0]);
                }
                let cond_bb = self.new_block();
                let body_bb = self.new_block();
                let upd_bb = self.new_block();
                let exit_bb = self.new_block();
                self.emit_jump(cond_bb, EdgeKind::Normal);

                self.cur_bb = cond_bb;
                if self.ast.node(kids[1]).kind != AstNodeKind::ControlJump {
                    self.lower_branch(kids[1], body_bb, exit_bb);
                } else {
                    self.emit_jump(body_bb, EdgeKind::Normal);
                }

                self.loop_stack.push(LoopTarget {
                    continue_bb: upd_bb,
                    break_bb: exit_bb,
                    raii_depth: saved_depth,
                });
                self.cur_bb = body_bb;
                if self.ast.node(kids[3]).kind != AstNodeKind::ControlJump {
                    self.lower_stmt(kids[3]);
                }
                if !self.bb_is_terminated(self.cur_bb) {
                    self.emit_jump(upd_bb, EdgeKind::Normal);
                }
                self.loop_stack.pop();

                self.cur_bb = upd_bb;
                if self.ast.node(kids[2]).kind != AstNodeKind::ControlJump {
                    let _ = self.lower_expr(kids[2]);
                }
                self.emit_jump(cond_bb, EdgeKind::BackEdge);
                self.cur_bb = exit_bb;
            }
            _ => {
                // Range-for (`for (auto &x : container) body`).
                let (init, &[type_id, decl_id, right_id, body_id]) =
                    kids.split_at(kids.len().saturating_sub(4))
                else {
                    return;
                };
                self.lower_init(init);
                let right_rv = self.lower_expr(right_id);
                let cond_bb = self.new_block();
                let body_bb = self.new_block();
                let exit_bb = self.new_block();
                self.emit_jump(cond_bb, EdgeKind::Normal);
                self.cur_bb = cond_bb;
                self.emit_branch(
                    Rval::new(None, self.ast.origin_span(loop_id), RvalKind::Literal),
                    body_bb,
                    exit_bb,
                );
                self.loop_stack.push(LoopTarget {
                    continue_bb: cond_bb,
                    break_bb: exit_bb,
                    raii_depth: saved_depth,
                });
                self.cur_bb = body_bb;
                let is_changeable = is_reference_declarator(self.ast, decl_id)
                    && !(self.ast.node_text(decl_id).starts_with('&')
                        && is_const(self.ast, type_id, decl_id));
                let mut element = right_rv.clone();
                let mut place = None;
                if let RvalKind::Var(lval) = &mut element.kind {
                    lval.offsets.push(LvalOffset::DynamicIndex);
                    place = Some(lval.clone());
                    if !is_changeable {
                        // A class may keep its elements in a field.
                        let either =
                            RvalKind::Binary(Box::new(right_rv.clone()), Box::new(element));
                        element = Rval::new(right_rv.origin_ast, right_rv.origin, either);
                    }
                }
                let element_type = normalize_cpp_type(self.ast.node_text(type_id));
                let element_type = full_decl_type(&element_type, self.ast, decl_id);
                let names = declared_idents(self.ast, decl_id);
                let receiver_type = match strip_ptr(&element_type) {
                    // The names of `auto &[a, b]` have other types.
                    _ if names.len() != 1 => None,
                    "auto" => self.element_type_of(right_id),
                    _ => Some(element_type.clone()),
                };
                let receiver_type = receiver_type.filter(|ty| self.is_class_in_scope(ty));
                let mut written = Vec::new();
                for ident in names {
                    let sym = self.resolver.define_local(self.cur_scope, ident);
                    let elem_lv = Lval::local(sym, Some(ident), self.ast.origin_span(ident));
                    let name = self.ast.node_text(ident);
                    if let Some(place) = &place
                        && (is_changeable || writes_through(self.ast, body_id, name))
                    {
                        written.push(ScopeEnd::Store {
                            to: place.clone(),
                            from: elem_lv.clone(),
                        });
                    } else if self.is_value_type(&element_type) != Some(true) {
                        self.parted.insert(sym, elem_lv.origin.range);
                    }
                    if let Some(ty) = &receiver_type {
                        self.resolver.element_types.insert(sym, ty.clone());
                    }
                    self.push_instr(
                        Some(loop_id),
                        self.ast.origin_span(loop_id),
                        IlInstrKind::Assign {
                            dst: elem_lv,
                            src: element.clone(),
                        },
                    );
                }
                self.scope_ends.push(written);
                self.lower_stmt(body_id);
                if !self.bb_is_terminated(self.cur_bb) {
                    self.end_scopes_down_to(saved_depth, self.ast.origin_span(loop_id));
                    self.emit_jump(cond_bb, EdgeKind::BackEdge);
                }
                self.scope_ends.pop();
                self.loop_stack.pop();
                self.cur_bb = exit_bb;
            }
        }
    }

    fn lower_switch(&mut self, sw_id: AstNodeId) {
        let kids = self.ast.child_ids(sw_id).to_vec();
        if kids.len() < 2 {
            return;
        }
        let _ = self.lower_condition(kids[0]);
        let body = kids[1];
        let exit_bb = self.new_block();
        let saved_depth = self.scope_ends.len();

        let case_nodes: Vec<AstNodeId> = self.ast.child_ids(body).to_vec();
        let case_bbs: Vec<BasicBlockId> = case_nodes.iter().map(|_| self.new_block()).collect();
        if case_bbs.is_empty() {
            self.emit_jump(exit_bb, EdgeKind::Normal);
        } else {
            // Dispatch conservatively from the switch header to EVERY `case`/`default` block
            // so cases after an earlier `break;` remain reachable in the CFG.
            for (i, &cbb) in case_bbs.iter().enumerate() {
                let next_dispatch = if i + 1 < case_bbs.len() {
                    self.new_block()
                } else {
                    exit_bb
                };
                self.emit_branch(
                    Rval::new(None, self.ast.origin_span(sw_id), RvalKind::Literal),
                    cbb,
                    next_dispatch,
                );
                if i + 1 < case_bbs.len() {
                    self.cur_bb = next_dispatch;
                }
            }
        }

        self.loop_stack.push(LoopTarget {
            continue_bb: exit_bb,
            break_bb: exit_bb,
            raii_depth: saved_depth,
        });
        for (idx, (&cid, &cbb)) in case_nodes.iter().zip(case_bbs.iter()).enumerate() {
            self.cur_bb = cbb;
            let c_kids = self.ast.child_ids(cid).to_vec();
            let start = if self.ast.node(cid).detail == AstNodeDetail::Clause(ClauseKind::Case) {
                1
            } else {
                0
            };
            for &st in &c_kids[start.min(c_kids.len())..] {
                if !self.bb_is_terminated(self.cur_bb) {
                    self.lower_stmt(st);
                }
            }
            if !self.bb_is_terminated(self.cur_bb) {
                let next_bb = case_bbs.get(idx + 1).copied().unwrap_or(exit_bb);
                self.emit_jump(next_bb, EdgeKind::Normal);
            }
        }
        self.loop_stack.pop();
        self.cur_bb = exit_bb;
    }

    /// Lowers the declared variable `item` as the call of a constructor of `type_node`. `false` if
    /// it is not known to be one.
    fn lower_constructed(&mut self, type_node: AstNodeId, item: AstNodeId) -> bool {
        let ast = self.ast;
        let origin = ast.origin_span(item);
        let norm_owned = normalize_cpp_type(ast.node_text(type_node));
        let norm_type = strip_template_args(&norm_owned);
        let (Some(ident_node), arg_exprs) = extract_ctor_var_and_args(ast, item) else {
            return false;
        };
        let Some(declarator) = without_value(ast, item) else {
            return false;
        };
        let var_type = full_decl_type(&norm_owned, ast, declarator);
        // `T &r{x}` only gives the object `x` another name.
        let is_alias = is_reference_declarator(ast, declarator)
            && matches!(arg_exprs[..], [arg] if self.infer_expr_type(arg).as_ref() == Some(&norm_owned));
        if is_alias || strip_array_levels(&var_type, ast, declarator).ends_with('*') {
            return false;
        }

        let is_proto = is_fn_proto(ast, item);
        let mut is_guess = is_proto && !arg_exprs.iter().any(|&arg| self.is_value(arg));
        let params = arg_exprs.iter().filter_map(|&arg| ast.node(arg).parent);
        for param in params.filter(|_| is_proto) {
            for &part in ast.child_ids(param).iter().skip(1) {
                match (ast.node(part).detail, ast.child_ids(part)) {
                    // The value of `x[i]` counts as `x`, but `i` may contain a call.
                    (AstNodeDetail::Container(ContainerKind::DeclArray), &[index])
                        if ast.node(index).kind != AstNodeKind::Container =>
                    {
                        self.lower_expr(index);
                    }
                    // Of `x * y` and `new U(x)`, only the first word is an argument here.
                    _ => is_guess = true,
                }
            }
        }
        if is_guess {
            let code = IncompleteCode::UnsupportedLanguageConstruct;
            let site = IncompleteSiteKey::new(origin.file, origin.range, code, None);
            self.incomplete.push(site);
        }
        let is_project_class = self.is_project_class(norm_type);
        let sym = self.resolver.define_local(self.cur_scope, ident_node);
        self.var_types.insert(sym, var_type.clone());
        let name = if is_project_class {
            format!("{norm_type}::{}", short_cpp_name(norm_type))
        } else {
            norm_type.to_string()
        };
        let callee = CallTarget::Direct {
            name,
            origin_ast: Some(type_node),
            origin: ast.origin_span(type_node),
        };
        let class = is_project_class.then_some(norm_type);
        let variable = Lval::local(sym, Some(ident_node), origin);
        let is_array =
            ast.node(declarator).detail == AstNodeDetail::Container(ContainerKind::DeclArray);
        if is_array && !arg_exprs.is_empty() {
            // The elements are constructed one by one. The value of the array is all of them
            // together with what they were made from, as an element is not told from the array.
            let mut elements = Vec::new();
            for arg in arg_exprs {
                let element = Lval::temp(self.fresh_temp(), Some(item), origin);
                let value = RvalKind::Var(element.clone());
                elements.push(Rval::new(Some(item), origin, value));
                let args = list_items(ast, arg);
                elements.extend(self.construct(item, element, callee.clone(), class, &args));
            }
            let src = Rval::new(Some(item), origin, RvalKind::Container(elements));
            let dst = variable;
            self.push_instr(Some(item), origin, IlInstrKind::Assign { dst, src });
        } else {
            self.construct(item, variable, callee, class, &arg_exprs);
        }
        if is_project_class {
            self.destroy_at_scope_end(sym, &var_type, declarator);
        }
        true
    }

    fn is_project_class(&self, name: &str) -> bool {
        let using = [self.base_using_ns, &self.local_using_ns].concat();
        self.known_types
            .is_known_class_in_scope(name, self.ns_stack, &using)
    }

    /// Whether `arg` is surely no type. `U(y)` counts as a value, even if `U` is a type.
    fn is_value(&self, arg: AstNodeId) -> bool {
        let name = self.ast.node_text(arg);
        let is_name = matches!(
            self.ast.node(arg).kind,
            AstNodeKind::Identifier | AstNodeKind::Attribute
        );
        !is_name
            || matches!(name, "this" | "nullptr" | "new")
            || self.class_fields.contains(name)
            || self.resolver.lookup(self.cur_scope, name).is_some()
    }

    fn is_type_name(&self, name: AstNodeId) -> bool {
        let text = self.ast.node_text(name);
        let is_builtin = text == "void" || text.split_whitespace().all(is_number_type_word);
        !self.is_value(name) && (is_builtin || self.is_project_class(text))
    }

    /// Whether `param` in `T x(param)` makes this the declaration of a function `x`.
    fn is_only_a_type(&self, param: AstNodeId) -> bool {
        let ast = self.ast;
        let kids = ast.child_ids(param).iter().copied();
        let (qualifiers, parts): (Vec<_>, Vec<_>) =
            kids.partition(|&kid| ast.node(kid).kind == AstNodeKind::Operator);
        let is_type = match parts[..] {
            [part] => self.is_type_read_as_value(part),
            // `U y`, `U *y`, `U[]` and `U (*)(int)`, but not `y[0]` or `g((y))`.
            [name, declarator] => {
                let text = ast.node_text(declarator);
                let starts_with = |start: &&str| text.starts_with(start);
                let is_expression = ["[", "("].iter().any(starts_with)
                    && !["[]", "(*", "(&"].iter().any(starts_with);
                self.is_type_name(name) || !self.is_value(name) && !is_expression
            }
            _ => true,
        };
        !qualifiers.is_empty() || is_type
    }

    /// Whether `value` can only be a type: `U`, `U *p`, `U[2]`, or a function like `U()` and `U(V *p)`.
    fn is_type_read_as_value(&self, value: AstNodeId) -> bool {
        let is_type = |&arg: &AstNodeId| self.is_type_read_as_value(arg);
        match (self.ast.node(value).kind, self.ast.child_ids(value)) {
            (AstNodeKind::Identifier | AstNodeKind::Attribute, _) => self.is_type_name(value),
            (AstNodeKind::BinaryOp | AstNodeKind::Subscript, &[name, ..]) => {
                self.is_type_name(name)
            }
            (AstNodeKind::Call, [callee, args @ ..]) => {
                // `U(y)` is a parameter `y`.
                let is_name =
                    matches!(args, [arg] if self.ast.node(*arg).kind == AstNodeKind::Identifier);
                self.is_type_name(*callee) && (is_name || args.iter().all(is_type))
            }
            _ => true,
        }
    }

    /// Whether the variable `item` is declared as `x(a)`, `x{a}` or `x = {a}`.
    fn is_constructor_form(&self, item: AstNodeId) -> bool {
        let ast = self.ast;
        let has = |id, kind| ast.node(id).detail == AstNodeDetail::Container(kind);
        match (ast.node(item).kind, ast.child_ids(item)) {
            (AstNodeKind::Assign, &[name, value, ..]) => {
                let between = ast.node(name).span.end as usize..ast.node(value).span.start as usize;
                has(value, ContainerKind::List) || !ast.text[between].contains('=')
            }
            (_, &[_, params]) => {
                let params = ast.child_ids(params);
                // `U(y)` next to a value is one as well.
                let is_type = |&param: &AstNodeId| self.is_only_a_type(param);
                let is_argument = |&param: &AstNodeId| {
                    let arg = ast.child_ids(param).first();
                    !is_type(&param) && arg.is_some_and(|&arg| self.is_value(arg))
                };
                has(item, ContainerKind::DeclFn)
                    && !params.is_empty()
                    && (params.iter().any(is_argument) || !params.iter().any(is_type))
            }
            _ => false,
        }
    }

    /// Constructs `dst`, declared in `item`, with `args`, whose values are returned. `class` is its
    /// class if the project defines it.
    fn construct(
        &mut self,
        item: AstNodeId,
        dst: Lval,
        callee: CallTarget,
        class: Option<&str>,
        args: &[AstNodeId],
    ) -> Vec<Rval> {
        let arg_types = args.iter().map(|&arg| self.argument_type(arg)).collect();
        let args: Vec<Rval> = args.iter().map(|&arg| self.lower_expr(arg)).collect();
        let instr_id = self.push_instr(
            Some(item),
            self.ast.origin_span(item),
            IlInstrKind::Call(Box::new(CallInstr {
                dst: Some(dst),
                callee,
                receiver: None,
                args: args.clone(),
                kwargs: Vec::new(),
            })),
        );
        self.call_arg_types.insert(instr_id, arg_types);
        if let Some(class) = class {
            self.call_receiver_types.insert(instr_id, class.to_string());
            self.call_kind.insert(instr_id, CppCallKind::Ctor);
        } else {
            self.call_kind
                .insert(instr_id, CppCallKind::FreeOrQualified);
        }
        args
    }

    /// Runs the destructor of the variable `sym`, declared as `ty` by `declarator`, when its
    /// scope ends, if it is an object of the project or an array of them.
    fn destroy_at_scope_end(&mut self, sym: SymbolId, ty: &str, declarator: AstNodeId) {
        let object_ty = strip_array_levels(ty, self.ast, declarator);
        let cls = strip_template_args(object_ty);
        if !object_ty.ends_with('*')
            && self.known_types.has_dtor_in_ns(cls, self.ns_stack)
            && let Some(scope) = self.scope_ends.last_mut()
        {
            scope.push(ScopeEnd::Destroy(sym, cls.to_string()));
        }
    }

    /// Lowers the declaration `lhs = rhs` of the statement `item`.
    fn lower_initialized(
        &mut self,
        item: AstNodeId,
        base_type: &str,
        lhs: AstNodeId,
        rhs: AstNodeId,
    ) {
        let origin = self.ast.origin_span(item);
        let decl_type = full_decl_type(base_type, self.ast, lhs);
        // A variable is visible in its own initialiser.
        let declared = extract_declarator_ident(self.ast, lhs, false)
            .map(|ident| (ident, self.resolver.define_local(self.cur_scope, ident)));
        let rhs_rv = self.lower_expr(rhs);
        if let Some((ident, sym)) = declared {
            if is_reference_declarator(self.ast, lhs) {
                self.written_through.insert(sym);
            }
            let final_ty = if base_type == "auto" {
                self.infer_expr_type(rhs).unwrap_or(decl_type)
            } else {
                decl_type
            };
            self.var_types.insert(sym, final_ty.clone());
            let lv = Lval::local(sym, Some(ident), self.ast.origin_span(ident));
            self.push_instr(
                Some(item),
                origin,
                IlInstrKind::Assign {
                    dst: lv,
                    src: rhs_rv,
                },
            );
            self.destroy_at_scope_end(sym, &final_ty, lhs);
        }
    }

    fn lower_declaration(&mut self, decl_id: AstNodeId) {
        let parts: Vec<AstNodeId> = declaration_parts(self.ast, decl_id).collect();
        let defined = parts.iter().copied();
        self.local_classes
            .extend(defined.filter(|&kid| self.ast.node(kid).kind == AstNodeKind::ClassDef));
        if parts.len() < 2 {
            return;
        }
        let base_type = normalize_cpp_type(self.ast.node_text(parts[0]));

        let may_construct = self.ast.node(decl_id).kind == AstNodeKind::AmbiguousDeclOrCtor;
        for &item in &parts[1..] {
            if may_construct
                && self.is_constructor_form(item)
                && self.lower_constructed(parts[0], item)
            {
                continue;
            }
            let item_node = self.ast.node(item);
            let decl_type = full_decl_type(&base_type, self.ast, item);

            if item_node.kind == AstNodeKind::Assign {
                let ak = self.ast.child_ids(item).to_vec();
                if ak.len() < 2 {
                    continue;
                }
                let lhs = ak[0];
                let rhs = ak[1];
                self.lower_initialized(item, &base_type, lhs, rhs);
            } else if !is_fn_proto(self.ast, item)
                && let Some(ident) = extract_declarator_ident(self.ast, item, false)
            {
                let sym = self.resolver.define_local(self.cur_scope, ident);
                self.var_types.insert(sym, decl_type.clone());
                self.destroy_at_scope_end(sym, &decl_type, item);
            }
        }
    }

    fn lower_assign_expr(&mut self, id: AstNodeId) -> Rval {
        let kids = self.ast.child_ids(id).to_vec();
        let origin = self.ast.origin_span(id);
        if kids.len() < 2 {
            // `x++` leaves the taint of `x` as it is.
            return match kids.first() {
                Some(&operand) => self.lower_expr(operand),
                None => Rval::new(Some(id), origin, RvalKind::Literal),
            };
        }
        let rhs_rv = self.lower_expr(kids[1]);
        if let (AstNodeKind::Subscript, &[_, index, ..]) =
            (self.ast.node(kids[0]).kind, self.ast.child_ids(kids[0]))
        {
            self.lower_index(index);
        }
        let ast = self.ast;
        let pointee_of = |pointer| {
            let pointer = self.lower_lval(pointer)?;
            self.resolver.pointees.of(&pointer)
        };
        let part = partly_written(ast, kids[0], kids[1], pointee_of);
        let Some(dst) = self.lower_lval(part.unwrap_or(kids[0])) else {
            self.push_instr_flags(None, origin, false, true, not_followed(rhs_rv.clone()));
            return rhs_rv;
        };
        self.written_through
            .extend(written_through(ast, kids[0], &dst));
        let is_plain = ast.node(id).kind == AstNodeKind::Assign;
        let src = if part.is_some() || !is_plain {
            joined(ast, id, &dst, rhs_rv.clone())
        } else {
            rhs_rv.clone()
        };
        // The value of `*p = v` is `v`, which is only a part of what is now in `dst`.
        let val = match part {
            Some(_) if is_plain => rhs_rv,
            _ => Rval::new(Some(id), origin, RvalKind::Var(dst.clone())),
        };
        self.push_instr(Some(id), origin, IlInstrKind::Assign { dst, src });
        val
    }

    fn is_lambda(&self) -> bool {
        let is_lambda = |id| self.ast.node(id).kind == AstNodeKind::Lambda;
        self.origin_ast.is_some_and(is_lambda)
    }

    /// Evaluates what an element is read or written with.
    fn lower_index(&mut self, index: AstNodeId) {
        let index = self.lower_expr(index);
        let at = index.origin;
        if let Some(kind) = unfollowed_index(self.is_lambda(), index) {
            self.push_instr_flags(None, at, false, true, kind);
        }
    }

    fn lower_lval(&mut self, id: AstNodeId) -> Option<Lval> {
        let node = self.ast.node(id);
        let origin = self.ast.origin_span(id);
        match node.kind {
            AstNodeKind::Identifier => {
                let text = self.ast.node_text(id).trim();
                if text == "this" {
                    return self.this_sym.map(|s| Lval::local(s, Some(id), origin));
                }
                if let Some(sym) = self.resolver.resolve_use(self.cur_scope, id) {
                    if let Some(place) = self.resolver.aliases.get(&sym) {
                        let (base, offsets) = (place.base, place.offsets.clone());
                        return Some(Lval {
                            base,
                            offsets,
                            origin_ast: Some(id),
                            origin,
                        });
                    }
                    let is_global = self.resolver.symbols.symbol(sym).is_global;
                    return Some(if is_global {
                        Lval::global(sym, Some(id), origin)
                    } else {
                        Lval::local(sym, Some(id), origin)
                    });
                }
                // Implicit member field access (`cmd = s;` inside a method/ctor).
                if let Some(this_sym) = self.this_sym
                    && self.class_fields.contains(text)
                {
                    let mut lv = Lval::local(this_sym, Some(id), origin);
                    lv.offsets.push(LvalOffset::Field(text.to_string()));
                    return Some(lv);
                }
                None
            }
            AstNodeKind::Attribute => {
                if self.ast.op_text(id).trim() == "::" {
                    if let Some(sym) = self.resolver.resolve_use(self.cur_scope, id) {
                        let is_global = self.resolver.symbols.symbol(sym).is_global;
                        return Some(if is_global {
                            Lval::global(sym, Some(id), origin)
                        } else {
                            Lval::local(sym, Some(id), origin)
                        });
                    }
                    return None;
                }
                let kids = self.ast.child_ids(id).to_vec();
                if kids.len() != 2 {
                    return None;
                }
                let mut base = self.lower_lval(kids[0])?;
                let field = self.ast.node_text(kids[1]).trim().to_string();
                base.offsets.push(LvalOffset::Field(field));
                base.origin_ast = Some(id);
                base.origin = origin;
                Some(base)
            }
            AstNodeKind::Subscript => {
                let kids = self.ast.child_ids(id).to_vec();
                let mut base = self.lower_lval(*kids.first()?)?;
                base.offsets.push(LvalOffset::DynamicIndex);
                base.origin_ast = Some(id);
                base.origin = origin;
                Some(base)
            }
            AstNodeKind::UnaryOp => {
                let op = self.ast.op_text(id).trim();
                if (op == "*" || op == "&")
                    && let Some(&inner) = self.ast.child_ids(id).first()
                {
                    return self.lower_lval(inner);
                }
                None
            }
            _ => None,
        }
    }

    /// Goes on in `then_bb` if the condition `id` holds, else in `else_bb`. What an operand of `&&`
    /// or `||` writes is only seen where it ran.
    fn lower_branch(&mut self, id: AstNodeId, then_bb: BasicBlockId, else_bb: BasicBlockId) {
        let id = self.lower_condition_init(id);
        match Condition::of(self.ast, id) {
            Condition::And(a, b) => {
                let next_bb = self.new_block();
                self.lower_branch(a, next_bb, else_bb);
                self.cur_bb = next_bb;
                self.lower_branch(b, then_bb, else_bb);
            }
            Condition::Or(a, b) => {
                let next_bb = self.new_block();
                self.lower_branch(a, then_bb, next_bb);
                self.cur_bb = next_bb;
                self.lower_branch(b, then_bb, else_bb);
            }
            Condition::Not(a) => self.lower_branch(a, else_bb, then_bb),
            Condition::Value => {
                let cond = self.lower_condition(id);
                self.emit_branch(cond, then_bb, else_bb);
            }
        }
    }

    /// Lowers `cond ? a : b`, `a ?: b`, `a && b` or `a || b`. What an operand writes is only seen
    /// where it ran.
    fn lower_either(&mut self, id: AstNodeId) -> Rval {
        let origin = self.ast.origin_span(id);
        let Some((cond, operands)) = alternatives(self.ast, id) else {
            return Rval::new(Some(id), origin, RvalKind::Literal);
        };
        let assigns_in = |it: Option<AstNodeId>| it.is_some_and(|it| assigns(self.ast, it));
        if !operands.into_iter().any(assigns_in)
            && Condition::of(self.ast, cond) == Condition::Value
        {
            let cond = self.lower_expr(cond);
            let [a, b] = operands.map(|it| it.map_or(cond.clone(), |it| self.lower_expr(it)));
            return Rval::new(Some(id), origin, RvalKind::Binary(Box::new(a), Box::new(b)));
        }
        let place = Lval::temp(self.fresh_temp(), Some(id), origin);
        let [then_bb, else_bb, join_bb] = std::array::from_fn(|_| self.new_block());
        let value = operands.contains(&None).then(|| self.lower_expr(cond));
        match &value {
            Some(cond) => self.emit_branch(cond.clone(), then_bb, else_bb),
            None => self.lower_branch(cond, then_bb, else_bb),
        }
        for (bb, operand) in [then_bb, else_bb].into_iter().zip(operands) {
            self.cur_bb = bb;
            let src = operand.map(|operand| self.lower_expr(operand));
            if let Some(src) = src.or_else(|| value.clone()) {
                let dst = place.clone();
                let step = IlInstrKind::Assign { dst, src };
                self.push_instr_flags(Some(id), origin, false, true, step);
            }
            self.emit_jump(join_bb, EdgeKind::Normal);
        }
        self.cur_bb = join_bb;
        Rval::new(Some(id), origin, RvalKind::Var(place))
    }

    fn lower_expr(&mut self, id: AstNodeId) -> Rval {
        let node = self.ast.node(id);
        let origin = self.ast.origin_span(id);

        match node.kind {
            AstNodeKind::Literal => Rval::new(Some(id), origin, RvalKind::Literal),
            AstNodeKind::Identifier => {
                if let Some(lv) = self.lower_lval(id) {
                    Rval::new(Some(id), origin, RvalKind::Var(lv))
                } else {
                    Rval::new(Some(id), origin, RvalKind::Literal)
                }
            }
            AstNodeKind::Attribute => {
                if let Some(lv) = self.lower_lval(id) {
                    Rval::new(Some(id), origin, RvalKind::Var(lv))
                } else {
                    let kids = self.ast.child_ids(id).to_vec();
                    if let Some(&obj) = kids.first() {
                        let base_rv = self.lower_expr(obj);
                        if let RvalKind::Var(mut lv) = base_rv.kind
                            && let Some(&fld) = kids.get(1)
                        {
                            lv.offsets.push(LvalOffset::Field(
                                self.ast.node_text(fld).trim().to_string(),
                            ));
                            return Rval::new(Some(id), origin, RvalKind::Var(lv));
                        }
                    }
                    Rval::new(Some(id), origin, RvalKind::Literal)
                }
            }
            AstNodeKind::Subscript => {
                let kids = self.ast.child_ids(id).to_vec();
                if let Some(&index) = kids.get(1) {
                    self.lower_index(index);
                }
                if let Some(lv) = self.lower_lval(id) {
                    Rval::new(Some(id), origin, RvalKind::Var(lv))
                } else if let Some(&base) = kids.first() {
                    let base_rv = self.lower_expr(base);
                    match base_rv.kind {
                        RvalKind::Var(mut lv) => {
                            lv.offsets.push(LvalOffset::DynamicIndex);
                            Rval::new(Some(id), origin, RvalKind::Var(lv))
                        }
                        _ => Rval::new(Some(id), origin, RvalKind::Unary(Box::new(base_rv))),
                    }
                } else {
                    Rval::new(Some(id), origin, RvalKind::Literal)
                }
            }
            AstNodeKind::Call => self.lower_call(id),
            AstNodeKind::Assign | AstNodeKind::AugAssign => self.lower_assign_expr(id),
            AstNodeKind::UnaryOp => {
                if let Some(inputs) = type_property_inputs(self.ast, id) {
                    if inputs.is_empty() {
                        return Rval::new(Some(id), origin, RvalKind::Literal);
                    }
                    let inputs = inputs.iter().map(|&k| self.lower_expr(k)).collect();
                    return Rval::new(Some(id), origin, RvalKind::Container(inputs));
                }
                let kids = self.ast.child_ids(id).to_vec();
                if let Some(&inner) = kids.first() {
                    let op = self.ast.op_text(id).trim();
                    if op == "&" || op == "*" {
                        return self.lower_expr(inner);
                    }
                    let rv = self.lower_expr(inner);
                    return Rval::new(Some(id), origin, RvalKind::Unary(Box::new(rv)));
                }
                Rval::new(Some(id), origin, RvalKind::Literal)
            }
            AstNodeKind::BinaryOp => {
                let kids = self.ast.child_ids(id).to_vec();
                if alternatives(self.ast, id).is_some() {
                    return self.lower_either(id);
                }
                if kids.len() >= 2 {
                    let l = self.lower_expr(kids[0]);
                    let r = self.lower_expr(kids[1]);
                    return Rval::new(Some(id), origin, RvalKind::Binary(Box::new(l), Box::new(r)));
                }
                Rval::new(Some(id), origin, RvalKind::Literal)
            }
            AstNodeKind::Cast => {
                let kids = self.ast.child_ids(id).to_vec();
                if let Some(&inner) = kids.last() {
                    return self.lower_expr(inner);
                }
                Rval::new(Some(id), origin, RvalKind::Literal)
            }
            AstNodeKind::Conditional => self.lower_either(id),
            AstNodeKind::Container => {
                let kids = self.ast.child_ids(id).to_vec();
                let mut elems = Vec::with_capacity(kids.len());
                for k in kids {
                    elems.push(self.lower_expr(k));
                }
                Rval::new(Some(id), origin, RvalKind::Container(elems))
            }
            AstNodeKind::Lambda => self.lower_lambda(id),
            AstNodeKind::Opaque(code) => {
                self.lower_opaque(id, code);
                Rval::new(Some(id), origin, RvalKind::Literal)
            }
            _ => Rval::new(Some(id), origin, RvalKind::Literal),
        }
    }

    /// Lowers a statement or expression that is not followed.
    fn lower_opaque(&mut self, id: AstNodeId, code: IncompleteCode) {
        let origin = self.ast.origin_span(id);
        let site = IncompleteSiteKey::new(origin.file, origin.range, code, None);
        self.incomplete.push(site);
        let inputs = names_in(self.ast, id, |name| self.lower_expr(name));
        let dst = None;
        self.push_instr(Some(id), origin, IlInstrKind::Opaque { code, inputs, dst });
    }

    fn lower_call(&mut self, call_id: AstNodeId) -> Rval {
        let kids = self.ast.child_ids(call_id).to_vec();
        let origin = self.ast.origin_span(call_id);
        let Some(&callee_node) = kids.first() else {
            return Rval::new(Some(call_id), origin, RvalKind::Literal);
        };
        let arg_nodes = &kids[1..];

        // Operators spelled like calls, whose value is a property of the operand's type.
        let is_type_property = match self.ast.node_text(callee_node).trim() {
            "noexcept" => true,
            // An object of a polymorphic class is asked for its type at run time.
            "typeid" => arg_nodes.iter().all(|&a| {
                self.infer_expr_type(a)
                    .is_some_and(|ty| is_scalar_type(&ty))
            }),
            _ => false,
        };
        if is_type_property {
            return Rval::new(Some(call_id), origin, RvalKind::Literal);
        }

        let mut arg_rvals = Vec::with_capacity(arg_nodes.len());
        let mut arg_types = Vec::with_capacity(arg_nodes.len());
        for &a in arg_nodes {
            arg_types.push(self.argument_type(a));
            arg_rvals.push(self.lower_expr(a));
        }

        let ck = self.ast.node(callee_node).kind;
        let callee_origin = self.ast.origin_span(callee_node);

        let (target, receiver, recv_type, kind) =
            if ck == AstNodeKind::Attribute && self.ast.op_text(callee_node).trim() == "::" {
                (
                    CallTarget::Direct {
                        name: library_name(self.ast, callee_node),
                        origin_ast: Some(callee_node),
                        origin: callee_origin,
                    },
                    None,
                    None,
                    CppCallKind::FreeOrQualified,
                )
            } else if self.is_field(callee_node) {
                // Which function the field leads to is not followed.
                let field = self.lower_expr(callee_node);
                (
                    CallTarget::Dynamic(Box::new(field)),
                    None,
                    None,
                    CppCallKind::FreeOrQualified,
                )
            } else if ck == AstNodeKind::Attribute {
                let ak = self.ast.child_ids(callee_node).to_vec();
                if ak.len() == 2 {
                    let obj_node = ak[0];
                    let method_node = ak[1];
                    let method_name =
                        strip_template_args(self.ast.node_text(method_node).trim()).to_string();
                    let recv_rv = self.lower_expr(obj_node);
                    let rtype = self.receiver_type(obj_node);
                    (
                        CallTarget::Direct {
                            name: method_name,
                            origin_ast: Some(method_node),
                            origin: self.ast.origin_span(method_node),
                        },
                        Some(recv_rv),
                        rtype,
                        CppCallKind::Method,
                    )
                } else {
                    let rv = self.lower_expr(callee_node);
                    (
                        CallTarget::Dynamic(Box::new(rv)),
                        None,
                        None,
                        CppCallKind::FreeOrQualified,
                    )
                }
            } else if ck == AstNodeKind::Identifier {
                let raw = self.ast.node_text(callee_node).trim();
                let clean = strip_template_args(raw).to_string();
                // Handle `new Widget(args)` or `Widget(args)` constructor expressions if callee is a known class!
                if !clean.contains("::") && self.known_types.is_known_class(&clean) {
                    let short = short_cpp_name(&clean);
                    (
                        CallTarget::Direct {
                            name: format!("{clean}::{short}"),
                            origin_ast: Some(callee_node),
                            origin: callee_origin,
                        },
                        None,
                        Some(clean),
                        CppCallKind::Ctor,
                    )
                } else if let Some(this_sym) = self.this_sym
                    && !clean.contains("::")
                    && self.class_methods.contains(&clean)
                {
                    // Implicit-`this` method call inside a class method (`run(x);` -> `this->run(x);`).
                    let this_rv = Rval::new(
                        Some(callee_node),
                        callee_origin,
                        RvalKind::Var(Lval::local(this_sym, Some(callee_node), callee_origin)),
                    );
                    (
                        CallTarget::Direct {
                            name: clean,
                            origin_ast: Some(callee_node),
                            origin: callee_origin,
                        },
                        Some(this_rv),
                        self.class_name.clone(),
                        CppCallKind::Method,
                    )
                } else if !clean.contains("::")
                    && self.resolver.lookup(self.cur_scope, &clean).is_some()
                {
                    // Call through a local/parameter variable (e.g., function pointer callback `cb(src)`):
                    // emit `CallTarget::Dynamic` so `cpp_index` emits an explicit Precision-tier gap.
                    let rv = self.lower_expr(callee_node);
                    (
                        CallTarget::Dynamic(Box::new(rv)),
                        None,
                        None,
                        CppCallKind::FreeOrQualified,
                    )
                } else {
                    (
                        CallTarget::Direct {
                            name: library_name(self.ast, callee_node),
                            origin_ast: Some(callee_node),
                            origin: callee_origin,
                        },
                        None,
                        None,
                        CppCallKind::FreeOrQualified,
                    )
                }
            } else {
                let rv = self.lower_expr(callee_node);
                (
                    CallTarget::Dynamic(Box::new(rv)),
                    None,
                    None,
                    CppCallKind::FreeOrQualified,
                )
            };

        // The type a `static_cast<W>(x)` builds, which the callee's name leaves out.
        let recv_type = recv_type.or_else(|| {
            static_cast_value_type(self.ast.node_text(callee_node).trim()).map(str::to_string)
        });

        let dst_temp = self.fresh_temp();
        let dst_lv = Lval::temp(dst_temp, Some(call_id), origin);
        let instr_id = self.push_instr(
            Some(call_id),
            origin,
            IlInstrKind::Call(Box::new(CallInstr {
                dst: Some(dst_lv.clone()),
                callee: target,
                receiver,
                args: arg_rvals,
                kwargs: Vec::new(),
            })),
        );
        self.call_arg_types.insert(instr_id, arg_types);
        if let Some(rt) = recv_type {
            self.call_receiver_types.insert(instr_id, rt);
        }
        self.call_kind.insert(instr_id, kind);
        Rval::new(Some(call_id), origin, RvalKind::Var(dst_lv))
    }

    /// Whether `id` is `f` in a method, `a.f` or `p->f`, and `f` is certainly a field.
    fn is_field(&self, id: AstNodeId) -> bool {
        let text = |id| self.ast.node_text(id).trim();
        let (class, name) = match (self.ast.node(id).kind, self.ast.child_ids(id)) {
            (AstNodeKind::Identifier, _) if !self.is_imported(text(id)) => {
                (self.class_name.clone(), id)
            }
            (AstNodeKind::Attribute, &[object, name]) => (self.receiver_type(object), name),
            _ => return false,
        };
        class.is_some_and(|class| self.known_types.is_surely_field(&class, text(name)))
    }

    /// Whether a `using` declaration in the function names `name`.
    fn is_imported(&self, name: &str) -> bool {
        let mut imported = self.local_using_decls.iter();
        imported.any(|full_name| short_cpp_name(full_name) == name)
    }

    /// The type of `object` in `object.f()`.
    fn receiver_type(&self, object: AstNodeId) -> Option<String> {
        self.infer_expr_type(object).or_else(|| {
            let name = self.ast.node_text(object).trim();
            let sym = self.resolver.lookup(self.cur_scope, name)?;
            self.resolver.element_types.get(&sym).cloned()
        })
    }

    /// The type of the argument `id`. The type of `0` is `0`, as it may also stand for a pointer.
    /// Not known for the `x` of `T a(x[0]);`, which is a parameter in the tree.
    fn argument_type(&self, id: AstNodeId) -> Option<String> {
        let around = self.ast.node(id).parent;
        let is_cut = around.is_some_and(|it| {
            self.ast.node(it).kind == AstNodeKind::Parameter && self.ast.child_ids(it).len() > 1
        });
        match self.ast.node_text(id).trim() {
            "0" => Some("0".to_string()),
            _ if is_cut => None,
            _ => self.infer_expr_type(id),
        }
    }

    fn infer_expr_type(&self, id: AstNodeId) -> Option<String> {
        let node = self.ast.node(id);
        match node.kind {
            AstNodeKind::Literal => match node.detail {
                AstNodeDetail::Literal(octo_core::LiteralKind::String) => {
                    match self.ast.node_text(id).chars().last()? {
                        '"' => Some("char*".to_string()),
                        '\'' => Some("char".to_string()),
                        // `"x"s`
                        _ => None,
                    }
                }
                AstNodeDetail::Literal(octo_core::LiteralKind::Number) => {
                    let t = self.ast.node_text(id);
                    if t.contains('.') || t.contains('e') || t.contains('E') {
                        Some("double".to_string())
                    } else {
                        Some("int".to_string())
                    }
                }
                AstNodeDetail::Literal(octo_core::LiteralKind::Bool) => Some("bool".to_string()),
                AstNodeDetail::Literal(octo_core::LiteralKind::None) => {
                    Some("std::nullptr_t".to_string())
                }
                _ => None,
            },
            AstNodeKind::Identifier => {
                let text = self.ast.node_text(id).trim();
                if text == "this" {
                    return self.this_sym.and_then(|s| self.var_types.get(&s).cloned());
                }
                if let Some(sym) = self.resolver.lookup(self.cur_scope, text) {
                    return self.var_types.get(&sym).cloned();
                }
                self.global_var_types.get(text).cloned()
            }
            AstNodeKind::UnaryOp => {
                let op = self.ast.op_text(id).trim();
                let inner = self.ast.child_ids(id).first().copied()?;
                let inner_ty = self.infer_expr_type(inner)?;
                match op {
                    "&" => Some(format!("{inner_ty}*")),
                    "*" => Some(inner_ty.strip_suffix('*').unwrap_or(&inner_ty).to_string()),
                    "!" if is_scalar_type(&inner_ty) => Some("bool".to_string()),
                    // A class may have an operator `!` with another result.
                    "!" => self.known_types.negated_type(&inner_ty),
                    "" if self.ast.node_text(id).starts_with("sizeof") => {
                        Some("size_t".to_string())
                    }
                    "+" | "-" | "~" => Some(inner_ty),
                    _ => None,
                }
            }
            AstNodeKind::Cast => {
                let type_node = self.ast.child_ids(id).first().copied()?;
                Some(normalize_cpp_type(self.ast.node_text(type_node)))
            }
            AstNodeKind::Call => {
                let callee = self.ast.child_ids(id).first().copied()?;
                self.constructed_type(self.ast.node_text(callee).trim())
            }
            _ => None,
        }
    }

    /// The type of what a loop over `range` goes through: `T` for an array of `T`, and for a
    /// template with the single argument `T` that is not defined in the project. If `T` has its own
    /// `begin`, the template may also be a view of a `T`, so it is not known.
    fn element_type_of(&self, range: AstNodeId) -> Option<String> {
        let ty = self.infer_expr_type(range)?;
        if let Some(element) = ty.strip_suffix('*') {
            return Some(element.to_string());
        }
        let (container, rest) = ty.split_once('<')?;
        let element = rest.strip_suffix('>')?.trim();
        let is_single = !element.contains(',') && !self.known_types.is_known_class(container);
        let methods = self.known_types.methods_in_hierarchy(element);
        (is_single && !methods.contains("begin")).then(|| element.to_string())
    }

    /// The object type built by calling `callee`: `S(..)` or `std::make_unique<S>(..)`.
    fn constructed_type(&self, callee: &str) -> Option<String> {
        if self.known_types.is_known_class(callee) {
            return Some(callee.to_string());
        }
        let name = callee.strip_prefix("std::").unwrap_or(callee);
        let (maker, rest) = name.split_once('<')?;
        let pointee = rest.strip_suffix('>')?.trim();
        (matches!(maker, "make_unique" | "make_shared") && self.known_types.is_known_class(pointee))
            .then(|| format!("{pointee}*"))
    }

    fn finish(mut self) -> BuiltCppCfg {
        // Resolve pending `goto` jumps.
        for (from_bb, lbl, _origin) in std::mem::take(&mut self.pending_gotos) {
            if let Some(&target_bb) = self.labels.get(&lbl) {
                self.blocks[from_bb.0 as usize].terminator = Terminator::Goto(target_bb);
                self.edges.push((from_bb, target_bb, EdgeKind::Normal));
                self.terminated[from_bb.0 as usize] = true;
            }
        }
        // Ensure exit block is terminated cleanly.
        if !self.bb_is_terminated(self.cur_bb) {
            self.emit_return(None);
        }

        let live_out_words = 0usize;
        let live_out = Vec::new();
        let exit = self.cur_bb;
        let returns_unfollowed = self.is_lambda();
        let cfg = FunctionCfg {
            param_spans: Vec::new(),
            callable: self.callable,
            file: self.file_id,
            name: self.name,
            origin: self.origin,
            origin_ast: self.origin_ast,
            params: self.params,
            entry: BasicBlockId(0),
            exit,
            blocks: self.blocks,
            edges: self.edges,
            live_out_words,
            live_out,
            indirect_call_targets: BTreeMap::new(),
            chain_bases: Default::default(),
            changed_since_base: Default::default(),
            second_names: Default::default(),
            pointees: Default::default(),
            written_deeper: Default::default(),
            address_args: Default::default(),
            whole_args: Default::default(),
            written_through: self.written_through,
            unfollowed: Default::default(),
            nesting: Nesting {
                copied: self.copied,
                parted: self.parted,
                returns_unfollowed,
                ..Default::default()
            },
            unreached: self.unreached,
        };
        BuiltCppCfg {
            cfg,
            call_arg_types: self.call_arg_types,
            call_receiver_types: self.call_receiver_types,
            call_kind: self.call_kind,
            local_using_ns: self.local_using_ns,
            local_using_decls: self.local_using_decls,
            lambdas: self.lambdas,
            local_classes: self.local_classes,
        }
    }
}

/// What `{a, b}` lists, or else the value itself.
fn list_items(ast: &NormalizedAst, value: AstNodeId) -> Vec<AstNodeId> {
    match ast.node(value).detail {
        AstNodeDetail::Container(ContainerKind::List) => ast.child_ids(value).to_vec(),
        _ => vec![value],
    }
}

fn extract_ctor_var_and_args(
    ast: &NormalizedAst,
    decl_node: AstNodeId,
) -> (Option<AstNodeId>, Vec<AstNodeId>) {
    match ast.node(decl_node).kind {
        AstNodeKind::Container
            if ast.node(decl_node).detail == AstNodeDetail::Container(ContainerKind::DeclFn) =>
        {
            let dk = ast.child_ids(decl_node).to_vec();
            let ident = dk
                .first()
                .copied()
                .and_then(|c| extract_declarator_ident(ast, c, false));
            let mut args = Vec::new();
            if let Some(&params) = dk
                .iter()
                .find(|&&c| ast.node(c).kind == AstNodeKind::Parameters)
            {
                for &p in ast.child_ids(params) {
                    if ast.node(p).kind == AstNodeKind::Parameter {
                        for &pk in ast.child_ids(p) {
                            if ast.node(pk).kind != AstNodeKind::Operator {
                                args.push(pk);
                                break;
                            }
                        }
                    }
                }
            }
            (ident, args)
        }
        AstNodeKind::Assign => {
            let ak = ast.child_ids(decl_node).to_vec();
            let ident = ak
                .first()
                .copied()
                .and_then(|c| extract_declarator_ident(ast, c, false));
            let args = match *ak.get(1..).unwrap_or_default() {
                [value] => list_items(ast, value),
                ref values => values.to_vec(),
            };
            (ident, args)
        }
        _ => (extract_declarator_ident(ast, decl_node, false), Vec::new()),
    }
}

// =============================================================================
// C++ Type & Declarator Helpers
// =============================================================================

/// Normalizes a C++ type string for declared-type overload resolution:
/// strips cv-qualifiers (`const`, `volatile`), reference qualifiers (`&`/`&&`),
/// and collapses whitespace around `*`.
pub(crate) fn normalize_cpp_type(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let spaced = raw
        .replace('*', " * ")
        .replace('&', " & ")
        .replace('<', " < ")
        .replace('>', " > ")
        .replace(',', " , ");
    for tok in spaced.split_whitespace() {
        if matches!(
            tok,
            "const"
                | "volatile"
                | "mutable"
                | "restrict"
                | "constexpr"
                | "inline"
                | "static"
                | "extern"
                | "&"
                | "&&"
        ) {
            continue;
        }
        parts.push(tok);
    }
    let mut out = String::new();
    for (i, tok) in parts.iter().enumerate() {
        if i > 0
            && *tok != "*"
            && *tok != "<"
            && *tok != ">"
            && *tok != ","
            && !matches!(parts[i - 1], "<")
        {
            out.push(' ');
        }
        out.push_str(tok);
    }
    out
}

pub(crate) fn strip_ptr(ty: &str) -> &str {
    ty.trim_end_matches('*').trim()
}

/// Whether `ty`, as [`normalize_cpp_type`] writes it, is a pointer or a built-in type.
fn is_scalar_type(ty: &str) -> bool {
    ty.ends_with('*') || ty.split_whitespace().all(is_builtin_type_word)
}

pub(crate) fn strip_template_args(name: &str) -> &str {
    if let Some(lt) = name.find('<') {
        name[..lt].trim()
    } else {
        name.trim()
    }
}

pub(crate) fn short_cpp_name(qualified: &str) -> &str {
    qualified
        .rsplit_once("::")
        .map_or(qualified, |(_, short)| short)
}

#[inline]
pub(crate) fn is_cpp_name_node(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let kind = ast.node(id).kind;
    kind == AstNodeKind::Identifier
        || (kind == AstNodeKind::Attribute && ast.op_text(id).trim() == "::")
}

fn join_ns(ns: &[String], name: &str) -> String {
    if ns.is_empty() {
        name.to_string()
    } else {
        format!("{}::{name}", ns.join("::"))
    }
}

pub(crate) fn as_namespace_def(
    ast: &NormalizedAst,
    node_id: AstNodeId,
) -> Option<(Option<String>, AstNodeId)> {
    let text = ast.node_text(node_id).trim_start();
    if !text.starts_with("namespace") {
        return None;
    }
    let after = text["namespace".len()..].chars().next()?;
    if !after.is_ascii_whitespace() && after != '{' {
        return None;
    }
    let kids = ast.child_ids(node_id);
    let body = kids
        .iter()
        .copied()
        .find(|&k| ast.node(k).kind == AstNodeKind::Block)?;
    let name = kids
        .iter()
        .copied()
        .find(|&k| ast.node(k).kind == AstNodeKind::Identifier)
        .map(|k| ast.node_text(k).trim().to_string());
    Some((name, body))
}

pub(crate) fn is_template_decl(ast: &NormalizedAst, node_id: AstNodeId) -> bool {
    let text = ast.node_text(node_id).trim_start();
    text.starts_with("template")
        && text["template".len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_whitespace() || c == '<')
}

/// Whether `base` of a class names a parameter of a template around the class.
fn names_template_parameter(ast: &NormalizedAst, base: AstNodeId) -> bool {
    let words = |id| {
        let text: &str = ast.node_text(id);
        text.split(|c: char| !c.is_alphanumeric() && c != '_')
            .filter(|word| !word.is_empty())
    };
    let around = std::iter::successors(ast.node(base).parent, |&id| ast.node(id).parent);
    let mut templates = around
        .filter(|&id| ast.node(id).kind == AstNodeKind::Container && is_template_decl(ast, id));
    templates.any(|template| {
        let parameters = ast.child_ids(template)[0];
        words(base).any(|word| words(parameters).any(|parameter| parameter == word))
    })
}

/// The `T` of `static_cast<T>` when it builds a `T`, not a pointer or reference to one.
fn static_cast_value_type(callee: &str) -> Option<&str> {
    let target = callee
        .strip_prefix("static_cast")?
        .trim_start()
        .strip_prefix('<')?
        .strip_suffix('>')?
        .trim();
    // What follows the last template argument list, as in `W<int *> &`.
    let outer = target.rsplit_once('>').map_or(target, |(_, tail)| tail);
    (!outer.contains(['*', '&'])).then_some(target)
}

pub(crate) fn extract_class_name(ast: &NormalizedAst, class_id: AstNodeId) -> Option<String> {
    ast.child_ids(class_id)
        .iter()
        .copied()
        .find(|&k| ast.node(k).kind == AstNodeKind::Identifier)
        .map(|k| strip_template_args(ast.node_text(k)).to_string())
}

pub(crate) fn find_class_body(ast: &NormalizedAst, class_id: AstNodeId) -> Option<AstNodeId> {
    ast.child_ids(class_id)
        .iter()
        .copied()
        .find(|&k| ast.node(k).kind == AstNodeKind::Block)
}

pub(crate) fn record_using_declaration(
    ast: &NormalizedAst,
    node_id: AstNodeId,
    using_ns: &mut Vec<String>,
    using_decls: &mut Vec<String>,
) {
    let kids = ast.child_ids(node_id);
    let is_ns = kids.iter().any(|&k| {
        ast.node(k).kind == AstNodeKind::Operator && ast.node_text(k).trim() == "namespace"
    });
    if let Some(&target) = kids.iter().find(|&&k| is_cpp_name_node(ast, k)) {
        let name = ast.node_text(target).trim().to_string();
        if is_ns {
            using_ns.push(name);
        } else {
            using_decls.push(name);
        }
    }
}

fn collect_global_decl<'a>(
    ast: &'a NormalizedAst,
    decl_id: AstNodeId,
    scope: ScopeId,
    resolver: &mut CppSymbolResolver<'a>,
    global_var_types: &mut FxHashMap<String, String>,
) {
    let non_op: Vec<AstNodeId> = ast
        .child_ids(decl_id)
        .iter()
        .copied()
        .filter(|&c| ast.node(c).kind != AstNodeKind::Operator)
        .collect();
    if non_op.len() < 2 {
        return;
    }
    let base_ty = normalize_cpp_type(ast.node_text(non_op[0]));
    for &item in &non_op[1..] {
        if is_fn_proto(ast, item) {
            continue;
        }
        let target = if ast.node(item).kind == AstNodeKind::Assign {
            ast.child_ids(item).first().copied()
        } else {
            Some(item)
        };
        if let Some(t) = target
            && let Some(ident) = extract_declarator_ident(ast, t, false)
        {
            let name = ast.node_text(ident).trim().to_string();
            resolver.define_local(scope, ident);
            global_var_types.insert(name, full_decl_type(&base_ty, ast, t));
        }
    }
}

/// The names that `member` of a class declares, each with whether it is a method, which includes
/// constructors and destructors. `char *value, *get();` has a field and a method.
fn declared_members(ast: &NormalizedAst, member: AstNodeId) -> Vec<(String, bool)> {
    let parts = ast.child_ids(member).iter().copied();
    let parts = parts.filter(|&part| ast.node(part).kind != AstNodeKind::Operator);
    let members = parts.enumerate().filter_map(|(at, part)| {
        let declarator = match ast.node(part).kind {
            AstNodeKind::Assign => *ast.child_ids(part).first()?,
            _ => part,
        };
        if let Some((name, ..)) = find_fn_declarator_cpp(ast, declarator) {
            let name = strip_template_args(short_cpp_name(&name?)).to_string();
            return Some((name, !is_function_pointer(ast, declarator)));
        }
        // Only the type is before the first declarator.
        let name = extract_declarator_ident(ast, declarator, false).filter(|_| at > 0)?;
        Some((ast.node_text(name).trim().to_string(), false))
    });
    members.collect()
}

/// Whether the function `declarator` is like `(*f)()`.
fn is_function_pointer(ast: &NormalizedAst, declarator: AstNodeId) -> bool {
    let has = |id: AstNodeId, detail| ast.node(id).detail == AstNodeDetail::Container(detail);
    let mut parts = subtree(ast, declarator).into_iter();
    let function = parts.find(|&id| has(id, ContainerKind::DeclFn));
    let named = function.and_then(|function| ast.child_ids(function).first());
    named.is_some_and(|&named| {
        let mut parts = subtree(ast, named).into_iter();
        parts.any(|id| has(id, ContainerKind::DeclPointer))
    })
}

fn is_func_def_dtor(ast: &NormalizedAst, fn_id: AstNodeId) -> bool {
    find_func_def_header(ast, fn_id)
        .and_then(|(nm, _, _)| nm)
        .is_some_and(|n| short_cpp_name(&n).starts_with('~'))
}

pub(crate) fn find_func_def_header(
    ast: &NormalizedAst,
    fn_id: AstNodeId,
) -> Option<(Option<String>, Option<AstNodeId>, bool)> {
    for &kid in ast.child_ids(fn_id) {
        if let Some(res) = find_fn_declarator_cpp(ast, kid) {
            return Some(res);
        }
    }
    None
}

fn find_fn_declarator_cpp(
    ast: &NormalizedAst,
    id: AstNodeId,
) -> Option<(Option<String>, Option<AstNodeId>, bool)> {
    let node = ast.node(id);
    if node.kind == AstNodeKind::Container
        && node.detail == AstNodeDetail::Container(ContainerKind::DeclFn)
    {
        let kids = ast.child_ids(id);
        let name = kids
            .first()
            .and_then(|&c| extract_declarator_ident(ast, c, false))
            .map(|nid| ast.node_text(nid).trim().to_string());
        let params = kids
            .iter()
            .copied()
            .find(|&c| ast.node(c).kind == AstNodeKind::Parameters);
        let is_override = kids.iter().any(|&c| {
            ast.node(c).kind == AstNodeKind::Operator
                && matches!(ast.node_text(c).trim(), "override" | "final")
        });
        return Some((name, params, is_override));
    }
    if node.kind == AstNodeKind::Container
        && matches!(
            node.detail,
            AstNodeDetail::Container(ContainerKind::DeclPointer | ContainerKind::DeclParen)
        )
    {
        for &c in ast.child_ids(id) {
            if let Some(found) = find_fn_declarator_cpp(ast, c) {
                return Some(found);
            }
        }
    }
    None
}

/// The variables of a function that are used as pointers, and its arrays, which are not.
struct PointerNames<'a> {
    pointers: FxHashSet<&'a str>,
    arrays: FxHashSet<&'a str>,
}

fn pointer_names(ast: &NormalizedAst, function: AstNodeId) -> PointerNames<'_> {
    let mut names = PointerNames {
        pointers: FxHashSet::default(),
        arrays: FxHashSet::default(),
    };
    for id in subtree(ast, function) {
        let kids = ast.child_ids(id);
        let is_pointer = match ast.node(id).kind {
            AstNodeKind::Attribute => ast.op_text(id).trim() == "->",
            AstNodeKind::UnaryOp => ast.op_text(id).trim() == "*",
            _ => match ast.node(id).detail {
                AstNodeDetail::Container(ContainerKind::DeclPointer) => {
                    ast.node_text(id).starts_with('*')
                }
                // An array parameter is a pointer.
                AstNodeDetail::Container(ContainerKind::DeclArray) => {
                    let parent = ast.node(id).parent.map(|parent| ast.node(parent).kind);
                    if parent != Some(AstNodeKind::Parameter) {
                        let name = kids.first().and_then(|&kid| declared_name(ast, kid));
                        names.arrays.extend(name);
                    }
                    parent == Some(AstNodeKind::Parameter)
                }
                _ => false,
            },
        };
        if is_pointer {
            let name = kids.first().and_then(|&kid| declared_name(ast, kid));
            names.pointers.extend(name);
        }
    }
    names
}

/// Whether a `for` loop with the parts `kids` goes over a range: `type declarator : range body`,
/// not `init; condition; update body`. An omitted part of the latter is a placeholder.
fn is_range_loop(ast: &NormalizedAst, kids: &[AstNodeId]) -> bool {
    let is_omitted = |&kid: &AstNodeId| ast.node(kid).kind == AstNodeKind::ControlJump;
    let between = ast.node(kids[1]).span.end as usize..ast.node(kids[2]).span.start as usize;
    !kids[..3].iter().any(is_omitted)
        && ast
            .text
            .get(between)
            .is_some_and(|text| !text.contains(';'))
}

/// The names that `declarator` declares: one, or those of a structured binding.
fn declared_idents(ast: &NormalizedAst, declarator: AstNodeId) -> Vec<AstNodeId> {
    match extract_declarator_ident(ast, declarator, false) {
        Some(ident) => vec![ident],
        None => {
            let names = subtree(ast, declarator).into_iter();
            names
                .filter(|&id| ast.node(id).kind == AstNodeKind::Identifier)
                .collect()
        }
    }
}

/// Whether the variable `declarator` of a loop is `const`. The type itself, which may contain the
/// word, does not count.
fn is_const(ast: &NormalizedAst, ty: AstNodeId, declarator: AstNodeId) -> bool {
    let (ty, end) = (ast.node(ty).span, ast.node(declarator).span.start);
    let before = ast.text[..ty.start as usize].rsplit(['(', ';']).next();
    let after = &ast.text[ty.end as usize..end as usize];
    let words = before.unwrap_or_default().split_whitespace();
    let mut words = words.chain(after.split_whitespace());
    words.any(|word| word == "const")
}

/// Whether `function` assigns to what `name` points to.
fn writes_through(ast: &NormalizedAst, function: AstNodeId, name: &str) -> bool {
    assigned_in(ast, function).any(|(target, _)| {
        subtree(ast, target).into_iter().any(|id| {
            let base = ast.child_ids(id).first();
            matches!(ast.op_text(id).trim(), "->" | "*")
                && base.is_some_and(|&base| ast.node_text(base).trim() == name)
        })
    })
}

/// The function that `lambda` is in, or else the item.
fn function_around(ast: &NormalizedAst, lambda: AstNodeId) -> AstNodeId {
    let mut around = lambda;
    while ast.node(around).kind != AstNodeKind::FunctionDef
        && let Some(parent) = ast.node(around).parent
        && !matches!(
            ast.node(parent).kind,
            AstNodeKind::Module | AstNodeKind::ClassDef
        )
    {
        around = parent;
    }
    around
}

fn is_mutable(ast: &NormalizedAst, lambda: AstNodeId) -> bool {
    let kids = ast.child_ids(lambda).iter();
    let mut parts = kids.flat_map(|&kid| ast.child_ids(kid));
    parts.any(|&part| {
        ast.node(part).kind == AstNodeKind::Operator && ast.node_text(part).trim() == "mutable"
    })
}

/// What `function` assigns to, each with the value.
fn assigned_in(
    ast: &NormalizedAst,
    function: AstNodeId,
) -> impl Iterator<Item = (AstNodeId, AstNodeId)> {
    let nodes = subtree(ast, function).into_iter();
    nodes.filter_map(|id| match (ast.node(id).kind, ast.child_ids(id)) {
        (AstNodeKind::Assign, &[target, value, ..]) => {
            let parent = ast.node(id).parent.map(|parent| ast.node(parent).kind);
            (parent != Some(AstNodeKind::Declaration)).then_some((target, value))
        }
        _ => None,
    })
}

/// Whether a pointer and the copy `copy` that `lambda` has of it may come to point to different
/// objects: `lambda` assigns another one to its copy, or `function` does so to its variable `name`
/// afterwards.
fn parts_with_copy(
    ast: &NormalizedAst,
    (function, name): (AstNodeId, &str),
    (lambda, copy): (AstNodeId, &str),
) -> bool {
    // A step to a neighbour (`p = p->next`) stays with the objects the pointer came from.
    let moves = |root: AstNodeId, name: &str, from: u32| {
        let names_it = |id: AstNodeId| {
            ast.node(id).kind == AstNodeKind::Identifier && ast.node_text(id).trim() == name
        };
        assigned_in(ast, root).any(|(target, value)| {
            names_it(target)
                && ast.node(target).span.start >= from
                && !subtree(ast, value).into_iter().any(names_it)
        })
    };
    is_mutable(ast, lambda) && moves(lambda, copy, 0)
        || !writes_part_of(ast, function, name) && moves(function, name, ast.node(lambda).span.end)
}

/// Whether `function` assigns to a field or an element of `name`, or to what it points to.
fn writes_part_of(ast: &NormalizedAst, function: AstNodeId, name: &str) -> bool {
    assigned_in(ast, function).any(|(target, _)| {
        let mut at = target;
        while matches!(
            ast.node(at).kind,
            AstNodeKind::Attribute | AstNodeKind::Subscript | AstNodeKind::UnaryOp
        ) && let Some(&base) = ast.child_ids(at).first()
        {
            at = base;
        }
        at != target && ast.node_text(at).trim() == name
    })
}

/// Whether a variable is declared by reference (`T& x`, `char*& x`).
fn is_reference_declarator(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let n = ast.node(id);
    let is_declarator = n.kind == AstNodeKind::Container
        && n.detail == AstNodeDetail::Container(ContainerKind::DeclPointer);
    (is_declarator && ast.node_text(id).starts_with('&'))
        || ast
            .child_ids(id)
            .iter()
            .any(|&c| is_reference_declarator(ast, c))
}

pub(crate) fn extract_param_type(ast: &NormalizedAst, param_id: AstNodeId) -> Option<String> {
    let mut parts = declaration_parts(ast, param_id);
    let base = normalize_cpp_type(ast.node_text(parts.next()?));
    if let Some(decl) = parts.next() {
        Some(full_decl_type(&base, ast, decl))
    } else {
        Some(base)
    }
}

/// The type of the variable that `decl_id` declares. An array counts as a pointer to its
/// elements, which is what a call receives.
fn full_decl_type(base: &str, ast: &NormalizedAst, decl_id: AstNodeId) -> String {
    let mut ptr_depth = 0usize;
    let mut cur = decl_id;
    loop {
        match ast.node(cur).detail {
            AstNodeDetail::Container(ContainerKind::DeclArray) => ptr_depth += 1,
            AstNodeDetail::Container(ContainerKind::DeclPointer) => {
                ptr_depth += usize::from(ast.node_text(cur).trim_start().starts_with('*'));
            }
            AstNodeDetail::Container(ContainerKind::DeclParen) => {}
            _ if has_attribute(ast, cur) => {}
            _ => break,
        }
        match declarator_inside(ast, cur) {
            Some(inner) => cur = inner,
            None => break,
        }
    }
    let mut out = base.to_string();
    for _ in 0..ptr_depth {
        out.push('*');
    }
    out
}

fn declarator_inside(ast: &NormalizedAst, id: AstNodeId) -> Option<AstNodeId> {
    let mut kids = ast.child_ids(id).iter().copied();
    kids.find(|&c| ast.node(c).kind != AstNodeKind::Operator)
}

/// The type `ty` of the variable `decl_id` declares, without the levels that only say that it is
/// an array: what one element of `Guard g[2]` is.
fn strip_array_levels<'t>(ty: &'t str, ast: &NormalizedAst, decl_id: AstNodeId) -> &'t str {
    let mut ty = ty;
    let mut cur = Some(decl_id);
    while let Some(id) = cur {
        if ast.node(id).detail == AstNodeDetail::Container(ContainerKind::DeclArray) {
            ty = ty.strip_suffix('*').unwrap_or(ty);
        } else if !has_attribute(ast, id) {
            break;
        }
        cur = declarator_inside(ast, id);
    }
    ty
}

pub(crate) fn is_fn_proto(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let n = ast.node(id);
    if n.kind == AstNodeKind::Container
        && n.detail == AstNodeDetail::Container(ContainerKind::DeclFn)
    {
        return true;
    }
    if n.kind == AstNodeKind::Container
        && matches!(
            n.detail,
            AstNodeDetail::Container(ContainerKind::DeclPointer | ContainerKind::DeclParen)
        )
    {
        return ast.child_ids(id).iter().any(|&c| is_fn_proto(ast, c));
    }
    false
}

/// The declarator `x` of `x` or `x = 1`. `None` if a limit cut it off.
pub(crate) fn without_value(ast: &NormalizedAst, declarator: AstNodeId) -> Option<AstNodeId> {
    match ast.node(declarator).kind {
        AstNodeKind::Assign => ast.child_ids(declarator).first().copied(),
        _ => Some(declarator),
    }
}

pub(crate) fn extract_declarator_ident(
    ast: &NormalizedAst,
    id: AstNodeId,
    skip_type_prefix: bool,
) -> Option<AstNodeId> {
    if is_cpp_name_node(ast, id) {
        return Some(id);
    }
    let node = ast.node(id);
    if node.kind == AstNodeKind::Parameter {
        let target = declaration_parts(ast, id).nth(usize::from(skip_type_prefix))?;
        return extract_declarator_ident(ast, target, false);
    }
    let is_declarator = match node.detail {
        AstNodeDetail::Container(
            ContainerKind::DeclPointer
            | ContainerKind::DeclArray
            | ContainerKind::DeclFn
            | ContainerKind::DeclParen,
        ) => true,
        // A parameter pack, `T... x`.
        AstNodeDetail::Container(ContainerKind::Other) => {
            ast.node_text(id).starts_with("...") || has_attribute(ast, id)
        }
        _ => false,
    };
    if node.kind == AstNodeKind::Container && is_declarator {
        for &c in ast.child_ids(id) {
            if ast.node(c).kind != AstNodeKind::Operator
                && let Some(found) = extract_declarator_ident(ast, c, false)
            {
                return Some(found);
            }
        }
    }
    None
}
