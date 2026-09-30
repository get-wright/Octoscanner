//! THROWAWAY flow-sensitive local interpreter over Python control structures.
//! Labels are finite source spans. Trace paths are explanations, not loop states.
use crate::{
    matcher::{self, Budget},
    rules::{Diagnostic, Rule},
    syntax::{Span, Syn},
};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize)]
pub struct Step {
    pub kind: String,
    pub span: Span,
    pub text: String,
}
#[derive(Clone, Default)]
struct Taint(BTreeMap<Span, Vec<Step>>);
impl Taint {
    fn union(&mut self, other: &Self) {
        for (source, path) in &other.0 {
            if self.0.get(source).is_none_or(|old| path.len() < old.len()) {
                self.0.insert(*source, path.clone());
            }
        }
    }
    fn step(mut self, kind: &str, n: &Syn) -> Self {
        for path in self.0.values_mut() {
            if !path.iter().any(|s| s.span == n.span && s.kind == kind) {
                path.push(Step {
                    kind: kind.into(),
                    span: n.span,
                    text: n.text.clone(),
                });
            }
        }
        self
    }
}
type Env = BTreeMap<String, Taint>;
fn join(a: &Env, b: &Env) -> Env {
    let mut out = a.clone();
    for (k, v) in b {
        out.entry(k.clone()).or_default().union(v);
    }
    out
}
fn signatures(env: &Env) -> BTreeMap<String, Vec<Span>> {
    env.iter()
        .map(|(k, v)| (k.clone(), v.0.keys().copied().collect()))
        .collect()
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Exit {
    Return,
    Raise,
    Break,
    Continue,
}
#[derive(Default)]
struct Flow {
    normal: Option<Env>,
    exits: Vec<(Exit, Env)>,
}
fn combine(a: Flow, b: Flow) -> Flow {
    let normal = match (a.normal, b.normal) {
        (Some(a), Some(b)) => Some(join(&a, &b)),
        (a, None) | (None, a) => a,
    };
    Flow {
        normal,
        exits: a.exits.into_iter().chain(b.exits).collect(),
    }
}
#[derive(Clone, Serialize)]
pub struct Finding {
    pub rule: String,
    pub file: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub line: usize,
    pub column: usize,
    pub message: String,
    pub severity: String,
    pub metadata: serde_json::Value,
    pub traces: Vec<Vec<Step>>,
}
#[derive(Serialize)]
pub struct State {
    pub rule: String,
    pub file: String,
    pub statement: Span,
    pub iteration: Option<usize>,
    pub locals: Option<BTreeMap<String, Vec<Span>>>,
    pub exits: Vec<serde_json::Value>,
}
#[derive(Serialize)]
pub struct Report {
    pub prototype: bool,
    pub analysis: String,
    pub complete: bool,
    pub files: Vec<String>,
    pub findings: Vec<Finding>,
    pub diagnostics: Vec<Diagnostic>,
    pub states: Vec<State>,
}
pub fn position(text: &str, at: usize) -> (usize, usize) {
    let prefix = &text[..at];
    (
        prefix.bytes().filter(|b| *b == b'\n').count() + 1,
        prefix.rsplit('\n').next().unwrap_or("").len() + 1,
    )
}
pub fn finding(rule: &Rule, file: &str, text: &str, span: Span, traces: Vec<Vec<Step>>) -> Finding {
    let (line, column) = position(text, span.start);
    Finding {
        rule: rule.id.clone(),
        file: file.into(),
        start_byte: span.start,
        end_byte: span.end,
        line,
        column,
        message: rule.message.clone(),
        severity: rule.severity.clone(),
        metadata: rule.metadata.clone(),
        traces,
    }
}
pub fn gap(report: &mut Report, file: &str, text: &str, span: Span, code: &str, message: &str) {
    if report
        .diagnostics
        .iter()
        .any(|d| d.file == file && d.span == Some(span) && d.code == code)
    {
        return;
    }
    let (line, column) = position(text, span.start);
    report.complete = false;
    report.diagnostics.push(Diagnostic {
        code: code.into(),
        file: file.into(),
        rule: None,
        message: message.into(),
        line,
        column,
        span: Some(span),
        location_accuracy: "exact UTF-8 byte span; byte column".into(),
    });
}
pub fn syntax_gaps(root: &Syn, file: &str, text: &str, report: &mut Report) {
    let mut nodes = Vec::new();
    root.walk(&mut nodes);
    let functions = nodes
        .iter()
        .filter(|n| n.kind == "function_definition")
        .filter_map(|n| n.field("name").map(|n| n.text.as_str()))
        .collect::<Vec<_>>();
    if nodes.iter().any(|n| n.kind == "call") {
        gap(
            report,
            file,
            text,
            root.span,
            "W_OPAQUE_CALL_EFFECTS",
            "argument/receiver-to-result propagation is modeled; opaque call mutation, descriptors, and callback effects are not fully modeled",
        );
    }
    for n in nodes {
        let warning = match n.kind.as_str() {
            "decorator" => Some((
                "W_DECORATOR",
                "decorator execution and transformed callable semantics are not modeled",
            )),
            "lambda" => Some((
                "W_CLOSURE",
                "lambda/captured-cell semantics are not modeled",
            )),
            "class_definition" => Some((
                "W_CLASS",
                "class creation, descriptors, and method dispatch are not modeled",
            )),
            "default_parameter" | "typed_parameter" | "typed_default_parameter" => Some((
                "W_PARAMETER",
                "default/annotation evaluation is not modeled at function entry",
            )),
            "list" | "dictionary" | "tuple" | "subscript" => Some((
                "W_CONTAINER",
                "container values are unioned; element/alias precision is incomplete",
            )),
            "list_comprehension"
            | "dictionary_comprehension"
            | "set_comprehension"
            | "generator_expression" => Some((
                "W_COMPREHENSION",
                "comprehension scopes/control flow are approximated by expression unions",
            )),
            "global_statement" | "nonlocal_statement" => Some((
                "W_SCOPE",
                "global/nonlocal mutations and captured cells are not modeled",
            )),
            "with_statement" => Some((
                "W_CONTEXT_MANAGER",
                "context-manager entry/exit effects are not modeled",
            )),
            "import_statement" | "import_from_statement" => Some((
                "W_IMPORT_RESOLUTION",
                "import identities/aliases are not resolved; pattern names are matched syntactically",
            )),
            "delete_statement" => Some((
                "W_DELETE",
                "deletion and resulting unbound-name exceptions are not modeled",
            )),
            "yield" | "await" => Some((
                "W_SUSPENSION",
                "generator/async suspension and resumption are not modeled",
            )),
            "match_statement" => Some(("W_MATCH", "match/case control flow is not modeled")),
            _ => None,
        };
        if let Some((code, message)) = warning {
            gap(report, file, text, n.span, code, message);
        }
        if n.kind == "function_definition" && nodes_parent_function(root, n.span) {
            gap(
                report,
                file,
                text,
                n.span,
                "W_CLOSURE",
                "nested functions are analyzed independently; captured cells are not propagated",
            );
        }
        if n.kind == "call"
            && let Some(f) = n.field("function")
        {
            if [
                "eval",
                "exec",
                "getattr",
                "setattr",
                "globals",
                "locals",
                "__import__",
            ]
            .contains(&f.text.as_str())
            {
                gap(
                    report,
                    file,
                    text,
                    n.span,
                    "W_DYNAMIC",
                    "dynamic execution/reflection is not modeled; existing findings are retained",
                );
            }
            if functions.contains(&f.text.as_str()) {
                gap(
                    report,
                    file,
                    text,
                    n.span,
                    "W_FUNCTION_BOUNDARY",
                    "local function bodies are not followed; only argument/receiver-to-result propagation is used",
                );
            }
        }
    }
}
fn nodes_parent_function(n: &Syn, span: Span) -> bool {
    if n.kind == "function_definition" && n.span != span && n.span.contains(span) {
        return true;
    }
    n.children.iter().any(|n| nodes_parent_function(n, span))
}
struct Engine<'a> {
    rule: &'a Rule,
    file: &'a str,
    text: &'a str,
    report: &'a mut Report,
    sources: Vec<(Span, bool)>,
    sanitizers: Vec<(Span, bool)>,
    sinks: Vec<Span>,
    loops: usize,
    show_state: bool,
    iteration: Option<usize>,
    work: usize,
}
impl Engine<'_> {
    fn warning(&mut self, n: &Syn, code: &str, message: &str) {
        gap(self.report, self.file, self.text, n.span, code, message);
    }
    fn eval(&mut self, n: &Syn, env: &mut Env) -> Taint {
        let n = n.peel();
        if self.work == 0 {
            self.warning(
                n,
                "W_ANALYSIS_BUDGET",
                "local evaluation budget exhausted; no clean-scan claim is possible",
            );
            return Taint::default();
        }
        self.work -= 1;
        let mut value = match n.kind.as_str() {
            "identifier" => env.get(&n.text).cloned().unwrap_or_default(),
            "integer" | "float" | "true" | "false" | "none" => Taint::default(),
            "string" => {
                let mut t = Taint::default();
                for c in n.named().into_iter().filter(|c| c.kind == "interpolation") {
                    t.union(&self.eval(c, env));
                }
                t
            }
            "attribute" => n
                .field("object")
                .map(|c| self.eval(c, env))
                .unwrap_or_default()
                .step("receiver", n),
            "assignment" | "named_expression" => {
                let value = n
                    .field("right")
                    .or_else(|| n.field("value"))
                    .map(|r| self.eval(r, env))
                    .unwrap_or_default();
                if let Some(left) = n.field("left").or_else(|| n.field("name")) {
                    self.assign(left, value.clone(), env, n);
                }
                value.step("assignment expression", n)
            }
            "call" => {
                let mut t = Taint::default();
                if let Some(f) = n.field("function") {
                    if f.kind == "attribute" {
                        if let Some(object) = f.field("object") {
                            t.union(&self.eval(object, env));
                        }
                    } else {
                        t.union(&self.eval(f, env));
                    }
                }
                if let Some(args) = n.field("arguments") {
                    for a in args.named() {
                        t.union(&self.eval(a, env));
                    }
                }
                let mutation = n
                    .field("function")
                    .and_then(|f| f.field("attribute"))
                    .is_some_and(|a| {
                        [
                            "append",
                            "extend",
                            "insert",
                            "update",
                            "pop",
                            "remove",
                            "clear",
                            "add",
                            "discard",
                            "__setitem__",
                        ]
                        .contains(&a.text.as_str())
                    });
                if mutation {
                    self.warning(n,"W_MUTATION","mutable receiver/alias effects are overapproximated by contaminating local bindings");
                    let effect = t.clone().step("mutation approximation", n);
                    for value in env.values_mut() {
                        value.union(&effect);
                    }
                    if let Some(object) = n.field("function").and_then(|f| f.field("object")) {
                        env.entry(object.text.clone()).or_default().union(&effect);
                    }
                }
                t.step("call result (arguments/receiver)", n)
            }
            "keyword_argument" => n
                .field("value")
                .map(|n| self.eval(n, env))
                .unwrap_or_default(),
            _ => {
                let mut t = Taint::default();
                for c in n.named() {
                    t.union(&self.eval(c, env));
                }
                t.step("expression", n)
            }
        };
        for (span, exact) in &self.sources {
            if *span == n.span || (!*exact && span.contains(n.span)) {
                let path = vec![Step {
                    kind: "source (rule-defined)".into(),
                    span: *span,
                    text: self.text[span.start..span.end].into(),
                }];
                value.union(&Taint(BTreeMap::from([(*span, path)])));
            }
        }
        if self
            .sanitizers
            .iter()
            .any(|(span, exact)| *span == n.span || (!*exact && span.contains(n.span)))
        {
            value = Taint::default();
        }
        if self.sinks.contains(&n.span) && !value.0.is_empty() {
            let traces = value.clone().step("sink", n).0.into_values().collect();
            self.report
                .findings
                .push(finding(self.rule, self.file, self.text, n.span, traces));
        }
        value
    }
    fn assign(&mut self, target: &Syn, value: Taint, env: &mut Env, statement: &Syn) {
        let target = target.peel();
        if target.kind == "identifier" {
            env.insert(target.text.clone(), value.step("assignment", statement));
        } else if matches!(
            target.kind.as_str(),
            "pattern_list" | "tuple_pattern" | "list_pattern"
        ) {
            self.warning(
                statement,
                "W_UNPACK",
                "unpacking uses a union of all elements, not element-level values",
            );
            for child in target.named() {
                self.assign(child, value.clone(), env, statement);
            }
        } else {
            self.warning(
                statement,
                "W_MUTATION",
                "attribute/subscript/alias writes are overapproximated; no clean verdict",
            );
            let effect = value.step("write/alias approximation", statement);
            for old in env.values_mut() {
                old.union(&effect);
            }
            if let Some(object) = target.field("object").or_else(|| target.field("value")) {
                env.entry(object.text.clone()).or_default().union(&effect);
            }
        }
    }
    fn block(&mut self, block: &Syn, env: Env) -> Flow {
        let mut flow = Flow {
            normal: Some(env),
            exits: Vec::new(),
        };
        for statement in block.named() {
            let Some(env) = flow.normal.take() else {
                break;
            };
            if self.work == 0 {
                self.warning(
                    statement,
                    "W_ANALYSIS_BUDGET",
                    "local evaluation budget exhausted; remaining statements are incomplete",
                );
                flow.normal = Some(env);
                break;
            }
            let next = self.statement(statement, env);
            flow.normal = next.normal;
            flow.exits.extend(next.exits);
        }
        flow
    }
    fn statement(&mut self, n: &Syn, mut env: Env) -> Flow {
        let peeled = n.peel();
        let flow = match peeled.kind.as_str() {
            "assignment" | "augmented_assignment" => {
                let mut value = peeled
                    .field("right")
                    .map(|r| self.eval(r, &mut env))
                    .unwrap_or_default();
                if peeled.kind == "augmented_assignment"
                    && let Some(left) = peeled.field("left")
                {
                    value.union(&self.eval(left, &mut env));
                }
                if let Some(left) = peeled.field("left") {
                    self.assign(left, value, &mut env, peeled);
                }
                Flow {
                    normal: Some(env),
                    exits: vec![],
                }
            }
            "if_statement" | "elif_clause" => {
                if let Some(c) = n.field("condition") {
                    self.eval(c, &mut env);
                }
                let body = n.field("consequence");
                let a = body.map(|b| self.block(b, env.clone())).unwrap_or(Flow {
                    normal: Some(env.clone()),
                    exits: vec![],
                });
                let mut b = Flow {
                    normal: Some(env.clone()),
                    exits: vec![],
                };
                // elif/else nodes are alternatives, never fall-through statements.
                for alt in n
                    .named()
                    .into_iter()
                    .filter(|c| matches!(c.kind.as_str(), "elif_clause" | "else_clause"))
                    .rev()
                {
                    if alt.kind == "else_clause" {
                        b = alt
                            .field("body")
                            .map(|body| self.block(body, env.clone()))
                            .unwrap_or(b);
                    } else {
                        if let Some(c) = alt.field("condition") {
                            let mut temp = env.clone();
                            self.eval(c, &mut temp);
                        }
                        let a = alt
                            .field("consequence")
                            .map(|body| self.block(body, env.clone()))
                            .unwrap_or_default();
                        b = combine(a, b);
                    }
                }
                combine(a, b)
            }
            "for_statement" | "while_statement" => {
                let entry = env.clone();
                let mut head = entry.clone();
                let mut exits = Vec::new();
                let mut breaks: Option<Env> = None;
                let mut converged = false;
                for iteration in 0..self.loops {
                    self.iteration = Some(iteration);
                    let mut input = head.clone();
                    if let Some(c) = n.field("condition") {
                        self.eval(c, &mut input);
                    }
                    if let Some(right) = n.field("right") {
                        let t = self.eval(right, &mut input);
                        if let Some(left) = n.field("left") {
                            self.assign(left, t, &mut input, n);
                        }
                    }
                    let body = n
                        .field("body")
                        .map(|b| self.block(b, input))
                        .unwrap_or_default();
                    let mut back = body.normal.unwrap_or_default();
                    for (kind, state) in body.exits {
                        match kind {
                            Exit::Continue => back = join(&back, &state),
                            Exit::Break => {
                                breaks = Some(breaks.map(|old| join(&old, &state)).unwrap_or(state))
                            }
                            _ => exits.push((kind, state)),
                        }
                    }
                    let next = join(&entry, &back);
                    if signatures(&next) == signatures(&head) {
                        head = next;
                        converged = true;
                        break;
                    }
                    head = next;
                }
                self.iteration = None;
                if !converged {
                    self.warning(
                        n,
                        "W_LOOP_BUDGET",
                        "loop fixed point not reached within the configured iteration bound",
                    );
                }
                let mut normal = Flow {
                    normal: Some(head),
                    exits,
                };
                if let Some(alt) = n.named().into_iter().find(|c| c.kind == "else_clause")
                    && let Some(body) = alt.field("body")
                {
                    let state = normal.normal.take().unwrap_or_default();
                    let end = self.block(body, state);
                    normal.normal = end.normal;
                    normal.exits.extend(end.exits);
                }
                if let Some(b) = breaks {
                    normal.normal = Some(normal.normal.map(|old| join(&old, &b)).unwrap_or(b));
                }
                normal
            }
            "try_statement" => {
                self.warning(n,"W_EXCEPTION_APPROXIMATION","handler entry joins pre/post try-statement states; exception types are not resolved");
                let mut snapshots = env.clone();
                let mut a = Flow {
                    normal: Some(env.clone()),
                    exits: vec![],
                };
                if let Some(body) = n.field("body") {
                    for statement in body.named() {
                        let Some(state) = a.normal.take() else {
                            break;
                        };
                        snapshots = join(&snapshots, &state);
                        let end = self.statement(statement, state);
                        if let Some(s) = &end.normal {
                            snapshots = join(&snapshots, s);
                        }
                        for (_, state) in &end.exits {
                            snapshots = join(&snapshots, state);
                        }
                        a.normal = end.normal;
                        a.exits.extend(end.exits);
                    }
                }
                if let Some(alt) = n.named().into_iter().find(|c| c.kind == "else_clause")
                    && let (Some(body), Some(state)) = (alt.field("body"), a.normal.take())
                {
                    let end = self.block(body, state);
                    a.normal = end.normal;
                    a.exits.extend(end.exits);
                }
                for handler in n.named().into_iter().filter(|c| c.kind == "except_clause") {
                    if let Some(body) = handler.named().into_iter().find(|c| c.kind == "block") {
                        a = combine(a, self.block(body, snapshots.clone()));
                    }
                }
                if let Some(finally) = n
                    .named()
                    .into_iter()
                    .find(|c| c.kind == "finally_clause")
                    .and_then(|c| c.named().into_iter().find(|c| c.kind == "block"))
                {
                    let mut after = Flow::default();
                    if let Some(state) = a.normal {
                        after = combine(after, self.block(finally, state));
                    }
                    for (kind, state) in a.exits {
                        let end = self.block(finally, state);
                        if let Some(state) = end.normal {
                            after.exits.push((kind, state));
                        }
                        after.exits.extend(end.exits);
                    }
                    a = after;
                }
                a
            }
            "return_statement" | "raise_statement" | "break_statement" | "continue_statement" => {
                for c in n.named() {
                    self.eval(c, &mut env);
                }
                let kind = match n.kind.as_str() {
                    "return_statement" => Exit::Return,
                    "raise_statement" => Exit::Raise,
                    "break_statement" => Exit::Break,
                    _ => Exit::Continue,
                };
                Flow {
                    normal: None,
                    exits: vec![(kind, env)],
                }
            }
            "function_definition" | "decorated_definition" | "class_definition" => Flow {
                normal: Some(env),
                exits: vec![],
            },
            "with_statement" => {
                for c in n.named().into_iter().filter(|c| c.kind != "block") {
                    self.eval(c, &mut env);
                }
                n.field("body")
                    .map(|b| self.block(b, env))
                    .unwrap_or_default()
            }
            "pass_statement" | "import_statement" | "import_from_statement" | "comment" => Flow {
                normal: Some(env),
                exits: vec![],
            },
            _ => {
                self.eval(n, &mut env);
                Flow {
                    normal: Some(env),
                    exits: vec![],
                }
            }
        };
        if self.show_state {
            let locals = flow.normal.as_ref().map(signatures);
            let exits=flow.exits.iter().map(|(kind,env)| serde_json::json!({"kind":match kind { Exit::Return=>"return",Exit::Raise=>"raise",Exit::Break=>"break",Exit::Continue=>"continue" },"locals":signatures(env)})).collect();
            self.report.states.push(State {
                rule: self.rule.id.clone(),
                file: self.file.into(),
                statement: n.span,
                iteration: self.iteration,
                locals,
                exits,
            });
        }
        flow
    }
}
pub fn analyze(
    rule: &Rule,
    root: &Syn,
    file: &str,
    text: &str,
    report: &mut Report,
    loops: usize,
    state: bool,
) -> Result<(), String> {
    let mut budget = Budget { left: 200_000 };
    if let Some(formula) = &rule.search {
        for h in matcher::evaluate(formula, root, &mut budget)? {
            report
                .findings
                .push(finding(rule, file, text, h.span, vec![]));
        }
        return Ok(());
    }
    let mut regions = |entries: &[crate::rules::Entry]| -> Result<Vec<(Span, bool)>, String> {
        let mut out = Vec::new();
        for entry in entries {
            for h in matcher::evaluate(&entry.formula, root, &mut budget)? {
                out.push((h.span, entry.exact));
            }
        }
        Ok(out)
    };
    let sources = regions(&rule.sources)?;
    let sanitizers = regions(&rule.sanitizers)?;
    let sinks = regions(&rule.sinks)?.into_iter().map(|(s, _)| s).collect();
    let mut engine = Engine {
        rule,
        file,
        text,
        report,
        sources,
        sanitizers,
        sinks,
        loops,
        show_state: state,
        iteration: None,
        work: 200_000,
    };
    engine.block(root, Env::new());
    let mut nodes = Vec::new();
    root.walk(&mut nodes);
    for function in nodes
        .into_iter()
        .filter(|n| n.kind == "function_definition")
    {
        let mut env = Env::new();
        if let Some(params) = function.field("parameters") {
            for param in params
                .named()
                .into_iter()
                .filter(|p| p.kind == "identifier")
            {
                let t = engine.eval(param, &mut env);
                env.insert(param.text.clone(), t);
            }
        }
        if let Some(body) = function.field("body") {
            engine.block(body, env);
        }
    }
    Ok(())
}
pub fn deduplicate(report: &mut Report) {
    let mut findings = BTreeMap::<(String, String, usize, usize), Finding>::new();
    for finding in report.findings.drain(..) {
        let key = (
            finding.rule.clone(),
            finding.file.clone(),
            finding.start_byte,
            finding.end_byte,
        );
        if let Some(old) = findings.get_mut(&key) {
            for trace in finding.traces {
                let source = trace.first().map(|s| s.span);
                if !old
                    .traces
                    .iter()
                    .any(|t| t.first().map(|s| s.span) == source)
                {
                    old.traces.push(trace);
                }
            }
        } else {
            findings.insert(key, finding);
        }
    }
    report.findings = findings.into_values().collect();
    report
        .diagnostics
        .sort_by_key(|d| (d.file.clone(), d.line, d.column, d.code.clone()));
}
