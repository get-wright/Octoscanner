//! What the grammars know about names, written down for the matchers: a type, a member, a place,
//! or the name of what is only declared. Such a name stands for no value. Only what is common and
//! certain is written down; every other name counts as a value.

use octo_core::{ByteSpan, NameKind};
use rustc_hash::FxHashMap;
use tree_sitter::Node;

/// The notes of one tree. A node takes the note on its span.
#[derive(Default)]
pub(crate) struct Names {
    notes: FxHashMap<ByteSpan, NameKind>,
    /// The C parser could not place the code that is being lowered: nothing is noted in it.
    pub(crate) lost: bool,
}

impl Names {
    pub(crate) fn of(&self, span: ByteSpan) -> NameKind {
        self.notes.get(&span).copied().unwrap_or_default()
    }

    /// As [`Names::of`], for a C, C++ or Go leaf, whose kind in the grammar says it too.
    pub(crate) fn of_leaf(&self, span: ByteSpan, kind: &str) -> NameKind {
        let by_grammar = match kind {
            _ if self.lost => NameKind::Plain,
            "type_identifier"
            | "template_type"
            | "primitive_type"
            | "sized_type_specifier"
            | "placeholder_type_specifier" => NameKind::Type,
            "field_identifier" => NameKind::Member,
            "statement_identifier"
            | "label_name"
            | "namespace_identifier"
            | "nested_namespace_specifier"
            | "package_identifier" => NameKind::Place,
            _ => NameKind::Plain,
        };
        self.notes.get(&span).copied().unwrap_or(by_grammar)
    }

    /// Enters a C or C++ `node`: the nearest declaration or statement around a name says whether
    /// the parser is lost there. Returns what held outside.
    pub(crate) fn enter(&mut self, node: Node<'_>) -> bool {
        let outer = self.lost;
        // Nothing changes where no parser was lost and none is here; almost all code is such.
        if !outer && !node.has_error() {
            return outer;
        }
        let kind = node.kind();
        if node.is_error() {
            self.lost = true;
        } else if kind.ends_with("_statement")
            || kind.starts_with("preproc_")
            || matches!(
                kind,
                "declaration" | "field_declaration" | "type_definition" | "function_definition"
            )
        {
            self.lost = node.has_error();
        }
        outer
    }

    /// The first note on a span stays: an outer node is seen first and knows more.
    pub(crate) fn note(&mut self, node: Node<'_>, kind: NameKind) {
        if !self.lost {
            let span = ByteSpan::new(node.start_byte() as u32, node.end_byte() as u32);
            self.notes.entry(span).or_insert(kind);
        }
    }

    fn note_field(&mut self, node: Node<'_>, field: &str, kind: NameKind) {
        if let Some(part) = node.child_by_field_name(field) {
            self.note(part, kind);
        }
    }

    fn note_all(&mut self, node: Node<'_>, kind: NameKind) {
        self.note(node, kind);
        for child in named_children(node) {
            self.note_all(child, kind);
        }
    }

    /// Notes what a C or C++ `node` says about the names in it. `may_be_value` tells whether a
    /// parameter can also be read as an expression.
    pub(crate) fn note_c<'t>(
        &mut self,
        node: Node<'t>,
        kind: &str,
        may_be_value: impl Fn(Node<'t>) -> bool,
    ) {
        match kind {
            // `int a;` only declares `a`, but `T a(x);` in a function can construct it from `x`.
            // With a value, as in `if (T a = x)`, nothing is only declared.
            "declaration" if node.child_by_field_name("value").is_none() => {
                let mut cursor = node.walk();
                for declarator in node.children_by_field_name("declarator", &mut cursor) {
                    match possible_arguments(declarator, &may_be_value) {
                        Some(arguments) if is_in_function_body(node) => {
                            self.note_arguments(arguments);
                        }
                        _ if declarator.kind() != "init_declarator" => {
                            self.note_declarator(declarator, NameKind::Declared);
                        }
                        _ => {}
                    }
                }
            }
            // `int a;` in a class declares a member; `int a = 1;` and `int a : 3;` give it a
            // value or a width.
            "field_declaration" => {
                let valued = node.child_by_field_name("default_value").is_some()
                    || named_children(node).any(|part| part.kind() == "bitfield_clause");
                let mut cursor = node.walk();
                for declarator in node.children_by_field_name("declarator", &mut cursor) {
                    // `virtual void a() = 0;` gives `a` none.
                    let kind = if valued && !is_function(declarator) {
                        NameKind::Plain
                    } else {
                        NameKind::Declared
                    };
                    self.note_declarator(declarator, kind);
                }
            }
            // A default value has a field of its own.
            "parameter_declaration"
            | "optional_parameter_declaration"
            | "variadic_parameter_declaration" => {
                self.note(node, NameKind::Declared);
                if let Some(declarator) = node.child_by_field_name("declarator") {
                    self.note_declarator(declarator, NameKind::Declared);
                }
            }
            "function_definition" => {
                // `M(a) {}` is a macro with a block, whatever the grammar says.
                if let Some(declarator) = node.child_by_field_name("declarator")
                    && function_declarator(declarator).is_some()
                {
                    // Without a result type it can be a macro with a block: `FOREACH(x, l) {}`.
                    if node.child_by_field_name("type").is_none()
                        && let Some(arguments) = possible_arguments(declarator, &may_be_value)
                    {
                        self.note_arguments(arguments);
                    }
                    self.note_declarator(declarator, NameKind::Declared);
                }
            }
            "enumerator"
            | "preproc_def"
            | "preproc_function_def"
            | "preproc_ifdef"
            | "preproc_elifdef" => self.note_field(node, "name", NameKind::Declared),
            "preproc_params" | "preproc_defined" | "preproc_arg" | "preproc_directive" => {
                self.note_all(node, NameKind::Declared)
            }
            "preproc_include" => self.note_field(node, "path", NameKind::Place),
            // `a.*b` reads `b`.
            "field_expression" => {
                if node.child(1).is_some_and(|op| op.kind() == ".*") {
                    self.note_field(node, "field", NameKind::Plain);
                }
            }
            // The grammar can read `sizeof(a)` and `typeof(a)` as made of a type `a`.
            "sizeof_expression" | "alignof_expression" | "macro_type_specifier" => {
                if let Some(of) = node.child_by_field_name("type")
                    && of.named_child_count() == 1
                {
                    self.note(of, NameKind::Plain);
                    self.note_field(of, "type", NameKind::Plain);
                }
            }
            "type_descriptor" => self.note(node, NameKind::Type),
            _ => {}
        }
    }

    /// Notes what a Go `node` says about the names in it.
    pub(crate) fn note_go(&mut self, node: Node<'_>, kind: &str) {
        match kind {
            "parameter_declaration" | "variadic_parameter_declaration" => {
                self.note(node, NameKind::Declared);
                self.note_declared_names(node);
            }
            // `var a int` declares, `var a = 1` assigns.
            "var_spec" | "const_spec" if node.child_by_field_name("value").is_none() => {
                self.note_declared_names(node);
            }
            "type_parameter_declaration" => self.note_declared_names(node),
            "type_constraint" => self.note(node, NameKind::Type),
            "import_spec" => self.note_all(node, NameKind::Place),
            // `new(*p)` copies what `p` points to; the grammar reads a pointer type.
            "argument_list" => {
                for argument in named_children(node).filter(|a| a.kind() == "pointer_type") {
                    self.note_read(argument);
                }
            }
            // The grammar reads `a[i.x][j]` and `f[T](x)` as types with type arguments.
            "type_conversion_expression" | "type_instantiation_expression"
                if node
                    .child_by_field_name("type")
                    .is_some_and(|ty| ty.kind() == "generic_type") =>
            {
                self.note_read(node);
            }
            // `T{a: 1}`: the braces are a part of the literal. In a map or an array a key is a
            // value; otherwise, and where no type is written, it names a member.
            "composite_literal" => {
                let ty = node.child_by_field_name("type").map(|ty| ty.kind());
                self.note_field(node, "type", NameKind::Type);
                if let Some(body) = node.child_by_field_name("body") {
                    self.note(body, NameKind::Type);
                    if matches!(
                        ty,
                        Some(
                            "map_type" | "slice_type" | "array_type" | "implicit_length_array_type"
                        )
                    ) {
                        self.note_keys(body, NameKind::Plain);
                    }
                }
            }
            "literal_value" => self.note_keys(node, NameKind::Member),
            _ => {}
        }
    }

    /// Notes that what the grammar takes for types and packages in `node` can be values.
    fn note_read(&mut self, node: Node<'_>) {
        if matches!(node.kind(), "type_identifier" | "package_identifier") {
            self.note(node, NameKind::Plain);
        }
        for child in named_children(node) {
            self.note_read(child);
        }
    }

    fn note_declared_names(&mut self, node: Node<'_>) {
        let mut cursor = node.walk();
        for name in node.children_by_field_name("name", &mut cursor) {
            self.note(name, NameKind::Declared);
        }
    }

    /// Notes the keys of the entries in `body` that are a name alone.
    fn note_keys(&mut self, body: Node<'_>, kind: NameKind) {
        for entry in named_children(body).filter(|e| e.kind() == "keyed_element") {
            if let Some(key) = entry.named_child(0)
                && let Some(name) = key.named_child(0)
                && name.kind() == "identifier"
            {
                self.note(key, kind);
                self.note(name, kind);
            }
        }
    }

    /// Notes what a Python `node` says about the names in it.
    pub(crate) fn note_python(&mut self, node: Node<'_>, kind: &str) {
        match kind {
            // `a`, `a=x`, `a: T`, `*a` and `**a: T`: a default and an annotation are values.
            "parameters" | "lambda_parameters" => {
                self.note(node, NameKind::Declared);
                for parameter in named_children(node) {
                    self.note(parameter, NameKind::Declared);
                    let name = parameter.child_by_field_name("name");
                    let first = name.or_else(|| parameter.named_child(0));
                    for part in std::iter::successors(first, |part| part.named_child(0)) {
                        self.note(part, NameKind::Declared);
                    }
                }
            }
            // `a: int` gives no value.
            "assignment"
                if node.child_by_field_name("type").is_some()
                    && node.child_by_field_name("right").is_none() =>
            {
                self.note_field(node, "left", NameKind::Declared);
            }
            "attribute" => self.note_field(node, "attribute", NameKind::Member),
            "except_clause" => {
                for value in named_children(node).filter(|v| v.kind() == "as_pattern") {
                    self.note_field(value, "alias", NameKind::Declared);
                }
            }
            "import_statement" | "import_from_statement" | "future_import_statement" => {
                self.note_all(node, NameKind::Place);
            }
            _ => {}
        }
    }

    /// Notes `declarator` and what it is made of, down to the name.
    fn note_declarator(&mut self, declarator: Node<'_>, kind: NameKind) {
        for part in declarator_parts(declarator) {
            self.note(part, kind);
        }
    }

    /// Notes that the parameters are arguments: the names in them are read.
    fn note_arguments(&mut self, parameters: Vec<Node<'_>>) {
        for parameter in parameters {
            self.note(parameter, NameKind::Plain);
            // `ns::a` is nested: the name is the innermost part.
            let mut part = parameter.child_by_field_name("type");
            while let Some(node) = part {
                self.note(node, NameKind::Plain);
                part = node.child_by_field_name("name");
            }
        }
    }
}

fn named_children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count())
        .filter_map(move |i| node.named_child(i as u32))
        .filter(|child| !child.is_extra())
}

/// `declarator`, the declarator or name it is made of, and so on.
fn declarator_parts(declarator: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    std::iter::successors(Some(declarator), |node| {
        node.child_by_field_name("declarator")
            .or_else(|| match node.kind() {
                "reference_declarator"
                | "parenthesized_declarator"
                | "attributed_declarator"
                | "variadic_declarator" => named_children(*node).next(),
                "qualified_identifier" => node.child_by_field_name("name"),
                _ => None,
            })
    })
}

/// The `a(..)` in `*a(..)`.
fn function_declarator(declarator: Node<'_>) -> Option<Node<'_>> {
    declarator_parts(declarator).find(|part| part.kind() == "function_declarator")
}

/// Whether `declarator` declares a function, not a pointer to one.
fn is_function(declarator: Node<'_>) -> bool {
    function_declarator(declarator)
        .and_then(|function| function.child_by_field_name("declarator"))
        .is_some_and(|name| name.kind() != "parenthesized_declarator")
}

/// The parameters of `x` in `T x(a, b);`, if all of them can be read as expressions.
fn possible_arguments<'t>(
    declarator: Node<'t>,
    may_be_value: &impl Fn(Node<'t>) -> bool,
) -> Option<Vec<Node<'t>>> {
    let function = function_declarator(declarator)?;
    let name = function.child_by_field_name("declarator")?;
    // `else ns::f(x);` can come out as a prototype.
    let names = [
        "identifier",
        "structured_binding_declarator",
        "qualified_identifier",
    ];
    if !names.contains(&name.kind()) {
        return None;
    }
    let list = function.child_by_field_name("parameters")?;
    let parameters: Vec<_> = named_children(list).collect();
    let all = parameters.iter().all(|&p| may_be_value(p));
    (all && !parameters.is_empty()).then_some(parameters)
}

fn is_in_function_body(node: Node<'_>) -> bool {
    std::iter::successors(node.parent(), Node::parent)
        .find_map(|outer| match outer.kind() {
            "compound_statement" => Some(true),
            "field_declaration_list" | "declaration_list" => Some(false),
            _ => None,
        })
        .unwrap_or(false)
}
