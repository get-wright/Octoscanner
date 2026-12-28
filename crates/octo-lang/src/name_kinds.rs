//! What the grammars know about names, written down for the matchers: a type, a member, a place,
//! or the name of what is only declared. Such a name stands for no value. Only what is common and
//! certain is written down; every other name counts as a value.

use octo_core::ByteSpan;
use rustc_hash::FxHashMap;
use tree_sitter::Node;

/// What a note says of the name it is on.
const NO_VALUE: bool = false;
pub(crate) const VALUE: bool = true;

/// What holds where the lowerer is.
#[derive(Clone, Copy, Default)]
pub(crate) struct Scope {
    /// The C parser could not place the code here: nothing is noted, every name is a value.
    pub(crate) lost: bool,
    /// The Go grammar reads values here as types: what it takes for a type or a package is read.
    pub(crate) types_are_values: bool,
    /// How many levels of Go braces from here have values for keys.
    keyed: u32,
    /// Below those levels is a type of another package.
    foreign: bool,
}

/// The notes of one tree. A node takes the note on its span.
#[derive(Default)]
pub(crate) struct Names {
    notes: FxHashMap<ByteSpan, bool>,
    pub(crate) scope: Scope,
}

impl Names {
    /// Whether the name at `span` can stand for a value.
    pub(crate) fn of(&self, span: ByteSpan) -> bool {
        self.notes.get(&span).copied().unwrap_or(VALUE)
    }

    /// As [`Names::of`], for a C, C++ or Go leaf, whose kind in the grammar says it too.
    pub(crate) fn of_leaf(&self, span: ByteSpan, kind: &str) -> bool {
        let by_grammar = match kind {
            _ if self.scope.lost => VALUE,
            "type_identifier" | "package_identifier" => self.scope.types_are_values,
            "template_type"
            | "primitive_type"
            | "sized_type_specifier"
            | "placeholder_type_specifier"
            | "field_identifier"
            | "statement_identifier"
            | "label_name"
            | "namespace_identifier"
            | "nested_namespace_specifier" => NO_VALUE,
            _ => VALUE,
        };
        self.notes.get(&span).copied().unwrap_or(by_grammar)
    }

    /// Enters a C or C++ `node`: the nearest declaration or statement around a name says whether
    /// the parser is lost there. Returns what held outside, to be put back in `scope`.
    pub(crate) fn enter_c(&mut self, node: Node<'_>) -> Scope {
        let outer = self.scope;
        // Nothing changes where no parser was lost and none is here; almost all code is such.
        if !outer.lost && !node.has_error() {
            return outer;
        }
        let kind = node.kind();
        if node.is_error() {
            self.scope.lost = true;
        } else if kind.ends_with("_statement")
            || kind.starts_with("preproc_")
            || matches!(
                kind,
                "declaration" | "field_declaration" | "type_definition" | "function_definition"
            )
        {
            self.scope.lost = node.has_error();
        }
        outer
    }

    /// The first note on a span stays: an outer node is seen first and knows more.
    pub(crate) fn note(&mut self, node: Node<'_>, is_value: bool) {
        if !self.scope.lost {
            let span = ByteSpan::new(node.start_byte() as u32, node.end_byte() as u32);
            self.notes.entry(span).or_insert(is_value);
        }
    }

    fn note_field(&mut self, node: Node<'_>, field: &str, is_value: bool) {
        if let Some(part) = node.child_by_field_name(field) {
            self.note(part, is_value);
        }
    }

    /// For the lines of the preprocessor and of imports, which the grammar keeps shallow.
    fn note_all(&mut self, node: Node<'_>) {
        self.note(node, NO_VALUE);
        for child in named_children(node) {
            self.note_all(child);
        }
    }

    /// Notes what a C or C++ `node` says about the names in it.
    pub(crate) fn note_c(&mut self, node: Node<'_>, kind: &str) {
        match kind {
            // `int a;` only declares `a`, but `T a(x);` in a function can construct it from `x`.
            // With a value, as in `if (T a = x)`, nothing is only declared.
            "declaration" if node.child_by_field_name("value").is_none() => {
                let mut cursor = node.walk();
                for declarator in node.children_by_field_name("declarator", &mut cursor) {
                    match possible_arguments(declarator) {
                        Some((arguments, true)) if is_in_function_body(node) => {
                            self.note_arguments(arguments, true);
                        }
                        _ if declarator.kind() != "init_declarator" => {
                            self.note_declarator(declarator, NO_VALUE);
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
                    self.note_declarator(declarator, valued && !is_function(declarator));
                }
            }
            // A default value has a field of its own.
            "parameter_declaration"
            | "optional_parameter_declaration"
            | "variadic_parameter_declaration" => {
                self.note(node, NO_VALUE);
                if let Some(declarator) = node.child_by_field_name("declarator") {
                    self.note_declarator(declarator, NO_VALUE);
                }
            }
            "function_definition" => {
                // `M(a) {}` is a macro with a block, whatever the grammar says.
                if let Some(declarator) = node.child_by_field_name("declarator")
                    && function_declarator(declarator).is_some()
                {
                    // Without a result type it can be a macro with a block: `FOREACH(x, l) {}`.
                    // Outside a function body that takes parameters that can all be arguments.
                    if node.child_by_field_name("type").is_none()
                        && let Some((arguments, all)) = possible_arguments(declarator)
                    {
                        let in_body = is_in_function_body(node);
                        if all || in_body {
                            self.note_arguments(arguments, in_body);
                        }
                    }
                    self.note_declarator(declarator, NO_VALUE);
                }
            }
            "enumerator"
            | "preproc_def"
            | "preproc_function_def"
            | "preproc_ifdef"
            | "preproc_elifdef" => self.note_field(node, "name", NO_VALUE),
            "preproc_params" | "preproc_defined" | "preproc_arg" | "preproc_directive" => {
                self.note_all(node)
            }
            "preproc_include" => self.note_field(node, "path", NO_VALUE),
            // `a.*b` reads `b`.
            "field_expression" => {
                if node.child(1).is_some_and(|op| op.kind() == ".*") {
                    self.note_field(node, "field", VALUE);
                }
            }
            // The grammar can read `sizeof(a)` and `typeof(a)` as made of a type `a`.
            "sizeof_expression" | "alignof_expression" | "macro_type_specifier" => {
                if let Some(of) = node.child_by_field_name("type")
                    && of.named_child_count() == 1
                {
                    self.note(of, VALUE);
                    self.note_field(of, "type", VALUE);
                }
            }
            "type_descriptor" => self.note(node, NO_VALUE),
            _ => {}
        }
    }

    /// Notes what a Go `node` says about the names in it. What holds for its parts is set in
    /// `scope`, which the lowerer takes back when it leaves the node.
    pub(crate) fn note_go(&mut self, node: Node<'_>, kind: &str, source: &str) {
        match kind {
            "parameter_declaration" | "variadic_parameter_declaration" => {
                self.note(node, NO_VALUE);
                self.note_declared_names(node);
            }
            // `var a int` declares, `var a = 1` assigns.
            "var_spec" | "const_spec" if node.child_by_field_name("value").is_none() => {
                self.note_declared_names(node);
            }
            "type_parameter_declaration" => self.note_declared_names(node),
            "type_constraint" => self.note(node, NO_VALUE),
            "import_spec" => self.note_all(node),
            // The grammar takes the argument of `new` for a type, also where it is `f(x)`.
            "call_expression"
                if node
                    .child(0)
                    .is_some_and(|function| &source[function.byte_range()] == "new") =>
            {
                self.scope.types_are_values = true;
            }
            // And `a[i.x][j]` for a type with type arguments.
            "type_instantiation_expression" => self.scope.types_are_values = true,
            // The written type says what the braces are, and what braces inside them are.
            "composite_literal" => {
                self.note_field(node, "type", NO_VALUE);
                self.note_field(node, "body", NO_VALUE);
                (self.scope.keyed, self.scope.foreign) = braces(node.child_by_field_name("type"));
            }
            "literal_value" => {
                self.note_keys(node, source);
                self.scope.keyed = self.scope.keyed.saturating_sub(1);
            }
            _ => {}
        }
    }

    fn note_declared_names(&mut self, node: Node<'_>) {
        let mut cursor = node.walk();
        for name in node.children_by_field_name("name", &mut cursor) {
            self.note(name, NO_VALUE);
        }
    }

    /// Notes the keys in `braces` that are a name alone. An index or a key of a map is a value,
    /// any other key names a member.
    fn note_keys(&mut self, braces: Node<'_>, source: &str) {
        for entry in named_children(braces).filter(|e| e.kind() == "keyed_element") {
            if let Some(key) = entry.named_child(0)
                && let Some(name) = key.named_child(0)
                && name.kind() == "identifier"
            {
                // Go exports upper-case names only: no field of another package is lower case.
                let exported = source[name.byte_range()].starts_with(char::is_uppercase);
                // The name has the span of the key, which is noted with it.
                self.note(
                    name,
                    self.scope.keyed > 0 || (!exported && self.scope.foreign),
                );
            }
        }
    }

    /// Notes what a Python `node` says about the names in it.
    pub(crate) fn note_python(&mut self, node: Node<'_>, kind: &str) {
        match kind {
            // `a`, `a=x`, `a: T`, `*a` and `**a: T`: a default and an annotation are values.
            "parameters" | "lambda_parameters" => {
                self.note(node, NO_VALUE);
                for parameter in named_children(node) {
                    self.note(parameter, NO_VALUE);
                    let name = parameter.child_by_field_name("name");
                    let first = name.or_else(|| parameter.named_child(0));
                    for part in std::iter::successors(first, |part| part.named_child(0)) {
                        self.note(part, NO_VALUE);
                    }
                }
            }
            // `a: int` gives no value.
            "assignment"
                if node.child_by_field_name("type").is_some()
                    && node.child_by_field_name("right").is_none() =>
            {
                self.note_field(node, "left", NO_VALUE);
            }
            "attribute" => self.note_field(node, "attribute", NO_VALUE),
            "except_clause" => {
                for value in named_children(node).filter(|v| v.kind() == "as_pattern") {
                    self.note_field(value, "alias", NO_VALUE);
                }
            }
            "import_statement" | "import_from_statement" | "future_import_statement" => {
                self.note_all(node);
            }
            _ => {}
        }
    }

    /// Notes `declarator` and what it is made of, down to the name.
    fn note_declarator(&mut self, declarator: Node<'_>, is_value: bool) {
        for part in declarator_parts(declarator) {
            self.note(part, is_value);
        }
    }

    /// Notes that the parameters are arguments: the names in them are read. `whole` also takes
    /// `b` in `a * b`, which the grammar reads as what is declared.
    fn note_arguments(&mut self, mut parameters: Vec<Node<'_>>, whole: bool) {
        while let Some(parameter) = parameters.pop() {
            self.note(parameter, VALUE);
            if whole && let Some(declarator) = parameter.child_by_field_name("declarator") {
                for part in declarator_parts(declarator) {
                    self.note(part, VALUE);
                    // `f(b)` in `a * f(b)` reads as a function with a parameter `b`.
                    if let Some(list) = part.child_by_field_name("parameters") {
                        parameters.extend(named_children(list));
                    }
                }
            }
            // `ns::a` is nested: the name is the innermost part.
            let mut part = parameter.child_by_field_name("type");
            while let Some(node) = part {
                self.note(node, VALUE);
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

/// The parameters of `x` in `T x(a, b);` that can be expressions, and whether all of them can.
fn possible_arguments(declarator: Node<'_>) -> Option<(Vec<Node<'_>>, bool)> {
    let function = function_declarator(declarator)?;
    let mut name = function.child_by_field_name("declarator")?;
    // `T x [[maybe_unused]](a);`
    if name.kind() == "attributed_declarator" {
        name = name.named_child(0)?;
    }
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
    let (declarations, arguments): (Vec<_>, Vec<_>) =
        named_children(list).partition(|&p| only_declares(p));
    (!arguments.is_empty()).then_some((arguments, declarations.is_empty()))
}

/// Whether `parameter` in `T x(parameter);` can only declare: its type is no plain name, it has a
/// qualifier such as `const`, or a name follows the type. Anything else can be an expression, as
/// `a * b[0]` and the cast `int(a)` can.
fn only_declares(parameter: Node<'_>) -> bool {
    let names = ["type_identifier", "qualified_identifier", "template_type"];
    let products = ["pointer_declarator", "reference_declarator"];
    let ty = parameter.child_by_field_name("type");
    let declarator = parameter.child_by_field_name("declarator");
    let is_cast = declarator.is_some_and(|d| d.kind() == "abstract_function_declarator");
    !(is_cast || ty.is_some_and(|ty| names.contains(&ty.kind())))
        || named_children(parameter).any(|part| part.kind() == "type_qualifier")
        || declarator
            .filter(|declarator| !products.contains(&declarator.kind()))
            .is_some_and(|d| declarator_parts(d).any(|part| part.kind() == "identifier"))
}

/// How many levels of braces under the written type `ty` have values for keys, as maps, slices and
/// arrays do, and whether the type below them is of another package. Of a map only the value type is
/// followed.
fn braces(mut ty: Option<Node<'_>>) -> (u32, bool) {
    let mut levels = 0;
    while let Some(node) = ty {
        let (inner, level) = match node.kind() {
            "map_type" => (node.child_by_field_name("value"), 1),
            "slice_type" | "array_type" | "implicit_length_array_type" => {
                (node.child_by_field_name("element"), 1)
            }
            "pointer_type" | "parenthesized_type" => (node.named_child(0), 0),
            "generic_type" => (node.child_by_field_name("type"), 0),
            kind => return (levels, kind == "qualified_type"),
        };
        levels += level;
        ty = inner;
    }
    (levels, false)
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
