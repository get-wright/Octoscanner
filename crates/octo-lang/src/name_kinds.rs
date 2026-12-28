//! What the grammars know about names, written down for the matchers: a type, a member, a place,
//! or the name of what is only declared. Such a name stands for no value. Where the grammar leaves
//! it open, nothing is written down, and the name counts as a value.

use octo_core::{ByteSpan, NameKind};
use rustc_hash::FxHashMap;
use tree_sitter::Node;

/// The notes of one tree. A node takes the note on its span.
#[derive(Default)]
pub(crate) struct Names(FxHashMap<ByteSpan, NameKind>);

impl Names {
    pub(crate) fn of(&self, span: ByteSpan) -> NameKind {
        self.0.get(&span).copied().unwrap_or_default()
    }

    /// As [`Names::of`], for a C, C++ or Go leaf, whose kind in the grammar says it too.
    pub(crate) fn of_leaf(&self, span: ByteSpan, kind: &str) -> NameKind {
        let by_grammar = match kind {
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
        self.0.get(&span).copied().unwrap_or(by_grammar)
    }

    /// The first note on a span stays: an outer node is seen first and knows more.
    pub(crate) fn note(&mut self, node: Node<'_>, kind: NameKind) {
        let span = ByteSpan::new(node.start_byte() as u32, node.end_byte() as u32);
        self.0.entry(span).or_insert(kind);
    }

    fn note_field(&mut self, node: Node<'_>, field: &str, kind: NameKind) {
        if let Some(part) = node.child_by_field_name(field) {
            self.note(part, kind);
        }
    }

    /// Notes every name in `node` and the nodes it is made of.
    fn note_all(&mut self, node: Node<'_>, kind: NameKind) {
        let mut rest = vec![node];
        while let Some(node) = rest.pop() {
            self.note(node, kind);
            rest.extend(named_children(node));
        }
    }

    /// Notes what a C or C++ `node` says about the names in it. `may_be_value` tells whether a
    /// parameter can also be read as an expression.
    pub(crate) fn note_c<'t>(&mut self, node: Node<'t>, may_be_value: impl Fn(Node<'t>) -> bool) {
        // Where the parser is lost, a name alone is not known to be a type, and `this->a(x);`
        // among the members of a class can come out as a prototype.
        if node.is_error() || node.has_error() && node.kind().starts_with("preproc_") {
            for part in named_children(node) {
                if matches!(part.kind(), "type_identifier" | "parameter_declaration")
                    || part.kind() == "function_declarator" && node.is_error()
                {
                    self.note_read(part);
                }
            }
        }
        // So may be what a declaration without a type passes: it can be a call.
        let lost = node.has_error()
            && matches!(
                node.kind(),
                "declaration" | "field_declaration" | "type_definition"
            );
        let typeless = node.kind() == "declaration" && node.child_by_field_name("type").is_none();
        if lost || typeless {
            let mut cursor = node.walk();
            for declarator in node.children_by_field_name("declarator", &mut cursor) {
                if lost {
                    self.note_read(declarator);
                } else {
                    self.note_arguments(unnamed_parameters(declarator));
                }
            }
        }
        // `a;` declares nothing: something is lost around it.
        if matches!(node.kind(), "declaration" | "field_declaration")
            && node.child_by_field_name("declarator").is_none()
            && let Some(ty) = node.child_by_field_name("type")
            && ty.kind() == "type_identifier"
        {
            self.note(ty, NameKind::Plain);
        }
        match node.kind() {
            "declaration" => self.note_declaration(node, may_be_value),
            "field_declaration" => self.note_members(node),
            "parameter_declaration"
            | "optional_parameter_declaration"
            | "variadic_parameter_declaration" => {
                // After an error it can be anything. A default value has a field of its own.
                if node.has_error() {
                    self.note_read(node);
                } else {
                    self.note(node, NameKind::Declared);
                    if let Some(declarator) = node.child_by_field_name("declarator") {
                        self.note_declarator(declarator, NameKind::Declared);
                    }
                }
            }
            // The names of K&R `int f(a) int a;`.
            "parameter_list" => {
                for name in named_children(node).filter(|c| c.kind() == "identifier") {
                    self.note(name, NameKind::Declared);
                }
            }
            "function_definition" => {
                let Some(declarator) = node.child_by_field_name("declarator") else {
                    return;
                };
                // Without a result type it can be a macro with a block: `FOREACH(x, list) {}`.
                if node.child_by_field_name("type").is_none()
                    && let Some(arguments) = possible_arguments(declarator, &may_be_value)
                {
                    self.note_arguments(arguments);
                }
                // After an error, a name alone in the list can be an argument.
                if node.has_error() {
                    self.note_arguments(unnamed_parameters(declarator));
                }
                self.note_declarator(declarator, NameKind::Declared);
            }
            "enumerator"
            | "concept_definition"
            | "preproc_def"
            | "preproc_function_def"
            | "preproc_ifdef"
            | "preproc_elifdef" => self.note_field(node, "name", NameKind::Declared),
            "gnu_asm_input_operand" | "gnu_asm_output_operand" => {
                self.note_field(node, "symbol", NameKind::Declared);
            }
            "preproc_params" | "preproc_defined" | "preproc_arg" | "preproc_directive" => {
                self.note_all(node, NameKind::Declared)
            }
            // `#if a` and `#if 1`; in `#if a > 1` the name is compared, as in code.
            "preproc_if" | "preproc_elif" => {
                if let Some(condition) = node.child_by_field_name("condition")
                    && condition.named_child_count() == 0
                {
                    self.note(condition, NameKind::Declared);
                }
            }
            "preproc_include" => self.note_field(node, "path", NameKind::Place),
            "using_declaration" => self.note_all(node, NameKind::Place),
            // `[a]` and `[&a]`; in `[a = b]` the initializer is a node of its own. A lost parser
            // sees captures in `new T *[n]` as well.
            "lambda_capture_specifier"
                if node
                    .parent()
                    .is_some_and(|p| p.kind() == "lambda_expression") =>
            {
                for capture in named_children(node) {
                    if matches!(capture.kind(), "identifier" | "parameter_pack_expansion") {
                        self.note_all(capture, NameKind::Declared);
                    }
                }
            }
            // The member or the base in `: a(1)`.
            "field_initializer" => {
                if let Some(member) = node.named_child(0) {
                    self.note(member, NameKind::Member);
                }
            }
            "field_expression" => {
                if let Some(mut field) = node.child_by_field_name("field") {
                    // `a.*b` and `a->*b` read `b`. The grammar does not know the second one.
                    let pointed_at = field
                        .prev_sibling()
                        .is_some_and(|op| op.kind() == ".*" || op.is_error());
                    let kind = if pointed_at {
                        NameKind::Plain
                    } else {
                        NameKind::Member
                    };
                    self.note(field, kind);
                    // In `a.template b<T>` the name is one level down.
                    while field.kind() == "dependent_name"
                        && let Some(inner) = field.named_child(0)
                    {
                        self.note(inner, kind);
                        field = inner;
                    }
                }
            }
            // The grammar does not know `goto *a`.
            "goto_statement" => {
                if let Some(label) = node.child_by_field_name("label")
                    && label.prev_sibling().is_some_and(|star| star.is_error())
                {
                    self.note(label, NameKind::Plain);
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
            "linkage_specification" => self.note_field(node, "value", NameKind::Place),
            _ => {}
        }
    }

    /// Notes what a Go `node` says about the names in it.
    pub(crate) fn note_go(&mut self, node: Node<'_>) {
        match node.kind() {
            "parameter_declaration" | "variadic_parameter_declaration" => {
                self.note(node, NameKind::Declared);
                self.note_field_names(node, NameKind::Declared);
            }
            // `var a int` declares, `var a = 1` assigns.
            "var_spec" | "const_spec" if node.child_by_field_name("value").is_none() => {
                self.note_field_names(node, NameKind::Declared);
            }
            "type_parameter_declaration" => self.note_field_names(node, NameKind::Declared),
            // An embedded type is a field as well.
            "field_declaration" if node.child_by_field_name("name").is_none() => {
                if let Some(mut ty) = node.child_by_field_name("type") {
                    while let Some(inner) = ty
                        .child_by_field_name("type")
                        .or_else(|| ty.child_by_field_name("name"))
                    {
                        ty = inner;
                    }
                    self.note(ty, NameKind::Plain);
                }
            }
            "interface_type" => {
                for element in named_children(node) {
                    if element.kind() == "type_elem"
                        && element.named_child_count() == 1
                        && let Some(embedded) = element.named_child(0)
                        && embedded.kind() == "type_identifier"
                    {
                        self.note(embedded, NameKind::Plain);
                    }
                }
            }
            "import_spec" => self.note_all(node, NameKind::Place),
            // `new(*p)` copies what `p` points to; the grammar reads a pointer type.
            "argument_list" => {
                for argument in named_children(node).filter(|a| a.kind() == "pointer_type") {
                    self.note_read(argument);
                }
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
            // The grammar reads `f[T](x)` and `a[i.x][j]` as types with type arguments.
            "type_conversion_expression" | "type_instantiation_expression" => {
                if let Some(ty) = node.child_by_field_name("type")
                    && ty.kind() == "generic_type"
                    && let Some(base) = ty.child_by_field_name("type")
                    && let Some(arguments) = ty.child_by_field_name("type_arguments")
                {
                    self.note_read(base);
                    // One argument can be an index, and so can what follows it.
                    if arguments.named_child_count() == 1 {
                        let operand = node.child_by_field_name("operand");
                        for part in named_children(node).filter(|&c| Some(c) != operand) {
                            self.note_read(part);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Notes that what the grammar takes for types and packages in `node` can be values.
    fn note_read(&mut self, node: Node<'_>) {
        let mut rest = vec![node];
        while let Some(node) = rest.pop() {
            if matches!(node.kind(), "type_identifier" | "package_identifier") {
                self.note(node, NameKind::Plain);
            }
            rest.extend(named_children(node));
        }
    }

    fn note_field_names(&mut self, node: Node<'_>, kind: NameKind) {
        let mut cursor = node.walk();
        for name in node.children_by_field_name("name", &mut cursor) {
            self.note(name, kind);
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
    pub(crate) fn note_python(&mut self, node: Node<'_>) {
        match node.kind() {
            "parameters" | "lambda_parameters" => {
                self.note(node, NameKind::Declared);
                for parameter in named_children(node) {
                    self.note_parameter(parameter);
                }
            }
            "function_definition" | "class_definition" => {
                if let Some(list) = node.child_by_field_name("type_parameters")
                    && !list.has_error()
                {
                    for parameter in named_children(list) {
                        self.note_first_name(parameter, NameKind::Declared);
                    }
                }
            }
            // The grammar also reads `type(a).b = c` as an alias.
            "type_alias_statement" => {
                if let Some(left) = node.child_by_field_name("left")
                    && let Some(name) = left.named_child(0)
                    && matches!(name.kind(), "identifier" | "generic_type")
                {
                    self.note_first_name(name, NameKind::Declared);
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
            "case_clause" => {
                for pattern in named_children(node).filter(|p| p.kind() == "case_pattern") {
                    self.note_case_pattern(pattern);
                }
            }
            "import_statement" | "import_from_statement" | "future_import_statement" => {
                self.note_all(node, NameKind::Place);
            }
            _ => {}
        }
    }

    /// `a`, `a=x`, `a: T`, `*a` and `**a: T` in a parameter list. A default and an annotation
    /// are values.
    fn note_parameter(&mut self, parameter: Node<'_>) {
        self.note(parameter, NameKind::Declared);
        if let Some(name) = parameter.child_by_field_name("name") {
            self.note(name, NameKind::Declared);
        } else if let Some(mut first) = parameter.named_child(0) {
            self.note(first, NameKind::Declared);
            while let Some(inner) = first.named_child(0) {
                self.note(inner, NameKind::Declared);
                first = inner;
            }
        }
    }

    fn note_first_name(&mut self, mut node: Node<'_>, kind: NameKind) {
        while let Some(inner) = node.named_child(0) {
            node = inner;
        }
        self.note(node, kind);
    }

    /// The names that a `case` pattern binds or only names.
    fn note_case_pattern(&mut self, pattern: Node<'_>) {
        let mut rest = vec![pattern];
        while let Some(node) = rest.pop() {
            let mut parts = named_children(node);
            match node.kind() {
                // `case a` binds `a`; in `case a.b` the object is read.
                "dotted_name" => {
                    if node.named_child_count() == 1 {
                        self.note_all(node, NameKind::Declared);
                    } else {
                        for member in parts.skip(1) {
                            self.note(member, NameKind::Member);
                        }
                    }
                    continue;
                }
                "splat_pattern" => self.note_all(node, NameKind::Declared),
                // The class in `case a()` is read.
                "class_pattern" => {
                    if parts
                        .next()
                        .is_some_and(|class| class.named_child_count() > 1)
                    {
                        parts = named_children(node);
                    }
                }
                "keyword_pattern" => {
                    if let Some(name) = parts.next() {
                        self.note(name, NameKind::Member);
                    }
                }
                "as_pattern" => {
                    if let Some(alias) = parts.last() {
                        self.note(alias, NameKind::Declared);
                    }
                    parts = named_children(node);
                }
                _ => {}
            }
            rest.extend(parts);
        }
    }

    /// `int a;` only declares `a`, but `T a(x);` in a function can construct it from `x`.
    fn note_declaration<'t>(&mut self, node: Node<'t>, may_be_value: impl Fn(Node<'t>) -> bool) {
        // `if (T a = x)` gives a value. After an error nobody knows what belongs to what.
        if node.has_error() || node.child_by_field_name("value").is_some() {
            return;
        }
        let mut cursor = node.walk();
        for declarator in node.children_by_field_name("declarator", &mut cursor) {
            if declarator.kind() == "init_declarator" {
                continue;
            }
            match possible_arguments(declarator, &may_be_value) {
                Some(arguments) if is_in_function_body(node) => self.note_arguments(arguments),
                _ => self.note_declarator(declarator, NameKind::Declared),
            }
        }
    }

    /// The members of a struct or a class: `int a = 1;` and `int a : 3;` give `a` a value or a
    /// width, `int a;` does not.
    fn note_members(&mut self, node: Node<'_>) {
        let mut cursor = node.walk();
        let mut open = None;
        let mut more = cursor.goto_first_child();
        while more {
            let part = cursor.node();
            let is_value =
                cursor.field_name() == Some("default_value") || part.kind() == "bitfield_clause";
            if cursor.field_name() == Some("declarator") {
                open = Some(part);
            } else if let Some(declarator) = open
                && (is_value && !is_function(declarator) || matches!(part.kind(), "," | ";"))
            {
                let kind = if is_value || node.has_error() {
                    NameKind::Plain
                } else {
                    NameKind::Declared
                };
                self.note_declarator(declarator, kind);
                open = None;
            }
            more = cursor.goto_next_sibling();
        }
    }

    /// Notes `declarator` and what it is made of, down to the name.
    fn note_declarator(&mut self, mut node: Node<'_>, kind: NameKind) {
        loop {
            self.note(node, kind);
            let inner = match node.kind() {
                "reference_declarator"
                | "parenthesized_declarator"
                | "attributed_declarator"
                | "variadic_declarator" => named_children(node).next(),
                "qualified_identifier" => node.child_by_field_name("name"),
                _ => node.child_by_field_name("declarator"),
            };
            let Some(inner) = inner else { return };
            node = inner;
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

/// The parameters of `x` in `T x(a, b);`, if all of them can be read as expressions.
fn possible_arguments<'t>(
    mut declarator: Node<'t>,
    may_be_value: &impl Fn(Node<'t>) -> bool,
) -> Option<Vec<Node<'t>>> {
    while matches!(
        declarator.kind(),
        "pointer_declarator" | "reference_declarator"
    ) {
        declarator = declarator
            .child_by_field_name("declarator")
            .or_else(|| named_children(declarator).next())?;
    }
    let name = declarator.child_by_field_name("declarator")?;
    let is_name = matches!(name.kind(), "identifier" | "structured_binding_declarator");
    if declarator.kind() != "function_declarator" || !is_name {
        return None;
    }
    let list = declarator.child_by_field_name("parameters")?;
    let parameters: Vec<_> = named_children(list).filter(|c| !c.is_error()).collect();
    let all = parameters
        .iter()
        .all(|&p| p.kind() == "parameter_declaration" && may_be_value(p));
    (all && !parameters.is_empty()).then_some(parameters)
}

/// The parameters in `declarator` that are a type or a name alone.
fn unnamed_parameters(mut declarator: Node<'_>) -> Vec<Node<'_>> {
    while declarator.kind() != "function_declarator" {
        let Some(inner) = declarator.child_by_field_name("declarator") else {
            return Vec::new();
        };
        declarator = inner;
    }
    let Some(list) = declarator.child_by_field_name("parameters") else {
        return Vec::new();
    };
    named_children(list)
        .filter(|p| p.child_by_field_name("declarator").is_none())
        .collect()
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

/// Whether `declarator` declares a function, not a pointer to one.
fn is_function(mut declarator: Node<'_>) -> bool {
    while matches!(
        declarator.kind(),
        "pointer_declarator" | "reference_declarator"
    ) {
        let Some(inner) = declarator
            .child_by_field_name("declarator")
            .or_else(|| named_children(declarator).next())
        else {
            return false;
        };
        declarator = inner;
    }
    declarator.kind() == "function_declarator"
        && declarator
            .child_by_field_name("declarator")
            .is_some_and(|name| name.kind() != "parenthesized_declarator")
}
