//! Dependency and syntax probes only: no rule rewriting, matcher, or taint solver.

use serde_json::{Value, json};
use tree_sitter::{
    InputEdit, Language, Node, Parser, Point, Query, QueryCursor, StreamingIterator, Tree,
};

#[derive(Clone, Copy)]
enum Grammar {
    Python,
    Go,
    C,
    Cpp,
}

impl Grammar {
    fn name(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::Go => "go",
            Self::C => "c",
            Self::Cpp => "cpp",
        }
    }

    fn version(self) -> &'static str {
        match self {
            Self::Python | Self::Go => "0.25.0",
            Self::C => "0.24.2",
            Self::Cpp => "0.23.4",
        }
    }

    fn language(self) -> Language {
        match self {
            Self::Python => tree_sitter_python::LANGUAGE.into(),
            Self::Go => tree_sitter_go::LANGUAGE.into(),
            Self::C => tree_sitter_c::LANGUAGE.into(),
            Self::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        }
    }

    fn parser(self) -> Parser {
        let mut parser = Parser::new();
        parser
            .set_language(&self.language())
            .expect("pinned grammar must load");
        parser
    }

    fn program(self) -> &'static str {
        match self {
            Self::Python => "def f(value):\n    return sink(value)\n",
            Self::Go => "package main\nfunc f(value string) { sink(value) }\n",
            Self::C => "void f(int value) { sink(value); }\n",
            Self::Cpp => "void f(int value) { sink(value); }\n",
        }
    }
}

fn parse(grammar: Grammar, source: &str) -> Tree {
    grammar
        .parser()
        .parse(source, None)
        .expect("small probe must parse")
}

fn recovery_nodes(node: Node<'_>, output: &mut Vec<Value>) {
    if node.is_error() || node.is_missing() {
        output.push(json!({
            "kind": node.kind(),
            "is_error": node.is_error(),
            "is_missing": node.is_missing(),
            "start_byte": node.start_byte(),
            "end_byte": node.end_byte(),
        }));
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        recovery_nodes(child, output);
    }
}

fn inspect(grammar: Grammar, label: &str, source: &str) -> Value {
    let tree = parse(grammar, source);
    let root = tree.root_node();
    let mut recovered = Vec::new();
    recovery_nodes(root, &mut recovered);
    json!({
        "language": grammar.name(),
        "case": label,
        "source": source,
        "has_error": root.has_error(),
        "sexp": root.to_sexp(),
        "recovery_nodes": recovered,
    })
}

fn syntax_probes() -> Vec<Value> {
    let mut probes = Vec::new();
    for grammar in [Grammar::Python, Grammar::Go, Grammar::C, Grammar::Cpp] {
        probes.push(inspect(grammar, "ordinary_program", grammar.program()));
    }
    for (grammar, label, source) in [
        (Grammar::Python, "raw_metavariable", "sink($VALUE)\n"),
        (
            Grammar::Go,
            "raw_metavariable",
            "package main\nfunc f() { sink($VALUE) }\n",
        ),
        (
            Grammar::C,
            "raw_metavariable",
            "void f(void) { sink($VALUE); }\n",
        ),
        (
            Grammar::Cpp,
            "raw_metavariable",
            "void f() { sink($VALUE); }\n",
        ),
        (Grammar::Python, "call_ellipsis", "sink(...)\n"),
        (
            Grammar::Go,
            "call_ellipsis",
            "package main\nfunc f() { sink(...) }\n",
        ),
        (Grammar::C, "call_ellipsis", "void f(void) { sink(...); }\n"),
        (Grammar::Cpp, "call_ellipsis", "void f() { sink(...); }\n"),
        (
            Grammar::Python,
            "function_ellipsis",
            "def f(...):\n    ...\n",
        ),
        (
            Grammar::Python,
            "standalone_return_fragment",
            "return value\n",
        ),
        (
            Grammar::Go,
            "standalone_statement_fragment",
            "sink(value)\n",
        ),
        (
            Grammar::C,
            "standalone_statement_fragment",
            "return value;\n",
        ),
        (
            Grammar::Cpp,
            "standalone_statement_fragment",
            "return value;\n",
        ),
        (Grammar::C, "missing_semicolon", "int value = 1\n"),
    ] {
        probes.push(inspect(grammar, label, source));
    }
    probes
}

fn call_capture(source: &str) -> Value {
    let language = Grammar::Python.language();
    let tree = parse(Grammar::Python, source);
    let query = Query::new(&language, "(call function: (identifier) @callee) @call")
        .expect("Python call query must compile");
    let mut cursor = QueryCursor::new();
    cursor.set_match_limit(1024);
    let mut matches = cursor.matches(&query, tree.root_node(), source.as_bytes());
    let mut captures = Vec::new();
    while let Some(found) = matches.next() {
        for capture in found.captures() {
            let node = capture.node;
            captures.push(json!({
                "name": query.capture_names()[capture.index as usize],
                "text": node.utf8_text(source.as_bytes()).expect("valid UTF-8 source"),
                "start_byte": node.start_byte(),
                "end_byte": node.end_byte(),
                "start_row": node.start_position().row,
                "start_column_bytes": node.start_position().column,
            }));
        }
    }
    drop(matches);
    json!({
        "source": source,
        "captures": captures,
        "did_exceed_match_limit": cursor.did_exceed_match_limit(),
    })
}

fn incremental_probe() -> Value {
    let before = "value = alpha\n";
    let after = "value = omega\n";
    let mut parser = Grammar::Python.parser();
    let mut old_tree = parser.parse(before, None).unwrap();
    old_tree.edit(&InputEdit {
        start_byte: 8,
        old_end_byte: 13,
        new_end_byte: 13,
        start_position: Point::new(0, 8),
        old_end_position: Point::new(0, 13),
        new_end_position: Point::new(0, 13),
    });
    let incremental = parser.parse(after, Some(&old_tree)).unwrap();
    let fresh = parse(Grammar::Python, after);
    let changed: Vec<_> = old_tree
        .changed_ranges(&incremental)
        .map(|range| json!({"start_byte": range.start_byte, "end_byte": range.end_byte}))
        .collect();
    json!({
        "before": before,
        "after": after,
        "has_error": incremental.root_node().has_error(),
        "incremental_sexp": incremental.root_node().to_sexp(),
        "fresh_sexp": fresh.root_node().to_sexp(),
        "changed_syntax_ranges": changed,
        "edited_bytes": {"start": 8, "old_end": 13, "new_end": 13},
    })
}

fn utf8_probe() -> Value {
    let source = "result = call(\"é\", value)\n";
    let language = Grammar::Python.language();
    let tree = parse(Grammar::Python, source);
    let query = Query::new(&language, "(identifier) @identifier").unwrap();
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(&query, tree.root_node(), source.as_bytes());
    let mut identifiers = Vec::new();
    while let Some(found) = matches.next() {
        for capture in found.captures() {
            let node = capture.node;
            identifiers.push(json!({
                "text": node.utf8_text(source.as_bytes()).unwrap(),
                "start_byte": node.start_byte(),
                "end_byte": node.end_byte(),
                "column_bytes": node.start_position().column,
            }));
        }
    }
    let root = tree.root_node();
    let mut cursor = root.walk();
    let named_count = root.named_children(&mut cursor).count();
    json!({
        "source": source,
        "root_child_count": root.child_count(),
        "root_named_child_count": named_count,
        "identifiers": identifiers,
    })
}

fn report() -> Value {
    let grammars: Vec<_> = [Grammar::Python, Grammar::Go, Grammar::C, Grammar::Cpp]
        .into_iter()
        .map(|grammar| json!({
            "language": grammar.name(),
            "crate_version": grammar.version(),
            "abi_version": grammar.language().abi_version(),
            "is_parseable": grammar.language().is_parseable(),
            "ordinary_program_has_error": parse(grammar, grammar.program()).root_node().has_error(),
        }))
        .collect();
    json!({
        "scope": "dependency/API/syntax evidence; no rule matcher or taint implementation",
        "tree_sitter_version": "0.27.0",
        "runtime_abi_min": tree_sitter::MIN_COMPATIBLE_LANGUAGE_VERSION,
        "runtime_abi_max": tree_sitter::LANGUAGE_VERSION,
        "grammars": grammars,
        "syntax_probes": syntax_probes(),
        "query_probe": call_capture("result = call(value)\n"),
        "utf8_probe": utf8_probe(),
        "incremental_probe": incremental_probe(),
    })
}

fn main() {
    println!("{}", serde_json::to_string_pretty(&report()).unwrap());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pinned_grammar_loads_and_parses_an_ordinary_program() {
        for grammar in [Grammar::Python, Grammar::Go, Grammar::C, Grammar::Cpp] {
            assert!(grammar.language().is_parseable());
            assert!(
                (tree_sitter::MIN_COMPATIBLE_LANGUAGE_VERSION..=tree_sitter::LANGUAGE_VERSION)
                    .contains(&grammar.language().abi_version())
            );
            assert!(!parse(grammar, grammar.program()).root_node().has_error());
        }
    }

    #[test]
    fn python_metavariable_is_not_ordinary_python_syntax() {
        assert!(
            parse(Grammar::Python, "sink($VALUE)\n")
                .root_node()
                .has_error()
        );
    }

    #[test]
    fn python_call_ellipsis_is_an_expression_not_a_pattern_operator() {
        let tree = parse(Grammar::Python, "sink(...)\n");
        assert!(!tree.root_node().has_error());
        assert!(tree.root_node().to_sexp().contains("ellipsis"));
    }

    #[test]
    fn python_function_parameter_ellipsis_is_not_ordinary_python_syntax() {
        assert!(
            parse(Grammar::Python, "def f(...):\n    ...\n")
                .root_node()
                .has_error()
        );
    }

    #[test]
    fn streaming_query_captures_calls_without_exceeding_its_budget() {
        let observed = call_capture("result = call(value)\n");
        assert_eq!(observed["did_exceed_match_limit"], false);
        assert!(
            observed["captures"]
                .as_array()
                .unwrap()
                .iter()
                .any(|capture| capture["name"] == "callee" && capture["text"] == "call")
        );
    }

    #[test]
    fn source_spans_and_columns_are_utf8_bytes() {
        let observed = utf8_probe();
        let value = observed["identifiers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|identifier| identifier["text"] == "value")
            .unwrap();
        assert_eq!(value["start_byte"], 20);
        assert_eq!(value["end_byte"], 25);
        assert_eq!(value["column_bytes"], 20);
    }

    #[test]
    fn incremental_parsing_matches_a_fresh_parse_after_an_identifier_edit() {
        let observed = incremental_probe();
        assert_eq!(observed["has_error"], false);
        assert_eq!(observed["incremental_sexp"], observed["fresh_sexp"]);
    }

    #[test]
    fn same_shape_text_change_can_have_no_changed_syntax_ranges() {
        let observed = incremental_probe();
        assert_ne!(observed["before"], observed["after"]);
        assert!(
            observed["changed_syntax_ranges"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn missing_tokens_are_recovery_errors_not_valid_pattern_syntax() {
        let observed = inspect(Grammar::C, "missing_semicolon", "int value = 1\n");
        assert_eq!(observed["has_error"], true);
        assert!(
            observed["recovery_nodes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|node| node["is_missing"] == true)
        );
    }
}
