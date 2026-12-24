//! Lowering for taint analysis decides which local variable a name is, and the name table which
//! import. No name is both, and in these programs `h` is always one of them.

use octo_core::{AstNodeId, AstNodeKind, FileId, LanguageId};
use octo_lang::{lower_file_to_cfgs, parse_and_lower_file};
use std::sync::Arc;

fn assert_one_meaning(language: LanguageId, source: &str) {
    let ast = parse_and_lower_file(FileId(0), language, Arc::from(source)).ast;
    let symbols = lower_file_to_cfgs(&ast, FileId(0)).symbols;
    // The import comes before the function.
    let body = source.find("f(").unwrap() as u32;
    let mut uses = 0;
    for at in 0..ast.nodes.len() {
        let id = AstNodeId(at as u32);
        if ast.node(id).kind != AstNodeKind::Identifier
            || ast.node_text(id) != "h"
            || ast.node(id).span.start < body
        {
            continue;
        }
        let symbol = symbols.symbol_for_node(id);
        let is_local = symbol.is_some_and(|symbol| !symbols.symbol(symbol).is_global);
        let start = ast.node(id).span.start;
        assert_ne!(is_local, ast.names.has(id), "`h` at {start} of\n{source}");
        uses += 1;
    }
    assert!(uses > 1, "{source}");
}

#[test]
fn a_go_name_is_a_variable_or_an_import() {
    for body in [
        "h.A()\ngo func() { h.B() }()\nh := h.C()\nh.D()\ngo func() { h.E() }()",
        "go func(h T) { h.A() }(h.B())\ndefer func() (h T) { h.C(); return }()",
        "g := func() { h.A(); var h T; h.B(); func() { h.C() }() }\nh.D()",
        "for _, h := range h.A() { func() { h.B() }() }\nh.C()",
        "if h := h.A(); h.B() { go func() { h.C() }() } else { h.D() }\nh.E()",
        "switch h := x.(type) {\ncase T:\n\tgo func() { h.A() }()\n}\nh.B()",
        "for h := 0; h < 3; h++ { go func() { use(h) }() }\nh.A()",
    ] {
        let source = format!("package m\nimport h \"net/http\"\nfunc f(x any) {{\n{body}\n}}\n");
        assert_one_meaning(LanguageId::Go, &source);
    }
}

#[test]
fn a_python_name_is_a_variable_or_an_import() {
    for body in [
        "    h(1)\n    reg(lambda: h(2))\n    reg(lambda x: h(x))\n",
        "    reg(lambda h: h(1))\n    h(2)\n",
        "    def i(h):\n        reg(lambda: h(1))\n    h(2)\n",
        "    def i():\n        h = 1\n        def j():\n            use(h)\n        return j\n    h(2)\n",
        "    use([h(1) for h in x])\n    h(2)\n",
        "    class C:\n        def m(self, h):\n            return h(1)\n    h(2)\n",
    ] {
        let source = format!("from a import f as h\ndef f(x):\n{body}");
        assert_one_meaning(LanguageId::Python, &source);
    }
}

#[test]
fn a_cpp_name_is_a_variable_or_an_import() {
    for body in [
        "h(1); reg([] { h(2); }); reg([](int x) { h(x); });",
        "h(1); reg([](F h) { h(2); }); h(3);",
        "h(1); F h = k; reg([=] { h(2); }); reg([&h] { h(3); });",
        "h(1); for (auto h : x) { reg([&] { h(2); }); } h(3);",
        "h(1); { int h = 1; use(h); } h(2);",
        "h(1); if (int h = k()) { use(h); } h(2);",
    ] {
        let source = format!("using a::h;\nvoid f(X x) {{ {body} }}\n");
        assert_one_meaning(LanguageId::Cpp, &source);
    }
}
