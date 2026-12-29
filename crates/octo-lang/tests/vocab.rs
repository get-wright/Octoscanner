//! The reader of vocab files, and the shipped ones.

use octo_core::{Fill, Flow, LanguageId, LibraryModel, Place, Vocab, Write};
use octo_lang::vocab::{self, Author, VocabError};

fn read(source: &str) -> Result<Vocab, VocabError> {
    let mut entries = Vocab::default();
    vocab::read(Author::Shipped, &mut entries, "v.yaml", source)?;
    Ok(entries)
}

#[test]
fn a_user_can_describe_methods_of_a_returned_type() {
    let mut user = Vocab::default();
    vocab::read(
        Author::User(LanguageId::Go),
        &mut user,
        "v.yaml",
        "version: 1
models:
  - {package: gopkg.in/lib.v3, function: New, returns: Box, flows: []}
  - {package: other, function: New, returns: gopkg.in/lib.v3.Box, flows: []}
  - {package: gopkg.in/lib.v3, function: Put, flows: []}
  - {package: gopkg.in/lib.v3, type: Box, function: Put, flows: [{from: arg0, to: receiver}]}
  - {package: gopkg.in/lib.v3, type: Box, function: Get, flows: [{from: receiver, to: result}]}
",
    )
    .unwrap();
    let mut entries = vocab::go().clone();
    entries.add_packages_of(user);
    let package = "gopkg.in/lib.v3";
    let full_type = "gopkg.in/lib.v3.Box";
    assert!(entries.has_typed_methods() && entries.has_type(full_type));
    assert!(!entries.has_type("other.Box"));
    for factory in [package, "other"] {
        let model = entries.in_package(factory, "New").unwrap();
        assert_eq!(model.returns.as_deref(), Some(full_type));
    }
    let put = entries.in_package(package, "Box.Put").unwrap();
    assert!(put.stores_in_receiver() && !put.is_about_result);
    assert!(entries.in_package(package, "Put").unwrap().is_about_result);
    assert!(
        entries
            .in_package(package, "Box.Get")
            .unwrap()
            .uses_receiver()
    );
    assert!(entries.method("Get").is_none());
}

#[test]
fn an_entry_says_what_a_function_does() {
    let entries = read(
        "version: 1
models:
  - function: sprintf
    arguments: 2..
    flows:
      - {from: arg1.., to: arg0, write: replace}
      - {from: arg0.., to: result}
  - function: fgets
    arguments: 3
    flows: []
    fills: [{to: arg0}]
  - function: move
    arguments: [1, 3..4]
    flows: unknown
",
    )
    .unwrap();
    let flow = |from, to, write| Flow { from, to, write };
    let sprintf = LibraryModel {
        returns: None,
        arguments: std::iter::once(2..=usize::MAX).collect(),
        flows: Some(vec![
            flow(Place::ArgsFrom(1), Place::Arg(0), Write::Replace),
            flow(Place::ArgsFrom(0), Place::Result, Write::Part),
        ]),
        fills: Vec::new(),
        parameters: Vec::new(),
        by_user: false,
        is_about_result: false,
    };
    assert_eq!(entries.function("std::sprintf"), Some(&sprintf));
    let fgets = entries.function("::fgets").unwrap();
    let filled = Fill {
        to: Place::Arg(0),
        write: Write::Part,
    };
    assert_eq!(fgets.fills, [filled]);
    let moves = entries.function("move").unwrap();
    assert_eq!(moves.arguments, [1..=1, 3..=4]);
    assert_eq!(moves.flows, None);
}

/// `std::` and `::` before the name in a call mean the C function.
#[test]
fn a_call_may_write_std_before_a_name() {
    let source = "version: 1
models:
  - {function: getline, flows: []}
  - {function: abort, flows: []}
";
    let entries = read(source).unwrap();
    for name in ["getline", "std::getline", "abort", "::abort"] {
        assert!(entries.function(name).is_some(), "{name}");
    }
}

/// A function of a package is found by its full name alone, as Python writes it and as a Go call
/// has it.
#[test]
fn a_function_of_a_package_is_found_by_its_full_name() {
    let entries = read(
        "version: 1
models:
  - {package: os.path, function: join, flows: []}
  - {package: gopkg.in/yaml.v3, function: Unmarshal, flows: []}
  - {function: join, flows: []}
",
    )
    .unwrap();
    for (package, name) in [("os.path", "join"), ("gopkg.in/yaml.v3", "Unmarshal")] {
        assert!(
            entries.in_package(package, name).is_some(),
            "{package} {name}"
        );
    }
    for (package, name) in [("path", "join"), ("os", "path"), ("yaml", "Unmarshal")] {
        assert!(
            entries.in_package(package, name).is_none(),
            "{package} {name}"
        );
    }
    assert!(entries.function("Unmarshal").is_none() && entries.function("os.path.join").is_none());
}

/// A method with `unknown_receiver` is found by its name alone, whatever its type is, and is not
/// a function.
#[test]
fn a_method_is_found_by_its_name() {
    let entries = read(
        "version: 1
models:
  - type: list
    function: append
    unknown_receiver: true
    flows: [{from: arg0.., to: receiver, write: append}]
  - {type: 'std::string', function: substr, unknown_receiver: true, flows: unknown}
  - {function: append, flows: []}
",
    )
    .unwrap();
    assert!(entries.method("append").unwrap().stores_in_receiver());
    assert!(entries.method("substr").is_some());
    assert!(entries.in_package("list", "append").is_none() && entries.function("substr").is_none());
    assert!(!entries.function("append").unwrap().stores_in_receiver());
}

/// Each mistake is an error that names the file, the line and the column.
#[test]
fn a_mistake_is_reported_with_its_place() {
    let model = |lines: &str| format!("version: 1\nmodels:\n  - function: f\n{lines}");
    let flow = |flow: &str| model(&format!("    flows:\n      - {flow}\n"));
    let cases = [
        (
            "version: 1\nmodels: [\n".to_string(),
            "3:1",
            "not valid YAML",
        ),
        (String::new(), "1:1", "is empty"),
        (
            "version: 1\n---\nversion: 1\n".to_string(),
            "3:1",
            "one YAML document",
        ),
        ("- 1\n".to_string(), "1:1", "expected a mapping"),
        (
            "version: 1\nmodels: []\nmodel: []\n".to_string(),
            "3:1",
            "unknown key `model`",
        ),
        ("models: []\n".to_string(), "1:1", "missing `version`"),
        (
            "version: 2\nmodels: []\n".to_string(),
            "1:10",
            "`version` must be 1",
        ),
        (
            "version: \"1\"\nmodels: []\n".to_string(),
            "1:10",
            "`version` must be 1",
        ),
        ("version: 1\n".to_string(), "1:1", "missing `models`"),
        (
            "version: 1\nmodels: {}\n".to_string(),
            "2:9",
            "expected a list",
        ),
        (
            "version: 1\nmodels: [f]\n".to_string(),
            "2:10",
            "expected a mapping",
        ),
        (
            "version: 1\nmodels:\n  - flows: []\n".to_string(),
            "3:5",
            "missing `function`",
        ),
        (
            "version: 1\nmodels:\n  - function: 3\n    flows: []\n".to_string(),
            "3:15",
            "name of a function",
        ),
        (
            model("    flows: []\n    calls: []\n"),
            "5:5",
            "unknown key `calls`",
        ),
        (model("    arguments: 1\n"), "3:5", "missing `flows`"),
        (model("    flows: none\n"), "4:12", "a list or `unknown`"),
        (
            model("    flows: []\n  - function: f\n    flows: []\n"),
            "5:15",
            "`f` has an entry already",
        ),
        (
            model("    flows: []\n    flows: []\n"),
            "5:5",
            "not valid YAML",
        ),
        (
            model("    flows: []\n  - function: \"\"\n    flows: []\n"),
            "5:15",
            "name of a function",
        ),
        (
            model("    flows: []\n  - function: std::g\n    flows: []\n"),
            "5:15",
            "`function` is a name of letters, digits and `_`",
        ),
        (
            model("    flows: []\n  - function: os.getenv\n    flows: []\n"),
            "5:15",
            "`function` is a name of letters, digits and `_`",
        ),
        (
            model("    flows: []\n  - function: '\"os\"'\n    flows: []\n"),
            "5:15",
            "`function` is a name of letters, digits and `_`",
        ),
        (
            model("    package: \"\"\n    flows: []\n"),
            "4:14",
            "expected the name of a package",
        ),
        (
            model("    package: '\"os\"'\n    flows: []\n"),
            "4:14",
            "expected the name of a package",
        ),
        (
            model("    package: p\n    flows: []\n  - {package: p, function: f, flows: []}\n"),
            "6:28",
            "the function `p.f` has an entry already",
        ),
        (
            model("    arguments: 3..2\n    flows: []\n"),
            "4:16",
            "a number of arguments",
        ),
        (
            model("    arguments: -1\n    flows: []\n"),
            "4:16",
            "a number of arguments",
        ),
        (
            model("    arguments: [1, two]\n    flows: []\n"),
            "4:20",
            "a number of arguments",
        ),
        (
            model("    arguments: []\n    flows: []\n"),
            "4:16",
            "a number of arguments",
        ),
        (flow("{to: result}"), "5:9", "missing `from`"),
        (flow("{from: arg0}"), "5:9", "missing `to`"),
        (
            flow("{from: arg0, to: result, when: 1}"),
            "5:34",
            "unknown key `when`",
        ),
        (
            flow("{from: arg, to: result}"),
            "5:16",
            "unknown place `arg`",
        ),
        (
            flow("{from: arg+1, to: result}"),
            "5:16",
            "unknown place `arg+1`",
        ),
        (
            flow("{from: result, to: arg0}"),
            "5:16",
            "no data comes from `result`",
        ),
        (flow("{from: arg0, to: ret}"), "5:26", "unknown place `ret`"),
        (
            flow("{from: arg0, to: arg1, write: all}"),
            "5:39",
            "`part`, `replace` or `append`",
        ),
        (
            model("    flows: []\n    fills: [{to: result}]\n"),
            "5:18",
            "a fill goes to an argument",
        ),
        (
            model("    flows: []\n    fills: [{from: arg0, to: arg1}]\n"),
            "5:14",
            "unknown key `from`",
        ),
        (
            model("    flows: []\n    fills: [{write: part}]\n"),
            "5:13",
            "missing `to`",
        ),
        (
            model("    type: list\n    unknown_receiver: false\n    flows: []\n"),
            "5:23",
            "without `unknown_receiver: true` is not supported yet",
        ),
        (
            model("    type: list\n    flows: []\n"),
            "4:11",
            "without `unknown_receiver: true` is not supported yet",
        ),
        (
            model("    unknown_receiver: true\n    flows: []\n"),
            "4:23",
            "`unknown_receiver` is for a method, which has a `type`",
        ),
        (
            model("    type: \"\"\n    unknown_receiver: true\n    flows: []\n"),
            "4:11",
            "expected the name of a type",
        ),
        (
            model("    package: p\n    type: T\n    unknown_receiver: true\n    flows: []\n"),
            "5:11",
            "`package` or `type`, not both",
        ),
        (
            flow("{from: receiver, to: result}"),
            "3:15",
            "`receiver` is for a method, which has a `type`",
        ),
        (
            flow("{from: arg0, to: receiver}"),
            "3:15",
            "`receiver` is for a method, which has a `type`",
        ),
        (
            "version: 1
models:
  - {type: list, function: append, unknown_receiver: true, flows: []}
  - {type: deque, function: append, unknown_receiver: true, flows: []}
"
            .to_string(),
            "4:29",
            "the method `append` has an entry already",
        ),
    ];
    for (source, place, message) in cases {
        let error = read(&source).expect_err(&source).to_string();
        assert!(
            error.starts_with(&format!("v.yaml:{place}: ")) && error.contains(message),
            "{source:?} gives {error:?}"
        );
    }
}

/// Several files make up one vocab, and no function has two entries in it.
#[test]
fn a_function_of_an_earlier_file_cannot_have_a_second_entry() {
    let entry = "version: 1\nmodels:\n  - {function: f, flows: []}\n";
    let mut entries = read(entry).unwrap();
    let error = vocab::read(Author::Shipped, &mut entries, "w.yaml", entry).unwrap_err();
    assert_eq!(
        error.to_string(),
        "w.yaml:3:16: the function `f` has an entry already"
    );
}

/// A mistake in a shipped file fails here: they are read when first asked for.
#[test]
fn the_shipped_files_load() {
    let (c, cpp) = (vocab::c(), vocab::cpp());
    assert!(c.function("strcpy").is_some());
    assert!(c.function("move").is_none());
    assert!(cpp.function("strcpy").is_some() && cpp.function("move").is_some());
    assert!(c.method("c_str").is_none());
    assert!(
        cpp.method("c_str")
            .is_some_and(|method| method.flows.is_none())
    );
    // That a function only reads is not written down: it follows from its flows.
    let only_reads = |name| c.function(name).is_some_and(LibraryModel::changes_nothing);
    assert!(only_reads("strlen") && only_reads("abort"));
    assert!(!only_reads("strcpy") && !only_reads("fgets") && !only_reads("read"));
    // Neither says anything of the taint that is not guessed without an entry.
    let says_more = |name| {
        c.function(name)
            .is_some_and(LibraryModel::says_more_than_the_guess)
    };
    assert!(!says_more("strlen") && !says_more("abort") && says_more("strcpy"));
    for (name, model) in cpp.functions() {
        assert!(!model.arguments.is_empty(), "{name}: no `arguments`");
    }
}

#[test]
fn the_shipped_files_of_python_and_go_load() {
    let (python, go) = (vocab::python(), vocab::go());
    assert!(
        python
            .function("len")
            .is_some_and(|len| len.flows.is_none())
    );
    assert!(python.method("append").unwrap().stores_in_receiver());
    assert!(python.function("append").is_none() && python.method("len").is_none());
    assert!(go.function("len").is_some_and(|len| len.flows.is_none()));
    assert!(
        go.in_package("unsafe", "Sizeof")
            .is_some_and(LibraryModel::changes_nothing)
    );
    assert!(go.function("Sizeof").is_none());
    let flow = |from, to, write| Flow { from, to, write };
    let append = [
        flow(Place::Arg(0), Place::Result, Write::Part),
        flow(Place::ArgsFrom(1), Place::Result, Write::Append),
    ];
    assert_eq!(
        go.function("append").unwrap().flows.as_deref(),
        Some(&append[..])
    );
}
