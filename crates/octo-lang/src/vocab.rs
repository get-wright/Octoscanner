//! Reads vocab files, which say what library functions do (ADR 0006), and holds those that are
//! built in. A file of a user can say less than a shipped one: see [`Author::User`].

use octo_core::library::UserEntry;
use octo_core::yaml::{SourceIndex, as_str};
use octo_core::{Fill, Flow, LanguageId, LibraryModel, Place, Vocab, Write, YamlLocation};
use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};
use saphyr_parser::Marker;
use std::ops::RangeInclusive;
use std::sync::{Arc, LazyLock};
use thiserror::Error;

/// The format of the files that are read.
const VERSION: i64 = 1;

/// The keys of an entry that only a shipped file has.
const FOR_SHIPPED: [&str; 3] = ["arguments", "unknown_receiver", "fills"];

static PYTHON: LazyLock<Vocab> = LazyLock::new(|| {
    let source = include_str!("../vocab/python/builtins.yaml");
    shipped(Vocab::default(), "vocab/python/builtins.yaml", source)
});
static GO: LazyLock<Vocab> = LazyLock::new(|| {
    let source = include_str!("../vocab/go/builtins.yaml");
    shipped(Vocab::default(), "vocab/go/builtins.yaml", source)
});
static C: LazyLock<Vocab> = LazyLock::new(|| {
    let source = include_str!("../vocab/c/libc.yaml");
    shipped(Vocab::default(), "vocab/c/libc.yaml", source)
});
static CPP: LazyLock<Vocab> = LazyLock::new(|| {
    let source = include_str!("../vocab/cpp/std.yaml");
    shipped(C.clone(), "vocab/cpp/std.yaml", source)
});

/// The shipped entries for Python.
pub fn python() -> &'static Vocab {
    &PYTHON
}

/// The shipped entries for Go.
pub fn go() -> &'static Vocab {
    &GO
}

/// The shipped entries for C.
pub fn c() -> &'static Vocab {
    &C
}

/// The shipped entries for C++, which are those for C and more.
pub fn cpp() -> &'static Vocab {
    &CPP
}

/// What a scan knows of the functions of Python and Go: the shipped entries and those of the
/// user.
#[derive(Clone, Debug)]
pub struct Vocabs {
    pub python: Vocab,
    pub go: Vocab,
}

/// The shipped entries alone.
impl Default for Vocabs {
    fn default() -> Self {
        Self {
            python: python().clone(),
            go: go().clone(),
        }
    }
}

/// Whether a call of `name` with `written` arguments can mean a C function that changes nothing
/// the program has.
pub(crate) fn only_reads(name: &str, written: usize) -> bool {
    let function = c().function(name);
    function.is_some_and(|function| function.changes_nothing() && function.may_take(written, 0))
}

/// `vocab` and the entries of a shipped file.
fn shipped(mut vocab: Vocab, path: &str, source: &str) -> Vocab {
    // A test reads them, so a mistake in one does not reach a user.
    read(Author::Shipped, &mut vocab, path, source).expect("a shipped vocab file");
    vocab
}

/// A mistake in a vocab file.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
#[error("{location}: {message}")]
pub struct VocabError {
    pub location: YamlLocation,
    pub message: String,
}

/// Whose file is read.
#[derive(Copy, Clone, Eq, PartialEq)]
pub enum Author {
    Shipped,
    /// A user describes functions and methods of packages of one language: what they return and
    /// write.
    User(LanguageId),
}

/// Adds the entries of the vocab file `file`, whose text is `source`, to `vocab`. A function or
/// method that has an entry there already is a mistake, like anything that is not understood.
pub fn read(author: Author, vocab: &mut Vocab, file: &str, source: &str) -> Result<(), VocabError> {
    let reader = Reader {
        author,
        index: SourceIndex::new(file, source),
    };
    let documents = MarkedYaml::load_from_str(source).map_err(|error| {
        let at = *error.marker();
        reader.error_at(at, format!("not valid YAML: {}", error.info()))
    })?;
    if let Some(second) = documents.get(1) {
        return Err(reader.error(second, "a vocab file is one YAML document"));
    }
    // `---` alone is a document with nothing in it.
    let has_content = |root: &&MarkedYaml<'_>| !matches!(root.data, YamlData::Value(Scalar::Null));
    let Some(root) = documents.first().filter(has_content) else {
        return Err(reader.error_at(Marker::new(0, 1, 0), "the vocab file is empty"));
    };
    let [version, models] = reader.mapping(root, ["version", "models"])?;
    let version = version.ok_or_else(|| reader.missing(root, "version"))?;
    if !matches!(&version.data, YamlData::Value(Scalar::Integer(VERSION))) {
        return Err(reader.error(version, format!("`version` must be {VERSION}")));
    }
    let models = models.ok_or_else(|| reader.missing(root, "models"))?;
    for entry in reader.list(models)? {
        reader.add_model(vocab, entry)?;
    }
    Ok(())
}

struct Reader<'a> {
    author: Author,
    index: SourceIndex<'a>,
}

impl Reader<'_> {
    fn is_user(&self) -> bool {
        matches!(self.author, Author::User(_))
    }

    fn error_at(&self, at: Marker, message: impl Into<String>) -> VocabError {
        VocabError {
            location: self.index.location_from_marker(at),
            message: message.into(),
        }
    }

    fn error(&self, node: &MarkedYaml<'_>, message: impl Into<String>) -> VocabError {
        VocabError {
            location: self.index.location_from_span(node.span),
            message: message.into(),
        }
    }

    /// The values that the mapping `node` has for `keys`. Any other key is a mistake.
    fn mapping<'n, const N: usize>(
        &self,
        node: &'n MarkedYaml<'n>,
        keys: [&str; N],
    ) -> Result<[Option<&'n MarkedYaml<'n>>; N], VocabError> {
        let YamlData::Mapping(map) = &node.data else {
            return Err(self.error(node, "expected a mapping"));
        };
        let mut values = [None; N];
        for (key, value) in map {
            let known = as_str(key).and_then(|name| keys.iter().position(|key| *key == name));
            let Some(position) = known else {
                let written = self.index.slice_span(key.span).unwrap_or_default();
                let offered = keys.iter();
                let offered = offered.filter(|key| !self.is_user() || !FOR_SHIPPED.contains(key));
                let offered: Vec<String> = offered.map(|key| format!("`{key}`")).collect();
                let offered = offered.join(", ");
                let message = format!("unknown key `{written}`: the keys are {offered}");
                return Err(self.error(key, message));
            };
            values[position] = Some(value);
        }
        Ok(values)
    }

    fn missing(&self, node: &MarkedYaml<'_>, key: &str) -> VocabError {
        self.error(node, format!("missing `{key}`"))
    }

    fn list<'n>(&self, node: &'n MarkedYaml<'n>) -> Result<&'n [MarkedYaml<'n>], VocabError> {
        match &node.data {
            YamlData::Sequence(items) => Ok(items),
            _ => Err(self.error(node, "expected a list")),
        }
    }

    fn add_model(&self, vocab: &mut Vocab, node: &MarkedYaml<'_>) -> Result<(), VocabError> {
        let keys = [
            "package",
            "type",
            "function",
            "returns",
            "override",
            "arguments",
            "unknown_receiver",
            "flows",
            "fills",
            "only_reads",
            "parameters",
        ];
        let values = self.mapping(node, keys)?;
        for (key, value) in keys.into_iter().zip(values) {
            let refused = value.filter(|_| self.is_user() && FOR_SHIPPED.contains(&key));
            if let Some(value) = refused {
                let message = format!("`{key}` is for the shipped files only");
                return Err(self.error(value, message));
            }
        }
        let [
            package,
            of_type,
            function,
            returns,
            overrides,
            arguments,
            unknown_receiver,
            flows_at,
            fills_at,
            only_reads,
            parameters,
        ] = values;
        let function = function.ok_or_else(|| self.missing(node, "function"))?;
        let flows_at = flows_at.ok_or_else(|| self.missing(node, "flows"))?;
        let name = self.function_name(function)?;
        if self.is_user() && package.is_none() {
            return Err(self.missing(node, "package"));
        }
        let package = package.map(|node| self.package_name(node)).transpose()?;
        let arguments = arguments.map(|node| self.arguments(node));
        let parameters = parameters.map(|node| self.parameters(node, of_type.is_some()));
        let parameters = parameters.transpose()?.unwrap_or_default();
        let fills = fills_at.map(|node| self.fills(node, &parameters));
        let returns = returns.map(|node| self.returned_type(node, package));
        let overrides = match overrides {
            None => false,
            Some(node) => match node.data {
                YamlData::Value(Scalar::Boolean(value)) => value,
                _ => return Err(self.error(node, "`override` must be true or false")),
            },
        };
        let mut model = LibraryModel {
            user: self.is_user().then(|| {
                Arc::new(UserEntry {
                    location: self.index.location_from_span(function.span),
                    overrides,
                })
            }),
            arguments: arguments.transpose()?.unwrap_or_default(),
            flows: self.flows(flows_at, &parameters)?,
            fills: fills.transpose()?.unwrap_or_default(),
            returns: returns.transpose()?,
            parameters,
            is_about_result: false,
        };
        if let Some(node) = only_reads {
            self.check_only_reads(node, &model)?;
        }
        // Of a user's entry that does not say what is written, that is unknown.
        let says_what_is_written =
            only_reads.is_some() || model.writes_arguments() || model.stores_in_receiver();
        model.is_about_result = self.is_user() && !says_what_is_written;
        match (package, of_type, unknown_receiver) {
            (Some(package), Some(of_type), None) => {
                let type_name = self.name_of(of_type, "a type")?;
                if !identifier(type_name) {
                    return Err(self.error(of_type, "`type` must be a name without a package"));
                }
                let method = format!("{type_name}.{name}");
                if !vocab.add_in_package(package, &method, model) {
                    let earlier = vocab.in_package(package, &method);
                    return Err(self.duplicate(
                        function,
                        "method",
                        &format!("{package}.{method}"),
                        earlier,
                    ));
                }
                Ok(())
            }
            (_, Some(of_type), _) => {
                self.check_method(package, of_type, unknown_receiver)?;
                self.add_method(vocab, function, name, model)
            }
            (_, None, Some(node)) => Err(self.error(
                node,
                "`unknown_receiver` is for a method, which has a `type`",
            )),
            (_, None, None) => self.add_function(vocab, function, package, name, model),
        }
    }

    fn check_only_reads(
        &self,
        node: &MarkedYaml<'_>,
        model: &LibraryModel,
    ) -> Result<(), VocabError> {
        if !matches!(node.data, YamlData::Value(Scalar::Boolean(true))) {
            let message = "`only_reads` can only be `true`: leave it out otherwise";
            return Err(self.error(node, message));
        }
        if model.writes_arguments() {
            let message = "`only_reads` says that no argument is written, and `flows` writes one";
            return Err(self.error(node, message));
        }
        if model.stores_in_receiver() {
            let message =
                "`only_reads` says that nothing is written, and `flows` writes `receiver`";
            return Err(self.error(node, message));
        }
        Ok(())
    }

    /// The `function` of an entry: the name alone.
    fn function_name<'n>(&self, node: &'n MarkedYaml<'n>) -> Result<&'n str, VocabError> {
        let name = as_str(node)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| self.error(node, "expected the name of a function"))?;
        if !identifier(name) {
            let message = "`function` is a name of letters, digits and `_`, without a package \
                           or a type";
            return Err(self.error(node, message));
        }
        Ok(name)
    }

    /// The `parameters` of an entry: their names, in their order.
    fn parameters(
        &self,
        node: &MarkedYaml<'_>,
        is_method: bool,
    ) -> Result<Vec<String>, VocabError> {
        let is_python = self.author == Author::User(LanguageId::Python);
        let mut names: Vec<String> = Vec::new();
        for item in self.list(node)? {
            let name = as_str(item)
                .filter(|name| identifier(name))
                .ok_or_else(|| self.error(item, "expected the name of a parameter"))?;
            if place(name).is_some() {
                let message = format!("`{name}` is a place, not the name of a parameter");
                return Err(self.error(item, message));
            }
            // A call does not pass it, so every name after it would stand for the wrong argument.
            // `cls` may be an argument: `def register(self, cls, handler)`.
            if is_python && is_method && names.is_empty() && name == "self" {
                let message = "leave out `self`: a call passes only what comes after it";
                return Err(self.error(item, message));
            }
            if names.iter().any(|other| other == name) {
                let message = format!("the parameter `{name}` is named twice");
                return Err(self.error(item, message));
            }
            names.push(name.to_string());
        }
        Ok(names)
    }

    /// The `package` of an entry: what an import names, not where it is fetched from.
    fn package_name<'n>(&self, node: &'n MarkedYaml<'n>) -> Result<&'n str, VocabError> {
        let name = self.name_of(node, "a package")?;
        self.check_package(node, name)?;
        Ok(name)
    }

    fn check_package(&self, node: &MarkedYaml<'_>, name: &str) -> Result<(), VocabError> {
        let is_address = name.is_empty()
            || name.contains(char::is_whitespace)
            || name.contains('@')
            || name.contains("://")
            || name.starts_with(['.', '/'])
            || name.ends_with(['.', '/']);
        let is_path = self.author == Author::User(LanguageId::Python) && name.contains('/');
        if is_address || is_path {
            let how = match is_address {
                true => "",
                false => " with dots, as `os.path`",
            };
            return Err(self.error(node, format!("expected the name of a package{how}")));
        }
        Ok(())
    }

    fn returned_type(
        &self,
        node: &MarkedYaml<'_>,
        package: Option<&str>,
    ) -> Result<String, VocabError> {
        let package = package.ok_or_else(|| self.error(node, "`returns` requires a `package`"))?;
        let name = self.name_of(node, "a type")?;
        let (package, of_type) = name.rsplit_once('.').unwrap_or((package, name));
        self.check_package(node, package)?;
        if !identifier(of_type) {
            return Err(self.error(node, "expected the name of a type"));
        }
        Ok(format!("{package}.{of_type}"))
    }

    /// The `package` or `type` of an entry, which `what` names.
    fn name_of<'n>(&self, node: &'n MarkedYaml<'n>, what: &str) -> Result<&'n str, VocabError> {
        as_str(node)
            .filter(|name| !name.is_empty() && !name.contains('"'))
            .ok_or_else(|| self.error(node, format!("expected the name of {what}")))
    }

    fn add_function(
        &self,
        vocab: &mut Vocab,
        function: &MarkedYaml<'_>,
        package: Option<&str>,
        name: &str,
        model: LibraryModel,
    ) -> Result<(), VocabError> {
        if model.uses_receiver() {
            let message = "`receiver` is for a method, which has a `type`";
            return Err(self.error(function, message));
        }
        let (is_new, full_name) = match package {
            Some(package) => {
                let is_new = vocab.add_in_package(package, name, model);
                (is_new, format!("{package}.{name}"))
            }
            None => (vocab.add_function(name, model), name.to_string()),
        };
        if !is_new {
            let earlier = package.and_then(|package| vocab.in_package(package, name));
            return Err(self.duplicate(function, "function", &full_name, earlier));
        }
        Ok(())
    }

    fn duplicate(
        &self,
        function: &MarkedYaml<'_>,
        kind: &str,
        full_name: &str,
        earlier: Option<&LibraryModel>,
    ) -> VocabError {
        let mut message = format!("the {kind} `{full_name}` has an entry already");
        if let Some(entry) = earlier.and_then(|model| model.user.as_ref()) {
            message.push_str(&format!(" at {}", entry.location));
        }
        self.error(function, message)
    }

    /// Checks the keys that say what a method is one of. Only the name of the method is looked
    /// at yet, so it must hold wherever the type of the object is not known.
    fn check_method(
        &self,
        package: Option<&str>,
        of_type: &MarkedYaml<'_>,
        unknown_receiver: Option<&MarkedYaml<'_>>,
    ) -> Result<(), VocabError> {
        if package.is_some() {
            return Err(self.error(of_type, "an entry has `package` or `type`, not both"));
        }
        self.name_of(of_type, "a type")?;
        let says = unknown_receiver.unwrap_or(of_type);
        if !matches!(says.data, YamlData::Value(Scalar::Boolean(true))) {
            let message = "a method without `unknown_receiver: true` is not supported yet";
            return Err(self.error(says, message));
        }
        Ok(())
    }

    fn add_method(
        &self,
        vocab: &mut Vocab,
        function: &MarkedYaml<'_>,
        name: &str,
        model: LibraryModel,
    ) -> Result<(), VocabError> {
        if !vocab.add_method(name, model) {
            let message = format!("the method `{name}` has an entry already");
            return Err(self.error(function, message));
        }
        Ok(())
    }

    /// `3`, `2..3`, `2..`, or a list of these.
    fn arguments(&self, node: &MarkedYaml<'_>) -> Result<Vec<RangeInclusive<usize>>, VocabError> {
        let items = match &node.data {
            YamlData::Sequence(items) if !items.is_empty() => &items[..],
            _ => std::slice::from_ref(node),
        };
        let expected = "expected a number of arguments, as `3`, `2..3` or `2..`";
        let range = |item| range(item).ok_or_else(|| self.error(item, expected));
        items.iter().map(range).collect()
    }

    /// The flows, or nothing for `unknown`.
    fn flows(
        &self,
        node: &MarkedYaml<'_>,
        parameters: &[String],
    ) -> Result<Option<Vec<Flow>>, VocabError> {
        match &node.data {
            YamlData::Sequence(items) => {
                let flows = items.iter().map(|item| self.flow(item, parameters));
                flows.collect::<Result<_, _>>().map(Some)
            }
            _ if as_str(node) == Some("unknown") && !self.is_user() => Ok(None),
            _ if as_str(node) == Some("unknown") => {
                Err(self.error(node, "`flows: unknown` is for the shipped files only"))
            }
            _ if self.is_user() => Err(self.error(node, "`flows` must be a list")),
            _ => Err(self.error(node, "`flows` must be a list or `unknown`")),
        }
    }

    fn flow(&self, node: &MarkedYaml<'_>, parameters: &[String]) -> Result<Flow, VocabError> {
        let [from, to, write_at] = self.mapping(node, ["from", "to", "write"])?;
        let from = from.ok_or_else(|| self.missing(node, "from"))?;
        let to = to.ok_or_else(|| self.missing(node, "to"))?;
        let flow = Flow {
            from: self.place(from, parameters)?,
            to: self.place(to, parameters)?,
            write: self.write(write_at)?,
        };
        if flow.from == Place::Result {
            return Err(self.error(from, "no data comes from `result`"));
        }
        let replaces = write_at.filter(|_| flow.write == Write::Replace);
        if let Some(write_at) = replaces.filter(|_| flow.to == Place::Receiver) {
            return Err(self.error(write_at, "`write: replace` cannot write to `receiver`"));
        }
        if let Some(write_at) = replaces.filter(|_| flow.to == Place::Result) {
            return Err(self.error(write_at, "`write: replace` cannot write to `result`"));
        }
        Ok(flow)
    }

    fn fills(&self, node: &MarkedYaml<'_>, parameters: &[String]) -> Result<Vec<Fill>, VocabError> {
        let items = self.list(node)?;
        items
            .iter()
            .map(|item| self.fill(item, parameters))
            .collect()
    }

    fn fill(&self, node: &MarkedYaml<'_>, parameters: &[String]) -> Result<Fill, VocabError> {
        let [to, write] = self.mapping(node, ["to", "write"])?;
        let to = to.ok_or_else(|| self.missing(node, "to"))?;
        let filled = Fill {
            to: self.place(to, parameters)?,
            write: self.write(write)?,
        };
        if !matches!(filled.to, Place::Arg(_) | Place::ArgsFrom(_)) {
            return Err(self.error(to, "a fill goes to an argument"));
        }
        Ok(filled)
    }

    /// A place, which may be written as the name of one of `parameters`.
    fn place(&self, node: &MarkedYaml<'_>, parameters: &[String]) -> Result<Place, VocabError> {
        let written = as_str(node).unwrap_or_default();
        let named = parameters.iter().position(|name| name == written);
        place(written).or(named.map(Place::Arg)).ok_or_else(|| {
            // The span of a list ends before its last bracket.
            if matches!(node.data, YamlData::Sequence(_) | YamlData::Mapping(_)) {
                let message = "a place is one name, such as `arg0`, not a list or a mapping";
                return self.error(node, message);
            }
            let written = self.index.slice_span(node.span).unwrap_or_default();
            let allowed = ["receiver", "argN", "argN..", "result"].into_iter();
            let allowed = allowed.chain(parameters.iter().map(String::as_str));
            let mut allowed: Vec<String> = allowed.map(|place| format!("`{place}`")).collect();
            let last = allowed.pop().unwrap_or_default();
            let allowed = allowed.join(", ");
            let message = format!("unknown place `{written}`: a place is {allowed} or {last}");
            self.error(node, message)
        })
    }

    fn write(&self, node: Option<&MarkedYaml<'_>>) -> Result<Write, VocabError> {
        let Some(node) = node else {
            return Ok(Write::default());
        };
        match as_str(node) {
            Some("part") => Ok(Write::Part),
            Some("replace") => Ok(Write::Replace),
            Some("append") => Ok(Write::Append),
            _ => Err(self.error(node, "`write` must be `part`, `replace` or `append`")),
        }
    }
}

fn identifier(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|first: char| first.is_ascii_digit())
        && name
            .chars()
            .all(|part| part.is_alphanumeric() || part == '_')
}

/// `receiver`, `argN`, `argN..` or `result`.
fn place(written: &str) -> Option<Place> {
    match written {
        "receiver" => Some(Place::Receiver),
        "result" => Some(Place::Result),
        _ => {
            let argument = written.strip_prefix("arg")?;
            match argument.strip_suffix("..") {
                Some(first) => number(first).map(Place::ArgsFrom),
                None => number(argument).map(Place::Arg),
            }
        }
    }
}

fn range(node: &MarkedYaml<'_>) -> Option<RangeInclusive<usize>> {
    if let YamlData::Value(Scalar::Integer(count)) = &node.data {
        let count = usize::try_from(*count).ok()?;
        return Some(count..=count);
    }
    let (least, most) = as_str(node)?.split_once("..")?;
    let least = number(least)?;
    let most = match most {
        "" => usize::MAX,
        most => number(most)?,
    };
    (least <= most).then_some(least..=most)
}

/// A number that is written with digits only.
fn number(written: &str) -> Option<usize> {
    let is_digits = written.bytes().all(|byte| byte.is_ascii_digit());
    is_digits.then(|| written.parse().ok()).flatten()
}
