//! Reads vocab files, which say what library functions do (ADR 0006), and holds those that are
//! built in.

use octo_core::yaml::{SourceIndex, as_str};
use octo_core::{Fill, Flow, LibraryModel, Place, Vocab, Write, YamlLocation, without_std_prefix};
use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};
use saphyr_parser::Marker;
use std::ops::RangeInclusive;
use std::sync::LazyLock;
use thiserror::Error;

/// The format of the files that are read.
const VERSION: i64 = 1;

const METHOD_OF_A_KNOWN_TYPE: &str =
    "a method without `unknown_receiver: true` is not supported yet";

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

/// Whether a call of `name` with `written` arguments can mean a C function that changes nothing
/// the program has.
pub(crate) fn only_reads(name: &str, written: usize) -> bool {
    let function = c().function(name);
    function.is_some_and(|function| function.only_reads() && function.may_take(written, 0))
}

/// `vocab` and the entries of a shipped file.
fn shipped(mut vocab: Vocab, path: &str, source: &str) -> Vocab {
    // A test reads them, so a mistake in one does not reach a user.
    read(&mut vocab, path, source).expect("a shipped vocab file");
    vocab
}

/// A mistake in a vocab file.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
#[error("{location}: {message}")]
pub struct VocabError {
    pub location: YamlLocation,
    pub message: String,
}

/// Adds the entries of the vocab file `file`, whose text is `source`, to `vocab`. A function or
/// method that has an entry there already is a mistake, like anything that is not understood.
pub fn read(vocab: &mut Vocab, file: &str, source: &str) -> Result<(), VocabError> {
    let reader = Reader {
        index: SourceIndex::new(file, source),
    };
    let documents = MarkedYaml::load_from_str(source).map_err(|error| {
        let at = *error.marker();
        reader.error_at(at, format!("not valid YAML: {}", error.info()))
    })?;
    let [root] = &documents[..] else {
        return Err(match documents.get(1) {
            Some(second) => reader.error(second, "a vocab file is one YAML document"),
            None => reader.error_at(Marker::new(0, 1, 0), "the vocab file is empty"),
        });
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
    index: SourceIndex<'a>,
}

impl Reader<'_> {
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
                return Err(self.error(key, format!("unknown key `{written}`")));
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
            "function",
            "arguments",
            "unknown_receiver",
            "flows",
            "fills",
        ];
        let [function, arguments, unknown_receiver, flows, fills] = self.mapping(node, keys)?;
        let function = function.ok_or_else(|| self.missing(node, "function"))?;
        let flows = flows.ok_or_else(|| self.missing(node, "flows"))?;
        let name = as_str(function)
            .filter(|name| !without_std_prefix(name).is_empty())
            .ok_or_else(|| self.error(function, "expected the name of a function"))?;
        let arguments = arguments.map(|node| self.arguments(node));
        let fills = fills.map(|node| self.fills(node));
        let model = LibraryModel {
            arguments: arguments.transpose()?.unwrap_or_default(),
            flows: self.flows(flows)?,
            fills: fills.transpose()?.unwrap_or_default(),
        };
        match unknown_receiver {
            Some(node) => self.add_method(vocab, function, name, node, model),
            None => self.add_function(vocab, function, name, model),
        }
    }

    fn add_function(
        &self,
        vocab: &mut Vocab,
        function: &MarkedYaml<'_>,
        name: &str,
        model: LibraryModel,
    ) -> Result<(), VocabError> {
        if model.uses_receiver() {
            return Err(self.error(function, METHOD_OF_A_KNOWN_TYPE));
        }
        if !vocab.add_function(name, model) {
            let message = format!("the function `{name}` has an entry already");
            return Err(self.error(function, message));
        }
        Ok(())
    }

    /// Adds the entry of a method that has `unknown_receiver`.
    fn add_method(
        &self,
        vocab: &mut Vocab,
        function: &MarkedYaml<'_>,
        name: &str,
        unknown_receiver: &MarkedYaml<'_>,
        model: LibraryModel,
    ) -> Result<(), VocabError> {
        if !matches!(
            unknown_receiver.data,
            YamlData::Value(Scalar::Boolean(true))
        ) {
            return Err(self.error(unknown_receiver, METHOD_OF_A_KNOWN_TYPE));
        }
        let method = method_name(name).ok_or_else(|| {
            self.error(
                function,
                "a method is named with its type, as `list.append`",
            )
        })?;
        if !vocab.add_method(method, model) {
            let message = format!("the method `{method}` has an entry already");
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
    fn flows(&self, node: &MarkedYaml<'_>) -> Result<Option<Vec<Flow>>, VocabError> {
        match &node.data {
            YamlData::Sequence(items) => {
                let flows = items.iter().map(|item| self.flow(item));
                flows.collect::<Result<_, _>>().map(Some)
            }
            _ if as_str(node) == Some("unknown") => Ok(None),
            _ => Err(self.error(node, "`flows` must be a list or `unknown`")),
        }
    }

    fn flow(&self, node: &MarkedYaml<'_>) -> Result<Flow, VocabError> {
        let [from, to, write] = self.mapping(node, ["from", "to", "write"])?;
        let from = from.ok_or_else(|| self.missing(node, "from"))?;
        let to = to.ok_or_else(|| self.missing(node, "to"))?;
        let flow = Flow {
            from: self.place(from)?,
            to: self.place(to)?,
            write: self.write(write)?,
        };
        if flow.from == Place::Result {
            return Err(self.error(from, "no data comes from `result`"));
        }
        Ok(flow)
    }

    fn fills(&self, node: &MarkedYaml<'_>) -> Result<Vec<Fill>, VocabError> {
        let items = self.list(node)?;
        items.iter().map(|item| self.fill(item)).collect()
    }

    fn fill(&self, node: &MarkedYaml<'_>) -> Result<Fill, VocabError> {
        let [to, write] = self.mapping(node, ["to", "write"])?;
        let to = to.ok_or_else(|| self.missing(node, "to"))?;
        let filled = Fill {
            to: self.place(to)?,
            write: self.write(write)?,
        };
        if !matches!(filled.to, Place::Arg(_) | Place::ArgsFrom(_)) {
            return Err(self.error(to, "a fill goes to an argument"));
        }
        Ok(filled)
    }

    fn place(&self, node: &MarkedYaml<'_>) -> Result<Place, VocabError> {
        let written = as_str(node).unwrap_or_default();
        place(written).ok_or_else(|| {
            let written = self.index.slice_span(node.span).unwrap_or_default();
            self.error(node, format!("unknown place `{written}`"))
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

/// `append` of `list.append`, or `substr` of `std::string::substr`.
fn method_name(name: &str) -> Option<&str> {
    let name = without_std_prefix(name);
    let (of, method) = name.rsplit_once("::").or_else(|| name.rsplit_once('.'))?;
    (!of.is_empty() && !method.is_empty()).then_some(method)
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
