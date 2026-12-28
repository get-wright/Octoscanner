//! Reads vocab files, which say what library functions do (ADR 0006), and holds those that are
//! built in.

use octo_core::yaml::{SourceIndex, as_str};
use octo_core::{Fill, Flow, FunctionModels, LibraryModel, Place, Write, YamlLocation};
use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};
use saphyr_parser::Marker;
use std::fmt;
use std::ops::RangeInclusive;
use std::sync::LazyLock;

/// The format of the files that are read.
const VERSION: i64 = 1;

/// A shipped file: its path in this crate, and its text.
type Shipped = (&'static str, &'static str);

const C_FILES: &[Shipped] = &[("vocab/c/libc.yaml", include_str!("../vocab/c/libc.yaml"))];
const CPP_FILES: &[Shipped] = &[("vocab/cpp/std.yaml", include_str!("../vocab/cpp/std.yaml"))];

static C: LazyLock<FunctionModels> = LazyLock::new(|| shipped(&[C_FILES]));
static CPP: LazyLock<FunctionModels> = LazyLock::new(|| shipped(&[C_FILES, CPP_FILES]));

/// The shipped entries for C.
pub fn c_functions() -> &'static FunctionModels {
    &C
}

/// The shipped entries for C++, which are those for C and more.
pub fn cpp_functions() -> &'static FunctionModels {
    &CPP
}

/// Whether a call of `name` with `written` arguments can mean a C function that changes nothing
/// the program has.
pub(crate) fn only_reads(name: &str, written: usize) -> bool {
    let function = c_functions().get(name);
    function.is_some_and(|function| function.only_reads() && function.may_take(written, 0))
}

fn shipped(files: &[&[Shipped]]) -> FunctionModels {
    let mut functions = FunctionModels::default();
    for &(path, source) in files.iter().copied().flatten() {
        // A test reads them, so a mistake in one does not reach a user.
        read(&mut functions, path, source).expect("a shipped vocab file");
    }
    functions
}

/// A mistake in a vocab file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VocabError {
    pub location: YamlLocation,
    pub message: String,
}

impl fmt::Display for VocabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.location, self.message)
    }
}

impl std::error::Error for VocabError {}

/// Adds the entries of the vocab file `file`, whose text is `source`, to `functions`. A function
/// that has an entry there already is a mistake, like anything that is not understood.
pub fn read(functions: &mut FunctionModels, file: &str, source: &str) -> Result<(), VocabError> {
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
    let top = reader.mapping(root, &["version", "models"])?;
    let version = top.required("version")?;
    if !matches!(&version.data, YamlData::Value(Scalar::Integer(VERSION))) {
        return Err(reader.error(version, format!("`version` must be {VERSION}")));
    }
    for entry in reader.list(top.required("models")?)? {
        reader.add_model(functions, entry)?;
    }
    Ok(())
}

struct Reader<'a> {
    index: SourceIndex<'a>,
}

/// A mapping of which all keys are known.
struct Mapping<'r, 'n, 'a> {
    reader: &'r Reader<'a>,
    node: &'n MarkedYaml<'n>,
    entries: Vec<(&'n str, &'n MarkedYaml<'n>)>,
}

impl<'n> Mapping<'_, 'n, '_> {
    fn get(&self, key: &str) -> Option<&'n MarkedYaml<'n>> {
        let found = self.entries.iter().find(|(name, _)| *name == key);
        found.map(|&(_, value)| value)
    }

    fn required(&self, key: &str) -> Result<&'n MarkedYaml<'n>, VocabError> {
        let missing = || self.reader.error(self.node, format!("missing `{key}`"));
        self.get(key).ok_or_else(missing)
    }
}

impl<'a> Reader<'a> {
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

    fn mapping<'r, 'n>(
        &'r self,
        node: &'n MarkedYaml<'n>,
        keys: &[&str],
    ) -> Result<Mapping<'r, 'n, 'a>, VocabError> {
        let YamlData::Mapping(map) = &node.data else {
            return Err(self.error(node, "expected a mapping"));
        };
        let mut entries = Vec::with_capacity(map.len());
        for (key, value) in map {
            let known = as_str(key).filter(|name| keys.contains(name));
            let Some(name) = known else {
                let written = self.index.slice_span(key.span).unwrap_or_default();
                return Err(self.error(key, format!("unknown key `{written}`")));
            };
            entries.push((name, value));
        }
        Ok(Mapping {
            reader: self,
            node,
            entries,
        })
    }

    fn list<'n>(&self, node: &'n MarkedYaml<'n>) -> Result<&'n [MarkedYaml<'n>], VocabError> {
        match &node.data {
            YamlData::Sequence(items) => Ok(items),
            _ => Err(self.error(node, "expected a list")),
        }
    }

    fn add_model(
        &self,
        functions: &mut FunctionModels,
        node: &MarkedYaml<'_>,
    ) -> Result<(), VocabError> {
        let entry = self.mapping(node, &["function", "arguments", "flows", "fills"])?;
        let function = entry.required("function")?;
        let name = as_str(function)
            .ok_or_else(|| self.error(function, "expected the name of a function"))?;
        let arguments = entry.get("arguments").map(|node| self.arguments(node));
        let fills = entry.get("fills").map(|node| self.fills(node));
        let model = LibraryModel {
            arguments: arguments.transpose()?.unwrap_or_default(),
            flows: self.flows(entry.required("flows")?)?,
            fills: fills.transpose()?.unwrap_or_default(),
        };
        if !functions.add(name, model) {
            let message = format!("the function `{name}` has an entry already");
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
        let flow = self.mapping(node, &["from", "to", "write"])?;
        let from = flow.required("from")?;
        let to = flow.required("to")?;
        let flow = Flow {
            from: self.place(from)?,
            to: self.place(to)?,
            write: self.write(flow.get("write"))?,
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
        let fill = self.mapping(node, &["to", "write"])?;
        let to = fill.required("to")?;
        let filled = Fill {
            to: self.place(to)?,
            write: self.write(fill.get("write"))?,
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
