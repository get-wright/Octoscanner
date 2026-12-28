//! Library model catalog for known mutating/external methods and functions.
//!
//! Unknown calls default to conservative argument/receiver-to-return propagation
//! unless overridden by a rule **Sanitizer** or an entry in [`LibraryModelCatalog`].

use octo_core::{CallInstr, CallTarget, Lval, Rval, RvalKind, without_std_prefix};
use std::collections::BTreeMap;

/// Which argument buffer(s) a C/POSIX input call populates when matched as a taint source.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SourceOutArgs {
    /// Source taint flows only to the return value.
    None,
    /// Source taint also populates a single out-parameter buffer argument at the given index.
    Single(usize),
    /// Source taint also populates all out-parameter buffer arguments starting at the given index.
    From(usize),
}

impl SourceOutArgs {
    /// Selects the out-parameter argument slice populated by a matched source call.
    pub fn select<'a>(&self, args: &'a [Rval]) -> &'a [Rval] {
        match *self {
            Self::None => &[],
            Self::Single(idx) => args.get(idx..=idx).unwrap_or(&[]),
            Self::From(idx) => args.get(idx..).unwrap_or(&[]),
        }
    }
}

/// Modeled taint-transfer behavior for a known library function or method.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct LibraryCallModel {
    /// Whether call argument taint mutates the receiver container at container level.
    pub mutates_receiver: bool,
    /// Whether taint from arguments `1..` mutates argument `0` (e.g., C `strcpy(dst, src)`).
    pub mutates_arg0_from_rest: bool,
    /// Whether a write to the start of a buffer (argument `0` or a source out-parameter) replaces
    /// the value it holds. If not, the call changes part of the value or adds to it, and the
    /// taint it had stays.
    pub replaces_buffer: bool,
    /// Whether receiver/argument taint propagates to the return value.
    pub return_propagates: bool,
    /// Whether the call returns a list like argument `0`, with the later arguments as elements.
    pub adds_elements: bool,
    /// Buffer out-parameter(s) populated when this call matches a rule taint source.
    pub source_out_args: SourceOutArgs,
}

impl LibraryCallModel {
    /// A call whose result carries no taint, whatever it is given.
    const UNTAINTED_RESULT: Self = Self {
        mutates_receiver: false,
        mutates_arg0_from_rest: false,
        replaces_buffer: false,
        return_propagates: false,
        adds_elements: false,
        source_out_args: SourceOutArgs::None,
    };
}

/// Catalog of language-agnostic library behaviors consulted during local taint analysis.
#[derive(Clone, Debug)]
pub struct LibraryModelCatalog {
    methods: BTreeMap<String, LibraryCallModel>,
    /// Functions by their plain name, as they are called without a receiver.
    functions: BTreeMap<String, LibraryCallModel>,
}

impl LibraryModelCatalog {
    /// Creates an empty catalog (pure conservative arg/receiver-to-return propagation).
    pub fn empty() -> Self {
        Self {
            methods: BTreeMap::new(),
            functions: BTreeMap::new(),
        }
    }

    /// Creates the default Python mutating-container method catalog.
    ///
    /// Mutating methods returning `None` (`append`, `extend`, `insert`, `update`,
    /// `add`, `__setitem__`) taint their receiver container without tainting their
    /// return value. `setdefault` mutates and also returns the element value.
    pub fn default_python() -> Self {
        let mut catalog = Self::empty();
        for name in ["append", "extend", "insert", "update", "add", "__setitem__"] {
            catalog.register(
                name,
                LibraryCallModel {
                    mutates_receiver: true,
                    mutates_arg0_from_rest: false,
                    replaces_buffer: false,
                    return_propagates: false,
                    adds_elements: false,
                    source_out_args: SourceOutArgs::None,
                },
            );
        }
        catalog.register(
            "setdefault",
            LibraryCallModel {
                mutates_receiver: true,
                mutates_arg0_from_rest: false,
                replaces_buffer: false,
                return_propagates: true,
                adds_elements: false,
                source_out_args: SourceOutArgs::None,
            },
        );
        catalog
    }

    /// Creates the default C string/memory-copy destination-mutation model catalog.
    ///
    /// Functions like `strcpy(dst, src)` and `snprintf(dst, n, fmt, ...)` transfer taint
    /// from arguments `1..` into the destination buffer at argument `0` as well as returning `dst`.
    /// Input functions like `fgets`, `recv`, `scanf`, and `fscanf` also populate buffer
    /// out-parameters when matched as rule taint sources.
    ///
    /// A function replaces the value of a buffer when it always leaves a complete one: it ends the
    /// string it writes, so nothing that was there can still be read as part of it. The others:
    /// - `memcpy`, `memmove` and `recv` write as many bytes as they are told or receive, and what
    ///   follows those bytes is still there.
    /// - `strncpy` and `stpncpy` leave the terminator out when the source does not fit, and the
    ///   string then runs on into the old bytes.
    /// - `strcat` and `strncat` write after the old string.
    /// - `scanf` and `fscanf` write what the format says, which this table does not see: `%c`
    ///   writes one character and no terminator.
    ///
    /// `fgets` leaves the buffer alone when it fails, and `snprintf` when it is given a size of 0;
    /// code that reads the buffer anyway is not modeled.
    pub fn default_c() -> Self {
        let mut catalog = Self::empty();
        for (name, replaces_buffer) in [
            ("strcpy", true),
            ("stpcpy", true),
            ("sprintf", true),
            ("snprintf", true),
            ("vsprintf", true),
            ("vsnprintf", true),
            ("strncpy", false),
            ("stpncpy", false),
            ("memcpy", false),
            ("memmove", false),
            ("strcat", false),
            ("strncat", false),
        ] {
            catalog.functions.insert(
                name.to_string(),
                LibraryCallModel {
                    mutates_receiver: false,
                    mutates_arg0_from_rest: true,
                    replaces_buffer,
                    return_propagates: true,
                    adds_elements: false,
                    source_out_args: SourceOutArgs::None,
                },
            );
        }
        for (name, source_out_args, replaces_buffer) in [
            ("fgets", SourceOutArgs::Single(0), true),
            ("recv", SourceOutArgs::Single(1), false),
            ("scanf", SourceOutArgs::From(1), false),
            ("fscanf", SourceOutArgs::From(2), false),
        ] {
            catalog.functions.insert(
                name.to_string(),
                LibraryCallModel {
                    mutates_receiver: false,
                    mutates_arg0_from_rest: false,
                    replaces_buffer,
                    return_propagates: true,
                    adds_elements: false,
                    source_out_args,
                },
            );
        }
        // An operator on types that the grammar reads as a call.
        catalog.functions.insert(
            "__builtin_types_compatible_p".to_string(),
            LibraryCallModel::UNTAINTED_RESULT,
        );
        catalog
    }

    /// Creates the default Go catalog. A function is named by the quoted path of its package, as in
    /// `"net/http".Get`, whatever the file calls the package. No other call is spelled like that,
    /// so a method with the same name is not mistaken for it. A dot import (`import . "unsafe"`)
    /// leaves the bare name, which is not looked up here.
    ///
    /// The predeclared `copy(dst, src)` writes elements of `dst` and keeps the others, and `append`
    /// returns the elements it is given. A function of that name in the package is what is called
    /// instead, and needs no model.
    pub fn default_go() -> Self {
        let mut catalog = Self::empty();
        for name in ["Sizeof", "Alignof", "Offsetof"] {
            catalog.register(
                format!("\"unsafe\".{name}"),
                LibraryCallModel::UNTAINTED_RESULT,
            );
        }
        let copy = LibraryCallModel {
            mutates_arg0_from_rest: true,
            return_propagates: true,
            ..LibraryCallModel::UNTAINTED_RESULT
        };
        catalog.functions.insert("copy".to_string(), copy);
        let append = LibraryCallModel {
            return_propagates: true,
            adds_elements: true,
            ..LibraryCallModel::UNTAINTED_RESULT
        };
        catalog.functions.insert("append".to_string(), append);
        catalog
    }

    /// Registers or overrides the model of a method, by full name or method suffix.
    pub fn register(&mut self, name: impl Into<String>, model: LibraryCallModel) {
        self.methods.insert(name.into(), model);
    }

    /// The model of what `call` names: a function by its plain name, or a method by its full name or
    /// its trailing `.method` segment.
    pub fn model_for(&self, call: &CallInstr) -> Option<LibraryCallModel> {
        let CallTarget::Direct { name, .. } = &call.callee else {
            return None;
        };
        let function = match call.receiver {
            Some(_) => None,
            None => self.functions.get(without_std_prefix(name)),
        };
        let method = name.rsplit('.').next()?;
        function
            .or_else(|| self.methods.get(name))
            .or_else(|| self.methods.get(method))
            .copied()
    }

    /// The model of the library function with the name of the function or method `call` names.
    pub fn function_named(&self, call: &CallInstr) -> Option<LibraryCallModel> {
        let CallTarget::Direct { name, .. } = &call.callee else {
            return None;
        };
        self.functions.get(without_std_prefix(name)).copied()
    }
}

/// Extracts the base buffer [`Lval`] from a variable, cast/address-of unary expression,
/// or pointer-arithmetic binary expression (`buf + offset`, `(char *)(buf + len)`).
pub fn extract_buffer_lval(rv: &Rval) -> Option<Lval> {
    match &rv.kind {
        RvalKind::Var(lv) => Some(lv.clone()),
        RvalKind::Unary(inner) => extract_buffer_lval(inner),
        RvalKind::Binary(lhs, _) => extract_buffer_lval(lhs),
        _ => None,
    }
}
