//! Library model catalog for known mutating/external methods and functions.
//!
//! Unknown calls default to conservative argument/receiver-to-return propagation
//! unless overridden by a rule **Sanitizer** or an entry in [`LibraryModelCatalog`].

use octo_core::{
    CallInstr, CallTarget, Flow, LibraryModel, Lval, Place, Rval, RvalKind, Vocab, Write,
};
use std::collections::BTreeMap;

/// Catalog of language-agnostic library behaviors consulted during local taint analysis.
#[derive(Clone, Debug)]
pub struct LibraryModelCatalog {
    methods: BTreeMap<String, LibraryModel>,
    /// Functions by their plain name, as they are called without a receiver.
    functions: Vocab,
}

/// A model of any number of arguments that passes data on as `flows` say.
fn passing(flows: impl IntoIterator<Item = (Place, Place, Write)>) -> LibraryModel {
    let flows = flows.into_iter();
    let flows = flows.map(|(from, to, write)| Flow { from, to, write });
    LibraryModel {
        flows: Some(flows.collect()),
        ..LibraryModel::default()
    }
}

/// From every argument.
const ARGUMENTS: Place = Place::ArgsFrom(0);

impl LibraryModelCatalog {
    /// Creates an empty catalog (pure conservative arg/receiver-to-return propagation).
    pub fn empty() -> Self {
        Self::of_functions(&Vocab::default())
    }

    /// Creates a catalog of functions that are called by their plain names, as those of a vocab
    /// for C or C++ are.
    pub fn of_functions(functions: &Vocab) -> Self {
        Self {
            methods: BTreeMap::new(),
            functions: functions.clone(),
        }
    }

    /// Creates the default Python mutating-container method catalog.
    ///
    /// Mutating methods returning `None` (`append`, `extend`, `insert`, `update`,
    /// `add`, `__setitem__`) taint their receiver container without tainting their
    /// return value. `setdefault` mutates and also returns the element value.
    pub fn default_python() -> Self {
        let mut catalog = Self::empty();
        let stores = (ARGUMENTS, Place::Receiver, Write::Append);
        for name in ["append", "extend", "insert", "update", "add", "__setitem__"] {
            catalog.register(name, passing([stores]));
        }
        let returns = (ARGUMENTS, Place::Result, Write::Part);
        let returns_held = (Place::Receiver, Place::Result, Write::Part);
        catalog.register("setdefault", passing([stores, returns, returns_held]));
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
            catalog.register(format!("\"unsafe\".{name}"), passing([]));
        }
        let copy = passing([
            (Place::ArgsFrom(1), Place::Arg(0), Write::Part),
            (ARGUMENTS, Place::Result, Write::Part),
        ]);
        catalog.functions.add_function("copy", copy);
        let append = passing([
            (Place::Arg(0), Place::Result, Write::Part),
            (Place::ArgsFrom(1), Place::Result, Write::Append),
        ]);
        catalog.functions.add_function("append", append);
        catalog
    }

    /// Registers or overrides the model of a method, by full name or method suffix.
    pub fn register(&mut self, name: impl Into<String>, model: LibraryModel) {
        self.methods.insert(name.into(), model);
    }

    /// The model that says what `call` does: that of a function by its plain name, or of a method
    /// by its full name or its trailing `.method` segment.
    ///
    /// An entry that says no more than is guessed of any call gives none, whether its flows are
    /// unknown or are those of the guess. A function of the project may have its name, and the
    /// guess is right for both.
    pub fn model_for(&self, call: &CallInstr) -> Option<&LibraryModel> {
        let CallTarget::Direct { name, .. } = &call.callee else {
            return None;
        };
        let function = match call.receiver {
            Some(_) => None,
            None => self.functions.function(name),
        };
        let method = name.rsplit('.').next()?;
        function
            .or_else(|| self.methods.get(name))
            .or_else(|| self.methods.get(method))
            .filter(|model| model.says_more_than_the_guess())
    }

    /// The entry of the library function with the name of the function or method `call` names.
    pub fn function_named(&self, call: &CallInstr) -> Option<&LibraryModel> {
        let CallTarget::Direct { name, .. } = &call.callee else {
            return None;
        };
        self.functions.function(name)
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
