//! Library model catalog for known mutating/external methods and functions.
//!
//! Unknown calls default to conservative argument/receiver-to-return propagation
//! unless overridden by a rule **Sanitizer** or an entry in [`LibraryModelCatalog`].

use std::collections::BTreeMap;

/// Modeled taint-transfer behavior for a known library function or method.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct LibraryCallModel {
    /// Whether call argument taint mutates the receiver container at container level.
    pub mutates_receiver: bool,
    /// Whether taint from arguments `1..` mutates argument `0` (e.g., C `strcpy(dst, src)`).
    pub mutates_arg0_from_rest: bool,
    /// Whether receiver/argument taint propagates to the return value.
    pub return_propagates: bool,
}

/// Catalog of language-agnostic library behaviors consulted during local taint analysis.
#[derive(Clone, Debug)]
pub struct LibraryModelCatalog {
    methods: BTreeMap<String, LibraryCallModel>,
}

impl Default for LibraryModelCatalog {
    fn default() -> Self {
        Self::default_python()
    }
}

impl LibraryModelCatalog {
    /// Creates an empty catalog (pure conservative arg/receiver-to-return propagation).
    pub fn empty() -> Self {
        Self {
            methods: BTreeMap::new(),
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
                    return_propagates: false,
                },
            );
        }
        catalog.register(
            "setdefault",
            LibraryCallModel {
                mutates_receiver: true,
                mutates_arg0_from_rest: false,
                return_propagates: true,
            },
        );
        catalog
    }

    /// Creates the default C string/memory-copy destination-mutation model catalog.
    ///
    /// Functions like `strcpy(dst, src)` and `snprintf(dst, n, fmt, ...)` transfer taint
    /// from arguments `1..` into the destination buffer at argument `0` as well as returning `dst`.
    pub fn default_c() -> Self {
        let mut catalog = Self::empty();
        for name in [
            "strcpy",
            "strncpy",
            "strcat",
            "strncat",
            "memcpy",
            "memmove",
            "sprintf",
            "snprintf",
            "vsprintf",
            "vsnprintf",
            "stpcpy",
            "stpncpy",
        ] {
            catalog.register(
                name,
                LibraryCallModel {
                    mutates_receiver: false,
                    mutates_arg0_from_rest: true,
                    return_propagates: true,
                },
            );
        }
        catalog
    }

    /// Registers or overrides a library call model by full name or method suffix.
    pub fn register(&mut self, name: impl Into<String>, model: LibraryCallModel) {
        self.methods.insert(name.into(), model);
    }

    /// Looks up a model by exact `callee_name` first, then by its trailing `.method` segment.
    pub fn model_for(&self, callee_name: &str) -> Option<LibraryCallModel> {
        if let Some(&model) = self.methods.get(callee_name) {
            return Some(model);
        }
        let method = callee_name.rsplit('.').next()?;
        self.methods.get(method).copied()
    }
}
