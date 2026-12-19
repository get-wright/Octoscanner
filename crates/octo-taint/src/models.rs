//! Library model catalog for known mutating/external methods.
//!
//! Unknown calls default to conservative argument/receiver-to-return propagation
//! unless overridden by a rule **Sanitizer**.

use std::collections::BTreeSet;

/// Catalog of language-agnostic library behaviors consulted during local taint analysis.
#[derive(Clone, Debug)]
pub struct LibraryModelCatalog {
    mutating_methods: BTreeSet<String>,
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
            mutating_methods: BTreeSet::new(),
        }
    }

    /// Creates the default Python mutating-container method catalog.
    pub fn default_python() -> Self {
        let methods = [
            "append",
            "extend",
            "insert",
            "update",
            "add",
            "setdefault",
            "__setitem__",
        ];
        Self {
            mutating_methods: methods.into_iter().map(str::to_string).collect(),
        }
    }

    /// Returns whether `callee_name` (or its final `.method` segment) mutates its receiver container.
    pub fn is_mutating_receiver_method(&self, callee_name: &str) -> bool {
        let method = callee_name.rsplit('.').next().unwrap_or(callee_name);
        self.mutating_methods.contains(method)
    }
}
