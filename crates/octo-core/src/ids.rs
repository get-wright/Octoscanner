use serde::{Deserialize, Serialize};
use std::fmt;

/// Stable interned identifier for a compiled rule.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct RuleId(pub u32);

/// Stable interned identifier for a scanned source file.
#[derive(
    Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize,
)]
pub struct FileId(pub u32);

/// Provenance identifier for a macro/preprocessor expansion site (used by C/C++).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct ExpansionId(pub u32);

/// Compact `u32` index into a [`crate::NormalizedAst`] node arena.
#[derive(
    Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize,
)]
pub struct AstNodeId(pub u32);

/// Stable per-file lexical symbol identifier inside [`crate::FileSymbols`].
#[derive(
    Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize,
)]
pub struct SymbolId(pub u32);

/// Stable per-file lexical scope identifier inside [`crate::FileSymbols`].
#[derive(
    Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize,
)]
pub struct ScopeId(pub u32);

/// Stable per-file callable (module top-level, function, or nested function) identifier.
#[derive(
    Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize,
)]
pub struct CallableId(pub u32);

/// Stable project-wide callable identifier inside [`crate::ProgramModel`].
#[derive(
    Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize,
)]
pub struct FuncId(pub u32);

/// Basic block identifier inside a [`crate::FunctionCfg`].
#[derive(
    Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize,
)]
pub struct BasicBlockId(pub u32);

/// Linearized 3-address instruction identifier inside a [`crate::FunctionCfg`].
#[derive(
    Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize,
)]
pub struct IlNodeId(pub u32);

/// Synthetic temporary variable identifier inside a [`crate::FunctionCfg`].
#[derive(
    Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize,
)]
pub struct TempId(pub u32);

/// Supported target language tags in the Octoscanner v1 contract.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LanguageId {
    Python,
    Go,
    C,
    Cpp,
}

impl LanguageId {
    /// Returns the canonical YAML language tag.
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::Go => "go",
            Self::C => "c",
            Self::Cpp => "cpp",
        }
    }

    /// Parses a YAML language tag strictly.
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "python" => Some(Self::Python),
            "go" => Some(Self::Go),
            "c" => Some(Self::C),
            "cpp" => Some(Self::Cpp),
            _ => None,
        }
    }
}

impl fmt::Display for LanguageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_tag())
    }
}
