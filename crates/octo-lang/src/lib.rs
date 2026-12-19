//! Language adapters and `tree-sitter` encapsulation for Octoscanner (ADR 0004).
//!
//! `tree_sitter::Tree`, `Node<'tree>`, `TreeCursor<'tree>`, and grammar `u16` IDs
//! never leave this crate.

mod parser_pool;
mod python_lower;
mod python_pattern;

use octo_core::{
    ByteSpan, FileId, IncompleteCode, IncompleteSiteKey, LanguageId, NormalizedAst, ParsedPattern,
    PatternLanguageHost, PatternParseError,
};
use std::sync::Arc;

pub use python_lower::LoweredFile;

/// Parses and lowers a source file in a single `TreeCursor` pass into a `'static` [`NormalizedAst`].
///
/// Reuses worker-local `tree_sitter::Parser` instances and drops `tree_sitter::Tree` before returning.
pub fn parse_and_lower_file(file_id: FileId, language: LanguageId, text: Arc<str>) -> LoweredFile {
    match language {
        LanguageId::Python => python_lower::parse_and_lower_python(file_id, text),
        LanguageId::Go | LanguageId::C | LanguageId::Cpp => {
            let len = text.len().min(u32::MAX as usize) as u32;
            LoweredFile {
                ast: NormalizedAst::empty(file_id, language, text),
                incomplete: vec![IncompleteSiteKey::new(
                    file_id,
                    ByteSpan::new(0, len),
                    IncompleteCode::UnsupportedLanguageConstruct,
                    None,
                )],
            }
        }
    }
}

/// Registry of language adapters implementing `PatternLanguageHost`.
#[derive(Debug, Default)]
pub struct LanguageRegistry;

impl LanguageRegistry {
    /// Creates a new language registry.
    pub fn new() -> Self {
        Self
    }

    /// Returns the tree-sitter grammar ABI version for `language`.
    ///
    /// Keeps all four pinned MIT grammars verified against the linked runtime (ADR 0004).
    pub fn grammar_abi_version(&self, language: LanguageId) -> usize {
        let ts_lang: tree_sitter::Language = match language {
            LanguageId::Python => tree_sitter_python::LANGUAGE.into(),
            LanguageId::Go => tree_sitter_go::LANGUAGE.into(),
            LanguageId::C => tree_sitter_c::LANGUAGE.into(),
            LanguageId::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        };
        ts_lang.abi_version()
    }
}

impl PatternLanguageHost for LanguageRegistry {
    fn supports_language(&self, language: LanguageId) -> bool {
        matches!(language, LanguageId::Python)
    }

    fn parse_pattern(
        &self,
        language: LanguageId,
        source: &str,
    ) -> Result<ParsedPattern, PatternParseError> {
        match language {
            LanguageId::Python => python_pattern::parse_python_pattern(source),
            LanguageId::Go => Err(PatternParseError::new(
                "language 'go' adapter is not yet implemented (planned for Ticket 09)",
                ByteSpan::new(0, source.len() as u32),
            )),
            LanguageId::C => Err(PatternParseError::new(
                "language 'c' adapter is not yet implemented (planned for Ticket 11)",
                ByteSpan::new(0, source.len() as u32),
            )),
            LanguageId::Cpp => Err(PatternParseError::new(
                "language 'cpp' adapter is not yet implemented (planned for Ticket 13)",
                ByteSpan::new(0, source.len() as u32),
            )),
        }
    }
}
