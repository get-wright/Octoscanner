use octo_core::LanguageId;
use tree_sitter::{Language, Parser};

struct ThreadParsers {
    python: Option<Parser>,
    go: Option<Parser>,
    c: Option<Parser>,
    cpp: Option<Parser>,
}

impl ThreadParsers {
    const fn new() -> Self {
        Self {
            python: None,
            go: None,
            c: None,
            cpp: None,
        }
    }

    fn slot_mut(&mut self, language: LanguageId) -> &mut Option<Parser> {
        match language {
            LanguageId::Python => &mut self.python,
            LanguageId::Go => &mut self.go,
            LanguageId::C => &mut self.c,
            LanguageId::Cpp => &mut self.cpp,
        }
    }
}

thread_local! {
    static PARSER_POOL: std::cell::RefCell<ThreadParsers> = const {
        std::cell::RefCell::new(ThreadParsers::new())
    };
}

pub(crate) fn ts_language(language: LanguageId) -> Language {
    match language {
        LanguageId::Python => tree_sitter_python::LANGUAGE.into(),
        LanguageId::Go => tree_sitter_go::LANGUAGE.into(),
        LanguageId::C => tree_sitter_c::LANGUAGE.into(),
        LanguageId::Cpp => tree_sitter_cpp::LANGUAGE.into(),
    }
}

/// Runs `f` with a worker-local reusable `tree_sitter::Parser` for `language`.
///
/// Reuses one `Parser` per `(thread, LanguageId)` rather than allocating `Parser::new()` per file.
pub(crate) fn with_parser<R>(
    language: LanguageId,
    f: impl FnOnce(&mut Parser) -> Result<R, String>,
) -> Result<R, String> {
    PARSER_POOL.with(|pool| {
        let mut parsers = pool.borrow_mut();
        let slot = parsers.slot_mut(language);
        if slot.is_none() {
            let mut parser = Parser::new();
            let lang = ts_language(language);
            parser
                .set_language(&lang)
                .map_err(|err| format!("failed to configure {language} grammar: {err}"))?;
            *slot = Some(parser);
        }
        let parser = slot.as_mut().expect("parser initialized");
        f(parser)
    })
}
