//! Which languages each C-family file is analyzed in (spec: `.h` headers are analyzed in the
//! language of each including translation unit). Shared by `scan` and `watch`.

use octo_core::LanguageId;
use std::collections::BTreeSet;
use std::path::Path;

/// What header classification needs to know about one file's text.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct CFileFacts {
    /// Targets of the file's `#include` directives, as written.
    includes: Vec<String>,
    /// Uses C++ syntax outside `#ifdef __cplusplus`, so it cannot be a C header.
    cpp_syntax: bool,
}

/// Whether `rel_path` is a header whose language depends on who includes it.
pub(crate) fn is_shared_header(rel_path: &str) -> bool {
    Path::new(rel_path).extension().and_then(|e| e.to_str()) == Some("h")
}

pub(crate) fn is_c_family(language: LanguageId) -> bool {
    matches!(language, LanguageId::C | LanguageId::Cpp)
}

pub(crate) fn c_file_facts(text: &str) -> CFileFacts {
    let mut facts = CFileFacts::default();
    // One entry per open conditional: `Some(true)` in a branch only C++ compiles,
    // `Some(false)` in the other branch of a `__cplusplus` test, `None` for other tests.
    let mut conditionals: Vec<Option<bool>> = Vec::new();
    let mut in_comment = false;
    for line in text.lines() {
        let tokens = line_tokens(line, &mut in_comment);
        let words: Vec<&str> = tokens.iter().map(String::as_str).collect();
        if let ["#", directive, rest @ ..] = words.as_slice() {
            match *directive {
                "include" => facts.includes.extend(include_target(line)),
                "ifdef" | "ifndef" | "if" => {
                    let mentions = rest.contains(&"__cplusplus");
                    let negated = *directive == "ifndef" || rest.contains(&"!");
                    conditionals.push(mentions.then_some(!negated));
                }
                "else" | "elif" => {
                    if let Some(Some(cpp_only)) = conditionals.last_mut() {
                        *cpp_only = !*cpp_only;
                    }
                }
                "endif" => {
                    conditionals.pop();
                }
                _ => {}
            }
            continue;
        }
        if !conditionals.contains(&Some(true)) && is_cpp_only_line(&words) {
            facts.cpp_syntax = true;
        }
    }
    facts
}

/// Identifiers, `::`, string literals and single punctuation of one line, comments removed.
fn line_tokens(line: &str, in_comment: &mut bool) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if *in_comment {
            if c == '*' && chars.next_if_eq(&'/').is_some() {
                *in_comment = false;
            }
            continue;
        }
        match c {
            '/' if chars.next_if_eq(&'/').is_some() => break,
            '/' if chars.next_if_eq(&'*').is_some() => *in_comment = true,
            '"' | '\'' => {
                let mut literal = String::from(c);
                while let Some(next) = chars.next() {
                    literal.push(next);
                    if next == '\\' {
                        literal.extend(chars.next());
                    } else if next == c {
                        break;
                    }
                }
                tokens.push(literal);
            }
            ':' if chars.next_if_eq(&':').is_some() => tokens.push("::".to_string()),
            c if c.is_alphanumeric() || c == '_' => {
                let mut word = String::from(c);
                while let Some(next) = chars.next_if(|n| n.is_alphanumeric() || *n == '_') {
                    word.push(next);
                }
                tokens.push(word);
            }
            c if c.is_whitespace() => {}
            c => tokens.push(c.to_string()),
        }
    }
    tokens
}

fn is_cpp_only_line(words: &[&str]) -> bool {
    match words {
        ["namespace", ..] | ["inline", "namespace", ..] | ["template", "<", ..] => true,
        ["using", ..] | ["extern", "\"C\"", ..] | ["enum", "class", ..] => true,
        ["public" | "private" | "protected", ":", ..] => true,
        ["class", _] | ["class", _, "{" | ":" | ";" | "final", ..] => true,
        // `[[vendor::attribute]]` is valid C23.
        _ => words.contains(&"::") && !words.contains(&"["),
    }
}

fn include_target(line: &str) -> Option<String> {
    let rest = line.split_once("include")?.1.trim_start();
    let close = match rest.chars().next()? {
        '"' => '"',
        '<' => '>',
        _ => return None,
    };
    let name = rest[1..].split_once(close)?.0;
    Some(name.to_string())
}

/// One C-family file of the workspace.
pub(crate) struct CFile<'a> {
    pub(crate) rel_path: &'a str,
    pub(crate) language: LanguageId,
    pub(crate) facts: Option<&'a CFileFacts>,
}

/// Returns, for each of `files`, the languages to analyze it in given the rules' `active`
/// languages: none, one, or for a header both (the first is its primary language).
pub(crate) fn c_family_languages(
    files: &[CFile<'_>],
    active: &[LanguageId],
) -> Vec<Vec<LanguageId>> {
    let headers: Vec<usize> = (0..files.len())
        .filter(|&i| is_shared_header(files[i].rel_path))
        .collect();
    // Languages of the translation units that reach each header through `#include`.
    let mut reached: Vec<BTreeSet<LanguageId>> = vec![BTreeSet::new(); files.len()];
    let mut unit_languages: BTreeSet<LanguageId> = BTreeSet::new();
    let mut queue: Vec<(usize, LanguageId)> = Vec::new();
    for (i, file) in files.iter().enumerate() {
        if !is_shared_header(file.rel_path) {
            unit_languages.insert(file.language);
            queue.push((i, file.language));
        }
    }
    while let Some((from, language)) = queue.pop() {
        let Some(facts) = files[from].facts else {
            continue;
        };
        let dir = files[from].rel_path.rsplit_once('/').map_or("", |(d, _)| d);
        for include in &facts.includes {
            let beside = octo_lang::normalize_rel_path(&format!("{dir}/{include}"));
            let suffix = octo_lang::normalize_rel_path(include);
            let exact = headers.iter().any(|&h| files[h].rel_path == beside);
            for &h in &headers {
                let path = files[h].rel_path;
                // Without the unit's include directories, any header whose path ends in the
                // written name may be the one meant.
                let matches = if exact {
                    path == beside
                } else {
                    path == suffix || path.strip_suffix(&suffix).is_some_and(|p| p.ends_with('/'))
                };
                if matches && reached[h].insert(language) {
                    queue.push((h, language));
                }
            }
        }
    }

    files
        .iter()
        .enumerate()
        .map(|(i, file)| {
            let mut languages: Vec<LanguageId> = if !is_shared_header(file.rel_path) {
                vec![file.language]
            } else if file.facts.is_some_and(|f| f.cpp_syntax) {
                vec![LanguageId::Cpp]
            } else if !reached[i].is_empty() {
                reached[i].iter().copied().collect()
            } else if !unit_languages.is_empty() {
                unit_languages.iter().copied().collect()
            } else {
                // A header-only project: C++ comes first so that its rules see the headers.
                vec![LanguageId::Cpp, LanguageId::C]
            };
            languages.retain(|l| active.contains(l));
            languages
        })
        .collect()
}
