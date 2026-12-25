//! The regular expressions of `metavariable-regex`.

use octo_core::limits::{MAX_REGEX_BYTES, MAX_REGEX_CACHE_BYTES, MAX_REGEX_LENGTH};
use regex::{Regex, RegexBuilder};

/// An expression that has to match a text from its start.
#[derive(Clone, Debug)]
pub(crate) struct TextRegex {
    source: String,
    wanted: Regex,
    /// What the text must not start with.
    unwanted: Option<Regex>,
}

impl PartialEq for TextRegex {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Eq for TextRegex {}

impl TextRegex {
    /// Fails with the reason if `source` cannot be run as Semgrep and OpenGrep run it.
    pub(crate) fn new(source: &str) -> Result<Self, String> {
        if source.len() > MAX_REGEX_LENGTH {
            return Err(format!("it is longer than {MAX_REGEX_LENGTH} bytes"));
        }
        let compile = |translated: String| {
            let built = RegexBuilder::new(&format!("^(?:{translated})"))
                .size_limit(MAX_REGEX_BYTES)
                .dfa_size_limit(MAX_REGEX_CACHE_BYTES)
                .build();
            built.map_err(|error| {
                // The lines before the last one show the translated expression.
                let message = error.to_string();
                let reason = message.lines().last().unwrap_or_default();
                reason.trim_start_matches("error: ").to_string()
            })
        };
        let (unwanted, wanted) = translate(source)?;
        Ok(Self {
            source: source.to_string(),
            wanted: compile(wanted)?,
            unwanted: unwanted.map(compile).transpose()?,
        })
    }

    pub(crate) fn matches(&self, text: &str) -> bool {
        // In PCRE2, `$` also matches before a line break that ends the text.
        let shorter = text.strip_suffix('\n');
        let found = |regex: &Regex| {
            regex.is_match(text) || shorter.is_some_and(|shorter| regex.is_match(shorter))
        };
        found(&self.wanted) && !self.unwanted.as_ref().is_some_and(found)
    }
}

/// Turns an expression into what must not match, from a `(?!...)` at the start, and what has to.
///
/// Semgrep and OpenGrep run PCRE2, with texts in UTF-8 but ASCII classes. The `regex` crate reads
/// some constructs differently. Each of them is rewritten or refused, as is all that is not known
/// to mean the same. What the crate refuses itself, such as an unclosed group, is left to it.
fn translate(source: &str) -> Result<(Option<String>, String), String> {
    let parts = split(source);
    let refused = |(at, what): Part| {
        let place = source[..at].chars().count() + 1;
        format!("`{what}` at character {place} is not supported")
    };
    let ignores_case = parts.iter().any(|(_, part)| part.starts_with("(?i"));
    let rewrite_all = |parts: &[Part]| -> Result<String, String> {
        let rewritten = parts.iter().enumerate().map(|(i, &(at, part))| {
            // `TextRegex::matches` would be wrong if something could match after it, as in `$\n`.
            if part == "$" && !is_at_end(&parts[i + 1..]) {
                return Err(refused((at, part)));
            }
            rewrite(part, ignores_case).map_err(|(within, what)| refused((at + within, what)))
        });
        rewritten.collect()
    };

    let from = usize::from(source.starts_with('^'));
    let (unwanted, wanted) = match parts.get(from) {
        Some((_, "(?!")) => {
            let ahead = &parts[from + 1..];
            let end = outside_groups(ahead, ")").ok_or("unclosed group")?;
            (Some(&ahead[..end]), &ahead[end + 1..])
        }
        _ => (None, parts.as_slice()),
    };
    // In `(?!a)b|c` the look-ahead only belongs to `b`.
    let weaker = unwanted.and_then(|_| outside_groups(wanted, "|"));
    // An unopened `)` would close the group that the expression is put into.
    if let Some(at) = weaker.or_else(|| outside_groups(wanted, ")")) {
        return Err(refused(wanted[at]));
    }
    Ok((unwanted.map(rewrite_all).transpose()?, rewrite_all(wanted)?))
}

/// A construct of an expression, with the byte at which it starts.
type Part<'a> = (usize, &'a str);

/// Splits an expression into characters, escapes, whole classes `[...]`, whole quantifiers such as
/// `{2,3}?`, `)`, and `(` with what belongs to it, as in `(?i:`.
fn split(source: &str) -> Vec<Part<'_>> {
    let mut parts = Vec::new();
    let mut rest = source;
    while let Some(first) = rest.chars().next() {
        let after = match first {
            '[' => {
                // A `]` at the start is a character of the class.
                let inner = rest[1..].trim_start_matches('^');
                let mut inner = inner.strip_prefix(']').unwrap_or(inner);
                while !inner.is_empty() && !inner.starts_with(']') {
                    inner = split_character(inner).1;
                }
                inner.strip_prefix(']').unwrap_or(inner)
            }
            '(' if rest.starts_with("(?") => {
                let letters = |c: char| c.is_ascii_alphabetic();
                split_character(rest[2..].trim_start_matches(letters)).1
            }
            '*' | '+' | '?' | '{' => {
                let mut after = rest;
                while after.starts_with(['*', '+', '?', '{']) {
                    let braces = after.find('}').filter(|_| after.starts_with('{'));
                    after = &after[braces.unwrap_or(0) + 1..];
                }
                after
            }
            _ => split_character(rest).1,
        };
        let part = &rest[..rest.len() - after.len()];
        parts.push((source.len() - rest.len(), part));
        rest = after;
    }
    parts
}

/// Splits off the first character, or the escape that it starts.
fn split_character(text: &str) -> (&str, &str) {
    let length = if text.starts_with('\\') { 2 } else { 1 };
    let end = text.char_indices().nth(length);
    text.split_at(end.map_or(text.len(), |(at, _)| at))
}

/// Rewrites one part, or returns what of it is refused and where in it.
fn rewrite(part: &str, ignores_case: bool) -> Result<String, Part<'_>> {
    let is_known = match part.as_bytes()[0] {
        b'\\' => return rewrite_escape(part, false, ignores_case).ok_or((0, part)),
        b'[' => {
            let mut out = String::from("[");
            let mut rest = &part[1..];
            while !rest.is_empty() {
                // The crate has classes in classes, and combines them with these operators.
                let at = part.len() - rest.len();
                let mut operators = ["[", "&&", "--", "~~"].into_iter();
                if let Some(operator) = operators.find(|o| rest.starts_with(o)) {
                    return Err((at, operator));
                }
                let (next, after) = split_character(rest);
                out += &match next.as_bytes()[0] {
                    b'\\' => rewrite_escape(next, true, ignores_case).ok_or((at, next))?,
                    // At the start it is a character. The crate starts no range like `[]-a]` with it.
                    b']' if !after.is_empty() => "\\]".to_string(),
                    _ => next.to_string(),
                };
                rest = after;
            }
            return Ok(out);
        }
        // Not other look-around, back references, names, comments, or flags such as `x`.
        b'(' => ["(", "(?:", "(?i:", "(?i)", "(?s)"].contains(&part),
        // Not `a++`, which never gives back what it took, and not `{` as a character.
        b'*' | b'+' | b'?' | b'{' => {
            let lazy = part.strip_suffix('?').filter(|greedy| !greedy.is_empty());
            let greedy = lazy.unwrap_or(part);
            let is_count = |c: char| c.is_ascii_digit() || c == ',';
            let counts = greedy.strip_prefix('{').and_then(|c| c.strip_suffix('}'));
            ["*", "+", "?"].contains(&greedy)
                || counts.is_some_and(|c| !c.starts_with(',') && c.chars().all(is_count))
        }
        _ => true,
    };
    if is_known {
        Ok(part.to_string())
    } else {
        Err((0, part))
    }
}

/// Rewrites an escape. Returns nothing if it is refused.
fn rewrite_escape(escape: &str, in_class: bool, ignores_case: bool) -> Option<String> {
    // In the crate, the classes hold more than ASCII.
    let set = match escape {
        "\\d" => "[0-9]",
        "\\D" => "[^0-9]",
        "\\s" => "[\\t-\\r ]",
        "\\S" => "[^\\t-\\r ]",
        // Without case, a class would also get two letters that are not ASCII.
        "\\w" | "\\W" if in_class && ignores_case => return None,
        "\\w" => "[0-9A-Za-z_]",
        "\\W" => "[^0-9A-Za-z_]",
        "\\b" if !in_class => return Some("(?-u:\\b)".to_string()),
        "\\n" | "\\r" | "\\t" | "\\f" | "\\x" => return Some(escape.to_string()),
        // These two are the start and the end of a word in the crate.
        "\\<" | "\\>" => return None,
        _ if escape[1..].starts_with(|c: char| c.is_ascii_punctuation()) => {
            return Some(escape.to_string());
        }
        _ => return None,
    };
    Some(if in_class {
        set.to_string()
    } else {
        format!("(?-i:{set})")
    })
}

/// The first of `parts` that is `wanted` and in none of the groups that they open.
fn outside_groups(parts: &[Part], wanted: &str) -> Option<usize> {
    let mut depth = 0;
    parts.iter().position(|&(_, part)| {
        let is_outside = depth == 0;
        if part == ")" {
            depth -= 1;
        } else if part.starts_with('(') && !part.ends_with(')') {
            depth += 1;
        }
        is_outside && part == wanted
    })
}

/// Whether nothing can match between a place and the end, if `parts` follow it.
fn is_at_end(mut parts: &[Part]) -> bool {
    loop {
        parts = match parts.first() {
            None => return true,
            Some((_, ")")) => &parts[1..],
            // The other alternatives do not follow it, but what comes after their group does.
            Some((_, "|")) => &parts[outside_groups(parts, ")").unwrap_or(parts.len())..],
            _ => return false,
        };
    }
}
