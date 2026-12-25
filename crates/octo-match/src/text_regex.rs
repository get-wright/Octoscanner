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

/// Rewrites an expression for the `regex` crate, which never needs exponential time. Both tools use
/// PCRE2, with UTF-8 texts but ASCII classes. Returns what must not match, from a `(?!...)` at the
/// start, and what has to.
///
/// Refuses what is not known to mean the same in both. What the crate itself refuses, such as back
/// references, is not looked at.
fn translate(source: &str) -> Result<(Option<String>, String), String> {
    let refused = |what: &str| Err(format!("`{what}` is not supported here"));
    let (mut out, mut unwanted) = (String::new(), None);
    let (mut in_class, mut ignores_case, mut looks_ahead) = (false, false, false);
    // For the whole and each open group, whether it has a `$`. Nothing may follow one, or `matches`
    // would be wrong for `$\n`.
    let mut groups = vec![false];
    let mut at_end = false;
    let from_start = source.trim_start_matches('^');
    let mut chars = source.chars();
    while let Some(c) = chars.next() {
        let rest = chars.as_str();
        match c {
            _ if at_end && !matches!(c, ')' | '|') => return refused("$"),
            '\\' => {
                let escaped = chars.next().unwrap_or(' ');
                let set = match escaped.to_ascii_lowercase() {
                    'd' => "0-9",
                    's' => "\\t-\\r ",
                    // Without case, the crate would add two letters that are not ASCII.
                    'w' if !(in_class && ignores_case) => "0-9A-Za-z_",
                    _ => "",
                };
                let not = ["", "^"][usize::from(escaped.is_ascii_uppercase())];
                match escaped {
                    _ if in_class && !set.is_empty() => out += &format!("[{not}{set}]"),
                    _ if !set.is_empty() => out += &format!("(?-i:[{not}{set}])"),
                    'b' if !in_class => out += "(?-u:\\b)",
                    'n' | 'r' | 't' | 'f' | 'x' => out.extend(['\\', escaped]),
                    // The crate gives these two a meaning.
                    _ if escaped.is_ascii_punctuation() && !matches!(escaped, '<' | '>') => {
                        out.extend(['\\', escaped]);
                    }
                    _ => return refused(&format!("\\{escaped}")),
                }
                continue;
            }
            '[' if in_class || rest.starts_with(']') || rest.starts_with("^]") => {
                return refused("[` or `]` without `\\` in `[...]");
            }
            // `&&`, `--` and `~~` combine sets in the crate.
            '&' | '-' | '~' if in_class && rest.starts_with(c) => {
                return refused(&format!("{c}{c}"));
            }
            '[' => in_class = true,
            ']' => in_class = false,
            _ if in_class => {}
            '(' if rest.starts_with("?!") && rest.len() + 1 == from_start.len() => {
                chars = rest[2..].chars();
                looks_ahead = true;
                groups.push(false);
                out.clear();
                continue;
            }
            '(' if rest.starts_with('?') => {
                let known = ["?:", "?i:", "?i)", "?s)"]
                    .into_iter()
                    .find(|&f| rest.starts_with(f));
                let Some(flag) = known else {
                    return refused(&format!("({}", rest.chars().take(2).collect::<String>()));
                };
                ignores_case |= flag.contains('i');
                if flag.ends_with(':') {
                    groups.push(false);
                }
                chars = rest[flag.len()..].chars();
                out = out + "(" + flag;
                continue;
            }
            '(' => groups.push(false),
            ')' => {
                at_end = groups.pop() == Some(true);
                if groups.is_empty() {
                    return refused(")` without `(");
                }
                if looks_ahead && groups.len() == 1 {
                    (looks_ahead, at_end) = (false, false);
                    unwanted = Some(std::mem::take(&mut out));
                    continue;
                }
                *groups.last_mut().expect("the whole is open") |= at_end;
            }
            '|' if unwanted.is_some() && groups.len() == 1 => return refused("|` after `(?!...)"),
            '|' => at_end = false,
            '$' => {
                at_end = true;
                *groups.last_mut().expect("the whole is open") = true;
            }
            // `a++` never gives back what it took in PCRE2.
            '*' | '+' | '?' | '}' if rest.starts_with(['*', '+', '{']) => {
                return refused(&format!("{c}{}", &rest[..1]));
            }
            '{' if !rest.starts_with(|c: char| c.is_ascii_digit()) => return refused("{"),
            _ => {}
        }
        out.push(c);
    }
    match groups.as_slice() {
        [_] => Ok((unwanted, out)),
        _ => refused("(` without `)"),
    }
}
