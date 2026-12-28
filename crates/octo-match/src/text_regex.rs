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
        self.wanted.is_match(text) && !self.unwanted.as_ref().is_some_and(|r| r.is_match(text))
    }
}

/// A part of an expression that is refused.
struct Refused<'a> {
    /// The byte at which it starts.
    at: usize,
    part: &'a str,
    /// Where it is not supported, for a part that is accepted elsewhere.
    place: &'static str,
}

impl Refused<'_> {
    fn message(&self, source: &str) -> String {
        let Self { at, part, place } = self;
        let character = source[..*at].chars().count() + 1;
        format!("`{part}` at character {character} is not supported{place}")
    }
}

/// Turns an expression into what must not match, from a `(?!...)` at the start, and what has to.
///
/// Semgrep and OpenGrep run PCRE2, with texts in UTF-8 but ASCII classes. The `regex` crate reads
/// some constructs differently. Each of them is rewritten or refused, as is all that is not known
/// to mean the same. What the crate refuses itself, such as an unclosed group, is left to it.
fn translate(source: &str) -> Result<(Option<String>, String), String> {
    let parts = split(source);
    let has_flag_i = |&(_, part): &Part| part.starts_with("(?") && part.contains('i');
    let ignores_case = parts.iter().any(has_flag_i);
    let rewrite_all = |parts: &[Part]| -> Result<String, String> {
        let rewritten = parts.iter().enumerate().map(|(i, &(at, part))| {
            if part != "$" {
                return rewrite((at, part), ignores_case);
            }
            // It also matches before a line break that ends the text. As nothing follows, it makes
            // no difference that this takes the line break.
            let place = " before anything else";
            let is_last = is_at_end(&parts[i + 1..]);
            let rewritten = is_last.then(|| r"(?:\n?$)".to_string());
            rewritten.ok_or(Refused { at, part, place })
        });
        let rewritten: Result<String, Refused> = rewritten.collect();
        rewritten.map_err(|refused| refused.message(source))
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
    let refuse = |part, place| match outside_groups(wanted, part) {
        Some(i) => Err(Refused {
            at: wanted[i].0,
            part,
            place,
        }
        .message(source)),
        None => Ok(()),
    };
    if unwanted.is_some() {
        // In `(?!a)b|c` the look-ahead only belongs to `b`.
        refuse("|", " after `(?!...)`, except in a group")?;
    }
    // It would close the group that the expression is put into.
    refuse(")", " without a `(`")?;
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
                // After the `[` or `[^`, a `]` is a character of the class.
                let inner = rest[1..].strip_prefix('^').unwrap_or(&rest[1..]);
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

/// Splits off the first character, or the escape that it starts. That is two characters, all of
/// `\x{...}`, or `\x` with up to two digits.
fn split_character(text: &str) -> (&str, &str) {
    if let Some(number) = text.strip_prefix(r"\x") {
        let braces = number.find('}').filter(|_| number.starts_with('{'));
        let is_digit = |c: &char| c.is_ascii_hexdigit();
        let digits = || number.chars().take(2).take_while(is_digit).count();
        return text.split_at(2 + braces.map_or_else(digits, |end| end + 1));
    }
    let length = if text.starts_with('\\') { 2 } else { 1 };
    let end = text.char_indices().nth(length);
    text.split_at(end.map_or(text.len(), |(at, _)| at))
}

/// Rewrites a part that means the same wherever it stands.
fn rewrite((at, part): Part, ignores_case: bool) -> Result<String, Refused> {
    let mut place = "";
    let is_known = match part.as_bytes()[0] {
        b'[' => return rewrite_class((at, part), ignores_case),
        b'\\' => match ascii_class(part) {
            Some(class) => return Ok(format!("(?-i:{class})")),
            None if part == r"\b" => return Ok(r"(?-u:\b)".to_string()),
            None => match same_escape(part) {
                Some(escape) => return Ok(escape),
                None => false,
            },
        },
        // Not other look-around, back references, names, comments, or flags such as `x`.
        b'(' => {
            if part == "(?!" {
                place = " except once at the start";
            }
            let flags = part
                .strip_prefix("(?")
                .and_then(|f| f.strip_suffix([')', ':']));
            ["(", "(?:"].contains(&part)
                || flags.is_some_and(|f| !f.is_empty() && f.chars().all(|c| "is".contains(c)))
        }
        // Not `a++`, which never gives back what it took, and not `{` as a character. PCRE2 refuses
        // `a{2}{3}` as well.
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
    let rewritten = is_known.then(|| part.to_string());
    rewritten.ok_or(Refused { at, part, place })
}

/// Rewrites a class `[...]`.
fn rewrite_class((at, class): Part, ignores_case: bool) -> Result<String, Refused> {
    let open = if class.starts_with("[^") { "[^" } else { "[" };
    let mut out = open.to_string();
    let mut rest = &class[open.len()..];
    // Whether the character before can start a range, and whether it did, with the `-` after it.
    let (mut can_start, mut in_range) = (false, false);
    while !rest.is_empty() {
        let at = at + class.len() - rest.len();
        let refused = |part, place| Err(Refused { at, part, place });
        // The crate has classes in classes, and combines them with these operators.
        let mut operators = ["[", "&&", "--", "~~"].into_iter();
        if let Some(operator) = operators.find(|o| rest.starts_with(o)) {
            return refused(operator, " in a class");
        }
        let (next, after) = split_character(rest);
        let set = ascii_class(next);
        out += &match set {
            // The crate would start a range with the `[` of the set. PCRE2 refuses it.
            Some(_) if in_range => return refused(next, " as the end of a range"),
            // Without case, the crate would add two letters that are not ASCII.
            Some(_) if ignores_case && [r"\w", r"\W"].contains(&next) => {
                return refused(next, " in a class together with `(?i)`");
            }
            Some(set) => set.to_string(),
            None if next.starts_with('\\') => match same_escape(next) {
                Some(escape) => escape,
                None => return refused(next, " in a class"),
            },
            // At the start it is a character. The crate starts no range like `[]-a]` with it.
            None if next == "]" && !after.is_empty() => r"\]".to_string(),
            None => next.to_string(),
        };
        (can_start, in_range) = match next {
            "-" if can_start => (false, true),
            _ => (set.is_none() && !in_range, false),
        };
        rest = after;
    }
    Ok(out)
}

/// What an escape such as `\w` stands for in ASCII, as a class. In the crate it holds more.
fn ascii_class(escape: &str) -> Option<&'static str> {
    Some(match escape {
        r"\d" => "[0-9]",
        r"\D" => "[^0-9]",
        r"\s" => r"[\t-\r ]",
        r"\S" => r"[^\t-\r ]",
        r"\w" => "[0-9A-Za-z_]",
        r"\W" => "[^0-9A-Za-z_]",
        _ => return None,
    })
}

/// An escape for a character, as the crate reads it. `None` if it is not known to be one.
fn same_escape(escape: &str) -> Option<String> {
    if let Some(number) = escape.strip_prefix(r"\x")
        && !number.starts_with('{')
    {
        // The crate needs two digits. PCRE2 also takes one, and none for the null character.
        return Some(format!(r"\x{{0{number}}}"));
    }
    let is_same = match escape {
        r"\n" | r"\r" | r"\t" | r"\f" => true,
        // The start and the end of a word in the crate.
        r"\<" | r"\>" => false,
        _ => {
            let is_punctuation = |c: char| c.is_ascii_punctuation();
            escape.starts_with(r"\x{") || escape[1..].starts_with(is_punctuation)
        }
    };
    is_same.then(|| escape.to_string())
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
