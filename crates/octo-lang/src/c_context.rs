//! What the tokens around a place in C or C++ code say about it, where no parser can help yet: what a
//! macro with several possible definitions can become there, what a `{` opens, and which names before
//! that of a class are macros.

use crate::c_preproc::{PpToken, TokKind, ends_statement, identifier_len, tokenize};
use octo_core::{ByteSpan, FileId, OriginSpan};
use std::collections::VecDeque;
use std::ops::Range;

/// What stands between a `{` and its `}`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum BraceKind {
    /// Statements.
    Code,
    /// Members, or the declarations of a namespace.
    Declarations,
    Values,
}

/// A token without its place in the source.
#[derive(Copy, Clone)]
pub(crate) struct Piece<'t> {
    pub(crate) kind: TokKind,
    pub(crate) text: &'t str,
}

impl Piece<'_> {
    fn is_identifier(self) -> bool {
        matches!(self.kind, TokKind::Ident | TokKind::PlainIdent)
    }

    fn is_operand(self) -> bool {
        self.is_identifier()
            || matches!(
                self.kind,
                TokKind::Number | TokKind::StringLit | TokKind::CharLit
            )
    }

    /// Whether a value can end with it.
    fn ends_value(self) -> bool {
        match self.kind {
            TokKind::Punct => matches!(self.text, ")" | "]" | "}" | "++" | "--"),
            _ => !is_prefix_word(self.text),
        }
    }
}

impl PpToken {
    fn piece(&self) -> Piece<'_> {
        Piece {
            kind: self.kind,
            text: &self.text,
        }
    }

    /// How many brackets it opens, or closes if negative. The marks around alternatives count.
    fn nesting(&self) -> i32 {
        match (self.kind, self.text.as_str()) {
            (TokKind::AltOpen, _) | (_, "(" | "[" | "{") => 1,
            (TokKind::AltClose, _) | (_, ")" | "]" | "}") => -1,
            _ => 0,
        }
    }
}

/// The current statement or declaration so far, and the `{` that it stands in.
#[derive(Copy, Clone)]
pub(crate) struct Statement<'t> {
    pub(crate) text: &'t str,
    /// Its tokens, and where they are in `text`.
    pub(crate) tokens: &'t [(TokKind, ByteSpan)],
    pub(crate) scope: Option<BraceKind>,
    /// Whether it has come to a value: after `=`, also of a parameter, or in the list of a constructor.
    pub(crate) in_value: bool,
}

impl<'t> Statement<'t> {
    pub(crate) fn iter(self) -> impl DoubleEndedIterator<Item = Piece<'t>> + ExactSizeIterator {
        self.tokens.iter().map(move |&(kind, span)| Piece {
            kind,
            text: &self.text[span.start as usize..span.end as usize],
        })
    }

    /// The token that has `count` others after it.
    fn nth_last(self, count: usize) -> Option<Piece<'t>> {
        self.iter().nth_back(count)
    }
}

/// What the code around a macro takes in its place.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Place {
    Statement,
    Value,
    Declaration,
}

/// Writes a macro that may be several things into the code. Its alternatives are at the front of
/// `rest`, after `open`, and come back as code with as many of them as can stand after `statement`.
pub(crate) fn write_alternatives(
    open: &PpToken,
    rest: &mut VecDeque<PpToken>,
    next_line: &[PpToken],
    statement: Statement<'_>,
) {
    let alternatives = take_alternatives(rest);
    let mut code = arrange(alternatives, open, rest, next_line, statement);
    if let Some(first) = code.first_mut() {
        first.leading_space = open.leading_space;
    }
    for tok in code.into_iter().rev() {
        rest.push_front(tok);
    }
}

fn arrange(
    mut alternatives: Vec<Vec<PpToken>>,
    open: &PpToken,
    rest: &mut VecDeque<PpToken>,
    next_line: &[PpToken],
    statement: Statement<'_>,
) -> Vec<PpToken> {
    // A macro that only gives something another name. The plain name is the one that is declared, and
    // the same one everywhere keeps what is written to it. Only calls follow all names.
    let renames = are_renames(&alternatives);
    if renames && is_plain(&alternatives[0]) && alternatives[0].len() == 1 {
        return alternatives.swap_remove(0);
    }

    // In the alternatives of a macro that follows, the first one stands for all.
    let is_code = |t: &&PpToken| !matches!(t.kind, TokKind::Newline | TokKind::AltOpen);
    let mut after = rest.iter().chain(next_line).filter(is_code);
    let next = [after.next(), after.next()].map(|t| t.map(PpToken::piece));

    let place = place(statement);
    let all = |test: fn(&[PpToken]) -> bool| alternatives.iter().all(|a| test(a));
    let are_balanced = all(is_balanced);
    let are_complete = are_balanced && all(|a| a.last().is_none_or(|t| ends_statement(&t.text)));
    // Nothing is written through `(0 ? (a) : (b)) = x`.
    let is_target = next[0].is_some_and(|t| is_assignment(t.text));
    let are_values = place != Place::Declaration
        && all(is_expression)
        && !(is_target && (place != Place::Statement || all(is_name)))
        && takes_value(statement, next, all(is_name));

    if place == Place::Statement {
        let goes_on = are_values || are_balanced && next[0].is_some_and(|t| t.text == ";");
        if goes_on && let Some(end) = statement_end(rest) {
            let end: Vec<PpToken> = rest.drain(..=end).collect();
            return as_statements(alternatives, &end, open.origin);
        }
        if are_complete {
            return as_statements(alternatives, &[], open.origin);
        }
    }
    let is_start = statement.tokens.is_empty();
    if place == Place::Declaration && are_complete && is_start {
        return alternatives.concat();
    }
    if are_values {
        return as_value(alternatives, open.origin);
    }
    let more_follows = is_start || next[0].is_some_and(Piece::is_identifier);
    pick(alternatives, more_follows && !renames)
}

/// Whether the alternatives differ only in the name that they start with: `f(x)` and `g(x)`.
fn are_renames(alternatives: &[Vec<PpToken>]) -> bool {
    let after_name = |a: &[PpToken]| {
        let name = a.iter().take_while(|t| is_name(std::slice::from_ref(t)));
        name.count()
    };
    let end = |a: &[PpToken]| -> Vec<String> {
        a[after_name(a)..].iter().map(|t| t.text.clone()).collect()
    };
    let first = end(&alternatives[0]);
    alternatives
        .iter()
        .all(|a| after_name(a) > 0 && end(a) == first)
}

fn is_plain(alternative: &[PpToken]) -> bool {
    alternative
        .first()
        .is_some_and(|t| t.kind == TokKind::PlainIdent)
}

fn is_assignment(text: &str) -> bool {
    text.ends_with('=') && !matches!(text, "==" | "!=" | "<=" | ">=")
}

/// What can stand after `statement`.
fn place(statement: Statement<'_>) -> Place {
    match statement.scope {
        Some(BraceKind::Values) => Place::Value,
        Some(BraceKind::Code) => match statement.nth_last(0).map(|t| t.text) {
            None | Some("else" | "do") => Place::Statement,
            Some(")") if ends_head(statement) => Place::Statement,
            Some(_) if statement.iter().next().is_some_and(|t| t.text == "using") => {
                Place::Declaration
            }
            Some(_) => Place::Value,
        },
        _ if statement.in_value => Place::Value,
        _ => Place::Declaration,
    }
}

/// Whether the `)` at the end is that of `if (x)`, after which a statement stands.
fn ends_head(statement: Statement<'_>) -> bool {
    let mut depth = 0i32;
    let mut from_paren = statement.iter().rev().skip_while(|t| {
        depth += i32::from(t.text == ")") - i32::from(t.text == "(");
        depth > 0
    });
    from_paren.nth(1).is_some_and(|t| is_statement_head(t.text))
}

/// Takes the alternatives after a [`TokKind::AltOpen`] from the front of `rest`.
pub(crate) fn take_alternatives(rest: &mut VecDeque<PpToken>) -> Vec<Vec<PpToken>> {
    let mut alternatives = vec![Vec::new()];
    let mut open = 1;
    while let Some(tok) = rest.pop_front() {
        match tok.kind {
            TokKind::AltOpen => open += 1,
            TokKind::AltClose => open -= 1,
            _ => {}
        }
        if open == 0 {
            break;
        }
        if open == 1 && tok.kind == TokKind::AltNext {
            alternatives.push(Vec::new());
        } else if let Some(last) = alternatives.last_mut() {
            last.push(tok);
        }
    }
    alternatives
}

/// Tokens that no source has. Their kind does not matter, as there is a space before each.
fn synthetic(words: &[&str], origin: OriginSpan) -> impl Iterator<Item = PpToken> {
    words.iter().map(move |word| PpToken {
        kind: TokKind::Punct,
        text: word.to_string(),
        origin,
        leading_space: true,
    })
}

/// `if (1) { a; } else if (1) { b; } else { c; }`, where `end` is the rest of the statement.
fn as_statements(
    alternatives: Vec<Vec<PpToken>>,
    end: &[PpToken],
    origin: OriginSpan,
) -> Vec<PpToken> {
    let last = alternatives.len() - 1;
    let mut code = Vec::new();
    for (idx, alternative) in alternatives.into_iter().enumerate() {
        let head = match idx {
            0 => &["if", "(", "1", ")", "{"][..],
            _ if idx < last => &["else", "if", "(", "1", ")", "{"],
            _ => &["else", "{"],
        };
        code.extend(synthetic(head, origin));
        code.extend(alternative);
        code.extend(end.iter().cloned());
        code.extend(synthetic(&["}"], origin));
    }
    code
}

/// `(0 ? (a) : (0 ? (b) : (c)))`
fn as_value(mut alternatives: Vec<Vec<PpToken>>, origin: OriginSpan) -> Vec<PpToken> {
    let last = alternatives.pop().unwrap_or_default();
    let closing = vec![")"; alternatives.len() + 1];
    let mut code = Vec::new();
    for alternative in alternatives {
        code.extend(synthetic(&["(", "0", "?", "("], origin));
        code.extend(alternative);
        code.extend(synthetic(&[")", ":"], origin));
    }
    code.extend(synthetic(&["("], origin));
    code.extend(last);
    code.extend(synthetic(&closing, origin));
    code
}

/// The alternative that leaves valid code where only one can stand, as a type, an attribute or the
/// name of a function. The plain name can be the one that is declared, but not where more of the
/// declaration follows.
fn pick(alternatives: Vec<Vec<PpToken>>, more_follows: bool) -> Vec<PpToken> {
    // A `static` that only some builds have must not hide a function from other files.
    let hides = |a: &[PpToken]| a.iter().any(|t| t.text == "static");
    alternatives
        .into_iter()
        .min_by_key(|a| (more_follows && is_plain(a), hides(a), a.is_empty()))
        .unwrap_or_default()
}

/// What stands before the parentheses of a statement. The last one is for `if constexpr (x)`.
pub(crate) fn is_statement_head(word: &str) -> bool {
    matches!(word, "if" | "for" | "while" | "switch" | "constexpr")
}

fn is_scope_key(word: &str) -> bool {
    matches!(word, "class" | "struct" | "union" | "enum" | "namespace")
}

/// Keywords that a value can follow. After `new` stands a type.
fn is_prefix_word(word: &str) -> bool {
    matches!(
        word,
        "return"
            | "else"
            | "do"
            | "case"
            | "throw"
            | "sizeof"
            | "delete"
            | "and"
            | "or"
            | "not"
            | "co_return"
            | "co_yield"
            | "co_await"
    )
}

/// Keywords that are not part of a value, unless parentheses are around them, and no macros.
fn is_declaration_or_statement_word(word: &str) -> bool {
    is_scope_key(word)
        || is_statement_head(word)
        || word.starts_with("__attribute")
        || matches!(
            word,
            "void"
                | "char"
                | "short"
                | "int"
                | "long"
                | "float"
                | "double"
                | "signed"
                | "unsigned"
                | "bool"
                | "_Bool"
                | "auto"
                | "const"
                | "volatile"
                | "static"
                | "extern"
                | "inline"
                | "register"
                | "typedef"
                | "restrict"
                | "thread_local"
                | "_Thread_local"
                | "_Noreturn"
                | "_Atomic"
                | "consteval"
                | "constinit"
                | "typename"
                | "template"
                | "virtual"
                | "explicit"
                | "friend"
                | "mutable"
                | "noexcept"
                | "override"
                | "final"
                | "public"
                | "private"
                | "protected"
                | "using"
                | "operator"
                | "alignas"
                | "_Alignas"
                | "__declspec"
                | "__inline"
                | "__inline__"
                | "__forceinline"
                | "__restrict"
                | "__restrict__"
                | "__cdecl"
                | "__stdcall"
                | "__fastcall"
                | "__vectorcall"
                | "asm"
                | "__asm"
                | "__asm__"
                | "_Pragma"
                | "return"
                | "break"
                | "continue"
                | "goto"
                | "do"
                | "else"
                | "case"
                | "default"
                | "try"
                | "catch"
        )
}

/// Whether `tokens` are one complete value, judged by how its operands and operators follow each
/// other. What is inside parentheses is not looked at.
fn is_expression(tokens: &[PpToken]) -> bool {
    let mut depth = 0i32;
    let mut last: Option<Piece<'_>> = None;
    for tok in tokens.iter().filter(|t| t.kind != TokKind::Newline) {
        let nesting = tok.nesting();
        let tok = tok.piece();
        depth += nesting.min(0);
        if depth < 0 {
            return false;
        }
        if depth == 0 && nesting >= 0 {
            // After `)`, which can end a cast, another value can follow.
            let after_value = last.is_some_and(Piece::ends_value);
            let starts_value = !after_value || last.is_some_and(|t| t.text == ")");
            let fits = match tok.kind {
                TokKind::Ident | TokKind::PlainIdent => {
                    starts_value && !is_declaration_or_statement_word(tok.text)
                }
                TokKind::StringLit => starts_value || last.is_some_and(|t| t.kind == tok.kind),
                TokKind::Number | TokKind::CharLit | TokKind::AltOpen => starts_value,
                TokKind::AltNext => false,
                _ => match tok.text {
                    "," | ";" => false,
                    "(" | "[" | "+" | "-" | "*" | "&" | "!" | "~" | "++" | "--" | "::" => true,
                    _ => after_value,
                },
            };
            if !fits {
                return false;
            }
        }
        depth += nesting.max(0);
        last = Some(tok);
    }
    depth == 0 && last.is_some_and(Piece::ends_value)
}

/// Whether `tokens` are only a name, so that they can be a value or a type.
fn is_name(tokens: &[PpToken]) -> bool {
    tokens.iter().all(|t| {
        t.text == "::" || t.piece().is_identifier() && !is_declaration_or_statement_word(&t.text)
    })
}

/// Whether a value can stand between the statement so far and the tokens that come `next`. If it may
/// be a type, `may_be_type`, then not where a type is the usual reading.
fn takes_value(statement: Statement<'_>, next: [Option<Piece<'_>>; 2], may_be_type: bool) -> bool {
    let before = |count| statement.nth_last(count);
    let next_text = next[0].map_or("", |t| t.text);
    let fits_before = match before(0) {
        Some(t) if t.is_operand() => is_prefix_word(t.text),
        Some(t) => match t.text {
            "]" | "}" | "." | "->" | "::" => false,
            // The address of one of them, and not `x & y`.
            "&" => before(1).is_some_and(Piece::ends_value),
            "<" => next_text != ">",
            _ => true,
        },
        None => true,
    };
    if !fits_before || next[0].is_some_and(Piece::is_operand) || next_text == "{" {
        return false;
    }
    if !may_be_type {
        return true;
    }
    let last = before(0).map_or("", |t| t.text);
    match next_text {
        // A type is likely, and little is lost if it is a number. With `(` in another line, only one
        // name can be called.
        "(" | "*" | "&" | "&&" | "::" | "<" | ">" => false,
        "," => last != "<",
        // `(T)x`, but not `f(x)`, `if (x) y`
        ")" if last == "(" => {
            before(1).is_some_and(Piece::ends_value)
                || !next[1].is_some_and(|t| t.is_operand() || matches!(t.text, "(" | "{"))
        }
        _ => true,
    }
}

fn is_balanced(tokens: &[PpToken]) -> bool {
    let mut open = Vec::new();
    for tok in tokens {
        let expected = match tok.text.as_str() {
            text @ ("(" | "[" | "{") => {
                open.push(text);
                continue;
            }
            ")" => "(",
            "]" => "[",
            "}" => "{",
            _ => continue,
        };
        if open.pop() != Some(expected) {
            return false;
        }
    }
    open.is_empty()
}

/// Where the `;` of the current statement is.
fn statement_end(rest: &VecDeque<PpToken>) -> Option<usize> {
    let mut depth = 0i32;
    let end = rest.iter().position(|t| {
        depth += t.nesting();
        depth < 0 || depth == 0 && t.text == ";"
    })?;
    (rest[end].text == ";").then_some(end)
}

/// What a `{` after `head` opens.
pub(crate) fn what_opens(head: Statement<'_>) -> BraceKind {
    match head.nth_last(0) {
        Some(last) if matches!(last.text, "=" | "," | "[" | "(") => BraceKind::Values,
        None if head.scope == Some(BraceKind::Values) => BraceKind::Values,
        // `extern "C" {`
        Some(last) if last.kind == TokKind::StringLit => BraceKind::Declarations,
        _ => match head.iter().rposition(|t| is_scope_key(t.text)) {
            Some(key) if is_type_head(&head.iter().skip(key + 1).collect::<Vec<_>>()) => {
                BraceKind::Declarations
            }
            _ => BraceKind::Code,
        },
    }
}

/// Whether `head`, from after `struct` up to a `{`, belongs to a type and not to a function:
/// `ATTRIBUTE(1) S : B<int (int)>`, but not `S f(int x)`.
fn is_type_head(mut head: &[Piece<'_>]) -> bool {
    while let Some(len) = attribute_len(head) {
        head = &head[len..];
    }
    let mut depth = 0i32;
    let mut in_name = true;
    head.iter().all(|t| {
        in_name &= t.text != ":";
        depth += i32::from(t.text == "(") - i32::from(t.text == ")");
        depth >= 0 && !(in_name && t.text == ")")
    })
}

/// How many tokens `NAME(...)` has at the start of `head`.
fn attribute_len(head: &[Piece<'_>]) -> Option<usize> {
    let [name, open, ..] = head else {
        return None;
    };
    if !name.is_identifier() || open.text != "(" {
        return None;
    }
    let mut depth = 0i32;
    let close = head[1..].iter().position(|t| {
        depth += i32::from(t.text == "(") - i32::from(t.text == ")");
        depth == 0
    })?;
    Some(close + 2)
}

/// The text with spaces in place of the macros before the name of a class, such as `API` in
/// `class API S { ... }`, and where they were. The parser would take them for the name. `None` if there
/// are none.
pub(crate) fn hide_class_macros(text: &str) -> Option<(Vec<u8>, Vec<ByteSpan>)> {
    const KEYS: [&str; 3] = ["class", "struct", "union"];
    if !KEYS.iter().any(|key| {
        text.match_indices(key)
            .any(|(at, _)| may_have_macro(&text[at + key.len()..]))
    }) {
        return None;
    }
    let mut tokens = tokenize(FileId(0), text);
    tokens.retain(|t| t.kind != TokKind::Newline);
    let pieces: Vec<Piece<'_>> = tokens.iter().map(PpToken::piece).collect();
    let mut hidden = Vec::new();
    for (at, _) in pieces
        .iter()
        .enumerate()
        .filter(|(_, t)| KEYS.contains(&t.text))
    {
        for found in class_macros(&pieces, at) {
            let (first, last) = (&tokens[found.start], &tokens[found.end - 1]);
            hidden.push(ByteSpan::new(
                first.origin.range.start,
                last.origin.range.end,
            ));
        }
    }
    let mut bytes = text.as_bytes().to_vec();
    for span in &hidden {
        for byte in &mut bytes[span.start as usize..span.end as usize] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }
    (!hidden.is_empty()).then_some((bytes, hidden))
}

/// A quick look at the text after `class`, to read the tokens of few files only: `A B {`, `A(1) B`, but
/// not `A b;`.
fn may_have_macro(after: &str) -> bool {
    let skip_name = |text: &str| -> Option<usize> {
        let blanks = text.len() - text.trim_start().len();
        let len = identifier_len(&text[blanks..]);
        (blanks > 0 && len > 0).then_some(blanks + len)
    };
    let Some(first) = skip_name(after) else {
        return false;
    };
    let rest = &after[first..];
    let rest = match skip_name(rest) {
        Some(second) => &rest[second..],
        None => return rest.trim_start().starts_with('('),
    };
    let rest = rest.trim_start();
    rest.starts_with(['{', ':', '<', '(', '/']) || identifier_len(rest) > 0
}

/// Which tokens are macros between the keyword at `key` and the name of the class that it defines. Two
/// names there are only valid in `struct stat st{}`, which is a variable.
fn class_macros(tokens: &[Piece<'_>], key: usize) -> Vec<Range<usize>> {
    let start = key + 1;
    let head = tokens[start..]
        .iter()
        .position(|t| matches!(t.text, "{" | "}" | ";" | "="));
    let Some(brace) = head.map(|len| start + len) else {
        return Vec::new();
    };
    if tokens[brace].text != "{" || !is_type_head(&tokens[start..brace]) {
        return Vec::new();
    }
    let mut names: Vec<Range<usize>> = Vec::new();
    let mut at = start;
    while tokens[at].is_identifier() && tokens[at].text != "final" {
        let len = attribute_len(&tokens[at..brace]).unwrap_or(1);
        names.push(at..at + len);
        at += len;
    }
    names.pop();
    let is_class = match tokens[at].text {
        "{" => has_members(&tokens[brace..]),
        ":" | "<" | "::" | "final" => true,
        _ => false,
    };
    names.retain(|name| is_class && !is_declaration_or_statement_word(tokens[name.start].text));
    names
}

/// Whether the `{` at the start opens the body of a class, with a `;`, `public:` or a function in it,
/// and not the values of a variable. An empty one can be both, and the parser takes it for a variable.
fn has_members(tokens: &[Piece<'_>]) -> bool {
    let mut depth = 0i32;
    let mut last = "";
    let mut is_lambda = false;
    for tok in tokens {
        if depth == 1 {
            match tok.text {
                ";" | "public" | "protected" | "private" => return true,
                "(" => is_lambda = last == "]",
                "{" if !is_lambda && matches!(last, ")" | "const" | "noexcept" | "override") => {
                    return true;
                }
                _ => {}
            }
        }
        match tok.text {
            "{" | "(" | "[" => depth += 1,
            "}" | ")" | "]" => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            break;
        }
        last = tok.text;
    }
    false
}
