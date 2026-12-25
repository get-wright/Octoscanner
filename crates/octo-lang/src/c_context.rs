//! What the tokens around a place in C or C++ code say about it, where no parser can help yet: what a
//! macro with several possible definitions can become there, what a `{` opens, and which names before
//! that of a class are macros.

use crate::c_preproc::{PpToken, TokKind, ends_statement, identifier_len, tokenize};
use crate::parser_pool::with_parser;
use octo_core::{ByteSpan, FileId, LanguageId, OriginSpan};
use rustc_hash::FxHashSet;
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

/// The code that is about to be written, and what decides how macros in it with several possible
/// definitions become code.
pub(crate) struct Writer<'w> {
    pub(crate) rest: &'w mut VecDeque<PpToken>,
    pub(crate) next_line: &'w [PpToken],
    pub(crate) statement: Statement<'w>,
    /// Whether there is a macro on the line that is one of several names.
    pub(crate) has_names: bool,
    /// The identifiers in the output so far, without those in the functions before.
    pub(crate) known_names: &'w FxHashSet<String>,
    /// How many tokens may still be written a second time.
    pub(crate) copy_tokens_left: &'w mut usize,
    /// Whether alternatives were left out, because there were too many copies.
    pub(crate) has_left_out: bool,
}

impl Writer<'_> {
    /// Brings what comes next into a form without alternatives at the front.
    pub(crate) fn resolve_next(&mut self) {
        self.copy_for_variables();
        while let Some(open) = self.rest.front()
            && open.kind == TokKind::AltOpen
        {
            let open = open.clone();
            self.rest.pop_front();
            let alternatives = take_alternatives(self.rest);
            let mut code = self.arrange(alternatives, &open);
            if let Some(first) = code.first_mut() {
                first.leading_space = open.leading_space;
            }
            self.put(code);
            self.copy_for_variables();
        }
    }

    /// Where a macro in the next statement or value names one of several variables, writes that part
    /// once for each of them, so that a call can write to them and `s.NAME` is found.
    fn copy_for_variables(&mut self) {
        if self.has_names {
            self.move_start_out_of_loop();
        }
        let Some((len, is_statement)) = self.next_part() else {
            return;
        };
        let part = &self.rest.make_contiguous()[..len];
        let found = (0..len).find_map(|at| {
            let (names, end) = variables_at(part, at)?;
            let is_called = part.get(end).is_some_and(|t| t.text == "(");
            (!is_called && are_known(&names, self.known_names)).then_some((at, names))
        });
        let Some((first, names)) = found else {
            return;
        };
        // `if (T *x = f(NAME))`
        let may_declare = is_statement || part.iter().any(|t| t.text == "=");
        if part[0].text == "[" || may_declare && !is_whole_statement(part) {
            return;
        }
        let copies: Vec<Vec<PpToken>> = (0..names.len())
            .map(|branch| with_variable(part, first, branch))
            .collect();
        let origin = part[0].origin;
        let is_code = is_statement || copies.iter().all(|copy| is_expression(copy));
        if !is_code || !self.may_copy(len, copies.len()) {
            return;
        }
        self.rest.drain(..len);
        self.put(if is_statement {
            as_statements(copies, &[], origin)
        } else {
            as_value(copies, origin)
        });
    }

    /// Writes `for (NAME = x; ...)` as `NAME = x; for (; ...)`, whose first part is a statement like any
    /// other. Not after `if (...)`, where only one statement can stand.
    fn move_start_out_of_loop(&mut self) {
        let is_block_start =
            self.statement.tokens.is_empty() && self.statement.scope == Some(BraceKind::Code);
        let is_loop = self.rest.iter().take(2).map(|t| &t.text).eq(["for", "("]);
        if !is_block_start || !is_loop {
            return;
        }
        let tokens = self.rest.make_contiguous();
        let mut depth = 0i32;
        let end = tokens[2..].iter().position(|t| {
            depth += t.nesting();
            depth == 0 && t.text == ";"
        });
        let Some(end) = end.map(|len| len + 2) else {
            return;
        };
        let start = &tokens[2..end];
        if start.iter().any(|t| t.kind == TokKind::AltOpen) && is_whole_statement(start) {
            let head = [&tokens[2..=end], &tokens[..2]].concat();
            let semicolon = tokens[end].clone();
            self.rest.drain(..=end);
            self.rest.push_front(semicolon);
            self.put(head);
        }
    }

    /// How long the next statement with its `;` is, or the value after `=`, in `if (...)` or in a list,
    /// and whether it is a statement.
    fn next_part(&self) -> Option<(usize, bool)> {
        if !self.has_names {
            return None;
        }
        let before = |count| self.statement.nth_last(count).map_or("", |t| t.text);
        match place(self.statement) {
            Place::Statement => Some((statement_end(self.rest)? + 1, true)),
            Place::Value if before(0) == "=" && before(1) != "operator" => {
                Some((value_end(self.rest, &[";", ",", "}"])?, false))
            }
            Place::Value if before(0) == "(" && matches!(before(1), "if" | "while" | "switch") => {
                Some((value_end(self.rest, &[")"])?, false))
            }
            Place::Value if self.statement.tokens.is_empty() => {
                Some((value_end(self.rest, &[",", "}"])?, false))
            }
            _ => None,
        }
    }

    fn may_copy(&mut self, len: usize, copies: usize) -> bool {
        let left = self.copy_tokens_left.checked_sub(len * (copies - 1));
        *self.copy_tokens_left = left.unwrap_or(*self.copy_tokens_left);
        self.has_left_out |= left.is_none();
        left.is_some()
    }

    fn put(&mut self, code: Vec<PpToken>) {
        for tok in code.into_iter().rev() {
            self.rest.push_front(tok);
        }
    }

    /// The code for a macro that may be several things, with as many of them as can stand here.
    fn arrange(&mut self, mut alternatives: Vec<Vec<PpToken>>, open: &PpToken) -> Vec<PpToken> {
        // In the alternatives of a macro that follows, the first one stands for all.
        let is_code = |t: &&PpToken| !matches!(t.kind, TokKind::Newline | TokKind::AltOpen);
        let mut after = self.rest.iter().chain(self.next_line).filter(is_code);
        let next = [after.next(), after.next()].map(|t| t.map(PpToken::piece));

        // A macro that only gives something another name. The plain name is the one that is declared,
        // and the same one everywhere keeps what is written to it. Only calls follow all names.
        let renames = are_renames(&alternatives);
        let are_variables = alternatives.iter().all(|a| a.len() == 1)
            && renames
            && are_known(&alternatives.concat(), self.known_names);
        let plain = alternatives
            .iter()
            .position(|a| a.len() == 1 && is_plain(a));
        if let Some(plain) = plain.filter(|_| renames && !are_variables) {
            return alternatives.swap_remove(plain);
        }

        let place = place(self.statement);
        let all = |test: fn(&[PpToken]) -> bool| alternatives.iter().all(|a| test(a));
        let are_balanced = all(is_balanced);
        let are_complete =
            are_balanced && all(|a| a.last().is_none_or(|t| ends_statement(&t.text)));
        // Nothing is written through `(0 ? (a) : (b)) = x`.
        let is_target = next[0].is_some_and(|t| is_assignment(t.text));
        let are_values = place != Place::Declaration
            && all(is_expression)
            && !(is_target && (place != Place::Statement || all(is_name)))
            && takes_value(self.statement, next, all(is_name));

        if place == Place::Statement {
            let goes_on = are_values || are_balanced && next[0].is_some_and(|t| t.text == ";");
            if goes_on && let Some(end) = statement_end(self.rest) {
                if !self.may_copy(end + 1, alternatives.len()) {
                    return alternatives.swap_remove(0);
                }
                let end: Vec<PpToken> = self.rest.drain(..=end).collect();
                return as_statements(alternatives, &end, open.origin);
            }
            if are_complete {
                return as_statements(alternatives, &[], open.origin);
            }
        }
        let is_start = self.statement.tokens.is_empty();
        if place == Place::Declaration && are_complete && is_start {
            return alternatives.concat();
        }
        if are_values && !is_target {
            return as_value(alternatives, open.origin);
        }
        let more_follows = is_start || next[0].is_some_and(Piece::is_identifier);
        pick(alternatives, more_follows && !renames)
    }
}

/// Whether at least two of the names are variables, functions or fields, as far as the code before
/// tells. Else they are one variable that has another name in some builds.
fn are_known(names: &[PpToken], known_names: &FxHashSet<String>) -> bool {
    let is_known = |t: &&PpToken| t.kind == TokKind::PlainIdent || known_names.contains(&t.text);
    names.iter().filter(is_known).count() > 1
}

/// The names in the alternatives that start at `at`, if each of them is one name, and where the code
/// goes on.
pub(crate) fn variables_at(tokens: &[PpToken], at: usize) -> Option<(Vec<PpToken>, usize)> {
    let mut names = Vec::new();
    let mut at = at;
    if tokens[at].kind != TokKind::AltOpen {
        return None;
    }
    while tokens[at].kind != TokKind::AltClose {
        let [name, mark, ..] = tokens.get(at + 1..)? else {
            return None;
        };
        let is_end = matches!(mark.kind, TokKind::AltNext | TokKind::AltClose);
        if !is_end || !name.piece().is_identifier() || is_declaration_or_statement_word(&name.text)
        {
            return None;
        }
        names.push(name.clone());
        at += 2;
    }
    Some((names, at + 1))
}

/// The code in one `branch` of the condition that decides about the macro at `first`: with the name it
/// has there, also for other macros with the same names that depend on the same condition.
fn with_variable(tokens: &[PpToken], first: usize, branch: usize) -> Vec<PpToken> {
    let is_same = |at: usize| {
        let texts = |at: usize| {
            let (names, _) = variables_at(tokens, at)?;
            Some(names.into_iter().map(|t| t.text).collect::<Vec<_>>())
        };
        tokens[at].text == tokens[first].text && texts(at) == texts(first)
    };
    let mut code = Vec::new();
    let mut at = 0;
    while at < tokens.len() {
        match variables_at(tokens, at) {
            Some((mut found, end)) if is_same(at) => {
                let mut name = found.swap_remove(branch);
                name.leading_space = tokens[at].leading_space;
                code.push(name);
                at = end;
            }
            _ => {
                code.push(tokens[at].clone());
                at += 1;
            }
        }
    }
    code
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
    if statement.iter().next().is_some_and(|t| t.text == "using") {
        return Place::Declaration;
    }
    match statement.scope {
        Some(BraceKind::Values) => Place::Value,
        Some(BraceKind::Code) => match statement.nth_last(0).map(|t| t.text) {
            None | Some("else" | "do") => Place::Statement,
            Some(")") if ends_head(statement) => Place::Statement,
            Some(_) => Place::Value,
        },
        _ if statement.in_value => Place::Value,
        _ => Place::Declaration,
    }
}

/// Whether an operand has to follow in a statement of a function.
pub(crate) fn needs_value(statement: Statement<'_>) -> bool {
    let is_open = |last: Piece<'_>| !last.ends_value();
    statement.scope == Some(BraceKind::Code)
        && matches!(place(statement), Place::Value)
        && statement.nth_last(0).is_some_and(is_open)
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
fn take_alternatives(rest: &mut VecDeque<PpToken>) -> Vec<Vec<PpToken>> {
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
    let mut open_conditionals = 0i32;
    let mut last: Option<Piece<'_>> = None;
    for tok in tokens.iter().filter(|t| t.kind != TokKind::Newline) {
        let nesting = tok.nesting();
        let tok = tok.piece();
        depth += nesting.min(0);
        if depth < 0 {
            return false;
        }
        if depth == 0 && nesting >= 0 {
            open_conditionals += conditional_nesting(tok.text);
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
                    "," => after_value && open_conditionals > 0,
                    ";" => false,
                    "(" | "[" | "+" | "-" | "*" | "&" | "!" | "~" | "++" | "--" | "::" => true,
                    _ => after_value,
                },
            };
            if !fits || open_conditionals < 0 {
                return false;
            }
        }
        depth += nesting.max(0);
        last = Some(tok);
    }
    depth == 0 && open_conditionals == 0 && last.is_some_and(Piece::ends_value)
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
    if !fits_before
        || next[0].is_some_and(Piece::is_operand)
        || next_text == "{"
        || is_declared(statement)
    {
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
        ")" if before(1).is_some_and(|t| is_type_query(t.text)) => false,
        // `(T)x`, but not `f(x)`, `if (x) y`
        ")" if last == "(" => {
            before(1).is_some_and(Piece::ends_value)
                || !next[1].is_some_and(|t| t.is_operand() || matches!(t.text, "(" | "{"))
        }
        _ => true,
    }
}

fn is_type_query(word: &str) -> bool {
    matches!(word, "typeof" | "__typeof__" | "__typeof" | "decltype")
}

/// Whether a pointer or reference with the name that comes next is declared: `char *NAME`.
fn is_declared(statement: Statement<'_>) -> bool {
    let is_pointer = |t: &Piece<'_>| matches!(t.text, "*" | "&" | "&&");
    let pointers = statement.iter().rev().take_while(is_pointer).count();
    let Some(before) = statement.nth_last(pointers).filter(|_| pointers > 0) else {
        return false;
    };
    let mut depth = 0i32;
    let mut first = None;
    for tok in statement.iter() {
        first = first.or(Some(tok));
        depth += i32::from(tok.text == "(") - i32::from(tok.text == ")");
    }
    let is_expression = first.is_some_and(|t| is_prefix_word(t.text));
    let ends_type = before.is_identifier() || matches!(before.text, ">" | ",");
    is_declaration_or_statement_word(before.text)
        || depth == 0 && ends_type && !is_expression && (!statement.in_value || before.text == ",")
}

/// How long the brackets or alternatives at `at` are.
fn group_len(tokens: &[PpToken], at: usize) -> Option<usize> {
    let mut depth = 0i32;
    let len = tokens.get(at..)?.iter().position(|t| {
        depth += t.nesting();
        depth == 0
    })?;
    Some(len + 1)
}

/// Whether the code starts with a statement that can stand in a block of its own as a whole. Not a
/// declaration, a label, an `else` or a block.
fn is_whole_statement(tokens: &[PpToken]) -> bool {
    let first = tokens[0].text.as_str();
    if first == "{" || is_declaration_or_statement_word(first) && first != "return" {
        return false;
    }
    if is_prefix_word(first) {
        return true;
    }
    let mut after_type = match variables_at(tokens, 0) {
        Some((_, end)) => end,
        None if tokens[0].piece().is_identifier() => 1,
        None if first == "::" => 0,
        None if tokens[0].kind == TokKind::AltOpen => group_len(tokens, 0).unwrap_or(tokens.len()),
        None => return true,
    };
    // `a::T x`, but not `a::f(x)`
    while let Some([colons, name]) = tokens.get(after_type..after_type + 2)
        && colons.text == "::"
        && name.piece().is_identifier()
    {
        after_type += 2;
    }
    // `decltype(x) y`
    if tokens.get(after_type).is_some_and(|t| t.text == "(") {
        after_type += group_len(tokens, after_type).unwrap_or(0);
    }
    // `T x`, `T *x`, `label:`
    tokens.get(after_type).is_none_or(|next| {
        !matches!(next.text.as_str(), "*" | "&" | "&&" | "::" | "<" | ":")
            && next.kind != TokKind::AltOpen
            && !next.piece().is_identifier()
    })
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

/// Where a value ends: at the first of `ends` that is not inside brackets. `None` if there could be a
/// template with several arguments.
fn value_end(rest: &VecDeque<PpToken>, ends: &[&str]) -> Option<usize> {
    let mut depth = 0i32;
    let mut open_conditionals = 0i32;
    let end = rest.iter().position(|t| {
        let is_end = depth == 0 && ends.contains(&t.text.as_str());
        if depth == 0 {
            open_conditionals += conditional_nesting(&t.text);
        }
        depth += t.nesting();
        // `a ? b, c : d`
        is_end && (open_conditionals == 0 || t.text != ",") || depth < 0
    })?;
    let is_template = rest[end].text == "," && rest.iter().take(end).any(|t| t.text == "<");
    let is_whole = ends.contains(&rest[end].text.as_str()) && open_conditionals == 0;
    (is_whole && !is_template).then_some(end)
}

/// Whether it opens a `a ? b : c`, or closes it as far as anything can stand in the middle.
fn conditional_nesting(text: &str) -> i32 {
    i32::from(text == "?") - i32::from(text == ":")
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
        let macros = class_macros(&pieces, at);
        let len = macros.last().map_or(0, |last| last.end - at - 1);
        if macros.is_empty() || is_variable(text, &tokens[at..], len) {
            continue;
        }
        for found in macros {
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

/// Which tokens are macros between the keyword at `key` and the name of the class that it defines, if
/// it is not a variable as in `struct stat st{}`.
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
    let is_class = matches!(tokens[at].text, "{" | ":" | "<" | "::" | "final");
    names.retain(|name| is_class && !is_declaration_or_statement_word(tokens[name.start].text));
    names
}

/// Whether the tokens start with `class A b{...}`, a variable, and not with a class that has `macros`
/// tokens before its name. Empty braces can be both.
fn is_variable(text: &str, tokens: &[PpToken], macros: usize) -> bool {
    let mut depth = 0i32;
    let end = tokens.iter().find(|t| {
        depth += t.nesting();
        depth == 0 && t.text == "}" || depth == 1 && t.text == ";"
    });
    let Some(end) = end else {
        return true;
    };
    let has_brace = tokens.get(macros + 2).is_some_and(|t| t.text == "{");
    if !has_brace || end.text == ";" {
        return false;
    }
    let range = tokens[0].origin.range.start as usize..end.origin.range.end as usize;
    let definition = format!("{};", &text[range]);
    let tree = with_parser(LanguageId::Cpp, |parser| {
        parser
            .parse(&definition, None)
            .ok_or_else(|| "no syntax tree".to_string())
    });
    // A class looks like a function `b` with functions in it. An error inside does not matter: the
    // parser does not know every value.
    tree.is_ok_and(|tree| {
        let first = tree.root_node().child(0);
        first.is_some_and(|node| node.kind() == "declaration")
    })
}
