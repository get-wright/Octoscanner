//! THROWAWAY structural matcher. Explicit state budget; no claimed indexing speedup.
use crate::{
    rules::Formula,
    syntax::{Hole, Span, Syn, plain_string},
};
use std::collections::BTreeMap;
pub type Bindings = BTreeMap<String, Syn>;
#[derive(Clone)]
pub struct Hit {
    pub span: Span,
    pub bindings: Bindings,
}
pub struct Budget {
    pub left: usize,
}
impl Budget {
    fn tick(&mut self) -> Result<(), String> {
        if self.left == 0 {
            Err("structural matching state budget exhausted".into())
        } else {
            self.left -= 1;
            Ok(())
        }
    }
}
fn merge(a: &Bindings, b: &Bindings) -> Option<Bindings> {
    let mut out = a.clone();
    for (key, value) in b {
        if out.get(key).is_some_and(|old| old.key() != value.key()) {
            return None;
        }
        out.insert(key.clone(), value.clone());
    }
    Some(out)
}
fn node(
    p: &Syn,
    t: &Syn,
    bindings: &Bindings,
    budget: &mut Budget,
) -> Result<Vec<Bindings>, String> {
    budget.tick()?;
    let p = p.peel();
    let t = t.peel();
    if let Some(Hole::Meta(name)) = &p.hole {
        if ![
            "identifier",
            "call",
            "attribute",
            "binary_operator",
            "unary_operator",
            "comparison_operator",
            "string",
            "integer",
            "float",
            "true",
            "false",
            "none",
            "list",
            "tuple",
            "dictionary",
            "subscript",
            "conditional_expression",
        ]
        .contains(&t.kind.as_str())
        {
            return Ok(Vec::new());
        }
        let mut one = Bindings::new();
        one.insert(name.clone(), t.clone());
        return Ok(merge(bindings, &one).into_iter().collect());
    }
    if p.kind != t.kind {
        return Ok(Vec::new());
    }
    if p.kind == "string" {
        return Ok(
            if plain_string(&p.text) == plain_string(&t.text) && plain_string(&p.text).is_some() {
                vec![bindings.clone()]
            } else {
                vec![]
            },
        );
    }
    if p.children.is_empty() {
        return Ok(if p.text == t.text {
            vec![bindings.clone()]
        } else {
            vec![]
        });
    }
    if ["argument_list", "parameters", "block"].contains(&p.kind.as_str()) {
        return Ok(seq(&p.named(), &t.named(), 0, 0, bindings, budget)?
            .into_iter()
            .filter(|(end, _)| *end == t.named().len())
            .map(|(_, b)| b)
            .collect());
    }
    if p.children.len() != t.children.len() {
        return Ok(Vec::new());
    }
    let mut states = vec![bindings.clone()];
    for (p, t) in p.children.iter().zip(&t.children) {
        let mut next = Vec::new();
        for b in states {
            next.extend(node(p, t, &b, budget)?);
        }
        states = next;
        if states.is_empty() {
            break;
        }
    }
    Ok(states)
}
fn seq(
    p: &[&Syn],
    t: &[&Syn],
    pi: usize,
    ti: usize,
    b: &Bindings,
    budget: &mut Budget,
) -> Result<Vec<(usize, Bindings)>, String> {
    budget.tick()?;
    if pi == p.len() {
        return Ok(vec![(ti, b.clone())]);
    }
    let mut out = Vec::new();
    if p[pi].gap() {
        for end in ti..=t.len() {
            out.extend(seq(p, t, pi + 1, end, b, budget)?);
        }
    } else if ti < t.len() {
        for b in node(p[pi], t[ti], b, budget)? {
            out.extend(seq(p, t, pi + 1, ti + 1, &b, budget)?);
        }
    }
    Ok(out)
}
fn flattened<'a>(scope: &'a Syn, out: &mut Vec<&'a Syn>) {
    for n in scope.named() {
        if n.kind == "block" {
            flattened(n, out);
            continue;
        }
        out.push(n);
        // Enter descendant control blocks, but never cross a function/class boundary.
        if ![
            "function_definition",
            "class_definition",
            "decorated_definition",
        ]
        .contains(&n.kind.as_str())
        {
            for child in &n.children {
                if child.kind == "block" {
                    flattened(child, out);
                } else if matches!(
                    child.kind.as_str(),
                    "else_clause" | "elif_clause" | "except_clause" | "finally_clause"
                ) {
                    for c in &child.children {
                        if c.kind == "block" {
                            flattened(c, out);
                        }
                    }
                }
            }
        }
    }
}
fn find(pattern: &Syn, source: &Syn, budget: &mut Budget) -> Result<Vec<Hit>, String> {
    let roots = pattern.named();
    let mut all = Vec::new();
    source.walk(&mut all);
    let mut out = Vec::new();
    if roots.len() == 1 {
        for target in all.into_iter().filter(|n| n.named) {
            for bindings in node(roots[0], target, &Bindings::new(), budget)? {
                out.push(Hit {
                    span: target.peel().span,
                    bindings,
                });
            }
        }
    } else {
        for scope in all
            .into_iter()
            .filter(|n| matches!(n.kind.as_str(), "block" | "module"))
        {
            let mut statements = Vec::new();
            flattened(scope, &mut statements);
            for start in 0..statements.len() {
                if !scope
                    .named()
                    .iter()
                    .any(|n| n.peel().span == statements[start].peel().span)
                {
                    continue;
                }
                for (end, bindings) in seq(&roots, &statements, 0, start, &Bindings::new(), budget)?
                {
                    if end > start {
                        out.push(Hit {
                            span: Span {
                                start: statements[start].peel().span.start,
                                end: statements[end - 1].peel().span.end,
                            },
                            bindings,
                        });
                    }
                }
            }
        }
    }
    out.sort_by_key(|h| (h.span, signature(&h.bindings)));
    out.dedup_by(|a, b| a.span == b.span && signature(&a.bindings) == signature(&b.bindings));
    Ok(out)
}
fn signature(b: &Bindings) -> Vec<(String, String)> {
    b.iter().map(|(k, v)| (k.clone(), v.key())).collect()
}
pub fn evaluate(f: &Formula, source: &Syn, budget: &mut Budget) -> Result<Vec<Hit>, String> {
    budget.tick()?;
    match f {
        Formula::Pattern(p) | Formula::Inside(p) | Formula::Not(p) => find(p, source, budget),
        Formula::Focus(_) => Err("focus without conjunction".into()),
        Formula::Or(fs) => {
            let mut out = Vec::new();
            for f in fs {
                out.extend(evaluate(f, source, budget)?);
            }
            Ok(out)
        }
        Formula::And(fs) => {
            let mut positives = fs.iter().filter(|f| f.positive());
            let mut out = evaluate(positives.next().ok_or("missing positive")?, source, budget)?;
            for f in positives {
                let other = evaluate(f, source, budget)?;
                let mut joined = Vec::new();
                for a in &out {
                    for b in &other {
                        budget.tick()?;
                        let span = Span {
                            start: a.span.start.max(b.span.start),
                            end: a.span.end.min(b.span.end),
                        };
                        if span.start < span.end
                            && let Some(bindings) = merge(&a.bindings, &b.bindings)
                        {
                            joined.push(Hit { span, bindings });
                        }
                    }
                }
                out = joined;
            }
            for f in fs.iter().filter(|f| matches!(f, Formula::Inside(_))) {
                let contexts = evaluate(f, source, budget)?;
                let mut joined = Vec::new();
                for a in &out {
                    for b in &contexts {
                        budget.tick()?;
                        if b.span.contains(a.span)
                            && let Some(bindings) = merge(&a.bindings, &b.bindings)
                        {
                            joined.push(Hit {
                                span: a.span,
                                bindings,
                            });
                        }
                    }
                }
                out = joined;
            }
            for f in fs.iter().filter(|f| matches!(f, Formula::Not(_))) {
                let negatives = evaluate(f, source, budget)?;
                out.retain(|a| {
                    !negatives
                        .iter()
                        .any(|b| a.span == b.span && merge(&a.bindings, &b.bindings).is_some())
                });
            }
            for f in fs {
                if let Formula::Focus(name) = f {
                    for h in &mut out {
                        h.span = h.bindings.get(name).ok_or("focus binding missing")?.span;
                    }
                }
            }
            Ok(out)
        }
    }
}
