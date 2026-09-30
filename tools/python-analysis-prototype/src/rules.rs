//! THROWAWAY strict profile compilation. No source files are read until it succeeds.
use crate::syntax::{self, Hole, Span, Syn};
use serde::Serialize;
use serde_yaml::Value;
use std::collections::BTreeSet;

#[derive(Clone, Debug, Serialize)]
pub struct Diagnostic {
    pub code: String,
    pub file: String,
    pub rule: Option<String>,
    pub message: String,
    pub line: usize,
    pub column: usize,
    pub span: Option<Span>,
    pub location_accuracy: String,
}
pub type Result<T> = std::result::Result<T, Box<Diagnostic>>;
pub struct Context<'a> {
    pub raw: &'a str,
    pub file: &'a str,
    pub rule: Option<String>,
    pub start_line: usize,
}
impl Context<'_> {
    pub fn error(&self, code: &str, key: &str, message: impl Into<String>) -> Box<Diagnostic> {
        let (line, column) = self
            .raw
            .lines()
            .enumerate()
            .skip(self.start_line.saturating_sub(1))
            .find_map(|(i, s)| s.find(&format!("{key}:")).map(|c| (i + 1, c + 1)))
            .unwrap_or((self.start_line.max(1), 1));
        Box::new(Diagnostic {
            code: code.into(),
            file: self.file.into(),
            rule: self.rule.clone(),
            message: message.into(),
            line,
            column,
            span: None,
            location_accuracy: "best-effort YAML key search (prototype)".into(),
        })
    }
}
#[derive(Clone, Debug)]
pub enum Formula {
    Pattern(Syn),
    And(Vec<Formula>),
    Or(Vec<Formula>),
    Inside(Syn),
    Not(Syn),
    Focus(String),
}
impl Formula {
    pub fn positive(&self) -> bool {
        matches!(self, Self::Pattern(_) | Self::And(_) | Self::Or(_))
    }
    pub fn bindings(&self) -> BTreeSet<String> {
        match self {
            Self::Pattern(n) | Self::Inside(n) => {
                let mut nodes = Vec::new();
                n.walk(&mut nodes);
                nodes
                    .iter()
                    .filter_map(|n| {
                        if let Some(Hole::Meta(s)) = &n.hole {
                            Some(s.clone())
                        } else {
                            None
                        }
                    })
                    .collect()
            }
            Self::And(fs) => fs
                .iter()
                .filter(|f| !matches!(f, Self::Not(_) | Self::Focus(_)))
                .flat_map(|f| f.bindings())
                .collect(),
            Self::Or(fs) => fs
                .iter()
                .map(|f| f.bindings())
                .reduce(|a, b| a.intersection(&b).cloned().collect())
                .unwrap_or_default(),
            _ => BTreeSet::new(),
        }
    }
}
#[derive(Clone)]
pub struct Entry {
    pub formula: Formula,
    pub exact: bool,
}
#[derive(Clone)]
pub struct Rule {
    pub id: String,
    pub message: String,
    pub severity: String,
    pub search: Option<Formula>,
    pub sources: Vec<Entry>,
    pub sinks: Vec<Entry>,
    pub sanitizers: Vec<Entry>,
    pub metadata: serde_json::Value,
}
fn string<'a>(v: &'a Value, ctx: &Context<'_>, key: &str) -> Result<&'a str> {
    v.as_str()
        .ok_or_else(|| ctx.error("E_RULE_SHAPE", key, "expected a string"))
}
fn sequence<'a>(v: &'a Value, ctx: &Context<'_>, key: &str) -> Result<&'a Vec<Value>> {
    let s = v
        .as_sequence()
        .ok_or_else(|| ctx.error("E_RULE_SHAPE", key, "expected a nonempty sequence"))?;
    if s.is_empty() {
        return Err(ctx.error("E_RULE_SHAPE", key, "sequence cannot be empty"));
    }
    Ok(s)
}
fn parse_pattern(v: &Value, ctx: &Context<'_>, key: &str) -> Result<Syn> {
    let input = string(v, ctx, key)?;
    let n = syntax::pattern(input).map_err(|e| {
        ctx.error(
            if e.starts_with("unsupported") || e.contains("unsupported") {
                "E_UNSUPPORTED_OPERATOR"
            } else {
                "E_PATTERN_PARSE"
            },
            key,
            e,
        )
    })?;
    if n.named().is_empty() || n.named().iter().all(|n| n.gap()) {
        return Err(ctx.error(
            "E_RULE_SHAPE",
            key,
            "pattern must constrain source code, not only an ellipsis",
        ));
    }
    Ok(n)
}
fn formula(v: &Value, ctx: &Context<'_>) -> Result<Formula> {
    let m = v
        .as_mapping()
        .ok_or_else(|| ctx.error("E_RULE_SHAPE", "patterns", "formula must be a mapping"))?;
    if m.len() != 1 {
        return Err(ctx.error(
            "E_RULE_SHAPE",
            "patterns",
            "formula must have exactly one operator",
        ));
    }
    let (key, value) = m.iter().next().unwrap();
    let key = string(key, ctx, "patterns")?;
    Ok(match key {
        "pattern" => Formula::Pattern(parse_pattern(value, ctx, key)?),
        "pattern-inside" => Formula::Inside(parse_pattern(value, ctx, key)?),
        "pattern-not" => Formula::Not(parse_pattern(value, ctx, key)?),
        "focus-metavariable" => {
            let s = string(value, ctx, key)?;
            let name = s.strip_prefix('$').ok_or_else(|| {
                ctx.error(
                    "E_FOCUS_UNBOUND",
                    key,
                    "focus must name a bound metavariable",
                )
            })?;
            Formula::Focus(name.into())
        }
        "patterns" | "pattern-either" => {
            let fs = sequence(value, ctx, key)?
                .iter()
                .map(|v| formula(v, ctx))
                .collect::<Result<Vec<_>>>()?;
            if key == "pattern-either" {
                if fs.iter().any(|f| !f.positive()) {
                    return Err(ctx.error(
                        "E_RULE_SHAPE",
                        key,
                        "alternatives must be positive formulas",
                    ));
                }
                Formula::Or(fs)
            } else {
                if !fs.iter().any(Formula::positive) {
                    return Err(ctx.error(
                        "E_RULE_SHAPE",
                        key,
                        "conjunction requires a positive term",
                    ));
                }
                let out = Formula::And(fs);
                if let Formula::And(fs) = &out {
                    let focuses = fs
                        .iter()
                        .filter_map(|f| {
                            if let Formula::Focus(s) = f {
                                Some(s)
                            } else {
                                None
                            }
                        })
                        .collect::<Vec<_>>();
                    if focuses.len() > 1 {
                        return Err(ctx.error(
                            "E_UNSUPPORTED_OPERATOR",
                            "focus-metavariable",
                            "multiple focus declarations are outside the prototype profile",
                        ));
                    }
                    for s in focuses {
                        if !out.bindings().contains(s) {
                            return Err(ctx.error(
                                "E_FOCUS_UNBOUND",
                                "focus-metavariable",
                                format!("${s} must be bound on every positive alternative"),
                            ));
                        }
                    }
                }
                out
            }
        }
        _ => {
            return Err(ctx.error(
                "E_UNSUPPORTED_OPERATOR",
                key,
                format!("unsupported operator {key}; use the documented prototype profile"),
            ));
        }
    })
}
fn value_formula(f: &Formula) -> bool {
    match f {
        Formula::Pattern(root) => {
            root.named().len() == 1
                && !matches!(
                    root.named()[0].peel().kind.as_str(),
                    "assignment" | "function_definition" | "block"
                )
        }
        Formula::Or(fs) => fs.iter().all(value_formula),
        Formula::And(fs) => fs.iter().filter(|f| f.positive()).all(value_formula),
        _ => true,
    }
}
fn entries(
    v: Option<&Value>,
    ctx: &Context<'_>,
    key: &str,
    default: bool,
    optional: bool,
) -> Result<Vec<Entry>> {
    let Some(v) = v else {
        return if optional {
            Ok(Vec::new())
        } else {
            Err(ctx.error("E_RULE_SHAPE", key, "taint rules require sources and sinks"))
        };
    };
    sequence(v,ctx,key)?.iter().map(|v| {
        let mut m=v.as_mapping().cloned().ok_or_else(|| ctx.error("E_RULE_SHAPE",key,"taint entry must be a mapping"))?;
        let exact=match m.remove(Value::String("exact".into())) { Some(v) => v.as_bool().ok_or_else(|| ctx.error("E_RULE_SHAPE","exact","exact must be boolean"))?,None=>default };
        if key=="pattern-sinks" && !exact { return Err(ctx.error("E_UNSUPPORTED_OPTION","exact","nonexact sinks need a separate experiment; use exact: true")); }
        let f=formula(&Value::Mapping(m),ctx)?;
        if !f.positive() { return Err(ctx.error("E_RULE_SHAPE",key,"taint roles require a positive formula")); }
        if !value_formula(&f) { return Err(ctx.error("E_UNSUPPORTED_OPERATOR",key,"prototype taint roles require expression-shaped positives; statement/function sources need a separate model")); }
        Ok(Entry { formula:f, exact })
    }).collect()
}
fn json_compatible(v: &Value) -> bool {
    match v {
        Value::Null | Value::Bool(_) | Value::String(_) => true,
        Value::Number(n) => n.as_f64().is_some_and(f64::is_finite),
        Value::Sequence(s) => s.iter().all(json_compatible),
        Value::Mapping(m) => m
            .iter()
            .all(|(k, v)| k.as_str().is_some() && json_compatible(v)),
        Value::Tagged(_) => false,
    }
}
pub fn compile(raw: &str, file: &str) -> Result<Vec<Rule>> {
    let base = Context {
        raw,
        file,
        rule: None,
        start_line: 1,
    };
    if raw.len() > 131_072 {
        return Err(base.error(
            "E_RULE_SHAPE",
            "rules",
            "prototype configuration limit is 128 KiB",
        ));
    }
    let document: Value = serde_yaml::from_str(raw).map_err(|e| {
        let mut d = base.error("E_YAML_PARSE", "rules", e.to_string());
        if let Some(l) = e.location() {
            d.line = l.line();
            d.column = l.column();
            d.location_accuracy = "parser location".into();
        }
        d
    })?;
    let m = document
        .as_mapping()
        .ok_or_else(|| base.error("E_RULE_SHAPE", "rules", "document must be a mapping"))?;
    if m.len() != 1 || !m.contains_key("rules") {
        return Err(base.error(
            "E_UNSUPPORTED_OPTION",
            "rules",
            "document must contain only rules",
        ));
    }
    let mut ids = BTreeSet::new();
    let mut rules = Vec::new();
    for (index, v) in sequence(&document["rules"], &base, "rules")?
        .iter()
        .enumerate()
    {
        let mut ctx = Context {
            raw,
            file,
            rule: v.get("id").and_then(Value::as_str).map(str::to_owned),
            start_line: raw
                .lines()
                .enumerate()
                .filter(|(_, s)| s.trim_start().starts_with("- id:"))
                .nth(index)
                .map(|(i, _)| i + 1)
                .unwrap_or(1),
        };
        let m = v
            .as_mapping()
            .ok_or_else(|| ctx.error("E_RULE_SHAPE", "rules", "rule must be a mapping"))?;
        for k in m.keys() {
            let k = string(k, &ctx, "rules")?;
            if ![
                "id",
                "languages",
                "message",
                "severity",
                "mode",
                "metadata",
                "pattern",
                "patterns",
                "pattern-either",
                "pattern-sources",
                "pattern-sinks",
                "pattern-sanitizers",
            ]
            .contains(&k)
            {
                return Err(ctx.error(
                    if k.starts_with("pattern-") || k.starts_with("metavariable-") {
                        "E_UNSUPPORTED_OPERATOR"
                    } else {
                        "E_UNSUPPORTED_OPTION"
                    },
                    k,
                    format!("unsupported field {k}; configuration was not partially accepted"),
                ));
            }
        }
        let id = string(&v["id"], &ctx, "id")?.to_string();
        ctx.rule = Some(id.clone());
        if id.is_empty() || !ids.insert(id.clone()) {
            return Err(ctx.error(
                "E_DUPLICATE_RULE_ID",
                "id",
                "rule IDs must be nonempty and unique",
            ));
        }
        let languages = sequence(&v["languages"], &ctx, "languages")?;
        if languages.len() != 1 || languages[0].as_str() != Some("python") {
            return Err(ctx.error(
                "E_UNSUPPORTED_LANGUAGE",
                "languages",
                "this throwaway experiment only analyzes Python",
            ));
        }
        let message = string(&v["message"], &ctx, "message")?.to_string();
        let severity = string(&v["severity"], &ctx, "severity")?.to_string();
        if ![
            "INFO", "WARNING", "ERROR", "LOW", "MEDIUM", "HIGH", "CRITICAL",
        ]
        .contains(&severity.as_str())
        {
            return Err(ctx.error("E_RULE_SHAPE", "severity", "unknown severity"));
        }
        let mut root = serde_yaml::Mapping::new();
        for key in ["pattern", "patterns", "pattern-either"] {
            if let Some(value) = v.get(key) {
                root.insert(Value::String(key.into()), value.clone());
            }
        }
        let mode = v
            .get("mode")
            .map(|v| string(v, &ctx, "mode"))
            .transpose()?
            .unwrap_or("search");
        let (search, sources, sinks, sanitizers) = match mode {
            "search" => {
                if ["pattern-sources", "pattern-sinks", "pattern-sanitizers"]
                    .iter()
                    .any(|k| v.get(*k).is_some())
                {
                    return Err(ctx.error(
                        "E_RULE_SHAPE",
                        "mode",
                        "search and taint fields cannot be mixed",
                    ));
                }
                let f = formula(&Value::Mapping(root), &ctx)?;
                if !f.positive() {
                    return Err(ctx.error(
                        "E_RULE_SHAPE",
                        "pattern",
                        "search requires a positive root",
                    ));
                }
                (Some(f), Vec::new(), Vec::new(), Vec::new())
            }
            "taint" => {
                if !root.is_empty() {
                    return Err(ctx.error(
                        "E_RULE_SHAPE",
                        "mode",
                        "taint and search formulas cannot be mixed",
                    ));
                }
                (
                    None,
                    entries(
                        v.get("pattern-sources"),
                        &ctx,
                        "pattern-sources",
                        false,
                        false,
                    )?,
                    entries(v.get("pattern-sinks"), &ctx, "pattern-sinks", true, false)?,
                    entries(
                        v.get("pattern-sanitizers"),
                        &ctx,
                        "pattern-sanitizers",
                        false,
                        true,
                    )?,
                )
            }
            _ => {
                return Err(ctx.error(
                    "E_UNSUPPORTED_OPTION",
                    "mode",
                    "only search and taint modes are supported",
                ));
            }
        };
        let metadata = if let Some(v) = v.get("metadata") {
            if !json_compatible(v) {
                return Err(ctx.error(
                    "E_RULE_SHAPE",
                    "metadata",
                    "metadata must be JSON-compatible and inert",
                ));
            }
            serde_json::to_value(v)
                .map_err(|e| ctx.error("E_RULE_SHAPE", "metadata", e.to_string()))?
        } else {
            serde_json::Value::Null
        };
        rules.push(Rule {
            id,
            message,
            severity,
            search,
            sources,
            sinks,
            sanitizers,
            metadata,
        });
    }
    Ok(rules)
}
