//! One-shot `bind_taint_specs` mapping matcher `RawSpecMatch`es onto `FunctionCfg` `IlNodeId`s.
//!
//! Enforces ADR 0001 exactness semantics by construction using `AstNodeId` correspondence
//! plus largest-contained-non-synthetic-`IlNodeId` selection when `exact == true`.

use octo_core::{
    AstNodeId, ByteSpan, FunctionCfg, IlNodeId, RawSpecMatch, RuleId, TaintClauseKind,
};
use std::collections::{BTreeMap, BTreeSet};

/// Bound sink requirement attached to one [`IlNodeId`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct BoundSink {
    pub rule_id: RuleId,
    pub focus_node: Option<AstNodeId>,
    pub focus_span: Option<ByteSpan>,
    pub report_span: ByteSpan,
    pub exact: bool,
}

/// Bound source attached to one [`IlNodeId`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct BoundSource {
    pub rule_id: RuleId,
    pub span: ByteSpan,
    pub exact: bool,
}

/// Result of binding all `RawSpecMatch`es for one `(FunctionCfg, RuleId)`.
#[derive(Clone, Debug, Default)]
pub struct BoundTaintSpecs {
    pub sources: BTreeMap<IlNodeId, Vec<BoundSource>>,
    pub sanitizers: BTreeSet<IlNodeId>,
    /// Instructions strictly inside a `nonexact` (`exact: false`) sanitizer span.
    pub nonexact_sanitized_instrs: BTreeSet<IlNodeId>,
    pub sinks: BTreeMap<IlNodeId, Vec<BoundSink>>,
    /// Source spans with `exact: false` so contained subexpression `Rval`s receive taint.
    pub nonexact_source_spans: Vec<ByteSpan>,
    /// Sanitizer spans with `exact: false` so contained subexpression `Rval`s are sanitized.
    pub nonexact_sanitizer_spans: Vec<ByteSpan>,
}

impl BoundTaintSpecs {
    /// Checks if `span` lies strictly within any `nonexact` source span and returns that origin span.
    pub fn enclosing_nonexact_source(&self, span: ByteSpan) -> Option<ByteSpan> {
        self.nonexact_source_spans
            .iter()
            .copied()
            .find(|&s| span_contains(s, span))
    }

    /// Checks if `span` lies strictly within any `nonexact` sanitizer span.
    pub fn is_in_nonexact_sanitizer(&self, span: ByteSpan) -> bool {
        self.nonexact_sanitizer_spans
            .iter()
            .any(|&s| span_contains(s, span))
    }
}

struct InstrSite {
    id: IlNodeId,
    origin_ast: Option<AstNodeId>,
    span: ByteSpan,
}

#[inline]
fn span_contains(outer: ByteSpan, inner: ByteSpan) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

/// Binds `RawSpecMatch`es for `rule_id` onto `cfg`'s non-synthetic `IlNodeId`s.
pub fn bind_taint_specs(
    cfg: &FunctionCfg,
    specs: &[RawSpecMatch],
    rule_id: RuleId,
) -> BoundTaintSpecs {
    let mut bound = BoundTaintSpecs::default();
    let cfg_span = cfg.origin.range;

    let mut sites: Vec<InstrSite> = Vec::new();
    for bb in &cfg.blocks {
        for instr in &bb.instrs {
            if !instr.is_synthetic {
                sites.push(InstrSite {
                    id: instr.id,
                    origin_ast: instr.origin_ast,
                    span: instr.origin.range,
                });
            }
        }
    }

    for spec in specs {
        if spec.rule_id != rule_id {
            continue;
        }
        // Skip specs outside this callable's span (e.g., other functions).
        if !span_contains(cfg_span, spec.match_span) {
            continue;
        }

        match spec.role {
            TaintClauseKind::Source => {
                let target_ast = spec.focus_node.unwrap_or(spec.ast_node);
                let target_span = spec.focus_span.unwrap_or(spec.match_span);
                if spec.exact {
                    if let Some(il_id) = select_exact_instr(&sites, target_ast, target_span) {
                        bound.sources.entry(il_id).or_default().push(BoundSource {
                            rule_id,
                            span: target_span,
                            exact: true,
                        });
                    }
                } else {
                    bound.nonexact_source_spans.push(target_span);
                    for site in &sites {
                        if span_contains(target_span, site.span) {
                            bound.sources.entry(site.id).or_default().push(BoundSource {
                                rule_id,
                                span: target_span,
                                exact: false,
                            });
                        }
                    }
                }
            }
            TaintClauseKind::Sanitizer => {
                let target_ast = spec.focus_node.unwrap_or(spec.ast_node);
                let target_span = spec.focus_span.unwrap_or(spec.match_span);
                if spec.exact {
                    if let Some(il_id) = select_exact_instr(&sites, target_ast, target_span) {
                        bound.sanitizers.insert(il_id);
                    }
                } else {
                    bound.nonexact_sanitizer_spans.push(target_span);
                    for site in &sites {
                        if span_contains(target_span, site.span) {
                            bound.sanitizers.insert(site.id);
                            bound.nonexact_sanitized_instrs.insert(site.id);
                        }
                    }
                }
            }
            TaintClauseKind::Sink => {
                let entry = BoundSink {
                    rule_id,
                    focus_node: spec.focus_node,
                    focus_span: spec.focus_span,
                    report_span: spec.report_span,
                    exact: spec.exact,
                };
                if spec.exact {
                    if let Some(il_id) = select_exact_instr(&sites, spec.ast_node, spec.match_span)
                    {
                        bound.sinks.entry(il_id).or_default().push(entry);
                    }
                } else {
                    for site in &sites {
                        if span_contains(spec.match_span, site.span) {
                            bound.sinks.entry(site.id).or_default().push(entry);
                        }
                    }
                }
            }
        }
    }

    bound
}

/// Selects the matching non-synthetic instruction for an `exact: true` spec:
/// 1. Prefer exact `AstNodeId` correspondence (`origin_ast == Some(target_ast)`).
/// 2. Fall back to the largest non-synthetic `IlNodeId` strictly contained in `target_span`
///    (generalizing OpenGrep's `Best_matches`, eliminating float-overlap heuristics).
fn select_exact_instr(
    sites: &[InstrSite],
    target_ast: AstNodeId,
    target_span: ByteSpan,
) -> Option<IlNodeId> {
    if let Some(site) = sites.iter().find(|s| s.origin_ast == Some(target_ast)) {
        return Some(site.id);
    }
    sites
        .iter()
        .filter(|s| span_contains(target_span, s.span))
        .max_by_key(|s| (s.span.len(), s.id.0))
        .map(|s| s.id)
}
