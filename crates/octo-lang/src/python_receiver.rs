//! Receiver types declared by Python annotations.

use crate::python_cfg::{is_annotation, surely_imported};
use octo_core::{AstNodeId, AstNodeKind, FileSymbols, FunctionCfg, NormalizedAst};
use rustc_hash::FxHashMap;

/// The imported type of each annotated target in this callable, keyed by the declaration.
pub(crate) fn declarations(
    ast: &NormalizedAst,
    cfg: &FunctionCfg,
    symbols: &FileSymbols,
) -> FxHashMap<AstNodeId, String> {
    let mut declared = FxHashMap::default();
    let Some(root) = cfg.origin_ast else {
        return declared;
    };
    // `x: T` has no instruction. Attach the type to the first assignment that gives x a value.
    let mut unassigned = FxHashMap::default();
    let mut pending: Vec<_> = ast.child_ids(root).iter().rev().copied().collect();
    while let Some(id) = pending.pop() {
        let children = ast.child_ids(id);
        let kind = ast.node(id).kind;
        if matches!(
            kind,
            AstNodeKind::FunctionDef | AstNodeKind::ClassDef | AstNodeKind::Lambda
        ) {
            continue;
        }
        pending.extend(children.iter().rev().copied());
        if !matches!(kind, AstNodeKind::Parameter | AstNodeKind::Assign) {
            continue;
        }
        let &[target, second, ..] = children else {
            continue;
        };
        let symbol = symbols.symbol_for_node(target);
        let previous = symbol.and_then(|sym| unassigned.remove(&sym));
        let name = if is_annotation(ast, second) {
            let &[ty] = ast.child_ids(second) else {
                continue;
            };
            surely_imported(ast, ty)
        } else {
            previous
        };
        let Some(name) = name else {
            continue;
        };
        if kind == AstNodeKind::Assign && children.len() == 2 && is_annotation(ast, second) {
            if let Some(sym) = symbol {
                unassigned.insert(sym, name);
            }
        } else {
            declared.insert(target, name);
        }
    }
    declared
}
