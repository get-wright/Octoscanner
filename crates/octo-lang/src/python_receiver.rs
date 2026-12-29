//! Receiver types declared by Python annotations and the names which may share fields.

use crate::python_cfg::{is_annotation, is_unpacked, surely_imported};
use octo_core::{AstNodeId, AstNodeKind, FileSymbols, FunctionCfg, NormalizedAst, VarBase};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Default)]
pub(crate) struct Hints {
    pub parameters: FxHashMap<VarBase, String>,
    pub annotated: FxHashMap<AstNodeId, String>,
    /// A bare annotation has no instruction. It applies to the first initialization on each path.
    pub bare: FxHashMap<VarBase, (u32, String)>,
    /// Lowering copies the whole right side into each target for taint. Only a matching
    /// element can tell us the target's type, never the iterable's own type.
    pub unpacked: FxHashMap<AstNodeId, Option<String>>,
    pub shared: FxHashSet<VarBase>,
}

pub(crate) fn declarations(ast: &NormalizedAst, cfg: &FunctionCfg, symbols: &FileSymbols) -> Hints {
    let mut hints = Hints::default();
    let Some(root) = cfg.origin_ast else {
        return hints;
    };
    let base = |id| {
        let sym = symbols.symbol_for_node(id)?;
        Some(if symbols.symbol(sym).is_global {
            VarBase::Global(sym)
        } else {
            VarBase::Local(sym)
        })
    };
    let mut pending = ast.child_ids(root).to_vec();
    while let Some(id) = pending.pop() {
        let children = ast.child_ids(id);
        let kind = ast.node(id).kind;
        if matches!(
            kind,
            AstNodeKind::FunctionDef | AstNodeKind::ClassDef | AstNodeKind::Lambda
        ) {
            continue;
        }
        pending.extend_from_slice(children);
        if !matches!(kind, AstNodeKind::Parameter | AstNodeKind::Assign) {
            continue;
        }
        let &[target, second, ..] = children else {
            continue;
        };
        if kind == AstNodeKind::Assign {
            let rhs = *children.last().unwrap();
            if is_unpacked(ast, target) {
                record_elements(ast, target, Some(rhs), &mut hints);
                continue;
            }
            if let (Some(dst), Some(src)) = (base(target), base(rhs)) {
                hints.shared.extend([dst, src]);
            }
        }
        if is_annotation(ast, second)
            && let &[ty] = ast.child_ids(second)
            && let Some(name) = surely_imported(ast, ty)
        {
            match (kind, children.len(), base(target)) {
                (AstNodeKind::Parameter, _, Some(var)) => {
                    hints.parameters.insert(var, name);
                }
                (AstNodeKind::Assign, 2, Some(var)) => {
                    hints.bare.insert(var, (ast.node(target).span.start, name));
                }
                _ => {
                    hints.annotated.insert(target, name);
                }
            }
        }
    }
    hints
}

fn record_elements(
    ast: &NormalizedAst,
    target: AstNodeId,
    value: Option<AstNodeId>,
    hints: &mut Hints,
) {
    if is_unpacked(ast, target) {
        let targets = ast.child_ids(target);
        let elements = value
            .filter(|&v| is_unpacked(ast, v))
            .map(|v| ast.child_ids(v))
            .filter(|items| items.len() == targets.len());
        for (index, &part) in targets.iter().enumerate() {
            record_elements(ast, part, elements.map(|items| items[index]), hints);
        }
    } else {
        let constructor = value
            .filter(|&id| ast.node(id).kind == AstNodeKind::Call)
            .and_then(|id| surely_imported(ast, *ast.child_ids(id).first()?));
        hints.unpacked.insert(target, constructor);
    }
}
