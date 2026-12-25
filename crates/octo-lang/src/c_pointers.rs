//! Which variable a pointer of a C function points to, at each place of its finished control-flow
//! graph.

use crate::c_family::{is_unary, joined};
use crate::chain::subtree;
use octo_core::{
    AstNodeId, AstNodeKind, BasicBlockId, FunctionCfg, IlInstr, IlInstrKind, IlNodeId, Lval,
    LvalOffset, NormalizedAst, Rval, RvalKind, VarBase,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet};

/// The writes that were lowered as a write to `x` because of an earlier `p = &x`, each with the
/// pointers that it goes through and the place that each was taken to point to.
pub(crate) type FollowedWrites = FxHashMap<IlNodeId, Vec<(VarBase, Lval)>>;

/// Keeps what was in the target of each of `writes` whose pointer may point elsewhere.
pub(crate) fn keep_if_uncertain(
    ast: &NormalizedAst,
    cfg: &mut FunctionCfg,
    writes: &FollowedWrites,
) {
    if writes.is_empty() {
        return;
    }
    let mut uncertain = FxHashSet::default();
    let at_start = Pointers::at_start(ast, cfg);
    for (block, pointers) in cfg.blocks.iter().zip(at_start) {
        let Some(mut pointers) = pointers else {
            continue;
        };
        for instr in &block.instrs {
            let mut through = writes.get(&instr.id).into_iter().flatten();
            if !through.all(|pair| pointers.is_known(pair)) {
                uncertain.insert(instr.id);
            }
            pointers.follow(ast, instr);
        }
    }
    for instr in cfg.blocks.iter_mut().flat_map(|block| &mut block.instrs) {
        if uncertain.contains(&instr.id)
            && let (IlInstrKind::Assign { dst, src }, Some(id)) =
                (&mut instr.kind, instr.origin_ast)
        {
            *src = joined(ast, id, dst, src.clone());
        }
    }
}

/// The place that a pointer surely points to.
#[derive(Clone, PartialEq)]
struct Target<'a> {
    base: VarBase,
    offsets: &'a [LvalOffset],
    /// Whether another pointer leads there, as in `&s->f`. It is another place once that moves.
    is_behind_pointer: bool,
}

impl<'a> Target<'a> {
    /// The `x` of the value `&x`.
    fn of(ast: &NormalizedAst, value: &'a Rval) -> Option<Self> {
        let address = value.origin_ast.filter(|&id| is_unary(ast, id, "&"))?;
        let RvalKind::Unary(inner) = &value.kind else {
            return None;
        };
        let RvalKind::Var(place) = &inner.kind else {
            return None;
        };
        let is_step = |id: AstNodeId| match ast.node(id).kind {
            AstNodeKind::Attribute => ast.op_text(id).trim() == "->",
            AstNodeKind::Subscript => true,
            _ => is_unary(ast, id, "*"),
        };
        Some(Self {
            base: place.base,
            offsets: &place.offsets,
            is_behind_pointer: subtree(ast, address).into_iter().any(is_step),
        })
    }

    /// Whether an assignment to `place` moves a pointer that leads here.
    fn is_moved_with(&self, place: &Lval) -> bool {
        self.is_behind_pointer
            && self.base == place.base
            && self.offsets.len() > place.offsets.len()
            && self.offsets.starts_with(&place.offsets)
    }
}

/// What holds at a place in the function.
#[derive(Clone, Default, PartialEq)]
struct Pointers<'a> {
    targets: BTreeMap<VarBase, Target<'a>>,
    /// The variables whose address was taken on some way to here.
    exposed: BTreeSet<VarBase>,
}

impl<'a> Pointers<'a> {
    /// What holds where each block starts. `None` for a block that is never reached.
    fn at_start(ast: &NormalizedAst, cfg: &'a FunctionCfg) -> Vec<Option<Self>> {
        let mut next: FxHashMap<BasicBlockId, Vec<BasicBlockId>> = FxHashMap::default();
        for &(from, to, _) in &cfg.edges {
            next.entry(from).or_default().push(to);
        }
        let mut at_start = vec![None; cfg.blocks.len()];
        at_start[cfg.entry.0 as usize] = Some(Self::default());
        let mut waiting = vec![cfg.entry];
        while let Some(bb) = waiting.pop() {
            let Some(mut pointers) = at_start[bb.0 as usize].clone() else {
                continue;
            };
            for instr in &cfg.block(bb).instrs {
                pointers.follow(ast, instr);
            }
            for &to in next.get(&bb).into_iter().flatten() {
                let joined = match &at_start[to.0 as usize] {
                    Some(others) => pointers.clone().joined(others),
                    None => pointers.clone(),
                };
                if at_start[to.0 as usize].as_ref() != Some(&joined) {
                    at_start[to.0 as usize] = Some(joined);
                    waiting.push(to);
                }
            }
        }
        at_start
    }

    /// What holds where a way with `self` and a way with `other` meet.
    fn joined(mut self, other: &Self) -> Self {
        self.targets
            .retain(|pointer, target| other.targets.get(pointer) == Some(target));
        self.exposed.extend(&other.exposed);
        self
    }

    /// Whether `pointer` surely points to `place`.
    fn is_known(&self, (pointer, place): &(VarBase, Lval)) -> bool {
        let target = self.targets.get(pointer);
        target.is_some_and(|it| it.base == place.base && it.offsets == place.offsets)
    }

    fn follow(&mut self, ast: &NormalizedAst, instr: &'a IlInstr) {
        instr.kind.for_each_read(&mut |value, place| {
            let parent = value.origin_ast.and_then(|id| ast.node(id).parent);
            if place.offsets.is_empty() && parent.is_some_and(|parent| is_unary(ast, parent, "&")) {
                self.exposed.insert(place.base);
            }
        });
        let (dst, src) = match &instr.kind {
            IlInstrKind::Assign { dst, src } => (dst, src),
            IlInstrKind::Call(_) => return self.forget_unseen(),
            IlInstrKind::Opaque { .. } => return self.targets.clear(),
        };
        self.targets.retain(|pointer, target| {
            let is_assigned = *pointer == dst.base && dst.offsets.is_empty();
            !is_assigned && !target.is_moved_with(dst)
        });
        let assigned = instr.origin_ast.and_then(|id| ast.child_ids(id).first());
        if !dst.offsets.is_empty() || assigned.is_some_and(|&it| is_unary(ast, it, "*")) {
            self.forget_unseen();
        } else if let Some(target) = Target::of(ast, src) {
            self.targets.insert(dst.base, target);
        }
    }

    /// Forgets what other code, or a write through a pointer, may move without naming it.
    fn forget_unseen(&mut self) {
        let is_open =
            |var: &VarBase| matches!(var, VarBase::Global(_)) || self.exposed.contains(var);
        self.targets.retain(|pointer, target| {
            let may_lead_elsewhere =
                target.is_behind_pointer && (target.offsets.len() > 1 || is_open(&target.base));
            !is_open(pointer) && !may_lead_elsewhere
        });
    }
}
