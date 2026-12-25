//! Which variable a pointer of a C function points to, at each place of its finished control-flow
//! graph.

use crate::c_family::{is_declaration, is_unary, joined, without_casts};
use crate::chain::subtree;
use octo_core::{
    AstNodeId, AstNodeKind, FunctionCfg, IlInstr, IlInstrKind, IlNodeId, Lval, LvalOffset,
    NormalizedAst, Rval, RvalKind, VarBase,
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
    let function = Function::new(ast, writes);
    for (block, pointers) in cfg.blocks.iter().zip(function.pointers_at_start(cfg)) {
        let Some(mut pointers) = pointers else {
            continue;
        };
        for instr in &block.instrs {
            if writes.contains_key(&instr.id) && !function.is_sure(instr, &pointers) {
                uncertain.insert(instr.id);
            }
            function.follow(instr, &mut pointers);
        }
    }
    for block in &mut cfg.blocks {
        let mut assigned: FxHashMap<AstNodeId, Rval> = FxHashMap::default();
        for instr in &mut block.instrs {
            let (values, is_call) = match &mut instr.kind {
                IlInstrKind::Assign { src, .. } => (std::slice::from_mut(src), false),
                IlInstrKind::Call(call) => (&mut call.args[..], true),
                IlInstrKind::Opaque { inputs, .. } => (&mut inputs[..], false),
            };
            for value in values {
                // The value of `*p = v` is `v`. A call may write to what it gets, but not to `"v"`.
                if let Some(new) = value.origin_ast.and_then(|id| assigned.get(&id))
                    && (!is_call || matches!(new.kind, RvalKind::Literal))
                {
                    *value = new.clone();
                }
            }
            if uncertain.contains(&instr.id)
                && let (IlInstrKind::Assign { dst, src }, Some(id)) =
                    (&mut instr.kind, instr.origin_ast)
            {
                assigned.insert(id, src.clone());
                *src = joined(ast, id, dst, src.clone());
            }
        }
    }
}

/// The place that a pointer surely points to.
#[derive(Clone, PartialEq)]
struct Target<'a> {
    base: VarBase,
    offsets: &'a [LvalOffset],
    /// How many of the `offsets` the last pointer on the way there has: 1 for `&s->f->g`, where
    /// that is `s->f`. It is another place once that moves.
    behind: Option<usize>,
}

impl<'a> Target<'a> {
    /// The `x` of the value `&x`. Not known for `&*p`, which goes to where `p` may point.
    fn of(ast: &NormalizedAst, value: &'a Rval) -> Option<Self> {
        let address = value.origin_ast.filter(|&id| is_unary(ast, id, "&"))?;
        let RvalKind::Unary(inner) = &value.kind else {
            return None;
        };
        let RvalKind::Var(place) = &inner.kind else {
            return None;
        };
        let has_deref = |id| is_unary(ast, id, "*");
        if subtree(ast, address).into_iter().any(has_deref) {
            return None;
        }
        let first = |&id: &AstNodeId| Some(without_casts(ast, *ast.child_ids(id).first()?));
        let steps = std::iter::successors(first(&address), first);
        let mut steps = steps.zip((0..place.offsets.len()).rev());
        Some(Self {
            base: place.base,
            offsets: &place.offsets,
            behind: steps.find_map(|(id, left)| is_pointer_step(ast, id).then_some(left)),
        })
    }

    /// Whether an assignment to `place` moves a pointer that leads here.
    fn is_moved_with(&self, place: &Lval) -> bool {
        self.behind.is_some_and(|len| len >= place.offsets.len())
            && self.base == place.base
            && self.offsets.starts_with(&place.offsets)
    }
}

/// Whether the place that `id` names is found by following a pointer.
fn leads_through_pointer(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let mut steps = subtree(ast, id).into_iter();
    steps.any(|id| is_pointer_step(ast, id))
}

fn is_pointer_step(ast: &NormalizedAst, id: AstNodeId) -> bool {
    match ast.node(id).kind {
        AstNodeKind::Attribute => ast.op_text(id).trim() == "->",
        AstNodeKind::Subscript => true,
        _ => is_unary(ast, id, "*"),
    }
}

/// What is known at a place in the function.
#[derive(Clone, Default, PartialEq)]
struct Pointers<'a> {
    targets: BTreeMap<VarBase, Target<'a>>,
    /// The variables that other code may have the address of.
    exposed: BTreeSet<VarBase>,
}

struct Function<'a> {
    ast: &'a NormalizedAst,
    writes: &'a FollowedWrites,
    /// The pointers that `writes` go through.
    pointers: FxHashSet<VarBase>,
}

impl<'a> Function<'a> {
    fn new(ast: &'a NormalizedAst, writes: &'a FollowedWrites) -> Self {
        let pointers = writes.values().flatten().map(|&(pointer, _)| pointer);
        Self {
            ast,
            writes,
            pointers: pointers.collect(),
        }
    }

    /// What is known where each block starts. `None` for a block that is never reached.
    fn pointers_at_start<'c>(&self, cfg: &'c FunctionCfg) -> Vec<Option<Pointers<'c>>> {
        let mut next = vec![Vec::new(); cfg.blocks.len()];
        for &(from, to, _) in &cfg.edges {
            next[from.0 as usize].push(to.0 as usize);
        }
        let order = in_order(&next, cfg.entry.0 as usize);
        let mut at_start = vec![None; cfg.blocks.len()];
        at_start[cfg.entry.0 as usize] = Some(Pointers::default());
        let mut is_changing = true;
        while is_changing {
            is_changing = false;
            for &block in &order {
                let Some(mut pointers) = at_start[block].clone() else {
                    continue;
                };
                for instr in &cfg.blocks[block].instrs {
                    self.follow(instr, &mut pointers);
                }
                for &to in &next[block] {
                    let met = match &at_start[to] {
                        Some(others) => pointers.meet(others),
                        None => pointers.clone(),
                    };
                    if at_start[to].as_ref() != Some(&met) {
                        at_start[to] = Some(met);
                        is_changing = true;
                    }
                }
            }
        }
        at_start
    }

    /// Whether each pointer that the write `instr` goes through surely points to where it was taken to.
    fn is_sure(&self, instr: &IlInstr, pointers: &Pointers) -> bool {
        let through = self.writes.get(&instr.id);
        through.is_some_and(|through| {
            through.iter().all(|(pointer, place)| {
                let target = pointers.targets.get(pointer);
                target.is_some_and(|it| it.base == place.base && it.offsets == place.offsets)
            })
        })
    }

    fn follow<'c>(&self, instr: &'c IlInstr, pointers: &mut Pointers<'c>) {
        let ast = self.ast;
        instr.kind.for_each_read(&mut |value, place| {
            let parent = value.origin_ast.and_then(|id| ast.node(id).parent);
            if place.offsets.is_empty() && parent.is_some_and(|parent| is_unary(ast, parent, "&")) {
                pointers.exposed.insert(place.base);
            }
        });
        let (dst, src) = match &instr.kind {
            IlInstrKind::Assign { dst, src } => (dst, src),
            IlInstrKind::Call(_) => return pointers.forget_unseen(),
            IlInstrKind::Opaque { .. } => return pointers.targets.clear(),
        };
        let assigned = instr.origin_ast.and_then(|id| ast.child_ids(id).first());
        let is_through_pointer = assigned.is_some_and(|&it| leads_through_pointer(ast, it));
        let may_go_elsewhere = is_through_pointer && !self.is_sure(instr, pointers);
        pointers.targets.retain(|pointer, target| {
            let is_assigned = *pointer == dst.base && dst.offsets.is_empty();
            !is_assigned && !target.is_moved_with(dst)
        });
        if may_go_elsewhere {
            pointers.forget_unseen();
        } else if instr.origin_ast.is_some_and(|id| is_static(ast, id)) {
            // It has this value only in the first call.
            pointers.exposed.insert(dst.base);
        } else if dst.offsets.is_empty()
            && self.pointers.contains(&dst.base)
            && let Some(target) = Target::of(ast, src)
        {
            pointers.targets.insert(dst.base, target);
        }
    }
}

/// Whether `id` gives a `static` variable its first value.
fn is_static(ast: &NormalizedAst, id: AstNodeId) -> bool {
    let declaration = ast.node(id).parent.filter(|&it| is_declaration(ast, it));
    let mut words = declaration.into_iter().flat_map(|it| ast.child_ids(it));
    words.any(|&word| ast.node_text(word) == "static")
}

impl Pointers<'_> {
    /// What is known where a way with `self` and a way with `other` meet.
    fn meet(&self, other: &Self) -> Self {
        let mut both = self.clone();
        both.targets
            .retain(|pointer, target| other.targets.get(pointer) == Some(target));
        both.exposed.extend(&other.exposed);
        both
    }

    /// Forgets what other code, or a write through a pointer, may move without naming it.
    fn forget_unseen(&mut self) {
        let is_open =
            |var: &VarBase| matches!(var, VarBase::Global(_)) || self.exposed.contains(var);
        self.targets.retain(|pointer, target| {
            let behind = target.behind;
            let may_lead_elsewhere = behind.is_some_and(|len| len > 0 || is_open(&target.base));
            !is_open(pointer) && !may_lead_elsewhere
        });
    }
}

/// The blocks that can be reached from `entry`, each before those that follow it, apart from the way
/// back in a loop. `next` has the blocks after each one.
fn in_order(next: &[Vec<usize>], entry: usize) -> Vec<usize> {
    let mut order = Vec::new();
    let mut is_seen = vec![false; next.len()];
    is_seen[entry] = true;
    let mut open = vec![(entry, 0)];
    while let Some((block, number)) = open.last_mut() {
        if let Some(&to) = next[*block].get(*number) {
            *number += 1;
            if !std::mem::replace(&mut is_seen[to], true) {
                open.push((to, 0));
            }
        } else {
            order.push(*block);
            open.pop();
        }
    }
    order.reverse();
    order
}
