//! Which variable a pointer of a C function points to, at each place of its finished control-flow
//! graph.

use crate::c_family::{is_declaration, is_unary, without_casts};
use crate::chain::subtree;
use octo_core::{
    AstNodeId, AstNodeKind, BasicBlock, FunctionCfg, IlInstr, IlInstrKind, IlNodeId, Lval,
    LvalOffset, NormalizedAst, OriginSpan, Rval, RvalKind, SymbolId, Terminator, VarBase,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet};

/// The writes that were lowered as a write to `x` because of an earlier `p = &x`, each with the
/// pointers that it goes through and the place that each was taken to point to.
pub(crate) type FollowedWrites = FxHashMap<IlNodeId, Vec<(VarBase, Lval)>>;

/// What the lowering of a function saw that its finished graph does not show.
#[derive(Default)]
pub(crate) struct Seen {
    pub(crate) writes: FollowedWrites,
    /// The assignments `p = q` and `p = &*q`, each with its `q`.
    pub(crate) copies: FxHashMap<IlNodeId, VarBase>,
    /// The calls of library functions that change no variable.
    pub(crate) reading_calls: FxHashSet<IlNodeId>,
}

/// Keeps what was in the target of each write whose pointer may point elsewhere.
pub(crate) fn keep_if_uncertain(
    ast: &NormalizedAst,
    cfg: &mut FunctionCfg,
    seen: &Seen,
    next_id: &mut u32,
    new_variable: &mut impl FnMut() -> SymbolId,
) {
    if seen.writes.is_empty() {
        return;
    }
    // The writes whose value is to be held by a variable of its own, each with the places that are
    // to keep what they held as well.
    let mut kept: FxHashMap<IlNodeId, Vec<Lval>> = FxHashMap::default();
    // How many places besides their own the writes may still reach.
    let mut further = MOST_FURTHER;
    let function = Function::new(ast, seen);
    for (block, pointers) in cfg.blocks.iter().zip(function.pointers_at_start(cfg)) {
        let Some(mut pointers) = pointers else {
            continue;
        };
        for instr in &block.instrs {
            // No write replaces an element of an array, so one there is never sure.
            let is_element =
                |(_, place): &(_, Lval)| place.offsets.contains(&LvalOffset::DynamicIndex);
            let through = seen.writes.get(&instr.id);
            if let (Some(through), IlInstrKind::Assign { dst, .. }) = (through, &instr.kind)
                && (!is_sure(through, &pointers) || through.iter().any(is_element))
            {
                let mut places = pointers.other_places(through, dst);
                places.truncate(further);
                further -= places.len();
                places.push(dst.clone());
                kept.insert(instr.id, places);
            }
            function.follow(instr, &mut pointers);
        }
    }
    // The `new` that each block leaves for its terminator, by that block.
    let mut left = FxHashMap::default();
    for block in &mut cfg.blocks {
        let values = keep_old_values(block, &kept, &seen.writes, next_id, new_variable);
        if !values.is_empty() {
            left.insert(block.id, values);
        }
    }
    // Nothing reads them after that, so the blocks that come next start by clearing them.
    let mut cleared: FxHashMap<_, Vec<_>> = FxHashMap::default();
    for (from, to, _) in &cfg.edges {
        if let Some(values) = left.get(from) {
            cleared.entry(*to).or_default().extend(values);
        }
    }
    for block in &mut cfg.blocks {
        if let Some(values) = cleared.remove(&block.id) {
            let clear = |new: &Lval| assign(new.clone(), RvalKind::Literal, new.origin, next_id);
            block.instrs.splice(0..0, values.into_iter().map(clear));
        }
    }
}

/// Turns each write `x = v` in `kept` into `new = v`, followed by `x = x|new` for each of its places.
/// A sure one of `writes` whose value is read stays, followed by `new = x`: something else may be
/// written to `x` before that. So the value of each of these assignments is `new`. Returns each
/// `new` that the terminator reads.
fn keep_old_values(
    block: &mut BasicBlock,
    kept: &FxHashMap<IlNodeId, Vec<Lval>>,
    writes: &FollowedWrites,
    next_id: &mut u32,
    new_variable: &mut impl FnMut() -> SymbolId,
) -> Vec<Lval> {
    // The instruction that reads each value last. The terminator comes after all of them.
    let mut last_read = FxHashMap::default();
    for (at, instr) in block.instrs.iter().enumerate() {
        instr
            .kind
            .for_each_read(&mut |value, _| last_read.extend(value.origin_ast.map(|id| (id, at))));
    }
    let end = block.instrs.len();
    if let Some(value) = terminator_value(&mut block.terminator) {
        value.for_each_var(&mut |value, _| last_read.extend(value.origin_ast.map(|id| (id, end))));
    }
    // The `new` of each write that nothing reads after an instruction, by that instruction.
    let mut done: FxHashMap<usize, Vec<Lval>> = FxHashMap::default();
    // The places and the `new` of each write so far, by its assignment.
    let mut written: FxHashMap<AstNodeId, (Vec<Lval>, Lval)> = FxHashMap::default();
    for (at, mut instr) in std::mem::take(&mut block.instrs).into_iter().enumerate() {
        let origin = instr.origin;
        let read = |place: &Lval| Rval::new(None, origin, RvalKind::Var(place.clone()));
        let join = |place: &Lval, new: &Lval| {
            let both = RvalKind::Binary(Box::new(read(place)), Box::new(read(new)));
            (place.clone(), both)
        };
        // What is assigned after this instruction.
        let mut after = Vec::new();
        let (values, is_call) = match &mut instr.kind {
            IlInstrKind::Assign { src, .. } => (std::slice::from_mut(src), false),
            IlInstrKind::Call(call) => (&mut call.args[..], true),
            IlInstrKind::Opaque { inputs, .. } => (&mut inputs[..], false),
        };
        let mut read_new = |value: &mut Rval| {
            if let Some((places, new)) = value.origin_ast.and_then(|id| written.get(&id)) {
                value.kind = RvalKind::Var(new.clone());
                // A call may write to what it gets, and each place gets that too.
                if is_call {
                    after.extend(places.iter().map(|place| join(place, new)));
                }
            }
        };
        for value in values {
            for_each_variable(value, &mut read_new);
        }
        // With nothing between it and the terminator, a sure write is still what `x` holds there.
        let is_sure_and_read =
            |id| at + 1 < end && writes.contains_key(&instr.id) && last_read.contains_key(&id);
        if let (IlInstrKind::Assign { dst, .. }, Some(id)) = (&mut instr.kind, instr.origin_ast)
            && (kept.contains_key(&instr.id) || is_sure_and_read(id))
        {
            let new = Lval::local(new_variable(), None, origin);
            let places = if let Some(places) = kept.get(&instr.id) {
                *dst = new.clone();
                after.extend(places.iter().map(|place| join(place, &new)));
                places.clone()
            } else {
                after.push((new.clone(), read(dst).kind));
                vec![dst.clone()]
            };
            let end = last_read.get(&id).map_or(at, |&last| last.max(at));
            done.entry(end).or_default().push(new.clone());
            written.insert(id, (places, new));
        }
        block.instrs.push(instr);
        // A `new` that stayed would be held up to the end of the function.
        let nothing = done.remove(&at).into_iter().flatten();
        after.extend(nothing.map(|new| (new, RvalKind::Literal)));
        for (dst, value) in after {
            block.instrs.push(assign(dst, value, origin, next_id));
        }
    }
    if let Some(value) = terminator_value(&mut block.terminator) {
        for_each_variable(value, &mut |value| {
            if let Some((_, new)) = value.origin_ast.and_then(|id| written.get(&id)) {
                value.kind = RvalKind::Var(new.clone());
            }
        });
    }
    done.remove(&end).unwrap_or_default()
}

/// An assignment that is not in the source.
fn assign(dst: Lval, value: RvalKind, origin: OriginSpan, next_id: &mut u32) -> IlInstr {
    let id = IlNodeId(*next_id);
    *next_id += 1;
    IlInstr {
        id,
        origin_ast: None,
        origin,
        is_statement_step: false,
        is_synthetic: true,
        kind: IlInstrKind::Assign {
            dst,
            src: Rval::new(None, origin, value),
        },
    }
}

/// The value that a block returns, throws or branches on.
fn terminator_value(terminator: &mut Terminator) -> Option<&mut Rval> {
    match terminator {
        Terminator::Branch { cond: value, .. }
        | Terminator::Return(Some(value))
        | Terminator::Throw(Some(value)) => Some(value),
        _ => None,
    }
}

/// Calls `change` with each part of `value` that reads a variable.
fn for_each_variable(value: &mut Rval, change: &mut impl FnMut(&mut Rval)) {
    match &mut value.kind {
        RvalKind::Var(_) => change(value),
        RvalKind::Literal => {}
        RvalKind::Unary(inner) => for_each_variable(inner, change),
        RvalKind::Binary(left, right) => {
            for_each_variable(left, change);
            for_each_variable(right, change);
        }
        RvalKind::Container(items) | RvalKind::Format(items) | RvalKind::Results(items) => {
            for item in items {
                for_each_variable(item, change);
            }
        }
    }
}

/// How many places a write through a pointer reaches at most. With more, it reaches the one that
/// the lowering took it to, so that many writes through such a pointer do not take time and memory
/// that grow with the square.
const MOST_PLACES: usize = 16;

/// How many further places all the writes of a function reach at most. Each such place collects
/// what every write gives it, which takes time and memory for each place and write.
const MOST_FURTHER: usize = 256;

/// Adds `places` to `known`, which grows no further once it holds more than `MOST_PLACES`.
fn add_places<'a>(known: &mut Vec<Target<'a>>, places: impl IntoIterator<Item = Target<'a>>) {
    for place in places {
        if known.len() <= MOST_PLACES && !known.contains(&place) {
            known.push(place);
        }
    }
}

/// The place that a pointer points to.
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
    /// The places that each pointer may point to on some way, up to one more than `MOST_PLACES`.
    may: BTreeMap<VarBase, Vec<Target<'a>>>,
    /// The variables that other code may have the address of.
    exposed: BTreeSet<VarBase>,
}

struct Function<'a> {
    ast: &'a NormalizedAst,
    seen: &'a Seen,
    /// The pointers that the writes go through, and those that others are copied from.
    pointers: FxHashSet<VarBase>,
}

impl<'a> Function<'a> {
    fn new(ast: &'a NormalizedAst, seen: &'a Seen) -> Self {
        let written = seen.writes.values().flatten().map(|(pointer, _)| pointer);
        let pointers = written.chain(seen.copies.values()).copied();
        Self {
            ast,
            seen,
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
            IlInstrKind::Call(_) if self.seen.reading_calls.contains(&instr.id) => return,
            IlInstrKind::Call(_) => return pointers.forget_unseen(),
            IlInstrKind::Opaque { .. } => return pointers.targets.clear(),
        };
        // `p = q` and `p = &*q` go where `q` goes, if that is known.
        let copied = self.seen.copies.get(&instr.id);
        let of_q = copied.and_then(|q| pointers.targets.get(q).cloned());
        let may_of_src: Vec<_> = match copied {
            Some(q) => pointers.may.get(q).cloned().unwrap_or_default(),
            None => Target::of(ast, src).into_iter().collect(),
        };
        let assigned = instr.origin_ast.and_then(|id| ast.child_ids(id).first());
        let is_through_pointer = assigned.is_some_and(|&it| leads_through_pointer(ast, it));
        let through = self.seen.writes.get(&instr.id);
        let may_go_elsewhere =
            is_through_pointer && !through.is_some_and(|through| is_sure(through, pointers));
        pointers.targets.retain(|pointer, target| {
            let is_assigned = *pointer == dst.base && dst.offsets.is_empty();
            !is_assigned && !target.is_moved_with(dst)
        });
        // An unsure write may also move each other pointer that it may reach.
        if may_go_elsewhere && let Some(through) = through {
            for other in pointers.other_places(through, dst) {
                if other.offsets.is_empty() && self.pointers.contains(&other.base) {
                    let places = pointers.may.entry(other.base).or_default();
                    add_places(places, may_of_src.iter().cloned());
                }
            }
        }
        if dst.offsets.is_empty() && self.pointers.contains(&dst.base) {
            let places = pointers.may.entry(dst.base).or_default();
            // A write that may miss the pointer leaves it where it may have pointed.
            if !may_go_elsewhere {
                places.clear();
            }
            add_places(places, may_of_src);
        }
        if may_go_elsewhere {
            pointers.forget_unseen();
        } else if instr.origin_ast.is_some_and(|id| is_static(ast, id)) {
            // It has this value only in the first call.
            pointers.exposed.insert(dst.base);
        } else if dst.offsets.is_empty()
            && self.pointers.contains(&dst.base)
            && let Some(target) = of_q.or_else(|| Target::of(ast, src))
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
    /// The places besides `dst` that a write to it through the pointer of `through` may reach.
    fn other_places(&self, through: &[(VarBase, Lval)], dst: &Lval) -> Vec<Lval> {
        let [(pointer, place)] = through else {
            return Vec::new();
        };
        let places = self.may.get(pointer).map_or(&[][..], Vec::as_slice);
        // Not for a field of what the pointer points to, nor if not every place is known.
        let is_place = (dst.base, &dst.offsets) == (place.base, &place.offsets);
        if !is_place || places.len() > MOST_PLACES {
            return Vec::new();
        }
        let is_dst = |it: &&Target| (it.base, it.offsets) == (dst.base, &dst.offsets[..]);
        let others = places.iter().filter(|it| !is_dst(it));
        let other = |it: &Target| Lval {
            base: it.base,
            offsets: it.offsets.to_vec(),
            ..dst.clone()
        };
        others.map(other).collect()
    }

    /// What is known where a way with `self` and a way with `other` meet.
    fn meet(&self, other: &Self) -> Self {
        let mut both = self.clone();
        // In the order of `other`, so that nothing new leaves what is known there as it was.
        both.may.clone_from(&other.may);
        for (&pointer, places) in &self.may {
            add_places(both.may.entry(pointer).or_default(), places.iter().cloned());
        }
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

/// Whether each pointer of `through` surely points to where it was taken to.
fn is_sure(through: &[(VarBase, Lval)], pointers: &Pointers) -> bool {
    through.iter().all(|(pointer, place)| {
        let target = pointers.targets.get(pointer);
        target.is_some_and(|it| it.base == place.base && it.offsets == place.offsets)
    })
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
