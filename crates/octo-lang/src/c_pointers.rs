//! Which variable a pointer of a C function points to, at each place of its finished control-flow
//! graph.

use crate::c_family::{is_declaration, is_unary, without_casts};
use crate::chain::subtree;
use octo_core::{
    AstNodeId, AstNodeKind, BasicBlock, FunctionCfg, IlInstr, IlInstrKind, IlNodeId, Lval,
    LvalOffset, NormalizedAst, Rval, RvalKind, TempId, VarBase,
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
    /// The assignments `p = &*q` that were lowered as `p = &x`, each with `q` and its `x`.
    pub(crate) addresses: FollowedWrites,
    /// The calls of library functions that change no variable.
    pub(crate) reading_calls: FxHashSet<IlNodeId>,
}

/// Keeps what was in the target of each write whose pointer may point elsewhere.
pub(crate) fn keep_if_uncertain(
    ast: &NormalizedAst,
    cfg: &mut FunctionCfg,
    seen: &Seen,
    next_id: &mut u32,
    next_temp: &mut u32,
) {
    if seen.writes.is_empty() {
        return;
    }
    let mut uncertain = FxHashSet::default();
    let function = Function::new(ast, seen);
    for (block, pointers) in cfg.blocks.iter().zip(function.pointers_at_start(cfg)) {
        let Some(mut pointers) = pointers else {
            continue;
        };
        for instr in &block.instrs {
            let through = seen.writes.get(&instr.id);
            if through.is_some_and(|through| !is_sure(through, &pointers)) {
                uncertain.insert(instr.id);
            }
            function.follow(instr, &mut pointers);
        }
    }
    for block in &mut cfg.blocks {
        keep_old_values(block, &uncertain, next_id, next_temp);
    }
}

/// Lets the target `x` of each write in `uncertain` keep what it held. The write stays `x = v` for
/// as long as its value is used, so that the value is `v`, as is what a rule says of the
/// assignment. After that `x` gets back what it held as well.
fn keep_old_values(
    block: &mut BasicBlock,
    uncertain: &FxHashSet<IlNodeId>,
    next_id: &mut u32,
    next_temp: &mut u32,
) {
    let mut before: FxHashMap<usize, IlInstr> = FxHashMap::default();
    let mut after: FxHashMap<usize, Vec<IlInstr>> = FxHashMap::default();
    for at in 0..block.instrs.len() {
        let instr = &block.instrs[at];
        if !uncertain.contains(&instr.id) {
            continue;
        }
        let (IlInstrKind::Assign { dst, src }, Some(write)) = (&instr.kind, instr.origin_ast)
        else {
            continue;
        };
        let (place, value, origin) = (dst.clone(), src.clone(), instr.origin);
        let reads_value = |instr: &IlInstr| {
            let mut reads = false;
            instr
                .kind
                .for_each_read(&mut |value, _| reads |= value.origin_ast == Some(write));
            reads
        };
        let last = block.instrs.iter().rposition(reads_value);
        let last = last.map_or(at, |last| last.max(at));
        // A write to an element replaces nothing, so `x` keeps what it held, and does not hold
        // `v` alone: `v` goes where the value is read. A call may write to what it gets, but not
        // to `"v"`.
        if place.offsets.contains(&LvalOffset::DynamicIndex) {
            for instr in &mut block.instrs[at + 1..=last] {
                let is_call = matches!(instr.kind, IlInstrKind::Call(_));
                let is_given = !is_call || matches!(value.kind, RvalKind::Literal);
                for_each_value(&mut instr.kind, &mut |read| {
                    if is_given && read.origin_ast == Some(write) {
                        *read = value.clone();
                    }
                });
            }
            continue;
        }
        let old = Lval::temp(TempId(*next_temp), None, origin);
        *next_temp += 1;
        // Until then `x` holds `v` alone, so what reads it by name reads the old value too.
        for instr in &mut block.instrs[at + 1..=last] {
            for_each_value(&mut instr.kind, &mut |value| {
                read_old_as_well(value, write, &place, &old);
            });
        }
        let mut helper = |dst: Lval, src: Rval| {
            *next_id += 1;
            IlInstr {
                id: IlNodeId(*next_id - 1),
                origin_ast: None,
                origin,
                is_statement_step: false,
                is_synthetic: true,
                kind: IlInstrKind::Assign { dst, src },
            }
        };
        let read = |place: &Lval| Rval::new(None, origin, RvalKind::Var(place.clone()));
        before.insert(at, helper(old.clone(), read(&place)));
        let both = RvalKind::Binary(Box::new(read(&old)), Box::new(read(&place)));
        let both = Rval::new(None, origin, both);
        after.entry(last).or_default().push(helper(place, both));
    }
    if before.is_empty() {
        return;
    }
    for (at, instr) in std::mem::take(&mut block.instrs).into_iter().enumerate() {
        block.instrs.extend(before.remove(&at));
        block.instrs.push(instr);
        block.instrs.extend(after.remove(&at).into_iter().flatten());
    }
}

/// Calls `change` with each value that `instr` reads.
fn for_each_value(instr: &mut IlInstrKind, change: &mut impl FnMut(&mut Rval)) {
    match instr {
        IlInstrKind::Assign { src, .. } => change(src),
        IlInstrKind::Call(call) => call.args.iter_mut().for_each(change),
        IlInstrKind::Opaque { inputs, .. } => inputs.iter_mut().for_each(change),
    }
}

/// Makes each read of `place` in `value` read `old` as well, unless it is the value of the
/// assignment `write` itself.
fn read_old_as_well(value: &mut Rval, write: AstNodeId, place: &Lval, old: &Lval) {
    if value.origin_ast == Some(write) {
        return;
    }
    let in_value = |value: &mut Rval| read_old_as_well(value, write, place, old);
    match &mut value.kind {
        // The place, a part of it, or the whole that it is a part of.
        RvalKind::Var(read)
            if read.base == place.base
                && (read.offsets.starts_with(&place.offsets)
                    || place.offsets.starts_with(&read.offsets)) =>
        {
            let was = Rval::new(value.origin_ast, value.origin, RvalKind::Var(old.clone()));
            // The place comes first: that is where a call that gets the value writes to.
            let now = Box::new(value.clone());
            value.kind = RvalKind::Binary(now, Box::new(was));
        }
        RvalKind::Var(_) | RvalKind::Literal => {}
        RvalKind::Unary(inner) => in_value(inner),
        RvalKind::Binary(left, right) => {
            in_value(left);
            in_value(right);
        }
        RvalKind::Container(items) | RvalKind::Format(items) | RvalKind::Results(items) => {
            items.iter_mut().for_each(in_value);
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

    /// Whether it is an element of an array, which no write replaces. Being sure of one only
    /// changes what the value of a write is: it reads the element, which has what it had.
    fn is_element(&self) -> bool {
        self.offsets.contains(&LvalOffset::DynamicIndex)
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
    seen: &'a Seen,
    /// The pointers that the writes and addresses go through.
    pointers: FxHashSet<VarBase>,
}

impl<'a> Function<'a> {
    fn new(ast: &'a NormalizedAst, seen: &'a Seen) -> Self {
        let followed = seen.writes.values().chain(seen.addresses.values());
        let pointers = followed.flatten().map(|&(pointer, _)| pointer);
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
            IlInstrKind::Call(_) => {
                return pointers.forget_unseen(self.seen.reading_calls.contains(&instr.id));
            }
            IlInstrKind::Opaque { .. } => return pointers.targets.clear(),
        };
        // `p = p` moves nothing.
        let is_itself = |it: &Lval| it.base == dst.base && it.offsets == dst.offsets;
        let target = pointers.targets.get(&dst.base);
        if matches!(&src.kind, RvalKind::Var(it) if is_itself(it))
            && !target.is_some_and(Target::is_element)
        {
            return;
        }
        // `p = &*q` goes where `q` goes, if that is known.
        let through_q = self.seen.addresses.get(&instr.id);
        let of_q = through_q
            .filter(|through| is_sure(through, pointers))
            .and_then(|through| pointers.targets.get(&through.first()?.0).cloned())
            .filter(|target| !target.is_element());
        let assigned = instr.origin_ast.and_then(|id| ast.child_ids(id).first());
        let is_through_pointer = assigned.is_some_and(|&it| leads_through_pointer(ast, it));
        let through = self.seen.writes.get(&instr.id);
        let may_go_elsewhere =
            is_through_pointer && !through.is_some_and(|through| is_sure(through, pointers));
        pointers.targets.retain(|pointer, target| {
            let is_assigned = *pointer == dst.base && dst.offsets.is_empty();
            !is_assigned && !target.is_moved_with(dst)
        });
        if may_go_elsewhere {
            pointers.forget_unseen(false);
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
    /// What is known where a way with `self` and a way with `other` meet.
    fn meet(&self, other: &Self) -> Self {
        let mut both = self.clone();
        both.targets
            .retain(|pointer, target| other.targets.get(pointer) == Some(target));
        both.exposed.extend(&other.exposed);
        both
    }

    /// Forgets what other code, or a write through a pointer, may move without naming it. A call
    /// that only reads moves nothing.
    fn forget_unseen(&mut self, is_only_read: bool) {
        let is_open =
            |var: &VarBase| matches!(var, VarBase::Global(_)) || self.exposed.contains(var);
        self.targets.retain(|pointer, target| {
            if is_only_read && !target.is_element() {
                return true;
            }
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
