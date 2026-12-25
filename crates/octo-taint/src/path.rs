//! Field paths relative to a parameter, and how the ones that walk a cycle are summarized.
//!
//! A path is a list of [`LvalOffset`] steps. [`LvalOffset::Repeat`] stands for one or more of its
//! steps, so `n.next.next...cmd` is `[Repeat(next), cmd]` and stays distinct from `n.name`.

use octo_core::{LvalOffset, is_result_number};
use std::collections::BTreeMap;

/// Final step of a path that overflowed: everything reachable below the preceding offsets.
/// No supported language allows this as a field name.
const ANY_DEPTH_FIELD: &str = "*";

pub(crate) fn any_depth() -> LvalOffset {
    LvalOffset::Field(ANY_DEPTH_FIELD.to_string())
}

pub(crate) fn is_any_depth(off: &LvalOffset) -> bool {
    matches!(off, LvalOffset::Field(name) if name == ANY_DEPTH_FIELD)
}

/// The step from a function to what calling it returns. No supported language allows this as a
/// field name either.
pub(crate) const RESULT_FIELD: &str = "()";

pub(crate) fn result() -> LvalOffset {
    LvalOffset::Field(RESULT_FIELD.to_string())
}

/// As [`RESULT_FIELD`], for a part of a composite value that has a function somewhere: the part may
/// be the function. A call of the part believes it, but nothing else does.
pub(crate) const MAYBE_RESULT_FIELD: &str = "()?";

pub(crate) fn is_result(field: &str) -> bool {
    field == RESULT_FIELD || field == MAYBE_RESULT_FIELD
}

/// Whether the part `field` has what the whole gives it, whatever is written to it: what a function
/// returns, and one of several results.
pub(crate) fn is_beside_whole(field: &str) -> bool {
    is_result(field) || is_result_number(field)
}

pub(crate) fn has_repeat(path: &[LvalOffset]) -> bool {
    path.iter().any(|o| matches!(o, LvalOffset::Repeat(_)))
}

/// The steps `off` may take.
fn atoms(off: &LvalOffset) -> &[LvalOffset] {
    match off {
        LvalOffset::Repeat(set) => set,
        _ => std::slice::from_ref(off),
    }
}

fn within(off: &LvalOffset, set: &[LvalOffset]) -> bool {
    atoms(off).iter().all(|a| set.contains(a))
}

fn repeat_of<'a>(steps: impl IntoIterator<Item = &'a LvalOffset>) -> LvalOffset {
    let mut set: Vec<LvalOffset> = steps.into_iter().flat_map(atoms).cloned().collect();
    set.sort_unstable();
    set.dedup();
    LvalOffset::Repeat(set.into_boxed_slice())
}

/// Appends one step, merging it with a repeated part it is already covered by.
pub(crate) fn push_step(path: &mut Vec<LvalOffset>, off: &LvalOffset) {
    if path.last().is_some_and(is_any_depth) {
        return;
    }
    match off {
        LvalOffset::Repeat(set) => {
            while path.last().is_some_and(|last| within(last, set)) {
                path.pop();
            }
        }
        _ => {
            if matches!(path.last(), Some(LvalOffset::Repeat(set)) if set.contains(off)) {
                return;
            }
        }
    }
    path.push(off.clone());
}

/// Whether `longer` is `path` with `step` appended by [`push_step`].
pub(crate) fn is_step_further(
    path: &[LvalOffset],
    step: &LvalOffset,
    longer: &[LvalOffset],
) -> bool {
    match path.last() {
        Some(last) if is_any_depth(last) => path == longer,
        Some(LvalOffset::Repeat(set)) if set.contains(step) => path == longer,
        _ => longer.split_last() == Some((step, path)),
    }
}

/// Whether every access `specific` describes is also described by `general`.
pub(crate) fn covers(general: &[LvalOffset], specific: &[LvalOffset]) -> bool {
    let Some((head, rest)) = general.split_first() else {
        return specific.is_empty();
    };
    if is_any_depth(head) {
        return true;
    }
    let Some((first, tail)) = specific.split_first() else {
        return false;
    };
    match head {
        LvalOffset::Repeat(set) => {
            within(first, set) && (covers(rest, tail) || covers(general, tail))
        }
        _ => head == first && covers(rest, tail),
    }
}

/// Whether some step of `path` is taken more than once, or the path is already summarized.
pub(crate) fn walks_cycle(path: &[LvalOffset]) -> bool {
    path.iter().enumerate().any(|(i, off)| {
        is_any_depth(off) || matches!(off, LvalOffset::Repeat(_)) || path[i + 1..].contains(off)
    })
}

/// Shortens `path` by turning the part that takes steps over again into one repeated step,
/// keeping what comes before and after it. `None` when no step occurs twice.
pub(crate) fn fold_repeats(path: &[LvalOffset]) -> Option<Vec<LvalOffset>> {
    let repeated: Vec<bool> = path
        .iter()
        .enumerate()
        .map(|(i, off)| {
            atoms(off).iter().any(|a| {
                path.iter()
                    .enumerate()
                    .any(|(j, other)| i != j && atoms(other).contains(a))
            })
        })
        .collect();
    let first = repeated.iter().position(|&r| r)?;
    // The longest unbroken run of them, else everything from the first to the last.
    let mut run = (first, repeated.iter().rposition(|&r| r)? + 1);
    let mut best = 1;
    let mut start = 0;
    for (i, &r) in repeated.iter().chain([&false]).enumerate() {
        if !r {
            if i - start > best {
                best = i - start;
                run = (start, i);
            }
            start = i + 1;
        }
    }
    let mut out = path[..run.0].to_vec();
    push_step(&mut out, &repeat_of(&path[run.0..run.1]));
    for off in &path[run.1..] {
        push_step(&mut out, off);
    }
    Some(out)
}

/// The path to record instead of `new`, found by a loop or recursion that had already recorded
/// `seen`: where `new` is one of those with steps inserted, the inserted steps repeat.
/// `None` when `new` extends none of them.
pub(crate) fn widen<'a>(
    new: &[LvalOffset],
    seen: impl Iterator<Item = &'a [LvalOffset]> + Clone,
    max_depth: usize,
) -> Option<Vec<LvalOffset>> {
    let is_open = |path: &[LvalOffset]| path.last().is_some_and(is_any_depth);
    // The longest recorded path gives the smallest repeated part; its value breaks ties.
    let (old, prefix) = seen
        .clone()
        .filter(|old| old.len() < new.len() && is_open(old) == is_open(new))
        .filter_map(|old| {
            let common = old.iter().zip(new).take_while(|(a, b)| a == b).count();
            let prefix = (0..=common).rev().find(|&u| new.ends_with(&old[u..]))?;
            Some((old, prefix))
        })
        .max_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| b.0.cmp(a.0)))?;
    let suffix = &old[prefix..];
    let mut out = new[..prefix].to_vec();
    // A repeated part right before the inserted steps is part of the same walk (`n.a` or `n.b`).
    let mut start = out.len();
    while start > 0 && matches!(out[start - 1], LvalOffset::Repeat(_)) {
        start -= 1;
    }
    let step = repeat_of(
        out[start..]
            .iter()
            .chain(&new[prefix..new.len() - suffix.len()]),
    );
    out.truncate(start);
    push_step(&mut out, &step);
    let at = out.len() - 1;
    for off in suffix {
        push_step(&mut out, off);
    }

    // Walks that differ only in which steps repeat join into one.
    let mut set: Vec<LvalOffset> = atoms(&out[at]).to_vec();
    for other in seen {
        if other.len() == out.len()
            && matches!(other[at], LvalOffset::Repeat(_))
            && other[..at] == out[..at]
            && other[at + 1..] == out[at + 1..]
        {
            set.extend_from_slice(atoms(&other[at]));
        }
    }
    set.sort_unstable();
    set.dedup();
    out[at] = LvalOffset::Repeat(set.into_boxed_slice());

    if out.len() > max_depth {
        return fold_repeats(&out);
    }
    Some(out)
}

/// Joins walks that differ only in what one part repeats: `n.a+.x` and `n.b+.x` become one walk
/// over `a` and `b`. [`widen`] does this against the paths recorded earlier; a loop or recursion
/// over many fields also finds many walks at the same time, and each would step to every field
/// again in the next round. Only walks with equal keys are joined.
///
/// The result describes everything its parts do, and does not depend on the order of `walks`.
pub(crate) fn join_walks<K: Ord>(walks: &mut [(K, &mut Vec<LvalOffset>)]) {
    let longest = walks.iter().map(|(_, path)| path.len()).max().unwrap_or(0);
    for at in 0..longest {
        let mut alike: BTreeMap<_, Vec<usize>> = BTreeMap::new();
        for (i, (key, path)) in walks.iter().enumerate() {
            if matches!(path.get(at), Some(LvalOffset::Repeat(_))) {
                let around = (key, &path[..at], &path[at + 1..]);
                alike.entry(around).or_default().push(i);
            }
        }
        let alike: Vec<Vec<usize>> = alike.into_values().filter(|g| g.len() > 1).collect();
        for group in alike {
            let joined = repeat_of(group.iter().map(|&i| &walks[i].1[at]));
            for i in group {
                walks[i].1[at] = joined.clone();
            }
        }
    }
}
