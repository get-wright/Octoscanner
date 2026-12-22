//! Recursive field- and container-level taint shapes and shortest-trace tracking.

use octo_core::{ByteSpan, LvalOffset, TraceStepKind};
use rustc_hash::FxHashMap;
use std::collections::BTreeSet;

/// Canonical taint source origin inside a file.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct TaintOrigin {
    pub span: ByteSpan,
}

impl TaintOrigin {
    pub const fn new(span: ByteSpan) -> Self {
        Self { span }
    }
}

/// Compact trace entry stored inside a taint set before materializing into report structs.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct TraceStepEntry {
    pub kind: TraceStepKind,
    pub span: ByteSpan,
    pub message: String,
}

/// Map from active taint origins to their shortest recorded propagation trace.
///
/// Equality and fixpoint convergence inspect ONLY the origin key set, ignoring growing
/// trace explanations so cyclic CFGs always converge cleanly.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TaintSet {
    pub origins: FxHashMap<TaintOrigin, Vec<TraceStepEntry>>,
}

impl TaintSet {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.origins.is_empty()
    }

    pub fn single(origin: TaintOrigin, step: TraceStepEntry) -> Self {
        let mut origins = FxHashMap::default();
        origins.insert(origin, vec![step]);
        Self { origins }
    }

    /// Unions `other` into `self`.
    ///
    /// Returns `true` strictly when at least one new [`TaintOrigin`] key was added
    /// (keeps the shorter trace when an origin is already present).
    pub fn union_from(&mut self, other: &TaintSet) -> bool {
        let mut new_origin = false;
        for (&origin, steps) in &other.origins {
            match self.origins.get_mut(&origin) {
                None => {
                    self.origins.insert(origin, steps.clone());
                    new_origin = true;
                }
                Some(existing) => {
                    if steps.len() < existing.len()
                        || (steps.len() == existing.len() && steps < existing)
                    {
                        *existing = steps.clone();
                    }
                }
            }
        }
        new_origin
    }

    /// Appends a propagation step to every active origin unless already the last step or at `max_hops`.
    pub fn with_step(&self, step: TraceStepEntry, max_hops: usize) -> Self {
        if self.is_empty() {
            return Self::empty();
        }
        let mut origins =
            FxHashMap::with_capacity_and_hasher(self.origins.len(), Default::default());
        for (&origin, steps) in &self.origins {
            let mut next = steps.clone();
            let duplicate_last = next
                .last()
                .is_some_and(|s| s.kind == step.kind && s.span == step.span);
            if !duplicate_last && next.len() + 1 < max_hops {
                next.push(step.clone());
            }
            origins.insert(origin, next);
        }
        Self { origins }
    }
}

/// Recursive field- and container-level taint shape (zero whole-env mutation contamination).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum TaintShape {
    #[default]
    Bot,
    Obj {
        own: TaintSet,
        fields: FxHashMap<String, TaintShape>,
        dynamic_index: Option<Box<TaintShape>>,
        clean_fields: BTreeSet<String>,
    },
}

impl TaintShape {
    pub fn bot() -> Self {
        Self::Bot
    }

    pub fn from_set(set: TaintSet) -> Self {
        if set.is_empty() {
            Self::Bot
        } else {
            Self::Obj {
                own: set,
                fields: FxHashMap::default(),
                dynamic_index: None,
                clean_fields: BTreeSet::new(),
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        match self {
            Self::Bot => true,
            Self::Obj {
                own,
                fields,
                dynamic_index,
                ..
            } => {
                own.is_empty()
                    && fields.values().all(Self::is_empty)
                    && dynamic_index.as_deref().is_none_or(Self::is_empty)
            }
        }
    }

    /// Flattens all taint origins reachable inside this shape (e.g., passing a whole container to a sink).
    pub fn flatten_all(&self) -> TaintSet {
        let mut out = TaintSet::empty();
        self.collect_all(&mut out);
        out
    }

    fn collect_all(&self, out: &mut TaintSet) {
        if let Self::Obj {
            own,
            fields,
            dynamic_index,
            ..
        } = self
        {
            out.union_from(own);
            for f in fields.values() {
                f.collect_all(out);
            }
            if let Some(dyn_idx) = dynamic_index {
                dyn_idx.collect_all(out);
            }
        }
    }

    /// Reads a sub-shape at `offsets` preserving distinct child fields on copies (`y = x`).
    pub fn read_shape(&self, offsets: &[LvalOffset], max_depth: usize) -> Self {
        match (self, offsets.split_first()) {
            (Self::Bot, _) => Self::Bot,
            (_, None) => self.clone(),
            (
                Self::Obj {
                    own,
                    fields,
                    dynamic_index,
                    clean_fields,
                },
                Some((head, tail)),
            ) => match head {
                LvalOffset::Field(name) => {
                    if let Some(fshape) = fields.get(name) {
                        fshape.read_shape(tail, max_depth)
                    } else if clean_fields.contains(name) {
                        Self::Bot
                    } else {
                        Self::from_set(own.clone())
                    }
                }
                LvalOffset::DynamicIndex => match dynamic_index {
                    Some(dyn_shape) => {
                        let mut s = dyn_shape.read_shape(tail, max_depth);
                        if !own.is_empty() {
                            s.join(&Self::from_set(own.clone()), max_depth);
                        }
                        s
                    }
                    None => Self::from_set(own.clone()),
                },
            },
        }
    }

    /// Writes `val` at `offsets` (strong replacement for bare vars/fields; weak join for dynamic index).
    pub fn write(&mut self, offsets: &[LvalOffset], val: Self, max_depth: usize) {
        let Some((head, tail)) = offsets.split_first() else {
            // Strong reassignment kill!
            *self = val;
            return;
        };

        if max_depth == 0 {
            let flat = val.flatten_all();
            if !flat.is_empty()
                && let Self::Obj { own, .. } = self.ensure_obj()
            {
                own.union_from(&flat);
            }
            return;
        }

        let Self::Obj {
            fields,
            dynamic_index,
            clean_fields,
            ..
        } = self.ensure_obj()
        else {
            unreachable!()
        };

        match head {
            LvalOffset::Field(name) => {
                if tail.is_empty() && val.is_empty() {
                    fields.remove(name);
                    clean_fields.insert(name.clone());
                } else {
                    clean_fields.remove(name);
                    let entry = fields.entry(name.clone()).or_insert_with(Self::bot);
                    entry.write(tail, val, max_depth - 1);
                }
            }
            LvalOffset::DynamicIndex => {
                // Weak container-level update: does not clear existing elements or touch other locals.
                let slot = dynamic_index.get_or_insert_with(|| Box::new(Self::bot()));
                if tail.is_empty() {
                    slot.join(&val, max_depth - 1);
                } else {
                    let mut nested = Self::bot();
                    nested.write(tail, val, max_depth - 1);
                    slot.join(&nested, max_depth - 1);
                }
            }
        }
    }

    /// Marks this container's elements tainted (e.g., `lst.append(src)`).
    pub fn taint_container(&mut self, val: &TaintSet, max_depth: usize) {
        if val.is_empty() {
            return;
        }
        let Self::Obj { dynamic_index, .. } = self.ensure_obj() else {
            unreachable!()
        };
        let slot = dynamic_index.get_or_insert_with(|| Box::new(Self::bot()));
        slot.join(&Self::from_set(val.clone()), max_depth.saturating_sub(1));
    }

    /// Attaches a propagation step to every active taint origin inside this shape.
    pub fn with_step(&self, step: &TraceStepEntry, max_hops: usize) -> Self {
        match self {
            Self::Bot => Self::Bot,
            Self::Obj {
                own,
                fields,
                dynamic_index,
                clean_fields,
            } => Self::Obj {
                own: own.with_step(step.clone(), max_hops),
                fields: fields
                    .iter()
                    .map(|(k, v)| (k.clone(), v.with_step(step, max_hops)))
                    .collect(),
                dynamic_index: dynamic_index
                    .as_deref()
                    .map(|d| Box::new(d.with_step(step, max_hops))),
                clean_fields: clean_fields.clone(),
            },
        }
    }

    /// Joins `other` into `self` (bounded by `max_depth`).
    ///
    /// Returns `true` strictly when at least one new taint origin was added anywhere in the shape.
    pub fn join(&mut self, other: &Self, max_depth: usize) -> bool {
        if matches!(other, Self::Bot) {
            return false;
        }
        if max_depth == 0 {
            let flat = other.flatten_all();
            if flat.is_empty() {
                return false;
            }
            let Self::Obj { own, .. } = self.ensure_obj() else {
                unreachable!()
            };
            return own.union_from(&flat);
        }

        let Self::Obj {
            own: o_own,
            fields: o_fields,
            dynamic_index: o_dyn,
            clean_fields: o_clean,
        } = other
        else {
            return false;
        };

        if matches!(self, Self::Bot) {
            let mut next = other.clone();
            next.prune_empty();
            if matches!(next, Self::Bot) {
                return false;
            }
            *self = next;
            return true;
        }

        let Self::Obj {
            own,
            fields,
            dynamic_index,
            clean_fields,
        } = self
        else {
            unreachable!()
        };

        let mut changed = own.union_from(o_own);
        // A field is definitely clean only when clean on all joined paths.
        let before_clean = clean_fields.len();
        clean_fields.retain(|k| o_clean.contains(k) && !o_fields.contains_key(k));
        if clean_fields.len() != before_clean {
            changed = true;
        }

        for (k, v) in o_fields {
            if !v.is_empty() && clean_fields.remove(k) {
                changed = true;
            }
            let entry = fields.entry(k.clone()).or_insert_with(Self::bot);
            changed |= entry.join(v, max_depth - 1);
        }

        if let Some(od) = o_dyn {
            let slot = dynamic_index.get_or_insert_with(|| Box::new(Self::bot()));
            changed |= slot.join(od, max_depth - 1);
        }

        changed
    }

    fn ensure_obj(&mut self) -> &mut Self {
        if matches!(self, Self::Bot) {
            *self = Self::Obj {
                own: TaintSet::empty(),
                fields: FxHashMap::default(),
                dynamic_index: None,
                clean_fields: BTreeSet::new(),
            };
        }
        self
    }

    fn prune_empty(&mut self) {
        if self.is_empty() {
            *self = Self::Bot;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_reports_changed_when_clean_field_is_removed_with_same_own_origin() {
        let origin = TaintOrigin::new(ByteSpan::new(0, 3));
        let own = TaintSet::single(
            origin,
            TraceStepEntry {
                kind: TraceStepKind::Source,
                span: ByteSpan::new(0, 3),
                message: "src".to_string(),
            },
        );

        let mut dst = TaintShape::Obj {
            own: own.clone(),
            fields: FxHashMap::default(),
            dynamic_index: None,
            clean_fields: BTreeSet::from(["safe".to_string()]),
        };
        let src = TaintShape::Obj {
            own,
            fields: FxHashMap::default(),
            dynamic_index: None,
            clean_fields: BTreeSet::new(),
        };

        assert!(
            dst.join(&src, 8),
            "un-cleaning `safe` must report changed=true even when `own` origins are identical"
        );
        let TaintShape::Obj { clean_fields, .. } = &dst else {
            panic!("expected Obj");
        };
        assert!(!clean_fields.contains("safe"));
        // Joining again is now a fixed point.
        assert!(!dst.join(&src, 8));
    }
}
