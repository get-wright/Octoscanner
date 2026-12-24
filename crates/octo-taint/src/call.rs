//! How a call's arguments bind to what it calls, shared by the solver and the lost-taint pass so
//! that they follow the same values.

use crate::inner::Captures;
use crate::models::{LibraryCallModel, extract_buffer_lval};
use octo_core::{
    CallInstr, CallResolution, CallSiteMeta, FunctionCfg, Lval, Rval, RvalKind, VarBase,
};

/// One value a call passes, by its place in the [`CallInstr`].
#[derive(Copy, Clone, Debug)]
pub(crate) enum Input {
    Receiver,
    Arg(usize),
    Kwarg(usize),
}

impl Input {
    pub(crate) fn rval(self, call: &CallInstr) -> Option<&Rval> {
        match self {
            Self::Receiver => call.receiver.as_ref(),
            Self::Arg(i) => call.args.get(i),
            Self::Kwarg(i) => call.kwargs.get(i).map(|(_, value)| value),
        }
    }
}

/// A call bound to one of its targets.
pub(crate) struct Binding<'a> {
    /// What is passed to each parameter of the target. The `self` of a constructor, and a
    /// parameter the call leaves out, get nothing.
    pub(crate) params: Vec<Vec<Input>>,
    /// The variables of the caller that the target captures.
    pub(crate) captures: Captures<'a>,
    /// The arguments that match no parameter.
    pub(crate) unmatched: Vec<Input>,
    /// Whether the call creates the `self` the target writes to: it is the call's result.
    pub(crate) constructs: bool,
    /// Whether the call's result is what the target returns (not for `go f(x)`).
    pub(crate) returns: bool,
}

impl<'a> Binding<'a> {
    pub(crate) fn new(
        call: &CallInstr,
        site: &CallSiteMeta,
        param_names: &[String],
        captures: Captures<'a>,
    ) -> Self {
        let mut params = Vec::with_capacity(call.args.len() + 1);
        let constructs = site.receiver_binds_self && call.receiver.is_none();
        if site.receiver_binds_self {
            params.push(if constructs {
                Vec::new()
            } else {
                vec![Input::Receiver]
            });
        }
        params.extend((0..call.args.len()).map(|i| vec![Input::Arg(i)]));
        let mut unmatched = Vec::new();
        for (i, (name, _)) in call.kwargs.iter().enumerate() {
            let Some(idx) = param_names.iter().position(|p| p == name) else {
                unmatched.push(Input::Kwarg(i));
                continue;
            };
            if params.len() <= idx {
                params.resize_with(idx + 1, Vec::new);
            }
            params[idx].push(Input::Kwarg(i));
        }
        if !captures.is_empty() {
            // What is passed beyond the declared parameters must not land on a captured one.
            unmatched.extend(params.drain(params.len().min(captures.first())..).flatten());
            params.resize_with(captures.first(), Vec::new);
        }
        Self {
            params,
            captures,
            unmatched,
            constructs,
            returns: !matches!(site.resolution, CallResolution::FireAndForget(_)),
        }
    }

    /// Where what the target writes through parameter `idx` lands in the caller. `None` for the
    /// `self` of a constructor, which is the result, and for a temporary.
    pub(crate) fn written_to(
        &self,
        call: &CallInstr,
        idx: usize,
        place: impl Fn(&Rval) -> Option<Lval>,
    ) -> Option<Lval> {
        if let Some(var) = self.captures.get(idx) {
            return Some(Lval::local(var.symbol, None, var.origin));
        }
        self.params
            .get(idx)?
            .iter()
            .rev()
            .find_map(|input| place(input.rval(call)?))
            .filter(|lval| !matches!(lval.base, VarBase::Temp(_)))
    }
}

/// The variable a passed value names, directly or behind `&`.
pub(crate) fn passed_lval(rv: &Rval) -> Option<Lval> {
    match &rv.kind {
        RvalKind::Var(lv) => Some(lv.clone()),
        RvalKind::Unary(inner) => passed_lval(inner),
        _ => None,
    }
}

/// The receiver a modeled method stores its arguments in (`got.append(x)`).
pub(crate) fn filled_receiver(model: LibraryCallModel, call: &CallInstr) -> Option<Lval> {
    model
        .mutates_receiver
        .then(|| call.receiver.as_ref().and_then(passed_lval))?
        .filter(|lval| !matches!(lval.base, VarBase::Temp(_)))
}

/// A buffer a modeled function writes to.
pub(crate) struct WrittenBuffer {
    pub(crate) lval: Lval,
    /// Whether nothing of the value it held is left. Otherwise the write adds to its taint.
    pub(crate) replaced: bool,
}

impl WrittenBuffer {
    fn new(cfg: &FunctionCfg, model: LibraryCallModel, arg: &Rval) -> Option<Self> {
        let lval =
            extract_buffer_lval(arg).filter(|lval| !matches!(lval.base, VarBase::Temp(_)))?;
        Some(Self {
            lval,
            replaced: model.replaces_buffer
                && arg
                    .origin_ast
                    .is_some_and(|id| cfg.whole_args.contains(&id)),
        })
    }
}

/// The buffer a modeled function writes its later arguments into (`strcpy(dst, src)`).
pub(crate) fn filled_first_argument(
    cfg: &FunctionCfg,
    model: LibraryCallModel,
    call: &CallInstr,
) -> Option<WrittenBuffer> {
    (model.mutates_arg0_from_rest && call.args.len() >= 2)
        .then(|| WrittenBuffer::new(cfg, model, &call.args[0]))?
}

/// The buffers a modeled function fills when it is a taint source (`fgets(buf, n, f)`).
pub(crate) fn filled_by_source(
    cfg: &FunctionCfg,
    model: LibraryCallModel,
    call: &CallInstr,
) -> impl Iterator<Item = WrittenBuffer> {
    model
        .source_out_args
        .select(&call.args)
        .iter()
        .filter_map(move |arg| WrittenBuffer::new(cfg, model, arg))
}
