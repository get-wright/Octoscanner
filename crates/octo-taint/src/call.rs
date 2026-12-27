//! How a call's arguments bind to what it calls, shared by the solver and the lost-taint pass so
//! that they follow the same values.

use crate::models::{LibraryCallModel, LibraryModelCatalog, extract_buffer_lval};
use octo_core::{
    CallGraph, CallInstr, CallResolution, CallSiteKey, CallSiteMeta, CallTarget, CapturedVar,
    FunctionCfg, IlNodeId, Lval, ParamRef, Rval, RvalKind, SecondNames, SelfArg, SymbolId, VarBase,
    c_function_arguments, passes_more,
};
use std::collections::BTreeMap;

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

/// What a call passes to the parameters of its target.
pub(crate) struct Actuals<T> {
    pub(crate) declared: Vec<T>,
    pub(crate) captured: Vec<T>,
}

impl<T> Actuals<T> {
    pub(crate) fn get(&self, param: ParamRef) -> Option<&T> {
        match param {
            ParamRef::Declared(idx) => self.declared.get(idx as usize),
            ParamRef::Captured(idx) => self.captured.get(idx as usize),
        }
    }
}

/// A call bound to one of its targets.
pub(crate) struct Binding<'a> {
    /// What is passed to each declared parameter of the target. The `self` of a constructor, and
    /// a parameter the call leaves out, get nothing.
    pub(crate) params: Vec<Vec<Input>>,
    /// The variables of the caller that the target captures.
    pub(crate) captures: &'a [CapturedVar],
    /// See [`Nesting::copied`](octo_core::Nesting::copied).
    copied: &'a BTreeMap<SymbolId, Lval>,
    /// See [`FunctionCfg::second_names`].
    second_names: Option<&'a SecondNames>,
    /// See [`FunctionCfg::pointees`].
    pointees: Option<&'a SecondNames>,
    /// The keyword arguments that match no parameter. Positional arguments beyond the last
    /// parameter are in `params`.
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
        self_arg: SelfArg,
        param_names: &[String],
        captures: &'a [CapturedVar],
        (cfg, instr): (&'a FunctionCfg, IlNodeId),
    ) -> Self {
        let mut params = Vec::with_capacity(call.args.len() + 1);
        let mut constructs = false;
        match self_arg {
            SelfArg::None => {}
            SelfArg::Held => params.push(Vec::new()),
            SelfArg::Bound if call.receiver.is_some() => params.push(vec![Input::Receiver]),
            SelfArg::Bound | SelfArg::Created => {
                constructs = true;
                params.push(Vec::new());
            }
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
        Self {
            params,
            captures,
            copied: &cfg.nesting.copied,
            second_names: cfg.second_names.get(&instr),
            pointees: cfg.pointees.get(&instr),
            unmatched,
            constructs,
            returns: !matches!(site.resolution, CallResolution::FireAndForget(_)),
        }
    }

    /// Where what the target writes through `param` lands in the caller. Nowhere for the `self` of
    /// a constructor, which is the result, and for a temporary.
    pub(crate) fn written_to(
        &self,
        call: &CallInstr,
        param: ParamRef,
        place: fn(&Rval) -> Option<Lval>,
    ) -> impl Iterator<Item = Lval> + use<'a> {
        let (written, original) = match param {
            ParamRef::Declared(idx) => (self.passed_to(call, idx, place), None),
            ParamRef::Captured(idx) => match self.captures.get(idx as usize) {
                Some(var) => (
                    Some(Lval::local(var.symbol, None, var.origin)),
                    self.copied.get(&var.symbol).cloned(),
                ),
                None => (None, None),
            },
        };
        let second_names = self.second_names;
        let places = written.into_iter().chain(original);
        let places = places.flat_map(move |place| with_second_names(place, second_names));
        places.filter(|lval| !matches!(lval.base, VarBase::Temp(_)))
    }

    /// The same if the target writes through what `param` points to, which is a pointer as well.
    pub(crate) fn written_behind(
        &self,
        call: &CallInstr,
        param: ParamRef,
        place: fn(&Rval) -> Option<Lval>,
    ) -> impl Iterator<Item = Lval> + use<'a> {
        let pointer = match param {
            ParamRef::Declared(idx) => self.passed_to(call, idx, place),
            ParamRef::Captured(_) => None,
        };
        let pointees = pointer.and_then(|pointer| {
            let pointees = self.pointees?.get(&pointer.base)?;
            Some(pointees.iter().map(move |&base| Lval {
                base,
                ..pointer.clone()
            }))
        });
        pointees.into_iter().flatten()
    }

    /// The place that the declared parameter number `idx` of the target gets.
    fn passed_to(
        &self,
        call: &CallInstr,
        idx: u32,
        place: fn(&Rval) -> Option<Lval>,
    ) -> Option<Lval> {
        let mut inputs = self.params.get(idx as usize)?.iter().rev();
        inputs.find_map(|input| place(input.rval(call)?))
    }
}

/// `place`, and the other names it has.
fn with_second_names(place: Lval, names: Option<&SecondNames>) -> impl Iterator<Item = Lval> {
    let others = names.and_then(|names| names.get(&place.base));
    let others: Vec<Lval> = others
        .into_iter()
        .flatten()
        .map(|&base| Lval {
            base,
            ..place.clone()
        })
        .collect();
    std::iter::once(place).chain(others)
}

/// The calls of one function that may go to a library function. A project may have functions with
/// the names of library functions, so the name of a call alone does not tell.
pub(crate) struct LibraryCalls<'a> {
    pub(crate) models: &'a LibraryModelCatalog,
    pub(crate) call_graph: &'a CallGraph,
    pub(crate) cfg: &'a FunctionCfg,
}

impl LibraryCalls<'_> {
    /// Whether the call `instr` may go to a known function of the project. If it may mean one, but
    /// none that fits, it counts as a call to the library function.
    fn may_go_to_project(&self, instr: IlNodeId) -> bool {
        let key = CallSiteKey::new(self.cfg.file, self.cfg.callable, instr);
        let site = self.call_graph.site(&key);
        site.is_some_and(|site| !site.resolution.targets().is_empty())
    }

    /// The model of the library function that `call`, the instruction `instr`, names. A function of
    /// the project that may be called instead can leave what the buffer held, or write to it.
    pub(crate) fn model(&self, instr: IlNodeId, call: &CallInstr) -> Option<LibraryCallModel> {
        // A variable that has the name of a library function is not that function.
        if self.cfg.nesting.called.contains_key(&instr) {
            return None;
        }
        let mut model = self.models.model_for(call)?;
        // With more arguments than the library function takes, it is another one. Fewer may be
        // all that is written: a macro of a header that was not found may stand for several.
        if let CallTarget::Direct { name, .. } = &call.callee
            && c_function_arguments(name)
                .any(|takes| passes_more(&takes, call.args.len(), call.packs()))
        {
            return None;
        }
        model.replaces_buffer &= !self.may_go_to_project(instr);
        Some(model)
    }

    /// The places that `call`, the instruction `instr`, may fill because it passes their address to
    /// code that is not followed, each with the number of the argument. A part of a parameter is
    /// left out: it mostly belongs to the caller, and the summary of each function on the way would
    /// grow.
    pub(crate) fn exposed_places(&self, instr: IlNodeId, call: &CallInstr) -> Vec<(usize, Lval)> {
        let cfg = self.cfg;
        let site = self
            .call_graph
            .site(&CallSiteKey::new(cfg.file, cfg.callable, instr));
        let is_followed = site.is_some_and(|site| {
            let unresolved = matches!(site.resolution, CallResolution::Unresolved(_));
            !unresolved && !site.resolution.may_be_external()
        });
        if is_followed || is_modeled(self.model(instr, call), call) {
            return Vec::new();
        }
        let is_address = |arg: &Rval| {
            let node = arg.origin_ast;
            node.is_some_and(|node| cfg.address_args.contains(&node))
        };
        let is_own = |place: &Lval| match place.base {
            VarBase::Temp(_) => false,
            VarBase::Local(var) => place.offsets.is_empty() || !cfg.params.contains(&var),
            _ => true,
        };
        let args = call.args.iter().enumerate();
        let args = args.filter(|(_, arg)| is_address(arg));
        let places = args.filter_map(|(number, arg)| Some((number, passed_lval(arg)?)));
        let names = cfg.second_names.get(&instr);
        let places = places.flat_map(|(number, place)| {
            with_second_names(place, names).map(move |place| (number, place))
        });
        places.filter(|(_, place)| is_own(place)).collect()
    }

    fn written_buffer(&self, model: LibraryCallModel, arg: &Rval) -> Option<WrittenBuffer> {
        let lval =
            extract_buffer_lval(arg).filter(|lval| !matches!(lval.base, VarBase::Temp(_)))?;
        let is_whole = |id| self.cfg.whole_args.contains(&id);
        let replaced = model.replaces_buffer && arg.origin_ast.is_some_and(is_whole);
        Some(WrittenBuffer { lval, replaced })
    }

    /// The buffer a modeled function writes its later arguments into (`strcpy(dst, src)`), under
    /// each name that it has.
    pub(crate) fn filled_first_argument(
        &self,
        instr: IlNodeId,
        model: LibraryCallModel,
        call: &CallInstr,
    ) -> Vec<WrittenBuffer> {
        let is_filled = model.mutates_arg0_from_rest && call.args.len() >= 2;
        let buffer = is_filled.then(|| self.written_buffer(model, &call.args[0]));
        let Some(WrittenBuffer { lval, replaced }) = buffer.flatten() else {
            return Vec::new();
        };
        let names = with_second_names(lval, self.cfg.second_names.get(&instr));
        names.map(|lval| WrittenBuffer { lval, replaced }).collect()
    }

    /// The buffers that `call`, a taint source, fills (`fgets(buf, n, f)`). A rule that names a
    /// library function as a source is believed, wherever the call goes: a function of the project
    /// with that name often wraps it, or stands in for it in the tests of another program.
    pub(crate) fn filled_by_source(
        &self,
        instr: IlNodeId,
        call: &CallInstr,
    ) -> impl Iterator<Item = WrittenBuffer> {
        let is_variable = self.cfg.nesting.called.contains_key(&instr);
        let model = self.models.function_named(call).filter(|_| !is_variable);
        model.into_iter().flat_map(move |mut model| {
            model.replaces_buffer &= !self.may_go_to_project(instr);
            let filled = model.source_out_args.select(&call.args).iter();
            filled.filter_map(move |arg| self.written_buffer(model, arg))
        })
    }
}

/// Whether `model` says what `call` does. A method that is called without a receiver is another
/// function.
pub(crate) fn is_modeled(model: Option<LibraryCallModel>, call: &CallInstr) -> bool {
    model.is_some_and(|model| !model.mutates_receiver || filled_receiver(model, call).is_some())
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
