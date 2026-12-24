//! How a call's arguments bind to what it calls, shared by the solver and the lost-taint pass so
//! that they follow the same values.

use crate::models::{LibraryCallModel, LibraryModelCatalog, extract_buffer_lval};
use octo_core::{
    CallInstr, CallResolution, CallSiteKey, CallSiteMeta, CapturedVar, FunctionCfg, IlNodeId, Lval,
    ParamRef, PassedByName, ProgramModel, Rval, RvalKind, SymbolId, VarBase,
};
use rustc_hash::FxHashMap;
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
        param_names: &[String],
        captures: &'a [CapturedVar],
        copied: &'a BTreeMap<SymbolId, Lval>,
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
        Self {
            params,
            captures,
            copied,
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
    ) -> impl Iterator<Item = Lval> + use<> {
        let (written, original) = match param {
            ParamRef::Declared(idx) => {
                let mut inputs = self.params.get(idx as usize).into_iter().flatten().rev();
                (inputs.find_map(|input| place(input.rval(call)?)), None)
            }
            ParamRef::Captured(idx) => match self.captures.get(idx as usize) {
                Some(var) => (
                    Some(Lval::local(var.symbol, None, var.origin)),
                    self.copied.get(&var.symbol).cloned(),
                ),
                None => (None, None),
            },
        };
        let places = written.into_iter().chain(original);
        places.filter(|lval| !matches!(lval.base, VarBase::Temp(_)))
    }
}

/// The calls of one function that may go to a library function. A project may have functions with
/// the names of library functions, so the name of a call alone does not tell.
pub(crate) struct LibraryCalls<'a> {
    models: &'a LibraryModelCatalog,
    model: &'a ProgramModel,
    cfg: &'a FunctionCfg,
    /// The variables that a function of the project with the name of a library function may move,
    /// each with the first place where it can have happened.
    moved: FxHashMap<SymbolId, u32>,
}

impl<'a> LibraryCalls<'a> {
    pub(crate) fn new(
        models: &'a LibraryModelCatalog,
        model: &'a ProgramModel,
        cfg: &'a FunctionCfg,
    ) -> Self {
        let mut library = Self {
            models,
            model,
            cfg,
            moved: FxHashMap::default(),
        };
        for &PassedByName { call, var, from } in &cfg.whole_args.passed {
            // Such a call is resolved, to no target, if it goes to the library. A function that
            // only fits after a conversion gets a copy of the pointer.
            let is_unknown = matches!(
                library.resolution(call),
                Some(CallResolution::Unresolved(_))
            );
            if is_unknown || library.reach(call) != Reach::Library {
                let first = library.moved.entry(var).or_insert(from);
                *first = from.min(*first);
            }
        }
        library
    }

    fn resolution(&self, instr: IlNodeId) -> Option<&'a CallResolution> {
        let key = CallSiteKey::new(self.cfg.file, self.cfg.callable, instr);
        let site = self.model.call_graph.site(&key);
        site.map(|site| &site.resolution)
    }

    /// Where the call `instr`, which has the name of a library function, may go. One to a function
    /// of the project that is not known goes to the library as far as can be told.
    fn reach(&self, instr: IlNodeId) -> Reach {
        match self.resolution(instr) {
            Some(resolution) if !resolution.targets().is_empty() => {
                if resolution.may_be_external() {
                    Reach::Both
                } else {
                    Reach::Project
                }
            }
            _ => Reach::Library,
        }
    }

    /// The model of the library function that `call`, the instruction `instr`, may go to.
    pub(crate) fn model(&self, instr: IlNodeId, call: &CallInstr) -> Option<LibraryCallModel> {
        // A variable that has the name of a library function is not that function.
        if self.cfg.nesting.called.contains_key(&instr) {
            return None;
        }
        let mut model = self.models.model_for(call)?;
        match self.reach(instr) {
            Reach::Library => {}
            // A function of the project may be called instead, and leave what the buffer held or
            // write something else to it.
            Reach::Both => model.replaces_buffer = false,
            Reach::Project => return None,
        }
        Some(model)
    }

    /// Whether `arg` names a whole value (see [`WholeArgs`](octo_core::WholeArgs)).
    fn is_whole(&self, arg: &Rval, var: VarBase) -> bool {
        let start = arg
            .origin_ast
            .and_then(|id| self.cfg.whole_args.starts.get(&id));
        let moved = match var {
            VarBase::Local(var) => self.moved.get(&var),
            _ => None,
        };
        start.is_some_and(|start| moved.is_none_or(|from| start < from))
    }

    fn written_buffer(&self, model: LibraryCallModel, arg: &Rval) -> Option<WrittenBuffer> {
        let lval =
            extract_buffer_lval(arg).filter(|lval| !matches!(lval.base, VarBase::Temp(_)))?;
        let replaced = model.replaces_buffer && self.is_whole(arg, lval.base);
        Some(WrittenBuffer { lval, replaced })
    }

    /// The buffer a modeled function writes its later arguments into (`strcpy(dst, src)`).
    pub(crate) fn filled_first_argument(
        &self,
        model: LibraryCallModel,
        call: &CallInstr,
    ) -> Option<WrittenBuffer> {
        (model.mutates_arg0_from_rest && call.args.len() >= 2)
            .then(|| self.written_buffer(model, &call.args[0]))?
    }

    /// The buffers that `call`, a taint source, fills (`fgets(buf, n, f)`). The body of a source is
    /// not followed, so a function or method of the project with that name fills them as well,
    /// unless it surely writes nothing.
    pub(crate) fn filled_by_source(
        &self,
        instr: IlNodeId,
        call: &CallInstr,
    ) -> impl Iterator<Item = WrittenBuffer> {
        let reach = self.reach(instr);
        let mut targets = self.resolution(instr).into_iter().flat_map(|r| r.targets());
        let is_clean = self.cfg.nesting.called.contains_key(&instr)
            || reach == Reach::Project && targets.all(|&id| self.model.func(id).never_writes);
        let model = self.models.function_named(call).filter(|_| !is_clean);
        model.into_iter().flat_map(move |mut model| {
            model.replaces_buffer &= reach == Reach::Library;
            let filled = model.source_out_args.select(&call.args).iter();
            filled.filter_map(move |arg| self.written_buffer(model, arg))
        })
    }
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum Reach {
    Library,
    Project,
    Both,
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
