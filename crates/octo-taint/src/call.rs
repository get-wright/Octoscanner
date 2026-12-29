//! How a call's arguments bind to what it calls, shared by the solver and the lost-taint pass so
//! that they follow the same values.

use octo_core::{
    CallInstr, CallResolution, CallSiteKey, CallSiteMeta, CallTarget, CapturedVar, FunctionCfg,
    IlNodeId, ImportedReceiver, LibraryModel, Lval, ParamRef, Place, ProgramModel, Rval, RvalKind,
    SecondNames, SelfArg, SymbolId, VarBase, Vocab, Write,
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
    pub(crate) vocab: &'a Vocab,
    pub(crate) model: &'a ProgramModel,
    pub(crate) cfg: &'a FunctionCfg,
}

impl<'a> LibraryCalls<'a> {
    /// Whether the call `instr` may go to a known function of the project. If it may mean one, but
    /// none that fits, it counts as a call to the library function.
    fn may_go_to_project(&self, instr: IlNodeId) -> bool {
        let key = CallSiteKey::new(self.cfg.file, self.cfg.callable, instr);
        let site = self.model.call_graph.site(&key);
        site.is_some_and(|site| !site.resolution.targets().is_empty())
    }

    /// The model that says what `call`, the instruction `instr`, does.
    ///
    /// An entry of a plain name or of a method that says no more than is guessed of any call
    /// gives none, whether its flows are unknown or are those of the guess. A function of the
    /// project may have its name, and the guess is right for both.
    pub(crate) fn model(&self, instr: IlNodeId, call: &CallInstr) -> Option<&'a LibraryModel> {
        // A variable that has the name of a library function is not that function.
        if self.cfg.nesting.called.contains_key(&instr) {
            return None;
        }
        if let Some(model) = self.described(instr, call) {
            return Some(model);
        }
        // A function in a module has nothing to do with the method of that name.
        if self.cfg.imported_receivers.get(&instr) == Some(&ImportedReceiver::Module) {
            return None;
        }
        // With more arguments than the library function takes, it is another one. Fewer may be
        // all that is written: a macro of a header that was not found may stand for several.
        let model = self
            .entry(call)
            .filter(|model| model.says_more_than_the_guess())?;
        (!model.passes_more(call.args.len(), call.packs())).then_some(model)
    }

    /// The entry of the library function that `call` surely calls, found by its full name. Only a
    /// user describes functions that way.
    pub(crate) fn described(&self, instr: IlNodeId, call: &CallInstr) -> Option<&'a LibraryModel> {
        let model = self.vocab.of_full_name(self.cfg, call)?;
        // Source in the scan wins over an entry: that of its package, and what the call may go to.
        let (package, _) = self.cfg.full_name(call)?;
        let own = &self.model.own_packages;
        let is_own = own.holds(package, self.cfg.file) || self.may_go_to_project(instr);
        (!is_own).then_some(model)
    }

    /// The model that says what `call` returns, out of `model`, the one that says what it does.
    /// None for a call on an [imported receiver](ImportedReceiver) that has no entry of its full
    /// name: its result is guessed.
    pub(crate) fn result_model(
        &self,
        instr: IlNodeId,
        call: &CallInstr,
        model: Option<&'a LibraryModel>,
    ) -> Option<&'a LibraryModel> {
        match self.cfg.imported_receivers.get(&instr) {
            None => model,
            Some(_) => self.described(instr, call),
        }
    }

    /// The entry for what `call` names: that of a method if it has a receiver, or else that of a
    /// function. A function may have the name of a method and do something else.
    fn entry(&self, call: &CallInstr) -> Option<&'a LibraryModel> {
        let name = callee_name(call)?;
        match call.receiver {
            Some(_) => self.vocab.method(name.rsplit('.').next()?),
            None => self.vocab.function(name),
        }
    }

    /// The places that `call`, the instruction `instr`, may fill because it passes their address to
    /// code that is not followed, each with the number of the argument. A part of a parameter is
    /// left out: it mostly belongs to the caller, and the summary of each function on the way would
    /// grow.
    pub(crate) fn exposed_places(&self, instr: IlNodeId, call: &CallInstr) -> Vec<(usize, Lval)> {
        let cfg = self.cfg;
        let site = self
            .model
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

    /// The buffer that a library function writes to if it gets `arg`.
    fn written_buffer(&self, instr: IlNodeId, write: Write, arg: &Rval) -> Option<WrittenBuffer> {
        let lval =
            extract_buffer_lval(arg).filter(|lval| !matches!(lval.base, VarBase::Temp(_)))?;
        let is_whole = |id| self.cfg.whole_args.contains(&id);
        // A function of the project that may be called instead can leave what the buffer held.
        let replaced = write == Write::Replace
            && arg.origin_ast.is_some_and(is_whole)
            && !self.may_go_to_project(instr);
        Some(WrittenBuffer { lval, replaced })
    }

    /// The buffers that `model` says `call` writes its other arguments into (`strcpy(dst, src)`),
    /// under each name that they have. Each is there once, with all the places that its data comes
    /// from. A write of arguments that the call does not pass is none.
    pub(crate) fn written_arguments(
        &self,
        instr: IlNodeId,
        model: &LibraryModel,
        call: &CallInstr,
    ) -> Vec<(Vec<Place>, WrittenBuffer)> {
        let parameters = &model.parameters;
        let passes = |from: Place| match from {
            Place::Receiver => call.receiver.is_some(),
            _ => arguments_at(call, parameters, from).next().is_some(),
        };
        let flows = model.flows.iter().flatten();
        let mut written: Vec<(Vec<Place>, WrittenBuffer)> = Vec::new();
        for flow in flows.filter(|flow| passes(flow.from)) {
            for input in arguments_at(call, parameters, flow.to) {
                let Some(arg) = input.rval(call) else {
                    continue;
                };
                // What only may be written keeps what it held.
                let write = match is_surely_at(call, parameters, input, flow.to) {
                    true => flow.write,
                    false => Write::Part,
                };
                let Some(buffer) = self.written_buffer(instr, write, arg) else {
                    continue;
                };
                let names = with_second_names(buffer.lval, self.cfg.second_names.get(&instr));
                for (number, lval) in names.enumerate() {
                    // The other names of the object keep what they held.
                    let replaced = buffer.replaced && number == 0;
                    let is_same =
                        |other: &Lval| other.base == lval.base && other.offsets == lval.offsets;
                    match written.iter_mut().find(|(_, other)| is_same(&other.lval)) {
                        Some((from, other)) => {
                            from.push(flow.from);
                            other.replaced &= replaced;
                        }
                        None => written.push((vec![flow.from], WrittenBuffer { lval, replaced })),
                    }
                }
            }
        }
        written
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
        let function = callee_name(call).and_then(|name| self.vocab.function(name));
        let model = function.filter(|_| !is_variable);
        let fills = model.into_iter().flat_map(|model| &model.fills);
        fills.flat_map(move |fill| {
            let filled = fill.to.args(&call.args).iter();
            filled.filter_map(move |arg| self.written_buffer(instr, fill.write, arg))
        })
    }
}

/// The arguments of `call` that may be the one at `place`, of a function with these `parameters`.
fn arguments_at<'a>(
    call: &'a CallInstr,
    parameters: &'a [String],
    place: Place,
) -> impl Iterator<Item = Input> + 'a {
    let first = match place {
        Place::Arg(position) | Place::ArgsFrom(position) => Some(position),
        Place::Receiver | Place::Result => None,
    };
    first.into_iter().flat_map(move |first| {
        // With `*xs` or `**kw`, any argument may be at any position.
        let unpacks = call.unpacks_arguments();
        let is_written = first < call.args.len();
        // `xs...` at the end also holds the positions after it.
        let packed = (!is_written && call.packs() > 0).then(|| call.args.len().wrapping_sub(1));
        let args = (0..call.args.len())
            .filter(move |&at| unpacks || place.has_arg(at) || packed == Some(at));
        let keywords = (0..call.kwargs.len()).filter(move |&at| {
            unpacks
                || match parameter_position(parameters, &call.kwargs[at].0) {
                    Some(position) => place.has_arg(position),
                    // A keyword of another name may be at any position that has no name and is
                    // not written. Without `parameters`, no position has a name.
                    None => {
                        matches!(place, Place::ArgsFrom(_))
                            || (!is_written && first >= parameters.len())
                    }
                }
        });
        args.map(Input::Arg).chain(keywords.map(Input::Kwarg))
    })
}

/// Whether the argument `input` of `call` is the one at `place`, and not only may be.
fn is_surely_at(call: &CallInstr, parameters: &[String], input: Input, place: Place) -> bool {
    let position = match input {
        // `xs...` stands for several arguments, and none of them is `xs`.
        Input::Arg(at) if call.packs() > 0 && at + 1 == call.args.len() => None,
        Input::Arg(at) => Some(at),
        Input::Kwarg(at) => parameter_position(parameters, &call.kwargs[at].0),
        Input::Receiver => None,
    };
    !call.unpacks_arguments() && position.is_some_and(|position| place.has_arg(position))
}

fn parameter_position(parameters: &[String], name: &str) -> Option<usize> {
    parameters.iter().position(|parameter| parameter == name)
}

/// The name of the function or method that `call` names.
fn callee_name(call: &CallInstr) -> Option<&str> {
    match &call.callee {
        CallTarget::Direct { name, .. } => Some(name),
        _ => None,
    }
}

/// The base buffer of a variable, of a cast or address-of expression, or of pointer arithmetic
/// (`buf + offset`, `(char *)(buf + len)`).
pub(crate) fn extract_buffer_lval(rv: &Rval) -> Option<Lval> {
    match &rv.kind {
        RvalKind::Var(lv) => Some(lv.clone()),
        RvalKind::Unary(inner) => extract_buffer_lval(inner),
        RvalKind::Binary(lhs, _) => extract_buffer_lval(lhs),
        _ => None,
    }
}

/// What each value that a call passes holds.
pub(crate) struct CallValues<'a, T> {
    pub(crate) call: &'a CallInstr,
    pub(crate) receiver: Option<&'a T>,
    pub(crate) args: &'a [T],
    pub(crate) kwargs: &'a [T],
}

impl<'a, T> CallValues<'a, T> {
    /// The values that may be passed at `place` of the function that `model` describes.
    pub(crate) fn at<'s>(
        &'s self,
        model: &'s LibraryModel,
        place: Place,
    ) -> impl Iterator<Item = &'a T> + 's {
        let receiver = self.receiver.filter(|_| place == Place::Receiver);
        let (args, kwargs) = (self.args, self.kwargs);
        let inputs = arguments_at(self.call, &model.parameters, place);
        let passed = inputs.filter_map(move |input| match input {
            Input::Receiver => None,
            Input::Arg(at) => args.get(at),
            Input::Kwarg(at) => kwargs.get(at),
        });
        receiver.into_iter().chain(passed)
    }
}

/// Whether `model` says what `call` does, and the variable that it stores in is known.
pub(crate) fn is_modeled(model: Option<&LibraryModel>, call: &CallInstr) -> bool {
    model.is_some_and(|model| {
        !model.is_about_result
            && (!model.stores_in_receiver() || filled_receiver(model, call).is_some())
    })
}

/// The variable a passed value names, directly or behind `&`.
pub(crate) fn passed_lval(rv: &Rval) -> Option<Lval> {
    match &rv.kind {
        RvalKind::Var(lv) => Some(lv.clone()),
        RvalKind::Unary(inner) => passed_lval(inner),
        _ => None,
    }
}

/// The variable that is the receiver `call` stores in.
pub(crate) fn filled_receiver(model: &LibraryModel, call: &CallInstr) -> Option<Lval> {
    model
        .stores_in_receiver()
        .then(|| call.receiver.as_ref().and_then(passed_lval))?
        .filter(|lval| !matches!(lval.base, VarBase::Temp(_)))
}

/// A buffer a modeled function writes to.
pub(crate) struct WrittenBuffer {
    pub(crate) lval: Lval,
    /// Whether nothing of the value it held is left. Otherwise the write adds to its taint.
    pub(crate) replaced: bool,
}
