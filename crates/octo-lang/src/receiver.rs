//! Resolve library methods while both the syntax tree and the file's symbols are available.
//! Keep only the resulting call names, just as for imported functions.

use crate::chain::variable_args;
use crate::{go_receiver::Hints, lower_file_to_cfgs, python_receiver, vocab::Vocabs};
use octo_core::{
    AstNodeId, CallInstr, CallTarget, FileCfgs, FunctionCfg, IlInstrKind, IlNodeId, IncompleteCode,
    IncompleteSiteKey, LanguageId, LibraryMethod, LibraryName, Lval, LvalOffset, NormalizedAst,
    Rval, RvalKind, VarBase, Vocab, limits,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::VecDeque;

impl Vocabs {
    /// Lower a file for indexing or solving, including any library methods named by the vocab.
    pub fn lower(&self, ast: &NormalizedAst) -> FileCfgs {
        let mut file = lower_file_to_cfgs(ast, ast.file);
        let vocab = match ast.language {
            LanguageId::Python => &self.python,
            LanguageId::Go => &self.go,
            _ => return file,
        };
        if !vocab.has_typed_methods() {
            return file;
        }
        let go = (ast.language == LanguageId::Go).then(|| Hints::new(ast, &file.symbols));
        for cfg in &mut file.cfgs {
            let declared = if go.is_none() {
                python_receiver::declarations(ast, cfg, &file.symbols)
            } else {
                python_receiver::Hints::default()
            };
            if let Err(code) = resolve(cfg, vocab, go.as_ref(), &declared) {
                file.incomplete.push(IncompleteSiteKey::new(
                    cfg.file,
                    cfg.origin.range,
                    code,
                    None,
                ));
            }
            // Only now do the calls of methods have their names.
            cfg.whole_args = variable_args(cfg, ast);
        }
        file
    }
}

type Types = FxHashMap<(VarBase, Vec<LvalOffset>), Receiver>;

#[derive(Clone, PartialEq)]
struct Receiver {
    name: String,
    factories: Vec<Box<str>>,
    first_write: Option<u32>,
}

impl Receiver {
    fn new(name: String) -> Self {
        Self {
            name,
            factories: Vec::new(),
            first_write: None,
        }
    }

    fn returned(name: &str, package: &str, overrides: bool, mut factories: Vec<Box<str>>) -> Self {
        // An override applies to this factory alone. Keep earlier dependencies, including
        // factories in the method's own package, even if the method itself is overridden.
        if !overrides && !factories.iter().any(|p| &**p == package) {
            factories.push(package.into());
        }
        Self {
            name: name.to_owned(),
            factories,
            first_write: None,
        }
    }
}

/// A method counts only where every path to the call agrees on the type. At a loop header
/// a later visit can take back a type (and a method name) inferred on the first visit.
fn resolve(
    cfg: &mut FunctionCfg,
    vocab: &Vocab,
    go: Option<&Hints<'_>>,
    py: &python_receiver::Hints,
) -> Result<(), IncompleteCode> {
    if !cfg
        .blocks
        .iter()
        .flat_map(|b| &b.instrs)
        .any(|i| matches!(&i.kind, IlInstrKind::Call(call) if call.receiver.is_some()))
    {
        return Ok(());
    }
    let mut initial = Types::default();
    for (&base, name) in &py.parameters {
        initial.insert((base, vec![]), Receiver::new(name.clone()));
    }
    for (&base, (at, name)) in &py.bare {
        let mut ty = Receiver::new(name.clone());
        ty.first_write = Some(*at);
        initial.insert((base, vec![]), ty);
    }
    // Most assignments bind a bare variable. Only search for descendants when this
    // function contains a field assignment under that variable.
    let with_fields: FxHashSet<_> = cfg
        .blocks
        .iter()
        .flat_map(|block| &block.instrs)
        .filter_map(|instr| match &instr.kind {
            IlInstrKind::Assign { dst, .. } if !dst.offsets.is_empty() => Some(dst.base),
            _ => None,
        })
        .collect();
    let mut next = vec![Vec::new(); cfg.blocks.len()];
    for &(from, to, _) in &cfg.edges {
        next[from.0 as usize].push(to.0 as usize);
    }
    let mut incoming = vec![None; cfg.blocks.len()];
    let entry = cfg.entry.0 as usize;
    incoming[entry] = Some(initial);
    let mut pending = VecDeque::from([entry]);
    let mut methods = FxHashMap::default();
    let mut visits = vec![0; cfg.blocks.len()];
    let mut remaining = limits::MAX_FUNCTION_MEMORY;
    while let Some(index) = pending.pop_front() {
        visits[index] += 1;
        if visits[index] > limits::MAX_CFG_ITERS {
            return Err(IncompleteCode::LocalFixpointBudgetExceeded);
        }
        let mut types = incoming[index].clone().unwrap();
        for instr in &cfg.blocks[index].instrs {
            match &instr.kind {
                IlInstrKind::Assign { dst, src } => {
                    // A synthetic copy of a Python default initializes the annotated parameter.
                    if instr.is_synthetic
                        && dst.origin_ast.is_none()
                        && py.parameters.contains_key(&dst.base)
                    {
                        continue;
                    }
                    let ty =
                        if let Some(element) = dst.origin_ast.and_then(|id| py.unpacked.get(&id)) {
                            element.as_deref().and_then(|name| {
                                let (package, function) = name.rsplit_once('.')?;
                                constructed(vocab, package, function)
                            })
                        } else {
                            dst.origin_ast
                                .and_then(|id| py.annotated.get(&id).cloned())
                                .map(Receiver::new)
                                .or_else(|| value_type(&types, src, go))
                        };
                    assign(&mut types, dst, ty, py, &with_fields);
                }
                IlInstrKind::Opaque { dst: Some(dst), .. } => {
                    assign(&mut types, dst, None, py, &with_fields)
                }
                IlInstrKind::Call(call) => {
                    let ty = result_type(cfg, instr.id, call, &types, vocab, &mut methods, go)
                        .or_else(|| go?.expression(instr.origin_ast?).map(Receiver::new));
                    // A helper may rebind a field of an object it receives.
                    if go.is_none() && !with_fields.is_empty() {
                        instr.kind.for_each_read(&mut |_, arg| {
                            forget_fields(&mut types, arg, py);
                        });
                    }
                    if let Some(dst) = &call.dst {
                        assign(&mut types, dst, ty, py, &with_fields);
                    }
                }
                IlInstrKind::Opaque { dst: None, .. } => {}
            }
        }
        let live = cfg.live_out_for_block(index).unwrap_or_default();
        types.retain(|(base, _), _| match base {
            VarBase::Temp(t) => live
                .get(t.0 as usize / 64)
                .is_some_and(|word| word & (1 << (t.0 % 64)) != 0),
            _ => true,
        });
        for &to in &next[index] {
            if let Some(known) = &mut incoming[to] {
                if !merge(known, &types) {
                    continue;
                }
            } else {
                // Charge retained states before copying them. On exhaustion discard all
                // tentative method matches, including those inferred before a back edge.
                remaining = remaining
                    .checked_sub(state_bytes(&types))
                    .ok_or(IncompleteCode::FunctionMemoryBudgetExceeded)?;
                incoming[to] = Some(types.clone());
            }
            pending.push_back(to);
        }
    }
    // A Python finally clause may be lowered once for each exit. Its syntax can have
    // a single name only when all reachable copies call the same method.
    let mut agreed = FxHashMap::default();
    for (_, (callee, method)) in methods {
        agreed
            .entry(callee)
            .and_modify(|known| {
                if *known != method {
                    *known = None;
                }
            })
            .or_insert(method);
    }
    for (callee, method) in agreed {
        if let Some((name, no_args)) = method {
            cfg.full_names.insert(callee, name);
            if no_args {
                cfg.one_value_calls.insert(callee);
            }
        }
    }
    Ok(())
}

/// Keep a type common to all predecessors, requiring every factory on which it depends.
fn merge(known: &mut Types, other: &Types) -> bool {
    let before = known.len();
    let mut changed = false;
    known.retain(|place, ty| {
        let Some(incoming) = other.get(place) else {
            return false;
        };
        if ty.name != incoming.name {
            return false;
        }
        if ty.first_write != incoming.first_write && ty.first_write.take().is_some() {
            changed = true;
        }
        for factory in &incoming.factories {
            if !ty.factories.contains(factory) {
                ty.factories.push(factory.clone());
                changed = true;
            }
        }
        true
    });
    changed || before != known.len()
}

fn value_type(types: &Types, value: &Rval, go: Option<&Hints<'_>>) -> Option<Receiver> {
    if let Some(name) = go.and_then(|hints| hints.expression(value.origin_ast?)) {
        return Some(Receiver::new(name));
    }
    let place = match &value.kind {
        RvalKind::Var(place) => place,
        RvalKind::Unary(inner) if go.is_some_and(|hints| hints.is_pointer(value)) => {
            return value_type(types, inner, go);
        }
        _ => return None,
    };
    // A Go factory can return (object, error). Only the first result has the declared type.
    if go.is_some()
        && matches!(place.base, VarBase::Temp(_))
        && place.offsets == [LvalOffset::result(0)]
    {
        return types.get(&(place.base, vec![])).cloned();
    }
    go.and_then(|hints| hints.field(place.base, &place.offsets))
        .map(Receiver::new)
        .or_else(|| types.get(&(place.base, place.offsets.clone())).cloned())
        .filter(|ty| {
            ty.first_write
                .is_none_or(|at| at < place.origin.range.start)
        })
        .map(|mut ty| {
            ty.first_write = None;
            ty
        })
}

fn forget_fields(types: &mut Types, place: &Lval, py: &python_receiver::Hints) {
    types.retain(|(base, fields), _| {
        fields.len() <= place.offsets.len()
            || !fields.starts_with(&place.offsets)
            || (*base != place.base
                && !(py.shared.contains(base) && py.shared.contains(&place.base)))
    });
}

fn assign(
    types: &mut Types,
    dst: &Lval,
    mut ty: Option<Receiver>,
    py: &python_receiver::Hints,
    with_fields: &FxHashSet<VarBase>,
) {
    let key = (dst.base, dst.offsets.clone());
    if let Some(previous) = types.remove(&key)
        && let Some(at) = previous.first_write
    {
        if dst.origin.range.start < at {
            ty = Some(previous);
        } else if ty.is_none() {
            ty = Some(Receiver::new(previous.name));
        }
    }
    if with_fields.contains(&dst.base) {
        if dst.offsets.is_empty() {
            // Rebinding a variable leaves the object under its other names intact.
            types.retain(|(base, _), _| *base != dst.base);
        } else {
            forget_fields(types, dst, py);
            if py.shared.contains(&dst.base) {
                types.retain(|(base, fields), _| {
                    !py.shared.contains(base) || fields != &dst.offsets
                });
            }
        }
    }
    if let Some(ty) = ty
        && !dst.offsets.contains(&LvalOffset::DynamicIndex)
    {
        types.insert(key, ty);
    }
}

type MethodAtCall = (AstNodeId, Option<(LibraryName, bool)>);

fn result_type(
    cfg: &FunctionCfg,
    instr: IlNodeId,
    call: &CallInstr,
    types: &Types,
    vocab: &Vocab,
    methods: &mut FxHashMap<IlNodeId, MethodAtCall>,
    go: Option<&Hints<'_>>,
) -> Option<Receiver> {
    let CallTarget::Direct {
        name,
        origin_ast: Some(callee),
        ..
    } = &call.callee
    else {
        return None;
    };
    if call.receiver.is_some() {
        methods.insert(instr, (*callee, None));
    }
    if let Some(ty) = call
        .receiver
        .as_ref()
        .and_then(|v| value_type(types, v, go))
    {
        let (package, class) = ty.name.rsplit_once('.')?;
        let method = format!("{class}.{}", name.rsplit('.').next()?);
        let model = vocab.in_package(package, &method)?;
        let result = model
            .returns
            .as_deref()
            .map(|name| Receiver::returned(name, package, model.overrides(), ty.factories.clone()));
        let method = LibraryName::Method(Box::new(LibraryMethod {
            package: package.into(),
            name: method.into(),
            factories: ty.factories,
        }));
        let no_args = call.args.is_empty() && call.kwargs.is_empty();
        methods.insert(instr, (*callee, Some((method, no_args))));
        return result;
    }
    let (package, function) = cfg.full_name(call)?;
    constructed(vocab, package, function)
}

fn constructed(vocab: &Vocab, package: &str, function: &str) -> Option<Receiver> {
    if let Some(model) = vocab.in_package(package, function)
        && let Some(ty) = &model.returns
    {
        return Some(Receiver::returned(
            ty,
            package,
            model.overrides(),
            Vec::new(),
        ));
    }
    let ty = format!("{package}.{function}");
    vocab.has_type(&ty).then(|| Receiver::new(ty))
}

fn state_bytes(types: &Types) -> usize {
    types
        .iter()
        .map(|((_, fields), ty)| {
            2 * size_of::<(Lval, Receiver)>()
                + ty.name.len()
                + fields
                    .iter()
                    .map(|f| {
                        size_of::<LvalOffset>()
                            + match f {
                                LvalOffset::Field(name) => name.len(),
                                _ => 0,
                            }
                    })
                    .sum::<usize>()
                + ty.factories
                    .iter()
                    .map(|p| size_of::<Box<str>>() + p.len())
                    .sum::<usize>()
        })
        .sum::<usize>()
}
