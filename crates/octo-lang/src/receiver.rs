//! Resolve library methods while both the syntax tree and the file's symbols are available.
//! Keep only the resulting call names, just as for imported functions.

use crate::{go_receiver::Hints, lower_file_to_cfgs, python_receiver, vocab::Vocabs};
use octo_core::{
    AstNodeId, CallInstr, CallTarget, FileCfgs, FunctionCfg, IlInstrKind, LanguageId,
    LibraryMethod, LibraryName, Lval, LvalOffset, NormalizedAst, Rval, RvalKind, VarBase, Vocab,
};
use rustc_hash::FxHashMap;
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
                FxHashMap::default()
            };
            let mut types = Types::default();
            for (&id, name) in &declared {
                if let Some(symbol) = file.symbols.symbol_for_node(id)
                    && cfg.params.contains(&symbol)
                    && file.symbols.symbol(symbol).def_span == ast.node(id).span
                {
                    types.insert(
                        (VarBase::Local(symbol), vec![]),
                        Receiver::new(name.clone()),
                    );
                }
            }
            resolve(cfg, vocab, types, go.as_ref(), &declared);
        }
        file
    }
}

type Types = FxHashMap<(VarBase, Vec<LvalOffset>), Receiver>;

#[derive(Clone, PartialEq)]
struct Receiver {
    name: String,
    factories: Vec<Box<str>>,
}

impl Receiver {
    fn new(name: String) -> Self {
        Self {
            name,
            factories: Vec::new(),
        }
    }

    fn returned(name: &str, package: &str, mut factories: Vec<Box<str>>) -> Self {
        if name.rsplit_once('.').map(|(p, _)| p) != Some(package)
            && !factories.iter().any(|p| &**p == package)
        {
            factories.push(package.into());
        }
        Self {
            name: name.to_owned(),
            factories,
        }
    }
}

/// A method counts only where every path to the call agrees on the type. At a loop header
/// a later visit can take back a type (and a method name) inferred on the first visit.
fn resolve(
    cfg: &mut FunctionCfg,
    vocab: &Vocab,
    initial: Types,
    go: Option<&Hints<'_>>,
    declared: &FxHashMap<AstNodeId, String>,
) {
    let mut next = vec![Vec::new(); cfg.blocks.len()];
    for &(from, to, _) in &cfg.edges {
        next[from.0 as usize].push(to.0 as usize);
    }
    let mut incoming = vec![None; cfg.blocks.len()];
    let entry = cfg.entry.0 as usize;
    incoming[entry] = Some(initial);
    let mut pending = VecDeque::from([entry]);
    let mut methods = FxHashMap::default();
    while let Some(index) = pending.pop_front() {
        let mut types = incoming[index].clone().unwrap();
        for instr in &cfg.blocks[index].instrs {
            match &instr.kind {
                IlInstrKind::Assign { dst, src } => {
                    let ty = dst
                        .origin_ast
                        .and_then(|id| declared.get(&id).cloned())
                        .map(Receiver::new)
                        .or_else(|| value_type(&types, src, go));
                    assign(&mut types, dst, ty);
                }
                IlInstrKind::Opaque { dst: Some(dst), .. } => assign(&mut types, dst, None),
                IlInstrKind::Call(call) => {
                    let ty = result_type(cfg, call, &types, vocab, &mut methods, go)
                        .or_else(|| go?.expression(instr.origin_ast?).map(Receiver::new));
                    if let Some(dst) = &call.dst {
                        assign(&mut types, dst, ty);
                    }
                }
                _ => {}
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
                let before = known.len();
                known.retain(|place, ty| types.get(place) == Some(ty));
                if before == known.len() {
                    continue;
                }
            } else {
                incoming[to] = Some(types.clone());
            }
            pending.push_back(to);
        }
    }
    for (callee, (name, no_args)) in methods {
        cfg.full_names.insert(callee, name);
        if no_args {
            cfg.one_value_calls.insert(callee);
        }
    }
}

fn value_type(types: &Types, value: &Rval, go: Option<&Hints<'_>>) -> Option<Receiver> {
    if let Some(name) = go.and_then(|hints| hints.expression(value.origin_ast?)) {
        return Some(Receiver::new(name));
    }
    let RvalKind::Var(place) = &value.kind else {
        return None;
    };
    go.and_then(|hints| hints.field(place.base, &place.offsets))
        .map(Receiver::new)
        .or_else(|| types.get(&(place.base, place.offsets.clone())).cloned())
}

fn assign(types: &mut Types, dst: &Lval, ty: Option<Receiver>) {
    // Rebinding an object also invalidates the types of its fields.
    types.retain(|(base, fields), _| *base != dst.base || !fields.starts_with(&dst.offsets));
    if let Some(ty) = ty
        && !dst.offsets.contains(&LvalOffset::DynamicIndex)
    {
        types.insert((dst.base, dst.offsets.clone()), ty);
    }
}

fn result_type(
    cfg: &FunctionCfg,
    call: &CallInstr,
    types: &Types,
    vocab: &Vocab,
    methods: &mut FxHashMap<AstNodeId, (LibraryName, bool)>,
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
    methods.remove(callee);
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
            .map(|name| Receiver::returned(name, package, ty.factories.clone()));
        let method = LibraryName::Method(Box::new(LibraryMethod {
            package: package.into(),
            name: method.into(),
            factories: ty.factories,
        }));
        methods.insert(
            *callee,
            (method, call.args.is_empty() && call.kwargs.is_empty()),
        );
        return result;
    }
    let (package, function) = cfg.full_name(call)?;
    if let Some(model) = vocab.in_package(package, function)
        && let Some(ty) = &model.returns
    {
        return Some(Receiver::returned(ty, package, Vec::new()));
    }
    let ty = format!("{package}.{function}");
    vocab.has_type(&ty).then(|| Receiver::new(ty))
}
