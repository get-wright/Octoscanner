//! A synthetic program that keeps the solver busy inside one function.

use octo_core::{
    AstNodeId, BasicBlock, BasicBlockId, ByteSpan, CallInstr, CallTarget, CallableId, EdgeKind,
    FileId, FuncId, FuncMeta, FunctionCfg, IlInstr, IlInstrKind, IlNodeId, Lval, OriginSpan,
    ProgramModel, RawSpecMatch, RuleId, Rval, RvalKind, SymbolId, TaintClauseKind, Terminator,
    Vocab,
};
use octo_taint::{InterprocOutput, TaintLimits, solve_taint_rule};
use std::collections::BTreeMap;

fn orig(start: u32, end: u32) -> OriginSpan {
    OriginSpan::direct(FileId(0), ByteSpan::new(start, end))
}

/// One function whose loop takes many passes to settle: `v0 = src(); v1 = src(); ...; sink(v)`, then
/// `while (..) { v0 = v1; v1 = v2; ... }`, where every pass moves each source by one variable.
pub struct SlowLoop {
    pub model: ProgramModel,
    pub cfg: FunctionCfg,
    pub specs: Vec<RawSpecMatch>,
}

const SLOW_VARIABLES: u32 = 300;

impl SlowLoop {
    /// The program whose sink reads variable `sunk`.
    pub fn new(sunk: u32) -> Self {
        let span = |id: u32| (10 * id, 10 * id + 5);
        let var = |sym: u32, id: u32| {
            let (start, end) = span(id);
            Lval::local(SymbolId(sym), None, orig(start, end))
        };
        let read = |sym: u32, id: u32| {
            let (start, end) = span(id);
            Rval::new(None, orig(start, end), RvalKind::Var(var(sym, id)))
        };
        let instr = |id: u32, kind: IlInstrKind| IlInstr {
            id: IlNodeId(id),
            origin_ast: None,
            origin: orig(span(id).0, span(id).1),
            is_statement_step: true,
            is_synthetic: false,
            kind,
        };
        let call = |id: u32, name: &str, dst: Option<Lval>, args: Vec<Rval>| {
            let callee = CallTarget::Direct {
                name: name.to_string(),
                origin_ast: None,
                origin: orig(span(id).0, span(id).1),
            };
            instr(
                id,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst,
                    callee,
                    receiver: None,
                    args,
                    kwargs: vec![],
                })),
            )
        };
        let spec = |role, id: u32| RawSpecMatch {
            rule_id: RuleId(0),
            role,
            exact: true,
            ast_node: AstNodeId(span(id).0),
            match_span: ByteSpan::new(span(id).0, span(id).1),
            focus: None,
            report_span: ByteSpan::new(span(id).0, span(id).1),
        };

        let sink_id = SLOW_VARIABLES;
        let mut before: Vec<IlInstr> = (0..SLOW_VARIABLES)
            .map(|v| call(v, "src", Some(var(v, v)), vec![]))
            .collect();
        before.push(call(sink_id, "sink", None, vec![read(sunk, sink_id)]));
        let body = (0..SLOW_VARIABLES)
            .map(|v| {
                let id = sink_id + 1 + v;
                let dst = var(v, id);
                let src = read((v + 1) % SLOW_VARIABLES, id);
                instr(id, IlInstrKind::Assign { dst, src })
            })
            .collect();
        let mut specs: Vec<RawSpecMatch> = (0..SLOW_VARIABLES)
            .map(|v| spec(TaintClauseKind::Source, v))
            .collect();
        specs.push(spec(TaintClauseKind::Sink, sink_id));

        let block = |id: u32, instrs, terminator| BasicBlock {
            id: BasicBlockId(id),
            instrs,
            terminator,
        };
        let (entry, header, looped, exit) = (0, 1, 2, 3);
        let branch = Terminator::Branch {
            cond: Box::new(Rval::new(None, orig(0, 1), RvalKind::Literal)),
            then_bb: BasicBlockId(looped),
            else_bb: BasicBlockId(exit),
        };
        let edge = |from, to, kind| (BasicBlockId(from), BasicBlockId(to), kind);
        let origin = orig(0, 10_000);
        let cfg = FunctionCfg {
            param_spans: Vec::new(),
            callable: CallableId(0),
            file: FileId(0),
            name: Some("slow".to_string()),
            origin,
            origin_ast: None,
            params: vec![],
            entry: BasicBlockId(entry),
            exit: BasicBlockId(exit),
            blocks: vec![
                block(entry, before, Terminator::Goto(BasicBlockId(header))),
                block(header, vec![], branch),
                block(looped, body, Terminator::Goto(BasicBlockId(header))),
                block(exit, vec![], Terminator::Return(None)),
            ],
            edges: vec![
                edge(entry, header, EdgeKind::Normal),
                edge(header, looped, EdgeKind::BranchTrue),
                edge(looped, header, EdgeKind::Normal),
                edge(header, exit, EdgeKind::BranchFalse),
            ],
            live_out_words: 0,
            live_out: vec![],
            indirect_call_targets: BTreeMap::new(),
            full_names: Default::default(),
            one_value_calls: Default::default(),
            unfollowed: BTreeMap::new(),
            nesting: Default::default(),
            unreached: Vec::new(),
            chain_bases: Default::default(),
            indexes: Default::default(),
            staged: Default::default(),
            changed_since_base: Default::default(),
            second_names: Default::default(),
            pointees: Default::default(),
            written_deeper: Default::default(),
            address_args: Default::default(),
            whole_args: Default::default(),
            imported_receivers: Default::default(),
            written_through: Default::default(),
        };
        let model = ProgramModel {
            funcs: vec![FuncMeta {
                id: FuncId(0),
                file: FileId(0),
                callable: CallableId(0),
                name: Some("slow".to_string()),
                qualified_name: Some("slow".to_string()),
                param_count: 0,
                param_names: vec![],
                is_method: false,
                is_pointer_receiver: false,
                is_decorated: false,
                is_module: false,
                origin,
            }],
            local_to_func: BTreeMap::from([((FileId(0), CallableId(0)), FuncId(0))]),
            ..ProgramModel::default()
        };
        Self { model, cfg, specs }
    }

    pub fn solve(&self, limits: &TaintLimits<'_>) -> InterprocOutput {
        solve_taint_rule(
            &self.model,
            &BTreeMap::from([(FuncId(0), &self.cfg)]),
            &BTreeMap::from([(FileId(0), self.specs.as_slice())]),
            RuleId(0),
            &Vocab::default(),
            limits,
        )
    }
}
