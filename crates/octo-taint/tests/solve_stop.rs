//! The cross-file solve honours the scan deadline and cancellation.

use octo_core::{
    AstNodeId, BasicBlock, BasicBlockId, ByteSpan, CallInstr, CallTarget, CallableId, EdgeKind,
    FileId, FuncId, FuncMeta, FunctionCfg, IlInstr, IlInstrKind, IlNodeId, IncompleteCode, Lval,
    OriginSpan, ProgramModel, RawSpecMatch, RuleId, Rval, RvalKind, TaintClauseKind, TempId,
    Terminator, VarBase,
};
use octo_taint::{InterprocOutput, LibraryModelCatalog, TaintLimits, solve_taint_rule};
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

fn orig(start: u32, end: u32) -> OriginSpan {
    OriginSpan::direct(FileId(0), ByteSpan::new(start, end))
}

/// Solves `sink(src())` in one function under `limits`.
fn solve(limits: &TaintLimits<'_>) -> InterprocOutput {
    let temp = |id: u32, start: u32, end: u32| Lval {
        base: VarBase::Temp(TempId(id)),
        offsets: vec![],
        origin_ast: None,
        origin: orig(start, end),
    };
    let call = |id: u32, name: &str, start: u32, end: u32, args: Vec<Rval>| IlInstr {
        id: IlNodeId(id),
        origin_ast: None,
        origin: orig(start, end),
        is_statement_step: true,
        is_synthetic: false,
        kind: IlInstrKind::Call(Box::new(CallInstr {
            dst: Some(temp(id, start, end)),
            callee: CallTarget::Direct {
                name: name.to_string(),
                origin_ast: None,
                origin: orig(start, end),
            },
            receiver: None,
            args,
            kwargs: vec![],
        })),
    };
    let tainted = Rval::new(None, orig(5, 10), RvalKind::Var(temp(0, 5, 10)));
    let block = |id: u32, instrs: Vec<IlInstr>| BasicBlock {
        id: BasicBlockId(id),
        instrs,
        terminator: Terminator::Return(None),
    };
    let cfg = FunctionCfg {
        callable: CallableId(0),
        file: FileId(0),
        name: Some("f".to_string()),
        origin: orig(0, 11),
        origin_ast: None,
        params: vec![],
        entry: BasicBlockId(0),
        exit: BasicBlockId(1),
        blocks: vec![
            block(
                0,
                vec![
                    call(0, "src", 5, 10, vec![]),
                    call(1, "sink", 0, 11, vec![tainted]),
                ],
            ),
            block(1, vec![]),
        ],
        edges: vec![(BasicBlockId(0), BasicBlockId(1), EdgeKind::Normal)],
        temp_count: 16,
        live_out_words: 0,
        live_out: vec![],
        indirect_call_targets: BTreeMap::new(),
        captured: BTreeMap::new(),
        chain_bases: Default::default(),
        written_through: Default::default(),
    };
    let model = ProgramModel {
        funcs: vec![FuncMeta {
            id: FuncId(0),
            file: FileId(0),
            callable: CallableId(0),
            name: Some("f".to_string()),
            qualified_name: Some("f".to_string()),
            class_name: None,
            param_count: 0,
            param_names: vec![],
            is_method: false,
            is_pointer_receiver: false,
            is_decorated: false,
            is_module: false,
            origin: orig(0, 11),
        }],
        ..ProgramModel::default()
    };
    let spec = |role, start: u32, end| RawSpecMatch {
        rule_id: RuleId(0),
        role,
        exact: true,
        ast_node: AstNodeId(start),
        match_span: ByteSpan::new(start, end),
        focus: None,
        report_span: ByteSpan::new(start, end),
    };
    let specs = [
        spec(TaintClauseKind::Source, 5, 10),
        spec(TaintClauseKind::Sink, 0, 11),
    ];
    solve_taint_rule(
        &model,
        &BTreeMap::from([(FuncId(0), &cfg)]),
        &BTreeMap::from([(FileId(0), specs.as_slice())]),
        &BTreeMap::from([(FileId(0), "sink(src())")]),
        RuleId(0),
        &LibraryModelCatalog::empty(),
        limits,
    )
}

#[test]
fn passed_deadline_stops_the_solve_and_is_recorded() {
    assert_eq!(solve(&TaintLimits::default()).findings.len(), 1);

    let out = solve(&TaintLimits {
        deadline: Some(Instant::now()),
        ..TaintLimits::default()
    });
    assert!(out.findings.is_empty());
    let codes: Vec<IncompleteCode> = out.incomplete.iter().map(|i| i.code).collect();
    assert_eq!(codes, [IncompleteCode::ScanTimeoutExceeded]);
}

#[test]
fn cancellation_stops_the_solve() {
    let cancel = AtomicBool::new(true);
    let out = solve(&TaintLimits {
        cancel: Some(&cancel),
        ..TaintLimits::default()
    });
    assert!(out.findings.is_empty());
}
