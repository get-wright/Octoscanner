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
    solve_functions(&[&[("src", (5, 10)), ("sink", (0, 11))]], limits)
}

/// Solves one function per list of `(callee, span)` calls, under `limits`. Every call after the
/// first of its function takes the first one's result; the spans named `src` and `sink` are the
/// rule's source and sink.
fn solve_functions(
    functions: &[&[(&str, (u32, u32))]],
    limits: &TaintLimits<'_>,
) -> InterprocOutput {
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
    let block = |id: u32, instrs: Vec<IlInstr>| BasicBlock {
        id: BasicBlockId(id),
        instrs,
        terminator: Terminator::Return(None),
    };
    let mut cfgs = Vec::new();
    let mut funcs = Vec::new();
    let mut specs = Vec::new();
    for (idx, calls) in (0u32..).zip(functions) {
        let mut instrs = Vec::new();
        let mut first = None;
        for (id, &(callee, (start, end))) in (0u32..).zip(*calls) {
            let args = first.iter().cloned().collect();
            instrs.push(call(id, callee, start, end, args));
            first.get_or_insert_with(|| {
                let value = RvalKind::Var(temp(id, start, end));
                Rval::new(None, orig(start, end), value)
            });
            let role = match callee {
                "src" => TaintClauseKind::Source,
                "sink" => TaintClauseKind::Sink,
                _ => continue,
            };
            specs.push(RawSpecMatch {
                rule_id: RuleId(0),
                role,
                exact: true,
                ast_node: AstNodeId(start),
                match_span: ByteSpan::new(start, end),
                focus: None,
                report_span: ByteSpan::new(start, end),
            });
        }
        let origin = orig(0, 100);
        cfgs.push(FunctionCfg {
            param_spans: Vec::new(),
            callable: CallableId(idx),
            file: FileId(0),
            name: Some(format!("f{idx}")),
            origin,
            origin_ast: None,
            params: vec![],
            entry: BasicBlockId(0),
            exit: BasicBlockId(1),
            blocks: vec![block(0, instrs), block(1, vec![])],
            edges: vec![(BasicBlockId(0), BasicBlockId(1), EdgeKind::Normal)],
            temp_count: 16,
            live_out_words: 0,
            live_out: vec![],
            indirect_call_targets: BTreeMap::new(),
            captured: BTreeMap::new(),
            chain_bases: Default::default(),
            written_through: Default::default(),
        });
        funcs.push(FuncMeta {
            id: FuncId(idx),
            file: FileId(0),
            callable: CallableId(idx),
            name: Some(format!("f{idx}")),
            qualified_name: Some(format!("f{idx}")),
            class_name: None,
            param_count: 0,
            param_names: vec![],
            is_method: false,
            is_pointer_receiver: false,
            is_decorated: false,
            is_module: false,
            origin,
        });
    }
    let model = ProgramModel {
        funcs,
        ..ProgramModel::default()
    };
    solve_taint_rule(
        &model,
        &(0u32..).map(FuncId).zip(&cfgs).collect(),
        &BTreeMap::from([(FileId(0), specs.as_slice())]),
        &BTreeMap::from([(FileId(0), "")]),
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

#[test]
fn passed_deadline_stops_the_lost_taint_pass_and_is_recorded() {
    // `f0` loses a source in an unresolved call; the only sink is in `f1`, which nothing
    // reaches, so no summary is solved and only the lost-taint pass runs.
    let functions: [&[(&str, (u32, u32))]; 2] = [
        &[("src", (5, 10)), ("mystery", (20, 30))],
        &[("sink", (40, 47))],
    ];
    let codes = |out: InterprocOutput| -> Vec<IncompleteCode> {
        out.incomplete.iter().map(|i| i.code).collect()
    };
    let reporting = TaintLimits {
        find_lost_taint: true,
        ..TaintLimits::default()
    };
    assert_eq!(
        codes(solve_functions(&functions, &reporting)),
        [IncompleteCode::UnsupportedLanguageConstruct]
    );

    let out = solve_functions(
        &functions,
        &TaintLimits {
            deadline: Some(Instant::now()),
            ..reporting
        },
    );
    assert_eq!(codes(out), [IncompleteCode::ScanTimeoutExceeded]);
}
