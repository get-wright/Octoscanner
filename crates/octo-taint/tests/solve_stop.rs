//! The cross-file solve honours the scan deadline and cancellation.

use octo_core::{
    AstNodeId, BasicBlock, BasicBlockId, ByteSpan, CallInstr, CallTarget, CallableId, EdgeKind,
    FileId, FuncId, FuncMeta, FunctionCfg, IlInstr, IlInstrKind, IlNodeId, IncompleteCode, Lval,
    OriginSpan, ProgramModel, RawSpecMatch, RuleId, Rval, RvalKind, SymbolId, TaintClauseKind,
    TempId, Terminator, VarBase,
};
use octo_taint::{
    IncrementalRuleCache, IncrementalSolveInput, InterprocOutput, LibraryModelCatalog, TaintLimits,
    solve_taint_flows_incremental, solve_taint_rule,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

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

/// One function whose loop takes seconds to settle: `v0 = src(); v1 = src(); ...; sink(v)`, then
/// `while (..) { v0 = v1; v1 = v2; ... }`, where every pass moves each source by one variable.
struct SlowLoop {
    model: ProgramModel,
    cfg: FunctionCfg,
    specs: Vec<RawSpecMatch>,
}

const SLOW_VARIABLES: u32 = 120;

impl SlowLoop {
    /// The program whose sink reads variable `sunk`.
    fn new(sunk: u32) -> Self {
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
            temp_count: 0,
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
                name: Some("slow".to_string()),
                qualified_name: Some("slow".to_string()),
                class_name: None,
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

    fn solve(&self, limits: &TaintLimits<'_>) -> InterprocOutput {
        solve_taint_rule(
            &self.model,
            &BTreeMap::from([(FuncId(0), &self.cfg)]),
            &BTreeMap::from([(FileId(0), self.specs.as_slice())]),
            &BTreeMap::from([(FileId(0), "")]),
            RuleId(0),
            &LibraryModelCatalog::empty(),
            limits,
        )
    }

    /// Solves as watch does, after edits to `dirty_files`.
    fn solve_incremental(
        &self,
        limits: &TaintLimits<'_>,
        dirty_files: &BTreeSet<FileId>,
        cache: &mut IncrementalRuleCache,
    ) -> InterprocOutput {
        let input = IncrementalSolveInput {
            model: &self.model,
            cfgs: &BTreeMap::from([(FuncId(0), &self.cfg)]),
            raw_specs_by_file: &BTreeMap::from([(FileId(0), self.specs.as_slice())]),
            file_texts: &BTreeMap::from([(FileId(0), "")]),
            rule_id: RuleId(0),
            library_models: &LibraryModelCatalog::empty(),
            limits,
            dirty_files,
            changed_span_maps: &BTreeMap::new(),
        };
        solve_taint_flows_incremental(&input, cache).0
    }
}

/// Limits under which the slow loop would run for seconds, but has to stop at once.
fn stopping_soon() -> TaintLimits<'static> {
    TaintLimits {
        max_cfg_iters: u32::MAX,
        deadline: Some(Instant::now() + Duration::from_millis(50)),
        ..TaintLimits::default()
    }
}

fn assert_cut_short(out: &InterprocOutput) {
    // The flow found before the stop is kept, but the function counts as not analyzed.
    assert_eq!(out.findings.len(), 1);
    assert!(out.summaries.is_empty(), "{:?}", out.summaries);
    let codes: Vec<IncompleteCode> = out.incomplete.iter().map(|i| i.code).collect();
    assert_eq!(codes, [IncompleteCode::ScanTimeoutExceeded]);
}

#[test]
fn a_deadline_passing_inside_a_function_stops_it() {
    assert_cut_short(&SlowLoop::new(0).solve(&stopping_soon()));
}

#[test]
fn a_function_cut_short_is_solved_again_by_the_next_revision() {
    // Few iterations keep a complete solve short.
    let limits = TaintLimits {
        max_cfg_iters: 2,
        ..TaintLimits::default()
    };
    let edited = BTreeSet::from([FileId(0)]);
    let program = SlowLoop::new(1);
    let cold = program.solve(&limits);

    // Both without an earlier result and with one of the code before the edit.
    for earlier in [None, Some(SlowLoop::new(0))] {
        let mut cache = IncrementalRuleCache::new();
        if let Some(before) = earlier {
            let out = before.solve_incremental(&limits, &edited, &mut cache);
            assert_ne!(out.findings, cold.findings);
        }
        let cut = program.solve_incremental(&stopping_soon(), &edited, &mut cache);
        assert_cut_short(&cut);
        assert_eq!(cut.findings, cold.findings);

        let next = program.solve_incremental(&limits, &BTreeSet::new(), &mut cache);
        assert_eq!(next.findings, cold.findings);
        assert_eq!(next.incomplete, cold.incomplete);
        assert_eq!(next.summaries, cold.summaries);
        assert_eq!(next.summaries.len(), 1);
    }
}
