//! The cross-file solve honours the scan deadline and cancellation.

mod allocations;
mod slow_loop;

use allocations::{allocated_by, paused_after};
use octo_core::{
    AstNodeId, BasicBlock, BasicBlockId, ByteSpan, CallInstr, CallTarget, CallableId, EdgeKind,
    FileId, FuncId, FuncMeta, FunctionCfg, IlInstr, IlInstrKind, IlNodeId, IncompleteCode, Lval,
    OriginSpan, ProgramModel, RawSpecMatch, RuleId, Rval, RvalKind, TaintClauseKind, TempId,
    Terminator, VarBase, Vocab,
};
use octo_taint::{
    IncrementalRuleCache, IncrementalSolveInput, InterprocOutput, TaintLimits,
    solve_taint_flows_incremental, solve_taint_rule,
};
use slow_loop::SlowLoop;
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

fn solve_functions(
    functions: &[&[(&str, (u32, u32))]],
    limits: &TaintLimits<'_>,
) -> InterprocOutput {
    Functions::new(functions).solve(limits)
}

struct Functions {
    model: ProgramModel,
    cfgs: Vec<FunctionCfg>,
    specs: Vec<RawSpecMatch>,
}

impl Functions {
    /// One function per list of `(callee, span)` calls. Every call after the first of its function
    /// takes the first one's result; the spans named `src` and `sink` are the rule's source and sink.
    fn new(functions: &[&[(&str, (u32, u32))]]) -> Self {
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
            });
            funcs.push(FuncMeta {
                id: FuncId(idx),
                file: FileId(0),
                callable: CallableId(idx),
                name: Some(format!("f{idx}")),
                qualified_name: Some(format!("f{idx}")),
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
        Self { model, cfgs, specs }
    }

    fn solve(&self, limits: &TaintLimits<'_>) -> InterprocOutput {
        solve_taint_rule(
            &self.model,
            &(0u32..).map(FuncId).zip(&self.cfgs).collect(),
            &BTreeMap::from([(FileId(0), self.specs.as_slice())]),
            RuleId(0),
            &Vocab::default(),
            limits,
        )
    }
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

/// Solves as watch does, after edits to `dirty_files`.
fn solve_incremental(
    program: &SlowLoop,
    limits: &TaintLimits<'_>,
    dirty_files: &BTreeSet<FileId>,
    cache: &mut IncrementalRuleCache,
) -> InterprocOutput {
    let input = IncrementalSolveInput {
        model: &program.model,
        cfgs: &BTreeMap::from([(FuncId(0), &program.cfg)]),
        raw_specs_by_file: &BTreeMap::from([(FileId(0), program.specs.as_slice())]),
        rule_id: RuleId(0),
        library_models: &Vocab::default(),
        limits,
        dirty_files,
        changed_span_maps: &BTreeMap::new(),
    };
    solve_taint_flows_incremental(&input, cache).0
}

/// Few iterations keep a complete solve short.
fn few_iterations() -> TaintLimits<'static> {
    TaintLimits {
        max_cfg_iters: 2,
        ..TaintLimits::default()
    }
}

/// Runs `solve` on what `prepare` makes, with a deadline that passes when half of the work is
/// done. Returns what is left of both.
fn cut_short<T>(
    prepare: impl Fn() -> T,
    solve: impl Fn(&mut T, &TaintLimits<'_>) -> InterprocOutput,
) -> (InterprocOutput, T) {
    let mut prepared = prepare();
    let (work, _) = allocated_by(|| solve(&mut prepared, &few_iterations()));
    // A busy machine may need more time for the first half.
    for attempt in 0..12 {
        let mut prepared = prepare();
        let deadline = Instant::now() + Duration::from_millis(20 << attempt);
        let limits = TaintLimits {
            deadline: Some(deadline),
            ..few_iterations()
        };
        if let Some(out) = paused_after(work / 2, deadline, || solve(&mut prepared, &limits)) {
            // A function that was cut short counts as not analyzed.
            assert!(out.summaries.is_empty(), "{:?}", out.summaries);
            let codes: Vec<IncompleteCode> = out.incomplete.iter().map(|i| i.code).collect();
            assert_eq!(codes, [IncompleteCode::ScanTimeoutExceeded]);
            return (out, prepared);
        }
    }
    panic!("the solve never got half of its work done");
}

#[test]
fn a_deadline_passing_inside_a_function_stops_it() {
    let program = SlowLoop::new(0);
    let (cut, ()) = cut_short(|| (), |(), limits| program.solve(limits));
    // The flow found before the stop is kept.
    assert_eq!(cut.findings.len(), 1);
}

/// One block of a generated function can take most of a scan.
#[test]
fn a_deadline_passing_inside_a_block_does_not_wait_for_its_end() {
    let mut calls = vec![("src", (5, 10))];
    calls.extend((2..1000).map(|i| ("mystery", (10 * i, 10 * i + 5))));
    calls.push(("sink", (0, 4)));
    let program = Functions::new(&[&calls]);
    assert_eq!(program.solve(&few_iterations()).findings.len(), 1);

    let (cut, ()) = cut_short(|| (), |(), limits| program.solve(limits));
    assert!(cut.findings.is_empty());
}

#[test]
fn a_function_cut_short_is_solved_again_by_the_next_revision() {
    let limits = few_iterations();
    let edited = BTreeSet::from([FileId(0)]);
    let program = SlowLoop::new(1);
    let cold = program.solve(&limits);

    // Both without an earlier result and with one of the code before the edit.
    for earlier in [None, Some(SlowLoop::new(0))] {
        let prepare = || {
            let mut cache = IncrementalRuleCache::default();
            if let Some(before) = &earlier {
                let out = solve_incremental(before, &limits, &edited, &mut cache);
                assert_ne!(out.findings, cold.findings);
            }
            cache
        };
        let (cut, mut cache) = cut_short(prepare, |cache, limits| {
            solve_incremental(&program, limits, &edited, cache)
        });
        assert_eq!(cut.findings, cold.findings);

        let next = solve_incremental(&program, &limits, &BTreeSet::new(), &mut cache);
        assert_eq!(next.findings, cold.findings);
        assert_eq!(next.incomplete, cold.incomplete);
        assert_eq!(next.summaries, cold.summaries);
        assert_eq!(next.summaries.len(), 1);
    }
}
