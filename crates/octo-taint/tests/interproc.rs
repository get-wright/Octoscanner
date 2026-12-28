//! Parser-free unit tests at `octo-taint`'s interprocedural interface.

mod allocations;

use allocations::{allocated_by, held_by};
use octo_core::{
    BasicBlock, BasicBlockId, ByteSpan, CallGraph, CallInstr, CallResolution, CallSiteKey,
    CallSiteMeta, CallTarget, CallableId, EdgeKind, FileId, FuncId, FuncMeta, FunctionCfg, IlInstr,
    IlInstrKind, IlNodeId, IncompleteCode, Lval, LvalOffset, OriginSpan, ProgramModel,
    RawSpecMatch, RuleId, Rval, RvalKind, SelfArg, SymbolId, TaintClauseKind, TempId, Terminator,
    VarBase, Vocab,
};
use octo_taint::{
    AccessPath, IncrementalRuleCache, IncrementalSolveInput, InterprocOutput, TaintLimits,
    compute_tarjan_sccs, solve_taint_flows_incremental, solve_taint_rule,
};
use std::collections::{BTreeMap, BTreeSet};

fn orig(file: u32, start: u32, end: u32) -> OriginSpan {
    OriginSpan::direct(FileId(file), ByteSpan::new(start, end))
}

fn func_meta(id: u32, file: u32, callable: u32, name: &str, params: usize) -> FuncMeta {
    FuncMeta {
        id: FuncId(id),
        file: FileId(file),
        callable: CallableId(callable),
        name: Some(name.to_string()),
        qualified_name: Some(name.to_string()),
        param_count: params,
        param_names: (0..params).map(|i| format!("p{i}")).collect(),
        is_method: false,
        is_pointer_receiver: false,
        is_decorated: false,
        is_module: false,
        origin: orig(file, 0, 100),
    }
}

fn instr(id: u32, file: u32, start: u32, end: u32, kind: IlInstrKind) -> IlInstr {
    IlInstr {
        id: IlNodeId(id),
        origin_ast: None,
        origin: orig(file, start, end),
        is_statement_step: true,
        is_synthetic: false,
        kind,
    }
}

fn mk_cfg(
    file: u32,
    callable: u32,
    name: &str,
    params: Vec<u32>,
    instrs: Vec<IlInstr>,
    ret: Option<Rval>,
    span: (u32, u32),
) -> FunctionCfg {
    let bb0 = BasicBlock {
        id: BasicBlockId(0),
        instrs,
        terminator: Terminator::Return(ret.map(Box::new)),
    };
    let bb1 = BasicBlock {
        id: BasicBlockId(1),
        instrs: Vec::new(),
        terminator: Terminator::Return(None),
    };
    FunctionCfg {
        param_spans: Vec::new(),
        callable: CallableId(callable),
        file: FileId(file),
        name: Some(name.to_string()),
        origin: orig(file, span.0, span.1),
        params: params.into_iter().map(SymbolId).collect(),
        entry: BasicBlockId(0),
        exit: BasicBlockId(1),
        blocks: vec![bb0, bb1],
        edges: vec![(BasicBlockId(0), BasicBlockId(1), EdgeKind::Normal)],
        live_out_words: 0,
        live_out: Vec::new(),
        indirect_call_targets: BTreeMap::new(),
        full_names: Default::default(),
        one_value_calls: Default::default(),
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
        unfollowed: Default::default(),
        nesting: Default::default(),
        unreached: Vec::new(),
        origin_ast: None,
    }
}

fn spec(rule: u32, role: TaintClauseKind, exact: bool, start: u32, end: u32) -> RawSpecMatch {
    let sp = ByteSpan::new(start, end);
    RawSpecMatch {
        rule_id: RuleId(rule),
        role,
        exact,
        ast_node: octo_core::AstNodeId(start),
        match_span: sp,
        focus: None,
        report_span: sp,
    }
}

fn var_rv(sym: u32, file: u32, start: u32, end: u32, offsets: Vec<LvalOffset>) -> Rval {
    Rval::new(
        None,
        orig(file, start, end),
        RvalKind::Var(Lval {
            base: VarBase::Local(SymbolId(sym)),
            offsets,
            origin_ast: None,
            origin: orig(file, start, end),
        }),
    )
}

#[test]
fn context_sensitivity_does_not_poison_clean_call() {
    // f0: id(p0) { return p0 }
    // f1: caller() { a = src(); b = id(a); sink(b); c = "ok"; d = id(c); sink(d); }
    let f_id = mk_cfg(
        0,
        0,
        "id",
        vec![0],
        vec![],
        Some(var_rv(0, 0, 10, 12, vec![])),
        (0, 20),
    );
    let f_caller = mk_cfg(
        1,
        0,
        "caller",
        vec![],
        vec![
            instr(
                0,
                1,
                0,
                5,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: Some(Lval::local(SymbolId(0), None, orig(1, 0, 5))),
                    callee: CallTarget::Direct {
                        name: "src".into(),
                        origin_ast: None,
                        origin: orig(1, 0, 3),
                    },
                    receiver: None,
                    args: vec![],
                    kwargs: vec![],
                })),
            ),
            instr(
                1,
                1,
                10,
                15,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: Some(Lval::local(SymbolId(1), None, orig(1, 10, 15))),
                    callee: CallTarget::Direct {
                        name: "id".into(),
                        origin_ast: None,
                        origin: orig(1, 10, 12),
                    },
                    receiver: None,
                    args: vec![var_rv(0, 1, 13, 14, vec![])],
                    kwargs: vec![],
                })),
            ),
            instr(
                2,
                1,
                20,
                27,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: None,
                    callee: CallTarget::Direct {
                        name: "sink".into(),
                        origin_ast: None,
                        origin: orig(1, 20, 24),
                    },
                    receiver: None,
                    args: vec![var_rv(1, 1, 25, 26, vec![])],
                    kwargs: vec![],
                })),
            ),
            instr(
                3,
                1,
                30,
                35,
                IlInstrKind::Assign {
                    dst: Lval::local(SymbolId(2), None, orig(1, 30, 31)),
                    src: Rval::new(None, orig(1, 32, 35), RvalKind::Literal),
                },
            ),
            instr(
                4,
                1,
                40,
                45,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: Some(Lval::local(SymbolId(3), None, orig(1, 40, 45))),
                    callee: CallTarget::Direct {
                        name: "id".into(),
                        origin_ast: None,
                        origin: orig(1, 40, 42),
                    },
                    receiver: None,
                    args: vec![var_rv(2, 1, 43, 44, vec![])],
                    kwargs: vec![],
                })),
            ),
            instr(
                5,
                1,
                50,
                57,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: None,
                    callee: CallTarget::Direct {
                        name: "sink".into(),
                        origin_ast: None,
                        origin: orig(1, 50, 54),
                    },
                    receiver: None,
                    args: vec![var_rv(3, 1, 55, 56, vec![])],
                    kwargs: vec![],
                })),
            ),
        ],
        None,
        (0, 80),
    );

    let mut cg = CallGraph::new();
    cg.insert_site(
        CallSiteKey::new(FileId(1), CallableId(0), IlNodeId(1)),
        CallSiteMeta {
            caller: FuncId(1),
            resolution: CallResolution::Resolved(vec![FuncId(0)]),
            self_args: SelfArg::None.into(),
        },
    );
    cg.insert_site(
        CallSiteKey::new(FileId(1), CallableId(0), IlNodeId(4)),
        CallSiteMeta {
            caller: FuncId(1),
            resolution: CallResolution::Resolved(vec![FuncId(0)]),
            self_args: SelfArg::None.into(),
        },
    );
    let model = ProgramModel {
        funcs: vec![func_meta(0, 0, 0, "id", 1), func_meta(1, 1, 0, "caller", 0)],
        call_graph: cg,
        ..ProgramModel::default()
    };
    let cfgs = BTreeMap::from([(FuncId(0), &f_id), (FuncId(1), &f_caller)]);
    let specs_f1 = vec![
        spec(0, TaintClauseKind::Source, true, 0, 5),
        spec(0, TaintClauseKind::Sink, true, 20, 27),
        spec(0, TaintClauseKind::Sink, true, 50, 57),
    ];
    let raw_specs = BTreeMap::from([(FileId(1), specs_f1.as_slice())]);

    let out = solve_taint_rule(
        &model,
        &cfgs,
        &raw_specs,
        RuleId(0),
        &Vocab::default(),
        &TaintLimits::default(),
    );
    assert_eq!(out.findings.len(), 1);
    assert_eq!(out.findings[0].sink_span, ByteSpan::new(20, 27));
    assert_eq!(out.summaries[&FuncId(0)].param_to_return.len(), 1);
    assert!(out.incomplete.is_empty());
}

#[test]
fn field_sensitivity_and_receiver_mutation_across_calls() {
    // f0: get_body(r) { return r.body }
    // f1: set_data(o, v) { o.data = v }
    // f2: caller() { req.body = src(); a = get_body(req); sink(a); set_data(out, src()); sink(out.data); sink(out.safe); }
    let f_get_body = mk_cfg(
        0,
        0,
        "get_body",
        vec![0],
        vec![],
        Some(var_rv(0, 0, 10, 16, vec![LvalOffset::Field("body".into())])),
        (0, 20),
    );
    let f_set_data = mk_cfg(
        0,
        1,
        "set_data",
        vec![0, 1],
        vec![instr(
            0,
            0,
            30,
            40,
            IlInstrKind::Assign {
                dst: Lval {
                    base: VarBase::Local(SymbolId(0)),
                    offsets: vec![LvalOffset::Field("data".into())],
                    origin_ast: None,
                    origin: orig(0, 30, 36),
                },
                src: var_rv(1, 0, 39, 40, vec![]),
            },
        )],
        None,
        (25, 45),
    );
    let f_caller = mk_cfg(
        1,
        0,
        "caller",
        vec![],
        vec![
            instr(
                0,
                1,
                0,
                5,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: Some(Lval::temp(TempId(0), None, orig(1, 0, 5))),
                    callee: CallTarget::Direct {
                        name: "src".into(),
                        origin_ast: None,
                        origin: orig(1, 0, 3),
                    },
                    receiver: None,
                    args: vec![],
                    kwargs: vec![],
                })),
            ),
            instr(
                1,
                1,
                6,
                15,
                IlInstrKind::Assign {
                    dst: Lval {
                        base: VarBase::Local(SymbolId(0)),
                        offsets: vec![LvalOffset::Field("body".into())],
                        origin_ast: None,
                        origin: orig(1, 6, 14),
                    },
                    src: Rval::new(
                        None,
                        orig(1, 0, 5),
                        RvalKind::Var(Lval::temp(TempId(0), None, orig(1, 0, 5))),
                    ),
                },
            ),
            // get_body(req) -> a
            instr(
                2,
                1,
                20,
                33,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: Some(Lval::local(SymbolId(1), None, orig(1, 20, 33))),
                    callee: CallTarget::Direct {
                        name: "get_body".into(),
                        origin_ast: None,
                        origin: orig(1, 20, 28),
                    },
                    receiver: None,
                    args: vec![var_rv(0, 1, 29, 32, vec![])],
                    kwargs: vec![],
                })),
            ),
            instr(
                3,
                1,
                35,
                42,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: None,
                    callee: CallTarget::Direct {
                        name: "sink".into(),
                        origin_ast: None,
                        origin: orig(1, 35, 39),
                    },
                    receiver: None,
                    args: vec![var_rv(1, 1, 40, 41, vec![])],
                    kwargs: vec![],
                })),
            ),
            // set_data(out, src())
            instr(
                4,
                1,
                45,
                60,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: None,
                    callee: CallTarget::Direct {
                        name: "set_data".into(),
                        origin_ast: None,
                        origin: orig(1, 45, 53),
                    },
                    receiver: None,
                    args: vec![
                        var_rv(2, 1, 54, 57, vec![]),
                        Rval::new(
                            None,
                            orig(1, 0, 5),
                            RvalKind::Var(Lval::temp(TempId(0), None, orig(1, 0, 5))),
                        ),
                    ],
                    kwargs: vec![],
                })),
            ),
            // sink(out.data) -> HIT
            instr(
                5,
                1,
                65,
                79,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: None,
                    callee: CallTarget::Direct {
                        name: "sink".into(),
                        origin_ast: None,
                        origin: orig(1, 65, 69),
                    },
                    receiver: None,
                    args: vec![var_rv(2, 1, 70, 78, vec![LvalOffset::Field("data".into())])],
                    kwargs: vec![],
                })),
            ),
            // sink(out.safe) -> CLEAN
            instr(
                6,
                1,
                80,
                94,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: None,
                    callee: CallTarget::Direct {
                        name: "sink".into(),
                        origin_ast: None,
                        origin: orig(1, 80, 84),
                    },
                    receiver: None,
                    args: vec![var_rv(2, 1, 85, 93, vec![LvalOffset::Field("safe".into())])],
                    kwargs: vec![],
                })),
            ),
        ],
        None,
        (0, 100),
    );

    let mut cg = CallGraph::new();
    cg.insert_site(
        CallSiteKey::new(FileId(1), CallableId(0), IlNodeId(2)),
        CallSiteMeta {
            caller: FuncId(2),
            resolution: CallResolution::Resolved(vec![FuncId(0)]),
            self_args: SelfArg::None.into(),
        },
    );
    cg.insert_site(
        CallSiteKey::new(FileId(1), CallableId(0), IlNodeId(4)),
        CallSiteMeta {
            caller: FuncId(2),
            resolution: CallResolution::Resolved(vec![FuncId(1)]),
            self_args: SelfArg::None.into(),
        },
    );
    let model = ProgramModel {
        funcs: vec![
            func_meta(0, 0, 0, "get_body", 1),
            func_meta(1, 0, 1, "set_data", 2),
            func_meta(2, 1, 0, "caller", 0),
        ],
        call_graph: cg,
        ..ProgramModel::default()
    };
    let cfgs = BTreeMap::from([
        (FuncId(0), &f_get_body),
        (FuncId(1), &f_set_data),
        (FuncId(2), &f_caller),
    ]);
    let specs_f1 = vec![
        spec(0, TaintClauseKind::Source, true, 0, 5),
        spec(0, TaintClauseKind::Sink, true, 35, 42),
        spec(0, TaintClauseKind::Sink, true, 65, 79),
        spec(0, TaintClauseKind::Sink, true, 80, 94),
    ];
    let raw_specs = BTreeMap::from([(FileId(1), specs_f1.as_slice())]);

    let out = solve_taint_rule(
        &model,
        &cfgs,
        &raw_specs,
        RuleId(0),
        &Vocab::default(),
        &TaintLimits::default(),
    );
    let sinks: Vec<ByteSpan> = out.findings.iter().map(|f| f.sink_span).collect();
    assert_eq!(sinks, vec![ByteSpan::new(35, 42), ByteSpan::new(65, 79)]);
    assert!(
        out.summaries[&FuncId(1)]
            .param_to_param_mutation
            .contains_key(&AccessPath::new(0, vec![LvalOffset::Field("data".into())]))
    );
}

#[test]
fn cross_file_sanitization_and_polymorphic_may_taint() {
    // f0: safe_clean(x) { y = sanitize(x); return y }
    // f1: tainted_id(x) { return x }
    // f2: caller() { s = src(); c = safe_clean(s); sink(c); p = poly(s); sink(p); }
    let f_clean = mk_cfg(
        0,
        0,
        "safe_clean",
        vec![0],
        vec![instr(
            0,
            0,
            10,
            21,
            IlInstrKind::Call(Box::new(CallInstr {
                dst: Some(Lval::local(SymbolId(1), None, orig(0, 10, 21))),
                callee: CallTarget::Direct {
                    name: "sanitize".into(),
                    origin_ast: None,
                    origin: orig(0, 10, 18),
                },
                receiver: None,
                args: vec![var_rv(0, 0, 19, 20, vec![])],
                kwargs: vec![],
            })),
        )],
        Some(var_rv(1, 0, 25, 26, vec![])),
        (0, 30),
    );
    let f_tainted = mk_cfg(
        1,
        0,
        "tainted_id",
        vec![0],
        vec![],
        Some(var_rv(0, 1, 10, 11, vec![])),
        (0, 20),
    );
    let f_caller = mk_cfg(
        2,
        0,
        "caller",
        vec![],
        vec![
            instr(
                0,
                2,
                0,
                5,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: Some(Lval::local(SymbolId(0), None, orig(2, 0, 5))),
                    callee: CallTarget::Direct {
                        name: "src".into(),
                        origin_ast: None,
                        origin: orig(2, 0, 3),
                    },
                    receiver: None,
                    args: vec![],
                    kwargs: vec![],
                })),
            ),
            instr(
                1,
                2,
                10,
                23,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: Some(Lval::local(SymbolId(1), None, orig(2, 10, 23))),
                    callee: CallTarget::Direct {
                        name: "safe_clean".into(),
                        origin_ast: None,
                        origin: orig(2, 10, 20),
                    },
                    receiver: None,
                    args: vec![var_rv(0, 2, 21, 22, vec![])],
                    kwargs: vec![],
                })),
            ),
            instr(
                2,
                2,
                25,
                32,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: None,
                    callee: CallTarget::Direct {
                        name: "sink".into(),
                        origin_ast: None,
                        origin: orig(2, 25, 29),
                    },
                    receiver: None,
                    args: vec![var_rv(1, 2, 30, 31, vec![])],
                    kwargs: vec![],
                })),
            ),
            instr(
                3,
                2,
                40,
                47,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: Some(Lval::local(SymbolId(2), None, orig(2, 40, 47))),
                    callee: CallTarget::Direct {
                        name: "poly".into(),
                        origin_ast: None,
                        origin: orig(2, 40, 44),
                    },
                    receiver: None,
                    args: vec![var_rv(0, 2, 45, 46, vec![])],
                    kwargs: vec![],
                })),
            ),
            instr(
                4,
                2,
                50,
                57,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: None,
                    callee: CallTarget::Direct {
                        name: "sink".into(),
                        origin_ast: None,
                        origin: orig(2, 50, 54),
                    },
                    receiver: None,
                    args: vec![var_rv(2, 2, 55, 56, vec![])],
                    kwargs: vec![],
                })),
            ),
        ],
        None,
        (0, 60),
    );

    let mut cg = CallGraph::new();
    cg.insert_site(
        CallSiteKey::new(FileId(2), CallableId(0), IlNodeId(1)),
        CallSiteMeta {
            caller: FuncId(2),
            resolution: CallResolution::Resolved(vec![FuncId(0)]),
            self_args: SelfArg::None.into(),
        },
    );
    cg.insert_site(
        CallSiteKey::new(FileId(2), CallableId(0), IlNodeId(3)),
        CallSiteMeta {
            caller: FuncId(2),
            resolution: CallResolution::PolymorphicMayTaint(vec![FuncId(0), FuncId(1)]),
            self_args: SelfArg::None.into(),
        },
    );
    let model = ProgramModel {
        funcs: vec![
            func_meta(0, 0, 0, "safe_clean", 1),
            func_meta(1, 1, 0, "tainted_id", 1),
            func_meta(2, 2, 0, "caller", 0),
        ],
        call_graph: cg,
        ..ProgramModel::default()
    };
    let cfgs = BTreeMap::from([
        (FuncId(0), &f_clean),
        (FuncId(1), &f_tainted),
        (FuncId(2), &f_caller),
    ]);
    let specs_f0 = vec![spec(0, TaintClauseKind::Sanitizer, true, 10, 21)];
    let specs_f2 = vec![
        spec(0, TaintClauseKind::Source, true, 0, 5),
        spec(0, TaintClauseKind::Sink, true, 25, 32),
        spec(0, TaintClauseKind::Sink, true, 50, 57),
    ];
    let raw_specs = BTreeMap::from([
        (FileId(0), specs_f0.as_slice()),
        (FileId(2), specs_f2.as_slice()),
    ]);

    let out = solve_taint_rule(
        &model,
        &cfgs,
        &raw_specs,
        RuleId(0),
        &Vocab::default(),
        &TaintLimits::default(),
    );
    assert!(out.summaries[&FuncId(0)].is_empty());
    // safe_clean(s) -> CLEAN; poly(s) joining [safe_clean, tainted_id] -> TAINTED!
    assert_eq!(out.findings.len(), 1);
    assert_eq!(out.findings[0].sink_span, ByteSpan::new(50, 57));
}

#[test]
fn tarjan_scc_mutual_recursion_converges_and_reports_bound_exhaustion() {
    // Mutual recursion: a(x) -> b(x); b(x) -> c(x); c(x) -> a(x) | return x
    let f_a = mk_cfg(
        0,
        0,
        "a",
        vec![0],
        vec![instr(
            0,
            0,
            5,
            9,
            IlInstrKind::Call(Box::new(CallInstr {
                dst: Some(Lval::local(SymbolId(1), None, orig(0, 5, 9))),
                callee: CallTarget::Direct {
                    name: "b".into(),
                    origin_ast: None,
                    origin: orig(0, 5, 6),
                },
                receiver: None,
                args: vec![var_rv(0, 0, 7, 8, vec![])],
                kwargs: vec![],
            })),
        )],
        Some(var_rv(1, 0, 12, 13, vec![])),
        (0, 20),
    );
    let f_b = mk_cfg(
        1,
        0,
        "b",
        vec![0],
        vec![instr(
            0,
            1,
            5,
            9,
            IlInstrKind::Call(Box::new(CallInstr {
                dst: Some(Lval::local(SymbolId(1), None, orig(1, 5, 9))),
                callee: CallTarget::Direct {
                    name: "c".into(),
                    origin_ast: None,
                    origin: orig(1, 5, 6),
                },
                receiver: None,
                args: vec![var_rv(0, 1, 7, 8, vec![])],
                kwargs: vec![],
            })),
        )],
        Some(var_rv(1, 1, 12, 13, vec![])),
        (0, 20),
    );
    let f_c = mk_cfg(
        2,
        0,
        "c",
        vec![0],
        vec![instr(
            0,
            2,
            5,
            9,
            IlInstrKind::Call(Box::new(CallInstr {
                dst: Some(Lval::local(SymbolId(1), None, orig(2, 5, 9))),
                callee: CallTarget::Direct {
                    name: "a".into(),
                    origin_ast: None,
                    origin: orig(2, 5, 6),
                },
                receiver: None,
                args: vec![var_rv(0, 2, 7, 8, vec![])],
                kwargs: vec![],
            })),
        )],
        Some(var_rv(0, 2, 12, 13, vec![])),
        (0, 20),
    );

    let mut cg = CallGraph::new();
    cg.insert_site(
        CallSiteKey::new(FileId(0), CallableId(0), IlNodeId(0)),
        CallSiteMeta {
            caller: FuncId(0),
            resolution: CallResolution::Resolved(vec![FuncId(1)]),
            self_args: SelfArg::None.into(),
        },
    );
    cg.insert_site(
        CallSiteKey::new(FileId(1), CallableId(0), IlNodeId(0)),
        CallSiteMeta {
            caller: FuncId(1),
            resolution: CallResolution::Resolved(vec![FuncId(2)]),
            self_args: SelfArg::None.into(),
        },
    );
    cg.insert_site(
        CallSiteKey::new(FileId(2), CallableId(0), IlNodeId(0)),
        CallSiteMeta {
            caller: FuncId(2),
            resolution: CallResolution::Resolved(vec![FuncId(0)]),
            self_args: SelfArg::None.into(),
        },
    );
    let model = ProgramModel {
        funcs: vec![
            func_meta(0, 0, 0, "a", 1),
            func_meta(1, 1, 0, "b", 1),
            func_meta(2, 2, 0, "c", 1),
        ],
        call_graph: cg,
        ..ProgramModel::default()
    };
    let sccs = compute_tarjan_sccs(&model);
    assert_eq!(sccs, vec![vec![FuncId(0), FuncId(1), FuncId(2)]]);

    let cfgs = BTreeMap::from([(FuncId(0), &f_a), (FuncId(1), &f_b), (FuncId(2), &f_c)]);
    let raw_specs = BTreeMap::new();

    let ok = solve_taint_rule(
        &model,
        &cfgs,
        &raw_specs,
        RuleId(0),
        &Vocab::default(),
        &TaintLimits::default(),
    );
    assert!(ok.incomplete.is_empty());
    for fid in [FuncId(0), FuncId(1), FuncId(2)] {
        assert!(ok.summaries[&fid].param_to_return.contains_key(&vec![]));
    }

    // Forced `max_scc_rounds: 1` emits SccFixpointBudgetExceeded while retaining discovered summaries.
    let tight = TaintLimits {
        max_scc_rounds: 1,
        ..TaintLimits::default()
    };
    let exhausted = solve_taint_rule(
        &model,
        &cfgs,
        &raw_specs,
        RuleId(0),
        &Vocab::default(),
        &tight,
    );
    assert!(
        exhausted
            .incomplete
            .iter()
            .any(|k| k.code == IncompleteCode::SccFixpointBudgetExceeded)
    );
    assert!(
        exhausted.summaries[&FuncId(2)]
            .param_to_return
            .contains_key(&vec![])
    );
}

#[test]
fn function_summary_is_span_decoupled_for_adr_0005_early_cutoff() {
    let f1 = mk_cfg(
        0,
        0,
        "id",
        vec![0],
        vec![],
        Some(var_rv(0, 0, 10, 11, vec![])),
        (0, 20),
    );
    let f2 = mk_cfg(
        0,
        0,
        "id",
        vec![0],
        vec![],
        Some(var_rv(0, 0, 250, 251, vec![])),
        (200, 300),
    );
    let m1 = ProgramModel {
        funcs: vec![func_meta(0, 0, 0, "id", 1)],
        ..ProgramModel::default()
    };
    let m2 = ProgramModel {
        funcs: vec![FuncMeta {
            origin: orig(0, 200, 300),
            ..func_meta(0, 0, 0, "id", 1)
        }],
        ..ProgramModel::default()
    };
    let o1 = solve_taint_rule(
        &m1,
        &BTreeMap::from([(FuncId(0), &f1)]),
        &BTreeMap::new(),
        RuleId(0),
        &Vocab::default(),
        &TaintLimits::default(),
    );
    let o2 = solve_taint_rule(
        &m2,
        &BTreeMap::from([(FuncId(0), &f2)]),
        &BTreeMap::new(),
        RuleId(0),
        &Vocab::default(),
        &TaintLimits::default(),
    );
    assert_eq!(o1.summaries[&FuncId(0)], o2.summaries[&FuncId(0)]);
}

#[test]
fn whitespace_shift_with_multiple_internal_sources_preserves_summary_and_early_cutoff() {
    let build_pair = |shift: u32| {
        // Callee `multi_src()` returns a tuple/container combining two distinct internal sources.
        let s1_start = 10 + shift;
        let s1_end = 16 + shift;
        let s2_start = 30 + shift;
        let s2_end = 36 + shift;
        let f_callee = mk_cfg(
            0,
            0,
            "multi_src",
            vec![],
            vec![
                instr(
                    0,
                    0,
                    s1_start,
                    s1_end,
                    IlInstrKind::Call(Box::new(CallInstr {
                        dst: Some(Lval::local(SymbolId(0), None, orig(0, s1_start, s1_end))),
                        callee: CallTarget::Direct {
                            name: "src_a".into(),
                            origin_ast: None,
                            origin: orig(0, s1_start, s1_end),
                        },
                        receiver: None,
                        args: vec![],
                        kwargs: vec![],
                    })),
                ),
                instr(
                    1,
                    0,
                    s2_start,
                    s2_end,
                    IlInstrKind::Call(Box::new(CallInstr {
                        dst: Some(Lval::local(SymbolId(1), None, orig(0, s2_start, s2_end))),
                        callee: CallTarget::Direct {
                            name: "src_b".into(),
                            origin_ast: None,
                            origin: orig(0, s2_start, s2_end),
                        },
                        receiver: None,
                        args: vec![],
                        kwargs: vec![],
                    })),
                ),
            ],
            Some(Rval::new(
                None,
                orig(0, 40 + shift, 50 + shift),
                RvalKind::Container(vec![
                    var_rv(0, 0, 41 + shift, 43 + shift, vec![]),
                    var_rv(1, 0, 45 + shift, 47 + shift, vec![]),
                ]),
            )),
            (shift, 60 + shift),
        );
        let f_caller = mk_cfg(
            1,
            0,
            "caller",
            vec![],
            vec![
                instr(
                    0,
                    1,
                    10,
                    22,
                    IlInstrKind::Call(Box::new(CallInstr {
                        dst: Some(Lval::local(SymbolId(0), None, orig(1, 10, 22))),
                        callee: CallTarget::Direct {
                            name: "multi_src".into(),
                            origin_ast: None,
                            origin: orig(1, 10, 19),
                        },
                        receiver: None,
                        args: vec![],
                        kwargs: vec![],
                    })),
                ),
                instr(
                    1,
                    1,
                    30,
                    40,
                    IlInstrKind::Call(Box::new(CallInstr {
                        dst: None,
                        callee: CallTarget::Direct {
                            name: "sink".into(),
                            origin_ast: None,
                            origin: orig(1, 30, 34),
                        },
                        receiver: None,
                        args: vec![var_rv(0, 1, 35, 39, vec![])],
                        kwargs: vec![],
                    })),
                ),
            ],
            None,
            (0, 50),
        );

        let mut cg = CallGraph::new();
        cg.insert_site(
            CallSiteKey::new(FileId(1), CallableId(0), IlNodeId(0)),
            CallSiteMeta {
                caller: FuncId(1),
                resolution: CallResolution::Resolved(vec![FuncId(0)]),
                self_args: SelfArg::None.into(),
            },
        );
        let model = ProgramModel {
            funcs: vec![
                FuncMeta {
                    origin: orig(0, shift, 60 + shift),
                    ..func_meta(0, 0, 0, "multi_src", 0)
                },
                func_meta(1, 1, 0, "caller", 0),
            ],
            local_to_func: BTreeMap::from([
                ((FileId(0), CallableId(0)), FuncId(0)),
                ((FileId(1), CallableId(0)), FuncId(1)),
            ]),
            call_graph: cg,
            ..ProgramModel::default()
        };
        let specs0 = vec![
            spec(0, TaintClauseKind::Source, true, s1_start, s1_end),
            spec(0, TaintClauseKind::Source, true, s2_start, s2_end),
        ];
        let specs1 = vec![spec(0, TaintClauseKind::Sink, true, 30, 40)];
        let sm = octo_taint::FileSpanMap::from_file_cfgs(&octo_core::FileCfgs {
            symbols: octo_core::FileSymbols::default(),
            cfgs: vec![f_callee.clone()],
            incomplete: vec![],
        });
        (model, f_callee, f_caller, specs0, specs1, sm)
    };

    let (m1, c1, k1, s0_1, s1_1, sm1) = build_pair(0);
    let (m2, c2, k2, s0_2, s1_2, sm2) = build_pair(200);
    let mut cache = IncrementalRuleCache::default();
    let lib = Vocab::default();
    let limits = TaintLimits::default();

    let (out1, _) = solve_taint_flows_incremental(
        &IncrementalSolveInput {
            model: &m1,
            cfgs: &BTreeMap::from([(FuncId(0), &c1), (FuncId(1), &k1)]),
            raw_specs_by_file: &BTreeMap::from([
                (FileId(0), s0_1.as_slice()),
                (FileId(1), s1_1.as_slice()),
            ]),
            rule_id: RuleId(0),
            library_models: &lib,
            limits: &limits,
            dirty_files: &std::collections::BTreeSet::from([FileId(0), FileId(1)]),
            changed_span_maps: &BTreeMap::new(),
        },
        &mut cache,
    );
    assert_eq!(
        out1.summaries[&FuncId(0)].internal_source_to_return.len(),
        2
    );

    let (out2, stats2) = solve_taint_flows_incremental(
        &IncrementalSolveInput {
            model: &m2,
            cfgs: &BTreeMap::from([(FuncId(0), &c2), (FuncId(1), &k2)]),
            raw_specs_by_file: &BTreeMap::from([
                (FileId(0), s0_2.as_slice()),
                (FileId(1), s1_2.as_slice()),
            ]),
            rule_id: RuleId(0),
            library_models: &lib,
            limits: &limits,
            dirty_files: &std::collections::BTreeSet::from([FileId(0)]),
            changed_span_maps: &BTreeMap::from([(FileId(0), (&sm1, &sm2))]),
        },
        &mut cache,
    );
    assert_eq!(
        out1.summaries[&FuncId(0)],
        out2.summaries[&FuncId(0)],
        "canonical source IDs must stay identical after whitespace shift"
    );
    assert!(
        stats2.early_cutoffs >= 1,
        "expected Early Cutoff #2 hit on caller after whitespace shift, got {stats2:?}"
    );
    assert!(
        stats2.spans_rematerialized > 0,
        "expected span rematerialization without re-solving caller, got {stats2:?}"
    );
    assert_eq!(out2.findings.len(), out1.findings.len());
}

#[test]
fn enforces_polymorphic_shape_depth_and_trace_hop_bounds() {
    // 3 polymorphic callees with max_polymorphic_targets = 2.
    let f_t1 = mk_cfg(
        0,
        0,
        "t1",
        vec![0],
        vec![],
        Some(var_rv(0, 0, 0, 1, vec![])),
        (0, 5),
    );
    let f_t2 = mk_cfg(
        0,
        1,
        "t2",
        vec![0],
        vec![],
        Some(var_rv(0, 0, 0, 1, vec![])),
        (6, 10),
    );
    let f_t3 = mk_cfg(
        0,
        2,
        "t3",
        vec![0],
        vec![],
        Some(var_rv(0, 0, 0, 1, vec![])),
        (11, 15),
    );
    let f_caller = mk_cfg(
        1,
        0,
        "caller",
        vec![],
        vec![
            instr(
                0,
                1,
                0,
                5,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: Some(Lval::local(SymbolId(0), None, orig(1, 0, 5))),
                    callee: CallTarget::Direct {
                        name: "src".into(),
                        origin_ast: None,
                        origin: orig(1, 0, 3),
                    },
                    receiver: None,
                    args: vec![],
                    kwargs: vec![],
                })),
            ),
            instr(
                1,
                1,
                10,
                18,
                IlInstrKind::Assign {
                    dst: Lval {
                        base: VarBase::Local(SymbolId(1)),
                        offsets: vec![
                            LvalOffset::Field("a".into()),
                            LvalOffset::Field("b".into()),
                            LvalOffset::Field("c".into()),
                        ],
                        origin_ast: None,
                        origin: orig(1, 10, 18),
                    },
                    src: var_rv(0, 1, 0, 5, vec![]),
                },
            ),
            instr(
                2,
                1,
                20,
                28,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: Some(Lval::local(SymbolId(2), None, orig(1, 20, 28))),
                    callee: CallTarget::Direct {
                        name: "poly".into(),
                        origin_ast: None,
                        origin: orig(1, 20, 24),
                    },
                    receiver: None,
                    args: vec![var_rv(1, 1, 25, 27, vec![])],
                    kwargs: vec![],
                })),
            ),
            instr(
                3,
                1,
                30,
                37,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: None,
                    callee: CallTarget::Direct {
                        name: "sink".into(),
                        origin_ast: None,
                        origin: orig(1, 30, 34),
                    },
                    receiver: None,
                    args: vec![var_rv(2, 1, 35, 36, vec![])],
                    kwargs: vec![],
                })),
            ),
        ],
        None,
        (0, 50),
    );
    let mut cg = CallGraph::new();
    cg.insert_site(
        CallSiteKey::new(FileId(1), CallableId(0), IlNodeId(2)),
        CallSiteMeta {
            caller: FuncId(3),
            resolution: CallResolution::PolymorphicMayTaint(vec![FuncId(0), FuncId(1), FuncId(2)]),
            self_args: SelfArg::None.into(),
        },
    );
    let model = ProgramModel {
        funcs: vec![
            func_meta(0, 0, 0, "t1", 1),
            func_meta(1, 0, 1, "t2", 1),
            func_meta(2, 0, 2, "t3", 1),
            func_meta(3, 1, 0, "caller", 0),
        ],
        call_graph: cg,
        ..ProgramModel::default()
    };
    let cfgs = BTreeMap::from([
        (FuncId(0), &f_t1),
        (FuncId(1), &f_t2),
        (FuncId(2), &f_t3),
        (FuncId(3), &f_caller),
    ]);
    let specs_f1 = vec![
        spec(0, TaintClauseKind::Source, true, 0, 5),
        spec(0, TaintClauseKind::Sink, true, 30, 37),
    ];
    let limits = TaintLimits {
        max_cfg_iters: 100,
        max_scc_rounds: 16,
        max_shape_depth: 1,
        max_polymorphic_targets: 2,
        max_trace_hops: 2,
        ..TaintLimits::default()
    };
    let out = solve_taint_rule(
        &model,
        &cfgs,
        &BTreeMap::from([(FileId(1), specs_f1.as_slice())]),
        RuleId(0),
        &Vocab::default(),
        &limits,
    );
    assert_eq!(out.findings.len(), 1);
    assert!(out.findings[0].trace.len() <= 2);
    let codes: Vec<IncompleteCode> = out.incomplete.iter().map(|i| i.code).collect();
    assert!(codes.contains(&IncompleteCode::ShapeDepthBudgetExceeded));
    assert!(codes.contains(&IncompleteCode::PolymorphicTargetBudgetExceeded));
    assert!(codes.contains(&IncompleteCode::TraceHopBudgetExceeded));
}

#[test]
fn pass_through_call_preserves_field_sensitivity() {
    // f0: id(p0) { return p0 }
    // f1: caller() { req.body = src(); req.safe = "ok"; out = id(req); sink(out.body); sink(out.safe); }
    let f_id = mk_cfg(
        0,
        0,
        "id",
        vec![0],
        vec![],
        Some(var_rv(0, 0, 10, 12, vec![])),
        (0, 20),
    );
    let f_caller = mk_cfg(
        1,
        0,
        "caller",
        vec![],
        vec![
            instr(
                0,
                1,
                0,
                5,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: Some(Lval::temp(TempId(0), None, orig(1, 0, 5))),
                    callee: CallTarget::Direct {
                        name: "src".into(),
                        origin_ast: None,
                        origin: orig(1, 0, 3),
                    },
                    receiver: None,
                    args: vec![],
                    kwargs: vec![],
                })),
            ),
            instr(
                1,
                1,
                6,
                18,
                IlInstrKind::Assign {
                    dst: Lval {
                        base: VarBase::Local(SymbolId(0)),
                        offsets: vec![LvalOffset::Field("body".into())],
                        origin_ast: None,
                        origin: orig(1, 6, 14),
                    },
                    src: Rval::new(
                        None,
                        orig(1, 0, 5),
                        RvalKind::Var(Lval::temp(TempId(0), None, orig(1, 0, 5))),
                    ),
                },
            ),
            instr(
                2,
                1,
                20,
                32,
                IlInstrKind::Assign {
                    dst: Lval {
                        base: VarBase::Local(SymbolId(0)),
                        offsets: vec![LvalOffset::Field("safe".into())],
                        origin_ast: None,
                        origin: orig(1, 20, 28),
                    },
                    src: Rval::new(None, orig(1, 30, 32), RvalKind::Literal),
                },
            ),
            instr(
                3,
                1,
                35,
                42,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: Some(Lval::local(SymbolId(1), None, orig(1, 35, 42))),
                    callee: CallTarget::Direct {
                        name: "id".into(),
                        origin_ast: None,
                        origin: orig(1, 35, 37),
                    },
                    receiver: None,
                    args: vec![var_rv(0, 1, 38, 41, vec![])],
                    kwargs: vec![],
                })),
            ),
            instr(
                4,
                1,
                45,
                59,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: None,
                    callee: CallTarget::Direct {
                        name: "sink".into(),
                        origin_ast: None,
                        origin: orig(1, 45, 49),
                    },
                    receiver: None,
                    args: vec![var_rv(1, 1, 50, 58, vec![LvalOffset::Field("body".into())])],
                    kwargs: vec![],
                })),
            ),
            instr(
                5,
                1,
                60,
                74,
                IlInstrKind::Call(Box::new(CallInstr {
                    dst: None,
                    callee: CallTarget::Direct {
                        name: "sink".into(),
                        origin_ast: None,
                        origin: orig(1, 60, 64),
                    },
                    receiver: None,
                    args: vec![var_rv(1, 1, 65, 73, vec![LvalOffset::Field("safe".into())])],
                    kwargs: vec![],
                })),
            ),
        ],
        None,
        (0, 80),
    );
    let mut cg = CallGraph::new();
    cg.insert_site(
        CallSiteKey::new(FileId(1), CallableId(0), IlNodeId(3)),
        CallSiteMeta {
            caller: FuncId(1),
            resolution: CallResolution::Resolved(vec![FuncId(0)]),
            self_args: SelfArg::None.into(),
        },
    );
    let model = ProgramModel {
        funcs: vec![func_meta(0, 0, 0, "id", 1), func_meta(1, 1, 0, "caller", 0)],
        call_graph: cg,
        ..ProgramModel::default()
    };
    let cfgs = BTreeMap::from([(FuncId(0), &f_id), (FuncId(1), &f_caller)]);
    let specs_f1 = vec![
        spec(0, TaintClauseKind::Source, true, 0, 5),
        spec(0, TaintClauseKind::Sink, true, 45, 59),
        spec(0, TaintClauseKind::Sink, true, 60, 74),
    ];
    let out = solve_taint_rule(
        &model,
        &cfgs,
        &BTreeMap::from([(FileId(1), specs_f1.as_slice())]),
        RuleId(0),
        &Vocab::default(),
        &TaintLimits::default(),
    );
    let sinks: Vec<ByteSpan> = out.findings.iter().map(|f| f.sink_span).collect();
    assert_eq!(sinks, vec![ByteSpan::new(45, 59)]);
}

#[test]
fn recursive_field_read_is_widened_and_converges_without_degradation() {
    // f0: walk(p0) { if cond: return p0; else: r = walk(p0.next); return r }
    let bb0 = BasicBlock {
        id: BasicBlockId(0),
        instrs: vec![],
        terminator: Terminator::Branch {
            cond: Box::new(Rval::new(None, orig(0, 0, 1), RvalKind::Literal)),
            then_bb: BasicBlockId(1),
            else_bb: BasicBlockId(2),
        },
    };
    let bb1 = BasicBlock {
        id: BasicBlockId(1),
        instrs: vec![],
        terminator: Terminator::Return(Some(Box::new(var_rv(0, 0, 2, 4, vec![])))),
    };
    let bb2 = BasicBlock {
        id: BasicBlockId(2),
        instrs: vec![instr(
            0,
            0,
            5,
            18,
            IlInstrKind::Call(Box::new(CallInstr {
                dst: Some(Lval::local(SymbolId(1), None, orig(0, 5, 18))),
                callee: CallTarget::Direct {
                    name: "walk".into(),
                    origin_ast: None,
                    origin: orig(0, 5, 9),
                },
                receiver: None,
                args: vec![var_rv(0, 0, 10, 17, vec![LvalOffset::Field("next".into())])],
                kwargs: vec![],
            })),
        )],
        terminator: Terminator::Return(Some(Box::new(var_rv(1, 0, 20, 21, vec![])))),
    };
    let bb3 = BasicBlock {
        id: BasicBlockId(3),
        instrs: vec![],
        terminator: Terminator::Return(None),
    };
    let f_walk = FunctionCfg {
        param_spans: Vec::new(),
        callable: CallableId(0),
        file: FileId(0),
        name: Some("walk".into()),
        origin: orig(0, 0, 30),
        params: vec![SymbolId(0)],
        entry: BasicBlockId(0),
        exit: BasicBlockId(3),
        blocks: vec![bb0, bb1, bb2, bb3],
        edges: vec![
            (BasicBlockId(0), BasicBlockId(1), EdgeKind::BranchTrue),
            (BasicBlockId(0), BasicBlockId(2), EdgeKind::BranchFalse),
            (BasicBlockId(1), BasicBlockId(3), EdgeKind::Normal),
            (BasicBlockId(2), BasicBlockId(3), EdgeKind::Normal),
        ],
        live_out_words: 0,
        live_out: Vec::new(),
        indirect_call_targets: BTreeMap::new(),
        full_names: Default::default(),
        one_value_calls: Default::default(),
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
        unfollowed: Default::default(),
        nesting: Default::default(),
        unreached: Vec::new(),
        origin_ast: None,
    };
    let mut cg = CallGraph::new();
    cg.insert_site(
        CallSiteKey::new(FileId(0), CallableId(0), IlNodeId(0)),
        CallSiteMeta {
            caller: FuncId(0),
            resolution: CallResolution::Resolved(vec![FuncId(0)]),
            self_args: SelfArg::None.into(),
        },
    );
    let model = ProgramModel {
        funcs: vec![func_meta(0, 0, 0, "walk", 1)],
        call_graph: cg,
        ..ProgramModel::default()
    };
    let limits = TaintLimits {
        max_cfg_iters: 100,
        max_scc_rounds: 16,
        max_shape_depth: 3,
        max_polymorphic_targets: 32,
        max_trace_hops: 32,
        ..TaintLimits::default()
    };
    let out = solve_taint_rule(
        &model,
        &BTreeMap::from([(FuncId(0), &f_walk)]),
        &BTreeMap::new(),
        RuleId(0),
        &Vocab::default(),
        &limits,
    );
    assert_eq!(out.incomplete, Vec::new());
    // The walk `p0.next.next...` is summarized as `p0` itself or `next` one or more times.
    let returned = &out.summaries[&FuncId(0)].param_to_return[&Vec::new()];
    let walk = LvalOffset::Repeat([LvalOffset::Field("next".into())].into());
    assert_eq!(
        *returned,
        BTreeSet::from([
            AccessPath::new(0, Vec::new()),
            AccessPath::new(0, vec![walk])
        ])
    );
}

fn call(id: u32, callee: &str, dst: Option<u32>, args: Vec<Rval>) -> IlInstr {
    let (start, end) = (10 * id, 10 * id + 5);
    instr(
        id,
        0,
        start,
        end,
        IlInstrKind::Call(Box::new(CallInstr {
            dst: dst.map(|sym| Lval::local(SymbolId(sym), None, orig(0, start, end))),
            callee: CallTarget::Direct {
                name: callee.into(),
                origin_ast: None,
                origin: orig(0, start, end),
            },
            receiver: None,
            args,
            kwargs: vec![],
        })),
    )
}

/// `helper` passes `count` fields of its parameter to one sink. Its summary, which every caller
/// copies, may list only so many paths; past that it says "anything below the parameter".
#[test]
fn paths_from_a_parameter_to_a_sink_are_limited_and_reported() {
    // f0: forward(p0) { sink(p0) }
    // f1: helper(p0) { forward(p0.f0); forward(p0.f1); ... }
    // f2: main() { p.f7 = src(); helper(p) }
    let solve = |count: u32| {
        let field = |i: u32| vec![LvalOffset::Field(format!("f{i}"))];
        let forward = mk_cfg(
            0,
            0,
            "forward",
            vec![0],
            vec![call(0, "sink", None, vec![var_rv(0, 0, 1, 2, vec![])])],
            None,
            (0, 5),
        );
        let forwards = (0..count)
            .map(|i| call(i, "forward", None, vec![var_rv(0, 0, 1, 2, field(i))]))
            .collect();
        let helper = mk_cfg(0, 1, "helper", vec![0], forwards, None, (6, 9));
        let store = IlInstrKind::Assign {
            dst: Lval {
                base: VarBase::Local(SymbolId(1)),
                offsets: field(7),
                origin_ast: None,
                origin: orig(0, 10, 15),
            },
            src: var_rv(0, 0, 10, 15, vec![]),
        };
        let main = mk_cfg(
            0,
            2,
            "main",
            vec![],
            vec![
                call(0, "src", Some(0), vec![]),
                instr(1, 0, 10, 15, store),
                call(2, "helper", None, vec![var_rv(1, 0, 20, 25, vec![])]),
            ],
            None,
            (0, 90),
        );
        let mut call_graph = CallGraph::new();
        let sites = (0..count).map(|i| (1, i, 0)).chain([(2, 2, 1)]);
        for (caller, at, callee) in sites {
            call_graph.insert_site(
                CallSiteKey::new(FileId(0), CallableId(caller), IlNodeId(at)),
                CallSiteMeta {
                    caller: FuncId(caller),
                    resolution: CallResolution::Resolved(vec![FuncId(callee)]),
                    self_args: SelfArg::None.into(),
                },
            );
        }
        let model = ProgramModel {
            funcs: vec![
                func_meta(0, 0, 0, "forward", 1),
                func_meta(1, 0, 1, "helper", 1),
                func_meta(2, 0, 2, "main", 0),
            ],
            local_to_func: (0..3)
                .map(|i| ((FileId(0), CallableId(i)), FuncId(i)))
                .collect(),
            call_graph,
            ..ProgramModel::default()
        };
        // Both calls have the same span, and specs are matched by span: bind the sink to the call
        // in `forward` only, and the source to the one in `main`.
        let specs = [
            spec(0, TaintClauseKind::Source, true, 0, 5),
            spec(0, TaintClauseKind::Sink, true, 0, 5),
        ];
        let sink = octo_taint::bind_taint_specs(&forward, &specs[1..], RuleId(0));
        let source = octo_taint::bind_taint_specs(&main, &specs[..1], RuleId(0));
        let out = octo_taint::solve_taint_rule_with_bound_specs(
            &model,
            &BTreeMap::from([
                (FuncId(0), &forward),
                (FuncId(1), &helper),
                (FuncId(2), &main),
            ]),
            &BTreeMap::from([(FuncId(0), &sink), (FuncId(2), &source)]),
            &BTreeMap::new(),
            RuleId(0),
            &Vocab::default(),
            &TaintLimits::default(),
        );
        assert_eq!(out.findings.len(), 1, "{count}");
        let paths: Vec<Vec<LvalOffset>> = out.summaries[&FuncId(1)]
            .param_to_sink
            .iter()
            .map(|(path, ..)| path.offsets.clone())
            .collect();
        let incomplete: Vec<_> = out.incomplete.iter().map(|i| (i.code, i.span)).collect();
        (paths, incomplete)
    };

    let (paths, incomplete) = solve(128);
    assert_eq!(paths.len(), 128);
    assert_eq!(incomplete, []);

    let (paths, incomplete) = solve(129);
    assert_eq!(paths, [vec![LvalOffset::Field("*".into())]]);
    assert_eq!(
        incomplete,
        [(
            IncompleteCode::ShapeDepthBudgetExceeded,
            ByteSpan::new(6, 9)
        )]
    );
}

/// Solves a chain of calls, each function passing its parameter on to the next. The last one passes
/// what is at `path` of it to `sinks` sinks, and the first one a source.
fn solve_chain(calls: u32, sinks: u32, path: &[&str]) -> InterprocOutput {
    let call = |file: u32, id: u32, name: &str, dst: Option<Lval>, args: Vec<Rval>| {
        let (start, end) = (10 * id, 10 * id + 5);
        let callee = CallTarget::Direct {
            name: name.to_string(),
            origin_ast: None,
            origin: orig(file, start, end),
        };
        let call = CallInstr {
            dst,
            callee,
            receiver: None,
            args,
            kwargs: vec![],
        };
        instr(id, file, start, end, IlInstrKind::Call(Box::new(call)))
    };
    let cfgs: Vec<FunctionCfg> = (0..=calls)
        .map(|f| {
            let value = |id: u32, path: &[&str]| {
                let path = path.iter().map(|name| LvalOffset::Field(name.to_string()));
                vec![var_rv(0, f, 10 * id, 10 * id + 5, path.collect())]
            };
            let instrs = if f == 0 {
                (0..sinks)
                    .map(|id| call(f, id, "sink", None, value(id, path)))
                    .collect()
            } else if f == calls {
                let result = Lval::local(SymbolId(0), None, orig(f, 0, 5));
                vec![
                    call(f, 0, "src", Some(result), vec![]),
                    call(f, 1, "next", None, value(1, &[])),
                ]
            } else {
                vec![call(f, 1, "next", None, value(1, &[]))]
            };
            let params = if f == calls { vec![] } else { vec![0] };
            mk_cfg(f, 0, "f", params, instrs, None, (0, 1000))
        })
        .collect();
    let mut call_graph = CallGraph::new();
    for f in 1..=calls {
        call_graph.insert_site(
            CallSiteKey::new(FileId(f), CallableId(0), IlNodeId(1)),
            CallSiteMeta {
                caller: FuncId(f),
                resolution: CallResolution::Resolved(vec![FuncId(f - 1)]),
                self_args: SelfArg::None.into(),
            },
        );
    }
    let model = ProgramModel {
        funcs: (0..=calls)
            .map(|f| func_meta(f, f, 0, "f", usize::from(f != calls)))
            .collect(),
        call_graph,
        ..ProgramModel::default()
    };
    let sinks: Vec<RawSpecMatch> = (0..sinks)
        .map(|id| spec(0, TaintClauseKind::Sink, true, 10 * id, 10 * id + 5))
        .collect();
    let source = [spec(0, TaintClauseKind::Source, true, 0, 5)];
    solve_taint_rule(
        &model,
        &(0..).map(FuncId).zip(&cfgs).collect(),
        &BTreeMap::from([(FileId(0), &sinks[..]), (FileId(calls), &source[..])]),
        RuleId(0),
        &Vocab::default(),
        &TaintLimits::default(),
    )
}

/// Every function on the way has a trace to each sink, and nobody reads it once the next function
/// is solved.
#[test]
fn traces_are_kept_only_until_the_last_caller_is_solved() {
    let (held, out) = held_by(|| solve_chain(60, 50, &[]));
    assert_eq!(out.findings.len(), 50);
    assert!(out.findings.iter().all(|f| f.trace.len() == 32));
    let kilobytes = held / 1000;
    assert!(kilobytes < 1500, "held {kilobytes} kB");
}

/// A caller reads and copies the path once, not again for each of the sinks it leads to.
#[test]
fn many_sinks_of_one_path_do_not_multiply_the_work() {
    let path = ["request", "headers", "content", "length"];
    let kilobytes = |sinks: u32| {
        let (bytes, out) = allocated_by(|| solve_chain(10, sinks, &path));
        assert_eq!(out.findings.len(), sinks as usize);
        // The source, a call and a parameter for each of the ten calls, and the sink.
        assert_eq!(out.findings[0].trace.len(), 22);
        bytes / 1000
    };
    let (one, hundred) = (kilobytes(1), kilobytes(100));
    assert!(one < 200, "allocated {one} kB");
    assert!(hundred < 2000, "allocated {hundred} kB");
}
