use octo_core::*;

#[test]
fn ir_types_stay_compacted() {
    assert!(
        std::mem::size_of::<IlInstr>() <= 200,
        "IlInstr grew to {} B",
        std::mem::size_of::<IlInstr>()
    );
    assert!(
        std::mem::size_of::<IlInstrKind>() <= 160,
        "IlInstrKind grew to {} B",
        std::mem::size_of::<IlInstrKind>()
    );
    assert!(
        std::mem::size_of::<Terminator>() <= 24,
        "Terminator grew to {} B",
        std::mem::size_of::<Terminator>()
    );
    assert!(
        std::mem::size_of::<BasicBlock>() <= 56,
        "BasicBlock grew to {} B",
        std::mem::size_of::<BasicBlock>()
    );
    assert!(
        std::mem::size_of::<CallTarget>() <= 56,
        "CallTarget grew to {} B",
        std::mem::size_of::<CallTarget>()
    );
}

#[test]
fn drop_symbols_frees_overlay_and_reduces_estimate() {
    let mut cfgs = FileCfgs::default();
    cfgs.symbols.symbols.push(SymbolInfo {
        id: SymbolId(0),
        name: "request_payload_buffer".to_string(),
        scope: ScopeId(0),
        is_param: false,
        is_global: false,
        def_span: ByteSpan::new(0, 22),
    });
    cfgs.symbols.node_symbols.insert(AstNodeId(1), SymbolId(0));
    cfgs.symbols
        .callable_params
        .insert(CallableId(0), vec![SymbolId(0)]);

    let before = cfgs.estimated_heap_bytes();
    cfgs.drop_symbols();
    let after = cfgs.estimated_heap_bytes();

    assert!(cfgs.symbols.symbols.is_empty());
    assert!(cfgs.symbols.node_symbols.is_empty());
    assert!(cfgs.symbols.callable_params.is_empty());
    assert!(
        after < before,
        "expected drop_symbols to shrink estimated bytes ({after} < {before})"
    );
}
