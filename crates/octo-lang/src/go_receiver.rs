//! Go receiver types that a file names explicitly, resolved through its imports.

use crate::go_index::{
    GoTypeKindSummary, GoTypeRef, extract_named_type_ref, extract_type_decl, named_imports,
    only_dot_import,
};
use octo_core::{
    AstNodeDetail, AstNodeId, AstNodeKind, ContainerKind, FileSymbols, LvalOffset, NormalizedAst,
    VarBase,
};
use rustc_hash::{FxHashMap, FxHashSet};

pub(crate) struct Hints<'a> {
    ast: &'a NormalizedAst,
    symbols: &'a FileSymbols,
    imports: FxHashMap<String, String>,
    dot: Option<String>,
    local_types: FxHashSet<String>,
    fields: FxHashMap<String, FxHashMap<String, GoTypeRef>>,
    declared: FxHashMap<VarBase, GoTypeRef>,
}

impl<'a> Hints<'a> {
    pub(crate) fn new(ast: &'a NormalizedAst, symbols: &'a FileSymbols) -> Self {
        let mut hints = Self {
            ast,
            symbols,
            imports: named_imports(ast),
            dot: only_dot_import(ast),
            local_types: FxHashSet::default(),
            fields: FxHashMap::default(),
            declared: FxHashMap::default(),
        };
        let mut types = Vec::new();
        for index in 0..ast.nodes.len() {
            let id = AstNodeId(index as u32);
            if ast.node(id).kind == AstNodeKind::Declaration
                && ast.node_text(id).starts_with("type ")
            {
                let start = types.len();
                extract_type_decl(ast, id, &mut types);
                // A locally declared type may shadow a name brought in by a dot import.
                if ast.node(id).parent != Some(ast.root) {
                    for ty in types.drain(start..) {
                        hints.local_types.insert(ty.name);
                    }
                }
            } else {
                hints.collect(id);
            }
        }
        for ty in types {
            if let GoTypeKindSummary::Struct { fields, embeds } = ty.kind {
                let mut fields: FxHashMap<_, _> = fields.into_iter().collect();
                for embedded in embeds {
                    fields.insert(embedded.name.clone(), embedded);
                }
                hints.fields.insert(ty.name.clone(), fields);
            }
            hints.local_types.insert(ty.name);
        }
        hints
    }

    fn collect(&mut self, id: AstNodeId) {
        let ast = self.ast;
        let children = ast.child_ids(id);
        let (names, ty) = match ast.node(id).kind {
            AstNodeKind::Parameter | AstNodeKind::Declaration => {
                let Some((&ty, names)) = children.split_last() else {
                    return;
                };
                // A variadic parameter has slice type, even when the element names a box.
                if ast.node(id).kind == AstNodeKind::Parameter
                    && ast.text[ast.node(id).span.start as usize..ast.node(ty).span.start as usize]
                        .contains("...")
                {
                    return;
                }
                (names, ty)
            }
            AstNodeKind::Assign if ast.node(id).detail == AstNodeDetail::VarDecl => {
                let &[target, ty, _] = children else {
                    return;
                };
                let names = if ast.node(target).kind == AstNodeKind::Identifier {
                    &children[..1]
                } else {
                    ast.child_ids(target)
                };
                (names, ty)
            }
            _ => return,
        };
        let Some(ty) = extract_named_type_ref(ast, ty) else {
            return;
        };
        for &name in names {
            if let Some(symbol) = self.symbols.symbol_for_node(name) {
                let info = self.symbols.symbol(symbol);
                if info.def_span != ast.node(name).span {
                    continue;
                }
                let base = if info.is_global {
                    VarBase::Global(symbol)
                } else {
                    VarBase::Local(symbol)
                };
                self.declared.insert(base, ty.clone());
            }
        }
    }

    fn qualify(&self, ty: &GoTypeRef) -> Option<String> {
        let path = match &ty.qualifier {
            Some(name) => self.imports.get(name)?,
            None if ty.name.starts_with(char::is_uppercase)
                && !self.local_types.contains(&ty.name) =>
            {
                self.dot.as_ref()?
            }
            None => return None,
        };
        Some(format!("{path}.{}", ty.name))
    }

    /// Look up a declared variable or follow its fields through structs in this file.
    pub(crate) fn field(&self, base: VarBase, fields: &[LvalOffset]) -> Option<String> {
        let mut ty = self.declared.get(&base)?;
        for offset in fields {
            let LvalOffset::Field(name) = offset else {
                return None;
            };
            if ty.qualifier.is_some() {
                return None;
            }
            ty = self.fields.get(&ty.name)?.get(name)?;
        }
        self.qualify(ty)
    }

    /// Lowering wraps the pointee in a unary value when it follows a pointer variable.
    pub(crate) fn is_pointer(&self, value: &octo_core::Rval) -> bool {
        value
            .origin_ast
            .is_some_and(|id| match self.ast.node(id).kind {
                AstNodeKind::Identifier => true,
                AstNodeKind::UnaryOp => matches!(self.ast.op_text(id), "&" | "*"),
                _ => false,
            })
    }

    /// The type of a literal, an assertion or the allocation made by the built-in new.
    pub(crate) fn expression(&self, id: AstNodeId) -> Option<String> {
        let ast = self.ast;
        let node = ast.node(id);
        let children = ast.child_ids(id);
        let ty = match (node.kind, children) {
            (AstNodeKind::UnaryOp, &[inner]) if ast.op_text(id) == "&" => {
                return self.expression(inner);
            }
            (AstNodeKind::Container, &[ty, value])
                if node.detail == AstNodeDetail::Container(ContainerKind::List)
                    && ast.node_text(value).starts_with('{') =>
            {
                ty
            }
            (AstNodeKind::Container, &[_, ty])
                if node.detail == AstNodeDetail::Container(ContainerKind::TypeAssertion) =>
            {
                ty
            }
            (AstNodeKind::Call | AstNodeKind::AmbiguousCallOrCast, &[callee, ty])
                if ast.node_text(callee) == "new"
                    && self.symbols.symbol_for_node(callee).is_none() =>
            {
                ty
            }
            _ => return None,
        };
        self.qualify(&extract_named_type_ref(ast, ty)?)
    }
}
