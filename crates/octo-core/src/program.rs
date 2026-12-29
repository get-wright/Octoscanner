//! Immutable cross-file program model seam between `octo-lang` (`ProgramIndex`)
//! and `octo-taint` (`TaintSolver`) per ADR 0002 and ADR 0004.

use crate::completeness::{IncompleteCode, IncompleteSiteKey};
use crate::ids::{CallableId, FileId, FuncId, IlNodeId};
use crate::span::OriginSpan;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Abstract file-existence probe injected into `ProgramIndex` so incremental watch
/// mode and tests can record `probed_missing_paths` without coupling to OS I/O.
pub trait PathExistenceProbe {
    /// Returns whether the normalized forward-slash path (relative to scan root) exists.
    fn exists(&mut self, path: &str) -> bool;
}

/// Unique project-wide identifier for a call instruction inside a file's CFG.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct CallSiteKey {
    pub file: FileId,
    pub callable: CallableId,
    pub instr: IlNodeId,
}

impl CallSiteKey {
    pub const fn new(file: FileId, callable: CallableId, instr: IlNodeId) -> Self {
        Self {
            file,
            callable,
            instr,
        }
    }
}

/// Resolution result for a single call site inside [`CallGraph`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallResolution {
    /// Direct resolution to one or more statically known targets (e.g., direct call or single MRO method).
    Resolved(Vec<FuncId>),
    /// Multi-target resolution joined with may-taint semantics (e.g., ambiguous local receiver classes,
    /// structural interfaces, virtual overrides).
    PolymorphicMayTaint(Vec<FuncId>),
    /// Fire-and-forget asynchronous call (e.g., Go `go f(x)`): propagates argument/receiver taint
    /// into callee sinks and direct side effects while ignoring return values.
    FireAndForget(Vec<FuncId>),
    /// Targets found through an `#include` that was not found, by a guess of which scanned file it
    /// means, or through a variable that may hold something else; or definitions of a library
    /// function's name outside the file and its headers. Unless the guess is `certain`,
    /// the call may also go to code outside the project, and then behaves like an unresolved one
    /// as well. Without targets, it may mean a function of the project, but none that is known fits.
    Guessed { targets: Vec<FuncId>, certain: bool },
    /// A user entry supplies the caller-visible effects. Keep the project targets for
    /// findings inside them and the external-call diagnostic for undescribed effects.
    Overridden {
        targets: Vec<FuncId>,
        code: IncompleteCode,
    },
    /// Unresolved call carrying an ADR 0003 completeness code (no repo-wide name-only spraying).
    Unresolved(IncompleteCode),
}

impl CallResolution {
    pub fn is_overridden(&self) -> bool {
        matches!(self, Self::Overridden { .. })
    }

    /// Preserve argument binding into the callee even when a user describes the effects.
    pub fn with_override(mut self, code: IncompleteCode) -> Self {
        let targets = self.targets_mut().map(std::mem::take).unwrap_or_default();
        Self::Overridden { targets, code }
    }

    /// Whether the call may go to code outside the project as well as to the project.
    pub fn may_be_external(&self) -> bool {
        matches!(self, Self::Guessed { certain: false, .. })
    }

    /// Returns all resolved target [`FuncId`]s (empty for `Unresolved`).
    pub fn targets(&self) -> &[FuncId] {
        match self {
            Self::Resolved(ts)
            | Self::PolymorphicMayTaint(ts)
            | Self::FireAndForget(ts)
            | Self::Overridden { targets: ts, .. }
            | Self::Guessed { targets: ts, .. } => ts.as_slice(),
            Self::Unresolved(_) => &[],
        }
    }

    pub fn targets_mut(&mut self) -> Option<&mut Vec<FuncId>> {
        match self {
            Self::Resolved(ts)
            | Self::PolymorphicMayTaint(ts)
            | Self::FireAndForget(ts)
            | Self::Overridden { targets: ts, .. }
            | Self::Guessed { targets: ts, .. } => Some(ts),
            Self::Unresolved(_) => None,
        }
    }
}

/// What a target gets for its parameter `0` (`self`) besides the arguments that are written.
#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum SelfArg {
    /// Nothing: the written arguments start with parameter `0`.
    None,
    /// The receiver of the call, or the object that a call without one creates.
    Bound,
    /// The object that the call creates, also if it has a receiver: `module.Class()`.
    Created,
    /// An object that the call does not show: `show = object.show; show(x)`.
    Held,
}

impl SelfArg {
    pub fn bound_if(is_bound: bool) -> Self {
        if is_bound { Self::Bound } else { Self::None }
    }
}

/// The [`SelfArg`] of each target of a call.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum SelfArgs {
    All(SelfArg),
    /// In the order of the targets.
    Each(Box<[SelfArg]>),
}

impl From<SelfArg> for SelfArgs {
    fn from(of_all: SelfArg) -> Self {
        Self::All(of_all)
    }
}

impl From<Vec<SelfArg>> for SelfArgs {
    fn from(of_each: Vec<SelfArg>) -> Self {
        match of_each[..] {
            [] => Self::All(SelfArg::None),
            [first, ref others @ ..] if others.iter().all(|&other| other == first) => {
                Self::All(first)
            }
            _ => Self::Each(of_each.into()),
        }
    }
}

/// Metadata attached to a resolved call site inside [`CallGraph`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallSiteMeta {
    pub caller: FuncId,
    pub resolution: CallResolution,
    pub self_args: SelfArgs,
}

impl SelfArgs {
    /// That of the target at `at`.
    pub fn of(&self, at: usize) -> SelfArg {
        match self {
            Self::All(self_arg) => *self_arg,
            Self::Each(self_args) => self_args[at],
        }
    }
}

impl CallSiteMeta {
    /// The targets of the call, each with what it gets for `self`.
    pub fn bound_targets(&self) -> impl Iterator<Item = (FuncId, SelfArg)> + '_ {
        let targets = self.resolution.targets().iter().enumerate();
        targets.map(|(at, &target)| (target, self.self_args.of(at)))
    }
}

/// Project-wide callable metadata stored inside [`ProgramModel`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FuncMeta {
    pub id: FuncId,
    pub file: FileId,
    pub callable: CallableId,
    pub name: Option<String>,
    pub qualified_name: Option<String>,
    pub param_count: usize,
    /// Formal parameter names in positional order (for keyword-argument binding).
    pub param_names: Vec<String>,
    pub is_method: bool,
    /// True when a method's receiver (param 0) is passed by reference/pointer so receiver field
    /// mutations propagate back to the caller (always true for Python methods; true for Go `*T`,
    /// false for Go value receivers `T`).
    pub is_pointer_receiver: bool,
    pub is_decorated: bool,
    pub is_module: bool,
    pub origin: OriginSpan,
}

/// Immutable multi-target call graph over [`FuncId`]s.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CallGraph {
    pub sites: BTreeMap<CallSiteKey, CallSiteMeta>,
    pub caller_callees: BTreeMap<FuncId, Vec<FuncId>>,
}

impl CallGraph {
    /// Creates an empty call graph.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a resolved call site and updates deterministic callee adjacency.
    pub fn insert_site(&mut self, key: CallSiteKey, meta: CallSiteMeta) {
        let callees = self.caller_callees.entry(meta.caller).or_default();
        for &target in meta.resolution.targets() {
            if !callees.contains(&target) {
                callees.push(target);
            }
        }
        callees.sort_unstable();
        self.sites.insert(key, meta);
    }

    /// Returns metadata and resolution for `key`.
    #[inline]
    pub fn site(&self, key: &CallSiteKey) -> Option<&CallSiteMeta> {
        self.sites.get(key)
    }

    /// Returns sorted, deduplicated callees reachable from `func`.
    pub fn callees_of(&self, func: FuncId) -> &[FuncId] {
        self.caller_callees.get(&func).map_or(&[], Vec::as_slice)
    }
}

/// Immutable output of `octo-lang`'s `ProgramIndex`, consumed by `octo-taint`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProgramModel {
    pub funcs: Vec<FuncMeta>,
    pub local_to_func: BTreeMap<(FileId, CallableId), FuncId>,
    pub call_graph: CallGraph,
    /// Normalized paths probed during module resolution that did not exist.
    pub probed_missing_paths: BTreeSet<String>,
    /// Source roots selected during module resolution (explicit or heuristic).
    pub resolved_roots: Vec<String>,
    /// Site-deduplicated completeness diagnostics produced during indexing.
    pub incomplete: Vec<IncompleteSiteKey>,
    pub own_packages: Arc<OwnPackages>,
}

/// The packages and modules in the scan. Their source takes precedence over an ordinary
/// vocab entry. A user can opt into replacing it for a particular function.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OwnPackages {
    /// Names that hold whichever file imports them, with one source path for each.
    pub names: BTreeMap<String, String>,
    /// The folder of each file of Python, as `a/b/`.
    pub folders: BTreeMap<FileId, String>,
    /// Each file of Python without its ending, and each folder around one.
    pub paths: BTreeSet<String>,
}

impl OwnPackages {
    /// Whether the scan holds `package` for `file`.
    pub fn holds(&self, package: &str, file: FileId) -> bool {
        // Only Python has modules inside modules, and takes what is beside a file for one.
        self.source(package, file).is_some()
    }

    /// The path which makes this package part of the scan, including Python's sibling modules.
    pub fn source(&self, package: &str, file: FileId) -> Option<&str> {
        let Some(folder) = self.folders.get(&file) else {
            return self.names.get(package).map(String::as_str);
        };
        let first = package.split('.').next().unwrap_or(package);
        self.named_source(package).or_else(|| {
            self.paths
                .get(&[folder, first].concat())
                .map(String::as_str)
        })
    }

    pub fn named_source(&self, package: &str) -> Option<&str> {
        if self.folders.is_empty() {
            return self.names.get(package).map(String::as_str);
        }
        let around = package.match_indices('.').map(|(at, _)| &package[..at]);
        std::iter::once(package)
            .chain(around)
            .find_map(|name| self.names.get(name).map(String::as_str))
    }

    /// All that makes the scan hold `package` for some file: `None` if it does by name, and the
    /// folders where something is beside their files.
    pub fn holders<'a>(&'a self, package: &'a str) -> impl Iterator<Item = Option<&'a str>> {
        let first = package.split('.').next().unwrap_or(package);
        let beside = self.paths.iter().filter_map(move |path| {
            let (folder, name) = path.split_at(path.rfind('/').map_or(0, |at| at + 1));
            (name == first).then_some(Some(folder))
        });
        self.named_source(package)
            .is_some()
            .then_some(None)
            .into_iter()
            .chain(beside)
    }
}

impl ProgramModel {
    /// Returns metadata for a project-wide [`FuncId`].
    #[inline]
    pub fn func(&self, id: FuncId) -> &FuncMeta {
        &self.funcs[id.0 as usize]
    }

    /// Looks up the project-wide [`FuncId`] for a file-local `(FileId, CallableId)`.
    #[inline]
    pub fn func_id(&self, file: FileId, callable: CallableId) -> Option<FuncId> {
        self.local_to_func.get(&(file, callable)).copied()
    }
}
