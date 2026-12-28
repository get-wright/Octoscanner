use crate::ids::{FileId, RuleId};
use crate::span::ByteSpan;
use rustc_hash::FxHashSet;
use serde::Serialize;
use std::fmt;

/// Completeness severity tier per ADR 0003 and `GLOSSARY.md`.
///
/// **Incomplete analysis** comprises `AnalysisDegradation` and `PrecisionTierGap`.
/// `SkippedScope` records files intentionally excluded by ignore rules or defaults.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IncompleteClass {
    /// Hard abnormal failure (syntax error, budget exhaustion, read error). Triggers exit `3` when zero findings.
    AnalysisDegradation,
    /// Routine documented gap outside a language's promised **Precision tier**. Exit `0` unless `--strict-complete`.
    PrecisionTierGap,
    /// File or directory skipped by `.gitignore`, `.octoscannerignore`, globs, or default exclusions.
    SkippedScope,
}

impl IncompleteClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AnalysisDegradation => "analysis_degradation",
            Self::PrecisionTierGap => "precision_tier_gap",
            Self::SkippedScope => "skipped_scope",
        }
    }
}

impl fmt::Display for IncompleteClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed set of active incomplete-analysis diagnostic codes.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IncompleteCode {
    SourceReadError,
    FileSizeLimitExceeded,
    SyntaxParseError,
    SyntaxDepthLimitExceeded,
    SyntaxNodeBudgetExceeded,
    MatchStateBudgetExceeded,
    LocalFixpointBudgetExceeded,
    FunctionMemoryBudgetExceeded,
    SccFixpointBudgetExceeded,
    ShapeDepthBudgetExceeded,
    PolymorphicTargetBudgetExceeded,
    TraceHopBudgetExceeded,
    ImportedNameBudgetExceeded,
    PreprocBudgetExceeded,
    BuildMetadataError,
    FileTimeoutExceeded,
    ScanTimeoutExceeded,
    ExcludedByIgnoreOrVendor,
    ExcludedByBuildConstraint,
    MissingBuildMetadata,
    UnsupportedLanguageConstruct,
    MissingHeader,
    AmbiguousPreprocessorBranch,
    AmbiguousExternalDefinition,
    DynamicDispatchOrReflection,
    DecoratorIndirection,
}

impl IncompleteCode {
    /// Returns the ADR 0003 completeness class for this code.
    pub const fn class(self) -> IncompleteClass {
        match self {
            Self::SourceReadError
            | Self::FileSizeLimitExceeded
            | Self::SyntaxParseError
            | Self::SyntaxDepthLimitExceeded
            | Self::SyntaxNodeBudgetExceeded
            | Self::MatchStateBudgetExceeded
            | Self::LocalFixpointBudgetExceeded
            | Self::FunctionMemoryBudgetExceeded
            | Self::SccFixpointBudgetExceeded
            | Self::ShapeDepthBudgetExceeded
            | Self::PolymorphicTargetBudgetExceeded
            | Self::TraceHopBudgetExceeded
            | Self::ImportedNameBudgetExceeded
            | Self::PreprocBudgetExceeded
            | Self::BuildMetadataError
            | Self::FileTimeoutExceeded
            | Self::ScanTimeoutExceeded => IncompleteClass::AnalysisDegradation,
            Self::UnsupportedLanguageConstruct
            | Self::MissingHeader
            | Self::MissingBuildMetadata
            | Self::AmbiguousPreprocessorBranch
            | Self::AmbiguousExternalDefinition
            | Self::DynamicDispatchOrReflection
            | Self::DecoratorIndirection => IncompleteClass::PrecisionTierGap,
            Self::ExcludedByIgnoreOrVendor | Self::ExcludedByBuildConstraint => {
                IncompleteClass::SkippedScope
            }
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceReadError => "SOURCE_READ_ERROR",
            Self::FileSizeLimitExceeded => "FILE_SIZE_LIMIT_EXCEEDED",
            Self::SyntaxParseError => "SYNTAX_PARSE_ERROR",
            Self::SyntaxDepthLimitExceeded => "SYNTAX_DEPTH_LIMIT_EXCEEDED",
            Self::SyntaxNodeBudgetExceeded => "SYNTAX_NODE_BUDGET_EXCEEDED",
            Self::MatchStateBudgetExceeded => "MATCH_STATE_BUDGET_EXCEEDED",
            Self::LocalFixpointBudgetExceeded => "LOCAL_FIXPOINT_BUDGET_EXCEEDED",
            Self::FunctionMemoryBudgetExceeded => "FUNCTION_MEMORY_BUDGET_EXCEEDED",
            Self::SccFixpointBudgetExceeded => "SCC_FIXPOINT_BUDGET_EXCEEDED",
            Self::ShapeDepthBudgetExceeded => "SHAPE_DEPTH_BUDGET_EXCEEDED",
            Self::PolymorphicTargetBudgetExceeded => "POLYMORPHIC_TARGET_BUDGET_EXCEEDED",
            Self::TraceHopBudgetExceeded => "TRACE_HOP_BUDGET_EXCEEDED",
            Self::ImportedNameBudgetExceeded => "IMPORTED_NAME_BUDGET_EXCEEDED",
            Self::PreprocBudgetExceeded => "PREPROC_BUDGET_EXCEEDED",
            Self::BuildMetadataError => "BUILD_METADATA_ERROR",
            Self::FileTimeoutExceeded => "FILE_TIMEOUT_EXCEEDED",
            Self::ScanTimeoutExceeded => "SCAN_TIMEOUT_EXCEEDED",
            Self::ExcludedByIgnoreOrVendor => "EXCLUDED_BY_IGNORE_OR_VENDOR",
            Self::ExcludedByBuildConstraint => "EXCLUDED_BY_BUILD_CONSTRAINT",
            Self::MissingBuildMetadata => "MISSING_BUILD_METADATA",
            Self::UnsupportedLanguageConstruct => "UNSUPPORTED_LANGUAGE_CONSTRUCT",
            Self::MissingHeader => "MISSING_HEADER",
            Self::AmbiguousPreprocessorBranch => "AMBIGUOUS_PREPROCESSOR_BRANCH",
            Self::AmbiguousExternalDefinition => "AMBIGUOUS_EXTERNAL_DEFINITION",
            Self::DynamicDispatchOrReflection => "DYNAMIC_DISPATCH_OR_REFLECTION",
            Self::DecoratorIndirection => "DECORATOR_INDIRECTION",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::SourceReadError => "failed to read source file",
            Self::FileSizeLimitExceeded => "file size limit exceeded",
            Self::SyntaxParseError => "syntax parse error in source file",
            Self::SyntaxDepthLimitExceeded => "syntax depth limit exceeded",
            Self::SyntaxNodeBudgetExceeded => "syntax node budget exceeded",
            Self::MatchStateBudgetExceeded => "matcher state budget exceeded",
            Self::LocalFixpointBudgetExceeded => {
                "intraprocedural taint CFG iteration budget exceeded"
            }
            Self::FunctionMemoryBudgetExceeded => {
                "taint analysis of a function ended early because it needs too much memory; findings and notes in it and its callers may be missing; split the function or exclude the file (--verbose-incomplete shows where)"
            }
            Self::SccFixpointBudgetExceeded => "interprocedural SCC round budget exceeded",
            Self::ShapeDepthBudgetExceeded => "taint path depth or count limit exceeded (folded)",
            Self::PolymorphicTargetBudgetExceeded => "polymorphic call target limit exceeded",
            Self::TraceHopBudgetExceeded => "taint trace hop limit exceeded",
            Self::ImportedNameBudgetExceeded => {
                "an imported name may stand for more names than are followed"
            }
            Self::PreprocBudgetExceeded => {
                "preprocessor budget exceeded (macro recursion or expansion, or depth of an #if condition)"
            }
            Self::BuildMetadataError => "failed to load or parse project build metadata",
            Self::FileTimeoutExceeded => "per-file analysis timeout exceeded",
            Self::ScanTimeoutExceeded => "overall scan timeout exceeded",
            Self::ExcludedByIgnoreOrVendor => "excluded by ignore rules or default scope",
            Self::ExcludedByBuildConstraint => {
                "excluded by build constraint or target platform filename suffix"
            }
            Self::MissingBuildMetadata => {
                "missing build or project metadata (e.g. go.mod, go.work, compile_commands.json)"
            }
            Self::UnsupportedLanguageConstruct => "unmodeled language construct",
            Self::MissingHeader => "included header file could not be resolved",
            Self::AmbiguousPreprocessorBranch => {
                "preprocessor result depends on an unknown macro or differs between builds; analyzing the variants conservatively"
            }
            Self::AmbiguousExternalDefinition => {
                "duplicate external symbol definitions across translation units"
            }
            Self::DynamicDispatchOrReflection => {
                "dynamic dispatch or reflection outside precision tier"
            }
            Self::DecoratorIndirection => "decorated function indirection outside precision tier",
        }
    }
}

impl fmt::Display for IncompleteCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Compact `Copy` site-deduplication key for O(1) completeness tracking.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct IncompleteSiteKey {
    pub file: FileId,
    pub span: ByteSpan,
    pub code: IncompleteCode,
    pub rule: Option<RuleId>,
}

impl IncompleteSiteKey {
    pub const fn new(
        file: FileId,
        span: ByteSpan,
        code: IncompleteCode,
        rule: Option<RuleId>,
    ) -> Self {
        Self {
            file,
            span,
            code,
            rule,
        }
    }
}

/// Worker-local lock-free O(1) deduplicating collector of incomplete-analysis sites.
#[derive(Clone, Debug, Default)]
pub struct IncompleteCollector {
    sites: FxHashSet<IncompleteSiteKey>,
}

impl IncompleteCollector {
    /// Creates an empty collector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a site key in O(1) amortized time.
    pub fn record(&mut self, key: IncompleteSiteKey) -> bool {
        self.sites.insert(key)
    }

    /// Keeps only the sites `keep` accepts.
    pub fn retain(&mut self, keep: impl FnMut(&IncompleteSiteKey) -> bool) {
        self.sites.retain(keep);
    }

    /// Merges another worker's collector into `self`.
    pub fn merge(&mut self, other: IncompleteCollector) {
        self.sites.extend(other.sites);
    }

    /// Returns the number of unique recorded sites.
    pub fn len(&self) -> usize {
        self.sites.len()
    }

    /// Returns whether no sites have been recorded.
    pub fn is_empty(&self) -> bool {
        self.sites.is_empty()
    }

    /// Iterates over unique recorded sites in arbitrary order.
    pub fn iter(&self) -> impl Iterator<Item = &IncompleteSiteKey> {
        self.sites.iter()
    }
}
