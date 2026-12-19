use crate::ids::{FileId, RuleId};
use crate::span::ByteSpan;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Categorizes incomplete-analysis events per ADR 0003.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncompleteClass {
    /// Hard failure that compromises the promised precision tier (exit code 3 with 0 findings).
    AnalysisDegradation,
    /// Routine documented gap outside a language's precision tier (exit code 0 unless strict).
    PrecisionTierGap,
    /// Deliberately skipped scope (e.g., build-constraint or excluded file).
    SkippedScope,
}

/// Specific incomplete-analysis diagnostic code.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncompleteCode {
    ParseError,
    PatternParseError,
    MatchStateBudgetExceeded,
    SolverIterationLimit,
    SccRoundLimit,
    ShapeDepthLimit,
    PolymorphicTargetLimit,
    TraceHopLimit,
    FileSizeLimit,
    FileTimeout,
    MissingConfiguredMetadata,
    DynamicDispatchGap,
    ExternalCallGap,
    UnmodeledConstruct,
    SkippedBuildConstraint,
    SkippedExcludedPath,
}

impl IncompleteCode {
    /// Returns the ADR 0003 severity class for this diagnostic code.
    pub const fn class(self) -> IncompleteClass {
        match self {
            Self::ParseError
            | Self::PatternParseError
            | Self::MatchStateBudgetExceeded
            | Self::SolverIterationLimit
            | Self::SccRoundLimit
            | Self::ShapeDepthLimit
            | Self::PolymorphicTargetLimit
            | Self::TraceHopLimit
            | Self::FileSizeLimit
            | Self::FileTimeout
            | Self::MissingConfiguredMetadata => IncompleteClass::AnalysisDegradation,
            Self::DynamicDispatchGap | Self::ExternalCallGap | Self::UnmodeledConstruct => {
                IncompleteClass::PrecisionTierGap
            }
            Self::SkippedBuildConstraint | Self::SkippedExcludedPath => {
                IncompleteClass::SkippedScope
            }
        }
    }

    /// Returns the stable machine-readable string identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ParseError => "parse_error",
            Self::PatternParseError => "pattern_parse_error",
            Self::MatchStateBudgetExceeded => "match_state_budget_exceeded",
            Self::SolverIterationLimit => "solver_iteration_limit",
            Self::SccRoundLimit => "scc_round_limit",
            Self::ShapeDepthLimit => "shape_depth_limit",
            Self::PolymorphicTargetLimit => "polymorphic_target_limit",
            Self::TraceHopLimit => "trace_hop_limit",
            Self::FileSizeLimit => "file_size_limit",
            Self::FileTimeout => "file_timeout",
            Self::MissingConfiguredMetadata => "missing_configured_metadata",
            Self::DynamicDispatchGap => "dynamic_dispatch_gap",
            Self::ExternalCallGap => "external_call_gap",
            Self::UnmodeledConstruct => "unmodeled_construct",
            Self::SkippedBuildConstraint => "skipped_build_constraint",
            Self::SkippedExcludedPath => "skipped_excluded_path",
        }
    }
}

impl fmt::Display for IncompleteCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Compact `Copy` key used for O(1) site-deduplicated incomplete-analysis tracking.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct IncompleteSiteKey {
    pub file: FileId,
    pub span: ByteSpan,
    pub code: IncompleteCode,
    pub rule: Option<RuleId>,
}
