use crate::span::YamlLocation;
use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

/// Documented rule severity spellings from the compatibility contract.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Info,
    Warning,
    Error,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INFO" => Some(Self::Info),
            "WARNING" => Some(Self::Warning),
            "ERROR" => Some(Self::Error),
            "LOW" => Some(Self::Low),
            "MEDIUM" => Some(Self::Medium),
            "HIGH" => Some(Self::High),
            "CRITICAL" => Some(Self::Critical),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warning => "WARNING",
            Self::Error => "ERROR",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    /// Maps rule severity to the OASIS SARIF 2.1.0 `level` enum (`error`, `warning`, `note`).
    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::Error | Self::High => "error",
            Self::Warning | Self::Medium => "warning",
            Self::Info | Self::Low => "note",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported rule execution modes.
#[derive(
    Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum RuleMode {
    #[default]
    Search,
    Taint,
}

impl RuleMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "search" => Some(Self::Search),
            "taint" => Some(Self::Taint),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Search => "search",
            Self::Taint => "taint",
        }
    }
}

impl fmt::Display for RuleMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Taint clause category for exactness normalization.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaintClauseKind {
    Source,
    Sanitizer,
    Sink,
}

/// Frozen omitted `exact` defaults per ADR 0001.
#[derive(Copy, Clone, Debug)]
pub struct ExactnessDefaults;

impl ExactnessDefaults {
    pub const SOURCE: bool = false;
    pub const SANITIZER: bool = false;
    pub const SINK: bool = true;

    /// Returns the frozen default `exact` flag for the given taint clause kind.
    pub const fn for_kind(kind: TaintClauseKind) -> bool {
        match kind {
            TaintClauseKind::Source => Self::SOURCE,
            TaintClauseKind::Sanitizer => Self::SANITIZER,
            TaintClauseKind::Sink => Self::SINK,
        }
    }
}

/// Canonical fail-closed rule configuration diagnostic codes.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum RuleConfigErrorCode {
    #[serde(rename = "E_UNSUPPORTED_OPERATOR")]
    UnsupportedOperator,
    #[serde(rename = "E_UNSUPPORTED_OPTION")]
    UnsupportedOption,
    #[serde(rename = "E_FOCUS_UNBOUND")]
    FocusUnbound,
    #[serde(rename = "E_PATTERN_PARSE")]
    PatternParse,
    #[serde(rename = "E_RULE_SHAPE")]
    RuleShape,
    #[serde(rename = "E_DUPLICATE_RULE_ID")]
    DuplicateRuleId,
}

impl RuleConfigErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedOperator => "E_UNSUPPORTED_OPERATOR",
            Self::UnsupportedOption => "E_UNSUPPORTED_OPTION",
            Self::FocusUnbound => "E_FOCUS_UNBOUND",
            Self::PatternParse => "E_PATTERN_PARSE",
            Self::RuleShape => "E_RULE_SHAPE",
            Self::DuplicateRuleId => "E_DUPLICATE_RULE_ID",
        }
    }
}

impl fmt::Display for RuleConfigErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured diagnostic emitted during fail-closed rule compilation.
#[derive(Clone, Debug, Eq, PartialEq, Error, Serialize, Deserialize)]
pub struct RuleConfigError {
    pub code: RuleConfigErrorCode,
    pub rule_id: Option<String>,
    pub location: YamlLocation,
    pub span_text: Option<String>,
    pub message: String,
}

impl RuleConfigError {
    pub fn new(
        code: RuleConfigErrorCode,
        rule_id: Option<String>,
        location: YamlLocation,
        span_text: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            rule_id,
            location,
            span_text,
            message: message.into(),
        }
    }
}

impl fmt::Display for RuleConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "error[{}]: {}", self.code, self.message)?;
        if let Some(rule_id) = &self.rule_id {
            write!(f, " (rule `{rule_id}`)")?;
        }
        write!(f, "\n  --> {}", self.location)?;
        if let Some(span_text) = &self.span_text
            && !span_text.is_empty()
        {
            let preview = span_text.trim();
            if !preview.is_empty() {
                write!(f, "\n  | {preview}")?;
            }
        }
        Ok(())
    }
}
