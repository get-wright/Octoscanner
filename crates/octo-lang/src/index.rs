//! Minimal `ProgramIndex` / `LanguageIndexAdapter` seam inside `octo-lang` (ADR 0004).
//!
//! Python and Go implement [`LanguageIndexAdapter`] today; future C (#13) and C++
//! adapters plug into [`ProgramIndex`] without changing `octo-taint`.

use crate::go_index::{GoFileIndexSummary, GoIndexConfig, build_go_program_model_from_summaries};
use crate::python_index::{
    FileIndexSummary, PythonIndexConfig, build_program_model_from_summaries,
};
use octo_core::{LanguageId, PathExistenceProbe, ProgramModel};

/// Language-tagged lightweight file summary dispatched through [`ProgramIndex`].
#[derive(Clone, Debug)]
pub enum IndexedFileSummary {
    Python(FileIndexSummary),
    Go(GoFileIndexSummary),
}

impl IndexedFileSummary {
    /// Returns the source language of this summary.
    pub fn language(&self) -> LanguageId {
        match self {
            Self::Python(_) => LanguageId::Python,
            Self::Go(_) => LanguageId::Go,
        }
    }
}

/// Per-language adapter producing an immutable [`ProgramModel`] from lightweight file summaries.
pub trait LanguageIndexAdapter {
    /// Target language handled by this adapter.
    fn language(&self) -> LanguageId;

    /// Builds a [`ProgramModel`] for the given summaries using the injected [`PathExistenceProbe`].
    fn build_model(
        &self,
        summaries: &[IndexedFileSummary],
        probe: &mut dyn PathExistenceProbe,
    ) -> ProgramModel;
}

/// Concrete Python [`LanguageIndexAdapter`].
#[derive(Clone, Debug, Default)]
pub struct PythonIndexAdapter {
    pub config: PythonIndexConfig,
}

impl PythonIndexAdapter {
    pub fn new(config: PythonIndexConfig) -> Self {
        Self { config }
    }
}

impl LanguageIndexAdapter for PythonIndexAdapter {
    fn language(&self) -> LanguageId {
        LanguageId::Python
    }

    fn build_model(
        &self,
        summaries: &[IndexedFileSummary],
        probe: &mut dyn PathExistenceProbe,
    ) -> ProgramModel {
        let py: Vec<FileIndexSummary> = summaries
            .iter()
            .filter_map(|s| match s {
                IndexedFileSummary::Python(p) => Some(p.clone()),
                _ => None,
            })
            .collect();
        build_program_model_from_summaries(&py, &self.config, probe)
    }
}

/// Concrete Go [`LanguageIndexAdapter`].
#[derive(Clone, Debug, Default)]
pub struct GoIndexAdapter {
    pub config: GoIndexConfig,
}

impl GoIndexAdapter {
    pub fn new(config: GoIndexConfig) -> Self {
        Self { config }
    }
}

impl LanguageIndexAdapter for GoIndexAdapter {
    fn language(&self) -> LanguageId {
        LanguageId::Go
    }

    fn build_model(
        &self,
        summaries: &[IndexedFileSummary],
        probe: &mut dyn PathExistenceProbe,
    ) -> ProgramModel {
        let go: Vec<GoFileIndexSummary> = summaries
            .iter()
            .filter_map(|s| match s {
                IndexedFileSummary::Go(g) => Some(g.clone()),
                _ => None,
            })
            .collect();
        build_go_program_model_from_summaries(&go, &self.config, probe)
    }
}

/// Coordinator that dispatches lightweight file summaries to registered [`LanguageIndexAdapter`]s.
pub struct ProgramIndex {
    adapters: Vec<Box<dyn LanguageIndexAdapter>>,
}

impl ProgramIndex {
    /// Creates a new index containing the supplied language adapters.
    pub fn new(adapters: Vec<Box<dyn LanguageIndexAdapter>>) -> Self {
        Self { adapters }
    }

    /// Creates a default index configured with [`PythonIndexAdapter`].
    pub fn python_only(config: PythonIndexConfig) -> Self {
        Self::new(vec![Box::new(PythonIndexAdapter::new(config))])
    }

    /// Creates an index configured with [`GoIndexAdapter`].
    pub fn go_only(config: GoIndexConfig) -> Self {
        Self::new(vec![Box::new(GoIndexAdapter::new(config))])
    }

    /// Builds an immutable [`ProgramModel`] for `language` using the injected [`PathExistenceProbe`].
    pub fn build_program_model(
        &self,
        language: LanguageId,
        summaries: &[IndexedFileSummary],
        probe: &mut dyn PathExistenceProbe,
    ) -> ProgramModel {
        for adapter in &self.adapters {
            if adapter.language() == language {
                return adapter.build_model(summaries, probe);
            }
        }
        ProgramModel::default()
    }
}
