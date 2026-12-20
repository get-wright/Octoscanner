//! Minimal `ProgramIndex` / `LanguageIndexAdapter` seam inside `octo-lang` (ADR 0004).
//!
//! Python implements [`LanguageIndexAdapter`] today; future Go (#11), C (#13), and C++
//! adapters plug into [`ProgramIndex`] without changing `octo-taint`.

use crate::go_index::{GoFileIndexSummary, GoIndexConfig, build_go_program_model_from_summaries};
use crate::python_index::{
    FileIndexSummary, PythonIndexConfig, build_program_model_from_summaries,
};
use octo_core::{LanguageId, PathExistenceProbe, ProgramModel};

/// Per-language adapter producing an immutable [`ProgramModel`] from lightweight file summaries.
pub trait LanguageIndexAdapter {
    /// Target language handled by this adapter.
    fn language(&self) -> LanguageId;

    /// Builds a [`ProgramModel`] for the given summaries using the injected [`PathExistenceProbe`].
    fn build_model(
        &self,
        summaries: &[FileIndexSummary],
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
        summaries: &[FileIndexSummary],
        probe: &mut dyn PathExistenceProbe,
    ) -> ProgramModel {
        build_program_model_from_summaries(summaries, &self.config, probe)
    }
}

/// Concrete Go [`GoIndexAdapter`].
#[derive(Clone, Debug, Default)]
pub struct GoIndexAdapter {
    pub config: GoIndexConfig,
}

impl GoIndexAdapter {
    pub fn new(config: GoIndexConfig) -> Self {
        Self { config }
    }

    pub fn language(&self) -> LanguageId {
        LanguageId::Go
    }

    pub fn build_model(
        &self,
        summaries: &[GoFileIndexSummary],
        probe: &mut dyn PathExistenceProbe,
    ) -> ProgramModel {
        build_go_program_model_from_summaries(summaries, &self.config, probe)
    }
}

/// Coordinator that dispatches lightweight file summaries to registered [`LanguageIndexAdapter`]s.
pub struct ProgramIndex {
    adapters: Vec<Box<dyn LanguageIndexAdapter>>,
    go_adapter: Option<GoIndexAdapter>,
}

impl ProgramIndex {
    /// Creates a new index containing the supplied language adapters.
    pub fn new(adapters: Vec<Box<dyn LanguageIndexAdapter>>) -> Self {
        Self {
            adapters,
            go_adapter: None,
        }
    }

    /// Creates a default index configured with [`PythonIndexAdapter`].
    pub fn python_only(config: PythonIndexConfig) -> Self {
        Self::new(vec![Box::new(PythonIndexAdapter::new(config))])
    }

    /// Creates an index configured with [`GoIndexAdapter`].
    pub fn go_only(config: GoIndexConfig) -> Self {
        Self {
            adapters: Vec::new(),
            go_adapter: Some(GoIndexAdapter::new(config)),
        }
    }

    /// Builds an immutable Go [`ProgramModel`] using the configured [`GoIndexAdapter`].
    pub fn build_go_program_model(
        &self,
        summaries: &[GoFileIndexSummary],
        probe: &mut dyn PathExistenceProbe,
    ) -> ProgramModel {
        match &self.go_adapter {
            Some(adapter) => adapter.build_model(summaries, probe),
            None => ProgramModel::default(),
        }
    }

    /// Builds an immutable [`ProgramModel`] for `language` using the injected [`PathExistenceProbe`].
    pub fn build_program_model(
        &self,
        language: LanguageId,
        summaries: &[FileIndexSummary],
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
