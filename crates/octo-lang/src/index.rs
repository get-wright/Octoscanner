//! Minimal `ProgramIndex` / `LanguageIndexAdapter` seam inside `octo-lang` (ADR 0004).
//!
//! Python and C implement [`LanguageIndexAdapter`] today; future Go and C++ adapters
//! plug into [`ProgramIndex`] without changing `octo-taint`.

use crate::c_index::{CFileIndexSummary, CIndexConfig, build_c_program_model_from_summaries};
use crate::python_index::{
    FileIndexSummary, PythonIndexConfig, build_program_model_from_summaries,
};
use octo_core::{LanguageId, PathExistenceProbe, ProgramModel};

/// Language-tagged lightweight file summary fed into [`ProgramIndex`].
#[derive(Clone, Debug)]
pub enum LanguageFileSummary {
    Python(FileIndexSummary),
    C(CFileIndexSummary),
}

/// Per-language adapter producing an immutable [`ProgramModel`] from lightweight file summaries.
pub trait LanguageIndexAdapter {
    /// Target language handled by this adapter.
    fn language(&self) -> LanguageId;

    /// Builds a [`ProgramModel`] for the given summaries using the injected [`PathExistenceProbe`].
    fn build_model(
        &self,
        summaries: &[LanguageFileSummary],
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
        summaries: &[LanguageFileSummary],
        probe: &mut dyn PathExistenceProbe,
    ) -> ProgramModel {
        let py_summaries: Vec<FileIndexSummary> = summaries
            .iter()
            .filter_map(|s| match s {
                LanguageFileSummary::Python(p) => Some(p.clone()),
                LanguageFileSummary::C(_) => None,
            })
            .collect();
        build_program_model_from_summaries(&py_summaries, &self.config, probe)
    }
}

/// Concrete C [`LanguageIndexAdapter`].
#[derive(Clone, Debug, Default)]
pub struct CIndexAdapter {
    pub config: CIndexConfig,
}

impl CIndexAdapter {
    pub fn new(config: CIndexConfig) -> Self {
        Self { config }
    }
}

impl LanguageIndexAdapter for CIndexAdapter {
    fn language(&self) -> LanguageId {
        LanguageId::C
    }

    fn build_model(
        &self,
        summaries: &[LanguageFileSummary],
        probe: &mut dyn PathExistenceProbe,
    ) -> ProgramModel {
        let c_summaries: Vec<CFileIndexSummary> = summaries
            .iter()
            .filter_map(|s| match s {
                LanguageFileSummary::C(c) => Some(c.clone()),
                LanguageFileSummary::Python(_) => None,
            })
            .collect();
        build_c_program_model_from_summaries(&c_summaries, &self.config, probe)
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

    /// Creates an index configured with [`PythonIndexAdapter`].
    pub fn python_only(config: PythonIndexConfig) -> Self {
        Self::new(vec![Box::new(PythonIndexAdapter::new(config))])
    }

    /// Creates an index configured with [`CIndexAdapter`].
    pub fn c_only(config: CIndexConfig) -> Self {
        Self::new(vec![Box::new(CIndexAdapter::new(config))])
    }

    /// Builds an immutable [`ProgramModel`] for `language` from language-tagged summaries.
    pub fn build_model(
        &self,
        language: LanguageId,
        summaries: &[LanguageFileSummary],
        probe: &mut dyn PathExistenceProbe,
    ) -> ProgramModel {
        for adapter in &self.adapters {
            if adapter.language() == language {
                return adapter.build_model(summaries, probe);
            }
        }
        ProgramModel::default()
    }

    /// Builds an immutable Python [`ProgramModel`] using the injected [`PathExistenceProbe`].
    pub fn build_program_model(
        &self,
        language: LanguageId,
        summaries: &[FileIndexSummary],
        probe: &mut dyn PathExistenceProbe,
    ) -> ProgramModel {
        let wrapped: Vec<LanguageFileSummary> = summaries
            .iter()
            .cloned()
            .map(LanguageFileSummary::Python)
            .collect();
        self.build_model(language, &wrapped, probe)
    }
}
