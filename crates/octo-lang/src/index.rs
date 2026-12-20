//! Minimal `ProgramIndex` / `LanguageIndexAdapter` seam inside `octo-lang` (ADR 0004).
//!
//! Python, Go, C, and C++ all implement [`LanguageIndexAdapter`] and plug into
//! [`ProgramIndex`] without changing `octo-taint`.

use crate::c_index::{CFileIndexSummary, CIndexConfig, build_c_program_model_from_summaries};
use crate::cpp_index::{
    CppFileIndexSummary, CppIndexConfig, build_cpp_program_model_from_summaries,
};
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
    C(CFileIndexSummary),
    Cpp(CppFileIndexSummary),
}

impl IndexedFileSummary {
    /// Returns the source language of this summary.
    pub fn language(&self) -> LanguageId {
        match self {
            Self::Python(_) => LanguageId::Python,
            Self::Go(_) => LanguageId::Go,
            Self::C(_) => LanguageId::C,
            Self::Cpp(_) => LanguageId::Cpp,
        }
    }
}

/// Alias retained for callers referring to [`IndexedFileSummary`] as `LanguageFileSummary`.
pub type LanguageFileSummary = IndexedFileSummary;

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
        summaries: &[IndexedFileSummary],
        probe: &mut dyn PathExistenceProbe,
    ) -> ProgramModel {
        let c_summaries: Vec<CFileIndexSummary> = summaries
            .iter()
            .filter_map(|s| match s {
                IndexedFileSummary::C(c) => Some(c.clone()),
                _ => None,
            })
            .collect();
        build_c_program_model_from_summaries(&c_summaries, &self.config, probe)
    }
}

/// Concrete C++ [`LanguageIndexAdapter`].
#[derive(Clone, Debug, Default)]
pub struct CppIndexAdapter {
    pub config: CppIndexConfig,
}

impl CppIndexAdapter {
    pub fn new(config: CppIndexConfig) -> Self {
        Self { config }
    }
}

impl LanguageIndexAdapter for CppIndexAdapter {
    fn language(&self) -> LanguageId {
        LanguageId::Cpp
    }

    fn build_model(
        &self,
        summaries: &[IndexedFileSummary],
        probe: &mut dyn PathExistenceProbe,
    ) -> ProgramModel {
        let cpp_summaries: Vec<CppFileIndexSummary> = summaries
            .iter()
            .filter_map(|s| match s {
                IndexedFileSummary::Cpp(c) => Some(c.clone()),
                _ => None,
            })
            .collect();
        build_cpp_program_model_from_summaries(&cpp_summaries, &self.config, probe)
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

    /// Creates an index configured with [`GoIndexAdapter`].
    pub fn go_only(config: GoIndexConfig) -> Self {
        Self::new(vec![Box::new(GoIndexAdapter::new(config))])
    }

    /// Creates an index configured with [`CIndexAdapter`].
    pub fn c_only(config: CIndexConfig) -> Self {
        Self::new(vec![Box::new(CIndexAdapter::new(config))])
    }

    /// Creates an index configured with [`CppIndexAdapter`].
    pub fn cpp_only(config: CppIndexConfig) -> Self {
        Self::new(vec![Box::new(CppIndexAdapter::new(config))])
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

    /// Alias for [`Self::build_program_model`] accepting [`IndexedFileSummary`] slices.
    pub fn build_model(
        &self,
        language: LanguageId,
        summaries: &[IndexedFileSummary],
        probe: &mut dyn PathExistenceProbe,
    ) -> ProgramModel {
        self.build_program_model(language, summaries, probe)
    }
}
