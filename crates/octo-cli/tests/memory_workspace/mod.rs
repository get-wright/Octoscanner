//! A workspace edited from memory: every edit is written to a temporary directory and queued as
//! a [`WatchEvent`].

#![allow(
    dead_code,
    reason = "not every test binary with this module needs all of it"
)]

use octo_cli::engine::{RevisionResult, WatchEvent, WorkspaceEngine, WorkspaceSource};
use octo_lang::normalize_rel_path;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

pub struct InMemoryWatchAdapter {
    files: BTreeMap<String, Arc<str>>,
    queue: Vec<WatchEvent>,
    root: PathBuf,
}

impl InMemoryWatchAdapter {
    /// A workspace with initial `(rel_path, content)` files, without queued events.
    pub fn from_files(
        initial: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> Self {
        let id = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("octo_mem_ws_{}_{id}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let mut adapter = Self {
            files: BTreeMap::new(),
            queue: Vec::new(),
            root: fs::canonicalize(root).unwrap(),
        };
        for (path, content) in initial {
            adapter.write(path, content);
        }
        adapter.queue.clear();
        adapter
    }

    /// Sets or updates a file and queues `Created` or `Modified`.
    pub fn write(&mut self, path: impl Into<String>, content: impl Into<String>) {
        let norm = normalize_rel_path(&path.into());
        let content: Arc<str> = Arc::from(content.into());
        let dest = self.root.join(&norm);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::write(dest, content.as_bytes()).unwrap();
        let existed = self.files.insert(norm.clone(), content).is_some();
        self.queue.push(if existed {
            WatchEvent::Modified(norm)
        } else {
            WatchEvent::Created(norm)
        });
    }

    /// Deletes a file and queues `Deleted`.
    pub fn delete(&mut self, path: impl Into<String>) {
        let norm = normalize_rel_path(&path.into());
        if self.files.remove(&norm).is_some() {
            fs::remove_file(self.root.join(&norm)).unwrap();
        }
        self.queue.push(WatchEvent::Deleted(norm));
    }

    /// Renames `from` to `to` and queues `Renamed`.
    pub fn rename(&mut self, from: impl Into<String>, to: impl Into<String>) {
        let from = normalize_rel_path(&from.into());
        let to = normalize_rel_path(&to.into());
        if let Some(content) = self.files.remove(&from) {
            let dest = self.root.join(&to);
            fs::create_dir_all(dest.parent().unwrap()).unwrap();
            fs::rename(self.root.join(&from), dest).unwrap();
            self.files.insert(to.clone(), content);
        }
        self.queue.push(WatchEvent::Renamed { from, to });
    }

    pub fn push_overflow(&mut self) {
        self.queue.push(WatchEvent::Overflow);
    }

    pub fn drain_events(&mut self) -> Vec<WatchEvent> {
        std::mem::take(&mut self.queue)
    }

    pub fn files(&self) -> &BTreeMap<String, Arc<str>> {
        &self.files
    }
}

impl Drop for InMemoryWatchAdapter {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl WorkspaceSource for InMemoryWatchAdapter {
    fn read_file(&self, rel_path: &str, max_bytes: u64) -> Result<Option<Arc<str>>, String> {
        let norm = normalize_rel_path(rel_path);
        let text = self
            .files
            .get(&norm)
            .ok_or_else(|| format!("file not found: {norm}"))?;
        Ok((text.len() as u64 <= max_bytes).then(|| Arc::clone(text)))
    }

    fn list_files(&self) -> Result<Vec<String>, String> {
        Ok(self.files.keys().cloned().collect())
    }

    fn path_exists(&self, rel_path: &str) -> bool {
        let norm = normalize_rel_path(rel_path);
        let prefix = format!("{norm}/");
        norm.is_empty()
            || self.files.contains_key(&norm)
            || self.files.keys().any(|k| k.starts_with(&prefix))
    }

    fn root_dir(&self) -> &Path {
        &self.root
    }
}

/// Applies everything queued in `adapter` as one revision.
pub trait PollAndApply {
    fn poll_and_apply(&mut self, adapter: &mut InMemoryWatchAdapter) -> RevisionResult;
}

impl PollAndApply for WorkspaceEngine {
    fn poll_and_apply(&mut self, adapter: &mut InMemoryWatchAdapter) -> RevisionResult {
        let events = adapter.drain_events();
        self.apply_events(&events, adapter)
    }
}
