//! Which files `.octoscannerignore`, `.gitignore` and git's `info/exclude` leave out.
//!
//! `scan` and `watch` both ask here. The `ignore` crate parses and matches the patterns, but its
//! own walk opens whatever has the name of an ignore file, also a pipe or an endless device.

use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use octo_core::limits::MAX_IGNORE_FILE_BYTES;
use octo_lang::read_regular_file;
use rustc_hash::FxHashMap;
use std::io;
use std::path::{Path, PathBuf};

/// The ignore files of one kind, by the folder in which their patterns count.
type ByFolder = FxHashMap<PathBuf, Gitignore>;

pub(crate) struct IgnoreRules {
    octoscannerignore: ByFolder,
    /// The user's own ignore file for git and those of the project, unless git's do not count.
    git: Option<GitRules>,
    unused: Vec<String>,
}

struct GitRules {
    gitignore: ByFolder,
    exclude: ByFolder,
    global: Gitignore,
}

impl IgnoreRules {
    /// The rules that hold directly in the folder `root`: its own and those of the folders above.
    pub(crate) fn new(root: &Path, no_gitignore: bool) -> Self {
        let mut rules = Self {
            octoscannerignore: ByFolder::default(),
            git: (!no_gitignore).then(|| GitRules {
                gitignore: ByFolder::default(),
                exclude: ByFolder::default(),
                global: Gitignore::global().0,
            }),
            unused: Vec::new(),
        };
        for dir in root.ancestors() {
            rules.add_folder(dir);
        }
        rules
    }

    /// Adds the ignore files of the folder `dir`, which has to be an absolute path.
    pub(crate) fn add_folder(&mut self, dir: &Path) {
        let unused = &mut self.unused;
        add_file(
            &mut self.octoscannerignore,
            dir,
            ".octoscannerignore",
            unused,
        );
        if let Some(git) = &mut self.git {
            add_file(&mut git.gitignore, dir, ".gitignore", unused);
            match shared_git_folder(dir) {
                Ok(folder) => add_file(&mut git.exclude, dir, folder.join("info/exclude"), unused),
                Err(reason) => unused.push(reason),
            }
        }
    }

    /// Whether the last matching pattern leaves out `path`, an absolute path in an added folder.
    /// Whether a folder above it is left out is a question of its own.
    pub(crate) fn is_ignored(&self, path: &Path, is_dir: bool) -> bool {
        let nearest = |files: &ByFolder| {
            (path.ancestors().skip(1))
                .filter_map(|dir| files.get(dir))
                .map(|patterns| patterns.matched(path, is_dir).map(|_| ()))
                .find(|found| !found.is_none())
                .unwrap_or(Match::None)
        };
        let mut found = nearest(&self.octoscannerignore);
        if let Some(git) = &self.git {
            found = found
                .or(nearest(&git.gitignore))
                .or(nearest(&git.exclude))
                .or(git.global.matched(path, is_dir).map(|_| ()));
        }
        found.is_ignore()
    }

    /// The ignore files that exist but were not used, with the reason.
    pub(crate) fn take_unused(&mut self) -> Vec<String> {
        std::mem::take(&mut self.unused)
    }
}

/// Adds the patterns of `file`, seen from `dir`, if there is such a file.
fn add_file(files: &mut ByFolder, dir: &Path, file: impl AsRef<Path>, unused: &mut Vec<String>) {
    let file = dir.join(file);
    match read(&file) {
        Ok(None) => {}
        Ok(Some(text)) => {
            let mut patterns = GitignoreBuilder::new(dir);
            for line in text.trim_start_matches('\u{feff}').lines() {
                // As in git, a pattern that is not valid matches nothing.
                let _ = patterns.add_line(Some(file.clone()), line);
            }
            match patterns.build() {
                Ok(patterns) => {
                    files.insert(dir.to_path_buf(), patterns);
                }
                Err(err) => unused.push(format!("`{}`: {err}", file.display())),
            }
        }
        Err(reason) => unused.push(reason),
    }
}

/// Where git keeps what all worktrees of the repository in `dir` share. In a linked worktree and
/// in a submodule, `.git` is a file that names the folder.
fn shared_git_folder(dir: &Path) -> Result<PathBuf, String> {
    let git = dir.join(".git");
    if git.is_dir() {
        return Ok(git);
    }
    let Some(text) = read(&git)? else {
        return Ok(git);
    };
    let folder = dir.join(text.strip_prefix("gitdir: ").unwrap_or(&text).trim_end());
    Ok(match read(&folder.join("commondir"))? {
        Some(common) => folder.join(common.trim_end()),
        None => folder,
    })
}

/// The text of a file, or `None` if there is no such file.
fn read(path: &Path) -> Result<Option<String>, String> {
    match read_regular_file(path, MAX_IGNORE_FILE_BYTES) {
        Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("`{}`: {err}", path.display())),
    }
}
