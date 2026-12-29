//! Reads the folders of `--vocab`: the files in their `python/` and `go/` folders, in which a user
//! describes library functions (ADR 0006).

use crate::watch::{collect_yaml_files, is_yaml_file, sorted_entries};
use octo_core::{LanguageId, Vocab};
use octo_lang::vocab::{self, Author, Vocabs};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// The shipped entries, and those of the files in `folders` in place of the shipped ones for the
/// same functions.
pub(crate) fn read_vocab_folders(folders: &[PathBuf]) -> Result<Vocabs, String> {
    read_folders(folders, false)
}

/// Watch can start before the first file is saved and continue after the last is deleted.
pub(crate) fn read_watch_vocab_folders(folders: &[PathBuf]) -> Result<Vocabs, String> {
    read_folders(folders, true)
}

fn read_folders(folders: &[PathBuf], allow_empty: bool) -> Result<Vocabs, String> {
    // By canonical path and language, so a file that is reached twice is read once.
    let mut files: BTreeMap<(PathBuf, LanguageId), PathBuf> = BTreeMap::new();
    for folder in folders {
        for (of_file, path) in vocab_files(folder, allow_empty)? {
            files.entry(of_file).or_insert(path);
        }
    }
    let (mut python, mut go) = (Vocab::default(), Vocab::default());
    for ((_, language), path) in &files {
        let source = fs::read_to_string(path)
            .map_err(|err| format!("failed to read vocab file `{}`: {err}", path.display()))?;
        let entries = match language {
            LanguageId::Go => &mut go,
            _ => &mut python,
        };
        let author = Author::User(*language);
        vocab::read(author, entries, &path.display().to_string(), &source)
            .map_err(|err| err.to_string())?;
    }
    let mut vocabs = Vocabs::default();
    vocabs.python.add_packages_of(python);
    vocabs.go.add_packages_of(go);
    Ok(vocabs)
}

/// The vocab files of one folder by their canonical paths and the languages of their sub-folders.
fn vocab_files(
    folder: &Path,
    allow_empty: bool,
) -> Result<BTreeMap<(PathBuf, LanguageId), PathBuf>, String> {
    if allow_empty && crate::watcher::path_is_missing(folder) {
        return Ok(BTreeMap::new());
    }
    let meta = fs::metadata(folder).map_err(|err| {
        format!(
            "failed to access `--vocab` folder `{}`: {err}",
            folder.display()
        )
    })?;
    if !meta.is_dir() {
        return Err(format!(
            "`--vocab` path `{}` is not a folder",
            folder.display()
        ));
    }
    let mut files = BTreeMap::new();
    for entry in sorted_entries(folder, "vocab")? {
        let wrong = |why: &str| Err(format!("`{}`: {why}", entry.display()));
        let name = entry.file_name().unwrap_or_default().to_string_lossy();
        // Such as `.git`.
        if name.starts_with('.') {
            continue;
        }
        let meta = fs::metadata(&entry)
            .map_err(|err| format!("failed to access `{}`: {err}", entry.display()))?;
        if !meta.is_dir() {
            if is_yaml_file(&entry) {
                return Err(format!(
                    "`{}` must be in the folder `python` or `go` of the folder given with `--vocab`",
                    entry.display()
                ));
            }
            continue;
        }
        let language = match &*name {
            "python" => LanguageId::Python,
            "go" => LanguageId::Go,
            "c" | "cpp" => return wrong("vocab files for C and C++ are not supported yet"),
            _ => return wrong("the folder of a language is `python` or `go`"),
        };
        let mut of_language = BTreeMap::new();
        collect_yaml_files(&entry, "vocab", &mut of_language)?;
        let of_language = of_language.into_iter();
        files.extend(of_language.map(|(canonical, path)| ((canonical, language), path)));
    }
    if files.is_empty() && !allow_empty {
        return Err(format!(
            "no vocab file (.yaml/.yml) in `--vocab` folder `{}`",
            folder.display()
        ));
    }
    Ok(files)
}
