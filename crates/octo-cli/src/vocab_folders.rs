//! Reads the folders of `--vocab`: the files in their `python/` and `go/` folders, in which a user
//! describes library functions (ADR 0006).

use crate::watch::{collect_yaml_files, is_yaml_file, sorted_entries};
use octo_core::{LanguageId, Vocab};
use octo_lang::vocab::{self, Vocabs};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// The shipped entries, and those of the files in `folders` in place of the shipped ones for the
/// same functions.
pub(crate) fn read_vocab_folders(folders: &[PathBuf]) -> Result<Vocabs, String> {
    // By canonical path, so a file that is reached twice is read once.
    let mut files: BTreeMap<PathBuf, (PathBuf, LanguageId)> = BTreeMap::new();
    for folder in folders {
        for (canonical, file) in vocab_files(folder)? {
            files.entry(canonical).or_insert(file);
        }
    }
    let (mut python, mut go) = (Vocab::default(), Vocab::default());
    for (path, language) in files.values() {
        let source = fs::read_to_string(path)
            .map_err(|err| format!("failed to read vocab file `{}`: {err}", path.display()))?;
        let entries = match language {
            LanguageId::Go => &mut go,
            _ => &mut python,
        };
        vocab::read_user(entries, &path.display().to_string(), &source)
            .map_err(|err| err.to_string())?;
    }
    let mut vocabs = Vocabs::default();
    vocabs.python.add_packages_of(python);
    vocabs.go.add_packages_of(go);
    Ok(vocabs)
}

/// The vocab files of one folder by their canonical paths, each with the language of its
/// sub-folder.
fn vocab_files(folder: &Path) -> Result<BTreeMap<PathBuf, (PathBuf, LanguageId)>, String> {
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
        let meta = fs::metadata(&entry)
            .map_err(|err| format!("failed to access `{}`: {err}", entry.display()))?;
        if !meta.is_dir() {
            if is_yaml_file(&entry) {
                return wrong("a vocab file belongs in `python/` or `go/`");
            }
            continue;
        }
        let language = match &*name {
            "python" => LanguageId::Python,
            "go" => LanguageId::Go,
            "c" | "cpp" => return wrong("vocab files for C and C++ are not supported yet"),
            // Such as `.git`.
            hidden if hidden.starts_with('.') => continue,
            _ => return wrong("the folder of a language is `python` or `go`"),
        };
        let mut of_language = BTreeMap::new();
        collect_yaml_files(&entry, "vocab", &mut of_language)?;
        let of_language = of_language.into_iter();
        files.extend(of_language.map(|(canonical, path)| (canonical, (path, language))));
    }
    if files.is_empty() {
        return Err(format!(
            "no vocab file (.yaml/.yml) in `--vocab` folder `{}`",
            folder.display()
        ));
    }
    Ok(files)
}
