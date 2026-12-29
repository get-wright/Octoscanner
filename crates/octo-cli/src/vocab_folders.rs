//! Reads the folders of `--vocab`: the files in their `python/` and `go/` folders, in which a user
//! describes library functions (ADR 0006).

use crate::watch::{collect_yaml_files, is_yaml_file, sorted_entries};
use octo_core::{LanguageId, Vocab};
use octo_lang::vocab::{self, Author, Vocabs};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::SystemTime;

/// The shipped entries, and those of the files in `folders` in place of the shipped ones for the
/// same functions.
pub(crate) fn read_vocab_folders(folders: &[PathBuf]) -> Result<Vocabs, String> {
    let mut entries = UserEntries::default();
    for ((_, language), path) in discover_files(folders, false)? {
        add_file(&mut entries, language, &path, &read_file(&path)?)?;
    }
    Ok(entries.finish())
}

type Files = BTreeMap<(PathBuf, LanguageId), PathBuf>;

fn discover_files(folders: &[PathBuf], allow_empty: bool) -> Result<Files, String> {
    // By canonical path and language, so a file reached twice is read once.
    let mut files = BTreeMap::new();
    for folder in folders {
        for (of_file, path) in vocab_files(folder, allow_empty)? {
            files.entry(of_file).or_insert(path);
        }
    }
    Ok(files)
}

fn read_file(path: &Path) -> Result<String, String> {
    fs::read_to_string(path)
        .map_err(|err| format!("failed to read vocab file `{}`: {err}", path.display()))
}

#[derive(Default)]
struct UserEntries {
    python: Vocab,
    go: Vocab,
}

impl UserEntries {
    fn finish(self) -> Vocabs {
        let mut vocabs = Vocabs::default();
        vocabs.python.add_packages_of(self.python);
        vocabs.go.add_packages_of(self.go);
        vocabs
    }
}

fn add_file(
    vocabs: &mut UserEntries,
    language: LanguageId,
    path: &Path,
    source: &str,
) -> Result<(), String> {
    let entries = match language {
        LanguageId::Go => &mut vocabs.go,
        _ => &mut vocabs.python,
    };
    vocab::read(
        Author::User(language),
        entries,
        &path.display().to_string(),
        source,
    )
    .map_err(|err| err.to_string())
}

/// Reuse unchanged YAML while polling. A replacement can keep the timestamp
/// and length, so check the file identity and change time where available.
#[derive(PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
    #[cfg(not(unix))]
    created: Option<SystemTime>,
}

impl FileStamp {
    fn read(path: &Path) -> Result<Self, String> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;

        let meta = fs::metadata(path)
            .map_err(|err| format!("failed to access `{}`: {err}", path.display()))?;
        Ok(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            identity: (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()),
            #[cfg(not(unix))]
            created: meta.created().ok(),
        })
    }
}

#[derive(PartialEq)]
struct VocabFile {
    path: PathBuf,
    stamp: FileStamp,
    source: Rc<String>,
}

#[derive(PartialEq)]
pub(crate) struct VocabFiles(BTreeMap<(PathBuf, LanguageId), VocabFile>);

impl VocabFiles {
    /// Watch can start before the first file is saved and continue after the last is deleted.
    pub(crate) fn for_watch(folders: &[PathBuf], previous: Option<&Self>) -> Result<Self, String> {
        let mut sources = BTreeMap::new();
        for (key, path) in discover_files(folders, true)? {
            let stamp = FileStamp::read(&path)?;
            let source = match previous.and_then(|files| files.0.get(&key)) {
                Some(old) if stamp.modified.is_some() && old.stamp == stamp && old.path == path => {
                    Rc::clone(&old.source)
                }
                _ => Rc::new(read_file(&path)?),
            };
            sources.insert(
                key,
                VocabFile {
                    path,
                    stamp,
                    source,
                },
            );
        }
        Ok(Self(sources))
    }

    pub(crate) fn parse(&self) -> Result<Vocabs, String> {
        let mut entries = UserEntries::default();
        for ((_, language), file) in &self.0 {
            add_file(&mut entries, *language, &file.path, &file.source)?;
        }
        Ok(entries.finish())
    }
}

/// The vocab files of one folder by their canonical paths and the languages of their sub-folders.
fn vocab_files(folder: &Path, allow_empty: bool) -> Result<Files, String> {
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
