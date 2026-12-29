//! Reads the folders of `--vocab`: the files in their `python/` and `go/` folders, in which a user
//! describes library functions (ADR 0006).

use crate::watch::{collect_yaml_files, is_yaml_file, sorted_entries};
use octo_core::library::LibraryPackages;
use octo_core::{CallSiteKey, LanguageId, ProgramModel, UnusedVocabEntry, Vocab, VocabReport};
use octo_lang::vocab::{self, Author, Vocabs};
use octo_lang::{FileIndexSummary, GoFileIndexSummary, GoWorkspaceMetadata, ScannedPackages};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Use the indexed calls, even for functions the solver can skip for every rule. This also
/// works with two-pass scans where the original CFGs have already been dropped.
pub(crate) struct VocabUsage<'a> {
    packages: &'a ScannedPackages,
    report: VocabReport,
    has_entries: bool,
}

impl VocabUsage<'_> {
    pub fn new(packages: &ScannedPackages, list: bool) -> VocabUsage<'_> {
        VocabUsage {
            packages,
            report: VocabReport {
                unused_count: 0,
                unused: list.then(Vec::new),
            },
            has_entries: false,
        }
    }

    pub fn python<'a>(
        &mut self,
        vocab: &Vocab,
        model: &ProgramModel,
        files: impl Iterator<Item = &'a FileIndexSummary>,
    ) {
        let calls = files.flat_map(|file| {
            file.funcs.iter().flat_map(move |func| {
                func.calls.iter().filter_map(move |call| {
                    let key = CallSiteKey::new(file.file_id, func.callable, call.instr);
                    Some((key, call.explained_by.as_deref()?))
                })
            })
        });
        let packages = self.packages;
        self.collect(LanguageId::Python, vocab, model, calls, |name| {
            packages.python.named_source(name).map(str::to_owned)
        });
    }

    pub fn go<'a>(
        &mut self,
        vocab: &Vocab,
        model: &ProgramModel,
        metadata: &GoWorkspaceMetadata,
        files: impl Iterator<Item = &'a GoFileIndexSummary>,
    ) {
        let calls = files
            .filter(|file| file.build_eval.active)
            .flat_map(|file| {
                file.funcs.iter().flat_map(move |func| {
                    func.calls.iter().filter_map(move |call| {
                        let key = CallSiteKey::new(file.file_id, func.callable, call.instr);
                        Some((key, call.explained_by.as_deref()?))
                    })
                })
            });
        let packages = self.packages;
        self.collect(LanguageId::Go, vocab, model, calls, |name| {
            let dir = metadata.package_dir(name)?;
            if !packages.go_dirs.contains(&dir) {
                return None;
            }
            Some(if dir.is_empty() { ".".to_owned() } else { dir })
        });
    }

    fn collect<'a>(
        &mut self,
        language: LanguageId,
        vocab: &Vocab,
        model: &ProgramModel,
        calls: impl Iterator<Item = (CallSiteKey, &'a LibraryPackages)>,
        named_source: impl Fn(&str) -> Option<String>,
    ) {
        if vocab.user_entries().next().is_none() {
            return;
        }
        self.has_entries = true;
        let mut used = HashSet::new();
        let mut shadowed = HashMap::new();
        for (key, packages) in calls {
            let Some(user) = packages.user.as_deref() else {
                continue;
            };
            let source = packages.shadowed_by(&model.own_packages, key.file);
            if let Some(path) = source {
                // File IDs can depend on edit order in watch. Keep the same path as a cold scan.
                let first = shadowed.entry(user).or_insert(path);
                *first = (*first).min(path);
            } else if model.call_graph.site(&key).is_none_or(|site| {
                site.resolution.is_overridden() || site.resolution.targets().is_empty()
            }) {
                used.insert(user);
            }
        }
        let mut warnings = Vec::new();
        for (package, name, entry) in vocab.user_entries() {
            let source = shadowed.get(entry).copied().map(str::to_owned).or_else(|| {
                if entry.overrides {
                    return None;
                }
                model
                    .own_packages
                    .named_source(package)
                    .map(str::to_owned)
                    .or_else(|| named_source(package))
            });
            if let Some(path) = &source {
                warnings.push((package, name, &entry.location, path.clone()));
            }
            if used.contains(entry) {
                continue;
            }
            self.report.unused_count += 1;
            let Some(unused) = &mut self.report.unused else {
                continue;
            };
            unused.push(UnusedVocabEntry {
                language: language.to_string(),
                function: format!("{package}.{name}"),
                file: entry.location.file.clone(),
                line: entry.location.line,
                shadowed_by: source,
            });
        }
        warnings.sort_by_key(|(package, name, ..)| (*package, *name));
        for (package, name, location, path) in warnings {
            eprintln!(
                "warning: {location}: source in `{path}` takes precedence over the {language} vocab entry for `{package}.{name}`"
            );
        }
    }

    pub fn report(mut self) -> Option<VocabReport> {
        if let Some(unused) = &mut self.report.unused {
            unused.sort_by(|a, b| {
                (&a.language, &a.function, &a.file, a.line).cmp(&(
                    &b.language,
                    &b.function,
                    &b.file,
                    b.line,
                ))
            });
        }
        self.has_entries.then_some(self.report)
    }
}

/// The shipped entries, and those of the files in `folders` in place of the shipped ones for the
/// same functions.
pub(crate) fn read_vocab_folders(folders: &[PathBuf]) -> Result<Vocabs, String> {
    // By canonical path and language, so a file that is reached twice is read once.
    let mut files: BTreeMap<(PathBuf, LanguageId), PathBuf> = BTreeMap::new();
    for folder in folders {
        for (of_file, path) in vocab_files(folder)? {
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
fn vocab_files(folder: &Path) -> Result<BTreeMap<(PathBuf, LanguageId), PathBuf>, String> {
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
    if files.is_empty() {
        return Err(format!(
            "no vocab file (.yaml/.yml) in `--vocab` folder `{}`",
            folder.display()
        ));
    }
    Ok(files)
}
