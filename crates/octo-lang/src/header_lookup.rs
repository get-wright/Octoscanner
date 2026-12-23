//! Finds the scanned file that an unresolved `#include` may mean, by the end of its path.
//!
//! In C and C++ the text of a header belongs to every file that includes it, so its `static`
//! functions can be called there. This only makes those functions reachable: the header is not
//! expanded into the including file, and its macros and types stay unknown there.

use octo_core::FileId;
use rustc_hash::{FxHashMap, FxHashSet};

/// For each file, the scanned files that its unresolved `#include`s may mean.
pub(crate) struct HeaderLookup {
    direct: FxHashMap<FileId, Vec<FileId>>,
}

impl HeaderLookup {
    /// `files` are the scanned files with their relative paths and unresolved includes.
    ///
    /// Every file whose path ends in the written one counts. Which of them the build uses
    /// depends on include directories that nobody told us, and the nearest is often the wrong
    /// one: next to `consensus/validation.h`, `<validation.h>` still means the one above it.
    pub(crate) fn new<'a>(
        files: impl Iterator<Item = (FileId, &'a str, &'a [String])> + Clone,
    ) -> Self {
        let mut by_name: FxHashMap<&str, Vec<(FileId, &str)>> = FxHashMap::default();
        for (file, path, _) in files.clone() {
            by_name
                .entry(file_name(path))
                .or_default()
                .push((file, path));
        }
        let direct = files
            .map(|(file, _, includes)| {
                let mut found = Vec::new();
                for include in includes {
                    let ending = include_path_ending(include);
                    let same_name = by_name.get(file_name(&ending)).into_iter().flatten();
                    found.extend(
                        same_name
                            .filter(|(_, path)| path_ends_in(path, &ending))
                            .map(|&(header, _)| header),
                    );
                }
                (file, found)
            })
            .collect();
        Self { direct }
    }

    /// The files whose text may belong to `unit` although an `#include` on the way to them was
    /// not found.
    pub(crate) fn reachable_from(&self, unit: FileId) -> FxHashSet<FileId> {
        let mut seen = FxHashSet::default();
        let mut queue = vec![unit];
        while let Some(file) = queue.pop() {
            for &header in self.direct.get(&file).into_iter().flatten() {
                if seen.insert(header) {
                    queue.push(header);
                }
            }
        }
        seen
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Whether `path` is `ending` or ends in it after a `/`.
pub fn path_ends_in(path: &str, ending: &str) -> bool {
    path.strip_suffix(ending)
        .is_some_and(|before| before.is_empty() || before.ends_with('/'))
}

/// What the path of a file named by an `#include` must end in. A leading `..` leads out of a
/// directory that is not known, so only what follows it can be compared.
pub fn include_path_ending(include: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in include.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts.join("/")
}
