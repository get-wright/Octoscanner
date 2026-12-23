//! Finds the scanned files that an `#include` may mean when its include directory is not known,
//! and decides which functions of those files a call can reach.
//!
//! In C and C++ the text of a header belongs to every file that includes it, so its `static`
//! functions can be called there. This only makes those functions reachable: the header is not
//! expanded into the including file, and its macros and types stay unknown there.

use octo_core::{
    ByteSpan, CallResolution, FileId, FuncId, IncompleteCode, IncompleteSiteKey, OriginSpan,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::borrow::Cow;
use std::collections::BTreeSet;

/// What the preprocessor learned about a file besides the text it expands to.
#[derive(Clone, Debug, Default)]
pub struct IncludeFacts {
    /// The `#include`s that were not found, sorted by path, also those inside headers that were.
    pub unresolved: Vec<UnresolvedInclude>,
    /// Sorted names of the macros that a call may name, also from branches that are not taken.
    pub macros: Vec<String>,
    /// The parts of the expanded text that depend on a condition nobody told us, in order.
    pub(crate) conditional: Vec<ByteSpan>,
}

/// An `#include` that was not found.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct UnresolvedInclude {
    /// The target as written.
    pub path: String,
    /// It depends on a condition nobody told us.
    pub conditional: bool,
}

impl IncludeFacts {
    pub(crate) fn is_conditional(&self, expanded: ByteSpan) -> bool {
        let after = self
            .conditional
            .partition_point(|part| part.end <= expanded.start);
        self.conditional
            .get(after)
            .is_some_and(|part| part.start < expanded.end)
    }
}

/// The part of a path after its last separator.
pub fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// `path` without `.` and `..`, or `None` if it leads out of the directory it starts in.
pub fn collapse_path(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// What the path of the file an `#include` names must end in. A leading `..` leads out of a
/// directory that is not known, so only what follows it can be compared. An absolute path names
/// one file outside the include directories.
fn path_ending(include: &str) -> Option<String> {
    let mut rest = include;
    if rest.starts_with(['/', '\\']) {
        return None;
    }
    while let Some(after) = ["./", "../", ".\\", "..\\"]
        .iter()
        .find_map(|dots| rest.strip_prefix(dots))
    {
        rest = after;
    }
    collapse_path(rest).filter(|ending| !ending.is_empty())
}

/// Files by the end of their paths, to find those an `#include` may mean.
pub struct HeaderPaths<'a> {
    by_name: FxHashMap<&'a str, Vec<(usize, &'a str)>>,
}

impl<'a> HeaderPaths<'a> {
    /// `paths` are relative paths with `/`. A file is known by its position in them.
    pub fn new(paths: impl Iterator<Item = &'a str>) -> Self {
        let mut by_name: FxHashMap<&str, Vec<(usize, &str)>> = FxHashMap::default();
        for (idx, path) in paths.enumerate() {
            by_name
                .entry(file_name(path))
                .or_default()
                .push((idx, path));
        }
        Self { by_name }
    }

    /// The file at exactly `path`.
    pub fn at(&self, path: &str) -> Option<usize> {
        let same_name = self.by_name.get(file_name(path))?;
        let found = same_name.iter().find(|&&(_, other)| other == path);
        found.map(|&(idx, _)| idx)
    }

    /// Every file whose path ends in the one that `include` writes. Which of them the build uses
    /// depends on include directories that nobody told us. The nearest is not a better guess:
    /// `<list.h>` written in `src/ui` may mean `src/list.h` and not `src/ui/list.h`.
    pub fn ending_in(&self, include: &str) -> Vec<usize> {
        self.matches(include).map(|(idx, _)| idx).collect()
    }

    /// The files of [`Self::ending_in`], each with the include directory it is meant from.
    fn matches(&self, include: &str) -> impl Iterator<Item = (usize, &'a str)> {
        let ending = path_ending(include);
        let same_name = ending
            .as_deref()
            .and_then(|ending| self.by_name.get(file_name(ending)));
        same_name
            .into_iter()
            .flatten()
            .filter_map(move |&(idx, path)| {
                let dir = path.strip_suffix(ending.as_deref()?)?;
                (dir.is_empty() || dir.ends_with('/')).then_some((idx, dir.trim_end_matches('/')))
            })
    }
}

fn is_below(path: &str, dir: &str) -> bool {
    dir.is_empty()
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// One scanned file, as the lookup sees it.
pub(crate) struct LookupFile<'a> {
    pub(crate) file: FileId,
    pub(crate) path: &'a str,
    pub(crate) unresolved: &'a [UnresolvedInclude],
    /// Names that the file gives to something other than a `static` function with a body in it.
    /// Only those that calls are looked up by matter.
    pub(crate) other_names: Vec<Cow<'a, str>>,
}

/// What an unresolved `#include` may mean, wherever it is written.
struct Target<'a> {
    matches: Vec<usize>,
    /// The part of the project that all matches serve. A directory of headers serves what lies
    /// next to it: `lib/include` serves `lib`, and `test/stubs` does not serve `src`.
    serves: Option<&'a str>,
}

/// The scanned files that the unresolved `#include`s of each file may mean.
pub(crate) struct HeaderLookup<'a> {
    index: FxHashMap<FileId, usize>,
    /// For each file, the targets of its includes, and whether one of the matches is surely meant.
    includes: Vec<Vec<(usize, bool)>>,
    targets: Vec<Target<'a>>,
    /// For each file, the targets it matches.
    matched_by: Vec<Vec<usize>>,
    other_names: FxHashMap<Cow<'a, str>, Vec<usize>>,
}

/// The files whose text may belong to one unit.
pub(crate) struct UnitText {
    /// By file: it may be included.
    may: Vec<bool>,
    /// By target: one of its matches is included in every configuration.
    surely_one_of: Vec<bool>,
}

/// The functions of one file that fit a call.
pub(crate) struct Fitting {
    pub(crate) file: FileId,
    pub(crate) funcs: Vec<(FuncId, OriginSpan)>,
    /// They are there in every configuration.
    pub(crate) always: bool,
}

/// The functions that a call may mean because of an `#include` that was not found.
pub(crate) struct Guess {
    pub(crate) targets: Vec<FuncId>,
    /// The call means one of them, whatever the configuration and the include directories are.
    pub(crate) certain: bool,
    /// They come from more than one header.
    pub(crate) several_headers: bool,
    /// There were more than a call may have.
    pub(crate) exceeded: bool,
}

impl<'a> HeaderLookup<'a> {
    pub(crate) fn new(files: Vec<LookupFile<'a>>) -> Self {
        let paths = HeaderPaths::new(files.iter().map(|f| f.path));
        let mut targets: Vec<Target<'a>> = Vec::new();
        let mut target_ids: FxHashMap<&str, usize> = FxHashMap::default();
        let mut matched_by = vec![Vec::new(); files.len()];
        let mut other_names: FxHashMap<Cow<'_, str>, Vec<usize>> = FxHashMap::default();
        let mut includes = Vec::with_capacity(files.len());
        for file in &files {
            let of_file = file.unresolved.iter().map(|include| {
                let id = *target_ids.entry(&include.path).or_insert_with(|| {
                    let found: Vec<(usize, &str)> = paths.matches(&include.path).collect();
                    for &(header, _) in &found {
                        matched_by[header].push(targets.len());
                    }
                    targets.push(Target {
                        serves: served_by_all(found.iter().map(|&(_, dir)| dir)),
                        matches: found.into_iter().map(|(header, _)| header).collect(),
                    });
                    targets.len() - 1
                });
                let is_served = targets[id]
                    .serves
                    .is_some_and(|part| is_below(file.path, part));
                (id, is_served && !include.conditional)
            });
            includes.push(of_file.collect());
        }
        let index = files.iter().enumerate().map(|(i, f)| (f.file, i)).collect();
        for (idx, file) in files.into_iter().enumerate() {
            for name in file.other_names {
                other_names.entry(name).or_default().push(idx);
            }
        }
        Self {
            index,
            includes,
            targets,
            matched_by,
            other_names,
        }
    }

    /// The files whose text may belong to `unit`, also through headers that were not found
    /// themselves.
    ///
    /// Whether a match can be meant is asked for the file that writes the `#include`, which may be
    /// a header: that is the file its author wrote it for. The answer is then the same for every
    /// unit that includes the header.
    pub(crate) fn text_of(&self, unit: FileId) -> UnitText {
        let unit = self.index[&unit];
        let mut text = UnitText {
            may: vec![false; self.includes.len()],
            surely_one_of: vec![false; self.targets.len()],
        };
        let mut is_seen = vec![false; self.targets.len()];
        text.may[unit] = true;
        let mut queue = vec![unit];
        while let Some(file) = queue.pop() {
            for &(target, _) in &self.includes[file] {
                if std::mem::replace(&mut is_seen[target], true) {
                    continue;
                }
                for &header in &self.targets[target].matches {
                    if !std::mem::replace(&mut text.may[header], true) {
                        queue.push(header);
                    }
                }
            }
        }
        let mut is_sure = vec![false; self.includes.len()];
        is_sure[unit] = true;
        queue.push(unit);
        while let Some(file) = queue.pop() {
            for &(target, sure) in &self.includes[file] {
                if !sure || std::mem::replace(&mut text.surely_one_of[target], true) {
                    continue;
                }
                if let [only] = self.targets[target].matches[..]
                    && !std::mem::replace(&mut is_sure[only], true)
                {
                    queue.push(only);
                }
            }
        }
        text
    }

    /// Whether the text of `file` may belong to the unit of `text`.
    pub(crate) fn may_include(&self, text: &UnitText, file: FileId) -> bool {
        text.may[self.index[&file]]
    }

    /// The functions that a call may mean, out of those in the files of the unit's `text`. A file
    /// with functions of the right name that do not fit the call has an empty entry. `names` are
    /// what the called function goes by.
    ///
    /// The call surely means one of them if every configuration and every choice among the
    /// matching headers has one that fits, and nothing in the text gives such a name to
    /// something else. Otherwise the caller must also expect code that is not known.
    pub(crate) fn guess(
        &self,
        text: &UnitText,
        names: &[&str],
        max_targets: usize,
        candidates: impl Iterator<Item = Fitting>,
    ) -> Option<Guess> {
        let mut origins: FxHashSet<(FileId, ByteSpan)> = FxHashSet::default();
        let mut headers: BTreeSet<FileId> = BTreeSet::new();
        let mut targets = Vec::new();
        let mut has_one: Vec<usize> = Vec::new();
        let mut all_fit = true;
        let mut exceeded = false;
        'files: for candidate in candidates {
            all_fit &= !candidate.funcs.is_empty();
            if candidate.always && !candidate.funcs.is_empty() {
                has_one.push(self.index[&candidate.file]);
            }
            for (func, origin) in candidate.funcs {
                if !origins.insert((origin.file, origin.range)) {
                    continue;
                }
                if targets.len() == max_targets {
                    exceeded = true;
                    break 'files;
                }
                headers.insert(origin.file);
                targets.push(func);
            }
        }
        if targets.is_empty() {
            return None;
        }
        let is_other = |names: &Vec<usize>| names.iter().any(|&file| text.may[file]);
        let certain = all_fit
            && !exceeded
            && !names
                .iter()
                .any(|name| self.other_names.get(*name).is_some_and(is_other))
            && has_one.iter().any(|&file| {
                self.matched_by[file].iter().any(|&target| {
                    text.surely_one_of[target]
                        && self.targets[target]
                            .matches
                            .iter()
                            .all(|m| has_one.contains(m))
                })
            });
        targets.sort_unstable();
        Some(Guess {
            targets,
            certain,
            several_headers: headers.len() > 1,
            exceeded,
        })
    }
}

impl Guess {
    /// Resolves the call at `call` to what was found, and records what that leaves open.
    pub(crate) fn record(
        self,
        call: OriginSpan,
        incomplete: &mut BTreeSet<IncompleteSiteKey>,
    ) -> CallResolution {
        let mut add = |code| {
            incomplete.insert(IncompleteSiteKey::new(call.file, call.range, code, None));
        };
        if self.several_headers {
            add(IncompleteCode::AmbiguousExternalDefinition);
        }
        if self.exceeded {
            add(IncompleteCode::PolymorphicTargetBudgetExceeded);
        }
        CallResolution::Guessed {
            targets: self.targets,
            certain: self.certain,
        }
    }
}

/// The part of the project that lies next to each of `include_dirs`, if one lies in all others.
fn served_by_all<'a>(include_dirs: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let parent = |dir: &'a str| dir.rsplit_once('/').map_or("", |(parent, _)| parent);
    let mut inner: Option<&str> = None;
    for part in include_dirs.map(parent) {
        inner = match inner {
            Some(inner) if inner == part || is_below(inner, part) => Some(inner),
            Some(inner) if !is_below(part, inner) => return None,
            _ => Some(part),
        };
    }
    inner
}
