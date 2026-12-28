//! What is known about library functions: how data moves through a call of one, and how many
//! arguments such a call can have. A function of another number of arguments that has the name of
//! one of them is not that function. The entries come from vocab files (ADR 0006).

use crate::without_std_prefix;
use rustc_hash::FxHashMap;
use std::ops::RangeInclusive;

/// Where data is taken from or written to in a call.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Place {
    Receiver,
    /// The argument at this position, counted from 0.
    Arg(usize),
    /// The argument at this position and all that are passed after it.
    ArgsFrom(usize),
    Result,
}

impl Place {
    /// Whether the argument at `position` belongs to this place.
    pub fn has_arg(self, position: usize) -> bool {
        match self {
            Self::Arg(only) => position == only,
            Self::ArgsFrom(first) => position >= first,
            Self::Receiver | Self::Result => false,
        }
    }
}

/// What a write leaves of what its destination held.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum Write {
    /// It changes part of it: the taint it had stays.
    #[default]
    Part,
    /// Nothing of it is left.
    Replace,
    /// It adds after it. To a result that is a list, it adds elements.
    Append,
}

/// Data that a function passes on.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Flow {
    pub from: Place,
    pub to: Place,
    pub write: Write,
}

/// Data from outside that a function writes to an argument, as `fgets` does. It counts only if a
/// rule names the call as a taint source: the fill does not make the function a source.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Fill {
    pub to: Place,
    pub write: Write,
}

/// What a vocab says about one function.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LibraryModel {
    /// How many arguments a call of it can have, as one or several ranges. Empty: any number.
    pub arguments: Vec<RangeInclusive<usize>>,
    /// All that it does with the data it is given. `None` if the function is known and what it
    /// does is not said: that is guessed as for any other call.
    pub flows: Option<Vec<Flow>>,
    pub fills: Vec<Fill>,
}

impl LibraryModel {
    /// Whether a call passes more arguments than the function can have. See [`passes_more`].
    pub fn passes_more(&self, written: usize, packs: usize) -> bool {
        let mut ranges = self.arguments.iter().peekable();
        ranges.peek().is_some() && ranges.all(|takes| passes_more(takes, written, packs))
    }

    /// Whether a call can mean the function. See [`may_take`].
    pub fn may_take(&self, written: usize, packs: usize) -> bool {
        let mut ranges = self.arguments.iter();
        self.arguments.is_empty() || ranges.any(|takes| may_take(takes, written, packs))
    }

    /// Whether the function changes nothing that the caller has: all that it passes on is in its
    /// result, and nothing comes in from outside.
    pub fn only_reads(&self) -> bool {
        let to_result = |flows: &Vec<Flow>| flows.iter().all(|flow| flow.to == Place::Result);
        self.fills.is_empty() && self.flows.as_ref().is_some_and(to_result)
    }
}

/// The functions of a language that have an entry, by name.
#[derive(Clone, Debug, Default)]
pub struct FunctionModels {
    by_name: FxHashMap<String, LibraryModel>,
}

impl FunctionModels {
    /// The entry of the function `name`, which may be written with `std::` or `::`.
    pub fn get(&self, name: &str) -> Option<&LibraryModel> {
        self.by_name.get(without_std_prefix(name))
    }

    /// Adds the entry of `name`, or returns false if it has one.
    pub fn add(&mut self, name: &str, model: LibraryModel) -> bool {
        let is_new = !self.by_name.contains_key(name);
        if is_new {
            self.by_name.insert(name.to_string(), model);
        }
        is_new
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &LibraryModel)> {
        let entries = self.by_name.iter();
        entries.map(|(name, model)| (name.as_str(), model))
    }
}

/// Any number of further arguments.
const MORE: usize = usize::MAX;

/// Those of C and POSIX, as their headers declare them. `open` takes a mode or none.
const C_FUNCTIONS: &[(&str, usize, usize)] = &[
    ("pclose", 1, 1),
    ("fputs", 2, 2),
    ("printf", 1, MORE),
    ("fprintf", 2, MORE),
    ("sprintf", 2, MORE),
    ("snprintf", 3, MORE),
    ("vprintf", 2, 2),
    ("vfprintf", 3, 3),
    ("vsprintf", 3, 3),
    ("vsnprintf", 4, 4),
    ("strcpy", 2, 2),
    ("strncpy", 3, 3),
    ("strcat", 2, 2),
    ("strncat", 3, 3),
    ("stpcpy", 2, 2),
    ("stpncpy", 3, 3),
    ("memcpy", 3, 3),
    ("memmove", 3, 3),
    ("memset", 3, 3),
    ("freopen", 3, 3),
    ("fclose", 1, 1),
    ("fread", 4, 4),
    ("fwrite", 4, 4),
    ("fgets", 3, 3),
    ("read", 3, 3),
    ("realloc", 2, 2),
    ("strtol", 3, 3),
    ("strtoul", 3, 3),
];

/// More of C and POSIX: those that change no variable of the program that calls them. The C
/// standard and POSIX declare every pointer that they take `const`, and `free` only takes memory
/// back. `printf` is not one of them, as `%n` writes through an argument, and neither is one that
/// writes to a stream it gets.
const READING_FUNCTIONS: &[(&str, usize, usize)] = &[
    ("system", 1, 1),
    ("popen", 2, 2),
    ("puts", 1, 1),
    ("memcmp", 3, 3),
    ("strlen", 1, 1),
    ("strcmp", 2, 2),
    ("strncmp", 3, 3),
    ("strchr", 2, 2),
    ("strrchr", 2, 2),
    ("strstr", 2, 2),
    ("strdup", 1, 1),
    ("strndup", 2, 2),
    ("fopen", 2, 2),
    ("open", 2, 3),
    ("close", 1, 1),
    ("write", 3, 3),
    ("getenv", 1, 1),
    ("malloc", 1, 1),
    ("calloc", 2, 2),
    ("free", 1, 1),
    ("exit", 1, 1),
    ("_exit", 1, 1),
    ("abort", 0, 0),
    ("atoi", 1, 1),
    ("atol", 1, 1),
    ("execl", 2, MORE),
    ("execle", 2, MORE),
    ("execlp", 2, MORE),
    ("execv", 2, 2),
    ("execve", 3, 3),
    ("execvp", 2, 2),
];

/// Those that only C++ has, in `std`.
const STD_FUNCTIONS: &[(&str, usize, usize)] = &[
    // `std::move` passes on one value, or moves a range, with or without an execution policy.
    // It never takes two: a function with forms that leave a gap has a row for each.
    ("move", 1, 1),
    ("move", 3, 4),
    ("forward", 1, 1),
    ("to_string", 1, 1),
    ("string", 0, MORE),
    ("string_view", 0, 2),
    ("make_pair", 2, 2),
    ("make_unique", 0, MORE),
    ("make_shared", 0, MORE),
];

fn look_up<'a>(
    table: &'static [(&str, usize, usize)],
    name: &'a str,
) -> impl Iterator<Item = RangeInclusive<usize>> + 'a {
    let name = without_std_prefix(name);
    let rows = table.iter().filter(move |(function, ..)| *function == name);
    rows.map(|&(_, least, most)| least..=most)
}

/// How many arguments a call of the C or POSIX function `name` can have. Nothing if no function of
/// that name is known. `name` may be written with `std::` or `::`.
pub fn c_function_arguments(name: &str) -> impl Iterator<Item = RangeInclusive<usize>> + '_ {
    look_up(C_FUNCTIONS, name).chain(look_up(READING_FUNCTIONS, name))
}

/// Like [`c_function_arguments`], and also for the functions that only C++ has.
pub fn cpp_function_arguments(name: &str) -> impl Iterator<Item = RangeInclusive<usize>> + '_ {
    c_function_arguments(name).chain(look_up(STD_FUNCTIONS, name))
}

/// Whether a call of `name` with `written` arguments can mean one of the C functions that change no
/// variable of the program.
pub fn only_reads(name: &str, written: usize) -> bool {
    look_up(READING_FUNCTIONS, name).any(|takes| may_take(&takes, written, 0))
}

/// Whether a call passes more arguments than a function that takes `takes` can have. `written`
/// counts the arguments of the call, of which `packs` are `xs...`: each passes any number, also
/// none.
pub fn passes_more(takes: &RangeInclusive<usize>, written: usize, packs: usize) -> bool {
    written.saturating_sub(packs) > *takes.end()
}

/// Whether a call can mean a function that takes `takes` arguments, counted as for
/// [`passes_more`].
pub fn may_take(takes: &RangeInclusive<usize>, written: usize, packs: usize) -> bool {
    !passes_more(takes, written, packs) && (packs > 0 || written >= *takes.start())
}
