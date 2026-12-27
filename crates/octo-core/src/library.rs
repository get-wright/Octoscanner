//! The library functions whose effect is known, each with the least and the most number of
//! arguments that a call of it can have, and whether a call can mean one of them. A function of
//! another number of arguments that has the name of one of them is not that function.

use crate::without_std_prefix;
use std::ops::RangeInclusive;

/// Any number of further arguments.
const MORE: usize = usize::MAX;

/// Those of C and POSIX, as their headers declare them. `open` takes a mode or none.
const C_FUNCTIONS: &[(&str, usize, usize)] = &[
    ("system", 1, 1),
    ("popen", 2, 2),
    ("pclose", 1, 1),
    ("puts", 1, 1),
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
    ("freopen", 3, 3),
    ("fclose", 1, 1),
    ("fread", 4, 4),
    ("fwrite", 4, 4),
    ("fgets", 3, 3),
    ("open", 2, 3),
    ("close", 1, 1),
    ("read", 3, 3),
    ("write", 3, 3),
    ("getenv", 1, 1),
    ("malloc", 1, 1),
    ("calloc", 2, 2),
    ("realloc", 2, 2),
    ("free", 1, 1),
    ("exit", 1, 1),
    ("_exit", 1, 1),
    ("abort", 0, 0),
    ("atoi", 1, 1),
    ("atol", 1, 1),
    ("strtol", 3, 3),
    ("strtoul", 3, 3),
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

/// Those that change no variable of the program that calls them: the C standard and POSIX declare
/// every pointer that they take `const`, and `free` only takes memory back. `printf` is not one of
/// them, as `%n` writes through an argument, and neither is one that writes to a stream it gets.
const ONLY_READ: &[&str] = &[
    "system", "popen", "puts", "strlen", "strcmp", "strncmp", "memcmp", "strchr", "strrchr",
    "strstr", "strdup", "strndup", "fopen", "open", "close", "write", "getenv", "malloc", "calloc",
    "free", "exit", "_exit", "abort", "atoi", "atol", "execl", "execle", "execlp", "execv",
    "execve", "execvp",
];

/// Whether a call of `name` with `written` arguments can mean one of the C functions that change no
/// variable of the program.
pub fn only_reads(name: &str, written: usize) -> bool {
    let mut takes = c_function_arguments(name);
    ONLY_READ.contains(&name) && takes.any(|takes| may_take(&takes, written, 0))
}

/// How many arguments a call of the C or POSIX function `name` can have. Nothing if no function of
/// that name is known. `name` may be written with `std::` or `::`.
pub fn c_function_arguments(name: &str) -> impl Iterator<Item = RangeInclusive<usize>> + '_ {
    look_up(C_FUNCTIONS, name)
}

/// Like [`c_function_arguments`], and also for the functions that only C++ has.
pub fn cpp_function_arguments(name: &str) -> impl Iterator<Item = RangeInclusive<usize>> + '_ {
    look_up(C_FUNCTIONS, name).chain(look_up(STD_FUNCTIONS, name))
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
