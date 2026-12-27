//! The library functions whose effect is known, each with the least and the most number of
//! arguments that a call of it can have. A function of another number of arguments that has the
//! name of one of them is not that function.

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
    ("move", 1, 4),
    ("forward", 1, 1),
    ("to_string", 1, 1),
    ("string", 0, MORE),
    ("string_view", 0, 2),
    ("make_pair", 2, 2),
    ("make_unique", 0, MORE),
    ("make_shared", 0, MORE),
];

fn look_up(table: &[(&str, usize, usize)], name: &str) -> Option<RangeInclusive<usize>> {
    let name = without_std_prefix(name);
    let found = table.iter().find(|(function, ..)| *function == name);
    found.map(|&(_, least, most)| least..=most)
}

/// How many arguments a call of the C or POSIX function `name` can have. `None` if no function of
/// that name is known. `name` may be written with `std::` or `::`.
pub fn c_function_arguments(name: &str) -> Option<RangeInclusive<usize>> {
    look_up(C_FUNCTIONS, name)
}

/// Like [`c_function_arguments`], and also for the functions that only C++ has.
pub fn cpp_function_arguments(name: &str) -> Option<RangeInclusive<usize>> {
    look_up(C_FUNCTIONS, name).or_else(|| look_up(STD_FUNCTIONS, name))
}
