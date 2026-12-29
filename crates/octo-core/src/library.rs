//! What is known about library functions: how data moves through a call of one, and how many
//! arguments such a call can have. A function of another number of arguments that has the name of
//! one of them is not that function. The entries come from vocab files (ADR 0006).

use crate::{CallInstr, CallTarget, FunctionCfg, without_std_prefix};
use rustc_hash::{FxHashMap, FxHashSet};
use std::ops::RangeInclusive;
use std::sync::Arc;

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
    /// The arguments of `args` at this place.
    pub fn args<T>(self, args: &[T]) -> &[T] {
        let args = match self {
            Self::Arg(only) => args.get(only..=only),
            Self::ArgsFrom(first) => args.get(first..),
            Self::Receiver | Self::Result => None,
        };
        args.unwrap_or_default()
    }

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

/// Where a user describes a function and whether the entry takes precedence over its source.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct UserEntry {
    pub location: crate::YamlLocation,
    pub overrides: bool,
}

/// What a vocab says about one function.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LibraryModel {
    pub user: Option<Arc<UserEntry>>,
    /// How many arguments a call of it can have, as one or several ranges. Empty: any number.
    pub arguments: Vec<RangeInclusive<usize>>,
    /// All that it does with the data it is given. `None` if the function is known and what it
    /// does is not said: that is guessed as for any other call.
    pub flows: Option<Vec<Flow>>,
    pub fills: Vec<Fill>,
    /// The fully qualified type of the result, when declared.
    pub returns: Option<String>,
    /// Nothing is said of what the function does with its arguments beside the result, which is
    /// guessed as without the entry. This applies to user entries without a receiver write.
    pub is_about_result: bool,
}

impl LibraryModel {
    pub fn overrides(&self) -> bool {
        self.user.as_ref().is_some_and(|entry| entry.overrides)
    }

    /// Whether a call passes more arguments than the function can have. `written` counts the
    /// arguments of the call, of which `packs` are `xs...`: each passes any number, also none.
    pub fn passes_more(&self, written: usize, packs: usize) -> bool {
        let more = |takes| passes_more(takes, written, packs);
        !self.arguments.is_empty() && self.arguments.iter().all(more)
    }

    /// Whether a call can mean the function, counted as for [`Self::passes_more`].
    pub fn may_take(&self, written: usize, packs: usize) -> bool {
        let may = |takes| may_take(takes, written, packs);
        self.arguments.is_empty() || self.arguments.iter().any(may)
    }

    /// Whether the entry says all that `call` of `cfg` does, so that nothing is left to note. One
    /// about the result only does so for [a call with one value](FunctionCfg::one_value_calls).
    pub fn explains(&self, cfg: &FunctionCfg, call: &CallInstr) -> bool {
        let has_one_value = match call.callee {
            CallTarget::Direct { origin_ast, .. } => {
                origin_ast.is_some_and(|callee| cfg.one_value_calls.contains(&callee))
            }
            _ => false,
        };
        !self.is_about_result || has_one_value
    }

    /// The flows whose data goes to `place`.
    pub fn flows_to(&self, place: Place) -> impl Iterator<Item = &Flow> {
        let flows = self.flows.iter().flatten();
        flows.filter(move |flow| flow.to == place)
    }

    /// Whether what is passed at `position` is written somewhere, and not only to the result.
    pub fn writes_from(&self, position: usize) -> bool {
        let mut flows = self.flows.iter().flatten();
        flows.any(|flow| flow.to != Place::Result && flow.from.has_arg(position))
    }

    /// Whether a flow starts or ends in a receiver, which only a method has.
    pub fn uses_receiver(&self) -> bool {
        let mut flows = self.flows.iter().flatten();
        flows.any(|flow| flow.from == Place::Receiver || flow.to == Place::Receiver)
    }

    /// Whether the function stores what it gets in its receiver (`got.append(x)`).
    pub fn stores_in_receiver(&self) -> bool {
        self.flows_to(Place::Receiver).next().is_some()
    }

    /// Whether the entry says anything of the taint that is not guessed of a call without one:
    /// the guess is that the result gets what every argument holds, and that nothing else happens.
    pub fn says_more_than_the_guess(&self) -> bool {
        let guess = Flow {
            from: Place::ArgsFrom(0),
            to: Place::Result,
            write: Write::Part,
        };
        let differs = |flows: &Vec<Flow>| flows[..] != [guess];
        self.flows
            .as_ref()
            .is_some_and(|flows| !self.fills.is_empty() || differs(flows))
    }

    /// Whether the function changes nothing that the caller has: all that it passes on is in its
    /// result, and nothing comes in from outside.
    pub fn only_reads(&self) -> bool {
        let to_result = |flows: &Vec<Flow>| flows.iter().all(|flow| flow.to == Place::Result);
        self.fills.is_empty() && self.flows.as_ref().is_some_and(to_result)
    }
}

/// The entry that could describe a call, and the packages that might take precedence over it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LibraryPackages {
    packages: Vec<Box<str>>,
    pub user: Option<Arc<UserEntry>>,
    explains: bool,
}

impl LibraryPackages {
    pub fn all_external(&self, own: &crate::OwnPackages, file: crate::FileId) -> bool {
        self.explains && self.shadowed_by(own, file).is_none()
    }

    pub fn shadowed_by<'a>(
        &self,
        own: &'a crate::OwnPackages,
        file: crate::FileId,
    ) -> Option<&'a str> {
        self.packages.iter().find_map(|p| own.source(p, file))
    }

    pub fn overrides(&self, own: &crate::OwnPackages, file: crate::FileId) -> bool {
        self.user.as_ref().is_some_and(|entry| entry.overrides)
            && self.shadowed_by(own, file).is_none()
    }
}

/// The library models of a language: those of functions and those of methods.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vocab {
    /// Functions of no package, by their plain names: built-ins, C and `std` functions.
    functions: FxHashMap<String, LibraryModel>,
    /// Functions and methods of packages, by package and then name (`Type.method` for methods).
    packages: FxHashMap<String, FxHashMap<String, LibraryModel>>,
    /// Fully qualified names of types with a method in `packages`.
    types: FxHashSet<String>,
    /// By the name of the method alone, whatever the type of the object is.
    methods: FxHashMap<String, LibraryModel>,
}

impl Vocab {
    /// The entry of the function `name` of no package, which may be written with `std::` or `::`.
    pub fn function(&self, name: &str) -> Option<&LibraryModel> {
        self.functions.get(without_std_prefix(name))
    }

    /// The entry of the function or method `name` of `package`.
    pub fn in_package(&self, package: &str, name: &str) -> Option<&LibraryModel> {
        self.packages.get(package)?.get(name)
    }

    pub fn has_typed_methods(&self) -> bool {
        !self.types.is_empty()
    }

    pub fn has_type(&self, full_type: &str) -> bool {
        self.types.contains(full_type)
    }

    /// The packages that have entries.
    pub fn packages(&self) -> impl Iterator<Item = &str> {
        self.packages.keys().map(String::as_str)
    }

    pub fn user_entries(&self) -> impl Iterator<Item = (&str, &str, &UserEntry)> {
        self.packages.iter().flat_map(|(package, entries)| {
            entries.iter().filter_map(|(name, model)| {
                Some((package.as_str(), name.as_str(), model.user.as_deref()?))
            })
        })
    }

    /// An override replaces this function's source, but cannot justify a receiver type inferred
    /// from a separate factory whose description the project shadows.
    pub fn required_packages<'a>(
        cfg: &'a FunctionCfg,
        call: &'a CallInstr,
        model: &LibraryModel,
    ) -> impl Iterator<Item = &'a str> {
        cfg.library_packages(call)
            .skip(usize::from(model.overrides()))
    }

    /// The entry that says what `call` of `cfg` does, found by the full name of what it calls. It
    /// is surely meant, so it counts whatever it says, unless its flows are unknown.
    pub fn of_full_name(&self, cfg: &FunctionCfg, call: &CallInstr) -> Option<&LibraryModel> {
        // The shipped entries for Python have no package: nothing to look up without `--vocab`.
        if self.packages.is_empty() {
            return None;
        }
        let (package, function) = cfg.full_name(call)?;
        let model = self.in_package(package, function)?;
        // With more arguments than the function takes, it is another one.
        let fits = !model.passes_more(call.args.len(), call.packs());
        (model.flows.is_some() && fits).then_some(model)
    }

    /// The packages that explain `call` of `cfg`. Unless the scan holds any of them, the
    /// call is not one that could not be resolved.
    ///
    /// Boxed to keep only a thin pointer per call in the index.
    pub fn explaining_package(
        &self,
        cfg: &FunctionCfg,
        call: &CallInstr,
    ) -> Option<Box<LibraryPackages>> {
        let model = self.of_full_name(cfg, call)?;
        let explains = model.explains(cfg, call);
        (explains || model.user.is_some()).then(|| {
            let packages = Self::required_packages(cfg, call, model)
                .map(Box::from)
                .collect();
            Box::new(LibraryPackages {
                packages,
                user: model.user.clone(),
                explains,
            })
        })
    }

    /// The entry for a method called `name`, whatever the type of the object is.
    pub fn method(&self, name: &str) -> Option<&LibraryModel> {
        self.methods.get(name)
    }

    /// Adds the entry of the function `name` of no package, or returns false if it has one.
    pub fn add_function(&mut self, name: &str, model: LibraryModel) -> bool {
        add(&mut self.functions, name, model)
    }

    /// Adds the entry of the function or method `name` of `package`, or returns false if it has one.
    pub fn add_in_package(&mut self, package: &str, name: &str, model: LibraryModel) -> bool {
        let functions = self.packages.entry(package.to_string()).or_default();
        if let Some((of_type, _)) = name.split_once('.') {
            self.types.insert(format!("{package}.{of_type}"));
        }
        add(functions, name, model)
    }

    /// Adds the entry for methods called `name`, or returns false if there is one.
    pub fn add_method(&mut self, name: &str, model: LibraryModel) -> bool {
        add(&mut self.methods, name, model)
    }

    /// Takes over the functions of packages that `newer` has, each in place of the entry of the
    /// same function.
    pub fn add_packages_of(&mut self, newer: Self) {
        self.types.extend(newer.types);
        for (package, functions) in newer.packages {
            self.packages.entry(package).or_default().extend(functions);
        }
    }

    pub fn functions(&self) -> impl Iterator<Item = (&str, &LibraryModel)> {
        let entries = self.functions.iter();
        entries.map(|(name, model)| (name.as_str(), model))
    }
}

fn add(entries: &mut FxHashMap<String, LibraryModel>, name: &str, model: LibraryModel) -> bool {
    let is_new = !entries.contains_key(name);
    if is_new {
        entries.insert(name.to_string(), model);
    }
    is_new
}

/// [`LibraryModel::passes_more`] for one of the ranges.
fn passes_more(takes: &RangeInclusive<usize>, written: usize, packs: usize) -> bool {
    written.saturating_sub(packs) > *takes.end()
}

/// [`LibraryModel::may_take`] for one of the ranges.
fn may_take(takes: &RangeInclusive<usize>, written: usize, packs: usize) -> bool {
    !passes_more(takes, written, packs) && (packs > 0 || written >= *takes.start())
}
