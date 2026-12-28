//! Which functions of the project a C++ call may lead to. [`Resolver::resolve`] has one method for
//! each kind of call. The questions that these share are answered by:
//! - What may a name mean? `functions_named`
//! - Which overloads fit the arguments? `fitting_overloads`, `fit`, `Classes::conversion`
//! - Which method hides which? `methods_along_bases`
//! - Which methods override one? `with_overrides`, `overrides_of`
//! - What may a header that was not found bring? `find_targets`

use crate::cpp_cfg::{normalize_cpp_type, short_cpp_name, strip_ptr, strip_template_args};
use crate::cpp_index::{
    Body, CppCallHint, CppClassSummary, CppFileIndexSummary, CppFuncSummary, is_builtin_type_word,
    is_number_type_word,
};
use crate::header_lookup::{Fitting, HeaderLookup, UnitText};
use crate::vocab;
use octo_core::{
    ByteSpan, CallResolution, FileId, FuncId, IncompleteCode, IncompleteSiteKey, SelfArg,
    without_std_prefix,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// A function of the project.
pub(crate) struct IndexedFunc<'a> {
    pub(crate) fid: FuncId,
    pub(crate) file: FileId,
    pub(crate) f: &'a CppFuncSummary,
    /// The class that each parameter is or points to, for those the text has. Worked out when a
    /// call first chooses among overloads.
    pub(crate) param_classes: OnceCell<Vec<Option<String>>>,
}

/// The classes of the project: who derives from whom, and what each declares.
#[derive(Default)]
pub(crate) struct Classes<'a> {
    class_bases: BTreeMap<String, BTreeSet<String>>,
    class_subclasses: BTreeMap<String, BTreeSet<String>>,
    /// The methods that each class makes virtual.
    pub(crate) class_virtuals: BTreeMap<String, BTreeSet<String>>,
    short_to_quals: BTreeMap<String, BTreeSet<String>>,
    /// The definitions of each class.
    classes_named: FxHashMap<&'a str, Vec<&'a CppClassSummary>>,
}

impl<'a> Classes<'a> {
    pub(crate) fn add(&mut self, cls: &'a CppClassSummary) {
        if cls.members.is_some() {
            let definitions = self.classes_named.entry(&cls.qualified_name).or_default();
            definitions.push(cls);
        }
        self.short_to_quals
            .entry(cls.short_name.clone())
            .or_default()
            .insert(cls.qualified_name.clone());
        self.class_bases
            .entry(cls.qualified_name.clone())
            .or_default();
        self.class_virtuals
            .entry(cls.qualified_name.clone())
            .or_default()
            .extend(cls.virtual_methods.iter().cloned());
        let cls_ns = cls.qualified_name.rsplit_once("::").map(|(ns, _)| ns);
        for base in &cls.bases {
            let norm_base = strip_template_args(base).to_string();
            let qual_base = if let Some(ns) = cls_ns
                && !norm_base.contains("::")
            {
                format!("{ns}::{norm_base}")
            } else {
                norm_base.clone()
            };
            self.class_bases
                .entry(cls.qualified_name.clone())
                .or_default()
                .insert(qual_base.clone());
            self.class_subclasses
                .entry(qual_base.clone())
                .or_default()
                .insert(cls.qualified_name.clone());
            // Also index by short base name in case a subclass omits namespace qualification.
            let base_short = short_cpp_name(&norm_base).to_string();
            if base_short != qual_base {
                self.class_subclasses
                    .entry(base_short)
                    .or_default()
                    .insert(cls.qualified_name.clone());
            }
        }
    }

    /// The class of the text that `ty`, seen from `namespace`, is or points to. None for `std::T`:
    /// it may be of the library, and then it is the same as a `T`.
    fn class_of(&self, ty: &str, namespace: &str) -> Option<String> {
        let ty = normalize_cpp_type(ty);
        let class = self.resolve_class_name(&ty, namespace);
        (!ty.starts_with("std::") && self.class_bases.contains_key(&class)).then_some(class)
    }

    /// The class that `raw` names, seen from `caller_ns`.
    fn resolve_class_name(&self, raw: &str, caller_ns: &str) -> String {
        let norm_owned = normalize_cpp_type(raw);
        let base = strip_template_args(strip_ptr(&norm_owned));
        if !caller_ns.is_empty() && !base.contains("::") {
            let qual = format!("{caller_ns}::{base}");
            if self.class_bases.contains_key(&qual) || self.class_subclasses.contains_key(&qual) {
                return qual;
            }
        }
        if self.class_bases.contains_key(base) || self.class_subclasses.contains_key(base) {
            return base.to_string();
        }
        if let Some(quals) = self.short_to_quals.get(base)
            && quals.len() == 1
        {
            return quals.iter().next().unwrap().clone();
        }
        base.to_string()
    }

    /// The class and all that derive from it, however far.
    fn transitive_subclasses(&self, root_cls: &str) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut q = VecDeque::new();
        seen.insert(root_cls.to_string());
        q.push_back(root_cls.to_string());
        while let Some(cur) = q.pop_front() {
            let short = short_cpp_name(&cur);
            let by_name = self.class_subclasses.get(&cur);
            let by_short = self.class_subclasses.get(short).filter(|_| short != cur);
            for sub in by_name.into_iter().chain(by_short).flatten() {
                if seen.insert(sub.clone()) {
                    q.push_back(sub.clone());
                }
            }
        }
        seen.into_iter().collect()
    }

    /// The class and all that it derives from, the closest first.
    fn transitive_bases(&self, root_cls: &str) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut order = Vec::new();
        let mut q = VecDeque::new();
        seen.insert(root_cls.to_string());
        q.push_back(root_cls.to_string());
        while let Some(cur) = q.pop_front() {
            order.push(cur.clone());
            if let Some(bases) = self.class_bases.get(&cur) {
                for b in bases {
                    if seen.insert(b.clone()) {
                        q.push_back(b.clone());
                    }
                }
            }
        }
        order
    }

    /// Whether `name` may be a member of `class` or of one of its bases, as it may if one of
    /// them is not in the scan.
    fn may_have_member(&self, class: &str, name: &str) -> bool {
        let mut seen = FxHashSet::default();
        let mut pending = vec![strip_template_args(class).to_string()];
        while let Some(cur) = pending.pop() {
            let known = self.classes_named.get(cur.as_str()).or_else(|| {
                let quals = self.short_to_quals.get(short_cpp_name(&cur))?;
                quals
                    .iter()
                    .find_map(|qual| self.classes_named.get(qual.as_str()))
            });
            let Some(classes) = known else {
                return true;
            };
            for class in classes {
                if class
                    .members
                    .as_ref()
                    .is_some_and(|members| members.iter().any(|(member, _)| member == name))
                {
                    return true;
                }
                let bases = class
                    .bases
                    .iter()
                    .filter(|&base| seen.insert(base.as_str()));
                pending.extend(bases.map(|base| strip_template_args(base).to_string()));
            }
        }
        false
    }

    /// The classes in which `class` looks for `name` because of `using Base::name;`.
    fn classes_used(&self, class: &str, name: &str) -> BTreeSet<String> {
        let definitions = self.classes_named.get(class).into_iter().flatten();
        let members = definitions.flat_map(|class| class.members.iter().flatten());
        let of_bases = members.filter_map(|(member, _)| member.rsplit_once("::"));
        let named: Vec<&str> = of_bases
            .filter(|(_, member)| *member == name)
            .map(|(base, _)| short_cpp_name(strip_template_args(base)))
            .collect();
        let mut bases = self.transitive_bases(class).split_off(1);
        bases.retain(|base| named.contains(&short_cpp_name(base)));
        bases
            .iter()
            .flat_map(|base| self.transitive_bases(base))
            .collect()
    }

    fn is_method_virtual_in_hierarchy(&self, root_cls: &str, method: &str) -> bool {
        let has_it = |classes: Vec<String>| {
            let mut of_classes = classes
                .iter()
                .filter_map(|cls| self.class_virtuals.get(cls));
            of_classes.any(|virtuals| virtuals.contains(method))
        };
        // Root and bases, then subclasses (`override` / `virtual` declared on derived).
        has_it(self.transitive_bases(root_cls)) || has_it(self.transitive_subclasses(root_cls))
    }

    /// Whether an `arg` is known to convert to a `param`, seen from `namespace`. Which
    /// constructors and conversion operators a class has is not looked up, so two classes of the
    /// project are `Doubtful` unless the parameter's is a base of the argument's.
    /// `ArgClasses::takes_another_class` relies on that.
    fn conversion(&self, param: &str, arg: &str, namespace: &str) -> Fit {
        let is_std = |ty: &str| ty.starts_with("std::") && !is_number_type(ty);
        let is_basic = |ty: &str| is_number_type(ty) || ty.ends_with('*');
        let [param_class, arg_class] =
            [param, arg].map(|ty| self.resolve_class_name(ty, namespace));
        let is_known = |class: &String| self.class_bases.contains_key(class);
        // Another name may stand for any type.
        let is_open = |ty: &str, class: &String| !is_basic(ty) && !is_std(ty) && !is_known(class);
        let is_base = self.transitive_bases(&arg_class).contains(&param_class);
        let is_related = param == "void*" || is_base;
        let is_foreign = is_known(&param_class)
            || is_known(&arg_class)
            || is_std(param) && is_number_type(arg)
            || is_std(arg) && is_basic(param);
        if is_related || is_open(param, &param_class) || is_open(arg, &arg_class) || !is_foreign {
            Fit::Converted
        } else {
            Fit::Doubtful
        }
    }

    /// Whether two types of parameters are the same. `None` if a name may stand for any.
    fn same_type(&self, a: (&str, &str), b: (&str, &str)) -> Option<bool> {
        let [(a, is_changed_a, known_a), (b, is_changed_b, known_b)] =
            [a, b].map(|(ty, namespace)| {
                let name = normalize_cpp_type(ty);
                let base = name.trim_end_matches('*');
                let class = self.resolve_class_name(base, namespace);
                let is_known = !base.contains('<')
                    && (base == "void"
                        || self.class_bases.contains_key(&class)
                        || base.starts_with("std::") && !is_number_type(base));
                let words = basic_type(base).map(|words| words.join(" "));
                let known = words.or_else(|| is_known.then_some(class));
                let depth = name.len() - base.len();
                (
                    name.clone(),
                    ty.ends_with('&'),
                    known.map(|known| (known, depth)),
                )
            });
        let is_same = match (known_a, known_b) {
            _ if without_std_prefix(&a) == without_std_prefix(&b) => true,
            (Some(a), Some(b)) => a == b,
            _ => return None,
        };
        Some(is_same && is_changed_a == is_changed_b)
    }

    /// Where the bodies of the members `name` are that the class itself declares.
    fn declared(&self, class: &str, name: &str) -> Vec<Body> {
        let definitions = self.classes_named.get(class).into_iter().flatten();
        let members = definitions.map(|class| {
            let members = class.members.iter().flatten();
            let same_name = members.filter(|(member, _)| member == name);
            same_name.map(|(_, body)| *body).collect::<Vec<_>>()
        });
        members.max_by_key(Vec::len).unwrap_or_default()
    }
}

/// A call by name, and where it stands.
#[derive(Copy, Clone)]
struct Site<'a> {
    summary: &'a CppFileIndexSummary,
    /// The files that the text of the summary's file may consist of, worked out when first asked
    /// for. All calls of the file share one cell.
    text: &'a OnceCell<UnitText>,
    /// The function that makes the call.
    f: &'a CppFuncSummary,
    call: &'a CppCallHint,
    /// The name of the called function, without template arguments.
    callee: &'a str,
}

/// How well an argument fits a parameter, the best first.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    Exact,
    /// One of the types is not known.
    Unknown,
    Converted,
    /// It is not known whether the conversion exists.
    Doubtful,
}

/// How surely a call means one of the functions found for it, the surest first.
#[derive(Copy, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Certainty {
    /// They are what the name and the arguments lead to.
    #[default]
    Known,
    /// They were guessed from headers, and the call surely means one of them.
    SurelyOneOf,
    /// The call may mean a function that is not among them.
    MayBeOther,
}

/// The functions a call may mean.
struct Found {
    targets: Vec<FuncId>,
    /// There are functions that the call may mean, even if none of them fits. Constructor and
    /// plain calls ask this: such a call is a guess without targets, and is not taken for a library
    /// function of its name. Destructor and method calls ask for `targets` instead, and leave a
    /// call without any to the rule for unknown callees. No reason for that difference is known;
    /// it is kept as it was.
    in_reach: bool,
    tied: bool,
    certainty: Certainty,
    fit: Fit,
}

/// The methods that the classes of a method call bring, before the arguments choose.
#[derive(Default)]
struct Gathered {
    methods: Vec<usize>,
    /// The least sure of the classes whose methods surely fit.
    certainty: Certainty,
    /// A class has methods of the name, and none of them surely fits.
    in_doubt: bool,
    is_guess: bool,
    is_only_declared: bool,
}

/// Chooses the functions that calls lead to, and notes what that leaves open.
pub(crate) struct Resolver<'a> {
    /// The position of a function here is the number of its [`FuncId`].
    pub(crate) indexed_funcs: &'a [IndexedFunc<'a>],
    /// Free functions by `(namespace, short_name)`, as indices of `indexed_funcs`.
    pub(crate) free_by_ns_name: &'a BTreeMap<(String, String), Vec<usize>>,
    /// Methods, constructors and destructors by `(class_name, short_name)`. Those of a class in a
    /// namespace also stand under its name without the namespace.
    pub(crate) methods_by_class_name: &'a BTreeMap<(String, String), Vec<usize>>,
    pub(crate) classes: &'a Classes<'a>,
    pub(crate) lookup: &'a HeaderLookup<'a>,
    pub(crate) max_poly: usize,
    pub(crate) incomplete: &'a mut BTreeSet<IncompleteSiteKey>,
}

impl Resolver<'_> {
    /// What `call` in `f` leads to, and how it binds `self`. `None` if nothing here tells.
    pub(crate) fn resolve(
        &mut self,
        summary: &CppFileIndexSummary,
        text: &OnceCell<UnitText>,
        f: &CppFuncSummary,
        call: &CppCallHint,
    ) -> Option<(CallResolution, SelfArg)> {
        let Some(raw_callee) = call.callee_names.first() else {
            return Some((self.unknown_target(summary, f, call), SelfArg::None));
        };
        let site = Site {
            summary,
            text,
            f,
            call,
            callee: strip_template_args(raw_callee),
        };
        if call.is_ctor || self.is_constructing_cast(&site) {
            Some((self.constructor_call(&site)?, SelfArg::Bound))
        } else if call.is_dtor {
            Some((self.destructor_call(&site)?, SelfArg::Bound))
        } else if call.is_method {
            Some((self.method_call(&site)?, SelfArg::Bound))
        } else if is_cpp_conversion(site.callee) {
            // A cast or other built-in operator written as a call passes its value through.
            Some((CallResolution::Resolved(Vec::new()), SelfArg::None))
        } else {
            Some((self.plain_call(&site)?, SelfArg::None))
        }
    }

    /// A function pointer, member pointer, callable expression or method of an unknown receiver:
    /// never silently skipped (ADR 0002).
    fn unknown_target(
        &mut self,
        summary: &CppFileIndexSummary,
        f: &CppFuncSummary,
        call: &CppCallHint,
    ) -> CallResolution {
        let key = (f.callable, call.instr);
        if !summary.matched_indirect_sites.contains(&key) {
            self.note(call, IncompleteCode::DynamicDispatchOrReflection);
        }
        CallResolution::Unresolved(IncompleteCode::DynamicDispatchOrReflection)
    }

    /// A cast to a class with a constructor constructs it, like `W(x)`.
    fn is_constructing_cast(&self, site: &Site<'_>) -> bool {
        site.callee == "static_cast"
            && site.call.receiver_type.as_deref().is_some_and(|target| {
                let cls = self.classes.resolve_class_name(target, &site.f.namespace);
                let short = short_cpp_name(&cls).to_string();
                self.methods_by_class_name.contains_key(&(cls, short))
            })
    }

    /// The class of the object that a constructor or destructor call is about.
    fn class_of_object(&self, site: &Site<'_>) -> String {
        let (call, callee) = (site.call, site.callee);
        let written = call.receiver_type.as_deref();
        let raw = written.unwrap_or_else(|| callee.rsplit_once("::").map_or(callee, |(c, _)| c));
        self.classes.resolve_class_name(raw, &site.f.namespace)
    }

    /// `Widget w(src);` or `new Widget(src)`.
    fn constructor_call(&mut self, site: &Site<'_>) -> Option<CallResolution> {
        let (f, call) = (site.f, site.call);
        let cls = self.class_of_object(site);
        let short = short_cpp_name(&cls).to_string();
        let member = format!("{short}::{short}");
        // A copy, also of a derived object, only runs a constructor that takes one.
        let is_copy = |ty: &str| {
            !ty.ends_with('*')
                && self
                    .classes
                    .transitive_bases(&self.classes.resolve_class_name(ty, &f.namespace))
                    .contains(&cls)
        };
        let copies = matches!(&call.arg_types[..], [Some(ty)] if is_copy(ty));
        let takes_copy = |idx: &usize| {
            let f = self.indexed_funcs[*idx].f;
            !copies || f.is_template || f.param_types.first().is_some_and(|ty| is_copy(ty))
        };
        let all = self.methods_by_class_name.get(&(cls.clone(), short))?;
        let cands: Vec<usize> = all.iter().copied().filter(takes_copy).collect();
        let found = self.find_targets(site, &cands, &[&member], false, &call.arg_types);
        found
            .in_reach
            .then(|| self.resolve_to(call, found.targets, found.tied, false, found.certainty))
    }

    /// The RAII destructor call `~Guard(&g)`.
    fn destructor_call(&mut self, site: &Site<'_>) -> Option<CallResolution> {
        let call = site.call;
        let cls = self.class_of_object(site);
        let short = format!("~{}", short_cpp_name(&cls));
        let member = format!("{}::{short}", short_cpp_name(&cls));
        let cands = self.methods_by_class_name.get(&(cls, short))?;
        let found = self.find_targets(site, cands, &[&member], false, &[]);
        // Unlike other calls, one that may mean several destructors is not noted as ambiguous.
        (!found.targets.is_empty())
            .then(|| self.resolve_to(call, found.targets, false, false, found.certainty))
    }

    /// `obj.m(...)`, `ptr->m(...)`, `this->m(...)`, or implicit `this`.
    fn method_call(&mut self, site: &Site<'_>) -> Option<CallResolution> {
        let (f, call) = (site.f, site.call);
        let method_short = short_cpp_name(site.callee).to_string();
        let Some(ref recv_ty) = call.receiver_type else {
            return Some(self.unknown_target(site.summary, f, call));
        };
        let cls = self.classes.resolve_class_name(recv_ty, &f.namespace);
        let is_virt = self
            .classes
            .is_method_virtual_in_hierarchy(&cls, &method_short);
        let mut gathered = self.methods_along_bases(site, &cls, &method_short);
        // Only the overrides are in sight of a method that a base just declares.
        if is_virt && (gathered.methods.is_empty() || gathered.is_only_declared) {
            for sub in self.classes.transitive_subclasses(&cls) {
                self.add_methods_of(site, sub, &method_short, &mut gathered);
            }
        }

        // Of the methods of several classes, those that fit best.
        let (mut target_fids, fit) =
            self.best_overloads(&gathered.methods, site.summary.file_id, &call.arg_types);
        let mut is_guess = gathered.is_guess;
        if is_virt {
            let (with_overrides, are_all_sure) =
                self.with_overrides(site, &cls, &method_short, &target_fids);
            target_fids = with_overrides;
            is_guess |= !are_all_sure;
        }
        let mut chain = self.classes.transitive_bases(&cls).into_iter();
        let lacks_one = chain.any(|class| self.lacks_body(&class, &method_short));
        let uses_default = target_fids.iter().any(|func| {
            self.indexed_funcs[func.0 as usize].f.explicit_param_count > call.arg_types.len()
        });
        is_guess |= gathered.in_doubt && fit > Fit::Unknown;
        is_guess |= lacks_one && (fit != Fit::Exact || uses_default);
        let certainty = if is_guess {
            Certainty::MayBeOther
        } else {
            gathered.certainty
        };
        let class_of = |func: &FuncId| self.indexed_funcs[func.0 as usize].f.class_name.as_deref();
        let classes: BTreeSet<_> = target_fids.iter().map(class_of).collect();
        let tied = target_fids.len() > if is_virt { classes.len() } else { 1 };
        (!target_fids.is_empty())
            .then(|| self.resolve_to(call, target_fids, tied, is_virt, certainty))
    }

    /// Adds the methods of `class` that fit. Returns whether one surely does.
    fn add_methods_of(
        &mut self,
        site: &Site<'_>,
        class: String,
        method_short: &str,
        gathered: &mut Gathered,
    ) -> bool {
        let call = site.call;
        let member = format!("{}::{method_short}", short_cpp_name(&class));
        let Some(cands) = self
            .methods_by_class_name
            .get(&(class, method_short.to_string()))
        else {
            return false;
        };
        let found = self.find_targets(
            site,
            cands,
            &[method_short, &member],
            false,
            &call.arg_types,
        );
        let is_sure = !found.targets.is_empty() && found.fit != Fit::Doubtful;
        if is_sure {
            gathered.certainty = gathered.certainty.max(found.certainty);
        }
        gathered.in_doubt |= !is_sure;
        // One with the same parameters in a class before hides it.
        let is_hidden = |idx: &usize| {
            let mut before = gathered.methods.iter();
            before.any(|&other| self.same_signature(other, *idx) == Some(true))
        };
        let targets = found.targets.iter().map(|func| func.0 as usize);
        let shown: Vec<usize> = targets.filter(|idx| !is_hidden(idx)).collect();
        gathered.methods.extend(shown);
        is_sure
    }

    /// The methods that fit in `cls` and its bases. The closest class in that chain hides its
    /// bases, except those that `using Base::f;` names.
    fn methods_along_bases(&mut self, site: &Site<'_>, cls: &str, method_short: &str) -> Gathered {
        let mut gathered = Gathered::default();
        let mut classes = VecDeque::from(self.classes.transitive_bases(cls));
        while let Some(class) = classes.pop_front() {
            let bases = self.classes.transitive_bases(&class);
            let used = self.classes.classes_used(&class, method_short);
            let own = self.classes.declared(&class, method_short);
            let hides_bases = used.is_empty() && !own.is_empty();
            let is_found = self.add_methods_of(site, class, method_short, &mut gathered);
            gathered.is_only_declared |= own.iter().any(|&body| body != Body::InClass);
            // What the class hides is only a guess, for lack of the method that is meant.
            let is_pure = own.iter().all(|&body| body == Body::Without);
            gathered.is_guess |= hides_bases && !is_found && !is_pure;
            if is_found || !used.is_empty() || hides_bases && is_pure {
                classes.retain(|class| used.contains(class) || !bases.contains(class));
            }
        }
        gathered
    }

    /// Bounded project CHA: `target_fids` and what overrides them, whatever defaults it repeats.
    /// The second value says whether it is sure that no other function may run.
    fn with_overrides(
        &self,
        site: &Site<'_>,
        cls: &str,
        method_short: &str,
        target_fids: &[FuncId],
    ) -> (Vec<FuncId>, bool) {
        let mut chosen: Vec<usize> = target_fids.iter().map(|func| func.0 as usize).collect();
        let mut are_all_sure = true;
        for sub in self
            .classes
            .transitive_subclasses(cls)
            .iter()
            .filter(|sub| **sub != *cls)
        {
            for base in target_fids {
                let (mut overrides, is_sure) =
                    self.overrides_of(base.0 as usize, cls, sub, method_short);
                // Which base an internal class of another file has is not known.
                let found = overrides.len();
                overrides.retain(|&idx| {
                    let cand = &self.indexed_funcs[idx];
                    !cand.f.is_internal || cand.file == site.summary.file_id
                });
                if !is_sure || overrides.len() < found || self.lacks_body(sub, method_short) {
                    are_all_sure = false;
                }
                chosen.extend(overrides);
            }
        }
        let targets = self.without_copies(&chosen, site.summary.file_id);
        (targets, are_all_sure)
    }

    /// `ns::f`, `::f`, `Widget::helper` or `f`. Of the overloads that several namespaces bring,
    /// the arguments choose.
    fn plain_call(&mut self, site: &Site<'_>) -> Option<CallResolution> {
        let (f, call, callee) = (site.f, site.call, site.callee);
        let mut candidates: Vec<usize> = Vec::new();
        for name in &call.callee_names {
            candidates.extend(self.functions_named(strip_template_args(name), f));
        }

        if candidates.is_empty() {
            return None;
        }
        candidates.sort_unstable();
        candidates.dedup();
        let short = short_cpp_name(callee);
        let class = self.indexed_funcs[candidates[0]].f.class_name.as_deref();
        let member = class.map(|cls| format!("{}::{short}", short_cpp_name(cls)));
        let names = [Some(short), member.as_deref()];
        let names: Vec<&str> = names.into_iter().flatten().collect();
        // Inside a class an unqualified name means a member first.
        let may_be_member = class.is_none()
            && !callee.contains("::")
            && f.class_name
                .as_deref()
                .is_some_and(|cls| self.classes.may_have_member(cls, short));
        let mut found =
            self.find_targets(site, &candidates, &names, may_be_member, &call.arg_types);
        // Whether one of the names is of a library function that can take the arguments.
        let written = call.arg_types.len();
        let is_library = call.callee_names.iter().any(|name| {
            vocab::cpp_functions()
                .get(strip_template_args(name))
                .is_some_and(|function| function.may_take(written, call.packs))
        });
        if is_library && self.may_mean_library(site, &found) {
            found.certainty = Certainty::MayBeOther;
        }
        found
            .in_reach
            .then(|| self.resolve_to(call, found.targets, found.tied, false, found.certainty))
    }

    /// Whether a plain call by the name of a library function that can take its arguments may
    /// mean that one, whatever was `found` in the project.
    fn may_mean_library(&self, site: &Site<'_>, found: &Found) -> bool {
        let target = |func: &FuncId| &self.indexed_funcs[func.0 as usize];
        // No global function of the file or its headers: what there is may be a stub, or belong
        // to another program of the scan.
        let is_elsewhere = |func: &FuncId| {
            let of = target(func);
            let is_global = of.f.class_name.is_none() && of.f.namespace.is_empty();
            is_global && of.file != site.summary.file_id
        };
        let all_elsewhere = !found.targets.is_empty() && found.targets.iter().all(is_elsewhere);
        // The library declares no class of the project: one that takes such a class, and fits
        // the arguments exactly, is what is meant. A parameter that gets no argument says nothing.
        let takes_own_class = |func: &FuncId| {
            let f = target(func).f;
            let mut types = f.param_types.iter().take(site.call.arg_types.len());
            types.any(|ty| self.classes.class_of(ty, &f.namespace).is_some())
        };
        let is_own = found.fit == Fit::Exact && found.targets.iter().all(takes_own_class);
        // A `using` passes a function on under a further name. If one of the names is the
        // library's, `::f` or `std::f`, what it declares there may be meant instead of a function
        // of the project that does not fit exactly. Only a `using`: a call by the plain name
        // goes to a definition in the same file alone, though it may not fit that one either.
        let is_library_name =
            |name: &String| name.starts_with("::") && is_known_library_name(site.call, name);
        let names = &site.call.callee_names;
        let is_passed_on = names.len() > 1 && names.iter().any(is_library_name);
        // The library function fits better than one that needs a conversion.
        all_elsewhere && !is_own
            || found.fit == Fit::Converted
            || is_passed_on && found.fit != Fit::Exact
    }

    /// The resolution of `call`, which may mean functions of the project: to `targets`, cut to as
    /// many as a call may have, with the notes on what that leaves open.
    fn resolve_to(
        &mut self,
        call: &CppCallHint,
        mut targets: Vec<FuncId>,
        tied: bool,
        is_virtual: bool,
        certainty: Certainty,
    ) -> CallResolution {
        if targets.len() > self.max_poly {
            targets.truncate(self.max_poly);
            self.note(call, IncompleteCode::PolymorphicTargetBudgetExceeded);
        }
        if tied {
            self.note(call, IncompleteCode::AmbiguousExternalDefinition);
        }
        match certainty {
            // Functions of the project may be meant, but none that is known fits.
            _ if targets.is_empty() => CallResolution::Guessed {
                targets,
                certain: false,
            },
            Certainty::Known if is_virtual || targets.len() > 1 => {
                CallResolution::PolymorphicMayTaint(targets)
            }
            Certainty::Known => CallResolution::Resolved(targets),
            guessed => CallResolution::Guessed {
                targets,
                certain: guessed == Certainty::SurelyOneOf,
            },
        }
    }

    fn note(&mut self, call: &CppCallHint, code: IncompleteCode) {
        let (file, range) = (call.origin.file, call.origin.range);
        self.incomplete
            .insert(IncompleteSiteKey::new(file, range, code, None));
    }

    /// The functions among `candidates` that the call may mean. `names` are what they go by, and
    /// `may_differ` says that the name may mean something else here.
    fn find_targets(
        &mut self,
        site: &Site<'_>,
        candidates: &[usize],
        names: &[&str],
        may_differ: bool,
        arg_types: &[Option<String>],
    ) -> Found {
        let (call, unit) = (site.call, site.summary.file_id);
        let best = |visible: &[usize]| self.best_overloads(visible, unit, arg_types);
        let visible_if = |keep: &dyn Fn(&IndexedFunc<'_>) -> bool| -> Vec<usize> {
            let all = candidates.iter().copied();
            all.filter(|&idx| keep(&self.indexed_funcs[idx])).collect()
        };
        // Internal functions are strictly TU-local.
        let own = visible_if(&|cand| !cand.f.is_internal || cand.file == unit);
        let (targets, fit) = best(&own);
        let certainty = match fit {
            Fit::Exact | Fit::Unknown | Fit::Converted => Certainty::Known,
            Fit::Doubtful => Certainty::MayBeOther,
        };
        let mut own = Found {
            in_reach: !own.is_empty(),
            tied: targets.len() > 1,
            certainty,
            targets,
            fit,
        };
        // Those of a header whose `#include` was not found come last.
        if !own.targets.is_empty() && own.fit <= Fit::Unknown {
            return own;
        }
        let text = site.text.get_or_init(|| self.lookup.text_of(unit));
        let in_text =
            visible_if(&|cand| cand.f.is_internal && self.lookup.may_include(text, cand.file));
        own.in_reach |= !in_text.is_empty();
        // An overload is chosen for each header on its own, since only one of several
        // may be meant.
        let by_file =
            in_text.chunk_by(|&a, &b| self.indexed_funcs[a].file == self.indexed_funcs[b].file);
        let candidates = by_file.map(|of_file| {
            let fitting = best(of_file).0.into_iter().map(|func| func.0 as usize);
            Fitting {
                file: self.indexed_funcs[of_file[0]].file,
                always: fitting
                    .clone()
                    .all(|idx| !self.indexed_funcs[idx].f.is_conditional),
                funcs: fitting
                    .map(|idx| &self.indexed_funcs[idx])
                    .map(|cand| (cand.fid, cand.f.origin))
                    .collect(),
            }
        });
        let Some(mut guess) = self.lookup.guess(text, names, self.max_poly, candidates) else {
            return own;
        };
        let guessed: Vec<usize> = guess.targets.iter().map(|func| func.0 as usize).collect();
        let fit = best(&guessed).1;
        guess.certain &= !may_differ && fit != Fit::Doubtful && own.targets.is_empty();
        own.certainty = if guess.certain {
            Certainty::SurelyOneOf
        } else {
            Certainty::MayBeOther
        };
        own.fit = fit;
        let guess = guess.record(call.origin, self.incomplete);
        own.targets.extend_from_slice(guess.targets());
        own.tied = own.targets.len() > 1;
        own
    }

    /// Identical definitions sharing `(origin.file, origin.range)` (header includes) once,
    /// preferring the caller's own TU instance when present.
    fn without_copies(&self, found: &[usize], tu_file: FileId) -> Vec<FuncId> {
        let mut by_origin: BTreeMap<(FileId, ByteSpan), FuncId> = BTreeMap::new();
        for cand in found.iter().map(|&idx| &self.indexed_funcs[idx]) {
            let key = (cand.f.origin.file, cand.f.origin.range);
            let known = by_origin.entry(key).or_insert(cand.fid);
            if cand.file == tu_file {
                *known = cand.fid;
            }
        }
        let mut targets: Vec<FuncId> = by_origin.into_values().collect();
        targets.sort_unstable();
        targets.dedup();
        targets
    }

    /// Whether two methods have the same signature, so that one hides or overrides the other.
    fn same_signature(&self, a: usize, b: usize) -> Option<bool> {
        let [a, b] = [a, b].map(|idx| self.indexed_funcs[idx].f);
        let has_same_form = a.param_types.len() == b.param_types.len()
            && (a.takes_more, a.is_const) == (b.takes_more, b.is_const);
        let pairs = a.param_types.iter().zip(&b.param_types);
        let same: Vec<Option<bool>> = pairs
            .map(|(x, y)| self.classes.same_type((x, &a.namespace), (y, &b.namespace)))
            .collect();
        if !has_same_form || same.contains(&Some(false)) {
            return Some(false);
        }
        (!same.contains(&None)).then_some(true)
    }

    fn free_functions(&self, namespace: &str, name: &str) -> &[usize] {
        let free = self
            .free_by_ns_name
            .get(&(namespace.to_string(), name.to_string()));
        free.map_or(&[], Vec::as_slice)
    }

    fn methods_of(&self, class: &str, name: &str) -> &[usize] {
        let methods = self
            .methods_by_class_name
            .get(&(class.to_string(), name.to_string()));
        methods.map_or(&[], Vec::as_slice)
    }

    /// Whether `class` declares a method `name` whose body is not in the scan.
    fn lacks_body(&self, class: &str, name: &str) -> bool {
        let bodies = self.methods_of(class, name).iter().map(|&idx| {
            let origin = self.indexed_funcs[idx].f.origin;
            (origin.file, origin.range)
        });
        let mut declared = self.classes.declared(class, name);
        declared.retain(|&body| body != Body::Without);
        declared.len() > bodies.collect::<BTreeSet<_>>().len()
    }

    /// The methods `name` of `subclass` that override the method `base` of `class`, and
    /// whether that is sure.
    fn overrides_of(
        &self,
        base: usize,
        class: &str,
        subclass: &str,
        name: &str,
    ) -> (Vec<usize>, bool) {
        let which = |same: Option<bool>| -> Vec<usize> {
            let methods = self.methods_of(subclass, name).iter().copied();
            methods
                .filter(|&idx| self.same_signature(base, idx) == same)
                .collect()
        };
        let same = which(Some(true));
        if !same.is_empty() {
            return (same, true);
        }
        // One of them may have another name for the same type, unless it overrides another method.
        let mut open = which(None);
        let classes = self.classes.transitive_bases(class);
        open.retain(|&idx| {
            let mut others = classes
                .iter()
                .flat_map(|class| self.methods_of(class, name));
            !others.any(|&other| {
                self.same_signature(other, idx) == Some(true)
                    && self.same_signature(other, base) == Some(false)
            })
        });
        let is_sure = open.is_empty();
        (open, is_sure)
    }

    /// The overloads among `visible` that fit (NO ADL), and how well they do.
    fn best_overloads(
        &self,
        visible: &[usize],
        tu_file: FileId,
        arg_types: &[Option<String>],
    ) -> (Vec<FuncId>, Fit) {
        let overloads: Vec<_> = visible
            .iter()
            .map(|&idx| &self.indexed_funcs[idx])
            .collect();
        let (winners, fit) = fitting_overloads(&overloads, arg_types, self.classes);

        let winners: Vec<usize> = winners.into_iter().map(|i| visible[i]).collect();
        (self.without_copies(&winners, tu_file), fit)
    }

    /// The functions that `callee` may mean in `f`: `ns::g`, `::g`, `Widget::helper` or `g`.
    fn functions_named(&self, callee: &str, f: &CppFuncSummary) -> Vec<usize> {
        let mut candidate_idxs: Vec<usize> = Vec::new();
        if let Some((scope, short)) = callee.rsplit_once("::") {
            // `::a::f` is looked up nowhere else, `a::f` also from the caller's namespace.
            let is_full = callee.starts_with("::");
            let scope = scope.trim_start_matches("::");
            let key = (scope.to_string(), short.to_string());
            let nested = (format!("{}::{scope}", f.namespace), short.to_string());
            if let Some(list) = self.free_by_ns_name.get(&key) {
                candidate_idxs.extend_from_slice(list);
            } else if !is_full && let Some(list) = self.free_by_ns_name.get(&nested) {
                candidate_idxs.extend_from_slice(list);
            } else if let Some(list) = self.methods_by_class_name.get(&key) {
                // Static class method call (`Widget::helper(...)`).
                let is_meant = |idx: &usize| {
                    let IndexedFunc { f, .. } = self.indexed_funcs[*idx];
                    let class = f.class_name.as_deref().map(strip_template_args);
                    !f.is_method && (!is_full || class == Some(scope))
                };
                candidate_idxs.extend(list.iter().copied().filter(is_meant));
            }
        } else {
            // Unqualified call precedence:
            // 1. Explicit `using ns::f;` declarations at the current scope (so global
            //    functions never shadow `using ns::f;`).
            for ud in &f.using_decls {
                if let Some((ns, short)) = ud.rsplit_once("::")
                    && short == callee
                {
                    candidate_idxs.extend_from_slice(self.free_functions(ns, short));
                }
            }
            // 2. Inside a class method, same-class static helpers.
            if candidate_idxs.is_empty()
                && let Some(ref cls) = f.class_name
            {
                let of_class = self.methods_of(cls, callee).iter().copied();
                candidate_idxs.extend(of_class.filter(|&idx| !self.indexed_funcs[idx].f.is_method));
            }
            // 3. Enclosing namespaces from innermost to outermost (before global `""`).
            if candidate_idxs.is_empty() {
                let mut ns = f.namespace.as_str();
                while !ns.is_empty() {
                    let found = self.free_functions(ns, callee);
                    if !found.is_empty() {
                        candidate_idxs.extend_from_slice(found);
                        break;
                    }
                    ns = ns.rsplit_once("::").map_or("", |(parent, _)| parent);
                }
            }
            // 4. `using namespace ns;` directives.
            for un in &f.using_namespaces {
                candidate_idxs.extend_from_slice(self.free_functions(un, callee));
            }
            // 5. Global namespace fallback.
            if candidate_idxs.is_empty() {
                candidate_idxs.extend_from_slice(self.free_functions("", callee));
            }
        }
        candidate_idxs
    }
}

/// The classes of the arguments of a call, to pass over overloads that take other classes. That
/// is much cheaper than ranking them, and a name may have very many.
struct ArgClasses<'a, 'c> {
    classes: &'c Classes<'c>,
    args: &'c [Option<String>],
    /// The class of each argument with its bases, seen from a namespace: that of the overload
    /// that was looked at last.
    seen_from: Option<(&'a str, Vec<Option<Vec<String>>>)>,
}

impl<'a> ArgClasses<'a, '_> {
    /// Whether a parameter of `overload` is a class of the project that its argument is not, and
    /// does not derive from. Not said of a template or of one with `...`.
    fn takes_another_class(&mut self, overload: &IndexedFunc<'a>) -> bool {
        let (classes, f) = (self.classes, overload.f);
        if f.takes_more || f.is_template {
            return false;
        }
        if self
            .seen_from
            .as_ref()
            .is_none_or(|(from, _)| *from != f.namespace)
        {
            let lineages = self.args.iter().map(|arg| {
                let class = classes.class_of(arg.as_deref()?, &f.namespace)?;
                Some(classes.transitive_bases(&class))
            });
            self.seen_from = Some((&f.namespace, lineages.collect()));
        }
        let params = overload.param_classes.get_or_init(|| {
            let types = f.param_types.iter();
            types.map(|ty| classes.class_of(ty, &f.namespace)).collect()
        });
        let lineages = self.seen_from.iter().flat_map(|(_, lineages)| lineages);
        let mut pairs = params.iter().zip(lineages);
        pairs.any(|pair| matches!(pair, (Some(param), Some(arg)) if !arg.contains(param)))
    }
}

/// Which of `overloads` a call with arguments of these types may mean: those that fit best, and how
/// well they do. Which conversion C++ prefers is not judged.
fn fitting_overloads<'a>(
    overloads: &[&IndexedFunc<'a>],
    arg_types: &[Option<String>],
    classes: &Classes<'_>,
) -> (Vec<usize>, Fit) {
    let args: Vec<Option<String>> = arg_types
        .iter()
        .map(|ty| ty.as_deref().map(normalize_cpp_type))
        .collect();
    let rank = |f: &CppFuncSummary| {
        let count = f.param_types.len();
        // If a declaration elsewhere must have the default of an argument that is left out.
        let other_count = !(count - f.default_count..=count).contains(&args.len());
        if count < args.len() && !f.takes_more {
            return None;
        }
        // What lands in `...` is not followed.
        let mut worst = [Fit::Exact, Fit::Doubtful][usize::from(count < args.len())];
        for (param, arg) in f.param_types.iter().zip(&args) {
            worst = worst.max(match arg {
                Some(arg) if !f.is_template => fit(param, arg, classes, &f.namespace)?,
                _ => Fit::Unknown,
            });
        }
        let needs_default = worst <= Fit::Unknown && count != args.len();
        Some((other_count, worst, needs_default))
    };
    // An overload that takes another class does not fit or ranks `Doubtful`, so it is not ranked
    // at first, and `None` in `ranks` says "does not fit" or "not ranked". That is enough if one
    // of the others takes this number of arguments and ranks better than `Doubtful`: then none
    // that is left out is the best, the same as it or better. The number counts first: `false`
    // sorts before `true`, so a `Doubtful` one that takes it beats an exact one that does not.
    // One with `...` is never left out, as it may be meant all the same.
    let mut arg_classes = ArgClasses {
        classes,
        args: &args,
        seen_from: None,
    };
    let mut ranks: Vec<_> = overloads
        .iter()
        .map(|of| {
            (!arg_classes.takes_another_class(of))
                .then(|| rank(of.f))
                .flatten()
        })
        .collect();
    let is_enough = |rank: &(bool, Fit, bool)| !rank.0 && rank.1 < Fit::Doubtful;
    if !ranks.iter().flatten().any(is_enough) {
        ranks = overloads.iter().map(|of| rank(of.f)).collect();
    }
    let Some(&best) = ranks.iter().flatten().min() else {
        return (Vec::new(), Fit::Doubtful);
    };
    let (other_count, mut fit, needs_default) = best;
    // One with `...` is meant if the conversion that another needs does not exist.
    let is_loose = fit > Fit::Unknown || needs_default;
    // C++ rejects a call that fits two overloads exactly, one of them with its default. They differ
    // in something that is not compared, such as `const` behind a pointer.
    let twin = (best.1 == Fit::Exact).then_some((other_count, Fit::Exact, true));
    let stays = |i: &usize| {
        ranks[*i].is_some_and(|rank| {
            rank == best || Some(rank) == twin || is_loose && overloads[*i].f.takes_more
        })
    };
    let fitting = (0..ranks.len()).filter(stays).collect();
    if other_count {
        fit = fit.max(Fit::Converted);
    }
    // One that fits better may have the defaults that it needs in a declaration elsewhere.
    if fit == Fit::Converted && ranks.iter().flatten().any(|rank| rank.1 < best.1) {
        fit = Fit::Doubtful;
    }
    (fitting, fit)
}

fn is_number_type(ty: &str) -> bool {
    !ty.is_empty() && ty.split(' ').all(is_number_type_word)
}

/// The words of the basic type that `ty` is or points to, such that two spellings are equal.
fn basic_type(ty: &str) -> Option<Vec<&str>> {
    let mut words: Vec<&str> = ty.trim_end_matches('*').split(' ').collect();
    if !words.iter().all(|word| is_builtin_type_word(word)) {
        return None;
    }
    let is_char = words.contains(&"char");
    words.retain(|&word| word != "int" && (word != "signed" || is_char));
    words.sort_unstable();
    Some(words)
}

/// How an argument of the normalized type `arg` fits a parameter of the type `param`, seen from
/// `namespace`, if it can.
fn fit(param: &str, arg: &str, classes: &Classes<'_>, namespace: &str) -> Option<Fit> {
    let is_pointer = |ty: &str| ty.ends_with('*');
    let is_auto = |ty: &str| ty.trim_end_matches('*') == "auto";
    // `T &` takes no value that a conversion made.
    let is_changed = param.ends_with('&');
    let param = &normalize_cpp_type(param);
    let same_template = param.contains('<')
        && arg.contains('<')
        && strip_template_args(param) == strip_template_args(arg);
    let same_name = without_std_prefix(param) == without_std_prefix(arg);
    if is_auto(param) || is_auto(arg) {
        return Some(Fit::Unknown);
    }
    if same_name || same_template || (param.as_str(), arg) == ("int", "0") {
        return Some(Fit::Exact);
    }
    if is_pointer(param) && is_number_type(arg)
        || is_number_type(param) && param != "bool" && is_pointer(arg)
    {
        return None;
    }
    if let [Some(to), Some(from)] = [param.as_str(), arg].map(basic_type) {
        let depth = |ty: &str| ty.chars().filter(|&c| c == '*').count();
        if to == from && depth(param) == depth(arg) {
            return Some(Fit::Exact);
        }
        if to != from && is_pointer(param) && is_pointer(arg) {
            return None;
        }
    }
    let fit = classes.conversion(param, arg, namespace);
    let is_named = !is_number_type(param) && !is_pointer(param) && !param.starts_with("std::");
    let is_temporary = is_number_type(arg) || is_pointer(arg);
    let may_be_same = is_named && fit != Fit::Doubtful;
    (!is_changed || !is_temporary || may_be_same).then_some(fit)
}

/// Whether a call by this name is a conversion to a built-in or standard type, or an operator
/// spelled like a call. None of these names can be a function of the project.
fn is_cpp_conversion(name: &str) -> bool {
    let name = without_std_prefix(name);
    is_builtin_type_word(name)
        || matches!(
            name,
            "static_cast"
                | "dynamic_cast"
                | "const_cast"
                | "reinterpret_cast"
                | "typeid"
                | "noexcept"
                | "decltype"
                | "size_t"
                | "ssize_t"
                | "ptrdiff_t"
                | "intptr_t"
                | "uintptr_t"
                | "int8_t"
                | "int16_t"
                | "int32_t"
                | "int64_t"
                | "uint8_t"
                | "uint16_t"
                | "uint32_t"
                | "uint64_t"
        )
}

/// Whether an unresolved call is a C or C++ library function whose effect is known: it only
/// returns a value derived from its receiver and arguments.
pub(crate) fn is_known_library_call(call: &CppCallHint) -> bool {
    let mut names = call.callee_names.iter();
    names.any(|name| is_known_library_name(call, strip_template_args(name)))
}

fn is_known_library_name(call: &CppCallHint, name: &str) -> bool {
    if call.is_method {
        let on_std_type = call
            .receiver_type
            .as_deref()
            .is_some_and(|t| t.starts_with("std::") || t.starts_with("string"));
        return on_std_type
            && matches!(
                short_cpp_name(name),
                "c_str" | "data" | "size" | "length" | "empty" | "begin" | "end" | "substr"
            );
    }
    vocab::cpp_functions().get(name).is_some()
}
