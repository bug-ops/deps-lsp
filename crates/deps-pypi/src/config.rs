//! Private/custom PyPI index resolution — `--index-url`/`--extra-index-url`
//! (`requirements.txt`), Poetry `[[tool.poetry.source]]`, and uv
//! `[tool.uv.index]`/`[tool.uv.sources]`.
//!
//! # Security model (read before touching this module)
//!
//! A `requirements.txt`/`pyproject.toml` index declaration is attacker-controlled the moment a
//! hostile repository is cloned and opened — this LSP parses on file open, before any build
//! ever runs. Phase 1 carries no authentication at all (spec Out of Scope: no URL userinfo, no
//! `keyring`/`.netrc`), which closes the credential half of the threat model this module would
//! otherwise have to solve, but two things still apply:
//!
//! - **No credential-shaped value is ever parsed.** [`PypiIndexUrl::new`] rejects any URL
//!   carrying `username()`/`password()` outright (FR-006/FR-011) — there is no expansion step
//!   for PyPI config (unlike npm's `${VAR}`), so [`InvalidEntry::raw`] and every
//!   `tracing::warn!` here name the as-written value with any embedded userinfo and query
//!   string/fragment stripped first (see [`deps_core::net_policy::RedactedUrl`]) — the raw
//!   value is otherwise preserved so a warning or a
//!   [`DependencySource::CustomRegistry`] naming an unresolved primary/named source still shows
//!   the user what they actually typed, minus the credential.
//! - **FR-005's resolution order is the load-bearing security invariant of this whole
//!   feature.** Case (a) (an explicit `--index-url`/Poetry primary/uv `default`): the
//!   explicit primary is checked first, then extras — a deliberate user choice, no
//!   disclosure risk. Case (b) (no explicit primary, extras only): declared extras are
//!   checked **before** the implicit public `pypi.org` fallback, never the reverse — this is
//!   what stops a private package's name from being sent to `pypi.org` before the user's own
//!   declared index has had a chance, and what stops a same-named public package from
//!   silently shadowing a private one. See [`PypiIndexConfig::resolve_source_for`] and
//!   [`ResolvedChain`]'s docs.
//!
//! See `specs/033-pypi-private-index-support/spec.md` FR-001–FR-014 and
//! `specs/033-pypi-private-index-support/plan.md` §1/§3 for the design review this module
//! implements.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;

use crate::types::PypiIndexRoute;
use deps_core::EcosystemId;
#[cfg(test)]
use deps_core::net_policy::HostClass;
use deps_core::net_policy::{
    RedactedUrl, RegistryAccessPolicy, RegistryUrlKind, ValidatedRegistryUrl,
};
use deps_core::operator_routing::UnreadSource;
use deps_core::operator_routing::is_public_pypi_index;
use deps_core::parser::DependencySource;
use deps_core::{BlockedSourceClass, RejectedSourceClass};

/// Why a candidate index URL failed [`PypiIndexUrl::new`]'s validation.
///
/// An alias of the shared [`deps_core::net_policy::IndexUrlError`] — see that type's docs
/// for the variants and their wording.
pub use deps_core::net_policy::IndexUrlError as PypiIndexUrlError;

/// [`deps_core::net_policy::RegistryUrlKind`] marker selecting PyPI's validation rules for
/// [`PypiIndexUrl`] (issue #959).
pub enum PypiIndexKind {}

impl deps_core::net_policy::private::Sealed for PypiIndexKind {}

impl RegistryUrlKind for PypiIndexKind {
    const ECOSYSTEM: EcosystemId = EcosystemId::Pypi;
    const REJECT_QUERY_FRAGMENT: bool = false;
    type Error = PypiIndexUrlError;
}

/// A validated, normalized, https-only PyPI-protocol index URL with no embedded userinfo.
///
/// Mirrors `deps_npm::config::NpmRegistryIndex` (see FR-006/FR-011). An alias of the shared
/// [`deps_core::net_policy::ValidatedRegistryUrl`] (issue #959) — see that type's docs for the
/// implementation every ecosystem's validated-URL newtype now shares.
///
/// # Examples
///
/// ```
/// use deps_core::net_policy::RegistryAccessPolicy;
/// use deps_pypi::config::PypiIndexUrl;
///
/// let policy = RegistryAccessPolicy::default();
/// assert!(PypiIndexUrl::new("https://pypi.mycorp.example/simple", &policy).is_ok());
/// assert!(PypiIndexUrl::new("http://pypi.mycorp.example/simple", &policy).is_err());
/// assert!(PypiIndexUrl::new("https://user:pass@pypi.mycorp.example", &policy).is_err());
/// ```
///
/// The normalized index URL never carries a trailing `/` — matches `simple_api_url`'s existing
/// `{base}/{name}/` join convention (PEP 503).
pub type PypiIndexUrl = ValidatedRegistryUrl<PypiIndexKind>;

/// A present-but-unusable index entry — an invalid URL, a policy-blocked host, or a
/// well-formed-but-non-https/userinfo-bearing value.
///
/// Carries the raw value as written, **with any embedded userinfo and query string/fragment
/// redacted** (M1 fix, extended by #767 S2a, structurally enforced by #789's
/// [`deps_core::net_policy::RedactedUrl`]), so [`PypiIndexConfig::resolve_source_for`] can
/// build [`DependencySource::CustomRegistry`] for an explicit primary/named source, or log a
/// warning naming what the user wrote for a
/// dropped extra, without ever holding or surfacing the credential itself: a
/// `CustomRegistry.url` can reach hover/diagnostics text, and a `UserInfoPresent` rejection is
/// exactly the case where `raw` would otherwise still contain `user:pass@` (a query-string
/// credential can reach the same field via any other rejection reason).
///
/// An alias of the shared [`deps_core::net_policy::InvalidEntry`] (issue #959). Output-only: a
/// caller builds one only via [`deps_core::net_policy::InvalidEntry::new`]/
/// [`deps_core::net_policy::InvalidEntry::logged`], never a struct literal.
pub type InvalidEntry = deps_core::net_policy::InvalidEntry<PypiIndexUrlError>;

/// Validates and normalizes one raw index value, logging a `tracing::warn!` naming the raw
/// value (redacted — see [`deps_core::net_policy::RedactedUrl`]) on failure. `pub(crate)`:
/// every parser
/// surface (`requirements.rs`, `pyproject.rs`) that discovers a candidate index value calls
/// this before handing the result to a [`PypiIndexConfig`] setter.
pub(crate) fn resolve_entry(
    raw: &str,
    policy: &RegistryAccessPolicy,
) -> Result<PypiIndexUrl, InvalidEntry> {
    PypiIndexUrl::new(raw, policy).map_err(|reason| {
        InvalidEntry::logged(
            raw,
            reason,
            PypiIndexKind::ECOSYSTEM,
            "PyPI index URL failed validation",
        )
    })
}

/// One fully-resolved, ready-to-register routing chain — produced by
/// [`PypiIndexConfig::resolved_chains`], consumed by
/// `PypiRegistry::register_alternate`.
///
/// Output-only: constructed internally by [`PypiIndexConfig::resolved_chains`], never by
/// external code — no constructor is provided.
#[non_exhaustive]
#[derive(Clone)]
pub struct ResolvedChain {
    /// Composite identity — becomes both the router's `alternates` map key and the
    /// `DependencySource::AlternateRegistry.index` value for a plain (non-named-source)
    /// dependency.
    ///
    /// For a primary/extras chain (case a/b): an opaque, single-line hashed token produced by
    /// [`deps_core::hash_routing_key`] (`"pypi-chain"`) over the ordered hop strings plus the
    /// [`Self::implicit_public_fallback`] flag — **never** a newline-joined or otherwise
    /// URL-shaped value: `deps-core`'s `AlternateRegistry.index` doc describes this field as
    /// "the resolved index URL" for Cargo/npm, and a value that merely *looks* like a URL
    /// (but isn't one) would violate that contract for any future reader — see plan.md's N6
    /// fix. An explicit chain `[A, B]` and an implicit chain that happens to resolve to the
    /// same hops `[A, B]` plus the fallback flag produce **different** keys (this is what
    /// closes the C2 aliasing defect: two files sharing a primary but differing extras never
    /// collide, and editing a file's extras changes its key on the next reparse).
    ///
    /// For a named-source chain (Poetry `source =`/uv `index =`): the source's own literal
    /// URL, matching Cargo/npm's convention for a single resolved index.
    pub key: String,
    /// Which of [`Self::key`]'s two possible shapes this chain carries (#969 S3) — read by
    /// `PypiRegistry::register_alternate` to pick [`Self::key`]'s
    /// [`deps_core::registry::KeyShape`] for the cap-reached log line: the hashed-token shape
    /// must never be redacted as a URL (it would collapse to an information-free
    /// `"pypi-chain:***"`), and the named-source shape must always be, since it is a real,
    /// potentially credential-bearing URL.
    pub key_shape: deps_core::registry::KeyShape,
    /// Ordered, already-validated hops. Hop 0 becomes the registered client's own
    /// `simple_base`; the rest become its `fallback_chain`. Never empty — see
    /// [`PypiIndexConfig::resolved_chains`]'s zero-hop handling.
    pub hops: Vec<PypiIndexUrl>,
    /// `true` only for a case-(b) chain (spec FR-005(b)) whose final hop is the implicit
    /// public `pypi.org` root, appended at registration time rather than present in
    /// [`Self::hops`] — `PypiRegistry::register_alternate` builds that hop itself.
    pub implicit_public_fallback: bool,
}

impl std::fmt::Debug for ResolvedChain {
    /// Manual, not derived: `key` is a real URL only for the named-source
    /// [`deps_core::registry::KeyShape::Url`] shape — the hashed routing-token
    /// [`deps_core::registry::KeyShape::Opaque`] shape is printed as-is, never passed through
    /// [`RedactedUrl`] (which would collapse it to an information-free `"pypi-chain:***"`, per
    /// [`Self::key`]'s own doc) (CWE-532, #1222).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("ResolvedChain");
        match self.key_shape {
            deps_core::registry::KeyShape::Url => {
                debug.field("key", &RedactedUrl::new(&self.key));
            }
            deps_core::registry::KeyShape::Opaque => {
                debug.field("key", &self.key);
            }
        }
        debug
            .field("key_shape", &self.key_shape)
            .field("hops", &self.hops)
            .field("implicit_public_fallback", &self.implicit_public_fallback)
            .finish()
    }
}

impl ResolvedChain {
    fn chain(hops: Vec<PypiIndexUrl>, implicit_public_fallback: bool) -> Self {
        let flag = if implicit_public_fallback {
            "true"
        } else {
            "false"
        };
        let key = deps_core::hash_routing_key(
            "pypi-chain",
            hops.iter()
                .map(PypiIndexUrl::as_str)
                .chain(std::iter::once(flag)),
        );
        Self {
            key,
            key_shape: deps_core::registry::KeyShape::Opaque,
            hops,
            implicit_public_fallback,
        }
    }

    fn named_source(url: PypiIndexUrl) -> Self {
        Self {
            key: url.as_str().to_string(),
            key_shape: deps_core::registry::KeyShape::Url,
            hops: vec![url],
            implicit_public_fallback: false,
        }
    }
}

/// The effective case-(b) hop list (spec FR-005(b)): declared extras, in order, plus a final
/// hop that is either a concrete uv `default = true` index or the implicit public fallback.
struct CaseBChain {
    hops: Vec<PypiIndexUrl>,
    implicit_public_fallback: bool,
}

/// What a file says about where a registry dependency comes from, ordered so that the strongest
/// of several declarations is their maximum.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum IndexDeclaration {
    /// Nothing says so, and the operator's index may answer for it.
    #[default]
    Silent,
    /// The public index is named. Tools let it override the operator's settings.
    Public,
    /// Another index, or a page of files, is asked beside the default one.
    Adds,
    /// Another index takes the default one's place, there is no index at all, or the
    /// declaration cannot be read.
    Replaces,
}

impl IndexDeclaration {
    /// The declaration of an index in place of the default one.
    pub(crate) fn in_place_of_default(url: &str) -> Self {
        Self::of_url(url, Self::Replaces)
    }

    /// The declaration of an index beside the default one.
    pub(crate) fn beside_default(url: &str) -> Self {
        Self::of_url(url, Self::Adds)
    }

    fn of_url(url: &str, moved: Self) -> Self {
        if is_public_pypi_index(url) {
            Self::Public
        } else {
            moved
        }
    }
}

/// Index declarations around a manifest that its parser does not read: included requirements
/// files, uv workspace roots (#2644) and `hatch.toml`.
#[derive(Debug, Default)]
pub(crate) struct UnreadDeclarations {
    /// What is declared about every dependency.
    pub(crate) everything: IndexDeclaration,
    /// The PEP 503-normalized names bound to a source one by one.
    pub(crate) names: HashSet<String>,
    /// The manifest's own lines hold a source option, which keeps it from moving to an
    /// operator's index even where its parser records no declaration.
    pub(crate) manifest_names_a_source: bool,
    /// The files looked at, existing or not.
    pub(crate) inputs: Vec<PathBuf>,
    /// What may name an index and was not read, which declares nothing.
    pub(crate) unread: BTreeSet<UnreadSource>,
}

impl UnreadDeclarations {
    /// What is declared about the dependency with this PEP 503-normalized name. A name bound
    /// one by one comes from elsewhere.
    pub(crate) fn declaration_for(&self, name: &str) -> IndexDeclaration {
        if self.names.contains(name) {
            IndexDeclaration::Replaces
        } else {
            self.everything
        }
    }

    /// Adds what `other` found.
    pub(crate) fn merge(&mut self, other: Self) {
        self.everything = self.everything.max(other.everything);
        self.names.extend(other.names);
        self.manifest_names_a_source |= other.manifest_names_a_source;
        self.inputs.extend(other.inputs);
        self.unread.extend(other.unread);
    }
}

/// Where a PDM source's `include_packages`/`exclude_packages` rule points.
#[derive(Debug, Clone)]
pub(crate) enum RuleTarget {
    /// The public index.
    Public,
    /// The named source of this name.
    Named(String),
    /// No index to ask: a `find_links` page, or a source that cannot be bound to here.
    FindLinks,
}

/// Which packages a PDM source serves.
#[derive(Debug, Clone)]
pub(crate) struct PackageRule {
    include: Vec<String>,
    exclude: Vec<String>,
    target: RuleTarget,
}

impl PackageRule {
    /// A rule over PDM's glob patterns, compared as normalized package names.
    pub(crate) fn new<'a>(
        include: impl IntoIterator<Item = &'a str>,
        exclude: impl IntoIterator<Item = &'a str>,
        target: RuleTarget,
    ) -> Self {
        let normalized = |pattern| crate::name::normalize(pattern);
        Self {
            include: include.into_iter().map(normalized).collect(),
            exclude: exclude.into_iter().map(normalized).collect(),
            target,
        }
    }

    /// Whether `name` matches one of `patterns`. A pattern using more than `*` counts as
    /// matching, which only ever keeps a name off the public index.
    fn any_matches(patterns: &[String], name: &str) -> bool {
        patterns.iter().any(|pattern| {
            pattern.contains(['?', '[']) || deps_core::star_glob::matches(pattern, name)
        })
    }
}

/// Where one dependency is to be looked up, before the index chain is consulted.
#[derive(Debug, Clone, Copy)]
enum Origin<'a> {
    /// The named source, or the index chain.
    Index(Option<&'a str>),
    /// Only the public index.
    Public,
    /// A place no index setting names.
    Unnamed,
}

/// How one declared dependency is routed.
pub(crate) struct PackageRoute<'a> {
    pub(crate) source: DependencySource,
    pub(crate) index_route: Option<PypiIndexRoute>,
    pub(crate) declaration: IndexDeclaration,
    /// The named source the route uses, for reporting an unusable one.
    pub(crate) named: Option<&'a str>,
    /// Whether an index of this configuration answers, so a blocked or rejected one matters.
    pub(crate) uses_index: bool,
}

/// Resolved index configuration for one `requirements.txt`/`pyproject.toml` file.
///
/// Built once per parse (two-pass for `requirements.txt` — see `parser::requirements`'s
/// module doc; single-pass for `pyproject.toml`, whose TOML tree is fully available before any
/// dependency is resolved), consulted per-dependency via [`Self::resolve_source_for`].
#[derive(Debug, Default)]
pub struct PypiIndexConfig {
    /// Explicit `--index-url`, a Poetry `primary`/`default`-priority source (including one
    /// with no `priority` key at all — FR-007), or a Poetry `explicit`/unrecognized-priority
    /// source contributes nothing here. uv **never** populates this field (FR-013's r3
    /// correction) — a pure-uv config always routes through [`Self::case_b_chain`] instead.
    /// `None` when no explicit primary is declared (spec FR-005(b) applies).
    primary: Option<Result<PypiIndexUrl, InvalidEntry>>,
    /// `--extra-index-url` values (declaration order preserved) plus Poetry
    /// `supplemental`/`secondary`-priority sources plus every non-`default`/non-`explicit` uv
    /// `[tool.uv.index]` entry — FR-005's fallback chain. An `Err(InvalidEntry)` here is
    /// dropped (with a warning already logged by [`resolve_entry`]) rather than escalated,
    /// per FR-006's extra-specific rule.
    extras: Vec<Result<PypiIndexUrl, InvalidEntry>>,
    /// uv's `default = true` index, if any (uv permits at most one) — uv's lowest-priority,
    /// last-resort hop, replacing the implicit public fallback in that final slot. `None` for
    /// every non-uv config, and for a uv config that declares no `default` entry (the
    /// implicit public fallback is used instead).
    tail_hop: Option<Result<PypiIndexUrl, InvalidEntry>>,
    /// Poetry `[[tool.poetry.source]]` entries (all priorities, including `explicit`) keyed
    /// by `name`, plus every uv `[tool.uv.index]` entry keyed by its own `name` — consulted
    /// only when a dependency declares `source = "<name>"` (Poetry) or an `index = "<name>"`
    /// uv-sources binding (FR-013), never auto-included in the primary/extras/tail chain.
    named_sources: HashMap<String, Result<PypiIndexUrl, InvalidEntry>>,
    /// Declarations the chain does not hold: `--no-index`, `--find-links` and the like.
    other_declarations: IndexDeclaration,
    /// `--no-index` or uv's `no-index`: no index answers unless a dependency is bound to one.
    no_index: bool,
    /// PDM's per-source package rules.
    package_rules: Vec<PackageRule>,
}

fn all_public(hops: &[PypiIndexUrl]) -> bool {
    hops.iter().all(crate::registry::is_public_registry_url)
}

/// Routes a non-empty chain: public-only chains stay [`DependencySource::Registry`] (and so
/// are not registered, see [`PypiIndexConfig::resolved_chains`]).
fn chain_route(
    hops: Vec<PypiIndexUrl>,
    implicit_public_fallback: bool,
    has_replace_position: bool,
) -> (DependencySource, Option<PypiIndexRoute>) {
    if all_public(&hops) {
        return (DependencySource::Registry, None);
    }
    let replaces = has_replace_position
        && !implicit_public_fallback
        && !hops.iter().any(crate::registry::is_public_registry_url);
    let route = if replaces {
        PypiIndexRoute::ReplacesPublic
    } else {
        PypiIndexRoute::SupplementsPublic
    };
    let source = DependencySource::AlternateRegistry {
        index: ResolvedChain::chain(hops, implicit_public_fallback).key,
        mirrors_public_registry: false,
    };
    (source, Some(route))
}

impl PypiIndexConfig {
    /// An empty config — every dependency resolves to plain [`DependencySource::Registry`],
    /// byte-identical to today (US-004).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// FR-002: sets (overwriting any prior value) the explicit `--index-url`/Poetry
    /// `primary`-equivalent primary. Matches pip's own `argparse` `store` semantics for
    /// `--index-url` (not `append`, unlike `--extra-index-url`) — the last occurrence in a
    /// file wins.
    pub fn set_primary(&mut self, raw: &str, policy: &RegistryAccessPolicy) {
        self.primary = Some(resolve_entry(raw, policy));
    }

    /// Like [`Self::set_primary`], but for a caller that already resolved (or is re-using an
    /// already-resolved) candidate — avoids re-validating and double-logging a value that
    /// must also be reachable as a named source (Poetry/uv).
    ///
    /// **First registration wins** (validator finding S3, fixes a silent-overwrite bug): a
    /// second call is ignored, with a `tracing::warn!` naming the raw value that got dropped
    /// — unlike [`Self::set_primary`] (`requirements.txt`'s `--index-url`, where pip's own
    /// `argparse` `store` semantics make *last*-wins correct), Poetry has no documented
    /// ordering for multiple `primary`/`default`-priority (or unlabeled) `[[tool.poetry.source]]`
    /// entries, so silently picking whichever happened to parse last is an arbitrary,
    /// non-deterministic-looking outcome — keeping the first and logging every later one is
    /// deterministic and discoverable instead.
    pub(crate) fn set_primary_resolved(&mut self, result: Result<PypiIndexUrl, InvalidEntry>) {
        if self.primary.is_some() {
            // `Ok(url)` is a *validated* index, but `PypiIndexUrl::new` only rejects
            // userinfo, not a query string/fragment — a legitimate token embedded as
            // `?token=...` survives validation and must still be redacted here, the same
            // way `deps-nuget`'s `fail_closed` redacts its own already-valid `Ok` arm.
            let raw = match &result {
                Ok(url) => RedactedUrl::new(url.as_str()),
                Err(invalid) => invalid.raw.clone(),
            };
            tracing::warn!(
                raw = %raw,
                "multiple primary-priority index sources declared; keeping the first, \
                 ignoring this one"
            );
            return;
        }
        self.primary = Some(result);
    }

    /// FR-003: appends an `--extra-index-url`/Poetry supplemental-priority/uv non-default
    /// entry to the fallback chain, in declaration order.
    pub fn add_extra(&mut self, raw: &str, policy: &RegistryAccessPolicy) {
        self.extras.push(resolve_entry(raw, policy));
    }

    /// Like [`Self::add_extra`], but for an already-resolved candidate — see
    /// [`Self::set_primary_resolved`]'s rationale.
    pub(crate) fn add_extra_resolved(&mut self, result: Result<PypiIndexUrl, InvalidEntry>) {
        self.extras.push(result);
    }

    /// FR-013: sets (overwriting any prior value — uv permits at most one) uv's
    /// `default = true` index, an already-resolved candidate.
    pub(crate) fn set_tail_hop_resolved(&mut self, result: Result<PypiIndexUrl, InvalidEntry>) {
        self.tail_hop = Some(result);
    }

    /// Records a declaration that adds no index to the chain.
    pub(crate) fn declare_without_index(&mut self, declaration: IndexDeclaration) {
        self.other_declarations = self.other_declarations.max(declaration);
    }

    /// Records that the index chain is switched off.
    pub(crate) fn disable_index(&mut self) {
        self.no_index = true;
        self.declare_without_index(IndexDeclaration::Replaces);
    }

    /// Adds a PDM source's package rule.
    pub(crate) fn add_package_rule(&mut self, rule: PackageRule) {
        self.package_rules.push(rule);
    }

    /// The sources PDM asks for `name`: those whose `include_packages` match it, else all
    /// that do not exclude it.
    fn origin_of<'a>(&'a self, name: &str, binding: Option<&'a str>) -> Origin<'a> {
        if binding.is_some() || self.package_rules.is_empty() {
            return Origin::Index(binding);
        }
        let name = crate::name::normalize(name);
        let included: Vec<&RuleTarget> = self
            .package_rules
            .iter()
            .filter(|rule| {
                PackageRule::any_matches(&rule.include, &name)
                    && !PackageRule::any_matches(&rule.exclude, &name)
            })
            .map(|rule| &rule.target)
            .collect();
        match included.as_slice() {
            [] => {
                let off_public = self.package_rules.iter().any(|rule| {
                    matches!(rule.target, RuleTarget::Public)
                        && PackageRule::any_matches(&rule.exclude, &name)
                });
                if off_public {
                    Origin::Unnamed
                } else {
                    Origin::Index(None)
                }
            }
            [RuleTarget::Named(source)] => Origin::Index(Some(source)),
            targets
                if targets
                    .iter()
                    .all(|target| matches!(target, RuleTarget::Public)) =>
            {
                Origin::Public
            }
            _ => Origin::Unnamed,
        }
    }

    /// Routes the dependency `name`, bound to the named source `binding` or to none: the
    /// parsers' one entry point, so every manifest setting that keeps a name off the public
    /// index applies to each of them.
    pub(crate) fn route_package<'a>(
        &'a self,
        name: &str,
        binding: Option<&'a str>,
    ) -> PackageRoute<'a> {
        let unresolved = |named| PackageRoute {
            source: DependencySource::UnresolvedRepository,
            index_route: None,
            declaration: IndexDeclaration::Replaces,
            named,
            uses_index: false,
        };
        match self.origin_of(name, binding) {
            Origin::Unnamed => unresolved(None),
            Origin::Public => PackageRoute {
                source: DependencySource::Registry,
                index_route: None,
                declaration: IndexDeclaration::Public,
                named: None,
                uses_index: false,
            },
            Origin::Index(named) => {
                let (source, index_route) = self.resolve_for(named);
                if self.no_index && (named.is_none() || source == DependencySource::Registry) {
                    return unresolved(named);
                }
                PackageRoute {
                    source,
                    index_route,
                    declaration: self.declaration_for(named),
                    named,
                    uses_index: true,
                }
            }
        }
    }

    /// What the manifest says about where a dependency bound to `named_source`, or to none,
    /// comes from.
    pub(crate) fn declaration_for(&self, named_source: Option<&str>) -> IndexDeclaration {
        let public = |entry: &Result<PypiIndexUrl, InvalidEntry>| {
            entry
                .as_ref()
                .is_ok_and(|url| is_public_pypi_index(url.as_str()))
        };
        let level = |entry: &Result<PypiIndexUrl, InvalidEntry>, moved| {
            if public(entry) {
                IndexDeclaration::Public
            } else {
                moved
            }
        };
        let replaces = |entry| level(entry, IndexDeclaration::Replaces);
        let named = named_source.map(|name| {
            self.named_sources
                .get(name)
                .map_or(IndexDeclaration::Replaces, replaces)
        });
        named
            .into_iter()
            .chain(self.primary.as_ref().map(replaces))
            .chain(self.tail_hop.as_ref().map(replaces))
            .chain(
                self.extras
                    .iter()
                    .map(|entry| level(entry, IndexDeclaration::Adds)),
            )
            .fold(self.other_declarations, Ord::max)
    }

    /// Whether the manifest declares a named source called `name` (normalized).
    pub(crate) fn declares_source(&self, name: &str) -> bool {
        self.named_sources.contains_key(name)
    }

    /// FR-007/FR-013: registers a Poetry/uv named source, reachable via
    /// [`Self::resolve_source_for`] with `Some(name)`. An already-resolved candidate — see
    /// [`Self::set_primary_resolved`]'s rationale.
    pub(crate) fn add_named_source_resolved(
        &mut self,
        name: String,
        result: Result<PypiIndexUrl, InvalidEntry>,
    ) {
        self.named_sources.insert(name, result);
    }

    /// The valid (`Ok`) subset of [`Self::extras`], in declaration order.
    fn valid_extras(&self) -> Vec<PypiIndexUrl> {
        self.extras
            .iter()
            .filter_map(|e| e.as_ref().ok())
            .cloned()
            .collect()
    }

    /// The effective case-(b) chain (spec FR-005(b)), or `None` when this config has no
    /// case-(b) declaration at all (no extras, no uv tail hop) — the "nothing declared"
    /// state, distinct from "declared but every hop turned out invalid" (the zero-hop case,
    /// which returns `Some` with an empty `hops`).
    ///
    /// An invalid uv `default` entry (`tail_hop` is `Some(Err(_))`) yields no chain at all:
    /// [`Self::resolve_for`] fails closed to [`DependencySource::CustomRegistry`] for every
    /// default-routed dependency, so there is no chain to register (#1958).
    fn case_b_chain(&self) -> Option<CaseBChain> {
        if self.extras.is_empty() && self.tail_hop.is_none() {
            return None;
        }
        let mut hops = self.valid_extras();
        let implicit_public_fallback = match &self.tail_hop {
            Some(Ok(tail)) => {
                hops.push(tail.clone());
                false
            }
            Some(Err(_)) => return None,
            None => true,
        };
        Some(CaseBChain {
            hops,
            implicit_public_fallback,
        })
    }

    /// FR-002/FR-003/FR-005/FR-006/FR-007/FR-013: resolves one dependency's
    /// [`DependencySource`].
    ///
    /// `named_source` is `Some("internal")` for a dependency declaring `source = "internal"`
    /// (Poetry) or an `index = "internal"` uv-sources binding; `None` for every other
    /// dependency (routes through `primary`/`extras`/`tail_hop` per FR-005 instead).
    ///
    /// - A named-source reference resolves to that source's own URL, or
    ///   [`DependencySource::CustomRegistry`] if the name is unresolved or the source is
    ///   invalid (fail-closed, never a silent `pypi.org` fallback — FR-006).
    /// - No override anywhere (no primary, no case-(b) declaration) -> plain
    ///   [`DependencySource::Registry`] (US-004).
    /// - An explicit primary present but invalid -> [`DependencySource::CustomRegistry`]
    ///   (fail-closed — never falls through to the extras chain, matching an explicit
    ///   `--index-url`'s *replace*, not *add*, semantics).
    /// - No primary but an invalid or blocked uv `default = true` index -> the same
    ///   fail-closed [`DependencySource::CustomRegistry`], even when valid extras exist
    ///   (#1958); version lookups for default-routed dependencies stop.
    /// - Otherwise -> [`DependencySource::AlternateRegistry`] pointing at the chain
    ///   [`ResolvedChain::key`] this same config's [`Self::resolved_chains`] registers.
    #[must_use]
    pub fn resolve_source_for(&self, named_source: Option<&str>) -> DependencySource {
        self.resolve_for(named_source).0
    }

    /// [`Self::resolve_source_for`] plus the [`PypiIndexRoute`] that produced the source: the
    /// one copy of the routing logic (#1947).
    ///
    /// A chain whose every hop is the public index is plain [`DependencySource::Registry`] with
    /// no route, so an explicit `--index-url https://pypi.org/simple` stays scannable. Otherwise
    /// a primary or uv `default = true` hop is a replace position:
    /// [`PypiIndexRoute::ReplacesPublic`] when no hop of the chain is public (an invalid primary
    /// counts too), else [`PypiIndexRoute::SupplementsPublic`].
    #[must_use]
    pub fn resolve_for(
        &self,
        named_source: Option<&str>,
    ) -> (DependencySource, Option<PypiIndexRoute>) {
        if let Some(name) = named_source {
            let source = match self.named_sources.get(name) {
                Some(Ok(url)) if crate::registry::is_public_registry_url(url) => {
                    return (DependencySource::Registry, None);
                }
                Some(Ok(url)) => DependencySource::AlternateRegistry {
                    index: url.as_str().to_string(),
                    mirrors_public_registry: false,
                },
                Some(Err(invalid)) => DependencySource::CustomRegistry {
                    url: invalid.raw.to_string(),
                },
                None => DependencySource::CustomRegistry {
                    url: name.to_string(),
                },
            };
            return (source, Some(PypiIndexRoute::NamedSource));
        }

        match &self.primary {
            Some(Ok(primary)) => {
                let mut hops = vec![primary.clone()];
                hops.extend(self.valid_extras());
                chain_route(hops, false, true)
            }
            Some(Err(invalid)) => (
                DependencySource::CustomRegistry {
                    url: invalid.raw.to_string(),
                },
                Some(PypiIndexRoute::ReplacesPublic),
            ),
            None => match self.case_b_chain() {
                None if let Some(Err(invalid)) = &self.tail_hop => (
                    DependencySource::CustomRegistry {
                        url: invalid.raw.to_string(),
                    },
                    Some(PypiIndexRoute::ReplacesPublic),
                ),
                Some(chain) if !chain.hops.is_empty() => chain_route(
                    chain.hops,
                    chain.implicit_public_fallback,
                    matches!(self.tail_hop, Some(Ok(_))),
                ),
                _ => (DependencySource::Registry, None),
            },
        }
    }

    /// Mirrors [`Self::resolve_source_for`]'s `named_source`/explicit-primary/uv-`tail_hop`
    /// branches, but reports whether the entry that resolution used (or, for a blocked
    /// `tail_hop`, would have used as the case-(b) chain's last-resort hop) was rejected
    /// specifically because its host is blocked by the current
    /// `registries.workspace_registries` policy — and if so, the blocked
    /// [`deps_core::net_policy::HostClass`], the raw declared value, and a declaration key
    /// identifying *which* index declaration
    /// produced it (`"primary"`, `"uv default index"`, or `"named:<name>"`) (#925: so the block
    /// surfaces as a diagnostic instead of only a `tracing::warn!`). `None` for every other
    /// outcome (no override, a valid entry, or an entry invalid for a different reason).
    ///
    /// The declaration key is never the raw value itself (code-review correctness fix): an
    /// explicit primary and a named source can both be blocked to the *same* URL, and a
    /// diagnostic deduper keying on value alone would silently drop one of the two
    /// independently-declared blocks — see
    /// `deps_core::ecosystem::ParseResult::blocked_registries`'s own doc.
    ///
    /// `tail_hop` (uv's `default = true` index) is checked precisely when
    /// [`Self::resolve_source_for`] would have consulted it — only when there is no explicit
    /// `primary` (code-review finding #925 correctness bug: previously this method never
    /// inspected `tail_hop` at all, so a blocked uv default index degraded
    /// `Self::case_b_chain` all the way to the implicit public fallback — the exact
    /// dependency-silently-resolves-against-the-wrong-registry failure mode #925 exists to
    /// close — with zero diagnostic, the same silent-degradation shape as NuGet's own S1 fix;
    /// resolution now fails closed instead, #1958).
    ///
    /// Deliberately does not cover a rejected `--extra-index-url`/supplemental-priority
    /// entry: FR-006 already drops those from the fallback chain with only a warning (never
    /// `CustomRegistry`), so there is no dependency-visible resolution outcome to attach a
    /// diagnostic to. `tail_hop` is not an ordinary extra, though — it is the chain's
    /// last-resort hop, replacing the implicit public fallback in that slot, so it gets the
    /// same treatment as `primary`.
    #[must_use]
    pub fn blocked_class_for(&self, named_source: Option<&str>) -> Option<BlockedSourceClass> {
        if let Some(name) = named_source {
            let (block, raw_value) = self
                .named_sources
                .get(name)?
                .as_ref()
                .err()
                .and_then(InvalidEntry::blocked_host)?;
            return Some(BlockedSourceClass {
                block,
                raw_value,
                declaration_key: format!("named:{name}"),
            });
        }
        if let Some(result) = &self.primary {
            let (block, raw_value) = result.as_ref().err().and_then(InvalidEntry::blocked_host)?;
            return Some(BlockedSourceClass {
                block,
                raw_value,
                declaration_key: "primary".to_string(),
            });
        }
        let (block, raw_value) = self
            .tail_hop
            .as_ref()?
            .as_ref()
            .err()
            .and_then(InvalidEntry::blocked_host)?;
        Some(BlockedSourceClass {
            block,
            raw_value,
            declaration_key: "uv default index".to_string(),
        })
    }

    /// [`Self::blocked_class_for`]'s counterpart for every rejection reason *other* than a
    /// policy-blocked host (#1438) — same branching (named source, then explicit primary,
    /// then uv's `tail_hop`), same declaration-key convention, but reports an invalid URL,
    /// non-https, or userinfo-carrying entry. `None` for every other outcome (no override, a
    /// valid entry, or a blocked-host rejection, which [`Self::blocked_class_for`] already
    /// reports).
    #[must_use]
    pub fn rejected_reason_for(&self, named_source: Option<&str>) -> Option<RejectedSourceClass> {
        if let Some(name) = named_source {
            let (reason, raw_value) = self
                .named_sources
                .get(name)?
                .as_ref()
                .err()
                .and_then(InvalidEntry::rejection_reason)?;
            return Some(RejectedSourceClass {
                reason,
                raw_value,
                declaration_key: format!("named:{name}"),
            });
        }
        if let Some(result) = &self.primary {
            let (reason, raw_value) = result
                .as_ref()
                .err()
                .and_then(InvalidEntry::rejection_reason)?;
            return Some(RejectedSourceClass {
                reason,
                raw_value,
                declaration_key: "primary".to_string(),
            });
        }
        let (reason, raw_value) = self
            .tail_hop
            .as_ref()?
            .as_ref()
            .err()
            .and_then(InvalidEntry::rejection_reason)?;
        Some(RejectedSourceClass {
            reason,
            raw_value,
            declaration_key: "uv default index".to_string(),
        })
    }

    /// Every chain this config implies, ready for registration — FR-005(a)/(b) resolved to
    /// concrete hop lists, plus one single-hop chain per valid named source. Empty when the
    /// file declares nothing (US-004), when every case-(b) hop turned out invalid with no
    /// explicit primary (N5's zero-hop case), or when the uv default index is invalid (the
    /// dependencies fail closed to `CustomRegistry`, so no chain is referenced).
    #[must_use]
    pub fn resolved_chains(&self) -> Vec<ResolvedChain> {
        let mut chains = Vec::new();

        match &self.primary {
            Some(Ok(primary)) => {
                let mut hops = vec![primary.clone()];
                hops.extend(self.valid_extras());
                if !all_public(&hops) {
                    chains.push(ResolvedChain::chain(hops, false));
                }
            }
            Some(Err(_)) => {}
            None => {
                if let Some(chain) = self.case_b_chain()
                    && !chain.hops.is_empty()
                    && !all_public(&chain.hops)
                {
                    chains.push(ResolvedChain::chain(
                        chain.hops,
                        chain.implicit_public_fallback,
                    ));
                }
            }
        }

        for url in self
            .named_sources
            .values()
            .flatten()
            .filter(|url| !crate::registry::is_public_registry_url(url))
        {
            chains.push(ResolvedChain::named_source(url.clone()));
        }

        chains
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::net_policy::WorkspaceRegistryAccess;
    use std::assert_matches;

    fn all_policy() -> RegistryAccessPolicy {
        RegistryAccessPolicy::new(WorkspaceRegistryAccess::All)
    }

    fn off_policy() -> RegistryAccessPolicy {
        RegistryAccessPolicy::new(WorkspaceRegistryAccess::Off)
    }

    // --- PypiIndexUrl ---

    #[test]
    fn test_index_url_accepts_https() {
        let policy = all_policy();
        assert!(PypiIndexUrl::new("https://pypi.mycorp.example/simple", &policy).is_ok());
    }

    #[test]
    fn test_index_url_rejects_http_non_loopback() {
        let policy = all_policy();
        assert_matches!(
            PypiIndexUrl::new("http://pypi.mycorp.example/simple", &policy),
            Err(PypiIndexUrlError::NotHttps(_))
        );
    }

    #[test]
    fn test_index_url_accepts_http_loopback_under_test_cfg() {
        let policy = all_policy();
        assert!(PypiIndexUrl::new("http://127.0.0.1:9999/simple", &policy).is_ok());
        assert!(PypiIndexUrl::new("http://localhost:9999/simple", &policy).is_ok());
    }

    #[test]
    fn test_index_url_rejects_http_near_miss_loopback() {
        let policy = all_policy();
        assert_matches!(
            PypiIndexUrl::new("http://localhost.evil.com/simple", &policy),
            Err(PypiIndexUrlError::NotHttps(_))
        );
    }

    #[test]
    fn test_index_url_rejects_userinfo() {
        let policy = all_policy();
        assert_matches!(
            PypiIndexUrl::new("https://user:pass@pypi.mycorp.example/simple", &policy),
            Err(PypiIndexUrlError::UserInfoPresent)
        );
    }

    #[test]
    fn test_index_url_rejects_invalid_url() {
        let policy = all_policy();
        assert_matches!(
            PypiIndexUrl::new("not-a-valid-url", &policy),
            Err(PypiIndexUrlError::InvalidUrl(_))
        );
    }

    #[test]
    fn test_index_url_normalizes_trailing_slash() {
        let policy = all_policy();
        let with_slash = PypiIndexUrl::new("https://pypi.mycorp.example/simple/", &policy).unwrap();
        let without_slash =
            PypiIndexUrl::new("https://pypi.mycorp.example/simple", &policy).unwrap();
        assert_eq!(with_slash, without_slash);
        assert!(!with_slash.as_str().ends_with('/'));
    }

    /// Issue #959 code review (S2): unlike `deps-go`'s `GoProxyUrl`, PyPI's kind does not set
    /// `REJECT_QUERY_FRAGMENT` — a query string must still be accepted, and survive verbatim in
    /// `as_str()`, after the generic-machinery migration.
    #[test]
    fn test_index_url_accepts_query_string() {
        let policy = all_policy();
        let url = PypiIndexUrl::new("https://pypi.mycorp.example/simple?token=abc", &policy)
            .expect("query string must not be rejected for pypi");
        assert_eq!(url.as_str(), "https://pypi.mycorp.example/simple?token=abc");
    }

    #[test]
    fn test_index_url_policy_matrix() {
        assert!(PypiIndexUrl::new("https://127.0.0.1:9999/simple", &all_policy()).is_ok());
        assert_matches!(
            PypiIndexUrl::new("https://127.0.0.1:9999/simple", &off_policy()),
            Err(PypiIndexUrlError::BlockedHost { .. })
        );
    }

    // --- PypiIndexConfig::resolve_source_for / resolved_chains ---

    #[test]
    fn test_no_declaration_resolves_to_plain_registry() {
        let config = PypiIndexConfig::new();
        assert_eq!(config.resolve_source_for(None), DependencySource::Registry);
        assert!(config.resolved_chains().is_empty());
    }

    /// FR-005(a): an explicit primary alone.
    #[test]
    fn test_case_a_primary_only() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.set_primary("https://pypi.mycorp.example/simple", &policy);

        let source = config.resolve_source_for(None);
        let DependencySource::AlternateRegistry {
            index,
            mirrors_public_registry,
        } = source
        else {
            panic!("expected AlternateRegistry");
        };
        assert!(!mirrors_public_registry);
        assert!(index.starts_with("pypi-chain:"));

        let chains = config.resolved_chains();
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].key, index);
        assert_eq!(chains[0].hops.len(), 1);
        assert!(!chains[0].implicit_public_fallback);
    }

    /// Validator finding S3: `set_primary_resolved` keeps the first registration when called
    /// more than once — a second Poetry `primary`/`default`-priority source must not silently
    /// overwrite the first.
    #[test]
    fn test_set_primary_resolved_keeps_first_on_duplicate() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.set_primary_resolved(resolve_entry("https://first.example/simple", &policy));
        config.set_primary_resolved(resolve_entry("https://second.example/simple", &policy));

        let chains = config.resolved_chains();
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].hops.len(), 1);
        assert_eq!(chains[0].hops[0].as_str(), "https://first.example/simple");
    }

    /// Code-review follow-up (#801): `set_primary_resolved`'s `Ok` arm logged the second,
    /// dropped source's URL unredacted — `PypiIndexUrl::new`/`validate_index_url` only reject
    /// userinfo, not a query string/fragment, so a legitimate token embedded as `?token=...`
    /// survives validation and previously leaked into the "multiple primary-priority index
    /// sources" `tracing::warn!` line verbatim. Mirrors `deps-nuget`'s
    /// `test_credentialed_source_query_string_credential_redacted_in_custom_registry_url`.
    #[test]
    fn test_set_primary_resolved_redacts_query_string_credential_in_dropped_source_log() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.set_primary_resolved(resolve_entry("https://first.example/simple", &policy));

        let log = deps_core::test_util::capture_tracing_output(|| {
            config.set_primary_resolved(resolve_entry(
                "https://pypi.example/simple?token=super-secret-value",
                &policy,
            ));
        });

        assert!(
            log.contains("pypi.example"),
            "host should survive redaction: {log:?}"
        );
        assert!(
            !log.contains("super-secret-value"),
            "leaked credential into tracing output: {log:?}"
        );
    }

    /// FR-005(a): primary + extras — no implicit public hop appended.
    #[test]
    fn test_case_a_primary_plus_extras() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.set_primary("https://primary.example/simple", &policy);
        config.add_extra("https://extra.example/simple", &policy);

        let chains = config.resolved_chains();
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].hops.len(), 2);
        assert_eq!(chains[0].hops[0].as_str(), "https://primary.example/simple");
        assert_eq!(chains[0].hops[1].as_str(), "https://extra.example/simple");
        assert!(!chains[0].implicit_public_fallback);
    }

    /// FR-005(b): extras only, no explicit primary — implicit public fallback is the last
    /// hop.
    #[test]
    fn test_case_b_extras_only_no_primary() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.add_extra("https://extra.example/simple", &policy);

        let source = config.resolve_source_for(None);
        assert_matches!(source, DependencySource::AlternateRegistry { .. });

        let chains = config.resolved_chains();
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].hops.len(), 1);
        assert!(chains[0].implicit_public_fallback);
    }

    /// N5/second critic pass: every extra dropped (e.g. policy-blocked) and no explicit
    /// primary -> zero-hop case, degrades to plain `Registry`, nothing registered.
    #[test]
    fn test_zero_hop_case_degrades_to_plain_registry() {
        let policy = off_policy();
        let mut config = PypiIndexConfig::new();
        config.add_extra("https://extra.example/simple", &policy);

        assert_eq!(config.resolve_source_for(None), DependencySource::Registry);
        assert!(config.resolved_chains().is_empty());
    }

    /// C2 regression: an explicit chain `[A, B]` and an implicit chain that resolves to the
    /// same hops `[A, B]` (plus the fallback flag) must produce different keys.
    #[test]
    fn test_chain_key_distinguishes_explicit_from_implicit() {
        let policy = all_policy();

        let mut explicit = PypiIndexConfig::new();
        explicit.set_primary("https://a.example/simple", &policy);
        explicit.add_extra("https://b.example/simple", &policy);

        let mut implicit = PypiIndexConfig::new();
        implicit.add_extra("https://a.example/simple", &policy);
        implicit.add_extra("https://b.example/simple", &policy);

        let explicit_key = explicit.resolved_chains()[0].key.clone();
        let implicit_key = implicit.resolved_chains()[0].key.clone();
        assert_ne!(explicit_key, implicit_key);
    }

    /// C2 regression: two configs sharing a primary but differing extras produce different
    /// keys.
    #[test]
    fn test_chain_key_differs_by_extras() {
        let policy = all_policy();

        let mut one = PypiIndexConfig::new();
        one.set_primary("https://primary.example/simple", &policy);
        one.add_extra("https://extra-a.example/simple", &policy);

        let mut two = PypiIndexConfig::new();
        two.set_primary("https://primary.example/simple", &policy);
        two.add_extra("https://extra-b.example/simple", &policy);

        assert_ne!(one.resolved_chains()[0].key, two.resolved_chains()[0].key);
    }

    deps_core::debug_redaction_conformance!(
        test_resolved_chain_debug_redacts_credentials_for_url_shape,
        1,
        ResolvedChain {
            key: deps_core::conformance::CREDENTIAL_PROBE_URL.to_string(),
            key_shape: deps_core::registry::KeyShape::Url,
            hops: vec![
                PypiIndexUrl::new("https://pypi.mycorp.example/simple", &all_policy()).unwrap(),
            ],
            implicit_public_fallback: false,
        },
    );

    /// The hashed [`deps_core::registry::KeyShape::Opaque`] shape must never be run through
    /// [`RedactedUrl`] — doing so would collapse an ordinary, non-credential routing token into
    /// an information-free `"pypi-chain:***"`.
    #[test]
    fn test_resolved_chain_debug_opaque_shape_prints_key_verbatim() {
        let chain = ResolvedChain {
            key: "pypi-chain:deadbeef".to_string(),
            key_shape: deps_core::registry::KeyShape::Opaque,
            hops: vec![
                PypiIndexUrl::new("https://pypi.mycorp.example/simple", &all_policy()).unwrap(),
            ],
            implicit_public_fallback: false,
        };
        let rendered = format!("{chain:?}");
        assert!(rendered.contains(r#"key: "pypi-chain:deadbeef""#));
    }

    /// An invalid explicit primary fails closed — never falls through to extras.
    #[test]
    fn test_invalid_primary_fails_closed() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.set_primary("not-a-valid-url", &policy);
        config.add_extra("https://extra.example/simple", &policy);

        assert_eq!(
            config.resolve_source_for(None),
            DependencySource::CustomRegistry {
                url: "not-a-valid-url".to_string(),
            }
        );
        assert!(config.resolved_chains().is_empty());
    }

    /// #925 (mirrors `deps-cargo`'s
    /// `test_parse_registry_index_literal_blocked_by_policy_populates_blocked_registries`): an
    /// explicit primary rejected specifically because its host is blocked by policy must
    /// populate `blocked_class_for`, not just fail closed to an unlabeled `CustomRegistry`.
    #[test]
    fn test_blocked_class_for_primary_blocked_by_policy() {
        let policy = off_policy();
        let mut config = PypiIndexConfig::new();
        config.set_primary("https://127.0.0.1:9999/simple", &policy);

        assert_eq!(
            config.resolve_source_for(None),
            DependencySource::CustomRegistry {
                url: "https://127.0.0.1:9999/simple".to_string(),
            }
        );
        let occurrence = config
            .blocked_class_for(None)
            .expect("blocked primary must be reported");
        assert_eq!(occurrence.block.class(), HostClass::Loopback);
        assert_eq!(occurrence.raw_value, "https://127.0.0.1:9999/simple");
        assert_eq!(occurrence.declaration_key, "primary");
    }

    /// A primary rejected for a different reason (not a blocked host) must not be reported.
    #[test]
    fn test_blocked_class_for_none_when_primary_invalid_for_other_reason() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.set_primary("not-a-valid-url", &policy);
        assert_eq!(config.blocked_class_for(None), None);
    }

    /// A valid primary, or no declaration at all, must never be reported as blocked.
    #[test]
    fn test_blocked_class_for_none_when_not_blocked() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.set_primary("https://pypi.mycorp.example/simple", &policy);
        assert_eq!(config.blocked_class_for(None), None);
        assert_eq!(PypiIndexConfig::new().blocked_class_for(None), None);
    }

    /// #1438: `rejected_reason_for` is [`PypiIndexConfig::blocked_class_for`]'s counterpart
    /// for every non-`BlockedHost` rejection reason — an invalid explicit primary previously
    /// had no equivalent reporting at all, and the affected dependency silently resolved to
    /// `CustomRegistry` with no diagnostic trace (mirrors `deps_npm`'s
    /// `test_rejected_reason_for_top_level_override_invalid_url`).
    #[test]
    fn test_rejected_reason_for_primary_invalid_url() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.set_primary("not-a-valid-url", &policy);

        let occurrence = config
            .rejected_reason_for(None)
            .expect("rejected primary must be reported");
        assert_eq!(
            occurrence.reason,
            deps_core::net_policy::RegistryRejectionReason::InvalidUrl
        );
        assert_eq!(occurrence.raw_value, "not-a-valid-url");
        assert_eq!(occurrence.declaration_key, "primary");
        assert_eq!(
            config.blocked_class_for(None),
            None,
            "a non-blocked-host rejection must never also report via blocked_class_for"
        );
    }

    /// A blocked-host rejection is already covered by
    /// [`PypiIndexConfig::blocked_class_for`] — the two mechanisms must never double-report.
    #[test]
    fn test_rejected_reason_for_none_when_blocked_host() {
        let policy = off_policy();
        let mut config = PypiIndexConfig::new();
        config.set_primary("https://127.0.0.1:9999/simple", &policy);
        assert_eq!(config.rejected_reason_for(None), None);
    }

    /// A valid (non-rejected) entry, or no entry at all, must never be reported as rejected.
    #[test]
    fn test_rejected_reason_for_none_when_valid() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.set_primary("https://pypi.mycorp.example/simple", &policy);
        assert_eq!(config.rejected_reason_for(None), None);
        assert_eq!(PypiIndexConfig::new().rejected_reason_for(None), None);
    }

    /// An invalid extra is dropped, not escalated to `CustomRegistry` — the primary still
    /// resolves via its remaining valid hop(s) (S6-shaped: one bad extra must not break a
    /// chain that still has a working hop).
    #[test]
    fn test_invalid_extra_dropped_not_escalated() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.set_primary("https://primary.example/simple", &policy);
        config.add_extra("not-a-valid-url", &policy);

        let chains = config.resolved_chains();
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].hops.len(), 1);
        assert_eq!(chains[0].hops[0].as_str(), "https://primary.example/simple");
    }

    /// Named source: resolves independently of primary/extras.
    #[test]
    fn test_named_source_resolves_independently() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.add_named_source_resolved(
            "internal".to_string(),
            resolve_entry("https://internal.example/simple", &policy),
        );

        let source = config.resolve_source_for(Some("internal"));
        assert_eq!(
            source,
            DependencySource::AlternateRegistry {
                index: "https://internal.example/simple".to_string(),
                mirrors_public_registry: false,
            }
        );

        let chains = config.resolved_chains();
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].key, "https://internal.example/simple");
    }

    /// #925: a named source (Poetry `source =`/uv `index =`) rejected because its host is
    /// blocked by policy must populate `blocked_class_for`, keyed by that source's own name.
    #[test]
    fn test_blocked_class_for_named_source_blocked_by_policy() {
        let policy = off_policy();
        let mut config = PypiIndexConfig::new();
        config.add_named_source_resolved(
            "internal".to_string(),
            resolve_entry("https://127.0.0.1:9999/simple", &policy),
        );

        let occurrence = config
            .blocked_class_for(Some("internal"))
            .expect("blocked named source must be reported");
        assert_eq!(occurrence.block.class(), HostClass::Loopback);
        assert_eq!(occurrence.raw_value, "https://127.0.0.1:9999/simple");
        assert_eq!(occurrence.declaration_key, "named:internal");
        assert_eq!(config.blocked_class_for(None), None);
    }

    /// Code-review correctness fix (#925): an explicit primary and a named source that happen
    /// to be blocked to the *identical* URL must still carry *different* declaration keys —
    /// two independent declarations, not one — so a diagnostic deduper keyed on the
    /// declaration (not the value) never conflates them.
    #[test]
    fn test_blocked_class_for_primary_and_named_source_sharing_url_have_distinct_declaration_keys()
    {
        let policy = off_policy();
        let mut config = PypiIndexConfig::new();
        config.set_primary("https://127.0.0.1:9999/simple", &policy);
        config.add_named_source_resolved(
            "internal".to_string(),
            resolve_entry("https://127.0.0.1:9999/simple", &policy),
        );

        let primary = config
            .blocked_class_for(None)
            .expect("blocked primary must be reported");
        let named = config
            .blocked_class_for(Some("internal"))
            .expect("blocked named source must be reported");
        assert_ne!(
            primary.declaration_key, named.declaration_key,
            "two independently-declared blocked entries must never share a declaration key, \
             even when their raw values coincide"
        );
    }

    /// A `source = "<name>"` reference with no matching entry fails closed, not a silent
    /// public-registry fallback.
    #[test]
    fn test_unresolved_named_source_fails_closed() {
        let config = PypiIndexConfig::new();
        assert_eq!(
            config.resolve_source_for(Some("does-not-exist")),
            DependencySource::CustomRegistry {
                url: "does-not-exist".to_string(),
            }
        );
    }

    /// uv shape: a `default = true` entry is the last-resort hop, not checked first, and
    /// never populates `primary`.
    #[test]
    fn test_uv_default_is_last_resort_not_primary() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.add_extra("https://non-default.example/simple", &policy);
        config.set_tail_hop_resolved(resolve_entry("https://default.example/simple", &policy));

        assert!(config.primary.is_none());

        let chains = config.resolved_chains();
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].hops.len(), 2);
        assert_eq!(
            chains[0].hops[0].as_str(),
            "https://non-default.example/simple"
        );
        assert_eq!(chains[0].hops[1].as_str(), "https://default.example/simple");
        assert!(!chains[0].implicit_public_fallback);
    }

    /// An invalid uv `default` entry fails closed even with valid extras (#1958), and no chain
    /// is registered for the unreferenced case-(b) hops.
    #[test]
    fn test_uv_invalid_default_with_valid_extra_fails_closed() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.add_extra("https://non-default.example/simple", &policy);
        config.set_tail_hop_resolved(resolve_entry("not-a-valid-url", &policy));

        assert_eq!(
            config.resolve_for(None),
            (
                DependencySource::CustomRegistry {
                    url: "not-a-valid-url".to_string(),
                },
                Some(PypiIndexRoute::ReplacesPublic),
            )
        );
        assert!(config.resolved_chains().is_empty());
    }

    /// An invalid uv `default` entry with every extra invalid too still fails closed.
    #[test]
    fn test_uv_invalid_default_with_all_extras_invalid_fails_closed() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.add_extra("also-not-a-url", &policy);
        config.set_tail_hop_resolved(resolve_entry("not-a-valid-url", &policy));

        assert_matches!(
            config.resolve_for(None),
            (
                DependencySource::CustomRegistry { .. },
                Some(PypiIndexRoute::ReplacesPublic)
            )
        );
        assert!(config.resolved_chains().is_empty());
    }

    /// A named-source dependency is unaffected by an invalid uv default.
    #[test]
    fn test_uv_invalid_default_does_not_affect_named_source() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.add_named_source_resolved(
            "internal".to_string(),
            resolve_entry("https://internal.example/simple", &policy),
        );
        config.set_tail_hop_resolved(resolve_entry("not-a-valid-url", &policy));

        assert_matches!(
            config.resolve_for(Some("internal")),
            (
                DependencySource::AlternateRegistry { .. },
                Some(PypiIndexRoute::NamedSource)
            )
        );
        assert_eq!(config.resolved_chains().len(), 1);
    }

    /// Code-review correctness finding (#925): a uv `default = true` index blocked by policy,
    /// with no explicit primary and no extras, must populate `blocked_class_for` and resolve
    /// fail-closed — the silent-degradation failure mode #925 exists to close.
    #[test]
    fn test_blocked_class_for_uv_default_blocked_with_no_extras_fails_closed() {
        let policy = off_policy();
        let mut config = PypiIndexConfig::new();
        config.set_tail_hop_resolved(resolve_entry("https://127.0.0.1:9999/simple", &policy));

        assert_matches!(
            config.resolve_source_for(None),
            DependencySource::CustomRegistry { .. },
            "a blocked tail_hop fails closed, never degrades to the public registry"
        );
        let occurrence = config
            .blocked_class_for(None)
            .expect("blocked uv default index must still be reported");
        assert_eq!(occurrence.block.class(), HostClass::Loopback);
        assert_eq!(occurrence.raw_value, "https://127.0.0.1:9999/simple");
        assert_eq!(occurrence.declaration_key, "uv default index");
    }

    /// The same blocked `tail_hop`, but with a valid extra present too: resolution fails
    /// closed to `CustomRegistry` (#1958) and the blocked default index is still reported.
    #[test]
    fn test_blocked_class_for_uv_default_blocked_with_valid_extra_present() {
        let policy = off_policy();
        let mut config = PypiIndexConfig::new();
        config.add_extra("https://extra.example/simple", &all_policy());
        config.set_tail_hop_resolved(resolve_entry("https://127.0.0.1:9999/simple", &policy));

        assert_matches!(
            config.resolve_source_for(None),
            DependencySource::CustomRegistry { .. }
        );
        let occurrence = config
            .blocked_class_for(None)
            .expect("blocked uv default index must still be reported");
        assert_eq!(occurrence.block.class(), HostClass::Loopback);
        assert_eq!(occurrence.raw_value, "https://127.0.0.1:9999/simple");
        assert_eq!(occurrence.declaration_key, "uv default index");
    }

    /// An explicit primary takes priority over `tail_hop` entirely (FR-005(a) beats (b)) — a
    /// blocked `tail_hop` must not be reported when it was never going to be consulted.
    #[test]
    fn test_blocked_class_for_tail_hop_ignored_when_primary_present() {
        let policy = all_policy();
        let mut config = PypiIndexConfig::new();
        config.set_primary("https://primary.example/simple", &policy);
        config.set_tail_hop_resolved(resolve_entry(
            "https://127.0.0.1:9999/simple",
            &off_policy(),
        ));

        assert_eq!(config.blocked_class_for(None), None);
    }

    /// NFR-001/SC-005 structural guarantee: a URL carrying userinfo is rejected at
    /// construction (FR-011 — reject, never strip-and-proceed), so no [`PypiIndexUrl`] ever
    /// exists whose `normalized` field holds a credential. `PypiIndexConfig`/`InvalidEntry`
    /// have no `${VAR}`-expansion step (unlike npm) and no separate auth-shaped key field
    /// anywhere in this module. See [`test_resolve_entry_redacts_userinfo_from_raw_and_log`]
    /// below for the M1 fix: `InvalidEntry::raw` and the `tracing::warn!` line built from it
    /// also never retain the credential itself, even though both otherwise preserve the raw,
    /// as-written value.
    #[test]
    fn test_userinfo_rejected_never_retained_in_index_url() {
        let policy = all_policy();
        let err =
            PypiIndexUrl::new("https://user:hunter2@pypi.example/simple", &policy).unwrap_err();
        assert_eq!(err, PypiIndexUrlError::UserInfoPresent);
    }

    /// M1 fix: `resolve_entry`'s `InvalidEntry::raw` and its `tracing::warn!` line must never
    /// carry a userinfo-bearing URL's credential through — both are built from
    /// [`redact_userinfo`], not the untouched raw string, even though the raw value is
    /// otherwise preserved (FR-006) so a warning or a `CustomRegistry.url` a user might see in
    /// hover/diagnostics still names what they typed, minus the secret.
    #[test]
    fn test_resolve_entry_redacts_userinfo_from_raw_and_log() {
        let policy = all_policy();
        let log = deps_core::test_util::capture_tracing_output(|| {
            let invalid =
                resolve_entry("https://user:hunter2@pypi.example/simple", &policy).unwrap_err();
            assert_matches!(invalid.reason, PypiIndexUrlError::UserInfoPresent);
            assert!(
                !invalid.raw.as_ref().contains("hunter2"),
                "InvalidEntry::raw leaked the credential: {}",
                invalid.raw
            );
            assert!(
                !invalid.raw.as_ref().contains("user:"),
                "InvalidEntry::raw leaked the username: {}",
                invalid.raw
            );
            assert!(
                invalid.raw.as_ref().contains("pypi.example"),
                "host should survive redaction"
            );
        });
        assert!(
            !log.contains("hunter2"),
            "tracing output leaked the credential: {log:?}"
        );
    }

    /// #767 S2a: `InvalidEntry::raw` and its `tracing::warn!` line used to be built from
    /// `redact_userinfo` alone, which preserves the query string — a rejected entry with no
    /// userinfo at all (blocked host here) could still leak a query-string credential through
    /// both. `url_for_tracing` fixes this while keeping the host/path identifiable.
    #[test]
    fn test_resolve_entry_redacts_query_string_from_raw_and_log() {
        let policy = off_policy();
        let log = deps_core::test_util::capture_tracing_output(|| {
            let invalid = resolve_entry(
                "https://pypi.example/simple?token=super-secret-value",
                &policy,
            )
            .unwrap_err();
            assert_matches!(invalid.reason, PypiIndexUrlError::BlockedHost { .. });
            assert!(
                !invalid.raw.as_ref().contains("super-secret-value"),
                "InvalidEntry::raw leaked the credential: {}",
                invalid.raw
            );
            assert!(
                invalid.raw.as_ref().contains("pypi.example"),
                "host should survive redaction"
            );
        });
        assert!(
            !log.contains("super-secret-value"),
            "tracing output leaked the credential: {log:?}"
        );
    }

    /// S1: a userinfo-bearing index value that also fails `Url::parse` for an unrelated reason
    /// (an invalid port here) lands in `PypiIndexUrlError::InvalidUrl`, not `UserInfoPresent` —
    /// the shape `redact_userinfo`'s original parse-gated no-op missed. Checks every channel:
    /// `InvalidEntry::raw`, the `%reason` `Display`, and the captured log.
    #[test]
    fn test_resolve_entry_redacts_literal_userinfo_from_unparseable_raw() {
        let policy = all_policy();
        let log = deps_core::test_util::capture_tracing_output(|| {
            let invalid = resolve_entry("https://user:hunter2@pypi.example:99999/simple", &policy)
                .unwrap_err();
            assert_matches!(invalid.reason, PypiIndexUrlError::InvalidUrl(_));
            assert!(
                !invalid.raw.as_ref().contains("hunter2"),
                "InvalidEntry::raw leaked the credential: {}",
                invalid.raw
            );
            assert!(
                !invalid.reason.to_string().contains("hunter2"),
                "reason Display leaked the credential: {}",
                invalid.reason
            );
        });
        assert!(
            !log.contains("hunter2"),
            "tracing output leaked the credential: {log:?}"
        );
    }

    // --- #1947: only a replaced public index is a reported OSV coverage gap ---

    const PUBLIC: &str = "https://pypi.org/simple";
    const PRIVATE: &str = "https://pypi.mycorp.example/simple";

    fn route_of(config: &PypiIndexConfig, named: Option<&str>) -> Option<PypiIndexRoute> {
        config.resolve_for(named).1
    }

    fn uv_default(config: &mut PypiIndexConfig, raw: &str) {
        config.set_tail_hop_resolved(resolve_entry(raw, &all_policy()));
    }

    #[test]
    fn test_primary_public_index_is_plain_registry_and_unregistered() {
        let mut config = PypiIndexConfig::new();
        config.set_primary(PUBLIC, &all_policy());
        assert_eq!(config.resolve_for(None), (DependencySource::Registry, None));
        assert!(config.resolved_chains().is_empty());
    }

    #[test]
    fn test_uv_default_public_index_is_plain_registry_and_unregistered() {
        let mut config = PypiIndexConfig::new();
        uv_default(&mut config, PUBLIC);
        assert_eq!(config.resolve_for(None), (DependencySource::Registry, None));
        assert!(config.resolved_chains().is_empty());
    }

    #[test]
    fn test_public_primary_with_extras_supplements_public() {
        let mut config = PypiIndexConfig::new();
        config.set_primary(PUBLIC, &all_policy());
        config.add_extra(PRIVATE, &all_policy());
        let (source, route) = config.resolve_for(None);
        assert_matches!(source, DependencySource::AlternateRegistry { .. });
        assert_eq!(route, Some(PypiIndexRoute::SupplementsPublic));
    }

    #[test]
    fn test_private_primary_replaces_public() {
        let mut config = PypiIndexConfig::new();
        config.set_primary(PRIVATE, &all_policy());
        assert_eq!(
            route_of(&config, None),
            Some(PypiIndexRoute::ReplacesPublic)
        );
        config.add_extra("https://pypi.other.example/simple", &all_policy());
        assert_eq!(
            route_of(&config, None),
            Some(PypiIndexRoute::ReplacesPublic)
        );
    }

    #[test]
    fn test_private_primary_with_public_extra_supplements_public() {
        let mut config = PypiIndexConfig::new();
        config.set_primary(PRIVATE, &all_policy());
        config.add_extra(PUBLIC, &all_policy());
        assert_eq!(
            route_of(&config, None),
            Some(PypiIndexRoute::SupplementsPublic)
        );
    }

    #[test]
    fn test_private_uv_default_replaces_public() {
        let mut config = PypiIndexConfig::new();
        uv_default(&mut config, PRIVATE);
        assert_eq!(
            route_of(&config, None),
            Some(PypiIndexRoute::ReplacesPublic)
        );
    }

    #[test]
    fn test_extras_only_never_replaces_public() {
        let mut config = PypiIndexConfig::new();
        config.add_extra(PRIVATE, &all_policy());
        assert_eq!(
            route_of(&config, None),
            Some(PypiIndexRoute::SupplementsPublic)
        );
    }

    #[test]
    fn test_invalid_primary_counts_as_replacing_public() {
        let mut config = PypiIndexConfig::new();
        config.set_primary("http://pypi.mycorp.example/simple", &all_policy());
        let (source, route) = config.resolve_for(None);
        assert_matches!(source, DependencySource::CustomRegistry { .. });
        assert_eq!(route, Some(PypiIndexRoute::ReplacesPublic));
    }

    #[test]
    fn test_blocked_primary_under_off_policy_still_blocks() {
        let mut config = PypiIndexConfig::new();
        config.set_primary(PUBLIC, &off_policy());
        let (source, _) = config.resolve_for(None);
        assert_matches!(source, DependencySource::CustomRegistry { .. });
        assert!(config.blocked_class_for(None).is_some());
    }

    #[test]
    fn test_userinfo_primary_is_rejected_not_public() {
        let mut config = PypiIndexConfig::new();
        config.set_primary("https://user:pw@pypi.org/simple", &all_policy());
        assert_matches!(
            config.resolve_for(None).0,
            DependencySource::CustomRegistry { .. }
        );
    }

    #[test]
    fn test_named_source_pointing_at_public_index_is_plain_registry_and_unregistered() {
        let mut config = PypiIndexConfig::new();
        config.add_named_source_resolved("pypi".to_string(), resolve_entry(PUBLIC, &all_policy()));
        assert_eq!(
            config.resolve_for(Some("pypi")),
            (DependencySource::Registry, None)
        );
        assert!(config.resolved_chains().is_empty());
    }

    #[test]
    fn test_named_source_route_is_named_source() {
        let mut config = PypiIndexConfig::new();
        config.add_named_source_resolved(
            "internal".to_string(),
            resolve_entry(PRIVATE, &all_policy()),
        );
        assert_eq!(
            route_of(&config, Some("internal")),
            Some(PypiIndexRoute::NamedSource)
        );
        assert_eq!(
            route_of(&config, Some("missing")),
            Some(PypiIndexRoute::NamedSource)
        );
    }
}
