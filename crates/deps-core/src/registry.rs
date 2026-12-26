use crate::error::{DepsError, ErrorOrigin, Result};
use crate::parser::DependencySource;
use crate::policy_config::FetchTimeout;
use crate::{ConcreteVersion, EcosystemId, PackageName, RegistryEndpoint, VersionReq};
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use std::hash::Hash;
use std::ops::Range;
use std::pin::Pin;

/// Whether a version fetch must return publish times for a native release-age window.
///
/// [`NotRequired`](Self::NotRequired) keeps each registry's existing request shape;
/// [`NativeWindow`](Self::NativeWindow) asks for dated versions even when freshness is off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishTimeDemand {
    /// No native window applies; fetch exactly what is fetched today.
    NotRequired,
    /// A native window applies; publish times are needed.
    NativeWindow,
}

impl PublishTimeDemand {
    /// The demand of a whole document: [`NativeWindow`](Self::NativeWindow) iff at least one of
    /// its dependencies carries a native window.
    #[must_use]
    pub fn for_document(document: &dyn crate::ParsedManifest) -> Self {
        let mut native = false;
        document.for_each_formatted_dependency(&mut |bound| {
            native |= bound.dependency().native_cooldown().is_some();
        });
        if native {
            Self::NativeWindow
        } else {
            Self::NotRequired
        }
    }
}

type BoxFuture<'a, T> = Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// Declares one `*Any` supertrait: `as_any` under `test`/`test-util`, an empty blanket
/// marker otherwise, so a production downcast is a compile error rather than a lint.
macro_rules! test_only_downcast {
    ($(#[$doc:meta])* $name:ident, $target:literal) => {
        $(#[$doc])*
        ///
        /// With `test` or the `test-util` feature enabled, this trait carries
        /// `fn as_any(&self) -> &dyn Any` and is implemented for every `'static` type.
        #[cfg(any(test, feature = "test-util"))]
        #[cfg_attr(docsrs, doc(cfg(feature = "test-util")))]
        pub trait $name: ::std::any::Any {
            #[doc = concat!("Downcasts to the concrete ", $target, " type; test-only.")]
            fn as_any(&self) -> &dyn ::std::any::Any;
        }

        #[cfg(any(test, feature = "test-util"))]
        impl<T: ::std::any::Any> $name for T {
            fn as_any(&self) -> &dyn ::std::any::Any {
                self
            }
        }

        $(#[$doc])*
        ///
        /// Without `test` or the `test-util` feature, this trait is an empty marker
        /// implemented for every type, so no downcast method exists in release builds.
        #[cfg(not(any(test, feature = "test-util")))]
        pub trait $name {}

        #[cfg(not(any(test, feature = "test-util")))]
        impl<T: ?Sized> $name for T {}
    };
}

test_only_downcast!(
    /// Test-only downcast supertrait of [`Registry`].
    ///
    /// Blanket-implemented, so registry implementors write nothing for it.
    RegistryAny,
    "registry"
);

test_only_downcast!(
    /// Test-only downcast supertrait of [`Version`].
    ///
    /// Blanket-implemented, so version implementors write nothing for it.
    VersionAny,
    "version"
);

test_only_downcast!(
    /// Test-only downcast supertrait of [`Metadata`].
    ///
    /// Blanket-implemented, so metadata implementors write nothing for it.
    MetadataAny,
    "metadata"
);

/// Generic package registry interface.
///
/// Implementors provide access to a package registry (crates.io, npm, PyPI, etc.)
/// with version lookup, search, and metadata retrieval capabilities.
///
/// All methods return `Result<T>` to allow graceful error handling.
/// LSP handlers must never panic on registry errors.
///
/// # Type Erasure
///
/// This trait uses `Box<dyn Trait>` return types instead of associated types
/// to allow runtime polymorphism and dynamic ecosystem registration.
///
/// # Registry client API contract (#834)
///
/// Each ecosystem crate's own registry struct (`CratesIoRegistry`, `NpmRegistry`,
/// `MavenCentralRegistry`, ...) additionally exposes a set of **inherent** async methods
/// with concrete (non-boxed) parameter/return types — this trait's own methods box and
/// type-erase, which every hover/completion/diagnostic call site needs, but a caller that
/// already knows the concrete ecosystem (most ecosystem-crate-internal code, and every
/// conformance test) wants the unboxed value directly. The trait method of the same name is
/// expected to delegate to its inherent counterpart (see `deps-cargo::registry::CratesIoRegistry`
/// for the canonical shape). Naming previously drifted per crate (issue #760, #834); the
/// canonical vocabulary going forward is:
///
/// - `get_versions` — fetch all versions.
/// - `get_versions_with` — fetch all versions plus extra data (e.g. publish dates); inherent
///   only, the trait-level entry point is [`Registry::fetch_versions`].
/// - `get_latest_matching` — fetch the single version matching a requirement.
/// - `search` — fetch search results for a query.
/// - `register_alternate` — register an alternate/private registry source.
/// - `package_url` — build the registry's web-display URL for a package (re-exported from
///   the crate root wherever it exists).
/// - `with_base` — construct a registry client pointed at a non-default base URL (tests,
///   alternate-registry hops); a plain, ungated `with_base` for production use, distinct
///   from any additional `#[cfg(test)]`/`test-util`-gated constructor a crate also needs
///   (see `deps-npm::registry::NpmRegistry::with_public_base_for_test` for that shape).
/// - Pure in-memory getters (no I/O) drop the `get_` prefix entirely, per the Rust API
///   Guidelines' C-GETTER (e.g. `ResolvedPackages::version`/`all`,
///   `EcosystemRegistry::for_filename`/`for_uri`/`for_lockfile`/`for_watched_config`).
///
/// Two sanctioned, named exceptions to this vocabulary (a deliberate #834 scope decision,
/// not drift left to fix): ecosystem-specific display-URL builder names (`gem_url` in
/// `deps-bundler`, `crate_url` in `deps-cargo`, `jsr_package_url` in `deps-deno`) stay as-is
/// — only re-export consistency was in scope, not the name itself; and the metadata-fetch
/// **return type** stays per-ecosystem (`GemInfo`/`PackageInfo`/`ArtifactInfo`/`CrateInfo`/
/// `DenoMetadata`/`GoMetadata`, ...) — only the *method* name converges on
/// `get_package_metadata`.
///
/// [`crate::registry_conformance!`]'s `ty:` form asserts the names `get_versions`,
/// `get_latest_matching` and `search` exist on a given registry type at compile time (and,
/// since #834 critic S5, actually asserts they are *inherent* — see [`crate::conformance::NotInherent`]'s own doc), so a future
/// ecosystem crate cannot silently reintroduce this drift. Wired directly into 9 of the 14
/// ecosystem crates as of #834; `deps-gradle` reuses `deps-maven`'s `MavenCentralRegistry`
/// unchanged and so is covered transitively through `deps-maven`'s own check. Four crates
/// are exempt, each for a distinct, documented reason rather than a silent gap:
/// - `deps-gitlab-ci` — route-based, no name+version registry concept at all; every one of
///   the four trait methods is an inline stub in the `Registry` impl itself, with no real
///   per-package logic anywhere to extract.
/// - `deps-deno` — `DenoRegistry`, the type that implements `Registry`, is a
///   scheme-dispatching facade with no single struct holding all four methods (it dispatches
///   by `jsr:`/`npm:` prefix to either its `JsrRegistry` field or an `NpmRegistry`, with
///   different call shapes on each side). Note this is a statement about `DenoRegistry`
///   specifically, not about the crate as a whole: `JsrRegistry` itself already has genuine
///   inherent `get_versions`/`search`, just not `get_versions_with`/`get_latest_matching`,
///   and its `get_versions(&self, scope: &str, name: &str)` is a fifth, two-part-key
///   argument shape for the canonical `get_versions` name (JSR packages are scoped,
///   `@scope/name`) that this contract's table does not otherwise cover.
/// - `deps-go`, `deps-github-actions` — both have genuine inherent `get_versions`/
///   `get_versions_with`/`get_latest_matching`; only `search` is missing, because neither
///   registry (the Go module proxy, the GitHub tags API) exposes a search endpoint this
///   crate can call at all. An inherent `search` here would be a fabricated always-empty
///   stub whose only purpose is satisfying this check, not a real, callable operation — the
///   `Registry` trait impl's own `search` (also always empty, for the same reason) is the
///   honest place for that.
///
/// # Examples
///
/// ```no_run
/// use deps_core::{Registry, Version, Metadata, PackageName, ConcreteVersion};
/// use std::pin::Pin;
///
/// struct MyRegistry;
///
/// #[derive(Clone)]
/// struct MyVersion { version: ConcreteVersion }
///
/// impl Version for MyVersion {
///     fn version_string(&self) -> &ConcreteVersion { &self.version }
/// }
///
/// #[derive(Clone)]
/// struct MyMetadata { name: PackageName, latest: ConcreteVersion }
///
/// impl Metadata for MyMetadata {
///     fn name(&self) -> &PackageName { &self.name }
///     fn description(&self) -> Option<&str> { None }
///     fn repository(&self) -> Option<&str> { None }
///     fn documentation(&self) -> Option<&str> { None }
///     fn latest_version(&self) -> &ConcreteVersion { &self.latest }
/// }
///
/// impl Registry for MyRegistry {
///     fn get_versions<'a>(&'a self, _name: &'a PackageName)
///         -> Pin<Box<dyn std::future::Future<Output = deps_core::error::Result<Vec<Box<dyn Version>>>> + Send + 'a>>
///     {
///         Box::pin(async move { Ok(vec![Box::new(MyVersion { version: "1.0.0".into() }) as Box<dyn Version>]) })
///     }
///
///     fn get_latest_matching<'a>(&'a self, _name: &'a PackageName, _req: &'a deps_core::VersionReq, _selection_context: &'a deps_core::SelectionContext)
///         -> Pin<Box<dyn std::future::Future<Output = deps_core::error::Result<Option<Box<dyn Version>>>> + Send + 'a>>
///     {
///         Box::pin(async move { Ok(None) })
///     }
///
///     fn search_raw<'a>(&'a self, _query: &'a str, _limit: usize)
///         -> Pin<Box<dyn std::future::Future<Output = deps_core::error::Result<Vec<Box<dyn Metadata>>>> + Send + 'a>>
///     {
///         Box::pin(async move { Ok(vec![]) })
///     }
///
/// }
/// ```
pub trait Registry: Send + Sync + RegistryAny {
    /// Fetches all available versions for a package.
    ///
    /// Returns versions sorted newest-first. May include yanked/deprecated versions.
    ///
    /// # Errors
    ///
    /// Returns error if:
    /// - Package does not exist
    /// - Network request fails
    /// - Response parsing fails
    fn get_versions<'a>(
        &'a self,
        name: &'a PackageName,
    ) -> BoxFuture<'a, Result<Vec<Box<dyn Version>>>>;

    /// Whether this registry returns publish times only when asked through
    /// [`fetch_versions`](Self::fetch_versions) with [`PublishTimeDemand::NativeWindow`].
    ///
    /// A document whose demand rises is refetched in full only for such a registry: every other
    /// one already returns the times its window judges, so a refetch would only add requests.
    ///
    /// Pairing: return `true` only if [`fetch_versions`](Self::fetch_versions) fetches times it
    /// would not fetch otherwise. Returning `true` without that override makes every demand
    /// rise refetch for nothing; overriding it without returning `true` leaves cached versions
    /// undated when a window appears.
    ///
    /// Default: `false`.
    fn honors_publish_time_demand(&self) -> bool {
        false
    }

    /// Fetches the versions of one package, carrying everything a registry may use to shape
    /// the request: routing `source`, `freshness`, publish-time `demand` and the caller's
    /// `deadline`. See [`VersionQuery`].
    ///
    /// Callers MUST use this method instead of [`get_versions`](Self::get_versions): the base
    /// method drops every query field, and a clippy `disallowed-methods` entry rejects a direct
    /// call. An override returns the same set, order and content as `get_versions` for the
    /// fields it ignores and may only add [`Version::published_at`]. With `deadline: Some`, a
    /// registry that does optional work after the version list stops it at
    /// [`FetchDeadline::lookup_cutoff`] and returns what it has instead of being cancelled
    /// with nothing; with `None` it applies its own bounded fallback. A `source` from another
    /// ecosystem is undefined.
    ///
    /// Default: forwards to [`get_versions`](Self::get_versions), which is correct for every
    /// registry with no routing and no publish-time source of its own.
    fn fetch_versions<'a>(
        &'a self,
        query: VersionQuery<'a>,
    ) -> BoxFuture<'a, Result<Vec<Box<dyn Version>>>> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the default body is the one place the base fetch is the intended fallback"
        )]
        self.get_versions(query.name)
    }

    /// Fetches a package's version list plus project-level status signals (`quarantine`,
    /// `deprecation`) that apply even when `versions` is empty.
    ///
    /// Default: forwards to [`fetch_versions`](Self::fetch_versions) via
    /// [`VersionCatalog::from_versions`].
    fn fetch_version_catalog<'a>(
        &'a self,
        query: VersionQuery<'a>,
    ) -> BoxFuture<'a, Result<VersionCatalog>> {
        Box::pin(async move {
            self.fetch_versions(query)
                .await
                .map(VersionCatalog::from_versions)
        })
    }

    /// Finds the latest version matching a version requirement.
    ///
    /// Filter with [`RemovalStatus::blocks_resolution`], never with
    /// [`RemovalStatus::is_flagged`]. An `AdvisoryDeprecated` version is fully
    /// installable — excluding it turns an existing package into a false
    /// "Unknown package" (#347). Under a wildcard/empty requirement
    /// (`"*"`/`""`, see [`is_existence_wildcard`]) this is an *existence* check ("does this
    /// package exist / what is its newest version for display purposes"), not an upgrade
    /// recommendation: an implementation may prefer a non-yanked version but fall back to a
    /// yanked one rather than returning `None` when no non-yanked version exists — a yanked
    /// package still exists. `deps-npm` implements this fallback (mirrored by
    /// [`select_latest_matching`](Self::select_latest_matching)'s wildcard branch on the
    /// same registry, which every caller reaching this trait method through the shared
    /// fetch loop actually goes through first); the exception never applies to a concrete
    /// requirement.
    ///
    /// `selection_context` is the caller's [`crate::SelectionContext`] — opaque and
    /// ecosystem-owned (see that type's own doc), mirroring [`fetch_versions`](Self::fetch_versions)'s
    /// [`FreshnessSettings`](crate::freshness::FreshnessSettings) precedent for "an optional
    /// extra parameter most registries ignore"; only the one registry that understands its
    /// contents (`PackagistRegistry`, via [`crate::SelectionContext::minimum_stability`])
    /// overrides this method to read it — every other registry ignores it. A caller with no
    /// ecosystem-specific manifest state to thread passes [`crate::SelectionContext::none()`]
    /// explicitly (#1444: this parameter is required, not defaulted, so skipping it is always
    /// a visible, reviewable choice at the call site rather than an easy-to-forget separate
    /// method name).
    ///
    /// # Arguments
    ///
    /// * `name` - Package name
    /// * `req` - Version requirement string (e.g., "^1.0", ">=2.0")
    /// * `selection_context` - Manifest-scoped selection state; [`crate::SelectionContext::none()`]
    ///   when the caller has none
    ///
    /// # Returns
    ///
    /// - `Ok(Some(version))` - Latest matching version found
    /// - `Ok(None)` - No matching version found
    /// - `Err(_)` - Network or parsing error
    fn get_latest_matching<'a>(
        &'a self,
        name: &'a PackageName,
        req: &'a VersionReq,
        selection_context: &'a crate::SelectionContext,
    ) -> BoxFuture<'a, Result<Option<Box<dyn Version>>>>;

    /// Like [`get_latest_matching`](Self::get_latest_matching), but additionally carries the
    /// dependency's resolved [`DependencySource`] — the `get_latest_matching`-shaped
    /// counterpart to [`fetch_versions`](Self::fetch_versions), covering the fallback
    /// path a caller takes when the list-based pick fails on a non-empty
    /// [`fetch_versions`](Self::fetch_versions) result (see
    /// `deps_core::lsp_helpers::hover`'s `list_fallback_latest` and `deps-lsp`'s
    /// background-fetch fallback for the two call sites this exists for).
    ///
    /// Default: forwards to [`get_latest_matching`](Self::get_latest_matching), ignoring
    /// `source` — every registry with no per-dependency routing concept stays bit-identical,
    /// exactly as [`fetch_versions`](Self::fetch_versions) does for the list-fetching
    /// side.
    fn get_latest_matching_from<'a>(
        &'a self,
        name: &'a PackageName,
        source: &'a DependencySource,
        req: &'a VersionReq,
        selection_context: &'a crate::SelectionContext,
    ) -> BoxFuture<'a, Result<Option<Box<dyn Version>>>> {
        let _ = source;
        self.get_latest_matching(name, req, selection_context)
    }

    /// The network path a fetch of `name` from `source` travels, for fail-fast circuit
    /// breaking of interactive awaits.
    ///
    /// Two lookups with equal [`RegistryEndpoint::Resolved`] values must travel the same
    /// network path, so a stall of one is evidence about the other. An implementor must derive
    /// the result from the same routing decision [`fetch_versions`](Self::fetch_versions)
    /// takes, never from a parallel rule, so the two cannot drift apart.
    ///
    /// Default: [`RegistryEndpoint::Unresolved`], which scopes the breaker to the manifest and
    /// source instead of sharing it, the conservative choice for a registry that cannot say.
    fn endpoint_for(&self, name: &PackageName, source: &DependencySource) -> RegistryEndpoint {
        let _ = (name, source);
        RegistryEndpoint::Unresolved
    }

    /// Searches for packages by name or keywords.
    ///
    /// Returns up to `limit` results sorted by relevance/popularity.
    ///
    /// Named `search_raw`, not `search` (#1215): this required method carries no
    /// credential-bearing-query gate of its own, and a `fn search` provided-method default
    /// could be silently skipped by an override — an *inherent* `search` on `dyn Registry`
    /// (below) wraps this method with [`crate::redact::is_credential_or_query_bearing`]
    /// and cannot be silently overridden by an implementor, unlike a provided trait method
    /// default — every `&dyn Registry`/`Arc<dyn Registry>` call site through the gate gets it
    /// automatically. This is a dispatch-level guarantee, not a hard access barrier: `search_raw`
    /// is still `pub`, so a caller holding a `&dyn Registry` can call it directly and skip the
    /// gate with one extra token — call it directly only from a context that already knows
    /// `query` is safe (e.g. a concrete registry's own inherent `search`, which independently
    /// gates its own callers).
    ///
    /// # Errors
    ///
    /// Returns error if network request or parsing fails.
    fn search_raw<'a>(
        &'a self,
        query: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<Box<dyn Metadata>>>>;

    /// Whether [`search_raw`](Self::search_raw) matches `query` against a *normalized* form
    /// of package names rather than the raw typed text.
    ///
    /// A `true` implementor guarantees its search is performed against normalized names (e.g.
    /// PyPI's PEP 503 normalization, which folds `-`/`_`/`.` together), so a returned
    /// [`Metadata::name`] is not guaranteed to be a literal subsequence of the raw `query` an
    /// LSP client typed — the caller must not assume `filter_text` defaulting to `label` will
    /// still match client-side. Callers use this to decide whether a completion response needs
    /// its `filter_text` rewritten to the raw typed prefix (see
    /// [`crate::completion::apply_raw_prefix_filter_text`]).
    ///
    /// Default `false` — the correct answer for every registry whose search already matches
    /// literal substrings/prefixes of the raw query, which is every registry in this workspace
    /// except `deps-pypi`'s `PypiRegistry` (see that crate's own override).
    ///
    /// An implementor returning `true` must be paired with its owning
    /// `EcosystemBase::package_search_is_incomplete` also returning `true`: the client re-issuing a
    /// fresh search on the very next keystroke (and so discarding this response's rewritten
    /// `filter_text` rather than continuing to filter it locally forever) is what makes the
    /// rewrite in [`crate::completion::apply_raw_prefix_filter_text`] safe. This crate has no
    /// compile-time way to enforce that pairing across the two traits — it is a contract on the
    /// implementor, not a checked invariant.
    fn search_normalizes_query(&self) -> bool {
        false
    }

    /// Index of the latest version in `versions` satisfying `req`, with no I/O.
    ///
    /// Filter with [`RemovalStatus::blocks_resolution`], never with
    /// [`RemovalStatus::is_flagged`]. An `AdvisoryDeprecated` version is fully
    /// installable — excluding it turns an existing package into a false
    /// "Unknown package" (#347). Under a wildcard/empty requirement (see
    /// [`is_existence_wildcard`]) this is an *existence* check, not an upgrade
    /// recommendation: Cargo, PyPI, Dart, npm, and Deno implement it by gating on
    /// [`is_existence_wildcard`] and delegating to [`select_latest_for_existence`].
    ///
    /// `versions` must be a newest-first list as returned by this registry's
    /// [`get_versions`](Self::get_versions). Returns an index rather than a reference so
    /// callers holding an owned `Vec` can move the chosen element out
    /// (`versions.into_iter().nth(i)`) — a borrow into the list would keep it frozen while
    /// [`get_latest_matching`](Self::get_latest_matching) needs to return an owned
    /// `Box<dyn Version>`, and `Version` has no `clone_box`.
    ///
    /// `selection_context` is the caller's [`crate::SelectionContext`] — see
    /// [`get_latest_matching`](Self::get_latest_matching) for why this parameter is required
    /// rather than defaulted; every registry with no ecosystem-specific manifest state to
    /// refine selection with ignores it via this method's own default.
    ///
    /// Default: `None`. Every registry reachable from the LSP fetch path overrides this so
    /// the fetch loop can obtain both "latest" and the full version list from one round
    /// trip; the default exists so test doubles that never resolve a "latest" compile
    /// unchanged.
    fn select_latest_matching(
        &self,
        _versions: &[Box<dyn Version>],
        _req: &VersionReq,
        _selection_context: &crate::SelectionContext,
    ) -> Option<usize> {
        None
    }

    /// Prepares repeated selections over one `versions` list.
    ///
    /// A caller that selects from many sub-ranges of the same list calls this once, so a
    /// registry whose [`select_latest_matching`](Self::select_latest_matching) does per-call
    /// preprocessing (parsing every version string, say) can override this method to do that
    /// work once. The returned selection must agree with `select_latest_matching` for every
    /// range, see [`PreparedSelection::select`].
    ///
    /// Default: forwards each selection to `select_latest_matching`.
    fn prepare_selection<'a>(
        &'a self,
        versions: &'a [Box<dyn Version>],
    ) -> Box<dyn PreparedSelection + 'a> {
        Box::new(DefaultSelection {
            registry: self,
            versions,
        })
    }

    /// [`prepare_selection`](Self::prepare_selection) for a document that already uses `in_use`
    /// of the package.
    ///
    /// Overridden where one release ships as several builds (Maven's `-jre` and `-android`), so
    /// that "latest" stays the build in use. Such a selection may skip releases
    /// `select_latest_matching` would take, so it is exempt from the agreement
    /// [`PreparedSelection::select`] states. `in_use` is empty when no version is known.
    ///
    /// Default: [`prepare_selection`](Self::prepare_selection), ignoring `in_use`.
    ///
    /// `in_use` entries are resolved versions or declared requirements, so an implementor must
    /// accept text it cannot read as a version.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::{ConcreteVersion, Registry, SelectionContext, Version, VersionReq};
    /// # use deps_core::ecosystem::BoxFuture;
    /// # use deps_core::{Metadata, PackageName, Result};
    ///
    /// struct Newest;
    /// # impl Registry for Newest {
    /// #     fn get_versions<'a>(&'a self, _: &'a PackageName) -> BoxFuture<'a, Result<Vec<Box<dyn Version>>>> {
    /// #         Box::pin(async { Ok(Vec::new()) })
    /// #     }
    /// #     fn get_latest_matching<'a>(&'a self, _: &'a PackageName, _: &'a VersionReq, _: &'a SelectionContext) -> BoxFuture<'a, Result<Option<Box<dyn Version>>>> {
    /// #         Box::pin(async { Ok(None) })
    /// #     }
    /// #     fn search_raw<'a>(&'a self, _: &'a str, _: usize) -> BoxFuture<'a, Result<Vec<Box<dyn Metadata>>>> {
    /// #         Box::pin(async { Ok(Vec::new()) })
    /// #     }
    /// #     fn select_latest_matching(&self, versions: &[Box<dyn Version>], _: &VersionReq, _: &SelectionContext) -> Option<usize> {
    /// #         (!versions.is_empty()).then_some(0)
    /// #     }
    /// # }
    ///
    /// // `Newest` picks the first entry and keeps the default hook, so the hint changes nothing.
    /// let in_use = [ConcreteVersion::new("1.0.0-android")];
    /// let selection = Newest.prepare_selection_for(&[], &in_use);
    /// let picked = selection.select(0..0, &VersionReq::new("*"), &SelectionContext::none());
    /// assert_eq!(picked, None);
    /// ```
    fn prepare_selection_for<'a>(
        &'a self,
        versions: &'a [Box<dyn Version>],
        _in_use: &[ConcreteVersion],
    ) -> Box<dyn PreparedSelection + 'a> {
        self.prepare_selection(versions)
    }

    /// The build `version` names where one release ships as several, such as the `-android`
    /// build of Guava.
    ///
    /// Callers that bound a search by the version in use keep one bound per build, so that one
    /// build's pin does not cut off another's releases. `version` is a listed version or an
    /// `in_use` entry as in [`prepare_selection_for`](Self::prepare_selection_for), so an
    /// implementor must accept text it cannot read as a version.
    ///
    /// Implementors overriding this should override
    /// [`prepare_selection_for`](Self::prepare_selection_for) too: the selection for the
    /// `in_use` entries of one build must be able to reach that build's releases.
    ///
    /// Default: `None`, a release is one build.
    fn build_variant(&self, _version: &ConcreteVersion) -> Option<crate::BuildVariant> {
        None
    }

    /// Whether `used`, a version the project has, names the release listed as `listed`.
    ///
    /// Callers that look an in-use version up in [`get_versions`](Self::get_versions) results
    /// compare with this. Implementors must accept equal texts; override where the ecosystem
    /// spells one release several ways (Composer's `v6.4.0` and `6.4.0`).
    ///
    /// Default: equal texts.
    fn is_same_release(&self, listed: &ConcreteVersion, used: &ConcreteVersion) -> bool {
        listed == used
    }

    /// Whether [`get_versions`](Self::get_versions) results carry meaningful
    /// per-version yank/deprecation data via [`Version::removal_status`].
    ///
    /// Default `true`: a registry is opted into the yanked-version diagnostic
    /// unless it explicitly says it cannot answer. This fails toward
    /// correctness — a registry whose `removal_status` later becomes real
    /// data starts participating automatically, by deleting its opt-out
    /// rather than by someone remembering to add an opt-in. Return `false`
    /// only when `removal_status()` is hardcoded (e.g. always
    /// `RemovalStatus::Available`) or otherwise cannot reflect real registry
    /// data; a `true` return authorizes callers to trust `removal_status()`
    /// on versions from this registry's normal
    /// [`get_versions`](Self::get_versions)/
    /// [`get_latest_matching`](Self::get_latest_matching) results — it does
    /// not trigger any additional network request.
    fn reports_yanked(&self) -> bool {
        true
    }

    /// Whether [`get_latest_matching`](Self::get_latest_matching) evaluates its requirement.
    ///
    /// An implementor must return `true` only if `get_latest_matching` returns a version
    /// admitted by `req`, or `None`; a caller may then report that version as satisfying the
    /// requirement. Default: `true`.
    fn selects_by_requirement(&self) -> bool {
        true
    }
}

/// The full parameter set of one version fetch, see [`Registry::fetch_versions`].
///
/// # Examples
///
/// ```
/// use deps_core::parser::DependencySource;
/// use deps_core::{FreshnessSettings, PackageName, PublishTimeDemand, VersionQuery};
///
/// let name = PackageName::new("serde");
/// let query = VersionQuery {
///     name: &name,
///     source: &DependencySource::Registry,
///     freshness: FreshnessSettings::Disabled,
///     demand: PublishTimeDemand::NotRequired,
///     deadline: None,
/// };
/// assert_eq!(query.name.as_str(), "serde");
/// ```
#[derive(Debug, Clone, Copy)]
pub struct VersionQuery<'a> {
    /// The package to look up.
    pub name: &'a PackageName,
    /// The dependency's resolved source, for registries that route on it.
    pub source: &'a DependencySource,
    /// Whether an extra publish-time request is permitted.
    pub freshness: crate::freshness::FreshnessSettings,
    /// Whether the caller needs publish times for a native release-age window.
    pub demand: PublishTimeDemand,
    /// When the caller gives the whole call up, if it does.
    pub deadline: Option<FetchDeadline>,
}

/// When a package fetch started and how long its caller waits for it.
///
/// The caller creates it right before wrapping the fetch in a timeout of the same length, see
/// [`Registry::fetch_versions`].
///
/// # Examples
///
/// ```
/// use deps_core::FetchDeadline;
/// use deps_core::policy_config::FetchTimeout;
///
/// let before = tokio::time::Instant::now();
/// let deadline = FetchDeadline::starting_now(FetchTimeout::try_from_secs(5).unwrap());
/// assert!(deadline.lookup_cutoff() >= before + std::time::Duration::from_secs(4));
/// ```
#[derive(Debug, Clone, Copy)]
pub struct FetchDeadline {
    start: tokio::time::Instant,
    timeout: FetchTimeout,
}

impl FetchDeadline {
    /// A deadline of `timeout` starting at this instant.
    #[must_use]
    pub fn starting_now(timeout: FetchTimeout) -> Self {
        Self {
            start: tokio::time::Instant::now(),
            timeout,
        }
    }

    /// When optional work must stop: four fifths of the timeout after the start, leaving the
    /// rest to finish and return the result.
    #[must_use]
    pub fn lookup_cutoff(self) -> tokio::time::Instant {
        let timeout = self.timeout.as_duration();
        self.start + timeout.saturating_sub(timeout / 5)
    }

    /// The latest instant optional waiting may end so the result is returned before the
    /// caller's timeout; work after it must not await.
    ///
    /// Never earlier than [`Self::lookup_cutoff`]. For a lookup that only waits on work running
    /// elsewhere, so nothing has to be cancelled and finished afterwards.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use deps_core::FetchDeadline;
    /// use deps_core::policy_config::FetchTimeout;
    ///
    /// for (secs, millis) in [(5, 4_800), (1, 800)] {
    ///     let before = tokio::time::Instant::now();
    ///     let deadline = FetchDeadline::starting_now(FetchTimeout::try_from_secs(secs).unwrap());
    ///     let after = tokio::time::Instant::now();
    ///     assert!(deadline.return_by() >= before + Duration::from_millis(millis));
    ///     assert!(deadline.return_by() <= after + Duration::from_millis(millis));
    /// }
    /// ```
    #[must_use]
    pub fn return_by(self) -> tokio::time::Instant {
        /// What is left for returning the result once optional waiting ends.
        const RETURN_MARGIN: std::time::Duration = std::time::Duration::from_millis(200);
        let timeout = self.timeout.as_duration();
        self.lookup_cutoff()
            .max(self.start + timeout.saturating_sub(RETURN_MARGIN))
    }

    /// Whether the caller's timeout has run out: a fetch dropped from now on was cut off by
    /// it, while one dropped earlier was cancelled.
    #[must_use]
    pub(crate) fn has_passed(self) -> bool {
        self.start.elapsed() >= self.timeout.as_duration()
    }
}

/// Repeated "latest matching" selection over one prepared version list.
///
/// Built by [`Registry::prepare_selection`] or [`Registry::prepare_selection_for`].
///
/// # Examples
///
/// ```
/// use deps_core::{PreparedSelection, SelectionContext, VersionReq};
/// use std::ops::Range;
///
/// struct Newest(usize);
///
/// impl PreparedSelection for Newest {
///     fn select(
///         &self,
///         range: Range<usize>,
///         _req: &VersionReq,
///         _selection_context: &SelectionContext,
///     ) -> Option<usize> {
///         (!range.is_empty() && range.end <= self.0).then_some(0)
///     }
/// }
///
/// let picked = Newest(3).select(1..3, &VersionReq::new("*"), &SelectionContext::default());
/// assert_eq!(picked, Some(0));
/// ```
pub trait PreparedSelection {
    /// Selects within `range` of the prepared list.
    ///
    /// Implementors guarantee the result equals
    /// `select_latest_matching(&versions[range], req, selection_context)`, so the returned index
    /// is relative to `range.start`. A range outside the list yields `None`, never a panic.
    fn select(
        &self,
        range: Range<usize>,
        req: &VersionReq,
        selection_context: &crate::SelectionContext,
    ) -> Option<usize>;
}

/// The selection of a registry with nothing to prepare.
struct DefaultSelection<'a, R: ?Sized> {
    registry: &'a R,
    versions: &'a [Box<dyn Version>],
}

impl<R: Registry + ?Sized> PreparedSelection for DefaultSelection<'_, R> {
    fn select(
        &self,
        range: Range<usize>,
        req: &VersionReq,
        selection_context: &crate::SelectionContext,
    ) -> Option<usize> {
        self.registry
            .select_latest_matching(self.versions.get(range)?, req, selection_context)
    }
}

impl dyn Registry + '_ {
    /// Rejects a credential- or query-bearing `query` before it ever reaches
    /// [`Registry::search_raw`] (#1215), then delegates.
    ///
    /// An **inherent** method on the trait object, not a provided trait method: an inherent
    /// method cannot be shadowed by a `Registry` implementor the way a provided trait method
    /// can be silently overridden, so every `&dyn Registry`/`Arc<dyn Registry>` call site gets
    /// this gate automatically, present and future — the same enforcement shape issue #1206
    /// already established for [`crate::completion::reject_credential_bearing_value`],
    /// generalized to the trait boundary itself rather than left to each call site to
    /// remember. This is a dispatch-level guarantee, not a hard access barrier:
    /// [`Registry::search_raw`] is still `pub`, so a caller holding a `&dyn Registry` can call
    /// it directly and skip this gate with one extra token — see that method's own doc.
    ///
    /// `query` is a [`PublicQuery`](crate::search_gate::PublicQuery), which only a
    /// [`SearchGate`](crate::search_gate::SearchGate) creates, so no typed text is searched for
    /// without its manifest's routing having been asked.
    ///
    /// Returns `Ok(vec![])` without calling [`Registry::search_raw`] at all when `query` is
    /// flagged by [`crate::redact::is_credential_or_query_bearing`] — a redacted value is
    /// not a useful search term, so the request is dropped rather than redacted-and-sent.
    ///
    /// # Errors
    ///
    /// Returns error if [`Registry::search_raw`]'s underlying network request or parsing
    /// fails.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::Registry;
    ///
    /// struct MyRegistry;
    /// # use deps_core::{Metadata, PackageName, Version};
    /// # use std::pin::Pin;
    /// impl Registry for MyRegistry {
    /// #   fn get_versions<'a>(&'a self, _name: &'a PackageName)
    /// #       -> Pin<Box<dyn std::future::Future<Output = deps_core::error::Result<Vec<Box<dyn Version>>>> + Send + 'a>>
    /// #   { Box::pin(async move { Ok(vec![]) }) }
    /// #   fn get_latest_matching<'a>(&'a self, _name: &'a PackageName, _req: &'a deps_core::VersionReq, _selection_context: &'a deps_core::SelectionContext)
    /// #       -> Pin<Box<dyn std::future::Future<Output = deps_core::error::Result<Option<Box<dyn Version>>>> + Send + 'a>>
    /// #   { Box::pin(async move { Ok(None) }) }
    ///     fn search_raw<'a>(&'a self, _query: &'a str, _limit: usize)
    ///         -> Pin<Box<dyn std::future::Future<Output = deps_core::error::Result<Vec<Box<dyn Metadata>>>> + Send + 'a>>
    ///     {
    ///         panic!("must never be reached for a credential-bearing query");
    ///     }
    /// }
    ///
    /// # #[tokio::main]
    /// # async fn main() {
    /// let registry: &dyn Registry = &MyRegistry;
    /// let gate = deps_core::search_gate::SearchGate::unrestricted();
    /// let query = gate.admit("user:hunter2@registry.example").await.unwrap();
    /// let results = registry.search(&query, 10).await.unwrap();
    /// assert!(results.is_empty());
    /// # }
    /// ```
    pub async fn search(
        &self,
        query: &crate::search_gate::PublicQuery,
        limit: usize,
    ) -> Result<Vec<Box<dyn Metadata>>> {
        let query = query.as_str();
        if crate::redact::is_credential_or_query_bearing(query) {
            crate::lsp_helpers::warn_rejected_value("credential_bearing", "registry search", query);
            return Ok(vec![]);
        }
        self.search_raw(query, limit).await
    }
}

/// Whether `version` contains one of the common pre-release substrings
/// (`-alpha`, `-beta`, `-rc`, `-dev`, `-pre`, `-snapshot`, `-canary`,
/// `-nightly`), case-insensitively.
///
/// This is [`Version::is_prerelease`]'s default heuristic, extracted so an
/// ecosystem that overrides `is_prerelease` to cover format-specific gaps
/// (e.g. Composer's `dev-` branch-alias prefix) can extend this baseline
/// instead of copy-pasting the substring list out of sync with it.
///
/// # Examples
///
/// ```
/// use deps_core::has_default_prerelease_marker;
///
/// assert!(has_default_prerelease_marker("1.0.0-beta"));
/// assert!(has_default_prerelease_marker("1.0.0-RC1"));
/// assert!(!has_default_prerelease_marker("1.0.0"));
/// ```
#[must_use]
pub fn has_default_prerelease_marker(version: &str) -> bool {
    let v = version.to_lowercase();
    v.contains("-alpha")
        || v.contains("-beta")
        || v.contains("-rc")
        || v.contains("-dev")
        || v.contains("-pre")
        || v.contains("-snapshot")
        || v.contains("-canary")
        || v.contains("-nightly")
}

/// Maps a `404` (plus any status in `also_not_found`) [`DepsError::HttpStatus`] to
/// [`DepsError::PackageNotFound`], passing through any other error unchanged.
///
/// The result is an [`ErrorOrigin::Endpoint`] not-found (#1854): it consumes an HTTP status the
/// caller received, so it vouches for the endpoint. That is a contract on the caller, not
/// something the types enforce.
///
/// Extracted from four byte-identical copies of this mapper in `deps-pypi`, `deps-deno`,
/// `deps-npm`, and `deps-go` (deps-lsp#929 item 1). `also_not_found` keeps ecosystem-specific
/// extra statuses explicit at the call site instead of hardcoded here — `deps-go` passes
/// `&[410]` for the Go module proxy's "retracted" status, which the other three ecosystems
/// must not silently inherit.
///
/// # Examples
///
/// ```
/// # use std::assert_matches;
/// use deps_core::DepsError;
/// use deps_core::redact::RedactedUrl;
/// use deps_core::not_found_or;
///
/// let url = RedactedUrl::new("https://example.test/pkg");
/// let not_found = DepsError::HttpStatus {
///     url: url.clone(),
///     status: 404,
/// };
/// assert_matches!(
///     not_found_or(not_found, "pkg", "example", &[]),
///     DepsError::PackageNotFound { .. }
/// );
///
/// let server_error = DepsError::HttpStatus { url, status: 500 };
/// assert_matches!(
///     not_found_or(server_error, "pkg", "example", &[]),
///     DepsError::HttpStatus { status: 500, .. }
/// );
/// ```
#[must_use]
pub fn not_found_or(
    err: DepsError,
    package: &str,
    registry: &'static str,
    also_not_found: &[u16],
) -> DepsError {
    match err.http_status() {
        Some(status) if status == 404 || also_not_found.contains(&status) => {
            DepsError::not_found_at_endpoint(package, registry)
        }
        Some(_) | None => err,
    }
}

/// Accumulates the provenance of the misses along an alternate-registry chain, so the
/// not-found a chain finally reports vouches for an endpoint iff some hop actually reached one
/// (#1854).
///
/// # Examples
///
/// ```
/// use deps_core::DepsError;
/// use deps_core::error::ErrorOrigin;
/// use deps_core::registry::ChainNotFound;
///
/// let mut chain = ChainNotFound::new();
/// chain.record(&DepsError::not_found_locally("pkg", "npm"));
/// assert_eq!(chain.error("pkg", "npm").origin(), ErrorOrigin::Unattributed);
///
/// chain.record_answered_empty();
/// assert_eq!(chain.error("pkg", "npm").origin(), ErrorOrigin::Endpoint);
/// ```
#[derive(Debug, Clone, Copy)]
pub struct ChainNotFound {
    origin: ErrorOrigin,
}

impl ChainNotFound {
    /// A chain that has not reached any endpoint yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            origin: ErrorOrigin::Unattributed,
        }
    }

    /// Folds in a hop's not-found, keeping any endpoint involvement it carries.
    pub fn record(&mut self, miss: &DepsError) {
        self.origin = self.origin.merge(miss.origin());
    }

    /// Folds in a hop that answered successfully with no versions. The caller attests that a
    /// response was received; the type cannot check it.
    pub fn record_answered_empty(&mut self) {
        self.origin = self.origin.merge(ErrorOrigin::Endpoint);
    }

    /// The not-found the whole chain reports, carrying the accumulated origin.
    #[must_use]
    pub fn error(&self, package: &str, registry: &'static str) -> DepsError {
        match self.origin {
            ErrorOrigin::Endpoint => DepsError::not_found_at_endpoint(package, registry),
            ErrorOrigin::Unattributed => DepsError::not_found_locally(package, registry),
        }
    }
}

impl Default for ChainNotFound {
    fn default() -> Self {
        Self::new()
    }
}

/// Classifies a manifest-declared registry URL against an ecosystem's own default-registry
/// aliases.
///
/// A URL matching one of `default_urls` (ignoring a trailing slash) resolves to
/// [`DependencySource::Registry`]; anything else has no client this LSP can query, so it
/// becomes [`DependencySource::CustomRegistry`].
///
/// Extracted from byte-identical logic independently added to `deps-bundler` (rubygems.org)
/// and `deps-dart` (pub.dev, plus its legacy `pub.dartlang.org` alias) in the same change
/// (deps-lsp#980) — this project's cross-ecosystem-consistency rule treats that pattern as a
/// bug class rather than an acceptable duplication (see `.claude/CLAUDE.md`, and the #976/#969
/// precedent of centralizing similarly-shaped per-crate logic into `deps-core`).
///
/// # Examples
///
/// ```
/// use deps_core::DependencySource;
/// use deps_core::classify_default_registry_url;
///
/// assert_eq!(
///     classify_default_registry_url("https://rubygems.org".to_string(), &["https://rubygems.org"]),
///     DependencySource::Registry
/// );
///
/// // A trailing slash is ignored when comparing against the default list.
/// assert_eq!(
///     classify_default_registry_url("https://pub.dev/".to_string(), &["https://pub.dev", "https://pub.dartlang.org"]),
///     DependencySource::Registry
/// );
///
/// assert_eq!(
///     classify_default_registry_url("https://gems.mycorp.com".to_string(), &["https://rubygems.org"]),
///     DependencySource::CustomRegistry { url: "https://gems.mycorp.com".to_string() }
/// );
/// ```
#[must_use]
pub fn classify_default_registry_url(url: String, default_urls: &[&str]) -> DependencySource {
    let normalized = url.trim_end_matches('/');
    if default_urls.contains(&normalized) {
        DependencySource::Registry
    } else {
        DependencySource::CustomRegistry { url }
    }
}

/// Hashes an ordered sequence of `&str` routing-hop parts into an opaque
/// `"{prefix}:{digest:016x}"` chain-identity key, using
/// [`std::collections::hash_map::DefaultHasher`].
///
/// Extracted from three independently hand-rolled copies of this exact pattern
/// (`deps_pypi::config::ResolvedChain::chain`, `deps_nuget::config::NuGetSourceChain::chain`,
/// `deps_go::config::GoProxyChain::keyed`, #579) so "never hash a credential" is a property of
/// one function signature instead of a convention repeated in three doc comments.
///
/// Deliberately takes `&str`, not `impl Hash`: a caller with a typed credential wrapper (e.g.
/// `NuGetAuth`, which deliberately does not derive `Hash` — see its doc) must explicitly
/// convert it to a string before it can even be considered here, rather than being able to
/// `.hash()` the whole struct in place. Prefer a small, explicit, non-`Debug` `as_key_str()`-
/// style accessor on the hashed field's own type over `format!("{value:?}")` at the call
/// site — chain identity would otherwise silently change if that type's `Debug` output is
/// ever reworded (e.g. an enum variant rename), even though nothing routing-relevant changed.
///
/// **Security invariant**: `parts` must contain only routing-identity data (URLs, slot/hop
/// kind markers, boolean flags) — **never** credential material. Hashing a credential would
/// make the chain's identity key change whenever that credential value rotates, defeating
/// rotation-stability guarantees callers rely on (e.g. NuGet issue #561's FR-016). This
/// function has no way to enforce that; it is a caller obligation.
///
/// # Examples
///
/// ```
/// use deps_core::hash_routing_key;
///
/// let key = hash_routing_key("pypi-chain", ["https://example.test/simple/", "true"].into_iter());
/// assert!(key.starts_with("pypi-chain:"));
/// assert_eq!(key.len(), "pypi-chain:".len() + 16);
///
/// // Same parts, same key — deterministic within a process.
/// let key2 = hash_routing_key("pypi-chain", ["https://example.test/simple/", "true"].into_iter());
/// assert_eq!(key, key2);
///
/// // Hop order is part of the identity.
/// let forward = hash_routing_key("go-proxy", ["a", "b"].into_iter());
/// let reversed = hash_routing_key("go-proxy", ["b", "a"].into_iter());
/// assert_ne!(forward, reversed);
/// ```
#[must_use]
pub fn hash_routing_key<'a>(prefix: &str, parts: impl Iterator<Item = &'a str>) -> String {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for part in parts {
        part.hash(&mut hasher);
    }
    format!("{prefix}:{:016x}", hasher.finish())
}

/// Outcome of a registry's per-version removal/deprecation signal.
///
/// Replaces a bare `is_yanked(): bool`, which could not distinguish a version
/// a registry has *hard-removed from resolution* (`Yanked`) from one that is
/// merely flagged as deprecated/abandoned but still fully installable
/// (`AdvisoryDeprecated`). Conflating the two caused #347: Composer's
/// package-level `abandoned` flag was read through `is_yanked()`, so every
/// version of an abandoned-but-installable package was filtered out of
/// resolution, turning an existing package into a false "Unknown package"
/// diagnostic.
///
/// Call [`blocks_resolution`](Self::blocks_resolution) to decide whether a
/// version may be selected as an upgrade/latest candidate. Call
/// [`is_flagged`](Self::is_flagged) only to surface the registry's flag to
/// the user (e.g. a yanked/deprecated diagnostic) — never to filter
/// resolution.
///
/// # Examples
///
/// ```
/// use deps_core::RemovalStatus;
///
/// assert!(!RemovalStatus::Available.blocks_resolution());
/// assert!(!RemovalStatus::AdvisoryDeprecated.blocks_resolution());
/// assert!(RemovalStatus::Yanked.blocks_resolution());
///
/// assert!(RemovalStatus::AdvisoryDeprecated.is_flagged());
/// assert!(RemovalStatus::Yanked.is_flagged());
/// assert!(!RemovalStatus::Available.is_flagged());
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RemovalStatus {
    /// The registry reports no removal/deprecation signal for this version.
    Available,
    /// The registry flags this version (or its package) as
    /// deprecated/abandoned, but the version remains fully resolvable and
    /// installable.
    AdvisoryDeprecated,
    /// The registry has hard-removed this version from fresh resolution (a
    /// real yank/retraction). Existing installs may keep using it, but it
    /// must not be selected as an upgrade/latest candidate.
    Yanked,
}

impl RemovalStatus {
    /// Whether fresh resolution must skip this version.
    ///
    /// `true` only for [`Yanked`](Self::Yanked). An
    /// [`AdvisoryDeprecated`](Self::AdvisoryDeprecated) version is fully
    /// installable — excluding it from resolution is what caused #347.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::RemovalStatus;
    ///
    /// assert!(!RemovalStatus::AdvisoryDeprecated.blocks_resolution());
    /// assert!(RemovalStatus::Yanked.blocks_resolution());
    /// ```
    #[must_use]
    pub const fn blocks_resolution(self) -> bool {
        matches!(self, Self::Yanked)
    }

    /// Whether the registry flags this version at all, hard or advisory.
    ///
    /// Use this only to decide whether to surface a warning to the user —
    /// never to filter resolution; use
    /// [`blocks_resolution`](Self::blocks_resolution) for that.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::RemovalStatus;
    ///
    /// assert!(!RemovalStatus::Available.is_flagged());
    /// assert!(RemovalStatus::AdvisoryDeprecated.is_flagged());
    /// assert!(RemovalStatus::Yanked.is_flagged());
    /// ```
    #[must_use]
    pub const fn is_flagged(self) -> bool {
        !matches!(self, Self::Available)
    }

    /// Builds a status from a registry's hard yanked/retracted boolean flag.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::RemovalStatus;
    ///
    /// assert_eq!(RemovalStatus::from_yanked(true), RemovalStatus::Yanked);
    /// assert_eq!(RemovalStatus::from_yanked(false), RemovalStatus::Available);
    /// ```
    #[must_use]
    pub const fn from_yanked(flag: bool) -> Self {
        if flag { Self::Yanked } else { Self::Available }
    }

    /// Builds a status from a registry's advisory deprecated/abandoned boolean flag.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::RemovalStatus;
    ///
    /// assert_eq!(RemovalStatus::from_advisory(true), RemovalStatus::AdvisoryDeprecated);
    /// assert_eq!(RemovalStatus::from_advisory(false), RemovalStatus::Available);
    /// ```
    #[must_use]
    pub const fn from_advisory(flag: bool) -> Self {
        if flag {
            Self::AdvisoryDeprecated
        } else {
            Self::Available
        }
    }
}

/// Why a registry that exposes publish times delivered none for a version.
///
/// Reported through [`Version::missing_publish_time`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingPublishTime {
    /// A publish-time lookup covering this version was started or due and delivered nothing:
    /// a budget or request cap stopped before it, or the request or its response failed (one
    /// version per lookup for Go, one whole packument for npm).
    LookupCut,
}

/// What is known about when one version was published.
///
/// One value per version, so a version cannot be both dated and marked as lost.
///
/// # Examples
///
/// ```
/// use deps_core::{PublishTime, ReleaseAge};
///
/// let dated = ReleaseAge::from(Some(PublishTime::from_unix_secs(7)));
/// assert_eq!(dated, ReleaseAge::Dated(PublishTime::from_unix_secs(7)));
/// assert_eq!(ReleaseAge::from(None), ReleaseAge::Undated);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseAge {
    /// The registry reported the publish time.
    Dated(crate::freshness::PublishTime),
    /// The registry reports no publish time for this version.
    Undated,
    /// The registry has publish times, but delivered none for this version.
    Missing(MissingPublishTime),
}

impl ReleaseAge {
    /// The age `version` reports: its publish time first, then the lost-lookup mark.
    #[must_use]
    pub fn of(version: &dyn Version) -> Self {
        match version.published_at() {
            Some(published_at) => Self::Dated(published_at),
            None => version
                .missing_publish_time()
                .map_or(Self::Undated, Self::Missing),
        }
    }
}

impl From<Option<crate::freshness::PublishTime>> for ReleaseAge {
    fn from(published_at: Option<crate::freshness::PublishTime>) -> Self {
        published_at.map_or(Self::Undated, Self::Dated)
    }
}

/// Package-level deprecation/abandonment payload: why a package is deprecated, and what
/// to use instead.
///
/// Distinct from [`RemovalStatus`], which answers *"may resolution select this
/// version"*. `Deprecation` answers *"what should the user be told"* — the reason text
/// and/or a registry-supplied replacement package name. Kept as a separate type rather
/// than a payload-carrying `RemovalStatus` variant: `RemovalStatus` is `Copy`, returned
/// from `const fn`s, and matched in every ecosystem crate, so widening it would ripple
/// everywhere for a concept that only a couple of registries expose.
///
/// Both fields are `None` when the registry has nothing to say beyond "deprecated" —
/// e.g. Packagist's bare `"abandoned": true`, with no replacement named.
///
/// # Examples
///
/// ```
/// use deps_core::{Deprecation, ReplacementName};
///
/// let deprecation = Deprecation {
///     reason: Some("no longer maintained".into()),
///     replacement: ReplacementName::parse("some-other/package"),
/// };
///
/// assert_eq!(deprecation.reason.as_deref(), Some("no longer maintained"));
/// assert_eq!(
///     deprecation.replacement.as_ref().map(ReplacementName::as_str),
///     Some("some-other/package")
/// );
/// ```
// Exhaustive, not `#[non_exhaustive]`: 25+ existing struct-literal sites across `deps-npm`,
// `deps-composer`, and `deps-lsp` already build this by field, not worth migrating for a
// two-field type (issue #755).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deprecation {
    /// Free-text reason the registry gives for the deprecation, if any.
    pub reason: Option<String>,
    /// Registry-supplied replacement package name, if any. Only ever populated from a
    /// structured registry field (never regex-extracted from free text — see #205's
    /// typosquatting rationale), so it is safe to offer as a rename target.
    pub replacement: Option<ReplacementName>,
}

/// A registry-supplied replacement package name, validated once at the producer boundary.
///
/// Non-empty, trimmed, and free of whitespace and control characters, so consumers render or
/// offer it without re-filtering.
///
/// Ecosystem-specific name rules (for example NuGet's id grammar) still apply on top of this
/// before a rename is offered.
///
/// # Examples
///
/// ```
/// use deps_core::ReplacementName;
///
/// assert_eq!(ReplacementName::parse("  left-pad ").unwrap().as_str(), "left-pad");
/// assert!(ReplacementName::parse("   ").is_none());
/// assert!(ReplacementName::parse("two words").is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReplacementName(String);

impl ReplacementName {
    /// The name in `text` with surrounding whitespace removed, or `None` when it is empty
    /// or contains inner whitespace or control characters.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let name = text.trim();
        (!name.is_empty() && !name.chars().any(|c| c.is_whitespace() || c.is_control()))
            .then(|| Self(name.to_owned()))
    }

    /// The validated name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ReplacementName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Project-level quarantine status reported by a registry (e.g. PEP 792 `quarantined`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quarantine {
    /// Free-text reason the registry gives for the quarantine, if any.
    pub reason: Option<String>,
}

/// A package's version list paired with project-level status signals that apply even when
/// `versions` is empty.
pub struct VersionCatalog {
    /// Available versions returned by the registry.
    pub versions: Vec<Box<dyn Version>>,
    /// Project-level quarantine status reported by the registry, if any.
    pub quarantine: Option<Quarantine>,
    /// Project-level deprecation status reported independently of individual versions, if any.
    pub deprecation: Option<Deprecation>,
}

impl std::fmt::Debug for VersionCatalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VersionCatalog")
            .field("versions_len", &self.versions.len())
            .field("quarantine", &self.quarantine)
            .field("deprecation", &self.deprecation)
            .finish()
    }
}

impl VersionCatalog {
    /// Wraps a plain version list with no project-level quarantine or deprecation.
    #[must_use]
    pub const fn from_versions(versions: Vec<Box<dyn Version>>) -> Self {
        Self {
            versions,
            quarantine: None,
            deprecation: None,
        }
    }
}

/// Version information trait.
///
/// All version types must implement this to work with generic handlers.
pub trait Version: Send + Sync + VersionAny {
    /// Version string (e.g., "1.0.214", "14.21.3").
    fn version_string(&self) -> &ConcreteVersion;

    /// This version's removal/deprecation status as reported by the registry.
    ///
    /// Default: [`RemovalStatus::Available`] — ecosystems with no
    /// yank/deprecation signal need no override.
    fn removal_status(&self) -> RemovalStatus {
        RemovalStatus::Available
    }

    /// Package-level deprecation payload, when this version's registry data carries one.
    ///
    /// Default `None` — the `Option` is the capability gate: an ecosystem that never
    /// overrides this produces no deprecation diagnostic/hover/quickfix at all, rather
    /// than depending on a separate "does this ecosystem report deprecation" predicate.
    fn deprecation(&self) -> Option<&Deprecation> {
        None
    }

    /// Package-level quarantine payload, when this version's registry data carries one.
    ///
    /// Default `None` — see [`Registry::fetch_version_catalog`] for project-level quarantine
    /// when a package has no published versions.
    fn quarantine(&self) -> Option<&Quarantine> {
        None
    }

    /// Whether this version is a pre-release (alpha, beta, rc, etc.).
    ///
    /// Default implementation checks for common pre-release patterns via
    /// [`has_default_prerelease_marker`].
    fn is_prerelease(&self) -> bool {
        has_default_prerelease_marker(self.version_string().as_str())
    }

    /// Available feature flags (empty if not supported by ecosystem).
    fn features(&self) -> Vec<String> {
        vec![]
    }

    /// Whether this version is stable: not hard-yanked and not a pre-release.
    ///
    /// An [`AdvisoryDeprecated`](RemovalStatus::AdvisoryDeprecated) version counts as
    /// stable here — it remains fully resolvable, just flagged. Only
    /// [`Yanked`](RemovalStatus::Yanked) disqualifies a version; see
    /// [`RemovalStatus::blocks_resolution`].
    fn is_stable(&self) -> bool {
        !self.removal_status().blocks_resolution() && !self.is_prerelease()
    }

    /// When this version was published, if the registry exposes it.
    ///
    /// Default `None` — ecosystems without publish metadata (or where
    /// fetching it would add a network round trip) degrade to pre-feature
    /// behavior: no freshness signal shown, no error, no change in ranking.
    fn published_at(&self) -> Option<crate::freshness::PublishTime> {
        None
    }

    /// Why [`Self::published_at`] is `None` for a version whose publish time the registry
    /// does expose but did not deliver this time.
    ///
    /// A caller enforcing a release cooldown must treat such a version as possibly inside it,
    /// unlike one of a registry without publish metadata. Default `None`: nothing was lost.
    fn missing_publish_time(&self) -> Option<MissingPublishTime> {
        None
    }

    /// SPDX license identifier(s) declared for this version, when the registry's
    /// already-fetched version-list response carries them.
    ///
    /// Default: empty slice — the capability gate for ecosystems whose hot-path
    /// version fetch doesn't carry license data (issue #204). `Vec<String>`, never
    /// `Option<String>`, everywhere this is implemented: a package can declare more
    /// than one license (an SPDX `OR`/dual-license split reported as discrete
    /// identifiers by the registry), and a single shape avoids an `Option` vs `Vec`
    /// split across ecosystems (spec 010 plan.md's "License shape" decision). An
    /// empty slice means "unknown/not reported", never "explicitly no license".
    fn license(&self) -> &[String] {
        &[]
    }
}

/// Finds the latest stable version from a list of versions.
///
/// Returns the first version that is:
/// - Not hard-yanked ([`RemovalStatus::Yanked`]) — an
///   [`AdvisoryDeprecated`](RemovalStatus::AdvisoryDeprecated) version still counts as
///   stable, since it remains fully resolvable
/// - Not a pre-release (alpha, beta, rc, etc.)
///
/// Assumes versions are sorted newest-first (as returned by registries).
///
/// # Examples
///
/// ```
/// use deps_core::registry::{RemovalStatus, Version, find_latest_stable};
/// use deps_core::ConcreteVersion;
///
/// struct MyVersion { version: ConcreteVersion, yanked: bool }
///
/// impl Version for MyVersion {
///     fn version_string(&self) -> &ConcreteVersion { &self.version }
///     fn removal_status(&self) -> RemovalStatus { RemovalStatus::from_yanked(self.yanked) }
/// }
///
/// let versions: Vec<Box<dyn Version>> = vec![
///     Box::new(MyVersion { version: "2.0.0-alpha.1".into(), yanked: false }),
///     Box::new(MyVersion { version: "1.5.0".into(), yanked: true }),
///     Box::new(MyVersion { version: "1.4.0".into(), yanked: false }),
/// ];
///
/// let latest = find_latest_stable(&versions);
/// assert_eq!(latest.map(|v| v.version_string().as_str()), Some("1.4.0"));
/// ```
pub fn find_latest_stable(versions: &[Box<dyn Version>]) -> Option<&dyn Version> {
    versions.iter().find(|v| v.is_stable()).map(|v| v.as_ref())
}

/// Whether `req` is a wildcard/empty requirement (`""` or `"*"`, ignoring surrounding
/// whitespace) rather than a concrete version constraint.
///
/// A wildcard requirement turns [`get_latest_matching`](Registry::get_latest_matching) and
/// [`select_latest_matching`](Registry::select_latest_matching) into an *existence* check
/// ("does this package exist / what is its newest version for display purposes") instead of
/// an upgrade recommendation — see [`select_latest_for_existence`], which callers must gate
/// on this function before use.
///
/// # Examples
///
/// ```
/// use deps_core::{VersionReq, is_existence_wildcard};
///
/// assert!(is_existence_wildcard(&VersionReq::new("*")));
/// assert!(is_existence_wildcard(&VersionReq::new("")));
/// assert!(!is_existence_wildcard(&VersionReq::new("^1.2")));
/// ```
#[must_use]
pub fn is_existence_wildcard(req: &crate::VersionReq) -> bool {
    is_existence_wildcard_str(req.as_str())
}

/// [`is_existence_wildcard`] for a raw `&str`, without allocating a [`VersionReq`] wrapper.
///
/// Exists for callers that hold a version requirement as `&str` rather than a `VersionReq`
/// (e.g. an inherent method taking `req_str: &str` for its own parsing needs) — going through
/// [`is_existence_wildcard`] there would allocate a `String` via `VersionReq::new` on every
/// call just to check it.
///
/// # Examples
///
/// ```
/// use deps_core::registry::is_existence_wildcard_str;
///
/// assert!(is_existence_wildcard_str("*"));
/// assert!(is_existence_wildcard_str(""));
/// assert!(!is_existence_wildcard_str("^1.2"));
/// ```
#[must_use]
pub fn is_existence_wildcard_str(req: &str) -> bool {
    matches!(req.trim(), "" | "*")
}

/// Builds the canonical existence-check requirement (`"*"`) [`is_existence_wildcard`] recognizes.
///
/// [`Registry::select_latest_matching`] callers pass this when they want "the newest version
/// for display purposes" rather than an upgrade recommendation against a real constraint.
/// Centralizes what was three independent `VersionReq::new("*")` call sites (hover, version
/// completion, code-action quick-fixes) all constructing the identical value for the
/// identical purpose.
///
/// # Examples
///
/// ```
/// use deps_core::{existence_wildcard_req, is_existence_wildcard};
///
/// assert!(is_existence_wildcard(&existence_wildcard_req()));
/// ```
#[must_use]
pub fn existence_wildcard_req() -> crate::VersionReq {
    crate::VersionReq::new("*")
}

/// Index of the version an *existence* check should report as "latest", ignoring `req`
/// entirely.
///
/// This is the shared 3-rung fallback ladder used under a wildcard/empty requirement, where
/// every version satisfies by definition and the question is only which one to prefer for
/// display:
///
/// 1. The newest version that is neither flagged
///    ([`RemovalStatus::is_flagged`]) nor a pre-release ([`Version::is_prerelease`]).
/// 2. Else, the newest version that does not block resolution
///    ([`RemovalStatus::blocks_resolution`]) — an `AdvisoryDeprecated` version counts here.
/// 3. Else, index `0` unconditionally — the newest version overall, however it is flagged.
///    A yanked-or-prerelease-only package still exists; this rung is what turns that case
///    into "here is its newest version" instead of a false "Unknown package" (#347, #364).
///
/// `versions` must be sorted newest-first, as returned by [`Registry::get_versions`]. Returns
/// `None` only when `versions` is empty.
///
/// # Requirement-blindness is deliberate and dangerous
///
/// This function takes no `req` parameter and does not check whether the caller is under a
/// wildcard requirement — it always returns rung 3 as a last resort, regardless of what a
/// concrete requirement might demand. It is **only correct once the caller has already
/// confirmed the requirement is a wildcard** via [`is_existence_wildcard`]. Calling it
/// ungated — e.g. under a concrete `^1.2` requirement — can return a version that does not
/// satisfy that requirement at all, silently corrupting upgrade resolution.
///
/// # Examples
///
/// ```
/// use deps_core::registry::{RemovalStatus, Version, select_latest_for_existence};
/// use deps_core::ConcreteVersion;
///
/// struct MyVersion { version: ConcreteVersion, status: RemovalStatus, prerelease: bool }
///
/// impl Version for MyVersion {
///     fn version_string(&self) -> &ConcreteVersion { &self.version }
///     fn removal_status(&self) -> RemovalStatus { self.status }
///     fn is_prerelease(&self) -> bool { self.prerelease }
/// }
///
/// // Newest version is yanked; rung 3 still returns it rather than `None`.
/// let versions = vec![
///     MyVersion { version: "2.0.0".into(), status: RemovalStatus::Yanked, prerelease: false },
///     MyVersion { version: "1.5.0".into(), status: RemovalStatus::Yanked, prerelease: false },
/// ];
///
/// let idx = select_latest_for_existence(&versions, |v| v as &dyn Version);
/// assert_eq!(idx, Some(0));
///
/// assert_eq!(select_latest_for_existence::<MyVersion>(&[], |v| v as &dyn Version), None);
/// ```
#[must_use]
pub fn select_latest_for_existence<T>(
    versions: &[T],
    as_version: impl Fn(&T) -> &dyn Version,
) -> Option<usize> {
    if versions.is_empty() {
        return None;
    }
    Some(
        versions
            .iter()
            .position(|v| {
                let v = as_version(v);
                !v.removal_status().is_flagged() && !v.is_prerelease()
            })
            .or_else(|| {
                versions
                    .iter()
                    .position(|v| !as_version(v).removal_status().blocks_resolution())
            })
            .unwrap_or(0),
    )
}

/// Package metadata trait.
///
/// Used for completion items and hover documentation.
pub trait Metadata: Send + Sync + MetadataAny {
    /// The package name as the *registry* reports it.
    ///
    /// This is the identifier the registry displays and that completion
    /// pastes into a manifest. It is not guaranteed byte-identical to the
    /// manifest-declared [`Dependency::name`](crate::ecosystem::Dependency::name)
    /// for the same package: casing may differ (NuGet, Composer, Swift), and
    /// for Maven/Gradle it is a `"group:artifact"` value synthesized from two
    /// separate response fields. Do not compare it to a manifest name
    /// without going through
    /// [`NormalizeName::normalize_package_name`](crate::lsp_helpers::NormalizeName::normalize_package_name).
    fn name(&self) -> &crate::PackageName;

    /// Short description (optional).
    fn description(&self) -> Option<&str>;

    /// Repository URL (optional).
    fn repository(&self) -> Option<&str>;

    /// Documentation URL (optional).
    fn documentation(&self) -> Option<&str>;

    /// Latest stable version.
    fn latest_version(&self) -> &ConcreteVersion;
}

/// The error for a dependency whose `AlternateRegistry` index has no registered client.
///
/// Every routing registry answers this way instead of falling back to the public registry,
/// which would send a private package name there.
///
/// # Examples
///
/// ```
/// use deps_core::PackageName;
/// use deps_core::registry::alternate_not_registered;
///
/// let error = alternate_not_registered(&PackageName::new("internal"));
/// assert!(error.is_not_found());
/// ```
#[must_use]
pub fn alternate_not_registered(name: &PackageName) -> DepsError {
    DepsError::not_found_locally(name.as_str(), "alternate registry (not registered)")
}

/// Shared capacity ceiling for a per-ecosystem alternate-registry client map.
///
/// Reached via each ecosystem's own `register_alternate` (`Cargo`, `npm`, `PyPI`, `NuGet`,
/// `Go`, #976). Once reached, a not-yet-registered key is refused rather than evicting an
/// existing, possibly still-in-use, client.
pub const MAX_ALTERNATE_REGISTRIES: usize = 256;

/// How a [`register_capped`]/[`register_capped_with_occupied`] key must be rendered in the
/// cap-reached log line (#969 S3).
///
/// A URL-shaped key is redacted via [`crate::redact::RedactedUrl`]; an already-opaque
/// token (e.g. a [`hash_routing_key`] digest) is logged verbatim, since `RedactedUrl`'s
/// Maven-coordinate/REST-path false-positive scan would otherwise collapse every such key —
/// which is exactly one colon plus a hex digest, the shape that scan is designed to catch —
/// to an identical, information-free `"<prefix>:***"`, destroying the very correlation handle
/// the log line exists to provide. A closed, two-variant choice rather than an open `Display`
/// bypass: a call site declares which shape its key is, but cannot smuggle an unredacted URL
/// through under the `Opaque` label by accident in the type system's own vocabulary — though
/// nothing stops a caller from mislabeling one at the value level, so get this right: labeling
/// a URL-shaped key `Opaque` leaks any query-string credential it carries (the dangerous
/// direction); labeling an opaque token `Url` only over-redacts a value that had no secret to
/// begin with (the safe direction).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyShape {
    /// Redact via [`crate::redact::RedactedUrl`] before logging.
    Url,
    /// Log verbatim — this value is known to never carry a credential (e.g. a
    /// [`hash_routing_key`] digest, or another fixed, non-URL literal).
    Opaque,
}

/// Outcome of a [`register_capped`]/[`register_capped_with_occupied`] call.
///
/// `#[non_exhaustive]`: this is a result-shaped enum (introduced in #1218), and a distinct
/// outcome for a new capacity-related edge case is a realistic future addition — e.g.
/// distinguishing an eviction from a refusal, should this map ever gain eviction. No
/// consumer outside this workspace depends on it yet, making now the cheapest point to
/// mark it non-exhaustive; doing so later, once external crates match on it, would itself
/// be a breaking change (part of #1226).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapResult {
    /// `make()` ran and its value was inserted (the `Vacant`, under-capacity arm).
    Inserted,
    /// `key` was already registered; the existing value stuck (`on_occupied` ran, if any).
    AlreadyPresent,
    /// `key` was absent but the map was at [`MAX_ALTERNATE_REGISTRIES`]; nothing was
    /// inserted and a cap-reached `warn!` was emitted.
    RefusedAtCapacity,
}

/// Registers `key` in a capacity-bounded alternate-client map, refusing (never evicting)
/// once full.
///
/// A no-op when `key` is already registered — the first successful registration for a given
/// key sticks. A no-op, with a `tracing::warn!`, once [`MAX_ALTERNATE_REGISTRIES`] is reached
/// and `key` is not already present.
///
/// Reads `map.len()` **before** calling `entry()`: `DashMap::len` read-locks every shard,
/// while `entry()` holds a write guard on one — checking capacity from inside the `Vacant`
/// arm would self-deadlock on that shard.
///
/// `ecosystem` names the caller in the cap-reached log line.
/// `key_shape` picks how `key` is rendered in that same line — see [`KeyShape`].
///
/// Returns [`CapResult::Inserted`] when `make()` was inserted, [`CapResult::AlreadyPresent`]
/// when `key` was already occupied, or [`CapResult::RefusedAtCapacity`] when the map was at
/// capacity.
///
/// # Examples
///
/// ```
/// use dashmap::DashMap;
/// use deps_core::EcosystemId;
/// use deps_core::registry::{CapResult, KeyShape, register_capped};
///
/// let map: DashMap<String, u32> = DashMap::new();
/// assert_eq!(
///     register_capped(&map, "a".to_string(), EcosystemId::Cargo, KeyShape::Opaque, || 1),
///     CapResult::Inserted
/// );
/// assert_eq!(
///     register_capped(&map, "a".to_string(), EcosystemId::Cargo, KeyShape::Opaque, || 2),
///     CapResult::AlreadyPresent
/// );
/// assert_eq!(*map.get("a").unwrap(), 1);
/// ```
pub fn register_capped<K, V>(
    map: &DashMap<K, V>,
    key: K,
    ecosystem: EcosystemId,
    key_shape: KeyShape,
    make: impl FnOnce() -> V,
) -> CapResult
where
    K: Eq + Hash + AsRef<str>,
{
    register_capped_with_occupied(map, key, ecosystem, key_shape, make, |_| {})
}

/// [`register_capped`], plus an `on_occupied` callback for an already-registered key.
///
/// Lets an ecosystem still act on that key — folding a re-registration's trust tier
/// (`deps-cargo`) or rebuilding a client whose credential digest changed (`deps-nuget`).
///
/// `on_occupied` runs instead of `make`/the capacity check, never gated by
/// [`MAX_ALTERNATE_REGISTRIES`] — replacing an already-occupied slot does not grow the map,
/// so gating it would strand a legitimate in-place update (e.g. a rotated credential) once
/// the cap is hit for unrelated keys.
///
/// Returns [`CapResult::Inserted`] when `make()` was inserted (the `Vacant` arm),
/// [`CapResult::AlreadyPresent`] or [`CapResult::RefusedAtCapacity`] otherwise —
/// `on_occupied` signals its own outcome (e.g. via `tracing::warn!`) rather than through this
/// return value.
///
/// # Examples
///
/// ```
/// use dashmap::DashMap;
/// use deps_core::EcosystemId;
/// use deps_core::registry::{CapResult, KeyShape, register_capped_with_occupied};
///
/// let map: DashMap<String, u32> = DashMap::new();
/// register_capped_with_occupied(
///     &map,
///     "a".to_string(),
///     EcosystemId::Cargo,
///     KeyShape::Opaque,
///     || 1,
///     |_| {},
/// );
/// let outcome = register_capped_with_occupied(
///     &map,
///     "a".to_string(),
///     EcosystemId::Cargo,
///     KeyShape::Opaque,
///     || 1,
///     |v| *v += 10,
/// );
/// assert_eq!(outcome, CapResult::AlreadyPresent);
/// assert_eq!(*map.get("a").unwrap(), 11);
/// ```
pub fn register_capped_with_occupied<K, V>(
    map: &DashMap<K, V>,
    key: K,
    ecosystem: EcosystemId,
    key_shape: KeyShape,
    make: impl FnOnce() -> V,
    on_occupied: impl FnOnce(&mut V),
) -> CapResult
where
    K: Eq + Hash + AsRef<str>,
{
    let at_capacity = map.len() >= MAX_ALTERNATE_REGISTRIES;

    match map.entry(key) {
        Entry::Occupied(mut slot) => {
            on_occupied(slot.get_mut());
            CapResult::AlreadyPresent
        }
        Entry::Vacant(slot) => {
            if at_capacity {
                // `slot.key()` reads the key back out of the entry rather than requiring a
                // borrow held across the `entry()` call above, so the (possibly allocating)
                // redaction work below stays entirely off the far more common
                // successful-registration path.
                let key_ref = slot.key().as_ref();
                let rendered_key = match key_shape {
                    KeyShape::Url => crate::redact::RedactedUrl::new(key_ref).into_inner(),
                    KeyShape::Opaque => key_ref.to_string(),
                };
                tracing::warn!(
                    key = %rendered_key,
                    cap = MAX_ALTERNATE_REGISTRIES,
                    %ecosystem,
                    "{ecosystem} alternate registry cap reached; not registering a new entry"
                );
                return CapResult::RefusedAtCapacity;
            }
            slot.insert(make());
            CapResult::Inserted
        }
    }
}

#[cfg(test)]
mod tests {
    /// The cutoff leaves the caller's timeout some room for every accepted length.
    #[test]
    fn lookup_cutoff_is_before_the_timeout_for_every_accepted_length() {
        for secs in FetchTimeout::MIN.as_secs()..=FetchTimeout::MAX.as_secs() {
            let deadline = FetchDeadline::starting_now(FetchTimeout::try_from_secs(secs).unwrap());
            let end = deadline.start + deadline.timeout.as_duration();
            assert!(deadline.lookup_cutoff() < end, "{secs}s");
            assert!(deadline.lookup_cutoff() > deadline.start, "{secs}s");
        }
    }

    use std::assert_matches;

    use super::*;

    use crate::test_util::MockVersion;

    #[test]
    fn replacement_name_rejects_blank_and_unsafe_text() {
        assert_eq!(
            ReplacementName::parse("\tvendor/pkg\n").map(|n| n.to_string()),
            Some("vendor/pkg".to_owned())
        );
        for rejected in ["", "  ", "a b", "a\u{0}b", "a\nb"] {
            assert_eq!(ReplacementName::parse(rejected), None, "{rejected:?}");
        }
    }

    fn http_404() -> DepsError {
        DepsError::HttpStatus {
            url: "https://r.example/pkg".into(),
            status: 404,
        }
    }

    #[test]
    fn not_found_or_maps_a_received_status_to_an_endpoint_origin() {
        let mapped = not_found_or(http_404(), "pkg", "npm", &[]);
        assert_matches!(mapped, DepsError::PackageNotFound { .. });
        assert_eq!(mapped.origin(), ErrorOrigin::Endpoint);
    }

    #[test]
    fn not_found_or_extra_status_is_an_endpoint_origin() {
        let gone = DepsError::HttpStatus {
            url: "https://r.example/pkg".into(),
            status: 410,
        };
        let mapped = not_found_or(gone, "pkg", "go", &[410]);
        assert_eq!(mapped.origin(), ErrorOrigin::Endpoint);
    }

    #[test]
    fn locally_decided_not_found_is_unattributed() {
        assert_eq!(
            DepsError::not_found_locally("pkg", "npm").origin(),
            ErrorOrigin::Unattributed
        );
        assert_eq!(
            alternate_not_registered(&PackageName::new("pkg")).origin(),
            ErrorOrigin::Unattributed
        );
    }

    #[test]
    fn chain_not_found_starts_unattributed() {
        let chain = ChainNotFound::new();
        assert_eq!(chain.error("p", "npm").origin(), ErrorOrigin::Unattributed);
    }

    #[test]
    fn chain_not_found_remote_miss_then_local_miss_stays_endpoint() {
        let mut chain = ChainNotFound::new();
        chain.record(&not_found_or(http_404(), "p", "npm", &[]));
        chain.record(&DepsError::not_found_locally("p", "npm"));
        assert_eq!(chain.error("p", "npm").origin(), ErrorOrigin::Endpoint);
    }

    #[test]
    fn chain_not_found_answered_empty_is_endpoint() {
        let mut chain = ChainNotFound::new();
        chain.record_answered_empty();
        assert_eq!(chain.error("p", "npm").origin(), ErrorOrigin::Endpoint);
    }

    #[test]
    fn chain_not_found_all_local_misses_stay_unattributed() {
        let mut chain = ChainNotFound::new();
        chain.record(&DepsError::not_found_locally("p", "npm"));
        chain.record(&DepsError::not_found_locally("p", "npm"));
        assert_eq!(chain.error("p", "npm").origin(), ErrorOrigin::Unattributed);
    }

    #[test]
    fn error_origin_merge_lets_endpoint_win() {
        use ErrorOrigin::{Endpoint, Unattributed};
        assert_eq!(Unattributed.merge(Unattributed), Unattributed);
        assert_eq!(Unattributed.merge(Endpoint), Endpoint);
        assert_eq!(Endpoint.merge(Unattributed), Endpoint);
        assert_eq!(Endpoint.merge(Endpoint), Endpoint);
    }

    /// A [`Registry`] whose `search_raw` records whether it was called, for
    /// [`dyn_registry_search_rejects_credential_bearing_query_before_calling_search_raw`]
    /// (#1215) — mirrors `conformance.rs`'s `AlwaysHasResultsRegistry::search_was_called`.
    struct ProbeRegistry {
        search_raw_called: std::sync::atomic::AtomicBool,
    }

    impl ProbeRegistry {
        fn new() -> Self {
            Self {
                search_raw_called: std::sync::atomic::AtomicBool::new(false),
            }
        }

        fn search_raw_was_called(&self) -> bool {
            self.search_raw_called
                .load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Registry for ProbeRegistry {
        fn get_versions<'a>(
            &'a self,
            _name: &'a PackageName,
        ) -> BoxFuture<'a, Result<Vec<Box<dyn Version>>>> {
            Box::pin(async move { Ok(vec![]) })
        }

        fn get_latest_matching<'a>(
            &'a self,
            _name: &'a PackageName,
            _req: &'a VersionReq,
            _selection_context: &'a crate::SelectionContext,
        ) -> BoxFuture<'a, Result<Option<Box<dyn Version>>>> {
            Box::pin(async move { Ok(None) })
        }

        fn search_raw<'a>(
            &'a self,
            _query: &'a str,
            _limit: usize,
        ) -> BoxFuture<'a, Result<Vec<Box<dyn Metadata>>>> {
            self.search_raw_called
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                let metadata = crate::test_util::MockMetadata::new("probe", "1.0.0");
                Ok(vec![Box::new(metadata) as Box<dyn Metadata>])
            })
        }
    }

    async fn admitted(query: &str) -> crate::search_gate::PublicQuery {
        crate::search_gate::SearchGate::unrestricted()
            .admit(query)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn dyn_registry_search_rejects_credential_bearing_query_before_calling_search_raw() {
        let probe = ProbeRegistry::new();
        let registry: &dyn Registry = &probe;

        let query = admitted("user:hunter2@registry.example").await;
        let results = registry.search(&query, 10).await.unwrap();

        assert!(
            results.is_empty(),
            "a credential-shaped query must return no results"
        );
        assert!(
            !probe.search_raw_was_called(),
            "a credential-shaped query must be rejected before ever calling `search_raw` \
             (issue #1215) — redacting the value and searching anyway, then dropping the \
             result, would still satisfy the empty-result assertion above but fail this one"
        );
    }

    #[tokio::test]
    async fn dyn_registry_search_delegates_to_search_raw_for_a_safe_query() {
        let probe = ProbeRegistry::new();
        let registry: &dyn Registry = &probe;

        let results = registry.search(&admitted("serde").await, 10).await.unwrap();

        assert!(
            !results.is_empty(),
            "a safe query must reach `search_raw` and return its result"
        );
        assert!(probe.search_raw_was_called());
    }

    #[test]
    fn test_version_default_features() {
        let version = MockVersion::new("1.0.0").yanked(false);

        assert_eq!(version.features(), Vec::<String>::new());
    }

    #[test]
    fn test_version_trait_object() {
        let version = MockVersion::new("1.2.3").yanked(false);

        let boxed: Box<dyn Version> = Box::new(version);
        assert_eq!(boxed.version_string().as_str(), "1.2.3");
        assert!(!boxed.removal_status().blocks_resolution());
    }

    #[test]
    fn test_version_downcast() {
        let version = MockVersion::new("1.0.0").yanked(true);

        let boxed: Box<dyn Version> = Box::new(version);
        let any = VersionAny::as_any(&*boxed);

        assert!(any.is::<MockVersion>());
    }

    struct MockMetadata {
        name: crate::PackageName,
        latest: ConcreteVersion,
    }

    impl Metadata for MockMetadata {
        fn name(&self) -> &crate::PackageName {
            &self.name
        }

        fn description(&self) -> Option<&str> {
            None
        }

        fn repository(&self) -> Option<&str> {
            None
        }

        fn documentation(&self) -> Option<&str> {
            None
        }

        fn latest_version(&self) -> &ConcreteVersion {
            &self.latest
        }
    }

    #[test]
    fn test_metadata_trait_object() {
        let metadata = MockMetadata {
            name: crate::PackageName::new("test-package"),
            latest: "2.0.0".into(),
        };

        let boxed: Box<dyn Metadata> = Box::new(metadata);
        assert_eq!(boxed.name(), "test-package");
        assert_eq!(boxed.latest_version().as_str(), "2.0.0");
        assert!(boxed.description().is_none());
        assert!(boxed.repository().is_none());
        assert!(boxed.documentation().is_none());
    }

    #[test]
    fn test_metadata_with_full_info() {
        struct FullMetadata {
            name: crate::PackageName,
            desc: String,
            repo: String,
            docs: String,
            latest: ConcreteVersion,
        }

        impl Metadata for FullMetadata {
            fn name(&self) -> &crate::PackageName {
                &self.name
            }
            fn description(&self) -> Option<&str> {
                Some(&self.desc)
            }
            fn repository(&self) -> Option<&str> {
                Some(&self.repo)
            }
            fn documentation(&self) -> Option<&str> {
                Some(&self.docs)
            }
            fn latest_version(&self) -> &ConcreteVersion {
                &self.latest
            }
        }

        let meta = FullMetadata {
            name: crate::PackageName::new("serde"),
            desc: "Serialization framework".into(),
            repo: "https://github.com/serde-rs/serde".into(),
            docs: "https://docs.rs/serde".into(),
            latest: "1.0.214".into(),
        };

        assert_eq!(meta.description(), Some("Serialization framework"));
        assert_eq!(meta.repository(), Some("https://github.com/serde-rs/serde"));
        assert_eq!(meta.documentation(), Some("https://docs.rs/serde"));
    }

    #[test]
    fn test_is_prerelease_alpha() {
        let version = MockVersion::new("4.0.0-alpha.13").yanked(false);
        assert!(version.is_prerelease());
    }

    #[test]
    fn test_is_prerelease_beta() {
        let version = MockVersion::new("2.0.0-beta.1").yanked(false);
        assert!(version.is_prerelease());
    }

    #[test]
    fn test_is_prerelease_rc() {
        let version = MockVersion::new("1.5.0-rc.2").yanked(false);
        assert!(version.is_prerelease());
    }

    #[test]
    fn test_is_prerelease_dev() {
        let version = MockVersion::new("3.0.0-dev").yanked(false);
        assert!(version.is_prerelease());
    }

    #[test]
    fn test_is_prerelease_canary() {
        let version = MockVersion::new("5.0.0-canary").yanked(false);
        assert!(version.is_prerelease());
    }

    #[test]
    fn test_is_prerelease_nightly() {
        let version = MockVersion::new("6.0.0-nightly").yanked(false);
        assert!(version.is_prerelease());
    }

    #[test]
    fn test_is_not_prerelease_stable() {
        let version = MockVersion::new("1.2.3").yanked(false);
        assert!(!version.is_prerelease());
    }

    #[test]
    fn test_is_not_prerelease_patch() {
        let version = MockVersion::new("1.0.214").yanked(false);
        assert!(!version.is_prerelease());
    }

    #[test]
    fn test_is_stable_true() {
        let version = MockVersion::new("1.0.0").yanked(false);
        assert!(version.is_stable());
    }

    #[test]
    fn test_is_stable_false_yanked() {
        let version = MockVersion::new("1.0.0").yanked(true);
        assert!(!version.is_stable());
    }

    #[test]
    fn test_is_stable_false_prerelease() {
        let version = MockVersion::new("1.0.0-alpha.1").yanked(false);
        assert!(!version.is_stable());
    }

    #[test]
    fn test_find_latest_stable_skips_prerelease() {
        let versions: Vec<Box<dyn Version>> = vec![
            Box::new(MockVersion::new("2.0.0-alpha.1").yanked(false)),
            Box::new(MockVersion::new("1.5.0").yanked(false)),
        ];
        let latest = super::find_latest_stable(&versions);
        assert_eq!(latest.map(|v| v.version_string().as_str()), Some("1.5.0"));
    }

    #[test]
    fn test_find_latest_stable_skips_yanked() {
        let versions: Vec<Box<dyn Version>> = vec![
            Box::new(MockVersion::new("2.0.0").yanked(true)),
            Box::new(MockVersion::new("1.5.0").yanked(false)),
        ];
        let latest = super::find_latest_stable(&versions);
        assert_eq!(latest.map(|v| v.version_string().as_str()), Some("1.5.0"));
    }

    #[test]
    fn test_find_latest_stable_returns_first_stable() {
        let versions: Vec<Box<dyn Version>> = vec![
            Box::new(MockVersion::new("3.0.0-beta.1").yanked(false)),
            Box::new(MockVersion::new("2.0.0").yanked(true)),
            Box::new(MockVersion::new("1.5.0").yanked(false)),
            Box::new(MockVersion::new("1.4.0").yanked(false)),
        ];
        let latest = super::find_latest_stable(&versions);
        assert_eq!(latest.map(|v| v.version_string().as_str()), Some("1.5.0"));
    }

    #[test]
    fn test_find_latest_stable_empty_list() {
        let versions: Vec<Box<dyn Version>> = vec![];
        let latest = super::find_latest_stable(&versions);
        assert!(latest.is_none());
    }

    #[test]
    fn test_find_latest_stable_no_stable_versions() {
        let versions: Vec<Box<dyn Version>> = vec![
            Box::new(MockVersion::new("2.0.0-alpha.1").yanked(false)),
            Box::new(MockVersion::new("1.0.0").yanked(true)),
        ];
        let latest = super::find_latest_stable(&versions);
        assert!(latest.is_none());
    }

    struct StatusVersion {
        version: ConcreteVersion,
        status: RemovalStatus,
    }

    impl Version for StatusVersion {
        fn version_string(&self) -> &ConcreteVersion {
            &self.version
        }

        fn removal_status(&self) -> RemovalStatus {
            self.status
        }
    }

    #[test]
    fn test_is_stable_true_for_advisory_deprecated() {
        let version = StatusVersion {
            version: "1.0.0".into(),
            status: RemovalStatus::AdvisoryDeprecated,
        };
        assert!(version.is_stable());
    }

    #[test]
    fn test_is_stable_false_for_yanked() {
        let version = StatusVersion {
            version: "1.0.0".into(),
            status: RemovalStatus::Yanked,
        };
        assert!(!version.is_stable());
    }

    #[test]
    fn test_removal_status_blocks_resolution() {
        assert!(!RemovalStatus::Available.blocks_resolution());
        assert!(!RemovalStatus::AdvisoryDeprecated.blocks_resolution());
        assert!(RemovalStatus::Yanked.blocks_resolution());
    }

    #[test]
    fn test_removal_status_is_flagged() {
        assert!(!RemovalStatus::Available.is_flagged());
        assert!(RemovalStatus::AdvisoryDeprecated.is_flagged());
        assert!(RemovalStatus::Yanked.is_flagged());
    }

    #[test]
    fn test_removal_status_from_yanked() {
        assert_eq!(RemovalStatus::from_yanked(true), RemovalStatus::Yanked);
        assert_eq!(RemovalStatus::from_yanked(false), RemovalStatus::Available);
    }

    #[test]
    fn test_removal_status_from_advisory() {
        assert_eq!(
            RemovalStatus::from_advisory(true),
            RemovalStatus::AdvisoryDeprecated
        );
        assert_eq!(
            RemovalStatus::from_advisory(false),
            RemovalStatus::Available
        );
    }

    #[test]
    fn test_hash_routing_key_format() {
        let key = hash_routing_key("pypi-chain", ["https://example.test/simple/"].into_iter());
        assert!(key.starts_with("pypi-chain:"));
        assert_eq!(key.len(), "pypi-chain:".len() + 16);
    }

    #[test]
    fn test_hash_routing_key_deterministic() {
        let parts = || ["https://a.test/", "https://b.test/", "true"].into_iter();
        assert_eq!(
            hash_routing_key("go-proxy", parts()),
            hash_routing_key("go-proxy", parts())
        );
    }

    #[test]
    fn test_hash_routing_key_distinguishes_prefix() {
        let parts = || ["same"].into_iter();
        assert_ne!(
            hash_routing_key("pypi-chain", parts()),
            hash_routing_key("nuget-chain", parts())
        );
    }

    #[test]
    fn test_hash_routing_key_distinguishes_parts() {
        assert_ne!(
            hash_routing_key("chain", ["a", "b"].into_iter()),
            hash_routing_key("chain", ["a", "c"].into_iter())
        );
    }

    /// Hop order is part of chain identity (spec 034's fallback order, PyPI's FR-005
    /// primary-before-extras order, NuGet's declaration order all rely on this) — the same
    /// set of parts in a different order must not collide.
    #[test]
    fn test_hash_routing_key_order_sensitive() {
        assert_ne!(
            hash_routing_key("chain", ["a", "b", "c"].into_iter()),
            hash_routing_key("chain", ["c", "b", "a"].into_iter())
        );
    }

    /// Documents that credential exclusion is a caller obligation, not something
    /// `hash_routing_key` enforces: two calls that differ only in a credential-shaped extra
    /// part produce different keys, so a caller who mistakenly includes one breaks the
    /// rotation-stability invariant this function's doc warns about.
    #[test]
    fn test_hash_routing_key_only_hashes_what_callers_pass() {
        let identity_only =
            hash_routing_key("nuget-chain", ["https://feed.test/", "corp"].into_iter());
        let with_credential_included = hash_routing_key(
            "nuget-chain",
            ["https://feed.test/", "corp", "hunter2"].into_iter(),
        );
        assert_ne!(identity_only, with_credential_included);
    }

    /// #969 S1: a `KeyShape::Url` key must be redacted before it reaches the cap-reached log
    /// line — the query-string credential must never appear, but the non-secret host must.
    #[cfg(feature = "test-util")]
    #[test]
    fn test_register_capped_url_shape_redacts_credential_on_cap_reached() {
        let map: DashMap<String, usize> = DashMap::new();
        for i in 0..MAX_ALTERNATE_REGISTRIES {
            assert_eq!(
                register_capped(
                    &map,
                    format!("https://index{i}.example"),
                    EcosystemId::Cargo,
                    KeyShape::Url,
                    || i,
                ),
                CapResult::Inserted
            );
        }

        let log = crate::test_util::capture_tracing_output(|| {
            register_capped(
                &map,
                "https://overflow.example/?api_key=SUPERSECRET_TOKEN".to_string(),
                EcosystemId::Cargo,
                KeyShape::Url,
                || 0,
            );
        });

        assert!(
            log.contains("cargo alternate registry cap reached"),
            "log: {log}"
        );
        assert!(!log.contains("SUPERSECRET_TOKEN"), "log: {log}");
        assert!(log.contains("overflow.example"), "log: {log}");
    }

    /// #969 S3: a `KeyShape::Opaque` key (e.g. a [`hash_routing_key`] digest) must survive
    /// the cap-reached log line intact — `RedactedUrl`'s Maven-coordinate false-positive scan
    /// would otherwise collapse a `"<prefix>:<hex>"` shape to an information-free
    /// `"<prefix>:***"`, destroying the correlation handle to other diagnostics about the
    /// same chain.
    #[cfg(feature = "test-util")]
    #[test]
    fn test_register_capped_opaque_shape_is_not_redacted_on_cap_reached() {
        let map: DashMap<String, usize> = DashMap::new();
        for i in 0..MAX_ALTERNATE_REGISTRIES {
            let key = hash_routing_key("test-chain", std::iter::once(i.to_string().as_str()));
            assert_eq!(
                register_capped(&map, key, EcosystemId::Cargo, KeyShape::Opaque, || i),
                CapResult::Inserted
            );
        }

        let overflow_key = hash_routing_key("test-chain", std::iter::once("overflow"));
        let log = crate::test_util::capture_tracing_output(|| {
            register_capped(
                &map,
                overflow_key.clone(),
                EcosystemId::Cargo,
                KeyShape::Opaque,
                || 0,
            );
        });

        assert!(
            log.contains("cargo alternate registry cap reached"),
            "log: {log}"
        );
        assert!(
            log.contains(&overflow_key),
            "opaque key must not be redacted: {log}"
        );
        assert!(
            !log.contains("***"),
            "opaque key must not collapse to '***': {log}"
        );
    }
}
