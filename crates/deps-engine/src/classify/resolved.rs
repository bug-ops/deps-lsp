//! Lock-file and in-use dependency version resolution.

use deps_core::BuildVariant;
use deps_core::CachedVersionsMap;
use deps_core::ConcreteVersion;
use deps_core::Ecosystem;
use deps_core::ImporterPath;
use deps_core::NormalizedName;
use deps_core::PackageKey;
use deps_core::PackageVersions;
use deps_core::ResolvedCandidatesMap;
use deps_core::ResolvedVersionsMap;
use deps_core::VersionReq;
use deps_core::ecosystem::declares_checked_version;
use deps_core::fs_probe::WalkGaps;
use deps_core::lockfile::{LockFileCache, LockFileProvider};
use deps_core::lsp_helpers::PackageNaming;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

/// Builds `normalized_name -> [in_use_version, ...]` (§4.5/§4.6) for every dependency with a known
/// in-use version, for the yanked-check probe in `fetch_latest_versions_parallel`.
///
/// Skips non-registry dependencies (git/path forks, step 0 of `build_scan_targets`'s ladder)
/// so a patched fork is never flagged for a registry version it does not contain, and
/// declarations whose version is not in use ([`declares_checked_version`]), such as a go.mod
/// `require` that a `replace` overrides, so they set no yanked probe or cooldown floor.
///
/// One entry per *occurrence* of a name, not a single collapsed value: the
/// same dependency name can appear more than once in a manifest (the same
/// crate under `[dependencies]`/`[dev-dependencies]` or multiple
/// `[target.'cfg(...)'.dependencies]` blocks — #394). A HashMap keyed by
/// name alone would silently drop all but the last occurrence's in-use
/// version from the yanked probe below.
///
/// # Examples
///
/// ```
/// use deps_core::test_util::{stub_document, stub_parse_result};
/// use deps_core::{ConcreteVersion, NormalizedName};
/// use deps_engine::classify::resolved::collect_in_use_versions;
/// use std::collections::HashMap;
///
/// // A single registry-sourced dependency ("dep-0"), with a lock-file-resolved version.
/// let document = stub_document(stub_parse_result(1));
/// let mut resolved_versions = HashMap::new();
/// resolved_versions.insert(NormalizedName::for_test("dep-0"), ConcreteVersion::from("1.0.0"));
///
/// let in_use = collect_in_use_versions(
///     document.as_ref(),
///     &resolved_versions,
///     &HashMap::new(),
/// );
/// assert_eq!(
///     in_use.get(&NormalizedName::for_test("dep-0")),
///     Some(&vec![ConcreteVersion::from("1.0.0")])
/// );
/// ```
pub fn collect_in_use_versions(
    document: &dyn deps_core::ParsedManifest,
    resolved_versions: &ResolvedVersionsMap,
    resolved_version_candidates: &ResolvedCandidatesMap,
) -> HashMap<NormalizedName, Vec<ConcreteVersion>> {
    let ecosystem = document.ecosystem_id();
    let mut map: HashMap<NormalizedName, Vec<ConcreteVersion>> = HashMap::new();
    let mut memo = deps_core::lsp_helpers::LockSelectionMemo::default();
    document.for_each_formatted_dependency(&mut |bound| {
        let (dep, formatter) = (bound.dependency(), bound.formatter());
        if !declares_checked_version(dep)
            || !formatter.source_is_public_registry_content(&dep.source())
        {
            return;
        }
        let key = PackageKey::new(dep.name(), formatter);
        if let Some(v) = bound.resolve_in_use_versions_memoized(
            &key,
            resolved_versions,
            Some(resolved_version_candidates),
            ecosystem,
            &mut memo,
        ) {
            map.entry(key.normalized().clone())
                .or_default()
                .push(v.into_primary());
        }
    });
    map
}

/// The in-use versions of each build a package is declared in.
pub type BuildsInUse = HashMap<NormalizedName, BTreeMap<BuildVariant, Vec<ConcreteVersion>>>;

/// The versions a manifest uses: per package and, for each build a declaration names
/// ([`RequirementResolution::build_variant`](deps_core::lsp_helpers::RequirementResolution::build_variant)), per build.
///
/// # Examples
///
/// ```
/// use deps_core::test_util::{stub_document, stub_parse_result};
/// use deps_engine::classify::resolved::collect_manifest_in_use;
/// use std::collections::HashMap;
///
/// let document = stub_document(stub_parse_result(1));
///
/// let in_use = collect_manifest_in_use(document.as_ref(), &HashMap::new(), &HashMap::new());
///
/// // The stub ecosystem has no builds.
/// assert!(in_use.builds.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestInUse {
    /// Per package, as [`collect_in_use_versions`] returns it.
    pub packages: HashMap<NormalizedName, Vec<ConcreteVersion>>,
    /// Only the packages with a declaration that names a build.
    pub builds: BuildsInUse,
}

/// The in-use versions a fetch reads: a [`ManifestInUse`], or a plain per-package map, which
/// names no builds.
#[derive(Debug, Clone, Copy)]
pub struct InUseView<'a> {
    pub(crate) packages: &'a HashMap<NormalizedName, Vec<ConcreteVersion>>,
    pub(crate) builds: Option<&'a BuildsInUse>,
}

impl<'a> From<&'a ManifestInUse> for InUseView<'a> {
    fn from(in_use: &'a ManifestInUse) -> Self {
        Self {
            packages: &in_use.packages,
            builds: Some(&in_use.builds),
        }
    }
}

impl<'a> From<&'a HashMap<NormalizedName, Vec<ConcreteVersion>>> for InUseView<'a> {
    fn from(packages: &'a HashMap<NormalizedName, Vec<ConcreteVersion>>) -> Self {
        Self {
            packages,
            builds: None,
        }
    }
}

/// [`collect_in_use_versions`] together with the in-use versions of each declared build.
///
/// A build's versions are those of the declarations that name it. One whose lock entry names
/// another build (a lock file that holds one version for both) counts as declared.
pub fn collect_manifest_in_use(
    document: &dyn deps_core::ParsedManifest,
    resolved_versions: &ResolvedVersionsMap,
    resolved_version_candidates: &ResolvedCandidatesMap,
) -> ManifestInUse {
    let packages =
        collect_in_use_versions(document, resolved_versions, resolved_version_candidates);
    let ecosystem = document.ecosystem_id();
    let mut builds = BuildsInUse::new();
    let mut memo = deps_core::lsp_helpers::LockSelectionMemo::default();
    let unlocked = ResolvedVersionsMap::new();
    document.for_each_formatted_dependency(&mut |bound| {
        let (dep, formatter) = (bound.dependency(), bound.formatter());
        if !declares_checked_version(dep)
            || !formatter.source_is_public_registry_content(&dep.source())
        {
            return;
        }
        let Some(build) = dep
            .version_requirement()
            .and_then(|requirement| formatter.build_variant(requirement.as_str()))
        else {
            return;
        };
        let key = PackageKey::new(dep.name(), formatter);
        let used = bound.resolve_in_use_versions_memoized(
            &key,
            resolved_versions,
            Some(resolved_version_candidates),
            ecosystem,
            &mut memo,
        );
        let used = used.map(deps_core::lsp_helpers::InUseVersions::into_primary);
        let names_another = used.as_ref().is_some_and(|version| {
            formatter
                .build_variant(version.as_str())
                .is_some_and(|other| other != build)
        });
        let used = if names_another {
            bound
                .resolve_in_use_versions(&key, &unlocked, None, ecosystem)
                .map(deps_core::lsp_helpers::InUseVersions::into_primary)
        } else {
            used
        };
        builds
            .entry(key.normalized().clone())
            .or_default()
            .entry(build)
            .or_default()
            .extend(used);
    });
    ManifestInUse { packages, builds }
}

/// Builds `normalized_name -> [version_requirement, ...]` for every dependency in `pr`, one
/// entry per occurrence across every spelling of the name — the shape `DependencyDiff::compute`
/// needs.
///
/// A single value per name would silently collapse a duplicate name to its last occurrence,
/// losing any edit made to an earlier one (#394). Keying by the normalized name makes a
/// pure spelling change (`Django` -> `django`) compare equal, and deleting one of two
/// spellings change the survivor's list.
///
/// Occurrence order is whatever `pr.dependencies()` returns, which for
/// `deps-cargo` is *not* document order for multiple `[target.*]` blocks
/// (see `DependencyDiff::compute`'s doc). A consequence worth knowing: if
/// an edit only renames a `[target.'cfg(...)'.dependencies]` expression
/// (no version change), that occurrence can sort into a different position
/// in the new `Vec` than the old one, so `old.get(name) != new.get(name)`
/// trips even though every individual version requirement is unchanged —
/// a spurious but harmless `version_changed` (one extra registry
/// refetch/OSV rescan for that name, never a missed or misattributed one).
///
/// # Examples
///
/// ```
/// use deps_core::NormalizedName;
/// use deps_core::test_util::{StubFormatter, stub_parse_result_with_dependencies};
/// use deps_engine::classify::resolved::dependency_version_map;
///
/// let parsed = stub_parse_result_with_dependencies(2);
/// let map = dependency_version_map(parsed.as_ref(), &StubFormatter::new());
///
/// assert_eq!(map.len(), 2);
/// assert_eq!(map.get(&NormalizedName::for_test("dep-0")), Some(&vec![None]));
/// ```
pub fn dependency_version_map(
    pr: &dyn deps_core::ParseResult,
    naming: &(impl PackageNaming + ?Sized),
) -> HashMap<NormalizedName, Vec<Option<VersionReq>>> {
    let mut map: HashMap<NormalizedName, Vec<Option<VersionReq>>> = HashMap::new();
    for d in pr.dependencies() {
        map.entry(PackageKey::new(d.name(), naming).normalized().clone())
            .or_default()
            .push(d.version_requirement().cloned());
    }
    map
}

/// Builds a `cached_versions` map from lock-file-resolved versions, ahead of any registry
/// fetch.
///
/// `available` is deliberately left empty (`PackageVersions::latest_without_list`, not a
/// plausible-looking one-element list) — this runs before any registry fetch, and
/// `requirement_is_unsatisfiable` treats an empty `available` as "still loading, skip"
/// (FR-004). Using `latest_only` here instead would populate a bogus single-entry list and
/// let the unsatisfiable-requirement check compute a false verdict on every document open,
/// before the fetch that's supposed to suppress it has a chance to run.
///
/// # Examples
///
/// ```
/// use deps_core::NormalizedName;
/// use deps_engine::classify::resolved::cached_versions_from_lockfile;
/// use std::collections::HashMap;
///
/// let mut resolved = HashMap::new();
/// resolved.insert(NormalizedName::for_test("serde"), "1.0.195".into());
///
/// let cached = cached_versions_from_lockfile(&resolved);
///
/// let serde = cached
///     .get(&NormalizedName::for_test("serde"))
///     .unwrap();
/// assert_eq!(serde.latest, "1.0.195");
/// assert!(serde.available.is_empty());
/// ```
pub fn cached_versions_from_lockfile(resolved: &ResolvedVersionsMap) -> CachedVersionsMap {
    resolved
        .iter()
        .map(|(name, version)| {
            (
                name.clone(),
                PackageVersions::latest_without_list(version.clone()),
            )
        })
        .collect()
}

/// Splits a parsed [`deps_core::lockfile::ResolvedPackages`] into two maps keyed by the
/// ecosystem-normalized name.
///
/// The collapsed `normalized_name -> version` map (FR-005 fast path) and a sibling
/// `normalized_name -> [version, ...]` map (issue #649) holding every distinct retained
/// lock-file version for names with more than one — and deliberately omitting a name with a
/// single distinct version entirely (NFR-003: the common case never pays for a
/// candidates-map lookup). Lock-file spellings that normalize alike are unioned; see
/// [`deps_core::ResolvedPackages::split_normalized`] for the collision rule. A `scope` selects
/// the entries the manifest at that workspace path owns
/// ([`deps_core::ResolvedPackages::split_normalized_for`]); `None` is the owner-blind split.
///
/// Shared by both [`LockfileLoad::Loaded`] constructors: [`parse_known_lockfile`] (and thus
/// [`load_resolved_versions`]) and `deps-lsp`'s watched-lock-file-change handler, which calls
/// [`parse_known_lockfile`] directly — both re-parse a lock file and need the identical
/// split.
///
/// # Examples
///
/// ```
/// use deps_core::lockfile::{ResolvedPackage, ResolvedPackages, ResolvedSource};
/// use deps_core::test_util::StubFormatter;
/// use deps_engine::classify::resolved::split_resolved_packages;
///
/// let mut resolved = ResolvedPackages::new();
/// resolved.insert(ResolvedPackage::new(
///     "serde".into(),
///     "1.0.195".into(),
///     ResolvedSource::Registry {
///         url: "https://github.com/rust-lang/crates.io-index".into(),
///     },
/// ));
///
/// let (versions, candidates) = split_resolved_packages(&resolved, &StubFormatter::new(), None);
/// assert_eq!(versions.len(), 1);
/// assert!(
///     candidates.is_empty(),
///     "a single-occurrence name has no candidates entry"
/// );
/// ```
pub fn split_resolved_packages(
    resolved: &deps_core::lockfile::ResolvedPackages,
    naming: &(impl PackageNaming + ?Sized),
    scope: Option<&ImporterPath>,
) -> (ResolvedVersionsMap, ResolvedCandidatesMap) {
    match scope {
        Some(scope) => resolved.split_normalized_for(naming, scope),
        None => resolved.split_normalized(naming),
    }
}

/// Outcome of loading (or reloading) a lock file's resolved-version data.
///
/// Replaces the earlier `(HashMap, HashMap, bool)` return shape (issue #1424): the trailing
/// `bool` distinguished "reload OK: parsed, or genuinely absent" from "parse failed, or
/// discovery panicked" only via a doc-comment convention, which two of three call sites
/// simply ignored. As a named, exhaustive enum, that distinction is now a first-class value
/// with its own documented [`Self::reload_ok`] method, not a bare `bool` a caller receives
/// with no attached meaning. [`Self::into_maps`] is a deliberate escape hatch for a caller
/// that only wants the maps: it collapses [`Self::Absent`]/[`Self::Failed`] alike, so
/// nothing stops a caller from reaching for it without ever consulting [`Self::reload_ok`]
/// first, exactly as a caller of the old tuple could ignore its `bool`. The improvement here
/// is discoverability — the distinction has a name and a doc comment sitting right next to
/// `into_maps` — not a compiler-enforced guarantee that every caller gets it right.
///
/// # Examples
///
/// ```
/// use deps_core::{ConcreteVersion, NormalizedName};
/// use deps_engine::classify::resolved::LockfileLoad;
/// use std::collections::HashMap;
///
/// let load = LockfileLoad::Loaded {
///     versions: HashMap::from([(NormalizedName::for_test("serde"), ConcreteVersion::from("1.0.210"))]),
///     candidates: HashMap::new(),
/// };
/// assert!(load.reload_ok());
/// let (versions, _candidates) = load.into_maps();
/// assert_eq!(versions.len(), 1);
///
/// assert!(!LockfileLoad::Failed.reload_ok());
/// assert!(LockfileLoad::Absent.reload_ok());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockfileLoad {
    /// No `LockFileProvider` for this ecosystem, or no lock file found on disk — a genuine,
    /// non-error absence.
    Absent,
    /// A lock file was found and parsed successfully, possibly to zero packages.
    Loaded {
        /// `normalized_name -> version`, one entry per name (see [`split_resolved_packages`]).
        versions: ResolvedVersionsMap,
        /// `normalized_name -> [version, ...]`, only for names with more than one distinct
        /// retained version.
        candidates: ResolvedCandidatesMap,
    },
    /// A lock file was found but failed to parse (e.g. caught mid-rewrite by the package
    /// manager), or its discovery task panicked. Conservative: a panic is not a definitive
    /// "no lock file" answer the way a located-but-absent path is, so it is classified the
    /// same as a parse failure rather than as [`Self::Absent`].
    Failed,
}

impl LockfileLoad {
    /// Whether an empty-vs-non-empty transition read from this outcome is trustworthy: a
    /// genuine absence ([`Self::Absent`]) or a successful parse ([`Self::Loaded`]) — never a
    /// transient [`Self::Failed`].
    ///
    /// Callers that treat such a transition as a real signal (a resolved-version move worth
    /// re-scanning/diffing against) must gate on this — otherwise a transient parse failure
    /// looks identical to every dependency genuinely losing its resolution, silently
    /// discarding known-good data and replacing correct OSV/license results with
    /// `Skipped`/stale ones (the #1395 M1 class this mirrors).
    #[must_use]
    pub fn reload_ok(&self) -> bool {
        !matches!(self, Self::Failed)
    }

    /// Extracts the resolved-version maps, falling back to a pair of empty maps for
    /// [`Self::Absent`]/[`Self::Failed`].
    #[must_use]
    pub fn into_maps(self) -> (ResolvedVersionsMap, ResolvedCandidatesMap) {
        match self {
            Self::Loaded {
                versions,
                candidates,
            } => (versions, candidates),
            Self::Absent | Self::Failed => (HashMap::new(), HashMap::new()),
        }
    }
}

/// Outcome of loading a manifest's lock file together with any directory-walk gaps
/// encountered during lock file discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct LockfileOutcome {
    /// Whether a lock file was absent, loaded, or failed to locate/parse.
    pub load: LockfileLoad,
    /// Directory-walk gaps encountered while locating the lock file.
    pub gaps: WalkGaps,
}

/// Parses the lock file at `lockfile_path` through `lockfile_cache`, converting the result
/// into a [`LockfileLoad::Loaded`] or [`LockfileLoad::Failed`] outcome.
///
/// `lockfile_path` is a path already known to exist — resolved by
/// [`load_resolved_versions`]'s own discovery step, or by a caller reacting to a
/// file-watcher event for a path it already knows. Never returns [`LockfileLoad::Absent`] —
/// only [`load_resolved_versions`]'s discovery step (no lock file located at all) can
/// conclude that; a known path means discovery already succeeded.
///
/// `naming` is the document's formatter: the maps are keyed by the names it normalizes the
/// lock file's spellings to. `scope` is the requesting manifest's directory relative to the
/// lock file ([`ImporterPath::of_manifest`]); `None` skips owner-aware selection.
///
/// Shared by [`load_resolved_versions`] and `deps-lsp`'s watched-lock-file-change handler
/// (issue #1424) — both need the identical get-or-parse-then-split sequence, previously
/// duplicated between them.
///
/// # Examples
///
/// ```
/// use deps_core::{Ecosystem, EcosystemBase, HttpCache};
/// use deps_core::lockfile::LockFileCache;
/// use deps_engine::classify::resolved::{LockfileLoad, parse_known_lockfile};
/// use deps_engine::setup::CargoEcosystem;
/// use std::path::Path;
/// use std::sync::Arc;
///
/// #[tokio::main]
/// async fn main() {
///     let ecosystem = CargoEcosystem::new(Arc::new(HttpCache::new()));
///     let lockfile_cache = LockFileCache::new();
///     let lock_provider = ecosystem.lockfile_provider().unwrap();
///
///     // The path itself doesn't exist, so parsing fails.
///     let load = parse_known_lockfile(
///         &lockfile_cache,
///         lock_provider.as_ref(),
///         ecosystem.formatter(),
///         Path::new("/nonexistent-for-doctest/Cargo.lock"),
///         None,
///     )
///     .await;
///     assert_eq!(load, LockfileLoad::Failed);
/// }
/// ```
pub async fn parse_known_lockfile(
    lockfile_cache: &LockFileCache,
    lock_provider: &dyn LockFileProvider,
    naming: &(impl PackageNaming + ?Sized),
    lockfile_path: &Path,
    scope: Option<&ImporterPath>,
) -> LockfileLoad {
    match load_lockfile_packages(lockfile_cache, lock_provider, lockfile_path).await {
        Some(packages) => {
            let (versions, candidates) = split_resolved_packages(&packages, naming, scope);
            LockfileLoad::Loaded {
                versions,
                candidates,
            }
        }
        None => LockfileLoad::Failed,
    }
}

/// Parses the lock file through `lockfile_cache` and merges the provider's derived packages,
/// returning the shared set every per-manifest split reads, or `None` when it fails to parse.
///
/// The merge deep-clones the cached set only when the provider derives packages, so a caller
/// splitting for several scopes (`deps-lsp`'s lock reload) calls this once and splits the
/// returned `Arc` per scope with [`split_resolved_packages`].
pub async fn load_lockfile_packages(
    lockfile_cache: &LockFileCache,
    lock_provider: &dyn LockFileProvider,
    lockfile_path: &Path,
) -> Option<Arc<deps_core::lockfile::ResolvedPackages>> {
    match lockfile_cache
        .get_or_parse(lock_provider, lockfile_path)
        .await
    {
        Ok(resolved) => {
            tracing::info!(
                "Loaded {} resolved versions from {}",
                resolved.len(),
                lockfile_path.display()
            );
            let derived = lock_provider.derived_packages(&resolved);
            if derived.is_empty() {
                return Some(resolved);
            }
            let mut merged = Arc::unwrap_or_clone(resolved);
            for package in derived {
                merged.insert(package);
            }
            Some(Arc::new(merged))
        }
        Err(e) => {
            tracing::warn!(
                "Failed to parse lock file {}: {}",
                lockfile_path.display(),
                e
            );
            None
        }
    }
}

/// Loads resolved versions from lock file for a given manifest URI, returning both the
/// [`LockfileLoad`] outcome and any [`WalkGaps`] encountered during discovery.
///
/// When no lock file path was located (`path.is_none()`) and `gaps` is non-empty (e.g. an
/// unreadable or truncated legacy lock directory), `load` is [`LockfileLoad::Failed`] rather
/// than [`LockfileLoad::Absent`]. `gaps` is preserved on all outcomes, including when a path was
/// located alongside a partial/truncated directory walk.
pub async fn load_resolved_versions_with_gaps(
    uri: &url::Url,
    lockfile_cache: &Arc<LockFileCache>,
    ecosystem: &dyn Ecosystem,
) -> LockfileOutcome {
    let lock_provider = match ecosystem.lockfile_provider() {
        Some(p) => p,
        None => {
            tracing::debug!("No lock file provider for ecosystem {}", ecosystem.id());
            return LockfileOutcome {
                load: LockfileLoad::Absent,
                gaps: WalkGaps::default(),
            };
        }
    };

    // `locate_lockfile_with_gaps` does a synchronous ancestor-directory stat walk; run in
    // `spawn_blocking` rather than inline on the tokio worker (#963).
    let lock_provider_for_locate = Arc::clone(&lock_provider);
    let uri_for_locate = uri.clone();
    let located = tokio::task::spawn_blocking(move || {
        lock_provider_for_locate.locate_lockfile_with_gaps(&uri_for_locate)
    })
    .await;

    let loc = match located {
        Ok(loc) => loc,
        Err(e) => {
            tracing::warn!("Lock file discovery task panicked for {:?}: {}", uri, e);
            return LockfileOutcome {
                load: LockfileLoad::Failed,
                gaps: WalkGaps::default(),
            };
        }
    };

    let Some(lockfile_path) = loc.path else {
        let load = if loc.gaps.is_empty() {
            tracing::debug!("No lock file found for {:?}", uri);
            LockfileLoad::Absent
        } else {
            tracing::debug!(
                "Lock file discovery for {:?} encountered walk gaps with no file located",
                uri
            );
            LockfileLoad::Failed
        };
        return LockfileOutcome {
            load,
            gaps: loc.gaps,
        };
    };

    let scope = deps_core::lockfile::resolve_manifest_file_path(uri)
        .and_then(|manifest| ImporterPath::of_manifest(&lockfile_path, &manifest));
    let load = parse_known_lockfile(
        lockfile_cache,
        lock_provider.as_ref(),
        ecosystem.formatter(),
        &lockfile_path,
        scope.as_ref(),
    )
    .await;
    LockfileOutcome {
        load,
        gaps: loc.gaps,
    }
}

/// Loads resolved versions from lock file for a given manifest URI.
///
/// Uses the ecosystem's lockfile provider to locate the lock file, then
/// [`parse_known_lockfile`] to parse it. See [`LockfileLoad`] for what each outcome means.
///
/// # Examples
///
/// ```
/// use deps_core::HttpCache;
/// use deps_core::lockfile::LockFileCache;
/// use deps_core::test_util::test_uri;
/// use deps_engine::classify::resolved::{LockfileLoad, load_resolved_versions};
/// use deps_engine::setup::CargoEcosystem;
/// use std::sync::Arc;
///
/// #[tokio::main]
/// async fn main() {
///     let ecosystem = CargoEcosystem::new(Arc::new(HttpCache::new()));
///     let lockfile_cache = Arc::new(LockFileCache::new());
///     // No `Cargo.lock` exists at this synthetic path, so this is a genuine absence — the
///     // same fast path a manifest with no lock file takes in production.
///     let uri = test_uri("/nonexistent-for-doctest/Cargo.toml");
///
///     let load = load_resolved_versions(&uri, &lockfile_cache, &ecosystem).await;
///     assert_eq!(load, LockfileLoad::Absent);
/// }
/// ```
pub async fn load_resolved_versions(
    uri: &url::Url,
    lockfile_cache: &Arc<LockFileCache>,
    ecosystem: &dyn Ecosystem,
) -> LockfileLoad {
    let outcome = load_resolved_versions_with_gaps(uri, lockfile_cache, ecosystem).await;
    outcome.gaps.warn("lock file discovery");
    outcome.load
}

/// Removes lookup misses for packages whose lock entry is not registry-served (a workspace
/// `link` member, a git checkout) from `fetch_result`, so they never surface as "not found in
/// the registry" (#1891).
///
/// A no-op without touching the lock file when no miss was recorded, which is the common case.
pub async fn forget_local_locked_misses(
    fetch_result: &mut super::fetch::FetchResult,
    uri: &url::Url,
    lockfile_cache: &Arc<LockFileCache>,
    ecosystem: &dyn Ecosystem,
) {
    if fetch_result.lookup_misses.is_empty() {
        return;
    }
    let Some(lock_provider) = ecosystem.lockfile_provider() else {
        return;
    };
    let provider_for_locate = Arc::clone(&lock_provider);
    let uri_for_locate = uri.clone();
    let Ok(Some(lockfile_path)) =
        tokio::task::spawn_blocking(move || provider_for_locate.locate_lockfile(&uri_for_locate))
            .await
    else {
        return;
    };
    let Ok(resolved) = lockfile_cache
        .get_or_parse(lock_provider.as_ref(), &lockfile_path)
        .await
    else {
        return;
    };
    fetch_result.forget_lookup_misses(&resolved.local_only_names(ecosystem.formatter()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::EcosystemId;

    /// N5 regression guard: the lock-file-population path must build every
    /// `PackageVersions` with an **empty** `available` list, never a populated one — an
    /// empty `available` is what makes `requirement_is_unsatisfiable`'s FR-004 guard
    /// suppress the check before any registry fetch has run. This is the exact function
    /// `handle_document_open`'s background task calls, so a regression here (e.g.
    /// swapping `latest_without_list` for `latest_only`) is caught directly, without
    /// racing the background task.
    #[test]
    fn test_cached_versions_from_lockfile_has_empty_available() {
        let mut resolved = HashMap::new();
        resolved.insert(NormalizedName::for_test("serde"), "1.0.195".into());
        resolved.insert(NormalizedName::for_test("tokio"), "1.35.0".into());

        let cached = cached_versions_from_lockfile(&resolved);

        assert_eq!(cached.len(), 2);
        let serde = cached.get(&NormalizedName::for_test("serde")).unwrap();
        assert_eq!(serde.latest, "1.0.195");
        assert!(
            serde.available.is_empty(),
            "lock-file-populated entries must have an empty available list, got: {:?}",
            serde.available
        );
        // #227 C3: a pinned version's age isn't actionable — never attach `published_at` here.
        assert_eq!(serde.published_at, None);
        let tokio = cached.get(&NormalizedName::for_test("tokio")).unwrap();
        assert_eq!(tokio.latest, "1.35.0");
        assert!(tokio.available.is_empty());
        assert_eq!(tokio.published_at, None);
    }

    #[test]
    fn test_cached_versions_from_lockfile_empty_input_is_empty_output() {
        let resolved = HashMap::new();
        assert!(cached_versions_from_lockfile(&resolved).is_empty());
    }

    /// Issue #1424: `Absent` and `Failed` both collapse to a pair of empty maps via
    /// `into_maps`, but are not the same outcome — `reload_ok` (what a caller gates a
    /// resolved-version-move rescan signal on) must still tell them apart, as a compiler-
    /// checked `match` rather than the prior doc-comment-only convention on the old
    /// `(HashMap, HashMap, bool)` return shape.
    #[test]
    fn test_lockfile_load_distinguishes_absent_from_failed() {
        assert!(LockfileLoad::Absent.reload_ok());
        assert!(!LockfileLoad::Failed.reload_ok());
        assert!(
            LockfileLoad::Loaded {
                versions: HashMap::new(),
                candidates: HashMap::new(),
            }
            .reload_ok()
        );

        assert_eq!(
            LockfileLoad::Absent.into_maps(),
            (HashMap::new(), HashMap::new())
        );
        assert_eq!(
            LockfileLoad::Failed.into_maps(),
            (HashMap::new(), HashMap::new())
        );
        assert_ne!(LockfileLoad::Absent, LockfileLoad::Failed);
    }

    mod spelling_tests {
        use super::*;
        use deps_core::position::{Position, Range};
        use deps_core::test_util::StubFormatter;
        use deps_core::{Dependency, PackageName};
        const LOWERCASE: StubFormatter = StubFormatter::new().with_lowercase_names();

        struct MockDep {
            name: PackageName,
            version_req: VersionReq,
            addr_tag: u32,
        }

        deps_core::impl_unprobed_dependency!(MockDep);
        impl Dependency for MockDep {
            fn name(&self) -> &PackageName {
                &self.name
            }
            fn name_range(&self) -> Range {
                Range::new(
                    Position::new(0, self.addr_tag),
                    Position::new(0, self.addr_tag + 1),
                )
            }
            fn version_requirement(&self) -> Option<&VersionReq> {
                Some(&self.version_req)
            }
            fn version_range(&self) -> Option<Range> {
                None
            }
            fn source(&self) -> deps_core::parser::DependencySource {
                deps_core::parser::DependencySource::Registry
            }
        }

        struct MockParseResult(Vec<MockDep>);

        impl deps_core::ParseResult for MockParseResult {
            fn dependencies(&self) -> Vec<&dyn Dependency> {
                self.0.iter().map(|d| d as &dyn Dependency).collect()
            }
            fn workspace_root(&self) -> Option<&Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                static URI: std::sync::OnceLock<url::Url> = std::sync::OnceLock::new();
                URI.get_or_init(|| deps_core::test_util::test_uri("/test/requirements.txt"))
            }
        }

        impl deps_core::TypedParseResult for MockParseResult {
            type Dep = MockDep;

            fn own_dependencies(&self) -> &[MockDep] {
                &self.0
            }
        }

        fn parse_result(deps: &[(&str, &str)]) -> MockParseResult {
            MockParseResult(
                deps.iter()
                    .zip(0u32..)
                    .map(|((name, req), addr_tag)| MockDep {
                        name: PackageName::new(*name),
                        version_req: VersionReq::new(*req),
                        addr_tag,
                    })
                    .collect(),
            )
        }

        #[test]
        fn dependency_version_map_treats_a_pure_rename_as_equal() {
            let before = dependency_version_map(&parse_result(&[("Django", "==4.0")]), &LOWERCASE);
            let after = dependency_version_map(&parse_result(&[("django", "==4.0")]), &LOWERCASE);

            assert_eq!(before, after);
        }

        #[test]
        fn dependency_version_map_changes_the_survivor_when_one_spelling_is_deleted() {
            let both = dependency_version_map(
                &parse_result(&[("Django", "==4.0"), ("django", "==4.1")]),
                &LOWERCASE,
            );
            let survivor =
                dependency_version_map(&parse_result(&[("django", "==4.1")]), &LOWERCASE);

            let key = NormalizedName::for_test("django");
            assert_eq!(both[&key].len(), 2);
            assert_ne!(both[&key], survivor[&key]);
        }

        #[test]
        fn collect_in_use_versions_is_keyed_by_the_normalized_name() {
            let resolved = ResolvedVersionsMap::from([(
                NormalizedName::for_test("django"),
                ConcreteVersion::from("4.1.0"),
            )]);

            let document = deps_core::test_util::stub_document_with(
                parse_result(&[("Django", "==4.0")]),
                LOWERCASE.for_dependency::<MockDep>(),
                EcosystemId::Pypi,
            );
            let in_use = collect_in_use_versions(
                document.as_ref(),
                &resolved,
                &ResolvedCandidatesMap::new(),
            );

            assert_eq!(
                in_use.get(&NormalizedName::for_test("django")),
                Some(&vec![ConcreteVersion::from("4.1.0")])
            );
        }

        /// #1993: without a scope the split ignores entry owners and equals
        /// `split_normalized`; with one, the manifest's own importer entry is the collapsed one.
        #[test]
        fn split_resolved_packages_scope_selects_the_owned_entry_and_none_ignores_owners() {
            use deps_core::lockfile::{
                EntryOwner, EntryPlacement, ImporterPath, ResolvedPackage, ResolvedPackages,
                ResolvedSource,
            };

            let mut packages = ResolvedPackages::new();
            for (version, importer) in [("1.0.0", "packages/a"), ("2.0.0", "packages/b")] {
                packages.insert(
                    ResolvedPackage::new(
                        "dep".into(),
                        version.into(),
                        ResolvedSource::Registry { url: String::new() },
                    )
                    .with_placement(EntryPlacement::Hoisted {
                        owner: EntryOwner::Importer(ImporterPath::parse(importer).unwrap()),
                    }),
                );
            }
            let key = NormalizedName::for_test("dep");

            let blind = split_resolved_packages(&packages, &LOWERCASE, None);
            assert_eq!(blind, packages.split_normalized(&LOWERCASE));
            assert_eq!(blind.0.get(&key), Some(&ConcreteVersion::from("2.0.0")));

            let scope = ImporterPath::parse("packages/a").unwrap();
            let (versions, _) = split_resolved_packages(&packages, &LOWERCASE, Some(&scope));
            assert_eq!(versions.get(&key), Some(&ConcreteVersion::from("1.0.0")));
        }

        #[test]
        fn split_resolved_packages_unions_lock_file_spellings() {
            use deps_core::lockfile::{ResolvedPackage, ResolvedPackages, ResolvedSource};

            let mut packages = ResolvedPackages::new();
            for (name, version) in [("Newtonsoft.Json", "1.9.0"), ("newtonsoft.json", "1.10.0")] {
                packages.insert(ResolvedPackage::new(
                    name.into(),
                    version.into(),
                    ResolvedSource::Registry { url: String::new() },
                ));
            }

            let (versions, candidates) = split_resolved_packages(&packages, &LOWERCASE, None);

            let key = NormalizedName::for_test("newtonsoft.json");
            assert_eq!(versions.len(), 1);
            assert_eq!(candidates[&key].len(), 2);
            assert!(versions.contains_key(&key));
        }
    }

    /// `parse_known_lockfile` end to end against a real `Cargo.lock`, not just the
    /// nonexistent-path `Failed` case its own doctest covers.
    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn test_parse_known_lockfile_loads_real_lockfile() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let lockfile_path = dir.path().join("Cargo.lock");
        std::fs::write(
            &lockfile_path,
            r#"# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "serde"
version = "1.0.195"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#,
        )
        .expect("write Cargo.lock");

        let provider = deps_cargo::lockfile::CargoLockParser;
        let cache = LockFileCache::new();

        match parse_known_lockfile(
            &cache,
            &provider,
            &deps_core::test_util::StubFormatter::new(),
            &lockfile_path,
            None,
        )
        .await
        {
            LockfileLoad::Loaded { versions, .. } => {
                assert_eq!(
                    versions.get(&NormalizedName::for_test("serde")),
                    Some(&ConcreteVersion::from("1.0.195"))
                );
            }
            other => panic!("expected Loaded, got {other:?}"),
        }
    }

    /// #1993: a manifest outside the lock file's directory has no importer scope
    /// (`ImporterPath::of_manifest` is `None`); that loads the owner-blind split, not a skip.
    #[cfg(feature = "npm")]
    #[tokio::test]
    async fn test_parse_known_lockfile_without_scope_is_the_owner_blind_split() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let lockfile_path = dir.path().join("package-lock.json");
        std::fs::write(
            &lockfile_path,
            r#"{"lockfileVersion": 3, "packages": {
  "": {"name": "root"},
  "packages/a/node_modules/left-pad": {"version": "1.0.5"},
  "packages/b/node_modules/left-pad": {"version": "1.2.0"}
}}"#,
        )
        .expect("write package-lock.json");

        let provider = deps_npm::NpmLockParser;
        let scope = ImporterPath::of_manifest(&lockfile_path, Path::new("/elsewhere/package.json"));
        assert!(
            scope.is_none(),
            "premise: the manifest is outside the lock directory"
        );

        let load = parse_known_lockfile(
            &LockFileCache::new(),
            &provider,
            &deps_npm::NpmFormatter,
            &lockfile_path,
            scope.as_ref(),
        )
        .await;

        let LockfileLoad::Loaded {
            versions,
            candidates,
        } = load
        else {
            panic!("expected Loaded");
        };
        let key = NormalizedName::for_test("left-pad");
        assert_eq!(versions.get(&key), Some(&ConcreteVersion::from("1.2.0")));
        let mut listed: Vec<&str> = candidates[&key]
            .versions()
            .iter()
            .map(ConcreteVersion::as_str)
            .collect();
        listed.sort_unstable();
        assert_eq!(listed, ["1.0.5", "1.2.0"]);
        assert_eq!(
            candidates[&key],
            deps_core::LockCandidates::from(candidates[&key].versions().to_vec()),
            "no ownership data is attached"
        );
    }

    /// #1891 S1: a lookup miss for a package whose lock entry is a local path (a workspace
    /// member) is dropped, while a miss for a registry-served package is kept.
    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn test_forget_local_locked_misses_keeps_only_registry_served_names() {
        use crate::classify::fetch::FetchResult;
        use deps_core::lsp_helpers::LookupMiss;

        let dir = tempfile::tempdir().expect("create temp dir");
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
        )
        .expect("write Cargo.toml");
        std::fs::write(
            dir.path().join("Cargo.lock"),
            r#"version = 4

[[package]]
name = "member"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.195"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#,
        )
        .expect("write Cargo.lock");

        let ecosystem = crate::setup::CargoEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let cache = Arc::new(LockFileCache::new());
        let uri = url::Url::from_file_path(dir.path().join("Cargo.toml")).expect("file uri");
        let mut fetch_result = FetchResult::new(
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
            HashMap::from([
                (NormalizedName::for_test("member"), LookupMiss::NotFound),
                (NormalizedName::for_test("serde"), LookupMiss::NotFound),
            ]),
            None,
            HashMap::new(),
        );

        forget_local_locked_misses(&mut fetch_result, &uri, &cache, &ecosystem).await;

        assert_eq!(
            fetch_result.lookup_misses,
            HashMap::from([(NormalizedName::for_test("serde"), LookupMiss::NotFound)])
        );
    }

    #[cfg(all(unix, feature = "gradle"))]
    #[tokio::test]
    async fn load_resolved_versions_with_gaps_returns_failed_on_unreadable_legacy_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical tempdir");
        std::fs::write(root.join("build.gradle"), "dependencies {}\n").expect("write build.gradle");
        let locks_dir = root.join("gradle/dependency-locks");
        std::fs::create_dir_all(&locks_dir).expect("mkdir dependency-locks");
        std::fs::write(locks_dir.join("compileClasspath.lockfile"), "empty=\n")
            .expect("write lockfile");
        let Some(_denied) = deps_core::fs_probe::deny_read(&locks_dir) else {
            return;
        };

        let ecosystem = crate::setup::GradleEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let cache = Arc::new(LockFileCache::new());
        let uri = url::Url::from_file_path(root.join("build.gradle")).expect("file uri");

        let outcome = load_resolved_versions_with_gaps(&uri, &cache, &ecosystem).await;
        assert_eq!(outcome.load, LockfileLoad::Failed);
        assert!(outcome.gaps.any_unreadable());
    }

    #[tokio::test]
    async fn load_resolved_versions_with_gaps_preserves_gaps_when_partial_file_located() {
        use deps_core::ecosystem::{BoxFuture, EcosystemBase, TypedEcosystem};
        use deps_core::fs_probe::{BoundedWalk, SymlinkPolicy, WalkLimits};
        use deps_core::lockfile::{
            LockfileLocation, ResolvedPackage, ResolvedPackages, ResolvedSource,
        };
        use deps_core::test_util::{MockRegistry, StubFormatter, StubParseResult};
        use std::path::PathBuf;

        struct PartialGapLockProvider(PathBuf);

        impl LockFileProvider for PartialGapLockProvider {
            fn locate_lockfile(&self, _manifest_uri: &url::Url) -> Option<PathBuf> {
                Some(self.0.clone())
            }

            fn locate_lockfile_with_gaps(&self, _manifest_uri: &url::Url) -> LockfileLocation {
                let mut walk = BoundedWalk::new(
                    PathBuf::from("/fake/locks"),
                    (),
                    WalkLimits {
                        max_directories: 0,
                        max_entries_per_directory: 0,
                    },
                    SymlinkPolicy::Ignore,
                );
                let _ = walk.next_directory();
                LockfileLocation {
                    path: Some(self.0.clone()),
                    gaps: walk.finish(),
                }
            }

            fn parse_lockfile<'a>(
                &'a self,
                _lockfile_path: &'a Path,
            ) -> BoxFuture<'a, deps_core::Result<ResolvedPackages>> {
                Box::pin(async move {
                    let mut packages = ResolvedPackages::new();
                    packages.insert(ResolvedPackage::new(
                        "org.slf4j:slf4j-api".into(),
                        "2.0.9".into(),
                        ResolvedSource::RegistryPin,
                    ));
                    Ok(packages)
                })
            }
        }

        struct PartialGapEcosystem {
            lockfile: PathBuf,
            formatter: StubFormatter<deps_core::test_util::StubDependency>,
        }

        impl deps_core::ecosystem::private::Sealed for PartialGapEcosystem {}

        impl EcosystemBase for PartialGapEcosystem {
            fn ecosystem_id(&self) -> EcosystemId {
                EcosystemId::Cargo
            }

            fn display_name(&self) -> &'static str {
                "PartialGap"
            }

            fn manifest_filenames(&self) -> &[&'static str] {
                &[]
            }

            fn registry(&self) -> Arc<dyn deps_core::Registry> {
                Arc::new(MockRegistry::new())
            }

            fn completion_insert_text(
                &self,
                _metadata: &dyn deps_core::Metadata,
            ) -> Option<String> {
                None
            }

            fn lockfile_provider(&self) -> Option<Arc<dyn LockFileProvider>> {
                Some(Arc::new(PartialGapLockProvider(self.lockfile.clone())))
            }
        }

        impl TypedEcosystem for PartialGapEcosystem {
            type Parsed = StubParseResult;
            type Formatter = StubFormatter<deps_core::test_util::StubDependency>;

            fn own_formatter(&self) -> &Self::Formatter {
                &self.formatter
            }

            fn parse<'a>(
                &'a self,
                _content: &'a str,
                _uri: &'a url::Url,
            ) -> BoxFuture<'a, deps_core::Result<Self::Parsed>> {
                Box::pin(async move { unimplemented!("parse is unused in resolved test") })
            }
        }

        let lockfile = tempfile::NamedTempFile::new().expect("tempfile");
        let ecosystem = PartialGapEcosystem {
            lockfile: lockfile.path().to_path_buf(),
            formatter: StubFormatter::new().for_dependency(),
        };
        let cache = Arc::new(LockFileCache::new());
        let uri = deps_core::test_util::test_uri("/fake/Cargo.toml");

        let outcome = load_resolved_versions_with_gaps(&uri, &cache, &ecosystem).await;
        assert!(
            !outcome.gaps.is_empty(),
            "walk gaps must be preserved even when a partial lock file was loaded"
        );
        match outcome.load {
            LockfileLoad::Loaded { versions, .. } => {
                assert_eq!(
                    versions.get(&NormalizedName::for_test("org.slf4j:slf4j-api")),
                    Some(&ConcreteVersion::from("2.0.9"))
                );
            }
            other => panic!("expected LockfileLoad::Loaded, got {other:?}"),
        }
    }

    #[cfg(feature = "gradle")]
    mod builds {
        use super::*;
        use crate::setup::{GradleFormatter, parse_gradle};

        const JRE: BuildVariant = BuildVariant::new("jre");
        const ANDROID: BuildVariant = BuildVariant::new("android");

        fn in_use(declarations: &[&str], locked: Option<&str>) -> ManifestInUse {
            let lines: Vec<_> = declarations
                .iter()
                .map(|version| format!("    implementation 'com.google.guava:guava:{version}'"))
                .collect();
            let content = format!("dependencies {{\n{}\n}}\n", lines.join("\n"));
            let uri = deps_core::test_util::test_uri("/test/build.gradle");
            let document = deps_core::test_util::stub_document_with(
                parse_gradle(&content, &uri).expect("valid build script"),
                GradleFormatter,
                EcosystemId::Gradle,
            );
            let resolved = locked
                .map(|version| {
                    let name = deps_core::NormalizedName::for_test("com.google.guava:guava");
                    (name, ConcreteVersion::new(version))
                })
                .into_iter()
                .collect();
            collect_manifest_in_use(document.as_ref(), &resolved, &HashMap::new())
        }

        fn builds(in_use: &ManifestInUse) -> Vec<(BuildVariant, Vec<&str>)> {
            in_use
                .builds
                .values()
                .flatten()
                .map(|(build, versions)| {
                    (
                        *build,
                        versions.iter().map(ConcreteVersion::as_str).collect(),
                    )
                })
                .collect()
        }

        #[test]
        fn two_declared_builds_keep_their_own_versions() {
            let in_use = in_use(&["33.0.0-jre", "32.0.0-android"], None);

            assert_eq!(
                builds(&in_use),
                [(ANDROID, vec!["32.0.0-android"]), (JRE, vec!["33.0.0-jre"]),]
            );
        }

        #[test]
        fn a_lock_entry_of_another_build_counts_as_declared() {
            let in_use = in_use(&["33.0.0-jre", "32.0.0-android"], Some("33.1.0-jre"));

            assert_eq!(
                builds(&in_use),
                [(ANDROID, vec!["32.0.0-android"]), (JRE, vec!["33.1.0-jre"]),]
            );
        }

        /// A declaration naming no build leaves the other one to be judged on its own.
        #[test]
        fn a_declaration_naming_no_build_adds_none() {
            for declarations in [&["33.0.0-android"][..], &["33.0.0-android", "31.0"]] {
                assert_eq!(
                    builds(&in_use(declarations, None)),
                    [(ANDROID, vec!["33.0.0-android"])],
                    "{declarations:?}"
                );
            }
        }
    }
}
