//! GitHub Actions registry using the GitHub tags API.
//!
//! Fetches tags for `owner/repo` action/workflow repositories. Non-GitHub identities are
//! rejected before any request is made (`validate_owner_repo`).

use dashmap::DashMap;
use deps_core::github::{
    CanonicalRepoName, CompareBase, GithubTag, GithubTagsClient, ReleaseDatesCache, normalize_tag,
    paginate_tags, semver_tags_newest_first, validate_owner_repo,
};
use deps_core::lsp_helpers::{
    BranchEvidence, CommitLineage, CommitSha, CompareSummary, DefaultBranchMembership,
    GitTagVersion, LowercaseNaming, NormalizeName, ProbeAnswer, ProbeBackend, ProbeKind,
    ProbeOutcome, ProbePlan, ProbeRef, ProbeReport, ProbeStores, TagIndex, branch_answer,
    parsed_answer, run_probe_pass,
};
use deps_core::pagination::ListCoverage;
use deps_core::rate_limit::{DEFAULT_COOLDOWN_SECS, ProbeAllowance, RateLimitGate};
use deps_core::{
    DepsError, EcosystemId, HttpCache, NormalizedName, PackageName, PublishTime, RateLimitEvidence,
    RefreshEvents, RefreshSender, Result,
};
use std::collections::HashMap;
use std::sync::Arc;

use crate::path_probe::{ContentsApi, PathHistory, PathQuestion};
use crate::types::GithubActionsVersion;

/// The tag index of every fetched repository, keyed by the repository's normalized spelling.
///
/// `Actions/Checkout` and `actions/checkout` name one repository, and the registry fetches it
/// once under whichever spelling it sees first. Every reader and writer goes through this type,
/// which owns the normalization, so no caller can look an index up under a different key space
/// than it was stored under.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use deps_core::PackageName;
/// use deps_core::lsp_helpers::TagIndex;
/// use deps_github_actions::registry::RepositoryIndexes;
///
/// let indexes = RepositoryIndexes::default();
/// indexes.insert(PackageName::new("Actions/Checkout"), Arc::new(TagIndex::default()));
/// assert!(indexes.get(&PackageName::new("actions/checkout")).is_some());
/// ```
#[derive(Debug, Default)]
pub struct RepositoryIndexes(DashMap<NormalizedName, Arc<TagIndex>>);

impl RepositoryIndexes {
    /// The index of the repository `name` spells, in any casing.
    #[must_use]
    pub fn get(&self, name: &PackageName) -> Option<Arc<TagIndex>> {
        self.0
            .get(&LowercaseNaming.normalize_package_name(name))
            .map(|index| Arc::clone(&index))
    }

    /// Stores `index` for the repository `name` spells, returning the one it replaced.
    pub fn insert(&self, name: PackageName, index: Arc<TagIndex>) -> Option<Arc<TagIndex>> {
        self.0
            .insert(LowercaseNaming.normalize_package_name(&name), index)
    }

    /// Whether the repository `name` spells has an index.
    #[must_use]
    pub fn contains_key(&self, name: &PackageName) -> bool {
        self.0
            .contains_key(&LowercaseNaming.normalize_package_name(name))
    }

    /// Number of repositories with an index.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether no repository has an index.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Forgets every index.
    pub fn clear(&self) {
        self.0.clear();
    }

    fn raw(&self) -> &DashMap<NormalizedName, Arc<TagIndex>> {
        &self.0
    }
}

/// Display name for the registry backing GitHub Actions version lookups, used in
/// not-found and API-response error messages.
pub const REGISTRY: &str = "GitHub";

/// Maximum number of repositories held in [`GithubActionsRegistry::tag_index`] at once.
const MAX_TAG_INDEX_ENTRIES: usize = 256;

/// Maximum number of repositories with a coalescing lock outstanding in
/// [`GithubActionsRegistry::in_flight`] at once.
const MAX_IN_FLIGHT_ENTRIES: usize = 256;

/// Evicts entries from the in-flight coalescing map, but — unlike
/// [`deps_core::cache_policy::evict_arbitrary_if_full`] — **only** an entry whose
/// `Arc<Mutex<()>>` is not currently held by another waiter (`Arc::strong_count() == 1`,
/// meaning the map's own reference is the only one left).
///
/// Evicting a held lock would silently defeat coalescing under exactly the load it
/// targets: the next caller for that repository would create a *fresh* mutex and proceed
/// concurrently with the fetch already in flight (critic C2), degrading to pre-coalescing
/// behavior rather than corrupting anything, but undermining the whole point of #208's S2
/// fix.
///
/// The map is a per-repository serialization lock with a re-check under it, not a result
/// broadcast, so it is deliberately not built on `deps_core`'s `claim_or_follow` (#1986): a
/// follower there adopts the leader's outcome, whereas here each waiter re-reads the rate-limit
/// gate and the tag index after acquiring the lock and fetches itself when the earlier fetch
/// left nothing behind (a failed fetch stores nothing).
fn evict_in_flight_if_full(map: &DashMap<PackageName, Arc<tokio::sync::Mutex<()>>>) {
    if map.len() < MAX_IN_FLIGHT_ENTRIES {
        return;
    }
    // See `deps_core::cache_policy::evict_arbitrary_if_full`'s comment: the victim is
    // resolved in its own `let` binding so the iterator's shard guard is fully released
    // before `remove` runs.
    let victim = map
        .iter()
        .find(|e| Arc::strong_count(e.value()) == 1)
        .map(|e| e.key().clone());
    if let Some(key) = victim {
        map.remove(&key);
    }
}

/// What a version requirement asks of a repository's tags.
///
/// A full `vX.Y.Z` tag names exactly one release, so it must not widen to the caret range a
/// bare semver requirement would mean; anything else (`v4`, `v4.2`, `^1.0`) is a range (#2567).
enum TagRequirement {
    Exact(semver::Version),
    Range(semver::VersionReq),
}

impl TagRequirement {
    fn parse(requirement: &str) -> std::result::Result<Self, semver::Error> {
        let text = normalize_tag(requirement);
        semver::Version::parse(text)
            .map(Self::Exact)
            .or_else(|_| semver::VersionReq::parse(text).map(Self::Range))
    }

    fn matches(&self, tag: &str) -> bool {
        semver::Version::parse(normalize_tag(tag)).is_ok_and(|version| match self {
            Self::Exact(exact) => version == *exact,
            Self::Range(range) => range.matches(&version),
        })
    }
}

/// Client for fetching GitHub Actions version information from the GitHub tags API.
#[derive(Clone)]
pub struct GithubActionsRegistry {
    github: GithubTagsClient,
    tag_index: Arc<RepositoryIndexes>,
    in_flight: Arc<DashMap<PackageName, Arc<tokio::sync::Mutex<()>>>>,
    /// `in_flight` only coalesces concurrent waiters on the *same* repository; it stores
    /// nothing on a failed fetch, so each `get_versions` call for a different repository
    /// still issues its own live request. This gate stops all of them from re-hitting a
    /// 403'd GitHub endpoint at once.
    rate_limit: Arc<RateLimitGate>,
    /// Per-repository memoized GitHub Release publish times (#486, mirroring
    /// `deps-swift`'s identical need — see [`ReleaseDatesCache`]). `Arc` because
    /// `GithubActionsRegistry` is `Clone` and clones must share one memo, the same
    /// reason `github`'s cache is an `Arc`.
    release_dates: Arc<ReleaseDatesCache>,
    /// Fed by [`Self::populate_tag_index`]; clones of the registry share one channel.
    tag_refreshes: RefreshSender,
    /// Branch and commit evidence gathered by background probes, and the latest release each
    /// tags fetch saw. Shared with the formatter, which reads it synchronously.
    probe_stores: Arc<ProbeStores>,
    path_evidence: Arc<PathHistory>,
    /// The budget of optional probes against the GitHub API, beside `rate_limit`.
    probe_allowance: Arc<ProbeAllowance>,
}

impl GithubActionsRegistry {
    /// Creates a new GitHub Actions registry client with the given HTTP cache.
    ///
    /// Reads `GITHUB_TOKEN` from the environment for authenticated requests (5000 req/h
    /// vs 60 req/h unauthenticated) — identical to `deps_swift::registry::SwiftRegistry`,
    /// and note the 60 req/h unauthenticated budget is per-IP and **shared** with any
    /// `deps-swift` traffic in the same process.
    #[must_use]
    pub fn new(cache: Arc<HttpCache>) -> Self {
        let github = GithubTagsClient::new(cache);
        let rate_limit = Arc::new(RateLimitGate::new(DEFAULT_COOLDOWN_SECS));
        let probe_allowance = Self::allowance(&github, &rate_limit);
        Self {
            github,
            tag_index: Arc::new(RepositoryIndexes::default()),
            in_flight: Arc::new(DashMap::new()),
            rate_limit,
            release_dates: Arc::new(ReleaseDatesCache::new()),
            tag_refreshes: RefreshSender::new(),
            probe_stores: Arc::new(ProbeStores::default()),
            path_evidence: Arc::new(PathHistory::default()),
            probe_allowance,
        }
    }

    /// Creates a registry pointed at a `mockito`-backed URL instead of the real GitHub API
    /// (critic finding C1 regression coverage, #550) — `pub(crate)`, not module-private, so
    /// `crate::ecosystem`'s tests can build a [`crate::ecosystem::GithubActionsEcosystem`]
    /// around a registry whose fetches are fully mocked, letting an end-to-end
    /// `generate_hover` test reproduce a genuinely empty-but-successful live fetch
    /// (`available_versions == Some([])`) without a real network call.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub(crate) fn for_test(
        cache: Arc<HttpCache>,
        api_base: impl Into<String>,
        has_token: bool,
    ) -> Self {
        let github = GithubTagsClient::for_test(cache, api_base, has_token);
        let rate_limit = Arc::new(RateLimitGate::new(DEFAULT_COOLDOWN_SECS));
        let probe_allowance = Self::allowance(&github, &rate_limit);
        Self {
            github,
            tag_index: Arc::new(RepositoryIndexes::default()),
            in_flight: Arc::new(DashMap::new()),
            rate_limit,
            release_dates: Arc::new(ReleaseDatesCache::new()),
            tag_refreshes: RefreshSender::new(),
            probe_stores: Arc::new(ProbeStores::default()),
            path_evidence: Arc::new(PathHistory::default()),
            probe_allowance,
        }
    }

    fn allowance(
        github: &GithubTagsClient,
        rate_limit: &Arc<RateLimitGate>,
    ) -> Arc<ProbeAllowance> {
        Arc::new(ProbeAllowance::new(
            github.probe_credential(),
            Arc::clone(github.quota_meter()),
            Arc::clone(rate_limit),
        ))
    }

    /// The probe evidence this registry fills, shared with a
    /// [`crate::formatter::GithubActionsFormatter`] through
    /// [`crate::formatter::GithubActionsFormatter::with_probe_stores`].
    #[must_use]
    pub fn probe_stores(&self) -> Arc<ProbeStores> {
        Arc::clone(&self.probe_stores)
    }

    /// The path evidence this registry fills, shared with its formatter.
    pub(crate) fn path_evidence(&self) -> Arc<PathHistory> {
        Arc::clone(&self.path_evidence)
    }

    /// Asks whether the called paths exist, within the same budget as the other probes.
    pub(crate) async fn run_path_probes(&self, questions: &[PathQuestion]) -> ProbeReport {
        self.path_evidence
            .paths
            .probe(
                questions,
                &ContentsApi(&self.github),
                &self.probe_allowance,
                &self.tag_refreshes,
            )
            .await
    }

    /// Runs `plan` against the GitHub API within the probe budget and announces every
    /// repository whose evidence changed as a [`deps_core::RefreshEvent::ProbeEvidence`].
    ///
    /// A probe neither trips nor consults anything but the budget: the tag-index gate only
    /// denies probes, never the reverse.
    pub(crate) async fn run_probes(&self, plan: &ProbePlan) -> ProbeOutcome {
        run_probe_pass(
            plan,
            &GithubProbeBackend(&self.github),
            &self.probe_allowance,
            &self.probe_stores,
            &self.tag_refreshes,
        )
        .await
    }

    /// Shares this registry's [`TagIndex`] map with a [`crate::formatter::GithubActionsFormatter`],
    /// so a formatted SHA-pin edit can resolve the new SHA for a given tag.
    ///
    /// `pub`, not `pub(crate)`: an integration test that exercises the shared
    /// `deps_core` code-action/code-lens/hover machinery against this ecosystem —
    /// which never itself drives a live registry fetch — needs a way to seed a
    /// repository's [`TagIndex`] entry directly, without going through a mocked HTTP
    /// fetch that path never calls.
    #[must_use]
    pub fn tag_index(&self) -> Arc<RepositoryIndexes> {
        Arc::clone(&self.tag_index)
    }

    /// Subscribes to tag-index refresh events.
    ///
    /// Every successful tags fetch (lifecycle fetches, completion's `fetch_versions`, any
    /// other caller of [`Self::get_versions`]) sends the repository's [`PackageName`] on the
    /// returned channel if, and only if, that fetch first populated the repository's
    /// [`TagIndex`] or observably changed it ([`TagIndex::observably_differs`]); a refetch
    /// yielding an identical index sends nothing. The event is sent after the index has been replaced, so a
    /// receiver reading [`Self::tag_index`] on receipt sees the new mapping.
    ///
    /// Each call returns an independent receiver that only observes events sent after it was
    /// created. A receiver that falls more than 256 events behind gets
    /// `RecvError::Lagged` and must treat every repository as refreshed.
    #[must_use]
    pub fn subscribe_tag_refreshes(&self) -> RefreshEvents {
        self.tag_refreshes.subscribe()
    }

    /// Builds the error for a request short-circuited by an already-tripped
    /// [`RateLimitGate`], replaying the `verified` state that gate's trip was recorded with
    /// (#1295 critic S3) — not always the plain unverified guess. Without this, every call
    /// inside the cooldown window after the *first* confirmed trip would report `verified:
    /// false`, which `test_util::unwrap_or_skip_github_rate_limit` treats as an unexpected
    /// failure to investigate rather than an expected skip, regressing #1297's live-test
    /// skip-not-panic behavior for exactly the multi-package runs it protects.
    fn rate_limited_error(&self) -> DepsError {
        deps_core::github::github_rate_limit_error(self.rate_limit.evidence())
    }

    /// Classifies a tags-fetch error via the shared
    /// [`deps_core::github::classify_tags_fetch_error`] (#1295/#472 DRY), then applies this
    /// registry's own side effect on top: trip the local cooldown gate whenever the
    /// classified result is a [`DepsError::RateLimited`] — whether that came from the shared
    /// classifier's no-token/no-evidence inference, or from `deps_core::cache`'s
    /// header-evidence-confirmed classification (which fires regardless of `has_token`, since
    /// confirmed exhaustion is no longer a guess scoped to "no token"). A tokened 403 with no
    /// such evidence still never trips the gate — likely an org-policy/SAML restriction scoped
    /// to this one repo (critic M3), unchanged from before #1295.
    ///
    /// Trips with the classified result's own `verified` flag (critic S3) so a later
    /// short-circuited call via [`Self::rate_limited_error`] reports the same confidence this
    /// trip actually had, instead of always the unverified default.
    fn map_tags_error(&self, name: &str, e: DepsError) -> DepsError {
        let classified = deps_core::github::classify_tags_fetch_error(
            e,
            name,
            REGISTRY,
            self.github.has_token(),
        );
        match classified {
            DepsError::RateLimited {
                verified: RateLimitEvidence::Confirmed,
                ..
            } => self.rate_limit.trip_verified(),
            DepsError::RateLimited {
                verified: RateLimitEvidence::Inferred,
                ..
            } => self.rate_limit.trip(),
            _ => {}
        }
        classified
    }

    fn acquire_in_flight_lock(&self, name: &PackageName) -> Arc<tokio::sync::Mutex<()>> {
        if let Some(existing) = self.in_flight.get(name) {
            return Arc::clone(&existing);
        }
        if !self.in_flight.contains_key(name) {
            evict_in_flight_if_full(&self.in_flight);
        }
        Arc::clone(
            self.in_flight
                .entry(name.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .value(),
        )
    }

    /// Populates the SHA-pin lookup index from the raw tags API response, independent of
    /// [`tags_to_versions`]' full-`major.minor.patch`-semver filter.
    ///
    /// A bare-major moving tag like `v3`/`v4` — the most common real-world GitHub Actions
    /// pinning convention — normalizes to `"3"`/`"4"`, which `semver::Version::parse`
    /// rejects, so it never appears in the semver-filtered `versions` list `get_versions`
    /// returns. Indexing straight from `tags` instead means the "Pin to commit SHA"
    /// quickfix (issue #473) can resolve *any* literal tag ref present on the repository,
    /// not only the unusual full `vX.Y.Z` pin form (#503). Still gated on
    /// [`crate::parser::is_full_sha`] (security S-3): the SHA is later spliced verbatim
    /// into a manifest text edit and a hover string.
    ///
    /// `sha_to_tag` (the hover `**Resolved**` line) prefers a full-semver-parseable tag
    /// name over a bare moving one when several tags share a commit SHA: GitHub's `/tags`
    /// ordering is undocumented, and a first-wins pass over raw tag order can otherwise
    /// resolve a SHA to a less-specific tag (`v1`) instead of the precise release
    /// (`v0.1.15`) it was actually cut from (#503 critic S1). `tag_to_sha` has no such
    /// ambiguity — it is keyed by the workflow's own literal ref text — so it stays a
    /// plain first-wins index over the raw tags.
    fn populate_tag_index(&self, name: &PackageName, tags: &[GithubTag], coverage: ListCoverage) {
        let valid: Vec<(&str, CommitSha)> = tags
            .iter()
            .filter_map(|tag| Some((tag.name.as_str(), CommitSha::parse(&tag.commit.sha)?)))
            .collect();
        let canonical = tags
            .iter()
            .find_map(|tag| CanonicalRepoName::from_commit_url(&tag.commit.url));
        let index = TagIndex::from_tags(valid.iter().map(|(name, sha)| (*name, sha)))
            .with_canonical_repo_name(canonical)
            .with_coverage(coverage);
        let repository = LowercaseNaming.normalize_package_name(name);
        self.tag_refreshes.replace(
            self.tag_index.raw(),
            repository.clone(),
            &repository,
            index,
            MAX_TAG_INDEX_ENTRIES,
        );
    }

    /// Fetches all semver-tagged versions for `name` (`owner/repo`).
    ///
    /// Returns versions sorted newest-first. Non-semver tags are skipped. Follows GitHub
    /// tags pagination up to `MAX_TAG_PAGES` pages, coalesced per-repository so that N
    /// concurrent callers for the same repository on a cold cache issue one request, not
    /// N (S2) — and short-circuits locally, without touching the network, once the
    /// rate-limit gate has been tripped by an earlier 403 (critic C1).
    ///
    /// # Errors
    ///
    /// Returns an error if `name` is not a valid `owner/repo` string, the rate-limit gate
    /// is tripped, or the GitHub tags API request fails (including a 403 from quota
    /// exhaustion).
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(name)), level = "debug")]
    pub async fn get_versions(&self, name: &str) -> Result<Vec<GithubActionsVersion>> {
        validate_owner_repo(name)?;
        if self.rate_limit.is_tripped() {
            return Err(self.rate_limited_error());
        }

        let package_name = PackageName::new(name);
        let lock = self.acquire_in_flight_lock(&package_name);
        let _guard = lock.lock().await;

        // Re-check: an earlier waiter may have tripped the gate, or already
        // populated the tag index, while this task waited for the lock.
        if self.rate_limit.is_tripped() {
            return Err(self.rate_limited_error());
        }

        // Applied to the outcome, not inside the per-page closure: pages fetch concurrently,
        // so a discarded page's 403 must not trip the gate if the batch still resolves `Ok`.
        let tags = paginate_tags(EcosystemId::GithubActions, name, |page| async move {
            self.github.fetch_tags_page(name, page).await
        })
        .await
        .map_err(|e| self.map_tags_error(name, e))?;

        self.populate_tag_index(&package_name, &tags.items, tags.coverage);
        let versions = tags_to_versions(tags.items);
        self.probe_stores
            .record_latest_from(&package_name, &versions);
        self.path_evidence.record_releases(
            LowercaseNaming.normalize_package_name(&package_name),
            &versions,
        );
        Ok(versions)
    }

    /// Like [`GithubActionsRegistry::get_versions`], but also attaches GitHub Release
    /// publish times, joined by normalized tag name (#486, mirroring
    /// `deps_swift::registry::SwiftRegistry::get_versions_with`).
    ///
    /// Runs the tags fetch and the release-dates fetch concurrently (`tokio::join!`) —
    /// the release-dates fetch is infallible (empty map on any failure), so it can
    /// never perturb `get_versions`'s error propagation, rate-limit gate, or in-flight
    /// coalescing.
    ///
    /// Known limitation (#486 critic M2): the release-dates fetch does not consult the
    /// rate-limit gate. This is harmless in the untokened case (`ReleaseDatesCache::
    /// fetch` already short-circuits on a missing `GITHUB_TOKEN` before issuing any
    /// request), but a *tokened* client exhausting its 5000/h quota keeps retrying
    /// `/releases` every error TTL (90s) per repository rather than backing off —
    /// gating this call on `RateLimitGate::is_tripped` would not help: `map_tags_error`
    /// deliberately never trips the gate for a tokened 403 (that case is scoped to one
    /// repository, not treated as a workspace-wide outage), so the gate never becomes
    /// tripped while a token is present. Left unfixed rather than adding a check that
    /// would never fire in the tokened case it targets.
    ///
    /// Takes a [`deps_core::FreshnessSettings`] parameter (ignored, like `deps-cargo`'s
    /// identical `_freshness`) purely so this inherent method's signature matches every
    /// other ecosystem's `get_versions_with` exactly — the same name never means three
    /// different call shapes across crates (#834 critic S1). The `Registry` trait impl
    /// still does the enabled/disabled dispatch itself, choosing this method or the plain
    /// [`Self::get_versions`].
    ///
    /// # Errors
    ///
    /// Same as [`Self::get_versions`] — the release-dates fetch is infallible and never
    /// contributes an error.
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(name)), level = "debug")]
    pub async fn get_versions_with(
        &self,
        name: &str,
        _freshness: deps_core::FreshnessSettings,
    ) -> Result<Vec<GithubActionsVersion>> {
        let (versions, dates) = tokio::join!(
            self.get_versions(name),
            self.release_dates
                .fetch(&self.github, name, EcosystemId::GithubActions)
        );
        let mut versions = versions?;
        attach_publish_times(&mut versions, &dates);
        Ok(versions)
    }

    /// Finds the latest version satisfying the given requirement.
    ///
    /// A full tag (`v4.0.0`, with or without the `v`) matches only that release; a floating or
    /// operator requirement (`v4`, `v4.2`, `^4.0.0`) matches the newest release in its range.
    ///
    /// # Errors
    ///
    /// Same as [`Self::get_versions`]. An unparseable `req_str` is not an error: it
    /// resolves to `Ok(None)`.
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(name), version = ?req_str), level = "debug")]
    pub async fn get_latest_matching(
        &self,
        name: &str,
        req_str: &str,
    ) -> Result<Option<GithubActionsVersion>> {
        let versions = self.get_versions(name).await?;
        let req = match TagRequirement::parse(req_str) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(req = ?req_str, error = %e, "failed to parse version req");
                return Ok(None);
            }
        };
        Ok(versions
            .into_iter()
            .find(|v| req.matches(v.version.as_str())))
    }
}

/// Asks the GitHub API the three probe questions.
///
/// `404` on the ref endpoint is the only authoritative negative; every other failure
/// (rate limit, `409` empty repository, `5xx`, timeout, body over the compare cap) is
/// inconclusive and stores nothing.
struct GithubProbeBackend<'a>(&'a GithubTagsClient);

impl GitTagVersion for GithubActionsVersion {
    fn tag(&self) -> &str {
        self.version.as_str()
    }

    fn is_prerelease(&self) -> bool {
        self.prerelease
    }

    fn commit(&self) -> Option<&CommitSha> {
        Some(&self.sha)
    }
}

impl ProbeBackend for GithubProbeBackend<'_> {
    fn branch<'a>(
        &'a self,
        package: &'a PackageName,
        git_ref: &'a ProbeRef,
    ) -> deps_core::ecosystem::BoxFuture<'a, ProbeAnswer<BranchEvidence>> {
        Box::pin(
            async move { branch_answer(self.0.fetch_branch_ref(package.as_str(), git_ref).await) },
        )
    }

    fn lineage<'a>(
        &'a self,
        package: &'a PackageName,
        latest: &'a CommitSha,
        pin: &'a CommitSha,
    ) -> deps_core::ecosystem::BoxFuture<'a, ProbeAnswer<CommitLineage>> {
        Box::pin(async move {
            let result = self
                .0
                .fetch_compare(package.as_str(), CompareBase::Commit(latest), pin)
                .await;
            parsed_answer(ProbeKind::Lineage, result, |body| {
                CompareSummary::parse(&body).map(CommitLineage::from_compare)
            })
        })
    }

    fn membership<'a>(
        &'a self,
        package: &'a PackageName,
        pin: &'a CommitSha,
    ) -> deps_core::ecosystem::BoxFuture<'a, ProbeAnswer<DefaultBranchMembership>> {
        Box::pin(async move {
            let result = self
                .0
                .fetch_compare(package.as_str(), CompareBase::DefaultBranchHead, pin)
                .await;
            parsed_answer(ProbeKind::Membership, result, |body| {
                CompareSummary::parse(&body).map(DefaultBranchMembership::from_compare)
            })
        })
    }
}

/// Converts raw tags (possibly accumulated across pages) into a newest-first
/// `GithubActionsVersion` list. Non-semver tags are skipped; dedupe by normalized
/// semver, first (page-order) occurrence wins.
///
/// Also drops any tag whose `commit.sha` is not [`crate::parser::is_full_sha`]-shaped
/// (security S-3): a `GithubActionsVersion`'s `sha` is later spliced verbatim into a
/// manifest text edit (`GithubActionsFormatter::format_version_replacing_for`'s
/// `PinStyle::Sha` branch) and a hover string — the one registry-supplied value in this
/// crate that otherwise bypasses every allowlist gate (`is_safe_version_string` covers
/// the *version*, not the SHA). [`GithubActionsRegistry::populate_tag_index`] applies
/// the identical filter independently for `TagIndex`, since it indexes from the raw
/// tags rather than this function's semver-filtered output (#503).
fn tags_to_versions(tags: Vec<GithubTag>) -> Vec<GithubActionsVersion> {
    semver_tags_newest_first(
        tags,
        |tag| tag.name.as_str(),
        |tag, _normalized, parsed| {
            let sha = CommitSha::parse(&tag.commit.sha)?;
            let prerelease = !parsed.pre.is_empty();
            Some(GithubActionsVersion {
                version: tag.name.into(),
                sha,
                prerelease,
                published_at: None,
            })
        },
    )
}

/// Attaches release publish times onto an already-fetched version list, in place.
///
/// Pure and network-free: `versions` came from [`GithubActionsRegistry::get_versions`],
/// `dates` from [`ReleaseDatesCache::fetch`]. Joins by [`normalize_tag`] since
/// `version.version` keeps the tag exactly as published (possibly `v`-prefixed) while
/// `dates`'s keys are normalized. A version with no matching entry in `dates` keeps
/// `published_at: None` — exactly the pre-#486 rendering.
fn attach_publish_times(
    versions: &mut [GithubActionsVersion],
    dates: &HashMap<String, PublishTime>,
) {
    for version in versions {
        version.published_at = dates.get(normalize_tag(version.version.as_str())).copied();
    }
}

impl deps_core::Registry for GithubActionsRegistry {
    deps_core::impl_registry_versions_method!(get_versions);

    fn endpoint_for(
        &self,
        _name: &deps_core::PackageName,
        _source: &deps_core::DependencySource,
    ) -> deps_core::RegistryEndpoint {
        self.github.endpoint()
    }

    fn fetch_versions<'a>(
        &'a self,
        query: deps_core::VersionQuery<'a>,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Vec<Box<dyn deps_core::Version>>>> {
        Box::pin(async move {
            let (name, freshness) = (query.name, query.freshness);
            let versions = if freshness.is_enabled() {
                self.get_versions_with(name.as_str(), freshness).await?
            } else {
                self.get_versions(name.as_str()).await?
            };
            Ok(versions
                .into_iter()
                .map(|v| Box::new(v) as Box<dyn deps_core::Version>)
                .collect())
        })
    }

    fn get_latest_matching<'a>(
        &'a self,
        name: &'a deps_core::PackageName,
        req: &'a deps_core::VersionReq,
        _selection_context: &'a deps_core::SelectionContext,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Option<Box<dyn deps_core::Version>>>> {
        Box::pin(async move {
            let version = self
                .get_latest_matching(name.as_str(), req.as_str())
                .await?;
            Ok(version.map(|v| Box::new(v) as Box<dyn deps_core::Version>))
        })
    }

    /// Always empty for the MVP (S2/registry docs): a name-completion search would burn
    /// the 60 req/h unauthenticated budget per keystroke, since GitHub has no
    /// action-specific search endpoint cheaper than repository search.
    fn search_raw<'a>(
        &'a self,
        _query: &'a str,
        _limit: usize,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Vec<Box<dyn deps_core::Metadata>>>> {
        Box::pin(async move { Ok(vec![]) })
    }

    fn select_latest_matching(
        &self,
        versions: &[Box<dyn deps_core::Version>],
        req: &deps_core::VersionReq,
        _selection_context: &deps_core::SelectionContext,
    ) -> Option<usize> {
        if deps_core::is_existence_wildcard(req) {
            return deps_core::select_latest_for_existence(versions, |v| v.as_ref());
        }
        let req = TagRequirement::parse(req.as_str()).ok()?;
        versions
            .iter()
            .position(|v| req.matches(v.version_string().as_str()))
    }

    /// GitHub's tags API exposes no yank/deprecation signal for actions.
    fn reports_yanked(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag_index_event(name: &PackageName) -> deps_core::RefreshEvent {
        deps_core::RefreshEvent::TagIndex(LowercaseNaming.normalize_package_name(name))
    }

    use std::assert_matches;
    use tokio::sync::broadcast;

    #[test]
    fn test_parse_tags_response() {
        let sha1 = "a".repeat(40);
        let sha2 = "b".repeat(40);
        let sha3 = "c".repeat(40);
        let json = format!(
            r#"[
            {{"name": "v4.2.0", "commit": {{"sha": "{sha1}"}}}},
            {{"name": "v4.1.0", "commit": {{"sha": "{sha2}"}}}},
            {{"name": "not-semver", "commit": {{"sha": "{sha3}"}}}}
        ]"#
        );
        let tags: Vec<GithubTag> = deps_core::github::parse_tags_page(json.as_bytes()).unwrap();
        let versions = tags_to_versions(tags);
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[0].version, "v4.2.0");
        assert_eq!(versions[0].sha.as_str(), sha1);
        assert_eq!(versions[1].version, "v4.1.0");
    }

    #[test]
    fn test_tags_to_versions_keeps_v_prefix_as_published() {
        let sha = "a".repeat(40);
        let json = format!(r#"[{{"name": "4.2.0", "commit": {{"sha": "{sha}"}}}}]"#);
        let tags: Vec<GithubTag> = deps_core::github::parse_tags_page(json.as_bytes()).unwrap();
        let versions = tags_to_versions(tags);
        assert_eq!(versions[0].version, "4.2.0");
    }

    #[test]
    fn test_tags_to_versions_dedupes_by_normalized_semver_first_wins() {
        let first_sha = "a".repeat(40);
        let second_sha = "b".repeat(40);
        let json = format!(
            r#"[
            {{"name": "v1.0.0", "commit": {{"sha": "{first_sha}"}}}},
            {{"name": "1.0.0", "commit": {{"sha": "{second_sha}"}}}}
        ]"#
        );
        let tags: Vec<GithubTag> = deps_core::github::parse_tags_page(json.as_bytes()).unwrap();
        let versions = tags_to_versions(tags);
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].sha.as_str(), first_sha);
    }

    #[test]
    fn test_tags_to_versions_sorts_mixed_v_prefix_and_bare_by_semver() {
        // Sort order across different versions with mixed v-prefix/bare tags — distinct
        // from the dedupe test above, which mixes prefixes for the *same* version.
        let sha_a = "a".repeat(40);
        let sha_b = "b".repeat(40);
        let sha_c = "c".repeat(40);
        let json = format!(
            r#"[
            {{"name": "4.0.0", "commit": {{"sha": "{sha_a}"}}}},
            {{"name": "v5.0.0", "commit": {{"sha": "{sha_b}"}}}},
            {{"name": "v3.0.0", "commit": {{"sha": "{sha_c}"}}}}
        ]"#
        );
        let tags: Vec<GithubTag> = deps_core::github::parse_tags_page(json.as_bytes()).unwrap();
        let versions = tags_to_versions(tags);
        assert_eq!(
            versions
                .iter()
                .map(|v| v.version.as_str())
                .collect::<Vec<_>>(),
            vec!["v5.0.0", "4.0.0", "v3.0.0"]
        );
    }

    /// #2288: `alpha.3-1` is a revision of `alpha.3`, so it is listed below `alpha.4`, not first.
    #[test]
    fn test_tags_to_versions_orders_revision_prerelease_between_base_and_next() {
        let sha = "a".repeat(40);
        let entries = [
            "v4.0.0-alpha.4",
            "v4.0.0-alpha.3",
            "v4.0.0-alpha.8",
            "v4.0.0-alpha.3-1",
            "v4.0.0-alpha.6",
            "v4.0.0-alpha.5",
            "v4.0.0-alpha.7",
        ]
        .map(|name| format!(r#"{{"name": "{name}", "commit": {{"sha": "{sha}"}}}}"#))
        .join(",");
        let tags: Vec<GithubTag> =
            deps_core::github::parse_tags_page(format!("[{entries}]").as_bytes()).unwrap();
        let versions = tags_to_versions(tags);
        assert_eq!(
            versions
                .iter()
                .map(|v| v.version.as_str())
                .collect::<Vec<_>>(),
            [
                "v4.0.0-alpha.8",
                "v4.0.0-alpha.7",
                "v4.0.0-alpha.6",
                "v4.0.0-alpha.5",
                "v4.0.0-alpha.4",
                "v4.0.0-alpha.3-1",
                "v4.0.0-alpha.3",
            ]
        );
    }

    #[test]
    fn test_parse_tags_all_non_semver_skipped() {
        let sha = "a".repeat(40);
        let json = format!(r#"[{{"name": "latest", "commit": {{"sha": "{sha}"}}}}]"#);
        let tags: Vec<GithubTag> = deps_core::github::parse_tags_page(json.as_bytes()).unwrap();
        assert!(tags_to_versions(tags).is_empty());
    }

    #[test]
    fn test_tags_to_versions_rejects_tag_with_non_full_sha() {
        // Security S-3: a tag whose `commit.sha` is not a full 40-hex SHA must never
        // reach `TagIndex`/a version list, since it is later spliced verbatim into a
        // manifest text edit and a hover string with no other allowlist gate.
        let json = r#"[{"name": "v1.0.0", "commit": {"sha": "not-a-real-sha"}}]"#;
        let tags: Vec<GithubTag> = deps_core::github::parse_tags_page(json.as_bytes()).unwrap();
        assert!(tags_to_versions(tags).is_empty());
    }

    /// #1480 item 1 regression: a bad-SHA `v1.0.0` must not hide a later, SHA-valid
    /// `1.0.0` for the same normalized version — the bug the old implementation had
    /// because it deduped by normalized name *before* filtering on SHA validity, so the
    /// bad-SHA entry (rejected only afterward) still consumed the dedup slot.
    #[test]
    fn test_tags_to_versions_bad_sha_does_not_hide_later_valid_version() {
        let valid_sha = "a".repeat(40);
        let json = format!(
            r#"[
            {{"name": "v1.0.0", "commit": {{"sha": "not-a-real-sha"}}}},
            {{"name": "1.0.0", "commit": {{"sha": "{valid_sha}"}}}}
        ]"#
        );
        let tags: Vec<GithubTag> = deps_core::github::parse_tags_page(json.as_bytes()).unwrap();
        let versions = tags_to_versions(tags);
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version, "1.0.0");
        assert_eq!(versions[0].sha.as_str(), valid_sha);
    }

    // Pagination/validation helpers are now shared with `deps-swift` via
    // `deps_core::github` (#472); their unit tests moved there.

    // `RateLimitGate` mechanism tests moved to `deps_core::rate_limit` (#1205).

    fn mock_registry(base: &str, has_token: bool) -> GithubActionsRegistry {
        GithubActionsRegistry::for_test(Arc::new(HttpCache::new()), base, has_token)
    }

    fn github_tag(name: &str, sha: &str) -> GithubTag {
        let mut tag = GithubTag::default();
        tag.name = name.to_string();
        tag.commit.sha = sha.to_string();
        tag
    }

    fn tags_body(entries: &[(&str, &str)]) -> String {
        let items: Vec<String> = entries
            .iter()
            .map(|(name, sha)| format!(r#"{{"name": "{name}", "commit": {{"sha": "{sha}"}}}}"#))
            .collect();
        format!("[{}]", items.join(","))
    }

    #[test]
    fn test_populate_tag_index_emits_on_first_populate_and_changed_mapping_only() {
        let registry = mock_registry("http://localhost", false);
        let mut refreshes = registry.subscribe_tag_refreshes();
        let name = PackageName::new("actions/checkout");
        let (sha_a, sha_b) = ("a".repeat(40), "b".repeat(40));

        registry.populate_tag_index(&name, &[github_tag("v4", &sha_a)], ListCoverage::Complete);
        assert_eq!(refreshes.try_recv().ok(), Some(tag_index_event(&name)));

        registry.populate_tag_index(&name, &[github_tag("v4", &sha_a)], ListCoverage::Complete);
        assert_matches!(
            refreshes.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        );

        registry.populate_tag_index(&name, &[github_tag("v4", &sha_b)], ListCoverage::Complete);
        assert_eq!(refreshes.try_recv().ok(), Some(tag_index_event(&name)));

        registry.populate_tag_index(
            &name,
            &[github_tag("v4", &sha_b), github_tag("v4.1.0", &sha_b)],
            ListCoverage::Complete,
        );
        assert_eq!(refreshes.try_recv().ok(), Some(tag_index_event(&name)));
    }

    #[test]
    fn test_populate_tag_index_event_is_sent_after_the_index_is_replaced() {
        let registry = mock_registry("http://localhost", false);
        let mut refreshes = registry.subscribe_tag_refreshes();
        let name = PackageName::new("actions/checkout");
        let sha = "c".repeat(40);

        registry.populate_tag_index(&name, &[github_tag("v4", &sha)], ListCoverage::Complete);

        assert_eq!(refreshes.try_recv().unwrap(), tag_index_event(&name));
        let index = registry.tag_index().get(&name).map(|e| Arc::clone(&e));
        assert_eq!(
            index.and_then(|index| index.sha_for_tag("v4").cloned()),
            CommitSha::parse(&sha)
        );
    }

    #[test]
    fn test_populate_tag_index_without_subscriber_does_not_fail() {
        let registry = mock_registry("http://localhost", false);
        let name = PackageName::new("actions/checkout");
        registry.populate_tag_index(
            &name,
            &[github_tag("v4", &"d".repeat(40))],
            ListCoverage::Complete,
        );
        assert!(registry.tag_index.contains_key(&name));
    }

    #[test]
    fn test_clones_share_one_refresh_channel() {
        let registry = mock_registry("http://localhost", false);
        let clone = registry.clone();
        let mut refreshes = registry.subscribe_tag_refreshes();
        let name = PackageName::new("actions/checkout");
        clone.populate_tag_index(
            &name,
            &[github_tag("v4", &"e".repeat(40))],
            ListCoverage::Complete,
        );
        assert_eq!(refreshes.try_recv().ok(), Some(tag_index_event(&name)));
    }

    #[tokio::test]
    async fn test_get_versions_emits_tag_refresh_on_first_fetch() {
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/repos/actions/checkout/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(tags_body(&[("v4.2.0", &"a".repeat(40))]))
            .create_async()
            .await;
        let registry = mock_registry(&server.url(), false);
        let mut refreshes = registry.subscribe_tag_refreshes();

        registry.get_versions("actions/checkout").await.unwrap();

        assert_eq!(
            refreshes.try_recv().ok(),
            Some(tag_index_event(&PackageName::new("actions/checkout")))
        );
    }

    /// Completion fetches through `Registry::fetch_versions`, not the lifecycle path.
    #[tokio::test]
    async fn test_get_versions_from_completion_path_emits_tag_refresh() {
        use deps_core::parser::DependencySource;
        use deps_core::{FreshnessSettings, Registry};

        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/repos/actions/checkout/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(tags_body(&[("v4.2.0", &"a".repeat(40))]))
            .create_async()
            .await;
        let registry = mock_registry(&server.url(), false);
        let mut refreshes = registry.subscribe_tag_refreshes();
        let name = PackageName::new("actions/checkout");

        Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &name,
                source: &DependencySource::Registry,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(refreshes.try_recv().ok(), Some(tag_index_event(&name)));
    }

    #[tokio::test]
    async fn test_get_versions_populates_tag_index() {
        let sha = "abc123".repeat(7); // 42 chars, trimmed below to exactly 40
        #[expect(clippy::string_slice, reason = "40-char ASCII SHA fixture")]
        let sha = &sha[..40];
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/repos/actions/checkout/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name": "v4.2.0", "commit": {{"sha": "{sha}"}}}}]"#
            ))
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), false);
        let versions = registry.get_versions("actions/checkout").await.unwrap();
        assert_eq!(versions.len(), 1);

        let name = PackageName::new("actions/checkout");
        let index = registry.tag_index.get(&name).unwrap();
        assert_eq!(
            index.sha_for_tag("v4.2.0"),
            Some(&CommitSha::parse(sha).unwrap())
        );
        assert_eq!(
            index.tag_for_sha(&CommitSha::parse(sha).unwrap()),
            Some("v4.2.0")
        );
    }

    /// Regression for #503: a bare-major moving tag like `v4` fails
    /// `semver::Version::parse` (needs `major.minor.patch`), so it never appears in the
    /// semver-filtered `versions` list — but the SHA-pin index must still resolve it,
    /// since it's the most common real-world GitHub Actions pinning convention.
    #[tokio::test]
    async fn test_get_versions_populates_tag_index_for_bare_major_tag() {
        let sha = "abc123".repeat(7);
        #[expect(clippy::string_slice, reason = "40-char ASCII SHA fixture")]
        let sha = &sha[..40];
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/repos/actions/checkout/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name": "v4", "commit": {{"sha": "{sha}"}}}}]"#
            ))
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), false);
        let versions = registry.get_versions("actions/checkout").await.unwrap();
        assert!(
            versions.is_empty(),
            "a bare-major tag must not parse as a full semver version"
        );

        let name = PackageName::new("actions/checkout");
        let index = registry.tag_index.get(&name).unwrap();
        assert_eq!(
            index.sha_for_tag("v4"),
            Some(&CommitSha::parse(sha).unwrap()),
            "the SHA-pin index must resolve a bare-major tag even though it's not a version"
        );
        assert_eq!(
            index.tag_for_sha(&CommitSha::parse(sha).unwrap()),
            Some("v4")
        );
    }

    /// Regression for #503: a tag with a non-full-SHA `commit.sha` must still be excluded
    /// from the SHA-pin index, matching `tags_to_versions`' security S-3 filter — the raw
    /// tags list is no longer routed through that filter, so `populate_tag_index` must
    /// apply its own.
    #[tokio::test]
    async fn test_get_versions_tag_index_excludes_non_full_sha() {
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/repos/actions/checkout/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(r#"[{"name": "v4", "commit": {"sha": "not-a-real-sha"}}]"#)
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), false);
        registry.get_versions("actions/checkout").await.unwrap();

        let name = PackageName::new("actions/checkout");
        let index = registry.tag_index.get(&name).unwrap();
        assert!(index.is_empty());
    }

    /// #1722: a fetch that hits the page cap must mark the index `Truncated`; a fetch that
    /// ends on a partial page must leave it `Complete`.
    #[tokio::test]
    async fn test_get_versions_tag_index_records_coverage() {
        let sha = "a".repeat(40);
        let full_page: String = format!(
            "[{}]",
            (0..100)
                .map(|i| format!(r#"{{"name":"{i}.0.0","commit":{{"sha":"{sha}"}}}}"#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let mut server = mockito::Server::new_async().await;
        let _capped = server
            .mock("GET", "/repos/owner/capped/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(full_page)
            .create_async()
            .await;
        let _short = server
            .mock("GET", "/repos/owner/short/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name":"v1.0.0","commit":{{"sha":"{sha}"}}}}]"#
            ))
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), false);
        registry.get_versions("owner/capped").await.unwrap();
        registry.get_versions("owner/short").await.unwrap();

        let capped = registry
            .tag_index
            .get(&PackageName::new("owner/capped"))
            .unwrap();
        assert_eq!(capped.coverage(), ListCoverage::Truncated);
        let short = registry
            .tag_index
            .get(&PackageName::new("owner/short"))
            .unwrap();
        assert_eq!(short.coverage(), ListCoverage::Complete);
    }

    /// Regression for #503 critic S1: when two tags share one commit SHA — a moving
    /// bare-major tag and the precise release it currently points at — `sha_to_tag`
    /// must resolve to the semver-parseable one regardless of the raw `/tags` API's
    /// (undocumented) ordering, since a hover's `**Resolved**` line should name the
    /// precise release, not the moving alias.
    #[tokio::test]
    async fn test_get_versions_sha_to_tag_prefers_semver_tag_over_bare_moving_tag() {
        let sha = "a".repeat(40);
        let mut server = mockito::Server::new_async().await;
        // The moving tag ("v1") is listed before the precise release ("v0.1.15") —
        // mirrors the live ordering observed for softprops/action-gh-release.
        let _mock = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name": "v1", "commit": {{"sha": "{sha}"}}}}, {{"name": "v0.1.15", "commit": {{"sha": "{sha}"}}}}]"#
            ))
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), false);
        registry.get_versions("owner/repo").await.unwrap();

        let name = PackageName::new("owner/repo");
        let index = registry.tag_index.get(&name).unwrap();
        assert_eq!(
            index.tag_for_sha(&CommitSha::parse(&sha).unwrap()),
            Some("v0.1.15"),
            "sha_to_tag must prefer the semver-parseable tag over the bare moving one"
        );
        // tag_to_sha has no such ambiguity (keyed by the workflow's own literal ref
        // text) — both names must still resolve to the shared SHA.
        let expected_sha = CommitSha::parse(&sha).unwrap();
        assert_eq!(index.sha_for_tag("v1"), Some(&expected_sha));
        assert_eq!(index.sha_for_tag("v0.1.15"), Some(&expected_sha));
    }

    #[tokio::test]
    async fn test_get_versions_404_maps_to_package_not_found() {
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/repos/owner/missing/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(404)
            .with_body("{}")
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), false);
        let err = registry.get_versions("owner/missing").await.unwrap_err();
        assert_matches!(err, DepsError::PackageNotFound { .. });
    }

    #[tokio::test]
    async fn test_get_versions_403_no_token_gets_actionable_message() {
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(403)
            .with_body("{}")
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), false);
        let err = registry.get_versions("owner/repo").await.unwrap_err();
        // Guards the variant itself (#478), not just the text: a regression keeping the old
        // error type but the same `Display` text would pass a contains() check but fail here.
        assert_matches!(
            err,
            DepsError::RateLimited { .. },
            "expected DepsError::RateLimited, got {err:?}"
        );
        assert!(err.to_string().contains("GITHUB_TOKEN"));

        // A rate-limited fetch must classify as `Actionable` with the same hint, never `Transient`.
        let failure = err.fetch_failure();
        assert_matches!(&failure, deps_core::error::FetchFailure::Actionable(hint) if hint.contains("GITHUB_TOKEN"),
            "expected Actionable hint mentioning GITHUB_TOKEN, got {failure:?}"
        );

        // Same shape deps-lsp's document lifecycle threads into generate_diagnostics_from_cache.
        let fetch_failed: HashMap<String, deps_core::error::FetchFailure> =
            HashMap::from([("owner/repo".to_string(), failure)]);
        assert_matches!(
            fetch_failed.get("owner/repo"),
            Some(deps_core::error::FetchFailure::Actionable(_))
        );
    }

    #[tokio::test]
    async fn test_get_versions_403_trips_gate_and_short_circuits_next_call() {
        let mut server = mockito::Server::new_async().await;
        // `.expect(1)`: the second `get_versions` call below must NOT reach the network.
        let mock = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(403)
            .with_body("{}")
            .expect(1)
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), false);
        assert!(registry.get_versions("owner/repo").await.is_err());
        assert!(registry.rate_limit.is_tripped());

        let err = registry.get_versions("owner/repo").await.unwrap_err();
        assert!(err.to_string().contains("GITHUB_TOKEN"));
        mock.assert_async().await;
    }

    /// #1295 critic S3 regression test: once the gate is tripped by a *confirmed-evidence*
    /// 403, every subsequent short-circuited call within the cooldown window must keep
    /// reporting `verified: RateLimitEvidence::Confirmed` — not silently degrade to the unverified guess, which would
    /// make `test_util::unwrap_or_skip_github_rate_limit` panic instead of skip for every
    /// package after the first in a multi-package live test run (regressing #1297).
    #[tokio::test]
    async fn test_get_versions_403_confirmed_evidence_trip_stays_verified_on_short_circuit() {
        let mut server = mockito::Server::new_async().await;
        // `.expect(1)`: the second `get_versions` call below must NOT reach the network.
        let mock = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(403)
            .with_header("x-ratelimit-remaining", "0")
            .with_body("{}")
            .expect(1)
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), false);
        let first_err = registry.get_versions("owner/repo").await.unwrap_err();
        assert_matches!(
            first_err,
            DepsError::RateLimited {
                verified: RateLimitEvidence::Confirmed,
                ..
            }
        );
        assert!(registry.rate_limit.is_tripped());

        let second_err = registry.get_versions("owner/repo").await.unwrap_err();
        assert_matches!(
            second_err,
            DepsError::RateLimited {
                verified: RateLimitEvidence::Confirmed,
                ..
            },
            "short-circuited call must replay the verified trip, not degrade to unverified"
        );
        mock.assert_async().await;
    }

    /// Regression for critic S2 (#553 review): `paginate_tags` fetches a batch's pages
    /// concurrently via ordered `buffered`, which polls every in-flight future on each
    /// poll regardless of which one it's currently waiting to yield. So a discarded page
    /// that resolves *faster* than the partial page ending pagination still runs its
    /// whole future — including, pre-fix, `map_tags_error`'s `trip()` side effect —
    /// before that partial page is ever read. Page 1 is full (forces batching); page 2
    /// (the true last, partial page) is held back by an artificial delay, while page 3 —
    /// dispatched concurrently in the same batch — responds instantly with an untokened
    /// 403, guaranteeing it completes (and, pre-fix, trips the gate) before page 2's slow
    /// response is ever processed. Without the delay this race is timing-dependent
    /// against a fast local mock and does not reliably reproduce the bug.
    #[tokio::test]
    async fn test_get_versions_discarded_overfetch_page_403_does_not_trip_gate() {
        let sha = "a".repeat(40);
        let mut server = mockito::Server::new_async().await;
        let full_page: String = format!(
            "[{}]",
            (0..100)
                .map(|i| format!(r#"{{"name":"{i}.0.0","commit":{{"sha":"{sha}"}}}}"#))
                .collect::<Vec<_>>()
                .join(",")
        );

        let _page1 = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::UrlEncoded("page".into(), "1".into()))
            .with_status(200)
            .with_body(full_page)
            .create_async()
            .await;
        // Page 2 (partial last page) is slow so it's still unresolved when page 3's fast
        // 403 completes, forcing the discarded page's future to run to completion regardless.
        let _page2 = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::UrlEncoded("page".into(), "2".into()))
            .with_status(200)
            .with_chunked_body(move |w| {
                std::thread::sleep(std::time::Duration::from_millis(200));
                w.write_all(
                    format!(r#"[{{"name":"v1.0.0","commit":{{"sha":"{sha}"}}}}]"#).as_bytes(),
                )
            })
            .create_async()
            .await;
        // Page 3, in the same batch as page 2, responds instantly with an untokened 403 —
        // pre-fix this tripped the gate from inside the per-page closure regardless of
        // whether page 2 ends pagination before page 3's result is read.
        let page3 = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::UrlEncoded("page".into(), "3".into()))
            .with_status(403)
            .with_body("{}")
            .expect(1)
            .create_async()
            .await;
        // Pages 4-6 complete the batch; status/timing don't matter. Mocks stay registered
        // on `server` regardless of the returned handle's lifetime.
        for page in 4..=6 {
            let _ = server
                .mock("GET", "/repos/owner/repo/tags")
                .match_query(mockito::Matcher::UrlEncoded(
                    "page".into(),
                    page.to_string(),
                ))
                .with_status(403)
                .with_body("{}")
                .create_async()
                .await;
        }

        let registry = mock_registry(&server.url(), false);
        let result = registry.get_versions("owner/repo").await;

        assert!(
            result.is_ok(),
            "a discarded overfetch page's error must not fail the overall call: {result:?}"
        );
        assert!(
            !registry.rate_limit.is_tripped(),
            "a discarded overfetch page's 403 must not trip the shared rate-limit gate"
        );
        // Confirms page 3 was actually requested, proving this exercises the
        // overfetch-then-discard race and not a no-op.
        page3.assert_async().await;
    }

    #[tokio::test]
    async fn test_get_versions_403_with_token_does_not_trip_shared_gate() {
        // Critic M3: a 403 despite a valid GITHUB_TOKEN is scoped to this one repo and
        // must not disable GHA lookups workspace-wide.
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/repos/owner/private-repo/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(403)
            .with_body("{}")
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), true);
        let err = registry
            .get_versions("owner/private-repo")
            .await
            .unwrap_err();
        assert_matches!(err, DepsError::HttpStatus { status: 403, .. });
        assert!(!registry.rate_limit.is_tripped());
    }

    /// #1295: unlike the unconfirmed tokened 403 above, a 403 carrying confirmed
    /// `X-RateLimit-Remaining: 0` evidence is genuine tokened-quota exhaustion (5000/h),
    /// not a repo-scoped access restriction — it must still trip the shared gate even with a
    /// token configured.
    #[tokio::test]
    async fn test_get_versions_403_with_token_and_confirmed_evidence_trips_gate() {
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(403)
            .with_header("x-ratelimit-remaining", "0")
            .with_body("{}")
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), true);
        let err = registry.get_versions("owner/repo").await.unwrap_err();
        assert_matches!(
            err,
            DepsError::RateLimited {
                verified: RateLimitEvidence::Confirmed,
                ..
            }
        );
        assert!(registry.rate_limit.is_tripped());
    }

    #[tokio::test]
    async fn test_get_versions_rejects_invalid_owner_repo_with_zero_requests() {
        let registry = mock_registry("http://127.0.0.1:1", false);
        let err = registry.get_versions("../../etc/passwd").await.unwrap_err();
        assert_matches!(err, DepsError::InvalidOwnerRepo(_));
    }

    #[tokio::test]
    async fn test_get_latest_matching_finds_matching_version() {
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name": "v2.0.0", "commit": {{"sha": "{}"}}}}, {{"name": "v1.0.0", "commit": {{"sha": "{}"}}}}]"#,
                "a".repeat(40),
                "b".repeat(40)
            ))
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), false);
        let latest = registry
            .get_latest_matching("owner/repo", "^1.0.0")
            .await
            .unwrap();
        assert_eq!(
            latest.map(|v| v.version.to_string()),
            Some("v1.0.0".to_string())
        );
    }

    /// #2567: a full `vX.Y.Z` tag names one release, while a floating tag keeps its range.
    #[tokio::test]
    async fn test_2567_full_tag_requirement_matches_only_that_tag() {
        use deps_core::{PackageName, Registry, SelectionContext, VersionReq};

        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(tags_body(&[
                ("v4.6.0", &"a".repeat(40)),
                ("v4.0.1-rc.1", &"b".repeat(40)),
                ("v4.0.0", &"c".repeat(40)),
                ("3.0.0", &"d".repeat(40)),
                ("v3.6.0", &"e".repeat(40)),
            ]))
            .create_async()
            .await;
        let registry = mock_registry(&server.url(), false);
        let name = PackageName::new("owner/repo");
        let selection = SelectionContext::none();
        let versions: Vec<Box<dyn deps_core::Version>> = registry
            .get_versions("owner/repo")
            .await
            .unwrap()
            .into_iter()
            .map(|v| Box::new(v) as Box<dyn deps_core::Version>)
            .collect();

        for (requirement, expected) in [
            ("v4.0.0", Some("v4.0.0")),
            ("4.0.0", Some("v4.0.0")),
            ("v3.0.0", Some("3.0.0")),
            ("v4.0.1-rc.1", Some("v4.0.1-rc.1")),
            ("v4.0.2", None),
            ("v4.0.0+build", None),
            ("v4", Some("v4.6.0")),
            ("v4.0", Some("v4.6.0")),
            ("^4.0.0", Some("v4.6.0")),
        ] {
            let req = VersionReq::new(requirement);
            let latest = Registry::get_latest_matching(&registry, &name, &req, &selection)
                .await
                .unwrap()
                .map(|v| v.version_string().as_str().to_string());
            assert_eq!(
                latest.as_deref(),
                expected,
                "get_latest_matching {requirement}"
            );

            let selected = registry
                .select_latest_matching(&versions, &req, &selection)
                .map(|i| versions[i].version_string().as_str());
            assert_eq!(selected, expected, "select_latest_matching {requirement}");
        }
    }

    /// #1505 finding 3: an unparseable `req_str` used to be interpolated raw into the warn
    /// message text (`"Failed to parse version req '{}': {}"`), letting a manifest-declared
    /// version requirement forge a log line. `req` is now a `?`-Debug field, which escapes a
    /// raw newline to the two-character sequence `\n` rather than emitting a real line break.
    #[tokio::test]
    async fn test_1505_get_latest_matching_bad_req_does_not_forge_log_line() {
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name": "v1.0.0", "commit": {{"sha": "{}"}}}}]"#,
                "a".repeat(40)
            ))
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), false);
        let malicious_req = "not-a-req\r\n\x1b[31mERROR deps_lsp: FORGED";

        let log = deps_core::test_util::capture_tracing_output_async(async {
            let result = registry
                .get_latest_matching("owner/repo", malicious_req)
                .await
                .unwrap();
            assert!(result.is_none());
        })
        .await;

        assert_eq!(
            log.lines().count(),
            1,
            "a crafted req_str must not forge an extra log line: {log:?}"
        );
        assert!(
            !log.contains(malicious_req),
            "the raw, un-escaped payload (with its literal CR/ESC bytes) must not survive \
             intact: {log:?}"
        );
    }

    #[tokio::test]
    async fn test_select_latest_matching_wildcard_uses_existence_ladder() {
        use deps_core::{Registry, VersionReq};

        let versions: Vec<Box<dyn deps_core::Version>> = vec![Box::new(GithubActionsVersion {
            version: "v2.0.0-beta.1".into(),
            sha: deps_core::lsp_helpers::CommitSha::parse(&"a".repeat(40)).unwrap(),
            prerelease: true,
            published_at: None,
        })];
        let registry = mock_registry("http://127.0.0.1:1", false);
        let req = VersionReq::new("*");
        assert_eq!(
            registry.select_latest_matching(&versions, &req, &deps_core::SelectionContext::none()),
            Some(0)
        );
    }

    // #784: exercises the non-wildcard `semver::VersionReq` branch of select_latest_matching
    // — the wildcard/existence-ladder branch is covered by the test above.
    deps_core::registry_conformance! {
        mod github_actions_registry_conformance;
        build: mock_registry("http://127.0.0.1:1", false);
        select_latest_matching: {
            versions: vec![
                Box::new(GithubActionsVersion {
                    version: "v2.0.0".into(),
                    sha: deps_core::lsp_helpers::CommitSha::parse(&"a".repeat(40)).unwrap(),
                    prerelease: false,
                    published_at: None,
                }),
                Box::new(GithubActionsVersion {
                    version: "v1.0.0".into(),
                    sha: deps_core::lsp_helpers::CommitSha::parse(&"a".repeat(40)).unwrap(),
                    prerelease: false,
                    published_at: None,
                }),
            ];
            req: "^1.0.0";
            expected_index: 1;
        };
    }

    #[test]
    fn test_evict_in_flight_never_evicts_held_lock() {
        // Deterministic, not probabilistic (critic M4): every entry but one is held, so
        // exactly one has `strong_count() == 1` — a missing filter would pass ~1-in-257 times.
        let map: DashMap<PackageName, Arc<tokio::sync::Mutex<()>>> = DashMap::new();
        let unheld_key = PackageName::new("owner/unheld");
        let mut still_held = Vec::new();

        for i in 0..MAX_IN_FLIGHT_ENTRIES {
            let key = PackageName::new(format!("owner/held{i}"));
            let lock = Arc::new(tokio::sync::Mutex::new(()));
            still_held.push(Arc::clone(&lock));
            map.insert(key, lock);
        }
        map.insert(unheld_key.clone(), Arc::new(tokio::sync::Mutex::new(())));
        assert!(map.len() >= MAX_IN_FLIGHT_ENTRIES);
        // `still_held` must live at least this long: each pushed `Arc` clone keeps its
        // entry's `strong_count() > 1` (in-flight) for the eviction call below.
        assert_eq!(still_held.len(), MAX_IN_FLIGHT_ENTRIES);

        evict_in_flight_if_full(&map);

        assert!(
            !map.contains_key(&unheld_key),
            "the only unheld entry must be the one evicted"
        );
        for i in 0..MAX_IN_FLIGHT_ENTRIES {
            assert!(
                map.contains_key(&PackageName::new(format!("owner/held{i}"))),
                "a held (in-flight) coalescing lock must never be evicted"
            );
        }
        drop(still_held);
    }

    #[test]
    fn test_evict_in_flight_evicts_an_unheld_lock_when_full() {
        let map: DashMap<PackageName, Arc<tokio::sync::Mutex<()>>> = DashMap::new();
        for i in 0..MAX_IN_FLIGHT_ENTRIES {
            map.insert(
                PackageName::new(format!("owner/repo{i}")),
                Arc::new(tokio::sync::Mutex::new(())),
            );
        }
        evict_in_flight_if_full(&map);
        assert_eq!(map.len(), MAX_IN_FLIGHT_ENTRIES - 1);
    }

    #[tokio::test]
    async fn test_concurrent_get_versions_for_same_repo_both_succeed() {
        // `HttpCache` always revalidates (RFC 7232 ETag) even on a hit, so a strict "one
        // HTTP request" assertion doesn't hold here; `test_acquire_in_flight_lock_returns_shared_arc`
        // covers the actual coalescing guarantee — this only proves it never breaks a
        // concurrent pair of calls for the same repository.
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name": "v1.0.0", "commit": {{"sha": "{}"}}}}]"#,
                "a".repeat(40)
            ))
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), false);
        let (a, b) = tokio::join!(
            registry.get_versions("owner/repo"),
            registry.get_versions("owner/repo")
        );
        assert!(a.is_ok());
        assert!(b.is_ok());
    }

    #[test]
    fn test_acquire_in_flight_lock_returns_shared_arc_for_same_repo() {
        let registry = mock_registry("http://127.0.0.1:1", false);
        let a = registry.acquire_in_flight_lock(&PackageName::new("owner/repo"));
        let b = registry.acquire_in_flight_lock(&PackageName::new("owner/repo"));
        assert!(Arc::ptr_eq(&a, &b));
    }

    #[test]
    fn test_acquire_in_flight_lock_returns_distinct_arc_for_different_repos() {
        let registry = mock_registry("http://127.0.0.1:1", false);
        let a = registry.acquire_in_flight_lock(&PackageName::new("owner/repo-a"));
        let b = registry.acquire_in_flight_lock(&PackageName::new("owner/repo-b"));
        assert!(!Arc::ptr_eq(&a, &b));
    }

    /// Regression for #472 critic M3: `get_versions` must label its pagination-cap
    /// truncation warning `EcosystemId::GithubActions`, not some other ecosystem's id. A
    /// hardcoded/rearranged `paginate_tags(EcosystemId::GithubActions, ...)` call site
    /// would silently break this without failing any other test, since `deps_core::github`'s
    /// own tests only exercise `paginate_tags` with an arbitrary `EcosystemId`.
    #[tokio::test]
    async fn test_get_versions_pagination_cap_warning_is_labeled_github_actions() {
        use deps_core::test_util::capture_tracing_output_async;

        let sha = "a".repeat(40);
        let mut server = mockito::Server::new_async().await;
        let full_page: String = format!(
            "[{}]",
            (0..100)
                .map(|i| format!(r#"{{"name":"{i}.0.0","commit":{{"sha":"{sha}"}}}}"#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let _mock = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(full_page)
            .expect(deps_core::github::MAX_TAG_PAGES as usize)
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), false);
        let output = capture_tracing_output_async(async {
            registry.get_versions("owner/repo").await.unwrap();
        })
        .await;

        assert!(output.contains("github-actions"), "output was: {output}");
        assert!(output.contains("cap"), "output was: {output}");
    }

    // --- attach_publish_times (#486) ---

    #[test]
    fn test_attach_publish_times_match_strips_v_prefix() {
        // `version` keeps its `v` prefix, but `dates`'s keys are normalized — the join
        // must strip it before looking up.
        let mut versions = vec![GithubActionsVersion {
            version: "v4.2.0".into(),
            sha: deps_core::lsp_helpers::CommitSha::parse(&"a".repeat(40)).unwrap(),
            prerelease: false,
            published_at: None,
        }];
        let published = PublishTime::parse_rfc3339("2026-01-02T08:56:05Z").unwrap();
        let dates = HashMap::from([("4.2.0".to_string(), published)]);
        attach_publish_times(&mut versions, &dates);
        assert_eq!(versions[0].published_at, Some(published));
    }

    #[test]
    fn test_attach_publish_times_missing_release_stays_none() {
        let mut versions = vec![GithubActionsVersion {
            version: "v4.2.0".into(),
            sha: deps_core::lsp_helpers::CommitSha::parse(&"a".repeat(40)).unwrap(),
            prerelease: false,
            published_at: None,
        }];
        attach_publish_times(&mut versions, &HashMap::new());
        assert_eq!(versions[0].published_at, None);
    }

    // --- Registry::get_versions_with: freshness.is_enabled() gate (#486) ---

    #[tokio::test]
    async fn test_get_versions_with_disabled_freshness_skips_release_dates_fetch() {
        use deps_core::{FreshnessSettings, Registry};

        let mut server = mockito::Server::new_async().await;
        let sha = "a".repeat(40);
        let _tags_mock = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name": "v1.0.0", "commit": {{"sha": "{sha}"}}}}]"#
            ))
            .create_async()
            .await;
        // Asserted at the end: the disabled path must never touch the releases
        // endpoint at all, not merely tolerate it failing.
        let releases_mock = server
            .mock("GET", "/repos/owner/repo/releases")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body("[]")
            .expect(0)
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), true);
        let name = PackageName::new("owner/repo");
        let freshness = FreshnessSettings::Disabled;

        let versions = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &name,
                source: &deps_core::DependencySource::Registry,
                freshness,
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(versions.len(), 1);
        assert!(versions.iter().all(|v| v.published_at().is_none()));
        releases_mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_get_versions_with_enabled_freshness_attaches_publish_dates() {
        use deps_core::{FreshnessSettings, Registry};

        let mut server = mockito::Server::new_async().await;
        let sha = "a".repeat(40);
        let _tags_mock = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name": "v1.0.0", "commit": {{"sha": "{sha}"}}}}]"#
            ))
            .create_async()
            .await;
        let _releases_mock = server
            .mock("GET", "/repos/owner/repo/releases")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(
                r#"[{"tag_name": "v1.0.0", "published_at": "2026-01-02T08:56:05Z", "draft": false}]"#,
            )
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), true);
        let name = PackageName::new("owner/repo");
        let freshness = FreshnessSettings::default();

        let versions = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &name,
                source: &deps_core::DependencySource::Registry,
                freshness,
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(versions.len(), 1);
        assert!(versions.iter().all(|v| v.published_at().is_some()));
    }

    #[tokio::test]
    async fn test_get_versions_with_enabled_freshness_missing_release_stays_none() {
        use deps_core::{FreshnessSettings, Registry};

        let mut server = mockito::Server::new_async().await;
        let sha = "a".repeat(40);
        let _tags_mock = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name": "v1.0.0", "commit": {{"sha": "{sha}"}}}}]"#
            ))
            .create_async()
            .await;
        // The repo has releases, but none for this tag.
        let _releases_mock = server
            .mock("GET", "/repos/owner/repo/releases")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(
                r#"[{"tag_name": "v0.9.0", "published_at": "2025-01-01T00:00:00Z", "draft": false}]"#,
            )
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), true);
        let name = PackageName::new("owner/repo");
        let freshness = FreshnessSettings::default();

        let versions = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &name,
                source: &deps_core::DependencySource::Registry,
                freshness,
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(versions.len(), 1);
        assert!(versions.iter().all(|v| v.published_at().is_none()));
    }

    #[tokio::test]
    async fn test_get_versions_with_enabled_freshness_releases_fetch_error_falls_back_to_none() {
        use deps_core::{FreshnessSettings, Registry};

        let mut server = mockito::Server::new_async().await;
        let sha = "a".repeat(40);
        let _tags_mock = server
            .mock("GET", "/repos/owner/repo/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name": "v1.0.0", "commit": {{"sha": "{sha}"}}}}]"#
            ))
            .create_async()
            .await;
        let _releases_mock = server
            .mock("GET", "/repos/owner/repo/releases")
            .match_query(mockito::Matcher::Any)
            .with_status(500)
            .create_async()
            .await;
        // The tags fetch must still succeed even though the releases fetch errors:
        // `ReleaseDatesCache::fetch` treats any fetch failure as an empty map, never
        // propagated into the tags fetch's own success.
        let registry = mock_registry(&server.url(), true);
        let name = PackageName::new("owner/repo");
        let freshness = FreshnessSettings::default();

        let versions = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &name,
                source: &deps_core::DependencySource::Registry,
                freshness,
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(versions.len(), 1);
        assert!(versions.iter().all(|v| v.published_at().is_none()));
    }

    /// #1683: the canonical `owner/repo` casing comes from the tags response's `commit.url`.
    #[tokio::test]
    async fn test_get_versions_records_canonical_repo_name_from_commit_url() {
        let sha = "a".repeat(40);
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/repos/azure/setup-kubectl/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name": "v4.0.0", "commit": {{"sha": "{sha}", "url": "https://api.github.com/repos/Azure/setup-kubectl/commits/{sha}"}}}}]"#
            ))
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), false);
        registry.get_versions("azure/setup-kubectl").await.unwrap();

        let index = registry
            .tag_index
            .get(&PackageName::new("azure/setup-kubectl"))
            .unwrap();
        assert_eq!(
            index.canonical_repo_name().map(CanonicalRepoName::as_str),
            Some("Azure/setup-kubectl")
        );
    }

    #[tokio::test]
    async fn test_get_versions_without_commit_url_leaves_canonical_repo_name_unset() {
        let sha = "a".repeat(40);
        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", "/repos/azure/setup-kubectl/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name": "v4.0.0", "commit": {{"sha": "{sha}"}}}}]"#
            ))
            .create_async()
            .await;

        let registry = mock_registry(&server.url(), false);
        registry.get_versions("azure/setup-kubectl").await.unwrap();

        let index = registry
            .tag_index
            .get(&PackageName::new("azure/setup-kubectl"))
            .unwrap();
        assert!(index.canonical_repo_name().is_none());
    }

    /// #1683: the first parsable `commit.url` wins; an invalid earlier one is skipped, and a
    /// repository with no tags never confirms a name.
    #[tokio::test]
    async fn test_get_versions_canonical_repo_name_scans_past_invalid_urls_and_needs_tags() {
        let sha = "a".repeat(40);
        let bad =
            format!(r#"{{"name": "v4.1.0", "commit": {{"sha": "{sha}", "url": "not-a-url"}}}}"#);
        let good = format!(
            r#"{{"name": "v4.0.0", "commit": {{"sha": "{sha}", "url": "https://api.github.com/repos/Azure/setup-kubectl/commits/{sha}"}}}}"#
        );
        for (body, expected) in [
            (format!("[{bad},{good}]"), Some("Azure/setup-kubectl")),
            (format!("[{bad}]"), None),
            ("[]".to_string(), None),
        ] {
            let mut server = mockito::Server::new_async().await;
            let _mock = server
                .mock("GET", "/repos/azure/setup-kubectl/tags")
                .match_query(mockito::Matcher::Any)
                .with_status(200)
                .with_body(body.clone())
                .create_async()
                .await;

            let registry = mock_registry(&server.url(), false);
            registry.get_versions("azure/setup-kubectl").await.unwrap();

            let index = registry
                .tag_index
                .get(&PackageName::new("azure/setup-kubectl"))
                .unwrap();
            assert_eq!(
                index.canonical_repo_name().map(CanonicalRepoName::as_str),
                expected,
                "{body}"
            );
        }
    }
}

#[cfg(test)]
mod endpoint_tests {
    use std::sync::Arc;

    use deps_core::github::GITHUB_API;
    use deps_core::{
        DependencySource, EgressTier, HttpCache, PackageName, Registry, RegistryEndpoint,
    };

    use super::GithubActionsRegistry;

    #[test]
    fn endpoint_for_is_the_github_api_on_baseline_egress() {
        let registry = GithubActionsRegistry::new(Arc::new(HttpCache::new()));
        let expected = RegistryEndpoint::from_base_str(GITHUB_API, EgressTier::Baseline);

        let endpoint = registry.endpoint_for(&PackageName::new("o/r"), &DependencySource::Registry);

        assert_ne!(expected, RegistryEndpoint::Unresolved);
        assert_eq!(endpoint, expected);
    }
}
