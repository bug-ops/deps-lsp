//! `GitlabCiRegistry` — the `deps_core::Registry` implementation for GitLab CI.
//!
//! Routes every dependency against its `(host, endpoint)` route (spec §7a), a process-wide
//! route table capped at [`deps_core::registry::MAX_ALTERNATE_REGISTRIES`] (spec §4.6), and
//! a per-host rate-limit gate (spec §9.3).

use dashmap::DashMap;
use deps_core::error::{DepsError, RateLimitEvidence, Result};
use deps_core::github::RepoPath;
use deps_core::github::{normalize_tag, semver_tags_newest_first};
use deps_core::lsp_helpers::{
    BranchEvidence, CommitLineage, CommitSha, DefaultBranchMembership, GitTagVersion,
    LowercaseNaming, NormalizeName, PathHistory, PathQuestion, PathSource, ProbeAnswer,
    ProbeBackend, ProbeKind, ProbePlan, ProbeRef, ProbeReport, ProbeStores, TagIndex,
    branch_answer, compare_tags, parsed_answer, run_probe_pass,
};
use deps_core::pagination::ListCoverage;
use deps_core::rate_limit::{DEFAULT_COOLDOWN_SECS, ProbeAllowance, RateLimitGate};
use deps_core::registry::{CapResult, KeyShape, register_capped};
use deps_core::{
    EcosystemId, NormalizedName, PackageName, PublishTime, RefreshEvents, RefreshSender,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::client::{
    GitlabApiClient, GitlabRelease, GitlabTag, MAX_GITLAB_PAGES, MergeBaseRef,
    gitlab_rate_limit_error, parse_merge_base, parse_releases_page, parse_tags_page,
};
use crate::host::GitlabHost;
use crate::types::{EndpointKind, GitlabCiVersion, GitlabRoute, PinStyle};
use deps_core::RegistryEndpoint;

/// The tag or release index of every fetched project, keyed by the endpoint and the project's
/// normalized spelling.
///
/// Two spellings of one project share an entry, and the registry fetches the project once under
/// whichever it sees first. Every reader and writer goes through this type, which owns the
/// normalization, so no caller can look an index up under a different key space than it was
/// stored under.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use deps_core::PackageName;
/// use deps_core::lsp_helpers::TagIndex;
/// use deps_gitlab_ci::EndpointKind;
/// use deps_gitlab_ci::registry::ProjectIndexes;
///
/// let indexes = ProjectIndexes::default();
/// indexes.insert(
///     (EndpointKind::Tags, PackageName::new("GitLab.com/Org/Proj")),
///     Arc::new(TagIndex::default()),
/// );
/// assert!(indexes.get(&(EndpointKind::Tags, PackageName::new("gitlab.com/org/proj"))).is_some());
/// assert!(indexes.get(&(EndpointKind::Releases, PackageName::new("gitlab.com/org/proj"))).is_none());
/// ```
#[derive(Debug, Default)]
pub struct ProjectIndexes(DashMap<(EndpointKind, NormalizedName), Arc<TagIndex>>);

impl ProjectIndexes {
    fn key(key: &(EndpointKind, PackageName)) -> (EndpointKind, NormalizedName) {
        (key.0, LowercaseNaming.normalize_package_name(&key.1))
    }

    /// The index of the project `key` spells under its endpoint.
    #[must_use]
    pub fn get(&self, key: &(EndpointKind, PackageName)) -> Option<Arc<TagIndex>> {
        self.0.get(&Self::key(key)).map(|index| Arc::clone(&index))
    }

    /// Stores `index`, returning the one it replaced.
    pub fn insert(
        &self,
        key: (EndpointKind, PackageName),
        index: Arc<TagIndex>,
    ) -> Option<Arc<TagIndex>> {
        self.0.insert(Self::key(&key), index)
    }

    /// Whether the project `key` spells has an index under its endpoint.
    #[must_use]
    pub fn contains_key(&self, key: &(EndpointKind, PackageName)) -> bool {
        self.0.contains_key(&Self::key(key))
    }

    /// Number of indexes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there is no index.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Forgets every index.
    pub fn clear(&self) {
        self.0.clear();
    }
}

/// Display name for the registry backing GitLab CI version lookups.
pub const REGISTRY: &str = "GitLab";

/// Maximum number of [`GitlabCiRegistry::tag_index`] entries.
const MAX_TAG_INDEX_ENTRIES: usize = 256;

/// Populates one [`TagIndex`] entry from raw `(name, sha)` pairs — independent of whatever
/// semver filter the caller's own version-list conversion (`tags_to_versions`) applies.
///
/// A non-semver-shaped tag (e.g. a literal tool-name tag like `cargo-deny`, or a bare-major
/// moving tag) would otherwise never reach a `TagIndex` entry for a `project:` include,
/// since `tags_to_versions` silently drops anything that doesn't parse as a full
/// `major.minor.patch` semver — making the registry-confirmed-`PinStyle::Branch` diagnostic
/// path (issue #551's discipline) and any future SHA-pin quickfix widening unreachable in
/// production for such a tag (validation finding C1). Mirrors
/// `deps_github_actions::registry::GithubActionsRegistry::populate_tag_index`'s identical
/// "index straight from the raw response" fix for the same class of bug. Still gated on
/// [`deps_core::lsp_helpers::is_full_sha`] (security S-3): the SHA is later spliced
/// verbatim into a manifest text edit and a hover string.
///
/// Announces the project through `refreshes` when the index first appears or observably
/// changes (the payload is the project name, not the endpoint: a rescan triggered for the
/// other endpoint's unchanged index is harmless).
pub(crate) fn populate_tag_index_entries<'a>(
    refreshes: &RefreshSender,
    index: &ProjectIndexes,
    key: (EndpointKind, PackageName),
    entries: impl Iterator<Item = (&'a str, &'a str)>,
    coverage: ListCoverage,
) {
    let valid: Vec<(&str, CommitSha)> = entries
        .filter_map(|(name, sha)| Some((name, CommitSha::parse(sha)?)))
        .collect();
    let built =
        TagIndex::from_tags(valid.iter().map(|(name, sha)| (*name, sha))).with_coverage(coverage);
    let normalized = ProjectIndexes::key(&key);
    refreshes.replace(
        &index.0,
        normalized.clone(),
        &normalized.1,
        built,
        MAX_TAG_INDEX_ENTRIES,
    );
}

/// Converts a fetched tags page into a newest-first, semver-filtered version list.
///
/// Drops any tag whose `commit.id` is not a full 40-hex SHA (security S-3 precedent from
/// `deps-github-actions`): a `GitlabCiVersion`'s `sha` is later spliced verbatim into hover
/// text.
fn tags_to_versions(tags: Vec<GitlabTag>) -> Vec<GitlabCiVersion> {
    semver_tags_newest_first(
        tags,
        |tag| tag.name.as_str(),
        |tag, _normalized, parsed| {
            let sha = CommitSha::parse(&tag.commit.id)?;
            let prerelease = !parsed.pre.is_empty();
            Some(GitlabCiVersion {
                version: tag.name.into(),
                sha: Some(sha),
                prerelease,
                published_at: None,
            })
        },
    )
}

/// Converts a fetched releases page into a version list — deliberately **not**
/// semver-filtered, unlike [`tags_to_versions`]: [`crate::component::resolve_component_pin`]'s
/// exact-match/branch step (FR-007) must be able to match a release whose name doesn't look
/// like a version at all (e.g. a release literally named `stable`), so every release with a
/// valid commit SHA is kept. Semver-parseable entries sort newest-first; non-parseable ones
/// keep their release-date-descending fetch order and sort after (stable sort).
fn releases_to_versions(releases: Vec<GitlabRelease>) -> Vec<GitlabCiVersion> {
    let mut versions: Vec<GitlabCiVersion> = releases
        .into_iter()
        .filter_map(|r| {
            let sha = CommitSha::parse(&r.commit.id)?;
            let published_at = r
                .released_at
                .as_deref()
                .and_then(PublishTime::parse_rfc3339);
            let prerelease =
                semver::Version::parse(normalize_tag(&r.tag_name)).is_ok_and(|v| !v.pre.is_empty());
            Some(GitlabCiVersion {
                version: r.tag_name.into(),
                sha: Some(sha),
                prerelease,
                published_at,
            })
        })
        .collect();

    versions.sort_by(|a, b| {
        match (
            semver::Version::parse(normalize_tag(a.version.as_str())),
            semver::Version::parse(normalize_tag(b.version.as_str())),
        ) {
            // Same order as `semver_tags_newest_first`: release precedence, then full SemVer so
            // build-metadata twins keep a stable order.
            (Ok(pa), Ok(pb)) => compare_tags(b.version.as_str(), a.version.as_str())
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| pb.cmp(&pa)),
            (Ok(_), Err(_)) => std::cmp::Ordering::Less,
            (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
            (Err(_), Err(_)) => std::cmp::Ordering::Equal,
        }
    });
    versions
}

/// The path of a project on its GitLab host (`group/subgroup/project`), the part of a
/// host-qualified dependency name that the API addresses it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProjectPath(String);

impl ProjectPath {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Derives the [`ProjectPath`] (and, for a [`EndpointKind::Releases`] route, strips the trailing
/// component-name segment) from a host-qualified `name` (spec §3.1) and the route's bare
/// host.
pub(crate) fn project_path_from_name(
    name: &str,
    host_bare: &str,
    endpoint: EndpointKind,
) -> Option<ProjectPath> {
    let remainder = name.strip_prefix(host_bare)?.strip_prefix('/')?;
    match endpoint {
        EndpointKind::Tags => Some(ProjectPath(remainder.to_string())),
        EndpointKind::Releases => remainder
            .rsplit_once('/')
            .map(|(path, _component)| ProjectPath(path.to_string())),
    }
}

/// `deps_core::Registry` implementation for GitLab CI, routing every fetch across the
/// registered `(host, endpoint)` table (spec §7a).
#[derive(Clone)]
pub struct GitlabCiRegistry {
    client: Arc<GitlabApiClient>,
    routes: Arc<DashMap<String, GitlabRoute>>,
    /// Per-host (not process-wide, spec §9.3) gate: one self-hosted instance rate-limiting
    /// must not disable lookups against `gitlab.com` or any other host.
    rate_limits: Arc<DashMap<GitlabHost, Arc<RateLimitGate>>>,
    tag_index: Arc<ProjectIndexes>,
    tag_refreshes: RefreshSender,
    /// Branch and commit evidence gathered by background probes, and the latest release each
    /// tags fetch saw. Shared with the formatter, which reads it synchronously.
    probe_stores: Arc<ProbeStores>,
    /// One probe budget per host (spec 086 FR-021), created on first use from that host's
    /// quota meter, token binding and rate-limit gate.
    probe_allowances: Arc<DashMap<GitlabHost, Arc<ProbeAllowance>>>,
    /// Which included files are missing at which refs, shared with the formatter.
    path_evidence: Arc<PathHistory>,
}

/// Where a path question is asked: the host and the project on it.
pub(crate) type FileLocator = (GitlabHost, String);

/// The GitLab repository files API as a [`PathSource`].
struct FilesApi<'a>(&'a GitlabApiClient);

impl PathSource<FileLocator> for FilesApi<'_> {
    fn fetch_path<'a>(
        &'a self,
        (host, project_path): &'a FileLocator,
        path: &'a RepoPath,
        target: &'a ProbeRef,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.0
                .fetch_file_at_ref(host, project_path, path, target)
                .await
                .map(drop)
        })
    }
}

/// What one document asks one GitLab host: the plan, and the project path of each project the
/// plan names (the plan itself carries the host-qualified name).
pub(crate) struct HostProbePlan {
    pub(crate) host: GitlabHost,
    pub(crate) plan: ProbePlan,
    pub(crate) projects: HashMap<PackageName, ProjectPath>,
}

/// Asks one GitLab host the probe questions.
///
/// `404` on the branch endpoint is the only authoritative negative; every other failure is
/// inconclusive and stores nothing.
struct GitlabProbeBackend<'a> {
    client: &'a GitlabApiClient,
    host: &'a GitlabHost,
    projects: &'a HashMap<PackageName, ProjectPath>,
}

impl GitlabProbeBackend<'_> {
    /// One merge-base request, read through `parse`; a project the plan does not name is
    /// inconclusive without a request.
    async fn merge_base_answer<T>(
        &self,
        kind: ProbeKind,
        package: &PackageName,
        first: MergeBaseRef<'_>,
        pin: &CommitSha,
        parse: impl FnOnce(&CommitSha) -> T,
    ) -> ProbeAnswer<T> {
        let Some(path) = self.projects.get(package) else {
            return ProbeAnswer::Inconclusive;
        };
        let result = self
            .client
            .fetch_merge_base(self.host, path.as_str(), first, pin)
            .await;
        parsed_answer(kind, result, |body| {
            parse_merge_base(&body).map(|base| parse(&base))
        })
    }
}

impl ProbeBackend for GitlabProbeBackend<'_> {
    fn branch<'a>(
        &'a self,
        package: &'a PackageName,
        git_ref: &'a ProbeRef,
    ) -> deps_core::ecosystem::BoxFuture<'a, ProbeAnswer<BranchEvidence>> {
        Box::pin(async move {
            let Some(path) = self.projects.get(package) else {
                return ProbeAnswer::Inconclusive;
            };
            branch_answer(
                self.client
                    .fetch_branch(self.host, path.as_str(), git_ref)
                    .await,
            )
        })
    }

    fn lineage<'a>(
        &'a self,
        package: &'a PackageName,
        latest: &'a CommitSha,
        pin: &'a CommitSha,
    ) -> deps_core::ecosystem::BoxFuture<'a, ProbeAnswer<CommitLineage>> {
        Box::pin(async move {
            self.merge_base_answer(
                ProbeKind::Lineage,
                package,
                MergeBaseRef::Commit(latest),
                pin,
                |base| CommitLineage::from_merge_base(base, latest, pin),
            )
            .await
        })
    }

    fn membership<'a>(
        &'a self,
        package: &'a PackageName,
        pin: &'a CommitSha,
    ) -> deps_core::ecosystem::BoxFuture<'a, ProbeAnswer<DefaultBranchMembership>> {
        Box::pin(async move {
            self.merge_base_answer(
                ProbeKind::Membership,
                package,
                MergeBaseRef::DefaultBranchHead,
                pin,
                |base| DefaultBranchMembership::from_merge_base(base, pin),
            )
            .await
        })
    }
}

impl GitTagVersion for GitlabCiVersion {
    fn tag(&self) -> &str {
        self.version.as_str()
    }

    fn is_prerelease(&self) -> bool {
        self.prerelease
    }

    fn commit(&self) -> Option<&CommitSha> {
        self.sha.as_ref()
    }
}

impl GitlabCiRegistry {
    /// Creates a new registry sharing `client`.
    #[must_use]
    pub fn new(client: Arc<GitlabApiClient>) -> Self {
        Self {
            client,
            routes: Arc::new(DashMap::new()),
            rate_limits: Arc::new(DashMap::new()),
            tag_index: Arc::new(ProjectIndexes::default()),
            tag_refreshes: RefreshSender::new(),
            probe_stores: Arc::new(ProbeStores::default()),
            probe_allowances: Arc::new(DashMap::new()),
            path_evidence: Arc::new(PathHistory::default()),
        }
    }

    /// Keeps the latest release and the older-target window of `name` from one fetched list.
    fn record_release_evidence(&self, name: &PackageName, newest_first: &[GitlabCiVersion]) {
        self.probe_stores.record_latest_from(name, newest_first);
        self.path_evidence
            .record_releases(LowercaseNaming.normalize_package_name(name), newest_first);
    }

    /// The path evidence this registry fills, shared with its formatter.
    pub(crate) fn path_evidence(&self) -> Arc<PathHistory> {
        Arc::clone(&self.path_evidence)
    }

    /// Asks whether the included files exist, within each host's probe budget.
    pub(crate) async fn run_path_probes(
        &self,
        questions: Vec<PathQuestion<FileLocator>>,
    ) -> ProbeReport {
        let mut by_host: HashMap<GitlabHost, Vec<PathQuestion<FileLocator>>> = HashMap::new();
        for question in questions {
            let asked = by_host.entry(question.locator.0.clone()).or_default();
            if !asked.contains(&question) {
                asked.push(question);
            }
        }
        let mut report = ProbeReport::default();
        for (host, questions) in by_host {
            let outcome = self
                .path_evidence
                .paths
                .probe(
                    &questions,
                    &FilesApi(&self.client),
                    &self.probe_allowance(&host),
                    &self.tag_refreshes,
                )
                .await;
            report = report.merge(outcome);
        }
        report
    }

    /// The probe evidence this registry fills, shared with a
    /// [`crate::formatter::GitlabCiFormatter`] through
    /// [`crate::formatter::GitlabCiFormatter::with_probe_stores`].
    #[must_use]
    pub fn probe_stores(&self) -> Arc<ProbeStores> {
        Arc::clone(&self.probe_stores)
    }

    fn probe_allowance(&self, host: &GitlabHost) -> Arc<ProbeAllowance> {
        Arc::clone(
            self.probe_allowances
                .entry(host.clone())
                .or_insert_with(|| {
                    Arc::new(ProbeAllowance::new(
                        self.client.probe_credential(host),
                        self.client.quota_meter(host),
                        self.rate_limit_gate(host),
                    ))
                })
                .value(),
        )
    }

    /// Runs each host's plan within that host's probe budget and announces every project whose
    /// evidence changed as a [`deps_core::RefreshEvent::ProbeEvidence`].
    pub(crate) async fn run_probes(&self, plans: &[HostProbePlan]) -> ProbeReport {
        let mut report = ProbeReport::default();
        for host_plan in plans {
            let backend = GitlabProbeBackend {
                client: &self.client,
                host: &host_plan.host,
                projects: &host_plan.projects,
            };
            let outcome = run_probe_pass(
                &host_plan.plan,
                &backend,
                &self.probe_allowance(&host_plan.host),
                &self.probe_stores,
                &self.tag_refreshes,
            )
            .await;
            report = report.merge(outcome.report);
        }
        report
    }

    /// Subscribes to tag-index refresh events: the project's [`PackageName`] is sent when a
    /// tags or releases fetch first populates its index or observably changes it
    /// ([`TagIndex::observably_differs`]), after the index has been replaced.
    #[must_use]
    pub fn subscribe_tag_refreshes(&self) -> RefreshEvents {
        self.tag_refreshes.subscribe()
    }

    /// Shares this registry's [`TagIndex`] map with [`crate::formatter::GitlabCiFormatter`].
    #[must_use]
    pub fn tag_index(&self) -> Arc<ProjectIndexes> {
        Arc::clone(&self.tag_index)
    }

    /// Shares this registry's route table with [`crate::formatter::GitlabCiFormatter`],
    /// which needs it to distinguish a `project:` (Tags) route from a `component:`
    /// (Releases) route for the hover-heading-link carve-out (spec §8.2).
    #[must_use]
    pub(crate) fn routes(&self) -> Arc<DashMap<String, GitlabRoute>> {
        Arc::clone(&self.routes)
    }

    /// Registers every `(route_key, route)` pair in `routes` (idempotent per key), capacity-
    /// capped at [`deps_core::registry::MAX_ALTERNATE_REGISTRIES`], and returns the set of
    /// `route_key`s that were refused because the cap was already reached (spec §3.2/§4.6's
    /// downgrade pass — `GitlabCiEcosystem::parse_manifest` rewrites every dependency
    /// carrying a refused key to `CustomRegistry` + `HostRef::Unresolved` before returning
    /// the parse result).
    ///
    /// Logs one cap-reached warning per refused route key, via the shared
    /// [`register_capped`] helper, rather than one per batch — a change from this crate's
    /// prior local implementation (#1205). Worst case per reparse is bounded by
    /// `deps_core::MAX_DEPENDENCIES_PER_DOCUMENT`, since refused routes stay refused and are
    /// re-registered (and re-warned) on every reparse.
    pub(crate) fn register_alternate(&self, routes: &[(String, GitlabRoute)]) -> HashSet<String> {
        let mut refused = HashSet::new();
        for (key, route) in routes {
            if register_capped(
                &self.routes,
                key.clone(),
                EcosystemId::GitlabCi,
                KeyShape::Opaque,
                || route.clone(),
            ) == CapResult::RefusedAtCapacity
            {
                refused.insert(key.clone());
            }
        }
        refused
    }

    /// The registered route of `source`, or `None` for a source that is not an
    /// `AlternateRegistry` or names an index that was never registered. The single decision
    /// behind version lookups, pin resolution and `Registry::endpoint_for`.
    pub(crate) fn route(
        &self,
        source: &deps_core::parser::DependencySource,
    ) -> Option<GitlabRoute> {
        let deps_core::parser::DependencySource::AlternateRegistry { index, .. } = source else {
            return None;
        };
        self.routes.get(index).map(|route| route.clone())
    }

    fn rate_limit_gate(&self, host: &GitlabHost) -> Arc<RateLimitGate> {
        if let Some(existing) = self.rate_limits.get(host) {
            return Arc::clone(&existing);
        }
        Arc::clone(
            self.rate_limits
                .entry(host.clone())
                .or_insert_with(|| Arc::new(RateLimitGate::new(DEFAULT_COOLDOWN_SECS)))
                .value(),
        )
    }

    /// Maps a raw fetch error to its `DepsError` classification (spec §9.3 — GitLab's status
    /// semantics differ from GitHub's, so this is not a verbatim copy of
    /// `GithubActionsRegistry::map_tags_error`'s arms) and, for a `429` or an untokened
    /// `401`/`403`, trips `host`'s rate-limit gate so every other dependency on the same
    /// host short-circuits locally instead of also firing (and losing) its own doomed
    /// request.
    ///
    /// H3 (#466 review): a bare `400` reaching this point means
    /// [`crate::client::GitlabApiClient::fetch_tags_page`]'s own `order_by=version` fallback
    /// (which now covers every page, not just the first) still didn't resolve it — some
    /// other client-side request defect (an unroutable/malformed project path). Classified as
    /// [`DepsError::PackageNotFound`], the same graceful, actionable outcome a `404` already
    /// gets, rather than an opaque transport error that aborts the whole version list.
    fn map_error(&self, host: &GitlabHost, name: &str, e: DepsError) -> DepsError {
        match &e {
            // #1295 critic S1 second-order effect: `deps_core::cache`'s header-evidence check
            // (`X-RateLimit-Remaining: 0` / `Retry-After` on a 403/429) is registry-neutral and
            // runs for every `HttpCache` live-fetch site, including GitLab's — so a confirmed
            // case now arrives here as `RateLimited` instead of the `HttpStatus{401|403|429}`
            // shape the two arms below match on, and would otherwise silently stop tripping
            // this gate. Swapped for `gitlab_rate_limit_error(RateLimitEvidence::Confirmed)`
            // (critic N2), not passed through unchanged: the registry-neutral message
            // `deps_core::cache` built has no `GITLAB_TOKEN` remedy, which would make a
            // *confirmed* rate limit strictly less helpful than the unverified guess below
            // gives — `verified: RateLimitEvidence::Confirmed` is kept.
            DepsError::RateLimited {
                verified: RateLimitEvidence::Confirmed,
                ..
            } => {
                self.rate_limit_gate(host).trip_verified();
                gitlab_rate_limit_error(RateLimitEvidence::Confirmed)
            }
            // A bare, unconfirmed 429 — `trip()`, not `trip_verified()` — is always
            // `RateLimitEvidence::Inferred` by construction (critic M1): pass it explicitly
            // rather than re-reading it back via `gate.evidence()`, which would race a
            // concurrent `trip_verified()` call for the same origin landing between the
            // `trip()` above and the `evidence()` read below and mislabel this plain 429 as
            // `Confirmed`. `gate.evidence()` is for a caller re-reading an already-tripped
            // gate's state (e.g. `Self::fetch_route`'s short-circuit), not the call site
            // doing the tripping.
            DepsError::HttpStatus { status: 429, .. } => {
                self.rate_limit_gate(host).trip();
                gitlab_rate_limit_error(RateLimitEvidence::Inferred)
            }
            // A *tokened* 401/403 is scoped to this one project (private/insufficient-scope),
            // not treated as a workspace-wide outage — mirrors
            // `deps_github_actions::registry::GithubActionsRegistry::map_tags_error`'s
            // identical per-origin token split. Same `Inferred`-by-construction reasoning as the
            // 429 arm above.
            DepsError::HttpStatus {
                status: 401 | 403, ..
            } if !self.client.sends_token_to(host.origin()) => {
                self.rate_limit_gate(host).trip();
                gitlab_rate_limit_error(RateLimitEvidence::Inferred)
            }
            DepsError::HttpStatus {
                status: 404 | 400, ..
            } => deps_core::not_found_or(e, name, REGISTRY, &[400]),
            _ => e,
        }
    }

    /// Fetches and converts the version list for `name` via `route`, gated by the route's
    /// origin-scoped rate-limit gate.
    #[tracing::instrument(skip_all, fields(package = %name.for_tracing()), level = "debug")]
    pub(crate) async fn fetch_route(
        &self,
        name: &PackageName,
        route: &GitlabRoute,
    ) -> Result<Vec<GitlabCiVersion>> {
        let gate = self.rate_limit_gate(route.host());
        if gate.is_tripped() {
            // Replays the gate's own recorded `verified` state (#1295 critic N3, mirroring
            // `deps_github_actions::registry::GithubActionsRegistry::rate_limited_error`'s S3
            // fix) rather than always reporting the unverified guess — otherwise a later call
            // short-circuited by a *confirmed* trip would report `verified: false`.
            return Err(gitlab_rate_limit_error(gate.evidence()));
        }

        let host = route.host().clone();
        let Some(project_path) = project_path_from_name(name.as_str(), host.host(), route.endpoint)
        else {
            return Err(DepsError::not_found_locally(name.as_str(), REGISTRY));
        };

        let versions = match route.endpoint {
            EndpointKind::Tags => {
                let client = &self.client;
                let path = project_path.as_str();
                let tags = deps_core::pagination::paginate_pages(
                    "GitLab",
                    EcosystemId::GitlabCi,
                    "tags",
                    name.as_str(),
                    MAX_GITLAB_PAGES,
                    |page| client.fetch_tags_page(&host, path, page),
                    |data| parse_tags_page(data),
                )
                .await
                .map_err(|e| self.map_error(route.host(), name.as_str(), e))?;
                // C1 (validation finding): index straight from the raw, unfiltered `tags`
                // response, not `tags_to_versions`' semver-filtered output — see
                // `populate_tag_index_entries`'s doc.
                populate_tag_index_entries(
                    &self.tag_refreshes,
                    &self.tag_index,
                    (EndpointKind::Tags, name.clone()),
                    tags.items
                        .iter()
                        .map(|t| (t.name.as_str(), t.commit.id.as_str())),
                    tags.coverage,
                );
                let versions = tags_to_versions(tags.items);
                self.record_release_evidence(name, &versions);
                versions
            }
            EndpointKind::Releases => {
                let client = &self.client;
                let path = project_path.as_str();
                let releases = deps_core::pagination::paginate_pages(
                    "GitLab",
                    EcosystemId::GitlabCi,
                    "releases",
                    name.as_str(),
                    MAX_GITLAB_PAGES,
                    |page| client.fetch_releases_page(&host, path, page),
                    |data| parse_releases_page(data),
                )
                .await
                .map_err(|e| self.map_error(route.host(), name.as_str(), e))?;
                // `releases_to_versions` never drops an entry on shape grounds (unlike
                // `tags_to_versions`), so this is not affected by C1 — kept symmetric with
                // the Tags arm anyway, and keyed by `EndpointKind::Releases` (S2 fix).
                populate_tag_index_entries(
                    &self.tag_refreshes,
                    &self.tag_index,
                    (EndpointKind::Releases, name.clone()),
                    releases
                        .items
                        .iter()
                        .map(|r| (r.tag_name.as_str(), r.commit.id.as_str())),
                    releases.coverage,
                );
                let versions = releases_to_versions(releases.items);
                self.record_release_evidence(name, &versions);
                versions
            }
        };

        Ok(versions)
    }

    /// Resolves a `component:` include's already-classified pin against `route`'s
    /// published releases via spec FR-007's priority ladder
    /// ([`crate::component::resolve_component_pin`]) — H1 (#466 review): this is the real
    /// production call path that ladder was missing; previously it was exercised only by its
    /// own unit tests.
    ///
    /// Fetches (and caches, via the same `Self::fetch_route` path `fetch_versions`
    /// uses) `route`'s full release list, never the raw tag list (FR-004/FR-007) — an
    /// unreleased tag is not a usable component version. `route.endpoint` is expected to be
    /// [`EndpointKind::Releases`]; called with a [`EndpointKind::Tags`] route this still
    /// returns a result (the shared ladder degrades to its `Sha`/`Tag`/`Branch` arms, which
    /// are valid for a tag list too), but callers only need it for `component:` includes —
    /// a `project:` include's SHA pin already resolves via [`Self::tag_index`] with no extra
    /// fetch.
    ///
    /// # Errors
    ///
    /// Propagates the underlying fetch error unchanged (rate limit, not-found, etc).
    #[tracing::instrument(skip_all, fields(package = %name.for_tracing(), version = ?raw), level = "debug")]
    pub async fn resolve_component_pin(
        &self,
        name: &PackageName,
        route: &GitlabRoute,
        pin: &PinStyle,
        raw: &str,
    ) -> Result<Option<GitlabCiVersion>> {
        let releases = Box::pin(self.fetch_route(name, route)).await?;
        Ok(crate::component::resolve_component_pin(pin, raw, &releases))
    }
}

impl deps_core::Registry for GitlabCiRegistry {
    /// Unconditional [`DepsError::PackageNotFound`], never a host guess (spec §7a) — this
    /// crate's dependencies are only ever routable via `fetch_versions`'s
    /// `AlternateRegistry` dispatch; a `&PackageName` alone carries no host.
    fn get_versions<'a>(
        &'a self,
        name: &'a PackageName,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Vec<Box<dyn deps_core::Version>>>> {
        Box::pin(async move {
            Err(DepsError::not_found_locally(
                name.as_str(),
                "gitlab-ci (no route; source required)",
            ))
        })
    }

    fn fetch_versions<'a>(
        &'a self,
        query: deps_core::VersionQuery<'a>,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Vec<Box<dyn deps_core::Version>>>> {
        Box::pin(async move {
            let name = query.name;
            let Some(route) = self.route(query.source) else {
                return Err(DepsError::not_found_locally(
                    name.as_str(),
                    "gitlab-ci (no registered route)",
                ));
            };
            let versions = self.fetch_route(name, &route).await?;
            Ok(versions
                .into_iter()
                .map(|v| Box::new(v) as Box<dyn deps_core::Version>)
                .collect())
        })
    }

    fn endpoint_for(
        &self,
        _name: &PackageName,
        source: &deps_core::parser::DependencySource,
    ) -> RegistryEndpoint {
        self.route(source)
            .map_or(RegistryEndpoint::Unresolved, |route| {
                self.client.endpoint(route.host())
            })
    }

    /// Unconditional [`DepsError::PackageNotFound`] — this trait method's counterpart to
    /// `get_versions`; equally unroutable without a source.
    fn get_latest_matching<'a>(
        &'a self,
        name: &'a PackageName,
        _req: &'a deps_core::VersionReq,
        _selection_context: &'a deps_core::SelectionContext,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Option<Box<dyn deps_core::Version>>>> {
        Box::pin(async move {
            Err(DepsError::not_found_locally(
                name.as_str(),
                "gitlab-ci (no route; source required)",
            ))
        })
    }

    fn get_latest_matching_from<'a>(
        &'a self,
        name: &'a PackageName,
        source: &'a deps_core::parser::DependencySource,
        req: &'a deps_core::VersionReq,
        selection_context: &'a deps_core::SelectionContext,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Option<Box<dyn deps_core::Version>>>> {
        Box::pin(async move {
            let versions: Vec<Box<dyn deps_core::Version>> = self
                .fetch_versions(deps_core::VersionQuery {
                    name,
                    source,
                    freshness: deps_core::FreshnessSettings::default(),
                    demand: deps_core::PublishTimeDemand::NotRequired,
                    deadline: None,
                })
                .await?;
            let idx = self.select_latest_matching(&versions, req, selection_context);
            Ok(idx.and_then(|i| versions.into_iter().nth(i)))
        })
    }

    /// No cheap GitLab search endpoint under the NFR-002 rate-limit budget.
    fn search_raw<'a>(
        &'a self,
        _query: &'a str,
        _limit: usize,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Vec<Box<dyn deps_core::Metadata>>>> {
        Box::pin(async move { Ok(vec![]) })
    }

    /// M-b (#466 review): a bare partial-shaped requirement (`"1.2"`) is parsed with
    /// GitLab's own tilde semantics via [`crate::component::gitlab_version_req`], not the
    /// `semver` crate's implicit-caret default — and a literal `~latest` (which
    /// `semver::VersionReq::parse` cannot parse at all, since `"latest"` is not a version)
    /// is special-cased to pick the highest non-prerelease version, mirroring
    /// [`crate::component::resolve_component_pin`]'s `Latest` arm.
    fn select_latest_matching(
        &self,
        versions: &[Box<dyn deps_core::Version>],
        req: &deps_core::VersionReq,
        selection_context: &deps_core::SelectionContext,
    ) -> Option<usize> {
        #[cfg(test)]
        deps_core::test_util::SelectionContextCapture::record(selection_context);
        #[cfg(not(test))]
        let _ = selection_context;
        if deps_core::is_existence_wildcard(req) {
            return deps_core::select_latest_for_existence(versions, |v| v.as_ref());
        }
        if req.as_str() == crate::component::LATEST {
            return versions
                .iter()
                .enumerate()
                .filter(|(_, v)| !v.is_prerelease())
                .filter_map(|(i, v)| {
                    semver::Version::parse(normalize_tag(v.version_string().as_str()))
                        .ok()
                        .map(|ver| (i, ver))
                })
                .max_by(|(_, a), (_, b)| a.cmp(b))
                .map(|(i, _)| i);
        }
        let parsed_req = crate::component::gitlab_version_req(req.as_str())?;
        versions.iter().position(|v| {
            semver::Version::parse(normalize_tag(v.version_string().as_str()))
                .is_ok_and(|ver| parsed_req.matches(&ver))
        })
    }

    /// GitLab exposes no yank/deprecation signal for either endpoint.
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

    use deps_core::Registry;
    use deps_core::parser::DependencySource;
    use std::assert_matches;

    /// A client backed by an in-memory cache and no configured instance host — sufficient
    /// for every test in this module that never actually issues a live request (route-table
    /// and error-mapping tests), and reused as the base for tests that do via `mockito`.
    fn test_client() -> Arc<GitlabApiClient> {
        Arc::new(GitlabApiClient::new(Arc::new(deps_core::HttpCache::new())))
    }

    #[test]
    fn test_releases_to_versions_orders_revision_prerelease_between_base_and_next() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let body: Vec<_> = [
            "4.0.0-alpha.4",
            "4.0.0-alpha.3",
            "4.0.0-alpha.8",
            "4.0.0-alpha.3-1",
            "4.0.0-alpha.5",
        ]
        .iter()
        .map(|tag| serde_json::json!({"tag_name": tag, "commit": {"id": sha}}))
        .collect();
        let releases = crate::client::parse_releases_page(&serde_json::to_vec(&body).unwrap())
            .expect("valid releases page");

        let ordered: Vec<_> = releases_to_versions(releases)
            .into_iter()
            .map(|version| version.version.to_string())
            .collect();

        assert_eq!(
            ordered,
            [
                "4.0.0-alpha.8",
                "4.0.0-alpha.5",
                "4.0.0-alpha.4",
                "4.0.0-alpha.3-1",
                "4.0.0-alpha.3"
            ]
        );
    }

    #[test]
    fn test_releases_to_versions_orders_build_metadata_twins_like_tags() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let body: Vec<_> = ["1.0.0+a", "1.0.0+b", "1.0.0"]
            .iter()
            .map(|tag| serde_json::json!({"tag_name": tag, "commit": {"id": sha}}))
            .collect();
        let releases = crate::client::parse_releases_page(&serde_json::to_vec(&body).unwrap())
            .expect("valid releases page");

        let ordered: Vec<_> = releases_to_versions(releases)
            .into_iter()
            .map(|version| version.version.to_string())
            .collect();

        assert_eq!(ordered, ["1.0.0+b", "1.0.0+a", "1.0.0"]);
    }

    fn route(origin: &str, endpoint: EndpointKind) -> GitlabRoute {
        GitlabRoute {
            host: crate::host::GitlabHost::for_test(origin),
            endpoint,
        }
    }

    // --- endpoint_for: the gate keys its breaker on the route's host ---

    fn via(index: &str) -> DependencySource {
        DependencySource::AlternateRegistry {
            index: index.to_string(),
            mirrors_public_registry: false,
        }
    }

    /// The pin resolution fetches through `route(source)`, so its breaker key must be exactly
    /// the version list's: both derive from that one route. A source without a registered
    /// route has no endpoint, and a host outside the operator's environment is a different
    /// (guarded) network path than the same URL would be for an operator-trusted host.
    #[test]
    fn test_endpoint_for_follows_the_registered_route() {
        use deps_core::{EgressTier, RegistryEndpoint};

        let client = test_client();
        let registry = GitlabCiRegistry::new(Arc::clone(&client));
        let gitlab_com = crate::host::GitlabHost::gitlab_com();
        registry.register_alternate(&[
            (
                "com".to_string(),
                GitlabRoute {
                    host: gitlab_com.clone(),
                    endpoint: EndpointKind::Releases,
                },
            ),
            (
                "corp".to_string(),
                route("gitlab.corp", EndpointKind::Releases),
            ),
        ]);
        let name = PackageName::new("gitlab.com/org/proj");
        let endpoint = |source: &DependencySource| registry.endpoint_for(&name, source);

        let com = endpoint(&via("com"));
        let corp = endpoint(&via("corp"));

        assert_eq!(
            com,
            RegistryEndpoint::base(gitlab_com.trusted_prefix().as_url(), EgressTier::Baseline)
        );
        assert_eq!(
            corp,
            RegistryEndpoint::base(
                crate::host::GitlabHost::for_test("gitlab.corp")
                    .trusted_prefix()
                    .as_url(),
                EgressTier::Guarded
            ),
            "a host outside the operator's environment is the guarded egress"
        );
        assert_ne!(com, RegistryEndpoint::Unresolved);
        assert_ne!(com, corp);
        let pin_route = registry.route(&via("corp")).expect("registered");
        assert_eq!(client.endpoint(pin_route.host()), corp);
        assert_eq!(endpoint(&via("missing")), RegistryEndpoint::Unresolved);
        assert_eq!(
            endpoint(&DependencySource::Registry),
            RegistryEndpoint::Unresolved
        );
    }

    // --- get_versions / get_latest_matching: unconditional PackageNotFound (no route) ---

    #[tokio::test]
    #[expect(
        clippy::disallowed_methods,
        reason = "pins the base `get_versions` impl of this registry"
    )]
    async fn test_get_versions_unconditional_package_not_found() {
        let registry = GitlabCiRegistry::new(test_client());
        let name = PackageName::new("gitlab.com/org/proj");
        match registry.get_versions(&name).await {
            Err(e) => assert_matches!(e, DepsError::PackageNotFound { .. }),
            Ok(_) => panic!("expected PackageNotFound"),
        }
    }

    #[tokio::test]
    async fn test_get_latest_matching_unconditional_package_not_found() {
        let registry = GitlabCiRegistry::new(test_client());
        let name = PackageName::new("gitlab.com/org/proj");
        let req = deps_core::VersionReq::new("*");
        match registry
            .get_latest_matching(&name, &req, &deps_core::SelectionContext::none())
            .await
        {
            Err(e) => assert_matches!(e, DepsError::PackageNotFound { .. }),
            Ok(_) => panic!("expected PackageNotFound"),
        }
    }

    /// An unrouted `AlternateRegistry` index must be `PackageNotFound` even when the route
    /// table already has *other* entries registered — proving the lookup is keyed on the
    /// exact index, not e.g. falling through to whatever route happens to be registered.
    #[tokio::test]
    async fn test_get_versions_from_unrouted_index_is_package_not_found_even_with_other_routes() {
        let registry = GitlabCiRegistry::new(test_client());
        let refused = registry.register_alternate(&[(
            "gitlab:known".to_string(),
            route("https://gitlab.com", EndpointKind::Tags),
        )]);
        assert!(refused.is_empty());

        let name = PackageName::new("gitlab.com/org/other");
        let source = DependencySource::AlternateRegistry {
            index: "gitlab:unknown".to_string(),
            mirrors_public_registry: false,
        };
        match registry
            .fetch_versions(deps_core::VersionQuery {
                name: &name,
                source: &source,
                freshness: deps_core::FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await
        {
            Err(e) => assert_matches!(e, DepsError::PackageNotFound { .. }),
            Ok(_) => panic!("expected PackageNotFound"),
        }

        let req = deps_core::VersionReq::new("*");
        match registry
            .get_latest_matching_from(&name, &source, &req, &deps_core::SelectionContext::none())
            .await
        {
            Err(e) => assert_matches!(e, DepsError::PackageNotFound { .. }),
            Ok(_) => panic!("expected PackageNotFound"),
        }
    }

    // --- register_alternate: MAX_ALTERNATE_REGISTRIES cap refusal ---

    #[test]
    fn test_register_alternate_refuses_route_257() {
        use deps_core::registry::MAX_ALTERNATE_REGISTRIES;

        let registry = GitlabCiRegistry::new(test_client());
        let routes: Vec<(String, GitlabRoute)> = (0..=MAX_ALTERNATE_REGISTRIES)
            .map(|i| {
                (
                    format!("gitlab:route{i}"),
                    route(&format!("https://host{i}.example.com"), EndpointKind::Tags),
                )
            })
            .collect();
        assert_eq!(routes.len(), MAX_ALTERNATE_REGISTRIES + 1);

        let refused = registry.register_alternate(&routes);

        assert_eq!(refused.len(), 1);
        assert!(refused.contains(&format!("gitlab:route{MAX_ALTERNATE_REGISTRIES}")));
        assert_eq!(registry.routes.len(), MAX_ALTERNATE_REGISTRIES);
    }

    #[test]
    fn test_register_alternate_under_cap_refuses_nothing() {
        use deps_core::registry::MAX_ALTERNATE_REGISTRIES;

        let registry = GitlabCiRegistry::new(test_client());
        let routes: Vec<(String, GitlabRoute)> = (0..MAX_ALTERNATE_REGISTRIES)
            .map(|i| {
                (
                    format!("gitlab:route{i}"),
                    route(&format!("https://host{i}.example.com"), EndpointKind::Tags),
                )
            })
            .collect();
        let refused = registry.register_alternate(&routes);
        assert!(refused.is_empty());
        assert_eq!(registry.routes.len(), MAX_ALTERNATE_REGISTRIES);
    }

    /// Migration guard (#1205 item 3): the shared `register_capped` helper's `AlreadyPresent`
    /// outcome must not be folded into `RefusedAtCapacity` in `register_alternate`'s return
    /// value. This is not a regression test for a prior bug — `contains_key -> continue`
    /// already kept an already-registered key out of `refused` before this migration; it
    /// only guards that the enum-based rewrite preserves that same behavior.
    #[test]
    fn test_register_alternate_already_present_key_is_not_refused() {
        let registry = GitlabCiRegistry::new(test_client());
        let routes = vec![(
            "gitlab:route0".to_string(),
            route("https://host0.example.com", EndpointKind::Tags),
        )];
        assert!(registry.register_alternate(&routes).is_empty());

        let refused = registry.register_alternate(&routes);
        assert!(refused.is_empty());
    }

    /// #1444 M2/M3: `get_latest_matching_from` must forward the caller's own
    /// `SelectionContext` into `select_latest_matching`, not silently substitute a fresh
    /// `SelectionContext::none()` — a regression invisible to every other assertion, since
    /// GitLab CI never reads `minimum_stability` itself. Uses
    /// [`deps_core::test_util::SelectionContextCapture`], which
    /// `GitlabCiRegistry::select_latest_matching` records into under `#[cfg(test)]`.
    #[tokio::test]
    async fn test_get_latest_matching_from_forwards_selection_context() {
        use deps_core::test_util::SelectionContextCapture;
        use deps_core::{SelectionContext, StabilityFloor};

        let mut server = mockito::Server::new_async().await;
        let sha = "a".repeat(40);
        server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(r#"[{{"name":"1.0.0","commit":{{"id":"{sha}"}}}}]"#))
            .create_async()
            .await;

        let registry = GitlabCiRegistry::new(test_client());
        let host_bare = server.url();
        registry.register_alternate(&[(
            "gitlab:test".to_string(),
            route(&host_bare, EndpointKind::Tags),
        )]);

        let name = PackageName::new(format!(
            "{}/org/proj",
            crate::host::GitlabHost::for_test(&host_bare).host()
        ));
        let source = DependencySource::AlternateRegistry {
            index: "gitlab:test".to_string(),
            mirrors_public_registry: false,
        };
        let req = deps_core::VersionReq::new("*");
        let sentinel = SelectionContext::with_minimum_stability(StabilityFloor::Rc);
        SelectionContextCapture::reset();
        let _ = registry
            .get_latest_matching_from(&name, &source, &req, &sentinel)
            .await
            .unwrap();

        assert_eq!(
            SelectionContextCapture::last(),
            Some(sentinel),
            "get_latest_matching_from must forward the caller's SelectionContext into \
             select_latest_matching, not a fresh SelectionContext::none()"
        );
    }

    // --- endpoint dispatch: a Releases route calls /releases, never /repository/tags ---

    #[tokio::test]
    async fn test_releases_route_dispatch_calls_releases_never_tags() {
        let mut server = mockito::Server::new_async().await;
        let sha = "a".repeat(40);
        let releases_mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/releases")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"tag_name":"1.0.0","commit":{{"id":"{sha}"}}}}]"#
            ))
            .create_async()
            .await;
        let tags_mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body("[]")
            .expect(0)
            .create_async()
            .await;

        let registry = GitlabCiRegistry::new(test_client());
        let host_bare = server.url();
        let gitlab_route = route(&host_bare, EndpointKind::Releases);
        let name = PackageName::new(format!(
            "{}/org/proj/comp",
            crate::host::GitlabHost::for_test(&host_bare).host()
        ));

        let versions = registry.fetch_route(&name, &gitlab_route).await.unwrap();

        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version.as_str(), "1.0.0");
        releases_mock.assert_async().await;
        tags_mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_tags_route_dispatch_calls_tags_never_releases() {
        let mut server = mockito::Server::new_async().await;
        let sha = "a".repeat(40);
        let tags_mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(r#"[{{"name":"1.0.0","commit":{{"id":"{sha}"}}}}]"#))
            .create_async()
            .await;
        let releases_mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/releases")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body("[]")
            .expect(0)
            .create_async()
            .await;

        let registry = GitlabCiRegistry::new(test_client());
        let host_bare = server.url();
        let gitlab_route = route(&host_bare, EndpointKind::Tags);
        let name = PackageName::new(format!(
            "{}/org/proj",
            crate::host::GitlabHost::for_test(&host_bare).host()
        ));

        let versions = registry.fetch_route(&name, &gitlab_route).await.unwrap();

        assert_eq!(versions.len(), 1);
        tags_mock.assert_async().await;
        releases_mock.assert_async().await;
    }

    // --- validation finding C1: TagIndex must not lose a non-semver-shaped tag ---

    /// A literal tool-name tag (e.g. `cargo-deny`, the same shape issue #551's own example
    /// uses) fails `tags_to_versions`' full-semver filter and so never appears in the
    /// version list `fetch_route` returns — but it must still reach a `TagIndex` entry,
    /// since that's the only way the registry-confirmed-`PinStyle::Branch` diagnostic path
    /// (and any future SHA-pin quickfix widening) can ever fire for a `project:` include
    /// pinned to such a tag. Regression for the bug `populate_tag_index_entries` fixes: the
    /// previous `populate_tag_index` was fed `tags_to_versions`' already-filtered output,
    /// making this path unreachable in production.
    #[tokio::test]
    async fn test_fetch_route_tags_indexes_non_semver_tag_for_registry_confirmation() {
        let mut server = mockito::Server::new_async().await;
        let sha = "a".repeat(40);
        let _tags_mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name":"cargo-deny","commit":{{"id":"{sha}"}}}}]"#
            ))
            .create_async()
            .await;

        let registry = GitlabCiRegistry::new(test_client());
        let host_bare = server.url();
        let gitlab_route = route(&host_bare, EndpointKind::Tags);
        let name = PackageName::new(format!(
            "{}/org/proj",
            crate::host::GitlabHost::for_test(&host_bare).host()
        ));

        let versions = registry.fetch_route(&name, &gitlab_route).await.unwrap();
        assert!(
            versions.is_empty(),
            "a non-semver tag must not appear in the outdated-diagnostic version list"
        );

        let index = registry
            .tag_index
            .get(&(EndpointKind::Tags, name))
            .expect("expected a TagIndex entry despite the tag failing the semver filter");
        assert_eq!(
            index.sha_for_tag("cargo-deny"),
            Some(&CommitSha::parse(&sha).unwrap())
        );
    }

    /// #1765: a tags fetch announces the project on first populate and stays silent on an
    /// identical refetch.
    #[tokio::test]
    async fn test_fetch_route_tags_emits_refresh_once_for_identical_index() {
        let mut server = mockito::Server::new_async().await;
        let sha = "a".repeat(40);
        let _tags_mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name":"v1.0.0","commit":{{"id":"{sha}"}}}}]"#
            ))
            .expect_at_least(1)
            .create_async()
            .await;

        let registry = GitlabCiRegistry::new(test_client());
        let mut refreshes = registry.subscribe_tag_refreshes();
        let host_bare = server.url();
        let gitlab_route = route(&host_bare, EndpointKind::Tags);
        let name = PackageName::new(format!(
            "{}/org/proj",
            crate::host::GitlabHost::for_test(&host_bare).host()
        ));

        registry.fetch_route(&name, &gitlab_route).await.unwrap();
        assert_eq!(refreshes.try_recv().ok(), Some(tag_index_event(&name)));

        registry.fetch_route(&name, &gitlab_route).await.unwrap();
        assert!(refreshes.try_recv().is_err());
    }

    /// #1722: a fetch that hits the page cap must mark the index `Truncated`.
    #[tokio::test]
    async fn test_fetch_route_tags_records_truncated_coverage_at_page_cap() {
        let mut server = mockito::Server::new_async().await;
        let sha = "a".repeat(40);
        let full_page = format!(
            "[{}]",
            (0..100)
                .map(|i| format!(r#"{{"name":"{i}.0.0","commit":{{"id":"{sha}"}}}}"#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let _tags_mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(full_page)
            .create_async()
            .await;

        let registry = GitlabCiRegistry::new(test_client());
        let host_bare = server.url();
        let gitlab_route = route(&host_bare, EndpointKind::Tags);
        let name = PackageName::new(format!(
            "{}/org/proj",
            crate::host::GitlabHost::for_test(&host_bare).host()
        ));

        registry.fetch_route(&name, &gitlab_route).await.unwrap();

        let index = registry.tag_index.get(&(EndpointKind::Tags, name)).unwrap();
        assert_eq!(index.coverage(), ListCoverage::Truncated);
    }

    /// #1480 item 3 regression: when a bare-moving tag (`v1`) and the precise semver release
    /// it currently points at (`v1.0.0`) share one commit SHA, `sha_to_tag` — driven by
    /// `TagIndex::from_tags` since this crate adopted the shared helper — must resolve to the
    /// semver-parseable name, not whichever tag the `/tags` API happened to list first.
    /// Mirrors `deps_github_actions`'s
    /// `test_get_versions_sha_to_tag_prefers_semver_tag_over_bare_moving_tag`.
    #[tokio::test]
    async fn test_fetch_route_sha_to_tag_prefers_semver_tag_over_bare_moving_tag() {
        let mut server = mockito::Server::new_async().await;
        let sha = "a".repeat(40);
        // The moving tag ("v1") is listed before the precise release ("v1.0.0").
        let _tags_mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name":"v1","commit":{{"id":"{sha}"}}}}, {{"name":"v1.0.0","commit":{{"id":"{sha}"}}}}]"#
            ))
            .create_async()
            .await;

        let registry = GitlabCiRegistry::new(test_client());
        let host_bare = server.url();
        let gitlab_route = route(&host_bare, EndpointKind::Tags);
        let name = PackageName::new(format!(
            "{}/org/proj",
            crate::host::GitlabHost::for_test(&host_bare).host()
        ));

        registry.fetch_route(&name, &gitlab_route).await.unwrap();

        let index = registry
            .tag_index
            .get(&(EndpointKind::Tags, name))
            .expect("expected a TagIndex entry");
        let expected_sha = CommitSha::parse(&sha).unwrap();
        assert_eq!(
            index.tag_for_sha(&expected_sha),
            Some("v1.0.0"),
            "sha_to_tag must prefer the semver-parseable tag over the bare moving one"
        );
        // tag_to_sha has no such ambiguity (keyed by the workflow's own literal ref text) —
        // both names must still resolve to the shared SHA.
        assert_eq!(index.sha_for_tag("v1"), Some(&expected_sha));
        assert_eq!(index.sha_for_tag("v1.0.0"), Some(&expected_sha));
    }

    // --- validation finding S2: TagIndex must not collide across (endpoint, name) ---

    /// A `project:` include and a `component:` include can produce the identical
    /// host-qualified `PackageName` text for two entirely unrelated GitLab resources (a
    /// project literally named `org/proj/comp`, versus a component named `comp` inside
    /// project `org/proj`) — spec §3.1's documented residual collision covers only the
    /// same-project case, not this cross-resource one. Without `EndpointKind` in the
    /// `TagIndex` key, whichever fetch ran last would silently overwrite the other's entry,
    /// letting a quickfix resolve a SHA from the wrong repository. Regression for the fix:
    /// both routes populate distinct entries for the same `PackageName`.
    #[tokio::test]
    async fn test_tag_index_keyed_by_endpoint_no_cross_kind_collision() {
        let mut server = mockito::Server::new_async().await;
        let project_sha = "a".repeat(40);
        let component_sha = "b".repeat(40);
        let _tags_mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj%2Fcomp/repository/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"name":"v1.0.0","commit":{{"id":"{project_sha}"}}}}]"#
            ))
            .create_async()
            .await;
        let _releases_mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/releases")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"tag_name":"v1.0.0","commit":{{"id":"{component_sha}"}}}}]"#
            ))
            .create_async()
            .await;

        let registry = GitlabCiRegistry::new(test_client());
        let host_bare = server.url();
        // Same `PackageName` text for both: a `project:` include for repo `org/proj/comp`,
        // and a `component:` include naming component `comp` inside project `org/proj`.
        let name = PackageName::new(format!(
            "{}/org/proj/comp",
            crate::host::GitlabHost::for_test(&host_bare).host()
        ));

        let project_versions = registry
            .fetch_route(&name, &route(&host_bare, EndpointKind::Tags))
            .await
            .unwrap();
        let component_versions = registry
            .fetch_route(&name, &route(&host_bare, EndpointKind::Releases))
            .await
            .unwrap();

        assert_eq!(project_versions[0].sha, CommitSha::parse(&project_sha));
        assert_eq!(component_versions[0].sha, CommitSha::parse(&component_sha));

        let project_index = registry
            .tag_index
            .get(&(EndpointKind::Tags, name.clone()))
            .expect("expected a Tags-endpoint TagIndex entry");
        let component_index = registry
            .tag_index
            .get(&(EndpointKind::Releases, name))
            .expect("expected a Releases-endpoint TagIndex entry");
        assert_eq!(
            project_index.sha_for_tag("v1.0.0"),
            Some(&CommitSha::parse(&project_sha).unwrap())
        );
        assert_eq!(
            component_index.sha_for_tag("v1.0.0"),
            Some(&CommitSha::parse(&component_sha).unwrap())
        );
    }

    // --- resolve_component_pin: H1 (#466 review) — FR-007 wired to a real caller ---

    #[tokio::test]
    async fn test_resolve_component_pin_partial_picks_highest_matching_release() {
        let mut server = mockito::Server::new_async().await;
        let sha_a = "a".repeat(40);
        let sha_b = "b".repeat(40);
        let sha_c = "c".repeat(40);
        let _releases_mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/releases")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"tag_name":"1.2.0","commit":{{"id":"{sha_a}"}}}},
                    {{"tag_name":"1.2.5","commit":{{"id":"{sha_b}"}}}},
                    {{"tag_name":"1.3.0","commit":{{"id":"{sha_c}"}}}}]"#
            ))
            .create_async()
            .await;

        let registry = GitlabCiRegistry::new(test_client());
        let host_bare = server.url();
        let gitlab_route = route(&host_bare, EndpointKind::Releases);
        let name = PackageName::new(format!(
            "{}/org/proj/comp",
            crate::host::GitlabHost::for_test(&host_bare).host()
        ));

        let resolved = registry
            .resolve_component_pin(&name, &gitlab_route, &PinStyle::Partial, "1.2")
            .await
            .unwrap()
            .expect("a matching release exists");

        assert_eq!(resolved.version.as_str(), "1.2.5");
        assert_eq!(resolved.sha, CommitSha::parse(&sha_b));
    }

    #[tokio::test]
    async fn test_resolve_component_pin_no_match_returns_none() {
        let mut server = mockito::Server::new_async().await;
        let sha = "a".repeat(40);
        let _releases_mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/releases")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(format!(
                r#"[{{"tag_name":"2.0.0","commit":{{"id":"{sha}"}}}}]"#
            ))
            .create_async()
            .await;

        let registry = GitlabCiRegistry::new(test_client());
        let host_bare = server.url();
        let gitlab_route = route(&host_bare, EndpointKind::Releases);
        let name = PackageName::new(format!(
            "{}/org/proj/comp",
            crate::host::GitlabHost::for_test(&host_bare).host()
        ));

        let resolved = registry
            .resolve_component_pin(&name, &gitlab_route, &PinStyle::Partial, "1.2")
            .await
            .unwrap();
        assert!(resolved.is_none());
    }

    // --- map_error ---

    #[test]
    fn test_map_error_404_is_package_not_found() {
        let registry = GitlabCiRegistry::new(test_client());
        let err = registry.map_error(
            &GitlabHost::for_test("https://gitlab.com"),
            "org/proj",
            DepsError::HttpStatus {
                url: "https://gitlab.com/x".into(),
                status: 404,
            },
        );
        assert_matches!(err, DepsError::PackageNotFound { .. });
        assert_eq!(err.origin(), deps_core::ErrorOrigin::Endpoint);
    }

    /// H3 (#466 review): a residual `400` (the client-level `order_by=version` fallback
    /// already exhausted) degrades to `PackageNotFound`, not a raw, unclassified transport
    /// error.
    #[test]
    fn test_map_error_400_is_package_not_found() {
        let registry = GitlabCiRegistry::new(test_client());
        let err = registry.map_error(
            &GitlabHost::for_test("https://gitlab.com"),
            "org/proj",
            DepsError::HttpStatus {
                url: "https://gitlab.com/x".into(),
                status: 400,
            },
        );
        assert_matches!(err, DepsError::PackageNotFound { .. });
        assert_eq!(err.origin(), deps_core::ErrorOrigin::Endpoint);
    }

    /// #1790: a 401 from a host the token is not bound to gets the actionable
    /// `GITLAB_TOKEN_HOST` remedy even though a token exists; a 401 from the bound host does not.
    #[test]
    fn test_map_error_401_is_origin_scoped_to_the_token_binding() {
        let client = Arc::new(GitlabApiClient::for_test(
            Arc::new(deps_core::HttpCache::new()),
            crate::token::TokenBinding::for_test("glpat-secret", "https://gitlab.com"),
        ));
        let registry = GitlabCiRegistry::new(client);
        let unauthorized = |origin: &str| DepsError::HttpStatus {
            url: format!("{origin}/x").into(),
            status: 401,
        };

        match registry.map_error(
            &GitlabHost::for_test("https://gitlab.corp"),
            "org/proj",
            unauthorized("https://gitlab.corp"),
        ) {
            DepsError::RateLimited { message, .. } => {
                assert!(message.contains("GITLAB_TOKEN_HOST"), "message: {message}");
                assert!(!message.contains("gitlab.corp"), "message: {message}");
            }
            other => panic!("expected RateLimited, got {other:?}"),
        }
        assert_matches!(
            registry.map_error(
                &GitlabHost::for_test("https://gitlab.com"),
                "org/proj",
                unauthorized("https://gitlab.com")
            ),
            DepsError::HttpStatus { status: 401, .. }
        );
    }

    #[test]
    fn test_map_error_429_trips_rate_limit_gate() {
        let registry = GitlabCiRegistry::new(test_client());
        let err = registry.map_error(
            &GitlabHost::for_test("https://gitlab.com"),
            "org/proj",
            DepsError::HttpStatus {
                url: "https://gitlab.com/x".into(),
                status: 429,
            },
        );
        assert_matches!(
            err,
            DepsError::RateLimited {
                verified: RateLimitEvidence::Inferred,
                ..
            }
        );
        assert!(
            registry
                .rate_limit_gate(&GitlabHost::for_test("https://gitlab.com"))
                .is_tripped()
        );
    }

    /// #1295 critic N2: a confirmed rate limit (from `deps_core::cache`'s registry-neutral
    /// evidence check) must still carry GitLab's `GITLAB_TOKEN` remedy, not the generic
    /// message — a confirmed case must not be strictly less helpful than the unverified guess.
    #[test]
    fn test_map_error_confirmed_rate_limit_keeps_gitlab_token_remedy() {
        let registry = GitlabCiRegistry::new(test_client());
        let err = registry.map_error(
            &GitlabHost::for_test("https://gitlab.com"),
            "org/proj",
            DepsError::rate_limited(
                "registry rate limit exceeded (confirmed by the response)",
                RateLimitEvidence::Confirmed,
            ),
        );
        match err {
            DepsError::RateLimited {
                message, verified, ..
            } => {
                assert_eq!(verified, RateLimitEvidence::Confirmed);
                assert!(message.contains("GITLAB_TOKEN"), "message: {message}");
            }
            other => panic!("expected RateLimited, got {other:?}"),
        }
        assert!(
            registry
                .rate_limit_gate(&GitlabHost::for_test("https://gitlab.com"))
                .is_tripped()
        );
    }

    /// #1295 critic N3: once the gate is tripped by a *confirmed* rate limit, a later call
    /// short-circuited by that same gate must still report `verified: RateLimitEvidence::Confirmed`
    /// — not degrade to the unverified guess, mirroring the `deps-github-actions` S3 fix.
    #[tokio::test]
    async fn test_fetch_route_replays_verified_state_on_short_circuit() {
        let registry = GitlabCiRegistry::new(test_client());
        registry.map_error(
            &GitlabHost::for_test("https://gitlab.com"),
            "org/proj",
            DepsError::rate_limited("confirmed", RateLimitEvidence::Confirmed),
        );
        assert!(
            registry
                .rate_limit_gate(&GitlabHost::for_test("https://gitlab.com"))
                .is_tripped()
        );

        let name = PackageName::new("gitlab.com/org/proj");
        let r = route("https://gitlab.com", EndpointKind::Tags);
        // No mock server is configured for `test_client()` — if this didn't short-circuit
        // before ever building a request, it would fail some other way (a connection error),
        // not classify cleanly as a verified `RateLimited`.
        let err = registry.fetch_route(&name, &r).await.unwrap_err();
        assert_matches!(
            err,
            DepsError::RateLimited {
                verified: RateLimitEvidence::Confirmed,
                ..
            },
            "expected the short-circuit to replay verified: RateLimitEvidence::Confirmed, got {err:?}"
        );
    }

    // --- select_latest_matching: M-b partial-pin and ~latest semantics ---

    fn version(v: &str, prerelease: bool) -> Box<dyn deps_core::Version> {
        Box::new(GitlabCiVersion {
            version: v.into(),
            sha: CommitSha::parse(&"a".repeat(40)),
            prerelease,
            published_at: None,
        })
    }

    #[test]
    fn test_select_latest_matching_partial_pin_uses_tilde_not_caret() {
        let registry = GitlabCiRegistry::new(test_client());
        // Newest-first, mirroring `releases_to_versions`/`tags_to_versions`'s actual
        // output order — `select_latest_matching` is a first-match `position()` over an
        // already-sorted list, not a max-search.
        let versions = vec![
            version("1.3.0", false),
            version("1.2.5", false),
            version("1.2.0", false),
        ];
        // GitLab tilde semantics: "1.2" matches only 1.2.*, never 1.3.0 the way an implicit
        // caret (`^1.2`) would.
        let idx = registry
            .select_latest_matching(
                &versions,
                &deps_core::VersionReq::new("1.2"),
                &deps_core::SelectionContext::none(),
            )
            .unwrap();
        assert_eq!(versions[idx].version_string().as_str(), "1.2.5");
    }

    #[test]
    fn test_select_latest_matching_tilde_latest_picks_highest_non_prerelease() {
        let registry = GitlabCiRegistry::new(test_client());
        let versions = vec![
            version("1.0.0", false),
            version("2.0.0", false),
            version("3.0.0-beta.1", true),
        ];
        let idx = registry
            .select_latest_matching(
                &versions,
                &deps_core::VersionReq::new("~latest"),
                &deps_core::SelectionContext::none(),
            )
            .unwrap();
        assert_eq!(versions[idx].version_string().as_str(), "2.0.0");
    }

    // #784: reuses the tilde-semantics fixtures above to prove the method is actually
    // overridden, not silently inheriting the trait's `None` default.
    deps_core::registry_conformance! {
        mod gitlab_ci_registry_conformance;
        build: GitlabCiRegistry::new(test_client());
        select_latest_matching: {
            versions: vec![version("1.3.0", false), version("1.2.5", false)];
            req: "1.2";
            expected_index: 1;
        };
    }
}
