//! GitLab CI ecosystem formatter.

use dashmap::DashMap;
use deps_core::lsp_helpers::{
    AheadProof, BoundedVersionReq, BranchEvidence, CandidateTagSource, CommentCheck, CommentSlot,
    CommitRewrite, CommitSha, DependencyFormatter, DiagnosticMessages, DiagnosticPolicy,
    GitPinView, NormalizeName, OsvNaming, PackageNaming, PackageRendering, PartialTagPolicy,
    PathHistory, PathQuestion, PinResolution, ProbeRef, ProbeStores, RecognisedRequirement,
    RequirementResolution, RequirementStatus, ShaPinComment, ShaPinLookup, ShaPinTail,
    SourcePolicy, TagIndex, compare_tags, git_candidate_tag_source, git_commit_rewrite,
    git_tag_replacement, requirement_contains_template_placeholder, resolve_git_pin,
    sha_pin_rewrite, tag_pin_is_up_to_date, warn_rejected_value,
};
use deps_core::parser::DependencySource;
use deps_core::{ConcreteVersion, EcosystemId, InvalidPackageName, PackageName};
use std::sync::Arc;

use crate::host::{is_valid_gitlab_coordinate, parse_component_identity};
use crate::registry::FileLocator;
use crate::types::{
    CalledPath, EndpointKind, GitlabCiDependency, GitlabRoute, IncludeKind, PinStyle,
};

/// Formatter for GitLab CI ecosystem LSP responses.
pub struct GitlabCiFormatter {
    /// Shared handle to [`crate::registry::GitlabCiRegistry`]'s route table, so
    /// [`Self::suppress_package_url`] can distinguish a `project:` (Tags) route from a
    /// `component:` (Releases) route — the one NFR-004 carve-out this ecosystem has (spec
    /// §8.2): a `component:`'s heading link is suppressed, since its name ends in the
    /// component segment rather than the project path.
    pub(crate) routes: Arc<DashMap<String, GitlabRoute>>,
    /// Shared handle to [`crate::registry::GitlabCiRegistry`]'s tag/SHA cross-reference,
    /// keyed by `(EndpointKind, PackageName)` — not `PackageName` alone (validation finding
    /// S2, see [`crate::types::IncludeKind::endpoint`]'s doc) — so an unrelated `project:`
    /// and `component:` include can never share one entry even when their host-qualified
    /// names collide textually.
    pub(crate) tag_index: Arc<crate::registry::ProjectIndexes>,
    /// Probe evidence filled by [`crate::registry::GitlabCiRegistry`]'s background probes, read
    /// synchronously by diagnostics, status and hover. Empty unless shared with the registry
    /// through [`Self::with_probe_stores`].
    pub(crate) probe_stores: Arc<ProbeStores>,
    path_evidence: Arc<PathHistory>,
}

impl GitlabCiFormatter {
    /// Creates a new formatter over the given shared registry handles.
    #[must_use]
    pub fn new(
        routes: Arc<DashMap<String, GitlabRoute>>,
        tag_index: Arc<crate::registry::ProjectIndexes>,
    ) -> Self {
        Self {
            routes,
            tag_index,
            probe_stores: Arc::new(ProbeStores::default()),
            path_evidence: Arc::new(PathHistory::default()),
        }
    }

    /// Reads path evidence from the registry's probe pass.
    pub(crate) fn with_path_evidence(mut self, path_evidence: Arc<PathHistory>) -> Self {
        self.path_evidence = path_evidence;
        self
    }

    /// The ref an update of `gl_dep` to `version` would write, `None` when it writes none or
    /// leaves the pin as it is.
    fn write_target(
        &self,
        gl_dep: &GitlabCiDependency,
        version: &ConcreteVersion,
    ) -> Option<ProbeRef> {
        gl_dep.version_range?;
        let target = match &gl_dep.pin {
            Some(PinStyle::Tag) => {
                let written = gl_dep.version_req.as_ref()?.as_str();
                let index = self.endpoint_index(gl_dep);
                let target = git_tag_replacement(written, version, index.as_deref());
                (target != written).then_some(target)?
            }
            Some(PinStyle::Sha { sha, .. }) => {
                let (tag, commit) = self.release_commit_for(
                    gl_dep.kind.endpoint(),
                    &gl_dep.name,
                    version.as_str(),
                )?;
                (commit != *sha).then(|| tag.as_str().to_string())?
            }
            Some(PinStyle::Partial | PinStyle::Latest | PinStyle::Branch) | None => return None,
        };
        ProbeRef::parse(&target)
    }

    /// The questions to ask before moving `gl_dep` to `version`.
    pub(crate) fn path_questions(
        &self,
        gl_dep: &GitlabCiDependency,
        version: &ConcreteVersion,
    ) -> Vec<PathQuestion<FileLocator>> {
        let DependencySource::AlternateRegistry { index, .. } = &gl_dep.source else {
            return Vec::new();
        };
        let Some(host) = self.routes.get(index).map(|route| route.host().clone()) else {
            return Vec::new();
        };
        let Some(target) = self.write_target(gl_dep, version) else {
            return Vec::new();
        };
        let repository = self.normalize_package_name(&gl_dep.name);
        gl_dep
            .called_paths
            .iter()
            .flat_map(CalledPath::candidates)
            .map(|path| PathQuestion {
                repository: repository.clone(),
                locator: (host.clone(), gl_dep.project_path.clone()),
                path: path.clone(),
                target: target.clone(),
            })
            .collect()
    }

    /// [`Self::path_questions`] for the project's latest release.
    pub(crate) fn latest_path_questions(
        &self,
        gl_dep: &GitlabCiDependency,
    ) -> Vec<PathQuestion<FileLocator>> {
        self.probe_stores
            .latest(&self.normalize_package_name(&gl_dep.name))
            .map_or_default(|latest| {
                self.path_questions(gl_dep, &ConcreteVersion::new(latest.tag.as_str()))
            })
    }

    /// The questions for the older targets of a dependency whose latest release is proven to
    /// lack a called file, read from the already fetched release list (#2537).
    pub(crate) fn window_path_questions(
        &self,
        gl_dep: &GitlabCiDependency,
    ) -> Vec<PathQuestion<FileLocator>> {
        let repository = self.normalize_package_name(&gl_dep.name);
        let latest_is_absent = self.probe_stores.latest(&repository).is_some_and(|latest| {
            self.target_lacks_called_path(gl_dep, &ConcreteVersion::new(latest.tag.as_str()))
        });
        if !latest_is_absent {
            return Vec::new();
        }
        let tagged = match &gl_dep.pin {
            Some(PinStyle::Sha { sha, .. }) => self
                .endpoint_index(gl_dep)
                .and_then(|index| index.tag_for_sha(sha).map(str::to_owned)),
            Some(PinStyle::Tag | PinStyle::Partial | PinStyle::Latest | PinStyle::Branch)
            | None => None,
        };
        self.path_evidence
            .releases_above_pin(
                &repository,
                tagged.as_deref(),
                gl_dep
                    .version_req
                    .as_ref()
                    .map(deps_core::VersionReq::as_str),
            )
            .iter()
            .flat_map(|version| self.path_questions(gl_dep, version))
            .collect()
    }

    /// Reads probe evidence from `probe_stores`, the handle
    /// [`crate::registry::GitlabCiRegistry::probe_stores`] returns.
    #[must_use]
    pub fn with_probe_stores(mut self, probe_stores: Arc<ProbeStores>) -> Self {
        self.probe_stores = probe_stores;
        self
    }

    /// The stored answer to "is `written` a branch of `gl_dep`'s project".
    pub(crate) fn branch_evidence(
        &self,
        gl_dep: &GitlabCiDependency,
        written: &str,
    ) -> Option<BranchEvidence> {
        let git_ref = ProbeRef::parse(written)?;
        self.probe_stores
            .branches
            .get(&self.normalize_package_name(&gl_dep.name), &git_ref)
    }

    /// The proof that a commentless `project:` SHA pin is ahead of the latest release and on
    /// the default branch, when probes stored both facts.
    fn commit_proof(&self, gl_dep: &GitlabCiDependency) -> Option<AheadProof> {
        let Some(PinStyle::Sha { sha, tail }) = &gl_dep.pin else {
            return None;
        };
        if gl_dep.kind.endpoint() != EndpointKind::Tags || tail.comment().is_some() {
            return None;
        }
        let index = self.tag_list_index(gl_dep)?;
        self.probe_stores.proof_for_untagged(
            &self.normalize_package_name(&gl_dep.name),
            &index,
            sha,
        )
    }

    /// Looks up `pin`'s commit SHA for `name` under `endpoint` in the shared tag index,
    /// mirroring `deps_github_actions::GithubActionsFormatter::sha_pin_replacement_for`'s
    /// lookup shape (used by hover's `**Resolved**` splice, `crate::ecosystem`).
    #[cfg(feature = "lsp-responses")]
    #[must_use]
    pub(crate) fn resolved_tag_for_sha(
        &self,
        endpoint: EndpointKind,
        name: &PackageName,
        sha: &CommitSha,
    ) -> Option<String> {
        self.tag_index
            .get(&(endpoint, name.clone()))
            .and_then(|index| index.tag_for_sha(sha).map(str::to_string))
    }

    /// Looks up `tag`'s commit SHA for `name` under `endpoint` in the shared tag index —
    /// the reverse direction of `Self::resolved_tag_for_sha`, both read from the very
    /// same [`deps_core::lsp_helpers::TagIndex`] entry (issue #634: no second parallel cache).
    /// Backs the "Pin to commit SHA" quickfix (`crate::ecosystem::build_sha_pin_action`).
    ///
    /// `endpoint` disambiguates a `project:` (Tags) include from a `component:` (Releases)
    /// include whose host-qualified names happen to collide textually (validation finding
    /// S2) — always <code>[GitlabCiDependency::kind].endpoint()</code> at call sites, never
    /// guessed.
    ///
    /// The replacement is the SHA through [`sha_pin_rewrite`]: `{sha} # {tag}` when `slot` is
    /// [`CommentSlot::Appendable`] and `tag` is a valid comment tag, the bare SHA otherwise (a
    /// quoted, flow-style or aliased ref cannot take a comment). This backs the "Pin to commit
    /// SHA" quickfix, which turns a tag pin into a SHA pin; rewriting an existing SHA pin (and
    /// its comment) goes through [`DependencyFormatter::format_version_replacing_for`] instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use dashmap::DashMap;
    /// use deps_gitlab_ci::{EndpointKind, GitlabCiFormatter};
    /// use deps_core::lsp_helpers::{CommentSlot, CommitSha, TagIndex};
    /// use deps_core::PackageName;
    /// use std::sync::Arc;
    ///
    /// let tag_index = Arc::new(deps_gitlab_ci::registry::ProjectIndexes::default());
    /// let index = TagIndex::from_tags([("v1.0.0", &CommitSha::parse(&"a".repeat(40)).unwrap())]);
    /// tag_index.insert(
    ///     (EndpointKind::Tags, PackageName::new("gitlab.com/org/proj")),
    ///     Arc::new(index),
    /// );
    ///
    /// let formatter = GitlabCiFormatter::new(Arc::new(DashMap::new()), tag_index);
    /// let name = PackageName::new("gitlab.com/org/proj");
    /// let sha = "a".repeat(40);
    /// assert_eq!(
    ///     formatter.sha_pin_replacement_for(EndpointKind::Tags, &name, "v1.0.0", CommentSlot::Appendable),
    ///     Some(format!("{sha} # v1.0.0"))
    /// );
    /// assert_eq!(
    ///     formatter.sha_pin_replacement_for(EndpointKind::Tags, &name, "v1.0.0", CommentSlot::Unavailable),
    ///     Some(sha)
    /// );
    /// // Miss: no entry for this tag.
    /// assert_eq!(
    ///     formatter.sha_pin_replacement_for(EndpointKind::Tags, &name, "v2.0.0", CommentSlot::Appendable),
    ///     None
    /// );
    /// ```
    #[must_use]
    pub fn sha_pin_replacement_for(
        &self,
        endpoint: EndpointKind,
        name: &PackageName,
        tag: &str,
        slot: CommentSlot,
    ) -> Option<String> {
        self.commit_for_tag(endpoint, name, tag)
            .map(|sha| sha_pin_rewrite(&ShaPinTail::Bare(slot), &sha, &ConcreteVersion::new(tag)))
    }

    /// The commit `tag` points at for `name` under `endpoint`, if the shared index knows it.
    fn commit_for_tag(
        &self,
        endpoint: EndpointKind,
        name: &PackageName,
        tag: &str,
    ) -> Option<CommitSha> {
        self.tag_index
            .get(&(endpoint, name.clone()))
            .and_then(|index| index.sha_for_tag(tag).cloned())
    }

    /// The index's spelling of release `version` and its commit, tolerating a `v` prefix
    /// mismatch (an OSV fix version `4.1.3` against tag `v4.1.3`); see
    /// [`TagIndex::release_commit`].
    fn release_commit_for(
        &self,
        endpoint: EndpointKind,
        name: &PackageName,
        version: &str,
    ) -> Option<(ConcreteVersion, CommitSha)> {
        self.tag_index
            .get(&(endpoint, name.clone()))
            .and_then(|index| index.release_commit(version))
    }

    /// Whether a SHA pin's trailing `# tag` comment agrees with the repository's tag index;
    /// `None` when `gl_dep` is not a full-SHA pin.
    pub(crate) fn sha_comment_check(&self, gl_dep: &GitlabCiDependency) -> Option<CommentCheck> {
        let Some(PinStyle::Sha { sha, tail }) = &gl_dep.pin else {
            return None;
        };
        let index = self
            .tag_index
            .get(&(gl_dep.kind.endpoint(), gl_dep.name.clone()));
        Some(CommentCheck::evaluate(
            index.as_deref(),
            sha,
            tail.comment(),
        ))
    }

    /// The tag list a `project:` include's `ref:` names a tag of; `None` for a `component:`.
    ///
    /// A component version is a project release and a tag may exist without one, so the
    /// Releases index never proves a tag absent (S1).
    pub(crate) fn tag_list_index(&self, gl_dep: &GitlabCiDependency) -> Option<Arc<TagIndex>> {
        match gl_dep.kind.endpoint() {
            EndpointKind::Tags => self
                .tag_index
                .get(&(EndpointKind::Tags, gl_dep.name.clone()))
                .map(|index| Arc::clone(&index)),
            EndpointKind::Releases => None,
        }
    }

    /// The tag/release index of `gl_dep`'s repository for its own endpoint.
    fn endpoint_index(&self, gl_dep: &GitlabCiDependency) -> Option<Arc<TagIndex>> {
        self.tag_index
            .get(&(gl_dep.kind.endpoint(), gl_dep.name.clone()))
            .map(|index| Arc::clone(&index))
    }

    /// Projects `gl_dep`'s pin into the shared [`GitPinView`].
    ///
    /// A `component:` tag pin is [`GitPinView::Other`]: its Releases list never proves a tag
    /// absent (see [`Self::tag_list_index`]), so no tag-pin conclusion may be drawn from it. A
    /// ref-less include and every non-tag, non-SHA pin are also `Other`.
    pub(crate) fn pin_view(gl_dep: &GitlabCiDependency) -> GitPinView<'_> {
        match (&gl_dep.pin, gl_dep.kind.endpoint()) {
            (Some(PinStyle::Sha { sha, tail }), _) => GitPinView::Sha {
                sha,
                comment: tail.comment().map(|comment| &comment.tag),
            },
            (Some(PinStyle::Tag), EndpointKind::Tags) => {
                gl_dep
                    .version_req
                    .as_ref()
                    .map_or(GitPinView::Other, |req| GitPinView::Tag {
                        written: req.as_str(),
                    })
            }
            (
                Some(PinStyle::Tag | PinStyle::Branch | PinStyle::Latest | PinStyle::Partial)
                | None,
                _,
            ) => GitPinView::Other,
        }
    }

    /// Caps an up-to-date exact-tag pin the complete tag list proves unpublished (`ref:
    /// v40.0.0`, a typo or a deleted tag) to [`RequirementStatus::Unresolved`], so it is not
    /// reported as clean (#1753, #1766). A full release shape is capped at any position, a
    /// partial one only when ahead of `latest`; `Outdated` stays `Outdated`.
    fn distrust_unpublished_tag(
        &self,
        gl_dep: &GitlabCiDependency,
        requirement: BoundedVersionReq<'_>,
        latest: &ConcreteVersion,
        status: RequirementStatus,
    ) -> RequirementStatus {
        if gl_dep.pin != Some(PinStyle::Tag) {
            return status;
        }
        self.tag_list_index(gl_dep).map_or(status, |index| {
            let status = index.cap_status_if_unpublished(
                requirement.as_str(),
                latest.as_str(),
                PartialTagPolicy::Exact,
                status,
                self.branch_evidence(gl_dep, requirement.as_str()),
            );
            index.cap_status_if_tag_unlisted(requirement.as_str(), status)
        })
    }

    /// The status a SHA pin's own comment implies, for an index that cannot vouch for the SHA:
    /// the comment is classified with the grammar of the include's own kind, like a pin
    /// written as that tag.
    fn comment_status(
        gl_dep: &GitlabCiDependency,
        comment: &ShaPinComment,
        latest: &ConcreteVersion,
    ) -> RequirementStatus {
        let tag = comment.tag.as_str();
        let pin = match gl_dep.kind {
            IncludeKind::Project => crate::parser::classify_project_pin(tag),
            IncludeKind::Component => crate::component::classify_component_pin_style(tag),
        };
        status_for_pin(&pin, tag, latest.as_str())
    }

    /// #1723: ground-truth status of a full-SHA pin against the route's [`TagIndex`], keyed
    /// `(endpoint, name)` like `Self::resolved_pin_version`. `None` (the caller keeps
    /// `Unresolved`) on a cold or empty index, so an unfetched route never reads as outdated.
    ///
    /// A SHA absent from a populated index is `Outdated`: `latest` comes from the same fetch,
    /// so the pin is provably not `latest`'s commit. An indexed SHA is up to date when it is
    /// `latest`'s commit, or its tag is not [`deps_core::lsp_helpers::TagPosition::BelowLatest`]
    /// relative to `latest` (a prerelease newer than `latest` counts as up to date, as for a
    /// `PinStyle::Tag` pin); a non-version tag never counts as up to date by text.
    fn sha_pin_lookup(
        &self,
        gl_dep: &GitlabCiDependency,
        sha: &CommitSha,
        latest: &ConcreteVersion,
    ) -> ShaPinLookup {
        let index = self
            .tag_index
            .get(&(gl_dep.kind.endpoint(), gl_dep.name.clone()));
        ShaPinLookup::resolve(
            index.as_deref(),
            sha,
            latest,
            gl_dep.sha_comment().map(|comment| &comment.tag),
        )
    }
}

impl PackageNaming for GitlabCiFormatter {
    fn normalized_spelling(&self, name: &PackageName) -> String {
        deps_core::lsp_helpers::LowercaseNaming.normalized_spelling(name)
    }

    /// Accepts both the bare (`org/proj[/comp]`) and host-qualified
    /// (`host/org/proj[/comp]`) coordinate shapes — [`is_valid_gitlab_coordinate`] is a
    /// syntactic gate only, not a semantic classifier (see that function's doc).
    fn validate_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        is_valid_gitlab_coordinate(name).ok_or_else(|| {
            InvalidPackageName::new("name must be a GitLab project/component coordinate")
        })
    }

    /// Only a `component:` identity is a registry package: it is versioned by the project's
    /// Releases, while a `project:` include is pinned to a git ref.
    fn validate_registry_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        parse_component_identity(name)
            .map(drop)
            .ok_or_else(|| InvalidPackageName::new("name must be [host/]group/project/component"))
    }
}

impl PackageRendering for GitlabCiFormatter {
    fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
        version.as_str().to_string()
    }

    fn package_url(&self, name: &PackageName) -> String {
        if is_valid_gitlab_coordinate(name.as_str()) {
            format!("https://{}", name.as_str())
        } else {
            warn_rejected_value(
                "is_valid_gitlab_coordinate",
                "gitlab-ci package display formatting",
                name.as_str(),
            );
            String::new()
        }
    }

    /// `component:` includes only (spec §8.2/NFR-004 carve-out) — a component's name ends
    /// in the component segment, so `https://{name}` is not the project's URL; the real
    /// project link is spliced into the hover body instead (`crate::ecosystem`'s
    /// `decorate_hover` decoration). A `project:` include's name is exactly
    /// `{host}/{project_path}`, so its standard heading link is correct and unsuppressed.
    fn suppress_package_url(&self, source: &DependencySource) -> bool {
        match source {
            DependencySource::AlternateRegistry { index, .. } => {
                match self.routes.get(index).map(|r| r.endpoint) {
                    Some(EndpointKind::Tags) => false,
                    // `Releases`, or an index absent from the route table (unreachable
                    // after `GitlabCiEcosystem::parse_manifest`'s downgrade pass — fail
                    // closed rather than guess a link).
                    Some(EndpointKind::Releases) | None => true,
                }
            }
            // `CustomRegistry` (unresolved host, FR-012) — the name carries no host at all.
            _ => true,
        }
    }
}

impl RequirementResolution for GitlabCiFormatter {
    /// A commit, tag or branch name.
    fn recognises_bounded_requirement(&self, requirement: BoundedVersionReq<'_>) -> bool {
        deps_core::lsp_helpers::is_git_ref_name(requirement.as_str().trim())
    }

    fn is_well_formed_requirement(&self, requirement: &deps_core::VersionReq) -> bool {
        deps_core::lsp_helpers::is_version_word(requirement.as_str())
    }

    fn pin_precedence(
        &self,
        a: &ConcreteVersion,
        b: &ConcreteVersion,
    ) -> Option<std::cmp::Ordering> {
        compare_tags(a.as_str(), b.as_str())
    }

    /// Whether `requirement`'s pin — classified purely from its own text, mirroring
    /// [`crate::component::classify_component_pin_style`]'s shape-only rule — could not be
    /// resolved to a concrete version constraint: a SHA or branch-shaped ref.
    ///
    /// Text-only, so ambiguous for a shape shared between grammars (#466 review M-c) — a
    /// caller that already has the dependency in hand should call
    /// [`Self::classify_requirement_status_for`] instead, which consults its authoritative
    /// [`crate::types::PinStyle`] rather than re-guessing from text.
    fn bounded_requirement_is_unresolved(&self, requirement: BoundedVersionReq<'_>) -> bool {
        matches!(
            crate::component::classify_component_pin_style(requirement.as_str()),
            PinStyle::Sha { .. } | PinStyle::Branch
        )
    }

    /// #1370: narrower than [`Self::bounded_requirement_is_unresolved`] — a SHA/branch pin is a
    /// concrete but undecidable ref (safe, sometimes intentional, to rewrite forward by a
    /// vulnerability fix), while an unresolved `$VAR`/`${VAR}`/`%VAR%` GitLab CI variable
    /// reference (see `contains_unresolved_gitlab_variable`) has no concrete version text at
    /// all — the same distinction [`deps_core::edit::replacement_text`]'s central placeholder
    /// gate already draws. Unlike `requirement_is_unresolved` (whose `PinStyle` classification can
    /// only ever be `Sha`/`Branch`), a variable reference can be embedded inside an otherwise
    /// `Tag`- or `Partial`-shaped ref (`v1.2-$BUILD`), so this checks the raw text directly
    /// rather than going through `PinStyle` at all.
    fn bounded_requirement_is_placeholder(&self, requirement: BoundedVersionReq<'_>) -> bool {
        contains_unresolved_gitlab_variable(requirement.as_str())
    }

    /// `~latest` is always up to date (it dynamically tracks the newest release, like an
    /// existence wildcard). A `Partial` pin (`1.2`, `1`) is up to date while `latest` falls
    /// within its GitLab tilde-range semantics. A `Tag` pin is compared by normalized
    /// exact-string equality. A SHA/branch pin returns `true` unconditionally — never a
    /// false "outdated" (the diagnostic itself is separately gated by
    /// [`Self::bounded_requirement_is_unresolved`]; this is the boolean fallback for a caller that
    /// does not consult that first).
    ///
    /// Text-only, so ambiguous for a shape shared between grammars — see
    /// [`Self::classify_requirement_status_for`]'s doc for the dependency-aware alternative a
    /// caller holding the dependency should prefer.
    fn is_bounded_requirement_up_to_date(
        &self,
        requirement: BoundedVersionReq<'_>,
        latest: &ConcreteVersion,
    ) -> bool {
        let pin = crate::component::classify_component_pin_style(requirement.as_str());
        !matches!(
            status_for_pin(&pin, requirement.as_str(), latest.as_str()),
            RequirementStatus::Outdated
        )
    }

    /// `tag_index` is populated as a side effect of [`GitlabCiRegistry`]'s own tags fetch,
    /// not before — see [`RequirementResolution::resolved_pin_version_depends_on_registry_fetch`].
    ///
    /// [`GitlabCiRegistry`]: crate::registry::GitlabCiRegistry
    fn resolved_pin_version_depends_on_registry_fetch(&self) -> bool {
        true
    }
}

impl DependencyFormatter for GitlabCiFormatter {
    type Dep = GitlabCiDependency;

    /// Preserves `current`'s `v`-prefix style for a normal (Tag/unpinned) update;
    /// `Partial`/`Latest`/`Branch` pins are returned unchanged — bumping `1.2` to `1.3.0`,
    /// or `main` to a version, changes the pin's *kind*, not just its value, so the shared
    /// no-op guard correctly suppresses the code action instead of writing a
    /// value-changing-but-kind-wrong edit (#1729).
    ///
    /// Since #1391, `current` is never an unresolved `$VAR`/`${VAR}`/`%VAR%` GitLab CI
    /// variable reference here — the sole production caller,
    /// [`deps_core::edit::replacement_text`], gates on
    /// [`RequirementResolution::bounded_requirement_is_placeholder`] first (backed by
    /// `contains_unresolved_gitlab_variable`, which also catches a variable reference
    /// embedded inside an otherwise `Tag`-shaped ref, e.g. `v1.2-$BUILD`).
    fn format_version_replacing_for(
        &self,
        gl_dep: &GitlabCiDependency,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let current = current.as_str();
        match &gl_dep.pin {
            Some(PinStyle::Partial | PinStyle::Latest | PinStyle::Branch) => current.to_string(),
            Some(PinStyle::Sha { tail, .. }) => self
                .release_commit_for(gl_dep.kind.endpoint(), &gl_dep.name, version.as_str())
                .map_or_else(
                    || {
                        gl_dep
                            .version_literal
                            .as_deref()
                            .unwrap_or(current)
                            .to_string()
                    },
                    |(tag, sha)| sha_pin_rewrite(tail, &sha, &tag),
                ),
            Some(PinStyle::Tag) | None => {
                let index = self.endpoint_index(gl_dep);
                git_tag_replacement(current, version, index.as_deref())
            }
        }
    }

    /// "Commit N ahead of latest release" for a commentless SHA pin that probes proved ahead of
    /// the latest release and on the default branch (GitLab reports no count).
    fn hover_provenance(
        &self,
        gl_dep: &GitlabCiDependency,
    ) -> Option<deps_core::lsp_helpers::HoverProvenance> {
        self.commit_proof(gl_dep)
            .map(|proof| proof.hover_provenance())
    }

    /// #466 review M-c: consults `dep`'s own parse-time [`PinStyle`] (authoritative — set
    /// once, at parse time, from the correct project-vs-component grammar) instead of
    /// re-classifying `requirement`'s raw text, which is ambiguous between the two:
    /// `"1.2"` is [`PinStyle::Partial`] under the `component:` pin grammar
    /// ([`crate::component::classify_component_pin_style`]) but [`PinStyle::Branch`] under
    /// the simpler `project:` ref grammar (`crate::parser`'s `classify_project_pin`) —
    /// indistinguishable from the text alone. This is the same source of truth
    /// [`Self::format_version_replacing_for`] already consults, so the two can
    /// no longer disagree about the same dependency (previously: the outdated diagnostic
    /// text-reclassified a `project:` `ref: "1.2"` as `Partial` and silently suppressed
    /// itself, while the code action offered by `format_version_replacing_for`'s correct
    /// `Branch` classification still treated it as a normal, bumpable pin).
    ///
    /// #1648: this override bypasses [`RequirementResolution::classify_requirement_status`]'s
    /// shared default entirely, but no longer needs its own `requirement_is_oversized` gate —
    /// [`DependencyGate::requirement_status_for`](deps_core::lsp_helpers::DependencyGate::requirement_status_for),
    /// the only production entry point, already rejects an oversized requirement via
    /// [`BoundedVersionReq`] before this override is ever called.
    fn classify_requirement_status_for(
        &self,
        gl_dep: &GitlabCiDependency,
        requirement: BoundedVersionReq<'_>,
        latest: &ConcreteVersion,
    ) -> RequirementStatus {
        let Some(pin) = gl_dep.pin.as_ref() else {
            return self.classify_requirement_status(requirement, latest);
        };
        let pin_text_status = || {
            let status = status_for_pin(pin, requirement.as_str(), latest.as_str());
            self.distrust_unpublished_tag(gl_dep, requirement, latest, status)
        };
        if let PinStyle::Sha { sha, tail } = pin {
            let lookup = self.sha_pin_lookup(gl_dep, sha, latest);
            let untagged = lookup == ShaPinLookup::NotIndexed;
            let status = lookup.status_or_text(|| {
                tail.comment().map_or_else(pin_text_status, |comment| {
                    Self::comment_status(gl_dep, comment, latest)
                })
            });
            match self.commit_proof(gl_dep).filter(|_| untagged) {
                Some(proof) => proof.override_status(status),
                None => status,
            }
        } else {
            pin_text_status()
        }
    }

    fn target_lacks_called_path(
        &self,
        gl_dep: &GitlabCiDependency,
        version: &ConcreteVersion,
    ) -> bool {
        let Some(target) = self.write_target(gl_dep, version) else {
            return false;
        };
        let repository = self.normalize_package_name(&gl_dep.name);
        gl_dep.called_paths.iter().any(|called| {
            called.candidates().all(|path| {
                self.path_evidence
                    .paths
                    .is_absent(&repository, path, &target)
            })
        })
    }

    fn commit_rewrite_for(
        &self,
        gl_dep: &GitlabCiDependency,
        version: &ConcreteVersion,
    ) -> CommitRewrite {
        let index = self.endpoint_index(gl_dep);
        git_commit_rewrite(Self::pin_view(gl_dep), index.as_deref(), version)
    }

    /// Same decision as GitHub Actions' override, through [`resolve_git_pin`]: a SHA pin's
    /// exact version is knowable from the shared [`TagIndex`]'s `sha_to_tag` (#1556), and a
    /// cold cache is [`PinResolution::NotYetIndexed`] for a SHA or concrete tag pin (#1817).
    ///
    /// Keyed by `(endpoint, name)`, not `name` alone (validation finding S2) — same
    /// disambiguation `Self::resolved_tag_for_sha` applies, since a `project:` and
    /// `component:` include can textually collide on name across endpoints.
    fn resolved_pin_version(&self, gl_dep: &GitlabCiDependency) -> PinResolution {
        let index = self.endpoint_index(gl_dep);
        resolve_git_pin(
            Self::pin_view(gl_dep),
            index.as_deref(),
            EcosystemId::GitlabCi,
        )
    }

    /// Same rule as GitHub Actions' override. GitLab CI maps to no OSV ecosystem today, so this
    /// is not consulted yet; stating it keeps the default `NotTagBased` from silently failing
    /// open once GitLab CI gains OSV coverage.
    fn candidate_tag_source(&self, gl_dep: &GitlabCiDependency) -> CandidateTagSource {
        git_candidate_tag_source(Self::pin_view(gl_dep), self.endpoint_index(gl_dep))
    }
}

/// Whether `text` contains an unresolved GitLab CI variable/interpolation placeholder:
/// `$VARIABLE_NAME`/`${VARIABLE_NAME}`/`%VARIABLE_NAME%` (GitLab's own pipeline-variable
/// grammar, `lib/expand_variables.rb`'s `/\$([a-zA-Z_][a-zA-Z0-9_]*)|\${\g<1>}|%\g<1>%/`, which
/// `ExpandVariables.expand` applies to `include:` ref/component values, not just shell scripts
/// — #1365 critic S1: not runner-OS-specific here), `{{ VAR }}`/`{% ... %}`/`@VAR@`/
/// `<%= VAR %>` (external-templating forms `.gitlab-ci.yml` has no grammar of its own for, but
/// that Jinja2/ERB/autoconf pre-processing run before a pipeline is committed can equally leave
/// unexpanded), or GitLab CI/CD components' own `$[[ inputs.<name> ]]` input-interpolation
/// syntax (#1386, distinct from the pipeline-variable forms above — it interpolates a
/// component's declared `spec.inputs` at include time, not a pipeline variable). Detected
/// anywhere in `text`, not just as the whole value: `ref: $DEPLOY_VERSION`, `ref:
/// %DEPLOY_VERSION%`, `1.$[[ inputs.minor ]]`, and an embedded form like `release-$VERSION` are
/// all detected. `%VAR%` and `@VAR@` require their closing delimiter to be flagged (`trailing-
/// %NOCLOSE` is not a placeholder); the `$VAR`/`${VAR}`, `{{ }}`/`{% %}`/`<% %>`, and `$[[`
/// forms do not (#1365 critic M3: failing safe on e.g. an unclosed `${VAR` or
/// `$[[ inputs.minor` — still not rewriting it — is acceptable).
///
/// GitLab (or, for the templating forms, external tooling) expands these before/at pipeline
/// run time; this crate parses `.gitlab-ci.yml` statically and can never resolve one, so a
/// ref/pin containing this shape is not a value this crate should ever treat as bumpable —
/// distinct from `RequirementResolution::bounded_requirement_is_unresolved` (issue #1365), which stays
/// a broad "any SHA or branch ref, can't tell if outdated" diagnostic predicate; this is a
/// narrower predicate backing [`GitlabCiFormatter`]'s
/// [`RequirementResolution::bounded_requirement_is_placeholder`] override, consulted by
/// [`deps_core::edit::replacement_text`] (the sole production rewrite path, #1391) to tell a
/// genuinely unresolvable variable/input reference apart from an ordinary,
/// intentionally-bumpable branch name like `main` (both currently classify as
/// `PinStyle::Branch`). Mirrors `deps_bundler`'s `requirement_contains_unresolved_interpolation`
/// and `deps_swift`'s equivalent guard (#1354/#1367).
///
/// #1374/#1379 (cross-ecosystem consistency, `CLAUDE.md`): the `$VAR`/`${VAR}`/`%VAR%`/
/// `{{ }}`/`{% %}`/`@VAR@`/`<%= %>` forms fully delegate to
/// [`deps_core::lsp_helpers::requirement_contains_template_placeholder`], the shared predicate
/// npm/Cargo/Dart/PyPI/Deno/Go's equivalent guards also use. The GitLab-specific
/// `$[[ inputs.x ]]` component-input form (#1386) stays local to this crate on top of that
/// delegation — no other ecosystem uses it.
fn contains_unresolved_gitlab_variable(text: &str) -> bool {
    requirement_contains_template_placeholder(text) || text.contains("$[[")
}

/// The shared classification -> status rule every [`RequirementResolution`] method on
/// [`GitlabCiFormatter`] reduces to, whether `pin` came from a fresh text-only guess
/// ([`crate::component::classify_component_pin_style`]) or the dependency's own
/// authoritative parse-time field (`GitlabCiDependency::pin`) — the single place this
/// mapping is defined, so the two call paths cannot drift apart (#466 review M-c).
///
/// Text-only: a `Sha` pin stays `Unresolved` here; the tag-index refinement (#1723) lives in
/// `GitlabCiFormatter::classify_requirement_status_for`, which has the dependency's route.
///
/// #1370: an unresolved `$VAR`/`${VAR}`/`%VAR%` reference is checked first, ahead of the
/// `pin`-based match — `PinStyle::Sha`/`Branch` already resolve to `Unresolved` below, but a
/// variable reference embedded in an otherwise `Tag`- or `Partial`-shaped ref
/// (`is_tag_shaped`/`gitlab_version_req` only inspect the requirement's own text) previously
/// fell through to the `Tag`/`Partial` arms' literal comparison, which can never match `latest`
/// and so reported a permanent, un-clearable `Outdated` instead of the honest "can't tell"
/// `Unresolved` this same reference already gets from
/// [`deps_core::edit::replacement_text`]'s central placeholder gate.
fn status_for_pin(pin: &PinStyle, requirement: &str, latest: &str) -> RequirementStatus {
    if contains_unresolved_gitlab_variable(requirement) {
        return RequirementStatus::Unresolved;
    }
    match pin {
        PinStyle::Sha { .. } | PinStyle::Branch => RequirementStatus::Unresolved,
        PinStyle::Latest => RequirementStatus::UpToDate,
        PinStyle::Tag => {
            if tag_pin_is_up_to_date(requirement, latest, PartialTagPolicy::Exact) {
                RequirementStatus::UpToDate
            } else {
                RequirementStatus::Outdated
            }
        }
        PinStyle::Partial => {
            if partial_leading_components_match(requirement, latest) {
                RequirementStatus::UpToDate
            } else {
                RequirementStatus::Outdated
            }
        }
    }
}

/// Whether `latest` falls within `req`'s (already partial-semver-shaped) GitLab tilde-range
/// semantics — the up-to-date rule for a `Partial` component pin. Delegates to
/// [`crate::component::gitlab_version_req`] (#466 review M-b), the same partial-pin parsing
/// `component::resolve_component_pin` and `registry::GitlabCiRegistry::select_latest_matching`
/// use, rather than a third, independently-maintained implementation.
fn partial_leading_components_match(req: &str, latest: &str) -> bool {
    crate::component::gitlab_version_req(req).is_some_and(|range| {
        semver::Version::parse(deps_core::github::normalize_tag(latest))
            .is_ok_and(|version| range.matches(&version))
    })
}

impl DiagnosticMessages for GitlabCiFormatter {}

impl DiagnosticPolicy for GitlabCiFormatter {}

impl SourcePolicy for GitlabCiFormatter {
    /// Only a source this crate's registry actually routes — mirrors every other
    /// per-source-routing ecosystem's override (`deps-npm`, `deps-pypi`, `deps-go`,
    /// `deps-nuget`). Pure function of `source`; must never read live configuration (spec
    /// §4.5 — a live-reading predicate here would replace the correct FR-012 informational
    /// diagnostic with a false "Unknown package" the moment a config change flips it, while
    /// the background fetch it would then imply has not actually run).
    fn can_resolve_source(&self, source: &DependencySource) -> bool {
        matches!(source, DependencySource::AlternateRegistry { .. })
    }
}

impl OsvNaming for GitlabCiFormatter {}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::NormalizedName;
    use deps_core::VersionReq;
    use deps_core::lsp_helpers::{DependencyGate, RequirementGate};
    use deps_core::lsp_helpers::{ResolvedPin, SiblingScope};
    use deps_core::position::{Position, Range};
    use deps_core::test_util::recognised;
    use std::assert_matches;

    fn formatter() -> GitlabCiFormatter {
        GitlabCiFormatter::new(
            Arc::new(DashMap::new()),
            Arc::new(crate::registry::ProjectIndexes::default()),
        )
    }

    fn resolved_complete(pin: ResolvedPin) -> PinResolution {
        PinResolution::Resolved {
            pin,
            sibling_coverage: deps_core::pagination::ListCoverage::Complete,
        }
    }

    fn range() -> Range {
        Range::new(Position::new(0, 0), Position::new(0, 1))
    }

    fn dep(pin: Option<PinStyle>, name: &str, source: DependencySource) -> GitlabCiDependency {
        GitlabCiDependency {
            name: name.into(),
            name_range: range(),
            version_req: Some("1.0.0".into()),
            version_range: Some(range()),
            version_literal: None,
            source,
            is_plain_scalar: true,
            is_alias_occurrence: false,
            kind: crate::types::IncludeKind::Project,
            host: crate::types::HostRef::Unresolved("$CI_SERVER_FQDN".into()),
            pin,
            comment_slot: deps_core::lsp_helpers::CommentSlot::Unavailable,
            project_path: "org/proj".to_string(),
            called_paths: Vec::new(),
        }
    }

    // #758: replaces test_validate_package_name_accepts_bare_and_host_qualified/
    // test_package_url. No `version_roundtrip` — no `version_satisfies_requirement`
    // override here, only the hand-written methods below.
    deps_core::formatter_conformance! {
        mod gitlab_ci_formatter_conformance;
        build: formatter();
        package_url: {
            "gitlab.com/org/proj" => "https://gitlab.com/org/proj",
            "no-slash" => "",
        };
        accepts: [ "org/proj", "gitlab.com/org/proj/comp" ];
        rejects: [ "no-slash" ];
        format_version: [ "1.0.0" => "1.0.0" ];
        hostile_package_url_expected: "";
    }

    /// #1347 C1 empirical guard: proves the real `GitlabCiFormatter`'s tag-pin
    /// vulnerability-fix remediation is unaffected by NuGet's `$(...)` no-op fix
    /// (`deps_nuget::NuGetFormatter::format_version_replacing`) — a real cross-crate check,
    /// not `deps-core`'s `ShaPinFormatter` mock. `plan_vulnerability_fix` no longer gates on
    /// `requirement_is_unresolved` at all (reverted after the critic's C1 finding), so this
    /// also serves as a live regression test for that revert holding.
    #[test]
    fn test_plan_vulnerability_fix_still_offered_for_real_tag_pin() {
        use deps_core::edit::{FixTargetContext, plan_vulnerability_fix};
        use deps_core::osv::{
            Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
        };

        let gl_dep = dep(
            Some(PinStyle::Tag),
            "gitlab.com/org/proj",
            DependencySource::AlternateRegistry {
                index: "gitlab:abc".into(),
                mirrors_public_registry: false,
            },
        );
        let version_range = gl_dep.version_range.expect("tag pin has a version range");

        let advisory = std::sync::Arc::new(
            Advisory::new(
                "GHSA-test-0004".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id")
            .with_fixed_versions(vec![OsvVersion::new("2.0.0")]),
        );
        let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
            .with_fix_target_status(UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("2.0.0"),
            });

        let planned = plan_vulnerability_fix(
            &gl_dep,
            version_range,
            "1.0.0",
            &dv,
            FixTargetContext::default(),
            &formatter(),
        );

        assert_eq!(
            planned
                .expect("tag-pin fix must still be planned")
                .edit
                .new_text,
            "2.0.0",
            "the real GitlabCiFormatter's tag-pin remediation must be unaffected by \
             NuGet's format_version_replacing no-op fix"
        );
    }

    #[test]
    fn test_suppress_package_url_custom_registry_always_suppressed() {
        let fmt = formatter();
        assert!(fmt.suppress_package_url(&DependencySource::CustomRegistry {
            url: "$CI_SERVER_FQDN".into()
        }));
    }

    #[test]
    fn test_suppress_package_url_tags_route_not_suppressed() {
        let fmt = formatter();
        fmt.routes.insert(
            "gitlab:abc".to_string(),
            GitlabRoute {
                host: crate::host::GitlabHost::for_test("https://gitlab.com"),
                endpoint: EndpointKind::Tags,
            },
        );
        assert!(
            !fmt.suppress_package_url(&DependencySource::AlternateRegistry {
                index: "gitlab:abc".into(),
                mirrors_public_registry: false,
            })
        );
    }

    #[test]
    fn test_suppress_package_url_releases_route_suppressed() {
        let fmt = formatter();
        fmt.routes.insert(
            "gitlab:abc".to_string(),
            GitlabRoute {
                host: crate::host::GitlabHost::for_test("https://gitlab.com"),
                endpoint: EndpointKind::Releases,
            },
        );
        assert!(
            fmt.suppress_package_url(&DependencySource::AlternateRegistry {
                index: "gitlab:abc".into(),
                mirrors_public_registry: false,
            })
        );
    }

    #[test]
    fn test_suppress_package_url_unregistered_index_fails_closed() {
        let fmt = formatter();
        assert!(
            fmt.suppress_package_url(&DependencySource::AlternateRegistry {
                index: "gitlab:missing".into(),
                mirrors_public_registry: false,
            })
        );
    }

    #[test]
    fn test_can_resolve_source() {
        let fmt = formatter();
        assert!(
            fmt.can_resolve_source(&DependencySource::AlternateRegistry {
                index: "x".into(),
                mirrors_public_registry: false,
            })
        );
        assert!(!fmt.can_resolve_source(&DependencySource::CustomRegistry { url: "x".into() }));
        assert!(!fmt.can_resolve_source(&DependencySource::Registry));
    }

    #[test]
    fn test_requirement_is_unresolved_sha_and_branch() {
        let fmt = formatter();
        assert!(fmt.requirement_is_unresolved(&VersionReq::new("a".repeat(40))));
        assert!(fmt.requirement_is_unresolved(&VersionReq::new("some-branch")));
    }

    #[test]
    fn test_requirement_is_unresolved_tag_latest_partial_are_resolved() {
        let fmt = formatter();
        assert!(!fmt.requirement_is_unresolved(&VersionReq::new("1.0.0")));
        assert!(!fmt.requirement_is_unresolved(&VersionReq::new("~latest")));
        assert!(!fmt.requirement_is_unresolved(&VersionReq::new("1.2")));
    }

    /// #1370: `requirement_is_placeholder` is narrower than `requirement_is_unresolved` — a
    /// SHA/branch pin is not a placeholder (it's safe to rewrite forward), while a variable
    /// reference embedded in an otherwise Tag-shaped ref, which `requirement_is_unresolved`
    /// never sees (its `PinStyle` classification can only be `Sha`/`Branch`), is.
    #[test]
    fn test_requirement_is_placeholder_variable_reference() {
        let fmt = formatter();
        assert!(fmt.requirement_is_placeholder(&VersionReq::new("$DEPLOY_VERSION")));
        assert!(fmt.requirement_is_placeholder(&VersionReq::new("${DEPLOY_VERSION}")));
        assert!(fmt.requirement_is_placeholder(&VersionReq::new("%DEPLOY_VERSION%")));
        assert!(fmt.requirement_is_placeholder(&VersionReq::new("v1.2-$BUILD")));
        assert!(!fmt.requirement_is_placeholder(&VersionReq::new("a".repeat(40))));
        assert!(!fmt.requirement_is_placeholder(&VersionReq::new("some-branch")));
        assert!(!fmt.requirement_is_placeholder(&VersionReq::new("1.2")));
    }

    /// #1370 regression: a variable embedded in an otherwise `Partial`-shaped ref must also
    /// classify `Unresolved`, not just the `Tag` case the live gap was reported for —
    /// `status_for_pin`'s variable check runs ahead of the whole `pin` match, not just the
    /// `Tag` arm.
    #[test]
    fn test_requirement_status_for_partial_pin_with_embedded_variable_is_unresolved() {
        let fmt = formatter();
        let d = dep(
            Some(PinStyle::Partial),
            "org/proj",
            DependencySource::Registry,
        );
        assert_eq!(
            fmt.requirement_status_for(
                &d,
                &VersionReq::new("1.$MINOR"),
                &ConcreteVersion::new("1.2.9")
            ),
            RequirementStatus::Unresolved
        );
    }

    #[test]
    fn test_is_requirement_up_to_date_latest_always_true() {
        let fmt = formatter();
        assert!(fmt.is_requirement_up_to_date(
            &VersionReq::new("~latest"),
            &ConcreteVersion::new("9.9.9")
        ));
    }

    #[test]
    fn test_is_requirement_up_to_date_partial_leading_components() {
        let fmt = formatter();
        assert!(
            fmt.is_requirement_up_to_date(&VersionReq::new("1.2"), &ConcreteVersion::new("1.2.5"))
        );
        assert!(
            !fmt.is_requirement_up_to_date(&VersionReq::new("1.2"), &ConcreteVersion::new("1.3.0"))
        );
        assert!(
            fmt.is_requirement_up_to_date(&VersionReq::new("1"), &ConcreteVersion::new("1.9.0"))
        );
    }

    #[test]
    fn test_is_requirement_up_to_date_tag_exact_match() {
        let fmt = formatter();
        assert!(
            fmt.is_requirement_up_to_date(
                &VersionReq::new("v1.0.0"),
                &ConcreteVersion::new("1.0.0")
            )
        );
        assert!(
            !fmt.is_requirement_up_to_date(
                &VersionReq::new("1.0.0"),
                &ConcreteVersion::new("1.1.0")
            )
        );
    }

    #[test]
    fn test_is_requirement_up_to_date_sha_never_false_positive() {
        let fmt = formatter();
        assert!(fmt.is_requirement_up_to_date(
            &VersionReq::new("a".repeat(40)),
            &ConcreteVersion::new("1.0.0")
        ));
    }

    /// M-c (#466 review) regression: `requirement_status_for` must side with the
    /// dependency's own `dep.pin` (here `Branch`, as a `project:` ref's simpler grammar
    /// would classify it — see `crate::parser::classify_project_pin`), not the blanket
    /// component-grammar text reclassification `is_bounded_requirement_up_to_date`/
    /// `requirement_is_unresolved` fall back to, which would misjudge `"1.2"` as `Partial`.
    #[test]
    fn test_requirement_status_for_consults_dep_pin_not_text_reclassification() {
        let fmt = formatter();
        let d = dep(
            Some(PinStyle::Branch),
            "org/proj",
            DependencySource::Registry,
        );
        let requirement = VersionReq::new("1.2");
        // Text-only reclassification (what the two boolean methods still fall back to
        // without a dependency) disagrees — it would call this `Partial`, not `Branch`,
        // and (falling within `~1.2`'s range) report it up to date.
        assert_eq!(
            fmt.requirement_status(&requirement, &ConcreteVersion::new("1.2.9")),
            RequirementStatus::UpToDate,
            "sanity: bare text reclassification treats this as an up-to-date Partial pin"
        );
        // The dep-aware path must instead honor the authoritative `Branch` classification:
        // honest-unknown, never a false "up to date" nor a false "outdated".
        assert_eq!(
            fmt.requirement_status_for(&d, &requirement, &ConcreteVersion::new("1.2.9")),
            RequirementStatus::Unresolved
        );
    }

    #[test]
    fn test_requirement_status_for_partial_pin_matches_boolean_method() {
        let fmt = formatter();
        let d = dep(
            Some(PinStyle::Partial),
            "org/proj",
            DependencySource::Registry,
        );
        let requirement = VersionReq::new("1.2");
        assert_eq!(
            fmt.requirement_status_for(&d, &requirement, &ConcreteVersion::new("1.2.9")),
            RequirementStatus::UpToDate
        );
        assert_eq!(
            fmt.requirement_status_for(&d, &requirement, &ConcreteVersion::new("1.3.0")),
            RequirementStatus::Outdated
        );
    }

    /// #1631/#1648 regression: `requirement_status_for` must report `Unresolved` for an
    /// oversized requirement before ever consulting `dep.pin` — this override no longer needs
    /// its own gate for that (see [`GitlabCiFormatter::classify_requirement_status_for`]'s doc):
    /// [`DependencyGate::requirement_status_for`] rejects it structurally via
    /// [`BoundedVersionReq`] first. A `Tag` pin whose requirement text differs from `latest`
    /// would otherwise reach `status_for_pin`'s `normalize_tag` comparison and report
    /// `Outdated` — the sanity assertion below proves that is what `status_for_pin` (the
    /// un-gated helper `classify_requirement_status_for` calls into) still does on its own, so
    /// the gate is what changes the outcome.
    #[test]
    fn test_requirement_status_for_oversized_requirement_is_unresolved() {
        let fmt = formatter();
        let d = dep(Some(PinStyle::Tag), "org/proj", DependencySource::Registry);
        let oversized = "1".repeat(deps_core::lsp_helpers::MAX_REQUIREMENT_LEN + 1);

        assert_eq!(
            status_for_pin(&PinStyle::Tag, &oversized, "2.0.0"),
            RequirementStatus::Outdated,
            "sanity: the un-gated pin comparison alone would call this Outdated"
        );
        assert_eq!(
            fmt.requirement_status_for(
                &d,
                &VersionReq::new(&oversized),
                &ConcreteVersion::new("2.0.0")
            ),
            RequirementStatus::Unresolved
        );
    }

    /// #1652: the gated boolean entry point treats an oversized requirement as up to date
    /// (unmodellable, consistent with `Unresolved` from `requirement_status`), not outdated.
    #[test]
    fn test_is_requirement_up_to_date_oversized_requirement_is_up_to_date() {
        let oversized =
            VersionReq::new("1".repeat(deps_core::lsp_helpers::MAX_REQUIREMENT_LEN + 1));

        assert!(formatter().is_requirement_up_to_date(&oversized, &ConcreteVersion::new("2.0.0")));

        // At-cap control: exactly `MAX_REQUIREMENT_LEN` still reaches the hook, which reports
        // this `Tag` pin outdated against a different `latest`.
        let at_cap = VersionReq::new("1".repeat(deps_core::lsp_helpers::MAX_REQUIREMENT_LEN));
        assert!(!formatter().is_requirement_up_to_date(&at_cap, &ConcreteVersion::new("2.0.0")));
    }

    /// The cap is exclusive: a requirement of exactly `MAX_REQUIREMENT_LEN` bytes must still
    /// reach the normal `Tag` comparison, not the gate (mirrors the same boundary convention
    /// used by `requirement_is_oversized`'s other callers, e.g. `deps_npm::catalog`).
    #[test]
    fn test_requirement_status_for_at_cap_requirement_not_gated() {
        let fmt = formatter();
        let d = dep(Some(PinStyle::Tag), "org/proj", DependencySource::Registry);
        let at_cap = "1".repeat(deps_core::lsp_helpers::MAX_REQUIREMENT_LEN);

        assert_eq!(
            fmt.requirement_status_for(
                &d,
                &VersionReq::new(&at_cap),
                &ConcreteVersion::new(&at_cap)
            ),
            RequirementStatus::UpToDate
        );
    }

    /// #1740: a tag pin is compared by semver precedence, never by the "non-numeric means
    /// current" shortcut; a bare partial tag stays an exact literal for GitLab refs.
    #[test]
    fn test_status_for_tag_pin_compares_prerelease_by_precedence() {
        let cases = [
            ("v2-beta", "v7.0.0", RequirementStatus::Outdated),
            ("v3.0.0-rc.1", "v7.0.0", RequirementStatus::Outdated),
            ("v1", "v1.3.0", RequirementStatus::Outdated),
            ("v1.3.0", "v1.3.0", RequirementStatus::UpToDate),
            ("1.3.0", "v1.3.0", RequirementStatus::UpToDate),
            ("v5.0.0-rc.1", "v4.9.0", RequirementStatus::UpToDate),
            ("v8-beta", "v7.0.0", RequirementStatus::UpToDate),
        ];
        for (requirement, latest, expected) in cases {
            assert_eq!(
                status_for_pin(&PinStyle::Tag, requirement, latest),
                expected,
                "{requirement} vs {latest}"
            );
        }
    }

    // --- #1556: resolved_pin_version ---

    /// A `PinStyle::Sha` pin's exact version is knowable from the shared `TagIndex` even
    /// though the bare SHA text itself always fails
    /// `deps_core::lsp_helpers::concrete_pin_version`'s shape check.
    #[test]
    fn test_resolved_pin_version_sha_pin_resolves_via_tag_index() {
        use deps_core::lsp_helpers::CommitSha;

        let sha = "a".repeat(40);
        let fmt = formatter();
        let mut index = TagIndex::default();
        index.insert_sha_pin(
            CommitSha::parse(&sha).unwrap(),
            deps_core::lsp_helpers::ResolvedPin::most_specific(deps_core::ConcreteVersion::new(
                "v1.2.3",
            )),
        );
        fmt.tag_index.insert(
            (EndpointKind::Tags, PackageName::new("gitlab.com/org/proj")),
            Arc::new(index),
        );

        let mut d = dep(
            Some(PinStyle::sha_without_comment(
                deps_core::lsp_helpers::CommitSha::parse(&sha).unwrap(),
            )),
            "gitlab.com/org/proj",
            DependencySource::AlternateRegistry {
                index: "gitlab:abc".into(),
                mirrors_public_registry: false,
            },
        );
        d.version_req = Some(sha.into());

        assert_eq!(
            fmt.resolved_pin_version(&d),
            resolved_complete(ResolvedPin::most_specific(ConcreteVersion::new("v1.2.3")))
        );
    }

    /// #1668 parity with GitHub Actions: the shared `TagIndex` classification flows through
    /// GitLab's `(endpoint, name)`-keyed lookup.
    #[test]
    fn test_resolved_pin_version_classifies_two_component_release_and_alias() {
        use deps_core::lsp_helpers::CommitSha;

        let most_specific =
            |tag: &str| resolved_complete(ResolvedPin::most_specific(ConcreteVersion::new(tag)));
        let sha = "a".repeat(40);
        let commit = CommitSha::parse(&sha).unwrap();
        for (tags, expected) in [
            (vec!["v2", "v2.9"], most_specific("v2.9")),
            (vec!["v2"], most_specific("v2")),
            (vec!["v2", "v2.9.1"], most_specific("v2.9.1")),
            (
                vec!["v2.9", "v2.9.1.4"],
                resolved_complete(ResolvedPin::alias(ConcreteVersion::new("v2.9"))),
            ),
        ] {
            let fmt = formatter();
            fmt.tag_index.insert(
                (EndpointKind::Tags, PackageName::new("gitlab.com/org/proj")),
                Arc::new(TagIndex::from_tags(tags.iter().map(|t| (*t, &commit)))),
            );
            let mut d = dep(
                Some(PinStyle::sha_without_comment(
                    deps_core::lsp_helpers::CommitSha::parse(&sha).unwrap(),
                )),
                "gitlab.com/org/proj",
                DependencySource::AlternateRegistry {
                    index: "gitlab:abc".into(),
                    mirrors_public_registry: false,
                },
            );
            d.version_req = Some(sha.clone().into());
            assert_eq!(fmt.resolved_pin_version(&d), expected, "{tags:?}");
        }
    }

    /// Keyed by `(endpoint, name)`, not `name` alone (validation finding S2): a
    /// `component:` (Releases) include's `TagIndex` entry must never resolve a `project:`
    /// (Tags) include sharing the same textual name.
    #[test]
    fn test_resolved_pin_version_sha_pin_does_not_cross_endpoint_kinds() {
        use deps_core::lsp_helpers::CommitSha;

        let sha = "b".repeat(40);
        let fmt = formatter();
        let mut index = TagIndex::default();
        index.insert_sha_pin(
            CommitSha::parse(&sha).unwrap(),
            deps_core::lsp_helpers::ResolvedPin::most_specific(deps_core::ConcreteVersion::new(
                "v1.0.0",
            )),
        );
        // Only the Releases (component:) endpoint has an entry for this name.
        fmt.tag_index.insert(
            (
                EndpointKind::Releases,
                PackageName::new("gitlab.com/org/proj"),
            ),
            Arc::new(index),
        );

        let mut d = dep(
            Some(PinStyle::sha_without_comment(
                deps_core::lsp_helpers::CommitSha::parse(&sha).unwrap(),
            )),
            "gitlab.com/org/proj",
            DependencySource::AlternateRegistry {
                index: "gitlab:abc".into(),
                mirrors_public_registry: false,
            },
        );
        d.version_req = Some(sha.into());
        assert_eq!(d.kind.endpoint(), EndpointKind::Tags);

        assert_eq!(
            fmt.resolved_pin_version(&d),
            PinResolution::NotYetIndexed,
            "a project: (Tags) include must not resolve through a component: (Releases) entry"
        );
    }

    /// Cold cache (no `TagIndex` entry yet) is the honest `NotYetIndexed` (#1780), never a
    /// fabricated version.
    #[test]
    fn test_resolved_pin_version_sha_pin_tag_index_miss_is_not_yet_indexed() {
        let sha = "c".repeat(40);
        let fmt = formatter();
        let mut d = dep(
            Some(PinStyle::sha_without_comment(
                deps_core::lsp_helpers::CommitSha::parse(&sha).unwrap(),
            )),
            "gitlab.com/org/proj",
            DependencySource::AlternateRegistry {
                index: "gitlab:abc".into(),
                mirrors_public_registry: false,
            },
        );
        d.version_req = Some(sha.into());

        assert_eq!(fmt.resolved_pin_version(&d), PinResolution::NotYetIndexed);
    }

    /// #1779: a SHA pin's rewrite to a version without a release tag is `NoReleaseTag` only for a
    /// complete, populated Tags list; a missing index is `IndexUnavailable`; a tag pin is not a
    /// commit pin at all.
    #[test]
    fn test_commit_rewrite_for_distinguishes_missing_tag_from_unavailable_index() {
        use deps_core::lsp_helpers::{CommitRewrite, CommitSha};

        let sha = "c".repeat(40);
        let fmt = formatter();
        let source = || DependencySource::AlternateRegistry {
            index: "gitlab:abc".into(),
            mirrors_public_registry: false,
        };
        let mut d = dep(
            Some(PinStyle::sha_without_comment(
                CommitSha::parse(&sha).unwrap(),
            )),
            "gitlab.com/org/proj",
            source(),
        );
        d.version_req = Some(sha.clone().into());
        let missing = ConcreteVersion::new("v9.9.9");

        assert_eq!(
            fmt.commit_rewrite_for(&d, &missing),
            CommitRewrite::IndexUnavailable
        );

        let commit = CommitSha::parse(&sha).unwrap();
        fmt.tag_index.insert(
            (d.kind.endpoint(), PackageName::new("gitlab.com/org/proj")),
            Arc::new(TagIndex::from_tags([("v1.0.0", &commit)])),
        );
        assert_eq!(
            fmt.commit_rewrite_for(&d, &missing),
            CommitRewrite::NoReleaseTag
        );
        assert_eq!(
            fmt.commit_rewrite_for(&d, &ConcreteVersion::new("1.0.0")),
            CommitRewrite::Resolved
        );

        let tag_pin = dep(Some(PinStyle::Tag), "gitlab.com/org/proj", source());
        assert_eq!(
            fmt.commit_rewrite_for(&tag_pin, &missing),
            CommitRewrite::NotACommitPin
        );
    }

    /// A `Branch`/`Partial`/`Latest` pin has no SHA to resolve - must stay `Unresolved`; a
    /// concrete `Tag` pin on a cold cache is `NotYetIndexed` (#1817).
    #[test]
    fn test_resolved_pin_version_non_sha_pin_is_unresolved() {
        let fmt = formatter();
        for (pin, expected) in [
            (PinStyle::Tag, PinResolution::NotYetIndexed),
            (PinStyle::Branch, PinResolution::Unresolved),
            (PinStyle::Latest, PinResolution::Unresolved),
            (PinStyle::Partial, PinResolution::Unresolved),
        ] {
            let d = dep(
                Some(pin.clone()),
                "gitlab.com/org/proj",
                DependencySource::Registry,
            );
            assert_eq!(fmt.resolved_pin_version(&d), expected, "{pin:?}");
        }
    }

    // --- #1723: SHA pins classified through the tag index ---

    const LATEST_SHA_1723: &str = "3333333333333333333333333333333333333333";
    const OLD_SHA_1723: &str = "4444444444444444444444444444444444444444";
    const MISSING_SHA_1723: &str = "5555555555555555555555555555555555555555";
    const HEX_SHA_1723: &str = "abcdefabcdefabcdefabcdefabcdefabcdefabcd";

    fn fmt_with_index_1723(endpoint: EndpointKind, extra: &[(&str, &str)]) -> GitlabCiFormatter {
        use deps_core::lsp_helpers::CommitSha;

        let fmt = formatter();
        let mut tags = vec![("v1.1.0", LATEST_SHA_1723), ("v1.0.0", OLD_SHA_1723)];
        tags.extend_from_slice(extra);
        let commits: Vec<(&str, CommitSha)> = tags
            .iter()
            .map(|(tag, sha)| (*tag, CommitSha::parse(sha).unwrap()))
            .collect();
        fmt.tag_index.insert(
            (endpoint, PackageName::new("gitlab.com/org/proj")),
            Arc::new(TagIndex::from_tags(commits.iter().map(|(t, s)| (*t, s)))),
        );
        fmt
    }

    fn sha_dep_1723(sha: &str) -> GitlabCiDependency {
        let mut d = dep(
            Some(PinStyle::sha_without_comment(
                deps_core::lsp_helpers::CommitSha::parse(sha).unwrap(),
            )),
            "gitlab.com/org/proj",
            DependencySource::AlternateRegistry {
                index: "gitlab:abc".into(),
                mirrors_public_registry: false,
            },
        );
        d.version_req = Some(sha.into());
        d
    }

    #[test]
    fn test_candidate_tag_source_follows_index_presence_and_pin_style() {
        let cold = formatter();
        let d = sha_dep_1723(LATEST_SHA_1723);
        assert_matches!(
            cold.candidate_tag_source(&d),
            CandidateTagSource::NotYetIndexed
        );

        let warm = fmt_with_index_1723(d.kind.endpoint(), &[]);
        assert_matches!(
            warm.candidate_tag_source(&d),
            CandidateTagSource::Indexed {
                scope: SiblingScope::WholeCommit,
                ..
            }
        );
        let tag_dep = GitlabCiDependency {
            pin: Some(PinStyle::Tag),
            ..sha_dep_1723(LATEST_SHA_1723)
        };
        assert_matches!(
            warm.candidate_tag_source(&tag_dep),
            CandidateTagSource::Indexed {
                scope: SiblingScope::WholeCommit,
                ..
            }
        );
    }

    fn status_1723(fmt: &GitlabCiFormatter, d: &GitlabCiDependency) -> RequirementStatus {
        fmt.requirement_status_for(
            d,
            d.version_req.as_ref().unwrap(),
            &ConcreteVersion::new("v1.1.0"),
        )
    }

    #[test]
    fn test_sha_pin_on_latest_commit_is_up_to_date() {
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[]);
        let d = sha_dep_1723(LATEST_SHA_1723);
        assert_eq!(status_1723(&fmt, &d), RequirementStatus::UpToDate);
    }

    #[test]
    fn test_sha_pin_at_older_tag_is_outdated() {
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[]);
        let d = sha_dep_1723(OLD_SHA_1723);
        assert_eq!(status_1723(&fmt, &d), RequirementStatus::Outdated);
    }

    #[test]
    fn test_sha_pin_absent_from_populated_index_is_outdated() {
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[]);
        let d = sha_dep_1723(MISSING_SHA_1723);
        assert_eq!(status_1723(&fmt, &d), RequirementStatus::Outdated);
    }

    #[test]
    fn test_sha_pin_cold_or_empty_index_is_unresolved() {
        let d = sha_dep_1723(MISSING_SHA_1723);
        assert_eq!(status_1723(&formatter(), &d), RequirementStatus::Unresolved);

        let fmt = formatter();
        fmt.tag_index.insert(
            (EndpointKind::Tags, PackageName::new("gitlab.com/org/proj")),
            Arc::new(TagIndex::default()),
        );
        assert_eq!(status_1723(&fmt, &d), RequirementStatus::Unresolved);
    }

    #[test]
    fn test_sha_pin_uppercase_hex_matches_lowercase_index() {
        let upper = HEX_SHA_1723.to_ascii_uppercase();
        let old = fmt_with_index_1723(EndpointKind::Tags, &[("v1.0.1", HEX_SHA_1723)]);
        assert_eq!(
            status_1723(&old, &sha_dep_1723(&upper)),
            RequirementStatus::Outdated
        );

        let latest = fmt_with_index_1723(EndpointKind::Tags, &[("v1.1.0", HEX_SHA_1723)]);
        assert_eq!(
            status_1723(&latest, &sha_dep_1723(&upper)),
            RequirementStatus::UpToDate
        );
    }

    #[test]
    fn test_sha_pin_on_latest_commit_with_extra_tag_is_up_to_date() {
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[("v1.1", LATEST_SHA_1723)]);
        let d = sha_dep_1723(LATEST_SHA_1723);
        assert_eq!(status_1723(&fmt, &d), RequirementStatus::UpToDate);
    }

    #[test]
    fn test_sha_pin_with_oversized_indexed_tag_is_unresolved() {
        let oversized = "v".repeat(deps_core::lsp_helpers::MAX_REQUIREMENT_LEN + 1);
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[(&oversized, MISSING_SHA_1723)]);
        let d = sha_dep_1723(MISSING_SHA_1723);
        assert_eq!(status_1723(&fmt, &d), RequirementStatus::Unresolved);
    }

    /// #1730: a SHA whose only tag is a floating `v1.1` on a non-latest commit is outdated
    /// against `v1.1.0`: the partial tag names a different commit than the release.
    #[test]
    fn test_sha_pin_with_only_outdated_floating_tag_is_outdated() {
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[("v1.1", MISSING_SHA_1723)]);
        let d = sha_dep_1723(MISSING_SHA_1723);
        assert_eq!(status_1723(&fmt, &d), RequirementStatus::Outdated);
    }

    /// #1730: a SHA tagged only with a prerelease above `latest` reads as up to date, the same
    /// as a `PinStyle::Tag` pin written as that prerelease.
    #[test]
    fn test_sha_pin_tagged_above_latest_is_up_to_date() {
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[("v2.0.0-rc1", MISSING_SHA_1723)]);
        let d = sha_dep_1723(MISSING_SHA_1723);
        assert_eq!(
            fmt.requirement_status_for(
                &d,
                d.version_req.as_ref().unwrap(),
                &ConcreteVersion::new("1.9.0")
            ),
            RequirementStatus::UpToDate
        );

        let tag_pin = dep(
            Some(PinStyle::Tag),
            "gitlab.com/org/proj",
            DependencySource::Registry,
        );
        assert_eq!(
            fmt.requirement_status_for(
                &tag_pin,
                &VersionReq::new("v2.0.0-rc1"),
                &ConcreteVersion::new("1.9.0")
            ),
            RequirementStatus::UpToDate
        );
    }

    fn commented_sha_dep(comment: &str, kind: crate::types::IncludeKind) -> GitlabCiDependency {
        use deps_core::lsp_helpers::{ClosingDelimiters, CommentTag, ShaPinComment, ShaPinTail};
        use deps_core::position::Range;

        let mut d = sha_dep_1723(MISSING_SHA_1723);
        d.kind = kind;
        d.pin = Some(PinStyle::Sha {
            sha: d.pinned_sha().cloned().unwrap(),
            tail: ShaPinTail::Commented(ShaPinComment::new(
                CommentTag::parse(comment).unwrap(),
                ClosingDelimiters::default(),
                Range::default(),
            )),
        });
        d
    }

    /// An index that cannot vouch for the SHA trusts the comment, classified with the grammar
    /// of the include's own kind.
    #[test]
    fn test_cold_index_sha_pin_status_follows_comment() {
        use crate::types::IncludeKind;

        let fmt = formatter();
        for (comment, kind, expected) in [
            ("v1.1.0", IncludeKind::Project, RequirementStatus::UpToDate),
            ("v1.0.0", IncludeKind::Project, RequirementStatus::Outdated),
            ("1.1.0", IncludeKind::Component, RequirementStatus::UpToDate),
            ("1.0", IncludeKind::Component, RequirementStatus::Outdated),
        ] {
            let d = commented_sha_dep(comment, kind);
            assert_eq!(status_1723(&fmt, &d), expected, "{comment} {kind:?}");
        }
    }

    /// A populated index overrides the comment: the SHA is provably not `latest`'s commit.
    #[test]
    fn test_populated_index_overrides_sha_comment() {
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[]);
        let d = commented_sha_dep("v1.1.0", crate::types::IncludeKind::Project);
        assert_eq!(status_1723(&fmt, &d), RequirementStatus::Outdated);
    }

    /// An index miss rewrites a commented pin to its own literal text, never deleting the
    /// comment; a hit rewrites the SHA and the comment.
    #[test]
    fn test_format_version_replacing_for_commented_sha_pin() {
        let mut d = commented_sha_dep("v1.0.0", crate::types::IncludeKind::Project);
        let literal = format!("{MISSING_SHA_1723} # v1.0.0");
        d.version_literal = Some(literal.clone());
        let current = d.version_req.as_ref().unwrap().as_str().to_string();

        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[]);
        assert_eq!(
            fmt.format_version_replacing_for(
                &d,
                &ConcreteVersion::new("v9.9.9"),
                recognised(&fmt, &current)
            ),
            literal
        );
        assert_eq!(
            fmt.format_version_replacing_for(
                &d,
                &ConcreteVersion::new("v1.1.0"),
                recognised(&fmt, &current)
            ),
            format!("{LATEST_SHA_1723} # v1.1.0")
        );
    }

    #[test]
    fn test_uppercase_sha_resolves_tag_for_hover_and_resolved_pin() {
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[("v1.0.1", HEX_SHA_1723)]);
        let upper = HEX_SHA_1723.to_ascii_uppercase();
        assert_eq!(
            fmt.resolved_pin_version(&sha_dep_1723(&upper)),
            resolved_complete(ResolvedPin::most_specific(ConcreteVersion::new("v1.0.1")))
        );
    }

    #[test]
    fn test_sha_pin_with_non_version_tag_is_outdated() {
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[("nightly", MISSING_SHA_1723)]);
        let d = sha_dep_1723(MISSING_SHA_1723);
        assert_eq!(status_1723(&fmt, &d), RequirementStatus::Outdated);
    }

    /// Keyed by `(endpoint, name)`: a `component:` (Releases) index never classifies a
    /// `project:` (Tags) pin, which stays on the honest cold-index `Unresolved`.
    #[test]
    fn test_sha_pin_status_does_not_cross_endpoint_kinds() {
        let fmt = fmt_with_index_1723(EndpointKind::Releases, &[]);
        let d = sha_dep_1723(OLD_SHA_1723);
        assert_eq!(d.kind.endpoint(), EndpointKind::Tags);
        assert_eq!(status_1723(&fmt, &d), RequirementStatus::Unresolved);
    }

    #[test]
    fn test_sha_pin_status_releases_endpoint_classifies_component_pin() {
        let fmt = fmt_with_index_1723(EndpointKind::Releases, &[]);
        let mut d = sha_dep_1723(OLD_SHA_1723);
        d.kind = crate::types::IncludeKind::Component;
        assert_eq!(d.kind.endpoint(), EndpointKind::Releases);
        assert_eq!(status_1723(&fmt, &d), RequirementStatus::Outdated);
    }

    fn tag_dep_1753(tag: &str, kind: crate::types::IncludeKind) -> GitlabCiDependency {
        let mut d = sha_dep_1723(OLD_SHA_1723);
        d.kind = kind;
        d.pin = Some(PinStyle::Tag);
        d.version_req = Some(tag.into());
        d
    }

    #[test]
    fn test_absent_ahead_tag_pin_is_unresolved_on_complete_tags_index() {
        use crate::types::IncludeKind::Project;

        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[]);
        for (tag, expected) in [
            ("v40.0.0", RequirementStatus::Unresolved),
            ("v1.1.0", RequirementStatus::UpToDate),
            ("v1.0.0", RequirementStatus::Outdated),
        ] {
            assert_eq!(
                status_1723(&fmt, &tag_dep_1753(tag, Project)),
                expected,
                "{tag}"
            );
        }
    }

    #[test]
    fn test_absent_ahead_tag_pin_is_unresolved_on_truncated_and_kept_on_cold_index() {
        use crate::types::IncludeKind::Project;
        use deps_core::pagination::ListCoverage;

        let d = tag_dep_1753("v40.0.0", Project);
        assert_eq!(status_1723(&formatter(), &d), RequirementStatus::UpToDate);

        // #1769: a truncated list may merely not reach the tag, so it is never proven current.
        let fmt = formatter();
        let sha = deps_core::lsp_helpers::CommitSha::parse(LATEST_SHA_1723).unwrap();
        fmt.tag_index.insert(
            (EndpointKind::Tags, PackageName::new("gitlab.com/org/proj")),
            Arc::new(
                TagIndex::from_tags([("v1.1.0", &sha)]).with_coverage(ListCoverage::Truncated),
            ),
        );
        assert_eq!(status_1723(&fmt, &d), RequirementStatus::Unresolved);
        let behind = tag_dep_1753("v0.9.0", Project);
        assert_eq!(status_1723(&fmt, &behind), RequirementStatus::Outdated);
        let listed = tag_dep_1753("v1.1.0", Project);
        assert_eq!(status_1723(&fmt, &listed), RequirementStatus::UpToDate);
    }

    /// #1766: a SHA the truncated list does not reach never reads up to date from its comment,
    /// whatever the comment's shape; an outdated comment stays outdated, and a cold index
    /// still trusts the comment.
    #[test]
    fn test_unlisted_sha_pin_comment_is_never_up_to_date() {
        use crate::types::IncludeKind::Project;
        use deps_core::lsp_helpers::CommitSha;
        use deps_core::pagination::ListCoverage;

        let fmt = formatter();
        let latest = CommitSha::parse(LATEST_SHA_1723).unwrap();
        fmt.tag_index.insert(
            (EndpointKind::Tags, PackageName::new("gitlab.com/org/proj")),
            Arc::new(
                TagIndex::from_tags([("v1.1.0", &latest)]).with_coverage(ListCoverage::Truncated),
            ),
        );
        for (comment, kind, expected) in [
            ("v1.1.0", Project, RequirementStatus::Unresolved),
            ("v99.0.0", Project, RequirementStatus::Unresolved),
            ("v99", Project, RequirementStatus::Unresolved),
            ("v1.0.0", Project, RequirementStatus::Outdated),
        ] {
            let d = commented_sha_dep(comment, kind);
            assert_eq!(status_1723(&fmt, &d), expected, "{comment}");
            let expected_check = if comment == "v1.1.0" {
                CommentCheck::Mismatch(
                    deps_core::lsp_helpers::CommentMismatch::CommentNamesOtherCommit,
                )
            } else {
                CommentCheck::Unverifiable
            };
            assert_eq!(
                fmt.sha_comment_check(&d),
                Some(expected_check),
                "a comment the truncated list maps elsewhere is contradicted, any other is \
                 unverifiable: {comment}"
            );
            assert_eq!(
                status_1723(&formatter(), &d),
                if comment == "v1.0.0" {
                    RequirementStatus::Outdated
                } else {
                    RequirementStatus::UpToDate
                },
                "cold index trusts the comment: {comment}"
            );
        }
    }

    /// S1: a component version may exist without a release, so the Releases index never
    /// proves a tag absent.
    #[test]
    fn test_component_pin_missing_from_releases_index_is_unchanged() {
        use crate::types::IncludeKind::Component;

        let fmt = fmt_with_index_1723(EndpointKind::Releases, &[]);
        let d = tag_dep_1753("2.0.0-rc1", Component);
        assert_eq!(status_1723(&fmt, &d), RequirementStatus::UpToDate);
        assert!(fmt.tag_list_index(&d).is_none());
    }

    /// #1801: a `project:` tag pin resolves like a GitHub Actions one: an exact tag to its
    /// release, a floating major to the release on its commit, a missing full release to
    /// `Unpublished`, and free text to `Unresolved`.
    #[test]
    fn test_tag_pin_resolves_through_the_tags_index() {
        use crate::types::IncludeKind::Project;

        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[("v1", LATEST_SHA_1723)]);
        let resolve = |tag: &str| fmt.resolved_pin_version(&tag_dep_1753(tag, Project));
        let PinResolution::Resolved { pin, .. } = resolve("v1.0.0") else {
            panic!("exact tag resolves");
        };
        assert_eq!(pin.version().as_str(), "v1.0.0");
        let PinResolution::Resolved { pin, .. } = resolve("v1") else {
            panic!("floating major resolves");
        };
        assert_eq!(pin.version().as_str(), "v1.1.0");
        assert_eq!(resolve("v40.0.0"), PinResolution::Unpublished);
        assert_eq!(resolve("main"), PinResolution::Unresolved);
    }

    /// #1801/#1817: a cold cache leaves a concrete tag pin not yet indexed, and a `component:`
    /// include (Releases list) never resolves a tag pin.
    #[test]
    fn test_tag_pin_is_unresolved_without_a_tags_index() {
        use crate::types::IncludeKind::{Component, Project};

        let cold = formatter();
        assert_eq!(
            cold.resolved_pin_version(&tag_dep_1753("v1.0.0", Project)),
            PinResolution::NotYetIndexed
        );
        let releases = fmt_with_index_1723(EndpointKind::Releases, &[]);
        assert_eq!(
            releases.resolved_pin_version(&tag_dep_1753("v1.0.0", Component)),
            PinResolution::Unresolved
        );
    }

    /// #1762: a truncated index that maps the comment's full version to another commit
    /// contradicts the comment, so neither it nor the SHA decides the status.
    #[test]
    fn test_contradicted_comment_is_unresolved_and_reported_as_mismatch() {
        use deps_core::lsp_helpers::{CommentMismatch, CommitSha};
        use deps_core::pagination::ListCoverage;

        let fmt = formatter();
        let old = CommitSha::parse(OLD_SHA_1723).unwrap();
        let latest = CommitSha::parse(LATEST_SHA_1723).unwrap();
        fmt.tag_index.insert(
            (EndpointKind::Tags, PackageName::new("gitlab.com/org/proj")),
            Arc::new(
                TagIndex::from_tags([("v1.0.0", &old), ("v1.1.0", &latest)])
                    .with_coverage(ListCoverage::Truncated),
            ),
        );
        let d = commented_sha_dep("v1.0.0", crate::types::IncludeKind::Project);
        assert_eq!(status_1723(&fmt, &d), RequirementStatus::Unresolved);
        assert_eq!(
            fmt.sha_comment_check(&d),
            Some(CommentCheck::Mismatch(
                CommentMismatch::CommentNamesOtherCommit
            ))
        );
    }

    /// S1: the contradiction is matched by version, so a comment spelled without the `v` prefix
    /// or with an uppercase `V` is contradicted just like the exact tag spelling.
    #[test]
    fn test_contradicted_comment_in_other_spelling_is_unresolved_and_mismatch() {
        use deps_core::lsp_helpers::{CommentMismatch, CommitSha};
        use deps_core::pagination::ListCoverage;

        let fmt = formatter();
        let old = CommitSha::parse(OLD_SHA_1723).unwrap();
        let latest = CommitSha::parse(LATEST_SHA_1723).unwrap();
        fmt.tag_index.insert(
            (EndpointKind::Tags, PackageName::new("gitlab.com/org/proj")),
            Arc::new(
                TagIndex::from_tags([("v1.0.0", &old), ("v1.1.0", &latest)])
                    .with_coverage(ListCoverage::Truncated),
            ),
        );
        for comment in ["1.0.0", "V1.0.0"] {
            let d = commented_sha_dep(comment, crate::types::IncludeKind::Project);
            assert_eq!(
                status_1723(&fmt, &d),
                RequirementStatus::Unresolved,
                "{comment}"
            );
            assert_eq!(
                fmt.sha_comment_check(&d),
                Some(CommentCheck::Mismatch(
                    CommentMismatch::CommentNamesOtherCommit
                )),
                "{comment}"
            );
        }
    }

    #[test]
    fn test_branch_pin_with_placeholder_stays_unresolved() {
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[]);
        let mut d = sha_dep_1723(OLD_SHA_1723);
        d.version_req = Some("$DEPLOY_SHA".into());
        d.pin = Some(crate::parser::classify_project_pin("$DEPLOY_SHA"));
        assert!(d.pinned_sha().is_none());
        assert_eq!(status_1723(&fmt, &d), RequirementStatus::Unresolved);
    }

    /// The rewrite of a SHA pin is the latest tag's full SHA, never the bare tag text.
    #[test]
    fn test_format_version_replacing_for_sha_yields_latest_sha_not_tag() {
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[]);
        let d = sha_dep_1723(OLD_SHA_1723);
        assert_eq!(
            deps_core::edit::replacement_text(
                &fmt,
                &d,
                &ConcreteVersion::new("v1.1.0"),
                OLD_SHA_1723
            )
            .as_deref(),
            Some(LATEST_SHA_1723)
        );
    }

    /// #1768: an OSV fix version `1.1.0` resolves to the `v1.1.0` tag's commit.
    #[test]
    fn test_format_version_replacing_for_sha_fix_version_without_v_prefix() {
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[]);
        let d = sha_dep_1723(OLD_SHA_1723);
        assert_eq!(
            fmt.format_version_replacing_for(
                &d,
                &ConcreteVersion::new("1.1.0"),
                recognised(&fmt, OLD_SHA_1723)
            ),
            LATEST_SHA_1723
        );
    }

    /// Conflicting twins keep an exact-key latest bump, but an unprefixed request cannot pick one.
    #[test]
    fn test_format_version_replacing_for_sha_conflicting_twins() {
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[("1.1.0", HEX_SHA_1723)]);
        let d = sha_dep_1723(OLD_SHA_1723);
        assert_eq!(
            fmt.format_version_replacing_for(
                &d,
                &ConcreteVersion::new("v1.1.0"),
                recognised(&fmt, OLD_SHA_1723)
            ),
            LATEST_SHA_1723
        );
        assert_eq!(
            fmt.format_version_replacing_for(
                &d,
                &ConcreteVersion::new("V1.1.0"),
                recognised(&fmt, OLD_SHA_1723)
            ),
            OLD_SHA_1723
        );
    }

    #[test]
    fn test_format_version_replacing_for_sha_without_tag_is_no_op() {
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[]);
        let d = sha_dep_1723(OLD_SHA_1723);
        assert_eq!(
            fmt.format_version_replacing_for(
                &d,
                &ConcreteVersion::new("v9.9.9"),
                recognised(&fmt, OLD_SHA_1723)
            ),
            OLD_SHA_1723
        );
    }

    #[test]
    fn test_format_version_replacing_for_partial_returns_current_unchanged() {
        let fmt = formatter();
        let d = dep(
            Some(PinStyle::Partial),
            "org/proj",
            DependencySource::Registry,
        );
        assert_eq!(
            fmt.format_version_replacing_for(
                &d,
                &ConcreteVersion::new("1.3.0"),
                recognised(&fmt, "1.2")
            ),
            "1.2"
        );
    }

    #[test]
    fn test_format_version_replacing_for_latest_returns_current_unchanged() {
        let fmt = formatter();
        let d = dep(
            Some(PinStyle::Latest),
            "org/proj",
            DependencySource::Registry,
        );
        assert_eq!(
            fmt.format_version_replacing_for(
                &d,
                &ConcreteVersion::new("2.0.0"),
                recognised(&fmt, "~latest")
            ),
            "~latest"
        );
    }

    #[test]
    fn test_format_version_replacing_for_tag_preserves_v_style() {
        let fmt = formatter();
        let d = dep(Some(PinStyle::Tag), "org/proj", DependencySource::Registry);
        assert_eq!(
            fmt.format_version_replacing_for(
                &d,
                &ConcreteVersion::new("2.0.0"),
                recognised(&fmt, "v1.0.0")
            ),
            "v2.0.0"
        );
    }

    /// Registry stub returning a fixed, newest-first tag list.
    #[cfg(feature = "lsp-responses")]
    struct StaticTagRegistry(Vec<crate::types::GitlabCiVersion>);

    #[cfg(feature = "lsp-responses")]
    impl deps_core::Registry for StaticTagRegistry {
        fn get_versions<'a>(
            &'a self,
            _name: &'a PackageName,
        ) -> deps_core::ecosystem::BoxFuture<
            'a,
            deps_core::error::Result<Vec<Box<dyn deps_core::Version>>>,
        > {
            Box::pin(async move {
                Ok(self
                    .0
                    .iter()
                    .cloned()
                    .map(|v| Box::new(v) as Box<dyn deps_core::Version>)
                    .collect())
            })
        }

        fn get_latest_matching<'a>(
            &'a self,
            _name: &'a PackageName,
            _req: &'a deps_core::VersionReq,
            _selection_context: &'a deps_core::SelectionContext,
        ) -> deps_core::ecosystem::BoxFuture<
            'a,
            deps_core::error::Result<Option<Box<dyn deps_core::Version>>>,
        > {
            Box::pin(async move { Ok(None) })
        }

        fn search_raw<'a>(
            &'a self,
            _query: &'a str,
            _limit: usize,
        ) -> deps_core::ecosystem::BoxFuture<
            'a,
            deps_core::error::Result<Vec<Box<dyn deps_core::Metadata>>>,
        > {
            Box::pin(async move { Ok(vec![]) })
        }
    }

    /// #1820: the "update version" code action for `ref: 17.0.0`, where the project only
    /// publishes `v`-prefixed tags, writes the published spelling.
    #[cfg(feature = "lsp-responses")]
    #[tokio::test]
    async fn test_update_code_action_unpublished_unprefixed_tag_writes_published_spelling() {
        use deps_core::VersionData;
        use deps_core::lsp_helpers::CommitSha;

        let content = "include:\n  - project: org/proj\n    ref: 17.0.0\n";
        let uri = deps_core::test_util::test_uri("/repo/.gitlab-ci.yml");
        let range = Range::new(Position::new(2, 9), Position::new(2, 15));
        let mut d = dep(
            Some(PinStyle::Tag),
            "gitlab.com/org/proj",
            DependencySource::AlternateRegistry {
                index: "gitlab.com".into(),
                mirrors_public_registry: false,
            },
        );
        d.version_req = Some("17.0.0".into());
        d.version_range = Some(range);
        let parse_result = crate::types::GitlabCiParseResult {
            dependencies: vec![d],
            routes: vec![],
            uri: uri.clone(),
            dependency_truncation: None,
            blocked_registries: Vec::new(),
            invalid_declarations: Vec::new(),
        };
        let commit = CommitSha::parse(&"a".repeat(40)).unwrap();
        let tags = ["v19.4.1", "v17.0.0"];
        let fmt = formatter();
        fmt.tag_index.insert(
            (EndpointKind::Tags, PackageName::new("gitlab.com/org/proj")),
            Arc::new(TagIndex::from_tags(tags.iter().map(|tag| (*tag, &commit)))),
        );
        let registry = StaticTagRegistry(
            tags.iter()
                .map(|tag| {
                    crate::types::GitlabCiVersion::new(ConcreteVersion::new(*tag), None, false)
                })
                .collect(),
        );
        let mut cached = std::collections::HashMap::new();
        cached.insert(
            NormalizedName::for_test("gitlab.com/org/proj"),
            deps_core::PackageVersions::latest_only("v19.4.1"),
        );
        let resolved = std::collections::HashMap::new();

        let actions = deps_core::lsp_helpers::generate_code_actions(
            &parse_result,
            Position::new(2, 11).into(),
            &uri,
            VersionData::new(&cached, &resolved),
            deps_core::FreshnessSettings::Disabled,
            content,
            &registry,
            &fmt,
        )
        .await;

        let texts: Vec<(String, String)> = actions
            .into_iter()
            .filter_map(|action| {
                let edits = action.edit?.changes?;
                let text = edits.values().next()?.first()?.new_text.clone();
                Some((action.title, text))
            })
            .collect();
        assert!(
            texts
                .iter()
                .any(|(title, text)| title.contains("v19.4.1") && text == "v19.4.1"),
            "{texts:?}"
        );
        assert!(
            texts.iter().all(|(_, text)| text != "19.4.1"),
            "no action may write an unpublished spelling: {texts:?}"
        );
    }

    /// #1820: a `ref: 17.0.0` no published tag matches is rewritten to the published `v19.4.1`.
    #[test]
    fn test_replacement_text_unpublished_unprefixed_tag_writes_published_spelling() {
        let fmt = fmt_with_index_1723(EndpointKind::Tags, &[("v19.4.1", HEX_SHA_1723)]);
        let d = dep(
            Some(PinStyle::Tag),
            "gitlab.com/org/proj",
            DependencySource::Registry,
        );
        assert_eq!(
            deps_core::edit::replacement_text(&fmt, &d, &ConcreteVersion::new("v19.4.1"), "17.0.0")
                .as_deref(),
            Some("v19.4.1")
        );
    }

    /// #1817: a cold cache resolves a concrete tag pin like GitHub Actions does (sibling tags
    /// unknown), while a floating tag pin stays unresolved.
    #[test]
    fn test_resolved_pin_version_cold_cache_concrete_tag_is_not_yet_indexed() {
        let fmt = formatter();
        let mut d = dep(
            Some(PinStyle::Tag),
            "gitlab.com/org/proj",
            DependencySource::Registry,
        );
        d.version_req = Some("v4.8.0".into());
        assert_eq!(fmt.resolved_pin_version(&d), PinResolution::NotYetIndexed);
        d.version_req = Some("v4".into());
        assert_eq!(fmt.resolved_pin_version(&d), PinResolution::Unresolved);
    }

    #[test]
    fn test_osv_version_strips_v_prefix() {
        let fmt = formatter();
        assert_eq!(fmt.osv_version(&ConcreteVersion::new("v1.2.3")), "1.2.3");
    }

    // --- #1365: unresolved GitLab CI $VAR/${VAR} ref placeholders must never be rewritten ---

    #[test]
    fn test_contains_unresolved_gitlab_variable_bare_and_braced() {
        assert!(contains_unresolved_gitlab_variable("$DEPLOY_VERSION"));
        assert!(contains_unresolved_gitlab_variable("${DEPLOY_VERSION}"));
        assert!(contains_unresolved_gitlab_variable("release-$VERSION"));
        assert!(contains_unresolved_gitlab_variable("v$MAJOR.$MINOR"));
    }

    /// #1365 critic S1 (live-reproduced against gitlab.com): GitLab's own
    /// `lib/expand_variables.rb` regex (`/\$([a-zA-Z_][a-zA-Z0-9_]*)|\${\g<1>}|%\g<1>%/`)
    /// expands the `%VAR%` form for `include:` ref/component values too, not only in shell
    /// scripts run on a Windows runner — a `ref: "v1-%BUILD%"` was rewritten to a literal
    /// version by `deps-cli update --dry-run` before this predicate covered it.
    #[test]
    fn test_contains_unresolved_gitlab_variable_percent_form() {
        assert!(contains_unresolved_gitlab_variable("%DEPLOY_VERSION%"));
        assert!(contains_unresolved_gitlab_variable("v1-%BUILD%"));
        assert!(contains_unresolved_gitlab_variable("v16.0-%BUILD%"));
        // No closing '%' — GitLab's own regex requires one, so this is not variable syntax.
        assert!(!contains_unresolved_gitlab_variable("50% done"));
        assert!(!contains_unresolved_gitlab_variable("trailing-%NOCLOSE"));
    }

    /// #1386 (live-reproduced against gitlab.com): GitLab CI/CD components' own
    /// `$[[ inputs.<name> ]]` interpolation syntax is distinct from the pipeline-variable
    /// forms above but equally unresolvable statically — `include: component:
    /// .../sast@1.$[[ inputs.minor ]]` was rewritten to a literal version
    /// (`sast@3.4.0`) by `deps-cli update` before this predicate covered it.
    #[test]
    fn test_contains_unresolved_gitlab_variable_input_interpolation_form() {
        assert!(contains_unresolved_gitlab_variable("$[[ inputs.minor ]]"));
        assert!(contains_unresolved_gitlab_variable("1.$[[ inputs.minor ]]"));
        assert!(contains_unresolved_gitlab_variable("$[[inputs.version]]"));
        // Unclosed — fails safe, mirroring the `${VAR` precedent.
        assert!(contains_unresolved_gitlab_variable("1.$[[ inputs.minor"));
        assert!(!contains_unresolved_gitlab_variable("1.2.3"));
    }

    /// #1365 tester suggestion: variable names are case-sensitive in GitLab's grammar but
    /// the detector itself must not be case-sensitive about which letters count as an
    /// identifier — lowercase and mixed-case names must be detected in all three forms.
    #[test]
    fn test_contains_unresolved_gitlab_variable_lowercase_and_mixed_case_names() {
        assert!(contains_unresolved_gitlab_variable("$deploy_version"));
        assert!(contains_unresolved_gitlab_variable("${Deploy_Version}"));
        assert!(contains_unresolved_gitlab_variable("%buildNumber%"));
    }

    #[test]
    fn test_contains_unresolved_gitlab_variable_ordinary_refs_are_not_flagged() {
        assert!(!contains_unresolved_gitlab_variable("main"));
        assert!(!contains_unresolved_gitlab_variable("v1.0.0"));
        assert!(!contains_unresolved_gitlab_variable(&"a".repeat(40)));
        // A bare '$' not followed by an identifier-starting character is not variable syntax.
        assert!(!contains_unresolved_gitlab_variable("price-is-$5"));
        assert!(!contains_unresolved_gitlab_variable("trailing-$"));
        assert!(!contains_unresolved_gitlab_variable("empty-${}"));
        // #1365 tester suggestion: a leading digit never starts a GitLab variable name.
        assert!(!contains_unresolved_gitlab_variable("${123}"));
        assert!(!contains_unresolved_gitlab_variable("%123%"));
    }

    #[test]
    fn test_replacement_text_guards_bare_variable_reference() {
        use deps_core::edit::replacement_text;

        let fmt = formatter();
        let d = dep(
            Some(PinStyle::Branch),
            "org/proj",
            DependencySource::Registry,
        );
        assert_eq!(
            replacement_text(&fmt, &d, &ConcreteVersion::new("2.0.0"), "$DEPLOY_VERSION"),
            None
        );
        assert_eq!(
            replacement_text(
                &fmt,
                &d,
                &ConcreteVersion::new("2.0.0"),
                "${DEPLOY_VERSION}"
            ),
            None
        );
    }

    /// A variable reference can be embedded inside an otherwise `Tag`-shaped ref
    /// (`is_tag_shaped` only inspects the leading characters), so the guard must not rely on
    /// `PinStyle` alone — `v1.2-$BUILD` classifies as `PinStyle::Tag` yet still contains an
    /// unresolvable placeholder.
    #[test]
    fn test_replacement_text_guards_embedded_variable_in_tag_shaped_ref() {
        use deps_core::edit::replacement_text;

        let fmt = formatter();
        let d = dep(Some(PinStyle::Tag), "org/proj", DependencySource::Registry);
        assert_eq!(
            replacement_text(&fmt, &d, &ConcreteVersion::new("2.0.0"), "v1.2-$BUILD"),
            None
        );
    }

    /// #1365 critic S1: the `%VAR%` form, live-reproduced as a real destructive rewrite
    /// against gitlab.com before this guard covered it.
    #[test]
    fn test_replacement_text_guards_percent_variable_reference() {
        use deps_core::edit::replacement_text;

        let fmt = formatter();
        let d = dep(Some(PinStyle::Tag), "org/proj", DependencySource::Registry);
        assert_eq!(
            replacement_text(&fmt, &d, &ConcreteVersion::new("19.4.1"), "v1-%BUILD%"),
            None
        );
    }

    /// #1729: an ordinary branch pin must never be rewritten into a (v-stripped) version.
    #[test]
    fn test_format_version_replacing_for_ordinary_branch_is_left_unchanged() {
        let fmt = formatter();
        let d = dep(
            Some(PinStyle::Branch),
            "org/proj",
            DependencySource::Registry,
        );
        for version in ["2.0.0", "v2.0.0"] {
            assert_eq!(
                fmt.format_version_replacing_for(
                    &d,
                    &ConcreteVersion::new(version),
                    recognised(&fmt, "main")
                ),
                "main"
            );
        }
    }

    /// #1365 security audit / #1370: exercises `deps_core::edit::plan_vulnerability_fix` with
    /// the *real* `GitlabCiFormatter` and a `GitlabCiDependency` obtained from the real
    /// `crate::parser::parse_gitlab_ci_yaml` path, on a `ref:` whose declared value is an
    /// unresolved `$VAR` placeholder — mirrors `deps-bundler`'s
    /// `test_plan_vulnerability_fix_unresolved_interpolation_skips_via_no_op_rewrite` (#1367).
    ///
    /// GitLab CI's parser does not degrade `$VAR` to `version_requirement: None` (it is
    /// preserved verbatim, same as Bundler's `#{...}`). Since #1370/#1391, `plan_verified_fix`'s
    /// central placeholder gate (via `deps_core::edit::requirement_is_placeholder_for`, backed
    /// by `GitlabCiFormatter::requirement_is_placeholder`) is the only guard reached —
    /// `format_version_replacing_for`'s former no-op guard this test used to key off was
    /// removed (#1391): `deps_core::edit::replacement_text` never calls into it once this gate
    /// says `true`.
    #[test]
    fn test_plan_vulnerability_fix_var_placeholder_skips_via_no_op_rewrite() {
        use deps_core::edit::{FixTargetContext, VulnFixSkip, plan_vulnerability_fix};
        use deps_core::net_policy::RegistryAccessPolicy;
        use deps_core::osv::{
            Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
        };
        use std::sync::{Arc, RwLock};

        let content = "include:\n  - project: org/proj\n    ref: $DEPLOY_VERSION\n";
        let uri = deps_core::test_util::test_uri("/test/.gitlab-ci.yml");
        let instance_host = crate::GitlabInstanceHost::new(
            Arc::new(RwLock::new(None)),
            Arc::new(RegistryAccessPolicy::default()),
        );
        let policy = RegistryAccessPolicy::default();
        let result = crate::parser::parse_gitlab_ci_yaml(content, &uri, &policy, &instance_host)
            .expect("valid gitlab-ci.yml");
        let dep = result.dependencies.first().expect("one dependency parsed");
        let current = dep
            .version_req
            .as_ref()
            .expect("parser preserves the raw $VAR ref text")
            .as_str();
        assert_eq!(current, "$DEPLOY_VERSION");

        let advisory = std::sync::Arc::new(
            Advisory::new(
                "GHSA-test-1365".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id")
            .with_fixed_versions(vec![OsvVersion::new("2.0.0")]),
        );
        let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
            .with_fix_target_status(UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("2.0.0"),
            });

        let planned = plan_vulnerability_fix(
            dep,
            dep.version_range.expect("ref has a version range"),
            current,
            &dv,
            FixTargetContext::default(),
            &formatter(),
        );

        assert_matches!(
            planned,
            Err(VulnFixSkip::UnresolvedPlaceholder),
            "expected UnresolvedPlaceholder (the central #1370 gate firing), got {planned:?}"
        );
    }

    /// #1365 critic S2 / #1370 fix: the vulnerability-fix path above is not the reachable sink
    /// in production — `EcosystemId::GitlabCi::osv_ecosystem()` is `None`, so
    /// `plan_vulnerability_fix` is never called for a real GitLab CI dependency. The sink that
    /// *is* reachable is the bulk-update path (`deps-cli update`, the LSP "update all" code
    /// lens) via `deps_core::edit::collect_update_candidates`, gated on
    /// `requirement_status_for(..) == Outdated`.
    ///
    /// Before #1370, `v16.0-$BUILD` classified as `PinStyle::Tag` and `status_for_pin`'s `Tag`
    /// arm compared the raw (still variable-containing) text against `latest`, which could
    /// never match — reporting a permanent, un-clearable `Outdated` and reaching
    /// `format_version_replacing_for` through this exact path (caught only by that method's
    /// own no-op guard, `Unplannable { reason: NoOpRewrite, .. }`). #1370's `status_for_pin`
    /// fix checks [`contains_unresolved_gitlab_variable`] first, so this now classifies
    /// `Unresolved` instead — `collect_update_candidates` never even builds a candidate for it.
    /// Exercises the real formatter, a real parsed dependency, and the real
    /// `collect_update_candidates` entry point.
    #[test]
    fn test_collect_update_candidates_var_placeholder_in_tag_shaped_ref_produces_no_candidate() {
        use deps_core::edit::collect_update_candidates;
        use deps_core::net_policy::RegistryAccessPolicy;
        use deps_core::{PackageVersions, VersionData};
        use std::collections::HashMap;
        use std::sync::{Arc, RwLock};

        let content = "include:\n  - project: org/proj\n    ref: v16.0-$BUILD\n";
        let uri = deps_core::test_util::test_uri("/test/.gitlab-ci.yml");
        let instance_host = crate::GitlabInstanceHost::new(
            Arc::new(RwLock::new(None)),
            Arc::new(RegistryAccessPolicy::default()),
        );
        let policy = RegistryAccessPolicy::default();
        let result = crate::parser::parse_gitlab_ci_yaml(content, &uri, &policy, &instance_host)
            .expect("valid gitlab-ci.yml");
        let dep = result.dependencies.first().expect("one dependency parsed");
        assert_eq!(
            dep.version_req.as_ref().map(deps_core::VersionReq::as_str),
            Some("v16.0-$BUILD"),
            "parser preserves the raw $VAR-embedded tag-shaped ref text"
        );
        assert_eq!(
            formatter().requirement_status_for(
                dep,
                dep.version_req.as_ref().expect("checked above"),
                &ConcreteVersion::new("16.0.1")
            ),
            RequirementStatus::Unresolved,
            "a variable embedded in an otherwise Tag-shaped ref must classify Unresolved, not \
             a permanent Outdated"
        );

        let fmt = formatter();
        let mut cached = HashMap::new();
        cached.insert(
            NormalizedName::for_test(dep.name.as_str()),
            PackageVersions::latest_only("16.0.1"),
        );
        let resolved = HashMap::new();
        let versions = VersionData::new(&cached, &resolved);

        let candidates = collect_update_candidates(
            &result,
            content,
            versions,
            deps_core::FreshnessSettings::Disabled,
            &fmt,
        );

        assert!(
            candidates.is_empty(),
            "an Unresolved requirement must never reach collect_update_candidates' Outdated \
             gate, got {candidates:?}"
        );
    }
}

#[cfg(test)]
mod registry_identity_tests {
    use super::*;

    #[test]
    fn a_manifest_only_shape_is_not_a_registry_identity() {
        let formatter = GitlabCiFormatter::new(Default::default(), Default::default());
        let name = "components/sast";
        assert!(formatter.validate_package_name(name).is_ok());
        assert!(formatter.validate_registry_package_name(name).is_err());
    }
}
