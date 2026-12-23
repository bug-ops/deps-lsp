//! GitHub Actions ecosystem formatter.

use crate::path_probe::{PathHistory, PathQuestion};
use crate::registry::RepositoryIndexes;
#[cfg(doc)]
use deps_core::lsp_helpers::TagIndex;
use deps_core::lsp_helpers::{
    AheadProof, BoundedVersionReq, BranchEvidence, CandidateTagSource, CommentCheck, CommentSlot,
    CommitRewrite, CommitSha, DependencyFormatter, DiagnosticMessages, DiagnosticPolicy,
    GitPinView, NormalizeName, OsvNameAvailability, OsvNaming, PackageNaming, PackageRendering,
    PartialTagPolicy, PinResolution, ProbeRef, ProbeStores, RecognisedRequirement,
    RequirementResolution, RequirementStatus, ShaPinLookup, ShaPinTail, SourcePolicy, compare_tags,
    concrete_pin_version, git_candidate_tag_source, git_commit_rewrite, git_tag_replacement,
    is_partial_semver_shaped, requirement_contains_template_placeholder, resolve_git_pin,
    sha_pin_rewrite_with_default_style, tag_has_precedence, tag_pin_is_up_to_date,
};
use deps_core::parser::DependencySource;
use deps_core::{
    ConcreteVersion, Dependency, InvalidPackageName, PackageName, lsp_helpers::warn_rejected_value,
};
use std::sync::Arc;

use crate::GitTagsFlavor;
use crate::parser::{is_full_sha, is_tag_shaped};
use crate::types::{GithubActionsDependency, LockCoverage, PinStyle, ShaComment};

/// Formatter for GitHub Actions ecosystem LSP responses.
pub struct GithubActionsFormatter {
    /// Shared handle to [`crate::registry::GithubActionsRegistry`]'s tag/SHA
    /// cross-reference — read-only from here (`format_version_replacing_for`'s
    /// `PinStyle::Sha` branch and [`Self::sha_pin_replacement_for`]).
    pub(crate) tag_index: Arc<RepositoryIndexes>,
    /// Probe evidence filled by [`crate::registry::GithubActionsRegistry`]'s background
    /// probes, read synchronously by diagnostics, status and hover. Empty unless shared with
    /// the registry through [`Self::with_probe_stores`].
    pub(crate) probe_stores: Arc<ProbeStores>,
    path_evidence: Arc<PathHistory>,
    /// Which manifest family this formatter renders; decides the [`deps_core::EcosystemId`] every shared
    /// helper is keyed on and the comment spelling of a new SHA pin.
    pub(crate) flavor: GitTagsFlavor,
}

impl GithubActionsFormatter {
    /// Creates a new formatter over an already-populated (or empty) [`TagIndex`] map,
    /// the same shared handle [`crate::registry::GithubActionsRegistry::tag_index`]
    /// returns.
    ///
    /// `tag_index` stays `pub(crate)` (critic M1): this constructor is the intended
    /// external construction path — a seeded `TagIndex` for a doctest/integration test
    /// goes through [`deps_core::lsp_helpers::TagIndex`]'s own already-`pub` fields, not
    /// through widening this struct's field visibility.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_github_actions::registry::RepositoryIndexes;
    /// use deps_github_actions::GithubActionsFormatter;
    /// use deps_core::lsp_helpers::{CommitSha, TagIndex};
    /// use deps_core::PackageName;
    /// use std::sync::Arc;
    ///
    /// let tag_index = Arc::new(RepositoryIndexes::default());
    /// let index = TagIndex::from_tags([("v4", &CommitSha::parse(&"a".repeat(40)).unwrap())]);
    /// tag_index.insert(PackageName::new("actions/checkout"), Arc::new(index));
    ///
    /// let formatter = GithubActionsFormatter::new(tag_index);
    /// assert_eq!(
    ///     formatter.sha_pin_replacement_for(&PackageName::new("actions/checkout"), "v4"),
    ///     Some(format!("{} # v4", "a".repeat(40)))
    /// );
    /// ```
    #[must_use]
    pub fn new(tag_index: Arc<RepositoryIndexes>) -> Self {
        Self {
            tag_index,
            probe_stores: Arc::new(ProbeStores::default()),
            path_evidence: Arc::new(PathHistory::default()),
            flavor: GitTagsFlavor::Actions,
        }
    }

    /// Renders for `flavor` instead of the default [`GitTagsFlavor::Actions`].
    #[must_use]
    pub const fn with_flavor(mut self, flavor: GitTagsFlavor) -> Self {
        self.flavor = flavor;
        self
    }

    /// Reads probe evidence from `probe_stores`, the handle
    /// [`crate::registry::GithubActionsRegistry::probe_stores`] returns.
    #[must_use]
    pub fn with_probe_stores(mut self, probe_stores: Arc<ProbeStores>) -> Self {
        self.probe_stores = probe_stores;
        self
    }

    /// Reads path evidence from the registry's probe pass.
    pub(crate) fn with_path_evidence(mut self, path_evidence: Arc<PathHistory>) -> Self {
        self.path_evidence = path_evidence;
        self
    }

    /// Whether the path `gha_dep` calls is proven missing at `target`.
    fn calls_missing_path(&self, gha_dep: &GithubActionsDependency, target: &ProbeRef) -> bool {
        gha_dep.called_path.as_ref().is_some_and(|path| {
            self.path_evidence.paths.is_absent(
                &self.normalize_package_name(&gha_dep.name),
                path,
                target,
            )
        })
    }

    /// [`Self::calls_missing_path`] for a ref written as text; a ref that cannot be probed
    /// is never proven missing.
    fn calls_missing_path_at(&self, gha_dep: &GithubActionsDependency, written: &str) -> bool {
        ProbeRef::parse(written).is_some_and(|target| self.calls_missing_path(gha_dep, &target))
    }

    /// The ref an update of `gha_dep` to `version` would write, `None` when it writes none or
    /// leaves the pin as it is.
    fn write_target(
        &self,
        gha_dep: &GithubActionsDependency,
        version: &ConcreteVersion,
    ) -> Option<ProbeRef> {
        let target = match &gha_dep.pin {
            Some(PinStyle::Tag) => {
                let written = gha_dep.version_req.as_ref()?.as_str();
                let index = self.tag_index.get(&gha_dep.name);
                let target = git_tag_replacement(written, version, index.as_deref());
                (target != written).then_some(target)?
            }
            Some(PinStyle::Sha { sha, .. }) => {
                let (tag, commit) = self.release_commit_for(&gha_dep.name, version.as_str())?;
                (commit != *sha).then(|| tag.as_str().to_string())?
            }
            Some(PinStyle::Branch) | None => return None,
        };
        ProbeRef::parse(&target)
    }

    /// The question to ask before moving `gha_dep` to `version`, `None` when it calls no path
    /// or the move writes nothing.
    pub(crate) fn path_question(
        &self,
        gha_dep: &GithubActionsDependency,
        version: &ConcreteVersion,
    ) -> Option<PathQuestion> {
        let path = gha_dep.called_path.clone()?;
        deps_core::github::validate_owner_repo(gha_dep.name.as_str()).ok()?;
        Some(PathQuestion {
            repository: self.normalize_package_name(&gha_dep.name),
            locator: gha_dep.name.clone(),
            path,
            target: self.write_target(gha_dep, version)?,
        })
    }

    /// [`Self::path_question`] for the repository's latest release.
    pub(crate) fn latest_path_question(
        &self,
        gha_dep: &GithubActionsDependency,
    ) -> Option<PathQuestion> {
        let latest = self
            .probe_stores
            .latest(&self.normalize_package_name(&gha_dep.name))?;
        self.path_question(gha_dep, &ConcreteVersion::new(latest.tag.as_str()))
    }

    /// The questions for the older targets of a dependency whose latest release is proven to
    /// lack the called path, read from the already fetched release list (#2422).
    pub(crate) fn window_path_questions(
        &self,
        gha_dep: &GithubActionsDependency,
    ) -> Vec<PathQuestion> {
        let latest_is_absent = self
            .latest_path_question(gha_dep)
            .is_some_and(|question| self.calls_missing_path(gha_dep, &question.target));
        if !latest_is_absent {
            return Vec::new();
        }
        let tagged = match &gha_dep.pin {
            Some(PinStyle::Sha { sha, .. }) => self
                .tag_index
                .get(&gha_dep.name)
                .and_then(|index| index.tag_for_sha(sha).map(str::to_owned)),
            Some(PinStyle::Tag | PinStyle::Branch) | None => None,
        };
        self.path_evidence
            .releases_above_pin(
                &self.normalize_package_name(&gha_dep.name),
                tagged.as_deref(),
                gha_dep
                    .version_req
                    .as_ref()
                    .map(deps_core::VersionReq::as_str),
            )
            .iter()
            .filter_map(|version| self.path_question(gha_dep, version))
            .collect()
    }

    /// The stored answer to "is `written` a branch of `name`", for a ref a probe may ask about.
    pub(crate) fn branch_evidence(
        &self,
        name: &PackageName,
        written: &str,
    ) -> Option<BranchEvidence> {
        let git_ref = ProbeRef::parse(written)?;
        self.probe_stores
            .branches
            .get(&self.normalize_package_name(name), &git_ref)
    }

    /// The proof that a commentless SHA pin is ahead of the latest release and on the default
    /// branch, when probes stored both facts.
    fn commit_proof(&self, gha_dep: &GithubActionsDependency) -> Option<AheadProof> {
        let Some(PinStyle::Sha { sha, comment: None }) = &gha_dep.pin else {
            return None;
        };
        let index = self.tag_index.get(&gha_dep.name)?;
        self.probe_stores.proof_for_untagged(
            &self.normalize_package_name(&gha_dep.name),
            &index,
            sha,
        )
    }

    /// Looks up `tag`'s commit SHA for `name` in the shared [`TagIndex`], returning the
    /// `{sha} # {tag}` replacement text a "Pin to commit SHA" code action (issue #473)
    /// writes — `None` on a cache miss (no `TagIndex` entry for `name`, or no entry for
    /// this specific `tag`).
    ///
    /// Deliberately separate from [`Self::format_version_replacing_for`]'s
    /// `PinStyle::Tag` branch: that branch bumps to the *latest* tag (outdated-version
    /// semantics — "update `v3` to `v4`"), while this pins the *current* tag to its own
    /// SHA (mutability semantics — "harden `v4` to `<sha> # v4`"). The two operations
    /// are independent (a step can need either, both, or neither) and must never be
    /// conflated behind one method.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_github_actions::registry::RepositoryIndexes;
    /// use deps_github_actions::GithubActionsFormatter;
    /// use deps_core::lsp_helpers::{CommitSha, TagIndex};
    /// use deps_core::PackageName;
    /// use std::sync::Arc;
    ///
    /// let tag_index = Arc::new(RepositoryIndexes::default());
    /// let index = TagIndex::from_tags([("v4", &CommitSha::parse(&"a".repeat(40)).unwrap())]);
    /// tag_index.insert(PackageName::new("actions/checkout"), Arc::new(index));
    ///
    /// let formatter = GithubActionsFormatter::new(tag_index);
    /// // Miss: no entry for this tag.
    /// assert_eq!(
    ///     formatter.sha_pin_replacement_for(&PackageName::new("actions/checkout"), "v5"),
    ///     None
    /// );
    /// ```
    #[must_use]
    pub fn sha_pin_replacement_for(&self, name: &PackageName, tag: &str) -> Option<String> {
        let sha = self.commit_for_tag(name, tag)?;
        Some(sha_pin_rewrite_with_default_style(
            &ShaPinTail::Bare(CommentSlot::Appendable),
            &sha,
            &ConcreteVersion::new(tag),
            self.flavor.default_comment_style(),
        ))
    }

    /// The commit `tag` points at per the shared [`TagIndex`], `None` on a cache miss.
    fn commit_for_tag(&self, name: &PackageName, tag: &str) -> Option<CommitSha> {
        self.tag_index
            .get(name)
            .and_then(|index| index.sha_for_tag(tag).cloned())
    }

    /// The index's spelling of release `version` and its commit, tolerating a `v` prefix
    /// mismatch (an OSV fix version `4.1.3` against tag `v4.1.3`); see
    /// [`TagIndex::release_commit`].
    fn release_commit_for(
        &self,
        name: &PackageName,
        version: &str,
    ) -> Option<(ConcreteVersion, CommitSha)> {
        self.tag_index
            .get(name)
            .and_then(|index| index.release_commit(version))
    }
}

/// Implements `deps-core`'s shared "pin to commit SHA" resolution (issue #1138) for a
/// `PinStyle::Tag` step: the same eligibility guards `build_sha_pin_action`/
/// `sha_pin_text_edit_for` used to re-derive locally (FR-010's quoted-scalar withholding,
/// #633's flow-style-line withholding), now the single source of truth both the
/// per-position quickfix and the bulk "pin all to SHA" code lens build on.
#[cfg(feature = "lsp-responses")]
impl deps_core::lsp_helpers::ShaPinning for GithubActionsFormatter {
    fn resolve_static_sha_pin(
        &self,
        gha_dep: &GithubActionsDependency,
    ) -> Option<deps_core::lsp_helpers::ResolvedShaPin> {
        // Shared with `mutable_ref_pin_diagnostics`'s message-branch selection (#1188
        // critic S1/S2): the structural shape gate (`PinStyle::Tag`, `is_plain_scalar`/
        // FR-010, `is_last_on_line`/#633) lives in one ungated place so a diagnostic and
        // this quickfix can never independently drift on eligibility.
        if !crate::ecosystem::is_sha_pinnable_tag(gha_dep) {
            return None;
        }
        let version_range = gha_dep.version_range?;
        let tag = gha_dep
            .version_req
            .as_ref()
            .map(deps_core::VersionReq::as_str)?;
        let new_text = self.sha_pin_replacement_for(&gha_dep.name, tag)?;
        Some(deps_core::lsp_helpers::ResolvedShaPin {
            display_name: gha_dep.name.as_str().to_string(),
            version_range,
            replacement: new_text,
        })
    }
}

impl PackageNaming for GithubActionsFormatter {
    fn normalized_spelling(&self, name: &PackageName) -> String {
        deps_core::lsp_helpers::LowercaseNaming.normalized_spelling(name)
    }

    /// Accepts `crate::is_valid_github_identity`'s `owner/repo` shape, or either of the
    /// two non-registry `uses:` forms `crate::parser::classify_uses_value` recognizes by
    /// the same leading literals: a local composite action path (`./x`, `.\x`,
    /// [`DependencySource::Path`]) or a Docker image reference (`docker://x`, carried as a
    /// [`DependencySource::Url`] — GitHub Actions has no dedicated Docker source variant).
    ///
    /// The non-registry forms matter here for the same reason a bare local-package name
    /// matters to `SwiftFormatter::validate_package_name` (#402 critique C1): a `Path`- or
    /// Docker-`uses:`-sourced [`GithubActionsDependency`] keeps its raw `uses:` value as
    /// `name()` verbatim rather than an `owner/repo` coordinate, and
    /// `deps_core::lsp_helpers::diagnostics`'s R5a "unknown package" rule runs
    /// `validate_package_name` unconditionally — even for a source this formatter's
    /// `can_resolve_source` (default, unoverridden) already treats as non-resolvable.
    /// Without accepting these two literal prefixes, every workflow step using a local
    /// action or a Docker image would be flagged "Invalid package name" instead of
    /// producing no diagnostic at all, as before this override existed.
    ///
    /// In the current codebase this method's `Err` arm is unreachable from any live call
    /// path: `classify_uses_value` already discards a malformed `owner/repo` `uses:` value
    /// as `Malformed` before a `Registry`- or reusable-workflow-sourced dependency is ever
    /// constructed, and `GithubActionsFormatter`'s `supports_package_rename` (default,
    /// unoverridden `false`) skips `deps_core::lsp_helpers::code_actions`'s
    /// `build_replacement_action` — the only other call site — before it reaches this
    /// method. The override exists for parity with every other GitHub-identifier-shaped
    /// or coordinate-shaped ecosystem formatter (`deps-swift`, and the #402/#375 sweep) and
    /// as a defensive gate for any future caller that constructs a name without going
    /// through `classify_uses_value`, not because a malformed name reaches it today.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPackageName`] when `name` is none of the three accepted shapes.
    fn validate_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        (crate::is_valid_github_identity(name)
            || name.starts_with("./")
            || name.starts_with(".\\")
            || name.starts_with("$/")
            || name.starts_with("docker://"))
        .ok_or_else(|| InvalidPackageName::new("name must be a GitHub 'owner/repo' identifier"))
    }

    fn validate_registry_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        crate::is_valid_github_identity(name).ok_or_else(|| {
            InvalidPackageName::new(
                "local paths, nested references and container images are not registry packages",
            )
        })
    }
}

impl PackageRendering for GithubActionsFormatter {
    fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
        version.as_str().to_string()
    }

    fn package_url(&self, name: &PackageName) -> String {
        if crate::is_valid_github_identity(name.as_str()) {
            format!("https://github.com/{}", name.as_str())
        } else {
            warn_rejected_value(
                "is_valid_github_identity",
                "github actions package display formatting",
                name.as_str(),
            );
            String::new()
        }
    }

    /// Suppresses the hover heading link for a local composite action (`./x`,
    /// [`DependencySource::Path`]) and a Docker image ref (`docker://...`) — neither has a
    /// dependency name that [`Self::package_url`] can turn into a real URL, so without this
    /// override hover renders a dead `[name]()` link instead of a plain heading (#474).
    ///
    fn suppress_package_url(&self, source: &DependencySource) -> bool {
        match source {
            DependencySource::Path { .. } | DependencySource::Url { .. } => true,
            // `DependencySource` is `#[non_exhaustive]`, so a catch-all arm is required;
            // every other source defaults to an unsuppressed (linked) heading.
            _ => false,
        }
    }
}

impl RequirementResolution for GithubActionsFormatter {
    /// A commit, tag or branch name.
    fn recognises_bounded_requirement(&self, requirement: BoundedVersionReq<'_>) -> bool {
        deps_core::lsp_helpers::is_git_ref_name(requirement.as_str().trim())
    }

    /// The grammar [`crate::registry::GithubActionsRegistry::get_latest_matching`] reads.
    fn is_well_formed_requirement(&self, requirement: &deps_core::VersionReq) -> bool {
        let text = requirement.as_str();
        is_full_sha(text)
            || semver::VersionReq::parse(deps_core::github::normalize_tag(text)).is_ok()
    }

    fn pin_precedence(
        &self,
        a: &ConcreteVersion,
        b: &ConcreteVersion,
    ) -> Option<std::cmp::Ordering> {
        compare_tags(a.as_str(), b.as_str())
    }

    /// A major-only or major.minor requirement (`v4`) is up to date while `latest` extends it;
    /// any other tag is compared by semver precedence (see [`tag_pin_is_up_to_date`]), so a
    /// pre-release of an older line (`v2-beta` against `v7.0.0`) is outdated and a pin ahead of
    /// `latest` is not. `v`/`V` is normalized off both sides first. A requirement that is not
    /// tag-shaped (a bare SHA or branch name), or is tag-shaped but places on no version line
    /// (`v1.x`, a release-line branch), returns `true`, never a false "outdated". A bare SHA or
    /// branch name is additionally reported unresolved by
    /// [`Self::bounded_requirement_is_unresolved`]; a tag-shaped non-version like `v1.x` is not,
    /// so it reaches this method and reads as up to date, as it did before pre-release
    /// ordering existed.
    fn is_bounded_requirement_up_to_date(
        &self,
        requirement: BoundedVersionReq<'_>,
        latest: &ConcreteVersion,
    ) -> bool {
        let requirement = requirement.as_str();
        !is_tag_shaped(requirement)
            || !tag_has_precedence(requirement)
            || tag_pin_is_up_to_date(requirement, latest.as_str(), PartialTagPolicy::MovingLine)
    }

    /// A bare SHA or branch ref is recognizable from the requirement string alone: a
    /// 40-character hex string is a SHA, and anything not shaped like a tag (an optional
    /// `v`/`V` followed by a digit) is treated as a branch — the "honest unknown" side,
    /// since neither can be resolved to a concrete version without a `TagIndex` lookup
    /// this pure predicate has no access to.
    fn bounded_requirement_is_unresolved(&self, requirement: BoundedVersionReq<'_>) -> bool {
        let req = requirement.as_str();
        is_full_sha(req) || !is_tag_shaped(req)
    }

    /// #1370: an unresolved GitHub Actions expression (`${{ ... }}`) embedded in a `uses:`
    /// ref — e.g. `actions/checkout@v4-${{ env.CHECKOUT_REF }}`. Unlike a bare SHA or branch
    /// name, this can sit inside an otherwise [`is_tag_shaped`] ref (`is_tag_shaped` only
    /// inspects the leading characters: an optional `v`/`V` followed by a digit), so it is
    /// not always caught by [`Self::bounded_requirement_is_unresolved`]'s `PinStyle`-free shape check
    /// — the same embedded-placeholder gap `deps-gitlab-ci`'s
    /// `contains_unresolved_gitlab_variable` closes for its own `$VAR`/`${VAR}`/`%VAR%`
    /// syntax. `${{` alone is sufficient: it cannot appear in a SHA (hex-only) or a genuine
    /// branch/tag name (GitHub's own ref-name rules reject `{`/`$`), and GitHub itself never
    /// resolves an unexpanded expression inside a `uses:` value.
    ///
    /// #1391: `shared || native` — the shared [`requirement_contains_template_placeholder`]
    /// detector already matches `${{ env.X }}` via its generic `{{ ... }}` rule, so the native
    /// `${{`-prefix check here is kept only to also catch the empty `${{}}`/`${{ }}` form the
    /// shared detector's non-empty-content requirement misses.
    fn bounded_requirement_is_placeholder(&self, requirement: BoundedVersionReq<'_>) -> bool {
        let requirement = requirement.as_str();
        requirement_contains_template_placeholder(requirement) || requirement.contains("${{")
    }

    /// `tag_index` is populated as a side effect of [`GithubActionsRegistry`]'s own tags
    /// fetch, not before — see [`RequirementResolution::resolved_pin_version_depends_on_registry_fetch`].
    ///
    /// [`GithubActionsRegistry`]: crate::registry::GithubActionsRegistry
    fn resolved_pin_version_depends_on_registry_fetch(&self) -> bool {
        true
    }
}

impl DependencyFormatter for GithubActionsFormatter {
    type Dep = GithubActionsDependency;

    /// "Commit N ahead of latest release" for a commentless SHA pin that probes proved ahead of
    /// the latest release and on the default branch.
    fn hover_provenance(
        &self,
        gha_dep: &GithubActionsDependency,
    ) -> Option<deps_core::lsp_helpers::HoverProvenance> {
        self.commit_proof(gha_dep)
            .map(|proof| proof.hover_provenance())
    }

    /// Tag → the latest tag, preserving `current`'s `v`-prefix style. SHA → looks up the
    /// new SHA for `version`'s tag in the shared [`TagIndex`] and rewrites the pin through
    /// [`sha_pin_rewrite_with_default_style`]: `{sha}{closers} # {tag}` for a comment-annotated pin (the closing
    /// quote/`}` are re-emitted, #1732) or a plain, last-on-line scalar, the bare SHA for a
    /// quoted/flow-style pin without a comment (`version_range` is then exactly the 40 hex,
    /// so no `#` may be injected, #1724). Otherwise (index miss) returns
    /// `gha_dep.version_literal().unwrap_or(current)`, byte-identical to the raw declared span,
    /// so every shared no-op guard (comparing against exactly that text) suppresses the
    /// action instead of emitting a destructive downgrade-to-tag edit (B1). Branch →
    /// `current` unchanged, for the same reason.
    fn format_version_replacing_for(
        &self,
        gha_dep: &GithubActionsDependency,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let current = current.as_str();
        match &gha_dep.pin {
            Some(PinStyle::Tag) => {
                let index = self.tag_index.get(gha_dep.name());
                let target = git_tag_replacement(current, version, index.as_deref());
                if self.calls_missing_path_at(gha_dep, &target) {
                    current.to_string()
                } else {
                    target
                }
            }
            Some(PinStyle::Sha { .. }) => gha_dep
                .sha_pin_tail()
                .zip(
                    self.release_commit_for(gha_dep.name(), version.as_str())
                        .filter(|(tag, _)| !self.calls_missing_path_at(gha_dep, tag.as_str())),
                )
                .map_or_else(
                    || gha_dep.version_literal().unwrap_or(current).to_string(),
                    |(tail, (tag, sha))| {
                        sha_pin_rewrite_with_default_style(
                            &tail,
                            &sha,
                            &tag,
                            self.flavor.default_comment_style(),
                        )
                    },
                ),
            Some(PinStyle::Branch) | None => {
                gha_dep.version_literal().unwrap_or(current).to_string()
            }
        }
    }

    /// Prefers a SHA pin's registry-confirmed tag (`TagIndex.sha_to_tag`, ground truth
    /// from the tags API) over trusting the comment text, when both are available (#907
    /// review S2): the trailing `# vX` comment names *a* tag the pin was written against,
    /// but the SHA itself is immutable — a stale comment can silently read as "up to
    /// date" against `latest` even though the pinned commit is actually behind newer
    /// releases still inside the same major/minor line. Falls back to
    /// [`Self::classify_requirement_status`] (trusting the comment) on a cold cache, a
    /// comment-annotated pin absent from the populated index, or a tag/branch pin.
    fn classify_requirement_status_for(
        &self,
        gha_dep: &GithubActionsDependency,
        requirement: BoundedVersionReq<'_>,
        latest: &ConcreteVersion,
    ) -> RequirementStatus {
        let text = || {
            let status = self.classify_requirement_status(requirement, latest);
            let status = self.distrust_unpublished_tag(gha_dep, requirement, latest, status);
            self.cap_unlisted_tag_pin(gha_dep, requirement, status)
        };
        match self.sha_pin_lookup(gha_dep, latest) {
            Some(lookup) => {
                let untagged = lookup == ShaPinLookup::NotIndexed;
                let status = lookup.status_or_text(text);
                match self.commit_proof(gha_dep).filter(|_| untagged) {
                    Some(proof) => proof.override_status(status),
                    None => status,
                }
            }
            None => text(),
        }
    }

    fn target_lacks_called_path(
        &self,
        gha_dep: &GithubActionsDependency,
        version: &ConcreteVersion,
    ) -> bool {
        self.write_target(gha_dep, version)
            .is_some_and(|target| self.calls_missing_path(gha_dep, &target))
    }

    fn commit_rewrite_for(
        &self,
        gha_dep: &GithubActionsDependency,
        version: &ConcreteVersion,
    ) -> CommitRewrite {
        let index = self.tag_index.get(&gha_dep.name);
        git_commit_rewrite(Self::pin_view(gha_dep), index.as_deref(), version)
    }

    /// #1556: a SHA pin's registry-confirmed tag (`TagIndex.sha_to_tag`) is a real,
    /// concrete version regardless of whether the pin's trailing `# comment` happens to
    /// have the full `major.minor.patch` shape [`deps_core::lsp_helpers::concrete_pin_version`]
    /// requires — a moving-major comment (`# v1`), a literal tool-name comment
    /// (`# cargo-deny`), or no comment at all all resolve here the same way a full
    /// `# v4.2.0` comment already did before this existed.
    ///
    /// Not gated on the SHA comment the way `Self::sha_pin_lookup` is: that
    /// method only needs to *distrust* a human-written comment when one exists, but this
    /// method's job is finding a version at all, so a commentless SHA pin (whose raw SHA is
    /// its own `version_req`) is just as eligible. [`PinResolution::NotYetIndexed`] on a cold cache (SHA and concrete tag pins) —
    /// the honest "unknown", not a fabricated version — [`PinResolution::Unlisted`] when a
    /// truncated index lacks the commit or the exact tag (#1769), and
    /// [`PinResolution::Untagged`] when a complete index proves no tag names the commit (#1735),
    /// [`PinResolution::Unpublished`] when it lacks a full-release tag pin's exact tag (#1795).
    ///
    /// #1684: a floating tag pin (`@v4`) resolves the same way through the commit its tag
    /// points at, see `Self::pinned_commit`, but only to a release that extends (or equals)
    /// the written tag (candidates are filtered before the most specific is picked): a commit
    /// that also carries an unrelated `v5.0.0` must not be scanned as that version.
    ///
    /// An exact full-semver tag pin (`@v4.8.0`) keeps itself as the primary and gains the other
    /// releases of its major line on the same commit as siblings (#1709).
    fn resolved_pin_version(&self, gha_dep: &GithubActionsDependency) -> PinResolution {
        let index = self.tag_index.get(&gha_dep.name);
        resolve_git_pin(
            Self::in_use_pin_view(gha_dep),
            index.as_deref(),
            self.flavor.ecosystem_id(),
        )
    }

    /// A SHA pin names its whole commit, so a candidate's siblings span every major; any other
    /// pin keeps the exact-tag same-major rule. Absent index entry: not yet fetched.
    fn candidate_tag_source(&self, gha_dep: &GithubActionsDependency) -> CandidateTagSource {
        let index = self
            .tag_index
            .get(&gha_dep.name)
            .map(|index| Arc::clone(&index));
        git_candidate_tag_source(Self::in_use_pin_view(gha_dep), index)
    }

    /// Awaiting until the repository's tags response confirmed its canonical casing; the
    /// written name is offered meanwhile as a provisional query name (#1694).
    fn osv_name_availability(&self, gha_dep: &GithubActionsDependency) -> OsvNameAvailability {
        if self.osv_package_name(gha_dep).is_some() {
            OsvNameAvailability::Ready
        } else {
            OsvNameAvailability::AwaitingRegistryData {
                written_fallback: deps_core::osv::OsvPackageName::new_or_skip(
                    gha_dep.name().as_str(),
                ),
            }
        }
    }

    /// OSV's `GitHub Actions` names are exact-case, so only the canonical casing confirmed by
    /// the repository's tags response is queried; `None` (never a guessed casing, which would
    /// report a false clean) while it is unconfirmed.
    fn osv_package_name(
        &self,
        gha_dep: &GithubActionsDependency,
    ) -> Option<deps_core::osv::OsvPackageName> {
        let index = self.tag_index.get(gha_dep.name())?;
        let canonical = index.canonical_repo_name()?.as_str();
        if !canonical.eq_ignore_ascii_case(gha_dep.name().as_str()) {
            tracing::debug!(
                written = %deps_core::net_policy::redact_declaration_key(gha_dep.name().as_str()),
                "canonical repository name differs from the written one beyond casing (renamed or transferred)"
            );
        }
        deps_core::osv::OsvPackageName::new_or_skip(canonical)
    }
}

impl GithubActionsFormatter {
    /// Projects `gha_dep`'s pin into the shared [`GitPinView`]. A tag pin without declared ref
    /// text, a branch and an unpinned ref are [`GitPinView::Other`].
    pub(crate) fn pin_view(gha_dep: &GithubActionsDependency) -> GitPinView<'_> {
        match &gha_dep.pin {
            Some(PinStyle::Sha { sha, comment }) => GitPinView::Sha {
                sha,
                comment: comment.as_ref().map(ShaComment::comment_tag),
            },
            Some(PinStyle::Tag) => gha_dep
                .version_req
                .as_ref()
                .map_or(GitPinView::Other, |req| GitPinView::Tag {
                    written: req.as_str(),
                }),
            Some(PinStyle::Branch) | None => GitPinView::Other,
        }
    }

    /// The commit `actions.lock` runs for a tag or branch ref; a SHA pin already names its own.
    fn locked_commit(gha_dep: &GithubActionsDependency) -> Option<&CommitSha> {
        match (&gha_dep.pin, &gha_dep.lock) {
            (
                Some(PinStyle::Tag | PinStyle::Branch),
                LockCoverage::Locked { commit } | LockCoverage::Transitive { commit },
            ) => commit.as_ref(),
            _ => None,
        }
    }

    /// [`Self::pin_view`] of what actually runs: the locked commit when there is one.
    fn in_use_pin_view(gha_dep: &GithubActionsDependency) -> GitPinView<'_> {
        Self::locked_commit(gha_dep).map_or_else(
            || Self::pin_view(gha_dep),
            |sha| GitPinView::Sha { sha, comment: None },
        )
    }

    /// The commit `gha_dep` is pinned to: the raw SHA of a full-SHA pin, or the commit a
    /// *floating* tag pin (`@v4`, `@v4.1` — partial-semver-shaped but not a concrete
    /// version) currently points at per the `TagIndex` (#1684).
    ///
    /// Commit-based rather than "highest semver under `v4`": the commit is the release the
    /// runner actually executes, which differs when a major tag lags behind. Exact tags
    /// (`@v4.1.2`), branches and any `TagIndex` miss (cold cache, exact-text key absent)
    /// yield `None`, keeping exact tags on the text path.
    pub(crate) fn pinned_commit(&self, gha_dep: &GithubActionsDependency) -> Option<CommitSha> {
        if let Some(sha) = Self::locked_commit(gha_dep) {
            return Some(sha.clone());
        }
        match &gha_dep.pin {
            Some(PinStyle::Sha { sha, .. }) => Some(sha.clone()),
            Some(PinStyle::Tag) => {
                let tag = gha_dep.version_req.as_ref()?.as_str();
                let floating = is_partial_semver_shaped(tag)
                    && concrete_pin_version(tag, self.flavor.ecosystem_id()).is_none();
                if !floating {
                    return None;
                }
                self.commit_for_tag(&gha_dep.name, tag)
            }
            Some(PinStyle::Branch) | None => None,
        }
    }

    /// Caps an up-to-date version-shaped tag pin that a truncated `TagIndex` does not list
    /// ([`TagIndex::cap_status_if_tag_unlisted`]): the list may merely not reach it, so the
    /// text cannot prove it current (#1769).
    fn cap_unlisted_tag_pin(
        &self,
        gha_dep: &GithubActionsDependency,
        requirement: BoundedVersionReq<'_>,
        status: RequirementStatus,
    ) -> RequirementStatus {
        let written = requirement.as_str();
        let is_tag_pin = gha_dep.pin == Some(PinStyle::Tag);
        let is_version_shaped = concrete_pin_version(written, self.flavor.ecosystem_id()).is_some()
            || is_partial_semver_shaped(written);
        if !is_tag_pin || !is_version_shaped {
            return status;
        }
        self.tag_index.get(&gha_dep.name).map_or(status, |index| {
            index.cap_status_if_tag_unlisted(written, status)
        })
    }

    /// Caps an up-to-date tag pin the repository's complete `TagIndex` proves unpublished
    /// (`@4.3.1` beside tag `v4.3.1`, `@v40`, a typo or a deleted tag) to
    /// [`RequirementStatus::Unresolved`], so it is not reported as clean (#1753, #1766). A full
    /// release shape is capped at any position; a partial one (`@v1`, `@v3-node20`, which may
    /// be a documented branch pin) only when ahead of `latest`. `Outdated` stays `Outdated`.
    ///
    /// A ref like `@v40`, which this status caps but the `unknown-ref` diagnostic never reports
    /// (it may be a branch), is deliberately left without a finding.
    fn distrust_unpublished_tag(
        &self,
        gha_dep: &GithubActionsDependency,
        requirement: BoundedVersionReq<'_>,
        latest: &ConcreteVersion,
        status: RequirementStatus,
    ) -> RequirementStatus {
        if gha_dep.pin != Some(PinStyle::Tag) {
            return status;
        }
        self.tag_index.get(&gha_dep.name).map_or(status, |index| {
            index.cap_status_if_unpublished(
                requirement.as_str(),
                latest.as_str(),
                PartialTagPolicy::MovingLine,
                status,
                self.branch_evidence(&gha_dep.name, requirement.as_str()),
            )
        })
    }

    /// What the repository's `TagIndex` says about a full-SHA pin (or a tag/branch pin locked to a
    /// commit in `actions.lock`) against `latest` — see
    /// [`DependencyFormatter::classify_requirement_status_for`]. `None` when `dep` is neither a
    /// full-SHA pin nor a lock-pinned tag/branch. A cold index leaves the text/comment status
    /// standing; a `Truncated` index that lacks the SHA lets it stand only short of up to date
    /// ([`ShaPinLookup::Unlisted`]).
    ///
    /// #1648: no longer gates on `requirement_is_oversized` itself — this method is only ever
    /// reached through
    /// [`DependencyGate::requirement_status_for`](deps_core::lsp_helpers::DependencyGate::requirement_status_for),
    /// which already constructs a [`BoundedVersionReq`] before calling
    /// [`Self::classify_requirement_status_for`], so an oversized requirement never reaches
    /// here at all.
    ///
    /// #1720/#1722: a SHA absent from a `Complete` index is `Outdated`, comment or not
    /// (`latest` comes from the same tags fetch, so the pin is provably not `latest`'s commit,
    /// and a comment naming a tag must not override that). An indexed
    /// SHA is up to date when it is `latest`'s commit, or its tag is a version tag that is
    /// itself up to date; a non-version tag (`cargo-deny`) never counts as up to date by text.
    fn sha_pin_lookup(
        &self,
        gha_dep: &GithubActionsDependency,
        latest: &ConcreteVersion,
    ) -> Option<ShaPinLookup> {
        let (sha, comment) = match &gha_dep.pin {
            Some(PinStyle::Sha { sha, comment }) => {
                (sha, comment.as_ref().map(ShaComment::comment_tag))
            }
            _ => (Self::locked_commit(gha_dep)?, None),
        };
        let index = self.tag_index.get(&gha_dep.name);
        Some(ShaPinLookup::resolve(
            index.as_deref(),
            sha,
            latest,
            comment,
        ))
    }

    /// Whether a SHA pin's trailing `# tag` comment agrees with the repository's `TagIndex`
    /// (#1722). `None` when `gha_dep` is not a SHA pin.
    pub(crate) fn sha_comment_check(
        &self,
        gha_dep: &GithubActionsDependency,
    ) -> Option<CommentCheck> {
        let Some(PinStyle::Sha { sha, comment }) = &gha_dep.pin else {
            return None;
        };
        let index = self.tag_index.get(&gha_dep.name);
        Some(CommentCheck::evaluate(
            index.as_deref(),
            sha,
            comment.as_ref().map(ShaComment::pin_comment),
        ))
    }
}

impl DiagnosticMessages for GithubActionsFormatter {
    fn sibling_match_label(&self) -> &'static str {
        "matched release tag"
    }
}

impl DiagnosticPolicy for GithubActionsFormatter {}

impl SourcePolicy for GithubActionsFormatter {}

impl OsvNaming for GithubActionsFormatter {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::UsesTarget;
    use deps_core::EcosystemId;
    use deps_core::NormalizeName;
    #[cfg(feature = "lsp-responses")]
    use deps_core::NormalizedName;
    use deps_core::lsp_helpers::TagIndex;
    use deps_core::lsp_helpers::{
        CommentMismatch, CommitSha, DependencyGate, RequirementGate, ResolvedPin,
    };
    use deps_core::osv::SiblingCoverage;
    use deps_core::pagination::ListCoverage;
    use deps_core::parser::DependencySource;
    use deps_core::test_util::recognised;
    use deps_core::{Position, Range, VersionReq};
    use std::assert_matches;

    fn formatter() -> GithubActionsFormatter {
        GithubActionsFormatter::new(Arc::new(RepositoryIndexes::default()))
    }

    /// #1347 C1 empirical guard: proves the real `GithubActionsFormatter`'s
    /// tag-pin vulnerability-fix remediation is unaffected by NuGet's `$(...)` no-op fix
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

        let yaml = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v3\n";
        let uri = deps_core::test_util::test_uri("/test/.github/workflows/ci.yml");
        let result = crate::parser::parse_workflow_yaml(yaml, &uri).expect("valid yaml");
        let dep = result
            .dependencies
            .iter()
            .find(|d| d.name().as_str() == "actions/checkout")
            .expect("actions/checkout parsed");
        let version_range = dep.version_range().expect("tag pin has a version range");

        let advisory = std::sync::Arc::new(
            Advisory::new(
                "GHSA-test-0003".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id")
            .with_fixed_versions(vec![OsvVersion::new("v4")]),
        );
        let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
            .with_fix_target_status(UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("v4"),
            });

        let planned = plan_vulnerability_fix(
            dep,
            version_range,
            "v3",
            &dv,
            FixTargetContext::default(),
            &formatter(),
        );

        assert_eq!(
            planned
                .expect("tag-pin fix must still be planned")
                .edit
                .new_text,
            "v4",
            "the real GithubActionsFormatter's SHA/tag-pin remediation must be unaffected \
             by NuGet's format_version_replacing no-op fix"
        );
    }

    // --- #474: hover suppress_package_url / footer regression coverage ---

    #[test]
    fn test_suppress_package_url_local_path_action() {
        let fmt = formatter();
        assert!(fmt.suppress_package_url(&DependencySource::Path {
            path: "./local-action".into(),
        }));
    }

    #[test]
    fn test_suppress_package_url_docker_ref() {
        let fmt = formatter();
        assert!(fmt.suppress_package_url(&DependencySource::Url {
            url: "docker://alpine:3.18".into(),
        }));
    }

    #[test]
    fn test_suppress_package_url_registry_not_suppressed() {
        let fmt = formatter();
        assert!(!fmt.suppress_package_url(&DependencySource::Registry));
    }

    /// A registry mock whose `get_versions` always succeeds with an empty list — a real
    /// GitHub repository whose only tags don't parse as full semver
    /// (`dtolnay/rust-toolchain`'s sole tag `v1`, issue #550), not a fetch failure.
    #[cfg(feature = "lsp-responses")]
    struct EmptyRegistry;

    #[cfg(feature = "lsp-responses")]
    impl deps_core::Registry for EmptyRegistry {
        fn get_versions<'a>(
            &'a self,
            _name: &'a PackageName,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = deps_core::Result<Vec<Box<dyn deps_core::Version>>>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move { Ok(Vec::new()) })
        }

        fn get_latest_matching<'a>(
            &'a self,
            _name: &'a PackageName,
            _req: &'a VersionReq,
            _selection_context: &'a deps_core::SelectionContext,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = deps_core::Result<Option<Box<dyn deps_core::Version>>>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move { Ok(None) })
        }

        fn search_raw<'a>(
            &'a self,
            _query: &'a str,
            _limit: usize,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = deps_core::Result<Vec<Box<dyn deps_core::Metadata>>>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move { Ok(Vec::new()) })
        }
    }

    /// Runs `generate_hover` end-to-end against a real parsed workflow line and the real
    /// `GithubActionsFormatter`, mirroring the fixtures already used by `crate::parser`'s
    /// own unit tests (`./local-action`, `docker://alpine:3.18`,
    /// `octo-org/repo/.github/workflows/x.yml@v1`, `actions/checkout@v4`).
    #[cfg(feature = "lsp-responses")]
    async fn hover_markdown_for(content: &str) -> String {
        use deps_core::freshness::FreshnessSettings;
        use deps_core::lsp_helpers::generate_hover;
        use deps_core::{PublishTime, VersionData};
        use std::collections::HashMap;

        let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
        let parse_result = crate::parser::parse_workflow_yaml(content, &uri).unwrap();
        let cached = HashMap::new();
        let resolved = HashMap::new();
        let fmt = formatter();

        // The dependency's own name range, not a hardcoded line/column, so this works
        // regardless of where the `uses:` line falls.
        let position = deps_core::ParseResult::dependencies(&parse_result)[0]
            .name_range()
            .start;

        let hover = generate_hover(
            &parse_result,
            position.into(),
            VersionData::new(&cached, &resolved),
            &EmptyRegistry,
            &fmt,
            FreshnessSettings::default(),
            PublishTime::now(),
        )
        .await
        .expect("hover should be generated for the dependency on this line");

        hover.markdown().to_string()
    }

    /// Hover escapes every name it renders (`# `/`# [...]` heading) via
    /// `deps_core::lsp_helpers::escape_markdown`, which backslash-escapes all ASCII
    /// punctuation — building the expected heading through the same function keeps these
    /// assertions from hardcoding that escaping rather than testing it.
    #[cfg(feature = "lsp-responses")]
    fn escaped(name: &str) -> String {
        deps_core::lsp_helpers::escape_markdown(name)
    }

    #[cfg(feature = "lsp-responses")]
    #[tokio::test]
    async fn test_hover_local_path_action_has_plain_header_and_no_footer() {
        let markdown = hover_markdown_for("steps:\n  - uses: ./local-action\n").await;
        assert!(
            markdown.starts_with(&format!("# {}\n", escaped("./local-action"))),
            "expected a plain heading, not a dead link; got: {markdown}"
        );
        assert!(!markdown.contains('['), "must not render a markdown link");
        assert!(
            !markdown.contains("Press `Cmd+.`"),
            "a local composite action offers no update code action; got: {markdown}"
        );
    }

    #[cfg(feature = "lsp-responses")]
    #[tokio::test]
    async fn test_hover_docker_ref_has_plain_header_and_no_footer() {
        let markdown = hover_markdown_for("steps:\n  - uses: docker://alpine:3.18\n").await;
        assert!(
            markdown.starts_with(&format!("# {}\n", escaped("docker://alpine:3.18"))),
            "expected a plain heading, not a dead link; got: {markdown}"
        );
        assert!(!markdown.contains('['), "must not render a markdown link");
        assert!(
            !markdown.contains("Press `Cmd+.`"),
            "a Docker ref offers no update code action; got: {markdown}"
        );
    }

    #[cfg(feature = "lsp-responses")]
    #[tokio::test]
    async fn test_hover_reusable_workflow_keeps_real_link() {
        let markdown = hover_markdown_for(
            "jobs:\n  call:\n    uses: octo-org/repo/.github/workflows/x.yml@v1\n",
        )
        .await;
        assert!(
            markdown.starts_with(&format!(
                "# [{}](https://github.com/octo-org/repo)\n",
                escaped("octo-org/repo")
            )),
            "reusable-workflow calls resolve to a real owner/repo identity and keep their \
             link; got: {markdown}"
        );
    }

    /// #550: a resolvable Registry source whose live fetch genuinely succeeds with zero
    /// entries (e.g. `dtolnay/rust-toolchain`, whose only tag `v1` isn't full semver)
    /// must keep its link but must NOT show the update footer — there's nothing to
    /// update to, so advertising `Cmd+.` would be misleading. Supersedes this test's
    /// pre-#550 name and assertion, which locked in exactly that bug.
    #[cfg(feature = "lsp-responses")]
    #[tokio::test]
    async fn test_hover_registry_action_keeps_link_no_footer_when_versions_empty() {
        let markdown = hover_markdown_for("steps:\n  - uses: actions/checkout@v4\n").await;
        assert!(
            markdown.starts_with(&format!(
                "# [{}](https://github.com/actions/checkout)\n",
                escaped("actions/checkout")
            )),
            "non-regression: a normal Registry-sourced action keeps its link; got: {markdown}"
        );
        assert!(
            !markdown.contains("**Recent versions**"),
            "an empty live version list must not render an empty section header; got: {markdown}"
        );
        assert!(
            !markdown.contains("Press `Cmd+.`"),
            "a resolvable Registry source with zero live versions and nothing cached has \
             no update code action to advertise; got: {markdown}"
        );
    }

    /// Non-regression companion to the above (#474's original contract): a resolvable
    /// Registry source whose live fetch returns real version data must still show the
    /// update footer.
    #[cfg(feature = "lsp-responses")]
    #[tokio::test]
    async fn test_hover_registry_action_keeps_footer_when_versions_present() {
        use deps_core::freshness::FreshnessSettings;
        use deps_core::lsp_helpers::generate_hover;
        use deps_core::{PublishTime, VersionData};
        use std::collections::HashMap;

        struct OneVersionRegistry;

        impl deps_core::Registry for OneVersionRegistry {
            fn get_versions<'a>(
                &'a self,
                _name: &'a PackageName,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = deps_core::Result<Vec<Box<dyn deps_core::Version>>>,
                        > + Send
                        + 'a,
                >,
            > {
                Box::pin(async move {
                    Ok(vec![Box::new(crate::types::GithubActionsVersion {
                        version: "v4.2.0".into(),
                        sha: deps_core::lsp_helpers::CommitSha::parse(&"a".repeat(40)).unwrap(),
                        prerelease: false,
                        published_at: None,
                    }) as Box<dyn deps_core::Version>])
                })
            }

            fn get_latest_matching<'a>(
                &'a self,
                _name: &'a PackageName,
                _req: &'a VersionReq,
                _selection_context: &'a deps_core::SelectionContext,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = deps_core::Result<Option<Box<dyn deps_core::Version>>>,
                        > + Send
                        + 'a,
                >,
            > {
                Box::pin(async move { Ok(None) })
            }

            fn search_raw<'a>(
                &'a self,
                _query: &'a str,
                _limit: usize,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = deps_core::Result<Vec<Box<dyn deps_core::Metadata>>>,
                        > + Send
                        + 'a,
                >,
            > {
                Box::pin(async move { Ok(Vec::new()) })
            }
        }

        let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
        let content = "steps:\n  - uses: actions/checkout@v4\n";
        let parse_result = crate::parser::parse_workflow_yaml(content, &uri).unwrap();
        let cached = HashMap::new();
        let resolved = HashMap::new();
        let fmt = formatter();
        let position = deps_core::ParseResult::dependencies(&parse_result)[0]
            .name_range()
            .start;

        let hover = generate_hover(
            &parse_result,
            position.into(),
            VersionData::new(&cached, &resolved),
            &OneVersionRegistry,
            &fmt,
            FreshnessSettings::default(),
            PublishTime::now(),
        )
        .await
        .expect("hover should be generated for the dependency on this line");

        let content = hover.markdown();
        assert!(
            content.contains("**Recent versions**"),
            "a non-empty live version list must render the section; got: {}",
            content
        );
        assert!(
            content.contains("Press `Cmd+.`"),
            "a resolvable Registry source with real live version data must still show \
             the update footer; got: {}",
            content
        );
    }

    fn dep(pin: Option<PinStyle>, name: &str) -> GithubActionsDependency {
        GithubActionsDependency {
            name: name.into(),
            name_range: Range::new(Position::new(0, 0), Position::new(0, 1)),
            version_req: Some("v4".into()),
            version_range: Some(Range::new(Position::new(0, 0), Position::new(0, 1))),
            pin,
            source: DependencySource::Registry,
            is_plain_scalar: true,
            is_last_on_line: true,
            target: UsesTarget::Action,
            called_path: None,
            lock: LockCoverage::Unmanaged,
        }
    }

    /// End-to-end regression for issue #907: a SHA-pinned `uses:` ref annotated with the
    /// common `# vX` (major-only) comment convention must produce a real "outdated" inlay
    /// hint, not silently emit nothing. Before the fix, `read_sha_pin_tail` accepted only
    /// a full `major.minor.patch` comment, so this exact real-world shape degraded to an
    /// unresolvable bare-SHA requirement and `generate_inlay_hints` emitted no hint at all
    /// (`RequirementStatus::Unresolved`).
    #[cfg(feature = "lsp-responses")]
    #[tokio::test]
    async fn test_inlay_hint_sha_pin_with_major_only_comment_tag_shows_outdated() {
        use deps_core::{EcosystemConfig, VersionData};
        use std::collections::HashMap;
        use tower_lsp_server::ls_types::InlayHintLabel;

        let sha = "d23441a48e516b6c34aea4fa41551a30e30af803";
        let content = format!("steps:\n  - uses: actions/checkout@{sha} # v6\n");
        let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
        let parse_result = crate::parser::parse_workflow_yaml(&content, &uri).unwrap();
        let fmt = formatter();

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("actions/checkout"),
            deps_core::PackageVersions::latest_only("v7.0.1"),
        );
        let resolved_versions = HashMap::new();

        let config = EcosystemConfig::default();
        let hints = deps_core::lsp_helpers::generate_inlay_hints(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            deps_core::FreshnessSettings::Disabled,
            deps_core::LoadingState::Loaded,
            &config,
            &fmt,
        );

        assert_eq!(hints.len(), 1, "expected one inlay hint, got: {hints:?}");
        match &hints[0].label {
            InlayHintLabel::String(text) => {
                assert!(
                    text.contains("v7.0.1"),
                    "expected an outdated hint naming the latest version, got: {text}"
                );
            }
            other => panic!("expected string label, got: {other:?}"),
        }
    }

    /// Companion to the major-only case above at major.minor precision (`# v2.9`) — the
    /// other real-world precision `is_partial_semver_shaped` accepts, through the full
    /// `generate_inlay_hints` pipeline rather than only the parser level.
    #[cfg(feature = "lsp-responses")]
    #[tokio::test]
    async fn test_inlay_hint_sha_pin_with_major_minor_comment_tag_shows_outdated() {
        use deps_core::{EcosystemConfig, VersionData};
        use std::collections::HashMap;
        use tower_lsp_server::ls_types::InlayHintLabel;

        let sha = "6b69fcf40e9b5fb17adeb57e4b6ecd020649a239";
        let content =
            format!("steps:\n  - uses: obi1kenobi/cargo-semver-checks-action@{sha} # v2.9\n");
        let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
        let parse_result = crate::parser::parse_workflow_yaml(&content, &uri).unwrap();
        let fmt = formatter();

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            NormalizedName::for_test("obi1kenobi/cargo-semver-checks-action"),
            deps_core::PackageVersions::latest_only("v3.1.0"),
        );
        let resolved_versions = HashMap::new();

        let config = EcosystemConfig::default();
        let hints = deps_core::lsp_helpers::generate_inlay_hints(
            &parse_result,
            VersionData::new(&cached_versions, &resolved_versions),
            deps_core::FreshnessSettings::Disabled,
            deps_core::LoadingState::Loaded,
            &config,
            &fmt,
        );

        assert_eq!(hints.len(), 1, "expected one inlay hint, got: {hints:?}");
        match &hints[0].label {
            InlayHintLabel::String(text) => {
                assert!(
                    text.contains("v3.1.0"),
                    "expected an outdated hint naming the latest version, got: {text}"
                );
            }
            other => panic!("expected string label, got: {other:?}"),
        }
    }

    /// #907 review S2: a comment-annotated SHA pin's status must prefer the
    /// registry-confirmed tag (`TagIndex.sha_to_tag`) over trusting the comment text,
    /// when the tag index actually has an entry for that SHA. Here the SHA is really
    /// `v4.0.0` (registry ground truth) even though its comment says `v4` — against a
    /// `latest` of `v4.3.1`, the naive comment-only comparison would say "up to date"
    /// (major matches), but the ground-truth-aware path must say "outdated".
    #[test]
    fn test_requirement_status_for_sha_pin_prefers_tag_index_ground_truth_over_comment() {
        let sha = "a".repeat(40);
        let fmt = formatter();
        let mut index = TagIndex::default();
        index.insert_sha_pin(
            CommitSha::parse(&sha).unwrap(),
            deps_core::lsp_helpers::ResolvedPin::most_specific(deps_core::ConcreteVersion::new(
                "v4.0.0",
            )),
        );
        fmt.tag_index
            .insert(PackageName::new("actions/checkout"), Arc::new(index));

        let d = dep(
            Some(PinStyle::sha_for_test(&sha, Some("v4"))),
            "actions/checkout",
        );

        // Confirms the naive comment-only path would say "up to date" here, so this test
        // exercises a genuine divergence, not a case where both paths happen to agree.
        assert_eq!(
            fmt.requirement_status(&VersionReq::new("v4"), &ConcreteVersion::new("v4.3.1")),
            RequirementStatus::UpToDate
        );

        assert_eq!(
            fmt.requirement_status_for(&d, &VersionReq::new("v4"), &ConcreteVersion::new("v4.3.1")),
            RequirementStatus::Outdated,
            "ground-truth tag v4.0.0 is behind latest v4.3.1; must not trust the stale v4 comment"
        );
    }

    /// #1644: an oversized `requirement` must short-circuit to `Unresolved` before ever
    /// consulting the `TagIndex`, even when the SHA has a real, resolvable ground-truth tag
    /// there — mirrors the divergence test above (same ground-truth tag `v4.0.0`, `latest`
    /// `v4.3.1`) but with a `requirement` past `MAX_REQUIREMENT_LEN`, proving the oversized
    /// gate wins over the ground-truth lookup rather than being silently bypassed by it.
    #[test]
    fn test_requirement_status_for_sha_pin_oversized_requirement_is_unresolved() {
        use deps_core::lsp_helpers::MAX_REQUIREMENT_LEN;

        let sha = "a".repeat(40);
        let fmt = formatter();
        let mut index = TagIndex::default();
        index.insert_sha_pin(
            CommitSha::parse(&sha).unwrap(),
            deps_core::lsp_helpers::ResolvedPin::most_specific(deps_core::ConcreteVersion::new(
                "v4.0.0",
            )),
        );
        fmt.tag_index
            .insert(PackageName::new("actions/checkout"), Arc::new(index));

        let d = dep(
            Some(PinStyle::sha_for_test(&sha, Some("v4"))),
            "actions/checkout",
        );

        let oversized = VersionReq::new("1".repeat(MAX_REQUIREMENT_LEN + 1));
        assert_eq!(
            fmt.requirement_status_for(&d, &oversized, &ConcreteVersion::new("v4.3.1")),
            RequirementStatus::Unresolved,
            "oversized requirement must be reported Unresolved, not resolved via the \
             TagIndex ground truth"
        );
    }

    /// #1652: the gated boolean entry point treats an oversized requirement as up to date
    /// (unmodellable, consistent with `Unresolved` from `requirement_status`), not outdated.
    #[test]
    fn test_is_requirement_up_to_date_oversized_requirement_is_up_to_date() {
        use deps_core::lsp_helpers::MAX_REQUIREMENT_LEN;

        let oversized = VersionReq::new("1".repeat(MAX_REQUIREMENT_LEN + 1));

        assert!(formatter().is_requirement_up_to_date(&oversized, &ConcreteVersion::new("2.0.0")));

        // At-cap control: exactly `MAX_REQUIREMENT_LEN` still reaches the hook, which reports
        // an all-digit requirement with extra leading components outdated.
        let at_cap = VersionReq::new("1".repeat(MAX_REQUIREMENT_LEN));
        assert!(!formatter().is_requirement_up_to_date(&at_cap, &ConcreteVersion::new("2.0.0")));
    }

    /// #1652 critic M2: an oversized `TagIndex` ground-truth tag is unmodellable, so the status
    /// is `Unresolved` — it must not fall back to trusting the (possibly stale) comment (#907).
    #[test]
    fn test_requirement_status_for_sha_pin_oversized_ground_truth_tag_is_unresolved() {
        use deps_core::lsp_helpers::MAX_REQUIREMENT_LEN;

        let sha = "a".repeat(40);
        let fmt = formatter();
        let mut index = TagIndex::default();
        index.insert_sha_pin(
            CommitSha::parse(&sha).unwrap(),
            deps_core::lsp_helpers::ResolvedPin::most_specific(deps_core::ConcreteVersion::new(
                format!("v{}", "1".repeat(MAX_REQUIREMENT_LEN)),
            )),
        );
        fmt.tag_index
            .insert(PackageName::new("actions/checkout"), Arc::new(index));

        let d = dep(
            Some(PinStyle::sha_for_test(&sha, Some("v4"))),
            "actions/checkout",
        );

        assert_eq!(
            fmt.requirement_status_for(&d, &VersionReq::new("v4"), &ConcreteVersion::new("v4.3.1")),
            RequirementStatus::Unresolved
        );
    }

    /// #907 review C1: the parser's comment-tag rule only requires the `#` to be
    /// *preceded* by whitespace, so a two-space or tab gap before the `#` is a valid
    /// comment. The parsed pin must still reach the `TagIndex` ground truth, or it falls
    /// back to trusting the (possibly stale) comment — reopening exactly the false-`UpToDate`
    /// gap S2 fixed.
    #[test]
    fn test_requirement_status_for_sha_pin_ground_truth_survives_non_single_space_gap() {
        let sha = "a".repeat(40);
        let fmt = formatter();
        let mut index = TagIndex::default();
        index.insert_sha_pin(
            CommitSha::parse(&sha).unwrap(),
            deps_core::lsp_helpers::ResolvedPin::most_specific(deps_core::ConcreteVersion::new(
                "v4.0.0",
            )),
        );
        fmt.tag_index
            .insert(PackageName::new("actions/checkout"), Arc::new(index));

        for gap in ["  ", "\t"] {
            let content = format!("steps:\n  - uses: actions/checkout@{sha}{gap}# v4\n");
            let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
            let parsed = crate::parser::parse_workflow_yaml(&content, &uri).unwrap();
            let d = &parsed.dependencies[0];
            assert_eq!(
                fmt.requirement_status_for(
                    d,
                    &VersionReq::new("v4"),
                    &ConcreteVersion::new("v4.3.1")
                ),
                RequirementStatus::Outdated,
                "must still reach the tag_index ground truth (v4.0.0, outdated) through a \
                 non-single-space gap: {gap:?}"
            );
        }
    }

    /// Companion to the above: on a `TagIndex` miss (SHA not indexed — e.g. cold cache
    /// before the registry fetch populates it), `requirement_status_for` must fall back
    /// to trusting the comment text exactly as `requirement_status` already does, not
    /// silently downgrade to `Unresolved`.
    #[test]
    fn test_requirement_status_for_sha_pin_falls_back_to_comment_on_tag_index_miss() {
        let sha = "a".repeat(40);
        let fmt = formatter();
        let d = dep(
            Some(PinStyle::sha_for_test(&sha, Some("v4"))),
            "actions/checkout",
        );

        assert_eq!(
            fmt.requirement_status_for(&d, &VersionReq::new("v4"), &ConcreteVersion::new("v4.3.1")),
            RequirementStatus::UpToDate,
            "no TagIndex entry: falls back to the comment-trusting path"
        );
    }

    // --- #1720: full-SHA pin absent from the release TagIndex ---

    const LATEST_SHA_1720: &str = "3333333333333333333333333333333333333333";
    const OLD_SHA_1720: &str = "4444444444444444444444444444444444444444";
    const MISSING_SHA_1720: &str = "5555555555555555555555555555555555555555";

    fn fmt_with_release_index_1720(extra: &[(&str, &str)]) -> GithubActionsFormatter {
        let fmt = formatter();
        let mut tags = vec![("v2.87.22", LATEST_SHA_1720), ("v2.87.21", OLD_SHA_1720)];
        tags.extend_from_slice(extra);
        let commits: Vec<(&str, CommitSha)> = tags
            .iter()
            .map(|(tag, sha)| (*tag, CommitSha::parse(sha).unwrap()))
            .collect();
        let index = TagIndex::from_tags(commits.iter().map(|(tag, sha)| (*tag, sha)));
        fmt.tag_index.insert(
            PackageName::new("EmbarkStudios/cargo-deny-action"),
            Arc::new(index),
        );
        fmt
    }

    fn sha_pin_1720(sha: &str, comment_tag: Option<&str>) -> GithubActionsDependency {
        let mut d = dep(
            Some(PinStyle::sha_for_test(sha, comment_tag)),
            "EmbarkStudios/cargo-deny-action",
        );
        d.version_req = Some(comment_tag.map_or_else(|| sha.into(), Into::into));
        d
    }

    fn status_1720(fmt: &GithubActionsFormatter, d: &GithubActionsDependency) -> RequirementStatus {
        let req = d.version_req.clone().unwrap();
        fmt.requirement_status_for(d, &req, &ConcreteVersion::new("v2.87.22"))
    }

    #[test]
    fn test_sha_pin_missing_from_populated_index_commentless_is_outdated() {
        let fmt = fmt_with_release_index_1720(&[]);
        let d = sha_pin_1720(MISSING_SHA_1720, None);
        assert_eq!(status_1720(&fmt, &d), RequirementStatus::Outdated);
    }

    #[test]
    fn test_sha_pin_non_version_comment_missing_from_index_is_outdated() {
        let fmt = fmt_with_release_index_1720(&[]);
        let content = format!(
            "steps:\n  - uses: EmbarkStudios/cargo-deny-action@{MISSING_SHA_1720} # cargo-deny\n"
        );
        let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
        let parsed = crate::parser::parse_workflow_yaml(&content, &uri).unwrap();
        let d = parsed.dependencies.first().expect("one dependency");
        assert_matches!(d.pin, Some(PinStyle::Sha { comment: None, .. }));
        assert_eq!(status_1720(&fmt, d), RequirementStatus::Outdated);
    }

    #[test]
    fn test_sha_pin_version_comment_missing_from_index_is_outdated() {
        let fmt = fmt_with_release_index_1720(&[]);
        assert_eq!(
            status_1720(&fmt, &sha_pin_1720(MISSING_SHA_1720, Some("v2.87.22"))),
            RequirementStatus::Outdated
        );
        assert_eq!(
            status_1720(&fmt, &sha_pin_1720(MISSING_SHA_1720, Some("v2.87.20"))),
            RequirementStatus::Outdated
        );
    }

    #[test]
    fn test_sha_pin_uppercase_hex_matches_lowercase_index() {
        let fmt =
            fmt_with_release_index_1720(&[("v2.87.0", "abcdefabcdefabcdefabcdefabcdefabcdefabcd")]);
        let upper_old = sha_pin_1720("ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD", None);
        assert_eq!(status_1720(&fmt, &upper_old), RequirementStatus::Outdated);

        let fmt = formatter();
        let latest = CommitSha::parse("abcdefabcdefabcdefabcdefabcdefabcdefabcd").unwrap();
        fmt.tag_index.insert(
            PackageName::new("EmbarkStudios/cargo-deny-action"),
            Arc::new(TagIndex::from_tags([("v2.87.22", &latest)])),
        );
        let upper_latest = sha_pin_1720("ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD", None);
        assert_eq!(
            status_1720(&fmt, &upper_latest),
            RequirementStatus::UpToDate
        );
    }

    #[test]
    fn test_sha_pin_two_releases_on_latest_commit_is_up_to_date() {
        let fmt = fmt_with_release_index_1720(&[("v2.87.21", LATEST_SHA_1720)]);
        let d = sha_pin_1720(LATEST_SHA_1720, None);
        assert_eq!(status_1720(&fmt, &d), RequirementStatus::UpToDate);
    }

    /// #1730: a commit tagged only by a floating alias that no longer tracks latest is outdated,
    /// however the alias text prefix-matches `latest`.
    #[test]
    fn test_sha_pin_tagged_only_by_outdated_floating_tag_is_outdated() {
        for floating in ["v2", "v2.87", "2", "v1"] {
            let fmt = fmt_with_release_index_1720(&[(floating, MISSING_SHA_1720)]);
            for comment in [None, Some("v2"), Some("v2.87.22")] {
                assert_eq!(
                    status_1720(&fmt, &sha_pin_1720(MISSING_SHA_1720, comment)),
                    RequirementStatus::Outdated,
                    "{floating} {comment:?}"
                );
            }
        }
    }

    #[test]
    fn test_sha_pin_floating_alias_beside_exact_old_release_is_outdated() {
        let fmt = fmt_with_release_index_1720(&[("v2", OLD_SHA_1720)]);
        assert_eq!(
            status_1720(&fmt, &sha_pin_1720(OLD_SHA_1720, None)),
            RequirementStatus::Outdated
        );
    }

    #[test]
    fn test_sha_pin_tag_at_or_above_latest_is_up_to_date() {
        for ahead in ["v2.87.23", "v2.88", "v3", "v3.0.0-rc1", "v2.100.0"] {
            let fmt = fmt_with_release_index_1720(&[(ahead, MISSING_SHA_1720)]);
            assert_eq!(
                status_1720(&fmt, &sha_pin_1720(MISSING_SHA_1720, None)),
                RequirementStatus::UpToDate,
                "{ahead}"
            );
        }
    }

    #[test]
    fn test_sha_pin_floating_alias_on_latest_commit_is_up_to_date() {
        let fmt = fmt_with_release_index_1720(&[("v2", LATEST_SHA_1720)]);
        assert_eq!(
            status_1720(&fmt, &sha_pin_1720(LATEST_SHA_1720, Some("v2"))),
            RequirementStatus::UpToDate
        );
    }

    #[test]
    fn test_sha_pin_populated_but_empty_index_stays_unresolved() {
        let fmt = formatter();
        fmt.tag_index.insert(
            PackageName::new("EmbarkStudios/cargo-deny-action"),
            Arc::new(TagIndex::default()),
        );
        let d = sha_pin_1720(MISSING_SHA_1720, None);
        assert_eq!(status_1720(&fmt, &d), RequirementStatus::Unresolved);
    }

    #[test]
    fn test_sha_pin_index_without_latest_tag_is_outdated() {
        let fmt = formatter();
        let old = CommitSha::parse(OLD_SHA_1720).unwrap();
        fmt.tag_index.insert(
            PackageName::new("EmbarkStudios/cargo-deny-action"),
            Arc::new(TagIndex::from_tags([("v2.87.21", &old)])),
        );
        for sha in [MISSING_SHA_1720, OLD_SHA_1720] {
            assert_eq!(
                status_1720(&fmt, &sha_pin_1720(sha, None)),
                RequirementStatus::Outdated,
                "{sha}"
            );
        }
    }

    #[test]
    fn test_short_sha_pin_is_never_outdated() {
        let fmt = fmt_with_release_index_1720(&[]);
        let content = "steps:\n  - uses: EmbarkStudios/cargo-deny-action@abcdef1\n";
        let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
        let parsed = crate::parser::parse_workflow_yaml(content, &uri).unwrap();
        let d = parsed.dependencies.first().expect("one dependency");
        assert_eq!(status_1720(&fmt, d), RequirementStatus::Unresolved);
    }

    #[test]
    fn test_sha_pin_commentless_on_latest_commit_is_up_to_date() {
        let fmt = fmt_with_release_index_1720(&[]);
        let d = sha_pin_1720(LATEST_SHA_1720, None);
        assert_eq!(status_1720(&fmt, &d), RequirementStatus::UpToDate);
    }

    #[test]
    fn test_sha_pin_commentless_on_older_release_is_outdated() {
        let fmt = fmt_with_release_index_1720(&[]);
        let d = sha_pin_1720(OLD_SHA_1720, None);
        assert_eq!(status_1720(&fmt, &d), RequirementStatus::Outdated);
    }

    #[test]
    fn test_sha_pin_only_non_version_tag_on_old_commit_is_outdated() {
        let fmt = fmt_with_release_index_1720(&[("cargo-deny", MISSING_SHA_1720)]);
        let d = sha_pin_1720(MISSING_SHA_1720, None);
        assert_eq!(status_1720(&fmt, &d), RequirementStatus::Outdated);
    }

    #[test]
    fn test_sha_pin_non_version_tag_on_latest_commit_is_up_to_date() {
        let fmt = fmt_with_release_index_1720(&[("cargo-deny", LATEST_SHA_1720)]);
        let d = sha_pin_1720(LATEST_SHA_1720, None);
        assert_eq!(status_1720(&fmt, &d), RequirementStatus::UpToDate);
    }

    #[test]
    fn test_sha_pin_commentless_cold_cache_stays_unresolved() {
        let fmt = formatter();
        let d = sha_pin_1720(MISSING_SHA_1720, None);
        assert_eq!(status_1720(&fmt, &d), RequirementStatus::Unresolved);
    }

    // --- #1722: comment-vs-SHA verdict ---

    fn check_1722(fmt: &GithubActionsFormatter, d: &GithubActionsDependency) -> CommentCheck {
        fmt.sha_comment_check(d).expect("full-SHA pin")
    }

    fn mismatch_1722(check: CommentCheck) -> Option<CommentMismatch> {
        match check {
            CommentCheck::Mismatch(kind) => Some(kind),
            CommentCheck::NoComment | CommentCheck::Unverifiable | CommentCheck::Confirmed => None,
        }
    }

    fn fmt_with_coverage_1722(coverage: ListCoverage) -> GithubActionsFormatter {
        let fmt = formatter();
        let latest = CommitSha::parse(LATEST_SHA_1720).unwrap();
        let old = CommitSha::parse(OLD_SHA_1720).unwrap();
        let index = TagIndex::from_tags([("v2.87.22", &latest), ("v2.87.21", &old)])
            .with_coverage(coverage);
        fmt.tag_index.insert(
            PackageName::new("EmbarkStudios/cargo-deny-action"),
            Arc::new(index),
        );
        fmt
    }

    #[test]
    fn test_comment_check_no_comment() {
        let fmt = fmt_with_release_index_1720(&[]);
        let d = sha_pin_1720(MISSING_SHA_1720, None);
        assert_eq!(check_1722(&fmt, &d), CommentCheck::NoComment);
    }

    #[test]
    fn test_comment_check_confirmed_exact_and_uppercase() {
        let fmt = fmt_with_release_index_1720(&[]);
        let d = sha_pin_1720(OLD_SHA_1720, Some("v2.87.21"));
        assert_eq!(check_1722(&fmt, &d), CommentCheck::Confirmed);

        let fmt = formatter();
        let sha = CommitSha::parse("abcdefabcdefabcdefabcdefabcdefabcdefabcd").unwrap();
        fmt.tag_index.insert(
            PackageName::new("EmbarkStudios/cargo-deny-action"),
            Arc::new(TagIndex::from_tags([("v2.87.22", &sha)])),
        );
        let d = sha_pin_1720("ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD", Some("v2.87.22"));
        assert_eq!(check_1722(&fmt, &d), CommentCheck::Confirmed);
    }

    #[test]
    fn test_comment_check_partial_precision_comment_is_confirmed() {
        let fmt = fmt_with_release_index_1720(&[]);
        for comment in ["v2", "v2.87"] {
            let d = sha_pin_1720(LATEST_SHA_1720, Some(comment));
            assert_eq!(check_1722(&fmt, &d), CommentCheck::Confirmed, "{comment}");
        }
    }

    #[test]
    fn test_comment_check_other_tag_is_mismatch() {
        let fmt = fmt_with_release_index_1720(&[]);
        let d = sha_pin_1720(LATEST_SHA_1720, Some("v2.87.20"));
        assert_eq!(
            mismatch_1722(check_1722(&fmt, &d)),
            Some(CommentMismatch::ShaIsOtherTag {
                actual: ConcreteVersion::new("v2.87.22")
            })
        );
    }

    #[test]
    fn test_comment_check_v_prefix_and_case_do_not_cause_mismatch() {
        let fmt = fmt_with_release_index_1720(&[]);
        for comment in ["2.87.22", "V2.87.22", "v2.87.22"] {
            let d = sha_pin_1720(LATEST_SHA_1720, Some(comment));
            assert_eq!(check_1722(&fmt, &d), CommentCheck::Confirmed, "{comment}");
        }

        let unprefixed = formatter();
        let sha = CommitSha::parse(OLD_SHA_1720).unwrap();
        unprefixed.tag_index.insert(
            PackageName::new("EmbarkStudios/cargo-deny-action"),
            Arc::new(TagIndex::from_tags([("4.1.0", &sha)])),
        );
        for comment in ["v4.1.0", "V4.1.0", "4.1.0"] {
            let d = sha_pin_1720(OLD_SHA_1720, Some(comment));
            assert_eq!(
                check_1722(&unprefixed, &d),
                CommentCheck::Confirmed,
                "{comment}"
            );
        }
    }

    #[test]
    fn test_comment_check_prerelease_tag_is_not_named_by_a_prefix_comment() {
        let fmt = formatter();
        let sha = CommitSha::parse(OLD_SHA_1720).unwrap();
        fmt.tag_index.insert(
            PackageName::new("EmbarkStudios/cargo-deny-action"),
            Arc::new(TagIndex::from_tags([("v4.3.1-rc.1", &sha)])),
        );
        let prefix = sha_pin_1720(OLD_SHA_1720, Some("v4.3"));
        assert_eq!(
            mismatch_1722(check_1722(&fmt, &prefix)),
            Some(CommentMismatch::ShaIsOtherTag {
                actual: ConcreteVersion::new("v4.3.1-rc.1")
            })
        );
        let exact = sha_pin_1720(OLD_SHA_1720, Some("v4.3.1-rc.1"));
        assert_eq!(check_1722(&fmt, &exact), CommentCheck::Confirmed);
    }

    #[test]
    fn test_comment_check_moving_major_drift_is_confirmed() {
        let fmt = formatter();
        let latest = CommitSha::parse(LATEST_SHA_1720).unwrap();
        let other = CommitSha::parse(OLD_SHA_1720).unwrap();
        fmt.tag_index.insert(
            PackageName::new("EmbarkStudios/cargo-deny-action"),
            Arc::new(TagIndex::from_tags([("v2", &other), ("v2.87.22", &latest)])),
        );
        let d = sha_pin_1720(LATEST_SHA_1720, Some("v2"));
        assert_eq!(check_1722(&fmt, &d), CommentCheck::Confirmed);
    }

    #[test]
    fn test_comment_check_partial_comment_of_other_line_is_mismatch() {
        let fmt = fmt_with_release_index_1720(&[]);
        for comment in ["v3", "v2.86"] {
            let d = sha_pin_1720(LATEST_SHA_1720, Some(comment));
            assert_eq!(
                mismatch_1722(check_1722(&fmt, &d)),
                Some(CommentMismatch::ShaIsOtherTag {
                    actual: ConcreteVersion::new("v2.87.22")
                }),
                "{comment}"
            );
        }
    }

    #[test]
    fn test_comment_check_sha_absent_from_complete_index_is_mismatch() {
        let fmt = fmt_with_release_index_1720(&[]);
        for comment in ["v2.87.22", "v2.87.20"] {
            let d = sha_pin_1720(MISSING_SHA_1720, Some(comment));
            assert_eq!(
                mismatch_1722(check_1722(&fmt, &d)),
                Some(CommentMismatch::ShaNotInIndex),
                "{comment}"
            );
        }
    }

    #[test]
    fn test_comment_check_cold_and_empty_index_are_unverifiable() {
        let fmt = formatter();
        let d = sha_pin_1720(MISSING_SHA_1720, Some("v2.87.22"));
        assert_eq!(check_1722(&fmt, &d), CommentCheck::Unverifiable);
        assert_eq!(status_1720(&fmt, &d), RequirementStatus::UpToDate);

        fmt.tag_index.insert(
            PackageName::new("EmbarkStudios/cargo-deny-action"),
            Arc::new(TagIndex::default()),
        );
        assert_eq!(check_1722(&fmt, &d), CommentCheck::Unverifiable);
        assert_eq!(status_1720(&fmt, &d), RequirementStatus::UpToDate);
    }

    #[test]
    fn test_truncated_index_absent_sha_is_unverifiable_not_outdated() {
        let fmt = fmt_with_coverage_1722(ListCoverage::Truncated);

        let commentless = sha_pin_1720(MISSING_SHA_1720, None);
        assert_eq!(
            status_1720(&fmt, &commentless),
            RequirementStatus::Unresolved
        );
        assert_eq!(check_1722(&fmt, &commentless), CommentCheck::NoComment);

        let contradicted = sha_pin_1720(MISSING_SHA_1720, Some("v2.87.22"));
        assert_eq!(
            status_1720(&fmt, &contradicted),
            RequirementStatus::Unresolved
        );
        assert_eq!(
            mismatch_1722(check_1722(&fmt, &contradicted)),
            Some(CommentMismatch::CommentNamesOtherCommit)
        );
    }

    /// #1762: a spelling variant of a tag the truncated index maps elsewhere is contradicted
    /// too (no `v` prefix, upper-case `V`, build metadata).
    #[test]
    fn test_truncated_index_contradicts_spelling_variants_of_a_tag_elsewhere() {
        let fmt = fmt_with_coverage_1722(ListCoverage::Truncated);
        for comment in ["2.87.22", "V2.87.22", "v2.87.22+x"] {
            let d = sha_pin_1720(MISSING_SHA_1720, Some(comment));
            assert_eq!(
                mismatch_1722(check_1722(&fmt, &d)),
                Some(CommentMismatch::CommentNamesOtherCommit),
                "{comment}"
            );
            assert_eq!(
                status_1720(&fmt, &d),
                RequirementStatus::Unresolved,
                "{comment}"
            );
        }
    }

    /// #1762: only a full-version comment that the truncated index maps elsewhere is
    /// contradicted; a moving alias and an unlisted version stay unverifiable. #1766: the SHA the
    /// truncated list does not reach never reads up to date from such a comment, whatever its
    /// shape, while an outdated comment stays outdated.
    #[test]
    fn test_truncated_index_moving_alias_and_unlisted_comments_stay_unverifiable() {
        let fmt = fmt_with_coverage_1722(ListCoverage::Truncated);
        for (comment, expected) in [
            ("v2", RequirementStatus::Unresolved),
            ("v2.87", RequirementStatus::Unresolved),
            ("v99.0.0", RequirementStatus::Unresolved),
            ("v99", RequirementStatus::Unresolved),
            ("v2.80.0", RequirementStatus::Outdated),
        ] {
            let d = sha_pin_1720(MISSING_SHA_1720, Some(comment));
            assert_eq!(
                check_1722(&fmt, &d),
                CommentCheck::Unverifiable,
                "{comment}"
            );
            assert_eq!(status_1720(&fmt, &d), expected, "{comment}");
        }
    }

    /// #1762: a comment naming the pinned commit's own tag is never contradicted.
    #[test]
    fn test_truncated_index_comment_naming_own_commit_is_confirmed() {
        let fmt = fmt_with_coverage_1722(ListCoverage::Truncated);
        let d = sha_pin_1720(LATEST_SHA_1720, Some("v2.87.22"));
        assert_eq!(check_1722(&fmt, &d), CommentCheck::Confirmed);
        assert_eq!(status_1720(&fmt, &d), RequirementStatus::UpToDate);
    }

    #[test]
    fn test_truncated_index_present_sha_is_still_verified() {
        let fmt = fmt_with_coverage_1722(ListCoverage::Truncated);

        let ok = sha_pin_1720(OLD_SHA_1720, Some("v2.87.21"));
        assert_eq!(check_1722(&fmt, &ok), CommentCheck::Confirmed);
        assert_eq!(status_1720(&fmt, &ok), RequirementStatus::Outdated);

        let wrong = sha_pin_1720(OLD_SHA_1720, Some("v2.87.22"));
        assert_eq!(
            mismatch_1722(check_1722(&fmt, &wrong)),
            Some(CommentMismatch::ShaIsOtherTag {
                actual: ConcreteVersion::new("v2.87.21")
            })
        );
    }

    // --- #1740: pre-release pins against the newest release ---

    #[test]
    fn test_prerelease_tag_pin_is_outdated_against_newest_release() {
        let fmt = formatter();
        let latest = ConcreteVersion::new("v7.0.0");
        for pinned in ["v2-beta", "v3.0.0-rc.1", "v2.1-rc", "v6.9.9"] {
            assert_eq!(
                fmt.requirement_status(&VersionReq::new(pinned), &latest),
                RequirementStatus::Outdated,
                "{pinned}"
            );
        }
        for pinned in ["v7", "v7.0", "v7.0.0", "7.0.0", "v8-beta"] {
            assert_eq!(
                fmt.requirement_status(&VersionReq::new(pinned), &latest),
                RequirementStatus::UpToDate,
                "{pinned}"
            );
        }
    }

    /// impl-critic S1: a tag-shaped ref that is no version (a release-line branch like `v1.x`)
    /// or a variant tag (`v3-node20`) stays "not outdated", so no update is planned for it.
    #[test]
    fn test_non_version_tag_shaped_refs_are_not_outdated() {
        let fmt = formatter();
        let latest = ConcreteVersion::new("v1.10.1");
        for pinned in ["v1.x", "v1.*", "v1.2.x", "v1_2", "v3-node20", "v1.2-stable"] {
            assert_eq!(
                fmt.requirement_status(&VersionReq::new(pinned), &latest),
                RequirementStatus::UpToDate,
                "{pinned}"
            );
        }
        assert_eq!(
            fmt.requirement_status(&VersionReq::new("v2-beta"), &ConcreteVersion::new("v7.0.0")),
            RequirementStatus::Outdated
        );
    }

    /// A SHA whose indexed tag is an older pre-release of the latest line is outdated too.
    #[test]
    fn test_sha_pin_on_older_prerelease_tag_is_outdated() {
        let fmt = fmt_with_release_index_1720(&[("v2.87.21-rc.1", MISSING_SHA_1720)]);
        let d = sha_pin_1720(MISSING_SHA_1720, None);
        assert_eq!(status_1720(&fmt, &d), RequirementStatus::Outdated);
    }

    // --- #1735: a trailing comment must not stand in for an untagged commit ---

    fn in_use_version_1735(
        fmt: &GithubActionsFormatter,
        d: &GithubActionsDependency,
    ) -> Option<ConcreteVersion> {
        deps_core::lsp_helpers::resolve_in_use_version(
            d,
            &deps_core::test_util::package_key("embarkstudios/cargo-deny-action"),
            &std::collections::HashMap::new(),
            None,
            fmt,
            EcosystemId::GithubActions,
        )
    }

    #[test]
    fn test_in_use_version_commit_absent_from_complete_index_ignores_comment() {
        let fmt = fmt_with_release_index_1720(&[]);
        let d = sha_pin_1720(MISSING_SHA_1720, Some("v2.87.22"));
        assert_eq!(in_use_version_1735(&fmt, &d), None);
    }

    #[test]
    fn test_in_use_version_truncated_index_drops_contradicted_comment() {
        let fmt = fmt_with_coverage_1722(ListCoverage::Truncated);
        let d = sha_pin_1720(MISSING_SHA_1720, Some("v2.87.22"));
        assert_eq!(in_use_version_1735(&fmt, &d), None);
        let unlisted = sha_pin_1720(MISSING_SHA_1720, Some("v2.87.30"));
        assert_eq!(
            in_use_version_1735(&fmt, &unlisted),
            Some(ConcreteVersion::new("v2.87.30")),
            "a comment the truncated index cannot place still stands in"
        );
        assert_eq!(
            in_use_version_1735(&formatter(), &d),
            Some(ConcreteVersion::new("v2.87.22")),
            "a cold cache still lets the comment stand in provisionally"
        );
    }

    #[test]
    fn test_in_use_version_commit_resolving_to_alias_ignores_comment() {
        let fmt = formatter();
        let sha = CommitSha::parse(OLD_SHA_1720).unwrap();
        fmt.tag_index.insert(
            PackageName::new("EmbarkStudios/cargo-deny-action"),
            Arc::new(TagIndex::from_tags([("v1", &sha), ("v1.0.0.1", &sha)])),
        );
        let d = sha_pin_1720(OLD_SHA_1720, Some("v4.2.0"));
        assert_eq!(in_use_version_1735(&fmt, &d), None);
    }

    #[test]
    fn test_in_use_version_indexed_commit_uses_registry_tag_not_comment() {
        let fmt = fmt_with_release_index_1720(&[]);
        let d = sha_pin_1720(OLD_SHA_1720, Some("v2.87.22"));
        assert_eq!(
            in_use_version_1735(&fmt, &d),
            Some(ConcreteVersion::new("v2.87.21"))
        );
    }

    /// #1727/#1719: every indexed pin gets whole-commit candidate siblings, and a repository
    /// without an index entry is not yet indexed.
    #[test]
    fn test_candidate_tag_source_scope_follows_pin_style() {
        use deps_core::lsp_helpers::{CandidateTagSource, SiblingScope};

        let sha = "a".repeat(40);
        let fmt = formatter();
        let commit = CommitSha::parse(&sha).unwrap();
        let tag_dep = dep(Some(PinStyle::Tag), "actions/checkout");
        let sha_dep = dep(
            Some(PinStyle::sha_for_test(&sha, Some("v4.8.0"))),
            "actions/checkout",
        );
        assert_matches!(
            fmt.candidate_tag_source(&tag_dep),
            CandidateTagSource::NotYetIndexed
        );

        fmt.tag_index.insert(
            PackageName::new("actions/checkout"),
            Arc::new(TagIndex::from_tags([("v4.8.0", &commit)])),
        );
        assert_matches!(
            fmt.candidate_tag_source(&tag_dep),
            CandidateTagSource::Indexed {
                scope: SiblingScope::WholeCommit,
                ..
            }
        );
        assert_matches!(
            fmt.candidate_tag_source(&sha_dep),
            CandidateTagSource::Indexed {
                scope: SiblingScope::WholeCommit,
                ..
            }
        );
    }

    // --- #1556: resolved_pin_version ---

    /// A moving-major comment (`# v1`) fails `concrete_pin_version`'s full-semver shape
    /// check on its own, but a `TagIndex`-confirmed SHA must still resolve to the real tag.
    #[test]
    fn test_resolved_pin_version_sha_pin_moving_major_comment_resolves_via_tag_index() {
        let sha = "a".repeat(40);
        let fmt = formatter();
        let mut index = TagIndex::default();
        index.insert_sha_pin(
            CommitSha::parse(&sha).unwrap(),
            deps_core::lsp_helpers::ResolvedPin::most_specific(deps_core::ConcreteVersion::new(
                "v1",
            )),
        );
        fmt.tag_index
            .insert(PackageName::new("actions/checkout"), Arc::new(index));

        let d = dep(
            Some(PinStyle::sha_for_test(&sha, Some("v1"))),
            "actions/checkout",
        );

        assert_eq!(
            fmt.resolved_pin_version(&d),
            resolved_complete(ResolvedPin::most_specific(ConcreteVersion::new("v1")))
        );
    }

    /// A literal tool-name comment (`# cargo-deny`) isn't tag-shaped at all, so it never
    /// even becomes a `comment` — must still resolve via the `TagIndex`, matching #551's identical literal-tag
    /// convention.
    #[test]
    fn test_resolved_pin_version_sha_pin_literal_comment_resolves_via_tag_index() {
        let sha = "b".repeat(40);
        let fmt = formatter();
        let mut index = TagIndex::default();
        index.insert_sha_pin(
            CommitSha::parse(&sha).unwrap(),
            deps_core::lsp_helpers::ResolvedPin::most_specific(deps_core::ConcreteVersion::new(
                "cargo-deny",
            )),
        );
        fmt.tag_index
            .insert(PackageName::new("taiki-e/install-action"), Arc::new(index));

        let mut d = dep(
            Some(PinStyle::sha_for_test(&sha, None)),
            "taiki-e/install-action",
        );
        d.version_req = Some(sha.into());

        assert_eq!(
            fmt.resolved_pin_version(&d),
            resolved_complete(ResolvedPin::most_specific(ConcreteVersion::new(
                "cargo-deny"
            )))
        );
    }

    /// A commentless SHA pin (`version_req` is the bare SHA itself) must resolve exactly
    /// the same way — `resolved_pin_version` isn't gated on a comment existing at all.
    #[test]
    fn test_resolved_pin_version_commentless_sha_pin_resolves_via_tag_index() {
        let sha = "c".repeat(40);
        let fmt = formatter();
        let mut index = TagIndex::default();
        index.insert_sha_pin(
            CommitSha::parse(&sha).unwrap(),
            deps_core::lsp_helpers::ResolvedPin::most_specific(deps_core::ConcreteVersion::new(
                "v4.2.0",
            )),
        );
        fmt.tag_index
            .insert(PackageName::new("actions/checkout"), Arc::new(index));

        let mut d = dep(Some(PinStyle::sha_for_test(&sha, None)), "actions/checkout");
        d.version_req = Some(sha.into());

        assert_eq!(
            fmt.resolved_pin_version(&d),
            resolved_complete(ResolvedPin::most_specific(ConcreteVersion::new("v4.2.0")))
        );
    }

    /// #1873: `Actions/Checkout@v4` is the spelling the fetch used; a SHA pin written
    /// `actions/checkout@<sha>` in the same workflow must see the same index, not stay cold.
    #[test]
    fn test_tag_index_is_shared_by_every_spelling_of_a_repository() {
        let sha = "c".repeat(40);
        let fmt = formatter();
        let mut index = TagIndex::default();
        index.insert_sha_pin(
            CommitSha::parse(&sha).unwrap(),
            ResolvedPin::most_specific(ConcreteVersion::new("v4.2.0")),
        );
        fmt.tag_index
            .insert(PackageName::new("Actions/Checkout"), Arc::new(index));

        let mut lower = dep(Some(PinStyle::sha_for_test(&sha, None)), "actions/checkout");
        lower.version_req = Some(sha.clone().into());
        let mut upper = dep(Some(PinStyle::sha_for_test(&sha, None)), "ACTIONS/CHECKOUT");
        upper.version_req = Some(sha.into());

        for d in [&lower, &upper] {
            assert_eq!(
                fmt.resolved_pin_version(d),
                resolved_complete(ResolvedPin::most_specific(ConcreteVersion::new("v4.2.0"))),
                "{}",
                d.name.as_str()
            );
        }
    }

    /// A rename-only edit is no change to the fetched repository: the index stays reachable.
    #[test]
    fn test_renaming_the_spelling_of_a_fetched_repository_keeps_its_index() {
        let fmt = formatter();
        fmt.tag_index.insert(
            PackageName::new("Actions/Checkout"),
            Arc::new(TagIndex::default()),
        );
        assert!(
            fmt.tag_index
                .contains_key(&PackageName::new("actions/checkout"))
        );
        assert_eq!(fmt.tag_index.len(), 1);
    }

    fn resolved_complete(pin: ResolvedPin) -> PinResolution {
        PinResolution::Resolved {
            pin,
            sibling_coverage: ListCoverage::Complete,
        }
    }

    fn floating_tag_pin_for(tag: &str, indexed: &[(&str, &str)]) -> Option<ResolvedPin> {
        let fmt = formatter();
        let commits: Vec<(&str, CommitSha)> = indexed
            .iter()
            .map(|(name, sha)| (*name, CommitSha::parse(sha).unwrap()))
            .collect();
        let index = TagIndex::from_tags(commits.iter().map(|(name, sha)| (*name, sha)));
        fmt.tag_index
            .insert(PackageName::new("actions/checkout"), Arc::new(index));
        let mut d = dep(Some(PinStyle::Tag), "actions/checkout");
        d.version_req = Some(tag.into());
        resolved_pin_of(&fmt, &d)
    }

    fn resolved_pin_of(
        fmt: &GithubActionsFormatter,
        d: &GithubActionsDependency,
    ) -> Option<ResolvedPin> {
        match fmt.resolved_pin_version(d) {
            PinResolution::Resolved { pin, .. } => Some(pin),
            PinResolution::Unresolved
            | PinResolution::NotYetIndexed
            | PinResolution::Unlisted
            | PinResolution::Untagged
            | PinResolution::Unpublished
            | PinResolution::CommentContradicted => None,
        }
    }

    /// #1684: a floating tag pin resolves through the commit its tag points at.
    #[test]
    fn test_resolved_pin_version_floating_tag_resolves_via_commit() {
        let sha = "a".repeat(40);
        let warm = [("v4", sha.as_str()), ("v4.2.2", sha.as_str())];
        assert_eq!(
            floating_tag_pin_for("v4", &warm),
            Some(ResolvedPin::most_specific(ConcreteVersion::new("v4.2.2")))
        );
        assert_eq!(
            floating_tag_pin_for("v4", &[("v4", sha.as_str())]),
            Some(ResolvedPin::most_specific(ConcreteVersion::new("v4")))
        );
    }

    /// #1684: the commit, not the highest semver under `v4`, decides — a lagging major tag
    /// resolves to the release it really points at.
    #[test]
    fn test_resolved_pin_version_floating_tag_lagging_major_uses_commit() {
        let old = "a".repeat(40);
        let new = "b".repeat(40);
        let tags = [
            ("v4", old.as_str()),
            ("v4.1.0", old.as_str()),
            ("v4.2.0", new.as_str()),
        ];
        assert_eq!(
            floating_tag_pin_for("v4", &tags),
            Some(ResolvedPin::most_specific(ConcreteVersion::new("v4.1.0")))
        );
    }

    /// #1684 (security): a release on the commit that does not extend the written floating tag
    /// is never adopted as the pin's version.
    #[test]
    fn test_resolved_pin_version_floating_tag_ignores_unrelated_release() {
        let sha = "a".repeat(40);
        for other in ["v5.0.0", "v99.0.0"] {
            let tags = [("v4", sha.as_str()), (other, sha.as_str())];
            let pin = floating_tag_pin_for("v4", &tags).unwrap();
            assert_eq!(pin.version().as_str(), "v4", "{other}");
            assert_eq!(
                sibling_names(&pin),
                [other],
                "{other}: scanned as a sibling, never adopted as the primary (#1719)"
            );
        }
        let tags = [("v4", sha.as_str()), ("v4.2.2", sha.as_str())];
        assert_eq!(
            floating_tag_pin_for("v4", &tags),
            Some(ResolvedPin::most_specific(ConcreteVersion::new("v4.2.2")))
        );
        let tags = [
            ("v4", sha.as_str()),
            ("v4.2.2", sha.as_str()),
            ("v5.0.0", sha.as_str()),
        ];
        let pin = floating_tag_pin_for("v4", &tags).unwrap();
        assert_eq!(pin.version().as_str(), "v4.2.2");
        assert_eq!(sibling_names(&pin), ["v5.0.0"]);
    }

    /// #1684 (critic N3): missing tags and a cold index stay on the text path.
    #[test]
    fn test_resolved_pin_version_unindexed_tag_is_unresolved() {
        let sha = "a".repeat(40);
        let warm = [("v4", sha.as_str()), ("v4.1.2", sha.as_str())];
        assert_eq!(floating_tag_pin_for("v5", &warm), None);
        assert_eq!(floating_tag_pin_for("V4", &warm), None);
        assert_eq!(floating_tag_pin_for("v4", &[]), None);
    }

    fn sibling_names(pin: &ResolvedPin) -> Vec<&str> {
        pin.siblings().iter().map(|t| t.as_str()).collect()
    }

    /// #1709/#1719: an exact tag pin stays primary and gains every release on its commit,
    /// across majors, as siblings.
    #[test]
    fn test_resolved_pin_version_exact_tag_keeps_written_primary_with_whole_commit_siblings() {
        let sha = "a".repeat(40);
        let warm = [
            ("v4.8.0", sha.as_str()),
            ("v4.9.0", sha.as_str()),
            ("v5.0.0", sha.as_str()),
        ];
        let pin = floating_tag_pin_for("v4.8.0", &warm).unwrap();
        assert_eq!(pin.version().as_str(), "v4.8.0");
        assert_eq!(sibling_names(&pin), ["v4.9.0", "v5.0.0"]);
        let pin = floating_tag_pin_for("v4.9.0", &warm).unwrap();
        assert_eq!(pin.version().as_str(), "v4.9.0");
        assert_eq!(sibling_names(&pin), ["v4.8.0", "v5.0.0"]);
    }

    /// #1709 (N3): a non-full-semver tag pin never takes the exact-tag path.
    #[test]
    fn test_resolved_pin_version_non_semver_tag_pin_is_not_resolved_as_exact() {
        let sha = "a".repeat(40);
        let warm = [("release-x", sha.as_str()), ("release-y", sha.as_str())];
        assert_eq!(floating_tag_pin_for("release-x", &warm), None);
    }

    /// #1709: a SHA pin carries every release on its commit, across majors (#1719).
    #[test]
    fn test_resolved_pin_version_sha_pin_carries_cross_major_siblings() {
        let pin = resolved_pin_for_tags(&["v5.0.0", "v4.8.0", "v4.9.0"]).unwrap();
        assert_eq!(pin.version().as_str(), "v4.8.0");
        assert_eq!(sibling_names(&pin), ["v4.9.0", "v5.0.0"]);
    }

    /// #1709 (M6): parsed GitHub Actions dependencies never carry a synthetic name range, so
    /// their scan key is per-occurrence.
    #[test]
    fn test_parsed_dependencies_have_real_name_ranges() {
        let content = format!(
            "steps:\n  - uses: actions/checkout@{}\n  - uses: actions/checkout@v4.8.0\n",
            "a".repeat(40)
        );
        let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
        let parsed = crate::parser::parse_workflow_yaml(&content, &uri).unwrap();
        assert_eq!(parsed.dependencies.len(), 2);
        for dep in deps_core::ParseResult::dependencies(&parsed) {
            assert_ne!(dep.name_span(), deps_core::NameSpan::Synthetic);
        }
    }

    /// #1684: the shared `pinned_commit` helper returns `None` for an exact tag even when
    /// the index carries it (hover and `resolved_pin_version` both rely on this).
    #[test]
    fn test_pinned_commit_exact_tag_is_none_floating_is_some() {
        let sha = "c".repeat(40);
        let fmt = formatter();
        let commit = CommitSha::parse(&sha).unwrap();
        let index = TagIndex::from_tags([("v4", &commit), ("v4.1.2", &commit)]);
        fmt.tag_index
            .insert(PackageName::new("actions/checkout"), Arc::new(index));
        let mut d = dep(Some(PinStyle::Tag), "actions/checkout");
        assert_eq!(
            fmt.pinned_commit(&d).map(|c| c.as_str().to_string()),
            Some(sha)
        );
        d.version_req = Some("v4.1.2".into());
        assert_eq!(fmt.pinned_commit(&d), None);
    }

    fn resolved_pin_for_tags(tags: &[&str]) -> Option<ResolvedPin> {
        let sha = "a".repeat(40);
        let commit = CommitSha::parse(&sha).unwrap();
        let fmt = formatter();
        fmt.tag_index.insert(
            PackageName::new("actions/checkout"),
            Arc::new(TagIndex::from_tags(tags.iter().map(|t| (*t, &commit)))),
        );
        let mut d = dep(Some(PinStyle::sha_for_test(&sha, None)), "actions/checkout");
        d.version_req = Some(sha.into());
        resolved_pin_of(&fmt, &d)
    }

    /// #1668: the most specific tag on the commit wins and is classified by whether another
    /// tag extends it.
    #[test]
    fn test_resolved_pin_version_classifies_two_component_release_and_alias() {
        let most_specific = |tag: &str| Some(ResolvedPin::most_specific(ConcreteVersion::new(tag)));
        assert_eq!(
            resolved_pin_for_tags(&["v2", "v2.9"]),
            most_specific("v2.9")
        );
        assert_eq!(
            resolved_pin_for_tags(&["v2.9", "v2"]),
            most_specific("v2.9")
        );
        assert_eq!(resolved_pin_for_tags(&["v2"]), most_specific("v2"));
        assert_eq!(
            resolved_pin_for_tags(&["v2", "v2.9.1"]),
            most_specific("v2.9.1")
        );
        assert_eq!(
            resolved_pin_for_tags(&["v2.9", "v2.9.1.4"]),
            Some(ResolvedPin::alias(ConcreteVersion::new("v2.9")))
        );
    }

    /// Cold cache (no `TagIndex` entry for this repository yet) must be the honest
    /// `NotYetIndexed`, never a fabricated version (#1780).
    #[test]
    fn test_resolved_pin_version_sha_pin_tag_index_miss_is_not_yet_indexed() {
        let sha = "d".repeat(40);
        let fmt = formatter();
        let d = dep(
            Some(PinStyle::sha_for_test(&sha, Some("v1"))),
            "actions/checkout",
        );

        assert_eq!(fmt.resolved_pin_version(&d), PinResolution::NotYetIndexed);
    }

    /// #1780: on a cold cache only the pins that have sibling release tags to miss (SHA and
    /// concrete tag pins) are `NotYetIndexed`; branch, floating-tag and unpinned refs have none.
    #[test]
    fn test_resolved_pin_version_cold_cache_is_not_yet_indexed_only_for_sibling_bearing_pins() {
        let fmt = formatter();
        let tag_pin = |req: &str| {
            let mut d = dep(Some(PinStyle::Tag), "actions/checkout");
            d.version_req = Some(req.into());
            d
        };
        assert_eq!(
            fmt.resolved_pin_version(&tag_pin("v4.8.0")),
            PinResolution::NotYetIndexed
        );
        assert_eq!(
            fmt.resolved_pin_version(&tag_pin("v4")),
            PinResolution::Unresolved
        );
        assert_eq!(
            fmt.resolved_pin_version(&dep(Some(PinStyle::Branch), "actions/checkout")),
            PinResolution::Unresolved
        );
        assert_eq!(
            fmt.resolved_pin_version(&dep(None, "actions/checkout")),
            PinResolution::Unresolved
        );
    }

    /// #1735: a SHA absent from a populated, complete index is proven untagged, while a
    /// truncated index proves nothing.
    #[test]
    fn test_resolved_pin_version_sha_pin_absent_from_index_is_untagged_only_when_complete() {
        let tagged = CommitSha::parse(&"a".repeat(40)).unwrap();
        let d = dep(
            Some(PinStyle::sha_for_test(&"d".repeat(40), Some("v1.0.0"))),
            "actions/checkout",
        );
        for (coverage, expected) in [
            (
                deps_core::pagination::ListCoverage::Complete,
                PinResolution::Untagged,
            ),
            (
                deps_core::pagination::ListCoverage::Truncated,
                PinResolution::CommentContradicted,
            ),
        ] {
            let fmt = formatter();
            fmt.tag_index.insert(
                PackageName::new("actions/checkout"),
                Arc::new(TagIndex::from_tags([("v1.0.0", &tagged)]).with_coverage(coverage)),
            );
            assert_eq!(fmt.resolved_pin_version(&d), expected, "{coverage:?}");
        }
        let commentless = dep(
            Some(PinStyle::sha_for_test(&"d".repeat(40), None)),
            "actions/checkout",
        );
        let fmt = formatter();
        fmt.tag_index.insert(
            PackageName::new("actions/checkout"),
            Arc::new(
                TagIndex::from_tags([("v1.0.0", &tagged)])
                    .with_coverage(deps_core::pagination::ListCoverage::Truncated),
            ),
        );
        assert_eq!(
            fmt.resolved_pin_version(&commentless),
            PinResolution::Unlisted
        );
    }

    fn tag_pin_status_1753(
        coverage: Option<ListCoverage>,
        pin: PinStyle,
        written: &str,
    ) -> RequirementStatus {
        let fmt = formatter();
        if let Some(coverage) = coverage {
            let sha = CommitSha::parse(LATEST_SHA_1720).unwrap();
            let index =
                TagIndex::from_tags([("v4.3.1", &sha), ("v4", &sha), ("v5.0.0-rc.1", &sha)])
                    .with_coverage(coverage);
            fmt.tag_index
                .insert(PackageName::new("actions/checkout"), Arc::new(index));
        }
        let mut d = dep(Some(pin), "actions/checkout");
        d.version_req = Some(written.into());
        fmt.requirement_status_for(
            &d,
            &VersionReq::new(written),
            &ConcreteVersion::new("v4.3.1"),
        )
    }

    fn in_use_version_1795(
        coverage: Option<ListCoverage>,
        written: &str,
    ) -> Option<ConcreteVersion> {
        let fmt = formatter();
        if let Some(coverage) = coverage {
            let sha = CommitSha::parse(LATEST_SHA_1720).unwrap();
            fmt.tag_index.insert(
                PackageName::new("actions/checkout"),
                Arc::new(TagIndex::from_tags([("v4.2.2", &sha)]).with_coverage(coverage)),
            );
        }
        let mut d = dep(Some(PinStyle::Tag), "actions/checkout");
        d.version_req = Some(written.into());
        deps_core::lsp_helpers::resolve_in_use_version(
            &d,
            &deps_core::test_util::package_key("actions/checkout"),
            &std::collections::HashMap::new(),
            None,
            &fmt,
            EcosystemId::GithubActions,
        )
    }

    /// #1795: a full-release tag pin no tag of a complete index matches has no in-use version, so
    /// its vulnerability data reads as not checked rather than clean.
    #[test]
    fn test_in_use_version_unpublished_tag_pin_is_none_on_complete_index() {
        for written in ["4.2.2", "V4.2.2", "v999.0.0"] {
            assert_eq!(
                in_use_version_1795(Some(ListCoverage::Complete), written),
                None,
                "{written}"
            );
        }
        assert_eq!(
            in_use_version_1795(Some(ListCoverage::Complete), "v4.2.2"),
            Some(ConcreteVersion::new("v4.2.2"))
        );
    }

    /// #1795: only a complete index proves absence; a cold or truncated one lets the text stand.
    #[test]
    fn test_in_use_version_tag_pin_without_complete_index_keeps_text() {
        assert_eq!(
            in_use_version_1795(None, "v999.0.0"),
            Some(ConcreteVersion::new("v999.0.0"))
        );
        assert_eq!(
            in_use_version_1795(Some(ListCoverage::Truncated), "v999.0.0"),
            Some(ConcreteVersion::new("v999.0.0"))
        );
    }

    /// #1753: a tag pin ahead of `latest` is current only when the complete index lists it.
    #[test]
    fn test_nonexistent_ahead_tag_pin_is_unresolved_on_complete_index() {
        let complete = Some(ListCoverage::Complete);
        for (written, expected) in [
            ("v40", RequirementStatus::Unresolved),
            ("v5.0.0", RequirementStatus::Unresolved),
            ("v5.0.0-rc.1", RequirementStatus::UpToDate),
            ("v4", RequirementStatus::UpToDate),
            ("v4.3.1", RequirementStatus::UpToDate),
            ("v3", RequirementStatus::Outdated),
        ] {
            assert_eq!(
                tag_pin_status_1753(complete, PinStyle::Tag, written),
                expected,
                "{written}"
            );
        }
    }

    /// #1753/#1769: a missing (cold) index cannot prove absence, so the old verdict stands; a
    /// truncated one may merely not reach the ref, so the ref is never proven current.
    #[test]
    fn test_ahead_tag_pin_without_complete_index() {
        assert_eq!(
            tag_pin_status_1753(None, PinStyle::Tag, "v40"),
            RequirementStatus::UpToDate
        );
        let truncated = Some(ListCoverage::Truncated);
        for written in ["v40", "v4.3.1", "v4"] {
            let expected = if written == "v4.3.1" || written == "v4" {
                RequirementStatus::UpToDate
            } else {
                RequirementStatus::Unresolved
            };
            assert_eq!(
                tag_pin_status_1753(truncated, PinStyle::Tag, written),
                expected,
                "{written}"
            );
        }
        assert_eq!(
            tag_pin_status_1753(truncated, PinStyle::Tag, "v3"),
            RequirementStatus::Outdated
        );
    }

    /// #1766: a full release no tag matches is unknown at any position, while a partial shape
    /// (a documented branch pin like `ruby/setup-ruby@v1`) keeps #1753's ahead-only rule.
    #[test]
    fn test_unpublished_tag_pin_status_by_shape() {
        let fmt = formatter();
        let sha = CommitSha::parse(LATEST_SHA_1720).unwrap();
        fmt.tag_index.insert(
            PackageName::new("ruby/setup-ruby"),
            Arc::new(TagIndex::from_tags([("v1.2.0", &sha), ("v1.1.0", &sha)])),
        );
        let status = |written: &str| {
            let mut d = dep(Some(PinStyle::Tag), "ruby/setup-ruby");
            d.version_req = Some(written.into());
            fmt.requirement_status_for(
                &d,
                &VersionReq::new(written),
                &ConcreteVersion::new("v1.2.0"),
            )
        };

        assert_eq!(status("v1.2.0"), RequirementStatus::UpToDate);
        assert_eq!(status("1.2.0"), RequirementStatus::Unresolved, "exact refs");
        assert_eq!(status("v1.10.0"), RequirementStatus::Unresolved);
        assert_eq!(status("v0.9.0"), RequirementStatus::Outdated);
        assert_eq!(status("v1"), RequirementStatus::UpToDate, "branch pin");
        assert_eq!(status("v40"), RequirementStatus::Unresolved);
        assert_eq!(
            status("v1.3.0-working"),
            RequirementStatus::Unresolved,
            "a partial shape ahead of latest"
        );
        assert_eq!(status("v1.0.0-working"), RequirementStatus::Outdated);
        assert_eq!(status("v3-node20"), RequirementStatus::UpToDate);
    }

    /// #1769: an exact full-version tag the truncated list does not reach is `Unlisted`, never
    /// up to date; on a complete index it is `Unpublished` and the #1753 rule decides the status.
    #[test]
    fn test_exact_tag_pin_missing_from_truncated_index_is_unlisted_and_capped() {
        let tag_dep = |written: &str| {
            let mut d = dep(Some(PinStyle::Tag), "actions/checkout");
            d.version_req = Some(written.into());
            d
        };
        let seeded = |coverage| {
            let fmt = formatter();
            let sha = CommitSha::parse(LATEST_SHA_1720).unwrap();
            fmt.tag_index.insert(
                PackageName::new("actions/checkout"),
                Arc::new(TagIndex::from_tags([("v4.3.1", &sha)]).with_coverage(coverage)),
            );
            fmt
        };

        let truncated = seeded(ListCoverage::Truncated);
        assert_eq!(
            truncated.resolved_pin_version(&tag_dep("v4.8.0")),
            PinResolution::Unlisted
        );
        assert_eq!(
            tag_pin_status_1753(Some(ListCoverage::Truncated), PinStyle::Tag, "v99.0.0"),
            RequirementStatus::Unresolved
        );
        assert_eq!(
            tag_pin_status_1753(Some(ListCoverage::Truncated), PinStyle::Tag, "v3.0.0"),
            RequirementStatus::Outdated
        );
        assert_matches!(
            truncated.resolved_pin_version(&tag_dep("v4.3.1")),
            PinResolution::Resolved {
                sibling_coverage: ListCoverage::Truncated,
                ..
            }
        );

        let complete = seeded(ListCoverage::Complete);
        assert_eq!(
            complete.resolved_pin_version(&tag_dep("v4.8.0")),
            PinResolution::Unpublished
        );
    }

    /// #1769: the floating-tag sub-selection keeps the whole index's coverage.
    #[test]
    fn test_floating_tag_pin_on_truncated_index_carries_truncated_coverage() {
        let fmt = formatter();
        let sha = CommitSha::parse(LATEST_SHA_1720).unwrap();
        fmt.tag_index.insert(
            PackageName::new("actions/checkout"),
            Arc::new(
                TagIndex::from_tags([("v4", &sha), ("v4.3.1", &sha)])
                    .with_coverage(ListCoverage::Truncated),
            ),
        );
        let mut d = dep(Some(PinStyle::Tag), "actions/checkout");
        d.version_req = Some("v4".into());
        assert_matches!(
            fmt.resolved_pin_version(&d),
            PinResolution::Resolved {
                sibling_coverage: ListCoverage::Truncated,
                ..
            }
        );
    }

    /// #1769: manifest text stands in for an unlisted SHA pin's version, with unknown siblings
    /// (so a clean OSV answer is later downgraded); a listed pin keeps the index's coverage.
    #[test]
    fn test_unlisted_sha_pin_in_use_version_has_unknown_siblings() {
        use deps_core::lsp_helpers::resolve_in_use_versions;

        let fmt = fmt_with_coverage_1722(ListCoverage::Truncated);
        let in_use = |sha: &str, comment: &str| {
            let mut d = sha_pin_1720(sha, Some(comment));
            d.version_req = Some(comment.into());
            resolve_in_use_versions(
                &d,
                &deps_core::test_util::package_key("actions/checkout"),
                &std::collections::HashMap::new(),
                None,
                &fmt,
                EcosystemId::GithubActions,
            )
        };

        let unlisted = in_use(MISSING_SHA_1720, "v4.2.0").unwrap();
        assert_eq!(unlisted.primary().as_str(), "v4.2.0");
        assert_eq!(unlisted.sibling_coverage(), SiblingCoverage::Truncated);

        let listed = in_use(OLD_SHA_1720, "v2.87.21").unwrap();
        assert_eq!(listed.sibling_coverage(), SiblingCoverage::Truncated);
    }

    /// #1779: a SHA pin's fix to a version with no release tag is `NoReleaseTagForFix` only when
    /// a complete, populated tag list proves the absence; a missing, empty or truncated list is
    /// `UnverifiedTarget`, and a tag pin never depends on the index.
    #[test]
    fn test_sha_pin_fix_without_release_tag_is_explicit_only_for_a_complete_index() {
        use deps_core::edit::{VulnFixSkip, plan_verified_fix};

        let d = sha_pin_1720(OLD_SHA_1720, Some("v2.87.21"));
        let range = d.version_range.unwrap();
        let plan = |fmt: &GithubActionsFormatter, target: &str| {
            plan_verified_fix(
                &d,
                range,
                d.version_req.as_ref().unwrap().as_str(),
                target,
                fmt,
            )
        };

        let complete = fmt_with_release_index_1720(&[]);
        assert_eq!(
            plan(&complete, "v2.87.99"),
            Err(VulnFixSkip::NoReleaseTagForFix)
        );
        assert_eq!(
            plan(&complete, "2.87.99"),
            Err(VulnFixSkip::NoReleaseTagForFix)
        );
        assert!(
            plan(&complete, "v2.87.22").is_ok(),
            "a published tag still rewrites"
        );

        assert_eq!(
            plan(&formatter(), "v2.87.99"),
            Err(VulnFixSkip::UnverifiedTarget),
            "a missing index proves nothing"
        );
        assert_eq!(
            plan(&fmt_with_coverage_1722(ListCoverage::Truncated), "v2.87.99"),
            Err(VulnFixSkip::UnverifiedTarget)
        );

        let mut tag_pin = dep(Some(PinStyle::Tag), "EmbarkStudios/cargo-deny-action");
        tag_pin.version_req = Some("v2.87.21".into());
        assert_eq!(
            complete.commit_rewrite_for(&tag_pin, &ConcreteVersion::new("v9.9.9")),
            CommitRewrite::NotACommitPin
        );
    }

    /// #1780: a cold tag cache reports the manifest-text primary with `NotYetIndexed` siblings,
    /// so a clean scan is never counted as fully checked.
    #[test]
    fn test_cold_cache_pin_in_use_version_has_not_yet_indexed_siblings() {
        use deps_core::lsp_helpers::resolve_in_use_versions;

        let fmt = formatter();
        let mut d = sha_pin_1720(MISSING_SHA_1720, Some("v4.2.0"));
        d.version_req = Some("v4.2.0".into());
        let in_use = resolve_in_use_versions(
            &d,
            &deps_core::test_util::package_key("actions/checkout"),
            &std::collections::HashMap::new(),
            None,
            &fmt,
            EcosystemId::GithubActions,
        )
        .unwrap();
        assert_eq!(in_use.primary().as_str(), "v4.2.0");
        assert_eq!(in_use.sibling_coverage(), SiblingCoverage::NotYetIndexed);
    }

    /// #1753 documented side effect: a branch named like a version and ahead of `latest` is
    /// indistinguishable from a nonexistent tag, so it reads `Unresolved` once classified as a
    /// tag pin; a `PinStyle::Branch` pin is left alone.
    #[test]
    fn test_ahead_branch_style_pin_is_not_downgraded() {
        let complete = Some(ListCoverage::Complete);
        assert_eq!(
            tag_pin_status_1753(complete, PinStyle::Tag, "v5"),
            RequirementStatus::Unresolved
        );
        assert_eq!(
            tag_pin_status_1753(complete, PinStyle::Branch, "v5"),
            RequirementStatus::UpToDate
        );
    }

    /// A `Tag`/`Branch` pin has no SHA to resolve at all — must stay `Unresolved`, leaving
    /// `concrete_pin_version`'s own text-shape ladder as the sole source for those pins.
    #[test]
    fn test_resolved_pin_version_non_sha_pin_is_unresolved() {
        let fmt = formatter();
        assert_eq!(
            fmt.resolved_pin_version(&dep(Some(PinStyle::Tag), "actions/checkout")),
            PinResolution::Unresolved
        );
        assert_eq!(
            fmt.resolved_pin_version(&dep(Some(PinStyle::Branch), "dev/tool")),
            PinResolution::Unresolved
        );
    }

    /// #907 review M3: the genuinely strongest argument for accepting a partial comment
    /// tag is a write/read round trip through this project's own "Pin to commit SHA"
    /// code action — `format_version_replacing_for`'s `PinStyle::Sha` branch writes the
    /// user's *current* tag (commonly `v4`) into the `# {tag}` comment, which the
    /// pre-#907 parser then rejected on the very next parse. Confirms the round trip is
    /// now stable: write with `format_version_replacing_for`, reparse, same tag back out.
    #[test]
    fn test_sha_pin_comment_tag_round_trips_through_format_version_replacing_for() {
        let sha = "b".repeat(40);
        let fmt = formatter();
        let index = TagIndex::from_tags([("v4", &CommitSha::parse(&sha).unwrap())]);
        fmt.tag_index
            .insert(PackageName::new("actions/checkout"), Arc::new(index));

        let old_sha = "c".repeat(40);
        let d = dep(
            Some(PinStyle::sha_for_test(&old_sha, Some("v3"))),
            "actions/checkout",
        );
        let written = fmt.format_version_replacing_for(
            &d,
            &ConcreteVersion::new("v4"),
            recognised(&fmt, "v3"),
        );
        assert_eq!(written, format!("{sha} # v4"));

        let content = format!("steps:\n  - uses: actions/checkout@{written}\n");
        let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
        let result = crate::parser::parse_workflow_yaml(&content, &uri).unwrap();
        let reparsed = &deps_core::ParseResult::dependencies(&result)[0];
        assert_eq!(
            reparsed
                .version_requirement()
                .map(deps_core::VersionReq::as_str),
            Some("v4"),
            "the tag this code action just wrote must survive being reparsed"
        );
    }

    #[test]
    fn test_normalize_package_name() {
        let fmt = formatter();
        assert_eq!(
            fmt.normalize_package_name(&PackageName::new("Actions/Checkout")),
            deps_core::NormalizedName::for_test("actions/checkout")
        );
    }

    // #758: exact-value `EcosystemFormatter` conformance, replacing several ad hoc tests. No
    // `version_roundtrip` — this formatter overrides the requirement-status methods instead,
    // hand-written below.
    deps_core::formatter_conformance! {
        mod github_actions_formatter_conformance;
        build: formatter();
        package_url: {
            "actions/checkout" => "https://github.com/actions/checkout",
            "no-slash" => "",
            "owner/.." => "",
        };
        accepts: [
            "actions/checkout", "./local-action", "./nested/local-action",
            "docker://alpine:3.18",
        ];
        rejects: [
            "", ".", "..", "no-slash", "owner/repo/extra", "../../etc/passwd", "owner/..",
        ];
        format_version: [ "v4.2.0" => "v4.2.0" ];
        hostile_package_url_expected: "";
    }

    #[test]
    fn test_osv_version_strips_v_prefix() {
        let fmt = formatter();
        assert_eq!(fmt.osv_version(&ConcreteVersion::new("v4.2.0")), "4.2.0");
        assert_eq!(fmt.osv_version(&ConcreteVersion::new("4.2.0")), "4.2.0");
    }

    #[test]
    fn test_is_requirement_up_to_date_major_only() {
        let fmt = formatter();
        assert!(
            fmt.is_requirement_up_to_date(&VersionReq::new("v4"), &ConcreteVersion::new("4.3.1"))
        );
        assert!(
            !fmt.is_requirement_up_to_date(&VersionReq::new("v4"), &ConcreteVersion::new("5.0.0"))
        );
    }

    #[test]
    fn test_is_requirement_up_to_date_full_version() {
        let fmt = formatter();
        assert!(fmt.is_requirement_up_to_date(
            &VersionReq::new("v4.2.0"),
            &ConcreteVersion::new("v4.2.0")
        ));
        assert!(!fmt.is_requirement_up_to_date(
            &VersionReq::new("v4.2.0"),
            &ConcreteVersion::new("v4.3.0")
        ));
    }

    #[test]
    fn test_is_requirement_up_to_date_unparseable_never_false_positive() {
        let fmt = formatter();
        assert!(fmt.is_requirement_up_to_date(
            &VersionReq::new("a".repeat(40)),
            &ConcreteVersion::new("v4.3.1")
        ));
        assert!(
            fmt.is_requirement_up_to_date(
                &VersionReq::new("main"),
                &ConcreteVersion::new("v4.3.1")
            )
        );
    }

    #[test]
    fn test_requirement_is_unresolved_sha_and_branch() {
        let fmt = formatter();
        assert!(fmt.requirement_is_unresolved(&VersionReq::new("a".repeat(40))));
        assert!(fmt.requirement_is_unresolved(&VersionReq::new("main")));
    }

    #[test]
    fn test_requirement_is_unresolved_tag_is_resolved() {
        let fmt = formatter();
        assert!(!fmt.requirement_is_unresolved(&VersionReq::new("v4")));
        assert!(!fmt.requirement_is_unresolved(&VersionReq::new("v4.2.0")));
    }

    #[test]
    fn test_format_version_replacing_for_tag_preserves_v_style() {
        let fmt = formatter();
        let d = dep(Some(PinStyle::Tag), "actions/checkout");
        assert_eq!(
            fmt.format_version_replacing_for(
                &d,
                &ConcreteVersion::new("5.0.0"),
                recognised(&fmt, "v4")
            ),
            "v5.0.0"
        );
        assert_eq!(
            fmt.format_version_replacing_for(
                &d,
                &ConcreteVersion::new("v5.0.0"),
                recognised(&fmt, "4")
            ),
            "5.0.0"
        );
    }

    /// Registry stub returning a fixed, newest-first tag list.
    #[cfg(feature = "lsp-responses")]
    struct StaticTagRegistry(Vec<crate::types::GithubActionsVersion>);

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
            _req: &'a VersionReq,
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

    /// Edit texts of every code action offered at the version of the only dependency in
    /// `content`, over a stub registry listing `tags` (newest first) and a seeded tag index.
    #[cfg(feature = "lsp-responses")]
    async fn update_action_texts(content: &str, tags: &[&str]) -> Vec<(String, String)> {
        use deps_core::VersionData;

        let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
        let parse_result = crate::parser::parse_workflow_yaml(content, &uri).unwrap();
        let fmt = formatter();
        let commit = CommitSha::parse(&"a".repeat(40)).unwrap();
        fmt.tag_index.insert(
            PackageName::new("actions/checkout"),
            Arc::new(TagIndex::from_tags(tags.iter().map(|tag| (*tag, &commit)))),
        );
        let registry = StaticTagRegistry(
            tags.iter()
                .map(|tag| crate::types::GithubActionsVersion {
                    version: ConcreteVersion::new(*tag),
                    sha: commit.clone(),
                    prerelease: false,
                    published_at: None,
                })
                .collect(),
        );
        let mut cached = std::collections::HashMap::new();
        cached.insert(
            NormalizedName::for_test("actions/checkout"),
            deps_core::PackageVersions::latest_only(tags[0]),
        );
        let resolved = std::collections::HashMap::new();
        let range = deps_core::ParseResult::dependencies(&parse_result)[0]
            .version_range()
            .unwrap();
        let actions = deps_core::lsp_helpers::generate_code_actions(
            &parse_result,
            range.start.into(),
            &uri,
            VersionData::new(&cached, &resolved),
            deps_core::FreshnessSettings::Disabled,
            content,
            &registry,
            &fmt,
        )
        .await;
        actions
            .into_iter()
            .filter_map(|action| {
                let edits = action.edit?.changes?;
                let text = edits.values().next()?.first()?.new_text.clone();
                Some((action.title, text))
            })
            .collect()
    }

    /// #1820: the "update version" code action for an unprefixed tag pin whose only published
    /// spelling is `v`-prefixed writes that spelling, the same text `deps-cli update` writes.
    #[cfg(feature = "lsp-responses")]
    #[tokio::test]
    async fn test_update_code_action_unpublished_unprefixed_tag_writes_published_spelling() {
        let content = "steps:\n  - uses: actions/checkout@4.2.2\n";
        let actions = update_action_texts(content, &["v7.0.1", "v4.2.2"]).await;
        assert!(
            actions
                .iter()
                .any(|(title, text)| title.contains("v7.0.1") && text == "v7.0.1"),
            "{actions:?}"
        );
        assert!(
            actions.iter().all(|(_, text)| text != "7.0.1"),
            "no action may write an unpublished spelling: {actions:?}"
        );
    }

    /// A v-prefixed pin updates to the v-prefixed tag, and a repository that publishes both
    /// spellings keeps the user's unprefixed style.
    #[cfg(feature = "lsp-responses")]
    #[tokio::test]
    async fn test_update_code_action_keeps_published_style() {
        let prefixed = update_action_texts(
            "steps:\n  - uses: actions/checkout@v4.2.2\n",
            &["v7.0.1", "v4.2.2"],
        )
        .await;
        assert!(
            prefixed.iter().any(|(_, text)| text == "v7.0.1"),
            "{prefixed:?}"
        );
        let both = update_action_texts(
            "steps:\n  - uses: actions/checkout@4.2.2\n",
            &["v7.0.1", "7.0.1", "4.2.2"],
        )
        .await;
        assert!(both.iter().any(|(_, text)| text == "7.0.1"), "{both:?}");
    }

    /// #1820: an unprefixed tag pin no published tag matches is rewritten to the published
    /// spelling through the sole production rewrite path, so the result never stays unknown.
    #[test]
    fn test_replacement_text_unpublished_unprefixed_tag_writes_published_spelling() {
        let fmt = formatter();
        seed_index(
            &fmt,
            "actions/checkout",
            &[("v4.2.2", 'a'), ("v7.0.1", 'b')],
        );
        let d = dep(Some(PinStyle::Tag), "actions/checkout");
        let latest = ConcreteVersion::new("v7.0.1");
        assert_eq!(
            deps_core::edit::replacement_text(&fmt, &d, &latest, "4.2.2").as_deref(),
            Some("v7.0.1")
        );
        assert_eq!(
            deps_core::edit::replacement_text(&fmt, &d, &latest, "v4.2.2").as_deref(),
            Some("v7.0.1")
        );
    }

    /// A repository publishing both spellings keeps the user's unprefixed style.
    #[test]
    fn test_replacement_text_published_unprefixed_style_is_preserved() {
        let fmt = formatter();
        seed_index(
            &fmt,
            "actions/checkout",
            &[("4.2.2", 'a'), ("7.0.1", 'b'), ("v7.0.1", 'b')],
        );
        let d = dep(Some(PinStyle::Tag), "actions/checkout");
        assert_eq!(
            deps_core::edit::replacement_text(&fmt, &d, &ConcreteVersion::new("v7.0.1"), "4.2.2")
                .as_deref(),
            Some("7.0.1")
        );
    }

    #[test]
    fn test_format_version_replacing_for_sha_resolves_via_tag_index() {
        let fmt = formatter();
        let name = PackageName::new("actions/checkout");
        let index =
            TagIndex::from_tags([("v5.0.0", &CommitSha::parse(&"deadbeef".repeat(5)).unwrap())]);
        fmt.tag_index.insert(name, Arc::new(index));

        let d = dep(
            Some(PinStyle::sha_for_test(&"1".repeat(40), Some("v4.2.0"))),
            "actions/checkout",
        );
        let new_text = fmt.format_version_replacing_for(
            &d,
            &ConcreteVersion::new("v5.0.0"),
            recognised(&fmt, "v4.2.0"),
        );
        assert_eq!(new_text, format!("{} # v5.0.0", "deadbeef".repeat(5)));
    }

    fn seed_index(fmt: &GithubActionsFormatter, name: &str, tags: &[(&str, char)]) {
        let shas: Vec<(&str, CommitSha)> = tags
            .iter()
            .map(|(tag, c)| (*tag, CommitSha::parse(&c.to_string().repeat(40)).unwrap()))
            .collect();
        fmt.tag_index.insert(
            PackageName::new(name),
            Arc::new(TagIndex::from_tags(shas.iter().map(|(t, s)| (*t, s)))),
        );
    }

    /// #1768: an OSV fix version `4.1.3` rewrites to the `v4.1.3` tag, commented in the index's
    /// own spelling.
    #[test]
    fn test_format_version_replacing_for_sha_fix_version_without_v_prefix() {
        let fmt = formatter();
        seed_index(&fmt, "actions/checkout", &[("v4.1.3", 'd')]);
        let d = dep(
            Some(PinStyle::sha_for_test(&"1".repeat(40), Some("v4.1.2"))),
            "actions/checkout",
        );
        let new_text = fmt.format_version_replacing_for(
            &d,
            &ConcreteVersion::new("4.1.3"),
            recognised(&fmt, "v4.1.2"),
        );
        assert_eq!(new_text, format!("{} # v4.1.3", "d".repeat(40)));
    }

    /// A latest bump keeps resolving by the exact key when a differently spelled twin points
    /// at another commit.
    #[test]
    fn test_format_version_replacing_for_sha_latest_bump_survives_conflicting_twins() {
        let fmt = formatter();
        seed_index(&fmt, "o/r", &[("v1.2.3", 'a'), ("1.2.3", 'b')]);
        let d = dep(
            Some(PinStyle::sha_for_test(&"1".repeat(40), Some("v1.2.2"))),
            "o/r",
        );
        let new_text = fmt.format_version_replacing_for(
            &d,
            &ConcreteVersion::new("v1.2.3"),
            recognised(&fmt, "v1.2.2"),
        );
        assert_eq!(new_text, format!("{} # v1.2.3", "a".repeat(40)));
    }

    /// The "pin current tag" action stays exact-key: `4.1.3` is not `v4.1.3` there.
    #[test]
    fn test_sha_pin_replacement_for_stays_exact_key() {
        let fmt = formatter();
        seed_index(&fmt, "actions/checkout", &[("v4.1.3", 'd')]);
        let name = PackageName::new("actions/checkout");
        assert_eq!(fmt.sha_pin_replacement_for(&name, "4.1.3"), None);
    }

    /// Issue #1347 critic finding (C1), real-formatter regression: `requirement_is_unresolved`
    /// is `true` for every full-SHA pin (it means "not decidable from text alone", not
    /// "unexpanded placeholder, don't touch") — `deps_core::edit::plan_vulnerability_fix` must
    /// never gate on that predicate, or this ecosystem's working SHA-preserving vulnerability
    /// remediation would be silently suppressed. Proven here against the real
    /// `GithubActionsFormatter`, not a mock.
    #[test]
    fn test_plan_vulnerability_fix_still_remediates_sha_pin() {
        use deps_core::edit::{FixTargetContext, plan_vulnerability_fix};
        use deps_core::osv::{
            Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
        };

        let fmt = formatter();
        let name = PackageName::new("actions/checkout");
        let index =
            TagIndex::from_tags([("v5.0.0", &CommitSha::parse(&"deadbeef".repeat(5)).unwrap())]);
        fmt.tag_index.insert(name, Arc::new(index));

        let old_sha = "a".repeat(40);
        let d = dep(
            Some(PinStyle::sha_for_test(&old_sha, Some("v4.2.0"))),
            "actions/checkout",
        );
        assert!(
            fmt.requirement_is_unresolved(&VersionReq::new(old_sha)),
            "sanity check: a bare SHA is 'unresolved' by this formatter's own definition"
        );

        let advisory = Arc::new(
            Advisory::new(
                "GHSA-test-0003".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id")
            .with_fixed_versions(vec![OsvVersion::new("v5.0.0")]),
        );
        let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
            .with_fix_target_status(UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("v5.0.0"),
            });

        let planned = plan_vulnerability_fix(
            &d,
            d.version_range.expect("test dep has a version range"),
            "v4.2.0",
            &dv,
            FixTargetContext::default(),
            &fmt,
        );

        assert_eq!(
            planned
                .expect("fix must still be planned for a SHA pin")
                .edit
                .new_text,
            format!("{} # v5.0.0", "deadbeef".repeat(5))
        );
    }

    /// #1768: an OSV fix version spelled `4.1.3` against the tag `v4.1.3` plans a SHA rewrite
    /// whose comment keeps the tag's own spelling, and the rewritten pin re-parses to that
    /// commit and tag (the `deps-cli update --security-only` write path).
    #[test]
    fn test_plan_vulnerability_fix_sha_pin_fix_version_without_v_prefix_round_trips() {
        use deps_core::edit::{FixTargetContext, plan_vulnerability_fix};
        use deps_core::osv::{
            Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
        };

        let fmt = formatter();
        let (old_sha, new_sha) = ("a".repeat(40), "b".repeat(40));
        fmt.tag_index.insert(
            PackageName::new("actions/checkout"),
            Arc::new(TagIndex::from_tags([(
                "v4.1.3",
                &CommitSha::parse(&new_sha).unwrap(),
            )])),
        );
        let content = format!("steps:\n  - uses: actions/checkout@{old_sha} # v4.1.2\n");
        let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
        let parsed = crate::parser::parse_workflow_yaml(&content, &uri).unwrap();
        let dep = &parsed.dependencies[0];
        let range = dep.version_range.expect("SHA pin has a version range");

        let advisory = Arc::new(
            Advisory::new(
                "GHSA-test-1768".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id")
            .with_fixed_versions(vec![OsvVersion::new("4.1.3")]),
        );
        let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
            .with_fix_target_status(UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("4.1.3"),
            });

        let planned =
            plan_vulnerability_fix(dep, range, "v4.1.2", &dv, FixTargetContext::default(), &fmt)
                .expect("fix is planned for the SHA pin");
        assert_eq!(planned.edit.new_text, format!("{new_sha} # v4.1.3"));

        assert_eq!(
            (range.start.character, range.end.character),
            (27, 27 + 40 + " # v4.1.2".len() as u32),
            "the edit range spans the SHA and its comment"
        );
        let rewritten = content.replacen(&format!("{old_sha} # v4.1.2"), &planned.edit.new_text, 1);
        let reparsed = crate::parser::parse_workflow_yaml(&rewritten, &uri).unwrap();
        let reparsed = &reparsed.dependencies[0];
        assert_matches!(
            &reparsed.pin,
            Some(PinStyle::Sha { sha, .. }) if sha.as_str() == new_sha
        );
        assert_eq!(reparsed.sha_comment().unwrap().tag(), "v4.1.3");
    }

    /// FR-010 sibling fix (security audit finding): a quoted-scalar SHA pin must never get
    /// `# {tag}` appended inside the quotes — the comment is written after the closing
    /// delimiters (#1732).
    #[test]
    fn test_format_version_replacing_for_sha_quoted_scalar_keeps_closing_quote() {
        let fmt = formatter();
        let name = PackageName::new("actions/checkout");
        let index =
            TagIndex::from_tags([("v5.0.0", &CommitSha::parse(&"deadbeef".repeat(5)).unwrap())]);
        fmt.tag_index.insert(name, Arc::new(index));

        let content = format!(
            "steps:\n  - uses: \"actions/checkout@{}\" # v4.2.0\n",
            "a".repeat(40)
        );
        let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
        let parsed = crate::parser::parse_workflow_yaml(&content, &uri).unwrap();
        let d = &parsed.dependencies[0];
        assert!(!d.is_plain_scalar);

        let new_text = fmt.format_version_replacing_for(
            d,
            &ConcreteVersion::new("v5.0.0"),
            recognised(&fmt, "v4.2.0"),
        );
        assert_eq!(new_text, format!("{}\" # v5.0.0", "deadbeef".repeat(5)));
    }

    /// A release name that is not a comment-shaped tag must not be written as a comment the
    /// next parse cannot read back: the stale comment is dropped and the closer kept.
    #[test]
    fn test_format_version_replacing_for_sha_non_version_target_writes_no_comment() {
        let fmt = formatter();
        let name = PackageName::new("actions/checkout");
        let index =
            TagIndex::from_tags([("stable", &CommitSha::parse(&"deadbeef".repeat(5)).unwrap())]);
        fmt.tag_index.insert(name, Arc::new(index));

        let d = dep(
            Some(PinStyle::sha_for_test(&"1".repeat(40), Some("v4.2.0"))),
            "actions/checkout",
        );
        assert_eq!(
            fmt.format_version_replacing_for(
                &d,
                &ConcreteVersion::new("stable"),
                recognised(&fmt, "v4.2.0")
            ),
            "deadbeef".repeat(5)
        );
    }

    /// Parses `line` (one `uses:` step), rewrites its pin to the non-version release `stable`
    /// and returns the edited line.
    fn rewrite_to_non_version_release(line: &str) -> String {
        let fmt = formatter();
        let index =
            TagIndex::from_tags([("stable", &CommitSha::parse(&"deadbeef".repeat(5)).unwrap())]);
        fmt.tag_index
            .insert(PackageName::new("actions/checkout"), Arc::new(index));

        let content = format!("steps:\n  - {line}\n");
        let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
        let parsed = crate::parser::parse_workflow_yaml(&content, &uri).unwrap();
        let d = &parsed.dependencies[0];
        let range = d.version_range.unwrap();
        let replacement = fmt.format_version_replacing_for(
            d,
            &ConcreteVersion::new("stable"),
            recognised(&fmt, "v1.0.0"),
        );
        let edited_line = content.lines().nth(1).unwrap();
        let (start, end) = (range.start.character as usize, range.end.character as usize);
        format!(
            "{}{replacement}{}",
            edited_line.get(..start).unwrap(),
            edited_line.get(end..).unwrap()
        )
    }

    /// S2: words after the stale tag stay inside a comment when the tag is dropped.
    #[test]
    fn test_non_version_target_keeps_trailing_comment_words_inside_comment() {
        let sha = "a".repeat(40);
        let new = "deadbeef".repeat(5);
        assert_eq!(
            rewrite_to_non_version_release(&format!(
                "uses: actions/checkout@{sha} # v1.0.0 pinned for CVE"
            )),
            format!("  - uses: actions/checkout@{new} # pinned for CVE")
        );
    }

    #[test]
    fn test_non_version_target_keeps_trailing_comment_words_for_quoted_ref() {
        let sha = "a".repeat(40);
        let new = "deadbeef".repeat(5);
        assert_eq!(
            rewrite_to_non_version_release(&format!(
                "uses: \"actions/checkout@{sha}\" # v1.0.0 pinned for CVE"
            )),
            format!("  - uses: \"actions/checkout@{new}\" # pinned for CVE")
        );
    }

    #[test]
    fn test_non_version_target_drops_comment_without_trailing_words() {
        let sha = "a".repeat(40);
        let new = "deadbeef".repeat(5);
        assert_eq!(
            rewrite_to_non_version_release(&format!("uses: actions/checkout@{sha} # v1.0.0")),
            format!("  - uses: actions/checkout@{new}")
        );
    }

    /// Issue #898 critic follow-up (S1): a flow-style SHA ref with sibling YAML content
    /// (`, with: {node-version: 20}}`) must withhold the `# {tag}`-appending edit even on
    /// a `TagIndex` hit, exactly like the quoted-scalar guard above — otherwise accepting
    /// the version-update code action comments out the sibling content, producing an
    /// unterminated flow mapping. Manifest shape from the issue's exact repro:
    /// `- {uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683, with: {node-version: 20}}`.
    #[test]
    fn test_format_version_replacing_for_sha_flow_style_commentless_rewrites_only_the_sha() {
        let fmt = formatter();
        let name = PackageName::new("actions/checkout");
        let index =
            TagIndex::from_tags([("v5.0.0", &CommitSha::parse(&"deadbeef".repeat(5)).unwrap())]);
        fmt.tag_index.insert(name, Arc::new(index));

        let sha = "11bd71901bbe5b1630ceea73d27597364c9af683";
        let mut d = dep(Some(PinStyle::sha_for_test(sha, None)), "actions/checkout");
        d.is_last_on_line = false;

        // #1724: only the 40 hex is rewritten; `version_range` never covers the flow siblings.
        let new_text = fmt.format_version_replacing_for(
            &d,
            &ConcreteVersion::new("v5.0.0"),
            recognised(&fmt, sha),
        );
        assert_eq!(
            new_text,
            "deadbeef".repeat(5),
            "a flow-style SHA ref with sibling content must never gain a `# {{tag}}` suffix"
        );
        assert!(!new_text.contains('#'));
    }

    /// #1724: a quoted commentless SHA pin is rewritten to the bare new SHA.
    #[test]
    fn test_format_version_replacing_for_sha_quoted_commentless_rewrites_only_the_sha() {
        let fmt = formatter();
        let index =
            TagIndex::from_tags([("v5.0.0", &CommitSha::parse(&"deadbeef".repeat(5)).unwrap())]);
        fmt.tag_index
            .insert(PackageName::new("actions/checkout"), Arc::new(index));

        let sha = "11bd71901bbe5b1630ceea73d27597364c9af683";
        let mut d = dep(Some(PinStyle::sha_for_test(sha, None)), "actions/checkout");
        d.is_plain_scalar = false;

        assert_eq!(
            fmt.format_version_replacing_for(
                &d,
                &ConcreteVersion::new("v5.0.0"),
                recognised(&fmt, sha)
            ),
            "deadbeef".repeat(5)
        );
        assert_eq!(
            fmt.format_version_replacing_for(
                &d,
                &ConcreteVersion::new("v9.9.9"),
                recognised(&fmt, sha)
            ),
            sha,
            "an index miss keeps the no-op literal fallback"
        );
    }

    /// Positive-control companion to the withhold test above: an ordinary,
    /// genuinely-last-on-line SHA ref (the overwhelming common case) must keep resolving
    /// through `TagIndex` and appending `# {tag}` — the #898 fix must not become overly
    /// conservative and silently withhold a safe, correct edit.
    #[test]
    fn test_format_version_replacing_for_sha_last_on_line_still_appends_tag_comment() {
        let fmt = formatter();
        let name = PackageName::new("actions/checkout");
        let index =
            TagIndex::from_tags([("v5.0.0", &CommitSha::parse(&"deadbeef".repeat(5)).unwrap())]);
        fmt.tag_index.insert(name, Arc::new(index));

        let d = dep(
            Some(PinStyle::sha_for_test(
                "11bd71901bbe5b1630ceea73d27597364c9af683",
                Some("v4.2.0"),
            )),
            "actions/checkout",
        );
        assert!(d.is_last_on_line);

        let new_text = fmt.format_version_replacing_for(
            &d,
            &ConcreteVersion::new("v5.0.0"),
            recognised(&fmt, "v4.2.0"),
        );
        assert_eq!(new_text, format!("{} # v5.0.0", "deadbeef".repeat(5)));
    }

    #[test]
    fn test_format_version_replacing_for_sha_miss_returns_raw_literal_not_current() {
        // B1: on a TagIndex miss, the guard must compare against the raw literal span, never
        // `current` (the synthesized tag requirement), or a SHA pin silently downgrades to tag.
        let fmt = formatter();
        let sha = "a".repeat(40);
        let d = dep(
            Some(PinStyle::sha_for_test(&sha, Some("v4.2.0"))),
            "actions/checkout",
        );
        let new_text = fmt.format_version_replacing_for(
            &d,
            &ConcreteVersion::new("v5.0.0"),
            recognised(&fmt, "v4.2.0"),
        );
        assert_eq!(new_text, format!("{sha} # v4.2.0"));
        assert_ne!(new_text, "v4.2.0");
    }

    #[test]
    fn test_format_version_replacing_for_branch_returns_current_unchanged() {
        let fmt = formatter();
        let d = dep(Some(PinStyle::Branch), "dev/tool");
        assert_eq!(
            fmt.format_version_replacing_for(
                &d,
                &ConcreteVersion::new("v1.0.0"),
                recognised(&fmt, "main")
            ),
            "main"
        );
    }

    #[test]
    fn test_sha_pin_replacement_for_hit() {
        let fmt = formatter();
        let name = PackageName::new("actions/checkout");
        let index = TagIndex::from_tags([("v4", &CommitSha::parse(&"a".repeat(40)).unwrap())]);
        fmt.tag_index.insert(name.clone(), Arc::new(index));

        assert_eq!(
            fmt.sha_pin_replacement_for(&name, "v4"),
            Some(format!("{} # v4", "a".repeat(40)))
        );
    }

    /// M5 (tasks.md T003 gotcha): `TagIndex.tag_to_sha` keys are exact tag strings as
    /// published — a repository that tags without a `v` prefix must still hit.
    #[test]
    fn test_sha_pin_replacement_for_hit_without_v_prefix() {
        let fmt = formatter();
        let name = PackageName::new("owner/repo");
        let index = TagIndex::from_tags([("2.1.0", &CommitSha::parse(&"b".repeat(40)).unwrap())]);
        fmt.tag_index.insert(name.clone(), Arc::new(index));

        assert_eq!(
            fmt.sha_pin_replacement_for(&name, "2.1.0"),
            Some(format!("{} # 2.1.0", "b".repeat(40)))
        );
    }

    #[test]
    fn test_sha_pin_replacement_for_miss_no_repo_entry() {
        let fmt = formatter();
        let name = PackageName::new("actions/checkout");
        assert_eq!(fmt.sha_pin_replacement_for(&name, "v4"), None);
    }

    #[test]
    fn test_sha_pin_replacement_for_miss_tag_not_indexed() {
        let fmt = formatter();
        let name = PackageName::new("actions/checkout");
        let index = TagIndex::from_tags([("v4", &CommitSha::parse(&"a".repeat(40)).unwrap())]);
        fmt.tag_index.insert(name.clone(), Arc::new(index));

        assert_eq!(fmt.sha_pin_replacement_for(&name, "v5"), None);
    }

    /// SC-005: the "Pin to commit SHA" code action's replacement text must be
    /// byte-identical to what `format_version_replacing_for`'s `PinStyle::Sha` branch
    /// already produces for the same `(name, tag)` pair.
    #[test]
    fn test_sha_pin_replacement_for_matches_format_version_replacing_for_sha_branch() {
        let fmt = formatter();
        let name = PackageName::new("actions/checkout");
        let index = TagIndex::from_tags([("v4", &CommitSha::parse(&"a".repeat(40)).unwrap())]);
        fmt.tag_index.insert(name.clone(), Arc::new(index));

        let via_sha_pin_action = fmt.sha_pin_replacement_for(&name, "v4").unwrap();

        let sha_dep = dep(
            Some(PinStyle::sha_for_test(&"c".repeat(40), Some("v3"))),
            "actions/checkout",
        );
        let via_outdated_sha_update = fmt.format_version_replacing_for(
            &sha_dep,
            &ConcreteVersion::new("v4"),
            recognised(&fmt, "v3"),
        );

        assert_eq!(via_sha_pin_action, via_outdated_sha_update);
    }

    /// #1391 review S1: #1390's own repro text (`v4.<%= py %>`), parsed through the real
    /// `crate::parser::parse_workflow_yaml` path rather than a hand-built `GithubActionsDependency`
    /// — closes the coverage gap the existing `plan_vulnerability_fix` tests above leave (they
    /// only exercise ordinary tag/SHA pins, not the shared generic-template detector).
    #[test]
    fn test_plan_vulnerability_fix_generic_placeholder_through_real_parser_is_not_rewritten() {
        use deps_core::edit::{FixTargetContext, VulnFixSkip, plan_vulnerability_fix};
        use deps_core::osv::{
            Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
        };

        let yaml = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4.<%= py %>\n";
        let uri = deps_core::test_util::test_uri("/test/.github/workflows/ci.yml");
        let result = crate::parser::parse_workflow_yaml(yaml, &uri).expect("valid yaml");
        let dep = result
            .dependencies
            .iter()
            .find(|d| d.name().as_str() == "actions/checkout")
            .expect("actions/checkout parsed");
        let current = dep
            .version_requirement()
            .expect("parser preserves the raw templated ref text")
            .as_str();
        assert_eq!(current, "v4.<%= py %>");
        let version_range = dep
            .version_range()
            .expect("templated ref has a version range");

        let advisory = std::sync::Arc::new(
            Advisory::new(
                "GHSA-test-0004".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id")
            .with_fixed_versions(vec![OsvVersion::new("v5")]),
        );
        let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
            .with_fix_target_status(UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("v5"),
            });

        let planned = plan_vulnerability_fix(
            dep,
            version_range,
            current,
            &dv,
            FixTargetContext::default(),
            &formatter(),
        );

        assert_eq!(
            planned,
            Err(VulnFixSkip::UnresolvedPlaceholder),
            "the real GithubActionsFormatter must suppress the fix for #1390's unexpanded ERB \
             template placeholder, got {planned:?}"
        );
    }

    /// #1683: OSV names are exact-case, so a lowercase `uses:` maps to the canonical casing
    /// GitHub reported, and to `None` (never the written casing) while it is unconfirmed.
    #[test]
    fn test_osv_package_name_uses_canonical_casing_from_tag_index() {
        let yaml = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: azure/setup-kubectl@v3\n";
        let uri = deps_core::test_util::test_uri("/test/.github/workflows/ci.yml");
        let result = crate::parser::parse_workflow_yaml(yaml, &uri).expect("valid yaml");
        let dep = result.dependencies.first().expect("one dependency");
        let name = PackageName::new("azure/setup-kubectl");
        let formatter = formatter();

        assert_eq!(formatter.osv_package_name(dep), None, "cold index");
        assert_eq!(
            formatter.osv_name_availability(dep),
            OsvNameAvailability::AwaitingRegistryData {
                written_fallback: deps_core::osv::OsvPackageName::new_or_skip(
                    "azure/setup-kubectl"
                ),
            }
        );

        formatter
            .tag_index
            .insert(name.clone(), Arc::new(TagIndex::default()));
        assert_eq!(formatter.osv_package_name(dep), None, "unconfirmed casing");

        let canonical = deps_core::github::CanonicalRepoName::from_commit_url(
            "https://api.github.com/repos/Azure/setup-kubectl/commits/abc",
        );
        formatter.tag_index.insert(
            name,
            Arc::new(TagIndex::default().with_canonical_repo_name(canonical)),
        );
        assert_eq!(
            formatter
                .osv_package_name(dep)
                .as_ref()
                .map(deps_core::osv::OsvPackageName::as_str),
            Some("Azure/setup-kubectl")
        );
        assert_eq!(
            formatter.osv_name_availability(dep),
            OsvNameAvailability::Ready
        );
    }

    /// #1683, #1873: the same action written in two casings shares one tag index, so one
    /// confirmed canonical name makes every spelling of it `Ready`.
    #[test]
    fn test_osv_package_name_same_action_in_two_casings() {
        let yaml = "on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: Azure/setup-kubectl@v3\n      - uses: azure/setup-kubectl@v3\n";
        let uri = deps_core::test_util::test_uri("/test/.github/workflows/ci.yml");
        let result = crate::parser::parse_workflow_yaml(yaml, &uri).expect("valid yaml");
        let deps = &result.dependencies;
        assert_eq!(deps.len(), 2);
        let canonical = || {
            Arc::new(TagIndex::default().with_canonical_repo_name(
                deps_core::github::CanonicalRepoName::from_commit_url(
                    "https://api.github.com/repos/Azure/setup-kubectl/commits/abc",
                ),
            ))
        };

        for populated in [
            &[][..],
            &["Azure/setup-kubectl"],
            &["Azure/setup-kubectl", "azure/setup-kubectl"],
        ] {
            let formatter = formatter();
            for key in populated {
                formatter
                    .tag_index
                    .insert(PackageName::new(*key), canonical());
            }
            for dep in deps {
                let expected = if populated.is_empty() {
                    None
                } else {
                    Some("Azure/setup-kubectl")
                };
                assert_eq!(
                    formatter
                        .osv_package_name(dep)
                        .as_ref()
                        .map(deps_core::osv::OsvPackageName::as_str),
                    expected,
                    "populated={populated:?} dep={}",
                    dep.name().as_str()
                );
                assert_eq!(
                    formatter.osv_name_availability(dep) == OsvNameAvailability::Ready,
                    expected.is_some()
                );
            }
        }
    }

    #[test]
    fn locked_commit_accepts_locked_and_transitive_tag_or_branch_pins_only() {
        let locked_sha = CommitSha::parse(&"a".repeat(40)).unwrap();
        let pin_sha = CommitSha::parse(&"b".repeat(40)).unwrap();
        let make = |pin, lock| GithubActionsDependency {
            name: PackageName::new("actions/checkout"),
            name_range: Range::default(),
            version_req: Some(VersionReq::new("v4")),
            version_range: Some(Range::default()),
            pin,
            source: DependencySource::Registry,
            is_plain_scalar: true,
            is_last_on_line: true,
            target: UsesTarget::Action,
            called_path: None,
            lock,
        };

        assert_eq!(
            GithubActionsFormatter::locked_commit(&make(
                Some(PinStyle::Tag),
                LockCoverage::Locked {
                    commit: Some(locked_sha.clone()),
                },
            )),
            Some(&locked_sha)
        );
        assert_eq!(
            GithubActionsFormatter::locked_commit(&make(
                Some(PinStyle::Branch),
                LockCoverage::Transitive {
                    commit: Some(locked_sha.clone()),
                },
            )),
            Some(&locked_sha)
        );
        assert_eq!(
            GithubActionsFormatter::locked_commit(&make(
                Some(PinStyle::Tag),
                LockCoverage::Transitive { commit: None },
            )),
            None
        );
        assert_eq!(
            GithubActionsFormatter::locked_commit(&make(
                Some(PinStyle::Tag),
                LockCoverage::SharedWithLock,
            )),
            None
        );
        assert_eq!(
            GithubActionsFormatter::locked_commit(&make(
                Some(PinStyle::Sha {
                    sha: pin_sha,
                    comment: None,
                }),
                LockCoverage::Locked {
                    commit: Some(locked_sha),
                },
            )),
            None
        );
    }

    #[test]
    fn classify_requirement_status_uses_locked_commit_for_locked_tag_and_branch_pins() {
        let old_sha = CommitSha::parse(&"a".repeat(40)).unwrap();
        let new_sha = CommitSha::parse(&"b".repeat(40)).unwrap();
        let fmt = formatter();
        fmt.tag_index.insert(
            PackageName::new("actions/checkout"),
            Arc::new(TagIndex::from_tags([
                ("v4.0.0", &old_sha),
                ("v4.1.0", &new_sha),
            ])),
        );
        let latest = ConcreteVersion::new("v4.1.0");

        let moved_tag_dep = GithubActionsDependency {
            name: PackageName::new("actions/checkout"),
            name_range: Range::default(),
            version_req: Some(VersionReq::new("v4.1.0")),
            version_range: Some(Range::default()),
            pin: Some(PinStyle::Tag),
            source: DependencySource::Registry,
            is_plain_scalar: true,
            is_last_on_line: true,
            target: UsesTarget::Action,
            called_path: None,
            lock: LockCoverage::Locked {
                commit: Some(old_sha.clone()),
            },
        };
        assert_eq!(
            fmt.requirement_status_for(&moved_tag_dep, &VersionReq::new("v4.1.0"), &latest),
            RequirementStatus::Outdated,
            "locked tag pointing at older commit v4.0.0 must read Outdated against latest v4.1.0"
        );

        let locked_branch_up_to_date = GithubActionsDependency {
            version_req: Some(VersionReq::new("main")),
            pin: Some(PinStyle::Branch),
            lock: LockCoverage::Locked {
                commit: Some(new_sha),
            },
            ..moved_tag_dep.clone()
        };
        assert_eq!(
            fmt.requirement_status_for(
                &locked_branch_up_to_date,
                &VersionReq::new("main"),
                &latest,
            ),
            RequirementStatus::UpToDate
        );

        let locked_branch_outdated = GithubActionsDependency {
            version_req: Some(VersionReq::new("main")),
            pin: Some(PinStyle::Branch),
            lock: LockCoverage::Locked {
                commit: Some(old_sha),
            },
            ..moved_tag_dep
        };
        assert_eq!(
            fmt.requirement_status_for(&locked_branch_outdated, &VersionReq::new("main"), &latest),
            RequirementStatus::Outdated
        );
    }
}

#[cfg(test)]
mod registry_identity_tests {
    use super::*;

    #[test]
    fn a_requirement_is_a_full_sha_or_a_version_tag() {
        let well_formed =
            |text: &str| formatter().is_well_formed_requirement(&deps_core::VersionReq::new(text));
        for accepted in ["v3", "v3.7.0", "0123456789abcdef0123456789abcdef01234567"] {
            assert!(well_formed(accepted), "{accepted}");
        }
        assert!(!well_formed("!!! nonsense"));
    }

    fn formatter() -> GithubActionsFormatter {
        GithubActionsFormatter::new(Default::default())
    }

    #[test]
    fn a_manifest_only_shape_is_not_a_registry_identity() {
        for name in ["./local-action", "docker://alpine", "$/nested"] {
            assert!(formatter().validate_package_name(name).is_ok(), "{name}");
            assert!(
                formatter().validate_registry_package_name(name).is_err(),
                "{name}"
            );
        }
    }
}
