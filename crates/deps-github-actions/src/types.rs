//! GitHub Actions dependency and version types.

use deps_core::github::RepoPath;
use deps_core::lsp_helpers::{
    ClosingDelimiters, CommentSlot, CommentTag, CommitSha, ShaPinComment, ShaPinTail,
};
use deps_core::parser::DependencySource;
use deps_core::position::Range;
use url::Url;

/// How a `uses:` step's ref is pinned, driving requirement synthesis and edit shape.
///
/// `None` on [`GithubActionsDependency::pin`] (rather than a fourth variant here) covers
/// every non-resolvable form (`./local`, `docker://…`, or a bare
/// `uses: owner/repo` with no `@` at all) — those have no ref to classify.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinStyle {
    /// A tag ref, e.g. `@v4` or `@v4.2.0`.
    Tag,
    /// A 40-character commit SHA ref, optionally annotated with a trailing
    /// `# vX.Y.Z` comment naming the tag it corresponds to.
    Sha {
        /// The pinned commit, validated and lowercase-canonical.
        sha: CommitSha,
        /// The `# vX`/`# vX.Y`/`# vX.Y.Z` comment, if present and tag-shaped (see
        /// `parser`'s comment-tag rule, issue #907).
        comment: Option<ShaComment>,
    },
    /// A branch ref, e.g. `@main`.
    Branch,
}

/// The trailing `# <tag>` comment of a SHA-pinned `uses:` step.
///
/// Built only by the parser, so `tag` is always a tag-shaped token (see `parser`'s
/// comment-tag rule, issue #907) and `literal` is exactly the text the dependency's
/// `version_range` spans (`<sha>{closers} # <tag>`).
///
/// # Examples
///
/// ```
/// use deps_core::Dependency;
/// use deps_github_actions::{PinStyle, parse_workflow_yaml};
///
/// let sha = "a".repeat(40);
/// let content = format!("steps:\n  - uses: actions/checkout@{sha} # v4.2.0\n");
/// let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
/// let result = parse_workflow_yaml(&content, &uri).unwrap();
/// let Some(PinStyle::Sha { comment: Some(comment), .. }) = &result.dependencies[0].pin else {
///     unreachable!("fixture is a commented SHA pin");
/// };
/// assert_eq!(comment.tag(), "v4.2.0");
/// assert_eq!(comment.literal(), format!("{sha} # v4.2.0"));
/// assert!(comment.closing_delimiters().is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShaComment {
    comment: ShaPinComment,
    literal: String,
}

impl ShaComment {
    pub(crate) const fn new(comment: ShaPinComment, literal: String) -> Self {
        Self { comment, literal }
    }

    /// The tag named by the comment (`v4.2.0`), without the `#`.
    #[must_use]
    pub fn tag(&self) -> &str {
        self.comment.tag.as_str()
    }

    /// The tag named by the comment, as the validated shared type.
    #[must_use]
    pub const fn comment_tag(&self) -> &CommentTag {
        &self.comment.tag
    }

    /// LSP range of the tag token alone, excluding the `#` and surrounding blanks.
    #[must_use]
    pub const fn tag_range(&self) -> Range {
        self.comment.tag_range
    }

    /// The closing quote/flow closers between the SHA and the comment.
    #[must_use]
    pub const fn closing_delimiters(&self) -> &ClosingDelimiters {
        &self.comment.closing
    }

    /// The shared comment payload ([`deps_core::lsp_helpers::sha_pin_rewrite`]'s input).
    #[must_use]
    pub const fn pin_comment(&self) -> &ShaPinComment {
        &self.comment
    }

    /// The raw `<sha>{closers} # <tag>` text the dependency's `version_range` spans.
    #[must_use]
    pub fn literal(&self) -> &str {
        &self.literal
    }
}

/// Builds a neutral dependency for the cross-ecosystem `non_public_route` guard; see
/// [`ProbeDependency`](deps_core::lsp_helpers::ProbeDependency).
impl deps_core::lsp_helpers::ProbeDependency for GithubActionsDependency {
    fn probe(name: deps_core::PackageName, source: deps_core::parser::DependencySource) -> Self {
        Self {
            name,
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            pin: None,
            source,
            is_plain_scalar: true,
            is_last_on_line: true,
            target: UsesTarget::Action,
            called_path: None,
            lock: LockCoverage::Unmanaged,
        }
    }

    fn route_probes(_name: deps_core::PackageName) -> Vec<Self> {
        Vec::new()
    }
}

#[cfg(test)]
impl PinStyle {
    /// A [`PinStyle::Sha`] with a synthetic `# tag` comment, for tests that build dependencies
    /// by hand instead of parsing a workflow.
    pub(crate) fn sha_for_test(sha: &str, comment_tag: Option<&str>) -> Self {
        let sha = CommitSha::parse(sha).expect("test SHA must be 40 hex characters");
        let comment = comment_tag.map(|tag| {
            ShaComment::new(
                ShaPinComment::new(
                    deps_core::lsp_helpers::CommentTag::parse(tag)
                        .expect("test tag must be comment-shaped"),
                    ClosingDelimiters::default(),
                    Range::default(),
                )
                .with_remainder(deps_core::lsp_helpers::CommentRemainder::Empty),
                format!("{sha} # {tag}"),
            )
        });
        Self::Sha { sha, comment }
    }
}

/// What a `uses:` value calls, which decides how its mutable ref is reported.
///
/// Both kinds are versioned by the host repository's tags. They differ only in the
/// mutable-ref finding: a reusable-workflow call is reported for a branch ref too (#2382).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsesTarget {
    /// An action step, a pre-commit hook repository, or a value with no ref to call.
    Action,
    /// A job-level `owner/repo/.github/workflows/x.yml@ref` call.
    ReusableWorkflow,
}

/// How `.github/workflows/actions.lock` covers one `uses:` occurrence.
///
/// Set while parsing from the repository's lock file; a document parsed without one, and
/// every form a lock file does not cover, is [`Self::Unmanaged`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockCoverage {
    /// No lock entry governs this occurrence.
    Unmanaged,
    /// The workflow's lock entry lists this ref, so the run uses the locked commit.
    Locked {
        /// The locked commit; `None` when the lock records no readable SHA-1.
        commit: Option<CommitSha>,
    },
    /// The workflow is recorded in the lock file but this ref is not, so its run fails.
    Missing,
    /// An action manifest whose ref the lock file records under some workflow.
    SharedWithLock,
    /// A transitive dependency recorded in `actions.lock` `dependencies:` but not listed directly
    /// under this workflow's `workflows:` entry (#2512).
    Transitive {
        /// The locked commit; `None` when the lock records no readable SHA-1.
        commit: Option<CommitSha>,
    },
}

/// Parsed `uses:` dependency from a GitHub Actions workflow file, with position tracking.
///
/// `name` is `owner/repo` — truncated at the second `/` for a subdirectory action
/// (`github/codeql-action/init@v3` -> `github/codeql-action`) or a reusable-workflow call
/// (`owner/repo/.github/workflows/x.yml@ref` -> `owner/repo`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubActionsDependency {
    /// `owner/repo` identity.
    pub name: deps_core::PackageName,
    /// LSP range of the `owner/repo` text (truncated at the second `/`).
    pub name_range: Range,
    /// Normalized version requirement: the tag text for a [`PinStyle::Tag`] or a
    /// [`PinStyle::Sha`] with a `comment`, the raw SHA for a commentless
    /// [`PinStyle::Sha`], the branch name for [`PinStyle::Branch`] — `None` for a
    /// non-resolvable source.
    pub version_req: Option<deps_core::VersionReq>,
    /// LSP range of the ref text — for a [`PinStyle::Sha`] with a `comment`, this
    /// extends through the comment token (`<40hex> # v4.2.0`), including any
    /// [`ClosingDelimiters`] in between
    /// (`<40hex>" # v4.2.0`). `None` for a
    /// non-resolvable source or a bare `uses: owner/repo` with no `@` at all.
    pub version_range: Option<Range>,
    /// How the ref is pinned; `None` for a non-resolvable source.
    pub pin: Option<PinStyle>,
    /// Dependency source: [`DependencySource::Registry`] for any `@ref` form (tag, SHA,
    /// or branch — all resolvable against the GitHub tags API by `name` alone),
    /// [`DependencySource::Path`] for `./local`, [`DependencySource::Url`] for
    /// `docker://image:tag`.
    pub source: DependencySource,
    /// Whether the whole `uses:` value was written as a plain (unquoted) YAML scalar,
    /// as opposed to single- or double-quoted (`uses: "actions/checkout@v4"`).
    ///
    /// For a quoted scalar, `version_range` spans text *inside* the quotes — writing
    /// `{sha} # {tag}` there would place a `#` inside the string rather than starting a
    /// YAML comment, producing a `uses:` value GitHub Actions rejects and that re-parses
    /// as [`PinStyle::Branch`] (issue #473, spec 031 FR-010). A SHA-pin code action must
    /// check this before writing any edit that assumes an unquoted YAML comment can
    /// follow the ref text — see `crate::formatter::GithubActionsFormatter::sha_pin_replacement_for`'s
    /// caller.
    pub is_plain_scalar: bool,
    /// Whether only whitespace, or a whitespace-preceded YAML comment, follows the ref
    /// text on its source line — `true` for `None`-`pin`/non-ref sources, where the value
    /// is irrelevant.
    ///
    /// `false` for a `uses:` step written in YAML **flow** style
    /// (`{uses: actions/checkout@v4, with: {node: 20}}`), where real YAML content
    /// (`, with: {...}}`) follows the ref on the same line. A SHA-pin edit appends
    /// `# <tag>` right after the ref text — safe for ordinary block-style lines, but for
    /// a flow-style line it turns the rest of the flow collection into a comment,
    /// producing invalid (unterminated) YAML. A SHA-pin code action must check this
    /// alongside [`Self::is_plain_scalar`] before writing any such edit (security audit
    /// finding, issue #633) — see
    /// `crate::formatter::GithubActionsFormatter::sha_pin_replacement_for`'s caller.
    pub is_last_on_line: bool,
    /// Whether the ref calls an action or a reusable workflow.
    pub target: UsesTarget,
    /// The path inside the repository that a reusable-workflow call or subdirectory action
    /// names; `None` for a repository-root action and for a path unsafe to ask the API about.
    pub called_path: Option<RepoPath>,
    /// How the repository's `actions.lock` covers this occurrence.
    pub lock: LockCoverage,
}

/// Repositories whose reusable workflows verify their own ref and fail when it is not a
/// release tag (the SLSA generator documents `@vX.Y.Z` only).
const TAG_REQUIRED_WORKFLOW_REPOSITORIES: &[&str] = &["slsa-framework/slsa-github-generator"];

impl GithubActionsDependency {
    /// Whether the called workflow breaks when referenced by commit SHA (#2411).
    pub(crate) fn requires_tag_ref(&self) -> bool {
        self.target == UsesTarget::ReusableWorkflow
            && TAG_REQUIRED_WORKFLOW_REPOSITORIES
                .iter()
                .any(|repository| repository.eq_ignore_ascii_case(self.name.as_str()))
    }

    /// The SHA pin's comment, when the step is a commented [`PinStyle::Sha`].
    #[must_use]
    pub const fn sha_comment(&self) -> Option<&ShaComment> {
        match &self.pin {
            Some(PinStyle::Sha {
                comment: Some(comment),
                ..
            }) => Some(comment),
            Some(PinStyle::Sha { comment: None, .. } | PinStyle::Tag | PinStyle::Branch) | None => {
                None
            }
        }
    }

    /// Whether a `# tag` comment may be appended after this ref: only a plain scalar that is
    /// last on its line, since a quoted value or flow content would swallow it (#473/#633).
    ///
    /// The single owner of the YAML edit-safety predicate; [`Self::sha_pin_tail`] and the SHA
    /// pin eligibility check both read it.
    #[must_use]
    pub const fn comment_slot(&self) -> CommentSlot {
        if self.is_plain_scalar && self.is_last_on_line {
            CommentSlot::Appendable
        } else {
            CommentSlot::Unavailable
        }
    }

    /// What follows a SHA pin's SHA, as the shared rewrite rule needs it; `None` for any
    /// other pin style.
    ///
    /// A commentless pin carries [`Self::comment_slot`].
    #[must_use]
    pub fn sha_pin_tail(&self) -> Option<ShaPinTail> {
        let Some(PinStyle::Sha { comment, .. }) = &self.pin else {
            return None;
        };
        Some(match comment {
            Some(comment) => ShaPinTail::Commented(comment.comment.clone()),
            None => ShaPinTail::Bare(self.comment_slot()),
        })
    }
}

impl deps_core::Dependency for GithubActionsDependency {
    fn name(&self) -> &deps_core::PackageName {
        &self.name
    }

    fn kind(&self) -> Option<deps_core::DependencyKind> {
        deps_core::normal_kind(self)
    }

    fn name_range(&self) -> Range {
        self.name_range
    }

    fn version_requirement(&self) -> Option<&deps_core::VersionReq> {
        self.version_req.as_ref()
    }

    fn version_range(&self) -> Option<Range> {
        self.version_range
    }

    fn source(&self) -> DependencySource {
        self.source.clone()
    }

    fn version_literal(&self) -> Option<&str> {
        self.sha_comment().map(ShaComment::literal)
    }

    fn rewrite_restriction(&self) -> Option<deps_core::RewriteRestriction> {
        if matches!(self.lock, LockCoverage::Transitive { .. }) {
            return Some(deps_core::RewriteRestriction::VersionElsewhere);
        }
        (self.kind() == Some(deps_core::DependencyKind::Peer))
            .then_some(deps_core::RewriteRestriction::PeerRange)
    }

    fn is_transitive(&self) -> bool {
        matches!(self.lock, LockCoverage::Transitive { .. })
    }

    fn external_lock(&self) -> Option<deps_core::ExternalLock> {
        match self.lock {
            LockCoverage::Unmanaged => None,
            LockCoverage::Locked { .. }
            | LockCoverage::Missing
            | LockCoverage::SharedWithLock
            | LockCoverage::Transitive { .. } => Some(deps_core::ExternalLock::GithubActionsLock),
        }
    }
}

/// Version information for a GitHub Actions dependency (a repository tag).
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct GithubActionsVersion {
    /// The tag as published on GitHub, `v` prefix (or lack of one) kept as-is.
    pub version: deps_core::ConcreteVersion,
    /// The commit SHA this tag points at, as reported by the GitHub tags API.
    pub sha: deps_core::lsp_helpers::CommitSha,
    /// Whether the tag's semver `pre` component is non-empty, computed once from the
    /// `semver::Version` already parsed while sorting tags.
    pub prerelease: bool,
    /// When the matching GitHub Release was published, if the tags API's own response
    /// (which carries no timestamp) was enriched with one via
    /// [`crate::registry::GithubActionsRegistry::get_versions_with`]
    /// (#486). `None` for a plain [`GithubActionsRegistry::get_versions`](crate::registry::GithubActionsRegistry::get_versions)
    /// call, or when the tag has no matching (non-draft, dated) GitHub Release.
    pub published_at: Option<deps_core::PublishTime>,
}

// No yank/deprecation signal in GitHub's tags API (mirrors deps-swift), so status is always `Available`.
deps_core::impl_version!(GithubActionsVersion {
    version: version,
    status: |_v: &GithubActionsVersion| deps_core::RemovalStatus::Available,
    published_at: published_at,
    prerelease: |v: &GithubActionsVersion| v.prerelease,
});

/// Result of parsing a `.github/workflows/*.yml`/`*.yaml` file.
#[non_exhaustive]
#[derive(Debug)]
pub struct GithubActionsParseResult {
    /// Every `uses:` dependency found, including non-resolvable ones (their consumers
    /// filter on `version_range()`/`source()` as usual).
    pub dependencies: Vec<GithubActionsDependency>,
    /// URI of the parsed workflow file.
    pub uri: Url,
    /// `Some((kept, total))` once the manifest declared more dependencies than
    /// `deps_core::MAX_DEPENDENCIES_PER_DOCUMENT` (#796), read by
    /// [`deps_core::ParseResult::dependency_truncation`]'s override below.
    pub dependency_truncation: Option<deps_core::DependencyTruncation>,
    /// Malformed `uses:` values, `repos[]` entries and wrong-shaped sections (#2193, #2204),
    /// in source order, read by [`deps_core::ParseResult::invalid_declarations`].
    pub invalid_declarations: Vec<deps_core::InvalidDeclarationOccurrence>,
}

deps_core::impl_parse_result!(
    GithubActionsParseResult,
    GithubActionsDependency {
        dependencies: dependencies,
        uri: uri,
        dependency_truncation: dependency_truncation,
        invalid_declarations: invalid_declarations,
    }
);

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::registry::Version;
    use deps_core::{Dependency, ParseResult, Position};

    fn range() -> Range {
        Range::new(Position::new(0, 0), Position::new(0, 10))
    }

    #[test]
    fn test_github_actions_dependency_tag_pin() {
        let dep = GithubActionsDependency {
            name: "actions/checkout".into(),
            name_range: range(),
            version_req: Some("v4".into()),
            version_range: Some(range()),
            pin: Some(PinStyle::Tag),
            source: DependencySource::Registry,
            is_plain_scalar: true,
            is_last_on_line: true,
            target: UsesTarget::Action,
            called_path: None,
            lock: LockCoverage::Unmanaged,
        };
        assert_eq!(dep.name(), "actions/checkout");
        assert_eq!(
            dep.version_requirement().map(deps_core::VersionReq::as_str),
            Some("v4")
        );
        assert_eq!(dep.version_literal(), None);
    }

    #[test]
    fn test_github_actions_dependency_sha_with_comment_carries_literal() {
        let dep = GithubActionsDependency {
            name: "actions/checkout".into(),
            name_range: range(),
            version_req: Some("v4.2.0".into()),
            version_range: Some(range()),
            pin: Some(PinStyle::sha_for_test(
                "b4ffde65f46336ab88eb53be808477a3936bae11",
                Some("v4.2.0"),
            )),
            source: DependencySource::Registry,
            is_plain_scalar: true,
            is_last_on_line: true,
            target: UsesTarget::Action,
            called_path: None,
            lock: LockCoverage::Unmanaged,
        };
        assert_eq!(
            dep.version_literal(),
            Some("b4ffde65f46336ab88eb53be808477a3936bae11 # v4.2.0")
        );
        assert_ne!(
            dep.version_literal(),
            dep.version_requirement().map(deps_core::VersionReq::as_str)
        );
    }

    #[test]
    fn test_github_actions_version_prerelease() {
        let stable = GithubActionsVersion {
            version: "v4.2.0".into(),
            sha: deps_core::lsp_helpers::CommitSha::parse(&"a".repeat(40)).unwrap(),
            prerelease: false,
            published_at: None,
        };
        let pre = GithubActionsVersion {
            version: "v4.2.0-beta.1".into(),
            sha: deps_core::lsp_helpers::CommitSha::parse(&"b".repeat(40)).unwrap(),
            prerelease: true,
            published_at: None,
        };
        assert!(!stable.is_prerelease());
        assert!(pre.is_prerelease());
        assert!(!stable.removal_status().blocks_resolution());
    }

    #[test]
    fn test_parse_result_dependencies_and_uri() {
        let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
        let result = GithubActionsParseResult {
            dependencies: vec![GithubActionsDependency {
                name: "actions/checkout".into(),
                name_range: range(),
                version_req: Some("v4".into()),
                version_range: Some(range()),
                pin: Some(PinStyle::Tag),
                source: DependencySource::Registry,
                is_plain_scalar: true,
                is_last_on_line: true,
                target: UsesTarget::Action,
                called_path: None,
                lock: LockCoverage::Unmanaged,
            }],
            uri,
            dependency_truncation: None,
            invalid_declarations: Vec::new(),
        };
        assert_eq!(result.dependencies().len(), 1);
        assert!(result.uri().path().ends_with("ci.yml"));
    }
}
