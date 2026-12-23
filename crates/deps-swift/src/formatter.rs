//! Swift ecosystem formatter.

use deps_core::ConcreteVersion;
use deps_core::InvalidPackageName;
use deps_core::PackageName;
use deps_core::is_dot_segment;
use deps_core::lsp_helpers::{
    BoundedVersionReq, CandidateSet, DependencyFormatter, DiagnosticMessages, DiagnosticPolicy,
    HoverProvenance, NormalizeName, OsvNameAvailability, OsvNaming, PackageNaming,
    PackageRendering, PublicContent, RequirementMatcher, RequirementResolution, SemverGrammar,
    SourcePolicy, VersionGrammar, grammar_candidates, grammar_matcher,
    requirement_contains_template_placeholder, warn_rejected_value,
};
use deps_core::osv::OsvPackageName;
use deps_core::redact::RedactedUrl;
use std::borrow::Cow;
use std::sync::Arc;

use crate::registry::RepositoryIndexes;

use crate::scm::SwiftOrigin;
use crate::types::SwiftDependency;

/// Whether `requirement` contains an unresolved Swift string-interpolation placeholder
/// (`\(...)`), e.g. `.package(url: ..., from: "\(v)")`. `deps-swift`'s parser does not degrade
/// this shape to `version_requirement: None`, so it reaches [`RequirementResolution`] and
/// [`PackageRendering`] directly — issue #1354 security audit: `compile_bounded_requirement` returns
/// `None` for it already (the interpolated text fails `semver::VersionReq::parse`), but
/// nothing previously stopped `format_version_replacing` from planning a destructive
/// `"9.9.9"`-literal rewrite over the interpolation. Mirrors `NuGetFormatter`'s `$(Property)`
/// guard (#1352).
fn requirement_contains_unresolved_interpolation(requirement: &str) -> bool {
    requirement.contains("\\(")
}

/// Returns `true` if `name` matches the `owner/repo` GitHub identifier pattern.
///
/// Delegates to [`crate::is_valid_github_identity`], shared with `registry`'s
/// credential-bearing fetch-URL gate, so a `.`/`..` segment is rejected here too (#357 M1) —
/// otherwise this display-URL gate could still render `https://github.com/apple/..`.
pub(crate) fn is_valid_owner_repo(name: &str) -> bool {
    crate::is_valid_github_identity(name)
}

/// Returns `true` when `name` parses as a URL (HTTPS or `git@host:path` SSH form) whose
/// host is present but is not GitHub's.
///
/// `parser::resolve_registry_source` (#979/#982) sets a registry-form dependency's
/// `dep.name()` to its raw URL when that URL's host isn't GitHub, tagging the dependency
/// `DependencySource::Git` instead of `Registry`. `validate_package_name` sees only that
/// raw string, so this reuses [`crate::parser::parse_git_url`] — the same URL
/// normalization+parse step [`crate::parser::url_to_identity`] uses — and
/// [`deps_core::github::is_github_host`], the same host predicate #982 uses to decide the `Git`
/// tagging, rather than re-deriving either from scratch here and drifting out of sync
/// (#983 critic S2: a from-scratch `reqwest::Url::parse` on the raw string would miss the
/// SSH form, since it has no URL scheme).
fn is_non_github_registry_url(name: &str) -> bool {
    crate::parser::parse_git_url(name).is_some_and(|url| {
        url.host_str()
            .is_some_and(|host| !deps_core::github::is_github_host(host))
    })
}

/// Whether `requirement` is a template or interpolation placeholder rather than a version.
fn is_placeholder(requirement: &str) -> bool {
    requirement_contains_template_placeholder(requirement)
        || requirement_contains_unresolved_interpolation(requirement)
}

/// Formatter for Swift/SPM ecosystem LSP responses.
///
/// Holds the canonical repository names [`crate::SwiftRegistry`] learned from GitHub, which
/// OSV queries need because they are case-sensitive. [`Default`] holds none, so every GitHub
/// dependency is reported as unconfirmed rather than clean.
#[derive(Debug, Clone, Default)]
pub struct SwiftFormatter {
    repositories: Arc<RepositoryIndexes>,
}

impl SwiftFormatter {
    /// A formatter reading the canonical names `registry` records.
    pub(crate) const fn new(repositories: Arc<RepositoryIndexes>) -> Self {
        Self { repositories }
    }

    /// The `owner/repo` of a swizzled GitHub `dep` whose canonical casing no tags response has
    /// confirmed yet, so one repository lookup can confirm it.
    pub(crate) fn unconfirmed_swizzled_repository(&self, dep: &SwiftDependency) -> Option<String> {
        if !matches!(dep.origin, SwiftOrigin::Swizzled { .. }) {
            return None;
        }
        let repository = self.osv_repository(dep)?;
        self.canonical_name(&repository)
            .is_none()
            .then(|| repository.as_str().to_string())
    }

    fn canonical_name(&self, name: &PackageName) -> Option<String> {
        let index = self.repositories.get(&self.normalize_package_name(name))?;
        Some(index.canonical_repo_name()?.as_str().to_string())
    }

    /// The `owner/repo`, as written, that OSV knows `dep` by. `None` off `github.com`: a
    /// same-shaped GitLab/self-hosted `owner/repo` must not receive a GitHub project's
    /// advisories.
    fn osv_repository<'d>(&self, dep: &'d SwiftDependency) -> Option<Cow<'d, PackageName>> {
        match &dep.origin {
            SwiftOrigin::Swizzled { scm, .. } => {
                crate::parser::parse_git_url(scm.wire()).filter(|url| {
                    url.host_str()
                        .is_some_and(deps_core::github::is_github_host)
                })?;
                self.public_content(dep).map(|content| content.name)
            }
            SwiftOrigin::Declared => {
                is_github_url_dependency(dep).then_some(Cow::Borrowed(&dep.name))
            }
        }
    }
}

/// Whether `dep`'s source URL (HTTPS or scp form) points at GitHub.
fn is_github_url_dependency(dep: &SwiftDependency) -> bool {
    dep.url
        .as_ref()
        .and_then(|url| crate::parser::parse_git_url(url.expose_secret()))
        .is_some_and(|url| {
            url.host_str()
                .is_some_and(deps_core::github::is_github_host)
        })
}

fn github_osv_name(repository: &str) -> Option<OsvPackageName> {
    OsvPackageName::new_or_skip(format!("github.com/{repository}"))
}

/// Swift's version grammar: [`SemverGrammar`] minus requirements with an unresolved string
/// interpolation.
#[derive(Clone, Copy)]
struct SwiftGrammar;

impl VersionGrammar for SwiftGrammar {
    type Version = semver::Version;
    type Compiled = semver::VersionReq;

    fn parse_version(&self, version: &ConcreteVersion) -> Option<semver::Version> {
        SemverGrammar.parse_version(version)
    }

    fn compile(&self, requirement: BoundedVersionReq<'_>) -> Option<semver::VersionReq> {
        if is_placeholder(requirement.as_str()) {
            return None;
        }
        SemverGrammar.compile(requirement)
    }

    fn satisfies(&self, compiled: &semver::VersionReq, version: &semver::Version) -> bool {
        SemverGrammar.satisfies(compiled, version)
    }

    fn strict_prerelease_exclusion(&self, compiled: &semver::VersionReq) -> bool {
        SemverGrammar.strict_prerelease_exclusion(compiled)
    }
}

impl PackageNaming for SwiftFormatter {
    fn normalized_spelling(&self, name: &PackageName) -> String {
        name.as_str().to_lowercase()
    }

    /// Accepts `is_valid_owner_repo`'s `owner/repo` GitHub identifier shape (the same one
    /// `package_url` and the registry's fetch-URL gate require), a bare single-segment name
    /// with no `/`, or a URL on a non-GitHub host.
    ///
    /// The bare-name case matters because `name` is not always a GitHub coordinate to begin
    /// with: `deps_swift::parser`'s `.package(path:)` handling sets it to the target
    /// directory's basename (`crates/deps-swift/src/parser.rs`, the `RE_PATH` arm) for a
    /// `DependencySource::Path` dependency, which never contains a `/` and has no GitHub
    /// identity at all. `validate_package_name` only sees the bare string, not the
    /// dependency's source, so it cannot tell a local package's basename apart from a
    /// registry-style name typo'd without its `owner/` prefix — per this trait's "err on the
    /// side of accepting anything ambiguous" contract, the bare form is accepted rather than
    /// flagged, which also fixes a false "Invalid package name" on every local Swift package
    /// dependency (#402 critique C1).
    ///
    /// The non-GitHub-host-URL case (#983) follows the exact same precedent, applied to
    /// `resolve_registry_source`'s raw-URL fallback name for a non-GitHub registry-form
    /// dependency (`DependencySource::Git`, per PR #982): this crate's `can_resolve_source`
    /// (default, unoverridden — see `deps-github-actions::formatter::GithubActionsFormatter`'s
    /// analogous override for the same pattern) already treats that source as non-resolvable,
    /// so returning `Err` here — even with a reworded reason — would still surface a WARNING
    /// diagnostic implying the manifest itself is wrong. Accepting it instead means no
    /// diagnostic fires at all, consistent with how every other non-resolvable source in this
    /// codebase is handled silently.
    ///
    /// A multi-segment name that is neither the `owner/repo` shape nor a parseable URL (extra
    /// segment, disallowed character, or a `.`/`..` segment) still fails and is rejected, same
    /// as before.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPackageName`] when `name` is empty, is exactly `.`/`..`, or contains a
    /// `/` without matching the `owner/repo` shape and without parsing as a non-GitHub-host
    /// URL.
    fn validate_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        let bare_name_ok = !name.contains('/') && !name.is_empty() && !is_dot_segment(name);
        (is_valid_owner_repo(name) || bare_name_ok || is_non_github_registry_url(name))
            .ok_or_else(|| InvalidPackageName::new("name must be a GitHub 'owner/repo' identifier"))
    }

    fn validate_registry_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        (is_valid_owner_repo(name) || is_non_github_registry_url(name)).ok_or_else(|| {
            InvalidPackageName::new("name must be 'owner/repo' or a non-GitHub repository URL")
        })
    }
}

impl PackageRendering for SwiftFormatter {
    fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
        let version = version.as_str();
        version.to_string()
    }

    fn package_url(&self, name: &PackageName) -> String {
        if is_valid_owner_repo(name.as_str()) {
            format!("https://github.com/{}", name.as_str())
        } else {
            warn_rejected_value(
                "is_valid_owner_repo",
                "swift package display formatting",
                name.as_str(),
            );
            String::new()
        }
    }

    // Since #1391, neither `format_version_replacing` nor `format_version_replacing_for`
    // needs its own placeholder guard: `deps_core::edit::requirement_is_placeholder_for`
    // checks both `current` and `dep.version_literal()` centrally (folding in exactly the
    // literal-vs-synthesized-comparator distinction the former `format_version_replacing_for`
    // override existed to handle for `from: "\(v)"`), and
    // `deps_core::edit::replacement_text` never calls into either method once that check
    // says `true`. Both overrides are gone; the trait defaults are equivalent for the
    // resolved case.
}

impl RequirementResolution for SwiftFormatter {
    fn recognises_bounded_requirement(&self, requirement: BoundedVersionReq<'_>) -> bool {
        semver::VersionReq::parse(requirement.as_str()).is_ok()
    }

    fn is_well_formed_requirement(&self, requirement: &deps_core::VersionReq) -> bool {
        deps_core::lsp_helpers::is_comparator_list(requirement.as_str())
    }

    /// `SwiftPM` orders versions by `major.minor.patch` and pre-release; build metadata is ignored.
    fn compare_versions(
        &self,
        a: &ConcreteVersion,
        b: &ConcreteVersion,
    ) -> Option<std::cmp::Ordering> {
        let parse = |version: &ConcreteVersion| {
            let text = version.as_str();
            let mut parsed = semver::Version::parse(text.strip_prefix('v').unwrap_or(text)).ok()?;
            parsed.build = semver::BuildMetadata::EMPTY;
            Some(parsed)
        };
        Some(parse(a)?.cmp(&parse(b)?))
    }

    /// #1354 hardening: an unresolved requirement (see [`Self::bounded_requirement_is_unresolved`])
    /// returns `true` (treated as satisfied) rather than falling into `semver::VersionReq`
    /// parsing, which already fails closed for this shape but without the explicit
    /// classification `requirement_status`/`Unresolved` needs — mirrors `NuGetFormatter`'s
    /// identical guard.
    fn version_satisfies_bounded_requirement(
        &self,
        version: &ConcreteVersion,
        requirement: BoundedVersionReq<'_>,
    ) -> bool {
        if self.bounded_requirement_is_unresolved(requirement) {
            return true;
        }
        let Ok(ver) = semver::Version::parse(version.as_str()) else {
            return false;
        };
        let Ok(req) = semver::VersionReq::parse(requirement.as_str()) else {
            return false;
        };
        req.matches(&ver)
    }

    /// Matches through `SwiftGrammar` — the same `semver::VersionReq` crate
    /// `version_satisfies_requirement` uses, shared with `deps-cargo` (#1495). `None` on parse
    /// failure is the fallible-parse shape of `compile_bounded_requirement`'s "undecidable" contract
    /// (see [`deps_core::lsp_helpers::RequirementResolution::compile_bounded_requirement`]) — Swift's
    /// registry client follows GitHub tags pagination to build `available`, so a `None` here is
    /// purely "this requirement string doesn't parse as semver," not a gap in what pagination
    /// could return.
    ///
    /// #1354: an unresolved interpolation (see [`Self::bounded_requirement_is_unresolved`]) is
    /// checked explicitly first rather than relying on `semver::VersionReq::parse` to keep
    /// failing on it — defense-in-depth against a future interpolation spelling that happens
    /// to parse as valid semver syntax.
    fn compile_bounded_requirement(
        &self,
        requirement: BoundedVersionReq<'_>,
    ) -> Option<Box<dyn RequirementMatcher>> {
        grammar_matcher(SwiftGrammar, requirement)
    }

    fn candidate_set(&self, candidates: &[ConcreteVersion]) -> Option<Box<dyn CandidateSet>> {
        Some(grammar_candidates(SwiftGrammar, candidates))
    }

    /// #1354: an unexpanded Swift string-interpolation placeholder (`\(...)`) inside a
    /// requirement — see `requirement_contains_unresolved_interpolation`.
    ///
    /// #1370: Swift has no separate "concrete but undecidable ref" case
    /// [`Self::bounded_requirement_is_unresolved`] would need to stay broader than this — an
    /// unresolved Swift string interpolation is the only *native* unresolved shape Swift has,
    /// so its default delegates here rather than duplicating the detector (#1380).
    ///
    /// #1391: `shared || native` — `\(...)` has no overlap with the shared
    /// [`requirement_contains_template_placeholder`] detector's forms, so both are checked.
    fn bounded_requirement_is_placeholder(&self, requirement: BoundedVersionReq<'_>) -> bool {
        is_placeholder(requirement.as_str())
    }

    /// The OSV name comes from the tags response, so the scan is re-run after the fetch.
    fn resolved_pin_version_depends_on_registry_fetch(&self) -> bool {
        true
    }
}

impl DiagnosticMessages for SwiftFormatter {
    fn yanked_message(&self) -> &'static str {
        "This version has been yanked"
    }

    fn yanked_label(&self) -> &'static str {
        "*(yanked)*"
    }
}

impl DiagnosticPolicy for SwiftFormatter {}

impl SourcePolicy for SwiftFormatter {
    /// Widens [`SourcePolicy::can_resolve_source`] so an `id:` dependency resolved to an SE-0292
    /// registry is looked up through the router's per-source dispatch; an unresolved
    /// `CustomRegistry` keeps the default `false`.
    fn resolves_alternate_registry(&self) -> bool {
        true
    }
}

impl OsvNaming for SwiftFormatter {}

impl DependencyFormatter for SwiftFormatter {
    type Dep = SwiftDependency;

    /// A swizzled dependency (spec 088) says which registry identity it was swapped to and from
    /// which repository.
    fn hover_provenance(&self, dep: &SwiftDependency) -> Option<HoverProvenance> {
        match &dep.origin {
            SwiftOrigin::Swizzled { scm, .. } => {
                Some(HoverProvenance::ResolvedViaRegistryIdentity {
                    identity: dep.name.clone(),
                    scm: RedactedUrl::new(scm.wire()),
                })
            }
            SwiftOrigin::Declared => None,
        }
    }

    /// Awaiting until the repository's tags response confirmed its canonical casing; the
    /// written name is offered meanwhile as a provisional query name.
    fn osv_name_availability(&self, dep: &SwiftDependency) -> OsvNameAvailability {
        match self.osv_repository(dep) {
            Some(repository) if self.canonical_name(&repository).is_none() => {
                OsvNameAvailability::AwaitingRegistryData {
                    written_fallback: github_osv_name(repository.as_str()),
                }
            }
            Some(_) | None => OsvNameAvailability::Ready,
        }
    }

    /// OSV's `SwiftURL` matching is case-sensitive while GitHub identities are not, so only the
    /// canonical casing confirmed by the repository's tags response is queried.
    ///
    /// A swizzled dependency (spec 088) is described by its source repository instead:
    /// `dep.name()` is then the registry identity, which OSV has never heard of. No tags are
    /// fetched for that repository, so it stays unconfirmed unless another declaration of it
    /// recorded the canonical name.
    fn osv_package_name(&self, dep: &SwiftDependency) -> Option<OsvPackageName> {
        let repository = self.osv_repository(dep)?;
        github_osv_name(&self.canonical_name(&repository)?)
    }

    /// A swizzled GitHub dependency is the content of its `owner/repo`, case preserved (OSV's
    /// `SwiftURL` matching is case-sensitive); a swizzled dependency on any other host has no
    /// public content OSV or license data could describe. Every other dependency follows the
    /// source gate.
    fn public_content<'d>(&self, dep: &'d SwiftDependency) -> Option<PublicContent<'d>> {
        match &dep.origin {
            SwiftOrigin::Swizzled { scm, .. } => crate::parser::url_to_identity(scm.wire())
                .filter(|repository| is_valid_owner_repo(repository))
                .map(|repository| PublicContent {
                    name: Cow::Owned(PackageName::new(repository)),
                }),
            SwiftOrigin::Declared => self
                .source_is_public_registry_content(&dep.source)
                .then_some(PublicContent {
                    name: Cow::Borrowed(&dep.name),
                }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scm::SwiftRequirementForm;
    use deps_core::test_util::recognised;

    const REQUIREMENTS: &[&str] = &[
        "1",
        "1.2",
        "1.2.3",
        "^1.2.3",
        "~1.2",
        "=1.2.3",
        "<2",
        ">=1.2, <2",
        ">=1.0.0-alpha",
        "1.*",
        "*",
        "^0.0.3",
        "=1.0.0-beta.1",
        "1.2.3+build",
        "",
        "not semver",
        "\\(v)",
        "1.2.\\(patch)",
        "$(Version)",
    ];
    const VERSIONS: &[&str] = &[
        "0.0.3",
        "1.0.0-alpha",
        "1.0.0-beta.1",
        "1.0.0",
        "1.2.0",
        "1.2.3",
        "1.2.4",
        "1.2.3+build",
        "1.9.9",
        "2.0.0",
        "2.0.0-rc.1",
        "v1.2.3",
        "garbage",
        "",
        "1.2",
    ];

    #[test]
    fn candidate_set_agrees_with_the_matcher() {
        deps_core::test_util::assert_candidate_set_consistent(
            &SwiftFormatter::default(),
            REQUIREMENTS,
            VERSIONS,
        );
    }

    use deps_core::Dependency;
    use deps_core::NormalizeName;
    use deps_core::VersionReq;
    use deps_core::lsp_helpers::RequirementGate;

    use deps_core::test_util::capture_tracing_output;

    #[test]
    fn test_format_version() {
        let fmt = SwiftFormatter::default();
        assert_eq!(
            fmt.format_version_for_text_edit(&ConcreteVersion::new("2.40.0")),
            "2.40.0"
        );
    }

    /// #1203 side effect (critic note): `SwiftFormatter` never overrode
    /// `suppress_package_url`, so a `.branch(...)`/`.revision(...)`/`.package(path: ...)`
    /// dependency's hover previously still rendered a github.com heading link even though
    /// `can_resolve_source` already correctly refused to fetch its version data — flipping
    /// `PackageRendering::suppress_package_url`'s default polarity fixes this for Swift with
    /// no crate-local change. Pinned here since it was previously untested.
    #[test]
    fn test_suppress_package_url_true_for_git_source() {
        use deps_core::parser::DependencySource;

        let fmt = SwiftFormatter::default();
        assert!(fmt.suppress_package_url(&DependencySource::Git {
            url: "https://github.com/dev/tool".into(),
            rev: Some("main".into()),
        }));
        assert!(!fmt.suppress_package_url(&DependencySource::Registry));
    }

    // #758: exact-value `EcosystemFormatter` conformance, replacing test_package_url,
    // test_package_url_invalid_returns_empty, test_package_url_rejects_dot_segment,
    // test_validate_package_name_accepts_owner_repo,
    // test_validate_package_name_accepts_bare_name_for_path_dependencies,
    // test_validate_package_name_rejects_malformed_names, test_version_satisfies,
    // test_version_satisfies_invalid_version_returns_false, and
    // test_version_satisfies_invalid_requirement_returns_false. `test_version_satisfies_up_to_next_major_range`/
    // `_minor_range`/`_closed_range`/`_prerelease` stay hand-written: they document SPM's
    // `upToNextMajor`/`upToNextMinor`/closed-range syntax translation, not simple literal
    // roundtrips.
    deps_core::formatter_conformance! {
        mod swift_formatter_conformance;
        build: SwiftFormatter::default();
        package_url: {
            "apple/swift-nio" => "https://github.com/apple/swift-nio",
            "../../etc/passwd" => "",
            "no-slash" => "",
            "owner/repo/extra" => "",
            "apple/.." => "",
            "apple/." => "",
            "../repo" => "",
        };
        accepts: [
            "apple/swift-nio", "MyLib", "my-package", "LocalPackage", "no-slash",
            "https://gitlab.com/myorg/myrepo", "git@gitlab.com:myorg/myrepo.git"
        ];
        rejects: ["", ".", "..", "owner/repo/extra", "../../etc/passwd", "apple/.."];
        version_roundtrip: [
            "2.62.0", ">=2.0.0, <3.0.0" => true,
            "3.0.0", ">=2.0.0, <3.0.0" => false,
            "1.4.2", "=1.4.2" => true,
            "1.4.3", "=1.4.2" => false,
            "not-a-version", ">=1.0.0" => false,
            "1.0.0", "not-a-req" => false
        ];
        hostile_package_url_expected: "";
    }

    // #782 critic M2: the former hand-written test_package_url_hostile_display_link_payload_returns_empty
    // is now generated by `formatter_conformance!` above (`hostile_package_url_expected: "";`,
    // -> `formatter_package_url_hostile_input_expected`), which pins the same exact value.

    #[test]
    fn test_package_url_rejection_logs_warn_rejected_value() {
        // #380 B3: the fallback-return-value tests above don't prove `warn_rejected_value`
        // actually fires — a refactor could delete the warn call and they would stay green.
        let fmt = SwiftFormatter::default();
        let output = capture_tracing_output(|| {
            let _ = fmt.package_url(&PackageName::new("../../etc/passwd"));
        });
        assert!(
            output.contains("is_valid_owner_repo"),
            "output was: {output}"
        );
        assert!(
            output.contains("swift package display formatting"),
            "output was: {output}"
        );
        assert!(
            !output.contains("etc/passwd"),
            "raw rejected value must not be logged: {output}"
        );
    }

    #[test]
    fn test_validate_package_name_non_github_host_url_accepted() {
        // #983 critic S1: `apply_unknown_package_rule` wraps any `Err` reason as
        // "Invalid package name '<url>': {reason}" regardless of wording, so a non-GitHub
        // registry-form dependency's raw URL must return `Ok(())` — no diagnostic at all —
        // rather than a differently-worded `Err`, which would still misleadingly imply the
        // URL itself is malformed.
        let fmt = SwiftFormatter::default();
        assert!(
            fmt.validate_package_name("https://gitlab.com/myorg/myrepo")
                .is_ok()
        );
    }

    #[test]
    fn test_validate_package_name_non_github_ssh_host_url_accepted() {
        // #983 critic S2: the SCP-style SSH form (`git@host:path`, no URL scheme) must be
        // recognized too — `parser::parse_git_url` normalizes it before parsing, shared
        // with `url_to_identity`, so this can't silently regress to the malformed-name
        // branch the way a from-scratch `reqwest::Url::parse(name)` would.
        let fmt = SwiftFormatter::default();
        assert!(
            fmt.validate_package_name("git@gitlab.com:myorg/myrepo.git")
                .is_ok()
        );
    }

    #[test]
    fn test_validate_package_name_malformed_name_keeps_owner_repo_message() {
        // A genuinely malformed name (not a URL at all) must keep the original wording —
        // the #983 fix only changes behavior for the non-GitHub-host-URL case.
        let fmt = SwiftFormatter::default();
        let err = fmt
            .validate_package_name("owner/repo/extra")
            .expect_err("multi-segment name must still be rejected");
        assert_eq!(
            err.reason(),
            "name must be a GitHub 'owner/repo' identifier"
        );
    }

    #[test]
    fn test_package_url_accepted_logs_no_warn() {
        let fmt = SwiftFormatter::default();
        let output = capture_tracing_output(|| {
            let _ = fmt.package_url(&PackageName::new("apple/swift-nio"));
        });
        assert!(output.is_empty(), "output was: {output}");
    }

    #[test]
    fn test_normalize_package_name() {
        let fmt = SwiftFormatter::default();
        assert_eq!(
            fmt.normalize_package_name(&PackageName::new("Apple/Swift-NIO")),
            deps_core::NormalizedName::for_test("apple/swift-nio")
        );
    }

    #[test]
    fn test_yanked_labels() {
        let fmt = SwiftFormatter::default();
        assert_eq!(fmt.yanked_message(), "This version has been yanked");
        assert_eq!(fmt.yanked_label(), "*(yanked)*");
    }

    #[test]
    fn test_version_satisfies_up_to_next_major_range() {
        let fmt = SwiftFormatter::default();
        // upToNextMajor(from: "1.5.0") → ">=1.5.0, <2.0.0"
        assert!(fmt.version_satisfies_requirement(
            &ConcreteVersion::new("1.9.9"),
            &VersionReq::new(">=1.5.0, <2.0.0")
        ));
        assert!(!fmt.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new(">=1.5.0, <2.0.0")
        ));
        assert!(!fmt.version_satisfies_requirement(
            &ConcreteVersion::new("1.4.9"),
            &VersionReq::new(">=1.5.0, <2.0.0")
        ));
    }

    #[test]
    fn test_version_satisfies_up_to_next_minor_range() {
        let fmt = SwiftFormatter::default();
        // upToNextMinor(from: "2.3.0") → ">=2.3.0, <2.4.0"
        assert!(fmt.version_satisfies_requirement(
            &ConcreteVersion::new("2.3.5"),
            &VersionReq::new(">=2.3.0, <2.4.0")
        ));
        assert!(!fmt.version_satisfies_requirement(
            &ConcreteVersion::new("2.4.0"),
            &VersionReq::new(">=2.3.0, <2.4.0")
        ));
        assert!(!fmt.version_satisfies_requirement(
            &ConcreteVersion::new("2.2.9"),
            &VersionReq::new(">=2.3.0, <2.4.0")
        ));
    }

    #[test]
    fn test_version_satisfies_closed_range() {
        let fmt = SwiftFormatter::default();
        // "1.0.0"..."1.9.9" → ">=1.0.0, <=1.9.9"
        assert!(fmt.version_satisfies_requirement(
            &ConcreteVersion::new("1.9.9"),
            &VersionReq::new(">=1.0.0, <=1.9.9")
        ));
        assert!(fmt.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.0"),
            &VersionReq::new(">=1.0.0, <=1.9.9")
        ));
        assert!(!fmt.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new(">=1.0.0, <=1.9.9")
        ));
    }

    fn dep_with_url(name: &str, url: &str) -> SwiftDependency {
        use deps_core::parser::DependencySource;
        use deps_core::position::{Position, Range};

        SwiftDependency {
            name: name.into(),
            name_range: Range::new(Position::new(0, 0), Position::new(0, 1)),
            version_req: Some(">=1.0.0".into()),
            version_range: None,
            version_literal: None,
            url: Some(url.into()),
            source: DependencySource::Registry,
            requirement_form: SwiftRequirementForm::Version,
            origin: SwiftOrigin::Declared,
        }
    }

    /// A formatter that learned `canonical` from a tags response.
    fn confirmed_formatter(canonical: &str) -> SwiftFormatter {
        let formatter = SwiftFormatter::default();
        let name = deps_core::github::CanonicalRepoName::from_commit_url(&format!(
            "https://api.github.com/repos/{canonical}/commits/abc"
        ));
        formatter.repositories.insert(
            formatter.normalize_package_name(&PackageName::new(canonical)),
            Arc::new(deps_core::lsp_helpers::TagIndex::default().with_canonical_repo_name(name)),
        );
        formatter
    }

    #[test]
    fn test_osv_name_uses_the_canonical_casing_for_mixed_case_and_scp_urls() {
        let fmt = confirmed_formatter("vapor/vapor");
        for (name, url) in [
            ("Vapor/vapor", "https://github.com/Vapor/vapor.git"),
            ("vapor/vapor", "git@github.com:vapor/vapor.git"),
        ] {
            let dep = dep_with_url(name, url);
            assert_eq!(fmt.osv_name_availability(&dep), OsvNameAvailability::Ready);
            assert_eq!(
                fmt.osv_package_name(&dep),
                Some(OsvPackageName::new("github.com/vapor/vapor").unwrap())
            );
        }
    }

    #[test]
    fn test_osv_name_is_awaiting_until_the_canonical_name_is_confirmed() {
        let fmt = SwiftFormatter::default();
        let dep = dep_with_url("Vapor/vapor", "git@github.com:Vapor/vapor.git");
        assert_eq!(
            fmt.osv_name_availability(&dep),
            OsvNameAvailability::AwaitingRegistryData {
                written_fallback: OsvPackageName::new("github.com/Vapor/vapor").ok()
            }
        );
        assert_eq!(fmt.osv_package_name(&dep), None);
    }

    #[test]
    fn test_osv_package_name_github_host_prefixes_and_preserves_case() {
        let fmt = confirmed_formatter("apple/swift-nio");
        let dep = dep_with_url("apple/swift-nio", "https://github.com/apple/swift-nio.git");
        assert_eq!(
            fmt.osv_package_name(&dep),
            Some(OsvPackageName::new("github.com/apple/swift-nio").unwrap())
        );
    }

    fn swizzled_dep(scm: &str) -> SwiftDependency {
        SwiftDependency {
            name: "apple.swift-nio".into(),
            source: deps_core::parser::DependencySource::AlternateRegistry {
                index: "https://registry.example/api".to_string(),
                mirrors_public_registry: false,
            },
            origin: SwiftOrigin::Swizzled {
                scm: crate::scm::ScmLookupUrl::parse(scm).unwrap(),
                identity: crate::package_location::RegistryIdentityBuf::parse("apple.swift-nio")
                    .unwrap(),
                index: crate::scm::RegistryIndexUrl::of(
                    &crate::config::SwiftRegistryUrl::for_test(
                        "https://registry.example/api",
                        deps_core::net_policy::RegistryTrust::Trusted,
                    ),
                ),
            },
            ..dep_with_url("apple.swift-nio", scm)
        }
    }

    #[test]
    fn test_swizzled_public_content_is_the_repository_with_its_case_preserved() {
        let fmt = SwiftFormatter::default();
        let dep = swizzled_dep("https://GitHub.com/Apple/Swift-NIO.git");

        let content = fmt.public_content(&dep).unwrap();
        assert_eq!(content.name.as_str(), "Apple/Swift-NIO");
    }

    /// #2517: a swizzled repository's written casing is only a provisional query name.
    #[test]
    fn test_swizzled_osv_name_is_awaiting_until_the_canonical_name_is_confirmed() {
        let dep = swizzled_dep("https://github.com/Vapor/Vapor.git");

        let unconfirmed = SwiftFormatter::default();
        assert_eq!(unconfirmed.osv_package_name(&dep), None);
        assert_eq!(
            unconfirmed.osv_name_availability(&dep),
            OsvNameAvailability::AwaitingRegistryData {
                written_fallback: OsvPackageName::new("github.com/Vapor/Vapor").ok()
            }
        );

        let confirmed = confirmed_formatter("vapor/vapor");
        assert_eq!(
            confirmed.osv_package_name(&dep),
            OsvPackageName::new("github.com/vapor/vapor").ok()
        );
        assert_eq!(
            confirmed.osv_name_availability(&dep),
            OsvNameAvailability::Ready
        );
    }

    /// #2538: the post-fetch probe confirms a swizzled repository with one tags lookup, so the
    /// dependency is no longer awaiting registry data.
    #[tokio::test]
    async fn test_swizzled_repository_is_confirmed_by_the_post_fetch_probe() {
        let mut server = mockito::Server::new_async().await;
        let tags = server
            .mock("GET", "/repos/Vapor/Vapor/tags?per_page=100&page=1")
            .with_body(
                r#"[{"name":"4.50.0","commit":{"sha":"a","url":"https://api.github.com/repos/vapor/vapor/commits/a"}}]"#,
            )
            .expect(1)
            .create_async()
            .await;
        let registry = Arc::new(crate::SwiftRegistry::for_test(
            Arc::new(deps_core::HttpCache::new()),
            &server.url(),
        ));
        let ecosystem = crate::SwiftEcosystem::with_context(
            Arc::clone(&registry),
            crate::SwiftParseContext::default(),
        );
        let mut parsed =
            crate::parse_package_swift("", &deps_core::test_util::test_uri("/test/Package.swift"));
        let dep = swizzled_dep("https://github.com/Vapor/Vapor.git");
        parsed.dependencies = vec![dep.clone(), dep.clone()];
        let formatter = deps_core::TypedEcosystem::own_formatter(&ecosystem);
        assert_eq!(formatter.osv_package_name(&dep), None);

        let report = deps_core::TypedEcosystem::probes(
            &ecosystem,
            deps_core::ParsedView::new(&parsed),
            deps_core::lsp_helpers::ProbePhase::PostFetch,
        )
        .await;

        tags.assert_async().await;
        assert_eq!(report.issued, 1);
        assert_eq!(
            report.effect,
            deps_core::lsp_helpers::ProbeEffect::Republish
        );
        assert_eq!(
            formatter.osv_package_name(&dep),
            OsvPackageName::new("github.com/vapor/vapor").ok()
        );
        assert_eq!(
            formatter.osv_name_availability(&dep),
            OsvNameAvailability::Ready
        );
    }

    /// #2538: a failing lookup stays unconfirmed, is counted as inconclusive, and the probe
    /// budget, not the number of passes, bounds how often GitHub is asked again.
    #[tokio::test]
    async fn test_failed_confirmation_is_counted_and_bounded_by_the_probe_budget() {
        let mut server = mockito::Server::new_async().await;
        let tags = server
            .mock("GET", "/repos/Vapor/Vapor/tags?per_page=100&page=1")
            .with_status(500)
            .expect_at_least(1)
            .create_async()
            .await;
        let registry = Arc::new(crate::SwiftRegistry::for_test(
            Arc::new(deps_core::HttpCache::new()),
            &server.url(),
        ));
        let ecosystem = crate::SwiftEcosystem::with_context(
            Arc::clone(&registry),
            crate::SwiftParseContext::default(),
        );
        let mut parsed =
            crate::parse_package_swift("", &deps_core::test_util::test_uri("/test/Package.swift"));
        let dep = swizzled_dep("https://github.com/Vapor/Vapor.git");
        parsed.dependencies = vec![dep.clone()];

        let mut reports = Vec::new();
        for _ in 0..200 {
            reports.push(ecosystem.confirm_swizzled_repositories(&parsed).await);
        }

        let first = reports[0];
        assert_eq!(
            (first.issued, first.inconclusive, first.skipped_over_budget),
            (1, 1, 0)
        );
        assert_eq!(first.effect, deps_core::lsp_helpers::ProbeEffect::Unchanged);
        assert_eq!(
            deps_core::TypedEcosystem::own_formatter(&ecosystem).osv_package_name(&dep),
            None
        );
        let issued: usize = reports.iter().map(|report| report.issued).sum();
        let skipped: usize = reports
            .iter()
            .map(|report| report.skipped_over_budget)
            .sum();
        assert!(issued < 200, "budget must stop retries, issued {issued}");
        assert_eq!(issued + skipped, 200);
        tags.assert_async().await;
    }

    #[test]
    fn test_swizzled_dependency_never_uses_the_registry_identity_for_osv() {
        let fmt = confirmed_formatter("apple/swift-nio");
        let dep = swizzled_dep("https://github.com/apple/swift-nio");
        let osv = fmt.osv_package_name(&dep).unwrap();
        assert!(!osv.as_str().contains("apple.swift-nio"));
    }

    #[test]
    fn test_swizzled_dependency_on_another_host_has_no_public_content() {
        let fmt = SwiftFormatter::default();
        let dep = swizzled_dep("https://gitlab.example.com/group/repo");
        assert!(fmt.public_content(&dep).is_none());
        assert!(fmt.osv_package_name(&dep).is_none());
    }

    #[test]
    fn test_declared_public_content_follows_the_source_gate() {
        let fmt = SwiftFormatter::default();
        let registry = dep_with_url("apple/swift-nio", "https://github.com/apple/swift-nio");
        assert_eq!(
            fmt.public_content(&registry).map(|c| c.name.into_owned()),
            Some(registry.name.clone())
        );
        let pinned = SwiftDependency {
            source: deps_core::parser::DependencySource::Git {
                url: "https://github.com/apple/swift-nio".into(),
                rev: Some("main".into()),
            },
            ..registry
        };
        assert_eq!(
            fmt.public_content(&pinned).is_some(),
            fmt.source_is_public_registry_content(&pinned.source)
        );
    }

    #[test]
    fn test_hover_provenance_names_the_identity_and_the_redacted_repository() {
        let fmt = SwiftFormatter::default();
        let dep = swizzled_dep("https://oauth2:TOKEN@github.com/apple/swift-nio?x=1");
        assert_eq!(
            fmt.hover_provenance(&dep),
            Some(HoverProvenance::ResolvedViaRegistryIdentity {
                identity: PackageName::new("apple.swift-nio"),
                scm: RedactedUrl::new("https://github.com/apple/swift-nio"),
            })
        );
        let declared = dep_with_url("apple/swift-nio", "https://github.com/apple/swift-nio");
        assert_eq!(fmt.hover_provenance(&declared), None);
    }

    #[test]
    fn test_osv_package_name_www_github_host_accepted() {
        let fmt = confirmed_formatter("apple/swift-nio");
        let dep = dep_with_url(
            "apple/swift-nio",
            "https://www.github.com/apple/swift-nio.git",
        );
        assert_eq!(
            fmt.osv_package_name(&dep),
            Some(OsvPackageName::new("github.com/apple/swift-nio").unwrap())
        );
    }

    #[test]
    fn test_osv_package_name_non_github_host_returns_none() {
        let fmt = SwiftFormatter::default();
        let dep = dep_with_url("foo/bar", "https://gitlab.com/foo/bar.git");
        assert_eq!(fmt.osv_package_name(&dep), None);
    }

    #[test]
    fn test_osv_package_name_self_hosted_host_returns_none() {
        let fmt = SwiftFormatter::default();
        let dep = dep_with_url("foo/bar", "https://git.corp.internal/foo/bar.git");
        assert_eq!(fmt.osv_package_name(&dep), None);
    }

    /// #1679 critic M4: an `id:` dependency has an empty `url`, which must never be attributed
    /// to a GitHub `SwiftURL` advisory.
    #[test]
    fn test_osv_package_name_registry_id_dependency_returns_none() {
        let parsed = crate::parser::parse_package_swift(
            r#".package(id: "mona.LinkedList", from: "1.0.0")"#,
            &deps_core::test_util::test_uri("/test/Package.swift"),
        );
        assert!(parsed.dependencies[0].url.is_none());
        assert_eq!(
            SwiftFormatter::default().osv_package_name(&parsed.dependencies[0]),
            None
        );
    }

    #[test]
    fn test_osv_package_name_unparseable_url_returns_none() {
        let fmt = SwiftFormatter::default();
        let dep = dep_with_url("foo/bar", "not a url");
        assert_eq!(fmt.osv_package_name(&dep), None);
    }

    #[test]
    fn test_osv_package_name_differs_from_normalize_package_name() {
        // Regression guard: normalize_package_name lowercases (this project's
        // internal lookup key), while osv_package_name must NOT lowercase the
        // owner/repo segment (OSV's SwiftURL matching is case-sensitive).
        let fmt = confirmed_formatter("Apple/Swift-NIO");
        let dep = dep_with_url("Apple/Swift-NIO", "https://github.com/Apple/Swift-NIO.git");
        assert_eq!(
            fmt.osv_package_name(&dep),
            Some(OsvPackageName::new("github.com/Apple/Swift-NIO").unwrap())
        );
        assert_eq!(
            fmt.normalize_package_name(&dep.name),
            deps_core::NormalizedName::for_test("apple/swift-nio".to_string())
        );
    }

    #[test]
    fn test_version_satisfies_prerelease() {
        let fmt = SwiftFormatter::default();
        // Pre-release versions should not satisfy ranges by default (semver crate behavior)
        assert!(!fmt.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0-beta.1"),
            &VersionReq::new(">=1.0.0, <3.0.0")
        ));
    }

    #[test]
    fn test_osv_version_to_native_round_trips_through_own_parser() {
        // Critic S2 gate: `osv_version_to_native` is identity for Swift (OSV
        // SwiftURL records use plain semver), so the version it hands to
        // `format_version_for_text_edit` must itself satisfy the
        // requirement text that edit produces.
        let fmt = SwiftFormatter::default();
        let osv_version = deps_core::osv::OsvVersion::new("1.2.3");
        let native = fmt.osv_version_to_native(&osv_version);
        assert_eq!(native, osv_version.as_str());
        let edit_text = fmt.format_version_for_text_edit(&native);
        assert!(fmt.version_satisfies_requirement(&native, &VersionReq::new(&edit_text)));
    }

    #[test]
    fn test_compile_requirement_satisfiable() {
        let fmt = SwiftFormatter::default();
        let matcher = fmt
            .compile_requirement(&VersionReq::new(">=1.5.0, <2.0.0"))
            .expect("valid semver requirement must compile");
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.9.9")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("2.0.0")), Some(false));
    }

    /// The compiled matcher itself carries `strict_prerelease_exclusion` (#1478).
    #[test]
    fn test_compile_requirement_matcher_opts_into_strict_prerelease_exclusion() {
        let fmt = SwiftFormatter::default();
        let matcher = fmt
            .compile_requirement(&VersionReq::new(">=1.5.0, <2.0.0"))
            .expect("valid semver requirement must compile");
        assert!(matcher.strict_prerelease_exclusion());
    }

    #[test]
    fn test_compile_requirement_unparseable_requirement_returns_none() {
        let fmt = SwiftFormatter::default();
        assert!(
            fmt.compile_requirement(&VersionReq::new("not-a-req"))
                .is_none()
        );
    }

    #[test]
    fn test_compile_requirement_unparseable_candidate_is_skipped() {
        let fmt = SwiftFormatter::default();
        let matcher = fmt
            .compile_requirement(&VersionReq::new(">=1.0.0"))
            .unwrap();
        assert_eq!(
            matcher.matches(&ConcreteVersion::new("not-a-version")),
            None
        );
    }

    // --- #1354: unresolved Swift interpolation (`\(...)`) must never be rewritten ---

    #[test]
    fn test_requirement_is_unresolved_swift_interpolation() {
        let fmt = SwiftFormatter::default();
        assert!(fmt.requirement_is_unresolved(&VersionReq::new(">=\\(v), <1.0.0")));
        assert!(!fmt.requirement_is_unresolved(&VersionReq::new(">=1.5.0, <2.0.0")));
    }

    #[test]
    fn test_compile_requirement_none_for_unresolved_interpolation() {
        let fmt = SwiftFormatter::default();
        assert!(
            fmt.compile_requirement(&VersionReq::new(">=\\(v), <1.0.0"))
                .is_none()
        );
    }

    #[test]
    fn test_version_satisfies_requirement_unresolved_interpolation_returns_true() {
        let fmt = SwiftFormatter::default();
        assert!(fmt.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.3"),
            &VersionReq::new(">=\\(v), <1.0.0")
        ));
    }

    #[test]
    fn test_replacement_text_guards_unresolved_interpolation() {
        use deps_core::edit::replacement_text;
        use deps_core::parser::DependencySource;
        use deps_core::position::Range;

        let fmt = SwiftFormatter::default();
        let dep = SwiftDependency {
            name: "apple/swift-nio".into(),
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            version_literal: None,
            url: Some("https://github.com/apple/swift-nio".into()),
            source: DependencySource::Registry,
            requirement_form: SwiftRequirementForm::Version,
            origin: SwiftOrigin::Declared,
        };
        assert_eq!(
            replacement_text(&fmt, &dep, &ConcreteVersion::new("9.9.9"), "\\(v)"),
            None
        );
        assert_eq!(
            replacement_text(&fmt, &dep, &ConcreteVersion::new("9.9.9"), "1.5.0"),
            Some("9.9.9".to_string())
        );
    }

    /// #1354/#1391 critic S1: reproduces the exact shape `from:` produces — `current` is the
    /// synthesized comparator (`">=\(v), <1.0.0"`, what real callers pass), and
    /// `version_literal` is the narrower raw span (`"\(v)"`) actually spliced into the
    /// manifest. `deps_core::edit::requirement_is_placeholder_for` checks both, so
    /// `replacement_text` must be `None` for this dependency regardless of which one carries
    /// the interpolation — otherwise `plan_vulnerability_fix`'s no-op guard (which compares
    /// against `version_literal`) could still see a difference and plan a destructive rewrite.
    #[test]
    fn test_replacement_text_none_for_synthesized_current_with_literal_interpolation() {
        use deps_core::edit::replacement_text;
        use deps_core::parser::DependencySource;
        use deps_core::position::{Position, Range};

        let fmt = SwiftFormatter::default();
        let dep = SwiftDependency {
            name: "apple/swift-nio".into(),
            name_range: Range::new(Position::new(0, 0), Position::new(0, 1)),
            version_req: Some(">=\\(v), <1.0.0".into()),
            version_range: None,
            version_literal: Some("\\(v)".to_string()),
            url: Some("https://github.com/apple/swift-nio".into()),
            source: DependencySource::Registry,
            requirement_form: SwiftRequirementForm::Version,
            origin: SwiftOrigin::Declared,
        };
        let current = dep.version_req.as_ref().unwrap().as_str();
        assert_eq!(
            replacement_text(&fmt, &dep, &ConcreteVersion::new("2.40.0"), current),
            None,
            "must never rewrite when either current or version_literal is unresolved"
        );
    }

    /// A resolved (non-interpolated) dependency is unaffected by the S1 override — it still
    /// falls through to the ordinary `format_version_replacing` substitution.
    #[test]
    fn test_format_version_replacing_for_resolved_dependency_still_substitutes() {
        use deps_core::parser::DependencySource;
        use deps_core::position::{Position, Range};

        let fmt = SwiftFormatter::default();
        let dep = SwiftDependency {
            name: "apple/swift-nio".into(),
            name_range: Range::new(Position::new(0, 0), Position::new(0, 1)),
            version_req: Some(">=1.5.0, <2.0.0".into()),
            version_range: None,
            version_literal: Some("1.5.0".to_string()),
            url: Some("https://github.com/apple/swift-nio".into()),
            source: DependencySource::Registry,
            requirement_form: SwiftRequirementForm::Version,
            origin: SwiftOrigin::Declared,
        };
        let rewritten = fmt.format_version_replacing_for(
            &dep,
            &ConcreteVersion::new("2.40.0"),
            recognised(&fmt, "1.5.0"),
        );
        assert_eq!(rewritten, "2.40.0");
    }

    /// #1354 security audit: exercises `deps_core::edit::plan_vulnerability_fix` with the
    /// *real* `SwiftFormatter` (not a hand-rolled mock) and a `SwiftDependency` obtained from
    /// the real `crate::parser::parse_package_swift` path, on a vulnerable package whose
    /// declared `from:` bound is an unexpanded Swift string interpolation — mirrors
    /// `deps-nuget`'s `test_plan_vulnerability_fix_with_real_formatter_and_parsed_dependency`
    /// (#1352) and `deps-bundler`'s equivalent (#1354).
    ///
    /// `compile_bounded_requirement` already returns `None` here (the interpolated text fails
    /// `semver::VersionReq::parse`), but nothing previously stopped
    /// `format_version_replacing` from planning a destructive rewrite once
    /// `plan_vulnerability_fix`'s no-op guard compared the synthesized literal against it.
    ///
    /// #1354 critic S1/S2: `current` is `dep.version_requirement()` (the synthesized
    /// `">=\(v), <1.0.0"` comparator `from:` produces), exactly as both production callers
    /// (`lsp_helpers::code_actions::build_vulnerability_fix_action`, `deps-cli`'s
    /// `update::security`) call this — passing `dep.version_literal()` (`\(v)`) instead would
    /// mask a real bug: it differs from what real callers pass, so a formatter whose
    /// `format_version_replacing_for` only echoes `current` back unchanged (not the narrower
    /// literal) would pass this test despite still corrupting the manifest on the real path.
    #[test]
    fn test_plan_vulnerability_fix_unresolved_interpolation_is_not_rewritten() {
        use deps_core::edit::{FixTargetContext, plan_vulnerability_fix};
        use deps_core::osv::{
            Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
        };

        let manifest = r#".package(url: "https://github.com/apple/swift-nio", from: "\(v)")"#;
        let uri = deps_core::test_util::test_uri("/test/Package.swift");
        let result = crate::parser::parse_package_swift(manifest, &uri);
        let dep = result.dependencies.first().expect("one dependency parsed");
        let current = dep
            .version_requirement()
            .expect("from: synthesizes a version requirement")
            .as_str();
        assert_eq!(current, ">=\\(v)");
        assert_eq!(dep.version_literal(), Some("\\(v)"));

        let advisory = std::sync::Arc::new(
            Advisory::new(
                "GHSA-test-0003".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id")
            .with_fixed_versions(vec![OsvVersion::new("2.40.0")]),
        );
        let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
            .with_fix_target_status(UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("2.40.0"),
            });

        let planned = plan_vulnerability_fix(
            dep,
            deps_core::position::Range::default(),
            current,
            &dv,
            FixTargetContext::default(),
            &SwiftFormatter::default(),
        );

        // #1370/#1391: `plan_verified_fix`'s central placeholder gate
        // (`deps_core::edit::requirement_is_placeholder_for`, backed by
        // `SwiftFormatter::requirement_is_placeholder`) fires first, on `current` (which
        // itself contains `\(`, same as the narrower `version_literal`) — the only guard
        // reached, since `format_version_replacing_for`'s former S1 override was removed
        // (#1391): `deps_core::edit::replacement_text` never calls into it once this gate
        // says `true`.
        assert_eq!(
            planned,
            Err(deps_core::edit::VulnFixSkip::UnresolvedPlaceholder),
            "the real SwiftFormatter must suppress the fix for an unresolved interpolation, \
             got {planned:?}"
        );
    }

    /// #1391 review S1: #1390's own repro text (`{{ ap_version }}`), parsed through the real
    /// `crate::parser::parse_package_swift` path rather than a hand-built `SwiftDependency` —
    /// closes the gap `test_replacement_text_none_for_synthesized_current_with_literal_interpolation`
    /// above leaves (it hand-constructs the dependency instead of parsing manifest text), and
    /// covers the shared generic-template detector rather than Swift's native `\(...)` form.
    #[test]
    fn test_plan_vulnerability_fix_generic_placeholder_through_real_parser_is_not_rewritten() {
        use deps_core::edit::{FixTargetContext, VulnFixSkip, plan_vulnerability_fix};
        use deps_core::osv::{
            Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
        };

        let manifest = r#".package(url: "https://github.com/apple/swift-argument-parser", from: "{{ ap_version }}")"#;
        let uri = deps_core::test_util::test_uri("/test/Package.swift");
        let result = crate::parser::parse_package_swift(manifest, &uri);
        let dep = result.dependencies.first().expect("one dependency parsed");
        let current = dep
            .version_requirement()
            .expect("from: synthesizes a version requirement")
            .as_str();
        assert_eq!(dep.version_literal(), Some("{{ ap_version }}"));

        let advisory = std::sync::Arc::new(
            Advisory::new(
                "GHSA-test-0004".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id")
            .with_fixed_versions(vec![OsvVersion::new("1.3.0")]),
        );
        let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
            .with_fix_target_status(UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("1.3.0"),
            });

        let planned = plan_vulnerability_fix(
            dep,
            deps_core::position::Range::default(),
            current,
            &dv,
            FixTargetContext::default(),
            &SwiftFormatter::default(),
        );

        assert_eq!(
            planned,
            Err(VulnFixSkip::UnresolvedPlaceholder),
            "the real SwiftFormatter must suppress the fix for #1390's unexpanded ap_version \
             template placeholder, got {planned:?}"
        );
    }

    #[test]
    fn test_compare_versions_orders_semver_and_ignores_build_metadata() {
        use std::cmp::Ordering;
        let order = |a: &str, b: &str| {
            SwiftFormatter::default()
                .compare_versions(&ConcreteVersion::new(a), &ConcreteVersion::new(b))
        };
        assert_eq!(order("1.10.0", "1.9.0"), Some(Ordering::Greater));
        assert_eq!(order("v1.0.0-rc.1", "1.0.0"), Some(Ordering::Less));
        assert_eq!(order("1.0.0+a", "1.0.0+b"), Some(Ordering::Equal));
        assert_eq!(order("1.0", "1.0.0"), None);
        assert_eq!(order("main", "1.0.0"), None);
    }
}

#[cfg(test)]
mod registry_identity_tests {
    use super::*;

    #[test]
    fn a_manifest_only_shape_is_not_a_registry_identity() {
        let name = "swift-nio";
        assert!(
            SwiftFormatter::default()
                .validate_package_name(name)
                .is_ok()
        );
        assert!(
            SwiftFormatter::default()
                .validate_registry_package_name(name)
                .is_err()
        );
    }
}
