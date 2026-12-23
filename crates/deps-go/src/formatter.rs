use deps_core::lsp_helpers::{
    BoundedVersionReq, CandidateSet, DependencyFormatter, DiagnosticMessages, DiagnosticPolicy,
    HoverProvenance, OsvNaming, PackageNaming, PackageRendering, RecognisedRequirement,
    RequirementMatcher, RequirementResolution, SourcePolicy, VersionGrammar, grammar_candidates,
    grammar_matcher,
};
use deps_core::osv::{NonPublicRoute, OsvPackageName};
use deps_core::parser::DependencySource;
use deps_core::{ConcreteVersion, EcosystemId, InvalidPackageName, PackageName};

use crate::types::{GoDependency, GoDirective};

/// The suffix of a v2 or later module version whose module has no `go.mod`.
const INCOMPATIBLE: &str = "+incompatible";

/// Exact/pseudo-version comparison shared by `version_satisfies_requirement` and
/// [`GoFormatter::compile_bounded_requirement`]'s matcher — Go module requirements are exact pins
/// or MVS-selected versions, not ranges, so both call sites need identical semantics:
///
/// 1. Exact match: v1.2.3 == v1.2.3
/// 2. Prefix match for pseudo-versions: v0.0.0-20191109021931-daa7c04131f5 starts with v0.0.0
/// 3. Prefix match for +incompatible: v2.0.0+incompatible starts with v2.0.0
fn go_version_matches(version: &str, requirement: &str) -> bool {
    if version == requirement {
        return true;
    }

    // Guards against a false-positive match like v1.2.30 satisfying v1.2.3.
    if let Some(suffix) = version.strip_prefix(requirement) {
        return suffix.is_empty()
            || suffix.starts_with('.')
            || suffix.starts_with('-')
            || suffix.starts_with('+');
    }

    false
}

/// Go's version grammar: exact/pseudo-version comparison. Every candidate is decidable — Go
/// module version strings need no external parser, just [`go_version_matches`]'s string
/// comparison — so this never skips a candidate the way ecosystems with a real version parser
/// can.
#[derive(Clone, Copy)]
struct GoGrammar;

impl VersionGrammar for GoGrammar {
    type Version = ConcreteVersion;
    type Compiled = String;

    fn parse_version(&self, version: &ConcreteVersion) -> Option<ConcreteVersion> {
        Some(version.clone())
    }

    /// `None` for a pseudo-version, a query or an unresolved external-templating placeholder, see
    /// [`GoFormatter::compile_bounded_requirement`].
    fn compile(&self, requirement: BoundedVersionReq<'_>) -> Option<String> {
        let text = requirement.as_str();
        if crate::version::is_pseudo_version(text)
            || GoFormatter.bounded_requirement_is_unresolved(requirement)
        {
            return None;
        }
        Some(text.to_owned())
    }

    fn satisfies(&self, compiled: &String, version: &ConcreteVersion) -> bool {
        go_version_matches(version.as_str(), compiled)
    }

    /// Go modules pin an exact version string; there is no range grammar with SemVer 2.0.0
    /// pre-release exclusion semantics to opt into (#299).
    fn strict_prerelease_exclusion(&self, _: &String) -> bool {
        false
    }
}

/// A module required as `+incompatible` stays one on its next v2+ version, which an OSV
/// `fixed` event may name without the marker; `go` rejects the bare spelling.
fn keep_incompatible_marker(version: String, current: &str) -> String {
    if !current.ends_with(INCOMPATIBLE) || version.contains('+') {
        return version;
    }
    let marked = format!("{version}{INCOMPATIBLE}");
    if deps_core::lsp_helpers::concrete_pin_version(&marked, EcosystemId::Go).is_some() {
        marked
    } else {
        version
    }
}

/// Formatter for Go module version strings and package URLs.
///
/// Handles Go-specific version formatting:
/// - Versions are unquoted in go.mod (v1.2.3)
/// - Pseudo-versions (v0.0.0-20191109021931-daa7c04131f5)
/// - +incompatible suffix for v2+ modules without /v2 path
pub struct GoFormatter;

impl PackageNaming for GoFormatter {
    /// Reuses `crate::registry::validate_module_path` — the same structural rule that
    /// gates every registry request — so a malformed module path (empty, too long, or
    /// containing a `.`/`..` path segment) is reported as "Invalid package name" instead of
    /// falling through to a registry lookup and rendering the generic "Registry lookup
    /// failed" diagnostic (#402).
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPackageName`] carrying `validate_module_path`'s rejection reason.
    fn validate_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        crate::registry::validate_module_path(name)
    }
}

impl PackageRendering for GoFormatter {
    fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
        let version = version.as_str();
        // go.mod versions are unquoted and already carry the "v" prefix from the registry.
        version.to_string()
    }

    fn package_url(&self, name: &PackageName) -> String {
        crate::registry::package_url(name.as_str())
    }
}

impl RequirementResolution for GoFormatter {
    /// Exactly one `v`-led version: go.mod has no operators.
    fn recognises_bounded_requirement(&self, requirement: BoundedVersionReq<'_>) -> bool {
        requirement
            .as_str()
            .trim()
            .strip_prefix('v')
            .is_some_and(|rest| {
                rest.starts_with(|c: char| c.is_ascii_digit())
                    && deps_core::lsp_helpers::is_numeric_led_version(rest)
            })
    }

    fn is_well_formed_requirement(&self, requirement: &deps_core::VersionReq) -> bool {
        // Queries such as `>=v1.2.3` are valid too.
        deps_core::lsp_helpers::is_version_word(
            requirement.as_str().trim_start_matches(['<', '>', '=']),
        )
    }

    fn version_satisfies_bounded_requirement(
        &self,
        version: &ConcreteVersion,
        requirement: BoundedVersionReq<'_>,
    ) -> bool {
        go_version_matches(version.as_str(), requirement.as_str())
    }

    fn compare_versions(
        &self,
        a: &ConcreteVersion,
        b: &ConcreteVersion,
    ) -> Option<std::cmp::Ordering> {
        crate::version::try_compare_versions(a.as_str(), b.as_str())
    }

    /// A one-entry `available` list is the `/@latest` fallback of a proxy that serves no
    /// `/@v/list` (see `GoRegistry::get_versions_with_latest_fallback`), so it cannot show that
    /// a pin is unpublished.
    fn bounded_requirement_is_undecidable_given_available(
        &self,
        _requirement: BoundedVersionReq<'_>,
        available: &[ConcreteVersion],
    ) -> bool {
        available.len() <= 1
    }

    /// A query (`master`, a commit, `latest`, `>=v1.2.3`, a partial version such as `v0.33`) is
    /// resolved by `go` itself, so no version list can judge it (#2568, #2598). Only a full
    /// semantic version names one version.
    fn bounded_requirement_is_unresolved(&self, requirement: BoundedVersionReq<'_>) -> bool {
        self.bounded_requirement_is_placeholder(requirement)
            || crate::version::strict_semver(requirement.as_str()).is_none()
    }

    // `go.mod` has no placeholder syntax of its own, so the shared template detector behind
    // `bounded_requirement_is_placeholder`'s default is the only placeholder shape.

    /// Compiles `requirement` into a `GoGrammar` requirement using the same exact/pseudo-version
    /// comparison `version_satisfies_requirement` uses — Go's requirement syntax has no
    /// separate "loose" vs. "precise" distinction, so both share `go_version_matches`. Matches
    /// through `GoGrammar` (see
    /// [`deps_core::lsp_helpers::RequirementResolution::compile_bounded_requirement`] for the shared "undecidable" contract).
    ///
    /// The undecidable predicate is `crate::version::is_pseudo_version` — or an unresolved
    /// external-templating placeholder ([`Self::bounded_requirement_is_placeholder`], #1377/#1379
    /// hardening, defense-in-depth alongside `requirement_is_unsatisfiable`'s own upstream
    /// `bounded_requirement_is_unresolved` gate): `proxy.golang.org/<mod>/@v/list` — the source of
    /// `available` — never lists pseudo-versions (they're derived per-commit, not
    /// enumerable), so a pseudo-version pin can never be found in `available` even when the
    /// exact commit it names is real. A `+incompatible`-suffixed *tag* (not a pseudo-version)
    /// is a real entry `/@v/list` does return, so it needs no such guard.
    fn compile_bounded_requirement(
        &self,
        requirement: BoundedVersionReq<'_>,
    ) -> Option<Box<dyn RequirementMatcher>> {
        grammar_matcher(GoGrammar, requirement)
    }

    fn candidate_set(&self, candidates: &[ConcreteVersion]) -> Option<Box<dyn CandidateSet>> {
        Some(grammar_candidates(GoGrammar, candidates))
    }
}

impl DiagnosticMessages for GoFormatter {}

impl DiagnosticPolicy for GoFormatter {}

impl SourcePolicy for GoFormatter {
    /// FR-012 (spec 034): widens [`SourcePolicy::can_resolve_source`] to also accept
    /// `AlternateRegistry` (a `GOPROXY`-chain or `GOPRIVATE`-bypass resolution) so
    /// hover/diagnostics/code-actions gate correctly; `CustomRegistry` (FR-009's fail-closed
    /// state, every hop invalid) stays rejected via the default's `is_version_resolvable()`
    /// half, keeping the existing fail-closed gate intact.
    fn resolves_alternate_registry(&self) -> bool {
        true
    }

    /// A `GOPROXY`-chain module whose content the public checksum database verifies
    /// (`AlternateRegistry { mirrors_public_registry: true, .. }`, set by
    /// `GoEnvConfig::resolve_source_for` from `GOSUMDB`/`GONOSUMDB`/`GOPRIVATE`) counts as
    /// public-registry content alongside plain [`DependencySource::Registry`], so OSV and
    /// deps.dev keep covering users who set `GOPROXY`, whatever its hop kinds: a `direct` or
    /// `off` chain still has `go` verify the module against the checksum database (#1914). The
    /// `GOPRIVATE` bypass, a `GOSUMDB=off`/`GONOSUMDB` match and a fail-closed `CustomRegistry`
    /// never count.
    fn source_is_public_registry_content(&self, source: &DependencySource) -> bool {
        matches!(
            source,
            DependencySource::Registry
                | DependencySource::AlternateRegistry {
                    mirrors_public_registry: true,
                    ..
                }
        )
    }
}

impl OsvNaming for GoFormatter {
    /// GitHub ignores the case of the owner and repository, OSV.dev does not. The path below
    /// the repository is case-sensitive and stays as written.
    fn osv_case_alias(&self, name: &OsvPackageName) -> Option<OsvPackageName> {
        let path = name.as_str().strip_prefix("github.com/")?;
        let mut segments = path.splitn(3, '/');
        let repository = [segments.next(), segments.next()];
        if !repository
            .iter()
            .flatten()
            .any(|segment| segment.bytes().any(|b| b.is_ascii_uppercase()))
        {
            return None;
        }
        let lowered = repository
            .into_iter()
            .flatten()
            .map(str::to_ascii_lowercase)
            .chain(segments.map(str::to_owned))
            .collect::<Vec<_>>()
            .join("/");
        OsvPackageName::new(format!("github.com/{lowered}")).ok()
    }

    fn osv_version_to_native(&self, version: &deps_core::osv::OsvVersion) -> ConcreteVersion {
        // OSV's `fixed` events for Go are plain semver (`0.3.7`), never
        // carrying the `v` prefix Go module versions require in go.mod.
        let version = version.as_str();
        if version.starts_with('v') {
            ConcreteVersion::new(version)
        } else {
            ConcreteVersion::new(format!("v{version}"))
        }
    }

    fn osv_version(&self, version: &ConcreteVersion) -> deps_core::osv::OsvVersion {
        // Go module versions always carry a mandatory "v" prefix
        // (golang.org/x/mod/module convention), but OSV.dev's SEMVER range
        // matching forbids it — strip it before sending on the wire.
        let version = version.as_str();
        deps_core::osv::OsvVersion::new(version.strip_prefix('v').unwrap_or(version))
    }
}

impl DependencyFormatter for GoFormatter {
    type Dep = GoDependency;

    /// Only a `require` is judged: `go` also accepts a replacement module that declares the path
    /// it replaces.
    fn declared_path_at(
        &self,
        dep: &GoDependency,
        version: &ConcreteVersion,
    ) -> Option<PackageName> {
        match dep.directive {
            GoDirective::Require => dep
                .module_paths
                .as_ref()?
                .other_path(&dep.module_path, version),
            GoDirective::OverriddenRequire(_)
            | GoDirective::ReplaceTarget
            | GoDirective::WorkspaceTarget
            | GoDirective::Replace
            | GoDirective::Exclude
            | GoDirective::Retract => None,
        }
    }

    fn format_version_replacing_for(
        &self,
        _dep: &GoDependency,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let current = current.as_str();
        keep_incompatible_marker(self.format_version_for_text_edit(version), current)
    }

    fn spell_fix_target(&self, dep: &GoDependency, version: ConcreteVersion) -> ConcreteVersion {
        match &dep.version {
            Some(current) => ConcreteVersion::new(keep_incompatible_marker(
                version.into_string(),
                current.as_str(),
            )),
            None => version,
        }
    }

    fn manifest_requirement_is_resolved_version(&self, dep: &GoDependency) -> bool {
        // go.mod's `require` line is already the module version selected by
        // Go's MVS, never a range — unlike Cargo/npm. go.sum, by contrast,
        // only ever gets appended to (`go get`/`go build`; only
        // `go mod tidy` prunes it), so a stale higher version left over from
        // a downgrade can still be recorded there and win naive
        // last-occurrence-wins parsing (#235).
        //
        // Restricted to the versions the build uses: treating an excluded or replaced
        // version as resolved would fabricate a "current version" claim (#235 review).
        matches!(
            dep.directive,
            GoDirective::Require | GoDirective::ReplaceTarget | GoDirective::WorkspaceTarget
        )
    }

    fn hover_provenance(&self, dep: &GoDependency) -> Option<HoverProvenance> {
        match &dep.directive {
            GoDirective::OverriddenRequire(overridden) => {
                Some(HoverProvenance::Overridden(overridden.clone()))
            }
            GoDirective::Require
            | GoDirective::ReplaceTarget
            | GoDirective::WorkspaceTarget
            | GoDirective::Replace
            | GoDirective::Exclude
            | GoDirective::Retract => None,
        }
    }

    /// A fail-closed `CustomRegistry` (every `GOPROXY` hop rejected) is an unverified route
    /// to public modules and is reported; the `GOPRIVATE` bypass and `GOSUMDB=off`/`GONOSUMDB`
    /// chains are user-declared "do not verify" routes, reported as a private registry (#2423). A
    /// `GONOSUMDB`-only module with every hop rejected is still `CustomRegistry`, because
    /// routing fails closed before the checksum-database check, so it is reported too.
    fn non_public_route(&self, dep: &GoDependency) -> NonPublicRoute {
        if matches!(dep.source, DependencySource::CustomRegistry { .. }) {
            NonPublicRoute::UnverifiedMirror
        } else {
            NonPublicRoute::Private
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::VersionReq;
    use deps_core::lsp_helpers::RequirementGate;
    use deps_core::test_util::recognised;

    const REQUIREMENTS: &[&str] = &[
        "v1.2.3",
        "v1.2",
        "v0.0.0",
        "v2.0.0",
        "v2.0.0+incompatible",
        "v1.2.3-rc.1",
        "1.2.3",
        "",
        "v0.0.0-20191109021931-daa7c04131f5",
        "v1.2.4-0.20191109021931-daa7c04131f5",
        "v1.2.30",
        "{{ version }}",
        "$(Version)",
        "latest",
        "v1.2.3+incompatible",
    ];
    const VERSIONS: &[&str] = &[
        "v1.2.3",
        "v1.2.30",
        "v1.2.3-rc.1",
        "v1.2.3+incompatible",
        "v1.2.4",
        "v0.0.0",
        "v0.0.0-20191109021931-daa7c04131f5",
        "v2.0.0",
        "v2.0.0+incompatible",
        "v2.0.0.1",
        "1.2.3",
        "garbage",
        "",
        "v1.2",
        "v1.2.3.4",
    ];

    #[test]
    fn rewriting_an_incompatible_version_keeps_the_marker_go_requires() {
        let dep = go_dep(GoDirective::Require, "v3.2.1+incompatible");
        for (version, current, expected) in [
            ("v3.2.2", "v3.2.1+incompatible", "v3.2.2+incompatible"),
            (
                "v4.0.0+incompatible",
                "v3.2.1+incompatible",
                "v4.0.0+incompatible",
            ),
            ("v1.9.0", "v3.2.1+incompatible", "v1.9.0"),
            ("v3.2.2", "v3.2.1", "v3.2.2"),
        ] {
            assert_eq!(
                GoFormatter.format_version_replacing_for(
                    &dep,
                    &ConcreteVersion::new(version),
                    recognised(&GoFormatter, current)
                ),
                expected,
                "{current} -> {version}"
            );
        }
    }

    #[test]
    fn candidate_set_agrees_with_the_matcher() {
        deps_core::test_util::assert_candidate_set_consistent(&GoFormatter, REQUIREMENTS, VERSIONS);
    }
    use deps_core::position::{Position, Range};

    fn go_dep(directive: GoDirective, version: &str) -> GoDependency {
        GoDependency {
            module_path: PackageName::new("github.com/gorilla/mux"),
            module_path_range: Range::new(Position::new(0, 0), Position::new(0, 1)),
            version: Some(deps_core::VersionReq::new(version)),
            version_range: Some(Range::new(Position::new(0, 0), Position::new(0, 1))),
            directive,
            indirect: false,
            source: deps_core::parser::DependencySource::Registry,
            module_paths: None,
        }
    }

    /// #2595: only a `require` is judged against the path the target version declares.
    #[test]
    fn only_a_require_is_refused_for_a_target_declaring_another_path() {
        let evidence = crate::module_path::ModulePathEvidence::default();
        let version = ConcreteVersion::new("v1.1.0");
        let other = PackageName::new("example.com/canonical");
        let judged = |directive| {
            let mut dep = go_dep(directive, "v1.0.0");
            dep.module_paths = Some(evidence.clone());
            evidence.record(dep.module_path.clone(), version.clone(), other.clone());
            (
                GoFormatter.declared_path_at(&dep, &version),
                GoFormatter.target_lacks_called_path(&dep, &version),
            )
        };

        assert_eq!(judged(GoDirective::Require), (Some(other.clone()), true));
        assert_eq!(judged(GoDirective::ReplaceTarget), (None, false));
    }

    fn dep_with_source(source: DependencySource) -> GoDependency {
        GoDependency {
            source,
            ..go_dep(GoDirective::Require, "v1.0.0")
        }
    }

    /// #1917: only a fail-closed `CustomRegistry` is an unverified mirror; `GOPRIVATE`/
    /// `GONOSUMDB`-style `AlternateRegistry { mirrors_public_registry: false }` routes are
    /// private.
    #[test]
    fn non_public_route_flags_only_custom_registry() {
        let formatter = GoFormatter;
        let custom = dep_with_source(DependencySource::CustomRegistry {
            url: "https://proxy.corp.example".into(),
        });
        assert_eq!(
            formatter.non_public_route(&custom),
            NonPublicRoute::UnverifiedMirror
        );
        for source in [
            DependencySource::Registry,
            DependencySource::AlternateRegistry {
                index: crate::config::GOPRIVATE_CHAIN_KEY.into(),
                mirrors_public_registry: false,
            },
            DependencySource::AlternateRegistry {
                index: "https://proxy.golang.org".into(),
                mirrors_public_registry: false,
            },
        ] {
            assert_eq!(
                formatter.non_public_route(&dep_with_source(source.clone())),
                NonPublicRoute::Private,
                "{source:?} must be a private route"
            );
        }
    }

    /// Regression test for critique M1 (`.local/handoff/2026-08-23T20-55-32-critic.md`):
    /// a `require` directive's version is the exact MVS-selected version (#235), but
    /// `exclude`/`replace` directives are also surfaced as dependencies whose
    /// `version_requirement()` is not an in-use version (the excluded version, or the
    /// replaced-from version) — those must not be reported as resolved.
    #[test]
    fn test_manifest_requirement_is_resolved_version_only_for_require_directive() {
        let formatter = GoFormatter;

        let require_dep = go_dep(GoDirective::Require, "v1.8.0");
        assert!(formatter.manifest_requirement_is_resolved_version(&require_dep));

        let exclude_dep = go_dep(GoDirective::Exclude, "v0.1.0");
        assert!(!formatter.manifest_requirement_is_resolved_version(&exclude_dep));

        let replace_dep = go_dep(GoDirective::Replace, "v1.0.0");
        assert!(!formatter.manifest_requirement_is_resolved_version(&replace_dep));

        let retract_dep = go_dep(GoDirective::Retract, "v1.0.0");
        assert!(!formatter.manifest_requirement_is_resolved_version(&retract_dep));
    }

    /// #2579: a commit, branch or query requirement is not a version in use.
    #[test]
    fn unresolved_require_requirement_has_no_in_use_version() {
        let in_use = |version: &str| {
            let dep = go_dep(GoDirective::Require, version);
            deps_core::lsp_helpers::resolve_in_use_version(
                &dep,
                &deps_core::PackageKey::new(deps_core::Dependency::name(&dep), &GoFormatter),
                &std::collections::HashMap::new(),
                None,
                &GoFormatter,
                EcosystemId::Go,
            )
        };

        for query in ["0e97ed3b", "master", "latest", "v1", "v0.33"] {
            assert_eq!(in_use(query), None, "{query}");
        }
        for version in ["v1.8.0", "v0.33.0-rc.1", "v3.2.0+incompatible"] {
            assert_eq!(
                in_use(version),
                Some(ConcreteVersion::new(version)),
                "{version}"
            );
        }
    }

    /// #2588: only the owner and repository are case-insensitive on GitHub.
    #[test]
    fn osv_case_alias_lowercases_only_the_owner_and_repository() {
        let alias = |name: &str| {
            GoFormatter
                .osv_case_alias(&OsvPackageName::new(name).unwrap())
                .map(|alias| alias.as_str().to_owned())
        };

        assert_eq!(
            alias("github.com/Azure/go-autorest/Autorest").as_deref(),
            Some("github.com/azure/go-autorest/Autorest")
        );
        assert_eq!(
            alias("github.com/Sirupsen/logrus").as_deref(),
            Some("github.com/sirupsen/logrus")
        );
        assert_eq!(alias("github.com/x/y/SubPkg"), None);
    }

    // #758: exact-value `EcosystemFormatter` conformance, replacing test_package_url,
    // test_validate_package_name_accepts_valid_module_path, test_validate_package_name_rejects_empty,
    // test_validate_package_name_rejects_dot_segment, test_version_satisfies_requirement_exact_match,
    // test_version_satisfies_requirement_pseudo_version, test_version_satisfies_requirement_incompatible,
    // test_version_does_not_satisfy_requirement, and test_version_satisfies_requirement_prefix_scenarios.
    // `format_version:` below (#782) replaces test_format_version_for_text_edit, including its
    // pseudo-version and +incompatible cases — folded in rather than left as a separate hand-written
    // test, per #758's own "no hand-copy" rationale.
    // test_validate_package_name_rejects_too_long below stays hand-written: it asserts on a
    // computed (`.repeat(n)`) length, which doesn't fit the macro's `literal`-only list.
    deps_core::formatter_conformance! {
        mod go_formatter_conformance;
        build: GoFormatter;
        package_url: {
            "github.com/gin-gonic/gin" => "https://pkg.go.dev/github.com/gin-gonic/gin",
            "github.com/go-redis/redis/v8" => "https://pkg.go.dev/github.com/go-redis/redis/v8",
            "fmt" => "https://pkg.go.dev/fmt",
            "github.com/user@org/package" => "https://pkg.go.dev/github.com/user%40org/package",
            "github.com/user/pkg name" => "https://pkg.go.dev/github.com/user/pkg%20name",
        };
        accepts: [
            "github.com/gin-gonic/gin", "golang.org/x/mod"
        ];
        rejects: [
            "", "github.com/user/..", "./evil"
        ];
        version_roundtrip: [
            "v1.2.3", "v1.2.3" => true,
            "v0.1.0", "v0.1.0" => true,
            "v0.0.0-20191109021931-daa7c04131f5", "v0.0.0" => true,
            "v0.0.0-20191109021931-daa7c04131f5", "v0.0.0-20191109021931-daa7c04131f5" => true,
            "v2.0.0+incompatible", "v2.0.0" => true,
            "v2.0.0+incompatible", "v2.0.0+incompatible" => true,
            "v1.2.3", "v1.2.4" => false,
            "v2.0.0", "v1.0.0" => false,
            "v1.2.3", "v1.2.3.4" => false,
            "v1.2", "v1.2.3" => false,
            "v1.2.3", "v1.2" => true,
            "v1.2.30", "v1.2.3" => false,
            "v1.2.3.1", "v1.2.3" => true
        ];
        format_version: [
            "v1.2.3" => "v1.2.3",
            "v0.0.0-20191109021931-daa7c04131f5" => "v0.0.0-20191109021931-daa7c04131f5",
            "v2.0.0+incompatible" => "v2.0.0+incompatible"
        ];
    }

    #[test]
    fn test_osv_version_to_native_prepends_v_prefix() {
        let formatter = GoFormatter;

        assert_eq!(
            formatter.osv_version_to_native(&deps_core::osv::OsvVersion::new("0.3.7")),
            ConcreteVersion::new("v0.3.7")
        );
        // Already-prefixed input (should not occur in practice, but must
        // not be double-prefixed) round-trips unchanged.
        assert_eq!(
            formatter.osv_version_to_native(&deps_core::osv::OsvVersion::new("v0.3.7")),
            ConcreteVersion::new("v0.3.7")
        );
    }

    #[test]
    fn test_osv_version_strips_v_prefix() {
        let formatter = GoFormatter;

        assert_eq!(
            formatter.osv_version(&ConcreteVersion::new("v1.2.3")),
            "1.2.3"
        );
        assert_eq!(
            formatter.osv_version(&ConcreteVersion::new("v0.0.0-20191109021931-daa7c04131f5")),
            "0.0.0-20191109021931-daa7c04131f5"
        );
        assert_eq!(
            formatter.osv_version(&ConcreteVersion::new("v2.0.0+incompatible")),
            "2.0.0+incompatible"
        );
    }

    #[test]
    fn test_osv_version_unprefixed_is_unaffected() {
        let formatter = GoFormatter;

        // A version without the "v" prefix (should not normally occur for
        // Go, but the transform must be a no-op rather than corrupt it).
        assert_eq!(
            formatter.osv_version(&ConcreteVersion::new("1.2.3")),
            "1.2.3"
        );
    }

    #[test]
    fn test_compile_requirement_satisfiable() {
        let formatter = GoFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new("v1.9.1"))
            .expect("an ordinary tagged requirement compiles");
        assert_eq!(matcher.matches(&ConcreteVersion::new("v1.9.1")), Some(true));
        assert_eq!(
            matcher.matches(&ConcreteVersion::new("v1.9.2")),
            Some(false)
        );
    }

    #[test]
    fn test_compile_requirement_never_skips_a_candidate() {
        // Go's matcher has no external parser to fail on, so unlike other ecosystems it
        // never returns `None` for a candidate.
        let formatter = GoFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new("v1.9.1"))
            .unwrap();
        assert_eq!(
            matcher.matches(&ConcreteVersion::new("not-a-version-at-all")),
            Some(false)
        );
    }

    /// S1 regression: `/@v/list` never enumerates pseudo-versions, so a pseudo-version
    /// requirement (an ordinary `go.mod` commit pin) can never be found in `available` —
    /// the whole scan must be suppressed (`None`), not scanned to a false "unsatisfiable".
    #[test]
    fn test_compile_requirement_pseudo_version_requirement_returns_none() {
        let formatter = GoFormatter;
        assert!(
            formatter
                .compile_requirement(&VersionReq::new("v0.0.0-20191109021931-daa7c04131f5"))
                .is_none()
        );
    }

    /// #2568, #2598: a query, a partial version included, cannot be judged from a version list,
    /// so it is neither "no listed version", outdated nor unsatisfiable.
    #[test]
    fn a_query_requirement_is_unresolved() {
        use deps_core::lsp_helpers::{
            LatestSatisfying, RequirementStatus, is_judgeable_requirement, latest_satisfying,
            requirement_is_unsatisfiable,
        };
        use deps_core::{PackageVersions, VersionReq};

        let available = vec![
            ConcreteVersion::new("v0.30.0"),
            ConcreteVersion::new("v0.29.0"),
        ];
        let versions =
            PackageVersions::new(ConcreteVersion::new("v0.30.0"), available.clone().into());
        for query in [
            "master",
            "v2-dev",
            "daa7c04131f5",
            "latest",
            ">=v0.29.0",
            "v0",
            "v0.29",
        ] {
            let requirement = VersionReq::new(query);
            assert_eq!(
                latest_satisfying(&GoFormatter, &requirement, &versions, None),
                LatestSatisfying::Unmodellable,
                "{query}"
            );
            assert!(
                !is_judgeable_requirement(&GoFormatter, &requirement),
                "{query}"
            );
            assert!(
                !requirement_is_unsatisfiable(&GoFormatter, &requirement, &available),
                "{query}"
            );
            let bounded = BoundedVersionReq::new(&requirement).unwrap();
            assert_eq!(
                GoFormatter.classify_requirement_status(bounded, &versions.latest),
                RequirementStatus::Unresolved,
                "{query}"
            );
        }
        for version in ["v0.29.0", "v2.0.0+incompatible", "v1.2.3-rc.1"] {
            assert!(
                is_judgeable_requirement(&GoFormatter, &VersionReq::new(version)),
                "{version}"
            );
        }
    }

    /// A `+incompatible`-suffixed *tag* is a real, enumerable `/@v/list` entry (not a
    /// pseudo-version), so it must not be caught by the pseudo-version guard above.
    #[test]
    fn test_compile_requirement_incompatible_tag_still_compiles() {
        let formatter = GoFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new("v2.0.0+incompatible"))
            .expect("a +incompatible tag is not a pseudo-version");
        assert_eq!(
            matcher.matches(&ConcreteVersion::new("v2.0.0+incompatible")),
            Some(true)
        );
    }

    /// FR-012 (spec 034): `can_resolve_source` accepts `Registry`/`AlternateRegistry`,
    /// rejects `CustomRegistry` (FR-009's fail-closed state).
    #[test]
    fn test_can_resolve_source() {
        let formatter = GoFormatter;
        assert!(formatter.can_resolve_source(&deps_core::parser::DependencySource::Registry));
        assert!(formatter.can_resolve_source(
            &deps_core::parser::DependencySource::AlternateRegistry {
                index: "go-proxy:deadbeef".to_string(),
                mirrors_public_registry: false,
            }
        ));
        assert!(!formatter.can_resolve_source(
            &deps_core::parser::DependencySource::CustomRegistry {
                url: "not-a-valid-url".to_string(),
            }
        ));
    }

    /// A1: an older pin present in a full list is satisfiable; a one-entry (`/@latest`-only)
    /// list proves nothing; a pin missing from a full list is still reported.
    #[test]
    fn test_unsatisfiable_pin_needs_a_full_version_list() {
        use deps_core::VersionReq;
        use deps_core::lsp_helpers::requirement_is_unsatisfiable;

        let versions = |list: &[&str]| -> Vec<ConcreteVersion> {
            list.iter().map(|v| ConcreteVersion::new(*v)).collect()
        };
        let pin = VersionReq::new("v1.6.0");
        let full = versions(&["v1.12.0", "v1.9.1", "v1.6.0"]);
        assert!(!requirement_is_unsatisfiable(&GoFormatter, &pin, &full));
        let latest_only = versions(&["v1.12.0"]);
        assert!(!requirement_is_unsatisfiable(
            &GoFormatter,
            &pin,
            &latest_only
        ));
        let missing = versions(&["v1.12.0", "v1.9.1"]);
        assert!(requirement_is_unsatisfiable(&GoFormatter, &pin, &missing));
    }

    /// Only sumdb-verified chain modules join plain `Registry` as public content; the bypass and
    /// the fail-closed source never do.
    #[test]
    fn test_source_is_public_registry_content() {
        use deps_core::parser::DependencySource;
        let formatter = GoFormatter;
        let chain = |mirrors_public_registry| DependencySource::AlternateRegistry {
            index: "go-proxy:deadbeef".to_string(),
            mirrors_public_registry,
        };
        assert!(formatter.source_is_public_registry_content(&DependencySource::Registry));
        assert!(formatter.source_is_public_registry_content(&chain(true)));
        assert!(!formatter.source_is_public_registry_content(&chain(false)));
        assert!(
            !formatter.source_is_public_registry_content(&DependencySource::CustomRegistry {
                url: "https://x.example".to_string(),
            })
        );
    }

    /// S4 (spec 034 review): the `pkg.go.dev` hover link is suppressed for anything but a
    /// plain public-registry dependency — a `GOPRIVATE`/`GOPROXY`-resolved module's hover
    /// must not render a clickable link naming its own (potentially private) module path.
    #[test]
    fn test_suppress_package_url() {
        let formatter = GoFormatter;
        assert!(!formatter.suppress_package_url(&deps_core::parser::DependencySource::Registry));
        assert!(formatter.suppress_package_url(
            &deps_core::parser::DependencySource::AlternateRegistry {
                index: "go-proxy:deadbeef".to_string(),
                mirrors_public_registry: false,
            }
        ));
        assert!(formatter.suppress_package_url(
            &deps_core::parser::DependencySource::CustomRegistry {
                url: "not-a-valid-url".to_string(),
            }
        ));
    }

    #[test]
    fn test_validate_package_name_rejects_too_long() {
        let formatter = GoFormatter;
        let too_long = "a".repeat(501);
        assert!(formatter.validate_package_name(&too_long).is_err());
    }

    #[test]
    fn test_compare_versions_uses_semver_precedence() {
        use std::cmp::Ordering;
        let order = |a: &str, b: &str| {
            GoFormatter.compare_versions(&ConcreteVersion::new(a), &ConcreteVersion::new(b))
        };
        assert_eq!(order("v1.2.10", "v1.2.9"), Some(Ordering::Greater));
        assert_eq!(order("v1.2.3", "latest"), None);
    }
}
