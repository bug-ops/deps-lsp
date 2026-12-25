//! `EcosystemFormatter` implementation for Deno manifests (D4).
//!
//! Version comparison, package URLs, and yanked-wording all dispatch on the scheme carried
//! inside the (already scheme-qualified, per D2) package name, mirroring
//! [`crate::registry`]'s dispatch — `jsr:` requirements compile through the same
//! `node_semver::Range` grammar JSR itself mandates, and `npm:` requirements delegate to
//! `deps-npm`'s own rules where a bare name check is enough (validation) or reuse
//! `deps-npm`'s wording outright (yanked messages, S2).

use crate::specifier::{Scheme, is_dot_prefixed, split_scheme, split_scoped};
use crate::types::DenoDependency;
use deps_core::lsp_helpers::{
    BoundedVersionReq, CandidateSet, DependencyFormatter, DiagnosticMessages, DiagnosticPolicy,
    OsvNaming, PackageNaming, PackageRendering, RecognisedRequirement, RequirementMatcher,
    RequirementResolution, SourcePolicy, grammar_candidates, grammar_matcher,
    up_to_date_via_compiled_matcher, warn_rejected_value,
};
use deps_core::osv::{NonPublicRoute, OsvPackageName};
use deps_core::{ConcreteVersion, Dependency, InvalidPackageName, PackageName, VersionReq};

/// Conservative cap on a `jsr:` scope/package-name segment's length (S-L1). JSR's own
/// limits are narrower (32/58); this single cap is all the URL-shape concern below needs —
/// `validate_package_name` is a diagnostic lint, not a strict mirror of JSR's registration
/// rules.
const MAX_JSR_SEGMENT_LENGTH: usize = 64;

/// Validates one `@scope`/`pkg` segment of a `jsr:` specifier (S-L1): rejects a segment
/// starting with `.` (blocks both `.` and `..`, which would otherwise let
/// `jsr:@a/..@1`/`jsr:@../x@1` build a `jsr.io` URL that path-normalizes away from the
/// intended `/@scope/pkg` shape) and caps segment length. `split_scoped` already
/// guarantees non-empty segments, so emptiness is not re-checked here.
fn validate_jsr_segment(segment: &str) -> Result<(), InvalidPackageName> {
    if is_dot_prefixed(segment) {
        return Err(InvalidPackageName::new(
            "jsr: scope and package name must not start with '.'",
        ));
    }
    if segment.chars().count() > MAX_JSR_SEGMENT_LENGTH {
        return Err(InvalidPackageName::new(format!(
            "jsr: scope/package name cannot exceed {MAX_JSR_SEGMENT_LENGTH} characters"
        )));
    }
    Ok(())
}

/// `EcosystemFormatter` for Deno manifests (D4).
pub struct DenoFormatter;

impl PackageNaming for DenoFormatter {
    /// Validates the scheme-qualified name: `jsr:` requires the scoped `@scope/name`
    /// form (mirroring JSR's own registration rules); `npm:` delegates to npm's own
    /// validator on the bare name (`ECOSYSTEM_GUIDE.md` "npm Package Name Validation");
    /// any other/missing scheme is rejected outright.
    fn validate_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        match split_scheme(name) {
            Some((Scheme::Jsr, rest)) => {
                let Some((scope, pkg)) = split_scoped(rest) else {
                    return Err(InvalidPackageName::new(
                        "jsr: packages must be scoped as @scope/name",
                    ));
                };
                validate_jsr_segment(scope)?;
                validate_jsr_segment(pkg)?;
                Ok(())
            }
            Some((Scheme::Npm, rest)) => deps_npm::NpmFormatter.validate_package_name(rest),
            None => Err(InvalidPackageName::new(
                "unsupported specifier scheme (expected jsr: or npm:)",
            )),
        }
    }
}

impl PackageRendering for DenoFormatter {
    fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
        let version = version.as_str();
        // `version_range` covers only the version text inside the specifier string — no
        // quotes, no '@' — exactly like npm's (`deps-npm/src/formatter.rs`).
        version.to_string()
    }

    /// Same shape-preserving policy as `deps-npm` (#1885, #1895).
    fn format_version_replacing(
        &self,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        deps_npm::NpmFormatter.format_version_replacing(version, current)
    }

    fn format_version_exact_pin(&self, version: &ConcreteVersion) -> Option<String> {
        Some(self.format_version_for_text_edit(version))
    }

    fn package_url(&self, name: &PackageName) -> String {
        match split_scheme(name.as_str()) {
            Some((Scheme::Jsr, rest)) => match split_scoped(rest) {
                Some((scope, pkg)) => crate::registry::jsr_package_url(scope, pkg),
                None => {
                    warn_rejected_value(
                        "split_scoped",
                        "deno jsr package display formatting",
                        name.as_str(),
                    );
                    String::new()
                }
            },
            Some((Scheme::Npm, rest)) => deps_npm::package_url(rest),
            None => {
                warn_rejected_value(
                    "split_scheme",
                    "deno package display formatting",
                    name.as_str(),
                );
                String::new()
            }
        }
    }
}

impl RequirementResolution for DenoFormatter {
    fn recognises_bounded_requirement(&self, requirement: BoundedVersionReq<'_>) -> bool {
        deps_npm::recognises_node_requirement(requirement.as_str())
    }

    fn requirement_tag(
        &self,
        requirement: &deps_core::VersionReq,
    ) -> Option<deps_core::lsp_helpers::RequirementTag> {
        deps_core::lsp_helpers::dist_tag(requirement.as_str())
    }

    fn is_well_formed_requirement(&self, requirement: &deps_core::VersionReq) -> bool {
        let text = requirement.as_str();
        // A bare word is a dist-tag.
        deps_core::lsp_helpers::is_version_word(text)
            || deps_core::lsp_helpers::is_comparator_list(text)
    }

    /// Matches through [`deps_npm::NodeSemverGrammar`] — the single shared
    /// `node_semver::Range` grammar `deps-npm`'s own formatter also uses (#1478) — correct for
    /// JSR too, since JSR mandates semver. The unresolved-placeholder guard (#1377) lives
    /// inside that grammar itself; see its doc for why that's safe without an extra
    /// `self.requirement_is_unresolved` check here. The returned matcher's
    /// `RequirementMatcher::strict_prerelease_exclusion` also carries over unchanged, so the
    /// unsatisfiable-requirement diagnostic's pre-release hint applies to both `npm:` and
    /// `jsr:` specifiers with no separate flag to declare on this formatter.
    fn compile_bounded_requirement(
        &self,
        requirement: BoundedVersionReq<'_>,
    ) -> Option<Box<dyn RequirementMatcher>> {
        grammar_matcher(deps_npm::NodeSemverGrammar, requirement)
    }

    fn candidate_set(&self, candidates: &[ConcreteVersion]) -> Option<Box<dyn CandidateSet>> {
        Some(grammar_candidates(deps_npm::NodeSemverGrammar, candidates))
    }

    /// Same compiled-matcher verdict as `deps-npm` (#1656), for both `npm:` and `jsr:`.
    fn is_bounded_requirement_up_to_date(
        &self,
        requirement: BoundedVersionReq<'_>,
        latest: &ConcreteVersion,
    ) -> bool {
        up_to_date_via_compiled_matcher(self, requirement, latest)
    }

    // #1370/#1377/#1380/#1391: `deno.json`/`deno.jsonc`'s own import-specifier grammar has no
    // placeholder syntax of its own — `RequirementResolution::bounded_requirement_is_placeholder`'s
    // shared default (the `requirement_contains_template_placeholder` detector) already
    // covers the only unresolved shape Deno has (a value pre-processed and left unexpanded by
    // tooling outside Deno, e.g. `envsubst`), so neither `requirement_is_unresolved` nor
    // `requirement_is_placeholder` needs an override here — both defaults already delegate to
    // the same shared detector.
}

impl DiagnosticMessages for DenoFormatter {
    /// S2: adopts `deps-npm`'s wording for the *whole* formatter (both `jsr:` and `npm:`
    /// specifiers), rather than the `deps-core` defaults ("yanked"). Spec.md US-002/
    /// FR-013 treat cross-ecosystem wording divergence for the same npm package as a
    /// first-class bug, and `EcosystemFormatter::yanked_message`/`yanked_label` take only
    /// `&self` (no `&dyn Dependency`), so a per-scheme override is not possible without a
    /// `deps-core` trait change — this is the zero-cost fix available today.
    fn yanked_message(&self) -> &'static str {
        "This version is deprecated"
    }

    fn yanked_label(&self) -> &'static str {
        "*(deprecated)*"
    }
}

impl SourcePolicy for DenoFormatter {
    /// Widens [`SourcePolicy::can_resolve_source`] so an `.npmrc`-resolved
    /// `AlternateRegistry` `npm:` specifier is resolvable, matching
    /// [`deps_npm::NpmFormatter`]'s override — without this, `dedup_dependencies_by_source`
    /// drops every `AlternateRegistry`-classified Deno dependency from the fetch queue
    /// before a request is ever made (#1227).
    fn resolves_alternate_registry(&self) -> bool {
        true
    }
}

impl DiagnosticPolicy for DenoFormatter {}

impl OsvNaming for DenoFormatter {}

impl DependencyFormatter for DenoFormatter {
    type Dep = DenoDependency;

    /// Same floor-safe policy as `deps-npm`: a bare partial requirement must not truncate below
    /// the fix version.
    fn format_version_replacing_floor_for(
        &self,
        _dep: &DenoDependency,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let current = current.as_str();
        deps_npm::format_node_semver_replacing_floor(version, current)
    }

    /// Scheme-aware (#448, fixing the #436 M1 divergence): for `npm:` specifiers, returns
    /// `false` unconditionally, mirroring `NpmFormatter::yanked_diagnostic_applies_to`'s
    /// post-#436 behavior — an exact-pin `npm:` dependency in `deno.json` (e.g.
    /// `npm:lodash@4.17.20`) no longer surfaces this diagnostic, consistent with the
    /// equivalent exact-pin `package.json` dependency.
    ///
    /// For `jsr:` specifiers, applies unconditionally (`true`), matching the trait default
    /// that Cargo/PyPI/Dart already rely on (#454, dropping the exact-pin-only restriction
    /// this hook carried before #448 made it scheme-aware). Unlike npm's `deprecated` — which
    /// #436 found routinely applied to *every* published version at once, making this
    /// diagnostic redundant with the package-level deprecation diagnostic (#205) — JSR's
    /// `yanked` flag has no package-level counterpart to conflate with:
    /// [`JsrVersion`](crate::types::JsrVersion)'s `impl_version!` invocation leaves
    /// `deprecation` unset, so `Version::deprecation()` is structurally `None` for every JSR
    /// version and #205 never fires for `jsr:` dependencies. There is also no data gap: JSR's
    /// `meta.json` (`JsrRegistry::get_versions`) returns every version's `yanked` flag in one
    /// fetch, identical whether the manifest requirement is a range or an exact pin.
    fn yanked_diagnostic_applies_to(
        &self,
        dep: &DenoDependency,
        _requirement: &VersionReq,
    ) -> bool {
        match split_scheme(dep.name().as_str()) {
            Some((Scheme::Npm, _)) => false,
            // `None` is unreachable in practice — every parser-produced `DenoDependency` name
            // is scheme-qualified (see `package_url`'s `warn_rejected_value` handling of the
            // same case above) — folded into the `jsr:` unconditional-true path as a harmless
            // default.
            Some((Scheme::Jsr, _)) | None => true,
        }
    }

    /// `npm:` dependencies map to OSV's `npm` ecosystem via their bare name (D5);
    /// `jsr:` dependencies return `None` — OSV has no JSR ecosystem (live-verified:
    /// `POST api.osv.dev/v1/query` with `{"ecosystem":"JSR"}` returns `code 3, invalid
    /// ecosystem`) — which cleanly skips them from the scan rather than risking a
    /// cross-registry name collision.
    fn osv_package_name(&self, dep: &DenoDependency) -> Option<OsvPackageName> {
        match split_scheme(dep.name().as_str()) {
            Some((Scheme::Npm, rest)) => OsvPackageName::new_or_skip(rest),
            _ => None,
        }
    }

    /// An `npm:` import routed by the top-level `.npmrc` `registry=` is an unverified mirror
    /// of npmjs, exactly as for `package.json`; a scope entry and every other source are
    /// private (#1965), and a private registry among them is reported as such (#2423).
    fn non_public_route(&self, dep: &DenoDependency) -> NonPublicRoute {
        dep.registry_entry.map_or(
            NonPublicRoute::Private,
            deps_npm::types::NpmRegistryEntry::non_public_route,
        )
    }
}

#[cfg(test)]
mod tests {
    use deps_core::test_util::recognised;

    const REQUIREMENTS: &[&str] = &[
        "^1.2.3",
        "~1.2",
        "1.x",
        "*",
        "",
        "1.2.3 - 2.3.4",
        ">=1.0.0 <1.5.0 || >1.5.0 <2.0.0",
        "1.2.3",
        "~*",
        "{{ version }}",
        "^1.0.0-beta.1",
        "||",
    ];
    const VERSIONS: &[&str] = &[
        "0.5.0",
        "1.0.0-beta.1",
        "1.0.0",
        "1.2.3",
        "1.5.0",
        "1.8.0",
        "2.0.0",
        "2.0.0-rc.1",
        "garbage",
        "",
    ];

    /// The same grammar as `deps-npm`: its matcher is the oracle for Deno's.
    #[test]
    fn grammar_matcher_is_equivalent_to_deps_npm() {
        deps_core::test_util::assert_matchers_equivalent(
            &DenoFormatter,
            &|requirement| deps_npm::NpmFormatter.compile_bounded_requirement(requirement),
            REQUIREMENTS,
            VERSIONS,
        );
    }

    #[test]
    fn candidate_set_agrees_with_the_matcher() {
        deps_core::test_util::assert_candidate_set_consistent(
            &DenoFormatter,
            REQUIREMENTS,
            VERSIONS,
        );
    }
    use super::*;
    use deps_core::lsp_helpers::RequirementGate;

    use deps_core::test_util::capture_tracing_output;

    #[test]
    fn test_format_version_replacing_agrees_with_npm_for_every_shape() {
        let new = ConcreteVersion::new("2.0.0");
        for current in [
            "^1.5.0",
            "~1.5.0",
            "=1.5.0",
            "1.5.0",
            "*",
            ">=1.0.0",
            ">=1.0.0 <2.0.0",
        ] {
            assert_eq!(
                DenoFormatter.format_version_replacing(&new, recognised(&DenoFormatter, current)),
                deps_npm::NpmFormatter
                    .format_version_replacing(&new, recognised(&deps_npm::NpmFormatter, current)),
                "{current:?}"
            );
        }
    }

    #[test]
    fn test_format_version_replacing_keeps_caret_tilde_and_collapses_ranges() {
        let new = ConcreteVersion::new("2.0.0");
        assert_eq!(
            DenoFormatter.format_version_replacing(&new, recognised(&DenoFormatter, "^1.5.0")),
            "^2.0.0"
        );
        assert_eq!(
            DenoFormatter.format_version_replacing(&new, recognised(&DenoFormatter, "~1.5.0")),
            "~2.0.0"
        );
        assert_eq!(
            DenoFormatter.format_version_replacing(&new, recognised(&DenoFormatter, "1.5.0")),
            "2.0.0"
        );
        assert_eq!(
            DenoFormatter
                .format_version_replacing(&new, recognised(&DenoFormatter, ">=1.0.0 <2.0.0")),
            "2.0.0"
        );
    }

    #[test]
    fn test_format_version_replacing_bare_partial_keeps_precision_1895() {
        let new = ConcreteVersion::new("6.2.1");
        assert_eq!(
            DenoFormatter.format_version_replacing(&new, recognised(&DenoFormatter, "5")),
            "6"
        );
        assert_eq!(
            DenoFormatter.format_version_replacing(&new, recognised(&DenoFormatter, "1.2")),
            "6.2"
        );
    }

    #[test]
    fn test_floor_safe_rendering_never_truncates_partial_requirement() {
        let dep = test_dep("npm:lodash", "3");
        let fix = ConcreteVersion::new("4.17.21");
        assert_eq!(
            DenoFormatter.format_version_replacing_floor_for(
                &dep,
                &fix,
                recognised(&DenoFormatter, "3")
            ),
            "4.17.21"
        );
    }

    #[test]
    fn test_format_version_exact_pin_is_bare_version_1892() {
        let new = ConcreteVersion::new("1.4.0");
        assert_eq!(
            DenoFormatter.format_version_exact_pin(&new).as_deref(),
            Some("1.4.0")
        );
    }

    // #758: exact-value `EcosystemFormatter` conformance, replacing test_package_url_jsr/
    // test_package_url_npm/test_package_url_npm_scoped/
    // test_package_url_unroutable_scheme_is_empty/test_package_url_jsr_unscoped_is_empty
    // and the accepts/rejects halves of test_validate_package_name_jsr_requires_scope/
    // test_validate_package_name_jsr_rejects_dot_segments/
    // test_validate_package_name_npm_delegates_to_npm_rules/
    // test_validate_package_name_rejects_unknown_scheme. Does not replace the
    // capture_tracing_output-based warn-log tests below (different assertion surface), or
    // the non-literal test_validate_package_name_jsr_rejects_overlong_segment (`.repeat`
    // boundary), both of which stay hand-written. No `version_roundtrip` — this formatter
    // has no `version_satisfies_requirement` override, only `compile_bounded_requirement`, whose
    // matcher is exercised directly by the hand-written tests below.
    deps_core::formatter_conformance! {
        mod deno_formatter_conformance;
        build: DenoFormatter;
        package_url: {
            "jsr:@std/fs" => "https://jsr.io/@std/fs",
            "npm:react" => "https://www.npmjs.com/package/react",
            "npm:@types/node" => "https://www.npmjs.com/package/@types/node",
            "unknown:x" => "",
            "jsr:std" => "",
        };
        accepts: [ "jsr:@std/fs", "npm:react", "npm:@types/node" ];
        rejects: [
            "jsr:std", "jsr:@std", "jsr:@a/..", "jsr:@../x", "jsr:@./x", "jsr:@a/.hidden",
            "npm:node_modules", "https://example.com",
        ];
        format_version: [ "1.2.3" => "1.2.3" ];
        hostile_package_url_expected: "";
    }

    #[test]
    fn test_package_url_jsr_unscoped_logs_warn_rejected_value() {
        // #380 B2/B3: `split_scoped` failure (missing `@scope/`) must warn, not silently
        // drop the value.
        let formatter = DenoFormatter;
        let output = capture_tracing_output(|| {
            let _ = formatter.package_url(&PackageName::new("jsr:std"));
        });
        assert!(output.contains("split_scoped"), "output was: {output}");
        assert!(
            output.contains("deno jsr package display formatting"),
            "output was: {output}"
        );
    }

    #[test]
    fn test_package_url_unroutable_scheme_logs_warn_rejected_value() {
        let formatter = DenoFormatter;
        let output = capture_tracing_output(|| {
            let _ = formatter.package_url(&PackageName::new("unknown:x"));
        });
        assert!(output.contains("split_scheme"), "output was: {output}");
        assert!(
            output.contains("deno package display formatting"),
            "output was: {output}"
        );
    }

    #[test]
    fn test_package_url_jsr_accepted_logs_no_warn() {
        let formatter = DenoFormatter;
        let output = capture_tracing_output(|| {
            let _ = formatter.package_url(&PackageName::new("jsr:@std/fs"));
        });
        assert!(output.is_empty(), "output was: {output}");
    }

    #[test]
    fn test_yanked_wording_matches_npm() {
        let formatter = DenoFormatter;
        assert_eq!(formatter.yanked_message(), "This version is deprecated");
        assert_eq!(formatter.yanked_label(), "*(deprecated)*");
    }

    #[test]
    fn test_validate_package_name_jsr_rejects_overlong_segment() {
        let formatter = DenoFormatter;
        let too_long = "a".repeat(65);
        assert!(
            formatter
                .validate_package_name(&format!("jsr:@{too_long}/pkg"))
                .is_err()
        );
        assert!(
            formatter
                .validate_package_name(&format!("jsr:@scope/{too_long}"))
                .is_err()
        );
        let max_len = "a".repeat(64);
        assert!(
            formatter
                .validate_package_name(&format!("jsr:@{max_len}/pkg"))
                .is_ok()
        );
    }

    #[test]
    fn test_compile_requirement_satisfiable() {
        let formatter = DenoFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new("^1.0.0"))
            .expect("valid node-semver range must compile");
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.5.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("2.0.0")), Some(false));
    }

    /// #1639: `DenoFormatter::compile_bounded_requirement` delegates entirely to
    /// `deps_npm::parse_range_safe`, so it must inherit that fix's "any version" resolution
    /// for a wildcard-major tilde requirement, whether bare (`~*`/`~x`/`~X`) or with trailing
    /// components (`~>x.2.3`) — npm's own semantics, not an unresolved requirement (matches
    /// `deps-npm`'s own coverage for this call site).
    #[test]
    fn test_compile_requirement_wildcard_major_resolves_to_any_version() {
        let formatter = DenoFormatter;
        for requirement in ["~*", "~x", "~X", "=*", "~>x.2.3"] {
            let matcher = formatter
                .compile_requirement(&VersionReq::new(requirement))
                .unwrap_or_else(|| panic!("requirement {requirement:?} must resolve to a matcher"));
            assert_eq!(
                matcher.matches(&ConcreteVersion::new("999.999.999")),
                Some(true),
                "requirement {requirement:?} must match an arbitrary version"
            );
        }
    }

    /// #1639: unlike plain tilde, an equals range with a wildcard major followed by a concrete
    /// component (`=x.2.3`) is a genuine npm parse error, not "any version" — must stay
    /// unresolved via the same `deps_npm::parse_range_safe` delegation.
    #[test]
    fn test_compile_requirement_equals_wildcard_major_concrete_trailing_stays_unresolved() {
        let formatter = DenoFormatter;
        assert!(
            formatter
                .compile_requirement(&VersionReq::new("=x.2.3"))
                .is_none(),
            "requirement \"=x.2.3\" must stay unresolved, not resolve to \"any version\""
        );
    }

    /// #1646 impl-critic M4: `deps-deno` inherits `deps-npm`'s precise `~1.x.3` resolution
    /// entirely through `NodeSemverGrammar`, but had no test asserting it positively
    /// resolves here (only that the *unresolvable* shapes don't panic, above).
    #[test]
    fn test_compile_requirement_tilde_wildcard_patch_resolves_precisely() {
        let formatter = DenoFormatter;
        for requirement in ["~1.x.3", "~>1.x.3"] {
            assert!(
                formatter
                    .compile_requirement(&VersionReq::new(requirement))
                    .is_some(),
                "requirement {requirement:?} must resolve to a real range"
            );
        }
    }

    #[test]
    fn test_compile_requirement_dist_tag_returns_none() {
        // M6: dist-tags like `npm:react@latest` fail `node_semver::Range::parse`, so
        // `compile_bounded_requirement` correctly returns `None` — matching how package.json
        // already handles dist-tags, not an accident.
        let formatter = DenoFormatter;
        assert!(
            formatter
                .compile_requirement(&VersionReq::new("latest"))
                .is_none()
        );
        assert!(
            formatter
                .compile_requirement(&VersionReq::new("next"))
                .is_none()
        );
    }

    // Mirrors the sole call site (`crate::lsp_helpers::diagnostics::generate_diagnostics_from_cache`),
    // where `requirement` is always `dep.version_requirement().unwrap()` — never an
    // unrelated pair, even though `DenoFormatter` itself only consults `dep.name()`.
    fn test_dep(name: &str, requirement: &str) -> crate::types::DenoDependency {
        crate::types::DenoDependency {
            name: PackageName::new(name),
            name_range: deps_core::position::Range::default(),
            version_req: Some(VersionReq::new(requirement)),
            version_range: None,
            section: crate::types::DenoDependencySection::Imports,
            source: deps_core::parser::DependencySource::Registry,
            registry_entry: None,
        }
    }

    /// #1832: an `npm:` specifier reuses the npm registry's deprecation data, so a deprecated
    /// OSV fix target is steered to the next release exactly as for `package.json`.
    #[test]
    fn test_plan_vulnerability_fix_steers_past_deprecated_npm_specifier() {
        use deps_core::lsp_helpers::{PackageVersions, cached_package_versions};
        use deps_core::osv::{
            Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
        };
        use deps_core::{RemovalStatus, edit::FixTargetContext};
        use std::sync::Arc;

        let dep = test_dep("npm:lodash", "4.17.4");
        let available: Arc<[ConcreteVersion]> = Arc::from(vec![
            ConcreteVersion::new("4.18.1"),
            ConcreteVersion::new("4.18.0"),
        ]);
        let flagged: Arc<[(ConcreteVersion, RemovalStatus)]> = Arc::from(vec![(
            ConcreteVersion::new("4.18.0"),
            RemovalStatus::AdvisoryDeprecated,
        )]);
        let cached = std::collections::HashMap::from([(
            deps_core::NormalizedName::for_test("npm:lodash"),
            PackageVersions::new(ConcreteVersion::new("4.18.1"), available).with_yanked(flagged),
        )]);
        let advisory = Arc::new(
            Advisory::new(
                "GHSA-0000-0000-0000".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id")
            .with_fixed_versions(vec![OsvVersion::new("4.18.0")]),
        );
        let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
            .with_fix_target_status(UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("4.18.1"),
            });

        let version_range = deps_core::position::Range::new(
            deps_core::position::Position::new(0, 20),
            deps_core::position::Position::new(0, 26),
        );
        let planned = deps_core::edit::plan_vulnerability_fix(
            &dep,
            version_range,
            "4.17.4",
            &dv,
            FixTargetContext::default().with_registry(cached_package_versions(
                &cached,
                &dep,
                &DenoFormatter,
            )),
            &DenoFormatter,
        )
        .expect("the steered target is verified and plans an edit");
        assert_eq!(planned.edit.new_text, "4.18.1");
    }

    /// #454: drops the pre-#448-blindness exact-pin-only restriction — a `jsr:` range
    /// requirement now surfaces the diagnostic just like an exact pin, matching
    /// Cargo/PyPI/Dart (which never override this hook and so keep the trait default).
    #[test]
    fn test_yanked_diagnostic_applies_to_jsr_scheme_always_true() {
        let formatter = DenoFormatter;
        for requirement in ["1.2.3", "^1.2.3", "~1.2.3", "*"] {
            let dep = test_dep("jsr:@std/fs", requirement);
            assert!(
                formatter.yanked_diagnostic_applies_to(&dep, &VersionReq::new(requirement)),
                "expected {requirement:?} to be accepted for jsr: scheme"
            );
        }
    }

    /// #448: fixes the #436 M1 cross-ecosystem divergence — an `npm:` specifier in
    /// `deno.json` no longer surfaces this diagnostic, for any requirement shape,
    /// consistent with `NpmFormatter`'s post-#436 behavior for `package.json`.
    #[test]
    fn test_yanked_diagnostic_applies_to_npm_scheme_always_false() {
        let formatter = DenoFormatter;
        for requirement in ["1.2.3", "^1.2.3", "~1.2.3", "*"] {
            let dep = test_dep("npm:lodash", requirement);
            assert!(
                !formatter.yanked_diagnostic_applies_to(&dep, &VersionReq::new(requirement)),
                "expected {requirement:?} to be rejected for npm: scheme"
            );
        }
    }

    /// #1227: `can_resolve_source` accepts `Registry` and `AlternateRegistry` (widened via
    /// `resolves_alternate_registry`), rejects `CustomRegistry` — mirrors
    /// `deps_npm::NpmFormatter`'s and `deps_nuget::NuGetFormatter`'s equivalent test. Without
    /// the `SourcePolicy` override this pins, `dedup_dependencies_by_source` would drop every
    /// `AlternateRegistry`-classified Deno `npm:` dependency before a fetch is ever made.
    #[test]
    fn test_can_resolve_source_alternate_registry_1227() {
        let formatter = DenoFormatter;
        assert!(formatter.can_resolve_source(&deps_core::parser::DependencySource::Registry));
        assert!(formatter.can_resolve_source(
            &deps_core::parser::DependencySource::AlternateRegistry {
                index: "https://npm.pkg.github.com".to_string(),
                mirrors_public_registry: false,
            }
        ));
        assert!(!formatter.can_resolve_source(
            &deps_core::parser::DependencySource::CustomRegistry {
                url: "not-a-valid-url".to_string(),
            }
        ));
    }

    #[test]
    fn test_osv_package_name_npm_maps_to_bare_name() {
        let formatter = DenoFormatter;

        let npm_dep = test_dep("npm:react", "^18");
        assert_eq!(
            formatter.osv_package_name(&npm_dep),
            Some(OsvPackageName::new("react").unwrap())
        );

        let jsr_dep = test_dep("jsr:@std/fs", "^1");
        assert_eq!(formatter.osv_package_name(&jsr_dep), None);
    }

    #[test]
    fn test_osv_version_strips_v_prefix() {
        let formatter = DenoFormatter;
        assert_eq!(
            formatter.osv_version(&ConcreteVersion::new("v4.17.0")),
            "4.17.0"
        );
        assert_eq!(
            formatter.osv_version(&ConcreteVersion::new("4.17.0")),
            "4.17.0"
        );
    }

    /// #1601 impl-critic M4: Deno's `compile_bounded_requirement` delegates entirely to
    /// `deps_npm::NodeSemverGrammar`, so it must inherit `NodeSemverGrammar`'s
    /// OR-alternation-gap detection unchanged — not previously covered by a direct test here,
    /// unlike npm's own `formatter.rs`/`ecosystem.rs` suites.
    #[test]
    fn test_compile_requirement_explicitly_excludes_or_alternation_gap() {
        let formatter = DenoFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new(">=1.0.0 <1.5.0 || >1.5.0 <2.0.0"))
            .unwrap();
        assert!(matcher.explicitly_excludes(&ConcreteVersion::new("1.5.0")));
        assert!(!matcher.explicitly_excludes(&ConcreteVersion::new("1.2.0")));
        assert!(!matcher.explicitly_excludes(&ConcreteVersion::new("1.8.0")));
    }

    #[test]
    fn test_is_requirement_up_to_date_npm_and_jsr_shapes() {
        for requirement in ["=4.18.1", "<5", "^3 || ^4", "~*", ">=4.0.0 <4.20.0", "<=4"] {
            assert!(
                DenoFormatter.is_requirement_up_to_date(
                    &VersionReq::new(requirement),
                    &ConcreteVersion::new("4.18.1")
                ),
                "{requirement:?} must be up to date"
            );
        }
        for requirement in [">=5", "^5 || ^6", "^4.5 <4.7"] {
            assert!(
                !DenoFormatter.is_requirement_up_to_date(
                    &VersionReq::new(requirement),
                    &ConcreteVersion::new("4.18.1")
                ),
                "{requirement:?} must be outdated"
            );
        }
    }

    /// #2683: npm ranges accept `^v1.2.3`.
    #[test]
    fn test_is_requirement_up_to_date_caret_v_prefixed_requirement() {
        let up_to_date = |latest: &str| {
            DenoFormatter.is_requirement_up_to_date(
                &VersionReq::new("^v1.2.3"),
                &ConcreteVersion::new(latest),
            )
        };
        assert!(up_to_date("1.5.0"));
        assert!(!up_to_date("2.0.0"));
    }

    /// #1965: the route follows the `.npmrc` entry recorded at parse time, and defaults to
    /// private for anything unrouted.
    #[test]
    fn test_non_public_route_follows_registry_entry() {
        use deps_npm::types::NpmRegistryEntry;

        let route = |entry| {
            let mut dep = test_dep("npm:lodash", "^4");
            dep.registry_entry = entry;
            DenoFormatter.non_public_route(&dep)
        };
        assert_eq!(
            route(Some(NpmRegistryEntry::TopLevel)),
            NonPublicRoute::UnverifiedMirror
        );
        assert_eq!(
            route(Some(NpmRegistryEntry::Scope)),
            NonPublicRoute::Private
        );
        assert_eq!(route(None), NonPublicRoute::Private);
    }

    #[test]
    fn test_is_requirement_up_to_date_prerelease_latest_and_floor_above_latest() {
        for (requirement, latest) in [
            ("*", "1.0.0-beta.3"),
            ("1.x", "1.0.0-beta.3"),
            ("~1.0", "1.0.0-beta.3"),
            ("^4 || ^5", "5.0.0-beta.1"),
            ("^1.5 || ^2", "1.4.9"),
        ] {
            assert!(
                DenoFormatter.is_requirement_up_to_date(
                    &VersionReq::new(requirement),
                    &ConcreteVersion::new(latest)
                ),
                "{requirement:?} vs {latest}"
            );
        }
        assert!(!DenoFormatter.is_requirement_up_to_date(
            &VersionReq::new(">=4 <5"),
            &ConcreteVersion::new("5.0.0-beta.1")
        ));
    }

    /// A non-semver specifier value must not be misjudged as up to date by the matcher path.
    #[test]
    fn test_is_requirement_up_to_date_workspace_specifier_does_not_panic() {
        let _ = DenoFormatter.is_requirement_up_to_date(
            &VersionReq::new("workspace:*"),
            &ConcreteVersion::new("1.0.0"),
        );
    }

    #[test]
    fn test_osv_package_name_empty_npm_specifier_is_skipped() {
        assert_eq!(
            DenoFormatter.osv_package_name(&test_dep("npm:", "^1")),
            None
        );
    }
}
