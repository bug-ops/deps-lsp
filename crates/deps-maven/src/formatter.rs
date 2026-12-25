//! Version formatting for Maven ecosystem.

use std::ops::Bound;

use crate::types::MavenDependency;
use deps_core::edit::FixCandidates;
use deps_core::lsp_helpers::{
    BoundedVersionReq, CandidateSet, DependencyFormatter, DiagnosticMessages, DiagnosticPolicy,
    OsvNaming, PackageNaming, PackageRendering, RecognisedRequirement, RequirementMatcher,
    RequirementResolution, RewriteTarget, VersionGrammar, bare_meaning,
    format_version_replacing_by_shape, grammar_candidates, grammar_matcher,
    requirement_contains_template_placeholder,
};
use deps_core::{
    BuildVariant, ConcreteVersion, EcosystemId, InvalidPackageName, PackageName, VersionReq,
    is_safe_maven_coordinate_segment,
};

/// [`EcosystemFormatter`](deps_core::lsp_helpers::EcosystemFormatter) implementation for Maven.
pub struct MavenFormatter;

/// Unexpanded `${property}` interpolation (missing from `<properties>`), an unresolved
/// `@property@` resource-filtering placeholder (`maven-resources-plugin` filtering, or a
/// `pom.xml` generated from an archetype, e.g. `@project.version@`), or any other
/// cross-ecosystem external-templating shape — delegates fully to
/// [`requirement_contains_template_placeholder`] (#1384), the same shared predicate
/// npm/Cargo/PyPI/Dart/Deno/Go/Composer/GitLab CI's equivalent guards use (#1383's
/// generalization), which already covers `${...}`/`$(...)` (its own `$`-prefixed check)
/// alongside `@VAR@`, `%VAR%`, `{{ }}`, `{% %}`, and `<%= %>`.
fn is_unresolved(requirement: &str) -> bool {
    requirement_contains_template_placeholder(requirement)
}

/// Maven's `LATEST`/`RELEASE` metadata keywords (case-sensitive per Maven's own grammar):
/// "resolve to whatever `<latest>`/`<release>` in maven-metadata.xml currently designates".
/// That designation is a side channel [`MavenRequirement`] has no access to (the same
/// `<release>`-side-channel limitation `MavenCentralRegistry::select_latest_matching`
/// documents), so — like an unresolved `${property}` — the requirement can't be checked
/// literally against `available` and must be treated as always satisfied.
fn is_latest_keyword(requirement: &str) -> bool {
    matches!(requirement, "LATEST" | "RELEASE")
}

/// A `-SNAPSHOT` pin (e.g. `7.0.0-SNAPSHOT`) is a normal, common requirement in real dev
/// manifests, but `MavenCentralRegistry` only ever fetches the release-repo
/// `maven-metadata.xml` — which never lists snapshot versions, those live in a separate
/// snapshot repository this registry client doesn't query. `available` can therefore never
/// contain one, so — like `LATEST`/`RELEASE` and an unresolved `${property}` — it must be
/// treated as always satisfied rather than scanned.
fn is_snapshot(requirement: &str) -> bool {
    requirement.ends_with("-SNAPSHOT")
}

/// A resolved timestamped-snapshot deployment (e.g. `1.0-20260101.120000-1`) — the form a
/// `-SNAPSHOT` version takes once actually deployed to the snapshot repository, replacing
/// the `-SNAPSHOT` suffix with a `-<yyyyMMdd>.<HHmmss>-<buildNumber>` unique-version stamp.
/// Same undecidable case as [`is_snapshot`]: this registry client never queries the
/// snapshot repository, so `available` can never contain one.
fn is_timestamped_snapshot(requirement: &str) -> bool {
    let mut segments = requirement.rsplitn(3, '-');
    let Some(build_number) = segments.next() else {
        return false;
    };
    let Some(timestamp) = segments.next() else {
        return false;
    };
    if segments.next().is_none() {
        return false;
    }
    if build_number.is_empty() || !build_number.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some((date, time)) = timestamp.split_once('.') else {
        return false;
    };
    date.len() == 8
        && date.bytes().all(|b| b.is_ascii_digit())
        && time.len() == 6
        && time.bytes().all(|b| b.is_ascii_digit())
}

/// Precise Maven version/range matcher, compiled once per dependency by
/// [`MavenFormatter::compile_bounded_requirement`] — the range union (if any) is parsed once into
/// [`crate::interval::VersionRange`]s here rather than being re-parsed for every candidate
/// version scanned. Deliberately more precise than the loose `version_satisfies_requirement`
/// in two ways it does not need for its own "treat as up to date" question: it recognizes the
/// `LATEST`/`RELEASE` keywords, and its exact-match branch uses qualifier-aware
/// `compare_versions_for_range` instead of raw string equality, so `1.0` correctly matches a
/// published `1.0.0` (equal under Maven's own `ComparableVersion`) rather than reporting a
/// false WARNING.
enum MavenRequirement {
    /// Unresolved `${property}`/`@property@`, `LATEST`/`RELEASE`, or a `-SNAPSHOT` pin — see
    /// [`is_unresolved`], [`is_latest_keyword`], [`is_snapshot`].
    AlwaysSatisfied,
    /// A range/union, pre-parsed by [`crate::range::parse_range`].
    Ranges(Vec<crate::interval::VersionRange>),
    /// A bare "soft" recommended version, compared with qualifier-aware equality.
    Exact(String),
}

/// Maven's version grammar: bracket-interval ranges and qualifier-aware soft versions. Every
/// candidate is decidable: matching has no "candidate failed to parse" signal, only "range
/// failed to parse", which [`Self::compile`] rules out.
#[derive(Clone, Copy)]
struct MavenGrammar;

impl VersionGrammar for MavenGrammar {
    type Version = ConcreteVersion;
    type Compiled = MavenRequirement;

    fn parse_version(&self, version: &ConcreteVersion) -> Option<ConcreteVersion> {
        Some(version.clone())
    }

    /// `None` for a malformed range (`is_range` true but `parse_range` fails), checked first,
    /// before any other branch: without it a range that also ends in `-SNAPSHOT` or contains
    /// `${` would be misclassified as always-satisfied instead of rejected, and a typo would
    /// produce a false "unsatisfiable" verdict instead of correctly suppressing the check.
    fn compile(&self, requirement: BoundedVersionReq<'_>) -> Option<MavenRequirement> {
        let requirement = requirement.as_str();
        let ranges = if crate::range::is_range(requirement) {
            Some(crate::range::parse_range(requirement)?)
        } else {
            None
        };
        if is_unresolved(requirement)
            || is_latest_keyword(requirement)
            || is_snapshot(requirement)
            || is_timestamped_snapshot(requirement)
        {
            return Some(MavenRequirement::AlwaysSatisfied);
        }
        Some(match ranges {
            Some(ranges) => MavenRequirement::Ranges(ranges),
            None => MavenRequirement::Exact(requirement.to_owned()),
        })
    }

    fn satisfies(&self, compiled: &MavenRequirement, version: &ConcreteVersion) -> bool {
        let version = version.as_str();
        match compiled {
            MavenRequirement::AlwaysSatisfied => true,
            MavenRequirement::Ranges(ranges) => crate::range::satisfies_ranges(version, ranges),
            MavenRequirement::Exact(target) => {
                crate::version::compare_versions_for_range(version, target)
                    == std::cmp::Ordering::Equal
            }
        }
    }

    /// Maven's bracket-interval range model is not strict SemVer 2.0.0 (#299) — must not opt in.
    fn strict_prerelease_exclusion(&self, _: &MavenRequirement) -> bool {
        false
    }

    /// #1590: Maven has no literal `!=` operator, but `Ranges` can express the same kind of
    /// exclusion through a disjoint union (e.g. `[1.0,1.5),(1.5,2.0)` bans exactly `1.5.0`) —
    /// see [`crate::range::explicitly_excludes`] for the gap-detection logic.
    /// `AlwaysSatisfied`/`Exact` have no such shape to punch a hole in.
    fn explicitly_excludes(&self, compiled: &MavenRequirement, version: &ConcreteVersion) -> bool {
        match compiled {
            MavenRequirement::Ranges(ranges) => {
                crate::range::explicitly_excludes(version.as_str(), ranges)
            }
            MavenRequirement::AlwaysSatisfied | MavenRequirement::Exact(_) => false,
        }
    }
}

impl PackageNaming for MavenFormatter {
    /// Validates a Maven coordinate's `groupId:artifactId` shape and character set.
    ///
    /// Mirrors the gate `crate::registry::metadata_urls` applies before building a
    /// registry request URL ([`is_safe_maven_coordinate_segment`] on each split
    /// coordinate segment), so a coordinate rejected here would also be rejected there —
    /// letting the "Invalid package name" diagnostic (deps-core's
    /// `formatter.validate_package_name` gate) surface the accurate reason instead of the
    /// generic "Unknown package" a registry-side rejection produces (#369).
    ///
    /// An unresolved `${property}`/`@property@` groupId/artifactId (e.g. a multi-module
    /// POM's `<groupId>${project.groupId}</groupId>`, see `is_unresolved` — which, via the
    /// shared `requirement_contains_template_placeholder`, also accepts a `%VAR%`/`{{ }}`/
    /// `{% %}`/`<%= %>`-shaped groupId/artifactId defensively, though Maven's own tooling
    /// never produces those) is valid Maven, not a malformed coordinate — checked first and
    /// always accepted, the same undecidable treatment `is_unresolved` already gets in
    /// [`version_satisfies_bounded_requirement`](Self::version_satisfies_bounded_requirement) and
    /// [`compile_bounded_requirement`](Self::compile_bounded_requirement).
    ///
    /// The missing-`:` branch is defensive: `crate::parser` always builds a
    /// dependency's name as `format!("{group_id}:{artifact_id}")`, so a real coordinate
    /// reaching this method already contains exactly one `:`.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPackageName`] if `name` has no `:` separator, or if either the
    /// `groupId` or `artifactId` segment fails [`is_safe_maven_coordinate_segment`] — but
    /// never when `name` contains an unresolved `${property}`/`@property@` placeholder,
    /// which is accepted instead.
    fn validate_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        if deps_core::interpolation::package_name_is_unexpanded_template(name) {
            return Ok(());
        }
        let Some((group_id, artifact_id)) = name.split_once(':') else {
            return Err(InvalidPackageName::new(
                "coordinate must be in 'groupId:artifactId' form",
            ));
        };
        if !is_safe_maven_coordinate_segment(group_id) {
            return Err(InvalidPackageName::new(
                "groupId contains invalid characters",
            ));
        }
        if !is_safe_maven_coordinate_segment(artifact_id) {
            return Err(InvalidPackageName::new(
                "artifactId contains invalid characters",
            ));
        }
        Ok(())
    }

    fn validate_registry_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        self.validate_package_name(name)?;
        (!deps_core::interpolation::package_name_is_unexpanded_template(name))
            .ok_or_else(|| InvalidPackageName::new("coordinate holds an unresolved property"))
    }
}

impl PackageRendering for MavenFormatter {
    fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
        let version = version.as_str();
        version.to_string()
    }

    /// Delegates to the shared [`format_version_replacing_by_shape`] with [`bare_meaning`] of
    /// [`EcosystemId::Maven`] (#1602: `BareMeaning::Floor`) — Maven's bare version is a "soft"
    /// recommended version that dependency mediation may override,
    /// not an auto-following range: collapsing a bounded/union range (`[1.0,2.0)`) or a
    /// bracket-wrapped hard pin (`[1.0.0]`) to bare would silently drop its upper bound (or,
    /// for the hard pin, its exclusivity), widening what the requirement accepts instead of
    /// updating it.
    fn format_version_replacing(
        &self,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let current = current.as_str();
        format_version_replacing_by_shape(
            version,
            current,
            bare_meaning(EcosystemId::Maven),
            RewriteTarget::Floor,
            || self.format_version_for_text_edit(version),
        )
    }

    fn package_url(&self, name: &PackageName) -> String {
        crate::registry::package_url(name.as_str())
    }
}

impl RequirementResolution for MavenFormatter {
    fn build_variant(&self, text: &str) -> Option<BuildVariant> {
        crate::flavour::build_variant(text)
    }

    /// One named version, or an interval or union of intervals.
    fn recognises_bounded_requirement(&self, requirement: BoundedVersionReq<'_>) -> bool {
        let requirement = requirement.as_str().trim();
        deps_core::lsp_helpers::is_named_version(requirement)
            || deps_core::lsp_helpers::count_intervals(
                requirement,
                deps_core::lsp_helpers::VersionOperand::Named,
                deps_core::lsp_helpers::IntervalBrackets::Standard,
            )
            .is_some()
    }

    fn is_well_formed_requirement(&self, requirement: &deps_core::VersionReq) -> bool {
        deps_core::lsp_helpers::is_interval_set(requirement.as_str())
    }

    fn compare_versions(
        &self,
        a: &ConcreteVersion,
        b: &ConcreteVersion,
    ) -> Option<std::cmp::Ordering> {
        crate::version::try_compare_versions(a.as_str(), b.as_str())
    }

    /// A pre-release qualifier on the bare version, or on an interval's lower or exact bound
    /// (`[1.0-beta,)`, `[2.0-RC1]`); upper bounds never opt in.
    fn requirement_opts_into_prereleases(&self, requirement: BoundedVersionReq<'_>) -> bool {
        let requirement = requirement.as_str().trim();
        if !crate::range::is_range(requirement) {
            return crate::version::is_prerelease(requirement);
        }
        crate::range::parse_range(requirement).is_some_and(|ranges| {
            ranges.iter().any(|range| {
                matches!(
                    range.lower_edge(),
                    Bound::Included(v) | Bound::Excluded(v) if crate::version::is_prerelease(v)
                )
            })
        })
    }

    // #249 review (M4): this branch order (unresolved → range → exact) is a separate copy
    // from `compile_bounded_requirement`'s below — kept apart deliberately (see `MavenRequirement`'s
    // docs for the two precision differences), but any reordering here must be checked
    // against `compile_bounded_requirement`'s malformed-range guard placement too, since S1/S2
    // happened in `deps-gradle` from exactly this kind of drift between two copies.
    fn version_satisfies_bounded_requirement(
        &self,
        version: &ConcreteVersion,
        requirement: BoundedVersionReq<'_>,
    ) -> bool {
        let version = version.as_str();
        let requirement = requirement.as_str();
        // Unresolved ${property}/@property@ (or another shared-predicate template
        // placeholder shape) — skip comparison
        if is_unresolved(requirement) {
            return true;
        }
        if crate::range::is_range(requirement) {
            return crate::range::satisfies(version, requirement);
        }
        version == requirement
    }

    // #1370/#1384/#1391: Maven's `is_unresolved` fully delegates to the shared
    // `requirement_contains_template_placeholder` — the same detector
    // `RequirementResolution::bounded_requirement_is_placeholder`'s shared default calls — so it
    // covers `${property}`/`@property@` (the two forms Maven's own tooling actually
    // produces) plus the other four cross-ecosystem shapes (`%VAR%`, `{{ }}`, `{% %}`,
    // `<%= %>`) defensively, with no override needed here.

    /// Matches through `MavenGrammar` (see
    /// [`deps_core::lsp_helpers::RequirementResolution::compile_bounded_requirement`] for the shared "undecidable" contract).
    ///
    /// The grammar rejects a malformed range (`is_range` true but
    /// `crate::range::parse_range` fails) — checked unconditionally, first, before any other
    /// branch: without this guard ahead of the `AlwaysSatisfied` short-circuits below, a
    /// range that happens to also end in `-SNAPSHOT` or contain `${` would be misclassified
    /// as always-satisfied instead of rejected, and a fail-closed `false` on every candidate
    /// would otherwise produce a false "unsatisfiable" verdict for a typo instead of
    /// correctly suppressing the check.
    ///
    /// #249 review (M4): this is a separate branch-order copy from `version_satisfies_requirement`
    /// above — see the note on that method before reordering either one.
    fn compile_bounded_requirement(
        &self,
        requirement: BoundedVersionReq<'_>,
    ) -> Option<Box<dyn RequirementMatcher>> {
        grammar_matcher(MavenGrammar, requirement)
    }

    fn candidate_set(&self, candidates: &[ConcreteVersion]) -> Option<Box<dyn CandidateSet>> {
        Some(grammar_candidates(MavenGrammar, candidates))
    }
}

impl DiagnosticMessages for MavenFormatter {}

impl DiagnosticPolicy for MavenFormatter {}

impl OsvNaming for MavenFormatter {
    fn preferred_fix_build<'v>(
        &self,
        target: &str,
        declared: Option<&VersionReq>,
        candidates: &FixCandidates<'v>,
    ) -> Option<&'v ConcreteVersion> {
        crate::flavour::preferred_build(target, declared, candidates)
    }
}

impl DependencyFormatter for MavenFormatter {
    type Dep = MavenDependency;
}

#[cfg(test)]
mod tests {
    use deps_core::test_util::recognised;
    #[test]
    fn latest_satisfying_skips_a_candidate_and_refuses_a_property() {
        use deps_core::lsp_helpers::{LatestSatisfying, latest_satisfying};
        use deps_core::{ConcreteVersion, PackageVersions, VersionReq};

        let versions = PackageVersions::new(
            ConcreteVersion::new("2.16.0"),
            ["2.16.0", "2.15.0-rc3", "2.14.1"]
                .map(ConcreteVersion::new)
                .to_vec()
                .into(),
        )
        .with_prereleases(vec![ConcreteVersion::new("2.15.0-rc3")].into());
        let pick = |requirement: &str| {
            latest_satisfying(
                &MavenFormatter,
                &VersionReq::new(requirement),
                &versions,
                None,
            )
        };

        assert_eq!(
            pick("[2.0,2.15)"),
            LatestSatisfying::Listed(ConcreteVersion::new("2.14.1"))
        );
        assert_eq!(pick("${log4j.version}"), LatestSatisfying::Unmodellable);
    }

    use super::*;
    use deps_core::NormalizeName;
    use deps_core::VersionReq;
    use deps_core::lsp_helpers::{RequirementGate, RequirementStatus};

    const REQUIREMENTS: &[&str] = &[
        "1.0",
        "1.0.0",
        "1.0-beta",
        "[1.0]",
        "[1.0,)",
        "(1.0,)",
        "(,2.0]",
        "(,2.0)",
        "[1.0,2.0)",
        "(1.0,2.0]",
        "[1.0,1.5),(1.5,2.0)",
        "[1.0,1.5],[1.7,2.0]",
        "[1.0,2.0",
        "[2.0,1.0]",
        "[,]",
        "LATEST",
        "RELEASE",
        "1.0-SNAPSHOT",
        "[1.0,2.0)-SNAPSHOT",
        "1.0-20240101.120000-1",
        "${project.version}",
        "@project.version@",
        "[${min},${max})",
        "{{ version }}",
        "",
        "garbage",
        "1.0.0.RELEASE",
        "1.0-SP1",
        "[1.0.0-RC1,)",
    ];
    const VERSIONS: &[&str] = &[
        "0.9",
        "1.0",
        "1.0.0",
        "1.0-beta",
        "1.0.0-beta-1",
        "1.0-SNAPSHOT",
        "1.0.0.RELEASE",
        "1.0-SP1",
        "1.1",
        "1.5",
        "1.5.0",
        "1.7",
        "1.9",
        "2.0",
        "2.0-rc1",
        "2.0.1",
        "3.0",
        "garbage",
        "",
        "1.0-20240101.120000-1",
    ];

    #[test]
    fn candidate_set_agrees_with_the_matcher() {
        deps_core::test_util::assert_candidate_set_consistent(
            &MavenFormatter,
            REQUIREMENTS,
            VERSIONS,
        );
    }

    #[test]
    fn test_format_version() {
        let f = MavenFormatter;
        assert_eq!(
            f.format_version_for_text_edit(&ConcreteVersion::new("3.14.0")),
            "3.14.0"
        );
        assert_eq!(
            f.format_version_for_text_edit(&ConcreteVersion::new("1.0.0-SNAPSHOT")),
            "1.0.0-SNAPSHOT"
        );
    }

    /// #1602 repro: `<version>[20.0,30.0)</version>` must never collapse to a bare
    /// `33.7.1-jre` — that would drop the upper bound and turn a hard range into a soft
    /// recommendation with no ceiling.
    #[test]
    fn test_format_version_replacing_bounded_range_refused() {
        let f = MavenFormatter;
        assert_eq!(
            f.format_version_replacing(
                &ConcreteVersion::new("33.7.1-jre"),
                recognised(&f, "[20.0,30.0)")
            ),
            "[20.0,30.0)"
        );
    }

    /// #1602: a bracket-wrapped hard pin keeps its bracket wrap on rewrite instead of
    /// collapsing to an unbounded soft recommendation.
    #[test]
    fn test_format_version_replacing_bracket_exact_pin_preserved() {
        let f = MavenFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("2.0.0"), recognised(&f, "[1.0.0]")),
            "[2.0.0]"
        );
    }

    /// #1602: the shared conformance helper, deriving `BareMeaning` from `EcosystemId::Maven`.
    #[test]
    fn test_bare_meaning_never_widens_bounded_range() {
        deps_core::conformance::assert_bare_meaning_never_widens_bounded_range(
            &MavenFormatter,
            deps_core::EcosystemId::Maven,
            &["[20.0,30.0)", "(1.0,2.0]", "[1.0,1.5),(1.5,2.0)"],
        );
    }

    // #758: exact-value `EcosystemFormatter` conformance, replacing test_package_url,
    // test_version_satisfies, test_version_satisfies_range, test_version_satisfies_maven_property,
    // test_validate_package_name_accepts_valid_coordinate,
    // test_validate_package_name_rejects_invalid_group_id,
    // test_validate_package_name_rejects_invalid_artifact_id,
    // test_validate_package_name_rejects_missing_colon, and
    // test_validate_package_name_accepts_unresolved_property. The unresolved-`${property}`
    // acceptance (impl-critic S2: valid Maven, not a malformed coordinate) and the
    // `${property}`-requirement always-satisfied cases both fit this macro's literal lists.
    deps_core::formatter_conformance! {
        mod maven_formatter_conformance;
        build: MavenFormatter;
        package_url: {
            "org.apache.commons:commons-lang3" => "https://central.sonatype.com/artifact/org.apache.commons/commons-lang3",
        };
        accepts: [
            "org.apache.commons:commons-lang3",
            "${project.groupId}:my-module",
            "org.example:${artifact.name}",
            "@project.groupId@:my-module",
            "org.example:@artifact.name@",
        ];
        rejects: [
            "commons</artifactId><parent>:commons-lang3",
            "org.apache.commons:..",
            "org.apache.commons",
        ];
        version_roundtrip: [
            "3.14.0", "3.14.0" => true,
            "3.14.0", "3.13.0" => false,
            "3.14.0", "3.14.1" => false,
            "1.5.0", "[1.0,2.0)" => true,
            "2.0.0", "[1.0,2.0)" => false,
            "1.0.0", "[1.0.0]" => true,
            "1.0.1", "[1.0.0]" => false,
            "7.1.1", "${woodstoxVersion}" => true,
            "2.0.17", "${slf4j.version}" => true,
            "1.0.0", "${project.version}" => true,
            "1.0.0", "@project.version@" => true
        ];
    }

    // #782 gap 1: the former hand-written test_package_url_hostile_display_link_payload_is_safe
    // is now generated unconditionally by `formatter_conformance!` above
    // (`formatter_package_url_hostile_input_safe`), reachable by `cargo nextest run -p
    // deps-maven` alone, same as before.

    #[test]
    fn test_normalize_is_identity() {
        let f = MavenFormatter;
        assert_eq!(
            f.normalize_package_name(&PackageName::new("org.apache.commons:commons-lang3")),
            deps_core::NormalizedName::for_test("org.apache.commons:commons-lang3")
        );
    }

    #[test]
    fn test_requirement_status_unresolved_property() {
        let f = MavenFormatter;
        assert_eq!(
            f.requirement_status(
                &VersionReq::new("${woodstoxVersion}"),
                &ConcreteVersion::new("7.1.1")
            ),
            RequirementStatus::Unresolved
        );
        assert_eq!(
            f.requirement_status(
                &VersionReq::new("${project.version}"),
                &ConcreteVersion::new("1.0.0")
            ),
            RequirementStatus::Unresolved
        );
    }

    /// #1384: `@project.version@` (Maven's `@VAR@` resource-filtering placeholder) must be
    /// classified `Unresolved`, the same as its `${property}` counterpart above.
    #[test]
    fn test_requirement_status_unresolved_at_placeholder() {
        let f = MavenFormatter;
        assert_eq!(
            f.requirement_status(
                &VersionReq::new("@project.version@"),
                &ConcreteVersion::new("1.0.0")
            ),
            RequirementStatus::Unresolved
        );
    }

    #[test]
    fn test_requirement_status_up_to_date() {
        let f = MavenFormatter;
        assert_eq!(
            f.requirement_status(&VersionReq::new("3.14.0"), &ConcreteVersion::new("3.14.0")),
            RequirementStatus::UpToDate
        );
    }

    #[test]
    fn test_requirement_status_outdated() {
        let f = MavenFormatter;
        assert_eq!(
            f.requirement_status(&VersionReq::new("3.13.0"), &ConcreteVersion::new("3.14.0")),
            RequirementStatus::Outdated
        );
    }

    #[test]
    fn test_osv_version_to_native_round_trips_through_own_parser() {
        // Critic S2 gate: `osv_version_to_native` is identity for Maven (OSV
        // records use Maven's own version syntax verbatim), so the version
        // it hands to `format_version_for_text_edit` must itself satisfy the
        // requirement text that edit produces — proving the default hook is
        // safe for this ecosystem rather than merely assumed so.
        let f = MavenFormatter;
        let osv_version = deps_core::osv::OsvVersion::new("1.2.3");
        let native = f.osv_version_to_native(&osv_version);
        assert_eq!(native, osv_version.as_str());
        let edit_text = f.format_version_for_text_edit(&native);
        assert!(f.version_satisfies_requirement(&native, &VersionReq::new(&edit_text)));
    }

    #[test]
    fn test_compile_requirement_exact() {
        let f = MavenFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("3.14.0"))
            .expect("Maven requirement always compiles");
        assert_eq!(matcher.matches(&ConcreteVersion::new("3.14.0")), Some(true));
        assert_eq!(
            matcher.matches(&ConcreteVersion::new("3.13.0")),
            Some(false)
        );
    }

    #[test]
    fn test_compile_requirement_range() {
        let f = MavenFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("[1.0,2.0)"))
            .unwrap();
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.5.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("2.0.0")), Some(false));
    }

    #[test]
    fn test_compile_requirement_malformed_range_returns_none() {
        let f = MavenFormatter;
        assert!(
            f.compile_requirement(&VersionReq::new("[1.0,2.0"))
                .is_none()
        );
    }

    /// #1347 S1 deferral rationale: an unresolved `${property}` compiles to
    /// `MavenRequirement::AlwaysSatisfied`, which reports `Some(true)` against *any* candidate —
    /// including a vulnerability's fix target. Since #1391, the actual guard against a
    /// destructive rewrite is [`deps_core::edit::replacement_text`]'s central placeholder gate
    /// (backed by `RequirementResolution::bounded_requirement_is_placeholder`, which composes the
    /// shared generic-template detector for Maven's `${property}` form) — this
    /// `AlwaysSatisfied` classification now only feeds `bounded_requirement_already_resolves_to`'s
    /// secondary no-op check, not the sole line of defense `deps-cli`'s
    /// `requirement_already_admits_fix` originally relied on.
    #[test]
    fn test_compile_requirement_unresolved_property_always_satisfied() {
        let f = MavenFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("${undefined.property}"))
            .expect("an unresolved property must be decidable (always-satisfied), not undecidable");
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.2.0")), Some(true));
        assert_eq!(
            matcher.matches(&ConcreteVersion::new("99.99.99")),
            Some(true)
        );
    }

    /// #1384: an unresolved `@property@` resource-filtering placeholder must compile to
    /// `AlwaysSatisfied`, exactly like `${property}` above.
    #[test]
    fn test_compile_requirement_at_placeholder_always_satisfied() {
        let f = MavenFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("@project.version@"))
            .expect("an unresolved @property@ placeholder must be decidable (always-satisfied)");
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.2.0")), Some(true));
        assert_eq!(
            matcher.matches(&ConcreteVersion::new("99.99.99")),
            Some(true)
        );
    }

    /// M2: `<version>1.0</version>` and a published `1.0.0` are equal under Maven's own
    /// `ComparableVersion` (trailing zero segments don't matter) — the exact-match branch
    /// must not fall back to raw string equality and report a false WARNING.
    #[test]
    fn test_compile_requirement_trailing_zero_segments_are_equal() {
        let f = MavenFormatter;
        let matcher = f.compile_requirement(&VersionReq::new("1.0")).unwrap();
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.0.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.1.0")), Some(false));
    }

    /// M2: `LATEST`/`RELEASE` resolve against maven-metadata.xml's `<latest>`/`<release>`
    /// elements, a side channel this matcher has no access to — must be treated as always
    /// satisfied, like an unresolved property, not compared literally against `available`.
    #[test]
    fn test_compile_requirement_latest_keyword_always_satisfied() {
        let f = MavenFormatter;
        let matcher = f.compile_requirement(&VersionReq::new("LATEST")).unwrap();
        assert_eq!(matcher.matches(&ConcreteVersion::new("3.14.0")), Some(true));

        let matcher = f.compile_requirement(&VersionReq::new("RELEASE")).unwrap();
        assert_eq!(matcher.matches(&ConcreteVersion::new("3.14.0")), Some(true));
    }

    /// S6: a `-SNAPSHOT` pin resolves against the snapshot repository, which this registry
    /// never queries — release-repo metadata never lists snapshot versions, so this must be
    /// treated as always satisfied rather than reported unsatisfiable.
    #[test]
    fn test_compile_requirement_snapshot_always_satisfied() {
        let f = MavenFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("7.0.0-SNAPSHOT"))
            .unwrap();
        assert_eq!(matcher.matches(&ConcreteVersion::new("6.9.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("7.0.0")), Some(true));
    }

    /// #249 review regression: a malformed range that also happens to end in `-SNAPSHOT` or
    /// contain `${` must still be rejected (`None`), not misclassified as always-satisfied by
    /// checking the `AlwaysSatisfied` short-circuits before the malformed-range guard.
    #[test]
    fn test_compile_requirement_malformed_range_rejected_even_with_snapshot_or_property_suffix() {
        let f = MavenFormatter;
        assert!(
            f.compile_requirement(&VersionReq::new("[1.0,2.0-SNAPSHOT"))
                .is_none()
        );
        assert!(
            f.compile_requirement(&VersionReq::new("[1.0,${max}"))
                .is_none()
        );
        assert!(
            f.compile_requirement(&VersionReq::new("[1.0,@max@"))
                .is_none()
        );
    }

    /// A resolved timestamped-snapshot deployment (the form `-SNAPSHOT` takes once
    /// actually published to the snapshot repository) is subject to the same
    /// never-queried-repository limitation as the plain `-SNAPSHOT` pin above.
    #[test]
    fn test_compile_requirement_timestamped_snapshot_always_satisfied() {
        let f = MavenFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("1.0-20260101.120000-1"))
            .unwrap();
        assert_eq!(matcher.matches(&ConcreteVersion::new("6.9.0")), Some(true));

        // A version with a trailing numeric qualifier that merely looks similar but isn't
        // a `yyyyMMdd.HHmmss-N` stamp must still be compared normally.
        let matcher = f.compile_requirement(&VersionReq::new("1.0-1-2")).unwrap();
        assert_eq!(
            matcher.matches(&ConcreteVersion::new("1.0-1-2")),
            Some(true)
        );
        assert_eq!(
            matcher.matches(&ConcreteVersion::new("1.0-1-3")),
            Some(false)
        );
    }

    /// #1353: an unresolved `${property}` must be classified as unresolved directly (not
    /// just observed as a side effect of `requirement_status`) — the same predicate
    /// `requirement_status`, `requirement_is_unsatisfiable`, and `format_version_replacing`
    /// all key off. Mirrors `deps-nuget`'s equivalent `$(...)`-property test.
    #[test]
    fn test_requirement_is_unresolved_property_placeholder() {
        let f = MavenFormatter;
        assert!(f.requirement_is_unresolved(&VersionReq::new("${ver}")));
        assert!(f.requirement_is_unresolved(&VersionReq::new("${project.version}")));
    }

    /// #1384: `@project.version@` (and other `@property@`-shaped tokens) must be classified
    /// unresolved by both `requirement_is_unresolved` and the central `requirement_is_placeholder`
    /// gate, exactly like `${property}` above.
    #[test]
    fn test_requirement_is_unresolved_at_placeholder() {
        let f = MavenFormatter;
        assert!(f.requirement_is_unresolved(&VersionReq::new("@project.version@")));
        assert!(f.requirement_is_unresolved(&VersionReq::new("@maven.build.timestamp@")));
        assert!(f.requirement_is_placeholder(&VersionReq::new("@project.version@")));
    }

    /// #1384: `is_unresolved` now delegates fully to
    /// `requirement_contains_template_placeholder`, so Maven also inherits guard coverage
    /// for the shared predicate's other external-templating shapes — `%VAR%`, `{{ VAR }}`,
    /// `{% ... %}`, `<%= VAR %>` — even though `pom.xml` itself never produces these
    /// (`@property@`/`${property}` are the only forms Maven's own tooling emits). Defense in
    /// depth: a `pom.xml` mangled by an unrelated external templating step before this crate
    /// ever sees it must still be refused a destructive rewrite.
    #[test]
    fn test_requirement_is_unresolved_other_template_placeholder_forms() {
        let f = MavenFormatter;
        assert!(f.requirement_is_unresolved(&VersionReq::new("%VERSION%")));
        assert!(f.requirement_is_unresolved(&VersionReq::new("{{ version }}")));
        assert!(f.requirement_is_unresolved(&VersionReq::new("{% version %}")));
        assert!(f.requirement_is_unresolved(&VersionReq::new("<%= version %>")));
    }

    /// #1353 counterpart: an ordinary requirement must never be misclassified as unresolved.
    #[test]
    fn test_requirement_is_unresolved_false_for_ordinary_requirements() {
        let f = MavenFormatter;
        assert!(!f.requirement_is_unresolved(&VersionReq::new("3.14.0")));
        assert!(!f.requirement_is_unresolved(&VersionReq::new("[1.0,2.0)")));
    }

    /// A minimal [`crate::types::MavenDependency`] for probing
    /// [`deps_core::edit::replacement_text`] directly — its identity is irrelevant to the
    /// placeholder gate, which checks `current`/`version_literal()` only.
    fn placeholder_probe_dependency() -> crate::types::MavenDependency {
        crate::types::MavenDependency {
            group_id: "com.example".into(),
            artifact_id: "probe".into(),
            name: PackageName::new("com.example:probe"),
            name_range: deps_core::position::Range::default(),
            version_req: None,
            version_range: None,
            scope: crate::types::MavenScope::default(),
            source: deps_core::parser::DependencySource::Registry,
            indirect_version: None,
        }
    }

    /// #1353/#1391: `deps_core::edit::replacement_text` — the sole production rewrite path —
    /// must leave an unresolved `${property}` unrewritten rather than substituting the
    /// fix/latest version — mirrors `deps-nuget`'s `$(...)`-property equivalent
    /// (#1347/#1352). This is what actually closes the gap the default
    /// `bounded_requirement_already_resolves_to`/`compile_bounded_requirement` pairing misses for a
    /// requirement that is *both* unresolved and an undecidable malformed range (see the
    /// malformed-range test below) — `compile_bounded_requirement` returns `None` for that shape,
    /// not `MavenRequirement::AlwaysSatisfied`, making the pairing inert.
    #[test]
    fn test_replacement_text_unresolved_property_is_none() {
        use deps_core::edit::replacement_text;

        let f = MavenFormatter;
        let dep = placeholder_probe_dependency();
        assert_eq!(
            replacement_text(&f, &dep, &ConcreteVersion::new("1.2.0"), "${ver}"),
            None
        );
    }

    /// #1384: the same guarantee must hold for an unresolved `@property@`
    /// resource-filtering placeholder — this is the exact reproduction from issue #1384,
    /// where a real (non-dry-run) `deps-cli update` rewrote `@project.version@` to a
    /// literal fix version.
    #[test]
    fn test_replacement_text_at_placeholder_is_none() {
        use deps_core::edit::replacement_text;

        let f = MavenFormatter;
        let dep = placeholder_probe_dependency();
        assert_eq!(
            replacement_text(
                &f,
                &dep,
                &ConcreteVersion::new("1.2.0"),
                "@project.version@"
            ),
            None
        );
    }

    /// #1353 S1: `[1.0,${hi}` is classified unresolved (`is_unresolved` delegates to
    /// `requirement_contains_template_placeholder`, which detects the embedded `${hi}`), but
    /// it is *also* a malformed range — `is_range` is true and `crate::range::parse_range`
    /// fails on it, so `compile_bounded_requirement`'s malformed-range guard returns `None` (not
    /// `MavenRequirement::AlwaysSatisfied`), making the default `bounded_requirement_already_resolves_to`
    /// inert. `RequirementResolution::bounded_requirement_is_placeholder`'s direct `is_unresolved`
    /// check — consulted by `deps_core::edit::replacement_text` before ever calling into the
    /// formatter's rewrite logic — is what actually closes this gap.
    #[test]
    fn test_replacement_text_unresolved_malformed_range_is_none() {
        use deps_core::edit::replacement_text;

        let f = MavenFormatter;
        let dep = placeholder_probe_dependency();
        assert!(
            f.compile_requirement(&VersionReq::new("[1.0,${hi}"))
                .is_none(),
            "expected the malformed range to be undecidable"
        );
        assert_eq!(
            replacement_text(&f, &dep, &ConcreteVersion::new("1.2.0"), "[1.0,${hi}"),
            None
        );
    }

    /// #1384 counterpart to the test above: the same malformed-range-with-embedded-placeholder
    /// gap, for the `@property@` grammar instead of `${property}`.
    #[test]
    fn test_replacement_text_unresolved_malformed_range_at_placeholder_is_none() {
        use deps_core::edit::replacement_text;

        let f = MavenFormatter;
        let dep = placeholder_probe_dependency();
        assert!(
            f.compile_requirement(&VersionReq::new("[1.0,@hi@"))
                .is_none(),
            "expected the malformed range to be undecidable"
        );
        assert_eq!(
            replacement_text(&f, &dep, &ConcreteVersion::new("1.2.0"), "[1.0,@hi@"),
            None
        );
    }

    /// Positive control for the two tests above: a resolved, well-formed requirement must
    /// still be rewritten — the guard must not over-broadly suppress legitimate fixes.
    #[test]
    fn test_format_version_replacing_resolved_requirement_still_rewritten() {
        let f = MavenFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("1.2.0"), recognised(&f, "1.0.0")),
            "1.2.0"
        );
    }

    fn vuln_fix_dv(fixed_version: &str) -> deps_core::osv::DependencyVulnerabilities {
        use deps_core::osv::{
            Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
        };
        use std::sync::Arc;

        let advisory = Arc::new(
            Advisory::new(
                "GHSA-0000-0000-0000".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id")
            .with_fixed_versions(vec![OsvVersion::new(fixed_version)]),
        );
        DependencyVulnerabilities::new(Capped::new(vec![advisory], 1)).with_fix_target_status(
            UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new(fixed_version),
            },
        )
    }

    /// Positive control for the placeholder cases the `unresolved_requirement_conformance!`
    /// macro invocation in `ecosystem.rs` covers (#1353/#1370/#1372: `${property}` and
    /// `[1.0,${hi}` must never be rewritten by `plan_vulnerability_fix`) — a resolved,
    /// well-formed requirement on the same dependency shape must still be rewritten.
    #[test]
    fn test_plan_vulnerability_fix_resolved_requirement_still_returns_planned_edit() {
        use crate::types::{MavenDependency, MavenScope};
        use deps_core::edit::{FixTargetContext, plan_vulnerability_fix};
        use deps_core::parser::DependencySource;
        use deps_core::position::{Position, Range};

        let version_range = Range::new(Position::new(0, 20), Position::new(0, 26));
        let dep = MavenDependency {
            group_id: "com.example".into(),
            artifact_id: "some-lib".into(),
            name: PackageName::new("com.example:some-lib"),
            name_range: Range::default(),
            version_req: Some(VersionReq::new("1.0.0")),
            version_range: Some(version_range),
            scope: MavenScope::Compile,
            source: DependencySource::Registry,
            indirect_version: None,
        };

        let dv = vuln_fix_dv("1.2.0");
        let planned = plan_vulnerability_fix(
            &dep,
            version_range,
            "1.0.0",
            &dv,
            FixTargetContext::default(),
            &MavenFormatter,
        )
        .expect("a resolved requirement must still be rewritten to the fix version");
        assert_eq!(planned.edit.new_text, "1.2.0");
    }

    #[test]
    fn test_requirement_opts_into_prereleases_lower_and_exact_bounds_only() {
        let opts = |req: &str| {
            MavenFormatter.requirement_opts_into_prereleases(
                BoundedVersionReq::new(&deps_core::VersionReq::new(req)).unwrap(),
            )
        };
        for opted in ["[1.0-beta,)", "[2.0-RC1]", "(1.0-alpha-1,2.0)", "1.0-beta"] {
            assert!(opts(opted), "{opted} should opt in");
        }
        for stable in ["[1.0,2.0)", "[1.0,2.0-beta)", "(,2.0-RC1]", "1.0"] {
            assert!(!opts(stable), "{stable} should not opt in");
        }
    }
}

#[cfg(test)]
mod registry_identity_tests {
    use super::*;

    #[test]
    fn a_manifest_only_shape_is_not_a_registry_identity() {
        for name in ["${project.groupId}:core", "@group@:core"] {
            assert!(MavenFormatter.validate_package_name(name).is_ok(), "{name}");
            assert!(
                MavenFormatter.validate_registry_package_name(name).is_err(),
                "{name}"
            );
        }
    }
}
