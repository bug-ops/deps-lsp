//! Version formatting for Gradle ecosystem.

use crate::types::GradleDependency;
use deps_core::edit::FixCandidates;
use deps_core::lsp_helpers::{
    BoundedVersionReq, CandidateSet, DependencyFormatter, DiagnosticMessages, DiagnosticPolicy,
    OsvNaming, PackageNaming, PackageRendering, RecognisedRequirement, RequirementMatcher,
    RequirementResolution, RewriteTarget, SourcePolicy, VersionGrammar, bare_meaning,
    format_version_replacing_by_shape, grammar_candidates, grammar_matcher,
    requirement_contains_template_placeholder,
};
use deps_core::{
    BuildVariant, ConcreteVersion, EcosystemId, InvalidPackageName, PackageName, VersionReq,
    is_safe_maven_coordinate_segment,
};

/// [`EcosystemFormatter`](deps_core::lsp_helpers::EcosystemFormatter) implementation for Gradle.
pub struct GradleFormatter;

/// Unresolved Gradle variable reference (`$var`, `${var}`), or an explicit empty
/// version-catalog entry (`[versions] foo = ""`) that a `version.ref` could point at.
fn is_unresolved(requirement: &str) -> bool {
    requirement.is_empty() || requirement.contains('$')
}

/// `requirement_is_placeholder`'s composed predicate: the shared generic-template detector
/// OR'd with Gradle's own `$`/empty check (#1391). `is_unresolved` alone is a superset of the
/// shared detector's `$IDENT`/`${IDENT}` forms, but misses the brace/percent/angle forms
/// (`{{ v }}`, `%V%`, `<%= v %>`, `@V@`) a `libs.versions.toml` value copy-pasted from another
/// ecosystem's templating could still carry.
fn is_placeholder(requirement: &str) -> bool {
    requirement_contains_template_placeholder(requirement) || is_unresolved(requirement)
}

/// Strips Gradle's rich-version strict/preferred shorthand
/// (`{strictlyVersion}!!{preferredVersion}`, e.g. the degenerate suffix form `1.2.3!!`
/// or the full infix form `[1.7,1.8[!!1.7.25`), returning only the `strictlyVersion`
/// half. Per Gradle's rich-version semantics, `strictly` is the hard constraint and
/// `preferred` is only a soft conflict-resolution tiebreak among versions that already
/// satisfy it — a version inside the strict range/pin satisfies the requirement
/// regardless of whether it matches the preferred pointer, so every "does this version
/// satisfy the requirement" comparison in [`gradle_version_matches`] and
/// [`GradleFormatter::compile_bounded_requirement`] must operate on the `strictlyVersion`
/// constraint alone, never the preference. `requirement` is `trim_end`ed before the
/// marker check, so a caller's trailing spaces don't reach the matcher.
fn strip_strict_marker(requirement: &str) -> &str {
    requirement
        .trim_end()
        .split_once("!!")
        .map_or(requirement, |(strictly, _)| strictly.trim_end())
}

/// A `-SNAPSHOT` pin (e.g. `7.0.0-SNAPSHOT`) resolves against Maven Central's snapshot
/// repository, which `deps-maven`'s `MavenCentralRegistry` (reused for Gradle resolution)
/// never queries — release-repo `maven-metadata.xml` never lists snapshot versions, so
/// `available` can never contain one. Treated as always satisfied, like an unresolved
/// variable or `latest.*`.
fn is_snapshot(requirement: &str) -> bool {
    requirement.ends_with("-SNAPSHOT")
}

/// Decides whether `version` satisfies a Gradle `requirement` — shared by
/// `version_satisfies_requirement` and [`GradleFormatter::compile_bounded_requirement`]'s matcher,
/// since Gradle has no separate "loose" vs. "precise" comparator to distinguish (mirrors
/// `deps-maven`'s formatter, which shares the same shape for the same reason).
///
/// #249 review (M4, root cause of S1): this function's branch order is a separate copy from
/// `compile_bounded_requirement`'s below — the malformed-range guard that function adds ahead of its
/// own copy of this order has no equivalent here (this function has none; a malformed range
/// simply falls through to `crate::range::satisfies`'s fail-closed `false`, which is correct
/// for the "loose satisfies" question this function answers). Reordering the branches here
/// must be checked against `compile_bounded_requirement`'s branch order and guard placement too.
fn gradle_version_matches(version: &str, requirement: &str) -> bool {
    // Checked on the raw string before stripping `!!`: an unresolved variable can appear in the
    // strictlyVersion half (e.g. `${r}!!1.7.25`), and stripping first would discard the `$`.
    // Deliberate, harmless asymmetry with `compile_bounded_requirement`, which has no equivalent
    // raw-string check and relies on the post-strip check below instead: this makes the loose
    // matcher over-permissive (never under-permissive) when the *preferred* half alone is
    // unresolved, which never produces a false "outdated" badge — don't remove this without
    // re-checking C3's post-strip coverage still holds.
    if is_unresolved(requirement) {
        return true;
    }
    let requirement = strip_strict_marker(requirement);
    // Re-checked post-strip for the degenerate bare "!!" requirement, whose strictlyVersion half
    // is empty but whose raw string isn't.
    if is_unresolved(requirement) {
        return true;
    }
    if requirement == "latest" || requirement.starts_with("latest.") {
        return true;
    }
    if is_snapshot(requirement) {
        return true;
    }
    if let Some(prefix) = requirement.strip_suffix('+') {
        return version == prefix.trim_end_matches('.') || version.starts_with(prefix);
    }
    // `]` is included alongside `[`/`(` because Gradle's reversed-bracket exclusive
    // notation (`]1.2,1.5]`) is a leading delimiter in its own right, not just a
    // trailing one.
    if requirement.starts_with(['[', '(', ']']) {
        return crate::range::satisfies(version, requirement);
    }
    version == requirement
}

/// Precise Gradle version/range matcher, compiled once per dependency by
/// [`GradleFormatter::compile_bounded_requirement`] — a bracket-interval range is parsed once into a
/// [`deps_maven::interval::VersionRange`] here rather than being re-parsed for every
/// candidate version scanned. `requirement_is_unsatisfiable` already gates on
/// `requirement_is_unresolved` before calling `compile_bounded_requirement`, so the unresolved and
/// `latest.*` short-circuits are unreachable from that caller in practice; they stay so this
/// matcher is correct if used standalone.
enum GradleRequirement {
    /// Unresolved `$var`/`${var}`, `latest`/`latest.*`, or a `-SNAPSHOT` pin.
    AlwaysSatisfied,
    /// A dynamic `1.0.+` prefix — the text before the trailing `+`.
    DynamicPrefix(String),
    /// A bracket-interval range, pre-parsed by [`crate::range::parse_range`].
    Range(deps_maven::interval::VersionRange),
    /// A bare exact version.
    Exact(String),
}

/// Gradle's version grammar: bracket intervals, dynamic `1.0.+` prefixes and exact versions.
/// Every candidate is decidable: matching has no "candidate failed to parse" signal, only "range
/// failed to parse", which [`Self::compile`] rules out.
#[derive(Clone, Copy)]
struct GradleGrammar;

impl VersionGrammar for GradleGrammar {
    type Version = ConcreteVersion;
    type Compiled = GradleRequirement;

    fn parse_version(&self, version: &ConcreteVersion) -> Option<ConcreteVersion> {
        Some(version.clone())
    }

    /// `None` for a malformed range (leading `[`/`(`/`]` but `parse_range` fails), checked
    /// first, before any other branch: without it a malformed bracket range that also ends in
    /// `+` (e.g. `"[1.0,2.0]+"`) would be misclassified as a dynamic prefix, which decides
    /// `false` for every real candidate, instead of correctly suppressing the check.
    ///
    /// The `!!` strictly-version marker is stripped once here, so every branch operates on the
    /// strictlyVersion spelling and `Exact` never compares against a target that still includes
    /// `!!`.
    fn compile(&self, requirement: BoundedVersionReq<'_>) -> Option<GradleRequirement> {
        let requirement = strip_strict_marker(requirement.as_str());
        let is_bracketed = requirement.starts_with(['[', '(', ']']);
        let range = if is_bracketed {
            Some(crate::range::parse_range(requirement)?)
        } else {
            None
        };
        if is_placeholder(requirement)
            || requirement == "latest"
            || requirement.starts_with("latest.")
            || is_snapshot(requirement)
        {
            return Some(GradleRequirement::AlwaysSatisfied);
        }
        if let Some(prefix) = requirement.strip_suffix('+') {
            return Some(GradleRequirement::DynamicPrefix(prefix.to_string()));
        }
        // `]` is a leading delimiter in its own right (Gradle's reversed-bracket exclusive
        // notation, `]1.2,1.5]`), not just a trailing one.
        Some(match range {
            Some(range) => GradleRequirement::Range(range),
            None => GradleRequirement::Exact(requirement.to_owned()),
        })
    }

    fn satisfies(&self, compiled: &GradleRequirement, version: &ConcreteVersion) -> bool {
        let version = version.as_str();
        match compiled {
            GradleRequirement::AlwaysSatisfied => true,
            GradleRequirement::DynamicPrefix(prefix) => {
                version == prefix.trim_end_matches('.') || version.starts_with(prefix.as_str())
            }
            GradleRequirement::Range(range) => deps_maven::interval::contains(version, range),
            GradleRequirement::Exact(target) => version == target,
        }
    }

    /// Gradle's bracket-interval/dynamic range model is not strict SemVer 2.0.0 (#299) — must
    /// not opt in.
    fn strict_prerelease_exclusion(&self, _: &GradleRequirement) -> bool {
        false
    }
}

impl PackageNaming for GradleFormatter {
    /// Validates a Gradle coordinate's `group:artifact` shape and character set.
    ///
    /// Gradle resolves through `deps_maven::MavenCentralRegistry` and shares Maven's
    /// `groupId:artifactId` coordinate shape (see `deps-gradle/src/ecosystem.rs`), so this
    /// mirrors [`deps_maven`]'s `MavenFormatter::validate_package_name` exactly, reusing
    /// [`is_safe_maven_coordinate_segment`] rather than duplicating it — letting the
    /// "Invalid package name" diagnostic surface the accurate reason instead of the
    /// generic "Unknown package" a registry-side rejection produces (#375).
    ///
    /// Unlike Maven's `${property}`-specific `is_unresolved`, this uses Gradle's own
    /// `is_unresolved`, which also short-circuits on an unresolved `$var`/`${var}`
    /// reference or Gradle-catalog-alias placeholder — valid Gradle syntax, not a
    /// malformed coordinate.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPackageName`] if `name` has no `:` separator, or if either the
    /// `group` or `artifact` segment fails [`is_safe_maven_coordinate_segment`] — but
    /// never when `name` is unresolved per `is_unresolved`, which is accepted instead.
    fn validate_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        if is_unresolved(name) {
            return Ok(());
        }
        let Some((group_id, artifact_id)) = name.split_once(':') else {
            return Err(InvalidPackageName::new(
                "coordinate must be in 'group:artifact' form",
            ));
        };
        if !is_safe_maven_coordinate_segment(group_id) {
            return Err(InvalidPackageName::new("group contains invalid characters"));
        }
        if !is_safe_maven_coordinate_segment(artifact_id) {
            return Err(InvalidPackageName::new(
                "artifact contains invalid characters",
            ));
        }
        Ok(())
    }

    fn validate_registry_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        self.validate_package_name(name)?;
        (!is_placeholder(name))
            .ok_or_else(|| InvalidPackageName::new("coordinate holds an unresolved value"))
    }
}

impl PackageRendering for GradleFormatter {
    fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
        let version = version.as_str();
        version.to_string()
    }

    /// Preserves Gradle's rich-version strict/preferred shorthand
    /// (`{strictlyVersion}!!{preferredVersion}`) when `current` carries it — a bare
    /// `format_version_for_text_edit` replacement would otherwise silently downgrade
    /// a strict constraint to a normal one.
    ///
    /// Only the degenerate suffix form (`1.2.3!!`, no `preferredVersion`) is
    /// rewritten, since the strict pin itself is what "update version" means to bump
    /// there and there is nothing else in the requirement to preserve — but the
    /// `strictlyVersion` half itself is rewritten through the same shape-based
    /// [`format_version_replacing_by_shape`]/[`bare_meaning`] logic as the no-marker
    /// case below (#1602 follow-up: `[1.0,2.0)!!` was previously rewritten to
    /// `{version}!!` unconditionally, dropping the strict range's own upper bound —
    /// the exact widening bug class this whole method exists to prevent, just on
    /// this sibling branch of the same `match`). The full infix form (`[1.7,1.8[!!1.7.25`) is left unchanged rather
    /// than rewriting the `preferredVersion` half: since Gradle's strict constraint
    /// always wins conflict resolution, bumping the preference to a version outside
    /// the hand-written strict range (a likely outcome for "update to latest") would
    /// silently write a no-op edit that *looks* like an update but changes nothing —
    /// worse than the original silently-dropped-marker bug, since the manifest now
    /// reads as though it were updated. There is no single rewrite that is safe in
    /// general without inspecting the strict range's bounds, which is out of scope
    /// here. `current` is `trim`med before the marker check for the same
    /// reason as `strip_strict_marker` above. A no-op
    /// return here is safely excluded from `deps-core`'s `collect_update_all_edits`
    /// ("Update N outdated dependencies" lens) by its own no-op guard.
    ///
    /// Since #1391, placeholder/unresolved-variable safety is enforced upstream by
    /// [`deps_core::edit::replacement_text`] (the sole production caller), gated on
    /// [`RequirementResolution::bounded_requirement_is_placeholder`] — this method itself no longer
    /// needs to guard against `current` being unresolved.
    ///
    /// Once the strict-marker cases above are ruled out, delegates to the shared
    /// [`format_version_replacing_by_shape`] with [`bare_meaning`] of [`EcosystemId::Gradle`]
    /// (#1602: `BareMeaning::Floor`) — Gradle's bare version is a `require` constraint that
    /// conflict resolution may still upgrade, not an auto-following range: collapsing a
    /// bounded/bracket-interval range (`[1.0,2.0)`), a dynamic-version marker (`1.0.+`), or a
    /// bracket-wrapped exact pin (`[1.0.0]`) to bare would silently drop its upper bound,
    /// widening what the requirement accepts instead of updating it.
    fn format_version_replacing(
        &self,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let current = current.as_str();
        let trimmed = current.trim();
        match trimmed.split_once("!!") {
            Some((strict, "")) => format!(
                "{}!!",
                format_version_replacing_by_shape(
                    version,
                    strict,
                    bare_meaning(EcosystemId::Gradle),
                    RewriteTarget::Floor,
                    || self.format_version_for_text_edit(version),
                )
            ),
            Some(_) => trimmed.to_string(),
            None => format_version_replacing_by_shape(
                version,
                current,
                bare_meaning(EcosystemId::Gradle),
                RewriteTarget::Floor,
                || self.format_version_for_text_edit(version),
            ),
        }
    }

    fn package_url(&self, name: &PackageName) -> String {
        deps_maven::registry::package_url(name.as_str())
    }
}

impl RequirementResolution for GradleFormatter {
    /// Gradle resolves Maven artifacts, so it names their builds as Maven does.
    fn build_variant(&self, text: &str) -> Option<BuildVariant> {
        deps_maven::MavenFormatter.build_variant(text)
    }

    /// As Maven, with reversed brackets and exactly the status markers `latest.integration`,
    /// `latest.milestone` and `latest.release`; in the `{strictly}!!{prefer}` shorthand each
    /// written part is judged on its own.
    fn recognises_bounded_requirement(&self, requirement: BoundedVersionReq<'_>) -> bool {
        let part = |text: &str| {
            matches!(
                text,
                "latest.integration" | "latest.milestone" | "latest.release"
            ) || deps_core::lsp_helpers::is_named_version(text)
                || deps_core::lsp_helpers::count_intervals(
                    text,
                    deps_core::lsp_helpers::VersionOperand::Named,
                    deps_core::lsp_helpers::IntervalBrackets::Reversible,
                )
                .is_some()
        };
        let requirement = requirement.as_str().trim();
        match requirement.split_once("!!") {
            Some((strict, prefer)) => {
                let parts = [strict.trim(), prefer.trim()];
                parts.iter().any(|text| !text.is_empty())
                    && parts.iter().all(|text| text.is_empty() || part(text))
            }
            None => part(requirement),
        }
    }

    fn is_well_formed_requirement(&self, requirement: &deps_core::VersionReq) -> bool {
        deps_core::lsp_helpers::is_interval_set(strip_strict_marker(requirement.as_str()))
    }

    fn compare_versions(
        &self,
        a: &ConcreteVersion,
        b: &ConcreteVersion,
    ) -> Option<std::cmp::Ordering> {
        crate::version::try_compare_versions(a.as_str(), b.as_str())
    }

    fn version_satisfies_bounded_requirement(
        &self,
        version: &ConcreteVersion,
        requirement: BoundedVersionReq<'_>,
    ) -> bool {
        gradle_version_matches(version.as_str(), requirement.as_str())
    }

    /// #1370: Gradle has no separate "concrete but undecidable ref" case
    /// [`Self::bounded_requirement_is_unresolved`] would need to stay broader than this — an
    /// unresolved `$var`/`${var}` reference is the only unresolved shape Gradle has, so both
    /// predicates key off the same composed `is_placeholder` detector (#1391: `shared ||
    /// native`, never native-only — see [`RequirementResolution::bounded_requirement_is_placeholder`]'s
    /// trait doc).
    fn bounded_requirement_is_placeholder(&self, requirement: BoundedVersionReq<'_>) -> bool {
        is_placeholder(requirement.as_str())
    }

    /// Matches through `GradleGrammar` (see
    /// [`deps_core::lsp_helpers::RequirementResolution::compile_bounded_requirement`] for the shared "undecidable" contract).
    ///
    /// The grammar rejects a malformed range (leading `[`/`(`/`]` but
    /// `crate::range::parse_range` fails) — checked unconditionally, first, before any
    /// other branch: without this guard ahead of the `AlwaysSatisfied`/dynamic-prefix
    /// short-circuits, a malformed bracket range that also happens to end in `+`
    /// (e.g. `"[1.0,2.0]+"`) would be misclassified as a dynamic prefix — which decides
    /// `Some(false)` for every real candidate — instead of correctly suppressing the check.
    ///
    /// #249 review (M4): this is a separate branch-order copy from `gradle_version_matches`
    /// above — see the note on that function before reordering either one.
    fn compile_bounded_requirement(
        &self,
        requirement: BoundedVersionReq<'_>,
    ) -> Option<Box<dyn RequirementMatcher>> {
        grammar_matcher(GradleGrammar, requirement)
    }

    fn candidate_set(&self, candidates: &[ConcreteVersion]) -> Option<Box<dyn CandidateSet>> {
        Some(grammar_candidates(GradleGrammar, candidates))
    }
}

impl DiagnosticMessages for GradleFormatter {}

impl DiagnosticPolicy for GradleFormatter {}

impl SourcePolicy for GradleFormatter {
    /// The operator's mirror (#2669) is the only alternate source a Gradle dependency gets.
    fn resolves_alternate_registry(&self) -> bool {
        true
    }
}

impl OsvNaming for GradleFormatter {
    /// Gradle resolves Maven artifacts, so it picks their builds as Maven does.
    fn preferred_fix_build<'v>(
        &self,
        target: &str,
        declared: Option<&VersionReq>,
        candidates: &FixCandidates<'v>,
    ) -> Option<&'v ConcreteVersion> {
        deps_maven::MavenFormatter.preferred_fix_build(target, declared, candidates)
    }
}

impl DependencyFormatter for GradleFormatter {
    type Dep = GradleDependency;
}

#[cfg(test)]
mod tests {
    use deps_core::test_util::recognised;
    #[test]
    fn latest_satisfying_refuses_an_unresolved_variable() {
        use deps_core::lsp_helpers::{LatestSatisfying, latest_satisfying};
        use deps_core::{ConcreteVersion, PackageVersions, VersionReq};

        let versions = PackageVersions::new(
            ConcreteVersion::new("33.8.0-jre"),
            vec![ConcreteVersion::new("33.8.0-jre")].into(),
        );
        for requirement in ["$guavaVersion", "${guavaVersion}"] {
            assert_eq!(
                latest_satisfying(
                    &GradleFormatter,
                    &VersionReq::new(requirement),
                    &versions,
                    None
                ),
                LatestSatisfying::Unmodellable,
                "{requirement}"
            );
        }
    }

    use super::*;
    use deps_core::NormalizeName;
    use deps_core::VersionReq;
    use deps_core::lsp_helpers::{RequirementGate, RequirementStatus};

    const REQUIREMENTS: &[&str] = &[
        "1.0",
        "1.0.0",
        "1.0.+",
        "1.+",
        "+",
        "latest",
        "latest.release",
        "latest.integration",
        "1.0-SNAPSHOT",
        "[1.0]",
        "[1.0,)",
        "(1.0,)",
        "(,2.0]",
        "[1.0,2.0)",
        "]1.0,2.0[",
        "]1.2,1.5]",
        "[1.0,2.0]+",
        "[1.0,2.0",
        "[2.0,1.0]",
        "1.0!!",
        "[1.0,2.0)!!1.5",
        "  1.0  ",
        "$ver",
        "${ver}",
        "",
        "{{ v }}",
        "%V%",
        "@V@",
        "garbage",
        "1.0.0-rc1",
        "1.+.0",
    ];
    const VERSIONS: &[&str] = &[
        "0.9",
        "1.0",
        "1.0.0",
        "1.0.5",
        "1.0-SNAPSHOT",
        "1.1",
        "1.5",
        "1.9",
        "2.0",
        "2.0.1",
        "3.0",
        "1.0.0-rc1",
        "garbage",
        "",
        "1.",
    ];

    #[test]
    fn candidate_set_agrees_with_the_matcher() {
        deps_core::test_util::assert_candidate_set_consistent(
            &GradleFormatter,
            REQUIREMENTS,
            VERSIONS,
        );
    }

    /// A minimal [`deps_core::Dependency`] for probing
    /// [`deps_core::edit::replacement_text`] directly — its identity is irrelevant to the
    /// placeholder gate, which checks `current`/`version_literal()` only.
    fn placeholder_probe_dependency() -> crate::types::GradleDependency {
        crate::types::GradleDependency {
            name: PackageName::new("com.example:probe"),
            name_range: deps_core::position::Range::default(),
            version_req: None,
            version_range: None,
            configuration: crate::types::GradleConfiguration::Declared(
                crate::types::ConfigurationName::parse("implementation").unwrap(),
            ),
            source: deps_core::parser::DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        }
    }

    #[test]
    fn test_format_version() {
        let f = GradleFormatter;
        assert_eq!(
            f.format_version_for_text_edit(&ConcreteVersion::new("3.2.0")),
            "3.2.0"
        );
        assert_eq!(
            f.format_version_for_text_edit(&ConcreteVersion::new("1.0.0-SNAPSHOT")),
            "1.0.0-SNAPSHOT"
        );
    }

    #[test]
    fn test_format_version_replacing_preserves_strict_marker() {
        let f = GradleFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("1.2.4"), recognised(&f, "1.2.3!!")),
            "1.2.4!!"
        );
    }

    /// #1602 (lead code-review): the degenerate suffix form's strict half must go through the
    /// same shape-based refusal as the no-marker case — `[1.0,2.0)!!` was previously rewritten
    /// unconditionally to `{version}!!`, silently dropping the strict range's own upper bound
    /// (a valid requirement shape, already covered elsewhere by `test_compile_requirement_strict_range`).
    #[test]
    fn test_format_version_replacing_strict_bounded_range_refused() {
        let f = GradleFormatter;
        assert_eq!(
            f.format_version_replacing(
                &ConcreteVersion::new("3.0.0"),
                recognised(&f, "[1.0,2.0)!!")
            ),
            "[1.0,2.0)!!"
        );
    }

    /// #1602: the strict half's own dynamic-version marker must be refused too, not just its
    /// bracket-interval ranges.
    #[test]
    fn test_format_version_replacing_strict_dynamic_plus_refused() {
        let f = GradleFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("2.22.3"), recognised(&f, "2.9.+!!")),
            "2.9.+!!"
        );
    }

    /// #1602: a bare strict pin still rewrites through to the new version, keeping the `!!`
    /// marker — the positive control for the two refusal tests above.
    #[test]
    fn test_format_version_replacing_strict_bare_still_collapses() {
        let f = GradleFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("1.2.4"), recognised(&f, "[1.0.0]!!")),
            "[1.2.4]!!"
        );
    }

    #[test]
    fn test_format_version_replacing_no_marker_stays_plain() {
        let f = GradleFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("1.2.4"), recognised(&f, "1.2.3")),
            "1.2.4"
        );
    }

    /// M1: trailing whitespace must not defeat the suffix-marker check.
    #[test]
    fn test_format_version_replacing_preserves_strict_marker_with_trailing_whitespace() {
        let f = GradleFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("1.2.4"), recognised(&f, "1.2.3!! ")),
            "1.2.4!!"
        );
    }

    /// S1/C2: the full `{strictlyVersion}!!{preferredVersion}` shorthand has no
    /// single version to bump to — rewriting the `preferredVersion` half to a value
    /// outside the untouched strict range would write a self-contradictory
    /// constraint (Gradle's strict range always wins, so the bump would silently
    /// have no effect while the manifest reads as updated). Must return the
    /// declared text unchanged rather than destroying the range or writing a
    /// misleading no-op.
    #[test]
    fn test_format_version_replacing_infix_shorthand_is_unchanged() {
        let f = GradleFormatter;
        assert_eq!(
            f.format_version_replacing(
                &ConcreteVersion::new("9.9.9"),
                recognised(&f, "[1.7, 1.8[!!1.7.25")
            ),
            "[1.7, 1.8[!!1.7.25"
        );
    }

    /// M1: same trailing-whitespace tolerance as the suffix form, for the infix form.
    #[test]
    fn test_format_version_replacing_infix_shorthand_with_trailing_whitespace() {
        let f = GradleFormatter;
        assert_eq!(
            f.format_version_replacing(
                &ConcreteVersion::new("9.9.9"),
                recognised(&f, "[1.7,1.8[!!1.7.25 ")
            ),
            "[1.7,1.8[!!1.7.25"
        );
    }

    /// #1602 repro: a bracket-interval range with an explicit upper bound must never collapse
    /// to a bare version — that would silently drop the upper bound.
    #[test]
    fn test_format_version_replacing_bracket_range_refused() {
        let f = GradleFormatter;
        assert_eq!(
            f.format_version_replacing(
                &ConcreteVersion::new("33.7.1-jre"),
                recognised(&f, "[20.0,30.0)")
            ),
            "[20.0,30.0)"
        );
    }

    /// #1602 repro: a dynamic-version marker (`2.9.+`) must never collapse to a bare version
    /// either — same widening hazard as a bracket range.
    #[test]
    fn test_format_version_replacing_dynamic_plus_refused() {
        let f = GradleFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("2.22.3"), recognised(&f, "2.9.+")),
            "2.9.+"
        );
    }

    /// #1602: unlike a bounded range or `+` dynamic prefix, `latest.release`/`latest.integration`
    /// carry no upper bound to begin with (they already resolve to "whatever is newest"), so
    /// collapsing them to a bare floor version does not widen anything — this locks in that
    /// `format_version_replacing` still pins them to a concrete version instead of refusing.
    #[test]
    fn test_format_version_replacing_dynamic_latest_marker_collapses() {
        let f = GradleFormatter;
        for requirement in ["latest.release", "latest.integration"] {
            assert_eq!(
                f.format_version_replacing(
                    &ConcreteVersion::new("2.22.3"),
                    recognised(&f, requirement)
                ),
                "2.22.3",
                "expected {requirement:?} to collapse to a bare version"
            );
        }
    }

    /// #2506: the three Gradle status markers are recognised and rewritten, also before `!!`.
    #[test]
    fn test_only_status_markers_are_recognised_among_channel_words() {
        let f = GradleFormatter;
        for (requirement, expected) in [
            ("latest.integration", "2.22.3"),
            ("latest.milestone", "2.22.3"),
            ("latest.release", "2.22.3"),
            ("latest.release!!", "2.22.3!!"),
        ] {
            assert_eq!(
                f.format_version_replacing(
                    &ConcreteVersion::new("2.22.3"),
                    recognised(&f, requirement)
                ),
                expected,
                "{requirement}"
            );
        }
        for requirement in [
            "latest",
            "latest.foo",
            "release",
            "LATEST",
            "LATEST.RELEASE",
            "RELEASE",
            "[latest.release,2.0)",
        ] {
            assert!(
                f.recognise_requirement(requirement).is_none(),
                "{requirement}"
            );
        }
    }

    /// #1602: a bracket-wrapped exact pin keeps its bracket wrap on rewrite instead of
    /// collapsing to an unbounded bare floor.
    #[test]
    fn test_format_version_replacing_bracket_exact_pin_preserved() {
        let f = GradleFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("2.0.0"), recognised(&f, "[1.0.0]")),
            "[2.0.0]"
        );
    }

    /// #1602: the shared conformance helper, deriving `BareMeaning` from `EcosystemId::Gradle`.
    #[test]
    fn test_bare_meaning_never_widens_bounded_range() {
        deps_core::conformance::assert_bare_meaning_never_widens_bounded_range(
            &GradleFormatter,
            deps_core::EcosystemId::Gradle,
            &[
                "[20.0,30.0)",
                "2.9.+",
                "[1.7,1.8]",
                // Lead code-review: the strict-marker suffix form's own bounded shape must be
                // refused too, not just the no-marker case.
                "[1.0,2.0)!!",
                "2.9.+!!",
            ],
        );
    }

    // #758: exact-value `EcosystemFormatter` conformance, replacing the individual hand-written
    // package-name/version tests. The other version_satisfies_requirement/compile_bounded_requirement
    // tests below stay hand-written: Gradle's rich-version semantics are regression-driven
    // behavior, not simple redundant literal lists.
    deps_core::formatter_conformance! {
        mod gradle_formatter_conformance;
        build: GradleFormatter;
        package_url: {
            "org.springframework.boot:spring-boot-starter" => "https://central.sonatype.com/artifact/org.springframework.boot/spring-boot-starter",
        };
        accepts: [
            "com.google.guava:guava",
            "$group:guava",
            "com.google.guava:${name}",
        ];
        rejects: [
            "com.google.guava",
            "com</group>:guava",
            "com.google.guava:..",
        ];
        version_roundtrip: [
            "3.2.0", "3.2.0" => true,
            "3.2.0", "3.1.0" => false,
            "3.2.0", "3.2.1" => false
        ];
    }

    #[test]
    fn test_version_satisfies_dynamic_prefix() {
        let f = GradleFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.5"),
            &VersionReq::new("1.0.+")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0"),
            &VersionReq::new("1.0.+")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.1.0"),
            &VersionReq::new("1.0.+")
        ));
        // Prefix boundary: "2.10.+" must not false-match "2.1.5" via a naive
        // non-dot-anchored prefix check.
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.1.5"),
            &VersionReq::new("2.10.+")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("2.10.5"),
            &VersionReq::new("2.10.+")
        ));
    }

    #[test]
    fn test_version_satisfies_latest_selector() {
        let f = GradleFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("3.2.0"),
            &VersionReq::new("latest.release")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("3.2.0-SNAPSHOT"),
            &VersionReq::new("latest.integration")
        ));
    }

    #[test]
    fn test_version_satisfies_range() {
        let f = GradleFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.5.0"),
            &VersionReq::new("[1.0,2.0)")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("2.0.0"),
            &VersionReq::new("[1.0,2.0)")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.0"),
            &VersionReq::new("[1.0.0]")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.0.1"),
            &VersionReq::new("[1.0.0]")
        ));
    }

    #[test]
    fn test_version_satisfies_reversed_bracket_range() {
        let f = GradleFormatter;
        // `implementation 'com.google.guava:guava:[30.0,31.0['` — Gradle's documented
        // exclusive-upper-bound notation, leading with `[` but trailing with `[` instead of
        // `)`/`]`.
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("30.5"),
            &VersionReq::new("[30.0,31.0[")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("31.0"),
            &VersionReq::new("[30.0,31.0[")
        ));
        // Exclusive-lower-bound notation, which leads with `]` rather than `[`/`(`.
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2"),
            &VersionReq::new("]1.2,1.5]")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.3"),
            &VersionReq::new("]1.2,1.5]")
        ));
    }

    /// S2/C1: the full `{strictlyVersion}!!{preferredVersion}` shorthand matches
    /// against the strict range alone — per Gradle's rich-version semantics,
    /// `strictly` is the hard constraint and `preferred` only breaks ties among
    /// versions that already satisfy it. A version inside the range but different
    /// from the preferred pointer (`1.7.30`) still satisfies the requirement;
    /// only a version genuinely outside the range (`1.8.0`) does not.
    #[test]
    fn test_version_satisfies_strict_range_with_preferred() {
        let f = GradleFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.7.25"),
            &VersionReq::new("[1.7,1.8[!!1.7.25")
        ));
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.7.30"),
            &VersionReq::new("[1.7,1.8[!!1.7.25")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.8.0"),
            &VersionReq::new("[1.7,1.8[!!1.7.25")
        ));
    }

    /// C3: an unresolved Gradle variable inside the `strictlyVersion` half must
    /// short-circuit to "satisfied" the same as a bare unresolved variable —
    /// stripping the `!!` marker before checking must never discard the `$`.
    #[test]
    fn test_version_satisfies_unresolved_variable_with_strict_marker() {
        let f = GradleFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.7.25"),
            &VersionReq::new("${r}!!1.7.25")
        ));
    }

    /// C3: same guarantee when the unresolved variable sits in the
    /// `preferredVersion` half instead — the raw-string check runs before
    /// `strip_strict_marker` discards that half entirely, so it still sees the `$`.
    #[test]
    fn test_version_satisfies_unresolved_variable_in_preferred_half() {
        let f = GradleFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.7.25"),
            &VersionReq::new("[1.7,1.8[!!${r}")
        ));
    }

    /// M3: the discriminating case for the raw-string pre-check's documented
    /// asymmetry with `compile_bounded_requirement` — `1.7.25` above is inside the strict
    /// range regardless of the pre-check, so it doesn't prove anything on its own.
    /// `1.8.0` is genuinely outside `[1.7,1.8[`; the loose matcher still reports it
    /// as satisfied only because the raw-string pre-check short-circuits before the
    /// range is ever consulted. Deliberately over-permissive and unreachable in
    /// production (see the pre-check's doc comment); this pins the behavior so a
    /// future change to the pre-check doesn't silently alter it.
    #[test]
    fn test_version_satisfies_unresolved_variable_in_preferred_half_over_permissive() {
        let f = GradleFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.8.0"),
            &VersionReq::new("[1.7,1.8[!!${r}")
        ));
    }

    #[test]
    fn test_version_satisfies_unresolved_bare_variable() {
        let f = GradleFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("3.14.0"),
            &VersionReq::new("$someVersion")
        ));
    }

    #[test]
    fn test_version_satisfies_unresolved_braced_variable() {
        let f = GradleFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("3.14.0"),
            &VersionReq::new("${someVersion}")
        ));
    }

    #[test]
    fn test_version_satisfies_unresolved_compound_variable() {
        let f = GradleFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("3.14.0"),
            &VersionReq::new("1.0.0-$suffix")
        ));
    }

    #[test]
    fn test_normalize_is_identity() {
        let f = GradleFormatter;
        assert_eq!(
            f.normalize_package_name(&PackageName::new("com.google.guava:guava")),
            deps_core::NormalizedName::for_test("com.google.guava:guava")
        );
    }

    #[test]
    fn test_requirement_status_unresolved_bare_variable() {
        let f = GradleFormatter;
        assert_eq!(
            f.requirement_status(
                &VersionReq::new("$someVersion"),
                &ConcreteVersion::new("3.14.0")
            ),
            RequirementStatus::Unresolved
        );
    }

    #[test]
    fn test_requirement_status_unresolved_braced_variable() {
        let f = GradleFormatter;
        assert_eq!(
            f.requirement_status(
                &VersionReq::new("${someVersion}"),
                &ConcreteVersion::new("3.14.0")
            ),
            RequirementStatus::Unresolved
        );
    }

    #[test]
    fn test_requirement_status_unresolved_dangling_catalog_ref() {
        // Synthetic `$alias` produced by `catalog::extract_version` for a `version.ref`
        // missing from `[versions]` — must be treated the same as an unresolved variable.
        let f = GradleFormatter;
        assert_eq!(
            f.requirement_status(
                &VersionReq::new("$missing"),
                &ConcreteVersion::new("3.14.0")
            ),
            RequirementStatus::Unresolved
        );
    }

    #[test]
    fn test_requirement_status_up_to_date() {
        let f = GradleFormatter;
        assert_eq!(
            f.requirement_status(&VersionReq::new("3.2.0"), &ConcreteVersion::new("3.2.0")),
            RequirementStatus::UpToDate
        );
    }

    #[test]
    fn test_requirement_status_outdated() {
        let f = GradleFormatter;
        assert_eq!(
            f.requirement_status(&VersionReq::new("3.1.0"), &ConcreteVersion::new("3.2.0")),
            RequirementStatus::Outdated
        );
    }

    #[test]
    fn test_compile_requirement_exact() {
        let f = GradleFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("3.2.0"))
            .expect("Gradle requirement always compiles");
        assert_eq!(matcher.matches(&ConcreteVersion::new("3.2.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("3.1.0")), Some(false));
    }

    #[test]
    fn test_compile_requirement_range() {
        let f = GradleFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("[1.0,2.0)"))
            .unwrap();
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.5.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("2.0.0")), Some(false));
    }

    /// S2: `requirement_status` must reach `UpToDate` for a strict pin sitting on
    /// the latest version, not stay permanently `Outdated` — the round trip through
    /// `format_version_replacing` (which preserves `!!`) would otherwise leave a
    /// warning the editor can never clear.
    #[test]
    fn test_requirement_status_strict_marker_up_to_date() {
        let f = GradleFormatter;
        assert_eq!(
            f.requirement_status(&VersionReq::new("1.2.3!!"), &ConcreteVersion::new("1.2.3")),
            RequirementStatus::UpToDate
        );
    }

    /// C1: matches against the strict range, not the preferred pointer — a
    /// registry that never publishes the exact preferred version must not produce
    /// a false "no published version satisfies this requirement" warning for every
    /// other version genuinely inside the strict range. See
    /// `test_version_satisfies_strict_range_with_preferred`'s doc for why.
    #[test]
    fn test_compile_requirement_strict_range_with_preferred() {
        let f = GradleFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("[1.7,1.8[!!1.7.25"))
            .unwrap();
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.7.25")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.7.30")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.8.0")), Some(false));
    }

    #[test]
    fn test_compile_requirement_malformed_range_returns_none() {
        let f = GradleFormatter;
        assert!(
            f.compile_requirement(&VersionReq::new("[1.0,2.0"))
                .is_none()
        );
    }

    /// #268 rebase re-verification: the malformed-range guard runs on the post-strip
    /// `strictlyVersion` half, same as `crate::range::parse_range` below it — a
    /// missing closing delimiter must still be rejected even with an infix
    /// `!!{preferred}` shorthand attached, not misparsed as valid because the `!!`
    /// suffix confuses the range grammar.
    #[test]
    fn test_compile_requirement_malformed_range_with_preferred_returns_none() {
        let f = GradleFormatter;
        assert!(
            f.compile_requirement(&VersionReq::new("[1.0,2.0!!1.5"))
                .is_none()
        );
    }

    /// S6: mirrors deps-maven's snapshot guard — Gradle resolves through the same
    /// `MavenCentralRegistry`, which never queries the snapshot repository.
    #[test]
    fn test_compile_requirement_snapshot_always_satisfied() {
        let f = GradleFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("7.0.0-SNAPSHOT"))
            .unwrap();
        assert_eq!(matcher.matches(&ConcreteVersion::new("6.9.0")), Some(true));
    }

    #[test]
    fn test_version_satisfies_snapshot() {
        let f = GradleFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("6.9.0"),
            &VersionReq::new("7.0.0-SNAPSHOT")
        ));
    }

    /// #249 review regression: a malformed bracket range that also happens to end in `+`
    /// must still be rejected (`None`), not misclassified as a dynamic prefix by checking
    /// the `strip_suffix('+')` branch before the malformed-range guard — that would make
    /// every real candidate decide `Some(false)`, a false "unsatisfiable" ERROR for a typo.
    #[test]
    fn test_compile_requirement_malformed_range_rejected_even_with_trailing_plus() {
        let f = GradleFormatter;
        for malformed in ["[1.0,2.0]+", "[1.0,2.+", "(1.0,2.0)+", "]1.0,2.0]+"] {
            assert!(
                f.compile_requirement(&VersionReq::new(malformed)).is_none(),
                "expected None for {malformed:?}"
            );
        }
    }

    #[test]
    fn test_version_satisfies_strict_shorthand() {
        let f = GradleFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.3"),
            &VersionReq::new("1.2.3!!")
        ));
        assert!(!f.version_satisfies_requirement(
            &ConcreteVersion::new("1.2.4"),
            &VersionReq::new("1.2.3!!")
        ));
    }

    #[test]
    fn test_compile_requirement_strict_shorthand() {
        let f = GradleFormatter;
        let matcher = f.compile_requirement(&VersionReq::new("1.2.3!!")).unwrap();
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.2.3")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.2.4")), Some(false));
    }

    /// M6: `compile_bounded_requirement`'s range-validity guard must strip `!!` the same way
    /// `gradle_version_matches` does — otherwise a valid strict range like
    /// `"[1.0,2.0)!!"` fails `parse_range` (the suffix isn't range grammar) and the
    /// guard wrongly suppresses the diagnostic instead of compiling the matcher.
    #[test]
    fn test_compile_requirement_strict_range() {
        let f = GradleFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("[1.0,2.0)!!"))
            .expect("strict range must still compile a matcher");
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.5.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("2.0.0")), Some(false));
    }

    /// #1353: mirrors `deps-maven`'s equivalent test — an unresolved `$var`/`${var}`
    /// reference must be classified as unresolved directly, the predicate
    /// `requirement_status`, `requirement_is_unsatisfiable`, and (via `compile_bounded_requirement`)
    /// `bounded_requirement_already_resolves_to` all key off.
    #[test]
    fn test_requirement_is_unresolved_variable_reference() {
        let f = GradleFormatter;
        assert!(f.requirement_is_unresolved(&VersionReq::new("$someVersion")));
        assert!(f.requirement_is_unresolved(&VersionReq::new("${someVersion}")));
    }

    /// #1353 counterpart: an ordinary requirement must never be misclassified as unresolved.
    #[test]
    fn test_requirement_is_unresolved_false_for_ordinary_requirements() {
        let f = GradleFormatter;
        assert!(!f.requirement_is_unresolved(&VersionReq::new("3.2.0")));
        assert!(!f.requirement_is_unresolved(&VersionReq::new("[1.0,2.0)")));
    }

    /// #1353/#1391: `deps_core::edit::replacement_text` — the sole production rewrite path —
    /// must never produce a replacement for an unresolved `$var`/`${var}` reference. Covers
    /// both a plain reference and one embedded in the strict-shorthand's degenerate suffix
    /// form (`${r}!!`), which the pre-existing `!!`-handling logic alone would otherwise
    /// rewrite to `{version}!!`, silently dropping the property reference.
    #[test]
    fn test_replacement_text_unresolved_variable_is_none() {
        use deps_core::edit::replacement_text;

        let f = GradleFormatter;
        let dep = placeholder_probe_dependency();
        let version = ConcreteVersion::new("1.2.0");
        assert_eq!(replacement_text(&f, &dep, &version, "$someVersion"), None);
        assert_eq!(replacement_text(&f, &dep, &version, "${someVersion}"), None);
        assert_eq!(replacement_text(&f, &dep, &version, "${r}!!"), None);
    }

    /// #1353/#1391 S1: `[1.0,$hi` and `[$lo,` are classified placeholders (`is_placeholder`
    /// matches `$`), but both are *also* malformed ranges — `compile_bounded_requirement`'s
    /// malformed-range guard returns `None` for them (not `GradleRequirement::AlwaysSatisfied`),
    /// making the default `bounded_requirement_already_resolves_to` inert.
    /// `RequirementResolution::bounded_requirement_is_placeholder`'s direct `is_placeholder` check —
    /// consulted by `deps_core::edit::replacement_text` before ever calling
    /// `format_version_replacing` — is what actually closes this gap.
    #[test]
    fn test_replacement_text_unresolved_malformed_range_is_none() {
        use deps_core::edit::replacement_text;

        let f = GradleFormatter;
        let dep = placeholder_probe_dependency();
        for malformed_unresolved in ["[1.0,$hi", "[$lo,"] {
            assert!(
                f.compile_requirement(&VersionReq::new(malformed_unresolved))
                    .is_none(),
                "expected {malformed_unresolved:?} to be undecidable"
            );
            assert_eq!(
                replacement_text(
                    &f,
                    &dep,
                    &ConcreteVersion::new("1.2.0"),
                    malformed_unresolved
                ),
                None
            );
        }
    }

    /// Positive control for the two tests above: a resolved, well-formed requirement must
    /// still be rewritten — the guard must not over-broadly suppress legitimate fixes.
    #[test]
    fn test_format_version_replacing_resolved_requirement_still_rewritten() {
        let f = GradleFormatter;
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
    /// macro invocation in `ecosystem.rs` covers (#1353/#1370/#1372: `$var`/`${var}` and
    /// `[1.0,$hi` must never be rewritten by `plan_vulnerability_fix`) — a resolved,
    /// well-formed requirement on the same dependency shape must still be rewritten, so the
    /// guard doesn't over-broadly suppress legitimate fixes.
    #[test]
    fn test_plan_vulnerability_fix_resolved_requirement_still_returns_planned_edit() {
        use crate::types::GradleDependency;
        use deps_core::edit::{FixTargetContext, plan_vulnerability_fix};
        use deps_core::parser::DependencySource;
        use deps_core::position::{Position, Range};

        let version_range = Range::new(Position::new(0, 20), Position::new(0, 26));
        let dep = GradleDependency {
            name: PackageName::new("com.example:some-lib"),
            name_range: Range::default(),
            version_req: Some(VersionReq::new("1.0.0")),
            version_range: Some(version_range),
            configuration: crate::types::GradleConfiguration::Declared(
                crate::types::ConfigurationName::parse("implementation").unwrap(),
            ),
            source: DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        };

        let dv = vuln_fix_dv("1.2.0");
        let planned = plan_vulnerability_fix(
            &dep,
            version_range,
            "1.0.0",
            &dv,
            FixTargetContext::default(),
            &GradleFormatter,
        )
        .expect("a resolved requirement must still be rewritten to the fix version");
        assert_eq!(planned.edit.new_text, "1.2.0");
    }

    /// #1391 review S1: #1390's own repro text (`{{ guava_version }}`), parsed through the
    /// real `parse_gradle` path rather than a hand-built `GradleDependency` — closes the gap
    /// left by `placeholder_probe_dependency`-based tests above, which never exercise the
    /// parser itself.
    #[test]
    fn test_plan_vulnerability_fix_generic_placeholder_through_real_parser_is_not_rewritten() {
        use deps_core::Dependency;
        use deps_core::edit::{FixTargetContext, VulnFixSkip, plan_vulnerability_fix};

        let content = "dependencies {\n    implementation \"com.google.guava:guava:{{ guava_version }}\"\n}\n";
        let uri = deps_core::test_util::test_uri("/test/build.gradle");
        let result = crate::parser::parse_gradle(content, &uri).expect("valid build.gradle");
        let dep = result
            .dependencies
            .iter()
            .find(|d| d.name().as_str() == "com.google.guava:guava")
            .expect("guava dependency parsed");
        let current = dep
            .version_requirement()
            .expect("parser preserves the raw templated version text")
            .as_str();
        assert_eq!(current, "{{ guava_version }}");
        let version_range = dep.version_range().expect("templated version has a range");

        let dv = vuln_fix_dv("33.0.0-jre");
        let planned = plan_vulnerability_fix(
            dep,
            version_range,
            current,
            &dv,
            FixTargetContext::default(),
            &GradleFormatter,
        );

        assert_eq!(
            planned,
            Err(VulnFixSkip::UnresolvedPlaceholder),
            "the real GradleFormatter must suppress the fix for #1390's unexpanded \
             guava_version template placeholder, got {planned:?}"
        );
    }
}

#[cfg(test)]
mod registry_identity_tests {
    use super::*;

    #[test]
    fn a_manifest_only_shape_is_not_a_registry_identity() {
        let name = "${group}:core";
        assert!(GradleFormatter.validate_package_name(name).is_ok());
        assert!(
            GradleFormatter
                .validate_registry_package_name(name)
                .is_err()
        );
    }
}
