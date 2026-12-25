//! Version formatting for Dart ecosystem.

use crate::types::DartDependency;
use crate::version::{
    is_caret_combined, normalize_constraint, separate_clauses, version_matches_constraint,
    version_matches_normalized_constraint,
};
use deps_core::ConcreteVersion;
use deps_core::EcosystemId;
use deps_core::InvalidPackageName;
use deps_core::PackageName;
use deps_core::lsp_helpers::{
    BoundedVersionReq, BuildMetadataPolicy, CandidateSet, CaretBound, DependencyFormatter,
    DiagnosticMessages, DiagnosticPolicy, OsvNaming, PackageNaming, PackageRendering,
    RecognisedRequirement, RequirementMatcher, RequirementResolution, RewriteTarget, SourcePolicy,
    VersionGrammar, bare_meaning, format_version_replacing_by_shape, grammar_candidates,
    grammar_matcher,
};

/// Whether `name` is a valid Dart identifier: pub.dev requires every package name to be one,
/// per <https://dart.dev/tools/pub/pubspec#name> — ASCII letters/digits/`_` only, starting
/// with a letter or `_` (never a digit).
fn is_valid_dart_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Dart's version grammar: pub.dev constraints. The compiled requirement is already run through
/// `normalize_constraint` so per-candidate matching never re-normalizes or allocates.
/// `version_matches_normalized_constraint` is a hand-rolled comparator with no external parser to
/// fail on, so every candidate is decidable.
#[derive(Clone, Copy)]
struct PubDevGrammar;

impl VersionGrammar for PubDevGrammar {
    type Version = ConcreteVersion;
    type Compiled = String;

    fn parse_version(&self, version: &ConcreteVersion) -> Option<ConcreteVersion> {
        Some(version.clone())
    }

    /// `None` for an unresolved requirement (see
    /// [`DartFormatter::bounded_requirement_is_unresolved`]): the hand-rolled comparator would
    /// otherwise read a `${VAR}`-shaped constraint as satisfied by no candidate and misreport it
    /// unsatisfiable.
    fn compile(&self, requirement: BoundedVersionReq<'_>) -> Option<String> {
        if DartFormatter.bounded_requirement_is_unresolved(requirement) {
            return None;
        }
        Some(normalize_constraint(requirement.as_str()).into_owned())
    }

    fn satisfies(&self, compiled: &String, version: &ConcreteVersion) -> bool {
        version_matches_normalized_constraint(version.as_str(), compiled)
    }

    /// pub.dev's constraint grammar is not strict SemVer 2.0.0 (#299) — must not opt in.
    fn strict_prerelease_exclusion(&self, _: &String) -> bool {
        false
    }
}

/// [`EcosystemFormatter`](deps_core::lsp_helpers::EcosystemFormatter) implementation for Dart/Pub.
pub struct DartFormatter;

impl PackageNaming for DartFormatter {
    /// Lints `name` against pub.dev's rule that every package name must be a valid Dart
    /// identifier (see `is_valid_dart_identifier`), so a structurally invalid name is
    /// reported as "Invalid package name" instead of falling through to a registry lookup
    /// and rendering the generic "Registry lookup failed" diagnostic (#402).
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPackageName`] if `name` is empty, starts with a digit, or contains a
    /// character other than an ASCII letter, digit, or `_`.
    fn validate_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        if name.is_empty() {
            return Err(InvalidPackageName::new("name cannot be empty"));
        }
        if !is_valid_dart_identifier(name) {
            return Err(InvalidPackageName::new(
                "name must be a valid Dart identifier: only ASCII letters, digits, and '_', not starting with a digit",
            ));
        }
        Ok(())
    }
}

impl DependencyFormatter for DartFormatter {
    type Dep = DartDependency;
}

impl PackageRendering for DartFormatter {
    fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
        let version = version.as_str();
        format!("^{version}")
    }

    /// Delegates to [`format_version_replacing_by_shape`] with [`bare_meaning`] of
    /// [`EcosystemId::Dart`] (`BareMeaning::ExactPin`) — a bare pubspec constraint (no
    /// operator) means an *exact* version match, not an implicit
    /// caret range (confirmed by this crate's own `match_single_constraint`, `version.rs`,
    /// whose final fallback is `compare_versions(version, constraint) == Ordering::Equal`). So
    /// collapsing a bounded/compound constraint (a space-separated AND range like
    /// `">=1.2.0 <2.0.0"`, or a single asymmetric bound like `<2.0.0`) to a bare version always
    /// narrows what it accepts, never widens it — the original #1576 concern (modeled on
    /// Cargo's bare-means-caret convention) does not apply to Dart.
    ///
    /// The `bare` closure deliberately does **not** reuse
    /// [`Self::format_version_for_text_edit`] (which prepends `^`, correct only for a brand-new
    /// dependency's insertion text): a *no-operator* constraint must be rewritten to a plain
    /// version, or the rewrite would silently turn an exact pin into a caret-compatible range
    /// (impl-critic S3) — the opposite direction of the widening #1576 was written to prevent,
    /// but a widening all the same. An *explicit* `^`, by contrast, is preserved with its `^`
    /// prefix (via [`RequirementRewriteShape::ExplicitCaret`]'s `BareMeaning::ExactPin` branch)
    /// since it is a genuinely wider range than bare on this ecosystem.
    ///
    /// [`RequirementRewriteShape::ExplicitCaret`]: deps_core::lsp_helpers::RequirementRewriteShape::ExplicitCaret
    fn format_version_replacing(
        &self,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let current = current.as_str();
        format_version_replacing_by_shape(
            version,
            current,
            bare_meaning(EcosystemId::Dart),
            RewriteTarget::Floor,
            || version.as_str().to_string(),
        )
    }

    fn package_url(&self, name: &PackageName) -> String {
        crate::registry::package_url(name.as_str())
    }
}

impl RequirementResolution for DartFormatter {
    /// `any`, a lone `^` comparator, or a list of `<`, `<=`, `>`, `>=` or bare comparators, over
    /// operands starting with a digit. Whitespace between comparators is optional, as in pub.
    fn recognises_bounded_requirement(&self, requirement: BoundedVersionReq<'_>) -> bool {
        use deps_core::lsp_helpers::ComparatorOperator;

        if is_caret_combined(&normalize_constraint(requirement.as_str())) {
            return false;
        }
        let requirement = separate_clauses(requirement.as_str().trim());
        requirement == "any"
            || (!requirement.contains([',', '|'])
                && !requirement.split_whitespace().any(|token| token == "-")
                && deps_core::lsp_helpers::is_strict_comparator_list(
                    &requirement,
                    |operator, operand| {
                        matches!(
                            operator,
                            ComparatorOperator::Bare
                                | ComparatorOperator::Less
                                | ComparatorOperator::LessOrEqual
                                | ComparatorOperator::Greater
                                | ComparatorOperator::GreaterOrEqual
                                | ComparatorOperator::Caret
                        ) && operand.starts_with(|c: char| c.is_ascii_digit())
                            && !operand.contains('*')
                            && deps_core::lsp_helpers::is_numeric_led_version(operand)
                    },
                ))
    }

    fn is_well_formed_requirement(&self, requirement: &deps_core::VersionReq) -> bool {
        deps_core::lsp_helpers::is_comparator_list(&separate_clauses(requirement.as_str()))
    }

    /// A placeholder, or `^` combined with another clause: pub_semver rejects the latter, so
    /// there is no range to judge a version against (#2718).
    fn bounded_requirement_is_unresolved(&self, requirement: BoundedVersionReq<'_>) -> bool {
        self.bounded_requirement_is_placeholder(requirement)
            || is_caret_combined(&normalize_constraint(requirement.as_str()))
    }

    /// pub bounds a caret at the next breaking version: `^0.0.3` is `<0.1.0`.
    fn caret_bound(&self) -> CaretBound {
        CaretBound::NextBreaking
    }

    /// pub orders `+N` build revisions as distinct releases (#1687).
    fn build_metadata_policy(&self) -> BuildMetadataPolicy {
        BuildMetadataPolicy::Significant
    }

    fn version_satisfies_bounded_requirement(
        &self,
        version: &ConcreteVersion,
        requirement: BoundedVersionReq<'_>,
    ) -> bool {
        version_matches_constraint(version.as_str(), requirement.as_str())
    }

    /// Compiles `requirement` into a `PubDevGrammar` requirement using the same comparator as
    /// `version_satisfies_requirement` — Dart constraints have no separate "loose" vs.
    /// "precise" form to distinguish. Constraint normalization runs once here, not
    /// per candidate version.
    ///
    /// #1374 hardening: an unresolved placeholder (see
    /// [`Self::bounded_requirement_is_unresolved`]) returns `None` up front — `PubDevGrammar`'s
    /// hand-rolled comparator otherwise always decides (`Some`), which would read a
    /// `${VAR}`-shaped constraint as satisfied by no candidate and misreport it
    /// unsatisfiable (`requirement_is_unresolved` already short-circuits that diagnostic
    /// ahead of this, but keeping `compile_bounded_requirement` consistent avoids a second,
    /// independent path — e.g. completion candidate filtering — disagreeing with it).
    fn compile_bounded_requirement(
        &self,
        requirement: BoundedVersionReq<'_>,
    ) -> Option<Box<dyn RequirementMatcher>> {
        grammar_matcher(PubDevGrammar, requirement)
    }

    fn candidate_set(&self, candidates: &[ConcreteVersion]) -> Option<Box<dyn CandidateSet>> {
        Some(grammar_candidates(PubDevGrammar, candidates))
    }

    // #1370/#1374/#1379/#1391: `pubspec.yaml`'s own version-constraint grammar has no
    // placeholder syntax of its own — `RequirementResolution::bounded_requirement_is_placeholder`'s
    // shared default (the `requirement_contains_template_placeholder` detector) already
    // covers the only unresolved shape Dart has (a value pre-processed and left unexpanded by
    // tooling outside Dart, e.g. `envsubst`), so no override is needed here.
}

impl DiagnosticMessages for DartFormatter {
    /// pub.dev's native term for a package its maintainers retired is "discontinued".
    fn deprecated_message(&self) -> &'static str {
        "This package is discontinued"
    }

    fn deprecated_label(&self) -> &'static str {
        "*(discontinued)*"
    }
}

impl DiagnosticPolicy for DartFormatter {
    /// pub.dev's `replacedBy` is a structured package-name field, never extracted from free
    /// text, so it is safe to offer as a rename target.
    fn supports_package_rename(&self) -> bool {
        true
    }
}

impl SourcePolicy for DartFormatter {
    fn resolves_alternate_registry(&self) -> bool {
        true
    }
}

impl OsvNaming for DartFormatter {}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::NormalizeName;
    use deps_core::VersionReq;
    use deps_core::lsp_helpers::RequirementGate;
    use deps_core::test_util::recognised;

    #[test]
    fn discontinued_wording_and_rename_support() {
        assert_eq!(
            DartFormatter.deprecated_message(),
            "This package is discontinued"
        );
        assert_eq!(DartFormatter.deprecated_label(), "*(discontinued)*");
        assert!(DartFormatter.supports_package_rename());
    }

    const REQUIREMENTS: &[&str] = &[
        "^1.2.3",
        "^0.13.0",
        "1.2.3",
        ">=1.2.0",
        ">=1.2.0 <2.0.0",
        ">= 1.2.0 < 2.0.0",
        "<2.0.0",
        ">1.0.0",
        "<=1.5.0",
        "any",
        "*",
        "",
        "  ^1.0.0  ",
        "^1.2.3+4",
        "1.2.3+4",
        ">=1.0.0-dev <2.0.0",
        "${VERSION}",
        "{{ version }}",
        "$(Version)",
        "not a constraint",
        "^1.0.0 <1.5.0",
    ];
    const VERSIONS: &[&str] = &[
        "0.13.0",
        "1.0.0",
        "1.0.0-dev",
        "1.2.0",
        "1.2.3",
        "1.2.3+4",
        "1.2.4",
        "1.5.0",
        "1.9.9",
        "2.0.0",
        "2.0.0-beta",
        "3.0.0",
        "v1.2.3",
        "garbage",
        "",
        "1.2",
    ];

    #[test]
    fn candidate_set_agrees_with_the_matcher() {
        deps_core::test_util::assert_candidate_set_consistent(
            &DartFormatter,
            REQUIREMENTS,
            VERSIONS,
        );
    }

    /// #1687: `+N` build revisions are distinct releases in pub.
    #[test]
    fn test_pin_with_older_build_revision_is_outdated() {
        let f = DartFormatter;
        for (pin, latest, expected) in [
            ("0.8.13+1", "0.8.13+23", false),
            ("0.8.13+23", "0.8.13+23", true),
            ("0.8.13", "0.8.13+1", false),
            ("0.8.13+1", "0.8.14", false),
        ] {
            assert_eq!(
                f.is_requirement_up_to_date(&VersionReq::new(pin), &ConcreteVersion::new(latest)),
                expected,
                "pin {pin} vs latest {latest}"
            );
        }
    }

    #[test]
    fn test_requirement_status_pin_older_build_revision_is_outdated() {
        use deps_core::lsp_helpers::RequirementStatus;
        let f = DartFormatter;
        let status = |pin: &str, latest: &str| {
            f.requirement_status(&VersionReq::new(pin), &ConcreteVersion::new(latest))
        };
        assert_eq!(status("0.8.13+1", "0.8.13+23"), RequirementStatus::Outdated);
        assert_eq!(
            status("0.8.13+23", "0.8.13+23"),
            RequirementStatus::UpToDate
        );
    }

    /// #1687: constraint operators over build revisions, through the compiled matcher too.
    #[test]
    fn test_compiled_matcher_build_revision_constraints() {
        let f = DartFormatter;
        for (constraint, candidate, expected) in [
            ("^0.8.13+1", "0.8.13+23", true),
            ("^0.8.13+1", "0.8.13", false),
            ("^0.8.13+1", "0.9.0", false),
            (">=0.8.13+1", "0.8.13+23", true),
            (">=0.8.13+23", "0.8.13+1", false),
            ("<0.8.13+5", "0.8.13+4", true),
            ("<0.8.13+5", "0.8.13+5", false),
            ("<=0.8.13+5", "0.8.13+5", true),
            (">0.8.13", "0.8.13+1", true),
            (">0.8.13", "0.8.13", false),
            (">=0.8.13 <0.8.13+5", "0.8.13", true),
            (">=0.8.13 <0.8.13+5", "0.8.13+4", true),
            (">=0.8.13 <0.8.13+5", "0.8.13+5", false),
        ] {
            let requirement = VersionReq::new(constraint);
            let bounded = BoundedVersionReq::new(&requirement).unwrap();
            let matcher = f.compile_bounded_requirement(bounded).unwrap();
            assert_eq!(
                matcher.matches(&ConcreteVersion::new(candidate)),
                Some(expected),
                "{constraint} vs {candidate}"
            );
            assert_eq!(
                f.version_satisfies_bounded_requirement(&ConcreteVersion::new(candidate), bounded),
                expected,
                "{constraint} vs {candidate} (uncompiled)"
            );
        }
    }

    /// #2698: pub bounds a caret at the next breaking version, so `^0.0.3` is `<0.1.0`.
    /// #2709: a spaced caret gets the same verdict as a joined one.
    #[test]
    fn test_caret_up_to_date_follows_pub_next_breaking() {
        let f = DartFormatter;
        for (requirement, latest, expected) in [
            ("^0.0.3", "0.0.9", true),
            ("^0.0.3", "0.0.2", true),
            ("^0.0.3", "0.1.0", false),
            ("^0.0.0", "0.0.9", true),
            ("^0.1.2", "0.2.0", false),
            ("^1.0.0", "1.5.0", true),
            ("^1.0.0", "2.0.0", false),
            ("^ 1.0.0", "1.0.0", true),
            ("^ 1.5.0", "1.4.9", true),
            ("^ 1.0.0", "2.0.0", false),
            ("^ 0.0.3", "0.0.9", true),
        ] {
            assert_eq!(
                f.is_requirement_up_to_date(
                    &VersionReq::new(requirement),
                    &ConcreteVersion::new(latest)
                ),
                expected,
                "{requirement} vs latest {latest}"
            );
        }
    }

    /// #2717: clauses written without whitespace are judged like the spaced form.
    #[test]
    fn test_clauses_without_whitespace_are_judged() {
        use deps_core::lsp_helpers::RequirementStatus;
        let f = DartFormatter;
        for (requirement, latest, expected) in [
            (">=1.0.0<2.0.0", "2.4.0", RequirementStatus::Outdated),
            (">= 1.0.0<2.0.0", "2.4.0", RequirementStatus::Outdated),
            (">=1.0.0<2.0.0", "1.4.0", RequirementStatus::UpToDate),
            ("1.0.0<2.0.0", "2.4.0", RequirementStatus::Outdated),
        ] {
            let requirement = VersionReq::new(requirement);
            assert_eq!(
                f.requirement_status(&requirement, &ConcreteVersion::new(latest)),
                expected,
                "{requirement:?} vs latest {latest}"
            );
            assert!(f.recognise_requirement(requirement.as_str()).is_some());
            assert!(
                f.is_well_formed_requirement(&requirement),
                "{requirement:?}"
            );
        }
    }

    /// #2718: pub rejects `^` next to another clause, so there is no verdict to give.
    #[test]
    fn test_caret_combined_with_other_clauses_is_unresolved() {
        use deps_core::lsp_helpers::RequirementStatus;
        let f = DartFormatter;
        for constraint in [
            "^1.0.0 <2.0.0",
            "^ 1.0.0 <2.0.0",
            "^1.0.0<2.0.0",
            ">=1.0.0 ^1.0.0",
        ] {
            let requirement = VersionReq::new(constraint);
            for latest in ["1.5.0", "3.0.0"] {
                assert_eq!(
                    f.requirement_status(&requirement, &ConcreteVersion::new(latest)),
                    RequirementStatus::Unresolved,
                    "{constraint} vs latest {latest}"
                );
            }
            assert!(
                f.recognise_requirement(constraint).is_none(),
                "{constraint}"
            );
            assert!(
                f.compile_requirement(&requirement).is_none(),
                "{constraint}"
            );
        }
    }

    #[test]
    fn test_format_version() {
        let f = DartFormatter;
        assert_eq!(
            f.format_version_for_text_edit(&ConcreteVersion::new("1.0.0")),
            "^1.0.0"
        );
        assert_eq!(
            f.format_version_for_text_edit(&ConcreteVersion::new("6.1.2")),
            "^6.1.2"
        );
    }

    /// impl-critic S1: a bare pubspec constraint means an exact version match, not an implicit
    /// caret range (unlike Cargo) — so collapsing a space-separated compound constraint to a
    /// bare version always narrows what it accepts, never widens it, and must be allowed
    /// rather than refused.
    #[test]
    fn test_format_version_replacing_compound_constraint_collapses_to_bare() {
        let f = DartFormatter;
        assert_eq!(
            f.format_version_replacing(
                &ConcreteVersion::new("1.4.0"),
                recognised(&f, ">=1.2.0 <2.0.0")
            ),
            "1.4.0"
        );
    }

    /// impl-critic S3: a *bare* (no-operator) constraint means an exact pin — rewriting it must
    /// produce a plain version, not a caret-prefixed one, or the rewrite silently widens an
    /// exact pin into a caret-compatible range.
    #[test]
    fn test_format_version_replacing_bare_constraint_stays_bare_not_caret() {
        let f = DartFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("2.0.0"), recognised(&f, "1.5.0")),
            "2.0.0"
        );
    }

    /// impl-critic S3: an *explicit* `^` constraint is a genuinely wider range than bare on
    /// this ecosystem, so it must keep its `^` prefix on rewrite rather than collapsing.
    #[test]
    fn test_format_version_replacing_explicit_caret_constraint_preserved() {
        let f = DartFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("2.0.0"), recognised(&f, "^1.5.0")),
            "^2.0.0"
        );
    }

    /// #1966: Dart rewrites through the `Floor` target, so the zero-major caret rule (which
    /// applies to `Update` only) never fires; pub_semver also rejects a one- or two-segment
    /// `^0`/`^0.0`, so the full-version output cannot narrow a valid constraint.
    #[test]
    fn test_format_version_replacing_zero_major_caret_writes_full_version() {
        let f = DartFormatter;
        for current in ["^0", "^0.0"] {
            assert_eq!(
                f.format_version_replacing(&ConcreteVersion::new("0.3.2"), recognised(&f, current)),
                "^0.3.2"
            );
        }
    }

    /// N1: locks in the exact collapsed output (not just that it isn't refused) for a single
    /// asymmetric bound and pub's `any` keyword — both narrow safely on this ecosystem, same
    /// as the compound-range case above.
    #[test]
    fn test_format_version_replacing_single_bound_and_any_collapse_to_bare_pin() {
        let f = DartFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("1.4.0"), recognised(&f, ">=1.2.0")),
            "1.4.0"
        );
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("1.4.0"), recognised(&f, "any")),
            "1.4.0"
        );
    }

    // #758: exact-value `EcosystemFormatter` conformance, replacing test_package_url,
    // test_validate_package_name_accepts_valid_names, test_validate_package_name_rejects_invalid_names,
    // and test_version_satisfies.
    deps_core::formatter_conformance! {
        mod dart_formatter_conformance;
        build: DartFormatter;
        package_url: {
            "provider" => "https://pub.dev/packages/provider",
        };
        accepts: ["provider", "flutter_bloc", "_private", "path9"];
        rejects: ["", "9path", "my-package", "my package", "日本語"];
        version_roundtrip: [
            "1.5.0", "^1.0.0" => true,
            "2.0.0", "^1.0.0" => false
        ];
    }

    #[test]
    fn test_suppress_package_url() {
        let f = DartFormatter;
        assert!(!f.suppress_package_url(&deps_core::DependencySource::Registry));
        assert!(
            f.suppress_package_url(&deps_core::DependencySource::CustomRegistry {
                url: "https://gems.mycorp.com".into(),
            })
        );
    }

    #[test]
    fn test_normalize_is_identity() {
        let f = DartFormatter;
        assert_eq!(
            f.normalize_package_name(&PackageName::new("flutter_bloc")),
            deps_core::NormalizedName::for_test("flutter_bloc")
        );
    }

    #[test]
    fn test_compile_requirement_satisfiable() {
        let f = DartFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("^1.0.0"))
            .expect("Dart requirement always compiles");
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.5.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("2.0.0")), Some(false));
    }

    #[test]
    fn test_compile_requirement_spaced_range() {
        let f = DartFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new(">= 1.15.0 < 2.0.0"))
            .expect("Dart requirement always compiles");
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.15.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.99.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("2.0.0")), Some(false));
        assert_eq!(
            matcher.matches(&ConcreteVersion::new("1.14.0")),
            Some(false)
        );
    }
}
