use crate::types::CargoDependency;
use deps_core::lsp_helpers::{
    BoundedVersionReq, CandidateSet, DependencyFormatter, DiagnosticMessages, DiagnosticPolicy,
    OsvNaming, PackageNaming, PackageRendering, RecognisedRequirement, RequirementMatcher,
    RequirementResolution, RewriteTarget, SemverGrammar, SourcePolicy, VersionGrammar,
    bare_meaning, format_version_replacing_by_shape, grammar_candidates, grammar_matcher,
    up_to_date_for_comparators_via_compiled_matcher,
};
use deps_core::parser::DependencySource;
use deps_core::{ConcreteVersion, EcosystemId, InvalidPackageName, PackageName};

/// Maximum crate name length this diagnostic accepts.
///
/// Deliberately stricter than `sparse::is_safe_crate_name`'s 128-byte cap: that
/// predicate only needs to guarantee a name is safe to splice into a sparse-index
/// URL, while this constant approximates crates.io's actual publish-time limit for
/// the "Invalid package name" diagnostic below — a name between 65 and 128 bytes
/// passes the shared URL-safety check but still correctly fails this diagnostic's
/// length check. Do not "fix" the two caps back into lockstep.
const MAX_NAME_LENGTH: usize = 64;

/// [`EcosystemFormatter`](deps_core::lsp_helpers::EcosystemFormatter) implementation for Cargo.
pub struct CargoFormatter;

/// Cargo's version grammar: [`SemverGrammar`] minus requirements with an unresolved placeholder.
#[derive(Clone, Copy)]
struct CargoGrammar;

impl VersionGrammar for CargoGrammar {
    type Version = semver::Version;
    type Compiled = semver::VersionReq;

    fn parse_version(&self, version: &ConcreteVersion) -> Option<semver::Version> {
        SemverGrammar.parse_version(version)
    }

    fn compile(&self, requirement: BoundedVersionReq<'_>) -> Option<semver::VersionReq> {
        if CargoFormatter.bounded_requirement_is_unresolved(requirement) {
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

impl CargoFormatter {
    fn render_replacing(
        &self,
        version: &ConcreteVersion,
        current: &str,
        target: RewriteTarget,
    ) -> String {
        format_version_replacing_by_shape(
            version,
            current,
            bare_meaning(EcosystemId::Cargo),
            target,
            || self.format_version_for_text_edit(version),
        )
    }
}

impl PackageNaming for CargoFormatter {
    /// Validates a crate name against crates.io's naming rules.
    ///
    /// crates.io accepts only non-empty names starting with an ASCII letter or `_`,
    /// followed by ASCII alphanumeric characters plus `-`/`_`, up to `MAX_NAME_LENGTH`
    /// characters. The base charset+non-empty check reuses
    /// `sparse::is_safe_crate_name_charset` — the same predicate
    /// `sparse::is_safe_crate_name` builds on for the sparse-index URL-injection
    /// gate — rather than duplicating it. This method deliberately calls the
    /// charset-only variant, not `is_safe_crate_name` itself: that function also
    /// bundles in a 128-byte URL-safety cap unrelated to crates.io's real naming
    /// rules, which would make a charset-valid name over 128 bytes report the wrong
    /// "invalid characters" reason instead of reaching this method's own
    /// `MAX_NAME_LENGTH` check below. The leading-character rule and
    /// `MAX_NAME_LENGTH` are layered on top here because they are specific to this
    /// diagnostic-accuracy question, not to URL-splicing safety (see
    /// `MAX_NAME_LENGTH`'s doc for why the two length caps intentionally differ). A
    /// name that fails this can never resolve on crates.io, so this override lets
    /// the "Invalid package name" diagnostic (deps-core's
    /// `formatter.validate_package_name` gate) surface the accurate reason instead
    /// of the generic "Unknown package" a registry-side lookup failure produces
    /// (#382).
    ///
    /// The charset check (via `sparse::is_safe_crate_name_charset`) and the
    /// leading-character check both run before the length check, so a name that is
    /// both non-ASCII and longer than `MAX_NAME_LENGTH` chars (e.g. a repeated CJK
    /// name) reports the charset violation rather than a misleading "too long" —
    /// the length in bytes of such a name can exceed the limit even when its
    /// character count does not, and vice versa, so the length check counts
    /// `chars()`, not bytes.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPackageName`] if `name` is empty, starts with a digit or
    /// `-`, contains a character outside `[A-Za-z0-9_-]` (for example a non-ASCII
    /// name like `"日本語"`), or exceeds `MAX_NAME_LENGTH` characters.
    fn validate_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        if name.is_empty() {
            return Err(InvalidPackageName::new("name cannot be empty"));
        }
        if !crate::sparse::is_safe_crate_name_charset(name) {
            return Err(InvalidPackageName::new(
                "name must contain only ASCII letters, digits, '-', or '_'",
            ));
        }
        if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            return Err(InvalidPackageName::new(
                "name must start with an ASCII letter or '_'",
            ));
        }
        if name.chars().count() > MAX_NAME_LENGTH {
            return Err(InvalidPackageName::new(format!(
                "name cannot exceed {MAX_NAME_LENGTH} characters"
            )));
        }
        Ok(())
    }
}

impl PackageRendering for CargoFormatter {
    fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
        let version = version.as_str();
        version.to_string()
    }

    /// Preserves Cargo's exact-pin `=` operator (#1563) and tilde `~` operator (#1566) — the
    /// shared default ignores `current` and always writes the bare version, which for `=1.5.0`
    /// silently drops the operator and turns an exact pin into an auto-following caret range on
    /// rewrite, and for `~1.2.3` silently widens a patch-level-only-compatible requirement into
    /// a minor-level-compatible one.
    ///
    /// Delegates to the shared [`format_version_replacing_by_shape`] with [`bare_meaning`] of
    /// [`EcosystemId::Cargo`] (#1577: `BareMeaning::Caret`) — Cargo reads a bare version as an
    /// implicit caret range, so under that `BareMeaning` the shared policy also refuses to
    /// rewrite two further shapes
    /// with no safe single-value replacement:
    ///
    /// - A compound (comma-separated) requirement like `">=1.2, <1.5"` — collapsing it to a
    ///   bare version drops the upper bound entirely and re-admits versions (e.g. `1.9.0`) the
    ///   original requirement excluded (#1566).
    /// - A partial wildcard (`1.2.*`) or single asymmetric bound (`<1.5`, `<=1.5.0`, `>1.0`,
    ///   `>=1.2`) — collapsing either to bare silently widens what the requirement admits
    ///   (#1577). This is a deliberate conservative simplification for the single-bound case:
    ///   only `<`/`<=` genuinely risk widening (`>`/`>=` bounds are already open-ended above, so
    ///   collapsing them narrows or leaves the accepted set equivalent) — both directions are
    ///   refused anyway for one consistent, easy-to-explain rule, matching #1577's literal
    ///   wording ("single bounded operators ... still collapse").
    ///
    /// #1577 also floated a shape-preserving rewrite for the wildcard case (`1.2.*` ->
    /// `1.4.*`, keeping the wildcard rather than refusing outright) — not implemented here as
    /// out of scope for this fix; refusal is simpler and consistent with the single-bound
    /// policy above. A bare existence wildcard (`*`, no version at all) is unaffected by any of
    /// this: it always collapses safely regardless of `BareMeaning`, since replacing "matches
    /// anything" with one concrete version can only narrow (see
    /// [`deps_core::lsp_helpers::RequirementRewriteShape::AnyVersion`]).
    ///
    /// Rather than guess, `current` is echoed back unchanged for the three genuinely unsafe
    /// shapes above — the caller's [`deps_core::edit::collect_update_candidates`] no-op guard
    /// then classifies the dependency as [`deps_core::edit::UnplannableReason::NoOpRewrite`]
    /// instead of silently writing a rewrite that changes what the requirement admits.
    fn format_version_replacing(
        &self,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let current = current.as_str();
        self.render_replacing(version, current, RewriteTarget::Update)
    }

    fn package_url(&self, name: &PackageName) -> String {
        crate::registry::crate_url(name.as_str())
    }

    /// Suppresses the hover heading's crates.io link for any source other than plain
    /// [`DependencySource::Registry`] or a verified crates.io mirror (spec FR-014, F2) — a
    /// genuinely different `AlternateRegistry` resolves against a different index entirely,
    /// so [`Self::package_url`]'s crates.io link would point at an unrelated (or simply
    /// nonexistent) public crate once live version data from the real registry renders
    /// beside it. A mirror's crates.io link stays correct: it is crates.io content, just
    /// fetched elsewhere.
    fn suppress_package_url(&self, source: &DependencySource) -> bool {
        !self.source_is_public_registry_content(source)
    }
}

impl DependencyFormatter for CargoFormatter {
    type Dep = CargoDependency;

    /// Security-fix and cooldown-fallback targets keep the full picked version in a tilde
    /// requirement (`~0.7` -> `~0.7.3`), so the floor never drops below `version`.
    fn format_version_replacing_floor_for(
        &self,
        _dep: &CargoDependency,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let current = current.as_str();
        self.render_replacing(version, current, RewriteTarget::Floor)
    }
}

impl RequirementResolution for CargoFormatter {
    fn recognises_bounded_requirement(&self, requirement: BoundedVersionReq<'_>) -> bool {
        semver::VersionReq::parse(requirement.as_str()).is_ok()
    }

    fn is_well_formed_requirement(&self, requirement: &deps_core::VersionReq) -> bool {
        deps_core::lsp_helpers::is_comparator_list(requirement.as_str())
    }

    /// Precise `semver::VersionReq` range semantics (`^`, `~`, comparator lists) through
    /// `CargoGrammar`, the same crate `deps-cargo`'s registry uses for matching, unlike the
    /// default `version_satisfies_requirement` heuristic this method deliberately does not reuse
    /// (see that method's docs). Shared with `deps-swift` (#1495).
    fn compile_bounded_requirement(
        &self,
        requirement: BoundedVersionReq<'_>,
    ) -> Option<Box<dyn RequirementMatcher>> {
        grammar_matcher(CargoGrammar, requirement)
    }

    fn candidate_set(&self, candidates: &[ConcreteVersion]) -> Option<Box<dyn CandidateSet>> {
        Some(grammar_candidates(CargoGrammar, candidates))
    }

    /// Comparator-style requirements (`=1.2.3`, `<2`, `>=1.2, <2`) are judged by the compiled
    /// `semver` matcher (#1660); bare versions keep the default pin heuristic.
    fn is_bounded_requirement_up_to_date(
        &self,
        requirement: BoundedVersionReq<'_>,
        latest: &ConcreteVersion,
    ) -> bool {
        up_to_date_for_comparators_via_compiled_matcher(self, requirement, latest)
    }

    // #1370/#1391: `Cargo.toml`'s own TOML grammar has no placeholder syntax of its own —
    // `RequirementResolution::bounded_requirement_is_placeholder`'s shared default (the
    // `requirement_contains_template_placeholder` detector) already covers the only
    // unresolved shape Cargo has (a value pre-processed and left unexpanded by tooling
    // outside Cargo, e.g. `envsubst`), so no override is needed here (#1380/#1391).
}

impl DiagnosticMessages for CargoFormatter {}

impl DiagnosticPolicy for CargoFormatter {}

impl SourcePolicy for CargoFormatter {
    /// `CargoRegistry` (the value behind `CargoEcosystem::registry()`) routes any
    /// [`DependencySource::AlternateRegistry`] to the alternate index's own
    /// [`crate::sparse::SparseIndexClient`], so it is exactly as resolvable as a plain
    /// [`DependencySource::Registry`] dependency, just against a different index (spec
    /// FR-016) — widening [`SourcePolicy::can_resolve_source`]'s default accordingly.
    fn resolves_alternate_registry(&self) -> bool {
        true
    }

    /// A verified crates.io mirror (`AlternateRegistry { mirrors_public_registry: true, .. }`,
    /// spec plan-1b §1.3, F1/F1b) counts as public-registry content alongside plain
    /// [`DependencySource::Registry`] — Cargo verifies per-version checksum equality
    /// against crates.io for a `[source.crates-io] replace-with` mirror, so its content is
    /// exactly as trustworthy as crates.io's own for OSV scanning and hover-link purposes,
    /// even though the fetch itself goes to the mirror's index, not to crates.io.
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

impl OsvNaming for CargoFormatter {}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::NormalizeName;
    use deps_core::VersionReq;
    use deps_core::lsp_helpers::RequirementGate;
    use deps_core::test_util::recognised;

    const REQUIREMENTS: &[&str] = &[
        "1",
        "1.2",
        "1.2.3",
        "^1.2.3",
        "~1.2",
        "~1.2.3",
        "=1.2.3",
        "<2",
        ">=1.2, <2",
        ">1.0.0-alpha",
        "1.*",
        "1.2.*",
        "*",
        "^0.0.3",
        "^0.3",
        "=1.0.0-beta.1",
        ">=1.0.0-alpha, <1.0.0",
        "1.2.3+build",
        "",
        "not semver",
        "\\(v)",
        "$(Version)",
        "^1.2.3 || ^2.0",
        "1.2.3-",
    ];
    const VERSIONS: &[&str] = &[
        "0.0.3",
        "0.3.1",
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
        "10.0.0",
        "v1.2.3",
        "garbage",
        "",
        "1.2",
    ];

    #[test]
    fn candidate_set_agrees_with_the_matcher() {
        deps_core::test_util::assert_candidate_set_consistent(
            &CargoFormatter,
            REQUIREMENTS,
            VERSIONS,
        );
    }

    /// #1687: only pub treats `+build` as significant; SemVer ecosystems keep ignoring it.
    #[test]
    fn test_build_metadata_stays_ignored_for_pins() {
        use deps_core::lsp_helpers::{BuildMetadataPolicy, RequirementResolution};
        assert_eq!(
            CargoFormatter.build_metadata_policy(),
            BuildMetadataPolicy::Ignored
        );
        assert!(CargoFormatter.is_requirement_up_to_date(
            &deps_core::VersionReq::new("1.2.3+a"),
            &deps_core::ConcreteVersion::new("1.2.3+b"),
        ));
    }

    #[test]
    fn test_tilde_update_keeps_declared_precision_and_floor_keeps_full_version() {
        let dep = crate::types::CargoDependency {
            name: PackageName::new("serde"),
            name_range: deps_core::position::Range::default(),
            version_req: None,
            version_range: None,
            features: Vec::new(),
            features_range: None,
            source: DependencySource::Registry,
            section: crate::types::CargoDependencySection::Dependencies,
            package: None,
            custom_registry_origin: None,
            native_cooldown: None,
        };
        let picked = ConcreteVersion::new("0.10.3");
        assert_eq!(
            CargoFormatter.format_version_replacing(&picked, recognised(&CargoFormatter, "~0.7")),
            "~0.10"
        );
        assert_eq!(
            CargoFormatter.format_version_replacing(&picked, recognised(&CargoFormatter, "~0")),
            "~0"
        );
        assert_eq!(
            CargoFormatter.format_version_replacing(&picked, recognised(&CargoFormatter, "~0.7.1")),
            "~0.10.3"
        );
        assert_eq!(
            CargoFormatter.format_version_replacing_floor_for(
                &dep,
                &picked,
                recognised(&CargoFormatter, "~0.7")
            ),
            "~0.10.3"
        );
        let pre = ConcreteVersion::new("0.10.3-rc.1");
        assert_eq!(
            CargoFormatter.format_version_replacing(&pre, recognised(&CargoFormatter, "~0.7")),
            "~0.10.3-rc.1"
        );
    }

    /// #1990: a partial bare or caret requirement keeps its declared precision on update; the
    /// floor target and a prerelease pick keep the full version.
    #[test]
    fn test_partial_caret_update_keeps_declared_precision_1990() {
        let picked = ConcreteVersion::new("0.10.3");
        for (current, expected) in [
            ("0.7", "0.10"),
            ("1", "0"),
            ("^0.4", "0.10"),
            ("0.7.1", "0.10.3"),
        ] {
            assert_eq!(
                CargoFormatter
                    .format_version_replacing(&picked, recognised(&CargoFormatter, current)),
                expected,
                "{current}"
            );
        }
        assert_eq!(
            CargoFormatter.format_version_replacing(
                &ConcreteVersion::new("1.0.19"),
                recognised(&CargoFormatter, "^0.4")
            ),
            "1.0"
        );
        assert_eq!(
            CargoFormatter.format_version_replacing(
                &ConcreteVersion::new("0.10.3-rc.1"),
                recognised(&CargoFormatter, "0.7")
            ),
            "0.10.3-rc.1"
        );
    }

    // #758: exact-value `EcosystemFormatter` conformance, replacing several hand-written
    // tests. The remaining validate_package_name tests below stay hand-written: they assert
    // on `InvalidPackageName::reason()`'s exact text, or a computed boundary-length name —
    // neither fits a `literal`-only macro list.
    deps_core::formatter_conformance! {
        mod cargo_formatter_conformance;
        build: CargoFormatter;
        package_url: {
            "serde" => "https://crates.io/crates/serde",
            "tokio" => "https://crates.io/crates/tokio",
            "tokio-util" => "https://crates.io/crates/tokio-util",
            "serde-json" => "https://crates.io/crates/serde-json",
            "" => "https://crates.io/crates/",
        };
        // "_private" — a leading underscore is explicitly allowed, unlike a leading digit
        // or "-" (see the `rejects:` list below).
        accepts: ["serde", "tokio-util", "my_crate", "a", "_private"];
        rejects: [
            "",
            // #382 repro: a non-ASCII crate name must be reported as an invalid package
            // name, not silently forwarded to the registry as an "Unknown package".
            "日本語",
            // crates.io's first-character rule: a digit or "-" can never lead a real name —
            // same "falls through to Unknown package" bug shape as #382.
            "1abc", "9serde", "-abc",
            "serde.rs", "serde/util", "serde@1.0", "serde util"
        ];
        version_roundtrip: [
            "1.2.3", "1.2.3" => true,
            "1.2.3", "^1.2" => true,
            "1.2.3", "~1.2" => true,
            "1.2.3", "1" => true,
            "1.2.3", "1.2" => true,
            "1.2.3", "2.0.0" => false,
            "1.2.3", "1.3" => false
        ];
    }

    #[test]
    fn test_source_is_public_registry_content_plain_registry() {
        let formatter = CargoFormatter;
        assert!(formatter.source_is_public_registry_content(&DependencySource::Registry));
    }

    #[test]
    fn test_source_is_public_registry_content_crates_io_mirror() {
        let formatter = CargoFormatter;
        assert!(formatter.source_is_public_registry_content(
            &DependencySource::AlternateRegistry {
                index: "https://mirror.example".into(),
                mirrors_public_registry: true,
            }
        ));
    }

    #[test]
    fn test_source_is_public_registry_content_non_mirror_alternate_is_false() {
        let formatter = CargoFormatter;
        assert!(!formatter.source_is_public_registry_content(
            &DependencySource::AlternateRegistry {
                index: "https://index.mycorp.dev".into(),
                mirrors_public_registry: false,
            }
        ));
    }

    #[test]
    fn test_suppress_package_url_mirror_not_suppressed() {
        let formatter = CargoFormatter;
        assert!(
            !formatter.suppress_package_url(&DependencySource::AlternateRegistry {
                index: "https://mirror.example".into(),
                mirrors_public_registry: true,
            })
        );
    }

    #[test]
    fn test_suppress_package_url_non_mirror_alternate_suppressed() {
        let formatter = CargoFormatter;
        assert!(
            formatter.suppress_package_url(&DependencySource::AlternateRegistry {
                index: "https://index.mycorp.dev".into(),
                mirrors_public_registry: false,
            })
        );
    }

    #[test]
    fn test_format_version() {
        let formatter = CargoFormatter;
        assert_eq!(
            formatter.format_version_for_text_edit(&ConcreteVersion::new("1.0.214")),
            "1.0.214"
        );
        assert_eq!(
            formatter.format_version_for_text_edit(&ConcreteVersion::new("0.1.0")),
            "0.1.0"
        );
    }

    /// Issue #1563: an exact-pinned dependency (`= "1.5.0"`) must keep its `=` operator on
    /// rewrite — the shared `PackageRendering::format_version_replacing` default ignores
    /// `current` and always writes the bare version, which silently turns the exact pin into
    /// an auto-following caret range.
    #[test]
    fn test_format_version_replacing_preserves_exact_pin_operator() {
        let formatter = CargoFormatter;
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("2.0.0"),
                recognised(&formatter, "=1.5.0")
            ),
            "=2.0.0"
        );
    }

    /// A bare (implicit-caret) requirement has no operator to preserve — unaffected by the
    /// #1563 fix, still just the bare version.
    #[test]
    fn test_format_version_replacing_bare_requirement_stays_bare() {
        let formatter = CargoFormatter;
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("2.0.0"),
                recognised(&formatter, "1.5.0")
            ),
            "2.0.0"
        );
    }

    /// A caret-prefixed requirement is not an exact pin — the `=`-only guard must not fire for
    /// it, and the rewrite stays bare (implicit-caret) like the pre-#1563 behavior.
    #[test]
    fn test_format_version_replacing_caret_requirement_stays_bare() {
        let formatter = CargoFormatter;
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("2.0.0"),
                recognised(&formatter, "^1.5.0")
            ),
            "2.0.0"
        );
    }

    /// #1966: an in-range pick on `0`/`^0` must not narrow the range to `0.3.2`.
    #[test]
    fn test_format_version_replacing_zero_caret_in_range_pick_unchanged() {
        let formatter = CargoFormatter;
        for current in ["0", "^0"] {
            assert_eq!(
                formatter.format_version_replacing(
                    &ConcreteVersion::new("0.3.2"),
                    recognised(&formatter, current)
                ),
                current
            );
        }
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.4.0"),
                recognised(&formatter, "0")
            ),
            "1.4.0"
        );
    }

    /// Issue #1566: a tilde requirement (`~1.2.3`, patch-level-only compatible) must keep its
    /// `~` operator on rewrite — collapsing to bare would widen it to Cargo's default caret
    /// (minor-level compatible), silently admitting versions the original requirement excluded.
    #[test]
    fn test_format_version_replacing_preserves_tilde_operator() {
        let formatter = CargoFormatter;
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.2.4"),
                recognised(&formatter, "~1.2.3")
            ),
            "~1.2.4"
        );
    }

    /// Issue #1566: a compound (comma-separated) requirement like `">=1.2, <1.5"` has no
    /// single-operator rewrite that preserves its upper bound — collapsing it to a bare version
    /// would silently re-admit versions (e.g. `1.9.0`) the original requirement excluded via
    /// `<1.5`. Left unchanged instead, so the caller's no-op guard reports it as unplannable
    /// rather than silently changing what the requirement admits.
    #[test]
    fn test_format_version_replacing_compound_requirement_left_unchanged() {
        let formatter = CargoFormatter;
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.4.0"),
                recognised(&formatter, ">=1.2, <1.5")
            ),
            ">=1.2, <1.5"
        );
    }

    /// A compound requirement whose first term happens to start with `=` or `~` must still be
    /// left unchanged — the comma check runs before the single-operator checks, since neither
    /// operator alone can represent the compound requirement's full semantics.
    #[test]
    fn test_format_version_replacing_compound_requirement_with_leading_operator_left_unchanged() {
        let formatter = CargoFormatter;
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.4.0"),
                recognised(&formatter, "~1.2, <1.5")
            ),
            "~1.2, <1.5"
        );
    }

    /// Issue #1577: a wildcard requirement (`1.2.*`) reads as an implicit caret range once
    /// collapsed to a bare version — Cargo has no bare syntax that re-expresses "any patch",
    /// so it is left unchanged instead of silently widened.
    #[test]
    fn test_format_version_replacing_wildcard_requirement_left_unchanged() {
        let formatter = CargoFormatter;
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.4.0"),
                recognised(&formatter, "1.2.*")
            ),
            "1.2.*"
        );
    }

    /// Issue #1577: a single asymmetric bound in either direction is refused as a deliberate
    /// conservative simplification — collapsing `<1.5`/`<=1.5.0` to a bare version would
    /// genuinely widen (silently admit versions above the original upper bound), while
    /// `>1.0`/`>=1.2` are already open-ended above (collapsing them narrows or leaves the
    /// accepted set equivalent, never widens); both directions are refused anyway for one
    /// consistent, easy-to-explain rule.
    #[test]
    fn test_format_version_replacing_single_bound_requirement_left_unchanged() {
        let formatter = CargoFormatter;
        for requirement in ["<1.5", "<=1.5.0", ">1.0", ">=1.2"] {
            assert_eq!(
                formatter.format_version_replacing(
                    &ConcreteVersion::new("1.4.0"),
                    recognised(&formatter, requirement)
                ),
                requirement,
                "expected {requirement:?} to be echoed back unchanged"
            );
        }
    }

    /// impl-critic S2: a bare existence wildcard (`*`) matches every version, so collapsing it
    /// to one concrete version always narrows — unlike a partial wildcard (`1.2.*`), it must
    /// not be refused.
    #[test]
    fn test_format_version_replacing_any_version_wildcard_collapses_to_bare() {
        let formatter = CargoFormatter;
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("2.0.0"),
                recognised(&formatter, "*")
            ),
            "2.0.0"
        );
    }

    /// #1602: the shared conformance helper, deriving `BareMeaning` from `EcosystemId::Cargo` —
    /// a regression guard that this workspace's bounded-range refusal invariant still holds for
    /// the ecosystem #1577/#1584 originally fixed it for.
    #[test]
    fn test_bare_meaning_never_widens_bounded_range() {
        deps_core::conformance::assert_bare_meaning_never_widens_bounded_range(
            &CargoFormatter,
            deps_core::EcosystemId::Cargo,
            &[">=1.0.100, <1.0.150", "1.2.*", "<1.5"],
        );
    }

    /// Boundary pair for `MAX_NAME_LENGTH`: exactly 64 chars accepted, 65 rejected.
    /// Computed (`.repeat(n)`) lengths, so this doesn't fit the `formatter_conformance!`
    /// macro's `literal`-only accepts/rejects lists above.
    #[test]
    fn test_validate_package_name_length_boundary() {
        let formatter = CargoFormatter;
        assert!(formatter.validate_package_name(&"a".repeat(64)).is_ok());
        assert!(formatter.validate_package_name(&"a".repeat(65)).is_err());
    }

    /// The charset check must run before the length check: a non-ASCII name whose
    /// *byte* length exceeds 64 (but character count does not) must report the
    /// charset violation, not a misleading "too long" — and vice versa, the length
    /// check must count `chars()`, not bytes, so it doesn't false-positive here.
    #[test]
    fn test_validate_package_name_long_non_ascii_reports_charset_error() {
        let formatter = CargoFormatter;
        let name = "日".repeat(30); // 30 chars, 90 bytes: over the byte cap, under the char cap
        let err = formatter
            .validate_package_name(&name)
            .expect_err("non-ASCII name must be rejected");
        assert!(
            err.reason().contains("ASCII"),
            "expected a charset error, got: {}",
            err.reason()
        );
    }

    /// Regression: `validate_package_name` must use `sparse::is_safe_crate_name_charset`
    /// (charset only), not `sparse::is_safe_crate_name` (charset + a 128-byte
    /// URL-safety cap unrelated to this diagnostic) — a charset-valid name over 128
    /// bytes must reach this method's own `MAX_NAME_LENGTH` check and report "too
    /// long", not the wrong "invalid characters" reason from the bundled-length
    /// predicate.
    #[test]
    fn test_validate_package_name_over_128_bytes_reports_length_error_not_charset() {
        let formatter = CargoFormatter;
        let name = "a".repeat(130);
        let err = formatter
            .validate_package_name(&name)
            .expect_err("over-length name must be rejected");
        assert!(
            err.reason().contains("exceed"),
            "expected a length error, got: {}",
            err.reason()
        );
    }

    #[test]
    fn test_default_normalize_is_identity() {
        let formatter = CargoFormatter;
        assert_eq!(
            formatter.normalize_package_name(&PackageName::new("serde")),
            deps_core::NormalizedName::for_test("serde")
        );
        assert_eq!(
            formatter.normalize_package_name(&PackageName::new("tokio-util")),
            deps_core::NormalizedName::for_test("tokio-util")
        );
    }

    #[test]
    fn test_default_yanked_message() {
        let formatter = CargoFormatter;
        assert_eq!(formatter.yanked_message(), "This version has been yanked");
        assert_eq!(formatter.yanked_label(), "*(yanked)*");
    }

    #[test]
    fn test_compile_requirement_satisfiable() {
        let formatter = CargoFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new("^1.0"))
            .expect("valid semver requirement must compile");
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.5.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("2.0.0")), Some(false));
    }

    /// The compiled matcher itself carries `strict_prerelease_exclusion` (#1478).
    #[test]
    fn test_compile_requirement_matcher_opts_into_strict_prerelease_exclusion() {
        let formatter = CargoFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new("^1.0"))
            .expect("valid semver requirement must compile");
        assert!(matcher.strict_prerelease_exclusion());
    }

    #[test]
    fn test_compile_requirement_unparseable_requirement_returns_none() {
        let formatter = CargoFormatter;
        assert!(
            formatter
                .compile_requirement(&VersionReq::new("not a semver req"))
                .is_none()
        );
    }

    #[test]
    fn test_compile_requirement_unparseable_candidate_is_skipped() {
        let formatter = CargoFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new("^1.0"))
            .unwrap();
        assert_eq!(
            matcher.matches(&ConcreteVersion::new("not-a-version")),
            None
        );
    }

    /// §3.1 worked example: an ordinary comparator-list requirement, which
    /// `version_satisfies_requirement`'s loose heuristic (no `^`/`~` prefix, three dot
    /// segments so `is_partial_version` is false) incorrectly rejects. The precise
    /// `compile_bounded_requirement` matcher must accept it.
    #[test]
    fn test_compile_requirement_comparator_list_satisfiable() {
        let formatter = CargoFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new(">=1.0, <2.0"))
            .unwrap();
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.5.0")), Some(true));
    }

    /// §3.3 case: `~1.0.999` and latest `1.0.214` share major/minor, so the loose
    /// `is_same_major_minor`-based heuristic (and the removed `status == Outdated` gate)
    /// would treat this as up to date. The precise matcher must reject it — patch `999`
    /// is not published.
    #[test]
    fn test_compile_requirement_tilde_mistyped_patch_is_unsatisfiable() {
        let formatter = CargoFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new("~1.0.999"))
            .unwrap();
        assert_eq!(
            matcher.matches(&ConcreteVersion::new("1.0.214")),
            Some(false)
        );
    }

    fn cargo_up_to_date(requirement: &str, latest: &str) -> bool {
        CargoFormatter
            .is_requirement_up_to_date(&VersionReq::new(requirement), &ConcreteVersion::new(latest))
    }

    /// Bare pins keep the default heuristic: an exact bump is outdated.
    #[test]
    fn test_is_requirement_up_to_date_bare_pin_stays_outdated() {
        for requirement in ["=1.0.228", "1.0.228"] {
            assert!(
                !cargo_up_to_date(requirement, "1.0.229"),
                "{requirement:?} must stay outdated against 1.0.229"
            );
        }
    }

    /// #1660: comparator shapes that admit `latest` are up to date.
    #[test]
    fn test_is_requirement_up_to_date_comparators_admitting_latest() {
        for (requirement, latest) in [
            ("=1.2.3", "1.2.3"),
            ("<2", "1.5.0"),
            (">=1.2, <2", "1.5.0"),
            (">=1.2,<2", "1.5.0"),
            (">= 1.2, < 2", "1.5.0"),
            (">=1.0", "1.5.0"),
            (">=1.2, <2", "1.5.0-beta.1"),
            ("^1.2, <2", "1.5.0"),
            ("^1.5, <1.9", "1.4.9"),
            ("^1.5, <1.9", "1.5.0"),
            ("> 1.0", "1.5.0"),
            ("  =1.2.3", "1.2.3"),
            ("<2", "1.9.9-rc.1"),
            (">=1.*", "1.5.0"),
            ("=1.2.3", "1.2.3-beta.1"),
        ] {
            assert!(
                cargo_up_to_date(requirement, latest),
                "{requirement:?} must be up to date against {latest}"
            );
        }
    }

    #[test]
    fn test_is_requirement_up_to_date_comparators_excluding_latest() {
        for (requirement, latest) in [
            ("<2", "2.0.0"),
            (">=1.2, <2", "2.1.0"),
            ("=1.2.3", "1.2.4"),
            ("<=1.5", "1.6.0"),
            (">=1.2, <2", "2.0.0-beta.1"),
            ("^1.5, <1.9", "1.9.5"),
            (">1.5.0", "1.5.0"),
            (">1.9", "1.5.0"),
            ("<2", "2.0.0-rc.1"),
            (">=2.*", "1.5.0"),
        ] {
            assert!(
                !cargo_up_to_date(requirement, latest),
                "{requirement:?} must be outdated against {latest}"
            );
        }
    }

    /// #1622 S2 must survive: a caret's lower-bound floor never makes `latest` outdated.
    #[test]
    fn test_is_requirement_up_to_date_caret_floor_ignored() {
        assert!(cargo_up_to_date("^1.5", "1.4.9"));
    }

    #[test]
    fn test_is_requirement_up_to_date_malformed_and_oversized_comparators() {
        assert!(!cargo_up_to_date(">=1.2 <", "1.5.0"));
        let oversized = format!(
            ">={}",
            "1".repeat(deps_core::lsp_helpers::MAX_REQUIREMENT_LEN)
        );
        assert!(cargo_up_to_date(&oversized, "1.5.0"));
    }

    #[test]
    fn latest_satisfying_is_the_newest_listed_unyanked_match() {
        use deps_core::lsp_helpers::{LatestSatisfying, latest_satisfying};
        use deps_core::{ConcreteVersion, PackageVersions, RemovalStatus, VersionReq};

        let available: Vec<_> = ["2.0.0", "1.3.0", "1.2.0"].map(ConcreteVersion::new).into();
        let versions = PackageVersions::new(ConcreteVersion::new("2.0.0"), available.into())
            .with_yanked(
                vec![(
                    ConcreteVersion::new("1.3.0"),
                    RemovalStatus::from_yanked(true),
                )]
                .into(),
            );
        let pick = |requirement: &str| {
            latest_satisfying(
                &CargoFormatter,
                &VersionReq::new(requirement),
                &versions,
                None,
            )
        };

        assert_eq!(
            pick("^1"),
            LatestSatisfying::Listed(ConcreteVersion::new("1.2.0"))
        );
        assert_eq!(pick("^3"), LatestSatisfying::NoneListed);
        assert_eq!(pick("not a requirement"), LatestSatisfying::Unmodellable);
    }
}
