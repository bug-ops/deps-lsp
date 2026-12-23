use crate::requirement::{PoetryRequirement, RewriteShape, parse_requirement, rewrite_shape};
use crate::types::{PypiDependency, PypiIndexRoute};
use deps_core::ConcreteVersion;
use deps_core::Dependency;
use deps_core::InvalidPackageName;
use deps_core::NormalizeName;
use deps_core::PackageName;
use deps_core::lsp_helpers::{
    BoundedVersionReq, CandidateSet, DependencyFormatter, DiagnosticMessages, DiagnosticPolicy,
    OsvNaming, PackageNaming, PackageRendering, RecognisedRequirement, RequirementMatcher,
    RequirementResolution, SourcePolicy, VersionGrammar, grammar_candidates, grammar_matcher,
};
use deps_core::osv::{NonPublicRoute, OsvPackageName};
use pep440_rs::{Operator, Version};
use std::str::FromStr;

/// PyPI's version grammar: PEP 440 versions against unions of PEP 440 specifier sets, with
/// Poetry's shapes translated into them (see [`parse_requirement`]).
#[derive(Clone, Copy)]
struct Pep440Grammar;

impl VersionGrammar for Pep440Grammar {
    type Version = Version;
    type Compiled = PoetryRequirement;

    fn parse_version(&self, version: &ConcreteVersion) -> Option<Version> {
        Version::from_str(version.as_str()).ok()
    }

    /// `None` for an unresolved requirement, one [`parse_requirement`] cannot read, or one that
    /// names a [local version identifier]: such a requirement is only satisfiable by custom or
    /// alternate indexes (e.g. the PyTorch wheel index), not the default registry the candidates
    /// come from, so an empty match set would not mean it is unsatisfiable everywhere.
    ///
    /// [local version identifier]: https://peps.python.org/pep-0440/#local-version-identifiers
    fn compile(&self, requirement: BoundedVersionReq<'_>) -> Option<PoetryRequirement> {
        if PypiFormatter.bounded_requirement_is_unresolved(requirement) {
            return None;
        }
        let specs = parse_requirement(requirement.as_str())?;
        if specs.specifiers().any(|spec| spec.version().is_local()) {
            return None;
        }
        Some(specs)
    }

    fn satisfies(&self, compiled: &PoetryRequirement, version: &Version) -> bool {
        compiled.contains(version)
    }

    /// PEP 440's own pre-release handling is not SemVer 2.0.0's (#299) — must not opt in.
    fn strict_prerelease_exclusion(&self, _: &PoetryRequirement) -> bool {
        false
    }

    /// Fix-cycle (#1571): a `!=`/`!=X.*` specifier's own [`pep440_rs::VersionSpecifier::contains`]
    /// already returns `false` exactly for the version(s) it bans — reusing it here (rather than
    /// re-deriving the ban from `compiled.contains`, which folds every specifier together) is the
    /// same precise comparator `satisfies` uses, scoped to only the exclusion-shaped specifiers.
    /// In a union a ban in any branch counts (see [`PoetryRequirement::explicitly_excludes`]).
    fn explicitly_excludes(&self, compiled: &PoetryRequirement, version: &Version) -> bool {
        compiled.explicitly_excludes(version)
    }
}

/// [`EcosystemFormatter`](deps_core::lsp_helpers::EcosystemFormatter) implementation for PyPI.
pub struct PypiFormatter;

impl PackageNaming for PypiFormatter {
    fn normalized_spelling(&self, name: &PackageName) -> String {
        crate::name::normalize(name.as_str())
    }

    fn validate_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        // PEP 508: ^([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])$
        let valid = !name.is_empty()
            && name
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            && name
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric())
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));

        valid.ok_or_else(|| {
            InvalidPackageName::new(
                "must match PEP 508 name pattern ^([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])$",
            )
        })
    }
}

impl PackageRendering for PypiFormatter {
    fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
        let version = version.as_str();
        let next_major = version
            .split('.')
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .and_then(|v| v.checked_add(1))
            .unwrap_or(1);

        format!(">={version},<{next_major}")
    }

    /// Since #1391, `current` is never a placeholder here — the sole production caller,
    /// [`deps_core::edit::replacement_text`], gates on
    /// [`RequirementResolution::bounded_requirement_is_placeholder`] first. PEP 621
    /// `dependencies = [...]` array entries could never reach this anyway: an unresolved
    /// `${VAR}` there already fails PEP 440 dependency-specifier parsing at `parse_manifest`
    /// time, so the whole line is dropped before a dependency (and thus `current`) ever exists.
    ///
    /// A Poetry bare, `^` or `~` requirement keeps its operator, and `^`/`~` also keep their
    /// precision, which sets the width of the range. A `||` union is returned unchanged: no
    /// single version replaces its branches without dropping some, so the planner reports it
    /// as a no-op rewrite instead of writing.
    fn format_version_replacing(
        &self,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let current = current.as_str();
        if parse_requirement(current).is_some_and(|requirement| requirement.is_union()) {
            return current.to_owned();
        }
        let version = version.as_str();
        match rewrite_shape(current) {
            Some(RewriteShape::Exact) => return version.to_string(),
            Some(RewriteShape::EqualsSign) => return format!("={version}"),
            Some(RewriteShape::Caret(source)) => {
                return at_source_precision('^', &source, version);
            }
            Some(RewriteShape::Tilde(source)) => {
                return at_source_precision('~', &source, version);
            }
            None => {}
        }
        let terms: Vec<&str> = current.trim().split(',').map(str::trim).collect();

        if terms.iter().any(|t| t.starts_with("===")) {
            return format!("==={version}");
        }

        if let Some(term) = terms.iter().find(|t| t.starts_with("==")) {
            return match term.strip_circumfix("==", ".*") {
                Some(base) => {
                    let candidate = truncate_release_to_match(base, version)
                        .map(|truncated| format!("=={truncated}.*"))
                        .unwrap_or_else(|| format!("=={version}"));
                    // Truncating `version` back down to the wildcard's own
                    // precision can reproduce `current` byte-for-byte (e.g.
                    // `==1.0.*` stays `==1.0.*` for a 1.0.2 fix) even though
                    // the wildcard still admits the vulnerable range it
                    // started from — fall back to the untruncated exact pin
                    // rather than silently no-oping a live finding.
                    if candidate == *term {
                        format!("=={version}")
                    } else {
                        candidate
                    }
                }
                None => format!("=={version}"),
            };
        }

        if let Some(term) = terms.iter().find(|t| t.starts_with("~=")) {
            let rest = term.strip_prefix("~=").unwrap_or_default().trim();
            let release_len = Version::from_str(rest)
                .map(|v| v.release().len())
                .unwrap_or(0);
            return if release_len >= 2 {
                let candidate = truncate_release_to_match(rest, version)
                    .map(|truncated| format!("~={truncated}"))
                    .unwrap_or_else(|| format!("~={version}"));
                // Same no-op fallback as the `==` wildcard case above.
                if candidate == *term {
                    format!("~={version}")
                } else {
                    candidate
                }
            } else {
                // `~=3` has a single release segment, which is not valid PEP 440
                // on its own — don't emit another invalid pin.
                self.format_version_for_text_edit(&ConcreteVersion::new(version))
            };
        }

        self.format_version_for_text_edit(&ConcreteVersion::new(version))
    }

    fn package_url(&self, name: &PackageName) -> String {
        crate::registry::package_url(name.as_str())
    }
}

impl RequirementResolution for PypiFormatter {
    fn recognises_bounded_requirement(&self, requirement: BoundedVersionReq<'_>) -> bool {
        parse_requirement(requirement.as_str()).is_some()
    }

    fn is_well_formed_requirement(&self, requirement: &deps_core::VersionReq) -> bool {
        deps_core::lsp_helpers::is_comparator_list(requirement.as_str())
    }

    /// Any specifier other than `<`, `<=`, `!=` whose PEP 440 version is a pre-release or
    /// dev release, so `2.0rc1` and `2.0.0rc1` are recognised as the same opt-in.
    fn requirement_opts_into_prereleases(&self, requirement: BoundedVersionReq<'_>) -> bool {
        parse_requirement(requirement.as_str()).is_some_and(|specs| {
            specs.specifiers().any(|spec| {
                !matches!(
                    spec.operator(),
                    Operator::LessThan
                        | Operator::LessThanEqual
                        | Operator::NotEqual
                        | Operator::NotEqualStar
                ) && spec.version().any_prerelease()
            })
        })
    }

    fn version_satisfies_bounded_requirement(
        &self,
        version: &ConcreteVersion,
        requirement: BoundedVersionReq<'_>,
    ) -> bool {
        let Ok(ver) = Version::from_str(version.as_str()) else {
            return false;
        };

        let Some(specs) = parse_requirement(requirement.as_str()) else {
            return false;
        };

        specs.contains(&ver)
    }

    /// Compiles `requirement` via `pep440_rs::VersionSpecifiers` — the same crate and the
    /// same precise contains-check `version_satisfies_requirement` above already uses, so
    /// this is not a new comparator, just its result cached across candidates instead of
    /// reparsed per call.
    ///
    /// Returns `None` when any specifier pins a PEP 440 [local version identifier]
    /// (e.g. `torch==2.0.1+cu118`). Local versions are conventionally published only on
    /// custom/alternate indexes (e.g. the PyTorch wheel index), not the default registry
    /// this matcher checks candidates against — so an empty match set there does not mean
    /// the requirement is unsatisfiable everywhere, and the diagnostic would be a false
    /// positive.
    ///
    /// [local version identifier]: https://peps.python.org/pep-0440/#local-version-identifiers
    fn compile_bounded_requirement(
        &self,
        requirement: BoundedVersionReq<'_>,
    ) -> Option<Box<dyn RequirementMatcher>> {
        grammar_matcher(Pep440Grammar, requirement)
    }

    fn candidate_set(&self, candidates: &[ConcreteVersion]) -> Option<Box<dyn CandidateSet>> {
        Some(grammar_candidates(Pep440Grammar, candidates))
    }

    // #1370/#1374/#1379/#1391: PyPI's requirement grammar has no placeholder syntax of its
    // own — `RequirementResolution::bounded_requirement_is_placeholder`'s shared default (the
    // `requirement_contains_template_placeholder` detector) already covers the only
    // unresolved shape PyPI has, so no override is needed here. A PEP 621
    // `dependencies = [...]` entry carrying this shape already fails PEP 440 parsing and is
    // dropped before a dependency exists; a `[tool.poetry.dependencies]` table entry has no
    // such upstream validation, so the shared default is that case's sole line of defense.
}

impl DiagnosticMessages for PypiFormatter {}

impl DiagnosticPolicy for PypiFormatter {}

impl SourcePolicy for PypiFormatter {
    /// FR-009: widens [`SourcePolicy::can_resolve_source`] to a resolved `AlternateRegistry`
    /// (private-index) source, in addition to the plain public `Registry` default — mirrors
    /// `NpmFormatter::resolves_alternate_registry` exactly. `CustomRegistry` (an unresolved
    /// or invalid explicit index — FR-006) is deliberately not accepted here: it falls
    /// through to the default `is_version_resolvable() == false`, keeping the existing
    /// fail-closed gate intact.
    ///
    /// Known cosmetic limitation (M1, not fixed): a plain dependency in an extras-only file
    /// (FR-005(b)) is classified `AlternateRegistry` at parse time, before the winning hop
    /// is known — if it actually resolves via the implicit public fallback, its `pypi.org`
    /// hover link is still suppressed by `PackageRendering::suppress_package_url` (correct
    /// for the private-index case this feature exists for, cosmetically over-cautious only
    /// for this one edge case). Accepted for phase 1; documented in `ECOSYSTEM_GUIDE.md`.
    fn resolves_alternate_registry(&self) -> bool {
        true
    }
}

impl OsvNaming for PypiFormatter {}

impl DependencyFormatter for PypiFormatter {
    type Dep = PypiDependency;

    /// Keeps the whitespace the manifest wrote inside the specifier.
    fn format_version_replacing_for(
        &self,
        dep: &PypiDependency,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let rendered = self.format_version_replacing(version, current);
        if rendered == current.as_str() {
            return rendered;
        }
        dep.spacing.apply(&rendered)
    }

    /// A Poetry `^`/`~` requirement names the whole `version`: truncating it would admit older
    /// releases than the target.
    fn format_version_replacing_floor_for(
        &self,
        dep: &PypiDependency,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        match rewrite_shape(current.as_str()) {
            Some(RewriteShape::Caret(_)) => format!("^{version}"),
            Some(RewriteShape::Tilde(_)) => format!("~{version}"),
            Some(RewriteShape::Exact | RewriteShape::EqualsSign) | None => {
                self.format_version_replacing_for(dep, version, current)
            }
        }
    }

    fn is_position_on_dependency(
        &self,
        dep: &PypiDependency,
        position: deps_core::position::Position,
    ) -> bool {
        let name_range = dep.name_range();
        let version_range = dep.version_range();

        // A continued requirement writes its specifier on a later line.
        if position.line != name_range.start.line {
            return version_range.is_some_and(|r| {
                position.line == r.start.line
                    && position.character >= r.start.character.saturating_sub(2)
                    && position.character <= r.end.character.saturating_add(2)
            });
        }

        let end_char = version_range
            .filter(|r| r.end.line == name_range.start.line)
            .map_or(name_range.end.character, |r| r.end.character);

        let start_char = name_range.start.character.saturating_sub(2);
        let end_char = end_char.saturating_add(2);

        position.character >= start_char && position.character <= end_char
    }

    /// A dependency routed through any configured index (a replacing `index-url`, uv `default`,
    /// an extra or supplemental index, a named source) is an unverified mirror whose skipped
    /// OSV scan is reported (#1947, #2372); a dependency with no index route is
    /// private, reported only when its source is a registry (#2423).
    fn non_public_route(&self, dep: &PypiDependency) -> NonPublicRoute {
        match dep.index_route() {
            Some(
                PypiIndexRoute::ReplacesPublic
                | PypiIndexRoute::SupplementsPublic
                | PypiIndexRoute::NamedSource,
            ) => NonPublicRoute::UnverifiedMirror,
            None => NonPublicRoute::Private,
        }
    }

    /// OSV records PyPI package names in their PEP 503 normalized form
    /// (`affected[].package.name` is always lowercase with runs of `-`/`_`/`.`
    /// collapsed to `-`), and the advisory matcher compares it with `==` against
    /// the queried name. A manifest spelling (`Werkzeug`, `Flask_Cors`) must therefore
    /// be normalized, or the equality filter misses and unrelated packages named in a
    /// multi-package record leak their fixes.
    ///
    /// `None` for a name that fails PEP 508 validation (a separator-only Poetry key such as
    /// `---` would normalize to an empty string): OSV rejects an empty query name and fails
    /// the whole batch with it, silently dropping every sibling dependency's advisories.
    fn osv_package_name(&self, dep: &PypiDependency) -> Option<OsvPackageName> {
        self.validate_package_name(dep.name().as_str()).ok()?;
        OsvPackageName::new_or_skip(self.normalize_package_name(dep.name()).into_string())
    }
}

/// `target` behind `operator`, cut to the precision of `source`.
///
/// The full `target` is written when the cut text would no longer admit it (a pre-release or an
/// epoch, which truncation drops) or would repeat `source`, which action lists drop as no edit.
fn at_source_precision(operator: char, source: &Version, target: &str) -> String {
    let source = source.to_string();
    truncate_release_to_match(&source, target)
        .filter(|truncated| *truncated != source)
        .map(|truncated| format!("{operator}{truncated}"))
        .filter(|candidate| {
            Version::from_str(target).is_ok_and(|target| {
                parse_requirement(candidate).is_some_and(|specs| specs.contains(&target))
            })
        })
        .unwrap_or_else(|| format!("{operator}{target}"))
}

/// Truncates `latest`'s PEP 440 release segments to the same segment count
/// as `source_version`'s release, joined with `.`. Returns `None` if either
/// fails to parse, or `latest` has fewer release segments than
/// `source_version` (in which case the caller falls back to the untruncated
/// version rather than losing precision).
fn truncate_release_to_match(source_version: &str, latest: &str) -> Option<String> {
    let source_release_len = Version::from_str(source_version).ok()?.release().len();
    let latest_release = Version::from_str(latest).ok()?;
    let latest_release = latest_release.release();
    if latest_release.len() < source_release_len {
        return None;
    }
    // Guarded by the `latest_release.len() < source_release_len` early return above.
    #[expect(
        clippy::indexing_slicing,
        reason = "the early return above guarantees the length"
    )]
    let truncated = &latest_release[..source_release_len];
    Some(
        truncated
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::VersionReq;
    use deps_core::lsp_helpers::{RequirementGate, RequirementStatus};
    use deps_core::test_util::recognised;

    const REQUIREMENTS: &[&str] = &[
        ">=1.0",
        ">=1.0,<2.0",
        "==1.2.3",
        "==1.2.*",
        "~=1.2",
        "~=1.2.3",
        "!=1.5.0",
        ">=1.0,!=1.5.0,<2.0",
        "!=1.*",
        ">1.0.0a1",
        ">=1.0.0rc1",
        "<2.0.0.dev1",
        "===1.2.3",
        "==1.2.3+local",
        ">=1.0+cpu",
        "",
        "not a spec",
        "{{ version }}",
        "$(Version)",
        "==1.0.0.post1",
        ">=1!1.0",
        "<=0.9",
        "1.2.3",
        "1.2.*",
        "*",
        "^1.2",
        "^0.9",
        "~1.0",
        "^1.0.0rc1",
        "^1 || ^2",
    ];
    const VERSIONS: &[&str] = &[
        "0.9",
        "1.0",
        "1.0.0a1",
        "1.0.0rc1",
        "1.0.0.post1",
        "1.2.3",
        "1.2.3+local",
        "1.2.4",
        "1.5.0",
        "1.9.9",
        "2.0.0",
        "2.0.0.dev1",
        "1!1.0",
        "1.0.0-beta",
        "garbage",
        "",
        "1.0.legacy",
    ];

    #[test]
    fn candidate_set_agrees_with_the_matcher() {
        deps_core::test_util::assert_candidate_set_consistent(
            &PypiFormatter,
            REQUIREMENTS,
            VERSIONS,
        );
    }

    /// FR-009: `Registry` and `AlternateRegistry` both resolve; `CustomRegistry` and every
    /// non-registry source stay fail-closed via the default `is_version_resolvable()`.
    #[test]
    fn test_can_resolve_source() {
        let formatter = PypiFormatter;
        assert!(formatter.can_resolve_source(&deps_core::DependencySource::Registry));
        assert!(
            formatter.can_resolve_source(&deps_core::DependencySource::AlternateRegistry {
                index: "pypi-chain:deadbeef".to_string(),
                mirrors_public_registry: false,
            })
        );
        assert!(
            !formatter.can_resolve_source(&deps_core::DependencySource::CustomRegistry {
                url: "https://pypi.mycorp.example/simple".to_string(),
            })
        );
    }

    /// Validator finding #2 (security H2): a private-index (`AlternateRegistry`) dependency's
    /// hover must suppress the `pypi.org` project link; a plain public-registry dependency
    /// must not.
    #[test]
    fn test_suppress_package_url() {
        let formatter = PypiFormatter;
        assert!(!formatter.suppress_package_url(&deps_core::DependencySource::Registry));
        assert!(
            formatter.suppress_package_url(&deps_core::DependencySource::AlternateRegistry {
                index: "pypi-chain:deadbeef".to_string(),
                mirrors_public_registry: false,
            })
        );
        assert!(
            formatter.suppress_package_url(&deps_core::DependencySource::CustomRegistry {
                url: "https://pypi.mycorp.example/simple".to_string(),
            })
        );
    }

    #[test]
    fn test_normalize_package_name() {
        let formatter = PypiFormatter;
        assert_eq!(
            formatter.normalize_package_name(&PackageName::new("requests")),
            deps_core::NormalizedName::for_test("requests")
        );
        assert_eq!(
            formatter.normalize_package_name(&PackageName::new("Django-REST-Framework")),
            deps_core::NormalizedName::for_test("django-rest-framework")
        );
        assert_eq!(
            formatter.normalize_package_name(&PackageName::new("My-Package")),
            deps_core::NormalizedName::for_test("my-package")
        );
        assert_eq!(
            formatter.normalize_package_name(&PackageName::new("zope.interface")),
            deps_core::NormalizedName::for_test("zope-interface")
        );
    }

    #[test]
    fn test_format_version() {
        let formatter = PypiFormatter;
        assert_eq!(
            formatter.format_version_for_text_edit(&ConcreteVersion::new("1.2.3")),
            ">=1.2.3,<2"
        );
        assert_eq!(
            formatter.format_version_for_text_edit(&ConcreteVersion::new("2.28.0")),
            ">=2.28.0,<3"
        );
        assert_eq!(
            formatter.format_version_for_text_edit(&ConcreteVersion::new("0.1.0")),
            ">=0.1.0,<1"
        );
    }

    #[test]
    fn test_format_version_overflow_protection() {
        let formatter = PypiFormatter;
        // u32::MAX should not overflow, checked_add returns None
        assert_eq!(
            formatter.format_version_for_text_edit(&ConcreteVersion::new("4294967295.0.0")),
            ">=4294967295.0.0,<1"
        );
    }

    // #758: exact-value `EcosystemFormatter` conformance, replacing test_package_url,
    // test_validate_package_name_accepts_valid_names, test_validate_package_name_rejects_invalid_names,
    // test_version_satisfies_pep440, test_version_satisfies_invalid_version, and
    // test_version_satisfies_invalid_specifier.
    deps_core::formatter_conformance! {
        mod pypi_formatter_conformance;
        build: PypiFormatter;
        package_url: {
            "requests" => "https://pypi.org/project/requests",
            "django" => "https://pypi.org/project/django",
        };
        accepts: ["zope.interface", "Django", "a", "my-package_1.0"];
        rejects: ["---", "-x", "x-", "a b", ""];
        version_roundtrip: [
            "1.2.3", ">=1.0,<2" => true,
            "2.28.0", ">=2.0" => true,
            "1.0.0", "==1.0.0" => true,
            "1.2.0", "~=1.2.0" => true,
            "2.0.0", ">=1.0,<2" => false,
            "0.9.0", ">=1.0" => false,
            "not-a-version", ">=1.0" => false,
            "1.0.0", "not-a-specifier" => false
        ];
    }

    #[test]
    fn bare_poetry_version_equal_to_latest_is_up_to_date() {
        let status = |requirement: &str, latest: &str| {
            PypiFormatter
                .requirement_status(&VersionReq::new(requirement), &ConcreteVersion::new(latest))
        };
        for (requirement, latest) in [
            ("2.34.2", "2.34.2"),
            ("2.34", "2.34.0"),
            ("2.34.*", "2.34.2"),
            ("*", "2.34.2"),
            ("^2.19.0", "2.34.2"),
            ("~2.34", "2.34.2"),
        ] {
            assert_eq!(
                status(requirement, latest),
                RequirementStatus::UpToDate,
                "{requirement} vs {latest}"
            );
        }
        for (requirement, latest) in [
            ("2.34.1", "2.34.2"),
            ("2.33.*", "2.34.2"),
            ("^1.0", "2.34.2"),
            ("~2.33", "2.34.2"),
        ] {
            assert_eq!(
                status(requirement, latest),
                RequirementStatus::Outdated,
                "{requirement} vs {latest}"
            );
        }
    }

    #[test]
    fn poetry_caret_and_tilde_already_admit_a_fix_inside_their_range() {
        let resolves = |requirement: &str, fix: &str| {
            PypiFormatter.requirement_already_resolves_to(
                &VersionReq::new(requirement),
                &ConcreteVersion::new(fix),
            )
        };
        assert!(resolves("^2.19.0", "2.33.0"));
        assert!(resolves("~2.19", "2.19.5"));
        assert!(!resolves("~2.19", "2.33.0"));
        assert!(!resolves("^0.2.3", "0.3.0"));
        assert!(!resolves("2.19.0", "2.33.0"));
    }

    #[test]
    fn poetry_pre_release_requirement_opts_into_pre_releases() {
        let opts_in = |requirement: &str| {
            let requirement = VersionReq::new(requirement);
            PypiFormatter
                .requirement_opts_into_prereleases(BoundedVersionReq::new(&requirement).unwrap())
        };
        assert!(opts_in("^2.0.0rc1"));
        assert!(opts_in("2.0.0b1"));
        assert!(!opts_in("^2.0"));
    }

    #[test]
    fn poetry_rewrite_keeps_the_operator_and_precision() {
        for (current, target, expected) in [
            ("2.30.0", "2.31.0", "2.31.0"),
            ("2.30", "2.31.1", "2.31.1"),
            ("^2.19", "2.31.0", "^2.31"),
            ("^ 2.19.0", "2.31.0", "^2.31.0"),
            ("~2.19.0", "2.31.0", "~2.31.0"),
            ("~1", "2.31.0", "~2"),
            ("^0", "0.5.1", "^0.5.1"),
            ("~2.34", "2.34.2", "~2.34.2"),
            ("^0.2", "0.5.1", "^0.5"),
            ("^2.19.0.1", "2.31.0", "^2.31.0"),
            ("~2.19", "2.31.0rc1", "~2.31.0rc1"),
            ("^1", "1!2.0", "^1!2.0"),
        ] {
            let rewritten = PypiFormatter.format_version_replacing(
                &ConcreteVersion::new(target),
                recognised(&PypiFormatter, current),
            );
            assert_eq!(rewritten, expected, "{current} -> {target}");
        }
    }

    /// Shapes with no operator to keep are rewritten like any other requirement.
    #[test]
    fn other_poetry_shapes_use_the_pep440_rewrite() {
        for current in ["*", "2.19.*", "^2.19,<2.20", "^2.19,", ">=2.0 <2.20"] {
            let rewritten = PypiFormatter.format_version_replacing(
                &ConcreteVersion::new("2.33.0"),
                recognised(&PypiFormatter, current),
            );
            assert_eq!(rewritten, ">=2.33.0,<3", "{current}");
        }
    }

    /// A `||` union is returned unchanged, which the planner reports as a no-op rewrite.
    #[test]
    fn union_requirements_are_not_rewritten() {
        for current in ["^1 || ^2", "^1 | ^2", ">=1,<2 || >=3"] {
            let rewritten = PypiFormatter.format_version_replacing(
                &ConcreteVersion::new("2.33.0"),
                recognised(&PypiFormatter, current),
            );
            assert_eq!(rewritten, current);
        }
    }

    #[test]
    fn pep440_rewrite_is_unaffected_by_poetry_shapes() {
        let rewrite = |current: &str| {
            PypiFormatter.format_version_replacing(
                &ConcreteVersion::new("4.0.0"),
                recognised(&PypiFormatter, current),
            )
        };
        for (current, expected) in [
            ("", ">=4.0.0,<5"),
            (">=1.0", ">=4.0.0,<5"),
            (">= 1.0, < 2.0", ">=4.0.0,<5"),
            ("!=1.5", ">=4.0.0,<5"),
            ("==1.0", "==4.0.0"),
        ] {
            assert_eq!(rewrite(current), expected, "{current}");
        }
        assert!(PypiFormatter.recognise_requirement("~=3").is_none());
    }

    #[test]
    fn test_compile_requirement_satisfiable() {
        let formatter = PypiFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new(">=1.0,<2.0"))
            .expect("valid PEP 440 specifier must compile");
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.5.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("2.0.0")), Some(false));
    }

    #[test]
    fn test_compile_requirement_unparseable_requirement_returns_none() {
        let formatter = PypiFormatter;
        assert!(
            formatter
                .compile_requirement(&VersionReq::new("not-a-specifier"))
                .is_none()
        );
    }

    #[test]
    fn test_compile_requirement_local_version_returns_none() {
        let formatter = PypiFormatter;
        assert!(
            formatter
                .compile_requirement(&VersionReq::new("==2.0.1+cu118"))
                .is_none()
        );
    }

    #[test]
    fn test_compile_requirement_unparseable_candidate_is_skipped() {
        let formatter = PypiFormatter;
        let matcher = formatter
            .compile_requirement(&VersionReq::new(">=1.0"))
            .unwrap();
        assert_eq!(matcher.matches(&ConcreteVersion::new("2011k")), None);
    }

    #[test]
    fn test_default_yanked_message() {
        let formatter = PypiFormatter;
        assert_eq!(formatter.yanked_message(), "This version has been yanked");
        assert_eq!(formatter.yanked_label(), "*(yanked)*");
    }

    #[test]
    fn test_osv_version_to_native_round_trips_through_own_parser() {
        // Critic S2 gate: `osv_version_to_native` is identity for PyPI (OSV
        // records use PEP 440 verbatim), so the version it hands to
        // `format_version_for_text_edit` — which expands it into a
        // `>=v,<next-major` range, unlike the identity edit most other
        // ecosystems use — must itself satisfy the requirement text that
        // edit produces.
        let formatter = PypiFormatter;
        let osv_version = deps_core::osv::OsvVersion::new("2.28.0");
        let native = formatter.osv_version_to_native(&osv_version);
        assert_eq!(native, osv_version.as_str());
        let edit_text = formatter.format_version_for_text_edit(&native);
        assert!(formatter.version_satisfies_requirement(&native, &VersionReq::new(&edit_text)));
    }

    #[test]
    fn test_osv_version_to_native_round_trips_through_format_version_replacing() {
        // Critic M2: the vulnerability-fix `TextEdit` is now built via
        // `format_version_replacing`, not `format_version_for_text_edit` —
        // the round-trip gate above no longer guards the code it was
        // written for. Same property, retargeted at the method the fix
        // path actually calls, across every `current` shape it recognizes.
        let formatter = PypiFormatter;
        let osv_version = deps_core::osv::OsvVersion::new("2.28.0");
        let native = formatter.osv_version_to_native(&osv_version);
        assert_eq!(native, osv_version.as_str());

        for current in ["==2.20.0", "==2.20.*", "~=2.20", "~=2.20.0", ">=2.20,<2.21"] {
            let edit_text =
                formatter.format_version_replacing(&native, recognised(&formatter, current));
            assert!(
                formatter.version_satisfies_requirement(&native, &VersionReq::new(&edit_text)),
                "current={current:?} produced edit_text={edit_text:?}, which does not admit {native:?}"
            );
        }
    }

    #[test]
    fn test_normalize_fast_path() {
        let formatter = PypiFormatter;
        // Already lowercase, no hyphens - should hit fast path
        assert_eq!(
            formatter.normalize_package_name(&PackageName::new("requests")),
            deps_core::NormalizedName::for_test("requests")
        );
        assert_eq!(
            formatter.normalize_package_name(&PackageName::new("flask")),
            deps_core::NormalizedName::for_test("flask")
        );
        assert_eq!(
            formatter.normalize_package_name(&PackageName::new("numpy")),
            deps_core::NormalizedName::for_test("numpy")
        );
    }

    #[test]
    fn test_format_version_replacing_table() {
        let formatter = PypiFormatter;

        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.2"),
                recognised(&formatter, "===1.0")
            ),
            "===1.2"
        );

        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.2"),
                recognised(&formatter, "==1.0")
            ),
            "==1.2"
        );

        // #2230: a union is never rewritten.
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("4.0"),
                recognised(&formatter, "^1.0 || ^3.0")
            ),
            "^1.0 || ^3.0"
        );

        // #2230: Poetry's single `=` keeps its spelling, so the version in use is a no-op edit.
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.2"),
                recognised(&formatter, "=1.0")
            ),
            "=1.2"
        );
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("2.34.2"),
                recognised(&formatter, "=2.34.2")
            ),
            "=2.34.2"
        );

        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.6.2"),
                recognised(&formatter, "==1.4.*")
            ),
            "==1.6.*"
        );

        // `~=` truncates to the pin's own precision, never over-specifies
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.26.4"),
                recognised(&formatter, "~=1.24")
            ),
            "~=1.26"
        );

        // `~=3` has a single release segment, invalid PEP 440 on its own, so never rewritten
        assert!(formatter.recognise_requirement("~=3").is_none());

        // N1 fix: an `==` term wins regardless of position, since pep440_rs sorts
        // specifiers by version rather than preserving source order
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.2"),
                recognised(&formatter, "==1.0, !=1.0.1")
            ),
            "==1.2"
        );
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.2"),
                recognised(&formatter, "!=0.9, ==1.0")
            ),
            "==1.2"
        );

        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("2.0.0"),
                recognised(&formatter, ">=1.0, !=1.5, <2.0")
            ),
            ">=2.0.0,<3"
        );

        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("2.0.0"),
                recognised(&formatter, ">=1.0")
            ),
            ">=2.0.0,<3"
        );
    }

    #[test]
    fn test_format_version_replacing_wildcard_pin_no_op_falls_back_to_exact_fix() {
        // Critic S1: truncating the fix version back down to the pin's own
        // precision can reproduce `current` byte-for-byte even though the
        // pin still admits the vulnerable range it started from (`~=1.0`
        // and `==1.0.*` both still match 1.0.0/1.0.1). If that happens, the
        // untruncated exact version must be emitted instead, or the N1
        // no-op guard in `deps-core` silently drops the vulnerability
        // quickfix entirely.
        let formatter = PypiFormatter;

        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.0.2"),
                recognised(&formatter, "~=1.0")
            ),
            "~=1.0.2"
        );
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.0.2"),
                recognised(&formatter, "==1.0.*")
            ),
            "==1.0.2"
        );

        // `~=`'s floor equals the fix version's own precision: the
        // untruncated fallback text is identical to the truncated one, so
        // this is a genuine no-op either way (unaffected by the fallback).
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.0.2"),
                recognised(&formatter, "~=1.0.2")
            ),
            "~=1.0.2"
        );
        // `==V.*` has no floor semantics (it is a release-prefix match, not
        // a lower bound), so there is no textually-identical "genuine
        // no-op" fallback for it — the wildcard is narrowed to an exact pin
        // instead, which is always at least as safe as leaving it alone.
        assert_eq!(
            formatter.format_version_replacing(
                &ConcreteVersion::new("1.0.2"),
                recognised(&formatter, "==1.0.2.*")
            ),
            "==1.0.2"
        );
    }

    #[cfg(feature = "lsp-responses")]
    mod is_position_on_dependency_tests {
        use super::*;
        use deps_core::position::{Position as DomainPosition, Range};
        use tower_lsp_server::ls_types::Position;

        fn mock_dep(name_range: Range, version_range: Option<Range>) -> PypiDependency {
            PypiDependency {
                name: "test-package".into(),
                name_range,
                version_req: Some(deps_core::VersionReq::new(">=1.0")),
                version_range,
                extras: Vec::new(),
                extras_range: None,
                markers: None,
                markers_range: None,
                section: crate::types::PypiDependencySection::Dependencies,
                source: crate::types::PypiDependencySource::Registry,
                index_route: None,
                index_declaration: crate::config::IndexDeclaration::Silent,
                native_cooldown: None,
                uv_index: None,
                rewrite_restriction: None,
                spacing: crate::types::SpecifierSpacing::default(),
            }
        }

        #[test]
        fn test_position_on_name() {
            let formatter = PypiFormatter;
            let dep = mock_dep(
                Range::new(DomainPosition::new(5, 10), DomainPosition::new(5, 20)),
                Some(Range::new(
                    DomainPosition::new(5, 25),
                    DomainPosition::new(5, 35),
                )),
            );
            assert!(formatter.is_position_on_dependency(&dep, Position::new(5, 15).into()));
        }

        #[test]
        fn test_position_in_padding_before() {
            let formatter = PypiFormatter;
            let dep = mock_dep(
                Range::new(DomainPosition::new(5, 10), DomainPosition::new(5, 20)),
                Some(Range::new(
                    DomainPosition::new(5, 25),
                    DomainPosition::new(5, 35),
                )),
            );
            assert!(formatter.is_position_on_dependency(&dep, Position::new(5, 8).into()));
        }

        #[test]
        fn test_position_after_version_padding() {
            let formatter = PypiFormatter;
            let dep = mock_dep(
                Range::new(DomainPosition::new(5, 10), DomainPosition::new(5, 20)),
                Some(Range::new(
                    DomainPosition::new(5, 25),
                    DomainPosition::new(5, 35),
                )),
            );
            assert!(formatter.is_position_on_dependency(&dep, Position::new(5, 37).into()));
        }

        #[test]
        fn test_position_too_far_before() {
            let formatter = PypiFormatter;
            let dep = mock_dep(
                Range::new(DomainPosition::new(5, 10), DomainPosition::new(5, 20)),
                Some(Range::new(
                    DomainPosition::new(5, 25),
                    DomainPosition::new(5, 35),
                )),
            );
            assert!(!formatter.is_position_on_dependency(&dep, Position::new(5, 5).into()));
        }

        #[test]
        fn test_position_too_far_after() {
            let formatter = PypiFormatter;
            let dep = mock_dep(
                Range::new(DomainPosition::new(5, 10), DomainPosition::new(5, 20)),
                Some(Range::new(
                    DomainPosition::new(5, 25),
                    DomainPosition::new(5, 35),
                )),
            );
            assert!(!formatter.is_position_on_dependency(&dep, Position::new(5, 40).into()));
        }

        #[test]
        fn test_position_different_line() {
            let formatter = PypiFormatter;
            let dep = mock_dep(
                Range::new(DomainPosition::new(5, 10), DomainPosition::new(5, 20)),
                Some(Range::new(
                    DomainPosition::new(5, 25),
                    DomainPosition::new(5, 35),
                )),
            );
            assert!(!formatter.is_position_on_dependency(&dep, Position::new(4, 15).into()));
            assert!(!formatter.is_position_on_dependency(&dep, Position::new(6, 15).into()));
        }

        #[test]
        fn test_position_without_version_range() {
            let formatter = PypiFormatter;
            let dep = mock_dep(
                Range::new(DomainPosition::new(5, 10), DomainPosition::new(5, 20)),
                None,
            );
            // Should use name_range.end for calculation
            assert!(formatter.is_position_on_dependency(&dep, Position::new(5, 22).into()));
            assert!(!formatter.is_position_on_dependency(&dep, Position::new(5, 25).into()));
        }

        #[test]
        fn test_saturating_sub_at_column_zero() {
            let formatter = PypiFormatter;
            let dep = mock_dep(
                Range::new(DomainPosition::new(5, 0), DomainPosition::new(5, 10)),
                None,
            );
            // saturating_sub(2) should give 0, not underflow
            assert!(formatter.is_position_on_dependency(&dep, Position::new(5, 0).into()));
        }
    }

    /// #1663: OSV records PyPI names PEP 503-normalized, so a verbatim Poetry table key must be
    /// normalized before it is used as the OSV query/match name.
    #[test]
    fn test_osv_package_name_is_pep503_normalized() {
        use crate::types::{PypiDependency, PypiDependencySection, PypiDependencySource};
        use deps_core::position::{Position, Range};

        let dep = |name: &str| PypiDependency {
            name: name.into(),
            name_range: Range::new(Position::new(0, 0), Position::new(0, 1)),
            version_req: None,
            version_range: None,
            extras: Vec::new(),
            extras_range: None,
            markers: None,
            markers_range: None,
            section: PypiDependencySection::Dependencies,
            source: PypiDependencySource::Registry,
            index_route: None,
            index_declaration: crate::config::IndexDeclaration::Silent,
            native_cooldown: None,
            uv_index: None,
            rewrite_restriction: None,
            spacing: crate::types::SpecifierSpacing::default(),
        };

        for (manifest, osv) in [
            ("Werkzeug", "werkzeug"),
            ("Flask_Cors", "flask-cors"),
            ("plone.namedfile", "plone-namedfile"),
            ("requests", "requests"),
            ("A__b", "a-b"),
            ("a-_.b", "a-b"),
        ] {
            assert_eq!(
                PypiFormatter.osv_package_name(&dep(manifest)),
                OsvPackageName::new(osv).ok(),
                "{manifest}"
            );
        }

        for invalid in ["", "-", "_", ".", "---", "-a", "a-"] {
            assert_eq!(
                PypiFormatter.osv_package_name(&dep(invalid)),
                None,
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn test_requirement_opts_into_prereleases_non_upper_bound_specifiers() {
        let opts = |req: &str| {
            PypiFormatter.requirement_opts_into_prereleases(
                BoundedVersionReq::new(&deps_core::VersionReq::new(req)).unwrap(),
            )
        };
        for opted in [
            ">=2.0rc1",
            ">=2.0.0rc1,<3",
            "==2.0.0b1",
            "~=2.0a1",
            ">=2.0.dev1",
        ] {
            assert!(opts(opted), "{opted} should opt in");
        }
        for stable in [">=2.0,<3.0rc1", "<=2.0rc1", "!=2.0rc1", ">=2.0", "invalid"] {
            assert!(!opts(stable), "{stable} should not opt in");
        }
    }

    #[test]
    fn test_non_public_route_flags_every_index_route() {
        use crate::types::{PypiDependencySection, PypiDependencySource};
        use deps_core::position::{Position, Range};

        let dep = |index_route| PypiDependency {
            name: "requests".into(),
            name_range: Range::new(Position::new(0, 0), Position::new(0, 1)),
            version_req: None,
            version_range: None,
            extras: Vec::new(),
            extras_range: None,
            markers: None,
            markers_range: None,
            section: PypiDependencySection::Dependencies,
            source: PypiDependencySource::Registry,
            index_route,
            index_declaration: crate::config::IndexDeclaration::Silent,
            native_cooldown: None,
            uv_index: None,
            rewrite_restriction: None,
            spacing: crate::types::SpecifierSpacing::default(),
        };

        let formatter = PypiFormatter;
        for (route, expected) in [
            (
                Some(PypiIndexRoute::ReplacesPublic),
                NonPublicRoute::UnverifiedMirror,
            ),
            (
                Some(PypiIndexRoute::SupplementsPublic),
                NonPublicRoute::UnverifiedMirror,
            ),
            (
                Some(PypiIndexRoute::NamedSource),
                NonPublicRoute::UnverifiedMirror,
            ),
            (None, NonPublicRoute::Private),
        ] {
            assert_eq!(formatter.non_public_route(&dep(route)), expected);
        }
    }
}
