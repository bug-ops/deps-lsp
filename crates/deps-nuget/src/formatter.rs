//! Version formatting for the NuGet ecosystem.

use crate::types::{NuGetDependency, NuGetFeedRoute};
use deps_core::lsp_helpers::{
    BoundedVersionReq, CandidateSet, DependencyFormatter, DiagnosticMessages, DiagnosticPolicy,
    NewerVersionFinding, OsvNaming, PackageNaming, PackageRendering, PinResolution,
    RecognisedRequirement, RequirementMatcher, RequirementResolution, RequirementRewriteShape,
    ResolvedPin, RewriteTarget, SourcePolicy, VersionGrammar, bare_meaning,
    classify_requirement_rewrite_shape, fit_segments, format_version_replacing_by_shape,
    grammar_candidates, grammar_matcher, requirement_contains_template_placeholder,
};
use deps_core::osv::NonPublicRoute;
use deps_core::pagination::ListCoverage;
use deps_core::{
    ConcreteVersion, Dependency, EcosystemId, InvalidPackageName, PackageName, VersionReq,
};

/// Maximum package ID length NuGet's client-side `PackageIdValidator` accepts.
const MAX_PACKAGE_ID_LENGTH: usize = 100;

/// Whether `name` matches NuGet's package ID rule (`PackageIdValidator.IdRegex` in
/// NuGet.Client: `^\w+([_.-]\w+)*$`, `\w` restricted to ASCII here): one or more ASCII
/// alphanumeric/`_` "words" separated by single `.` or `-` characters, with no leading,
/// trailing, or consecutive `.`/`-`. `_` is itself a `\w` character in .NET regex, not a
/// separator, so it is treated as ordinary word content — `_foo`/`foo__bar`/a bare `_` are
/// all accepted by NuGet's real validator (confirmed live: `_` is a published package id,
/// nuget.org id `_`, #402 critique M1) but were previously rejected here by splitting on `_`
/// as if it were a separator too.
pub(crate) fn is_valid_nuget_id(name: &str) -> bool {
    name.split(['.', '-'])
        .all(|word| !word.is_empty() && word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}

/// A NuGet requirement compiled by `NuGetGrammar`: an interval or a floating pattern.
enum NuGetRequirement {
    Range(crate::version::VersionRange),
    Float(crate::version::FloatPattern),
}

/// A candidate version with its parsed form, so the parse happens once per candidate rather than
/// once per requirement.
struct NuGetCandidate {
    text: ConcreteVersion,
    parsed: crate::version::ParsedVersion,
}

/// NuGet's version grammar: interval notation and floating patterns. The range or pattern is
/// parsed once per requirement and the candidate once per list. Every candidate is decidable:
/// matching an already-parsed candidate has no "candidate failed to parse" signal, only "range or
/// pattern failed to parse", which [`Self::compile`] rules out.
#[derive(Clone, Copy)]
struct NuGetGrammar;

impl VersionGrammar for NuGetGrammar {
    type Version = NuGetCandidate;
    type Compiled = NuGetRequirement;

    fn parse_version(&self, version: &ConcreteVersion) -> Option<NuGetCandidate> {
        Some(NuGetCandidate {
            text: version.clone(),
            parsed: crate::version::ParsedVersion::parse(version.as_str()),
        })
    }

    /// `None` for an unresolved requirement (see
    /// [`NuGetFormatter::compile_bounded_requirement`]) or a range or floating pattern that does
    /// not parse.
    fn compile(&self, requirement: BoundedVersionReq<'_>) -> Option<NuGetRequirement> {
        if NuGetFormatter.bounded_requirement_is_unresolved(requirement) {
            return None;
        }
        let requirement = requirement.as_str();
        if crate::version::is_floating(requirement) {
            crate::version::parse_float(requirement).map(NuGetRequirement::Float)
        } else {
            crate::version::parse_range(requirement).map(NuGetRequirement::Range)
        }
    }

    fn satisfies(&self, compiled: &NuGetRequirement, version: &NuGetCandidate) -> bool {
        match compiled {
            NuGetRequirement::Range(range) => {
                crate::version::range_contains_parsed(&version.parsed, range)
            }
            NuGetRequirement::Float(pattern) => {
                crate::version::float_matches(version.text.as_str(), &version.parsed, pattern)
            }
        }
    }

    /// NuGet's range/float grammar is not strict SemVer 2.0.0 (#299) — must not opt in.
    fn strict_prerelease_exclusion(&self, _: &NuGetRequirement) -> bool {
        false
    }
}

/// Rewrites a stable numeric floating pattern (`3.*`) to the picked stable `version` at the
/// declared precision (`5.*`), or `None` for any other requirement shape or a prerelease pick.
fn rewrite_numeric_float(version: &ConcreteVersion, current: &str) -> Option<String> {
    let current = current.trim();
    if !current.ends_with(".*") {
        return None;
    }
    let precision = crate::version::parse_float(current)?.stable_precision()?;
    let core = version.as_str();
    let numeric =
        |segment: &str| !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit());
    if !core.split('.').all(numeric) {
        return None;
    }
    Some(format!("{}.*", fit_segments(core, precision)))
}

/// [`EcosystemFormatter`](deps_core::lsp_helpers::EcosystemFormatter) implementation for NuGet.
pub struct NuGetFormatter;

impl NuGetFormatter {
    /// Whether `requirement` floats (`1.*`, `*-*`), so restore may move it without an edit.
    ///
    /// A star alone does not tell: NuGet reads `1*` as the plain floor `10`.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_nuget::NuGetFormatter;
    ///
    /// assert!(NuGetFormatter::is_floating("1.*"));
    /// assert!(!NuGetFormatter::is_floating("1*"));
    /// assert!(!NuGetFormatter::is_floating("10"));
    /// ```
    #[must_use]
    pub fn is_floating(requirement: &str) -> bool {
        crate::version::is_floating(requirement)
    }
}

impl PackageNaming for NuGetFormatter {
    /// Lints `name` against NuGet's own `PackageIdValidator` rule (see
    /// `is_valid_nuget_id`), so a structurally invalid package ID is reported as "Invalid
    /// package name" instead of falling through to a registry lookup and rendering the
    /// generic "Registry lookup failed" diagnostic (#402).
    ///
    /// An unresolved MSBuild reference (e.g. `<PackageReference Include="$(MyPackageId)" />`,
    /// `Include="%(Identity)"`, or `Include="@(SomeItems)"`) is checked first and always
    /// accepted — the same unresolvable-reference treatment `requirement_is_unresolved` gives
    /// an MSBuild-reference-containing *version* string (#402 critique M2, extended to `%(`/
    /// `@(` by #1355's code-review follow-up): `name` here is not a concrete package id at all
    /// until MSBuild expands the reference, so it has no shape to validate — without this
    /// guard, `%(`/`@(` fell through to `is_valid_nuget_id` and rendered an incorrect
    /// "Invalid package name" diagnostic instead of being silently skipped.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPackageName`] if `name` is empty, exceeds 100 characters, or contains
    /// a character outside NuGet's `\w+([_.-]\w+)*` shape.
    fn validate_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        if crate::parser::is_msbuild_reference(name) {
            return Ok(());
        }
        if name.is_empty() {
            return Err(InvalidPackageName::new("name cannot be empty"));
        }
        if name.chars().count() > MAX_PACKAGE_ID_LENGTH {
            return Err(InvalidPackageName::new(format!(
                "name cannot exceed {MAX_PACKAGE_ID_LENGTH} characters"
            )));
        }
        if !is_valid_nuget_id(name) {
            return Err(InvalidPackageName::new(
                "name must be ASCII alphanumeric/'_' words separated by single '.' or '-' characters",
            ));
        }
        Ok(())
    }

    fn validate_registry_package_name(&self, name: &str) -> Result<(), InvalidPackageName> {
        self.validate_package_name(name)?;
        (!crate::parser::is_msbuild_reference(name))
            .ok_or_else(|| InvalidPackageName::new("id holds an unresolved MSBuild reference"))
    }

    /// NuGet package ids are case-insensitive and every V3 API path segment is lowercased.
    fn normalized_spelling(&self, name: &PackageName) -> String {
        name.as_str().to_lowercase()
    }
}

impl PackageRendering for NuGetFormatter {
    fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
        let version = version.as_str();
        // NuGet manifests store plain version text; no prefix/wrapping on insert.
        version.to_string()
    }

    /// Delegates to the shared [`format_version_replacing_by_shape`] with [`bare_meaning`] of
    /// [`EcosystemId::NuGet`] (#1602: [`BareMeaning::Floor`][bm]) — NuGet's bare
    /// `Version="1.0.0"` is a minimum-only floor (see
    /// [`RequirementResolution::is_bounded_requirement_up_to_date`]'s own doc), not an auto-following
    /// range: collapsing a bounded interval (`[1.0,2.0)`), a floating pattern (`1.1.*`,
    /// `1.2.0-rc.*`), or a bracket-wrapped exact pin (`[1.0.0]`) to bare would silently drop
    /// its upper bound, widening what the requirement accepts instead of updating it.
    ///
    /// [bm]: deps_core::lsp_helpers::BareMeaning::Floor
    ///
    /// A stable numeric floating pattern (`3.*`, `1.1.*`) is the one exception: it keeps its
    /// wildcard and its declared segment count (`5.*`, `1.2.*`), which admits the picked version
    /// without dropping the float (#1939). A bounded interval is still left unchanged. `1*` is a
    /// floor despite its star, so it is replaced by the bare version.
    fn format_version_replacing(
        &self,
        version: &ConcreteVersion,
        current: RecognisedRequirement<'_>,
    ) -> String {
        let current = current.as_str();
        if let Some(floating) = rewrite_numeric_float(version, current) {
            return floating;
        }
        if crate::version::major_star_floor(current).is_some() {
            return self.format_version_for_text_edit(version);
        }
        format_version_replacing_by_shape(
            version,
            current,
            bare_meaning(EcosystemId::NuGet),
            RewriteTarget::Floor,
            || self.format_version_for_text_edit(version),
        )
    }

    fn package_url(&self, name: &PackageName) -> String {
        crate::registry::package_url(name.as_str())
    }
}

impl RequirementResolution for NuGetFormatter {
    /// A version or float starting with a digit or `*`, or one interval with such bounds.
    fn recognises_bounded_requirement(&self, requirement: BoundedVersionReq<'_>) -> bool {
        let requirement = requirement.as_str().trim();
        deps_core::lsp_helpers::is_numeric_led_version(requirement)
            || deps_core::lsp_helpers::count_intervals(
                requirement,
                deps_core::lsp_helpers::VersionOperand::NumericLed,
                deps_core::lsp_helpers::IntervalBrackets::Standard,
            ) == Some(1)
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

    /// A pre-release label on the bare version, or on an interval's lower or exact bound
    /// (`[1.0.0-beta,)`); upper bounds never opt in.
    fn requirement_opts_into_prereleases(&self, requirement: BoundedVersionReq<'_>) -> bool {
        let requirement = requirement.as_str().trim();
        let lower_bound = match requirement.strip_prefix(['[', '(']) {
            Some(inner) => inner
                .split(',')
                .next()
                .unwrap_or_default()
                .trim_end_matches([']', ')']),
            None => requirement,
        };
        crate::version::is_prerelease(lower_bound.trim())
    }

    /// `*-*`, `13.0.*-*`, `1.2.0-rc.*`, `14.0.1-beta*` and `13.0.5-*` restore to the newest
    /// admitted version, stable or not.
    fn requirement_floats_over_prereleases(&self, requirement: BoundedVersionReq<'_>) -> bool {
        crate::version::parse_float(requirement.as_str())
            .is_some_and(|float| float.admits_prereleases())
    }

    /// Overridden because the default npm caret/tilde semantics do not apply to NuGet's
    /// interval-notation ranges (`[1.0,2.0)`) and floating patterns (`1.1.*`).
    ///
    /// Issue #1347 hardening: an unresolved requirement (see
    /// [`Self::bounded_requirement_is_unresolved`]) returns `true` (treated as satisfied) rather than
    /// falling into `crate::version::satisfies`, which would otherwise coerce it to a
    /// `0.0.0`-shaped floor matching almost any version — mirrors `MavenFormatter`'s identical
    /// "skip comparison" precedent for its own unresolved-property case, and is what
    /// `deps_core::lsp_helpers::in_use_version`'s `version_matches_requirement` (its
    /// `compile_bounded_requirement`-`None` fallback) calls this method for.
    fn version_satisfies_bounded_requirement(
        &self,
        version: &ConcreteVersion,
        requirement: BoundedVersionReq<'_>,
    ) -> bool {
        if self.bounded_requirement_is_unresolved(requirement) {
            return true;
        }
        let version = version.as_str();
        let requirement = requirement.as_str();
        if crate::version::is_floating(requirement) {
            let versions = [version.to_string()];
            return crate::version::resolve_float(&versions, requirement).is_some();
        }
        crate::version::satisfies(version, requirement)
    }

    /// Overridden because a minimum-only range (a bare `Version="1.0.0"`, or its explicit
    /// open-ended-minimum spellings `[1.0.0,)`/`(1.0.0,)`/`[1.0.0,]`) is a floor under
    /// `PackageReference`/`PackageVersion` semantics, not an auto-following range:
    /// `version_satisfies_requirement` accepts any version `>= 1.0.0`, so delegating to it
    /// here would never flag a floor as outdated. `latest` behind the floor is not
    /// "outdated" either (it would read as a downgrade suggestion), so up to date is
    /// `latest <= floor` here, not `latest == floor`. Exact pins, maximums, bounded ranges,
    /// and floating patterns (`1.1.*`) already express the intended forward-compatibility
    /// window, so those keep the general satisfies check.
    ///
    /// Issue #1347 hardening: an unresolved requirement (see
    /// [`Self::bounded_requirement_is_unresolved`]) returns `true` (treated as up to date) before
    /// reaching `crate::version::compare_minimum_floor`, which would otherwise coerce it to a
    /// `0.0.0`-shaped floor that every `latest` compares `>=` against — the same
    /// false-"satisfied" coercion [`Self::version_satisfies_bounded_requirement`]'s guard above
    /// prevents, needed separately here since this floor branch never calls that method.
    fn is_bounded_requirement_up_to_date(
        &self,
        requirement: BoundedVersionReq<'_>,
        latest: &ConcreteVersion,
    ) -> bool {
        if self.bounded_requirement_is_unresolved(requirement) {
            return true;
        }
        if crate::version::is_floating(requirement.as_str()) {
            return self.version_satisfies_bounded_requirement(latest, requirement);
        }
        match crate::version::compare_minimum_floor(requirement.as_str(), latest.as_str()) {
            Some(ordering) => ordering != std::cmp::Ordering::Less,
            None => self.version_satisfies_bounded_requirement(latest, requirement),
        }
    }

    /// M3: an unexpanded MSBuild reference (`$(PropertyName)`, `%(MetadataName)`, or
    /// `@(ItemList)`) inside a version string — most commonly `[$(MinVersion),$(MaxVersion))`.
    /// `crate::version::parse_range` rejects the bracketed `$(...)` form outright (#821:
    /// its parentheses trip the shared grammar's nested-bracket guard), which
    /// `compile_bounded_requirement` alone would already treat as undecidable — but without this
    /// guard, `requirement_status` would classify it as a generic malformed requirement
    /// instead of the more specific `Unresolved` status, losing the "not yet expanded, skip
    /// the check" diagnostic distinction. A bare `$(X)`/`%(X)`/`@(X)` (unbracketed) has no
    /// such bracket to trip a guard and needs this classification too — without it, a bare
    /// `%(Version)`/`@(ItemList)` parses as a bogus bare-floor version and can plan an
    /// incorrect rewrite edit, offer completions, or render a diagnostic (#1355). Uses the
    /// same `crate::parser::is_msbuild_reference` predicate as the parser's own degrade
    /// guards, so a reference recognized at parse time is also recognized here.
    /// Mirrors Maven's `${property}` / Gradle's `$var`/`${var}` unresolved-variable guards.
    ///
    /// #1370/#1380: NuGet has no separate "concrete but undecidable ref" case
    /// [`Self::bounded_requirement_is_unresolved`] would need to stay broader than this — an
    /// unexpanded MSBuild reference is the only *native* unresolved shape NuGet has, so both
    /// predicates key off the same composed detector, and `requirement_is_unresolved`'s
    /// default delegates here rather than duplicating it.
    ///
    /// #1391: `shared || native` — `is_msbuild_reference`'s `$(X)`/`%(X)`/`@(X)` forms have no
    /// overlap with the shared [`requirement_contains_template_placeholder`] detector's
    /// `{{ }}`/`<%= %>`/`@VAR@`/`%VAR%`/`${VAR}`/`$VAR` forms (NuGet's own `$(` always needs the
    /// paren), so both must be checked — a manifest carrying a generic templating placeholder
    /// from some external tool (`envsubst`, CI templating) is not on its own MSBuild syntax.
    fn bounded_requirement_is_placeholder(&self, requirement: BoundedVersionReq<'_>) -> bool {
        let requirement = requirement.as_str();
        requirement_contains_template_placeholder(requirement)
            || crate::parser::is_msbuild_reference(requirement)
    }

    /// Matches through `NuGetGrammar` (see
    /// [`deps_core::lsp_helpers::RequirementResolution::compile_bounded_requirement`] for the shared "undecidable" contract).
    ///
    /// The undecidable predicate rejects a syntactically malformed range or floating pattern
    /// (parsing fails) — without this guard, a malformed requirement string would make
    /// `satisfies`/`resolve_float` return `false` for every candidate, producing a false
    /// "unsatisfiable" verdict instead of correctly suppressing the check.
    ///
    /// Issue #1347 hardening: a bare (unbracketed) `$(SomeProperty)` reference is rejected
    /// outright first, before the undecidable-predicate dispatch below — unlike the bracketed
    /// `[$(Min),$(Max))` form, it has no nested-bracket shape for `parse_range` to trip on
    /// (see [`Self::bounded_requirement_is_unresolved`]'s doc), so without this explicit check it
    /// would parse as an ordinary lower-bound-only floor and this method would
    /// decisively (and wrongly) report every version as satisfying it. Not a fix for a
    /// reproducible defect, though: `crate::parser` already degrades this input to
    /// `version_requirement: None` before it ever reaches a `VersionReq` this method is called
    /// with (see `parser::test_unresolved_msbuild_property_degrades_to_none`), so this guard is
    /// defense-in-depth, consistent with the parser's own treatment of the same input as "no
    /// requirement" rather than a real constraint.
    fn compile_bounded_requirement(
        &self,
        requirement: BoundedVersionReq<'_>,
    ) -> Option<Box<dyn RequirementMatcher>> {
        grammar_matcher(NuGetGrammar, requirement)
    }

    fn candidate_set(&self, candidates: &[ConcreteVersion]) -> Option<Box<dyn CandidateSet>> {
        Some(grammar_candidates(NuGetGrammar, candidates))
    }

    /// Overridden for the same reason as [`Self::is_bounded_requirement_up_to_date`]: a bare or
    /// explicit open-ended-minimum requirement (`1.0.0`, `[1.0.0,)`) is a floor NuGet resolves
    /// to its *lowest* admissible member, not an auto-following range — the base default
    /// (`compile_bounded_requirement(..).matches(target)`, true for any version at or above the
    /// floor) would wrongly say "no edit needed" for exactly the shape that needs one, since
    /// leaving the manifest unedited keeps restoring the vulnerable floor version (#1344 C1).
    /// A bounded or maximum range (`[1.0,2.0)`) resolves the same way (#2101): restore picks its
    /// lowest admissible member, so any non-floating requirement resolves to `target` only when
    /// `target` is an exact pin or the inclusive lower bound (a floor equal to `target` already
    /// spells the fix). Floating patterns (`1.1.*`) genuinely follow forward and keep the
    /// matcher's answer.
    fn bounded_requirement_already_resolves_to(
        &self,
        requirement: BoundedVersionReq<'_>,
        target: &ConcreteVersion,
    ) -> bool {
        let requirement_str = requirement.as_str();
        if crate::version::is_floating(requirement_str) {
            return self
                .compile_bounded_requirement(requirement)
                .is_some_and(|matcher| matcher.matches(target) == Some(true));
        }
        crate::version::inclusive_lower_bound_equals(requirement_str, target.as_str())
    }
}

impl DiagnosticMessages for NuGetFormatter {
    /// A bounded interval is never rewritten by an update edit (#1602), so its notice says the
    /// bounds need a manual edit instead of promising a quick fix (#1939). An interval that
    /// admits `newer` (an open upper bound) is not told it excludes it (#2539).
    fn newer_version_notice(
        &self,
        requirement: Option<&VersionReq>,
        newer: &ConcreteVersion,
    ) -> &'static str {
        let Some(req) = requirement.filter(|req| {
            classify_requirement_rewrite_shape(req.as_str()) == RequirementRewriteShape::Compound
        }) else {
            return "Newer version available";
        };
        if crate::version::satisfies(newer.as_str(), req.as_str()) {
            "Newer version available within the declared range"
        } else {
            "Newer version outside the declared range (edit the bounds manually)"
        }
    }
}

impl DiagnosticPolicy for NuGetFormatter {
    /// `alternatePackage.id` is a structured package-name field, never extracted from the
    /// free-text deprecation message, so it is safe to offer as a rename target.
    fn supports_package_rename(&self) -> bool {
        true
    }
}

impl SourcePolicy for NuGetFormatter {
    /// FR-011 (issue #523): a NuGet dependency resolved against a private `NuGet.Config`
    /// feed is version-resolvable through `NuGetRegistry`'s alternate-feed chain, so widens
    /// [`SourcePolicy::can_resolve_source`] accordingly. `source_is_public_registry_content`
    /// stays at its default (`Registry` only) — an `AlternateRegistry` dependency is
    /// resolvable but is never treated as public-registry content for OSV/deps.dev/hover-
    /// trust-signal purposes (M3: deliberate privacy protection, since those signals would
    /// otherwise send a private package's name to a public service by default).
    fn resolves_alternate_registry(&self) -> bool {
        true
    }
}

impl OsvNaming for NuGetFormatter {}

impl DependencyFormatter for NuGetFormatter {
    type Dep = NuGetDependency;

    /// `N*` is a floor, not a float (see `major_star_floor`), so without a lock file it is checked
    /// at that floor, as `N0` itself is (#2649).
    fn resolved_pin_version(&self, dep: &NuGetDependency) -> PinResolution {
        match dep
            .version_requirement()
            .and_then(|requirement| crate::version::major_star_floor(requirement.as_str()))
        {
            Some(floor) => PinResolution::Resolved {
                pin: ResolvedPin::most_specific(ConcreteVersion::from(floor)),
                sibling_coverage: ListCoverage::Complete,
            },
            None => PinResolution::Unresolved,
        }
    }

    /// A package known from the lock file only is checked at that very version: the
    /// name-keyed lock lookup would show the newest of several target frameworks instead.
    fn manifest_requirement_is_resolved_version(&self, dep: &NuGetDependency) -> bool {
        matches!(
            dep.version_site,
            crate::types::VersionSite::LockFile | crate::types::VersionSite::LockFileSibling
        )
    }

    /// An extra lock-file version of a package shares it with an entry that carries the
    /// outdated finding already; it only adds its own vulnerability check (#2546). A lock-only
    /// package no declaration names keeps its own finding.
    fn newer_version_finding(&self, dep: &NuGetDependency) -> NewerVersionFinding {
        if dep.version_site == crate::types::VersionSite::LockFileSibling {
            NewerVersionFinding::Omitted
        } else {
            NewerVersionFinding::Reported
        }
    }

    /// A dependency on a plain feed chain, whether it dropped nuget.org (`<clear/>`,
    /// `<remove key="nuget.org"/>`) or merely adds a feed, is an unverified mirror whose skipped
    /// OSV scan is reported (#1947, #2372); `<packageSourceMapping>` groups are
    /// reported as a private registry (#2423).
    fn non_public_route(&self, dep: &NuGetDependency) -> NonPublicRoute {
        match dep.feed_route() {
            Some(NuGetFeedRoute::ReplacesPublic | NuGetFeedRoute::SupplementsPublic) => {
                NonPublicRoute::UnverifiedMirror
            }
            Some(NuGetFeedRoute::Mapped) | None => NonPublicRoute::Private,
        }
    }
}

#[cfg(test)]
mod tests {
    use deps_core::test_util::recognised;
    /// #2649: only `N*` stands for a version; other floats stay unresolved.
    #[test]
    fn major_star_floor_is_the_resolved_pin() {
        let pin = |requirement: &str| {
            NuGetFormatter.resolved_pin_version(&NuGetDependency {
                name: PackageName::new("Newtonsoft.Json"),
                name_range: deps_core::position::Range::default(),
                version_requirement: Some(requirement.into()),
                version_range: None,
                source: deps_core::parser::DependencySource::Registry,
                feed_route: None,
                rewrite_restriction: None,
                version_site: crate::types::VersionSite::Literal,
                management: crate::types::PackageManagement::Direct,
                indirect_version: None,
            })
        };
        assert_eq!(
            pin("1*"),
            PinResolution::Resolved {
                pin: ResolvedPin::most_specific("10".into()),
                sibling_coverage: ListCoverage::Complete,
            }
        );
        for other in ["10", "1.*", "1.0*", "*", "[1*, )"] {
            assert_eq!(pin(other), PinResolution::Unresolved, "{other}");
        }
    }

    /// #2569: a floating pre-release pattern restores to the newest admitted version, above
    /// `latest`.
    #[test]
    fn a_floating_prerelease_requirement_is_not_capped_at_latest() {
        use deps_core::lsp_helpers::{LatestSatisfying, latest_satisfying};
        use deps_core::{ConcreteVersion, PackageVersions, VersionReq};

        let available = [
            "14.0.1-beta2",
            "13.0.5-beta1",
            "13.0.5-beta.1",
            "13.0.4",
            "12.0.1",
        ];
        let versions = PackageVersions::new(
            ConcreteVersion::new("13.0.4"),
            available.iter().map(|v| ConcreteVersion::new(*v)).collect(),
        )
        .with_prereleases(
            available
                .iter()
                .filter(|v| v.contains('-'))
                .map(|v| ConcreteVersion::new(*v))
                .collect(),
        );
        for (requirement, expected) in [
            ("*-*", "14.0.1-beta2"),
            ("13.0.*-*", "13.0.5-beta1"),
            ("13.0.5-beta.*", "13.0.5-beta.1"),
            ("14.0.1-beta*", "14.0.1-beta2"),
            ("13.0.5-*", "13.0.5-beta1"),
            ("*", "13.0.4"),
            ("13.*", "13.0.4"),
        ] {
            assert_eq!(
                latest_satisfying(
                    &super::NuGetFormatter,
                    &VersionReq::new(requirement),
                    &versions,
                    None,
                ),
                LatestSatisfying::Listed(ConcreteVersion::new(expected)),
                "{requirement}"
            );
        }
    }

    #[test]
    fn only_prerelease_floats_float_over_prereleases() {
        use deps_core::VersionReq;
        use deps_core::lsp_helpers::{BoundedVersionReq, RequirementResolution};

        for (requirement, expected) in [("3.*", false), ("*", false), ("13.0.5-*", true)] {
            let requirement = VersionReq::new(requirement);
            let bounded = BoundedVersionReq::new(&requirement).unwrap();
            assert_eq!(
                super::NuGetFormatter.requirement_floats_over_prereleases(bounded),
                expected,
                "{requirement:?}"
            );
        }
    }

    /// Pre-releases are offered only to a requirement or in-use version already on such a
    /// line, and never anything newer than `latest` unless the requirement is pinned ahead.
    #[test]
    fn latest_satisfying_offers_prereleases_only_to_a_prerelease_line() {
        use deps_core::lsp_helpers::{LatestSatisfying, latest_satisfying};
        use deps_core::{ConcreteVersion, PackageVersions};

        let listed = |latest: &str, available: &[&str]| {
            PackageVersions::new(
                ConcreteVersion::new(latest),
                available.iter().map(|v| ConcreteVersion::new(*v)).collect(),
            )
            .with_prereleases(
                available
                    .iter()
                    .filter(|v| v.contains('-'))
                    .map(|v| ConcreteVersion::new(*v))
                    .collect(),
            )
        };
        let serilog: &[&str] = &["4.4.3-dev-02524", "4.4.2", "4.0.0-dev-02201", "3.1.1"];
        for (requirement, latest, available, in_use, expected) in [
            ("[3.0.0,4.0.0)", "4.4.2", serilog, None, "3.1.1"),
            ("[3.0.0,5.0.0)", "4.4.2", serilog, None, "4.4.2"),
            (
                "12.0.1",
                "13.0.4",
                &["14.0.1-beta2", "13.0.4", "12.0.1"],
                None,
                "13.0.4",
            ),
            (
                "[4.4.3-dev-02524,)",
                "4.4.2",
                serilog,
                None,
                "4.4.3-dev-02524",
            ),
            (
                "[3.0.0,4.0.0)",
                "4.4.2",
                serilog,
                Some("4.0.0-dev-02201"),
                "4.0.0-dev-02201",
            ),
            (
                "[1.0.0,)",
                "2.0.0-rc.1",
                &["2.0.0-rc.1", "1.0.0"],
                None,
                "2.0.0-rc.1",
            ),
        ] {
            let in_use = in_use.map(ConcreteVersion::new);
            assert_eq!(
                latest_satisfying(
                    &NuGetFormatter,
                    &VersionReq::new(requirement),
                    &listed(latest, available),
                    in_use.as_ref(),
                ),
                LatestSatisfying::Listed(ConcreteVersion::new(expected)),
                "{requirement}"
            );
        }
    }

    use super::*;
    use deps_core::Dependency;
    use deps_core::NormalizeName;
    use deps_core::VersionReq;
    use deps_core::lsp_helpers::RequirementGate;

    #[test]
    fn supports_package_rename_for_structured_alternate_package() {
        assert!(NuGetFormatter.supports_package_rename());
    }

    const REQUIREMENTS: &[&str] = &[
        "1.0",
        "1.0.0",
        "[1.0]",
        "[1.0,)",
        "(1.0,)",
        "(,2.0]",
        "(,2.0)",
        "[1.0,2.0)",
        "(1.0,2.0]",
        "[1.0,2.0]",
        "3.*",
        "3.1.*",
        "*",
        "*-*",
        "1.0-*",
        "1.0.0-beta*",
        "1.*-*",
        "",
        "[1.0",
        "garbage",
        "[2.0,1.0]",
        "$(Version)",
        "[$(Min),$(Max))",
        "%(Version)",
        "@(Items)",
        "[1.0, 2.0)",
        "1.0.0.0",
        "1.0.0+build",
        "1.0.*-beta*",
        "{{ version }}",
    ];
    const VERSIONS: &[&str] = &[
        "0.9.0",
        "1.0.0",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0.0",
        "1.0.0+build",
        "1.0.1",
        "1.5.0",
        "2.0.0",
        "2.0.0-rc.1",
        "3.0.0",
        "3.1.4",
        "3.1.4-alpha",
        "4.0.0",
        "garbage",
        "",
        "1.2",
        "1.0.0.1",
    ];

    #[test]
    fn candidate_set_agrees_with_the_matcher() {
        deps_core::test_util::assert_candidate_set_consistent(
            &NuGetFormatter,
            REQUIREMENTS,
            VERSIONS,
        );
    }

    #[test]
    fn test_format_version() {
        let f = NuGetFormatter;
        assert_eq!(
            f.format_version_for_text_edit(&ConcreteVersion::new("13.0.3")),
            "13.0.3"
        );
    }

    /// #1602 repro: `Version="[12.0.1,13.0.0)"` must never collapse to a bare `13.0.4` — that
    /// would drop the upper bound and turn a bounded range into an unbounded floor.
    #[test]
    fn test_format_version_replacing_bounded_range_refused() {
        let f = NuGetFormatter;
        assert_eq!(
            f.format_version_replacing(
                &ConcreteVersion::new("13.0.4"),
                recognised(&f, "[12.0.1,13.0.0)")
            ),
            "[12.0.1,13.0.0)"
        );
    }

    /// #1602: a floating pattern (`1.1.*`) must never collapse to a bare version — same
    /// widening hazard as a bounded range. #1939: it keeps its wildcard and precision instead.
    #[test]
    fn test_format_version_replacing_floating_pattern_keeps_wildcard() {
        let f = NuGetFormatter;
        for (current, picked, expected) in [
            ("1.1.*", "1.2.0", "1.2.*"),
            ("3.*", "5.0.0", "5.*"),
            ("3.*", "5.0.0-rc.1", "3.*"),
            ("3.*-*", "5.0.0", "3.*-*"),
        ] {
            assert_eq!(
                f.format_version_replacing(&ConcreteVersion::new(picked), recognised(&f, current)),
                expected,
                "{current}"
            );
        }
        assert!(f.recognise_requirement("x.*").is_none());
    }

    /// #1939: an interval has no update edit, so its notice does not promise a fix.
    #[test]
    fn test_newer_version_notice_interval_makes_no_fix_promise() {
        let f = NuGetFormatter;
        let interval = VersionReq::new("[2.0.0,3.0.0)");
        let newer = ConcreteVersion::new("3.1.0");
        assert_eq!(
            f.newer_version_notice(Some(&interval), &newer),
            "Newer version outside the declared range (edit the bounds manually)"
        );
        for plain in ["3.*", "12.0.1", "[1.0.0]"] {
            let req = VersionReq::new(plain);
            assert_eq!(
                f.newer_version_notice(Some(&req), &newer),
                "Newer version available",
                "{plain}"
            );
        }
        assert_eq!(
            f.newer_version_notice(None, &newer),
            "Newer version available"
        );
    }

    /// #2539: an open-ended interval admits the newer version, so the text must not exclude it.
    #[test]
    fn test_newer_version_notice_open_ended_interval_is_not_excluded() {
        let f = NuGetFormatter;
        let open = VersionReq::new("[12.0.1,)");
        let notice = f.newer_version_notice(Some(&open), &ConcreteVersion::new("13.0.4"));
        assert!(!notice.contains("outside"), "{notice}");
        assert!(notice.contains("within the declared range"), "{notice}");
    }

    /// #2546: only an extra lock-file version drops its newer-version finding; a lock-only
    /// package no declaration names keeps it.
    #[test]
    fn test_newer_version_finding_omitted_for_lock_file_sibling_only() {
        let f = NuGetFormatter;
        let mut dep = NuGetDependency::inherited("Newtonsoft.Json", "13.0.3");
        assert_eq!(f.newer_version_finding(&dep), NewerVersionFinding::Reported);
        dep.version_site = crate::types::VersionSite::LockFileSibling;
        assert_eq!(f.newer_version_finding(&dep), NewerVersionFinding::Omitted);
        dep.version_site = crate::types::VersionSite::Literal;
        assert_eq!(f.newer_version_finding(&dep), NewerVersionFinding::Reported);
    }

    /// #1602 impl-critic S2: a prerelease-label float (`1.2.0-rc.*`,
    /// `crate::version::FloatPattern::PrereleaseLabelPrefix`) has its wildcard in the
    /// prerelease part, not the version core — must still refuse, not fall through to `Bare`
    /// and silently widen a float pinned to the `1.2.0` line into an unbounded floor.
    #[test]
    fn test_format_version_replacing_prerelease_label_float_refused() {
        let f = NuGetFormatter;
        assert_eq!(
            f.format_version_replacing(
                &ConcreteVersion::new("13.0.4"),
                recognised(&f, "1.2.0-rc.*")
            ),
            "1.2.0-rc.*"
        );
    }

    /// #1602: a bracket-wrapped exact pin keeps its bracket wrap on rewrite instead of
    /// collapsing to an unbounded bare floor.
    #[test]
    fn test_format_version_replacing_bracket_exact_pin_preserved() {
        let f = NuGetFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("2.0.0"), recognised(&f, "[1.0.0]")),
            "[2.0.0]"
        );
    }

    /// #1602: a bare requirement still collapses under `BareMeaning::Floor` — only a bounded
    /// shape must be refused.
    #[test]
    fn test_format_version_replacing_bare_still_collapses() {
        let f = NuGetFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("13.0.4"), recognised(&f, "12.0.1")),
            "13.0.4"
        );
    }

    #[test]
    fn test_format_version_replacing_major_star_writes_a_bare_version() {
        let f = NuGetFormatter;
        assert_eq!(
            f.format_version_replacing(&ConcreteVersion::new("13.0.4"), recognised(&f, "1*")),
            "13.0.4"
        );
    }

    /// #1602: the shared conformance helper, deriving `BareMeaning` from `EcosystemId::NuGet`.
    #[test]
    fn test_bare_meaning_never_widens_bounded_range() {
        deps_core::conformance::assert_bare_meaning_never_widens_bounded_range(
            &NuGetFormatter,
            deps_core::EcosystemId::NuGet,
            &[
                "[12.0.1,13.0.0)",
                // "1.1.*" is shape-preserved (-> "1.2.*"), not refused (#1939); see
                // test_format_version_replacing_floating_pattern_keeps_wildcard.
                "(1.0,2.0]",
                // #1602 impl-critic S2: the wildcard lives in the prerelease part, not the core.
                "1.2.0-rc.*",
            ],
        );
    }

    // #758: exact-value `EcosystemFormatter` conformance, replacing
    // test_package_url/test_version_satisfies_exact_pin/test_version_satisfies_bare_floor/
    // test_version_satisfies_floating and the accepts/rejects halves of
    // test_validate_package_name_accepts_valid_names/
    // test_validate_package_name_accepts_underscore_as_word_character/
    // test_validate_package_name_accepts_unresolved_msbuild_property/
    // test_validate_package_name_rejects_invalid_names. Does not cover
    // `is_bounded_requirement_up_to_date` (a distinct method from `version_satisfies_requirement`) or
    // the non-literal `test_validate_package_name_rejects_too_long`, which stay hand-written.
    deps_core::formatter_conformance! {
        mod nuget_formatter_conformance;
        build: NuGetFormatter;
        package_url: { "Newtonsoft.Json" => "https://www.nuget.org/packages/Newtonsoft.Json" };
        accepts: [
            "Newtonsoft.Json", "Microsoft.Extensions.Logging", "moq",
            "_foo", "foo__bar", "_", "foo_bar", "$(MyPackageId)", "%(Identity)", "@(SomeItems)",
        ];
        rejects: [ "", ".Json", "Json.", "New..Json", "New Json", "日本語" ];
        version_roundtrip: [
            "1.0.0", "[1.0.0]" => true,
            "1.0.1", "[1.0.0]" => false,
            "2.0.0", "1.0.0" => true,
            "0.9.0", "1.0.0" => false,
            "1.1.5", "1.1.*" => true,
            "1.2.0", "1.1.*" => false
        ];
    }

    #[test]
    fn test_is_up_to_date_bare_floor_outdated() {
        let f = NuGetFormatter;
        // Bare floors are pins under PackageReference: a newer latest is outdated,
        // even though it satisfies the floor (>= 13.0.3).
        assert!(!f.is_requirement_up_to_date(
            &VersionReq::new("13.0.3"),
            &ConcreteVersion::new("13.0.4")
        ));
        assert!(!f.is_requirement_up_to_date(
            &VersionReq::new("13.0.3"),
            &ConcreteVersion::new("14.0.0")
        ));
    }

    #[test]
    fn test_is_up_to_date_bare_floor_matches_latest() {
        let f = NuGetFormatter;
        assert!(f.is_requirement_up_to_date(
            &VersionReq::new("13.0.3"),
            &ConcreteVersion::new("13.0.3")
        ));
    }

    #[test]
    fn test_is_up_to_date_open_ended_minimum_bracket_forms_outdated() {
        let f = NuGetFormatter;
        // Same floor semantics as a bare version, spelled with explicit interval brackets.
        assert!(!f.is_requirement_up_to_date(
            &VersionReq::new("[13.0.3,)"),
            &ConcreteVersion::new("13.0.4")
        ));
        assert!(!f.is_requirement_up_to_date(
            &VersionReq::new("(13.0.3,)"),
            &ConcreteVersion::new("13.0.4")
        ));
        assert!(!f.is_requirement_up_to_date(
            &VersionReq::new("[13.0.3,]"),
            &ConcreteVersion::new("13.0.4")
        ));
        assert!(f.is_requirement_up_to_date(
            &VersionReq::new("[13.0.3,)"),
            &ConcreteVersion::new("13.0.3")
        ));
    }

    #[test]
    fn test_is_up_to_date_floor_ahead_of_latest_is_not_outdated() {
        let f = NuGetFormatter;
        // A floor already ahead of the registry's latest (a preview/prerelease pin, or a
        // latest that regressed) must not render a downgrade suggestion.
        assert!(f.is_requirement_up_to_date(
            &VersionReq::new("13.0.5"),
            &ConcreteVersion::new("13.0.4")
        ));
        assert!(f.is_requirement_up_to_date(
            &VersionReq::new("9.0.0-preview.5"),
            &ConcreteVersion::new("8.0.11")
        ));
        // A prerelease pin genuinely behind a newer stable release is still outdated.
        assert!(!f.is_requirement_up_to_date(
            &VersionReq::new("9.0.0-preview.5"),
            &ConcreteVersion::new("9.0.0")
        ));
    }

    #[test]
    fn test_is_up_to_date_exact_pin_and_ranges_keep_satisfies_semantics() {
        let f = NuGetFormatter;
        assert!(f.is_requirement_up_to_date(
            &VersionReq::new("[13.0.3]"),
            &ConcreteVersion::new("13.0.3")
        ));
        assert!(!f.is_requirement_up_to_date(
            &VersionReq::new("[13.0.3]"),
            &ConcreteVersion::new("14.0.0")
        ));
        assert!(f.is_requirement_up_to_date(
            &VersionReq::new("[1.0,2.0)"),
            &ConcreteVersion::new("1.5.0")
        ));
        assert!(
            f.is_requirement_up_to_date(&VersionReq::new("1.1.*"), &ConcreteVersion::new("1.1.5"))
        );
        assert!(
            !f.is_requirement_up_to_date(&VersionReq::new("1.1.*"), &ConcreteVersion::new("1.2.0"))
        );
    }

    /// Code-review finding 1: `is_bounded_requirement_up_to_date`'s `compare_minimum_floor` branch
    /// never calls `version_satisfies_requirement`, so it needs its own unresolved-requirement
    /// guard — without it, `$(Property)` would coerce to a `0.0.0` floor that every `latest`
    /// compares `>=` against, reporting "up to date" for the wrong reason (right answer,
    /// coincidentally, but via undefined behavior rather than the intended `Unresolved` path).
    #[test]
    fn test_is_up_to_date_unresolved_property_returns_true() {
        let f = NuGetFormatter;
        assert!(f.is_requirement_up_to_date(
            &VersionReq::new("$(SomePackageVersion)"),
            &ConcreteVersion::new("13.0.3")
        ));
    }

    /// Code-review finding 1: `version_satisfies_requirement` is `in_use_version.rs`'s
    /// `version_matches_requirement` fallback whenever `compile_bounded_requirement` returns `None` —
    /// now the case for every `$(...)` requirement — so it must not coerce the unparseable core
    /// to a `0.0.0` floor that matches almost any candidate.
    #[test]
    fn test_version_satisfies_requirement_unresolved_property_returns_true() {
        let f = NuGetFormatter;
        assert!(f.version_satisfies_requirement(
            &ConcreteVersion::new("13.0.3"),
            &VersionReq::new("$(SomePackageVersion)")
        ));
    }

    #[test]
    fn test_normalize_lowercases() {
        let f = NuGetFormatter;
        assert_eq!(
            f.normalize_package_name(&PackageName::new("Newtonsoft.Json")),
            deps_core::NormalizedName::for_test("newtonsoft.json")
        );
    }

    #[test]
    fn test_osv_package_name_preserves_case_unlike_normalize_package_name() {
        // OSV's NuGet ecosystem is case-preserving (`Newtonsoft.Json`, verified
        // live — architecture.md §2), unlike `normalize_package_name`'s
        // lowercase internal lookup key. `osv_package_name` has no override
        // here (the default identity impl is already correct for NuGet), so
        // this test is the regression guard: a future "tidy-up" routing it
        // through `normalize_package_name` would silently zero out NuGet OSV
        // scanning, and this is the test that would catch it (critique #10).
        use deps_core::Dependency;
        use deps_core::parser::DependencySource;
        use deps_core::position::{Position, Range};

        let dep = crate::types::NuGetDependency {
            name: "Newtonsoft.Json".into(),
            name_range: Range::new(Position::new(0, 0), Position::new(0, 1)),
            version_requirement: Some("12.0.1".into()),
            version_range: None,
            source: DependencySource::Registry,
            feed_route: None,
            rewrite_restriction: None,
            version_site: crate::types::VersionSite::Literal,
            management: crate::types::PackageManagement::Direct,
            indirect_version: None,
        };
        assert_eq!(dep.source(), DependencySource::Registry);

        let f = NuGetFormatter;
        assert_eq!(
            f.osv_package_name(&dep),
            Some(deps_core::osv::OsvPackageName::new("Newtonsoft.Json").unwrap())
        );
        assert_ne!(
            f.osv_package_name(&dep).unwrap().as_str(),
            f.normalize_package_name(&dep.name).as_str()
        );
    }

    #[test]
    fn test_osv_version_to_native_round_trips_through_own_parser() {
        // Critic S2 gate: `osv_version_to_native` is identity for NuGet, so
        // the version it hands to `format_version_for_text_edit` must
        // itself satisfy the requirement text that edit produces.
        let f = NuGetFormatter;
        let osv_version = deps_core::osv::OsvVersion::new("12.0.1");
        let native = f.osv_version_to_native(&osv_version);
        assert_eq!(native, osv_version.as_str());
        let edit_text = f.format_version_for_text_edit(&native);
        assert!(f.version_satisfies_requirement(&native, &VersionReq::new(&edit_text)));
    }

    #[test]
    fn test_compile_requirement_exact_pin_satisfiable() {
        let f = NuGetFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("[13.0.3]"))
            .expect("well-formed exact pin must compile");
        assert_eq!(matcher.matches(&ConcreteVersion::new("13.0.3")), Some(true));
        assert_eq!(
            matcher.matches(&ConcreteVersion::new("13.0.4")),
            Some(false)
        );
    }

    #[test]
    fn test_compile_requirement_range_satisfiable() {
        let f = NuGetFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("[1.0,2.0)"))
            .expect("well-formed range must compile");
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.5.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("2.0.0")), Some(false));
    }

    #[test]
    fn test_compile_requirement_floating_pattern_satisfiable() {
        let f = NuGetFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("1.1.*"))
            .expect("well-formed floating pattern must compile");
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.1.5")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("1.2.0")), Some(false));
    }

    #[test]
    fn test_compile_requirement_bare_floor_satisfiable() {
        // A bare version is a minimum-floor requirement under `satisfies` (unlike
        // `is_bounded_requirement_up_to_date`'s floor-pin override) — any version `>= floor` counts
        // as a match for the unsatisfiable check.
        let f = NuGetFormatter;
        let matcher = f
            .compile_requirement(&VersionReq::new("1.0.0"))
            .expect("a bare version is a well-formed minimum floor");
        assert_eq!(matcher.matches(&ConcreteVersion::new("2.0.0")), Some(true));
        assert_eq!(matcher.matches(&ConcreteVersion::new("0.9.0")), Some(false));
    }

    /// The malformed-requirement guard this formatter's `compile_bounded_requirement` adds — the
    /// same class of fix Maven/Gradle carry, but previously untested for NuGet.
    #[test]
    fn test_compile_requirement_malformed_range_returns_none() {
        let f = NuGetFormatter;
        assert!(
            f.compile_requirement(&VersionReq::new("[1.0,2.0"))
                .is_none()
        );
    }

    /// #821: `compile_bounded_requirement` must classify these as undecidable (no diagnostic), the
    /// same treatment Maven/Gradle already give them, instead of the previous behavior where
    /// `crate::version::parse_range`'s independent, less-hardened grammar silently accepted
    /// them and made every candidate compare as satisfied.
    #[test]
    fn test_compile_requirement_rejects_all_malformed_interval_shapes() {
        let f = NuGetFormatter;
        for malformed in ["[[1.0,2.0)", "[1.0,2.0,3.0]", "(1.0)", "[]", "[1.0,2.0)]"] {
            assert!(
                f.compile_requirement(&VersionReq::new(malformed)).is_none(),
                "expected {malformed:?} to be undecidable"
            );
        }
    }

    #[test]
    fn test_compile_requirement_malformed_floating_pattern_returns_none() {
        let f = NuGetFormatter;
        // Not a valid interval (contains '*') and not a valid float pattern either
        // (`resolve_float`'s grammar requires a trailing `.*`/`*` segment).
        assert!(f.compile_requirement(&VersionReq::new("1.*.0")).is_none());
    }

    /// A bare `$(SomeProperty)` reference previously parsed as an ordinary
    /// lower-bound-only floor (no bracket for `parse_range`'s nested-bracket guard to
    /// trip on), so `compile_bounded_requirement` would decisively (and wrongly) report every
    /// candidate as satisfying it. See [`NuGetFormatter::compile_bounded_requirement`]'s doc for why
    /// this is defense-in-depth rather than a fix for a live code path: were this text ever to
    /// reach `deps-cli update --security-only`'s `requirement_already_admits_fix` gate, it
    /// would rely on exactly this wrong answer — but `version_requirement()` is already `None`
    /// for this input, so that gate is never actually reached with it today.
    #[test]
    fn test_compile_requirement_none_for_unresolved_bare_property() {
        let f = NuGetFormatter;
        assert!(
            f.compile_requirement(&VersionReq::new("$(SomePackageVersion)"))
                .is_none()
        );
    }

    /// M3: a bracketed MSBuild property reference must be classified as unresolved, not
    /// left to fall through as a generic malformed/undecidable requirement (#821:
    /// `crate::version::parse_range` now rejects this shape outright via the shared
    /// nested-bracket guard, since it never resolves and should never be checked against
    /// `available`).
    #[test]
    fn test_requirement_is_unresolved_bracketed_msbuild_property() {
        let f = NuGetFormatter;
        assert!(f.requirement_is_unresolved(&VersionReq::new("[$(MinVersion),$(MaxVersion))")));
    }

    /// #1355: `%(Version)` (MSBuild item-metadata syntax) must be classified as unresolved,
    /// the same as `$(PropertyName)` — unlike the bracketed `$(...)` form, a bare `%(...)` has
    /// no bracket to trip `parse_range`'s nested-bracket guard, so without this check it
    /// parses as a bogus bare-floor version and can plan an incorrect rewrite edit.
    #[test]
    fn test_requirement_is_unresolved_msbuild_item_metadata() {
        let f = NuGetFormatter;
        assert!(f.requirement_is_unresolved(&VersionReq::new("%(Version)")));
    }

    /// #1355: `@(ItemList)` (MSBuild item-list reference) must be classified as unresolved
    /// too, the same as `$(PropertyName)`/`%(MetadataName)`.
    #[test]
    fn test_requirement_is_unresolved_msbuild_item_list() {
        let f = NuGetFormatter;
        assert!(f.requirement_is_unresolved(&VersionReq::new("@(PollyVer)")));
    }

    #[test]
    fn test_requirement_is_unresolved_false_for_ordinary_requirements() {
        let f = NuGetFormatter;
        assert!(!f.requirement_is_unresolved(&VersionReq::new("13.0.3")));
        assert!(!f.requirement_is_unresolved(&VersionReq::new("[1.0,2.0)")));
    }

    /// Issue #1347, closing the deps-core mock-fidelity gap: exercises
    /// `deps_core::edit::plan_vulnerability_fix` with the *real* `NuGetFormatter` (not a
    /// hand-rolled mock) and a `NuGetDependency` obtained from the real
    /// `crate::parser::parse_project_file` path, on a vulnerable package whose declared
    /// version is an unexpanded MSBuild property reference.
    ///
    /// Note: on the real `generate_code_actions`/`deps-cli` call graph this scenario is
    /// already unreachable before `plan_vulnerability_fix` is ever called — NuGet's own
    /// parser degrades `$(...)` to `version_requirement: None`
    /// (`test_unresolved_msbuild_property_degrades_to_none` in `parser.rs`), and both
    /// callers bail out on `dep.version_requirement().is_none()` first. This test instead
    /// calls `plan_vulnerability_fix` directly with the raw `$(...)` text as `current` (as a
    /// caller reached some other way would), proving the new guard itself is correct against
    /// the real formatter, independent of that caller-level gate.
    #[test]
    fn test_plan_vulnerability_fix_with_real_formatter_and_parsed_dependency() {
        use deps_core::edit::{FixTargetContext, VulnFixSkip, plan_vulnerability_fix};
        use deps_core::osv::{
            Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
        };

        let xml = r#"<Project><ItemGroup><PackageReference Include="AutoMapper" Version="$(AutoMapperVersion)" /></ItemGroup></Project>"#;
        let uri = deps_core::test_util::test_uri("/test/real.csproj");
        let result = crate::parser::parse_project_file(xml, &uri).expect("valid xml");
        let dep = result.dependencies.first().expect("one dependency parsed");
        assert!(
            dep.version_requirement().is_none(),
            "sanity check: parser must degrade $(...) to None"
        );

        let advisory = std::sync::Arc::new(
            Advisory::new(
                "GHSA-test-0001".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id")
            .with_fixed_versions(vec![OsvVersion::new("1.2.0")]),
        );
        let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
            .with_fix_target_status(UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("1.2.0"),
            });

        let planned = plan_vulnerability_fix(
            dep,
            deps_core::position::Range::default(),
            "$(AutoMapperVersion)",
            &dv,
            FixTargetContext::default(),
            &NuGetFormatter,
        );

        // #1370/#1391: `plan_verified_fix`'s central placeholder gate checks `current` directly
        // (independent of `dep.version_requirement()`, which is `None` here) and fires first,
        // via `NuGetFormatter::requirement_is_placeholder` — the only guard reached, since
        // `format_version_replacing`'s own former `$(` short-circuit was removed (#1391):
        // `deps_core::edit::replacement_text` never calls into it once this gate says `true`.
        assert_eq!(
            planned,
            Err(VulnFixSkip::UnresolvedPlaceholder),
            "the real NuGetFormatter must suppress the fix for an unresolved property reference"
        );
    }

    #[test]
    fn test_validate_package_name_rejects_too_long() {
        let f = NuGetFormatter;
        let too_long = "a".repeat(101);
        assert!(f.validate_package_name(&too_long).is_err());
    }

    // --- SourcePolicy / suppress_package_url (issue #523, M1/FR-011) ---

    #[test]
    fn test_can_resolve_source_includes_alternate_registry() {
        use deps_core::parser::DependencySource;

        let f = NuGetFormatter;
        assert!(f.can_resolve_source(&DependencySource::Registry));
        assert!(f.can_resolve_source(&DependencySource::AlternateRegistry {
            index: "nuget-chain:0".to_string(),
            mirrors_public_registry: false,
        }));
        assert!(!f.can_resolve_source(&DependencySource::CustomRegistry {
            url: "unresolved".to_string(),
        }));
    }

    #[test]
    fn test_suppress_package_url_only_for_non_registry_source() {
        use deps_core::parser::DependencySource;

        let f = NuGetFormatter;
        assert!(!f.suppress_package_url(&DependencySource::Registry));
        assert!(
            f.suppress_package_url(&DependencySource::AlternateRegistry {
                index: "nuget-chain:0".to_string(),
                mirrors_public_registry: false,
            })
        );
    }

    // --- bounded_requirement_already_resolves_to (#1344 C1) ---

    #[test]
    fn test_requirement_already_resolves_to_bare_floor_is_false() {
        let f = NuGetFormatter;
        // The base default (`compile_bounded_requirement(..).matches(..)`) would say `true` here —
        // any version at or above the floor is a matcher hit — which is exactly the bug: a
        // bare floor never auto-follows forward, so the override must refuse it.
        assert!(!f.requirement_already_resolves_to(
            &VersionReq::new("1.0.0"),
            &ConcreteVersion::new("1.0.2")
        ));
        assert!(!f.requirement_already_resolves_to(
            &VersionReq::new("1.0.0"),
            &ConcreteVersion::new("2.0.0")
        ));
    }

    #[test]
    fn test_requirement_already_resolves_to_open_ended_minimum_bracket_form_is_false() {
        let f = NuGetFormatter;
        // Same floor shape as a bare version, spelled with explicit interval brackets — must
        // classify identically (mirrors `is_bounded_requirement_up_to_date`'s own bracket-form tests).
        assert!(!f.requirement_already_resolves_to(
            &VersionReq::new("[1.0.0,)"),
            &ConcreteVersion::new("1.0.2")
        ));
    }

    #[test]
    fn test_requirement_already_resolves_to_exact_pin_is_false() {
        let f = NuGetFormatter;
        // An exact pin's `compile_bounded_requirement` matcher already rejects any other version, so
        // this stays `false` via the base default (`compare_minimum_floor` returns `None` for
        // an exact pin, falling through).
        assert!(!f.requirement_already_resolves_to(
            &VersionReq::new("[1.0.0]"),
            &ConcreteVersion::new("1.0.2")
        ));
    }

    #[test]
    fn test_requirement_already_resolves_to_bounded_range_only_at_its_inclusive_lower_bound() {
        let f = NuGetFormatter;
        // #2101: restore picks the lowest admissible member, so a target above the lower bound
        // is not reached without a manifest edit.
        assert!(!f.requirement_already_resolves_to(
            &VersionReq::new("[1.0.0,2.0.0)"),
            &ConcreteVersion::new("1.0.2")
        ));
        assert!(f.requirement_already_resolves_to(
            &VersionReq::new("[1.0.2,2.0.0)"),
            &ConcreteVersion::new("1.0.2")
        ));
    }

    #[test]
    fn test_requirement_already_resolves_to_floating_pattern_admitting_target_is_true() {
        let f = NuGetFormatter;
        assert!(f.requirement_already_resolves_to(
            &VersionReq::new("1.0.*"),
            &ConcreteVersion::new("1.0.2")
        ));
        assert!(!f.requirement_already_resolves_to(
            &VersionReq::new("1.0.*"),
            &ConcreteVersion::new("1.1.0")
        ));
    }

    /// #1344 C1 acceptance criterion: the single most common NuGet declaration form (a bare
    /// floor) must still get its vulnerability quickfix offered end-to-end through
    /// `deps_core::edit::plan_vulnerability_fix` — not just at the `RequirementResolution`
    /// unit level above.
    #[test]
    fn test_plan_vulnerability_fix_bare_floor_still_plans_the_edit() {
        use deps_core::edit::{FixTargetContext, plan_vulnerability_fix};
        use deps_core::osv::{
            Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
        };
        use deps_core::parser::DependencySource;
        use deps_core::position::{Position, Range};
        use deps_core::{ConcreteVersion, Dependency, PackageName};
        use std::sync::Arc;

        let version_range = Range::new(Position::new(0, 30), Position::new(0, 36));
        let dep = crate::types::NuGetDependency {
            name: PackageName::new("Newtonsoft.Json"),
            name_range: Range::default(),
            version_requirement: Some(VersionReq::new("1.0.0")),
            version_range: Some(version_range),
            source: DependencySource::Registry,
            feed_route: None,
            rewrite_restriction: None,
            version_site: crate::types::VersionSite::Literal,
            management: crate::types::PackageManagement::Direct,
            indirect_version: None,
        };

        let advisory = Arc::new(
            Advisory::new(
                "GHSA-0000-0000-0000".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id")
            .with_fixed_versions(vec![OsvVersion::new("1.0.2")]),
        );
        let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
            .with_fix_target_status(UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("1.0.2"),
            });

        let planned = plan_vulnerability_fix(
            &dep,
            version_range,
            dep.version_requirement().unwrap().as_str(),
            &dv,
            FixTargetContext::default(),
            &NuGetFormatter,
        )
        .expect(
            "a bare-floor requirement must not suppress the fix: leaving it unedited keeps \
             restoring the vulnerable floor version",
        );
        assert_eq!(planned.edit.new_text, "1.0.2");
        assert_eq!(planned.target, ConcreteVersion::new("1.0.2"));
    }

    /// #1391 review S1: #1390's own repro text (`{{ nj_version }}`), parsed through the real
    /// `crate::parser::parse_project_file` path rather than a hand-built `NuGetDependency` —
    /// closes the coverage gap `test_plan_vulnerability_fix_with_real_formatter_and_parsed_dependency`
    /// leaves: that test only exercises the native `$(...)` MSBuild form, not the shared
    /// generic-template detector.
    #[test]
    fn test_plan_vulnerability_fix_generic_placeholder_through_real_parser_is_not_rewritten() {
        use deps_core::edit::{FixTargetContext, VulnFixSkip, plan_vulnerability_fix};
        use deps_core::osv::{
            Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
        };

        let xml = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="{{ nj_version }}" /></ItemGroup></Project>"#;
        let uri = deps_core::test_util::test_uri("/test/generic-placeholder.csproj");
        let result = crate::parser::parse_project_file(xml, &uri).expect("valid xml");
        let dep = result.dependencies.first().expect("one dependency parsed");
        let current = dep
            .version_requirement()
            .expect("parser preserves the raw templated version text")
            .as_str();
        assert_eq!(current, "{{ nj_version }}");

        let advisory = std::sync::Arc::new(
            Advisory::new(
                "GHSA-test-0004".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .expect("valid osv id")
            .with_fixed_versions(vec![OsvVersion::new("13.0.4")]),
        );
        let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1))
            .with_fix_target_status(UpgradeStatus::CandidateClean {
                version: ConcreteVersion::new("13.0.4"),
            });

        let planned = plan_vulnerability_fix(
            dep,
            deps_core::position::Range::default(),
            current,
            &dv,
            FixTargetContext::default(),
            &NuGetFormatter,
        );

        assert_eq!(
            planned,
            Err(VulnFixSkip::UnresolvedPlaceholder),
            "the real NuGetFormatter must suppress the fix for #1390's unexpanded nj_version \
             template placeholder, got {planned:?}"
        );
    }

    #[test]
    fn test_requirement_opts_into_prereleases_lower_and_exact_bounds_only() {
        let opts = |req: &str| {
            NuGetFormatter.requirement_opts_into_prereleases(
                BoundedVersionReq::new(&deps_core::VersionReq::new(req)).unwrap(),
            )
        };
        for opted in [
            "[1.0.0-beta,)",
            "[2.0.0-rc.1]",
            "(1.0.0-alpha,2.0.0)",
            "1.0.0-beta",
        ] {
            assert!(opts(opted), "{opted} should opt in");
        }
        for stable in [
            "[1.0.0,2.0.0)",
            "[1.0.0,2.0.0-beta)",
            "(,2.0.0-rc.1]",
            "1.0.0",
        ] {
            assert!(!opts(stable), "{stable} should not opt in");
        }
    }

    #[test]
    fn test_non_public_route_flags_plain_feed_chains() {
        use deps_core::parser::DependencySource;
        use deps_core::position::Range;

        let dep = |feed_route| NuGetDependency {
            name: PackageName::new("Newtonsoft.Json"),
            name_range: Range::default(),
            version_requirement: None,
            version_range: None,
            source: DependencySource::Registry,
            feed_route,
            rewrite_restriction: None,
            version_site: crate::types::VersionSite::Literal,
            management: crate::types::PackageManagement::Direct,
            indirect_version: None,
        };
        let f = NuGetFormatter;
        for (route, expected) in [
            (
                Some(NuGetFeedRoute::ReplacesPublic),
                NonPublicRoute::UnverifiedMirror,
            ),
            (
                Some(NuGetFeedRoute::SupplementsPublic),
                NonPublicRoute::UnverifiedMirror,
            ),
            (Some(NuGetFeedRoute::Mapped), NonPublicRoute::Private),
            (None, NonPublicRoute::Private),
        ] {
            assert_eq!(f.non_public_route(&dep(route)), expected);
        }
    }
}

#[cfg(test)]
mod registry_identity_tests {
    use super::*;

    #[test]
    fn a_manifest_only_shape_is_not_a_registry_identity() {
        let name = "$(PackageName)";
        assert!(NuGetFormatter.validate_package_name(name).is_ok());
        assert!(NuGetFormatter.validate_registry_package_name(name).is_err());
    }
}
