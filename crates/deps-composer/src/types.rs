use deps_core::position::Range;

/// Parsed dependency from composer.json with position tracking.
///
/// Stores all information about a dependency declaration, including its name,
/// version requirement, and source positions for LSP operations.
///
/// # Examples
///
/// ```no_run
/// # use std::assert_matches;
/// use deps_composer::parser::parse_composer_json;
/// use deps_composer::types::ComposerSection;
/// use url::Url;
///
/// let json = r#"{ "require": { "symfony/console": "^6.0" } }"#;
/// let uri = Url::from_file_path("/test/composer.json").unwrap();
/// let result = parse_composer_json(json, &uri).unwrap();
/// let dep = &result.dependencies[0];
///
/// assert_eq!(dep.name, "symfony/console");
/// assert_matches!(dep.section, ComposerSection::Require);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposerDependency {
    /// Package name (`vendor/package`).
    pub name: deps_core::PackageName,
    /// Document range of the package name, for hover/diagnostic positioning.
    pub name_range: Range,
    /// Version requirement, if the manifest specifies one.
    pub version_req: Option<deps_core::VersionReq>,
    /// Document range of the version requirement string.
    pub version_range: Option<Range>,
    /// Which `composer.json` section this dependency was declared under.
    pub section: ComposerSection,
    /// Resolved source (#1202): `Registry` unless the manifest's own `repositories` array
    /// declares a `vcs`/`path`/`artifact` repository this dependency is classified against
    /// (see `parser::classify_repositories`).
    pub source: deps_core::parser::DependencySource,
    /// Set when `packagist.org` is disabled in `repositories` and this dependency fell through
    /// to what remains of them (#2377).
    pub packagist_replacement: Option<PackagistReplacement>,
}

/// What serves the packages of a `composer.json` that disables `packagist.org`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackagistReplacement {
    /// A registry-shaped repository (`composer`, `pear`, ...) that can mirror Packagist: its
    /// content is not verified as public.
    Mirror,
    /// Only `vcs`/`path`/`artifact`/`package` repositories remain: private by construction.
    RepositoriesOnly,
}

fn dependency_kind(dependency: &ComposerDependency) -> Option<deps_core::DependencyKind> {
    match dependency.section {
        ComposerSection::Require => Some(deps_core::DependencyKind::Normal),
        ComposerSection::RequireDev => Some(deps_core::DependencyKind::Development),
    }
}

impl deps_core::Dependency for ComposerDependency {
    fn name(&self) -> &deps_core::PackageName {
        &self.name
    }

    fn name_range(&self) -> deps_core::position::Range {
        self.name_range
    }

    fn version_requirement(&self) -> Option<&deps_core::VersionReq> {
        self.version_req.as_ref()
    }

    fn version_range(&self) -> Option<deps_core::position::Range> {
        self.version_range
    }

    fn source(&self) -> deps_core::parser::DependencySource {
        self.source.clone()
    }

    fn kind(&self) -> Option<deps_core::DependencyKind> {
        dependency_kind(self)
    }

    fn rewrite_restriction(&self) -> Option<deps_core::RewriteRestriction> {
        let requirement = self.version_req.as_ref()?.as_str();
        crate::formatter::comparable_alias_side(requirement)
            .map(|_| deps_core::RewriteRestriction::InlineAlias)
    }
}

/// Section in composer.json where a dependency is declared.
///
/// # Examples
///
/// ```
/// # use std::assert_matches;
/// use deps_composer::types::ComposerSection;
///
/// let section = ComposerSection::Require;
/// assert_matches!(section, ComposerSection::Require);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComposerSection {
    /// Production dependencies (`require`)
    Require,
    /// Development dependencies (`require-dev`)
    RequireDev,
}

/// Version information for a Packagist package.
///
/// Retrieved from the Packagist v2 API.
/// Contains version number and abandonment status.
///
/// # Examples
///
/// ```
/// use deps_composer::types::ComposerVersion;
///
/// let version = ComposerVersion::new("6.0.0".into(), "6.0.0.0".into());
///
/// assert!(!version.abandoned());
/// ```
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct ComposerVersion {
    /// The parsed version number.
    pub version: deps_core::ConcreteVersion,
    /// Packagist's normalized 4-part version string (e.g. `"6.0.0.0"`).
    pub version_normalized: String,
    /// Package-level deprecation payload (issue #205), derived from Packagist's
    /// `abandoned` field. `Some(Deprecation { reason: None, replacement: None })` for a
    /// bare `"abandoned": true`; `replacement` populated when `abandoned` names a
    /// successor package. `None` only when `abandoned` is absent/`false`/`null` — so
    /// [`Self::abandoned`] (`abandoned == deprecation.is_some()` holds exactly for
    /// Packagist's data) is the only abandonment signal this type carries; there is no
    /// separate `abandoned: bool` field to disagree with it.
    pub deprecation: Option<deps_core::Deprecation>,
    /// Publish timestamp, parsed from the p2 entry's own `time` field.
    ///
    /// Taken only from the entry itself, never inherited from a previous
    /// minified entry — the Packagist v2 API's field-inheritance scheme does
    /// not apply to `time`, since inheriting it would attribute one
    /// release's publish date to another.
    pub published_at: Option<deps_core::PublishTime>,
    /// SPDX license identifier(s) from the p2 entry's `license` field (issue #204).
    ///
    /// Unlike `time`, this *does* participate in the Packagist v2 minified-entry
    /// inheritance scheme (`expand_minified_versions`) — a release's `composer.json`
    /// commonly repeats the same `license` as the previous tag, and Packagist only
    /// sends the field again when it actually changes.
    pub license: Vec<String>,
}

impl ComposerVersion {
    /// Constructs a `ComposerVersion` from its required fields, with [`Self::deprecation`],
    /// [`Self::published_at`], and [`Self::license`] left empty/`None` — chain
    /// [`Self::with_deprecation`], [`Self::with_published_at`], and/or [`Self::with_license`]
    /// to attach them.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate must go through this constructor instead.
    ///
    /// # Arguments
    ///
    /// * `version` - The parsed version number
    /// * `version_normalized` - Packagist's normalized 4-part version string (e.g.
    ///   `"6.0.0.0"`)
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_composer::types::ComposerVersion;
    ///
    /// let version = ComposerVersion::new("6.0.0".into(), "6.0.0.0".into());
    /// assert!(!version.abandoned());
    /// ```
    #[must_use]
    pub const fn new(version: deps_core::ConcreteVersion, version_normalized: String) -> Self {
        Self {
            version,
            version_normalized,
            deprecation: None,
            published_at: None,
            license: Vec::new(),
        }
    }

    /// Whether Packagist marks this package/version as abandoned.
    ///
    /// `abandoned == deprecation.is_some()` holds exactly for Packagist's data (see
    /// [`Self::deprecation`]'s doc), so there is no separate stored `abandoned` flag to keep
    /// in sync with this.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_composer::types::ComposerVersion;
    ///
    /// assert!(!ComposerVersion::new("6.0.0".into(), "6.0.0.0".into()).abandoned());
    /// ```
    #[must_use]
    pub const fn abandoned(&self) -> bool {
        self.deprecation.is_some()
    }

    /// Attaches the package-level deprecation payload. See [`Self::deprecation`].
    #[must_use]
    pub fn with_deprecation(mut self, deprecation: deps_core::Deprecation) -> Self {
        self.deprecation = Some(deprecation);
        self
    }

    /// Attaches the publish timestamp. See [`Self::published_at`].
    #[must_use]
    pub const fn with_published_at(mut self, published_at: deps_core::PublishTime) -> Self {
        self.published_at = Some(published_at);
        self
    }

    /// Attaches the SPDX license identifier(s). See [`Self::license`].
    #[must_use]
    pub fn with_license(mut self, license: Vec<String>) -> Self {
        self.license = license;
        self
    }
}

/// Whether any comparator operand of `s` (a version or a whole requirement) is below stable.
///
/// Defined through [`composer_version_stability`](crate::formatter::composer_version_stability),
/// so a requirement naming a prerelease and the version it pins cannot be classified
/// differently (#421, #424).
pub(crate) fn is_prerelease_marker(s: &str) -> bool {
    s.split(|c: char| c.is_whitespace() || matches!(c, ',' | '|'))
        .map(|operand| operand.trim_start_matches(['^', '~', '<', '>', '=', '!']))
        .any(|operand| {
            crate::formatter::composer_version_stability(operand)
                < deps_core::StabilityFloor::Stable
        })
}

// Packagist versions are not strict semver (#327 M2); `version_normalized` is defense in depth.
deps_core::impl_version!(ComposerVersion {
    version: version,
    status: |v: &ComposerVersion| deps_core::RemovalStatus::from_advisory(v.abandoned()),
    published_at: published_at,
    prerelease: |v: &ComposerVersion| {
        is_prerelease_marker(v.version.as_str()) || is_prerelease_marker(&v.version_normalized)
    },
    deprecation: |v: &ComposerVersion| v.deprecation.as_ref(),
    license: license,
});

/// Package metadata from Packagist search.
///
/// Contains basic information about a Packagist package for display in
/// completion suggestions.
///
/// # Examples
///
/// ```
/// use deps_composer::types::ComposerPackage;
///
/// let pkg = ComposerPackage::new(deps_core::PackageName::new("symfony/console"), "6.0.0".into())
///     .with_description("Symfony Console Component")
///     .with_repository("https://github.com/symfony/console")
///     .with_homepage("https://packagist.org/packages/symfony/console");
///
/// assert_eq!(pkg.name, "symfony/console");
/// ```
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct ComposerPackage {
    /// Package name (`vendor/package`).
    pub name: deps_core::PackageName,
    /// Short package description.
    pub description: Option<String>,
    /// Source repository URL.
    pub repository: Option<String>,
    /// Homepage URL.
    pub homepage: Option<String>,
    /// Latest published version.
    pub latest_version: deps_core::ConcreteVersion,
}

impl ComposerPackage {
    /// Constructs a `ComposerPackage` from its required fields, with [`Self::description`],
    /// [`Self::repository`], and [`Self::homepage`] left `None` — chain the corresponding
    /// `with_*` setters to attach them.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate must go through this constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_composer::types::ComposerPackage;
    ///
    /// let pkg = ComposerPackage::new(
    ///     deps_core::PackageName::new("symfony/console"),
    ///     "6.0.0".into(),
    /// );
    /// assert_eq!(pkg.name, "symfony/console");
    /// ```
    #[must_use]
    pub const fn new(
        name: deps_core::PackageName,
        latest_version: deps_core::ConcreteVersion,
    ) -> Self {
        Self {
            name,
            description: None,
            repository: None,
            homepage: None,
            latest_version,
        }
    }

    /// Attaches a short package description. See [`Self::description`].
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Attaches the source repository URL. See [`Self::repository`].
    #[must_use]
    pub fn with_repository(mut self, repository: impl Into<String>) -> Self {
        self.repository = Some(repository.into());
        self
    }

    /// Attaches the homepage URL. See [`Self::homepage`].
    #[must_use]
    pub fn with_homepage(mut self, homepage: impl Into<String>) -> Self {
        self.homepage = Some(homepage.into());
        self
    }
}

deps_core::impl_metadata!(ComposerPackage {
    name: name,
    description: description,
    repository: repository,
    documentation: homepage,
    latest_version: latest_version,
});

/// Builds a neutral dependency for the cross-ecosystem `non_public_route` guard; see
/// [`ProbeDependency`](deps_core::lsp_helpers::ProbeDependency).
impl deps_core::lsp_helpers::ProbeDependency for ComposerDependency {
    fn probe(name: deps_core::PackageName, source: deps_core::parser::DependencySource) -> Self {
        Self {
            name,
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            section: ComposerSection::Require,
            source,
            packagist_replacement: None,
        }
    }

    fn route_probes(name: deps_core::PackageName) -> Vec<Self> {
        vec![Self {
            packagist_replacement: Some(PackagistReplacement::Mirror),
            ..Self::probe(
                name,
                deps_core::parser::DependencySource::CustomRegistry {
                    url: "packagist.org".to_string(),
                },
            )
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::{Metadata, Version};
    use std::assert_matches;

    #[test]
    fn test_composer_section_variants() {
        assert_matches!(ComposerSection::Require, ComposerSection::Require);
        assert_matches!(ComposerSection::RequireDev, ComposerSection::RequireDev);
    }

    #[test]
    fn test_composer_version_trait() {
        let version = ComposerVersion {
            version: "2.0.0".into(),
            version_normalized: "2.0.0.0".into(),
            deprecation: Some(deps_core::Deprecation {
                reason: None,
                replacement: None,
            }),
            published_at: None,
            license: vec![],
        };

        assert_eq!(version.version_string(), "2.0.0");
        assert_eq!(
            version.removal_status(),
            deps_core::RemovalStatus::AdvisoryDeprecated
        );
        assert!(!version.removal_status().blocks_resolution());
    }

    /// Issue #204: `Version::license()` reads the dedicated field.
    #[test]
    fn test_composer_version_license_accessor() {
        let with_license = ComposerVersion {
            version: "2.0.0".into(),
            version_normalized: "2.0.0.0".into(),
            deprecation: None,
            published_at: None,
            license: vec!["MIT".to_string(), "Apache-2.0".to_string()],
        };
        assert_eq!(
            with_license.license(),
            &["MIT".to_string(), "Apache-2.0".to_string()]
        );

        let without_license = ComposerVersion {
            version: "1.0.0".into(),
            version_normalized: "1.0.0.0".into(),
            deprecation: None,
            published_at: None,
            license: vec![],
        };
        assert!(without_license.license().is_empty());
    }

    /// #205: `Version::deprecation()` reads the dedicated field, independent of the
    /// `removal_status`-driving [`ComposerVersion::abandoned`].
    #[test]
    fn test_composer_version_deprecation_accessor() {
        let with_payload = ComposerVersion {
            version: "2.0.0".into(),
            version_normalized: "2.0.0.0".into(),
            deprecation: Some(deps_core::Deprecation {
                reason: None,
                replacement: deps_core::ReplacementName::parse("other/package"),
            }),
            published_at: None,
            license: vec![],
        };
        assert_eq!(
            with_payload.deprecation().and_then(|d| d
                .replacement
                .as_ref()
                .map(deps_core::ReplacementName::as_str)),
            Some("other/package")
        );

        let without_payload = ComposerVersion {
            version: "1.0.0".into(),
            version_normalized: "1.0.0.0".into(),
            deprecation: None,
            published_at: None,
            license: vec![],
        };
        assert!(without_payload.deprecation().is_none());
    }

    /// `abandoned() == deprecation.is_some()` (#1514): asserted directly against the
    /// computed method rather than only indirectly through `removal_status()`.
    #[test]
    fn test_composer_version_abandoned_derives_from_deprecation() {
        let abandoned = ComposerVersion {
            version: "2.0.0".into(),
            version_normalized: "2.0.0.0".into(),
            deprecation: Some(deps_core::Deprecation {
                reason: None,
                replacement: None,
            }),
            published_at: None,
            license: vec![],
        };
        assert!(abandoned.abandoned());

        let not_abandoned = ComposerVersion {
            version: "1.0.0".into(),
            version_normalized: "1.0.0.0".into(),
            deprecation: None,
            published_at: None,
            license: vec![],
        };
        assert!(!not_abandoned.abandoned());
    }

    #[test]
    fn test_composer_version_short_stability_alias_is_prerelease() {
        // #327 M2: short "-a"/"-b" aliases, with version_normalized already expanded
        // to "-alpha"/"-beta" the way Packagist normally returns it.
        let alpha = ComposerVersion {
            version: "1.0.0-a1".into(),
            version_normalized: "1.0.0.0-alpha1".into(),
            deprecation: None,
            published_at: None,
            license: vec![],
        };
        let beta = ComposerVersion {
            version: "1.0.0-b1".into(),
            version_normalized: "1.0.0.0-beta1".into(),
            deprecation: None,
            published_at: None,
            license: vec![],
        };
        assert!(alpha.is_prerelease());
        assert!(beta.is_prerelease());
    }

    #[test]
    fn test_composer_version_short_stability_alias_without_normalized_field() {
        // #327 M2: when version_normalized is omitted, expand_minified_versions falls
        // back to version.clone() (registry.rs) — the check must catch the alias
        // directly on `version` regardless.
        for (name, is_alias) in [
            ("1.0.0-a1", true),
            ("1.0.0-b2", true),
            ("1.0.0-a", true),
            ("1.0.0-a.1", true),
            ("1.0.0-alpha1", true), // already caught by the default heuristic
            ("1.0.0-abandoned", false),
            ("1.0.0", false),
        ] {
            let version = ComposerVersion {
                version: name.into(),
                version_normalized: name.into(), // no expansion happened
                deprecation: None,
                published_at: None,
                license: vec![],
            };
            assert_eq!(
                version.is_prerelease(),
                is_alias,
                "{name} prerelease mismatch"
            );
        }
    }

    /// #424 S3: a separator-less stability keyword suffix (`1.0.0RC1`, no hyphen before
    /// `RC`) must be classified as prerelease by the primary `is_prerelease_marker` path
    /// alone — without relying on `version_normalized` to have expanded it.
    #[test]
    fn test_is_prerelease_marker_separatorless_suffix() {
        for (s, expected) in [
            ("1.0.0RC1", true),
            ("2.0.0beta3", true),
            ("2.0.0alpha1", true),
            ("1.0.0-RC1", true), // hyphenated form still caught (existing heuristic)
            ("1.0.0", false),
            ("1.0.0-abandoned", false),
        ] {
            assert_eq!(
                is_prerelease_marker(s),
                expected,
                "{s} prerelease-marker mismatch"
            );
        }
    }

    /// #424 critique S2: the short-alias (`a`/`b`) and `dev` separator-less forms must also
    /// be recognized — not just `alpha`/`beta`/`rc` — or this classifier disagrees with
    /// `composer_version_stability` on exactly these forms (see that function's rank
    /// test `test_is_prerelease_marker_separatorless_suffix_agrees_with_rank` below).
    #[test]
    fn test_is_prerelease_marker_follows_composer_stability_words_only() {
        for (s, expected) in [
            ("1.0.0-pre", false),
            ("1.0.0-snapshot", false),
            ("1.0.0-canary", false),
            ("dev-main", true),
            ("2.x-dev", true),
            ("^1.0 || 2.0.0beta1", true),
            (">=1.0,<2.0", false),
            ("^1.0 | 2.0.0-RC1", true),
        ] {
            assert_eq!(is_prerelease_marker(s), expected, "{s}");
        }
    }

    #[test]
    fn test_is_prerelease_marker_separatorless_short_alias_and_dev() {
        for (s, expected) in [
            ("1.0.0a1", true),
            ("1.0.0b1", true),
            ("1.0.0dev", true),
            ("2.0.0A1", true),
            ("2.0.0B2", true),
        ] {
            assert_eq!(
                is_prerelease_marker(s),
                expected,
                "{s} prerelease-marker mismatch"
            );
        }
    }

    /// #424 critique N3: a dot/underscore-separated qualifier (`2.6.3.alpha`, a live
    /// `api-platform/core` tag; `version_normalized: "2.6.3.0-alpha"`) must also be recognized
    /// — the separator before the keyword need not be a bare digit, since
    /// `split_composer_core_and_suffix` (the rank function's own parser) already strips a
    /// leading `.`/`_`/`-` before reading the qualifier word.
    #[test]
    fn test_is_prerelease_marker_dot_underscore_separated_suffix() {
        for (s, expected) in [
            ("2.6.3.alpha", true),
            ("2.6.3_alpha", true),
            ("2.6.3.beta1", true),
            ("2.6.3_dev", true),
            ("2.6.3.a1", true),
            ("2.6.3_b2", true),
            ("2.6.3.rc1", true),
        ] {
            assert_eq!(
                is_prerelease_marker(s),
                expected,
                "{s} prerelease-marker mismatch"
            );
        }
    }

    /// #424 critique S2/N3: `is_prerelease_marker` (substring-scan classifier, used for
    /// requirement strings) and `composer_version_stability` (anchored-parse classifier,
    /// used for candidate versions) must agree on every grammar-valid bare version-shaped
    /// string — a real generated cross-product, not a hand-picked table, so a future addition
    /// to either classifier's word/separator list that misses the other is actually caught,
    /// not just the handful of shapes someone thought to write down.
    ///
    /// Cross product: word (Composer's full recognized set) × separator (the `[._-]?`
    /// grammar's optional-separator axis, including no separator at all) × `v`/`V` prefix ×
    /// numeric suffix shape = 216 grammar-valid forms. Critique N3's first pass covered only
    /// the `-` and `""` separators (the two that already agreed); this covers all four,
    /// closing the gap on the entire `.`/`_` axis (e.g. the live `api-platform/core` tag
    /// `v2.6.3.alpha`) that the narrower table never exercised.
    #[test]
    fn test_is_prerelease_marker_agrees_with_rank_cross_product() {
        let mut mismatches = Vec::new();
        for word in ["alpha", "beta", "rc", "dev", "a", "b"] {
            for sep in ["-", ".", "_", ""] {
                for prefix in ["", "v", "V"] {
                    for suffix in ["", "1", ".1"] {
                        let s = format!("{prefix}2.6.3{sep}{word}{suffix}");
                        let is_prerelease = is_prerelease_marker(&s);
                        let is_stable_rank = crate::formatter::composer_version_stability(&s)
                            == deps_core::StabilityFloor::Stable;
                        if is_prerelease == is_stable_rank {
                            mismatches.push(s);
                        }
                    }
                }
            }
        }
        assert!(
            mismatches.is_empty(),
            "{} / 216 grammar-valid forms disagree between is_prerelease_marker and \
             composer_version_stability: {mismatches:?}",
            mismatches.len()
        );
    }

    /// #424 S3: a `ComposerVersion` whose `version_normalized` was never hyphen-expanded
    /// (mirrors a Packagist response that returns the separator-less form verbatim in both
    /// fields) must still classify as prerelease via the raw `version` alone.
    #[test]
    fn test_composer_version_separatorless_rc_is_prerelease_without_normalized_expansion() {
        let version = ComposerVersion {
            version: "2.0.0RC1".into(),
            version_normalized: "2.0.0RC1".into(),
            deprecation: None,
            published_at: None,
            license: vec![],
        };
        assert!(version.is_prerelease());
    }

    #[test]
    fn test_composer_version_stable_is_not_prerelease() {
        let version = ComposerVersion {
            version: "6.0.0".into(),
            version_normalized: "6.0.0.0".into(),
            deprecation: None,
            published_at: None,
            license: vec![],
        };
        assert!(!version.is_prerelease());
    }

    #[test]
    fn test_composer_package_metadata_trait() {
        let pkg = ComposerPackage {
            name: "monolog/monolog".into(),
            description: Some(
                "Sends your logs to files, sockets, inboxes, databases and various web services"
                    .into(),
            ),
            repository: Some("https://github.com/Seldaek/monolog".into()),
            homepage: Some("https://packagist.org/packages/monolog/monolog".into()),
            latest_version: "3.0.0".into(),
        };

        assert_eq!(pkg.name(), "monolog/monolog");
        assert_eq!(pkg.latest_version(), "3.0.0");
        assert_eq!(pkg.repository(), Some("https://github.com/Seldaek/monolog"));
    }
}
