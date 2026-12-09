use deps_core::position::Range;
use url::Url;

use crate::catalog::CatalogOrigin;

/// Which kind of file an npm-ecosystem document is, decided from its file name.
///
/// One npm `Ecosystem` serves every format (spec 078 D-1, spec 106 D-1): `parse_manifest`
/// dispatches on this enum so a `pnpm-workspace.yaml` or `.yarnrc.yml` is never handed to the
/// JSON parser and a `package.json` is never handed to a YAML parser. Exhaustive so a further
/// format forces every dispatch site to be revisited.
///
/// # Examples
///
/// ```
/// use deps_npm::types::NpmManifestKind;
/// use url::Url;
///
/// let yaml = Url::parse("file:///repo/pnpm-workspace.yaml").unwrap();
/// let rc = Url::parse("file:///repo/.yarnrc.yml").unwrap();
/// let json = Url::parse("file:///repo/package.json").unwrap();
/// assert_eq!(NpmManifestKind::from_uri(&yaml), NpmManifestKind::PnpmWorkspace);
/// assert_eq!(NpmManifestKind::from_uri(&rc), NpmManifestKind::YarnRc);
/// assert_eq!(NpmManifestKind::from_uri(&json), NpmManifestKind::PackageJson);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NpmManifestKind {
    /// A `package.json` manifest.
    PackageJson,
    /// A `pnpm-workspace.yaml` whose `catalog:`/`catalogs:` entries are dependencies.
    PnpmWorkspace,
    /// A Yarn `.yarnrc.yml` whose `catalog:`/`catalogs:` entries are dependencies.
    YarnRc,
}

impl NpmManifestKind {
    /// File name of a pnpm workspace file.
    pub const PNPM_WORKSPACE_FILENAME: &'static str = "pnpm-workspace.yaml";
    /// File name of a Yarn (Berry) configuration file.
    pub const YARN_RC_FILENAME: &'static str = ".yarnrc.yml";

    /// Classifies `uri` by its final path segment; anything but a pnpm workspace file or a Yarn
    /// rc file is treated as a `package.json`, mirroring how the registry only routes known
    /// manifest file names to this ecosystem.
    #[must_use]
    pub fn from_uri(uri: &Url) -> Self {
        let basename = uri.path().rsplit('/').next().unwrap_or_default();
        match basename {
            Self::PNPM_WORKSPACE_FILENAME => Self::PnpmWorkspace,
            Self::YARN_RC_FILENAME => Self::YarnRc,
            _ => Self::PackageJson,
        }
    }
}

/// Which file kind holds a catalog definition (spec 106 FR-003).
///
/// Exhaustive so every dispatch on the definition kind is a `match` that a further package
/// manager must revisit.
///
/// # Examples
///
/// ```
/// use deps_npm::types::CatalogSource;
///
/// assert_eq!(CatalogSource::PnpmWorkspace.file_label(), "pnpm-workspace.yaml");
/// assert_eq!(CatalogSource::YarnRc.file_label(), ".yarnrc.yml");
/// assert_eq!(CatalogSource::PackageJson.file_label(), "package.json");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CatalogSource {
    /// `pnpm-workspace.yaml`.
    PnpmWorkspace,
    /// A `.yarnrc.yml` with `catalog:` / `catalogs:` sections.
    YarnRc,
    /// A root `package.json` with `catalog` / `catalogs` (Bun), top-level or under `workspaces`.
    PackageJson,
}

impl CatalogSource {
    /// Fixed precedence when several definitions share a directory and no lock file decides
    /// (spec 106 FR-002): pnpm, then Yarn, then Bun.
    pub(crate) const PRECEDENCE: [Self; 3] = [Self::PnpmWorkspace, Self::YarnRc, Self::PackageJson];

    /// The file name of this definition kind, as shown in messages.
    #[must_use]
    pub const fn file_label(self) -> &'static str {
        match self {
            Self::PnpmWorkspace => NpmManifestKind::PNPM_WORKSPACE_FILENAME,
            Self::YarnRc => NpmManifestKind::YARN_RC_FILENAME,
            Self::PackageJson => "package.json",
        }
    }

    /// Lock files whose presence in a directory shows which package manager owns it.
    pub(crate) const fn lockfiles(self) -> &'static [&'static str] {
        match self {
            Self::PnpmWorkspace => &["pnpm-lock.yaml"],
            Self::YarnRc => &["yarn.lock"],
            Self::PackageJson => &["bun.lock", "bun.lockb"],
        }
    }
}

/// Name of a user-defined pnpm catalog (`catalogs.<name>`), guaranteed not to be `default`.
///
/// The `default` catalog is [`CatalogId::Default`]; making `CatalogName("default")`
/// unrepresentable means a catalog literally named `default` can never collide with the
/// default catalog by string equality (spec 078 NFR-005). Construct one via
/// [`CatalogId::from_name`].
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CatalogName(String);

impl CatalogName {
    /// The catalog name as written in `pnpm-workspace.yaml`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for CatalogName {
    /// Redacted: a catalog name is attacker-controlled text that can be credential-shaped
    /// (CWE-532, #1222).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("CatalogName")
            .field(&deps_core::net_policy::redact_declaration_key(&self.0))
            .finish()
    }
}

/// Identity of a pnpm catalog: the default one, or a named one.
///
/// # Examples
///
/// ```
/// use deps_npm::types::CatalogId;
///
/// assert_eq!(CatalogId::from_name("default"), CatalogId::Default);
/// assert_ne!(CatalogId::from_name("react17"), CatalogId::Default);
/// assert_eq!(CatalogId::from_name("react17").name(), "react17");
/// assert_eq!(CatalogId::Default.name(), "default");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CatalogId {
    /// The default catalog (`catalog:` or `catalogs.default:`).
    Default,
    /// A named catalog (`catalogs.<name>:`).
    Named(CatalogName),
}

impl CatalogId {
    /// The catalog a name written in a `catalogs:` key or a `catalog:<name>` specifier refers to:
    /// `default` is [`Self::Default`], any other name is [`Self::Named`].
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        if name == "default" {
            Self::Default
        } else {
            Self::Named(CatalogName(name.to_string()))
        }
    }

    /// The name as it is written in a `catalog:<name>` specifier (`default` for the default
    /// catalog).
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Default => "default",
            Self::Named(name) => name.as_str(),
        }
    }
}

/// Where in its definition file a catalog is declared.
///
/// Distinguishes the spellings of a catalog so an edit or a diagnostic can say which one it is
/// attached to. The first three variants are the YAML layout shared by `pnpm-workspace.yaml`
/// and `.yarnrc.yml`; the last four are the JSON locations of a Bun `package.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogSite {
    /// A top-level `catalog:` mapping (always the default catalog).
    TopLevelCatalog,
    /// A `catalogs.default:` mapping.
    CatalogsDefault,
    /// A `catalogs.<name>:` mapping for a non-default name.
    CatalogsNamed,
    /// A top-level `"catalog"` object of a `package.json` (Bun, default catalog).
    PackageJsonCatalog,
    /// A top-level `"catalogs"."<name>"` object of a `package.json` (Bun).
    PackageJsonCatalogs,
    /// A `"workspaces"."catalog"` object of a `package.json` (Bun, default catalog).
    WorkspacesCatalog,
    /// A `"workspaces"."catalogs"."<name>"` object of a `package.json` (Bun).
    WorkspacesCatalogs,
}

impl CatalogSite {
    /// Whether this is a top-level `package.json` Bun site, which Bun ignores wholesale once
    /// `workspaces` declares catalogs (spec 106 FR-007, probed with bun 1.4.5).
    pub(crate) const fn is_top_level_package_json(self) -> bool {
        match self {
            Self::PackageJsonCatalog | Self::PackageJsonCatalogs => true,
            Self::TopLevelCatalog
            | Self::CatalogsDefault
            | Self::CatalogsNamed
            | Self::WorkspacesCatalog
            | Self::WorkspacesCatalogs => false,
        }
    }
}

/// Where an [`NpmDependency`] was declared.
///
/// One exhaustive enum instead of a `section` field plus an optional catalog reference, so a
/// catalog entry that also carries a catalog reference (or a `package.json` dependency with
/// no section) is unrepresentable (spec 078 NFR-010). Match it exhaustively; there is no
/// helper that defaults a missing section to `Dependencies`, because that would silently
/// apply peer/optional semantics to a catalog entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NpmDependencyOrigin {
    /// A `package.json` dependency, possibly a `catalog:` reference into `pnpm-workspace.yaml`.
    Manifest {
        /// Which `package.json` section declares it.
        section: NpmDependencySection,
        /// `Some` when the value is a `catalog:`/`catalog:<name>` specifier (spec 046).
        catalog_ref: Option<CatalogOrigin>,
    },
    /// An entry of a catalog in `pnpm-workspace.yaml` (spec 078).
    CatalogEntry {
        /// The catalog the entry belongs to.
        id: CatalogId,
        /// The definition site of that catalog.
        site: CatalogSite,
    },
    /// An entry of the `overrides:` section in `pnpm-workspace.yaml` (#1877), or a literal
    /// `overrides`/`resolutions` entry of `package.json` (#2455).
    Override {
        /// The parsed override key; the dependency name is its target package.
        selector: OverrideSelector,
    },
}

/// The parsed key of an override entry: pnpm's `foo`, `foo@<2`, `@scope/foo@^1`, `bar>foo` or
/// `bar@1>foo@2`, a nested npm `overrides` key, or a Yarn `resolutions` path.
///
/// The target package is the dependency name; this keeps the part that narrows when the
/// override applies. Parent version ranges are not kept.
///
/// # Examples
///
/// ```
/// use deps_npm::types::OverrideSelector;
///
/// let (target, selector) = OverrideSelector::parse("bar@1>@scope/foo@<2").unwrap();
/// assert_eq!(target, "@scope/foo");
/// assert_eq!(selector.parents().len(), 1);
/// assert_eq!(selector.target_selector().unwrap().as_str(), "<2");
/// assert!(OverrideSelector::parse("bar>").is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideSelector {
    parents: Vec<deps_core::PackageName>,
    target_selector: Option<deps_core::VersionReq>,
}

impl OverrideSelector {
    /// Parses an override key into its target package name and selector, or `None` when any
    /// segment has no package name.
    #[must_use]
    pub fn parse(key: &str) -> Option<(deps_core::PackageName, Self)> {
        let mut segments = split_selector_chain(key)
            .into_iter()
            .map(split_selector_segment);
        let (target, target_selector) = segments.next_back()??;
        let parents = segments
            .map(|segment| segment.map(|(name, _)| name))
            .collect::<Option<Vec<_>>>()?;
        Some((
            target,
            Self {
                parents,
                target_selector,
            },
        ))
    }

    /// Parses a key of a `package.json` `overrides` object nested under `parents`. The key
    /// `.` stands for the innermost parent itself.
    pub(crate) fn parse_nested(
        parents: &[(deps_core::PackageName, Option<deps_core::VersionReq>)],
        key: &str,
    ) -> Option<(deps_core::PackageName, Self)> {
        let ((target, target_selector), parents) = if key == "." {
            let (own, outer) = parents.split_last()?;
            (own.clone(), outer)
        } else {
            (split_selector_segment(key)?, parents)
        };
        Some((
            target,
            Self {
                parents: parents.iter().map(|(name, _)| name.clone()).collect(),
                target_selector,
            },
        ))
    }

    /// The package and range one `overrides` key names, as a parent of nested keys.
    pub(crate) fn parse_segment(
        key: &str,
    ) -> Option<(deps_core::PackageName, Option<deps_core::VersionReq>)> {
        split_selector_segment(key)
    }

    /// Parses a Yarn `resolutions` key: `foo`, `**/foo`, `a/@scope/b`, `foo@npm:^1`.
    pub(crate) fn parse_resolution(key: &str) -> Option<(deps_core::PackageName, Self)> {
        let mut segments = Vec::new();
        let mut parts = key.split('/');
        while let Some(part) = parts.next() {
            if part == "**" {
                continue;
            }
            let segment = if part.starts_with('@') {
                format!("{part}/{}", parts.next()?)
            } else {
                part.to_owned()
            };
            segments.push(split_selector_segment(&segment)?);
        }
        let (target, selector) = segments.pop()?;
        let target_selector = selector.map(|range| {
            range
                .as_str()
                .strip_prefix("npm:")
                .map_or_else(|| range.clone(), Into::into)
        });
        Some((
            target,
            Self {
                parents: segments.into_iter().map(|(name, _)| name).collect(),
                target_selector,
            },
        ))
    }

    /// Packages that must sit above the target for the override to apply, outermost first.
    #[must_use]
    pub fn parents(&self) -> &[deps_core::PackageName] {
        &self.parents
    }

    /// The version range of the target the override is limited to, if any.
    #[must_use]
    pub const fn target_selector(&self) -> Option<&deps_core::VersionReq> {
        self.target_selector.as_ref()
    }
}

/// What an `overrides:` value asks pnpm to do, which decides whether it is a version specifier
/// the registry pipeline can compare.
///
/// Non-registry specifiers (`link:`, `github:`, ...) are [`Self::Range`]: source
/// classification already marks them unresolvable.
///
/// # Examples
///
/// ```
/// use deps_npm::types::OverrideValue;
///
/// assert_eq!(OverrideValue::classify("^4.17.21"), OverrideValue::Range);
/// assert_eq!(OverrideValue::classify("-"), OverrideValue::Removal);
/// assert_eq!(OverrideValue::classify("$lodash"), OverrideValue::Reference);
/// assert_eq!(OverrideValue::classify("catalog:"), OverrideValue::Catalog);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideValue {
    /// A version specifier or alias; becomes a dependency.
    Range,
    /// `-`: removes the dependency; carries no version.
    Removal,
    /// `$name`: reuses the range of a direct dependency; carries no version of its own.
    Reference,
    /// `catalog:...`: resolved from a catalog; carries no version of its own.
    Catalog,
}

impl OverrideValue {
    /// Classifies the written value text.
    #[must_use]
    pub fn classify(value: &str) -> Self {
        let value = value.trim();
        if value == "-" {
            Self::Removal
        } else if value.starts_with('$') {
            Self::Reference
        } else if value.starts_with("catalog:") {
            Self::Catalog
        } else {
            Self::Range
        }
    }
}

/// Splits an override key into its `>`-separated selectors with pnpm's delimiter rule
/// (`/[^ |@]>/`): a `>` that follows a space, `|` or `@` belongs to a version range
/// (`foo@>=1 <2`, `foo@1 || >2`) and is not a parent separator.
fn split_selector_chain(key: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut previous = None;
    for (index, c) in key.char_indices() {
        if c == '>' && previous.is_some_and(|p| !matches!(p, ' ' | '|' | '@')) {
            parts.extend(key.get(start..index));
            start = index + c.len_utf8();
        }
        previous = Some(c);
    }
    parts.extend(key.get(start..));
    parts
}

/// Splits `name` or `name@range` (scope-aware: a leading `@` belongs to the scope).
fn split_selector_segment(
    segment: &str,
) -> Option<(deps_core::PackageName, Option<deps_core::VersionReq>)> {
    let segment = segment.trim();
    let (scope, rest) = segment
        .strip_prefix('@')
        .map_or(("", segment), |rest| ("@", rest));
    let (bare_name, range) = match rest.split_once('@') {
        Some((name, range)) => (name, Some(range.trim())),
        None => (rest, None),
    };
    let name = format!("{scope}{bare_name}");
    if bare_name.is_empty() || bare_name.contains(['>', ' ', '|']) {
        return None;
    }
    let range = range
        .filter(|r| !r.is_empty())
        .map(deps_core::VersionReq::from);
    Some((deps_core::PackageName::from(name.as_str()), range))
}

/// Parsed dependency from package.json with position tracking.
///
/// Stores all information about a dependency declaration, including its name,
/// version requirement, and source positions for LSP operations.
/// Positions are critical for features like hover, completion, and inlay hints.
///
/// # Examples
///
/// ```no_run
/// use deps_npm::parser::parse_package_json;
/// use deps_npm::types::NpmDependencySection;
/// use url::Url;
///
/// let json = r#"{ "dependencies": { "express": "^4.18.2" } }"#;
/// let uri = Url::from_file_path("/test/package.json").unwrap();
/// let result = parse_package_json(json, &uri).unwrap();
/// let dep = &result.dependencies[0];
///
/// assert_eq!(dep.name, "express");
/// # use std::assert_matches;
/// assert_matches!(
///     dep.origin,
///     deps_npm::types::NpmDependencyOrigin::Manifest {
///         section: NpmDependencySection::Dependencies,
///         ..
///     }
/// );
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpmDependency {
    /// The JSON key: the local import alias when [`Self::package`] is set (via an `npm:`
    /// alias value), otherwise the actual registry package name. Always the position anchor
    /// for [`Self::name_range`], regardless of aliasing.
    pub name: deps_core::PackageName,
    /// Document range of the JSON key, for hover/diagnostic positioning.
    pub name_range: Range,
    /// Version requirement, if the manifest specifies one.
    pub version_req: Option<deps_core::VersionReq>,
    /// Document range of the version requirement string.
    pub version_range: Option<Range>,
    /// Where this dependency was declared: a `package.json` section (possibly via a
    /// `catalog:` reference) or a `pnpm-workspace.yaml` catalog entry.
    pub origin: NpmDependencyOrigin,
    /// Resolved by `.npmrc` lookup (spec `032-npm-npmrc-registry-support`) — `Registry`
    /// (the public default) unless a `registry=`/`@scope:registry=` entry applies.
    pub source: deps_core::parser::DependencySource,
    /// The `.npmrc` entry that produced [`Self::source`]; `None` when no entry applied.
    pub(crate) registry_entry: Option<NpmRegistryEntry>,
    /// The package manager's own release-age hold on this dependency (spec 099).
    pub(crate) native_cooldown: Option<deps_core::native_cooldown::NativeCooldown>,
    /// The real registry package name from an
    /// [`npm:` alias value](https://docs.npmjs.com/cli/v10/configuring-npm/package-json#dependencies)
    /// (`"my-react": "npm:react@^18.0.0"`), when present. `None` for an ordinary, non-aliased
    /// dependency, in which case [`Self::name`] is both the local alias and the registry name.
    ///
    /// When `Some`, [`Self::version_range`] still spans the *whole* `npm:pkg@range` literal
    /// (unsplit) while `version_requirement()` (`deps_core::Dependency`'s trait method)
    /// returns only the real range (`"^18.0.0"`) — this mismatch is deliberate: it makes
    /// `deps_core::lsp_helpers`'s
    /// shared `literal_span_matches` code-action guard fail closed, suppressing every
    /// fix/refactor edit for an aliased dependency rather than writing a version literal
    /// over the whole alias text and destroying it.
    pub package: Option<deps_core::PackageName>,
}

/// Which `.npmrc` entry routed a dependency to a non-default registry.
///
/// The top-level `registry=` is the user's replacement for npmjs and so plausibly a mirror of
/// it; an `@scope:registry=` entry names a registry for that scope's packages, which are
/// private by convention (#1917).
///
/// # Examples
///
/// ```
/// use deps_npm::types::NpmRegistryEntry;
///
/// assert_ne!(NpmRegistryEntry::TopLevel, NpmRegistryEntry::Scope);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NpmRegistryEntry {
    /// The top-level `registry=` entry.
    TopLevel,
    /// A matching `@scope:registry=` entry, which wins over the top-level entry.
    Scope,
}

impl NpmRegistryEntry {
    pub(crate) const ALL: [Self; 2] = [Self::TopLevel, Self::Scope];

    /// The OSV non-public route this entry implies: a top-level `registry=` is an unverified
    /// mirror of npmjs, a scope entry a private registry (#1917, #1965).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::NonPublicRoute;
    /// use deps_npm::types::NpmRegistryEntry;
    ///
    /// assert_eq!(
    ///     NpmRegistryEntry::TopLevel.non_public_route(),
    ///     NonPublicRoute::UnverifiedMirror
    /// );
    /// assert_eq!(NpmRegistryEntry::Scope.non_public_route(), NonPublicRoute::Private);
    /// ```
    #[must_use]
    pub const fn non_public_route(self) -> deps_core::osv::NonPublicRoute {
        match self {
            Self::TopLevel => deps_core::osv::NonPublicRoute::UnverifiedMirror,
            Self::Scope => deps_core::osv::NonPublicRoute::Private,
        }
    }
}

const _: fn(NpmRegistryEntry) = |entry| match entry {
    NpmRegistryEntry::TopLevel | NpmRegistryEntry::Scope => {}
};

impl NpmDependency {
    /// The `.npmrc` entry that routed this dependency, or `None` when none applied (the public
    /// default registry, or a non-registry specifier).
    #[must_use]
    pub const fn registry_entry(&self) -> Option<NpmRegistryEntry> {
        self.registry_entry
    }

    /// The `catalog:` reference this dependency was declared with (spec 046), or `None` for a
    /// literal-range dependency and for a catalog entry itself.
    #[must_use]
    pub const fn catalog_ref(&self) -> Option<&CatalogOrigin> {
        match &self.origin {
            NpmDependencyOrigin::Manifest { catalog_ref, .. } => catalog_ref.as_ref(),
            NpmDependencyOrigin::CatalogEntry { .. } | NpmDependencyOrigin::Override { .. } => None,
        }
    }
}

// Hand-implemented, not via `impl_dependency!`: `name()` needs `package.unwrap_or(&name)`,
// but the macro only supports a bare field. Mirrors deps-cargo's `CargoDependency` impl.
impl deps_core::Dependency for NpmDependency {
    /// Returns the registry lookup name: [`Self::package`] when this dependency was
    /// aliased via an `npm:` value, otherwise the JSON key.
    fn name(&self) -> &deps_core::PackageName {
        self.package.as_ref().unwrap_or(&self.name)
    }

    fn kind(&self) -> Option<deps_core::DependencyKind> {
        match &self.origin {
            NpmDependencyOrigin::Manifest { section, .. } => Some(match section {
                NpmDependencySection::Dependencies => deps_core::DependencyKind::Normal,
                NpmDependencySection::DevDependencies => deps_core::DependencyKind::Development,
                NpmDependencySection::PeerDependencies => deps_core::DependencyKind::Peer,
                NpmDependencySection::OptionalDependencies => deps_core::DependencyKind::Optional,
                NpmDependencySection::Overrides | NpmDependencySection::Resolutions => {
                    return None;
                }
            }),
            NpmDependencyOrigin::CatalogEntry { .. } | NpmDependencyOrigin::Override { .. } => None,
        }
    }

    fn name_range(&self) -> Range {
        self.name_range
    }

    fn version_requirement(&self) -> Option<&deps_core::VersionReq> {
        self.version_req.as_ref()
    }

    fn version_range(&self) -> Option<Range> {
        self.version_range
    }

    fn source(&self) -> deps_core::parser::DependencySource {
        self.source.clone()
    }

    fn native_cooldown(&self) -> Option<&deps_core::native_cooldown::NativeCooldown> {
        self.native_cooldown.as_ref()
    }

    fn indirect_version(&self) -> Option<deps_core::IndirectVersion> {
        self.package
            .is_some()
            .then_some(deps_core::IndirectVersion::Alias)
    }
}

/// Section in package.json where a dependency is declared.
///
/// npm supports multiple dependency sections:
/// - `dependencies`: Production dependencies
/// - `devDependencies`: Development-only dependencies
/// - `peerDependencies`: Peer dependency requirements
/// - `optionalDependencies`: Optional dependencies (install failures ignored)
///
/// # Examples
///
/// ```
/// # use std::assert_matches;
/// use deps_npm::types::NpmDependencySection;
///
/// let section = NpmDependencySection::Dependencies;
/// assert_matches!(section, NpmDependencySection::Dependencies);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NpmDependencySection {
    /// Production dependencies (`dependencies`)
    Dependencies,
    /// Development dependencies (`devDependencies`)
    DevDependencies,
    /// Peer dependencies (`peerDependencies`)
    PeerDependencies,
    /// Optional dependencies (`optionalDependencies`)
    OptionalDependencies,
    /// Root `overrides` entries whose value is a `catalog:` reference (Bun); literal entries
    /// are [`NpmDependencyOrigin::Override`]
    Overrides,
    /// Root `resolutions` entries whose value is a `catalog:` reference (Bun, Yarn)
    Resolutions,
}

/// An npm version's deprecation state, from the packument's `deprecated` field.
///
/// Replaces a bare `deprecated: bool` field plus a separate `deprecation: Option<Deprecation>`
/// field, which could disagree with each other: npm's own convention for *un*-deprecating a
/// package is republishing with an empty `"deprecated": ""` string, which must still count as
/// deprecated (see [`Self::is_deprecated`]) even though it carries no payload worth showing the
/// user (issue #205 M2). A `deprecated: bool` + `deprecation: Option<Deprecation>` pair can't
/// express "deprecated, no payload" as a single source of truth — this enum makes that state
/// unrepresentable as a disagreement.
///
/// # Examples
///
/// ```
/// use deps_npm::types::NpmDeprecation;
///
/// assert!(!NpmDeprecation::from_registry_field(None).is_deprecated());
/// assert!(NpmDeprecation::from_registry_field(Some("")).is_deprecated());
/// assert!(NpmDeprecation::from_registry_field(Some("use foo")).is_deprecated());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NpmDeprecation {
    /// The packument has no `deprecated` field for this version.
    Active,
    /// The packument's `deprecated` field is present. Carries the derived
    /// [`deps_core::Deprecation`] payload, or `None` when the field is present but
    /// all-whitespace/empty — npm's un-deprecation convention (see [`Self`]'s doc).
    Deprecated(Option<deps_core::Deprecation>),
}

/// Derives a #205 [`Deprecation`](deps_core::Deprecation) payload from npm's free-text
/// `deprecated` field message, or `None` if there is nothing worth telling the user.
///
/// M2: an all-whitespace message (`"deprecated": ""` is how a package is *un*-deprecated in
/// practice) must produce `None`, not a `Deprecation` with a dangling, empty reason —
/// [`NpmDeprecation::is_deprecated`] is unaffected (it still treats a present-but-empty field
/// as flagged, matching pre-#205 behavior; this is only about the payload shown to the user).
/// Never populates `replacement`: npm has no structured successor field, only free text (see
/// [`NpmVersion::deprecation`]'s docs).
fn deprecation_from_message(message: &str) -> Option<deps_core::Deprecation> {
    let reason = message.trim();
    (!reason.is_empty()).then(|| deps_core::Deprecation {
        reason: Some(reason.to_string()),
        replacement: None,
    })
}

impl NpmDeprecation {
    /// Builds a status from the npm packument's raw `deprecated` field: `None` when the field
    /// is absent from the JSON payload, `Some(message)` when present (regardless of content).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_npm::types::NpmDeprecation;
    ///
    /// assert_eq!(NpmDeprecation::from_registry_field(None), NpmDeprecation::Active);
    /// assert_eq!(
    ///     NpmDeprecation::from_registry_field(Some("  ")),
    ///     NpmDeprecation::Deprecated(None)
    /// );
    /// ```
    #[must_use]
    pub fn from_registry_field(field: Option<&str>) -> Self {
        match field {
            None => Self::Active,
            Some(message) => Self::Deprecated(deprecation_from_message(message)),
        }
    }

    /// Whether the packument marks this version as deprecated at all — the
    /// `removal_status()`-driving signal, independent of whether a payload is attached.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_npm::types::NpmDeprecation;
    ///
    /// assert!(!NpmDeprecation::Active.is_deprecated());
    /// assert!(NpmDeprecation::Deprecated(None).is_deprecated());
    /// ```
    #[must_use]
    pub const fn is_deprecated(&self) -> bool {
        matches!(self, Self::Deprecated(_))
    }

    /// The attached payload, if any. `None` for [`Self::Active`] and for a
    /// [`Self::Deprecated`] with no payload.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_npm::types::NpmDeprecation;
    ///
    /// assert!(NpmDeprecation::Active.payload().is_none());
    /// ```
    #[must_use]
    pub const fn payload(&self) -> Option<&deps_core::Deprecation> {
        match self {
            Self::Active => None,
            Self::Deprecated(payload) => payload.as_ref(),
        }
    }
}

/// Version information for an npm package.
///
/// Retrieved from the npm registry API at `https://registry.npmjs.org/{package}`.
/// Contains version number and deprecation status.
///
/// # Examples
///
/// ```
/// use deps_npm::types::{NpmDeprecation, NpmVersion};
///
/// let version = NpmVersion::new("4.18.2".into(), NpmDeprecation::Active);
///
/// assert!(!version.deprecation.is_deprecated());
/// ```
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct NpmVersion {
    /// The parsed version number.
    pub version: deps_core::ConcreteVersion,
    /// Whether the packument marks this version as deprecated, and its payload if any. See
    /// [`NpmDeprecation`]'s doc for why this is one field rather than a `bool` +
    /// `Option<Deprecation>` pair. Carries no `replacement`: npm only ever names a successor
    /// in free text, and regex-extracting a package name from registry-controlled prose to
    /// rewrite a manifest is a typosquatting vector — see
    /// `NpmFormatter::supports_package_rename`.
    pub deprecation: NpmDeprecation,
    /// Publish timestamp, populated only when `Registry::get_versions_with` is called with
    /// freshness enabled — derived from the full packument's `time` map, never the
    /// abbreviated packument `get_versions` otherwise uses.
    pub published_at: Option<deps_core::PublishTime>,
    /// Set when the publish-time lookup for this version was started and delivered nothing, so a
    /// release cooldown must not treat it as old (#2212). A successful lookup that simply has no
    /// entry for this version leaves it `None`.
    pub missing_publish_time: Option<deps_core::MissingPublishTime>,
}

impl NpmVersion {
    /// Constructs an `NpmVersion` from its required fields, with [`Self::published_at`] left
    /// `None` — chain [`Self::with_published_at`] to attach it.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate must go through this constructor instead.
    ///
    /// # Arguments
    ///
    /// * `version` - The parsed version number
    /// * `deprecation` - Whether the packument marks this version as deprecated
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_npm::types::{NpmDeprecation, NpmVersion};
    ///
    /// let version = NpmVersion::new("4.18.2".into(), NpmDeprecation::Active);
    /// assert!(!version.deprecation.is_deprecated());
    /// ```
    #[must_use]
    pub const fn new(version: deps_core::ConcreteVersion, deprecation: NpmDeprecation) -> Self {
        Self {
            version,
            deprecation,
            published_at: None,
            missing_publish_time: None,
        }
    }

    /// Attaches the publish timestamp. See [`Self::published_at`].
    #[must_use]
    pub const fn with_published_at(mut self, published_at: deps_core::PublishTime) -> Self {
        self.published_at = Some(published_at);
        self
    }
}

// Hand-written because `impl_version!` has no `missing_publish_time` arm.
impl deps_core::Version for NpmVersion {
    fn version_string(&self) -> &deps_core::ConcreteVersion {
        &self.version
    }

    fn removal_status(&self) -> deps_core::RemovalStatus {
        deps_core::RemovalStatus::from_advisory(self.deprecation.is_deprecated())
    }

    fn published_at(&self) -> Option<deps_core::PublishTime> {
        self.published_at
    }

    fn missing_publish_time(&self) -> Option<deps_core::MissingPublishTime> {
        self.missing_publish_time
    }

    // `node_semver` rather than deps-core's hyphen-substring heuristic (#322); a parse failure
    // is unreachable in practice since the registry enforces valid semver.
    fn is_prerelease(&self) -> bool {
        node_semver::Version::parse(self.version.as_str())
            .is_ok_and(|parsed| parsed.is_prerelease())
    }

    fn deprecation(&self) -> Option<&deps_core::Deprecation> {
        self.deprecation.payload()
    }
}

/// Package metadata from npm registry.
///
/// Contains basic information about an npm package for display in completion
/// suggestions. Retrieved from `https://registry.npmjs.org/-/v1/search?text={query}`.
///
/// # Examples
///
/// ```
/// use deps_npm::types::NpmPackage;
///
/// let pkg = NpmPackage::new(deps_core::PackageName::new("express"), "4.18.2".into())
///     .with_description("Fast, unopinionated, minimalist web framework")
///     .with_homepage("http://expressjs.com/")
///     .with_repository("expressjs/express");
///
/// assert_eq!(pkg.name, "express");
/// ```
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct NpmPackage {
    /// Package name.
    pub name: deps_core::PackageName,
    /// Short package description.
    pub description: Option<String>,
    /// Homepage URL.
    pub homepage: Option<String>,
    /// Source repository URL.
    pub repository: Option<String>,
    /// Latest published version.
    pub latest_version: deps_core::ConcreteVersion,
}

impl NpmPackage {
    /// Constructs an `NpmPackage` from its required fields, with [`Self::description`],
    /// [`Self::homepage`], and [`Self::repository`] left `None` — chain the corresponding
    /// `with_*` setters to attach them.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate must go through this constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_npm::types::NpmPackage;
    ///
    /// let pkg = NpmPackage::new(deps_core::PackageName::new("express"), "4.18.2".into());
    /// assert_eq!(pkg.name, "express");
    /// ```
    #[must_use]
    pub const fn new(
        name: deps_core::PackageName,
        latest_version: deps_core::ConcreteVersion,
    ) -> Self {
        Self {
            name,
            description: None,
            homepage: None,
            repository: None,
            latest_version,
        }
    }

    /// Attaches a short package description. See [`Self::description`].
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Attaches the homepage URL. See [`Self::homepage`].
    #[must_use]
    pub fn with_homepage(mut self, homepage: impl Into<String>) -> Self {
        self.homepage = Some(homepage.into());
        self
    }

    /// Attaches the source repository URL. See [`Self::repository`].
    #[must_use]
    pub fn with_repository(mut self, repository: impl Into<String>) -> Self {
        self.repository = Some(repository.into());
        self
    }
}

deps_core::impl_metadata!(NpmPackage {
    name: name,
    description: description,
    repository: repository,
    documentation: homepage,
    latest_version: latest_version,
});

/// Builds a neutral dependency for the cross-ecosystem `non_public_route` guard; see
/// [`ProbeDependency`](deps_core::lsp_helpers::ProbeDependency).
impl deps_core::lsp_helpers::ProbeDependency for NpmDependency {
    fn probe(name: deps_core::PackageName, source: deps_core::parser::DependencySource) -> Self {
        Self {
            name,
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            origin: NpmDependencyOrigin::Manifest {
                section: NpmDependencySection::Dependencies,
                catalog_ref: None,
            },
            source,
            registry_entry: None,
            native_cooldown: None,
            package: None,
        }
    }

    fn route_probes(name: deps_core::PackageName) -> Vec<Self> {
        NpmRegistryEntry::ALL
            .into_iter()
            .map(|entry| Self {
                registry_entry: Some(entry),
                ..Self::probe(name.clone(), deps_core::parser::DependencySource::Registry)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::{Metadata, Version};
    use std::assert_matches;

    #[test]
    fn test_dependency_section_variants() {
        let deps = NpmDependencySection::Dependencies;
        let dev_deps = NpmDependencySection::DevDependencies;
        let peer_deps = NpmDependencySection::PeerDependencies;
        let opt_deps = NpmDependencySection::OptionalDependencies;

        assert_matches!(deps, NpmDependencySection::Dependencies);
        assert_matches!(dev_deps, NpmDependencySection::DevDependencies);
        assert_matches!(peer_deps, NpmDependencySection::PeerDependencies);
        assert_matches!(opt_deps, NpmDependencySection::OptionalDependencies);
    }

    #[test]
    fn test_npm_version_trait() {
        let version = NpmVersion {
            version: "2.0.0".into(),
            deprecation: NpmDeprecation::Deprecated(None),
            published_at: None,
            missing_publish_time: None,
        };

        assert_eq!(version.version_string(), "2.0.0");
        assert_eq!(
            version.removal_status(),
            deps_core::RemovalStatus::AdvisoryDeprecated
        );
        assert!(!version.removal_status().blocks_resolution());
    }

    /// #205: `Version::deprecation()` reads the dedicated field, independent of the
    /// `removal_status`-driving [`NpmDeprecation::is_deprecated`].
    #[test]
    fn test_npm_version_deprecation_accessor() {
        let with_payload = NpmVersion {
            version: "2.0.0".into(),
            deprecation: NpmDeprecation::Deprecated(Some(deps_core::Deprecation {
                reason: Some("use foo".to_string()),
                replacement: None,
            })),
            published_at: None,
            missing_publish_time: None,
        };
        assert_eq!(
            with_payload.deprecation().and_then(|d| d.reason.as_deref()),
            Some("use foo")
        );

        let without_payload = NpmVersion {
            version: "1.0.0".into(),
            deprecation: NpmDeprecation::Active,
            published_at: None,
            missing_publish_time: None,
        };
        assert!(without_payload.deprecation().is_none());
    }

    #[test]
    fn test_npm_deprecation_from_registry_field_trims_and_rejects_empty() {
        assert_eq!(
            NpmDeprecation::from_registry_field(None),
            NpmDeprecation::Active
        );
        assert_eq!(
            NpmDeprecation::from_registry_field(Some("")),
            NpmDeprecation::Deprecated(None)
        );
        assert_eq!(
            NpmDeprecation::from_registry_field(Some("   ")),
            NpmDeprecation::Deprecated(None)
        );
        assert_eq!(
            NpmDeprecation::from_registry_field(Some("  use foo instead  ")),
            NpmDeprecation::Deprecated(Some(deps_core::Deprecation {
                reason: Some("use foo instead".to_string()),
                replacement: None,
            }))
        );
    }

    #[test]
    fn test_npm_version_is_prerelease() {
        let stable = NpmVersion {
            version: "18.0.0".into(),
            deprecation: NpmDeprecation::Active,
            published_at: None,
            missing_publish_time: None,
        };
        let prerelease = NpmVersion {
            version: "18.0.0-beta.1".into(),
            deprecation: NpmDeprecation::Active,
            published_at: None,
            missing_publish_time: None,
        };

        assert!(!stable.is_prerelease());
        assert!(stable.is_stable());
        assert!(prerelease.is_prerelease());
        assert!(!prerelease.is_stable());
    }

    #[test]
    fn test_npm_package_metadata_trait() {
        let pkg = NpmPackage {
            name: "axios".into(),
            description: Some("Promise based HTTP client".into()),
            homepage: Some("https://axios-http.com".into()),
            repository: Some("axios/axios".into()),
            latest_version: "1.6.0".into(),
        };

        assert_eq!(pkg.name(), "axios");
        assert_eq!(pkg.description(), Some("Promise based HTTP client"));
        assert_eq!(pkg.repository(), Some("axios/axios"));
        assert_eq!(pkg.documentation(), Some("https://axios-http.com"));
        assert_eq!(pkg.latest_version(), "1.6.0");
    }

    #[test]
    fn test_override_selector_forms() {
        let parse = |key: &str| OverrideSelector::parse(key).unwrap();

        let (name, sel) = parse("foo");
        assert_eq!(name, "foo");
        assert!(sel.parents().is_empty() && sel.target_selector().is_none());

        let (name, sel) = parse("foo@<2");
        assert_eq!(
            (name.as_str(), sel.target_selector().unwrap().as_str()),
            ("foo", "<2")
        );

        let (name, sel) = parse("@scope/foo@^1");
        assert_eq!(name, "@scope/foo");
        assert_eq!(sel.target_selector().unwrap().as_str(), "^1");

        let (name, sel) = parse("@scope/foo");
        assert_eq!(name, "@scope/foo");
        assert!(sel.target_selector().is_none());

        let (name, sel) = parse("@a/bar@1>@b/foo@2");
        assert_eq!(name, "@b/foo");
        assert_eq!(sel.parents()[0], "@a/bar");
    }

    #[test]
    fn test_override_selector_keeps_comparator_arrows_inside_ranges() {
        let (name, sel) = OverrideSelector::parse("axios@>=0.8.1 <0.28.0").unwrap();
        assert_eq!(name, "axios");
        assert!(sel.parents().is_empty());
        assert_eq!(sel.target_selector().unwrap().as_str(), ">=0.8.1 <0.28.0");

        let (name, sel) = OverrideSelector::parse("foo@1 || >2").unwrap();
        assert_eq!(name, "foo");
        assert_eq!(sel.target_selector().unwrap().as_str(), "1 || >2");

        let (name, sel) = OverrideSelector::parse("bar@^1>foo@>=2").unwrap();
        assert_eq!(name, "foo");
        assert_eq!(sel.parents()[0], "bar");
        assert_eq!(sel.target_selector().unwrap().as_str(), ">=2");
    }

    #[test]
    fn test_override_selector_nested_parent_chain() {
        let (name, sel) = OverrideSelector::parse("a>b>c").unwrap();
        assert_eq!(name, "c");
        assert_eq!(sel.parents().len(), 2);
        assert_eq!(sel.parents()[1], "b");
    }

    #[test]
    fn test_override_selector_rejects_segments_without_a_name() {
        for key in ["", "@", ">foo", "foo>", "foo>>bar", "a> @"] {
            let parsed = OverrideSelector::parse(key);
            assert!(parsed.is_none(), "{key:?} parsed as {parsed:?}");
        }
    }
}
