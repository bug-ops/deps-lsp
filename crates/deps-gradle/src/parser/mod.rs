//! Gradle manifest parser dispatcher.
//!
//! Routes parsing to the appropriate module based on file extension/name.

pub mod catalog;
mod governing;
pub mod groovy;
pub mod kotlin;
mod mask;
pub(crate) mod notation;
pub(crate) mod plugins;
pub mod properties;
pub mod settings;

pub(crate) use crate::parser::mask::{Masked, MaskedSource};
use crate::parser::notation::literal_arguments;
pub(crate) use crate::parser::notation::{Dsl, is_name_byte};
use crate::settings_catalogs::{CatalogAccessors, SettingsCatalogCache};
use crate::types::{GradleConfiguration, GradleDependency};
use deps_core::DependencyKind;
use deps_core::Result;
use deps_core::gradle_layout::GradleSettingsFile;
use deps_core::interpolation::{
    MAX_INTERPOLATED_VALUE_BYTES, PropertyValue, package_name_is_unexpanded_template,
};
use deps_core::parser::DependencySource;
use regex::{Regex, RegexBuilder};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::Path;
use std::sync::{Arc, LazyLock};
use url::Url;

pub use deps_core::lsp_helpers::LineOffsetTable;
pub(crate) use governing::BuildLogicListing;
pub(crate) use governing::{ScriptGovernance, SeenFilters, governing_filters_changed};

/// Configuration words that follow neither the suffix convention
/// ([`CONFIGURATION_SUFFIXES`]) nor the prefix convention
/// ([`CONFIGURATION_PREFIXES`]) and must be matched literally.
///
/// Includes the pre-Gradle-7 legacy configuration `provided` (`compile` and
/// `testCompile` follow the suffix convention): Gradle still parses them regardless of which DSL a build
/// script uses, so a `build.gradle.kts` migrated from an old `build.gradle`
/// (or targeting a project not yet updated) can legitimately contain them.
/// Restricting recognition to one DSL would be silent drift, not an
/// intentional scoping decision. `classpath` has no variant form at all.
const CONFIGURATION_LITERALS: &[(&str, DependencyKind)] = &[
    ("classpath", DependencyKind::Build),
    ("developmentOnly", DependencyKind::Development),
    ("provided", DependencyKind::Normal),
];

/// `(bare, suffix, kind)` rows for configuration base words that Gradle core
/// plugins (`java`, `java-library`) and common first-party plugins (Android
/// Gradle Plugin, `java-test-fixtures`) combine with an arbitrary
/// variant/source-set prefix, e.g. `debugImplementation`,
/// `androidTestImplementation`, `testFixturesImplementation` — and
/// `compileOnlyApi`, matched by the `Api` suffix.
///
/// `bare` is the word used with no prefix (`implementation`); `suffix` is the
/// same word capitalized, as it appears after a prefix. A literal whitelist
/// can't keep up with plugin-registered configurations following this
/// convention (arbitrary build types/flavors in Android, custom source
/// sets), so membership is decided by suffix instead — safe because Gradle
/// itself treats any name ending in one of these words as that kind of
/// configuration.
const CONFIGURATION_SUFFIXES: &[(&str, &str, DependencyKind)] = &[
    ("compile", "Compile", DependencyKind::Normal),
    ("runtime", "Runtime", DependencyKind::Normal),
    ("implementation", "Implementation", DependencyKind::Normal),
    ("api", "Api", DependencyKind::Normal),
    ("compileOnly", "CompileOnly", DependencyKind::Normal),
    ("runtimeOnly", "RuntimeOnly", DependencyKind::Normal),
    (
        "annotationProcessor",
        "AnnotationProcessor",
        DependencyKind::Build,
    ),
];

/// Kotlin annotation-processing plugin configurations (`kapt`, KSP's `ksp`)
/// follow a *prefix* convention instead: bare for the main source set, or
/// `<word><Variant>` for others — e.g. `kaptTest`, `kaptAndroidTest`,
/// `kspDebug`, `kspCommonMainMetadata`. [`CONFIGURATION_SUFFIXES`] can't
/// express this since the variant comes after the word, not before it.
const CONFIGURATION_PREFIXES: &[&str] = &["kapt", "ksp"];

/// Classifies `config` if it is a recognized Gradle dependency configuration word: a legacy
/// literal ([`CONFIGURATION_LITERALS`]), a name ending in one of [`CONFIGURATION_SUFFIXES`]'s
/// base words, or one of [`CONFIGURATION_PREFIXES`]'s words with an optional capitalized
/// variant. A `test` word makes any of them a development dependency.
pub(crate) fn dependency_configuration_kind(config: &str) -> Option<DependencyKind> {
    let literal = CONFIGURATION_LITERALS
        .iter()
        .find_map(|(word, kind)| (config == *word).then_some(*kind));
    let kind = literal
        .or_else(|| {
            CONFIGURATION_SUFFIXES
                .iter()
                .find_map(|(bare, suffix, kind)| {
                    (config == *bare || config.ends_with(suffix)).then_some(*kind)
                })
        })
        .or_else(|| {
            CONFIGURATION_PREFIXES
                .iter()
                .any(|prefix| {
                    config == *prefix
                        || config
                            .strip_prefix(prefix)
                            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_uppercase()))
                })
                .then_some(DependencyKind::Build)
        })?;
    Some(if has_test_word(config) {
        DependencyKind::Development
    } else {
        kind
    })
}

/// The kind of a configuration the build declares itself.
pub(crate) fn custom_configuration_kind(config: &str) -> DependencyKind {
    if has_test_word(config) {
        DependencyKind::Development
    } else {
        DependencyKind::Normal
    }
}

/// Returns whether `config` is a recognized Gradle dependency configuration word.
#[cfg(any(test, feature = "lsp-responses"))]
pub(crate) fn is_dependency_configuration(config: &str) -> bool {
    dependency_configuration_kind(config).is_some()
}

/// Whether a camelCase configuration name has a standalone `test` word (`testImplementation`,
/// `androidTestImplementation`), so a name that merely contains the letters (`latestApi`) is
/// not a test configuration.
fn has_test_word(configuration: &str) -> bool {
    let mut word = String::new();
    let mut previous_lower_or_digit = false;
    for ch in configuration.chars().chain(std::iter::once('_')) {
        let boundary =
            !ch.is_ascii_alphanumeric() || (ch.is_ascii_uppercase() && previous_lower_or_digit);
        if boundary {
            if word.eq_ignore_ascii_case("test") {
                return true;
            }
            word.clear();
        }
        if ch.is_ascii_alphanumeric() {
            word.push(ch);
        }
        previous_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
    }
    false
}

/// Result of parsing a Gradle build script, settings file, or version catalog.
#[non_exhaustive]
#[derive(Debug)]
pub struct GradleParseResult {
    /// Dependencies found in the file.
    pub dependencies: Vec<GradleDependency>,
    /// URI of the manifest this result was parsed from.
    pub uri: Url,
    /// `Some((kept, total))` once the manifest declared more dependencies than
    /// `deps_core::MAX_DEPENDENCIES_PER_DOCUMENT` (#796), read by
    /// [`deps_core::ParseResult::dependency_truncation`]'s override below.
    pub dependency_truncation: Option<deps_core::DependencyTruncation>,
    /// Declarations skipped as invalid (#2170), surfaced through
    /// [`deps_core::ParseResult::invalid_declarations`].
    pub invalid_declarations: Vec<deps_core::InvalidDeclarationOccurrence>,
    /// Per-parse dynamic file/subtree watches discovered while parsing (#2551, #2552).
    pub(crate) dynamic_watches: Vec<deps_core::ecosystem::DynamicWatch>,
}

/// Resolves `$var` and `${var}` references in dependency versions using the given properties map.
///
/// If a version is a variable reference and the variable is found in `properties`,
/// the version is replaced with the resolved value. The version_range is kept as-is
/// (pointing to the variable reference in source).
pub fn resolve_variables(
    deps: &mut [GradleDependency],
    properties: &HashMap<String, PropertyValue>,
) {
    resolve_version_variables(deps, |name| properties.get(name).map(PropertyValue::as_str));
}

/// Resolves whole-version `$name` / `${name}` references through `lookup`.
fn resolve_version_variables<'a>(
    deps: &mut [GradleDependency],
    lookup: impl Fn(&str) -> Option<&'a str>,
) {
    for dep in deps.iter_mut() {
        if let Some(ref ver) = dep.version_req
            && let Some(resolved) = resolve_variable_ref(ver.as_str(), &lookup)
        {
            dep.version_req = Some(resolved.into());
            dep.indirect_version = Some(deps_core::IndirectVersion::Property);
        }
    }
}

/// Resolves version variables from the script's own `def`/`val` declarations first, then from
/// `gradle.properties` (#2514). A name the script assigns two different values stays unresolved.
fn resolve_script_version_variables(
    deps: &mut [GradleDependency],
    source: Masked<'_>,
    properties: Option<&HashMap<String, PropertyValue>>,
) {
    let references_variable = deps.iter().any(|dep| {
        dep.version_req
            .as_ref()
            .is_some_and(|v| v.as_str().trim().starts_with('$'))
    });
    if !references_variable {
        return;
    }
    let locals = local_variables(source);
    resolve_version_variables(deps, |name| match locals.get(name) {
        Some(local) => local.filter(|value| value.len() <= MAX_INTERPOLATED_VALUE_BYTES),
        None => properties?.get(name).map(PropertyValue::as_str),
    });
}

/// `$name` or `${name}` inside a coordinate.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RE_NAME_VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_.]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
        .expect("RE_NAME_VARIABLE")
});

/// A string variable the script declares: `def`/`val`/`var`/`String x = "..."` or `ext.x = "..."`.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RE_LOCAL_VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(?:def\s|val\s|var\s|String\s|ext\.)\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*String\s*)?=\s*(?:"([^"$\n]*)"|'([^'\n]*)')"#,
    )
    .expect("RE_LOCAL_VARIABLE")
});

/// An assignment line of an `ext { }` block.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RE_EXT_ENTRY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"([^"$\n]*)"|'([^'\n]*)')"#)
        .expect("RE_EXT_ENTRY")
});

/// The string variables of a script; `None` for a name assigned two different values.
fn local_variables(source: Masked<'_>) -> HashMap<&str, Option<&str>> {
    let ext_bodies = find_blocks(source.structure, BlockKeyword::Ext)
        .into_iter()
        .map(|block| {
            let end = block.close.unwrap_or(source.structure.len());
            source.slice(block.open + 1..end).code
        });
    let assignments = RE_LOCAL_VARIABLE
        .captures_iter(source.code)
        .chain(ext_bodies.flat_map(|body| RE_EXT_ENTRY.captures_iter(body)));
    let mut variables: HashMap<&str, Option<&str>> = HashMap::new();
    for captures in assignments {
        let value = captures.get(2).or_else(|| captures.get(3));
        if let (Some(name), Some(value)) = (captures.get(1), value) {
            variables
                .entry(name.as_str())
                .and_modify(|known| {
                    if *known != Some(value.as_str()) {
                        *known = None;
                    }
                })
                .or_insert(Some(value.as_str()));
        }
    }
    variables
}

/// Substitutes variables in `group:artifact` names from the script and `gradle.properties`. A
/// name that stays unresolved is dropped and reported, so it is never looked up unexpanded and
/// the declaration does not pass as checked (#2440).
fn resolve_name_variables(
    result: &mut GradleParseResult,
    source: Masked<'_>,
    properties: Option<&HashMap<String, PropertyValue>>,
) {
    if !result
        .dependencies
        .iter()
        .any(|dep| package_name_is_unexpanded_template(dep.name.as_str()))
    {
        return;
    }
    let locals = local_variables(source);
    let lookup = |name: &str| match locals.get(name) {
        Some(local) => *local,
        None => properties?.get(name).map(PropertyValue::as_str),
    };
    let invalid = &mut result.invalid_declarations;
    let mut budget = deps_core::InvalidDeclarationBudget::new(
        deps_core::MAX_DEPENDENCIES_PER_DOCUMENT.saturating_sub(invalid.len()),
    );
    result.dependencies.retain_mut(|dep| {
        if !package_name_is_unexpanded_template(dep.name.as_str()) {
            return true;
        }
        if let Some(name) = substitute_name(dep.name.as_str(), lookup) {
            dep.name = name.into();
            return true;
        }
        budget.record_with(invalid, || deps_core::InvalidDeclarationOccurrence {
            range: dep.name_range,
            key: dep.configuration.as_str().to_string(),
            reason: deps_core::InvalidDeclarationReason::UnsupportedValue,
        });
        false
    });
}

/// `text` with every `$name` / `${name}` replaced through `lookup`; `None` when a variable is
/// unknown or the result exceeds `MAX_INTERPOLATED_VALUE_BYTES`.
pub(crate) fn substitute_variables<'a>(
    text: &str,
    lookup: impl Fn(&str) -> Option<&'a str>,
) -> Option<String> {
    let mut resolved = String::new();
    let mut copied = 0;
    for captures in RE_NAME_VARIABLE.captures_iter(text) {
        let whole = captures.get(0)?;
        let variable = captures.get(1).or_else(|| captures.get(2))?;
        resolved.push_str(text.get(copied..whole.start())?);
        resolved.push_str(lookup(variable.as_str())?);
        copied = whole.end();
        if resolved.len() > MAX_INTERPOLATED_VALUE_BYTES {
            return None;
        }
    }
    resolved.push_str(text.get(copied..)?);
    (resolved.len() <= MAX_INTERPOLATED_VALUE_BYTES).then_some(resolved)
}

/// `name` with every variable replaced; `None` unless the result is a plain `group:artifact`.
fn substitute_name<'a>(name: &str, lookup: impl Fn(&str) -> Option<&'a str>) -> Option<String> {
    let resolved = substitute_variables(name, lookup)?;
    let (group, artifact) = resolved.split_once(':')?;
    let plain =
        |part: &str| !part.is_empty() && !part.contains(|c: char| c == ':' || c.is_whitespace());
    (plain(group) && plain(artifact) && !package_name_is_unexpanded_template(&resolved))
        .then_some(resolved)
}

/// Returns the resolved value if `value` is a `$name` or `${name}` reference. Returns `None` otherwise.
fn resolve_variable_ref<'a>(
    value: &str,
    lookup: impl Fn(&str) -> Option<&'a str>,
) -> Option<String> {
    let trimmed = value.trim();
    let name = trimmed
        .strip_circumfix("${", '}')
        .or_else(|| trimmed.strip_prefix('$'))?;
    lookup(name).map(str::to_string)
}

/// A Gradle DSL block [`find_block_spans`] can locate; a closed set, so its keywords are ASCII
/// by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockKeyword {
    /// `buildscript { }`.
    Buildscript,
    /// `dependencies { }`.
    Dependencies,
    /// `pluginManagement { }` of a settings file.
    PluginManagement,
    /// `plugins { }`.
    Plugins,
    /// The `version { }` rich-version block of one dependency.
    Version,
    /// `ext { }` extra properties.
    Ext,
    /// `versionCatalogs { }` of a settings file.
    VersionCatalogs,
}

impl BlockKeyword {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Buildscript => "buildscript",
            Self::Dependencies => "dependencies",
            Self::PluginManagement => "pluginManagement",
            Self::Plugins => "plugins",
            Self::Version => "version",
            Self::Ext => "ext",
            Self::VersionCatalogs => "versionCatalogs",
        }
    }
}

/// Which Gradle manifest shape a URI's basename identifies (issue #1436), so the parser and
/// `ecosystem::GradleEcosystem::detect_completion_context` dispatch from the same
/// classification instead of independently re-deriving (and potentially diverging on) it from
/// the raw URI string — mirrors `deps_pypi::ecosystem::PypiManifestKind`'s `from_uri` pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GradleManifestKind {
    /// A `*.versions.toml` version catalog (`libs`, or any custom name).
    Catalog,
    /// `settings.gradle`/`settings.gradle.kts`: plugin-management declarations, not the
    /// dependency-coordinate DSL `build.gradle(.kts)` uses.
    Settings,
    /// `build.gradle.kts` (Kotlin DSL).
    KotlinBuild,
    /// `build.gradle` (Groovy DSL).
    GroovyBuild,
    /// Not a recognized Gradle manifest shape.
    Other,
}

impl GradleManifestKind {
    pub(crate) fn from_uri(uri: &Url) -> Self {
        let path = uri.path();
        let basename = path.rsplit('/').next().unwrap_or_default();
        if crate::is_catalog_file_name(basename) {
            Self::Catalog
        } else if GradleSettingsFile::of_name(basename).is_some() {
            Self::Settings
        } else if path.ends_with(".gradle.kts") {
            Self::KotlinBuild
        } else if path.ends_with(".gradle") {
            Self::GroovyBuild
        } else {
            Self::Other
        }
    }
}

/// Parses a Gradle file, dispatching to the catalog/settings/Kotlin-DSL/Groovy-DSL
/// parser based on its filename, then resolves `$var`/`${var}` property references
/// for build files.
///
/// Uses a fresh, one-shot [`properties::GradlePropertiesCache`] — callers that parse many
/// files sharing the same ancestor `gradle.properties` chain (i.e. `GradleEcosystem`) should
/// call [`parse_gradle_with_cache`] with a cache reused across calls instead, to actually get
/// the benefit of [`deps_core::MtimeFileCache`]'s mtime-gated memoization.
///
/// # Errors
///
/// Returns an error if the file's dedicated parser fails (e.g. malformed TOML for
/// a version catalog).
pub fn parse_gradle(content: &str, uri: &Url) -> Result<GradleParseResult> {
    parse_gradle_with_cache(content, uri, &properties::GradlePropertiesCache::new())
}

/// Like [`parse_gradle`], but resolving `$var`/`${var}` property references through `cache`
/// instead of a fresh, unshared one.
///
/// The cache should be held by the caller (e.g. `GradleEcosystem`) and reused across every file
/// parsed, so an ancestor `gradle.properties` shared by many build files is read and parsed once
/// per mtime, not once per parse (#1514).
///
/// # Errors
///
/// Returns an error if the file's dedicated parser fails (e.g. malformed TOML for
/// a version catalog).
pub fn parse_gradle_with_cache(
    content: &str,
    uri: &Url,
    cache: &properties::GradlePropertiesCache,
) -> Result<GradleParseResult> {
    parse_gradle_with_caches(content, uri, cache, &SettingsCatalogCache::new())
}

/// [`parse_gradle_with_cache`], also reusing the settings catalog declarations.
pub(crate) fn parse_gradle_with_caches(
    content: &str,
    uri: &Url,
    cache: &properties::GradlePropertiesCache,
    catalogs: &SettingsCatalogCache,
) -> Result<GradleParseResult> {
    parse_gradle_with_options(
        content,
        uri,
        cache,
        catalogs,
        deps_core::policy_config::GradleRemoteScriptsSetting::FailClosed,
    )
}

/// [`parse_gradle_with_caches`], also applying `remote_scripts` policy (#2550).
pub(crate) fn parse_gradle_with_options(
    content: &str,
    uri: &Url,
    cache: &properties::GradlePropertiesCache,
    catalogs: &SettingsCatalogCache,
    remote_scripts: deps_core::policy_config::GradleRemoteScriptsSetting,
) -> Result<GradleParseResult> {
    let kind = GradleManifestKind::from_uri(uri);
    // Directory derived via `resolve_manifest_file_path` (#1090), not the raw `uri.path()`
    // string used for dispatch: that string has no scheme/host check, so a non-file:/remote-host
    // URI could read files of this process's local filesystem.
    let path = deps_core::lockfile::resolve_manifest_file_path(uri);
    let project_dir = path.as_deref().and_then(Path::parent);
    let dsl = match kind {
        GradleManifestKind::KotlinBuild => Some(Dsl::Kotlin),
        GradleManifestKind::GroovyBuild => Some(Dsl::Groovy),
        GradleManifestKind::Catalog | GradleManifestKind::Settings | GradleManifestKind::Other => {
            None
        }
    };
    // Masked once and shared by every reader of a build script (#2467).
    let masked = dsl.map(|dsl| (dsl, MaskedSource::new(content, dsl)));
    let mut result = match (kind, &masked) {
        (GradleManifestKind::Catalog, _) => catalog::parse_version_catalog(content, uri)?,
        (GradleManifestKind::Settings, _) => settings::parse_settings(content, uri),
        (_, Some((dsl, masked))) => {
            let accessors = project_dir.map_or(CatalogAccessors::Conventional, |dir| {
                catalogs.accessors(dir)
            });
            let compose = plugins::ComposePlugin::of(masked.view(), |aliases| {
                project_dir.is_some_and(|dir| {
                    catalogs.alias_applies(dir, aliases, plugins::COMPOSE_PLUGIN)
                })
            });
            notation::parse_masked_build_script(content, uri, *dsl, masked, &accessors, compose)
        }
        (_, None) => {
            return Ok(GradleParseResult {
                dependencies: vec![],
                uri: uri.clone(),
                dependency_truncation: None,
                invalid_declarations: Vec::new(),
                dynamic_watches: Vec::new(),
            });
        }
    };

    // #1212: `content { includeGroup(...) }`-restricted `repositories { }` entries are a
    // real static per-group binding, unlike general-purpose `repositories { }` DSL evaluation.
    let (mut restrictions, scanned) = if let Some((_, masked)) = &masked {
        tag_buildscript_scope(&mut result.dependencies, content, masked.view().structure);

        let props = project_dir.map(|dir| properties::load_gradle_properties(dir, cache));
        resolve_script_version_variables(&mut result.dependencies, masked.view(), props.as_ref());
        resolve_name_variables(&mut result, masked.view(), props.as_ref());

        let scan = scan_repositories(content, masked, skipped_blocks());
        warn_unevaluated(&scan.restrictions);
        let scanned = governing::ScannedScript {
            source: masked.view(),
            unbound_filter: scan.unbound_filter,
            listing: scan.library_listing,
        };
        (scan.restrictions, Some(scanned))
    } else {
        (Vec::new(), None)
    };
    // Settings files declare only plugins, which the project repositories do not govern.
    let library_only = if let Some(path) = path.as_deref()
        && kind != GradleManifestKind::Settings
    {
        let governing =
            governing::governing_restrictions(path, scanned, cache, catalogs, remote_scripts);
        result.dynamic_watches = governing.dynamic_watches;
        restrictions.extend(governing.shared);
        governing.libraries
    } else {
        if let Some(path) = path.as_deref()
            && kind == GradleManifestKind::Settings
        {
            result.dynamic_watches =
                governing::settings_dynamic_watches(path, content, cache, catalogs, remote_scripts);
        }
        Vec::new()
    };
    // Plugins resolve through `pluginManagement { repositories }`, not the project's.
    let mut plugin_restrictions: Vec<_> = restrictions
        .iter()
        .filter(|restriction| matches!(restriction.filter, ContentFilter::Unreadable))
        .cloned()
        .collect();
    if result
        .dependencies
        .iter()
        .any(|dep| dep.configuration == GradleConfiguration::Plugin)
        && let Some(path) = path.as_deref()
    {
        let own = (kind == GradleManifestKind::Settings).then_some(content);
        let declaring = (kind == GradleManifestKind::Catalog).then_some(catalogs);
        plugin_restrictions.extend(governing::plugin_restrictions(
            path,
            own,
            cache,
            declaring,
            remote_scripts,
        ));
    }
    restrictions.extend(library_only);
    apply_restrictions(&mut result.dependencies, &restrictions, Resolver::Project);
    apply_restrictions(
        &mut result.dependencies,
        &plugin_restrictions,
        Resolver::Plugins,
    );

    Ok(result)
}

/// Which repositories resolve a dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Resolver {
    /// The project's `repositories`.
    Project,
    /// `pluginManagement { repositories }`.
    Plugins,
}

/// The blocks of a script whose repositories do not govern project dependencies.
///
/// `pluginManagement` is skipped in every file: Gradle accepts it only in a settings file, and
/// in a script a settings file applies, where it governs plugins and not libraries (#2532).
const fn skipped_blocks() -> &'static [BlockKeyword] {
    &[BlockKeyword::Buildscript, BlockKeyword::PluginManagement]
}

fn is_settings_file(path: &Path) -> bool {
    GradleSettingsFile::of(path).is_some()
}

fn has_settings_file(dir: &Path) -> bool {
    GradleSettingsFile::ALL
        .iter()
        .any(|settings| deps_core::fs_probe::is_file(&dir.join(settings.file_name())))
}

deps_core::impl_parse_result!(
    GradleParseResult,
    GradleDependency {
        dependencies: dependencies,
        uri: uri,
        dependency_truncation: dependency_truncation,
        invalid_declarations: invalid_declarations,
        dynamic_watched_paths: dynamic_watches,
    }
);

/// One `content { includeGroup(...) }`-style restriction read from a `repositories { }` block
/// (#1212), naming the repository that claims the matching dependencies.
#[derive(Debug, Clone, Hash)]
pub(crate) struct RepositoryContentRestriction {
    /// What the repository's `content { }` block binds to it.
    filter: ContentFilter,
    /// The repository claiming a matching dependency.
    repository: ClaimingRepository,
}

/// The repository behind a content filter.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ClaimingRepository {
    /// Its declared URL, shared by every filter of the repository.
    Url(Arc<str>),
    /// No URL can be read, or the repository is the local Maven cache.
    Unresolved,
}

impl ClaimingRepository {
    /// A URL past [`MAX_REPOSITORY_URL_BYTES`] is not kept.
    fn url(url: &str) -> Self {
        if url.len() > MAX_REPOSITORY_URL_BYTES {
            Self::Unresolved
        } else {
            Self::Url(url.into())
        }
    }

    fn source(&self) -> DependencySource {
        match self {
            Self::Url(url) => DependencySource::CustomRegistry {
                url: url.to_string(),
            },
            Self::Unresolved => DependencySource::UnresolvedRepository,
        }
    }

    /// The URL's host only: the full URL may carry credentials.
    fn log_host(&self) -> Option<String> {
        match self {
            Self::Url(url) => Url::parse(url)
                .ok()
                .and_then(|url| url.host_str().map(str::to_owned)),
            Self::Unresolved => None,
        }
    }
}

/// One `content { }` rule, a closed set: matched exhaustively, never recovered from a string.
#[derive(Debug, Clone, Hash)]
enum ContentFilter {
    /// `includeGroup`: the dependency's exact group id.
    Group(String),
    /// `includeGroupAndSubgroups`: the group id itself or any group below it.
    GroupAndSubgroups(String),
    /// `includeGroupByRegex`: a regular expression matching the whole group id.
    GroupRegex(GroupRegex),
    /// `includeModule`/`includeVersion`: the dependency's exact group id and artifact id. The
    /// version is not evaluated, so every version of the module is claimed.
    // ASSUMPTION: claiming other versions too is the safe side of a version filter (#2394).
    Module { group: String, module: String },
    /// `includeModuleByRegex`/`includeVersionByRegex`, the version not evaluated either.
    ModuleRegex {
        group: GroupRegex,
        module: GroupRegex,
    },
    /// A filter whose claim cannot be read: it covers every dependency.
    Unreadable,
}

/// Order in which filters claim a dependency: a less exact one never outranks a more exact one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FilterPrecedence {
    Literal,
    Regex,
    Unevaluable,
}

impl ContentFilter {
    const fn precedence(&self) -> FilterPrecedence {
        match self {
            Self::Group(_) | Self::GroupAndSubgroups(_) | Self::Module { .. } => {
                FilterPrecedence::Literal
            }
            Self::GroupRegex(GroupRegex::Exact(_) | GroupRegex::Superset(_))
            | Self::ModuleRegex {
                group: GroupRegex::Exact(_) | GroupRegex::Superset(_),
                module: GroupRegex::Exact(_) | GroupRegex::Superset(_),
            } => FilterPrecedence::Regex,
            Self::GroupRegex(GroupRegex::Unevaluable)
            | Self::ModuleRegex { .. }
            | Self::Unreadable => FilterPrecedence::Unevaluable,
        }
    }

    fn matches(&self, group_id: &str, artifact_id: &str) -> bool {
        match self {
            Self::Group(group) => group_id == group,
            Self::GroupAndSubgroups(group) => group_id
                .strip_prefix(group.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.')),
            Self::GroupRegex(regex) => regex.is_match(group_id),
            Self::Module { group, module } => group_id == group && artifact_id == module,
            Self::ModuleRegex { group, module } => {
                group.is_match(group_id) && module.is_match(artifact_id)
            }
            Self::Unreadable => true,
        }
    }
}

/// An `includeGroupByRegex` pattern, compiled once at parse time.
///
/// Gradle evaluates the pattern with `java.util.regex`; the `regex` crate lacks some of its
/// constructs. A pattern it cannot evaluate must never make a private coordinate look public,
/// so it degrades toward matching more, never less.
#[derive(Debug, Clone)]
enum GroupRegex {
    /// The pattern compiled as written.
    Exact(Regex),
    /// The pattern uses lookaround, which only narrows a match: with each lookaround replaced
    /// by an empty group it matches a superset of the groups the original does.
    Superset(Regex),
    /// The pattern cannot be evaluated at all: it is treated as covering every group.
    Unevaluable,
}

/// By variant and pattern: `Regex` itself is not hashable.
impl Hash for GroupRegex {
    fn hash<H: Hasher>(&self, state: &mut H) {
        std::mem::discriminant(self).hash(state);
        match self {
            Self::Exact(re) | Self::Superset(re) => re.as_str().hash(state),
            Self::Unevaluable => {}
        }
    }
}

impl GroupRegex {
    fn new(source: &str) -> Self {
        if source.len() > MAX_FILTER_REGEX_BYTES {
            return Self::Unevaluable;
        }
        let unescaped = ascii_classes(&source.replace("\\\\", "\\"));
        if let Some(regex) = compile_anchored(&unescaped) {
            return Self::Exact(regex);
        }
        let neutralized = neutralize_lookarounds(&unescaped);
        if neutralized == unescaped {
            return Self::Unevaluable;
        }
        compile_anchored(&neutralized).map_or(Self::Unevaluable, Self::Superset)
    }

    fn is_match(&self, group_id: &str) -> bool {
        match self {
            Self::Exact(re) | Self::Superset(re) => re.is_match(group_id),
            Self::Unevaluable => true,
        }
    }
}

/// Matches a repository's own `url` declaration inside its body: Kotlin's `url = uri("...")`/
/// `url = "..."`, or Groovy's `url '...'`/`url "..."`/`url = '...'` — both DSLs tolerated. Also
/// matches `setUrl("...")` and the Gradle 7/8 lazy-property idiom `url.set("...")`/
/// `url.set(uri("..."))` (impl-critic #3 follow-up to #1212).
// Compile-time-constant patterns; a malformed literal is a build-visible programmer error,
// not attacker-influenceable input.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RE_REPOSITORY_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:\burl\s*=?\s*(?:uri\()?|\bsetUrl\s*\(\s*|\burl\.set\s*\(\s*(?:uri\()?)["']([^"']+)["']\)?"#,
    )
    .expect("RE_REPOSITORY_URL")
});
/// Matches a repository call's own parenthesized URL argument, positional
/// (`maven("https://...")`) or named (`maven(url = "https://...")`) — G1 (impl-critic): the
/// idiomatic Kotlin DSL form for a repo declared with a `content { }` filter, e.g. `maven(
/// "https://...") { content { includeGroup("...") } }`. Anchored to the *whole* call-args text
/// (via [`extract_call_paren_url`]'s own extraction, not this pattern) so an unexpected extra
/// argument fails closed (no url) rather than guessing.
// Same guarantee as RE_REPOSITORY_URL above.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RE_REPO_CALL_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*(?:url\s*=\s*)?["']([^"']+)["']\s*$"#).expect("RE_REPO_CALL_URL")
});

/// Matches a braceless `maven("...")` call, as written inside `forRepository { }`.
// Same guarantee as RE_REPOSITORY_URL above.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RE_MAVEN_CALL_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bmaven\s*\(\s*(?:uri\(\s*)?["']([^"']+)["']"#).expect("RE_MAVEN_CALL_URL")
});

/// Returns the byte index of the `}` matching the `{` at `open` (which must be a `{` byte),
/// counting braces only; `None` if the file has no matching close.
///
/// Callers pass [`Masked::structure`], so braces inside comments and strings are not counted.
fn find_matching_brace(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, b) in text.as_bytes().iter().enumerate().skip(open) {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Offsets just past every whole-word `word` of `structure`.
pub(crate) fn word_ends<'a>(structure: &'a str, word: &'a str) -> impl Iterator<Item = usize> + 'a {
    structure.match_indices(word).filter_map(move |(at, _)| {
        let end = at + word.len();
        let bytes = structure.as_bytes();
        let inside = at
            .checked_sub(1)
            .and_then(|before| bytes.get(before))
            .is_some_and(|&b| is_name_byte(b))
            || bytes.get(end).is_some_and(|&b| is_name_byte(b));
        (!inside).then_some(end)
    })
}

/// The span of `spans` (sorted and disjoint, as [`find_blocks`] yields them) containing `at`.
fn enclosing_span<T: Ord + Copy>(spans: &[(T, T)], at: T) -> Option<(T, T)> {
    let index = spans.partition_point(|&(_, close)| close < at);
    spans.get(index).copied().filter(|&(open, _)| open <= at)
}

/// Marks every dependency declared inside a `buildscript { }` block as
/// [`deps_core::LockScope::BuildScript`]: those are locked in `buildscript-gradle.lockfile`,
/// apart from the project's own `gradle.lockfile`. Positional, so a `classpath` string outside
/// the block stays [`deps_core::LockScope::Project`].
fn tag_buildscript_scope(dependencies: &mut [GradleDependency], content: &str, structure: &str) {
    let spans = find_block_spans(structure, BlockKeyword::Buildscript);
    if spans.is_empty() {
        return;
    }
    let table = LineOffsetTable::new(content);
    let at = |offset: usize| {
        let position = table.byte_offset_to_position(content, offset);
        (position.line, position.character)
    };
    let bounds: Vec<_> = spans.iter().map(|&(s, e)| (at(s), at(e))).collect();
    for dependency in dependencies {
        let start = dependency.name_range.start;
        let from = (start.line, start.character);
        if enclosing_span(&bounds, from).is_some() {
            dependency.lock_scope = deps_core::LockScope::BuildScript;
        }
    }
}

/// A `<keyword> { }` block: where the keyword and the braces sit.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Block {
    pub(crate) keyword_start: usize,
    pub(crate) open: usize,
    /// `None` when the file never closes the block.
    pub(crate) close: Option<usize>,
}

/// Every `<keyword> { }` block of `structure` ([`Masked::structure`]) that is not nested in
/// another block of the same keyword. Whitespace, newlines included, may precede the `{`.
///
/// A linear text scan, not a depth-aware walk: blocks are found regardless of nesting depth, and
/// an unmatched `{` ends the scan.
// Every slice bound comes from `str::find` of the ASCII `keyword` (plus its length).
#[expect(clippy::string_slice, reason = "bounds are ASCII match positions")]
pub(crate) fn find_blocks(structure: &str, keyword: BlockKeyword) -> Vec<Block> {
    let keyword = keyword.as_str();
    let mut blocks = Vec::new();
    let mut search_from = 0usize;

    while let Some(rel) = structure[search_from..].find(keyword) {
        let keyword_start = search_from + rel;
        let after_kw = keyword_start + keyword.len();
        search_from = after_kw;

        let preceded_by_ident_char = structure
            .as_bytes()
            .get(keyword_start.wrapping_sub(1))
            .is_some_and(|&b| is_name_byte(b));
        let rest = &structure[after_kw..];
        let trimmed = rest.trim_start();
        if preceded_by_ident_char || !trimmed.starts_with('{') {
            continue;
        }
        let open = after_kw + (rest.len() - trimmed.len());
        let close = find_matching_brace(structure, open);
        blocks.push(Block {
            keyword_start,
            open,
            close,
        });
        let Some(close) = close else {
            break;
        };
        search_from = close + 1;
    }

    blocks
}

/// Byte ranges (keyword through closing brace) of every closed [`find_blocks`] block.
///
/// Used for `buildscript` (#1212 impl-critic S1): a `content { }` restriction declared inside
/// `buildscript { repositories { ... } }` scopes *plugin* resolution, so it must not reclassify
/// a project dependency (see [`scan_repositories`]).
pub(crate) fn find_block_spans(structure: &str, keyword: BlockKeyword) -> Vec<(usize, usize)> {
    find_blocks(structure, keyword)
        .into_iter()
        .filter_map(|block| Some((block.keyword_start, block.close?)))
        .collect()
}

/// The restrictions [`scan_repositories`] reads outside `buildscript { }`.
#[cfg(test)]
pub(crate) fn parse_repository_content_restrictions(
    content: &str,
    dsl: Dsl,
) -> Vec<RepositoryContentRestriction> {
    let masked = MaskedSource::new(content, dsl);
    let restrictions =
        scan_repositories(content, &masked, &[BlockKeyword::Buildscript]).restrictions;
    warn_unevaluated(&restrictions);
    restrictions
}

/// Which repositories the `repositories` declarations of a scanned text list, ordered so that
/// the maximum of several scans describes them together.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum RepositoryListing {
    #[default]
    Absent,
    /// Repositories are listed, none of them a public shorthand serving everything.
    PrivateOnly,
    Public,
}

/// Classifies one `repositories` body. A public repository wrapped in `exclusiveContent` serves
/// only what its filter names, so it does not count.
fn listing_of(body: &str) -> RepositoryListing {
    if body.trim().is_empty() {
        return RepositoryListing::Absent;
    }
    let exclusive = exclusive_spans(body);
    let mut shorthands = PUBLIC_REPOSITORIES
        .iter()
        .filter(|&&name| name != LOCAL_REPOSITORY);
    let public = shorthands.any(|name| {
        body.match_indices(name).any(|(at, _)| {
            let ends_inside = body
                .as_bytes()
                .get(at + name.len())
                .is_some_and(|&b| is_name_byte(b));
            !ends_inside
                && !starts_inside_word(body, at)
                && !exclusive.iter().any(|span| span.contains(&at))
        })
    });
    if public {
        RepositoryListing::Public
    } else {
        RepositoryListing::PrivateOnly
    }
}

/// The `exclusiveContent { }` blocks of a `repositories` body.
fn exclusive_spans(body: &str) -> Vec<std::ops::Range<usize>> {
    body.match_indices(EXCLUSIVE_CONTENT)
        .filter_map(|(at, _)| {
            let open = at + body.get(at..)?.find('{')?;
            Some(at..find_matching_brace(body, open).unwrap_or(body.len()))
        })
        .collect()
}

/// Hosts of the public registries a library is looked up on, whose repositories count as public
/// when declared by URL.
const PUBLIC_REPOSITORY_HOSTS: &[&str] = &[
    "dl.google.com",
    "maven.google.com",
    "plugins.gradle.org",
    "repo.maven.apache.org",
    "repo1.maven.org",
];

/// Whether `code` names a [`PUBLIC_REPOSITORY_HOSTS`] host outside `exclusive`, as the host of a
/// URL and not as a prefix of a longer name or as user information.
fn names_public_host(code: &str, exclusive: &[std::ops::Range<usize>]) -> bool {
    PUBLIC_REPOSITORY_HOSTS.iter().any(|host| {
        code.match_indices(host).any(|(at, _)| {
            let after = code
                .get(at + host.len()..)
                .and_then(|rest| rest.chars().next());
            code.get(..at).is_some_and(|before| before.ends_with("://"))
                && after.is_none_or(|next| {
                    matches!(next, '/' | '\'' | '"' | ')' | ':' | ';') || next.is_whitespace()
                })
                && !exclusive.iter().any(|span| span.contains(&at))
        })
    })
}

/// The private repositories of a `repositories` body, and how many of them have no content
/// filter. An `exclusiveContent` block is a filtered repository.
fn private_repositories(structure: &str, exclusive: &[std::ops::Range<usize>]) -> (usize, usize) {
    let (mut total, mut unfiltered) = (exclusive.len(), 0);
    for call in PRIVATE_REPOSITORY_CALLS {
        for (at, _) in structure.match_indices(call) {
            let ends_inside = structure
                .as_bytes()
                .get(at + call.len())
                .is_some_and(|&b| is_name_byte(b));
            if ends_inside
                || starts_inside_word(structure, at)
                || exclusive.iter().any(|span| span.contains(&at))
            {
                continue;
            }
            total += 1;
            let statement = structure
                .get(at..statement_end(structure, at))
                .unwrap_or_default();
            if filter_names(statement).next().is_none() {
                unfiltered += 1;
            }
        }
    }
    (total, unfiltered)
}

/// Repository calls that declare a non-shorthand repository.
const PRIVATE_REPOSITORY_CALLS: [&str; 3] = ["maven", "ivy", "flatDir"];

/// The listing as it decides where libraries are looked up (#2531). Private repositories that
/// all carry content filters bind only the coordinates they name (#1212) and leave the rest to
/// the public default, so they count as [`RepositoryListing::Public`]; so does a public registry
/// declared by URL. Any private repository without a filter, or the local cache alone, keeps the
/// build private-only.
fn library_listing_of(body: Masked<'_>) -> RepositoryListing {
    let listing = listing_of(body.structure);
    if listing != RepositoryListing::PrivateOnly {
        return listing;
    }
    let exclusive = exclusive_spans(body.structure);
    let (total, unfiltered) = private_repositories(body.structure, &exclusive);
    if names_public_host(body.code, &exclusive) || (total > 0 && unfiltered == 0) {
        RepositoryListing::Public
    } else {
        RepositoryListing::PrivateOnly
    }
}

/// What [`scan_repositories`] read from one file.
struct RepositoryScan {
    listing: RepositoryListing,
    /// The listing as it decides where libraries are looked up, see [`library_listing_of`].
    library_listing: RepositoryListing,
    restrictions: Vec<RepositoryContentRestriction>,
    /// A content-filter call sits outside every `repositories` declaration recognized.
    unbound_filter: bool,
}

/// Offsets of the content-filter method names in `structure`.
fn filter_names(structure: &str) -> impl Iterator<Item = usize> + '_ {
    INCLUDE_METHODS
        .iter()
        .map(|&(name, _)| name)
        .chain([EXCLUSIVE_CONTENT])
        .flat_map(move |name| {
            structure.match_indices(name).filter_map(move |(at, _)| {
                let ends_inside = structure
                    .as_bytes()
                    .get(at + name.len())
                    .is_some_and(|&b| is_name_byte(b));
                (!ends_inside && !starts_inside_word(structure, at)).then_some(at)
            })
        })
}

/// Scans `content` for every `repositories` declaration and, within each, every nested
/// repository entry (`maven { ... }`, `ivy { ... }`, etc.) that declares a `content { }` or
/// `mavenContent { }` restriction or sits in an `exclusiveContent { }` wrapper, returning one
/// [`RepositoryContentRestriction`] per `include*` call found. A filter that cannot be read
/// claims every dependency, so a private coordinate is never looked up publicly.
///
/// Ignores declarations inside any `skipped` block: `buildscript { }` scopes plugin resolution,
/// not the project's own dependencies (#1212 impl-critic S1).
// Every slice bound here comes from `str::find` of an ASCII literal ("repositories", "{") or
// from `find_matching_brace`'s brace byte position — always a char boundary.
#[expect(clippy::string_slice, reason = "bounds are ASCII match positions")]
fn scan_repositories(
    content: &str,
    masked: &MaskedSource,
    skipped: &[BlockKeyword],
) -> RepositoryScan {
    let mut scan = FilterScan::default();
    let masked = masked.for_repository_filters(content);
    if masked.templates_skipped() {
        scan.push(unreadable_restriction(&ClaimingRepository::Unresolved));
    }
    let source = masked.view();
    let content = source.structure;
    let skipped_spans: Vec<_> = skipped
        .iter()
        .map(|&keyword| find_block_spans(content, keyword))
        .collect();
    let mut search_from = 0usize;
    let mut listing = RepositoryListing::Absent;
    let mut library_listing = RepositoryListing::Absent;
    // Where a filter call is accounted for: recognized bodies and the skipped blocks.
    let mut accounted: Vec<(usize, usize)> = skipped_spans.iter().flatten().copied().collect();

    while let Some(rel) = content[search_from..].find("repositories") {
        let kw_start = search_from + rel;
        let after_kw = kw_start + "repositories".len();
        search_from = after_kw;

        // Skip a longer identifier merely containing "repositories" (e.g. a hypothetical
        // "myRepositories" call) — never a real Gradle block.
        if starts_inside_word(content, kw_start) {
            continue;
        }

        if let Some((_, span_end)) = skipped_spans
            .iter()
            .find_map(|spans| enclosing_span(spans, kw_start))
        {
            search_from = span_end + 1;
            continue;
        }

        let rest = &content[after_kw..];
        let trimmed = rest.trim_start();
        let at = after_kw + (rest.len() - trimmed.len());
        // `repositories.maven { }` declares the same as `repositories { maven { } }`.
        let (body, next) = if trimmed.starts_with('.') {
            let end = statement_end(content, at + 1);
            (at + 1..end, end)
        } else if trimmed.starts_with('{') {
            let Some(close) = find_matching_brace(content, at) else {
                break;
            };
            (at + 1..close, close + 1)
        } else {
            continue;
        };

        accounted.push((body.start, body.end));
        listing = listing.max(listing_of(&content[body.clone()]));
        library_listing = library_listing.max(library_listing_of(source.slice(body.clone())));
        extract_repository_entries(source.slice(body), MAX_REPOSITORY_NESTING, &mut scan);
        search_from = next;
    }

    accounted.sort_unstable();
    // Spans may nest; merged, they are disjoint as `enclosing_span` needs.
    accounted.dedup_by(|next, kept| {
        let overlaps = next.0 <= kept.1;
        if overlaps {
            kept.1 = kept.1.max(next.1);
        }
        overlaps
    });
    let unbound_filter = filter_names(content).any(|at| enclosing_span(&accounted, at).is_none());
    RepositoryScan {
        listing,
        library_listing,
        restrictions: scan.restrictions,
        unbound_filter,
    }
}

/// Offset just past the statement starting at `from`: a line break or `;` outside brackets ends
/// it unless the next line chains with `.` or opens the block.
fn statement_end(structure: &str, from: usize) -> usize {
    let bytes = structure.as_bytes();
    let mut depth = 0usize;
    let mut at = from;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                let Some(outer) = depth.checked_sub(1) else {
                    return at;
                };
                depth = outer;
            }
            b';' if depth == 0 => return at,
            b'\n' if depth == 0 => {
                let rest = structure.get(at..).unwrap_or_default().trim_start();
                if !rest.starts_with(['.', '{']) {
                    return at;
                }
                at = structure.len() - rest.len();
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    at
}

/// Warns once per file, not per occurrence, so a crafted file cannot flood the log.
fn warn_unevaluated(restrictions: &[RepositoryContentRestriction]) {
    if restrictions
        .iter()
        .any(|restriction| matches!(restriction.filter, ContentFilter::Unreadable))
    {
        tracing::warn!(
            "a repository content filter cannot be read; the repository is assumed to serve every dependency"
        );
    }
    let unevaluable = restrictions.iter().find(|restriction| {
        matches!(
            &restriction.filter,
            ContentFilter::GroupRegex(GroupRegex::Unevaluable)
                | ContentFilter::ModuleRegex {
                    group: GroupRegex::Unevaluable,
                    ..
                }
                | ContentFilter::ModuleRegex {
                    module: GroupRegex::Unevaluable,
                    ..
                }
        )
    });
    if let Some(restriction) = unevaluable {
        let host = restriction.repository.log_host();
        tracing::warn!(
            repository_host = host.as_deref().unwrap_or("unknown"),
            "a repository filter pattern cannot be evaluated; the repository is assumed to serve every dependency"
        );
    }
}

/// The restrictions found so far in one file, and what is left of its regex budget.
#[derive(Default)]
struct FilterScan {
    restrictions: Vec<RepositoryContentRestriction>,
    regexes_compiled: usize,
    overflowed: bool,
}

impl FilterScan {
    /// Keeps `restriction`; past [`MAX_FILE_RESTRICTIONS`] one claim-all stands for the rest.
    fn push(&mut self, restriction: RepositoryContentRestriction) {
        if self.restrictions.len() < MAX_FILE_RESTRICTIONS {
            self.restrictions.push(restriction);
        } else if !self.overflowed {
            self.overflowed = true;
            self.restrictions
                .push(unreadable_restriction(&ClaimingRepository::Unresolved));
        }
    }

    /// Compiles `source`, or gives up past [`MAX_FILTER_REGEXES`]: an unevaluated pattern claims
    /// every group.
    fn regex(&mut self, source: &str) -> GroupRegex {
        if self.regexes_compiled >= MAX_FILTER_REGEXES {
            return GroupRegex::Unevaluable;
        }
        self.regexes_compiled += 1;
        GroupRegex::new(source)
    }
}

/// Extracts a URL argument from the repository call's own parens immediately preceding `open`
/// (only whitespace allowed between the call's closing `)` and the `{` at `open`) — G1
/// (impl-critic): `maven("https://...") { }`/`maven(url = "https://...") { }`. `None` (not a
/// guess) if no call parens immediately precede `open` at all (a bare `maven { }`/`google { }`
/// shorthand), the parens are unbalanced, or the call-args text doesn't match a single url
/// argument.
///
/// Known limitation (impl-critic #5, documented not fixed): the backward paren-scan below has
/// no string-literal awareness — a URL containing a literal `)` (e.g.
/// `maven("https://example.com/api(v2)") { }`) desyncs the scan, and the restriction is
/// silently discarded via the caller's empty-url guard even though a real URL was declared.
/// Not fixed here for the same reason [`find_matching_brace`]'s comment-blindness isn't: a
/// correct fix needs quote-aware scanning, out of scope for this narrow pattern.
fn extract_call_paren_url(body: &str, open: usize) -> Option<String> {
    let before = body.get(..open)?;
    let trimmed = before.trim_end();
    if !trimmed.ends_with(')') {
        return None;
    }

    let mut depth = 0i32;
    let mut open_paren = None;
    // Bounded, so unbalanced parentheses cannot make every entry rescan the whole block.
    for (i, &b) in trimmed
        .as_bytes()
        .iter()
        .enumerate()
        .rev()
        .take(MAX_CALL_ARGUMENT_BYTES)
    {
        match b {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    open_paren = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let open_paren = open_paren?;

    let call_args = trimmed.get(open_paren + 1..trimmed.len() - 1)?;
    RE_REPO_CALL_URL
        .captures(call_args)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

/// Deepest brace nesting followed inside `repositories { }`; bounds the recursion.
const MAX_REPOSITORY_NESTING: u8 = 16;

/// Longest repository call argument list read back from its `{`.
const MAX_CALL_ARGUMENT_BYTES: usize = 4096;

/// Most filter patterns compiled per file; further ones are treated as unevaluable (#2416).
const MAX_FILTER_REGEXES: usize = 64;

/// Longest filter pattern compiled.
const MAX_FILTER_REGEX_BYTES: usize = 1024;

/// Most filter restrictions kept per file.
const MAX_FILE_RESTRICTIONS: usize = 512;

/// Longest repository URL kept.
const MAX_REPOSITORY_URL_BYTES: usize = 2048;

/// Compiled-size limit of one filter pattern.
const MAX_FILTER_REGEX_COMPILED_BYTES: usize = 1 << 20;

/// The blocks that restrict what a repository serves.
const CONTENT_BLOCKS: [&str; 2] = ["content", "mavenContent"];

/// The shorthand of the local Maven cache.
const LOCAL_REPOSITORY: &str = "mavenLocal";

/// Repository shorthands that name a public or local-cache repository.
const PUBLIC_REPOSITORIES: &[&str] = &[
    "google",
    "gradlePluginPortal",
    "jcenter",
    "mavenCentral",
    LOCAL_REPOSITORY,
];

/// Splits a `repositories { }` block's body into its individual `name { ... }` entries (via
/// [`find_matching_brace`]) and extracts each entry's content restrictions, if any.
fn extract_repository_entries(body: Masked<'_>, nesting_left: u8, scan: &mut FilterScan) {
    let mut pos = 0usize;
    while let Some(rel) = body.structure.get(pos..).and_then(|rest| rest.find('{')) {
        let open = pos + rel;
        let Some(close) = find_matching_brace(body.structure, open) else {
            break;
        };
        pos = close + 1;
        let entry = body.slice(open..close + 1);
        let head = body.structure.get(..open).unwrap_or_default().trim_end();

        if head.ends_with(EXCLUSIVE_CONTENT) {
            push_exclusive_content(entry, scan);
            continue;
        }

        // `maven("...").content { }`: the filter of the repository it is chained to.
        let receiver = CONTENT_BLOCKS
            .iter()
            .find_map(|keyword| head.strip_suffix(keyword))
            .and_then(|before| before.trim_end().strip_suffix('.'));
        if let Some(receiver) = receiver {
            let url = extract_call_paren_url(body.code, receiver.len());
            let name = repository_call_name(body.structure, receiver.len());
            push_repository_filters(body.slice(open + 1..close), url, name, scan);
            continue;
        }

        // Only the entry's own filters: the repositories nested in a wrapper block are judged,
        // each with its own URL, by the recursion below.
        for keyword in CONTENT_BLOCKS {
            if let Some(content_body) = find_direct_block(entry, keyword) {
                let url = RE_REPOSITORY_URL
                    .captures(entry.code)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().to_string())
                    .or_else(|| extract_call_paren_url(body.code, open));
                let name = repository_call_name(body.structure, open);
                push_repository_filters(content_body, url, name, scan);
            }
        }

        // #2 (impl-critic): several repositories can share a wrapper brace (`if (cond) {
        // maven { } maven { } }`), so each entry's body is searched for nested ones; skipping
        // that would send a sibling's private coordinate to the public registry.
        let inner = body.slice(open + 1..close);
        if let Some(remaining) = nesting_left.checked_sub(1) {
            extract_repository_entries(inner, remaining, scan);
        } else if inner.structure.contains("include") || inner.structure.contains(EXCLUSIVE_CONTENT)
        {
            scan.push(unreadable_restriction(&ClaimingRepository::Unresolved));
        }
    }
}

/// Adds the filters of a repository's content block. The public shorthands (`google()`,
/// `mavenCentral()`, ...) stay public; any other repository with an unreadable URL fails closed.
fn push_repository_filters(
    content_body: Masked<'_>,
    url: Option<String>,
    call_name: &str,
    scan: &mut FilterScan,
) {
    let repository = match url {
        Some(url) => ClaimingRepository::url(&url),
        None if is_public_repository(call_name) => return,
        None => ClaimingRepository::Unresolved,
    };
    push_filters(content_body, &repository, scan);
}

/// Binds the `filter { }` of an `exclusiveContent { }` block to its `forRepository { }`.
fn push_exclusive_content(block: Masked<'_>, scan: &mut FilterScan) {
    let repository = find_nested_block(block, "forRepository");
    let url = repository.and_then(|repository| {
        RE_REPOSITORY_URL
            .captures(repository.code)
            .or_else(|| RE_MAVEN_CALL_URL.captures(repository.code))
            .and_then(|c| c.get(1))
            .map(|m| m.as_str())
    });
    // A group exclusive to the local cache is usually unpublished, so it is not public (#2407).
    let is_public = url.is_none()
        && repository.is_some_and(|repository| {
            let mut names = repository.structure.trim_start().split(is_name_boundary);
            names
                .next()
                .is_some_and(|name| is_public_repository(name) && name != LOCAL_REPOSITORY)
        });
    if is_public {
        return;
    }
    let repository = url.map_or(ClaimingRepository::Unresolved, ClaimingRepository::url);
    // Every `filter { }` claims its groups; one that names none claims everything.
    let mut rest = block;
    let mut filtered = false;
    while let Some((filter, end)) = next_nested_block(rest, "filter") {
        let before = scan.restrictions.len();
        push_filters(filter, &repository, scan);
        if scan.restrictions.len() == before {
            scan.push(unreadable_restriction(&repository));
        }
        filtered = true;
        rest = rest.slice(end..rest.structure.len());
    }
    if !filtered {
        scan.push(unreadable_restriction(&repository));
    }
}

fn is_name_boundary(c: char) -> bool {
    u8::try_from(c).is_ok_and(|byte| !is_name_byte(byte))
}

fn is_public_repository(name: &str) -> bool {
    PUBLIC_REPOSITORIES.contains(&name)
}

/// The name of the call opening the block at `open`: `maven` in `maven(repoUrl) {`, and the
/// receiver in `google().apply {`.
fn repository_call_name(structure: &str, open: usize) -> &str {
    let mut head = structure.get(..open).unwrap_or_default();
    loop {
        let (before, name) = split_last_call(head);
        match before.trim_end().strip_suffix('.') {
            Some(receiver) if matches!(name, "apply" | "also") => head = receiver,
            _ => return name,
        }
    }
}

/// Splits `head` before the name of its trailing call or identifier.
fn split_last_call(head: &str) -> (&str, &str) {
    let mut head = head.trim_end();
    if head.ends_with(')') {
        let mut depth = 0usize;
        let paren = head
            .bytes()
            .enumerate()
            .rev()
            .take(MAX_CALL_ARGUMENT_BYTES)
            .find(|&(_, byte)| {
                match byte {
                    b')' => depth += 1,
                    b'(' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                depth == 0
            });
        head = paren
            .and_then(|(at, _)| head.get(..at))
            .unwrap_or_default()
            .trim_end();
    }
    let name_start = head
        .bytes()
        .rposition(|b| !is_name_byte(b))
        .map_or(0, |at| at + 1);
    head.split_at_checked(name_start).unwrap_or(("", head))
}

/// Like [`find_nested_block`], but only for a block that is a direct child of `entry`, which
/// includes its outer braces.
fn find_direct_block<'a>(entry: Masked<'a>, keyword: &str) -> Option<Masked<'a>> {
    let mut depth = 0usize;
    let start = entry.structure.bytes().enumerate().find_map(|(at, byte)| {
        match byte {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        let found = depth == 1
            && !starts_inside_word(entry.structure, at)
            && entry
                .structure
                .get(at..)
                .and_then(|rest| rest.strip_prefix(keyword))
                .is_some_and(|rest| rest.trim_start().starts_with('{'));
        found.then_some(at)
    })?;
    find_nested_block(entry.slice(start..entry.structure.len()), keyword)
}

fn unreadable_restriction(repository: &ClaimingRepository) -> RepositoryContentRestriction {
    RepositoryContentRestriction {
        filter: ContentFilter::Unreadable,
        repository: repository.clone(),
    }
}

/// The `include*` methods of a repository content filter.
#[derive(Debug, Clone, Copy)]
enum IncludeMethod {
    Group,
    GroupAndSubgroups,
    GroupByRegex,
    Module,
    ModuleByRegex,
    Version,
    VersionByRegex,
}

/// Every content-filter method name.
const INCLUDE_METHODS: [(&str, IncludeMethod); 7] = [
    ("includeGroup", IncludeMethod::Group),
    ("includeGroupAndSubgroups", IncludeMethod::GroupAndSubgroups),
    ("includeGroupByRegex", IncludeMethod::GroupByRegex),
    ("includeModule", IncludeMethod::Module),
    ("includeModuleByRegex", IncludeMethod::ModuleByRegex),
    ("includeVersion", IncludeMethod::Version),
    ("includeVersionByRegex", IncludeMethod::VersionByRegex),
];

/// The wrapper binding a filter to one repository.
const EXCLUSIVE_CONTENT: &str = "exclusiveContent";

impl IncludeMethod {
    fn parse(name: &str) -> Option<Self> {
        INCLUDE_METHODS
            .iter()
            .find_map(|&(known, method)| (known == name).then_some(method))
    }

    /// The filter this call declares; `None` when the argument count does not fit.
    fn filter(self, args: &[&str], scan: &mut FilterScan) -> Option<ContentFilter> {
        let mut regex = |source: &str| scan.regex(source);
        Some(match (self, args) {
            (Self::Group, [group]) => ContentFilter::Group((*group).to_string()),
            (Self::GroupAndSubgroups, [group]) => {
                ContentFilter::GroupAndSubgroups((*group).to_string())
            }
            (Self::GroupByRegex, [group]) => ContentFilter::GroupRegex(regex(group)),
            (Self::Module, [group, module]) | (Self::Version, [group, module, _]) => {
                ContentFilter::Module {
                    group: (*group).to_string(),
                    module: (*module).to_string(),
                }
            }
            (Self::ModuleByRegex, [group, module]) | (Self::VersionByRegex, [group, module, _]) => {
                ContentFilter::ModuleRegex {
                    group: regex(group),
                    module: regex(module),
                }
            }
            _ => return None,
        })
    }
}

/// The text of a string literal at `content`, `None` when it interpolates a variable.
fn constant_text(code: &str, content: std::ops::Range<usize>) -> Option<&str> {
    let double_quoted = content
        .start
        .checked_sub(1)
        .is_some_and(|quote| code.as_bytes().get(quote) == Some(&b'"'));
    let text = code.get(content)?;
    let interpolates = double_quoted
        && text.split('$').skip(1).any(|after| {
            after.starts_with(|c: char| c == '{' || c == '_' || c.is_ascii_alphabetic())
        });
    (!interpolates).then_some(text)
}

/// Adds one restriction per `include*` call of a `content { }` or `filter { }` body.
fn push_filters(block: Masked<'_>, repository: &ClaimingRepository, scan: &mut FilterScan) {
    // One claim-all per block is enough, and keeps a crafted file from flooding the log.
    let mut unreadable = false;
    for (start, _) in block.structure.match_indices("include") {
        if starts_inside_word(block.structure, start) {
            continue;
        }
        let name = block
            .structure
            .get(start..)
            .and_then(|rest| rest.split(|c: char| !c.is_ascii_alphanumeric()).next())
            .unwrap_or_default();
        let Some(method) = IncludeMethod::parse(name) else {
            continue;
        };
        let filter = literal_arguments(block.code, start + name.len()).and_then(|spans| {
            let args = spans
                .into_iter()
                .map(|span| constant_text(block.code, span))
                .collect::<Option<Vec<_>>>()?;
            method.filter(&args, scan)
        });
        match filter {
            Some(filter) => scan.push(RepositoryContentRestriction {
                filter,
                repository: repository.clone(),
            }),
            None if !unreadable => {
                unreadable = true;
                scan.push(unreadable_restriction(repository));
            }
            None => {}
        }
    }
}

fn starts_inside_word(text: &str, at: usize) -> bool {
    at.checked_sub(1)
        .and_then(|before| text.as_bytes().get(before))
        .is_some_and(|&b| is_name_byte(b))
}

/// The body of the first `<keyword> { }` block within `entry`.
fn find_nested_block<'a>(entry: Masked<'a>, keyword: &str) -> Option<Masked<'a>> {
    next_nested_block(entry, keyword).map(|(body, _)| body)
}

/// [`find_nested_block`], also returning the offset just past the block, to resume from.
fn next_nested_block<'a>(entry: Masked<'a>, keyword: &str) -> Option<(Masked<'a>, usize)> {
    entry
        .structure
        .match_indices(keyword)
        .find_map(|(start, _)| {
            if starts_inside_word(entry.structure, start) {
                return None;
            }
            let after = start + keyword.len();
            let rest = entry.structure.get(after..)?;
            let trimmed = rest.trim_start();
            if !trimmed.starts_with('{') {
                return None;
            }
            let open = after + (rest.len() - trimmed.len());
            let close = find_matching_brace(entry.structure, open)?;
            Some((entry.slice(open + 1..close), close + 1))
        })
}

/// Compiles an unescaped `includeGroupByRegex` pattern into a [`Regex`] matching Gradle's own
/// whole-group-match semantics (#1212 impl-critic C2): anchored (`^(?:...)$`), because Gradle
/// requires the *whole* group id to match, not a substring — an unanchored `androidx.*` would
/// also match an unrelated group like `com.myandroidxtra.lib`.
///
/// The caller first un-escapes a doubled backslash: `\\.` as written in a Kotlin/Groovy
/// string literal means a single `\.` after that language's own string-literal parsing, but
/// this parser captures the raw source text, so the near-universal real-world spelling
/// (`includeGroupByRegex("com\\.acme.*")`) would otherwise never match anything.
fn compile_anchored(pattern: &str) -> Option<Regex> {
    RegexBuilder::new(&format!("^(?:{pattern})$"))
        .size_limit(MAX_FILTER_REGEX_COMPILED_BYTES)
        .build()
        .ok()
}

/// Spells out `\w`, `\d`, `\s` and their negations as the ASCII classes `java.util.regex`
/// means by default: the Unicode ones of the `regex` crate match more than Gradle and a short
/// repetition of them exceeds the compiled-size limit.
fn ascii_classes(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('w') => out.push_str("[0-9A-Za-z_]"),
            Some('W') => out.push_str("[^0-9A-Za-z_]"),
            Some('d') => out.push_str("[0-9]"),
            Some('D') => out.push_str("[^0-9]"),
            Some('s') => out.push_str(r"[\t\n\x0B\x0C\r ]"),
            Some('S') => out.push_str(r"[^\t\n\x0B\x0C\r ]"),
            escaped => {
                out.push(ch);
                out.extend(escaped);
            }
        }
    }
    out
}

/// Replaces every lookaround group (`(?=`, `(?!`, `(?<=`, `(?<!`) in `pattern` with the empty
/// group `(?:)`, skipping escaped characters and character classes. The empty group keeps a
/// following quantifier (`(?!x){2}`) valid and still binding something.
fn neutralize_lookarounds(pattern: &str) -> String {
    const OPENERS: [&str; 4] = ["(?=", "(?!", "(?<=", "(?<!"];
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    let mut in_class = false;
    while let Some(ch) = rest.chars().next() {
        if ch == '\\' {
            let width = rest.chars().take(2).map(char::len_utf8).sum();
            let (escaped, tail) = rest.split_at(width);
            out.push_str(escaped);
            rest = tail;
            continue;
        }
        if !in_class && OPENERS.iter().any(|opener| rest.starts_with(opener)) {
            out.push_str("(?:)");
            rest = skip_group(rest);
            continue;
        }
        match ch {
            '[' => in_class = true,
            ']' => in_class = false,
            _ => {}
        }
        out.push(ch);
        rest = rest.get(ch.len_utf8()..).unwrap_or_default();
    }
    out
}

/// `text` (starting at a group's `(`) with that whole group, nested groups included, removed.
fn skip_group(text: &str) -> &str {
    let mut depth = 0usize;
    let mut in_class = false;
    let mut escaped = false;
    for (index, ch) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '[' => in_class = true,
            ']' => in_class = false,
            '(' if !in_class => depth += 1,
            ')' if !in_class => {
                depth -= 1;
                if depth == 0 {
                    return text.get(index + 1..).unwrap_or_default();
                }
            }
            _ => {}
        }
    }
    ""
}

/// [`apply_restrictions`] for the project's own repositories.
#[cfg(test)]
pub(crate) fn apply_repository_content_restrictions(
    dependencies: &mut [GradleDependency],
    restrictions: &[RepositoryContentRestriction],
) {
    apply_restrictions(dependencies, restrictions, Resolver::Project);
}

/// Applies every [`RepositoryContentRestriction`] to the `dependencies` that `resolver`
/// resolves, reclassifying a matching dependency's `source` to [`deps_core::parser::DependencySource::CustomRegistry`] (#1212), or
/// to `UnresolvedRepository` when the claiming repository has no readable URL.
/// Literal filters are tried first, then regexes, then unevaluable regexes (#2389); within one
/// precedence the first declared restriction wins. An `includeGroupByRegex` pattern that cannot
/// be evaluated degrades toward matching more (see `GroupRegex`), never less.
fn apply_restrictions(
    dependencies: &mut [GradleDependency],
    restrictions: &[RepositoryContentRestriction],
    resolver: Resolver,
) {
    let mut ordered: Vec<_> = restrictions.iter().collect();
    ordered.sort_by_key(|restriction| restriction.filter.precedence());
    for restriction in ordered {
        for dep in dependencies.iter_mut() {
            let resolved_by = if dep.configuration == GradleConfiguration::Plugin {
                Resolver::Plugins
            } else {
                Resolver::Project
            };
            if resolved_by == resolver
                && matches!(dep.source, DependencySource::Registry)
                && restriction
                    .filter
                    .matches(dep.group_id(), dep.artifact_id())
            {
                dep.source = restriction.repository.source();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::position::Range;
    use std::assert_matches;

    fn make_uri(path: &str) -> Url {
        deps_core::test_util::test_uri(path)
    }

    #[test]
    fn find_block_spans_returns_each_closed_block_with_identifier_boundaries() {
        let content = "buildscript { a }\nmybuildscript { b }\nbuildscript\n{ c }\n";
        let spans = find_block_spans(content, BlockKeyword::Buildscript);

        let texts: Vec<_> = spans
            .iter()
            .map(|&(s, e)| content.get(s..=e).unwrap())
            .collect();
        assert_eq!(texts, ["buildscript { a }", "buildscript\n{ c }"]);
    }

    #[test]
    fn find_block_spans_stops_at_an_unmatched_brace() {
        let content = "buildscript { x\nbuildscript { y }\n";

        assert!(find_block_spans(content, BlockKeyword::Buildscript).is_empty());
    }

    /// #2468: only the exact names are settings files.
    #[test]
    fn manifest_kind_uses_exact_settings_names() {
        for (name, kind) in [
            ("settings.gradle", GradleManifestKind::Settings),
            ("settings.gradle.kts", GradleManifestKind::Settings),
            ("mysettings.gradle", GradleManifestKind::GroovyBuild),
            ("my-settings.gradle.kts", GradleManifestKind::KotlinBuild),
        ] {
            let uri = make_uri(&format!("/project/{name}"));
            assert_eq!(GradleManifestKind::from_uri(&uri), kind, "{name}");
        }
    }

    #[test]
    fn test_dispatch_catalog() {
        let content = "[versions]\nspring = \"3.2.0\"\n\n[libraries]\nspring-boot = { module = \"org.springframework.boot:spring-boot-starter\", version.ref = \"spring\" }\n";
        let uri = make_uri("/project/gradle/libs.versions.toml");
        let result = parse_gradle(content, &uri).unwrap();
        assert!(!result.dependencies.is_empty());
    }

    #[test]
    fn test_dispatch_kotlin() {
        let content = "dependencies {\n    implementation(\"org.springframework.boot:spring-boot-starter:3.2.0\")\n}\n";
        let uri = make_uri("/project/build.gradle.kts");
        let result = parse_gradle(content, &uri).unwrap();
        assert_eq!(result.dependencies.len(), 1);
    }

    #[test]
    fn test_dispatch_groovy() {
        let content = "dependencies {\n    implementation 'org.springframework.boot:spring-boot-starter:3.2.0'\n}\n";
        let uri = make_uri("/project/build.gradle");
        let result = parse_gradle(content, &uri).unwrap();
        assert_eq!(result.dependencies.len(), 1);
    }

    #[test]
    fn test_dispatch_settings_gradle() {
        let content = "pluginManagement {\n    plugins {\n        id \"org.jetbrains.kotlin.jvm\" version \"2.1.10\"\n    }\n}\n";
        let uri = make_uri("/project/settings.gradle");
        let result = parse_gradle(content, &uri).unwrap();
        assert_eq!(result.dependencies.len(), 1);
    }

    #[test]
    fn test_dispatch_settings_gradle_kts() {
        let content = "pluginManagement {\n    plugins {\n        id(\"org.springframework.boot\") version \"3.2.0\"\n    }\n}\n";
        let uri = make_uri("/project/settings.gradle.kts");
        let result = parse_gradle(content, &uri).unwrap();
        assert_eq!(result.dependencies.len(), 1);
    }

    #[test]
    fn test_dispatch_unknown() {
        let uri = make_uri("/project/something.xml");
        let result = parse_gradle("", &uri).unwrap();
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_resolve_variables_dollar_brace() {
        let props: HashMap<String, PropertyValue> = [(
            "kotlinVersion".to_string(),
            PropertyValue::new("2.1.10".to_string()).unwrap(),
        )]
        .into();
        let mut deps = vec![GradleDependency {
            name: "org.jetbrains.kotlin:kotlin-stdlib".into(),
            name_range: Range::default(),
            version_req: Some("${kotlinVersion}".into()),
            version_range: None,
            configuration: crate::types::GradleConfiguration::Declared(
                crate::types::ConfigurationName::parse("implementation").unwrap(),
            ),
            source: deps_core::parser::DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        }];
        resolve_variables(&mut deps, &props);
        assert_eq!(deps[0].version_req, Some("2.1.10".into()));
    }

    #[test]
    fn test_resolve_variables_dollar_plain() {
        let props: HashMap<String, PropertyValue> = [(
            "springVersion".to_string(),
            PropertyValue::new("3.2.0".to_string()).unwrap(),
        )]
        .into();
        let mut deps = vec![GradleDependency {
            name: "org.springframework.boot:spring-boot-starter".into(),
            name_range: Range::default(),
            version_req: Some("$springVersion".into()),
            version_range: None,
            configuration: crate::types::GradleConfiguration::Declared(
                crate::types::ConfigurationName::parse("implementation").unwrap(),
            ),
            source: deps_core::parser::DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        }];
        resolve_variables(&mut deps, &props);
        assert_eq!(deps[0].version_req, Some("3.2.0".into()));
        assert_eq!(
            deps[0].indirect_version,
            Some(deps_core::IndirectVersion::Property)
        );
    }

    #[test]
    fn test_resolve_variables_not_found_keeps_raw() {
        let props: HashMap<String, PropertyValue> = HashMap::new();
        let mut deps = vec![GradleDependency {
            name: "com.example:lib".into(),
            name_range: Range::default(),
            version_req: Some("$unknownVar".into()),
            version_range: None,
            configuration: crate::types::GradleConfiguration::Declared(
                crate::types::ConfigurationName::parse("implementation").unwrap(),
            ),
            source: deps_core::parser::DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        }];
        resolve_variables(&mut deps, &props);
        assert_eq!(deps[0].version_req, Some("$unknownVar".into()));
    }

    #[test]
    fn test_resolve_variables_literal_version_unchanged() {
        let props: HashMap<String, PropertyValue> = [(
            "v".to_string(),
            PropertyValue::new("9.9.9".to_string()).unwrap(),
        )]
        .into();
        let mut deps = vec![GradleDependency {
            name: "com.example:lib".into(),
            name_range: Range::default(),
            version_req: Some("1.2.3".into()),
            version_range: None,
            configuration: crate::types::GradleConfiguration::Declared(
                crate::types::ConfigurationName::parse("implementation").unwrap(),
            ),
            source: deps_core::parser::DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        }];
        resolve_variables(&mut deps, &props);
        assert_eq!(deps[0].version_req, Some("1.2.3".into()));
        assert_eq!(deps[0].indirect_version, None);
    }

    /// #1481: a property value past `MAX_INTERPOLATED_VALUE_BYTES` never enters the map
    /// (`PropertyValue::new` rejects it at the call site building the map), so a `$name`/
    /// `${name}` reference to it stays unresolved, same as a genuinely missing property.
    #[test]
    fn test_resolve_variables_oversized_value_stays_unresolved() {
        // Built through the real `parse_properties` insertion path (not a hand-built empty
        // map, which would be indistinguishable from `test_resolve_variables_not_found_keeps_raw`
        // and prove nothing about the drop actually happening) — critic M1 follow-up.
        let oversized = "x".repeat(deps_core::interpolation::MAX_INTERPOLATED_VALUE_BYTES + 1);
        let props = properties::parse_properties(&format!("bigVersion={oversized}"));
        assert!(
            !props.contains_key("bigVersion"),
            "an oversized value must be dropped at insertion, not merely absent"
        );

        let mut deps = vec![GradleDependency {
            name: "com.example:lib".into(),
            name_range: Range::default(),
            version_req: Some("${bigVersion}".into()),
            version_range: None,
            configuration: crate::types::GradleConfiguration::Declared(
                crate::types::ConfigurationName::parse("implementation").unwrap(),
            ),
            source: deps_core::parser::DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        }];
        resolve_variables(&mut deps, &props);
        assert_eq!(deps[0].version_req, Some("${bigVersion}".into()));
    }

    /// #1090 S1: `parse_gradle` derived the `gradle.properties` search directory from the raw
    /// `uri.path()` string, never `to_file_path()`/a scheme+host guard — a non-`file:` scheme
    /// or remote-host `file:` URI would still walk and read a real on-disk `gradle.properties`
    /// as long as its path component looked like a real directory. Uses a real
    /// `gradle.properties` a bypass would resolve `$serdeVersion` from, to prove the guard
    /// (not merely a missing-directory coincidence) blocks it.
    #[test]
    fn test_parse_gradle_rejects_malicious_uri_for_property_resolution() {
        let temp_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            temp_dir.path().join("gradle.properties"),
            "serdeVersion=1.0.0\n",
        )
        .unwrap();
        let manifest_path = temp_dir.path().join("build.gradle");
        let content = "dependencies {\n    implementation(\"com.example:lib:$serdeVersion\")\n}\n";

        let file_uri = Url::from_file_path(&manifest_path).unwrap();
        let path_part = file_uri.as_str().strip_prefix("file://").unwrap();

        // Positive control: a real `file:` URI must resolve the variable from the real
        // `gradle.properties` — proves the fixture itself is live.
        let good_result = parse_gradle(content, &file_uri).unwrap();
        assert_eq!(
            good_result.dependencies[0].version_req,
            Some("1.0.0".into()),
            "test premise: the real file: URI must resolve $serdeVersion from disk"
        );

        // `"file://attacker.example"` used to be a third prefix in this loop. It was removed
        // (#1090 guard-gap follow-up): when this test's real temp-dir path is
        // Windows-drive-letter-shaped (`C:\...`, as `tempfile::tempdir()` produces on a real
        // Windows machine), a `file:` URI with a non-empty host and that path cannot be
        // represented by a parsed `url::Url` at all — the WHATWG URL Standard's file-host
        // parsing rule (`SyntaxViolation::FileWithHostAndWindowsDrive`) strips the host
        // before this test's `parse_gradle` call (or any code holding only a `&Url`) can see
        // it, so that sub-case asserted an unreachable invariant and failed on
        // `windows-latest` CI. On Unix the path is never drive-letter-shaped, so the host
        // survives parsing and the per-layer host guard stays live and testable there — this
        // comment only concerns the Windows-shaped case, not a claim that the guard is dead
        // on every platform. This exact bypass is guarded and tested platform-independently
        // at the point where untrusted URIs are first parsed:
        // `deps_lsp::lsp_types_interop::from_lsp_uri`, see its test
        // `test_from_lsp_uri_rejects_windows_drive_host_bypass`.
        for prefix in ["untitled:", "https://attacker.example"] {
            let uri: Url = format!("{prefix}{path_part}").parse().unwrap();
            let result = parse_gradle(content, &uri).unwrap();
            assert_eq!(
                result.dependencies[0].version_req,
                Some("$serdeVersion".into()),
                "a malicious-scheme/host URI ({prefix}) must not resolve gradle.properties \
                 from a real directory"
            );
        }
    }

    #[test]
    fn test_parse_result_trait() {
        use deps_core::ParseResult;

        let uri = make_uri("/project/build.gradle");
        let result = parse_gradle("", &uri).unwrap();
        assert!(result.dependencies().is_empty());
        assert!(result.workspace_root().is_none());
    }

    #[test]
    fn test_is_dependency_configuration_kapt_ksp_prefix_variants() {
        for config in [
            "kapt",
            "kaptTest",
            "kaptAndroidTest",
            "ksp",
            "kspDebug",
            "kspCommonMainMetadata",
        ] {
            assert!(
                is_dependency_configuration(config),
                "{config} should be recognized"
            );
        }
        // "kaptx" has no capitalized variant boundary after the prefix.
        assert!(!is_dependency_configuration("kaptx"));
    }

    #[test]
    fn test_is_dependency_configuration_suffix_near_miss_is_accepted() {
        // Known, documented tradeoff of suffix-matching: any name ending in
        // a recognized suffix is accepted even if it isn't a real Gradle
        // configuration, since a coordinate-shaped string literal argument
        // is still required and Gradle itself would reject the unknown name.
        assert!(is_dependency_configuration("someRandomApi"));
        assert!(is_dependency_configuration("myOwnImplementation"));
    }

    #[test]
    fn test_dependencies_block_tolerates_any_whitespace_before_brace() {
        let found = |text| find_block_spans(text, BlockKeyword::Dependencies).len();
        for text in [
            "dependencies  {}",
            "dependencies\t{}",
            "dependencies {}",
            "dependencies{}",
            "dependencies\n{}",
        ] {
            assert_eq!(found(text), 1, "{text:?}");
        }
        assert_eq!(found("dependenciesInfo {}"), 0);
        assert_eq!(found("dependenciesInfo{}"), 0);
    }

    /// #1212: `includeGroup` inside a repository's `content { }` block is a real static
    /// per-group binding — a dependency in that group must classify as `CustomRegistry`.
    #[test]
    fn test_repository_content_include_group_classifies_matching_dependency() {
        let content = r#"
repositories {
    maven {
        url = "https://repo.acme.internal/maven"
        content {
            includeGroup("com.acme")
        }
    }
}
"#;
        let restrictions = parse_repository_content_restrictions(content, Dsl::Groovy);
        assert_eq!(restrictions.len(), 1);
        assert_matches!(&restrictions[0].filter, ContentFilter::Group(g) if g == "com.acme");
        assert_eq!(
            restrictions[0].repository,
            ClaimingRepository::url("https://repo.acme.internal/maven")
        );

        let mut deps = vec![
            GradleDependency {
                name: "com.acme:secretlib".into(),
                name_range: Range::default(),
                version_req: Some("1.0.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
            GradleDependency {
                name: "org.springframework.boot:spring-boot-starter".into(),
                name_range: Range::default(),
                version_req: Some("3.2.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
        ];
        apply_repository_content_restrictions(&mut deps, &restrictions);

        assert_eq!(
            deps[0].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://repo.acme.internal/maven".into(),
            }
        );
        assert_eq!(
            deps[1].source,
            deps_core::parser::DependencySource::Registry,
            "an unrelated group must never be swept in by another repository's content filter"
        );
    }

    /// #1212: Groovy DSL uses `url '...'` (no `=`), single-quoted — must be tolerated too.
    #[test]
    fn test_repository_content_groovy_style_url_and_quotes() {
        let content = r"
repositories {
    maven {
        url 'https://repo.acme.internal/maven'
        content {
            includeGroup 'com.acme'
        }
    }
}
";
        // #2363: the paren-less `includeGroup 'com.acme'` form of the Groovy DSL is read too.
        let restrictions = parse_repository_content_restrictions(content, Dsl::Groovy);
        assert_eq!(restrictions.len(), 1);
        assert_matches!(&restrictions[0].filter, ContentFilter::Group(g) if g == "com.acme");
        assert_eq!(
            restrictions[0].repository,
            ClaimingRepository::url("https://repo.acme.internal/maven")
        );
    }

    /// G1 (impl-critic follow-up to #1212): the idiomatic Kotlin DSL form passes the
    /// repository's URL as a call argument (`maven("https://...")`), not a brace-body `url =
    /// ...` property — the most common real-world spelling for exactly this feature's target
    /// use case (a private repo scoped by `content { }`). Both positional and named-argument
    /// forms must be read.
    #[test]
    fn test_repository_content_call_paren_url_positional_and_named() {
        let positional = r#"
repositories {
    maven("https://repo.acme.internal/maven") {
        content {
            includeGroup("com.acme")
        }
    }
}
"#;
        let restrictions = parse_repository_content_restrictions(positional, Dsl::Groovy);
        assert_eq!(restrictions.len(), 1);
        assert_eq!(
            restrictions[0].repository,
            ClaimingRepository::url("https://repo.acme.internal/maven")
        );

        let named = r#"
repositories {
    maven(url = "https://repo.acme.internal/maven") {
        content {
            includeGroup("com.acme")
        }
    }
}
"#;
        let restrictions = parse_repository_content_restrictions(named, Dsl::Groovy);
        assert_eq!(restrictions.len(), 1);
        assert_eq!(
            restrictions[0].repository,
            ClaimingRepository::url("https://repo.acme.internal/maven")
        );

        let mut deps = vec![GradleDependency {
            name: "com.acme:secretlib".into(),
            name_range: Range::default(),
            version_req: Some("1.0.0".into()),
            version_range: None,
            configuration: crate::types::GradleConfiguration::Declared(
                crate::types::ConfigurationName::parse("implementation").unwrap(),
            ),
            source: deps_core::parser::DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        }];
        apply_repository_content_restrictions(&mut deps, &restrictions);
        assert_eq!(
            deps[0].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://repo.acme.internal/maven".into(),
            }
        );
    }

    /// G1: a bare shorthand repo (`google { }`, no call parens at all) must still classify as
    /// having no url — [`extract_call_paren_url`] must not misread an unrelated preceding
    /// statement's parens as this entry's own call arguments.
    #[test]
    fn test_call_paren_url_absent_for_bare_shorthand_repo() {
        let content = r#"
repositories {
    google {
        content {
            includeGroup("com.acme")
        }
    }
}
"#;
        let restrictions = parse_repository_content_restrictions(content, Dsl::Groovy);
        assert!(
            restrictions.is_empty(),
            "a bare `google {{ }}` with no call parens must never acquire a url from thin air: \
             {restrictions:?}"
        );
    }

    /// #1212: `includeGroupByRegex` restrictions are matched as a regex against the group id.
    #[test]
    fn test_repository_content_include_group_by_regex() {
        let content = r#"
repositories {
    maven {
        url = "https://repo.acme.internal/maven"
        content {
            includeGroupByRegex("com\.acme\..*")
        }
    }
}
"#;
        let restrictions = parse_repository_content_restrictions(content, Dsl::Groovy);
        assert_eq!(restrictions.len(), 1);
        assert_matches!(restrictions[0].filter, ContentFilter::GroupRegex(_));

        let mut deps = vec![GradleDependency {
            name: "com.acme.internal:lib".into(),
            name_range: Range::default(),
            version_req: Some("1.0.0".into()),
            version_range: None,
            configuration: crate::types::GradleConfiguration::Declared(
                crate::types::ConfigurationName::parse("implementation").unwrap(),
            ),
            source: deps_core::parser::DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        }];
        apply_repository_content_restrictions(&mut deps, &restrictions);
        assert_eq!(
            deps[0].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://repo.acme.internal/maven".into(),
            }
        );
    }

    /// #1212: `includeModule` binds an exact `group:module` coordinate.
    #[test]
    fn test_repository_content_include_module() {
        let content = r#"
repositories {
    maven {
        url = "https://repo.acme.internal/maven"
        content {
            includeModule("com.acme", "secretlib")
        }
    }
}
"#;
        let restrictions = parse_repository_content_restrictions(content, Dsl::Groovy);
        assert_eq!(restrictions.len(), 1);
        assert_matches!(
            &restrictions[0].filter,
            ContentFilter::Module { group, module } if group == "com.acme" && module == "secretlib"
        );

        let mut deps = vec![
            GradleDependency {
                name: "com.acme:secretlib".into(),
                name_range: Range::default(),
                version_req: Some("1.0.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
            GradleDependency {
                name: "com.acme:otherlib".into(),
                name_range: Range::default(),
                version_req: Some("1.0.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
        ];
        apply_repository_content_restrictions(&mut deps, &restrictions);
        assert_eq!(
            deps[0].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://repo.acme.internal/maven".into(),
            }
        );
        assert_eq!(
            deps[1].source,
            deps_core::parser::DependencySource::Registry,
            "includeModule binds only the exact module, not the whole group"
        );
    }

    /// #1212: a `repositories { }` block with no `content { }` restriction at all (the
    /// general, unbound case) must never classify anything — same accepted-gap policy as
    /// Composer's bare `vcs`/`path`/`artifact` repository.
    #[test]
    fn test_repository_without_content_block_never_classifies() {
        let content = r#"
repositories {
    mavenCentral()
    maven {
        url = "https://repo.acme.internal/maven"
    }
}
"#;
        let restrictions = parse_repository_content_restrictions(content, Dsl::Groovy);
        assert!(restrictions.is_empty());
    }

    /// C1 (impl-critic, #1212): the canonical Android template — `google { content {
    /// includeGroupByRegex("androidx.*") } }`, `google()`/`mavenCentral()`/etc. have no literal
    /// `url = ...` — must never classify a matching dependency as `CustomRegistry` with an
    /// empty url. Doing so silently disables OSV scanning/hover/completion for every dependency
    /// in that group, in a shape that's near-universal in real Android `build.gradle.kts`
    /// files — the exact false-positive/silent-disable class #1211 removed a heuristic for.
    #[test]
    fn test_google_shorthand_repo_with_no_literal_url_never_classifies() {
        let content = r#"
repositories {
    google {
        content {
            includeGroupByRegex("androidx.*")
            includeGroupByRegex("com\\.android.*")
        }
    }
    mavenCentral()
}
"#;
        let restrictions = parse_repository_content_restrictions(content, Dsl::Groovy);
        assert!(
            restrictions.is_empty(),
            "a shorthand repo with no literal url must produce zero restrictions, not a \
             CustomRegistry-with-empty-url restriction: {restrictions:?}"
        );

        let mut deps = vec![GradleDependency {
            name: "androidx.core:core-ktx".into(),
            name_range: Range::default(),
            version_req: Some("1.12.0".into()),
            version_range: None,
            configuration: crate::types::GradleConfiguration::Declared(
                crate::types::ConfigurationName::parse("implementation").unwrap(),
            ),
            source: deps_core::parser::DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        }];
        apply_repository_content_restrictions(&mut deps, &restrictions);
        assert_eq!(
            deps[0].source,
            deps_core::parser::DependencySource::Registry,
            "androidx.core:core-ktx must stay Registry — google() is a real public registry, \
             not a non-registry source, and there is no url to route it to anyway"
        );
    }

    /// #3 (impl-critic follow-up to #1212): `url.set(uri("..."))` (and `url.set("...")`) is the
    /// Gradle 7/8 lazy-property idiom for setting a repository's url in Kotlin DSL — must not
    /// trip the C1 empty-url guard and silently discard the `content { }` restriction.
    #[test]
    fn test_url_set_lazy_property_idiom_is_recognized() {
        let with_uri = r#"
repositories {
    maven {
        url.set(uri("https://repo.acme.internal/maven"))
        content {
            includeGroup("com.acme")
        }
    }
}
"#;
        let restrictions = parse_repository_content_restrictions(with_uri, Dsl::Groovy);
        assert_eq!(restrictions.len(), 1);
        assert_eq!(
            restrictions[0].repository,
            ClaimingRepository::url("https://repo.acme.internal/maven")
        );

        let bare = r#"
repositories {
    maven {
        url.set("https://repo.acme.internal/maven")
        content {
            includeGroup("com.acme")
        }
    }
}
"#;
        let restrictions = parse_repository_content_restrictions(bare, Dsl::Groovy);
        assert_eq!(restrictions.len(), 1);
        assert_eq!(
            restrictions[0].repository,
            ClaimingRepository::url("https://repo.acme.internal/maven")
        );

        let mut deps = vec![GradleDependency {
            name: "com.acme:secretlib".into(),
            name_range: Range::default(),
            version_req: Some("1.0.0".into()),
            version_range: None,
            configuration: crate::types::GradleConfiguration::Declared(
                crate::types::ConfigurationName::parse("implementation").unwrap(),
            ),
            source: deps_core::parser::DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        }];
        apply_repository_content_restrictions(&mut deps, &restrictions);
        assert_eq!(
            deps[0].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://repo.acme.internal/maven".into(),
            }
        );
    }

    /// C2 (impl-critic, #1212): `includeGroupByRegex("com\\.acme.*")` — the real-world spelling
    /// with a doubled backslash, as Kotlin/Groovy string-literal escaping requires for a
    /// literal-dot regex — must actually match, and the match must be anchored to the whole
    /// group id, not an unanchored substring search.
    #[test]
    fn test_include_group_by_regex_unescapes_backslash_and_anchors_whole_match() {
        let content = r#"
repositories {
    maven {
        url = "https://repo.acme.internal/maven"
        content {
            includeGroupByRegex("com\\.acme.*")
        }
    }
}
"#;
        let restrictions = parse_repository_content_restrictions(content, Dsl::Groovy);
        assert_eq!(restrictions.len(), 1);

        let mut deps = vec![
            GradleDependency {
                name: "com.acme:secretlib".into(),
                name_range: Range::default(),
                version_req: Some("1.0.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
            GradleDependency {
                name: "com.acme.internal:lib".into(),
                name_range: Range::default(),
                version_req: Some("1.0.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
            GradleDependency {
                name: "com.notacme.other:lib".into(),
                name_range: Range::default(),
                version_req: Some("1.0.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
            // G2 (impl-critic follow-up): unlike `com.notacme.other` (which `com\.acme.*`
            // never matches even unanchored, since "acme" alone isn't "com.acme"), this group
            // genuinely contains the substring "com.acme" starting at byte 1 — an *unanchored*
            // `is_match` would incorrectly accept it, so this is the case that actually
            // discriminates the anchoring fix from a no-op.
            GradleDependency {
                name: "xcom.acme:lib".into(),
                name_range: Range::default(),
                version_req: Some("1.0.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
        ];
        apply_repository_content_restrictions(&mut deps, &restrictions);

        assert_eq!(
            deps[0].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://repo.acme.internal/maven".into(),
            },
            "the escaped-dot regex must actually match a real com.acme group (C2a: escaping)"
        );
        assert_eq!(
            deps[1].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://repo.acme.internal/maven".into(),
            },
            "com.acme.internal must also match — com\\.acme.* covers any subgroup"
        );
        assert_eq!(
            deps[2].source,
            deps_core::parser::DependencySource::Registry,
            "com.notacme.other must NOT match merely because it contains 'acme' as a substring"
        );
        assert_eq!(
            deps[3].source,
            deps_core::parser::DependencySource::Registry,
            "xcom.acme must NOT match — it contains \"com.acme\" as a substring starting at \
             byte 1, which an unanchored is_match would incorrectly accept (C2b: the match \
             must be anchored to the whole group id, not merely contain the pattern)"
        );
    }

    /// S1 (impl-critic, #1212): a `content { }` restriction declared inside `buildscript {
    /// repositories { } }` (plugin resolution) must never reclassify an unrelated dependency in
    /// the project's own `dependencies { }` block.
    #[test]
    fn test_buildscript_repositories_do_not_leak_into_project_classification() {
        let content = r#"
buildscript {
    repositories {
        maven {
            url = "https://plugins.acme.internal/maven"
            content {
                includeGroup("com.acme")
            }
        }
    }
    dependencies {
        classpath("com.acme:some-plugin:1.0.0")
    }
}

dependencies {
    implementation("com.acme:runtime-lib:1.0.0")
}
"#;
        let restrictions = parse_repository_content_restrictions(content, Dsl::Groovy);
        assert!(
            restrictions.is_empty(),
            "a content{{}} restriction scoped to buildscript's own repositories{{}} must never \
             surface as a project-wide restriction: {restrictions:?}"
        );

        let mut deps = vec![GradleDependency {
            name: "com.acme:runtime-lib".into(),
            name_range: Range::default(),
            version_req: Some("1.0.0".into()),
            version_range: None,
            configuration: crate::types::GradleConfiguration::Declared(
                crate::types::ConfigurationName::parse("implementation").unwrap(),
            ),
            source: deps_core::parser::DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        }];
        apply_repository_content_restrictions(&mut deps, &restrictions);
        assert_eq!(
            deps[0].source,
            deps_core::parser::DependencySource::Registry,
            "com.acme:runtime-lib is a project dependency, unrelated to buildscript's own \
             plugin-resolution repository — must stay Registry"
        );
    }

    /// Test-coverage gap (tester follow-up to #1212): multiple `repositories { }` blocks (a
    /// real Gradle shape — e.g. one per source-set-specific configuration block) and multiple
    /// `content { }`-restricted entries within the same file must all be collected, each
    /// independently classifying only its own matching group.
    #[test]
    fn test_multiple_repositories_blocks_and_restricted_entries_all_collected() {
        let content = r#"
repositories {
    maven {
        url = "https://repo.acme.internal/maven"
        content {
            includeGroup("com.acme")
        }
    }
}
repositories {
    maven {
        url = "https://repo.other.internal/maven"
        content {
            includeGroup("com.other")
        }
    }
    maven {
        url = "https://repo.third.internal/maven"
        content {
            includeGroup("com.third")
        }
    }
}
"#;
        let restrictions = parse_repository_content_restrictions(content, Dsl::Groovy);
        assert_eq!(
            restrictions.len(),
            3,
            "all 3 restrictions across both repositories{{}} blocks must be collected: {restrictions:?}"
        );

        let mut deps = vec![
            GradleDependency {
                name: "com.acme:lib".into(),
                name_range: Range::default(),
                version_req: Some("1.0.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
            GradleDependency {
                name: "com.other:lib".into(),
                name_range: Range::default(),
                version_req: Some("1.0.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
            GradleDependency {
                name: "com.third:lib".into(),
                name_range: Range::default(),
                version_req: Some("1.0.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
        ];
        apply_repository_content_restrictions(&mut deps, &restrictions);

        assert_eq!(
            deps[0].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://repo.acme.internal/maven".into(),
            }
        );
        assert_eq!(
            deps[1].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://repo.other.internal/maven".into(),
            }
        );
        assert_eq!(
            deps[2].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://repo.third.internal/maven".into(),
            }
        );
    }

    /// Impl-critic #2 (CRITICAL, caught before merge): multiple repository declarations
    /// grouped inside a shared wrapper brace (e.g. a conditional block) must all be collected,
    /// not just the first — a real privacy-leak class: before this fix, `com.b`'s dependency
    /// would have stayed `Registry` and its name would have been sent to the public registry.
    #[test]
    fn test_multiple_maven_blocks_under_shared_wrapper_brace_all_collected() {
        let content = r#"
repositories {
    if (true) {
        maven {
            url = "https://a.internal/maven"
            content {
                includeGroup("com.a")
            }
        }
        maven {
            url = "https://b.internal/maven"
            content {
                includeGroup("com.b")
            }
        }
    }
}
"#;
        let restrictions = parse_repository_content_restrictions(content, Dsl::Groovy);
        assert_eq!(
            restrictions.len(),
            2,
            "both maven {{ }} blocks under the shared `if` wrapper must be collected: \
             {restrictions:?}"
        );
        assert!(
            restrictions.iter().any(
                |r| matches!(&r.filter, ContentFilter::Group(g) if g == "com.a")
                    && r.repository == ClaimingRepository::url("https://a.internal/maven")
            ),
            "com.a's restriction must be present: {restrictions:?}"
        );
        assert!(
            restrictions.iter().any(
                |r| matches!(&r.filter, ContentFilter::Group(g) if g == "com.b")
                    && r.repository == ClaimingRepository::url("https://b.internal/maven")
            ),
            "com.b's restriction must be present: {restrictions:?}"
        );

        let mut deps = vec![
            GradleDependency {
                name: "com.a:lib".into(),
                name_range: Range::default(),
                version_req: Some("1.0.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
            GradleDependency {
                name: "com.b:lib".into(),
                name_range: Range::default(),
                version_req: Some("1.0.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
        ];
        apply_repository_content_restrictions(&mut deps, &restrictions);

        assert_eq!(
            deps[0].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://a.internal/maven".into(),
            }
        );
        assert_eq!(
            deps[1].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://b.internal/maven".into(),
            },
            "com.b must not stay Registry just because it shares a wrapper brace with com.a's \
             repository declaration"
        );
    }

    /// Reviewer follow-up to impl-critic #2: the fix was manually traced to generalize to N
    /// siblings under one wrapper brace, not just 2 — this makes that explicit rather than
    /// relying on the trace. Three `maven { }` blocks share one wrapper; all three must
    /// classify.
    #[test]
    fn test_three_maven_blocks_under_shared_wrapper_brace_all_collected() {
        let content = r#"
repositories {
    if (true) {
        maven {
            url = "https://a.internal/maven"
            content {
                includeGroup("com.a")
            }
        }
        maven {
            url = "https://b.internal/maven"
            content {
                includeGroup("com.b")
            }
        }
        maven {
            url = "https://c.internal/maven"
            content {
                includeGroup("com.c")
            }
        }
    }
}
"#;
        let restrictions = parse_repository_content_restrictions(content, Dsl::Groovy);
        for (group, url) in [
            ("com.a", "https://a.internal/maven"),
            ("com.b", "https://b.internal/maven"),
            ("com.c", "https://c.internal/maven"),
        ] {
            assert!(
                restrictions.iter().any(
                    |r| matches!(&r.filter, ContentFilter::Group(g) if g == group)
                        && r.repository == ClaimingRepository::url(url)
                ),
                "{group}'s restriction must be present: {restrictions:?}"
            );
        }

        let mut deps = vec![
            GradleDependency {
                name: "com.a:lib".into(),
                name_range: Range::default(),
                version_req: Some("1.0.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
            GradleDependency {
                name: "com.b:lib".into(),
                name_range: Range::default(),
                version_req: Some("1.0.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
            GradleDependency {
                name: "com.c:lib".into(),
                name_range: Range::default(),
                version_req: Some("1.0.0".into()),
                version_range: None,
                configuration: crate::types::GradleConfiguration::Declared(
                    crate::types::ConfigurationName::parse("implementation").unwrap(),
                ),
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            },
        ];
        apply_repository_content_restrictions(&mut deps, &restrictions);

        assert_eq!(
            deps[0].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://a.internal/maven".into(),
            }
        );
        assert_eq!(
            deps[1].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://b.internal/maven".into(),
            }
        );
        assert_eq!(
            deps[2].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://c.internal/maven".into(),
            },
            "com.c (the third sibling) must not stay Registry — the fix must generalize past 2 \
             siblings under one wrapper brace"
        );
    }

    /// #1212 end-to-end: `parse_gradle` on a real `build.gradle.kts` wires the restriction
    /// parsing and application together.
    #[test]
    fn test_parse_gradle_applies_repository_content_restriction_end_to_end() {
        let content = r#"
repositories {
    maven {
        url = "https://repo.acme.internal/maven"
        content {
            includeGroup("com.acme")
        }
    }
}
dependencies {
    implementation("com.acme:secretlib:1.0.0")
    implementation("org.springframework.boot:spring-boot-starter:3.2.0")
}
"#;
        let uri = make_uri("/project/build.gradle.kts");
        let result = parse_gradle(content, &uri).unwrap();
        assert_eq!(result.dependencies.len(), 2);

        let secret = result
            .dependencies
            .iter()
            .find(|d| d.group_id() == "com.acme")
            .unwrap();
        let spring = result
            .dependencies
            .iter()
            .find(|d| d.group_id() == "org.springframework.boot")
            .unwrap();

        assert_eq!(
            secret.source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://repo.acme.internal/maven".into(),
            }
        );
        assert_eq!(spring.source, deps_core::parser::DependencySource::Registry);
    }

    fn registry_dep(group: &str, artifact: &str) -> GradleDependency {
        GradleDependency {
            name: format!("{group}:{artifact}").into(),
            name_range: Range::default(),
            version_req: Some("1.0".into()),
            version_range: None,
            configuration: crate::types::GradleConfiguration::Declared(
                crate::types::ConfigurationName::parse("implementation").unwrap(),
            ),
            source: deps_core::parser::DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        }
    }

    fn is_private(content: &str, group: &str, artifact: &str) -> bool {
        let mut deps = vec![registry_dep(group, artifact)];
        let restrictions = parse_repository_content_restrictions(content, Dsl::Groovy);
        apply_repository_content_restrictions(&mut deps, &restrictions);
        matches!(
            deps[0].source,
            DependencySource::CustomRegistry { .. } | DependencySource::UnresolvedRepository
        )
    }

    /// #2363: a regex containing `:` (non-capturing group) is still a group regex.
    #[test]
    fn test_include_group_by_regex_containing_colon_matches_group() {
        let content = r#"
repositories {
    maven {
        url "https://repo.example.com/m2"
        content { includeGroupByRegex("com\\.(?:acmezz|corpzz).*") }
    }
}
"#;
        assert!(is_private(content, "com.acmezz", "secret-lib-zz"));
        assert!(is_private(content, "com.corpzz", "x"));
        assert!(!is_private(content, "org.other", "x"));
    }

    /// #2363: the paren-less Groovy forms from the Gradle docs are recognized.
    #[test]
    fn test_parenless_groovy_content_filters() {
        let content = r#"
repositories {
    maven {
        url "https://repo.example.com/a"
        content {
            includeGroup 'com.acme'
            includeGroupByRegex "com\\.corp.*"
            includeModule 'org.mod', 'secret'
        }
    }
}
"#;
        assert!(is_private(content, "com.acme", "x"));
        assert!(is_private(content, "com.corpzz", "x"));
        assert!(is_private(content, "org.mod", "secret"));
        assert!(!is_private(content, "org.mod", "public"));
        assert!(!is_private(content, "org.other", "x"));
    }

    /// #2363: an `includeGroup` value containing `:` is an exact group id, never a module pair.
    #[test]
    fn test_include_group_with_colon_is_not_a_module() {
        let content = r#"
repositories {
    maven {
        url "https://repo.example.com/a"
        content { includeGroup("a:b") }
    }
}
"#;
        assert!(!is_private(content, "a", "b"));
    }

    /// #2363: a lookahead (unsupported by the `regex` crate) must not make a private group
    /// public: the pattern is evaluated with the lookaround removed, a superset of its matches.
    #[test]
    fn test_lookahead_group_regex_never_leaks_private_group() {
        let content = r#"
repositories {
    maven {
        url "https://repo.example.com/a"
        content { includeGroupByRegex 'com\\.acme(?!\\.pub).*' }
    }
}
"#;
        assert!(is_private(content, "com.acme", "secret"));
        assert!(is_private(content, "com.acme.internal", "secret"));
        assert!(!is_private(content, "org.other", "x"));
    }

    /// #2363: a quantified lookahead still yields a superset of the original matches.
    #[test]
    fn test_quantified_lookahead_group_regex_never_leaks_private_group() {
        let content = r#"
repositories {
    maven {
        url "https://repo.example.com/a"
        content { includeGroupByRegex 'com\\.acme(?!\\.pub){2}.*' }
    }
}
"#;
        assert!(is_private(content, "com.acme.secret", "x"));
        assert!(is_private(content, "com.acme", "x"));
        assert!(!is_private(content, "org.other", "x"));
    }

    /// #2363: a pattern that cannot be evaluated at all fails closed: it covers every group.
    #[test]
    fn test_unevaluable_group_regex_covers_every_group() {
        let content = r#"
repositories {
    maven {
        url "https://repo.example.com/a"
        content { includeGroupByRegex("(a)\\1") }
    }
}
"#;
        assert!(is_private(content, "com.acme", "x"));
    }

    #[test]
    fn test_neutralize_lookarounds_replaces_nested_groups_and_keeps_classes() {
        assert_eq!(neutralize_lookarounds(r"a(?!b(c|d))e"), "a(?:)e");
        assert_eq!(neutralize_lookarounds(r"x(?<=y)z(?=w)"), "x(?:)z(?:)");
        assert_eq!(neutralize_lookarounds(r"[(?!]\(?!a"), r"[(?!]\(?!a");
        assert_eq!(neutralize_lookarounds("com.(a|b)"), "com.(a|b)");
    }

    /// #2361: a commented-out restriction or repository block binds nothing, and a comment
    /// brace cannot desync the scan.
    #[test]
    fn test_commented_content_filters_are_ignored() {
        let content = r#"
repositories {
    // maven { url "https://repo.example.com/a"; content { includeGroup("com.acme") } }
    maven {
        url "https://repo.example.com/b" // }
        content { includeGroup("com.corp") }
    }
}
"#;
        assert!(!is_private(content, "com.acme", "x"));
        assert!(is_private(content, "com.corp", "x"));
    }

    fn parsed_source(content: &str, name: &str) -> DependencySource {
        let result = parse_gradle(content, &make_uri(name)).unwrap();
        let secret = result
            .dependencies
            .iter()
            .find(|d| d.group_id() == "com.acme")
            .unwrap_or_else(|| panic!("no com.acme dependency in {content}"));
        secret.source.clone()
    }

    fn private_url() -> DependencySource {
        DependencySource::CustomRegistry {
            url: "https://p.example/m2".into(),
        }
    }

    /// #2406: dotted, chained and parenthesized spellings keep their content filters.
    #[test]
    fn dotted_chained_and_parenthesized_declarations_are_filtered() {
        let exclusive = "forRepository { maven { url 'https://p.example/m2' } }\n filter { includeGroup 'com.acme' }";
        let repo = "maven { url 'https://p.example/m2'; content { includeGroup 'com.acme' } }";
        for declaration in [
            format!("repositories.exclusiveContent {{ {exclusive} }}"),
            format!("repositories.{repo}"),
            "repositories { maven(\"https://p.example/m2\").content { includeGroup(\"com.acme\") } }".into(),
            "repositories.maven(\"https://p.example/m2\")\n    .content { includeGroup(\"com.acme\") }".into(),
            "repositories { maven(\"https://p.example/m2\").mavenContent({ includeGroup(\"com.acme\") }) }".into(),
            format!("repositories {{ exclusiveContent({{ {exclusive} }}) }}"),
            "repositories { maven { url 'https://p.example/m2'; content({ includeGroup 'com.acme' }) } }".into(),
            format!("repositories({{ {repo} }})"),
        ] {
            let content =
                format!("{declaration}\ndependencies {{ implementation 'com.acme:secret:1.0' }}\n");
            assert_eq!(
                parsed_source(&content, "/project/build.gradle"),
                private_url(),
                "{declaration}"
            );
        }
    }

    /// #2407: `mavenContent` filters bind like `content`, and a group exclusive to the local
    /// cache is not public.
    #[test]
    fn maven_content_and_maven_local_exclusive_groups_are_not_public() {
        let content = "repositories {\n maven { url 'https://p.example/m2'; mavenContent { includeGroup 'com.acme' } }\n mavenCentral()\n}\ndependencies { implementation 'com.acme:secret:1.0' }\n";
        assert_eq!(
            parsed_source(content, "/project/build.gradle"),
            private_url()
        );

        let local = "repositories {\n exclusiveContent { forRepository { mavenLocal() }\n filter { includeGroup 'com.acme' } }\n mavenCentral()\n}\ndependencies { implementation 'com.acme:secret:1.0' }\n";
        assert_eq!(
            parsed_source(local, "/project/build.gradle"),
            DependencySource::UnresolvedRepository
        );
    }

    /// #2408: a computed repository URL is a typed state, not a sentinel URL.
    #[test]
    fn computed_repository_url_is_an_unresolved_repository() {
        let content = "repositories { maven(repoUrl) { content { includeGroup 'com.acme' } } }\ndependencies { implementation 'com.acme:secret:1.0' }\n";
        assert_eq!(
            parsed_source(content, "/project/build.gradle"),
            DependencySource::UnresolvedRepository
        );
    }

    /// #2415: a slashy filter argument is read instead of claiming everything.
    #[test]
    fn slashy_filter_arguments_are_read() {
        let content = "repositories { maven { url 'https://p.example/m2'; content { includeGroupByRegex(/com\\.acme/) } } }\ndependencies {\n implementation 'com.acme:secret:1.0'\n implementation 'org.other:x:1.0'\n}\n";
        let result = parse_gradle(content, &make_uri("/project/build.gradle")).unwrap();
        let sources: Vec<_> = result
            .dependencies
            .iter()
            .map(|d| d.source.clone())
            .collect();
        assert_eq!(sources, [private_url(), DependencySource::Registry]);
    }

    /// #2415: multi-line and command-argument slashy strings do not hide declarations, and a
    /// division is not one.
    #[test]
    fn multiline_and_command_slashy_strings_keep_declarations() {
        for statement in [
            "def a = /first\n } /",
            "println /}/",
            "def b = total / 2 // }",
            "total /= 2",
        ] {
            let content = format!("dependencies {{\n{statement}\nimplementation 'g:a:1'\n}}\n");
            let result = parse_gradle(&content, &make_uri("/project/build.gradle")).unwrap();
            assert_eq!(result.dependencies.len(), 1, "{statement}");
        }
    }

    /// #2414: an unterminated template loses only its own line.
    #[test]
    fn unterminated_template_loses_only_its_line() {
        let content = "dependencies {\n implementation(\"g:a:${x)\n implementation(\"g:b:2\")\n}\ndependencies { implementation(\"g:c:3\") }\n";
        let result = parse_gradle(content, &make_uri("/project/build.gradle.kts")).unwrap();
        let names: Vec<_> = result
            .dependencies
            .iter()
            .map(|d| d.artifact_id())
            .collect();
        assert_eq!(names, ["b", "c"]);
    }

    /// #2416: patterns past the per-file cap are not compiled and claim every group.
    #[test]
    fn regex_filters_past_the_cap_claim_everything() {
        let calls =
            "includeGroupByRegex('(?:(?:a{50}){50}){3}')\n".repeat(MAX_FILTER_REGEXES + 300);
        let content = format!(
            "repositories {{ maven {{ url 'https://p.example/m2'; content {{ {calls} }} }} }}\n"
        );
        let restrictions = parse_repository_content_restrictions(&content, Dsl::Groovy);
        let count = |wanted: fn(&GroupRegex) -> bool| {
            restrictions
                .iter()
                .filter(|r| matches!(&r.filter, ContentFilter::GroupRegex(re) if wanted(re)))
                .count()
        };
        assert_eq!(
            count(|re| matches!(re, GroupRegex::Exact(_))),
            MAX_FILTER_REGEXES
        );
        assert_eq!(count(|re| matches!(re, GroupRegex::Unevaluable)), 300);
        assert!(is_private(&content, "org.other", "x"));
    }

    /// Filters and URLs past the per-file caps fail closed instead of growing without bound.
    #[test]
    fn restriction_and_url_caps_fail_closed() {
        let calls = "includeGroup 'g.a'\n".repeat(MAX_FILE_RESTRICTIONS * 3);
        let content = format!(
            "repositories {{ maven {{ url 'https://p.example/m2'; content {{ {calls} }} }} }}\n"
        );
        let restrictions = parse_repository_content_restrictions(&content, Dsl::Groovy);
        assert_eq!(restrictions.len(), MAX_FILE_RESTRICTIONS + 1);
        assert!(is_private(&content, "org.other", "x"));

        let url = format!("https://p.example/{}", "a".repeat(MAX_REPOSITORY_URL_BYTES));
        let content = format!(
            "repositories {{ maven {{ url '{url}'; content {{ includeGroup 'com.acme' }} }} }}\ndependencies {{ implementation 'com.acme:secret:1.0' }}\n"
        );
        assert_eq!(
            parsed_source(&content, "/project/build.gradle"),
            DependencySource::UnresolvedRepository
        );
    }

    fn source_under(files: &[(&str, &str)]) -> DependencySource {
        let dir = tempfile::tempdir().unwrap();
        for (name, content) in files {
            std::fs::write(dir.path().join(name), content).unwrap();
        }
        let uri = Url::from_file_path(dir.path().join("app/build.gradle.kts")).unwrap();
        let result = parse_gradle(
            "dependencies { implementation(\"com.acme:secret:1.0\") }",
            &uri,
        )
        .unwrap();
        result.dependencies[0].source.clone()
    }

    /// A governing file that cannot be read (here: past the size cap) fails closed.
    #[test]
    fn unreadable_governing_file_claims_every_dependency() {
        let oversized = " ".repeat(usize::try_from(deps_core::MAX_CACHED_FILE_BYTES).unwrap() + 1);

        assert_eq!(
            source_under(&[("settings.gradle", &oversized)]),
            DependencySource::UnresolvedRepository
        );
    }

    /// Kotlin DSL governing files count, and a settings `buildscript { }` does not.
    #[test]
    fn kotlin_governing_files_apply_and_settings_buildscript_is_skipped() {
        let repositories = "repositories { maven(\"https://p.example/m2\") { content { includeGroup(\"com.acme\") } } }";
        let managed = format!("dependencyResolutionManagement {{ {repositories} }}");
        let buildscript = format!("buildscript {{ {repositories} }}");

        assert_eq!(
            source_under(&[("settings.gradle.kts", &managed)]),
            private_url()
        );
        assert_eq!(
            source_under(&[
                ("settings.gradle.kts", ""),
                ("build.gradle.kts", repositories)
            ]),
            private_url()
        );
        assert_eq!(
            source_under(&[("settings.gradle.kts", &buildscript)]),
            DependencySource::Registry
        );
    }

    /// Past the template search budget the declarations cannot be trusted: claim everything.
    #[test]
    fn exhausted_template_search_fails_closed() {
        let content = "/*\"*/\"${\n".repeat(20_000);

        assert!(is_private(&content, "org.other", "x"));
    }

    /// A template spanning lines is one string: its braces must not close `repositories` early.
    #[test]
    fn multiline_template_does_not_hide_a_later_filter() {
        let content = "repositories {\n maven {\n  name = \"x${\n   'y' }\"\n }\n maven { url 'https://p.example/m2'; content { includeGroup 'com.acme' } }\n}\ndependencies { implementation 'com.acme:secret:1.0' }\n";

        assert_eq!(
            parsed_source(content, "/project/build.gradle"),
            private_url()
        );
    }

    /// Fixing an unreadable root script reparses its dependents even when it declares nothing.
    #[test]
    fn fixing_an_unreadable_governing_script_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let cache = properties::GradlePropertiesCache::new();
        let root = dir.path().join("build.gradle");
        let app = Url::from_file_path(dir.path().join("app/build.gradle")).unwrap();
        let oversized = " ".repeat(usize::try_from(deps_core::MAX_CACHED_FILE_BYTES).unwrap() + 1);
        std::fs::write(dir.path().join("settings.gradle"), "").unwrap();
        std::fs::write(&root, oversized).unwrap();
        parse_gradle_with_cache("", &app, &cache).unwrap();

        std::fs::write(&root, "// fixed\n").unwrap();

        assert!(governing_filters_changed(&root, &cache));
    }

    /// Only a governing script whose filters changed reparses other files.
    #[test]
    fn only_changed_governing_filters_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let cache = properties::GradlePropertiesCache::new();
        let settings = dir.path().join("settings.gradle");
        let root = dir.path().join("build.gradle");
        let app = dir.path().join("app/build.gradle");
        std::fs::create_dir(dir.path().join("app")).unwrap();
        let filtered = "allprojects { repositories { maven { url 'https://p.example/m2'; content { includeGroup 'com.acme' } } } }\n";
        std::fs::write(&settings, "").unwrap();
        std::fs::write(&root, "// plain\n").unwrap();
        std::fs::write(&app, filtered).unwrap();
        parse_gradle_with_cache("", &Url::from_file_path(&app).unwrap(), &cache).unwrap();

        // A build script below a settings root may govern subprojects (#2421).
        assert!(governing_filters_changed(&app, &cache));
        assert!(!governing_filters_changed(&app, &cache));
        assert!(!governing_filters_changed(&root, &cache));
        assert!(!governing_filters_changed(&settings, &cache));

        std::fs::write(&root, filtered).unwrap();
        // A dependent parsed before the watch event must not hide the change.
        parse_gradle_with_cache("", &Url::from_file_path(&app).unwrap(), &cache).unwrap();
        assert!(governing_filters_changed(&root, &cache));
        assert!(!governing_filters_changed(&root, &cache));

        std::fs::remove_file(&root).unwrap();
        assert!(governing_filters_changed(&root, &cache));
    }

    /// An unterminated slashy string being typed must not mask what follows it.
    #[test]
    fn unterminated_multiline_slashy_keeps_declarations() {
        for tail in [
            "repositories { maven { url 'https://p.example/m2' } }",
            "// note",
            "/* note */",
        ] {
            let content =
                format!("def a = /typing\ndependencies {{ implementation 'g:a:1' }}\n{tail}\n");
            let result = parse_gradle(&content, &make_uri("/project/build.gradle")).unwrap();
            assert_eq!(result.dependencies.len(), 1, "{tail}");
        }
    }

    #[test]
    fn unicode_filter_patterns_compile() {
        for pattern in [r"\w{30}", r"[\w.-]{1,40}", r"com\.\w+(\.\w+)*"] {
            assert_matches!(GroupRegex::new(pattern), GroupRegex::Exact(_), "{pattern}");
        }
    }

    /// #2416: the source length and the compiled size of one pattern are both bounded.
    #[test]
    fn oversized_filter_patterns_are_not_evaluated() {
        let longest = "a".repeat(MAX_FILTER_REGEX_BYTES);
        assert_matches!(GroupRegex::new(&longest), GroupRegex::Exact(_));
        assert_matches!(
            GroupRegex::new(&format!("{longest}a")),
            GroupRegex::Unevaluable
        );
        assert_matches!(
            GroupRegex::new("(?:(?:a{100}){100}){100}"),
            GroupRegex::Unevaluable
        );
    }

    /// #2415: a slashy argument that cannot become a quoted string stays unreadable.
    #[test]
    fn slashy_argument_with_quote_or_newline_claims_everything() {
        for argument in ["/com\"acme/", "/com\nacme/"] {
            let content = format!(
                "repositories {{ maven {{ url 'https://p.example/m2'; content {{ includeGroupByRegex({argument}) }} }} }}\n"
            );
            assert!(is_private(&content, "org.other", "x"), "{argument}");
        }
    }

    /// The change detector sees a different pattern and a different repository.
    #[test]
    fn seen_filters_follow_pattern_and_repository() {
        let seen = |url: &str, pattern: &str| {
            SeenFilters::of(&parse_repository_content_restrictions(
                &format!(
                    "repositories {{ maven {{ url '{url}'; content {{ includeGroupByRegex('{pattern}') }} }} }}\n"
                ),
                Dsl::Groovy,
            ))
        };
        let base = seen("https://p.example/m2", "com.a.*");
        assert_eq!(base, seen("https://p.example/m2", "com.a.*"));
        assert_ne!(base, seen("https://p.example/m2", "com.b.*"));
        assert_ne!(base, seen("https://q.example/m2", "com.a.*"));
    }

    /// #2405: filters of the settings file and of the root build script govern subprojects and
    /// version catalogs; plugin repositories do not.
    #[test]
    fn settings_and_root_build_filters_govern_other_files() {
        let filtered = "exclusiveContent {\n forRepository { maven { url 'https://p.example/m2' } }\n filter { includeGroup 'com.acme' }\n }\n mavenCentral()";
        let script = "dependencies { implementation 'com.acme:secret:1.0' }\n";
        let catalog = "[libraries]\nsecret = \"com.acme:secret:1.0\"\n";
        for (file, declaration, expected) in [
            (
                "settings.gradle",
                format!("dependencyResolutionManagement {{ repositories {{ {filtered} }} }}"),
                private_url(),
            ),
            (
                "build.gradle",
                format!("allprojects {{ repositories {{ {filtered} }} }}"),
                private_url(),
            ),
            (
                "settings.gradle",
                format!("pluginManagement {{ repositories {{ {filtered} }} }}"),
                DependencySource::Registry,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("settings.gradle"), "").unwrap();
            std::fs::write(dir.path().join(file), &declaration).unwrap();
            for (manifest, content) in [
                ("app/build.gradle", script),
                ("gradle/libs.versions.toml", catalog),
            ] {
                let path = dir.path().join(manifest);
                let uri = Url::from_file_path(&path).unwrap();
                let result = parse_gradle(content, &uri).unwrap();
                assert_eq!(result.dependencies[0].source, expected, "{file} {manifest}");
            }
        }
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;
    use deps_core::parser::DependencySource;

    fn parse(file: &str, content: &str) -> GradleParseResult {
        let uri = Url::parse(&format!("file:///nonexistent-gradle-test/{file}")).unwrap();
        parse_gradle(content, &uri).unwrap()
    }

    fn names(content: &str) -> Vec<String> {
        parse("build.gradle.kts", content)
            .dependencies
            .iter()
            .map(|d| d.artifact_id().to_string())
            .collect()
    }

    fn custom(url: &str) -> DependencySource {
        DependencySource::CustomRegistry { url: url.into() }
    }

    #[test]
    fn include_group_and_subgroups_binds_group_tree_only() {
        for filter in [
            "includeGroupAndSubgroups(\"com.acme\")",
            "includeGroupAndSubgroups 'com.acme'",
        ] {
            let content = format!(
                "repositories {{\n maven {{\n  url \"https://repo.example.com/m2\"\n  content {{ {filter} }}\n }}\n}}\n\
                 dependencies {{\n implementation \"com.acme:a:1\"\n implementation \"com.acme.x.y:b:1\"\n implementation \"com.acmex:c:1\"\n}}\n"
            );
            let deps = parse("build.gradle", &content).dependencies;
            let sources: Vec<_> = deps.iter().map(|d| d.source.clone()).collect();
            let private = custom("https://repo.example.com/m2");
            assert_eq!(
                sources,
                [private.clone(), private, DependencySource::Registry],
                "{filter}"
            );
        }
    }

    #[test]
    fn literal_filter_outranks_earlier_regex_filters() {
        let content = r#"repositories {
    maven { url "https://a.example.com/m2"; content { includeGroupByRegex("(a)\\1") } }
    maven { url "https://r.example.com/m2"; content { includeGroupByRegex("com\\..*") } }
    maven { url "https://b.example.com/m2"; content { includeGroup("com.b") } }
}
dependencies {
    implementation "com.b:lib:1.0"
    implementation "com.r:lib:1.0"
    implementation "org.other:lib:1.0"
}
"#;
        let sources: Vec<_> = parse("build.gradle", content)
            .dependencies
            .iter()
            .map(|d| d.source.clone())
            .collect();
        assert_eq!(
            sources,
            ["b", "r", "a"].map(|host| custom(&format!("https://{host}.example.com/m2")))
        );
    }

    #[test]
    fn braces_inside_strings_do_not_move_block_depth() {
        for reason in ["see }", "{", "${uri(\"http://h\")} }"] {
            let content = format!(
                "dependencies {{\n implementation(\"g:a:1\") {{ because(\"{reason}\") }}\n implementation(\"g:b:2\")\n}}\ntasks {{ implementation(\"g:d:4\") }}\n"
            );
            assert_eq!(names(&content), ["a", "b"], "{reason}");
        }
    }

    #[test]
    fn braces_inside_strings_do_not_cut_repository_blocks() {
        let content = r#"repositories {
    maven {
        name = "odd }"
        url = uri("https://repo.example.com/m2")
        content { includeGroup("com.acme") }
    }
}
dependencies { implementation("com.acme:lib:1.0") }
"#;
        let deps = parse("build.gradle.kts", content).dependencies;
        assert_eq!(deps[0].source, custom("https://repo.example.com/m2"));
    }

    #[test]
    fn call_paren_url_is_read_for_every_repository_entry() {
        let content = r#"repositories {
    maven("https://a.example.com/m2") { content { includeGroup("com.a") } }
    maven("https://b.example.com/m2") { content { includeGroup("com.b") } }
}
dependencies {
    implementation("com.a:lib:1.0")
    implementation("com.b:lib:1.0")
}
"#;
        let deps = parse("build.gradle.kts", content).dependencies;
        assert_eq!(deps[0].source, custom("https://a.example.com/m2"));
        assert_eq!(deps[1].source, custom("https://b.example.com/m2"));
    }

    #[test]
    fn brace_in_a_string_nested_in_an_interpolation_keeps_the_block_open() {
        let content = r#"dependencies {
    implementation("g:a:1") { because("${f("}")}") }
    implementation("g:b:2")
}
"#;
        assert_eq!(names(content), ["a", "b"]);
    }

    #[test]
    fn flat_dir_artifact_without_group_is_silently_skipped() {
        for (file, declaration) in [
            (
                "build.gradle",
                "implementation(name: 'vendor-sdk', ext: 'aar')",
            ),
            (
                "build.gradle",
                "implementation name: 'vendor-sdk', ext: 'aar'",
            ),
            (
                "build.gradle.kts",
                "implementation(name = \"vendor-sdk\", ext = \"aar\")",
            ),
        ] {
            let result = parse(file, &format!("dependencies {{\n {declaration}\n}}\n"));
            assert!(result.dependencies.is_empty(), "{declaration}");
            assert!(result.invalid_declarations.is_empty(), "{declaration}");
        }
    }

    /// #2541: helper calls inside `dependencies` declare nothing and are not reported.
    #[test]
    fn helper_calls_in_dependencies_are_not_reported() {
        for call in [
            "requireNotNull(x)",
            "checkNotNull(x)",
            "evaluationDependsOn(path)",
            "evaluationDependsOnChildren(path)",
            "info(msg)",
            "warn(msg)",
            "error(msg)",
            "debug(msg)",
            "lifecycle(msg)",
            "TODO(msg)",
        ] {
            let result = parse(
                "build.gradle.kts",
                &format!("dependencies {{\n {call}\n}}\n"),
            );
            assert!(result.dependencies.is_empty(), "{call}");
            assert!(result.invalid_declarations.is_empty(), "{call}");
        }
    }

    /// #2514: a version held in a script `def`/`val` variable resolves.
    #[test]
    fn version_from_script_variable_resolves() {
        for (file, script) in [
            (
                "build.gradle",
                "def v = '2.14.1'\ndependencies { implementation \"org.apache.logging.log4j:log4j-core:$v\" }\n",
            ),
            (
                "build.gradle.kts",
                "val v = \"2.14.1\"\ndependencies { implementation(\"org.apache.logging.log4j:log4j-core:${v}\") }\n",
            ),
        ] {
            let result = parse(file, script);
            assert_eq!(result.dependencies.len(), 1, "{file}");
            assert_eq!(
                result.dependencies[0]
                    .version_req
                    .as_ref()
                    .map(|v| v.as_str()),
                Some("2.14.1"),
                "{file}"
            );
            assert!(result.invalid_declarations.is_empty(), "{file}");
        }
    }

    /// #2514: a name assigned two different values stays unresolved.
    #[test]
    fn ambiguous_script_variable_version_stays_unresolved() {
        let result = parse(
            "build.gradle",
            "def v = '1.0'\ndef v = '2.0'\ndependencies { implementation \"g:a:$v\" }\n",
        );
        assert_ne!(
            result
                .dependencies
                .first()
                .and_then(|d| d.version_req.as_ref())
                .map(|v| v.as_str()),
            Some("1.0")
        );
    }

    #[test]
    fn substitute_variables_replaces_and_bounds() {
        let lookup = |name: &str| (name == "v").then_some("1.2");
        assert_eq!(
            substitute_variables("a-$v-${v}", lookup).as_deref(),
            Some("a-1.2-1.2")
        );
        assert_eq!(substitute_variables("$missing", lookup), None);
        let big = "x".repeat(MAX_INTERPOLATED_VALUE_BYTES + 1);
        assert_eq!(substitute_variables("$v", |_| Some(big.as_str())), None);
    }

    #[test]
    fn positional_group_with_named_name_stays_unsupported() {
        let result = parse(
            "build.gradle.kts",
            "dependencies {\n implementation(\"org.apache.logging.log4j\", name = \"log4j-core\", version = \"2.14.1\")\n}\n",
        );
        assert!(result.dependencies.is_empty());
        assert_eq!(result.invalid_declarations.len(), 1);
    }

    #[test]
    fn allman_brace_and_closing_line_declarations_are_found() {
        assert_eq!(
            names("dependencies\n{\n implementation(\"g:a:1\")\n}\n"),
            ["a"]
        );
        assert_eq!(
            names("dependencies {\n implementation(\"g:a:1\")\n implementation(\"g:b:2\") }\n"),
            ["a", "b"]
        );
        let groovy = "dependencies {\n implementation 'g:a:1'\n implementation 'g:b:2' }\n";
        assert_eq!(parse("build.gradle", groovy).dependencies.len(), 2);
    }

    #[test]
    fn crafted_nesting_does_not_overflow_the_stack() {
        let lists = format!(
            "dependencies {{\n implementation {}\n}}\n",
            "[".repeat(200_000)
        );
        assert!(parse("build.gradle", &lists).dependencies.is_empty());

        let platforms = format!(
            "dependencies {{\n implementation({}\n}}\n",
            "platform(".repeat(200_000)
        );
        assert!(
            parse("build.gradle.kts", &platforms)
                .dependencies
                .is_empty()
        );

        let braces = format!(
            "repositories {{\n{}{}\n}}\n",
            "{".repeat(20_000),
            "}".repeat(20_000)
        );
        assert!(parse("build.gradle", &braces).dependencies.is_empty());
    }

    #[test]
    fn wrapper_past_the_nesting_limit_is_reported_as_unsupported() {
        let content = format!(
            "dependencies {{\n implementation({}\"g:a:1\"{})\n}}\n",
            "platform(".repeat(40),
            ")".repeat(40)
        );
        let result = parse("build.gradle.kts", &content);
        assert!(result.dependencies.is_empty());
        assert_eq!(result.invalid_declarations.len(), 1);
    }

    #[test]
    fn repository_filter_past_the_nesting_limit_fails_closed() {
        let content = format!(
            "repositories {{ {} maven {{ url 'https://p.example/m2'; content {{ includeGroup 'g' }} }} {} }}\ndependencies {{\n implementation 'g:a:1'\n}}\n",
            "x {".repeat(40),
            "}".repeat(40)
        );
        assert!(!is_public(&content));
    }

    #[test]
    fn unterminated_string_with_many_quotes_is_scanned_once() {
        let content = format!(
            "dependencies {{\n '{}\n implementation 'g:a:1'\n}}\n",
            "\\'".repeat(1_000_000)
        );
        assert_eq!(parse("build.gradle", &content).dependencies.len(), 1);
    }

    #[test]
    fn many_buildscript_blocks_are_not_searched_linearly() {
        // The dependencies follow every block, the worst case for a linear span search.
        let content = format!(
            "{}buildscript {{ dependencies {{ classpath 'g:plugin:1' }} }}\ndependencies {{\n{}}}\n",
            "buildscript{}\nrepositories\n".repeat(100_000),
            " implementation 'g:a:1'\n".repeat(4_000)
        );
        let started = std::time::Instant::now();
        let result = parse("build.gradle", &content);
        assert!(started.elapsed().as_secs() < 20);
        let in_buildscript: Vec<_> = result
            .dependencies
            .iter()
            .filter(|dep| dep.lock_scope == deps_core::LockScope::BuildScript)
            .map(|dep| dep.artifact_id())
            .collect();
        assert_eq!(in_buildscript, ["plugin"]);
        assert_eq!(result.dependencies.len(), 4_001);
    }

    #[test]
    fn identifier_suffixed_shorthands_are_not_public_repositories() {
        let filter = "content { includeGroup 'com.acme' }";
        for repository in [
            format!("my_google {{ {filter} }}"),
            format!("private_mavenCentral() {{ {filter} }}"),
            format!("my$google {{ {filter} }}"),
            "exclusiveContent { forRepository { google_internal() }\n filter { includeGroup 'com.acme' } }".to_string(),
            "exclusiveContent { forRepository { google$internal() }\n filter { includeGroup 'com.acme' } }".to_string(),
        ] {
            let script = format!(
                "repositories {{\n {repository}\n}}\ndependencies {{\n implementation 'com.acme:x:1.0'\n}}\n"
            );
            assert!(!is_public(&script), "{script}");
        }
    }

    #[test]
    fn every_exclusive_content_filter_is_read() {
        for second in ["includeGroup 'com.acme'", "helper(it)"] {
            let script = format!(
                "repositories {{\n exclusiveContent {{\n forRepository {{ maven {{ url 'https://p.example' }} }}\n filter {{ includeGroup 'org.other' }}\n filter {{ {second} }}\n }}\n}}\ndependencies {{\n implementation 'com.acme:x:1.0'\n}}\n"
            );
            assert!(!is_public(&script), "{script}");
        }
    }

    #[test]
    fn dollar_slashy_needs_a_word_boundary() {
        let script = "dependencies {\n def a = x$/2\n implementation 'g:a:1'\n def b = 1 /$\n}\n";
        assert_eq!(parse("build.gradle", script).dependencies.len(), 1);
    }

    #[test]
    fn unreadable_filters_warn_once_per_file() {
        let repository =
            "maven { url 'https://p.example'\n content { includeGroup(name) } }\n".repeat(5);
        let script = format!("repositories {{\n{repository}}}\n");
        let logs = deps_core::test_util::capture_tracing_output(|| {
            parse("build.gradle", &script);
        });
        assert_eq!(logs.matches("cannot be read").count(), 1, "{logs}");
    }

    fn is_public(content: &str) -> bool {
        let result = parse("build.gradle", content);
        assert_eq!(result.dependencies.len(), 1, "{content}");
        matches!(
            result.dependencies[0].source,
            deps_core::parser::DependencySource::Registry
        )
    }

    #[test]
    fn every_content_filter_form_keeps_private_coordinates_off_public_registries() {
        let private = "maven { url 'https://p.example/m2' }";
        let exclusive = |repository: &str, filter: &str| {
            format!(
                "exclusiveContent {{\n forRepository {{ {repository} }}\n filter {{ {filter} }}\n }}"
            )
        };
        let content = |filter: &str| {
            format!("maven {{ url 'https://p.example/m2'\n content {{ {filter} }} }}")
        };
        let repositories = [
            exclusive(private, "includeGroup 'com.acme'"),
            exclusive(
                "maven(\"https://p.example/m2\")",
                "includeGroup(\"com.acme\")",
            ),
            exclusive("maven { url = uri(repoUrl) }", "includeGroup 'com.acme'"),
            exclusive(private, "includeGroup(groupName)"),
            exclusive(private, "helper(it)"),
            content("includeModuleByRegex('com\\\\.acme', '.*')"),
            content("includeVersion('com.acme', 'secret', '1.0')"),
            content("includeVersionByRegex('com\\\\.acme', 'sec.*', '.*')"),
            content("includeGroup(privateGroup)"),
            content("includeGroup(\"com.${org}\")"),
            format!(
                "mavenContent {{ }}\n {}",
                content("includeGroup 'com.acme'")
            ),
        ];
        for repository in repositories {
            let script = format!(
                "repositories {{\n {repository}\n mavenCentral()\n}}\ndependencies {{\n implementation 'com.acme:secret:1.0'\n}}\n"
            );
            assert!(!is_public(&script), "{script}");
        }
    }

    #[test]
    fn filters_naming_other_coordinates_or_public_repositories_stay_public() {
        for repository in [
            "exclusiveContent { forRepository { google() }\n filter { includeGroup 'com.acme' } }",
            "exclusiveContent { forRepository { maven { url 'https://p.example' } }\n filter { includeGroup 'org.other' } }",
            "maven { url 'https://p.example'\n content { includeModuleByRegex('com\\\\.acme', 'other') } }",
        ] {
            let script = format!(
                "repositories {{\n {repository}\n}}\ndependencies {{\n implementation 'com.acme:secret:1.0'\n}}\n"
            );
            assert!(is_public(&script), "{script}");
        }
    }

    #[test]
    fn concatenated_positional_version_is_not_editable() {
        let result = parse(
            "build.gradle.kts",
            "dependencies {\n implementation(\"com.google.guava\", \"guava\", \"1.\" + minor)\n}\n",
        );
        assert!(result.dependencies.is_empty());
        assert_eq!(result.invalid_declarations.len(), 1);
    }

    #[test]
    fn map_name_range_covers_the_name_literal_in_any_order() {
        let result = parse(
            "build.gradle",
            "dependencies {\n implementation name: 'a', group: 'g', version: '1.0'\n}\n",
        );
        let range = result.dependencies[0].name_range;
        assert_eq!((range.start.character, range.end.character), (23, 24));
    }

    #[test]
    fn positional_call_reads_a_named_version() {
        let result = parse(
            "build.gradle.kts",
            "dependencies {\n implementation(\"g\", \"a\", version = \"1.0\")\n}\n",
        );
        assert_eq!(result.dependencies[0].version_req, Some("1.0".into()));
    }

    #[test]
    fn brace_in_a_settings_string_does_not_drop_plugins() {
        for file in ["settings.gradle", "settings.gradle.kts"] {
            let result = parse(
                file,
                "pluginManagement {\n println(\"}\")\n plugins {\n  id(\"org.example.a\") version \"1.0\"\n }\n}\n",
            );
            assert_eq!(result.dependencies.len(), 1, "{file}");
        }
    }

    #[test]
    fn nested_kotlin_comment_hides_its_whole_content() {
        let content = "/* a /* b */ dependencies { implementation(\"g:ghost:1\") } */\n";
        assert!(names(content).is_empty());
        let settings =
            "/* /* */\npluginManagement { plugins {\n id(\"g\") version \"1\"\n} }\n*/\n";
        assert!(
            parse("settings.gradle.kts", settings)
                .dependencies
                .is_empty()
        );
    }

    #[test]
    fn unterminated_quote_does_not_swallow_the_closing_bracket() {
        for broken in ["\"g:a:1)", "'g:a:1)"] {
            let content = format!(
                "dependencies {{\n implementation({broken}\n implementation(\"g:b:2\")\n}}\n"
            );
            assert_eq!(names(&content), ["b"], "{content}");
        }
    }

    #[test]
    fn trailing_comma_in_a_filter_call_keeps_it_readable() {
        let content = "repositories {\n maven { url = uri(\"https://p.example\")\n content { includeModule(\"com.acme\", \"lib\",) } }\n}\ndependencies {\n implementation(\"org.other:x:1.0\")\n}\n";
        let result = parse("build.gradle.kts", content);
        assert_eq!(
            result.dependencies[0].source,
            deps_core::parser::DependencySource::Registry
        );
    }

    #[test]
    fn wrapper_does_not_bind_a_nested_filter_to_a_sibling_url() {
        let content = "repositories {\n if (flag) {\n maven { url 'https://p.example' }\n google { content { includeGroupByRegex('com.*') } }\n }\n}\ndependencies {\n implementation 'com.acme:x:1.0'\n}\n";
        assert!(is_public(content));
    }

    #[test]
    fn scope_functions_resolve_to_their_receiver_repository() {
        let script = |repository: &str| {
            format!(
                "repositories {{\n {repository} {{ content {{ includeGroup 'com.acme' }} }}\n}}\ndependencies {{\n implementation 'com.acme:x:1.0'\n}}\n"
            )
        };
        for repository in [
            "google().apply",
            "mavenCentral().also",
            "google().apply.also",
        ] {
            assert!(is_public(&script(repository)), "{repository}");
        }
        for repository in ["maven(repoUrl).apply", "privateRepo.also", "apply"] {
            assert!(!is_public(&script(repository)), "{repository}");
        }
    }

    #[test]
    fn filtered_repository_with_an_unreadable_url_fails_closed() {
        let script = |repository: &str| {
            format!(
                "repositories {{\n {repository}\n mavenCentral()\n}}\ndependencies {{\n implementation 'com.acme:secret:1.0'\n}}\n"
            )
        };
        let filter = "content { includeGroup 'com.acme' }";
        for repository in [
            format!("maven {{ url = privateRepo\n {filter} }}"),
            format!("maven {{ url = uri(repoUrl)\n {filter} }}"),
            format!("maven {{ setUrl(repoUrl)\n {filter} }}"),
            format!("maven(repoUrl) {{ {filter} }}"),
            format!("ivy(url = repoUrl) {{ {filter} }}"),
            format!("if (flag) {{ maven {{ url = privateRepo\n {filter} }} }}"),
        ] {
            let script = script(&repository);
            assert!(!is_public(&script), "{script}");
        }
        for repository in [
            format!("google {{ {filter} }}"),
            format!("mavenCentral() {{ {filter} }}"),
            format!("if (flag) {{ google() {{ {filter} }} }}"),
        ] {
            let script = script(&repository);
            assert!(is_public(&script), "{script}");
        }
    }

    #[test]
    fn unclosed_include_calls_are_read_in_linear_time() {
        for unit in ["includeGroup(", "includeGroup ", "includeModule('g', "] {
            let script = format!(
                "repositories {{\n maven {{ url 'https://p.example/m2'\n content {{\n{}\n }} }}\n}}\ndependencies {{\n implementation 'com.acme:x:1.0'\n}}\n",
                unit.repeat(100_000)
            );
            let started = std::time::Instant::now();
            assert!(!is_public(&script), "{unit}");
            assert!(started.elapsed().as_secs() < 20, "{unit}");
        }
    }

    #[test]
    fn groovy_division_is_not_read_as_a_slashy_string() {
        for operand in [
            "lowercase",
            "doreturn",
            "my_assert",
            "x$case",
            "écase",
            "x.case",
            "i++",
            "i--",
        ] {
            let script = format!(
                "dependencies {{\n def a = {operand} / 2 /*\n implementation 'g:ghost:1'\n */\n}}\n"
            );
            assert!(
                parse("build.gradle", &script).dependencies.is_empty(),
                "{script}"
            );
        }
        for opener in ["return", "case", "assert", "x +", "x -"] {
            let script = format!("dependencies {{\n {opener} /}}/\n implementation 'g:a:1'\n}}\n");
            assert_eq!(
                parse("build.gradle", &script).dependencies.len(),
                1,
                "{script}"
            );
        }
    }

    #[test]
    fn groovy_slashy_strings_hide_no_declarations() {
        for script in [
            "def p = /a\\/*/\ndependencies {\n implementation 'g:a:1'\n}\n",
            "dependencies {\n def r = ~/\\}/\n implementation 'g:a:1'\n}\n",
            "dependencies {\n def s = $/ } /$\n implementation 'g:a:1'\n}\n",
            "dependencies {\n def d = total / 2 // }\n implementation 'g:a:1'\n}\n",
        ] {
            assert_eq!(
                parse("build.gradle", script).dependencies.len(),
                1,
                "{script}"
            );
        }
        let unterminated = "$/".repeat(500_000);
        assert!(parse("build.gradle", &unterminated).dependencies.is_empty());
    }
}

#[cfg(test)]
mod name_variable_tests {
    use super::*;

    fn parsed(file: &str, content: &str, properties: &str) -> GradleParseResult {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("gradle.properties"), properties).unwrap();
        let uri = Url::from_file_path(dir.path().join(file)).unwrap();
        parse_gradle(content, &uri).unwrap()
    }

    /// #2440: names resolve from `gradle.properties` and script variables.
    #[test]
    fn variables_in_names_are_substituted() {
        for (file, content, properties) in [
            (
                "build.gradle",
                "dependencies {\n implementation \"$logGroup:log4j-core:2.14.1\"\n}\n",
                "logGroup=org.apache.logging.log4j\n",
            ),
            (
                "build.gradle",
                "def g = 'org.apache.logging.log4j'\ndependencies {\n implementation \"${g}:log4j-core:2.14.1\"\n}\n",
                "",
            ),
            (
                "build.gradle",
                "ext {\n a = 'log4j-core'\n}\ndependencies {\n implementation \"org.apache.logging.log4j:$a:2.14.1\"\n}\n",
                "",
            ),
            (
                "build.gradle.kts",
                "val g = \"org.apache.logging.log4j\"\ndependencies {\n implementation(\"$g:log4j-core:2.14.1\")\n}\n",
                "",
            ),
        ] {
            let result = parsed(file, content, properties);
            assert_eq!(result.dependencies.len(), 1, "{content}");
            assert_eq!(
                result.dependencies[0].name,
                "org.apache.logging.log4j:log4j-core"
            );
            assert!(result.invalid_declarations.is_empty());
        }
    }

    #[test]
    fn an_unresolved_name_is_reported_and_not_looked_up() {
        for content in [
            "dependencies {\n implementation \"$nope:a:1\"\n}\n",
            "def g = 'x'\ndef g = 'y'\ndependencies {\n implementation \"$g:a:1\"\n}\n",
        ] {
            let result = parsed("build.gradle", content, "");
            assert!(result.dependencies.is_empty(), "{content}");
            assert_eq!(result.invalid_declarations.len(), 1, "{content}");
        }
    }
}
