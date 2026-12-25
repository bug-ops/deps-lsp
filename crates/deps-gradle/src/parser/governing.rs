//! Repository filters declared outside a manifest that govern it (#2405, #2421): settings files,
//! root and parent build scripts, scripts applied with `apply from:`, build logic (`buildSrc` and
//! the builds included by `pluginManagement`), and the settings declaring an out-of-root catalog.
//!
//! The rule throughout is to fail closed only on evidence (an unreadable file, a filter that
//! cannot be bound to a repository, an exhausted budget, an incomplete lookup), never on mere
//! dynamism. Every file is read through an mtime-gated cache and every traversal is bounded.

use crate::parser::mask::{Masked, MaskedSource};
use crate::parser::notation::{Dsl, is_name_byte, literal_arguments};
use crate::parser::properties::{
    GradlePropertiesCache, UNREADABLE_WARNING, load_gradle_properties,
};
use crate::parser::settings::{SettingsProjects, settings_projects};
use crate::parser::{
    BlockKeyword, ClaimingRepository, RE_NAME_VARIABLE, RepositoryContentRestriction,
    RepositoryListing, enclosing_span, filter_names, find_blocks, find_matching_brace,
    has_settings_file, is_settings_file, local_variables, scan_repositories, skipped_blocks,
    substitute_variables, unreadable_restriction, warn_unevaluated, word_ends,
};
use crate::settings_catalogs::{Lookup, SettingsCatalogCache, modified};
use deps_core::WatchedConfigEffect;
use deps_core::ecosystem::{DynamicWatch, DynamicWatchScope};
use deps_core::fs_probe::{self, EntryKind};
use deps_core::gradle_layout::{GradleBuildFile, GradleSettingsFile};
use deps_core::interpolation::{MAX_INTERPOLATED_VALUE_BYTES, PropertyValue};
use deps_core::policy_config::GradleRemoteScriptsSetting;
use deps_core::redact::RedactedUrl;
use std::cell::OnceCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Where Gradle looks for a version catalog without being told, relative to the root project.
const CONVENTIONAL_CATALOG: &str = "gradle/libs.versions.toml";
/// Deepest chain of `apply from:` followed.
const MAX_APPLY_DEPTH: u8 = 4;
/// Most applied scripts read for one parse.
const MAX_APPLIED_SCRIPTS: usize = 32;
/// Most `includeBuild` paths of one `pluginManagement` walked.
const MAX_PLUGIN_BUILDS: usize = 8;
/// Most build-logic builds entered for one parse, nested includes counted.
const MAX_WALKED_BUILDS: usize = 32;
/// Most projects of an included build whose scripts are looked at for a plugin development plugin.
const MAX_CHECKED_PROJECTS: usize = 64;
/// Most directories visited in one build-logic build.
const MAX_WALK_DIRECTORIES: usize = 512;
/// Most build-logic source files read for one parse, over all builds.
const MAX_BUILD_LOGIC_SOURCES: usize = 256;
/// Largest plugin source or applied script read.
const MAX_GOVERNING_FILE_BYTES: u64 = 1 << 20;
/// Most bytes of governing files considered for one parse.
const MAX_GOVERNING_BYTES: u64 = 32 << 20;
/// Most directory entries listed in one build-logic build.
const MAX_WALK_ENTRIES: usize = 8192;
/// Most restrictions collected from governing files for one parse.
const MAX_GOVERNING_RESTRICTIONS: usize = 2048;
/// Most dynamic watches collected for one Gradle parse.
const MAX_DYNAMIC_WATCHES_PER_PARSE: usize = 512;

/// What one governing file declares.
#[derive(Debug, Default, Hash)]
pub(crate) struct ScriptGovernance {
    restrictions: Vec<RepositoryContentRestriction>,
    applied: AppliedScripts,
    /// `rootProject.buildFileName`, in a settings file.
    build_file_name: Option<BuildFileName>,
    /// `includeBuild` paths of a settings file's `pluginManagement`.
    plugin_builds: Vec<PathBuf>,
    /// Literal `includeBuild` paths of a settings file outside `pluginManagement` (#2430).
    included_builds: Vec<PathBuf>,
    /// The projects a settings file declares (#2436, #2431).
    projects: SettingsProjects,
    /// The script applies a Gradle plugin development plugin or declares `gradlePlugin { }`.
    plugin_development: bool,
    /// A content-filter call outside every recognized `repositories` body.
    unbound_filter: bool,
    /// Whether its `repositories` declarations list a public repository.
    listing: RepositoryListing,
    /// What `pluginManagement { repositories }` of a settings file restricts.
    plugin_restrictions: Vec<RepositoryContentRestriction>,
    /// The catalog accessors a settings file declares: a change re-reads the build scripts.
    catalog_names: Vec<String>,
}

/// The distinct `apply from:` targets of one script.
#[derive(Debug, Default, Hash)]
struct AppliedScripts {
    targets: Vec<AppliedScript>,
    /// Targets past [`MAX_APPLIED_SCRIPTS`] were dropped.
    truncated: bool,
}

impl AppliedScripts {
    fn push(&mut self, script: AppliedScript) {
        if self.targets.contains(&script) {
            return;
        }
        if self.targets.len() < MAX_APPLIED_SCRIPTS {
            self.targets.push(script);
        } else {
            self.truncated = true;
        }
    }
}

/// The target of an `apply from:`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum AppliedScript {
    Resolved {
        anchor: ScriptAnchor,
        path: PathBuf,
    },
    /// A path that names project properties as `${name}`, which are read when the script is
    /// followed (#2429).
    Templated {
        anchor: ScriptAnchor,
        template: String,
    },
    /// A remote URL (`https://...`, etc.), which cannot be read without a network fetch (#2550).
    Remote(RedactedUrl),
    /// A computed expression, which is not followed.
    Dynamic,
}

/// What a relative applied path is resolved against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum ScriptAnchor {
    ProjectDir,
    RootDir,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum BuildFileName {
    Literal(PathBuf),
    Dynamic,
}

/// Why some declaration may be unseen, so no dependency may be looked up publicly.
#[derive(Debug)]
enum GoverningGap {
    Unreadable(PathBuf),
    UnboundFilter(PathBuf),
    WalkBudget(PathBuf),
    ScriptBudget(PathBuf),
    CatalogSettingsSkipped(PathBuf),
    /// The scripts list repositories and none of them is public (#2531).
    PrivateOnlyRepositories(PathBuf),
    /// A remote `apply from:` script URL could not be read (#2550).
    RemoteAppliedScript {
        source: PathBuf,
        url: RedactedUrl,
    },
}

impl GoverningGap {
    fn path(&self) -> &Path {
        match self {
            Self::Unreadable(path)
            | Self::UnboundFilter(path)
            | Self::WalkBudget(path)
            | Self::ScriptBudget(path)
            | Self::CatalogSettingsSkipped(path)
            | Self::PrivateOnlyRepositories(path) => path,
            Self::RemoteAppliedScript { source, .. } => source,
        }
    }

    const fn reason(&self) -> &'static str {
        match self {
            Self::Unreadable(_) => UNREADABLE_WARNING,
            Self::UnboundFilter(_) => {
                "a content filter is not inside a readable repositories block"
            }
            Self::WalkBudget(_) => "build logic exceeds the scan budget",
            Self::ScriptBudget(_) => "applied scripts or repository filters exceed the budget",
            Self::CatalogSettingsSkipped(_) => {
                "settings files that may declare this catalog were not read"
            }
            Self::PrivateOnlyRepositories(_) => "the declared repositories include no public one",
            Self::RemoteAppliedScript { .. } => "a remote `apply from:` script was not fetched",
        }
    }
}

/// How a source file is read, from its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceKind {
    /// Groovy or Kotlin, whose repository declarations are parsed.
    Script(Dsl),
    /// Java, which is not parsed: any content-filter name counts as evidence.
    Java,
}

impl SourceKind {
    fn of(path: &Path) -> Option<Self> {
        match path.extension()?.to_str()? {
            "gradle" | "groovy" | "kts" | "kt" => Some(Self::Script(Dsl::of_script(path))),
            "java" => Some(Self::Java),
            _ => None,
        }
    }
}

/// What the `pluginManagement { }` blocks restrict: their content filters, and every plugin when
/// their repositories leave out the public ones, which Gradle then never asks.
fn plugin_management_restrictions(
    content: &str,
    masked: &MaskedSource,
    dsl: Dsl,
) -> Vec<RepositoryContentRestriction> {
    let structure = masked.view().structure;
    let mut listing = RepositoryListing::Absent;
    let mut restrictions = Vec::new();
    for body in find_blocks(structure, BlockKeyword::PluginManagement)
        .into_iter()
        .filter_map(|block| content.get(block.open + 1..block.close?))
    {
        // The block is read on its own, so that only its own declarations are seen.
        let masked = MaskedSource::new(body, dsl);
        let scan = scan_repositories(body, &masked, &[]);
        listing = listing.max(scan.listing);
        restrictions.extend(scan.restrictions);
        if scan.unbound_filter {
            restrictions.push(unreadable_restriction(&ClaimingRepository::Unresolved));
        }
    }
    if listing == RepositoryListing::PrivateOnly {
        restrictions.push(unreadable_restriction(&ClaimingRepository::Unresolved));
    }
    restrictions
}

/// What the `pluginManagement` repositories of the build owning `manifest` restrict; `own` is the
/// manifest's text when it is itself the settings file. For a version catalog, `declaring` finds
/// the builds that declare it, which may lie outside its ancestors.
pub(super) fn plugin_restrictions(
    manifest: &Path,
    own: Option<&str>,
    cache: &GradlePropertiesCache,
    declaring: Option<&SettingsCatalogCache>,
    remote_scripts: GradleRemoteScriptsSetting,
) -> Vec<RepositoryContentRestriction> {
    if let Some(content) = own {
        let dsl = Dsl::of_script(manifest);
        let masked = MaskedSource::new(content, dsl);
        let mut restrictions = plugin_management_restrictions(content, &masked, dsl);
        if let Some(dir) = manifest.parent() {
            restrictions.extend(applied_plugin_restrictions(
                dir,
                &applied_scripts(masked.view()),
                cache,
                remote_scripts,
            ));
        }
        return restrictions;
    }
    let mut roots: Vec<PathBuf> = manifest
        .parent()
        .and_then(|dir| fs_probe::config_ancestors(dir).find(|dir| has_settings_file(dir)))
        .map(Path::to_path_buf)
        .into_iter()
        .collect();
    if let Some(catalogs) = declaring {
        for dir in catalogs.declaring_settings(manifest, None).dirs {
            if !roots.contains(&dir) {
                roots.push(dir);
            }
        }
    }
    let mut restrictions = Vec::new();
    for settings in roots
        .iter()
        .flat_map(|root| GradleSettingsFile::ALL.map(|file| root.join(file.file_name())))
    {
        if !fs_probe::is_file(&settings) {
            continue;
        }
        match cache.governance(&settings, |content| parse_governance(&settings, content)) {
            Some(parsed) => {
                restrictions.extend(parsed.plugin_restrictions.iter().cloned());
                if let Some(dir) = settings.parent() {
                    restrictions.extend(applied_plugin_restrictions(
                        dir,
                        &parsed.applied,
                        cache,
                        remote_scripts,
                    ));
                }
            }
            None => restrictions.push(unreadable_restriction(&ClaimingRepository::Unresolved)),
        }
    }
    restrictions
}

/// What the `pluginManagement` blocks of the scripts a settings file applies, directly or
/// through each other, restrict (#2532). Gradle resolves their relative paths against the
/// settings directory. A script that cannot be read or lies past the apply bounds restricts
/// every plugin, so no plugin id reaches a public host on a guess.
fn applied_plugin_restrictions(
    settings_dir: &Path,
    applied: &AppliedScripts,
    cache: &GradlePropertiesCache,
    remote_scripts: GradleRemoteScriptsSetting,
) -> Vec<RepositoryContentRestriction> {
    let mut restrictions = Vec::new();
    let mut unresolved = applied.truncated;
    let mut seen = HashSet::new();
    let mut queue = VecDeque::new();
    let queue_targets = |queue: &mut VecDeque<(PathBuf, u8)>,
                         targets: &AppliedScripts,
                         depth,
                         unresolved: &mut bool| {
        for script in &targets.targets {
            match script {
                AppliedScript::Resolved { path, .. } => {
                    if let Some(path) = fs_probe::lexically_normalize(&settings_dir.join(path))
                        && fs_probe::is_file(&path)
                    {
                        queue.push_back((path, depth));
                    }
                }
                AppliedScript::Templated { template, .. } => {
                    match expand_template_from(Some(settings_dir), template, cache) {
                        ExpandedTemplate::Local(path) => {
                            if let Some(path) =
                                fs_probe::lexically_normalize(&settings_dir.join(path))
                                && fs_probe::is_file(&path)
                            {
                                queue.push_back((path, depth));
                            }
                        }
                        ExpandedTemplate::Remote(_) => {
                            if remote_scripts == GradleRemoteScriptsSetting::FailClosed {
                                *unresolved = true;
                            }
                        }
                        ExpandedTemplate::Unresolved => {}
                    }
                }
                AppliedScript::Remote(_) => {
                    if remote_scripts == GradleRemoteScriptsSetting::FailClosed {
                        *unresolved = true;
                    }
                }
                AppliedScript::Dynamic => {}
            }
        }
    };
    queue_targets(&mut queue, applied, 1, &mut unresolved);
    while let Some((path, depth)) = queue.pop_front() {
        if !seen.insert(path.clone()) {
            continue;
        }
        if depth > MAX_APPLY_DEPTH || seen.len() > MAX_APPLIED_SCRIPTS {
            unresolved = true;
            continue;
        }
        let Some(parsed) = cache.governance(&path, |content| parse_governance(&path, content))
        else {
            unresolved = true;
            continue;
        };
        restrictions.extend(parsed.plugin_restrictions.iter().cloned());
        unresolved |= parsed.applied.truncated;
        queue_targets(&mut queue, &parsed.applied, depth + 1, &mut unresolved);
    }
    if unresolved {
        restrictions.push(unreadable_restriction(&ClaimingRepository::Unresolved));
    }
    restrictions
}

/// Reads one governing file.
fn parse_governance(path: &Path, content: &str) -> ScriptGovernance {
    let dsl = match SourceKind::of(path) {
        Some(SourceKind::Java) => {
            let masked = MaskedSource::new(content, Dsl::Groovy);
            return ScriptGovernance {
                unbound_filter: filter_names(masked.view().structure).next().is_some(),
                ..ScriptGovernance::default()
            };
        }
        Some(SourceKind::Script(dsl)) => dsl,
        None => Dsl::of_script(path),
    };
    let masked = MaskedSource::new(content, dsl);
    let scan = scan_repositories(content, &masked, skipped_blocks());
    warn_unevaluated(&scan.restrictions);
    let listing = scan.library_listing;
    let view = masked.view();
    let is_settings = is_settings_file(path);
    ScriptGovernance {
        restrictions: scan.restrictions,
        plugin_restrictions: plugin_management_restrictions(content, &masked, dsl),
        catalog_names: if is_settings {
            let declared = crate::parser::settings::declared_catalog_files(content, dsl);
            declared
                .names()
                .iter()
                .map(String::as_str)
                .chain(declared.default_name())
                .map(str::to_owned)
                .collect()
        } else {
            Vec::new()
        },
        applied: applied_scripts(view),
        build_file_name: is_settings.then(|| build_file_name(view)).flatten(),
        plugin_builds: if is_settings {
            plugin_builds(view)
        } else {
            Vec::new()
        },
        included_builds: if is_settings {
            included_builds(view)
        } else {
            Vec::new()
        },
        projects: if is_settings {
            settings_projects(view)
        } else {
            SettingsProjects::default()
        },
        plugin_development: !is_settings && declares_plugin_development(view),
        unbound_filter: scan.unbound_filter,
        listing,
    }
}

/// The scripts applied by `apply from:`, `apply(from = ...)` or `apply { from(...) }`.
fn applied_scripts(source: Masked<'_>) -> AppliedScripts {
    let mut applied = AppliedScripts::default();
    let locals = ScriptLocals::new(source);
    // Matches inside a block already read are skipped, so nesting costs one pass.
    let mut resume = 0;
    for end in word_ends(source.structure, "apply") {
        if end < resume {
            continue;
        }
        let rest = source.code.get(end..).unwrap_or_default().trim_start();
        if rest.starts_with('{') {
            if !applies_to_a_project(source.structure, end - "apply".len()) {
                continue;
            }
            let open = source.code.len() - rest.len();
            let close = find_matching_brace(source.structure, open);
            let block = source.slice(open..close.unwrap_or(source.structure.len()));
            for from in word_ends(block.structure, "from") {
                let value = block.code.get(from..).unwrap_or_default().trim_start();
                // `from(x)`, `from x`, and a nested `apply from: x`.
                let value = value
                    .strip_prefix(['(', ':', '='])
                    .unwrap_or(value)
                    .trim_start();
                applied.push(applied_target(value, &locals));
            }
            let Some(close) = close else {
                break;
            };
            resume = close + 1;
            continue;
        }
        let rest = rest.strip_prefix('(').unwrap_or(rest).trim_start();
        let Some(rest) = rest.strip_prefix("from") else {
            continue;
        };
        let Some(value) = rest.trim_start().strip_prefix([':', '=']) else {
            continue;
        };
        applied.push(applied_target(value.trim_start(), &locals));
    }
    applied
}

/// Whether the `apply` at `at` is called on a project: bare, `project.` or `rootProject.`.
/// Any other receiver is Kotlin's scope function, whose `from` is not a script.
fn applies_to_a_project(structure: &str, at: usize) -> bool {
    let before = structure.get(..at).unwrap_or_default().trim_end();
    let Some(receiver) = before.strip_suffix('.') else {
        return true;
    };
    let receiver = receiver.trim_end();
    ["project", "rootProject"].iter().any(|name| {
        receiver.strip_suffix(name).is_some_and(|head| {
            !head
                .bytes()
                .next_back()
                .is_some_and(|b| b == b'.' || is_name_byte(b))
        })
    })
}

/// Reads the value of `from`.
fn applied_target(value: &str, locals: &ScriptLocals<'_>) -> AppliedScript {
    for (call, anchor) in [
        ("rootProject.file", ScriptAnchor::RootDir),
        ("project.file", ScriptAnchor::ProjectDir),
        ("file", ScriptAnchor::ProjectDir),
    ] {
        if let Some(argument) = value
            .strip_prefix(call)
            .and_then(|rest| rest.trim_start().strip_prefix('('))
        {
            return literal_target(argument.trim_start(), anchor, locals);
        }
    }
    literal_target(value, ScriptAnchor::ProjectDir, locals)
}

/// The string literal at the start of `value`, when nothing is concatenated to it.
pub(super) fn leading_literal(value: &str) -> Option<&str> {
    let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let (text, rest) = value.get(1..)?.split_once(quote)?;
    (!rest.trim_start().starts_with('+') && !text.contains('\n')).then_some(text)
}

/// The path after a leading `$rootDir/`-like interpolation, braced or not.
pub(super) fn directory_prefix(text: &str) -> Option<(&str, ScriptAnchor)> {
    let reference = text.strip_prefix('$')?;
    [
        ("rootDir", ScriptAnchor::RootDir),
        ("project.rootDir", ScriptAnchor::RootDir),
        ("rootProject.rootDir", ScriptAnchor::RootDir),
        ("rootProject.projectDir", ScriptAnchor::RootDir),
        ("settingsDir", ScriptAnchor::RootDir),
        ("settings.settingsDir", ScriptAnchor::RootDir),
        ("projectDir", ScriptAnchor::ProjectDir),
        ("project.projectDir", ScriptAnchor::ProjectDir),
    ]
    .into_iter()
    .find_map(|(name, anchor)| {
        let rest = match reference.strip_prefix('{') {
            Some(braced) => braced.strip_prefix(name)?.strip_prefix('}')?,
            None => reference.strip_prefix(name)?,
        };
        Some((rest.strip_prefix('/')?, anchor))
    })
}

/// What a script says about a variable name.
enum LocalVariable<'a> {
    Value(&'a str),
    /// Assigned two different values.
    Ambiguous,
    /// Not declared by the script: a project property, if anything.
    Undeclared,
}

/// The string variables a script declares, read on first use (#2429).
struct ScriptLocals<'a> {
    source: Masked<'a>,
    variables: OnceCell<HashMap<&'a str, Option<&'a str>>>,
}

impl<'a> ScriptLocals<'a> {
    const fn new(source: Masked<'a>) -> Self {
        Self {
            source,
            variables: OnceCell::new(),
        }
    }

    fn get(&self, name: &str) -> LocalVariable<'a> {
        match self
            .variables
            .get_or_init(|| local_variables(self.source))
            .get(name)
        {
            Some(Some(value)) => LocalVariable::Value(value),
            Some(None) => LocalVariable::Ambiguous,
            None => LocalVariable::Undeclared,
        }
    }

    /// `text` with the variables the script declares replaced; the others stay as `${name}`
    /// for the project properties. `None` when a variable is ambiguous or the result too long.
    fn substitute(&self, text: &str) -> Option<String> {
        let mut resolved = String::new();
        let mut copied = 0;
        for captures in RE_NAME_VARIABLE.captures_iter(text) {
            let whole = captures.get(0)?;
            let name = captures.get(1).or_else(|| captures.get(2))?.as_str();
            resolved.push_str(text.get(copied..whole.start())?);
            match self.get(name) {
                LocalVariable::Value(value) => resolved.push_str(value),
                LocalVariable::Ambiguous => return None,
                LocalVariable::Undeclared => {
                    resolved.push_str("${");
                    resolved.push_str(name);
                    resolved.push('}');
                }
            }
            copied = whole.end();
            if resolved.len() > MAX_INTERPOLATED_VALUE_BYTES {
                return None;
            }
        }
        resolved.push_str(text.get(copied..)?);
        Some(resolved)
    }
}

/// The variable name `value` starts with, when it is the whole expression: a path such as
/// `common` in `apply from: common`, not `scripts.repos` or `common + 'x'`.
fn leading_identifier(value: &str) -> Option<&str> {
    let length = value.bytes().take_while(|b| is_name_byte(*b)).count();
    let (name, rest) = value.split_at_checked(length)?;
    let first = name.bytes().next()?;
    let ends = rest
        .trim_start_matches([' ', '\t'])
        .chars()
        .next()
        .is_none_or(|next| matches!(next, ')' | ';' | '\n' | '\r' | ','));
    (!first.is_ascii_digit() && ends).then_some(name)
}

fn literal_target(value: &str, anchor: ScriptAnchor, locals: &ScriptLocals<'_>) -> AppliedScript {
    if let Some(name) = leading_identifier(value) {
        return match locals.get(name) {
            LocalVariable::Value(text) => applied_path(text, anchor),
            LocalVariable::Ambiguous => AppliedScript::Dynamic,
            LocalVariable::Undeclared => AppliedScript::Templated {
                anchor,
                template: format!("${{{name}}}"),
            },
        };
    }
    let Some(text) = leading_literal(value) else {
        return AppliedScript::Dynamic;
    };
    let (text, anchor) = directory_prefix(text).unwrap_or((text, anchor));
    locals
        .substitute(text)
        .map_or(AppliedScript::Dynamic, |text| applied_path(&text, anchor))
}

/// A path as written, where `$name` references that remain name project properties.
fn applied_path(text: &str, anchor: ScriptAnchor) -> AppliedScript {
    let (text, anchor) = directory_prefix(text).unwrap_or((text, anchor));
    if text.is_empty() {
        AppliedScript::Dynamic
    } else if text.contains("://") {
        AppliedScript::Remote(RedactedUrl::new(text))
    } else if text.contains('$') {
        AppliedScript::Templated {
            anchor,
            template: text.to_owned(),
        }
    } else {
        AppliedScript::Resolved {
            anchor,
            path: PathBuf::from(text),
        }
    }
}

fn build_file_name(source: Masked<'_>) -> Option<BuildFileName> {
    word_ends(source.structure, "rootProject.buildFileName")
        .filter_map(|end| {
            let rest = source.code.get(end..)?.trim_start().strip_prefix('=')?;
            Some(
                leading_literal(rest.trim_start())
                    .filter(|name| !name.is_empty() && !name.contains('$'))
                    .map_or(BuildFileName::Dynamic, |name| {
                        BuildFileName::Literal(PathBuf::from(name))
                    }),
            )
        })
        .last()
}

/// The literal `includeBuild` paths of `pluginManagement`, at most one past the cap.
fn plugin_builds(source: Masked<'_>) -> Vec<PathBuf> {
    let mut builds = Vec::new();
    for block in find_blocks(source.structure, BlockKeyword::PluginManagement) {
        let body = block.open..block.close.unwrap_or(source.structure.len());
        let body = source.slice(body);
        for end in word_ends(body.structure, "includeBuild") {
            push_include_build(body, end, &mut builds);
            if builds.len() > MAX_PLUGIN_BUILDS {
                return builds;
            }
        }
    }
    builds
}

/// The literal `includeBuild` paths outside every `pluginManagement` block, at most one past the
/// cap (#2430).
fn included_builds(source: Masked<'_>) -> Vec<PathBuf> {
    let managed: Vec<_> = find_blocks(source.structure, BlockKeyword::PluginManagement)
        .into_iter()
        .map(|block| {
            (
                block.keyword_start,
                block.close.unwrap_or(source.structure.len()),
            )
        })
        .collect();
    let mut builds = Vec::new();
    for end in word_ends(source.structure, "includeBuild") {
        if enclosing_span(&managed, end).is_some() {
            continue;
        }
        push_include_build(source, end, &mut builds);
        if builds.len() > MAX_PLUGIN_BUILDS {
            break;
        }
    }
    builds
}

fn push_include_build(source: Masked<'_>, after_name: usize, builds: &mut Vec<PathBuf>) {
    let path = literal_arguments(source.code, after_name)
        .and_then(|spans| source.code.get(spans.first()?.clone()))
        .filter(|path| !path.is_empty() && !path.contains('$'));
    builds.extend(path.map(PathBuf::from));
}

/// Plugin ids that make a build a plugin build.
const PLUGIN_DEVELOPMENT_PLUGINS: [&str; 3] =
    ["java-gradle-plugin", "kotlin-dsl", "groovy-gradle-plugin"];

/// Whether a build script applies a Gradle plugin development plugin, in any spelling of its
/// id, or declares `gradlePlugin { }`.
fn declares_plugin_development(source: Masked<'_>) -> bool {
    PLUGIN_DEVELOPMENT_PLUGINS
        .iter()
        .any(|id| source.code.contains(id))
        || word_ends(source.structure, "gradlePlugin").any(|end| {
            source
                .structure
                .get(end..)
                .is_some_and(|rest| rest.trim_start().starts_with('{'))
        })
}

/// The source files of one build-logic build, valid while every visited directory and the
/// settings file read are unchanged.
#[derive(Debug)]
pub(crate) struct BuildLogicListing {
    directories: Vec<(PathBuf, Option<SystemTime>)>,
    sources: Vec<PathBuf>,
    /// The builds its settings file includes, to be walked as build logic too.
    nested_builds: Vec<PathBuf>,
    gap: Option<ListingGap>,
}

/// Which directories of a build-logic build are searched for sources.
#[derive(Debug)]
enum WalkPlan {
    /// Every `src/main` anywhere below the root: the layout of the build is unknown.
    Everywhere,
    /// Only the `src/main` of these project directories (#2436).
    Projects(Vec<PathBuf>),
}

/// What a walked directory is searched for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Zone {
    /// Outside `src/main`, looking for `src`.
    Anywhere,
    /// Inside `src/main`, where every source counts.
    Main,
    /// On the way to a project directory, whose `src` is the only thing entered.
    TowardProjects,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ListingGap {
    Unreadable,
    Budget,
    /// A symlink where sources can be, which is not followed.
    Symlink(PathBuf),
}

impl ListingGap {
    /// The gap a walk ends with: an unreadable directory outranks a symlink, which outranks a
    /// budget, so a gap that must not be cached as current is never masked.
    fn of(gaps: fs_probe::WalkGaps) -> Option<Self> {
        use fs_probe::WalkGap;
        gaps.into_gaps()
            .into_iter()
            .map(|gap| match gap {
                WalkGap::Unreadable { .. } => Self::Unreadable,
                WalkGap::Symlink { path } => Self::Symlink(path),
                WalkGap::Truncated { .. } | WalkGap::Budget { .. } => Self::Budget,
            })
            .min_by_key(|gap| match gap {
                Self::Unreadable => 0,
                Self::Symlink(_) => 1,
                Self::Budget => 2,
            })
    }
}

/// What the settings file of a build-logic build says about where its sources are.
struct BuildLayout {
    plan: WalkPlan,
    nested_builds: Vec<PathBuf>,
    /// More nested builds than [`MAX_PLUGIN_BUILDS`].
    overflowed: bool,
    /// The settings file read, to notice its change.
    settings: Option<PathBuf>,
}

impl BuildLayout {
    /// A build without a settings file has only its root project (#2436); a settings file that
    /// cannot be read or whose projects are computed leaves the layout unknown.
    fn of(root: &Path, cache: &GradlePropertiesCache) -> Self {
        let settings = GradleSettingsFile::ALL
            .map(|file| root.join(file.file_name()))
            .into_iter()
            .find(|path| fs_probe::is_file(path));
        let Some(settings) = settings else {
            return Self {
                plan: WalkPlan::Projects(vec![root.to_path_buf()]),
                nested_builds: Vec::new(),
                overflowed: false,
                settings: None,
            };
        };
        let Some(parsed) =
            cache.governance(&settings, |content| parse_governance(&settings, content))
        else {
            return Self {
                plan: WalkPlan::Everywhere,
                nested_builds: Vec::new(),
                overflowed: false,
                settings: Some(settings),
            };
        };
        let nested: Vec<PathBuf> = parsed
            .plugin_builds
            .iter()
            .chain(&parsed.included_builds)
            .filter_map(|path| fs_probe::lexically_normalize(&root.join(path)))
            .collect();
        let overflowed = nested.len() > MAX_PLUGIN_BUILDS;
        Self {
            plan: parsed
                .projects
                .project_dirs(root)
                .map_or(WalkPlan::Everywhere, WalkPlan::Projects),
            nested_builds: nested.into_iter().take(MAX_PLUGIN_BUILDS).collect(),
            overflowed,
            settings: Some(settings),
        }
    }
}

impl BuildLogicListing {
    /// Placeholder listing for an absent `buildSrc` / `build-logic` root whose directory may
    /// be created later (#2551, #2552). `is_current()` returns `false` because `mtime` is
    /// `None`, so a real directory created later triggers a full `walk`.
    pub(crate) fn absent(root: &Path) -> Self {
        Self {
            directories: vec![(root.to_path_buf(), None)],
            sources: Vec::new(),
            nested_builds: Vec::new(),
            gap: None,
        }
    }

    pub(crate) fn is_current(&self) -> bool {
        !matches!(self.gap, Some(ListingGap::Unreadable))
            && self
                .directories
                .iter()
                .all(|(dir, mtime)| mtime.is_some() && modified(dir) == *mtime)
    }

    /// Lists the sources under the `src/main` of every project of the build at `root`, or under
    /// every `src/main` when its projects are unknown. Symlinks and hidden directories are never
    /// followed; outside `src/main`, build outputs and the other source sets are skipped.
    pub(crate) fn walk(root: &Path, cache: &GradlePropertiesCache) -> Self {
        let layout = BuildLayout::of(root, cache);
        let mut listing = Self {
            directories: layout
                .settings
                .iter()
                .filter_map(|path| Some((path.clone(), Some(modified(path)?))))
                .collect(),
            sources: Vec::new(),
            nested_builds: layout.nested_builds,
            gap: None,
        };
        let limits = fs_probe::WalkLimits {
            max_directories: MAX_WALK_DIRECTORIES,
            max_entries_per_directory: MAX_WALK_ENTRIES,
        };
        let (zone, targets) = match layout.plan {
            WalkPlan::Everywhere => (Zone::Anywhere, Vec::new()),
            WalkPlan::Projects(targets) => (Zone::TowardProjects, targets),
        };
        let mut walk = fs_probe::BoundedWalk::new(
            root.to_path_buf(),
            zone,
            limits,
            fs_probe::SymlinkPolicy::PassThrough,
        );
        for outside in targets.iter().filter(|dir| !dir.starts_with(root)) {
            walk.descend(outside.clone(), Zone::TowardProjects);
        }
        let mut entries_left = MAX_WALK_ENTRIES;
        'walk: while let Some(visit) = walk.next_directory() {
            let (dir, zone) = (visit.dir, visit.state);
            listing.directories.push((dir.clone(), modified(&dir)));
            if zone == Zone::TowardProjects {
                toward_projects(&mut walk, &dir, visit.entries, &targets);
                continue;
            }
            let in_main = zone == Zone::Main;
            let in_src = !in_main && dir.file_name().is_some_and(|name| name == "src");
            for entry in visit.entries {
                let kind = entry.kind;
                let name = entry.name.to_string_lossy();
                let pruned = fs_probe::is_pruned_directory_name(&entry.name);
                let hidden = fs_probe::is_hidden_name(&entry.name);
                // A link that may hold sources: under `src/main`, on the way to it, or to any
                // other directory the walk would enter.
                if kind == EntryKind::Symlink {
                    if !hidden
                        && (in_main
                            || name == "src"
                            || (in_src && name == "main")
                            || (!in_src
                                && !pruned
                                && fs_probe::metadata(&entry.path).is_ok_and(|m| m.is_dir())))
                    {
                        walk.record_symlink(&entry.path);
                    }
                    continue;
                }
                let skipped = kind == EntryKind::Directory
                    && (hidden || (in_src && name != "main") || (!in_main && pruned));
                if skipped {
                    continue;
                }
                let Some(left) = entries_left.checked_sub(1) else {
                    walk.record_budget(&dir);
                    break 'walk;
                };
                entries_left = left;
                if kind == EntryKind::Directory {
                    let next = if in_main || in_src {
                        Zone::Main
                    } else {
                        Zone::Anywhere
                    };
                    walk.descend(entry.path, next);
                } else if in_main
                    && kind == EntryKind::File
                    && SourceKind::of(&entry.path).is_some()
                {
                    if listing.sources.len() >= MAX_BUILD_LOGIC_SOURCES {
                        walk.record_budget(&dir);
                        break 'walk;
                    }
                    listing.sources.push(entry.path);
                }
            }
        }
        listing.gap = ListingGap::of(walk.finish());
        if layout.overflowed && listing.gap.is_none() {
            listing.gap = Some(ListingGap::Budget);
        }
        listing.sources.sort_unstable();
        listing
    }
}

/// Queues what leads from `dir` to a project directory, and the `src` of `dir` when it is one;
/// a link on that way is a gap, as it cannot be followed.
fn toward_projects(
    walk: &mut fs_probe::BoundedWalk<Zone>,
    dir: &Path,
    entries: Vec<fs_probe::ListedEntry>,
    targets: &[PathBuf],
) {
    let is_project = targets.iter().any(|target| target == dir);
    for entry in entries {
        let is_src = is_project && entry.name == "src";
        let leads_on = targets.iter().any(|target| target.starts_with(&entry.path));
        if !is_src && !leads_on {
            continue;
        }
        match entry.kind {
            EntryKind::Symlink => walk.record_symlink(&entry.path),
            EntryKind::Directory => {
                if is_src {
                    walk.descend(entry.path.clone(), Zone::Anywhere);
                }
                if leads_on {
                    walk.descend(entry.path, Zone::TowardProjects);
                }
            }
            _ => {}
        }
    }
}

/// A script still to be read, with the project directory its relative paths start from.
struct Pending {
    path: PathBuf,
    project_dir: PathBuf,
    depth: u8,
}

/// The restrictions gathered for one manifest.
enum ExpandedTemplate {
    Local(PathBuf),
    Remote(RedactedUrl),
    Unresolved,
}

fn expand_template_from(
    dir: Option<&Path>,
    template: &str,
    cache: &GradlePropertiesCache,
) -> ExpandedTemplate {
    let Some(dir) = dir else {
        return ExpandedTemplate::Unresolved;
    };
    let properties = load_gradle_properties(dir, cache);
    let Some(text) = substitute_variables(template, |name| {
        properties.get(name).map(PropertyValue::as_str)
    }) else {
        return ExpandedTemplate::Unresolved;
    };
    if text.is_empty() {
        ExpandedTemplate::Unresolved
    } else if text.contains("://")
        && (!text.contains('$')
            || text
                .split("://")
                .next()
                .is_some_and(|scheme| !scheme.is_empty() && !scheme.contains('$')))
    {
        ExpandedTemplate::Remote(RedactedUrl::new(&text))
    } else if text.contains('$') {
        ExpandedTemplate::Unresolved
    } else {
        ExpandedTemplate::Local(PathBuf::from(text))
    }
}

struct Collector<'a> {
    manifest: &'a Path,
    cache: &'a GradlePropertiesCache,
    catalogs: &'a SettingsCatalogCache,
    remote_scripts: GradleRemoteScriptsSetting,
    restrictions: Vec<RepositoryContentRestriction>,
    visited: HashSet<PathBuf>,
    applied: usize,
    sources: usize,
    /// Build-logic builds entered, nested ones included.
    builds: usize,
    bytes: u64,
    failed_closed: bool,
    /// Restrictions that govern libraries only, not the plugins `pluginManagement` resolves.
    library_only: Vec<RepositoryContentRestriction>,
    /// The most public listing of the scripts taken so far.
    listing: RepositoryListing,
    /// Dynamic file/subtree watches discovered while collecting governing inputs (#2551, #2552).
    dynamic_watches: Vec<DynamicWatch>,
}

impl<'a> Collector<'a> {
    fn new(
        manifest: &'a Path,
        cache: &'a GradlePropertiesCache,
        catalogs: &'a SettingsCatalogCache,
        listing: RepositoryListing,
        remote_scripts: GradleRemoteScriptsSetting,
    ) -> Self {
        Self {
            manifest,
            cache,
            catalogs,
            remote_scripts,
            restrictions: Vec::new(),
            visited: HashSet::new(),
            applied: 0,
            sources: 0,
            builds: 0,
            bytes: 0,
            failed_closed: false,
            library_only: Vec::new(),
            listing,
            dynamic_watches: Vec::new(),
        }
    }

    fn watch_exact(&mut self, path: PathBuf) {
        if self.dynamic_watches.len() >= MAX_DYNAMIC_WATCHES_PER_PARSE {
            return;
        }
        let path = fs_probe::lexically_normalize(&path).unwrap_or(path);
        if path == self.manifest {
            return;
        }
        self.dynamic_watches.push(DynamicWatch::new(
            path,
            DynamicWatchScope::ExactFile,
            WatchedConfigEffect::ChangesRouting,
        ));
    }

    fn watch_subtree(&mut self, path: PathBuf) {
        if self.dynamic_watches.len() >= MAX_DYNAMIC_WATCHES_PER_PARSE {
            return;
        }
        let path = fs_probe::lexically_normalize(&path).unwrap_or(path);
        self.dynamic_watches.push(DynamicWatch::new(
            path,
            DynamicWatchScope::Subtree,
            WatchedConfigEffect::ChangesRouting,
        ));
    }

    /// Warns once about something not followed, which alone is no reason to fail closed.
    fn note(&self, path: &Path, what: &'static str) {
        if self.cache.first_warning(path, what) {
            tracing::warn!(path = %path.display(), "{what}");
        }
    }

    fn warn_gap(&self, gap: &GoverningGap) {
        if self.cache.first_warning(gap.path(), gap.reason()) {
            match gap {
                GoverningGap::RemoteAppliedScript { source, url } => {
                    tracing::warn!(
                        path = %source.display(),
                        url = %url,
                        "{}; no dependency is looked up publicly",
                        gap.reason()
                    );
                }
                _ => {
                    tracing::warn!(
                        path = %gap.path().display(),
                        "{}; no dependency is looked up publicly",
                        gap.reason()
                    );
                }
            }
        }
    }

    fn handle_remote_script(&mut self, source: &Path, url: RedactedUrl) {
        let gap = GoverningGap::RemoteAppliedScript {
            source: source.to_path_buf(),
            url,
        };
        match self.remote_scripts {
            GradleRemoteScriptsSetting::FailClosed => self.gap(&gap),
            GradleRemoteScriptsSetting::IgnoreUnfetched => self.note(source, gap.reason()),
        }
    }

    fn gap(&mut self, gap: &GoverningGap) {
        self.warn_gap(gap);
        if !self.failed_closed {
            self.failed_closed = true;
            self.restrictions
                .push(unreadable_restriction(&ClaimingRepository::Unresolved));
        }
    }

    fn add(&mut self, path: &Path, restrictions: &[RepositoryContentRestriction]) {
        let room = MAX_GOVERNING_RESTRICTIONS.saturating_sub(self.restrictions.len());
        self.restrictions
            .extend(restrictions.iter().take(room).cloned());
        if restrictions.len() > room {
            self.gap(&GoverningGap::ScriptBudget(path.to_path_buf()));
        }
    }

    /// Counts `path` against the byte budget, from its size so that cold and warm parses
    /// agree; `false` when it must not be read.
    fn charge(&mut self, path: &Path, limit: u64) -> bool {
        // Once spent, the gap is already recorded and reported.
        if self.bytes > MAX_GOVERNING_BYTES {
            return false;
        }
        let length = fs_probe::metadata(path).map_or(0, |metadata| metadata.len());
        if length > limit {
            self.cache.replace_seen(path, SeenFilters::Unreadable);
            self.gap(&GoverningGap::Unreadable(path.to_path_buf()));
            return false;
        }
        self.bytes = self.bytes.saturating_add(length);
        let within = self.bytes <= MAX_GOVERNING_BYTES;
        if !within {
            self.gap(&GoverningGap::ScriptBudget(path.to_path_buf()));
        }
        within
    }

    /// Takes the declarations of the governing file at `path`.
    fn take(&mut self, path: &Path, parsed: &ScriptGovernance) {
        self.listing = self.listing.max(parsed.listing);
        self.add(path, &parsed.restrictions);
        if parsed.unbound_filter {
            self.gap(&GoverningGap::UnboundFilter(path.to_path_buf()));
        }
    }

    fn load(&mut self, path: &Path) -> Option<std::sync::Arc<ScriptGovernance>> {
        let parsed = self
            .cache
            .governance(path, |content| parse_governance(path, content));
        if parsed.is_none() {
            // Seen as unreadable, so that a later fix counts as a change.
            self.cache.replace_seen(path, SeenFilters::Unreadable);
            self.gap(&GoverningGap::Unreadable(path.to_path_buf()));
        }
        parsed
    }

    /// Reads the script at `path` and everything it applies. The manifest's own declarations are
    /// read from its text, not from here.
    fn script(&mut self, path: PathBuf, project_dir: &Path, root: &Path) {
        if path == self.manifest || !fs_probe::is_file(&path) {
            return;
        }
        if !self.visited.insert(path.clone()) || !self.charge(&path, u64::MAX) {
            return;
        }
        let Some(parsed) = self.load(&path) else {
            return;
        };
        self.cache.record_seen(&path, SeenFilters::of(&*parsed));
        self.take(&path, &parsed);
        self.follow(&path, &parsed.applied, project_dir, root);
    }

    /// Reads, breadth first, the scripts `applied` by the script at `from`.
    fn follow(&mut self, from: &Path, applied: &AppliedScripts, project_dir: &Path, root: &Path) {
        let mut pending = VecDeque::new();
        self.enqueue(&mut pending, from, applied, project_dir, root, 1);
        while let Some(Pending {
            path,
            project_dir,
            depth,
        }) = pending.pop_front()
        {
            if path == self.manifest || !self.visited.insert(path.clone()) {
                continue;
            }
            if depth > MAX_APPLY_DEPTH || self.applied >= MAX_APPLIED_SCRIPTS {
                self.gap(&GoverningGap::ScriptBudget(path));
                continue;
            }
            self.applied += 1;
            if !self.charge(&path, MAX_GOVERNING_FILE_BYTES) {
                continue;
            }
            let Some(parsed) = self.load(&path) else {
                continue;
            };
            self.cache.record_seen(&path, SeenFilters::of(&*parsed));
            self.take(&path, &parsed);
            self.enqueue(
                &mut pending,
                &path,
                &parsed.applied,
                &project_dir,
                root,
                depth + 1,
            );
        }
    }

    /// The path `template` names once its `${name}` references are read from the
    /// `gradle.properties` files above the manifest (#2429); distinguishes local paths, remote
    /// URLs (#2550), and unresolved templates.
    // ASSUMPTION: the properties of the manifest's directory stand for those of every script
    // that applies the path; a property set only in another project's file is not seen.
    fn expand_template(&self, template: &str) -> ExpandedTemplate {
        expand_template_from(self.manifest.parent(), template, self.cache)
    }

    /// A relative path is tried against both the declaring script's project and the manifest's,
    /// covering `subprojects { apply from: 'x' }`; every existing candidate is read.
    fn enqueue(
        &mut self,
        pending: &mut VecDeque<Pending>,
        from: &Path,
        applied: &AppliedScripts,
        project_dir: &Path,
        root: &Path,
        depth: u8,
    ) {
        if applied.truncated {
            self.gap(&GoverningGap::ScriptBudget(from.to_path_buf()));
        }
        for script in &applied.targets {
            let (anchor, path) = match script {
                AppliedScript::Resolved { anchor, path } => (*anchor, path.clone()),
                AppliedScript::Templated { anchor, template } => {
                    match self.expand_template(template) {
                        ExpandedTemplate::Local(path) => (*anchor, path),
                        ExpandedTemplate::Remote(url) => {
                            self.handle_remote_script(from, url);
                            continue;
                        }
                        ExpandedTemplate::Unresolved => {
                            self.note(
                                from,
                                "`apply from:` names a project property that is not defined; the script is not followed",
                            );
                            continue;
                        }
                    }
                }
                AppliedScript::Remote(url) => {
                    self.handle_remote_script(from, url.clone());
                    continue;
                }
                AppliedScript::Dynamic => {
                    self.note(from, "`apply from:` with a computed path is not followed");
                    continue;
                }
            };
            let bases = match anchor {
                ScriptAnchor::RootDir => [Some(root), None],
                ScriptAnchor::ProjectDir => [Some(project_dir), self.manifest.parent()],
            };
            let mut watched_primary = false;
            for base in bases.into_iter().flatten() {
                if let Some(path) = fs_probe::lexically_normalize(&base.join(&path)) {
                    if fs_probe::is_file(&path) {
                        self.watch_exact(path.clone());
                        pending.push_back(Pending {
                            path,
                            project_dir: base.to_path_buf(),
                            depth,
                        });
                        watched_primary = true;
                    } else if !watched_primary {
                        self.watch_exact(path);
                        watched_primary = true;
                    }
                }
            }
        }
    }

    /// Everything governing the build rooted at `root`, for a manifest in `project_dir`.
    fn build(&mut self, root: &Path, project_dir: &Path) {
        let mut root_scripts: Option<PathBuf> = None;
        let mut plugin_builds = vec![root.join("buildSrc")];
        let mut logical_parents: Vec<PathBuf> = Vec::new();
        for settings in GradleSettingsFile::ALL.map(|file| root.join(file.file_name())) {
            self.script(settings.clone(), root, root);
            if !fs_probe::is_file(&settings) {
                continue;
            }
            for catalog in self.catalogs.declared_by(&settings) {
                self.watch_exact(catalog);
            }
            let Some(parsed) = self
                .cache
                .governance(&settings, |content| parse_governance(&settings, content))
            else {
                continue;
            };
            match &parsed.build_file_name {
                Some(BuildFileName::Literal(name)) => {
                    root_scripts = fs_probe::lexically_normalize(&root.join(name));
                    if let Some(script) = &root_scripts {
                        self.watch_exact(script.clone());
                    }
                }
                Some(BuildFileName::Dynamic) => {
                    self.note(&settings, "a computed root build file name is not followed");
                }
                None => {}
            }
            if parsed.plugin_builds.len() > MAX_PLUGIN_BUILDS
                || parsed.included_builds.len() > MAX_PLUGIN_BUILDS
            {
                self.gap(&GoverningGap::WalkBudget(settings));
            }
            plugin_builds.extend(
                parsed
                    .plugin_builds
                    .iter()
                    .take(MAX_PLUGIN_BUILDS)
                    .filter_map(|path| fs_probe::lexically_normalize(&root.join(path))),
            );
            for build in parsed
                .included_builds
                .iter()
                .take(MAX_PLUGIN_BUILDS)
                .filter_map(|path| fs_probe::lexically_normalize(&root.join(path)))
            {
                if self.is_plugin_build(&build) {
                    plugin_builds.push(build);
                }
            }
            logical_parents.extend(parsed.projects.logical_parent_dirs(root, project_dir));
        }

        // ASSUMPTION: every filter of a root or parent build script is applied, not only the
        // `allprojects`/`subprojects` ones: over-claiming never leaks a private coordinate.
        match root_scripts {
            Some(script) => self.script(script, root, root),
            None => {
                for name in GradleBuildFile::ALL.map(GradleBuildFile::file_name) {
                    self.script(root.join(name), root, root);
                }
            }
        }
        if project_dir.starts_with(root) {
            for parent in fs_probe::config_ancestors(project_dir)
                .skip(1)
                .take_while(|dir| *dir != root && dir.starts_with(root))
            {
                for name in GradleBuildFile::ALL.map(GradleBuildFile::file_name) {
                    self.script(parent.join(name), parent, root);
                }
            }
        }
        // Projects relocated with `projectDir` are also governed by their logical parents (#2431).
        for parent in logical_parents {
            for name in GradleBuildFile::ALL.map(GradleBuildFile::file_name) {
                self.script(parent.join(name), &parent, root);
            }
        }
        for build in plugin_builds {
            self.watch_subtree(build.clone());
            self.build_logic(&build);
        }
    }

    /// Whether the build at `build`, added by a top-level `includeBuild`, develops Gradle
    /// plugins: its root script or the script of a project its settings include applies a plugin
    /// development plugin (#2430). Other composite builds are libraries, whose walk could only
    /// exhaust the budget. An unreadable script counts as no evidence and is noted.
    fn is_plugin_build(&mut self, build: &Path) -> bool {
        if !fs_probe::metadata(build).is_ok_and(|m| m.is_dir()) {
            return false;
        }
        let dirs = match BuildLayout::of(build, self.cache).plan {
            WalkPlan::Projects(dirs) => dirs,
            // Its project scripts cannot be listed, so no evidence rules it out: the build is
            // walked, which is bounded and fails closed on its own budget.
            WalkPlan::Everywhere => return true,
        };
        for script in dirs
            .iter()
            .take(MAX_CHECKED_PROJECTS)
            .flat_map(|dir| GradleBuildFile::ALL.map(|file| dir.join(file.file_name())))
            .filter(|script| fs_probe::is_file(script))
        {
            if !self.charge(&script, MAX_GOVERNING_FILE_BYTES) {
                continue;
            }
            let parsed = self
                .cache
                .governance(&script, |content| parse_governance(&script, content));
            match parsed {
                Some(parsed) if parsed.plugin_development => return true,
                Some(_) => {}
                None => self.note(
                    &script,
                    "an included build's script cannot be read; it is not treated as a plugin build",
                ),
            }
        }
        false
    }

    fn build_logic(&mut self, build: &Path) {
        let is_directory = fs_probe::metadata(build).is_ok_and(|m| m.is_dir());
        if !is_directory {
            self.cache.record_absent_build_logic(build);
            return;
        }
        if !self.visited.insert(build.to_path_buf()) {
            return;
        }
        self.builds += 1;
        if self.builds > MAX_WALKED_BUILDS {
            self.gap(&GoverningGap::WalkBudget(build.to_path_buf()));
            return;
        }
        let listing = self.cache.build_logic(build);
        for nested in &listing.nested_builds {
            self.watch_subtree(nested.clone());
            self.build_logic(nested);
        }
        match &listing.gap {
            Some(ListingGap::Symlink(link)) => {
                self.gap(&GoverningGap::Unreadable(link.clone()));
            }
            Some(ListingGap::Budget) => {
                self.gap(&GoverningGap::WalkBudget(build.to_path_buf()));
            }
            Some(ListingGap::Unreadable) => {
                self.gap(&GoverningGap::Unreadable(build.to_path_buf()));
            }
            None => {}
        }
        for source in &listing.sources {
            if source == self.manifest {
                continue;
            }
            if self.sources >= MAX_BUILD_LOGIC_SOURCES {
                self.gap(&GoverningGap::WalkBudget(build.to_path_buf()));
                break;
            }
            self.sources += 1;
            if !self.charge(source, MAX_GOVERNING_FILE_BYTES) {
                continue;
            }
            let Some(parsed) = self.load(source) else {
                continue;
            };
            self.cache.record_seen(source, SeenFilters::of(&*parsed));
            self.take(source, &parsed);
            self.follow(source, &parsed.applied, build, build);
        }
    }
}

/// A manifest that is itself a build script, as already read by its parser.
pub(super) struct ScannedScript<'a> {
    pub(super) source: Masked<'a>,
    /// One of its own content filters is outside every recognized `repositories` body.
    pub(super) unbound_filter: bool,
    /// Whether its own `repositories` declarations list a public repository.
    pub(super) listing: RepositoryListing,
}

/// The restrictions governing a manifest from outside it.
#[derive(Debug, Default)]
pub(super) struct GoverningRestrictions {
    /// Restrictions on libraries and plugins alike.
    pub(super) shared: Vec<RepositoryContentRestriction>,
    /// Restrictions on libraries only: plugins are resolved from `pluginManagement`.
    pub(super) libraries: Vec<RepositoryContentRestriction>,
    /// Per-parse dynamic file/subtree watches discovered while resolving governance.
    pub(super) dynamic_watches: Vec<DynamicWatch>,
}

/// Dynamic file/subtree watches for an open `settings.gradle(.kts)` manifest (#2551, #2552).
pub(super) fn settings_dynamic_watches(
    manifest: &Path,
    content: &str,
    cache: &GradlePropertiesCache,
    catalogs: &SettingsCatalogCache,
    remote_scripts: GradleRemoteScriptsSetting,
) -> Vec<DynamicWatch> {
    let Some(root) = manifest.parent() else {
        return Vec::new();
    };
    let mut collector = Collector::new(
        manifest,
        cache,
        catalogs,
        RepositoryListing::Absent,
        remote_scripts,
    );
    for catalog in catalogs.declared_by(manifest) {
        collector.watch_exact(catalog);
    }
    let build_src = root.join("buildSrc");
    if !fs_probe::metadata(&build_src).is_ok_and(|m| m.is_dir()) {
        cache.record_absent_build_logic(&build_src);
    }
    collector.watch_subtree(build_src);
    let parsed = parse_governance(manifest, content);
    for build in parsed
        .plugin_builds
        .iter()
        .take(MAX_PLUGIN_BUILDS)
        .filter_map(|path| fs_probe::lexically_normalize(&root.join(path)))
    {
        collector.watch_subtree(build);
    }
    for build in parsed
        .included_builds
        .iter()
        .take(MAX_PLUGIN_BUILDS)
        .filter_map(|path| fs_probe::lexically_normalize(&root.join(path)))
    {
        if collector.is_plugin_build(&build) {
            collector.watch_subtree(build);
        }
    }
    collector.follow(manifest, &parsed.applied, root, root);
    collector.dynamic_watches
}

/// The root project of a build without a settings file that owns the catalog at `manifest`: the
/// directory holding a build script and `gradle/libs.versions.toml`.
fn settingsless_root_project(manifest: &Path) -> Option<&Path> {
    let dir = manifest.parent()?.parent()?;
    (manifest == dir.join(CONVENTIONAL_CATALOG)
        && GradleBuildFile::ALL
            .iter()
            .any(|file| fs_probe::is_file(&dir.join(file.file_name()))))
    .then_some(dir)
}

/// Repository filters declared outside `manifest` that govern it. `script` is the manifest
/// when it is itself a build script.
pub(super) fn governing_restrictions(
    manifest: &Path,
    script: Option<ScannedScript<'_>>,
    cache: &GradlePropertiesCache,
    catalogs: &SettingsCatalogCache,
    remote_scripts: GradleRemoteScriptsSetting,
) -> GoverningRestrictions {
    let Some(project_dir) = manifest.parent() else {
        return GoverningRestrictions::default();
    };
    let ancestor = fs_probe::config_ancestors(project_dir).find(|dir| has_settings_file(dir));
    let listing = script
        .as_ref()
        .map_or(RepositoryListing::Absent, |script| script.listing);
    let mut collector = Collector::new(manifest, cache, catalogs, listing, remote_scripts);

    let root_project = ancestor.or_else(|| {
        script
            .is_none()
            .then(|| settingsless_root_project(manifest))
            .flatten()
    });
    let mut roots: Vec<PathBuf> = root_project.map(Path::to_path_buf).into_iter().collect();
    if script.is_none() {
        let declaring = catalogs.declaring_settings(manifest, None);
        // A catalog a root project governs, by convention or by declaring it, is not failed
        // closed for a sibling build that may be unseen.
        let owned = root_project.is_some_and(|root| manifest == root.join(CONVENTIONAL_CATALOG))
            || declaring.dirs.iter().any(|dir| manifest.starts_with(dir));
        if declaring.lookup == Lookup::Incomplete && !owned {
            collector.gap(&GoverningGap::CatalogSettingsSkipped(
                manifest.to_path_buf(),
            ));
        }
        for dir in declaring.dirs {
            if !roots.contains(&dir) {
                roots.push(dir);
            }
        }
    }

    let is_script = script.is_some();
    if let Some(script) = script {
        // The manifest's own filters are read by its parser; only unbound ones are added here.
        if script.unbound_filter {
            collector.gap(&GoverningGap::UnboundFilter(manifest.to_path_buf()));
        }
        let root = ancestor.unwrap_or(project_dir);
        collector.follow(manifest, &applied_scripts(script.source), project_dir, root);
    }
    for root in &roots {
        let project = if is_script { project_dir } else { root };
        collector.build(root, project);
    }
    // Like plugins (#2442): repositories without a public one are all Gradle asks. Plugins are
    // not resolved from them, so only libraries are held back.
    if collector.listing == RepositoryListing::PrivateOnly {
        collector.warn_gap(&GoverningGap::PrivateOnlyRepositories(
            manifest.to_path_buf(),
        ));
        collector
            .library_only
            .push(unreadable_restriction(&ClaimingRepository::Unresolved));
    }
    GoverningRestrictions {
        shared: collector.restrictions,
        libraries: collector.library_only,
        dynamic_watches: collector.dynamic_watches,
    }
}

/// How a change of a file that was never seen before is judged.
#[derive(Debug, Clone, Copy)]
enum FirstSight {
    /// Its presence alone changes routing: a settings file may have moved the build root, and a
    /// build script beside a settings-less catalog becomes its root project (#2652).
    Counts,
    /// Only a file that declares something can change routing.
    CountsIfDeclaring,
}

/// `None` when a change of the file at `path` cannot change how other files are routed.
fn first_sight(path: &Path, cache: &GradlePropertiesCache) -> Option<FirstSight> {
    if is_settings_file(path) {
        return Some(FirstSight::Counts);
    }
    let is_build_script = path.file_name().is_some_and(|name| {
        GradleBuildFile::ALL
            .iter()
            .any(|file| name == file.file_name())
    });
    if is_build_script {
        let dir = path.parent()?;
        if fs_probe::config_ancestors(dir).any(has_settings_file) {
            return Some(FirstSight::CountsIfDeclaring);
        }
        if fs_probe::is_file(&dir.join(CONVENTIONAL_CATALOG)) {
            return Some(FirstSight::Counts);
        }
    } else {
        // Any other script or source is watched by its extension, so only what a parse read
        // can matter.
        SourceKind::of(path)?;
    }
    cache
        .has_read(path)
        .then_some(FirstSight::CountsIfDeclaring)
}

/// Whether a change of the script at `path` can change how other files are routed (#2405): it
/// is a settings file, a build script below one, beside a settings-less version catalog (#2652)
/// or one that a parse read, or a script or build-logic source that a parse read (#2432), and
/// what it declares differs from what was last seen.
pub(crate) fn governing_filters_changed(path: &Path, cache: &GradlePropertiesCache) -> bool {
    let Some(first_sight) = first_sight(path, cache) else {
        return false;
    };
    let seen = if fs_probe::is_file(path) {
        cache
            .governance(path, |content| parse_governance(path, content))
            .map_or(SeenFilters::Unreadable, |parsed| SeenFilters::of(&*parsed))
    } else {
        SeenFilters::Missing
    };
    cache.replace_seen(path, seen).map_or_else(
        || match first_sight {
            FirstSight::Counts => true,
            FirstSight::CountsIfDeclaring => seen != SeenFilters::of(&ScriptGovernance::default()),
        },
        |previous| previous != seen,
    )
}

/// What a governing script declared when last looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SeenFilters {
    Missing,
    Unreadable,
    /// Hash of the declarations.
    Declared(u64),
}

impl SeenFilters {
    pub(super) fn of<T: Hash>(declared: &T) -> Self {
        let mut hasher = DefaultHasher::new();
        declared.hash(&mut hasher);
        Self::Declared(hasher.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_gradle_with_caches;
    use crate::types::GradleConfiguration;
    use deps_core::parser::DependencySource;
    use url::Url;

    /// #2442: plugins are governed by `pluginManagement` repositories, not the project's.
    #[test]
    fn build_script_plugins_follow_plugin_management_filters() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(
            root.join("settings.gradle"),
            "pluginManagement { repositories { maven { url 'https://p.example/m2'; content { includeGroup 'com.acme' } }; gradlePluginPortal() } }\n",
        )
        .unwrap();
        let build = root.join("build.gradle");
        let content = "plugins { id 'com.acme' version '1'; id 'org.public' version '1' }\nrepositories { maven { url 'https://q.example/m2'; content { includeGroup 'org.public' } } }\n";
        std::fs::write(&build, content).unwrap();

        let sources = sources_of(&build, content);

        assert_eq!(
            sources,
            [
                DependencySource::CustomRegistry {
                    url: "https://p.example/m2".into()
                },
                DependencySource::Registry,
            ]
        );
    }

    #[test]
    fn private_only_plugin_repositories_reach_build_scripts_and_settings() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let settings = root.join("settings.gradle");
        let declared = "pluginManagement { repositories { maven { url 'https://p.example/m2' } } }\nplugins { id 'com.corp.settings' version '1' }\n";
        std::fs::write(&settings, declared).unwrap();
        let build = root.join("build.gradle");
        let content = "plugins { id 'com.corp.build' version '1' }\n";
        std::fs::write(&build, content).unwrap();

        for (path, text) in [(&build, content), (&settings, declared)] {
            assert_eq!(
                sources_of(path, text),
                [DependencySource::UnresolvedRepository]
            );
        }
    }

    /// #2531: libraries of a build whose repositories list no public one are not looked up
    /// publicly; a public listing in the build or in a root script keeps them public.
    #[test]
    fn private_only_repositories_without_filters_keep_libraries_off_public_hosts() {
        let private = "repositories { maven { url 'https://repo.example.invalid/maven' } }\n";
        let kotlin_private = "repositories { maven(\"https://repo.example.invalid/maven\") }\n";
        let filtered =
            "maven { url 'https://repo.example.invalid/m2'; content { includeGroup 'com.corp' } }";
        let library =
            "dependencies { implementation 'com.example.zzprivate:internal-lib:1.0.0' }\n";
        let kotlin_library =
            "dependencies { implementation(\"com.example.zzprivate:internal-lib:1.0.0\") }\n";
        let closed = DependencySource::UnresolvedRepository;
        let open = DependencySource::Registry;
        for (script, repositories, library, expected) in [
            ("build.gradle", private.to_owned(), library, closed.clone()),
            ("build.gradle.kts", kotlin_private.to_owned(), kotlin_library, closed.clone()),
            ("build.gradle", "repositories { mavenCentral() }\n".to_owned(), library, open.clone()),
            ("build.gradle", "repositories { google() }\n".to_owned(), library, open.clone()),
            ("build.gradle", "repositories { mavenLocal() }\n".to_owned(), library, closed.clone()),
            (
                "build.gradle",
                "repositories { maven { url 'https://repo.maven.apache.org/maven2' } }\n".to_owned(),
                library,
                open.clone(),
            ),
            (
                "build.gradle.kts",
                "repositories { maven(\"https://maven.google.com\") }\n".to_owned(),
                kotlin_library,
                open.clone(),
            ),
            (
                "build.gradle",
                "repositories { maven { url 'https://repo.maven.apache.org.evil.invalid/maven2' } }\n".to_owned(),
                library,
                closed.clone(),
            ),
            (
                "build.gradle",
                "repositories { maven { url 'https://nexus.example.invalid//repo1.maven.org/maven2' } }\n".to_owned(),
                library,
                closed.clone(),
            ),
            (
                "build.gradle",
                "repositories { maven { url 'https://nexus.example.invalid/mirror/repo1.maven.org' } }\n".to_owned(),
                library,
                closed.clone(),
            ),
            ("build.gradle", format!("repositories {{ {filtered} }}\n"), library, open),
            (
                "build.gradle",
                format!("repositories {{ {filtered}\n maven {{ url 'https://repo.example.invalid/maven' }} }}\n"),
                library,
                closed.clone(),
            ),
            (
                "build.gradle",
                "repositories {\n maven { url 'https://repo.example.invalid/maven' }\n exclusiveContent { forRepository { mavenCentral() }; filter { includeGroup 'org.foo' } }\n}\n".to_owned(),
                library,
                closed.clone(),
            ),
            (
                "build.gradle",
                format!("buildscript {{ repositories {{ {filtered} }} }}\n{private}"),
                library,
                closed,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            write(&root.join("settings.gradle"), "rootProject.name = 'demo'\n");
            let manifest = root.join(script);
            let content = format!("{repositories}{library}");
            write(&manifest, &content);

            assert_eq!(sources_of(&manifest, &content), [expected], "{content}");
        }
    }

    /// #2531: repositories of a root script or of the settings govern a subproject, and a
    /// settings `pluginManagement` filter does not turn private-only settings repositories public.
    #[test]
    fn private_only_repositories_of_the_root_and_the_settings_govern_subprojects() {
        let private = "repositories { maven { url 'https://repo.example.invalid/maven' } }\n";
        let public = "repositories { mavenCentral() }\n";
        let library =
            "dependencies { implementation 'com.example.zzprivate:internal-lib:1.0.0' }\n";
        let settings_filter = "pluginManagement { repositories { maven { url 'https://repo.example.invalid/m2'; content { includeGroup 'com.corp' } }\n gradlePluginPortal() } }\n";
        for (settings, root_script, expected) in [
            ("", Some(public), DependencySource::Registry),
            ("", Some(private), DependencySource::UnresolvedRepository),
            (
                &format!("{settings_filter}dependencyResolutionManagement {{ {private} }}\n"),
                None,
                DependencySource::UnresolvedRepository,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            write(&root.join("settings.gradle"), settings);
            if let Some(script) = root_script {
                write(&root.join("build.gradle"), script);
            }
            let manifest = root.join("app/build.gradle");
            write(&manifest, library);

            assert_eq!(sources_of(&manifest, library), [expected], "{settings}");
        }
    }

    /// #2532: `pluginManagement` repositories of a script the settings apply govern plugins.
    #[test]
    fn plugin_management_of_an_applied_settings_script_governs_plugins() {
        let applied =
            "pluginManagement { repositories { maven { url 'https://p.example/m2' } } }\n";
        let content = "plugins { id 'com.corp.applied' version '1' }\n";
        for (settings, applied_files) in [
            (
                "apply from: 'repos.gradle'\n",
                vec![("repos.gradle", applied)],
            ),
            (
                "apply from: 'one.gradle'\n",
                vec![
                    ("one.gradle", "apply from: 'two.gradle'\n"),
                    ("two.gradle", applied),
                ],
            ),
            (
                "apply from: \"$settingsDir/repos.gradle\"\n",
                vec![("repos.gradle", applied)],
            ),
            (
                "apply from: \"${settingsDir}/gradle/repos.gradle\"\n",
                vec![("gradle/repos.gradle", applied)],
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            write(&root.join("settings.gradle"), settings);
            for (name, body) in applied_files {
                write(&root.join(name), body);
            }
            let build = root.join("build.gradle");
            write(&build, content);

            assert_eq!(
                sources_of(&build, content),
                [DependencySource::UnresolvedRepository],
                "{settings}"
            );
        }
    }

    /// #2532: an applied settings script that cannot be read, or lies past the apply bounds,
    /// restricts every plugin; a harmless applied script does not.
    #[test]
    fn an_unreadable_or_over_budget_applied_settings_script_fails_plugins_closed() {
        let content = "plugins { id 'org.public' version '1' }\n";
        let oversized = " ".repeat(usize::try_from(deps_core::MAX_CACHED_FILE_BYTES).unwrap() + 1);
        let chain = |links: usize| {
            let mut files = vec![(
                "settings.gradle".to_owned(),
                "apply from: 'l0.gradle'\n".to_owned(),
            )];
            for link in 0..links {
                files.push((
                    format!("l{link}.gradle"),
                    format!("apply from: 'l{}.gradle'\n", link + 1),
                ));
            }
            files.push((format!("l{links}.gradle"), String::new()));
            files
        };
        for (files, expected) in [
            (
                vec![
                    (
                        "settings.gradle".to_owned(),
                        "apply from: 'repos.gradle'\n".to_owned(),
                    ),
                    ("repos.gradle".to_owned(), oversized),
                ],
                DependencySource::UnresolvedRepository,
            ),
            (
                chain(MAX_APPLY_DEPTH as usize + 1),
                DependencySource::UnresolvedRepository,
            ),
            (chain(1), DependencySource::Registry),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            for (name, body) in &files {
                write(&root.join(name), body);
            }
            let build = root.join("build.gradle");
            write(&build, content);

            assert_eq!(
                sources_of(&build, content),
                std::slice::from_ref(&expected),
                "{} files",
                files.len()
            );

            // The settings file as the manifest has no library restrictions, so only
            // `applied_plugin_restrictions` can close its plugins.
            let settings = root.join("settings.gradle");
            let own = format!("{}{content}", files[0].1);
            write(&settings, &own);
            assert_eq!(
                sources_of(&settings, &own),
                std::slice::from_ref(&expected),
                "{} files, settings manifest",
                files.len()
            );
        }
    }

    /// #2532: a filtered `pluginManagement` repository of an applied script routes the plugins
    /// it names to that repository; the others reach the plugin portal only when the script
    /// lists it, and are otherwise left unresolved. No library gap is involved, since the settings file is the manifest.
    #[test]
    fn a_filtered_plugin_repository_of_an_applied_script_routes_plugins() {
        let filtered =
            "maven { url 'https://p.example/m2'; content { includeGroup 'com.corp.tool' } }";
        let own = "apply from: 'repos.gradle'\nplugins { id 'com.corp.tool' version '1'; id 'org.public' version '1' }\n";
        let routed = DependencySource::CustomRegistry {
            url: "https://p.example/m2".into(),
        };
        for (repositories, expected) in [
            (
                format!("{filtered}\ngradlePluginPortal()"),
                [routed.clone(), DependencySource::Registry],
            ),
            (
                filtered.to_owned(),
                [routed, DependencySource::UnresolvedRepository],
            ),
        ] {
            let applied = format!("pluginManagement {{ repositories {{ {repositories} }} }}\n");
            let (_dir, root) = project(&[("settings.gradle", own), ("repos.gradle", &applied)]);

            assert_eq!(
                sources_of(&root.join("settings.gradle"), own),
                expected,
                "{repositories}"
            );
        }
    }

    /// #2531 withholds libraries only: plugins come from `pluginManagement` (the portal by
    /// default), whatever the project `repositories` list.
    #[test]
    fn private_only_project_repositories_do_not_withhold_plugins() {
        let build = "plugins { id 'org.public' version '1' }\nrepositories { maven { url 'https://repo.example.invalid/maven' } }\ndependencies { implementation 'com.example.zzprivate:internal-lib:1.0.0' }\n";
        for (settings, applied) in [
            ("rootProject.name = 'demo'\n", None),
            (
                "pluginManagement { repositories { gradlePluginPortal() } }\nrootProject.name = 'demo'\n",
                None,
            ),
            (
                "apply from: 'repos.gradle'\nrootProject.name = 'demo'\n",
                Some("pluginManagement { repositories { gradlePluginPortal() } }\n"),
            ),
        ] {
            let mut files = vec![("settings.gradle", settings), ("build.gradle", build)];
            files.extend(applied.map(|body| ("repos.gradle", body)));
            let (_dir, root) = project(&files);

            let (plugins, libraries): (Vec<_>, Vec<_>) =
                sources_by_configuration(&root.join("build.gradle"), build)
                    .into_iter()
                    .partition(|(configuration, _)| *configuration == GradleConfiguration::Plugin);
            assert_eq!(
                plugins
                    .into_iter()
                    .map(|(_, source)| source)
                    .collect::<Vec<_>>(),
                [DependencySource::Registry],
                "{settings}"
            );
            assert_eq!(
                libraries
                    .into_iter()
                    .map(|(_, source)| source)
                    .collect::<Vec<_>>(),
                [DependencySource::UnresolvedRepository],
                "{settings}"
            );
        }
    }

    /// A private-only `pluginManagement` (#2442) or applied script (#2532) still withholds
    /// plugins while the library gap stays out of their restrictions.
    #[test]
    fn private_only_plugin_management_still_withholds_plugins() {
        let build = "plugins { id 'org.public' version '1' }\nrepositories { mavenCentral() }\n";
        let private =
            "pluginManagement { repositories { maven { url 'https://p.example/m2' } } }\n";
        for (settings, applied) in [
            (format!("{private}rootProject.name = 'demo'\n"), None),
            ("apply from: 'repos.gradle'\n".to_owned(), Some(private)),
        ] {
            let mut files = vec![
                ("settings.gradle", settings.as_str()),
                ("build.gradle", build),
            ];
            files.extend(applied.map(|body| ("repos.gradle", body)));
            let (_dir, root) = project(&files);

            assert_eq!(
                sources_of(&root.join("build.gradle"), build),
                [DependencySource::UnresolvedRepository],
                "{settings}"
            );
        }
    }

    /// A `pluginManagement` block of an applied script does not govern libraries.
    #[test]
    fn plugin_management_of_an_applied_script_is_not_a_library_repository() {
        let applied = "pluginManagement { repositories { maven { url 'https://p.example/m2' } } }\nrepositories { mavenCentral() }\n";
        let build = "dependencies { implementation 'org.public:lib:1.0' }\n";
        let (_dir, root) = project(&[
            ("settings.gradle", "apply from: 'repos.gradle'\n"),
            ("repos.gradle", applied),
            ("build.gradle", build),
        ]);

        assert_eq!(
            sources_of(&root.join("build.gradle"), build),
            [DependencySource::Registry]
        );
    }

    /// A `pluginManagement` filter that cannot be bound to a repository fails closed.
    #[test]
    fn an_unbound_plugin_management_filter_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(
            root.join("settings.gradle"),
            "pluginManagement { def f = { includeGroup 'x' } }\n",
        )
        .unwrap();
        let build = root.join("build.gradle");
        let content = "plugins { id 'org.public' version '1' }\n";
        std::fs::write(&build, content).unwrap();

        assert_eq!(
            sources_of(&build, content),
            [DependencySource::UnresolvedRepository]
        );
    }

    /// #2526: the settings file's catalogs decide which chains are accessors.
    #[test]
    fn chains_are_judged_by_the_catalogs_of_the_project() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(
            root.join("settings.gradle"),
            "dependencyResolutionManagement { versionCatalogs { deps { from(files('d.toml')) } } }\n",
        )
        .unwrap();
        let build = root.join("app/build.gradle");
        std::fs::create_dir(root.join("app")).unwrap();
        let content = "dependencies {\n implementation deps.a\n implementation libs.b\n implementation other.c\n}\n";
        std::fs::write(&build, content).unwrap();
        let uri = Url::from_file_path(&build).unwrap();
        let parse = || {
            parse_gradle_with_caches(
                content,
                &uri,
                &GradlePropertiesCache::new(),
                &SettingsCatalogCache::new(),
            )
            .unwrap()
        };

        assert_eq!(parse().invalid_declarations.len(), 2, "libs and other");

        std::fs::create_dir(root.join("gradle")).unwrap();
        std::fs::write(root.join("gradle/libs.versions.toml"), "").unwrap();
        assert_eq!(parse().invalid_declarations.len(), 1, "other");
    }

    /// An unbound filter in a root build script restricts the plugins of a subproject too: the
    /// restrictions shared by libraries and plugins reach `plugin_restrictions`.
    #[test]
    fn an_unbound_filter_of_a_governing_script_withholds_plugins() {
        let root_script = "ext.corp = { r -> r.maven { content { includeGroup 'com.acme' } } }\n";
        let app = "plugins { id 'org.public' version '1' }\n";
        let (_dir, root) = project(&[
            ("settings.gradle", ""),
            ("build.gradle", root_script),
            ("app/build.gradle", app),
        ]);

        assert_eq!(
            sources_of(&root.join("app/build.gradle"), app),
            [DependencySource::UnresolvedRepository]
        );
    }

    /// #2467: the manifest's own unbound filter still fails closed.
    #[test]
    fn an_unbound_filter_of_the_manifest_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let build = dir.path().canonicalize().unwrap().join("build.gradle");
        let content = "dependencies { implementation 'g:a:1' }\ndef f = { includeGroup 'x' }\n";
        std::fs::write(&build, content).unwrap();

        assert_eq!(
            sources_of(&build, content),
            [DependencySource::UnresolvedRepository]
        );
    }

    fn sources_of(path: &Path, content: &str) -> Vec<DependencySource> {
        sources_by_configuration(path, content)
            .into_iter()
            .map(|(_, source)| source)
            .collect()
    }

    fn sources_by_configuration(
        path: &Path,
        content: &str,
    ) -> Vec<(GradleConfiguration, DependencySource)> {
        parse_gradle_with_caches(
            content,
            &Url::from_file_path(path).unwrap(),
            &GradlePropertiesCache::new(),
            &SettingsCatalogCache::new(),
        )
        .unwrap()
        .dependencies
        .into_iter()
        .map(|dep| (dep.configuration, dep.source))
        .collect()
    }

    const FILTER: &str = "repositories { maven { url 'https://p.example/m2'; content { includeGroup 'com.acme' } } }\n";
    const SCRIPT: &str = "dependencies { implementation 'com.acme:secret:1.0' }\n";

    fn project(files: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        // A canonical Windows path is verbatim (`\\?\C:\...`), which `Url::from_file_path` strips,
        // so paths derived from `root` would not match paths returned by `Url::to_file_path()`.
        let root = if cfg!(windows) {
            dir.path().to_path_buf()
        } else {
            dir.path().canonicalize().unwrap()
        };
        for (relative, content) in files {
            write(&root.join(relative), content);
        }
        (dir, root)
    }

    fn write(path: &Path, content: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn source_with(manifest: &Path, catalogs: &SettingsCatalogCache) -> DependencySource {
        let content = std::fs::read_to_string(manifest).unwrap();
        let uri = Url::from_file_path(manifest).unwrap();
        let cache = GradlePropertiesCache::new();
        parse_gradle_with_caches(&content, &uri, &cache, catalogs)
            .unwrap()
            .dependencies[0]
            .source
            .clone()
    }

    fn source(manifest: &Path) -> DependencySource {
        source_with(manifest, &SettingsCatalogCache::new())
    }

    #[test]
    fn applied_forms_are_resolved_or_marked_dynamic() {
        let resolved = |anchor, path: &str| AppliedScript::Resolved {
            anchor,
            path: PathBuf::from(path),
        };
        let project = ScriptAnchor::ProjectDir;
        let root = ScriptAnchor::RootDir;
        for (script, expected) in [
            ("apply from: 'a.gradle'", resolved(project, "a.gradle")),
            (
                "apply(from: \"${rootDir}/a.gradle\")",
                resolved(root, "a.gradle"),
            ),
            (
                "apply(from = \"$projectDir/a.gradle\")",
                resolved(project, "a.gradle"),
            ),
            (
                "apply from: project.file('a.gradle')",
                resolved(project, "a.gradle"),
            ),
            (
                "apply from: \"${rootProject.projectDir}/a.gradle\"",
                resolved(root, "a.gradle"),
            ),
            (
                "apply from: 'https://h.example/a.gradle'",
                AppliedScript::Remote(RedactedUrl::new("https://h.example/a.gradle")),
            ),
            (
                "apply from: \"$dir/a.gradle\"",
                AppliedScript::Templated {
                    anchor: project,
                    template: "${dir}/a.gradle".into(),
                },
            ),
            (
                "apply from: common",
                AppliedScript::Templated {
                    anchor: project,
                    template: "${common}".into(),
                },
            ),
            (
                "def common = 'gradle/repos.gradle'\napply from: common",
                resolved(project, "gradle/repos.gradle"),
            ),
            (
                "def dir = 'gradle'\napply from: \"$rootDir/$dir/a.gradle\"",
                resolved(root, "gradle/a.gradle"),
            ),
            (
                "def dir = 'a'\ndef dir = 'b'\napply from: \"$dir/x.gradle\"",
                AppliedScript::Dynamic,
            ),
            ("apply from: 'a' + suffix", AppliedScript::Dynamic),
            ("apply from: scripts.repos", AppliedScript::Dynamic),
        ] {
            let masked = MaskedSource::new(script, Dsl::Groovy);
            assert_eq!(
                applied_scripts(masked.view()).targets,
                [expected],
                "{script}"
            );
        }
        for ignored in ["apply plugin: 'java'", "// apply from: 'a.gradle'"] {
            let masked = MaskedSource::new(ignored, Dsl::Groovy);
            assert!(
                applied_scripts(masked.view()).targets.is_empty(),
                "{ignored}"
            );
        }
    }

    #[test]
    fn unfiltered_and_dynamic_applied_scripts_change_nothing() {
        let (_dir, root) = project(&[
            ("settings.gradle", ""),
            (
                "build.gradle",
                "apply from: rootProject.file('gradle/x.gradle')\napply from: remoteUrl\n",
            ),
            ("gradle/x.gradle", "ext.x = 1\n"),
            ("app/build.gradle", SCRIPT),
        ]);
        assert_eq!(
            source(&root.join("app/build.gradle")),
            DependencySource::Registry
        );
    }

    #[test]
    fn a_manifests_own_applied_script_is_read_without_a_settings_file() {
        let script = format!("apply from: 'repos.gradle'\n{SCRIPT}");
        let (_dir, root) = project(&[("build.gradle", &script), ("repos.gradle", FILTER)]);
        assert_ne!(
            source(&root.join("build.gradle")),
            DependencySource::Registry
        );
    }

    const CATALOG: &str =
        "[libraries]\nsecret = { module = \"com.acme:secret\", version = \"1.0\" }\n";

    /// #2634: without a settings file the build script above the catalog is the root project.
    #[test]
    fn a_build_script_without_a_settings_file_governs_the_conventional_catalog() {
        let private = "repositories { maven { url 'https://p.example/m2' } }\n";
        for build in ["build.gradle", "build.gradle.kts"] {
            for script in [private, FILTER] {
                let (_dir, root) =
                    project(&[("gradle/libs.versions.toml", CATALOG), (build, script)]);
                assert_ne!(
                    source(&root.join("gradle/libs.versions.toml")),
                    DependencySource::Registry,
                    "{build}: {script}"
                );
            }
        }
        let (_dir, root) = project(&[
            ("gradle/libs.versions.toml", CATALOG),
            ("build.gradle", "repositories { mavenCentral() }\n"),
        ]);
        assert_eq!(
            source(&root.join("gradle/libs.versions.toml")),
            DependencySource::Registry
        );
    }

    #[test]
    fn a_build_script_read_without_a_settings_file_is_watched_for_changes() {
        let (_dir, root) = project(&[
            ("gradle/libs.versions.toml", CATALOG),
            ("build.gradle", "repositories { mavenCentral() }\n"),
        ]);
        let cache = GradlePropertiesCache::new();
        let catalog = root.join("gradle/libs.versions.toml");
        let script = root.join("build.gradle");
        parse_gradle_with_caches(
            CATALOG,
            &Url::from_file_path(&catalog).unwrap(),
            &cache,
            &SettingsCatalogCache::new(),
        )
        .unwrap();
        assert!(!governing_filters_changed(&script, &cache));

        write(&script, FILTER);
        assert!(governing_filters_changed(&script, &cache));
    }

    fn parse_catalog(catalog: &Path, cache: &GradlePropertiesCache) {
        parse_gradle_with_caches(
            CATALOG,
            &Url::from_file_path(catalog).unwrap(),
            cache,
            &SettingsCatalogCache::new(),
        )
        .unwrap();
    }

    /// #2652: the script becomes the catalog's root project, whatever it declares.
    #[test]
    fn a_build_script_created_beside_a_settingsless_catalog_reports_one_change() {
        for build in ["build.gradle", "build.gradle.kts"] {
            for content in ["plugins { id 'java' }\n", "", FILTER] {
                let (_dir, root) = project(&[("gradle/libs.versions.toml", CATALOG)]);
                let cache = GradlePropertiesCache::new();
                parse_catalog(&root.join("gradle/libs.versions.toml"), &cache);
                let script = root.join(build);

                write(&script, content);
                assert!(
                    governing_filters_changed(&script, &cache),
                    "{build}: {content:?}"
                );
                assert!(
                    !governing_filters_changed(&script, &cache),
                    "{build}: {content:?}"
                );

                std::fs::remove_file(&script).unwrap();
                assert!(
                    governing_filters_changed(&script, &cache),
                    "{build}: {content:?}"
                );
            }
        }
    }

    #[test]
    fn a_new_filterless_build_script_is_ignored_below_settings_or_without_a_catalog() {
        let below_settings: &[(&str, &str)] = &[
            ("settings.gradle", ""),
            ("gradle/libs.versions.toml", CATALOG),
        ];
        for files in [below_settings, &[]] {
            let (_dir, root) = project(files);
            let cache = GradlePropertiesCache::new();
            let script = root.join("build.gradle");

            write(&script, "plugins { id 'java' }\n");
            assert!(!governing_filters_changed(&script, &cache), "{files:?}");
        }
    }

    #[test]
    fn an_apply_chain_past_the_depth_cap_fails_closed() {
        let script = format!("apply from: 's0.gradle'\n{SCRIPT}");
        let (_dir, root) = project(&[("build.gradle", &script)]);
        for i in 0..=MAX_APPLY_DEPTH {
            let next = format!("apply from: 's{}.gradle'\n", i + 1);
            write(&root.join(format!("s{i}.gradle")), &next);
        }
        let last = root.join(format!("s{}.gradle", MAX_APPLY_DEPTH + 1));
        write(&last, "ext.x = 1\n");
        assert_eq!(
            source(&root.join("build.gradle")),
            DependencySource::UnresolvedRepository
        );
    }

    #[test]
    fn a_plugin_class_in_a_build_package_binds_its_private_filter() {
        let (_dir, root) = project(&[
            ("settings.gradle", ""),
            (
                "buildSrc/src/main/kotlin/com/acme/build/Repos.kt",
                "fun f(p: Project) { p.repositories { maven { url = uri(\"https://p.example/m2\"); content { includeGroup(\"com.acme\") } } } }\n",
            ),
            ("app/build.gradle", SCRIPT),
        ]);
        assert_eq!(
            source(&root.join("app/build.gradle")),
            DependencySource::CustomRegistry {
                url: "https://p.example/m2".into()
            }
        );
    }

    #[test]
    fn a_package_named_like_a_build_output_is_still_walked() {
        let (_dir, root) = project(&[
            ("settings.gradle", ""),
            (
                "buildSrc/src/main/kotlin/com/acme/build/Repos.kt",
                "fun f(h: Handler) { h.includeGroup(\"com.acme\") }\n",
            ),
            ("app/build.gradle", SCRIPT),
        ]);
        assert_eq!(
            source(&root.join("app/build.gradle")),
            DependencySource::UnresolvedRepository
        );
    }

    #[test]
    fn filter_names_in_comments_and_strings_are_no_evidence() {
        let parsed = parse_governance(
            Path::new("P.kt"),
            "// includeGroup\nval s = \"exclusiveContent\"\nval includeGroupName = 1\n",
        );
        assert!(!parsed.unbound_filter);
        let java = parse_governance(Path::new("P.java"), "/* includeGroup */ class P {}\n");
        assert!(!java.unbound_filter);
    }

    #[test]
    fn more_plugin_builds_than_the_cap_fail_closed() {
        let includes: String = (0..=MAX_PLUGIN_BUILDS)
            .map(|i| ["includeBuild('b", &i.to_string(), "')\n"].concat())
            .collect();
        let settings = format!("pluginManagement {{\n{includes}}}\n");
        let (_dir, root) = project(&[("settings.gradle", &settings), ("app/build.gradle", SCRIPT)]);
        assert_eq!(
            source(&root.join("app/build.gradle")),
            DependencySource::UnresolvedRepository
        );
    }

    #[test]
    fn more_listed_entries_than_the_cap_fail_closed() {
        let (_dir, root) = project(&[("settings.gradle", ""), ("app/build.gradle", SCRIPT)]);
        let resources = root.join("buildSrc/src/main/resources");
        std::fs::create_dir_all(&resources).unwrap();
        for i in 0..MAX_WALK_ENTRIES {
            std::fs::write(resources.join(format!("{i}.txt")), "").unwrap();
        }
        assert_eq!(
            source(&root.join("app/build.gradle")),
            DependencySource::UnresolvedRepository
        );
    }

    #[test]
    fn restrictions_past_the_cap_leave_exactly_one_claim_all() {
        let manifest = Path::new("/project/build.gradle");
        let cache = GradlePropertiesCache::new();
        let catalogs = SettingsCatalogCache::new();
        let mut collector = Collector::new(
            manifest,
            &cache,
            &catalogs,
            RepositoryListing::Absent,
            GradleRemoteScriptsSetting::FailClosed,
        );
        let filters =
            scan_repositories(FILTER, &MaskedSource::new(FILTER, Dsl::Groovy), &[]).restrictions;
        let many = vec![filters[0].clone(); MAX_GOVERNING_RESTRICTIONS + 1];

        collector.add(manifest, &many);
        collector.add(manifest, &many);

        assert_eq!(collector.restrictions.len(), MAX_GOVERNING_RESTRICTIONS + 1);
        assert!(collector.failed_closed);
    }

    fn assert_closed(root: &Path) {
        assert_eq!(
            source(&root.join("app/build.gradle")),
            DependencySource::UnresolvedRepository
        );
    }

    fn assert_acme_bound(manifest: &Path) {
        assert_eq!(
            source(manifest),
            DependencySource::CustomRegistry {
                url: "https://p.example/m2".into()
            }
        );
    }

    #[test]
    fn catalogs_deeper_than_a_sibling_are_governed_inside_and_outside_git() {
        let catalog = "[libraries]\nsecret = \"com.acme:secret:1.0\"\n";
        for (settings, declared, path) in [
            (
                "app/settings.gradle",
                "../shared/gradle/libs.versions.toml",
                "shared/gradle/libs.versions.toml",
            ),
            (
                "projects/app/settings.gradle",
                "../../shared/libs.versions.toml",
                "shared/libs.versions.toml",
            ),
        ] {
            for git in [false, true] {
                let text = format!(
                    "dependencyResolutionManagement {{\n{FILTER}versionCatalogs {{ create('l') {{ from(files('{declared}')) }} }}\n}}\n"
                );
                let (_dir, root) = project(&[(settings, &text), (path, catalog)]);
                if git {
                    std::fs::create_dir(root.join(".git")).unwrap();
                }
                assert_acme_bound(&root.join(path));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_where_sources_can_be_fails_closed() {
        for (link, target) in [
            ("buildSrc/src/main/kotlin/Repos.kt", "real/Repos.kt"),
            ("buildSrc/src/main/kotlin", "real"),
            ("buildSrc/src", "real"),
            ("buildSrc/src/main", "real"),
        ] {
            let (_dir, root) = project(&[
                ("settings.gradle", ""),
                ("real/Repos.kt", "class Repos\n"),
                ("app/build.gradle", SCRIPT),
            ]);
            let link = root.join(link);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(root.join(target), &link).unwrap();
            assert_closed(&root);
        }
    }

    #[test]
    fn an_oversized_source_or_script_fails_closed() {
        let oversized = " ".repeat(usize::try_from(MAX_GOVERNING_FILE_BYTES).unwrap() + 1);
        for files in [
            [
                ("buildSrc/src/main/kotlin/Big.kt", oversized.as_str()),
                ("build.gradle", ""),
            ],
            [
                ("big.gradle", oversized.as_str()),
                ("build.gradle", "apply from: 'big.gradle'\n"),
            ],
        ] {
            let (_dir, root) = project(&files);
            write(&root.join("settings.gradle"), "");
            write(&root.join("app/build.gradle"), SCRIPT);
            assert_closed(&root);
        }
    }

    #[test]
    fn an_exhausted_byte_budget_fails_closed() {
        let (_dir, root) = project(&[("a.gradle", "xx")]);
        let manifest = root.join("build.gradle");
        let cache = GradlePropertiesCache::new();
        let catalogs = SettingsCatalogCache::new();
        let mut collector = Collector::new(
            &manifest,
            &cache,
            &catalogs,
            RepositoryListing::Absent,
            GradleRemoteScriptsSetting::FailClosed,
        );
        collector.bytes = MAX_GOVERNING_BYTES - 1;

        assert!(!collector.charge(&root.join("a.gradle"), u64::MAX));
        assert!(collector.failed_closed);
        assert_eq!(collector.restrictions.len(), 1);
    }

    #[test]
    fn sources_over_all_builds_share_one_budget_and_stay_cached() {
        let includes: String = (0..MAX_PLUGIN_BUILDS)
            .map(|i| ["includeBuild('b", &i.to_string(), "')\n"].concat())
            .collect();
        let settings = format!("pluginManagement {{\n{includes}}}\n");
        let (_dir, root) = project(&[("settings.gradle", &settings), ("app/build.gradle", SCRIPT)]);
        for build in 0..MAX_PLUGIN_BUILDS {
            for i in 0..40 {
                write(
                    &root.join(format!("b{build}/src/main/kotlin/F{i}.kt")),
                    "class F\n",
                );
            }
        }
        let manifest = root.join("app/build.gradle");
        let uri = Url::from_file_path(&manifest).unwrap();
        let cache = GradlePropertiesCache::new();
        let parse = || {
            parse_gradle_with_caches(SCRIPT, &uri, &cache, &SettingsCatalogCache::new())
                .unwrap()
                .dependencies[0]
                .source
                .clone()
        };
        assert_eq!(parse(), DependencySource::UnresolvedRepository);
        // Spelled as the parser sees it: `root` is a `\\?\` path on Windows, the URI is not.
        let first = uri.to_file_path().unwrap();
        let first = first
            .ancestors()
            .nth(2)
            .unwrap()
            .join("b0/src/main/kotlin/F0.kt");
        let cached = cache.governance(&first, |_| panic!("read again")).unwrap();
        assert_eq!(parse(), DependencySource::UnresolvedRepository);
        let again = cache.governance(&first, |_| panic!("read again")).unwrap();
        assert!(std::sync::Arc::ptr_eq(&cached, &again));
    }

    #[test]
    fn a_truncated_apply_list_fails_closed() {
        let applies: String = (0..=MAX_APPLIED_SCRIPTS)
            .map(|i| ["apply from: 'missing", &i.to_string(), ".gradle'\n"].concat())
            .collect();
        let (_dir, root) = project(&[
            ("settings.gradle", ""),
            ("build.gradle", &applies),
            ("app/build.gradle", SCRIPT),
        ]);
        assert_closed(&root);
    }

    #[test]
    fn the_block_form_of_apply_is_followed() {
        for apply in [
            "apply { from(\"repos.gradle\") }",
            "apply {\n from 'repos.gradle'\n}",
        ] {
            let (_dir, root) = project(&[
                ("settings.gradle", ""),
                ("build.gradle", apply),
                ("repos.gradle", FILTER),
                ("app/build.gradle", SCRIPT),
            ]);
            assert_acme_bound(&root.join("app/build.gradle"));
        }
    }

    /// Unclosed and nested blocks must not be rescanned; a quadratic scan needs minutes here.
    #[test]
    fn many_apply_blocks_are_read_in_linear_time() {
        let started = std::time::Instant::now();
        for script in [
            "apply {\n".repeat(200_000),
            ["apply {\n".repeat(100_000), "}\n".repeat(100_000)].concat(),
        ] {
            let masked = MaskedSource::new(&script, Dsl::Groovy);
            assert!(applied_scripts(masked.view()).targets.is_empty());
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn an_apply_after_an_unclosed_block_is_still_read() {
        let masked = MaskedSource::new("apply {\napply from: 'a.gradle'\n", Dsl::Groovy);
        assert_eq!(
            applied_scripts(masked.view()).targets,
            [AppliedScript::Resolved {
                anchor: ScriptAnchor::ProjectDir,
                path: "a.gradle".into()
            }]
        );
    }

    #[test]
    fn a_spent_byte_budget_is_reported_once() {
        let (_dir, root) = project(&[("a.gradle", "x"), ("b.gradle", "x")]);
        let manifest = root.join("build.gradle");
        let cache = GradlePropertiesCache::new();
        let catalogs = SettingsCatalogCache::new();
        let mut collector = Collector::new(
            &manifest,
            &cache,
            &catalogs,
            RepositoryListing::Absent,
            GradleRemoteScriptsSetting::FailClosed,
        );
        collector.bytes = MAX_GOVERNING_BYTES;
        let reason = GoverningGap::ScriptBudget(PathBuf::new()).reason();

        assert!(!collector.charge(&root.join("a.gradle"), u64::MAX));
        assert!(!collector.charge(&root.join("b.gradle"), u64::MAX));

        assert!(!cache.first_warning(&root.join("a.gradle"), reason));
        assert!(cache.first_warning(&root.join("b.gradle"), reason));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_subproject_of_an_included_build_fails_closed() {
        let (_dir, root) = project(&[
            (
                "settings.gradle",
                "pluginManagement { includeBuild('build-logic') }\n",
            ),
            ("build-logic/settings.gradle", "include(':convention')\n"),
            ("real-convention/src/main/kotlin/Repos.kt", "class Repos\n"),
            ("app/build.gradle", SCRIPT),
        ]);
        std::os::unix::fs::symlink(
            root.join("real-convention"),
            root.join("build-logic/convention"),
        )
        .unwrap();
        assert_closed(&root);
    }

    #[test]
    fn every_project_and_root_directory_prefix_is_resolved() {
        for (name, anchor) in [
            ("rootDir", ScriptAnchor::RootDir),
            ("project.rootDir", ScriptAnchor::RootDir),
            ("rootProject.rootDir", ScriptAnchor::RootDir),
            ("rootProject.projectDir", ScriptAnchor::RootDir),
            ("settingsDir", ScriptAnchor::RootDir),
            ("settings.settingsDir", ScriptAnchor::RootDir),
            ("projectDir", ScriptAnchor::ProjectDir),
            ("project.projectDir", ScriptAnchor::ProjectDir),
        ] {
            for prefix in [format!("${name}"), format!("${{{name}}}")] {
                let script = format!("apply from: \"{prefix}/a.gradle\"");
                let masked = MaskedSource::new(&script, Dsl::Groovy);
                assert_eq!(
                    applied_scripts(masked.view()).targets,
                    [AppliedScript::Resolved {
                        anchor,
                        path: "a.gradle".into()
                    }],
                    "{script}"
                );
            }
        }
    }

    #[test]
    fn an_unbound_filter_in_any_governing_script_fails_closed() {
        let helper = "ext.corp = { r -> r.maven { content { includeGroup 'com.acme' } } }\n";
        for script in [
            "settings.gradle",
            "build.gradle",
            "group/build.gradle",
            "applied.gradle",
        ] {
            let (_dir, root) = project(&[
                ("settings.gradle", ""),
                ("build.gradle", "apply from: 'applied.gradle'\n"),
                ("group/app/build.gradle", SCRIPT),
            ]);
            let applied = if script == "build.gradle" {
                format!("apply from: 'applied.gradle'\n{helper}")
            } else {
                helper.to_owned()
            };
            write(&root.join(script), &applied);
            assert_eq!(
                source(&root.join("group/app/build.gradle")),
                DependencySource::UnresolvedRepository,
                "{script}"
            );
        }
        let own = format!("{helper}{SCRIPT}");
        let (_dir, root) = project(&[("build.gradle", &own)]);
        assert_eq!(
            source(&root.join("build.gradle")),
            DependencySource::UnresolvedRepository
        );
    }

    #[test]
    fn only_a_project_receiver_makes_an_apply_block_a_script_application() {
        let targets = |script: &str| {
            let masked = MaskedSource::new(script, Dsl::Kotlin);
            applied_scripts(masked.view()).targets.len()
        };
        for script in [
            "tasks.jar.get().apply { from(\"assets/logo.png\") }",
            "spec?.apply { from(\"a\") }",
            "copySpec\n    .apply { from(\"a\") }",
            "myproject.apply { from(\"a\") }",
        ] {
            assert_eq!(targets(script), 0, "{script}");
        }
        for script in [
            "apply { from(\"a\") }",
            "project.apply { from(\"a\") }",
            "rootProject.apply { from(\"a\") }",
        ] {
            assert_eq!(targets(script), 1, "{script}");
        }
    }

    #[test]
    fn an_incomplete_lookup_fails_closed_beside_an_ancestor_root() {
        let catalog = "[libraries]\nsecret = \"com.acme:secret:1.0\"\n";
        let (_dir, root) = project(&[
            ("settings.gradle", ""),
            ("other/settings.gradle", ""),
            ("shared/libs.versions.toml", catalog),
            ("gradle/libs.versions.toml", catalog),
        ]);
        std::fs::create_dir(root.join(".git")).unwrap();
        let exhausted = SettingsCatalogCache::new();
        exhausted.exhaust_budget();
        assert_eq!(
            source_with(&root.join("shared/libs.versions.toml"), &exhausted),
            DependencySource::UnresolvedRepository
        );
        assert_eq!(
            source_with(&root.join("gradle/libs.versions.toml"), &exhausted),
            DependencySource::Registry,
            "the root's own default catalog"
        );
    }

    /// Filters of the plugin classpath are skipped on purpose, not unbound.
    #[test]
    fn filters_in_skipped_blocks_do_not_fail_closed() {
        let classpath = "buildscript { repositories { maven { url 'https://p.example/m2'; content { includeGroup 'com.acme' } } } }\n";
        let plugins = "pluginManagement { repositories { maven { url 'https://p.example/m2'; content { includeGroup 'com.acme' } } } }\n";
        let (_dir, root) = project(&[
            ("settings.gradle", plugins),
            ("build.gradle", classpath),
            ("app/build.gradle", &format!("{classpath}{SCRIPT}")),
        ]);
        assert_eq!(
            source(&root.join("app/build.gradle")),
            DependencySource::Registry
        );
    }

    #[test]
    fn an_incomplete_lookup_spares_a_catalog_its_ancestor_root_declares() {
        let (_dir, root) = project(&[
            (
                "settings.gradle",
                "dependencyResolutionManagement { versionCatalogs { create('l') { from(files('shared/libs.versions.toml')) } } }\n",
            ),
            ("other/settings.gradle", ""),
            (
                "shared/libs.versions.toml",
                "[libraries]\nsecret = \"com.acme:secret:1.0\"\n",
            ),
        ]);
        std::fs::create_dir(root.join(".git")).unwrap();
        let exhausted = SettingsCatalogCache::new();
        exhausted.exhaust_budget();
        assert_eq!(
            source_with(&root.join("shared/libs.versions.toml"), &exhausted),
            DependencySource::Registry
        );
    }

    /// The source of the dependency when `buildSrc` and an included build hold `sources` each.
    fn source_with_build_logic(sources: [usize; 2]) -> DependencySource {
        let (_dir, root) = project(&[
            (
                "settings.gradle",
                "pluginManagement { includeBuild('logic') }\n",
            ),
            ("app/build.gradle", SCRIPT),
        ]);
        for (build, count) in ["buildSrc", "logic"].into_iter().zip(sources) {
            for i in 0..count {
                write(&root.join(format!("{build}/src/main/kotlin/F{i}.kt")), "");
            }
        }
        source(&root.join("app/build.gradle"))
    }

    #[test]
    fn build_logic_sources_past_the_per_parse_cap_fail_closed() {
        let half = MAX_BUILD_LOGIC_SOURCES / 2;
        assert_eq!(
            source_with_build_logic([half, half]),
            DependencySource::Registry
        );
        assert_eq!(
            source_with_build_logic([half, half + 1]),
            DependencySource::UnresolvedRepository
        );
        assert_eq!(
            source_with_build_logic([MAX_BUILD_LOGIC_SOURCES + 1, 0]),
            DependencySource::UnresolvedRepository
        );
    }

    #[test]
    fn walked_directories_past_the_cap_fail_closed_until_removed() {
        let (_dir, root) = project(&[("settings.gradle", ""), ("app/build.gradle", SCRIPT)]);
        let main = root.join("buildSrc/src/main");
        // With `buildSrc`, `src` and `main` themselves this is one past the cap.
        for i in 0..MAX_WALK_DIRECTORIES - 2 {
            std::fs::create_dir_all(main.join(format!("p{i}"))).unwrap();
        }
        let cache = GradlePropertiesCache::new();
        let build = root.join("buildSrc");
        assert_eq!(cache.build_logic(&build).gap, Some(ListingGap::Budget));
        assert_closed(&root);

        std::fs::remove_dir(main.join("p0")).unwrap();
        assert_eq!(cache.build_logic(&build).gap, None);
        assert_eq!(
            source(&root.join("app/build.gradle")),
            DependencySource::Registry
        );
    }

    #[test]
    fn a_listing_is_taken_again_after_a_source_is_added() {
        let (_dir, root) = project(&[("buildSrc/src/main/groovy/a.gradle", "")]);
        let cache = GradlePropertiesCache::new();
        let build = root.join("buildSrc");
        assert_eq!(cache.build_logic(&build).sources.len(), 1);
        std::thread::sleep(std::time::Duration::from_millis(20));
        write(&build.join("src/main/groovy/b.gradle"), "");
        assert_eq!(cache.build_logic(&build).sources.len(), 2);
    }

    const PRIVATE_FILTER_SOURCE: &str = "fun f(p: Project) { p.repositories { maven { url = uri(\"https://p.example/m2\"); content { includeGroup(\"com.acme\") } } } }\n";

    fn private_registry() -> DependencySource {
        DependencySource::CustomRegistry {
            url: "https://p.example/m2".into(),
        }
    }

    /// #2436: an included parent directory is walked through its declared projects only.
    #[test]
    fn an_included_parent_directory_is_walked_by_its_declared_projects() {
        let (_dir, root) = project(&[
            ("settings.gradle", "include ':plugin'\n"),
            ("plugin/src/main/kotlin/Repos.kt", PRIVATE_FILTER_SOURCE),
            (
                "samples/app/settings.gradle",
                "pluginManagement { includeBuild('../..') }\n",
            ),
            ("samples/app/build.gradle", SCRIPT),
        ]);
        for i in 0..=MAX_WALK_DIRECTORIES {
            write(&root.join(format!("docs/d{i}/page.md")), "");
        }

        assert_eq!(
            source(&root.join("samples/app/build.gradle")),
            private_registry()
        );
    }

    /// #2436: the declared projects of an included build are all walked, with their remaps, and
    /// sources outside them are not.
    #[test]
    fn an_included_builds_projects_and_remaps_are_walked() {
        for (settings, project_dir) in [
            ("include(':convention')\n", "convention"),
            ("include ':a:b'\n", "a/b"),
            (
                "include(':convention')\nproject(':convention').projectDir = file('logic/impl')\n",
                "logic/impl",
            ),
            ("includeFlat 'sibling'\n", "../sibling"),
        ] {
            let (_dir, root) = project(&[
                (
                    "settings.gradle",
                    "pluginManagement { includeBuild('build-logic') }\n",
                ),
                ("app/build.gradle", SCRIPT),
            ]);
            let logic = root.join("build-logic");
            write(&logic.join("settings.gradle"), settings);
            // `includeFlat` projects live next to the build, i.e. in `root`.
            let target = logic.join(project_dir);
            write(
                &fs_probe::lexically_normalize(&target)
                    .unwrap()
                    .join("src/main/kotlin/Repos.kt"),
                PRIVATE_FILTER_SOURCE,
            );

            assert_eq!(
                source(&root.join("app/build.gradle")),
                private_registry(),
                "{settings}"
            );
        }
    }

    /// #2436: a project the settings file does not declare is not part of the build.
    #[test]
    fn an_undeclared_directory_of_an_included_build_is_not_walked() {
        let (_dir, root) = project(&[
            (
                "settings.gradle",
                "pluginManagement { includeBuild('build-logic') }\n",
            ),
            ("build-logic/settings.gradle", "include(':convention')\n"),
            (
                "build-logic/other/src/main/kotlin/Repos.kt",
                PRIVATE_FILTER_SOURCE,
            ),
            ("app/build.gradle", SCRIPT),
        ]);

        assert_eq!(
            source(&root.join("app/build.gradle")),
            DependencySource::Registry
        );
    }

    /// #2436: computed projects leave the layout unknown, so every `src/main` is walked.
    #[test]
    fn computed_includes_fall_back_to_the_full_walk() {
        let (_dir, root) = project(&[
            (
                "settings.gradle",
                "pluginManagement { includeBuild('build-logic') }\n",
            ),
            ("build-logic/settings.gradle", "include(*['a', 'b'])\n"),
            (
                "build-logic/other/src/main/kotlin/Repos.kt",
                PRIVATE_FILTER_SOURCE,
            ),
            ("app/build.gradle", SCRIPT),
        ]);

        assert_eq!(source(&root.join("app/build.gradle")), private_registry());
    }

    /// #2436: the includeBuilds of an included build are build logic too.
    #[test]
    fn builds_included_by_an_included_build_are_walked() {
        let (_dir, root) = project(&[
            (
                "settings.gradle",
                "pluginManagement { includeBuild('build-logic') }\n",
            ),
            (
                "build-logic/settings.gradle",
                "includeBuild('../shared-logic')\n",
            ),
            (
                "shared-logic/src/main/kotlin/Repos.kt",
                PRIVATE_FILTER_SOURCE,
            ),
            ("app/build.gradle", SCRIPT),
        ]);

        assert_eq!(source(&root.join("app/build.gradle")), private_registry());
    }

    /// #2430: the Now in Android layout, where the convention plugins sit in a project that
    /// the included build's settings file includes and the included build has no root script.
    #[test]
    fn a_convention_plugin_project_of_a_top_level_included_build_is_walked() {
        let (_dir, root) = project(&[
            ("settings.gradle.kts", "includeBuild(\"build-logic\")\n"),
            (
                "build-logic/settings.gradle.kts",
                "rootProject.name = \"build-logic\"\ninclude(\":convention\")\n",
            ),
            (
                "build-logic/convention/build.gradle.kts",
                "plugins {\n    `kotlin-dsl`\n}\n",
            ),
            (
                "build-logic/convention/src/main/kotlin/Repos.kt",
                PRIVATE_FILTER_SOURCE,
            ),
            ("app/build.gradle", SCRIPT),
        ]);

        assert_eq!(source(&root.join("app/build.gradle")), private_registry());
    }

    /// #2430: an included build whose layout is unknown (computed or over a cap) is walked as
    /// build logic, so its private filter is neither missed nor leaked.
    #[test]
    fn an_included_build_with_an_unknown_layout_is_treated_as_a_plugin_build() {
        let extra: String = (0..300).fold(String::new(), |mut all, i| {
            all.push_str(&format!("include(\":extra{i}\")\n"));
            all
        });
        let (_dir, root) = project(&[
            ("settings.gradle.kts", "includeBuild(\"build-logic\")\n"),
            (
                "build-logic/settings.gradle.kts",
                &format!("include(\":convention\")\n{extra}"),
            ),
            (
                "build-logic/convention/build.gradle.kts",
                "plugins {\n    `kotlin-dsl`\n}\n",
            ),
            (
                "build-logic/convention/src/main/kotlin/Repos.kt",
                PRIVATE_FILTER_SOURCE,
            ),
            ("app/build.gradle", SCRIPT),
        ]);

        assert_eq!(source(&root.join("app/build.gradle")), private_registry());
    }

    /// An included build walked for want of a known layout that exhausts the scan budget is
    /// reported under its own path, so a blocked document can be traced to it.
    #[test]
    fn a_budget_gap_of_an_included_build_names_that_build() {
        let (_dir, root) = project(&[
            ("settings.gradle", "includeBuild('build-logic')\n"),
            ("build-logic/settings.gradle", "include(*names)\n"),
            (
                "build-logic/build.gradle",
                "plugins { id 'java-gradle-plugin' }\n",
            ),
        ]);
        let build = root.join("build-logic");
        for i in 0..=MAX_WALK_DIRECTORIES {
            std::fs::create_dir_all(build.join(format!("src/main/p{i}"))).unwrap();
        }
        let manifest = root.join("app/build.gradle");
        let cache = GradlePropertiesCache::new();
        let catalogs = SettingsCatalogCache::new();
        let mut collector = Collector::new(
            &manifest,
            &cache,
            &catalogs,
            RepositoryListing::Absent,
            GradleRemoteScriptsSetting::FailClosed,
        );

        collector.build(&root, &root.join("app"));

        let reason = GoverningGap::WalkBudget(PathBuf::new()).reason();
        assert!(collector.failed_closed);
        assert!(
            !cache.first_warning(&build, reason),
            "the gap was not reported under the included build"
        );
    }

    /// #2430: every spelling of a plugin development plugin marks a plugin build; a composite
    /// library build is left alone.
    #[test]
    fn only_plugin_development_builds_are_walked_when_included_at_the_top_level() {
        for (script, name, expected) in [
            (
                "plugins { id 'java-gradle-plugin' }\n",
                "build.gradle",
                private_registry(),
            ),
            (
                "plugins { id(\"java-gradle-plugin\") }\n",
                "build.gradle.kts",
                private_registry(),
            ),
            (
                "plugins { id 'groovy-gradle-plugin' }\n",
                "build.gradle",
                private_registry(),
            ),
            (
                "gradlePlugin { plugins { } }\n",
                "build.gradle.kts",
                private_registry(),
            ),
            (
                "plugins { id 'java-library' }\n",
                "build.gradle",
                DependencySource::Registry,
            ),
            (
                "// kotlin-dsl\ngradlePluginPortal()\n",
                "build.gradle",
                DependencySource::Registry,
            ),
        ] {
            let (_dir, root) = project(&[
                ("settings.gradle", "includeBuild('build-logic')\n"),
                (
                    "build-logic/src/main/kotlin/Repos.kt",
                    PRIVATE_FILTER_SOURCE,
                ),
                ("app/build.gradle", SCRIPT),
            ]);
            write(&root.join("build-logic").join(name), script);

            assert_eq!(source(&root.join("app/build.gradle")), expected, "{script}");
        }
    }

    /// #2431: a project relocated with `projectDir` is governed by its logical parents.
    #[test]
    fn a_relocated_project_is_governed_by_its_logical_parent_scripts() {
        for remap in [
            "project(':parent:child').projectDir = file('modules/child')",
            "project(\":parent:child\").projectDir = File(settingsDir, \"modules/child\")",
            "project(':parent:child').projectDir = new File(rootDir, 'modules/child')",
        ] {
            let (_dir, root) = project(&[
                (
                    "settings.gradle",
                    &format!("include(':parent:child')\n{remap}\n"),
                ),
                (
                    "parent/build.gradle",
                    "subprojects { repositories { maven { url 'https://p.example/m2'; content { includeGroup 'com.acme' } } } }\n",
                ),
                ("modules/child/build.gradle", SCRIPT),
            ]);

            assert_eq!(
                source(&root.join("modules/child/build.gradle")),
                private_registry(),
                "{remap}"
            );
        }
    }

    /// #2429: an applied path held in a script variable or a project property is followed.
    #[test]
    fn computed_apply_paths_are_resolved_from_variables_and_properties() {
        let kotlin_script = "dependencies { implementation(\"com.acme:secret:1.0\") }\n";
        for (name, script, properties, expected) in [
            (
                "build.gradle",
                format!("def common = \"gradle/repos.gradle\"\napply from: common\n{SCRIPT}"),
                None,
                private_registry(),
            ),
            (
                "build.gradle.kts",
                format!(
                    "val common = \"gradle/repos.gradle\"\napply(from = common)\n{kotlin_script}"
                ),
                None,
                private_registry(),
            ),
            (
                "build.gradle",
                format!("def dir = 'gradle'\napply from: \"$rootDir/$dir/repos.gradle\"\n{SCRIPT}"),
                None,
                private_registry(),
            ),
            (
                "build.gradle",
                format!("apply from: reposScript\n{SCRIPT}"),
                Some("reposScript=gradle/repos.gradle\n"),
                private_registry(),
            ),
            (
                "build.gradle",
                format!("apply from: \"${{reposDir}}/repos.gradle\"\n{SCRIPT}"),
                Some("reposDir=gradle\n"),
                private_registry(),
            ),
            (
                "build.gradle",
                format!("apply from: reposScript\n{SCRIPT}"),
                None,
                DependencySource::Registry,
            ),
            (
                "build.gradle",
                format!("apply from: 'https://h.example/repos.gradle'\n{SCRIPT}"),
                None,
                DependencySource::UnresolvedRepository,
            ),
            (
                "build.gradle",
                format!("apply from: reposScript\n{SCRIPT}"),
                Some("reposScript=https://h.example/repos.gradle\n"),
                DependencySource::UnresolvedRepository,
            ),
        ] {
            let (_dir, root) = project(&[
                ("settings.gradle", ""),
                ("gradle/repos.gradle", FILTER),
                (name, &script),
            ]);
            if let Some(properties) = properties {
                write(&root.join("gradle.properties"), properties);
            }

            assert_eq!(source(&root.join(name)), expected, "{script}");
        }
    }

    /// #2432: a script a parse applied, or a build-logic source it listed, reroutes the files it
    /// governs when its filters change; an unrelated source does not.
    #[test]
    fn changes_to_applied_scripts_and_build_logic_sources_are_noticed() {
        let (_dir, root) = project(&[
            (
                "settings.gradle",
                "pluginManagement { includeBuild('logic') }\n",
            ),
            (
                "app/build.gradle",
                &format!("apply from: '../repos.gradle'\n{SCRIPT}"),
            ),
            ("repos.gradle", "// nothing yet\n"),
            ("logic/src/main/kotlin/Repos.kt", "class Repos\n"),
            ("app/src/main/kotlin/Unrelated.kt", "class Unrelated\n"),
        ]);
        let cache = GradlePropertiesCache::new();
        let manifest = root.join("app/build.gradle");
        let content = std::fs::read_to_string(&manifest).unwrap();
        parse_gradle_with_caches(
            &content,
            &Url::from_file_path(&manifest).unwrap(),
            &cache,
            &SettingsCatalogCache::new(),
        )
        .unwrap();
        let applied = root.join("repos.gradle");
        let logic = root.join("logic/src/main/kotlin/Repos.kt");
        let unrelated = root.join("app/src/main/kotlin/Unrelated.kt");

        assert!(!governing_filters_changed(&applied, &cache));
        assert!(!governing_filters_changed(&logic, &cache));
        std::thread::sleep(std::time::Duration::from_millis(20));
        write(&applied, FILTER);
        write(&logic, PRIVATE_FILTER_SOURCE);
        write(&unrelated, PRIVATE_FILTER_SOURCE);

        assert!(governing_filters_changed(&applied, &cache));
        assert!(governing_filters_changed(&logic, &cache));
        assert!(!governing_filters_changed(&unrelated, &cache));
        assert!(
            !governing_filters_changed(&applied, &cache),
            "unchanged since last asked"
        );
    }

    #[test]
    fn a_budget_skipped_settings_parse_fails_closed() {
        let (_dir, root) = project(&[
            ("other/settings.gradle", ""),
            (
                "shared/libs.versions.toml",
                "[libraries]\nsecret = \"com.acme:secret:1.0\"\n",
            ),
        ]);
        let exhausted = SettingsCatalogCache::new();
        exhausted.exhaust_budget();
        let path = root.join("shared/libs.versions.toml");
        assert_eq!(
            source_with(&path, &exhausted),
            DependencySource::UnresolvedRepository
        );
        assert_eq!(source(&path), DependencySource::Registry);
    }

    /// #2442: Gradle asks only the listed plugin repositories, so a private-only list keeps
    /// plugin ids off the public registries.
    #[test]
    fn private_only_plugin_repositories_keep_plugins_unchecked() {
        let sources = |repositories: &str| {
            let content = format!(
                "pluginManagement {{ repositories {{ {repositories} }} }}\nplugins {{ id 'com.corp.build' version '1.0' }}\n"
            );
            let masked = MaskedSource::new(&content, Dsl::Groovy);
            plugin_management_restrictions(&content, &masked, Dsl::Groovy).len()
        };
        for private in [
            "maven { url 'https://p.example/m2' }",
            "mavenLocal()",
            "maven { name = 'google'; url = repoUrl }",
            "exclusiveContent { forRepository { google() }; filter { includeGroup 'a' } }\n maven { url 'https://p.example/m2' }",
        ] {
            assert!(sources(private) > 0, "{private}");
        }
        for public in [
            "",
            "gradlePluginPortal()",
            "maven { url 'https://p.example/m2' }\n mavenCentral()",
            "google()",
        ] {
            assert_eq!(sources(public), 0, "{public}");
        }
    }

    /// #2526: `alias(...)` of a catalog plugin applies Compose, the standard multiplatform setup.
    #[test]
    fn compose_applied_through_a_catalog_alias_is_resolved() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("settings.gradle.kts"), "").unwrap();
        let build = root.join("build.gradle.kts");
        let content = "plugins { alias(libs.plugins.compose.multiplatform) }\ndependencies { implementation(compose.runtime) }\n";
        std::fs::write(&build, content).unwrap();
        let uri = Url::from_file_path(&build).unwrap();
        let unchecked = |content: &str| {
            parse_gradle_with_caches(
                content,
                &uri,
                &GradlePropertiesCache::new(),
                &SettingsCatalogCache::new(),
            )
            .unwrap()
            .invalid_declarations
            .len()
        };
        let catalog = root.join("gradle/libs.versions.toml");
        std::fs::create_dir(root.join("gradle")).unwrap();

        assert_eq!(unchecked(content), 1, "no catalog");
        for (text, expected) in [
            (
                "[plugins]\ncompose-multiplatform = { id = \"org.jetbrains.compose\", version = \"1.7.0\" }\n",
                0,
            ),
            (
                "[plugins]\ncompose_multiplatform = \"org.jetbrains.compose:1.7.0\"\n",
                0,
            ),
            (
                "[plugins]\ncompose-multiplatform = { id = \"org.example.other\" }\n",
                1,
            ),
            ("[plugins\n", 1),
        ] {
            std::fs::write(&catalog, text).unwrap();
            assert_eq!(unchecked(content), expected, "{text}");
        }
        std::fs::write(
            &catalog,
            "[plugins]\ncompose-multiplatform = \"org.jetbrains.compose:1.7.0\"\n",
        )
        .unwrap();
        let deferred = content.replace("multiplatform) }", "multiplatform) apply false }");
        assert_eq!(unchecked(&deferred), 1);
    }
    /// A catalog outside the build that declares it takes that build's plugin repositories.
    #[test]
    fn catalog_plugins_follow_the_declaring_build() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::create_dir_all(root.join("app")).unwrap();
        std::fs::create_dir_all(root.join("catalogs")).unwrap();
        std::fs::write(
            root.join("app/settings.gradle"),
            "pluginManagement { repositories { maven { url 'https://p.example/m2' } } }\ndependencyResolutionManagement { versionCatalogs { shared { from(files('../catalogs/shared.versions.toml')) } } }\n",
        )
        .unwrap();
        let catalog = root.join("catalogs/shared.versions.toml");
        let content = "[plugins]\ncorp = \"com.corp.build:1.0\"\n";
        std::fs::write(&catalog, content).unwrap();

        assert_eq!(
            sources_of(&catalog, content),
            [DependencySource::UnresolvedRepository]
        );
    }

    /// The catalog is read once per parse, however many aliases the script applies.
    #[test]
    fn plugin_aliases_read_the_catalog_once() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("gradle")).unwrap();
        std::fs::write(root.join("settings.gradle.kts"), "").unwrap();
        std::fs::write(root.join("gradle/libs.versions.toml"), "[plugins]\n").unwrap();
        let build = root.join("build.gradle.kts");
        std::fs::write(&build, "").unwrap();
        let uri = Url::from_file_path(&build).unwrap();
        let reads = |aliases: usize| {
            let content = format!(
                "plugins {{\n{}}}\ndependencies {{ implementation(compose.runtime) }}\n",
                "alias(libs.plugins.x)\n".repeat(aliases)
            );
            let (cache, catalogs) = (GradlePropertiesCache::new(), SettingsCatalogCache::new());
            let handle = deps_core::fs_probe::ProbeHandle::default();
            let attachment = handle.attach();
            parse_gradle_with_caches(&content, &uri, &cache, &catalogs).unwrap();
            drop(attachment);
            handle.counts().reads
        };

        assert_eq!(reads(200), reads(1));
    }
}
