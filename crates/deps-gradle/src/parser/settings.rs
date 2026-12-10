//! Parser for settings.gradle and settings.gradle.kts files.
//!
//! Extracts plugin declarations and the version catalogs the settings file declares.

use crate::parser::mask::{Masked, MaskedSource};
use crate::parser::notation::{Dsl, is_name_byte, literal_arguments};
use crate::parser::plugins::{PluginScope, collect_plugins};
use crate::parser::{
    BlockKeyword, GradleParseResult, find_blocks, find_matching_brace, statement_end, word_ends,
};
use crate::settings_catalogs::{DeclaredCatalogFile, DeclaredCatalogs, MAX_DECLARED_CATALOGS};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use url::Url;

/// Catalog files a settings file declares inside its `versionCatalogs { }` blocks, capped at
/// [`MAX_DECLARED_CATALOGS`].
///
/// Comments and string literals are not code, so a declaration inside one is ignored; a `from(`
/// call may span lines; coordinate sources (`from("g:a:v")`) and unsafe paths are ignored.
pub(crate) fn declared_catalog_files(content: &str, dsl: Dsl) -> DeclaredCatalogs {
    // Kotlin block comments nest (#2413): comments are blanked per DSL before scanning.
    let masked = MaskedSource::new(content, dsl);
    let source = masked.view();
    let mut declared = DeclaredCatalogs::default();
    declare_catalog_names(source, &mut declared);
    'scan: for block in find_blocks(source.structure, BlockKeyword::VersionCatalogs) {
        let Some(close) = block.close else {
            break;
        };
        let body = source.slice(block.open..close);
        for end in word_ends(body.structure, "from") {
            let path = files_argument(body.code, end).and_then(DeclaredCatalogFile::parse);
            if let Some(file) = path
                && !declared.insert(file)
            {
                break 'scan;
            }
        }
    }
    if declared.is_truncated() {
        tracing::warn!(
            cap = MAX_DECLARED_CATALOGS,
            "settings file declares more version catalogs than the cap; the rest are ignored"
        );
    }
    declared
}

/// Records the accessor names of the version catalogs the settings file declares, and the name
/// it gives the default `gradle/libs.versions.toml` catalog.
fn declare_catalog_names(source: Masked<'_>, declared: &mut DeclaredCatalogs) {
    for end in word_ends(source.structure, "defaultLibrariesExtensionName") {
        let rest = source.code.get(end..).unwrap_or_default().trim_start();
        let rest = rest.strip_prefix(".set").unwrap_or(rest).trim_start();
        let rest = rest.strip_prefix(['=', '(']).unwrap_or(rest).trim_start();
        if let Some(name) = quoted(rest) {
            declared.set_default_name(name);
        }
    }
    for end in word_ends(source.structure, "versionCatalogs") {
        let rest = source.structure.get(end..).unwrap_or_default().trim_start();
        let at = source.structure.len() - rest.len();
        let body = if rest.starts_with('{') {
            let close = find_matching_brace(source.structure, at);
            at + 1..close.unwrap_or(source.structure.len())
        } else if rest.starts_with('.') {
            at..source
                .structure
                .len()
                .min(statement_end(source.structure, at + 1))
        } else {
            continue;
        };
        collect_catalog_names(source.slice(body), declared);
    }
}

fn collect_catalog_names(body: Masked<'_>, declared: &mut DeclaredCatalogs) {
    for call in ["create", "register", "maybeCreate"] {
        for end in word_ends(body.structure, call) {
            let name = literal_arguments(body.code, end)
                .and_then(|spans| body.code.get(spans.first()?.clone()));
            if let Some(name) = name {
                declared.insert_name(name);
            }
        }
    }
    // Groovy's `name { }` and Kotlin's `val name by creating`, directly inside the block.
    let mut depth = 0usize;
    let mut word_start = None;
    let mut last_word = "";
    let mut previous_word = "";
    for (at, byte) in body.structure.bytes().chain(*b" ").enumerate() {
        if is_name_byte(byte) {
            word_start.get_or_insert(at);
            continue;
        }
        if let Some(start) = word_start.take() {
            let word = body.structure.get(start..at).unwrap_or_default();
            if depth == 0 && matches!(word, "creating" | "registering") && last_word == "by" {
                declared.insert_name(previous_word);
            }
            previous_word = last_word;
            last_word = word;
        }
        match byte {
            b'{' => {
                if depth == 0 && !matches!(last_word, "creating" | "registering" | "") {
                    let head = body.structure.get(..at).unwrap_or_default().trim_end();
                    if head.ends_with(last_word) {
                        declared.insert_name(last_word);
                    }
                }
                depth += 1;
            }
            b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
}

/// The text of the string literal `value` starts with.
fn quoted(value: &str) -> Option<&str> {
    let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    value.get(1..)?.split_once(quote).map(|(text, _)| text)
}

/// Most projects a settings file may declare before its layout counts as unknown.
const MAX_SETTINGS_PROJECTS: usize = 256;
/// Most segments of one project path; a longer one leaves the layout unknown.
const MAX_PROJECT_SEGMENTS: usize = 32;
/// Most distinct project directories of one build before its layout counts as unknown.
const MAX_PROJECT_DIRS: usize = 512;
/// Bytes before a `projectDir` that are searched for its receiver.
const RECEIVER_LOOKBEHIND: usize = 512;

/// The path of a Gradle project, such as `:app:ui`, as plain directory names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ProjectName(Vec<String>);

impl ProjectName {
    /// `None` when a segment is not a plain directory name (empty path, `.`, `..`, a separator
    /// or an interpolation).
    fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split(':').filter(|segment| !segment.is_empty());
        let segments: Vec<String> = parts
            .by_ref()
            .take(MAX_PROJECT_SEGMENTS)
            .map(str::to_owned)
            .collect();
        if parts.next().is_some() {
            return None;
        }
        let plain = |segment: &String| {
            !matches!(segment.as_str(), "." | "..")
                && !segment.contains(['/', '\\', '$', '*'])
                && !segment.chars().any(char::is_control)
        };
        (!segments.is_empty() && segments.iter().all(plain)).then_some(Self(segments))
    }

    /// The enclosing projects, nearest first, without the root project.
    fn parents(&self) -> impl Iterator<Item = Self> + '_ {
        (1..self.0.len())
            .rev()
            .filter_map(|len| Some(Self(self.0.get(..len)?.to_vec())))
    }

    fn relative_dir(&self) -> PathBuf {
        self.0.iter().collect()
    }
}

/// How a project's default directory is derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Placement {
    /// `include`: below the root project directory.
    Nested,
    /// `includeFlat`: next to the root project directory.
    Flat,
}

/// A directory named in a settings file, as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum ProjectPath {
    Literal(PathBuf),
    /// Computed, so unknown.
    Dynamic,
}

/// The projects a settings file declares by literal `include`, `includeFlat` and
/// `project(':x').projectDir = ...` statements.
#[derive(Debug, Default, Hash)]
pub(crate) struct SettingsProjects {
    includes: Vec<(ProjectName, Placement)>,
    remaps: Vec<(ProjectName, ProjectPath)>,
    /// Some declaration is computed or past a limit: the layout is unknown.
    dynamic: bool,
    /// A declaration went past [`MAX_SETTINGS_PROJECTS`], [`MAX_PROJECT_SEGMENTS`] or
    /// [`MAX_PROJECT_DIRS`], which was reported.
    over_limit: bool,
}

impl SettingsProjects {
    /// The directory of `name` in the build rooted at `root`; `None` when a remap computes it.
    fn dir_of(&self, root: &Path, name: &ProjectName, placement: Placement) -> Option<PathBuf> {
        let remap = self
            .remaps
            .iter()
            .rev()
            .find(|(remapped, _)| remapped == name);
        let relative = match remap {
            Some((_, ProjectPath::Literal(path))) => path.clone(),
            Some((_, ProjectPath::Dynamic)) => return None,
            None => match placement {
                Placement::Nested => name.relative_dir(),
                Placement::Flat => Path::new("..").join(name.relative_dir()),
            },
        };
        deps_core::fs_probe::lexically_normalize(&root.join(relative))
    }

    /// Every project directory of the build rooted at `root`, the root first, with the implicit
    /// parents of nested paths; `None` when the layout is unknown.
    pub(crate) fn project_dirs(&self, root: &Path) -> Option<Vec<PathBuf>> {
        if self.dynamic {
            return None;
        }
        let mut dirs = vec![root.to_path_buf()];
        let mut known: HashSet<PathBuf> = dirs.iter().cloned().collect();
        for (name, placement) in &self.includes {
            let parents = name.parents().map(|parent| (parent, Placement::Nested));
            for (project, placement) in std::iter::once((name.clone(), *placement)).chain(parents) {
                let dir = self.dir_of(root, &project, placement)?;
                if known.insert(dir.clone()) {
                    if dirs.len() >= MAX_PROJECT_DIRS {
                        tracing::warn!(
                            cap = MAX_PROJECT_DIRS,
                            "settings file declares more project directories than the cap; its layout is treated as unknown"
                        );
                        return None;
                    }
                    dirs.push(dir);
                }
            }
        }
        Some(dirs)
    }

    /// The directories of the logical parents of a project relocated to a directory containing
    /// or equal to `dir` (#2431), nearest first.
    pub(crate) fn logical_parent_dirs(&self, root: &Path, dir: &Path) -> Vec<PathBuf> {
        let mut parents = Vec::new();
        let mut known = HashSet::new();
        for (name, path) in &self.remaps {
            let ProjectPath::Literal(path) = path else {
                continue;
            };
            let relocated = deps_core::fs_probe::lexically_normalize(&root.join(path));
            if relocated.is_none_or(|relocated| !dir.starts_with(relocated)) {
                continue;
            }
            for parent in name.parents() {
                let parent_dir = self.dir_of(root, &parent, Placement::Nested);
                if let Some(parent_dir) = parent_dir
                    && known.insert(parent_dir.clone())
                {
                    parents.push(parent_dir);
                }
            }
        }
        parents
    }

    fn exceed_limit(&mut self) {
        self.dynamic = true;
        self.over_limit = true;
    }

    fn declare(&mut self, names: Option<Vec<&str>>, placement: Placement) {
        let Some(names) = names else {
            self.dynamic = true;
            return;
        };
        for text in names {
            let name = ProjectName::parse(text)
                .filter(|name| placement == Placement::Nested || name.0.len() == 1);
            match name {
                Some(name) if self.includes.len() < MAX_SETTINGS_PROJECTS => {
                    self.includes.push((name, placement));
                }
                Some(_) => self.exceed_limit(),
                None => self.dynamic = true,
            }
        }
    }
}

/// Reads the projects a settings file declares.
pub(crate) fn settings_projects(source: Masked<'_>) -> SettingsProjects {
    let mut projects = SettingsProjects::default();
    for (word, placement) in [
        ("include", Placement::Nested),
        ("includeFlat", Placement::Flat),
    ] {
        for end in word_ends(source.structure, word) {
            let names = literal_arguments(source.code, end).map(|spans| {
                spans
                    .into_iter()
                    .filter_map(|span| source.code.get(span))
                    .collect()
            });
            projects.declare(names, placement);
        }
    }
    for end in word_ends(source.structure, "projectDir") {
        match project_dir_assignment(source.code, end) {
            ProjectDirStatement::Remap(name, path) => {
                if projects.remaps.len() < MAX_SETTINGS_PROJECTS {
                    projects.remaps.push((name, path));
                } else {
                    projects.exceed_limit();
                }
            }
            ProjectDirStatement::Unknown => projects.dynamic = true,
            ProjectDirStatement::NotAnAssignment | ProjectDirStatement::Root => {}
        }
    }
    if projects.over_limit {
        tracing::warn!(
            cap = MAX_SETTINGS_PROJECTS,
            "settings file declares more projects or relocations than the cap; its layout is treated as unknown"
        );
    }
    projects
}

enum ProjectDirStatement {
    Remap(ProjectName, ProjectPath),
    /// An assignment to the directory of a project that cannot be named.
    Unknown,
    /// `rootProject.projectDir = ...`, which moves no declared project.
    Root,
    NotAnAssignment,
}

/// Reads `<receiver>.projectDir = <value>` where `after_word` ends the word `projectDir`.
fn project_dir_assignment(code: &str, after_word: usize) -> ProjectDirStatement {
    let value = code.get(after_word..).unwrap_or_default().trim_start();
    let Some(value) = value
        .strip_prefix('=')
        .filter(|rest| !rest.starts_with('='))
    else {
        return ProjectDirStatement::NotAnAssignment;
    };
    // Only a bounded window is read back, so many `projectDir` words stay linear.
    let word_start = after_word - "projectDir".len();
    let head = code
        .get(code.floor_char_boundary(word_start.saturating_sub(RECEIVER_LOOKBEHIND))..word_start)
        .unwrap_or_default()
        .trim_end();
    let Some(receiver) = head
        .strip_suffix('.')
        .map(|receiver| receiver.strip_suffix('?').unwrap_or(receiver))
    else {
        return ProjectDirStatement::NotAnAssignment;
    };
    if receiver.ends_with("rootProject") {
        return ProjectDirStatement::Root;
    }
    let named = receiver.strip_suffix(')').and_then(|call| {
        let (callee, argument) = call.rsplit_once('(')?;
        let callee = callee.trim_end();
        let is_project = ["project", "findProject"].iter().any(|name| {
            callee
                .strip_suffix(name)
                .is_some_and(|head| !head.bytes().next_back().is_some_and(is_name_byte))
        });
        let argument = argument.trim();
        let text = quoted(argument).filter(|text| argument.len() == text.len() + 2)?;
        is_project.then(|| ProjectName::parse(text)).flatten()
    });
    match named {
        Some(name) => ProjectDirStatement::Remap(name, directory_value(value.trim_start())),
        None => ProjectDirStatement::Unknown,
    }
}

/// The directory a `file("x")`, `File(settingsDir, "x")` or `new File(rootDir, "x")` value
/// names; anything computed is [`ProjectPath::Dynamic`].
fn directory_value(value: &str) -> ProjectPath {
    let value = value
        .strip_prefix("new")
        .filter(|rest| rest.starts_with(char::is_whitespace))
        .map_or(value, str::trim_start);
    let Some(arguments) = ["file", "File"]
        .iter()
        .find_map(|call| value.strip_prefix(call))
        .and_then(|rest| rest.trim_start().strip_prefix('('))
    else {
        return ProjectPath::Dynamic;
    };
    let arguments = arguments.trim_start();
    let literal = if arguments.starts_with(['"', '\'']) {
        arguments
    } else {
        let Some((base, rest)) = arguments.split_once(',') else {
            return ProjectPath::Dynamic;
        };
        let known_base = matches!(
            base.trim(),
            "settingsDir"
                | "rootDir"
                | "settings.settingsDir"
                | "settings.rootDir"
                | "rootProject.projectDir"
        );
        if !known_base {
            return ProjectPath::Dynamic;
        }
        rest.trim_start()
    };
    let Some(mut text) = super::governing::leading_literal(literal) else {
        return ProjectPath::Dynamic;
    };
    if let Some((rest, _)) = super::governing::directory_prefix(text) {
        text = rest;
    }
    if text.is_empty() || text.contains('$') || text.contains("://") {
        return ProjectPath::Dynamic;
    }
    ProjectPath::Literal(PathBuf::from(text))
}

/// The path of `files("path")` following a `from` that ends at `after_from`, as in
/// `from(files("path"))` or `from files('path')`.
fn files_argument(code: &str, after_from: usize) -> Option<&str> {
    let rest = code.get(after_from..)?.trim_start();
    let rest = rest.strip_prefix('(').unwrap_or(rest).trim_start();
    let rest = rest.strip_prefix("files")?.trim_start();
    if !rest.starts_with('(') {
        return None;
    }
    let at = code.len() - rest.len();
    match literal_arguments(code, at)?.as_slice() {
        [path] => code.get(path.clone()),
        _ => None,
    }
}

/// Parses the `plugins { }` blocks of settings.gradle / settings.gradle.kts, both the top-level
/// one and `pluginManagement`'s.
///
/// Unrecognized statements are skipped.
#[must_use]
pub fn parse_settings(content: &str, uri: &Url) -> GradleParseResult {
    let dsl = Dsl::of_script(std::path::Path::new(uri.path()));
    let masked = MaskedSource::new(content, dsl);
    let mut budget = deps_core::DependencyBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);
    let mut result = GradleParseResult {
        dependencies: Vec::new(),
        uri: uri.clone(),
        dependency_truncation: None,
        invalid_declarations: Vec::new(),
        dynamic_watches: Vec::new(),
    };
    collect_plugins(
        content,
        masked.view(),
        PluginScope::Settings,
        &mut budget,
        &mut result,
    );
    result.dependency_truncation = budget.truncation();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_uri(name: &str) -> Url {
        deps_core::test_util::test_uri(&format!("/project/{name}"))
    }

    fn declares(settings: &str, path: &str) -> bool {
        declared_catalog_files(settings, Dsl::Kotlin).contains(std::path::Path::new(path))
    }

    /// #2465: text inside a triple-quoted string is not a declaration.
    #[test]
    fn declarations_inside_a_triple_quoted_string_are_ignored() {
        let settings = "val doc = \"\"\"\n \" versionCatalogs { create(\"x\") { from(files(\"ghost.toml\")) } }\n\"\"\"\n";

        assert!(!declares(settings, "ghost.toml"));
    }

    /// #2442: a top-level `plugins { }` of a settings file declares plugins too.
    #[test]
    fn top_level_settings_plugins_are_read() {
        let result = parse_settings(
            "plugins {\n    id(\"a.b\") version \"1.0\"\n}\n",
            &make_uri("settings.gradle.kts"),
        );

        assert_eq!(result.dependencies[0].name, "a.b:a.b.gradle.plugin");
    }

    fn project_dirs(settings: &str) -> Option<Vec<std::path::PathBuf>> {
        let root = std::env::temp_dir().join("settings-projects-root");
        let masked = MaskedSource::new(settings, Dsl::Kotlin);
        let dirs = settings_projects(masked.view()).project_dirs(&root)?;
        Some(
            dirs.iter()
                .map(|dir| dir.strip_prefix(&root).unwrap().to_path_buf())
                .collect(),
        )
    }

    fn relative(paths: &[&str]) -> Option<Vec<std::path::PathBuf>> {
        Some(paths.iter().map(std::path::PathBuf::from).collect())
    }

    /// #2436: literal includes, implicit parents, flat includes and remaps give the project
    /// directories; computed ones leave the layout unknown.
    #[test]
    fn declared_projects_give_their_directories() {
        assert_eq!(project_dirs(""), relative(&[""]));
        assert_eq!(
            project_dirs("include(\":app\", \":libs:core\")\ninclude 'tools'\n"),
            relative(&["", "app", "libs/core", "libs", "tools"])
        );
        assert_eq!(
            project_dirs(
                "include(\":a\")\nproject(\":a\").projectDir = file(\"modules/a\")\nrootProject.projectDir = file(\"x\")\n"
            ),
            relative(&["", "modules/a"])
        );
    }

    /// Settings files built to be expensive finish in bounded time and leave the layout unknown.
    #[test]
    fn adversarial_settings_files_are_read_in_bounded_time() {
        let deep = format!("include(\"{}\")\n", ":a".repeat(2000));
        let repeated = |count: usize, line: &dyn Fn(usize) -> String| {
            (0..count).fold(String::new(), |mut all, i| {
                all.push_str(&line(i));
                all
            })
        };
        let wide = repeated(200, &|i| format!("include(\":p{i}:q:r\")\n"));
        let remaps = repeated(300, &|i| {
            format!("project(\":p{i}\").projectDir = file(\"m{i}\")\n")
        });
        let lookbehind = ").projectDir = 1\n".repeat(50_000);
        for (name, settings) in [
            ("deep", deep),
            ("wide", wide),
            ("remaps", remaps),
            ("lookbehind", lookbehind),
        ] {
            // Without the segment, directory and remap caps these are slow or unbounded; no
            // wall-clock bound is asserted. The lookbehind has its own test below.
            assert_eq!(project_dirs(&settings), None, "{name}");
        }
    }

    /// The receiver of `projectDir` is searched for in a bounded window only: a project path
    /// that starts further back than the window leaves the layout unknown.
    #[test]
    fn the_projectdir_receiver_is_read_within_its_window_only() {
        let layout = |name_len: usize| {
            let name = "a".repeat(name_len);
            project_dirs(&format!(
                "include(\":{name}\")\nproject(\":{name}\").projectDir = file(\"m\")\n"
            ))
        };

        assert_eq!(layout(RECEIVER_LOOKBEHIND / 2), relative(&["", "m"]));
        assert_eq!(layout(RECEIVER_LOOKBEHIND + 100), None);
    }

    #[test]
    fn a_flat_include_lives_next_to_the_root() {
        let root = std::env::temp_dir().join("settings-projects-root");
        let masked = MaskedSource::new("includeFlat(\"sibling\")\n", Dsl::Kotlin);

        assert_eq!(
            settings_projects(masked.view()).project_dirs(&root),
            Some(vec![root.clone(), root.with_file_name("sibling")])
        );
    }

    #[test]
    fn computed_declarations_leave_the_layout_unknown() {
        for settings in [
            "include(*names)\n",
            "include(\":a$suffix\")\n",
            "include(\":..\")\n",
            "project(\":a\").projectDir = File(base, \"a\")\ninclude(\":a\")\n",
            "include(\":a\")\nrootProject.children.forEach { it.projectDir = file(it.name) }\n",
        ] {
            assert_eq!(project_dirs(settings), None, "{settings}");
        }
    }

    #[test]
    fn the_logical_parents_of_a_relocated_project_are_found() {
        let root = std::env::temp_dir().join("settings-projects-root");
        let settings = "include(\":parent:child\")\nproject(\":parent:child\").projectDir = file(\"modules/child\")\n";
        let masked = MaskedSource::new(settings, Dsl::Kotlin);
        let projects = settings_projects(masked.view());

        assert_eq!(
            projects.logical_parent_dirs(&root, &root.join("modules/child")),
            [root.join("parent")]
        );
        assert!(
            projects
                .logical_parent_dirs(&root, &root.join("other"))
                .is_empty()
        );
    }

    #[test]
    fn catalog_accessor_names_are_collected() {
        let settings = "dependencyResolutionManagement {\n defaultLibrariesExtensionName.set(\"deps\")\n versionCatalogs {\n  create(\"one\") { }\n  two { from(files(\"x.toml\")) }\n  val three by creating { }\n }\n}\nversionCatalogs.register(\"four\")\n";
        let declared = declared_catalog_files(settings, Dsl::Kotlin);

        for name in ["one", "two", "three", "four"] {
            assert!(declared.names().contains(name), "{name}");
        }
        assert_eq!(declared.default_name(), Some("deps"));
        assert!(!declared.names().contains("from"));
    }

    /// #2466: the braces may sit on their own lines, or everything on one.
    #[test]
    fn plugin_blocks_do_not_depend_on_line_layout() {
        let uri = deps_core::test_util::test_uri("/project/settings.gradle.kts");
        for content in [
            "pluginManagement\n{\n    plugins\n    {\n        id(\"a.b\") version \"1.9.0\"\n    }\n}\n",
            "pluginManagement { plugins { id(\"a.b\") version \"1.9.0\" } }\n",
            "}\npluginManagement { plugins { id(\"a.b\") version \"1.9.0\" } }\n",
        ] {
            let result = parse_settings(content, &uri);
            assert_eq!(result.dependencies.len(), 1, "{content}");
            assert_eq!(result.dependencies[0].version_req, Some("1.9.0".into()));
        }
    }

    #[test]
    fn declared_catalog_after_a_nested_block_in_the_same_block_is_found() {
        let settings = "versionCatalogs {\n  create(\"a\") { }\n  create(\"b\") {\n    from(files(\"gradle/x.toml\"))\n  }\n}";

        assert!(declares(settings, "gradle/x.toml"));
    }

    #[test]
    fn declarations_in_every_version_catalogs_block_are_found() {
        let settings = "versionCatalogs { create(\"a\") { from(files(\"gradle/a.toml\")) } }\nversionCatalogs { create(\"b\") { from(files(\"gradle/b.toml\")) } }";

        assert!(declares(settings, "gradle/a.toml"));
        assert!(declares(settings, "gradle/b.toml"));
    }

    /// #2413: a catalog inside a nested Kotlin block comment is not declared.
    #[test]
    fn nested_kotlin_block_comment_declares_nothing() {
        let settings =
            "/* /* */\nversionCatalogs { create(\"x\") { from(files(\"ghost.toml\")) } }\n*/\n";

        assert!(!declares(settings, "ghost.toml"));
    }

    #[test]
    fn from_and_files_must_be_whole_words() {
        for settings in [
            "versionCatalogs { create(\"a\") { fromx(files(\"gradle/x.toml\")) } }",
            "versionCatalogs { create(\"a\") { xfrom(files(\"gradle/x.toml\")) } }",
            "versionCatalogs { create(\"a\") { from(filesx(\"gradle/x.toml\")) } }",
            "versionCatalogs { create(\"a\") { from(abcde(\"gradle/x.toml\")) } }",
        ] {
            assert!(!declares(settings, "gradle/x.toml"), "{settings}");
        }
    }

    #[test]
    fn test_parse_groovy_plugin() {
        let content = r#"pluginManagement {
    plugins {
        id "org.jetbrains.kotlin.jvm" version "2.1.10"
        id 'com.google.devtools.ksp' version '2.1.10-1.0.31'
    }
}
"#;
        let result = parse_settings(content, &make_uri("settings.gradle"));
        assert_eq!(result.dependencies.len(), 2);

        let dep = &result.dependencies[0];
        assert_eq!(dep.group_id(), "org.jetbrains.kotlin.jvm");
        assert_eq!(dep.artifact_id(), "org.jetbrains.kotlin.jvm.gradle.plugin");
        assert_eq!(
            dep.name,
            "org.jetbrains.kotlin.jvm:org.jetbrains.kotlin.jvm.gradle.plugin"
        );
        assert_eq!(dep.version_req, Some("2.1.10".into()));
        assert_eq!(dep.configuration.as_str(), "plugin");

        let dep2 = &result.dependencies[1];
        assert_eq!(dep2.group_id(), "com.google.devtools.ksp");
        assert_eq!(dep2.version_req, Some("2.1.10-1.0.31".into()));
    }

    #[test]
    fn test_parse_kotlin_dsl_plugin() {
        let content = r#"pluginManagement {
    plugins {
        id("org.springframework.boot") version "3.2.0"
    }
}
"#;
        let result = parse_settings(content, &make_uri("settings.gradle.kts"));
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].group_id(),
            "org.springframework.boot"
        );
        assert_eq!(result.dependencies[0].version_req, Some("3.2.0".into()));
    }

    #[test]
    fn test_no_plugin_management_block() {
        let content = "rootProject.name = \"my-project\"\n";
        let result = parse_settings(content, &make_uri("settings.gradle"));
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_plugin_without_version_skipped() {
        let content = r#"pluginManagement {
    plugins {
        id "org.jetbrains.kotlin.jvm"
    }
}
"#;
        let result = parse_settings(content, &make_uri("settings.gradle"));
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_position_tracking() {
        let content = r#"pluginManagement {
    plugins {
        id "org.jetbrains.kotlin.jvm" version "2.1.10"
    }
}
"#;
        let result = parse_settings(content, &make_uri("settings.gradle"));
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.name_range.start.line, 2);
        assert!(dep.version_range.is_some());
        let vr = dep.version_range.unwrap();
        assert_eq!(vr.start.line, 2);
    }

    #[test]
    fn test_empty_content() {
        let result = parse_settings("", &make_uri("settings.gradle"));
        assert!(result.dependencies.is_empty());
    }

    /// #1701: one huge non-ASCII line with thousands of plugins must report exact UTF-16
    /// columns for both the plugin id and the version.
    #[test]
    fn test_single_long_line_utf16_columns() {
        const N: usize = 5000;
        let filler = "/*\u{1F600}\u{65E5}*/ ";
        let units = |s: &str| u32::try_from(s.encode_utf16().count()).unwrap();
        let mut body = String::from("        ");
        let mut expected = Vec::with_capacity(N);
        let mut col = units(&body);
        for i in 0..N {
            let id = format!("org.p{i}");
            let version = format!("1.{i}");
            let before_id = format!("{filler}id(\"");
            let between = "\") version \"";
            col += units(&before_id);
            let id_range = (col, col + units(&id));
            col += units(&id) + units(between);
            expected.push((id_range, (col, col + units(&version))));
            col += units(&version) + 1;
            body.push_str(&format!("{before_id}{id}{between}{version}\""));
        }
        let content = format!("pluginManagement {{\n    plugins {{\n{body}\n    }}\n}}\n");

        let result = parse_settings(&content, &make_uri("settings.gradle.kts"));

        assert_eq!(result.dependencies.len(), N);
        let got: Vec<_> = result
            .dependencies
            .iter()
            .map(|d| {
                let v = d.version_range.unwrap();
                (
                    (d.name_range.start.character, d.name_range.end.character),
                    (v.start.character, v.end.character),
                )
            })
            .collect();
        assert_eq!(got, expected);
    }

    /// A shorter id sharing a prefix with an earlier one, and an identical version, must map
    /// to its own span rather than the first plugin's.
    #[test]
    fn test_prefix_sharing_ids_get_own_ranges() {
        let line = r#"        id("org.a.b") version "1.0"; id("org.a") version "1.0""#;
        let content = format!("pluginManagement {{\n    plugins {{\n{line}\n    }}\n}}\n");
        let result = parse_settings(&content, &make_uri("settings.gradle.kts"));
        assert_eq!(result.dependencies.len(), 2);
        let second = &result.dependencies[1];
        let id_col = u32::try_from(line.rfind("org.a\"").unwrap()).unwrap();
        assert_eq!(second.name_range.start.character, id_col);
        assert_eq!(second.name_range.end.character, id_col + 5);
        let ver_col = u32::try_from(line.rfind("1.0").unwrap()).unwrap();
        assert_eq!(second.version_range.unwrap().start.character, ver_col);
    }

    /// #2361: a commented-out plugin is not reported and a comment brace cannot end the block.
    #[test]
    fn test_comments_are_ignored() {
        let content = "pluginManagement {\n    plugins {\n        // id(\"org.a\") version \"1.0\"\n        id(\"org.b\") version \"2.0\" // }\n        id(\"org.c\") version \"3.0\"\n    }\n}\n";
        let result = parse_settings(content, &make_uri("settings.gradle.kts"));
        let ids: Vec<_> = result.dependencies.iter().map(|d| d.group_id()).collect();
        assert_eq!(ids, ["org.b", "org.c"]);
    }
}
