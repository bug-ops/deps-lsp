//! Versioned plugin declarations of `plugins { }` blocks, shared by build and settings scripts.
//!
//! A plugin resolves through its marker artifact `<id>:<id>.gradle.plugin`.

use crate::parser::{BlockKeyword, GradleParseResult, LineOffsetTable, Masked, find_blocks};
use crate::types::{GradleConfiguration, GradleDependency};
use deps_core::lsp_helpers::byte_span_to_range;
use deps_core::{InvalidDeclarationOccurrence, InvalidDeclarationReason};
use regex::Regex;
use std::sync::LazyLock;

/// `id "x" version "1"`, `id("x").version("1")` and `kotlin("jvm") version "1"`. The last group
/// catches a version that is not a literal.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RE_PLUGIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(?:id(?:\s*\(\s*|\s+)['"](?P<id>[^'"\n]+)['"]|kotlin\s*\(\s*['"](?P<kotlin>[^'"\n]+)['"])\s*\)?\s*(?:\.\s*)?\bversion\b\s*\(?\s*(?:['"](?P<version>[^'"\n]*)['"]|(?P<computed>[^\s'"(]))"#,
    )
    .expect("RE_PLUGIN")
});

/// Compose Multiplatform's plugin id.
pub(crate) const COMPOSE_PLUGIN: &str = "org.jetbrains.compose";

/// `id "org.jetbrains.compose"` of a `plugins { }` block, unless marked `apply false`.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RE_COMPOSE_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\bid(?:\s*\(\s*|\s+)['"]org\.jetbrains\.compose['"][ \t)]*(?:\.?[ \t]*version\b[ \t(]*['"][^'"\n]*['"][ \t)]*)?(?P<deferred>\.?[ \t]*apply[ \t(]*false\b)?"#,
    )
    .expect("RE_COMPOSE_ID")
});

/// `apply plugin: "org.jetbrains.compose"` and `apply(plugin = "org.jetbrains.compose")`.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RE_COMPOSE_APPLY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bapply[\s(]+plugin\s*[:=]\s*['"]org\.jetbrains\.compose['"]"#)
        .expect("RE_COMPOSE_APPLY")
});

/// `alias(libs.plugins.x)`, unless marked `apply false`.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RE_ALIAS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\balias(?:\s*\(\s*|\s+)(?P<root>[A-Za-z_]\w*)\.plugins\.(?P<alias>[A-Za-z_][\w.]*)(?:\(\))?[ \t)]*(?P<deferred>\.?[ \t]*apply[ \t(]*false\b)?",
    )
    .expect("RE_ALIAS")
});

/// A plugin applied through a version catalog: `<catalog>.plugins.<alias>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PluginAlias<'a> {
    pub(crate) catalog: &'a str,
    /// The accessor form, `.`-separated.
    pub(crate) alias: &'a str,
}

/// Whether a match at `start` is code rather than the text of a string.
fn is_code(source: Masked<'_>, start: usize) -> bool {
    source.structure.as_bytes().get(start) == source.code.as_bytes().get(start)
}

/// Whether the script applies Compose Multiplatform, which provides the `compose` object.
// ASSUMPTION: application by another script or a convention plugin is not seen, so
// `compose.*` is then reported as unchecked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ComposePlugin {
    Applied,
    NotSeen,
}

impl ComposePlugin {
    /// `alias_applies` tells whether one of the catalog aliases names the Compose plugin; it is
    /// called at most once, so that it reads each catalog once. A script without a `compose.`
    /// chain has nothing to decide.
    pub(super) fn of(
        source: Masked<'_>,
        alias_applies: impl FnOnce(&[PluginAlias<'_>]) -> bool,
    ) -> Self {
        if !source.structure.contains("compose.") {
            return Self::NotSeen;
        }
        let mut aliases = Vec::new();
        let declared = plugin_bodies(source.structure, PluginScope::Build)
            .into_iter()
            .any(|body| {
                let code = source.code.get(body.clone()).unwrap_or_default();
                let applies = |caps: &regex::Captures<'_>| {
                    caps.name("deferred").is_none()
                        && caps
                            .get(0)
                            .is_some_and(|m| is_code(source, body.start + m.start()))
                };
                aliases.extend(
                    RE_ALIAS
                        .captures_iter(code)
                        .filter(|caps| applies(caps))
                        .filter_map(|caps| {
                            Some(PluginAlias {
                                catalog: caps.name("root")?.as_str(),
                                alias: caps.name("alias")?.as_str().trim_end_matches(".get"),
                            })
                        }),
                );
                RE_COMPOSE_ID.captures_iter(code).any(|caps| applies(&caps))
            });
        let applied = declared
            || RE_COMPOSE_APPLY
                .find_iter(source.code)
                .any(|m| is_code(source, m.start()))
            || !aliases.is_empty() && alias_applies(&aliases);
        if applied {
            Self::Applied
        } else {
            Self::NotSeen
        }
    }
}

/// The marker coordinate a plugin id resolves through.
pub(super) fn marker_coordinate(plugin_id: &str) -> String {
    format!("{plugin_id}:{plugin_id}.gradle.plugin")
}

/// Which `plugins { }` blocks of a script declare plugins to resolve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PluginScope {
    /// The script's own top-level block.
    Build,
    /// The top-level block and the one in `pluginManagement`.
    Settings,
}

/// Byte ranges of the bodies of the blocks `scope` reads.
fn plugin_bodies(structure: &str, scope: PluginScope) -> Vec<std::ops::Range<usize>> {
    let management: Vec<_> = match scope {
        PluginScope::Settings => find_blocks(structure, BlockKeyword::PluginManagement)
            .into_iter()
            .map(|block| block.open..block.close.unwrap_or(structure.len()))
            .collect(),
        PluginScope::Build => Vec::new(),
    };
    let mut depth = 0usize;
    let mut counted = 0usize;
    find_blocks(structure, BlockKeyword::Plugins)
        .into_iter()
        .filter(|block| {
            for byte in structure.bytes().take(block.open).skip(counted) {
                match byte {
                    b'{' => depth += 1,
                    b'}' => depth = depth.saturating_sub(1),
                    _ => {}
                }
            }
            counted = block.open;
            depth == 0 || management.iter().any(|body| body.contains(&block.open))
        })
        .map(|block| block.open + 1..block.close.unwrap_or(structure.len()))
        .collect()
}

/// Adds the versioned plugins of `content` to `result`; a computed version is reported as an
/// unreadable declaration.
pub(super) fn collect_plugins(
    content: &str,
    source: Masked<'_>,
    scope: PluginScope,
    budget: &mut deps_core::DependencyBudget,
    result: &mut GradleParseResult,
) {
    let table = LineOffsetTable::new(content);
    let range_of = |start, end| byte_span_to_range(content, &table, start, end);
    let mut invalid_budget = deps_core::InvalidDeclarationBudget::new(
        deps_core::MAX_DEPENDENCIES_PER_DOCUMENT.saturating_sub(result.invalid_declarations.len()),
    );
    // A settings file resolves these before any project, so it has no buildscript lock.
    let lock_scope = match scope {
        PluginScope::Build => deps_core::LockScope::BuildScript,
        PluginScope::Settings => deps_core::LockScope::Project,
    };
    for body in plugin_bodies(source.structure, scope) {
        let code = source.code.get(body.clone()).unwrap_or_default();
        for caps in RE_PLUGIN.captures_iter(code) {
            let Some((written, plugin_id)) = caps
                .name("id")
                .map(|id| (id, id.as_str().to_owned()))
                .or_else(|| {
                    caps.name("kotlin")
                        .map(|m| (m, format!("org.jetbrains.kotlin.{}", m.as_str())))
                })
            else {
                continue;
            };
            // A match starting inside a string is text, not a declaration.
            let start = body.start + caps.get(0).map_or(0, |whole| whole.start());
            if !is_code(source, start) {
                continue;
            }
            let name_range = range_of(body.start + written.start(), body.start + written.end());
            let Some(raw) = caps.name("version") else {
                invalid_budget.record_with(&mut result.invalid_declarations, || {
                    InvalidDeclarationOccurrence {
                        range: name_range,
                        key: GradleConfiguration::Plugin.as_str().to_owned(),
                        reason: InvalidDeclarationReason::UnsupportedValue,
                    }
                });
                continue;
            };
            if budget.reject_if_exhausted() {
                continue;
            }
            let version = raw.as_str().trim();
            let from =
                body.start + raw.start() + raw.as_str().len() - raw.as_str().trim_start().len();
            result.dependencies.extend(budget.admit(GradleDependency {
                name: marker_coordinate(&plugin_id).into(),
                name_range,
                version_req: Some(version.to_owned().into()),
                version_range: Some(range_of(from, from + version.len())),
                configuration: GradleConfiguration::Plugin,
                source: deps_core::parser::DependencySource::Registry,
                lock_scope,
                indirect_version: None,
            }));
        }
    }
}
