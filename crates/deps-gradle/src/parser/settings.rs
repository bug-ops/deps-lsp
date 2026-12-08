//! Parser for settings.gradle and settings.gradle.kts files.
//!
//! Extracts plugin declarations from `pluginManagement { plugins { } }` blocks.

use crate::parser::mask::MaskedSource;
use crate::parser::notation::Dsl;
use crate::parser::{Block, BlockKeyword, GradleParseResult, LineOffsetTable, find_blocks};
use crate::settings_catalogs::{DeclaredCatalogFile, DeclaredCatalogs, MAX_DECLARED_CATALOGS};
use crate::types::GradleDependency;
use deps_core::lsp_helpers::byte_span_to_range;
use deps_core::quote_scan::{CodeSpans, ScanSyntax, read_string_literal};
use regex::Regex;
use std::sync::LazyLock;
use url::Url;

/// Matches: id "plugin.id" version "1.0.0" (Groovy) or id("plugin.id") version "1.0.0" (Kotlin DSL)
// Compile-time-constant pattern; a malformed literal is a build-visible programmer error,
// not attacker-influenceable input.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RE_PLUGIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"id\s*\(?\s*['"]([^'"]+)['"]\s*\)?\s+version\s+['"]([^'"]+)['"]"#)
        .expect("RE_PLUGIN")
});

/// Cursor over settings-file text that only stops on real code: bytes inside comments or string
/// literals (other than a literal's opening quote) are never matched.
struct SettingsCursor<'a> {
    text: &'a str,
    code: CodeSpans<'a>,
    pos: usize,
}

impl<'a> SettingsCursor<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            code: CodeSpans::new(text, ScanSyntax::Groovy),
            pos: 0,
        }
    }

    fn skip_whitespace(&mut self) {
        while self
            .text
            .as_bytes()
            .get(self.pos)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.pos += 1;
        }
    }

    fn eat_byte(&mut self, expected: u8) -> bool {
        let matches = self.text.as_bytes().get(self.pos) == Some(&expected)
            && self.code.is_code_byte(self.pos);
        self.pos += usize::from(matches);
        matches
    }

    fn eat_word(&mut self, word: &str) -> bool {
        let matches = self.code.is_code_byte(self.pos)
            && self
                .text
                .get(self.pos..)
                .is_some_and(|rest| rest.starts_with(word))
            && !self
                .text
                .as_bytes()
                .get(self.pos + word.len())
                .is_some_and(|b| is_identifier_byte(*b));
        if matches {
            self.pos += word.len();
        }
        matches
    }

    fn eat_string(&mut self) -> Option<&'a str> {
        if !self.code.is_code_byte(self.pos) {
            return None;
        }
        let literal = read_string_literal(self.text, self.pos, ScanSyntax::Groovy)?;
        self.pos = literal.end;
        self.text.get(literal.content)
    }

    /// Byte offset of the `}` closing the `{` at `open`, counting only code braces.
    fn matching_brace(&self, open: usize) -> Option<usize> {
        let mut depth = 0usize;
        for (index, byte) in self.text.as_bytes().iter().enumerate().skip(open) {
            if !self.code.is_code_byte(index) {
                continue;
            }
            match byte {
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(index);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Whether `index` is real code and not the tail of a longer identifier.
    fn word_starts_at(&self, index: usize) -> bool {
        self.code.is_code_byte(index)
            && !index
                .checked_sub(1)
                .and_then(|before| self.text.as_bytes().get(before))
                .is_some_and(|b| is_identifier_byte(*b))
    }
}

const fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Body ranges of every top-level `versionCatalogs { ... }` code block in `text`.
fn version_catalog_blocks(text: &str) -> Vec<std::ops::Range<usize>> {
    const KEYWORD: &str = "versionCatalogs";
    let mut cursor = SettingsCursor::new(text);
    let mut blocks = Vec::new();
    let mut search_from = 0;
    while let Some(relative) = text.get(search_from..).and_then(|rest| rest.find(KEYWORD)) {
        let start = search_from + relative;
        search_from = start + KEYWORD.len();
        if !cursor.word_starts_at(start) {
            continue;
        }
        cursor.pos = search_from;
        cursor.skip_whitespace();
        let open = cursor.pos;
        if !cursor.eat_byte(b'{') {
            continue;
        }
        let Some(close) = cursor.matching_brace(open) else {
            break;
        };
        blocks.push(open..close);
        search_from = close;
    }
    blocks
}

/// Parses one `from(files("path"))` / `from files('path')` call starting at `from`.
fn parse_from_files<'a>(cursor: &mut SettingsCursor<'a>, from: usize) -> Option<&'a str> {
    cursor.pos = from;
    cursor.eat_word("from").then_some(())?;
    cursor.skip_whitespace();
    cursor.eat_byte(b'(');
    cursor.skip_whitespace();
    cursor.eat_word("files").then_some(())?;
    cursor.skip_whitespace();
    cursor.eat_byte(b'(').then_some(())?;
    cursor.skip_whitespace();
    let path = cursor.eat_string()?;
    cursor.skip_whitespace();
    cursor.eat_byte(b')').then_some(path)
}

/// Catalog files a settings file declares inside its `versionCatalogs { }` blocks, capped at
/// [`MAX_DECLARED_CATALOGS`].
///
/// Comments and string literals are not code, so a declaration inside one is ignored; a `from(`
/// call may span lines; coordinate sources (`from("g:a:v")`) and unsafe paths are ignored.
pub(crate) fn declared_catalog_files(content: &str, dsl: Dsl) -> DeclaredCatalogs {
    const KEYWORD: &str = "from";
    // Kotlin block comments nest (#2413): comments are blanked per DSL before scanning.
    let masked = MaskedSource::new(content, dsl);
    let content = masked.view().code;
    let mut declared = DeclaredCatalogs::default();
    let mut cursor = SettingsCursor::new(content);
    'scan: for block in version_catalog_blocks(content) {
        let body = content.get(block.clone()).unwrap_or_default();
        for (relative, _) in body.match_indices(KEYWORD) {
            let from = block.start + relative;
            if !cursor.word_starts_at(from) {
                continue;
            }
            let path = parse_from_files(&mut cursor, from).and_then(DeclaredCatalogFile::parse);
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

/// Byte ranges of the bodies of every `plugins { }` block inside a `pluginManagement { }` block.
fn plugin_blocks(structure: &str) -> Vec<(usize, usize)> {
    let body = |block: Block, len: usize| (block.open + 1, block.close.unwrap_or(len));
    find_blocks(structure, BlockKeyword::PluginManagement)
        .into_iter()
        .flat_map(|management| {
            let (start, end) = body(management, structure.len());
            let inner = structure.get(start..end).unwrap_or_default();
            find_blocks(inner, BlockKeyword::Plugins)
                .into_iter()
                .map(move |plugins| {
                    let (from, to) = body(plugins, inner.len());
                    (start + from, start + to)
                })
        })
        .collect()
}

/// Parses `pluginManagement { plugins { ... } }` blocks from settings.gradle / settings.gradle.kts.
///
/// Unrecognized statements are skipped.
#[must_use]
pub fn parse_settings(content: &str, uri: &Url) -> GradleParseResult {
    let mut dependencies = Vec::new();
    let line_table = LineOffsetTable::new(content);
    let dsl = if uri.path().ends_with(".kts") {
        Dsl::Kotlin
    } else {
        Dsl::Groovy
    };
    let masked = MaskedSource::new(content, dsl);
    let source = masked.view();
    let mut budget = deps_core::DependencyBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);
    let range_of = |start: usize, text: &str| {
        byte_span_to_range(content, &line_table, start, start + text.len())
    };

    // The same block boundaries governance uses, found on `structure` (#2466).
    for (body_start, body_end) in plugin_blocks(source.structure) {
        let code = source.code.get(body_start..body_end).unwrap_or_default();
        for caps in RE_PLUGIN.captures_iter(code) {
            if budget.reject_if_exhausted() {
                continue;
            }
            let (id_start, plugin_id) = caps.get(1).map_or((0, ""), |m| (m.start(), m.as_str()));
            let (version_start, raw_version) =
                caps.get(2).map_or((0, ""), |m| (m.start(), m.as_str()));
            let version = raw_version.trim();
            let leading_ws = raw_version.len() - raw_version.trim_start().len();

            // Convention: pluginId -> group = pluginId, artifact = pluginId.gradle.plugin
            let artifact_id = format!("{plugin_id}.gradle.plugin");
            let name = format!("{plugin_id}:{artifact_id}");

            dependencies.extend(budget.admit(GradleDependency {
                name: name.into(),
                name_range: range_of(body_start + id_start, plugin_id),
                version_req: Some(version.to_string().into()),
                version_range: Some(range_of(body_start + version_start + leading_ws, version)),
                configuration: crate::types::GradleConfiguration::Plugin,
                source: deps_core::parser::DependencySource::Registry,
                lock_scope: deps_core::LockScope::Project,
                indirect_version: None,
            }));
        }
    }

    GradleParseResult {
        dependencies,
        uri: uri.clone(),
        dependency_truncation: budget.truncation(),
        invalid_declarations: Vec::new(),
    }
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
