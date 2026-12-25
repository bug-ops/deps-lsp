//! Parser for Gradle Version Catalogs (`gradle/*.versions.toml`, e.g. `libs.versions.toml`).
//!
//! Handles \[versions\], \[libraries\] and \[plugins\] sections with position tracking via toml-span.

use crate::parser::plugins::marker_coordinate;
use crate::parser::{GradleParseResult, LineOffsetTable};
use crate::types::GradleDependency;
use deps_core::interpolation::PropertyValue;
use deps_core::position::Range;
use deps_core::{DepsError, InvalidDeclarationOccurrence, InvalidDeclarationReason, Result};
use std::collections::{HashMap, HashSet};
use toml_span::value::{Table, Value};
use url::Url;

/// Parses a Gradle version catalog (`gradle/*.versions.toml`) into a [`GradleParseResult`].
///
/// # Errors
///
/// Returns [`DepsError::ParseError`] if the TOML nesting depth exceeds the
/// configured limit or the content is not valid TOML.
pub fn parse_version_catalog(content: &str, uri: &Url) -> Result<GradleParseResult> {
    let doc = deps_core::parse_toml_checked(content)
        .map_err(|e| DepsError::parse_error_of_kind("Gradle", e.kind(), &e))?;

    let line_table = LineOffsetTable::new(content);
    let mut version_refs: HashMap<String, PropertyValue> = HashMap::new();

    if let Some(versions_table) = doc.as_table().and_then(|t| get_table_val(t, "versions"))
        && let Some(t) = versions_table.as_table()
    {
        for (key, item) in t {
            if let Some(ver_str) = item.as_str() {
                deps_core::interpolation::insert_bounded(
                    &mut version_refs,
                    key.name.to_string(),
                    ver_str.trim().to_string(),
                    "gradle version.ref",
                );
            }
        }
    }

    let mut dependencies = Vec::new();
    let mut budget = deps_core::DependencyBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);
    let mut invalid_declarations = Vec::new();
    let mut invalid_budget =
        deps_core::InvalidDeclarationBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);
    let mut section_table = |key: &str| {
        let (found, value) = doc.as_table()?.get_key_value(key)?;
        let table = value.as_table();
        if table.is_none() {
            invalid_budget.record_with(&mut invalid_declarations, || {
                InvalidDeclarationOccurrence {
                    range: span_to_range(content, &line_table, found.span),
                    key: key.to_owned(),
                    reason: InvalidDeclarationReason::UnsupportedValue,
                }
            });
        }
        table
    };
    let libs_table = section_table("libraries");
    let plugins_table = section_table("plugins");

    for (key, item) in libs_table.into_iter().flatten() {
        // Over-cap entries are skipped unparsed (#796); below the cap an entry takes a slot only
        // once it proves valid, so invalid ones never displace a dependency (#2283).
        if budget.reject_if_exhausted() {
            continue;
        }
        match parse_library_entry(item, content, &line_table, &version_refs) {
            Ok(dep) => dependencies.extend(budget.admit(dep)),
            Err(reason) => {
                invalid_budget.record_with(&mut invalid_declarations, || {
                    InvalidDeclarationOccurrence {
                        range: span_to_range(content, &line_table, key.span),
                        key: key.name.to_string(),
                        reason,
                    }
                });
            }
        }
    }

    for (key, item) in plugins_table.into_iter().flatten() {
        if budget.reject_if_exhausted() {
            continue;
        }
        match parse_plugin_entry(item, content, &line_table, &version_refs) {
            Ok(dep) => dependencies.extend(budget.admit(dep)),
            Err(reason) => {
                invalid_budget.record_with(&mut invalid_declarations, || {
                    InvalidDeclarationOccurrence {
                        range: span_to_range(content, &line_table, key.span),
                        key: key.name.to_string(),
                        reason,
                    }
                });
            }
        }
    }

    // The TOML table iterates by key, so restore source order.
    invalid_declarations.sort_by_key(|occurrence| {
        (
            occurrence.range.start.line,
            occurrence.range.start.character,
        )
    });

    Ok(GradleParseResult {
        dependencies,
        uri: uri.clone(),
        dependency_truncation: budget.truncation(),
        invalid_declarations,
        dynamic_watches: Vec::new(),
    })
}

/// Whether a `[plugins]` entry that one of the accessors `aliases` names has the id `plugin_id`;
/// Gradle reads `-` and `_` of a key as the `.` of its accessor.
pub(crate) fn declares_plugin(content: &str, aliases: &HashSet<&str>, plugin_id: &str) -> bool {
    let Ok(doc) = deps_core::parse_toml_checked(content) else {
        return false;
    };
    let plugins = doc
        .as_table()
        .and_then(|root| get_table_val(root, "plugins"))
        .and_then(Value::as_table);
    plugins.into_iter().flatten().any(|(key, item)| {
        let id = match item.as_str() {
            Some(short) => short.split_once(':').map(|(id, _)| id),
            None => item
                .as_table()
                .and_then(|table| get_table_val(table, "id"))
                .and_then(Value::as_str),
        };
        id == Some(plugin_id) && aliases.contains(key.name.replace(['-', '_'], ".").as_str())
    })
}

/// Outcome of reading one `[libraries]` entry: the declaration, or why it is unreadable.
type Declared<T> = std::result::Result<T, InvalidDeclarationReason>;

fn get_table_val<'a>(table: &'a Table<'a>, key: &str) -> Option<&'a Value<'a>> {
    table.get(key)
}

/// A `group:artifact[:version]` short-notation library value, borrowed from the decoded string.
struct ShortNotation<'a> {
    group: &'a str,
    artifact: &'a str,
    version: Option<&'a str>,
}

/// Splits a short-notation coordinate; `None` unless it has 2 or 3 non-empty `:`-separated segments.
fn parse_short_notation(value: &str) -> Option<ShortNotation<'_>> {
    let mut parts = value.split(':');
    let group = parts.next()?;
    let artifact = parts.next()?;
    let version = parts.next();
    if parts.next().is_some()
        || group.is_empty()
        || artifact.is_empty()
        || version.is_some_and(str::is_empty)
    {
        return None;
    }
    Some(ShortNotation {
        group,
        artifact,
        version,
    })
}

/// Builds a dependency from a short-notation value; ranges are exact only when the raw source
/// equals the decoded value (no escapes, single line), otherwise the whole value is the name range.
fn parse_short_notation_entry(
    value: &str,
    span: toml_span::Span,
    content: &str,
    line_table: &LineOffsetTable,
) -> Declared<GradleDependency> {
    let short = parse_short_notation(value).ok_or(InvalidDeclarationReason::MalformedCoordinate)?;
    let verbatim = content.get(span.start..span.end) == Some(value);
    let coordinate_len = short.group.len() + 1 + short.artifact.len();
    let (name_range, version_range) = if verbatim {
        let name_range = byte_range(content, line_table, span.start, span.start + coordinate_len);
        let version_range = short
            .version
            .map(|v| trimmed_verbatim(v, span.end - v.len(), content, line_table).1);
        (name_range, version_range)
    } else {
        (span_to_range(content, line_table, span), None)
    };
    Ok(GradleDependency {
        name: format!("{}:{}", short.group, short.artifact).into(),
        name_range,
        version_req: short.version.map(|v| v.trim().into()),
        version_range,
        configuration: crate::types::GradleConfiguration::VersionCatalog,
        source: deps_core::parser::DependencySource::Registry,
        lock_scope: deps_core::LockScope::Project,
        indirect_version: None,
    })
}

fn byte_range(content: &str, line_table: &LineOffsetTable, start: usize, end: usize) -> Range {
    deps_core::lsp_helpers::byte_span_to_range(content, line_table, start, end)
}

fn parse_library_entry(
    item: &Value<'_>,
    content: &str,
    line_table: &LineOffsetTable,
    version_refs: &HashMap<String, PropertyValue>,
) -> Declared<GradleDependency> {
    if let Some(value) = item.as_str() {
        return parse_short_notation_entry(value, item.span, content, line_table);
    }
    let table = item
        .as_table()
        .ok_or(InvalidDeclarationReason::UnsupportedValue)?;
    let (name, name_range) = extract_coordinates(table, content, line_table)?;
    let (version_req, version_range, indirect_version) =
        extract_version(table, content, line_table, version_refs);

    Ok(GradleDependency {
        name: name.into(),
        name_range,
        version_req: version_req.map(Into::into),
        version_range,
        configuration: crate::types::GradleConfiguration::VersionCatalog,
        source: deps_core::parser::DependencySource::Registry,
        lock_scope: deps_core::LockScope::Project,
        indirect_version,
    })
}

/// One `[plugins]` entry: `"id:version"`, or a table with `id` and `version[.ref]`.
fn parse_plugin_entry(
    item: &Value<'_>,
    content: &str,
    line_table: &LineOffsetTable,
    version_refs: &HashMap<String, PropertyValue>,
) -> Declared<GradleDependency> {
    let (id, name_range, version_req, version_range, indirect_version) = if let Some(value) =
        item.as_str()
    {
        let (id, version) = value
            .split_once(':')
            .ok_or(InvalidDeclarationReason::MalformedCoordinate)?;
        let verbatim = content.get(item.span.start..item.span.end) == Some(value);
        let span = item.span;
        let name_range = if verbatim {
            byte_range(content, line_table, span.start, span.start + id.len())
        } else {
            span_to_range(content, line_table, span)
        };
        let version_range = verbatim
            .then(|| trimmed_verbatim(version, span.end - version.len(), content, line_table).1);
        (
            id,
            name_range,
            Some(version.trim().to_owned()),
            version_range,
            None,
        )
    } else {
        let table = item
            .as_table()
            .ok_or(InvalidDeclarationReason::UnsupportedValue)?;
        let id_value =
            get_table_val(table, "id").ok_or(InvalidDeclarationReason::MissingCoordinate)?;
        let id = id_value
            .as_str()
            .ok_or(InvalidDeclarationReason::UnsupportedValue)?;
        let name_range = span_to_range(content, line_table, id_value.span);
        let (version_req, version_range, indirect) =
            extract_version(table, content, line_table, version_refs);
        (id, name_range, version_req, version_range, indirect)
    };
    if id.is_empty() || id.contains(|c: char| c == ':' || c.is_whitespace()) {
        return Err(InvalidDeclarationReason::MalformedCoordinate);
    }
    Ok(GradleDependency {
        name: marker_coordinate(id).into(),
        name_range,
        version_req: version_req.map(Into::into),
        version_range,
        configuration: crate::types::GradleConfiguration::Plugin,
        source: deps_core::parser::DependencySource::Registry,
        lock_scope: deps_core::LockScope::BuildScript,
        indirect_version,
    })
}

fn extract_coordinates<'a>(
    table: &'a Table<'a>,
    content: &str,
    line_table: &LineOffsetTable,
) -> Declared<(String, Range)> {
    if let Some(module_val) = get_table_val(table, "module") {
        let module_str = module_val
            .as_str()
            .ok_or(InvalidDeclarationReason::UnsupportedValue)?;
        let name_range = span_to_range(content, line_table, module_val.span);
        if !module_str.contains(':') {
            return Err(InvalidDeclarationReason::MalformedCoordinate);
        }
        return Ok((module_str.to_string(), name_range));
    }
    let (Some(group_val), Some(name_val)) =
        (get_table_val(table, "group"), get_table_val(table, "name"))
    else {
        return Err(InvalidDeclarationReason::MissingCoordinate);
    };
    let (Some(g), Some(a)) = (group_val.as_str(), name_val.as_str()) else {
        return Err(InvalidDeclarationReason::UnsupportedValue);
    };
    let name_range = span_to_range(content, line_table, name_val.span);
    Ok((format!("{g}:{a}"), name_range))
}

fn extract_version(
    table: &Table<'_>,
    content: &str,
    line_table: &LineOffsetTable,
    version_refs: &HashMap<String, PropertyValue>,
) -> VersionEntry {
    let Some(version_val) = get_table_val(table, "version") else {
        return (None, None, None);
    };

    if let Some(ver_str) = version_val.as_str() {
        let span = version_val.span;
        // An escaped string keeps the whole value as its range, which no edit matches.
        let (version, range) = if content.get(span.start..span.end) == Some(ver_str) {
            trimmed_verbatim(ver_str, span.start, content, line_table)
        } else {
            (ver_str.trim(), span_to_range(content, line_table, span))
        };
        return (Some(version.to_owned()), Some(range), None);
    }

    // version.ref = "alias" — toml-span represents dotted keys as nested tables
    if let Some(version_table) = version_val.as_table()
        && let Some(ref_val) = get_table_val(version_table, "ref")
        && let Some(ref_key) = ref_val.as_str()
    {
        // A dangling alias (missing from [versions] — including one dropped for exceeding
        // the value-size cap, #1481 — or a rich version like `{ require = "1.0" }`) resolves
        // to `None` — deps-core's diagnostics/hover paths treat that as "not verified" rather
        // than comparing an empty-string fallback against the latest version.
        let resolved = version_refs
            .get(ref_key)
            .map(|value| value.as_str().to_string());
        let range = span_to_range(content, line_table, ref_val.span);
        return (
            resolved,
            Some(range),
            Some(deps_core::IndirectVersion::Property),
        );
    }

    (None, None, None)
}

/// A catalog version's text, its range and how it is spelled.
type VersionEntry = (
    Option<String>,
    Option<Range>,
    Option<deps_core::IndirectVersion>,
);

/// Trims a version written verbatim at byte `start`, as Gradle matches it; the range covers only
/// the trimmed text, so an edit keeps the surrounding spaces.
fn trimmed_verbatim<'a>(
    written: &'a str,
    start: usize,
    content: &str,
    line_table: &LineOffsetTable,
) -> (&'a str, Range) {
    let version = written.trim();
    let start = start + written.len() - written.trim_start().len();
    let range = byte_range(content, line_table, start, start + version.len());
    (version, range)
}

/// Adapts a `toml_span::Span` to [`deps_core::lsp_helpers::byte_span_to_range`].
/// toml-span string spans already exclude surrounding quotes.
fn span_to_range(content: &str, line_table: &LineOffsetTable, span: toml_span::Span) -> Range {
    byte_range(content, line_table, span.start, span.end)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::assert_matches;

    fn make_uri() -> Url {
        deps_core::test_util::test_uri("/project/gradle/libs.versions.toml")
    }

    /// #1240: a duplicate table whose name is credential-shaped must not leak the credential
    /// into the parse error's `Display` text, which reaches `tracing::debug!`/`error!`.
    #[test]
    fn test_parse_version_catalog_duplicate_table_error_redacts_credential() {
        let content = r#"
["https://svcacct:ghp_SUPERSECRETTOKEN123@pkg.internal.corp/x"]
a = 1
["https://svcacct:ghp_SUPERSECRETTOKEN123@pkg.internal.corp/x"]
b = 2
"#;

        let message = parse_version_catalog(content, &make_uri())
            .unwrap_err()
            .to_string();
        assert!(!message.contains("ghp_SUPERSECRETTOKEN123"));
        assert!(!message.contains("svcacct"));
        assert!(message.contains("pkg.internal.corp"));
    }

    #[test]
    fn test_parse_version_catalog_duplicate_table_error_benign_name_unchanged() {
        let content = r"
[serde]
a = 1
[serde]
b = 2
";

        // Derived from the raw parse, not hardcoded, so assert_eq! gates a redaction regression (#1240 M5).
        let raw_err = toml_span::parse(content).unwrap_err();
        let expected = format!("failed to parse Gradle: {raw_err}");

        let message = parse_version_catalog(content, &make_uri())
            .unwrap_err()
            .to_string();
        assert_eq!(message, expected);
    }

    #[test]
    fn test_parse_version_catalog_rejects_excessive_nesting() {
        // Well past MAX_TOML_NESTING_DEPTH (64) and toml-span's native limit (128);
        // the pre-scan rejects it first, so it is what's exercised here.
        let content = format!("a = {}1{}", "[".repeat(300), "]".repeat(300));
        let result = parse_version_catalog(&content, &make_uri());
        assert_matches!(
            result,
            Err(DepsError::ParseError { file_type, kind, .. })
                if file_type == "Gradle" && kind == deps_core::ParseFailureKind::NestingTooDeep
        );
    }

    /// #2707: every catalog spelling is matched trimmed, and an update rewrites only the
    /// trimmed text.
    #[test]
    fn surrounding_spaces_are_outside_the_version_and_its_range() {
        use crate::formatter::GradleFormatter;
        use deps_core::lsp_helpers::{RequirementGate, RequirementStatus};
        use deps_core::{ConcreteVersion, Dependency};

        let content = r#"[versions]
ref = " 1.0 "

[libraries]
by-ref = { module = "g:by-ref", version.ref = "ref" }
inline = { module = "g:inline", version = " [1.0]" }
short = "g:short: 1.0 "

[plugins]
table = { id = "table", version = " 1.0 " }
short-plugin = "short-plugin: 1.0 "
"#;
        let result = parse_version_catalog(content, &make_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 5);

        for dep in &result.dependencies {
            let name = dep.name.as_str();
            let requirement = dep.version_requirement().unwrap();
            assert_eq!(requirement.as_str(), requirement.as_str().trim(), "{name}");
            assert_eq!(
                GradleFormatter.requirement_status(requirement, &ConcreteVersion::new("1.0")),
                RequirementStatus::UpToDate,
                "{name}"
            );

            let range = dep.version_range.unwrap();
            let line = content.lines().nth(range.start.line as usize).unwrap();
            let written = line
                .get(range.start.character as usize..range.end.character as usize)
                .unwrap();
            let expected = match name {
                "g:by-ref" => "ref",
                "g:inline" => "[1.0]",
                _ => "1.0",
            };
            assert_eq!(written, expected, "{name}");
        }
    }

    #[test]
    fn blank_and_escaped_versions_are_trimmed_without_a_rewritable_range() {
        let content = r#"[libraries]
blank = { module = "g:blank", version = "  " }
escaped = { module = "g:escaped", version = "\u00201.0" }
"#;
        let result = parse_version_catalog(content, &make_uri()).unwrap();
        for dep in &result.dependencies {
            let range = dep.version_range.unwrap();
            let (expected, width) = match dep.name.as_str() {
                "g:blank" => ("", 0),
                _ => ("1.0", 9),
            };
            assert_eq!(dep.version_req.as_ref().unwrap().as_str(), expected);
            assert_eq!(range.end.character - range.start.character, width);
        }
    }

    #[test]
    fn test_parse_simple_catalog() {
        let content = r#"[versions]
spring = "3.2.0"
guava = "33.0.0-jre"

[libraries]
spring-boot = { module = "org.springframework.boot:spring-boot-starter", version.ref = "spring" }
guava = { module = "com.google.guava:guava", version.ref = "guava" }
"#;
        let result = parse_version_catalog(content, &make_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 2);

        let spring = result
            .dependencies
            .iter()
            .find(|d| d.name == "org.springframework.boot:spring-boot-starter")
            .unwrap();
        assert_eq!(spring.version_req, Some("3.2.0".into()));
        assert_eq!(spring.group_id(), "org.springframework.boot");
        assert_eq!(spring.artifact_id(), "spring-boot-starter");
    }

    #[test]
    fn test_parse_inline_version() {
        let content = "[libraries]\njunit = { module = \"junit:junit\", version = \"4.13.2\" }\n";
        let result = parse_version_catalog(content, &make_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].version_req, Some("4.13.2".into()));
    }

    #[test]
    fn test_parse_group_name_format() {
        let content = "[libraries]\ncommons = { group = \"org.apache.commons\", name = \"commons-lang3\", version = \"3.14.0\" }\n";
        let result = parse_version_catalog(content, &make_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].name,
            "org.apache.commons:commons-lang3"
        );
        assert_eq!(result.dependencies[0].version_req, Some("3.14.0".into()));
    }

    #[test]
    fn test_parse_no_version() {
        let content = "[libraries]\nspring-bom = { module = \"org.springframework.boot:spring-boot-dependencies\" }\n";
        let result = parse_version_catalog(content, &make_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert!(result.dependencies[0].version_req.is_none());
    }

    /// #2442: `[plugins]` entries resolve through their marker artifact.
    #[test]
    fn catalog_plugins_are_read() {
        let result = parse_version_catalog(
            "[versions]\nboot = \"2.5.0\"\n[plugins]\nboot = { id = \"org.springframework.boot\", version.ref = \"boot\" }\nshort = \"a.b:1.0\"\nbad = { version = \"1\" }\n",
            &make_uri(),
        )
        .unwrap();
        let mut found: Vec<_> = result
            .dependencies
            .iter()
            .map(|d| (d.name.as_str(), d.version_req.as_ref().map(|v| v.as_str())))
            .collect();
        found.sort_unstable();

        assert_eq!(
            found,
            [
                ("a.b:a.b.gradle.plugin", Some("1.0")),
                (
                    "org.springframework.boot:org.springframework.boot.gradle.plugin",
                    Some("2.5.0")
                ),
            ]
        );
        assert_eq!(result.invalid_declarations.len(), 1);
    }

    /// #2204: `libraries` or `plugins` that is not a table is reported, in source order.
    #[test]
    fn test_wrong_typed_sections_are_reported() {
        let result =
            parse_version_catalog("plugins = []\nlibraries = \"junit\"\n", &make_uri()).unwrap();
        let reported: Vec<&str> = result
            .invalid_declarations
            .iter()
            .map(|occurrence| occurrence.key.as_str())
            .collect();
        assert_eq!(reported, ["plugins", "libraries"]);
    }

    #[test]
    fn test_parse_empty_catalog() {
        let content = "[versions]\n[libraries]\n";
        let result = parse_version_catalog(content, &make_uri()).unwrap();
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_parse_invalid_toml() {
        let content = "[libraries\nbad toml";
        let result = parse_version_catalog(content, &make_uri());
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_missing_libraries_section() {
        let content = "[versions]\nspring = \"3.2.0\"\n";
        let result = parse_version_catalog(content, &make_uri()).unwrap();
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_strip_quotes() {
        // toml-span handles quote stripping internally; this test verifies that
        // string values returned via as_str() don't include surrounding quotes.
        let content = "[libraries]\njunit = { module = \"junit:junit\", version = \"4.13.2\" }\n";
        let result = parse_version_catalog(content, &make_uri()).unwrap();
        assert_eq!(result.dependencies[0].name, "junit:junit");
        assert_eq!(
            result.dependencies[0]
                .version_req
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some("4.13.2")
        );
    }

    #[test]
    fn test_version_ref_position_tracking() {
        let content = r#"[versions]
spring = "3.2.0"

[libraries]
spring-boot = { module = "org.springframework.boot:spring-boot-starter", version.ref = "spring" }
"#;
        let result = parse_version_catalog(content, &make_uri()).unwrap();
        let dep = &result.dependencies[0];

        // name_range should point to the module value on line 4
        assert_eq!(dep.name_range.start.line, 4);
        assert!(dep.name_range.start.character > 0);

        // version_range should also be on line 4, not line 0
        let vr = dep.version_range.as_ref().unwrap();
        assert_eq!(vr.start.line, 4);
        assert!(vr.start.character > 0);
    }

    #[test]
    fn test_duplicate_version_ref_different_lines() {
        let content = r#"[versions]
hilt = "2.50"

[libraries]
hilt-android = { group = "com.google.dagger", name = "hilt-android", version.ref = "hilt" }
hilt-compiler = { group = "com.google.dagger", name = "hilt-compiler", version.ref = "hilt" }
"#;
        let result = parse_version_catalog(content, &make_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 2);

        let d0 = &result.dependencies[0];
        let d1 = &result.dependencies[1];
        let vr0 = d0.version_range.as_ref().unwrap();
        let vr1 = d1.version_range.as_ref().unwrap();

        // Each dependency's version range must be on its own line
        assert_ne!(vr0.start.line, vr1.start.line);
        assert_eq!(vr0.start.line, d0.name_range.start.line);
        assert_eq!(vr1.start.line, d1.name_range.start.line);
    }

    #[test]
    fn test_unresolved_version_ref() {
        let content = "[libraries]\nspring-boot = { module = \"org.springframework.boot:spring-boot-starter\", version.ref = \"missing\" }\n";
        let result = parse_version_catalog(content, &make_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert!(result.dependencies[0].version_req.is_none());
        // The version range must still be populated so hints/diagnostics have somewhere to
        // anchor a status — deps-core treats a `None` requirement paired with `Some` range as
        // `RequirementStatus::Unresolved` rather than an always-outdated empty string.
        assert!(result.dependencies[0].version_range.is_some());
    }

    /// #1481: a `[versions]` entry past `MAX_INTERPOLATED_VALUE_BYTES` is dropped, so any
    /// `version.ref` alias pointing at it resolves the same as a dangling/missing alias.
    #[test]
    fn test_oversized_version_ref_value_stays_unresolved() {
        let oversized = "9".repeat(deps_core::interpolation::MAX_INTERPOLATED_VALUE_BYTES + 1);
        let content = format!(
            "[versions]\nbig = \"{oversized}\"\n\n[libraries]\nspring-boot = {{ module = \"org.springframework.boot:spring-boot-starter\", version.ref = \"big\" }}\n"
        );
        let result = parse_version_catalog(&content, &make_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert!(result.dependencies[0].version_req.is_none());
        assert!(result.dependencies[0].version_range.is_some());
    }

    /// #1481: a `[versions]` entry exactly at the cap is kept and resolves normally.
    #[test]
    fn test_version_ref_value_at_exact_cap_resolves() {
        let at_cap = "9".repeat(deps_core::interpolation::MAX_INTERPOLATED_VALUE_BYTES);
        let content = format!(
            "[versions]\nbig = \"{at_cap}\"\n\n[libraries]\nspring-boot = {{ module = \"org.springframework.boot:spring-boot-starter\", version.ref = \"big\" }}\n"
        );
        let result = parse_version_catalog(&content, &make_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0]
                .version_req
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some(at_cap.as_str())
        );
    }

    /// #2283: unsupported-value library entries at the cap must not displace a valid one.
    #[test]
    fn test_invalid_libraries_at_cap_do_not_displace_dependency() {
        let mut toml = String::from("[libraries]\n");
        for i in 0..deps_core::MAX_DEPENDENCIES_PER_DOCUMENT {
            toml.push_str(&format!("a{i:06} = 5\n"));
        }
        toml.push_str("zvalid = \"g:a:1.0\"\n");

        let result = parse_version_catalog(&toml, &make_uri()).unwrap();

        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.invalid_declarations.len(),
            deps_core::MAX_DEPENDENCIES_PER_DOCUMENT
        );
    }
}
