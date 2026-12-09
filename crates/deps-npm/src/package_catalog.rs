//! Bun catalogs read from a root `package.json` (spec 106).
//!
//! Bun defines the default catalog as `catalog` and named catalogs as `catalogs.<name>`, either at
//! the top level of the root `package.json` or inside its `workspaces` object. Bun 1.4.5 resolves
//! `catalog:` references from `workspaces.*` alone as soon as that object declares `catalog` or
//! `catalogs` (probed live: the top-level fields are then ignored wholesale, not merged per entry
//! or per name). This module reads all four JSON sites with exact positions and reports which
//! entries Bun would actually resolve from, so the shadowed top-level entries stay checkable as
//! dependencies without ever feeding reference resolution.

use deps_core::MAX_DEPENDENCIES_PER_DOCUMENT;
use deps_core::json_ast::{JsonAst, JsonSection};
use deps_core::lsp_helpers::LineOffsetTable;
use serde_json::{Map, Value};

use crate::catalog::{MisshapenRoot, MisshapenSection};
use crate::types::{CatalogId, CatalogSite};
use crate::workspace::{EntryValue, WorkspaceEntry};

/// Everything catalog-relevant in one `package.json`.
#[derive(Debug, Default)]
pub(crate) struct PackageCatalogs {
    /// Every string-or-unusable entry of every declared site, in site order, shadowed ones included.
    pub(crate) entries: Vec<WorkspaceEntry>,
    /// Wrong-shaped values of active (not shadowed) sites; each makes only its own catalogs
    /// unresolvable.
    pub(crate) misshapen: Vec<MisshapenSection>,
    /// Whether any catalog field is present with a non-null value, i.e. the file is a definition.
    pub(crate) declares: bool,
    /// Whether `workspaces` declares catalogs, which makes Bun ignore the top-level fields.
    pub(crate) top_level_shadowed: bool,
}

impl PackageCatalogs {
    /// The entries reference resolution may use: those of sites Bun does not ignore.
    pub(crate) fn resolvable(&self) -> impl Iterator<Item = &WorkspaceEntry> {
        let shadowed = self.top_level_shadowed;
        self.entries
            .iter()
            .filter(move |entry| !(shadowed && entry.site.is_top_level_package_json()))
    }
}

/// Where a site's object sits in the document.
struct Location {
    path: &'static [&'static str],
    site: CatalogSite,
    shape: Shape,
}

#[derive(Clone, Copy)]
enum Shape {
    /// `catalog`: one object of entries (the default catalog).
    Default,
    /// `catalogs`: an object of catalogs, each an object of entries.
    Named,
}

const TOP_LEVEL: [Location; 2] = [
    Location {
        path: &["catalog"],
        site: CatalogSite::PackageJsonCatalog,
        shape: Shape::Default,
    },
    Location {
        path: &["catalogs"],
        site: CatalogSite::PackageJsonCatalogs,
        shape: Shape::Named,
    },
];

const WORKSPACES: [Location; 2] = [
    Location {
        path: &["workspaces", "catalog"],
        site: CatalogSite::WorkspacesCatalog,
        shape: Shape::Default,
    },
    Location {
        path: &["workspaces", "catalogs"],
        site: CatalogSite::WorkspacesCatalogs,
        shape: Shape::Named,
    },
];

struct Reader<'a> {
    content: &'a str,
    table: &'a LineOffsetTable,
    ast: Option<&'a JsonAst<'a>>,
    /// Catalogs plus entries seen so far; bounds the work a hostile file can demand.
    visited: usize,
    out: PackageCatalogs,
}

/// Reads the four Bun catalog sites of a `package.json` whose already-parsed value is `root`.
///
/// `ast` supplies the positions; without it every entry is still returned but unpositioned.
pub(crate) fn read(
    root: &Value,
    ast: Option<&JsonAst<'_>>,
    content: &str,
    table: &LineOffsetTable,
) -> PackageCatalogs {
    let ws_declares = WORKSPACES
        .iter()
        .any(|site| lookup(root, site.path).is_some());
    let top_declares = TOP_LEVEL
        .iter()
        .any(|site| lookup(root, site.path).is_some());

    let mut reader = Reader {
        content,
        table,
        ast,
        visited: 0,
        out: PackageCatalogs {
            declares: ws_declares || top_declares,
            top_level_shadowed: ws_declares,
            ..PackageCatalogs::default()
        },
    };
    // Active sites first, so a large shadowed site cannot spend the cap before them.
    let (shadowed_sites, active_sites): (Vec<_>, Vec<_>) = TOP_LEVEL
        .iter()
        .chain(WORKSPACES.iter())
        .partition(|site| ws_declares && site.site.is_top_level_package_json());
    for (sites, shadowed) in [(active_sites, false), (shadowed_sites, true)] {
        for site in sites {
            if let Some(value) = lookup(root, site.path) {
                reader.read_site(site, value, shadowed);
            }
        }
    }
    reader.out
}

/// The non-null value at `path`, descending only through objects.
fn lookup<'v>(root: &'v Value, path: &[&str]) -> Option<&'v Value> {
    let mut value = root;
    for key in path {
        value = value.as_object()?.get(*key)?;
    }
    (!value.is_null()).then_some(value)
}

impl Reader<'_> {
    fn read_site(&mut self, site: &Location, value: &Value, shadowed: bool) {
        match (site.shape, value) {
            (Shape::Default, Value::Object(map)) => {
                let positions = self.ast.and_then(|ast| ast.nested_section(site.path));
                self.read_entries(map, positions.as_ref(), site.site, CatalogId::Default);
            }
            (Shape::Named, Value::Object(catalogs)) => {
                let positions = self.ast.and_then(|ast| ast.nested_section(site.path));
                for (name, catalog) in catalogs {
                    if self.visited >= MAX_DEPENDENCIES_PER_DOCUMENT {
                        return;
                    }
                    self.read_named(site, positions.as_ref(), name, catalog, shadowed);
                }
            }
            _ => {
                let root = MisshapenRoot::of(site.site);
                let section = match site.shape {
                    Shape::Default => MisshapenSection::Catalog(root),
                    Shape::Named => MisshapenSection::Catalogs(root),
                };
                self.mark_misshapen(shadowed, section);
            }
        }
    }

    fn read_named(
        &mut self,
        site: &Location,
        catalogs: Option<&JsonSection<'_>>,
        name: &str,
        catalog: &Value,
        shadowed: bool,
    ) {
        self.visited += 1;
        if name.is_empty() || catalog.is_null() {
            return;
        }
        let Value::Object(map) = catalog else {
            self.mark_misshapen(
                shadowed,
                MisshapenSection::NamedCatalog(
                    MisshapenRoot::of(site.site),
                    CatalogId::from_name(name),
                ),
            );
            return;
        };
        let positions = catalogs.and_then(|section| section.object_section(name));
        self.read_entries(
            map,
            positions.as_ref(),
            site.site,
            CatalogId::from_name(name),
        );
    }

    fn mark_misshapen(&mut self, shadowed: bool, section: MisshapenSection) {
        if !shadowed {
            self.out.misshapen.push(section);
        }
    }

    fn read_entries(
        &mut self,
        map: &Map<String, Value>,
        positions: Option<&JsonSection<'_>>,
        site: CatalogSite,
        id: CatalogId,
    ) {
        for (name, value) in map {
            if self.visited >= MAX_DEPENDENCIES_PER_DOCUMENT {
                return;
            }
            self.visited += 1;
            let located =
                positions.and_then(|section| section.position(name, self.content, self.table));
            let version_range = located.and_then(|(_, version)| version);
            let value = match value {
                Value::String(text) => EntryValue::Text {
                    text: text.clone(),
                    range: version_range,
                },
                _ => EntryValue::Unusable,
            };
            self.out.entries.push(WorkspaceEntry {
                id: id.clone(),
                site,
                name: name.clone(),
                name_range: located.map(|(name_range, _)| name_range),
                value,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::MisshapenScope;
    use std::assert_matches;

    fn catalogs(content: &str) -> PackageCatalogs {
        let root: Value = serde_json::from_str(content).unwrap();
        let ast = JsonAst::parse(content);
        read(&root, ast.as_ref(), content, &LineOffsetTable::new(content))
    }

    fn version_text<'c>(content: &'c str, entry: &WorkspaceEntry) -> &'c str {
        let EntryValue::Text {
            range: Some(range), ..
        } = &entry.value
        else {
            panic!("entry has no positioned text: {entry:?}");
        };
        let line = content.lines().nth(range.start.line as usize).unwrap();
        line.get(range.start.character as usize..range.end.character as usize)
            .unwrap()
    }

    fn entry<'a>(found: &'a PackageCatalogs, name: &str, site: CatalogSite) -> &'a WorkspaceEntry {
        found
            .entries
            .iter()
            .find(|e| e.name == name && e.site == site)
            .unwrap_or_else(|| panic!("no {name} at {site:?}"))
    }

    #[test]
    fn test_all_four_sites_are_read_with_exact_positions() {
        let content = "{\n\
  \"catalog\": {\"a\": \"1.0.0\"},\n\
  \"catalogs\": {\"n\": {\"b\": \"2.0.0\"}},\n\
  \"workspaces\": {\n\
    \"packages\": [\"p/*\"],\n\
    \"catalog\": {\"c\": \"3.0.0\"},\n\
    \"catalogs\": {\"m\": {\"d\": \"4.0.0\"}}\n\
  }\n\
}";
        let found = catalogs(content);
        assert_eq!(found.entries.len(), 4);
        for (name, site, id, version) in [
            (
                "a",
                CatalogSite::PackageJsonCatalog,
                CatalogId::Default,
                "1.0.0",
            ),
            (
                "b",
                CatalogSite::PackageJsonCatalogs,
                CatalogId::from_name("n"),
                "2.0.0",
            ),
            (
                "c",
                CatalogSite::WorkspacesCatalog,
                CatalogId::Default,
                "3.0.0",
            ),
            (
                "d",
                CatalogSite::WorkspacesCatalogs,
                CatalogId::from_name("m"),
                "4.0.0",
            ),
        ] {
            let e = entry(&found, name, site);
            assert_eq!(e.id, id);
            assert_eq!(version_text(content, e), version);
        }
        assert!(found.declares);
    }

    #[test]
    fn test_workspaces_catalogs_shadow_the_top_level_wholesale() {
        let found = catalogs(
            r#"{"catalog":{"a":"1.0.0"},"catalogs":{"m":{"x":"1.0.0"}},"workspaces":{"catalog":{"a":"2.0.0"}}}"#,
        );
        assert!(found.top_level_shadowed);
        let resolvable: Vec<_> = found.resolvable().map(|e| e.site).collect();
        assert_eq!(resolvable, [CatalogSite::WorkspacesCatalog]);
        assert_eq!(found.entries.len(), 3, "shadowed entries stay checkable");
    }

    #[test]
    fn test_workspaces_object_without_catalogs_does_not_shadow() {
        let found = catalogs(r#"{"catalog":{"a":"1.0.0"},"workspaces":{"packages":["p/*"]}}"#);
        assert!(!found.top_level_shadowed);
        assert_eq!(found.resolvable().count(), 1);
    }

    #[test]
    fn test_workspaces_array_contributes_nothing() {
        let found = catalogs(r#"{"workspaces":["packages/*"],"catalog":{"a":"1.0.0"}}"#);
        assert_eq!(found.entries.len(), 1);
        assert!(!found.top_level_shadowed);
        assert!(found.misshapen.is_empty());
    }

    #[test]
    fn test_no_catalog_fields_is_not_a_definition() {
        let found = catalogs(r#"{"name":"x","workspaces":{"packages":["p/*"]}}"#);
        assert!(!found.declares);
        assert!(found.entries.is_empty());
    }

    #[test]
    fn test_null_catalog_is_absent() {
        let found = catalogs(r#"{"catalog":null,"catalogs":null}"#);
        assert!(!found.declares);
        assert!(found.misshapen.is_empty());
    }

    #[test]
    fn test_wrong_shaped_active_site_is_isolated_to_its_catalogs() {
        let section = |scope, path: &str| (scope, path.to_string());
        let named = |name| MisshapenScope::Catalog(CatalogId::from_name(name));
        for (content, expected) in [
            (
                r#"{"catalog":"x"}"#,
                section(MisshapenScope::Catalog(CatalogId::Default), "catalog"),
            ),
            (
                r#"{"catalog":["a"]}"#,
                section(MisshapenScope::Catalog(CatalogId::Default), "catalog"),
            ),
            (
                r#"{"catalogs":{"n":"x"}}"#,
                section(named("n"), "catalogs.n"),
            ),
            (
                r#"{"catalogs":{"n":[1]}}"#,
                section(named("n"), "catalogs.n"),
            ),
            (
                r#"{"catalogs":[]}"#,
                section(MisshapenScope::EveryNamed, "catalogs"),
            ),
            (
                r#"{"workspaces":{"catalog":3}}"#,
                section(
                    MisshapenScope::Catalog(CatalogId::Default),
                    "workspaces.catalog",
                ),
            ),
            (
                r#"{"workspaces":{"catalogs":{"a":"x"}}}"#,
                section(named("a"), "workspaces.catalogs.a"),
            ),
        ] {
            let found: Vec<_> = catalogs(content)
                .misshapen
                .iter()
                .map(|section| (section.scope(), section.path()))
                .collect();
            assert_eq!(found, [expected], "{content}");
        }
    }

    #[test]
    fn test_wrong_shaped_named_catalog_keeps_the_other_catalogs_readable() {
        let found = catalogs(r#"{"catalog":{"a":"1.0.0"},"catalogs":{"n":"x","m":{"b":"2.0.0"}}}"#);
        assert_eq!(found.misshapen.len(), 1);
        assert_eq!(found.entries.len(), 2);
    }

    #[test]
    fn test_wrong_shaped_shadowed_site_is_not_a_defect() {
        let found = catalogs(r#"{"catalog":"x","workspaces":{"catalog":{"a":"1.0.0"}}}"#);
        assert!(found.misshapen.is_empty());
    }

    #[test]
    fn test_non_string_entry_is_unusable() {
        let found = catalogs(r#"{"catalog":{"a":{"version":"1"},"b":3,"c":"1.0.0"}}"#);
        assert_matches!(
            entry(&found, "a", CatalogSite::PackageJsonCatalog).value,
            EntryValue::Unusable
        );
        assert_matches!(
            entry(&found, "b", CatalogSite::PackageJsonCatalog).value,
            EntryValue::Unusable
        );
        assert_matches!(
            entry(&found, "c", CatalogSite::PackageJsonCatalog).value,
            EntryValue::Text { .. }
        );
    }

    #[test]
    fn test_catalog_named_default_is_the_default_catalog() {
        let found = catalogs(r#"{"catalogs":{"default":{"a":"1.0.0"}}}"#);
        assert_eq!(
            entry(&found, "a", CatalogSite::PackageJsonCatalogs).id,
            CatalogId::Default
        );
    }

    #[test]
    fn test_duplicate_key_last_wins_and_positions_follow() {
        let content = r#"{"catalog":{"a":"1.0.0","a":"2.0.0"}}"#;
        let found = catalogs(content);
        let a: Vec<_> = found.entries.iter().filter(|e| e.name == "a").collect();
        assert_eq!(a.len(), 1);
        assert_eq!(version_text(content, a[0]), "2.0.0");
    }

    /// A large ignored top-level site must not spend the cap before the active `workspaces.*`.
    #[test]
    fn test_shadowed_site_cannot_starve_active_entries_of_the_cap() {
        let body = (0..MAX_DEPENDENCIES_PER_DOCUMENT + 10)
            .map(|i| format!(r#""s{i}":"1.0.0""#))
            .collect::<Vec<_>>()
            .join(",");
        let content =
            format!(r#"{{"catalog":{{{body}}},"workspaces":{{"catalog":{{"active":"2.0.0"}}}}}}"#);

        let found = catalogs(&content);

        let resolvable: Vec<_> = found.resolvable().map(|e| e.name.as_str()).collect();
        assert_eq!(resolvable, ["active"]);
        assert_eq!(found.entries[0].name, "active", "active entries come first");
    }

    /// Security M1: the read stops at the cap, so many named catalogs cost bounded work per
    /// parse (it runs on every edit). Deterministic: the catalog past the cap is never read.
    #[test]
    fn test_many_named_catalogs_are_capped() {
        let count = 40_000;
        let body = (0..count)
            .map(|i| format!(r#""c{i}":{{}}"#))
            .collect::<Vec<_>>()
            .join(",");
        let content = format!(r#"{{"catalogs":{{{body},"tail":{{"a":"1.0.0"}}}}}}"#);

        let found = catalogs(&content);

        assert!(
            found.entries.is_empty(),
            "the cap stops the read before the tail catalog"
        );
    }

    #[test]
    fn test_entry_count_is_capped_and_positions_survive() {
        let body = (0..MAX_DEPENDENCIES_PER_DOCUMENT + 10)
            .map(|i| format!(r#""p{i}":"1.0.0""#))
            .collect::<Vec<_>>()
            .join(",");
        let content = format!(r#"{{"catalog":{{{body}}}}}"#);

        let found = catalogs(&content);

        assert_eq!(found.entries.len(), MAX_DEPENDENCIES_PER_DOCUMENT);
        assert_eq!(version_text(&content, &found.entries[0]), "1.0.0");
    }
}
