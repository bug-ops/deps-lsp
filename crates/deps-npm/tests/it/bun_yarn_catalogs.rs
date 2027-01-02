//! Spec 106: Bun and Yarn `catalog:` resolution and catalog entries as dependencies, end to end
//! through the public parse entry points with real files on disk (fixtures A, B, C of the spec).

#![expect(clippy::unwrap_used, reason = "test code")]

use std::assert_matches;
use std::path::Path;

use deps_core::{Dependency, position::Range};
use deps_npm::config::NpmParseContext;
use deps_npm::parser::{NpmParseResult, parse_package_json_with_context};
use deps_npm::types::{CatalogId, CatalogSite, CatalogSource, NpmDependencyOrigin};
use deps_npm::workspace::parse_yarn_rc_manifest;
use deps_npm::{CatalogOutcome, NpmDependency};
use url::Url;

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn root() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    (dir, root)
}

fn parse_json(path: &Path, content: &str) -> NpmParseResult {
    write(path, content);
    let uri = Url::from_file_path(path).unwrap();
    parse_package_json_with_context(content, &uri, &NpmParseContext::default()).unwrap()
}

fn parse_rc(path: &Path, content: &str) -> NpmParseResult {
    write(path, content);
    let uri = Url::from_file_path(path).unwrap();
    parse_yarn_rc_manifest(content, &uri, &NpmParseContext::default()).unwrap()
}

fn dep<'a>(result: &'a NpmParseResult, name: &str) -> &'a NpmDependency {
    result
        .dependencies
        .iter()
        .find(|d| d.name.as_str() == name)
        .unwrap_or_else(|| panic!("no dependency {name}"))
}

fn all<'a>(result: &'a NpmParseResult, name: &str) -> Vec<&'a NpmDependency> {
    result
        .dependencies
        .iter()
        .filter(|d| d.name.as_str() == name)
        .collect()
}

fn requirement(dep: &NpmDependency) -> Option<String> {
    dep.version_requirement()
        .map(|req| req.as_str().to_string())
}

fn text_at(content: &str, range: Range) -> &str {
    let line = content
        .split('\n')
        .nth(range.start.line as usize)
        .unwrap()
        .trim_end_matches('\r');
    line.get(range.start.character as usize..range.end.character as usize)
        .unwrap()
}

fn messages(result: &NpmParseResult) -> Vec<String> {
    result
        .dependencies
        .iter()
        .filter_map(|d| d.catalog_ref()?.diagnostic_message(d.name.as_str()))
        .collect()
}

const MEMBER: &str = r#"{"dependencies":{"left-pad":"catalog:","lodash":"catalog:legacy"}}"#;

/// Fixture A: Bun catalogs under `workspaces`.
const FIXTURE_A: &str = r#"{"name":"fx-bun","workspaces":{"packages":["packages/*"],"catalog":{"left-pad":"1.0.0"},"catalogs":{"legacy":{"lodash":"4.17.0"}}},"dependencies":{"left-pad":"catalog:","lodash":"catalog:legacy"}}"#;

/// Fixture B: Bun catalogs at the top level.
const FIXTURE_B: &str = "{\n  \"name\": \"fx-bun2\",\n  \"catalog\": {\"left-pad\": \"1.0.0\"},\n  \"catalogs\": {\"legacy\": {\"lodash\": \"4.17.0\"}}\n}\n";

/// Fixture C: Yarn catalogs.
const FIXTURE_C_RC: &str =
    "catalog:\n  left-pad: 1.0.0\ncatalogs:\n  legacy:\n    lodash: 4.17.0\n";

#[test]
fn fixture_a_references_resolve_against_workspaces_catalogs_without_a_pnpm_message() {
    let (_dir, root) = root();
    write(&root.join("package.json"), FIXTURE_A);
    let member = parse_json(&root.join("packages/a/package.json"), MEMBER);

    assert_eq!(
        requirement(dep(&member, "left-pad")).as_deref(),
        Some("1.0.0")
    );
    assert_eq!(
        requirement(dep(&member, "lodash")).as_deref(),
        Some("4.17.0")
    );
    assert!(messages(&member).is_empty());
    for d in &member.dependencies {
        assert_eq!(
            d.catalog_ref().unwrap().source,
            Some(CatalogSource::PackageJson)
        );
    }
}

#[test]
fn fixture_b_catalog_entries_become_dependencies_anchored_on_their_own_strings() {
    let (_dir, root) = root();
    let path = root.join("package.json");
    let result = parse_json(&path, FIXTURE_B);

    assert_eq!(result.dependencies.len(), 2);
    let left_pad = dep(&result, "left-pad");
    assert_matches!(
        &left_pad.origin,
        NpmDependencyOrigin::CatalogEntry {
            id: CatalogId::Default,
            site: CatalogSite::PackageJsonCatalog
        }
    );
    assert_eq!(text_at(FIXTURE_B, left_pad.version_range.unwrap()), "1.0.0");
    assert_eq!(text_at(FIXTURE_B, left_pad.name_range), "left-pad");

    let lodash = dep(&result, "lodash");
    assert_eq!(
        lodash.origin,
        NpmDependencyOrigin::CatalogEntry {
            id: CatalogId::from_name("legacy"),
            site: CatalogSite::PackageJsonCatalogs,
        }
    );
    assert_eq!(text_at(FIXTURE_B, lodash.version_range.unwrap()), "4.17.0");
}

#[test]
fn all_four_bun_sites_are_dependencies_with_their_site() {
    let content = "{\n\
  \"catalog\": {\"a\": \"1.0.0\"},\n\
  \"catalogs\": {\"n\": {\"b\": \"2.0.0\"}},\n\
  \"workspaces\": {\"packages\": [\"p/*\"], \"catalog\": {\"c\": \"3.0.0\"}, \"catalogs\": {\"m\": {\"d\": \"4.0.0\"}}}\n\
}\n";
    let (_dir, root) = root();
    let result = parse_json(&root.join("package.json"), content);
    let site = |name: &str| match dep(&result, name).origin {
        NpmDependencyOrigin::CatalogEntry { site, .. } => site,
        NpmDependencyOrigin::Manifest { .. } | NpmDependencyOrigin::Override { .. } => {
            panic!("{name} is not a catalog entry")
        }
    };
    assert_eq!(site("a"), CatalogSite::PackageJsonCatalog);
    assert_eq!(site("b"), CatalogSite::PackageJsonCatalogs);
    assert_eq!(site("c"), CatalogSite::WorkspacesCatalog);
    assert_eq!(site("d"), CatalogSite::WorkspacesCatalogs);
    for (name, version) in [
        ("a", "1.0.0"),
        ("b", "2.0.0"),
        ("c", "3.0.0"),
        ("d", "4.0.0"),
    ] {
        assert_eq!(
            text_at(content, dep(&result, name).version_range.unwrap()),
            version
        );
    }
}

/// #2398: a dist-tag floats with the registry, so a Bun catalog entry is never compared.
#[test]
fn bun_dist_tag_catalog_entries_are_existence_wildcards() {
    let content = r#"{"catalog":{"typescript":"next"},"workspaces":{"packages":["p/*"],"catalogs":{"edge":{"react":"latest","my-vue":"npm:vue@beta"}}}}"#;
    let (_dir, root) = root();
    let result = parse_json(&root.join("package.json"), content);

    for name in ["typescript", "react", "my-vue"] {
        assert_eq!(
            requirement(dep(&result, name)).as_deref(),
            Some("*"),
            "{name}"
        );
    }
    let range = dep(&result, "typescript").version_range.unwrap();
    assert_eq!(text_at(content, range), "next");
}

#[test]
fn bun_workspaces_catalogs_shadow_the_top_level_but_stay_checkable() {
    let content = r#"{"catalog":{"left-pad":"1.3.0"},"workspaces":{"packages":["p/*"],"catalog":{"left-pad":"1.1.0"}}}"#;
    let (_dir, root) = root();
    write(&root.join("package.json"), content);
    let member = parse_json(
        &root.join("p/a/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:"}}"#,
    );
    assert_eq!(
        requirement(dep(&member, "left-pad")).as_deref(),
        Some("1.1.0")
    );

    let result = parse_json(&root.join("package.json"), content);
    assert_eq!(
        all(&result, "left-pad").len(),
        2,
        "both entries are located (FR-015)"
    );
}

#[test]
fn bun_workspaces_object_without_catalogs_does_not_shadow_the_top_level() {
    let content = r#"{"catalog":{"left-pad":"1.3.0"},"workspaces":{"packages":["p/*"]}}"#;
    let (_dir, root) = root();
    write(&root.join("package.json"), content);
    let member = parse_json(
        &root.join("p/a/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:"}}"#,
    );
    assert_eq!(
        requirement(dep(&member, "left-pad")).as_deref(),
        Some("1.3.0")
    );
}

#[test]
fn workspaces_array_is_not_a_catalog_site() {
    let (_dir, root) = root();
    let result = parse_json(
        &root.join("package.json"),
        r#"{"workspaces":["packages/*"],"catalog":{"left-pad":"1.0.0"}}"#,
    );
    assert_eq!(result.dependencies.len(), 1);
}

#[test]
fn package_json_without_catalog_fields_is_not_a_definition_and_the_walk_continues() {
    let (_dir, root) = root();
    write(
        &root.join("pnpm-workspace.yaml"),
        "catalog:\n  left-pad: ^7.0.0\n",
    );
    write(
        &root.join("packages/package.json"),
        r#"{"name":"mid","workspaces":{"packages":["*"]}}"#,
    );
    let member = parse_json(
        &root.join("packages/a/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:"}}"#,
    );
    let origin = dep(&member, "left-pad").catalog_ref().unwrap();
    assert_eq!(origin.source, Some(CatalogSource::PnpmWorkspace));
}

#[test]
fn nearest_ancestor_definition_wins() {
    let (_dir, root) = root();
    write(
        &root.join("package.json"),
        r#"{"catalog":{"left-pad":"1.0.0"}}"#,
    );
    write(
        &root.join("packages/inner/package.json"),
        r#"{"catalog":{"left-pad":"2.0.0"}}"#,
    );
    let member = parse_json(
        &root.join("packages/inner/a/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:"}}"#,
    );
    assert_eq!(
        requirement(dep(&member, "left-pad")).as_deref(),
        Some("2.0.0")
    );
}

#[test]
fn a_root_package_json_resolves_its_own_references_against_itself() {
    let (_dir, root) = root();
    let path = root.join("package.json");
    let result = parse_json(&path, FIXTURE_A);

    let references: Vec<_> = result
        .dependencies
        .iter()
        .filter(|d| matches!(d.origin, NpmDependencyOrigin::Manifest { .. }))
        .collect();
    assert_eq!(references.len(), 2);
    let origin = references[0].catalog_ref().unwrap();
    assert_eq!(
        origin.entry.as_ref().unwrap().file,
        Url::from_file_path(&path).unwrap()
    );
    assert_eq!(
        result.dependencies.len(),
        4,
        "two references plus the two catalog entries"
    );
}

#[test]
fn fixture_c_yarn_references_resolve_and_rc_entries_are_dependencies() {
    let (_dir, root) = root();
    let rc_path = root.join(".yarnrc.yml");
    write(&rc_path, FIXTURE_C_RC);
    let member = parse_json(
        &root.join("packages/a/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:","lodash":"catalog:legacy"}}"#,
    );
    assert_eq!(
        requirement(dep(&member, "left-pad")).as_deref(),
        Some("1.0.0")
    );
    assert_eq!(
        requirement(dep(&member, "lodash")).as_deref(),
        Some("4.17.0")
    );
    assert!(messages(&member).is_empty());
    assert_eq!(
        dep(&member, "left-pad").catalog_ref().unwrap().source,
        Some(CatalogSource::YarnRc)
    );

    let rc = parse_rc(&rc_path, FIXTURE_C_RC);
    assert_eq!(rc.dependencies.len(), 2);
    let left_pad = dep(&rc, "left-pad");
    assert_eq!(
        text_at(FIXTURE_C_RC, left_pad.version_range.unwrap()),
        "1.0.0"
    );
    assert_matches!(
        &left_pad.origin,
        NpmDependencyOrigin::CatalogEntry {
            id: CatalogId::Default,
            site: CatalogSite::TopLevelCatalog
        }
    );
    assert_eq!(
        dep(&rc, "lodash").origin,
        NpmDependencyOrigin::CatalogEntry {
            id: CatalogId::from_name("legacy"),
            site: CatalogSite::CatalogsNamed,
        }
    );
}

#[test]
fn yarn_catalogs_default_is_a_silent_synonym_with_no_duplicate_defect() {
    let (_dir, root) = root();
    let content = "catalog:\n  left-pad: 1.0.0\ncatalogs:\n  default:\n    lodash: 4.17.0\n";
    let rc = parse_rc(&root.join(".yarnrc.yml"), content);
    assert_eq!(rc.duplicate_default_catalog, None);
    assert_eq!(rc.dependencies.len(), 2);

    let member = parse_json(
        &root.join("a/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:","lodash":"catalog:default"}}"#,
    );
    assert!(messages(&member).is_empty(), "{:?}", messages(&member));
}

#[test]
fn yarn_rc_without_catalog_sections_produces_nothing_and_is_not_a_definition() {
    let (_dir, root) = root();
    let content = "nodeLinker: node-modules\nnpmMinimalAgeGate: 3d\n";
    let rc = parse_rc(&root.join(".yarnrc.yml"), content);
    assert!(rc.dependencies.is_empty());

    write(
        &root.join("pnpm-workspace.yaml"),
        "catalog:\n  left-pad: ^7.0.0\n",
    );
    let member = parse_json(
        &root.join("a/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:"}}"#,
    );
    assert_eq!(
        dep(&member, "left-pad").catalog_ref().unwrap().source,
        Some(CatalogSource::PnpmWorkspace)
    );
}

#[test]
fn yarn_rc_ignores_pnpm_only_keys() {
    let (_dir, root) = root();
    let content = "packages:\n  - a\noverrides:\n  left-pad: ^1.0.0\ncatalog:\n  react: ^18.0.0\n";
    let rc = parse_rc(&root.join(".yarnrc.yml"), content);
    assert_eq!(rc.dependencies.len(), 1);
    assert!(rc.workspace_members.is_none());
}

#[test]
fn invalid_yarn_rc_yaml_is_an_error_not_findings() {
    let (_dir, root) = root();
    let path = root.join(".yarnrc.yml");
    let uri = Url::from_file_path(&path).unwrap();
    assert!(
        parse_yarn_rc_manifest("catalog: [unclosed\n", &uri, &NpmParseContext::default()).is_err()
    );
}

#[test]
fn invalid_yarn_rc_makes_references_report_the_malformed_outcome_naming_yarn() {
    let (_dir, root) = root();
    write(&root.join(".yarnrc.yml"), "catalog: [unclosed\n");
    let member = parse_json(
        &root.join("a/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:"}}"#,
    );
    let origin = dep(&member, "left-pad").catalog_ref().unwrap();
    assert_eq!(origin.outcome, CatalogOutcome::MalformedWorkspaceFile);
    let message = messages(&member).remove(0);
    assert!(message.contains(".yarnrc.yml"), "{message}");
    assert!(!message.contains("pnpm-workspace.yaml"), "{message}");
}

#[test]
fn wrong_shaped_bun_catalog_is_misshapen_and_names_package_json() {
    let (_dir, root) = root();
    write(&root.join("package.json"), r#"{"catalog":"left-pad"}"#);
    let member = parse_json(
        &root.join("a/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:"}}"#,
    );
    let origin = dep(&member, "left-pad").catalog_ref().unwrap();
    assert_eq!(
        origin.outcome,
        CatalogOutcome::MisshapenSection {
            section: "catalog".to_string()
        }
    );
    assert_eq!(origin.source, Some(CatalogSource::PackageJson));
    assert!(messages(&member)[0].contains("package.json"));
}

/// #2360: a wrong-shaped named catalog hurts only its own references, and the JSON wording
/// never claims the file failed to parse.
#[test]
fn wrong_shaped_named_bun_catalog_leaves_the_default_catalog_resolving() {
    let (_dir, root) = root();
    write(
        &root.join("package.json"),
        r#"{"workspaces":{"catalog":{"lodash":"^4.17.0"},"catalogs":{"a":"notmap"}}}"#,
    );
    let member = parse_json(
        &root.join("a/package.json"),
        r#"{"dependencies":{"lodash":"catalog:","react":"catalog:a"}}"#,
    );

    let lodash = dep(&member, "lodash").catalog_ref().unwrap();
    assert_eq!(
        lodash.outcome,
        CatalogOutcome::Resolved("^4.17.0".to_string())
    );
    let react = dep(&member, "react").catalog_ref().unwrap();
    assert_eq!(
        react.outcome,
        CatalogOutcome::MisshapenSection {
            section: "workspaces.catalogs.a".to_string()
        }
    );
    let message = messages(&member).remove(0);
    assert!(message.contains("`workspaces.catalogs.a`"), "{message}");
    assert!(message.contains("is not an object"), "{message}");
    assert!(!message.contains("parsed"), "{message}");
}

#[test]
fn wrong_shaped_yarn_catalogs_section_keeps_the_default_catalog_resolving() {
    let (_dir, root) = root();
    write(
        &root.join(".yarnrc.yml"),
        "catalog:\n  lodash: ^4.17.0\ncatalogs: oops\n",
    );
    let member = parse_json(
        &root.join("a/package.json"),
        r#"{"dependencies":{"lodash":"catalog:","react":"catalog:a"}}"#,
    );

    assert_eq!(
        dep(&member, "lodash").catalog_ref().unwrap().outcome,
        CatalogOutcome::Resolved("^4.17.0".to_string())
    );
    let react = dep(&member, "react").catalog_ref().unwrap();
    assert_eq!(
        react.outcome,
        CatalogOutcome::MisshapenSection {
            section: "catalogs".to_string()
        }
    );
    let message = messages(&member).remove(0);
    assert!(message.contains("is not a mapping"), "{message}");
}

/// #2359: a container alias in an unrelated settings key does not defeat catalog resolution.
#[test]
fn container_alias_in_an_unrelated_workspace_key_keeps_catalogs_resolving() {
    let (_dir, root) = root();
    write(
        &root.join("pnpm-workspace.yaml"),
        "packages: [\"p/*\"]\ncatalog:\n  lodash: ^4.17.0\nx: &a [1, 2]\ny: *a\n",
    );
    let member = parse_json(
        &root.join("a/package.json"),
        r#"{"dependencies":{"lodash":"catalog:"}}"#,
    );

    assert_eq!(
        dep(&member, "lodash").catalog_ref().unwrap().outcome,
        CatalogOutcome::Resolved("^4.17.0".to_string())
    );
}

#[test]
fn missing_definition_names_every_supported_site() {
    let (_dir, root) = root();
    let member = parse_json(
        &root.join("a/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:"}}"#,
    );
    let origin = dep(&member, "left-pad").catalog_ref().unwrap();
    assert_eq!(origin.outcome, CatalogOutcome::NoWorkspaceFile);
    assert_eq!(origin.source, None);
    let message = &messages(&member)[0];
    for site in ["pnpm-workspace.yaml", ".yarnrc.yml", "package.json"] {
        assert!(message.contains(site), "{message}");
    }
}

#[test]
fn unknown_catalog_and_missing_entry_name_the_definition_kind_actually_used() {
    let (_dir, root) = root();
    write(&root.join(".yarnrc.yml"), "catalog:\n  react: ^18.0.0\n");
    let member = parse_json(
        &root.join("a/package.json"),
        r#"{"dependencies":{"left-pad":"catalog:","lodash":"catalog:nope"}}"#,
    );
    let missing = messages(&member);
    assert_eq!(missing.len(), 2);
    for message in &missing {
        assert!(message.contains(".yarnrc.yml"), "{message}");
        assert!(!message.contains("pnpm"), "{message}");
    }
}

#[test]
fn non_file_uri_resolves_to_no_definition_without_touching_the_filesystem() {
    let uri = Url::parse("untitled:package.json").unwrap();
    let result =
        parse_package_json_with_context(MEMBER, &uri, &NpmParseContext::default()).unwrap();
    for d in &result.dependencies {
        assert_eq!(
            d.catalog_ref().unwrap().outcome,
            CatalogOutcome::NoWorkspaceFile
        );
    }
}

#[test]
fn entries_of_a_non_file_uri_package_json_are_still_found_from_the_text() {
    let uri = Url::parse("untitled:package.json").unwrap();
    let result =
        parse_package_json_with_context(FIXTURE_B, &uri, &NpmParseContext::default()).unwrap();
    assert_eq!(result.dependencies.len(), 2);
}

mod precedence {
    use super::*;

    fn lay_out(root: &Path, lockfile: Option<&str>) -> NpmParseResult {
        write(
            &root.join("pnpm-workspace.yaml"),
            "catalog:\n  left-pad: ^1.0.0\n",
        );
        write(&root.join(".yarnrc.yml"), "catalog:\n  left-pad: ^2.0.0\n");
        write(
            &root.join("package.json"),
            r#"{"catalog":{"left-pad":"^3.0.0"}}"#,
        );
        if let Some(lockfile) = lockfile {
            write(&root.join(lockfile), "");
        }
        parse_json(
            &root.join("packages/a/package.json"),
            r#"{"dependencies":{"left-pad":"catalog:"}}"#,
        )
    }

    fn resolved(lockfile: Option<&str>) -> (Option<String>, Option<CatalogSource>) {
        let (_dir, root) = root();
        let member = lay_out(&root, lockfile);
        let d = dep(&member, "left-pad");
        (requirement(d), d.catalog_ref().unwrap().source)
    }

    #[test]
    fn without_a_lock_file_pnpm_beats_yarn_beats_bun() {
        assert_eq!(
            resolved(None),
            (Some("^1.0.0".into()), Some(CatalogSource::PnpmWorkspace))
        );
    }

    #[test]
    fn a_yarn_lock_file_selects_the_yarn_definition() {
        assert_eq!(
            resolved(Some("yarn.lock")),
            (Some("^2.0.0".into()), Some(CatalogSource::YarnRc))
        );
    }

    #[test]
    fn a_bun_lock_file_selects_the_package_json_definition() {
        for lockfile in ["bun.lock", "bun.lockb"] {
            assert_eq!(
                resolved(Some(lockfile)),
                (Some("^3.0.0".into()), Some(CatalogSource::PackageJson)),
                "{lockfile}"
            );
        }
    }

    #[test]
    fn a_pnpm_lock_file_selects_the_pnpm_definition() {
        assert_eq!(
            resolved(Some("pnpm-lock.yaml")),
            (Some("^1.0.0".into()), Some(CatalogSource::PnpmWorkspace))
        );
    }

    #[test]
    fn the_unselected_file_is_still_checked_when_opened() {
        let (_dir, root) = root();
        let _ = lay_out(&root, Some("yarn.lock"));
        let json = parse_json(
            &root.join("package.json"),
            r#"{"catalog":{"left-pad":"^3.0.0"}}"#,
        );
        assert_eq!(json.dependencies.len(), 1);
    }
}

mod yarn_positions {
    use super::*;

    fn version_of(content: &str, name: &str) -> String {
        let (_dir, root) = root();
        let rc = parse_rc(&root.join(".yarnrc.yml"), content);
        let range = dep(&rc, name).version_range.unwrap();
        text_at(content, range).to_string()
    }

    #[test]
    fn plain_quoted_numeric_and_flow_scalars_are_exact() {
        let content = "catalog:\n  a: \"^1.0.0\"\n  b: '^2.0.0'\n  c: ^3.0.0\n  d: 1.2\ncatalogs:\n  n: {e: ^5.0.0, \"f\": '6.0.0'}\n";
        for (name, version) in [
            ("a", "^1.0.0"),
            ("b", "^2.0.0"),
            ("c", "^3.0.0"),
            ("d", "1.2"),
            ("e", "^5.0.0"),
            ("f", "6.0.0"),
        ] {
            assert_eq!(version_of(content, name), version, "{name}");
        }
    }

    #[test]
    fn crlf_bom_and_non_ascii_keep_ranges_exact() {
        let content = "\u{feff}catalog:\r\n  a: ^1.0.0 # note\r\n  \"é\": ^2.0.0\r\n";
        assert_eq!(version_of(content, "a"), "^1.0.0");
    }

    #[test]
    fn aliased_scalar_points_at_the_alias_token() {
        let content = "catalog:\n  a: &v ^1.0.0\n  b: *v\n";
        assert_eq!(version_of(content, "a"), "^1.0.0");
        assert_eq!(version_of(content, "b"), "*v");
    }
}

/// SC-007: a 7 MB `.yarnrc.yml` is bounded: the read either fails cleanly or keeps at most the
/// per-document dependency cap, and never panics.
#[test]
fn oversized_yarn_rc_is_bounded_and_does_not_panic() {
    let (_dir, root) = root();
    let mut content = String::from("catalog:\n");
    let mut index = 0_usize;
    while content.len() < 7 * 1024 * 1024 {
        content.push_str(&format!("  package-number-{index}: 1.0.0\n"));
        index += 1;
    }
    let path = root.join(".yarnrc.yml");
    write(&path, &content);
    let uri = Url::from_file_path(&path).unwrap();

    if let Ok(result) = parse_yarn_rc_manifest(&content, &uri, &NpmParseContext::default()) {
        assert!(result.dependencies.len() <= deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);
    }
}

/// SC-007: a billion-laughs alias chain in `.yarnrc.yml` is rejected or capped, not expanded.
#[test]
fn yarn_rc_alias_bomb_does_not_expand() {
    let (_dir, root) = root();
    let mut content = String::from("catalog:\n  a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
    for level in 1..12 {
        let refs = vec![format!("*a{}", level - 1); 10].join(", ");
        content.push_str(&format!("  a{level}: &a{level} [{refs}]\n"));
    }
    let path = root.join(".yarnrc.yml");
    write(&path, &content);
    let uri = Url::from_file_path(&path).unwrap();

    let started = std::time::Instant::now();
    let _ = parse_yarn_rc_manifest(&content, &uri, &NpmParseContext::default());

    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "alias expansion must stay bounded"
    );
}

/// SC-007: deeply nested `package.json` content around a catalog does not panic or overflow.
#[test]
fn deeply_nested_package_json_does_not_panic() {
    let (_dir, root) = root();
    let depth = 20_000;
    let content = format!(
        r#"{{"catalog":{{"left-pad":"1.0.0"}},"nest":{}1{}}}"#,
        "[".repeat(depth),
        "]".repeat(depth)
    );
    let path = root.join("package.json");
    write(&path, &content);
    let uri = Url::from_file_path(&path).unwrap();

    let _ = parse_package_json_with_context(&content, &uri, &NpmParseContext::default());
}

#[test]
fn root_overrides_and_resolutions_catalog_references_resolve() {
    let (_dir, root) = root();
    write(&root.join("package.json"), FIXTURE_B);
    let content = r#"{"overrides":{"left-pad":"catalog:","other":"^1.0.0","nested":{"a":"catalog:"}},"resolutions":{"lodash":"catalog:legacy"}}"#;
    let result = parse_json(&root.join("packages/a/package.json"), content);

    assert_eq!(
        result
            .dependencies
            .iter()
            .filter(|d| matches!(d.origin, NpmDependencyOrigin::Manifest { .. }))
            .count(),
        2
    );
    assert_eq!(
        requirement(dep(&result, "left-pad")).as_deref(),
        Some("1.0.0")
    );
    assert_eq!(
        requirement(dep(&result, "lodash")).as_deref(),
        Some("4.17.0")
    );
    assert!(messages(&result).is_empty());
}
